//! The S3 delivery transport for one authorized release.
//!
//! A destination is `s3://bucket/key-prefix`; the endpoint, region and path-style addressing are
//! uploader configuration, because the policy-bound destination deliberately carries no host.
//! Every request is signed with SigV4 using the `access-key-id:secret-access-key` credential the
//! handoff carried in memory; the secret is overwritten when this transport is dropped and never
//! appears in a URL, an error or a stored file.
//!
//! One original (and the receipt) is sent as a run of immutable part objects under the pending
//! namespace `<prefix>/.pending/job-<id>/objects/<sha256>/part-NNNNNN`. Parts are provisional
//! 128 MiB transport parts, never scanner chunks. They are written two at a time, each with its
//! own `x-amz-checksum-sha256`, and a part is idempotent by key: a retry rewrites the same bytes
//! to the same key. The commit is the small JSON object `<prefix>/job-<id>/manifest.json`, which
//! lists every part key, offset, size and SHA-256 and is written **last**, after every original
//! and the receipt verified.
//!
//! Native S3 has no atomic multi-object commit: a reader that lists the bucket can see pending
//! objects before the manifest exists. Consumers therefore MUST treat the manifest object as the
//! commit point and MUST ignore every pending object it does not name. A job prefix with no
//! manifest is not a delivered release. The manifest is deterministic for one authorization, so
//! a retry can confirm or resend the exact bytes a previous attempt pinned. Objects are
//! content-addressed by the bound SHA-256, so identical bytes are stored once; a consumer
//! reconstructs an object by concatenating its parts in ascending `number` order, with `offset`
//! and `bytes` making a gap or a reordering detectable.
//!
//! An ETag is an opaque server token; it is never compared with a SHA-256 and never becomes the
//! integrity evidence for a member. The SHA-256 values here bind the bytes jobd already
//! authorized; the destination checksum response confirms the server received those bytes.

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::FileExt;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::checkpoint::{Checkpoint, S3Progress};
use crate::destination::{DeliveryBinding, Guard, Transport};
use crate::options::{Config, MAX_CHUNK_BYTES};

/// The destination scheme this transport owns. Only the scheme form is accepted; a virtual-hosted
/// `https://bucket...` destination is not an uploader destination.
pub const S3_SCHEME: &str = "s3://";
/// The manifest object's format tag. A consumer refuses a document it does not know.
pub const MANIFEST_FORMAT: &str = "portstamp-s3-delivery/1";
const MANIFEST_NAME: &str = "manifest.json";
const PENDING_NAMESPACE: &str = ".pending";
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const MAX_BUCKET_BYTES: usize = 63;
const MAX_PREFIX_BYTES: usize = 512;
const MAX_KEY_BYTES: usize = 1024;
const MAX_ENDPOINT_BYTES: usize = 2048;
const MAX_REGION_BYTES: usize = 64;
const MAX_ACCESS_KEY_BYTES: usize = 256;
const MAX_SECRET_BYTES: usize = 512;
const MAX_ERROR_BYTES: usize = 64 * 1024;
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
/// The most transport parts one manifest can name. At the 128 MiB part limit this covers a
/// 1 TiB object; a larger object needs a different delivery design, not a silently oversized
/// manifest.
const MAX_PARTS: usize = 8_000;
const CONCURRENT_PARTS: usize = 2;
const MAX_REQUEST_ATTEMPTS: usize = 4;
const HASH_BUFFER: u64 = 1024 * 1024;

/// The parsed destination: exactly one bucket and one validated key prefix.
pub struct S3Destination {
    pub bucket: String,
    pub prefix: String,
}

impl S3Destination {
    pub fn parse(text: &str) -> Result<Self> {
        let rest = text
            .strip_prefix(S3_SCHEME)
            .context("release destination is not an s3:// destination")?;
        let (bucket, prefix) = rest
            .split_once('/')
            .context("an s3:// destination must name a bucket and a key prefix")?;
        validate_bucket(bucket)?;
        let prefix = prefix.trim_end_matches('/');
        validate_prefix(prefix)?;
        Ok(Self {
            bucket: bucket.to_owned(),
            prefix: prefix.to_owned(),
        })
    }

    /// The exact prefix a checkpoint location must stay under.
    pub fn base(&self) -> String {
        format!("{S3_SCHEME}{}/{}", self.bucket, self.prefix)
    }
}

/// An S3 bucket name: 3-63 lowercase letters, digits and hyphens, starting and ending with an
/// alphanumeric. Periods are deliberately not accepted, so no bucket can look like a hostname.
fn validate_bucket(bucket: &str) -> Result<()> {
    ensure!(
        (3..=MAX_BUCKET_BYTES).contains(&bucket.len()),
        "an S3 bucket name must be 3 to {MAX_BUCKET_BYTES} bytes"
    );
    let bytes = bucket.as_bytes();
    ensure!(
        bytes
            .first()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
            && bytes
                .last()
                .is_some_and(|byte| byte.is_ascii_alphanumeric()),
        "an S3 bucket name must start and end with a letter or digit"
    );
    ensure!(
        bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-'),
        "an S3 bucket name must be lowercase letters, digits and hyphens"
    );
    Ok(())
}

/// A key prefix with no control characters, no empty or relative components and a conservative
/// unreserved character set. Object keys this client builds stay inside it.
fn validate_prefix(prefix: &str) -> Result<()> {
    ensure!(
        !prefix.is_empty(),
        "an s3:// destination must name a key prefix, not the bucket root"
    );
    ensure!(
        prefix.len() <= MAX_PREFIX_BYTES,
        "the S3 key prefix exceeds {MAX_PREFIX_BYTES} bytes"
    );
    ensure!(
        !prefix.bytes().any(|byte| byte.is_ascii_control()),
        "the S3 key prefix contains control characters"
    );
    for component in prefix.split('/') {
        ensure!(
            !component.is_empty(),
            "the S3 key prefix has an empty component"
        );
        ensure!(
            component != "." && component != "..",
            "the S3 key prefix has a relative component"
        );
        ensure!(
            component.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'~')
            }),
            "the S3 key prefix must be alphanumerics with . _ - or ~"
        );
    }
    Ok(())
}

/// Validates and normalizes an operator-configured S3 endpoint. It must be a bare origin: scheme,
/// host and optional port, with no path, query, fragment or credentials. Plain HTTP is limited to
/// a loopback endpoint so a production destination cannot silently downgrade.
pub fn endpoint_origin(value: &str) -> Result<(String, String)> {
    ensure!(
        !value.is_empty() && value.len() <= MAX_ENDPOINT_BYTES,
        "the S3 endpoint is empty or longer than {MAX_ENDPOINT_BYTES} bytes"
    );
    ensure!(
        value == value.trim() && !value.chars().any(char::is_control),
        "the S3 endpoint is not a clean URL"
    );
    let (scheme, rest) = value
        .split_once("://")
        .context("the S3 endpoint must name a scheme and a host")?;
    let scheme = scheme.to_ascii_lowercase();
    ensure!(
        scheme == "https" || scheme == "http",
        "the S3 endpoint must use https, or http only for a loopback endpoint"
    );
    ensure!(
        !rest.is_empty() && !rest.contains(['/', '?', '#', '@', '\\']),
        "the S3 endpoint must be a bare scheme, host and port"
    );
    let authority = rest.to_ascii_lowercase();
    let (host, port) = split_authority(&authority)?;
    ensure!(
        !host.is_empty() && !host.contains(' '),
        "the S3 endpoint names no host"
    );
    if let Some(port) = port {
        ensure!(
            !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()),
            "the S3 endpoint has a non-numeric port"
        );
        let port: u32 = port.parse().context("the S3 endpoint port is not usable")?;
        ensure!(
            (1..=65535).contains(&port),
            "the S3 endpoint port is outside the usable range"
        );
    }
    if scheme == "http" {
        ensure!(
            is_loopback(&authority),
            "plaintext S3 endpoints are limited to a loopback endpoint"
        );
    }
    Ok((format!("{scheme}://{authority}"), authority))
}

/// Splits a bare endpoint authority into its host and optional port. An IPv6 literal is kept
/// without its brackets so loopback comparison and validation see the address itself.
fn split_authority(authority: &str) -> Result<(&str, Option<&str>)> {
    if let Some(rest) = authority.strip_prefix('[') {
        let end = rest
            .find(']')
            .context("the S3 endpoint has an unterminated IPv6 host")?;
        let host = &rest[..end];
        let tail = &rest[end + 1..];
        if tail.is_empty() {
            return Ok((host, None));
        }
        let port = tail
            .strip_prefix(':')
            .context("the S3 endpoint has an invalid authority")?;
        return Ok((host, Some(port)));
    }
    match authority.rsplit_once(':') {
        Some((host, port)) => Ok((host, Some(port))),
        None => Ok((authority, None)),
    }
}

fn host_of(authority: &str) -> &str {
    split_authority(authority)
        .map(|(host, _)| host)
        .unwrap_or("")
}

fn is_loopback(authority: &str) -> bool {
    let host = host_of(authority);
    host == "127.0.0.1" || host == "::1" || host == "localhost"
}

pub fn validate_region(region: &str) -> Result<()> {
    ensure!(
        !region.is_empty() && region.len() <= MAX_REGION_BYTES,
        "the S3 region is empty or longer than {MAX_REGION_BYTES} bytes"
    );
    ensure!(
        region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'),
        "the S3 region must be lowercase letters, digits and hyphens"
    );
    Ok(())
}

/// The S3 credential packed as `access-key-id:secret-access-key`. Only this in-memory copy
/// exists; it is never formatted, logged or written.
struct Credential {
    access_key: String,
    secret_key: String,
}

impl Credential {
    fn parse(text: &str) -> Result<Self> {
        let (access, secret) = text
            .split_once(':')
            .context("S3 credentials require an access key id and a secret access key")?;
        ensure!(
            !access.is_empty()
                && !secret.is_empty()
                && access.len() <= MAX_ACCESS_KEY_BYTES
                && secret.len() <= MAX_SECRET_BYTES,
            "S3 credentials require a bounded access key id and secret access key"
        );
        ensure!(
            !text.chars().any(char::is_control) && text == text.trim(),
            "S3 credentials contain unsupported characters"
        );
        ensure!(
            access
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')),
            "the S3 access key id is not usable"
        );
        Ok(Self {
            access_key: access.to_owned(),
            secret_key: secret.to_owned(),
        })
    }
}

impl Drop for Credential {
    fn drop(&mut self) {
        // SAFETY: NUL bytes keep the buffer valid UTF-8, and the string is cleared before it is
        // read again. This shortens the secret's lifetime but does not make memory unreadable to
        // a privileged process.
        unsafe {
            self.secret_key.as_bytes_mut().fill(0);
        }
        self.secret_key.clear();
    }
}

/// One planned transport part, derived from the bound file before any request is made.
struct PartPlan {
    number: u32,
    offset: u64,
    bytes: u64,
    sha256: String,
    checksum: String,
}

/// One uploaded part, as the manifest records it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestPart {
    pub number: u32,
    pub key: String,
    pub offset: u64,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Serialize, Deserialize)]
pub struct ManifestObject {
    pub custody: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub bytes: u64,
    pub sha256: String,
    pub parts: Vec<ManifestPart>,
}

/// The commit object. It is written last; its presence is what makes the pending objects a
/// delivered release. Every field is deterministic for one authorization.
#[derive(Serialize, Deserialize)]
pub struct ManifestDocument {
    pub format: String,
    pub job: i64,
    pub destination: String,
    pub request_id: String,
    pub manifest_sha256: String,
    pub receipt_sha256: String,
    pub policy_id: String,
    pub approver_key_sha256: String,
    pub receipt: ManifestObject,
    pub files: Vec<ManifestObject>,
}

pub struct S3Transport<'a> {
    agent: ureq::Agent,
    endpoint: String,
    authority: String,
    region: String,
    credential: Credential,
    destination: S3Destination,
    job: i64,
    pending_root: String,
    manifest_key: String,
    guard: Guard<'a>,
    objects: BTreeMap<String, Vec<ManifestPart>>,
    evidence: Option<String>,
}

impl<'a> S3Transport<'a> {
    pub fn connect(
        text: &str,
        job: i64,
        credential: &str,
        config: &Config,
        guard: Guard<'a>,
    ) -> Result<Self> {
        ensure!(job > 0, "delivery header names no job");
        let destination = S3Destination::parse(text)?;
        let configured = config
            .s3_endpoint
            .as_deref()
            .context("an s3:// destination requires --s3-endpoint")?;
        let (endpoint, authority) = endpoint_origin(configured)?;
        validate_region(&config.s3_region)?;
        let credential = Credential::parse(credential)?;
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .timeout_global(Some(Duration::from_secs(config.request_timeout_secs)))
                .build(),
        );
        let pending_root = format!(
            "{}/{PENDING_NAMESPACE}/job-{job}",
            destination.prefix.as_str()
        );
        let manifest_key = format!("{}/job-{job}/{MANIFEST_NAME}", destination.prefix);
        Ok(Self {
            agent,
            endpoint,
            authority,
            region: config.s3_region.clone(),
            credential,
            destination,
            job,
            pending_root,
            manifest_key,
            guard,
            objects: BTreeMap::new(),
            evidence: None,
        })
    }

    fn object_root(&self, sha256: &str) -> String {
        format!("{}/objects/{sha256}", self.pending_root)
    }

    fn object_uri(&self, sha256: &str) -> String {
        format!(
            "{S3_SCHEME}{}/{}",
            self.destination.bucket,
            self.object_root(sha256)
        )
    }

    fn part_key(&self, sha256: &str, number: u32) -> String {
        format!("{}/part-{number:06}", self.object_root(sha256))
    }

    fn upload_object(
        &mut self,
        file: File,
        digest: &str,
        size: u64,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
    ) -> Result<()> {
        let sha256 = digest
            .strip_prefix("sha256:")
            .context("an S3 object digest is not a sha256 digest")?;
        ensure!(
            sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
            "an S3 object digest is not 64 lowercase hexadecimal characters"
        );
        ensure!(
            chunk_bytes > 0 && chunk_bytes <= MAX_CHUNK_BYTES,
            "the S3 transport part size must be positive and at most {MAX_CHUNK_BYTES}"
        );
        let metadata = file
            .metadata()
            .context("reading the bound original's metadata")?;
        ensure!(
            metadata.is_file() && metadata.len() == size,
            "a bound file no longer has its declared size"
        );

        // One pass binds the whole-file SHA-256 and every part checksum. Nothing can leave the
        // host until the file matches the digest jobd authorized and the plan is durable.
        let (observed, plans) = hash_parts(&file, size, chunk_bytes)?;
        ensure!(
            observed == sha256,
            "a bound file does not match the authorized digest"
        );
        ensure!(
            plans.len() <= MAX_PARTS,
            "the object needs {} transport parts, more than the {MAX_PARTS} this manifest can name",
            plans.len()
        );

        let object_uri = self.object_uri(sha256);
        let mut done: BTreeMap<u32, ManifestPart> = BTreeMap::new();
        let stored = checkpoint.s3(digest);
        let reusable = stored.as_ref().is_some_and(|progress| {
            progress.key == object_uri && progress.part_bytes == chunk_bytes
        });
        if reusable && let Some(progress) = &stored {
            for number in &progress.done {
                let Some(index) = usize::try_from(*number).ok().and_then(|n| n.checked_sub(1))
                else {
                    continue;
                };
                let Some(plan) = plans.get(index) else {
                    continue;
                };
                if plan.number != *number {
                    continue;
                }
                let key = self.part_key(sha256, plan.number);
                if let Some(part) = self.head_part(&key, plan)? {
                    done.insert(plan.number, part);
                }
            }
        }
        let intent = S3Progress {
            key: object_uri.clone(),
            part_bytes: chunk_bytes,
            done: done.keys().copied().collect(),
        };
        let unchanged = reusable
            && stored
                .as_ref()
                .is_some_and(|progress| progress.done == intent.done);
        if !unchanged {
            checkpoint
                .save_s3(digest, &intent)
                .context("recording the S3 part intent")?;
        }

        let missing: Vec<usize> = plans
            .iter()
            .enumerate()
            .filter_map(|(index, plan)| (!done.contains_key(&plan.number)).then_some(index))
            .collect();
        if !missing.is_empty() {
            self.upload_missing(
                &file,
                sha256,
                &plans,
                &missing,
                &object_uri,
                chunk_bytes,
                digest,
                checkpoint,
                &mut done,
            )?;
        }
        ensure!(
            done.len() == plans.len(),
            "the S3 transport did not verify every part of the object"
        );
        // The part intent stays until jobd records the terminal result or the checkpoint
        // expires. A retry after a crash between the last part and the manifest rechecks the
        // recorded parts with HEAD instead of re-uploading them; `delivered` then removes it.
        let verified: Vec<ManifestPart> = plans
            .iter()
            .map(|plan| {
                done.remove(&plan.number)
                    .with_context(|| format!("transport part {} is missing", plan.number))
            })
            .collect::<Result<_>>()?;
        self.objects.insert(digest.to_owned(), verified);
        Ok(())
    }

    /// Uploads the missing parts two at a time. Each worker guards the capability before every
    /// request and writes its completed part to the channel; this thread records that progress
    /// durably as it arrives, so a crash resumes from verified parts only.
    #[allow(clippy::too_many_arguments)]
    fn upload_missing(
        &self,
        file: &File,
        sha256: &str,
        plans: &[PartPlan],
        missing: &[usize],
        object_uri: &str,
        chunk_bytes: u64,
        digest: &str,
        checkpoint: &mut Checkpoint,
        done: &mut BTreeMap<u32, ManifestPart>,
    ) -> Result<()> {
        let client = self;
        let (sender, receiver) = mpsc::channel();
        let next = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        let mut failure: Option<anyhow::Error> = None;
        std::thread::scope(|scope| {
            let workers = missing.len().min(CONCURRENT_PARTS);
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let sender = sender.clone();
                let next = &next;
                let stop = &stop;
                handles.push(scope.spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        let index = next.fetch_add(1, Ordering::SeqCst);
                        let Some(&plan_index) = missing.get(index) else {
                            break;
                        };
                        let plan = &plans[plan_index];
                        let key = client.part_key(sha256, plan.number);
                        match client.upload_part(&key, plan, file) {
                            Ok(part) => {
                                if sender.send(Ok((plan.number, part))).is_err() {
                                    break;
                                }
                            }
                            Err(error) => {
                                let _ = sender.send(Err(error));
                                stop.store(true, Ordering::SeqCst);
                                break;
                            }
                        }
                    }
                }));
            }
            drop(sender);
            for received in receiver {
                match received {
                    Ok((number, part)) => {
                        done.insert(number, part);
                        if failure.is_none() {
                            let progress = S3Progress {
                                key: object_uri.to_owned(),
                                part_bytes: chunk_bytes,
                                done: done.keys().copied().collect(),
                            };
                            if let Err(error) = checkpoint.save_s3(digest, &progress) {
                                failure = Some(error.context("recording S3 part progress"));
                                stop.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                    Err(error) => {
                        if failure.is_none() {
                            failure = Some(error);
                        }
                        stop.store(true, Ordering::SeqCst);
                    }
                }
            }
            for handle in handles {
                if handle.join().is_err() && failure.is_none() {
                    failure = Some(anyhow!("an S3 part worker ended unexpectedly"));
                }
            }
        });
        match failure {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }

    fn upload_part(&self, key: &str, plan: &PartPlan, file: &File) -> Result<ManifestPart> {
        let body = Body::Range {
            file,
            offset: plan.offset,
            length: plan.bytes,
        };
        let mut response = self.request(
            "PUT",
            key,
            &[],
            Some(&plan.checksum),
            &plan.sha256,
            &body,
            &[],
        )?;
        let status = response.status().as_u16();
        let checksum = header(&response, "x-amz-checksum-sha256").map(str::to_owned);
        let etag = header(&response, "etag").map(str::to_owned);
        let body = read_bounded(&mut response, MAX_ERROR_BYTES, "the S3 part response")?;
        if status != 200 {
            return Err(status_error(
                "uploading an S3 transport part",
                status,
                &body,
            ));
        }
        if let Some(error) = error_document(&body) {
            bail!("the S3 part upload failed inside HTTP 200: {error}");
        }
        ensure!(
            checksum.as_deref() == Some(plan.checksum.as_str()),
            "the S3 endpoint did not confirm the SHA-256 of transport part {}",
            plan.number
        );
        let etag = etag.context("the S3 endpoint returned no ETag for a part")?;
        ensure!(!etag.is_empty(), "the S3 endpoint returned an empty ETag");
        Ok(ManifestPart {
            number: plan.number,
            key: key.to_owned(),
            offset: plan.offset,
            bytes: plan.bytes,
            sha256: plan.sha256.clone(),
        })
    }

    /// Returns the stored part only when the endpoint attests the planned size and checksum.
    /// Anything else is re-uploaded; an ETag alone never proves content.
    fn head_part(&self, key: &str, plan: &PartPlan) -> Result<Option<ManifestPart>> {
        let mut response = self.request("HEAD", key, &[], None, EMPTY_SHA256, &Body::None, &[])?;
        let status = response.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        if status != 200 {
            let body = read_bounded(&mut response, MAX_ERROR_BYTES, "the S3 HEAD response")?;
            return Err(status_error("checking an S3 transport part", status, &body));
        }
        let length =
            header(&response, "content-length").and_then(|value| value.parse::<u64>().ok());
        let checksum = header(&response, "x-amz-checksum-sha256");
        if length == Some(plan.bytes) && checksum == Some(plan.checksum.as_str()) {
            return Ok(Some(ManifestPart {
                number: plan.number,
                key: key.to_owned(),
                offset: plan.offset,
                bytes: plan.bytes,
                sha256: plan.sha256.clone(),
            }));
        }
        Ok(None)
    }

    fn put_manifest(&self, key: &str, bytes: &[u8]) -> Result<()> {
        let digest = hex::encode(Sha256::digest(bytes));
        let checksum = base64_encode(&Sha256::digest(bytes));
        let body = Body::Bytes(bytes);
        // A manifest commit is never an overwrite. The conditional PUT makes the first writer
        // win; a retry that loses the race reconciles against the identical bytes, and a
        // different committed set is refused rather than replaced.
        let mut response = self.request(
            "PUT",
            key,
            &[],
            Some(&checksum),
            &digest,
            &body,
            &[("if-none-match", "*")],
        )?;
        let status = response.status().as_u16();
        let etag = header(&response, "etag").map(str::to_owned);
        let response_body =
            read_bounded(&mut response, MAX_ERROR_BYTES, "the S3 manifest response")?;
        if status == 412 {
            let existing = self
                .get_object(key, MAX_MANIFEST_BYTES)
                .context("reading the manifest that won the commit race")?;
            ensure!(
                existing.as_deref() == Some(bytes),
                "the S3 destination holds a different manifest for this job; refusing to replace it"
            );
            return Ok(());
        }
        if status != 200 {
            return Err(status_error(
                "committing the S3 delivery manifest",
                status,
                &response_body,
            ));
        }
        if let Some(error) = error_document(&response_body) {
            bail!("the S3 manifest commit failed inside HTTP 200: {error}");
        }
        ensure!(
            etag.is_some_and(|value| !value.is_empty()),
            "the S3 endpoint returned no ETag for the manifest commit"
        );
        Ok(())
    }

    fn get_object(&self, key: &str, limit: usize) -> Result<Option<Vec<u8>>> {
        let mut response = self.request("GET", key, &[], None, EMPTY_SHA256, &Body::None, &[])?;
        let status = response.status().as_u16();
        if status == 404 {
            return Ok(None);
        }
        let body = read_bounded(&mut response, limit.max(MAX_ERROR_BYTES), "an S3 object")?;
        if status != 200 {
            return Err(status_error("reading an S3 object", status, &body));
        }
        ensure!(
            body.len() <= limit,
            "the S3 object is larger than this client accepts"
        );
        Ok(Some(body))
    }

    /// Runs one signed request with the capability guard before every attempt. Transport failures
    /// and transient statuses retry the same request; a response is returned for the caller to
    /// interpret, including inside HTTP 200.
    #[allow(clippy::too_many_arguments)]
    fn request(
        &self,
        method: &str,
        key: &str,
        query: &[(&str, String)],
        checksum: Option<&str>,
        payload_sha256: &str,
        body: &Body<'_>,
        extra_headers: &[(&str, &str)],
    ) -> Result<ureq::http::Response<ureq::Body>> {
        ensure!(
            key.len() <= MAX_KEY_BYTES && !key.bytes().any(|byte| byte.is_ascii_control()),
            "an S3 object key is not bounded"
        );
        let mut failures = 0usize;
        loop {
            (self.guard)()?;
            match self.send_once(
                method,
                key,
                query,
                checksum,
                payload_sha256,
                body,
                extra_headers,
            ) {
                Ok(response) => {
                    if transient_status(response.status().as_u16())
                        && failures + 1 < MAX_REQUEST_ATTEMPTS
                    {
                        failures += 1;
                        backoff(failures - 1);
                        continue;
                    }
                    return Ok(response);
                }
                Err(error) => {
                    if failures + 1 < MAX_REQUEST_ATTEMPTS {
                        failures += 1;
                        backoff(failures - 1);
                        continue;
                    }
                    return Err(error);
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn send_once(
        &self,
        method: &str,
        key: &str,
        query: &[(&str, String)],
        checksum: Option<&str>,
        payload_sha256: &str,
        body: &Body<'_>,
        extra_headers: &[(&str, &str)],
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let (_, stamp) = amz_time()?;
        let path = format!(
            "/{}/{}",
            aws_encode(self.destination.bucket.as_bytes(), false),
            aws_encode(key.as_bytes(), true)
        );
        let canonical_query = canonical_query(query);
        let mut headers: Vec<(String, String)> = vec![
            ("host".into(), self.authority.clone()),
            ("x-amz-content-sha256".into(), payload_sha256.to_owned()),
            ("x-amz-date".into(), stamp.clone()),
        ];
        if let Some(checksum) = checksum {
            headers.push(("x-amz-checksum-sha256".into(), checksum.to_owned()));
        }
        let authorization = sign_request(
            &self.credential.access_key,
            &self.credential.secret_key,
            &self.region,
            &stamp,
            method,
            &path,
            &canonical_query,
            &headers,
            payload_sha256,
        );
        let mut url = format!("{}{}", self.endpoint, path);
        if !canonical_query.is_empty() {
            url.push('?');
            url.push_str(&canonical_query);
        }
        let mut builder = ureq::http::Request::builder().method(method).uri(&url);
        builder = builder.header("authorization", authorization);
        for (name, value) in &headers {
            if name == "host" {
                continue;
            }
            builder = builder.header(name.as_str(), value.as_str());
        }
        for (name, value) in extra_headers {
            builder = builder.header(*name, *value);
        }
        match body {
            Body::None => {
                let request = builder.body(()).context("building an S3 request")?;
                self.run(request)
            }
            Body::Bytes(bytes) => {
                let request = builder
                    .header("content-length", bytes.len().to_string())
                    .body(*bytes)
                    .context("building an S3 request")?;
                self.run(request)
            }
            Body::Range {
                file,
                offset,
                length,
            } => {
                let mut reader = RangeReader {
                    file,
                    offset: *offset,
                    remaining: *length,
                };
                let request = builder
                    .header("content-length", length.to_string())
                    .body(ureq::SendBody::from_reader(&mut reader))
                    .context("building an S3 request")?;
                self.run(request)
            }
        }
    }

    fn run<B: ureq::AsSendBody>(
        &self,
        request: ureq::http::Request<B>,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        self.agent
            .run(request)
            .map_err(|error| anyhow!("the S3 request {}", transport_kind(&error)))
    }
}

impl Transport for S3Transport<'_> {
    fn resume(&mut self, checkpoint: &mut Checkpoint) -> Result<bool> {
        let Some(intent) = checkpoint
            .manifest_intent()
            .context("reading the pinned S3 manifest intent")?
        else {
            return Ok(false);
        };
        match self
            .get_object(&self.manifest_key, MAX_MANIFEST_BYTES)
            .context("confirming the pinned S3 manifest")?
        {
            Some(bytes) if bytes == intent.bytes => {
                self.evidence = Some(intent.digest);
                Ok(true)
            }
            Some(_) => bail!(
                "the S3 destination holds a different manifest for this job; refusing to replace it"
            ),
            None => {
                self.put_manifest(&self.manifest_key, &intent.bytes)
                    .context("resending the pinned S3 manifest")?;
                let confirmed = self
                    .get_object(&self.manifest_key, MAX_MANIFEST_BYTES)
                    .context("confirming the resent S3 manifest")?;
                ensure!(
                    confirmed.as_deref() == Some(intent.bytes.as_slice()),
                    "the S3 destination does not hold the resent pinned manifest bytes"
                );
                self.evidence = Some(intent.digest);
                Ok(true)
            }
        }
    }

    fn upload_original(
        &mut self,
        file: File,
        digest: &str,
        size: u64,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
    ) -> Result<()> {
        self.upload_object(file, digest, size, chunk_bytes, checkpoint)
    }

    fn upload_receipt(
        &mut self,
        file: File,
        digest: &str,
        size: u64,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
    ) -> Result<()> {
        self.upload_object(file, digest, size, chunk_bytes, checkpoint)
    }

    fn commit(&mut self, binding: &DeliveryBinding<'_>, checkpoint: &mut Checkpoint) -> Result<()> {
        let header = binding.header;
        let receipt_key = format!("sha256:{}", header.receipt_sha256);
        let receipt_parts = self
            .objects
            .get(&receipt_key)
            .with_context(|| "the receipt was not uploaded before the manifest commit")?
            .clone();
        let mut files = Vec::with_capacity(binding.originals.len());
        for original in binding.originals {
            let key = format!("sha256:{}", original.sha256);
            let parts = self.objects.get(&key).with_context(|| {
                format!(
                    "original {} was not uploaded before the manifest commit",
                    original.name
                )
            })?;
            files.push(ManifestObject {
                custody: original.name.clone(),
                title: Some(original.title.clone()),
                bytes: original.bytes,
                sha256: original.sha256.clone(),
                parts: parts.clone(),
            });
        }
        let document = ManifestDocument {
            format: MANIFEST_FORMAT.into(),
            job: self.job,
            destination: header.destination.clone(),
            request_id: header.request_id.clone(),
            manifest_sha256: header.manifest_sha256.clone(),
            receipt_sha256: header.receipt_sha256.clone(),
            policy_id: header.policy_id.clone(),
            approver_key_sha256: header.approver_key_sha256.clone(),
            receipt: ManifestObject {
                custody: "receipt.json".into(),
                title: None,
                bytes: header.receipt_bytes,
                sha256: header.receipt_sha256.clone(),
                parts: receipt_parts,
            },
            files,
        };
        let bytes = serde_json::to_vec(&document).context("encoding the S3 delivery manifest")?;
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_MANIFEST_BYTES,
            "the S3 delivery manifest is empty or larger than {MAX_MANIFEST_BYTES} bytes"
        );
        let expected = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        // Pick the commit point up in either order: an identical manifest means a previous
        // attempt already committed this exact set, and a different one is a committed release
        // this attempt must never replace. The conditional PUT below repeats the check for a
        // concurrent writer; this read does not depend on the endpoint honoring it.
        match self
            .get_object(&self.manifest_key, MAX_MANIFEST_BYTES)
            .context("checking for an existing S3 manifest")?
        {
            Some(existing) if existing != bytes => bail!(
                "the S3 destination holds a different manifest for this job; refusing to replace it"
            ),
            Some(_) => {
                self.evidence = Some(expected);
                return Ok(());
            }
            None => {}
        }
        // The pinned intent is the exact artifact this attempt verified. A retry confirms or
        // resends it; it never renders a different manifest over committed parts.
        checkpoint
            .save_manifest(&expected, &bytes)
            .context("recording the exact S3 manifest intent")?;
        self.put_manifest(&self.manifest_key, &bytes)
            .context("committing the S3 delivery manifest")?;
        let confirmed = self
            .get_object(&self.manifest_key, MAX_MANIFEST_BYTES)
            .context("confirming the committed S3 manifest")?;
        ensure!(
            confirmed.as_deref() == Some(bytes.as_slice()),
            "the S3 destination does not hold the committed manifest bytes"
        );
        self.evidence = Some(expected);
        Ok(())
    }

    fn terminal_evidence(&self) -> &str {
        self.evidence
            .as_deref()
            .expect("the S3 transport committed before its evidence was read")
    }
}

/// One request body. A range reads the bound descriptor at its own offset with `pread`, so two
/// concurrent parts never share a file position.
enum Body<'a> {
    None,
    Bytes(&'a [u8]),
    Range {
        file: &'a File,
        offset: u64,
        length: u64,
    },
}

struct RangeReader<'a> {
    file: &'a File,
    offset: u64,
    remaining: u64,
}

impl Read for RangeReader<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 || buffer.is_empty() {
            return Ok(0);
        }
        let want = buffer.len().min(self.remaining as usize);
        let read = self.file.read_at(&mut buffer[..want], self.offset)?;
        if read == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the bound file ended before its declared size",
            ));
        }
        self.offset += read as u64;
        self.remaining -= read as u64;
        Ok(read)
    }
}

/// Hashes the whole file and each transport part in one pass. A zero-byte object still has one
/// planned part, so its manifest names the exact empty object that was stored.
fn hash_parts(file: &File, size: u64, part_bytes: u64) -> Result<(String, Vec<PartPlan>)> {
    ensure!(part_bytes > 0, "the transport part size must be positive");
    let count = if size == 0 {
        1
    } else {
        size.div_ceil(part_bytes)
    };
    ensure!(
        count <= MAX_PARTS as u64,
        "the object needs {count} transport parts, more than the {MAX_PARTS} this manifest can name"
    );
    let mut whole = Sha256::new();
    let mut plans = Vec::with_capacity(count as usize);
    let mut offset = 0u64;
    let mut buffer = vec![0u8; HASH_BUFFER.min(part_bytes).max(1) as usize];
    for number in 1..=count {
        let length = if size == 0 {
            0
        } else {
            part_bytes.min(size - offset)
        };
        let mut part = Sha256::new();
        let mut remaining = length;
        while remaining > 0 {
            let want = buffer.len().min(remaining as usize);
            let read = file.read_at(&mut buffer[..want], offset + (length - remaining))?;
            ensure!(read > 0, "a bound file changed while its parts were hashed");
            part.update(&buffer[..read]);
            whole.update(&buffer[..read]);
            remaining -= read as u64;
        }
        let digest = part.finalize();
        let sha256 = hex::encode(digest);
        plans.push(PartPlan {
            number: u32::try_from(number).context("the transport part number does not fit")?,
            offset,
            bytes: length,
            checksum: base64_encode(&digest),
            sha256,
        });
        offset += length;
    }
    ensure!(offset == size, "the transport parts do not cover the file");
    Ok((hex::encode(whole.finalize()), plans))
}

fn canonical_query(query: &[(&str, String)]) -> String {
    let mut parts: Vec<(String, String)> = query
        .iter()
        .map(|(name, value)| {
            (
                aws_encode(name.as_bytes(), false),
                aws_encode(value.as_bytes(), false),
            )
        })
        .collect();
    parts.sort();
    parts
        .into_iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join("&")
}

/// Percent-encodes everything except the AWS unreserved set. A path keeps its separators; query
/// names and values encode them.
fn aws_encode(bytes: &[u8], keep_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len());
    for &byte in bytes {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
            || (keep_slash && byte == b'/')
        {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

fn base64_encode(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let first = chunk[0] as u32;
        let second = chunk.get(1).copied().unwrap_or(0) as u32;
        let third = chunk.get(2).copied().unwrap_or(0) as u32;
        let value = (first << 16) | (second << 8) | third;
        out.push(ALPHABET[((value >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((value >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[((value >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[(value & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Builds the SigV4 `Authorization` value for one request. The canonical header list must be
/// exactly the headers sent; `host` is always signed.
#[allow(clippy::too_many_arguments)]
fn sign_request(
    access_key: &str,
    secret_key: &str,
    region: &str,
    amz_date: &str,
    method: &str,
    canonical_uri: &str,
    canonical_query: &str,
    headers: &[(String, String)],
    payload_sha256: &str,
) -> String {
    let mut headers = headers.to_vec();
    headers.sort_by(|left, right| left.0.cmp(&right.0));
    let mut canonical_headers = String::new();
    let mut signed_headers = Vec::with_capacity(headers.len());
    for (name, value) in &headers {
        canonical_headers.push_str(name);
        canonical_headers.push(':');
        canonical_headers.push_str(value.trim());
        canonical_headers.push('\n');
        signed_headers.push(name.clone());
    }
    let signed_headers = signed_headers.join(";");
    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );
    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/s3/aws4_request");
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let key = hmac_sha256(format!("AWS4{secret_key}").as_bytes(), date.as_bytes());
    let key = hmac_sha256(&key, region.as_bytes());
    let key = hmac_sha256(&key, b"s3");
    let key = hmac_sha256(&key, b"aws4_request");
    let signature = hex::encode(hmac_sha256(&key, string_to_sign.as_bytes()));
    format!(
        "AWS4-HMAC-SHA256 Credential={access_key}/{scope},SignedHeaders={signed_headers},Signature={signature}"
    )
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut block = [0u8; BLOCK];
    if key.len() > BLOCK {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    let mut outer = Sha256::new();
    let mut inner_pad = [0x36u8; BLOCK];
    let mut outer_pad = [0x5cu8; BLOCK];
    for index in 0..BLOCK {
        inner_pad[index] ^= block[index];
        outer_pad[index] ^= block[index];
    }
    inner.update(inner_pad);
    inner.update(data);
    outer.update(outer_pad);
    outer.update(inner.finalize());
    let digest = outer.finalize();
    let mut output = [0u8; 32];
    output.copy_from_slice(&digest);
    output
}

/// The UTC date and timestamp SigV4 requires, from the wall clock.
fn amz_time() -> Result<(String, String)> {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .context("the system clock is before the Unix epoch")?
        .as_secs();
    let (year, month, day, hour, minute, second) = utc_parts(seconds);
    Ok((
        format!("{year:04}{month:02}{day:02}"),
        format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z"),
    ))
}

fn utc_parts(seconds: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (seconds / 86_400) as i64;
    let remainder = seconds % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let day_of_era = z - era * 146_097;
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let mut year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_prime = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_prime + 2) / 5 + 1;
    let month = month_prime + if month_prime < 10 { 3 } else { -9 };
    if month <= 2 {
        year += 1;
    }
    (
        year,
        month as u32,
        day as u32,
        (remainder / 3_600) as u32,
        ((remainder % 3_600) / 60) as u32,
        (remainder % 60) as u32,
    )
}

fn header<'a>(response: &'a ureq::http::Response<ureq::Body>, name: &str) -> Option<&'a str> {
    response
        .headers()
        .get(name)
        .and_then(|value| value.to_str().ok())
}

fn read_bounded(
    response: &mut ureq::http::Response<ureq::Body>,
    limit: usize,
    what: &'static str,
) -> Result<Vec<u8>> {
    if let Some(length) = response
        .headers()
        .get("content-length")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<u64>().ok())
    {
        ensure!(
            length <= limit as u64,
            "{what} is larger than this client accepts"
        );
    }
    let mut body = Vec::new();
    response
        .body_mut()
        .as_reader()
        .take(limit as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|_| anyhow!("{what} could not be read"))?;
    ensure!(
        body.len() <= limit,
        "{what} is larger than this client accepts"
    );
    Ok(body)
}

fn error_document(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    if !text.contains("<Error>") {
        return None;
    }
    let code = xml_value(text, "Code").unwrap_or("error");
    let message = xml_value(text, "Message").unwrap_or("");
    Some(sanitize(&format!("{code}: {message}")))
}

fn status_error(what: &str, status: u16, body: &[u8]) -> anyhow::Error {
    match error_document(body) {
        Some(detail) => anyhow!("{what}: the S3 endpoint answered status {status} ({detail})"),
        None => anyhow!("{what}: the S3 endpoint answered status {status}"),
    }
}

fn xml_value<'a>(body: &'a str, name: &str) -> Option<&'a str> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&close)? + start;
    Some(body[start..end].trim())
}

fn sanitize(text: &str) -> String {
    text.chars()
        .filter(|character| !character.is_control())
        .take(256)
        .collect()
}

fn transient_status(status: u16) -> bool {
    matches!(status, 408 | 429) || (500..=599).contains(&status)
}

fn backoff(attempt: usize) {
    let millis = match attempt {
        0 => 50,
        1 => 150,
        _ => 400,
    };
    std::thread::sleep(Duration::from_millis(millis));
}

fn transport_kind(error: &ureq::Error) -> &'static str {
    match error {
        ureq::Error::Timeout(_) => "timed out",
        ureq::Error::HostNotFound => "could not resolve the S3 endpoint",
        ureq::Error::Protocol(_) | ureq::Error::Http(_) => "failed at the HTTP protocol layer",
        ureq::Error::Io(_) => "failed the network connection",
        _ => "failed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn bucket_and_prefix_validation() {
        assert!(S3Destination::parse("s3://releases/quarantine/job").is_ok());
        assert!(S3Destination::parse("s3://a-b-c/x-y_z~1").is_ok());
        for bad in [
            "s3://ab/prefix",
            "s3://releases",
            "s3://Releases/prefix",
            "s3://-releases/prefix",
            "s3://releases-/prefix",
            "s3://re.leases/prefix",
            "s3://releases/",
            "s3://releases//prefix",
            "s3://releases/../prefix",
            "s3://releases/./prefix",
            "s3://releases/prefix with space",
            "s3://releases/prefix\n",
            "https://releases/prefix",
            "oci://releases/prefix",
        ] {
            assert!(S3Destination::parse(bad).is_err(), "{bad} should not parse");
        }
        let destination = S3Destination::parse("s3://releases/a/b/").expect("destination");
        assert_eq!(destination.bucket, "releases");
        assert_eq!(destination.prefix, "a/b");
        assert_eq!(destination.base(), "s3://releases/a/b");
    }

    #[test]
    fn endpoint_and_region_validation() {
        assert!(endpoint_origin("https://s3.example.internal").is_ok());
        assert!(endpoint_origin("http://127.0.0.1:9000").is_ok());
        assert!(endpoint_origin("http://localhost:9000").is_ok());
        assert!(endpoint_origin("http://[::1]:9000").is_ok());
        assert!(endpoint_origin("https://s3.example.internal:443").is_ok());
        for bad in [
            "https://s3.example.internal/bucket",
            "https://s3.example.internal?x=1",
            "http://s3.example.internal",
            "ftp://s3.example.internal",
            "https://user@s3.example.internal",
            "https://s3.example.internal:notaport",
            "https://s3.example.internal:70000",
            "",
        ] {
            assert!(endpoint_origin(bad).is_err(), "{bad} should not parse");
        }
        assert_eq!(
            endpoint_origin("HTTPS://S3.Example.Internal").expect("endpoint"),
            (
                "https://s3.example.internal".to_owned(),
                "s3.example.internal".to_owned()
            )
        );
        assert!(validate_region("us-east-1").is_ok());
        assert!(validate_region("US-EAST-1").is_err());
        assert!(validate_region("").is_err());
    }

    #[test]
    fn hmac_matches_rfc_4231() {
        assert_eq!(
            hex::encode(hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex::encode(hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn sigv4_matches_the_published_aws_example() {
        let headers = vec![
            (
                "host".to_owned(),
                "examplebucket.s3.amazonaws.com".to_owned(),
            ),
            ("range".to_owned(), "bytes=0-9".to_owned()),
            ("x-amz-content-sha256".to_owned(), EMPTY_SHA256.to_owned()),
            ("x-amz-date".to_owned(), "20130524T000000Z".to_owned()),
        ];
        let authorization = sign_request(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "us-east-1",
            "20130524T000000Z",
            "GET",
            "/test.txt",
            "",
            &headers,
            EMPTY_SHA256,
        );
        assert_eq!(
            authorization,
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );
    }

    #[test]
    fn utc_parts_matches_known_timestamps() {
        assert_eq!(utc_parts(0), (1970, 1, 1, 0, 0, 0));
        assert_eq!(utc_parts(1_369_353_600), (2013, 5, 24, 0, 0, 0));
        assert_eq!(utc_parts(1_709_164_800), (2024, 2, 29, 0, 0, 0));
        assert_eq!(utc_parts(1_369_353_600 + 3_661), (2013, 5, 24, 1, 1, 1));
    }

    #[test]
    fn base64_and_part_plan_boundaries() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(
            base64_encode(&Sha256::digest(b"")),
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
        let mut file = tempfile::tempfile().expect("temp file");
        file.write_all(b"abcdef").expect("write");
        let (whole, parts) = hash_parts(&file, 6, 4).expect("parts");
        assert_eq!(whole, hex::encode(Sha256::digest(b"abcdef")));
        assert_eq!(parts.len(), 2);
        assert_eq!((parts[0].offset, parts[0].bytes), (0, 4));
        assert_eq!((parts[1].offset, parts[1].bytes), (4, 2));
        assert_eq!(parts[0].sha256, hex::encode(Sha256::digest(b"abcd")));
        assert_eq!(parts[1].sha256, hex::encode(Sha256::digest(b"ef")));
        let (whole, empty) = hash_parts(&file, 0, 4).expect("empty parts");
        assert_eq!(whole, EMPTY_SHA256);
        assert_eq!(empty.len(), 1);
        assert_eq!(empty[0].bytes, 0);
        assert_eq!(empty[0].sha256, EMPTY_SHA256);
        assert_eq!(
            empty[0].checksum,
            "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="
        );
    }

    #[test]
    fn manifest_json_shape_is_stable_and_complete() {
        let part = ManifestPart {
            number: 1,
            key: "releases/.pending/job-7/objects/aa/part-000001".into(),
            offset: 0,
            bytes: 4,
            sha256: "b".repeat(64),
        };
        let document = ManifestDocument {
            format: MANIFEST_FORMAT.into(),
            job: 7,
            destination: "s3://releases/prefix".into(),
            request_id: "c".repeat(64),
            manifest_sha256: "d".repeat(64),
            receipt_sha256: "e".repeat(64),
            policy_id: "policy".into(),
            approver_key_sha256: "f".repeat(64),
            receipt: ManifestObject {
                custody: "receipt.json".into(),
                title: None,
                bytes: 4,
                sha256: "e".repeat(64),
                parts: vec![part.clone()],
            },
            files: vec![ManifestObject {
                custody: "original/0000".into(),
                title: Some("notes.txt".into()),
                bytes: 4,
                sha256: "a".repeat(64),
                parts: vec![part],
            }],
        };
        let bytes = serde_json::to_vec(&document).expect("manifest");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(value["format"], MANIFEST_FORMAT);
        assert_eq!(value["job"], 7);
        assert_eq!(value["destination"], "s3://releases/prefix");
        assert_eq!(value["receipt"]["custody"], "receipt.json");
        assert!(value["receipt"].get("title").is_none());
        assert_eq!(value["files"][0]["custody"], "original/0000");
        assert_eq!(value["files"][0]["title"], "notes.txt");
        let part = &value["files"][0]["parts"][0];
        for field in ["number", "key", "offset", "bytes", "sha256"] {
            assert!(part.get(field).is_some(), "missing {field}");
        }
        assert_eq!(part["sha256"].as_str().expect("sha").len(), 64);
        let decoded: ManifestDocument = serde_json::from_slice(&bytes).expect("round trip");
        assert_eq!(
            decoded.files[0].parts[0].key,
            value["files"][0]["parts"][0]["key"]
        );
    }

    #[test]
    fn error_documents_are_parsed_and_sanitized() {
        let body = b"<Error><Code>InternalError</Code><Message>hold on\x07</Message></Error>";
        assert_eq!(
            error_document(body).as_deref(),
            Some("InternalError: hold on")
        );
        assert!(error_document(b"").is_none());
        assert!(
            status_error("reading", 500, body)
                .to_string()
                .contains("InternalError")
        );
    }
}
