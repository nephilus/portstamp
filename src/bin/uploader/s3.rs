//! The S3 delivery transport for one authorized release.
//!
//! A destination is `s3://bucket/key-prefix`; the endpoint, region and path-style addressing are
//! uploader configuration, because the policy-bound destination deliberately carries no host.
//! Every request is signed with SigV4 using the `access-key-id:secret-access-key` credential the
//! handoff carried in memory; the secret is overwritten when this transport is dropped and never
//! appears in a URL, an error or a stored file.
//!
//! One original (and the receipt) is one S3 object, written with S3's native multipart upload:
//! `CreateMultipartUpload` (`POST ?uploads`) returns an upload id, `UploadPart` writes each
//! provisional 128 MiB transport part two at a time with its own `x-amz-checksum-sha256`, and
//! `CompleteMultipartUpload` (`POST ?uploadId=...`) assembles the object from the ordered part
//! list. These are transport parts, never scanner chunks, and while the upload is in progress
//! there is no object at the key and no uploaded part is separately GET-able: the parts are
//! server-side session state, so a reader can neither see nor reassemble a partial delivery.
//!
//! Objects land at the deterministic, content-addressed key
//! `<prefix>/job-<id>/objects/sha256/<sha256>` (the receipt occupies the same namespace under
//! its own digest), so identical bytes are stored once and one authorization always names the
//! same keys. The commit is the small JSON object `<prefix>/job-<id>/manifest.json`, which lists
//! every final object key, its size and whole-object SHA-256, and is written **last**, with
//! `If-None-Match: *`, only after every original and the receipt completed and verified.
//!
//! Native S3 still has no atomic multi-object commit: an object that completed before the
//! manifest exists is readable at its key by anyone the bucket lets read it. This adapter does
//! not claim atomic visibility. A server-side copy into a publish namespace is not a usable way
//! out either, because `CopyObject` is limited to 5 GB, far below the originals this transport
//! carries. The delivery convention is therefore enforced downstream: consumers MUST treat the
//! manifest object as the commit point and MUST read only objects named by a committed manifest,
//! and the bucket policy MUST deny reads to everything else under the job prefix, including
//! listing-derived keys. The manifest declares `visibility: manifest-commit-only` so a consumer
//! can refuse a document that does not claim this convention. A job prefix with no manifest is
//! not a delivered release.
//!
//! A retry first reconciles a durable multipart session: `ListParts` (`GET ?uploadId=...`,
//! paged) reports what the endpoint already stored, and parts whose number and size match the
//! plan (and whose checksum matches when the endpoint reports one) are skipped; the whole-object
//! SHA-256 is bound in the manifest and verified separately on readback. An upload id the
//! endpoint no longer knows is treated as gone and a fresh session is created. A failed attempt
//! aborts its session before dropping its checkpoint, and a bucket lifecycle rule should abort
//! incomplete multipart uploads as the backstop for a session whose abort never reached the
//! endpoint.
//!
//! An ETag is an opaque server token; it is never compared with a SHA-256 and never becomes the
//! integrity evidence for a member. The SHA-256 values here bind the bytes jobd already
//! authorized; each part checksum response and the final manifest readback confirm what the
//! destination holds.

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
/// The manifest object's format tag. A consumer refuses a document it does not know. Version 2
/// names one completed object per original (and the receipt) instead of part lists.
pub const MANIFEST_FORMAT: &str = "portstamp-s3-delivery/2";
/// The visibility convention every consumer must enforce: objects are addressable by key only,
/// but the manifest is the commit point. The bucket policy must deny reads outside the set a
/// committed manifest names.
pub const MANIFEST_VISIBILITY: &str = "manifest-commit-only";
const MANIFEST_NAME: &str = "manifest.json";
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

const MAX_BUCKET_BYTES: usize = 63;
const MAX_PREFIX_BYTES: usize = 512;
const MAX_KEY_BYTES: usize = 1024;
const MAX_ENDPOINT_BYTES: usize = 2048;
const MAX_REGION_BYTES: usize = 64;
const MAX_ACCESS_KEY_BYTES: usize = 256;
const MAX_SECRET_BYTES: usize = 512;
const MAX_ERROR_BYTES: usize = 64 * 1024;
/// Create, ListParts and Complete bodies are XML and can carry one part per line. A maximally
/// paged ListParts response is far below this, and the same bound keeps a hostile or broken
/// endpoint from making this process assemble an unbounded body.
const MAX_XML_BYTES: usize = 4 * 1024 * 1024;
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
/// The most transport parts one object may plan. At the 128 MiB part limit this covers a 1 TiB
/// object, and it stays below S3's own 10,000-part ceiling; a larger object needs a different
/// delivery design, not a silently oversized upload.
const MAX_PARTS: usize = 8_000;
const CONCURRENT_PARTS: usize = 2;
const MAX_REQUEST_ATTEMPTS: usize = 4;
const HASH_BUFFER: u64 = 1024 * 1024;
/// The part numbers one ListParts page asks for. This is S3's default and maximum.
const LIST_PAGE_PARTS: u32 = 1000;
/// A real endpoint pages 1,000 parts at a time, so even the maximum plan needs eight pages. The
/// larger bound tolerates a test endpoint that returns smaller pages while still refusing a
/// response that never finishes.
const MAX_LIST_PAGES: usize = 128;
const MAX_UPLOAD_ID_BYTES: usize = 2048;

/// The parsed destination: exactly one bucket and one validated key prefix.
pub struct S3Destination {
    pub bucket: String,
    pub prefix: String,
}

impl S3Destination {
    pub fn parse(text: &str) -> Result<Self> {
        portstamp::preflight::validate_destination_syntax(text)?;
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

/// One completed object, as the manifest records it. `key` is the bucket-relative final key;
/// there is exactly one per original (and one for the receipt), never a part list.
#[derive(Serialize, Deserialize)]
pub struct ManifestObject {
    pub custody: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub key: String,
    pub bytes: u64,
    pub sha256: String,
}

/// The commit object. It is written last; its presence is what makes the completed objects a
/// delivered release. Every field is deterministic for one authorization.
#[derive(Serialize, Deserialize)]
pub struct ManifestDocument {
    pub format: String,
    pub visibility: String,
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

/// One multipart session this attempt owns. `parts` maps a part number to the endpoint's ETag;
/// the ETags are held in memory only and recovered from ListParts after a restart.
struct MultipartUpload {
    key: String,
    uri: String,
    upload_id: String,
    part_bytes: u64,
    parts: BTreeMap<u32, String>,
}

impl MultipartUpload {
    fn progress(&self) -> S3Progress {
        S3Progress {
            key: self.uri.clone(),
            upload_id: self.upload_id.clone(),
            part_bytes: self.part_bytes,
            done: self.parts.keys().copied().collect(),
        }
    }
}

/// One part ListParts reported. The checksum is optional because not every implementation
/// returns part checksums; when it is absent, the part number and stored size are the
/// reconciliation criterion.
struct ListedPart {
    number: u32,
    bytes: u64,
    etag: String,
    checksum: Option<String>,
}

struct ListPage {
    parts: Vec<ListedPart>,
    truncated: bool,
    next_marker: Option<u32>,
}

enum ListOutcome {
    /// The endpoint does not know this upload id any more.
    Gone,
    Parts(Vec<ListedPart>),
}

pub struct S3Transport<'a> {
    agent: ureq::Agent,
    endpoint: String,
    authority: String,
    region: String,
    credential: Credential,
    destination: S3Destination,
    job: i64,
    manifest_key: String,
    guard: Guard<'a>,
    objects: BTreeMap<String, String>,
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
        let manifest_key = format!("{}/job-{job}/{MANIFEST_NAME}", destination.prefix);
        Ok(Self {
            agent,
            endpoint,
            authority,
            region: config.s3_region.clone(),
            credential,
            destination,
            job,
            manifest_key,
            guard,
            objects: BTreeMap::new(),
            evidence: None,
        })
    }

    /// The one deterministic, content-addressed key for an object's bytes.
    fn object_key(&self, sha256: &str) -> String {
        format!(
            "{}/job-{}/objects/sha256/{sha256}",
            self.destination.prefix, self.job
        )
    }

    fn object_uri(&self, sha256: &str) -> String {
        format!(
            "{S3_SCHEME}{}/{}",
            self.destination.bucket,
            self.object_key(sha256)
        )
    }

    fn key_from_uri(&self, uri: &str) -> Result<String> {
        let base = self.destination.base();
        let suffix = uri
            .strip_prefix(&base)
            .and_then(|rest| rest.strip_prefix('/'))
            .context("a checkpointed S3 upload location is outside the bound destination")?;
        ensure!(
            !suffix.is_empty(),
            "a checkpointed S3 upload location names no object"
        );
        // The base already carries the key prefix; the bucket-relative key is that prefix plus
        // the suffix the checkpoint recorded.
        Ok(format!("{}/{suffix}", self.destination.prefix))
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
        // Identical bytes already completed in this attempt are one object, not a second upload.
        if self.objects.contains_key(digest) {
            return Ok(());
        }

        // One pass binds the whole-file SHA-256 and every part checksum. Nothing can leave the
        // host until the file matches the digest jobd authorized and the plan is durable.
        let (observed, plans) = hash_parts(&file, size, chunk_bytes)?;
        ensure!(
            observed == sha256,
            "a bound file does not match the authorized digest"
        );
        ensure!(
            plans.len() <= MAX_PARTS,
            "the object needs {} transport parts, more than the {MAX_PARTS} this transport supports",
            plans.len()
        );

        let key = self.object_key(sha256);
        let uri = self.object_uri(sha256);
        let mut upload = match checkpoint.s3(digest) {
            Some(progress) if progress.key == uri && progress.part_bytes == chunk_bytes => {
                match self
                    .list_parts(&key, &progress.upload_id)
                    .context("reconciling the S3 multipart upload")?
                {
                    ListOutcome::Gone => None,
                    ListOutcome::Parts(listed) => Some(self.reconcile(progress, listed, &plans)?),
                }
            }
            Some(progress) => {
                // A changed key or part size cannot reuse the old session. Release it before the
                // stale record is dropped so it does not sit in the bucket as an orphan; if the
                // abort cannot be confirmed, fail and keep the record for a later attempt.
                let stale_key = self
                    .key_from_uri(&progress.key)
                    .context("an unusable S3 upload checkpoint is outside the bound destination")?;
                self.abort_multipart(&stale_key, &progress.upload_id)
                    .context("releasing an unusable S3 multipart upload before starting over")?;
                checkpoint
                    .clear_s3(digest)
                    .context("dropping an unusable S3 upload checkpoint")?;
                None
            }
            None => None,
        };

        let mut upload = match upload.take() {
            Some(upload) => {
                checkpoint
                    .save_s3(digest, &upload.progress())
                    .context("recording the reconciled S3 multipart upload")?;
                upload
            }
            None => self.start_upload(&key, &uri, digest, chunk_bytes, checkpoint)?,
        };

        match self.fill_and_complete(&file, &plans, &mut upload, digest, checkpoint) {
            Ok(()) => {
                self.objects.insert(digest.to_owned(), upload.key.clone());
                // The session record stays until jobd acknowledges the terminal result or the
                // checkpoint expires; `delivered` removes it. It cannot be resumed once the
                // upload is complete, which the next attempt discovers through ListParts.
                Ok(())
            }
            Err(error) => Err(self.abandon(&upload, digest, checkpoint, error)),
        }
    }

    /// Creates a new multipart session and records its upload id durably before a part can be
    /// sent. If the record cannot be saved, the session is aborted rather than leaked.
    fn start_upload(
        &self,
        key: &str,
        uri: &str,
        digest: &str,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
    ) -> Result<MultipartUpload> {
        let upload_id = self.create_multipart(key)?;
        let upload = MultipartUpload {
            key: key.to_owned(),
            uri: uri.to_owned(),
            upload_id,
            part_bytes: chunk_bytes,
            parts: BTreeMap::new(),
        };
        if let Err(error) = checkpoint.save_s3(digest, &upload.progress()) {
            return match self.abort_multipart(&upload.key, &upload.upload_id) {
                Ok(()) => Err(error.context("recording the S3 multipart upload intent")),
                Err(abort) => Err(error.context(format!(
                    "recording the S3 multipart upload intent failed and releasing the session \
                     also failed: {abort}"
                ))),
            };
        }
        Ok(upload)
    }

    /// Keeps only the listed parts that the plan still covers and that the endpoint reports at
    /// the planned size, and at the planned checksum when it reports one.
    fn reconcile(
        &self,
        progress: S3Progress,
        listed: Vec<ListedPart>,
        plans: &[PartPlan],
    ) -> Result<MultipartUpload> {
        let key = self.key_from_uri(&progress.key)?;
        let mut parts = BTreeMap::new();
        for part in listed {
            let Some(index) = usize::try_from(part.number)
                .ok()
                .and_then(|number| number.checked_sub(1))
            else {
                continue;
            };
            let Some(plan) = plans.get(index) else {
                continue;
            };
            if plan.number != part.number || part.bytes != plan.bytes {
                continue;
            }
            if let Some(checksum) = part.checksum.as_deref()
                && checksum != plan.checksum
            {
                continue;
            }
            parts.insert(part.number, part.etag);
        }
        Ok(MultipartUpload {
            key,
            uri: progress.key,
            upload_id: progress.upload_id,
            part_bytes: progress.part_bytes,
            parts,
        })
    }

    fn fill_and_complete(
        &self,
        file: &File,
        plans: &[PartPlan],
        upload: &mut MultipartUpload,
        digest: &str,
        checkpoint: &mut Checkpoint,
    ) -> Result<()> {
        let missing: Vec<usize> = plans
            .iter()
            .enumerate()
            .filter_map(|(index, plan)| (!upload.parts.contains_key(&plan.number)).then_some(index))
            .collect();
        if !missing.is_empty() {
            self.upload_missing(file, plans, &missing, upload, digest, checkpoint)?;
        }
        for plan in plans {
            ensure!(
                upload.parts.contains_key(&plan.number),
                "the S3 multipart upload is missing transport part {}",
                plan.number
            );
        }
        self.complete_multipart(&upload.key, &upload.upload_id, &upload.parts, plans)
    }

    /// Uploads the missing parts two at a time. Each worker guards the capability before every
    /// request and writes its part ETag to the channel; this thread records that progress
    /// durably as it arrives, so a crash resumes from the endpoint's own ListParts view.
    fn upload_missing(
        &self,
        file: &File,
        plans: &[PartPlan],
        missing: &[usize],
        upload: &mut MultipartUpload,
        digest: &str,
        checkpoint: &mut Checkpoint,
    ) -> Result<()> {
        let (sender, receiver) = mpsc::channel();
        let next = AtomicUsize::new(0);
        let stop = AtomicBool::new(false);
        // Own the session identity so the receiver loop can record progress through `upload`
        // while the part workers only borrow these two strings.
        let key = upload.key.clone();
        let upload_id = upload.upload_id.clone();
        let mut failure: Option<anyhow::Error> = None;
        std::thread::scope(|scope| {
            let workers = missing.len().min(CONCURRENT_PARTS);
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let sender = sender.clone();
                let next = &next;
                let stop = &stop;
                let key = key.as_str();
                let upload_id = upload_id.as_str();
                handles.push(scope.spawn(move || {
                    while !stop.load(Ordering::SeqCst) {
                        let index = next.fetch_add(1, Ordering::SeqCst);
                        let Some(&plan_index) = missing.get(index) else {
                            break;
                        };
                        let plan = &plans[plan_index];
                        match self.upload_part(key, upload_id, plan, file) {
                            Ok(etag) => {
                                if sender.send(Ok((plan.number, etag))).is_err() {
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
                    Ok((number, etag)) => {
                        upload.parts.insert(number, etag);
                        if failure.is_none()
                            && let Err(error) = checkpoint.save_s3(digest, &upload.progress())
                        {
                            failure = Some(error.context("recording S3 part progress"));
                            stop.store(true, Ordering::SeqCst);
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

    fn upload_part(
        &self,
        key: &str,
        upload_id: &str,
        plan: &PartPlan,
        file: &File,
    ) -> Result<String> {
        let body = Body::Range {
            file,
            offset: plan.offset,
            length: plan.bytes,
        };
        let query = [
            ("partNumber", plan.number.to_string()),
            ("uploadId", upload_id.to_owned()),
        ];
        let mut response = self.request(
            "PUT",
            key,
            &query,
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
        Ok(etag)
    }

    fn create_multipart(&self, key: &str) -> Result<String> {
        let query = [("uploads", String::new())];
        let mut response =
            self.request("POST", key, &query, None, EMPTY_SHA256, &Body::None, &[])?;
        let status = response.status().as_u16();
        let body = read_bounded(&mut response, MAX_XML_BYTES, "the S3 multipart response")?;
        if status != 200 {
            return Err(status_error(
                "starting an S3 multipart upload",
                status,
                &body,
            ));
        }
        if let Some(error) = error_document(&body) {
            bail!("starting an S3 multipart upload failed inside HTTP 200: {error}");
        }
        let text =
            std::str::from_utf8(&body).context("the S3 multipart response is not UTF-8 text")?;
        let upload_id = xml_value(text, "UploadId")
            .context("the S3 endpoint returned no multipart upload id")?;
        validate_upload_id(&upload_id)?;
        Ok(upload_id)
    }

    fn list_parts(&self, key: &str, upload_id: &str) -> Result<ListOutcome> {
        let mut listed = Vec::new();
        let mut marker = 0u32;
        let mut last = 0u32;
        for _ in 0..MAX_LIST_PAGES {
            let query = [
                ("uploadId", upload_id.to_owned()),
                ("max-parts", LIST_PAGE_PARTS.to_string()),
                ("part-number-marker", marker.to_string()),
            ];
            let mut response =
                self.request("GET", key, &query, None, EMPTY_SHA256, &Body::None, &[])?;
            let status = response.status().as_u16();
            let body = read_bounded(&mut response, MAX_XML_BYTES, "the S3 ListParts response")?;
            if status == 404 && error_code(&body).as_deref() == Some("NoSuchUpload") {
                return Ok(ListOutcome::Gone);
            }
            if status != 200 {
                return Err(status_error("listing S3 transport parts", status, &body));
            }
            if let Some(error) = error_document(&body) {
                bail!("listing S3 transport parts failed inside HTTP 200: {error}");
            }
            let page = parse_list_parts(&body, upload_id, key)?;
            for part in page.parts {
                ensure!(
                    part.number > last,
                    "the S3 endpoint listed transport parts out of order"
                );
                last = part.number;
                listed.push(part);
            }
            ensure!(
                listed.len() <= MAX_PARTS + LIST_PAGE_PARTS as usize,
                "the S3 endpoint listed more transport parts than the plan can hold"
            );
            if !page.truncated {
                return Ok(ListOutcome::Parts(listed));
            }
            let next = page
                .next_marker
                .context("the S3 endpoint truncated ListParts without a next marker")?;
            ensure!(next > marker, "the S3 ListParts marker did not advance");
            marker = next;
        }
        bail!("the S3 endpoint kept paging ListParts beyond {MAX_LIST_PAGES} pages")
    }

    fn complete_multipart(
        &self,
        key: &str,
        upload_id: &str,
        parts: &BTreeMap<u32, String>,
        plans: &[PartPlan],
    ) -> Result<()> {
        let body = complete_document(parts, plans)?;
        let digest = hex::encode(Sha256::digest(&body));
        let query = [("uploadId", upload_id.to_owned())];
        let mut response =
            self.request("POST", key, &query, None, &digest, &Body::Bytes(&body), &[])?;
        let status = response.status().as_u16();
        let response_body =
            read_bounded(&mut response, MAX_XML_BYTES, "the S3 multipart completion")?;
        if status != 200 {
            return Err(status_error(
                "completing an S3 multipart upload",
                status,
                &response_body,
            ));
        }
        if let Some(error) = error_document(&response_body) {
            bail!("the S3 multipart completion failed inside HTTP 200: {error}");
        }
        let text = std::str::from_utf8(&response_body)
            .context("the S3 completion response is not UTF-8 text")?;
        ensure!(
            text.contains("<CompleteMultipartUploadResult"),
            "the S3 endpoint returned no multipart completion result"
        );
        if let Some(returned) = xml_value(text, "Key") {
            ensure!(
                returned == key,
                "the S3 completion names a different object key"
            );
        }
        Ok(())
    }

    /// Aborts one multipart session. A session the endpoint no longer knows is already gone, so
    /// that is success; anything else is reported for the caller to keep its checkpoint.
    fn abort_multipart(&self, key: &str, upload_id: &str) -> Result<()> {
        let query = [("uploadId", upload_id.to_owned())];
        let mut response =
            self.request("DELETE", key, &query, None, EMPTY_SHA256, &Body::None, &[])?;
        let status = response.status().as_u16();
        let body = read_bounded(&mut response, MAX_ERROR_BYTES, "the S3 abort response")?;
        if status == 404 && error_code(&body).as_deref() == Some("NoSuchUpload") {
            return Ok(());
        }
        if status != 200 && status != 204 {
            return Err(status_error(
                "aborting an S3 multipart upload",
                status,
                &body,
            ));
        }
        if let Some(error) = error_document(&body) {
            bail!("the S3 multipart abort failed inside HTTP 200: {error}");
        }
        Ok(())
    }

    /// Releases a failed session and drops its checkpoint only once the endpoint confirmed the
    /// session is gone. If the abort itself fails, the checkpoint is kept so a later attempt can
    /// reconcile the session instead of forgetting it.
    fn abandon(
        &self,
        upload: &MultipartUpload,
        digest: &str,
        checkpoint: &mut Checkpoint,
        error: anyhow::Error,
    ) -> anyhow::Error {
        match self.abort_multipart(&upload.key, &upload.upload_id) {
            Ok(()) => match checkpoint.clear_s3(digest) {
                Ok(()) => error,
                Err(clear) => error.context(format!(
                    "the abandoned S3 upload state could not be cleared: {clear}"
                )),
            },
            Err(abort) => error.context(format!(
                "releasing the abandoned S3 multipart upload failed: {abort}"
            )),
        }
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
        // Send the host header we signed. ureq would otherwise derive it from the URI and omit
        // an explicit scheme-default port (for example `:443`), which would make the signed
        // canonical request disagree with the wire request.
        for (name, value) in &headers {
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

impl S3Transport<'_> {
    /// A signed, read-only probe: `ListObjectsV2` on the destination prefix, falling back to
    /// `HeadBucket` when listing is denied. Never CreateMultipartUpload, UploadPart or PutObject.
    fn preflight_probe(&self) -> Result<(&'static str, u16)> {
        let prefix = if self.destination.prefix.is_empty() {
            String::new()
        } else {
            format!("{}/", self.destination.prefix)
        };
        let query = [
            ("list-type", "2".to_owned()),
            ("prefix", prefix),
            ("max-keys", "1".to_owned()),
        ];
        let response = self.request("GET", "", &query, None, EMPTY_SHA256, &Body::None, &[])?;
        let status = response.status().as_u16();
        if status == 200 {
            return Ok(("list_objects_v2", 200));
        }
        let response = self.request("HEAD", "", &[], None, EMPTY_SHA256, &Body::None, &[])?;
        let head = response.status().as_u16();
        if head == 200 {
            return Ok(("head_bucket", 200));
        }
        bail!(
            "S3 preflight failed: ListObjectsV2 answered status {status} and HeadBucket answered status {head}"
        )
    }
}

/// The S3 preflight: construct the transport with the profile credential (the endpoint and region
/// are uploader configuration) and run the signed read-only probe. The credential's signature
/// being accepted is the evidence.
pub fn preflight(text: &str, credential: &str, config: &Config) -> Result<serde_json::Value> {
    let guard = || Ok(());
    let transport = S3Transport::connect(text, 1, credential, config, &guard)?;
    let (check, status) = transport.preflight_probe()?;
    Ok(serde_json::json!({
        "scheme": "s3",
        "destination": text,
        "check": check,
        "status": status,
    }))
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
        let receipt_digest = format!("sha256:{}", header.receipt_sha256);
        let receipt_key = self
            .objects
            .get(&receipt_digest)
            .with_context(|| "the receipt was not uploaded before the manifest commit")?
            .clone();
        let mut files = Vec::with_capacity(binding.originals.len());
        for original in binding.originals {
            let digest = format!("sha256:{}", original.sha256);
            let key = self.objects.get(&digest).with_context(|| {
                format!(
                    "original {} was not uploaded before the manifest commit",
                    original.name
                )
            })?;
            files.push(ManifestObject {
                custody: original.name.clone(),
                title: Some(original.title.clone()),
                key: key.clone(),
                bytes: original.bytes,
                sha256: original.sha256.clone(),
            });
        }
        let document = ManifestDocument {
            format: MANIFEST_FORMAT.into(),
            visibility: MANIFEST_VISIBILITY.into(),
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
                key: receipt_key,
                bytes: header.receipt_bytes,
                sha256: header.receipt_sha256.clone(),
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
        // resends it; it never renders a different manifest over an existing commit.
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
/// planned part, so it completes as the exact empty object that was authorized.
fn hash_parts(file: &File, size: u64, part_bytes: u64) -> Result<(String, Vec<PartPlan>)> {
    ensure!(part_bytes > 0, "the transport part size must be positive");
    let count = if size == 0 {
        1
    } else {
        size.div_ceil(part_bytes)
    };
    ensure!(
        count <= MAX_PARTS as u64,
        "the object needs {count} transport parts, more than the {MAX_PARTS} this transport supports"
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

/// Builds the CompleteMultipartUpload document from the ordered plan. Every planned part must
/// have an ETag; an ETag is only ever used to select the uploaded part, never as a digest.
fn complete_document(parts: &BTreeMap<u32, String>, plans: &[PartPlan]) -> Result<Vec<u8>> {
    let mut xml = String::from("<CompleteMultipartUpload>");
    for plan in plans {
        let etag = parts.get(&plan.number).with_context(|| {
            format!(
                "the S3 multipart upload has no ETag for transport part {}",
                plan.number
            )
        })?;
        xml.push_str("<Part><PartNumber>");
        xml.push_str(&plan.number.to_string());
        xml.push_str("</PartNumber><ETag>");
        xml.push_str(&xml_escape(etag));
        xml.push_str("</ETag></Part>");
    }
    xml.push_str("</CompleteMultipartUpload>");
    ensure!(
        xml.len() <= MAX_XML_BYTES,
        "the S3 multipart completion document exceeds {MAX_XML_BYTES} bytes"
    );
    Ok(xml.into_bytes())
}

fn parse_list_parts(body: &[u8], upload_id: &str, key: &str) -> Result<ListPage> {
    let text = std::str::from_utf8(body).context("the S3 ListParts response is not UTF-8 text")?;
    if let Some(returned) = xml_value(text, "UploadId") {
        ensure!(
            returned == upload_id,
            "the S3 ListParts response names a different upload"
        );
    }
    if let Some(returned) = xml_value(text, "Key") {
        ensure!(
            returned == key,
            "the S3 ListParts response names a different object"
        );
    }
    let mut parts = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find("<Part>") {
        let after = &rest[start + "<Part>".len()..];
        let end = after
            .find("</Part>")
            .context("the S3 ListParts response has an unterminated part")?;
        let block = &after[..end];
        let number = xml_value(block, "PartNumber")
            .context("a listed S3 transport part has no number")?
            .parse::<u32>()
            .context("a listed S3 transport part number is not a number")?;
        let bytes = xml_value(block, "Size")
            .context("a listed S3 transport part has no size")?
            .parse::<u64>()
            .context("a listed S3 transport part size is not a number")?;
        let etag = xml_value(block, "ETag").context("a listed S3 transport part has no ETag")?;
        ensure!(
            !etag.is_empty(),
            "a listed S3 transport part has an empty ETag"
        );
        // Some endpoints emit an empty checksum element rather than omitting it; that is the
        // same as no checksum, and the part number and size still decide whether to skip.
        let checksum = xml_value(block, "ChecksumSHA256").filter(|value| !value.is_empty());
        parts.push(ListedPart {
            number,
            bytes,
            etag,
            checksum,
        });
        rest = &after[end + "</Part>".len()..];
    }
    let truncated =
        xml_value(text, "IsTruncated").is_some_and(|value| value.eq_ignore_ascii_case("true"));
    let next_marker = xml_value(text, "NextPartNumberMarker")
        .map(|value| {
            value
                .parse::<u32>()
                .context("the S3 ListParts next marker is not a number")
        })
        .transpose()?;
    Ok(ListPage {
        parts,
        truncated,
        next_marker,
    })
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(character),
        }
    }
    out
}

fn validate_upload_id(upload_id: &str) -> Result<()> {
    ensure!(
        !upload_id.is_empty()
            && upload_id.len() <= MAX_UPLOAD_ID_BYTES
            && upload_id.bytes().all(|byte| byte.is_ascii_graphic()),
        "the S3 endpoint returned an unusable multipart upload id"
    );
    Ok(())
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
    if !has_error_element(text) {
        return None;
    }
    let code = xml_value(text, "Code").unwrap_or_else(|| "error".to_owned());
    let message = xml_value(text, "Message").unwrap_or_default();
    Some(sanitize(&format!("{code}: {message}")))
}

fn error_code(body: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(body).ok()?;
    if !has_error_element(text) {
        return None;
    }
    xml_value(text, "Code")
}

/// An S3 error element may carry attributes (`<Error xmlns="...">`), which a literal `<Error>`
/// search would miss. A success document never contains an `Error` element.
fn has_error_element(text: &str) -> bool {
    text.match_indices("<Error").any(|(index, _)| {
        let rest = &text[index + "<Error".len()..];
        rest.chars()
            .next()
            .is_some_and(|character| character == '>' || character.is_ascii_whitespace())
    })
}

fn status_error(what: &str, status: u16, body: &[u8]) -> anyhow::Error {
    match error_document(body) {
        Some(detail) => anyhow!("{what}: the S3 endpoint answered status {status} ({detail})"),
        None => anyhow!("{what}: the S3 endpoint answered status {status}"),
    }
}

/// Extracts one element's text and decodes the XML entities a server may use inside it. ETags
/// are the practical case: many endpoints write their quotes as `&quot;`, and the decoded token
/// is what CompleteMultipartUpload must echo back.
fn xml_value(body: &str, name: &str) -> Option<String> {
    let open = format!("<{name}>");
    let close = format!("</{name}>");
    let start = body.find(&open)? + open.len();
    let end = body[start..].find(&close)? + start;
    Some(xml_unescape(body[start..end].trim()))
}

fn xml_unescape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(index) = rest.find('&') {
        out.push_str(&rest[..index]);
        let entity = &rest[index..];
        let named = [
            ("&amp;", '&'),
            ("&lt;", '<'),
            ("&gt;", '>'),
            ("&quot;", '"'),
            ("&apos;", '\''),
        ]
        .iter()
        .find_map(|(name, character)| entity.strip_prefix(name).map(|tail| (*character, tail)));
        if let Some((character, tail)) = named {
            out.push(character);
            rest = tail;
            continue;
        }
        // A numeric character reference like &#34; for a quote: S3 implementations may emit
        // these for an ETag inside a ListParts response, and keeping them literally would
        // double-escape the value when it is echoed into a CompleteMultipartUpload document.
        if let Some(rest_entity) = entity.strip_prefix("&#") {
            let (digits, semicolon) = match rest_entity.find(';') {
                Some(end) => (&rest_entity[..end], &rest_entity[end + 1..]),
                None => {
                    out.push('&');
                    rest = &entity[1..];
                    continue;
                }
            };
            let code = if let Some(hex) = digits
                .strip_prefix('x')
                .or_else(|| digits.strip_prefix('X'))
            {
                u32::from_str_radix(hex, 16).ok()
            } else {
                digits.parse::<u32>().ok()
            };
            match code.and_then(char::from_u32) {
                Some(character) => {
                    out.push(character);
                    rest = semicolon;
                }
                // An undecodable reference is kept literally, never guessed at.
                None => {
                    out.push('&');
                    rest = &entity[1..];
                }
            }
            continue;
        }
        // An entity this parser does not know is kept literally, never guessed at.
        out.push('&');
        rest = &entity[1..];
    }
    out.push_str(rest);
    out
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
        let document = ManifestDocument {
            format: MANIFEST_FORMAT.into(),
            visibility: MANIFEST_VISIBILITY.into(),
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
                key: "prefix/job-7/objects/sha256/ee".into(),
                bytes: 4,
                sha256: "e".repeat(64),
            },
            files: vec![ManifestObject {
                custody: "original/0000".into(),
                title: Some("notes.txt".into()),
                key: "prefix/job-7/objects/sha256/aa".into(),
                bytes: 4,
                sha256: "a".repeat(64),
            }],
        };
        let bytes = serde_json::to_vec(&document).expect("manifest");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(value["format"], MANIFEST_FORMAT);
        assert_eq!(value["visibility"], MANIFEST_VISIBILITY);
        assert_eq!(value["job"], 7);
        assert_eq!(value["destination"], "s3://releases/prefix");
        assert_eq!(value["receipt"]["custody"], "receipt.json");
        assert!(value["receipt"].get("title").is_none());
        assert_eq!(value["files"][0]["custody"], "original/0000");
        assert_eq!(value["files"][0]["title"], "notes.txt");
        for entry in [&value["receipt"], &value["files"][0]] {
            assert!(entry.get("parts").is_none(), "the schema has no part lists");
            assert!(entry.get("key").is_some());
            assert_eq!(entry["sha256"].as_str().expect("sha").len(), 64);
        }
        let decoded: ManifestDocument = serde_json::from_slice(&bytes).expect("round trip");
        assert_eq!(decoded.files[0].key, value["files"][0]["key"]);
    }

    #[test]
    fn list_parts_parses_pages_checksums_and_markers() {
        let body = br#"<?xml version="1.0" encoding="UTF-8"?>
<ListPartsResult>
  <Bucket>bucket</Bucket>
  <Key>prefix/job-7/objects/sha256/aa</Key>
  <UploadId>upload-1</UploadId>
  <PartNumberMarker>0</PartNumberMarker>
  <NextPartNumberMarker>2</NextPartNumberMarker>
  <MaxParts>2</MaxParts>
  <IsTruncated>true</IsTruncated>
  <Part>
    <PartNumber>1</PartNumber>
    <ETag>&quot;etag-1&quot;</ETag>
    <Size>65536</Size>
    <ChecksumSHA256>checksum-1</ChecksumSHA256>
  </Part>
  <Part>
    <PartNumber>2</PartNumber>
    <ETag>&#34;etag-2&#34;</ETag>
    <Size>1</Size>
  </Part>
</ListPartsResult>"#;
        let page =
            parse_list_parts(body, "upload-1", "prefix/job-7/objects/sha256/aa").expect("page");
        assert!(page.truncated);
        assert_eq!(page.next_marker, Some(2));
        assert_eq!(page.parts.len(), 2);
        assert_eq!(page.parts[0].number, 1);
        assert_eq!(page.parts[0].bytes, 65536);
        assert_eq!(page.parts[0].etag, "\"etag-1\"");
        // A numeric character reference must decode like a named one: an endpoint that emits
        // &#34; for a quoted ETag must resume, not send a double-escaped tag to Complete.
        assert_eq!(page.parts[1].etag, "\"etag-2\"");
        assert_eq!(page.parts[0].checksum.as_deref(), Some("checksum-1"));
        assert_eq!(page.parts[1].number, 2);
        assert!(page.parts[1].checksum.is_none());
        assert!(parse_list_parts(body, "upload-2", "prefix/job-7/objects/sha256/aa").is_err());
        assert!(parse_list_parts(body, "upload-1", "prefix/job-7/objects/sha256/bb").is_err());
        assert!(parse_list_parts(b"<ListPartsResult><Part><PartNumber>1", "u", "k").is_err());
    }

    #[test]
    fn xml_unescape_decodes_numeric_references() {
        assert_eq!(xml_unescape("&#34;tag&#34;"), "\"tag\"");
        assert_eq!(xml_unescape("&#x22;tag&#x22;"), "\"tag\"");
        assert_eq!(xml_unescape("a&amp;b"), "a&b");
        // Unknown or malformed references stay literal, never guessed at.
        assert_eq!(xml_unescape("&#zz;"), "&#zz;");
        assert_eq!(xml_unescape("&#"), "&#");
    }

    #[test]
    fn complete_document_is_ordered_and_escaped() {
        let mut parts = BTreeMap::new();
        parts.insert(2, "etag-2".to_owned());
        parts.insert(1, "a&b".to_owned());
        let plans = vec![
            PartPlan {
                number: 1,
                offset: 0,
                bytes: 1,
                sha256: "a".repeat(64),
                checksum: "x".into(),
            },
            PartPlan {
                number: 2,
                offset: 1,
                bytes: 1,
                sha256: "b".repeat(64),
                checksum: "y".into(),
            },
        ];
        let document = complete_document(&parts, &plans).expect("document");
        let text = std::str::from_utf8(&document).expect("utf8");
        assert_eq!(
            text,
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>a&amp;b</ETag></Part><Part><PartNumber>2</PartNumber><ETag>etag-2</ETag></Part></CompleteMultipartUpload>"
        );
        parts.remove(&1);
        assert!(complete_document(&parts, &plans).is_err());
    }

    #[test]
    fn xml_entities_are_decoded_once() {
        assert_eq!(xml_unescape("&quot;etag&quot;"), "\"etag\"");
        assert_eq!(xml_unescape("a&amp;b"), "a&b");
        assert_eq!(xml_unescape("&lt;x&gt;"), "<x>");
        assert_eq!(xml_unescape("&apos;x&apos;"), "'x'");
        // A doubly encoded entity decodes exactly one layer and is never guessed at further.
        assert_eq!(xml_unescape("&amp;quot;"), "&quot;");
        assert_eq!(xml_unescape("plain & unknown"), "plain & unknown");
    }

    #[test]
    fn upload_ids_are_bounded() {
        assert!(validate_upload_id("upload-1").is_ok());
        assert!(validate_upload_id("abc+/=_-").is_ok());
        assert!(validate_upload_id("").is_err());
        assert!(validate_upload_id("has space").is_err());
        assert!(validate_upload_id("line\nbreak").is_err());
        assert!(validate_upload_id(&"a".repeat(MAX_UPLOAD_ID_BYTES + 1)).is_err());
    }

    #[test]
    fn error_documents_are_parsed_and_sanitized() {
        let body = b"<Error><Code>InternalError</Code><Message>hold on\x07</Message></Error>";
        let attributed =
            b"<Error xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\"><Code>NoSuchUpload</Code></Error>";
        assert_eq!(error_code(attributed).as_deref(), Some("NoSuchUpload"));
        assert_eq!(
            error_document(attributed).as_deref(),
            Some("NoSuchUpload: ")
        );
        assert!(has_error_element(
            "<Errors><Error><Code>x</Code></Error></Errors>"
        ));
        assert!(!has_error_element(
            "<CompleteMultipartUploadResult></CompleteMultipartUploadResult>"
        ));
        assert_eq!(
            error_document(body).as_deref(),
            Some("InternalError: hold on")
        );
        assert_eq!(error_code(body).as_deref(), Some("InternalError"));
        assert!(error_document(b"").is_none());
        assert!(
            status_error("reading", 500, body)
                .to_string()
                .contains("InternalError")
        );
    }
}
