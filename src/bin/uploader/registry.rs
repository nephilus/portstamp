//! A blocking OCI distribution client for one authorized release.
//!
//! Only the two transports an approved destination can name are accepted: `oci://` over TLS and
//! `oci+http://` for a loopback test registry. Authentication is decided on the request that is
//! refused, not assumed from `/v2/`: a registry may answer `/v2/` with 200 and still challenge a
//! protected repository. A `Basic` challenge retries with the supplied registry credentials;
//! a `Bearer` challenge obtains a token for exactly `repository:<name>:pull,push`
//! from the destination origin, or from another origin the uploader configuration explicitly
//! allows. The Basic credentials go only to those origins, and neither an error nor a URL this
//! module builds carries the token.
//!
//! Blobs are pushed through the distribution spec's resumable session: `POST` opens an upload,
//! bounded inclusive `PATCH` ranges append data, and an empty final `PUT` names the digest. The
//! checkpoint records the current (possibly rotated) upload location, the server-confirmed
//! offset and the high-water offset of bytes this client may have sent. A response that is lost
//! in flight is reconciled with `GET`/`HEAD` before any byte is resent, so a resumed upload never
//! skips unconfirmed data. Opaque upload URLs and their queries never appear in an error.

use anyhow::{Context, Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::time::Duration;

use portstamp::uploader::{MAX_REPOSITORY_BYTES, OCI_HTTP_SCHEME, OCI_SCHEME};

use crate::checkpoint::{Checkpoint, UploadProgress};
use crate::destination::{DeliveryBinding, Guard, Transport};
use crate::options::MAX_CHUNK_BYTES;

pub const MANIFEST_MEDIA_TYPE: &str = "application/vnd.oci.image.manifest.v1+json";
pub const RECEIPT_MEDIA_TYPE: &str = "application/vnd.portstamp.receipt.v1+json";
pub const ORIGINAL_MEDIA_TYPE: &str = "application/vnd.portstamp.original.v1";
const MAX_LOCATION_BYTES: usize = 8 * 1024;
const MAX_TOKEN_RESPONSE: usize = 64 * 1024;
const MAX_CHALLENGE_BYTES: usize = 8 * 1024;
const MAX_SERVICE_BYTES: usize = 1024;
const MAX_MANIFEST_BYTES: usize = 8 * 1024 * 1024;
const MAX_REQUEST_ATTEMPTS: usize = 4;
const MAX_SESSION_RESTARTS: u32 = 3;

/// The parsed destination. `base` is the exact scheme-and-authority every request and upload
/// location must share; the repository is validated as a distribution repository name.
pub struct Destination {
    pub base: String,
    pub repository: String,
}

impl Destination {
    pub fn parse(text: &str) -> Result<Self> {
        portstamp::preflight::validate_destination_syntax(text)?;
        let (rest, tls) = if let Some(rest) = text.strip_prefix(OCI_SCHEME) {
            (rest, true)
        } else if let Some(rest) = text.strip_prefix(OCI_HTTP_SCHEME) {
            (rest, false)
        } else {
            bail!("release destination is not an oci:// registry destination")
        };
        let (authority, repository) = rest
            .split_once('/')
            .context("release destination must name a registry and repository")?;
        ensure!(
            !authority.is_empty() && !repository.is_empty(),
            "release destination must name a registry and repository"
        );
        ensure!(
            !authority.contains('@')
                && !authority.contains('?')
                && !authority.contains('#')
                && !repository.contains('?')
                && !repository.contains('#'),
            "release destination contains unsupported URL components"
        );
        if !tls {
            ensure!(
                is_loopback(authority),
                "plaintext OCI destinations are limited to a loopback test registry"
            );
        }
        validate_repository(repository)?;
        Ok(Self {
            base: format!("{}://{}", if tls { "https" } else { "http" }, authority),
            repository: repository.to_owned(),
        })
    }
}

fn is_loopback(authority: &str) -> bool {
    let host = host_of(authority);
    host == "127.0.0.1" || host == "::1" || host == "localhost" || host == "[::1]"
}

fn host_of(authority: &str) -> &str {
    if let Some(rest) = authority.strip_prefix('[') {
        return rest.split(']').next().unwrap_or("");
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => host,
        _ => authority,
    }
}

fn validate_repository(repository: &str) -> Result<()> {
    ensure!(
        repository.len() <= MAX_REPOSITORY_BYTES,
        "repository name exceeds {MAX_REPOSITORY_BYTES} bytes"
    );
    for component in repository.split('/') {
        ensure!(
            !component.is_empty(),
            "repository name has an empty component"
        );
        ensure!(
            component.bytes().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'.' | b'_' | b'-')
            }),
            "repository name must be lowercase alphanumerics with . _ or -"
        );
        ensure!(
            component
                .bytes()
                .next()
                .is_some_and(|byte| byte.is_ascii_alphanumeric()),
            "repository components must start with an alphanumeric"
        );
    }
    Ok(())
}

fn validate_digest(digest: &str) -> Result<()> {
    let hex = digest
        .strip_prefix("sha256:")
        .context("blob digest is not a sha256 digest")?;
    ensure!(
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
        "blob digest is not 64 lowercase hexadecimal characters"
    );
    Ok(())
}

fn validate_tag(tag: &str) -> Result<()> {
    ensure!(
        !tag.is_empty() && tag.len() <= 128,
        "manifest tag is not bounded"
    );
    let mut bytes = tag.bytes();
    let first = bytes.next().expect("tag is nonempty");
    ensure!(
        first.is_ascii_alphanumeric() || first == b'_',
        "manifest tag is not a distribution tag"
    );
    ensure!(
        bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_')),
        "manifest tag is not a distribution tag"
    );
    Ok(())
}

enum Auth {
    Basic(String),
    Bearer(String),
}

impl Auth {
    fn header(&self) -> &str {
        match self {
            Self::Basic(value) | Self::Bearer(value) => value,
        }
    }
}

enum Challenge {
    Basic,
    Bearer {
        realm: Option<String>,
        service: Option<String>,
    },
}

enum RequestFailure {
    Guard(anyhow::Error),
    Auth(anyhow::Error),
    Transport(&'static str),
}

pub struct Registry<'a> {
    agent: ureq::Agent,
    base: String,
    origin: String,
    repository: String,
    basic: String,
    auth: Auth,
    trusted_issuers: Vec<String>,
    guard: Guard<'a>,
}

impl<'a> Registry<'a> {
    /// Authenticates against the destination. `credential` packs the registry username and
    /// password or access token as `username:secret`. Only the encoded Basic header is retained.
    /// `trusted_issuers` are extra origins the uploader configuration allows to issue bearer
    /// tokens; the destination origin is always accepted. The guard is held for the registry's
    /// lifetime and runs before every HTTP request, including authentication refreshes and
    /// reconciliations.
    pub fn connect(
        destination: &Destination,
        credential: &str,
        trusted_issuers: &[String],
        timeout: Duration,
        guard: Guard<'a>,
    ) -> Result<Self> {
        let (username, secret) = credential
            .split_once(':')
            .context("registry credentials require a username and a password or access token")?;
        ensure!(
            !username.is_empty() && !secret.is_empty(),
            "registry credentials require a username and a password or access token"
        );
        let basic = format!("Basic {}", base64(credential.as_bytes()));
        let agent = ureq::Agent::new_with_config(
            ureq::Agent::config_builder()
                .http_status_as_error(false)
                .max_redirects(0)
                .timeout_global(Some(timeout))
                .build(),
        );
        let origin = origin_of(&destination.base)?;
        let mut trusted = Vec::with_capacity(trusted_issuers.len());
        for issuer in trusted_issuers {
            let issuer = issuer_origin(issuer)?;
            ensure!(
                issuer.starts_with("https://")
                    || (origin.starts_with("http://") && issuer.starts_with("http://")),
                "a trusted token issuer is not protected by the destination's transport"
            );
            trusted.push(issuer);
        }
        let mut registry = Self {
            agent,
            base: destination.base.clone(),
            origin,
            repository: destination.repository.clone(),
            basic: basic.clone(),
            auth: Auth::Basic(basic),
            trusted_issuers: trusted,
            guard,
        };
        registry.authenticate()?;
        Ok(registry)
    }

    fn authenticate(&mut self) -> Result<()> {
        let url = format!("{}/v2/", self.base);
        let basic = self.basic.clone();
        let response = self.get_with(&url, &basic, "contacting the registry for authentication")?;
        let status = response.status().as_u16();
        if status == 200 {
            self.auth = Auth::Basic(basic);
            return Ok(());
        }
        ensure!(status == 401, "registry /v2/ answered status {status}");
        let challenge = response_challenge(&response)?
            .context("registry refused the token without a Basic or Bearer challenge")?;
        self.apply_challenge(challenge)
    }

    fn apply_challenge(&mut self, challenge: Challenge) -> Result<()> {
        match challenge {
            Challenge::Basic => {
                self.auth = Auth::Basic(self.basic.clone());
                Ok(())
            }
            Challenge::Bearer { realm, service } => {
                let realm = realm.context("the registry Bearer challenge names no realm")?;
                let token = self.fetch_token(&realm, service.as_deref())?;
                self.auth = Auth::Bearer(format!("Bearer {token}"));
                Ok(())
            }
        }
    }

    /// Fetches a token for exactly this repository's pull and push scope. A challenge cannot
    /// widen or replace that scope, and the realm must be an approved origin.
    fn fetch_token(&mut self, realm: &str, service: Option<&str>) -> Result<String> {
        ensure!(
            !realm.contains('?')
                && !realm.contains('#')
                && realm.len() <= MAX_LOCATION_BYTES
                && (realm.starts_with("https://") || realm.starts_with("http://")),
            "the registry Bearer realm is not a usable URL"
        );
        let origin = origin_of(realm)?;
        ensure!(
            origin.starts_with("https://")
                || (self.origin.starts_with("http://") && origin.starts_with("http://")),
            "the registry Bearer realm is not protected by the destination's transport"
        );
        ensure!(
            self.issuer_allowed(&origin),
            "the registry Bearer realm is not an approved token issuer"
        );
        if let Some(service) = service {
            ensure!(
                service.len() <= MAX_SERVICE_BYTES && !service.chars().any(char::is_control),
                "the registry Bearer challenge names an unusable service"
            );
        }
        let mut token_url = format!("{realm}?scope={}", url_encode(&self.scope()));
        if let Some(service) = service {
            token_url.push_str("&service=");
            token_url.push_str(&url_encode(service));
        }
        let basic = self.basic.clone();
        let mut response =
            self.get_with(&token_url, &basic, "contacting the registry token endpoint")?;
        let status = response.status().as_u16();
        ensure!(
            status == 200,
            "registry token endpoint answered status {status}"
        );
        let bytes = read_bounded_body(
            &mut response,
            MAX_TOKEN_RESPONSE,
            "the registry token response",
        )?;
        let token: TokenResponse =
            serde_json::from_slice(&bytes).context("decoding the registry token response")?;
        let value = token
            .token
            .or(token.access_token)
            .context("registry issued no token")?;
        ensure!(
            bearer_token_is_usable(&value),
            "registry issued an unusable token"
        );
        Ok(value)
    }

    fn issuer_allowed(&self, origin: &str) -> bool {
        origin == self.origin || self.trusted_issuers.iter().any(|issuer| issuer == origin)
    }

    fn scope(&self) -> String {
        format!("repository:{}:pull,push", self.repository)
    }

    /// A GET that runs the guard and retries only transient failures. The caller supplies the
    /// authorization because `/v2/` and the token endpoint always use Basic, whatever the
    /// current state is.
    fn get_with(
        &self,
        url: &str,
        authorization: &str,
        what: &'static str,
    ) -> Result<ureq::http::Response<ureq::Body>> {
        let agent = self.agent.clone();
        let mut failures = 0usize;
        loop {
            match self.attempt(|_| agent.get(url).header("Authorization", authorization).call()) {
                Ok(response) => {
                    let status = response.status().as_u16();
                    if transient_status(status) && failures + 1 < MAX_REQUEST_ATTEMPTS {
                        failures += 1;
                        backoff(failures - 1);
                        continue;
                    }
                    return Ok(response);
                }
                Err(RequestFailure::Guard(error) | RequestFailure::Auth(error)) => {
                    return Err(error);
                }
                Err(RequestFailure::Transport(kind)) => {
                    if failures + 1 < MAX_REQUEST_ATTEMPTS {
                        failures += 1;
                        backoff(failures - 1);
                        continue;
                    }
                    bail!("{what}: the registry request {kind}");
                }
            }
        }
    }

    /// Uploads one local file as a blob. The caller has verified its digest and size. The
    /// registry's returned digest must match the local digest. Progress is checkpointed before
    /// every request that can add bytes, so a restart resumes from the confirmed inclusive
    /// offset instead of retransmitting the whole file.
    pub fn upload_file(
        &mut self,
        mut file: File,
        digest: &str,
        size: u64,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
    ) -> Result<()> {
        validate_digest(digest)?;
        ensure!(chunk_bytes > 0, "the upload chunk size must be positive");
        ensure!(
            chunk_bytes <= MAX_CHUNK_BYTES,
            "the upload chunk size exceeds {MAX_CHUNK_BYTES} bytes"
        );
        let metadata = file
            .metadata()
            .context("reading the bound original's metadata")?;
        ensure!(
            metadata.is_file(),
            "the bound original is not a regular file"
        );
        ensure!(
            metadata.len() == size,
            "a bound file no longer has its declared size"
        );

        // A previous attempt may already have committed the exact blob. Only a HEAD that
        // attests both the digest and the size is trusted; anything else fails closed.
        if self.blob_committed(digest, size)? {
            if checkpoint.blob(digest).is_some() {
                checkpoint.clear_blob(digest)?;
            }
            return Ok(());
        }

        let stored = checkpoint.blob(digest);
        let mut needs_check = stored.is_some();
        let mut progress = match stored {
            Some(progress) => validate_progress(progress, size, &self.base)?,
            None => self.start_upload(chunk_bytes)?,
        };
        if !needs_check {
            checkpoint.save_blob(digest, &progress)?;
        }

        let mut restarts = 0u32;
        let mut failures = 0usize;
        loop {
            if needs_check {
                let before = progress.confirmed;
                match self.query_session(&progress, size)? {
                    SessionCheck::Open {
                        confirmed,
                        location,
                    } => {
                        if confirmed != progress.confirmed || location != progress.location {
                            progress.confirmed = confirmed;
                            progress.submitted = progress.submitted.max(confirmed);
                            progress.location = location;
                            checkpoint.save_blob(digest, &progress)?;
                        }
                        if confirmed > before {
                            failures = 0;
                        }
                        needs_check = false;
                    }
                    SessionCheck::Gone | SessionCheck::Ambiguous => {
                        progress =
                            self.restart_upload(digest, chunk_bytes, checkpoint, &mut restarts)?;
                        failures = 0;
                        needs_check = false;
                        continue;
                    }
                }
            }

            if progress.confirmed == size {
                match self.commit_blob(digest, size, &progress, checkpoint)? {
                    CommitOutcome::Done => return Ok(()),
                    CommitOutcome::Restart => {
                        progress =
                            self.restart_upload(digest, chunk_bytes, checkpoint, &mut restarts)?;
                        failures = 0;
                        continue;
                    }
                }
            }

            let offset = progress.confirmed;
            let length = chunk_length(size, offset, chunk_bytes)?;
            let end = offset + length;
            let range = format!("{offset}-{}", end - 1);
            // Persist the high-water mark before the bytes can leave this process. A crash
            // after this point leaves an ambiguous range that GET reconciles without skipping.
            progress.submitted = progress.submitted.max(end);
            checkpoint.save_blob(digest, &progress)?;

            let agent = self.agent.clone();
            let location = &progress.location;
            let content_length = length.to_string();
            let what = "uploading a blob chunk";
            let response = self.request(|authorization| {
                // An authentication refresh can rebuild this request. Start the bounded reader
                // at the same offset each time; never buffer an entire transport chunk.
                file.seek(SeekFrom::Start(offset))
                    .map_err(ureq::Error::Io)?;
                let mut body = (&mut file).take(length);
                agent
                    .patch(location.as_str())
                    .header("Authorization", authorization)
                    .header("Content-Type", "application/octet-stream")
                    .header("Content-Range", range.as_str())
                    .header("Content-Length", content_length.as_str())
                    .send(ureq::SendBody::from_reader(&mut body))
            });
            let response = match response {
                Ok(response) => response,
                Err(RequestFailure::Guard(error) | RequestFailure::Auth(error)) => {
                    return Err(error);
                }
                Err(failure @ RequestFailure::Transport(_)) => {
                    failures += 1;
                    if failures >= MAX_REQUEST_ATTEMPTS {
                        return Err(failure_error(what, failure));
                    }
                    backoff(failures - 1);
                    needs_check = true;
                    continue;
                }
            };

            let status = response.status().as_u16();
            if status == 202 {
                let rotated = response
                    .headers()
                    .get("location")
                    .and_then(|value| value.to_str().ok())
                    .map(|value| absolute_location(value, &self.base))
                    .transpose()?;
                if let Some(location) = rotated {
                    progress.location = location;
                }
                let observed = match response
                    .headers()
                    .get("range")
                    .and_then(|value| value.to_str().ok())
                {
                    Some(value) => {
                        patch_range_observation(value, progress.confirmed, progress.submitted, end)
                    }
                    None => RangeObservation::Ambiguous,
                };
                match observed {
                    RangeObservation::Confirmed(confirmed)
                        if confirmed <= size && confirmed > progress.confirmed =>
                    {
                        progress.confirmed = confirmed;
                        checkpoint.save_blob(digest, &progress)?;
                        failures = 0;
                        needs_check = false;
                    }
                    RangeObservation::Invalid => {
                        bail!("the registry reported an impossible confirmed offset");
                    }
                    _ => {
                        // The status claims success but the offset does not prove how many
                        // bytes landed. Preserve the rotated location and ask the session.
                        checkpoint.save_blob(digest, &progress)?;
                        failures += 1;
                        if failures >= MAX_REQUEST_ATTEMPTS {
                            bail!(
                                "the registry did not confirm the uploaded chunk after \
                                 {MAX_REQUEST_ATTEMPTS} attempts"
                            );
                        }
                        backoff(failures - 1);
                        needs_check = true;
                    }
                }
            } else if status == 416 {
                failures += 1;
                if failures >= MAX_REQUEST_ATTEMPTS {
                    bail!("the registry rejected the chunk range {MAX_REQUEST_ATTEMPTS} times");
                }
                backoff(failures - 1);
                needs_check = true;
            } else if status == 404 || status == 410 {
                progress = self.restart_upload(digest, chunk_bytes, checkpoint, &mut restarts)?;
                failures = 0;
            } else if status == 401 || status == 403 {
                bail!("the registry refused the chunk upload with status {status}");
            } else if transient_status(status) {
                failures += 1;
                if failures >= MAX_REQUEST_ATTEMPTS {
                    bail!("uploading a blob chunk answered status {status} repeatedly");
                }
                backoff(failures - 1);
                needs_check = true;
            } else {
                bail!("uploading a blob chunk answered status {status}");
            }
        }
    }

    /// Closes a fully uploaded session with an empty final PUT that names the digest. A lost
    /// response is reconciled against the exact stored blob before any retry.
    fn commit_blob(
        &mut self,
        digest: &str,
        size: u64,
        progress: &UploadProgress,
        checkpoint: &mut Checkpoint,
    ) -> Result<CommitOutcome> {
        let agent = self.agent.clone();
        let url = with_digest(&progress.location, digest)?;
        let mut failures = 0usize;
        loop {
            let response = self.request(|authorization| {
                agent
                    .put(&url)
                    .header("Authorization", authorization)
                    .header("Content-Length", "0")
                    .send(Vec::new())
            });
            match response {
                Ok(response) => {
                    let status = response.status().as_u16();
                    if (200..300).contains(&status) {
                        let returned = response
                            .headers()
                            .get("docker-content-digest")
                            .and_then(|value| value.to_str().ok());
                        match returned {
                            Some(returned) => {
                                ensure!(
                                    returned == digest,
                                    "registry reported a different blob digest"
                                );
                                checkpoint.clear_blob(digest)?;
                                return Ok(CommitOutcome::Done);
                            }
                            None => {
                                if self.blob_committed(digest, size)? {
                                    checkpoint.clear_blob(digest)?;
                                    return Ok(CommitOutcome::Done);
                                }
                            }
                        }
                    } else if status == 401 || status == 403 {
                        bail!("the registry refused the blob commit with status {status}");
                    } else if status == 404 || status == 410 || status == 416 {
                        if self.blob_committed(digest, size)? {
                            checkpoint.clear_blob(digest)?;
                            return Ok(CommitOutcome::Done);
                        }
                        return Ok(CommitOutcome::Restart);
                    } else if transient_status(status) {
                        if self.blob_committed(digest, size)? {
                            checkpoint.clear_blob(digest)?;
                            return Ok(CommitOutcome::Done);
                        }
                    } else {
                        bail!("committing the blob answered status {status}");
                    }
                }
                Err(RequestFailure::Guard(error) | RequestFailure::Auth(error)) => {
                    return Err(error);
                }
                Err(RequestFailure::Transport(_)) => {
                    if self.blob_committed(digest, size)? {
                        checkpoint.clear_blob(digest)?;
                        return Ok(CommitOutcome::Done);
                    }
                }
            }
            failures += 1;
            if failures >= MAX_REQUEST_ATTEMPTS {
                if self.blob_committed(digest, size)? {
                    checkpoint.clear_blob(digest)?;
                    return Ok(CommitOutcome::Done);
                }
                bail!("the registry did not confirm the blob commit");
            }
            backoff(failures - 1);
        }
    }

    fn restart_upload(
        &mut self,
        digest: &str,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
        restarts: &mut u32,
    ) -> Result<UploadProgress> {
        ensure!(
            *restarts < MAX_SESSION_RESTARTS,
            "the registry upload session was lost repeatedly"
        );
        *restarts += 1;
        checkpoint.clear_blob(digest)?;
        let progress = self.start_upload(chunk_bytes)?;
        checkpoint.save_blob(digest, &progress)?;
        Ok(progress)
    }

    /// Confirms that the exact manifest bytes named by `digest` are stored. A mismatch, an
    /// oversized response or an unreadable body is an error; only a 404/410 means absent.
    pub fn confirm_manifest(&mut self, digest: &str) -> Result<bool> {
        validate_digest(digest)?;
        let agent = self.agent.clone();
        let url = format!("{}/v2/{}/manifests/{}", self.base, self.repository, digest);
        let what = "checking the stored manifest";
        let mut failures = 0usize;
        loop {
            let response = self.request(|authorization| {
                agent
                    .get(&url)
                    .header("Authorization", authorization)
                    .header("Accept", MANIFEST_MEDIA_TYPE)
                    .call()
            });
            let mut response = match response {
                Ok(response) => response,
                Err(failure) => {
                    failures += 1;
                    if failures >= MAX_REQUEST_ATTEMPTS {
                        return Err(failure_error(what, failure));
                    }
                    backoff(failures - 1);
                    continue;
                }
            };
            let status = response.status().as_u16();
            match status {
                200 => {
                    let body = read_bounded_body(
                        &mut response,
                        MAX_MANIFEST_BYTES,
                        "the stored manifest",
                    )?;
                    ensure!(
                        !body.is_empty(),
                        "the registry returned an empty stored manifest"
                    );
                    let observed = format!("sha256:{}", hex::encode(Sha256::digest(&body)));
                    ensure!(
                        observed == digest,
                        "the registry returned different manifest bytes"
                    );
                    if let Some(returned) = response
                        .headers()
                        .get("docker-content-digest")
                        .and_then(|value| value.to_str().ok())
                    {
                        ensure!(
                            returned == digest,
                            "the registry reported a different manifest digest"
                        );
                    }
                    return Ok(true);
                }
                404 | 410 => return Ok(false),
                401 | 403 => bail!("the registry refused the manifest check"),
                416 => bail!("checking the stored manifest answered status {status}"),
                _ if transient_status(status) => {
                    failures += 1;
                    if failures >= MAX_REQUEST_ATTEMPTS {
                        bail!("{what} answered status {status} repeatedly");
                    }
                    backoff(failures - 1);
                }
                _ => bail!("{what} answered status {status}"),
            }
        }
    }

    /// Commits the manifest under the job tag and verifies the registry's digest. If the commit
    /// response is lost, the exact digest is confirmed in the same attempt before a retry.
    pub fn put_manifest(&mut self, tag: &str, bytes: &[u8]) -> Result<String> {
        validate_tag(tag)?;
        ensure!(!bytes.is_empty(), "the manifest is empty");
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(bytes)));
        let agent = self.agent.clone();
        let url = format!("{}/v2/{}/manifests/{}", self.base, self.repository, tag);
        let mut failures = 0usize;
        loop {
            let response = self.request(|authorization| {
                agent
                    .put(&url)
                    .header("Authorization", authorization)
                    .header("Content-Type", MANIFEST_MEDIA_TYPE)
                    .send(bytes)
            });
            match response {
                Ok(response) => {
                    let status = response.status().as_u16();
                    if (200..300).contains(&status) {
                        let returned = response
                            .headers()
                            .get("docker-content-digest")
                            .and_then(|value| value.to_str().ok());
                        match returned {
                            Some(returned) => {
                                ensure!(
                                    returned == digest,
                                    "registry reported a different manifest digest"
                                );
                                return Ok(digest);
                            }
                            None => {
                                if self.confirm_manifest(&digest)? {
                                    return Ok(digest);
                                }
                            }
                        }
                    } else if status == 401 || status == 403 {
                        bail!("the registry refused the manifest upload with status {status}");
                    } else if transient_status(status) || status == 404 || status == 410 {
                        if self.confirm_manifest(&digest)? {
                            return Ok(digest);
                        }
                    } else {
                        bail!("uploading the manifest answered status {status}");
                    }
                }
                Err(RequestFailure::Guard(error) | RequestFailure::Auth(error)) => {
                    return Err(error);
                }
                Err(RequestFailure::Transport(_)) => {
                    if self.confirm_manifest(&digest)? {
                        return Ok(digest);
                    }
                }
            }
            failures += 1;
            if failures >= MAX_REQUEST_ATTEMPTS {
                if self.confirm_manifest(&digest)? {
                    return Ok(digest);
                }
                bail!("the registry did not confirm the manifest commit");
            }
            backoff(failures - 1);
        }
    }

    fn start_upload(&mut self, chunk_bytes: u64) -> Result<UploadProgress> {
        let agent = self.agent.clone();
        let url = format!("{}/v2/{}/blobs/uploads/", self.base, self.repository);
        let what = "starting the blob upload";
        let mut failures = 0usize;
        loop {
            let response = self.request(|authorization| {
                agent
                    .post(&url)
                    .header("Authorization", authorization)
                    .send(Vec::new())
            });
            let response = match response {
                Ok(response) => response,
                Err(RequestFailure::Guard(error) | RequestFailure::Auth(error)) => {
                    return Err(error);
                }
                Err(failure @ RequestFailure::Transport(_)) => {
                    failures += 1;
                    if failures >= MAX_REQUEST_ATTEMPTS {
                        return Err(failure_error(what, failure));
                    }
                    backoff(failures - 1);
                    continue;
                }
            };
            let status = response.status().as_u16();
            match status {
                202 => {
                    if let Some(value) = response
                        .headers()
                        .get("oci-chunk-min-length")
                        .and_then(|value| value.to_str().ok())
                    {
                        let minimum: u64 = value.trim().parse().context(
                            "the registry advertised an unreadable minimum chunk length",
                        )?;
                        ensure!(
                            minimum <= chunk_bytes,
                            "the registry requires upload chunks larger than the configured chunk size"
                        );
                    }
                    if let Some(value) = response
                        .headers()
                        .get("range")
                        .and_then(|value| value.to_str().ok())
                    {
                        ensure!(
                            empty_upload_range(value),
                            "the registry created a non-empty upload session"
                        );
                    }
                    let location = response
                        .headers()
                        .get("location")
                        .and_then(|value| value.to_str().ok())
                        .context("the registry started no upload session")?;
                    let location = absolute_location(location, &self.base)?;
                    return Ok(UploadProgress {
                        location,
                        confirmed: 0,
                        submitted: 0,
                    });
                }
                401 | 403 => bail!("the registry refused the blob upload with status {status}"),
                _ if transient_status(status) => {
                    failures += 1;
                    if failures >= MAX_REQUEST_ATTEMPTS {
                        bail!("{what} answered status {status} repeatedly");
                    }
                    backoff(failures - 1);
                }
                _ => bail!("{what} answered status {status}"),
            }
        }
    }

    fn query_session(&mut self, progress: &UploadProgress, size: u64) -> Result<SessionCheck> {
        let agent = self.agent.clone();
        let location = progress.location.clone();
        let what = "reading the upload session";
        let mut failures = 0usize;
        loop {
            let response = self.request(|authorization| {
                agent
                    .get(&location)
                    .header("Authorization", authorization)
                    .call()
            });
            let response = match response {
                Ok(response) => response,
                Err(RequestFailure::Guard(error) | RequestFailure::Auth(error)) => {
                    return Err(error);
                }
                Err(failure @ RequestFailure::Transport(_)) => {
                    failures += 1;
                    if failures >= MAX_REQUEST_ATTEMPTS {
                        return Err(failure_error(what, failure));
                    }
                    backoff(failures - 1);
                    continue;
                }
            };
            let status = response.status().as_u16();
            match status {
                200 | 202 | 204 => {
                    let rotated = response
                        .headers()
                        .get("location")
                        .and_then(|value| value.to_str().ok())
                        .map(|value| absolute_location(value, &self.base))
                        .transpose()?;
                    let location = rotated.unwrap_or_else(|| progress.location.clone());
                    let observed = match response
                        .headers()
                        .get("range")
                        .and_then(|value| value.to_str().ok())
                    {
                        Some(value) => {
                            range_observation(value, progress.confirmed, progress.submitted)
                        }
                        None if progress.confirmed == progress.submitted => {
                            RangeObservation::Confirmed(progress.confirmed)
                        }
                        None => RangeObservation::Ambiguous,
                    };
                    return match observed {
                        RangeObservation::Confirmed(confirmed) if confirmed <= size => {
                            Ok(SessionCheck::Open {
                                confirmed,
                                location,
                            })
                        }
                        RangeObservation::Invalid => {
                            bail!("the registry reported an impossible upload offset")
                        }
                        _ => Ok(SessionCheck::Ambiguous),
                    };
                }
                404 | 410 => return Ok(SessionCheck::Gone),
                401 | 403 => bail!("the registry refused the upload session check"),
                416 => return Ok(SessionCheck::Ambiguous),
                _ if transient_status(status) => {
                    failures += 1;
                    if failures >= MAX_REQUEST_ATTEMPTS {
                        bail!("{what} answered status {status} repeatedly");
                    }
                    backoff(failures - 1);
                }
                _ => bail!("{what} answered status {status}"),
            }
        }
    }

    /// HEAD a blob and trust it only when the registry attests the exact digest and size.
    fn blob_committed(&mut self, digest: &str, size: u64) -> Result<bool> {
        validate_digest(digest)?;
        let agent = self.agent.clone();
        let url = format!("{}/v2/{}/blobs/{}", self.base, self.repository, digest);
        let what = "checking the committed blob";
        let mut failures = 0usize;
        loop {
            let response = self.request(|authorization| {
                agent
                    .head(&url)
                    .header("Authorization", authorization)
                    .call()
            });
            let response = match response {
                Ok(response) => response,
                Err(RequestFailure::Guard(error) | RequestFailure::Auth(error)) => {
                    return Err(error);
                }
                Err(failure @ RequestFailure::Transport(_)) => {
                    failures += 1;
                    if failures >= MAX_REQUEST_ATTEMPTS {
                        return Err(failure_error(what, failure));
                    }
                    backoff(failures - 1);
                    continue;
                }
            };
            let status = response.status().as_u16();
            match status {
                200 => {
                    let returned = response
                        .headers()
                        .get("docker-content-digest")
                        .and_then(|value| value.to_str().ok());
                    ensure!(
                        returned == Some(digest),
                        "the registry reports a different blob digest"
                    );
                    let returned_size = response
                        .headers()
                        .get("content-length")
                        .and_then(|value| value.to_str().ok())
                        .and_then(|value| value.parse::<u64>().ok())
                        .context("the registry reported no blob size")?;
                    ensure!(
                        returned_size == size,
                        "the registry reports a different blob size"
                    );
                    return Ok(true);
                }
                404 | 410 => return Ok(false),
                401 | 403 => bail!("the registry refused the blob check"),
                _ if transient_status(status) => {
                    failures += 1;
                    if failures >= MAX_REQUEST_ATTEMPTS {
                        bail!("{what} answered status {status} repeatedly");
                    }
                    backoff(failures - 1);
                }
                _ => bail!("{what} answered status {status}"),
            }
        }
    }

    fn permit(&self) -> Result<()> {
        (self.guard)()
    }

    fn attempt(
        &self,
        build: impl FnOnce(&str) -> std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    ) -> std::result::Result<ureq::http::Response<ureq::Body>, RequestFailure> {
        self.permit().map_err(RequestFailure::Guard)?;
        build(self.auth.header()).map_err(|error| RequestFailure::Transport(transport_kind(&error)))
    }

    fn request<F>(
        &mut self,
        mut build: F,
    ) -> std::result::Result<ureq::http::Response<ureq::Body>, RequestFailure>
    where
        F: FnMut(&str) -> std::result::Result<ureq::http::Response<ureq::Body>, ureq::Error>,
    {
        let mut refreshed = false;
        loop {
            let response = self.attempt(|authorization| build(authorization))?;
            if response.status().as_u16() != 401 || refreshed {
                return Ok(response);
            }
            refreshed = true;
            // `/v2/` may have answered 200 while this repository still refuses the request.
            // Interpret the refusal that happened, not the endpoint that did not.
            let challenge = response_challenge(&response);
            drop(response);
            match challenge {
                Ok(Some(challenge)) => self
                    .apply_challenge(challenge)
                    .map_err(RequestFailure::Auth)?,
                Ok(None) => self.authenticate().map_err(RequestFailure::Auth)?,
                Err(error) => return Err(RequestFailure::Auth(error)),
            }
        }
    }
}

/// The OCI distribution transport for one authorized release. Every original is a layer, the
/// receipt is the config blob, and the per-job tag names the manifest. The confirmed manifest
/// digest is the terminal evidence jobd records.
pub struct OciTransport<'a> {
    registry: Registry<'a>,
    tag: String,
    guard: Guard<'a>,
    evidence: Option<String>,
}

impl<'a> OciTransport<'a> {
    pub fn connect(
        destination: &str,
        job: i64,
        credential: &str,
        timeout: Duration,
        trusted_issuers: &[String],
        guard: Guard<'a>,
    ) -> Result<Self> {
        ensure!(job > 0, "delivery header names no job");
        let destination = Destination::parse(destination)?;
        let registry =
            Registry::connect(&destination, credential, trusted_issuers, timeout, guard)?;
        Ok(Self {
            registry,
            tag: format!("job-{job}"),
            guard,
            evidence: None,
        })
    }
}

impl Transport for OciTransport<'_> {
    fn resume(&mut self, checkpoint: &mut Checkpoint) -> Result<bool> {
        // An earlier attempt may have saved the exact manifest bytes durably before its PUT.
        // That pinned artifact is the one it verified blobs for, so a retry must confirm it
        // first. If the receipt was rendered again with a new timestamp, its manifest differs:
        // never compare the two and never replace the pinned intent. A 404 only proves the tag is
        // absent at that instant; the earlier PUT could still settle, so resend the identical
        // bytes.
        let Some(intent) = checkpoint
            .manifest_intent()
            .context("reading the pinned OCI manifest intent")?
        else {
            return Ok(false);
        };
        if self
            .registry
            .confirm_manifest(&intent.digest)
            .context("confirming the pinned OCI manifest")?
        {
            self.evidence = Some(intent.digest);
            return Ok(true);
        }
        (self.guard)().context("rechecking the capability before resending the pinned manifest")?;
        let committed = self
            .registry
            .put_manifest(&self.tag, &intent.bytes)
            .context("resending the pinned OCI manifest")?;
        ensure!(
            committed == intent.digest,
            "the registry committed a different pinned OCI manifest digest"
        );
        ensure!(
            self.registry
                .confirm_manifest(&intent.digest)
                .context("confirming the resent pinned manifest")?,
            "the registry does not hold the resent pinned manifest bytes"
        );
        self.evidence = Some(intent.digest);
        Ok(true)
    }

    fn upload_original(
        &mut self,
        file: File,
        digest: &str,
        size: u64,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
    ) -> Result<()> {
        self.registry
            .upload_file(file, digest, size, chunk_bytes, checkpoint)
    }

    fn upload_receipt(
        &mut self,
        file: File,
        digest: &str,
        size: u64,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
    ) -> Result<()> {
        self.registry
            .upload_file(file, digest, size, chunk_bytes, checkpoint)
    }

    fn commit(&mut self, binding: &DeliveryBinding<'_>, checkpoint: &mut Checkpoint) -> Result<()> {
        let header = binding.header;
        let receipt_digest = format!("sha256:{}", header.receipt_sha256);
        let layers: Vec<Layer> = binding.originals.iter().map(oci_layer).collect();
        let mut annotations = BTreeMap::new();
        annotations.insert("org.portstamp.job".into(), header.job.to_string());
        annotations.insert("org.portstamp.request".into(), header.job_request.clone());
        annotations.insert("org.portstamp.release".into(), header.request_id.clone());
        annotations.insert(
            "org.portstamp.manifest.sha256".into(),
            header.manifest_sha256.clone(),
        );
        annotations.insert(
            "org.portstamp.receipt.sha256".into(),
            header.receipt_sha256.clone(),
        );
        annotations.insert(
            "org.portstamp.approver.key.sha256".into(),
            header.approver_key_sha256.clone(),
        );
        annotations.insert("org.portstamp.policy.id".into(), header.policy_id.clone());
        annotations.insert(
            "org.portstamp.destination".into(),
            header.destination.clone(),
        );
        let manifest = manifest(&receipt_digest, header.receipt_bytes, &layers, annotations)?;
        let expected = format!("sha256:{}", hex::encode(Sha256::digest(&manifest)));

        // Every referenced blob is now verified and stored. Pin the exact manifest bytes
        // durably immediately before the PUT: a retry can then confirm or resend this artifact
        // instead of inventing a new one from a fresh receipt.
        checkpoint
            .save_manifest(&expected, &manifest)
            .context("recording the exact OCI manifest intent")?;
        let committed = self
            .registry
            .put_manifest(&self.tag, &manifest)
            .context("committing the OCI manifest")?;
        ensure!(
            committed == expected,
            "the registry committed a different OCI manifest digest"
        );
        ensure!(
            self.registry
                .confirm_manifest(&expected)
                .context("confirming the committed manifest")?,
            "the registry does not hold the committed manifest bytes"
        );
        self.evidence = Some(committed);
        Ok(())
    }

    fn terminal_evidence(&self) -> &str {
        self.evidence
            .as_deref()
            .expect("the OCI transport committed before its evidence was read")
    }
}

fn oci_layer(file: &portstamp::uploader::DeliveryFile) -> Layer {
    Layer {
        title: file.title.clone(),
        custody: file.name.clone(),
        digest: format!("sha256:{}", file.sha256),
        size: file.bytes,
    }
}

enum SessionCheck {
    Open { confirmed: u64, location: String },
    Gone,
    Ambiguous,
}

enum CommitOutcome {
    Done,
    Restart,
}

#[derive(Debug, PartialEq, Eq)]
enum RangeObservation {
    Confirmed(u64),
    Ambiguous,
    Invalid,
}

/// Parses an inclusive upload `Range: 0-<end>` header into a confirmed byte count.
fn parse_range(value: &str) -> Option<u64> {
    let value = value.trim();
    if value.is_empty() || value.bytes().any(|byte| byte.is_ascii_whitespace()) {
        return None;
    }
    let (start, end) = value.split_once('-')?;
    if start != "0" || end.is_empty() || !end.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let end: u64 = end.parse().ok()?;
    end.checked_add(1)
}

/// Interprets a session status `Range` header. An empty Nexus session reports `0-0`; while our
/// submitted high-water is zero that means zero bytes, but once a chunk might have been sent it
/// is ambiguous and the caller must reopen the session conservatively instead of skipping byte
/// zero.
fn range_observation(value: &str, confirmed: u64, submitted: u64) -> RangeObservation {
    let reported = match parse_range(value) {
        Some(reported) => reported,
        None => return RangeObservation::Invalid,
    };
    if reported == 1 && confirmed == 0 {
        if submitted == 0 {
            return RangeObservation::Confirmed(0);
        }
        return RangeObservation::Ambiguous;
    }
    if reported >= confirmed && reported <= submitted {
        RangeObservation::Confirmed(reported)
    } else {
        RangeObservation::Invalid
    }
}

/// Interprets a `202` chunk response. Unlike a session status, we know the exact range that was
/// sent, so `0-0` after a one-byte first chunk is confirmed progress rather than the empty-session
/// sentinel. A response below that range is only trusted up to what it attests.
fn patch_range_observation(
    value: &str,
    confirmed: u64,
    submitted: u64,
    sent_end: u64,
) -> RangeObservation {
    let reported = match parse_range(value) {
        Some(reported) => reported,
        None => return RangeObservation::Invalid,
    };
    if reported == sent_end {
        return RangeObservation::Confirmed(reported);
    }
    if reported == 1 && confirmed == 0 {
        return RangeObservation::Ambiguous;
    }
    if reported >= confirmed && reported <= submitted {
        RangeObservation::Confirmed(reported)
    } else {
        RangeObservation::Invalid
    }
}

fn empty_upload_range(value: &str) -> bool {
    value.trim() == "0-0"
}

fn chunk_length(size: u64, offset: u64, chunk_bytes: u64) -> Result<u64> {
    ensure!(offset < size, "the upload offset is outside the blob");
    ensure!(chunk_bytes > 0, "the upload chunk size must be positive");
    Ok(chunk_bytes.min(size - offset))
}

fn validate_progress(progress: UploadProgress, size: u64, base: &str) -> Result<UploadProgress> {
    ensure!(
        progress.confirmed <= progress.submitted,
        "the upload checkpoint's confirmed offset is ahead of its submitted offset"
    );
    ensure!(
        progress.submitted <= size,
        "the upload checkpoint exceeds the authorized size"
    );
    let location = absolute_location(&progress.location, base)?;
    Ok(UploadProgress {
        location,
        confirmed: progress.confirmed,
        submitted: progress.submitted,
    })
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

fn failure_error(what: &'static str, failure: RequestFailure) -> anyhow::Error {
    match failure {
        RequestFailure::Guard(error) => {
            error.context(format!("checking the release capability before {what}"))
        }
        RequestFailure::Auth(error) => error,
        RequestFailure::Transport(kind) => anyhow!("{what}: the registry request {kind}"),
    }
}

fn transport_kind(error: &ureq::Error) -> &'static str {
    match error {
        ureq::Error::Timeout(_) => "timed out",
        ureq::Error::HostNotFound => "could not resolve the registry host",
        ureq::Error::Protocol(_) | ureq::Error::Http(_) => "failed at the HTTP protocol layer",
        ureq::Error::Io(_) => "failed the network connection",
        _ => "failed",
    }
}

fn read_bounded_body(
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

#[derive(Deserialize)]
struct TokenResponse {
    token: Option<String>,
    access_token: Option<String>,
}

fn response_challenge(response: &ureq::http::Response<ureq::Body>) -> Result<Option<Challenge>> {
    let mut basic = false;
    let mut bearer = None;
    for value in response.headers().get_all("www-authenticate") {
        let value = value
            .to_str()
            .context("the registry authentication challenge is not readable")?;
        ensure!(
            value.len() <= MAX_CHALLENGE_BYTES,
            "the registry authentication challenge is oversized"
        );
        match parse_challenge(value) {
            Some(Challenge::Basic) => basic = true,
            Some(challenge @ Challenge::Bearer { .. }) if bearer.is_none() => {
                bearer = Some(challenge);
            }
            _ => {}
        }
    }
    Ok(bearer.or_else(|| basic.then_some(Challenge::Basic)))
}

/// Splits one `WWW-Authenticate` value into the schemes this client understands. A Bearer
/// challenge's parameter list is parsed separately.
fn parse_challenge(header: &str) -> Option<Challenge> {
    let header = header.trim();
    let (scheme, rest) = match header.find(|character: char| character.is_ascii_whitespace()) {
        Some(index) => (&header[..index], header[index..].trim_start()),
        None => (header, ""),
    };
    if scheme.eq_ignore_ascii_case("basic") {
        Some(Challenge::Basic)
    } else if scheme.eq_ignore_ascii_case("bearer") {
        Some(parse_bearer_parameters(rest))
    } else {
        None
    }
}

fn parse_bearer_parameters(rest: &str) -> Challenge {
    let mut realm = None;
    let mut service = None;
    let mut key = String::new();
    let mut value = String::new();
    let mut in_value = false;
    let mut quoted = false;
    for character in rest.chars() {
        match character {
            '"' if in_value => quoted = !quoted,
            '=' if !in_value && !quoted => in_value = true,
            ',' if !quoted => {
                assign(&key, &value, &mut realm, &mut service);
                key.clear();
                value.clear();
                in_value = false;
            }
            character if in_value => value.push(character),
            character => key.push(character),
        }
    }
    assign(&key, &value, &mut realm, &mut service);
    Challenge::Bearer { realm, service }
}

fn assign(key: &str, value: &str, realm: &mut Option<String>, service: &mut Option<String>) {
    let key = key.trim();
    let value = value.trim();
    match key {
        "realm" if !value.is_empty() => *realm = Some(value.to_owned()),
        "service" if !value.is_empty() => *service = Some(value.to_owned()),
        _ => {}
    }
}

/// The origin of an authentication URL: lowercase scheme and authority, with no path, query or
/// fragment. Used both for a challenge realm and for an operator's trusted issuer.
fn origin_and_rest(value: &str) -> Result<(String, &str)> {
    ensure!(
        !value.is_empty()
            && !value
                .bytes()
                .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'\\'),
        "an authentication URL is not usable"
    );
    let (scheme, rest) = value
        .split_once("://")
        .context("an authentication URL has no scheme")?;
    let scheme = scheme.to_ascii_lowercase();
    ensure!(
        scheme == "https" || scheme == "http",
        "an authentication URL is not HTTP or HTTPS"
    );
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    ensure!(!authority.is_empty(), "an authentication URL names no host");
    ensure!(
        !authority.contains('@'),
        "an authentication URL carries credentials"
    );
    Ok((
        format!("{scheme}://{}", authority.to_ascii_lowercase()),
        &rest[end..],
    ))
}

fn origin_of(url: &str) -> Result<String> {
    let (origin, rest) = origin_and_rest(url)?;
    ensure!(
        !rest.contains('#'),
        "the registry Bearer realm carries a fragment"
    );
    Ok(origin)
}

/// Validates an operator-configured token issuer. The value must be a bare origin, never a URL
/// with a path or query.
pub fn issuer_origin(value: &str) -> Result<String> {
    let (origin, rest) = origin_and_rest(value)?;
    ensure!(
        rest.is_empty() || rest == "/",
        "a trusted token issuer must be a bare scheme and authority"
    );
    Ok(origin)
}

fn bearer_token_is_usable(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_TOKEN_RESPONSE
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b'=')
        })
}

fn absolute_location(location: &str, base: &str) -> Result<String> {
    ensure!(
        !location.is_empty(),
        "the registry returned an empty upload location"
    );
    ensure!(
        location.len() <= MAX_LOCATION_BYTES,
        "the registry returned an oversized upload location"
    );
    ensure!(
        !location
            .bytes()
            .any(|byte| byte.is_ascii_control() || byte == b' ' || byte == b'#'),
        "the registry returned an unusable upload location"
    );
    if let Some(path) = location.strip_prefix('/') {
        return Ok(format!("{base}/{path}"));
    }
    if let Some(rest) = location.strip_prefix(base) {
        ensure!(
            rest.starts_with('/'),
            "registry returned an upload location outside the destination"
        );
        return Ok(location.to_owned());
    }
    bail!("registry returned an upload location outside the destination")
}

fn with_digest(location: &str, digest: &str) -> Result<String> {
    ensure!(
        !location.contains('#'),
        "the upload location is not a usable URL"
    );
    let encoded = url_encode(digest);
    if location.contains('?') {
        Ok(format!("{location}&digest={encoded}"))
    } else {
        Ok(format!("{location}?digest={encoded}"))
    }
}

#[derive(Serialize)]
struct Manifest<'a> {
    #[serde(rename = "schemaVersion")]
    schema_version: u32,
    #[serde(rename = "mediaType")]
    media_type: &'static str,
    config: Descriptor<'a>,
    layers: Vec<Descriptor<'a>>,
    annotations: BTreeMap<String, String>,
}

#[derive(Serialize)]
struct Descriptor<'a> {
    #[serde(rename = "mediaType")]
    media_type: &'a str,
    digest: &'a str,
    size: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    annotations: Option<BTreeMap<String, String>>,
}

/// One authorized original in the order the ledger publishes it.
pub struct Layer {
    pub title: String,
    pub custody: String,
    pub digest: String,
    pub size: u64,
}

/// Builds the canonical OCI image manifest. Nothing time-dependent or random is included, so
/// the same authorization always produces the same bytes and the same manifest digest.
pub fn manifest(
    receipt_digest: &str,
    receipt_bytes: u64,
    layers: &[Layer],
    annotations: BTreeMap<String, String>,
) -> Result<Vec<u8>> {
    let config = Descriptor {
        media_type: RECEIPT_MEDIA_TYPE,
        digest: receipt_digest,
        size: receipt_bytes,
        annotations: None,
    };
    let mut described = Vec::with_capacity(layers.len());
    for layer in layers {
        let mut layer_annotations = BTreeMap::new();
        layer_annotations.insert(
            "org.opencontainers.image.title".to_owned(),
            layer.title.to_owned(),
        );
        layer_annotations.insert("org.portstamp.custody".to_owned(), layer.custody.to_owned());
        described.push(Descriptor {
            media_type: ORIGINAL_MEDIA_TYPE,
            digest: &layer.digest,
            size: layer.size,
            annotations: Some(layer_annotations),
        });
    }
    serde_json::to_vec(&Manifest {
        schema_version: 2,
        media_type: MANIFEST_MEDIA_TYPE,
        config,
        layers: described,
        annotations,
    })
    .context("encoding the OCI manifest")
}

fn base64(input: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let first = chunk[0];
        let second = chunk.get(1).copied();
        let third = chunk.get(2).copied();
        output.push(ALPHABET[(first >> 2) as usize] as char);
        output
            .push(ALPHABET[(((first & 0b11) << 4) | (second.unwrap_or(0) >> 4)) as usize] as char);
        match second {
            Some(second) => output.push(
                ALPHABET[(((second & 0b1111) << 2) | (third.unwrap_or(0) >> 6)) as usize] as char,
            ),
            None => output.push('='),
        }
        match third {
            Some(third) => output.push(ALPHABET[(third & 0b111111) as usize] as char),
            None => output.push('='),
        }
    }
    output
}

fn url_encode(value: &str) -> String {
    let mut encoded = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~' | b':' | b',') {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    encoded
}

impl Registry<'_> {
    /// A HEAD of the repository's manifest reference, authenticated with the credential the
    /// handshake produced. Some registries answer `/v2/` 200 and then challenge the protected
    /// repository; that challenge is answered once with the same bounded scope the delivery
    /// uses. No body, no upload session, no mutation.
    fn head_manifest_status(&mut self, reference: &str) -> Result<u16> {
        let url = format!("{}/v2/{}/manifests/{reference}", self.base, self.repository);
        for attempt in 0..2 {
            let authorization = self.auth.header().to_owned();
            let response = match self
                .agent
                .head(&url)
                .header("Authorization", &authorization)
                .call()
            {
                Ok(response) => response,
                Err(error) => bail!(
                    "probing the registry manifest: the registry request {}",
                    transport_kind(&error)
                ),
            };
            let status = response.status().as_u16();
            if status == 401
                && attempt == 0
                && let Some(challenge) = response_challenge(&response)?
            {
                self.apply_challenge(challenge)?;
                continue;
            }
            return Ok(status);
        }
        unreachable!("the manifest probe loop returns on its second attempt")
    }
}

/// The OCI preflight: authenticate against the destination (the challenge handshake obtains a
/// token for this repository's pull and push scope) and HEAD a manifest reference. A 200 or 404
/// answer is a pass (a repository with no such manifest answers 404); 401, 403 and transport
/// errors fail. Nothing is written, uploaded or deleted.
pub fn preflight(
    text: &str,
    credential: &str,
    trusted_issuers: &[String],
    timeout: Duration,
) -> Result<serde_json::Value> {
    let destination = Destination::parse(text)?;
    let guard = || Ok(());
    let mut registry =
        Registry::connect(&destination, credential, trusted_issuers, timeout, &guard)?;
    let status = registry.head_manifest_status("portstamp-preflight")?;
    match status {
        200 | 404 => Ok(serde_json::json!({
            "scheme": "oci",
            "destination": text,
            "token_obtained": true,
            "manifest_head_status": status,
        })),
        other => bail!("registry manifest HEAD answered status {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations_are_strict_and_plaintext_is_loopback_only() {
        let tls = Destination::parse("oci://nexus.example:8443/quarantine/releases").expect("tls");
        assert_eq!(tls.base, "https://nexus.example:8443");
        assert_eq!(tls.repository, "quarantine/releases");
        let plain = Destination::parse("oci+http://127.0.0.1:8081/quarantine").expect("loopback");
        assert_eq!(plain.base, "http://127.0.0.1:8081");
        for broken in [
            "https://nexus.example/quarantine",
            "oci://nexus.example",
            "oci+http://nexus.example/quarantine",
            "oci://nexus.example/Quarantine",
            "oci://user@nexus.example/quarantine",
            "oci://nexus.example/quarantine?x=1",
        ] {
            assert!(Destination::parse(broken).is_err(), "{broken}");
        }
    }

    #[test]
    fn challenges_parse_quoted_values_and_schemes() {
        let challenge = parse_challenge(
            "Bearer realm=\"https://nexus.example/service/rest/v1/docker/auth\",service=\"nexus.example\",scope=\"repository:quarantine:pull,push\"",
        )
        .expect("challenge");
        match challenge {
            Challenge::Bearer { realm, service } => {
                assert_eq!(
                    realm.as_deref(),
                    Some("https://nexus.example/service/rest/v1/docker/auth")
                );
                assert_eq!(service.as_deref(), Some("nexus.example"));
            }
            Challenge::Basic => panic!("expected a Bearer challenge"),
        }
        assert!(matches!(
            parse_challenge("basic realm=\"registry\""),
            Some(Challenge::Basic)
        ));
        assert!(matches!(
            parse_challenge("Bearer realm=\"https://nexus.example/token\""),
            Some(Challenge::Bearer { .. })
        ));
        assert!(parse_challenge("Negotiate").is_none());
    }

    #[test]
    fn token_issuers_are_bare_http_origins() {
        assert_eq!(
            origin_of("https://NEXUS.example:8443/service/rest/v1/docker/auth?x=1")
                .expect("realm origin"),
            "https://nexus.example:8443"
        );
        assert_eq!(
            issuer_origin("https://auth.example:9443").expect("issuer"),
            "https://auth.example:9443"
        );
        assert_eq!(
            issuer_origin("http://127.0.0.1:8081/").expect("loopback issuer"),
            "http://127.0.0.1:8081"
        );
        for broken in [
            "ftp://auth.example/token",
            "https://user:pass@auth.example/token",
            "https://auth.example/token#fragment",
            "https://auth.example/token path",
            "/token",
            "auth.example",
        ] {
            assert!(origin_of(broken).is_err(), "{broken}");
        }
        for broken in [
            "ftp://auth.example",
            "https://user:pass@auth.example",
            "https://auth.example/token",
            "https://auth.example?scope=x",
            "https://auth.example/#fragment",
            "auth.example",
        ] {
            assert!(issuer_origin(broken).is_err(), "{broken}");
        }
    }

    #[test]
    fn bearer_tokens_must_be_header_safe() {
        assert!(bearer_token_is_usable("abc.DEF-123_~+/="));
        assert!(!bearer_token_is_usable(""));
        assert!(!bearer_token_is_usable("has space"));
        assert!(!bearer_token_is_usable("line\nbreak"));
        assert!(!bearer_token_is_usable(&"a".repeat(MAX_TOKEN_RESPONSE + 1)));
    }

    #[test]
    fn basic_credentials_use_standard_base64() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
    }

    #[test]
    fn upload_locations_cannot_leave_the_destination() {
        let base = "https://nexus.example:8443";
        assert_eq!(
            absolute_location("/v2/x/blobs/uploads/1", base).expect("relative"),
            "https://nexus.example:8443/v2/x/blobs/uploads/1"
        );
        assert_eq!(
            absolute_location("https://nexus.example:8443/v2/x/blobs/uploads/1", base)
                .expect("absolute"),
            "https://nexus.example:8443/v2/x/blobs/uploads/1"
        );
        assert_eq!(
            absolute_location("/v2/x/blobs/uploads/1?_state=abc&digest=sha256:def", base)
                .expect("query"),
            "https://nexus.example:8443/v2/x/blobs/uploads/1?_state=abc&digest=sha256:def"
        );
        assert!(absolute_location("https://nexus.example:8443.evil/v2/x", base).is_err());
        assert!(absolute_location("https://elsewhere/v2/x", base).is_err());
        assert!(absolute_location("/v2/x#fragment", base).is_err());
        assert!(absolute_location("/v2/x\r\nHeader: y", base).is_err());
        assert_eq!(
            with_digest("/upload?x=1", "sha256:abc").expect("digest"),
            "/upload?x=1&digest=sha256:abc"
        );
        assert_eq!(
            with_digest("/upload", "sha256:abc").expect("digest"),
            "/upload?digest=sha256:abc"
        );
    }

    #[test]
    fn inclusive_ranges_never_skip_an_ambiguous_zero() {
        assert_eq!(
            range_observation("0-0", 0, 0),
            RangeObservation::Confirmed(0)
        );
        assert_eq!(
            range_observation("0-0", 0, 65536),
            RangeObservation::Ambiguous
        );
        assert_eq!(
            range_observation("0-0", 1, 65536),
            RangeObservation::Confirmed(1)
        );
        assert_eq!(
            range_observation("0-65535", 0, 131072),
            RangeObservation::Confirmed(65536)
        );
        assert_eq!(
            range_observation("0-131071", 65536, 131072),
            RangeObservation::Confirmed(131072)
        );
        assert_eq!(
            range_observation("0-131072", 0, 131072),
            RangeObservation::Invalid
        );
        assert_eq!(
            range_observation("0-0", 2, 65536),
            RangeObservation::Invalid
        );
        assert_eq!(
            range_observation("1-5", 0, 65536),
            RangeObservation::Invalid
        );
        assert_eq!(
            range_observation("bytes=0-5", 0, 65536),
            RangeObservation::Invalid
        );
        assert_eq!(
            range_observation("0-18446744073709551615", 0, u64::MAX),
            RangeObservation::Invalid
        );
        // A one-byte first chunk also reports 0-0, but after our own PATCH that is exact
        // confirmation rather than the empty-session sentinel.
        assert_eq!(
            patch_range_observation("0-0", 0, 1, 1),
            RangeObservation::Confirmed(1)
        );
        assert_eq!(
            patch_range_observation("0-0", 0, 65536, 65536),
            RangeObservation::Ambiguous
        );
        assert_eq!(
            patch_range_observation("0-65535", 0, 65536, 65536),
            RangeObservation::Confirmed(65536)
        );
        assert_eq!(
            patch_range_observation("0-65535", 0, 131072, 131072),
            RangeObservation::Confirmed(65536)
        );
        assert_eq!(
            patch_range_observation("0-131072", 0, 65536, 65536),
            RangeObservation::Invalid
        );
        assert!(empty_upload_range("0-0"));
        assert!(!empty_upload_range("0-1"));
    }

    #[test]
    fn chunk_spans_cover_short_and_final_boundaries_exactly() {
        assert_eq!(chunk_length(10, 0, 4).expect("full"), 4);
        assert_eq!(chunk_length(10, 4, 4).expect("full"), 4);
        assert_eq!(chunk_length(10, 8, 4).expect("short"), 2);
        assert_eq!(chunk_length(10, 9, 4).expect("one byte"), 1);
        assert!(chunk_length(10, 10, 4).is_err());
        assert!(chunk_length(10, 0, 0).is_err());
    }

    #[test]
    fn checkpoints_are_bounded_and_stay_on_the_destination() {
        let base = "https://nexus.example:8443";
        let progress = UploadProgress {
            location: "https://nexus.example:8443/v2/x/blobs/uploads/1?_state=abc".into(),
            confirmed: 10,
            submitted: 20,
        };
        assert!(
            validate_progress(
                UploadProgress {
                    location: progress.location.clone(),
                    confirmed: progress.confirmed,
                    submitted: progress.submitted,
                },
                20,
                base
            )
            .is_ok()
        );
        for (confirmed, submitted) in [(21, 20), (0, 21)] {
            assert!(
                validate_progress(
                    UploadProgress {
                        location: progress.location.clone(),
                        confirmed,
                        submitted,
                    },
                    20,
                    base
                )
                .is_err()
            );
        }
        assert!(
            validate_progress(
                UploadProgress {
                    location: "https://elsewhere/v2/x".into(),
                    confirmed: 0,
                    submitted: 0,
                },
                20,
                base
            )
            .is_err()
        );
    }

    #[test]
    fn digests_and_tags_are_strict() {
        assert!(validate_digest(&format!("sha256:{}", "a".repeat(64))).is_ok());
        assert!(validate_digest(&format!("sha256:{}", "A".repeat(64))).is_err());
        assert!(validate_digest("sha512:abc").is_err());
        assert!(validate_tag("job-17").is_ok());
        assert!(validate_tag("").is_err());
        assert!(validate_tag("job/17").is_err());
        assert!(validate_tag("job 17").is_err());
    }

    #[test]
    fn the_manifest_is_deterministic_and_binds_every_annotation() {
        let mut annotations = BTreeMap::new();
        annotations.insert("org.portstamp.job".into(), "1".into());
        let layers = [Layer {
            title: "dump.sql".into(),
            custody: "original/0000".into(),
            digest: "sha256:aaaa".into(),
            size: 10,
        }];
        let first = manifest("sha256:bbbb", 20, &layers, annotations.clone()).expect("manifest");
        let second = manifest("sha256:bbbb", 20, &layers, annotations).expect("manifest");
        assert_eq!(first, second);
        let digest = hex::encode(Sha256::digest(&first));
        assert_eq!(digest.len(), 64);
        let changed = [Layer {
            title: "dump.sql".into(),
            custody: "original/0000".into(),
            digest: "sha256:cccc".into(),
            size: 10,
        }];
        let mut other = BTreeMap::new();
        other.insert("org.portstamp.job".into(), "1".into());
        assert_ne!(
            manifest("sha256:bbbb", 20, &changed, other).expect("manifest"),
            first
        );
    }
}
