//! The delivery transport boundary.
//!
//! `deliver` validates the handoff, guards the capability and verifies every bound descriptor;
//! it does not know how a destination stores those bytes. A `Transport` owns one authenticated
//! destination and performs the operations a delivery needs: resume a manifest a previous attempt
//! pinned, upload one original, upload the receipt, and commit the manifest set. The terminal
//! evidence it returns is what jobd records in the delivery's `oci_manifest_digest` column, which
//! keeps its historical name while carrying the destination's own commit identity.
//!
//! Only destinations with a transport are accepted. An unknown scheme is refused by name before
//! any credential is used, so an operator sees exactly which destination was not understood.

use anyhow::{Context, Result, bail, ensure};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::time::{SystemTime, UNIX_EPOCH};

use sha2::{Digest, Sha256};

use portstamp::uploader::{DeliveryFile, DeliveryHeader, OCI_HTTP_SCHEME, OCI_SCHEME};

use crate::checkpoint::Checkpoint;
use crate::options::Config;

/// The capability guard every transport runs before a request can reach the destination. It must
/// be safe to call from a worker thread: a transport may upload parts concurrently.
pub type Guard<'a> = &'a (dyn Fn() -> Result<()> + Send + Sync);

const HASH_BUFFER: usize = 1024 * 1024;
const MAX_SCHEME_BYTES: usize = 32;

/// Everything a transport needs to describe the authorized delivery: the validated header and
/// the bound originals in ledger order, never anything a worker supplied.
pub struct DeliveryBinding<'a> {
    pub header: &'a DeliveryHeader,
    pub originals: &'a [DeliveryFile],
}

/// One authenticated destination. Implementations are driven only after the capability and the
/// bound bytes were checked, and they run the capability guard before every request that reaches
/// the destination.
pub trait Transport {
    /// Confirms a manifest a previous attempt pinned durably, or resends those exact bytes.
    /// Returns true when that attempt is now committed; `terminal_evidence` is then set.
    fn resume(&mut self, checkpoint: &mut Checkpoint) -> Result<bool>;

    /// Uploads one verified original. The caller has checked its size and digest and holds the
    /// capability; the transport records recoverable progress in the checkpoint.
    fn upload_original(
        &mut self,
        file: File,
        digest: &str,
        size: u64,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
    ) -> Result<()>;

    /// Uploads the verified receipt. A transport may store it as the manifest's config object.
    fn upload_receipt(
        &mut self,
        file: File,
        digest: &str,
        size: u64,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
    ) -> Result<()>;

    /// Pins the exact manifest intent durably, commits it, and confirms the destination holds
    /// those bytes. On success `terminal_evidence` returns the commit identity.
    fn commit(&mut self, binding: &DeliveryBinding<'_>, checkpoint: &mut Checkpoint) -> Result<()>;

    /// The destination's terminal commit identity: the digest jobd records as the delivery's
    /// `oci_manifest_digest`. Only valid after `resume` returned true or `commit` succeeded.
    fn terminal_evidence(&self) -> &str;
}

/// Returns the transport for a destination. The scheme is dispatched before any credential is
/// touched; an unknown scheme is refused by name.
pub fn open<'a>(
    text: &str,
    job: i64,
    credential: &str,
    config: &Config,
    guard: Guard<'a>,
) -> Result<Box<dyn Transport + 'a>> {
    if text.starts_with(OCI_SCHEME) || text.starts_with(OCI_HTTP_SCHEME) {
        return Ok(Box::new(crate::registry::OciTransport::connect(
            text,
            job,
            credential,
            std::time::Duration::from_secs(config.request_timeout_secs),
            &config.token_issuers,
            guard,
        )?));
    }
    if text.starts_with(crate::s3::S3_SCHEME) {
        return Ok(Box::new(crate::s3::S3Transport::connect(
            text, job, credential, config, guard,
        )?));
    }
    if text.starts_with(crate::nfs::NFS_SCHEME) {
        return Ok(Box::new(crate::nfs::NfsTransport::connect(
            text, job, credential, config, guard,
        )?));
    }
    let scheme: String = text
        .split_once("://")
        .map_or(text, |(scheme, _)| scheme)
        .chars()
        .filter(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '+' | '-' | '.')
        })
        .take(MAX_SCHEME_BYTES)
        .collect();
    bail!("release destination scheme {scheme:?} is not a supported transport")
}

/// The prefix every resumable upload location for this destination must stay under. Checkpoint
/// state is scheme-agnostic: OCI maps its `oci://` destination to the HTTP base its client uses,
/// while another scheme keeps the destination itself. The transport still owns parsing its
/// location; this only bounds what a checkpoint may replay.
pub fn destination_base(text: &str) -> Result<String> {
    if text.starts_with(OCI_SCHEME) || text.starts_with(OCI_HTTP_SCHEME) {
        return crate::registry::Destination::parse(text).map(|destination| destination.base);
    }
    if text.starts_with(crate::s3::S3_SCHEME) {
        return crate::s3::S3Destination::parse(text).map(|destination| destination.base());
    }
    if text.starts_with(crate::nfs::NFS_SCHEME) {
        return crate::nfs::NfsDestination::parse(text).map(|destination| destination.base);
    }
    let (scheme, rest) = text
        .split_once("://")
        .context("release destination must name a scheme and a location")?;
    ensure!(!scheme.is_empty(), "release destination names no scheme");
    ensure!(
        scheme
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'-' | b'.')),
        "release destination scheme is not usable"
    );
    let end = rest
        .find(|character: char| {
            character.is_ascii_whitespace()
                || character.is_control()
                || matches!(character, '?' | '#')
        })
        .unwrap_or(rest.len());
    let location = rest[..end].trim_end_matches('/');
    ensure!(
        !location.is_empty(),
        "release destination names no location"
    );
    ensure!(
        !location.contains('@') && !location.contains('\\'),
        "release destination carries unsupported components"
    );
    Ok(format!("{scheme}://{location}"))
}

/// Verifies a descriptor's exact size and SHA-256 and rewinds it for upload.
pub fn verify_file(file: &mut File, size: u64, digest: &str) -> Result<()> {
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file() && metadata.len() == size,
        "a bound file no longer has its declared size"
    );
    file.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER];
    let mut total = 0u64;
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        hasher.update(&buffer[..read]);
    }
    ensure!(total == size, "a bound file changed while hashing");
    let observed = hex::encode(hasher.finalize());
    ensure!(
        observed == digest,
        "a bound file does not match the authorized digest"
    );
    file.seek(SeekFrom::Start(0))?;
    Ok(())
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}
