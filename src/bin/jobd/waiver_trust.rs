//! The pinned waiver approver key. A decision is accepted only when its exact UTF-8 bytes carry a
//! valid Ed25519 signature by the key provisioned at startup, and only when the signed body names
//! the configured policy. This is report-only: an accepted decision does not authorize transfer.

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

use portstamp::waiver::{
    DECISION_FORMAT, MAX_DECISION_BYTES, MAX_JUSTIFICATION_BYTES, WaiverDecision,
};

/// The trust file is one small JSON object; anything larger is refused unread.
const TRUST_BYTES: u64 = 16 * 1024;
const MAX_FIELD_BYTES: usize = 128;
const MAX_CLASSES: usize = 64;

/// DER SubjectPublicKeyInfo: Ed25519 OID 1.3.101.112, no parameters, 32 key bytes.
const ED25519_SPKI: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    policy_id: String,
    approver: String,
    public_key_pem: String,
    file_classes: Vec<String>,
    allow_limited_chunk_evidence: bool,
}

/// A loaded, pinned approver key. The DER bytes are verified once and every decision is checked
/// against exactly those bytes, never against the file on disk again.
pub(crate) struct Trust {
    pub policy_id: String,
    pub policy_sha256: String,
    pub approver: String,
    pub key_sha256: String,
    pub file_classes: Vec<String>,
    pub allow_limited_chunk_evidence: bool,
    der: Vec<u8>,
}

impl Trust {
    /// Loads the trust file bound to the startup path. It must be an absolute path to a regular
    /// file reached without following a symlink, not group- or world-writable, and owned by root
    /// or by the effective user.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        ensure!(
            path.is_absolute(),
            "waiver trust file path must be absolute"
        );
        // The same bytes must be the path the caller wrote: a path with a trailing separator or
        // an embedded NUL is refused before it reaches the filesystem.
        ensure!(
            path.as_os_str().as_encoded_bytes().last() != Some(&b'/')
                && !path.as_os_str().as_encoded_bytes().contains(&0),
            "waiver trust file path must name one file"
        );
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("opening waiver trust file {}", path.display()))?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file(),
            "waiver trust file {} is not a regular file",
            path.display()
        );
        ensure!(
            meta.mode() & 0o022 == 0,
            "waiver trust file must not be group- or world-writable"
        );
        let euid = effective_uid();
        ensure!(
            meta.uid() == 0 || meta.uid() == euid,
            "waiver trust file must be owned by root or uid {euid}"
        );
        let mut bytes = Vec::new();
        file.take(TRUST_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading waiver trust file {}", path.display()))?;
        ensure!(
            bytes.len() as u64 <= TRUST_BYTES,
            "waiver trust file exceeds {TRUST_BYTES} bytes"
        );
        let trust: TrustFile =
            serde_json::from_slice(&bytes).context("decoding waiver trust file")?;
        trust.validate()?;
        let der = decode_key(&trust.public_key_pem)?;
        Ok(Self {
            policy_id: trust.policy_id,
            policy_sha256: hex::encode(Sha256::digest(&bytes)),
            approver: trust.approver,
            key_sha256: hex::encode(Sha256::digest(&der)),
            file_classes: trust.file_classes,
            allow_limited_chunk_evidence: trust.allow_limited_chunk_evidence,
            der,
        })
    }

    /// A trust value for unit tests that exercise scope rules without a key file. The DER bytes
    /// are empty, so no signature ever verifies against it.
    #[cfg(test)]
    pub(crate) fn from_parts(
        policy_id: String,
        policy_sha256: String,
        approver: String,
        key_sha256: String,
        file_classes: Vec<String>,
        allow_limited_chunk_evidence: bool,
    ) -> Self {
        Self {
            policy_id,
            policy_sha256,
            approver,
            key_sha256,
            file_classes,
            allow_limited_chunk_evidence,
            der: Vec::new(),
        }
    }

    /// Verifies `signature_hex` (128 lowercase hex digits, a raw 64-byte detached Ed25519
    /// signature) over the exact UTF-8 `body` bytes with the pinned key, then parses the strict
    /// signed body and checks the fields this key is allowed to sign.
    pub(crate) fn verify(&self, body: &str, signature_hex: &str) -> Result<WaiverDecision> {
        ensure!(
            body.len() <= MAX_DECISION_BYTES,
            "waiver decision exceeds {MAX_DECISION_BYTES} bytes"
        );
        ensure!(
            signature_hex.len() == 128
                && signature_hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "waiver decision signature must be 64 bytes of lowercase hex"
        );
        let signature = hex::decode(signature_hex).context("decoding waiver decision signature")?;
        let staging = tempfile::Builder::new()
            .prefix("waiver-verify")
            .tempdir()
            .context("creating waiver verification directory")?;
        let key_path = staging.path().join("approver.der");
        let body_path = staging.path().join("decision.json");
        let sig_path = staging.path().join("decision.sig");
        fs::write(&key_path, &self.der)?;
        fs::write(&body_path, body.as_bytes())?;
        fs::write(&sig_path, &signature)?;
        let result = Command::new("/usr/bin/openssl")
            .args([
                "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey",
            ])
            .arg(&key_path)
            .arg("-in")
            .arg(&body_path)
            .arg("-sigfile")
            .arg(&sig_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env_clear()
            .status()
            .context("running OpenSSL Ed25519 verification")?;
        ensure!(
            result.success(),
            "waiver decision signature verification failed"
        );
        let decision: WaiverDecision =
            serde_json::from_str(body).context("decoding signed waiver decision")?;
        self.check(&decision)?;
        Ok(decision)
    }

    fn check(&self, decision: &WaiverDecision) -> Result<()> {
        ensure!(
            decision.format == DECISION_FORMAT,
            "unsupported waiver decision format"
        );
        ensure!(
            decision.policy_id == self.policy_id,
            "waiver decision names policy {} but this approver is pinned to {}",
            decision.policy_id,
            self.policy_id
        );
        ensure!(
            is_lower_hex(&decision.request_id, 32),
            "waiver request id in decision must be 32 lowercase hex characters"
        );
        ensure!(
            is_lower_hex(&decision.request_sha256, 64),
            "invalid waiver request digest in decision"
        );
        ensure!(
            bounded(&decision.justification, MAX_JUSTIFICATION_BYTES),
            "waiver justification must be nonempty, trimmed, at most {MAX_JUSTIFICATION_BYTES} bytes, and contain no control characters"
        );
        ensure!(
            decision.issued_unix > 0 && decision.expires_unix > decision.issued_unix,
            "invalid waiver decision validity window"
        );
        Ok(())
    }
}

impl TrustFile {
    fn validate(&self) -> Result<()> {
        ensure!(
            bounded(&self.policy_id, MAX_FIELD_BYTES),
            "waiver trust policy id must be nonempty, trimmed, at most {MAX_FIELD_BYTES} bytes, and contain no control characters"
        );
        ensure!(
            bounded(&self.approver, MAX_FIELD_BYTES),
            "waiver trust approver must be nonempty, trimmed, at most {MAX_FIELD_BYTES} bytes, and contain no control characters"
        );
        ensure!(
            !self.file_classes.is_empty() && self.file_classes.len() <= MAX_CLASSES,
            "waiver trust must list between 1 and {MAX_CLASSES} file classes"
        );
        for class in &self.file_classes {
            ensure!(
                bounded(class, MAX_FIELD_BYTES),
                "waiver trust file class must be nonempty, trimmed, at most {MAX_FIELD_BYTES} bytes, and contain no control characters"
            );
        }
        Ok(())
    }
}

fn bounded(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value == value.trim()
        && !value.chars().any(char::is_control)
}

fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Converts the pinned PEM text to DER with the fixed system OpenSSL and checks it is exactly an
/// Ed25519 SubjectPublicKeyInfo. The returned bytes are the identity of the approver key.
fn decode_key(pem: &str) -> Result<Vec<u8>> {
    ensure!(
        pem.len() <= 4096
            && pem.starts_with("-----BEGIN PUBLIC KEY-----")
            && pem.trim_end().ends_with("-----END PUBLIC KEY-----"),
        "waiver trust public key must be a single PEM public key"
    );
    let staging = tempfile::Builder::new()
        .prefix("waiver-key")
        .tempdir()
        .context("creating waiver key directory")?;
    let pem_path = staging.path().join("approver.pem");
    fs::write(&pem_path, pem.as_bytes())?;
    let key = Command::new("/usr/bin/openssl")
        .args(["pkey", "-pubin", "-inform", "PEM", "-outform", "DER", "-in"])
        .arg(&pem_path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .output()
        .context("reading the waiver approver key with OpenSSL")?;
    ensure!(
        key.status.success()
            && key.stdout.len() == ED25519_SPKI.len() + 32
            && key.stdout.starts_with(ED25519_SPKI),
        "waiver approver key must be an Ed25519 public key in PEM format"
    );
    Ok(key.stdout)
}
