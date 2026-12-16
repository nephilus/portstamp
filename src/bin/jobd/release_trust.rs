//! The pinned release approver key and its allowed destinations. A release decision is accepted
//! only when its exact UTF-8 bytes carry a valid Ed25519 signature by the key provisioned at
//! startup, and only when the signed body names the configured policy and a destination the
//! policy permits. Recording an authorization delivers nothing.

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

use portstamp::release::{
    MAX_DECISION_BYTES, MAX_DESTINATION_BYTES, MAX_JUSTIFICATION_BYTES, ReleaseDecision,
    ReleaseTrustFile, bounded, check_decision_scheme, check_decision_scheme_fields, is_lower_hex,
};

/// The trust file is one small JSON object; anything larger is refused unread.
const TRUST_BYTES: u64 = 16 * 1024;

/// DER SubjectPublicKeyInfo: Ed25519 OID 1.3.101.112, no parameters, 32 key bytes.
const ED25519_SPKI: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";

/// A loaded, pinned release approver key. The DER bytes are verified once and every decision is
/// checked against exactly those bytes, never against the file on disk again.
#[derive(Clone)]
pub(crate) struct ReleaseTrust {
    pub policy_id: String,
    pub policy_sha256: String,
    pub approver: String,
    pub key_sha256: String,
    pub destinations: Vec<String>,
    der: Vec<u8>,
}

impl ReleaseTrust {
    /// Loads the trust file bound to the startup path. It must be an absolute path to a regular
    /// file reached without following a symlink, not group- or world-writable, and owned by root
    /// or by the effective user.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        ensure!(
            path.is_absolute(),
            "release trust file path must be absolute"
        );
        ensure!(
            path.as_os_str().as_encoded_bytes().last() != Some(&b'/')
                && !path.as_os_str().as_encoded_bytes().contains(&0),
            "release trust file path must name one file"
        );
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("opening release trust file {}", path.display()))?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file(),
            "release trust file {} is not a regular file",
            path.display()
        );
        ensure!(
            meta.mode() & 0o022 == 0,
            "release trust file must not be group- or world-writable"
        );
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        ensure!(
            meta.uid() == 0 || meta.uid() == euid,
            "release trust file must be owned by root or uid {euid}"
        );
        let mut bytes = Vec::new();
        file.take(TRUST_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading release trust file {}", path.display()))?;
        ensure!(
            bytes.len() as u64 <= TRUST_BYTES,
            "release trust file exceeds {TRUST_BYTES} bytes"
        );
        let trust: ReleaseTrustFile =
            serde_json::from_slice(&bytes).context("decoding release trust file")?;
        trust.validate()?;
        let der = decode_key(&trust.public_key_pem)?;
        Ok(Self {
            policy_id: trust.policy_id,
            policy_sha256: hex::encode(Sha256::digest(&bytes)),
            approver: trust.approver,
            key_sha256: hex::encode(Sha256::digest(&der)),
            destinations: trust.destinations,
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
        destinations: Vec<String>,
    ) -> Self {
        Self {
            policy_id,
            policy_sha256,
            approver,
            key_sha256,
            destinations,
            der: Vec::new(),
        }
    }

    /// Verifies `signature_hex` (128 lowercase hex digits, a raw 64-byte detached Ed25519
    /// signature) over the exact UTF-8 `body` bytes with the pinned key, then parses the strict
    /// signed body and checks the fields this key is allowed to sign.
    pub(crate) fn verify(&self, body: &str, signature_hex: &str) -> Result<ReleaseDecision> {
        ensure!(
            body.len() <= MAX_DECISION_BYTES,
            "release decision exceeds {MAX_DECISION_BYTES} bytes"
        );
        ensure!(
            signature_hex.len() == 128 && is_lower_hex(signature_hex, 128),
            "release decision signature must be 64 bytes of lowercase hex"
        );
        let signature =
            hex::decode(signature_hex).context("decoding release decision signature")?;
        let staging = tempfile::Builder::new()
            .prefix("release-verify")
            .tempdir()
            .context("creating release verification directory")?;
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
            "release decision signature verification failed"
        );
        let decision: ReleaseDecision =
            serde_json::from_str(body).context("decoding signed release decision")?;
        check_decision_scheme_fields(body, &decision)?;
        self.check(&decision)?;
        Ok(decision)
    }

    fn check(&self, decision: &ReleaseDecision) -> Result<()> {
        ensure!(
            decision.policy_id == self.policy_id,
            "release decision names policy {} but this approver is pinned to {}",
            decision.policy_id,
            self.policy_id
        );
        // A release request id is a full 256-bit value, unlike the waiver's 128-bit id.
        ensure!(
            is_lower_hex(&decision.request_id, 64),
            "release request id in decision must be 64 lowercase hex characters"
        );
        ensure!(
            is_lower_hex(&decision.request_sha256, 64),
            "invalid release request digest in decision"
        );
        ensure!(
            bounded(&decision.destination, MAX_DESTINATION_BYTES)
                && self
                    .destinations
                    .iter()
                    .any(|destination| destination == &decision.destination),
            "release decision names a destination the policy does not permit"
        );
        let destination_scheme =
            portstamp::preflight::validate_destination_syntax(&decision.destination)?;
        check_decision_scheme(decision, destination_scheme)?;
        ensure!(
            bounded(&decision.justification, MAX_JUSTIFICATION_BYTES),
            "release justification must be nonempty, trimmed, at most {MAX_JUSTIFICATION_BYTES} bytes, and contain no control characters"
        );
        ensure!(
            decision.issued_unix > 0 && decision.expires_unix > decision.issued_unix,
            "invalid release decision validity window"
        );
        Ok(())
    }
}

/// Converts the pinned PEM text to DER with the fixed system OpenSSL and checks it is exactly an
/// Ed25519 SubjectPublicKeyInfo. The returned bytes are the identity of the approver key.
fn decode_key(pem: &str) -> Result<Vec<u8>> {
    ensure!(
        pem.len() <= 4096
            && pem.starts_with("-----BEGIN PUBLIC KEY-----")
            && pem.trim_end().ends_with("-----END PUBLIC KEY-----"),
        "release trust public key must be a single PEM public key"
    );
    let staging = tempfile::Builder::new()
        .prefix("release-key")
        .tempdir()
        .context("creating release key directory")?;
    let pem_path = staging.path().join("approver.pem");
    fs::write(&pem_path, pem.as_bytes())?;
    let key = Command::new("/usr/bin/openssl")
        .args(["pkey", "-pubin", "-inform", "PEM", "-outform", "DER", "-in"])
        .arg(&pem_path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .output()
        .context("reading the release approver key with OpenSSL")?;
    ensure!(
        key.status.success()
            && key.stdout.len() == ED25519_SPKI.len() + 32
            && key.stdout.starts_with(ED25519_SPKI),
        "release approver key must be an Ed25519 public key in PEM format"
    );
    Ok(key.stdout)
}
