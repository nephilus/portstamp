//! The pinned ST key for audit-hold clearance, and the detached-signature check over the exact
//! clearance bytes. This is a separate key from the waiver and release approvers: an approval
//! signature can never clear an audit hold, and a clearance signature authorizes nothing else.

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

use portstamp::audit::{
    CLEARANCE_FORMAT, Clearance, MAX_CLEARANCE_BYTES, MAX_CLEARANCE_JUSTIFICATION_BYTES,
};

const TRUST_BYTES: u64 = 16 * 1024;
const MAX_FIELD_BYTES: usize = 128;

/// DER SubjectPublicKeyInfo: Ed25519 OID 1.3.101.112, no parameters, 32 key bytes.
const ED25519_SPKI: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustFile {
    st: String,
    public_key_pem: String,
}

pub(crate) struct AuditTrust {
    pub st: String,
    pub key_sha256: String,
    der: Vec<u8>,
}

impl AuditTrust {
    /// Loads the operator-provisioned trust file. It must be an absolute path to a regular file
    /// reached without following a symlink, not group- or world-writable, and owned by root or by
    /// the effective user.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        ensure!(path.is_absolute(), "audit trust file path must be absolute");
        ensure!(
            path.as_os_str().as_encoded_bytes().last() != Some(&b'/')
                && !path.as_os_str().as_encoded_bytes().contains(&0),
            "audit trust file path must name one file"
        );
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("opening audit trust file {}", path.display()))?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file(),
            "audit trust file {} is not a regular file",
            path.display()
        );
        ensure!(
            meta.mode() & 0o022 == 0,
            "audit trust file must not be group- or world-writable"
        );
        let euid = effective_uid();
        ensure!(
            meta.uid() == 0 || meta.uid() == euid,
            "audit trust file must be owned by root or uid {euid}"
        );
        let mut bytes = Vec::new();
        file.take(TRUST_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading audit trust file {}", path.display()))?;
        ensure!(
            bytes.len() as u64 <= TRUST_BYTES,
            "audit trust file exceeds {TRUST_BYTES} bytes"
        );
        let trust: TrustFile =
            serde_json::from_slice(&bytes).context("decoding audit trust file")?;
        ensure!(
            bounded(&trust.st, MAX_FIELD_BYTES),
            "audit trust ST name must be nonempty, trimmed, at most {MAX_FIELD_BYTES} bytes, and contain no control characters"
        );
        let der = decode_key(&trust.public_key_pem)?;
        Ok(Self {
            st: trust.st,
            key_sha256: hex::encode(Sha256::digest(&der)),
            der,
        })
    }

    /// Verifies `signature_hex` (128 lowercase hex digits, a raw 64-byte detached Ed25519
    /// signature) over the exact UTF-8 `body` bytes with the pinned key, then parses the strict
    /// signed body. Field binding to the hold and live probe happens in `audit::clear`.
    pub(crate) fn verify(&self, body: &str, signature_hex: &str) -> Result<Clearance> {
        ensure!(
            body.len() <= MAX_CLEARANCE_BYTES,
            "audit clearance exceeds {MAX_CLEARANCE_BYTES} bytes"
        );
        ensure!(
            signature_hex.len() == 128
                && signature_hex
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "audit clearance signature must be 64 bytes of lowercase hex"
        );
        let signature = hex::decode(signature_hex).context("decoding audit clearance signature")?;
        let staging = tempfile::Builder::new()
            .prefix("audit-verify")
            .tempdir()
            .context("creating audit clearance verification directory")?;
        let key_path = staging.path().join("st.der");
        let body_path = staging.path().join("clearance.json");
        let sig_path = staging.path().join("clearance.sig");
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
            "audit clearance signature verification failed"
        );
        let clearance: Clearance =
            serde_json::from_str(body).context("decoding signed audit clearance")?;
        ensure!(
            clearance.format == CLEARANCE_FORMAT,
            "unsupported audit clearance format"
        );
        ensure!(
            bounded(&clearance.justification, MAX_CLEARANCE_JUSTIFICATION_BYTES),
            "audit clearance justification must be nonempty, trimmed, at most {MAX_CLEARANCE_JUSTIFICATION_BYTES} bytes, and contain no control characters"
        );
        Ok(clearance)
    }
}

fn bounded(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value == value.trim()
        && !value.chars().any(char::is_control)
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Converts the pinned PEM text to DER with the fixed system OpenSSL and checks it is exactly an
/// Ed25519 SubjectPublicKeyInfo. The returned bytes are the identity of the ST key.
fn decode_key(pem: &str) -> Result<Vec<u8>> {
    ensure!(
        pem.len() <= 4096
            && pem.starts_with("-----BEGIN PUBLIC KEY-----")
            && pem.trim_end().ends_with("-----END PUBLIC KEY-----"),
        "audit trust public key must be a single PEM public key"
    );
    let staging = tempfile::Builder::new()
        .prefix("audit-key")
        .tempdir()
        .context("creating audit key directory")?;
    let pem_path = staging.path().join("st.pem");
    fs::write(&pem_path, pem.as_bytes())?;
    let key = Command::new("/usr/bin/openssl")
        .args(["pkey", "-pubin", "-inform", "PEM", "-outform", "DER", "-in"])
        .arg(&pem_path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .output()
        .context("reading the audit ST key with OpenSSL")?;
    ensure!(
        key.status.success()
            && key.stdout.len() == ED25519_SPKI.len() + 32
            && key.stdout.starts_with(ED25519_SPKI),
        "audit ST key must be an Ed25519 public key in PEM format"
    );
    Ok(key.stdout)
}
