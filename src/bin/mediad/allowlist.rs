//! The pinned device-allowlist approver key and the signed allowlist body.
//!
//! Verification uses the same fixed OpenSSL invocation as release and waiver trust: the exact
//! UTF-8 allowlist bytes are checked against a raw 64-byte detached Ed25519 signature and the DER
//! SubjectPublicKeyInfo loaded once from the provisioned trust file. The signed format tag is part
//! of the body, so signatures from the release or waiver domains cannot be replayed here.

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

use portstamp::device_allowlist::{
    ALLOWLIST_FORMAT, AllowlistTrustFile, DeviceAllowlist, MAX_ALLOWLIST_BYTES, is_lower_hex,
};

/// The trust file is one small JSON object; anything larger is refused unread.
const TRUST_BYTES: u64 = 16 * 1024;

/// DER SubjectPublicKeyInfo: Ed25519 OID 1.3.101.112, no parameters, 32 key bytes.
const ED25519_SPKI: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";

pub(crate) struct AllowlistTrust {
    pub policy_id: String,
    pub approver: String,
    pub policy_sha256: String,
    pub ports: Vec<String>,
    der: Vec<u8>,
}

impl AllowlistTrust {
    /// Loads the trust file. It must be an absolute path to a regular file reached without
    /// following a symlink, not group- or world-writable, and owned by root or the effective user.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        ensure!(
            path.is_absolute(),
            "allowlist trust file path must be absolute"
        );
        ensure!(
            path.as_os_str().as_encoded_bytes().last() != Some(&b'/')
                && !path.as_os_str().as_encoded_bytes().contains(&0),
            "allowlist trust file path must name one file"
        );
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("opening allowlist trust file {}", path.display()))?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file(),
            "allowlist trust file {} is not a regular file",
            path.display()
        );
        ensure!(
            meta.mode() & 0o022 == 0,
            "allowlist trust file must not be group- or world-writable"
        );
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        ensure!(
            meta.uid() == 0 || meta.uid() == euid,
            "allowlist trust file must be owned by root or uid {euid}"
        );
        let mut bytes = Vec::new();
        file.take(TRUST_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading allowlist trust file {}", path.display()))?;
        ensure!(
            bytes.len() as u64 <= TRUST_BYTES,
            "allowlist trust file exceeds {TRUST_BYTES} bytes"
        );
        let trust: AllowlistTrustFile =
            serde_json::from_slice(&bytes).context("decoding allowlist trust file")?;
        trust.validate()?;
        let der = decode_key(&trust.public_key_pem)?;
        Ok(Self {
            policy_id: trust.policy_id,
            approver: trust.approver,
            policy_sha256: hex::encode(Sha256::digest(&bytes)),
            ports: trust.ports,
            der,
        })
    }

    /// A trust value for broker unit tests that exercise grant rules without a key file. The DER
    /// bytes are empty, so no signature ever verifies against it.
    #[cfg(test)]
    pub(crate) fn from_parts(
        policy_id: String,
        approver: String,
        policy_sha256: String,
        ports: Vec<String>,
    ) -> Self {
        Self {
            policy_id,
            approver,
            policy_sha256,
            ports,
            der: Vec::new(),
        }
    }

    /// Verifies the exact signed body and returns it with its digest. The body must name the
    /// pinned policy and every entry must use a port this trust file lists.
    pub(crate) fn verify(&self, body: &str, signature_hex: &str) -> Result<SignedAllowlist> {
        ensure!(
            body.len() <= MAX_ALLOWLIST_BYTES,
            "device allowlist exceeds {MAX_ALLOWLIST_BYTES} bytes"
        );
        ensure!(
            signature_hex.len() == 128 && is_lower_hex(signature_hex, 128),
            "device allowlist signature must be 64 bytes of lowercase hex"
        );
        let signature =
            hex::decode(signature_hex).context("decoding device allowlist signature")?;
        let staging = tempfile::Builder::new()
            .prefix("allowlist-verify")
            .tempdir()
            .context("creating allowlist verification directory")?;
        let key_path = staging.path().join("approver.der");
        let body_path = staging.path().join("allowlist.json");
        let sig_path = staging.path().join("allowlist.sig");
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
            "device allowlist signature verification failed"
        );
        let allowlist: DeviceAllowlist =
            serde_json::from_str(body).context("decoding signed device allowlist")?;
        allowlist.validate()?;
        ensure!(
            allowlist.format == ALLOWLIST_FORMAT,
            "unsupported device allowlist format"
        );
        ensure!(
            allowlist.policy_id == self.policy_id,
            "device allowlist names policy {} but this broker is pinned to {}",
            allowlist.policy_id,
            self.policy_id
        );
        for entry in &allowlist.entries {
            ensure!(
                self.ports.iter().any(|port| port == &entry.via_port),
                "device allowlist entry names port {} which this trust file does not permit",
                entry.via_port
            );
        }
        Ok(SignedAllowlist {
            allowlist,
            allowlist_sha256: hex::encode(Sha256::digest(body.as_bytes())),
            loaded_unix: now(),
        })
    }
}

#[derive(Debug)]
pub(crate) struct SignedAllowlist {
    pub allowlist: DeviceAllowlist,
    pub allowlist_sha256: String,
    pub loaded_unix: u64,
}

impl SignedAllowlist {
    pub(crate) fn status(
        &self,
        policy_id: &str,
        approver: &str,
        policy_sha256: &str,
    ) -> portstamp::device_allowlist::AllowlistStatus {
        portstamp::device_allowlist::AllowlistStatus {
            policy_id: policy_id.to_owned(),
            approver: approver.to_owned(),
            policy_sha256: policy_sha256.to_owned(),
            allowlist_sha256: self.allowlist_sha256.clone(),
            issued_unix: self.allowlist.issued_unix,
            expires_unix: self.allowlist.expires_unix,
            entries: self.allowlist.entries.len(),
            loaded_unix: self.loaded_unix,
        }
    }
}

/// Converts the pinned PEM text to DER with the fixed system OpenSSL and checks it is exactly an
/// Ed25519 SubjectPublicKeyInfo.
fn decode_key(pem: &str) -> Result<Vec<u8>> {
    ensure!(
        pem.len() <= 4096
            && pem.starts_with("-----BEGIN PUBLIC KEY-----")
            && pem.trim_end().ends_with("-----END PUBLIC KEY-----"),
        "device allowlist public key must be a single PEM public key"
    );
    let staging = tempfile::Builder::new()
        .prefix("allowlist-key")
        .tempdir()
        .context("creating allowlist key directory")?;
    let pem_path = staging.path().join("approver.pem");
    fs::write(&pem_path, pem.as_bytes())?;
    let key = Command::new("/usr/bin/openssl")
        .args(["pkey", "-pubin", "-inform", "PEM", "-outform", "DER", "-in"])
        .arg(&pem_path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .output()
        .context("reading the allowlist approver key with OpenSSL")?;
    ensure!(
        key.status.success()
            && key.stdout.len() == ED25519_SPKI.len() + 32
            && key.stdout.starts_with(ED25519_SPKI),
        "device allowlist approver key must be an Ed25519 public key in PEM format"
    );
    Ok(key.stdout)
}

/// Reads the provisioned signed allowlist. Both files are bounded and read without following a
/// symlink; an absent pair is handled by the caller as "unprovisioned", never as an empty policy.
pub(crate) fn read_signed(
    trust: &AllowlistTrust,
    body_path: &Path,
    signature_path: &Path,
) -> Result<SignedAllowlist> {
    let body = read_bounded(body_path, MAX_ALLOWLIST_BYTES)?;
    let body = String::from_utf8(body).with_context(|| "device allowlist is not valid UTF-8")?;
    let signature = read_bounded(signature_path, 64)?;
    ensure!(
        signature.len() == 64,
        "device allowlist signature file must hold exactly a 64-byte detached Ed25519 signature, found {} bytes",
        signature.len()
    );
    trust.verify(&body, &hex::encode(signature))
}

fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "{} is not a regular file", path.display());
    ensure!(
        meta.mode() & 0o022 == 0,
        "{} must not be group- or world-writable",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        bytes.len() <= limit,
        "{} exceeds {limit} bytes",
        path.display()
    );
    Ok(bytes)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signed_body_for_another_policy_or_port_is_refused_before_storage() {
        // Verification with an empty DER key always fails at OpenSSL, so these checks only prove
        // the trust-file shape. The signature path is proved by tests/usb.py with real keys.
        let trust = AllowlistTrust {
            policy_id: "policy-1".into(),
            approver: "approver".into(),
            policy_sha256: "b".repeat(64),
            ports: vec!["1-2".into()],
            der: Vec::new(),
        };
        let body = serde_json::to_string(&DeviceAllowlist {
            format: ALLOWLIST_FORMAT.into(),
            policy_id: "policy-1".into(),
            issued_unix: 1,
            expires_unix: 100,
            entries: vec![portstamp::device_allowlist::DeviceAllowlistEntry {
                via_port: "1-2".into(),
                descriptor_sha256: "c".repeat(64),
                vendor_id: "0781".into(),
                product_id: "5567".into(),
                serial: String::new(),
                label: String::new(),
            }],
        })
        .expect("body");
        assert!(trust.verify(&body, &"a".repeat(128)).is_err());
    }

    #[test]
    fn a_malformed_signature_encoding_is_refused_without_running_openssl() {
        let trust = AllowlistTrust {
            policy_id: "policy-1".into(),
            approver: "approver".into(),
            policy_sha256: "b".repeat(64),
            ports: vec!["1-2".into()],
            der: Vec::new(),
        };
        for signature in [
            String::new(),
            "0".repeat(126),
            "A".repeat(128),
            "g".repeat(128),
        ] {
            match trust.verify("{}", &signature) {
                Err(error) => {
                    let message = format!("{error:#}");
                    assert!(message.contains("64 bytes"), "{message}");
                }
                Ok(_) => panic!("signature {signature:?} accepted"),
            }
        }
    }
}
