//! The pinned device-allowlist approver key jobd uses to verify an imported decision.
//!
//! This is the same trust-file shape the media broker loads (`policy_id`, `approver`,
//! `public_key_pem`, `ports`), so one provisioned file can serve both services, and the same
//! fixed OpenSSL invocation the waiver, release and audit trust modules use. Verification here
//! decides only what is *recorded*: the broker re-verifies the provisioned body before it mounts
//! anything, and this module never writes a USBGuard rule or touches a device.

use anyhow::{Context, Result, ensure};
use portstamp::device_allowlist::{
    ALLOWLIST_FORMAT, AllowlistTrustFile, DeviceAllowlist, MAX_ALLOWLIST_BYTES, bounded,
    entry_names, is_lower_hex,
};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};

/// The trust file is one small JSON object; anything larger is refused unread.
const TRUST_BYTES: u64 = 16 * 1024;
const MAX_FIELD_BYTES: usize = 128;

/// DER SubjectPublicKeyInfo: Ed25519 OID 1.3.101.112, no parameters, 32 key bytes.
const ED25519_SPKI: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";

/// A loaded, pinned approver key. The DER bytes are verified once and every import is checked
/// against exactly those bytes, never against the file on disk again.
pub(crate) struct DeviceTrust {
    pub policy_id: String,
    pub policy_sha256: String,
    pub approver: String,
    pub key_sha256: String,
    ports: Vec<String>,
    der: Vec<u8>,
}

impl DeviceTrust {
    /// Loads the trust file bound to the startup path. It must be an absolute path to a regular
    /// file reached without following a symlink, not group- or world-writable, and owned by root
    /// or by the effective user.
    pub(crate) fn load(path: &Path) -> Result<Self> {
        ensure!(
            path.is_absolute(),
            "device allowlist trust file path must be absolute"
        );
        ensure!(
            path.as_os_str().as_encoded_bytes().last() != Some(&b'/')
                && !path.as_os_str().as_encoded_bytes().contains(&0),
            "device allowlist trust file path must name one file"
        );
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("opening device allowlist trust file {}", path.display()))?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file(),
            "device allowlist trust file {} is not a regular file",
            path.display()
        );
        ensure!(
            meta.mode() & 0o022 == 0,
            "device allowlist trust file must not be group- or world-writable"
        );
        let euid = effective_uid();
        ensure!(
            meta.uid() == 0 || meta.uid() == euid,
            "device allowlist trust file must be owned by root or uid {euid}"
        );
        let mut bytes = Vec::new();
        file.take(TRUST_BYTES + 1)
            .read_to_end(&mut bytes)
            .with_context(|| format!("reading device allowlist trust file {}", path.display()))?;
        ensure!(
            bytes.len() as u64 <= TRUST_BYTES,
            "device allowlist trust file exceeds {TRUST_BYTES} bytes"
        );
        let trust: AllowlistTrustFile =
            serde_json::from_slice(&bytes).context("decoding device allowlist trust file")?;
        trust.validate()?;
        let der = decode_key(&trust.public_key_pem)?;
        Ok(Self {
            policy_id: trust.policy_id,
            policy_sha256: hex::encode(Sha256::digest(&bytes)),
            approver: trust.approver,
            key_sha256: hex::encode(Sha256::digest(&der)),
            ports: trust.ports,
            der,
        })
    }

    /// A trust value for unit tests that exercise window and queue rules without a key file. The
    /// DER bytes are empty, so no signature ever verifies against it.
    #[cfg(test)]
    pub(crate) fn from_parts(
        policy_id: String,
        policy_sha256: String,
        approver: String,
        key_sha256: String,
        ports: Vec<String>,
    ) -> Self {
        Self {
            policy_id,
            policy_sha256,
            approver,
            key_sha256,
            ports,
            der: Vec::new(),
        }
    }

    /// The capture and queue scope: whether this pinned policy may approve the observed port at
    /// all. A port the trust file does not list can never be admitted by the broker, so a request
    /// for it is refused before it is recorded.
    pub(crate) fn permits_port(&self, via_port: &str) -> bool {
        self.ports.iter().any(|port| port == via_port)
    }

    /// Verifies `signature_hex` (128 lowercase hex digits, a raw 64-byte detached Ed25519
    /// signature) over the exact UTF-8 `body` bytes with the pinned key, then parses the strict
    /// signed body and checks the fields this key is allowed to sign. It returns the body and its
    /// digest; the caller still binds it to the request.
    pub(crate) fn verify(
        &self,
        body: &str,
        signature_hex: &str,
    ) -> Result<(DeviceAllowlist, String)> {
        ensure!(
            body.len() <= MAX_ALLOWLIST_BYTES,
            "device allowlist exceeds {MAX_ALLOWLIST_BYTES} bytes"
        );
        ensure!(
            is_lower_hex(signature_hex, 128),
            "device allowlist signature must be 64 bytes of lowercase hex"
        );
        let signature =
            hex::decode(signature_hex).context("decoding the device allowlist signature")?;
        let staging = tempfile::Builder::new()
            .prefix("device-allowlist-verify")
            .tempdir()
            .context("creating device allowlist verification directory")?;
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
            serde_json::from_str(body).context("decoding the signed device allowlist")?;
        allowlist.validate()?;
        ensure!(
            allowlist.format == ALLOWLIST_FORMAT,
            "unsupported device allowlist format"
        );
        ensure!(
            allowlist.policy_id == self.policy_id,
            "device allowlist names policy {} but this approver is pinned to {}",
            allowlist.policy_id,
            self.policy_id
        );
        ensure!(
            bounded(&allowlist.policy_id, MAX_FIELD_BYTES),
            "device allowlist policy id is invalid"
        );
        for entry in &allowlist.entries {
            ensure!(
                self.permits_port(&entry.via_port),
                "device allowlist entry names port {} which this trust file does not permit",
                entry.via_port
            );
        }
        Ok((allowlist, hex::encode(Sha256::digest(body.as_bytes()))))
    }

    /// Whether the signed body has an entry that names exactly the observed device.
    pub(crate) fn covers(
        &self,
        allowlist: &DeviceAllowlist,
        evidence: &portstamp::device_allowlist::DeviceObservation,
    ) -> bool {
        allowlist
            .entries
            .iter()
            .any(|entry| entry_names(entry, evidence))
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
        .prefix("device-allowlist-key")
        .tempdir()
        .context("creating device allowlist key directory")?;
    let pem_path = staging.path().join("approver.pem");
    fs::write(&pem_path, pem.as_bytes())?;
    let key = Command::new("/usr/bin/openssl")
        .args(["pkey", "-pubin", "-inform", "PEM", "-outform", "DER", "-in"])
        .arg(&pem_path)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .output()
        .context("reading the device allowlist approver key with OpenSSL")?;
    ensure!(
        key.status.success()
            && key.stdout.len() == ED25519_SPKI.len() + 32
            && key.stdout.starts_with(ED25519_SPKI),
        "device allowlist approver key must be an Ed25519 public key in PEM format"
    );
    Ok(key.stdout)
}

fn effective_uid() -> u32 {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trust() -> DeviceTrust {
        DeviceTrust {
            policy_id: "policy-1".into(),
            policy_sha256: "b".repeat(64),
            approver: "approver".into(),
            key_sha256: "c".repeat(64),
            ports: vec!["1-2".into()],
            der: Vec::new(),
        }
    }

    #[test]
    fn a_malformed_signature_is_refused_without_running_openssl() {
        for signature in [
            String::new(),
            "0".repeat(126),
            "A".repeat(128),
            "g".repeat(128),
        ] {
            let error = trust()
                .verify("{}", &signature)
                .expect_err("malformed signature accepted");
            assert!(format!("{error:#}").contains("64 bytes"), "{error:#}");
        }
    }

    #[test]
    fn an_empty_key_never_verifies_a_body() {
        // The DER key is empty, so OpenSSL refuses every signature. This proves the trust shape
        // and that verification fails closed; the real signed path is proved by test harnesses
        // with generated keys.
        let error = trust()
            .verify("{}", &"a".repeat(128))
            .expect_err("an empty key verified a signature");
        assert!(
            format!("{error:#}").contains("verification failed"),
            "{error:#}"
        );
    }

    #[test]
    fn only_ports_the_trust_file_lists_can_be_admitted() {
        let trust = trust();
        assert!(trust.permits_port("1-2"));
        assert!(!trust.permits_port("1-3"));
        assert!(!trust.permits_port("1-2.3"));
    }
}
