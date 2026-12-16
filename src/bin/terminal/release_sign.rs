//! Sign one release authorization decision with the approver's local Ed25519 key. The key never
//! reaches jobd; only the exact signed bytes and the detached signature are sent.

use anyhow::{Context, Result, ensure};
use portstamp::release::{
    DECISION_FORMAT, MAX_DECISION_BYTES, MAX_JUSTIFICATION_BYTES, ReleaseDecision, ReleaseOutcome,
    ReleaseRecord, check_decision_scheme, scheme_requires_acknowledgement,
};
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const ED25519_SPKI: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
const VALIDITY_SECS: u64 = 24 * 60 * 60;

pub(super) fn sign(
    path: &Path,
    record: &ReleaseRecord,
    outcome: ReleaseOutcome,
    justification: &str,
    acknowledgement: Option<&str>,
) -> Result<(String, String)> {
    ensure!(
        record.decision.is_none()
            && record.status.state == portstamp::release::ReleaseState::Pending,
        "this release request already has a decision or is no longer pending"
    );
    ensure!(
        !justification.is_empty()
            && justification.len() <= MAX_JUSTIFICATION_BYTES
            && justification == justification.trim()
            && !justification.chars().any(char::is_control),
        "enter a reason of at most {MAX_JUSTIFICATION_BYTES} bytes without control characters"
    );
    // Tie the displayed fields to the exact request digest before asking the key to sign.
    ensure!(
        serde_json::to_string(&record.request)? == record.request_json
            && hex::encode(Sha256::digest(record.request_json.as_bytes())) == record.request_sha256,
        "reviewed fields do not match the captured release request digest"
    );
    let key = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context("opening the local approver key")?;
    let metadata = key.metadata()?;
    // SAFETY: geteuid has no preconditions.
    let uid = unsafe { libc::geteuid() };
    ensure!(
        metadata.is_file()
            && metadata.uid() == uid
            && matches!(metadata.mode() & 0o7777, 0o400 | 0o600)
            && metadata.len() <= 4096,
        "the approver key must be a regular file owned by this account, mode 0400 or 0600"
    );
    // OpenSSL receives the already-open key on stdin. It never reopens the caller's path or
    // prompts on the review console. No copy of the private key is staged or sent to jobd.
    let public = openssl(key.try_clone()?)
        .args([
            "pkey", "-inform", "PEM", "-pubout", "-outform", "DER", "-passin", "pass:",
        ])
        .output()
        .context("reading the local approver key with OpenSSL")?;
    ensure!(
        public.status.success()
            && public.stdout.len() == ED25519_SPKI.len() + 32
            && public.stdout.starts_with(ED25519_SPKI)
            && hex::encode(Sha256::digest(&public.stdout)) == record.request.approver_key_sha256,
        "the approver key must be an unencrypted Ed25519 PEM matching the request's pinned release key"
    );
    let issued_unix = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    ensure!(
        issued_unix >= record.request.requested_unix,
        "clock precedes the release request"
    );
    let scheme = record.request.recorded_scheme()?;
    let acknowledged_scheme = match outcome {
        ReleaseOutcome::Approved if scheme_requires_acknowledgement(scheme) => {
            ensure!(
                acknowledgement == Some(scheme),
                "approval of {scheme} requires typing the exact scheme {scheme} to acknowledge"
            );
            Some(scheme.to_owned())
        }
        ReleaseOutcome::Approved => {
            ensure!(
                acknowledgement.is_none(),
                "OCI release approval does not carry a scheme acknowledgement"
            );
            None
        }
        ReleaseOutcome::Denied => {
            ensure!(
                acknowledgement.is_none(),
                "a release denial does not carry a scheme acknowledgement"
            );
            None
        }
    };
    let decision = ReleaseDecision {
        format: DECISION_FORMAT.into(),
        request_id: record.request.id.clone(),
        request_sha256: record.request_sha256.clone(),
        policy_id: record.request.policy_id.clone(),
        outcome,
        destination: record.request.input.destination.clone(),
        scheme: Some(scheme.to_owned()),
        acknowledged_scheme,
        justification: justification.into(),
        issued_unix,
        expires_unix: issued_unix + VALIDITY_SECS,
    };
    check_decision_scheme(&decision, scheme)?;
    let body = serde_json::to_string(&decision)?;
    ensure!(
        body.len() <= MAX_DECISION_BYTES,
        "signed release decision exceeds its size limit"
    );
    let mut payload =
        tempfile::NamedTempFile::new().context("creating private decision scratch")?;
    payload.write_all(body.as_bytes())?;
    let signature = openssl(key)
        .args([
            "pkeyutl",
            "-sign",
            "-rawin",
            "-inkey",
            "/proc/self/fd/0",
            "-passin",
            "pass:",
            "-in",
        ])
        .arg(payload.path())
        .output()
        .context("signing the release decision with OpenSSL")?;
    ensure!(
        signature.status.success() && signature.stdout.len() == 64,
        "Ed25519 signing failed"
    );
    Ok((body, hex::encode(signature.stdout)))
}

fn openssl(key: File) -> Command {
    let mut command = Command::new("/usr/bin/openssl");
    command
        .env_clear()
        .stdin(Stdio::from(key))
        .stderr(Stdio::null());
    command
}
