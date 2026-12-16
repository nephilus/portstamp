//! Release authorization records and the canonical manifest digest a capability binds.
//!
//! A release request is captured by the operator and names a destination plus a digest of the
//! exact originals, frozen derived files, scan record and effective configuration the request
//! covers. An approver signs a decision off this host; the daemon records it only when the
//! detached Ed25519 signature verifies against the pinned release key and the decision names the
//! same request, policy, destination and digest. The manifest lists themselves stay in the
//! ledger and the frozen manifest, so no request or reply carries a full manifest over the RPC.
//!
//! Recording an authorization does not deliver content. A capability issued from it is a bearer
//! binding for a later uploader phase; this module only defines the records.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const REQUEST_FORMAT: &str = "portstamp-release-request/1";
pub const DECISION_FORMAT: &str = "portstamp-release-decision/2";
pub const LEGACY_DECISION_FORMAT: &str = "portstamp-release-decision/1";
pub const MANIFEST_FORMAT: &str = "portstamp-release-manifest/1";
pub const SCAN_FORMAT: &str = "portstamp-release-scan-record/1";
pub const MAX_DECISION_BYTES: usize = 8192;
pub const MAX_JUSTIFICATION_BYTES: usize = 2048;
pub const MAX_DESTINATION_BYTES: usize = 512;
pub const MAX_FIELD_BYTES: usize = 128;
pub const MAX_DESTINATIONS: usize = 64;

/// The operator's request text. The destination is the exact egress target the authorization
/// will bind; the justification is the operator's stated reason.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseInput {
    pub destination: String,
    pub justification: String,
}

impl ReleaseInput {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            bounded(&self.destination, MAX_DESTINATION_BYTES),
            "destination must be nonempty, trimmed, at most {MAX_DESTINATION_BYTES} bytes, and contain no control characters"
        );
        ensure!(
            bounded(&self.justification, MAX_JUSTIFICATION_BYTES),
            "justification must be nonempty, trimmed, at most {MAX_JUSTIFICATION_BYTES} bytes, and contain no control characters"
        );
        Ok(())
    }
}

/// One original in the manifest digest. The list is held in the ledger and hashed at capture and
/// at release verification; it is never sent as part of a request.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReleaseOriginal {
    pub seq: usize,
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

/// One frozen derived file in the manifest digest, at the controller-computed path.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct ReleaseDerived {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

/// The canonical release manifest digest: SHA-256 over the version-tagged tuple of the originals,
/// frozen derived files, scan record digest, definitions digest and effective configuration.
/// Callers pass originals in ledger sequence order and derived files in sorted path order, the
/// two orders `Custody::freeze` and `Ledger::files` publish, so the digest is reproducible.
pub fn manifest_sha256(
    originals: &[ReleaseOriginal],
    derived: &[ReleaseDerived],
    scan_sha256: &str,
    definitions_digest: &str,
    effective: &serde_json::Value,
) -> Result<String> {
    let mut hasher = Sha256::new();
    serde_json::to_writer(
        &mut hasher,
        &(
            MANIFEST_FORMAT,
            originals,
            derived,
            scan_sha256,
            definitions_digest,
            effective,
        ),
    )
    .context("hashing the release manifest")?;
    Ok(hex::encode(hasher.finalize()))
}

/// The canonical digest of one recorded scan decision, independent of how its columns are read.
pub fn scan_record_sha256<T: Serialize>(record: &T) -> Result<String> {
    let mut hasher = Sha256::new();
    serde_json::to_writer(&mut hasher, &(SCAN_FORMAT, record))
        .context("hashing the recorded scan decision")?;
    Ok(hex::encode(hasher.finalize()))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReleaseRequest {
    pub format: String,
    /// 64 lowercase hex characters from the kernel random source, never a time fallback.
    pub id: String,
    pub job: i64,
    pub job_request: String,
    pub requested_by_uid: u32,
    pub requested_unix: u64,
    pub policy_id: String,
    pub policy_sha256: String,
    pub approver_key_sha256: String,
    /// The manifest digest the decision binds.
    pub manifest_sha256: String,
    /// The digest of the scan record, also folded into the manifest digest.
    pub scan_sha256: String,
    pub definitions_digest: String,
    /// Counts only: the full lists stay server-side and are bound by `manifest_sha256`.
    pub original_count: u32,
    pub derived_count: u32,
    pub coverage: crate::protocol::Coverage,
    pub disposition: crate::protocol::Disposition,
    pub scan_decision: String,
    /// The scheme jobd derived from the destination when it captured this request. Optional so
    /// stored portstamp-release-request/1 records written before the field remain readable; new
    /// capture always records it, and the operator never supplies it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme: Option<String>,
    pub input: ReleaseInput,
    /// The passing, fresh connection preflight this request was captured under. Present on every
    /// request captured since the preflight existed; optional so records written before it still
    /// load, and the queue admits only records that carry a fresh passing one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preflight: Option<crate::preflight::PreflightBlock>,
}

impl ReleaseRequest {
    /// The destination's parsed scheme, checking the recorded request and preflight scheme when
    /// present. Legacy stored requests without a recorded scheme remain valid and readable; the
    /// policy decision check derives the scheme from their destination.
    pub fn recorded_scheme(&self) -> Result<&'static str> {
        let scheme = crate::preflight::scheme_of(&self.input.destination)?;
        if let Some(recorded) = &self.scheme {
            ensure!(
                recorded == scheme,
                "release request scheme {recorded} does not match its destination scheme {scheme}"
            );
        }
        if let Some(preflight) = &self.preflight {
            ensure!(
                preflight.scheme == scheme,
                "release preflight scheme {} does not match its destination scheme {scheme}",
                preflight.scheme
            );
        }
        Ok(scheme)
    }

    /// Whether this request carries a preflight the approver queue may present: present, bound to
    /// the same destination, and still inside its lifetime. This governs queue admission only;
    /// delivery keeps the profile match below and does not re-check the preflight lifetime.
    pub fn presents_preflight(&self, now: u64) -> bool {
        self.preflight.as_ref().is_some_and(|preflight| {
            preflight.destination == self.input.destination && preflight.fresh(now)
        })
    }

    /// The preflight block a delivery by `profile` must match: present, the same profile, bound
    /// to this request's destination. Deliberately does not check the preflight lifetime: an
    /// approved request with a valid issued capability remains deliverable after 15 minutes.
    pub fn delivery_profile(&self, profile: &str) -> Result<&crate::preflight::PreflightBlock> {
        let preflight = self
            .preflight
            .as_ref()
            .context("the request carries no preflight")?;
        ensure!(
            preflight.profile == profile,
            "the delivery profile differs from the request's preflight profile"
        );
        ensure!(
            preflight.destination == self.input.destination,
            "the request preflight names another destination"
        );
        Ok(preflight)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReleaseQueueEntry {
    pub id: String,
    pub job: i64,
    pub requested_by_uid: u32,
    pub destination: String,
    /// The preflight evidence the approver is shown beside the request.
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub evidence_sha256: String,
    #[serde(default)]
    pub observed_unix: u64,
    #[serde(default)]
    pub expires_unix: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseOutcome {
    Approved,
    Denied,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseDecision {
    pub format: String,
    pub request_id: String,
    pub request_sha256: String,
    pub policy_id: String,
    pub outcome: ReleaseOutcome,
    /// Repeated from the request so the signature covers the exact egress target.
    pub destination: String,
    /// Required in portstamp-release-decision/2, repeated from the request destination's parsed
    /// scheme. Optional in the type so stored /1 decisions remain readable.
    #[serde(default)]
    pub scheme: Option<String>,
    /// Required on an approved s3 or nfs decision in portstamp-release-decision/2 and equal to
    /// `scheme`; null on OCI approvals and denials and absent in stored /1 decisions.
    #[serde(default)]
    pub acknowledged_scheme: Option<String>,
    pub justification: String,
    pub issued_unix: u64,
    pub expires_unix: u64,
}

/// Whether this destination scheme requires an explicit approver acknowledgement for approval.
pub fn scheme_requires_acknowledgement(scheme: &str) -> bool {
    matches!(scheme, "s3" | "nfs")
}

/// Checks that the signed JSON carries the scheme field keys its declared decision format
/// requires. The typed fields cannot distinguish an omitted key from an explicit null, so a /2
/// decision must carry both `scheme` and `acknowledged_scheme` (the latter may be null on OCI
/// approval or denial), while a legacy /1 decision must not carry either key.
pub fn check_decision_scheme_fields(body: &str, decision: &ReleaseDecision) -> Result<()> {
    let value: serde_json::Value =
        serde_json::from_str(body).context("decoding release decision JSON")?;
    let object = value
        .as_object()
        .context("release decision must be a JSON object")?;
    match decision.format.as_str() {
        DECISION_FORMAT => {
            ensure!(
                object.contains_key("scheme"),
                "release decision portstamp-release-decision/2 requires a scheme field"
            );
            ensure!(
                object.contains_key("acknowledged_scheme"),
                "release decision portstamp-release-decision/2 requires an acknowledged_scheme field"
            );
        }
        LEGACY_DECISION_FORMAT => {
            ensure!(
                !object.contains_key("scheme") && !object.contains_key("acknowledged_scheme"),
                "legacy release decision portstamp-release-decision/1 cannot carry scheme fields"
            );
        }
        _ => {}
    }
    Ok(())
}

/// Validates the scheme and acknowledgement fields of a signed release decision against the
/// destination's parsed scheme. Legacy /1 decisions remain readable and valid for OCI only; a /1
/// decision never counts as a scheme acknowledgement for s3 or nfs and must be re-decided under /2.
pub fn check_decision_scheme(decision: &ReleaseDecision, request_scheme: &str) -> Result<()> {
    match decision.format.as_str() {
        DECISION_FORMAT => {
            let scheme = decision
                .scheme
                .as_deref()
                .context("release decision portstamp-release-decision/2 requires a scheme field")?;
            ensure!(
                bounded(scheme, MAX_FIELD_BYTES),
                "release decision scheme must be nonempty, trimmed, at most {MAX_FIELD_BYTES} bytes, and contain no control characters"
            );
            ensure!(
                scheme == request_scheme,
                "release decision scheme {scheme} does not match the destination scheme {request_scheme}"
            );
            match decision.outcome {
                ReleaseOutcome::Approved if scheme_requires_acknowledgement(scheme) => {
                    ensure!(
                        decision.acknowledged_scheme.as_deref() == Some(scheme),
                        "release decision for {scheme} approval requires acknowledged_scheme {scheme}"
                    );
                }
                ReleaseOutcome::Approved => {
                    ensure!(
                        decision.acknowledged_scheme.is_none(),
                        "OCI release approval does not carry a scheme acknowledgement"
                    );
                }
                ReleaseOutcome::Denied => {
                    ensure!(
                        decision.acknowledged_scheme.is_none(),
                        "a release denial does not carry a scheme acknowledgement"
                    );
                }
            }
        }
        LEGACY_DECISION_FORMAT => {
            ensure!(
                decision.scheme.is_none() && decision.acknowledged_scheme.is_none(),
                "legacy release decision portstamp-release-decision/1 cannot carry scheme fields"
            );
            ensure!(
                request_scheme == "oci",
                "legacy release decision portstamp-release-decision/1 cannot acknowledge scheme {request_scheme}; sign portstamp-release-decision/2"
            );
        }
        other => bail!("unsupported release decision format {other}"),
    }
    Ok(())
}

/// The recorded lifecycle of one release authorization. `Expired` is derived at read time from
/// an issued capability's expiry, never stored as a transition.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReleaseState {
    Pending,
    Verifying,
    Issued,
    Refused,
    Denied,
    Expired,
}

impl ReleaseState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Verifying => "verifying",
            Self::Issued => "issued",
            Self::Refused => "refused",
            Self::Denied => "denied",
            Self::Expired => "expired",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "pending" => Self::Pending,
            "verifying" => Self::Verifying,
            "issued" => Self::Issued,
            "refused" => Self::Refused,
            "denied" => Self::Denied,
            "expired" => Self::Expired,
            _ => return None,
        })
    }

    /// Whether release verification has reached a durable conclusion.
    pub fn concluded(self) -> bool {
        matches!(
            self,
            Self::Issued | Self::Refused | Self::Denied | Self::Expired
        )
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReleaseStatus {
    pub request_id: String,
    pub job: i64,
    pub state: ReleaseState,
    pub detail: String,
    pub manifest_sha256: String,
    pub destination: String,
    /// The uploader profile named by the request's preflight; present once a request carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// The signed authorization window, absent until a decision is recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_unix: Option<u64>,
    /// The issued capability's expiry, absent until verification succeeds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capability_expires_unix: Option<u64>,
    /// The upload attempt for this authorization. A delivered record carries the OCI manifest
    /// digest the registry confirmed; a capability being issued does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<ReleaseDelivery>,
    pub updated_unix: u64,
}

/// The recorded lifecycle of one delivery attempt. A retry after a failed attempt reuses the
/// authorization, never the capability's authority: the same expiry still applies.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    Delivering,
    Delivered,
    Failed,
}

impl DeliveryState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delivering => "delivering",
            Self::Delivered => "delivered",
            Self::Failed => "failed",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "delivering" => Self::Delivering,
            "delivered" => Self::Delivered,
            "failed" => Self::Failed,
            _ => return None,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReleaseDelivery {
    pub state: DeliveryState,
    /// The OCI image manifest digest the registry returned and the uploader verified.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oci_manifest_digest: Option<String>,
    pub detail: String,
    pub updated_unix: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ImportedReleaseDecision {
    pub decision: ReleaseDecision,
    pub signed_json: String,
    pub signature_hex: String,
    pub approver: String,
    pub key_sha256: String,
    pub imported_by_uid: u32,
    pub imported_unix: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ReleaseRecord {
    pub request: ReleaseRequest,
    pub request_sha256: String,
    pub request_json: String,
    pub decision: Option<ImportedReleaseDecision>,
    pub status: ReleaseStatus,
}

/// The strict release trust file schema. Loading it, pinning the key and checking file ownership
/// are jobd's job; the daemon and any future reader share this shape.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseTrustFile {
    pub policy_id: String,
    pub approver: String,
    pub public_key_pem: String,
    pub destinations: Vec<String>,
}

impl ReleaseTrustFile {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            bounded(&self.policy_id, MAX_FIELD_BYTES),
            "release trust policy id must be nonempty, trimmed, at most {MAX_FIELD_BYTES} bytes, and contain no control characters"
        );
        ensure!(
            bounded(&self.approver, MAX_FIELD_BYTES),
            "release trust approver must be nonempty, trimmed, at most {MAX_FIELD_BYTES} bytes, and contain no control characters"
        );
        ensure!(
            !self.destinations.is_empty() && self.destinations.len() <= MAX_DESTINATIONS,
            "release trust must list between 1 and {MAX_DESTINATIONS} destinations"
        );
        for destination in &self.destinations {
            ensure!(
                bounded(destination, MAX_DESTINATION_BYTES),
                "release trust destination must be nonempty, trimmed, at most {MAX_DESTINATION_BYTES} bytes, and contain no control characters"
            );
        }
        Ok(())
    }
}

/// A 256-bit identifier from the kernel random source. There is deliberately no time or pid
/// fallback: a release capability or authorization id is a bearer value, and a failed random read
/// must refuse the operation rather than invent a predictable one.
pub fn random_id() -> Result<String> {
    let mut bytes = [0u8; 32];
    let mut filled = 0;
    while filled < bytes.len() {
        // SAFETY: the buffer is writable for its whole length and the flags are zero.
        let rc = unsafe {
            libc::syscall(
                libc::SYS_getrandom,
                bytes[filled..].as_mut_ptr().cast::<libc::c_void>(),
                bytes.len() - filled,
                0,
            )
        };
        if rc < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("reading the kernel random source");
        }
        if rc == 0 {
            bail!("the kernel random source returned no bytes");
        }
        filled += rc as usize;
    }
    Ok(hex::encode(bytes))
}

pub fn now() -> Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs())
}

pub fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn bounded(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value == value.trim()
        && !value.chars().any(char::is_control)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn originals() -> Vec<ReleaseOriginal> {
        vec![ReleaseOriginal {
            seq: 0,
            name: "dump.sql".into(),
            bytes: 10,
            sha256: "a".repeat(64),
        }]
    }

    fn derived() -> Vec<ReleaseDerived> {
        vec![ReleaseDerived {
            name: "0000/1".into(),
            bytes: 3,
            sha256: "b".repeat(64),
        }]
    }

    fn effective() -> serde_json::Value {
        serde_json::json!({"max_file_bytes": 1024, "worker_timeout_secs": 5})
    }

    #[test]
    fn manifest_digest_is_deterministic_and_binds_every_component() {
        let baseline = manifest_sha256(
            &originals(),
            &derived(),
            &"c".repeat(64),
            &"d".repeat(64),
            &effective(),
        )
        .expect("hashing the baseline");
        assert_eq!(baseline.len(), 64);
        assert_eq!(
            manifest_sha256(
                &originals(),
                &derived(),
                &"c".repeat(64),
                &"d".repeat(64),
                &effective()
            )
            .expect("hashing again"),
            baseline
        );
        let mut changed_original = originals();
        changed_original[0].bytes += 1;
        assert_ne!(
            manifest_sha256(
                &changed_original,
                &derived(),
                &"c".repeat(64),
                &"d".repeat(64),
                &effective()
            )
            .expect("hashing changed originals"),
            baseline
        );
        let mut changed_derived = derived();
        changed_derived[0].name = "0000/2".into();
        assert_ne!(
            manifest_sha256(
                &originals(),
                &changed_derived,
                &"c".repeat(64),
                &"d".repeat(64),
                &effective()
            )
            .expect("hashing changed derived files"),
            baseline
        );
        assert_ne!(
            manifest_sha256(
                &originals(),
                &derived(),
                &"e".repeat(64),
                &"d".repeat(64),
                &effective()
            )
            .expect("hashing a changed scan digest"),
            baseline
        );
        assert_ne!(
            manifest_sha256(
                &originals(),
                &derived(),
                &"c".repeat(64),
                &"e".repeat(64),
                &effective()
            )
            .expect("hashing changed definitions"),
            baseline
        );
        assert_ne!(
            manifest_sha256(
                &originals(),
                &derived(),
                &"c".repeat(64),
                &"d".repeat(64),
                &serde_json::json!({"max_file_bytes": 2048})
            )
            .expect("hashing a changed configuration"),
            baseline
        );
    }

    #[test]
    fn identifiers_come_from_the_kernel_source_without_a_predictable_fallback() {
        let first = random_id().expect("random id");
        let second = random_id().expect("random id");
        assert!(is_lower_hex(&first, 64), "{first}");
        assert!(is_lower_hex(&second, 64), "{second}");
        assert_ne!(first, second);
    }

    #[test]
    fn request_input_is_bounded_and_trimmed() {
        let valid = ReleaseInput {
            destination: "s3://approved".into(),
            justification: "approved migration".into(),
        };
        valid.validate().expect("valid input");
        for (destination, justification) in [
            ("", "why"),
            (" s3://x", "why"),
            ("s3://x\n", "why"),
            ("s3://x", ""),
            ("s3://x", "why\n"),
        ] {
            assert!(
                ReleaseInput {
                    destination: destination.into(),
                    justification: justification.into(),
                }
                .validate()
                .is_err(),
                "{destination:?}/{justification:?}"
            );
        }
        assert!(
            ReleaseInput {
                destination: "x".repeat(MAX_DESTINATION_BYTES + 1),
                justification: "why".into(),
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn release_trust_schema_requires_a_policy_an_approver_and_destinations() {
        let trust = ReleaseTrustFile {
            policy_id: "release-1".into(),
            approver: "approver".into(),
            public_key_pem: "-----BEGIN PUBLIC KEY-----".into(),
            destinations: vec!["s3://approved".into()],
        };
        trust.validate().expect("valid trust shape");
        for broken in [
            ReleaseTrustFile {
                destinations: Vec::new(),
                ..trust.clone()
            },
            ReleaseTrustFile {
                policy_id: String::new(),
                ..trust.clone()
            },
            ReleaseTrustFile {
                destinations: vec![" ".into()],
                ..trust.clone()
            },
        ] {
            assert!(broken.validate().is_err());
        }
    }

    #[test]
    fn release_states_round_trip_with_their_stored_names() {
        for state in [
            ReleaseState::Pending,
            ReleaseState::Verifying,
            ReleaseState::Issued,
            ReleaseState::Refused,
            ReleaseState::Denied,
            ReleaseState::Expired,
        ] {
            assert_eq!(ReleaseState::parse(state.as_str()), Some(state));
        }
        assert_eq!(ReleaseState::parse("unknown"), None);
        assert!(!ReleaseState::Verifying.concluded());
        assert!(ReleaseState::Issued.concluded());
    }

    #[test]
    fn delivery_profile_matches_profile_without_rechecking_preflight_lifetime() {
        let block = crate::preflight::PreflightBlock {
            format: crate::preflight::PREFLIGHT_FORMAT.into(),
            nonce: "a".repeat(32),
            profile: "lab-s3".into(),
            scheme: "s3".into(),
            destination: "s3://approved/prefix".into(),
            verdict: crate::preflight::PreflightVerdict::Pass,
            evidence_sha256: "b".repeat(64),
            observed_unix: 100,
            expires_unix: 100 + crate::preflight::PREFLIGHT_TTL_SECS,
        };
        let request = ReleaseRequest {
            format: REQUEST_FORMAT.into(),
            id: "r".repeat(64),
            job: 1,
            job_request: "req".into(),
            requested_by_uid: 1000,
            requested_unix: 100,
            policy_id: "release-policy-1".into(),
            policy_sha256: "c".repeat(64),
            approver_key_sha256: "b".repeat(64),
            manifest_sha256: "d".repeat(64),
            scan_sha256: "e".repeat(64),
            definitions_digest: "f".repeat(64),
            original_count: 1,
            derived_count: 0,
            coverage: crate::protocol::Coverage::CompleteConfiguredInspection,
            disposition: crate::protocol::Disposition::Held,
            scan_decision: "fresh".into(),
            scheme: Some("s3".into()),
            input: ReleaseInput {
                destination: "s3://approved/prefix".into(),
                justification: "approved migration".into(),
            },
            preflight: Some(block),
        };
        let after_lifetime = 100 + crate::preflight::PREFLIGHT_TTL_SECS + 1;
        assert!(!request.presents_preflight(after_lifetime));
        assert!(request.delivery_profile("lab-s3").is_ok());
        assert!(request.delivery_profile("other").is_err());
        let mut without = request;
        without.preflight = None;
        assert!(without.delivery_profile("lab-s3").is_err());
    }

    fn decision(format: &str, scheme: Option<&str>, acknowledged: Option<&str>) -> ReleaseDecision {
        ReleaseDecision {
            format: format.into(),
            request_id: "r".repeat(64),
            request_sha256: "a".repeat(64),
            policy_id: "release-policy-1".into(),
            outcome: ReleaseOutcome::Approved,
            destination: "s3://approved/prefix".into(),
            scheme: scheme.map(str::to_owned),
            acknowledged_scheme: acknowledged.map(str::to_owned),
            justification: "approved migration".into(),
            issued_unix: 100,
            expires_unix: 200,
        }
    }

    #[test]
    fn scheme_acknowledgement_rules_accept_oci_and_require_typed_s3_or_nfs() {
        check_decision_scheme(&decision(DECISION_FORMAT, Some("oci"), None), "oci")
            .expect("/2 OCI needs no acknowledgement");
        check_decision_scheme(&decision(DECISION_FORMAT, Some("s3"), Some("s3")), "s3")
            .expect("/2 s3 approval acknowledges s3");
        for (body, request_scheme) in [
            (decision(DECISION_FORMAT, None, None), "s3"),
            (decision(DECISION_FORMAT, Some("oci"), None), "s3"),
            (decision(DECISION_FORMAT, Some("s3"), None), "s3"),
            (decision(DECISION_FORMAT, Some("s3"), Some("nfs")), "s3"),
            (decision(DECISION_FORMAT, Some("oci"), Some("oci")), "oci"),
            (decision(LEGACY_DECISION_FORMAT, None, None), "s3"),
            (decision(LEGACY_DECISION_FORMAT, None, None), "nfs"),
            (decision(LEGACY_DECISION_FORMAT, Some("s3"), None), "s3"),
        ] {
            assert!(
                check_decision_scheme(&body, request_scheme).is_err(),
                "{body:?} for {request_scheme}"
            );
        }
        check_decision_scheme(&decision(LEGACY_DECISION_FORMAT, None, None), "oci")
            .expect("stored /1 OCI decisions remain valid");
        let mut denied = decision(DECISION_FORMAT, Some("s3"), Some("s3"));
        denied.outcome = ReleaseOutcome::Denied;
        assert!(check_decision_scheme(&denied, "s3").is_err());
        denied.acknowledged_scheme = None;
        check_decision_scheme(&denied, "s3").expect("a denial needs no acknowledgement");
    }

    #[test]
    fn decision_json_requires_explicit_scheme_fields_per_version() {
        let oci = decision(DECISION_FORMAT, Some("oci"), None);
        let body = serde_json::to_string(&oci).expect("decision body");
        check_decision_scheme_fields(&body, &oci)
            .expect("explicit null acknowledgement is present");
        let mut value: serde_json::Value = serde_json::from_str(&body).expect("json");
        value
            .as_object_mut()
            .expect("object")
            .remove("acknowledged_scheme");
        let omitted_ack = serde_json::to_string(&value).expect("omitted ack body");
        assert!(check_decision_scheme_fields(&omitted_ack, &oci).is_err());

        let mut denied = decision(DECISION_FORMAT, Some("s3"), None);
        denied.outcome = ReleaseOutcome::Denied;
        let denied_body = serde_json::to_string(&denied).expect("denied body");
        check_decision_scheme_fields(&denied_body, &denied)
            .expect("denial with explicit null acknowledgement");
        let mut value: serde_json::Value = serde_json::from_str(&denied_body).expect("json");
        value
            .as_object_mut()
            .expect("object")
            .remove("acknowledged_scheme");
        let omitted = serde_json::to_string(&value).expect("omitted denial ack");
        assert!(check_decision_scheme_fields(&omitted, &denied).is_err());

        let mut value: serde_json::Value = serde_json::from_str(&body).expect("json");
        value.as_object_mut().expect("object").remove("scheme");
        let omitted_scheme = serde_json::to_string(&value).expect("omitted scheme");
        assert!(check_decision_scheme_fields(&omitted_scheme, &oci).is_err());

        let legacy = decision(LEGACY_DECISION_FORMAT, None, None);
        let mut value: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&legacy).expect("legacy body"))
                .expect("json");
        {
            let object = value.as_object_mut().expect("object");
            object.remove("scheme");
            object.remove("acknowledged_scheme");
        }
        let legacy_body = serde_json::to_string(&value).expect("legacy body without fields");
        check_decision_scheme_fields(&legacy_body, &legacy).expect("legacy fields absent");
        value
            .as_object_mut()
            .expect("object")
            .insert("scheme".into(), serde_json::Value::Null);
        let legacy_with_scheme = serde_json::to_string(&value).expect("legacy with scheme");
        assert!(check_decision_scheme_fields(&legacy_with_scheme, &legacy).is_err());
    }

    #[test]
    fn legacy_request_without_recorded_scheme_reads_from_its_destination() {
        let mut request = ReleaseRequest {
            format: REQUEST_FORMAT.into(),
            id: "r".repeat(64),
            job: 1,
            job_request: "req".into(),
            requested_by_uid: 1000,
            requested_unix: 100,
            policy_id: "release-policy-1".into(),
            policy_sha256: "c".repeat(64),
            approver_key_sha256: "b".repeat(64),
            manifest_sha256: "d".repeat(64),
            scan_sha256: "e".repeat(64),
            definitions_digest: "f".repeat(64),
            original_count: 1,
            derived_count: 0,
            coverage: crate::protocol::Coverage::CompleteConfiguredInspection,
            disposition: crate::protocol::Disposition::Held,
            scan_decision: "fresh".into(),
            scheme: None,
            input: ReleaseInput {
                destination: "oci+http://127.0.0.1:5000/approved/repo".into(),
                justification: "approved migration".into(),
            },
            preflight: None,
        };
        assert_eq!(request.recorded_scheme().expect("legacy request"), "oci");
        request.scheme = Some("s3".into());
        assert!(request.recorded_scheme().is_err());
        request.scheme = None;
        request.input.destination = "ftp://elsewhere/path".into();
        assert!(request.recorded_scheme().is_err());
    }
}
