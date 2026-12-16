//! Release authorization capture, approver-scope checks, and the asynchronous release verifier.
//!
//! Capturing a request and importing a signed decision are cheap: the request binds a canonical
//! manifest digest computed from the ledger and the frozen manifest, never by rehashing the
//! payload. Release verification is the expensive step, so an approved decision records a
//! durable `verifying` intent and a background worker rehashes the originals and frozen tree,
//! recomputes the manifest digest and issues the one capability the authorization can have. A
//! restart resumes every intent still in `verifying`.

use anyhow::{Context, Result, bail, ensure};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;

use portstamp::release::{
    self as contract, ImportedReleaseDecision, ReleaseDecision, ReleaseDerived, ReleaseOriginal,
    ReleaseOutcome, ReleaseRecord, ReleaseRequest, ReleaseState,
};

use crate::custody::{Custody, FrozenFile, Published};
use crate::ledger::Ledger;
use crate::options::Config;
use crate::protocol::Processing;
use crate::release_trust::ReleaseTrust;
use crate::state::ScanRecord;

/// The manifest inputs `ReleaseRequest` commits to by digest.
struct Evidence {
    originals: Vec<ReleaseOriginal>,
    derived: Vec<ReleaseDerived>,
    scan_sha256: String,
    definitions_digest: String,
    manifest_sha256: String,
}

impl Evidence {
    /// Recomputes the canonical manifest from the ledger plus a frozen-file list. This never
    /// reads payload bytes: capture uses the published frozen manifest, and release verification
    /// passes the list `validate_frozen` has just rehashed.
    fn capture(ledger: &Ledger, job: i64, derived: Vec<ReleaseDerived>) -> Result<Self> {
        let record = ledger
            .scan_record(job)?
            .context("job has no recorded scan decision")?;
        let files = ledger.files(job)?;
        ensure!(!files.is_empty(), "job has no originals");
        let mut originals = Vec::with_capacity(files.len());
        for file in &files {
            ensure!(
                contract::is_lower_hex(&file.sha256, 64),
                "original {} has no recorded digest",
                file.seq + 1
            );
            originals.push(ReleaseOriginal {
                seq: file.seq,
                name: file.name.clone(),
                bytes: file.bytes,
                sha256: file.sha256.clone(),
            });
        }
        let scan_sha256 = contract::scan_record_sha256(&record)?;
        let definitions_digest = record.snapshot.definitions.digest.clone();
        let effective = serde_json::to_value(&record.effective)
            .context("serializing the effective configuration")?;
        let manifest_sha256 = contract::manifest_sha256(
            &originals,
            &derived,
            &scan_sha256,
            &definitions_digest,
            &effective,
        )?;
        Ok(Self {
            originals,
            derived,
            scan_sha256,
            definitions_digest,
            manifest_sha256,
        })
    }
}

fn derived_from_frozen(files: &[FrozenFile]) -> Vec<ReleaseDerived> {
    files
        .iter()
        .map(|file| ReleaseDerived {
            name: file.name.clone(),
            bytes: file.bytes,
            sha256: file.sha256.clone(),
        })
        .collect()
}

/// Everything a release capture needs after the checks that must run before the uploader is
/// contacted: the pinned policy permits the exact destination, the job is reported and owned by
/// the requester, and the manifest is capturable and fresh.
pub(crate) struct Prepared {
    pub job: i64,
    pub input: contract::ReleaseInput,
    pub scheme: String,
    pub job_request: String,
    pub uid: u32,
    pub requested_unix: u64,
    pub policy_id: String,
    pub policy_sha256: String,
    pub approver_key_sha256: String,
    pub manifest_sha256: String,
    pub scan_sha256: String,
    pub definitions_digest: String,
    pub original_count: u32,
    pub derived_count: u32,
    pub coverage: crate::protocol::Coverage,
    pub disposition: crate::protocol::Disposition,
    pub scan_decision: String,
}

impl Prepared {
    pub fn destination(&self) -> &str {
        &self.input.destination
    }
}

/// Runs every capture check that does not need the network and can be done before any preflight.
/// Nothing here contacts the uploader: the pinned policy destination check comes first, so an
/// out-of-policy destination never reaches the process with egress.
pub(crate) fn prepare(
    ledger: &Ledger,
    custody: &Custody,
    job: i64,
    uid: u32,
    input: contract::ReleaseInput,
    trust: &ReleaseTrust,
    definitions_max_age: u64,
) -> Result<Prepared> {
    input.validate()?;
    // The pinned policy is checked before anything else touches the network.
    ensure!(
        trust
            .destinations
            .iter()
            .any(|destination| destination == &input.destination),
        "destination is not allowed by the release policy"
    );
    let scheme = portstamp::preflight::validate_destination_syntax(&input.destination)?.to_owned();
    let summary = ledger.job(job)?.context("unknown job")?;
    ensure!(
        summary.processing == Processing::Reported,
        "release requires a completed report"
    );
    ensure!(
        ledger.peer_uid(job)? == uid,
        "release requests are restricted to the job's submitting UID"
    );
    let record = ledger
        .scan_record(job)?
        .context("job has no recorded scan decision")?;
    let derived = derived_from_frozen(&custody.frozen_manifest(job)?);
    let evidence = Evidence::capture(ledger, job, derived)?;
    let requested_unix = contract::now()?;
    check_fresh(&record, definitions_max_age, requested_unix)?;
    Ok(Prepared {
        job,
        input,
        scheme,
        job_request: ledger.request_id(job)?,
        uid,
        requested_unix,
        policy_id: trust.policy_id.clone(),
        policy_sha256: trust.policy_sha256.clone(),
        approver_key_sha256: trust.key_sha256.clone(),
        manifest_sha256: evidence.manifest_sha256,
        scan_sha256: evidence.scan_sha256,
        definitions_digest: evidence.definitions_digest,
        original_count: u32::try_from(evidence.originals.len())
            .context("originals do not fit the release request")?,
        derived_count: u32::try_from(evidence.derived.len())
            .context("derived files do not fit the release request")?,
        coverage: summary.coverage,
        disposition: summary.disposition,
        scan_decision: record.decision,
    })
}

/// Captures one release request under a passing, fresh preflight bound to the same destination.
/// The preflight block is part of the request text and therefore of the digest the approver
/// signs, and claiming its nonce here is single-use.
pub(crate) fn capture(
    ledger: &mut Ledger,
    prepared: Prepared,
    preflight: portstamp::preflight::PreflightBlock,
) -> Result<ReleaseRecord> {
    preflight.validate()?;
    ensure!(
        preflight.destination == prepared.input.destination,
        "the preflight names another destination"
    );
    ensure!(
        preflight.scheme == prepared.scheme,
        "the preflight scheme does not match the destination"
    );
    // Freshness is judged at capture time: prepare()'s timestamp precedes the profile
    // advertisement and preflight RPCs, so a valid observation in the current or next second
    // would otherwise look future-dated, and a response delayed past the lifetime could pass.
    let captured_unix = contract::now()?;
    ensure!(preflight.fresh(captured_unix), "the preflight is not fresh");
    let request = ReleaseRequest {
        format: contract::REQUEST_FORMAT.into(),
        id: contract::random_id()?,
        job: prepared.job,
        job_request: prepared.job_request,
        requested_by_uid: prepared.uid,
        requested_unix: prepared.requested_unix,
        policy_id: prepared.policy_id,
        policy_sha256: prepared.policy_sha256,
        approver_key_sha256: prepared.approver_key_sha256,
        manifest_sha256: prepared.manifest_sha256,
        scan_sha256: prepared.scan_sha256,
        definitions_digest: prepared.definitions_digest,
        original_count: prepared.original_count,
        derived_count: prepared.derived_count,
        coverage: prepared.coverage,
        disposition: prepared.disposition,
        scan_decision: prepared.scan_decision,
        scheme: Some(prepared.scheme),
        input: prepared.input,
        preflight: Some(preflight),
    };
    ledger.insert_release_request(&request)
}

/// Rechecks the request's digests against the current ledger and published frozen manifest. This
/// is the import-time binding check; it does not rehash payload bytes, which the release worker
/// does before issuing a capability.
pub(crate) fn check_binding(
    ledger: &Ledger,
    custody: &Custody,
    request: &ReleaseRequest,
) -> Result<()> {
    ensure!(
        ledger.request_id(request.job)? == request.job_request,
        "the job request changed since the release request"
    );
    request.recorded_scheme()?;
    let derived = derived_from_frozen(&custody.frozen_manifest(request.job)?);
    let observed = Evidence::capture(ledger, request.job, derived)?;
    ensure!(
        observed.manifest_sha256 == request.manifest_sha256
            && observed.scan_sha256 == request.scan_sha256
            && observed.definitions_digest == request.definitions_digest
            && observed.originals.len() == request.original_count as usize
            && observed.derived.len() == request.derived_count as usize,
        "recorded scan evidence changed since the release request"
    );
    Ok(())
}

/// The legacy single-account rule: only the account that submitted the job and captured the
/// request may import its decision. Two-account mode checks the stored requester against the live
/// operator account and the importing approver in `rpc::check_release_approver_scope`.
pub(crate) fn check_requester(record: &ReleaseRecord, uid: u32) -> Result<()> {
    ensure!(
        record.request.requested_by_uid == uid,
        "release requests are restricted to the requesting UID"
    );
    Ok(())
}

/// Everything a release decision must satisfy except who is importing it: the request is pending,
/// the decision binds its exact digest, policy, pinned key and destination, and its validity
/// window covers now.
pub(crate) fn check_decision(
    record: &ReleaseRecord,
    decision: &ReleaseDecision,
    trust: &ReleaseTrust,
    at: u64,
) -> Result<()> {
    ensure!(
        record.decision.is_none(),
        "a decision was already imported for this request"
    );
    ensure!(
        record.status.state == ReleaseState::Pending,
        "release request is not awaiting a decision"
    );
    let request = &record.request;
    ensure!(
        decision.request_id == request.id,
        "decision names another release request"
    );
    ensure!(
        decision.request_sha256 == record.request_sha256
            && decision.policy_id == request.policy_id
            && trust.policy_sha256 == request.policy_sha256
            && trust.key_sha256 == request.approver_key_sha256,
        "decision does not match the request digest, policy, or pinned key"
    );
    ensure!(
        decision.destination == request.input.destination,
        "decision does not name the requested destination"
    );
    let request_scheme = request.recorded_scheme()?;
    contract::check_decision_scheme(decision, request_scheme)?;
    ensure!(
        request.requested_unix <= decision.issued_unix
            && decision.issued_unix <= at
            && at < decision.expires_unix,
        "decision is expired, future-dated, or predates the request"
    );
    Ok(())
}

pub(crate) fn imported(
    decision: ReleaseDecision,
    signed_json: String,
    signature_hex: String,
    trust: &ReleaseTrust,
    uid: u32,
    at: u64,
) -> ImportedReleaseDecision {
    ImportedReleaseDecision {
        decision,
        signed_json,
        signature_hex,
        approver: trust.approver.clone(),
        key_sha256: trust.key_sha256.clone(),
        imported_by_uid: uid,
        imported_unix: at,
    }
}

fn check_fresh(record: &ScanRecord, definitions_max_age: u64, at: u64) -> Result<()> {
    ensure!(
        record.decision == "fresh",
        "recorded scan decision was not fresh"
    );
    let definitions_unix = record
        .snapshot
        .definitions
        .signed_unix
        .unwrap_or(record.snapshot.definitions.oldest_unix);
    let max_age = definitions_max_age.min(record.effective.max_definitions_age_secs);
    ensure!(
        record.decided <= at
            && at
                .checked_sub(definitions_unix)
                .is_some_and(|age| age <= max_age),
        "scan definitions are no longer fresh"
    );
    Ok(())
}

/// One asynchronous release verification. The worker owns its own ledger connection and custody
/// handles, exactly like the job `Worker`, so verification never blocks the RPC controller.
pub(crate) struct ReleaseWorker {
    request_id: String,
    control: Arc<ReleaseControl>,
    handle: Option<JoinHandle<()>>,
}

struct ReleaseControl {
    done: AtomicBool,
}

impl ReleaseWorker {
    pub(crate) fn spawn(
        config: Config,
        custody: Custody,
        mut ledger: Ledger,
        request_id: String,
        trust: ReleaseTrust,
        audit: std::sync::Arc<crate::audit::Monitor>,
    ) -> Self {
        let control = Arc::new(ReleaseControl {
            done: AtomicBool::new(false),
        });
        let worker_control = Arc::clone(&control);
        let recorded_request = request_id.clone();
        let name = format!("release-{}", &request_id[..request_id.len().min(8)]);
        let handle = std::thread::Builder::new()
            .name(name)
            .spawn(move || {
                if let Err(error) = run(
                    &config,
                    &custody,
                    &mut ledger,
                    &request_id,
                    &trust,
                    &audit,
                ) {
                    if error.downcast_ref::<crate::audit::HoldError>().is_some() {
                        // The approval stays recorded and `verifying`; the clearance handler
                        // restarts verification after the hold closes. Nothing is refused here.
                        eprintln!(
                            "portstamp-jobd: release {request_id} verification deferred by an audit hold"
                        );
                    } else {
                        let detail = format!("release verification refused: {error:#}");
                        if let Err(ledger_error) = ledger.set_release_state(
                            &request_id,
                            ReleaseState::Refused,
                            &detail,
                        ) {
                            eprintln!(
                                "portstamp-jobd: release {request_id} was refused and the ledger could not record it: {detail}; {ledger_error:#}"
                            );
                        }
                    }
                }
                worker_control.done.store(true, Ordering::SeqCst);
            })
            .expect("spawning release worker");
        Self {
            request_id: recorded_request,
            control,
            handle: Some(handle),
        }
    }

    pub(crate) fn request_id(&self) -> &str {
        &self.request_id
    }

    pub(crate) fn done(&self) -> bool {
        self.control.done.load(Ordering::SeqCst)
    }

    pub(crate) fn join(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

/// Verifies one approved authorization and issues its capability. Every check is read from the
/// durable ledger and custody, and the manifest digest is recomputed after rehashing both the
/// originals and the frozen tree. Any failure refuses the release; no capability is written.
fn run(
    config: &Config,
    custody: &Custody,
    ledger: &mut Ledger,
    request_id: &str,
    trust: &ReleaseTrust,
    audit: &crate::audit::Monitor,
) -> Result<()> {
    crate::audit::require_clear(config, ledger, Some(audit))?;
    let record = ledger
        .release(request_id)?
        .context("unknown release request")?;
    ensure!(
        record.status.state == ReleaseState::Verifying,
        "release attempt is not awaiting verification"
    );
    let imported = record
        .decision
        .as_ref()
        .context("release request has no recorded decision")?;
    ensure!(
        imported.decision.outcome == ReleaseOutcome::Approved,
        "release authorization was a denial"
    );
    let request = &record.request;
    ensure!(
        trust.policy_sha256 == request.policy_sha256
            && trust.key_sha256 == request.approver_key_sha256,
        "release authorization was issued under a different policy or approver key"
    );
    ensure!(
        trust
            .destinations
            .iter()
            .any(|destination| destination == &request.input.destination),
        "release destination is no longer permitted by the release policy"
    );
    let request_scheme = request.recorded_scheme()?;
    contract::check_decision_scheme_fields(&imported.signed_json, &imported.decision)?;
    contract::check_decision_scheme(&imported.decision, request_scheme)?;
    let at = contract::now()?;
    ensure!(
        imported.decision.issued_unix <= at && at < imported.decision.expires_unix,
        "release authorization expired before release verification"
    );
    let summary = ledger.job(request.job)?.context("unknown job")?;
    ensure!(
        summary.processing == Processing::Reported,
        "release requires a reported job"
    );
    let scan = ledger
        .scan_record(request.job)?
        .context("job has no recorded scan decision")?;
    check_fresh(&scan, config.definitions_max_age.as_secs(), at)?;

    // An original whose recorded digest is empty was adopted by size alone at staging; it can
    // never satisfy a release, even though check_original would otherwise accept it by size.
    let files = ledger.files(request.job)?;
    ensure!(!files.is_empty(), "job has no originals");
    for file in &files {
        ensure!(
            contract::is_lower_hex(&file.sha256, 64),
            "original {} has no recorded digest",
            file.seq + 1
        );
        match custody.check_original(request.job, file.seq, file.bytes, &file.sha256)? {
            Published::Intact(sha256) => ensure!(
                sha256 == file.sha256,
                "original {} no longer matches its recorded digest",
                file.seq + 1
            ),
            Published::Absent => bail!("original {} is missing from custody", file.seq + 1),
        }
    }

    // A missing or changed frozen manifest refuses the release; unlike receipt export, there is no
    // "missing_or_changed" evidence record that still lets the operation complete.
    let frozen = custody.validate_frozen(request.job)?;
    let observed = Evidence::capture(ledger, request.job, derived_from_frozen(&frozen.files))?;
    ensure!(
        observed.manifest_sha256 == request.manifest_sha256
            && observed.scan_sha256 == request.scan_sha256
            && observed.definitions_digest == request.definitions_digest
            && observed.originals.len() == request.original_count as usize
            && observed.derived.len() == request.derived_count as usize,
        "recorded scan evidence changed since the release request"
    );

    // Recheck after rehashing: a large job can take a long time, and no capability may be
    // issued for a manifest that became ineligible under an audit hold.
    crate::audit::require_clear(config, ledger, Some(audit))?;
    let capability = contract::random_id()?;
    ledger.issue_capability(
        request_id,
        &capability,
        &request.manifest_sha256,
        &request.input.destination,
        at,
        imported.decision.expires_unix,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::release_trust::ReleaseTrust;
    use portstamp::release::ReleaseInput;
    use sha2::Digest;

    const OPERATOR: u32 = 2000;
    const APPROVER: u32 = 3000;

    fn trust() -> ReleaseTrust {
        ReleaseTrust::from_parts(
            "release-policy-1".into(),
            "c".repeat(64),
            "approver".into(),
            "b".repeat(64),
            vec!["s3://approved".into()],
        )
    }

    fn release_record(
        requested_by_uid: u32,
        policy_sha256: String,
        approver_key_sha256: String,
    ) -> ReleaseRecord {
        let request = ReleaseRequest {
            format: contract::REQUEST_FORMAT.into(),
            id: "a".repeat(64),
            job: 1,
            job_request: "req".into(),
            requested_by_uid,
            requested_unix: 10,
            policy_id: "release-policy-1".into(),
            policy_sha256,
            approver_key_sha256,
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
                destination: "s3://approved".into(),
                justification: "approved migration".into(),
            },
            preflight: None,
        };
        let request_json = serde_json::to_string(&request).expect("request body");
        let request_sha256 = hex::encode(sha2::Sha256::digest(request_json.as_bytes()));
        ReleaseRecord {
            status: portstamp::release::ReleaseStatus {
                request_id: request.id.clone(),
                job: request.job,
                state: ReleaseState::Pending,
                detail: String::new(),
                manifest_sha256: request.manifest_sha256.clone(),
                destination: request.input.destination.clone(),
                profile: None,
                expires_unix: None,
                capability_expires_unix: None,
                delivery: None,
                updated_unix: request.requested_unix,
            },
            request,
            request_sha256,
            request_json,
            decision: None,
        }
    }

    fn decision(record: &ReleaseRecord) -> ReleaseDecision {
        ReleaseDecision {
            format: contract::DECISION_FORMAT.into(),
            request_id: record.request.id.clone(),
            request_sha256: record.request_sha256.clone(),
            policy_id: "release-policy-1".into(),
            outcome: ReleaseOutcome::Approved,
            destination: "s3://approved".into(),
            scheme: Some("s3".into()),
            acknowledged_scheme: Some("s3".into()),
            justification: "approved".into(),
            issued_unix: 11,
            expires_unix: 100,
        }
    }

    #[test]
    fn the_decision_check_accepts_a_binding_decision_and_rejects_the_rest() {
        let trust = trust();
        let sample = release_record(
            OPERATOR,
            trust.policy_sha256.clone(),
            trust.key_sha256.clone(),
        );
        let valid = decision(&sample);
        check_decision(&sample, &valid, &trust, 20).expect("valid decision");
        assert!(
            check_decision(&sample, &valid, &trust, 100).is_err(),
            "expired"
        );
        assert!(
            check_decision(&sample, &valid, &trust, 10).is_err(),
            "issued after the check time"
        );
        let mut early = decision(&sample);
        early.issued_unix = 9;
        assert!(
            check_decision(&sample, &early, &trust, 20).is_err(),
            "predates request"
        );
        let mut wrong_destination = decision(&sample);
        wrong_destination.destination = "s3://elsewhere".into();
        assert!(check_decision(&sample, &wrong_destination, &trust, 20).is_err());
        let retired = release_record(OPERATOR, "d".repeat(64), trust.key_sha256.clone());
        assert!(check_decision(&retired, &valid, &trust, 20).is_err());
        let rekeyed = release_record(OPERATOR, trust.policy_sha256.clone(), "e".repeat(64));
        assert!(check_decision(&rekeyed, &valid, &trust, 20).is_err());
        let mut decided = release_record(
            OPERATOR,
            trust.policy_sha256.clone(),
            trust.key_sha256.clone(),
        );
        decided.decision = Some(imported(
            valid.clone(),
            String::new(),
            "0".repeat(128),
            &trust,
            APPROVER,
            12,
        ));
        assert!(check_decision(&decided, &valid, &trust, 20).is_err());
    }

    #[test]
    fn the_requester_check_binds_the_legacy_importer() {
        let sample = release_record(OPERATOR, "c".repeat(64), "b".repeat(64));
        check_requester(&sample, OPERATOR).expect("requester");
        assert!(check_requester(&sample, APPROVER).is_err());
    }
}
