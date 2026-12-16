//! Request-and-approve for the USB device allowlist.
//!
//! Two distinct capabilities, never one flow: an operator captures the attached device the broker
//! reported, and an approver — a different account, holding the pinned key off this host — imports
//! a signed `portstamp-device-allowlist/1` body. A capture authorizes nothing and mounts nothing;
//! a device the USBGuard baseline blocks has no block child, which is why the observation records
//! the block node only when the broker reports one.
//! An import records evidence only: the broker verifies the provisioned body itself before any
//! device is authorized or mounted, and this module never writes a USBGuard rule.

use anyhow::{Context, Result, bail, ensure};
use portstamp::device_allowlist::{
    AllowlistDecision, DeviceAllowlistRecord, DeviceAllowlistRequest, DeviceObservation,
    REQUEST_FORMAT, REQUEST_TTL_SECS, RequestState, candidate_entry,
};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;

use crate::device_trust::DeviceTrust;
use crate::ledger::Ledger;
use portstamp::mediad::DeviceView;

/// The single attached device the broker reports as unlisted and not rejected. A device the broker
/// reports as rejected — a composite interface, a network interface, a non-storage class, or a
/// device behind a hub — is refused here for the same reason the broker refuses it: a signed
/// allowlist could never admit it, so no request is recorded for one. The device may have no block
/// node yet — the USBGuard baseline blocks storage before authorization — and that is the state
/// this captures; it is recorded as absent evidence, never authorized to enumerate.
pub(crate) fn observation(
    devices: Vec<DeviceView>,
    trust: &DeviceTrust,
) -> Result<DeviceObservation> {
    let mut candidates = devices
        .into_iter()
        .filter(|device| !device.allowlisted && device.rejected.is_none());
    let Some(device) = candidates.next() else {
        bail!("no unlisted mass-storage device is attached");
    };
    ensure!(
        candidates.next().is_none(),
        "more than one unlisted device is attached; attach exactly one"
    );
    ensure!(
        trust.permits_port(&device.via_port),
        "the pinned device policy does not permit port {}",
        device.via_port
    );
    let evidence = DeviceObservation {
        via_port: device.via_port,
        descriptor_sha256: device.descriptor_sha256,
        vendor_id: device.vendor_id,
        product_id: device.product_id,
        serial: device.serial,
        block_device: device.block_device,
    };
    evidence.validate()?;
    Ok(evidence)
}

/// The immutable request for one observation, scoped to the pinned policy and key and to the
/// configured request window.
pub(crate) fn request(
    job: i64,
    job_request: String,
    uid: u32,
    evidence: DeviceObservation,
    trust: &DeviceTrust,
    now: u64,
) -> Result<DeviceAllowlistRequest> {
    let candidate = candidate_entry(&evidence)?;
    let mut random = [0; 16];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let request = DeviceAllowlistRequest {
        format: REQUEST_FORMAT.into(),
        id: hex::encode(random),
        job,
        job_request,
        requested_by_uid: uid,
        observed_unix: now,
        expires_unix: now
            .checked_add(REQUEST_TTL_SECS)
            .context("the clock is too far in the future to record a request window")?,
        policy_id: trust.policy_id.clone(),
        policy_sha256: trust.policy_sha256.clone(),
        approver_key_sha256: trust.key_sha256.clone(),
        evidence,
        candidate,
    };
    request.validate()?;
    Ok(request)
}

/// Records the request. Nothing is mounted, authorized or changed by doing so.
pub(crate) fn record(
    ledger: &mut Ledger,
    request: &DeviceAllowlistRequest,
) -> Result<DeviceAllowlistRecord> {
    ledger.insert_device_allowlist_request(request)
}

/// Who is importing, when, and the live operator account the two-account workflow binds the
/// request to. `operator` is `None` in the single development account, where there is no second
/// party.
pub(crate) struct Caller {
    pub uid: u32,
    pub now: u64,
    pub operator: Option<u32>,
}

/// Imports the approver's signed body as the decision for one captured request. The body must
/// verify under the pinned key, name the pinned policy, be active now, and contain an entry that
/// names the requested port and device. The request must still be open.
///
/// `scope` is the live operator account in the two-account workflow, or `None` in the single
/// development account. When it is present the request must have been captured by that account
/// and not by the importer: the check runs before the idempotent return, so an account whose role
/// has changed since the capture cannot decide its own request by ID even though the queue and
/// the review read already hide it.
pub(crate) fn import(
    ledger: &mut Ledger,
    trust: &DeviceTrust,
    request_id: &str,
    body: &str,
    signature_hex: &str,
    caller: Caller,
) -> Result<DeviceAllowlistRecord> {
    let record = ledger
        .device_allowlist_request(request_id)?
        .context("unknown device allowlist request")?;
    let request = &record.request;
    ensure!(
        request.policy_id == trust.policy_id
            && request.policy_sha256 == trust.policy_sha256
            && request.approver_key_sha256 == trust.key_sha256,
        "the request was captured under another policy or pinned approver key"
    );
    if let Some(operator) = caller.operator {
        check_scope(&record, trust, operator, caller.uid)?;
    }
    let body_sha256 = hex::encode(Sha256::digest(body.as_bytes()));
    if let Some(decision) = &record.decision {
        // A repeated import of the same signed bytes is the same recorded decision: the caller
        // may retry after a lost acknowledgement. Anything else is refused, never replaced.
        ensure!(
            decision.allowlist_sha256 == body_sha256 && decision.signature_hex == signature_hex,
            "a different decision was already imported for this request"
        );
        return Ok(record);
    }
    // The request window is checked before the signature: an expired request is refused whatever
    // the body carries, and the caller is the authenticated approver that may already read it.
    ensure!(
        request.state(false, caller.now) == RequestState::Pending,
        "the request expired; capture the device again"
    );
    let (allowlist, verified_sha256) = trust.verify(body, signature_hex)?;
    ensure!(
        verified_sha256 == body_sha256,
        "the verified allowlist digest changed while it was checked"
    );
    allowlist.active(caller.now)?;
    ensure!(
        trust.covers(&allowlist, &request.evidence),
        "the signed allowlist does not name the requested port and device"
    );
    let decision = AllowlistDecision {
        allowlist_sha256: body_sha256,
        allowlist_bytes: body.to_owned(),
        signature_hex: signature_hex.to_owned(),
        policy_id: allowlist.policy_id.clone(),
        approver: trust.approver.clone(),
        key_sha256: trust.key_sha256.clone(),
        entries: allowlist.entries.len(),
        issued_unix: allowlist.issued_unix,
        expires_unix: allowlist.expires_unix,
        imported_by_uid: caller.uid,
        imported_unix: caller.now,
    };
    ledger.insert_device_allowlist_decision(&record.request_sha256, &decision)?;
    ledger
        .device_allowlist_request(request_id)?
        .context("the recorded request disappeared")
}

/// The legacy single-account rule: only the account that captured the request may read it.
pub(crate) fn check_requester(record: &DeviceAllowlistRecord, uid: u32) -> Result<()> {
    ensure!(
        record.request.requested_by_uid == uid,
        "device allowlist requests are restricted to the requesting UID"
    );
    Ok(())
}

/// The two-account scope, shared by the approver's review and the operator's own read: the request
/// was captured under the current policy and pinned key by the live operator account. `uid` is
/// the caller, and an approver may never decide its own request.
pub(crate) fn check_scope(
    record: &DeviceAllowlistRecord,
    trust: &DeviceTrust,
    operator: u32,
    uid: u32,
) -> Result<()> {
    let request = &record.request;
    ensure!(
        request.policy_sha256 == trust.policy_sha256
            && request.approver_key_sha256 == trust.key_sha256,
        "the request was captured under a different policy or approver key"
    );
    ensure!(
        request.requested_by_uid == operator,
        "the request was captured by an account that is not the current operator"
    );
    ensure!(
        request.requested_by_uid != uid,
        "the approver may not decide a request it captured itself"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::JobFile;
    use portstamp::device_allowlist::{DeviceAllowlistEntry, REQUEST_FORMAT, entry_names};

    const OPERATOR: u32 = 1000;
    const APPROVER: u32 = 2000;
    const POLICY: &str = "device-policy";

    fn trust() -> DeviceTrust {
        DeviceTrust::from_parts(
            POLICY.into(),
            "c".repeat(64),
            "approver".into(),
            "d".repeat(64),
            vec!["1-2".into()],
        )
    }

    fn evidence() -> DeviceObservation {
        DeviceObservation {
            via_port: "1-2".into(),
            descriptor_sha256: "a".repeat(64),
            vendor_id: "0781".into(),
            product_id: "5567".into(),
            serial: "0123456789".into(),
            block_device: Some("/dev/sda".into()),
        }
    }

    fn ledger_with_job() -> (tempfile::TempDir, Ledger, i64) {
        let dir = tempfile::tempdir().expect("temporary ledger directory");
        let mut ledger = Ledger::open(&dir.path().join("ledger.sqlite")).expect("opening ledger");
        let files = vec![JobFile {
            seq: 0,
            token: "t".into(),
            name: "notes.txt".into(),
            bytes: 1,
            sha256: String::new(),
            dev: 1,
            ino: 1,
        }];
        let job = ledger.create_job("req", OPERATOR, &files).expect("job");
        (dir, ledger, job)
    }

    fn request(job: i64, observed: u64, expires: u64) -> DeviceAllowlistRequest {
        let evidence = evidence();
        DeviceAllowlistRequest {
            format: REQUEST_FORMAT.into(),
            id: "0".repeat(32),
            job,
            job_request: "req".into(),
            requested_by_uid: OPERATOR,
            observed_unix: observed,
            expires_unix: expires,
            policy_id: POLICY.into(),
            policy_sha256: "c".repeat(64),
            approver_key_sha256: "d".repeat(64),
            candidate: candidate_entry(&evidence).expect("candidate"),
            evidence,
        }
    }

    #[test]
    fn an_expired_request_is_refused_before_the_signature_is_checked() {
        let (_directory, mut ledger, job) = ledger_with_job();
        let request = request(job, 10, 20);
        ledger
            .insert_device_allowlist_request(&request)
            .expect("capture");
        // The empty DER key would fail verification, so the refusal proves the window is checked
        // first: an expired request is refused whatever the body carries.
        let error = import(
            &mut ledger,
            &trust(),
            &request.id,
            "{}",
            &"a".repeat(128),
            Caller {
                uid: APPROVER,
                now: 30,
                operator: None,
            },
        )
        .expect_err("expired request accepted");
        assert!(format!("{error:#}").contains("expired"), "{error:#}");
    }

    #[test]
    fn a_fresh_request_without_a_valid_signature_is_refused() {
        let (_directory, mut ledger, job) = ledger_with_job();
        let request = request(job, 10, 100);
        ledger
            .insert_device_allowlist_request(&request)
            .expect("capture");
        let error = import(
            &mut ledger,
            &trust(),
            &request.id,
            "{}",
            &"a".repeat(128),
            Caller {
                uid: APPROVER,
                now: 50,
                operator: None,
            },
        )
        .expect_err("unsigned body accepted");
        assert!(
            format!("{error:#}").contains("verification failed"),
            "{error:#}"
        );
    }

    fn decision() -> AllowlistDecision {
        AllowlistDecision {
            allowlist_sha256: "e".repeat(64),
            allowlist_bytes: "{}".into(),
            signature_hex: "f".repeat(128),
            policy_id: POLICY.into(),
            approver: "approver".into(),
            key_sha256: "d".repeat(64),
            entries: 1,
            issued_unix: 1,
            expires_unix: 200,
            imported_by_uid: APPROVER,
            imported_unix: 20,
        }
    }

    #[test]
    fn the_two_party_scope_is_checked_before_the_idempotent_return() {
        let (_directory, mut ledger, job) = ledger_with_job();
        let request = request(job, 10, 100);
        let record = ledger
            .insert_device_allowlist_request(&request)
            .expect("capture");
        // The live operator account no longer matches the capture: a rotated daemon refuses,
        // whether or not the signature would have verified.
        let error = import(
            &mut ledger,
            &trust(),
            &request.id,
            "{}",
            &"a".repeat(128),
            Caller {
                uid: APPROVER,
                now: 50,
                operator: Some(4000),
            },
        )
        .expect_err("stale operator scope accepted");
        assert!(
            format!("{error:#}").contains("not the current operator"),
            "{error:#}"
        );
        // The capturing account, now in the approver seat, cannot decide its own request.
        let error = import(
            &mut ledger,
            &trust(),
            &request.id,
            "{}",
            &"a".repeat(128),
            Caller {
                uid: OPERATOR,
                now: 50,
                operator: Some(OPERATOR),
            },
        )
        .expect_err("self decision accepted");
        assert!(
            format!("{error:#}").contains("captured itself"),
            "{error:#}"
        );
        // Even with a decision already recorded, the scope check comes first: an existing
        // decision can never be returned to an account that may not decide the request.
        ledger
            .insert_device_allowlist_decision(&record.request_sha256, &decision())
            .expect("decision");
        let error = import(
            &mut ledger,
            &trust(),
            &request.id,
            "{}",
            &"a".repeat(128),
            Caller {
                uid: OPERATOR,
                now: 50,
                operator: Some(OPERATOR),
            },
        )
        .expect_err("existing decision returned across a scope change");
        assert!(
            format!("{error:#}").contains("captured itself"),
            "{error:#}"
        );
    }

    #[test]
    fn the_approver_queue_hides_expired_and_other_accounts_requests() {
        let (_directory, mut ledger, job) = ledger_with_job();
        let request = request(job, 10, 20);
        let record = ledger
            .insert_device_allowlist_request(&request)
            .expect("capture");
        let open = |at: u64, operator: u32, approver: u32| {
            ledger
                .device_allowlist_queue(&"c".repeat(64), &"d".repeat(64), operator, approver, at, 0)
                .expect("queue")
        };
        let (entries, more) = open(15, OPERATOR, APPROVER);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert_eq!(entries[0].id, record.request.id);
        assert!(!more);
        let (expired, _) = open(25, OPERATOR, APPROVER);
        assert!(expired.is_empty(), "{expired:?}");
        let (wrong_operator, _) = open(15, 4000, APPROVER);
        assert!(wrong_operator.is_empty(), "{wrong_operator:?}");
        let (self_capture, _) = open(15, OPERATOR, OPERATOR);
        assert!(self_capture.is_empty(), "{self_capture:?}");
    }

    #[test]
    fn one_decision_per_request_is_enforced() {
        let (_directory, mut ledger, job) = ledger_with_job();
        let request = request(job, 10, 100);
        let record = ledger
            .insert_device_allowlist_request(&request)
            .expect("capture");
        let decision = decision();
        ledger
            .insert_device_allowlist_decision(&record.request_sha256, &decision)
            .expect("first decision");
        let error = ledger
            .insert_device_allowlist_decision(&record.request_sha256, &decision)
            .expect_err("second decision accepted");
        assert!(
            format!("{error:#}").contains("already recorded"),
            "{error:#}"
        );
        let stored = ledger
            .device_allowlist_request(&request.id)
            .expect("read")
            .expect("stored");
        assert_eq!(stored.state, RequestState::Imported);
        assert_eq!(
            stored.decision.expect("decision").allowlist_sha256,
            "e".repeat(64)
        );
    }

    #[test]
    fn the_signed_entry_must_name_the_requested_device() {
        let evidence = evidence();
        let candidate: DeviceAllowlistEntry =
            serde_json::from_str(&candidate_entry(&evidence).expect("candidate")).expect("entry");
        assert!(entry_names(&candidate, &evidence));
        let mut other_port = candidate.clone();
        other_port.via_port = "1-3".into();
        assert!(!entry_names(&other_port, &evidence));
        let mut other_device = candidate.clone();
        other_device.descriptor_sha256 = "b".repeat(64);
        assert!(!entry_names(&other_device, &evidence));
        let mut serial_bound = candidate.clone();
        serial_bound.serial = "other".into();
        assert!(!entry_names(&serial_bound, &evidence));
        let mut wildcard = candidate;
        wildcard.serial = String::new();
        assert!(entry_names(&wildcard, &evidence));
    }
}
