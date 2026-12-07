use anyhow::{Context, Result, anyhow, bail, ensure};
use portstamp::waiver::{WaiverInput, WaiverRecord};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Duration;

use crate::options::Roles;
use crate::protocol::{Reply, Request};
use crate::waiver::{self, Candidate};
use crate::waiver_trust::Trust;
use crate::worker::Engine;

const MAX_REPLY: usize = 200 * 1024;

/// The accounts the daemon serves. Legacy mode is the single-account report-only daemon: the
/// socket is owner-only and every request is handled as before. Role mode binds one operator
/// account and one approver account, and every request is authorised against the kernel-reported
/// peer before any work is done.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Access {
    /// The single-account report-only daemon. `service` is the daemon's own account, which is
    /// the only account the owner-only socket admits.
    Legacy { service: u32 },
    /// The two-account workflow: the operator intakes, starts, tracks and exports, and captures
    /// and reads its own waiver requests; the approver only reviews the queue and imports
    /// signed decisions.
    Roles(Roles),
}

impl Access {
    fn of(config: &crate::options::Config) -> Self {
        match config.roles {
            Some(roles) => Self::Roles(roles),
            None => Self::Legacy {
                // SAFETY: geteuid has no preconditions and cannot fail.
                service: unsafe { libc::geteuid() },
            },
        }
    }

    /// Whether the socket must be reachable by more than its owner's account.
    fn shared(&self) -> bool {
        matches!(self, Self::Roles(_))
    }

    /// The operator account of the two-account workflow; only meaningful in role mode.
    fn operator(&self) -> u32 {
        match self {
            Self::Roles(roles) => roles.operator,
            Self::Legacy { service } => *service,
        }
    }

    /// The role a peer may act in for one request, or why it may not. This runs before the
    /// controller is touched, so an unauthorised peer can neither read state nor start work.
    fn admit(&self, uid: u32, request: &Request) -> Result<Role> {
        match self {
            Self::Legacy { service } => {
                ensure!(
                    uid == *service,
                    "local peer uid {uid} is not the daemon's account"
                );
                Ok(Role::Legacy)
            }
            Self::Roles(roles) => {
                let role = if uid == roles.operator {
                    Role::Operator
                } else if uid == roles.approver {
                    Role::Approver
                } else {
                    bail!("local peer uid {uid} is neither the operator nor the approver");
                };
                match role {
                    Role::Approver => ensure!(
                        matches!(
                            request,
                            Request::WaiverQueue { .. }
                                | Request::WaiverShow { .. }
                                | Request::WaiverImport { .. }
                        ),
                        "the approver may only review the waiver queue and import signed decisions"
                    ),
                    Role::Operator => ensure!(
                        !matches!(
                            request,
                            Request::WaiverQueue { .. } | Request::WaiverImport { .. }
                        ),
                        "only the approver reviews the waiver queue and imports decisions"
                    ),
                    Role::Legacy => {}
                }
                Ok(role)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Role {
    /// The single-account daemon: every request, under the legacy requester rule.
    Legacy,
    /// The two-account operator: every operator request, and its own waiver requests.
    Operator,
    /// The two-account approver: the queue, review and import only.
    Approver,
}

struct Controller {
    engine: Mutex<Engine>,
    export: Mutex<()>,
    waiver_trust: Option<Trust>,
    access: Access,
}

pub fn serve(config: crate::options::Config) -> Result<()> {
    let waiver_trust = config
        .waiver_trust
        .as_deref()
        .map(Trust::load)
        .transpose()?;
    let access = Access::of(&config);
    if let Access::Roles(roles) = access {
        eprintln!(
            "portstamp-jobd: two-account report-only workflow; operator uid {}, approver uid {}; \
             no release authority, no Cyber approval",
            roles.operator, roles.approver
        );
    }
    let socket = crate::server::Socket::bind(&config.socket, access.shared())?;
    let controller = Arc::new(Controller {
        engine: Mutex::new(Engine::open(config)?),
        export: Mutex::new(()),
        waiver_trust,
        access,
    });
    if matches!(access, Access::Legacy { .. }) {
        eprintln!(
            "portstamp-jobd: local development report-only intake; no production isolation, no release authority, no Cyber approval"
        );
    }
    loop {
        let stream = match socket.accept() {
            Ok(stream) => stream,
            Err(e) => {
                eprintln!("portstamp-jobd: accept failed: {e}");
                continue;
            }
        };
        let uid = match crate::server::Socket::peer_uid(&stream) {
            Ok(uid) => uid,
            Err(_) => continue,
        };
        let controller = Arc::clone(&controller);
        std::thread::Builder::new()
            .name("rpc".into())
            .spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                let reply = match crate::protocol::receive::<Request>(&stream) {
                    Ok(request) => handle(&controller, uid, request),
                    Err(e) => Reply::Error(format!("unreadable request: {e}")),
                };
                let reply = match serde_json::to_vec(&reply) {
                    Ok(bytes) if bytes.len() <= MAX_REPLY => reply,
                    _ => Reply::Error(
                        "reply exceeded the protocol frame limit; request a smaller page".into(),
                    ),
                };
                let _ = crate::protocol::send(&stream, &reply);
            })?;
    }
}

fn handle(controller: &Controller, uid: u32, request: Request) -> Reply {
    let role = match controller.access.admit(uid, &request) {
        Ok(role) => role,
        Err(e) => {
            eprintln!("portstamp-jobd: refused peer uid {uid}: {e:#}");
            return Reply::Error(format!("not permitted: {e:#}"));
        }
    };
    let mut engine = match controller.engine.lock() {
        Ok(engine) => engine,
        Err(_) => return Reply::Error("controller unavailable".into()),
    };
    match request {
        Request::Intake { offset } => {
            let (entries, more) = engine.intake.page(offset);
            // Capacity is reported for the custody filesystem, where originals and the job tree
            // are written, so the operator's shortfall warning matches what staging enforces.
            Reply::Intake {
                entries,
                more,
                free_bytes: crate::fsutil::free_bytes(&engine.config.state),
                reserve_bytes: crate::intake::non_original_reserve(&engine.config),
            }
        }
        Request::Start { selected } => start(&mut engine, uid, selected),
        Request::Active => match engine.active() {
            Ok(summary) => Reply::Active(summary),
            Err(e) => Reply::Error(format!("status unavailable: {e}")),
        },
        Request::Status { job } => match engine.job(job) {
            Ok(summary) => Reply::Status(summary),
            Err(e) => Reply::Error(format!("status unavailable: {e}")),
        },
        Request::History { offset } => match engine.ledger.history(offset) {
            Ok((jobs, more)) => Reply::History { jobs, more },
            Err(e) => Reply::Error(format!("history unavailable: {e}")),
        },
        Request::Objects { job, offset } => {
            match crate::receipt::object_rows(&engine.ledger, job, offset) {
                Ok((entries, more)) => Reply::Objects { entries, more },
                Err(e) => Reply::Error(format!("objects unavailable: {e}")),
            }
        }
        Request::Cancel { job } => {
            if engine.cancel(job) {
                Reply::Cancelled
            } else {
                Reply::Error("no matching active job".into())
            }
        }
        Request::Export { job } => {
            let _export = match controller.export.try_lock() {
                Ok(guard) => guard,
                Err(TryLockError::WouldBlock) => {
                    return Reply::Error("receipt export already in progress".into());
                }
                Err(TryLockError::Poisoned(_)) => {
                    return Reply::Error("receipt export unavailable".into());
                }
            };
            let snapshot = match crate::receipt::ExportSnapshot::capture(&engine.ledger, job) {
                Ok(snapshot) => snapshot,
                Err(e) => return Reply::Error(format!("export refused: {e}")),
            };
            let custody = Arc::clone(&engine.custody);
            drop(engine);
            match crate::receipt::export(&custody, &snapshot) {
                Ok(name) => Reply::Exported { name },
                Err(e) => Reply::Error(format!("export refused: {e}")),
            }
        }
        Request::WaiverRequest { job, input } => {
            drop(engine);
            waiver_reply(capture_waiver(controller, job, uid, input))
        }
        Request::WaiverImport {
            decision,
            signature,
        } => {
            drop(engine);
            waiver_reply(import_waiver(controller, role, uid, decision, signature))
        }
        Request::WaiverShow { id } => match role {
            Role::Approver => waiver_reply(read_for_approver(controller, &engine, &id, uid)),
            Role::Legacy => waiver_reply(read_waiver(&engine, &id, uid)),
            Role::Operator => waiver_reply(read_for_operator(controller, &engine, &id, uid)),
        },
        Request::WaiverList { job, offset } => {
            let result = (|| {
                ensure!(
                    engine.ledger.peer_uid(job)? == uid,
                    "waivers are restricted to the job's submitting UID"
                );
                let (ids, more) = engine.ledger.waiver_ids(job, offset)?;
                Ok(Reply::WaiverList { ids, more })
            })();
            result.unwrap_or_else(|e: anyhow::Error| Reply::Error(format!("waiver refused: {e:#}")))
        }
        Request::WaiverQueue { offset } => {
            let result = (|| {
                let trust = controller
                    .waiver_trust
                    .as_ref()
                    .context("no waiver trust file is configured")?;
                let (entries, more) = engine.ledger.waiver_queue(
                    &trust.policy_sha256,
                    &trust.key_sha256,
                    controller.access.operator(),
                    uid,
                    offset,
                )?;
                Ok(Reply::WaiverQueue { entries, more })
            })();
            result.unwrap_or_else(|e: anyhow::Error| Reply::Error(format!("waiver refused: {e:#}")))
        }
    }
}

fn waiver_reply(result: Result<WaiverRecord>) -> Reply {
    match result {
        Ok(record) => Reply::WaiverRecord(Box::new(record)),
        Err(e) => Reply::Error(format!("waiver refused: {e:#}")),
    }
}

fn read_waiver(engine: &Engine, id: &str, uid: u32) -> Result<WaiverRecord> {
    let record = engine
        .ledger
        .waiver(id)?
        .context("unknown waiver request")?;
    waiver::check_requester(&record, uid)?;
    Ok(record)
}

/// The approver's review read: scope is the current policy, pinned key and operator account,
/// never the requester, so a request captured under a retired policy or by an account that is
/// no longer the operator is invisible even when its ID is known.
fn read_for_approver(
    controller: &Controller,
    engine: &Engine,
    id: &str,
    uid: u32,
) -> Result<WaiverRecord> {
    let trust = controller
        .waiver_trust
        .as_ref()
        .context("no waiver trust file is configured")?;
    let record = engine
        .ledger
        .waiver_for_approver(id)?
        .context("unknown waiver request")?;
    check_approver_scope(&record, trust, controller.access.operator(), uid)?;
    Ok(record)
}

/// The operator's read of its own request, under the same live scope the approver applies: a
/// request captured under a retired policy, key or operator account is gone from both sides.
fn read_for_operator(
    controller: &Controller,
    engine: &Engine,
    id: &str,
    uid: u32,
) -> Result<WaiverRecord> {
    let trust = controller
        .waiver_trust
        .as_ref()
        .context("no waiver trust file is configured")?;
    let record = engine
        .ledger
        .waiver_for_approver(id)?
        .context("unknown waiver request")?;
    check_operator_scope(&record, trust, controller.access.operator(), uid)?;
    Ok(record)
}

/// The operator's scope: the request was captured under the current policy and pinned key by
/// the live operator account, which is the account reading it.
fn check_operator_scope(
    record: &WaiverRecord,
    trust: &Trust,
    operator: u32,
    uid: u32,
) -> Result<()> {
    check_approver_scope(record, trust, operator, u32::MAX)?;
    ensure!(
        record.request.requested_by_uid == uid,
        "waivers are restricted to the requesting UID"
    );
    Ok(())
}

/// The approver's scope: the request was captured under the policy and pinned key this daemon
/// holds, by the live operator account, and the approver is not its own requester. The same
/// check the queue filters on.
fn check_approver_scope(
    record: &WaiverRecord,
    trust: &Trust,
    operator: u32,
    uid: u32,
) -> Result<()> {
    let request = &record.request;
    ensure!(
        request.policy_sha256 == trust.policy_sha256
            && request.approver_key_sha256 == trust.key_sha256,
        "waiver request was captured under a different policy or approver key"
    );
    ensure!(
        request.requested_by_uid == operator,
        "waiver request was captured by an account that is not the current operator"
    );
    ensure!(
        request.requested_by_uid != uid,
        "the approver may not decide a waiver it requested itself"
    );
    Ok(())
}

fn capture_waiver(
    controller: &Controller,
    job: i64,
    uid: u32,
    input: WaiverInput,
) -> Result<WaiverRecord> {
    let trust = controller
        .waiver_trust
        .as_ref()
        .context("no waiver trust file is configured")?;
    let _io = controller
        .export
        .try_lock()
        .map_err(|_| anyhow!("custody verification is busy or unavailable"))?;
    let engine = controller
        .engine
        .lock()
        .map_err(|_| anyhow!("controller unavailable"))?;
    let candidate = Candidate::capture(
        &engine.ledger,
        job,
        uid,
        &input,
        trust,
        engine.config.definitions_max_age.as_secs(),
    )?;
    let custody = Arc::clone(&engine.custody);
    drop(engine);
    candidate.check_custody(&custody)?;
    let mut engine = controller
        .engine
        .lock()
        .map_err(|_| anyhow!("controller unavailable"))?;
    let request = candidate.into_request(uid, input, trust)?;
    engine.ledger.insert_waiver_request(&request)
}

fn import_waiver(
    controller: &Controller,
    role: Role,
    uid: u32,
    signed_json: String,
    signature_hex: String,
) -> Result<WaiverRecord> {
    let trust = controller
        .waiver_trust
        .as_ref()
        .context("no waiver trust file is configured")?;
    let _io = controller
        .export
        .try_lock()
        .map_err(|_| anyhow!("custody verification is busy or unavailable"))?;
    let decision = trust.verify(&signed_json, &signature_hex)?;
    let engine = controller
        .engine
        .lock()
        .map_err(|_| anyhow!("controller unavailable"))?;
    let mut record = engine
        .ledger
        .waiver(&decision.request_id)?
        .context("unknown waiver request")?;
    // Legacy: the importer must be the account that captured the request. Two-account: the
    // importer is the approver account, and the stored requester must be the live operator
    // account, so neither account can decide a request the other did not submit.
    let requester = match role {
        Role::Legacy => uid,
        Role::Operator => {
            bail!("the operator may not import a waiver decision; the approver imports it")
        }
        Role::Approver => {
            check_approver_scope(&record, trust, controller.access.operator(), uid)?;
            record.request.requested_by_uid
        }
    };
    if role == Role::Legacy {
        waiver::check_requester(&record, requester)?;
    }
    waiver::check_decision(&record, &decision, trust, waiver::now()?)?;
    // The job must still belong to the account that captured the request. Legacy checks the
    // importer; the approver never owns the job, so the stored requester is used instead.
    let candidate = Candidate::capture(
        &engine.ledger,
        record.request.job,
        requester,
        &record.request.input,
        trust,
        engine.config.definitions_max_age.as_secs(),
    )?;
    candidate.check_binding(&record.request)?;
    let custody = Arc::clone(&engine.custody);
    drop(engine);
    candidate.check_custody(&custody)?;
    let mut engine = controller
        .engine
        .lock()
        .map_err(|_| anyhow!("controller unavailable"))?;
    let at = waiver::now()?;
    candidate.check_fresh(at)?;
    waiver::check_decision(&record, &decision, trust, at)?;
    // The audit names the account that actually imported: the approver in the two-account
    // workflow, never the requester.
    let imported = waiver::imported(decision, signed_json, signature_hex, trust, uid, at);
    engine.ledger.insert_waiver_decision(&imported)?;
    record.decision = Some(imported);
    Ok(record)
}

fn start(engine: &mut Engine, uid: u32, selected: Vec<String>) -> Reply {
    let selections = match engine.intake.resolve(&selected) {
        Ok(selections) => selections,
        Err(e) => return Reply::Error(format!("selection refused: {e}")),
    };
    if let Err(e) = crate::intake::check_capacity(&engine.config, &selections) {
        return Reply::Error(format!("selection refused: {e}"));
    }
    if engine.busy() {
        return Reply::Error("selection refused: one job is already active".into());
    }
    let request_id = format!("req-{}", crate::fsutil::random_hex(8));
    match engine.start(&request_id, uid, &selections) {
        Ok(job) => {
            eprintln!(
                "portstamp-jobd: job {job} accepted from local peer uid {uid} as {request_id} (report only)"
            );
            Reply::Accepted { job }
        }
        Err(e) => Reply::Error(format!("job not accepted: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use portstamp::waiver::{
        DECISION_FORMAT, DecisionOutcome, ImportedDecision, REQUEST_FORMAT, WaiverDecision,
        WaiverOriginal, WaiverRequest,
    };
    use sha2::{Digest, Sha256};

    const OPERATOR: u32 = 2000;
    const APPROVER: u32 = 3000;
    const SERVICE: u32 = 1000;
    const POLICY: &str = "c";
    const KEY: &str = "b";

    fn roles() -> Access {
        Access::Roles(Roles {
            operator: OPERATOR,
            approver: APPROVER,
        })
    }

    fn operator_requests() -> Vec<Request> {
        vec![
            Request::Intake { offset: 0 },
            Request::Start {
                selected: vec!["a".into()],
            },
            Request::Active,
            Request::Status { job: 1 },
            Request::History { offset: 0 },
            Request::Objects { job: 1, offset: 0 },
            Request::Cancel { job: 1 },
            Request::Export { job: 1 },
            Request::WaiverRequest {
                job: 1,
                input: input(),
            },
            Request::WaiverList { job: 1, offset: 0 },
        ]
    }

    fn approver_requests() -> Vec<Request> {
        vec![
            Request::WaiverQueue { offset: 0 },
            Request::WaiverShow { id: "x".into() },
            Request::WaiverImport {
                decision: "{}".into(),
                signature: "0".repeat(128),
            },
        ]
    }

    fn input() -> WaiverInput {
        WaiverInput {
            file_class: "sql-dump".into(),
            data_owner: "owner".into(),
            recipient: "recipient".into(),
            destination: "destination".into(),
            business_need: "need".into(),
            safer_route: "none".into(),
            safeguards: "safeguards".into(),
        }
    }

    fn trust() -> Trust {
        Trust::from_parts(
            POLICY.into(),
            POLICY.repeat(64),
            "approver".into(),
            KEY.repeat(64),
            vec!["sql-dump".into()],
            false,
        )
    }

    fn record(requested_by_uid: u32, policy: &str, key: &str) -> WaiverRecord {
        let request = WaiverRequest {
            format: REQUEST_FORMAT.into(),
            id: "a".repeat(32),
            job: 1,
            job_request: "req".into(),
            requested_by_uid,
            requested_unix: 1,
            policy_id: POLICY.into(),
            policy_sha256: policy.repeat(64),
            approver_key_sha256: key.repeat(64),
            evidence_sha256: "e".repeat(64),
            originals: vec![WaiverOriginal {
                name: "dump.sql".into(),
                bytes: 10,
                sha256: "d".repeat(64),
                hold_reasons: vec![],
            }],
            input: input(),
        };
        let request_json = serde_json::to_string(&request).expect("request body");
        let request_sha256 = hex::encode(Sha256::digest(request_json.as_bytes()));
        WaiverRecord {
            request,
            request_sha256,
            request_json,
            decision: None,
        }
    }

    fn decision(record: &WaiverRecord) -> WaiverDecision {
        WaiverDecision {
            format: DECISION_FORMAT.into(),
            request_id: record.request.id.clone(),
            request_sha256: record.request_sha256.clone(),
            policy_id: POLICY.into(),
            outcome: DecisionOutcome::Approved,
            justification: "approved".into(),
            issued_unix: 2,
            expires_unix: 100,
        }
    }

    #[test]
    fn role_matrix_admits_only_each_accounts_own_requests() {
        let access = roles();
        for request in operator_requests() {
            assert_eq!(
                access.admit(OPERATOR, &request).expect("operator request"),
                Role::Operator
            );
            assert!(
                access.admit(APPROVER, &request).is_err(),
                "approver admitted to {request:?}"
            );
            assert!(access.admit(SERVICE, &request).is_err());
            assert!(access.admit(0, &request).is_err());
        }
        for request in approver_requests() {
            assert_eq!(
                access.admit(APPROVER, &request).expect("approver request"),
                Role::Approver
            );
            assert!(access.admit(SERVICE, &request).is_err());
        }
        // The operator may never import a decision, even one it could otherwise read.
        let import = Request::WaiverImport {
            decision: "{}".into(),
            signature: "0".repeat(128),
        };
        assert!(access.admit(OPERATOR, &import).is_err());
        // The queue is the approver's alone; the operator tracks its own requests per job.
        assert!(
            access
                .admit(OPERATOR, &Request::WaiverQueue { offset: 0 })
                .is_err()
        );
        // Review is shared by both roles, but each sees it under its own scope rule.
        let show = Request::WaiverShow { id: "x".into() };
        assert_eq!(
            access.admit(APPROVER, &show).expect("approver"),
            Role::Approver
        );
        assert_eq!(
            access.admit(OPERATOR, &show).expect("operator"),
            Role::Operator
        );
        // The approver never imports on the operator's behalf, and never starts or exports.
        assert!(
            access
                .admit(APPROVER, &Request::Start { selected: vec![] })
                .is_err()
        );
        assert!(access.admit(APPROVER, &Request::Export { job: 1 }).is_err());
        assert!(
            access
                .admit(APPROVER, &Request::History { offset: 0 })
                .is_err()
        );
    }

    #[test]
    fn legacy_admits_only_the_service_account() {
        let access = Access::Legacy { service: SERVICE };
        assert_eq!(
            access
                .admit(SERVICE, &Request::Intake { offset: 0 })
                .expect("service request"),
            Role::Legacy
        );
        assert!(
            access
                .admit(OPERATOR, &Request::Intake { offset: 0 })
                .is_err()
        );
        assert!(
            access
                .admit(OPERATOR, &Request::WaiverQueue { offset: 0 })
                .is_err()
        );
        assert!(access.admit(0, &Request::Active).is_err());
        assert!(!access.shared());
        assert!(roles().shared());
    }

    #[test]
    fn approver_scope_excludes_own_requests_and_foreign_policies() {
        let trust = trust();
        check_approver_scope(&record(OPERATOR, POLICY, KEY), &trust, OPERATOR, APPROVER)
            .expect("operator request is in scope");
        assert!(
            check_approver_scope(&record(APPROVER, POLICY, KEY), &trust, OPERATOR, APPROVER)
                .is_err(),
            "approver admitted to its own request"
        );
        assert!(
            check_approver_scope(&record(OPERATOR, "d", KEY), &trust, OPERATOR, APPROVER).is_err(),
            "retired policy admitted"
        );
        assert!(
            check_approver_scope(&record(OPERATOR, POLICY, "e"), &trust, OPERATOR, APPROVER)
                .is_err(),
            "foreign approver key admitted"
        );
    }

    #[test]
    fn a_request_from_a_retired_operator_account_is_out_of_scope() {
        // The account that captured the request is no longer the live operator; neither the
        // queue nor an import may act on it, even though policy and key still match.
        let trust = trust();
        const RETIRED: u32 = 4000;
        let record = record(RETIRED, POLICY, KEY);
        assert!(
            check_approver_scope(&record, &trust, OPERATOR, APPROVER).is_err(),
            "retired operator account admitted"
        );
        // The decision itself is otherwise valid, so the refusal is the scope check alone.
        waiver::check_decision(&record, &decision(&record), &trust, 3).expect("valid decision");
    }

    #[test]
    fn operator_scope_reads_only_its_own_live_request() {
        let trust = trust();
        let record = record(OPERATOR, POLICY, KEY);
        check_operator_scope(&record, &trust, OPERATOR, OPERATOR).expect("own request");
        assert!(
            check_operator_scope(&record, &trust, OPERATOR, 4000).is_err(),
            "another account read the operator's request"
        );
        assert!(
            check_operator_scope(&record, &trust, 4000, OPERATOR).is_err(),
            "retired operator account admitted"
        );
        let retired = super::tests::record(4000, POLICY, KEY);
        assert!(
            check_operator_scope(&retired, &trust, OPERATOR, 4000).is_err(),
            "retired operator request admitted"
        );
    }

    #[test]
    fn self_approval_of_a_historical_request_is_refused() {
        // The approver account captured a request while it was the operator on another
        // deployment; the same account must never decide it, even though the decision itself
        // would verify and bind.
        let trust = trust();
        let record = record(APPROVER, POLICY, KEY);
        check_approver_scope(&record, &trust, APPROVER, APPROVER)
            .expect_err("self-approval admitted");
        // The decision itself is otherwise valid, so the refusal is the scope check alone.
        waiver::check_decision(&record, &decision(&record), &trust, 3).expect("valid decision");
    }

    #[test]
    fn decision_checks_still_reject_stale_foreign_and_replayed_decisions() {
        let trust = trust();
        let record = record(OPERATOR, POLICY, KEY);
        let valid = decision(&record);
        waiver::check_decision(&record, &valid, &trust, 3).expect("valid decision");
        // Expired at the decision time.
        assert!(waiver::check_decision(&record, &valid, &trust, 100).is_err());
        // Future-dated or predating the request.
        let mut early = decision(&record);
        early.issued_unix = 0;
        assert!(waiver::check_decision(&record, &early, &trust, 3).is_err());
        // A decision for another request digest never binds this one.
        let mut foreign = decision(&record);
        foreign.request_sha256 = "0".repeat(64);
        assert!(waiver::check_decision(&record, &foreign, &trust, 3).is_err());
        // A retired policy or a different pinned key is refused.
        let retired = super::tests::record(OPERATOR, "d", KEY);
        assert!(waiver::check_decision(&retired, &valid, &trust, 3).is_err());
        let rekeyed = super::tests::record(OPERATOR, POLICY, "e");
        assert!(waiver::check_decision(&rekeyed, &valid, &trust, 3).is_err());
        // A replay against an already decided request is refused.
        let mut decided = record.clone();
        decided.decision = Some(ImportedDecision {
            decision: valid.clone(),
            signed_json: String::new(),
            signature_hex: "0".repeat(128),
            approver: "approver".into(),
            key_sha256: KEY.repeat(64),
            imported_by_uid: APPROVER,
            imported_unix: 3,
        });
        assert!(waiver::check_decision(&decided, &valid, &trust, 3).is_err());
    }

    #[test]
    fn legacy_requester_rule_still_binds_the_importer() {
        let record = record(OPERATOR, POLICY, KEY);
        waiver::check_requester(&record, OPERATOR).expect("requester");
        assert!(waiver::check_requester(&record, APPROVER).is_err());
    }
}
