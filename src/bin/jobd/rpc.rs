use anyhow::{Context, Result, anyhow, bail, ensure};
use portstamp::device_allowlist::{DeviceAllowlistRecord, DeviceGrant, GrantState};
use portstamp::release::{DeliveryState, ReleaseOutcome, ReleaseRecord, ReleaseState};
use portstamp::waiver::{WaiverInput, WaiverRecord};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Duration;

use crate::audit_trust::AuditTrust;
use crate::device_allowlist as device_requests;
use crate::device_trust::DeviceTrust;
use crate::options::Roles;
use crate::protocol::{Reply, Request};
use crate::release as release_auth;
use crate::release_trust::ReleaseTrust;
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
    /// the only account the owner-only socket admits; `uploader` is the optional dedicated
    /// release uploader account.
    Legacy { service: u32, uploader: Option<u32> },
    /// The two-account workflow: the operator intakes, starts, tracks and exports, and captures
    /// and reads its own waiver requests; the approver only reviews the queue and imports
    /// signed decisions; the dedicated uploader may only present a capability; the provisioned
    /// ST account may read audit state and import a signed clearance, and nothing else.
    Roles {
        roles: Roles,
        uploader: Option<u32>,
        st: Option<u32>,
    },
}

impl Access {
    fn of(config: &crate::options::Config) -> Self {
        match config.roles {
            Some(roles) => Self::Roles {
                roles,
                uploader: config.uploader_uid,
                st: config.st_uid,
            },
            None => Self::Legacy {
                // SAFETY: geteuid has no preconditions and cannot fail.
                service: unsafe { libc::geteuid() },
                uploader: config.uploader_uid,
            },
        }
    }

    /// Whether the socket must be reachable by more than its owner's account.
    fn shared(&self) -> bool {
        matches!(self, Self::Roles { .. })
    }

    /// The operator account of the two-account workflow; only meaningful in role mode.
    fn operator(&self) -> u32 {
        match self {
            Self::Roles { roles, .. } => roles.operator,
            Self::Legacy { service, .. } => *service,
        }
    }

    /// The role a peer may act in for one request, or why it may not. This runs before the
    /// controller is touched, so an unauthorised peer can neither read state nor start work.
    fn admit(&self, uid: u32, request: &Request) -> Result<Role> {
        match self {
            Self::Legacy { service, uploader } => {
                if uid == *service {
                    Ok(Role::Legacy)
                } else if *uploader == Some(uid) {
                    ensure!(
                        matches!(request, Request::DeliveryVerify { .. }),
                        "the release uploader may only present a capability"
                    );
                    Ok(Role::Uploader)
                } else {
                    bail!("local peer uid {uid} is not a permitted account")
                }
            }
            Self::Roles {
                roles,
                uploader,
                st,
            } => {
                let role = if uid == roles.operator {
                    Role::Operator
                } else if uid == roles.approver {
                    Role::Approver
                } else if *uploader == Some(uid) {
                    Role::Uploader
                } else if *st == Some(uid) {
                    Role::Maintenance
                } else {
                    bail!(
                        "local peer uid {uid} is none of the operator, approver, uploader, or ST account"
                    );
                };
                match role {
                    Role::Approver => ensure!(
                        matches!(
                            request,
                            Request::Audit
                                | Request::WaiverQueue { .. }
                                | Request::WaiverShow { .. }
                                | Request::WaiverImport { .. }
                                | Request::ReleaseQueue { .. }
                                | Request::ReleaseShow { .. }
                                | Request::ReleaseImport { .. }
                                | Request::ReleaseStatus { .. }
                                | Request::ReleaseDeliver { .. }
                                | Request::DeviceAllowlistQueue { .. }
                                | Request::DeviceAllowlistShow { .. }
                                | Request::DeviceAllowlistImport { .. }
                        ),
                        "the approver may only review queue entries, import signed decisions, start a delivery, and read audit state"
                    ),
                    Role::Operator => {
                        ensure!(
                            !matches!(
                                request,
                                Request::WaiverQueue { .. } | Request::WaiverImport { .. }
                            ),
                            "only the approver reviews the waiver queue and imports decisions"
                        );
                        ensure!(
                            !matches!(
                                request,
                                Request::ReleaseQueue { .. } | Request::ReleaseImport { .. }
                            ),
                            "only the approver reviews the release queue and imports release decisions"
                        );
                        ensure!(
                            !matches!(
                                request,
                                Request::DeviceAllowlistQueue { .. }
                                    | Request::DeviceAllowlistImport { .. }
                            ),
                            "only the approver reviews the device allowlist queue and imports decisions"
                        );
                        ensure!(
                            !matches!(request, Request::DeliveryVerify { .. }),
                            "only the release uploader may verify a delivery"
                        );
                        ensure!(
                            !matches!(request, Request::AuditClearanceImport { .. }),
                            "only the authenticated ST account may import an audit clearance"
                        );
                    }
                    Role::Uploader => ensure!(
                        matches!(request, Request::DeliveryVerify { .. }),
                        "the release uploader may only present a capability"
                    ),
                    Role::Maintenance => ensure!(
                        matches!(
                            request,
                            Request::Audit | Request::AuditClearanceImport { .. }
                        ),
                        "the ST account may only read audit state and import a signed clearance"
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
    /// The two-account approver: the queue, review, import and the credential entry that starts a
    /// delivery.
    Approver,
    /// The dedicated release uploader: capability verification only. The terminal result
    /// travels on the handoff connection jobd opened.
    Uploader,
    /// The provisioned ST account: audit state and signed clearance import only. It is never the
    /// operator, approver, uploader or daemon, and the pinned signature is still required.
    Maintenance,
}

struct Controller {
    engine: Mutex<Engine>,
    export: Mutex<()>,
    /// Serialises media grant requests across the broker call. The engine lock is dropped while
    /// the broker mounts or unmounts, so this guard is what keeps two operators from racing a
    /// second grant against the first.
    grants: Mutex<()>,
    waiver_trust: Option<Trust>,
    /// The pinned device-allowlist approver key for imported decisions, if provisioned.
    device_trust: Option<DeviceTrust>,
    /// The pinned ST key for audit-hold clearances, if provisioned.
    audit_trust: Option<AuditTrust>,
    access: Access,
}

pub fn serve(config: crate::options::Config) -> Result<()> {
    let waiver_trust = config
        .waiver_trust
        .as_deref()
        .map(Trust::load)
        .transpose()?;
    let device_trust = config
        .device_trust
        .as_deref()
        .map(DeviceTrust::load)
        .transpose()?;
    let audit_trust = config
        .audit_trust
        .as_deref()
        .map(AuditTrust::load)
        .transpose()?;
    let access = Access::of(&config);
    let audit = crate::audit::Monitor::new(&config);
    let engine = Engine::open(config, Arc::clone(&audit))?;
    audit.start(engine.config.state.join("ledger.sqlite3"));
    let release_note = if engine.release_trust.is_some() {
        "; release authorization records enabled; OCI delivery only through the release uploader"
    } else {
        "; no content delivery"
    };
    if let Access::Roles { roles, .. } = access {
        eprintln!(
            "portstamp-jobd: two-account workflow; operator uid {}, approver uid {}; \
             no Cyber approval{release_note}",
            roles.operator, roles.approver
        );
    }
    match &engine.config.audit_health {
        Some(path) => eprintln!(
            "portstamp-jobd: audit health monitored at {}; a critical or stale source records a durable hold",
            path.display()
        ),
        None => eprintln!(
            "portstamp-jobd: AUDIT HEALTH IS NOT MONITORED (development); a durable hold recorded earlier still blocks work"
        ),
    }
    let socket = crate::server::Socket::bind(&engine.config.socket, access.shared())?;
    let controller = Arc::new(Controller {
        engine: Mutex::new(engine),
        export: Mutex::new(()),
        grants: Mutex::new(()),
        waiver_trust,
        device_trust,
        audit_trust,
        access,
    });
    if matches!(access, Access::Legacy { .. }) {
        eprintln!(
            "portstamp-jobd: local development intake; no production isolation, no Cyber approval{release_note}"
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

/// Keeps only approver-queue entries whose exact scheme, destination and profile name are still
/// advertised by the uploader's live configuration.
fn filter_live_profiles(
    entries: Vec<portstamp::release::ReleaseQueueEntry>,
    live: &[portstamp::preflight::ProfileSummary],
) -> Vec<portstamp::release::ReleaseQueueEntry> {
    entries
        .into_iter()
        .filter(|entry| {
            live.iter().any(|profile| {
                profile.name == entry.profile
                    && profile.destination == entry.destination
                    && profile.scheme == entry.scheme
            })
        })
        .collect()
}

/// Records a refused jobd-side attempt for a transport or uploader failure, then returns the
/// refusal error. `uploader_uid` 0 in the row marks that no uploader verdict exists.
fn record_jobd_preflight_refusal(
    controller: &Controller,
    job: i64,
    nonce: &str,
    profile: &str,
    scheme: &str,
    destination: &str,
    detail: &str,
) -> Result<()> {
    let observed = portstamp::release::now()?;
    let row = portstamp::preflight::PreflightRow::jobd_refusal(
        job,
        nonce,
        profile,
        scheme,
        destination,
        detail,
        observed,
    );
    {
        let mut engine = controller
            .engine
            .lock()
            .map_err(|_| anyhow::anyhow!("controller unavailable"))?;
        engine.ledger.insert_release_preflight(&row)?;
    }
    bail!("preflight refused: {}", row.detail)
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
    engine.reap();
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
                root_folders: engine.intake.root_folders(),
            }
        }
        Request::Retry { job } => {
            let result = (|| {
                ensure!(
                    engine.ledger.peer_uid(job)? == uid,
                    "retry is restricted to the job's submitting UID"
                );
                engine.retry_held(job)?;
                engine.ledger.job(job)
            })();
            match result {
                Ok(summary) => Reply::Status(summary),
                Err(e) => Reply::Error(format!("{e:#}")),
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
                engine.reap();
                Reply::Cancelled
            } else {
                Reply::Error("no matching active job".into())
            }
        }
        Request::DerivedCleanup { apply } => {
            match crate::root::derived_cleanup(&mut engine, apply) {
                Ok(report) => Reply::DerivedCleanup(report),
                Err(e) => Reply::Error(format!("derived cleanup unavailable: {e:#}")),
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
            if let Err(e) = require_audit_clear(&mut engine) {
                return Reply::Error(format!("export withheld during an audit hold: {e:#}"));
            }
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
            Role::Uploader => {
                Reply::Error("waiver refused: the release uploader cannot read waivers".into())
            }
            Role::Maintenance => {
                Reply::Error("waiver refused: the ST account cannot read waivers".into())
            }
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
        Request::ReleaseProfiles => {
            let socket = engine.config.uploader_socket.clone();
            drop(engine);
            match crate::uploader::profiles(&socket) {
                Ok(profiles) => Reply::ReleaseProfiles { profiles },
                Err(error) => Reply::Error(format!("release profiles refused: {error:#}")),
            }
        }
        Request::ReleaseRequest {
            job,
            input,
            profile,
        } => {
            let result = (|| {
                // Everything up to and including the pinned-policy destination check runs
                // before the uploader is contacted at all.
                let (prepared, socket) = {
                    require_audit_clear(&mut engine)
                        .context("release requests are withheld during an audit hold")?;
                    let trust = engine
                        .release_trust
                        .clone()
                        .context("no release trust file is configured")?;
                    let definitions_max_age = engine.config.definitions_max_age.as_secs();
                    ensure!(
                        portstamp::preflight::valid_profile_name(&profile),
                        "the release request names an invalid uploader profile"
                    );
                    let prepared = release_auth::prepare(
                        &engine.ledger,
                        &engine.custody,
                        job,
                        uid,
                        input,
                        &trust,
                        definitions_max_age,
                    )?;
                    (prepared, engine.config.uploader_socket.clone())
                };
                // The read-only preflight runs without the engine lock held. A concurrent job
                // or custody change in this window is caught later by check_binding at import
                // and by the worker's verification before any capability issues; the request
                // record can survive for the prepared manifest and a new request is captured
                // for a changed one.
                drop(engine);
                let destination = prepared.destination().to_owned();
                let scheme = portstamp::preflight::scheme_of(&destination)?;
                let nonce = crate::fsutil::random_hex(16);
                let live = match crate::uploader::profiles(&socket) {
                    Ok(live) => live,
                    Err(error) => {
                        record_jobd_preflight_refusal(
                            controller,
                            prepared.job,
                            &nonce,
                            &profile,
                            scheme,
                            &destination,
                            &format!("uploader profile list failed: {error:#}"),
                        )?;
                        unreachable!("record_jobd_preflight_refusal returns an error")
                    }
                };
                if !live.iter().any(|advertised| {
                    advertised.name == profile
                        && advertised.destination == destination
                        && advertised.scheme == scheme
                }) {
                    let detail = format!(
                        "the uploader does not advertise profile {profile} for {destination}"
                    );
                    record_jobd_preflight_refusal(
                        controller,
                        prepared.job,
                        &nonce,
                        &profile,
                        scheme,
                        &destination,
                        &detail,
                    )?;
                    unreachable!("record_jobd_preflight_refusal returns an error")
                }
                let request = portstamp::preflight::PreflightRequest {
                    nonce: nonce.clone(),
                    profile: profile.clone(),
                    destination: destination.clone(),
                };
                let outcome = match crate::uploader::preflight(&socket, &request) {
                    Ok(outcome) => outcome,
                    Err(error) => {
                        record_jobd_preflight_refusal(
                            controller,
                            prepared.job,
                            &nonce,
                            &profile,
                            scheme,
                            &destination,
                            &format!("uploader preflight failed: {error:#}"),
                        )?;
                        unreachable!("record_jobd_preflight_refusal returns an error")
                    }
                };
                let row = portstamp::preflight::PreflightRow::from_outcome(prepared.job, &outcome);
                let mut engine = controller
                    .engine
                    .lock()
                    .map_err(|_| anyhow::anyhow!("controller unavailable"))?;
                engine.ledger.insert_release_preflight(&row)?;
                if outcome.verdict != portstamp::preflight::PreflightVerdict::Pass {
                    bail!("preflight refused: {}", outcome.detail);
                }
                let block = portstamp::preflight::PreflightBlock::from_outcome(&outcome);
                release_auth::capture(&mut engine.ledger, prepared, block)
            })();
            release_reply(result)
        }
        Request::ReleaseImport {
            decision,
            signature,
        } => {
            let trust = match engine.release_trust.clone() {
                Some(trust) => trust,
                None => {
                    return Reply::Error(
                        "release refused: no release trust file is configured".into(),
                    );
                }
            };
            drop(engine);
            release_reply(import_release(
                controller, role, uid, trust, decision, signature,
            ))
        }
        Request::ReleaseShow { id } => {
            let result = match role {
                Role::Approver => {
                    read_release_for_approver(&engine, &id, uid, controller.access.operator())
                }
                Role::Legacy => read_release(&engine, &id, uid),
                Role::Operator => {
                    read_release_for_operator(&engine, &id, uid, controller.access.operator())
                }
                Role::Uploader => Err(anyhow!("the release uploader cannot read release records")),
                Role::Maintenance => Err(anyhow!("the ST account cannot read release records")),
            };
            release_reply(result)
        }
        Request::ReleaseQueue { offset } => {
            let result = (|| {
                let trust = engine
                    .release_trust
                    .as_ref()
                    .context("no release trust file is configured")?;
                let now = portstamp::release::now()?;
                let (entries, more) = engine.ledger.release_queue(
                    &trust.policy_sha256,
                    &trust.key_sha256,
                    controller.access.operator(),
                    uid,
                    now,
                    offset,
                )?;
                let socket = engine.config.uploader_socket.clone();
                drop(engine);
                // A request is executable only while its exact destination and profile still
                // match the uploader's live configuration.
                let live = crate::uploader::profiles(&socket)?;
                let entries = filter_live_profiles(entries, &live);
                Ok(Reply::ReleaseQueue { entries, more })
            })();
            result
                .unwrap_or_else(|e: anyhow::Error| Reply::Error(format!("release refused: {e:#}")))
        }
        Request::ReleaseStatus { job } => {
            engine.reap();
            let result = (|| {
                let trust = engine
                    .release_trust
                    .as_ref()
                    .context("no release trust file is configured")?;
                ensure!(engine.ledger.job(job)?.is_some(), "unknown job");
                if role != Role::Approver {
                    ensure!(
                        engine.ledger.peer_uid(job)? == uid,
                        "release status is restricted to the job's submitting UID"
                    );
                }
                let Some(status) = engine.ledger.release_status(job)? else {
                    return Ok(Reply::ReleaseStatus(None));
                };
                let record = engine
                    .ledger
                    .release(&status.request_id)?
                    .context("release request disappeared")?;
                match role {
                    Role::Approver => check_release_approver_scope(
                        &record,
                        trust,
                        controller.access.operator(),
                        uid,
                    )?,
                    Role::Operator => check_release_operator_scope(
                        &record,
                        trust,
                        controller.access.operator(),
                        uid,
                    )?,
                    Role::Legacy => release_auth::check_requester(&record, uid)?,
                    Role::Uploader => bail!("the release uploader cannot read release status"),
                    Role::Maintenance => bail!("the ST account cannot read release status"),
                }
                Ok(Reply::ReleaseStatus(Some(status)))
            })();
            result.unwrap_or_else(|e: anyhow::Error| {
                Reply::Error(format!("release status refused: {e:#}"))
            })
        }
        Request::ReleaseDeliver {
            job,
            request_id,
            profile,
        } => {
            let result = (|| {
                require_audit_clear(&mut engine)
                    .context("delivery is withheld during an audit hold")?;
                let trust = engine
                    .release_trust
                    .clone()
                    .context("no release trust file is configured")?;
                ensure!(
                    portstamp::preflight::valid_profile_name(&profile),
                    "the delivery names an invalid uploader profile"
                );
                let record = engine
                    .ledger
                    .release(&request_id)?
                    .context("unknown release request")?;
                ensure!(
                    record.request.job == job,
                    "release request names a different job"
                );
                match role {
                    Role::Legacy => release_auth::check_requester(&record, uid)?,
                    Role::Operator => check_release_operator_scope(
                        &record,
                        &trust,
                        controller.access.operator(),
                        uid,
                    )?,
                    Role::Approver => check_release_approver_scope(
                        &record,
                        &trust,
                        controller.access.operator(),
                        uid,
                    )?,
                    Role::Uploader => bail!("the release uploader may not start a delivery"),
                    Role::Maintenance => bail!("the ST account may not start a delivery"),
                }
                // Profile match only: the preflight lifetime governs queue admission, not a
                // delivery whose issued capability is still valid.
                record.request.delivery_profile(&profile)?;
                match record.status.state {
                    ReleaseState::Issued => {}
                    ReleaseState::Expired => {
                        bail!("release capability expired before delivery")
                    }
                    _ => bail!("release authorization is not issued; nothing can be delivered"),
                }
                let capability = engine
                    .ledger
                    .capability_for_request(&request_id)?
                    .context("release authorization has no issued capability")?;
                ensure!(
                    capability.manifest_sha256 == record.request.manifest_sha256
                        && capability.destination == record.request.input.destination,
                    "release capability does not bind the recorded manifest and destination"
                );
                let at = portstamp::release::now()?;
                ensure!(
                    at < capability.expires_unix,
                    "release capability expired before delivery"
                );
                if let Some(delivery) = &record.status.delivery {
                    match delivery.state {
                        // A completed delivery is idempotent: the recorded digest is the result.
                        DeliveryState::Delivered => {
                            return Ok(Reply::DeliveryStarted { job, request_id });
                        }
                        DeliveryState::Delivering => {
                            bail!("a delivery is already in progress for this authorization")
                        }
                        DeliveryState::Failed => {}
                    }
                }
                if engine
                    .ledger
                    .begin_delivery(&request_id, &capability.id, job, at)?
                    .is_some()
                {
                    return Ok(Reply::DeliveryStarted { job, request_id });
                }
                if let Err(error) = engine.start_delivery(&request_id, &capability.id, profile) {
                    let detail = format!("the delivery handoff could not start: {error:#}");
                    let _ = engine.ledger.record_delivery(
                        &capability.id,
                        DeliveryState::Failed,
                        None,
                        &detail,
                        at,
                    );
                    return Err(error);
                }
                Ok(Reply::DeliveryStarted { job, request_id })
            })();
            result
                .unwrap_or_else(|e: anyhow::Error| Reply::Error(format!("delivery refused: {e:#}")))
        }
        Request::DeliveryVerify { capability } => {
            let result = (|| {
                require_audit_clear(&mut engine)
                    .context("delivery verification is withheld during an audit hold")?;
                let delivery = engine
                    .ledger
                    .delivery_for_capability(&capability)?
                    .context("no delivery is recorded for this capability")?;
                ensure!(
                    delivery.state == DeliveryState::Delivering,
                    "delivery is not in progress"
                );
                let at = portstamp::release::now()?;
                ensure!(
                    at < delivery.expires_unix,
                    "release capability expired during delivery"
                );
                Ok(Reply::DeliveryVerified {
                    expires_unix: delivery.expires_unix,
                    manifest_sha256: delivery.manifest_sha256,
                })
            })();
            result.unwrap_or_else(|e: anyhow::Error| {
                Reply::Error(format!("delivery verification refused: {e:#}"))
            })
        }
        Request::DeviceMount { job } => {
            drop(engine);
            device_reply(mount_device(controller, job, uid))
        }
        Request::DeviceRelease { grant } => {
            drop(engine);
            device_reply(release_device(controller, &grant, uid))
        }
        Request::DeviceGrants { job, offset } => {
            let result = (|| {
                ensure!(engine.ledger.job(job)?.is_some(), "unknown job");
                ensure!(
                    engine.ledger.peer_uid(job)? == uid,
                    "media grants are restricted to the job's submitting UID"
                );
                let (grants, more) = engine.ledger.device_grant_page(
                    job,
                    offset as usize,
                    crate::protocol::PAGE_SIZE,
                )?;
                Ok(Reply::DeviceGrants { grants, more })
            })();
            result.unwrap_or_else(|e: anyhow::Error| {
                Reply::Error(format!("media grants refused: {e:#}"))
            })
        }
        Request::DeviceAllowlistRequest { job } => {
            drop(engine);
            device_allowlist_reply(
                capture_device_request(controller, job, uid)
                    .map(|record| Reply::DeviceAllowlistRecord(Box::new(record))),
            )
        }
        Request::DeviceAllowlistImport {
            request_id,
            allowlist,
            signature,
        } => {
            let result = (|| {
                let trust = controller
                    .device_trust
                    .as_ref()
                    .context("no device allowlist trust file is configured")?;
                let at = portstamp::release::now()?;
                // The two-account scope is re-checked here, before the import can return an
                // existing decision: an account whose role changed since the capture cannot
                // decide its own request by ID. The single development account has no second
                // party, so it keeps the legacy shape.
                let scope = match role {
                    Role::Legacy => None,
                    _ => Some(controller.access.operator()),
                };
                device_requests::import(
                    &mut engine.ledger,
                    trust,
                    &request_id,
                    &allowlist,
                    &signature,
                    device_requests::Caller {
                        uid,
                        now: at,
                        operator: scope,
                    },
                )
                .map(|record| Reply::DeviceAllowlistRecord(Box::new(record)))
            })();
            device_allowlist_reply(result)
        }
        Request::DeviceAllowlistShow { id } => {
            let result = match role {
                Role::Approver => read_device_for_approver(controller, &engine, &id, uid),
                Role::Legacy => read_device(&engine, &id, uid),
                Role::Operator => read_device_for_operator(controller, &engine, &id, uid),
                Role::Uploader => Err(anyhow!(
                    "the release uploader cannot read device allowlist requests"
                )),
                Role::Maintenance => Err(anyhow!(
                    "the ST account cannot read device allowlist requests"
                )),
            };
            device_allowlist_reply(result)
        }
        Request::DeviceAllowlistList { job, offset } => {
            let result = (|| {
                ensure!(
                    engine.ledger.peer_uid(job)? == uid,
                    "device allowlist requests are restricted to the job's submitting UID"
                );
                let (ids, more) = engine.ledger.device_allowlist_ids(job, offset)?;
                Ok(Reply::DeviceAllowlistList { ids, more })
            })();
            device_allowlist_reply(result)
        }
        Request::DeviceAllowlistQueue { offset } => {
            let result = (|| {
                let trust = controller
                    .device_trust
                    .as_ref()
                    .context("no device allowlist trust file is configured")?;
                let at = portstamp::release::now()?;
                // The self-capture rule belongs to the two-account workflow. In the single
                // development account there is no second party, so the queue is that account's.
                let approver_uid = match role {
                    Role::Legacy => u32::MAX,
                    _ => uid,
                };
                let (entries, more) = engine.ledger.device_allowlist_queue(
                    &trust.policy_sha256,
                    &trust.key_sha256,
                    controller.access.operator(),
                    approver_uid,
                    at,
                    offset,
                )?;
                Ok(Reply::DeviceAllowlistQueue { entries, more })
            })();
            device_allowlist_reply(result)
        }
        Request::Audit => match crate::audit::status(&engine.config, &engine.ledger) {
            Ok(status) => Reply::Audit(status),
            Err(e) => Reply::Error(format!("audit status unavailable: {e:#}")),
        },
        Request::AuditClearanceImport {
            clearance,
            signature,
        } => {
            let result = (|| {
                let trust = controller
                    .audit_trust
                    .as_ref()
                    .context("no audit trust file is configured")?;
                let config = engine.config.clone();
                let audit = Arc::clone(&engine.audit);
                let imported = crate::audit::clear(
                    &config,
                    &mut engine.ledger,
                    &audit,
                    trust,
                    clearance,
                    signature,
                    uid,
                )?;
                let resumed = engine.resume_incomplete()?;
                Ok(Reply::AuditCleared {
                    hold_id: imported.clearance.hold_id,
                    cleared_unix: imported.imported_unix,
                    resumed: resumed > 0,
                })
            })();
            result.unwrap_or_else(|e: anyhow::Error| {
                Reply::Error(format!("audit clearance refused: {e:#}"))
            })
        }
    }
}

/// Every effect that could publish or continue work checks the live source and the durable hold.
fn require_audit_clear(engine: &mut Engine) -> Result<()> {
    crate::audit::require_clear(&engine.config, &mut engine.ledger, Some(&engine.audit))
}

fn device_reply(result: Result<DeviceGrant>) -> Reply {
    match result {
        Ok(grant) => Reply::DeviceGrant(Box::new(grant)),
        Err(e) => Reply::Error(format!("media grant refused: {e:#}")),
    }
}

/// Requests one transient mount from the broker. The durable intent row is committed first; a
/// refusal or a failed mount closes it, a mounted grant keeps the broker's evidence. The engine
/// lock is not held across the broker call.
fn mount_device(controller: &Controller, job: i64, uid: u32) -> Result<DeviceGrant> {
    let _operation = controller
        .grants
        .try_lock()
        .map_err(|_| anyhow!("a media grant request is already in progress"))?;
    let (client, request_id, grant_id, started) = {
        let mut engine = controller
            .engine
            .lock()
            .map_err(|_| anyhow!("controller unavailable"))?;
        require_audit_clear(&mut engine)
            .context("media mounts are withheld during an audit hold")?;
        ensure!(engine.ledger.job(job)?.is_some(), "unknown job {job}");
        ensure!(
            engine.ledger.peer_uid(job)? == uid,
            "media mounts are restricted to the job's submitting UID"
        );
        ensure!(
            engine.ledger.open_grant(job)?.is_none(),
            "a media grant is already open for job {job}"
        );
        let request_id = engine.ledger.request_id(job)?;
        let grant_id = portstamp::release::random_id()?;
        let started = crate::fsutil::unix_now().max(0) as u64;
        engine
            .ledger
            .begin_device_grant(&grant_id, job, &request_id, started)?;
        (
            crate::mediad::Client::new(&engine.config.mediad_socket),
            request_id,
            grant_id,
            started,
        )
    };
    match client.grant(&grant_id, job, &request_id) {
        Ok(grant) => {
            let mut engine = controller
                .engine
                .lock()
                .map_err(|_| anyhow!("controller unavailable"))?;
            if let Err(error) = engine.ledger.complete_device_grant(&grant) {
                // The mount exists but the evidence row could not be completed. Revoke the
                // mount and close the durable intent as failed; if either step itself fails,
                // the open row is left for startup reconciliation.
                let release = client.release(&grant_id);
                let detail = match &release {
                    Ok(_) => format!("recording the mounted media grant failed: {error:#}"),
                    Err(release_error) => format!(
                        "recording the mounted media grant failed: {error:#}; revoking the mount also failed: {release_error:#}"
                    ),
                };
                let ended = crate::fsutil::unix_now().max(0) as u64;
                if release.is_ok()
                    && let Err(ledger_error) = engine.ledger.end_device_grant(
                        &grant_id,
                        GrantState::Failed,
                        &detail,
                        ended,
                    )
                {
                    eprintln!(
                        "portstamp-jobd: failed media grant {grant_id} could not be recorded: {ledger_error:#}"
                    );
                }
                return Err(error).context("recording the mounted media grant");
            }
            Ok(grant)
        }
        Err(error) => {
            if let Ok(mut engine) = controller.engine.lock()
                && let Err(ledger_error) = engine.ledger.end_device_grant(
                    &grant_id,
                    GrantState::Refused,
                    &format!("{error:#}"),
                    started,
                )
            {
                eprintln!(
                    "portstamp-jobd: refused media grant {grant_id} could not be recorded: {ledger_error:#}"
                );
            }
            Err(error)
        }
    }
}

/// Ends one grant through the broker, then records the end. An already terminal grant is returned
/// as-is; a broker that no longer holds it is still recorded as released.
fn release_device(controller: &Controller, grant_id: &str, uid: u32) -> Result<DeviceGrant> {
    let _operation = controller
        .grants
        .try_lock()
        .map_err(|_| anyhow!("a media grant request is already in progress"))?;
    let (client, current) = {
        let engine = controller
            .engine
            .lock()
            .map_err(|_| anyhow!("controller unavailable"))?;
        let grant = engine
            .ledger
            .device_grant(grant_id)?
            .with_context(|| format!("unknown media grant {grant_id}"))?;
        ensure!(
            engine.ledger.peer_uid(grant.job)? == uid,
            "media grants are restricted to the job's submitting UID"
        );
        if grant.state.terminal() {
            return Ok(grant);
        }
        (
            crate::mediad::Client::new(&engine.config.mediad_socket),
            grant,
        )
    };
    let ended = client.release(grant_id)?;
    let mut engine = controller
        .engine
        .lock()
        .map_err(|_| anyhow!("controller unavailable"))?;
    match ended {
        Some(grant) => {
            ensure!(
                grant.id == grant_id,
                "media broker answered for another grant"
            );
            let ended_unix = grant
                .ended_unix
                .context("media broker returned an open released grant")?;
            engine.ledger.end_device_grant(
                grant_id,
                GrantState::Released,
                &grant.detail,
                ended_unix,
            )?;
        }
        None => {
            let ended_unix = crate::fsutil::unix_now().max(0) as u64;
            engine.ledger.end_device_grant(
                grant_id,
                GrantState::Released,
                &format!(
                    "broker no longer held the grant; recorded as released from state {}",
                    current.state.as_str()
                ),
                ended_unix,
            )?;
        }
    }
    engine
        .ledger
        .device_grant(grant_id)?
        .context("media grant disappeared after release")
}

fn release_reply(result: Result<ReleaseRecord>) -> Reply {
    match result {
        Ok(record) => Reply::ReleaseRecord(Box::new(record)),
        Err(e) => Reply::Error(format!("release refused: {e:#}")),
    }
}

fn read_release(engine: &Engine, id: &str, uid: u32) -> Result<ReleaseRecord> {
    let record = engine
        .ledger
        .release(id)?
        .context("unknown release request")?;
    release_auth::check_requester(&record, uid)?;
    Ok(record)
}

/// The approver's review read: scope is the current policy, pinned key and operator account,
/// never the requester, so a request captured under a retired policy or by an account that is
/// no longer the operator is invisible even when its ID is known.
fn read_release_for_approver(
    engine: &Engine,
    id: &str,
    uid: u32,
    operator: u32,
) -> Result<ReleaseRecord> {
    let trust = engine
        .release_trust
        .as_ref()
        .context("no release trust file is configured")?;
    let record = engine
        .ledger
        .release_for_approver(id)?
        .context("unknown release request")?;
    check_release_approver_scope(&record, trust, operator, uid)?;
    Ok(record)
}

fn read_release_for_operator(
    engine: &Engine,
    id: &str,
    uid: u32,
    operator: u32,
) -> Result<ReleaseRecord> {
    let trust = engine
        .release_trust
        .as_ref()
        .context("no release trust file is configured")?;
    let record = engine
        .ledger
        .release_for_approver(id)?
        .context("unknown release request")?;
    check_release_operator_scope(&record, trust, operator, uid)?;
    Ok(record)
}

fn check_release_operator_scope(
    record: &ReleaseRecord,
    trust: &ReleaseTrust,
    operator: u32,
    uid: u32,
) -> Result<()> {
    check_release_approver_scope(record, trust, operator, u32::MAX)?;
    ensure!(
        record.request.requested_by_uid == uid,
        "release requests are restricted to the requesting UID"
    );
    Ok(())
}

/// The approver's scope: the request was captured under the policy and pinned key this daemon
/// holds, by the live operator account, and the approver is not its own requester.
fn check_release_approver_scope(
    record: &ReleaseRecord,
    trust: &ReleaseTrust,
    operator: u32,
    uid: u32,
) -> Result<()> {
    let request = &record.request;
    ensure!(
        request.policy_sha256 == trust.policy_sha256
            && request.approver_key_sha256 == trust.key_sha256,
        "release request was captured under a different policy or approver key"
    );
    ensure!(
        request.requested_by_uid == operator,
        "release request was captured by an account that is not the current operator"
    );
    ensure!(
        request.requested_by_uid != uid,
        "the approver may not decide a release it requested itself"
    );
    Ok(())
}

/// The importer records the signed decision and the durable verification intent, then returns
/// without waiting on custody: release verification rehashes the payload asynchronously.
fn import_release(
    controller: &Controller,
    role: Role,
    uid: u32,
    trust: ReleaseTrust,
    signed_json: String,
    signature_hex: String,
) -> Result<ReleaseRecord> {
    let decision = trust.verify(&signed_json, &signature_hex)?;
    let mut engine = controller
        .engine
        .lock()
        .map_err(|_| anyhow!("controller unavailable"))?;
    let mut record = engine
        .ledger
        .release(&decision.request_id)?
        .context("unknown release request")?;
    match role {
        // Legacy: the importer must be the account that captured the request. Two-account: the
        // importer is the approver account, and the stored requester must be the live operator.
        Role::Legacy => release_auth::check_requester(&record, uid)?,
        Role::Operator => {
            bail!("the operator may not import a release decision; the approver imports it")
        }
        Role::Approver => {
            check_release_approver_scope(&record, &trust, controller.access.operator(), uid)?;
        }
        Role::Uploader => bail!("the release uploader may not import a release decision"),
        Role::Maintenance => bail!("the ST account may not import a release decision"),
    }
    let at = portstamp::release::now()?;
    release_auth::check_decision(&record, &decision, &trust, at)?;
    release_auth::check_binding(&engine.ledger, &engine.custody, &record.request)?;
    let imported = release_auth::imported(decision, signed_json, signature_hex, &trust, uid, at);
    engine.ledger.insert_release_decision(&imported)?;
    if imported.decision.outcome == ReleaseOutcome::Approved
        && let Err(e) = engine.start_release(&record.request.id, &trust)
    {
        eprintln!(
            "portstamp-jobd: release {} recorded but verification could not start: {e:#}",
            record.request.id
        );
    }
    record = engine
        .ledger
        .release(&record.request.id)?
        .context("release request disappeared after import")?;
    Ok(record)
}

fn waiver_reply(result: Result<WaiverRecord>) -> Reply {
    match result {
        Ok(record) => Reply::WaiverRecord(Box::new(record)),
        Err(e) => Reply::Error(format!("waiver refused: {e:#}")),
    }
}

fn read_device(engine: &Engine, id: &str, uid: u32) -> Result<Reply> {
    let record = engine
        .ledger
        .device_allowlist_request(id)?
        .context("unknown device allowlist request")?;
    device_requests::check_requester(&record, uid)?;
    Ok(Reply::DeviceAllowlistRecord(Box::new(record)))
}

fn read_device_for_approver(
    controller: &Controller,
    engine: &Engine,
    id: &str,
    uid: u32,
) -> Result<Reply> {
    let trust = controller
        .device_trust
        .as_ref()
        .context("no device allowlist trust file is configured")?;
    let record = engine
        .ledger
        .device_allowlist_request(id)?
        .context("unknown device allowlist request")?;
    device_requests::check_scope(&record, trust, controller.access.operator(), uid)?;
    Ok(Reply::DeviceAllowlistRecord(Box::new(record)))
}

/// The operator's read of its own request, under the same live scope the approver applies: a
/// request captured under a retired policy, key or operator account is gone from both sides.
fn read_device_for_operator(
    controller: &Controller,
    engine: &Engine,
    id: &str,
    uid: u32,
) -> Result<Reply> {
    let trust = controller
        .device_trust
        .as_ref()
        .context("no device allowlist trust file is configured")?;
    let record = engine
        .ledger
        .device_allowlist_request(id)?
        .context("unknown device allowlist request")?;
    device_requests::check_scope(&record, trust, controller.access.operator(), u32::MAX)?;
    ensure!(
        record.request.requested_by_uid == uid,
        "device allowlist requests are restricted to the requesting UID"
    );
    Ok(Reply::DeviceAllowlistRecord(Box::new(record)))
}

/// Captures one request. The engine lock is dropped for the broker call, so a slow broker never
/// blocks status reads, and the capture holds the same serialisation a grant request does.
fn capture_device_request(
    controller: &Controller,
    job: i64,
    uid: u32,
) -> Result<DeviceAllowlistRecord> {
    let trust = controller
        .device_trust
        .as_ref()
        .context("no device allowlist trust file is configured")?;
    let _operation = controller
        .grants
        .try_lock()
        .map_err(|_| anyhow!("a media grant request is already in progress"))?;
    let (client, job_request) = {
        let engine = controller
            .engine
            .lock()
            .map_err(|_| anyhow!("controller unavailable"))?;
        ensure!(
            engine.ledger.job(job)?.is_some(),
            "device allowlist requests need an existing job"
        );
        ensure!(
            engine.ledger.peer_uid(job)? == uid,
            "device allowlist requests are restricted to the job's submitting UID"
        );
        (
            crate::mediad::Client::new(&engine.config.mediad_socket),
            engine.ledger.request_id(job)?,
        )
    };
    let devices = client
        .devices()
        .context("the media broker could not report attached devices")?;
    let evidence = device_requests::observation(devices, trust)?;
    let at = portstamp::release::now()?;
    let request = device_requests::request(job, job_request, uid, evidence, trust, at)?;
    let mut engine = controller
        .engine
        .lock()
        .map_err(|_| anyhow!("controller unavailable"))?;
    device_requests::record(&mut engine.ledger, &request)
}

fn device_allowlist_reply(result: Result<Reply>) -> Reply {
    result
        .unwrap_or_else(|e: anyhow::Error| Reply::Error(format!("device allowlist refused: {e:#}")))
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
        Role::Uploader => bail!("the release uploader may not import a waiver decision"),
        Role::Maintenance => bail!("the ST account may not import a waiver decision"),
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
    if engine.config.intake_mode == crate::options::IntakeMode::RootFolders {
        let folders = match engine.intake.resolve_folders(&selected) {
            Ok(folders) => folders,
            Err(e) => return Reply::Error(format!("selection refused: {e}")),
        };
        match engine.start_root(uid, &folders) {
            Ok(job) => {
                eprintln!(
                    "portstamp-jobd: root run accepted from local peer uid {uid}; first child job {job}"
                );
                return Reply::Accepted { job };
            }
            Err(e) => return Reply::Error(format!("selection refused: {e}")),
        }
    }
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
    const UPLOADER: u32 = 4000;
    const ST: u32 = 5000;
    const SERVICE: u32 = 1000;
    const POLICY: &str = "c";
    const KEY: &str = "b";

    fn roles() -> Access {
        Access::Roles {
            roles: Roles {
                operator: OPERATOR,
                approver: APPROVER,
            },
            uploader: Some(UPLOADER),
            st: Some(ST),
        }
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
            Request::ReleaseRequest {
                job: 1,
                input: release_input(),
                profile: "lab-s3".into(),
            },
            Request::DeviceMount { job: 1 },
            Request::DeviceRelease {
                grant: "a".repeat(64),
            },
            Request::DeviceGrants { job: 1, offset: 0 },
            Request::DerivedCleanup { apply: false },
        ]
    }

    fn st_requests() -> Vec<Request> {
        vec![Request::AuditClearanceImport {
            clearance: "{}".into(),
            signature: "0".repeat(128),
        }]
    }

    fn uploader_requests() -> Vec<Request> {
        vec![Request::DeliveryVerify {
            capability: "a".repeat(64),
        }]
    }

    fn approver_requests() -> Vec<Request> {
        vec![
            Request::WaiverQueue { offset: 0 },
            Request::WaiverShow { id: "x".into() },
            Request::WaiverImport {
                decision: "{}".into(),
                signature: "0".repeat(128),
            },
            Request::ReleaseQueue { offset: 0 },
            Request::ReleaseImport {
                decision: "{}".into(),
                signature: "0".repeat(128),
            },
            Request::ReleaseDeliver {
                job: 1,
                request_id: "a".repeat(64),
                profile: "lab-s3".into(),
            },
        ]
    }

    fn release_input() -> portstamp::release::ReleaseInput {
        portstamp::release::ReleaseInput {
            destination: "s3://approved".into(),
            justification: "approved migration".into(),
        }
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
        // Audit state is a shared read: the operator and approver need it to explain a hold;
        // import of a clearance is the ST account's alone.
        assert_eq!(
            access
                .admit(OPERATOR, &Request::Audit)
                .expect("operator audit"),
            Role::Operator
        );
        assert_eq!(
            access
                .admit(APPROVER, &Request::Audit)
                .expect("approver audit"),
            Role::Approver
        );
        assert_eq!(
            access.admit(ST, &Request::Audit).expect("ST audit"),
            Role::Maintenance
        );
        assert!(access.admit(UPLOADER, &Request::Audit).is_err());
        assert!(access.admit(SERVICE, &Request::Audit).is_err());
        for request in st_requests() {
            assert_eq!(
                access.admit(ST, &request).expect("ST request"),
                Role::Maintenance
            );
            assert!(access.admit(OPERATOR, &request).is_err());
            assert!(access.admit(APPROVER, &request).is_err());
            assert!(access.admit(UPLOADER, &request).is_err());
            assert!(access.admit(SERVICE, &request).is_err());
            assert!(access.admit(0, &request).is_err());
        }
        // No other role may import a clearance even though all may read audit state.
        let clearance = Request::AuditClearanceImport {
            clearance: "{}".into(),
            signature: "0".repeat(128),
        };
        assert!(access.admit(OPERATOR, &clearance).is_err());
        assert!(access.admit(APPROVER, &clearance).is_err());
        assert!(access.admit(UPLOADER, &clearance).is_err());
        // The operator may never import a decision, even one it could otherwise read.
        let import = Request::WaiverImport {
            decision: "{}".into(),
            signature: "0".repeat(128),
        };
        assert!(access.admit(OPERATOR, &import).is_err());
        // The release decision is approver-only in the same way, and the release queue is the
        // approver's alone; browsing a request and polling its status are shared reads.
        let release_import = Request::ReleaseImport {
            decision: "{}".into(),
            signature: "0".repeat(128),
        };
        assert!(
            access.admit(OPERATOR, &release_import).is_err(),
            "operator admitted to release import"
        );
        assert_eq!(
            access
                .admit(APPROVER, &release_import)
                .expect("approver release import"),
            Role::Approver
        );
        assert!(
            access
                .admit(OPERATOR, &Request::ReleaseQueue { offset: 0 })
                .is_err()
        );
        assert!(
            access
                .admit(
                    APPROVER,
                    &Request::ReleaseRequest {
                        job: 1,
                        input: release_input(),
                        profile: "lab-s3".into()
                    }
                )
                .is_err(),
            "approver admitted to release capture"
        );
        let release_show = Request::ReleaseShow { id: "x".into() };
        assert_eq!(
            access
                .admit(APPROVER, &release_show)
                .expect("approver release review"),
            Role::Approver
        );
        assert_eq!(
            access
                .admit(OPERATOR, &release_show)
                .expect("operator release review"),
            Role::Operator
        );
        let release_status = Request::ReleaseStatus { job: 1 };
        assert_eq!(
            access
                .admit(APPROVER, &release_status)
                .expect("approver release status"),
            Role::Approver
        );
        assert_eq!(
            access
                .admit(OPERATOR, &release_status)
                .expect("operator release status"),
            Role::Operator
        );
        // Delivery starts from the issued authorization. Both the job's operator and the
        // approver holding the token may start it under their own scope rule.
        let deliver = Request::ReleaseDeliver {
            job: 1,
            request_id: "a".repeat(64),
            profile: "lab-s3".into(),
        };
        assert_eq!(
            access.admit(OPERATOR, &deliver).expect("operator delivery"),
            Role::Operator
        );
        assert_eq!(
            access.admit(APPROVER, &deliver).expect("approver delivery"),
            Role::Approver
        );
        // Capability verification is the uploader's alone. Neither workflow account may present
        // a capability, and the uploader may do nothing else; the terminal result travels on the
        // handoff connection instead of an RPC.
        for request in uploader_requests() {
            assert_eq!(
                access.admit(UPLOADER, &request).expect("uploader request"),
                Role::Uploader
            );
            assert!(access.admit(OPERATOR, &request).is_err());
            assert!(access.admit(APPROVER, &request).is_err());
            assert!(access.admit(SERVICE, &request).is_err());
        }
        for request in [
            Request::Active,
            Request::ReleaseDeliver {
                job: 1,
                request_id: "a".repeat(64),
                profile: "lab-s3".into(),
            },
        ] {
            assert!(access.admit(UPLOADER, &request).is_err());
        }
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
        let access = Access::Legacy {
            service: SERVICE,
            uploader: Some(UPLOADER),
        };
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
        assert_eq!(
            access
                .admit(
                    UPLOADER,
                    &Request::DeliveryVerify {
                        capability: "a".repeat(64)
                    }
                )
                .expect("uploader callback"),
            Role::Uploader
        );
        assert!(access.admit(UPLOADER, &Request::Active).is_err());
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
    #[test]
    fn queue_entries_hide_when_the_live_profile_changes() {
        let entries = vec![
            portstamp::release::ReleaseQueueEntry {
                id: "release-a".into(),
                job: 1,
                requested_by_uid: OPERATOR,
                destination: "s3://bucket/prefix".into(),
                profile: "lab-s3".into(),
                scheme: "s3".into(),
                evidence_sha256: "a".repeat(64),
                observed_unix: 100,
                expires_unix: 1000,
            },
            portstamp::release::ReleaseQueueEntry {
                id: "release-b".into(),
                job: 2,
                requested_by_uid: OPERATOR,
                destination: "s3://bucket/prefix".into(),
                profile: "lab-s3".into(),
                scheme: "s3".into(),
                evidence_sha256: "b".repeat(64),
                observed_unix: 100,
                expires_unix: 1000,
            },
            portstamp::release::ReleaseQueueEntry {
                id: "release-c".into(),
                job: 3,
                requested_by_uid: OPERATOR,
                destination: "s3://bucket/prefix".into(),
                profile: "lab-s3".into(),
                scheme: "s3".into(),
                evidence_sha256: "c".repeat(64),
                observed_unix: 100,
                expires_unix: 1000,
            },
        ];
        let live = vec![portstamp::preflight::ProfileSummary {
            name: "lab-s3".into(),
            scheme: "s3".into(),
            destination: "s3://bucket/prefix".into(),
        }];
        assert_eq!(filter_live_profiles(entries.clone(), &live).len(), 3);
        let changed_destination = vec![portstamp::preflight::ProfileSummary {
            name: "lab-s3".into(),
            scheme: "s3".into(),
            destination: "s3://changed-destination/prefix".into(),
        }];
        assert!(filter_live_profiles(entries.clone(), &changed_destination).is_empty());
        let changed_scheme = vec![portstamp::preflight::ProfileSummary {
            name: "lab-s3".into(),
            scheme: "oci".into(),
            destination: "s3://bucket/prefix".into(),
        }];
        assert!(filter_live_profiles(entries.clone(), &changed_scheme).is_empty());
        let renamed = vec![portstamp::preflight::ProfileSummary {
            name: "renamed".into(),
            scheme: "s3".into(),
            destination: "s3://bucket/prefix".into(),
        }];
        assert!(filter_live_profiles(entries, &renamed).is_empty());
    }
}
