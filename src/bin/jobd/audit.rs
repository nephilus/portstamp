//! Audit-health consumption, the durable hold, and the authenticated ST clearance.
//!
//! The publisher writes one health record atomically. This module validates the file itself
//! (ownership, shape, boot identity and freshness), fails closed on anything unusable, and records
//! a durable hold before work is stopped. A hold is never cleared by a healthy observation:
//! `clear` requires a pinned ST signature bound to the open hold and to a fresh audit record
//! reported by the live probe.

use anyhow::{anyhow, ensure, Context, Result};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use portstamp::audit::{
    valid_boot_id, AuditState, AuditStatus, Health, ImportedAuditClearance, HEALTH_MAX_AGE_SECS,
    HEALTH_MAX_BYTES, MAX_CLEARANCE_BYTES,
};
use sha2::{Digest, Sha256};

use crate::audit_trust::AuditTrust;
use crate::fsutil;
use crate::ledger::{AuditHold, Ledger};
use crate::options::Config;

const POLL: Duration = Duration::from_secs(1);

/// The result of checking live audit health against the durable hold.
pub(crate) enum Gate {
    /// Work may continue. A low-space warning is surfaced by `status`, not by the gate.
    Proceed,
    Paused {
        hold: AuditHold,
    },
}

impl Gate {
    pub(crate) fn paused(&self) -> Option<&AuditHold> {
        match self {
            Self::Paused { hold } => Some(hold),
            Self::Proceed => None,
        }
    }
}

/// A refusal caused by an audit hold, distinguishable so a release verification is deferred
/// rather than permanently refused.
#[derive(Debug)]
pub(crate) struct HoldError {
    pub id: String,
    pub reason: String,
}

impl fmt::Display for HoldError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "audit hold {} is open ({}) and only an authenticated ST clearance can resume work",
            self.id, self.reason
        )
    }
}

impl std::error::Error for HoldError {}

pub(crate) fn hold_error(hold: &AuditHold) -> anyhow::Error {
    anyhow::Error::new(HoldError {
        id: hold.id.clone(),
        reason: hold.reason.clone(),
    })
}

/// The kernel boot identity. A health record from another boot is not evidence about this one.
pub(crate) fn current_boot_id() -> Result<String> {
    let text = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .context("reading the kernel boot id")?;
    let id = text.trim();
    ensure!(valid_boot_id(id), "kernel boot id is not a UUID");
    Ok(id.to_owned())
}

fn now() -> u64 {
    fsutil::unix_now().max(0) as u64
}

/// Reads and validates the publisher's record. The checks are deliberately strict: a file that
/// could be replaced by a non-root writer, names another boot, or exceeds its bound is unusable.
fn read_health(path: &Path, boot_id: &str, now: u64) -> Result<Health, String> {
    let result = (|| -> Result<Health> {
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path)
            .with_context(|| format!("opening audit health {}", path.display()))?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file(),
            "audit health {} is not a regular file",
            path.display()
        );
        // SAFETY: geteuid has no preconditions.
        let euid = unsafe { libc::geteuid() };
        ensure!(
            meta.uid() == 0 || meta.uid() == euid,
            "audit health must be owned by root or uid {euid}"
        );
        ensure!(
            meta.mode() & 0o022 == 0,
            "audit health must not be group- or world-writable"
        );
        ensure!(
            meta.len() <= HEALTH_MAX_BYTES,
            "audit health exceeds {HEALTH_MAX_BYTES} bytes"
        );
        let mut bytes = Vec::with_capacity(meta.len() as usize);
        file.take(HEALTH_MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .context("reading audit health")?;
        ensure!(
            bytes.len() as u64 <= HEALTH_MAX_BYTES,
            "audit health exceeds {HEALTH_MAX_BYTES} bytes"
        );
        let health: Health = serde_json::from_slice(&bytes).context("decoding audit health")?;
        health.validate(boot_id)?;
        ensure!(
            health.checked_unix <= now.saturating_add(portstamp::audit::HEALTH_CLOCK_SKEW_SECS),
            "audit health was checked in the future"
        );
        ensure!(
            health.last_record_unix <= now.saturating_add(portstamp::audit::HEALTH_CLOCK_SKEW_SECS),
            "audit health names a recovery record in the future"
        );
        Ok(health)
    })();
    result.map_err(|e| format!("{e:#}"))
}

fn evidence(health: &Health) -> String {
    serde_json::to_string(health).unwrap_or_else(|_| "{}".into())
}

fn problem_evidence(problem: &str) -> String {
    serde_json::json!({ "problem": problem }).to_string()
}

/// The operator-facing view. The source is read live so a warning or hold is never hidden by a
/// cached state; the durable hold is read from the ledger.
pub(crate) fn status(config: &Config, ledger: &Ledger) -> Result<AuditStatus> {
    let at = now();
    let boot = current_boot_id().unwrap_or_default();
    let mut status = match &config.audit_health {
        None => AuditStatus::dev(
            "audit health is not monitored (development); a durable hold still blocks work",
        ),
        Some(path) => match read_health(path, &boot, at) {
            Ok(health) => {
                let fresh = health.fresh(at);
                let reason = if fresh {
                    health.reason.clone()
                } else {
                    format!(
                        "audit health is stale: last checked {}s ago (limit {HEALTH_MAX_AGE_SECS}s)",
                        at.saturating_sub(health.checked_unix)
                    )
                };
                AuditStatus {
                    monitored: true,
                    // A stale observation is not evidence that auditing is currently healthy.
                    // The publisher's last state is kept in the reason, never as a pass.
                    state: if fresh {
                        health.state
                    } else {
                        AuditState::Critical
                    },
                    fresh,
                    reason,
                    checked_unix: health.checked_unix,
                    free_bytes: health.free_bytes,
                    log_bytes: health.log_bytes,
                    last_record_unix: health.last_record_unix,
                    boot_id: health.boot_id.clone(),
                    hold: None,
                }
            }
            Err(problem) => AuditStatus::unknown(problem),
        },
    };
    status.hold = ledger.open_audit_hold()?.map(|hold| hold.view());
    Ok(status)
}

/// Checks live health and the durable hold. Any unusable source or a critical state records the
/// hold before returning `Paused`; an open hold blocks even after the source recovers.
pub(crate) fn gate(
    config: &Config,
    ledger: &mut Ledger,
    monitor: Option<&Monitor>,
) -> Result<Gate> {
    let at = now();
    let boot = current_boot_id()?;
    let Some(path) = &config.audit_health else {
        // Development has no source to observe, but it cannot bypass a hold recorded earlier.
        if let Some(hold) = ledger.open_audit_hold()? {
            if let Some(monitor) = monitor {
                monitor.mark_held();
            }
            return Ok(Gate::Paused { hold });
        }
        return Ok(Gate::Proceed);
    };
    match read_health(path, &boot, at) {
        Ok(health) if health.fresh(at) && health.state != AuditState::Critical => {
            if let Some(hold) = ledger.open_audit_hold()? {
                if let Some(monitor) = monitor {
                    monitor.mark_held();
                }
                return Ok(Gate::Paused { hold });
            }
            // A critical observation latched by the monitor is recorded now even if the source
            // has just recovered: a hold requires ST clearance, not a transient healthy read.
            if let Some(latch) = monitor.and_then(Monitor::latch) {
                let hold = record(ledger, &boot, &latch.reason, &latch.detail, &latch.evidence)?;
                if let Some(monitor) = monitor {
                    monitor.mark_held();
                }
                return Ok(Gate::Paused { hold });
            }
            Ok(Gate::Proceed)
        }
        Ok(health) => {
            let (reason, detail) = if !health.fresh(at) {
                (
                    format!(
                        "audit health is stale: last checked {}s ago (limit {HEALTH_MAX_AGE_SECS}s)",
                        at.saturating_sub(health.checked_unix)
                    ),
                    "The publisher stopped proving that audit records reach disk.".to_owned(),
                )
            } else {
                (
                    if health.reason.is_empty() {
                        "audit logging is critical".to_owned()
                    } else {
                        health.reason.clone()
                    },
                    format!(
                        "free {} bytes, log {} bytes, last audit record at {}",
                        health.free_bytes, health.log_bytes, health.last_record_unix
                    ),
                )
            };
            let hold = record(ledger, &boot, &reason, &detail, &evidence(&health))?;
            if let Some(monitor) = monitor {
                monitor.mark_held();
            }
            Ok(Gate::Paused { hold })
        }
        Err(problem) => {
            // Prefer a specific latch over a generic "file unreadable" if one exists.
            let (reason, detail, evidence) = match monitor.and_then(Monitor::latch) {
                Some(latch) => (latch.reason, latch.detail, latch.evidence),
                None => (
                    problem.clone(),
                    "The audit-health source cannot prove that audit logging is healthy.".into(),
                    problem_evidence(&problem),
                ),
            };
            let hold = record(ledger, &boot, &reason, &detail, &evidence)?;
            if let Some(monitor) = monitor {
                monitor.mark_held();
            }
            Ok(Gate::Paused { hold })
        }
    }
}

fn record(
    ledger: &mut Ledger,
    boot: &str,
    reason: &str,
    detail: &str,
    evidence: &str,
) -> Result<AuditHold> {
    ledger.ensure_audit_hold(boot, reason, detail, evidence)
}

/// Refuses unless live health is usable and no durable hold is open. Publication checks use this
/// so a hold reaches the actual uploader path, not only the console.
pub(crate) fn require_clear(
    config: &Config,
    ledger: &mut Ledger,
    monitor: Option<&Monitor>,
) -> Result<()> {
    match gate(config, ledger, monitor)? {
        Gate::Proceed => Ok(()),
        Gate::Paused { hold } => Err(hold_error(&hold)),
    }
}

/// Verifies and records one ST clearance. Recovery is proved by the live probe's fresh
/// `last_record_unix`, not by text supplied by the caller.
pub(crate) fn clear(
    config: &Config,
    ledger: &mut Ledger,
    monitor: &Monitor,
    trust: &AuditTrust,
    body: String,
    signature_hex: String,
    imported_by_uid: u32,
) -> Result<ImportedAuditClearance> {
    ensure!(
        body.len() <= MAX_CLEARANCE_BYTES,
        "audit clearance exceeds {MAX_CLEARANCE_BYTES} bytes"
    );
    let clearance = trust.verify(&body, &signature_hex)?;
    let at = now();
    clearance.validate(at)?;
    let path = config
        .audit_health
        .as_ref()
        .context("audit health is not monitored, so no recovery proof can be verified")?;
    let boot = current_boot_id()?;
    ensure!(
        clearance.boot_id == boot,
        "clearance names boot {} but this boot is {boot}",
        clearance.boot_id
    );
    let health = read_health(path, &boot, at)
        .map_err(|problem| anyhow!("audit health cannot support a clearance: {problem}"))?;
    ensure!(
        health.fresh(at),
        "audit health is stale; a fresh probe is required before clearing"
    );
    ensure!(
        health.state != AuditState::Critical,
        "audit logging is still critical; a clearance cannot clear it"
    );
    ensure!(
        health.last_record_unix >= clearance.recovery_last_record_unix,
        "the live probe has not observed the recovery record named by the clearance"
    );
    let hold = ledger
        .open_audit_hold()?
        .context("there is no open audit hold to clear")?;
    ensure!(
        hold.id == clearance.hold_id,
        "clearance names hold {} but {} is open",
        clearance.hold_id,
        hold.id
    );
    ensure!(
        clearance.recovery_last_record_unix > hold.detected_unix
            && health.last_record_unix > hold.detected_unix,
        "the recovery record predates the hold; verify a fresh audit record reached disk"
    );
    let imported = ImportedAuditClearance {
        clearance: clearance.clone(),
        clearance_sha256: hex::encode(Sha256::digest(body.as_bytes())),
        clearance_bytes: body,
        signature_hex,
        st_name: trust.st.clone(),
        key_sha256: trust.key_sha256.clone(),
        boot_id: boot,
        recovery_checked_unix: health.checked_unix,
        imported_by_uid,
        imported_unix: at,
    };
    ledger.clear_audit_hold(&imported)?;
    monitor.recovered();
    Ok(imported)
}

#[derive(Clone, Debug)]
struct Latch {
    reason: String,
    detail: String,
    evidence: String,
}

/// Process-wide audit watch. The monitor thread latches a critical or unusable observation so an
/// in-flight scanner child is stopped without waiting for its current unit to finish, and records
/// the durable hold even when no request is arriving.
pub(crate) struct Monitor {
    path: Option<PathBuf>,
    held: AtomicBool,
    latched: AtomicBool,
    latch: Mutex<Option<Latch>>,
    last_log: Mutex<Option<String>>,
}

impl Monitor {
    pub(crate) fn new(config: &Config) -> Arc<Self> {
        Arc::new(Self {
            path: config.audit_health.clone(),
            held: AtomicBool::new(false),
            latched: AtomicBool::new(false),
            latch: Mutex::new(None),
            last_log: Mutex::new(None),
        })
    }

    /// True while tools must stop: a durable hold is open, or a critical observation is latched.
    pub(crate) fn blocked(&self) -> bool {
        self.held.load(Ordering::SeqCst) || self.latched.load(Ordering::SeqCst)
    }

    pub(crate) fn mark_held(&self) {
        self.held.store(true, Ordering::SeqCst);
    }

    fn latch(&self) -> Option<Latch> {
        self.latch.lock().ok().and_then(|latch| latch.clone())
    }

    fn observe(&self, reason: String, detail: String, evidence: String) {
        self.latched.store(true, Ordering::SeqCst);
        if let Ok(mut latch) = self.latch.lock() {
            *latch = Some(Latch {
                reason,
                detail,
                evidence,
            });
        }
    }

    /// Closes the monitor's view only after an authenticated clearance was committed.
    pub(crate) fn recovered(&self) {
        self.held.store(false, Ordering::SeqCst);
        self.latched.store(false, Ordering::SeqCst);
        if let Ok(mut latch) = self.latch.lock() {
            *latch = None;
        }
    }

    /// Starts the process-lifetime watch. A failure to record a hold is retried on the next poll;
    /// nothing about the failure is treated as healthy.
    pub(crate) fn start(self: &Arc<Self>, ledger_path: PathBuf) {
        let monitor = Arc::clone(self);
        std::thread::Builder::new()
            .name("audit-watch".into())
            .spawn(move || {
                let mut ledger: Option<Ledger> = None;
                loop {
                    if let Err(error) = monitor.poll(&ledger_path, &mut ledger) {
                        monitor.log_once(&format!("{error:#}"));
                    }
                    std::thread::sleep(POLL);
                }
            })
            .expect("spawning audit watch");
    }

    fn poll(&self, ledger_path: &Path, ledger: &mut Option<Ledger>) -> Result<()> {
        let Some(path) = &self.path else {
            return Ok(());
        };
        let at = now();
        let boot = current_boot_id()?;
        let (reason, detail, evidence) = match read_health(path, &boot, at) {
            Ok(health) if health.fresh(at) && health.state != AuditState::Critical => {
                // If a critical observation was latched before its hold was committed, commit it
                // now from the latched evidence. A healthy read never clears anything.
                let Some(latch) = self.latch() else {
                    return Ok(());
                };
                (latch.reason, latch.detail, latch.evidence)
            }
            Ok(health) => {
                let (reason, detail) = if health.fresh(at) {
                    (
                        if health.reason.is_empty() {
                            "audit logging is critical".to_owned()
                        } else {
                            health.reason.clone()
                        },
                        format!(
                            "free {} bytes, log {} bytes, last audit record at {}",
                            health.free_bytes, health.log_bytes, health.last_record_unix
                        ),
                    )
                } else {
                    (
                        format!(
                            "audit health is stale: last checked {}s ago (limit {HEALTH_MAX_AGE_SECS}s)",
                            at.saturating_sub(health.checked_unix)
                        ),
                        "The publisher stopped proving that audit records reach disk.".to_owned(),
                    )
                };
                let evidence = evidence(&health);
                self.observe(reason.clone(), detail.clone(), evidence.clone());
                (reason, detail, evidence)
            }
            Err(problem) => {
                let evidence = problem_evidence(&problem);
                self.observe(
                    problem.clone(),
                    "The audit-health source cannot prove that audit logging is healthy.".into(),
                    evidence.clone(),
                );
                (
                    problem,
                    "The audit-health source cannot prove that audit logging is healthy.".into(),
                    evidence,
                )
            }
        };
        if ledger.is_none() {
            *ledger = Some(Ledger::open(ledger_path).context("opening the audit-hold ledger")?);
        }
        let ledger = ledger.as_mut().expect("audit-hold ledger opened above");
        match ledger.ensure_audit_hold(&boot, &reason, &detail, &evidence) {
            Ok(_) => {
                self.mark_held();
                Ok(())
            }
            Err(error) => Err(error.context("recording the durable audit hold")),
        }
    }

    fn log_once(&self, message: &str) {
        let Ok(mut last) = self.last_log.lock() else {
            return;
        };
        if last.as_deref() != Some(message) {
            eprintln!("portstamp-jobd: audit watch: {message}");
            *last = Some(message.to_owned());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::options::Options;
    use clap::Parser;
    use portstamp::audit::Clearance;
    use sha2::{Digest, Sha256};
    use std::path::Path as StdPath;

    fn audit_config(root: &StdPath, health: &StdPath) -> Config {
        Options::parse_from([
            "portstamp-jobd",
            "--socket",
            root.join("jobd.sock").to_str().expect("utf-8 path"),
            "--intake",
            root.join("intake").to_str().expect("utf-8 path"),
            "--state",
            root.join("state").to_str().expect("utf-8 path"),
            "--definitions",
            root.join("definitions").to_str().expect("utf-8 path"),
            "--audit-health",
            health.to_str().expect("utf-8 path"),
        ])
        .validate()
        .expect("valid audit test configuration")
    }

    fn health(state: AuditState, checked_unix: u64, last_record_unix: u64) -> Health {
        Health {
            schema: portstamp::audit::HEALTH_FORMAT.into(),
            boot_id: current_boot_id().expect("kernel boot id"),
            state,
            reason: if state == AuditState::Ok {
                String::new()
            } else {
                "test publisher state".into()
            },
            checked_unix,
            free_bytes: 1_000,
            log_bytes: 2_000,
            last_record_unix,
        }
    }

    fn write(path: &StdPath, health: &Health) {
        std::fs::write(path, serde_json::to_vec(health).expect("health json"))
            .expect("writing health");
        // The gate rejects group- or world-writable health files; a plain write inherits the
        // session umask (0666 & ~umask), so pin the mode instead of depending on it.
        std::fs::set_permissions(
            path,
            <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o600),
        )
        .expect("setting health mode");
    }

    fn open_ledger(root: &StdPath) -> Ledger {
        Ledger::open(&root.join("ledger.sqlite3")).expect("opening ledger")
    }

    #[test]
    fn warning_continues_and_critical_records_a_durable_hold() {
        let root = tempfile::tempdir().expect("root");
        let health_path = root.path().join("health.json");
        let config = audit_config(root.path(), &health_path);
        let mut ledger = open_ledger(root.path());
        let now = now();

        write(&health_path, &health(AuditState::Warning, now, now - 1));
        assert!(matches!(
            gate(&config, &mut ledger, None).expect("warning gate"),
            Gate::Proceed
        ));
        assert!(ledger.open_audit_hold().expect("hold read").is_none());

        write(&health_path, &health(AuditState::Critical, now, now - 1));
        let Gate::Paused { hold } = gate(&config, &mut ledger, None).expect("critical gate") else {
            panic!("critical health must pause");
        };
        assert!(hold.id.starts_with("hold-"));
        assert_eq!(
            ledger
                .open_audit_hold()
                .expect("hold read")
                .expect("recorded hold")
                .id,
            hold.id
        );

        // Recovery alone never clears it, even with a healthy fresh record.
        let recovered = now + 1;
        write(
            &health_path,
            &health(AuditState::Ok, recovered, hold.detected_unix + 1),
        );
        assert!(matches!(
            gate(&config, &mut ledger, None).expect("held gate"),
            Gate::Paused { .. }
        ));
    }

    #[test]
    fn missing_stale_and_other_boot_sources_fail_closed() {
        let root = tempfile::tempdir().expect("root");
        let health_path = root.path().join("health.json");
        let config = audit_config(root.path(), &health_path);
        let now = now();

        // Missing.
        {
            let mut ledger = open_ledger(root.path());
            assert!(matches!(
                gate(&config, &mut ledger, None).expect("missing gate"),
                Gate::Paused { .. }
            ));
            assert!(ledger.open_audit_hold().expect("hold").is_some());
        }
        // A different boot's record, on a fresh ledger, is still a hold.
        {
            let root = tempfile::tempdir().expect("root");
            let health_path = root.path().join("health.json");
            let config = audit_config(root.path(), &health_path);
            let mut other = health(AuditState::Ok, now, now - 1);
            other.boot_id = "01234567-89ab-cdef-0123-456789abcdee".into();
            write(&health_path, &other);
            let mut ledger = open_ledger(root.path());
            assert!(matches!(
                gate(&config, &mut ledger, None).expect("other boot gate"),
                Gate::Paused { .. }
            ));
        }
        // Stale.
        {
            let root = tempfile::tempdir().expect("root");
            let health_path = root.path().join("health.json");
            let config = audit_config(root.path(), &health_path);
            write(
                &health_path,
                &health(
                    AuditState::Ok,
                    now - portstamp::audit::HEALTH_MAX_AGE_SECS - 1,
                    now - 2,
                ),
            );
            let mut ledger = open_ledger(root.path());
            assert!(matches!(
                gate(&config, &mut ledger, None).expect("stale gate"),
                Gate::Paused { .. }
            ));
        }
    }

    #[test]
    fn a_hold_survives_reopening_the_ledger() {
        let root = tempfile::tempdir().expect("root");
        let boot = current_boot_id().expect("boot id");
        let id = {
            let mut ledger = open_ledger(root.path());
            ledger
                .ensure_audit_hold(&boot, "test hold", "detail", "{}")
                .expect("recording hold")
                .id
        };
        let reopened = open_ledger(root.path());
        assert_eq!(
            reopened
                .open_audit_hold()
                .expect("hold read")
                .expect("hold survived")
                .id,
            id
        );
    }

    #[test]
    fn clearance_is_recorded_once_and_cannot_be_replayed() {
        let root = tempfile::tempdir().expect("root");
        let boot = current_boot_id().expect("boot id");
        let mut ledger = open_ledger(root.path());
        let hold = ledger
            .ensure_audit_hold(&boot, "test hold", "detail", "{}")
            .expect("recording hold");
        let now = now();
        let clearance = Clearance {
            format: portstamp::audit::CLEARANCE_FORMAT.into(),
            hold_id: hold.id.clone(),
            boot_id: boot.clone(),
            recovery_last_record_unix: hold.detected_unix + 1,
            issued_unix: now,
            expires_unix: now + 600,
            justification: "observed a fresh record in audit.log".into(),
        };
        // A pre-hold recovery value is refused by the clearing service, but the ledger itself
        // only stores what the service already verified.
        let body = serde_json::to_string(&clearance).expect("clearance json");
        let imported = ImportedAuditClearance {
            clearance,
            clearance_sha256: hex::encode(Sha256::digest(body.as_bytes())),
            clearance_bytes: body,
            signature_hex: "0".repeat(128),
            st_name: "ST".into(),
            key_sha256: "0".repeat(64),
            boot_id: boot,
            recovery_checked_unix: now,
            imported_by_uid: 5000,
            imported_unix: now,
        };
        ledger.clear_audit_hold(&imported).expect("first clearance");
        assert!(ledger.open_audit_hold().expect("hold read").is_none());
        assert!(
            ledger.clear_audit_hold(&imported).is_err(),
            "a replay must not close a hold twice"
        );
    }
}
