//! The audit-logging health contract and the authenticated ST clearance that follows a hold.
//!
//! The host-side publisher owns detection: it probes the running kernel audit subsystem and
//! writes one small JSON record atomically. jobd only consumes it and fails closed: a missing,
//! stale, malformed, other-boot or critical record stops work at a safe boundary and records a
//! durable hold. Recovery alone never clears that hold; a pinned ST key must sign a clearance
//! bound to the open hold and to a fresh audit record reported by the live probe.

use anyhow::{Result, ensure};

/// The health file's exact schema. Unknown fields are refused so a publisher change cannot be
/// silently ignored.
pub const HEALTH_FORMAT: &str = "portstamp-audit-health/1";
/// The signed clearance format. This is separate from waiver and release decisions so one
/// signature type can never stand in for another.
pub const CLEARANCE_FORMAT: &str = "portstamp-audit-clearance/1";
/// The packaged health source. jobd accepts an absolute override; the packaged launcher always
/// passes this path so an absent publisher fails closed.
pub const DEFAULT_HEALTH_PATH: &str = "/run/portstamp/audit/health.json";
pub const HEALTH_MAX_BYTES: u64 = 16 * 1024;
/// The publisher writes every 30 seconds. A record older than three cycles is not evidence that
/// audit logging is currently healthy.
pub const HEALTH_MAX_AGE_SECS: u64 = 90;
/// Tolerated forward clock error for a publisher timestamp.
pub const HEALTH_CLOCK_SKEW_SECS: u64 = 60;
pub const MAX_REASON_BYTES: usize = 512;
pub const MAX_CLEARANCE_BYTES: usize = 8 * 1024;
pub const MAX_CLEARANCE_JUSTIFICATION_BYTES: usize = 512;
/// A clearance signature is fresh for this long after it is issued.
pub const MAX_CLEARANCE_AGE_SECS: u64 = 15 * 60;
/// No single clearance may claim a validity window longer than this.
pub const MAX_CLEARANCE_VALIDITY_SECS: u64 = 60 * 60;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditState {
    Ok,
    Warning,
    Critical,
}

impl AuditState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Critical => "critical",
        }
    }
}

/// One publisher observation, exactly as it is written to the health file.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Health {
    pub schema: String,
    pub boot_id: String,
    pub state: AuditState,
    pub reason: String,
    pub checked_unix: u64,
    pub free_bytes: u64,
    pub log_bytes: u64,
    pub last_record_unix: u64,
}

impl Health {
    /// Checks everything that does not depend on the current wall clock: schema, boot identity,
    /// and the bounded text fields. Freshness and clock sanity are checked by the caller, which
    /// owns the trusted clock.
    pub fn validate(&self, current_boot_id: &str) -> Result<()> {
        ensure!(
            self.schema == HEALTH_FORMAT,
            "audit health names schema {:?}, not {HEALTH_FORMAT}",
            self.schema
        );
        ensure!(
            valid_boot_id(&self.boot_id),
            "audit health boot_id is not a UUID"
        );
        ensure!(
            self.boot_id == current_boot_id,
            "audit health was written by boot {}, not this boot {current_boot_id}",
            self.boot_id
        );
        ensure!(
            self.reason.len() <= MAX_REASON_BYTES && !self.reason.chars().any(char::is_control),
            "audit health reason must be at most {MAX_REASON_BYTES} bytes and free of control characters"
        );
        Ok(())
    }

    /// Whether this observation is recent enough to be evidence about the current subsystem.
    pub fn fresh(&self, now: u64) -> bool {
        if self.checked_unix > now {
            // A record from slightly in the future is tolerated as clock skew; a larger jump
            // means the source cannot be trusted as describing the present.
            self.checked_unix - now <= HEALTH_CLOCK_SKEW_SECS
        } else {
            now - self.checked_unix <= HEALTH_MAX_AGE_SECS
        }
    }
}

/// The operator-facing audit state. `Unknown` covers a missing, unreadable, stale or other-boot
/// source as well as development mode, and is never treated as healthy.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct AuditStatus {
    /// False only when the daemon was started without an audit-health source. That mode is
    /// visible in the console and is not a production shape.
    pub monitored: bool,
    pub state: AuditState,
    pub fresh: bool,
    pub reason: String,
    pub checked_unix: u64,
    pub free_bytes: u64,
    pub log_bytes: u64,
    pub last_record_unix: u64,
    pub boot_id: String,
    /// The open durable hold, if one was recorded. A healthy source never clears it by itself.
    pub hold: Option<AuditHoldView>,
}

impl AuditStatus {
    pub fn dev(reason: &str) -> Self {
        Self {
            monitored: false,
            state: AuditState::Critical,
            fresh: false,
            reason: reason.into(),
            checked_unix: 0,
            free_bytes: 0,
            log_bytes: 0,
            last_record_unix: 0,
            boot_id: String::new(),
            hold: None,
        }
    }

    pub fn unknown(reason: String) -> Self {
        Self {
            monitored: true,
            state: AuditState::Critical,
            fresh: false,
            reason,
            checked_unix: 0,
            free_bytes: 0,
            log_bytes: 0,
            last_record_unix: 0,
            boot_id: String::new(),
            hold: None,
        }
    }

    pub fn blocked(&self) -> bool {
        self.hold.is_some()
            || (self.monitored && (self.state == AuditState::Critical || !self.fresh))
    }
}

/// The durable hold. `job` and `stage` name what was interrupted when the hold began.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct AuditHoldView {
    pub id: String,
    pub boot_id: String,
    pub detected_unix: u64,
    pub reason: String,
    pub detail: String,
    pub job: Option<i64>,
    pub stage: String,
}

/// A detached Ed25519-signed ST clearance. The signature covers the exact UTF-8 bytes of this
/// object; jobd binds it to one open hold and to the live probe's recovery evidence before it
/// clears anything.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct Clearance {
    pub format: String,
    pub hold_id: String,
    /// The boot whose audit record is the recovery proof. It must be the current boot.
    pub boot_id: String,
    /// The active probe's `last_record_unix` at signing time. The live probe must still report
    /// at least the same record, so an unsigned caller cannot invent evidence.
    pub recovery_last_record_unix: u64,
    pub issued_unix: u64,
    pub expires_unix: u64,
    pub justification: String,
}

impl Clearance {
    pub fn validate(&self, now: u64) -> Result<()> {
        ensure!(
            self.format == CLEARANCE_FORMAT,
            "clearance names format {:?}, not {CLEARANCE_FORMAT}",
            self.format
        );
        ensure!(
            !self.hold_id.is_empty()
                && self.hold_id.len() <= 128
                && self
                    .hold_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "clearance hold_id must be one recorded hold identifier"
        );
        ensure!(
            valid_boot_id(&self.boot_id),
            "clearance boot_id is not a UUID"
        );
        ensure!(
            self.recovery_last_record_unix > 0,
            "clearance carries no recovery record"
        );
        ensure!(
            self.issued_unix <= now,
            "clearance was issued in the future"
        );
        ensure!(now < self.expires_unix, "clearance has expired");
        ensure!(
            self.expires_unix > self.issued_unix
                && self.expires_unix - self.issued_unix <= MAX_CLEARANCE_VALIDITY_SECS,
            "clearance validity window is invalid or too long"
        );
        ensure!(
            now - self.issued_unix <= MAX_CLEARANCE_AGE_SECS,
            "clearance is not fresh"
        );
        ensure!(
            !self.justification.is_empty()
                && self.justification.len() <= MAX_CLEARANCE_JUSTIFICATION_BYTES
                && self.justification == self.justification.trim()
                && !self.justification.chars().any(char::is_control),
            "clearance justification must be nonempty, trimmed, at most {MAX_CLEARANCE_JUSTIFICATION_BYTES} bytes, and free of control characters"
        );
        Ok(())
    }
}

/// The exact clearance evidence accepted into the ledger. The body is stored verbatim so its
/// digest and signature can be rechecked later.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct ImportedAuditClearance {
    pub clearance: Clearance,
    pub clearance_sha256: String,
    pub clearance_bytes: String,
    pub signature_hex: String,
    /// The identity bound to the pinned ST key. Never a caller-supplied display name.
    pub st_name: String,
    pub key_sha256: String,
    /// The boot of the live probe that confirmed the recovery record.
    pub boot_id: String,
    pub recovery_checked_unix: u64,
    pub imported_by_uid: u32,
    pub imported_unix: u64,
}

/// Linux `boot_id` is a lowercase 8-4-4-4-12 UUID. Enforcing the shape rejects an empty or
/// placeholder value before it can be compared to the live boot.
pub fn valid_boot_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BOOT: &str = "01234567-89ab-cdef-0123-456789abcdef";

    fn health() -> Health {
        Health {
            schema: HEALTH_FORMAT.into(),
            boot_id: BOOT.into(),
            state: AuditState::Ok,
            reason: String::new(),
            checked_unix: 1_000,
            free_bytes: 10,
            log_bytes: 20,
            last_record_unix: 999,
        }
    }

    #[test]
    fn health_is_bound_to_this_boot_and_its_own_schema() {
        health().validate(BOOT).expect("current boot health");
        let mut other = health();
        other.boot_id = "01234567-89ab-cdef-0123-456789abcdee".into();
        assert!(other.validate(BOOT).is_err());
        let mut schema = health();
        schema.schema = "portstamp-audit-health/2".into();
        assert!(schema.validate(BOOT).is_err());
        let mut reason = health();
        reason.reason = "line\nbreak".into();
        assert!(reason.validate(BOOT).is_err());
    }

    #[test]
    fn freshness_is_bounded_and_tolerates_a_small_forward_clock_error() {
        let mut health = health();
        health.checked_unix = 1_000;
        assert!(health.fresh(1_090));
        assert!(!health.fresh(1_091));
        assert!(health.fresh(999));
        health.checked_unix = 2_000;
        assert!(
            !health.fresh(1_000),
            "a future record beyond skew is unusable"
        );
    }

    #[test]
    fn a_clearance_must_be_fresh_bounded_and_bound_to_a_hold_and_record() {
        let clearance = Clearance {
            format: CLEARANCE_FORMAT.into(),
            hold_id: "hold-abc".into(),
            boot_id: BOOT.into(),
            recovery_last_record_unix: 1_001,
            issued_unix: 2_000,
            expires_unix: 2_600,
            justification: "record seen on disk".into(),
        };
        clearance.validate(2_000).expect("valid clearance");
        let mut stale = clearance.clone();
        stale.issued_unix = 2_000 - MAX_CLEARANCE_AGE_SECS - 1;
        stale.expires_unix = stale.issued_unix + 600;
        assert!(stale.validate(2_000).is_err());
        let mut long = clearance.clone();
        long.expires_unix = long.issued_unix + MAX_CLEARANCE_VALIDITY_SECS + 1;
        assert!(long.validate(2_000).is_err());
        let mut escaped = clearance.clone();
        escaped.hold_id = "hold/other".into();
        assert!(escaped.validate(2_000).is_err());
    }

    #[test]
    fn boot_ids_must_be_lowercase_uuids() {
        assert!(valid_boot_id(BOOT));
        assert!(!valid_boot_id(""));
        assert!(!valid_boot_id("01234567-89AB-cdef-0123-456789abcdef"));
        assert!(!valid_boot_id("not-a-boot-id"));
    }
}
