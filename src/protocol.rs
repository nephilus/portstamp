use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{self, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

pub const PAGE_SIZE: usize = 16;
const VERSION: u16 = 1;
const MAX_FRAME: usize = 256 * 1024;

#[derive(Debug, Deserialize, Serialize)]
pub enum Request {
    Intake {
        offset: u32,
    },
    Start {
        selected: Vec<String>,
    },
    /// The newest job still being processed, whatever the operator is viewing.
    Active,
    /// One specific job. A tracked job keeps its own terminal state even after another starts.
    Status {
        job: i64,
    },
    History {
        offset: u32,
    },
    Objects {
        job: i64,
        offset: u32,
    },
    Cancel {
        job: i64,
    },
    /// Retries one root child held at its job-boundary capacity gate after the operator frees
    /// space. It re-checks the same strict formula; it never skips to the next child.
    Retry {
        job: i64,
    },
    Export {
        job: i64,
    },
    /// Captures a report-only waiver request for the whole held job. The input text is recorded
    /// as the requester's claims; it authorizes nothing.
    WaiverRequest {
        job: i64,
        input: crate::waiver::WaiverInput,
    },
    /// Imports a detached Ed25519-signed decision. `decision` is the exact JSON text the approver
    /// signed (UTF-8) and `signature` its 64-byte detached signature in hex.
    WaiverImport {
        decision: String,
        signature: String,
    },
    WaiverShow {
        id: String,
    },
    WaiverList {
        job: i64,
        offset: u32,
    },
    /// Pending requests visible to the authenticated approver.
    WaiverQueue {
        offset: u32,
    },
    /// The nonsecret uploader profiles the operator can select for a release request.
    ReleaseProfiles,
    /// Captures a release authorization request for the whole reported job. The operator names
    /// the destination, the uploader profile and why; jobd checks the pinned release policy,
    /// runs the read-only preflight through the uploader, records the attempt, and captures the
    /// request with the passing preflight inside its digest. It delivers nothing.
    ReleaseRequest {
        job: i64,
        input: crate::release::ReleaseInput,
        profile: String,
    },
    /// Imports a detached Ed25519-signed release decision. The signed format is separate from a
    /// waiver decision, so a waiver signature can never authorize a release.
    ReleaseImport {
        decision: String,
        signature: String,
    },
    ReleaseShow {
        id: String,
    },
    /// Pending release requests visible to the authenticated approver.
    ReleaseQueue {
        offset: u32,
    },
    /// The newest release authorization for one job, for status polling after a capture or an
    /// import. Verification rehashes custody in a background worker, so this never waits on it.
    ReleaseStatus {
        job: i64,
    },
    /// Starts one delivery for an issued capability using the uploader profile its preflight was
    /// run under. No credential travels: the uploader resolves the profile in its own process.
    /// The request returns before any payload is pushed; the operator polls `ReleaseStatus` for
    /// the delivery record.
    ReleaseDeliver {
        job: i64,
        request_id: String,
        profile: String,
    },
    /// The uploader presents the capability back to jobd before reading or pushing a blob. jobd
    /// answers only while the capability is issued, the delivery is in progress, and it has not
    /// expired. The terminal result travels on the live uploader handoff, not through here.
    DeliveryVerify {
        capability: String,
    },
    /// The operator asks the media broker to mount the one attached, allowlisted device for this
    /// job. The broker selects the device; this request carries no path. The grant is recorded in
    /// the additive `device_grants` table and surfaced in the receipt's intake section.
    DeviceMount {
        job: i64,
    },
    /// Ends one transient device grant. Releasing an already ended grant returns its record.
    DeviceRelease {
        grant: String,
    },
    /// The grant rows of one job, newest first, for the operator's view and for confirming the
    /// receipt's intake evidence.
    DeviceGrants {
        job: i64,
        offset: u32,
    },
    /// Report or perform explicit deletion of expanded derived output trees for delivered jobs.
    /// Without `apply` it is a report-only dry run; `apply` deletes the listed output trees.
    DerivedCleanup {
        apply: bool,
    },
    /// Captures one request for the attached, non-allowlisted device the media broker reports.
    /// The request records the observation, the pinned policy and the entry an approver may sign;
    /// it authorizes nothing and mounts nothing.
    DeviceAllowlistRequest {
        job: i64,
    },
    /// Imports a detached Ed25519-signed `portstamp-device-allowlist/1` body as the decision for
    /// one captured request. `allowlist` is the exact JSON text the approver signed (UTF-8) and
    /// `signature` its 64-byte detached signature in hex. It records evidence; the broker still
    /// verifies the provisioned body itself before any mount.
    DeviceAllowlistImport {
        request_id: String,
        allowlist: String,
        signature: String,
    },
    DeviceAllowlistShow {
        id: String,
    },
    DeviceAllowlistList {
        job: i64,
        offset: u32,
    },
    /// Captured requests the authenticated approver may decide now, newest first.
    DeviceAllowlistQueue {
        offset: u32,
    },
    /// The appliance-wide audit health, warning and open durable hold. Read-only, and available
    /// in every role so the console can stay up and explain why work is stopped.
    Audit,
    /// Imports a detached Ed25519-signed ST clearance for the open audit hold. `clearance` is
    /// the exact JSON text the ST signed (UTF-8) and `signature` its 64-byte detached signature
    /// in hex. Admitted only for the configured ST account.
    AuditClearanceImport {
        clearance: String,
        signature: String,
    },
}

#[derive(Debug, Deserialize, Serialize)]
pub enum Reply {
    Intake {
        entries: Vec<IntakeEntry>,
        more: bool,
        free_bytes: u64,
        /// Bytes admission reserves beyond the selected originals: the expanded limit, one
        /// scan-scratch chunk margin and the 64 MiB audit reserve. The preview uses the daemon's
        /// configured value and the same strict comparison as admission.
        reserve_bytes: u64,
        /// True when the intake root is in per-child-job mode: each entry is a first-level
        /// folder and selecting it starts one child job in a root run.
        #[serde(default)]
        root_folders: bool,
    },
    Accepted {
        job: i64,
    },
    Active(Option<JobSummary>),
    /// `None` when the ledger has no such job.
    Status(Option<JobSummary>),
    History {
        jobs: Vec<JobSummary>,
        more: bool,
    },
    Objects {
        entries: Vec<ObjectRow>,
        more: bool,
    },
    Cancelled,
    Exported {
        name: String,
    },
    /// Boxed: a captured request carries every held original of the job.
    WaiverRecord(Box<crate::waiver::WaiverRecord>),
    WaiverList {
        ids: Vec<String>,
        more: bool,
    },
    WaiverQueue {
        entries: Vec<crate::waiver::WaiverQueueEntry>,
        more: bool,
    },
    ReleaseProfiles {
        profiles: Vec<crate::preflight::ProfileSummary>,
    },
    /// Boxed: a captured release request carries its recorded status and digests.
    ReleaseRecord(Box<crate::release::ReleaseRecord>),
    ReleaseQueue {
        entries: Vec<crate::release::ReleaseQueueEntry>,
        more: bool,
    },
    /// `None` when the job has no release authorization request.
    ReleaseStatus(Option<crate::release::ReleaseStatus>),
    /// The delivery intent is recorded and the handoff to the uploader has started.
    DeliveryStarted {
        job: i64,
        request_id: String,
    },
    /// The capability is still current. The uploader re-checks the bound manifest digest.
    DeliveryVerified {
        expires_unix: u64,
        manifest_sha256: String,
    },
    /// Boxed: a grant carries the full device evidence of the mount.
    DeviceGrant(Box<crate::device_allowlist::DeviceGrant>),
    DeviceGrants {
        grants: Vec<crate::device_allowlist::DeviceGrant>,
        more: bool,
    },
    /// Boxed: a record carries the request text and the exact signed body it decided.
    DeviceAllowlistRecord(Box<crate::device_allowlist::DeviceAllowlistRecord>),
    DeviceAllowlistList {
        ids: Vec<String>,
        more: bool,
    },
    DeviceAllowlistQueue {
        entries: Vec<crate::device_allowlist::DeviceAllowlistQueueEntry>,
        more: bool,
    },
    DerivedCleanup(DerivedCleanupReport),
    /// The current health observation and any open durable hold.
    Audit(crate::audit::AuditStatus),
    /// The clearance was recorded and the hold is closed. `resumed` reports whether incomplete
    /// work was restarted immediately.
    AuditCleared {
        hold_id: String,
        cleared_unix: u64,
        resumed: bool,
    },
    Error(String),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IntakeEntry {
    pub token: String,
    pub name: String,
    pub bytes: u64,
}

/// One delivered job whose expanded derived output tree has no cleanup record yet.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CleanupCandidate {
    pub job: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<i64>,
    pub request_id: String,
    /// The absolute path of the job's derived output tree.
    pub output: String,
    pub files: u64,
    pub bytes: u64,
    pub manifest_sha256: String,
    /// Present when the candidate could not be prepared (for example a missing custody
    /// directory or frozen manifest). The entry is still listed in a dry run and its failure is
    /// recorded per job; `files`, `bytes` and `manifest_sha256` are empty/zero in that case.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unreadable: Option<String>,
}

/// One per-job recorded cleanup failure. The entry stays in the report until a later cleanup
/// succeeds for that job.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct CleanupFailure {
    pub job: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run: Option<i64>,
    pub request_id: String,
    pub detail: String,
    pub failed_unix: u64,
    pub attempts: u64,
}

/// The report-only or applied result of explicit derived-output cleanup.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DerivedCleanupReport {
    pub apply: bool,
    pub candidates: Vec<CleanupCandidate>,
    pub cleaned: Vec<CleanupCandidate>,
    pub failures: Vec<CleanupFailure>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Processing {
    Selected,
    Staging,
    Staged,
    Extracting,
    Extracted,
    Frozen,
    Scanning,
    Reported,
    /// A root-run child accepted after its capacity gate failed. It has no worker and moves
    /// only when the operator retries it after freeing space, or cancels it.
    CapacityHeld,
    Failed,
    Cancelled,
}

impl Processing {
    pub fn terminal(self) -> bool {
        matches!(self, Self::Reported | Self::Failed | Self::Cancelled)
    }

    /// Whether a resume may still copy the selected source into custody. Only a job that never
    /// left staging or was held before staging may; every later state has a published original
    /// that is verified in place.
    pub fn restages_originals(self) -> bool {
        matches!(self, Self::Selected | Self::Staging | Self::CapacityHeld)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Coverage {
    CompleteConfiguredInspection,
    Partial,
    Opaque,
    Unprocessed,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    Held,
    AwaitingAuthorization,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct JobSummary {
    pub job: i64,
    pub processing: Processing,
    pub coverage: Coverage,
    pub disposition: Disposition,
    pub detail: String,
    pub done: u64,
    pub total: u64,
    pub created: u64,
    pub decided: u64,
}

/// Stable reason codes shared by the receipt and the terminal's object details.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum HoldReason {
    Detection,
    ScannerLimit,
    ScannerError,
    IntentionalChunking,
    SkippedOversizedContainer,
    LimitedEngineEvidence,
    Opaque,
    IncompleteEvidence,
    #[serde(other)]
    Unknown,
}

impl HoldReason {
    pub fn label(self) -> &'static str {
        match self {
            Self::Detection => "signature match",
            Self::ScannerLimit => "scanner limit reached",
            Self::ScannerError => "scanner error",
            Self::IntentionalChunking => "chunk scans cannot replace whole-file inspection",
            Self::SkippedOversizedContainer => {
                "oversized archive skipped; chunks lose archive structure"
            }
            Self::LimitedEngineEvidence => "daemon answered without per-object detail",
            Self::Opaque => "encrypted or opaque content",
            Self::IncompleteEvidence => "inspection incomplete",
            Self::Unknown => "unrecognized hold reason",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ObjectRow {
    pub ancestry: Vec<String>,
    pub bytes: u64,
    pub sha256: String,
    pub coverage: Coverage,
    pub detail: String,
    /// Older object replies omit these reasons.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hold_reasons: Vec<HoldReason>,
}

pub fn terminal_text(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
        }
    }
    out
}

#[derive(Serialize, Deserialize)]
struct Frame<T> {
    version: u16,
    payload: T,
}

pub fn send<T: Serialize>(mut stream: impl Write, payload: &T) -> io::Result<()> {
    let bytes = serde_json::to_vec(&Frame {
        version: VERSION,
        payload,
    })
    .map_err(io::Error::other)?;
    if bytes.len() > MAX_FRAME {
        return Err(invalid_frame());
    }
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(&bytes)
}

pub fn receive<T: DeserializeOwned>(mut stream: impl Read) -> io::Result<T> {
    let mut len = [0; 4];
    stream.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len == 0 || len > MAX_FRAME {
        return Err(invalid_frame());
    }
    let mut bytes = vec![0; len];
    stream.read_exact(&mut bytes)?;
    let frame: Frame<T> = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
    if frame.version != VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "unsupported protocol version",
        ));
    }
    Ok(frame.payload)
}

pub fn call(socket: &Path, request: &Request) -> io::Result<Reply> {
    let stream = UnixStream::connect(socket)?;
    // Receipt export rehashes the frozen tree before returning its path; waiver capture and
    // import likewise rehash escrowed originals before answering.
    let read_timeout = match request {
        Request::Export { .. }
        | Request::WaiverRequest { .. }
        | Request::WaiverImport { .. }
        | Request::ReleaseImport { .. }
        | Request::DerivedCleanup { .. } => Duration::from_secs(120),
        // A capture runs the read-only preflight before it records anything. The console's
        // 120 s deadline is not a cumulative preflight bound: each HTTP request uses the
        // uploader's --request-timeout-secs and jobd also waits 120 s on the uploader socket; a
        // check that exceeds 120 s is recorded as a jobd-side refusal while the uploader may
        // still finish its own attempt.
        Request::ReleaseRequest { .. } | Request::ReleaseProfiles => Duration::from_secs(120),
        // An import verifies a detached signature with OpenSSL before answering.
        Request::DeviceAllowlistImport { .. } => Duration::from_secs(30),
        // A grant authorizes the device, waits for its block node and mounts a filesystem; a
        // capture asks the broker to list attached devices.
        Request::DeviceMount { .. }
        | Request::DeviceRelease { .. }
        | Request::DeviceAllowlistRequest { .. } => Duration::from_secs(30),
        _ => Duration::from_secs(2),
    };
    stream.set_read_timeout(Some(read_timeout))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    send(&stream, request)?;
    receive(&stream)
}

fn invalid_frame() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid protocol frame length")
}
