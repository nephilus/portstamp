use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::custody;
use crate::fsutil;
use crate::lib_contract::device_allowlist::{
    DeviceAllowlistEvidence, DeviceAllowlistRecord, DeviceGrant,
};
use crate::lib_contract::{Extraction, ObjectKind};
use crate::protocol::{Coverage, Disposition, HoldReason, JobSummary, ObjectRow, Processing};
use crate::scan::ScanEvidence;
use crate::state::{EffectiveConfig, JobFile, ObjectRecord, ScanRecord};

pub const FORMAT: &str = "portstamp-receipt/1";

#[derive(Serialize)]
struct Receipt<'a> {
    format: &'static str,
    environment: &'static str,
    job: i64,
    request: &'a str,
    actor: Actor,
    created: u64,
    decided: u64,
    generated: u64,
    application: Application,
    processing: Processing,
    coverage: Coverage,
    disposition: Disposition,
    detail: &'a str,
    derived_status: &'static str,
    claim: &'static str,
    decision: Decision<'a>,
    scanner: Option<Scanner<'a>>,
    /// Present only when a release authorization request exists for the job. Recording one does
    /// not deliver content; the state says whether a capability was refused, denied or issued.
    #[serde(skip_serializing_if = "Option::is_none")]
    release: Option<Release<'a>>,
    originals: Vec<Original<'a>>,
    objects: Vec<Object<'a>>,
    derived: Derived,
    extraction: Vec<Source<'a>>,
    /// The media grants recorded for this job. An empty list is evidence that the job was staged
    /// from the local intake directory without a transient device mount.
    intake: Intake<'a>,
}

#[derive(Serialize)]
struct Intake<'a> {
    device_grants: &'a [DeviceGrant],
    /// Every captured device-allowlist request of this job and its recorded decision, if any. A
    /// request is not an allowlist and no request here changed what the broker may mount.
    device_allowlist_requests: Vec<DeviceAllowlistEvidence>,
}

#[derive(Serialize)]
struct Actor {
    peer_uid: u32,
}

#[derive(Serialize)]
struct Application {
    version: &'static str,
    engine: &'static str,
    format: &'static str,
}

#[derive(Serialize)]
struct Decision<'a> {
    outcome: &'a str,
    reasons: &'a [String],
}

/// The release-authorization evidence a receipt can carry. A pending, refused or denied request
/// is recorded as such; an issued capability's expiry is the signed authorization window's end.
#[derive(Serialize)]
struct Release<'a> {
    authorization_id: &'a str,
    capability_state: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    approver: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    approver_uid: Option<u32>,
    key_sha256: &'a str,
    policy_id: &'a str,
    policy_sha256: &'a str,
    destination: &'a str,
    scheme: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    acknowledged_scheme: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issued_unix: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    expires_unix: Option<u64>,
    manifest_sha256: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    capability_expires_unix: Option<u64>,
    /// The delivery attempt, when the uploader has been handed the capability.
    #[serde(skip_serializing_if = "Option::is_none")]
    delivery_state: Option<&'a str>,
    /// The registry-confirmed OCI manifest digest, once the registry answered and the uploader
    /// verified it. Absent for a release that was only authorized.
    #[serde(skip_serializing_if = "Option::is_none")]
    pushed_oci_digest: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    delivered_unix: Option<u64>,
}

#[derive(Serialize)]
struct Scanner<'a> {
    engine: &'a str,
    /// The whole-file backend: `clamd` for a private job-scoped daemon, `clamscan` otherwise.
    backend: &'a str,
    /// The chunked-range backend: `clamd_chunked` for the job's chunk daemon, `clamscan_chunked`
    /// otherwise. Recorded separately because a job with a daemon answers the two with separate
    /// daemons under separate limits.
    chunk_backend: &'a str,
    definitions_digest: &'a str,
    definitions_bytes: u64,
    definitions: &'a [crate::scan::DefinitionFile],
    captured: u64,
    effective: &'a EffectiveConfig,
}

#[derive(Serialize)]
struct Original<'a> {
    seq: usize,
    name: &'a str,
    bytes: u64,
    sha256: &'a str,
}

/// How one object was inspected. This is the method, not the outcome: `whole_file` is one
/// intact inspection at or below the configured limit; `chunked` is an oversized leaf inspected
/// in overlapping ranges, whatever those ranges reported; `skipped_oversized_container` is an
/// oversized archive wrapper the scanner did not inspect at all because chunking cannot restore
/// archive structure; `not_inspected` records an object that produced no evidence (an error, or
/// work cancelled before it ran).
#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
enum ScanMode {
    WholeFile,
    Chunked,
    SkippedOversizedContainer,
    NotInspected,
}

#[derive(Serialize)]
struct Object<'a> {
    file_seq: usize,
    object_id: u32,
    ancestry: &'a [String],
    relpath: &'a str,
    kind: &'static str,
    bytes: u64,
    sha256: &'a str,
    scan_mode: ScanMode,
    coverage: Coverage,
    detection: bool,
    detail: &'a str,
    /// Omitted when empty, so an object with nothing to hold keeps the receipt's earlier shape.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    hold_reasons: Vec<HoldReason>,
    evidence: &'a ScanEvidence,
}

#[derive(Serialize)]
struct Derived {
    status: &'static str,
    files: Option<Vec<custody::FrozenFile>>,
    detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deleted_unix: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    manifest_sha256: Option<String>,
}

#[derive(Serialize)]
struct Source<'a> {
    file_seq: usize,
    kind: &'static str,
    objects: usize,
    issues: &'a [crate::lib_contract::ExtractionIssue],
}

pub struct ExportSnapshot {
    summary: JobSummary,
    files: Vec<JobFile>,
    objects: Vec<ObjectRecord>,
    sources: Vec<(usize, Extraction)>,
    record: ScanRecord,
    release: Option<portstamp::release::ReleaseRecord>,
    grants: Vec<DeviceGrant>,
    allowlist: Vec<DeviceAllowlistRecord>,
    cleanup: Option<crate::ledger::DerivedCleanup>,
    request: String,
    peer_uid: u32,
}

impl ExportSnapshot {
    /// Captures the same evidence with one exact release record, instead of the newest request
    /// for the job. Delivery uses this so the pushed receipt names the authorization that was
    /// actually handed to the uploader.
    pub(crate) fn capture_release(
        ledger: &crate::ledger::Ledger,
        job: i64,
        release: portstamp::release::ReleaseRecord,
    ) -> Result<Self> {
        let mut snapshot = Self::capture(ledger, job)?;
        snapshot.release = Some(release);
        Ok(snapshot)
    }

    pub fn capture(ledger: &crate::ledger::Ledger, job: i64) -> Result<Self> {
        // The ledger publishes the terminal state and scan decision together. A terminal job
        // is never resumed, so these rows and the frozen revision belong to the same attempt.
        let summary = ledger.job(job)?.context("unknown job")?;
        if !summary.processing.terminal() {
            bail!("job is still processing");
        }
        Ok(Self {
            summary,
            files: ledger.files(job)?,
            objects: ledger.objects(job)?,
            sources: ledger.sources(job)?,
            record: ledger
                .scan_record(job)?
                .context("job has no recorded scan decision")?,
            release: ledger.latest_release(job)?,
            grants: ledger.device_grants(job)?,
            allowlist: ledger.device_allowlist_requests(job)?,
            cleanup: ledger.derived_cleanup(job)?,
            request: ledger.request_id(job)?,
            peer_uid: ledger.peer_uid(job)?,
        })
    }
}

pub fn export(custody: &custody::Custody, snapshot: &ExportSnapshot) -> Result<String> {
    let out = render(custody, snapshot)?;
    let job = snapshot.summary.job;
    let name = format!("job-{job}-{}.json", fsutil::random_hex(4));
    custody.write_receipt(&name, &out)?;
    if custody.read_receipt(&name)?.as_deref() != Some(out.as_slice()) {
        bail!("receipt did not verify after write");
    }
    Ok(name)
}

/// Renders the receipt bytes without writing them. Delivery uses the same bytes as the OCI
/// config blob, so the pushed receipt and an exported receipt describe the same evidence.
pub(crate) fn render(custody: &custody::Custody, snapshot: &ExportSnapshot) -> Result<Vec<u8>> {
    let ExportSnapshot {
        summary,
        files,
        objects,
        sources,
        record,
        release,
        grants,
        allowlist,
        cleanup,
        request,
        peer_uid,
    } = snapshot;
    let job = summary.job;
    let derived = if let Some(cleanup) = cleanup {
        // The delivered child's expanded output tree was deleted as a derived artifact. The
        // hashes and ancestry remain in the frozen manifest and the receipt's objects; the
        // deletion row supplies the time and the manifest digest.
        let (files, detail) = match custody.frozen_manifest(job) {
            Ok(files) => (
                Some(files),
                format!(
                    "{}; recorded at unix {}; original files and object hashes/ancestry retained",
                    cleanup.detail, cleanup.deleted_unix
                ),
            ),
            Err(e) => (
                None,
                format!(
                    "{}; recorded at unix {}; frozen manifest unavailable: {e:#}",
                    cleanup.detail, cleanup.deleted_unix
                ),
            ),
        };
        Derived {
            status: "deleted_after_delivery",
            files,
            detail: Some(detail),
            deleted_unix: Some(cleanup.deleted_unix),
            manifest_sha256: Some(cleanup.manifest_sha256.clone()),
        }
    } else {
        match custody.validate_frozen(job) {
            Ok(tree) => Derived {
                status: "verified",
                files: Some(tree.files),
                detail: None,
                deleted_unix: None,
                manifest_sha256: None,
            },
            Err(e) => Derived {
                status: "missing_or_changed",
                files: None,
                detail: Some(format!("{e:#}")),
                deleted_unix: None,
                manifest_sha256: None,
            },
        }
    };
    let release = release.as_ref().map(|record| Release {
        authorization_id: &record.request.id,
        capability_state: record.status.state.as_str(),
        approver: record
            .decision
            .as_ref()
            .map(|decision| decision.approver.as_str()),
        approver_uid: record
            .decision
            .as_ref()
            .map(|decision| decision.imported_by_uid),
        key_sha256: record
            .decision
            .as_ref()
            .map_or(record.request.approver_key_sha256.as_str(), |decision| {
                decision.key_sha256.as_str()
            }),
        policy_id: &record.request.policy_id,
        policy_sha256: &record.request.policy_sha256,
        destination: &record.request.input.destination,
        scheme: record.request.recorded_scheme().unwrap_or("unknown"),
        acknowledged_scheme: record
            .decision
            .as_ref()
            .and_then(|decision| decision.decision.acknowledged_scheme.as_deref()),
        issued_unix: record
            .decision
            .as_ref()
            .map(|decision| decision.decision.issued_unix),
        expires_unix: record
            .decision
            .as_ref()
            .map(|decision| decision.decision.expires_unix),
        manifest_sha256: &record.request.manifest_sha256,
        capability_expires_unix: record.status.capability_expires_unix,
        delivery_state: record
            .status
            .delivery
            .as_ref()
            .map(|delivery| delivery.state.as_str()),
        pushed_oci_digest: record
            .status
            .delivery
            .as_ref()
            .and_then(|delivery| delivery.oci_manifest_digest.as_deref()),
        delivered_unix: record
            .status
            .delivery
            .as_ref()
            .filter(|delivery| delivery.state == portstamp::release::DeliveryState::Delivered)
            .map(|delivery| delivery.updated_unix),
    });
    let receipt = Receipt {
        format: FORMAT,
        environment: "local development; no production isolation or authenticated definitions updates; delivery evidence is separate",
        job,
        request,
        actor: Actor {
            peer_uid: *peer_uid,
        },
        created: summary.created,
        decided: record.decided,
        generated: fsutil::unix_now().max(0) as u64,
        application: Application {
            version: env!("CARGO_PKG_VERSION"),
            engine: portstamp::ENGINE_VERSION,
            format: FORMAT,
        },
        processing: summary.processing,
        coverage: summary.coverage,
        disposition: summary.disposition,
        detail: &summary.detail,
        derived_status: derived.status,
        claim: "no detections is not a clean claim; release requires authentic authorization; delivery evidence is recorded only after the destination confirms it",
        decision: Decision {
            outcome: &record.decision,
            reasons: &record.reasons,
        },
        scanner: Some(scanner(record)),
        release,
        originals: files
            .iter()
            .map(|file: &JobFile| Original {
                seq: file.seq,
                name: &file.name,
                bytes: file.bytes,
                sha256: &file.sha256,
            })
            .collect(),
        objects: objects
            .iter()
            .map(|row| object(row, record.effective.max_file_bytes))
            .collect(),
        derived,
        extraction: sources
            .iter()
            .map(|(file_seq, extraction)| Source {
                file_seq: *file_seq,
                kind: if extraction.kind == crate::lib_contract::ObjectKind::Container {
                    "container"
                } else {
                    "leaf"
                },
                objects: extraction.objects.len(),
                issues: &extraction.issues,
            })
            .collect(),
        intake: Intake {
            device_grants: grants.as_slice(),
            device_allowlist_requests: allowlist.iter().map(|record| record.evidence()).collect(),
        },
    };
    let mut out = serde_json::to_vec_pretty(&receipt)?;
    out.push(b'\n');
    Ok(out)
}

fn scanner(record: &ScanRecord) -> Scanner<'_> {
    Scanner {
        engine: &record.snapshot.engine,
        backend: record.snapshot.backend(),
        // The captured value when the job recorded one, otherwise the backend its snapshot
        // implies: a job recorded before chunk backends existed scanned ranges with `clamscan`.
        chunk_backend: record
            .effective
            .chunk_backend
            .as_deref()
            .unwrap_or_else(|| crate::chunk_backend(&record.snapshot)),
        definitions_digest: &record.snapshot.definitions.digest,
        definitions_bytes: record.snapshot.definitions.bytes,
        definitions: &record.snapshot.definitions.files,
        captured: record.snapshot.captured_unix,
        effective: &record.effective,
    }
}

/// Derived from the stored evidence and the job's captured limit: a container original above
/// the limit was never chunked, so it is skipped rather than chunked; any non-empty chunk list
/// is chunked; an object with no evidence of inspection is not inspected.
fn scan_mode(record: &ObjectRecord, max_file_bytes: u64) -> ScanMode {
    if record.evidence.chunks.is_empty() && record.evidence.objects.is_empty() {
        return if record.kind == ObjectKind::Container && record.bytes > max_file_bytes {
            ScanMode::SkippedOversizedContainer
        } else {
            ScanMode::NotInspected
        };
    }
    if record.evidence.chunks.is_empty() {
        ScanMode::WholeFile
    } else {
        ScanMode::Chunked
    }
}

fn kind(kind: ObjectKind) -> &'static str {
    match kind {
        ObjectKind::Container => "container",
        ObjectKind::Leaf => "leaf",
    }
}

fn object(record: &ObjectRecord, max_file_bytes: u64) -> Object<'_> {
    Object {
        file_seq: record.file_seq,
        object_id: record.object_id,
        ancestry: &record.ancestry,
        relpath: &record.relpath,
        kind: kind(record.kind),
        bytes: record.bytes,
        sha256: &record.sha256,
        scan_mode: scan_mode(record, max_file_bytes),
        coverage: record.coverage,
        detection: record.detection,
        detail: &record.detail,
        hold_reasons: hold_reasons(record, max_file_bytes),
        evidence: &record.evidence,
    }
}

/// Every reason the stored evidence supports, in enum order. Independent causes are all kept: a
/// chunked leaf whose ranges also reported a detection is both chunked and a detection, and a
/// daemon that answered "OK" without detail is limited evidence whether or not it was chunked.
pub(crate) fn hold_reasons(record: &ObjectRecord, max_file_bytes: u64) -> Vec<HoldReason> {
    use crate::scan::Outcome;
    let evidence = &record.evidence;
    let mut reasons = Vec::new();
    let mut detection = record.detection || evidence.detection;
    let mode = scan_mode(record, max_file_bytes);
    let outcomes = evidence
        .objects
        .iter()
        .map(|object| object.outcome)
        .chain(evidence.chunks.iter().map(|chunk| chunk.outcome));
    let mut limit = false;
    let mut error =
        matches!(mode, ScanMode::NotInspected) && record.coverage == Coverage::Unprocessed;
    let mut opaque = record.coverage == Coverage::Opaque;
    let mut ok = false;
    for outcome in outcomes {
        match outcome {
            Outcome::Clean => ok = true,
            Outcome::Empty => {}
            Outcome::Detection => detection = true,
            Outcome::Limit => limit = true,
            Outcome::Encrypted => opaque = true,
            Outcome::Error => error = true,
        }
    }
    // A detection on one of several ranges does not make a later range's failure disappear.
    if detection {
        reasons.push(HoldReason::Detection);
    }
    if limit {
        reasons.push(HoldReason::ScannerLimit);
    }
    if error {
        reasons.push(HoldReason::ScannerError);
    }
    match mode {
        ScanMode::Chunked => reasons.push(HoldReason::IntentionalChunking),
        ScanMode::SkippedOversizedContainer => reasons.push(HoldReason::SkippedOversizedContainer),
        ScanMode::WholeFile | ScanMode::NotInspected => {}
    }
    // A daemon answer held without per-object proof used to hold on limited evidence
    // unconditionally. The daemon now records its own metadata document; an answer
    // whose document proved what was inspected is complete evidence, and a chunked
    // object whose every range is proven holds for the chunking alone. A limit, an
    // error, or an answer whose proof is still missing keeps this hold.
    if ok
        && matches!(
            evidence.backend.as_deref(),
            Some(crate::clamd::BACKEND | crate::clamd::BACKEND_CHUNKED)
        )
        && evidence
            .gaps
            .iter()
            .any(|gap| gap.contains(crate::clamd::OK_DETAIL_GAP))
    {
        reasons.push(HoldReason::LimitedEngineEvidence);
    }
    if opaque {
        reasons.push(HoldReason::Opaque);
    }
    if record.coverage != Coverage::CompleteConfiguredInspection && reasons.is_empty() {
        reasons.push(HoldReason::IncompleteEvidence);
    }
    reasons
}

/// One object's hold reasons as operator-facing text: the object named by its full ancestry,
/// then the plain-language reasons. Empty when the object has nothing to hold.
pub(crate) fn hold_note(record: &ObjectRecord, max_file_bytes: u64) -> String {
    let reasons = hold_reasons(record, max_file_bytes);
    if reasons.is_empty() {
        return String::new();
    }
    let mut note = format!(
        "{}: held",
        crate::protocol::terminal_text(&record.ancestry.join("/"))
    );
    for (index, reason) in reasons.iter().enumerate() {
        note.push_str(if index == 0 { " - " } else { "; " });
        note.push_str(reason.label());
    }
    if !record.detail.is_empty()
        && reasons.iter().any(|reason| {
            matches!(
                reason,
                HoldReason::ScannerLimit
                    | HoldReason::ScannerError
                    | HoldReason::Opaque
                    | HoldReason::IncompleteEvidence
            )
        })
    {
        note.push_str(" (");
        note.push_str(&record.detail);
        note.push(')');
    }
    note
}

pub fn object_rows(
    ledger: &crate::ledger::Ledger,
    job: i64,
    offset: u32,
) -> Result<(Vec<ObjectRow>, bool)> {
    if ledger.job(job)?.is_none() {
        bail!("unknown job");
    }
    let (page, more) = ledger.object_page(job, offset as usize, crate::protocol::PAGE_SIZE)?;
    // The same captured limit the receipt projects with, so a page and an export never disagree
    // about how an object was inspected.
    let max_file_bytes = ledger
        .scan_record(job)?
        .map_or(0, |record| record.effective.max_file_bytes);
    Ok((
        page.iter()
            .map(|object| row(object, max_file_bytes))
            .collect(),
        more,
    ))
}

fn row(object: &ObjectRecord, max_file_bytes: u64) -> ObjectRow {
    ObjectRow {
        ancestry: object.ancestry.clone(),
        bytes: object.bytes,
        sha256: object.sha256.clone(),
        coverage: object.coverage,
        detail: object.detail.clone(),
        hold_reasons: hold_reasons(object, max_file_bytes),
    }
}
