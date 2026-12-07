use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::custody;
use crate::fsutil;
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
    originals: Vec<Original<'a>>,
    objects: Vec<Object<'a>>,
    derived: Derived,
    extraction: Vec<Source<'a>>,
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
    request: String,
    peer_uid: u32,
}

impl ExportSnapshot {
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
            request: ledger.request_id(job)?,
            peer_uid: ledger.peer_uid(job)?,
        })
    }
}

pub fn export(custody: &custody::Custody, snapshot: &ExportSnapshot) -> Result<String> {
    let ExportSnapshot {
        summary,
        files,
        objects,
        sources,
        record,
        request,
        peer_uid,
    } = snapshot;
    let job = summary.job;
    let derived = match custody.validate_frozen(job) {
        Ok(tree) => Derived {
            status: "verified",
            files: Some(tree.files),
            detail: None,
        },
        Err(e) => Derived {
            status: "missing_or_changed",
            files: None,
            detail: Some(format!("{e:#}")),
        },
    };
    let receipt = Receipt {
        format: FORMAT,
        environment: "local development, report only; no production isolation, authenticated definitions updates, or release authority",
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
        claim: "no detections is not a clean claim; release requires authentic authorization, which this report does not provide",
        decision: Decision {
            outcome: &record.decision,
            reasons: &record.reasons,
        },
        scanner: Some(scanner(record)),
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
    };
    let mut out = serde_json::to_vec_pretty(&receipt)?;
    out.push(b'\n');
    let name = format!("job-{job}-{}.json", fsutil::random_hex(4));
    custody.write_receipt(&name, &out)?;
    if custody.read_receipt(&name)?.as_deref() != Some(out.as_slice()) {
        bail!("receipt did not verify after write");
    }
    Ok(name)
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
    // A daemon OK includes no per-object detail. A limit, an error, or an empty object is
    // recorded on its own terms; none is an OK for nonempty content.
    if ok
        && matches!(
            evidence.backend.as_deref(),
            Some(crate::clamd::BACKEND | crate::clamd::BACKEND_CHUNKED)
        )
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
