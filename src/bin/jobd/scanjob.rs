use anyhow::Result;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Mutex, mpsc};
use std::thread;

use crate::custody;
use crate::lib_contract::{Extraction, ObjectKind};
use crate::options::Config;
use crate::protocol::{Coverage, Disposition, Processing};
use crate::scan::{ScanEvidence, Scope};
use crate::scanning::{Scanner, ScannerShared};
use crate::state::{EffectiveConfig, JobFile, ObjectRecord, Outcome};
use crate::worker::Timings;

pub struct Run {
    pub job: i64,
    pub files: Vec<JobFile>,
    pub sources: Vec<(usize, Extraction)>,
    pub frozen: custody::FrozenTree,
}

const DETAIL_LIMIT: usize = 512;

/// The result of one scan run. A paused run keeps its job non-terminal; completed object records
/// already collected are inserted so they survive a crash, while the interrupted unit is never
/// recorded as inspected.
pub enum ScanRun {
    Outcome(Box<Outcome>),
    Paused {
        hold: crate::ledger::AuditHold,
        detail: String,
    },
}

/// Scan independent frozen objects concurrently, then scan oversized leaves serially.
/// Only the coordinator writes to the ledger.
pub fn run(
    config: &Config,
    ledger: &mut crate::ledger::Ledger,
    run: &Run,
    cancel: &crate::worker::Control,
    audit: &crate::audit::Monitor,
    timings: &Timings,
) -> Result<ScanRun> {
    let definitions_clock = timings.start();
    if let Some(pause) = paused(config, ledger, audit, "the scan boundary")? {
        return Ok(pause);
    }
    let scanner = Scanner::open(config)?;
    timings.emit("definitions_snapshot", definitions_clock);
    if let Some(pause) = paused(config, ledger, audit, "the definitions snapshot")? {
        return Ok(pause);
    }
    let effective = EffectiveConfig::capture(config, &scanner.snapshot);
    let describe = scanner.describe(config.scan_workers);
    let mut tally = Tally::default();
    let plan = plan(config, run, &mut tally);
    // Bubblewrap's --die-with-parent follows the spawning thread. The coordinator outlives
    // every scan worker, even when one worker drains the queue before another, so both daemons
    // are started here and outlive the workers that use them.
    if config.clamd.is_some()
        && !cancel.interrupted()
        && plan
            .intact
            .iter()
            .any(|item| item.bytes <= config.scan_limit)
    {
        let engine_clock = timings.start();
        scanner.prepare_clamd(cancel.flag());
        timings.emit("engine_startup", engine_clock);
    }
    // The chunk daemon starts before the first range, under the job's control flag, so a
    // startup failure is recorded once and every range in the job reports it rather than
    // falling back to another backend. It is not started when no leaf is oversized, and not
    // when the job was cancelled before dispatch.
    if !cancel.interrupted() && !plan.chunked.is_empty() {
        let engine_clock = timings.start();
        scanner.prepare_chunks(cancel.flag());
        timings.emit("chunk_engine_startup", engine_clock);
    }
    let mut remaining = vec![0usize; run.files.len()];
    for item in plan.intact.iter().chain(&plan.chunked) {
        remaining[item.file] += 1;
    }
    // Dispatch through the decision; engine startup and definitions capture are separate.
    let scan_clock = timings.start();
    let mut records = Vec::new();
    let mut record_result = |item: Item, (evidence, failed): (ScanEvidence, bool)| -> Result<()> {
        // A unit that was in flight when the stop arrived is not this attempt's evidence. The
        // caller returns a paused run instead, and the unit is rerun from its beginning later.
        if cancel.interrupted() {
            return Ok(());
        }
        let file = item.file;
        if failed && item.object_id == 0 {
            tally.unprocessed += 1;
        }
        let record = record(item, evidence);
        // The object's own reasons name it by its full ancestry, so a hold note never says only
        // the selected file when the object is a member inside it.
        tally.record(&record, config.scan_limit);
        records.push(record);
        remaining[file] -= 1;
        if remaining[file] == 0 {
            ledger.record_progress(run.job)?;
        }
        Ok(())
    };
    let worker_count = (config.scan_workers as usize).min(plan.intact.len());
    if worker_count > 1 {
        let pending = Mutex::new(plan.intact);
        thread::scope(|scope| -> Result<()> {
            let (tx, rx) = mpsc::sync_channel(worker_count);
            for _ in 0..worker_count {
                let tx = tx.clone();
                let scanner = &scanner.shared;
                let pending = &pending;
                thread::Builder::new()
                    .name("scan-intact".into())
                    .spawn_scoped(scope, move || {
                        while !cancel.interrupted() {
                            let item = pending.lock().expect("scan queue lock").pop_front();
                            let Some(item) = item else { break };
                            let evidence = inspect(scanner, &item, cancel);
                            if cancel.interrupted() || tx.send((item, evidence)).is_err() {
                                break;
                            }
                        }
                    })?;
            }
            drop(tx);
            for (item, evidence) in rx {
                if !cancel.interrupted() {
                    record_result(item, evidence)?;
                }
            }
            Ok(())
        })?;
    } else {
        for item in plan.intact {
            if cancel.interrupted() {
                break;
            }
            let evidence = inspect(&scanner.shared, &item, cancel);
            if !cancel.interrupted() {
                record_result(item, evidence)?;
            }
        }
    }
    // Oversized leaves are chunked serially: one range at a time through the job's chunk
    // backend, which is the chunk daemon when the operator opted into clamd.
    for item in plan.chunked {
        if cancel.interrupted() {
            break;
        }
        let evidence = inspect(&scanner.shared, &item, cancel);
        if !cancel.interrupted() {
            record_result(item, evidence)?;
        }
    }
    ledger.insert_objects(run.job, &records)?;
    scanner.emit_scan_timings(run.job);
    if cancel.cancelled() {
        timings.emit("scan", scan_clock);
        return Ok(ScanRun::Outcome(Box::new(cancelled(&scanner, effective))));
    }
    if cancel.interrupted() {
        timings.emit("scan", scan_clock);
        // Completed records above stay durable. The active unit was dropped by the interruption
        // guard, is not recorded as inspected, and will be rerun from its beginning only after
        // the hold below is cleared.
        return match crate::audit::gate(config, ledger, Some(audit))? {
            crate::audit::Gate::Paused { hold } => Ok(ScanRun::Paused {
                hold,
                detail: "the active scan unit was interrupted before it completed".into(),
            }),
            crate::audit::Gate::Proceed => {
                anyhow::bail!("scan stopped without a recordable audit hold")
            }
        };
    }
    // Freshness is decided here, after the scan, not when the snapshot was captured.
    let (decision, reasons) = scanner.decision();
    tally.held.extend(reasons);
    let outcome = tally.finish(
        run.files.len(),
        &describe,
        scanner.snapshot.clone(),
        effective,
        decision,
    );
    timings.emit("scan", scan_clock);
    Ok(ScanRun::Outcome(Box::new(outcome)))
}

/// Checks live audit health at a scan boundary. A pause is recorded only when the source or a
/// durable hold actually stops work, never as a generic failure.
fn paused(
    config: &Config,
    ledger: &mut crate::ledger::Ledger,
    audit: &crate::audit::Monitor,
    detail: &str,
) -> Result<Option<ScanRun>> {
    Ok(match crate::audit::gate(config, ledger, Some(audit))? {
        crate::audit::Gate::Proceed => None,
        crate::audit::Gate::Paused { hold } => Some(ScanRun::Paused {
            hold,
            detail: detail.into(),
        }),
    })
}

/// One inspection the job still has to dispatch: the original of a selected file, or one frozen
/// derived member of a container source.
struct Item {
    file: usize,
    object_id: u32,
    kind: ObjectKind,
    path: PathBuf,
    ancestry: Vec<String>,
    relpath: String,
    bytes: u64,
    sha256: String,
}

#[derive(Default)]
struct Plan {
    intact: VecDeque<Item>,
    chunked: Vec<Item>,
}

impl Plan {
    fn push(&mut self, item: Item, cutoff: u64) {
        if item.kind == ObjectKind::Leaf && item.bytes > cutoff {
            self.chunked.push(item);
        } else {
            self.intact.push_back(item);
        }
    }
}

fn plan(config: &Config, run: &Run, tally: &mut Tally) -> Plan {
    let mut plan = Plan::default();
    for file in &run.files {
        let extraction = run
            .sources
            .iter()
            .find(|(seq, _)| *seq == file.seq)
            .map(|(_, extraction)| extraction);
        // The original is inspected once, under the kind the extractor classified it as, so an
        // ordinary file is not reported as a container and a container is not reported as a leaf.
        plan.push(
            Item {
                file: file.seq,
                object_id: 0,
                kind: extraction.map_or(ObjectKind::Leaf, |extraction| extraction.kind),
                path: custody::original_dir(config, run.job).join(format!("{:04}", file.seq)),
                ancestry: vec![file.name.clone()],
                relpath: "original".into(),
                bytes: file.bytes,
                sha256: file.sha256.clone(),
            },
            config.scan_limit,
        );
        let Some(extraction) = extraction else {
            continue;
        };
        for issue in &extraction.issues {
            tally.held.push(clip(&format!(
                "{}: {} {}",
                file.name,
                crate::protocol::terminal_text(&issue.detail),
                crate::protocol::terminal_text(&issue.ancestry.join("/"))
            )));
        }
        if !extraction.issues.is_empty() {
            tally.note(Coverage::Partial);
        }
        // An empty container is opaque whether or not the worker already recorded why; the
        // reason is separate from the coverage verdict.
        if extraction.kind == ObjectKind::Container && extraction.objects.is_empty() {
            tally.held.push(format!(
                "{}: container produced no inspectable objects",
                file.name
            ));
            tally.note(Coverage::Opaque);
        }
        for object in &extraction.objects {
            let rel = match crate::custody::object_path(file.seq, object) {
                Ok(rel) => rel,
                Err(e) => {
                    tally.held.push(clip(&format!(
                        "{}: object {} has no derived path: {e:#}",
                        file.name, object.id
                    )));
                    tally.note(Coverage::Partial);
                    continue;
                }
            };
            let Ok(index) = run
                .frozen
                .files
                .binary_search_by(|file| file.name.cmp(&rel))
            else {
                tally.held.push(clip(&format!(
                    "{}: derived object {} missing from frozen tree",
                    file.name, object.id
                )));
                tally.note(Coverage::Partial);
                continue;
            };
            let frozen = &run.frozen.files[index];
            let mut ancestry = vec![crate::protocol::terminal_text(&file.name)];
            ancestry.extend(crate::extract::ancestry_text(object));
            let item = Item {
                file: file.seq,
                object_id: object.id,
                kind: object.kind,
                path: custody::source_dir(config, run.job, file.seq).join(object.id.to_string()),
                ancestry,
                relpath: rel,
                bytes: frozen.bytes,
                sha256: frozen.sha256.clone(),
            };
            plan.push(item, config.scan_limit);
        }
    }
    plan
}

/// Inspects one item under the shared snapshot. A failed inspection is recorded as a coverage
/// gap with its evidence, never as a missing object.
fn inspect(
    scanner: &ScannerShared,
    item: &Item,
    cancel: &crate::worker::Control,
) -> (ScanEvidence, bool) {
    match scanner.inspect(&item.path, item.kind, cancel) {
        Ok(evidence) => (evidence, false),
        Err(e) => (failed(scanner, item.kind, &format!("{e:#}")), true),
    }
}

/// Records a coverage gap without claiming that the engine inspected the object.
fn failed(scanner: &ScannerShared, kind: ObjectKind, detail: &str) -> ScanEvidence {
    ScanEvidence {
        coverage: Coverage::Partial,
        detection: false,
        detail: detail.to_owned(),
        engine: scanner.snapshot.engine.clone(),
        definitions_digest: scanner.snapshot.definitions.digest.clone(),
        definitions_age_secs: crate::scan::age_secs(&scanner.snapshot),
        scope: match kind {
            ObjectKind::Leaf => Scope::Leaf,
            ObjectKind::Container => Scope::ContainerOriginal,
        },
        objects: Vec::new(),
        chunks: Vec::new(),
        gaps: vec![detail.to_owned()],
        backend: Some(scanner.snapshot.backend().to_string()),
    }
}

fn record(item: Item, evidence: ScanEvidence) -> ObjectRecord {
    ObjectRecord {
        file_seq: item.file,
        object_id: item.object_id,
        ancestry: item.ancestry,
        relpath: item.relpath,
        kind: match evidence.scope {
            Scope::Leaf => ObjectKind::Leaf,
            Scope::ContainerOriginal => ObjectKind::Container,
        },
        bytes: item.bytes,
        sha256: item.sha256,
        coverage: evidence.coverage,
        detection: evidence.detection,
        detail: clip(&crate::protocol::terminal_text(&evidence.detail)),
        evidence,
    }
}

#[derive(Default)]
struct Tally {
    coverage: Option<Coverage>,
    held: Vec<String>,
    detections: usize,
    objects: usize,
    chunked: usize,
    unprocessed: usize,
}

impl Tally {
    fn record(&mut self, record: &ObjectRecord, max_file_bytes: u64) {
        let evidence = &record.evidence;
        self.objects += 1;
        self.note(evidence.coverage);
        if evidence.detection {
            self.detections += 1;
        }
        // One note per held object, naming it by its ancestry and listing its reasons in plain
        // words. A detection and a chunking caveat on the same object are both kept.
        let note = crate::receipt::hold_note(record, max_file_bytes);
        if !note.is_empty() {
            self.held.push(clip(&note));
        }
        if !evidence.chunks.is_empty() {
            self.chunked += 1;
        }
    }

    fn note(&mut self, coverage: Coverage) {
        self.coverage = Some(merge(
            self.coverage
                .unwrap_or(Coverage::CompleteConfiguredInspection),
            coverage,
        ));
    }

    fn finish(
        self,
        files: usize,
        describe: &str,
        snapshot: crate::scan::Snapshot,
        effective: EffectiveConfig,
        decision: String,
    ) -> Outcome {
        let mut coverage = self.coverage.unwrap_or(Coverage::Unprocessed);
        if self.unprocessed > 0 && coverage == Coverage::CompleteConfiguredInspection {
            coverage = Coverage::Partial;
        }
        let disposition = if self.detections > 0
            || !self.held.is_empty()
            || coverage != Coverage::CompleteConfiguredInspection
            || decision != "fresh"
        {
            Disposition::Held
        } else {
            Disposition::AwaitingAuthorization
        };
        let detail = if disposition == Disposition::AwaitingAuthorization {
            format!(
                "{files} files, {} objects inspected under the captured configuration ({describe}); decision {decision}, no detections reported. Not a clean claim; release still requires authorization.",
                self.objects
            )
        } else {
            format!(
                "{files} files, {} objects inspected ({describe}), decision {decision}, {} oversized objects chunked, {} detections, {} coverage notes, {} files not inspected. Held.",
                self.objects,
                self.chunked,
                self.detections,
                self.held.len(),
                self.unprocessed
            )
        };
        let reasons = self.held;
        Outcome {
            processing: Processing::Reported,
            coverage,
            disposition,
            detail,
            snapshot,
            effective,
            decision,
            reasons,
        }
    }
}

fn cancelled(scanner: &Scanner, effective: EffectiveConfig) -> Outcome {
    let (decision, reasons) = scanner.decision();
    Outcome {
        processing: Processing::Cancelled,
        coverage: Coverage::Unprocessed,
        disposition: Disposition::Held,
        detail: "cancelled by operator; incomplete work is retained".into(),
        snapshot: scanner.snapshot.clone(),
        effective,
        decision,
        reasons,
    }
}

fn merge(current: Coverage, next: Coverage) -> Coverage {
    match (current, next) {
        (Coverage::Unprocessed, _) | (_, Coverage::Unprocessed) => Coverage::Unprocessed,
        (Coverage::Partial, _) | (_, Coverage::Partial) => Coverage::Partial,
        (Coverage::Opaque, _) | (_, Coverage::Opaque) => Coverage::Opaque,
        _ => Coverage::CompleteConfiguredInspection,
    }
}

fn clip(text: &str) -> String {
    if text.len() <= DETAIL_LIMIT {
        return text.to_owned();
    }
    let mut end = DETAIL_LIMIT;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::HoldReason;
    use crate::scan::{ChunkEvidence, Outcome as EvidenceOutcome, ScannedObject};

    fn object(ancestry: &[&str], coverage: Coverage) -> ObjectRecord {
        ObjectRecord {
            file_seq: 0,
            object_id: 0,
            ancestry: ancestry.iter().map(|name| (*name).to_owned()).collect(),
            relpath: "original".into(),
            kind: ObjectKind::Leaf,
            bytes: 8,
            sha256: String::new(),
            coverage,
            detection: false,
            detail: String::new(),
            evidence: ScanEvidence {
                coverage,
                detection: false,
                detail: String::new(),
                engine: String::new(),
                definitions_digest: String::new(),
                definitions_age_secs: 0,
                scope: Scope::Leaf,
                objects: Vec::new(),
                chunks: Vec::new(),
                gaps: Vec::new(),
                backend: None,
            },
        }
    }

    fn scan(outcome: EvidenceOutcome) -> ScannedObject {
        ScannedObject {
            offset: 0,
            length: 8,
            sha256: String::new(),
            file_type: Some("ASCII text".into()),
            contained: 0,
            outcome,
            findings: Vec::new(),
            method: None,
        }
    }

    fn chunk(offset: u64, outcome: EvidenceOutcome) -> ChunkEvidence {
        ChunkEvidence {
            offset,
            length: 4,
            sha256: String::new(),
            outcome,
            findings: Vec::new(),
        }
    }

    #[test]
    fn clean_whole_file_object_holds_nothing() {
        let mut record = object(&["notes.txt"], Coverage::CompleteConfiguredInspection);
        record.evidence.objects.push(scan(EvidenceOutcome::Clean));
        assert!(crate::receipt::hold_reasons(&record, 16).is_empty());
        assert!(crate::receipt::hold_note(&record, 16).is_empty());
    }

    #[test]
    fn chunked_leaf_keeps_its_failure_beside_the_chunking_reason() {
        // A range failed after an earlier one was clean: the object is both chunked and a
        // scanner error, and the note names the member by its ancestry.
        let mut record = object(&["bundle.zip", "big.bin"], Coverage::Partial);
        record.evidence.chunks = vec![
            chunk(0, EvidenceOutcome::Clean),
            chunk(4, EvidenceOutcome::Error),
        ];
        let reasons = crate::receipt::hold_reasons(&record, 16);
        assert_eq!(
            reasons,
            vec![HoldReason::ScannerError, HoldReason::IntentionalChunking,]
        );
        let note = crate::receipt::hold_note(&record, 16);
        assert!(note.starts_with("bundle.zip/big.bin: held"), "{note}");
        assert!(
            note.contains("chunk scans cannot replace whole-file inspection"),
            "{note}"
        );
    }

    #[test]
    fn chunked_detection_is_not_erased_by_the_chunking_reason() {
        let mut record = object(&["big.bin"], Coverage::Partial);
        record.detection = true;
        record.evidence.detection = true;
        record.evidence.chunks = vec![
            chunk(0, EvidenceOutcome::Detection),
            chunk(4, EvidenceOutcome::Clean),
        ];
        assert_eq!(
            crate::receipt::hold_reasons(&record, 16),
            vec![HoldReason::Detection, HoldReason::IntentionalChunking,]
        );
    }

    #[test]
    fn skipped_oversized_container_is_not_called_a_scanner_error() {
        // The scanner never ran: partial coverage with no runs at all, above the captured limit.
        let mut record = object(&["large.zip"], Coverage::Partial);
        record.kind = ObjectKind::Container;
        record.bytes = 32;
        record.evidence.scope = Scope::ContainerOriginal;
        assert_eq!(
            crate::receipt::hold_reasons(&record, 16),
            vec![HoldReason::SkippedOversizedContainer]
        );
    }

    #[test]
    fn daemon_ok_without_detail_is_limited_evidence_not_an_error() {
        let mut record = object(&["notes.txt"], Coverage::Partial);
        record.evidence.backend = Some(crate::clamd::BACKEND.to_string());
        let mut run = scan(EvidenceOutcome::Clean);
        run.file_type = None;
        record.evidence.objects.push(run);
        // The unproven answer records the gap; a proven one records none.
        record
            .evidence
            .gaps
            .push(crate::clamd::OK_DETAIL_GAP.to_string());
        assert_eq!(
            crate::receipt::hold_reasons(&record, 16),
            vec![HoldReason::LimitedEngineEvidence]
        );
        // The same evidence from clamscan carries per-object detail, so it is not limited.
        record.evidence.backend = Some("clamscan".into());
        record.evidence.objects[0].file_type = Some("ASCII text".into());
        record.coverage = Coverage::CompleteConfiguredInspection;
        record.evidence.coverage = Coverage::CompleteConfiguredInspection;
        assert!(crate::receipt::hold_reasons(&record, 16).is_empty());
    }

    #[test]
    fn limit_and_opaque_outcomes_are_distinct_reasons() {
        let mut record = object(&["big.bin"], Coverage::Partial);
        record.evidence.objects.push(scan(EvidenceOutcome::Limit));
        assert_eq!(
            crate::receipt::hold_reasons(&record, 16),
            vec![HoldReason::ScannerLimit]
        );
        record.evidence.objects[0].outcome = EvidenceOutcome::Encrypted;
        assert_eq!(
            crate::receipt::hold_reasons(&record, 16),
            vec![HoldReason::Opaque]
        );
    }
}
