//! Root-folder intake: each first-level subfolder is one child job and one delivery milestone.
//! Child order is durable in the ledger; a job-boundary capacity gate is the only stop, with a
//! durable held job that an operator can retry or cancel. Completed child outcomes advance the
//! run on the next reaping pass: delivery receipt recorded, denied, or resolved by a waiver.

use anyhow::{Context, Result, bail, ensure};
use sha2::{Digest, Sha256};

use crate::custody::Custody;
use crate::fsutil;
use crate::intake::{self, FolderSelection, SelectedFile};
use crate::ledger::{self, DerivedCleanup, Ledger};
use crate::protocol::Processing;
use crate::state::JobFile;
use crate::worker::{Engine, Worker};

pub fn start_run(engine: &mut Engine, peer_uid: u32, folders: &[FolderSelection]) -> Result<i64> {
    if let Some(hold) =
        crate::audit::gate(&engine.config, &mut engine.ledger, Some(&engine.audit))?.paused()
    {
        bail!("{}", crate::audit::hold_error(hold));
    }
    ensure!(!folders.is_empty(), "no folders selected");
    if let Some(run) = engine.ledger.active_root_run()? {
        bail!("root run {} is still active", run.id);
    }
    if engine.active.is_some() {
        bail!("a job is already active");
    }
    if let Some(paused) = engine.ledger.active_job()? {
        bail!(
            "job {paused} is paused and incomplete; wait for authenticated ST clearance or cancel it"
        );
    }
    let mut children = Vec::with_capacity(folders.len());
    for folder in folders {
        let files = serde_json::to_string(&folder.files)
            .with_context(|| format!("serializing child folder {}", folder.name))?;
        children.push((folder.name.clone(), folder.bytes, files));
    }
    let root_text = crate::protocol::terminal_text(&engine.config.intake.display().to_string());
    let run = engine
        .ledger
        .create_root_run(&root_text, peer_uid, &children)?;
    advance(engine)?;
    let children = engine.ledger.root_children(run)?;
    children
        .first()
        .and_then(|child| child.job)
        .context("root run did not create its first child job")
}

/// Advances the active root run to the extent durable facts permit. A capacity-held child stops
/// the run; a delivered child's expanded output is deleted before the run advances; a denied or
/// waiver-resolved child is a terminal outcome and advances without delivery; a reported child
/// with a pending approval request waits.
pub fn advance(engine: &mut Engine) -> Result<()> {
    if engine.active.is_some() {
        // A worker can record its job's terminal ledger state before it finishes the open media
        // grant release and marks its control done. Nothing may start the next child until this
        // engine has reaped that worker and cleared `active`.
        return Ok(());
    }
    let Some(run) = engine.ledger.active_root_run()? else {
        return Ok(());
    };
    let children = engine.ledger.root_children(run.id)?;
    for child in children {
        match child.outcome.as_str() {
            "pending" => {
                if let Some(hold) =
                    crate::audit::gate(&engine.config, &mut engine.ledger, Some(&engine.audit))?
                        .paused()
                {
                    let _ = hold;
                    return Ok(());
                }
                return start_pending(engine, &run, &child);
            }
            "delivered" | "denied" | "refused" | "expired" | "waived_approved"
            | "waived_denied" | "failed" | "cancelled" => continue,
            "capacity_held" | "active" => {
                let Some(job) = child.job else {
                    return Ok(());
                };
                let processing = engine.ledger.processing(job)?;
                // A capacity-held child row must agree with its job. If a crash from an older
                // split commit left the job terminal or active while the row still says held,
                // reconcile from the durable job state instead of stopping the run forever.
                if child.outcome == "capacity_held" {
                    match processing {
                        Processing::CapacityHeld => return Ok(()),
                        Processing::Cancelled | Processing::Failed => {
                            let summary = engine.ledger.job(job)?.context("unknown child job")?;
                            let (outcome_text, detail) = match processing {
                                Processing::Cancelled => {
                                    ("cancelled", "cancelled by operator while capacity held")
                                }
                                _ => ("failed", summary.detail.as_str()),
                            };
                            engine.ledger.update_root_child(
                                run.id,
                                child.seq,
                                Some(job),
                                outcome_text,
                                detail,
                            )?;
                            continue;
                        }
                        _ => {
                            // The job moved on (for example Retry committed job staging before
                            // the child row flipped): normalize the child row and inspect it again
                            // as an active child below.
                            let summary = engine.ledger.job(job)?.context("unknown child job")?;
                            engine.ledger.update_root_child(
                                run.id,
                                child.seq,
                                Some(job),
                                "active",
                                &summary.detail,
                            )?;
                        }
                    }
                }
                match processing {
                    Processing::CapacityHeld => {
                        let summary = engine.ledger.job(job)?.context("unknown child job")?;
                        engine.ledger.update_root_child(
                            run.id,
                            child.seq,
                            Some(job),
                            "capacity_held",
                            &summary.detail,
                        )?;
                        return Ok(());
                    }
                    Processing::Failed => {
                        let summary = engine.ledger.job(job)?.context("unknown child job")?;
                        engine.ledger.update_root_child(
                            run.id,
                            child.seq,
                            Some(job),
                            "failed",
                            &summary.detail,
                        )?;
                        continue;
                    }
                    Processing::Cancelled => {
                        let summary = engine.ledger.job(job)?.context("unknown child job")?;
                        engine.ledger.update_root_child(
                            run.id,
                            child.seq,
                            Some(job),
                            "cancelled",
                            &summary.detail,
                        )?;
                        continue;
                    }
                    Processing::Reported => {
                        if let Some(record) = engine.ledger.latest_release(job)? {
                            if let Some(delivery) = &record.status.delivery
                                && delivery.state == portstamp::release::DeliveryState::Delivered
                            {
                                cleanup_delivered(
                                    &engine.custody,
                                    &mut engine.ledger,
                                    job,
                                    &record.request.id,
                                )?;
                                let detail = format!(
                                    "delivered under release request {}",
                                    record.request.id
                                );
                                engine.ledger.update_root_child(
                                    run.id,
                                    child.seq,
                                    Some(job),
                                    "delivered",
                                    &detail,
                                )?;
                                continue;
                            }
                            use portstamp::release::ReleaseState;
                            let terminal_release = match record.status.state {
                                ReleaseState::Denied => Some((
                                    "denied",
                                    format!(
                                        "release request {} was denied by the approver",
                                        record.request.id
                                    ),
                                )),
                                ReleaseState::Refused => Some((
                                    "refused",
                                    format!(
                                        "release request {} was refused: {}",
                                        record.request.id, record.status.detail
                                    ),
                                )),
                                ReleaseState::Expired => Some((
                                    "expired",
                                    format!(
                                        "release request {} expired before delivery",
                                        record.request.id
                                    ),
                                )),
                                _ => None,
                            };
                            if let Some((outcome, detail)) = terminal_release {
                                engine.ledger.update_root_child(
                                    run.id,
                                    child.seq,
                                    Some(job),
                                    outcome,
                                    &detail,
                                )?;
                                continue;
                            }
                        }
                        if let Some(outcome) = engine.ledger.latest_waiver_outcome(job)? {
                            use portstamp::waiver::DecisionOutcome;
                            let (outcome_text, detail) = match outcome {
                                DecisionOutcome::Approved => (
                                    "waived_approved",
                                    "resolved by an approved waiver without delivery",
                                ),
                                DecisionOutcome::Denied => (
                                    "waived_denied",
                                    "resolved by a denied waiver without delivery",
                                ),
                            };
                            engine.ledger.update_root_child(
                                run.id,
                                child.seq,
                                Some(job),
                                outcome_text,
                                detail,
                            )?;
                            continue;
                        }
                        return Ok(());
                    }
                    _ => return Ok(()),
                }
            }
            _ => return Ok(()),
        }
    }
    engine.ledger.complete_root_run(run.id)?;
    Ok(())
}

fn start_pending(
    engine: &mut Engine,
    run: &ledger::RootRun,
    child: &ledger::RootChild,
) -> Result<()> {
    ensure!(
        engine.active.is_none(),
        "a job is already active; refusing to start the next root child"
    );
    let files: Vec<SelectedFile> =
        serde_json::from_str(&child.files).context("stored child file list is invalid")?;
    let job_files: Vec<JobFile> = files
        .iter()
        .enumerate()
        .map(|(seq, file)| JobFile {
            seq,
            token: format!("root-{}", fsutil::random_hex(16)),
            name: file.name.clone(),
            bytes: file.bytes,
            sha256: String::new(),
            dev: file.dev,
            ino: file.ino,
        })
        .collect();
    let request_id = format!("req-{}", fsutil::random_hex(8));
    let capacity = intake::capacity(&engine.config, child.bytes);
    if !capacity.admits() {
        let detail = format!("capacity hold: {}", capacity.refusal());
        let job = engine.ledger.create_root_child_job(
            run.id,
            child.seq,
            &request_id,
            run.peer_uid,
            &job_files,
            Some(&detail),
        )?;
        eprintln!(
            "portstamp-jobd: root child {} ({}) held at capacity as job {job}: {detail}",
            child.seq, child.folder
        );
        return Ok(());
    }
    let job = engine.ledger.create_root_child_job(
        run.id,
        child.seq,
        &request_id,
        run.peer_uid,
        &job_files,
        None,
    )?;
    engine.custody.create_job(job)?;
    spawn_worker(engine, job)?;
    eprintln!(
        "portstamp-jobd: root child {} ({}) started as job {job}",
        child.seq, child.folder
    );
    Ok(())
}

fn spawn_worker(engine: &mut Engine, job: i64) -> Result<()> {
    ensure!(engine.active.is_none(), "a job is already active");
    let worker_custody = Custody::reopen(&engine.config)?;
    let worker_ledger = Ledger::open(&worker_custody.ledger_path(&engine.config))?;
    engine.active = Some(Worker::spawn(
        engine.config.clone(),
        worker_custody,
        worker_ledger,
        job,
        std::sync::Arc::clone(&engine.audit),
    ));
    Ok(())
}

/// Retries a capacity-held root child. The same strict formula is re-checked; insufficient space
/// updates the held reason and leaves the job held. It never skips to the next child.
pub fn retry_held(engine: &mut Engine, job: i64) -> Result<()> {
    if let Some(hold) =
        crate::audit::gate(&engine.config, &mut engine.ledger, Some(&engine.audit))?.paused()
    {
        bail!("{}", crate::audit::hold_error(hold));
    }
    let (run, seq) = engine
        .ledger
        .root_run_for_job(job)?
        .context("job is not a root-run child")?;
    ensure!(
        engine.ledger.processing(job)? == Processing::CapacityHeld,
        "job {job} is not held at a capacity boundary"
    );
    if engine.active.is_some() {
        bail!("another job is already active");
    }
    if let Some(paused) = engine.ledger.active_job()? {
        bail!("job {paused} is paused and incomplete; retry is not available now");
    }
    let child = engine
        .ledger
        .root_child(run, seq)?
        .context("unknown root child")?;
    let capacity = intake::capacity(&engine.config, child.bytes);
    if !capacity.admits() {
        let detail = format!("capacity hold: {}", capacity.refusal());
        engine
            .ledger
            .set_processing(job, Processing::CapacityHeld, &detail)?;
        engine
            .ledger
            .update_root_child(run, seq, Some(job), "capacity_held", &detail)?;
        bail!("{detail}");
    }
    engine.custody.ensure_job(job)?;
    engine.ledger.retry_root_child_job(run, seq, job)?;
    spawn_worker(engine, job)?;
    eprintln!("portstamp-jobd: root child job {job} staged after capacity retry");
    Ok(())
}

/// Retries cleanup for any delivered flat job whose cleanup row is still missing, covering a
/// crash between recording the delivery receipt and deleting the derived tree. Root children are
/// handled by `advance`, which must also mark the child outcome.
pub fn cleanup_pending_flat(engine: &mut Engine) -> Result<()> {
    for (job, request_id) in engine.ledger.delivered_flat_jobs_pending_cleanup()? {
        cleanup_delivered(&engine.custody, &mut engine.ledger, job, &request_id)?;
    }
    Ok(())
}

/// Deletes one delivered child's expanded output tree as a derived artifact before the root run
/// advances. The original files, frozen manifest, object rows (hashes and ancestry) and delivery
/// receipt stay; the deletion itself is recorded in `derived_cleanups` and surfaced in a later
/// receipt export. Idempotent: an already recorded deletion is not repeated.
pub fn cleanup_delivered(
    custody: &Custody,
    ledger: &mut Ledger,
    job: i64,
    request_id: &str,
) -> Result<()> {
    if ledger.derived_cleanup(job)?.is_some() {
        return Ok(());
    }
    let run = ledger.root_run_for_job(job)?.map(|(run, _)| run);
    let files = custody.frozen_manifest(job)?;
    let count = files.len() as u64;
    let bytes = files
        .iter()
        .fold(0u64, |sum, file| sum.saturating_add(file.bytes));
    let canonical = serde_json::to_vec(&files).context("serializing frozen manifest")?;
    let manifest_sha256 = hex(&Sha256::digest(&canonical));
    custody.clear_output(job)?;
    let cleanup = DerivedCleanup {
        job,
        run,
        request_id: request_id.to_owned(),
        files: count,
        bytes,
        manifest_sha256,
        detail: format!(
            "expanded derived output files deleted after recorded delivery receipt ({count} files, {bytes} bytes); hashes and ancestry retained"
        ),
        deleted_unix: fsutil::unix_now().max(0) as u64,
    };
    ledger.record_derived_cleanup(&cleanup)?;
    eprintln!(
        "portstamp-jobd: expanded derived tree of delivered job {job} deleted ({count} files, {bytes} bytes)"
    );
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(DIGITS[(byte >> 4) as usize] as char);
        out.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    out
}
