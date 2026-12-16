use anyhow::{Context, Result};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Instant;

use crate::custody;
use crate::delivery;
use crate::fsutil;
use crate::intake::Intake;
use crate::ledger::Ledger;
use crate::mediad as media;
use crate::options::Config;
use crate::protocol::{Coverage, Disposition, Processing};
use crate::release;
use crate::release_trust::ReleaseTrust;
use crate::scanjob::{self, Run};
use crate::state::{EffectiveConfig, JobFile, Outcome};

/// Opt-in phase timings for the development benchmark harness. Nothing is sampled or emitted
/// unless `--benchmark-timings` is set, and nothing is persisted.
pub struct Timings {
    enabled: bool,
    job: i64,
}

impl Timings {
    fn new(enabled: bool, job: i64) -> Self {
        Self { enabled, job }
    }

    /// Starts a phase clock; `None` when timings are off, so the caller costs one branch.
    pub fn start(&self) -> Option<Instant> {
        self.enabled.then(Instant::now)
    }

    /// Emits one JSON line for a completed phase. Phases that did not run are omitted, never
    /// reported as zero.
    pub fn emit(&self, phase: &'static str, since: Option<Instant>) {
        let Some(start) = since else { return };
        eprintln!(
            r#"portstamp-benchmark {{"job":{},"phase":"{phase}","elapsed_ns":{}}}"#,
            self.job,
            start.elapsed().as_nanos()
        );
    }
}

pub struct Control {
    job: i64,
    cancel: Arc<AtomicBool>,
    /// Set by the audit watch or by a cancel. Tools poll this so an in-flight scanner child or
    /// extractor stops at its next boundary; `cancel` alone keeps the operator-cancel meaning.
    stop: Arc<AtomicBool>,
    done: AtomicBool,
}

impl Control {
    pub fn new(job: i64) -> Self {
        Self {
            job,
            cancel: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(false)),
            done: AtomicBool::new(false),
        }
    }

    pub fn clone_control(&self) -> Self {
        Self {
            job: self.job,
            cancel: Arc::clone(&self.cancel),
            stop: Arc::clone(&self.stop),
            done: AtomicBool::new(false),
        }
    }

    pub fn request_cancel(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        self.stop.store(true, Ordering::SeqCst);
    }

    /// The flag tools poll. It is the combined "stop at the next boundary" signal.
    pub fn flag(&self) -> &AtomicBool {
        &self.stop
    }

    /// True for either an operator cancel or an audit pause. Callers that must distinguish the
    /// two check `cancelled()` first.
    pub fn interrupted(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    pub fn cancelled(&self) -> bool {
        self.cancel.load(Ordering::SeqCst)
    }

    fn finish(&self) {
        self.done.store(true, Ordering::SeqCst);
    }

    fn done(&self) -> bool {
        self.done.load(Ordering::SeqCst)
    }
}

pub struct Worker {
    control: Arc<Control>,
    handle: Option<JoinHandle<()>>,
}

impl Worker {
    pub fn spawn(
        config: Config,
        custody: custody::Custody,
        mut ledger: Ledger,
        job: i64,
        audit: Arc<crate::audit::Monitor>,
    ) -> Self {
        let control = Arc::new(Control::new(job));
        let worker_control = Arc::clone(&control);
        let watch_control = Arc::clone(&control);
        let watch_audit = Arc::clone(&audit);
        let finished = Arc::new(AtomicBool::new(false));
        let watch_finished = Arc::clone(&finished);
        let _watcher = std::thread::Builder::new()
            .name(format!("audit-job-{job}"))
            .spawn(move || {
                // Stop an in-flight tool when the audit watch latches or a hold is already open.
                // The coordinator records the durable hold at the next gate; this thread only
                // makes sure the current unit cannot run on under an audit gap.
                while !watch_finished.load(Ordering::SeqCst) {
                    if watch_audit.blocked() {
                        watch_control.stop.store(true, Ordering::SeqCst);
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
            })
            .expect("spawning job audit watch");
        let handle = std::thread::Builder::new()
            .name(format!("job-{job}"))
            .spawn(move || {
                let result = run_job(&config, &custody, &mut ledger, job, &worker_control, &audit);
                if let Err(e) = result {
                    let detail = format!("job failed: {e:#}");
                    // A failure under an audit hold is not a terminal job failure: keep the
                    // staged work and the hold so only an ST clearance can resume it.
                    let paused = crate::audit::gate(&config, &mut ledger, Some(&audit))
                        .ok()
                        .and_then(|gate| gate.paused().cloned());
                    if let Some(hold) = paused {
                        let _ = pause_for_hold(
                            &mut ledger,
                            job,
                            &hold,
                            "the run stopped on its failure path while the hold was open",
                        );
                    } else if ledger
                        .finish(job, &summary_outcome(Processing::Failed, &detail))
                        .is_err()
                    {
                        eprintln!("portstamp-jobd: job {job} failed and the ledger could not record it: {detail}");
                    }
                }
                // A grant is transient: work ending for any reason ends the mount. The broker
                // unmounts and re-blocks the device; an unavailable broker leaves the row open
                // for the operator or the next startup to reconcile.
                if let Err(e) = finish_open_grant(&config, &mut ledger, job, "job reached a terminal state") {
                    eprintln!("portstamp-jobd: job {job} media grant was not released at completion: {e:#}");
                }
                worker_control.finish();
                finished.store(true, Ordering::SeqCst);
            })
            .expect("spawning job worker");
        Self {
            control,
            handle: Some(handle),
        }
    }

    pub fn job(&self) -> i64 {
        self.control.job
    }

    pub fn request_cancel(&self) {
        self.control.request_cancel();
    }

    pub fn join(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

pub struct Engine {
    pub config: Config,
    pub custody: Arc<custody::Custody>,
    pub ledger: Ledger,
    pub intake: Intake,
    pub active: Option<Worker>,
    /// The process-wide audit watch. A hold stops work; recovery never resumes it by itself.
    pub audit: Arc<crate::audit::Monitor>,
    /// The pinned release approver key, if release authorization is provisioned.
    pub release_trust: Option<ReleaseTrust>,
    /// Release verifications this process is running, including resumed intents.
    pub releases: Vec<release::ReleaseWorker>,
    /// Delivery handoffs this process is running. The uploader reports its result separately.
    pub deliveries: Vec<delivery::DeliveryWorker>,
}

impl Engine {
    pub fn open(config: Config, audit: Arc<crate::audit::Monitor>) -> Result<Self> {
        let release_trust = config
            .release_trust
            .as_deref()
            .map(ReleaseTrust::load)
            .transpose()?;
        let custody = custody::Custody::open(&config)?;
        let mut ledger = Ledger::open(&custody.ledger_path(&config))?;
        // No handoff from a previous process is live. Any attempt still marked in progress is
        // an orphan; the uploader side is fenced by the closed connection and its checkpoint
        // lock, so recording the attempt failed cannot race a push.
        let abandoned = ledger.abandon_delivering(
            "delivery interrupted by a daemon restart",
            fsutil::unix_now().max(0) as u64,
        )?;
        if abandoned > 0 {
            eprintln!("portstamp-jobd: marked {abandoned} interrupted delivery attempt(s) failed");
        }
        let intake = Intake::scan(&config.intake, config.source_uid(), config.intake_mode)?;
        reconcile(&custody, &mut ledger)?;
        reconcile_device_grants(&config, &mut ledger);
        // The gate is evaluated before any worker is spawned, so a restart under an open hold
        // cannot resume staging, scanning or a publication.
        let gate = crate::audit::gate(&config, &mut ledger, Some(&audit))?;
        if let Some(hold) = gate.paused() {
            if let Some(job) = ledger.active_job()? {
                pause_for_hold(
                    &mut ledger,
                    job,
                    hold,
                    "the daemon started while the hold was open",
                )?;
            }
            eprintln!(
                "portstamp-jobd: audit hold {} is open ({}); work is stopped until authenticated ST clearance",
                hold.id, hold.reason
            );
        }
        let active = match (gate.paused(), ledger.active_job()?) {
            (None, Some(job)) => {
                let worker_custody = custody::Custody::reopen(&config)?;
                let worker_ledger = Ledger::open(&worker_custody.ledger_path(&config))?;
                Some(Worker::spawn(
                    config.clone(),
                    worker_custody,
                    worker_ledger,
                    job,
                    Arc::clone(&audit),
                ))
            }
            _ => None,
        };
        // A crash between recording an approved decision and finishing verification leaves the
        // attempt in `verifying`; resume each one now, unless the audit hold defers it. The
        // worker rechecks everything, so no partial verification is adopted.
        let verifying = ledger.release_verifying()?;
        if !verifying.is_empty() && release_trust.is_none() {
            eprintln!(
                "portstamp-jobd: {} release verification(s) are pending but no --release-trust is configured",
                verifying.len()
            );
        }
        let mut releases = Vec::new();
        if gate.paused().is_some() && !verifying.is_empty() {
            eprintln!(
                "portstamp-jobd: {} release verification(s) deferred by the open audit hold",
                verifying.len()
            );
        } else if let Some(trust) = &release_trust {
            for request_id in verifying {
                let worker_custody = custody::Custody::reopen(&config)?;
                let worker_ledger = Ledger::open(&worker_custody.ledger_path(&config))?;
                releases.push(release::ReleaseWorker::spawn(
                    config.clone(),
                    worker_custody,
                    worker_ledger,
                    request_id,
                    trust.clone(),
                    Arc::clone(&audit),
                ));
            }
        }
        let mut engine = Self {
            config,
            custody: Arc::new(custody),
            ledger,
            intake,
            active,
            audit,
            release_trust,
            releases,
            deliveries: Vec::new(),
        };
        // A durable root run may have a completed child waiting for its cleanup or a pending
        // next child. Reap/advance resumes only the gate-permitted next step; a capacity-held
        // child stays held until an operator retries it.
        engine.reap();
        Ok(engine)
    }

    pub fn start_root(
        &mut self,
        peer_uid: u32,
        folders: &[crate::intake::FolderSelection],
    ) -> Result<i64> {
        crate::root::start_run(self, peer_uid, folders)
    }

    pub fn retry_held(&mut self, job: i64) -> Result<()> {
        crate::root::retry_held(self, job)
    }

    pub fn start(
        &mut self,
        request_id: &str,
        peer_uid: u32,
        selections: &[crate::intake::Selection],
    ) -> Result<i64> {
        if let Some(hold) =
            crate::audit::gate(&self.config, &mut self.ledger, Some(&self.audit))?.paused()
        {
            return Err(crate::audit::hold_error(hold));
        }
        if self.active.is_some() {
            anyhow::bail!("a job is already active");
        }
        if let Some(paused) = self.ledger.active_job()? {
            anyhow::bail!(
                "job {paused} is paused and incomplete; wait for authenticated ST clearance or cancel it"
            );
        }
        let files: Vec<JobFile> = selections
            .iter()
            .enumerate()
            .map(|(seq, s)| JobFile {
                seq,
                token: s.token.clone(),
                name: s.name.clone(),
                bytes: s.bytes,
                sha256: String::new(),
                dev: s.dev,
                ino: s.ino,
            })
            .collect();
        let job = self.ledger.create_job(request_id, peer_uid, &files)?;
        self.custody.create_job(job)?;
        let worker_custody = custody::Custody::reopen(&self.config)?;
        let worker_ledger = Ledger::open(&worker_custody.ledger_path(&self.config))?;
        self.active = Some(Worker::spawn(
            self.config.clone(),
            worker_custody,
            worker_ledger,
            job,
            Arc::clone(&self.audit),
        ));
        Ok(job)
    }

    pub fn cancel(&mut self, job: i64) -> bool {
        if let Some(worker) = &self.active
            && worker.job() == job
        {
            worker.request_cancel();
            return true;
        }
        // A root child held at its capacity boundary has no worker. Cancelling closes the held
        // job and records it as the child's terminal outcome; the root run then advances only on
        // the next reaping pass.
        if self.ledger.processing(job).ok() == Some(Processing::CapacityHeld) {
            let outcome = summary_outcome(
                Processing::Cancelled,
                "cancelled by operator while held at the job-boundary capacity gate",
            );
            let result = match self.ledger.root_run_for_job(job) {
                Ok(Some((run, seq))) => self.ledger.finish_root_child(
                    job,
                    &outcome,
                    run,
                    seq,
                    "cancelled",
                    "cancelled by operator while capacity held",
                ),
                Ok(None) => self.ledger.finish(job, &outcome),
                Err(_) => return false,
            };
            return result.is_ok();
        }
        // A job paused at an audit hold has no live worker. Cancelling it is safe and does not
        // resume anything: the incomplete work stays recorded.
        if self.ledger.active_job().ok().flatten() == Some(job) {
            let outcome = summary_outcome(
                Processing::Cancelled,
                "cancelled by operator during an audit hold; incomplete work is retained",
            );
            return self.ledger.finish(job, &outcome).is_ok();
        }
        false
    }

    /// Restarts incomplete work after an authenticated ST clearance. Nothing here is automatic:
    /// the caller is the clearance handler, and the gate is rechecked first.
    pub fn resume_incomplete(&mut self) -> Result<usize> {
        self.reap();
        let mut resumed = 0;
        if self.active.is_none()
            && let Some(job) = self.ledger.active_job()?
        {
            match crate::audit::gate(&self.config, &mut self.ledger, Some(&self.audit))? {
                crate::audit::Gate::Paused { .. } => return Ok(0),
                crate::audit::Gate::Proceed => {
                    let worker_custody = custody::Custody::reopen(&self.config)?;
                    let worker_ledger = Ledger::open(&worker_custody.ledger_path(&self.config))?;
                    self.active = Some(Worker::spawn(
                        self.config.clone(),
                        worker_custody,
                        worker_ledger,
                        job,
                        Arc::clone(&self.audit),
                    ));
                    resumed += 1;
                }
            }
        }
        if let Some(trust) = self.release_trust.clone() {
            let running: Vec<String> = self
                .releases
                .iter()
                .filter(|worker| !worker.done())
                .map(|worker| worker.request_id().to_owned())
                .collect();
            for request_id in self.ledger.release_verifying()? {
                if running.contains(&request_id) {
                    continue;
                }
                let worker_custody = custody::Custody::reopen(&self.config)?;
                let worker_ledger = Ledger::open(&worker_custody.ledger_path(&self.config))?;
                self.releases.push(release::ReleaseWorker::spawn(
                    self.config.clone(),
                    worker_custody,
                    worker_ledger,
                    request_id,
                    trust.clone(),
                    Arc::clone(&self.audit),
                ));
            }
        }
        Ok(resumed)
    }

    /// Starts the asynchronous verification of one imported approval. The durable `verifying`
    /// intent is already committed; this only spawns the worker that will rehash custody and
    /// issue or refuse the capability.
    pub fn start_release(&mut self, request_id: &str, trust: &ReleaseTrust) -> Result<()> {
        let worker_custody = custody::Custody::reopen(&self.config)?;
        let worker_ledger = Ledger::open(&worker_custody.ledger_path(&self.config))?;
        self.releases.push(release::ReleaseWorker::spawn(
            self.config.clone(),
            worker_custody,
            worker_ledger,
            request_id.to_owned(),
            trust.clone(),
            Arc::clone(&self.audit),
        ));
        Ok(())
    }

    /// Starts the asynchronous handoff for one delivery whose durable intent is already
    /// recorded. The uploader reports its terminal result on that same connection.
    pub fn start_delivery(
        &mut self,
        request_id: &str,
        capability_id: &str,
        profile: String,
    ) -> Result<()> {
        let worker_custody = custody::Custody::reopen(&self.config)?;
        let worker_ledger = Ledger::open(&worker_custody.ledger_path(&self.config))?;
        self.deliveries.push(delivery::DeliveryWorker::spawn(
            self.config.clone(),
            worker_custody,
            worker_ledger,
            request_id.to_owned(),
            capability_id.to_owned(),
            profile,
            Arc::clone(&self.audit),
        ));
        Ok(())
    }

    /// The newest job still being processed; discovery only, never the answer to "how is the
    /// job I am tracking?". A job is looked up by its own ID through `job`.
    pub fn active(&mut self) -> Result<Option<crate::protocol::JobSummary>> {
        self.reap();
        self.ledger.active_summary()
    }

    /// One specific job, terminal or not; `None` only when the ledger has no such job.
    pub fn job(&mut self, job: i64) -> Result<Option<crate::protocol::JobSummary>> {
        self.reap();
        self.ledger.job(job)
    }

    pub fn busy(&mut self) -> bool {
        self.reap();
        self.active.is_some()
    }

    pub fn reap(&mut self) {
        if let Some(worker) = &mut self.active
            && worker.control.done()
        {
            worker.join();
            self.active = None;
        }
        self.releases.retain_mut(|worker| {
            if worker.done() {
                worker.join();
                false
            } else {
                true
            }
        });
        self.deliveries.retain_mut(|worker| {
            if worker.done() {
                worker.join();
                false
            } else {
                true
            }
        });
        if let Err(error) = crate::root::cleanup_pending_flat(self) {
            eprintln!("portstamp-jobd: delivered flat-job cleanup is pending: {error:#}");
        }
        if let Err(error) = crate::root::advance(self) {
            eprintln!("portstamp-jobd: root run advance failed: {error:#}");
        }
    }
}

/// A jobd restart fences every media read: each open grant is released through the broker before
/// any new request is served. A broker that is unavailable is reported and the row is left open
/// rather than pretending the mount ended; the operator can retry the release.
fn reconcile_device_grants(config: &Config, ledger: &mut Ledger) {
    let open = match ledger.open_device_grants() {
        Ok(open) => open,
        Err(error) => {
            eprintln!(
                "portstamp-jobd: media grants could not be read for reconciliation: {error:#}"
            );
            return;
        }
    };
    for (job, id) in open {
        let Some(grant) = ledger.device_grant(&id).ok().flatten() else {
            continue;
        };
        if let Err(error) = close_grant(
            ledger,
            &config.mediad_socket,
            &grant,
            "released at daemon start",
        ) {
            eprintln!(
                "portstamp-jobd: media grant {id} for job {job} was not reconciled: {error:#}"
            );
        }
    }
}

/// Ends the job's one open grant, if any, through the broker and records the end. This is used
/// when a job reaches a terminal state and when a restart fences previous grants.
fn finish_open_grant(config: &Config, ledger: &mut Ledger, job: i64, reason: &str) -> Result<()> {
    let Some(grant) = ledger.open_grant(job)? else {
        return Ok(());
    };
    close_grant(ledger, &config.mediad_socket, &grant, reason)
}

fn close_grant(
    ledger: &mut Ledger,
    socket: &std::path::Path,
    grant: &crate::lib_contract::device_allowlist::DeviceGrant,
    reason: &str,
) -> Result<()> {
    let client = media::Client::new(socket);
    let (ended_unix, detail) = match client.release(&grant.id)? {
        Some(ended) => (
            ended
                .ended_unix
                .unwrap_or_else(|| fsutil::unix_now().max(0) as u64),
            ended.detail,
        ),
        None => (
            fsutil::unix_now().max(0) as u64,
            format!("{reason}; the broker no longer held the grant"),
        ),
    };
    ledger.end_device_grant(
        &grant.id,
        crate::lib_contract::device_allowlist::GrantState::Released,
        &detail,
        ended_unix,
    )
}

/// Interrupted work is fenced and resumed from the ledger. The ledger row is committed before the
/// job's directories, so a crash in that window is completed here rather than left unrecoverable;
/// the worker then verifies each original once in `run_job`.
fn reconcile(custody: &custody::Custody, ledger: &mut Ledger) -> Result<()> {
    let Some(job) = ledger.active_job()? else {
        return Ok(());
    };
    custody
        .ensure_job(job)
        .with_context(|| format!("preparing interrupted job {job}"))?;
    Ok(())
}

/// A terminal outcome for a job that never reached a scan decision. It records no scanner
/// evidence, because none was captured.
fn summary_outcome(processing: Processing, detail: &str) -> Outcome {
    Outcome {
        processing,
        coverage: Coverage::Unprocessed,
        disposition: Disposition::Held,
        detail: detail.to_owned(),
        snapshot: crate::scan::Snapshot {
            engine: String::new(),
            definitions: crate::scan::DefinitionSet {
                files: Vec::new(),
                digest: String::new(),
                bytes: 0,
                oldest_unix: 0,
                signed_unix: None,
            },
            captured_unix: 0,
            settings: Vec::new(),
            backend: None,
        },
        effective: EffectiveConfig {
            max_file_bytes: 0,
            chunk_bytes: None,
            chunk_scan_budget_bytes: None,
            chunk_overlap: 0,
            max_definitions_age_secs: 0,
            worker_timeout_secs: 0,
            scan_workers: 1,
            clamscan_flags: Vec::new(),
            backend: None,
            chunk_backend: None,
            clamd_cpu_budget_secs: None,
            whole_scan_address_space_bytes: None,
            chunk_scan_address_space_bytes: None,
            extraction: crate::lib_contract::ExtractLimits::default(),
        },
        decision: "none".into(),
        reasons: vec![detail.to_owned()],
    }
}

pub fn run_job(
    config: &Config,
    custody: &custody::Custody,
    ledger: &mut Ledger,
    job: i64,
    cancel: &Control,
    audit: &crate::audit::Monitor,
) -> Result<()> {
    let timings = Timings::new(config.benchmark_timings, job);
    let staging_clock = timings.start();
    // The first gate runs before `reset_attempt`: a hold must not discard the previous attempt's
    // durable records or restage anything.
    if boundary(config, ledger, job, cancel, audit, "the staging boundary")? {
        return Ok(());
    }
    let mut files = ledger.files(job)?;
    // A published original is always checked in place and never re-read from intake, because the
    // intake is mutable. Only a job that is still staging or selected and whose original was
    // never published may stage from intake; the staging checkpoint is written only then, so a
    // crash during a resume checks again.
    let staging = ledger.processing(job)?.restages_originals();
    ledger.reset_attempt(job)?;
    if staging {
        ledger.set_processing(
            job,
            Processing::Staging,
            "staging selected originals into the quarantine spool",
        )?;
    }
    for file in files.iter_mut() {
        if boundary(config, ledger, job, cancel, audit, "staging")? {
            return Ok(());
        }
        let name = crate::protocol::terminal_text(&file.name);
        let held = |e: anyhow::Error| format!("{name}: {e:#}; held for operator review");
        let sha = match custody.check_original(job, file.seq, file.bytes, &file.sha256) {
            Ok(custody::Published::Intact(sha)) => sha,
            Ok(custody::Published::Absent) => {
                if !staging || !file.sha256.is_empty() {
                    return finish_failed(
                        ledger,
                        job,
                        &held(anyhow::anyhow!(
                            "the staged original is missing and this job may not stage it again"
                        )),
                    );
                }
                // A selection recorded before identities were persisted falls back to opening
                // the listed name; a recorded identity must still match.
                let source_uid = config.source_uid();
                let opened = if file.dev == 0 && file.ino == 0 {
                    crate::source::open_regular(&config.intake, source_uid, &file.name)
                } else {
                    crate::source::open_selected(
                        &config.intake,
                        source_uid,
                        &file.name,
                        file.dev,
                        file.ino,
                    )
                };
                let mut source = match opened {
                    Ok(source) => source,
                    Err(e) => {
                        if boundary(config, ledger, job, cancel, audit, "staging")? {
                            return Ok(());
                        }
                        return finish_failed(ledger, job, &held(e));
                    }
                };
                match custody.stage(job, file.seq, &mut source, file.bytes, cancel.flag()) {
                    Ok(sha) => sha,
                    Err(e) => {
                        // A stop during a multi-hour copy leaves only the unpublished `.partial`
                        // slot; the boundary either records the operator cancel or the audit hold
                        // and the next attempt removes that partial before copying again.
                        if boundary(config, ledger, job, cancel, audit, "staging")? {
                            return Ok(());
                        }
                        return finish_failed(ledger, job, &held(e));
                    }
                }
            }
            Err(e) => {
                if boundary(config, ledger, job, cancel, audit, "staging")? {
                    return Ok(());
                }
                return finish_failed(ledger, job, &held(e));
            }
        };
        if file.sha256 != sha {
            file.sha256 = sha;
            ledger.record_hash(job, file.seq, &file.sha256)?;
        }
    }
    if boundary(config, ledger, job, cancel, audit, "the staged checkpoint")? {
        return Ok(());
    }
    ledger.set_processing(job, Processing::Staged, "originals staged and hashed")?;
    timings.emit("staging", staging_clock);

    if boundary(
        config,
        ledger,
        job,
        cancel,
        audit,
        "the extraction boundary",
    )? {
        return Ok(());
    }
    let extraction_clock = timings.start();
    custody.clear_output(job)?;
    ledger.set_processing(
        job,
        Processing::Extracting,
        "extracting allowlisted containers into the bounded job tree",
    )?;
    // One job-wide expansion budget: every source draws from the same remaining bytes and files,
    // so several archives cannot each spend the full per-source allowance.
    let mut budget = config.limits;
    for (index, file) in files.iter().enumerate() {
        if boundary(config, ledger, job, cancel, audit, "extraction")? {
            return Ok(());
        }
        let original = custody::original_dir(config, job).join(format!("{:04}", file.seq));
        // A retry starts from an empty per-source directory, so no slot from an earlier attempt
        // can be adopted as this attempt's output.
        let output = custody::source_dir(config, job, file.seq);
        std::fs::create_dir(&output).with_context(|| format!("creating {}", output.display()))?;
        // Every source gets one slot of its own: the extractor charges each written member, so
        // without a floor a large first archive could leave a later ordinary file unclassified.
        let remaining_sources = (files.len() - index - 1) as u32;
        let allowance = budget.files.saturating_sub(remaining_sources);
        if budget.bytes == 0 || allowance == 0 {
            let extraction = crate::lib_contract::Extraction {
                kind: crate::lib_contract::ObjectKind::Container,
                objects: Vec::new(),
                issues: vec![crate::lib_contract::ExtractionIssue {
                    code: crate::lib_contract::ExtractionCode::Limit,
                    ancestry: Vec::new(),
                    detail: "job-wide expansion budget exhausted by earlier sources".into(),
                }],
            };
            ledger.record_source(job, file.seq, &extraction)?;
            continue;
        }
        // A source that cannot be expanded still leaves its original scanned; the failure is
        // recorded as an extraction issue and holds the job rather than aborting it.
        let mut per_source = budget;
        per_source.files = allowance;
        let extracted = crate::extract::extract(config, &original, &output, &per_source, cancel);
        // A stop kills the extractor at its next boundary. The partially written derived tree is
        // never published: it is cleared before the next attempt, and the source's result is not
        // recorded for this interrupted unit.
        if boundary(config, ledger, job, cancel, audit, "extraction")? {
            return Ok(());
        }
        let (extraction, used_bytes) = match extracted {
            Ok(extracted) => (extracted.extraction, extracted.bytes),
            Err(e) => (
                crate::lib_contract::Extraction {
                    kind: crate::lib_contract::ObjectKind::Container,
                    objects: Vec::new(),
                    issues: vec![crate::lib_contract::ExtractionIssue {
                        code: crate::lib_contract::ExtractionCode::Io,
                        ancestry: Vec::new(),
                        detail: format!("extraction did not run: {e:#}"),
                    }],
                },
                0,
            ),
        };
        budget.bytes -= used_bytes;
        budget.files = budget.files.saturating_sub(extraction.objects.len() as u32);
        ledger.record_source(job, file.seq, &extraction)?;
    }
    if boundary(
        config,
        ledger,
        job,
        cancel,
        audit,
        "the extraction checkpoint",
    )? {
        return Ok(());
    }
    ledger.set_processing(
        job,
        Processing::Extracted,
        "extraction complete; worker halted before sealing",
    )?;
    timings.emit("extraction", extraction_clock);

    if boundary(config, ledger, job, cancel, audit, "freezing")? {
        return Ok(());
    }
    let freeze_clock = timings.start();
    let sources = ledger.sources(job)?;
    // Freeze only after every extraction worker has exited: the extractor process is reaped
    // inside extract(), so nothing can still write into the tree being sealed.
    let frozen = custody.freeze(job, &sources)?;
    ledger.set_processing(
        job,
        Processing::Frozen,
        &format!("frozen {} derived files for inspection", frozen.files.len()),
    )?;
    timings.emit("freeze", freeze_clock);
    if boundary(config, ledger, job, cancel, audit, "the scan boundary")? {
        return Ok(());
    }

    ledger.set_processing(
        job,
        Processing::Scanning,
        "scanning originals and frozen derived files",
    )?;
    let run = Run {
        job,
        files,
        sources,
        frozen,
    };
    match scanjob::run(config, ledger, &run, cancel, audit, &timings)? {
        scanjob::ScanRun::Outcome(outcome) => {
            // Timed around the commit itself and emitted only after it returns, so the harness
            // can wait for the marker to know the terminal state is durable.
            let report_clock = timings.start();
            ledger.finish(job, &outcome)?;
            timings.emit("report_commit", report_clock);
        }
        scanjob::ScanRun::Paused { hold, detail } => {
            pause_for_hold(ledger, job, &hold, &detail)?;
        }
    }
    Ok(())
}

/// One stage or scan-unit boundary. An operator cancel keeps its existing terminal meaning; an
/// audit pause leaves the job non-terminal and resumable only after authenticated ST clearance.
fn boundary(
    config: &Config,
    ledger: &mut Ledger,
    job: i64,
    cancel: &Control,
    audit: &crate::audit::Monitor,
    phase: &str,
) -> Result<bool> {
    if cancel.cancelled() {
        finish_cancelled(ledger, job)?;
        return Ok(true);
    }
    match crate::audit::gate(config, ledger, Some(audit))? {
        crate::audit::Gate::Proceed => Ok(false),
        crate::audit::Gate::Paused { hold } => {
            pause_for_hold(ledger, job, &hold, phase)?;
            Ok(true)
        }
    }
}

/// Leaves the job non-terminal with a durable explanation. A restart sees the non-terminal state
/// and the open hold, so it cannot resume the interrupted unit by itself.
fn pause_for_hold(
    ledger: &mut Ledger,
    job: i64,
    hold: &crate::ledger::AuditHold,
    phase: &str,
) -> Result<()> {
    let current = ledger.processing(job)?;
    let detail = format!(
        "paused by audit hold {} ({}): {phase}; staged originals and completed evidence are preserved, the interrupted unit is incomplete, and work resumes only after authenticated ST clearance",
        hold.id,
        crate::protocol::terminal_text(&hold.reason)
    );
    ledger.set_processing(job, current, &detail)
}

fn finish_cancelled(ledger: &mut Ledger, job: i64) -> Result<()> {
    ledger.finish(
        job,
        &summary_outcome(
            Processing::Cancelled,
            "cancelled by operator; incomplete work is retained",
        ),
    )?;
    Ok(())
}

fn finish_failed(ledger: &mut Ledger, job: i64, detail: &str) -> Result<()> {
    ledger.finish(job, &summary_outcome(Processing::Failed, detail))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{Coverage, Disposition};
    use clap::Parser;
    use sha2::Digest;
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;

    fn config(root: &std::path::Path) -> Config {
        let options = crate::options::Options::parse_from([
            "portstamp-jobd",
            "--socket",
            root.join("jobd.sock").to_str().expect("utf-8 root"),
            "--intake",
            root.join("intake").to_str().expect("utf-8 root"),
            "--state",
            root.join("state").to_str().expect("utf-8 root"),
            "--definitions",
            root.join("definitions").to_str().expect("utf-8 root"),
        ]);
        let config = options.validate().expect("valid test configuration");
        std::fs::create_dir_all(&config.state).expect("state directory");
        std::fs::set_permissions(&config.state, std::fs::Permissions::from_mode(0o700))
            .expect("private state");
        std::fs::create_dir_all(&config.intake).expect("intake directory");
        config
    }

    fn config_with_audit(root: &std::path::Path, health: &std::path::Path) -> Config {
        let options = crate::options::Options::parse_from([
            "portstamp-jobd",
            "--socket",
            root.join("jobd.sock").to_str().expect("utf-8 root"),
            "--intake",
            root.join("intake").to_str().expect("utf-8 root"),
            "--state",
            root.join("state").to_str().expect("utf-8 root"),
            "--definitions",
            root.join("definitions").to_str().expect("utf-8 root"),
            "--audit-health",
            health.to_str().expect("utf-8 health"),
        ]);
        let config = options.validate().expect("valid audit test configuration");
        std::fs::create_dir_all(&config.state).expect("state directory");
        std::fs::set_permissions(&config.state, std::fs::Permissions::from_mode(0o700))
            .expect("private state");
        std::fs::create_dir_all(&config.intake).expect("intake directory");
        config
    }

    fn write_health(path: &std::path::Path, state: &str, checked: u64, record: u64) {
        let health = serde_json::json!({
            "schema": portstamp::audit::HEALTH_FORMAT,
            "boot_id": crate::audit::current_boot_id().expect("kernel boot id"),
            "state": state,
            "reason": if state == "ok" { "" } else { "test publisher state" },
            "checked_unix": checked,
            "free_bytes": 1024,
            "log_bytes": 2048,
            "last_record_unix": record,
        });
        std::fs::write(path, serde_json::to_vec(&health).expect("health json"))
            .expect("writing health");
    }

    #[test]
    fn an_audit_hold_pauses_before_staging_and_recovery_does_not_resume() {
        let root = tempfile::tempdir().expect("temporary root");
        let health = root.path().join("health.json");
        let config = config_with_audit(root.path(), &health);
        let custody = custody::Custody::open(&config).expect("opening custody");
        let mut ledger = Ledger::open(&custody.ledger_path(&config)).expect("opening ledger");
        let job = ledger
            .create_job("req", 1000, &[file(0, 4)])
            .expect("creating job");
        custody.create_job(job).expect("job directories");
        publish(&custody, job, b"data");
        let now = crate::fsutil::unix_now().max(0) as u64;
        write_health(&health, "critical", now, now.saturating_sub(2));
        let audit = crate::audit::Monitor::new(&config);
        run_job(
            &config,
            &custody,
            &mut ledger,
            job,
            &Control::new(job),
            &audit,
        )
        .expect("paused run");
        let status = ledger.job(job).expect("job").expect("exists");
        assert!(!status.processing.terminal(), "{status:?}");
        assert_eq!(status.processing, Processing::Staging, "{status:?}");
        assert!(status.detail.contains("audit hold"), "{status:?}");
        let hold = ledger
            .open_audit_hold()
            .expect("hold read")
            .expect("hold recorded");
        // The published original is untouched by the pause.
        assert_eq!(stored(&custody, job), digest(b"data"));
        // The publisher recovers, and the probe reports a post-hold record. The open hold still
        // prevents the next run from doing any work: only an ST clearance may resume it.
        write_health(&health, "ok", now + 1, hold.detected_unix + 1);
        run_job(
            &config,
            &custody,
            &mut ledger,
            job,
            &Control::new(job),
            &audit,
        )
        .expect("still paused");
        let status = ledger.job(job).expect("job").expect("exists");
        assert!(!status.processing.terminal(), "{status:?}");
        assert!(status.detail.contains("audit hold"), "{status:?}");
    }

    fn file(seq: usize, bytes: u64) -> JobFile {
        JobFile {
            seq,
            token: format!("t{seq}"),
            name: "f0".into(),
            bytes,
            sha256: String::new(),
            dev: 1,
            ino: 1,
        }
    }

    fn digest(bytes: &[u8]) -> String {
        hex::encode(sha2::Sha256::digest(bytes))
    }

    fn held(job: i64, ledger: &Ledger) -> crate::protocol::JobSummary {
        let status = ledger.job(job).expect("job").expect("exists");
        assert_eq!(status.processing, Processing::Failed, "{status:?}");
        assert_eq!(status.disposition, Disposition::Held);
        assert_eq!(status.coverage, Coverage::Unprocessed);
        status
    }

    fn publish(custody: &custody::Custody, job: i64, bytes: &[u8]) {
        let dirs = custody.job(job).expect("job directories");
        let mut file = fsutil::create_file_at(&dirs.original, "0000").expect("creating original");
        file.write_all(bytes).expect("writing original");
        file.sync_all().expect("syncing original");
    }

    fn stored(custody: &custody::Custody, job: i64) -> String {
        let dirs = custody.job(job).expect("job directories");
        let mut handle = fsutil::open_regular_at(&dirs.original, "0000").expect("stored original");
        fsutil::hash_reader(&mut handle).expect("hashing stored original")
    }

    fn setup(root: &std::path::Path) -> (Config, custody::Custody, Ledger, i64) {
        let config = config(root);
        let custody = custody::Custody::open(&config).expect("opening custody");
        let mut ledger = Ledger::open(&custody.ledger_path(&config)).expect("opening ledger");
        let job = ledger
            .create_job("req", 1000, &[file(0, 4)])
            .expect("creating job");
        custody.create_job(job).expect("job directories");
        (config, custody, ledger, job)
    }

    #[test]
    fn recorded_original_that_changed_is_held_without_restaging() {
        let root = tempfile::tempdir().expect("temporary root");
        let (config, custody, mut ledger, job) = setup(root.path());
        ledger
            .record_hash(job, 0, &digest(b"data"))
            .expect("recording digest");
        ledger
            .set_processing(job, Processing::Staged, "staged")
            .expect("staged");
        ledger
            .set_processing(job, Processing::Extracting, "extracting")
            .expect("extracting");
        publish(&custody, job, b"DATA");
        // A matching source still sits in the intake; it must never replace the recorded original.
        std::fs::write(config.intake.join("f0"), b"data").expect("intake source");
        run_job(
            &config,
            &custody,
            &mut ledger,
            job,
            &Control::new(job),
            &crate::audit::Monitor::new(&config),
        )
        .expect("run");
        let status = held(job, &ledger);
        assert!(status.detail.contains("recorded digest"), "{status:?}");
        assert_eq!(stored(&custody, job), digest(b"DATA"));
    }

    #[test]
    fn recorded_original_that_is_missing_is_held_without_rereading_intake() {
        let root = tempfile::tempdir().expect("temporary root");
        let (config, custody, mut ledger, job) = setup(root.path());
        ledger
            .record_hash(job, 0, &digest(b"data"))
            .expect("recording digest");
        ledger
            .set_processing(job, Processing::Staged, "staged")
            .expect("staged");
        std::fs::write(config.intake.join("f0"), b"data").expect("intake source");
        run_job(
            &config,
            &custody,
            &mut ledger,
            job,
            &Control::new(job),
            &crate::audit::Monitor::new(&config),
        )
        .expect("run");
        let status = held(job, &ledger);
        assert!(status.detail.contains("missing"), "{status:?}");
        assert!(custody.job(job).is_ok());
        assert!(
            fsutil::open_regular_at(&custody.job(job).expect("dirs").original, "0000").is_err()
        );
    }

    #[test]
    fn staging_resume_adopts_published_original_and_stages_only_the_missing_one() {
        let root = tempfile::tempdir().expect("temporary root");
        let config = config(root.path());
        let custody = custody::Custody::open(&config).expect("opening custody");
        let mut ledger = Ledger::open(&custody.ledger_path(&config)).expect("opening ledger");
        let input = config.intake.join("second");
        std::fs::write(&input, b"next").expect("intake source");
        let meta = input.metadata().expect("source identity");
        let second = JobFile {
            name: "second".into(),
            dev: meta.dev(),
            ino: meta.ino(),
            ..file(1, 4)
        };
        let third = JobFile {
            name: "missing".into(),
            ..file(2, 4)
        };
        let job = ledger
            .create_job("req", 1000, &[file(0, 4), second, third])
            .expect("creating job");
        custody.create_job(job).expect("job directories");
        publish(&custody, job, b"data");

        run_job(
            &config,
            &custody,
            &mut ledger,
            job,
            &Control::new(job),
            &crate::audit::Monitor::new(&config),
        )
        .expect("run");
        assert!(held(job, &ledger).detail.starts_with("missing:"));
        let files = ledger.files(job).expect("files");
        assert_eq!(files[0].sha256, digest(b"data"));
        assert_eq!(files[1].sha256, digest(b"next"));
        assert_eq!(stored(&custody, job), files[0].sha256);
        let dirs = custody.job(job).expect("job directories");
        let mut second = fsutil::open_regular_at(&dirs.original, "0001").expect("staged second");
        assert_eq!(
            fsutil::hash_reader(&mut second).expect("digest"),
            files[1].sha256
        );
    }

    #[test]
    fn staging_with_a_recorded_digest_never_reads_intake() {
        let root = tempfile::tempdir().expect("temporary root");
        let (config, custody, mut ledger, job) = setup(root.path());
        ledger
            .record_hash(job, 0, &digest(b"data"))
            .expect("recording digest");
        std::fs::write(config.intake.join("f0"), b"data").expect("intake source");
        run_job(
            &config,
            &custody,
            &mut ledger,
            job,
            &Control::new(job),
            &crate::audit::Monitor::new(&config),
        )
        .expect("run");
        let status = held(job, &ledger);
        assert!(status.detail.contains("may not stage"), "{status:?}");
        assert!(
            fsutil::open_regular_at(&custody.job(job).expect("dirs").original, "0000").is_err()
        );
    }

    #[test]
    fn extraction_without_a_published_original_never_restages() {
        let root = tempfile::tempdir().expect("temporary root");
        let (config, custody, mut ledger, job) = setup(root.path());
        ledger
            .set_processing(job, Processing::Staged, "staged")
            .expect("staged");
        ledger
            .set_processing(job, Processing::Extracting, "extracting")
            .expect("extracting");
        std::fs::write(config.intake.join("f0"), b"data").expect("intake source");
        run_job(
            &config,
            &custody,
            &mut ledger,
            job,
            &Control::new(job),
            &crate::audit::Monitor::new(&config),
        )
        .expect("run");
        let status = held(job, &ledger);
        assert!(status.detail.contains("may not stage"), "{status:?}");
        assert!(
            fsutil::open_regular_at(&custody.job(job).expect("dirs").original, "0000").is_err()
        );
    }

    #[test]
    fn published_original_of_the_wrong_size_is_held_while_staging() {
        let root = tempfile::tempdir().expect("temporary root");
        let (config, custody, mut ledger, job) = setup(root.path());
        publish(&custody, job, b"data!");
        std::fs::write(config.intake.join("f0"), b"data").expect("intake source");
        run_job(
            &config,
            &custody,
            &mut ledger,
            job,
            &Control::new(job),
            &crate::audit::Monitor::new(&config),
        )
        .expect("run");
        let status = held(job, &ledger);
        assert!(status.detail.contains("selected size"), "{status:?}");
        assert_eq!(stored(&custody, job), digest(b"data!"));
    }

    #[test]
    fn crash_between_ledger_row_and_directories_is_completed_on_resume() {
        let root = tempfile::tempdir().expect("temporary root");
        let config = config(root.path());
        let custody = custody::Custody::open(&config).expect("opening custody");
        let mut ledger = Ledger::open(&custody.ledger_path(&config)).expect("opening ledger");
        let job = ledger
            .create_job("req", 1000, &[file(0, 4)])
            .expect("creating job");
        assert!(custody.job(job).is_err());
        reconcile(&custody, &mut ledger).expect("completing interrupted creation");
        assert!(custody.job(job).is_ok());
        reconcile(&custody, &mut ledger).expect("second resume");
        assert_eq!(
            ledger.processing(job).expect("processing"),
            Processing::Staging
        );
        // Nothing was ever staged and the source is gone, so the job holds rather than inventing
        // an original or leaving the daemon unable to start.
        run_job(
            &config,
            &custody,
            &mut ledger,
            job,
            &Control::new(job),
            &crate::audit::Monitor::new(&config),
        )
        .expect("run");
        held(job, &ledger);
    }
}
