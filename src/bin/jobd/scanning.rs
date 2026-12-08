use anyhow::{Context, Result, bail};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::fsutil;
use crate::lib_contract::ObjectKind;
use crate::options::Config;
use crate::scan::{self, ScanConfig, ScanEvidence, Snapshot};

const CANCEL_POLL: Duration = Duration::from_millis(100);
const MAX_DEFINITION_BYTES: u64 = 512 * 1024 * 1024;
const COPY_BUFFER: usize = 1024 * 1024;

/// One definitions snapshot per job. The definitions are copied into a job-owned directory
/// under the state root before the snapshot is captured, so every inspection in the job reads
/// the same bytes with their original timestamps and no live definitions mount is involved.
/// The copy is removed when the job's scan ends; the snapshot and its digests outlive it in the
/// ledger.
pub struct Scanner {
    /// The immutable part every worker inspects under. Cloned by reference into each worker
    /// thread, so no worker can change what another one sees.
    pub shared: Arc<ScannerShared>,
    pub snapshot: Snapshot,
    pub expired: bool,
    _definitions: tempfile::TempDir,
}

pub struct ScannerShared {
    pub config: ScanConfig,
    pub snapshot: Snapshot,
    /// Drop the daemons before their scratch directory.
    clamd: Option<Arc<crate::clamd::Shared>>,
    /// The job's chunk daemon, started before the first oversized range and then reused for
    /// every range of every oversized leaf in the job.
    chunk_clamd: Option<Arc<crate::clamd::Shared>>,
    /// Root for per-inspection scratch. Every inspection creates its own private directory, so
    /// concurrent workers never share a chunk file or a buffer.
    scratch: tempfile::TempDir,
    timings: Option<scan::ScanTimings>,
}

impl Scanner {
    /// Starts the whole-file daemon. Called by the coordinator before dispatch when the job has
    /// an intact inspection to run; a startup failure stays cached for the workers to report as
    /// incomplete inspection evidence. The chunk daemon is started by `prepare_chunks`.
    pub fn prepare_clamd(&self, cancel: &AtomicBool) {
        if let Some(clamd) = &self.shared.clamd {
            clamd.prepare(cancel);
        }
    }

    /// Starts the job's chunk daemon before the first oversized range. One daemon answers every
    /// range of every oversized leaf in the job; a failure stays cached for each range.
    pub fn prepare_chunks(&self, cancel: &AtomicBool) {
        if let Some(clamd) = &self.shared.chunk_clamd {
            clamd.prepare(cancel);
        }
    }

    pub fn open(config: &Config) -> Result<Self> {
        let active = config
            .definitions_managed
            .then(|| portstamp::definitions::active(&config.definitions))
            .transpose()?;
        let database;
        let source = if let Some(active) = &active {
            database = active.database_path(&config.definitions);
            &database
        } else {
            &config.definitions
        };
        let definitions = tempfile::Builder::new()
            .prefix("portstamp-definitions-")
            .tempdir_in(&config.state)
            .context("creating job definitions directory")?;
        copy_definitions(source, definitions.path())?;
        let mut scan_config = config.scan_config();
        scan_config.definitions = definitions.path().to_owned();
        // Job scratch: one private directory per inspection, holding at most one chunk file,
        // and one session directory for each daemon the job starts.
        let scratch = tempfile::Builder::new()
            .prefix("portstamp-scan-")
            .tempdir_in(&config.state)
            .context("creating scan scratch")?;
        scan_config.scratch = Some(scratch.path().to_owned());
        let mut snapshot = scan::snapshot(&scan_config, definitions.path())
            .context("capturing definitions snapshot")?;
        if let Some(active) = active {
            let files = &snapshot.definitions.files;
            let manifest = active.manifest;
            if files.len() != manifest.files.len()
                || files.iter().any(|file| {
                    manifest.files.get(&file.name).is_none_or(|entry| {
                        entry.bytes != file.bytes || entry.sha256 != file.sha256
                    })
                })
            {
                bail!("active definitions differ from the imported manifest");
            }
            snapshot.definitions.signed_unix = Some(manifest.published_unix);
        }
        let expired = scan::expired(&scan_config, &snapshot);
        // The daemons' own copy of the configuration never holds a daemon handle, so the
        // scanner owns exactly one reference to each session.
        let mut daemon_config = scan_config.clone();
        daemon_config.whole_file = None;
        daemon_config.chunks = None;
        // The whole-file daemon is sized to the job's concurrent inspections; the chunk daemon
        // answers one range at a time, because oversized leaves are chunked serially.
        let (clamd, chunk_clamd) = match &scan_config.clamd {
            Some(clamd) => {
                let whole = Arc::new(crate::clamd::Shared::new(
                    clamd.clone(),
                    daemon_config.clone(),
                    snapshot.clone(),
                    config.scan_workers,
                    scratch.path().to_owned(),
                ));
                let chunked = Arc::new(crate::clamd::Shared::chunked(
                    clamd.clone(),
                    daemon_config,
                    snapshot.clone(),
                    scratch.path().to_owned(),
                ));
                scan_config.whole_file = Some(whole.clone());
                scan_config.chunks = Some(chunked.clone());
                (Some(whole), Some(chunked))
            }
            None => (None, None),
        };
        Ok(Self {
            shared: Arc::new(ScannerShared {
                config: scan_config,
                snapshot: snapshot.clone(),
                clamd,
                chunk_clamd,
                scratch,
                timings: config.benchmark_timings.then(scan::ScanTimings::default),
            }),
            snapshot,
            expired,
            _definitions: definitions,
        })
    }

    pub fn describe(&self, scan_workers: u32) -> String {
        self.shared.describe(scan_workers)
    }

    pub fn emit_scan_timings(&self, job: i64) {
        if let Some(timings) = &self.shared.timings {
            let row = serde_json::json!({"job": job, "scan_timings": &*timings.buckets()});
            eprintln!("portstamp-scan-timings {row}");
        }
    }

    /// Re-checks freshness when the decision is taken, after the scan. A snapshot that expired
    /// during the scan cannot support an eligible result.
    pub fn decision(&self) -> (String, Vec<String>) {
        if self.expired || scan::expired(&self.shared.config, &self.shared.snapshot) {
            (
                "expired".into(),
                vec!["definitions timestamp is outside the configured freshness window".into()],
            )
        } else {
            ("fresh".into(), Vec::new())
        }
    }
}

impl ScannerShared {
    /// Inspects one frozen object under the captured snapshot. Safe to call from several worker
    /// threads at once: the snapshot is read-only and each inspection gets its own scratch.
    pub fn inspect(
        &self,
        path: &Path,
        kind: ObjectKind,
        cancel: &crate::worker::Control,
    ) -> Result<ScanEvidence> {
        let flag = Arc::new(AtomicBool::new(cancel.interrupted()));
        let watcher = {
            let flag = Arc::clone(&flag);
            let control = cancel.clone_control();
            std::thread::spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    if control.interrupted() {
                        flag.store(true, Ordering::Relaxed);
                        break;
                    }
                    std::thread::sleep(CANCEL_POLL);
                }
            })
        };
        let result = scan::inspect(
            &self.config,
            &self.snapshot,
            path,
            kind,
            self.scratch.path(),
            &flag,
            self.timings.as_ref(),
        );
        flag.store(true, Ordering::Relaxed);
        let join_started = self
            .timings
            .as_ref()
            .map(|timings| (timings, std::time::Instant::now()));
        let _ = watcher.join();
        if let Some((timings, started)) = join_started {
            timings.record_cancellation_join(started);
        }
        result
    }

    pub fn describe(&self, scan_workers: u32) -> String {
        format!(
            "engine {}, whole-file backend {}, chunk backend {}, definitions {} ({} files, captured {}), max_file_bytes {}, chunk_bytes {}, chunk_overlap {}, definitions_age_limit_secs {}, scan_workers {} (oversized leaves chunked serially through the chunk backend, one range at a time)",
            self.snapshot.engine,
            self.snapshot.backend(),
            crate::chunk_backend(&self.snapshot),
            self.snapshot.definitions.digest,
            self.snapshot.definitions.files.len(),
            self.snapshot.captured_unix,
            self.config.max_file_bytes,
            self.config.chunk_bytes,
            self.config.chunk_overlap,
            self.config.max_definitions_age.as_secs(),
            scan_workers,
        )
    }
}

/// Copies the definitions tree into `to` without following links, preserving each file's
/// modification time so freshness is read from the captured bytes rather than from the copy.
/// The destination is empty and private, and the copy is sized against a fixed ceiling.
fn copy_definitions(from: &Path, to: &Path) -> Result<()> {
    let root = fsutil::open_dir_nofollow(from)?;
    let mut total = 0u64;
    copy_dir(&root, from, to, &mut total)
}

fn copy_dir(dir: &std::os::fd::OwnedFd, from: &Path, to: &Path, total: &mut u64) -> Result<()> {
    let mut names = fsutil::dir_entries(dir)?;
    names.sort();
    for name in names {
        let source = from.join(&name);
        let target = to.join(&name);
        let meta = fs::symlink_metadata(&source)
            .with_context(|| format!("reading {}", source.display()))?;
        if meta.file_type().is_dir() {
            let child = fsutil::open_at(dir, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
            if !fsutil::is_directory(&child)? {
                bail!(
                    "definitions entry {} changed while copying",
                    source.display()
                );
            }
            fs::create_dir(&target).with_context(|| format!("creating {}", target.display()))?;
            fs::set_permissions(&target, fs::Permissions::from_mode(0o700))?;
            copy_dir(&child, &source, &target, total)?;
            continue;
        }
        if !meta.file_type().is_file() {
            bail!(
                "definitions contain a non-regular entry: {}",
                source.display()
            );
        }
        *total = total
            .checked_add(meta.len())
            .context("definitions size overflow")?;
        if *total > MAX_DEFINITION_BYTES {
            bail!("definitions exceed {MAX_DEFINITION_BYTES} bytes");
        }
        let mut input = File::from(fsutil::open_at(
            dir,
            &name,
            libc::O_RDONLY | libc::O_NONBLOCK,
            0,
        )?);
        let mut output = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&target)
            .with_context(|| format!("creating {}", target.display()))?;
        let mut buffer = vec![0u8; COPY_BUFFER];
        let mut copied = 0u64;
        loop {
            let read = input.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            copied += read as u64;
            if copied > meta.len() {
                bail!(
                    "definitions entry {} changed while copying",
                    source.display()
                );
            }
            output.write_all(&buffer[..read])?;
        }
        if copied != meta.len() {
            bail!(
                "definitions entry {} changed while copying",
                source.display()
            );
        }
        output.sync_all()?;
        drop(output);
        // The engine reads freshness from the captured timestamps, so the copy keeps them.
        let times = std::fs::FileTimes::new()
            .set_accessed(std::time::UNIX_EPOCH + Duration::from_secs(meta.atime().max(0) as u64))
            .set_modified(std::time::UNIX_EPOCH + Duration::from_secs(meta.mtime().max(0) as u64));
        File::options()
            .write(true)
            .open(&target)?
            .set_times(times)?;
    }
    Ok(())
}
