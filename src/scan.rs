//! Process isolation and ClamAV invocation shared by jobd and the workers.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::ObjectKind;
use crate::protocol::Coverage;
use portstamp::ENGINE_VERSION;

pub(crate) const BWRAP: &str = "/usr/bin/bwrap";
const TOOL: &str = "/tool";
const RUNTIME_LIB: &str = "/libs";
const SANDBOX_TMP: &str = "/tmp";
const SANDBOX_PROC: &str = "/proc";
const SANDBOX_DEV: &str = "/dev";
const SANDBOX_CERTS: &str = "/certs";
const SANDBOX_DB: &str = "/db";
const SANDBOX_INPUT: &str = "/input";
const DEBUG_PREFIX: &str = "LibClamAV debug: ";
const JSON_MAGIC: &str = "CLAMJSONv0";
const MAX_DEBUG_BYTES: usize = 64 * 1024 * 1024;
const MAX_DEFINITION_ENTRIES: usize = 4096;
pub(crate) const MAX_SCAN_FILES: u64 = 1024;
pub(crate) const MAX_SCAN_RECURSION: u64 = 4;
/// Address space reserved in the limit for the runtime and loaded definitions, before scan mappings.
const BASE_ADDRESS_SPACE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
pub(crate) const MAX_SCAN_CPU_SECS: u64 = 600;
const MAX_SCAN_FD_BYTES: u64 = 256 * 1024 * 1024;
pub(crate) const MAX_SCAN_OPEN_FILES: u64 = 256;
const BUFFER: usize = 1024 * 1024;
pub(crate) const LIMIT_ALERT: &str = "Heuristics.Limits.Exceeded.";
pub(crate) const PCRE_SIZE_LIMIT: &str = "PCRE max filesize";
const FLAGS: [&str; 16] = [
    "--gen-json=yes",
    "--leave-temps=no",
    "--debug",
    "--alert-exceeds-max=yes",
    "--alert-encrypted=yes",
    "--alert-encrypted-archive=yes",
    "--alert-encrypted-doc=yes",
    "--alert-macros=yes",
    "--alert-broken=yes",
    "--alert-broken-media=no",
    "--bytecode=no",
    "--detect-pua=no",
    "--recursive=no",
    "--follow-file-symlinks=0",
    "--follow-dir-symlinks=0",
    "--cross-fs=no",
];
const OPTIONS: [&str; 9] = [
    "--max-filesize",
    "--max-scansize",
    "--max-files",
    "--max-recursion",
    "--max-scantime",
    "--scan-archive",
    "--gen-json",
    "--leave-temps",
    "--debug",
];
const HEADER: &[u8] = b"ClamAV-VDB:";
const HEADER_LEN: usize = 512;
/// The engine binary that produced a whole-file inspection when the job has no daemon.
const BACKEND_CLAMSCAN: &str = "clamscan";
/// The engine that produced a chunked range when the job has no chunk daemon. A job with one
/// records the daemon's backend instead.
pub(crate) const BACKEND_CLAMSCAN_CHUNKED: &str = "clamscan_chunked";
pub(crate) const METHOD_WHOLE_FILE: &str = "whole_file";
pub(crate) const METHOD_CHUNKED: &str = "chunked";
pub(crate) const CHUNK_CAVEATS: [&str; 2] = [
    "overlap covers only some signatures that span chunk boundaries",
    "chunk scans do not inspect the original's structure or whole-file hash",
];

#[derive(Clone)]
pub struct ScanConfig {
    pub clamscan: PathBuf,
    pub definitions: PathBuf,
    pub lib_dir: Option<PathBuf>,
    /// Inclusive whole-file cutoff: objects at or below this size are scanned intact.
    pub max_file_bytes: u64,
    /// Size of each chunk for a leaf above `max_file_bytes`; never larger than the cutoff.
    pub chunk_bytes: u64,
    pub chunk_overlap: u64,
    pub max_definitions_age: Duration,
    pub timeout: Duration,
    /// The pinned clamd this job may connect to, when the operator opted in. Whole-file
    /// inspections then run through the job's clamd over a private Unix socket, and chunked
    /// ranges through the job's chunk clamd. Ranges are always separate files cut from the
    /// original, never a stream, so a detection on one range is recorded with its offset.
    pub clamd: Option<PathBuf>,
    /// The daemon's own size limit, never above `max_file_bytes`.
    pub clamd_scan_limit: u64,
    /// The backend that answers whole-file inspections when the operator opted into clamd. The
    /// job owns it for the whole scan; without it `clamscan` is invoked by `inspect`.
    pub whole_file: Option<std::sync::Arc<dyn WholeFile>>,
    /// The backend that answers chunked ranges when the operator opted into clamd. The job owns
    /// one for the whole scan, so every range of every oversized leaf in the job is inspected
    /// through the same daemon; without it each range is scanned by `clamscan`.
    pub chunks: Option<std::sync::Arc<dyn Chunks>>,
    /// Private root for per-inspection scratch. Each clamd session lives in a directory of its
    /// own here; `clamscan` inspections need no root and ignore it.
    pub scratch: Option<PathBuf>,
    /// The state root the objects being inspected live under. A clamd session mounts it
    /// read-only and is given paths relative to it.
    pub state_root: PathBuf,
}

/// A backend that inspects one whole object under the captured snapshot. Implemented by the
/// job's shared clamd daemon; `clamscan` is invoked directly by `inspect`.
pub trait WholeFile: Send + Sync {
    fn inspect(&self, input: &Path, kind: ObjectKind, cancel: &AtomicBool) -> Result<ScanRun>;
}

/// A backend that inspects one chunked range of an oversized leaf. Implemented by the job's
/// chunk clamd daemon; `clamscan` is invoked directly by `run_scan` when the job has none.
pub trait Chunks: Send + Sync {
    /// Inspects the bytes of `input` as the range at `offset` with `length` bytes of the
    /// original, and returns the run with that range recorded on its object.
    fn inspect_chunk(
        &self,
        input: &Path,
        offset: u64,
        length: u64,
        cancel: &AtomicBool,
    ) -> Result<ScanRun>;
}

/// Whole-file reporting boundary, independent of the configured size limit.
const SMALL_WHOLE_BYTES: u64 = 1024 * 1024;

/// Opt-in aggregates shared by the scan workers, read after they finish.
#[derive(Default)]
pub(crate) struct ScanTimings(Mutex<ScanTimingBuckets>);

#[derive(Default, Serialize)]
pub(crate) struct ScanTimingBuckets {
    whole_small: TimingBucket,
    whole_large: TimingBucket,
    chunk_ranges: TimingBucket,
    cancellation_join_elapsed_ns: u64,
}

#[derive(Default, Serialize)]
struct TimingBucket {
    count: u64,
    bytes: u64,
    total_elapsed_ns: u64,
    max_elapsed_ns: u64,
}

impl ScanTimings {
    fn record(&self, chunk: bool, bytes: u64, started: Instant) {
        let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let mut buckets = self.buckets();
        let bucket = if chunk {
            &mut buckets.chunk_ranges
        } else if bytes < SMALL_WHOLE_BYTES {
            &mut buckets.whole_small
        } else {
            &mut buckets.whole_large
        };
        bucket.count += 1;
        bucket.bytes += bytes;
        bucket.total_elapsed_ns = bucket.total_elapsed_ns.saturating_add(elapsed);
        bucket.max_elapsed_ns = bucket.max_elapsed_ns.max(elapsed);
    }

    pub(crate) fn record_cancellation_join(&self, started: Instant) {
        let elapsed = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        let mut buckets = self.buckets();
        buckets.cancellation_join_elapsed_ns =
            buckets.cancellation_join_elapsed_ns.saturating_add(elapsed);
    }

    pub(crate) fn buckets(&self) -> std::sync::MutexGuard<'_, ScanTimingBuckets> {
        self.0.lock().expect("scan timing lock")
    }
}

pub struct Mount<'a> {
    pub source: &'a Path,
    pub target: &'a str,
    pub writable: bool,
}

pub struct ProcessOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub engine: String,
    pub definitions: DefinitionSet,
    pub captured_unix: u64,
    pub settings: Vec<String>,
    /// The captured whole-file backend. Absent in snapshots written before clamd support: those
    /// jobs inspected every object with `clamscan`.
    #[serde(default)]
    pub backend: Option<String>,
}

impl Snapshot {
    pub fn backend(&self) -> &str {
        self.backend.as_deref().unwrap_or(BACKEND_CLAMSCAN)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DefinitionSet {
    pub files: Vec<DefinitionFile>,
    pub digest: String,
    pub bytes: u64,
    pub oldest_unix: u64,
    pub signed_unix: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DefinitionFile {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanEvidence {
    pub coverage: Coverage,
    pub detection: bool,
    pub detail: String,
    pub engine: String,
    pub definitions_digest: String,
    pub definitions_age_secs: u64,
    pub scope: Scope,
    pub objects: Vec<ScannedObject>,
    pub chunks: Vec<ChunkEvidence>,
    pub gaps: Vec<String>,
    /// The whole-file backend that produced `objects`, when one ran. Absent in evidence written
    /// before backends were recorded; such evidence came from `clamscan`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Leaf,
    ContainerOriginal,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScannedObject {
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
    pub file_type: Option<String>,
    pub contained: u32,
    pub outcome: Outcome,
    pub findings: Vec<String>,
    /// How this object was inspected: `whole_file` through the engine named on the evidence, or
    /// `chunked` through `clamscan` ranges. Absent in evidence written before it was recorded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Clean,
    Empty,
    Detection,
    Limit,
    Encrypted,
    Error,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ChunkEvidence {
    pub offset: u64,
    pub length: u64,
    pub sha256: String,
    pub outcome: Outcome,
    pub findings: Vec<String>,
}

/// Captures engine identity and the definition set. `db` is jobd's immutable copy of the
/// definitions, so freshness is read from its preserved timestamps rather than from the moment
/// this call ran.
pub fn snapshot(config: &ScanConfig, db: &Path) -> Result<Snapshot> {
    let cancel = AtomicBool::new(false);
    let run = |arg: &str| -> Result<ProcessOutput> {
        let out = isolated(
            &config.clamscan,
            config.lib_dir.as_deref(),
            &[OsStr::new(arg)],
            &[],
            config.timeout,
            &cancel,
            OutputBounds::even(1 << 20),
            SandboxLimits::default(),
        )
        .context("starting clamscan under bubblewrap")?;
        if out.status.code() != Some(0) {
            bail!("clamscan {arg} failed: {}", describe(&out));
        }
        Ok(out)
    };
    let version = run("--version")?;
    let help = run("--help")?;
    let version = String::from_utf8_lossy(&version.stdout);
    let engine = version
        .split_whitespace()
        .last()
        .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
        .ok_or_else(|| anyhow!("unrecognised clamscan version output"))?
        .to_string();
    if engine != ENGINE_VERSION {
        bail!("clamscan engine {engine} is not the pinned {ENGINE_VERSION}");
    }
    let settings = Settings::capture(&String::from_utf8_lossy(&help.stdout))?;
    let backend = match &config.clamd {
        Some(clamd) => {
            let version =
                crate::clamd::version(clamd, config.lib_dir.as_deref(), config.timeout, &cancel)?;
            if version != engine {
                bail!("clamd reports engine {version}, clamscan reports {engine}");
            }
            Some(crate::clamd::BACKEND.to_string())
        }
        None => None,
    };
    Ok(Snapshot {
        engine,
        definitions: digest_definitions(db)?,
        captured_unix: now_unix()?,
        settings: settings.into_capture(),
        backend,
    })
}

pub fn expired(config: &ScanConfig, snapshot: &Snapshot) -> bool {
    age_secs(snapshot) > config.max_definitions_age.as_secs()
}

/// Inspects a frozen object mounted read-only in the worker namespace.
pub(crate) fn inspect(
    config: &ScanConfig,
    snapshot: &Snapshot,
    input: &Path,
    kind: ObjectKind,
    scratch: &Path,
    cancel: &AtomicBool,
    timings: Option<&ScanTimings>,
) -> Result<ScanEvidence> {
    let settings = Settings::from_capture(&snapshot.settings)?;
    let meta =
        fs::symlink_metadata(input).with_context(|| format!("reading {}", input.display()))?;
    if !meta.file_type().is_file() {
        bail!("{} is not a regular file", input.display());
    }
    let size = meta.len();
    let mut evidence = ScanEvidence {
        coverage: Coverage::Unprocessed,
        detection: false,
        detail: String::new(),
        engine: snapshot.engine.clone(),
        definitions_digest: snapshot.definitions.digest.clone(),
        definitions_age_secs: age_secs(snapshot),
        scope: match kind {
            ObjectKind::Leaf => Scope::Leaf,
            ObjectKind::Container => Scope::ContainerOriginal,
        },
        objects: Vec::new(),
        chunks: Vec::new(),
        gaps: Vec::new(),
        backend: None,
    };
    if size <= config.max_file_bytes {
        // A whole-file inspection is answered by `whole_file` when the job has one (the private
        // whole-file clamd), otherwise by `clamscan` here. Either way the evidence records which
        // one answered it; a chunked leaf below records the chunk backend instead.
        let started = timings.map(|timings| (timings, Instant::now()));
        let (run, backend) = match &config.whole_file {
            Some(whole_file) => (
                whole_file.inspect(input, kind, cancel),
                crate::clamd::BACKEND,
            ),
            None => (
                run_scan(config, snapshot, &settings, input, cancel, None, kind),
                BACKEND_CLAMSCAN,
            ),
        };
        if let Some((timings, started)) = started {
            timings.record(false, size, started);
        }
        let run = run?;
        evidence.detection = run.detection;
        evidence.detail = run.detail;
        evidence.coverage = run.coverage;
        evidence.gaps = run.gaps;
        evidence.backend = Some(backend.to_string());
        evidence.objects.push(run.object);
        return Ok(evidence);
    }
    if kind == ObjectKind::Container {
        evidence.coverage = Coverage::Partial;
        evidence.detail = format!(
            "{size} bytes exceeds the {}-byte inclusive whole-file cutoff and is a container original; chunking cannot restore archive structure, so it is not chunked",
            config.max_file_bytes
        );
        evidence.gaps.push(evidence.detail.clone());
        return Ok(evidence);
    }
    if config.chunk_overlap >= config.chunk_bytes {
        bail!("chunk overlap must be smaller than the configured chunk size");
    }
    evidence.coverage = Coverage::Partial;
    evidence.gaps.extend(CHUNK_CAVEATS.map(str::to_owned));
    // Chunks and staging copies live in a private directory per inspection: a worker cannot
    // plant a symlink for this process to write through.
    let scratch = tempfile::Builder::new()
        .prefix("scan-")
        .tempdir_in(scratch)
        .context("creating scan scratch")?;
    let scratch = scratch.path();
    let mut source = File::open(input)?;
    // One chunk file and one buffer for the whole inspection: an oversized original must never
    // hold more than one chunk's worth of derived bytes on disk. The file is unlinked as soon as
    // the isolated worker exits, before the next chunk is written; the scratch TempDir covers
    // errors and cancellation.
    let chunk = scratch.join("chunk.bin");
    let mut buf = vec![0u8; BUFFER];
    let mut offset = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            evidence.detail = format!("cancelled before chunk at offset {offset}");
            evidence
                .gaps
                .push(format!("cancelled before offset {offset}"));
            return Ok(evidence);
        }
        let length = config.chunk_bytes.min(size - offset);
        let sha256 = write_chunk(&mut source, &chunk, offset, length, &mut buf)?;
        // Every range of every oversized leaf in the job goes to the same chunk backend: the
        // job's chunk daemon when the operator opted into clamd, otherwise `clamscan`. Backend
        // timings exclude preparing the range file and hashing it above.
        let started = timings.map(|timings| (timings, Instant::now()));
        let (run, backend) = match &config.chunks {
            Some(chunks) => (
                chunks.inspect_chunk(&chunk, offset, length, cancel),
                crate::clamd::BACKEND_CHUNKED,
            ),
            None => (
                run_scan(
                    config,
                    snapshot,
                    &settings,
                    &chunk,
                    cancel,
                    Some(offset),
                    ObjectKind::Leaf,
                ),
                BACKEND_CLAMSCAN_CHUNKED,
            ),
        };
        if let Some((timings, started)) = started {
            timings.record(true, length, started);
        }
        let unlinked = fs::remove_file(&chunk);
        let run = run?;
        unlinked.with_context(|| format!("removing chunk at offset {offset}"))?;
        if run.detection {
            evidence.detection = true;
        }
        let outcome = run.object.outcome;
        if evidence.backend.is_none() {
            evidence.backend = Some(backend.to_string());
        }
        evidence.chunks.push(ChunkEvidence {
            offset,
            length,
            sha256,
            outcome,
            findings: run.object.findings,
        });
        for gap in run.gaps {
            evidence
                .gaps
                .push(format!("chunk {offset}+{length}: {gap}"));
        }
        if outcome == Outcome::Error {
            evidence.detail = format!("chunk at offset {offset}: {}", run.detail);
            return Ok(evidence);
        }
        if offset + length >= size {
            break;
        }
        offset += length - config.chunk_overlap;
    }
    evidence.detail = format!(
        "{} ranges submitted for a {size}-byte object; chunking cannot replace whole-file inspection",
        evidence.chunks.len()
    );
    Ok(evidence)
}

pub struct ScanRun {
    pub object: ScannedObject,
    pub detection: bool,
    pub coverage: Coverage,
    pub detail: String,
    pub gaps: Vec<String>,
}

impl ScanRun {
    pub fn failed(mut self, detail: &str) -> Self {
        self.object.outcome = Outcome::Error;
        self.coverage = Coverage::Partial;
        self.detail = detail.to_string();
        self.gaps.push(self.detail.clone());
        self
    }
}

fn run_scan(
    config: &ScanConfig,
    snapshot: &Snapshot,
    settings: &Settings,
    input: &Path,
    cancel: &AtomicBool,
    chunk: Option<u64>,
    kind: ObjectKind,
) -> Result<ScanRun> {
    let name = match chunk {
        Some(offset) => format!("chunk-{offset:016x}.bin"),
        None => "input".to_string(),
    };
    let target = format!("{SANDBOX_INPUT}/{name}");
    let length = fs::symlink_metadata(input)?.len();
    let sha256 = hash_file(input)?;

    let args = settings.argv(config, &target, kind, chunk.is_some());
    let scan_cap = Settings::scan_cap(config, chunk.is_some());
    let argv: Vec<&OsStr> = args.iter().map(OsStr::new).collect();
    let mounts = [
        Mount {
            source: &config.definitions,
            target: SANDBOX_DB,
            writable: false,
        },
        Mount {
            source: input,
            target: &target,
            writable: false,
        },
        Mount {
            source: settings.certs(config),
            target: SANDBOX_CERTS,
            writable: false,
        },
    ];
    let mut run = ScanRun {
        object: ScannedObject {
            offset: chunk.unwrap_or(0),
            length,
            sha256,
            file_type: None,
            contained: 0,
            outcome: Outcome::Clean,
            findings: Vec::new(),
            method: Some(if chunk.is_some() {
                METHOD_CHUNKED.to_string()
            } else {
                METHOD_WHOLE_FILE.to_string()
            }),
        },
        detection: false,
        coverage: Coverage::CompleteConfiguredInspection,
        detail: String::new(),
        gaps: Vec::new(),
    };
    let out = match isolated(
        &config.clamscan,
        config.lib_dir.as_deref(),
        &argv,
        &mounts,
        config.timeout,
        cancel,
        // The engine's debug report carries the metadata document and can be large; its verdict
        // list is one line per object.
        OutputBounds {
            stdout: 1 << 20,
            stderr: MAX_DEBUG_BYTES,
        },
        // One `clamscan` per object, so one scan budget in the address space.
        SandboxLimits::for_scan(scan_cap, 1),
    ) {
        Ok(out) => out,
        Err(error) => return Ok(run.failed(&format!("clamscan did not complete: {error:#}"))),
    };
    if cancel.load(Ordering::Relaxed) {
        return Ok(run.failed("cancelled before the scan completed"));
    }
    if let Some(signal) = out.status.signal() {
        return Ok(run.failed(&format!("clamscan killed by signal {signal}")));
    }
    let code = out
        .status
        .code()
        .ok_or_else(|| anyhow!("clamscan ended without an exit code"))?;
    let debug = String::from_utf8_lossy(&out.stderr);
    let json = match read_metadata(&debug) {
        Ok(json) => json,
        Err(e) => return Ok(run.failed(&format!("clamscan metadata unreadable: {e:#}"))),
    };
    if let Some(meta) = &json {
        run.object.file_type.clone_from(&meta.file_type);
        // A normalized copy is a derivative of the parent the engine scans in
        // place of the original bytes: normalization can rewrite line endings, so
        // its size may differ. The flag alone identifies it; it is not content the
        // extraction worker should have enumerated.
        run.object.contained = meta.contained.iter().filter(|c| !c.normalized).count() as u32;
    }
    let verdicts = String::from_utf8_lossy(&out.stdout);
    let summary = Summary::parse(&verdicts);

    let mut signature = BTreeSet::new();
    let mut alerts = BTreeSet::new();
    let mut errors: Vec<String> = Vec::new();
    let mut empty = false;
    let mut seen = false;
    let mut alerted = false;
    for line in verdicts.lines() {
        if line.starts_with("LibClamAV Error:") || line.starts_with("ERROR:") {
            errors.push(line.to_string());
            continue;
        }
        if line.starts_with("-----") {
            break;
        }
        let Some((path, verdict)) = split_verdict(line) else {
            continue;
        };
        if path != target {
            errors.push(format!("clamscan reported an unexpected path: {path}"));
            continue;
        }
        seen = true;
        if verdict == "OK" {
            continue;
        }
        if verdict == "Empty file" {
            empty = true;
            continue;
        }
        if verdict == "Virus(es) detected ERROR" {
            continue;
        }
        if let Some(rest) = verdict.strip_suffix(" FOUND") {
            alerted = true;
            for alert in rest.split(", ") {
                if alert.starts_with(LIMIT_ALERT) || alert.starts_with("Heuristics.Encrypted") {
                    alerts.insert(alert.to_string());
                } else {
                    signature.insert(alert.to_string());
                }
            }
        } else {
            errors.push(format!(
                "unsupported clamscan verdict: {}",
                verdict.trim_end()
            ));
        }
    }
    let mut skipped = Vec::new();
    for line in debug.lines() {
        if line.starts_with("LibClamAV Error:") || line.starts_with("ERROR:") {
            errors.push(line.to_string());
            continue;
        }
        let Some(rest) = line.strip_prefix(DEBUG_PREFIX) else {
            continue;
        };
        if let Some(alert) = rest.strip_prefix("cli_updatelimits: ") {
            alerts.insert(alert.to_string());
        } else if let Some(rest) = rest.strip_prefix("cl_scandesc_callback: File too large") {
            alerts.insert(format!("MaxFileSize{rest}"));
        } else if let Some(rest) = rest.strip_prefix("cl_scandesc_callback: File too small") {
            alerts.insert(format!("MinFileSize{rest}"));
        } else if let Some(rest) = rest.strip_prefix("matcher_run: pcre max filesize") {
            // ClamAV can log this skip while still returning a clean verdict.
            alerts.insert(format!("{PCRE_SIZE_LIMIT}{rest}"));
        } else if let Some(rest) = rest.strip_prefix("cli_checklimits: ") {
            skipped.push(rest.to_string());
        } else if let Some(rest) = rest.strip_prefix("cli_magic_scan: File too large") {
            skipped.push(rest.to_string());
        } else if let Some(rest) = rest.strip_prefix("cli_magic_scan: File too small") {
            skipped.push(rest.to_string());
        } else if let Some(rest) = rest.strip_prefix("cli_magic_scan: not scanning") {
            skipped.push(rest.to_string());
        } else if let Some(rest) = rest.strip_prefix("cli_scanarchive: ") {
            skipped.push(rest.to_string());
        }
    }
    let mut parse_errors = Vec::new();
    if let Some(json) = &json {
        for parse in &json.parse_errors {
            if parse.starts_with(LIMIT_ALERT) {
                alerts.insert(parse.clone());
            } else {
                parse_errors.push(parse.clone());
            }
        }
        for alert in json
            .alerts
            .iter()
            .chain(json.contained.iter().flat_map(|c| c.alerts.iter()))
        {
            match alert.kind.as_str() {
                "Strong" | "PotentiallyUnwanted" if alert.name.starts_with(LIMIT_ALERT) => {
                    alerts.insert(alert.name.clone());
                }
                "Strong" | "PotentiallyUnwanted" => {
                    signature.insert(alert.name.clone());
                }
                other => errors.push(format!("unsupported clamscan alert type: {other}")),
            }
        }
    }
    let expected = u64::from(length != 0);
    if summary.engine != snapshot.engine {
        errors.push(format!(
            "clamscan engine {} differs from snapshot {}",
            summary.engine, snapshot.engine
        ));
    }
    if summary.files != expected && errors.is_empty() {
        errors.push(format!(
            "clamscan summary reports {} scanned files, expected {expected}",
            summary.files
        ));
    }
    if !seen && !alerted && errors.is_empty() {
        errors.push("clamscan reported no verdict for the scanned object".to_string());
    }
    if alerted && alerts.is_empty() {
        alerts.insert("unparsed clamscan alert".to_string());
    }
    let limit = alerts.iter().any(|a| {
        a.starts_with(LIMIT_ALERT)
            || a.starts_with("MaxFileSize")
            || a.starts_with("MinFileSize")
            || a.starts_with(PCRE_SIZE_LIMIT)
    });
    let encrypted = alerts.iter().any(|a| a.starts_with("Heuristics.Encrypted"));
    run.object.findings = signature.iter().chain(alerts.iter()).cloned().collect();
    if !signature.is_empty() {
        run.detection = true;
        run.object.outcome = Outcome::Detection;
        run.coverage = Coverage::Partial;
        run.detail = format!(
            "signature match: {}",
            signature.into_iter().collect::<Vec<_>>().join(", ")
        );
        run.gaps.push(run.detail.clone());
    } else if limit || encrypted {
        run.object.outcome = if limit {
            Outcome::Limit
        } else {
            Outcome::Encrypted
        };
        run.coverage = Coverage::Partial;
        run.detail = format!(
            "inspection incomplete: {}",
            alerts.into_iter().collect::<Vec<_>>().join(", ")
        );
        run.gaps.push(run.detail.clone());
    } else if !errors.is_empty() {
        return Ok(run.failed(&errors.join("; ")));
    } else if !parse_errors.is_empty() {
        return Ok(run.failed(&format!(
            "clamscan parse error: {}",
            parse_errors.join("; ")
        )));
    } else if !skipped.is_empty() {
        return Ok(run.failed(&format!("clamscan skipped content: {}", skipped.join("; "))));
    } else if empty && length == 0 && code == 0 {
        run.object.outcome = Outcome::Empty;
        run.detail = "empty file: no content to inspect".to_string();
    } else if !seen || empty || json.as_ref().is_none_or(|j| j.file_type.is_none()) {
        return Ok(run.failed("clamscan did not report complete evidence for the scanned object"));
    } else if code != 0 {
        return Ok(run.failed(&format!(
            "clamscan exited {code} without a recognised cause"
        )));
    } else if run.object.contained > 0 {
        run.coverage = Coverage::Partial;
        run.detail = format!(
            "root object inspected; the engine inspected {} internal object(s) but did not enumerate them",
            run.object.contained
        );
        run.gaps.push(
            "container internals are enumerated by the extraction worker, not this scan"
                .to_string(),
        );
    } else if kind == ObjectKind::Container {
        run.detail = "container bytes inspected without archive processing; members are enumerated by the extraction worker".to_string();
    }
    Ok(run)
}

fn split_verdict(line: &str) -> Option<(&str, &str)> {
    let (target, verdict) = line.rsplit_once(": ")?;
    if !target.starts_with(SANDBOX_INPUT) {
        return None;
    }
    let verdict = verdict.trim_end();
    let known = verdict == "OK"
        || verdict == "Empty file"
        || verdict == "Virus(es) detected ERROR"
        || verdict.ends_with(" FOUND");
    known.then_some((target, verdict))
}

struct Summary {
    engine: String,
    files: u64,
}

impl Summary {
    fn parse(stdout: &str) -> Self {
        let mut engine = String::new();
        let mut files = u64::MAX;
        for line in stdout.lines() {
            if let Some(v) = line.strip_prefix("Engine version: ") {
                engine = v.trim().to_string();
            }
            if let Some(v) = line.strip_prefix("Scanned files: ") {
                files = v.trim().parse().unwrap_or(u64::MAX);
            }
        }
        Self { engine, files }
    }
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(rename = "Magic")]
    magic: String,
    #[serde(rename = "FileType")]
    file_type: Option<String>,
    #[serde(rename = "sha2-256", default)]
    sha256: Option<String>,
    #[serde(rename = "Alerts", default)]
    alerts: Vec<Alert>,
    #[serde(rename = "ParseErrors", default)]
    parse_errors: Vec<String>,
    #[serde(rename = "ContainedObjects", default)]
    contained: Vec<Contained>,
}

#[derive(Deserialize)]
struct Contained {
    #[serde(rename = "Alerts", default)]
    alerts: Vec<Alert>,
    #[serde(rename = "FileSize", default)]
    size: Option<u64>,
    /// ClamAV normalizes text files and scans the normalized copy; such a record
    /// covers the same bytes as its parent, not separate content.
    #[serde(rename = "Normalized", default)]
    normalized: bool,
}

#[derive(Deserialize)]
struct Alert {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Type")]
    kind: String,
}

fn read_metadata(debug: &str) -> Result<Option<Metadata>> {
    let mut document = None::<String>;
    let mut found = None;
    let mut lines = debug.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(line) = line.strip_prefix(DEBUG_PREFIX) else {
            continue;
        };
        if let Some(json) = &mut document {
            json.push_str(line);
            json.push('\n');
            if line == "}" {
                let metadata: Metadata =
                    serde_json::from_str(json).context("parsing clamscan metadata")?;
                if metadata.magic != JSON_MAGIC || found.replace(metadata).is_some() {
                    bail!("unexpected clamscan metadata document");
                }
                document = None;
            }
        } else if line == "{"
            && lines.peek().is_some_and(|next| {
                next.strip_prefix(DEBUG_PREFIX)
                    .is_some_and(|text| text.trim_start().starts_with("\"Magic\":"))
            })
        {
            document = Some("{\n".to_owned());
        }
    }
    if document.is_some() {
        bail!("incomplete clamscan metadata document");
    }
    Ok(found)
}

/// The per-object evidence a `clamd` session extracts from the daemon's own metadata
/// document: the bytes it hashed, the type it recognised, and how much unenumerated
/// content it found inside. A normalized copy of the root is the same bytes scanned
/// again, so it is not counted as content the caller should have enumerated.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DaemonObject {
    pub(crate) sha256: Option<String>,
    pub(crate) file_type: Option<String>,
    pub(crate) parse_errors: Vec<String>,
    /// Contained objects other than the root's own normalized copy.
    pub(crate) contained: u32,
    /// Alerts and contained-object alerts the daemon reported.
    pub(crate) alerts: Vec<String>,
}

/// Parses the metadata documents in a daemon debug stream delta and returns the one
/// whose recorded SHA-256 matches `sha256`, plus how many bytes of the delta were
/// consumed: everything through the end of the last complete document. A trailing
/// incomplete document is not an error — the stream is read while the daemon is
/// still writing, so its remainder arrives in a later window. With more than one
/// concurrent scan the daemon interleaves documents on one stream, so a window can
/// carry several; the hash attributes each document to the object the reply answers
/// for. `None` means no complete document in the window matched.
pub(crate) fn read_daemon_metadata(
    delta: &str,
    sha256: &str,
) -> Result<(Option<DaemonObject>, usize)> {
    let mut document = None::<String>;
    let mut documents = Vec::new();
    // Byte offset of the end of the last complete document, including its final newline.
    let mut consumed = 0usize;
    let mut offset = 0usize;
    for line in delta.split_inclusive('\n') {
        offset += line.len();
        let Some(body) = line.strip_suffix('\n') else {
            // A last line without a newline is still being written.
            break;
        };
        let Some(body) = body.strip_prefix(DEBUG_PREFIX) else {
            continue;
        };
        if let Some(json) = &mut document {
            // A new document starting while one is open is the second concurrent
            // scan's document interleaved inside this one: the daemon's documents
            // are sequential per thread, but two threads alternate on one stream.
            // Close what accumulated here — record it if it parses as a complete
            // document, drop it otherwise — and start the new one.
            if body == "{" {
                let assembled = document.take().unwrap_or_default();
                if let Ok(metadata) = serde_json::from_str::<Metadata>(&assembled) {
                    if metadata.magic == JSON_MAGIC {
                        documents.push(metadata);
                    }
                }
                document = Some("{\n".to_owned());
                continue;
            }
            // With concurrent scans the daemon interleaves its other debug lines
            // (cache, thread-manager, raw-scan chatter) inside the metadata
            // document. Every structural JSON line starts with a quote, a brace
            // or a bracket, or carries leading spaces before one of those; the
            // nested ContainedObjects entries open with an indented `{`, while
            // chatter never begins with any of them and is dropped from the
            // assembled document.
            let structural = body.starts_with(['"', '{', '}', ']'])
                || body.trim_start().starts_with(['"', '{', '}', ']']);
            if !structural {
                continue;
            }
            json.push_str(body.trim_start_matches(' '));
            json.push('\n');
            // Only the document's own closing line is unindented; an inner
            // object's `}` carries leading spaces and must not close it.
            if body == "}" {
                let assembled = document.take().unwrap_or_default();
                document = None;
                if let Ok(metadata) = serde_json::from_str::<Metadata>(&assembled) {
                    if metadata.magic == JSON_MAGIC {
                        documents.push(metadata);
                        consumed = offset;
                    }
                }
            }
        } else if body == "{" {
            document = Some("{\n".to_owned());
        }
    }
    let found = documents.into_iter().find_map(|metadata| {
        (metadata.sha256.as_deref() == Some(sha256)).then(|| DaemonObject {
            sha256: metadata.sha256,
            file_type: metadata.file_type,
            parse_errors: metadata.parse_errors,
            // Normalized copies are derivatives of the root the engine scanned
            // in place of the original bytes, not content to enumerate.
            contained: metadata.contained.iter().filter(|c| !c.normalized).count() as u32,
            alerts: metadata
                .alerts
                .iter()
                .map(|a| a.name.clone())
                .chain(
                    metadata
                        .contained
                        .iter()
                        .flat_map(|c| c.alerts.iter().map(|a| a.name.clone()).collect::<Vec<_>>()),
                )
                .collect(),
        })
    });
    Ok((found, consumed))
}

pub(crate) struct Settings {
    pub(crate) certs: Option<PathBuf>,
    pub(crate) flags: Vec<String>,
}

impl Settings {
    fn capture(help: &str) -> Result<Self> {
        for option in OPTIONS {
            if !help.contains(option) {
                bail!("clamscan does not support {option}");
            }
        }
        Ok(Self {
            certs: None,
            flags: FLAGS.iter().map(|f| f.to_string()).collect(),
        })
    }

    pub(crate) fn from_capture(captured: &[String]) -> Result<Self> {
        let mut certs = None;
        let mut flags = Vec::new();
        for flag in captured {
            if let Some(path) = flag.strip_prefix("--cvdcertsdir=") {
                certs = Some(PathBuf::from(path));
            } else {
                flags.push(flag.clone());
            }
        }
        Ok(Self { certs, flags })
    }

    fn into_capture(self) -> Vec<String> {
        let mut out = self.flags;
        if let Some(certs) = self.certs {
            out.push(format!("--cvdcertsdir={}", certs.display()));
        }
        out
    }

    pub(crate) fn certs<'a>(&'a self, config: &'a ScanConfig) -> &'a Path {
        self.certs.as_deref().unwrap_or(&config.definitions)
    }

    /// The captured flags without the per-invocation size caps; each backend adds its own.
    pub(crate) fn flags(&self) -> impl Iterator<Item = &String> {
        self.flags.iter().filter(|flag| {
            !flag.starts_with("--max-filesize=") && !flag.starts_with("--max-scansize=")
        })
    }

    /// The engine's `MaxScanSize` for one inspection: one chunk's budget for a chunked range,
    /// the whole-file limit otherwise. The scan's address space is sized from the same value.
    fn scan_cap(config: &ScanConfig, chunk: bool) -> u64 {
        if chunk {
            chunk_scan_budget(config.chunk_bytes)
        } else {
            config.max_file_bytes
        }
    }

    pub(crate) fn argv(
        &self,
        config: &ScanConfig,
        target: &str,
        kind: ObjectKind,
        chunk: bool,
    ) -> Vec<String> {
        let file_cap = if chunk {
            config.chunk_bytes
        } else {
            config.max_file_bytes
        };
        let scan_cap = Self::scan_cap(config, chunk);
        let mut out = vec![
            format!("--database={SANDBOX_DB}"),
            format!("--tempdir={SANDBOX_TMP}"),
            format!("--cvdcertsdir={SANDBOX_CERTS}"),
            format!("--max-filesize={file_cap}"),
            format!("--max-scansize={scan_cap}"),
            format!("--max-files={MAX_SCAN_FILES}"),
            format!("--max-recursion={MAX_SCAN_RECURSION}"),
            format!("--max-scantime={}", config.timeout.as_millis()),
        ];
        out.extend(self.flags().cloned());
        if kind == ObjectKind::Container {
            out.push("--scan-archive=no".to_string());
        }
        out.push(target.to_owned());
        out
    }
}

/// ClamAV charges the original range and any derived representations to MaxScanSize.
/// Allow one chunk's worth of additional work without raising the per-file limit.
pub(crate) fn chunk_scan_budget(chunk_bytes: u64) -> u64 {
    chunk_bytes * 2
}

/// Budget one engine `MaxScanSize` for file mappings and scan work per concurrent request,
/// in addition to the engine's base. This limits virtual address space, not resident memory.
pub(crate) fn scan_address_space_bytes(max_scan_bytes: u64, workers: u32) -> u64 {
    BASE_ADDRESS_SPACE_BYTES + max_scan_bytes * u64::from(workers)
}

/// The resource limits one isolated tool runs under: the largest single file it may write
/// (`RLIMIT_FSIZE`) and the address space it may use (`RLIMIT_AS`). CPU and open-file limits are
/// the same for every tool.
#[derive(Clone, Copy, Debug)]
pub(crate) struct SandboxLimits {
    file_bytes: u64,
    address_space: u64,
}

impl SandboxLimits {
    /// A tool that runs no engine scan uses only the base address space.
    pub(crate) fn with_file_limit(file_bytes: u64) -> Self {
        Self {
            file_bytes,
            address_space: BASE_ADDRESS_SPACE_BYTES,
        }
    }

    /// A tool that runs `workers` engine scans at once, each under `max_scan_bytes` as its
    /// `MaxScanSize`.
    pub(crate) fn for_scan(max_scan_bytes: u64, workers: u32) -> Self {
        Self {
            file_bytes: MAX_SCAN_FD_BYTES,
            address_space: scan_address_space_bytes(max_scan_bytes, workers),
        }
    }
}

impl Default for SandboxLimits {
    fn default() -> Self {
        Self::with_file_limit(MAX_SCAN_FD_BYTES)
    }
}

fn digest_definitions(root: &Path) -> Result<DefinitionSet> {
    if !fs::symlink_metadata(root)
        .with_context(|| format!("reading {}", root.display()))?
        .is_dir()
    {
        bail!("definitions path {} is not a directory", root.display());
    }
    let mut pending = vec![root.to_path_buf()];
    let mut files = Vec::new();
    let mut total = 0u64;
    let mut oldest = u64::MAX;
    let mut signed = None;
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir)? {
            let entry = entry?;
            let file_type = entry.file_type()?;
            if file_type.is_dir() {
                pending.push(entry.path());
                continue;
            }
            if !file_type.is_file() {
                bail!(
                    "definitions contain a non-regular entry: {}",
                    entry.path().display()
                );
            }
            let path = entry.path();
            let meta = fs::metadata(&path)?;
            let name = path
                .strip_prefix(root)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/");
            let mut file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path)?;
            let mut header = [0u8; HEADER_LEN];
            let mut read = 0;
            while read < header.len() {
                let n = file.read(&mut header[read..])?;
                if n == 0 {
                    break;
                }
                read += n;
            }
            if header[..read].starts_with(HEADER)
                && let Some(time) = vdb_build_time(&header[..read])
            {
                signed = Some(signed.map_or(time, |current: u64| current.max(time)));
            }
            file.seek(SeekFrom::Start(0))?;
            files.push(DefinitionFile {
                name,
                bytes: meta.len(),
                sha256: hash_reader(&mut file)?,
            });
            if files.len() > MAX_DEFINITION_ENTRIES {
                bail!("definitions contain more than {MAX_DEFINITION_ENTRIES} files");
            }
            oldest = oldest.min(meta.mtime().max(0) as u64);
        }
    }
    if files.is_empty() {
        bail!("definitions directory {} is empty", root.display());
    }
    if oldest == u64::MAX {
        bail!(
            "definitions directory {} holds no timestamped file",
            root.display()
        );
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    let mut hasher = Sha256::new();
    for file in &files {
        hasher.update(file.name.as_bytes());
        hasher.update([0]);
        hasher.update(file.bytes.to_le_bytes());
        hasher.update(file.sha256.as_bytes());
        hasher.update([0]);
        total += file.bytes;
    }
    Ok(DefinitionSet {
        files,
        digest: hex::encode(hasher.finalize()),
        bytes: total,
        oldest_unix: oldest,
        signed_unix: signed,
    })
}

/// The CVD header carries its build time as `ClamAV-VDB:<version>:<sigcount>:<functionality>:<md5>:<dsig>:<buildtime>:...`,
/// where `buildtime` is `dd Mon yyyy hh-mm-ss UTC`. Build times are UTC; the zone
/// token may be the literal `UTC` or a zero offset (`+0000`/`-0000`). A non-zero
/// offset would need conversion and is rejected rather than misread.
fn vdb_build_time(header: &[u8]) -> Option<u64> {
    let text =
        std::str::from_utf8(&header[..header.iter().position(|&b| b == 0).unwrap_or(header.len())])
            .ok()?;
    let line = text.split('\n').next()?;
    let fields: Vec<&str> = line.split(':').collect();
    let build = fields.get(6)?;
    let mut parts = build.split_whitespace();
    let day: u64 = parts.next()?.parse().ok()?;
    let month = match parts.next()? {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: u64 = parts.next()?.parse().ok()?;
    let clock = parts.next()?;
    let mut clock = clock.split('-');
    let hour: u64 = clock.next()?.parse().ok()?;
    let minute: u64 = clock.next()?.parse().ok()?;
    let second: u64 = clock.next()?.parse().ok()?;
    let zone = parts.next()?;
    let utc_zone = zone == "UTC" || zone == "+0000" || zone == "-0000";
    if !utc_zone || !(1..=31).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return None;
    }
    let (year, month) = if month <= 2 {
        (year - 1, month + 12)
    } else {
        (year, month)
    };
    let era = year / 400;
    let yoe = year - era * 400;
    let march_month = if month > 2 { month - 3 } else { month + 9 };
    let doy = (153 * march_month + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    Some(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

pub(crate) fn hash_file(path: &Path) -> Result<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    hash_reader(&mut file)
}

fn hash_reader(file: &mut File) -> Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; BUFFER];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn write_chunk(
    source: &mut File,
    to: &Path,
    offset: u64,
    length: u64,
    buf: &mut [u8],
) -> Result<String> {
    source.seek(SeekFrom::Start(offset))?;
    let mut dst = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(to)?;
    let mut hasher = Sha256::new();
    let mut done = 0u64;
    while done < length {
        let want = (length - done).min(buf.len() as u64) as usize;
        let n = source.read(&mut buf[..want])?;
        if n == 0 {
            bail!("input ended before offset {}", offset + done);
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
        done += n as u64;
    }
    dst.sync_all()?;
    Ok(hex::encode(hasher.finalize()))
}

pub fn age_secs(snapshot: &Snapshot) -> u64 {
    now_unix()
        .ok()
        .and_then(|now| {
            now.checked_sub(
                snapshot
                    .definitions
                    .signed_unix
                    .unwrap_or(snapshot.definitions.oldest_unix),
            )
        })
        .unwrap_or(u64::MAX)
}

fn now_unix() -> Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| anyhow!("system clock before the epoch: {e}"))?
        .as_secs())
}

fn describe(out: &ProcessOutput) -> String {
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let text = if stderr.trim().is_empty() {
        stdout
    } else {
        stderr
    };
    let text: String = text.trim().chars().take(400).collect();
    format!("{text} ({})", out.status)
}

/// The bubblewrap command line every isolated tool runs under: no network, no capabilities, a
/// private /proc, /dev and /tmp, the tool (and its bundled runtime) read-only at `/tool`, and the
/// given mounts. The caller owns the process from spawn to reap.
pub(crate) fn sandboxed(
    tool: &Path,
    lib_dir: Option<&Path>,
    args: &[&OsStr],
    mounts: &[Mount],
) -> Command {
    let mut command = Command::new(BWRAP);
    command.args([
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--tmpfs",
        SANDBOX_TMP,
        "--proc",
        SANDBOX_PROC,
        "--dev",
        SANDBOX_DEV,
    ]);
    command.args(["--ro-bind", "/usr", "/usr"]);
    for (link, target) in [
        ("usr/bin", "/bin"),
        ("usr/lib", "/lib"),
        ("usr/lib64", "/lib64"),
    ] {
        command.args(["--symlink", link, target]);
    }
    let tool_target = match lib_dir {
        Some(dir) => {
            command.arg("--ro-bind").arg(tool).arg(TOOL);
            command.arg("--ro-bind").arg(dir).arg(RUNTIME_LIB);
            command
                .arg("--setenv")
                .arg("LD_LIBRARY_PATH")
                .arg(RUNTIME_LIB);
            TOOL.to_string()
        }
        None => {
            command.arg("--ro-bind").arg(tool).arg(TOOL);
            TOOL.to_string()
        }
    };
    for mount in mounts {
        let flag = if mount.writable {
            "--bind"
        } else {
            "--ro-bind"
        };
        command.arg(flag).arg(mount.source).arg(mount.target);
    }
    command.arg("--chdir").arg("/").arg(&tool_target).args(args);
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("TMPDIR", SANDBOX_TMP);
    if lib_dir.is_some() {
        command.env("LD_LIBRARY_PATH", RUNTIME_LIB);
    }
    command
}

/// How much of each output stream a caller keeps. The two are bounded separately: a tool that
/// writes a large report on one stream must not be cut short, nor may a chatty one on the other
/// exhaust the reader.
#[derive(Clone, Copy)]
pub struct OutputBounds {
    pub stdout: usize,
    pub stderr: usize,
}

impl OutputBounds {
    /// The same bound on both streams.
    pub(crate) fn even(bytes: usize) -> Self {
        Self {
            stdout: bytes,
            stderr: bytes,
        }
    }
}

/// Applies the resource limits every isolated tool runs under. `cpu_secs` is the hard and soft
/// cumulative CPU time the process may consume over its whole life; `limits` carries the largest
/// single file it may write and the address space it may use. The caller decides both from the
/// work it asked for. Called from `pre_exec`, so only async-signal-safe calls are made.
pub(crate) fn limit_resources(cpu_secs: u64, limits: SandboxLimits) -> io::Result<()> {
    // bwrap starts with every limit hard-capped, so a user namespace cannot raise one again;
    // only lower limits apply here.
    set_limit(libc::RLIMIT_CORE, 0, 0)?;
    set_limit(
        libc::RLIMIT_NOFILE,
        MAX_SCAN_OPEN_FILES,
        MAX_SCAN_OPEN_FILES,
    )?;
    set_limit(libc::RLIMIT_CPU, cpu_secs, cpu_secs)?;
    set_limit(libc::RLIMIT_AS, limits.address_space, limits.address_space)?;
    set_limit(libc::RLIMIT_FSIZE, limits.file_bytes, limits.file_bytes)
}

/// Runs one isolated tool and reaps it. `limits.file_bytes` is the largest file it may write, as
/// its `RLIMIT_FSIZE`; a tool that writes past it is killed by the kernel rather than filling the
/// disk, so the caller must pass a limit its own work fits inside.
#[allow(clippy::too_many_arguments)]
pub(crate) fn isolated(
    tool: &Path,
    lib_dir: Option<&Path>,
    args: &[&OsStr],
    mounts: &[Mount],
    timeout: Duration,
    cancel: &AtomicBool,
    output: OutputBounds,
    limits: SandboxLimits,
) -> Result<ProcessOutput> {
    isolated_under(
        tool, lib_dir, args, mounts, timeout, cancel, output, limits, false,
    )
}

/// `isolated`, optionally keeping the caller's environment for an interpreted tool. Only the
/// crate's own tests use that; production tools run with an empty environment.
#[allow(clippy::too_many_arguments)]
pub(crate) fn isolated_under(
    tool: &Path,
    lib_dir: Option<&Path>,
    args: &[&OsStr],
    mounts: &[Mount],
    timeout: Duration,
    cancel: &AtomicBool,
    output: OutputBounds,
    limits: SandboxLimits,
    keep_env: bool,
) -> Result<ProcessOutput> {
    let mut command = sandboxed(tool, lib_dir, args, mounts);
    if keep_env {
        command.envs(std::env::vars_os());
    }
    let cpu = timeout.as_secs().clamp(1, MAX_SCAN_CPU_SECS);
    // SAFETY: the closure only calls setrlimit, which is async-signal-safe.
    unsafe {
        command.pre_exec(move || limit_resources(cpu, limits));
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("spawning {}", tool.display()))?;
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let out_thread = thread::spawn(move || drain(stdout, output.stdout));
    let err_thread = thread::spawn(move || drain(stderr, output.stderr));
    let deadline = Instant::now() + timeout;
    let mut killed = false;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if !killed && (cancel.load(Ordering::Relaxed) || Instant::now() >= deadline) {
            let _ = child.kill();
            killed = true;
        }
        thread::sleep(Duration::from_millis(20));
    };
    let stdout = out_thread
        .join()
        .map_err(|_| anyhow!("stdout reader panicked"))??;
    let stderr = err_thread
        .join()
        .map_err(|_| anyhow!("stderr reader panicked"))??;
    let status = if killed {
        ExitStatus::from_raw(9)
    } else {
        status
    };
    Ok(ProcessOutput {
        status,
        stdout,
        stderr,
    })
}

fn set_limit(resource: libc::__rlimit_resource_t, soft: u64, hard: u64) -> io::Result<()> {
    let limit = libc::rlimit {
        rlim_cur: soft,
        rlim_max: hard,
    };
    // SAFETY: setrlimit only reads the pointed-to struct during the call.
    if unsafe { libc::setrlimit(resource, &limit) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn drain(mut reader: impl Read + Send + 'static, limit: usize) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    let mut over = false;
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if over {
            continue;
        }
        if out.len() + n > limit {
            over = true;
            continue;
        }
        out.extend_from_slice(&buf[..n]);
    }
    if over {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("process output exceeded {limit} bytes"),
        ));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{Metadata, read_daemon_metadata, vdb_build_time};

    fn header(build: &str) -> Vec<u8> {
        let mut v = format!("ClamAV-VDB:63:100:0:md5:dsig:{build}:f-level:builder\n").into_bytes();
        v.resize(512, b' ');
        v
    }

    #[test]
    fn utc_token_parses() {
        assert_eq!(
            vdb_build_time(&header("16 Dec 2025 06-26-00 UTC")),
            Some(176_586_636_0)
        );
    }

    #[test]
    fn zero_offset_tokens_parse() {
        assert_eq!(
            vdb_build_time(&header("16 Dec 2025 06-26-00 +0000")),
            Some(176_586_636_0)
        );
        assert_eq!(
            vdb_build_time(&header("16 Dec 2025 06-26-00 -0000")),
            Some(176_586_636_0)
        );
    }

    #[test]
    fn nonzero_offset_is_rejected() {
        assert_eq!(vdb_build_time(&header("16 Dec 2025 06-26-00 -0400")), None);
    }

    #[test]
    fn garbage_zone_is_rejected() {
        assert_eq!(vdb_build_time(&header("16 Dec 2025 06-26-00 EST")), None);
        assert_eq!(vdb_build_time(&header("16 Dec 2025 06-26-00")), None);
    }

    #[test]
    fn daemon_metadata_parses_a_clean_document_amid_chatter() {
        let delta = "LibClamAV debug: chatter before\n\
                     LibClamAV debug: {\n\
                     LibClamAV debug:   \"Magic\":\"CLAMJSONv0\",\n\
                     LibClamAV debug:   \"FileName\":\"47\",\n\
                     LibClamAV debug:   \"FilePath\":\"/tmp/x/47\",\n\
                     LibClamAV debug:   \"FileSize\":8704,\n\
                     LibClamAV debug:   \"ObjectID\":0,\n\
                     LibClamAV debug:   \"FileType\":\"CL_TYPE_TEXT_ASCII\",\n\
                     LibClamAV debug:   \"sha2-256\":\"06c0f77227524a78d60fcd447ab66fb51d55c96816257c79a8b5dfa9083e54bc\",\n\
                     LibClamAV debug:   \"RootFileType\":\"CL_TYPE_TEXT_ASCII\"\n\
                     LibClamAV debug: }\n";
        let (found, _consumed) = read_daemon_metadata(
            delta,
            "06c0f77227524a78d60fcd447ab66fb51d55c96816257c79a8b5dfa9083e54bc",
        )
        .expect("parse");
        let found = found.expect("document must match");
        assert_eq!(found.file_type.as_deref(), Some("CL_TYPE_TEXT_ASCII"));
        assert_eq!(found.contained, 0);
    }

    #[test]
    fn daemon_metadata_parses_a_nested_contained_object_document() {
        // A normalized copy of a small text file appears under ContainedObjects
        // and its entry opens with an indented `{` that the structural filter
        // must admit, or the document fails to parse and a proven clean answer
        // is held as partial. 1000 such misses held the whole 100 GB benchmark.
        // This is a real GenerateMetadataJson document captured from clamd on
        // the benchmark corpus (results-meta100 diagnostic capture), verbatim;
        // note the nested entry carries Normalized and no sha2-256.
        let delta = "LibClamAV debug: {\n\
                     LibClamAV debug:   \"Magic\":\"CLAMJSONv0\",\n\
                     LibClamAV debug:   \"FileName\":\"0000\",\n\
                     LibClamAV debug:   \"FilePath\":\"/var/tmp/psb100/state-diag/jobs/1/original/0000\",\n\
                     LibClamAV debug:   \"FileSize\":20014,\n\
                     LibClamAV debug:   \"ObjectID\":0,\n\
                     LibClamAV debug:   \"FileType\":\"CL_TYPE_TEXT_ASCII\",\n\
                     LibClamAV debug:   \"sha2-256\":\"e5262718cb5af772bc1d10ee76170c2f51522ea9e2e263e52affbd865cd7cce6\",\n\
                     LibClamAV debug:   \"ContainedObjects\":[\n\
                     LibClamAV debug:     {\n\
                     LibClamAV debug:       \"FilePath\":\"/tmp/clamav-36e72493a9f09849fd4333639963f0b6.tmp\",\n\
                     LibClamAV debug:       \"FileSize\":20014,\n\
                     LibClamAV debug:       \"ObjectID\":1,\n\
                     LibClamAV debug:       \"Normalized\":true\n\
                     LibClamAV debug:     }\n\
                     LibClamAV debug:   ],\n\
                     LibClamAV debug:   \"RootFileType\":\"CL_TYPE_TEXT_ASCII\"\n\
                     LibClamAV debug: }\n";
        let (found, consumed) = read_daemon_metadata(
            delta,
            "e5262718cb5af772bc1d10ee76170c2f51522ea9e2e263e52affbd865cd7cce6",
        )
        .expect("parse");
        let found = found.expect("document must match");
        assert_eq!(found.file_type.as_deref(), Some("CL_TYPE_TEXT_ASCII"));
        // The normalized copy is a derivative of the root, not content to enumerate.
        assert_eq!(found.contained, 0);
        assert_eq!(consumed, delta.len());
    }
}
