//! One private clamd daemon per job, and one more per job for chunked ranges.
//!
//! By default, whole-file inspections run through a single clamd daemon that jobd starts for
//! that job alone: a private configuration in the job's own scratch directory, a private Unix
//! socket (`LocalSocket`), the job's frozen definitions mounted read-only, and the same limits
//! `clamscan` is given. `MaxThreads` is the job's worker count, so
//! the daemon runs exactly as many inspections at once as the job dispatches. The coordinator
//! starts the daemon before dispatch when the job has a whole-file inspection to run. The
//! scanner stops and reaps it before removing its scratch. A startup failure is reported in
//! each affected object's evidence, never by falling back.
//!
//! Oversized leaves are cut into ranges, and every range of every such leaf in the job is
//! inspected through a second daemon the coordinator starts before the first range. It is the
//! same daemon code under the chunk limits `clamscan` is given for a chunk (`MaxFileSize` is one
//! chunk, `MaxScanSize` one chunk's budget), sized for one range at a time, because chunks are
//! scanned serially. It is kept apart from the whole-file daemon so neither backend's limits are loosened
//! or tightened to cover the other. A chunk daemon that cannot start, or that does not prove the
//! chunk limits, fails every chunk it would have inspected; it never falls back to `clamscan`.
//!
//! The daemon is never given the job's tree: it can reach only its own definitions and a private
//! workspace holding its socket, log and pidfile. Each object is passed to it as a read-only
//! descriptor with `FILDES`, so the bytes inspected are the frozen bytes this process opened.
//!
//! clamd answers a scan with one verdict line and, unlike `clamscan`, names no per-object detail:
//! no file type, no contained-object count, no parser or PCRE skip report. Before any object is
//! inspected, the daemon's own startup output is checked for what it loaded and the limits it
//! applied; an object is inspected through clamd only when that output proves the frozen
//! definitions and the intended limits. Anything the session cannot prove is a partial result,
//! never a clean one: a detection or an explicit limit alert is preserved, and every other
//! outcome is recorded as incomplete coverage.

use anyhow::{Context, Result, anyhow, bail};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

/// Maximum length a Unix socket path may have (`sizeof(sun_path)`), including no NUL.
fn sun_path_max() -> usize {
    std::mem::size_of::<libc::sockaddr_un>() - std::mem::offset_of!(libc::sockaddr_un, sun_path)
}

use crate::lib_contract::ObjectKind;
use crate::protocol::Coverage;
use crate::scan::{
    self, LIMIT_ALERT, METHOD_CHUNKED, METHOD_WHOLE_FILE, Outcome, ProcessOutput, ScanConfig,
    ScanRun, ScannedObject, Snapshot,
};

/// The backend name recorded for whole-file inspections that ran through clamd.
pub(crate) const BACKEND: &str = "clamd";
/// The backend name recorded for chunked ranges that ran through the job's chunk daemon.
pub(crate) const BACKEND_CHUNKED: &str = "clamd_chunked";
pub(crate) const OK_DETAIL_GAP: &str =
    "clamd answered OK without the per-object detail clamscan reports; coverage is partial";
const DEBUG_PREFIX: &str = "LibClamAV debug: ";
/// The debug stream is scan evidence for the whole job; this is a runaway guard
/// far above any legitimate job's output, not a target.
const MAX_DEBUG_BYTES: usize = 2 * 1024 * 1024 * 1024;
const MAX_REPLY: usize = 1024 * 1024;
const MAX_DEFINITION_FILES: usize = 4096;
/// How long the daemon may take to load the definitions and answer PING. This is a wall-clock
/// readiness deadline, not the daemon's CPU budget.
const STARTUP: Duration = Duration::from_secs(120);
/// The cumulative CPU seconds one isolated clamd process may consume over its whole life, as the
/// hard and soft `RLIMIT_CPU` the daemon is started under. It is the daemon's entire budget, not a
/// per-request or startup deadline: a job runs at most two daemons (intact and chunk), so it
/// spends at most two such budgets. Per-request timeouts still bound each scan; this cap exists so
/// a wedged or looping daemon cannot consume CPU without limit.
pub(crate) const DAEMON_CPU_BUDGET_SECS: u64 = 3600;
const POLL: Duration = Duration::from_millis(20);
/// How long a reply waits for the daemon to flush its metadata document before
/// the answer is recorded without per-object proof. This covers only reader-thread
/// lag; the exclusive re-scan is the safety net for an interleaved miss, so a long
/// wait here would tax every miss in a large job.
const METADATA_WAIT: Duration = Duration::from_millis(200);
/// The command line is NUL-terminated; a reply is NUL-terminated too.
const TERMINATOR: u8 = 0;
/// clamd's thread pool is the job's inspection count, within the daemon's own bounds.
const MAX_THREADS: u32 = 64;

/// The daemon's own startup report: the definitions it named as loaded and the limits it applied.
#[derive(Default)]
struct Startup {
    loaded: Vec<String>,
    limits: Vec<(String, String)>,
}

/// One job's clamd daemon. Dropping it stops and reaps the daemon; every inspection in the job
/// shares it through the `Scanner` that owns it.
pub(crate) struct Session {
    /// The daemon process, kept so it can be checked for exit and reaped on drop.
    child: Mutex<Option<Child>>,
    /// Shared while scans run concurrently; taken exclusively only by a metadata
    /// miss re-scan, which waits for in-flight scans then re-scans alone so the
    /// daemon's metadata document for that object arrives uninterleaved.
    scan_gate: std::sync::RwLock<()>,
    socket: PathBuf,
    config: PathBuf,
    startup: Startup,
    /// The daemon's debug output, written by the thread draining its stderr.
    debug: Arc<Mutex<String>>,
}

/// A whole-file inspection answered by clamd.
pub(crate) struct Verdict {
    pub run: ScanRun,
}

/// Checks that the configured clamd is the pinned engine before a job captures its snapshot.
pub(crate) fn version(
    clamd: &Path,
    lib_dir: Option<&Path>,
    timeout: Duration,
    cancel: &AtomicBool,
) -> Result<String> {
    let out = scan::isolated(
        clamd,
        lib_dir,
        // clamd parses its configuration before it answers --version; an empty one keeps the
        // check independent of any installed configuration.
        &[
            OsStr::new("--config-file=/dev/null"),
            OsStr::new("--version"),
        ],
        &[],
        timeout,
        cancel,
        scan::OutputBounds::even(1 << 20),
        // `--version` runs no scan, so the base address space alone.
        scan::SandboxLimits::default(),
    )
    .context("starting clamd --version under bubblewrap")?;
    if out.status.code() != Some(0) {
        bail!("clamd --version failed: {}", describe(&out));
    }
    let text = String::from_utf8_lossy(&out.stdout);
    text.split_whitespace()
        .last()
        .filter(|v| v.starts_with(|c: char| c.is_ascii_digit()))
        .map(str::to_string)
        .ok_or_else(|| anyhow!("unrecognised clamd version output"))
}

impl Session {
    /// Starts the job's private daemon under `root` and waits until its startup output names
    /// the frozen signature databases. `workers` is the job's concurrent inspection count,
    /// which the daemon's thread pool is sized to. `chunked` starts the daemon under the chunk
    /// limits instead of the whole-file ones.
    pub fn start(
        clamd: &Path,
        config: &ScanConfig,
        snapshot: &Snapshot,
        root: &Path,
        workers: u32,
        cancel: &AtomicBool,
        chunked: bool,
    ) -> Result<Self> {
        if snapshot.backend() != BACKEND {
            bail!("the captured snapshot was not taken with clamd");
        }
        // A fresh directory per session, so no socket, pidfile or log from an earlier session
        // can be mistaken for this one's. The configuration lives beside the session directory,
        // not inside it: the daemon's writable session bind must never alias the controller's
        // configuration bytes.
        let prefix = format!("clamd-{}", crate::fsutil::random_hex(6));
        let dir = root.join(&prefix);
        fs::create_dir(&dir).with_context(|| format!("creating {}", dir.display()))?;
        let socket = dir.join("clamd.sock");
        let config_path = root.join(format!("{prefix}.conf"));
        // The kernel caps a Unix socket path at `sun_path` length. The jobd socket is
        // validated at startup, but this one sits two levels below the state root, so a
        // long state path would only fail when the daemon is asked to bind. Fail early
        // with the offending path instead.
        if socket.as_os_str().len() >= sun_path_max() {
            bail!(
                "clamd socket path {} is too long for a Unix socket; move the state root closer to /",
                socket.display()
            );
        }
        copy_definitions(&config.definitions, &dir.join("db"))?;
        // The configuration is opened before the session directory is bound into the sandbox;
        // the daemon gets its own read-only view of it at /clamd.conf.
        let limits = Limits::for_session(config, chunked);
        let text = configuration(workers, &limits);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&config_path)
            .with_context(|| format!("creating {}", config_path.display()))?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        let sandbox_limits = scan::SandboxLimits::for_scan(limits.scan, threads(workers));
        let mut child = spawn(
            clamd,
            config.lib_dir.as_deref(),
            &config_path,
            &dir,
            sandbox_limits,
        )?;
        let stderr = child.stderr.take().expect("piped stderr");
        let debug = Arc::new(Mutex::new(String::new()));
        let reader_debug = Arc::clone(&debug);
        let (ready_tx, ready_rx) = mpsc::channel();
        thread::Builder::new()
            .name("clamd-debug".into())
            .spawn(move || {
                let mut reader = stderr;
                let _ = ready_tx.send(());
                let mut buf = [0u8; 8192];
                // A partial multi-byte UTF-8 sequence can end a read; it is carried
                // into the next so the published string never sees a torn character.
                let mut partial = Vec::new();
                let mut published = 0usize;
                loop {
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            // The debug stream is scan evidence for the whole job,
                            // not only startup chatter: metadata documents are read
                            // back after each reply. The bound is a runaway guard far
                            // above any legitimate job's output, not a target.
                            if published >= MAX_DEBUG_BYTES {
                                continue;
                            }
                            partial.extend_from_slice(&buf[..n]);
                            let whole = match std::str::from_utf8(&partial) {
                                Ok(text) => text,
                                Err(error) if error.error_len().is_none() => {
                                    // Incomplete trailing sequence: wait for the rest.
                                    let valid = error.valid_up_to();
                                    let text =
                                        String::from_utf8_lossy(&partial[..valid]).into_owned();
                                    let carried = partial.split_off(valid);
                                    published += append(reader_debug.as_ref(), &text);
                                    partial = carried;
                                    continue;
                                }
                                Err(_) => {
                                    // Invalid UTF-8: replace, exactly as the lossy
                                    // decode did, and keep the byte count.
                                    published += append(
                                        reader_debug.as_ref(),
                                        &String::from_utf8_lossy(&partial),
                                    );
                                    partial.clear();
                                    continue;
                                }
                            };
                            published += append(reader_debug.as_ref(), whole);
                            partial.clear();
                        }
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            })
            .context("starting clamd output reader")?;
        // The reader owns the pipe before the daemon can write to it; otherwise a fast daemon
        // could fill the pipe with nobody draining it.
        let _ = ready_rx.recv();
        let mut session = Self {
            child: Mutex::new(Some(child)),
            scan_gate: std::sync::RwLock::new(()),
            config: config_path,
            startup: Startup::default(),
            debug,
            socket,
        };
        let deadline = Instant::now() + STARTUP;
        loop {
            if cancel.load(Ordering::Relaxed) {
                bail!("cancelled while starting clamd");
            }
            if Instant::now() >= deadline {
                bail!("clamd did not finish loading within {}s", STARTUP.as_secs());
            }
            if let Some(status) = session.take_status()? {
                bail!(
                    "clamd exited during startup: {status}; {}",
                    session.log_tail()
                );
            }
            // The daemon's debug output names the definitions it loaded; its log records the
            // limits it applied and that it is listening. Both are complete once it listens.
            // The session directory is the socket's parent; the log sits beside it.
            let log =
                fs::read_to_string(session.socket.with_file_name("clamd.log")).unwrap_or_default();
            let report = format!("{log}{}", session.debug_so_far());

            // The daemon's report is complete once it has printed its limits and its listening
            // line; only then is it asked to prove it answers.
            let listening = report.contains("Listening daemon");
            let parsed = parse_startup(&report);
            let gaps = parsed
                .as_ref()
                .map(|startup| startup_gaps(startup, snapshot, &limits));
            let ready = listening
                && parsed.is_some()
                && gaps.as_ref().is_some_and(|gaps| gaps.is_empty())
                && session.ping()?;
            if ready && let Some(startup) = parsed {
                session.startup = startup;
                return Ok(session);
            }
            thread::sleep(POLL);
        }
    }

    /// The daemon's exit status, when it has already exited during startup.
    fn take_status(&self) -> Result<Option<std::process::ExitStatus>> {
        let mut child = self.child.lock().expect("clamd child lock");
        match child.as_mut() {
            Some(child) => Ok(child.try_wait()?),
            None => Ok(None),
        }
    }

    fn exited(&self) -> Result<bool> {
        let mut child = self.child.lock().expect("clamd child lock");
        match child.as_mut() {
            Some(child) => Ok(child.try_wait()?.is_some()),
            None => Ok(true),
        }
    }

    /// The daemon's debug output so far. The reader thread keeps the stderr pipe drained and
    /// publishes what it has read, so this is what the daemon has written, not only what fits in
    /// the pipe.
    fn debug_so_far(&self) -> String {
        self.debug.lock().expect("debug lock").clone()
    }

    /// Where this scan's debug window starts: the debug output written before the
    /// command was sent. The daemon writes the metadata document while answering, so
    /// the document is in the bytes appended after this point. Each scan matches its
    /// own document by hash: a window can carry another concurrent scan's document
    /// harmlessly, and no shared cursor can advance past a document a concurrent scan
    /// has not yet read for its own reply.
    fn window_start(&self) -> usize {
        self.debug.lock().expect("debug lock").len()
    }

    /// Reads the metadata document the daemon wrote for the scan that just answered,
    /// matched to the object by its recorded SHA-256. `None` means no complete
    /// document matched; the caller then keeps the no-detail coverage rule.
    fn object_metadata(&self, before: usize, sha256: &str) -> Result<Option<scan::DaemonObject>> {
        let deadline = Instant::now() + METADATA_WAIT;
        loop {
            {
                let debug = self.debug.lock().expect("debug lock");
                let delta = debug.get(before..).unwrap_or("");
                if let Some(found) = scan::read_daemon_metadata(delta, sha256)?.0 {
                    return Ok(Some(found));
                }
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            thread::sleep(POLL);
        }
    }

    fn ping(&self) -> Result<bool> {
        let Some(reply) = self.exchange(b"zPING\0", Duration::from_secs(1))? else {
            return Ok(false);
        };
        Ok(reply == "PONG")
    }

    /// One command on its own connection. clamd closes a connection after it answers, so a new
    /// connection per command is the only way to read every reply. `None` means no complete reply
    /// arrived within `timeout`.
    fn exchange(&self, command: &[u8], timeout: Duration) -> Result<Option<String>> {
        let mut stream = match UnixStream::connect(&self.socket) {
            Ok(stream) => stream,
            Err(e)
                if e.kind() == io::ErrorKind::NotFound
                    || e.kind() == io::ErrorKind::ConnectionRefused =>
            {
                return Ok(None);
            }
            Err(e) => return Err(e).context("connecting to clamd"),
        };
        stream.set_read_timeout(Some(POLL))?;
        stream.set_write_timeout(Some(POLL))?;
        let deadline = Instant::now() + timeout;
        let mut written = 0;
        while written < command.len() {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            match stream.write(&command[written..]) {
                Ok(n) => written += n,
                Err(e) if is_wait(&e) => {}
                Err(e) => return Err(e).context("writing to clamd"),
            }
        }
        let mut reply = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            if Instant::now() >= deadline {
                return Ok(None);
            }
            match stream.read(&mut buf) {
                Ok(0) => bail!("clamd closed the connection before answering"),
                Ok(n) => {
                    reply.extend_from_slice(&buf[..n]);
                    if reply.contains(&TERMINATOR) {
                        return reply_line(&reply).map(Some);
                    }
                    if reply.len() > MAX_REPLY {
                        bail!("clamd reply exceeded {MAX_REPLY} bytes");
                    }
                }
                Err(e) if is_wait(&e) => {}
                Err(e) => return Err(e).context("reading from clamd"),
            }
        }
    }

    /// Reads one NUL-terminated reply, giving up when `cancel` is set or `timeout` passes.
    fn read_reply(
        stream: &mut UnixStream,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<Option<String>> {
        let deadline = Instant::now() + timeout;
        let mut reply = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            if cancel.load(Ordering::Relaxed) || Instant::now() >= deadline {
                return Ok(None);
            }
            match stream.read(&mut buf) {
                Ok(0) => bail!("clamd closed the connection before answering"),
                Ok(n) => {
                    reply.extend_from_slice(&buf[..n]);
                    if reply.contains(&TERMINATOR) {
                        return reply_line(&reply).map(Some);
                    }
                    if reply.len() > MAX_REPLY {
                        bail!("clamd reply exceeded {MAX_REPLY} bytes");
                    }
                }
                Err(e) if is_wait(&e) => {}
                Err(e) => return Err(e).context("reading from clamd"),
            }
        }
    }

    fn log_tail(&self) -> String {
        let text = self.debug_so_far();
        let lines: Vec<&str> = text.lines().rev().take(3).collect();
        lines.into_iter().rev().collect::<Vec<_>>().join(" | ")
    }

    /// Scans one frozen object through the daemon. A detection or an explicit limit alert is
    /// preserved; every other answer is incomplete coverage, because clamd does not report the
    /// per-object detail `clamscan` does.
    pub fn scan(
        &self,
        config: &ScanConfig,
        input: &Path,
        kind: ObjectKind,
        cancel: &AtomicBool,
    ) -> Result<Verdict> {
        let meta =
            fs::symlink_metadata(input).with_context(|| format!("reading {}", input.display()))?;
        if !meta.file_type().is_file() {
            bail!("{} is not a regular file", input.display());
        }
        let length = meta.len();
        let sha256 = scan::hash_file(input)?;
        let run = ScanRun {
            object: ScannedObject {
                offset: 0,
                length,
                sha256,
                file_type: None,
                contained: 0,
                outcome: Outcome::Clean,
                findings: Vec::new(),
                method: Some(METHOD_WHOLE_FILE.to_string()),
            },
            detection: false,
            coverage: Coverage::CompleteConfiguredInspection,
            detail: String::new(),
            gaps: Vec::new(),
        };
        if cancel.load(Ordering::Relaxed) {
            return Ok(Verdict {
                run: run.failed("cancelled before the scan completed"),
            });
        }
        if self.exited()? {
            return Ok(Verdict {
                run: run.failed("clamd exited before the scan"),
            });
        }
        // The daemon receives only the already-open frozen object, not a path into the job.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(input)
            .with_context(|| format!("opening {}", input.display()))?;
        let before = self.window_start();
        // Shared: concurrent scans hold the gate together; only a metadata-miss
        // re-scan takes it exclusively.
        let _shared = self.scan_gate.read().expect("scan gate lock");
        let reply = self.scan_fd(&file, config.timeout, cancel)?;
        drop(_shared);
        let mut object = self.object_metadata(before, &run.object.sha256)?;
        if object.is_none() && reply.is_some() && !run.detection {
            // No document matched: concurrent scans interleave their documents on
            // one debug stream, and the interleaving cannot always be reassembled.
            // Re-scan this one object under the exclusive gate, with no other
            // FILDES in flight, so its document arrives alone. A miss that stays a
            // miss records partial coverage, never an error.
            let _exclusive = self.scan_gate.write().expect("scan gate lock");
            let before = self.window_start();
            let reply = self.scan_fd(&file, config.timeout, cancel)?;
            object = self.object_metadata(before, &run.object.sha256)?;
            return Ok(Verdict {
                run: verdict(reply, run, length, kind, object),
            });
        }
        Ok(Verdict {
            run: verdict(reply, run, length, kind, object),
        })
    }

    /// Scans one chunk file through the chunk daemon. The same command and reply rules as
    /// `scan`; the daemon receives the range's descriptor, never a path into the job, and the
    /// range's offset and length are recorded on the returned object by the caller.
    pub fn scan_chunk(
        &self,
        config: &ScanConfig,
        input: &Path,
        cancel: &AtomicBool,
    ) -> Result<Verdict> {
        let meta =
            fs::symlink_metadata(input).with_context(|| format!("reading {}", input.display()))?;
        if !meta.file_type().is_file() {
            bail!("{} is not a regular file", input.display());
        }
        let length = meta.len();
        let sha256 = scan::hash_file(input)?;
        let run = ScanRun {
            object: ScannedObject {
                offset: 0,
                length,
                sha256,
                file_type: None,
                contained: 0,
                outcome: Outcome::Clean,
                findings: Vec::new(),
                method: Some(METHOD_CHUNKED.to_string()),
            },
            detection: false,
            coverage: Coverage::CompleteConfiguredInspection,
            detail: String::new(),
            gaps: Vec::new(),
        };
        if cancel.load(Ordering::Relaxed) {
            return Ok(Verdict {
                run: run.failed("cancelled before the scan completed"),
            });
        }
        if self.exited()? {
            return Ok(Verdict {
                run: run.failed("chunk clamd exited before the scan"),
            });
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(input)
            .with_context(|| format!("opening {}", input.display()))?;
        let before = self.window_start();
        // Ranges are scanned serially through the chunk daemon, so the shared gate
        // is uncontended; it keeps the same shape as the whole-file path.
        let _shared = self.scan_gate.read().expect("scan gate lock");
        let reply = self.scan_fd(&file, config.timeout, cancel)?;
        drop(_shared);
        let object = self.object_metadata(before, &run.object.sha256)?;
        Ok(Verdict {
            run: verdict(reply, run, length, ObjectKind::Leaf, object),
        })
    }

    /// Sends one descriptor to the daemon and reads its one reply. `None` means the daemon did
    /// not answer within `timeout` or before cancellation.
    fn scan_fd(
        &self,
        file: &File,
        timeout: Duration,
        cancel: &AtomicBool,
    ) -> Result<Option<String>> {
        // One connection, one command: the reply arrives whole or not at all. The command and
        // the descriptor are written once, then the reply is polled so cancellation is noticed
        // without waiting for the daemon to finish.
        let mut stream = UnixStream::connect(&self.socket).context("connecting to clamd")?;
        stream.set_read_timeout(Some(POLL))?;
        stream.set_write_timeout(Some(POLL))?;
        send_with_fd(&stream, b"zFILDES\0", file.as_raw_fd())?;
        let reply = Self::read_reply(&mut stream, timeout, cancel)?;
        if cancel.load(Ordering::Relaxed) {
            return Ok(None);
        }
        Ok(reply)
    }
}

/// Appends decoded text to the shared debug string and returns how many bytes
/// were appended. Publishing incrementally, instead of re-decoding the whole
/// buffer on every read, keeps the reader linear in the stream's size.
fn append(shared: &Mutex<String>, text: &str) -> usize {
    let mut guard = shared.lock().expect("debug lock");
    let bytes = text.len();
    guard.push_str(text);
    bytes
}

/// Turns one clamd reply into a run. A detection or an explicit limit alert is preserved.
/// A clean answer is complete coverage only when the daemon's own metadata document for
/// this scan proves what it inspected: the hash it recorded must match the object's and
/// nothing unenumerated may remain inside. Without that proof — no document, a hash
/// mismatch, parse errors or contained content the extraction worker should have named —
/// the answer stays incomplete coverage, exactly as `clamscan` evidence would.
fn verdict(
    reply: Option<String>,
    mut run: ScanRun,
    length: u64,
    kind: ObjectKind,
    object: Option<scan::DaemonObject>,
) -> ScanRun {
    let Some(reply) = reply else {
        return run.failed("clamd did not answer the scan");
    };
    // clamd prefixes a failure with the command it could not carry out and appends ERROR.
    if let Some(error) = reply.strip_suffix(" ERROR") {
        return run.failed(&format!(
            "clamd could not scan the object: {}",
            crate::protocol::terminal_text(error)
        ));
    }
    let Some((reported, verdict)) = reply.rsplit_once(": ") else {
        return run.failed(&format!(
            "clamd answered without a verdict: {}",
            crate::protocol::terminal_text(&reply)
        ));
    };
    if reported
        .strip_prefix("fd[")
        .and_then(|s| s.strip_suffix(']'))
        .and_then(|n| n.parse::<u32>().ok())
        .is_none()
    {
        return run.failed("clamd answered for an unexpected path");
    }
    if verdict == "OK" && length == 0 {
        // clamd does not name empty objects; a zero-byte scan is the same absence of content
        // `clamscan` calls "Empty file".
        run.object.outcome = Outcome::Empty;
        run.detail = "empty file: no content to inspect".to_string();
        return run;
    }
    if let Some(rest) = verdict.strip_suffix(" FOUND") {
        let mut findings = Vec::new();
        let mut detection = false;
        let mut limit = false;
        for alert in rest.split(", ") {
            if alert.starts_with(LIMIT_ALERT) {
                limit = true;
            } else {
                detection = true;
            }
            findings.push(alert.to_string());
        }
        run.object.findings = findings;
        run.detection = detection;
        run.coverage = Coverage::Partial;
        if detection {
            run.object.outcome = Outcome::Detection;
            run.detail = format!("signature match: {rest}");
        } else if limit {
            run.object.outcome = Outcome::Limit;
            run.detail = format!("inspection incomplete: {rest}");
        } else {
            return run.failed("clamd reported an unparsed alert");
        }
        run.gaps.push(run.detail.clone());
        return run;
    }
    if verdict == "OK"
        && let Some(object) = object
    {
        if object.sha256.as_deref() == Some(run.object.sha256.as_str())
            && object.parse_errors.is_empty()
            && object.contained == 0
            && object.alerts.is_empty()
        {
            // The daemon's own document proves it hashed these bytes and found nothing
            // inside it did not enumerate: the same proof clamscan's metadata gives.
            run.object.file_type = object.file_type;
            run.detail = "daemon metadata proved the inspected bytes and the engine's own account of what was inside".to_string();
            if kind == ObjectKind::Container {
                run.detail = "container bytes inspected without archive processing; members are enumerated by the extraction worker".to_string();
            }
            return run;
        }
    }
    let gap = if verdict == "OK" {
        OK_DETAIL_GAP.to_owned()
    } else {
        format!(
            "clamd answered {} without the per-object detail clamscan reports; coverage is partial",
            crate::protocol::terminal_text(verdict)
        )
    };
    run.coverage = Coverage::Partial;
    run.detail = gap.clone();
    run.gaps.push(gap);
    if kind == ObjectKind::Container {
        run.gaps.push(
            "container internals are enumerated by the extraction worker, not this scan"
                .to_string(),
        );
    }
    run
}

impl Drop for Session {
    fn drop(&mut self) {
        let Some(mut child) = self.child.get_mut().expect("clamd child lock").take() else {
            return;
        };
        // SAFETY: the child is this process's own unreaped child, so its pid cannot be reused
        // before it is reaped here.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            match child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => thread::sleep(POLL),
                _ => {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
            }
        }
        let _ = fs::remove_file(&self.socket);
        let _ = fs::remove_file(self.socket.with_file_name("clamd.pid"));
        let _ = fs::remove_file(&self.config);
    }
}

/// One of the job's shared daemons: the whole-file one, started before dispatch, or the chunked
/// one, started before the first oversized range. Both are stopped with the scanner that owns
/// them.
pub(crate) struct Shared {
    clamd: PathBuf,
    config: ScanConfig,
    snapshot: Snapshot,
    workers: u32,
    root: PathBuf,
    /// The limits this daemon enforces: whole-file by default, chunk limits for the chunk daemon.
    chunked: bool,
    session: OnceLock<Result<Session, String>>,
}

impl Shared {
    pub fn new(
        clamd: PathBuf,
        config: ScanConfig,
        snapshot: Snapshot,
        workers: u32,
        root: PathBuf,
    ) -> Self {
        Self {
            clamd,
            config,
            snapshot,
            workers,
            root,
            chunked: false,
            session: OnceLock::new(),
        }
    }

    /// The job's chunk daemon: the same daemon under the chunk limits, sized for one range at a
    /// time because oversized leaves are chunked serially.
    pub fn chunked(clamd: PathBuf, config: ScanConfig, snapshot: Snapshot, root: PathBuf) -> Self {
        Self {
            clamd,
            config,
            snapshot,
            workers: 1,
            root,
            chunked: true,
            session: OnceLock::new(),
        }
    }

    /// Starts the daemon for the job. Called once by the coordinator, under the job's control
    /// flag, after planning and before any object it answers is dispatched: `prepare_clamd` for
    /// the whole-file daemon, `prepare_chunks` for the chunk daemon. The outcome, success or
    /// failure, is kept for the rest of the job: there is no retry and no fallback backend.
    pub fn prepare(&self, cancel: &AtomicBool) {
        let _ = self.session.get_or_init(|| {
            Session::start(
                &self.clamd,
                &self.config,
                &self.snapshot,
                &self.root,
                self.workers,
                cancel,
                self.chunked,
            )
            .map_err(|e| format!("{e:#}"))
        });
    }

    /// Runs one whole-file inspection through the shared daemon and records every gap between
    /// what the daemon proved at startup and what the snapshot captured. The daemon is only
    /// read here: a job that never prepared it fails closed.
    pub fn inspect(&self, input: &Path, kind: ObjectKind, cancel: &AtomicBool) -> Result<ScanRun> {
        let Some(started) = self.session.get() else {
            bail!("clamd was not prepared before dispatch");
        };
        let session = match started {
            Ok(session) => session,
            Err(e) => bail!("{e}"),
        };
        let mut verdict = session.scan(&self.config, input, kind, cancel)?;
        // What the daemon proved at startup is the same for every object in the job; a
        // difference is recorded on each one so no object claims coverage the daemon did not
        // demonstrate.
        let mut gaps = startup_gaps(&session.startup, &self.snapshot, &self.limits());
        if !gaps.is_empty() {
            verdict.run.coverage = Coverage::Partial;
            verdict.run.detail = gaps[0].clone();
            verdict.run.gaps.append(&mut gaps);
        }
        Ok(verdict.run)
    }

    /// Runs one chunked range through the chunk daemon, which the coordinator starts before the
    /// first range and which answers every range of every oversized leaf in the job. A daemon
    /// that could not start has its error cached for the job, so every range fails with that
    /// same error: there is no retry and no fallback to `clamscan`. The range carries its offset
    /// and length on the object, so the evidence names the bytes inspected.
    pub fn inspect_chunk(
        &self,
        input: &Path,
        offset: u64,
        length: u64,
        cancel: &AtomicBool,
    ) -> Result<ScanRun> {
        let Some(started) = self.session.get() else {
            bail!("chunk clamd was not prepared before dispatch");
        };
        let session = match started {
            Ok(session) => session,
            Err(e) => bail!("{e}"),
        };
        let mut verdict = session.scan_chunk(&self.config, input, cancel)?;
        verdict.run.object.offset = offset;
        verdict.run.object.length = length;
        let mut gaps = startup_gaps(&session.startup, &self.snapshot, &self.limits());
        if !gaps.is_empty() {
            verdict.run.coverage = Coverage::Partial;
            verdict.run.detail = gaps[0].clone();
            verdict.run.gaps.append(&mut gaps);
        }
        Ok(verdict.run)
    }

    fn limits(&self) -> Limits {
        Limits::for_session(&self.config, self.chunked)
    }
}

impl crate::scan::WholeFile for Shared {
    fn inspect(&self, input: &Path, kind: ObjectKind, cancel: &AtomicBool) -> Result<ScanRun> {
        Shared::inspect(self, input, kind, cancel)
    }
}

impl crate::scan::Chunks for Shared {
    fn inspect_chunk(
        &self,
        input: &Path,
        offset: u64,
        length: u64,
        cancel: &AtomicBool,
    ) -> Result<ScanRun> {
        Shared::inspect_chunk(self, input, offset, length, cancel)
    }
}

/// The size limits one daemon session enforces. The whole-file daemon is given the same values as
/// the whole-file `clamscan`, and the chunk daemon the same values as a chunk `clamscan`.
struct Limits {
    file: u64,
    scan: u64,
    time_ms: u128,
}

impl Limits {
    fn for_session(config: &ScanConfig, chunked: bool) -> Self {
        if chunked {
            Self {
                file: config.chunk_bytes,
                scan: scan::chunk_scan_budget(config.chunk_bytes),
                time_ms: config.timeout.as_millis(),
            }
        } else {
            Self {
                file: config.clamd_scan_limit,
                scan: config.clamd_scan_limit,
                time_ms: config.timeout.as_millis(),
            }
        }
    }
}

/// The daemon's thread pool size for a job's worker count: one thread per concurrent inspection,
/// within the daemon's own bounds. `MaxThreads`, `MaxQueue` and the address space all use it.
fn threads(workers: u32) -> u32 {
    workers.clamp(1, MAX_THREADS)
}

/// The daemon configuration. Every option is either a fixed value or the same value the
/// `clamscan` invocation is given, so the two backends inspect under one configuration.
fn configuration(workers: u32, limits: &Limits) -> String {
    let mut out = String::new();
    let mut put = |line: String| {
        out.push_str(&line);
        out.push('\n');
    };
    put("LocalSocket /session/clamd.sock".to_string());
    // One thread per concurrent inspection this daemon answers, never fewer than one: the job's
    // worker count for the whole-file daemon, one for the chunk daemon.
    put(format!("MaxThreads {}", threads(workers)));
    put("DatabaseDirectory /session/db".to_string());
    // The frozen definitions are the only trust anchor the daemon is given.
    put("CVDCertsDirectory /session/db".to_string());
    put("TemporaryDirectory /tmp".to_string());
    put("LogFile /session/clamd.log".to_string());
    put("PidFile /session/clamd.pid".to_string());
    put("Foreground yes".to_string());
    put("Debug yes".to_string());
    // The daemon records the same per-object JSON document clamscan emits on its debug
    // stream; the session reads it back after each reply to prove what was inspected.
    put("GenerateMetadataJson yes".to_string());
    put("LogClean no".to_string());
    put("User clamav".to_string());
    put("LocalSocketMode 0600".to_string());
    put("SelfCheck 0".to_string());
    put("VirusEvent none".to_string());
    put("ScanArchive no".to_string());
    put("ScanPE yes".to_string());
    put("ScanELF yes".to_string());
    put("ScanOLE2 yes".to_string());
    put("ScanPDF yes".to_string());
    put("ScanSWF yes".to_string());
    put("ScanHTML yes".to_string());
    put("ScanMail yes".to_string());
    put("ScanPartialMessages no".to_string());
    put("PhishingSignatures yes".to_string());
    put("PhishingScanURLs no".to_string());
    put("HeuristicScanPrecedence no".to_string());
    put("StructuredDataDetection no".to_string());
    put("StructuredMinCreditCardCount 900".to_string());
    put("StructuredMinSSNCount 900".to_string());
    put("StructuredSSNFormatNormal yes".to_string());
    put("StructuredSSNFormatStripped no".to_string());
    put("StreamMaxLength 25M".to_string());
    put("MaxFileSize ".to_string() + &limits.file.to_string());
    put("MaxScanSize ".to_string() + &limits.scan.to_string());
    put("MaxFiles ".to_string() + &scan::MAX_SCAN_FILES.to_string());
    put("MaxRecursion ".to_string() + &scan::MAX_SCAN_RECURSION.to_string());
    put("MaxScanTime ".to_string() + &limits.time_ms.to_string());
    put(format!("MaxQueue {}", threads(workers)));
    put("AlertExceedsMax yes".to_string());
    put("AlertEncrypted yes".to_string());
    put("AlertEncryptedArchive yes".to_string());
    put("AlertEncryptedDoc yes".to_string());
    put("AlertOLE2Macros yes".to_string());
    put("AlertPartitionIntersection no".to_string());
    put("DetectPUA no".to_string());
    put("ExcludePUA none".to_string());
    put("IncludePUA none".to_string());
    put("Bytecode no".to_string());
    put("BytecodeSecurity TrustSigned".to_string());
    put("BytecodeTimeout 60000".to_string());
    put("OfficialDatabaseOnly no".to_string());
    put("CrossFilesystems no".to_string());
    put("DisableCache no".to_string());
    put("IdleTimeout 0".to_string());
    put("OnAccessPrevention no".to_string());
    put("OnAccessDisableDDD yes".to_string());
    put("OnAccessMountPath none".to_string());
    put("OnAccessExcludePath none".to_string());
    put("OnAccessExcludeUID 0".to_string());
    put("OnAccessExcludeUname none".to_string());
    put("OnAccessMaxThreads 5".to_string());
    put("OnAccessRetryAttempts 0".to_string());
    out
}

fn spawn(
    clamd: &Path,
    lib_dir: Option<&Path>,
    config: &Path,
    session_dir: &Path,
    limits: scan::SandboxLimits,
) -> Result<Child> {
    // The daemon's configuration names its socket, pidfile and log inside the sandbox; the host
    // location never reaches it. Its workspace holds the frozen definitions and nothing else of
    // the job: objects arrive as descriptors, never as paths. The configuration is bound by the
    // file, so the writable session directory cannot alias the controller's configuration bytes;
    // only the daemon's own copies (definitions, socket, log, pid) live in the session directory.
    let mounts = [
        scan::Mount {
            source: config,
            target: "/clamd.conf",
            writable: false,
        },
        scan::Mount {
            source: session_dir,
            target: "/session",
            writable: true,
        },
    ];
    let mut command = scan::sandboxed(
        clamd,
        lib_dir,
        &[
            OsStr::new("--config-file=/clamd.conf"),
            OsStr::new("--debug"),
        ],
        &mounts,
    );
    // clamd writes its debug report, including what it loaded, to stderr.
    command.stdout(Stdio::null()).stderr(Stdio::piped());
    // SAFETY: the closure only calls setrlimit, which is async-signal-safe.
    unsafe {
        command.pre_exec(move || scan::limit_resources(DAEMON_CPU_BUDGET_SECS, limits));
    }
    command
        .spawn()
        .with_context(|| format!("spawning {}", clamd.display()))
}

/// Writes one command and passes one descriptor with it (`SCM_RIGHTS`), in a single send.
fn send_with_fd(stream: &UnixStream, command: &[u8], fd: libc::c_int) -> Result<()> {
    let mut iov = libc::iovec {
        iov_base: command.as_ptr() as *mut libc::c_void,
        iov_len: command.len(),
    };
    // One cmsghdr carrying one int, padded to the alignment control data requires.
    let space =
        (std::mem::size_of::<libc::cmsghdr>() + std::mem::size_of::<libc::c_int>() + 7) & !7usize;
    let mut control = vec![0u64; space.div_ceil(8)];
    // SAFETY: control is large enough for one cmsghdr carrying one int, and is 8-byte aligned.
    unsafe {
        let header = control.as_mut_ptr() as *mut libc::cmsghdr;
        (*header).cmsg_len =
            std::mem::size_of::<libc::cmsghdr>() + std::mem::size_of::<libc::c_int>();
        (*header).cmsg_level = libc::SOL_SOCKET;
        (*header).cmsg_type = libc::SCM_RIGHTS;
        let data =
            (header as *mut u8).add(std::mem::size_of::<libc::cmsghdr>()) as *mut libc::c_int;
        data.write_unaligned(fd);
    }
    // The command goes first, then the descriptor in a message of its own: clamd reads the
    // command from the socket and the descriptor from the queue behind it. clamd drops a message
    // whose payload is empty, so the descriptor message carries one dummy byte.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    send_message(stream, &mut message)?;
    let dummy = [0u8; 1];
    let mut iov = libc::iovec {
        iov_base: dummy.as_ptr() as *mut libc::c_void,
        iov_len: dummy.len(),
    };
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr() as *mut libc::c_void;
    message.msg_controllen = (control.len() * 8) as _;
    send_message(stream, &mut message)
}

/// Sends one message, retrying only an interrupted call.
fn send_message(stream: &UnixStream, message: &mut libc::msghdr) -> Result<()> {
    loop {
        // SAFETY: message points at buffers alive for the call.
        let sent = unsafe { libc::sendmsg(stream.as_raw_fd(), message, libc::MSG_NOSIGNAL) };
        if sent >= 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error).context("sending a descriptor to clamd");
    }
}

fn is_wait(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::WouldBlock || e.kind() == io::ErrorKind::TimedOut
}

/// Copies the job's frozen definitions into the session directory. The daemon must not write to
/// the job's own copy, so it is given one it cannot reach.
fn copy_definitions(from: &Path, to: &Path) -> Result<()> {
    fs::create_dir(to).with_context(|| format!("creating {}", to.display()))?;
    let mut pending = vec![(from.to_path_buf(), to.to_path_buf())];
    let mut files = 0usize;
    while let Some((source, target)) = pending.pop() {
        let mut names: Vec<_> = fs::read_dir(&source)?
            .map(|entry| entry.map(|entry| entry.file_name()))
            .collect::<io::Result<_>>()?;
        names.sort();
        for name in names {
            let source = source.join(&name);
            let target = target.join(&name);
            let meta = fs::symlink_metadata(&source)?;
            if meta.file_type().is_dir() {
                fs::create_dir(&target)?;
                pending.push((source, target));
                continue;
            }
            if !meta.file_type().is_file() {
                bail!(
                    "definitions contain a non-regular entry: {}",
                    source.display()
                );
            }
            files += 1;
            if files > MAX_DEFINITION_FILES {
                bail!("definitions contain more than {MAX_DEFINITION_FILES} files");
            }
            fs::copy(&source, &target)?;
            // Freshness is read from the captured timestamps, so the copy keeps them.
            let modified = meta.modified()?;
            let times = fs::FileTimes::new()
                .set_accessed(modified)
                .set_modified(modified);
            File::options()
                .write(true)
                .open(&target)?
                .set_times(times)?;
        }
    }
    Ok(())
}

fn reply_line(reply: &[u8]) -> Result<String> {
    let end = reply
        .iter()
        .position(|&b| b == TERMINATOR)
        .ok_or_else(|| anyhow!("unterminated clamd reply"))?;
    String::from_utf8(reply[..end].to_vec()).map_err(|_| anyhow!("clamd reply is not UTF-8"))
}

/// Reads the daemon's startup report: the debug lines, the definitions it named as loaded, and
/// the limit lines it printed.
fn parse_startup(text: &str) -> Option<Startup> {
    let mut startup = Startup::default();
    let mut debug = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(DEBUG_PREFIX) {
            if let Some(name) = rest.strip_suffix(" loaded") {
                startup.loaded.push(name.to_string());
            }
            debug = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix("Limits: ")
            && let Some((name, value)) = rest.split_once(" limit set to ")
        {
            // The daemon ends each limit line with a full stop.
            let value = value.strip_suffix('.').unwrap_or(value);
            let value = value
                .strip_suffix(" bytes")
                .or_else(|| value.strip_suffix(" milliseconds"))
                .unwrap_or(value);
            startup.limits.push((name.to_string(), value.to_string()));
        }
    }
    // A daemon that has not printed its debug report or its limits has not finished loading.
    if !debug || startup.limits.is_empty() {
        return None;
    }
    Some(startup)
}

/// Checks that the startup report names the frozen signature databases and the captured limits.
fn startup_gaps(startup: &Startup, snapshot: &Snapshot, limits: &Limits) -> Vec<String> {
    let mut gaps = Vec::new();
    if startup.limits.is_empty() {
        gaps.push("clamd did not report the limits it applied; coverage is partial".to_string());
        return gaps;
    }
    for file in &snapshot.definitions.files {
        // The root of the frozen bundle is also CVDCertsDirectory. Its trust certificate is
        // included in the snapshot digest, but clamd does not report it as a loaded database.
        if file.name == "clamav.crt" {
            continue;
        }
        let named = startup
            .loaded
            .iter()
            .any(|loaded| loaded.ends_with(&format!("/{}", file.name)) || loaded == &file.name);
        if !named {
            gaps.push(format!(
                "clamd did not report loading frozen definition {}; coverage is partial",
                file.name
            ));
        }
    }
    let mut expected = vec![
        ("File size", limits.file),
        ("Global size", limits.scan),
        ("Files", scan::MAX_SCAN_FILES),
        ("Recursion level", scan::MAX_SCAN_RECURSION),
        ("Global time", limits.time_ms as u64),
    ];
    expected.sort();
    for (name, value) in expected {
        let found = startup
            .limits
            .iter()
            .find(|(limit, _)| limit == name)
            .map(|(_, value)| value.as_str());
        if found != Some(value.to_string().as_str()) {
            gaps.push(format!(
                "clamd applied {name} limit {}, not {value}; coverage is partial",
                found.unwrap_or("no")
            ));
        }
    }
    gaps
}

/// clamd prints `--version` on stdout and its errors on stderr; both are shown.
fn describe(out: &ProcessOutput) -> String {
    let text = format!(
        "{} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let text: String = text.trim().chars().take(400).collect();
    format!("{text} ({})", out.status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::{DefinitionFile, DefinitionSet};

    fn config() -> ScanConfig {
        ScanConfig {
            clamscan: "/c".into(),
            definitions: "/d".into(),
            lib_dir: None,
            max_file_bytes: 65536,
            clamd_scan_limit: 65536,
            chunk_bytes: 65536,
            chunk_overlap: 1024,
            max_definitions_age: Duration::from_secs(60),
            timeout: Duration::from_secs(20),
            clamd: Some("/sbin/clamd".into()),
            whole_file: None,
            chunks: None,
            scratch: None,
            state_root: "/st".into(),
        }
    }

    fn snapshot(files: &[&str]) -> Snapshot {
        Snapshot {
            engine: "1.5.4".into(),
            definitions: DefinitionSet {
                files: files
                    .iter()
                    .map(|name| DefinitionFile {
                        name: (*name).into(),
                        bytes: 1,
                        sha256: String::new(),
                    })
                    .collect(),
                digest: String::new(),
                bytes: 0,
                oldest_unix: 0,
                signed_unix: None,
            },
            captured_unix: 0,
            settings: Vec::new(),
            backend: Some(BACKEND.into()),
        }
    }

    const REPORT: &str = "\
LibClamAV debug: Loading databases from /session/db
LibClamAV debug: /session/db/report-only.ndb loaded
Limits: Global time limit set to 20000 milliseconds.
Limits: Global size limit set to 65536 bytes.
Limits: File size limit set to 65536 bytes.
Limits: Recursion level limit set to 4.
Limits: Files limit set to 1024.
";

    #[test]
    fn a_loaded_report_matching_the_frozen_definitions_and_limits_has_no_gaps() {
        let startup = parse_startup(REPORT).expect("parsed report");
        assert_eq!(startup.loaded, vec!["/session/db/report-only.ndb"]);
        assert!(
            startup_gaps(
                &startup,
                &snapshot(&["report-only.ndb"]),
                &Limits::for_session(&config(), false)
            )
            .is_empty(),
            "{:?}",
            startup_gaps(
                &startup,
                &snapshot(&["report-only.ndb"]),
                &Limits::for_session(&config(), false)
            )
        );
    }

    #[test]
    fn a_signed_bundle_does_not_require_a_loaded_line_for_its_trust_certificate() {
        let report = REPORT.replace(
            "LibClamAV debug: /session/db/report-only.ndb loaded",
            "LibClamAV debug: /session/db/main.cvd loaded\n\
             LibClamAV debug: /session/db/daily.cvd loaded\n\
             LibClamAV debug: /session/db/bytecode.cvd loaded",
        );
        let startup = parse_startup(&report).expect("parsed report");
        let bundle = snapshot(&["main.cvd", "daily.cvd", "bytecode.cvd", "clamav.crt"]);
        let gaps = startup_gaps(&startup, &bundle, &Limits::for_session(&config(), false));
        assert!(gaps.is_empty(), "{gaps:?}");
    }

    #[test]
    fn a_definition_the_daemon_did_not_name_is_a_gap() {
        let startup = parse_startup(REPORT).expect("parsed report");
        let gaps = startup_gaps(
            &startup,
            &snapshot(&["report-only.ndb", "extra.hdb"]),
            &Limits::for_session(&config(), false),
        );
        assert!(gaps.iter().any(|gap| gap.contains("extra.hdb")), "{gaps:?}");
    }

    #[test]
    fn a_limit_the_daemon_did_not_apply_is_a_gap() {
        let startup = parse_startup(REPORT).expect("parsed report");
        let config = ScanConfig {
            max_file_bytes: 1 << 20,
            clamd_scan_limit: 1 << 20,
            ..config()
        };
        let gaps = startup_gaps(
            &startup,
            &snapshot(&["report-only.ndb"]),
            &Limits::for_session(&config, false),
        );
        assert!(gaps.iter().any(|gap| gap.contains("File size")), "{gaps:?}");
    }

    #[test]
    fn a_report_without_limits_or_loading_has_not_finished() {
        assert!(parse_startup("LibClamAV debug: Initialized 1.5.4 engine\n").is_none());
        assert!(parse_startup("Limits: Files limit set to 1024.\n").is_none());
    }

    /// A daemon started for chunks is given one chunk as MaxFileSize and the chunk budget as
    /// MaxScanSize, never the whole-file limit.
    #[test]
    fn the_chunk_daemon_is_configured_with_the_chunk_limits() {
        let config = ScanConfig {
            max_file_bytes: 1 << 20,
            clamd_scan_limit: 1 << 20,
            chunk_bytes: 4096,
            ..config()
        };
        let chunked = Limits::for_session(&config, true);
        assert_eq!(chunked.file, 4096);
        assert_eq!(chunked.scan, crate::scan::chunk_scan_budget(4096));
        let text = configuration(1, &chunked);
        assert!(text.contains("MaxFileSize 4096\n"), "{text}");
        assert!(text.contains("MaxScanSize 8192\n"), "{text}");
        assert!(text.contains("MaxThreads 1\n"), "{text}");
        // The whole-file daemon keeps the captured whole-file limit.
        let whole = configuration(2, &Limits::for_session(&config, false));
        assert!(whole.contains("MaxFileSize 1048576\n"), "{whole}");
        assert!(whole.contains("MaxScanSize 1048576\n"), "{whole}");
    }

    /// A daemon that applied the whole-file limits does not prove the chunk limits, and the
    /// reverse: each session is held to the limits it was configured with.
    #[test]
    fn a_chunk_session_does_not_accept_whole_file_limits() {
        let startup = parse_startup(REPORT).expect("parsed report");
        let config = ScanConfig {
            max_file_bytes: 65536,
            clamd_scan_limit: 65536,
            chunk_bytes: 8192,
            ..config()
        };
        let gaps = startup_gaps(
            &startup,
            &snapshot(&["report-only.ndb"]),
            &Limits::for_session(&config, true),
        );
        assert!(gaps.iter().any(|gap| gap.contains("File size")), "{gaps:?}");
        assert!(
            gaps.iter().any(|gap| gap.contains("Global size")),
            "{gaps:?}"
        );
    }

    /// One reply parser serves both daemons: a chunk detection, a chunk limit alert, a chunk
    /// that answered without detail and one that never answered are classified exactly as a
    /// whole-file object is.
    fn verdict_run(reply: &str, length: u64) -> ScanRun {
        let run = ScanRun {
            object: ScannedObject {
                offset: 0,
                length,
                sha256: String::new(),
                file_type: None,
                contained: 0,
                outcome: Outcome::Clean,
                findings: Vec::new(),
                method: Some(METHOD_CHUNKED.to_string()),
            },
            detection: false,
            coverage: Coverage::CompleteConfiguredInspection,
            detail: String::new(),
            gaps: Vec::new(),
        };
        verdict(Some(reply.to_string()), run, length, ObjectKind::Leaf, None)
    }

    #[test]
    fn a_chunk_verdict_is_classified_like_a_whole_file_verdict() {
        let detection = verdict_run("fd[3]: Eicar-Signature FOUND", 4096);
        assert!(detection.detection);
        assert_eq!(detection.object.outcome, Outcome::Detection);
        assert_eq!(detection.coverage, Coverage::Partial);

        let limit = verdict_run("fd[3]: Heuristics.Limits.Exceeded.MaxScanSize FOUND", 4096);
        assert!(!limit.detection);
        assert_eq!(limit.object.outcome, Outcome::Limit);

        let opaque = verdict_run("fd[3]: OK", 4096);
        assert_eq!(opaque.coverage, Coverage::Partial);
        assert!(!opaque.gaps.is_empty());

        let error = verdict_run("fd[3]: ERROR", 4096);
        assert_eq!(error.object.outcome, Outcome::Error);

        let silent = verdict(
            None,
            verdict_run("fd[3]: OK", 4096),
            4096,
            ObjectKind::Leaf,
            None,
        );
        assert_eq!(silent.object.outcome, Outcome::Error);
        assert!(
            silent.detail.contains("did not answer"),
            "{}",
            silent.detail
        );
    }

    /// A fresh unjudged run with the given hash, so a test can pass it through `verdict`
    /// exactly once.
    fn object_run(sha256: &str) -> ScanRun {
        ScanRun {
            object: ScannedObject {
                offset: 0,
                length: 8192,
                sha256: sha256.to_string(),
                file_type: None,
                contained: 0,
                outcome: Outcome::Clean,
                findings: Vec::new(),
                method: Some(METHOD_CHUNKED.to_string()),
            },
            detection: false,
            coverage: Coverage::CompleteConfiguredInspection,
            detail: String::new(),
            gaps: Vec::new(),
        }
    }

    #[test]
    fn a_matching_metadata_document_proves_complete_coverage() {
        let run = verdict(
            Some("fd[3]: OK".to_string()),
            object_run("abc123"),
            8192,
            ObjectKind::Leaf,
            Some(scan::DaemonObject {
                sha256: Some("abc123".to_string()),
                file_type: Some("CL_TYPE_TEXT_ASCII".to_string()),
                parse_errors: Vec::new(),
                contained: 0,
                alerts: Vec::new(),
            }),
        );
        assert_eq!(run.coverage, Coverage::CompleteConfiguredInspection);
        assert!(run.gaps.is_empty());
        assert_eq!(run.object.file_type.as_deref(), Some("CL_TYPE_TEXT_ASCII"));
    }

    #[test]
    fn a_mismatched_metadata_document_keeps_the_gap() {
        let run = verdict(
            Some("fd[3]: OK".to_string()),
            object_run("abc123"),
            8192,
            ObjectKind::Leaf,
            Some(scan::DaemonObject {
                sha256: Some("deadbeef".to_string()),
                file_type: None,
                parse_errors: Vec::new(),
                contained: 0,
                alerts: Vec::new(),
            }),
        );
        assert_eq!(run.coverage, Coverage::Partial);
        assert!(!run.gaps.is_empty());
    }

    #[test]
    fn unenumerated_contained_content_keeps_the_gap() {
        let run = verdict(
            Some("fd[3]: OK".to_string()),
            object_run("abc123"),
            8192,
            ObjectKind::Leaf,
            Some(scan::DaemonObject {
                sha256: Some("abc123".to_string()),
                file_type: None,
                parse_errors: Vec::new(),
                contained: 2,
                alerts: Vec::new(),
            }),
        );
        assert_eq!(run.coverage, Coverage::Partial);
        assert!(!run.gaps.is_empty());
    }
}
