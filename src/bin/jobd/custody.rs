use anyhow::{Context, Result, bail};
use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;

use crate::fsutil;
use crate::lib_contract::{ExtractedObject, Extraction};
use crate::options::Config;

pub const ORIGINAL: &str = "original";
pub const OUTPUT: &str = "output";
const FROZEN: &str = "frozen.json";

pub struct Custody {
    jobs: OwnedFd,
    receipts: OwnedFd,
    _lock: Option<File>,
}

pub struct JobDirs {
    pub job: OwnedFd,
    pub original: OwnedFd,
    pub output: OwnedFd,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct FrozenFile {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
}

pub struct FrozenTree {
    pub files: Vec<FrozenFile>,
}

/// What custody holds for one selected original.
pub enum Published {
    /// The published original is present and passed every check; its digest.
    Intact(String),
    /// Nothing was published at that slot.
    Absent,
}

impl Custody {
    pub fn open(config: &Config) -> Result<Self> {
        fsutil::mkdir_private(&config.state)?;
        let state = fsutil::open_dir_nofollow(&config.state)?;
        if fsutil::mode(&state)? & 0o077 != 0 {
            bail!("state directory must not be accessible to other users");
        }
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(config.state.join("jobd.lock"))?;
        // SAFETY: lock holds a valid descriptor.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } < 0 {
            bail!(
                "another portstamp-jobd already owns {}",
                config.state.display()
            );
        }
        fsutil::mkdir_at(&state, "jobs", 0o700)?;
        fsutil::mkdir_at(&state, "receipts", 0o700)?;
        let jobs = fsutil::open_at(&state, "jobs", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let receipts = fsutil::open_at(&state, "receipts", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        Ok(Self {
            jobs,
            receipts,
            _lock: Some(lock),
        })
    }

    /// Creates the job's custody directories. The ledger row is committed before this runs, so a
    /// crash can leave a job without them; `ensure_job` completes that window on resume.
    pub fn create_job(&self, job: i64) -> Result<()> {
        let name = job.to_string();
        fsutil::mkdir_at(&self.jobs, &name, 0o700)?;
        let dir = fsutil::open_at(&self.jobs, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        fsutil::mkdir_at(&dir, ORIGINAL, 0o700)?;
        fsutil::mkdir_at(&dir, OUTPUT, 0o700)?;
        fsutil::fsync_dir(&dir)?;
        fsutil::fsync_dir(&self.jobs)?;
        Ok(())
    }

    /// Ensures the job's custody directories exist, completing a creation interrupted after the
    /// ledger row was committed. Only a missing directory is created: a component that is present
    /// but not a directory is refused rather than replaced.
    pub fn ensure_job(&self, job: i64) -> Result<()> {
        let name = job.to_string();
        match fsutil::mkdir_at(&self.jobs, &name, 0o700) {
            Ok(()) => fsutil::fsync_dir(&self.jobs)?,
            Err(e) if !is_exists(&e) => return Err(e),
            Err(_) => {}
        }
        let dir = fsutil::open_at(&self.jobs, &name, libc::O_RDONLY | libc::O_DIRECTORY, 0)
            .with_context(|| format!("opening job directory {name}"))?;
        let mut created = false;
        for sub in [ORIGINAL, OUTPUT] {
            match fsutil::mkdir_at(&dir, sub, 0o700) {
                Ok(()) => created = true,
                Err(e) if !is_exists(&e) => return Err(e),
                Err(_) => {}
            }
            let sub_dir = fsutil::open_at(&dir, sub, libc::O_RDONLY | libc::O_DIRECTORY, 0)
                .with_context(|| format!("opening job {name} {sub}"))?;
            if !fsutil::is_directory(&sub_dir)? {
                bail!("job {name} {sub} is not a directory");
            }
        }
        if created {
            fsutil::fsync_dir(&dir)?;
        }
        Ok(())
    }

    pub fn reopen(config: &Config) -> Result<Self> {
        let state = fsutil::open_dir_nofollow(&config.state)?;
        let jobs = fsutil::open_at(&state, "jobs", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let receipts = fsutil::open_at(&state, "receipts", libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        Ok(Self {
            jobs,
            receipts,
            _lock: None,
        })
    }

    pub fn ledger_path(&self, config: &Config) -> PathBuf {
        config.state.join("ledger.sqlite3")
    }

    pub fn job(&self, job: i64) -> Result<JobDirs> {
        let dir = fsutil::open_at(
            &self.jobs,
            &job.to_string(),
            libc::O_RDONLY | libc::O_DIRECTORY,
            0,
        )?;
        let original = fsutil::open_at(&dir, ORIGINAL, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        let output = fsutil::open_at(&dir, OUTPUT, libc::O_RDONLY | libc::O_DIRECTORY, 0)?;
        Ok(JobDirs {
            job: dir,
            original,
            output,
        })
    }

    /// Removes the previous attempt's derived tree. Each source gets its own directory when its
    /// extraction starts.
    pub fn clear_output(&self, job: i64) -> Result<()> {
        let dirs = self.job(job)?;
        for name in fsutil::dir_entries(&dirs.output)? {
            let path = format!("/proc/self/fd/{}/{name}", dirs.output.as_raw_fd());
            let meta = fs::symlink_metadata(&path)?;
            if meta.is_dir() {
                fs::remove_dir_all(&path)?;
            } else {
                fs::remove_file(&path)?;
            }
        }
        fsutil::fsync_dir(&dirs.output)?;
        Ok(())
    }

    /// The single custody check for a job's original. A published original is never re-read from
    /// intake or replaced: it must be present at its selected size and, once a digest is
    /// recorded, at that digest. An original whose digest was never recorded (a crash between
    /// publication and the ledger write) is adopted only when its exact size matches the
    /// selection. `Absent` is the only answer that permits staging, and only the caller knows
    /// whether the job may still stage.
    pub fn check_original(
        &self,
        job: i64,
        seq: usize,
        expected: u64,
        recorded: &str,
    ) -> Result<Published> {
        let dirs = self.job(job)?;
        let name = format!("{seq:04}");
        let mut handle = match fsutil::open_regular_at(&dirs.original, &name) {
            Ok(handle) => handle,
            Err(e) if is_not_found(&e) => return Ok(Published::Absent),
            Err(e) => return Err(e.context("the staged original cannot be opened")),
        };
        if fsutil::file_size(&handle)? != expected {
            bail!("the staged original no longer has its selected size");
        }
        let sha = fsutil::hash_reader(&mut handle)?;
        if !recorded.is_empty() && sha != recorded {
            bail!("the staged original no longer matches its recorded digest");
        }
        Ok(Published::Intact(sha))
    }

    /// Opens one published original for the delivery handoff. The caller has already checked the
    /// recorded digest; this checks the exact size and refuses a second link, so the descriptor
    /// handed to the uploader names the one file the ledger binds.
    pub fn open_original(&self, job: i64, seq: usize, expected: u64) -> Result<File> {
        let dirs = self.job(job)?;
        let name = format!("{seq:04}");
        let file = fsutil::open_regular_at(&dirs.original, &name)?;
        if fsutil::nlink(&file)? != 1 {
            bail!("original {seq} has extra links");
        }
        if fsutil::file_size(&file)? != expected {
            bail!("original {seq} no longer has its selected size");
        }
        Ok(file)
    }

    pub fn stage(
        &self,
        job: i64,
        seq: usize,
        source: &mut File,
        expected: u64,
        stop: &std::sync::atomic::AtomicBool,
    ) -> Result<String> {
        let dirs = self.job(job)?;
        let name = format!("{seq:04}");
        let tmp = format!(".{name}.partial");
        let _ = fsutil::unlink_at(&dirs.original, &tmp);
        let mut dst = fsutil::create_file_at(&dirs.original, &tmp)?;
        let copied = match fsutil::copy_hash(source, &mut dst, Some(expected), stop) {
            Ok(copied) => copied,
            Err(e) => {
                // A stop leaves an unpublished partial only; it is never renamed into custody.
                let _ = fsutil::unlink_at(&dirs.original, &tmp);
                return Err(e.into());
            }
        };
        let (sha256, bytes) = copied;
        if bytes != expected {
            let _ = fsutil::unlink_at(&dirs.original, &tmp);
            bail!("source changed while staging");
        }
        dst.sync_all()?;
        drop(dst);
        fsutil::rename_at(&dirs.original, &tmp, &name)?;
        fsutil::fsync_dir(&dirs.original)?;
        Ok(sha256)
    }

    /// Walks the frozen tree from the directory descriptor only, so no path component can be
    /// swapped for a symlink between validation and hashing. Each source's manifest describes
    /// the slots in its own directory; a slot the manifest does not claim is never published.
    pub fn freeze(&self, job: i64, sources: &[(usize, Extraction)]) -> Result<FrozenTree> {
        let dirs = self.job(job)?;
        let mut files = Vec::new();
        let mut seen = BTreeSet::new();
        for (file_seq, extraction) in sources {
            let source = fsutil::open_at(
                &dirs.output,
                &format!("{file_seq:04}"),
                libc::O_RDONLY | libc::O_DIRECTORY,
                0,
            )?;
            if !fsutil::is_directory(&source)? {
                bail!("derived source {file_seq:04} is not a directory");
            }
            let mut claimed = BTreeSet::new();
            for object in &extraction.objects {
                let name = object.id.to_string();
                if !claimed.insert(name.clone()) {
                    bail!("duplicate frozen path");
                }
                let rel = object_path(*file_seq, object)?;
                if !seen.insert(rel.clone()) {
                    bail!("duplicate frozen path");
                }
                let (mut file, bytes) = open_beneath(&dirs.output, &rel)?;
                let sha256 = fsutil::hash_reader(&mut file)?;
                files.push(FrozenFile {
                    name: rel,
                    bytes,
                    sha256,
                });
            }
            for name in fsutil::dir_entries(&source)? {
                if !claimed.contains(&name) {
                    fsutil::unlink_at(&source, &name)?;
                }
            }
            fsutil::fsync_dir(&source)?;
        }
        files.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        let tree = FrozenTree { files };
        fsutil::write_atomic(&dirs.job, FROZEN, &serde_json::to_vec(&tree.files)?)?;
        Ok(tree)
    }

    /// The controller-published frozen manifest without re-reading the tree. This is only for
    /// constructing a release request or rechecking its binding; `validate_frozen` is the custody
    /// check, and release verification calls it before issuing a capability.
    pub fn frozen_manifest(&self, job: i64) -> Result<Vec<FrozenFile>> {
        let dirs = self.job(job)?;
        let bytes = fsutil::read_at(&dirs.job, FROZEN)?.context("frozen manifest missing")?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn validate_frozen(&self, job: i64) -> Result<FrozenTree> {
        let dirs = self.job(job)?;
        let rows = self.frozen_manifest(job)?;
        let mut files = Vec::with_capacity(rows.len());
        for row in rows {
            let FrozenFile {
                name,
                bytes,
                sha256,
            } = row;
            let (mut file, actual) = open_beneath(&dirs.output, &name)?;
            if actual != bytes {
                bail!("frozen file size changed");
            }
            if fsutil::hash_reader(&mut file)? != sha256 {
                bail!("frozen file content changed");
            }
            files.push(FrozenFile {
                name,
                bytes,
                sha256,
            });
        }
        Ok(FrozenTree { files })
    }

    pub fn write_receipt(&self, name: &str, bytes: &[u8]) -> Result<()> {
        if !valid_receipt_name(name) {
            bail!("unsafe receipt name");
        }
        fsutil::write_atomic(&self.receipts, name, bytes)
    }

    pub fn read_receipt(&self, name: &str) -> Result<Option<Vec<u8>>> {
        if !valid_receipt_name(name) {
            bail!("unsafe receipt name");
        }
        fsutil::read_at(&self.receipts, name)
    }
}

/// Derived files are addressed by numeric identifier, never by archive member name.
fn valid_receipt_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// Each source expands into its own namespace, because every extractor invocation numbers its
/// objects from zero. jobd adopts a derived file only by this controller-computed path.
pub fn object_path(file_seq: usize, object: &ExtractedObject) -> Result<String> {
    Ok(format!("{file_seq:04}/{}", object.id))
}

pub fn source_dir(config: &Config, job: i64, file_seq: usize) -> PathBuf {
    output_dir(config, job).join(format!("{file_seq:04}"))
}

pub fn open_how(flags: libc::c_int) -> libc::open_how {
    // SAFETY: open_how is a plain C struct of integers where zero is the documented default.
    let mut how: libc::open_how = unsafe { std::mem::zeroed() };
    how.flags = flags as u64;
    how.resolve = libc::RESOLVE_BENEATH | libc::RESOLVE_NO_SYMLINKS | libc::RESOLVE_NO_XDEV;
    how
}

fn open_beneath(root: &OwnedFd, rel: &str) -> Result<(File, u64)> {
    let mut how = open_how(libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK);
    let c = fsutil::cstr(rel.as_bytes())?;
    // SAFETY: c is NUL-terminated; root is an open directory descriptor; how is a valid open_how.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root.as_raw_fd(),
            c.as_ptr(),
            &mut how,
            std::mem::size_of::<libc::open_how>(),
        ) as libc::c_int
    };
    if fd < 0 {
        return Err(fsutil::errno()).with_context(|| format!("opening frozen {rel}"));
    }
    // SAFETY: fd is a fresh owned descriptor.
    let fd: OwnedFd = unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) };
    if !fsutil::is_regular(&fd)? {
        bail!("frozen {rel} is not a regular file");
    }
    if fsutil::nlink(&fd)? != 1 {
        bail!("frozen {rel} has extra links");
    }
    let bytes = fsutil::file_size(&fd)?;
    Ok((File::from(fd), bytes))
}

fn is_exists(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists)
}

fn is_not_found(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}

pub fn output_dir(config: &Config, job: i64) -> PathBuf {
    config.state.join("jobs").join(job.to_string()).join(OUTPUT)
}

pub fn original_dir(config: &Config, job: i64) -> PathBuf {
    config
        .state
        .join("jobs")
        .join(job.to_string())
        .join(ORIGINAL)
}
