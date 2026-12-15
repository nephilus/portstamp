//! Durable, private upload state for one authorization.
//!
//! A checkpoint directory is named for the authorization binding (request id, destination and
//! bound release manifest), opened with `O_NOFOLLOW`, owned by the uploader account and mode
//! 0700. One advisory lock per directory plus one keyed by the authorization fence concurrent
//! handoffs; the kernel drops them when the process exits, so a restart can resume. Files are
//! written with a 0600 temporary file, fsynced, renamed over the target and followed by a
//! directory fsync.
//!
//! The checkpoint holds one transport's resumable progress: an OCI upload-session location and
//! its confirmed/submitted offsets, an S3 multipart upload id, its transport part size and the
//! part numbers the endpoint reported stored, or an NFS object's final location and the bytes
//! durably written to its resumable part file.
//! It also holds the exact bounded manifest bytes and digest it was about to commit. It never
//! holds the destination credential, the capability bearer, payload bytes or a receipt. A
//! resumable location is itself sensitive, which is why the state directory lives on the
//! encrypted volume and is readable only by this account.

use anyhow::{Context, Result, ensure};
use portstamp::release::is_lower_hex;
use portstamp::uploader::DeliveryHeader;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::destination::destination_base;

const MAX_LOCATION_BYTES: usize = 8 * 1024;
/// JSON escaping can double a location's length, so the file bound leaves room for the other
/// fields while still capping what a corrupted checkpoint can make this process allocate.
const MAX_PROGRESS_BYTES: usize = MAX_LOCATION_BYTES * 2 + 256;
const MAX_META_BYTES: usize = 256;
/// The pinned bytes are the exact commit object a transport would write, never a receipt or
/// payload blob. The OCI registry client keeps its own smaller manifest limit; an S3 commit
/// document names every transport part and can legitimately be larger than an OCI manifest.
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const MANIFEST_DIGEST_BYTES: usize = 7 + 64;
const MAX_MANIFEST_INTENT_BYTES: usize = MANIFEST_DIGEST_BYTES + 1 + MAX_MANIFEST_BYTES;
const MAX_DIGEST_BYTES: usize = 71;
/// An S3 multipart-progress record is small: one destination location, one upload id, the
/// transport part size and the ascending numbers the endpoint reported. Even the maximum part
/// count stays far below this.
const MAX_S3_PROGRESS_BYTES: usize = 2 * 1024 * 1024;
const MAX_S3_DONE: usize = 65_536;
/// An S3 multipart upload id is an opaque server token. S3's own ids are far shorter; this bound
/// keeps a corrupted checkpoint from asking this process to replay an enormous value.
const MAX_UPLOAD_ID_BYTES: usize = 2048;
/// An NFS progress record is one destination location, the transport chunk size and two byte
/// counters, so it needs only the location bound plus room for the numbers.
const MAX_NFS_PROGRESS_BYTES: usize = MAX_LOCATION_BYTES + 256;
/// A capability cannot authorize a request after it expires, so its checkpoint is dead once the
/// expiry plus this grace period has passed. The grace covers a lost confirmation and a retry.
const RETENTION_SECS: u64 = 7 * 24 * 60 * 60;
/// A directory left between `mkdirat` and its lock is not safe to delete immediately: another
/// process may still be initializing it. After this age it is a crash leftover.
const ORPHAN_AGE_SECS: u64 = 60 * 60;
const RETAINED_META: &str = "meta";
const RETAINED_MANIFEST: &str = "manifest";
const LOCK_FILE: &str = ".lock";

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// One blob upload's recoverable position. `confirmed` is the registry-confirmed byte count,
/// `submitted` the byte count already placed on the wire for that session.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UploadProgress {
    pub location: String,
    pub confirmed: u64,
    pub submitted: u64,
}

/// One S3 object's recoverable multipart position: the destination-scoped final object location,
/// the endpoint's multipart upload id, the transport part size the session was planned with, and
/// the part numbers the endpoint reported stored. A resume rechecks those parts with ListParts;
/// the list is an optimization, because the endpoint's own listing is authoritative.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3Progress {
    pub key: String,
    pub upload_id: String,
    pub part_bytes: u64,
    pub done: Vec<u32>,
}

/// One NFS object's recoverable position: the destination-scoped final object location, the
/// transport chunk size the part was written with, the whole-object byte size and the bytes
/// durably written to the hidden part file. The part file itself is deterministic from the
/// authorization binding and the object digest.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NfsProgress {
    pub location: String,
    pub part_bytes: u64,
    pub done: u64,
    pub bytes: u64,
}

/// The exact OCI manifest bytes whose blobs an earlier attempt verified, plus their digest.
pub struct ManifestIntent {
    pub digest: String,
    pub bytes: Vec<u8>,
}

pub struct Checkpoint {
    path: PathBuf,
    root_path: PathBuf,
    root: File,
    dir: File,
    _lock: File,
    /// Held for the whole handoff and keyed by the authorization alone, so two capabilities for
    /// the same request cannot run concurrently even if they bind different manifests.
    _auth_lock: File,
    base: String,
    /// The authorization binding derived from the request, destination and manifest digest.
    binding: String,
}

impl Checkpoint {
    /// Opens and locks the checkpoint for the binding named by `header`. The caller must keep the
    /// returned value alive until jobd has recorded the terminal delivery result.
    pub fn open(state_dir: &Path, header: &DeliveryHeader) -> Result<Self> {
        header.validate()?;
        ensure!(
            state_dir.is_absolute(),
            "the uploader state directory must be absolute"
        );
        // The base is the prefix every resumable upload location must stay under. It is derived
        // from the destination scheme, so the checkpoint itself does not assume a transport.
        let base = destination_base(&header.destination)
            .context("the checkpoint requires a bound destination")?;
        // SAFETY: geteuid has no preconditions and cannot fail.
        let euid = unsafe { libc::geteuid() };
        let root = open_root(state_dir, euid)?;
        let auth_lock = open_auth_lock(&root, &header.request_id, euid)?;
        lock_exclusive(&auth_lock).with_context(|| {
            format!(
                "another handoff holds the checkpoint lock for authorization {}",
                header.request_id
            )
        })?;
        let binding = binding_hex(header);
        let (dir, created) = open_or_create_dir(&root, &binding, euid)?;
        if created {
            sync_dir(root.as_raw_fd()).context("syncing the state directory")?;
        }
        let lock = open_lock(&dir)?;
        lock_exclusive(&lock).with_context(|| {
            format!(
                "another handoff holds the checkpoint lock for authorization {}",
                header.request_id
            )
        })?;
        let mut checkpoint = Self {
            path: state_dir.join(&binding),
            root_path: state_dir.to_owned(),
            root,
            dir,
            _lock: lock,
            _auth_lock: auth_lock,
            base,
            binding,
        };
        checkpoint.remove_temporary_files();
        checkpoint.record_expiry(header.expires_unix)?;
        checkpoint.prune_expired(&checkpoint.binding, euid);
        Ok(checkpoint)
    }

    /// The authorization binding. It is unique per authorization and safe as a filename
    /// component, so a transport can scope resumable state to one authorization.
    pub fn binding(&self) -> &str {
        &self.binding
    }

    /// Returns the recoverable progress for one blob digest, if a valid checkpoint exists.
    pub fn blob(&self, digest: &str) -> Option<UploadProgress> {
        let name = blob_name(digest).ok()?;
        let bytes = read_file_at(self.dir.as_raw_fd(), &name, MAX_PROGRESS_BYTES).ok()??;
        let progress: UploadProgress = serde_json::from_slice(&bytes).ok()?;
        self.validate_progress(&progress).ok()?;
        Some(progress)
    }

    /// Durably records one blob's upload-session location and offsets.
    pub fn save_blob(&mut self, digest: &str, progress: &UploadProgress) -> Result<()> {
        let name = blob_name(digest)?;
        self.validate_progress(progress)?;
        let bytes = serde_json::to_vec(progress).context("encoding blob progress")?;
        ensure!(
            bytes.len() <= MAX_PROGRESS_BYTES,
            "blob progress exceeds the checkpoint limit"
        );
        self.write_atomic(&name, &bytes)
    }

    /// Drops one blob's progress after the registry confirmed the exact bytes.
    pub fn clear_blob(&mut self, digest: &str) -> Result<()> {
        let name = blob_name(digest)?;
        match unlink_at(self.dir.as_raw_fd(), &name) {
            Ok(()) => sync_dir(self.dir.as_raw_fd()).context("syncing blob progress removal"),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).context("removing blob progress"),
        }
    }

    /// Returns the recoverable S3 part intent for one object digest, if a valid record exists.
    pub fn s3(&self, digest: &str) -> Option<S3Progress> {
        let name = s3_name(digest).ok()?;
        let bytes = read_file_at(self.dir.as_raw_fd(), &name, MAX_S3_PROGRESS_BYTES).ok()??;
        let progress: S3Progress = serde_json::from_slice(&bytes).ok()?;
        self.validate_s3(&progress).ok()?;
        Some(progress)
    }

    /// Durably records one S3 object's multipart upload id and stored part numbers.
    pub fn save_s3(&mut self, digest: &str, progress: &S3Progress) -> Result<()> {
        let name = s3_name(digest)?;
        self.validate_s3(progress)?;
        let bytes = serde_json::to_vec(progress).context("encoding S3 part progress")?;
        ensure!(
            bytes.len() <= MAX_S3_PROGRESS_BYTES,
            "S3 part progress exceeds the checkpoint limit"
        );
        self.write_atomic(&name, &bytes)
    }

    /// Drops one S3 object's multipart progress once its session was aborted or is unusable.
    pub fn clear_s3(&mut self, digest: &str) -> Result<()> {
        let name = s3_name(digest)?;
        match unlink_at(self.dir.as_raw_fd(), &name) {
            Ok(()) => sync_dir(self.dir.as_raw_fd()).context("syncing S3 progress removal"),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).context("removing S3 progress"),
        }
    }

    /// Returns the recoverable NFS part position for one object digest, if a valid record exists.
    pub fn nfs(&self, digest: &str) -> Option<NfsProgress> {
        let name = nfs_name(digest).ok()?;
        let bytes = read_file_at(self.dir.as_raw_fd(), &name, MAX_NFS_PROGRESS_BYTES).ok()??;
        let progress: NfsProgress = serde_json::from_slice(&bytes).ok()?;
        self.validate_nfs(&progress).ok()?;
        Some(progress)
    }

    /// Durably records one NFS object's final location and the bytes written to its part file.
    pub fn save_nfs(&mut self, digest: &str, progress: &NfsProgress) -> Result<()> {
        let name = nfs_name(digest)?;
        self.validate_nfs(progress)?;
        let bytes = serde_json::to_vec(progress).context("encoding NFS part progress")?;
        ensure!(
            bytes.len() <= MAX_NFS_PROGRESS_BYTES,
            "NFS part progress exceeds the checkpoint limit"
        );
        self.write_atomic(&name, &bytes)
    }

    /// Drops one NFS object's part progress once its record is unusable.
    pub fn clear_nfs(&mut self, digest: &str) -> Result<()> {
        let name = nfs_name(digest)?;
        match unlink_at(self.dir.as_raw_fd(), &name) {
            Ok(()) => sync_dir(self.dir.as_raw_fd()).context("syncing NFS progress removal"),
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error).context("removing NFS progress"),
        }
    }

    /// The exact OCI manifest a previous attempt was about to commit or did commit. Retaining the
    /// bytes, not only the digest, lets a retry resend the pinned artifact even when the freshly
    /// rendered receipt has changed; all blobs it references were verified before it was saved.
    pub fn manifest_intent(&self) -> Result<Option<ManifestIntent>> {
        let Some(stored) = read_file_at(
            self.dir.as_raw_fd(),
            RETAINED_MANIFEST,
            MAX_MANIFEST_INTENT_BYTES,
        )
        .context("reading the pinned OCI manifest intent")?
        else {
            return Ok(None);
        };
        let prefix = MANIFEST_DIGEST_BYTES + 1;
        ensure!(
            stored.len() > prefix,
            "the checkpoint's OCI manifest intent is truncated"
        );
        ensure!(
            stored.get(MANIFEST_DIGEST_BYTES) == Some(&b'\n'),
            "the checkpoint's OCI manifest intent is malformed"
        );
        let digest = std::str::from_utf8(&stored[..MANIFEST_DIGEST_BYTES])
            .context("the checkpoint's OCI manifest digest is not text")?;
        ensure!(
            is_sha256_digest(digest),
            "the checkpoint's OCI manifest digest is invalid"
        );
        let bytes = &stored[prefix..];
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_MANIFEST_BYTES,
            "the checkpoint's OCI manifest bytes are empty or oversized"
        );
        let observed = format!("sha256:{}", hex_bytes(&Sha256::digest(bytes)));
        ensure!(
            observed == digest,
            "the checkpoint's OCI manifest digest does not match its bytes"
        );
        Ok(Some(ManifestIntent {
            digest: digest.to_owned(),
            bytes: bytes.to_vec(),
        }))
    }

    /// Saves the exact OCI manifest bytes and their derived digest before the manifest PUT. The
    /// digest is validated against the bytes, so a corrupted intent cannot be replayed. A crash
    /// after the PUT but before jobd records the result leaves recoverable intent.
    pub fn save_manifest(&mut self, digest: &str, bytes: &[u8]) -> Result<()> {
        ensure!(
            is_sha256_digest(digest),
            "the expected OCI manifest digest is not a sha256 digest"
        );
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_MANIFEST_BYTES,
            "the OCI manifest is empty or exceeds the checkpoint limit"
        );
        let observed = format!("sha256:{}", hex_bytes(&Sha256::digest(bytes)));
        ensure!(
            observed == digest,
            "the OCI manifest digest does not match the manifest bytes"
        );
        let mut stored = Vec::with_capacity(digest.len() + 1 + bytes.len());
        stored.extend_from_slice(digest.as_bytes());
        stored.push(b'\n');
        stored.extend_from_slice(bytes);
        self.write_atomic(RETAINED_MANIFEST, &stored)
    }

    /// Clears delivery intent after jobd acknowledged the terminal result. The directory and its
    /// expiry metadata stay behind for safe pruning.
    pub fn delivered(&mut self) -> Result<()> {
        let entries = std::fs::read_dir(&self.path).context("reading the checkpoint directory")?;
        let mut removed = false;
        for entry in entries {
            let entry = entry.context("reading a checkpoint entry")?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name == RETAINED_MANIFEST
                || is_blob_name(name)
                || is_s3_name(name)
                || is_nfs_name(name)
            {
                match std::fs::remove_file(entry.path()) {
                    Ok(()) => removed = true,
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(error) => return Err(error).context("clearing completed checkpoint state"),
                }
            }
        }
        if removed {
            sync_dir(self.dir.as_raw_fd()).context("syncing completed checkpoint cleanup")?;
        }
        Ok(())
    }

    fn validate_progress(&self, progress: &UploadProgress) -> Result<()> {
        ensure!(
            !progress.location.is_empty() && progress.location.len() <= MAX_LOCATION_BYTES,
            "the checkpoint upload location is not bounded"
        );
        ensure!(
            !progress.location.chars().any(char::is_control)
                && progress.location == progress.location.trim(),
            "the checkpoint upload location contains unsupported characters"
        );
        ensure!(
            progress.location.starts_with(&self.base)
                && progress
                    .location
                    .as_bytes()
                    .get(self.base.len())
                    .is_some_and(|byte| matches!(byte, b'/' | b'?')),
            "the checkpoint upload location is outside the bound destination"
        );
        ensure!(
            progress.confirmed <= progress.submitted,
            "the checkpoint confirms more bytes than were submitted"
        );
        Ok(())
    }

    fn validate_nfs(&self, progress: &NfsProgress) -> Result<()> {
        ensure!(
            !progress.location.is_empty()
                && progress.location.len() <= MAX_LOCATION_BYTES
                && !progress.location.chars().any(char::is_control)
                && progress.location == progress.location.trim(),
            "the checkpoint NFS object location is not bounded"
        );
        ensure!(
            progress.location.starts_with(&self.base)
                && progress
                    .location
                    .as_bytes()
                    .get(self.base.len())
                    .is_some_and(|byte| *byte == b'/'),
            "the checkpoint NFS object location is outside the bound destination"
        );
        ensure!(
            progress.part_bytes > 0 && progress.part_bytes <= crate::options::MAX_CHUNK_BYTES,
            "the checkpoint NFS part size is not bounded"
        );
        ensure!(
            progress.done <= progress.bytes,
            "the checkpoint NFS progress exceeds the object size"
        );
        Ok(())
    }

    fn validate_s3(&self, progress: &S3Progress) -> Result<()> {
        ensure!(
            !progress.key.is_empty()
                && progress.key.len() <= MAX_LOCATION_BYTES
                && !progress.key.chars().any(char::is_control)
                && progress.key == progress.key.trim(),
            "the checkpoint S3 object location is not bounded"
        );
        ensure!(
            progress.key.starts_with(&self.base)
                && progress
                    .key
                    .as_bytes()
                    .get(self.base.len())
                    .is_some_and(|byte| *byte == b'/'),
            "the checkpoint S3 object location is outside the bound destination"
        );
        ensure!(
            !progress.upload_id.is_empty()
                && progress.upload_id.len() <= MAX_UPLOAD_ID_BYTES
                && progress
                    .upload_id
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic()),
            "the checkpoint S3 upload id is not bounded"
        );
        ensure!(
            progress.part_bytes > 0 && progress.part_bytes <= crate::options::MAX_CHUNK_BYTES,
            "the checkpoint S3 part size is not bounded"
        );
        ensure!(
            progress.done.len() <= MAX_S3_DONE,
            "the checkpoint S3 part progress names too many parts"
        );
        let mut previous = 0u32;
        for number in &progress.done {
            ensure!(
                *number > previous,
                "the checkpoint S3 part progress is not strictly increasing"
            );
            previous = *number;
        }
        Ok(())
    }

    fn record_expiry(&mut self, expires_unix: u64) -> Result<()> {
        ensure!(expires_unix > 0, "the capability carries no expiry");
        let previous = read_meta(self.dir.as_raw_fd());
        let expiry = previous.map_or(expires_unix, |value| value.max(expires_unix));
        if previous != Some(expiry) {
            self.write_atomic(RETAINED_META, format!("{expiry}").as_bytes())?;
        }
        Ok(())
    }

    fn remove_temporary_files(&self) {
        let Ok(entries) = std::fs::read_dir(&self.path) else {
            return;
        };
        let mut removed = false;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.starts_with(".tmp-") {
                removed |= std::fs::remove_file(entry.path()).is_ok();
            }
        }
        if removed {
            let _ = sync_dir(self.dir.as_raw_fd());
        }
    }

    fn write_atomic(&self, name: &str, bytes: &[u8]) -> Result<()> {
        let tmp = format!(
            ".tmp-{name}-{}-{}",
            std::process::id(),
            TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed)
        );
        let file = open_at(
            self.dir.as_raw_fd(),
            &tmp,
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600,
        )
        .with_context(|| format!("creating checkpoint file {tmp}"))?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("securing checkpoint file {tmp}"))?;
        let written = (|| -> Result<()> {
            (&file)
                .write_all(bytes)
                .with_context(|| format!("writing checkpoint file {name}"))?;
            file.sync_all()
                .with_context(|| format!("syncing checkpoint file {name}"))?;
            rename_at(self.dir.as_raw_fd(), &tmp, name)
                .with_context(|| format!("publishing checkpoint file {name}"))?;
            sync_dir(self.dir.as_raw_fd())
                .with_context(|| format!("syncing the checkpoint directory after {name}"))
        })();
        drop(file);
        if written.is_err() {
            let _ = unlink_at(self.dir.as_raw_fd(), &tmp);
        }
        written
    }

    fn prune_expired(&self, current: &str, euid: u32) {
        let Ok(entries) = std::fs::read_dir(&self.root_path) else {
            return;
        };
        let now = unix_now();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name == current || !is_binding_name(name) {
                continue;
            }
            if !entry.file_type().map(|kind| kind.is_dir()).unwrap_or(false) {
                continue;
            }
            let path = entry.path();
            let Ok(dir) = open_at(
                self.root.as_raw_fd(),
                name,
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0,
            ) else {
                continue;
            };
            let Ok(metadata) = dir.metadata() else {
                continue;
            };
            if !metadata.is_dir() || metadata.uid() != euid || metadata.mode() & 0o777 != 0o700 {
                continue;
            }
            let expiry = read_meta(dir.as_raw_fd());
            let stale = match expiry {
                Some(expiry) if expiry > 0 => now > expiry.saturating_add(RETENTION_SECS),
                _ => {
                    let modified = metadata.mtime().max(0) as u64;
                    now > modified.saturating_add(ORPHAN_AGE_SECS)
                }
            };
            if !stale {
                continue;
            }
            let lock = match open_at(
                dir.as_raw_fd(),
                LOCK_FILE,
                libc::O_RDWR | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0,
            ) {
                Ok(lock) => lock,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    // Created but never locked: leave it alone until it is clearly a crash
                    // leftover, then remove it without a lock.
                    let modified = metadata.mtime().max(0) as u64;
                    if now <= modified.saturating_add(ORPHAN_AGE_SECS) {
                        continue;
                    }
                    if remove_tree(&path).is_ok() {
                        let _ = sync_dir(self.root.as_raw_fd());
                    }
                    continue;
                }
                Err(_) => continue,
            };
            if lock_exclusive(&lock).is_err() {
                continue;
            }
            if remove_tree(&path).is_ok() {
                let _ = sync_dir(self.root.as_raw_fd());
            }
        }
    }
}

fn open_root(path: &Path, euid: u32) -> Result<File> {
    match std::fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => {
            return Err(error)
                .with_context(|| format!("creating state directory {}", path.display()));
        }
    }
    let root = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening state directory {}", path.display()))?;
    secure_private_directory(&root, &format!("state directory {}", path.display()), euid)?;
    Ok(root)
}

fn open_or_create_dir(root: &File, name: &str, euid: u32) -> Result<(File, bool)> {
    let created = match mkdir_at(root.as_raw_fd(), name) {
        Ok(created) => created,
        Err(error) => return Err(error).context("creating the authorization checkpoint"),
    };
    let dir = open_at(
        root.as_raw_fd(),
        name,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    )
    .context("opening the authorization checkpoint")?;
    secure_private_directory(&dir, "authorization checkpoint", euid)?;
    Ok((dir, created))
}

fn open_auth_lock(root: &File, request_id: &str, euid: u32) -> Result<File> {
    ensure!(
        is_lower_hex(request_id, 64),
        "the authorization id is not 64 lowercase hex characters"
    );
    let name = format!(".auth-{request_id}");
    let lock = open_at(
        root.as_raw_fd(),
        &name,
        libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    )
    .context("opening the authorization fence")?;
    let metadata = lock.metadata().context("reading the authorization fence")?;
    ensure!(metadata.is_file(), "the authorization fence is not a file");
    ensure!(
        metadata.uid() == euid,
        "the authorization fence is owned by another account"
    );
    lock.set_permissions(std::fs::Permissions::from_mode(0o600))
        .context("securing the authorization fence")?;
    Ok(lock)
}

fn open_lock(dir: &File) -> Result<File> {
    let lock = open_at(
        dir.as_raw_fd(),
        LOCK_FILE,
        libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0o600,
    )
    .context("opening the authorization lock")?;
    let metadata = lock.metadata().context("reading the authorization lock")?;
    ensure!(metadata.is_file(), "the authorization lock is not a file");
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    ensure!(
        metadata.uid() == euid,
        "the authorization lock is owned by another account"
    );
    lock.set_permissions(std::fs::Permissions::from_mode(0o600))
        .context("securing the authorization lock")?;
    Ok(lock)
}

/// Verifies that a directory is owned by this account and ends up owner-only. An owned directory
/// inherited with a looser mode is tightened through the already opened descriptor, never through
/// a path another process could swap; a directory owned elsewhere is refused untouched.
fn secure_private_directory(file: &File, what: &str, euid: u32) -> Result<()> {
    let mut metadata = file.metadata().with_context(|| format!("reading {what}"))?;
    ensure!(metadata.is_dir(), "{what} is not a directory");
    ensure!(
        metadata.uid() == euid,
        "{what} must be owned by the uploader uid {euid}"
    );
    if metadata.mode() & 0o777 != 0o700 {
        file.set_permissions(std::fs::Permissions::from_mode(0o700))
            .with_context(|| format!("securing {what}"))?;
        metadata = file
            .metadata()
            .with_context(|| format!("re-reading {what}"))?;
    }
    ensure!(
        metadata.mode() & 0o777 == 0o700,
        "{what} must have mode 0700, not {:o}",
        metadata.mode() & 0o777
    );
    Ok(())
}

fn lock_exclusive(file: &File) -> Result<()> {
    loop {
        // SAFETY: flock only inspects the valid descriptor.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if rc == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == ErrorKind::Interrupted {
            continue;
        }
        return Err(error).context("locking the authorization checkpoint");
    }
}

fn binding_hex(header: &DeliveryHeader) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"portstamp-uploader-checkpoint/1");
    for field in [
        &header.request_id,
        &header.destination,
        &header.manifest_sha256,
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hex_bytes(&hasher.finalize())
}

fn hex_bytes(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        text.push(DIGITS[(byte >> 4) as usize] as char);
        text.push(DIGITS[(byte & 0x0f) as usize] as char);
    }
    text
}

fn blob_name(digest: &str) -> Result<String> {
    let hex = digest
        .strip_prefix("sha256:")
        .context("a blob digest is not a sha256 digest")?;
    ensure!(
        is_lower_hex(hex, 64),
        "a blob digest is not a sha256 digest"
    );
    Ok(format!("blob-{hex}.json"))
}

fn is_blob_name(name: &str) -> bool {
    name.is_ascii()
        && name.len() == "blob-".len() + 64 + ".json".len()
        && name.starts_with("blob-")
        && name.ends_with(".json")
        && is_lower_hex(&name["blob-".len()..name.len() - ".json".len()], 64)
}

fn s3_name(digest: &str) -> Result<String> {
    let hex = digest
        .strip_prefix("sha256:")
        .context("an S3 object digest is not a sha256 digest")?;
    ensure!(
        is_lower_hex(hex, 64),
        "an S3 object digest is not a sha256 digest"
    );
    Ok(format!("s3-{hex}.json"))
}

fn nfs_name(digest: &str) -> Result<String> {
    let hex = digest
        .strip_prefix("sha256:")
        .context("an NFS object digest is not a sha256 digest")?;
    ensure!(
        is_lower_hex(hex, 64),
        "an NFS object digest is not a sha256 digest"
    );
    Ok(format!("nfs-{hex}.json"))
}

fn is_nfs_name(name: &str) -> bool {
    name.is_ascii()
        && name.len() == "nfs-".len() + 64 + ".json".len()
        && name.starts_with("nfs-")
        && name.ends_with(".json")
        && is_lower_hex(&name["nfs-".len()..name.len() - ".json".len()], 64)
}

fn is_s3_name(name: &str) -> bool {
    name.is_ascii()
        && name.len() == "s3-".len() + 64 + ".json".len()
        && name.starts_with("s3-")
        && name.ends_with(".json")
        && is_lower_hex(&name["s3-".len()..name.len() - ".json".len()], 64)
}

fn is_binding_name(name: &str) -> bool {
    is_lower_hex(name, 64)
}

fn is_sha256_digest(text: &str) -> bool {
    text.len() <= MAX_DIGEST_BYTES
        && text
            .strip_prefix("sha256:")
            .is_some_and(|hex| is_lower_hex(hex, 64))
}

fn read_meta(dir: RawFd) -> Option<u64> {
    let bytes = read_file_at(dir, RETAINED_META, MAX_META_BYTES).ok()??;
    let text = std::str::from_utf8(&bytes).ok()?;
    let value: u64 = text.parse().ok()?;
    (value > 0).then_some(value)
}

fn read_file_at(dir: RawFd, name: &str, max: usize) -> std::io::Result<Option<Vec<u8>>> {
    let file = match open_at(
        dir,
        name,
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        0,
    ) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let metadata = file.metadata()?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    if !metadata.is_file() || metadata.uid() != euid {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "checkpoint entry is not a private regular file",
        ));
    }
    let mut bytes = Vec::with_capacity(max.min(metadata.len() as usize) + 1);
    let mut limited = file.take(max as u64 + 1);
    limited.read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "checkpoint entry exceeds its bound",
        ));
    }
    Ok(Some(bytes))
}

fn mkdir_at(dir: RawFd, name: &str) -> std::io::Result<bool> {
    let name = c_name(name)?;
    // SAFETY: dir is a valid directory descriptor and name is a valid NUL-terminated string.
    let rc = unsafe { libc::mkdirat(dir, name.as_ptr(), 0o700) };
    if rc == 0 {
        return Ok(true);
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EEXIST) {
        Ok(false)
    } else {
        Err(error)
    }
}

fn open_at(dir: RawFd, name: &str, flags: i32, mode: u32) -> std::io::Result<File> {
    let name = c_name(name)?;
    loop {
        // SAFETY: dir is a valid directory descriptor and name is a valid C string.
        let fd = unsafe { libc::openat(dir, name.as_ptr(), flags, mode as libc::mode_t) };
        if fd >= 0 {
            // SAFETY: fd is a freshly opened owned descriptor.
            return Ok(unsafe { File::from_raw_fd(fd) });
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == ErrorKind::Interrupted {
            continue;
        }
        return Err(error);
    }
}

fn rename_at(dir: RawFd, from: &str, to: &str) -> std::io::Result<()> {
    let from = c_name(from)?;
    let to = c_name(to)?;
    // SAFETY: dir is a valid directory descriptor and both names are valid C strings.
    let rc = unsafe { libc::renameat(dir, from.as_ptr(), dir, to.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn unlink_at(dir: RawFd, name: &str) -> std::io::Result<()> {
    let name = c_name(name)?;
    // SAFETY: dir is a valid directory descriptor and name is a valid C string.
    let rc = unsafe { libc::unlinkat(dir, name.as_ptr(), 0) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn c_name(name: &str) -> std::io::Result<CString> {
    if name.is_empty() || name.len() > 255 || name.contains('/') || name.contains('\0') {
        return Err(std::io::Error::new(
            ErrorKind::InvalidInput,
            "checkpoint file name is not a single bounded path component",
        ));
    }
    CString::new(name)
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "checkpoint name contains NUL"))
}

fn sync_dir(fd: RawFd) -> std::io::Result<()> {
    // SAFETY: fd is a valid descriptor for the call.
    let rc = unsafe { libc::fsync(fd) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

/// Removes one checkpoint tree without following a symlink: a symlinked entry is unlinked, never
/// descended into. Only pruning and post-ack cleanup use this.
fn remove_tree(path: &Path) -> std::io::Result<()> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() {
        return std::fs::remove_file(path);
    }
    for entry in std::fs::read_dir(path)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            remove_tree(&entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    std::fs::remove_dir(path)
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header() -> DeliveryHeader {
        DeliveryHeader {
            job: 1,
            request_id: "a".repeat(64),
            job_request: "b".repeat(64),
            capability: "c".repeat(64),
            destination: "oci+http://127.0.0.1:5000/r".into(),
            expires_unix: unix_now() + 3600,
            manifest_sha256: "d".repeat(64),
            receipt_sha256: "e".repeat(64),
            receipt_bytes: 1,
            policy_id: "policy".into(),
            approver_key_sha256: "f".repeat(64),
            token: "user:pass".into(),
            original_count: 1,
        }
    }

    #[test]
    fn progress_is_bounded_to_the_bound_destination() {
        let temp = tempfile::tempdir().expect("tempdir");
        let state = temp.path().join("state");
        let header = header();
        let mut checkpoint = Checkpoint::open(&state, &header).expect("open");
        let digest = format!("sha256:{}", "1".repeat(64));
        let progress = UploadProgress {
            location: format!("{}/v2/r/blobs/uploads/1", "http://127.0.0.1:5000"),
            confirmed: 2,
            submitted: 3,
        };
        checkpoint.save_blob(&digest, &progress).expect("save");
        let read = checkpoint.blob(&digest).expect("blob");
        assert_eq!(read.location, progress.location);
        assert_eq!(read.confirmed, progress.confirmed);
        assert_eq!(read.submitted, progress.submitted);
        let outside = UploadProgress {
            location: "https://elsewhere.example/v2/r/blobs/uploads/1".into(),
            confirmed: 0,
            submitted: 0,
        };
        assert!(checkpoint.save_blob(&digest, &outside).is_err());
        checkpoint.clear_blob(&digest).expect("clear");
        assert!(checkpoint.blob(&digest).is_none());
    }

    #[test]
    fn s3_part_progress_stays_inside_the_bound_destination() {
        let temp = tempfile::tempdir().expect("tempdir");
        let state = temp.path().join("state");
        let mut header = header();
        header.destination = "s3://releases/quarantine".into();
        let mut checkpoint = Checkpoint::open(&state, &header).expect("open");
        let digest = format!("sha256:{}", "2".repeat(64));
        let progress = S3Progress {
            key: "s3://releases/quarantine/job-1/objects/sha256/aa".into(),
            upload_id: "upload-1".into(),
            part_bytes: 1024,
            done: vec![1, 2, 9],
        };
        checkpoint.save_s3(&digest, &progress).expect("save");
        let read = checkpoint.s3(&digest).expect("progress");
        assert_eq!(read.key, progress.key);
        assert_eq!(read.upload_id, progress.upload_id);
        assert_eq!(read.part_bytes, progress.part_bytes);
        assert_eq!(read.done, progress.done);
        for outside in [
            S3Progress {
                key: "s3://releases/other/job-1/objects/sha256/aa".into(),
                upload_id: "upload-1".into(),
                part_bytes: 1024,
                done: vec![],
            },
            S3Progress {
                key: "s3://releases/quarantine-elsewhere/job-1".into(),
                upload_id: "upload-1".into(),
                part_bytes: 1024,
                done: vec![],
            },
            S3Progress {
                key: "s3://releases/quarantine/job-1/objects/sha256/aa".into(),
                upload_id: String::new(),
                part_bytes: 1024,
                done: vec![],
            },
            S3Progress {
                key: "s3://releases/quarantine/job-1/objects/sha256/aa".into(),
                upload_id: "has space".into(),
                part_bytes: 1024,
                done: vec![],
            },
            S3Progress {
                key: "s3://releases/quarantine/job-1/objects/sha256/aa".into(),
                upload_id: "upload-1".into(),
                part_bytes: crate::options::MAX_CHUNK_BYTES + 1,
                done: vec![],
            },
            S3Progress {
                key: "s3://releases/quarantine/job-1/objects/sha256/aa".into(),
                upload_id: "upload-1".into(),
                part_bytes: 1024,
                done: vec![2, 1],
            },
        ] {
            assert!(checkpoint.save_s3(&digest, &outside).is_err());
        }
        checkpoint.clear_s3(&digest).expect("clear");
        assert!(checkpoint.s3(&digest).is_none());
        checkpoint.save_s3(&digest, &progress).expect("save again");
        checkpoint.delivered().expect("delivered");
        assert!(checkpoint.s3(&digest).is_none());
    }

    #[test]
    fn nfs_part_progress_stays_inside_the_bound_destination() {
        let temp = tempfile::tempdir().expect("tempdir");
        let state = temp.path().join("state");
        let mut header = header();
        header.destination = "nfs:///var/lib/portstamp/releases".into();
        let mut checkpoint = Checkpoint::open(&state, &header).expect("open");
        let digest = format!("sha256:{}", "3".repeat(64));
        let progress = NfsProgress {
            location: "nfs:///var/lib/portstamp/releases/job-1/objects/sha256/aa".into(),
            part_bytes: 1024,
            done: 2048,
            bytes: 4096,
        };
        checkpoint.save_nfs(&digest, &progress).expect("save");
        let read = checkpoint.nfs(&digest).expect("progress");
        assert_eq!(read.location, progress.location);
        assert_eq!(read.part_bytes, progress.part_bytes);
        assert_eq!(read.done, progress.done);
        assert_eq!(read.bytes, progress.bytes);
        for outside in [
            NfsProgress {
                location: "nfs:///var/lib/portstamp/other/job-1/objects/sha256/aa".into(),
                part_bytes: 1024,
                done: 2048,
                bytes: 4096,
            },
            NfsProgress {
                location: "nfs:///var/lib/portstamp/releases-elsewhere/job-1".into(),
                part_bytes: 1024,
                done: 2048,
                bytes: 4096,
            },
            NfsProgress {
                location: "nfs:///var/lib/portstamp/releases/job-1/objects/sha256/aa".into(),
                part_bytes: 0,
                done: 2048,
                bytes: 4096,
            },
            NfsProgress {
                location: "nfs:///var/lib/portstamp/releases/job-1/objects/sha256/aa".into(),
                part_bytes: crate::options::MAX_CHUNK_BYTES + 1,
                done: 2048,
                bytes: 4096,
            },
            NfsProgress {
                location: "nfs:///var/lib/portstamp/releases/job-1/objects/sha256/aa".into(),
                part_bytes: 1024,
                done: 4097,
                bytes: 4096,
            },
        ] {
            assert!(checkpoint.save_nfs(&digest, &outside).is_err());
        }
        checkpoint.clear_nfs(&digest).expect("clear");
        assert!(checkpoint.nfs(&digest).is_none());
        checkpoint.save_nfs(&digest, &progress).expect("save again");
        checkpoint.delivered().expect("delivered");
        assert!(checkpoint.nfs(&digest).is_none());
    }

    #[test]
    fn manifest_intent_survives_a_reopen_and_clears_after_ack() {
        let temp = tempfile::tempdir().expect("tempdir");
        let state = temp.path().join("state");
        let header = header();
        let bytes = br#"{"schemaVersion":2,"config":{"digest":"sha256:aaaa"}}"#;
        let digest = format!("sha256:{}", hex_bytes(&Sha256::digest(bytes)));
        {
            let mut checkpoint = Checkpoint::open(&state, &header).expect("open");
            checkpoint.save_manifest(&digest, bytes).expect("manifest");
            let intent = checkpoint.manifest_intent().expect("read").expect("intent");
            assert_eq!(intent.digest, digest);
            assert_eq!(intent.bytes.as_slice(), &bytes[..]);
        }
        {
            let mut checkpoint = Checkpoint::open(&state, &header).expect("reopen");
            let intent = checkpoint.manifest_intent().expect("read").expect("intent");
            assert_eq!(intent.digest, digest);
            assert_eq!(intent.bytes.as_slice(), &bytes[..]);
            checkpoint.delivered().expect("delivered");
            assert!(checkpoint.manifest_intent().expect("read").is_none());
        }
    }

    #[test]
    fn a_corrupt_manifest_intent_fails_closed() {
        let temp = tempfile::tempdir().expect("tempdir");
        let state = temp.path().join("state");
        let header = header();
        let checkpoint = Checkpoint::open(&state, &header).expect("open");
        std::fs::write(checkpoint.path.join(RETAINED_MANIFEST), b"not a manifest")
            .expect("corrupt");
        assert!(checkpoint.manifest_intent().is_err());
    }

    #[test]
    fn a_second_handoff_cannot_share_the_authorization() {
        let temp = tempfile::tempdir().expect("tempdir");
        let state = temp.path().join("state");
        let original = header();
        let first = Checkpoint::open(&state, &original).expect("first");
        assert!(Checkpoint::open(&state, &original).is_err());
        // The fence is keyed by the authorization, not the full checkpoint binding: a second
        // capability for the same request cannot run alongside the first with another manifest.
        let mut different = header();
        different.manifest_sha256 = "9".repeat(64);
        assert!(Checkpoint::open(&state, &different).is_err());
        drop(first);
        assert!(Checkpoint::open(&state, &original).is_ok());
    }

    #[test]
    fn an_owned_loose_state_directory_is_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().expect("tempdir");
        let state = temp.path().join("state");
        std::fs::create_dir(&state).expect("directory");
        std::fs::set_permissions(&state, std::fs::Permissions::from_mode(0o755)).expect("mode");
        let _checkpoint = Checkpoint::open(&state, &header()).expect("open");
        let mode = std::fs::metadata(&state)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn a_symlinked_state_directory_is_refused() {
        let temp = tempfile::tempdir().expect("tempdir");
        let real = temp.path().join("real");
        std::fs::create_dir(&real).expect("directory");
        let link = temp.path().join("state");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        assert!(Checkpoint::open(&link, &header()).is_err());
    }
}
