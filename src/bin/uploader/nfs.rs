//! The NFS delivery transport for one authorized release.
//!
//! A destination is `nfs:///absolute/local/path`: the directory where the approved export is
//! mounted on the uploader host. The transport itself needs no mount privilege and mounts
//! nothing; the export, its access policy and the mount are deployment. Qualification can point
//! it at any writable POSIX directory.
//!
//! Preflight scope: this transport and its NFS preflight validate the existing
//! deployment-provided mount and stat/read the destination only after that validation. They do
//! not mount or unmount the export; true mount-and-unmount remains deferred because the uploader
//! has no mount privilege.
//!
//! One original (and the receipt) is one file at the deterministic, content-addressed path
//! `job-<id>/objects/sha256/<sha256>`, so identical bytes are stored once and one authorization
//! always names the same paths. A file is written to a hidden resumable part file in the same
//! directory, fsynced chunk by chunk, rehashed against the authorized digest, and only then
//! published under its final name with `linkat`, which refuses to replace an existing entry.
//! A reader therefore never sees a partially written file at the final key: until publication
//! there is no entry there at all, only a hidden part file.
//!
//! The commit is the small JSON file `job-<id>/manifest.json`, written **last**, with the same
//! link-without-replace publication, only after every original and the receipt were published
//! and verified. The manifest lists every final path, its size and whole-file SHA-256, and
//! declares `visibility: manifest-commit-only`. Its object keys are relative to the destination
//! root, so a consumer joins them to the mounted directory rather than trusting an absolute path.
//!
//! A local POSIX directory has no atomic multi-object commit, just as native S3 does not: an
//! object that was published before the manifest exists is readable at its key by anyone the
//! destination permissions let read it. This adapter does not claim atomic visibility. As with
//! S3, the delivery convention is enforced by consumers, who MUST treat the manifest as the
//! commit point and MUST read only objects named by a committed manifest. The destination
//! directory MUST be writable only by this uploader account: `linkat` refuses to replace a final
//! entry from this client, but it cannot defend against another local writer that can unlink or
//! rewrite files it does not own. Unlike S3's conditional requests, no server-side precondition
//! backs the write-once claim; the filesystem's link semantics and the deployment permissions do.
//!
//! A retry resumes one object from its recorded byte position: the part file is deterministic
//! from the authorization binding and the digest, the checkpoint records how many bytes were
//! durably written, and a part file that is longer than its recorded position is truncated back
//! to it (those bytes were never acknowledged). Scoping the part name to the authorization keeps
//! two accepted handoffs for the same job from writing one shared part file. A published object
//! whose bytes and size match is accepted as already done; one that does not match fails closed
//! and is never replaced. A retry also confirms the pinned manifest byte-for-byte instead of
//! rendering a new one, and a manifest that differs from the pinned intent is never overwritten.
//!
//! Directory fsync is requested after a publication and a commit so a crash does not lose the
//! name. Some network filesystems refuse `fsync` on a directory with `EINVAL`/`ENOTSUP`; that is
//! tolerated because the server owns name durability there, and the call is documented rather
//! than silently skipped for local filesystems.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::checkpoint::{Checkpoint, NfsProgress};
use crate::destination::{DeliveryBinding, Guard, Transport};
use crate::options::{Config, MAX_CHUNK_BYTES};

/// The destination scheme this transport owns. The location is the local mount path, so it
/// always begins with a third slash: `nfs:///var/lib/portstamp/releases`.
pub const NFS_SCHEME: &str = "nfs://";
/// The manifest document's format tag. A consumer refuses a document it does not know.
pub const MANIFEST_FORMAT: &str = "portstamp-nfs-delivery/1";
/// The visibility convention every consumer must enforce: paths are addressable directly, but
/// the manifest is the commit point. The destination permissions must deny reads outside the
/// set a committed manifest names.
pub const MANIFEST_VISIBILITY: &str = "manifest-commit-only";
const MANIFEST_NAME: &str = "manifest.json";
const PART_PREFIX: &str = ".nfs-partial-";
const MANIFEST_TEMP_PREFIX: &str = ".nfs-manifest-";

/// The destination path is a single local path with no host component. The handoff header
/// already bounds a destination to 512 bytes; this is a tighter filesystem-oriented bound.
const MAX_PATH_BYTES: usize = 512;
const MAX_MANIFEST_BYTES: usize = 16 * 1024 * 1024;
const HASH_BUFFER: usize = 1024 * 1024;

/// The parsed destination: one absolute local path used as the release root.
pub struct NfsDestination {
    path: String,
    /// The normalized `nfs://` form a checkpoint location must stay under.
    pub base: String,
}

impl NfsDestination {
    pub fn parse(text: &str) -> Result<Self> {
        portstamp::preflight::validate_destination_syntax(text)?;
        let rest = text
            .strip_prefix(NFS_SCHEME)
            .context("release destination is not an nfs:// destination")?;
        ensure!(
            rest.starts_with('/'),
            "an nfs:// destination must name the local mount path as nfs:///absolute/path"
        );
        ensure!(
            !rest.bytes().any(|byte| {
                byte.is_ascii_control()
                    || byte.is_ascii_whitespace()
                    || matches!(byte, b'?' | b'#' | b'@' | b'\\')
            }),
            "the nfs:// destination contains unsupported characters"
        );
        let path = rest.trim_end_matches('/');
        ensure!(
            !path.is_empty(),
            "an nfs:// destination must name a directory below the filesystem root"
        );
        ensure!(
            path.len() <= MAX_PATH_BYTES,
            "the nfs:// destination path exceeds {MAX_PATH_BYTES} bytes"
        );
        for component in path.split('/').skip(1) {
            ensure!(
                !component.is_empty(),
                "the nfs:// destination path has an empty component"
            );
            ensure!(
                component != "." && component != "..",
                "the nfs:// destination path has a relative component"
            );
            ensure!(
                component.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'~')
                }),
                "the nfs:// destination path must be alphanumerics with . _ - or ~"
            );
        }
        Ok(Self {
            path: path.to_owned(),
            base: format!("{NFS_SCHEME}{path}"),
        })
    }

    fn as_path(&self) -> &str {
        &self.path
    }
}

/// One completed object, as the manifest records it. `key` is the job-relative final path.
#[derive(Serialize, Deserialize)]
pub struct ManifestObject {
    pub custody: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub key: String,
    pub bytes: u64,
    pub sha256: String,
}

/// The commit document. It is written last; its presence is what makes the published objects a
/// delivered release. Every field is deterministic for one authorization.
#[derive(Serialize, Deserialize)]
pub struct ManifestDocument {
    pub format: String,
    pub visibility: String,
    pub job: i64,
    pub destination: String,
    pub request_id: String,
    pub manifest_sha256: String,
    pub receipt_sha256: String,
    pub policy_id: String,
    pub approver_key_sha256: String,
    pub receipt: ManifestObject,
    pub files: Vec<ManifestObject>,
}

pub struct NfsTransport<'a> {
    destination: NfsDestination,
    job: i64,
    base: File,
    guard: Guard<'a>,
    /// Digest (`sha256:<hex>`) to the job-relative path already published in this attempt.
    objects: BTreeMap<String, String>,
    evidence: Option<String>,
    temp_sequence: u64,
}

impl<'a> NfsTransport<'a> {
    pub fn connect(
        text: &str,
        job: i64,
        _credential: &str,
        _config: &Config,
        guard: Guard<'a>,
    ) -> Result<Self> {
        ensure!(job > 0, "delivery header names no job");
        let destination = NfsDestination::parse(text)?;
        // The root is deployment: it must already be the mounted directory. This deliberately
        // does not create it, so an unmounted export is refused instead of silently filled on
        // the local filesystem.
        let base = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(destination.as_path())
            .with_context(|| {
                format!(
                    "opening the NFS destination directory {} (the mounted directory must exist)",
                    destination.as_path()
                )
            })?;
        Ok(Self {
            destination,
            job,
            base,
            guard,
            objects: BTreeMap::new(),
            evidence: None,
            // A stale manifest part from a killed process must not collide with this attempt's
            // first temporary name, so the sequence starts from the clock rather than zero.
            temp_sequence: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos() as u64)
                .unwrap_or(0),
        })
    }

    fn run_guard(&self) -> Result<()> {
        (self.guard)().context("the delivery capability is not current")
    }

    fn job_name(&self) -> String {
        format!("job-{}", self.job)
    }

    fn relative_key(&self, sha256: &str) -> String {
        format!("{}/objects/sha256/{sha256}", self.job_name())
    }

    fn object_uri(&self, sha256: &str) -> String {
        format!("{}/{}", self.destination.base, self.relative_key(sha256))
    }

    fn job_directory(&self) -> Result<File> {
        open_or_create_dir(self.base.as_raw_fd(), &self.job_name())
            .context("opening the job release directory")
    }

    /// Opens the job directory of a delivery a previous attempt started. Recovery never creates
    /// it: a missing directory means the destination no longer holds that delivery.
    fn existing_job_directory(&self) -> Result<File> {
        open_at(
            self.base.as_raw_fd(),
            &self.job_name(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )
        .context("opening the existing job release directory")
    }

    /// Opens (and creates on first use) `objects/sha256` inside the job directory.
    fn object_directory(&self) -> Result<(File, File)> {
        let job = self.job_directory()?;
        let objects = open_or_create_dir(job.as_raw_fd(), "objects")
            .context("opening the objects directory")?;
        let sha256 = open_or_create_dir(objects.as_raw_fd(), "sha256")
            .context("opening the content-addressed objects directory")?;
        Ok((job, sha256))
    }

    /// Opens the object directory of a delivery whose manifest already exists. A missing
    /// directory means the destination no longer holds the committed set, so it is never
    /// recreated by `resume`.
    fn existing_object_directory(&self, job: &File) -> Result<File> {
        let objects = open_at(
            job.as_raw_fd(),
            "objects",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )
        .context("opening the existing objects directory")?;
        open_at(
            objects.as_raw_fd(),
            "sha256",
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
            0,
        )
        .context("opening the existing content-addressed objects directory")
    }

    fn upload_object(
        &mut self,
        file: File,
        digest: &str,
        size: u64,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
    ) -> Result<()> {
        let sha256 = digest
            .strip_prefix("sha256:")
            .context("an NFS object digest is not a sha256 digest")?;
        ensure!(
            sha256.len() == 64
                && sha256
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
            "an NFS object digest is not 64 lowercase hexadecimal characters"
        );
        ensure!(
            chunk_bytes > 0 && chunk_bytes <= MAX_CHUNK_BYTES,
            "the NFS transport chunk size must be positive and at most {MAX_CHUNK_BYTES}"
        );
        let metadata = file
            .metadata()
            .context("reading the bound original's metadata")?;
        ensure!(
            metadata.is_file() && metadata.len() == size,
            "a bound file no longer has its declared size"
        );
        if self.objects.contains_key(digest) {
            return Ok(());
        }

        self.run_guard()?;
        let (_job, objects) = self.object_directory()?;
        let object_dir = objects.as_raw_fd();

        // A completed object from a previous attempt is accepted only when its size and bytes
        // match the authorized digest; a different entry at the content-addressed path fails
        // closed and is never replaced.
        if object_matches(object_dir, sha256, size, sha256)? {
            self.objects
                .insert(digest.to_owned(), self.relative_key(sha256));
            return Ok(());
        }

        let part_name = format!("{PART_PREFIX}{}-{sha256}", checkpoint.binding());
        let mut part = open_at(
            object_dir,
            &part_name,
            libc::O_RDWR | libc::O_CREAT | libc::O_NOFOLLOW,
            0o644,
        )
        .with_context(|| format!("opening the resumable object part {part_name}"))?;
        let location = self.object_uri(sha256);
        let mut position = 0u64;
        if let Some(progress) = checkpoint.nfs(digest) {
            if progress.location == location
                && progress.part_bytes == chunk_bytes
                && progress.bytes == size
            {
                position = progress.done.min(size);
            } else {
                checkpoint
                    .clear_nfs(digest)
                    .context("dropping an unusable NFS object checkpoint")?;
            }
        }
        let stored = part
            .metadata()
            .context("reading the resumable object part's size")?
            .len();
        if stored < position {
            // The recorded bytes are gone; nothing before this point can be trusted.
            position = 0;
        }
        if stored != position {
            // Bytes past the durable acknowledgment were never confirmed and are replayed.
            part.set_len(position)
                .context("truncating the resumable object part to its recorded position")?;
        }
        part.seek(SeekFrom::Start(position))
            .context("seeking the resumable object part")?;

        let mut source = file;
        source
            .seek(SeekFrom::Start(position))
            .context("seeking the bound original to its resumed position")?;
        let mut buffer = vec![0u8; HASH_BUFFER];
        let mut done = position;
        while done < size {
            // Every chunk that reaches the destination is a capability-guarded request.
            self.run_guard()?;
            let chunk_end = size.min(done.saturating_add(chunk_bytes));
            while done < chunk_end {
                let want = usize::try_from((chunk_end - done).min(buffer.len() as u64))
                    .expect("a buffer-sized read fits in usize");
                source
                    .read_exact(&mut buffer[..want])
                    .context("reading a bound original")?;
                part.write_all(&buffer[..want])
                    .context("writing an NFS object part")?;
                done += want as u64;
            }
            part.sync_data().context("syncing an NFS object part")?;
            checkpoint
                .save_nfs(
                    digest,
                    &NfsProgress {
                        location: location.clone(),
                        part_bytes: chunk_bytes,
                        done,
                        bytes: size,
                    },
                )
                .context("recording NFS object progress")?;
        }
        part.sync_all()
            .context("syncing the completed NFS object part")?;

        let observed = hash_file(&part, size).context("hashing the staged NFS object")?;
        if observed != sha256 {
            // The staged bytes are not the authorized object. Drop them so a later attempt
            // starts over instead of resuming a part that can never match.
            let _ = part.set_len(0);
            let _ = checkpoint.clear_nfs(digest);
            bail!("the staged NFS object does not match the authorized digest");
        }
        self.run_guard()?;
        checkpoint
            .save_nfs(
                digest,
                &NfsProgress {
                    location: location.clone(),
                    part_bytes: chunk_bytes,
                    done: size,
                    bytes: size,
                },
            )
            .context("recording the completed NFS object part")?;
        match link_at(object_dir, &part_name, object_dir, sha256) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                ensure!(
                    object_matches(object_dir, sha256, size, sha256)?,
                    "the NFS destination already holds different bytes at the object key"
                );
            }
            Err(error) => {
                return Err(error).context("publishing the NFS object under its final name");
            }
        }
        match unlink_at(object_dir, &part_name) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("removing the published NFS object part"),
        }
        sync_dir(object_dir).context("syncing the published NFS object directory")?;
        self.objects
            .insert(digest.to_owned(), self.relative_key(sha256));
        Ok(())
    }

    /// Writes the commit document through a temporary file and publishes it with
    /// link-without-replace. An existing manifest is left untouched; the caller reads it back to
    /// decide whether it is this attempt's identical commit or a different one.
    fn write_manifest(&mut self, job: &File, bytes: &[u8]) -> Result<()> {
        let name = format!(
            "{MANIFEST_TEMP_PREFIX}{}-{}",
            std::process::id(),
            self.temp_sequence
        );
        self.temp_sequence += 1;
        let job_dir = job.as_raw_fd();
        let result = (|| -> Result<()> {
            let mut temp = open_at(
                job_dir,
                &name,
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW,
                0o644,
            )
            .with_context(|| format!("creating the NFS manifest part {name}"))?;
            temp.write_all(bytes)
                .context("writing the NFS delivery manifest")?;
            temp.sync_all()
                .context("syncing the NFS delivery manifest")?;
            match link_at(job_dir, &name, job_dir, MANIFEST_NAME) {
                Ok(()) => {}
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
                Err(error) => {
                    return Err(error).context("publishing the NFS delivery manifest");
                }
            }
            sync_dir(job_dir).context("syncing the NFS job directory")?;
            Ok(())
        })();
        let cleaned = unlink_at(job_dir, &name);
        match (result, cleaned) {
            (Err(error), _) => Err(error),
            (Ok(()), Ok(())) => Ok(()),
            (Ok(()), Err(error)) if error.kind() == ErrorKind::NotFound => Ok(()),
            (Ok(()), Err(error)) => Err(error).context("removing the NFS manifest part"),
        }
    }

    /// Checks that every object a manifest names is still present at its final path with the
    /// recorded size. The manifest's own digest was already pinned and compared, so this guards
    /// against a destination that lost or replaced an admitted member. Byte-level verification
    /// stays the consumer's convention, as it is for the S3 adapter.
    fn verify_manifest_members(&self, job: &File, bytes: &[u8]) -> Result<()> {
        let document: ManifestDocument = serde_json::from_slice(bytes)
            .context("parsing the NFS delivery manifest for member verification")?;
        ensure!(
            document.format == MANIFEST_FORMAT
                && document.visibility == MANIFEST_VISIBILITY
                && document.job == self.job,
            "the NFS destination holds a manifest for a different delivery"
        );
        let objects = self.existing_object_directory(job)?;
        for entry in std::iter::once(&document.receipt).chain(document.files.iter()) {
            let name = self.object_name_for_key(&entry.key)?;
            ensure!(
                name == entry.sha256,
                "the NFS delivery manifest names a key that does not match its digest"
            );
            let file = match open_at(
                objects.as_raw_fd(),
                name,
                libc::O_RDONLY | libc::O_NOFOLLOW,
                0,
            ) {
                Ok(file) => file,
                Err(error) if error.kind() == ErrorKind::NotFound => {
                    bail!("the NFS destination no longer holds manifest member {name}")
                }
                Err(error) => {
                    return Err(error).with_context(|| format!("opening manifest member {name}"));
                }
            };
            let metadata = file
                .metadata()
                .with_context(|| format!("reading manifest member {name}'s metadata"))?;
            ensure!(
                metadata.is_file() && metadata.len() == entry.bytes,
                "the NFS destination no longer holds manifest member {name} at its recorded size"
            );
        }
        Ok(())
    }

    fn object_name_for_key<'k>(&self, key: &'k str) -> Result<&'k str> {
        let prefix = format!("{}/objects/sha256/", self.job_name());
        let name = key.strip_prefix(&prefix).with_context(|| {
            format!("the NFS delivery manifest names a key outside the job prefix: {key}")
        })?;
        ensure!(
            name.len() == 64
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
            "the NFS delivery manifest names an invalid object key"
        );
        Ok(name)
    }
}

impl Transport for NfsTransport<'_> {
    fn resume(&mut self, checkpoint: &mut Checkpoint) -> Result<bool> {
        let Some(intent) = checkpoint
            .manifest_intent()
            .context("reading the pinned NFS manifest intent")?
        else {
            return Ok(false);
        };
        self.run_guard()?;
        let job = self.existing_job_directory()?;
        match read_at(job.as_raw_fd(), MANIFEST_NAME, MAX_MANIFEST_BYTES)
            .context("confirming the pinned NFS manifest")?
        {
            Some(bytes) if bytes == intent.bytes => {
                self.verify_manifest_members(&job, &bytes)?;
                self.evidence = Some(intent.digest);
                Ok(true)
            }
            Some(_) => bail!(
                "the NFS destination holds a different manifest for this job; refusing to replace it"
            ),
            None => {
                // Never publish the pinned manifest over a destination that lost a member:
                // the missing manifest is recoverable, a manifest naming absent objects is not.
                self.verify_manifest_members(&job, &intent.bytes)?;
                self.write_manifest(&job, &intent.bytes)
                    .context("resending the pinned NFS manifest")?;
                let confirmed = read_at(job.as_raw_fd(), MANIFEST_NAME, MAX_MANIFEST_BYTES)
                    .context("confirming the resent NFS manifest")?;
                ensure!(
                    confirmed.as_deref() == Some(intent.bytes.as_slice()),
                    "the NFS destination does not hold the resent pinned manifest bytes"
                );
                self.verify_manifest_members(&job, &intent.bytes)?;
                self.evidence = Some(intent.digest);
                Ok(true)
            }
        }
    }

    fn upload_original(
        &mut self,
        file: File,
        digest: &str,
        size: u64,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
    ) -> Result<()> {
        self.upload_object(file, digest, size, chunk_bytes, checkpoint)
    }

    fn upload_receipt(
        &mut self,
        file: File,
        digest: &str,
        size: u64,
        chunk_bytes: u64,
        checkpoint: &mut Checkpoint,
    ) -> Result<()> {
        self.upload_object(file, digest, size, chunk_bytes, checkpoint)
    }

    fn commit(&mut self, binding: &DeliveryBinding<'_>, checkpoint: &mut Checkpoint) -> Result<()> {
        let header = binding.header;
        let receipt_digest = format!("sha256:{}", header.receipt_sha256);
        let receipt_key = self
            .objects
            .get(&receipt_digest)
            .with_context(|| "the receipt was not uploaded before the manifest commit")?
            .clone();
        let mut files = Vec::with_capacity(binding.originals.len());
        for original in binding.originals {
            let digest = format!("sha256:{}", original.sha256);
            let key = self.objects.get(&digest).with_context(|| {
                format!(
                    "original {} was not uploaded before the manifest commit",
                    original.name
                )
            })?;
            files.push(ManifestObject {
                custody: original.name.clone(),
                title: Some(original.title.clone()),
                key: key.clone(),
                bytes: original.bytes,
                sha256: original.sha256.clone(),
            });
        }
        let document = ManifestDocument {
            format: MANIFEST_FORMAT.into(),
            visibility: MANIFEST_VISIBILITY.into(),
            job: self.job,
            destination: header.destination.clone(),
            request_id: header.request_id.clone(),
            manifest_sha256: header.manifest_sha256.clone(),
            receipt_sha256: header.receipt_sha256.clone(),
            policy_id: header.policy_id.clone(),
            approver_key_sha256: header.approver_key_sha256.clone(),
            receipt: ManifestObject {
                custody: "receipt.json".into(),
                title: None,
                key: receipt_key,
                bytes: header.receipt_bytes,
                sha256: header.receipt_sha256.clone(),
            },
            files,
        };
        let bytes = serde_json::to_vec(&document).context("encoding the NFS delivery manifest")?;
        ensure!(
            !bytes.is_empty() && bytes.len() <= MAX_MANIFEST_BYTES,
            "the NFS delivery manifest is empty or larger than {MAX_MANIFEST_BYTES} bytes"
        );
        let expected = format!("sha256:{}", hex::encode(Sha256::digest(&bytes)));
        self.run_guard()?;
        let job = self.job_directory()?;
        // Pick the commit point up in either order: identical bytes mean a previous attempt
        // already committed this exact set, and different bytes are a committed release this
        // attempt must never replace.
        match read_at(job.as_raw_fd(), MANIFEST_NAME, MAX_MANIFEST_BYTES)
            .context("checking for an existing NFS manifest")?
        {
            Some(existing) if existing != bytes => bail!(
                "the NFS destination holds a different manifest for this job; refusing to replace it"
            ),
            Some(_) => {
                self.verify_manifest_members(&job, &bytes)?;
                self.evidence = Some(expected);
                return Ok(());
            }
            None => {}
        }
        // The pinned intent is the exact artifact this attempt verified. A retry confirms or
        // resends it; it never renders a different manifest over an existing commit.
        checkpoint
            .save_manifest(&expected, &bytes)
            .context("recording the exact NFS manifest intent")?;
        self.write_manifest(&job, &bytes)
            .context("committing the NFS delivery manifest")?;
        let confirmed = read_at(job.as_raw_fd(), MANIFEST_NAME, MAX_MANIFEST_BYTES)
            .context("confirming the committed NFS manifest")?;
        ensure!(
            confirmed.as_deref() == Some(bytes.as_slice()),
            "the NFS destination does not hold the committed manifest bytes"
        );
        self.verify_manifest_members(&job, &bytes)?;
        self.evidence = Some(expected);
        Ok(())
    }

    fn terminal_evidence(&self) -> &str {
        self.evidence
            .as_deref()
            .expect("the NFS transport committed before its evidence was read")
    }
}

fn open_at(dir: RawFd, name: &str, flags: i32, mode: u32) -> std::io::Result<File> {
    let name = c_name(name)?;
    // SAFETY: `name` is a valid NUL-terminated path component and `dir` is an open directory
    // descriptor owned by the caller. `mode` is only used when O_CREAT is set.
    let descriptor = unsafe { libc::openat(dir, name.as_ptr(), flags | libc::O_CLOEXEC, mode) };
    if descriptor < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        // SAFETY: the descriptor was just opened and is owned by this File.
        Ok(unsafe { File::from_raw_fd(descriptor) })
    }
}

fn open_or_create_dir(parent: RawFd, name: &str) -> Result<File> {
    let c_name = c_name(name)?;
    // SAFETY: `c_name` is a valid NUL-terminated path component and `parent` is an open
    // directory descriptor owned by the caller.
    let created = unsafe { libc::mkdirat(parent, c_name.as_ptr(), 0o755) };
    if created != 0 {
        let error = std::io::Error::last_os_error();
        if error.kind() != ErrorKind::AlreadyExists {
            return Err(error).with_context(|| format!("creating destination directory {name}"));
        }
    } else {
        sync_dir(parent).context("syncing a created destination directory")?;
    }
    open_at(
        parent,
        name,
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW,
        0,
    )
    .with_context(|| format!("opening destination directory {name}"))
}

fn link_at(from_dir: RawFd, from: &str, to_dir: RawFd, to: &str) -> std::io::Result<()> {
    let from = c_name(from)?;
    let to = c_name(to)?;
    // SAFETY: both names are valid NUL-terminated path components and both descriptors are open
    // directory descriptors owned by the caller.
    let linked = unsafe { libc::linkat(from_dir, from.as_ptr(), to_dir, to.as_ptr(), 0) };
    if linked == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn unlink_at(dir: RawFd, name: &str) -> std::io::Result<()> {
    let name = c_name(name)?;
    // SAFETY: `name` is a valid NUL-terminated path component and `dir` is an open directory
    // descriptor owned by the caller.
    let removed = unsafe { libc::unlinkat(dir, name.as_ptr(), 0) };
    if removed == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn sync_dir(dir: RawFd) -> std::io::Result<()> {
    // SAFETY: `dir` is an open directory descriptor owned by the caller.
    if unsafe { libc::fsync(dir) } == 0 {
        return Ok(());
    }
    let error = std::io::Error::last_os_error();
    match error.raw_os_error() {
        // Some network filesystems do not implement directory fsync; the server owns name
        // durability there. Local filesystems implement it and keep the stronger guarantee.
        Some(libc::EINVAL) | Some(libc::ENOTSUP) => Ok(()),
        _ => Err(error),
    }
}

fn c_name(name: &str) -> std::io::Result<CString> {
    CString::new(name)
        .map_err(|_| std::io::Error::new(ErrorKind::InvalidInput, "a path component contains NUL"))
}

/// Reads one small regular file from a directory descriptor. A missing entry is `None`; a
/// symlink, a directory or an oversized entry fails closed.
fn read_at(dir: RawFd, name: &str, max: usize) -> Result<Option<Vec<u8>>> {
    let file = match open_at(dir, name, libc::O_RDONLY | libc::O_NOFOLLOW, 0) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("opening {name}")),
    };
    ensure!(
        file.metadata()
            .with_context(|| format!("reading {name}'s metadata"))?
            .is_file(),
        "{name} is not a regular file"
    );
    let mut bytes = Vec::new();
    file.take(max as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {name}"))?;
    ensure!(bytes.len() <= max, "{name} is larger than {max} bytes");
    Ok(Some(bytes))
}

/// True when the final entry exists and holds exactly the authorized bytes. A different size or
/// digest at a content-addressed key fails closed.
fn object_matches(dir: RawFd, name: &str, size: u64, sha256: &str) -> Result<bool> {
    let file = match open_at(dir, name, libc::O_RDONLY | libc::O_NOFOLLOW, 0) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(error).with_context(|| format!("opening destination object {name}"));
        }
    };
    let metadata = file
        .metadata()
        .with_context(|| format!("reading destination object {name}'s metadata"))?;
    ensure!(
        metadata.is_file(),
        "the NFS destination holds a non-regular entry at {name}"
    );
    ensure!(
        metadata.len() == size,
        "the NFS destination holds an object of the wrong size at {name}"
    );
    let observed =
        hash_file(&file, size).with_context(|| format!("hashing destination object {name}"))?;
    ensure!(
        observed == sha256,
        "the NFS destination holds different bytes at {name}"
    );
    Ok(true)
}

fn hash_file(file: &File, size: u64) -> Result<String> {
    let mut reader = file;
    reader.seek(SeekFrom::Start(0))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_BUFFER];
    let mut total = 0u64;
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        total += read as u64;
        hasher.update(&buffer[..read]);
    }
    ensure!(
        total == size,
        "a destination file does not have its declared size"
    );
    Ok(hex::encode(hasher.finalize()))
}

/// One parsed line of `/proc/self/mounts`.
struct MountEntry {
    mount_point: String,
    fstype: String,
    source: String,
}

fn unescape_mount_field(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\' && index + 3 < bytes.len() {
            let digits = &text[index + 1..index + 4];
            if digits.bytes().all(|byte| matches!(byte, b'0'..=b'7'))
                && let Ok(value) = u8::from_str_radix(digits, 8)
            {
                out.push(value as char);
                index += 4;
                continue;
            }
        }
        out.push(bytes[index] as char);
        index += 1;
    }
    out
}

fn parse_mounts(table: &str) -> Vec<MountEntry> {
    let mut entries = Vec::new();
    for line in table.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 4 {
            continue;
        }
        entries.push(MountEntry {
            source: unescape_mount_field(fields[0]),
            mount_point: unescape_mount_field(fields[1]),
            fstype: fields[2].to_owned(),
        });
    }
    entries
}

fn normalize_path(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        "/".into()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// The export a mount names in `/proc/self/mounts`: the source server plus the normalized
/// export path, e.g. `server:/srv/export`.
fn normalize_export(source: &str) -> Result<String> {
    let (server, source_path) = source
        .split_once(':')
        .context("the mount source names no NFS server and export")?;
    ensure!(!server.is_empty(), "the mount source names no server");
    let source_path = if source_path.is_empty() {
        "/"
    } else {
        source_path
    };
    Ok(format!("{server}:{}", normalize_path(source_path)))
}

fn path_covered(mount_point: &str, destination: &str) -> bool {
    let mount_point = normalize_path(mount_point);
    let destination = normalize_path(destination);
    mount_point == "/"
        || destination == mount_point
        || destination.starts_with(&format!("{mount_point}/"))
}

/// Reads a descriptor's mount id with `statx(STATX_MNT_ID)`, without procfs.
fn statx_mount_id(fd: std::os::fd::RawFd) -> std::io::Result<u64> {
    let mut buf: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `buf` is valid for the duration of the call and `""` with AT_EMPTY_PATH
    // refers to `fd`.
    let rc = unsafe {
        libc::statx(
            fd,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            &mut buf,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    if buf.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "statx did not report a mount id",
        ));
    }
    Ok(buf.stx_mnt_id)
}

/// Reads a path's mount id with `statx(STATX_MNT_ID)`, without procfs.
fn statx_mount_id_of_path(path: &str) -> Option<u64> {
    let path = CString::new(path).ok()?;
    let mut buf: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `path` is a valid NUL-terminated C string and `buf` is valid for the call.
    let rc = unsafe {
        libc::statx(
            libc::AT_FDCWD,
            path.as_ptr(),
            0,
            libc::STATX_MNT_ID,
            &mut buf,
        )
    };
    (rc == 0 && buf.stx_mask & libc::STATX_MNT_ID != 0).then_some(buf.stx_mnt_id)
}

fn mount_id_of(directory: &std::fs::File) -> Result<u64> {
    use std::os::fd::AsRawFd;
    statx_mount_id(directory.as_raw_fd())
        .context("reading the opened destination's mount id with statx")
}

/// The NFS preflight. The deployment provides the mount or automount; the uploader mounts
/// nothing and has no mount privilege. It opens the destination read-only (triggering a
/// configured automount), reads that descriptor's mount id with `statx(STATX_MNT_ID)`, finds
/// the `/proc/self/mounts` entry whose mount point resolves to that same mount id, requires its
/// type to be `nfs` or `nfs4`, its source to name the profile's expected export and its mount
/// point to cover the destination, and only then stats and reads the directory. Neither
/// `/proc/self/mountinfo` nor another process's procfs entries are read. A readable local
/// directory in the mount's place fails closed.
///
/// Scope: this validates the existing deployment-provided mount before the stat; it does not
/// mount or unmount the export. True mount-and-unmount remains deferred because the uploader has
/// no mount privilege.
pub fn preflight(
    text: &str,
    expected_export: &str,
    mounts: &std::path::Path,
) -> Result<serde_json::Value> {
    preflight_with_stat(text, expected_export, mounts, |directory| {
        directory.metadata()
    })
}

/// `preflight` with the destination stat injected so tests can prove mount validation happens
/// before any stat of the destination. Production always passes `File::metadata`.
fn preflight_with_stat<F>(
    text: &str,
    expected_export: &str,
    mounts: &std::path::Path,
    stat: F,
) -> Result<serde_json::Value>
where
    F: FnOnce(&std::fs::File) -> std::io::Result<std::fs::Metadata>,
{
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let destination = NfsDestination::parse(text)?;
    let path = destination.as_path();
    let directory = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening the NFS destination root {path}"))?;
    let mount_id = mount_id_of(&directory)?;
    let table = std::fs::read_to_string(mounts)
        .with_context(|| format!("reading the mount table {}", mounts.display()))?;
    let entries = parse_mounts(&table);
    let matching_id =
        |entry: &&MountEntry| statx_mount_id_of_path(&entry.mount_point) == Some(mount_id);
    let entry = entries
        .iter()
        .filter(|entry| path_covered(&entry.mount_point, path))
        .filter(matching_id)
        .max_by_key(|entry| normalize_path(&entry.mount_point).len())
        .or_else(|| {
            entries
                .iter()
                .filter(|entry| !path_covered(&entry.mount_point, path))
                .find(matching_id)
        })
        .with_context(|| {
            format!("the opened destination's mount id {mount_id} is not in the mount table")
        })?;
    ensure!(
        entry.fstype == "nfs" || entry.fstype == "nfs4",
        "the opened destination is a {} filesystem, not an nfs mount",
        entry.fstype
    );
    let observed_export = normalize_export(&entry.source)?;
    ensure!(
        observed_export == expected_export,
        "the destination mount is export {observed_export}, not the configured {expected_export}"
    );
    ensure!(
        path_covered(&entry.mount_point, path),
        "the destination {} is outside the mount point {}",
        path,
        entry.mount_point
    );
    let metadata =
        stat(&directory).with_context(|| format!("reading the NFS destination root {path}"))?;
    ensure!(
        metadata.is_dir(),
        "the NFS destination root is not a directory"
    );
    let entries = std::fs::read_dir(format!("/proc/self/fd/{}", directory.as_raw_fd()))
        .with_context(|| format!("reading the NFS destination root {path}"))?
        .count();
    Ok(serde_json::json!({
        "scheme": "nfs",
        "destination": text,
        "mount_id": mount_id,
        "fstype": entry.fstype,
        "export": observed_export,
        "entries": entries,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mount_id_of_path(path: &std::path::Path) -> u64 {
        use std::os::unix::fs::OpenOptionsExt;
        let dir = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(path)
            .expect("opening the fixture directory");
        mount_id_of(&dir).expect("mount id")
    }

    #[test]
    fn mounts_entries_and_statx_mount_ids_match_the_descriptor() {
        let table = "server:/srv/export /mnt/export nfs4 rw,relatime 0 0\n";
        let entries = parse_mounts(table);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].fstype, "nfs4");
        assert_eq!(entries[0].mount_point, "/mnt/export");
        assert_eq!(entries[0].source, "server:/srv/export");
        assert_eq!(
            normalize_export(&entries[0].source).unwrap(),
            "server:/srv/export"
        );
        assert_eq!(normalize_export("server:/srv/").unwrap(), "server:/srv");
        assert_eq!(normalize_export("server:").unwrap(), "server:/");
        assert!(path_covered("/mnt/export", "/mnt/export"));
        assert!(path_covered("/mnt/export", "/mnt/export/job-1"));
        assert!(!path_covered("/mnt/export", "/mnt/export-other"));
        assert!(path_covered("/", "/anything"));

        let temp = tempfile::tempdir().expect("tempdir");
        let directory = File::open(temp.path()).expect("open fixture directory");
        let descriptor_id = mount_id_of(&directory).expect("descriptor mount id");
        let path = temp.path().to_str().expect("path");
        assert_eq!(statx_mount_id_of_path(path), Some(descriptor_id));
    }

    #[test]
    fn a_readable_local_directory_is_refused_by_the_nfs_preflight() {
        let temp = tempfile::tempdir().expect("tempdir");
        let marker = temp.path().join("existing-entry");
        std::fs::write(&marker, b"unchanged").expect("writing marker");
        let before = std::fs::read_dir(temp.path())
            .expect("reading fixture directory")
            .map(|entry| entry.expect("entry").file_name())
            .collect::<Vec<_>>();
        let mtime = std::fs::metadata(&marker)
            .expect("marker metadata")
            .modified()
            .expect("marker mtime");
        let path = temp.path().to_str().expect("path");
        let destination = format!("nfs://{path}");
        let error = preflight(
            &destination,
            "server:/srv/export",
            std::path::Path::new("/proc/self/mounts"),
        )
        .expect_err("a local directory must be refused");
        let text = format!("{error:#}");
        assert!(
            text.contains("not an nfs mount") || text.contains("not in the mount table"),
            "{text}"
        );
        let after = std::fs::read_dir(temp.path())
            .expect("reading fixture directory")
            .map(|entry| entry.expect("entry").file_name())
            .collect::<Vec<_>>();
        assert_eq!(
            before, after,
            "the refused preflight changed the directory entries"
        );
        assert_eq!(
            std::fs::metadata(&marker)
                .expect("marker metadata")
                .modified()
                .expect("marker mtime"),
            mtime,
            "the refused preflight changed a file mtime"
        );
        assert_eq!(
            std::fs::read(&marker).expect("reading marker"),
            b"unchanged"
        );
    }

    #[test]
    fn mount_validation_fails_before_the_destination_is_stat() {
        use std::cell::Cell;

        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().to_str().expect("path");
        let destination = format!("nfs://{path}");
        let fixture = tempfile::tempdir().expect("mounts dir");
        let table = fixture.path().join("mounts");
        let line = |fstype: &str, mount_point: &str| {
            format!("server:/srv/export {mount_point} {fstype} rw 0 0\n")
        };
        for (case, content, expected) in [
            (
                "wrong filesystem type",
                line("ext4", path),
                "not an nfs mount",
            ),
            (
                "missing mount id",
                line("nfs4", "/proc"),
                "not in the mount table",
            ),
        ] {
            std::fs::write(&table, content).expect("writing fixture mounts");
            let stat_called = Cell::new(false);
            let error = preflight_with_stat(&destination, "server:/srv/export", &table, |dir| {
                stat_called.set(true);
                dir.metadata()
            })
            .expect_err("mismatched mount accepted");
            assert!(
                format!("{error:#}").contains(expected),
                "{case}: {expected}: {error:#}"
            );
            assert!(
                !stat_called.get(),
                "{case}: preflight statted the destination before validating the mount"
            );
        }
    }

    #[test]
    fn a_matching_nfs_mount_entry_passes_and_mismatches_fail_closed() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().to_str().expect("path");
        let destination = format!("nfs://{path}");
        let mount_id = mount_id_of_path(temp.path());
        let fixture = tempfile::tempdir().expect("mounts dir");
        let table = fixture.path().join("mounts");
        let line = |fstype: &str, source: &str, mount_point: &str| {
            format!("{source} {mount_point} {fstype} rw,relatime 0 0\n")
        };
        std::fs::write(&table, line("nfs4", "server:/srv/export", path))
            .expect("writing fixture mounts");
        let evidence = preflight(&destination, "server:/srv/export", &table).expect("pass");
        assert_eq!(evidence["scheme"], "nfs");
        assert_eq!(evidence["fstype"], "nfs4");
        assert_eq!(evidence["mount_id"], mount_id);
        assert_eq!(evidence["export"], "server:/srv/export");

        let elsewhere = fixture.path().to_str().expect("fixture path");
        for (fstype, source, mount_point, expected) in [
            ("ext4", "server:/srv/export", path, "not an nfs mount"),
            ("nfs4", "other:/srv/export", path, "export"),
            ("nfs4", "server:/srv/other", path, "export"),
            (
                "nfs4",
                "server:/srv/export",
                elsewhere,
                "outside the mount point",
            ),
            ("tmpfs", "/dev", path, "not an nfs mount"),
        ] {
            std::fs::write(&table, line(fstype, source, mount_point))
                .expect("writing fixture mounts");
            let error = preflight(&destination, "server:/srv/export", &table)
                .expect_err("mismatched mount accepted");
            assert!(
                format!("{error:#}").contains(expected),
                "{expected}: {error:#}"
            );
        }
        std::fs::write(&table, line("nfs4", "server:/srv/export", "/proc"))
            .expect("writing fixture mounts");
        let error = preflight(&destination, "server:/srv/export", &table)
            .expect_err("missing mount id accepted");
        assert!(
            format!("{error:#}").contains("not in the mount table"),
            "{error:#}"
        );
    }

    #[test]
    fn destination_is_the_normalized_local_mount_path() {
        let destination =
            NfsDestination::parse("nfs:///var/lib/portstamp/releases/").expect("parse");
        assert_eq!(
            destination.base,
            "nfs:///var/lib/portstamp/releases".to_owned()
        );
        assert_eq!(destination.as_path(), "/var/lib/portstamp/releases");
    }

    #[test]
    fn destination_refuses_remote_and_relative_forms() {
        for text in [
            "nfs://server/export",
            "nfs://relative/path",
            "nfs:///",
            "nfs:////export",
            "nfs:///var/lib/../etc",
            "nfs:///var/lib/releases?x",
            "nfs:///var/lib/release copy",
        ] {
            assert!(NfsDestination::parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn manifest_keys_are_job_relative_content_addresses() {
        let temp = tempfile::tempdir().expect("tempdir");
        let text = format!("nfs://{}", temp.path().display());
        let destination = NfsDestination::parse(&text).expect("parse");
        let transport = NfsTransport {
            destination,
            job: 7,
            base: File::open(temp.path()).expect("open"),
            guard: &|| Ok(()),
            objects: BTreeMap::new(),
            evidence: None,
            temp_sequence: 0,
        };
        let sha = "a".repeat(64);
        assert_eq!(
            transport.relative_key(&sha),
            format!("job-7/objects/sha256/{sha}")
        );
        assert_eq!(
            transport
                .object_name_for_key(&format!("job-7/objects/sha256/{sha}"))
                .expect("object key"),
            sha.as_str()
        );
        assert!(
            transport
                .object_name_for_key(&format!("job-8/objects/sha256/{sha}"))
                .is_err()
        );
    }
}
