//! Offline definition bundles. The store must be provisioned by the maintenance owner;
//! jobd may read it but must not be able to change its contents or replace the store.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const FILES: [&str; 4] = ["main.cvd", "daily.cvd", "bytecode.cvd", "clamav.crt"];
pub const DEFAULT_MAX_AGE_SECS: u64 = 7 * 24 * 60 * 60;
const MANIFEST_BYTES: u64 = 16 * 1024;
const MAX_DATABASE_BYTES: u64 = 512 * 1024 * 1024;
const MANIFEST: &str = "manifest.json";
const SIGNATURE: &str = "manifest.sig";
const POINTER: &str = "active.json";
const GENERATION: &str = "generation-";

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Artifact {
    pub bytes: u64,
    pub sha256: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: u32,
    pub engine: String,
    pub sequence: u64,
    pub published_unix: u64,
    pub files: BTreeMap<String, Artifact>,
}

impl Manifest {
    fn validate(&self) -> Result<()> {
        ensure!(self.schema == 1, "unsupported definitions manifest schema");
        ensure!(
            self.engine == crate::ENGINE_VERSION,
            "definitions bundle is not for ClamAV {}",
            crate::ENGINE_VERSION
        );
        ensure!(
            self.sequence > 0 && self.published_unix > 0,
            "invalid sequence or publication time"
        );
        ensure!(
            self.files.len() == FILES.len(),
            "unexpected definition manifest members"
        );
        let mut total = 0;
        for name in FILES {
            let entry = self
                .files
                .get(name)
                .with_context(|| format!("missing {name} in manifest"))?;
            ensure!(
                entry.bytes > 0 && entry.bytes <= MAX_DATABASE_BYTES,
                "invalid size for {name}"
            );
            total += entry.bytes;
            ensure!(
                entry.sha256.len() == 64
                    && entry
                        .sha256
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
                "invalid SHA-256 for {name}"
            );
        }
        ensure!(
            total <= MAX_DATABASE_BYTES,
            "definitions bundle exceeds the size limit"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Active {
    generation: String,
    pub manifest: Manifest,
}

impl Active {
    pub fn database_path(&self, store: &Path) -> PathBuf {
        store.join(&self.generation).join("db")
    }
}

fn protected_store(store: &Path) -> Result<File> {
    let dir = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(store)
        .with_context(|| format!("opening definitions store {}", store.display()))?;
    ensure!(
        dir.metadata()?.mode() & 0o022 == 0,
        "definitions store must not be group- or world-writable"
    );
    Ok(dir)
}

fn read_active(store: &Path) -> Result<Option<Active>> {
    let file = match open_file(&store.join(POINTER), false) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err).context("opening active definitions record"),
    };
    let record: Active = serde_json::from_slice(&read_bounded(file, 2 * MANIFEST_BYTES)?)
        .context("decoding active definitions record")?;
    record.manifest.validate()?;
    ensure!(
        record
            .generation
            .strip_prefix(GENERATION)
            .is_some_and(|id| id.len() == 6 && id.bytes().all(|b| b.is_ascii_alphanumeric())),
        "invalid active generation name"
    );
    let generation = store.join(&record.generation);
    ensure!(
        fs::symlink_metadata(&generation)?.is_dir()
            && fs::symlink_metadata(record.database_path(store))?.is_dir(),
        "active definitions generation is not a directory"
    );
    Ok(Some(record))
}

pub fn active(store: &Path) -> Result<Active> {
    protected_store(store)?;
    read_active(store)?.context("no active definitions; import a signed bundle first")
}

/// Verify the captured bytes, check incoming data against the active high-water mark, then
/// publish one pointer that is both the active generation and the rollback boundary.
pub fn import(
    bundle: &Path,
    public_key: &Path,
    store: &Path,
    max_age: Duration,
    verify: impl FnOnce(&Path) -> Result<()>,
) -> Result<Active> {
    ensure!(
        !max_age.is_zero(),
        "definitions maximum age must be positive"
    );
    let store_dir = protected_store(store)?;
    // SAFETY: geteuid has no preconditions.
    ensure!(
        store_dir.metadata()?.uid() == unsafe { libc::geteuid() },
        "import must run as the definitions store owner"
    );
    let directory = File::options()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(bundle)
        .context("opening bundle directory")?;
    let source = PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd()));
    let public_key = public_key
        .canonicalize()
        .context("locating provisioned signing key")?;
    ensure!(
        !public_key.starts_with(fs::read_link(&source)?),
        "verification key must be provisioned outside the bundle"
    );
    let entries = fs::read_dir(&source)?
        .take(FILES.len() + 3)
        .map(|entry| entry.map(|e| e.file_name()))
        .collect::<io::Result<BTreeSet<_>>>()?;
    let expected = FILES
        .into_iter()
        .chain([MANIFEST, SIGNATURE])
        .map(std::ffi::OsString::from)
        .collect();
    ensure!(
        entries == expected,
        "bundle must contain exactly the four definition files, manifest.json and manifest.sig"
    );
    let json = read_bounded(open_file(&source.join(MANIFEST), true)?, MANIFEST_BYTES)?;
    let signature = read_bounded(open_file(&source.join(SIGNATURE), true)?, 64)?;
    ensure!(
        signature.len() == 64,
        "manifest.sig must be a raw Ed25519 signature"
    );
    let staging = tempfile::Builder::new()
        .prefix(GENERATION)
        .tempdir_in(store)?;
    let json_path = staging.path().join(MANIFEST);
    let sig_path = staging.path().join(SIGNATURE);
    write_synced(&json_path, &json)?;
    write_synced(&sig_path, &signature)?;
    let key = Command::new("/usr/bin/openssl")
        .args(["pkey", "-pubin", "-inform", "PEM", "-outform", "DER", "-in"])
        .arg(public_key)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .output()
        .context("reading the provisioned key with OpenSSL")?;
    // DER SubjectPublicKeyInfo: Ed25519 OID 1.3.101.112, no parameters, 32 key bytes.
    const ED25519_SPKI: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";
    ensure!(
        key.status.success()
            && key.stdout.len() == ED25519_SPKI.len() + 32
            && key.stdout.starts_with(ED25519_SPKI),
        "verification key must be an Ed25519 public key in PEM format"
    );
    let key_path = staging.path().join("verification.der");
    fs::write(&key_path, key.stdout)?;
    let result = Command::new("/usr/bin/openssl")
        .args([
            "pkeyutl", "-verify", "-rawin", "-pubin", "-keyform", "DER", "-inkey",
        ])
        .arg(&key_path)
        .arg("-in")
        .arg(&json_path)
        .arg("-sigfile")
        .arg(&sig_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .env_clear()
        .status()
        .context("running OpenSSL Ed25519 verification")?;
    ensure!(
        result.success(),
        "definitions manifest signature verification failed"
    );
    fs::remove_file(key_path)?;
    let manifest: Manifest =
        serde_json::from_slice(&json).context("decoding signed definitions manifest")?;
    manifest.validate()?;
    check_time(&manifest, max_age)?;

    let _lock = lock(store)?;
    if let Some(previous) = read_active(store)? {
        ensure!(
            manifest.sequence > previous.manifest.sequence,
            "definitions sequence must be greater than active sequence {}",
            previous.manifest.sequence
        );
        ensure!(
            manifest.published_unix >= previous.manifest.published_unix,
            "definitions publication time would move backwards"
        );
    }
    let database = staging.path().join("db");
    fs::create_dir(&database)?;
    for name in FILES {
        copy_verified(
            &source.join(name),
            &database.join(name),
            &manifest.files[name],
        )
        .with_context(|| format!("validating {name}"))?;
    }
    let mut header = [0; 512];
    File::open(database.join("daily.cvd"))?.read_exact(&mut header)?;
    let header = std::str::from_utf8(&header)?.trim_end_matches([' ', '\0']);
    let published: u64 = header
        .strip_prefix("ClamAV-VDB:")
        .and_then(|header| header.rsplit_once(':'))
        .context("daily.cvd is missing its publication timestamp")?
        .1
        .parse()
        .context("invalid daily.cvd publication timestamp")?;
    ensure!(
        manifest.published_unix == published,
        "signed publication time differs from daily.cvd"
    );
    verify(&database).context("checking the staged databases with ClamAV")?;
    check_time(&manifest, max_age)?;
    fs::set_permissions(&database, fs::Permissions::from_mode(0o755))?;
    fs::set_permissions(staging.path(), fs::Permissions::from_mode(0o755))?;
    File::open(&database)?.sync_all()?;
    File::open(staging.path())?.sync_all()?;
    store_dir.sync_all()?;
    let active = Active {
        generation: staging
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned(),
        manifest,
    };
    let mut pointer = tempfile::NamedTempFile::new_in(store)?;
    serde_json::to_writer(pointer.as_file_mut(), &active)?;
    seal(pointer.as_file())?;
    pointer
        .persist(store.join(POINTER))
        .context("publishing active definitions")?;
    let _ = staging.keep();
    store_dir
        .sync_all()
        .context("syncing the store after publishing active definitions")?;
    Ok(active)
}

fn check_time(manifest: &Manifest, max_age: Duration) -> Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let age = now
        .checked_sub(manifest.published_unix)
        .context("definitions publication time is in the future")?;
    ensure!(age <= max_age.as_secs(), "definitions bundle is stale");
    Ok(())
}

fn lock(store: &Path) -> Result<File> {
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(store.join("import.lock"))?;
    ensure!(
        lock.metadata()?.is_file(),
        "invalid definitions import lock"
    );
    // SAFETY: the descriptor stays open until the import returns and releases its lock.
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(io::Error::last_os_error()).context("locking definitions store for import");
    }
    Ok(lock)
}

fn open_file(path: &Path, require_single_link: bool) -> io::Result<File> {
    let file = File::options()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    // An active pointer opened just before replacement can legitimately be unlinked.
    if !meta.is_file() || (require_single_link && meta.nlink() != 1) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "expected a regular file without hard links",
        ));
    }
    Ok(file)
}

fn read_bounded(file: File, max: u64) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    file.take(max + 1).read_to_end(&mut data)?;
    ensure!(
        data.len() as u64 <= max,
        "definition bundle metadata exceeds its size limit"
    );
    Ok(data)
}

fn seal(file: &File) -> Result<()> {
    file.set_permissions(fs::Permissions::from_mode(0o444))?;
    file.sync_all()?;
    Ok(())
}

fn write_synced(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(bytes)?;
    seal(&file)
}

fn copy_verified(from: &Path, to: &Path, artifact: &Artifact) -> Result<()> {
    let file = open_file(from, true)?;
    if file.metadata()?.len() != artifact.bytes {
        bail!("file length differs from signed manifest");
    }
    let mut limited = file.take(artifact.bytes + 1);
    let mut to = File::create_new(to)?;
    let mut hash = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut copied = 0;
    loop {
        let n = limited.read(&mut buf)?;
        if n == 0 {
            break;
        }
        copied += n as u64;
        to.write_all(&buf[..n])?;
        hash.update(&buf[..n]);
    }
    ensure!(
        copied == artifact.bytes && hex::encode(hash.finalize()) == artifact.sha256,
        "file does not match signed size and SHA-256"
    );
    seal(&to)
}
