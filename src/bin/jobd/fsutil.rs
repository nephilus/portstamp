use anyhow::{Context, Result, bail};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

pub fn cstr(bytes: &[u8]) -> Result<std::ffi::CString> {
    std::ffi::CString::new(bytes).map_err(|_| anyhow::anyhow!("path contains a NUL byte"))
}

pub fn errno() -> io::Error {
    io::Error::last_os_error()
}

pub fn mkdir_private(path: &Path) -> Result<()> {
    match fs::create_dir(path) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e).with_context(|| format!("creating {}", path.display())),
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))
        .with_context(|| format!("restricting {}", path.display()))
}

pub fn open_dir_nofollow(path: &Path) -> Result<OwnedFd> {
    let c = cstr(path.as_os_str().as_encoded_bytes())?;
    // SAFETY: c is a valid NUL-terminated path.
    let fd = unsafe {
        libc::open(
            c.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(errno()).with_context(|| format!("opening {}", path.display()));
    }
    // SAFETY: fd is a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn open_at(
    dir: &OwnedFd,
    name: &str,
    flags: libc::c_int,
    mode: libc::mode_t,
) -> Result<OwnedFd> {
    let c = cstr(name.as_bytes())?;
    // SAFETY: c is NUL-terminated; dir is an open directory descriptor.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c.as_ptr(),
            flags | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            mode,
        )
    };
    if fd < 0 {
        return Err(errno()).with_context(|| format!("opening {name}"));
    }
    // SAFETY: fd is a fresh owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub fn mkdir_at(dir: &OwnedFd, name: &str, mode: libc::mode_t) -> Result<()> {
    let c = cstr(name.as_bytes())?;
    // SAFETY: c is NUL-terminated; dir is an open directory descriptor.
    let rc = unsafe { libc::mkdirat(dir.as_raw_fd(), c.as_ptr(), mode) };
    if rc < 0 {
        let e = errno();
        if e.kind() != io::ErrorKind::AlreadyExists {
            return Err(e).with_context(|| format!("creating {name}"));
        }
    }
    Ok(())
}

pub fn fsync_dir(dir: &OwnedFd) -> io::Result<()> {
    // SAFETY: dir is an open directory descriptor.
    if unsafe { libc::fsync(dir.as_raw_fd()) } < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn is_regular(fd: &impl AsFd) -> io::Result<bool> {
    // SAFETY: zeroed stat is a valid initial value.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is open, st is a valid out pointer.
    if unsafe { libc::fstat(fd.as_fd().as_raw_fd(), &mut st) } < 0 {
        return Err(errno());
    }
    Ok(st.st_mode & libc::S_IFMT == libc::S_IFREG)
}

pub fn is_directory(fd: &impl AsFd) -> io::Result<bool> {
    // SAFETY: zeroed stat is a valid initial value.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is open, st is a valid out pointer.
    if unsafe { libc::fstat(fd.as_fd().as_raw_fd(), &mut st) } < 0 {
        return Err(errno());
    }
    Ok(st.st_mode & libc::S_IFMT == libc::S_IFDIR)
}

pub fn file_size(fd: &impl AsFd) -> io::Result<u64> {
    // SAFETY: zeroed stat is a valid initial value.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is open, st is a valid out pointer.
    if unsafe { libc::fstat(fd.as_fd().as_raw_fd(), &mut st) } < 0 {
        return Err(errno());
    }
    Ok(st.st_size as u64)
}

// The width of nlink_t varies across Linux targets.
#[allow(clippy::unnecessary_cast)]
pub fn nlink(fd: &impl AsFd) -> io::Result<u64> {
    // SAFETY: zeroed stat is a valid initial value.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fd is open, st is a valid out pointer.
    if unsafe { libc::fstat(fd.as_fd().as_raw_fd(), &mut st) } < 0 {
        return Err(errno());
    }
    Ok(st.st_nlink as u64)
}

/// Copies and hashes in one pass, stopping at the next read when `stop` is set. The caller owns
/// the partial destination and must remove it; the copy never publishes a partial file.
pub fn copy_hash(
    src: &mut impl Read,
    dst: &mut File,
    cap: Option<u64>,
    stop: &AtomicBool,
) -> io::Result<(String, u64)> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    let mut total = 0u64;
    loop {
        if stop.load(Ordering::SeqCst) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "staging stopped at an audit hold or operator cancel",
            ));
        }
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        if let Some(cap) = cap
            && total + n as u64 > cap
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "file changed while staging",
            ));
        }
        hasher.update(&buf[..n]);
        dst.write_all(&buf[..n])?;
        total += n as u64;
    }
    Ok((hex::encode(hasher.finalize()), total))
}

pub fn hash_reader(src: &mut impl Read) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1024 * 1024];
    loop {
        let n = src.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

pub fn write_atomic(dir: &OwnedFd, name: &str, bytes: &[u8]) -> Result<()> {
    let tmp = format!(".{name}.tmp");
    let _ = unlink_at(dir, &tmp);
    let mut file = File::from(open_at(
        dir,
        &tmp,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?);
    file.write_all(bytes)?;
    file.sync_all()?;
    rename_at(dir, &tmp, name)?;
    fsync_dir(dir)?;
    Ok(())
}

pub fn read_at(dir: &OwnedFd, name: &str) -> Result<Option<Vec<u8>>> {
    let fd = match open_at(dir, name, libc::O_RDONLY, 0) {
        Ok(fd) => fd,
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    let mut file = File::from(fd);
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    Ok(Some(bytes))
}

pub fn unlink_at(dir: &OwnedFd, name: &str) -> io::Result<()> {
    let c = cstr(name.as_bytes()).map_err(io::Error::other)?;
    // SAFETY: c is NUL-terminated; dir is an open directory descriptor.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), c.as_ptr(), 0) } < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn rename_at(dir: &OwnedFd, from: &str, to: &str) -> io::Result<()> {
    let a = cstr(from.as_bytes()).map_err(io::Error::other)?;
    let b = cstr(to.as_bytes()).map_err(io::Error::other)?;
    // SAFETY: both names are NUL-terminated; dir is an open directory descriptor.
    if unsafe { libc::renameat(dir.as_raw_fd(), a.as_ptr(), dir.as_raw_fd(), b.as_ptr()) } < 0 {
        Err(errno())
    } else {
        Ok(())
    }
}

pub fn create_file_at(dir: &OwnedFd, name: &str) -> Result<File> {
    let fd = open_at(
        dir,
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    Ok(File::from(fd))
}

pub fn open_regular_at(dir: &OwnedFd, name: &str) -> Result<File> {
    let fd = open_at(dir, name, libc::O_RDONLY | libc::O_NONBLOCK, 0)?;
    if !is_regular(&fd)? {
        bail!("{name} is not a regular file");
    }
    Ok(File::from(fd))
}

pub fn dir_entries(dir: &OwnedFd) -> Result<Vec<String>> {
    let proc = format!("/proc/self/fd/{}", dir.as_raw_fd());
    let mut names = Vec::new();
    for entry in fs::read_dir(&proc)? {
        let entry = entry?;
        let name = entry.file_name();
        if let Some(name) = name.to_str() {
            names.push(name.to_owned());
        }
    }
    names.sort();
    Ok(names)
}

pub fn dir_entries_path(dir: &Path) -> Result<Vec<String>> {
    let mut names = Vec::new();
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        if let Some(name) = name.to_str() {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

// The widths of the statvfs fields vary across Linux targets.
#[allow(clippy::unnecessary_cast)]
pub fn free_bytes(path: &Path) -> u64 {
    // SAFETY: zeroed statvfs is a valid initial value.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let Ok(c) = cstr(path.as_os_str().as_encoded_bytes()) else {
        return 0;
    };
    // SAFETY: c is NUL-terminated, st is a valid out pointer.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } < 0 {
        return 0;
    }
    (st.f_bavail as u64).saturating_mul(st.f_frsize as u64)
}

pub fn owner_uid(fd: &impl AsFd) -> io::Result<u32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_fd().as_raw_fd(), &mut st) } < 0 {
        return Err(errno());
    }
    Ok(st.st_uid)
}

pub fn mode(fd: &impl AsFd) -> io::Result<libc::mode_t> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_fd().as_raw_fd(), &mut st) } < 0 {
        return Err(errno());
    }
    Ok(st.st_mode & 0o7777)
}

pub fn dev_ino(fd: &impl AsFd) -> io::Result<(u64, u64)> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_fd().as_raw_fd(), &mut st) } < 0 {
        return Err(errno());
    }
    Ok((st.st_dev, st.st_ino))
}

pub fn unix_now() -> i64 {
    // SAFETY: time has no preconditions.
    unsafe { libc::time(std::ptr::null_mut()) }
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    if let Ok(mut f) = File::open("/dev/urandom")
        && f.read_exact(&mut buf).is_ok()
    {
        return hex::encode(buf);
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    hex::encode(format!("{now}-{}", std::process::id()).as_bytes())
}
