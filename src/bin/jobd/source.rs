use anyhow::{Context, Result, bail};
use std::fs::File;
use std::os::fd::{AsFd, AsRawFd};
use std::path::Path;

use crate::fsutil;

/// Opens the selected source and verifies it is still the same file the operator was shown.
pub fn open_selected(
    root: &Path,
    expected_uid: u32,
    rel: &str,
    dev: u64,
    ino: u64,
) -> Result<File> {
    let file = open_regular(root, expected_uid, rel)?;
    let (actual_dev, actual_ino) = fsutil::dev_ino(&file)?;
    if actual_dev != dev || actual_ino != ino {
        bail!("selected source changed since it was listed; refresh the intake");
    }
    Ok(file)
}

/// Resolves `rel` beneath `root` without following symlinks or crossing mounts, then opens it
/// non-blocking so a FIFO cannot stall the daemon and verifies it is a regular file. The root
/// itself must still belong to `expected_uid`, so a source opened for staging is one the same
/// account could have listed.
pub fn open_regular(root: &Path, expected_uid: u32, rel: &str) -> Result<File> {
    if rel.is_empty()
        || rel.starts_with('/')
        || rel
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
    {
        bail!("unsafe path");
    }
    let root_fd = fsutil::open_dir_nofollow(root)?;
    owner_is(root_fd.as_fd(), expected_uid)?;
    let dir = fsutil::open_at(&root_fd, ".", libc::O_PATH | libc::O_DIRECTORY, 0)
        .context("reopening root")?;
    let mut how = crate::custody::open_how(
        libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
    );
    let c = fsutil::cstr(rel.as_bytes())?;
    // SAFETY: c is NUL-terminated; dir is an open directory descriptor; how is a valid open_how.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            dir.as_raw_fd(),
            c.as_ptr(),
            &mut how,
            std::mem::size_of::<libc::open_how>(),
        ) as libc::c_int
    };
    if fd < 0 {
        return Err(fsutil::errno()).context("opening selected source");
    }
    // SAFETY: fd is a fresh owned descriptor.
    let fd: std::os::fd::OwnedFd = unsafe { std::os::fd::FromRawFd::from_raw_fd(fd) };
    if !fsutil::is_regular(&fd)? {
        bail!("selected source is not a regular file");
    }
    Ok(File::from(fd))
}

pub fn open_intake_root(path: &Path) -> Result<std::os::fd::OwnedFd> {
    let fd = fsutil::open_dir_nofollow(path)
        .with_context(|| format!("opening intake {}", path.display()))?;
    if !fsutil::is_directory(&fd)? {
        bail!("intake is not a directory");
    }
    Ok(fd)
}

/// The intake root must belong to the one account the deployment designates as its source
/// owner: the operator in the two-account workflow, the daemon's own account otherwise.
pub fn owner_is(fd: impl AsFd, expected_uid: u32) -> Result<()> {
    let uid = fsutil::owner_uid(&fd)?;
    if uid != expected_uid {
        bail!(
            "intake root is owned by uid {uid}, not the expected source owner uid {expected_uid}"
        );
    }
    Ok(())
}
