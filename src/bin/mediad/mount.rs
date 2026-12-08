//! The privileged half of the broker: a private mount namespace and read-only mounts.
//!
//! The broker runs as its own account with exactly two ambient capabilities: CAP_SYS_ADMIN to
//! create a mount namespace and mount a block filesystem, and CAP_DAC_READ_SEARCH to open the
//! device node read-only. `/dev` is not hidden from the unit: the broker needs the one block node
//! the kernel published for the authorized device. Every mount is read-only with nodev, nosuid and
//! noexec, and every unmount is a normal unmount, never a lazy one.

use anyhow::{Context, Result, bail, ensure};
use std::ffi::CString;
use std::fs::File;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

/// The only filesystem this slice mounts. ext4 and NTFS need separate dirty-volume and journal
/// handling before they can be added; they are refused by name, never mounted opportunistically.
pub const SUPPORTED_FILESYSTEMS: &[&str] = &["exfat"];

/// The process-wide mount namespace is created once, lazily, before the first mount. The
/// operation is independent of the mount root, so it is not part of the per-instance state.
static NAMESPACE: LazyLock<Result<(), String>> = LazyLock::new(|| {
    // SAFETY: unshare has no pointer arguments.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(format!(
            "creating a private mount namespace failed: {}; the broker needs CAP_SYS_ADMIN",
            std::io::Error::last_os_error()
        ));
    }
    let root = CString::new("/").expect("fixed path");
    // SAFETY: root is a valid NUL-terminated path and the flags are a fixed mask.
    let rc = unsafe {
        libc::mount(
            std::ptr::null(),
            root.as_ptr(),
            std::ptr::null(),
            (libc::MS_REC | libc::MS_PRIVATE) as libc::c_ulong,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(format!(
            "making the mount namespace private failed: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
});

pub struct LinuxMounts {
    root: PathBuf,
}

impl LinuxMounts {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_owned(),
        }
    }

    /// Mounts `device` on `<root>/<grant>` inside the broker's private mount namespace, after
    /// identifying its superblock. The caller has already authorized the device in USBGuard. Only
    /// a supported filesystem is mounted; everything else is refused by name.
    pub fn mount(&self, device: &Path, grant: &str) -> Result<(PathBuf, &'static str)> {
        ensure!(
            grant.len() == 64
                && grant
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "grant id is not a valid mount name"
        );
        let file = File::options()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(device)
            .with_context(|| format!("opening device {}", device.display()))?;
        let meta = file.metadata()?;
        ensure!(
            meta.file_type().is_block_device(),
            "{} is not a block device",
            device.display()
        );
        let detected = detect(&file)?;
        ensure!(
            SUPPORTED_FILESYSTEMS.contains(&detected),
            "filesystem {detected} is not supported for intake"
        );
        self.prepare()?;
        let target = self.root.join(grant);
        std::fs::create_dir_all(&target)
            .with_context(|| format!("creating mount point {}", target.display()))?;
        let source = c_path(device)?;
        let target_c = c_path(&target)?;
        let fstype = CString::new(detected).expect("fixed filesystem name");
        let flags =
            (libc::MS_RDONLY | libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC) as libc::c_ulong;
        // SAFETY: all pointers are valid NUL-terminated strings for the duration of the call;
        // `data` is null, which the exFAT driver accepts for its default options.
        let rc = unsafe {
            libc::mount(
                source.as_ptr(),
                target_c.as_ptr(),
                fstype.as_ptr(),
                flags,
                std::ptr::null(),
            )
        };
        if rc != 0 {
            let error = std::io::Error::last_os_error();
            let _ = std::fs::remove_dir(&target);
            return Err(error).with_context(|| {
                format!(
                    "mounting {} read-only at {} failed",
                    device.display(),
                    target.display()
                )
            });
        }
        Ok((target, detected))
    }

    /// Normal unmount. A busy mount is retried briefly and then reported as a failure: lazy
    /// unmount is not proof that the operator may unplug the device.
    pub fn unmount(&self, target: &Path) -> Result<()> {
        let target_c = c_path(target)?;
        for attempt in 0..20 {
            // SAFETY: target_c is a valid NUL-terminated path.
            let rc = unsafe { libc::umount2(target_c.as_ptr(), 0) };
            if rc == 0 {
                let _ = std::fs::remove_dir(target);
                return Ok(());
            }
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EBUSY) {
                return Err(error).with_context(|| format!("unmounting {}", target.display()));
            }
            if attempt < 19 {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
        }
        bail!(
            "{} is still busy; the mount was not released",
            target.display()
        )
    }

    fn prepare(&self) -> Result<()> {
        match &*NAMESPACE {
            Ok(()) => Ok(()),
            Err(message) => bail!("{message}"),
        }
    }
}

/// Reads the superblock magic from the opened device without seeking through a large file.
pub fn detect(file: &File) -> Result<&'static str> {
    use std::os::unix::fs::FileExt;
    let mut header = [0u8; 4096];
    let read = file.read_at(&mut header, 0).unwrap_or(0);
    detect_header(&header[..read]).context("identifying the device filesystem")
}

/// A filesystem name from the first sector (and the ext superblock offset). Only the names this
/// slice knows are returned; an unknown image is refused by the caller, never mounted blindly.
pub fn detect_header(header: &[u8]) -> Result<&'static str> {
    if header.len() >= 64 && header.get(0..4) == Some(b"XFSB") {
        return Ok("xfs");
    }
    if header.len() >= 11 && header.get(3..11) == Some(b"EXFAT   ") {
        return Ok("exfat");
    }
    if header.len() >= 11 && header.get(3..11) == Some(b"NTFS    ") {
        return Ok("ntfs");
    }
    if header.len() >= 90
        && (header.get(54..62) == Some(b"FAT16   ") || header.get(82..90) == Some(b"FAT32   "))
    {
        return Ok("vfat");
    }
    if header.len() >= 1082 && header.get(1080..1082) == Some(&[0x53, 0xef]) {
        return Ok("ext4");
    }
    bail!("unrecognized filesystem superblock")
}

fn c_path(path: &Path) -> Result<CString> {
    CString::new(path.as_os_str().as_bytes())
        .with_context(|| format!("path {} contains a NUL byte", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn header(tag: &[u8], offset: usize) -> Vec<u8> {
        let mut bytes = vec![0u8; 4096];
        bytes[offset..offset + tag.len()].copy_from_slice(tag);
        bytes
    }

    #[test]
    fn known_superblocks_are_identified_and_unknown_ones_refused() {
        assert_eq!(
            detect_header(&header(b"EXFAT   ", 3)).expect("exfat"),
            "exfat"
        );
        assert_eq!(
            detect_header(&header(b"NTFS    ", 3)).expect("ntfs"),
            "ntfs"
        );
        assert_eq!(
            detect_header(&header(b"FAT32   ", 82)).expect("vfat"),
            "vfat"
        );
        assert_eq!(
            detect_header(&header(&[0x53, 0xef], 1080)).expect("ext"),
            "ext4"
        );
        assert_eq!(detect_header(&header(b"XFSB", 0)).expect("xfs"), "xfs");
        assert!(detect_header(&[0u8; 512]).is_err());
    }

    #[test]
    fn a_regular_file_is_never_a_mount_source() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let source = dir.path().join("image");
        let mut file = File::create(&source).expect("fixture image");
        file.write_all(&header(b"EXFAT   ", 3))
            .expect("write header");
        drop(file);
        let mounts = LinuxMounts::new(&dir.path().join("mnt"));
        let error = mounts
            .mount(&source, &"a".repeat(64))
            .expect_err("regular file mounted");
        assert!(
            format!("{error:#}").contains("not a block device"),
            "{error:#}"
        );
    }

    #[test]
    fn a_traversal_mount_name_is_refused() {
        let mounts = LinuxMounts::new(Path::new("/run/nonexistent"));
        let error = mounts
            .mount(Path::new("/dev/null"), "../../etc")
            .expect_err("traversal mount name accepted");
        assert!(
            format!("{error:#}").contains("not a valid mount name"),
            "{error:#}"
        );
    }
}
