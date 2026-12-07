use anyhow::{Context, Result, bail, ensure};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;

use crate::fsutil;

pub struct Socket {
    listener: UnixListener,
    path: std::path::PathBuf,
}

impl Socket {
    /// Binds the daemon socket. Legacy mode keeps it owner-only (0600). The two-account workflow
    /// needs both accounts to reach it, so it is group-accessible (0660) on a directory the
    /// deployment has already restricted to the service group; the daemon never widens a
    /// directory it did not create.
    pub fn bind(path: &Path, group_access: bool) -> Result<Self> {
        // The directory is validated before anything is unlinked, so a socket path in a
        // directory the deployment did not restrict is refused without touching it.
        if group_access {
            check_socket_directory(path)?;
        }
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if !meta.file_type().is_socket() {
                bail!("{} exists and is not a socket", path.display());
            }
            std::fs::remove_file(path)
                .with_context(|| format!("removing stale socket {}", path.display()))?;
        }
        let listener =
            UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
        let mode = if group_access { 0o660 } else { 0o600 };
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        Ok(Self {
            listener,
            path: path.to_owned(),
        })
    }

    pub fn accept(&self) -> Result<UnixStream> {
        let (stream, _) = self.listener.accept()?;
        Ok(stream)
    }

    /// The uid of the account at the other end of `stream`, as the kernel reports it. Every
    /// request is authorised against exactly this value.
    pub fn peer_uid(stream: &UnixStream) -> Result<u32> {
        // SAFETY: zeroed ucred is a valid initial value.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        // SAFETY: cred and len are valid out pointers for the connected socket.
        let rc = unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                &mut cred as *mut libc::ucred as *mut libc::c_void,
                &mut len,
            )
        };
        if rc < 0 {
            return Err(fsutil::errno()).context("reading peer credentials");
        }
        Ok(cred.uid)
    }
}

/// The socket's directory must be a real directory (not a symlink) owned by the daemon account,
/// with the setgid bit so the socket inherits the service group, and with no group or other
/// write, so neither client account can unlink and replace the daemon's socket. Provisioning is
/// `install -d -m 2750 -o SERVICE -g SERVICE-GROUP RUNTIME-DIR`, with both accounts in
/// SERVICE-GROUP and every ancestor of RUNTIME-DIR writable only by root or the service account.
fn check_socket_directory(path: &Path) -> Result<()> {
    let dir = path
        .parent()
        .with_context(|| format!("socket {} has no parent directory", path.display()))?;
    let meta = std::fs::symlink_metadata(dir)
        .with_context(|| format!("reading socket directory {}", dir.display()))?;
    ensure!(
        meta.is_dir(),
        "socket directory {} is not a real directory",
        dir.display()
    );
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    ensure!(
        meta.uid() == euid,
        "socket directory {} must be owned by the daemon uid {euid}; provision it with \
         `install -d -m 2750 -o <service> -g <service-group> {}`",
        dir.display(),
        dir.display()
    );
    ensure!(
        meta.mode() & 0o2000 != 0,
        "socket directory {} must be setgid (mode 2750) so the socket inherits the service group",
        dir.display()
    );
    ensure!(
        meta.mode() & 0o022 == 0,
        "socket directory {} must not be group- or world-writable",
        dir.display()
    );
    ensure!(
        meta.mode() & 0o007 == 0,
        "socket directory {} must not be accessible to other users",
        dir.display()
    );
    Ok(())
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
