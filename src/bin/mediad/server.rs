//! The broker's restricted Unix socket.
//!
//! The socket directory is owned by the broker account, setgid and unreachable by other users.
//! Every connection is authorised against the kernel-reported peer uid: only jobd's account is
//! answered. A request carries job and grant identifiers, never a device path or mount arguments.

use anyhow::{Context, Result, bail, ensure};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use portstamp::mediad::{MediReply, MediRequest};

use crate::allowlist::AllowlistTrust;
use crate::grant::{Broker, Mounts};
use crate::guard::Guard;
use crate::options::Config;

const MAX_REPLY: usize = 256 * 1024;

pub fn serve(config: Config) -> Result<()> {
    let trust = config
        .allowlist_trust
        .as_deref()
        .map(AllowlistTrust::load)
        .transpose()?;
    let allowlist = match (&trust, &config.allowlist, &config.allowlist_signature) {
        (Some(trust), Some(body), Some(signature)) => {
            Some(crate::allowlist::read_signed(trust, body, signature)?)
        }
        (None, None, None) => None,
        _ => bail!("device allowlist trust, body and signature must be provisioned together"),
    };
    let mounts = crate::mount::LinuxMounts::new(&config.mount_root);
    let guard = crate::guard::UsbGuardCli::new(&config.usbguard);
    let broker = Broker::new(config.clone(), trust, allowlist, mounts, guard);
    serve_broker(&config.socket, config.client_uid, broker)
}

pub fn serve_broker<M, G>(path: &Path, client_uid: u32, broker: Broker<M, G>) -> Result<()>
where
    M: Mounts + Send + 'static,
    G: Guard + Send + 'static,
{
    let socket = Socket::bind(path)?;
    let broker = Arc::new(Mutex::new(broker));
    if broker
        .lock()
        .map(|broker| broker.status())
        .is_ok_and(|status| status.is_none())
    {
        eprintln!(
            "portstamp-mediad: no signed device allowlist provisioned; every grant is refused"
        );
    }
    loop {
        let stream = match socket.accept() {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("portstamp-mediad: accept failed: {error:#}");
                continue;
            }
        };
        let uid = match peer_uid(&stream) {
            Ok(uid) => uid,
            Err(_) => continue,
        };
        let broker = Arc::clone(&broker);
        std::thread::Builder::new()
            .name("mediad-rpc".into())
            .spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
                let reply = if uid != client_uid {
                    eprintln!("portstamp-mediad: refused peer uid {uid}");
                    MediReply::Error(format!(
                        "not permitted: local peer uid {uid} is not the job service"
                    ))
                } else {
                    match portstamp::protocol::receive::<MediRequest>(&stream) {
                        Ok(request) => answer(&broker, request),
                        Err(error) => MediReply::Error(format!("unreadable request: {error}")),
                    }
                };
                match serde_json::to_vec(&reply) {
                    Ok(bytes) if bytes.len() <= MAX_REPLY => {
                        let _ = portstamp::protocol::send(&stream, &reply);
                    }
                    _ => {
                        let _ = portstamp::protocol::send(
                            &stream,
                            &MediReply::Error("reply exceeded the protocol frame limit".into()),
                        );
                    }
                }
            })?;
    }
}

fn answer<M: Mounts, G: Guard>(broker: &Mutex<Broker<M, G>>, request: MediRequest) -> MediReply {
    let mut broker = match broker.lock() {
        Ok(broker) => broker,
        Err(_) => return MediReply::Error("media broker is unavailable".into()),
    };
    broker.expire();
    match request {
        MediRequest::Ping => MediReply::Pong,
        MediRequest::Status => MediReply::Status(broker.status()),
        MediRequest::Devices => match broker.devices() {
            Ok(devices) => MediReply::Devices { devices },
            Err(error) => MediReply::Error(format!("{error:#}")),
        },
        MediRequest::Grant {
            grant_id,
            job,
            request_id,
        } => match broker.grant(&grant_id, job, &request_id) {
            Ok(grant) => MediReply::Granted(grant),
            Err(error) => MediReply::Error(format!("{error:#}")),
        },
        MediRequest::Release { grant_id } => match broker.release(&grant_id) {
            Ok(released) => MediReply::Released(released),
            Err(error) => MediReply::Error(format!("{error:#}")),
        },
    }
}

/// The uid of the account at the other end of `stream`, as the kernel reports it.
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
        bail!(
            "reading peer credentials: {}",
            std::io::Error::last_os_error()
        );
    }
    Ok(cred.uid)
}

struct Socket {
    listener: UnixListener,
    path: PathBuf,
}

impl Socket {
    fn bind(path: &Path) -> Result<Self> {
        check_socket_directory(path)?;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            ensure!(
                meta.file_type().is_socket(),
                "{} exists and is not a socket",
                path.display()
            );
            std::fs::remove_file(path)
                .with_context(|| format!("removing stale socket {}", path.display()))?;
        }
        let listener =
            UnixListener::bind(path).with_context(|| format!("binding {}", path.display()))?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
        Ok(Self {
            listener,
            path: path.to_owned(),
        })
    }

    fn accept(&self) -> Result<UnixStream> {
        let (stream, _) = self.listener.accept()?;
        Ok(stream)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The socket directory must be a real directory owned by the broker, setgid so the socket
/// inherits the jobd group, and inaccessible to other users. Provisioning is
/// `install -d -m 2750 -o portstamp-mediad -g portstamp-clients /run/portstamp/mediad`.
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
        "socket directory {} must be owned by the broker uid {euid}",
        dir.display()
    );
    ensure!(
        meta.mode() & 0o2000 != 0,
        "socket directory {} must be setgid so the socket inherits the client group",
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
