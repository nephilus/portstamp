//! jobd's client for the media broker.
//!
//! Every call opens one connection on the broker's restricted socket, checks that the socket and
//! its directory belong to the same account the kernel reports as the peer, and sends a bounded
//! request that names a job and grant id only. jobd never passes a device path or a mount command.

use anyhow::{Context, Result, bail, ensure};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use portstamp::device_allowlist::DeviceGrant;
use portstamp::mediad::{DeviceView, MediReply, MediRequest};

const GRANT_TIMEOUT: Duration = Duration::from_secs(25);
const RELEASE_TIMEOUT: Duration = Duration::from_secs(20);
const DEVICES_TIMEOUT: Duration = Duration::from_secs(10);

pub struct Client {
    socket: PathBuf,
}

impl Client {
    pub fn new(socket: &Path) -> Self {
        Self {
            socket: socket.to_owned(),
        }
    }

    pub fn grant(&self, grant_id: &str, job: i64, request_id: &str) -> Result<DeviceGrant> {
        let reply = self.call(
            MediRequest::Grant {
                grant_id: grant_id.to_owned(),
                job,
                request_id: request_id.to_owned(),
            },
            GRANT_TIMEOUT,
        )?;
        match reply {
            MediReply::Granted(grant) => {
                ensure!(
                    grant.id == grant_id,
                    "media broker answered for a different grant"
                );
                grant.validate_mounted(job, request_id)?;
                Ok(grant)
            }
            MediReply::Error(message) => bail!("{message}"),
            _ => bail!("unexpected reply from the media broker"),
        }
    }

    /// The attached devices as the broker classified them. A request capture uses this to record
    /// the one unlisted device; listing never authorizes or mounts anything.
    pub fn devices(&self) -> Result<Vec<DeviceView>> {
        match self.call(MediRequest::Devices, DEVICES_TIMEOUT)? {
            MediReply::Devices { devices } => Ok(devices),
            MediReply::Error(message) => bail!("{message}"),
            _ => bail!("unexpected reply from the media broker"),
        }
    }

    pub fn release(&self, grant_id: &str) -> Result<Option<DeviceGrant>> {
        let reply = self.call(
            MediRequest::Release {
                grant_id: grant_id.to_owned(),
            },
            RELEASE_TIMEOUT,
        )?;
        match reply {
            MediReply::Released(grant) => Ok(grant),
            MediReply::Error(message) => bail!("{message}"),
            _ => bail!("unexpected reply from the media broker"),
        }
    }

    fn call(&self, request: MediRequest, timeout: Duration) -> Result<MediReply> {
        let meta = std::fs::symlink_metadata(&self.socket).with_context(|| {
            format!(
                "media broker socket {} is not available",
                self.socket.display()
            )
        })?;
        ensure!(
            meta.file_type().is_socket(),
            "media broker path {} is not a socket",
            self.socket.display()
        );
        let dir = self
            .socket
            .parent()
            .context("media broker socket has no parent directory")?;
        let dir_meta = std::fs::symlink_metadata(dir)
            .with_context(|| format!("reading socket directory {}", dir.display()))?;
        ensure!(
            dir_meta.is_dir(),
            "media broker socket directory {} is not a real directory",
            dir.display()
        );
        ensure!(
            dir_meta.uid() == meta.uid(),
            "media broker socket and its directory are owned by different accounts"
        );
        ensure!(
            dir_meta.mode() & 0o022 == 0
                && dir_meta.mode() & 0o2000 != 0
                && dir_meta.mode() & 0o007 == 0,
            "media broker socket directory {} must be a setgid 2750 directory",
            dir.display()
        );
        let stream = UnixStream::connect(&self.socket)
            .with_context(|| format!("connecting to {}", self.socket.display()))?;
        let peer = crate::server::Socket::peer_uid(&stream)?;
        ensure!(
            peer == meta.uid(),
            "media broker socket is owned by uid {} but the peer is uid {peer}",
            meta.uid()
        );
        stream.set_read_timeout(Some(timeout))?;
        stream.set_write_timeout(Some(Duration::from_secs(5)))?;
        portstamp::protocol::send(&stream, &request)?;
        portstamp::protocol::receive(&stream).context("reading the media broker reply")
    }
}
