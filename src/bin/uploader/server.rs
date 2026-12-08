//! The uploader's restricted socket.
//!
//! Only the job service account may hand over a delivery. The handoff is bounded, carries the
//! capability and expiry as metadata, and passes read-only descriptors for the exact originals
//! the authorization binds; the uploader never opens a custody path itself.

use anyhow::{Context, Result, bail, ensure};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use portstamp::uploader::{
    DeliveryFile, DeliveryHeader, DeliveryMessage, MAX_ORIGINALS, receive_frame, redact_urls,
    send_frame,
};

use crate::checkpoint::Checkpoint;
use crate::options::Config;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(60);

pub fn serve(config: Config) -> Result<()> {
    let socket = Socket::bind(&config.socket)?;
    eprintln!(
        "portstamp-uploader: listening on {}; destinations are authorized per delivery",
        config.socket.display()
    );
    let config = std::sync::Arc::new(config);
    loop {
        let stream = match socket.accept() {
            Ok(stream) => stream,
            Err(error) => {
                eprintln!("portstamp-uploader: accept failed: {error:#}");
                continue;
            }
        };
        let uid = match peer_uid(&stream) {
            Ok(uid) => uid,
            Err(_) => continue,
        };
        let config = std::sync::Arc::clone(&config);
        std::thread::Builder::new()
            .name("uploader-handoff".into())
            .spawn(move || {
                if uid != config.jobd_uid {
                    eprintln!("portstamp-uploader: refused peer uid {uid}");
                    let _ = send_frame(
                        &stream,
                        &DeliveryMessage::Refused {
                            detail: "not permitted: the peer is not the job service".into(),
                        },
                        &[],
                    );
                    return;
                }
                let handoff = match receive(&config, &stream) {
                    Ok(handoff) => handoff,
                    Err(error) => {
                        eprintln!("portstamp-uploader: refused a handoff: {error:#}");
                        let _ = send_frame(
                            &stream,
                            &DeliveryMessage::Refused {
                                detail: refusal_detail(&error),
                            },
                            &[],
                        );
                        return;
                    }
                };
                // The connection stays live through the push, the terminal result and jobd's
                // acknowledgement, so jobd can only record this attempt.
                if let Err(error) = handoff.run(&config, &stream) {
                    eprintln!(
                        "portstamp-uploader: an accepted delivery ended with an error: {}",
                        crate::deliver::failure_detail(&error)
                    );
                }
            })?;
    }
}

pub struct BoundFile {
    pub file: DeliveryFile,
    pub descriptor: OwnedFd,
}

/// One checked handoff holding the authorization lock. It is not accepted until this exists.
struct Handoff {
    header: DeliveryHeader,
    receipt: OwnedFd,
    files: Vec<BoundFile>,
    checkpoint: Checkpoint,
}

impl Handoff {
    fn run(self, config: &Config, stream: &UnixStream) -> Result<()> {
        let Self {
            header,
            receipt,
            files,
            mut checkpoint,
        } = self;
        send_frame(stream, &DeliveryMessage::Accepted, &[])?;
        // The capability window bounds the authorized push. The handshake deadline does not.
        stream.set_read_timeout(None)?;
        // `deliver::run` owns the terminal result and jobd's acknowledgement on this same
        // connection, so the checkpoint lock stays here until all of it finishes.
        crate::deliver::run(config, header, receipt, files, stream, &mut checkpoint).map(|_| ())
    }
}

fn receive(config: &Config, stream: &UnixStream) -> Result<Handoff> {
    stream.set_read_timeout(Some(HANDSHAKE_TIMEOUT))?;
    stream.set_write_timeout(Some(Duration::from_secs(30)))?;
    let (message, descriptors) = receive_frame(stream)?;
    ensure!(
        descriptors.is_empty(),
        "the delivery header carried descriptors"
    );
    let DeliveryMessage::Header(header) = message else {
        bail!("the delivery does not begin with a header");
    };
    header.validate()?;
    ensure!(
        header.original_count as usize <= MAX_ORIGINALS,
        "the delivery binds {} originals; this uploader supports at most {MAX_ORIGINALS} layers",
        header.original_count
    );

    let (message, mut descriptors) = receive_frame(stream)?;
    let DeliveryMessage::Receipt { bytes, sha256 } = message else {
        bail!("the delivery does not carry its receipt");
    };
    ensure!(descriptors.len() == 1, "the receipt must be one descriptor");
    ensure!(
        bytes == header.receipt_bytes && sha256 == header.receipt_sha256,
        "the receipt frame does not match the header"
    );
    let receipt: OwnedFd = descriptors
        .pop()
        .context("the receipt descriptor is missing")?;
    {
        let metadata = std::fs::File::from(receipt.try_clone()?).metadata()?;
        ensure!(
            metadata.is_file() && metadata.len() == bytes,
            "the receipt descriptor does not hold the declared bytes"
        );
    }

    let mut files: Vec<BoundFile> = Vec::with_capacity(header.original_count as usize);
    loop {
        let (message, descriptors) = receive_frame(stream)?;
        match message {
            DeliveryMessage::Files { files: page } => {
                ensure!(
                    !page.is_empty() && page.len() == descriptors.len(),
                    "a file page does not match its descriptors"
                );
                let mut descriptors = descriptors.into_iter();
                for file in page {
                    file.validate()?;
                    ensure!(
                        files.len() < header.original_count as usize,
                        "the delivery carries more originals than the header binds"
                    );
                    let descriptor = descriptors
                        .next()
                        .context("a file page is missing its descriptor")?;
                    files.push(BoundFile { file, descriptor });
                }
                ensure!(
                    descriptors.next().is_none(),
                    "a file page carries extra descriptors"
                );
            }
            DeliveryMessage::End => {
                ensure!(descriptors.is_empty(), "the end frame carried descriptors");
                break;
            }
            _ => bail!("the delivery carried an unexpected frame"),
        }
    }
    ensure!(
        files.len() == header.original_count as usize,
        "the delivery did not carry every bound original"
    );
    let mut header = *header;
    // The checkpoint opens before the handoff is accepted. A second attempt for the same
    // authorization is refused here, and this lock is held until jobd records the result.
    let checkpoint = match Checkpoint::open(&config.state_dir, &header) {
        Ok(checkpoint) => checkpoint,
        Err(error) => {
            wipe(&mut header.token);
            return Err(error).context("opening the delivery checkpoint");
        }
    };
    Ok(Handoff {
        header,
        receipt,
        files,
        checkpoint,
    })
}

/// A pre-acceptance refusal can name the checked condition; it carries no push result. jobd
/// applies the cross-process redaction backstop before this text reaches the ledger.
fn refusal_detail(error: &anyhow::Error) -> String {
    let text: String = redact_urls(&format!("{error:#}"))
        .chars()
        .filter(|character| !character.is_control())
        .take(512)
        .collect();
    if text.trim().is_empty() {
        "delivery handoff was refused".into()
    } else {
        text
    }
}

/// The header carries the credential. Overwrite it when the handoff is refused before the push owns
/// it; the delivery path wipes its own copy.
fn wipe(token: &mut String) {
    // SAFETY: NUL bytes keep the buffer valid UTF-8, and the string is cleared before it is read
    // again. This does not make the buffer unreadable to a privileged memory reader.
    unsafe {
        token.as_bytes_mut().fill(0);
    }
    token.clear();
}

struct Socket {
    listener: UnixListener,
    path: PathBuf,
}

impl Socket {
    fn bind(path: &Path) -> Result<Self> {
        check_socket_directory(path)?;
        if let Ok(meta) = std::fs::symlink_metadata(path) {
            if !meta.file_type().is_socket() {
                bail!("{} exists and is not a socket", path.display());
            }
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
        Ok(self.listener.accept()?.0)
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn check_socket_directory(path: &Path) -> Result<()> {
    let dir = path
        .parent()
        .context("uploader socket has no parent directory")?;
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
        "socket directory {} must be owned by the uploader uid {euid}; provision it with \
         `install -d -m 2750 -o <uploader> -g <client-group> {}`",
        dir.display(),
        dir.display()
    );
    ensure!(
        meta.mode() & 0o2000 != 0,
        "socket directory {} must be setgid (mode 2750)",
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

fn peer_uid(stream: &UnixStream) -> Result<u32> {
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
        return Err(std::io::Error::last_os_error()).context("reading peer credentials");
    }
    Ok(cred.uid)
}
