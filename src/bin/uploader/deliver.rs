//! One authorized push: verify the capability and the exact bound bytes, hand the delivery to
//! the destination's transport, and record its terminal commit identity. The whole terminal
//! exchange with jobd happens here too, while the caller keeps the authorization checkpoint
//! alive; a recorded success clears the intent.
//!
//! The uploader does not choose what to push. The header binds the destination and release
//! manifest; the descriptors bind the exact originals. The transport calls `guard` before every
//! request, and `guard` checks the jobd connection without consuming its frames before it asks
//! jobd whether the capability is still current.

use anyhow::{Context, Result, bail, ensure};
use portstamp::uploader::{
    DeliveryFile, DeliveryHeader, DeliveryMessage, receive_frame, redact_urls, send_frame,
};
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::checkpoint::Checkpoint;
use crate::destination::{self, DeliveryBinding};
use crate::options::Config;
use crate::server::BoundFile;

/// jobd's acknowledgement is small and prompt; only the terminal exchange is bounded here. The
/// authorized push before it is bounded by the capability window instead.
const ACK_TIMEOUT: Duration = Duration::from_secs(120);

/// Pushes one delivery and finishes the socket exchange. The server already locked `checkpoint`
/// for this authorization and keeps it alive through jobd's terminal acknowledgement.
pub fn run(
    config: &Config,
    mut header: DeliveryHeader,
    receipt: OwnedFd,
    files: Vec<BoundFile>,
    stream: &UnixStream,
    checkpoint: &mut Checkpoint,
) -> Result<String> {
    let result = attempt(config, &mut header, receipt, files, stream, checkpoint);
    finish(stream, checkpoint, result)
}

fn attempt(
    config: &Config,
    header: &mut DeliveryHeader,
    receipt: OwnedFd,
    files: Vec<BoundFile>,
    stream: &UnixStream,
    checkpoint: &mut Checkpoint,
) -> Result<String> {
    header.validate()?;
    ensure!(
        files.len() == header.original_count as usize,
        "the handoff did not carry every bound original"
    );
    let capability = header.capability.clone();
    let manifest_sha256 = header.manifest_sha256.clone();
    let expires_unix = header.expires_unix;
    let jobd_socket = config.jobd_socket.clone();
    let guard = || -> Result<()> {
        verify_capability(
            &jobd_socket,
            stream,
            &capability,
            &manifest_sha256,
            expires_unix,
        )
    };

    // Do not start authentication, hashing or an upload for an already-expired capability or a
    // handoff whose jobd side has gone away.
    guard().context("the delivery capability is not current")?;
    // The credential comes from the uploader's own 0600 profile, resolved by the nonsecret name
    // the header carries. It stays in this process and is wiped after the transport opens.
    let profile = config
        .profiles
        .get(&header.profile)
        .with_context(|| format!("unknown destination profile {}", header.profile))?;
    ensure!(
        profile.destination == header.destination,
        "profile {} names another destination",
        header.profile
    );
    let mut credential = profile.credential();
    let opened = destination::open(&header.destination, header.job, &credential, config, &guard);
    wipe(&mut credential);
    let mut transport = opened?;

    // A previous attempt may have pinned the exact manifest it verified. The transport confirms
    // or resends that artifact byte-for-byte; a fresh receipt never replaces it.
    if transport
        .resume(checkpoint)
        .context("resuming the pinned delivery intent")?
    {
        return Ok(transport.terminal_evidence().to_owned());
    }

    let originals: Vec<DeliveryFile> = files.iter().map(|bound| bound.file.clone()).collect();

    // Verify every descriptor before its bytes can leave the host. The receipt goes last, after
    // the originals, so a partial push never advertises a complete artifact.
    let mut receipt = File::from(receipt);
    destination::verify_file(&mut receipt, header.receipt_bytes, &header.receipt_sha256)
        .context("verifying the receipt blob")?;

    for (index, bound) in files.into_iter().enumerate() {
        let BoundFile {
            file: bound_file,
            descriptor,
        } = bound;
        let digest = format!("sha256:{}", bound_file.sha256);
        let mut file = File::from(descriptor);
        destination::verify_file(&mut file, bound_file.bytes, &bound_file.sha256)
            .with_context(|| format!("verifying original {}", index + 1))?;
        // Recheck after hashing: a large original can consume most of the remaining window
        // before the first byte leaves the host.
        guard()
            .with_context(|| format!("rechecking the capability before original {}", index + 1))?;
        transport
            .upload_original(
                file,
                &digest,
                bound_file.bytes,
                config.chunk_bytes,
                checkpoint,
            )
            .with_context(|| format!("uploading original {}", index + 1))?;
        checkpoint
            .clear_blob(&digest)
            .with_context(|| format!("clearing original {} progress", index + 1))?;
    }

    guard().context("rechecking the capability before the receipt blob")?;
    let receipt_digest = format!("sha256:{}", header.receipt_sha256);
    transport
        .upload_receipt(
            receipt,
            &receipt_digest,
            header.receipt_bytes,
            config.chunk_bytes,
            checkpoint,
        )
        .context("uploading the receipt config blob")?;
    checkpoint
        .clear_blob(&receipt_digest)
        .context("clearing receipt progress")?;

    // Every referenced blob is verified and stored. The transport pins the exact manifest intent
    // durably before its commit, so a retry can confirm or resend that artifact instead of
    // inventing a new one from a fresh receipt.
    let binding = DeliveryBinding {
        header,
        originals: &originals,
    };
    guard().context("rechecking the capability before committing the manifest")?;
    transport
        .commit(&binding, checkpoint)
        .context("committing the delivery manifest")?;
    Ok(transport.terminal_evidence().to_owned())
}

/// Sends the one terminal result and waits for jobd's durable recording. Only a recorded success
/// retires the checkpoint; a failure keeps resumable state for an in-window retry and expiry
/// removes whatever remains.
fn finish(
    stream: &UnixStream,
    checkpoint: &mut Checkpoint,
    result: Result<String>,
) -> Result<String> {
    let deadline = stream.set_read_timeout(Some(ACK_TIMEOUT));
    match result {
        Ok(digest) => {
            deadline.context("setting the terminal acknowledgement deadline")?;
            send_frame(
                stream,
                &DeliveryMessage::Finished {
                    digest: Some(digest.clone()),
                    detail: None,
                },
                &[],
            )?;
            receive_recorded(stream).context("waiting for jobd to record the delivery result")?;
            if let Err(error) = checkpoint.delivered() {
                eprintln!(
                    "portstamp-uploader: the delivery was recorded but its checkpoint was not cleared: {}",
                    failure_detail(&error)
                );
            }
            Ok(digest)
        }
        Err(error) => {
            if let Err(deadline) = deadline {
                eprintln!(
                    "portstamp-uploader: could not bound the failure acknowledgement: {deadline}"
                );
            }
            let detail = failure_detail(&error);
            match send_frame(
                stream,
                &DeliveryMessage::Finished {
                    digest: None,
                    detail: Some(detail),
                },
                &[],
            ) {
                Ok(()) => {
                    if let Err(ack) = receive_recorded(stream) {
                        eprintln!(
                            "portstamp-uploader: jobd did not record the failure result: {}",
                            failure_detail(&ack)
                        );
                    }
                }
                Err(send) => eprintln!(
                    "portstamp-uploader: could not report the failure result: {}",
                    failure_detail(&send)
                ),
            }
            Err(error)
        }
    }
}

fn receive_recorded(stream: &UnixStream) -> Result<()> {
    let (reply, descriptors) = receive_frame(stream)?;
    ensure!(
        descriptors.is_empty(),
        "the delivery acknowledgement carried descriptors"
    );
    ensure!(
        matches!(reply, DeliveryMessage::Recorded),
        "jobd answered the delivery result with an unexpected message"
    );
    Ok(())
}

fn verify_capability(
    jobd_socket: &Path,
    stream: &UnixStream,
    capability: &str,
    manifest_sha256: &str,
    expires_unix: u64,
) -> Result<()> {
    ensure_peer_open(stream)?;
    let (verified_expires, verified_manifest) =
        crate::jobd_client::verify(jobd_socket, capability)?;
    ensure!(
        verified_manifest == manifest_sha256,
        "jobd verified a different release manifest"
    );
    ensure!(
        verified_expires == expires_unix,
        "the capability expiry changed during delivery"
    );
    let now = destination::now();
    ensure!(
        now < verified_expires,
        "release capability expired during delivery"
    );
    Ok(())
}

/// Checks whether jobd has closed the handoff without reading or consuming any frame. The
/// terminal exchange is ours only after the push, so any readable data here is not consumed.
fn ensure_peer_open(stream: &UnixStream) -> Result<()> {
    let mut descriptor = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL,
        revents: 0,
    };
    loop {
        // SAFETY: descriptor points at one valid pollfd for the duration of the call.
        let ready = unsafe { libc::poll(&mut descriptor, 1, 0) };
        if ready > 0 {
            // Every event requested here reports a closed or unusable connection.
            bail!("jobd closed the delivery connection");
        }
        if ready == 0 {
            return Ok(());
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error).context("checking the jobd delivery connection");
    }
}

/// Operator text for a terminal result. Bound it and redact raw request URLs: upload locations
/// and token endpoints can embed transient session state. The error chain itself comes from the
/// registry client, which keeps request URLs out of its messages.
pub fn failure_detail(error: &anyhow::Error) -> String {
    let text: String = redact_urls(&format!("{error:#}"))
        .chars()
        .filter(|character| !character.is_control())
        .take(512)
        .collect();
    if text.trim().is_empty() {
        "the delivery failed without a detail".into()
    } else {
        text
    }
}

fn wipe(token: &mut String) {
    // SAFETY: NUL bytes keep the buffer valid UTF-8, and the string is cleared before it is read
    // again. This shortens the credential's lifetime but does not make memory unreadable to a
    // privileged process.
    unsafe {
        token.as_bytes_mut().fill(0);
    }
    token.clear();
}
