//! One authorized push: verify the capability and the exact bound bytes, upload every original
//! as one OCI layer, upload the receipt as the config blob, commit the manifest, and confirm the
//! registry's stored bytes. The whole terminal exchange with jobd happens here too, while the
//! caller keeps the authorization checkpoint alive; a recorded success clears the intent.
//!
//! The uploader does not choose what to push. The header binds the destination and release
//! manifest; the descriptors bind the exact originals. The registry client calls `guard` before
//! every HTTP request, and `guard` checks the jobd connection without consuming its frames before
//! it asks jobd whether the capability is still current.

use anyhow::{Context, Result, bail, ensure};
use portstamp::uploader::{
    DeliveryHeader, DeliveryMessage, receive_frame, redact_urls, send_frame,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use crate::checkpoint::Checkpoint;
use crate::options::Config;
use crate::registry::{Destination, Layer, Registry};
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
    // The credential is used only for the registry handshake. It is overwritten on every exit path,
    // including a failed authentication or a refusal before the first request.
    wipe(&mut header.token);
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
    let destination = Destination::parse(&header.destination)?;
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
    let timeout = Duration::from_secs(config.request_timeout_secs);
    let connected = Registry::connect(
        &destination,
        &header.token,
        &config.token_issuers,
        timeout,
        &guard,
    );
    wipe(&mut header.token);
    let mut registry = connected?;
    let tag = format!("job-{}", header.job);

    // An earlier attempt may have saved the exact manifest bytes durably before its PUT. That
    // pinned artifact is the one it verified blobs for, so a retry must confirm it first. If the
    // receipt was rendered again with a new timestamp, its manifest differs: never compare the
    // two and never replace the pinned intent. A 404 only proves the tag is absent at that
    // instant; the earlier PUT could still settle, so resend the identical bytes.
    if let Some(intent) = checkpoint
        .manifest_intent()
        .context("reading the pinned OCI manifest intent")?
    {
        if registry
            .confirm_manifest(&intent.digest)
            .context("confirming the pinned OCI manifest")?
        {
            return Ok(intent.digest);
        }
        guard().context("rechecking the capability before resending the pinned manifest")?;
        let committed = registry
            .put_manifest(&tag, &intent.bytes)
            .context("resending the pinned OCI manifest")?;
        ensure!(
            committed == intent.digest,
            "the registry committed a different pinned OCI manifest digest"
        );
        ensure!(
            registry
                .confirm_manifest(&intent.digest)
                .context("confirming the resent pinned manifest")?,
            "the registry does not hold the resent pinned manifest bytes"
        );
        return Ok(intent.digest);
    }

    let receipt_digest = format!("sha256:{}", header.receipt_sha256);
    let mut layers = Vec::with_capacity(files.len());
    for bound in &files {
        layers.push(Layer {
            title: bound.file.title.clone(),
            custody: bound.file.name.clone(),
            digest: format!("sha256:{}", bound.file.sha256),
            size: bound.file.bytes,
        });
    }
    let mut annotations = BTreeMap::new();
    annotations.insert("org.portstamp.job".into(), header.job.to_string());
    annotations.insert("org.portstamp.request".into(), header.job_request.clone());
    annotations.insert("org.portstamp.release".into(), header.request_id.clone());
    annotations.insert(
        "org.portstamp.manifest.sha256".into(),
        header.manifest_sha256.clone(),
    );
    annotations.insert(
        "org.portstamp.receipt.sha256".into(),
        header.receipt_sha256.clone(),
    );
    annotations.insert(
        "org.portstamp.approver.key.sha256".into(),
        header.approver_key_sha256.clone(),
    );
    annotations.insert("org.portstamp.policy.id".into(), header.policy_id.clone());
    annotations.insert(
        "org.portstamp.destination".into(),
        header.destination.clone(),
    );
    let manifest =
        crate::registry::manifest(&receipt_digest, header.receipt_bytes, &layers, annotations)?;
    let expected_manifest = format!("sha256:{}", hex::encode(Sha256::digest(&manifest)));

    // Verify every descriptor before its bytes can leave the host. The receipt config blob goes
    // last, after the originals, so a partial push never advertises a complete artifact.
    let mut receipt = File::from(receipt);
    crate::registry::verify_file(&mut receipt, header.receipt_bytes, &header.receipt_sha256)
        .context("verifying the receipt blob")?;

    for (index, bound) in files.into_iter().enumerate() {
        let BoundFile {
            file: bound_file,
            descriptor,
        } = bound;
        let digest = format!("sha256:{}", bound_file.sha256);
        let mut file = File::from(descriptor);
        crate::registry::verify_file(&mut file, bound_file.bytes, &bound_file.sha256)
            .with_context(|| format!("verifying original {}", index + 1))?;
        // Recheck after hashing: a large original can consume most of the remaining window
        // before the first byte leaves the host.
        guard()
            .with_context(|| format!("rechecking the capability before original {}", index + 1))?;
        registry
            .upload_file(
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
    registry
        .upload_file(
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

    // Every referenced blob is now verified and stored. Pin the exact manifest bytes durably
    // immediately before the PUT: a retry can then confirm or resend this artifact instead of
    // inventing a new one from a fresh receipt.
    checkpoint
        .save_manifest(&expected_manifest, &manifest)
        .context("recording the exact OCI manifest intent")?;
    guard().context("rechecking the capability before committing the manifest")?;
    let committed = registry
        .put_manifest(&tag, &manifest)
        .context("committing the OCI manifest")?;
    ensure!(
        committed == expected_manifest,
        "the registry committed a different OCI manifest digest"
    );
    ensure!(
        registry
            .confirm_manifest(&expected_manifest)
            .context("confirming the committed manifest")?,
        "the registry does not hold the committed manifest bytes"
    );
    Ok(committed)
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
    let now = crate::registry::now();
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
