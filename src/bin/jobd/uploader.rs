//! jobd's handoff to the release uploader.
//!
//! The uploader is a separate service with network access and no custody access. Every handoff
//! opens one connection to its restricted socket, sends the capability, destination, expiry and
//! receipt, and passes read-only descriptors for exactly the originals the authorization binds.
//! The uploader's only custody authority is those descriptors: it cannot open a path in the
//! quarantine tree.

use anyhow::{Context, Result, bail, ensure};
use std::fs::File;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use portstamp::uploader::{
    DeliveryFile, DeliveryHeader, DeliveryMessage, MAX_FILES_PER_FRAME, receive_frame, send_frame,
};

const ACK_TIMEOUT: Duration = Duration::from_secs(120);
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Failure details travel to the ledger, so they are clipped before they are accepted.
pub const MAX_DETAIL_BYTES: usize = 512;

/// One original opened for the handoff. The descriptor closes after its frame is sent; the
/// uploader keeps its own duplicate for the push.
pub struct BoundOriginal {
    pub file: DeliveryFile,
    pub descriptor: File,
}

/// The handoff the uploader accepted. The same connection carries the terminal result and
/// jobd's acknowledgement, so a result can only be recorded for the attempt it belongs to.
pub struct Handoff {
    stream: UnixStream,
}

/// The uploader's one terminal result.
pub enum DeliveryResult {
    Delivered { digest: String },
    Failed { detail: String },
}

impl Handoff {
    /// Waits for the uploader's terminal result. There is no deadline here: the capability
    /// window bounds the push, and a dead uploader closes the socket.
    pub fn result(&mut self) -> Result<DeliveryResult> {
        let (message, descriptors) =
            receive_frame(&self.stream).context("waiting for the release uploader's result")?;
        ensure!(
            descriptors.is_empty(),
            "the uploader result carried descriptors"
        );
        match message {
            DeliveryMessage::Finished { digest, detail } => match (digest, detail) {
                (Some(digest), None) => {
                    ensure!(
                        digest
                            .strip_prefix("sha256:")
                            .is_some_and(|hex| portstamp::release::is_lower_hex(hex, 64)),
                        "the uploader reported a malformed manifest digest"
                    );
                    Ok(DeliveryResult::Delivered { digest })
                }
                (None, Some(detail)) => Ok(DeliveryResult::Failed {
                    detail: bounded_detail(&detail),
                }),
                _ => bail!("the uploader reported neither exactly one digest nor one detail"),
            },
            DeliveryMessage::Refused { .. } => {
                bail!("the release uploader refused after accepting the handoff")
            }
            _ => bail!("the release uploader sent an unexpected result"),
        }
    }

    /// Acknowledges a durably recorded result. This is sent only after the ledger commit; the
    /// uploader keeps its per-authorization checkpoint until it arrives.
    pub fn acknowledge(self) -> Result<()> {
        send_frame(&self.stream, &DeliveryMessage::Recorded, &[])?;
        Ok(())
    }
}

/// Bounds and sanitises a failure detail for the ledger and the receipt. Raw request URLs are
/// dropped as well: a registry upload location can embed transient session state.
pub fn bounded_detail(detail: &str) -> String {
    let text: String = portstamp::uploader::redact_urls(detail)
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_DETAIL_BYTES)
        .collect();
    if text.trim().is_empty() {
        "the delivery failed without a detail".into()
    } else {
        text
    }
}

pub fn handoff(
    socket: &Path,
    header: &DeliveryHeader,
    receipt: &File,
    receipt_bytes: u64,
    receipt_sha256: &str,
    next: &mut dyn FnMut() -> Result<Option<BoundOriginal>>,
) -> Result<Handoff> {
    ensure!(
        receipt_bytes > 0,
        "the receipt handed to the uploader is empty"
    );
    let stream = connect(socket)?;
    send_frame(
        &stream,
        &DeliveryMessage::Header(Box::new(copy_header(header))),
        &[],
    )?;
    send_frame(
        &stream,
        &DeliveryMessage::Receipt {
            bytes: receipt_bytes,
            sha256: receipt_sha256.to_owned(),
        },
        &[receipt.as_raw_fd()],
    )?;
    let mut sent = 0u32;
    loop {
        let mut page = Vec::with_capacity(MAX_FILES_PER_FRAME);
        while page.len() < MAX_FILES_PER_FRAME {
            match next()? {
                Some(bound) => page.push(bound),
                None => break,
            }
        }
        if page.is_empty() {
            break;
        }
        let descriptors: Vec<_> = page
            .iter()
            .map(|bound| bound.descriptor.as_raw_fd())
            .collect();
        let files: Vec<_> = page.iter().map(|bound| bound.file.clone()).collect();
        send_frame(&stream, &DeliveryMessage::Files { files }, &descriptors)?;
        sent = sent
            .checked_add(u32::try_from(descriptors.len()).context("too many originals")?)
            .context("too many originals")?;
        // The descriptors stay open until the frame carrying them has been sent.
        drop(page);
        drop(descriptors);
    }
    ensure!(
        sent == header.original_count,
        "the delivery handoff sent {sent} originals but the header binds {}",
        header.original_count
    );
    send_frame(&stream, &DeliveryMessage::End, &[])?;
    let (reply, descriptors) =
        receive_frame(&stream).context("reading the uploader handoff acknowledgement")?;
    ensure!(
        descriptors.is_empty(),
        "the uploader acknowledgement carried descriptors"
    );
    match reply {
        DeliveryMessage::Accepted => {
            // The upload may run for as long as the capability allows, so the handshake
            // deadline must not cut it short. A dead uploader closes the socket instead.
            stream.set_read_timeout(None)?;
            Ok(Handoff { stream })
        }
        DeliveryMessage::Refused { detail } => bail!("the release uploader refused: {detail}"),
        _ => bail!("the release uploader sent an unexpected acknowledgement"),
    }
}

/// The header carries the packed registry credential; cloning it for the wire keeps the original
/// available for the caller's wipe. No constructor or formatter is derived for the type.
fn copy_header(header: &DeliveryHeader) -> DeliveryHeader {
    DeliveryHeader {
        job: header.job,
        request_id: header.request_id.clone(),
        job_request: header.job_request.clone(),
        capability: header.capability.clone(),
        destination: header.destination.clone(),
        expires_unix: header.expires_unix,
        manifest_sha256: header.manifest_sha256.clone(),
        receipt_sha256: header.receipt_sha256.clone(),
        receipt_bytes: header.receipt_bytes,
        policy_id: header.policy_id.clone(),
        approver_key_sha256: header.approver_key_sha256.clone(),
        profile: header.profile.clone(),
        original_count: header.original_count,
    }
}

/// Lists the uploader's nonsecret destination profiles. Only names, schemes and destinations
/// cross the socket.
pub fn profiles(socket: &Path) -> Result<Vec<portstamp::preflight::ProfileSummary>> {
    let stream = connect(socket)?;
    send_frame(&stream, &DeliveryMessage::Profiles, &[])?;
    let (reply, descriptors) =
        receive_frame(&stream).context("reading the uploader profile list")?;
    ensure!(
        descriptors.is_empty(),
        "the uploader profile list carried descriptors"
    );
    match reply {
        DeliveryMessage::ProfilesList { profiles } => {
            for profile in &profiles {
                profile.validate()?;
            }
            Ok(profiles)
        }
        DeliveryMessage::Refused { detail } => {
            bail!("the release uploader refused the profile list: {detail}")
        }
        _ => bail!("the release uploader sent an unexpected profile reply"),
    }
}

/// Runs one read-only preflight through the uploader. The request carries no credential: only the
/// approved destination, the profile name and a fresh nonce.
pub fn preflight(
    socket: &Path,
    request: &portstamp::preflight::PreflightRequest,
) -> Result<portstamp::preflight::PreflightOutcome> {
    request.validate()?;
    let stream = connect(socket)?;
    send_frame(
        &stream,
        &DeliveryMessage::Preflight(Box::new(request.clone())),
        &[],
    )?;
    let (reply, descriptors) = receive_frame(&stream).context("reading the preflight result")?;
    ensure!(
        descriptors.is_empty(),
        "the preflight result carried descriptors"
    );
    match reply {
        DeliveryMessage::PreflightResult(outcome) => {
            outcome.validate(request)?;
            Ok(*outcome)
        }
        DeliveryMessage::Refused { detail } => {
            bail!("the release uploader refused the preflight: {detail}")
        }
        _ => bail!("the release uploader sent an unexpected preflight reply"),
    }
}

fn connect(socket: &Path) -> Result<UnixStream> {
    let meta = std::fs::symlink_metadata(socket).with_context(|| {
        format!(
            "release uploader socket {} is not available",
            socket.display()
        )
    })?;
    ensure!(
        meta.file_type().is_socket(),
        "release uploader path {} is not a socket",
        socket.display()
    );
    let dir = socket
        .parent()
        .context("release uploader socket has no parent directory")?;
    let dir_meta = std::fs::symlink_metadata(dir)
        .with_context(|| format!("reading socket directory {}", dir.display()))?;
    ensure!(
        dir_meta.is_dir(),
        "release uploader socket directory {} is not a real directory",
        dir.display()
    );
    ensure!(
        dir_meta.uid() == meta.uid(),
        "release uploader socket and its directory are owned by different accounts"
    );
    ensure!(
        dir_meta.mode() & 0o022 == 0
            && dir_meta.mode() & 0o2000 != 0
            && dir_meta.mode() & 0o007 == 0,
        "release uploader socket directory {} must be a setgid 2750 directory",
        dir.display()
    );
    let stream = UnixStream::connect(socket)
        .with_context(|| format!("connecting to {}", socket.display()))?;
    let peer = crate::server::Socket::peer_uid(&stream)?;
    ensure!(
        peer == meta.uid(),
        "release uploader socket is owned by uid {} but the peer is uid {peer}",
        meta.uid()
    );
    stream.set_read_timeout(Some(ACK_TIMEOUT))?;
    stream.set_write_timeout(Some(WRITE_TIMEOUT))?;
    Ok(stream)
}
