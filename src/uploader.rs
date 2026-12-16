//! The bounded wire contract between jobd and the release uploader.
//!
//! jobd is off the network and the uploader is a separate service with no custody access. A
//! delivery is therefore handed over as metadata plus read-only descriptors: jobd opens exactly
//! the originals the authorization binds, and the uploader can read those files and nothing
//! else. Every frame is one length-prefixed JSON message; descriptor-bearing frames carry their
//! descriptors in `SCM_RIGHTS` alongside the first byte of the frame, so the receiver can read
//! the four-byte length, collect the descriptors, and then read the body.
//!
//! Destination credentials live only in the uploader's 0600 profile files. A delivery header and a
//! preflight carry only the nonsecret profile name, the destination, and (for a preflight) a
//! fresh single-use nonce. No type in this module derives `Debug`, so a profile name or a
//! credential cannot reach a formatted log line through it.

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use std::mem::size_of;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;

/// Where the appliance starts the uploader. jobd's default points here.
pub const DEFAULT_SOCKET: &str = "/run/portstamp/uploader/uploader.sock";
/// One JSON frame without descriptors. Metadata frames are small; descriptors are only ever sent
/// with a `Files` page or the single receipt descriptor.
pub const MAX_FRAME: usize = 1024 * 1024;
pub const MAX_FILES_PER_FRAME: usize = 16;
pub const MAX_FDS_PER_FRAME: usize = 64;
pub const MAX_TOKEN_BYTES: usize = 4096;
pub const MAX_TITLE_BYTES: usize = 512;
pub const MAX_REPOSITORY_BYTES: usize = 255;
/// One manifest with one layer per original. Registries and OCI tooling have practical manifest
/// limits, so the handoff refuses more originals than the release uploader can represent.
pub const MAX_ORIGINALS: usize = 4096;

/// The destination schemes the uploader understands. `oci://` requires TLS; `oci+http://` is
/// accepted only for a loopback registry so tests never require a certificate and production
/// destinations cannot silently downgrade.
pub const OCI_SCHEME: &str = "oci://";
pub const OCI_HTTP_SCHEME: &str = "oci+http://";

#[derive(Serialize, Deserialize)]
pub enum DeliveryMessage {
    Header(Box<DeliveryHeader>),
    /// The receipt JSON as one descriptor. Its bytes and SHA-256 are declared in the header, so
    /// the uploader verifies the exact receipts bytes before they become the config blob.
    Receipt {
        bytes: u64,
        sha256: String,
    },
    Files {
        files: Vec<DeliveryFile>,
    },
    End,
    /// The uploader accepted custody of every descriptor and will verify and push them.
    Accepted,
    /// The one terminal result of the push: a success carries the registry-confirmed manifest
    /// digest, a failure a bounded detail. Exactly one of the two fields is set. This travels
    /// on the same connection as the handoff, so jobd can only record the attempt it made.
    Finished {
        digest: Option<String>,
        detail: Option<String>,
    },
    /// jobd durably recorded the terminal result. The uploader releases the per-authorization
    /// checkpoint only after this arrives; a missing acknowledgement means jobd did not record
    /// the result, so the intent must survive for recovery or expiry.
    Recorded,
    /// The uploader refused the handoff before accepting any payload.
    Refused {
        detail: String,
    },
    /// The first frame of a connection that asks for a read-only preflight rather than a
    /// delivery. It carries the approved destination, the profile name and a fresh nonce.
    Preflight(Box<crate::preflight::PreflightRequest>),
    /// The uploader's verdict and bounded evidence for one preflight; the connection closes.
    PreflightResult(Box<crate::preflight::PreflightOutcome>),
    /// The first frame of a connection that asks which nonsecret profiles exist.
    Profiles,
    /// The uploader's nonsecret profile advertisement; the connection closes.
    ProfilesList {
        profiles: Vec<crate::preflight::ProfileSummary>,
    },
}

/// Everything needed to push one authorized release. The capability is a bearer value jobd
/// issued; the uploader presents it back before every blob and before the manifest commit.
#[derive(Serialize, Deserialize)]
pub struct DeliveryHeader {
    pub job: i64,
    pub request_id: String,
    pub job_request: String,
    pub capability: String,
    pub destination: String,
    pub expires_unix: u64,
    pub manifest_sha256: String,
    pub receipt_sha256: String,
    pub receipt_bytes: u64,
    pub policy_id: String,
    pub approver_key_sha256: String,
    /// The nonsecret uploader profile whose stored credential performs this delivery. The
    /// uploader refuses a profile it does not hold or whose destination differs.
    pub profile: String,
    pub original_count: u32,
}

/// One bound original. `name` is the custody-relative slot (`original/0000`), `title` is the
/// operator-visible name reused as the OCI layer title. The descriptor that travels with this
/// row is the only way the uploader can read the bytes.
#[derive(Clone, Serialize, Deserialize)]
pub struct DeliveryFile {
    pub name: String,
    pub title: String,
    pub bytes: u64,
    pub sha256: String,
}

impl DeliveryHeader {
    pub fn validate(&self) -> Result<()> {
        ensure!(self.job > 0, "delivery header names no job");
        ensure!(
            crate::release::is_lower_hex(&self.request_id, 64),
            "delivery header request id is not 64 lowercase hex characters"
        );
        ensure!(
            crate::release::is_lower_hex(&self.capability, 64),
            "delivery header capability is not 64 lowercase hex characters"
        );
        ensure!(
            crate::release::is_lower_hex(&self.manifest_sha256, 64),
            "delivery header manifest digest is not 64 lowercase hex characters"
        );
        ensure!(
            crate::release::is_lower_hex(&self.receipt_sha256, 64),
            "delivery header receipt digest is not 64 lowercase hex characters"
        );
        ensure!(
            crate::release::is_lower_hex(&self.approver_key_sha256, 64),
            "delivery header approver key digest is not 64 lowercase hex characters"
        );
        ensure!(self.receipt_bytes > 0, "delivery header receipt is empty");
        ensure!(
            crate::release::bounded(&self.destination, crate::release::MAX_DESTINATION_BYTES),
            "delivery header destination is not bounded"
        );
        ensure!(
            crate::release::bounded(&self.policy_id, crate::release::MAX_FIELD_BYTES),
            "delivery header policy id is not bounded"
        );
        ensure!(
            self.expires_unix > 0,
            "delivery header carries no capability expiry"
        );
        ensure!(
            crate::preflight::valid_profile_name(&self.profile),
            "delivery header profile is not a valid profile name"
        );
        ensure!(
            self.original_count > 0,
            "delivery header binds no originals"
        );
        Ok(())
    }
}

impl DeliveryFile {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.name.starts_with("original/")
                && self.name.len() <= 64
                && !self.name.chars().any(char::is_control),
            "delivery file name is not a custody slot"
        );
        ensure!(
            !self.title.is_empty()
                && self.title.len() <= MAX_TITLE_BYTES
                && !self.title.chars().any(char::is_control),
            "delivery file title is not bounded"
        );
        ensure!(
            crate::release::is_lower_hex(&self.sha256, 64),
            "delivery file digest is not 64 lowercase hex characters"
        );
        Ok(())
    }
}

pub fn token_is_bounded(token: &str) -> bool {
    crate::release::bounded(token, MAX_TOKEN_BYTES)
}

/// Removes raw request URLs from operator-facing failure text. Upload locations and token
/// endpoints can embed transient session state, so a failure detail never carries one.
pub fn redact_urls(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("http://").or_else(|| rest.find("https://")) {
        out.push_str(&rest[..start]);
        out.push_str("[url omitted]");
        let tail = &rest[start..];
        rest = match tail.find(char::is_whitespace) {
            Some(end) => &tail[end..],
            None => "",
        };
    }
    out.push_str(rest);
    out
}

/// Sends one frame and, when present, its descriptors. A partial `sendmsg` is completed with
/// plain writes: the descriptors travelled with the bytes already sent. The caller keeps frame
/// sizes below the socket buffer; `MAX_FRAME` plus metadata makes that true in practice, and a
/// partial write is still handled correctly.
pub fn send_frame(stream: &UnixStream, message: &DeliveryMessage, fds: &[RawFd]) -> Result<()> {
    ensure!(
        fds.len() <= MAX_FDS_PER_FRAME,
        "more than {MAX_FDS_PER_FRAME} descriptors in one frame"
    );
    let body = serde_json::to_vec(message).context("encoding an uploader frame")?;
    ensure!(
        !body.is_empty() && body.len() <= MAX_FRAME,
        "uploader frame exceeds {MAX_FRAME} bytes"
    );
    let length = u32::try_from(body.len())
        .context("uploader frame length does not fit")?
        .to_be_bytes();
    let mut frame = Vec::with_capacity(4 + body.len());
    frame.extend_from_slice(&length);
    frame.extend_from_slice(&body);

    let space = if fds.is_empty() {
        0
    } else {
        // SAFETY: CMSG_SPACE is a pure size calculation for the given payload length.
        unsafe {
            libc::CMSG_SPACE(
                u32::try_from(std::mem::size_of_val(fds))
                    .context("descriptor payload is too large")?,
            ) as usize
        }
    };
    let mut control = vec![0u64; space.div_ceil(size_of::<u64>())];
    if !fds.is_empty() {
        // SAFETY: control is word-aligned and at least CMSG_SPACE(payload) bytes long.
        unsafe {
            let header = control.as_mut_ptr().cast::<libc::cmsghdr>();
            (*header).cmsg_len = libc::CMSG_LEN(
                u32::try_from(std::mem::size_of_val(fds))
                    .context("descriptor payload is too large")?,
            ) as usize;
            (*header).cmsg_level = libc::SOL_SOCKET;
            (*header).cmsg_type = libc::SCM_RIGHTS;
            let data = libc::CMSG_DATA(header).cast::<RawFd>();
            for (index, fd) in fds.iter().enumerate() {
                std::ptr::write_unaligned(data.add(index), *fd);
            }
        }
    }
    let mut iov = libc::iovec {
        iov_base: frame.as_ptr() as *mut libc::c_void,
        iov_len: frame.len(),
    };
    // SAFETY: every pointer in msg refers to live storage for the call.
    let mut message_header: libc::msghdr = unsafe { std::mem::zeroed() };
    message_header.msg_iov = &mut iov;
    message_header.msg_iovlen = 1;
    if !control.is_empty() {
        message_header.msg_control = control.as_mut_ptr().cast::<libc::c_void>();
        message_header.msg_controllen = (control.len() * size_of::<u64>()) as _;
    }
    let sent = loop {
        // SAFETY: message_header points at iov and control, both alive here.
        let rc = unsafe { libc::sendmsg(stream.as_raw_fd(), &message_header, libc::MSG_NOSIGNAL) };
        if rc >= 0 {
            break rc as usize;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        let descriptors: Vec<i32> = fds
            .iter()
            // SAFETY: F_GETFD only inspects the descriptor.
            .map(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) })
            .collect();
        return Err(error).with_context(|| {
            format!(
                "sending an uploader frame to fd {} with descriptors {fds:?} (open checks {descriptors:?})",
                stream.as_raw_fd()
            )
        });
    };
    if sent == 0 {
        bail!("the uploader connection accepted no bytes");
    }
    if sent < frame.len() {
        (&*stream)
            .write_all(&frame[sent..])
            .context("completing a partial uploader frame")?;
    }
    Ok(())
}

/// Receives one frame and its descriptors. The four-byte length is read with `recvmsg` so the
/// kernel hands over any `SCM_RIGHTS` data with the first byte; the body follows with ordinary
/// reads. Descriptors are returned owned and close with the vector.
pub fn receive_frame(stream: &UnixStream) -> Result<(DeliveryMessage, Vec<OwnedFd>)> {
    let mut length = [0u8; 4];
    let mut control = vec![
        0u64;
        {
            // SAFETY: CMSG_SPACE is a pure size calculation.
            unsafe { libc::CMSG_SPACE((MAX_FDS_PER_FRAME * size_of::<RawFd>()) as u32) as usize }
                .div_ceil(size_of::<u64>())
        }
    ];
    let mut iov = libc::iovec {
        iov_base: length.as_mut_ptr().cast::<libc::c_void>(),
        iov_len: length.len(),
    };
    // SAFETY: the zeroed msghdr is a valid initial value; pointers are set below.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast::<libc::c_void>();
    message.msg_controllen = (control.len() * size_of::<u64>()) as _;
    let received = loop {
        // SAFETY: message points at live storage for the call.
        let rc = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut message, libc::MSG_CMSG_CLOEXEC) };
        if rc >= 0 {
            break rc as usize;
        }
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
            continue;
        }
        return Err(error).context("receiving an uploader frame");
    };
    ensure!(received > 0, "the uploader connection closed mid-frame");
    ensure!(
        message.msg_flags & libc::MSG_CTRUNC == 0,
        "uploader frame descriptors were truncated"
    );
    let mut descriptors = Vec::new();
    // SAFETY: the kernel filled msg_control with cmsghdr records owned by this call.
    unsafe {
        let mut cmsg = libc::CMSG_FIRSTHDR(&message);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == libc::SOL_SOCKET && (*cmsg).cmsg_type == libc::SCM_RIGHTS {
                let header_bytes = libc::CMSG_LEN(0) as usize;
                let payload = (*cmsg).cmsg_len.saturating_sub(header_bytes);
                let count = payload / size_of::<RawFd>();
                ensure!(
                    count <= MAX_FDS_PER_FRAME,
                    "more than {MAX_FDS_PER_FRAME} descriptors in one frame"
                );
                let data = libc::CMSG_DATA(cmsg).cast::<RawFd>();
                for index in 0..count {
                    descriptors.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(
                        data.add(index),
                    )));
                }
            }
            cmsg = libc::CMSG_NXTHDR(&message, cmsg);
        }
    }
    let mut reader = stream;
    if received < length.len() {
        reader
            .read_exact(&mut length[received..])
            .context("reading the rest of an uploader frame length")?;
    }
    let body = u32::from_be_bytes(length) as usize;
    ensure!(
        body > 0 && body <= MAX_FRAME,
        "uploader frame length {body} is outside the protocol limit"
    );
    let mut bytes = vec![0u8; body];
    reader
        .read_exact(&mut bytes)
        .context("reading an uploader frame body")?;
    let message = serde_json::from_slice(&bytes).context("decoding an uploader frame")?;
    Ok((message, descriptors))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, Write};
    use std::os::unix::net::UnixStream;

    #[test]
    fn a_frame_carries_descriptors_and_payload_in_one_message() {
        let (sender, receiver) = UnixStream::pair().expect("socket pair");
        let mut first = tempfile::tempfile().expect("first temp file");
        let mut second = tempfile::tempfile().expect("second temp file");
        first.write_all(b"first").expect("writing");
        second.write_all(b"second").expect("writing");
        // The receiver shares the open file description, so rewind before reading it back.
        first.seek(std::io::SeekFrom::Start(0)).expect("rewinding");
        second.seek(std::io::SeekFrom::Start(0)).expect("rewinding");
        let message = DeliveryMessage::Files {
            files: vec![
                DeliveryFile {
                    name: "original/0000".into(),
                    title: "first.bin".into(),
                    bytes: 5,
                    sha256: "a".repeat(64),
                },
                DeliveryFile {
                    name: "original/0001".into(),
                    title: "second.bin".into(),
                    bytes: 6,
                    sha256: "b".repeat(64),
                },
            ],
        };
        send_frame(&sender, &message, &[first.as_raw_fd(), second.as_raw_fd()]).expect("sending");
        let (received, descriptors) = receive_frame(&receiver).expect("receiving");
        assert_eq!(descriptors.len(), 2);
        match received {
            DeliveryMessage::Files { files } => {
                assert_eq!(files.len(), 2);
                assert_eq!(files[0].name, "original/0000");
            }
            _ => panic!("wrong message"),
        }
        let mut first_bytes = Vec::new();
        let mut first_file = std::fs::File::from(descriptors.into_iter().next().expect("fd"));
        first_file.read_to_end(&mut first_bytes).expect("reading");
        assert_eq!(first_bytes, b"first");
    }

    #[test]
    fn a_full_handoff_sequence_carries_two_frames_of_descriptors() {
        let (sender, receiver) = UnixStream::pair().expect("socket pair");
        let mut receipt = tempfile::tempfile().expect("receipt");
        receipt.write_all(b"receipt bytes").expect("writing");
        receipt
            .seek(std::io::SeekFrom::Start(0))
            .expect("rewinding");
        let header = DeliveryHeader {
            job: 1,
            request_id: "a".repeat(64),
            job_request: "req".into(),
            capability: "b".repeat(64),
            destination: "oci+http://127.0.0.1:1/quarantine".into(),
            expires_unix: 10,
            manifest_sha256: "c".repeat(64),
            receipt_sha256: "d".repeat(64),
            receipt_bytes: 13,
            policy_id: "policy".into(),
            approver_key_sha256: "e".repeat(64),
            profile: "lab-oci".into(),
            original_count: 1,
        };
        send_frame(&sender, &DeliveryMessage::Header(Box::new(header)), &[]).expect("header");
        send_frame(
            &sender,
            &DeliveryMessage::Receipt {
                bytes: 13,
                sha256: "d".repeat(64),
            },
            &[receipt.as_raw_fd()],
        )
        .expect("receipt");
        let mut original = tempfile::tempfile().expect("original");
        original.write_all(b"payload").expect("writing");
        original
            .seek(std::io::SeekFrom::Start(0))
            .expect("rewinding");
        send_frame(
            &sender,
            &DeliveryMessage::Files {
                files: vec![DeliveryFile {
                    name: "original/0000".into(),
                    title: "payload.bin".into(),
                    bytes: 7,
                    sha256: "f".repeat(64),
                }],
            },
            &[original.as_raw_fd()],
        )
        .expect("files");
        send_frame(&sender, &DeliveryMessage::End, &[]).expect("end");

        let (message, descriptors) = receive_frame(&receiver).expect("header");
        assert!(matches!(message, DeliveryMessage::Header(_)));
        assert!(descriptors.is_empty());
        let (message, descriptors) = receive_frame(&receiver).expect("receipt");
        assert!(matches!(message, DeliveryMessage::Receipt { .. }));
        assert_eq!(descriptors.len(), 1);
        let (message, descriptors) = receive_frame(&receiver).expect("files");
        assert!(matches!(message, DeliveryMessage::Files { .. }));
        assert_eq!(descriptors.len(), 1);
        let (message, descriptors) = receive_frame(&receiver).expect("end");
        assert!(matches!(message, DeliveryMessage::End));
        assert!(descriptors.is_empty());
    }

    #[test]
    fn header_bounds_are_enforced_without_echoing_a_credential() {
        let header = DeliveryHeader {
            job: 1,
            request_id: "a".repeat(64),
            job_request: "req".into(),
            capability: "b".repeat(64),
            destination: "oci://registry.example/quarantine".into(),
            expires_unix: 10,
            manifest_sha256: "c".repeat(64),
            receipt_sha256: "d".repeat(64),
            receipt_bytes: 10,
            policy_id: "policy".into(),
            approver_key_sha256: "e".repeat(64),
            profile: "lab-oci".into(),
            original_count: 1,
        };
        header.validate().expect("valid header");
        let mut bad = header;
        bad.profile = "Not a profile".into();
        assert!(bad.validate().is_err());
    }
}
