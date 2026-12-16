use anyhow::{Context, Result, bail, ensure};
use clap::Parser;
use std::path::PathBuf;

/// One transport request carries at most this many payload bytes. These are OCI upload parts,
/// not scanner chunks, and the cap keeps one request bounded even for a multi-terabyte original.
pub const MAX_CHUNK_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Parser, Debug)]
#[command(
    name = "portstamp-uploader",
    version,
    about = "Portstamp release uploader: destination push evidence for an authorized capability"
)]
pub struct Options {
    /// The uploader's restricted socket. jobd hands one delivery here.
    #[arg(long, value_name = "PATH", default_value = portstamp::uploader::DEFAULT_SOCKET)]
    pub socket: PathBuf,
    /// The jobd socket used to re-verify the capability before every registry request.
    #[arg(long, value_name = "PATH")]
    pub jobd_socket: PathBuf,
    /// The uid of the job service allowed to hand over a delivery. Defaults to this process's
    /// own account, which is the local-development shape; the appliance passes the daemon uid.
    #[arg(long, value_name = "UID")]
    pub jobd_uid: Option<u32>,
    /// Deadline for each registry request. Capability expiry is checked separately before
    /// every request.
    #[arg(long, value_name = "SECS", default_value_t = 3600)]
    pub request_timeout_secs: u64,
    /// Private, owner-only directory for resumable upload checkpoints. It must be on the
    /// encrypted quarantine volume in the appliance. Defaults to the `state` child of the
    /// socket directory.
    #[arg(long, value_name = "PATH")]
    pub state_dir: Option<PathBuf>,
    /// Maximum payload bytes in one registry PATCH/PUT request, the part size of an S3
    /// multipart upload and the write chunk of an NFS object file. This bounds transport
    /// requests; it does not change how the scanner chunks files.
    #[arg(long, value_name = "BYTES", default_value_t = MAX_CHUNK_BYTES)]
    pub chunk_bytes: u64,
    /// An additional origin allowed to issue registry bearer tokens. The destination origin is
    /// always accepted. Repeat for each approved token service; a Bearer challenge naming any
    /// other origin is refused before credentials are sent.
    #[arg(long = "token-issuer", value_name = "ORIGIN")]
    pub token_issuers: Vec<String>,
    /// The S3 endpoint for `s3://bucket/prefix` destinations. A bare https origin, or http only
    /// for a loopback test endpoint. The destination itself carries no host: the approved
    /// endpoint and region are uploader configuration.
    #[arg(long, value_name = "URL")]
    pub s3_endpoint: Option<String>,
    /// The S3 region used in every SigV4 credential scope.
    #[arg(long, value_name = "REGION", default_value = "us-east-1")]
    pub s3_region: String,
    /// Directory of 0600 destination profile files, one `<name>.json` per destination. A
    /// credential exists only here. Without the option no profile exists and every preflight
    /// and delivery is refused.
    #[arg(long, value_name = "PATH")]
    pub profile_dir: Option<PathBuf>,
    /// The mount table NFS preflight verifies the opened destination against.
    #[arg(long, value_name = "PATH", default_value = "/proc/self/mountinfo")]
    pub mountinfo: PathBuf,
}

#[derive(Clone)]
pub struct Config {
    pub socket: PathBuf,
    pub jobd_socket: PathBuf,
    pub jobd_uid: u32,
    pub request_timeout_secs: u64,
    pub state_dir: PathBuf,
    pub chunk_bytes: u64,
    pub token_issuers: Vec<String>,
    pub s3_endpoint: Option<String>,
    pub s3_region: String,
    pub profiles: crate::profiles::Profiles,
    pub mountinfo: PathBuf,
}

impl Options {
    pub fn validate(self) -> Result<Config> {
        if !self.socket.is_absolute() || !self.jobd_socket.is_absolute() {
            bail!("--socket and --jobd-socket must be absolute paths");
        }
        if self.request_timeout_secs == 0 {
            bail!("--request-timeout-secs must be positive");
        }
        if self.chunk_bytes == 0 || self.chunk_bytes > MAX_CHUNK_BYTES {
            bail!("--chunk-bytes must be positive and at most {MAX_CHUNK_BYTES}");
        }
        let state_dir = match self.state_dir {
            Some(path) => {
                if !path.is_absolute() {
                    bail!("--state-dir must be an absolute path");
                }
                path
            }
            None => self
                .socket
                .parent()
                .context("--socket must be inside a directory so --state-dir can default")?
                .join("state"),
        };
        let mut token_issuers = Vec::with_capacity(self.token_issuers.len());
        for issuer in &self.token_issuers {
            token_issuers
                .push(crate::registry::issuer_origin(issuer).context("invalid --token-issuer")?);
        }
        let s3_endpoint = match self.s3_endpoint {
            Some(value) => Some(
                crate::s3::endpoint_origin(&value)
                    .context("invalid --s3-endpoint")?
                    .0,
            ),
            None => None,
        };
        crate::s3::validate_region(&self.s3_region).context("invalid --s3-region")?;
        ensure!(
            self.mountinfo.is_absolute(),
            "--mountinfo must be an absolute path"
        );
        let profiles = crate::profiles::Profiles::load(self.profile_dir.as_deref())?;
        // SAFETY: geteuid has no preconditions and cannot fail.
        let jobd_uid = self.jobd_uid.unwrap_or_else(|| unsafe { libc::geteuid() });
        Ok(Config {
            socket: self.socket,
            jobd_socket: self.jobd_socket,
            jobd_uid,
            request_timeout_secs: self.request_timeout_secs,
            state_dir,
            chunk_bytes: self.chunk_bytes,
            token_issuers,
            s3_endpoint,
            s3_region: self.s3_region,
            profiles,
            mountinfo: self.mountinfo,
        })
    }
}
