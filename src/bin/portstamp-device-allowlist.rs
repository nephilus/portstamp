//! Capture device-allowlist requests and import signed allowlist decisions.
//!
//! Two capabilities, two accounts: an operator captures the attached device the media broker
//! reported, and an approver imports a `portstamp-device-allowlist/1` body signed off this host
//! with the pinned key. This command never signs, never mounts, never writes a USBGuard rule and
//! never holds a private key. An import records evidence; the broker verifies the provisioned
//! signed body itself before any device grant.
//!
//! `request` and `import` are refused by jobd without `--device-trust`. In the two-account
//! workflow only the approver account may `queue`, `show` any request, or `import`.

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use portstamp::device_allowlist::MAX_ALLOWLIST_BYTES;
use portstamp::protocol::{Reply, Request, call};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const DECISION_HELP: &str = "\
Import: `--allowlist` is the exact UTF-8 JSON text of one portstamp-device-allowlist/1 body,
signed as detached Ed25519 over those exact bytes; `--signature` holds the raw 64-byte signature.
The body must name the pinned policy and carry an entry for the requested port and descriptor
hash. `--out-dir` writes the verified body and signature as device-allowlist.json and
device-allowlist.sig (0644) for the ST to install beside the broker's trust file.

This tool does not sign. Signing happens off this host with the approver's own key.";

#[derive(Parser)]
#[command(
    about = "Capture USB device-allowlist requests and import signed allowlist decisions",
    long_about = "Captures the attached device the media broker reports as unlisted, and imports \
                  detached Ed25519-signed allowlists as the recorded decision.\n\nA request \
                  authorizes nothing and mounts nothing. An imported body is recorded evidence; \
                  the media broker verifies the installed signed allowlist itself before it \
                  authorizes or mounts any device.",
    after_help = DECISION_HELP
)]
struct Options {
    /// jobd's restricted Unix socket.
    #[arg(long, global = true, value_name = "PATH")]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Capture a request for the one attached device that is not allowlisted yet.
    Request {
        #[arg(long)]
        job: i64,
    },
    /// Show one captured request and its recorded decision, if any.
    Show {
        #[arg(long)]
        id: String,
    },
    /// List request IDs for a job, newest first.
    List {
        #[arg(long)]
        job: i64,
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
    /// List the requests the approver may decide now, newest first.
    Queue {
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
    /// Import a detached Ed25519-signed allowlist as the decision for one request.
    Import {
        #[arg(long)]
        request: String,
        /// Exact allowlist JSON text; its bytes are what the signature covers.
        #[arg(long, value_name = "PATH")]
        allowlist: PathBuf,
        /// Raw 64-byte detached signature over the allowlist file's exact bytes.
        #[arg(long, value_name = "PATH")]
        signature: PathBuf,
        /// Write the verified body and signature here for installation.
        #[arg(long, value_name = "DIR")]
        out_dir: Option<PathBuf>,
    },
}

fn main() -> ExitCode {
    match run(Options::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("portstamp-device-allowlist: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(options: Options) -> Result<()> {
    let socket = options.socket.context("--socket is required")?;
    let request = match options.command {
        Command::Request { job } => Request::DeviceAllowlistRequest { job },
        Command::Show { id } => Request::DeviceAllowlistShow { id },
        Command::List { job, offset } => Request::DeviceAllowlistList { job, offset },
        Command::Queue { offset } => Request::DeviceAllowlistQueue { offset },
        Command::Import {
            request,
            allowlist,
            signature,
            out_dir,
        } => {
            let allowlist = read_bounded(&allowlist, MAX_ALLOWLIST_BYTES)?;
            let allowlist = String::from_utf8(allowlist)
                .with_context(|| "allowlist file is not valid UTF-8")?;
            let signature = read_bounded(&signature, 64)?;
            ensure!(
                signature.len() == 64,
                "signature file must hold exactly a 64-byte detached Ed25519 signature, found {} bytes",
                signature.len()
            );
            let reply = call(
                &socket,
                &Request::DeviceAllowlistImport {
                    request_id: request,
                    allowlist: allowlist.clone(),
                    signature: hex::encode(&signature),
                },
            )
            .with_context(|| format!("jobd unavailable at {}", socket.display()))?;
            let record = match reply {
                Reply::DeviceAllowlistRecord(record) => record,
                Reply::Error(message) => bail!("{message}"),
                _ => bail!("unexpected reply from jobd"),
            };
            print(&record)?;
            if let Some(directory) = out_dir {
                publish(&directory, &record, &signature)?;
            }
            return Ok(());
        }
    };
    let reply = call(&socket, &request)
        .with_context(|| format!("jobd unavailable at {}", socket.display()))?;
    match reply {
        Reply::DeviceAllowlistRecord(record) => print(&*record),
        Reply::DeviceAllowlistList { ids, more } => {
            print(&serde_json::json!({ "ids": ids, "more": more }))
        }
        Reply::DeviceAllowlistQueue { entries, more } => {
            print(&serde_json::json!({ "entries": entries, "more": more }))
        }
        Reply::Error(message) => bail!("{message}"),
        _ => bail!("unexpected reply from jobd"),
    }
}

fn print<T: serde::Serialize>(value: &T) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Writes exactly the body and signature jobd verified, for the ST to install beside the broker's
/// trust file. The files are 0644: they are public evidence, not secrets, and the broker refuses a
/// group- or world-writable allowlist. An existing directory entry is replaced; a symlink at
/// either name is refused rather than followed.
fn publish(
    directory: &Path,
    record: &portstamp::device_allowlist::DeviceAllowlistRecord,
    signature: &[u8],
) -> Result<()> {
    let decision = record
        .decision
        .as_ref()
        .context("jobd recorded no decision for this request")?;
    if !directory.is_absolute() {
        bail!("--out-dir must be an absolute path");
    }
    std::fs::create_dir_all(directory)
        .with_context(|| format!("creating {}", directory.display()))?;
    for name in ["device-allowlist.json", "device-allowlist.sig"] {
        if let Ok(meta) = std::fs::symlink_metadata(directory.join(name)) {
            ensure!(
                meta.is_file(),
                "{} exists and is not a regular file",
                directory.join(name).display()
            );
        }
    }
    let body_path = directory.join("device-allowlist.json");
    let signature_path = directory.join("device-allowlist.sig");
    write_file(&body_path, decision.allowlist_bytes.as_bytes())?;
    write_file(&signature_path, signature)?;
    print(&serde_json::json!({
        "published": [body_path.display().to_string(), signature_path.display().to_string()],
        "allowlist_sha256": decision.allowlist_sha256,
    }))
}

fn write_file(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

/// Reads a whole file of at most `limit` bytes without following a final symlink, so a link or
/// device cannot be substituted for the approver's file.
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    let meta = file.metadata()?;
    ensure!(
        meta.file_type().is_file(),
        "{} is not a regular file",
        path.display()
    );
    ensure!(
        meta.nlink() == 1,
        "{} is hard-linked; copy it to a single-link file first",
        path.display()
    );
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0).min(limit + 1));
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        bytes.len() <= limit,
        "{} exceeds the {limit}-byte limit",
        path.display()
    );
    Ok(bytes)
}
