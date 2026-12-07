//! Report-only waiver capture and signed decision import.
//!
//! Nothing here releases content, changes a job's coverage or disposition, or signs anything: a
//! decision is only recorded when its detached Ed25519 signature verifies against the trust the
//! daemon holds. This command never reads or holds a private key.

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use portstamp::protocol::{Reply, Request, call};
use portstamp::waiver::{MAX_DECISION_BYTES, WaiverInput};
use std::io::{self, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const DECISION_HELP: &str = "\
Decision file: exact UTF-8 JSON text of one portstamp-waiver-decision/1 object, signed as
detached Ed25519 over those exact bytes. The signature file holds the raw 64-byte signature.

  {\"format\":\"portstamp-waiver-decision/1\",
   \"request_id\":\"<id from `request`>\",
   \"request_sha256\":\"<request_sha256 from `request`>\",
   \"policy_id\":\"<policy_id from `request`>\",
   \"outcome\":\"approved\" | \"denied\",
   \"justification\":\"<text>\",
   \"issued_unix\":<seconds>,
   \"expires_unix\":<seconds>}

The approver is identified only by the pinned trust key that verifies the signature. This tool
does not sign; signing happens off this host with the approver's own key.";

#[derive(Parser)]
#[command(
    about = "Capture report-only waiver requests and import signed decisions",
    long_about = "Capture report-only waiver requests for a held job and import detached \
                  Ed25519-signed decisions.\n\nThis is report-only: it never releases, moves or \
                  reclassifies content, never changes a job's coverage or disposition, and has no \
                  signing capability. A recorded decision is evidence for later policy review, \
                  not authorization to transfer anything.",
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
    /// Capture a report-only waiver request for every original of a held job.
    Request {
        #[arg(long)]
        job: i64,
        #[arg(long)]
        file_class: String,
        #[arg(long)]
        data_owner: String,
        #[arg(long)]
        recipient: String,
        #[arg(long)]
        destination: String,
        #[arg(long)]
        business_need: String,
        #[arg(long)]
        safer_route: String,
        #[arg(long)]
        safeguards: String,
    },
    /// Import a detached Ed25519-signed decision file.
    Import {
        /// Exact decision JSON text; its bytes are what the signature covers.
        #[arg(long, value_name = "PATH")]
        decision: PathBuf,
        /// Raw 64-byte detached signature over the decision file's exact bytes.
        #[arg(long, value_name = "PATH")]
        signature: PathBuf,
    },
    /// Show one captured waiver record.
    Show {
        #[arg(long)]
        id: String,
    },
    /// List waiver record IDs for a job, newest first.
    List {
        #[arg(long)]
        job: i64,
        #[arg(long, default_value_t = 0)]
        offset: u32,
    },
}

fn main() -> ExitCode {
    match run(Options::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("portstamp-waiver: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(options: Options) -> Result<()> {
    let socket = options.socket.context("--socket is required")?;
    let request = match options.command {
        Command::Request {
            job,
            file_class,
            data_owner,
            recipient,
            destination,
            business_need,
            safer_route,
            safeguards,
        } => {
            let input = WaiverInput {
                file_class,
                data_owner,
                recipient,
                destination,
                business_need,
                safer_route,
                safeguards,
            };
            // Refuse locally what the daemon would refuse, so a long text is not sent first.
            input.validate()?;
            Request::WaiverRequest { job, input }
        }
        Command::Import {
            decision,
            signature,
        } => {
            let decision = read_bounded(&decision, MAX_DECISION_BYTES)?;
            let decision =
                String::from_utf8(decision).with_context(|| "decision file is not valid UTF-8")?;
            let signature = read_bounded(&signature, 64)?;
            ensure!(
                signature.len() == 64,
                "signature file must hold exactly a 64-byte detached Ed25519 signature, found {} bytes",
                signature.len()
            );
            Request::WaiverImport {
                decision,
                signature: hex::encode(signature),
            }
        }
        Command::Show { id } => Request::WaiverShow { id },
        Command::List { job, offset } => Request::WaiverList { job, offset },
    };
    let reply = call(&socket, &request)
        .with_context(|| format!("jobd unavailable at {}", socket.display()))?;
    match reply {
        Reply::WaiverRecord(record) => print(&*record),
        Reply::WaiverList { ids, more } => print(&serde_json::json!({ "ids": ids, "more": more })),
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

/// Reads a whole file of at most `limit` bytes. The path is resolved without following a final
/// symlink and the opened descriptor must be a regular file, so a link or device cannot be
/// substituted for the operator's file. The bytes are returned exactly as stored.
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
