//! Read audit state and import a signed ST clearance for an open audit hold.
//!
//! This tool never signs anything. The ST signs the exact clearance bytes with its pinned
//! Ed25519 key outside this host; jobd verifies that signature, binds the clearance to the open
//! hold and to a fresh audit record reported by the live probe, and refuses a replay.

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use portstamp::audit::{CLEARANCE_FORMAT, Clearance, MAX_CLEARANCE_BYTES};
use portstamp::protocol::{Reply, Request, call};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const CLEARANCE_HELP: &str = "\
Clearance file: exact UTF-8 JSON text of one portstamp-audit-clearance/1 object, signed as
detached Ed25519 over those exact bytes by the pinned ST key. The signature file holds the raw
64-byte signature.

  {\"format\":\"portstamp-audit-clearance/1\",
   \"hold_id\":\"<open hold from `status`>\",
   \"boot_id\":\"<current boot from `status`>\",
   \"recovery_last_record_unix\":<last_record_unix from `status`, after recovery>,
   \"issued_unix\":<seconds>,
   \"expires_unix\":<seconds, at most one hour after issued>,
   \"justification\":\"<what ST verified on disk>\"}

`template` prints a clearance for the current live probe values; sign those exact bytes off this
host and import them. jobd still checks that the probe reports at least the named record and that
the record is newer than the hold. This tool does not sign.";

#[derive(Parser)]
#[command(
    about = "Read audit health and import an authenticated ST clearance",
    after_help = CLEARANCE_HELP
)]
struct Options {
    /// jobd's restricted Unix socket.
    #[arg(long, value_name = "PATH")]
    socket: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Print the current audit health, the open hold, and the live recovery values.
    Status,
    /// Print the exact clearance JSON for the open hold and the current live probe values.
    Template {
        #[arg(long)]
        justification: String,
        /// Requested validity in seconds, clamped to the one-hour maximum.
        #[arg(long, default_value_t = 900)]
        validity_secs: u64,
    },
    /// Import a detached Ed25519-signed clearance file.
    Import {
        #[arg(long, value_name = "PATH")]
        clearance: PathBuf,
        #[arg(long, value_name = "PATH")]
        signature: PathBuf,
    },
}

fn main() -> ExitCode {
    match run(Options::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("portstamp-audit: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(options: Options) -> Result<()> {
    let socket = &options.socket;
    match options.command {
        Command::Status => {
            let reply = call(socket, &Request::Audit)
                .with_context(|| format!("jobd unavailable at {}", socket.display()))?;
            match reply {
                Reply::Audit(status) => print(&status),
                Reply::Error(message) => bail!("{message}"),
                _ => bail!("jobd answered audit status with an unexpected reply"),
            }
        }
        Command::Template {
            justification,
            validity_secs,
        } => {
            let status = match call(socket, &Request::Audit)
                .with_context(|| format!("jobd unavailable at {}", socket.display()))?
            {
                Reply::Audit(status) => status,
                Reply::Error(message) => bail!("{message}"),
                _ => bail!("jobd answered audit status with an unexpected reply"),
            };
            let hold = status
                .hold
                .as_ref()
                .context("there is no open audit hold to clear")?;
            ensure!(
                status.monitored && status.fresh && status.state.as_str() != "critical",
                "audit health is not currently usable for a clearance: {}",
                status.reason
            );
            ensure!(
                status.last_record_unix > hold.detected_unix,
                "the live probe has not yet seen an audit record newer than the hold"
            );
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let validity = validity_secs.clamp(1, portstamp::audit::MAX_CLEARANCE_VALIDITY_SECS);
            let clearance = Clearance {
                format: CLEARANCE_FORMAT.into(),
                hold_id: hold.id.clone(),
                boot_id: status.boot_id.clone(),
                recovery_last_record_unix: status.last_record_unix,
                issued_unix: now,
                expires_unix: now + validity,
                justification,
            };
            clearance.validate(now)?;
            println!("{}", serde_json::to_string(&clearance)?);
            Ok(())
        }
        Command::Import {
            clearance,
            signature,
        } => {
            let clearance = read_bounded(&clearance, MAX_CLEARANCE_BYTES)?;
            let clearance =
                String::from_utf8(clearance).context("clearance file is not valid UTF-8")?;
            let signature = read_bounded(&signature, 64)?;
            ensure!(
                signature.len() == 64,
                "signature file must hold exactly a 64-byte detached Ed25519 signature, found {} bytes",
                signature.len()
            );
            let reply = call(
                socket,
                &Request::AuditClearanceImport {
                    clearance,
                    signature: hex::encode(signature),
                },
            )
            .with_context(|| format!("jobd unavailable at {}", socket.display()))?;
            match reply {
                Reply::AuditCleared {
                    hold_id,
                    cleared_unix,
                    resumed,
                } => print(&serde_json::json!({
                    "hold_id": hold_id,
                    "cleared_unix": cleared_unix,
                    "resumed": resumed,
                })),
                Reply::Error(message) => bail!("{message}"),
                _ => bail!("jobd answered a clearance import with an unexpected reply"),
            }
        }
    }
}

fn print<T: serde::Serialize>(value: &T) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    out.write_all(b"\n")?;
    Ok(())
}

/// Reads a whole file of at most `limit` bytes without following a final symlink. The bytes are
/// returned exactly as stored: they, not a re-serialization, are what the ST signed.
fn read_bounded(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("opening {}", path.display()))?;
    ensure!(
        file.metadata()?.is_file(),
        "{} is not a regular file",
        path.display()
    );
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("reading {}", path.display()))?;
    ensure!(
        bytes.len() <= limit,
        "{} exceeds {limit} bytes",
        path.display()
    );
    Ok(bytes)
}
