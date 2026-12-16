//! Explicit operator command for deleting delivered jobs' expanded derived output trees.
//!
//! Report-only by default: it lists every delivered job whose derived output has no cleanup
//! record, its output tree path, and the count and bytes of the frozen derived files a cleanup
//! would delete. The explicit `--apply` flag performs the deletion. The daemon performs the
//! authoritative check that the delivery for that exact job and request is committed Delivered,
//! and records per-job failures without stopping later candidates.

use anyhow::{Context, Result, bail};
use clap::Parser;
use portstamp::protocol::{Reply, Request, call};
use serde::Serialize;
use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "portstamp-cleanup",
    about = "Report or apply explicit cleanup of delivered jobs' expanded output trees",
    long_about = "Default report-only listing of delivered jobs whose expanded derived output \
                  trees have no cleanup record. Use --apply to delete those output trees. \
                  Originals, frozen manifests, object hashes/ancestry and delivery receipts are \
                  retained. Only jobs with a durably committed Delivered result are candidates."
)]
struct Options {
    /// jobd's restricted Unix socket.
    #[arg(long, value_name = "PATH")]
    socket: PathBuf,
    /// Perform the deletion instead of reporting only.
    #[arg(long)]
    apply: bool,
}

fn main() -> ExitCode {
    match run(Options::parse()) {
        Ok(failed) => {
            if failed {
                ExitCode::FAILURE
            } else {
                ExitCode::SUCCESS
            }
        }
        Err(error) => {
            eprintln!("portstamp-cleanup: {error:#}");
            ExitCode::FAILURE
        }
    }
}

fn run(options: Options) -> Result<bool> {
    let reply = call(
        &options.socket,
        &Request::DerivedCleanup {
            apply: options.apply,
        },
    )
    .with_context(|| format!("jobd unavailable at {}", options.socket.display()))?;
    match reply {
        Reply::DerivedCleanup(report) => {
            print(&report)?;
            if report.apply && !report.failures.is_empty() {
                eprintln!(
                    "portstamp-cleanup: {} cleanup failure(s) recorded; later jobs were still processed",
                    report.failures.len()
                );
                return Ok(true);
            }
            Ok(false)
        }
        Reply::Error(message) => bail!("{message}"),
        _ => bail!("unexpected reply from jobd"),
    }
}

fn print<T: Serialize>(value: &T) -> Result<()> {
    let mut out = io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    out.write_all(b"\n")?;
    Ok(())
}
