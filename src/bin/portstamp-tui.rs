mod terminal;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Parser)]
#[command(about = "Portstamp development TUI (report only)")]
struct Args {
    #[arg(long, value_name = "PATH")]
    socket: PathBuf,
    /// Enter the approver console and sign waiver decisions with this local Ed25519 key.
    ///
    /// The key must be an unencrypted Ed25519 PEM private key, a regular file owned by the
    /// approver account, mode 0400 or 0600, matching the key jobd pins. The console is
    /// review-only: a signed decision is evidence, the job stays held and nothing is released or
    /// transferred. Without this flag the operator console runs unchanged and reads no key.
    #[arg(long, value_name = "PATH")]
    approver_key: Option<PathBuf>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let result = match &args.approver_key {
        Some(key) => terminal::approval::run(&args.socket, key),
        None => terminal::run(&args.socket),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("portstamp-tui: {err}");
            ExitCode::FAILURE
        }
    }
}
