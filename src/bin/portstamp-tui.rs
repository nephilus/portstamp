mod terminal;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;

#[derive(Parser)]
#[command(about = "Portstamp development TUI: report and authorization records, no delivery")]
struct Args {
    #[arg(long, value_name = "PATH")]
    socket: PathBuf,
    /// Enter the approver console and sign waiver decisions with this local Ed25519 key.
    ///
    /// The key must be an unencrypted Ed25519 PEM private key, a regular file owned by the
    /// approver account, mode 0400 or 0600, matching the key jobd pins. The console is
    /// review-only: a signed decision is evidence, the job stays held and nothing is released or
    /// transferred. Without this flag the operator console runs unchanged and reads no key.
    #[arg(long, value_name = "PATH", conflicts_with = "release_approver_key")]
    approver_key: Option<PathBuf>,
    /// Enter the release approver console and sign release authorizations with this local
    /// Ed25519 key.
    ///
    /// The key must be an unencrypted Ed25519 PEM private key, a regular file owned by the
    /// approver account, mode 0400 or 0600, matching the release key jobd pins. A recorded
    /// approval issues a capability binding; it does not deliver or transfer content.
    #[arg(long, value_name = "PATH")]
    release_approver_key: Option<PathBuf>,
}

fn main() -> ExitCode {
    let args = Args::parse();
    let result = match (&args.approver_key, &args.release_approver_key) {
        (Some(key), None) => terminal::approval::run(&args.socket, key),
        (None, Some(key)) => terminal::release_approval::run(&args.socket, key),
        (None, None) => terminal::run(&args.socket),
        // clap rejects both flags together; this arm only satisfies exhaustiveness.
        (Some(_), Some(_)) => {
            eprintln!("portstamp-tui: choose one approver console");
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("portstamp-tui: {err}");
            ExitCode::FAILURE
        }
    }
}
