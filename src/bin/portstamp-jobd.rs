use clap::Parser;

#[path = "jobd/audit.rs"]
mod audit;
#[path = "jobd/audit_trust.rs"]
mod audit_trust;
#[path = "jobd/clamd.rs"]
mod clamd;
#[path = "jobd/custody.rs"]
mod custody;
#[path = "jobd/delivery.rs"]
mod delivery;
#[path = "jobd/device_allowlist.rs"]
mod device_allowlist;
#[path = "jobd/device_trust.rs"]
mod device_trust;
#[path = "jobd/extract.rs"]
mod extract;
#[path = "jobd/fsutil.rs"]
mod fsutil;
#[path = "jobd/intake.rs"]
mod intake;
#[path = "jobd/ledger.rs"]
mod ledger;
#[path = "jobd/mediad.rs"]
mod mediad;
#[path = "jobd/options.rs"]
mod options;
#[path = "jobd/receipt.rs"]
mod receipt;
#[path = "jobd/release.rs"]
mod release;
#[path = "jobd/release_trust.rs"]
mod release_trust;
#[path = "jobd/root.rs"]
mod root;
#[path = "jobd/rpc.rs"]
mod rpc;
#[path = "jobd/scanjob.rs"]
mod scanjob;
#[path = "jobd/scanning.rs"]
mod scanning;
#[path = "jobd/server.rs"]
mod server;
#[path = "jobd/source.rs"]
mod source;
#[path = "jobd/state.rs"]
mod state;
#[path = "jobd/uploader.rs"]
mod uploader;
#[path = "jobd/waiver.rs"]
mod waiver;
#[path = "jobd/waiver_trust.rs"]
mod waiver_trust;
#[path = "jobd/worker.rs"]
mod worker;

pub use portstamp as lib_contract;
pub use portstamp::protocol;
pub use portstamp::{
    ExtractLimits, ExtractedObject, Extraction, ExtractionCode, ExtractionIssue, ObjectKind,
};

#[path = "../scan.rs"]
pub mod scan;

/// The backend that answers chunked ranges for a job captured with this snapshot: the job's
/// chunk clamd when the operator opted into clamd, otherwise `clamscan`.
pub fn chunk_backend(snapshot: &scan::Snapshot) -> &'static str {
    if snapshot.backend() == clamd::BACKEND {
        clamd::BACKEND_CHUNKED
    } else {
        scan::BACKEND_CLAMSCAN_CHUNKED
    }
}

fn main() -> anyhow::Result<()> {
    let config = options::Options::parse().validate()?;
    if !config.clamscan.is_file() {
        anyhow::bail!("clamscan not found at {}", config.clamscan.display());
    }
    if config.definitions_managed {
        portstamp::definitions::active(&config.definitions)?;
    } else if !config.definitions.is_dir() {
        anyhow::bail!(
            "definitions directory not found at {}",
            config.definitions.display()
        );
    }
    if !config.extractor.is_file() {
        anyhow::bail!(
            "extraction worker not found at {}",
            config.extractor.display()
        );
    }
    if let Some(dir) = &config.lib_dir
        && !dir.is_dir()
    {
        anyhow::bail!("--lib-dir is not a directory: {}", dir.display());
    }
    if let Some(clamd) = &config.clamd
        && !clamd.is_file()
    {
        anyhow::bail!("clamd not found at {}", clamd.display());
    }
    rpc::serve(config)
}
