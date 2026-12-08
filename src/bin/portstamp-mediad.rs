use clap::Parser;

#[path = "mediad/allowlist.rs"]
mod allowlist;
#[path = "mediad/device.rs"]
mod device;
#[path = "mediad/grant.rs"]
mod grant;
#[path = "mediad/guard.rs"]
mod guard;
#[path = "mediad/mount.rs"]
mod mount;
#[path = "mediad/options.rs"]
mod options;
#[path = "mediad/server.rs"]
mod server;

pub use portstamp as lib_contract;
pub use portstamp::protocol;

fn main() -> anyhow::Result<()> {
    let config = options::Options::parse().validate()?;
    server::serve(config)
}
