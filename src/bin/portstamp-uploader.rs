use clap::Parser;

#[path = "uploader/checkpoint.rs"]
mod checkpoint;
#[path = "uploader/deliver.rs"]
mod deliver;
#[path = "uploader/destination.rs"]
mod destination;
#[path = "uploader/jobd_client.rs"]
mod jobd_client;
#[path = "uploader/nfs.rs"]
mod nfs;
#[path = "uploader/options.rs"]
mod options;
#[path = "uploader/preflight.rs"]
mod preflight;
#[path = "uploader/profiles.rs"]
mod profiles;
#[path = "uploader/registry.rs"]
mod registry;
#[path = "uploader/s3.rs"]
mod s3;
#[path = "uploader/server.rs"]
mod server;

fn main() -> anyhow::Result<()> {
    let config = options::Options::parse().validate()?;
    server::serve(config)
}
