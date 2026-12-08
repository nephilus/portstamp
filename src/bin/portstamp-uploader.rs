use clap::Parser;

#[path = "uploader/checkpoint.rs"]
mod checkpoint;
#[path = "uploader/deliver.rs"]
mod deliver;
#[path = "uploader/jobd_client.rs"]
mod jobd_client;
#[path = "uploader/options.rs"]
mod options;
#[path = "uploader/registry.rs"]
mod registry;
#[path = "uploader/server.rs"]
mod server;

fn main() -> anyhow::Result<()> {
    let config = options::Options::parse().validate()?;
    server::serve(config)
}
