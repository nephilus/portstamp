//! The uploader's one call back to jobd: re-present the capability before every registry
//! request. The terminal result travels on the handoff connection, so it cannot be reported for
//! an attempt other than the one jobd handed over.

use anyhow::{Result, bail};
use portstamp::protocol::{Reply, Request, call};
use std::path::Path;

pub fn verify(socket: &Path, capability: &str) -> Result<(u64, String)> {
    let reply = call(
        socket,
        &Request::DeliveryVerify {
            capability: capability.to_owned(),
        },
    )?;
    match reply {
        Reply::DeliveryVerified {
            expires_unix,
            manifest_sha256,
        } => Ok((expires_unix, manifest_sha256)),
        Reply::Error(message) => bail!("{message}"),
        _ => bail!("jobd answered a delivery verification with an unexpected reply"),
    }
}
