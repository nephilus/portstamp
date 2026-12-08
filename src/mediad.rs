//! The wire contract between jobd and the media broker.
//!
//! The broker listens on its own restricted Unix socket and every request is authorised against
//! the kernel-reported peer uid; jobd never passes a device path or a mount command. A grant is
//! always resolved by the broker from the attached device, the signed allowlist and the pinned
//! trust file. The framing is the same length-prefixed JSON envelope the jobd protocol uses.

use serde::{Deserialize, Serialize};

use crate::device_allowlist::{AllowlistStatus, DeviceGrant};

/// Where the appliance starts the broker. jobd's default points here; local development simply
/// finds no socket and refuses USB mount requests rather than inventing a broker.
pub const DEFAULT_SOCKET: &str = "/run/portstamp/mediad/mediad.sock";

#[derive(Debug, Deserialize, Serialize)]
pub enum MediRequest {
    Ping,
    /// The signed allowlist in force, or that none is provisioned.
    Status,
    /// Attached devices as the broker classified them. A rejected device is still listed with
    /// its reason; listing never authorizes or mounts anything.
    Devices,
    /// Mounts the one attached, allowlisted mass-storage device for `job`. `grant_id` is chosen
    /// by jobd before the effect so a restart can reconcile the durable intent.
    Grant {
        grant_id: String,
        job: i64,
        request_id: String,
    },
    /// Ends one grant by id. An unknown grant is answered with a released record: the broker no
    /// longer holds a mount to revoke, so a retry after a crash is idempotent.
    Release {
        grant_id: String,
    },
}

#[derive(Debug, Deserialize, Serialize)]
pub enum MediReply {
    Pong,
    Status(Option<AllowlistStatus>),
    Devices {
        devices: Vec<DeviceView>,
    },
    Granted(DeviceGrant),
    /// `None` when the broker no longer held the grant; releasing is idempotent.
    Released(Option<DeviceGrant>),
    Error(String),
}

/// One attached device and the broker's classification. `rejected` is the reason it can never be
/// mounted, even when the signed allowlist names its port: a hub ancestry, a composite device, a
/// network interface or a non-storage interface.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DeviceView {
    pub via_port: String,
    pub vendor_id: String,
    pub product_id: String,
    pub serial: String,
    pub descriptor_sha256: String,
    pub block_device: Option<String>,
    pub allowlisted: bool,
    pub rejected: Option<String>,
}
