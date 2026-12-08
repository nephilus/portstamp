//! Signed USB device allowlists and the evidence a media grant records.
//!
//! An allowlist is a strict JSON object signed as detached Ed25519 over its exact UTF-8 bytes,
//! using the same trust-file shape as release authorization. The format tag is part of the signed
//! body, so a release or waiver signature can never verify as an allowlist. An entry is keyed by
//! the physical port and a descriptor hash: the hash is a spoofable label derived from what the
//! device reports about itself, never a cryptographic identity. Authority comes from the signed
//! port plus hash pair, and from the broker re-reading the attached device, not from the label.
//!
//! Nothing here mounts a device or writes a USBGuard policy. The media broker verifies the signed
//! body, binds it to the pinned trust file, and records one grant per mounted device.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ALLOWLIST_FORMAT: &str = "portstamp-device-allowlist/1";
pub const DESCRIPTOR_FORMAT: &str = "portstamp-device-descriptor/1";
/// The mount options every device grant is mounted with. They are recorded verbatim in the grant
/// and in the receipt, so a later reader never has to infer them from the broker's defaults.
pub const MOUNT_OPTIONS: &str = "ro,nodev,nosuid,noexec";
pub const MAX_ALLOWLIST_BYTES: usize = 64 * 1024;
pub const MAX_ENTRIES: usize = 64;
pub const MAX_VIA_PORT_BYTES: usize = 64;
pub const MAX_SERIAL_BYTES: usize = 256;
pub const MAX_LABEL_BYTES: usize = 128;
pub const MAX_DETAIL_BYTES: usize = 1024;
pub const MAX_BLOCK_DEVICE_BYTES: usize = 512;
pub const MAX_FILESYSTEM_BYTES: usize = 32;
pub const MAX_FIELD_BYTES: usize = 128;
pub const GRANT_ID_HEX: usize = 64;
pub const DIGEST_HEX: usize = 64;

/// One approved attachment. `via_port` is the platform port identifier (for Linux,
/// `bus-port[.port...]`), and `descriptor_sha256` is the broker's hash of the descriptor values
/// the device reported when the allowlist was authored. The remaining fields are evidence and
/// are checked against the attached device when present.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceAllowlistEntry {
    pub via_port: String,
    pub descriptor_sha256: String,
    pub vendor_id: String,
    pub product_id: String,
    #[serde(default)]
    pub serial: String,
    #[serde(default)]
    pub label: String,
}

impl DeviceAllowlistEntry {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            valid_via_port(&self.via_port),
            "device allowlist port must look like `bus-port[.port...]`"
        );
        anyhow::ensure!(
            is_lower_hex(&self.descriptor_sha256, DIGEST_HEX),
            "device allowlist descriptor hash must be 64 lowercase hex characters"
        );
        anyhow::ensure!(
            is_lower_hex(&self.vendor_id, 4) && is_lower_hex(&self.product_id, 4),
            "device allowlist vendor and product ids must be 4 lowercase hex characters"
        );
        anyhow::ensure!(
            bounded_optional(&self.serial, MAX_SERIAL_BYTES),
            "device allowlist serial must be at most {MAX_SERIAL_BYTES} bytes without control characters"
        );
        anyhow::ensure!(
            bounded_optional(&self.label, MAX_LABEL_BYTES),
            "device allowlist label must be at most {MAX_LABEL_BYTES} bytes without control characters"
        );
        Ok(())
    }

    /// Whether this entry names exactly the attached device. The port and descriptor hash are the
    /// signed key; the other fields are redundant evidence and are enforced only when recorded.
    pub fn matches(&self, device: &DeviceEvidence) -> bool {
        self.via_port == device.via_port
            && self.descriptor_sha256 == device.descriptor_sha256
            && self.vendor_id == device.vendor_id
            && self.product_id == device.product_id
            && (self.serial.is_empty() || self.serial == device.serial)
    }
}

/// The signed allowlist body. The approver signs these exact bytes off the host; the media broker
/// verifies them against the pinned trust file and refuses every mount when the body is absent,
/// stale, for another policy, or for a port the trust file does not list.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceAllowlist {
    pub format: String,
    pub policy_id: String,
    pub issued_unix: u64,
    pub expires_unix: u64,
    pub entries: Vec<DeviceAllowlistEntry>,
}

impl DeviceAllowlist {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.format == ALLOWLIST_FORMAT,
            "unsupported device allowlist format"
        );
        anyhow::ensure!(
            bounded(&self.policy_id, MAX_FIELD_BYTES),
            "device allowlist policy id must be nonempty, trimmed, at most {MAX_FIELD_BYTES} bytes, and contain no control characters"
        );
        anyhow::ensure!(
            self.issued_unix > 0 && self.expires_unix > self.issued_unix,
            "invalid device allowlist validity window"
        );
        anyhow::ensure!(
            !self.entries.is_empty() && self.entries.len() <= MAX_ENTRIES,
            "device allowlist must list between 1 and {MAX_ENTRIES} entries"
        );
        for entry in &self.entries {
            entry.validate()?;
        }
        let mut keys = std::collections::HashSet::new();
        for entry in &self.entries {
            anyhow::ensure!(
                keys.insert((entry.via_port.as_str(), entry.descriptor_sha256.as_str())),
                "device allowlist contains a duplicate port and descriptor pair"
            );
        }
        Ok(())
    }

    pub fn active(&self, now: u64) -> anyhow::Result<()> {
        anyhow::ensure!(now >= self.issued_unix, "device allowlist is not valid yet");
        anyhow::ensure!(now < self.expires_unix, "device allowlist has expired");
        Ok(())
    }

    pub fn entry_for(&self, device: &DeviceEvidence) -> Option<&DeviceAllowlistEntry> {
        self.entries.iter().find(|entry| entry.matches(device))
    }
}

/// The pinned trust file. It pins the approver key, the policy id and the physical ports this
/// policy may approve. A signed entry for a port the trust file does not list is refused even
/// when its signature is valid, so a retired or foreign port cannot be reactivated by a bundle.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AllowlistTrustFile {
    pub policy_id: String,
    pub approver: String,
    pub public_key_pem: String,
    pub ports: Vec<String>,
}

impl AllowlistTrustFile {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            bounded(&self.policy_id, MAX_FIELD_BYTES),
            "device allowlist trust policy id must be nonempty, trimmed, at most {MAX_FIELD_BYTES} bytes, and contain no control characters"
        );
        anyhow::ensure!(
            bounded(&self.approver, MAX_FIELD_BYTES),
            "device allowlist trust approver must be nonempty, trimmed, at most {MAX_FIELD_BYTES} bytes, and contain no control characters"
        );
        anyhow::ensure!(
            !self.ports.is_empty() && self.ports.len() <= MAX_ENTRIES,
            "device allowlist trust must list between 1 and {MAX_ENTRIES} ports"
        );
        for port in &self.ports {
            anyhow::ensure!(
                valid_via_port(port) && !port.contains('.'),
                "device allowlist trust port must be a direct port, not one behind a hub"
            );
        }
        Ok(())
    }
}

/// The attached device values the broker read and the allowlist matched. The hash covers only
/// these self-reported descriptor values; it is a label that makes accidental substitution
/// visible, not proof of device identity.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct DeviceEvidence {
    pub via_port: String,
    pub vendor_id: String,
    pub product_id: String,
    pub serial: String,
    pub descriptor_sha256: String,
    pub block_device: String,
    pub filesystem: String,
}

impl DeviceEvidence {
    pub fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            valid_via_port(&self.via_port),
            "device evidence port must look like `bus-port[.port...]`"
        );
        anyhow::ensure!(
            is_lower_hex(&self.vendor_id, 4) && is_lower_hex(&self.product_id, 4),
            "device evidence vendor and product ids must be 4 lowercase hex characters"
        );
        anyhow::ensure!(
            bounded_optional(&self.serial, MAX_SERIAL_BYTES),
            "device evidence serial must be at most {MAX_SERIAL_BYTES} bytes without control characters"
        );
        anyhow::ensure!(
            is_lower_hex(&self.descriptor_sha256, DIGEST_HEX),
            "device evidence descriptor hash must be 64 lowercase hex characters"
        );
        anyhow::ensure!(
            !self.block_device.is_empty()
                && self.block_device.len() <= MAX_BLOCK_DEVICE_BYTES
                && self.block_device.starts_with('/')
                && !self.block_device.chars().any(char::is_control),
            "device evidence block device must be an absolute path without control characters"
        );
        anyhow::ensure!(
            bounded(&self.filesystem, MAX_FILESYSTEM_BYTES),
            "device evidence filesystem must be nonempty, trimmed, at most {MAX_FILESYSTEM_BYTES} bytes, and contain no control characters"
        );
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum GrantState {
    Requesting,
    Mounted,
    Released,
    Refused,
    Failed,
}

impl GrantState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Requesting => "requesting",
            Self::Mounted => "mounted",
            Self::Released => "released",
            Self::Refused => "refused",
            Self::Failed => "failed",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "requesting" => Self::Requesting,
            "mounted" => Self::Mounted,
            "released" => Self::Released,
            "refused" => Self::Refused,
            "failed" => Self::Failed,
            _ => return None,
        })
    }

    pub fn terminal(self) -> bool {
        matches!(self, Self::Released | Self::Refused | Self::Failed)
    }
}

/// One transient device grant as the broker returned it and the ledger stored it. The mount
/// window, exact options and device evidence are the receipt's intake section. A refused or
/// failed attempt keeps empty evidence: the ledger still records that the operator asked.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct DeviceGrant {
    pub id: String,
    pub job: i64,
    pub request_id: String,
    pub state: GrantState,
    pub detail: String,
    pub device: DeviceEvidence,
    pub mount_options: String,
    pub allowlist_policy_sha256: String,
    pub allowlist_sha256: String,
    pub started_unix: u64,
    pub ended_unix: Option<u64>,
}

impl DeviceGrant {
    /// A grant the broker actually mounted. The caller supplies the job and request it must bind
    /// so a stale or crossed broker answer is refused before anything is stored.
    pub fn validate_mounted(&self, job: i64, request_id: &str) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.state == GrantState::Mounted,
            "media broker did not return a mounted grant"
        );
        anyhow::ensure!(
            is_lower_hex(&self.id, GRANT_ID_HEX),
            "media grant id must be 64 lowercase hex characters"
        );
        anyhow::ensure!(self.job == job, "media grant is for another job");
        anyhow::ensure!(
            self.request_id == request_id,
            "media grant is bound to another request"
        );
        anyhow::ensure!(
            self.started_unix > 0 && self.ended_unix.is_none(),
            "media grant has an invalid mount window"
        );
        self.device.validate()?;
        anyhow::ensure!(
            self.mount_options == MOUNT_OPTIONS,
            "media grant mount options are not the required set"
        );
        anyhow::ensure!(
            is_lower_hex(&self.allowlist_policy_sha256, DIGEST_HEX)
                && is_lower_hex(&self.allowlist_sha256, DIGEST_HEX),
            "media grant allowlist digests are invalid"
        );
        anyhow::ensure!(
            bounded_optional(&self.detail, MAX_DETAIL_BYTES),
            "media grant detail is too long or contains control characters"
        );
        Ok(())
    }
}

/// What the broker loaded. A receipt or a status read can name the exact policy and signed body
/// that was in force without carrying the entries again.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AllowlistStatus {
    pub policy_id: String,
    pub approver: String,
    pub policy_sha256: String,
    pub allowlist_sha256: String,
    pub issued_unix: u64,
    pub expires_unix: u64,
    pub entries: usize,
    pub loaded_unix: u64,
}

/// The broker's descriptor hash. Each component is length-prefixed, so concatenation cannot make
/// two different descriptor sets hash alike. The result is stable across re-enumeration of the
/// same attached device.
pub fn descriptor_sha256(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DESCRIPTOR_FORMAT.as_bytes());
    for part in parts {
        hasher.update((part.len() as u64).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

pub fn bounded(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value == value.trim()
        && !value.chars().any(char::is_control)
}

pub fn bounded_optional(value: &str, max: usize) -> bool {
    value.len() <= max && value == value.trim() && !value.chars().any(char::is_control)
}

pub fn is_lower_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A Linux USB port identifier: a bus number, a dash, then one or more dot-separated port
/// numbers. A dot is meaningful: it says the device sits behind a hub, which the broker refuses
/// for intake.
pub fn valid_via_port(value: &str) -> bool {
    if value.is_empty() || value.len() > MAX_VIA_PORT_BYTES {
        return false;
    }
    let Some((bus, chain)) = value.split_once('-') else {
        return false;
    };
    if bus.is_empty() || !bus.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if chain.is_empty() {
        return false;
    }
    chain
        .split('.')
        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn evidence() -> DeviceEvidence {
        DeviceEvidence {
            via_port: "1-2".into(),
            vendor_id: "0781".into(),
            product_id: "5567".into(),
            serial: "0123456789".into(),
            descriptor_sha256: descriptor_sha256(&["0781", "5567", "0123456789", "00"]),
            block_device: "/dev/sda".into(),
            filesystem: "exfat".into(),
        }
    }

    fn allowlist() -> DeviceAllowlist {
        DeviceAllowlist {
            format: ALLOWLIST_FORMAT.into(),
            policy_id: "policy-1".into(),
            issued_unix: 1,
            expires_unix: 100,
            entries: vec![DeviceAllowlistEntry {
                via_port: "1-2".into(),
                descriptor_sha256: evidence().descriptor_sha256,
                vendor_id: "0781".into(),
                product_id: "5567".into(),
                serial: String::new(),
                label: "intake stick".into(),
            }],
        }
    }

    #[test]
    fn a_valid_allowlist_is_format_and_key_bound() {
        let list = allowlist();
        list.validate().expect("valid allowlist");
        list.active(50).expect("inside the window");
        assert!(list.active(0).is_err(), "future allowlist accepted");
        assert!(list.active(100).is_err(), "expired allowlist accepted");
        assert!(list.entry_for(&evidence()).is_some());
        let mut other = evidence();
        other.via_port = "1-3".into();
        assert!(list.entry_for(&other).is_none());
        let mut changed = evidence();
        changed.descriptor_sha256 = "0".repeat(64);
        assert!(list.entry_for(&changed).is_none());
        let mut changed = evidence();
        changed.serial = "other".into();
        assert!(
            list.entry_for(&changed).is_some(),
            "an empty entry serial is a wildcard"
        );
        let mut bound = allowlist();
        bound.entries[0].serial = "0123456789".into();
        assert!(bound.entry_for(&evidence()).is_some());
        let mut foreign = evidence();
        foreign.serial = "other".into();
        assert!(bound.entry_for(&foreign).is_none());
    }

    #[test]
    fn duplicate_entries_and_bad_fields_are_refused() {
        let mut list = allowlist();
        list.entries.push(list.entries[0].clone());
        assert!(list.validate().is_err(), "duplicate entry accepted");
        for broken in [
            DeviceAllowlist {
                format: "portstamp-device-allowlist/2".into(),
                ..allowlist()
            },
            DeviceAllowlist {
                policy_id: String::new(),
                ..allowlist()
            },
            DeviceAllowlist {
                issued_unix: 0,
                ..allowlist()
            },
            DeviceAllowlist {
                expires_unix: 1,
                ..allowlist()
            },
            DeviceAllowlist {
                entries: Vec::new(),
                ..allowlist()
            },
        ] {
            assert!(broken.validate().is_err());
        }
        let mut entry = allowlist();
        entry.entries[0].via_port = "1-2.3".into();
        entry
            .validate()
            .expect("a hub path is still a well formed port");
        entry.entries[0].via_port = "1-2/3".into();
        assert!(entry.validate().is_err());
        entry.entries[0].via_port = "1-2".into();
        entry.entries[0].descriptor_sha256 = "A".repeat(64);
        assert!(entry.validate().is_err());
    }

    #[test]
    fn trust_file_requires_ports_and_an_approver() {
        let trust = AllowlistTrustFile {
            policy_id: "policy-1".into(),
            approver: "approver".into(),
            public_key_pem: "-----BEGIN PUBLIC KEY-----".into(),
            ports: vec!["1-2".into()],
        };
        trust.validate().expect("valid trust");
        for broken in [
            AllowlistTrustFile {
                ports: Vec::new(),
                ..trust.clone()
            },
            AllowlistTrustFile {
                ports: vec!["1-2.3".into()],
                ..trust.clone()
            },
            AllowlistTrustFile {
                ports: vec!["not-a-port".into()],
                ..trust.clone()
            },
            AllowlistTrustFile {
                policy_id: String::new(),
                ..trust.clone()
            },
        ] {
            assert!(broken.validate().is_err());
        }
    }

    #[test]
    fn descriptor_hash_is_component_bound_and_stable() {
        let first = descriptor_sha256(&["0781", "5567", "serial", "00"]);
        assert_eq!(first.len(), 64);
        assert_eq!(first, descriptor_sha256(&["0781", "5567", "serial", "00"]));
        assert_ne!(first, descriptor_sha256(&["0781", "5567", "serial0", "0"]));
        assert_ne!(first, descriptor_sha256(&["0781", "5567", "serial", "01"]));
    }

    #[test]
    fn mounted_grants_bind_their_job_and_request() {
        let grant = DeviceGrant {
            id: "a".repeat(64),
            job: 2,
            request_id: "req".into(),
            state: GrantState::Mounted,
            detail: "mounted".into(),
            device: evidence(),
            mount_options: MOUNT_OPTIONS.into(),
            allowlist_policy_sha256: "b".repeat(64),
            allowlist_sha256: "c".repeat(64),
            started_unix: 10,
            ended_unix: None,
        };
        grant.validate_mounted(2, "req").expect("valid grant");
        assert!(grant.validate_mounted(3, "req").is_err());
        assert!(grant.validate_mounted(2, "other").is_err());
        assert!(grant.validate_mounted(2, "req").is_ok());
        let mut released = grant.clone();
        released.state = GrantState::Released;
        released.ended_unix = Some(20);
        assert!(released.validate_mounted(2, "req").is_err());
    }

    #[test]
    fn grant_states_round_trip_and_only_terminal_states_are_terminal() {
        for state in [
            GrantState::Requesting,
            GrantState::Mounted,
            GrantState::Released,
            GrantState::Refused,
            GrantState::Failed,
        ] {
            assert_eq!(GrantState::parse(state.as_str()), Some(state));
        }
        assert!(GrantState::Released.terminal());
        assert!(GrantState::Refused.terminal());
        assert!(GrantState::Failed.terminal());
        assert!(!GrantState::Mounted.terminal());
        assert_eq!(GrantState::parse("unknown"), None);
    }
}
