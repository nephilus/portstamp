//! Reading attached USB devices from sysfs and classifying what may be mounted.
//!
//! The broker never trusts a caller's device path. It enumerates the USB bus itself, derives the
//! block node from the device's sysfs ancestry and refuses hubs, devices behind a hub, composite
//! devices, network interfaces and anything that is not a single mass-storage interface. The
//! classification is repeated on every request; the allowlist is not consulted until a device has
//! already passed these structural checks.

use anyhow::{Context, Result, bail};
use std::path::{Path, PathBuf};

use portstamp::device_allowlist::{
    DeviceEvidence, MAX_SERIAL_BYTES, descriptor_sha256, valid_via_port,
};

/// A USB tree holds at most 127 devices; answer a bounded list rather than a runaway enumeration.
const MAX_DEVICES: usize = 128;
/// sysfs descent for the block child: interface -> host -> target -> LUN -> block. Eight levels
/// leaves room for vendor-specific nesting without following a filesystem-wide tree.
const BLOCK_DEPTH: usize = 8;
const BLOCK_BUDGET: usize = 4096;

#[derive(Clone, Debug)]
pub struct BlockDevice {
    pub name: String,
}

impl BlockDevice {
    pub fn node(&self, dev_root: &Path) -> PathBuf {
        dev_root.join(&self.name)
    }
}

#[derive(Clone, Debug)]
pub struct Device {
    /// The sysfs device directory; used to re-read the block child after authorization.
    pub dir: PathBuf,
    pub via_port: String,
    pub vendor_id: String,
    pub product_id: String,
    pub serial: String,
    pub descriptor_sha256: String,
    pub block: Option<BlockDevice>,
    /// The structural reason this device can never be mounted. `None` means it is a candidate
    /// for the signed allowlist; it still must match an entry.
    pub rejected: Option<String>,
}

impl Device {
    pub fn evidence(&self, filesystem: &str, dev_root: &Path) -> DeviceEvidence {
        DeviceEvidence {
            via_port: self.via_port.clone(),
            vendor_id: self.vendor_id.clone(),
            product_id: self.product_id.clone(),
            serial: self.serial.clone(),
            descriptor_sha256: self.descriptor_sha256.clone(),
            block_device: self.block.as_ref().map_or_else(String::new, |block| {
                block.node(dev_root).display().to_string()
            }),
            filesystem: filesystem.to_owned(),
        }
    }
}

/// Every USB device under `bus/usb/devices`, including rejected ones. The list is sorted by port
/// so two runs over the same tree answer in the same order.
pub fn enumerate(sysfs_root: &Path) -> Result<Vec<Device>> {
    let bus = sysfs_root.join("bus/usb/devices");
    let entries = std::fs::read_dir(&bus)
        .with_context(|| format!("reading USB devices from {}", bus.display()))?;
    let mut devices = Vec::new();
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        // Root hubs are `usbN`; interface directories contain a colon and are not devices.
        if name.starts_with("usb") || name.contains(':') || !valid_via_port(name) {
            continue;
        }
        let dir = entry.path();
        if !dir.is_dir() {
            continue;
        }
        let Some(vendor_id) = read_attr(&dir, "idVendor") else {
            continue;
        };
        let Some(product_id) = read_attr(&dir, "idProduct") else {
            continue;
        };
        let vendor_id = vendor_id.to_ascii_lowercase();
        let product_id = product_id.to_ascii_lowercase();
        if !portstamp::device_allowlist::is_lower_hex(&vendor_id, 4)
            || !portstamp::device_allowlist::is_lower_hex(&product_id, 4)
        {
            continue;
        }
        let serial = read_attr(&dir, "serial").unwrap_or_default();
        let device_class = read_attr(&dir, "bDeviceClass").unwrap_or_else(|| "00".into());
        let bcd_device = read_attr(&dir, "bcdDevice").unwrap_or_default();
        let interfaces = read_interfaces(&dir, name)?;
        let declared = read_attr(&dir, "bNumInterfaces")
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(interfaces.len() as u32);
        let blocks = blocks_for(&dir);
        let block = if blocks.len() == 1 {
            blocks.first().cloned()
        } else {
            None
        };
        let mut parts = vec![
            vendor_id.as_str(),
            product_id.as_str(),
            bcd_device.as_str(),
            serial.as_str(),
            device_class.as_str(),
        ];
        let triples: Vec<String> = interfaces
            .iter()
            .map(|(class, sub, protocol)| format!("{class}:{sub}:{protocol}"))
            .collect();
        parts.extend(triples.iter().map(String::as_str));
        let descriptor_sha256 = descriptor_sha256(&parts);
        let rejected = classify(
            name,
            &device_class,
            declared,
            &interfaces,
            &serial,
            MAX_SERIAL_BYTES,
            blocks.len(),
        );
        devices.push(Device {
            dir,
            via_port: name.to_owned(),
            vendor_id,
            product_id,
            serial,
            descriptor_sha256,
            block,
            rejected,
        });
    }
    devices.sort_by(|left, right| left.via_port.cmp(&right.via_port));
    if devices.len() > MAX_DEVICES {
        bail!("USB tree has more than {MAX_DEVICES} devices");
    }
    Ok(devices)
}

/// Re-reads the block children after USBGuard authorization. A blocked mass-storage device has no
/// block node until it is authorized, so this is polled by the grant path rather than cached.
pub fn blocks_for(device_dir: &Path) -> Vec<BlockDevice> {
    let mut budget = BLOCK_BUDGET;
    let mut blocks = Vec::new();
    collect_blocks(device_dir, 0, &mut budget, &mut blocks);
    blocks.sort_by(|left, right| left.name.cmp(&right.name));
    blocks.dedup_by(|left, right| left.name == right.name);
    blocks
}

fn collect_blocks(dir: &Path, depth: usize, budget: &mut usize, blocks: &mut Vec<BlockDevice>) {
    if depth > BLOCK_DEPTH || *budget == 0 {
        return;
    }
    *budget -= 1;
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    let mut children: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .filter(|path| path.is_dir())
        .collect();
    children.sort();
    if let Some(block) = children
        .iter()
        .find(|path| path.file_name().is_some_and(|name| name == "block"))
    {
        let Ok(names) = std::fs::read_dir(block) else {
            return;
        };
        for name in names.filter_map(|entry| entry.ok()) {
            if let Some(name) = name.file_name().to_str() {
                blocks.push(BlockDevice {
                    name: name.to_owned(),
                });
            }
        }
        // Continue across siblings: a multi-LUN device has one block directory per LUN, and
        // stopping at the first would hide the second block node from the refusal check.
    }
    for child in children {
        let name = child
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("");
        // Skip sysfs bookkeeping that never contains the SCSI chain, and the block directory
        // itself now that its names were collected.
        if name == "block"
            || matches!(
                name,
                "power" | "subsystem" | "attributes" | "ep_00" | "ep_81" | "ep_82" | "ep_83"
            )
        {
            continue;
        }
        collect_blocks(&child, depth + 1, budget, blocks);
    }
}

fn read_interfaces(dir: &Path, device: &str) -> Result<Vec<(String, String, String)>> {
    let mut interfaces = Vec::new();
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        if !name.starts_with(&format!("{device}:")) {
            continue;
        }
        let interface = entry.path();
        if !interface.is_dir() {
            continue;
        }
        let class = read_attr(&interface, "bInterfaceClass").unwrap_or_else(|| "00".into());
        let sub = read_attr(&interface, "bInterfaceSubClass").unwrap_or_else(|| "00".into());
        let protocol = read_attr(&interface, "bInterfaceProtocol").unwrap_or_else(|| "00".into());
        interfaces.push((
            class.to_ascii_lowercase(),
            sub.to_ascii_lowercase(),
            protocol.to_ascii_lowercase(),
        ));
    }
    interfaces.sort();
    Ok(interfaces)
}

fn classify(
    via_port: &str,
    device_class: &str,
    declared_interfaces: u32,
    interfaces: &[(String, String, String)],
    serial: &str,
    serial_limit: usize,
    block_count: usize,
) -> Option<String> {
    if !valid_via_port(via_port) {
        return Some("the port identifier is not a USB bus-port path".into());
    }
    // A dot means the device is behind another USB device, i.e. an external or internal hub.
    if via_port.contains('.') {
        return Some("the device is connected through a hub".into());
    }
    if device_class == "09" {
        return Some("the device is a hub".into());
    }
    if device_class == "02"
        || interfaces
            .iter()
            .any(|(class, _, _)| class == "02" || class == "0a")
    {
        return Some("the device exposes a network interface".into());
    }
    if interfaces.iter().any(|(class, _, _)| class == "09") {
        return Some("the device exposes a hub interface".into());
    }
    if declared_interfaces > 1 || interfaces.len() > 1 {
        return Some("the device is composite; intake accepts one mass-storage interface".into());
    }
    if interfaces.len() != 1 {
        return Some("the device is not a single mass-storage interface".into());
    }
    if interfaces[0].0 != "08" {
        return Some("the device is not a mass-storage interface".into());
    }
    if block_count > 1 {
        return Some("the device exposes more than one block device".into());
    }
    if serial.len() > serial_limit || serial.chars().any(char::is_control) {
        return Some("the device serial is too long or contains control characters".into());
    }
    None
}

fn read_attr(dir: &Path, name: &str) -> Option<String> {
    let value = std::fs::read_to_string(dir.join(name)).ok()?;
    Some(value.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::Path;

    fn attr(dir: &Path, name: &str, value: &str) {
        fs::create_dir_all(dir).expect("fixture directory");
        fs::write(dir.join(name), value).expect("fixture attribute");
    }

    fn device(sysfs: &Path, name: &str, class: &str, interfaces: &[(&str, &str, &str)]) -> PathBuf {
        let dir = sysfs.join("bus/usb/devices").join(name);
        attr(&dir, "idVendor", "0781\n");
        attr(&dir, "idProduct", "5567\n");
        attr(&dir, "bDeviceClass", class);
        attr(&dir, "bcdDevice", "0100");
        attr(&dir, "serial", "0123456789");
        for (index, (class, sub, protocol)) in interfaces.iter().enumerate() {
            let interface = dir.join(format!("{name}:1.{index}"));
            attr(&interface, "bInterfaceClass", class);
            attr(&interface, "bInterfaceSubClass", sub);
            attr(&interface, "bInterfaceProtocol", protocol);
        }
        attr(&dir, "bNumInterfaces", &interfaces.len().to_string());
        dir
    }

    #[test]
    fn a_direct_single_mass_storage_device_is_a_candidate() {
        let root = tempfile::tempdir().expect("fixture root");
        let sysfs = root.path();
        let dir = device(sysfs, "1-2", "00", &[("08", "06", "50")]);
        fs::create_dir_all(dir.join("1-2:1.0/host0/target0:0:0/0:0:0:0/block/sda"))
            .expect("block chain");
        let devices = enumerate(sysfs).expect("enumerating");
        assert_eq!(devices.len(), 1);
        let device = &devices[0];
        assert_eq!(device.via_port, "1-2");
        assert_eq!(device.vendor_id, "0781");
        assert_eq!(device.product_id, "5567");
        assert!(device.rejected.is_none(), "{:?}", device.rejected);
        let block = device.block.as_ref().expect("block device");
        assert_eq!(block.name, "sda");
        assert!(device.descriptor_sha256.len() == 64);
    }

    #[test]
    fn hubs_composites_network_and_hid_devices_are_rejected_with_reasons() {
        let root = tempfile::tempdir().expect("fixture root");
        let sysfs = root.path();
        device(sysfs, "1-2", "09", &[]);
        device(
            sysfs,
            "1-3",
            "00",
            &[("08", "06", "50"), ("03", "01", "01")],
        );
        device(sysfs, "1-4", "00", &[("02", "06", "00")]);
        device(sysfs, "1-5", "00", &[("03", "01", "01")]);
        device(sysfs, "1-6.1", "00", &[("08", "06", "50")]);
        let devices = enumerate(sysfs).expect("enumerating");
        let by_port = |port: &str| {
            devices
                .iter()
                .find(|device| device.via_port == port)
                .expect("fixture device")
        };
        assert!(
            by_port("1-2")
                .rejected
                .as_deref()
                .is_some_and(|reason| reason.contains("hub"))
        );
        assert!(
            by_port("1-3")
                .rejected
                .as_deref()
                .is_some_and(|reason| reason.contains("composite"))
        );
        assert!(
            by_port("1-4")
                .rejected
                .as_deref()
                .is_some_and(|reason| reason.contains("network"))
        );
        assert!(
            by_port("1-5")
                .rejected
                .as_deref()
                .is_some_and(|reason| reason.contains("mass-storage"))
        );
        assert!(
            by_port("1-6.1")
                .rejected
                .as_deref()
                .is_some_and(|reason| reason.contains("hub"))
        );
    }

    #[test]
    fn root_hubs_and_interface_directories_are_not_devices() {
        let root = tempfile::tempdir().expect("fixture root");
        let sysfs = root.path();
        attr(&sysfs.join("bus/usb/devices/usb1"), "idVendor", "1d6b");
        attr(
            &sysfs.join("bus/usb/devices/1-0:1.0"),
            "bInterfaceClass",
            "09",
        );
        assert!(enumerate(sysfs).expect("enumerating").is_empty());
    }

    #[test]
    fn a_device_with_two_block_children_is_rejected() {
        let root = tempfile::tempdir().expect("fixture root");
        let sysfs = root.path();
        let dir = device(sysfs, "1-2", "00", &[("08", "06", "50")]);
        for name in ["sda", "sdb"] {
            fs::create_dir_all(dir.join(format!("1-2:1.0/host0/target0:0:0/0:0:0:0/block/{name}")))
                .expect("block chain");
        }
        let devices = enumerate(sysfs).expect("enumerating");
        assert!(
            devices[0]
                .rejected
                .as_deref()
                .is_some_and(|reason| reason.contains("more than one block"))
        );
        assert!(devices[0].block.is_none());
    }

    #[test]
    fn a_block_child_is_found_below_the_interface() {
        let root = tempfile::tempdir().expect("fixture root");
        let sysfs = root.path();
        let dir = device(sysfs, "1-2", "00", &[("08", "06", "50")]);
        fs::create_dir_all(dir.join("1-2:1.0/host4/target4:0:0/4:0:0:0/block/sdb"))
            .expect("block chain");
        let blocks = blocks_for(&dir);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].name, "sdb");
    }
}
