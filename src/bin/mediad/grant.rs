//! Grant lifecycle: verify the signed allowlist, select the one attached device, authorize it in
//! USBGuard, mount it read-only, and unmount and re-block it on release.
//!
//! The broker is the only component that decides which device a grant covers. jobd supplies a job
//! and a durable grant id, never a path, a descriptor or a mount command. A grant is refused when
//! no signed allowlist is provisioned, when its window has expired, when the device is structurally
//! ineligible, or when more than one allowlisted device is attached.

use anyhow::{Context, Result, bail, ensure};
use std::collections::HashMap;
use std::path::{Path, PathBuf};

use portstamp::device_allowlist::{
    AllowlistStatus, DeviceGrant, GrantState, MAX_DETAIL_BYTES, MOUNT_OPTIONS, bounded,
    is_lower_hex,
};
use portstamp::mediad::DeviceView;

use crate::allowlist::{AllowlistTrust, SignedAllowlist};
use crate::device;
use crate::guard::Guard;
use crate::mount::LinuxMounts;
use crate::options::Config;

/// A blocked mass-storage device has no block node until USBGuard authorizes it. Five seconds is
/// the kernel and SCSI probe window on the appliance; the grant request's own timeout is longer.
const BLOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);
const BLOCK_POLL: std::time::Duration = std::time::Duration::from_millis(100);

pub trait Mounts {
    /// Mounts the block device read-only and returns the mount point and the filesystem name the
    /// superblock actually reports.
    fn mount(&self, device: &Path, grant: &str) -> Result<(PathBuf, &'static str)>;
    fn unmount(&self, target: &Path) -> Result<()>;
}

impl Mounts for LinuxMounts {
    fn mount(&self, device: &Path, grant: &str) -> Result<(PathBuf, &'static str)> {
        LinuxMounts::mount(self, device, grant)
    }

    fn unmount(&self, target: &Path) -> Result<()> {
        LinuxMounts::unmount(self, target)
    }
}

pub struct Broker<M: Mounts, G: Guard> {
    config: Config,
    trust: Option<AllowlistTrust>,
    allowlist: Option<SignedAllowlist>,
    mounts: M,
    guard: G,
    active: HashMap<String, ActiveGrant>,
}

struct ActiveGrant {
    record: DeviceGrant,
    mountpoint: PathBuf,
    usbguard_id: String,
}

impl<M: Mounts, G: Guard> Broker<M, G> {
    pub fn new(
        config: Config,
        trust: Option<AllowlistTrust>,
        allowlist: Option<SignedAllowlist>,
        mounts: M,
        guard: G,
    ) -> Self {
        Self {
            config,
            trust,
            allowlist,
            mounts,
            guard,
            active: HashMap::new(),
        }
    }

    /// The signed allowlist in force. A trust file without a signed body is still unprovisioned:
    /// the broker starts, lists devices and refuses every grant.
    pub fn status(&self) -> Option<AllowlistStatus> {
        let trust = self.trust.as_ref()?;
        let allowlist = self.allowlist.as_ref()?;
        Some(allowlist.status(&trust.policy_id, &trust.approver, &trust.policy_sha256))
    }

    pub fn devices(&self) -> Result<Vec<DeviceView>> {
        let devices = device::enumerate(&self.config.sysfs_root)?;
        let views = devices
            .iter()
            .map(|device| {
                let evidence = device.evidence("", &self.config.dev_root);
                let allowlisted = self
                    .allowlist
                    .as_ref()
                    .is_some_and(|allowlist| allowlist.allowlist.entry_for(&evidence).is_some());
                DeviceView {
                    via_port: device.via_port.clone(),
                    vendor_id: device.vendor_id.clone(),
                    product_id: device.product_id.clone(),
                    serial: device.serial.clone(),
                    descriptor_sha256: device.descriptor_sha256.clone(),
                    block_device: device
                        .block
                        .as_ref()
                        .map(|block| block.node(&self.config.dev_root).display().to_string()),
                    allowlisted,
                    rejected: device.rejected.clone(),
                }
            })
            .collect();
        Ok(views)
    }

    pub fn grant(&mut self, grant_id: &str, job: i64, request_id: &str) -> Result<DeviceGrant> {
        self.grant_at(grant_id, job, request_id, unix_now())
    }

    fn grant_at(
        &mut self,
        grant_id: &str,
        job: i64,
        request_id: &str,
        now: u64,
    ) -> Result<DeviceGrant> {
        ensure!(
            is_lower_hex(grant_id, 64),
            "media grant id must be 64 lowercase hex characters"
        );
        ensure!(job > 0, "media grant must name a job");
        ensure!(
            bounded(request_id, 128),
            "media grant must name the job's request id"
        );
        self.expire_at(now);
        ensure!(
            self.active.is_empty(),
            "a device grant is already active; release it before requesting another"
        );
        let allowlist = self
            .allowlist
            .as_ref()
            .context("no signed device allowlist is provisioned; every device grant is refused")?;
        allowlist.allowlist.active(now)?;
        let trust = self
            .trust
            .as_ref()
            .context("no device allowlist trust file is provisioned")?;

        let devices = device::enumerate(&self.config.sysfs_root)?;
        let mut matches = Vec::new();
        for device in &devices {
            if device.rejected.is_some() {
                continue;
            }
            let evidence = device.evidence("", &self.config.dev_root);
            if allowlist.allowlist.entry_for(&evidence).is_some() {
                matches.push(device.clone());
            }
        }
        let device = match matches.as_slice() {
            [device] => device.clone(),
            [] => bail!(
                "no allowlisted mass-storage device is attached ({})",
                attach_summary(&devices)
            ),
            _ => bail!(
                "more than one allowlisted mass-storage device is attached ({}); remove all but one",
                matches
                    .iter()
                    .map(|device| device.via_port.clone())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        };

        let usbguard_id = self.guard.find(&device.via_port)?;
        self.guard.allow(&usbguard_id)?;
        let block = match wait_for_block(&device.dir) {
            Ok(block) => block,
            Err(error) => {
                rollback(&self.guard, &usbguard_id);
                return Err(error).with_context(|| {
                    format!(
                        "USBGuard authorized device {usbguard_id} on port {}",
                        device.via_port
                    )
                });
            }
        };
        let node = block.node(&self.config.dev_root);
        let (mountpoint, filesystem) = match self.mounts.mount(&node, grant_id) {
            Ok(mounted) => mounted,
            Err(error) => {
                rollback(&self.guard, &usbguard_id);
                return Err(error);
            }
        };
        let mut device = device;
        device.block = Some(block);
        let evidence = device.evidence(filesystem, &self.config.dev_root);
        let record = DeviceGrant {
            id: grant_id.to_owned(),
            job,
            request_id: request_id.to_owned(),
            state: GrantState::Mounted,
            detail: clip(&format!(
                "mounted {} read-only from port {}",
                evidence.block_device, evidence.via_port
            )),
            device: evidence,
            mount_options: MOUNT_OPTIONS.to_owned(),
            allowlist_policy_sha256: trust.policy_sha256.clone(),
            allowlist_sha256: allowlist.allowlist_sha256.clone(),
            started_unix: now,
            ended_unix: None,
        };
        record.validate_mounted(job, request_id)?;
        self.active.insert(
            grant_id.to_owned(),
            ActiveGrant {
                record: record.clone(),
                mountpoint,
                usbguard_id,
            },
        );
        Ok(record)
    }

    /// Ends one grant. `None` means the broker no longer held it (an earlier release, expiry or
    /// broker restart), which the caller treats as an already-concluded release.
    pub fn release(&mut self, grant_id: &str) -> Result<Option<DeviceGrant>> {
        self.release_at(grant_id, unix_now())
    }

    fn release_at(&mut self, grant_id: &str, now: u64) -> Result<Option<DeviceGrant>> {
        self.expire_at(now);
        let Some(active) = self.active.remove(grant_id) else {
            return Ok(None);
        };
        if let Err(error) = self.mounts.unmount(&active.mountpoint) {
            self.active.insert(grant_id.to_owned(), active);
            return Err(error);
        }
        let mut record = active.record;
        let mut detail = format!("grant released; {} unmounted", record.device.block_device);
        if let Err(error) = self.guard.block(&active.usbguard_id) {
            detail.push_str(&format!(
                "; USBGuard re-block failed: {error:#}; revoke the attachment before unplugging"
            ));
        }
        record.state = GrantState::Released;
        record.ended_unix = Some(now);
        record.detail = clip(&detail);
        Ok(Some(record))
    }

    /// Unmounts grants older than the configured ceiling before answering a request.
    pub fn expire(&mut self) {
        self.expire_at(unix_now());
    }

    fn expire_at(&mut self, now: u64) {
        let ttl = self.config.grant_ttl.as_secs();
        let expired: Vec<String> = self
            .active
            .iter()
            .filter(|(_, grant)| now.saturating_sub(grant.record.started_unix) >= ttl)
            .map(|(id, _)| id.clone())
            .collect();
        for id in expired {
            let Some(active) = self.active.remove(&id) else {
                continue;
            };
            if let Err(error) = self.mounts.unmount(&active.mountpoint) {
                eprintln!("portstamp-mediad: expiring grant {id} did not unmount: {error:#}");
                self.active.insert(id, active);
                continue;
            }
            if let Err(error) = self.guard.block(&active.usbguard_id) {
                eprintln!(
                    "portstamp-mediad: expiring grant {id} could not re-block USBGuard device: {error:#}"
                );
            } else {
                eprintln!("portstamp-mediad: grant {id} expired and was released");
            }
        }
    }
}

fn wait_for_block(device_dir: &Path) -> Result<device::BlockDevice> {
    let until = std::time::Instant::now() + BLOCK_WAIT;
    loop {
        let mut blocks = device::blocks_for(device_dir);
        match blocks.len() {
            1 => return Ok(blocks.remove(0)),
            0 => {}
            _ => bail!("the device exposes more than one block device; refusing to choose"),
        }
        if std::time::Instant::now() >= until {
            bail!("no block device appeared for the authorized device");
        }
        std::thread::sleep(BLOCK_POLL);
    }
}

fn rollback(guard: &impl Guard, usbguard_id: &str) {
    if let Err(error) = guard.block(usbguard_id) {
        eprintln!(
            "portstamp-mediad: grant rollback could not re-block USBGuard device {usbguard_id}: {error:#}"
        );
    }
}

fn attach_summary(devices: &[device::Device]) -> String {
    if devices.is_empty() {
        return "no USB devices are attached".into();
    }
    let mut reasons: Vec<String> = devices
        .iter()
        .map(|device| {
            format!(
                "{}: {}",
                device.via_port,
                device
                    .rejected
                    .as_deref()
                    .unwrap_or("not in the signed allowlist")
            )
        })
        .collect();
    reasons.sort();
    clip(&reasons.join("; "))
}

fn clip(message: &str) -> String {
    let mut out = String::with_capacity(message.len().min(MAX_DETAIL_BYTES));
    for character in message.chars() {
        if out.len() + character.len_utf8() > MAX_DETAIL_BYTES {
            break;
        }
        out.push(if character.is_control() {
            '?'
        } else {
            character
        });
    }
    out
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |duration| duration.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::fs;
    use std::path::Path;

    use portstamp::device_allowlist::{
        ALLOWLIST_FORMAT, DeviceAllowlist, DeviceAllowlistEntry, DeviceEvidence, descriptor_sha256,
    };

    use crate::allowlist::SignedAllowlist;
    use crate::options::Config;

    struct FakeMounts {
        fail: bool,
        calls: RefCell<Vec<String>>,
    }

    impl Mounts for FakeMounts {
        fn mount(&self, device: &Path, grant: &str) -> Result<(PathBuf, &'static str)> {
            self.calls
                .borrow_mut()
                .push(format!("mount {} {grant}", device.display()));
            if self.fail {
                bail!("synthetic mount failure");
            }
            Ok((PathBuf::from(format!("/fixture/mnt/{grant}")), "exfat"))
        }

        fn unmount(&self, target: &Path) -> Result<()> {
            self.calls
                .borrow_mut()
                .push(format!("unmount {}", target.display()));
            Ok(())
        }
    }

    struct FakeGuard {
        calls: RefCell<Vec<String>>,
    }

    impl Guard for FakeGuard {
        fn find(&self, via_port: &str) -> Result<String> {
            self.calls.borrow_mut().push(format!("find {via_port}"));
            Ok("7".into())
        }

        fn allow(&self, id: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("allow {id}"));
            Ok(())
        }

        fn block(&self, id: &str) -> Result<()> {
            self.calls.borrow_mut().push(format!("block {id}"));
            Ok(())
        }
    }

    struct Fixture {
        root: tempfile::TempDir,
        config: Config,
        evidence: DeviceEvidence,
    }

    fn fixture() -> Fixture {
        let root = tempfile::tempdir().expect("fixture root");
        let sysfs = root.path().join("sys");
        let dev = root.path().join("dev");
        fs::create_dir_all(&dev).expect("dev root");
        let dir = sysfs.join("bus/usb/devices/1-2");
        fs::create_dir_all(&dir).expect("device directory");
        fs::write(dir.join("idVendor"), "0781\n").expect("vendor");
        fs::write(dir.join("idProduct"), "5567\n").expect("product");
        fs::write(dir.join("bDeviceClass"), "00").expect("class");
        fs::write(dir.join("bcdDevice"), "0100").expect("bcd");
        fs::write(dir.join("serial"), "0123456789").expect("serial");
        fs::write(dir.join("bNumInterfaces"), "1").expect("interfaces");
        let interface = dir.join("1-2:1.0");
        fs::create_dir_all(&interface).expect("interface");
        fs::write(interface.join("bInterfaceClass"), "08").expect("class");
        fs::write(interface.join("bInterfaceSubClass"), "06").expect("subclass");
        fs::write(interface.join("bInterfaceProtocol"), "50").expect("protocol");
        fs::create_dir_all(
            interface
                .join("host0")
                .join("target0:0:0")
                .join("0:0:0:0")
                .join("block/sda"),
        )
        .expect("block chain");
        fs::write(dev.join("sda"), b"fixture").expect("device node");
        let devices = device::enumerate(&sysfs).expect("enumerate");
        let evidence = devices[0].evidence("exfat", &dev);
        let config = Config {
            socket: root.path().join("mediad.sock"),
            client_uid: 1000,
            sysfs_root: sysfs,
            dev_root: dev,
            mount_root: root.path().join("mnt"),
            usbguard: "/usr/bin/usbguard".into(),
            allowlist_trust: None,
            allowlist: None,
            allowlist_signature: None,
            grant_ttl: std::time::Duration::from_secs(3600),
        };
        Fixture {
            root,
            config,
            evidence,
        }
    }

    fn signed(evidence: &DeviceEvidence, issued: u64, expires: u64) -> SignedAllowlist {
        SignedAllowlist {
            allowlist: DeviceAllowlist {
                format: ALLOWLIST_FORMAT.into(),
                policy_id: "policy-1".into(),
                issued_unix: issued,
                expires_unix: expires,
                entries: vec![DeviceAllowlistEntry {
                    via_port: evidence.via_port.clone(),
                    descriptor_sha256: evidence.descriptor_sha256.clone(),
                    vendor_id: evidence.vendor_id.clone(),
                    product_id: evidence.product_id.clone(),
                    serial: String::new(),
                    label: "fixture".into(),
                }],
            },
            allowlist_sha256: "c".repeat(64),
            loaded_unix: 1,
        }
    }

    fn trust(ports: &[&str]) -> AllowlistTrust {
        AllowlistTrust::from_parts(
            "policy-1".into(),
            "approver".into(),
            "b".repeat(64),
            ports.iter().map(|port| (*port).to_owned()).collect(),
        )
    }

    fn broker(
        fixture: &Fixture,
        signed: Option<SignedAllowlist>,
        fail_mount: bool,
    ) -> Broker<FakeMounts, FakeGuard> {
        Broker::new(
            fixture.config.clone(),
            Some(trust(&["1-2"])),
            signed,
            FakeMounts {
                fail: fail_mount,
                calls: RefCell::new(Vec::new()),
            },
            FakeGuard {
                calls: RefCell::new(Vec::new()),
            },
        )
    }

    #[test]
    fn a_matching_signed_entry_mounts_authorizes_and_releases_once() {
        let fixture = fixture();
        let mut broker = broker(&fixture, Some(signed(&fixture.evidence, 1, 100)), false);
        let id = "a".repeat(64);
        let grant = broker
            .grant_at(&id, 4, "req-1", 10)
            .expect("mounting the allowlisted fixture");
        assert_eq!(grant.state, GrantState::Mounted);
        assert_eq!(grant.device.block_device, fixture.evidence.block_device);
        assert_eq!(grant.device.filesystem, "exfat");
        assert_eq!(grant.mount_options, MOUNT_OPTIONS);
        assert!(broker.active.contains_key(&id));
        assert_eq!(
            broker.guard.calls.borrow().as_slice(),
            ["find 1-2".to_owned(), "allow 7".to_owned()]
        );
        assert_eq!(broker.mounts.calls.borrow().len(), 1);

        let released = broker
            .release_at(&id, 20)
            .expect("release")
            .expect("known grant");
        assert_eq!(released.state, GrantState::Released);
        assert_eq!(released.ended_unix, Some(20));
        assert!(broker.active.is_empty());
        assert!(
            broker
                .guard
                .calls
                .borrow()
                .iter()
                .any(|call| call == "block 7")
        );
        assert!(broker.release_at(&id, 21).expect("idempotent").is_none());
    }

    #[test]
    fn a_mount_failure_rolls_the_device_back_and_leaves_no_grant() {
        let fixture = fixture();
        let mut broker = broker(&fixture, Some(signed(&fixture.evidence, 1, 100)), true);
        let error = broker
            .grant_at(&"a".repeat(64), 4, "req-1", 10)
            .expect_err("failed mount accepted");
        assert!(
            format!("{error:#}").contains("synthetic mount failure"),
            "{error:#}"
        );
        assert!(broker.active.is_empty());
        assert!(
            broker
                .guard
                .calls
                .borrow()
                .iter()
                .any(|call| call == "block 7"),
            "{:?}",
            broker.guard.calls.borrow()
        );
    }

    #[test]
    fn no_allowlist_mismatched_port_or_expired_window_refuses_the_grant() {
        let fixture = fixture();
        let mut unprovisioned = broker(&fixture, None, false);
        assert!(
            unprovisioned
                .grant_at(&"a".repeat(64), 4, "req-1", 10)
                .is_err()
        );

        let mut foreign = signed(&fixture.evidence, 1, 100);
        foreign.allowlist.entries[0].via_port = "1-3".into();
        let mut foreign_broker = broker(&fixture, Some(foreign), false);
        assert!(
            foreign_broker
                .grant_at(&"a".repeat(64), 4, "req-1", 10)
                .is_err()
        );

        let mut expired = broker(&fixture, Some(signed(&fixture.evidence, 1, 5)), false);
        let error = expired
            .grant_at(&"a".repeat(64), 4, "req-1", 10)
            .expect_err("expired allowlist accepted");
        assert!(format!("{error:#}").contains("expired"), "{error:#}");
    }

    #[test]
    fn a_second_grant_is_refused_until_the_first_is_released() {
        let fixture = fixture();
        let mut broker = broker(&fixture, Some(signed(&fixture.evidence, 1, 100)), false);
        broker
            .grant_at(&"a".repeat(64), 4, "req-1", 10)
            .expect("first grant");
        let error = broker
            .grant_at(&"b".repeat(64), 4, "req-1", 11)
            .expect_err("second grant accepted");
        assert!(format!("{error:#}").contains("already active"), "{error:#}");
    }

    #[test]
    fn an_expired_grant_is_unmounted_and_reblocked() {
        let mut fixture = fixture();
        fixture.config.grant_ttl = std::time::Duration::from_secs(1);
        let mut broker = broker(&fixture, Some(signed(&fixture.evidence, 1, 100)), false);
        let id = "a".repeat(64);
        broker
            .grant_at(&id, 4, "req-1", 10)
            .expect("mounting the fixture");
        broker.expire_at(20);
        assert!(broker.active.is_empty());
        assert!(
            broker
                .mounts
                .calls
                .borrow()
                .iter()
                .any(|call| call.starts_with("unmount ")),
            "{:?}",
            broker.mounts.calls.borrow()
        );
        assert!(
            broker
                .guard
                .calls
                .borrow()
                .iter()
                .any(|call| call == "block 7"),
            "{:?}",
            broker.guard.calls.borrow()
        );
        assert!(broker.release_at(&id, 21).expect("idempotent").is_none());
    }

    #[test]
    fn the_descriptor_binds_the_allowlist_to_the_attached_device() {
        let fixture = fixture();
        let mut list = signed(&fixture.evidence, 1, 100);
        list.allowlist.entries[0].descriptor_sha256 = "d".repeat(64);
        let mut broker = broker(&fixture, Some(list), false);
        let error = broker
            .grant_at(&"a".repeat(64), 4, "req-1", 10)
            .expect_err("wrong descriptor accepted");
        assert!(format!("{error:#}").contains("no allowlisted"), "{error:#}");
        // The fixture's own hash is stable across re-enumeration.
        assert_eq!(
            descriptor_sha256(&["0781", "5567", "0100", "0123456789", "00", "08:06:50"]),
            fixture.evidence.descriptor_sha256
        );
        // Silence the unused root field warning while keeping the temporary tree alive.
        assert!(fixture.root.path().exists());
    }
}
