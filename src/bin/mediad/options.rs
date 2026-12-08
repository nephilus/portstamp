use anyhow::{Result, bail};
use clap::Parser;
use std::path::PathBuf;

/// The broker socket lives in its own runtime directory, owned by the broker account and
/// reachable by the jobd group. It is never inside the jobd socket directory: jobd may connect
/// here, the operator console may not be admitted.
pub const DEFAULT_SOCKET: &str = "/run/portstamp/mediad/mediad.sock";
pub const DEFAULT_SYSFS_ROOT: &str = "/sys";
pub const DEFAULT_DEV_ROOT: &str = "/dev";
pub const DEFAULT_MOUNT_ROOT: &str = "/run/portstamp/mediad/mnt";
pub const DEFAULT_USBGUARD: &str = "/usr/bin/usbguard";
/// One day is long enough that even a 300 GB intake is not cut off mid-transfer, while a grant
/// whose jobd disappeared still ends without a reboot. A terminal job releases its grant earlier;
/// the receipt records the actual window, not this ceiling.
pub const DEFAULT_GRANT_TTL_SECS: u64 = 86_400;

#[derive(Parser, Debug)]
#[command(
    name = "portstamp-mediad",
    version,
    about = "Portstamp media broker: verified USB device grants, read-only mounts"
)]
pub struct Options {
    /// Restricted Unix socket. Its directory must be owned by the broker account, setgid and
    /// inaccessible to other users, exactly like the jobd socket directory.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SOCKET)]
    pub socket: PathBuf,
    /// The only account the broker answers: jobd's numeric uid. Every request is checked against
    /// the kernel-reported peer uid (SO_PEERCRED).
    #[arg(long, value_name = "UID")]
    pub client_uid: u32,
    /// The sysfs tree to read. Defaults to the host's; tests point it at a fixture tree.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_SYSFS_ROOT)]
    pub sysfs_root: PathBuf,
    /// The device tree. Defaults to the host's; tests point it at fixture nodes.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_DEV_ROOT)]
    pub dev_root: PathBuf,
    /// Where transient mounts are created. It must be writable by the broker account only.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_MOUNT_ROOT)]
    pub mount_root: PathBuf,
    /// The USBGuard CLI the broker uses to authorize one selected device. Never supplied by the
    /// caller of a grant.
    #[arg(long, value_name = "PATH", default_value = DEFAULT_USBGUARD)]
    pub usbguard: PathBuf,
    /// Pinned allowlist trust file (policy id, approver, Ed25519 public key and ports). Without it
    /// the broker starts but every grant is refused.
    #[arg(long, value_name = "PATH")]
    pub allowlist_trust: Option<PathBuf>,
    /// Exact signed allowlist JSON bytes, as produced by the approver.
    #[arg(long, value_name = "PATH")]
    pub allowlist: Option<PathBuf>,
    /// Detached 64-byte Ed25519 signature over the allowlist bytes.
    #[arg(long, value_name = "PATH")]
    pub allowlist_signature: Option<PathBuf>,
    /// Maximum lifetime of one grant. A grant older than this is unmounted before the next
    /// request is answered, so a forgotten mount ends without operator action.
    #[arg(long, value_name = "SECS", default_value_t = DEFAULT_GRANT_TTL_SECS)]
    pub grant_ttl_secs: u64,
}

#[derive(Clone, Debug)]
pub struct Config {
    pub socket: PathBuf,
    pub client_uid: u32,
    pub sysfs_root: PathBuf,
    pub dev_root: PathBuf,
    pub mount_root: PathBuf,
    pub usbguard: PathBuf,
    pub allowlist_trust: Option<PathBuf>,
    pub allowlist: Option<PathBuf>,
    pub allowlist_signature: Option<PathBuf>,
    pub grant_ttl: std::time::Duration,
}

impl Options {
    pub fn validate(self) -> Result<Config> {
        for (name, path) in [
            ("--socket", &self.socket),
            ("--sysfs-root", &self.sysfs_root),
            ("--dev-root", &self.dev_root),
            ("--mount-root", &self.mount_root),
            ("--usbguard", &self.usbguard),
        ] {
            if !path.is_absolute() {
                bail!("{name} must be an absolute path");
            }
        }
        for (name, path) in [
            ("--allowlist-trust", &self.allowlist_trust),
            ("--allowlist", &self.allowlist),
            ("--allowlist-signature", &self.allowlist_signature),
        ] {
            if let Some(path) = path
                && !path.is_absolute()
            {
                bail!("{name} must be an absolute path");
            }
        }
        match (
            &self.allowlist_trust,
            &self.allowlist,
            &self.allowlist_signature,
        ) {
            (None, None, None) => {}
            (Some(_), Some(_), Some(_)) => {}
            _ => bail!(
                "--allowlist-trust, --allowlist and --allowlist-signature must be given together"
            ),
        }
        if self.grant_ttl_secs == 0 {
            bail!("--grant-ttl-secs must be positive");
        }
        Ok(Config {
            socket: self.socket,
            client_uid: self.client_uid,
            sysfs_root: self.sysfs_root,
            dev_root: self.dev_root,
            mount_root: self.mount_root,
            usbguard: self.usbguard,
            allowlist_trust: self.allowlist_trust,
            allowlist: self.allowlist,
            allowlist_signature: self.allowlist_signature,
            grant_ttl: std::time::Duration::from_secs(self.grant_ttl_secs),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> Options {
        Options {
            socket: DEFAULT_SOCKET.into(),
            client_uid: 1000,
            sysfs_root: "/sys".into(),
            dev_root: "/dev".into(),
            mount_root: "/run/mnt".into(),
            usbguard: "/usr/bin/usbguard".into(),
            allowlist_trust: None,
            allowlist: None,
            allowlist_signature: None,
            grant_ttl_secs: 60,
        }
    }

    #[test]
    fn the_allowlist_paths_are_all_or_nothing() {
        options().validate().expect("unprovisioned broker");
        let paths = (
            Some::<PathBuf>("/trust.json".into()),
            Some("/list.json".into()),
            Some("/list.sig".into()),
        );
        Options {
            allowlist_trust: paths.0.clone(),
            allowlist: paths.1.clone(),
            allowlist_signature: paths.2.clone(),
            ..options()
        }
        .validate()
        .expect("provisioned broker");
        assert!(
            Options {
                allowlist_trust: paths.0,
                ..options()
            }
            .validate()
            .is_err()
        );
        assert!(
            Options {
                allowlist_signature: paths.2,
                ..options()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn paths_are_absolute_and_the_ttl_is_positive() {
        assert!(
            Options {
                socket: "relative".into(),
                ..options()
            }
            .validate()
            .is_err()
        );
        assert!(
            Options {
                mount_root: "relative".into(),
                ..options()
            }
            .validate()
            .is_err()
        );
        assert!(
            Options {
                grant_ttl_secs: 0,
                ..options()
            }
            .validate()
            .is_err()
        );
    }
}
