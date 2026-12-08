//! USBGuard authorization for the one selected device.
//!
//! The broker is the only account the USBGuard daemon admits over IPC. It uses the fixed CLI
//! binary to find the kernel-assigned device id by physical port, authorize exactly that device
//! for the life of a grant, and block it again on release. The baseline policy in the image keeps
//! HID devices usable and blocks storage; authorization is per attachment and is never written
//! into the persistent rule file.

use anyhow::{Context, Result, bail, ensure};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use portstamp::device_allowlist::MAX_DETAIL_BYTES;

pub trait Guard {
    /// The USBGuard id of the device attached at `via_port`. Exactly one device may match.
    fn find(&self, via_port: &str) -> Result<String>;
    fn allow(&self, id: &str) -> Result<()>;
    fn block(&self, id: &str) -> Result<()>;
}

pub struct UsbGuardCli {
    executable: PathBuf,
}

impl UsbGuardCli {
    pub fn new(executable: &std::path::Path) -> Self {
        Self {
            executable: executable.to_owned(),
        }
    }

    fn run(&self, args: &[&str]) -> Result<String> {
        ensure!(
            self.executable.is_absolute(),
            "the USBGuard executable path must be absolute"
        );
        let output = Command::new(&self.executable)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env_clear()
            .output()
            .with_context(|| format!("running {}", self.executable.display()))?;
        if !output.status.success() {
            let message = String::from_utf8_lossy(&output.stderr);
            let message = message.trim();
            bail!(
                "USBGuard {} failed: {}",
                args.first().copied().unwrap_or("command"),
                clip(message)
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

impl Guard for UsbGuardCli {
    fn find(&self, via_port: &str) -> Result<String> {
        let listing = self.run(&["list-devices"])?;
        let mut found = Vec::new();
        for line in listing.lines() {
            let Some((id, rest)) = line.split_once(':') else {
                continue;
            };
            let id = id.trim();
            if id.is_empty() || !id.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if quoted(rest, "via-port") == Some(via_port) {
                found.push(id.to_owned());
            }
        }
        match found.as_slice() {
            [id] => Ok(id.clone()),
            [] => bail!("USBGuard does not list a device on port {via_port}"),
            _ => bail!("USBGuard lists more than one device on port {via_port}"),
        }
    }

    fn allow(&self, id: &str) -> Result<()> {
        ensure!(
            !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()),
            "invalid USBGuard device id"
        );
        self.run(&["allow-device", id]).map(|_| ())
    }

    fn block(&self, id: &str) -> Result<()> {
        ensure!(
            !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()),
            "invalid USBGuard device id"
        );
        self.run(&["block-device", id]).map(|_| ())
    }
}

/// The value of a USBGuard `name "value"` attribute in one listing line.
fn quoted<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    let marker = format!(" {name} \"");
    let start = line.find(&marker)? + marker.len();
    let rest = &line[start..];
    let end = rest.find('"')?;
    Some(&rest[..end])
}

fn clip(message: &str) -> String {
    let mut out = String::with_capacity(message.len().min(MAX_DETAIL_BYTES));
    for character in message.chars() {
        if out.len() >= MAX_DETAIL_BYTES {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn fake_usbguard(dir: &std::path::Path, listing: &str) -> PathBuf {
        let script = dir.join("usbguard");
        let log = dir.join("calls");
        let body = format!(
            "#!/usr/bin/bash\nset -eu\nprintf '%s\\n' \"$*\" >> {log}\ncase \"$1\" in\n  list-devices) cat <<'EOF'\n{listing}\nEOF\n  ;;\n  allow-device|block-device) exit 0 ;;\n  *) exit 2 ;;\nesac\n",
            log = log.display()
        );
        fs::write(&script, body).expect("fake usbguard");
        fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).expect("mode");
        script
    }

    #[test]
    fn a_device_is_found_by_port_and_authorization_calls_the_fixed_cli() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let listing = r#"4: allow id 1d6b:0002 serial "0000:00:14.0" name "xHCI Host Controller" hash "aa" parent-hash "bb" via-port "usb1" with-interface 09:00:00 with-connect-type ""
7: block id 0781:5567 serial "0123456789" name "Cruzer Blade" hash "cc" parent-hash "dd" via-port "1-2" with-interface 08:06:50 with-connect-type "hotplug""#;
        let script = fake_usbguard(dir.path(), listing);
        let guard = UsbGuardCli::new(&script);
        assert_eq!(guard.find("1-2").expect("find"), "7");
        assert!(guard.find("1-3").is_err());
        guard.allow("7").expect("allow");
        guard.block("7").expect("block");
        assert!(guard.allow("1-2").is_err());
        let calls = fs::read_to_string(dir.path().join("calls")).expect("calls");
        assert!(calls.contains("allow-device 7"), "{calls}");
        assert!(calls.contains("block-device 7"), "{calls}");
    }

    #[test]
    fn an_ambiguous_port_is_refused() {
        let dir = tempfile::tempdir().expect("fixture directory");
        let listing = "7: block id 0781:5567 serial \"a\" name \"a\" hash \"cc\" parent-hash \"dd\" via-port \"1-2\" with-interface 08:06:50 with-connect-type \"\"\n8: block id 0781:5567 serial \"b\" name \"b\" hash \"ee\" parent-hash \"ff\" via-port \"1-2\" with-interface 08:06:50 with-connect-type \"\"";
        let script = fake_usbguard(dir.path(), listing);
        let guard = UsbGuardCli::new(&script);
        let error = guard.find("1-2").expect_err("ambiguous port accepted");
        assert!(format!("{error:#}").contains("more than one"), "{error:#}");
    }
}
