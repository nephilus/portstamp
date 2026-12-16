use anyhow::{Context, Result, bail};
use std::os::fd::OwnedFd;
use std::path::Path;

use crate::fsutil;
use crate::options::Config;

/// Opaque selection tokens bind a listing identity to one intake root and one listed entry, and
/// the entry's device and inode are re-checked when the source is opened.
pub struct Intake {
    root_id: u64,
    entries: Vec<Entry>,
}

struct Entry {
    name: String,
    token: String,
    bytes: u64,
    dev: u64,
    ino: u64,
}

pub struct Selection {
    pub token: String,
    pub name: String,
    pub bytes: u64,
    pub dev: u64,
    pub ino: u64,
}

impl Intake {
    /// Lists the intake root, which must belong to `source_uid`: the operator in the
    /// two-account workflow, the daemon's own account otherwise.
    pub fn scan(root: &Path, source_uid: u32) -> Result<Self> {
        let dir: OwnedFd = super::source::open_intake_root(root)?;
        super::source::owner_is(&dir, source_uid)?;
        let (_, root_id) = fsutil::dev_ino(&dir)?;
        let mut entries = Vec::new();
        for name in fsutil::dir_entries(&dir)? {
            if name.starts_with('.') {
                continue;
            }
            let Ok(fd) = fsutil::open_at(&dir, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0) else {
                continue;
            };
            if !fsutil::is_regular(&fd).unwrap_or(false) {
                continue;
            }
            let (dev, ino) = fsutil::dev_ino(&fd)?;
            let bytes = fsutil::file_size(&fd)?;
            // The token is unguessable and bound to this listing; it never encodes a slot, so a
            // stale token cannot silently name a different file after the directory changes.
            let token = format!("{root_id:016x}-{}", fsutil::random_hex(16));
            entries.push(Entry {
                name,
                token,
                bytes,
                dev,
                ino,
            });
        }
        Ok(Self { root_id, entries })
    }

    pub fn page(&self, offset: u32) -> (Vec<super::protocol::IntakeEntry>, bool) {
        let start = (offset as usize).min(self.entries.len());
        let end = (start + super::protocol::PAGE_SIZE).min(self.entries.len());
        let out = self.entries[start..end]
            .iter()
            .map(|entry| super::protocol::IntakeEntry {
                token: entry.token.clone(),
                name: super::protocol::terminal_text(&entry.name),
                bytes: entry.bytes,
            })
            .collect();
        (out, end < self.entries.len())
    }

    fn lookup(&self, token: &str) -> Option<&Entry> {
        let (root, _) = token.split_once('-')?;
        if root != format!("{:016x}", self.root_id) {
            return None;
        }
        self.entries.iter().find(|e| e.token == token)
    }

    pub fn resolve(&self, tokens: &[String]) -> Result<Vec<Selection>> {
        if tokens.is_empty() {
            bail!("no files selected");
        }
        if tokens.len() > super::protocol::PAGE_SIZE {
            bail!("too many files selected");
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::with_capacity(tokens.len());
        for token in tokens {
            if !seen.insert(token) {
                bail!("duplicate selection");
            }
            let entry = self
                .lookup(token)
                .context("unknown selection token; refresh the intake")?;
            out.push(Selection {
                token: entry.token.clone(),
                name: entry.name.clone(),
                bytes: entry.bytes,
                dev: entry.dev,
                ino: entry.ino,
            });
        }
        Ok(out)
    }
}

/// Fixed headroom for the ledger, receipts and transient copies beyond the configured allowances.
const HEADROOM: u64 = 64 * 1024 * 1024;

/// Everything admission reserves beyond the originals themselves: the job-wide expansion
/// allowance, one chunk of scan scratch (an oversized leaf is chunked one chunk at a time into
/// scratch), and fixed headroom. The same reserve is reported to the TUI so its preview and the
/// daemon's admission check agree.
pub fn non_original_reserve(options: &Config) -> u64 {
    options
        .limits
        .bytes
        .saturating_add(options.chunk_size)
        .saturating_add(HEADROOM)
}

pub fn staging_reserve(options: &Config, selections: &[Selection]) -> u64 {
    let originals = selections
        .iter()
        .fold(0u64, |sum, s| sum.saturating_add(s.bytes));
    originals.saturating_add(non_original_reserve(options))
}

/// Capacity is measured on the filesystem that will hold the originals and the job tree, not on
/// the intake medium.
pub fn check_capacity(options: &Config, selections: &[Selection]) -> Result<()> {
    let free = fsutil::free_bytes(&options.state);
    let need = staging_reserve(options, selections);
    if free < need {
        bail!("insufficient staging capacity: {free} free, {need} required");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn selection(bytes: u64) -> Selection {
        Selection {
            token: "t".into(),
            name: "f".into(),
            bytes,
            dev: 1,
            ino: 1,
        }
    }

    fn config() -> Config {
        Config {
            socket: "/s".into(),
            intake: "/i".into(),
            state: "/st".into(),
            definitions: "/d".into(),
            definitions_managed: false,
            clamscan: "/c".into(),
            lib_dir: None,
            clamd: None,
            clamd_scan_limit: 1024,
            scan_limit: 1024,
            chunk_size: 512,
            chunk_overlap: 16,
            limits: crate::lib_contract::ExtractLimits {
                bytes: 4096,
                files: 8,
                depth: 2,
                path_bytes: 64,
            },
            definitions_max_age: std::time::Duration::from_secs(60),
            worker_timeout: std::time::Duration::from_secs(60),
            scan_workers: 2,
            extractor: "/e".into(),
            waiver_trust: None,
            release_trust: None,
            device_trust: None,
            mediad_socket: portstamp::mediad::DEFAULT_SOCKET.into(),
            uploader_socket: portstamp::uploader::DEFAULT_SOCKET.into(),
            uploader_uid: None,
            audit_health: None,
            audit_trust: None,
            st_uid: None,
            benchmark_timings: false,
            roles: None,
        }
    }

    #[test]
    fn listing_refuses_an_intake_root_owned_by_another_account() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = tempfile::tempdir().expect("intake root");
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))
            .expect("private intake");
        let owner = std::fs::metadata(root.path()).expect("metadata").uid();
        Intake::scan(root.path(), owner).expect("owning account lists the root");
        let other = if owner == 0 { 1 } else { 0 };
        let error = match Intake::scan(root.path(), other) {
            Ok(_) => panic!("foreign owner admitted"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("expected source owner"),
            "{error}"
        );
    }

    #[test]
    fn reserve_covers_expansion_one_chunk_and_headroom() {
        let config = config();
        assert_eq!(non_original_reserve(&config), 4096 + 512 + HEADROOM);
        assert_eq!(
            staging_reserve(&config, &[selection(100), selection(200)]),
            300 + 4096 + 512 + HEADROOM
        );
    }

    #[test]
    fn reserve_saturates_instead_of_wrapping() {
        let mut config = config();
        config.chunk_size = u64::MAX;
        assert_eq!(non_original_reserve(&config), u64::MAX);
        assert_eq!(
            staging_reserve(&config, &[selection(1), selection(u64::MAX)]),
            u64::MAX
        );
    }
}
