use anyhow::{Context, Result, bail};
use std::os::fd::OwnedFd;
use std::path::Path;

use crate::fsutil;
use crate::options::{Config, IntakeMode};

/// Opaque selection tokens bind a listing identity to one intake root and one listed entry, and
/// the entry's device and inode are re-checked when the source is opened.
pub struct Intake {
    root_id: u64,
    entries: Vec<Entry>,
    root_folders: bool,
}

struct Entry {
    name: String,
    token: String,
    bytes: u64,
    dev: u64,
    ino: u64,
    /// In root-folder mode each entry names one first-level folder and carries its regular files.
    files: Vec<SelectedFile>,
}

pub struct Selection {
    pub token: String,
    pub name: String,
    pub bytes: u64,
    pub dev: u64,
    pub ino: u64,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct SelectedFile {
    pub name: String,
    pub bytes: u64,
    pub dev: u64,
    pub ino: u64,
}

pub struct FolderSelection {
    pub name: String,
    pub bytes: u64,
    pub files: Vec<SelectedFile>,
}

/// One job-boundary capacity observation. The formula is the single admission rule for both
/// flat selection and root-run child boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Capacity {
    pub free: u64,
    pub original: u64,
    pub expanded_limit: u64,
    pub audit_reserve: u64,
    pub margin: u64,
    pub required: u64,
}

impl Capacity {
    /// The requirement is strict: free space equal to the requirement is not enough.
    pub fn admits(&self) -> bool {
        self.free > self.required
    }

    pub fn refusal(&self) -> String {
        format!(
            "insufficient staging capacity: {} free; free space must exceed {} required \
             (original {} + expanded_limit {} + audit_reserve {} + margin {})",
            self.free,
            self.required,
            self.original,
            self.expanded_limit,
            self.audit_reserve,
            self.margin
        )
    }
}

impl Intake {
    /// Lists the intake root, which must belong to `source_uid`: the operator in the
    /// two-account workflow, the daemon's own account otherwise.
    pub fn scan(root: &Path, source_uid: u32, mode: IntakeMode) -> Result<Self> {
        let dir: OwnedFd = super::source::open_intake_root(root)?;
        super::source::owner_is(&dir, source_uid)?;
        let (_, root_id) = fsutil::dev_ino(&dir)?;
        let mut entries = Vec::new();
        match mode {
            IntakeMode::Files => {
                for name in fsutil::dir_entries(&dir)? {
                    if name.starts_with('.') {
                        continue;
                    }
                    let Ok(fd) = fsutil::open_at(&dir, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0)
                    else {
                        continue;
                    };
                    if !fsutil::is_regular(&fd).unwrap_or(false) {
                        continue;
                    }
                    let (dev, ino) = fsutil::dev_ino(&fd)?;
                    let bytes = fsutil::file_size(&fd)?;
                    entries.push(Entry {
                        name,
                        token: token(root_id),
                        bytes,
                        dev,
                        ino,
                        files: Vec::new(),
                    });
                }
            }
            IntakeMode::RootFolders => {
                for name in fsutil::dir_entries(&dir)? {
                    if name.starts_with('.') {
                        continue;
                    }
                    let fd = fsutil::open_at(
                        &dir,
                        &name,
                        libc::O_RDONLY | libc::O_NONBLOCK | libc::O_DIRECTORY,
                        0,
                    )
                    .with_context(|| {
                        format!(
                            "root-folder intake refuses loose entry {name}; only first-level subfolders are allowed"
                        )
                    })?;
                    let (dev, ino) = fsutil::dev_ino(&fd)?;
                    let mut files = Vec::new();
                    collect_files(&fd, &name, &mut files)?;
                    if files.is_empty() {
                        bail!("child folder {name} contains no regular files");
                    }
                    let bytes = files
                        .iter()
                        .fold(0u64, |sum, file| sum.saturating_add(file.bytes));
                    entries.push(Entry {
                        name,
                        token: token(root_id),
                        bytes,
                        dev,
                        ino,
                        files,
                    });
                }
            }
        }
        Ok(Self {
            root_id,
            entries,
            root_folders: mode == IntakeMode::RootFolders,
        })
    }

    pub fn root_folders(&self) -> bool {
        self.root_folders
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
        if self.root_folders {
            bail!("this intake is in root-folder mode; select folders, not files");
        }
        let entries = self.resolve_entries(tokens)?;
        Ok(entries
            .iter()
            .map(|entry| Selection {
                token: entry.token.clone(),
                name: entry.name.clone(),
                bytes: entry.bytes,
                dev: entry.dev,
                ino: entry.ino,
            })
            .collect())
    }

    pub fn resolve_folders(&self, tokens: &[String]) -> Result<Vec<FolderSelection>> {
        if !self.root_folders {
            bail!("this intake is in flat-file mode; start --intake-mode root-folders");
        }
        let selected = self.resolve_entries(tokens)?;
        let chosen: std::collections::BTreeSet<&str> =
            selected.iter().map(|entry| entry.name.as_str()).collect();
        // Child order is the intake listing's sorted folder order, never token order.
        Ok(self
            .entries
            .iter()
            .filter(|entry| chosen.contains(entry.name.as_str()))
            .map(|entry| FolderSelection {
                name: entry.name.clone(),
                bytes: entry.bytes,
                files: entry.files.clone(),
            })
            .collect())
    }

    fn resolve_entries(&self, tokens: &[String]) -> Result<Vec<&Entry>> {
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
            out.push(entry);
        }
        Ok(out)
    }
}

fn token(root_id: u64) -> String {
    format!("{root_id:016x}-{}", fsutil::random_hex(16))
}

fn collect_files(dir: &OwnedFd, prefix: &str, out: &mut Vec<SelectedFile>) -> Result<()> {
    for name in fsutil::dir_entries(dir)? {
        if name.starts_with('.') {
            continue;
        }
        // Entries that cannot be opened without following links are ignored inside a child
        // folder, matching flat intake's refusal to adopt symlinks or special files.
        let Ok(fd) = fsutil::open_at(dir, &name, libc::O_RDONLY | libc::O_NONBLOCK, 0) else {
            continue;
        };
        let path = format!("{prefix}/{name}");
        if fsutil::is_directory(&fd)? {
            collect_files(&fd, &path, out)?;
        } else if fsutil::is_regular(&fd)? {
            let (dev, ino) = fsutil::dev_ino(&fd)?;
            out.push(SelectedFile {
                name: path,
                bytes: fsutil::file_size(&fd)?,
                dev,
                ino,
            });
        }
    }
    Ok(())
}

/// Fixed reserve for the ledger, receipts and transient copies beyond the configured allowances.
pub const AUDIT_RESERVE: u64 = 64 * 1024 * 1024;
/// The scan-scratch margin at a job boundary, in chunks of `chunk_size` (default one).
pub const SCAN_SCRATCH_MARGIN_CHUNKS: u64 = 1;

/// The formula's fixed audit reserve: the existing 64 MiB headroom, now named for the
/// job-boundary gate.
pub fn audit_reserve() -> u64 {
    AUDIT_RESERVE
}

/// One scan scratch chunk (chunk_size, default min(64 MiB, --scan-limit)).
pub fn margin(options: &Config) -> u64 {
    options
        .chunk_size
        .saturating_mul(SCAN_SCRATCH_MARGIN_CHUNKS)
}

/// Everything admission reserves beyond the originals themselves: the job-wide expansion
/// allowance, one chunk of scan scratch (an oversized leaf is chunked one chunk at a time into
/// scratch), and the fixed audit reserve. The same reserve is reported to the TUI so its preview
/// and the daemon's admission check agree.
pub fn non_original_reserve(options: &Config) -> u64 {
    options
        .limits
        .bytes
        .saturating_add(margin(options))
        .saturating_add(audit_reserve())
}

#[cfg(test)]
pub fn staging_reserve(options: &Config, selections: &[Selection]) -> u64 {
    let originals = selections
        .iter()
        .fold(0u64, |sum, s| sum.saturating_add(s.bytes));
    originals.saturating_add(non_original_reserve(options))
}

/// Capacity is measured on the filesystem that will hold the originals and the job tree, not on
/// the intake medium. Both flat selection and root-child boundaries use this one formula:
/// `free > original + expanded_limit + audit_reserve + margin`.
pub fn capacity(options: &Config, original_bytes: u64) -> Capacity {
    let expanded_limit = options.limits.bytes;
    let audit_reserve = audit_reserve();
    let margin = margin(options);
    let required = original_bytes.saturating_add(non_original_reserve(options));
    Capacity {
        free: fsutil::free_bytes(&options.state),
        original: original_bytes,
        expanded_limit,
        audit_reserve,
        margin,
        required,
    }
}

pub fn check_capacity(options: &Config, selections: &[Selection]) -> Result<()> {
    let originals = selections
        .iter()
        .fold(0u64, |sum, s| sum.saturating_add(s.bytes));
    let observed = capacity(options, originals);
    if !observed.admits() {
        bail!("{}", observed.refusal());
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
            intake_mode: IntakeMode::Files,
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
        Intake::scan(root.path(), owner, IntakeMode::Files).expect("owning account lists the root");
        let other = if owner == 0 { 1 } else { 0 };
        let error = match Intake::scan(root.path(), other, IntakeMode::Files) {
            Ok(_) => panic!("foreign owner admitted"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("expected source owner"),
            "{error}"
        );
    }

    #[test]
    fn reserve_covers_expansion_one_chunk_and_audit_reserve() {
        let config = config();
        assert_eq!(non_original_reserve(&config), 4096 + 512 + AUDIT_RESERVE);
        assert_eq!(
            staging_reserve(&config, &[selection(100), selection(200)]),
            300 + 4096 + 512 + AUDIT_RESERVE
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

    #[test]
    fn capacity_requires_free_space_to_exceed_the_formula() {
        let required = 100 + 4096 + AUDIT_RESERVE + 512;
        let admits = |free| Capacity {
            free,
            original: 100,
            expanded_limit: 4096,
            audit_reserve: AUDIT_RESERVE,
            margin: 512,
            required,
        };
        assert!(!admits(required).admits(), "equal free space is refused");
        assert!(!admits(required - 1).admits());
        assert!(admits(required + 1).admits());
    }

    #[test]
    fn root_intake_refuses_loose_files_and_collects_child_files() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let root = tempfile::tempdir().expect("intake root");
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let owner = std::fs::metadata(root.path()).unwrap().uid();
        std::fs::write(root.path().join("loose.txt"), b"loose").unwrap();
        let error = match Intake::scan(root.path(), owner, IntakeMode::RootFolders) {
            Ok(_) => panic!("loose root file admitted"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("loose entry loose.txt"),
            "{error}"
        );
        std::fs::remove_file(root.path().join("loose.txt")).unwrap();
        std::os::unix::fs::symlink("/", root.path().join("loose-link")).unwrap();
        let error = match Intake::scan(root.path(), owner, IntakeMode::RootFolders) {
            Ok(_) => panic!("loose root symlink admitted"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("loose entry loose-link"),
            "{error}"
        );
        std::fs::remove_file(root.path().join("loose-link")).unwrap();
        std::fs::create_dir(root.path().join("alpha")).unwrap();
        std::fs::create_dir(root.path().join("alpha/sub")).unwrap();
        std::fs::write(root.path().join("alpha/a.txt"), b"aaa").unwrap();
        std::fs::write(root.path().join("alpha/sub/b.txt"), b"bb").unwrap();
        std::os::unix::fs::symlink("a.txt", root.path().join("alpha/sub/link.txt")).unwrap();
        let intake = Intake::scan(root.path(), owner, IntakeMode::RootFolders).unwrap();
        let (page, _) = intake.page(0);
        assert_eq!(page.len(), 1);
        let folders = intake.resolve_folders(&[page[0].token.clone()]).unwrap();
        assert_eq!(folders[0].name, "alpha");
        assert_eq!(folders[0].bytes, 5);
        let names: Vec<&str> = folders[0].files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["alpha/a.txt", "alpha/sub/b.txt"]);
        std::fs::create_dir(root.path().join("empty")).unwrap();
        std::fs::write(root.path().join("empty/.hidden"), b"hidden").unwrap();
        let error = match Intake::scan(root.path(), owner, IntakeMode::RootFolders) {
            Ok(_) => panic!("empty root folder admitted"),
            Err(error) => error,
        };
        assert!(
            error
                .to_string()
                .contains("child folder empty contains no regular files"),
            "{error}"
        );
    }
}
