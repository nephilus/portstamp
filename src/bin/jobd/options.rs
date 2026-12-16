use anyhow::{Context, Result, bail};
use clap::{Parser, ValueEnum};
use std::path::PathBuf;
use std::time::Duration;

use crate::lib_contract::{DEFAULT_CHUNK_SIZE, DEFAULT_SCAN_LIMIT, ExtractLimits};

pub const DEFAULT_DEFINITIONS_MAX_AGE_SECS: u64 = portstamp::definitions::DEFAULT_MAX_AGE_SECS;
pub const DEFAULT_WORKER_TIMEOUT_SECS: u64 = 300;
/// Concurrent intact inspections per job. Each one holds at most one chunk of derived bytes and
/// one isolated scanner process, so this bounds the job's RAM and scratch use.
pub const DEFAULT_SCAN_WORKERS: u32 = 2;
pub const MAX_SCAN_WORKERS: u32 = 4;
/// Jobd's default job-wide expanded derived-byte allowance: 12 GiB for bulk deployments.
/// This is the jobd policy option default, not `ExtractLimits::default()`, whose 512 MiB value
/// remains the shared library fallback used by non-policy records.
pub const DEFAULT_EXPANDED_LIMIT: u64 = 12 * 1024 * 1024 * 1024;
const MAX_CHUNK_OVERLAP: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ScanBackend {
    Clamd,
    Clamscan,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum IntakeMode {
    /// Each first-level file under the intake root is one selectable original (the existing flow).
    Files,
    /// Each first-level subfolder is one selectable child job in a durable root run.
    RootFolders,
}

#[derive(Parser, Debug)]
#[command(
    name = "portstamp-jobd",
    version,
    about = "Portstamp local intake: report-only first slice with release authorization and OCI delivery evidence"
)]
pub struct Options {
    #[arg(long, value_name = "PATH")]
    pub socket: PathBuf,
    #[arg(long, value_name = "PATH")]
    pub intake: PathBuf,
    /// Intake shape: flat files, or first-level folders each becoming one child job in a root run.
    #[arg(long, value_enum, default_value = "files")]
    pub intake_mode: IntakeMode,
    #[arg(long, value_name = "PATH")]
    pub state: PathBuf,
    /// Use a directory of unmanaged definitions, for local development.
    #[arg(
        long,
        value_name = "PATH",
        required_unless_present = "definitions_store",
        conflicts_with = "definitions_store"
    )]
    pub definitions: Option<PathBuf>,
    /// Read the active generation from an offline definitions store.
    #[arg(long, value_name = "PATH")]
    pub definitions_store: Option<PathBuf>,
    /// Backend for scans. With clamd, the job runs a private whole-file daemon and a private
    /// chunk daemon; with clamscan, every inspection is a separate clamscan process.
    #[arg(long, value_enum, default_value = "clamd")]
    scan_backend: ScanBackend,
    /// Pinned clamscan binary, also used for engine checks and, in clamscan mode, chunk scans.
    #[arg(long, value_name = "PATH", default_value = "/usr/bin/clamscan")]
    pub clamscan: PathBuf,
    #[arg(long, value_name = "PATH")]
    pub lib_dir: Option<PathBuf>,
    /// Private job-scoped daemon binary for the clamd backend. Defaults to /usr/sbin/clamd.
    #[arg(long, value_name = "PATH")]
    pub clamd: Option<PathBuf>,
    /// Size limit the private clamd enforces, when it must be tighter than --scan-limit. Defaults
    /// to --scan-limit. It never loosens the job's whole-file cutoff.
    #[arg(long, value_name = "BYTES")]
    pub clamd_scan_limit: Option<u64>,
    /// Inclusive whole-file AV cutoff, up to 1.5 GB. Archive extraction has separate limits.
    #[arg(long, value_name = "BYTES", default_value_t = DEFAULT_SCAN_LIMIT)]
    pub scan_limit: u64,
    /// Chunk size for leaves above --scan-limit. Defaults to the smaller of 64 MiB and
    /// --scan-limit, so a reduced cutoff still chunks.
    #[arg(long, value_name = "BYTES")]
    pub chunk_size: Option<u64>,
    #[arg(long, value_name = "BYTES", default_value_t = 4096)]
    pub chunk_overlap: u64,
    /// Job-wide total extracted derived bytes across all archives in one job (default 12 GiB).
    /// Operator-overridable; raising it raises the job-boundary capacity reserve by the same
    /// amount.
    #[arg(long, value_name = "BYTES", default_value_t = DEFAULT_EXPANDED_LIMIT)]
    pub expanded_limit: u64,
    #[arg(long, value_name = "COUNT", default_value_t = ExtractLimits::default().files)]
    pub file_limit: u32,
    #[arg(long, value_name = "N", default_value_t = ExtractLimits::default().depth)]
    pub depth_limit: u32,
    #[arg(long, value_name = "N", default_value_t = DEFAULT_DEFINITIONS_MAX_AGE_SECS)]
    pub definitions_max_age_secs: u64,
    #[arg(long, value_name = "N", default_value_t = DEFAULT_WORKER_TIMEOUT_SECS)]
    pub worker_timeout_secs: u64,
    /// Concurrent intact inspections per job (1..=4). Oversized leaves are always chunked
    /// serially, one chunk at a time, whatever this is set to.
    #[arg(
        long,
        value_name = "N",
        default_value_t = DEFAULT_SCAN_WORKERS,
        value_parser = clap::value_parser!(u32).range(1..=MAX_SCAN_WORKERS as i64)
    )]
    pub scan_workers: u32,
    #[arg(long, value_name = "PATH")]
    pub extractor: Option<PathBuf>,
    /// Enable report-only waiver capture and import with an operator-provisioned trust file.
    ///
    /// Absolute path to a JSON object with policy_id, approver, public_key_pem (Ed25519),
    /// file_classes (array), and allow_limited_chunk_evidence (boolean).
    #[arg(long, value_name = "PATH")]
    pub waiver_trust: Option<PathBuf>,
    /// Enable release authorization records with a separate operator-provisioned trust file.
    ///
    /// Absolute path to a JSON object with policy_id, approver, public_key_pem (Ed25519), and
    /// the destinations the policy permits. With --operator-uid and --approver-uid, only the
    /// approver account may import a signed decision; in the single-account development mode the
    /// daemon account imports it, exactly as waiver decisions work. An accepted authorization
    /// issues a capability record; no content is delivered by this slice.
    #[arg(long, value_name = "PATH")]
    pub release_trust: Option<PathBuf>,
    /// The media broker's restricted socket. jobd asks it to mount the one attached, allowlisted
    /// device for an operator request. Without a reachable broker every USB mount request is
    /// refused; the rest of the intake path is unaffected.
    #[arg(long, value_name = "PATH", default_value = portstamp::mediad::DEFAULT_SOCKET)]
    pub mediad_socket: PathBuf,
    /// Enable the USB device allowlist request-and-approve flow with a pinned approver key.
    ///
    /// Absolute path to the same JSON trust file the media broker loads: policy_id, approver,
    /// public_key_pem (Ed25519) and the ports the policy permits. Capture and import are refused
    /// without it. Importing records evidence only; the broker verifies the provisioned signed
    /// allowlist itself before any mount.
    #[arg(long, value_name = "PATH")]
    pub device_trust: Option<PathBuf>,
    /// The release uploader's restricted socket. jobd hands one issued capability and the
    /// exact bound descriptors to this service; it never pushes content itself.
    #[arg(long, value_name = "PATH", default_value = portstamp::uploader::DEFAULT_SOCKET)]
    pub uploader_socket: PathBuf,
    /// Dedicated uploader account. Only this uid may verify capabilities in the two-account
    /// workflow. Delivery results return on the handoff connection.
    #[arg(long, value_name = "UID", requires = "release_trust")]
    pub uploader_uid: Option<u32>,
    /// Development benchmark: emit one JSON timing line per completed phase on stderr.
    #[arg(long)]
    pub benchmark_timings: bool,
    /// Operator account for the two-account workflow. This account owns the intake root;
    /// the daemon needs read access. Requires --approver-uid and --waiver-trust. The socket is
    /// then group-accessible (0660) instead of owner-only. Use a socket group separate from the
    /// intake permissions so the approver cannot read the intake directly.
    /// The socket directory must be setgid, owned by the daemon, with no group write or access
    /// for other users: `install -d -m 2750 -o <service> -g <socket-group> <socket-dir>`.
    #[arg(long, value_name = "UID", requires_all = ["approver_uid", "waiver_trust"])]
    pub operator_uid: Option<u32>,
    /// Approver account for the two-account workflow; it may only review the waiver queue and
    /// import signed decisions, never intake, start, cancel or export. Must be a different
    /// non-root account from --operator-uid and from the daemon's own account.
    #[arg(long, value_name = "UID", requires_all = ["operator_uid", "waiver_trust"])]
    pub approver_uid: Option<u32>,
    /// The host-published audit-health source. Absolute path to the JSON record written
    /// atomically by the audit publisher. Missing, stale, malformed, other-boot or critical
    /// records record a durable hold and stop staging, scanning and publication. The packaged
    /// launcher always passes this; omitting it is a visible development shape, but it never
    /// clears a hold recorded earlier.
    #[arg(long, value_name = "PATH")]
    pub audit_health: Option<PathBuf>,
    /// Pinned ST Ed25519 public key used only to verify audit-hold clearances. JSON object with
    /// exactly `st` and `public_key_pem`. Requires --audit-health.
    #[arg(long, value_name = "PATH", requires = "audit_health")]
    pub audit_trust: Option<PathBuf>,
    /// The dedicated ST account allowed to import a signed audit-hold clearance. Requires
    /// --audit-trust, and must be a different non-root account from the operator, approver,
    /// uploader and daemon. Without it, only the daemon account can import in the single-account
    /// development shape; either way the pinned signature is required.
    #[arg(long, value_name = "UID", requires = "audit_trust")]
    pub st_uid: Option<u32>,
}

#[derive(Clone)]
pub struct Config {
    pub socket: PathBuf,
    pub intake: PathBuf,
    pub intake_mode: IntakeMode,
    pub state: PathBuf,
    pub definitions: PathBuf,
    pub definitions_managed: bool,
    pub clamscan: PathBuf,
    pub lib_dir: Option<PathBuf>,
    pub clamd: Option<PathBuf>,
    /// The daemon's own MaxFileSize/MaxScanSize; never above `scan_limit`.
    pub clamd_scan_limit: u64,
    pub scan_limit: u64,
    pub chunk_size: u64,
    pub chunk_overlap: u64,
    pub limits: ExtractLimits,
    pub definitions_max_age: Duration,
    pub worker_timeout: Duration,
    pub scan_workers: u32,
    pub extractor: PathBuf,
    pub waiver_trust: Option<PathBuf>,
    pub release_trust: Option<PathBuf>,
    /// The pinned device-allowlist approver key for captured requests and imported decisions.
    pub device_trust: Option<PathBuf>,
    /// The media broker socket. It stays configured even when the broker is absent; a USB mount
    /// request then fails closed rather than the daemon refusing to start.
    pub mediad_socket: PathBuf,
    pub uploader_socket: PathBuf,
    /// The account allowed to act as the release uploader; never the operator or approver.
    pub uploader_uid: Option<u32>,
    /// The host-published audit-health source. `None` is the visible development shape; a
    /// durable hold recorded earlier still blocks work.
    pub audit_health: Option<PathBuf>,
    /// The pinned ST key for audit-hold clearances.
    pub audit_trust: Option<PathBuf>,
    /// The dedicated ST account allowed to import a clearance.
    pub st_uid: Option<u32>,
    pub benchmark_timings: bool,
    /// Present only when both `--operator-uid` and `--approver-uid` were given; otherwise the
    /// daemon keeps the single-account legacy behaviour.
    pub roles: Option<Roles>,
}

/// The distinct Linux accounts the two-account workflow binds to. Neither may be root or the
/// daemon's own account, and they may never be the same account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Roles {
    pub operator: u32,
    pub approver: u32,
}

impl Roles {
    fn validate(operator: u32, approver: u32, euid: u32) -> Result<Self> {
        if operator == 0 || approver == 0 {
            bail!("--operator-uid and --approver-uid must not be root");
        }
        if operator == euid || approver == euid {
            bail!("--operator-uid and --approver-uid must not be the daemon's own uid {euid}");
        }
        if operator == approver {
            bail!("--operator-uid and --approver-uid must be different accounts");
        }
        Ok(Self { operator, approver })
    }
}

impl Options {
    pub fn validate(self) -> Result<Config> {
        if self.scan_limit < 2 {
            bail!("--scan-limit must be at least 2 bytes");
        }
        if self.scan_limit > DEFAULT_SCAN_LIMIT {
            bail!("--scan-limit must not exceed {DEFAULT_SCAN_LIMIT} bytes");
        }
        let chunk_size = self
            .chunk_size
            .unwrap_or_else(|| DEFAULT_CHUNK_SIZE.min(self.scan_limit));
        if chunk_size < 2 {
            bail!("--chunk-size must be at least 2 bytes");
        }
        if chunk_size > self.scan_limit {
            bail!("--chunk-size must not exceed --scan-limit");
        }
        if self.chunk_overlap >= chunk_size {
            bail!("--chunk-overlap must be smaller than the chunk size");
        }
        if self.expanded_limit == 0 || self.file_limit == 0 || self.depth_limit == 0 {
            bail!("extraction limits must be positive");
        }
        if self.definitions_max_age_secs == 0 || self.worker_timeout_secs == 0 {
            bail!("timeouts must be positive");
        }
        if !(1..=MAX_SCAN_WORKERS).contains(&self.scan_workers) {
            bail!("--scan-workers must be between 1 and {MAX_SCAN_WORKERS}");
        }
        if self.chunk_overlap > MAX_CHUNK_OVERLAP {
            bail!("--chunk-overlap must not exceed {MAX_CHUNK_OVERLAP} bytes");
        }
        let clamd = match self.scan_backend {
            ScanBackend::Clamd => Some(self.clamd.unwrap_or_else(|| "/usr/sbin/clamd".into())),
            ScanBackend::Clamscan => {
                if self.clamd.is_some() || self.clamd_scan_limit.is_some() {
                    bail!("--clamd and --clamd-scan-limit require --scan-backend clamd");
                }
                None
            }
        };
        if let Some(clamd) = &clamd
            && !clamd.is_absolute()
        {
            bail!("--clamd must be an absolute path");
        }
        let clamd_scan_limit = self.clamd_scan_limit.unwrap_or(self.scan_limit);
        if clamd_scan_limit == 0 || clamd_scan_limit > self.scan_limit {
            bail!("--clamd-scan-limit must be between 1 and --scan-limit");
        }
        let (definitions, definitions_managed) = match (self.definitions, self.definitions_store) {
            (Some(path), None) => (path, false),
            (None, Some(path)) => (path, true),
            _ => bail!("choose exactly one of --definitions and --definitions-store"),
        };
        if !self.intake.is_absolute()
            || !self.state.is_absolute()
            || !self.socket.is_absolute()
            || !self.mediad_socket.is_absolute()
            || !self.uploader_socket.is_absolute()
            || !definitions.is_absolute()
        {
            bail!(
                "--intake, --state, --socket, --mediad-socket, --uploader-socket and the definitions path must be absolute"
            );
        }
        let extractor = match self.extractor {
            Some(path) => path,
            None => std::env::current_exe()
                .context("locating jobd executable")?
                .parent()
                .map(|dir| dir.join("portstamp-worker-extract"))
                .context("jobd executable has no parent directory")?,
        };
        if !extractor.is_absolute() {
            bail!("--extractor must be an absolute path");
        }
        let roles = match (self.operator_uid, self.approver_uid) {
            (Some(operator), Some(approver)) => Some(Roles::validate(
                operator,
                approver,
                // SAFETY: geteuid has no preconditions and cannot fail.
                unsafe { libc::geteuid() },
            )?),
            (None, None) => None,
            _ => bail!("--operator-uid and --approver-uid must be given together"),
        };
        if let Some(uploader) = self.uploader_uid {
            // SAFETY: geteuid has no preconditions and cannot fail.
            let euid = unsafe { libc::geteuid() };
            if uploader == 0 || uploader == euid {
                bail!("--uploader-uid must not be root or the daemon's own uid {euid}");
            }
            if let Some(roles) = roles
                && (uploader == roles.operator || uploader == roles.approver)
            {
                bail!("--uploader-uid must be a different account from the operator and approver");
            }
        }
        if let Some(path) = &self.audit_health
            && !path.is_absolute()
        {
            bail!("--audit-health must be an absolute path");
        }
        if let Some(path) = &self.audit_trust
            && !path.is_absolute()
        {
            bail!("--audit-trust must be an absolute path");
        }
        if let Some(path) = &self.device_trust
            && !path.is_absolute()
        {
            bail!("--device-trust must be an absolute path");
        }
        if let Some(st) = self.st_uid {
            if roles.is_none() {
                bail!(
                    "--st-uid requires the two-account workflow (--operator-uid and --approver-uid)"
                );
            }
            // SAFETY: geteuid has no preconditions and cannot fail.
            let euid = unsafe { libc::geteuid() };
            if st == 0 || st == euid {
                bail!("--st-uid must not be root or the daemon's own uid {euid}");
            }
            if let Some(roles) = roles
                && (st == roles.operator || st == roles.approver)
            {
                bail!("--st-uid must be a different account from the operator and approver");
            }
            if self.uploader_uid == Some(st) {
                bail!("--st-uid must be a different account from the uploader");
            }
        }
        Ok(Config {
            socket: self.socket,
            intake: self.intake,
            intake_mode: self.intake_mode,
            state: self.state,
            definitions,
            definitions_managed,
            clamscan: self.clamscan,
            lib_dir: self.lib_dir,
            clamd,
            clamd_scan_limit,
            scan_limit: self.scan_limit,
            chunk_size,
            chunk_overlap: self.chunk_overlap,
            limits: ExtractLimits {
                bytes: self.expanded_limit,
                files: self.file_limit,
                depth: self.depth_limit,
                path_bytes: ExtractLimits::default().path_bytes,
            },
            definitions_max_age: Duration::from_secs(self.definitions_max_age_secs),
            worker_timeout: Duration::from_secs(self.worker_timeout_secs),
            scan_workers: self.scan_workers,
            extractor,
            waiver_trust: self.waiver_trust,
            release_trust: self.release_trust,
            device_trust: self.device_trust,
            mediad_socket: self.mediad_socket,
            uploader_socket: self.uploader_socket,
            uploader_uid: self.uploader_uid,
            audit_health: self.audit_health,
            audit_trust: self.audit_trust,
            st_uid: self.st_uid,
            benchmark_timings: self.benchmark_timings,
            roles,
        })
    }
}

impl Config {
    /// The one account that must own the intake root: the operator in the two-account workflow,
    /// the daemon's own account otherwise. Listing and staging both verify it on the opened
    /// root descriptor.
    pub fn source_uid(&self) -> u32 {
        match self.roles {
            Some(roles) => roles.operator,
            // SAFETY: geteuid has no preconditions and cannot fail.
            None => unsafe { libc::geteuid() },
        }
    }

    pub fn scan_config(&self) -> crate::scan::ScanConfig {
        crate::scan::ScanConfig {
            clamscan: self.clamscan.clone(),
            definitions: self.definitions.clone(),
            lib_dir: self.lib_dir.clone(),
            max_file_bytes: self.scan_limit,
            chunk_bytes: self.chunk_size,
            chunk_overlap: self.chunk_overlap,
            max_definitions_age: self.definitions_max_age,
            timeout: self.worker_timeout,
            clamd: self.clamd.clone(),
            clamd_scan_limit: self.clamd_scan_limit,
            whole_file: None,
            chunks: None,
            scratch: None,
            state_root: self.state.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options() -> Options {
        Options {
            socket: "/s".into(),
            intake: "/i".into(),
            intake_mode: IntakeMode::Files,
            state: "/st".into(),
            definitions: Some("/d".into()),
            definitions_store: None,
            scan_backend: ScanBackend::Clamd,
            clamscan: "/c".into(),
            lib_dir: None,
            clamd: None,
            clamd_scan_limit: None,
            scan_limit: DEFAULT_SCAN_LIMIT,
            chunk_size: None,
            chunk_overlap: 4096,
            expanded_limit: 1 << 20,
            file_limit: 8,
            depth_limit: 2,
            definitions_max_age_secs: 60,
            worker_timeout_secs: 60,
            scan_workers: DEFAULT_SCAN_WORKERS,
            extractor: Some("/e".into()),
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
            operator_uid: None,
            approver_uid: None,
        }
    }

    #[test]
    fn default_chunk_size_is_capped_by_the_cutoff() {
        let config = options().validate().expect("valid options");
        assert_eq!(config.scan_limit, 1_500_000_000);
        assert_eq!(config.chunk_size, DEFAULT_CHUNK_SIZE);
        let reduced = Options {
            scan_limit: 65536,
            ..options()
        }
        .validate()
        .expect("reduced cutoff");
        assert_eq!(reduced.chunk_size, 65536);
    }

    #[test]
    fn whole_file_cutoff_cannot_exceed_the_configured_ceiling() {
        let result = Options {
            scan_limit: DEFAULT_SCAN_LIMIT + 1,
            ..options()
        }
        .validate();
        assert!(result.is_err(), "cutoff above the ceiling accepted");
    }

    #[test]
    fn chunk_size_must_fit_inside_the_cutoff() {
        let too_large = Options {
            scan_limit: 1 << 20,
            chunk_size: Some((1 << 20) + 1),
            ..options()
        }
        .validate();
        assert!(too_large.is_err(), "chunk larger than the cutoff accepted");
        let tiny = Options {
            chunk_size: Some(1),
            ..options()
        }
        .validate();
        assert!(tiny.is_err(), "one-byte chunk accepted");
    }

    #[test]
    fn scan_workers_default_to_two_and_stay_within_the_cap() {
        let config = options().validate().expect("valid options");
        assert_eq!(config.scan_workers, 2);
        for workers in 1..=MAX_SCAN_WORKERS {
            let config = Options {
                scan_workers: workers,
                ..options()
            }
            .validate()
            .expect("worker count inside the cap");
            assert_eq!(config.scan_workers, workers);
        }
        for workers in [0, MAX_SCAN_WORKERS + 1] {
            let result = Options {
                scan_workers: workers,
                ..options()
            }
            .validate();
            assert!(result.is_err(), "worker count {workers} accepted");
        }
    }

    fn parse_backend(extra: &[&str]) -> Result<Config> {
        let args = [
            "portstamp-jobd",
            "--socket",
            "/s",
            "--intake",
            "/i",
            "--state",
            "/st",
            "--definitions",
            "/d",
        ];
        Options::try_parse_from(args.into_iter().chain(extra.iter().copied()))?.validate()
    }

    #[test]
    fn clamd_is_the_default_and_accepts_a_binary_and_limit_override() {
        let config = parse_backend(&["--clamd-scan-limit", "65536"]).expect("default clamd");
        assert_eq!(config.clamd, Some("/usr/sbin/clamd".into()));
        assert_eq!(config.clamd_scan_limit, 65536);
        let config = parse_backend(&["--clamd", "/offline/clamd"]).expect("explicit path");
        assert_eq!(config.scan_config().clamd, Some("/offline/clamd".into()));
        assert!(parse_backend(&["--clamd", "relative/clamd"]).is_err());
    }

    #[test]
    fn explicit_clamscan_rejects_daemon_only_options() {
        let config = parse_backend(&["--scan-backend", "clamscan"]).expect("explicit clamscan");
        assert!(config.scan_config().clamd.is_none());
        for (flag, value) in [
            ("--clamd", "/offline/clamd"),
            ("--clamd-scan-limit", "65536"),
        ] {
            assert!(parse_backend(&["--scan-backend", "clamscan", flag, value]).is_err());
        }
    }

    #[test]
    fn role_pair_requires_both_accounts_and_the_trust_file() {
        assert!(parse_backend(&["--operator-uid", "2000"]).is_err());
        assert!(parse_backend(&["--approver-uid", "3000"]).is_err());
        assert!(
            parse_backend(&["--operator-uid", "2000", "--approver-uid", "3000"]).is_err(),
            "role pair accepted without a pinned trust file"
        );
        let config = parse_backend(&[
            "--operator-uid",
            "2000",
            "--approver-uid",
            "3000",
            "--waiver-trust",
            "/trust.json",
        ])
        .expect("complete role pair");
        assert_eq!(
            config.roles,
            Some(Roles {
                operator: 2000,
                approver: 3000
            })
        );
        assert!(parse_backend(&[]).expect("legacy").roles.is_none());
    }

    #[test]
    fn role_pair_rejects_root_the_service_account_and_one_account_twice() {
        let euid = unsafe { libc::geteuid() };
        let trust = ["--waiver-trust", "/trust.json"];
        let pair = |operator: u32, approver: u32| {
            let mut extra = vec![
                "--operator-uid".to_string(),
                operator.to_string(),
                "--approver-uid".to_string(),
                approver.to_string(),
            ];
            extra.extend(trust.iter().map(|s| s.to_string()));
            let args: Vec<&str> = extra.iter().map(String::as_str).collect();
            parse_backend(&args)
        };
        assert!(pair(0, 3000).is_err(), "root operator accepted");
        assert!(pair(2000, 0).is_err(), "root approver accepted");
        assert!(pair(2000, 2000).is_err(), "one account accepted twice");
        if euid != 0 && euid != 2000 {
            assert!(pair(euid, 3000).is_err(), "service account accepted");
        }
    }

    #[test]
    fn jobd_expanded_limit_defaults_to_twelve_gib_and_is_overridable() {
        let config = parse_backend(&[]).expect("default options");
        assert_eq!(DEFAULT_EXPANDED_LIMIT, 12 * 1024 * 1024 * 1024);
        assert_eq!(config.limits.bytes, DEFAULT_EXPANDED_LIMIT);
        assert_eq!(ExtractLimits::default().bytes, 512 * 1024 * 1024);
        assert_eq!(crate::intake::non_original_reserve(&config), 13_019_119_616);
        let overridden =
            parse_backend(&["--expanded-limit", "11000000000"]).expect("operator override");
        assert_eq!(overridden.limits.bytes, 11_000_000_000);
    }

    #[test]
    fn a_twelve_gigabyte_expansion_budget_is_accepted() {
        // The 10 GB benchmark extracts members above the old 256 MiB worker write cap; the
        // budget is the only per-file limit, so it must admit them.
        let config = Options {
            expanded_limit: 12 << 30,
            file_limit: 4096,
            ..options()
        }
        .validate()
        .expect("large expansion budget");
        assert_eq!(config.limits.bytes, 12 << 30);
        assert!(portstamp::manifest_limit(&config.limits) > 64 * 1024);
    }

    #[test]
    fn overlap_must_be_smaller_than_the_chunk_not_the_cutoff() {
        let config = Options {
            scan_limit: 1 << 20,
            chunk_size: Some(8192),
            chunk_overlap: 8192,
            ..options()
        }
        .validate();
        assert!(config.is_err(), "overlap equal to the chunk accepted");
        let config = Options {
            scan_limit: 1 << 20,
            chunk_size: Some(8192),
            chunk_overlap: 8191,
            ..options()
        }
        .validate()
        .expect("overlap below the chunk");
        assert_eq!(config.chunk_size, 8192);
    }

    #[test]
    fn st_uid_requires_the_two_account_workflow() {
        let mut options = options();
        options.audit_health = Some("/run/portstamp/audit/health.json".into());
        options.audit_trust = Some("/run/portstamp/audit-trust.json".into());
        options.st_uid = Some(5000);
        let error = options
            .validate()
            .err()
            .expect("single-account ST uid must be refused");
        assert!(format!("{error:#}").contains("two-account"), "{error:#}");
    }
}
