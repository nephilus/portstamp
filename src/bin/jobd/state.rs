use crate::lib_contract::ObjectKind;
use crate::protocol::{Coverage, Disposition, Processing};
use crate::scan::{ScanEvidence, Snapshot};

pub struct JobFile {
    pub seq: usize,
    pub token: String,
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
    pub dev: u64,
    pub ino: u64,
}

/// One inspected object: the original or one frozen derived file, with the engine evidence that
/// covers it. `evidence` is stored serialized, unchanged, so a receipt can reproduce exactly what
/// the engine reported.
#[derive(serde::Serialize)]
pub struct ObjectRecord {
    pub file_seq: usize,
    pub object_id: u32,
    pub ancestry: Vec<String>,
    pub relpath: String,
    pub kind: ObjectKind,
    pub bytes: u64,
    pub sha256: String,
    pub coverage: Coverage,
    pub detection: bool,
    pub detail: String,
    pub evidence: ScanEvidence,
}

/// The engine and configuration a job was inspected under, as captured once per job.
#[derive(serde::Serialize)]
pub struct ScanRecord {
    pub snapshot: Snapshot,
    pub effective: EffectiveConfig,
    pub decision: String,
    pub decided: u64,
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize)]
pub struct EffectiveConfig {
    pub max_file_bytes: u64,
    /// Absent in ledgers written before the cutoff and chunk size were separate: those rows
    /// chunked at `max_file_bytes`, so a missing value is read as that, never invented.
    #[serde(default)]
    pub chunk_bytes: Option<u64>,
    /// The cumulative bytes one chunked leaf may present to the engine: its chunks plus overlap.
    /// Absent in ledgers written before it was captured, and in jobs that never scanned: those
    /// rows carry no such setting, so a missing value is never invented.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_scan_budget_bytes: Option<u64>,
    pub chunk_overlap: u64,
    pub max_definitions_age_secs: u64,
    pub worker_timeout_secs: u64,
    /// Concurrent intact inspections this job was scheduled with. Absent in ledgers written
    /// before per-job scheduling existed: those jobs inspected one object at a time, so a
    /// missing value is read as 1, never invented.
    #[serde(default = "serial_workers")]
    pub scan_workers: u32,
    pub clamscan_flags: Vec<String>,
    /// The whole-file backend: `clamd` when the operator opted in, otherwise `clamscan`. Absent
    /// in jobs recorded before backends were captured: those inspected with `clamscan`.
    #[serde(default)]
    pub backend: Option<String>,
    /// The chunked-range backend: `clamd_chunked` for the job's chunk daemon, `clamscan_chunked`
    /// otherwise. Absent in jobs recorded before chunk backends were captured: those ranges were
    /// scanned by `clamscan`, which is what `clamscan_chunked` names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_backend: Option<String>,
    /// The cumulative CPU seconds each clamd daemon of this job was started under. Absent in
    /// ledgers written before it was captured, and in jobs that never scanned through clamd:
    /// those rows carry no such setting, so a missing value is never invented.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub clamd_cpu_budget_secs: Option<u64>,
    /// The address space one whole-file scanner process of this job was started under: the
    /// job's whole-file daemon when it scanned through clamd, otherwise each `clamscan` child.
    /// Absent in ledgers written before it was captured, and in jobs that never scanned: those
    /// rows carry no such setting, so a missing value is never invented.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whole_scan_address_space_bytes: Option<u64>,
    /// The address space the process answering chunked ranges was started under: the job's chunk
    /// daemon when it scanned through clamd, otherwise each chunk `clamscan` child. Absent under
    /// the same conditions as `whole_scan_address_space_bytes`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chunk_scan_address_space_bytes: Option<u64>,
    pub extraction: crate::lib_contract::ExtractLimits,
}

impl EffectiveConfig {
    pub fn capture(config: &crate::options::Config, snapshot: &Snapshot) -> Self {
        let (whole_scan_address_space_bytes, chunk_scan_address_space_bytes) =
            scan_address_spaces(config, snapshot);
        Self {
            max_file_bytes: config.scan_limit,
            chunk_bytes: Some(config.chunk_size),
            chunk_scan_budget_bytes: Some(crate::scan::chunk_scan_budget(config.chunk_size)),
            chunk_overlap: config.chunk_overlap,
            max_definitions_age_secs: config.definitions_max_age.as_secs(),
            worker_timeout_secs: config.worker_timeout.as_secs(),
            scan_workers: config.scan_workers,
            clamscan_flags: snapshot.settings.clone(),
            backend: Some(snapshot.backend().to_string()),
            chunk_backend: Some(crate::chunk_backend(snapshot).to_string()),
            clamd_cpu_budget_secs: (snapshot.backend() == crate::clamd::BACKEND)
                .then_some(crate::clamd::DAEMON_CPU_BUDGET_SECS),
            whole_scan_address_space_bytes: Some(whole_scan_address_space_bytes),
            chunk_scan_address_space_bytes: Some(chunk_scan_address_space_bytes),
            extraction: config.limits,
        }
    }
}

/// The address space each scanner process of this job is started under, from the snapshot's
/// backend: a clamd daemon answers every concurrent inspection of its backend at once, while
/// each `clamscan` child answers one. Chunked ranges are always scanned one at a time, so the
/// chunk backend's process holds one chunk budget whether it is a daemon or a child.
fn scan_address_spaces(config: &crate::options::Config, snapshot: &Snapshot) -> (u64, u64) {
    let whole = if snapshot.backend() == crate::clamd::BACKEND {
        crate::scan::scan_address_space_bytes(config.clamd_scan_limit, config.scan_workers)
    } else {
        crate::scan::scan_address_space_bytes(config.scan_limit, 1)
    };
    let chunk =
        crate::scan::scan_address_space_bytes(crate::scan::chunk_scan_budget(config.chunk_size), 1);
    (whole, chunk)
}

fn serial_workers() -> u32 {
    1
}

/// The terminal result of one attempt. `decision` is the freshness decision taken after the scan
/// finished, not a value recomputed later at export.
pub struct Outcome {
    pub processing: Processing,
    pub coverage: Coverage,
    pub disposition: Disposition,
    pub detail: String,
    pub snapshot: Snapshot,
    pub effective: EffectiveConfig,
    pub decision: String,
    pub reasons: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_config_without_scan_workers_reads_as_serial() {
        let old = r#"{
            "max_file_bytes": 1024,
            "chunk_bytes": 512,
            "chunk_overlap": 16,
            "max_definitions_age_secs": 60,
            "worker_timeout_secs": 30,
            "clamscan_flags": [],
            "extraction": {"bytes": 4096, "files": 8, "depth": 2, "path_bytes": 64}
        }"#;
        let effective: EffectiveConfig = serde_json::from_str(old).expect("old effective config");
        assert_eq!(effective.scan_workers, 1);
        assert_eq!(effective.max_file_bytes, 1024);
        assert!(effective.backend.is_none());
        assert!(effective.chunk_backend.is_none());
        assert!(effective.chunk_scan_budget_bytes.is_none());
        assert!(effective.clamd_cpu_budget_secs.is_none());
        assert!(effective.whole_scan_address_space_bytes.is_none());
        assert!(effective.chunk_scan_address_space_bytes.is_none());
        let rewritten = serde_json::to_value(&effective).expect("serializing old effective config");
        assert!(rewritten.get("chunk_scan_budget_bytes").is_none());
        assert!(rewritten.get("chunk_backend").is_none());
        assert!(rewritten.get("clamd_cpu_budget_secs").is_none());
        assert!(rewritten.get("whole_scan_address_space_bytes").is_none());
        assert!(rewritten.get("chunk_scan_address_space_bytes").is_none());
    }

    fn config(clamd: bool, scan_limit: u64, workers: u32) -> crate::options::Config {
        use clap::Parser;
        let mut args = vec![
            "portstamp-jobd",
            "--socket",
            "/run/jobd.sock",
            "--intake",
            "/intake",
            "--state",
            "/state",
            "--definitions",
            "/definitions",
            "--scan-limit",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect::<Vec<_>>();
        args.push(scan_limit.to_string());
        args.push("--scan-workers".into());
        args.push(workers.to_string());
        if clamd {
            args.push("--clamd".into());
            args.push("/usr/bin/clamd".into());
        } else {
            args.push("--scan-backend".into());
            args.push("clamscan".into());
        }
        crate::options::Options::parse_from(args)
            .validate()
            .expect("valid configuration")
    }

    fn snapshot(backend: Option<&str>) -> Snapshot {
        Snapshot {
            engine: String::new(),
            definitions: crate::scan::DefinitionSet {
                files: Vec::new(),
                digest: String::new(),
                bytes: 0,
                oldest_unix: 0,
                signed_unix: None,
            },
            captured_unix: 0,
            settings: Vec::new(),
            backend: backend.map(str::to_owned),
        }
    }

    #[test]
    fn captured_address_space_follows_the_backend_and_its_concurrency() {
        // A clamd job answers as many whole-file inspections at once as it has workers, each up
        // to the daemon's own limit; the chunk daemon answers one range at a time under the
        // chunk budget.
        let daemon = config(true, 1 << 20, 3);
        let effective = EffectiveConfig::capture(&daemon, &snapshot(Some(crate::clamd::BACKEND)));
        assert_eq!(
            effective.whole_scan_address_space_bytes,
            Some(crate::scan::scan_address_space_bytes(
                daemon.clamd_scan_limit,
                3
            ))
        );
        assert_eq!(
            effective.chunk_scan_address_space_bytes,
            Some(crate::scan::scan_address_space_bytes(
                crate::scan::chunk_scan_budget(daemon.chunk_size),
                1
            ))
        );

        // Each clamscan child answers one inspection, so the whole-file cap is the job's own
        // cutoff for one scan, never the worker count's worth.
        let children = config(false, 1 << 20, 3);
        let effective = EffectiveConfig::capture(&children, &snapshot(None));
        assert_eq!(
            effective.whole_scan_address_space_bytes,
            Some(crate::scan::scan_address_space_bytes(1 << 20, 1))
        );
        assert_eq!(
            effective.chunk_scan_address_space_bytes,
            Some(crate::scan::scan_address_space_bytes(
                crate::scan::chunk_scan_budget(children.chunk_size),
                1
            ))
        );
    }
}
