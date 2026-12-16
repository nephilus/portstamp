use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::path::Path;

use crate::fsutil;
use crate::lib_contract::device_allowlist::{
    AllowlistDecision, DeviceAllowlistQueueEntry, DeviceAllowlistRecord, DeviceAllowlistRequest,
    DeviceEvidence, DeviceGrant, GrantState,
};
use crate::lib_contract::release::{
    DeliveryState, ImportedReleaseDecision, ReleaseDelivery, ReleaseQueueEntry, ReleaseRecord,
    ReleaseRequest, ReleaseState, ReleaseStatus,
};
use crate::lib_contract::waiver::{
    ImportedDecision, WaiverQueueEntry, WaiverRecord, WaiverRequest,
};
use crate::protocol::{Coverage, Disposition, JobSummary, Processing};
use crate::state::{JobFile, ObjectRecord, Outcome};

/// The one capability an authorization can issue. Its bearer value never leaves jobd except in
/// the handoff to the uploader; the ledger returns it only to that internal caller.
#[derive(Clone, Debug)]
pub struct RootRun {
    pub id: i64,
    pub peer_uid: u32,
}

#[derive(Clone, Debug)]
pub struct RootChild {
    pub seq: i64,
    pub folder: String,
    pub bytes: u64,
    pub files: String,
    pub job: Option<i64>,
    pub outcome: String,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct DerivedCleanup {
    pub job: i64,
    /// The root run id for a root child; None for a flat-intake job.
    pub run: Option<i64>,
    pub request_id: String,
    pub files: u64,
    pub bytes: u64,
    pub manifest_sha256: String,
    pub detail: String,
    pub deleted_unix: u64,
}

#[derive(Clone, Debug)]
pub struct DerivedCleanupFailure {
    pub job: i64,
    pub run: Option<i64>,
    pub request_id: String,
    pub detail: String,
    pub failed_unix: u64,
    pub attempts: u64,
}

pub(crate) struct CapabilityRecord {
    pub id: String,
    pub manifest_sha256: String,
    pub destination: String,
    pub expires_unix: u64,
}

/// One delivery attempt joined with the capability it consumes. `expires_unix` is the capability
/// window that must still cover every verification and the final completion.
pub(crate) struct DeliveryRecord {
    pub state: DeliveryState,
    pub expires_unix: u64,
    pub manifest_sha256: String,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS jobs (
    job INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id TEXT NOT NULL,
    peer_uid INTEGER NOT NULL,
    processing TEXT NOT NULL,
    coverage TEXT NOT NULL,
    disposition TEXT NOT NULL,
    detail TEXT NOT NULL,
    done INTEGER NOT NULL,
    total INTEGER NOT NULL,
    created INTEGER NOT NULL,
    updated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS job_files (
    job INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    token TEXT NOT NULL,
    name TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    dev INTEGER NOT NULL DEFAULT 0,
    ino INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (job, seq)
);
CREATE TABLE IF NOT EXISTS objects (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    job INTEGER NOT NULL,
    file_seq INTEGER NOT NULL,
    object_id INTEGER NOT NULL,
    ancestry TEXT NOT NULL,
    relpath TEXT NOT NULL,
    kind TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    coverage TEXT NOT NULL,
    detection INTEGER NOT NULL,
    detail TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS job_sources (
    job INTEGER NOT NULL,
    file_seq INTEGER NOT NULL,
    kind TEXT NOT NULL,
    objects TEXT NOT NULL,
    issues TEXT NOT NULL,
    PRIMARY KEY (job, file_seq)
);
CREATE TABLE IF NOT EXISTS job_scan (
    job INTEGER PRIMARY KEY,
    snapshot TEXT NOT NULL,
    effective TEXT NOT NULL,
    decision TEXT NOT NULL,
    decided INTEGER NOT NULL,
    reasons TEXT NOT NULL
);
";

/// Additive exception tables. They are created on every open, including an existing v3 ledger,
/// and own no part of the job schema: a v3 ledger stays v3 and its job rows are never rewritten.
/// Both tables are insert-only. A request is keyed by its ID, a decision by its request, so a
/// second decision for the same request is refused rather than replacing the first.
const WAIVER_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS waiver_requests (
    id TEXT PRIMARY KEY,
    job INTEGER NOT NULL REFERENCES jobs (job),
    request_sha256 TEXT NOT NULL,
    request_bytes TEXT NOT NULL,
    created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS waiver_requests_job ON waiver_requests (job, created DESC, id DESC);
CREATE TABLE IF NOT EXISTS waiver_decisions (
    request_id TEXT PRIMARY KEY REFERENCES waiver_requests (id),
    request_sha256 TEXT NOT NULL,
    decision_bytes TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    approver TEXT NOT NULL,
    key_sha256 TEXT NOT NULL,
    imported_by_uid INTEGER NOT NULL,
    imported_unix INTEGER NOT NULL
);
";

/// Additive release-authorization tables. Like the waiver tables, they are created on every
/// open, own no part of the job schema, and leave `user_version` at 3 so an older reader still
/// opens the file. Requests, decisions and capabilities are insert-only: a request ID names one
/// immutable claim set, a request has at most one signed decision, and a request has at most one
/// capability. The attempt row is the durable release intent and its verification state.
const RELEASE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS release_requests (
    id TEXT PRIMARY KEY,
    job INTEGER NOT NULL REFERENCES jobs (job),
    request_sha256 TEXT NOT NULL,
    request_bytes TEXT NOT NULL,
    created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS release_requests_job ON release_requests (job, created DESC, id DESC);
CREATE TABLE IF NOT EXISTS release_decisions (
    request_id TEXT PRIMARY KEY REFERENCES release_requests (id),
    request_sha256 TEXT NOT NULL,
    decision_bytes TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    approver TEXT NOT NULL,
    key_sha256 TEXT NOT NULL,
    imported_by_uid INTEGER NOT NULL,
    imported_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS release_attempts (
    request_id TEXT PRIMARY KEY REFERENCES release_requests (id),
    job INTEGER NOT NULL,
    state TEXT NOT NULL,
    detail TEXT NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    destination TEXT NOT NULL,
    started_unix INTEGER NOT NULL,
    updated_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS release_capabilities (
    id TEXT PRIMARY KEY,
    request_id TEXT NOT NULL UNIQUE REFERENCES release_requests (id),
    job INTEGER NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    destination TEXT NOT NULL,
    issued_unix INTEGER NOT NULL,
    expires_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS release_deliveries (
    request_id TEXT PRIMARY KEY REFERENCES release_requests (id),
    capability_id TEXT NOT NULL UNIQUE REFERENCES release_capabilities (id),
    job INTEGER NOT NULL,
    state TEXT NOT NULL,
    oci_manifest_digest TEXT,
    detail TEXT NOT NULL DEFAULT '',
    started_unix INTEGER NOT NULL,
    updated_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS release_preflights (
    nonce TEXT PRIMARY KEY,
    job INTEGER NOT NULL,
    profile TEXT NOT NULL,
    scheme TEXT NOT NULL,
    destination TEXT NOT NULL,
    verdict TEXT NOT NULL,
    detail TEXT NOT NULL,
    evidence TEXT NOT NULL,
    evidence_sha256 TEXT NOT NULL,
    uploader_uid INTEGER NOT NULL,
    observed_unix INTEGER NOT NULL,
    expires_unix INTEGER NOT NULL,
    request_id TEXT
);
";

/// Additive media-grant table. One row records the durable intent before the broker is called and
/// the exact device evidence, mount options and window the broker answered with. A partial unique
/// index keeps at most one open grant per job; a refused or failed attempt closes immediately so a
/// retry is a new row. The table owns no part of the job schema and never rewrites a job row.
const DEVICE_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS device_grants (
    id TEXT PRIMARY KEY,
    job INTEGER NOT NULL REFERENCES jobs (job),
    request_id TEXT NOT NULL,
    state TEXT NOT NULL,
    detail TEXT NOT NULL,
    via_port TEXT NOT NULL DEFAULT '',
    vendor_id TEXT NOT NULL DEFAULT '',
    product_id TEXT NOT NULL DEFAULT '',
    serial TEXT NOT NULL DEFAULT '',
    descriptor_sha256 TEXT NOT NULL DEFAULT '',
    block_device TEXT NOT NULL DEFAULT '',
    filesystem TEXT NOT NULL DEFAULT '',
    mount_options TEXT NOT NULL DEFAULT '',
    allowlist_policy_sha256 TEXT NOT NULL DEFAULT '',
    allowlist_sha256 TEXT NOT NULL DEFAULT '',
    started_unix INTEGER NOT NULL,
    ended_unix INTEGER
);
CREATE INDEX IF NOT EXISTS device_grants_job ON device_grants (job, started_unix DESC, id DESC);
CREATE UNIQUE INDEX IF NOT EXISTS device_grants_open ON device_grants (job) WHERE ended_unix IS NULL;
";

/// Additive device-allowlist request and decision tables. A request is keyed by its ID and
/// insert-only; a decision is keyed by its request, so a second decision for the same request is
/// refused rather than replacing the first. The exact signed body is stored beside its digest and
/// signature, because that body is the decision. Both tables own no part of the job schema.
const DEVICE_ALLOWLIST_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS device_allowlist_requests (
    id TEXT PRIMARY KEY,
    job INTEGER NOT NULL REFERENCES jobs (job),
    request_sha256 TEXT NOT NULL,
    request_bytes TEXT NOT NULL,
    created INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS device_allowlist_requests_job
    ON device_allowlist_requests (job, created DESC, id DESC);
CREATE TABLE IF NOT EXISTS device_allowlist_decisions (
    request_id TEXT PRIMARY KEY REFERENCES device_allowlist_requests (id),
    request_sha256 TEXT NOT NULL,
    allowlist_sha256 TEXT NOT NULL,
    allowlist_bytes TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    policy_id TEXT NOT NULL,
    approver TEXT NOT NULL,
    key_sha256 TEXT NOT NULL,
    entries INTEGER NOT NULL,
    issued_unix INTEGER NOT NULL,
    expires_unix INTEGER NOT NULL,
    imported_by_uid INTEGER NOT NULL,
    imported_unix INTEGER NOT NULL
);
";

/// Additive audit-hold tables. A hold is durable until an authenticated ST clearance row is
/// inserted; recovery alone never clears it. Holds and clearances are insert-only evidence. The
/// tables own no part of the job schema and leave `user_version` untouched.
const AUDIT_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS audit_holds (
    id TEXT PRIMARY KEY,
    boot_id TEXT NOT NULL,
    detected_unix INTEGER NOT NULL,
    reason TEXT NOT NULL,
    detail TEXT NOT NULL,
    job INTEGER,
    stage TEXT NOT NULL,
    evidence TEXT NOT NULL DEFAULT '{}',
    cleared_unix INTEGER,
    clearance_id TEXT,
    cleared_by_uid INTEGER
);
CREATE INDEX IF NOT EXISTS audit_holds_open ON audit_holds (cleared_unix, detected_unix DESC);
CREATE TABLE IF NOT EXISTS audit_clearances (
    id TEXT PRIMARY KEY,
    hold_id TEXT NOT NULL UNIQUE REFERENCES audit_holds (id),
    clearance_sha256 TEXT NOT NULL,
    clearance_bytes TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    st_name TEXT NOT NULL,
    key_sha256 TEXT NOT NULL,
    boot_id TEXT NOT NULL,
    recovery_last_record_unix INTEGER NOT NULL,
    recovery_checked_unix INTEGER NOT NULL,
    imported_by_uid INTEGER NOT NULL,
    imported_unix INTEGER NOT NULL
);
";

/// Additive root-run, child-sequence and derived-cleanup tables. A root run records the durable
/// child order and each child's terminal outcome; the expanded output tree of a delivered child
/// is deleted as a derived artifact with its hashes and ancestry retained in ledger and receipt.
const ROOT_SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS root_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    root TEXT NOT NULL,
    peer_uid INTEGER NOT NULL,
    status TEXT NOT NULL,
    created INTEGER NOT NULL,
    updated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS root_children (
    run INTEGER NOT NULL REFERENCES root_runs (id),
    seq INTEGER NOT NULL,
    folder TEXT NOT NULL,
    bytes INTEGER NOT NULL,
    files TEXT NOT NULL,
    job INTEGER,
    outcome TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    created INTEGER NOT NULL,
    updated INTEGER NOT NULL,
    PRIMARY KEY (run, seq)
);
CREATE INDEX IF NOT EXISTS root_children_job ON root_children (job);
CREATE TABLE IF NOT EXISTS derived_cleanups (
    job INTEGER PRIMARY KEY REFERENCES jobs (job),
    run INTEGER,
    request_id TEXT NOT NULL,
    files INTEGER NOT NULL,
    bytes INTEGER NOT NULL,
    manifest_sha256 TEXT NOT NULL,
    detail TEXT NOT NULL,
    deleted_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS derived_cleanup_obligations (
    job INTEGER PRIMARY KEY REFERENCES jobs (job),
    request_id TEXT NOT NULL,
    created_unix INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS derived_cleanup_failures (
    job INTEGER PRIMARY KEY REFERENCES jobs (job),
    run INTEGER,
    request_id TEXT NOT NULL,
    detail TEXT NOT NULL,
    failed_unix INTEGER NOT NULL,
    attempts INTEGER NOT NULL
);
";

const VERSION: i64 = 3;

pub struct Ledger {
    conn: Connection,
}

impl Ledger {
    pub fn open(path: &Path) -> Result<Self> {
        let mut conn =
            Connection::open(path).with_context(|| format!("opening ledger {}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        let version: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        match version {
            0 => {
                let tx = conn.transaction()?;
                tx.execute_batch(SCHEMA)?;
                tx.execute_batch(WAIVER_SCHEMA)?;
                tx.execute_batch(RELEASE_SCHEMA)?;
                tx.execute_batch(DEVICE_SCHEMA)?;
                tx.execute_batch(DEVICE_ALLOWLIST_SCHEMA)?;
                tx.execute_batch(AUDIT_SCHEMA)?;
                tx.execute_batch(ROOT_SCHEMA)?;
                tx.pragma_update(None, "user_version", VERSION)?;
                tx.commit()?;
            }
            VERSION => {
                // A v3 ledger predates exception capture and release authorization. The tables
                // are additive and the version is left alone, so an older reader still accepts
                // the file.
                let tx = conn.transaction()?;
                tx.execute_batch(WAIVER_SCHEMA)?;
                tx.execute_batch(RELEASE_SCHEMA)?;
                tx.execute_batch(DEVICE_SCHEMA)?;
                tx.execute_batch(DEVICE_ALLOWLIST_SCHEMA)?;
                tx.execute_batch(AUDIT_SCHEMA)?;
                tx.execute_batch(ROOT_SCHEMA)?;
                tx.commit()?;
            }
            _ => bail!("unsupported ledger schema version {version}"),
        }
        Ok(Self { conn })
    }

    pub fn create_job(
        &mut self,
        request_id: &str,
        peer_uid: u32,
        files: &[JobFile],
    ) -> Result<i64> {
        let now = fsutil::unix_now();
        let total = files.len() as u64;
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO jobs (request_id, peer_uid, processing, coverage, disposition, detail, done, total, created, updated)
             VALUES (?1, ?2, 'selected', 'unprocessed', 'held', 'selected; no inspection yet', 0, ?3, ?4, ?4)",
            params![request_id, peer_uid, total, now],
        )?;
        let job = tx.last_insert_rowid();
        for (seq, file) in files.iter().enumerate() {
            tx.execute(
                "INSERT INTO job_files (job, seq, token, name, bytes, sha256, dev, ino) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![job, seq as i64, file.token, file.name, file.bytes as i64, file.sha256, file.dev as i64, file.ino as i64],
            )?;
        }
        tx.execute(
            "UPDATE jobs SET processing = 'staging' WHERE job = ?1",
            params![job],
        )?;
        tx.commit()?;
        Ok(job)
    }

    /// Creates one root child's job and links it to the durable child row in one transaction, so
    /// a crash cannot leave an orphan job while the child still looks pending, or advance the run
    /// twice. `held` records a capacity-held child with its reason; otherwise the job starts in
    /// staging as the existing flat flow does.
    pub fn create_root_child_job(
        &mut self,
        run: i64,
        seq: i64,
        request_id: &str,
        peer_uid: u32,
        files: &[JobFile],
        held: Option<&str>,
    ) -> Result<i64> {
        let now = fsutil::unix_now();
        let total = files.len() as u64;
        let (processing, detail, outcome) = match held {
            Some(detail) => ("capacity_held", detail, "capacity_held"),
            None => ("staging", "selected; staging originals", "active"),
        };
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let linked = tx.execute(
            "UPDATE root_children SET outcome = 'taken', updated = ?3
             WHERE run = ?1 AND seq = ?2 AND job IS NULL AND outcome = 'pending'",
            params![run, seq, now],
        )?;
        ensure!(
            linked == 1,
            "root child {run}:{seq} is not pending; the run cannot start it"
        );
        tx.execute(
            "INSERT INTO jobs (request_id, peer_uid, processing, coverage, disposition, detail, done, total, created, updated)
             VALUES (?1, ?2, ?3, 'unprocessed', 'held', ?4, 0, ?5, ?6, ?6)",
            params![request_id, peer_uid, processing, detail, total, now],
        )?;
        let job = tx.last_insert_rowid();
        for (seq, file) in files.iter().enumerate() {
            tx.execute(
                "INSERT INTO job_files (job, seq, token, name, bytes, sha256, dev, ino) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                params![job, seq as i64, file.token, file.name, file.bytes as i64, file.sha256, file.dev as i64, file.ino as i64],
            )?;
        }
        let linked = tx.execute(
            "UPDATE root_children SET job = ?3, outcome = ?4, detail = ?5, updated = ?6
             WHERE run = ?1 AND seq = ?2 AND job IS NULL AND outcome = 'taken'",
            params![run, seq, job, outcome, detail, now],
        )?;
        ensure!(
            linked == 1,
            "root child {run}:{seq} could not be linked to job {job}"
        );
        tx.commit()?;
        Ok(job)
    }

    /// Moves one capacity-held root child to staging and its child row to active in one
    /// transaction. Both rows must still be in their held states, so a retry cannot start a
    /// different job or double-start the same child.
    pub fn retry_root_child_job(&mut self, run: i64, seq: i64, job: i64) -> Result<()> {
        let now = fsutil::unix_now();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let job_changed = tx.execute(
            "UPDATE jobs SET processing = 'staging', detail = 'staging after operator capacity retry', updated = ?2
             WHERE job = ?1 AND processing = 'capacity_held'",
            params![job, now],
        )?;
        ensure!(
            job_changed == 1,
            "job {job} is not held at a capacity boundary"
        );
        let child_changed = tx.execute(
            "UPDATE root_children SET outcome = 'active', detail = '', updated = ?4
             WHERE run = ?1 AND seq = ?2 AND job = ?3 AND outcome = 'capacity_held'",
            params![run, seq, job, now],
        )?;
        ensure!(
            child_changed == 1,
            "root child {run}:{seq} is not held for job {job}"
        );
        tx.commit()?;
        Ok(())
    }

    pub fn create_root_run(
        &mut self,
        root: &str,
        peer_uid: u32,
        children: &[(String, u64, String)],
    ) -> Result<i64> {
        let now = fsutil::unix_now();
        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO root_runs (root, peer_uid, status, created, updated) VALUES (?1, ?2, 'active', ?3, ?3)",
            params![root, peer_uid, now],
        )?;
        let run = tx.last_insert_rowid();
        for (seq, (folder, bytes, files)) in children.iter().enumerate() {
            tx.execute(
                "INSERT INTO root_children (run, seq, folder, bytes, files, job, outcome, detail, created, updated)
                 VALUES (?1, ?2, ?3, ?4, ?5, NULL, 'pending', '', ?6, ?6)",
                params![run, seq as i64, folder, *bytes as i64, files, now],
            )?;
        }
        tx.commit()?;
        Ok(run)
    }

    pub fn active_root_run(&self) -> Result<Option<RootRun>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, peer_uid FROM root_runs WHERE status = 'active' ORDER BY id DESC LIMIT 1",
                [],
                |row| {
                    Ok(RootRun {
                        id: row.get(0)?,
                        peer_uid: row.get(1)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn root_children(&self, run: i64) -> Result<Vec<RootChild>> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, folder, bytes, files, job, outcome FROM root_children WHERE run = ?1 ORDER BY seq",
        )?;
        let rows = stmt
            .query_map(params![run], |row| {
                Ok(RootChild {
                    seq: row.get(0)?,
                    folder: row.get(1)?,
                    bytes: row.get::<_, i64>(2)? as u64,
                    files: row.get(3)?,
                    job: row.get(4)?,
                    outcome: row.get(5)?,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn root_child(&self, run: i64, seq: i64) -> Result<Option<RootChild>> {
        Ok(self
            .conn
            .query_row(
                "SELECT seq, folder, bytes, files, job, outcome FROM root_children WHERE run = ?1 AND seq = ?2",
                params![run, seq],
                |row| {
                    Ok(RootChild {
                        seq: row.get(0)?,
                        folder: row.get(1)?,
                        bytes: row.get::<_, i64>(2)? as u64,
                        files: row.get(3)?,
                        job: row.get(4)?,
                        outcome: row.get(5)?,
                    })
                },
            )
            .optional()?)
    }

    pub fn root_run_for_job(&self, job: i64) -> Result<Option<(i64, i64)>> {
        Ok(self
            .conn
            .query_row(
                "SELECT run, seq FROM root_children WHERE job = ?1",
                params![job],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?)
    }

    pub fn update_root_child(
        &mut self,
        run: i64,
        seq: i64,
        job: Option<i64>,
        outcome: &str,
        detail: &str,
    ) -> Result<()> {
        self.conn.execute(
            "UPDATE root_children SET job = COALESCE(?3, job), outcome = ?4, detail = ?5, updated = ?6 WHERE run = ?1 AND seq = ?2",
            params![run, seq, job, outcome, detail, fsutil::unix_now()],
        )?;
        Ok(())
    }

    pub fn complete_root_run(&mut self, run: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE root_runs SET status = 'complete', updated = ?2 WHERE id = ?1",
            params![run, fsutil::unix_now()],
        )?;
        Ok(())
    }

    pub fn record_derived_cleanup(&mut self, cleanup: &DerivedCleanup) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO derived_cleanups
                 (job, run, request_id, files, bytes, manifest_sha256, detail, deleted_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                cleanup.job,
                cleanup.run,
                cleanup.request_id,
                cleanup.files as i64,
                cleanup.bytes as i64,
                cleanup.manifest_sha256,
                cleanup.detail,
                cleanup.deleted_unix as i64,
            ],
        )?;
        Ok(())
    }

    /// Delivered flat jobs whose automatic cleanup is still owed (recorded atomically with the
    /// Delivered result) and whose cleanup row is missing. Pre-upgrade delivered rows have no
    /// obligation and are intentionally excluded from startup/reap cleanup. Root-run children
    /// are owned by the root advance pass, so only jobs outside `root_children` are returned.
    pub fn delivered_flat_jobs_pending_cleanup(&self) -> Result<Vec<(i64, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT o.job, o.request_id FROM derived_cleanup_obligations o
             JOIN release_deliveries d
               ON d.job = o.job AND d.request_id = o.request_id AND d.state = 'delivered'
             LEFT JOIN derived_cleanups c ON c.job = o.job
             WHERE c.job IS NULL
               AND NOT EXISTS (SELECT 1 FROM root_children rc WHERE rc.job = o.job)
             ORDER BY o.job",
        )?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Every delivered job whose cleanup row is missing, for the explicit operator command. This
    /// includes pre-upgrade deliveries that have no automatic cleanup obligation.
    pub fn delivered_jobs_pending_cleanup(&self) -> Result<Vec<(i64, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT d.job, d.request_id FROM release_deliveries d
             LEFT JOIN derived_cleanups c ON c.job = d.job
             WHERE d.state = 'delivered' AND c.job IS NULL
             ORDER BY d.job",
        )?;
        let rows = stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn has_derived_cleanup_obligation(&self, job: i64, request_id: &str) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM derived_cleanup_obligations WHERE job = ?1 AND request_id = ?2",
            params![job, request_id],
            |row| row.get(0),
        )?;
        Ok(count == 1)
    }

    pub fn verify_delivery_committed(&self, job: i64, request_id: &str) -> Result<()> {
        let row: Option<(i64, String, Option<String>)> = self
            .conn
            .query_row(
                "SELECT job, state, oci_manifest_digest FROM release_deliveries WHERE request_id = ?1",
                params![request_id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let Some((recorded_job, state, digest)) = row else {
            bail!("refusing derived cleanup: no delivery is recorded for request {request_id}");
        };
        ensure!(
            recorded_job == job,
            "refusing derived cleanup: request {request_id} belongs to job {recorded_job}, not job {job}"
        );
        ensure!(
            state == DeliveryState::Delivered.as_str(),
            "refusing derived cleanup for job {job}: delivery {request_id} is {state}, not delivered"
        );
        ensure!(
            digest.is_some(),
            "refusing derived cleanup for job {job}: delivery {request_id} has no committed registry digest"
        );
        Ok(())
    }

    pub fn record_derived_cleanup_failure(
        &mut self,
        job: i64,
        run: Option<i64>,
        request_id: &str,
        detail: &str,
        at: u64,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT INTO derived_cleanup_failures
                 (job, run, request_id, detail, failed_unix, attempts)
             VALUES (?1, ?2, ?3, ?4, ?5, 1)
             ON CONFLICT(job) DO UPDATE SET
                 run = excluded.run,
                 request_id = excluded.request_id,
                 detail = excluded.detail,
                 failed_unix = excluded.failed_unix,
                 attempts = derived_cleanup_failures.attempts + 1",
            params![job, run, request_id, clip(detail), at as i64],
        )?;
        Ok(())
    }

    pub fn clear_derived_cleanup_failure(&mut self, job: i64) -> Result<()> {
        self.conn.execute(
            "DELETE FROM derived_cleanup_failures WHERE job = ?1",
            params![job],
        )?;
        Ok(())
    }

    pub fn derived_cleanup_failures(&self) -> Result<Vec<DerivedCleanupFailure>> {
        let mut stmt = self.conn.prepare(
            "SELECT job, run, request_id, detail, failed_unix, attempts
             FROM derived_cleanup_failures ORDER BY job",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(DerivedCleanupFailure {
                    job: row.get(0)?,
                    run: row.get(1)?,
                    request_id: row.get(2)?,
                    detail: row.get(3)?,
                    failed_unix: row.get::<_, i64>(4)?.max(0) as u64,
                    attempts: row.get::<_, i64>(5)?.max(0) as u64,
                })
            })?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn derived_cleanup(&self, job: i64) -> Result<Option<DerivedCleanup>> {
        Ok(self
            .conn
            .query_row(
                "SELECT job, run, request_id, files, bytes, manifest_sha256, detail, deleted_unix FROM derived_cleanups WHERE job = ?1",
                params![job],
                |row| {
                    Ok(DerivedCleanup {
                        job: row.get(0)?,
                        run: row.get(1)?,
                        request_id: row.get(2)?,
                        files: row.get::<_, i64>(3)? as u64,
                        bytes: row.get::<_, i64>(4)? as u64,
                        manifest_sha256: row.get(5)?,
                        detail: row.get(6)?,
                        deleted_unix: row.get::<_, i64>(7)? as u64,
                    })
                },
            )
            .optional()?)
    }

    pub fn latest_waiver_outcome(
        &self,
        job: i64,
    ) -> Result<Option<crate::lib_contract::waiver::DecisionOutcome>> {
        let bytes: Option<String> = self
            .conn
            .query_row(
                "SELECT d.decision_bytes FROM waiver_decisions d
                 JOIN waiver_requests r ON r.id = d.request_id
                 WHERE r.job = ?1
                 ORDER BY d.imported_unix DESC, d.request_id DESC LIMIT 1",
                params![job],
                |row| row.get(0),
            )
            .optional()?;
        let Some(bytes) = bytes else {
            return Ok(None);
        };
        let decision: crate::lib_contract::waiver::WaiverDecision =
            serde_json::from_str(&bytes).context("stored waiver decision is invalid")?;
        Ok(Some(decision.outcome))
    }

    pub fn record_hash(&mut self, job: i64, seq: usize, sha256: &str) -> Result<()> {
        self.conn.execute(
            "UPDATE job_files SET sha256 = ?3 WHERE job = ?1 AND seq = ?2",
            params![job, seq as i64, sha256],
        )?;
        Ok(())
    }

    pub fn reset_attempt(&mut self, job: i64) -> Result<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM objects WHERE job = ?1", params![job])?;
        tx.execute("DELETE FROM job_sources WHERE job = ?1", params![job])?;
        tx.execute(
            "UPDATE jobs SET done = 0, updated = ?2 WHERE job = ?1",
            params![job, fsutil::unix_now()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Advances the scan progress by one completed source attempt. The increment is clamped to
    /// the selected total, so a restart that reruns a source can never report more than `total`.
    /// Only a source whose scan attempt finished is counted; a cancelled or skipped one is not.
    pub fn record_progress(&mut self, job: i64) -> Result<()> {
        self.conn.execute(
            "UPDATE jobs SET done = MIN(done + 1, total), updated = ?2 WHERE job = ?1",
            params![job, fsutil::unix_now()],
        )?;
        Ok(())
    }

    /// A job with live or resumable work. A capacity-held child has no worker and is never
    /// resumed automatically, so it is not an active job for restart or resume purposes.
    pub fn active_job(&self) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT job FROM jobs WHERE processing NOT IN ('reported', 'failed', 'cancelled', 'capacity_held') ORDER BY job DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// The newest job still being processed or held at a capacity boundary. Discovery only: a
    /// tracked job is looked up by its own ID, because a job that has finished is no longer
    /// active.
    pub fn active_summary(&self) -> Result<Option<JobSummary>> {
        let job: Option<i64> = self
            .conn
            .query_row(
                "SELECT job FROM jobs WHERE processing NOT IN ('reported', 'failed', 'cancelled') ORDER BY job DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?;
        match job {
            Some(job) => self.job(job),
            None => Ok(None),
        }
    }

    pub fn processing(&self, job: i64) -> Result<Processing> {
        let text: String = self.conn.query_row(
            "SELECT processing FROM jobs WHERE job = ?1",
            params![job],
            |row| row.get(0),
        )?;
        parse_processing(&text)
    }

    pub fn job(&self, job: i64) -> Result<Option<JobSummary>> {
        self.conn
            .query_row(
                "SELECT job, processing, coverage, disposition, detail, done, total, created, updated FROM jobs WHERE job = ?1",
                params![job],
                |row| {
                    let processing: String = row.get(1)?;
                    let coverage: String = row.get(2)?;
                    let disposition: String = row.get(3)?;
                    Ok((
                        processing,
                        coverage,
                        disposition,
                        row.get::<_, String>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, i64>(8)?,
                    ))
                },
            )
            .optional()?
            .map(|(processing, coverage, disposition, detail, done, total, created, decided)| {
                Ok(JobSummary {
                    job,
                    processing: parse_processing(&processing)?,
                    coverage: parse_coverage(&coverage)?,
                    disposition: parse_disposition(&disposition)?,
                    detail,
                    done: done.max(0) as u64,
                    total: total.max(0) as u64,
                    created: created.max(0) as u64,
                    decided: decided.max(0) as u64,
                })
            })
            .transpose()
    }

    pub fn request_id(&self, job: i64) -> Result<String> {
        Ok(self.conn.query_row(
            "SELECT request_id FROM jobs WHERE job = ?1",
            params![job],
            |row| row.get(0),
        )?)
    }

    pub fn peer_uid(&self, job: i64) -> Result<u32> {
        Ok(self.conn.query_row(
            "SELECT peer_uid FROM jobs WHERE job = ?1",
            params![job],
            |row| row.get::<_, i64>(0).map(|v| v as u32),
        )?)
    }

    pub fn history(&self, offset: u32) -> Result<(Vec<JobSummary>, bool)> {
        let mut stmt = self
            .conn
            .prepare("SELECT job FROM jobs ORDER BY job DESC LIMIT ?1 OFFSET ?2")?;
        let jobs: Vec<i64> = stmt
            .query_map(
                params![crate::protocol::PAGE_SIZE as i64 + 1, offset as i64],
                |row| row.get(0),
            )?
            .collect::<rusqlite::Result<_>>()?;
        let more = jobs.len() > crate::protocol::PAGE_SIZE;
        let mut out = Vec::new();
        for job in jobs.into_iter().take(crate::protocol::PAGE_SIZE) {
            if let Some(summary) = self.job(job)? {
                out.push(summary);
            }
        }
        Ok((out, more))
    }

    pub fn set_processing(&mut self, job: i64, processing: Processing, detail: &str) -> Result<()> {
        let current = self.processing(job)?;
        if !transition_allowed(current, processing) {
            bail!(
                "refusing {} -> {}",
                processing_text(current),
                processing_text(processing)
            );
        }
        let detail = clip(detail);
        self.conn.execute(
            "UPDATE jobs SET processing = ?2, detail = ?3, updated = ?4 WHERE job = ?1",
            params![job, processing_text(processing), detail, fsutil::unix_now()],
        )?;
        Ok(())
    }

    /// Records a terminal state, its evidence summary and the decision taken at that moment, in
    /// one transaction. The decision is stored, not recomputed at export, so a receipt cannot
    /// claim freshness the job never had.
    pub fn finish(&mut self, job: i64, outcome: &Outcome) -> Result<()> {
        self.finish_inner(job, outcome, None)
    }

    /// Commits one root child's terminal cancellation outcome and its `root_children` outcome in
    /// one transaction. A crash cannot leave the job terminal while the child still looks held.
    pub fn finish_root_child(
        &mut self,
        job: i64,
        outcome: &Outcome,
        run: i64,
        seq: i64,
        child_outcome: &str,
        child_detail: &str,
    ) -> Result<()> {
        self.finish_inner(job, outcome, Some((run, seq, child_outcome, child_detail)))
    }

    fn finish_inner(
        &mut self,
        job: i64,
        outcome: &Outcome,
        child: Option<(i64, i64, &str, &str)>,
    ) -> Result<()> {
        let current = self.processing(job)?;
        // Recording a terminal state twice is not an error; the worker may report a failure after
        // the job already recorded its own outcome.
        if current == outcome.processing {
            if let Some((run, seq, child_outcome, child_detail)) = child {
                let changed = self.conn.execute(
                    "UPDATE root_children SET outcome = ?4, detail = ?5, updated = ?6
                     WHERE run = ?1 AND seq = ?2 AND job = ?3",
                    params![
                        run,
                        seq,
                        job,
                        child_outcome,
                        child_detail,
                        fsutil::unix_now()
                    ],
                )?;
                ensure!(
                    changed == 1,
                    "root child {run}:{seq} is not linked to job {job}"
                );
            }
            return Ok(());
        }
        if !transition_allowed(current, outcome.processing) {
            bail!(
                "refusing {} -> {}",
                processing_text(current),
                processing_text(outcome.processing)
            );
        }
        let detail = clip(&outcome.detail);
        let tx = self.conn.transaction()?;
        tx.execute(
            "UPDATE jobs SET processing = ?2, coverage = ?3, disposition = ?4, detail = ?5, updated = ?6 WHERE job = ?1",
            params![
                job,
                processing_text(outcome.processing),
                coverage_text(outcome.coverage),
                disposition_text(outcome.disposition),
                detail,
                fsutil::unix_now()
            ],
        )?;
        tx.execute("DELETE FROM job_scan WHERE job = ?1", params![job])?;
        tx.execute(
            "INSERT INTO job_scan (job, snapshot, effective, decision, decided, reasons) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                job,
                serde_json::to_string(&outcome.snapshot)?,
                serde_json::to_string(&outcome.effective)?,
                outcome.decision,
                fsutil::unix_now(),
                serde_json::to_string(&outcome.reasons)?,
            ],
        )?;
        if let Some((run, seq, child_outcome, child_detail)) = child {
            let changed = tx.execute(
                "UPDATE root_children SET outcome = ?4, detail = ?5, updated = ?6
                 WHERE run = ?1 AND seq = ?2 AND job = ?3",
                params![
                    run,
                    seq,
                    job,
                    child_outcome,
                    child_detail,
                    fsutil::unix_now()
                ],
            )?;
            ensure!(
                changed == 1,
                "root child {run}:{seq} is not linked to job {job}"
            );
        }
        tx.commit()?;
        Ok(())
    }

    pub fn scan_record(&self, job: i64) -> Result<Option<crate::state::ScanRecord>> {
        self.conn
            .query_row(
                "SELECT snapshot, effective, decision, decided, reasons FROM job_scan WHERE job = ?1",
                params![job],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, i64>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
            .optional()?
            .map(|(snapshot, effective, decision, decided, reasons)| {
                Ok(crate::state::ScanRecord {
                    snapshot: serde_json::from_str(&snapshot).context("reading stored scan snapshot")?,
                    effective: serde_json::from_str(&effective).context("reading stored effective settings")?,
                    decision,
                    decided: decided.max(0) as u64,
                    reasons: serde_json::from_str(&reasons).context("reading stored decision reasons")?,
                })
            })
            .transpose()
    }

    pub fn record_source(
        &mut self,
        job: i64,
        file_seq: usize,
        extraction: &crate::lib_contract::Extraction,
    ) -> Result<()> {
        self.conn.execute(
            "INSERT OR REPLACE INTO job_sources (job, file_seq, kind, objects, issues) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                job,
                file_seq as i64,
                if extraction.kind == crate::lib_contract::ObjectKind::Container { "container" } else { "leaf" },
                serde_json::to_string(&extraction.objects)?,
                serde_json::to_string(&extraction.issues)?,
            ],
        )?;
        Ok(())
    }

    pub fn sources(&self, job: i64) -> Result<Vec<(usize, crate::lib_contract::Extraction)>> {
        let mut stmt = self.conn.prepare("SELECT file_seq, kind, objects, issues FROM job_sources WHERE job = ?1 ORDER BY file_seq")?;
        let rows = stmt.query_map(params![job], |row| {
            Ok((
                row.get::<_, i64>(0)? as usize,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (file_seq, kind, objects, issues) = row?;
            out.push((
                file_seq,
                crate::lib_contract::Extraction {
                    kind: if kind == "container" {
                        crate::lib_contract::ObjectKind::Container
                    } else {
                        crate::lib_contract::ObjectKind::Leaf
                    },
                    objects: serde_json::from_str(&objects)
                        .context("reading stored extraction objects")?,
                    issues: serde_json::from_str(&issues)
                        .context("reading stored extraction issues")?,
                },
            ));
        }
        Ok(out)
    }

    pub fn files(&self, job: i64) -> Result<Vec<JobFile>> {
        let mut stmt = self.conn.prepare(
            "SELECT seq, token, name, bytes, sha256, dev, ino FROM job_files WHERE job = ?1 ORDER BY seq",
        )?;
        let rows = stmt.query_map(params![job], |row| {
            Ok(JobFile {
                seq: row.get::<_, i64>(0)? as usize,
                token: row.get(1)?,
                name: row.get(2)?,
                bytes: row.get::<_, i64>(3)? as u64,
                sha256: row.get(4)?,
                dev: row.get::<_, i64>(5)? as u64,
                ino: row.get::<_, i64>(6)? as u64,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Every object of a job, in scan order, for a receipt. This is deliberately not a page:
    /// the receipt is the complete evidence record, so nothing is truncated here.
    pub fn objects(&self, job: i64) -> Result<Vec<ObjectRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT file_seq, object_id, ancestry, relpath, kind, bytes, sha256, coverage, detection, detail, evidence
             FROM objects WHERE job = ?1 ORDER BY file_seq, object_id",
        )?;
        let rows = stmt.query_map(params![job], object_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// One bounded page of objects for the RPC. The limit is always a real page size, never a
    /// sentinel that a cast could turn into `LIMIT 0`.
    pub fn object_page(
        &self,
        job: i64,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<ObjectRecord>, bool)> {
        let mut stmt = self.conn.prepare(
            "SELECT file_seq, object_id, ancestry, relpath, kind, bytes, sha256, coverage, detection, detail, evidence
             FROM objects WHERE job = ?1 ORDER BY file_seq, object_id LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt.query_map(params![job, limit as i64 + 1, offset as i64], object_row)?;
        let mut out = Vec::new();
        let mut more = false;
        for row in rows {
            if out.len() == limit {
                more = true;
                break;
            }
            out.push(row?);
        }
        Ok((out, more))
    }

    /// Records the evidence the scan coordinator collected, in one transaction. The coordinator
    /// is the only writer, so records arrive in completion order and are stored in that order;
    /// reads order by `(file_seq, object_id)` and therefore do not depend on it.
    pub fn insert_objects(&mut self, job: i64, objects: &[ObjectRecord]) -> Result<()> {
        let tx = self.conn.transaction()?;
        for object in objects {
            let ancestry = serde_json::to_string(&object.ancestry)?;
            if ancestry.len() > MAX_ANCESTRY {
                bail!("object ancestry exceeds {MAX_ANCESTRY} bytes");
            }
            tx.execute(
                "INSERT INTO objects (job, file_seq, object_id, ancestry, relpath, kind, bytes, sha256, coverage, detection, detail, evidence)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
                params![
                    job,
                    object.file_seq as i64,
                    object.object_id as i64,
                    ancestry,
                    object.relpath,
                    if object.kind == crate::lib_contract::ObjectKind::Container { "container" } else { "leaf" },
                    object.bytes as i64,
                    object.sha256,
                    coverage_text(object.coverage),
                    object.detection as i64,
                    object.detail,
                    serde_json::to_string(&object.evidence)?,
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Captures one exception request, serialized exactly once. The stored text is the canonical
    /// body its digest and any later decision bind to; it is written with `INSERT`, never
    /// replaced, so a request ID names one immutable claim set for its whole life.
    pub fn insert_waiver_request(&mut self, request: &WaiverRequest) -> Result<WaiverRecord> {
        let (body, sha256) = waiver_request_body(request)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO waiver_requests (id, job, request_sha256, request_bytes, created)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![request.id, request.job, sha256, body, request.requested_unix as i64],
        )?;
        // A repeated capture is not an error when it is byte-identical: the caller may retry
        // after a lost acknowledgement. Anything else is a different claim under a used ID.
        if inserted == 0 {
            let stored: String = tx.query_row(
                "SELECT request_sha256 FROM waiver_requests WHERE id = ?1",
                params![request.id],
                |row| row.get(0),
            )?;
            if stored != sha256 {
                bail!(
                    "waiver request {} already recorded with different content",
                    request.id
                );
            }
        }
        tx.commit()?;
        Ok(WaiverRecord {
            request: request.clone(),
            request_sha256: sha256,
            request_json: body,
            decision: None,
        })
    }

    pub fn waiver(&self, id: &str) -> Result<Option<WaiverRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT r.request_bytes, r.request_sha256,
                        d.decision_bytes, d.approver, d.key_sha256, d.imported_by_uid,
                        d.imported_unix, d.signature_hex
                 FROM waiver_requests r LEFT JOIN waiver_decisions d ON d.request_id = r.id
                 WHERE r.id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, Option<String>>(7)?,
                    ))
                },
            )
            .optional()?;
        let Some((body, request_sha256, decision, approver, key_sha256, uid, imported, signature)) =
            row
        else {
            return Ok(None);
        };
        if sha256_hex(body.as_bytes()) != request_sha256 {
            bail!("stored waiver request digest does not match its body");
        }
        let request: WaiverRequest =
            serde_json::from_str(&body).context("reading stored waiver request")?;
        let decision = match (decision, approver, key_sha256, uid, imported, signature) {
            (
                Some(body),
                Some(approver),
                Some(key_sha256),
                Some(uid),
                Some(imported),
                Some(signature),
            ) => Some(ImportedDecision {
                decision: serde_json::from_str(&body).context("reading stored waiver decision")?,
                signed_json: body,
                signature_hex: signature,
                approver,
                key_sha256,
                imported_by_uid: uid.max(0) as u32,
                imported_unix: imported.max(0) as u64,
            }),
            (None, None, None, None, None, None) => None,
            _ => bail!("waiver decision {id} is stored incompletely"),
        };
        Ok(Some(WaiverRecord {
            request,
            request_sha256,
            request_json: body,
            decision,
        }))
    }

    /// One bounded page of request IDs for a job, newest capture first.
    pub fn waiver_ids(&self, job: i64, offset: u32) -> Result<(Vec<String>, bool)> {
        let mut stmt = self.conn.prepare(
            "SELECT id FROM waiver_requests WHERE job = ?1 ORDER BY created DESC, id DESC LIMIT ?2 OFFSET ?3",
        )?;
        let ids: Vec<String> = stmt
            .query_map(
                params![
                    job,
                    crate::protocol::PAGE_SIZE as i64 + 1,
                    i64::from(offset)
                ],
                |row| row.get(0),
            )?
            .collect::<rusqlite::Result<_>>()?;
        let more = ids.len() > crate::protocol::PAGE_SIZE;
        Ok((
            ids.into_iter().take(crate::protocol::PAGE_SIZE).collect(),
            more,
        ))
    }

    /// One bounded page of requests the approver may act on now, newest capture first: still
    /// pending, captured under the policy and pinned approver key the daemon holds, by the live
    /// operator account, and not submitted by the approver. The scope is filtered in SQL, so a
    /// request captured under a retired policy, key or operator account is never even listed.
    pub fn waiver_queue(
        &self,
        policy_sha256: &str,
        approver_key_sha256: &str,
        operator_uid: u32,
        approver_uid: u32,
        offset: u32,
    ) -> Result<(Vec<WaiverQueueEntry>, bool)> {
        let mut stmt = self.conn.prepare(
            "SELECT r.id, r.job, r.request_bytes FROM waiver_requests r
             LEFT JOIN waiver_decisions d ON d.request_id = r.id
             WHERE d.request_id IS NULL
               AND json_extract(r.request_bytes, '$.policy_sha256') = ?1
               AND json_extract(r.request_bytes, '$.approver_key_sha256') = ?2
               AND json_extract(r.request_bytes, '$.requested_by_uid') = ?3
               AND json_extract(r.request_bytes, '$.requested_by_uid') <> ?4
             ORDER BY r.created DESC, r.id DESC LIMIT ?5 OFFSET ?6",
        )?;
        let rows = stmt.query_map(
            params![
                policy_sha256,
                approver_key_sha256,
                i64::from(operator_uid),
                i64::from(approver_uid),
                crate::protocol::PAGE_SIZE as i64 + 1,
                i64::from(offset)
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )?;
        let mut entries = Vec::new();
        let mut more = false;
        for row in rows {
            if entries.len() == crate::protocol::PAGE_SIZE {
                more = true;
                break;
            }
            let (id, job, body) = row?;
            // The stored body is the canonical request text, so the requester comes from the
            // same bytes the decision will bind, never from a second column that could drift.
            let request: WaiverRequest =
                serde_json::from_str(&body).context("reading stored waiver request")?;
            entries.push(WaiverQueueEntry {
                id,
                job,
                requested_by_uid: request.requested_by_uid,
            });
        }
        Ok((entries, more))
    }

    /// Reads one request without the requester check, for the approver's review. The caller
    /// still checks the policy and approver-key scope against the loaded trust.
    pub fn waiver_for_approver(&self, id: &str) -> Result<Option<WaiverRecord>> {
        self.waiver(id)
    }

    /// Records an imported signed decision. The request digest is taken from the decision itself
    /// and must match the stored request, and the request must not already have a decision, so
    /// the insert is one atomic statement: either both checks pass and the exact signed bytes are
    /// stored, or nothing is written. Expiry and signer trust are decided by the service before
    /// it calls this.
    pub fn insert_waiver_decision(&mut self, imported: &ImportedDecision) -> Result<()> {
        let decision = &imported.decision;
        let bound = decision.request_sha256.as_str();
        let inserted = self.conn.execute(
            "INSERT INTO waiver_decisions
                 (request_id, request_sha256, decision_bytes, signature_hex, approver, key_sha256, imported_by_uid, imported_unix)
             SELECT id, request_sha256, ?3, ?4, ?5, ?6, ?7, ?8
             FROM waiver_requests WHERE id = ?1 AND request_sha256 = ?2",
            params![
                decision.request_id,
                bound,
                imported.signed_json,
                imported.signature_hex,
                imported.approver,
                imported.key_sha256,
                imported.imported_by_uid,
                imported.imported_unix as i64,
            ],
        )?;
        if inserted == 0 {
            bail!(
                "waiver decision for {} does not bind the stored request, or one is already recorded",
                decision.request_id
            );
        }
        Ok(())
    }

    /// Captures one release request, serialized exactly once. The stored text is the canonical
    /// body its digest and any later decision bind; it is written with `INSERT`, never replaced.
    /// The attempt row is the durable intent that shows the request is awaiting authorization.
    pub fn insert_release_request(&mut self, request: &ReleaseRequest) -> Result<ReleaseRecord> {
        let (body, sha256) = release_request_body(request)?;
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO release_requests (id, job, request_sha256, request_bytes, created)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                request.id,
                request.job,
                sha256,
                body,
                request.requested_unix as i64
            ],
        )?;
        if inserted == 0 {
            let stored: String = tx.query_row(
                "SELECT request_sha256 FROM release_requests WHERE id = ?1",
                params![request.id],
                |row| row.get(0),
            )?;
            if stored != sha256 {
                bail!(
                    "release request {} already recorded with different content",
                    request.id
                );
            }
        }
        if let Some(preflight) = &request.preflight {
            preflight.validate()?;
            ensure!(
                preflight.destination == request.input.destination,
                "the preflight names another destination"
            );
            let stored = tx
                .query_row(
                    "SELECT job, profile, scheme, destination, verdict, evidence_sha256,
                            observed_unix, expires_unix, request_id
                     FROM release_preflights WHERE nonce = ?1",
                    params![preflight.nonce],
                    |row| {
                        Ok((
                            row.get::<_, i64>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, String>(4)?,
                            row.get::<_, String>(5)?,
                            row.get::<_, i64>(6)?,
                            row.get::<_, i64>(7)?,
                            row.get::<_, Option<String>>(8)?,
                        ))
                    },
                )
                .optional()?;
            let Some((
                job,
                profile,
                scheme,
                destination,
                verdict,
                evidence_sha256,
                observed_unix,
                expires_unix,
                request_id,
            )) = stored
            else {
                bail!("the preflight nonce is unknown");
            };
            ensure!(
                verdict == "pass",
                "the recorded preflight attempt is not a passing verdict"
            );
            ensure!(
                request_id.is_none(),
                "the preflight nonce was already claimed by another request"
            );
            ensure!(
                job == request.job
                    && profile == preflight.profile
                    && scheme == preflight.scheme
                    && destination == preflight.destination
                    && evidence_sha256 == preflight.evidence_sha256
                    && observed_unix == preflight.observed_unix as i64
                    && expires_unix == preflight.expires_unix as i64,
                "the preflight block does not match the recorded attempt"
            );
            let claimed = tx.execute(
                "UPDATE release_preflights SET request_id = ?1
                 WHERE nonce = ?2 AND request_id IS NULL AND verdict = 'pass'",
                params![request.id, preflight.nonce],
            )?;
            ensure!(
                claimed == 1,
                "the preflight nonce was already claimed by another request"
            );
        }
        tx.execute(
            "INSERT OR IGNORE INTO release_attempts
                 (request_id, job, state, detail, manifest_sha256, destination, started_unix, updated_unix)
             VALUES (?1, ?2, 'pending', 'awaiting approver authorization', ?3, ?4, ?5, ?5)",
            params![
                request.id,
                request.job,
                request.manifest_sha256,
                request.input.destination,
                request.requested_unix as i64
            ],
        )?;
        tx.commit()?;
        self.release(&request.id)?
            .context("release request disappeared after capture")
    }

    /// One release request with its decision, durable attempt state and capability expiry. The
    /// stored request text is re-hashed on read so a row cannot silently disagree with its digest.
    pub fn release(&self, id: &str) -> Result<Option<ReleaseRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT r.request_bytes, r.request_sha256,
                        d.decision_bytes, d.approver, d.key_sha256, d.imported_by_uid,
                        d.imported_unix, d.signature_hex,
                        a.state, a.detail, a.manifest_sha256, a.destination, a.updated_unix,
                        c.expires_unix,
                        dl.state, dl.oci_manifest_digest, dl.detail, dl.updated_unix
                 FROM release_requests r
                 LEFT JOIN release_decisions d ON d.request_id = r.id
                 LEFT JOIN release_attempts a ON a.request_id = r.id
                 LEFT JOIN release_capabilities c ON c.request_id = r.id
                 LEFT JOIN release_deliveries dl ON dl.request_id = r.id
                 WHERE r.id = ?1",
                params![id],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Option<String>>(2)?,
                        row.get::<_, Option<String>>(3)?,
                        row.get::<_, Option<String>>(4)?,
                        row.get::<_, Option<i64>>(5)?,
                        row.get::<_, Option<i64>>(6)?,
                        row.get::<_, Option<String>>(7)?,
                        row.get::<_, Option<String>>(8)?,
                        row.get::<_, Option<String>>(9)?,
                        row.get::<_, Option<String>>(10)?,
                        row.get::<_, Option<String>>(11)?,
                        row.get::<_, Option<i64>>(12)?,
                        row.get::<_, Option<i64>>(13)?,
                        row.get::<_, Option<String>>(14)?,
                        row.get::<_, Option<String>>(15)?,
                        row.get::<_, Option<String>>(16)?,
                        row.get::<_, Option<i64>>(17)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            body,
            request_sha256,
            decision,
            approver,
            key_sha256,
            uid,
            imported,
            signature,
            state,
            detail,
            manifest,
            destination,
            updated,
            capability_expires,
            delivery_state,
            delivery_digest,
            delivery_detail,
            delivery_updated,
        )) = row
        else {
            return Ok(None);
        };
        if sha256_hex(body.as_bytes()) != request_sha256 {
            bail!("stored release request digest does not match its body");
        }
        let request: ReleaseRequest =
            serde_json::from_str(&body).context("reading stored release request")?;
        let decision = match (decision, approver, key_sha256, uid, imported, signature) {
            (
                Some(body),
                Some(approver),
                Some(key_sha256),
                Some(uid),
                Some(imported),
                Some(signature),
            ) => Some(ImportedReleaseDecision {
                decision: serde_json::from_str(&body).context("reading stored release decision")?,
                signed_json: body,
                signature_hex: signature,
                approver,
                key_sha256,
                imported_by_uid: uid.max(0) as u32,
                imported_unix: imported.max(0) as u64,
            }),
            (None, None, None, None, None, None) => None,
            _ => bail!("release decision {id} is stored incompletely"),
        };
        let state_text = state.unwrap_or_else(|| "pending".into());
        let delivery = delivery_state.map(|state| ReleaseDelivery {
            state: DeliveryState::parse(&state).unwrap_or(DeliveryState::Failed),
            oci_manifest_digest: delivery_digest,
            detail: delivery_detail.unwrap_or_default(),
            updated_unix: delivery_updated
                .map(|value| value.max(0) as u64)
                .unwrap_or(request.requested_unix),
        });
        let mut status = ReleaseStatus {
            request_id: request.id.clone(),
            job: request.job,
            state: ReleaseState::parse(&state_text).unwrap_or(ReleaseState::Pending),
            detail: detail.unwrap_or_default(),
            manifest_sha256: manifest.unwrap_or_else(|| request.manifest_sha256.clone()),
            destination: destination.unwrap_or_else(|| request.input.destination.clone()),
            profile: request
                .preflight
                .as_ref()
                .map(|preflight| preflight.profile.clone()),
            expires_unix: decision.as_ref().map(|record| record.decision.expires_unix),
            capability_expires_unix: capability_expires.map(|value| value.max(0) as u64),
            delivery: delivery.clone(),
            updated_unix: updated
                .map(|value| value.max(0) as u64)
                .unwrap_or(request.requested_unix),
        };
        // Expiry is a read-time property of an issued capability, never a stored transition. A
        // delivered release keeps its issued state: the delivery evidence outlives the window.
        if status.state == ReleaseState::Issued
            && delivery
                .as_ref()
                .is_none_or(|delivery| delivery.state != DeliveryState::Delivered)
            && status
                .capability_expires_unix
                .is_some_and(|expires| expires <= fsutil::unix_now().max(0) as u64)
        {
            status.state = ReleaseState::Expired;
        }
        Ok(Some(ReleaseRecord {
            request,
            request_sha256,
            request_json: body,
            decision,
            status,
        }))
    }

    /// One bounded page of release requests the approver may act on now, newest capture first:
    /// still pending, captured under the current policy and pinned key by the live operator
    /// account, and not submitted by the approver. Filtered in SQL, like the waiver queue.
    pub fn release_queue(
        &self,
        policy_sha256: &str,
        approver_key_sha256: &str,
        operator_uid: u32,
        approver_uid: u32,
        now: u64,
        offset: u32,
    ) -> Result<(Vec<ReleaseQueueEntry>, bool)> {
        // Only a request carrying a passing preflight inside its lifetime is presented: a
        // refused or stale preflight is never shown as executable. Profile liveness is checked
        // by the caller against the uploader's current advertisement.
        let mut stmt = self.conn.prepare(
            "SELECT r.id, r.job, r.request_bytes FROM release_requests r
             LEFT JOIN release_decisions d ON d.request_id = r.id
             WHERE d.request_id IS NULL
               AND json_extract(r.request_bytes, '$.policy_sha256') = ?1
               AND json_extract(r.request_bytes, '$.approver_key_sha256') = ?2
               AND json_extract(r.request_bytes, '$.requested_by_uid') = ?3
               AND json_extract(r.request_bytes, '$.requested_by_uid') <> ?4
               AND json_extract(r.request_bytes, '$.preflight.verdict') = 'pass'
               AND json_extract(r.request_bytes, '$.preflight.expires_unix') > ?5
               AND json_extract(r.request_bytes, '$.preflight.observed_unix') <= ?5
             ORDER BY r.created DESC, r.id DESC LIMIT ?6 OFFSET ?7",
        )?;
        let rows = stmt.query_map(
            params![
                policy_sha256,
                approver_key_sha256,
                i64::from(operator_uid),
                i64::from(approver_uid),
                i64::try_from(now).context("clock does not fit")?,
                crate::protocol::PAGE_SIZE as i64 + 1,
                i64::from(offset)
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )?;
        let mut entries = Vec::new();
        let mut more = false;
        for row in rows {
            if entries.len() == crate::protocol::PAGE_SIZE {
                more = true;
                break;
            }
            let (id, job, body) = row?;
            let request: ReleaseRequest =
                serde_json::from_str(&body).context("reading stored release request")?;
            let Some(preflight) = request.preflight.as_ref() else {
                continue;
            };
            if !request.presents_preflight(now) {
                continue;
            }
            entries.push(ReleaseQueueEntry {
                id,
                job,
                requested_by_uid: request.requested_by_uid,
                destination: request.input.destination,
                profile: preflight.profile.clone(),
                scheme: preflight.scheme.clone(),
                evidence_sha256: preflight.evidence_sha256.clone(),
                observed_unix: preflight.observed_unix,
                expires_unix: preflight.expires_unix,
            });
        }
        Ok((entries, more))
    }

    /// Records one preflight attempt, passing or refused. The nonce is the primary key, so a
    /// second attempt with the same nonce is refused here as well as by the uploader.
    pub fn insert_release_preflight(
        &mut self,
        row: &portstamp::preflight::PreflightRow,
    ) -> Result<()> {
        let verdict = row.verdict.as_str();
        ensure!(
            portstamp::preflight::valid_nonce(&row.nonce),
            "preflight nonce is invalid"
        );
        ensure!(
            row.evidence.len() <= portstamp::preflight::MAX_EVIDENCE_BYTES,
            "preflight evidence is not bounded"
        );
        ensure!(
            sha256_hex(row.evidence.as_bytes()) == row.evidence_sha256,
            "preflight evidence digest does not match its bytes"
        );
        self.conn
            .execute(
                "INSERT INTO release_preflights
                     (nonce, job, profile, scheme, destination, verdict, detail, evidence,
                      evidence_sha256, uploader_uid, observed_unix, expires_unix, request_id)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, NULL)",
                params![
                    row.nonce,
                    row.job,
                    row.profile,
                    row.scheme,
                    row.destination,
                    verdict,
                    row.detail,
                    row.evidence,
                    row.evidence_sha256,
                    i64::from(row.uploader_uid),
                    i64::try_from(row.observed_unix).context("clock does not fit")?,
                    i64::try_from(row.expires_unix).context("clock does not fit")?,
                ],
            )
            .context("recording the preflight attempt")?;
        Ok(())
    }

    /// One recorded preflight attempt by nonce. Read by the proof; kept as the ledger's read
    /// path for stored preflight evidence.
    #[allow(dead_code)]
    pub fn release_preflight(
        &self,
        nonce: &str,
    ) -> Result<Option<portstamp::preflight::PreflightRow>> {
        let row = self
            .conn
            .query_row(
                "SELECT nonce, job, profile, scheme, destination, verdict, detail, evidence,
                        evidence_sha256, uploader_uid, observed_unix, expires_unix, request_id
                 FROM release_preflights WHERE nonce = ?1",
                params![nonce],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, String>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, i64>(9)?,
                        row.get::<_, i64>(10)?,
                        row.get::<_, i64>(11)?,
                        row.get::<_, Option<String>>(12)?,
                    ))
                },
            )
            .optional()?;
        let Some((
            nonce,
            job,
            profile,
            scheme,
            destination,
            verdict,
            detail,
            evidence,
            evidence_sha256,
            uploader_uid,
            observed_unix,
            expires_unix,
            request_id,
        )) = row
        else {
            return Ok(None);
        };
        Ok(Some(portstamp::preflight::PreflightRow {
            nonce,
            job,
            profile,
            scheme,
            destination,
            verdict: portstamp::preflight::PreflightVerdict::parse(&verdict)?,
            detail,
            evidence,
            evidence_sha256,
            uploader_uid: uploader_uid.max(0) as u32,
            observed_unix: observed_unix.max(0) as u64,
            expires_unix: expires_unix.max(0) as u64,
            request_id,
        }))
    }

    /// The approver's review read. The caller still checks the policy and key scope against the
    /// loaded release trust.
    pub fn release_for_approver(&self, id: &str) -> Result<Option<ReleaseRecord>> {
        self.release(id)
    }

    /// The newest release request for a job, whether pending, decided or concluded. Used by the
    /// status poll and the receipt's release section.
    pub fn latest_release(&self, job: i64) -> Result<Option<ReleaseRecord>> {
        let id: Option<String> = self
            .conn
            .query_row(
                "SELECT id FROM release_requests WHERE job = ?1 ORDER BY created DESC, id DESC LIMIT 1",
                params![job],
                |row| row.get(0),
            )
            .optional()?;
        match id {
            Some(id) => self.release(&id),
            None => Ok(None),
        }
    }

    pub fn release_status(&self, job: i64) -> Result<Option<ReleaseStatus>> {
        Ok(self.latest_release(job)?.map(|record| record.status))
    }

    /// Records an imported signed release decision. The request digest is taken from the
    /// decision itself and must match the stored request, and the request must not already have
    /// a decision, so the insert is one atomic statement. An approval moves the durable attempt
    /// to `verifying` in the same transaction: the release worker may then rehash custody without
    /// the decision or intent being lost to a crash. A denial is a concluded state.
    pub fn insert_release_decision(&mut self, imported: &ImportedReleaseDecision) -> Result<()> {
        let decision = &imported.decision;
        let bound = decision.request_sha256.as_str();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = tx.execute(
            "INSERT INTO release_decisions
                 (request_id, request_sha256, decision_bytes, signature_hex, approver, key_sha256, imported_by_uid, imported_unix)
             SELECT id, request_sha256, ?3, ?4, ?5, ?6, ?7, ?8
             FROM release_requests WHERE id = ?1 AND request_sha256 = ?2",
            params![
                decision.request_id,
                bound,
                imported.signed_json,
                imported.signature_hex,
                imported.approver,
                imported.key_sha256,
                imported.imported_by_uid,
                imported.imported_unix as i64,
            ],
        )?;
        if inserted == 0 {
            bail!(
                "release decision for {} does not bind the stored request, or one is already recorded",
                decision.request_id
            );
        }
        let (state, detail) = match decision.outcome {
            crate::lib_contract::release::ReleaseOutcome::Approved => (
                ReleaseState::Verifying,
                "decision recorded; release verification starts",
            ),
            crate::lib_contract::release::ReleaseOutcome::Denied => {
                (ReleaseState::Denied, "release authorization was denied")
            }
        };
        let changed = tx.execute(
            "UPDATE release_attempts SET state = ?2, detail = ?3, updated_unix = ?4
             WHERE request_id = ?1 AND state = 'pending'",
            params![
                decision.request_id,
                state.as_str(),
                detail,
                imported.imported_unix as i64
            ],
        )?;
        if changed == 0 {
            bail!(
                "release attempt for {} is not awaiting a decision",
                decision.request_id
            );
        }
        tx.commit()?;
        Ok(())
    }

    /// Advances a durable release attempt after verification. Only a `verifying` attempt may
    /// transition, so a stale or duplicate worker can never overwrite an issued capability or a
    /// recorded refusal.
    pub fn set_release_state(
        &mut self,
        request_id: &str,
        state: ReleaseState,
        detail: &str,
    ) -> Result<()> {
        ensure!(
            matches!(
                state,
                ReleaseState::Verifying | ReleaseState::Issued | ReleaseState::Refused
            ),
            "invalid release state transition"
        );
        let detail = clip(detail);
        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            "UPDATE release_attempts SET state = ?2, detail = ?3, updated_unix = ?4
             WHERE request_id = ?1 AND state = 'verifying'",
            params![request_id, state.as_str(), detail, fsutil::unix_now()],
        )?;
        if changed == 0 {
            let current: Option<String> = tx
                .query_row(
                    "SELECT state FROM release_attempts WHERE request_id = ?1",
                    params![request_id],
                    |row| row.get(0),
                )
                .optional()?;
            match current.as_deref() {
                // An earlier attempt already reached a durable conclusion; keep it.
                Some("issued") | Some("refused") | Some("denied") => {}
                Some(other) => bail!("release attempt is {other}, not verifying"),
                None => bail!("release attempt is missing"),
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Issues the one capability an authorization can have, binding the job, manifest digest,
    /// destination and expiry. Inserting is atomic with moving the attempt to `issued`; a
    /// repeated attempt with the identical binding is accepted, a different one is refused.
    pub fn issue_capability(
        &mut self,
        request_id: &str,
        id: &str,
        manifest_sha256: &str,
        destination: &str,
        issued_unix: u64,
        expires_unix: u64,
    ) -> Result<()> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO release_capabilities
                 (id, request_id, job, manifest_sha256, destination, issued_unix, expires_unix)
             SELECT ?1, r.id, r.job, ?2, ?3, ?4, ?5
             FROM release_requests r JOIN release_attempts a ON a.request_id = r.id
             WHERE r.id = ?6 AND a.state = 'verifying'",
            params![
                id,
                manifest_sha256,
                destination,
                issued_unix as i64,
                expires_unix as i64,
                request_id
            ],
        )?;
        if inserted == 0 {
            let existing: Option<(String, String, i64)> = tx
                .query_row(
                    "SELECT manifest_sha256, destination, expires_unix FROM release_capabilities WHERE request_id = ?1",
                    params![request_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()?;
            match existing {
                Some((manifest, recorded_destination, expires))
                    if manifest == manifest_sha256
                        && recorded_destination == destination
                        && expires == expires_unix as i64 => {}
                Some(_) => bail!(
                    "a different release capability is already recorded for this authorization"
                ),
                None => bail!("release attempt is not awaiting verification"),
            }
        }
        tx.execute(
            "UPDATE release_attempts SET state = 'issued', detail = 'release capability issued', updated_unix = ?2
             WHERE request_id = ?1 AND state IN ('verifying', 'issued')",
            params![request_id, fsutil::unix_now()],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// The one capability issued for an authorization, including its expiry. Never returned to a
    /// terminal; only jobd uses it to hand the bearer value to the uploader.
    pub fn capability_for_request(&self, request_id: &str) -> Result<Option<CapabilityRecord>> {
        self.conn
            .query_row(
                "SELECT id, manifest_sha256, destination, expires_unix
                 FROM release_capabilities WHERE request_id = ?1",
                params![request_id],
                |row| {
                    Ok(CapabilityRecord {
                        id: row.get(0)?,
                        manifest_sha256: row.get(1)?,
                        destination: row.get(2)?,
                        expires_unix: row.get::<_, i64>(3)?.max(0) as u64,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// Records the durable intent to deliver before the uploader is contacted. A delivered
    /// authorization is idempotent and returns its evidence; an attempt still in progress is
    /// refused rather than duplicated. A failed attempt may be retried under the same capability
    /// and expiry.
    pub fn begin_delivery(
        &mut self,
        request_id: &str,
        capability_id: &str,
        job: i64,
        at: u64,
    ) -> Result<Option<ReleaseDelivery>> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO release_deliveries
                 (request_id, capability_id, job, state, oci_manifest_digest, detail, started_unix, updated_unix)
             SELECT ?1, c.id, c.job, 'delivering', NULL, 'delivery started', ?3, ?3
             FROM release_capabilities c
             WHERE c.id = ?2 AND c.request_id = ?1 AND c.job = ?4",
            params![request_id, capability_id, at as i64, job],
        )?;
        if inserted == 0 {
            let existing: Option<(String, Option<String>, String, i64)> = tx
                .query_row(
                    "SELECT state, oci_manifest_digest, detail, updated_unix
                     FROM release_deliveries WHERE request_id = ?1 AND capability_id = ?2",
                    params![request_id, capability_id],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                )
                .optional()?;
            let Some((state, digest, detail, updated)) = existing else {
                bail!("release capability is not recorded for this authorization");
            };
            match DeliveryState::parse(&state) {
                Some(DeliveryState::Delivered) => {
                    tx.commit()?;
                    return Ok(Some(ReleaseDelivery {
                        state: DeliveryState::Delivered,
                        oci_manifest_digest: digest,
                        detail,
                        updated_unix: updated.max(0) as u64,
                    }));
                }
                Some(DeliveryState::Delivering) => {
                    bail!("a delivery is already in progress for this authorization")
                }
                Some(DeliveryState::Failed) | None => {
                    let changed = tx.execute(
                        "UPDATE release_deliveries
                         SET state = 'delivering', oci_manifest_digest = NULL,
                             detail = 'delivery retried', started_unix = ?2, updated_unix = ?2
                         WHERE request_id = ?1 AND capability_id = ?3 AND state <> 'delivered'",
                        params![request_id, at as i64, capability_id],
                    )?;
                    if changed == 0 {
                        bail!("the delivery record changed while starting a retry");
                    }
                }
            }
        }
        tx.commit()?;
        Ok(None)
    }

    /// One delivery and the capability it consumes, looked up by the bearer value the uploader
    /// presents back. The capability is unique, so at most one row matches.
    pub fn delivery_for_capability(&self, capability: &str) -> Result<Option<DeliveryRecord>> {
        self.conn
            .query_row(
                "SELECT d.state, c.expires_unix, c.manifest_sha256
                 FROM release_deliveries d
                 JOIN release_capabilities c ON c.id = d.capability_id
                 WHERE d.capability_id = ?1",
                params![capability],
                |row| {
                    Ok(DeliveryRecord {
                        state: DeliveryState::parse(&row.get::<_, String>(0)?)
                            .unwrap_or(DeliveryState::Failed),
                        expires_unix: row.get::<_, i64>(1)?.max(0) as u64,
                        manifest_sha256: row.get(2)?,
                    })
                },
            )
            .optional()
            .map_err(Into::into)
    }

    /// Records a terminal delivery result. Only a `delivering` row may transition, so a stale
    /// uploader cannot overwrite a completed delivery. An identical repeated success (the same
    /// registry-confirmed manifest digest) is accepted as idempotent.
    pub fn record_delivery(
        &mut self,
        capability: &str,
        state: DeliveryState,
        digest: Option<&str>,
        detail: &str,
        at: u64,
    ) -> Result<()> {
        ensure!(
            matches!(state, DeliveryState::Delivered | DeliveryState::Failed),
            "invalid delivery result state"
        );
        let detail = clip(detail);
        let tx = self.conn.transaction()?;
        let changed = tx.execute(
            "UPDATE release_deliveries
             SET state = ?2, oci_manifest_digest = ?3, detail = ?4, updated_unix = ?5
             WHERE capability_id = ?1 AND state = 'delivering'",
            params![capability, state.as_str(), digest, detail, at as i64],
        )?;
        if changed == 0 {
            let current: Option<(String, Option<String>)> = tx
                .query_row(
                    "SELECT state, oci_manifest_digest FROM release_deliveries WHERE capability_id = ?1",
                    params![capability],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()?;
            match current {
                Some((current, recorded))
                    if current == DeliveryState::Delivered.as_str()
                        && state == DeliveryState::Delivered
                        && recorded.as_deref() == digest => {}
                Some((current, _))
                    if current == DeliveryState::Failed.as_str()
                        && state == DeliveryState::Failed => {}
                Some(_) => bail!("a different delivery result is already recorded"),
                None => bail!("no delivery is recorded for this capability"),
            }
        }
        if state == DeliveryState::Delivered {
            tx.execute(
                "INSERT OR IGNORE INTO derived_cleanup_obligations (job, request_id, created_unix)
                 SELECT job, request_id, ?2 FROM release_deliveries
                 WHERE capability_id = ?1 AND state = 'delivered'",
                params![capability, at as i64],
            )?;
            let owed: i64 = tx.query_row(
                "SELECT COUNT(*) FROM derived_cleanup_obligations o
                 JOIN release_deliveries d
                   ON d.job = o.job AND d.request_id = o.request_id
                 WHERE d.capability_id = ?1",
                params![capability],
                |row| row.get(0),
            )?;
            ensure!(
                owed == 1,
                "the committed Delivered result did not create a cleanup obligation"
            );
        }
        tx.commit()?;
        Ok(())
    }

    /// Marks every attempt a crash left in progress as failed. A restarted daemon has no live
    /// handoff for these rows, so none of them can be completed by their original uploader.
    pub fn abandon_delivering(&mut self, detail: &str, at: u64) -> Result<usize> {
        Ok(self.conn.execute(
            "UPDATE release_deliveries
             SET state = 'failed', oci_manifest_digest = NULL, detail = ?1, updated_unix = ?2
             WHERE state = 'delivering'",
            params![clip(detail), at as i64],
        )?)
    }

    /// Every attempt a crash left in `verifying`, so startup can resume it.
    pub fn release_verifying(&self) -> Result<Vec<String>> {
        let mut stmt = self.conn.prepare(
            "SELECT request_id FROM release_attempts WHERE state = 'verifying' ORDER BY started_unix, request_id",
        )?;
        Ok(stmt
            .query_map([], |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?)
    }

    /// Records the durable intent to mount before the broker is asked. The partial unique index
    /// allows one open grant per job, so a retry after a crash is reconciled rather than stacked.
    pub fn begin_device_grant(
        &mut self,
        id: &str,
        job: i64,
        request_id: &str,
        started_unix: u64,
    ) -> Result<()> {
        ensure!(
            crate::lib_contract::device_allowlist::is_lower_hex(id, 64),
            "media grant id must be 64 lowercase hex characters"
        );
        let exists: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM jobs WHERE job = ?1",
            params![job],
            |row| row.get(0),
        )?;
        ensure!(exists == 1, "unknown job {job}");
        self.conn
            .execute(
                "INSERT INTO device_grants (id, job, request_id, state, detail, started_unix)
                 VALUES (?1, ?2, ?3, 'requesting', ?4, ?5)",
                params![
                    id,
                    job,
                    request_id,
                    clip("requested a media mount grant"),
                    started_unix as i64
                ],
            )
            .with_context(|| {
                format!("recording the media grant intent for job {job} (one grant may be open)")
            })?;
        Ok(())
    }

    /// Stores the broker's mounted grant over the intent row. The broker has already validated
    /// that the grant binds this job and request; this repeats the binding before storage.
    pub fn complete_device_grant(&mut self, grant: &DeviceGrant) -> Result<()> {
        grant.validate_mounted(grant.job, &grant.request_id)?;
        let changed = self.conn.execute(
            "UPDATE device_grants SET
                 state = 'mounted',
                 detail = ?2,
                 via_port = ?3,
                 vendor_id = ?4,
                 product_id = ?5,
                 serial = ?6,
                 descriptor_sha256 = ?7,
                 block_device = ?8,
                 filesystem = ?9,
                 mount_options = ?10,
                 allowlist_policy_sha256 = ?11,
                 allowlist_sha256 = ?12,
                 started_unix = ?13
             WHERE id = ?1 AND ended_unix IS NULL",
            params![
                grant.id,
                clip(&grant.detail),
                grant.device.via_port,
                grant.device.vendor_id,
                grant.device.product_id,
                grant.device.serial,
                grant.device.descriptor_sha256,
                grant.device.block_device,
                grant.device.filesystem,
                grant.mount_options,
                grant.allowlist_policy_sha256,
                grant.allowlist_sha256,
                grant.started_unix as i64,
            ],
        )?;
        ensure!(changed == 1, "media grant {} is not open", grant.id);
        Ok(())
    }

    /// Closes one open grant. A refusal or failure that happened before a mount keeps the empty
    /// device evidence; a release keeps the evidence the mount recorded. Repeating a close is
    /// idempotent: the first end wins and the row is never reopened.
    pub fn end_device_grant(
        &mut self,
        id: &str,
        state: crate::lib_contract::device_allowlist::GrantState,
        detail: &str,
        ended_unix: u64,
    ) -> Result<()> {
        ensure!(
            state.terminal(),
            "only a terminal grant state may close a grant"
        );
        let changed = self.conn.execute(
            "UPDATE device_grants SET state = ?2, detail = ?3, ended_unix = ?4
             WHERE id = ?1 AND ended_unix IS NULL",
            params![id, state.as_str(), clip(detail), ended_unix as i64],
        )?;
        if changed == 0 {
            ensure!(self.device_grant(id)?.is_some(), "unknown media grant {id}");
        }
        Ok(())
    }

    pub fn device_grant(&self, id: &str) -> Result<Option<DeviceGrant>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, job, request_id, state, detail, via_port, vendor_id, product_id,
                        serial, descriptor_sha256, block_device, filesystem, mount_options,
                        allowlist_policy_sha256, allowlist_sha256, started_unix, ended_unix
                 FROM device_grants WHERE id = ?1",
                params![id],
                grant_row,
            )
            .optional()?)
    }

    pub fn open_grant(&self, job: i64) -> Result<Option<DeviceGrant>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, job, request_id, state, detail, via_port, vendor_id, product_id,
                        serial, descriptor_sha256, block_device, filesystem, mount_options,
                        allowlist_policy_sha256, allowlist_sha256, started_unix, ended_unix
                 FROM device_grants WHERE job = ?1 AND ended_unix IS NULL",
                params![job],
                grant_row,
            )
            .optional()?)
    }

    /// Every grant of one job, newest first, for the receipt. Never paged: the receipt is the
    /// complete evidence record.
    pub fn device_grants(&self, job: i64) -> Result<Vec<DeviceGrant>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, job, request_id, state, detail, via_port, vendor_id, product_id,
                    serial, descriptor_sha256, block_device, filesystem, mount_options,
                    allowlist_policy_sha256, allowlist_sha256, started_unix, ended_unix
             FROM device_grants WHERE job = ?1 ORDER BY started_unix DESC, rowid DESC",
        )?;
        let rows = stmt.query_map(params![job], grant_row)?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    pub fn device_grant_page(
        &self,
        job: i64,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<DeviceGrant>, bool)> {
        let mut stmt = self.conn.prepare(
            "SELECT id, job, request_id, state, detail, via_port, vendor_id, product_id,
                    serial, descriptor_sha256, block_device, filesystem, mount_options,
                    allowlist_policy_sha256, allowlist_sha256, started_unix, ended_unix
             FROM device_grants WHERE job = ?1 ORDER BY started_unix DESC, rowid DESC
             LIMIT ?2 OFFSET ?3",
        )?;
        let rows = stmt.query_map(params![job, limit as i64 + 1, offset as i64], grant_row)?;
        let mut out = Vec::new();
        let mut more = false;
        for row in rows {
            if out.len() == limit {
                more = true;
                break;
            }
            out.push(row?);
        }
        Ok((out, more))
    }

    /// Captures one device-allowlist request, serialized exactly once. The stored text is the
    /// canonical body its digest and any later decision bind; it is written with `INSERT`, never
    /// replaced, so a request ID names one immutable observation for its whole life.
    pub fn insert_device_allowlist_request(
        &mut self,
        request: &DeviceAllowlistRequest,
    ) -> Result<DeviceAllowlistRecord> {
        request.validate()?;
        let body =
            serde_json::to_string(request).context("serializing the device allowlist request")?;
        let sha256 = sha256_hex(body.as_bytes());
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO device_allowlist_requests
                 (id, job, request_sha256, request_bytes, created)
             VALUES (?1, ?2, ?3, ?4, ?5)",
            params![
                request.id,
                request.job,
                sha256,
                body,
                request.observed_unix as i64
            ],
        )?;
        // A repeated capture is not an error when it is byte-identical: the caller may retry
        // after a lost acknowledgement. Anything else is a different observation under a used ID.
        if inserted == 0 {
            let stored: String = tx.query_row(
                "SELECT request_sha256 FROM device_allowlist_requests WHERE id = ?1",
                params![request.id],
                |row| row.get(0),
            )?;
            if stored != sha256 {
                bail!(
                    "device allowlist request {} already recorded with different content",
                    request.id
                );
            }
        }
        tx.commit()?;
        self.device_allowlist_request(&request.id)?
            .context("the recorded request disappeared")
    }

    /// One stored request as the ledger holds it, with its state derived from the stored decision
    /// and the current clock. The request text is re-read and its digest re-checked, so a tampered
    /// row is refused instead of served.
    pub fn device_allowlist_request(&self, id: &str) -> Result<Option<DeviceAllowlistRecord>> {
        let row = self
            .conn
            .query_row(
                "SELECT r.request_bytes, r.request_sha256,
                        d.allowlist_sha256, d.allowlist_bytes, d.signature_hex, d.policy_id,
                        d.approver, d.key_sha256, d.entries, d.issued_unix, d.expires_unix,
                        d.imported_by_uid, d.imported_unix
                 FROM device_allowlist_requests r
                 LEFT JOIN device_allowlist_decisions d ON d.request_id = r.id
                 WHERE r.id = ?1",
                params![id],
                device_allowlist_row,
            )
            .optional()?;
        row.map(device_allowlist_record).transpose()
    }

    /// One bounded page of request IDs for a job, newest capture first.
    pub fn device_allowlist_ids(&self, job: i64, offset: u32) -> Result<(Vec<String>, bool)> {
        let mut stmt = self.conn.prepare(
            "SELECT id FROM device_allowlist_requests WHERE job = ?1
             ORDER BY created DESC, id DESC LIMIT ?2 OFFSET ?3",
        )?;
        let ids: Vec<String> = stmt
            .query_map(
                params![
                    job,
                    crate::protocol::PAGE_SIZE as i64 + 1,
                    i64::from(offset)
                ],
                |row| row.get(0),
            )?
            .collect::<rusqlite::Result<_>>()?;
        let more = ids.len() > crate::protocol::PAGE_SIZE;
        Ok((
            ids.into_iter().take(crate::protocol::PAGE_SIZE).collect(),
            more,
        ))
    }

    /// One bounded page of requests the approver may decide now, newest capture first: still
    /// pending, unexpired, captured under the policy and pinned approver key the daemon holds, by
    /// the live operator account, and not captured by the approver. The scope is filtered in SQL,
    /// so a request captured under a retired policy, key or operator account is never listed.
    pub fn device_allowlist_queue(
        &self,
        policy_sha256: &str,
        approver_key_sha256: &str,
        operator_uid: u32,
        approver_uid: u32,
        now: u64,
        offset: u32,
    ) -> Result<(Vec<DeviceAllowlistQueueEntry>, bool)> {
        let mut stmt = self.conn.prepare(
            "SELECT r.id, r.job, r.request_bytes FROM device_allowlist_requests r
             LEFT JOIN device_allowlist_decisions d ON d.request_id = r.id
             WHERE d.request_id IS NULL
               AND json_extract(r.request_bytes, '$.policy_sha256') = ?1
               AND json_extract(r.request_bytes, '$.approver_key_sha256') = ?2
               AND json_extract(r.request_bytes, '$.requested_by_uid') = ?3
               AND json_extract(r.request_bytes, '$.requested_by_uid') <> ?4
               AND json_extract(r.request_bytes, '$.expires_unix') > ?5
             ORDER BY r.created DESC, r.id DESC LIMIT ?6 OFFSET ?7",
        )?;
        let rows = stmt.query_map(
            params![
                policy_sha256,
                approver_key_sha256,
                i64::from(operator_uid),
                i64::from(approver_uid),
                now as i64,
                crate::protocol::PAGE_SIZE as i64 + 1,
                i64::from(offset)
            ],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                ))
            },
        )?;
        let mut entries = Vec::new();
        let mut more = false;
        for row in rows {
            if entries.len() == crate::protocol::PAGE_SIZE {
                more = true;
                break;
            }
            let (id, job, body) = row?;
            // The requester comes from the same stored bytes a decision binds, never from a
            // second column that could drift.
            let request: DeviceAllowlistRequest =
                serde_json::from_str(&body).context("reading stored device allowlist request")?;
            entries.push(DeviceAllowlistQueueEntry {
                id,
                job,
                requested_by_uid: request.requested_by_uid,
            });
        }
        Ok((entries, more))
    }

    /// Every request of one job, newest first, for the receipt. Never paged: the receipt is the
    /// complete evidence record.
    pub fn device_allowlist_requests(&self, job: i64) -> Result<Vec<DeviceAllowlistRecord>> {
        let mut stmt = self.conn.prepare(
            "SELECT r.request_bytes, r.request_sha256,
                    d.allowlist_sha256, d.allowlist_bytes, d.signature_hex, d.policy_id,
                    d.approver, d.key_sha256, d.entries, d.issued_unix, d.expires_unix,
                    d.imported_by_uid, d.imported_unix
             FROM device_allowlist_requests r
             LEFT JOIN device_allowlist_decisions d ON d.request_id = r.id
             WHERE r.job = ?1 ORDER BY r.created DESC, r.id DESC",
        )?;
        let rows = stmt.query_map(params![job], device_allowlist_row)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(device_allowlist_record(row?)?);
        }
        Ok(out)
    }

    /// Records an imported signed allowlist. The request digest is taken from the stored request
    /// and must match, and the request must not already have a decision, so the insert is one
    /// atomic statement: either both checks pass and the exact signed body is stored, or nothing
    /// is written. Expiry and signer trust are decided by the service before it calls this.
    pub fn insert_device_allowlist_decision(
        &mut self,
        request_sha256: &str,
        decision: &AllowlistDecision,
    ) -> Result<()> {
        ensure!(
            crate::lib_contract::device_allowlist::is_lower_hex(request_sha256, 64)
                && decision.allowlist_sha256.len() == 64
                && decision.signature_hex.len() == 128,
            "the device allowlist decision digests are invalid"
        );
        let inserted = self.conn.execute(
            "INSERT INTO device_allowlist_decisions
                 (request_id, request_sha256, allowlist_sha256, allowlist_bytes, signature_hex,
                  policy_id, approver, key_sha256, entries, issued_unix, expires_unix,
                  imported_by_uid, imported_unix)
             SELECT r.id, r.request_sha256, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11
             FROM device_allowlist_requests r
             WHERE r.request_sha256 = ?12
               AND NOT EXISTS (
                   SELECT 1 FROM device_allowlist_decisions d WHERE d.request_id = r.id
               )",
            params![
                decision.allowlist_sha256,
                decision.allowlist_bytes,
                decision.signature_hex,
                decision.policy_id,
                decision.approver,
                decision.key_sha256,
                decision.entries as i64,
                decision.issued_unix as i64,
                decision.expires_unix as i64,
                decision.imported_by_uid,
                decision.imported_unix as i64,
                request_sha256,
            ],
        )?;
        if inserted == 0 {
            bail!(
                "the device allowlist decision does not bind the stored request, or one is already recorded"
            );
        }
        Ok(())
    }

    /// Open intents and mounts, for startup reconciliation against the broker.
    pub fn open_device_grants(&self) -> Result<Vec<(i64, String)>> {
        let mut stmt = self.conn.prepare(
            "SELECT job, id FROM device_grants WHERE ended_unix IS NULL ORDER BY started_unix, rowid",
        )?;
        let rows = stmt.query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?;
        Ok(rows.collect::<rusqlite::Result<Vec<_>>>()?)
    }

    /// The open audit hold, if any. A hold recorded in an earlier boot remains open until an
    /// authenticated clearance closes it; a restart or reboot never clears it.
    pub fn open_audit_hold(&self) -> Result<Option<AuditHold>> {
        Ok(self
            .conn
            .query_row(
                "SELECT id, boot_id, detected_unix, reason, detail, job, stage
                 FROM audit_holds WHERE cleared_unix IS NULL
                 ORDER BY detected_unix DESC, rowid DESC LIMIT 1",
                [],
                audit_hold_row,
            )
            .optional()?)
    }

    /// Records the durable hold before any work is stopped. Repeated observations while the same
    /// hold is open return it rather than creating a second hold; a hold that was cleared stays
    /// cleared and a later critical observation records a new one. The active job and its stage
    /// are captured so the interruption is attributable even if the daemon restarts.
    pub fn ensure_audit_hold(
        &mut self,
        boot_id: &str,
        reason: &str,
        detail: &str,
        evidence: &str,
    ) -> Result<AuditHold> {
        ensure!(
            !boot_id.is_empty() && crate::lib_contract::audit::valid_boot_id(boot_id),
            "audit hold needs the current boot id"
        );
        ensure!(
            evidence.len() <= crate::lib_contract::audit::HEALTH_MAX_BYTES as usize,
            "audit hold evidence exceeds its bound"
        );
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        if let Some(hold) = tx
            .query_row(
                "SELECT id, boot_id, detected_unix, reason, detail, job, stage
                 FROM audit_holds WHERE cleared_unix IS NULL
                 ORDER BY detected_unix DESC, rowid DESC LIMIT 1",
                [],
                audit_hold_row,
            )
            .optional()?
        {
            tx.commit()?;
            return Ok(hold);
        }
        let active: Option<(i64, String)> = tx
            .query_row(
                "SELECT job, processing FROM jobs
                 WHERE processing NOT IN ('reported', 'failed', 'cancelled')
                 ORDER BY job DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let (job, stage) = match active {
            Some((job, stage)) => (Some(job), stage),
            None => (None, "idle".to_owned()),
        };
        let id = format!("hold-{}", fsutil::random_hex(8));
        let reason = clip(reason);
        let detail = clip(detail);
        tx.execute(
            "INSERT INTO audit_holds
             (id, boot_id, detected_unix, reason, detail, job, stage, evidence)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                id,
                boot_id,
                fsutil::unix_now(),
                reason,
                detail,
                job,
                stage,
                evidence
            ],
        )?;
        let hold = tx.query_row(
            "SELECT id, boot_id, detected_unix, reason, detail, job, stage
             FROM audit_holds WHERE id = ?1",
            params![id],
            audit_hold_row,
        )?;
        tx.commit()?;
        Ok(hold)
    }

    /// Closes one open hold with an authenticated, single-use clearance. The clearance row and
    /// the hold's cleared fields commit together, so a replay finds the hold closed and the
    /// clearance unique constraint refuses a second record for the same hold.
    pub fn clear_audit_hold(
        &mut self,
        imported: &crate::lib_contract::audit::ImportedAuditClearance,
    ) -> Result<AuditHold> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let hold = tx
            .query_row(
                "SELECT id, boot_id, detected_unix, reason, detail, job, stage
                 FROM audit_holds WHERE id = ?1 AND cleared_unix IS NULL",
                params![imported.clearance.hold_id],
                audit_hold_row,
            )
            .optional()?
            .with_context(|| format!("audit hold {} is not open", imported.clearance.hold_id))?;
        ensure!(
            imported.clearance_sha256.len() == 64
                && imported.signature_hex.len() == 128
                && imported.clearance_sha256 == sha256_hex(imported.clearance_bytes.as_bytes()),
            "clearance evidence does not match its signed body"
        );
        ensure!(
            imported.boot_id == imported.clearance.boot_id,
            "clearance is not bound to the current boot"
        );
        let clearance_id = format!("clearance-{}", fsutil::random_hex(8));
        tx.execute(
            "INSERT INTO audit_clearances
             (id, hold_id, clearance_sha256, clearance_bytes, signature_hex, st_name,
              key_sha256, boot_id, recovery_last_record_unix, recovery_checked_unix,
              imported_by_uid, imported_unix)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                clearance_id,
                hold.id,
                imported.clearance_sha256,
                imported.clearance_bytes,
                imported.signature_hex,
                imported.st_name,
                imported.key_sha256,
                imported.boot_id,
                imported.clearance.recovery_last_record_unix as i64,
                imported.recovery_checked_unix as i64,
                i64::from(imported.imported_by_uid),
                imported.imported_unix as i64,
            ],
        )?;
        tx.execute(
            "UPDATE audit_holds
             SET cleared_unix = ?2, clearance_id = ?3, cleared_by_uid = ?4
             WHERE id = ?1 AND cleared_unix IS NULL",
            params![
                hold.id,
                imported.imported_unix,
                clearance_id,
                i64::from(imported.imported_by_uid)
            ],
        )?;
        let hold = tx.query_row(
            "SELECT id, boot_id, detected_unix, reason, detail, job, stage
             FROM audit_holds WHERE id = ?1",
            params![hold.id],
            audit_hold_row,
        )?;
        tx.commit()?;
        Ok(hold)
    }
}

/// One durable audit hold. `view` carries what the console and protocol expose; the raw evidence
/// and clearance linkage stay available to the daemon.
#[derive(Clone, Debug)]
pub struct AuditHold {
    pub id: String,
    pub boot_id: String,
    pub detected_unix: u64,
    pub reason: String,
    pub detail: String,
    pub job: Option<i64>,
    pub stage: String,
}

impl AuditHold {
    pub fn view(&self) -> crate::lib_contract::audit::AuditHoldView {
        crate::lib_contract::audit::AuditHoldView {
            id: self.id.clone(),
            boot_id: self.boot_id.clone(),
            detected_unix: self.detected_unix,
            reason: self.reason.clone(),
            detail: self.detail.clone(),
            job: self.job,
            stage: self.stage.clone(),
        }
    }
}

fn audit_hold_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AuditHold> {
    Ok(AuditHold {
        id: row.get(0)?,
        boot_id: row.get(1)?,
        detected_unix: row.get::<_, i64>(2)?.max(0) as u64,
        reason: row.get(3)?,
        detail: row.get(4)?,
        job: row.get(5)?,
        stage: row.get(6)?,
    })
}

/// The digest the stored request text is bound by, and the one a decision must name.
fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The canonical request body and the digest a decision's `request_sha256` must name. Kept next
/// to the store so a service and the ledger cannot disagree about what was serialized.
fn waiver_request_body(request: &WaiverRequest) -> Result<(String, String)> {
    let body = serde_json::to_string(request).context("serializing waiver request")?;
    let digest = sha256_hex(body.as_bytes());
    Ok((body, digest))
}

/// The canonical release request body and the digest a decision's `request_sha256` must name.
fn release_request_body(request: &ReleaseRequest) -> Result<(String, String)> {
    let body = serde_json::to_string(request).context("serializing release request")?;
    let digest = sha256_hex(body.as_bytes());
    Ok((body, digest))
}

/// One stored device-allowlist request joined with its decision, if any, before decoding.
type DeviceAllowlistRow = (
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
    Option<i64>,
);

fn device_allowlist_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceAllowlistRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
        row.get(11)?,
        row.get(12)?,
    ))
}

/// Decodes one stored request. The request digest is re-checked against the stored text, so a
/// tampered row is refused rather than served, and the state is derived from the stored decision
/// and the current clock, never from a second column.
fn device_allowlist_record(row: DeviceAllowlistRow) -> Result<DeviceAllowlistRecord> {
    let (
        body,
        request_sha256,
        allowlist_sha256,
        allowlist_bytes,
        signature_hex,
        policy_id,
        approver,
        key_sha256,
        entries,
        issued_unix,
        expires_unix,
        imported_by_uid,
        imported_unix,
    ) = row;
    if sha256_hex(body.as_bytes()) != request_sha256 {
        bail!("stored device allowlist request digest does not match its body");
    }
    let request: DeviceAllowlistRequest =
        serde_json::from_str(&body).context("reading stored device allowlist request")?;
    request.validate()?;
    let decision = match (
        allowlist_sha256,
        allowlist_bytes,
        signature_hex,
        policy_id,
        approver,
        key_sha256,
        entries,
        issued_unix,
        expires_unix,
        imported_by_uid,
        imported_unix,
    ) {
        (
            Some(allowlist_sha256),
            Some(allowlist_bytes),
            Some(signature_hex),
            Some(policy_id),
            Some(approver),
            Some(key_sha256),
            Some(entries),
            Some(issued_unix),
            Some(expires_unix),
            Some(imported_by_uid),
            Some(imported_unix),
        ) => Some(AllowlistDecision {
            allowlist_sha256,
            allowlist_bytes,
            signature_hex,
            policy_id,
            approver,
            key_sha256,
            entries: entries.max(0) as usize,
            issued_unix: issued_unix.max(0) as u64,
            expires_unix: expires_unix.max(0) as u64,
            imported_by_uid: imported_by_uid.max(0) as u32,
            imported_unix: imported_unix.max(0) as u64,
        }),
        (None, None, None, None, None, None, None, None, None, None, None) => None,
        _ => bail!(
            "device allowlist decision for {} is stored incompletely",
            request.id
        ),
    };
    let state = request.state(decision.is_some(), fsutil::unix_now().max(0) as u64);
    Ok(DeviceAllowlistRecord {
        request,
        request_sha256,
        request_json: body,
        state,
        decision,
    })
}

/// Decodes one stored object row. Shared by the full receipt read and the paged RPC read so the
/// two can never disagree about what a row means.
fn object_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<ObjectRecord> {
    let kind: String = row.get(4)?;
    let coverage: String = row.get(7)?;
    let ancestry: String = row.get(2)?;
    let evidence: String = row.get(10)?;
    Ok(ObjectRecord {
        file_seq: row.get::<_, i64>(0)? as usize,
        object_id: row.get::<_, i64>(1)? as u32,
        ancestry: serde_json::from_str(&ancestry).unwrap_or_default(),
        relpath: row.get(3)?,
        kind: if kind == "container" {
            crate::lib_contract::ObjectKind::Container
        } else {
            crate::lib_contract::ObjectKind::Leaf
        },
        bytes: row.get::<_, i64>(5)? as u64,
        sha256: row.get(6)?,
        coverage: parse_coverage(&coverage).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, e.into())
        })?,
        detection: row.get::<_, i64>(8)? != 0,
        detail: row.get(9)?,
        evidence: serde_json::from_str(&evidence).map_err(|e| {
            rusqlite::Error::FromSqlConversionFailure(10, rusqlite::types::Type::Text, Box::new(e))
        })?,
    })
}

fn grant_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<DeviceGrant> {
    let state_text: String = row.get(3)?;
    let state = GrantState::parse(&state_text).ok_or_else(|| {
        rusqlite::Error::FromSqlConversionFailure(
            3,
            rusqlite::types::Type::Text,
            anyhow::anyhow!("unknown media grant state {state_text}").into(),
        )
    })?;
    let device = DeviceEvidence {
        via_port: row.get(5)?,
        vendor_id: row.get(6)?,
        product_id: row.get(7)?,
        serial: row.get(8)?,
        descriptor_sha256: row.get(9)?,
        block_device: row.get(10)?,
        filesystem: row.get(11)?,
    };
    Ok(DeviceGrant {
        id: row.get(0)?,
        job: row.get(1)?,
        request_id: row.get(2)?,
        state,
        detail: row.get(4)?,
        device,
        mount_options: row.get(12)?,
        allowlist_policy_sha256: row.get(13)?,
        allowlist_sha256: row.get(14)?,
        started_unix: row.get::<_, i64>(15)? as u64,
        ended_unix: row.get::<_, Option<i64>>(16)?.map(|value| value as u64),
    })
}

const DETAIL_LIMIT: usize = 1024;
const MAX_ANCESTRY: usize = 4096;

fn clip(text: &str) -> String {
    let text = crate::protocol::terminal_text(text);
    if text.len() <= DETAIL_LIMIT {
        return text;
    }
    let mut end = DETAIL_LIMIT;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}...", &text[..end])
}

fn transition_allowed(from: Processing, to: Processing) -> bool {
    use Processing::*;
    // A daemon restart resumes from the last durable checkpoint, so a rerun may re-enter the
    // current or any later non-terminal phase and recompute it rather than trusting partial output.
    if from == to {
        return !from.terminal();
    }
    match to {
        // A cancel that lands before the scan starts still has to be recorded truthfully.
        Cancelled => !from.terminal() && from != Reported,
        Failed => !from.terminal(),
        Staging => matches!(
            from,
            Selected | CapacityHeld | Staged | Extracting | Extracted | Frozen | Scanning
        ),
        CapacityHeld => matches!(from, CapacityHeld),
        Staged => matches!(from, Staging | Extracting | Extracted | Frozen | Scanning),
        Extracting => matches!(from, Staged | Extracted | Frozen | Scanning),
        Extracted => matches!(from, Extracting | Frozen | Scanning),
        Frozen => matches!(from, Extracted | Scanning),
        Scanning => matches!(from, Frozen),
        Reported => matches!(from, Scanning),
        Selected => false,
    }
}

fn parse_processing(text: &str) -> Result<Processing> {
    Ok(match text {
        "selected" => Processing::Selected,
        "staging" => Processing::Staging,
        "staged" => Processing::Staged,
        "extracting" => Processing::Extracting,
        "extracted" => Processing::Extracted,
        "frozen" => Processing::Frozen,
        "scanning" => Processing::Scanning,
        "reported" => Processing::Reported,
        "capacity_held" => Processing::CapacityHeld,
        "failed" => Processing::Failed,
        "cancelled" => Processing::Cancelled,
        other => bail!("unknown processing state {other}"),
    })
}

pub fn parse_coverage(text: &str) -> Result<Coverage> {
    Ok(match text {
        "complete_configured_inspection" => Coverage::CompleteConfiguredInspection,
        "partial" => Coverage::Partial,
        "opaque" => Coverage::Opaque,
        "unprocessed" => Coverage::Unprocessed,
        other => bail!("unknown coverage {other}"),
    })
}

pub fn parse_disposition(text: &str) -> Result<Disposition> {
    Ok(match text {
        "held" => Disposition::Held,
        "awaiting_authorization" => Disposition::AwaitingAuthorization,
        other => bail!("unknown disposition {other}"),
    })
}

pub fn processing_text(processing: Processing) -> &'static str {
    match processing {
        Processing::Selected => "selected",
        Processing::Staging => "staging",
        Processing::Staged => "staged",
        Processing::Extracting => "extracting",
        Processing::Extracted => "extracted",
        Processing::Frozen => "frozen",
        Processing::Scanning => "scanning",
        Processing::Reported => "reported",
        Processing::CapacityHeld => "capacity_held",
        Processing::Failed => "failed",
        Processing::Cancelled => "cancelled",
    }
}

pub fn coverage_text(coverage: Coverage) -> &'static str {
    match coverage {
        Coverage::CompleteConfiguredInspection => "complete_configured_inspection",
        Coverage::Partial => "partial",
        Coverage::Opaque => "opaque",
        Coverage::Unprocessed => "unprocessed",
    }
}

pub fn disposition_text(disposition: Disposition) -> &'static str {
    match disposition {
        Disposition::Held => "held",
        Disposition::AwaitingAuthorization => "awaiting_authorization",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::EffectiveConfig;
    use portstamp::waiver::WaiverDecision;

    fn ledger() -> (tempfile::TempDir, Ledger) {
        let dir = tempfile::tempdir().expect("temporary ledger directory");
        let ledger = Ledger::open(&dir.path().join("ledger.sqlite")).expect("opening ledger");
        (dir, ledger)
    }

    fn job(ledger: &mut Ledger, n: usize) -> i64 {
        let files: Vec<JobFile> = (0..n)
            .map(|seq| JobFile {
                seq,
                token: format!("t{seq}"),
                name: format!("f{seq}"),
                bytes: 1,
                sha256: String::new(),
                dev: 1,
                ino: seq as u64 + 1,
            })
            .collect();
        ledger
            .create_job("req", 1000, &files)
            .expect("creating job")
    }

    fn failed(detail: &str) -> Outcome {
        Outcome {
            processing: Processing::Failed,
            coverage: Coverage::Unprocessed,
            disposition: Disposition::Held,
            detail: detail.into(),
            snapshot: crate::scan::Snapshot {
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
                backend: None,
            },
            effective: EffectiveConfig {
                max_file_bytes: 0,
                chunk_bytes: None,
                chunk_scan_budget_bytes: None,
                chunk_overlap: 0,
                max_definitions_age_secs: 0,
                worker_timeout_secs: 0,
                scan_workers: 1,
                clamscan_flags: Vec::new(),
                backend: None,
                chunk_backend: None,
                clamd_cpu_budget_secs: None,
                whole_scan_address_space_bytes: None,
                chunk_scan_address_space_bytes: None,
                extraction: crate::lib_contract::ExtractLimits::default(),
            },
            decision: "none".into(),
            reasons: Vec::new(),
        }
    }

    #[test]
    fn tracked_job_keeps_its_terminal_state_while_another_runs() {
        let (_dir, mut ledger) = ledger();
        let first = job(&mut ledger, 1);
        ledger
            .finish(first, &failed("first done"))
            .expect("finishing first");
        let none: Option<i64> = None;
        assert_eq!(ledger.active_job().expect("active job"), none);
        assert!(ledger.active_summary().expect("active summary").is_none());

        let second = job(&mut ledger, 2);
        assert_eq!(ledger.active_job().expect("active job"), Some(second));
        assert_eq!(
            ledger
                .active_summary()
                .expect("active summary")
                .map(|s| s.job),
            Some(second)
        );
        let tracked = ledger
            .job(first)
            .expect("looking up job")
            .expect("first job exists");
        assert_eq!(tracked.job, first);
        assert_eq!(tracked.processing, Processing::Failed);
        assert_eq!(tracked.detail, "first done");
        assert_eq!(
            ledger
                .job(second)
                .expect("looking up job")
                .expect("second job")
                .processing,
            Processing::Staging
        );
        let missing: Option<JobSummary> = None;
        assert_eq!(ledger.job(second + 100).expect("looking up job"), missing);
    }

    fn waiver_request(id: &str, job: i64) -> WaiverRequest {
        WaiverRequest {
            format: crate::lib_contract::waiver::REQUEST_FORMAT.into(),
            id: id.into(),
            job,
            job_request: "req".into(),
            requested_by_uid: 1000,
            requested_unix: 1,
            policy_id: "policy-1".into(),
            policy_sha256: "c".repeat(64),
            approver_key_sha256: "b".repeat(64),
            evidence_sha256: "e".repeat(64),
            originals: vec![crate::lib_contract::waiver::WaiverOriginal {
                name: "dump.sql".into(),
                bytes: 10,
                sha256: "a".repeat(64),
                hold_reasons: vec![crate::protocol::HoldReason::IntentionalChunking],
            }],
            input: crate::lib_contract::waiver::WaiverInput {
                file_class: "sql dump".into(),
                data_owner: "owner".into(),
                recipient: "recipient".into(),
                destination: "destination".into(),
                business_need: "need".into(),
                safer_route: "none".into(),
                safeguards: "safeguards".into(),
            },
        }
    }

    fn decision(request: &WaiverRequest, digest: &str) -> WaiverDecision {
        WaiverDecision {
            format: crate::lib_contract::waiver::DECISION_FORMAT.into(),
            request_id: request.id.clone(),
            request_sha256: digest.into(),
            policy_id: request.policy_id.clone(),
            outcome: crate::lib_contract::waiver::DecisionOutcome::Approved,
            justification: "approved".into(),
            issued_unix: 2,
            expires_unix: 3,
        }
    }

    fn imported(decision: WaiverDecision) -> ImportedDecision {
        let signed_json = serde_json::to_string(&decision).expect("decision body");
        ImportedDecision {
            decision,
            signed_json,
            signature_hex: "ab".into(),
            approver: "approver".into(),
            key_sha256: "b".repeat(64),
            imported_by_uid: 1001,
            imported_unix: 4,
        }
    }

    #[test]
    fn waiver_request_is_stored_once_and_read_back_verbatim() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        let request = waiver_request("waiver-1", job);
        let (body, digest) = waiver_request_body(&request).expect("canonical body");
        let record = ledger
            .insert_waiver_request(&request)
            .expect("capturing request");
        assert_eq!(record.request_sha256, digest);
        assert!(record.decision.is_none());

        let stored = ledger
            .waiver("waiver-1")
            .expect("reading request")
            .expect("request exists");
        assert_eq!(stored.request_sha256, digest);
        assert_eq!(
            serde_json::to_string(&stored.request).expect("reserializing"),
            body
        );
        assert!(stored.decision.is_none());

        // A retry with identical bytes is accepted; a different claim under the same ID is not.
        ledger
            .insert_waiver_request(&request)
            .expect("identical retry");
        let mut changed = request.clone();
        changed.input.destination = "elsewhere".into();
        assert!(ledger.insert_waiver_request(&changed).is_err());
        assert_eq!(
            ledger
                .waiver("waiver-1")
                .expect("reading request")
                .expect("request exists")
                .request
                .input
                .destination,
            "destination"
        );
        assert!(ledger.waiver("absent").expect("reading request").is_none());
    }

    #[test]
    fn waiver_decision_binds_the_stored_request_digest_once() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        let request = waiver_request("waiver-1", job);
        let record = ledger
            .insert_waiver_request(&request)
            .expect("capturing request");

        let wrong = imported(decision(&request, &"0".repeat(64)));
        assert!(ledger.insert_waiver_decision(&wrong).is_err());
        assert!(
            ledger
                .waiver("waiver-1")
                .expect("reading request")
                .expect("request exists")
                .decision
                .is_none()
        );

        let signed = imported(decision(&request, &record.request_sha256));
        let exact = signed.signed_json.clone();
        ledger
            .insert_waiver_decision(&signed)
            .expect("importing decision");
        // A second decision for the same request is refused, never replaced.
        let mut replay = signed;
        replay.signature_hex = "cd".into();
        assert!(ledger.insert_waiver_decision(&replay).is_err());

        let stored = ledger
            .waiver("waiver-1")
            .expect("reading request")
            .expect("request exists")
            .decision
            .expect("decision recorded");
        assert_eq!(stored.approver, "approver");
        assert_eq!(stored.key_sha256, "b".repeat(64));
        assert_eq!(stored.imported_by_uid, 1001);
        assert_eq!(stored.imported_unix, 4);
        assert_eq!(
            stored.decision.outcome,
            crate::lib_contract::waiver::DecisionOutcome::Approved
        );
        assert_eq!(stored.signed_json, exact);
        assert_eq!(stored.signature_hex, "ab");
    }

    #[test]
    fn waiver_ids_page_is_bounded_and_scoped_to_the_job() {
        let (_dir, mut ledger) = ledger();
        let other = job(&mut ledger, 1);
        let job = job(&mut ledger, 1);
        for n in 0..(crate::protocol::PAGE_SIZE + 1) {
            ledger
                .insert_waiver_request(&waiver_request(&format!("waiver-{n:02}"), job))
                .expect("capturing request");
        }
        ledger
            .insert_waiver_request(&waiver_request("waiver-other", other))
            .expect("capturing request");
        let (first, more) = ledger.waiver_ids(job, 0).expect("first page");
        assert_eq!(first.len(), crate::protocol::PAGE_SIZE);
        assert!(more);
        let (second, more) = ledger
            .waiver_ids(job, crate::protocol::PAGE_SIZE as u32)
            .expect("second page");
        assert_eq!(second.len(), 1);
        assert!(!more);
        assert!(!first.iter().chain(&second).any(|id| id == "waiver-other"));
        let (empty, more) = ledger.waiver_ids(job, 1_000).expect("past the end");
        assert!(empty.is_empty());
        assert!(!more);
    }

    #[test]
    fn existing_v3_ledger_gains_waiver_tables_without_a_version_change() {
        let dir = tempfile::tempdir().expect("temporary ledger directory");
        let path = dir.path().join("ledger.sqlite");
        {
            let conn = Connection::open(&path).expect("creating v3 ledger");
            conn.execute_batch(SCHEMA).expect("v3 schema");
            conn.pragma_update(None, "user_version", 3)
                .expect("v3 version");
            conn.execute(
                "INSERT INTO jobs (request_id, peer_uid, processing, coverage, disposition, detail, done, total, created, updated)
                 VALUES ('req', 1000, 'staging', 'unprocessed', 'held', 'selected', 0, 1, 1, 1)",
                [],
            )
            .expect("v3 job row");
        }
        let mut ledger = Ledger::open(&path).expect("opening v3 ledger");
        assert_eq!(
            ledger
                .job(1)
                .expect("reading v3 job")
                .expect("job exists")
                .processing,
            Processing::Staging
        );
        ledger
            .insert_waiver_request(&waiver_request("waiver-1", 1))
            .expect("capturing request");
        ledger
            .insert_release_request(&release_request("release-1", 1))
            .expect("capturing release request");
        ledger
            .begin_device_grant(&"a".repeat(64), 1, "req", 1)
            .expect("recording a media grant intent");
        drop(ledger);
        let conn = Connection::open(&path).expect("reopening v3 ledger");
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .expect("version");
        assert_eq!(version, 3);
    }

    fn release_request(id: &str, job: i64) -> crate::lib_contract::release::ReleaseRequest {
        crate::lib_contract::release::ReleaseRequest {
            format: crate::lib_contract::release::REQUEST_FORMAT.into(),
            id: id.into(),
            job,
            job_request: "req".into(),
            requested_by_uid: 1000,
            requested_unix: 1,
            policy_id: "release-policy-1".into(),
            policy_sha256: "c".repeat(64),
            approver_key_sha256: "b".repeat(64),
            manifest_sha256: "d".repeat(64),
            scan_sha256: "e".repeat(64),
            definitions_digest: "f".repeat(64),
            original_count: 1,
            derived_count: 0,
            coverage: crate::protocol::Coverage::CompleteConfiguredInspection,
            disposition: crate::protocol::Disposition::Held,
            scan_decision: "fresh".into(),
            scheme: Some("s3".into()),
            input: crate::lib_contract::release::ReleaseInput {
                destination: "s3://approved".into(),
                justification: "approved migration".into(),
            },
            preflight: None,
        }
    }

    fn passing_preflight(
        nonce: &str,
    ) -> (
        portstamp::preflight::PreflightRow,
        portstamp::preflight::PreflightBlock,
    ) {
        let evidence = "{\"scheme\":\"s3\",\"status\":200}".to_string();
        let evidence_sha256 = hex::encode(sha2::Sha256::digest(evidence.as_bytes()));
        let row = portstamp::preflight::PreflightRow {
            nonce: nonce.into(),
            job: 1,
            profile: "lab-s3".into(),
            scheme: "s3".into(),
            destination: "s3://approved".into(),
            verdict: portstamp::preflight::PreflightVerdict::Pass,
            detail: String::new(),
            evidence,
            evidence_sha256: evidence_sha256.clone(),
            uploader_uid: 2000,
            observed_unix: 2,
            expires_unix: 2 + portstamp::preflight::PREFLIGHT_TTL_SECS,
            request_id: None,
        };
        let block = portstamp::preflight::PreflightBlock {
            format: portstamp::preflight::PREFLIGHT_FORMAT.into(),
            nonce: nonce.into(),
            profile: "lab-s3".into(),
            scheme: "s3".into(),
            destination: "s3://approved".into(),
            verdict: portstamp::preflight::PreflightVerdict::Pass,
            evidence_sha256,
            observed_unix: 2,
            expires_unix: 2 + portstamp::preflight::PREFLIGHT_TTL_SECS,
        };
        (row, block)
    }

    fn with_preflight(
        ledger: &mut Ledger,
        mut request: crate::lib_contract::release::ReleaseRequest,
        nonce: &str,
    ) -> crate::lib_contract::release::ReleaseRequest {
        let (row, block) = passing_preflight(nonce);
        ledger
            .insert_release_preflight(&row)
            .expect("recording preflight");
        request.preflight = Some(block);
        request
    }

    fn release_decision(
        request: &crate::lib_contract::release::ReleaseRequest,
        digest: &str,
        outcome: crate::lib_contract::release::ReleaseOutcome,
    ) -> crate::lib_contract::release::ReleaseDecision {
        crate::lib_contract::release::ReleaseDecision {
            format: crate::lib_contract::release::DECISION_FORMAT.into(),
            request_id: request.id.clone(),
            request_sha256: digest.into(),
            policy_id: request.policy_id.clone(),
            outcome,
            destination: request.input.destination.clone(),
            scheme: Some("s3".into()),
            acknowledged_scheme: (outcome
                == crate::lib_contract::release::ReleaseOutcome::Approved)
                .then(|| "s3".into()),
            justification: "approved".into(),
            issued_unix: 2,
            expires_unix: 100,
        }
    }

    fn imported_release(
        decision: crate::lib_contract::release::ReleaseDecision,
    ) -> crate::lib_contract::release::ImportedReleaseDecision {
        let signed_json = serde_json::to_string(&decision).expect("decision body");
        crate::lib_contract::release::ImportedReleaseDecision {
            decision,
            signed_json,
            signature_hex: "ab".repeat(64),
            approver: "release-approver".into(),
            key_sha256: "b".repeat(64),
            imported_by_uid: 1001,
            imported_unix: 4,
        }
    }

    #[test]
    fn release_request_is_stored_once_and_starts_pending() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        let request = release_request("release-1", job);
        let (body, digest) = release_request_body(&request).expect("canonical body");
        let record = ledger
            .insert_release_request(&request)
            .expect("capturing request");
        assert_eq!(record.request_sha256, digest);
        assert_eq!(
            record.status.state,
            crate::lib_contract::release::ReleaseState::Pending
        );
        assert!(record.decision.is_none());
        assert_eq!(record.request_json, body);

        ledger
            .insert_release_request(&request)
            .expect("identical retry");
        let mut changed = request.clone();
        changed.input.destination = "s3://elsewhere".into();
        assert!(ledger.insert_release_request(&changed).is_err());
        assert_eq!(
            ledger
                .latest_release(job)
                .expect("reading request")
                .expect("request exists")
                .request
                .input
                .destination,
            "s3://approved"
        );
        assert!(
            ledger
                .release_status(job)
                .expect("reading status")
                .expect("request exists")
                .capability_expires_unix
                .is_none()
        );
        assert!(ledger.release("absent").expect("reading request").is_none());
    }

    #[test]
    fn release_decision_binds_the_request_digest_once_and_sets_the_intent() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        let request = release_request("release-1", job);
        let record = ledger
            .insert_release_request(&request)
            .expect("capturing request");

        let wrong = imported_release(release_decision(
            &request,
            &"0".repeat(64),
            crate::lib_contract::release::ReleaseOutcome::Approved,
        ));
        assert!(ledger.insert_release_decision(&wrong).is_err());
        assert!(
            ledger
                .release("release-1")
                .expect("reading request")
                .expect("request exists")
                .decision
                .is_none()
        );

        let signed = imported_release(release_decision(
            &request,
            &record.request_sha256,
            crate::lib_contract::release::ReleaseOutcome::Approved,
        ));
        let exact = signed.signed_json.clone();
        ledger
            .insert_release_decision(&signed)
            .expect("importing decision");
        let stored = ledger
            .release("release-1")
            .expect("reading request")
            .expect("request exists");
        assert_eq!(
            stored.status.state,
            crate::lib_contract::release::ReleaseState::Verifying
        );
        let decision = stored.decision.expect("decision recorded");
        assert_eq!(decision.signed_json, exact);
        assert_eq!(decision.imported_by_uid, 1001);
        // A second decision for the same request is refused, never replaced.
        let mut replay = signed;
        replay.signature_hex = "cd".repeat(64);
        assert!(ledger.insert_release_decision(&replay).is_err());
    }

    #[test]
    fn denied_release_decision_concludes_without_verification() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        let request = release_request("release-1", job);
        let record = ledger
            .insert_release_request(&request)
            .expect("capturing request");
        ledger
            .insert_release_decision(&imported_release(release_decision(
                &request,
                &record.request_sha256,
                crate::lib_contract::release::ReleaseOutcome::Denied,
            )))
            .expect("importing denial");
        assert_eq!(
            ledger
                .release("release-1")
                .expect("reading request")
                .expect("request exists")
                .status
                .state,
            crate::lib_contract::release::ReleaseState::Denied
        );
        assert!(
            ledger
                .release_verifying()
                .expect("reading intents")
                .is_empty()
        );
    }

    #[test]
    fn release_capability_is_one_shot_and_bound_to_the_attempt() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        let request = release_request("release-1", job);
        let record = ledger
            .insert_release_request(&request)
            .expect("capturing request");
        let expires = fsutil::unix_now().max(0) as u64 + 3600;
        // Nothing may be issued before verification is due.
        assert!(
            ledger
                .issue_capability("release-1", &"a".repeat(64), "d", "dest", 5, expires)
                .is_err()
        );
        ledger
            .insert_release_decision(&imported_release(release_decision(
                &request,
                &record.request_sha256,
                crate::lib_contract::release::ReleaseOutcome::Approved,
            )))
            .expect("importing decision");
        assert_eq!(
            ledger.release_verifying().expect("reading intents"),
            vec!["release-1".to_owned()]
        );
        ledger
            .issue_capability(
                "release-1",
                &"a".repeat(64),
                &request.manifest_sha256,
                &request.input.destination,
                5,
                expires,
            )
            .expect("issuing capability");
        let status = ledger
            .release("release-1")
            .expect("reading request")
            .expect("request exists")
            .status;
        assert_eq!(
            status.state,
            crate::lib_contract::release::ReleaseState::Issued
        );
        assert_eq!(status.capability_expires_unix, Some(expires));
        // An identical retry is idempotent; a different binding is refused.
        ledger
            .issue_capability(
                "release-1",
                &"b".repeat(64),
                &request.manifest_sha256,
                &request.input.destination,
                5,
                expires,
            )
            .expect("identical capability retry");
        assert!(
            ledger
                .issue_capability(
                    "release-1",
                    &"c".repeat(64),
                    &"0".repeat(64),
                    &request.input.destination,
                    5,
                    expires,
                )
                .is_err()
        );
        // Once issued, a stale refusal cannot overwrite the durable conclusion.
        ledger
            .set_release_state(
                "release-1",
                crate::lib_contract::release::ReleaseState::Refused,
                "late",
            )
            .expect("late refusal is ignored");
        assert_eq!(
            ledger
                .release("release-1")
                .expect("reading request")
                .expect("request exists")
                .status
                .state,
            crate::lib_contract::release::ReleaseState::Issued
        );
    }

    #[test]
    fn release_queue_lists_only_pending_in_scope_requests_from_the_operator() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        let policy = "c".repeat(64);
        let key = "b".repeat(64);
        let mut retired = release_request("release-retired", job);
        retired.requested_by_uid = 1000;
        ledger
            .insert_release_request(&retired)
            .expect("capturing request");
        let mut theirs = release_request("release-theirs", job);
        theirs.requested_by_uid = 2000;
        let theirs = with_preflight(&mut ledger, theirs, &"1".repeat(32));
        ledger
            .insert_release_request(&theirs)
            .expect("capturing request");
        let claimed = ledger
            .release_preflight(&"1".repeat(32))
            .expect("reading preflight")
            .expect("preflight row");
        assert_eq!(claimed.request_id.as_deref(), Some("release-theirs"));
        let mut decided = release_request("release-decided", job);
        decided.requested_by_uid = 2000;
        let decided = with_preflight(&mut ledger, decided, &"2".repeat(32));
        let record = ledger
            .insert_release_request(&decided)
            .expect("capturing request");
        ledger
            .insert_release_decision(&imported_release(release_decision(
                &decided,
                &record.request_sha256,
                crate::lib_contract::release::ReleaseOutcome::Approved,
            )))
            .expect("importing decision");
        let (queue, more) = ledger
            .release_queue(&policy, &key, 2000, 3000, 100, 0)
            .expect("approver queue");
        assert!(!more);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].id, "release-theirs");
        assert_eq!(queue[0].job, job);
        assert_eq!(queue[0].destination, "s3://approved");
        assert_eq!(queue[0].profile, "lab-s3");
        assert_eq!(queue[0].scheme, "s3");
        let (none, _) = ledger
            .release_queue(&policy, &key, 3000, 3000, 100, 0)
            .expect("approver queue");
        assert!(none.is_empty());
    }

    #[test]
    fn a_stale_preflight_is_not_queued_and_a_nonce_is_single_use() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        let policy = "c".repeat(64);
        let key = "b".repeat(64);
        let (row, block) = passing_preflight(&"3".repeat(32));
        ledger.insert_release_preflight(&row).expect("preflight");
        let mut request = release_request("release-stale", job);
        request.requested_by_uid = 2000;
        request.preflight = Some(block.clone());
        ledger
            .insert_release_request(&request)
            .expect("capturing request");
        let (fresh, _) = ledger
            .release_queue(&policy, &key, 2000, 3000, 100, 0)
            .expect("approver queue");
        assert_eq!(fresh.len(), 1);
        let (stale, _) = ledger
            .release_queue(&policy, &key, 2000, 3000, 1000, 0)
            .expect("approver queue");
        assert!(stale.is_empty(), "{stale:?}");
        let mut again = release_request("release-replay", job);
        again.requested_by_uid = 2000;
        again.preflight = Some(block);
        let error = ledger
            .insert_release_request(&again)
            .expect_err("reused a preflight nonce");
        assert!(
            format!("{error:#}").contains("already claimed")
                || format!("{error:#}").contains("already recorded"),
            "{error:#}"
        );
    }

    #[test]
    fn claiming_a_preflight_requires_a_matching_passing_row() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        let (mut refused_row, refused_block) = passing_preflight(&"4".repeat(32));
        refused_row.verdict = portstamp::preflight::PreflightVerdict::Refused;
        ledger
            .insert_release_preflight(&refused_row)
            .expect("recording refused preflight");
        let mut refused_request = release_request("release-refused-preflight", job);
        refused_request.preflight = Some(refused_block);
        let error = ledger
            .insert_release_request(&refused_request)
            .expect_err("claiming a refused preflight row");
        assert!(
            format!("{error:#}").contains("not a passing verdict"),
            "{error:#}"
        );

        let (passing_row, mut tampered_block) = passing_preflight(&"5".repeat(32));
        ledger
            .insert_release_preflight(&passing_row)
            .expect("recording passing preflight");
        tampered_block.evidence_sha256 = "f".repeat(64);
        let mut tampered_request = release_request("release-tampered-preflight", job);
        tampered_request.preflight = Some(tampered_block);
        let error = ledger
            .insert_release_request(&tampered_request)
            .expect_err("claiming with a mismatched block");
        assert!(
            format!("{error:#}").contains("does not match the recorded attempt"),
            "{error:#}"
        );
    }

    #[test]
    fn waiver_queue_lists_only_pending_in_scope_requests_from_the_operator() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        let policy = "c".repeat(64);
        let key = "b".repeat(64);
        // The live operator is 2000; 1000 is a retired operator account.
        let mut retired = waiver_request("waiver-retired", job);
        retired.requested_by_uid = 1000;
        ledger
            .insert_waiver_request(&retired)
            .expect("capturing request");
        let mut theirs = waiver_request("waiver-theirs", job);
        theirs.requested_by_uid = 2000;
        ledger
            .insert_waiver_request(&theirs)
            .expect("capturing request");
        let mut decided = waiver_request("waiver-decided", job);
        decided.requested_by_uid = 2000;
        let record = ledger
            .insert_waiver_request(&decided)
            .expect("capturing request");
        ledger
            .insert_waiver_decision(&imported(decision(&decided, &record.request_sha256)))
            .expect("importing decision");
        let mut foreign = waiver_request("waiver-foreign", job);
        foreign.requested_by_uid = 2000;
        foreign.policy_sha256 = "d".repeat(64);
        ledger
            .insert_waiver_request(&foreign)
            .expect("capturing request");
        let mut other_key = waiver_request("waiver-other-key", job);
        other_key.requested_by_uid = 2000;
        other_key.approver_key_sha256 = "e".repeat(64);
        ledger
            .insert_waiver_request(&other_key)
            .expect("capturing request");

        let (queue, more) = ledger
            .waiver_queue(&policy, &key, 2000, 3000, 0)
            .expect("approver queue");
        assert!(!more);
        assert_eq!(queue.len(), 1);
        assert_eq!(queue[0].id, "waiver-theirs");
        assert_eq!(queue[0].job, job);
        assert_eq!(queue[0].requested_by_uid, 2000);

        // The approver's own capture is never offered back for approval, and a request from a
        // retired operator account never appears, whoever asks.
        let (none, _) = ledger
            .waiver_queue(&policy, &key, 3000, 3000, 0)
            .expect("approver queue");
        assert!(none.is_empty());
        let (none, _) = ledger
            .waiver_queue(&policy, &key, 2000, 2000, 0)
            .expect("approver queue");
        assert!(none.is_empty());
    }

    #[test]
    fn waiver_queue_page_is_bounded() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        for n in 0..(crate::protocol::PAGE_SIZE + 1) {
            let mut request = waiver_request(&format!("waiver-{n:02}"), job);
            request.requested_by_uid = 2000;
            ledger
                .insert_waiver_request(&request)
                .expect("capturing request");
        }
        let (first, more) = ledger
            .waiver_queue(&"c".repeat(64), &"b".repeat(64), 2000, 3000, 0)
            .expect("first page");
        assert_eq!(first.len(), crate::protocol::PAGE_SIZE);
        assert!(more);
        let (second, more) = ledger
            .waiver_queue(
                &"c".repeat(64),
                &"b".repeat(64),
                2000,
                3000,
                crate::protocol::PAGE_SIZE as u32,
            )
            .expect("second page");
        assert_eq!(second.len(), 1);
        assert!(!more);
    }

    fn mounted_grant(id: &str, job: i64, request_id: &str) -> DeviceGrant {
        DeviceGrant {
            id: id.into(),
            job,
            request_id: request_id.into(),
            state: crate::lib_contract::device_allowlist::GrantState::Mounted,
            detail: "mounted test device".into(),
            device: DeviceEvidence {
                via_port: "1-2".into(),
                vendor_id: "0781".into(),
                product_id: "5567".into(),
                serial: "0123456789".into(),
                descriptor_sha256: "d".repeat(64),
                block_device: "/dev/sda".into(),
                filesystem: "exfat".into(),
            },
            mount_options: crate::lib_contract::device_allowlist::MOUNT_OPTIONS.into(),
            allowlist_policy_sha256: "b".repeat(64),
            allowlist_sha256: "c".repeat(64),
            started_unix: 10,
            ended_unix: None,
        }
    }

    #[test]
    fn device_grant_intent_mount_and_release_are_recorded_once() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        let id = "a".repeat(64);
        ledger
            .begin_device_grant(&id, job, "req", 10)
            .expect("beginning grant");
        let open = ledger
            .open_grant(job)
            .expect("open grant")
            .expect("grant exists");
        assert_eq!(
            open.state,
            crate::lib_contract::device_allowlist::GrantState::Requesting
        );
        assert_eq!(open.device.block_device, "");
        // One open grant per job; a second intent is refused, not stacked.
        assert!(
            ledger
                .begin_device_grant(&"b".repeat(64), job, "req", 11)
                .is_err()
        );

        let grant = mounted_grant(&id, job, "req");
        ledger
            .complete_device_grant(&grant)
            .expect("completing grant");
        let open = ledger
            .open_grant(job)
            .expect("open grant")
            .expect("grant exists");
        assert_eq!(
            open.state,
            crate::lib_contract::device_allowlist::GrantState::Mounted
        );
        assert_eq!(open.device.block_device, "/dev/sda");
        assert_eq!(open.device.filesystem, "exfat");
        let all = ledger.device_grants(job).expect("all grants");
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].id, id);
        let (page, more) = ledger
            .device_grant_page(job, 0, crate::protocol::PAGE_SIZE)
            .expect("grant page");
        assert_eq!(page.len(), 1);
        assert!(!more);

        ledger
            .end_device_grant(
                &id,
                crate::lib_contract::device_allowlist::GrantState::Released,
                "released",
                20,
            )
            .expect("releasing grant");
        let ended = ledger
            .device_grant(&id)
            .expect("reading grant")
            .expect("grant exists");
        assert_eq!(
            ended.state,
            crate::lib_contract::device_allowlist::GrantState::Released
        );
        assert_eq!(ended.ended_unix, Some(20));
        assert_eq!(ended.device.block_device, "/dev/sda");
        assert!(ledger.open_grant(job).expect("open grant").is_none());
        assert!(ledger.open_device_grants().expect("open grants").is_empty());
        // The first end wins; a later close never rewrites the recorded window.
        ledger
            .end_device_grant(
                &id,
                crate::lib_contract::device_allowlist::GrantState::Failed,
                "late",
                30,
            )
            .expect("idempotent close");
        let ended = ledger
            .device_grant(&id)
            .expect("reading grant")
            .expect("grant exists");
        assert_eq!(ended.ended_unix, Some(20));
        assert_eq!(ended.detail, "released");
        // A terminal grant frees the job for a new intent.
        ledger
            .begin_device_grant(&"b".repeat(64), job, "req", 40)
            .expect("new intent after release");
    }

    #[test]
    fn a_refused_grant_closes_and_a_retry_is_a_new_row() {
        let (_dir, mut ledger) = ledger();
        let job = job(&mut ledger, 1);
        let id = "a".repeat(64);
        ledger
            .begin_device_grant(&id, job, "req", 10)
            .expect("beginning grant");
        ledger
            .end_device_grant(
                &id,
                crate::lib_contract::device_allowlist::GrantState::Refused,
                "no signed allowlist",
                11,
            )
            .expect("refusing grant");
        let refused = ledger
            .device_grant(&id)
            .expect("reading grant")
            .expect("grant exists");
        assert_eq!(
            refused.state,
            crate::lib_contract::device_allowlist::GrantState::Refused
        );
        assert_eq!(refused.device.via_port, "");
        assert!(ledger.open_grant(job).expect("open grant").is_none());
        ledger
            .begin_device_grant(&"b".repeat(64), job, "req", 12)
            .expect("retry after refusal");
        let (_, open) = ledger
            .open_device_grants()
            .expect("open grants")
            .into_iter()
            .next()
            .expect("one open grant");
        assert_eq!(open, "b".repeat(64));
    }
    #[test]
    fn root_child_cancel_commits_job_and_child_together() {
        let (_dir, mut ledger) = ledger();
        let files = vec![JobFile {
            seq: 0,
            token: "t0".into(),
            name: "alpha/f".into(),
            bytes: 1,
            sha256: String::new(),
            dev: 1,
            ino: 1,
        }];
        let run = ledger
            .create_root_run("/intake", 1000, &[("alpha".into(), 1, "[]".into())])
            .expect("creating root run");
        let job = ledger
            .create_root_child_job(run, 0, "req", 1000, &files, Some("capacity hold"))
            .expect("creating held child");
        let mut outcome = failed("cancelled by operator while capacity held");
        outcome.processing = Processing::Cancelled;

        // A mismatched child link fails the whole transaction, leaving the job held.
        assert!(
            ledger
                .finish_root_child(job, &outcome, run, 1, "cancelled", "cancelled")
                .is_err()
        );
        assert_eq!(
            ledger.processing(job).expect("processing state"),
            Processing::CapacityHeld
        );
        assert_eq!(
            ledger
                .root_child(run, 0)
                .expect("reading child")
                .expect("child exists")
                .outcome,
            "capacity_held"
        );

        ledger
            .finish_root_child(job, &outcome, run, 0, "cancelled", "cancelled")
            .expect("committing cancellation");
        assert_eq!(
            ledger.processing(job).expect("processing state"),
            Processing::Cancelled
        );
        let child = ledger
            .root_child(run, 0)
            .expect("reading child")
            .expect("child exists");
        assert_eq!(child.job, Some(job));
        assert_eq!(child.outcome, "cancelled");
    }
}
