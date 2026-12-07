use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use std::path::Path;

use crate::fsutil;
use crate::lib_contract::waiver::{
    ImportedDecision, WaiverQueueEntry, WaiverRecord, WaiverRequest,
};
use crate::protocol::{Coverage, Disposition, JobSummary, Processing};
use crate::state::{JobFile, ObjectRecord, Outcome};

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
                tx.pragma_update(None, "user_version", VERSION)?;
                tx.commit()?;
            }
            VERSION => {
                // A v3 ledger predates exception capture. The tables are additive and the
                // version is left alone, so an older reader still accepts the file.
                let tx = conn.transaction()?;
                tx.execute_batch(WAIVER_SCHEMA)?;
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

    pub fn active_job(&self) -> Result<Option<i64>> {
        Ok(self
            .conn
            .query_row(
                "SELECT job FROM jobs WHERE processing NOT IN ('reported', 'failed', 'cancelled') ORDER BY job DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()?)
    }

    /// The newest job still being processed. Discovery only: a tracked job is looked up by its
    /// own ID, because a job that has finished is no longer active.
    pub fn active_summary(&self) -> Result<Option<JobSummary>> {
        match self.active_job()? {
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
        let current = self.processing(job)?;
        // Recording a terminal state twice is not an error; the worker may report a failure after
        // the job already recorded its own outcome.
        if current == outcome.processing {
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
            Selected | Staged | Extracting | Extracted | Frozen | Scanning
        ),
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
        drop(ledger);
        let conn = Connection::open(&path).expect("reopening v3 ledger");
        let version: i64 = conn
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .expect("version");
        assert_eq!(version, 3);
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
}
