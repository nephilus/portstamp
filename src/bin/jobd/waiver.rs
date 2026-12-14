use anyhow::{Context, Result, ensure};
use portstamp::waiver::{
    ImportedDecision, REQUEST_FORMAT, WaiverDecision, WaiverInput, WaiverOriginal, WaiverRecord,
    WaiverRequest,
};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::Read;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::ObjectKind;
use crate::custody::{Custody, Published};
use crate::ledger::Ledger;
use crate::protocol::{Coverage, Disposition, HoldReason, Processing};
use crate::scan::{self, Outcome, Scope};
use crate::state::{JobFile, ObjectRecord, ScanRecord};
use crate::waiver_trust::Trust;

pub(crate) struct Candidate {
    job: i64,
    job_request: String,
    files: Vec<JobFile>,
    originals: Vec<WaiverOriginal>,
    evidence_sha256: String,
    definitions_unix: u64,
    decided_unix: u64,
    definitions_max_age: u64,
}

impl Candidate {
    pub(crate) fn capture(
        ledger: &Ledger,
        job: i64,
        uid: u32,
        input: &WaiverInput,
        trust: &Trust,
        definitions_max_age: u64,
    ) -> Result<Self> {
        input.validate()?;
        ensure!(
            trust.file_classes.contains(&input.file_class),
            "file class is not allowed by the waiver policy"
        );
        let summary = ledger.job(job)?.context("unknown job")?;
        ensure!(
            ledger.peer_uid(job)? == uid,
            "waivers are restricted to the job's submitting UID"
        );
        ensure!(
            summary.processing == Processing::Reported
                && summary.coverage == Coverage::Partial
                && summary.disposition == Disposition::Held,
            "waiver requires a completed, partial, held job"
        );
        let job_request = ledger.request_id(job)?;
        let record = ledger
            .scan_record(job)?
            .context("job has no recorded scan decision")?;
        ensure!(
            record.decision == "fresh",
            "recorded scan definitions were not fresh"
        );
        let files = ledger.files(job)?;
        let sources = ledger.sources(job)?;
        // Only original standalone leaves are in policy. A mixed job cannot omit one of its files.
        ensure!(
            !files.is_empty()
                && files.len() == sources.len()
                && files.iter().zip(&sources).all(|(file, (seq, source))| {
                    file.seq == *seq
                        && source.kind == ObjectKind::Leaf
                        && source.objects.is_empty()
                        && source.issues.is_empty()
                }),
            "waiver policy requires standalone originals without archives or extraction issues"
        );
        let objects = ledger.objects(job)?;
        ensure!(
            objects.len() == files.len(),
            "inspection record does not cover every original exactly once"
        );
        let mut originals = Vec::with_capacity(files.len());
        let mut held = false;
        for (file, object) in files.iter().zip(&objects) {
            let evidence = &object.evidence;
            ensure!(
                object.file_seq == file.seq
                    && object.object_id == 0
                    && object.relpath == "original"
                    && object.kind == ObjectKind::Leaf
                    && evidence.scope == Scope::Leaf
                    && file.bytes == object.bytes
                    && file.sha256 == object.sha256
                    && digest(&file.sha256)
                    && !object.detection
                    && !evidence.detection
                    && evidence.coverage == object.coverage
                    && evidence.engine == record.snapshot.engine
                    && evidence.definitions_digest == record.snapshot.definitions.digest,
                "original {} has a detection or mismatched inspection evidence",
                file.seq + 1
            );
            let hold_reasons =
                crate::receipt::hold_reasons(object, record.effective.max_file_bytes);
            if file.bytes > record.effective.max_file_bytes {
                ensure!(
                    eligible_ranges(
                        object,
                        &record,
                        &hold_reasons,
                        trust.allow_limited_chunk_evidence
                    ),
                    "original {} lacks policy-eligible range evidence",
                    file.seq + 1
                );
                held = true;
            } else {
                ensure!(
                    hold_reasons.is_empty()
                        && evidence.gaps.is_empty()
                        && evidence.chunks.is_empty()
                        && object.coverage == Coverage::CompleteConfiguredInspection
                        && matches!(evidence.objects.as_slice(), [scan] if scan.offset == 0
                            && scan.length == file.bytes && scan.sha256 == file.sha256
                            && scan.findings.is_empty()
                            && scan.outcome == if file.bytes == 0 { Outcome::Empty } else { Outcome::Clean }),
                    "original {} has an unrelated inspection gap",
                    file.seq + 1
                );
            }
            originals.push(WaiverOriginal {
                name: file.name.clone(),
                bytes: file.bytes,
                sha256: file.sha256.clone(),
                hold_reasons,
            });
        }
        ensure!(held, "job has no policy-eligible oversized original");
        let mut hasher = Sha256::new();
        serde_json::to_writer(
            &mut hasher,
            &(
                "portstamp-waiver-evidence/1",
                summary,
                &job_request,
                &record,
                sources,
                objects,
            ),
        )?;
        let candidate = Self {
            job,
            job_request,
            files,
            originals,
            evidence_sha256: hex::encode(hasher.finalize()),
            definitions_unix: record
                .snapshot
                .definitions
                .signed_unix
                .unwrap_or(record.snapshot.definitions.oldest_unix),
            decided_unix: record.decided,
            definitions_max_age: definitions_max_age.min(record.effective.max_definitions_age_secs),
        };
        candidate.check_fresh(now()?)?;
        Ok(candidate)
    }

    pub(crate) fn check_custody(&self, custody: &Custody) -> Result<()> {
        ensure!(
            custody.validate_frozen(self.job)?.files.is_empty(),
            "standalone originals unexpectedly have frozen derivatives"
        );
        for file in &self.files {
            ensure!(
                matches!(
                    custody.check_original(self.job, file.seq, file.bytes, &file.sha256)?,
                    Published::Intact(_)
                ),
                "original {} is missing from custody",
                file.seq + 1
            );
        }
        Ok(())
    }

    pub(crate) fn into_request(
        self,
        uid: u32,
        input: WaiverInput,
        trust: &Trust,
    ) -> Result<WaiverRequest> {
        let requested_unix = now()?;
        self.check_fresh(requested_unix)?;
        let mut random = [0; 16];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        Ok(WaiverRequest {
            format: REQUEST_FORMAT.into(),
            id: hex::encode(random),
            job: self.job,
            job_request: self.job_request,
            requested_by_uid: uid,
            requested_unix,
            policy_id: trust.policy_id.clone(),
            approver_key_sha256: trust.key_sha256.clone(),
            policy_sha256: trust.policy_sha256.clone(),
            evidence_sha256: self.evidence_sha256,
            originals: self.originals,
            input,
        })
    }

    pub(crate) fn check_fresh(&self, at: u64) -> Result<()> {
        ensure!(
            self.decided_unix <= at
                && at
                    .checked_sub(self.definitions_unix)
                    .is_some_and(|age| age <= self.definitions_max_age),
            "scan definitions are no longer fresh"
        );
        Ok(())
    }

    pub(crate) fn check_binding(&self, request: &WaiverRequest) -> Result<()> {
        ensure!(
            self.job_request == request.job_request
                && self.evidence_sha256 == request.evidence_sha256,
            "recorded scan evidence has changed since the waiver request"
        );
        Ok(())
    }
}

/// The legacy single-account rule: only the account that submitted the job and captured the
/// request may read or decide it. The two-account workflow checks the stored requester against
/// the live operator account in `rpc::check_approver_scope` instead.
pub(crate) fn check_requester(record: &WaiverRecord, uid: u32) -> Result<()> {
    ensure!(
        record.request.requested_by_uid == uid,
        "waivers are restricted to the requesting UID"
    );
    Ok(())
}

/// Everything a decision must satisfy except who is importing it: the request is still pending,
/// the decision binds its exact digest, the policy and pinned key are current, and the validity
/// window covers now.
pub(crate) fn check_decision(
    record: &WaiverRecord,
    decision: &WaiverDecision,
    trust: &Trust,
    at: u64,
) -> Result<()> {
    let request = &record.request;
    ensure!(
        record.decision.is_none(),
        "a decision was already imported for this request"
    );
    ensure!(
        decision.request_sha256 == record.request_sha256
            && decision.policy_id == request.policy_id
            && trust.policy_sha256 == request.policy_sha256
            && trust.key_sha256 == request.approver_key_sha256,
        "decision does not match the request digest, policy, or pinned key"
    );
    ensure!(
        request.requested_unix <= decision.issued_unix
            && decision.issued_unix <= at
            && at < decision.expires_unix,
        "decision is expired, future-dated, or predates the request"
    );
    Ok(())
}

pub(crate) fn imported(
    decision: WaiverDecision,
    signed_json: String,
    signature_hex: String,
    trust: &Trust,
    uid: u32,
    at: u64,
) -> ImportedDecision {
    ImportedDecision {
        decision,
        signed_json,
        signature_hex,
        approver: trust.approver.clone(),
        key_sha256: trust.key_sha256.clone(),
        imported_by_uid: uid,
        imported_unix: at,
    }
}

pub(crate) fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn eligible_ranges(
    object: &ObjectRecord,
    record: &ScanRecord,
    hold_reasons: &[HoldReason],
    allow_limited: bool,
) -> bool {
    let evidence = &object.evidence;
    let expected = match evidence.backend.as_deref() {
        Some(scan::BACKEND_CLAMSCAN_CHUNKED) => &[HoldReason::IntentionalChunking][..],
        Some(crate::clamd::BACKEND_CHUNKED) if allow_limited => {
            // A range proven by the daemon's own metadata document is complete evidence;
            // only a range that carries the OK_DETAIL_GAP gap is limited. `hold_reasons`
            // already made that distinction, so the expected reasons depend on whether
            // any range still carries the gap, not on the backend alone.
            if evidence
                .gaps
                .iter()
                .any(|gap| gap.contains(crate::clamd::OK_DETAIL_GAP))
            {
                &[
                    HoldReason::IntentionalChunking,
                    HoldReason::LimitedEngineEvidence,
                ][..]
            } else {
                &[HoldReason::IntentionalChunking][..]
            }
        }
        _ => return false,
    };
    let Some(width) = record.effective.chunk_bytes else {
        return false;
    };
    let overlap = record.effective.chunk_overlap;
    let Some((caveats, mut gaps)) = evidence.gaps.split_at_checked(scan::CHUNK_CAVEATS.len())
    else {
        return false;
    };
    if !caveats.iter().map(String::as_str).eq(scan::CHUNK_CAVEATS) {
        return false;
    }
    if hold_reasons != expected
        || object.coverage != Coverage::Partial
        || !evidence.objects.is_empty()
        || evidence.backend != record.effective.chunk_backend
        || overlap >= width
    {
        return false;
    }
    let limited_backend = evidence.backend.as_deref() == Some(crate::clamd::BACKEND_CHUNKED);
    let mut offset = 0;
    for (index, chunk) in evidence.chunks.iter().enumerate() {
        let length = width.min(object.bytes - offset);
        if chunk.offset != offset
            || chunk.length != length
            || chunk.outcome != Outcome::Clean
            || !chunk.findings.is_empty()
            || !digest(&chunk.sha256)
        {
            return false;
        }
        // A range the daemon's own metadata document proved contributes no gap; a range
        // that answered OK without per-object detail contributes exactly one gap carrying
        // OK_DETAIL_GAP. At most one such gap is consumed per range — a second identical
        // gap is a duplicated record, not a wider one, and a clamd gap on a clamscan
        // job is foreign evidence — and only under the clamd backend with the policy's
        // opt-in. The gap for an unproven range may sit at any later position, so the
        // scan skips over proven ranges' absence of gaps instead of demanding order.
        if let Some((gap, _)) = gaps.split_first() {
            if *gap == format!("chunk {offset}+{length}: {}", crate::clamd::OK_DETAIL_GAP) {
                if !limited_backend {
                    return false;
                }
                gaps = &gaps[1..];
            }
        }
        if offset + length == object.bytes {
            return index + 1 == evidence.chunks.len() && gaps.is_empty();
        }
        offset += length - overlap;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::waiver_trust::Trust;
    use portstamp::waiver::{DECISION_FORMAT, DecisionOutcome};

    const OPERATOR: u32 = 2000;
    const APPROVER: u32 = 3000;

    fn trust() -> Trust {
        Trust::from_parts(
            "policy-1".into(),
            "c".repeat(64),
            "approver".into(),
            "b".repeat(64),
            vec!["sql-dump".into()],
            false,
        )
    }

    fn eligible_object(backend: &str, chunks: &[(u64, u64)]) -> (ObjectRecord, ScanRecord) {
        let evidence = crate::scan::ScanEvidence {
            coverage: Coverage::Partial,
            detection: false,
            detail: String::new(),
            engine: "1.5.4".into(),
            definitions_digest: "d".repeat(64),
            definitions_age_secs: 0,
            scope: crate::scan::Scope::Leaf,
            objects: Vec::new(),
            chunks: chunks
                .iter()
                .map(|&(offset, length)| crate::scan::ChunkEvidence {
                    offset,
                    length,
                    sha256: "1".repeat(64),
                    outcome: crate::scan::Outcome::Clean,
                    findings: Vec::new(),
                })
                .collect(),
            gaps: Vec::new(),
            backend: Some(backend.into()),
        };
        let object = ObjectRecord {
            file_seq: 0,
            object_id: 0,
            ancestry: Vec::new(),
            relpath: "original".into(),
            kind: crate::lib_contract::ObjectKind::Leaf,
            bytes: chunks.iter().map(|&(_, length)| length).sum(),
            sha256: "2".repeat(64),
            coverage: Coverage::Partial,
            detection: false,
            detail: String::new(),
            evidence,
        };
        let record = ScanRecord {
            snapshot: crate::scan::Snapshot {
                engine: "1.5.4".into(),
                definitions: crate::scan::DefinitionSet {
                    files: Vec::new(),
                    digest: "d".repeat(64),
                    bytes: 0,
                    oldest_unix: 0,
                    signed_unix: None,
                },
                captured_unix: 0,
                settings: Vec::new(),
                backend: Some(backend.into()),
            },
            effective: crate::state::EffectiveConfig {
                max_file_bytes: 1,
                chunk_bytes: Some(1024),
                chunk_scan_budget_bytes: None,
                chunk_overlap: 0,
                max_definitions_age_secs: 3600,
                worker_timeout_secs: 5,
                scan_workers: 1,
                clamscan_flags: Vec::new(),
                backend: Some(backend.into()),
                chunk_backend: Some(backend.into()),
                clamd_cpu_budget_secs: None,
                whole_scan_address_space_bytes: None,
                chunk_scan_address_space_bytes: None,
                extraction: crate::lib_contract::ExtractLimits::default(),
            },
            decision: String::new(),
            decided: 0,
            reasons: Vec::new(),
        };
        (object, record)
    }

    fn object_with_gaps(backend: &str, chunk_gaps: &[String]) -> (ObjectRecord, ScanRecord) {
        let (mut object, record) = eligible_object(backend, &[(0, 1024)]);
        object.bytes = 1024;
        let mut gaps = crate::scan::CHUNK_CAVEATS.map(str::to_string).to_vec();
        gaps.extend(chunk_gaps.iter().cloned());
        object.evidence.gaps = gaps;
        (object, record)
    }

    #[test]
    fn proven_clamd_ranges_hold_for_chunking_alone() {
        let (object, record) = object_with_gaps(crate::clamd::BACKEND_CHUNKED, &[]);
        assert!(eligible_ranges(
            &object,
            &record,
            &[HoldReason::IntentionalChunking],
            true
        ));
        // A strict policy without the opt-in refuses the backend outright.
        assert!(!eligible_ranges(
            &object,
            &record,
            &[HoldReason::IntentionalChunking],
            false
        ));
    }

    #[test]
    fn unproven_clamd_ranges_hold_for_limited_evidence() {
        let gap = format!("chunk 0+1024: {}", crate::clamd::OK_DETAIL_GAP);
        let (object, record) = object_with_gaps(crate::clamd::BACKEND_CHUNKED, &[gap]);
        assert!(eligible_ranges(
            &object,
            &record,
            &[
                HoldReason::IntentionalChunking,
                HoldReason::LimitedEngineEvidence
            ],
            true
        ));
        // The strict policy's hold_reasons do not match the limited-evidence truth.
        assert!(!eligible_ranges(
            &object,
            &record,
            &[HoldReason::IntentionalChunking],
            true
        ));
    }

    #[test]
    fn mixed_proven_and_unproven_ranges_consume_one_gap_each() {
        // Two ranges; only the second is unproven. The gap may only carry the second
        // range's prefix, so consumption is positional, not blind.
        let gap = format!("chunk 1024+1024: {}", crate::clamd::OK_DETAIL_GAP);
        let (mut object, record) = object_with_gaps(crate::clamd::BACKEND_CHUNKED, &[gap]);
        object.bytes = 2048;
        object.evidence.chunks = vec![
            crate::scan::ChunkEvidence {
                offset: 0,
                length: 1024,
                sha256: "1".repeat(64),
                outcome: crate::scan::Outcome::Clean,
                findings: Vec::new(),
            },
            crate::scan::ChunkEvidence {
                offset: 1024,
                length: 1024,
                sha256: "1".repeat(64),
                outcome: crate::scan::Outcome::Clean,
                findings: Vec::new(),
            },
        ];
        assert!(eligible_ranges(
            &object,
            &record,
            &[
                HoldReason::IntentionalChunking,
                HoldReason::LimitedEngineEvidence
            ],
            true
        ));
    }

    #[test]
    fn a_duplicate_gap_is_refused() {
        let gap = format!("chunk 0+1024: {}", crate::clamd::OK_DETAIL_GAP);
        let (object, record) = object_with_gaps(crate::clamd::BACKEND_CHUNKED, &[gap.clone(), gap]);
        assert!(!eligible_ranges(
            &object,
            &record,
            &[
                HoldReason::IntentionalChunking,
                HoldReason::LimitedEngineEvidence
            ],
            true
        ));
    }

    #[test]
    fn a_clamd_gap_on_clamscan_evidence_is_refused() {
        let gap = format!("chunk 0+1024: {}", crate::clamd::OK_DETAIL_GAP);
        let (object, record) = object_with_gaps(crate::scan::BACKEND_CLAMSCAN_CHUNKED, &[gap]);
        assert!(!eligible_ranges(
            &object,
            &record,
            &[HoldReason::IntentionalChunking],
            true
        ));
    }

    fn record(
        requested_by_uid: u32,
        policy_sha256: String,
        approver_key_sha256: String,
    ) -> WaiverRecord {
        let request = WaiverRequest {
            format: REQUEST_FORMAT.into(),
            id: "a".repeat(32),
            job: 1,
            job_request: "req".into(),
            requested_by_uid,
            requested_unix: 10,
            policy_id: "policy-1".into(),
            policy_sha256,
            approver_key_sha256,
            evidence_sha256: "e".repeat(64),
            originals: Vec::new(),
            input: WaiverInput {
                file_class: "sql-dump".into(),
                data_owner: "owner".into(),
                recipient: "recipient".into(),
                destination: "destination".into(),
                business_need: "need".into(),
                safer_route: "none".into(),
                safeguards: "safeguards".into(),
            },
        };
        let request_json = serde_json::to_string(&request).expect("request body");
        let request_sha256 = hex::encode(Sha256::digest(request_json.as_bytes()));
        WaiverRecord {
            request,
            request_sha256,
            request_json,
            decision: None,
        }
    }

    fn decision(record: &WaiverRecord) -> WaiverDecision {
        WaiverDecision {
            format: DECISION_FORMAT.into(),
            request_id: record.request.id.clone(),
            request_sha256: record.request_sha256.clone(),
            policy_id: "policy-1".into(),
            outcome: DecisionOutcome::Approved,
            justification: "approved".into(),
            issued_unix: 11,
            expires_unix: 100,
        }
    }

    #[test]
    fn the_decision_check_alone_accepts_a_decision_that_binds_the_request() {
        let trust = trust();
        let record = record(
            OPERATOR,
            trust.policy_sha256.clone(),
            trust.key_sha256.clone(),
        );
        let decision = decision(&record);
        check_decision(&record, &decision, &trust, 20).expect("valid decision");
        assert!(
            check_decision(&record, &decision, &trust, 100).is_err(),
            "expired"
        );
        assert!(
            check_decision(&record, &decision, &trust, 10).is_err(),
            "issued after the check time"
        );
        let mut early = self::decision(&record);
        early.issued_unix = 9;
        assert!(
            check_decision(&record, &early, &trust, 20).is_err(),
            "predates request"
        );
    }

    #[test]
    fn the_decision_check_rejects_a_foreign_policy_or_key() {
        let trust = trust();
        let decision = decision(&record(
            OPERATOR,
            trust.policy_sha256.clone(),
            trust.key_sha256.clone(),
        ));
        let retired = record(OPERATOR, "d".repeat(64), trust.key_sha256.clone());
        assert!(check_decision(&retired, &decision, &trust, 20).is_err());
        let rekeyed = record(OPERATOR, trust.policy_sha256.clone(), "e".repeat(64));
        assert!(check_decision(&rekeyed, &decision, &trust, 20).is_err());
    }

    #[test]
    fn the_decision_check_rejects_a_replay_on_a_decided_request() {
        let trust = trust();
        let mut record = record(
            OPERATOR,
            trust.policy_sha256.clone(),
            trust.key_sha256.clone(),
        );
        let decision = decision(&record);
        record.decision = Some(imported(
            decision.clone(),
            String::new(),
            "0".repeat(128),
            &trust,
            APPROVER,
            12,
        ));
        assert!(check_decision(&record, &decision, &trust, 20).is_err());
    }

    #[test]
    fn the_requester_check_binds_the_legacy_importer_and_the_role_requester() {
        let trust = trust();
        let record = record(
            OPERATOR,
            trust.policy_sha256.clone(),
            trust.key_sha256.clone(),
        );
        check_requester(&record, OPERATOR).expect("legacy importer is the requester");
        assert!(check_requester(&record, APPROVER).is_err());
        // The audit of a role-mode import names the approver, never the requester.
        let imported = imported(
            decision(&record),
            String::new(),
            "0".repeat(128),
            &trust,
            APPROVER,
            12,
        );
        assert_eq!(imported.imported_by_uid, APPROVER);
        assert_eq!(record.request.requested_by_uid, OPERATOR);
    }
}
