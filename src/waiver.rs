//! Report-only exception records. They do not change the scan verdict or authorize transfer.

use crate::protocol::HoldReason;
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const REQUEST_FORMAT: &str = "portstamp-waiver-request/1";
pub const DECISION_FORMAT: &str = "portstamp-waiver-decision/1";
pub const MAX_DECISION_BYTES: usize = 8192;
pub const MAX_JUSTIFICATION_BYTES: usize = 2048;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WaiverInput {
    pub file_class: String,
    pub data_owner: String,
    pub recipient: String,
    pub destination: String,
    pub business_need: String,
    pub safer_route: String,
    pub safeguards: String,
}

impl WaiverInput {
    pub fn validate(&self) -> Result<()> {
        for (name, value, max) in [
            ("file class", &self.file_class, 64),
            ("data owner", &self.data_owner, 256),
            ("recipient", &self.recipient, 256),
            ("destination", &self.destination, 512),
            ("business need", &self.business_need, 2048),
            ("safer route", &self.safer_route, 2048),
            ("safeguards", &self.safeguards, 2048),
        ] {
            ensure!(
                !value.is_empty()
                    && value.len() <= max
                    && value == value.trim()
                    && !value.chars().any(char::is_control),
                "{name} must be nonempty, trimmed, at most {max} bytes, and contain no control characters"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WaiverOriginal {
    pub name: String,
    pub bytes: u64,
    pub sha256: String,
    pub hold_reasons: Vec<HoldReason>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WaiverRequest {
    pub format: String,
    pub id: String,
    pub job: i64,
    pub approver_key_sha256: String,
    pub job_request: String,
    pub requested_by_uid: u32,
    pub requested_unix: u64,
    pub policy_id: String,
    pub policy_sha256: String,
    pub evidence_sha256: String,
    pub originals: Vec<WaiverOriginal>,
    pub input: WaiverInput,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct WaiverQueueEntry {
    pub id: String,
    pub job: i64,
    pub requested_by_uid: u32,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DecisionOutcome {
    Approved,
    Denied,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WaiverDecision {
    pub format: String,
    pub request_id: String,
    pub request_sha256: String,
    pub policy_id: String,
    pub outcome: DecisionOutcome,
    pub justification: String,
    pub issued_unix: u64,
    pub expires_unix: u64,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct WaiverRecord {
    pub request: WaiverRequest,
    pub request_sha256: String,
    pub request_json: String,
    pub decision: Option<ImportedDecision>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ImportedDecision {
    pub decision: WaiverDecision,
    pub signed_json: String,
    pub signature_hex: String,
    pub approver: String,
    pub key_sha256: String,
    pub imported_by_uid: u32,
    pub imported_unix: u64,
}
