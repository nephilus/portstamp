pub mod audit;
pub mod definitions;
pub mod device_allowlist;
pub mod mediad;
pub mod preflight;
pub mod protocol;
pub mod release;
pub mod uploader;
pub mod waiver;

use serde::{Deserialize, Serialize};

pub const ENGINE_VERSION: &str = "1.5.4";
/// Inclusive whole-file cutoff: a file at or below this size is scanned intact.
pub const DEFAULT_SCAN_LIMIT: u64 = 1_500_000_000;
/// Chunk size used only for leaves above `DEFAULT_SCAN_LIMIT`.
pub const DEFAULT_CHUNK_SIZE: u64 = 64 * 1024 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub struct ExtractLimits {
    pub bytes: u64,
    pub files: u32,
    pub depth: u32,
    pub path_bytes: usize,
}

impl Default for ExtractLimits {
    fn default() -> Self {
        Self {
            bytes: 512 * 1024 * 1024,
            files: 2048,
            depth: 6,
            path_bytes: 512,
        }
    }
}

/// Bytes allowed for one reported issue detail. The extractor truncates a detail to this width.
pub const ISSUE_DETAIL_BYTES: usize = 200;
/// Fixed JSON overhead allowed per reported object and per reported issue beyond its ancestry and
/// detail text: field names, the id, the kind and the separators.
const OBJECT_OVERHEAD: u64 = 160;
const ISSUE_OVERHEAD: u64 = 160;
/// The largest extraction manifest a worker may report for these limits. The worker's own
/// writes are capped at this size, and the controller refuses a larger report instead of
/// buffering it. It is derived from the limits, so a job that may extract many members can
/// still report every one of them.
///
/// Every reported string is charged at six bytes per UTF-8 byte: `\u00XX` is the widest JSON
/// escape a single byte can take, and each reported component is truncated to its byte width
/// before it is escaped.
pub fn manifest_limit(limits: &ExtractLimits) -> u64 {
    const ESCAPE: u64 = 6;
    let parts = u64::from(limits.depth).saturating_add(1);
    let per_object = parts
        .saturating_mul(limits.path_bytes.max("decompressed".len()) as u64)
        .saturating_mul(ESCAPE)
        .saturating_add(OBJECT_OVERHEAD);
    let per_issue = per_object
        .saturating_add((ISSUE_DETAIL_BYTES as u64).saturating_mul(ESCAPE))
        .saturating_add(ISSUE_OVERHEAD);
    // Up to one diagnostic per allowed file, plus a notice that more were omitted.
    let issues = u64::from(limits.files).saturating_add(1);
    let objects = u64::from(limits.files).saturating_mul(per_object);
    objects
        .saturating_add(issues.saturating_mul(per_issue))
        .saturating_add(4096)
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ObjectKind {
    Leaf,
    Container,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ExtractedObject {
    pub id: u32,
    pub ancestry: Vec<String>,
    pub kind: ObjectKind,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Extraction {
    pub kind: ObjectKind,
    pub objects: Vec<ExtractedObject>,
    pub issues: Vec<ExtractionIssue>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ExtractionIssue {
    pub code: ExtractionCode,
    pub ancestry: Vec<String>,
    pub detail: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExtractionCode {
    UnsafeEntry,
    Unsupported,
    Opaque,
    Corrupt,
    Limit,
    Io,
}
