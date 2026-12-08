use std::collections::BTreeSet;
use std::time::Instant;

use portstamp::protocol::{
    Coverage, Disposition, IntakeEntry, JobSummary, ObjectRow, Processing, terminal_text,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Screen {
    Intake,
    Review,
    Active,
    History,
    Results,
    Release,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseStage {
    /// The operator is entering the destination and justification; both render masked.
    Form,
    /// The request is submitted and the console waits for jobd to record it.
    Waiting,
    /// The recorded request and its authorization state are shown.
    Status,
    /// The operator is entering the registry username and password or access token. The secret
    /// renders masked, and both values are wiped from this structure as soon as they have been
    /// handed to the RPC thread.
    Credential,
    /// The delivery intent is recorded and jobd is handing the capability to the uploader.
    DeliveryWaiting,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseField {
    Destination,
    Justification,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CredentialField {
    Username,
    Secret,
}

pub struct Release {
    pub job: i64,
    pub stage: ReleaseStage,
    pub destination: String,
    pub justification: String,
    pub field: ReleaseField,
    pub request_id: Option<String>,
    pub status: Option<portstamp::release::ReleaseStatus>,
    /// The registry username while it is being typed. Rendered plainly: it identifies the
    /// account and is not a secret.
    pub username: String,
    /// The registry password or access token while it is being typed. Never rendered, never
    /// copied into a notice.
    pub secret: String,
    /// Which credential field receives keystrokes.
    pub credential_field: CredentialField,
    pub notice: Option<String>,
    pub last_seen: Option<Instant>,
}

impl Release {
    pub fn new(job: i64) -> Self {
        Self {
            job,
            stage: ReleaseStage::Form,
            destination: String::new(),
            justification: String::new(),
            field: ReleaseField::Destination,
            request_id: None,
            status: None,
            username: String::new(),
            secret: String::new(),
            credential_field: CredentialField::Username,
            notice: None,
            last_seen: None,
        }
    }

    /// Overwrites and clears the typed username and secret. The secret is a bearer credential;
    /// this shortens its lifetime in the console process but is not a claim that memory is
    /// unrecoverable.
    pub fn wipe_credential(&mut self) {
        // SAFETY: NUL bytes keep the buffer valid UTF-8, and the string is cleared before it is
        // read again.
        unsafe {
            self.username.as_bytes_mut().fill(0);
            self.secret.as_bytes_mut().fill(0);
        }
        self.username.clear();
        self.secret.clear();
        self.credential_field = CredentialField::Username;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Confirm {
    CancelJob,
    StartJob,
}

pub struct Intake {
    pub entries: Vec<IntakeEntry>,
    pub more: bool,
    pub free_bytes: u64,
    /// Non-original reserve reported by jobd, so the preview matches daemon admission.
    pub reserve_bytes: u64,
    pub offset: u32,
    pub cursor: usize,
    pub selected: BTreeSet<String>,
}

pub struct Active {
    pub job: i64,
    pub summary: Option<JobSummary>,
    pub last_seen: Option<Instant>,
    pub notice: Option<String>,
    pub error: Option<String>,
}

pub struct History {
    pub jobs: Vec<JobSummary>,
    pub more: bool,
    pub offset: u32,
    pub cursor: usize,
}

pub struct Results {
    pub job: i64,
    pub rows: Vec<ObjectRow>,
    pub more: bool,
    pub offset: u32,
    pub requested: u32,
    pub cursor: usize,
    pub collapsed: BTreeSet<Vec<String>>,
    pub detail: bool,
    pub notice: Option<String>,
}

pub struct Audit {
    pub status: Option<portstamp::audit::AuditStatus>,
    pub last_seen: Option<Instant>,
}

pub struct App {
    pub screen: Screen,
    pub quit: bool,
    pub intake: Intake,
    pub active: Active,
    pub history: History,
    pub results: Results,
    pub confirm: Option<Confirm>,
    pub notice: Option<String>,
    pub connection: Option<String>,
    /// Newest job still being processed, from `Active` discovery; not the tracked job's state.
    pub running: Option<i64>,
    /// The operator release-authorization screen's state.
    pub release: Release,
    /// The appliance-wide audit state. Visible in every screen; a hold blocks start, export and
    /// delivery in jobd regardless of what this console shows.
    pub audit: Audit,
}

impl App {
    pub fn new() -> Self {
        Self {
            screen: Screen::Intake,
            quit: false,
            intake: Intake {
                entries: Vec::new(),
                more: false,
                free_bytes: 0,
                reserve_bytes: 0,
                offset: 0,
                cursor: 0,
                selected: BTreeSet::new(),
            },
            active: Active {
                job: 0,
                summary: None,
                last_seen: None,
                notice: None,
                error: None,
            },
            history: History {
                jobs: Vec::new(),
                more: false,
                offset: 0,
                cursor: 0,
            },
            results: Results {
                job: 0,
                rows: Vec::new(),
                more: false,
                offset: 0,
                requested: 0,
                cursor: 0,
                collapsed: BTreeSet::new(),
                detail: false,
                notice: None,
            },
            confirm: None,
            notice: None,
            connection: None,
            running: None,
            release: Release::new(0),
            audit: Audit {
                status: None,
                last_seen: None,
            },
        }
    }

    /// Bytes of the visible page that are selected. Entries selected on another page are not
    /// counted; jobd re-checks capacity against the full selection.
    pub fn selected_bytes(&self) -> u64 {
        self.intake
            .entries
            .iter()
            .filter(|e| self.intake.selected.contains(&e.token))
            .map(|e| e.bytes)
            .sum()
    }

    pub fn selected_count(&self) -> usize {
        self.intake
            .entries
            .iter()
            .filter(|e| self.intake.selected.contains(&e.token))
            .count()
    }

    /// The free space reported is the custody filesystem, which must hold the originals plus the
    /// reserve jobd enforces (expansion allowance, one scan-limit chunk and fixed headroom), so
    /// the preview uses the daemon's configured reserve rather than a local default.
    pub fn intake_shortfall(&self) -> Option<u64> {
        let need = self
            .selected_bytes()
            .saturating_add(self.intake.reserve_bytes);
        need.checked_sub(self.intake.free_bytes)
            .filter(|gap| *gap > 0)
    }

    pub fn open_active(&mut self, job: i64) {
        self.active = Active {
            job,
            summary: None,
            last_seen: None,
            notice: None,
            error: None,
        };
        self.screen = Screen::Active;
    }

    pub fn open_results(&mut self, job: i64) {
        self.results = Results {
            job,
            rows: Vec::new(),
            more: false,
            offset: 0,
            requested: 0,
            cursor: 0,
            collapsed: BTreeSet::new(),
            detail: false,
            notice: None,
        };
        self.screen = Screen::Results;
    }

    pub fn open_release(&mut self, job: i64) {
        self.release = Release::new(job);
        self.screen = Screen::Release;
    }

    pub fn visible_rows(&self) -> Vec<Row<'_>> {
        let mut out = Vec::new();
        let mut hidden: Option<Vec<String>> = None;
        for row in &self.results.rows {
            if let Some(prefix) = &hidden {
                if row.ancestry.starts_with(prefix) {
                    continue;
                }
                hidden = None;
            }
            let container = row.ancestry.last().is_some_and(|name| !name.ends_with('/'));
            let collapsed = self.results.collapsed.contains(&row.ancestry);
            if collapsed {
                hidden = Some(row.ancestry.clone());
            }
            out.push(Row {
                depth: row.ancestry.len().saturating_sub(1),
                container,
                collapsed,
                object: row,
            });
        }
        out
    }

    pub fn current_row(&self) -> Option<Row<'_>> {
        let rows = self.visible_rows();
        rows.get(self.results.cursor).copied()
    }

    /// A one-line reason work is currently withheld, for screens that would otherwise send it.
    /// This is the console's explanation, not the enforcement: jobd gates every effect.
    pub fn audit_refusal(&self) -> Option<String> {
        let status = self.audit.status.as_ref()?;
        if !status.blocked() {
            return None;
        }
        if let Some(hold) = &status.hold {
            return Some(format!(
                "audit hold {} ({}): work is stopped until authenticated ST clearance",
                hold.id,
                terminal_text(&hold.reason)
            ));
        }
        Some(format!(
            "audit health is {}: {}",
            status.state.as_str(),
            terminal_text(&status.reason)
        ))
    }

    pub fn active_is_terminal(&self) -> bool {
        self.active
            .summary
            .as_ref()
            .is_some_and(|s| s.processing.terminal())
    }
}

#[derive(Clone, Copy)]
pub struct Row<'a> {
    pub depth: usize,
    pub container: bool,
    pub collapsed: bool,
    pub object: &'a ObjectRow,
}

pub fn coverage_label(c: Coverage) -> &'static str {
    match c {
        Coverage::CompleteConfiguredInspection => "COMPLETE_CONFIGURED_INSPECTION",
        Coverage::Partial => "PARTIAL",
        Coverage::Opaque => "OPAQUE",
        Coverage::Unprocessed => "UNPROCESSED",
    }
}

pub fn coverage_short(c: Coverage) -> &'static str {
    match c {
        Coverage::CompleteConfiguredInspection => "COMPLETE",
        Coverage::Partial => "PARTIAL",
        Coverage::Opaque => "OPAQUE",
        Coverage::Unprocessed => "UNPROCESSED",
    }
}

pub fn disposition_label(d: Disposition) -> &'static str {
    match d {
        Disposition::Held => "HELD",
        Disposition::AwaitingAuthorization => "AWAITING_AUTHORIZATION",
    }
}

pub fn processing_label(p: Processing) -> &'static str {
    match p {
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

pub fn processing_active(p: Processing) -> bool {
    !p.terminal()
}

pub fn display_width(text: &str) -> u16 {
    text.chars().map(|c| if c.is_ascii() { 1 } else { 2 }).sum()
}

pub fn human_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}
