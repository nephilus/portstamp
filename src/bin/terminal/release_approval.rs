//! Review captured release requests and import signed authorizations without operator actions
//! or payload access. Recording a decision issues, at most, a capability binding; it never
//! delivers or transfers content.

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use portstamp::protocol::{PAGE_SIZE, Reply, Request, call, terminal_text};
use portstamp::release::{
    MAX_JUSTIFICATION_BYTES, ReleaseOutcome, ReleaseQueueEntry, ReleaseRecord, ReleaseState,
    ReleaseStatus, scheme_requires_acknowledgement,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::Paragraph;
use std::io;
use std::path::Path;
use std::sync::{Arc, mpsc};
use std::time::Instant;

use super::release_sign::sign;

const BOLD: Style = Style::new().add_modifier(Modifier::BOLD);
const REVERSE: Style = Style::new().add_modifier(Modifier::REVERSED);

pub fn run(socket: &Path, key: &Path) -> io::Result<()> {
    let (send, jobs) = mpsc::channel();
    let (answers, receive) = mpsc::channel();
    let (socket, key) = (socket.to_owned(), key.to_owned());
    std::thread::Builder::new()
        .name("release-approval-rpc".into())
        .spawn(move || {
            for work in jobs {
                if answers.send(execute(&socket, &key, work)).is_err() {
                    break;
                }
            }
        })?;

    super::with_terminal(true, |terminal| {
        let mut app = App::default();
        app.send(&send, Work::Queue(0))?;
        while !app.quit {
            match receive.try_recv() {
                Ok(answer) => app.apply(&send, answer)?,
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    return Err(io::Error::other("release approval worker stopped"));
                }
            }
            if app.poll_due() {
                app.send(&send, Work::Poll(app.job()))?;
            }
            terminal.draw(|frame| app.draw(frame))?;
            if event::poll(super::TICK)? {
                match event::read()? {
                    Event::Key(key) if key.kind == KeyEventKind::Press => app.key(&send, key)?,
                    Event::Paste(text) if matches!(app.screen, Screen::Reason(_)) && app.ready => {
                        app.push_reason(&text);
                    }
                    Event::Resize(..) => terminal.clear()?,
                    _ => {}
                }
            }
        }
        Ok(())
    })
}

enum Work {
    Queue(u32),
    Read(String),
    Sign(Arc<ReleaseRecord>, ReleaseOutcome, String, Option<String>),
    Poll(i64),
}

impl Work {
    fn label(&self) -> &'static str {
        match self {
            Self::Queue(_) => "loading the pending release queue",
            Self::Read(_) => "loading the release request",
            Self::Sign(..) => "signing and recording the release decision",
            Self::Poll(_) => "checking the release verification",
        }
    }
}

enum Answer {
    Queue(u32, Vec<ReleaseQueueEntry>, bool),
    Review(Box<ReleaseRecord>),
    Recorded(Box<ReleaseRecord>),
    Status(Option<Box<ReleaseStatus>>),
    Failed(String),
}

fn execute(socket: &Path, key: &Path, work: Work) -> Answer {
    let request = match &work {
        Work::Queue(offset) => Request::ReleaseQueue { offset: *offset },
        Work::Read(id) => Request::ReleaseShow { id: id.clone() },
        Work::Sign(record, outcome, reason, acknowledgement) => {
            match sign(key, record, *outcome, reason, acknowledgement.as_deref()) {
                Ok((decision, signature)) => Request::ReleaseImport {
                    decision,
                    signature,
                },
                Err(err) => return Answer::Failed(format!("signing failed: {err:#}")),
            }
        }
        Work::Poll(job) => Request::ReleaseStatus { job: *job },
    };
    match (work, call(socket, &request)) {
        (Work::Queue(offset), Ok(Reply::ReleaseQueue { entries, more })) => {
            Answer::Queue(offset, entries, more)
        }
        (Work::Read(id), Ok(Reply::ReleaseRecord(record))) if record.request.id == id => {
            Answer::Review(record)
        }
        (Work::Sign(expected, outcome, _, _), Ok(Reply::ReleaseRecord(record)))
            if record.request.id == expected.request.id
                && record.decision.as_ref().is_some_and(|decision| {
                    decision.decision.outcome == outcome
                        && matches!(&request,
                        Request::ReleaseImport { decision: body, signature }
                        if decision.signed_json == *body && decision.signature_hex == *signature)
                }) =>
        {
            Answer::Recorded(record)
        }
        (Work::Poll(_), Ok(Reply::ReleaseStatus(status))) => Answer::Status(status.map(Box::new)),
        (_, Ok(Reply::Error(message))) => Answer::Failed(format!("jobd refused: {message}")),
        (Work::Sign(..), _) => {
            Answer::Failed("Recording not confirmed. Refresh the queue before retrying.".into())
        }
        (_, Err(err)) => Answer::Failed(format!("jobd unavailable: {err}")),
        _ => Answer::Failed("unexpected reply from jobd".into()),
    }
}

#[derive(Clone, Copy, Default)]
enum Screen {
    #[default]
    Queue,
    Review,
    Reason(ReleaseOutcome),
    Confirm(ReleaseOutcome),
}

#[derive(Default)]
struct App {
    screen: Screen,
    ready: bool,
    quit: bool,
    waiting: Option<(&'static str, Instant)>,
    status: String,
    entries: Vec<ReleaseQueueEntry>,
    offset: u32,
    more: bool,
    selected: usize,
    record: Option<Arc<ReleaseRecord>>,
    details: Vec<String>,
    reason: String,
    ack_input: String,
    scroll: usize,
    page_height: usize,
    last_poll: Option<Instant>,
}

impl App {
    fn send(&mut self, sender: &mpsc::Sender<Work>, work: Work) -> io::Result<()> {
        self.waiting = Some((work.label(), Instant::now()));
        sender.send(work).map_err(io::Error::other)
    }

    fn job(&self) -> i64 {
        self.record.as_ref().map_or(0, |record| record.request.job)
    }

    /// Poll while an approved authorization is still being verified. A denied, refused, issued or
    /// expired authorization is durable and needs no further polling.
    fn poll_due(&self) -> bool {
        self.waiting.is_none()
            && self.screen_is_review()
            && self
                .record
                .as_ref()
                .is_some_and(|record| record.decision.is_some() && !record.status.state.concluded())
            && self
                .last_poll
                .is_none_or(|polled| polled.elapsed().as_secs() >= 1)
    }

    fn screen_is_review(&self) -> bool {
        matches!(self.screen, Screen::Review)
    }

    fn apply(&mut self, sender: &mpsc::Sender<Work>, answer: Answer) -> io::Result<()> {
        self.waiting = None;
        match answer {
            Answer::Queue(offset, entries, more) => {
                if offset > 0 && entries.is_empty() {
                    return self.send(sender, Work::Queue(0));
                }
                self.selected = if offset == self.offset {
                    self.entries
                        .get(self.selected)
                        .and_then(|old| entries.iter().position(|entry| entry.id == old.id))
                        .unwrap_or(0)
                } else {
                    0
                };
                (self.entries, self.offset, self.more) = (entries, offset, more);
            }
            Answer::Review(record) => {
                self.details = details(&record);
                self.record = Some(Arc::from(record));
                self.screen = Screen::Review;
                self.scroll = 0;
                self.ack_input.clear();
                self.last_poll = None;
            }
            Answer::Recorded(record) => {
                let outcome = record
                    .decision
                    .as_ref()
                    .map(|decision| decision.decision.outcome);
                self.details = details(&record);
                if let Some(previous) = &self.record {
                    let id = previous.request.id.clone();
                    self.entries.retain(|entry| entry.id != id);
                }
                self.record = Some(Arc::from(record));
                self.screen = Screen::Review;
                self.scroll = 0;
                self.ack_input.clear();
                self.last_poll = None;
                self.status = if outcome == Some(ReleaseOutcome::Approved) {
                    "Release authorization recorded. Verification is pending. Nothing was transferred."
                        .into()
                } else {
                    "Release authorization denied. Nothing was transferred.".into()
                };
            }
            Answer::Status(status) => {
                self.last_poll = Some(Instant::now());
                let Some(record) = &mut self.record else {
                    return Ok(());
                };
                match status {
                    Some(status) if status.request_id == record.request.id => {
                        let state = status.state;
                        Arc::make_mut(record).status = *status;
                        self.details = details(record);
                        self.status = match state {
                            ReleaseState::Issued => {
                                "Verification issued the capability binding. Nothing was transferred."
                                    .into()
                            }
                            ReleaseState::Refused => {
                                "Verification refused the release. Nothing was transferred.".into()
                            }
                            ReleaseState::Expired => {
                                "The capability is expired. Nothing was transferred.".into()
                            }
                            _ => "Verification is still running. Nothing was transferred.".into(),
                        };
                    }
                    Some(_) => self.status = "jobd answered for another release request".into(),
                    None => self.status = "no release verification recorded".into(),
                }
            }
            Answer::Failed(message) => {
                if let Screen::Confirm(outcome) = self.screen {
                    self.screen = Screen::Reason(outcome);
                }
                self.status = terminal_text(&message);
            }
        }
        Ok(())
    }

    fn back_to_queue(&mut self) {
        self.screen = Screen::Queue;
        self.record = None;
        self.details.clear();
        self.reason.clear();
        self.ack_input.clear();
        self.last_poll = None;
    }

    fn key(&mut self, sender: &mpsc::Sender<Work>, key: KeyEvent) -> io::Result<()> {
        let ctrl_c =
            key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
        if self.waiting.is_some() {
            // Once submitted, stay on the confirmation until jobd reports the outcome.
            if !matches!(self.screen, Screen::Confirm(_)) {
                self.quit = ctrl_c || key.code == KeyCode::Char('q');
            }
            return Ok(());
        }
        if ctrl_c {
            self.quit = true;
        } else if self.ready {
            match self.screen {
                Screen::Queue => {
                    let request = match key.code {
                        KeyCode::Char('q') | KeyCode::Esc => {
                            self.quit = true;
                            None
                        }
                        KeyCode::Up => {
                            self.selected = self.selected.saturating_sub(1);
                            None
                        }
                        KeyCode::Down if self.selected + 1 < self.entries.len() => {
                            self.selected += 1;
                            None
                        }
                        KeyCode::PageUp if self.offset > 0 => {
                            Some(Work::Queue(self.offset.saturating_sub(PAGE_SIZE as u32)))
                        }
                        KeyCode::PageDown if self.more => {
                            Some(Work::Queue(self.offset.saturating_add(PAGE_SIZE as u32)))
                        }
                        KeyCode::Char('r') => Some(Work::Queue(0)),
                        KeyCode::Enter => self
                            .entries
                            .get(self.selected)
                            .map(|entry| Work::Read(entry.id.clone())),
                        _ => None,
                    };
                    if let Some(work) = request {
                        self.status.clear();
                        self.send(sender, work)?;
                    }
                }
                Screen::Review => match key.code {
                    KeyCode::Char('q') => self.quit = true,
                    KeyCode::Esc => {
                        self.status.clear();
                        self.back_to_queue();
                    }
                    KeyCode::Char(c @ ('a' | 'A' | 'd' | 'D'))
                        if self.record.as_ref().is_some_and(|record| {
                            record.decision.is_none()
                                && record.status.state == ReleaseState::Pending
                        }) =>
                    {
                        self.reason.clear();
                        self.status.clear();
                        self.screen = Screen::Reason(if c.eq_ignore_ascii_case(&'a') {
                            ReleaseOutcome::Approved
                        } else {
                            ReleaseOutcome::Denied
                        });
                    }
                    code => self.scroll(code),
                },
                Screen::Reason(outcome) => match key.code {
                    KeyCode::Esc => {
                        self.screen = Screen::Review;
                        self.status.clear();
                        self.reason.clear();
                    }
                    KeyCode::Backspace => {
                        self.reason.pop();
                        self.status.clear();
                    }
                    KeyCode::Enter if self.reason.trim().is_empty() => {
                        self.status = "a reason is required for the signed decision".into();
                    }
                    KeyCode::Enter => {
                        self.screen = Screen::Confirm(outcome);
                        self.reason = self.reason.trim().to_owned();
                        self.ack_input.clear();
                        self.status.clear();
                        self.scroll = 0;
                    }
                    KeyCode::Char(c)
                        if !key
                            .modifiers
                            .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                    {
                        self.push_reason(c.encode_utf8(&mut [0; 4]));
                    }
                    _ => {}
                },
                Screen::Confirm(outcome) => {
                    let required = self.required_ack(outcome).map(str::to_owned);
                    match key.code {
                        KeyCode::Esc => {
                            self.screen = Screen::Reason(outcome);
                            self.status.clear();
                            self.ack_input.clear();
                        }
                        KeyCode::Char('y' | 'Y') => {
                            if let Some(scheme) = &required
                                && self.ack_input != *scheme
                            {
                                self.status = format!(
                                    "type the exact scheme {scheme} to acknowledge, then y"
                                );
                            } else if let Some(record) = &self.record {
                                self.status.clear();
                                self.send(
                                    sender,
                                    Work::Sign(
                                        Arc::clone(record),
                                        outcome,
                                        self.reason.clone(),
                                        required.map(|_| self.ack_input.clone()),
                                    ),
                                )?;
                            }
                        }
                        KeyCode::Char('n' | 'N') if required.is_none() => {
                            self.screen = Screen::Reason(outcome);
                            self.status.clear();
                        }
                        KeyCode::Backspace if required.is_some() => {
                            self.ack_input.pop();
                            self.status.clear();
                        }
                        KeyCode::Char(c)
                            if required.is_some()
                                && !key
                                    .modifiers
                                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
                        {
                            if !c.is_control() && self.ack_input.len() < 16 {
                                self.ack_input.push(c);
                                self.status.clear();
                            }
                        }
                        code => self.scroll(code),
                    }
                }
            }
        }
        Ok(())
    }

    fn scroll(&mut self, code: KeyCode) {
        let step = self.page_height.saturating_sub(1).max(1);
        self.scroll = match code {
            KeyCode::Up => self.scroll.saturating_sub(1),
            KeyCode::Down => self.scroll.saturating_add(1),
            KeyCode::PageUp => self.scroll.saturating_sub(step),
            KeyCode::PageDown => self.scroll.saturating_add(step),
            KeyCode::Home => 0,
            KeyCode::End => usize::MAX,
            _ => self.scroll,
        };
    }

    fn push_reason(&mut self, text: &str) {
        if self.reason.len() + text.len() > MAX_JUSTIFICATION_BYTES
            || text.chars().any(char::is_control)
        {
            self.status =
                format!("Use at most {MAX_JUSTIFICATION_BYTES} bytes without control characters.");
        } else {
            self.reason.push_str(text);
            self.status.clear();
        }
    }

    fn required_ack(&self, outcome: ReleaseOutcome) -> Option<&'static str> {
        if outcome != ReleaseOutcome::Approved {
            return None;
        }
        let record = self.record.as_ref()?;
        let scheme = record.request.recorded_scheme().ok()?;
        scheme_requires_acknowledgement(scheme).then_some(scheme)
    }

    fn draw(&mut self, frame: &mut Frame) {
        let area = frame.area();
        self.ready = area.width >= 80 && area.height >= 24;
        if !self.ready {
            frame.render_widget(
                Paragraph::new("Resize to 80x24 to continue. Ctrl+C quits when idle."),
                area,
            );
            return;
        }
        let [header, body, footer] = Layout::vertical([
            Constraint::Length(3),
            Constraint::Min(1),
            Constraint::Length(3),
        ])
        .areas(area);
        frame.render_widget(
            Paragraph::new(vec![
                Line::styled(" PORTSTAMP / RELEASE APPROVER CONSOLE", BOLD),
                Line::from(" Authorization records only. No content is delivered or transferred."),
            ]),
            header,
        );
        let [body, position] =
            Layout::vertical([Constraint::Min(1), Constraint::Length(1)]).areas(body);
        self.page_height = usize::from(body.height);
        let keys = match self.screen {
            Screen::Queue => {
                self.draw_queue(frame, body);
                " Up/Down select  PgUp/PgDn page  Enter review  r refresh  q quit"
            }
            Screen::Review => {
                let count = render_document(frame, body, &self.details, &mut self.scroll, false);
                render_position(frame, position, self.scroll, self.page_height, count);
                if self.record.as_ref().is_some_and(|record| {
                    record.decision.is_none() && record.status.state == ReleaseState::Pending
                }) {
                    " Up/Down/PgUp/PgDn scroll  a approve  d deny  Esc back  q quit"
                } else {
                    " Up/Down/PgUp/PgDn scroll  Esc back  q quit"
                }
            }
            Screen::Reason(outcome) => {
                if let Some(record) = &self.record {
                    let lines = [
                        format!(
                            " reason for {} of release request {}",
                            outcome_label(outcome),
                            terminal_text(&record.request.id)
                        ),
                        format!(
                            " job {} / {} of {} bytes",
                            record.request.job,
                            self.reason.len(),
                            MAX_JUSTIFICATION_BYTES
                        ),
                        String::new(),
                        format!(" {}_", terminal_text(&self.reason)),
                    ];
                    render_document(frame, body, &lines, &mut 0, true);
                }
                " Type reason  Enter continue  Esc discard"
            }
            Screen::Confirm(outcome) => {
                if let Some(record) = &self.record {
                    let request_scheme = record.request.recorded_scheme().unwrap_or("unknown");
                    let required = self.required_ack(outcome);
                    let mut lines = vec![
                        format!(" Sign and import release {}?", outcome_label(outcome)),
                        format!(
                            " request {} / job {}",
                            terminal_text(&record.request.id),
                            record.request.job
                        ),
                        format!(
                            " destination {} / scheme {}",
                            terminal_text(&record.request.input.destination),
                            request_scheme
                        ),
                        format!(
                            " manifest digest {}",
                            terminal_text(&record.status.manifest_sha256)
                        ),
                        " The job stays held. No content is released, delivered or transferred."
                            .into(),
                        format!(" reason {}", terminal_text(&self.reason)),
                    ];
                    if let Some(scheme) = required {
                        lines.push(format!(
                            " acknowledge by typing the exact scheme {} (typed {})",
                            scheme,
                            if self.ack_input.is_empty() {
                                "-".to_owned()
                            } else {
                                terminal_text(&self.ack_input)
                            }
                        ));
                    }
                    let count = render_document(frame, body, &lines, &mut self.scroll, false);
                    render_position(frame, position, self.scroll, self.page_height, count);
                }
                if self.required_ack(outcome).is_some() {
                    if self
                        .required_ack(outcome)
                        .is_some_and(|scheme| self.ack_input == scheme)
                    {
                        " y sign and record  Esc back  Up/Down/PgUp/PgDn scroll"
                    } else {
                        " type the exact scheme to acknowledge, then y  Esc back  Up/Down scroll"
                    }
                } else {
                    " y sign and record  n/Esc back  Up/Down/PgUp/PgDn scroll"
                }
            }
        };
        let keys = if self.waiting.is_some() && matches!(self.screen, Screen::Confirm(_)) {
            " Decision submitted. Wait for jobd to record it."
        } else {
            keys
        };
        let status = self
            .waiting
            .and_then(|(work, started)| {
                (self.status.is_empty() || matches!(self.screen, Screen::Confirm(_))).then(|| {
                    if matches!(self.screen, Screen::Confirm(_)) && started.elapsed().as_secs() >= 3
                    {
                        format!(" {work}... Waiting for jobd.")
                    } else {
                        format!(" {work}...")
                    }
                })
            })
            .unwrap_or_else(|| format!(" {}", self.status));
        let width = usize::from(footer.width);
        let lines =
            std::iter::once(Line::from(keys)).chain(
                status.as_bytes().chunks(width).take(2).map(|row| {
                    Line::styled(std::str::from_utf8(row).expect("sanitized ASCII"), BOLD)
                }),
            );
        frame.render_widget(Paragraph::new(lines.collect::<Vec<_>>()), footer);
    }

    fn draw_queue(&self, frame: &mut Frame, area: Rect) {
        let mut lines = vec![Line::styled(
            format!(
                " pending release requests / page {}{}",
                self.offset / PAGE_SIZE as u32 + 1,
                if self.more { " (more: PgDn)" } else { "" }
            ),
            BOLD,
        )];
        if self.entries.is_empty() && self.waiting.is_none() {
            lines.push(Line::from(" No requests shown. Press r to refresh."));
        }
        let height = (usize::from(area.height).saturating_sub(2) / 2).max(1);
        lines.extend(
            self.entries
                .iter()
                .enumerate()
                .skip(self.selected / height * height)
                .take(height)
                .flat_map(|(i, entry)| {
                    let style = if i == self.selected {
                        REVERSE
                    } else {
                        Style::default()
                    };
                    [
                        Line::styled(
                            format!(
                                " {}  job {}  uid {}  request {}",
                                if i == self.selected { '>' } else { ' ' },
                                entry.job,
                                entry.requested_by_uid,
                                terminal_text(&entry.id)
                            ),
                            style,
                        ),
                        Line::styled(
                            format!(
                                "     scheme {} / destination {}",
                                terminal_text(&entry.scheme),
                                terminal_text(&entry.destination)
                            ),
                            style,
                        ),
                    ]
                }),
        );
        frame.render_widget(Paragraph::new(lines), area);
    }
}

fn outcome_label(outcome: ReleaseOutcome) -> &'static str {
    match outcome {
        ReleaseOutcome::Approved => "approval",
        ReleaseOutcome::Denied => "denial",
    }
}

fn coverage_label(coverage: portstamp::protocol::Coverage) -> &'static str {
    use portstamp::protocol::Coverage;
    match coverage {
        Coverage::CompleteConfiguredInspection => "COMPLETE_CONFIGURED_INSPECTION",
        Coverage::Partial => "PARTIAL",
        Coverage::Opaque => "OPAQUE",
        Coverage::Unprocessed => "UNPROCESSED",
    }
}

fn disposition_label(disposition: portstamp::protocol::Disposition) -> &'static str {
    use portstamp::protocol::Disposition;
    match disposition {
        Disposition::Held => "HELD",
        Disposition::AwaitingAuthorization => "AWAITING_AUTHORIZATION",
    }
}

fn details(record: &ReleaseRecord) -> Vec<String> {
    let request = &record.request;
    let mut lines = vec![
        format!(
            " request {} / job {} / {}",
            terminal_text(&request.id),
            request.job,
            record.status.state.as_str().to_uppercase()
        ),
        format!(
            " requester uid {} / unix {}",
            request.requested_by_uid, request.requested_unix
        ),
        format!(" job request {}", terminal_text(&request.job_request)),
        format!(" request digest {}", terminal_text(&record.request_sha256)),
        format!(" policy {}", terminal_text(&request.policy_id)),
        format!(" policy digest {}", terminal_text(&request.policy_sha256)),
        format!(
            " pinned key {}",
            terminal_text(&request.approver_key_sha256)
        ),
        format!(
            " manifest digest {}",
            terminal_text(&request.manifest_sha256)
        ),
        format!(" scan digest {}", terminal_text(&request.scan_sha256)),
        format!(
            " definitions digest {}",
            terminal_text(&request.definitions_digest)
        ),
        format!(
            " originals {} / frozen derived files {}",
            request.original_count, request.derived_count
        ),
        format!(
            " coverage {} / disposition {} / scan decision {}",
            coverage_label(request.coverage),
            disposition_label(request.disposition),
            terminal_text(&request.scan_decision)
        ),
        String::new(),
        " OPERATOR REQUEST (NOT VERIFIED)".into(),
        format!(
            " destination: {} / scheme: {}",
            terminal_text(&request.input.destination),
            request.recorded_scheme().unwrap_or("unknown")
        ),
        format!(
            " justification: {}",
            terminal_text(&request.input.justification)
        ),
    ];
    if let Some(decision) = &record.decision {
        lines.extend([
            String::new(),
            format!(
                " recorded {} by {} (uid {})",
                outcome_label(decision.decision.outcome),
                terminal_text(&decision.approver),
                decision.imported_by_uid
            ),
            format!(
                " reason {}",
                terminal_text(&decision.decision.justification)
            ),
            format!(
                " issued unix {} / expires unix {} / recorded unix {}",
                decision.decision.issued_unix,
                decision.decision.expires_unix,
                decision.imported_unix
            ),
        ]);
        if let Some(acknowledged) = &decision.decision.acknowledged_scheme {
            lines.push(format!(
                " acknowledged scheme {}",
                terminal_text(acknowledged)
            ));
        }
    }
    if !record.status.detail.is_empty() {
        lines.extend([
            String::new(),
            format!(" verification {}", terminal_text(&record.status.detail)),
        ]);
    }
    if let Some(expires) = record.status.capability_expires_unix {
        lines.push(format!(" capability expires unix {expires}"));
    }
    lines
}

// All document fields are sanitized to ASCII. Bound display rows without truncating any field;
// the same visual-row count drives scrolling after a resize.
fn render_document(
    frame: &mut Frame,
    area: Rect,
    lines: &[String],
    scroll: &mut usize,
    tail: bool,
) -> usize {
    let width = usize::from(area.width);
    let height = usize::from(area.height);
    let rows = |line: &String| line.len().max(1).div_ceil(width);
    let count = lines.iter().map(rows).sum::<usize>();
    let last = count.saturating_sub(height);
    *scroll = if tail { last } else { (*scroll).min(last) };
    let visible = lines
        .iter()
        .flat_map(|line| {
            (0..rows(line))
                .map(move |i| Line::from(&line[i * width..((i + 1) * width).min(line.len())]))
        })
        .skip(*scroll)
        .take(height)
        .collect::<Vec<_>>();
    frame.render_widget(Paragraph::new(visible), area);
    count
}

fn render_position(frame: &mut Frame, area: Rect, scroll: usize, height: usize, count: usize) {
    if count > height {
        frame.render_widget(
            Paragraph::new(format!(
                " {}-{}/{} lines  Home/End",
                scroll + 1,
                scroll + height,
                count
            )),
            area,
        );
    }
}
