//! Review captured waiver requests without access to operator actions or job payloads.

use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use portstamp::protocol::{PAGE_SIZE, Reply, Request, call, terminal_text};
use portstamp::waiver::{DecisionOutcome, MAX_JUSTIFICATION_BYTES, WaiverQueueEntry, WaiverRecord};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::Paragraph;
use std::io;
use std::path::Path;
use std::sync::{Arc, mpsc};
use std::time::Instant;

use super::approval_sign::sign;
use super::model::human_bytes;

const BOLD: Style = Style::new().add_modifier(Modifier::BOLD);
const REVERSE: Style = Style::new().add_modifier(Modifier::REVERSED);

pub fn run(socket: &Path, key: &Path) -> io::Result<()> {
    let (send, jobs) = mpsc::channel();
    let (answers, receive) = mpsc::channel();
    let (socket, key) = (socket.to_owned(), key.to_owned());
    std::thread::Builder::new()
        .name("approval-rpc".into())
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
                    return Err(io::Error::other("approval worker stopped"));
                }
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
    Sign(Arc<WaiverRecord>, DecisionOutcome, String),
}

impl Work {
    fn label(&self) -> &'static str {
        match self {
            Self::Queue(_) => "loading the pending queue",
            Self::Read(_) => "loading the request",
            Self::Sign(..) => "signing and recording the decision",
        }
    }
}

enum Answer {
    Queue(u32, Vec<WaiverQueueEntry>, bool),
    Review(Box<WaiverRecord>),
    Recorded(DecisionOutcome),
    Failed(String),
}

fn execute(socket: &Path, key: &Path, work: Work) -> Answer {
    let request = match &work {
        Work::Queue(offset) => Request::WaiverQueue { offset: *offset },
        Work::Read(id) => Request::WaiverShow { id: id.clone() },
        Work::Sign(record, outcome, reason) => match sign(key, record, *outcome, reason) {
            Ok((decision, signature)) => Request::WaiverImport {
                decision,
                signature,
            },
            Err(err) => return Answer::Failed(format!("signing failed: {err:#}")),
        },
    };
    match (work, call(socket, &request)) {
        (Work::Queue(offset), Ok(Reply::WaiverQueue { entries, more })) => {
            Answer::Queue(offset, entries, more)
        }
        (Work::Read(id), Ok(Reply::WaiverRecord(record))) if record.request.id == id => {
            Answer::Review(record)
        }
        (Work::Sign(expected, outcome, _), Ok(Reply::WaiverRecord(record)))
            if record.request.id == expected.request.id
                && record.decision.as_ref().is_some_and(|decision| {
                    decision.decision.outcome == outcome
                        && matches!(&request,
                        Request::WaiverImport { decision: body, signature }
                        if decision.signed_json == *body && decision.signature_hex == *signature)
                }) =>
        {
            Answer::Recorded(outcome)
        }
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
    Reason(DecisionOutcome),
    Confirm(DecisionOutcome),
}

#[derive(Default)]
struct App {
    screen: Screen,
    ready: bool,
    quit: bool,
    waiting: Option<(&'static str, Instant)>,
    status: String,
    entries: Vec<WaiverQueueEntry>,
    offset: u32,
    more: bool,
    selected: usize,
    record: Option<Arc<WaiverRecord>>,
    details: Vec<String>,
    reason: String,
    scroll: usize,
    page_height: usize,
}

impl App {
    fn send(&mut self, sender: &mpsc::Sender<Work>, work: Work) -> io::Result<()> {
        self.waiting = Some((work.label(), Instant::now()));
        sender.send(work).map_err(io::Error::other)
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
            }
            Answer::Recorded(outcome) => {
                let verdict = if outcome == DecisionOutcome::Approved {
                    "approved"
                } else {
                    "denied"
                };
                self.status = format!(
                    "Decision recorded: {verdict}. Job stays held. Nothing was transferred."
                );
                if let Some(record) = &self.record {
                    self.entries.retain(|entry| entry.id != record.request.id);
                    self.selected = self.selected.min(self.entries.len().saturating_sub(1));
                }
                self.back_to_queue();
                self.send(sender, Work::Queue(0))?;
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
    }

    fn key(&mut self, sender: &mpsc::Sender<Work>, key: KeyEvent) -> io::Result<()> {
        let ctrl_c =
            key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL);
        if let Some((_, _)) = self.waiting {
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
                        if self.record.as_ref().is_some_and(|r| r.decision.is_none()) =>
                    {
                        self.reason.clear();
                        self.status.clear();
                        self.screen = Screen::Reason(if c.eq_ignore_ascii_case(&'a') {
                            DecisionOutcome::Approved
                        } else {
                            DecisionOutcome::Denied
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
                Screen::Confirm(outcome) => match key.code {
                    KeyCode::Char('n' | 'N') | KeyCode::Esc => {
                        self.screen = Screen::Reason(outcome);
                        self.status.clear();
                    }
                    KeyCode::Char('y' | 'Y') => {
                        if let Some(record) = &self.record {
                            self.status.clear();
                            self.send(
                                sender,
                                Work::Sign(Arc::clone(record), outcome, self.reason.clone()),
                            )?;
                        }
                    }
                    code => self.scroll(code),
                },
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
                Line::styled(" PORTSTAMP / APPROVER CONSOLE", BOLD),
                Line::from(" Report only. Decisions do not change coverage or release held jobs."),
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
                if self.record.as_ref().is_some_and(|r| r.decision.is_none()) {
                    " Up/Down/PgUp/PgDn scroll  a approve  d deny  Esc back  q quit"
                } else {
                    " Up/Down/PgUp/PgDn scroll  Esc back  q quit"
                }
            }
            Screen::Reason(outcome) => {
                if let Some(record) = &self.record {
                    let lines = [
                        format!(
                            " reason for {} of request {}",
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
                    let lines = [
                        format!(" Sign and import: {}?", outcome_label(outcome)),
                        format!(
                            " request {} / job {}",
                            terminal_text(&record.request.id),
                            record.request.job
                        ),
                        format!(" digest {}", terminal_text(&record.request_sha256)),
                        " The job stays held. Nothing will be released or transferred.".into(),
                        format!(" reason {}", terminal_text(&self.reason)),
                    ];
                    let count = render_document(frame, body, &lines, &mut self.scroll, false);
                    render_position(frame, position, self.scroll, self.page_height, count);
                }
                " y sign and record  n/Esc back  Up/Down/PgUp/PgDn scroll"
            }
        };
        let keys = if self.waiting.is_some() && matches!(self.screen, Screen::Confirm(_)) {
            " Decision submitted. Wait for jobd to respond."
        } else {
            keys
        };
        let status = self
            .waiting
            .and_then(|(work, started)| {
                // Keep the outcome visible during the post-decision refresh.
                (self.status.is_empty() || matches!(self.screen, Screen::Confirm(_))).then(|| {
                    if matches!(self.screen, Screen::Confirm(_)) && started.elapsed().as_secs() >= 3
                    {
                        format!(" {work}... Waiting for jobd to recheck custody.")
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
                " pending waiver requests / page {}{}",
                self.offset / PAGE_SIZE as u32 + 1,
                if self.more { " (more: PgDn)" } else { "" }
            ),
            BOLD,
        )];
        if self.entries.is_empty() && self.waiting.is_none() {
            lines.push(Line::from(" No requests shown. Press r to refresh."));
        }
        let height = usize::from(area.height).saturating_sub(2).max(1);
        lines.extend(
            self.entries
                .iter()
                .enumerate()
                .skip(self.selected / height * height)
                .take(height)
                .map(|(i, entry)| {
                    Line::styled(
                        format!(
                            " {}  request {}  job {}  uid {}",
                            if i == self.selected { '>' } else { ' ' },
                            terminal_text(&entry.id),
                            entry.job,
                            entry.requested_by_uid
                        ),
                        if i == self.selected {
                            REVERSE
                        } else {
                            Style::default()
                        },
                    )
                }),
        );
        frame.render_widget(Paragraph::new(lines), area);
    }
}

fn outcome_label(outcome: DecisionOutcome) -> &'static str {
    match outcome {
        DecisionOutcome::Approved => "approval",
        DecisionOutcome::Denied => "denial",
    }
}

fn details(record: &WaiverRecord) -> Vec<String> {
    let request = &record.request;
    let input = &request.input;
    let mut lines = vec![
        format!(
            " request {} / job {} / {}",
            terminal_text(&request.id),
            request.job,
            if record.decision.is_some() {
                "DECIDED"
            } else {
                "PENDING"
            }
        ),
        format!(
            " requester uid {} / unix {}",
            request.requested_by_uid, request.requested_unix
        ),
        format!(" job request {}", terminal_text(&request.job_request)),
        format!(" request digest {}", terminal_text(&record.request_sha256)),
        format!(" policy {}", terminal_text(&request.policy_id)),
        format!(" policy digest {}", terminal_text(&request.policy_sha256)),
        format!(" evidence hash {}", terminal_text(&request.evidence_sha256)),
        format!(
            " pinned key {}",
            terminal_text(&request.approver_key_sha256)
        ),
        String::new(),
        " CLAIMS FROM REQUESTER (NOT VERIFIED)".into(),
    ];
    for (label, text) in [
        ("file class", &input.file_class),
        ("data owner", &input.data_owner),
        ("recipient", &input.recipient),
        ("destination", &input.destination),
        ("business need", &input.business_need),
        ("safer route", &input.safer_route),
        ("safeguards", &input.safeguards),
    ] {
        lines.push(format!(" {label}: {}", terminal_text(text)));
    }
    lines.extend([String::new(), " HELD ORIGINALS / RECORDED EVIDENCE".into()]);
    for original in &request.originals {
        lines.push(format!(
            " {} ({})",
            terminal_text(&original.name),
            human_bytes(original.bytes)
        ));
        lines.push(format!("   sha256 {}", terminal_text(&original.sha256)));
        for reason in &original.hold_reasons {
            lines.push(format!("   {}", reason.label()));
        }
    }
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
