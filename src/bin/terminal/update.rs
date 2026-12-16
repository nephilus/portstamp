use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use portstamp::protocol::{PAGE_SIZE, Processing, Request, terminal_text};
use portstamp::release::{MAX_DESTINATION_BYTES, MAX_JUSTIFICATION_BYTES};
use portstamp::uploader::{MAX_TOKEN_BYTES, token_is_bounded};

use super::model::{
    App, Confirm, CredentialField, ReleaseField, ReleaseStage, Screen, processing_active,
};
use super::rpc::{Client, ReplyKind};

pub fn handle(app: &mut App, client: &mut Client, key: KeyEvent) {
    let ctrl_c = key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c');
    if ctrl_c {
        app.quit = true;
        return;
    }
    if let Some(confirm) = app.confirm {
        match key.code {
            KeyCode::Char('y' | 'Y') => {
                app.confirm = None;
                match confirm {
                    Confirm::CancelJob => {
                        let job = app.active.job;
                        client.send(Request::Cancel { job });
                    }
                    Confirm::StartJob => start(app, client),
                }
            }
            KeyCode::Char('n' | 'N') | KeyCode::Esc => app.confirm = None,
            _ => {}
        }
        return;
    }
    match app.screen {
        Screen::Intake => intake(app, client, key),
        Screen::Review => review(app, key),
        Screen::Active => active(app, client, key),
        Screen::History => history(app, client, key),
        Screen::Results => results(app, client, key),
        Screen::Release => release(app, client, key),
    }
}

fn intake(app: &mut App, client: &mut Client, key: KeyEvent) {
    let len = app.intake.entries.len();
    match key.code {
        KeyCode::Char('q') | KeyCode::Esc => app.quit = true,
        KeyCode::Up | KeyCode::Char('k') => app.intake.cursor = app.intake.cursor.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => {
            if len > 0 {
                app.intake.cursor = (app.intake.cursor + 1).min(len - 1);
            }
        }
        KeyCode::Char(' ') => {
            if let Some(entry) = app.intake.entries.get(app.intake.cursor)
                && !app.intake.selected.remove(&entry.token)
            {
                app.intake.selected.insert(entry.token.clone());
            }
        }
        KeyCode::Char('a') => {
            for entry in &app.intake.entries {
                app.intake.selected.insert(entry.token.clone());
            }
        }
        KeyCode::Char('c') => app.intake.selected.clear(),
        KeyCode::Right | KeyCode::Char('n') if app.intake.more => {
            client.send(Request::Intake {
                offset: app.intake.offset + PAGE_SIZE as u32,
            });
        }
        KeyCode::Left | KeyCode::Char('p') if app.intake.offset > 0 => {
            client.send(Request::Intake {
                offset: app.intake.offset.saturating_sub(PAGE_SIZE as u32),
            });
        }
        KeyCode::Char('r') => client.send(Request::Intake {
            offset: app.intake.offset,
        }),
        KeyCode::Enter if !app.intake.selected.is_empty() => app.screen = Screen::Review,
        KeyCode::Char('h') => {
            client.send(Request::History { offset: 0 });
            app.screen = Screen::History;
        }
        _ => {}
    }
}

fn review(app: &mut App, key: KeyEvent) {
    match key.code {
        KeyCode::Esc | KeyCode::Char('b') => app.screen = Screen::Intake,
        KeyCode::Enter if !app.intake.selected.is_empty() => app.confirm = Some(Confirm::StartJob),
        _ => {}
    }
}

fn start(app: &mut App, client: &mut Client) {
    let selected: Vec<String> = app.intake.selected.iter().cloned().collect();
    if selected.is_empty() {
        return;
    }
    if let Some(reason) = app.audit_refusal() {
        app.notice = Some(format!("start withheld: {reason}"));
        return;
    }
    app.notice = None;
    client.send(Request::Start { selected });
}

fn active(app: &mut App, client: &mut Client, key: KeyEvent) {
    match key.code {
        KeyCode::Char('q') => app.quit = true,
        KeyCode::Esc | KeyCode::Char('h') => {
            client.send(Request::History { offset: 0 });
            app.screen = Screen::History;
        }
        KeyCode::Char('r') => {
            app.active.notice = None;
            client.send(Request::Status {
                job: app.active.job,
            });
        }
        KeyCode::Char('c') => {
            if app
                .active
                .summary
                .as_ref()
                .is_some_and(|s| processing_active(s.processing))
            {
                app.confirm = Some(Confirm::CancelJob);
            }
        }
        KeyCode::Char('o') => {
            let job = app.active.job;
            client.send(Request::Objects { job, offset: 0 });
            app.open_results(job);
        }
        KeyCode::Char('e')
            if app
                .active
                .summary
                .as_ref()
                .is_some_and(|s| s.processing == Processing::Reported) =>
        {
            if let Some(reason) = app.audit_refusal() {
                app.active.notice = Some(format!("export withheld: {reason}"));
                return;
            }
            app.active.notice = None;
            client.send(Request::Export {
                job: app.active.job,
            });
        }
        KeyCode::Char('l')
            if app
                .active
                .summary
                .as_ref()
                .is_some_and(|s| s.processing == Processing::Reported) =>
        {
            let job = app.active.job;
            app.open_release(job);
            app.release.notice = None;
            client.send(Request::ReleaseStatus { job });
        }
        // Captures a request for the attached device the media broker reports as unlisted. The
        // console only shows the recorded request; the approver imports the signed decision from
        // its own account, and the broker still verifies the installed allowlist itself.
        KeyCode::Char('w') if app.active.job > 0 => {
            app.active.notice = None;
            client.send(Request::DeviceAllowlistRequest {
                job: app.active.job,
            });
        }
        _ => {}
    }
}

fn history(app: &mut App, client: &mut Client, key: KeyEvent) {
    let len = app.history.jobs.len();
    match key.code {
        KeyCode::Char('q') => app.quit = true,
        KeyCode::Esc | KeyCode::Char('i') => {
            app.screen = Screen::Intake;
            client.send(Request::Intake {
                offset: app.intake.offset,
            });
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.history.cursor = app.history.cursor.saturating_sub(1)
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if len > 0 {
                app.history.cursor = (app.history.cursor + 1).min(len - 1);
            }
        }
        KeyCode::Right | KeyCode::Char('n') if app.history.more => {
            client.send(Request::History {
                offset: app.history.offset + PAGE_SIZE as u32,
            });
        }
        KeyCode::Left | KeyCode::Char('p') if app.history.offset > 0 => {
            client.send(Request::History {
                offset: app.history.offset.saturating_sub(PAGE_SIZE as u32),
            });
        }
        KeyCode::Char('r') => client.send(Request::History {
            offset: app.history.offset,
        }),
        KeyCode::Enter => {
            if let Some(job) = app.history.jobs.get(app.history.cursor) {
                // The listed row describes that job at page time; ask again so the active screen
                // shows the job the operator selected, not whatever started since.
                let job = job.clone();
                app.open_active(job.job);
                app.active.last_seen = Some(std::time::Instant::now());
                app.active.summary = Some(job);
                client.send(Request::Status {
                    job: app.active.job,
                });
            }
        }
        _ => {}
    }
}

fn results(app: &mut App, client: &mut Client, key: KeyEvent) {
    let visible = app.visible_rows().len();
    match key.code {
        KeyCode::Char('q') => app.quit = true,
        KeyCode::Esc if app.results.detail => app.results.detail = false,
        KeyCode::Esc | KeyCode::Char('h') => {
            app.screen = Screen::Active;
            client.send(Request::Status {
                job: app.active.job,
            });
        }
        KeyCode::Char('r') => {
            let job = app.results.job;
            let offset = app.results.offset;
            app.results.requested = offset;
            client.send(Request::Objects { job, offset });
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.results.cursor = app.results.cursor.saturating_sub(1)
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if visible > 0 {
                app.results.cursor = (app.results.cursor + 1).min(visible - 1);
            }
        }
        KeyCode::Right | KeyCode::Char('n') if app.results.more => {
            let job = app.results.job;
            let offset = app.results.offset + PAGE_SIZE as u32;
            app.results.requested = offset;
            client.send(Request::Objects { job, offset });
        }
        KeyCode::Left | KeyCode::Char('p') if app.results.offset > 0 => {
            let job = app.results.job;
            let offset = app.results.offset.saturating_sub(PAGE_SIZE as u32);
            app.results.requested = offset;
            client.send(Request::Objects { job, offset });
        }
        KeyCode::Enter | KeyCode::Char(' ') => {
            if visible > 0 {
                app.results.cursor = app.results.cursor.min(visible - 1);
            }
            let container = app
                .current_row()
                .filter(|row| row.container)
                .map(|row| row.object.ancestry.clone());
            if let Some(path) = container
                && !app.results.collapsed.remove(&path)
            {
                app.results.collapsed.insert(path);
            }
        }
        KeyCode::Char('d') => app.results.detail = !app.results.detail,
        KeyCode::Char('e') => {
            if let Some(reason) = app.audit_refusal() {
                app.results.notice = Some(format!("export withheld: {reason}"));
                return;
            }
            app.results.notice = None;
            client.send(Request::Export {
                job: app.results.job,
            });
        }
        KeyCode::Char('l') => {
            let job = app.results.job;
            app.open_release(job);
            app.release.notice = None;
            client.send(Request::ReleaseStatus { job });
        }
        _ => {}
    }
}

/// The operator release screen. Both fields render masked: the destination can name an internal
/// system and the justification is free text, so the console never echoes either. The request
/// authorizes nothing and delivers nothing; it records what a separate approver must sign.
fn release(app: &mut App, client: &mut Client, key: KeyEvent) {
    match app.release.stage {
        ReleaseStage::Form => match key.code {
            KeyCode::Esc => {
                app.screen = Screen::Active;
                client.send(Request::Status {
                    job: app.active.job,
                });
            }
            KeyCode::Backspace => match app.release.field {
                ReleaseField::Destination => {
                    app.release.destination.pop();
                }
                ReleaseField::Justification => {
                    app.release.justification.pop();
                }
            },
            KeyCode::Tab => app.release.field = ReleaseField::Justification,
            KeyCode::Enter => match app.release.field {
                ReleaseField::Destination if !app.release.destination.is_empty() => {
                    app.release.field = ReleaseField::Justification;
                }
                ReleaseField::Destination => {
                    app.release.notice = Some("enter a destination".into());
                }
                ReleaseField::Justification => submit_release(app, client),
            },
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                push_masked(app, c.encode_utf8(&mut [0; 4]));
            }
            _ => {}
        },
        ReleaseStage::Waiting => {
            if key.code == KeyCode::Esc {
                // The request may already be recorded; ask for its status rather than pretending
                // the submission did not happen.
                app.release.stage = ReleaseStage::Status;
                client.send(Request::ReleaseStatus {
                    job: app.release.job,
                });
            }
        }
        ReleaseStage::Status => match key.code {
            KeyCode::Char('q') => app.quit = true,
            KeyCode::Esc => {
                app.screen = Screen::Active;
                client.send(Request::Status {
                    job: app.active.job,
                });
            }
            KeyCode::Char('r') => {
                app.release.notice = None;
                client.send(Request::ReleaseStatus {
                    job: app.release.job,
                });
            }
            KeyCode::Char('d') => begin_delivery_credential(app),
            KeyCode::Char('n') => {
                app.release.stage = ReleaseStage::Form;
                app.release.destination.clear();
                app.release.justification.clear();
                app.release.field = ReleaseField::Destination;
                app.release.notice = Some("enter a new release request".into());
            }
            _ => {}
        },
        ReleaseStage::Credential => match key.code {
            KeyCode::Esc => {
                app.release.wipe_credential();
                app.release.stage = ReleaseStage::Status;
                app.release.notice = Some("delivery cancelled".into());
                client.send(Request::ReleaseStatus {
                    job: app.release.job,
                });
            }
            KeyCode::Backspace => match app.release.credential_field {
                CredentialField::Username => {
                    app.release.username.pop();
                }
                CredentialField::Secret => {
                    app.release.secret.pop();
                }
            },
            KeyCode::Tab => {
                app.release.credential_field = match app.release.credential_field {
                    CredentialField::Username => CredentialField::Secret,
                    CredentialField::Secret => CredentialField::Username,
                };
            }
            KeyCode::Enter => match app.release.credential_field {
                CredentialField::Username => advance_to_secret(app),
                CredentialField::Secret => submit_delivery(app, client),
            },
            KeyCode::Char(c)
                if !key
                    .modifiers
                    .intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) =>
            {
                let field = match app.release.credential_field {
                    CredentialField::Username => &mut app.release.username,
                    CredentialField::Secret => &mut app.release.secret,
                };
                if field.len() + c.len_utf8() <= MAX_TOKEN_BYTES {
                    field.push(c);
                    app.release.notice = None;
                } else {
                    app.release.notice = Some(format!(
                        "each credential field is limited to {MAX_TOKEN_BYTES} bytes"
                    ));
                }
            }
            _ => {}
        },
        ReleaseStage::DeliveryWaiting => {
            if key.code == KeyCode::Esc {
                app.release.stage = ReleaseStage::Status;
                client.send(Request::ReleaseStatus {
                    job: app.release.job,
                });
            }
        }
    }
}

/// Starts the credential entry only when an issued capability is actually deliverable. A
/// delivered authorization is idempotent at jobd, but the console does not ask for a credential
/// again.
fn begin_delivery_credential(app: &mut App) {
    let Some((state, delivery, request_id)) = app.release.status.as_ref().map(|status| {
        (
            status.state,
            status.delivery.as_ref().map(|delivery| delivery.state),
            status.request_id.clone(),
        )
    }) else {
        app.release.notice = Some("no release authorization is recorded for this job".into());
        return;
    };
    if state != portstamp::release::ReleaseState::Issued {
        app.release.notice = Some("delivery requires an issued capability".into());
        return;
    }
    match delivery {
        Some(portstamp::release::DeliveryState::Delivered) => {
            app.release.notice = Some("this authorization was already delivered".into());
            return;
        }
        Some(portstamp::release::DeliveryState::Delivering) => {
            app.release.notice = Some("a delivery is already in progress".into());
            return;
        }
        _ => {}
    }
    if app.release.request_id.is_none() {
        app.release.request_id = Some(request_id);
    }
    app.release.wipe_credential();
    app.release.stage = ReleaseStage::Credential;
    app.release.notice = Some(
        "enter the registry username, then its password or access token; both stay in memory only"
            .into(),
    );
}

/// Moves from the username to the secret once the username is usable.
fn advance_to_secret(app: &mut App) {
    let username = app.release.username.trim().to_owned();
    if username.is_empty() {
        app.release.notice = Some("enter the registry username first".into());
        return;
    }
    if username.contains(':') {
        app.release.notice = Some("the username cannot contain a colon".into());
        return;
    }
    app.release.username = username;
    app.release.credential_field = CredentialField::Secret;
    app.release.notice = None;
}

fn submit_delivery(app: &mut App, client: &mut Client) {
    if let Some(reason) = app.audit_refusal() {
        app.release.notice = Some(format!("delivery withheld: {reason}"));
        app.release.stage = ReleaseStage::Status;
        return;
    }
    let username = app.release.username.trim().to_owned();
    if username.is_empty() {
        app.release.credential_field = CredentialField::Username;
        app.release.notice = Some("enter the registry username first".into());
        return;
    }
    if username.contains(':') {
        app.release.credential_field = CredentialField::Username;
        app.release.notice = Some("the username cannot contain a colon".into());
        return;
    }
    if app.release.secret.is_empty() {
        app.release.credential_field = CredentialField::Secret;
        app.release.notice = Some("enter the registry password or access token".into());
        return;
    }
    let token = format!("{username}:{}", app.release.secret);
    if !token_is_bounded(&token) {
        app.release.notice = Some(format!(
            "the username and password or access token must be trimmed and at most {MAX_TOKEN_BYTES} bytes together"
        ));
        return;
    }
    let Some(request_id) = app.release.request_id.clone() else {
        app.release.notice = Some("the release request id is missing; refresh the status".into());
        return;
    };
    app.release.wipe_credential();
    app.release.notice = Some("starting the delivery...".into());
    app.release.stage = ReleaseStage::DeliveryWaiting;
    client.send(Request::ReleaseDeliver {
        job: app.release.job,
        request_id,
        token,
    });
}

fn push_masked(app: &mut App, text: &str) {
    if text.chars().any(char::is_control) {
        return;
    }
    let (field, limit) = match app.release.field {
        ReleaseField::Destination => (&mut app.release.destination, MAX_DESTINATION_BYTES),
        ReleaseField::Justification => (&mut app.release.justification, MAX_JUSTIFICATION_BYTES),
    };
    if field.len() + text.len() <= limit {
        field.push_str(text);
        app.release.notice = None;
    } else {
        app.release.notice = Some(if limit == MAX_DESTINATION_BYTES {
            format!("destination is limited to {MAX_DESTINATION_BYTES} bytes")
        } else {
            format!("justification is limited to {MAX_JUSTIFICATION_BYTES} bytes")
        });
    }
}

fn submit_release(app: &mut App, client: &mut Client) {
    if let Some(reason) = app.audit_refusal() {
        app.release.notice = Some(format!("release request withheld: {reason}"));
        app.release.stage = ReleaseStage::Form;
        return;
    }
    if app.release.destination.trim().is_empty() || app.release.justification.trim().is_empty() {
        app.release.notice = Some("a destination and justification are required".into());
        return;
    }
    let input = portstamp::release::ReleaseInput {
        destination: app.release.destination.trim().to_owned(),
        justification: app.release.justification.trim().to_owned(),
    };
    if let Err(error) = input.validate() {
        app.release.notice = Some(terminal_text(&format!("{error:#}")));
        return;
    }
    app.release.notice = None;
    app.release.stage = ReleaseStage::Waiting;
    client.send(Request::ReleaseRequest {
        job: app.release.job,
        input,
    });
}

pub fn apply(
    app: &mut App,
    client: &mut Client,
    kind: ReplyKind,
    result: std::io::Result<portstamp::protocol::Reply>,
) {
    client.take_pending(kind);
    let reply = match result {
        Ok(reply) => {
            app.connection = None;
            reply
        }
        Err(err) => {
            let message = format!(
                "jobd unreachable at {}: {}",
                client.socket().display(),
                terminal_text(&err.to_string())
            );
            if app.connection.as_deref() != Some(message.as_str()) {
                app.connection = Some(message);
            }
            client.send(Request::Intake {
                offset: app.intake.offset,
            });
            return;
        }
    };
    use portstamp::protocol::Reply;
    match (kind, reply) {
        (
            ReplyKind::Intake,
            Reply::Intake {
                entries,
                more,
                free_bytes,
                reserve_bytes,
            },
        ) => {
            app.intake.entries = entries;
            app.intake.more = more;
            app.intake.free_bytes = free_bytes;
            app.intake.reserve_bytes = reserve_bytes;
            app.intake.cursor = app
                .intake
                .cursor
                .min(app.intake.entries.len().saturating_sub(1));
        }
        (ReplyKind::Start, Reply::Accepted { job }) => {
            app.notice = None;
            app.open_active(job);
            client.send(Request::Status { job });
        }
        // Discovery: the newest job still being processed. It is not the tracked job's state, so
        // it is only used to say which job is running now.
        (ReplyKind::Active, Reply::Active(summary)) => {
            app.running = summary.map(|summary| summary.job);
            if app.screen == Screen::Active && app.active.summary.is_none() && client.pending() == 0
            {
                // Nothing owed for the tracked job yet: ask now rather than waiting a poll.
                app.active.last_seen = Some(std::time::Instant::now());
                if app.active.job > 0 {
                    client.send(Request::Status {
                        job: app.active.job,
                    });
                }
            }
            if app.screen == Screen::History && client.pending() == 0 {
                // History may have been paged before this job existed; keep the list current.
                app.active.last_seen = Some(std::time::Instant::now());
                client.send(Request::History {
                    offset: app.history.offset,
                });
            }
        }
        // The tracked job's own record, terminal or not.
        (ReplyKind::Status, Reply::Status(summary)) => match summary {
            Some(summary) if summary.job == app.active.job => {
                app.active.last_seen = Some(std::time::Instant::now());
                app.active.error = None;
                app.active.summary = Some(summary);
            }
            Some(summary) => {
                app.active.summary = None;
                app.active.error = Some(format!(
                    "jobd answered for job {}; job {} is not current",
                    summary.job, app.active.job
                ));
            }
            // No job tracked yet: there is nothing for jobd to have a record of.
            None if app.active.job == 0 => {
                app.active.summary = None;
                app.active.error = None;
            }
            None => {
                app.active.summary = None;
                app.active.error = Some(format!("jobd has no record of job {}", app.active.job));
            }
        },
        (ReplyKind::Audit, Reply::Audit(status)) => {
            app.audit.status = Some(status);
            app.audit.last_seen = Some(std::time::Instant::now());
        }
        (ReplyKind::History, Reply::History { jobs, more }) => {
            app.history.jobs = jobs;
            app.history.more = more;
            app.history.cursor = app
                .history
                .cursor
                .min(app.history.jobs.len().saturating_sub(1));
        }
        (ReplyKind::Objects, Reply::Objects { entries, more }) => {
            app.results.offset = app.results.requested;
            app.results.rows = entries;
            app.results.more = more;
            app.results.cursor = 0;
            app.results.detail = false;
        }
        (ReplyKind::Cancel, Reply::Cancelled) => {
            app.active.notice = Some("cancellation requested".into());
            client.send(Request::Status {
                job: app.active.job,
            });
        }
        (ReplyKind::Cancel, Reply::Error(message)) => {
            app.active.notice = Some(format!("cancel refused: {}", terminal_text(&message)));
        }
        (ReplyKind::Export, Reply::Exported { name }) => {
            let notice = format!("receipt exported: {}", terminal_text(&name));
            app.active.notice = Some(notice.clone());
            app.results.notice = Some(notice);
        }
        (ReplyKind::Device, Reply::DeviceAllowlistRecord(record)) => {
            app.active.notice = Some(format!(
                "device allowlist request {} recorded; the approver imports the signed allowlist separately",
                terminal_text(&record.request.id)
            ));
        }
        (ReplyKind::Release, Reply::ReleaseRecord(record)) => {
            if app.screen == Screen::Release && record.request.job == app.release.job {
                app.release.request_id = Some(record.request.id.clone());
                app.release.status = Some(record.status.clone());
                app.release.stage = ReleaseStage::Status;
                app.release.notice = Some(format!(
                    "release request {} recorded; awaiting approver authorization",
                    terminal_text(&record.request.id)
                ));
            }
        }
        (ReplyKind::Release, Reply::DeliveryStarted { job, request_id }) => {
            if app.screen == Screen::Release && job == app.release.job {
                app.release.wipe_credential();
                app.release.request_id = Some(request_id);
                app.release.stage = ReleaseStage::Status;
                app.release.notice = Some(
                    "delivery started; the uploader is verifying and pushing the bound bytes"
                        .into(),
                );
                client.send(Request::ReleaseStatus { job });
            }
        }
        (ReplyKind::Release, Reply::ReleaseStatus(status)) => {
            if app.screen == Screen::Release {
                app.release.last_seen = Some(std::time::Instant::now());
                match status {
                    Some(status) if status.job == app.release.job => {
                        // An existing authorization is shown instead of an empty form, unless the
                        // operator has already started a new request on this screen.
                        if app.release.stage == ReleaseStage::Form
                            && app.release.request_id.is_none()
                        {
                            app.release.stage = ReleaseStage::Status;
                            app.release.request_id = Some(status.request_id.clone());
                        }
                        app.release.status = Some(status);
                    }
                    Some(_) => {
                        app.release.notice = Some("jobd answered for another job".into());
                    }
                    None => {
                        app.release.status = None;
                        if app.release.stage == ReleaseStage::Status {
                            app.release.notice =
                                Some("no release authorization recorded for this job".into());
                        }
                    }
                }
            }
        }
        (ReplyKind::Release, Reply::Error(message)) => {
            if app.screen == Screen::Release {
                if app.release.stage == ReleaseStage::Waiting {
                    app.release.stage = ReleaseStage::Form;
                }
                if app.release.stage == ReleaseStage::DeliveryWaiting {
                    app.release.stage = ReleaseStage::Status;
                }
                app.release.wipe_credential();
                app.release.notice = Some(terminal_text(&message));
            } else {
                app.notice = Some(format!("release failed: {}", terminal_text(&message)));
            }
        }
        (kind, Reply::Error(message)) => {
            let message = terminal_text(&message);
            match kind {
                ReplyKind::Start => app.notice = Some(format!("start refused: {message}")),
                ReplyKind::Active => app.notice = Some(format!("status unavailable: {message}")),
                ReplyKind::Status => app.active.error = Some(message),
                ReplyKind::Export => {
                    let notice = format!("export failed: {message}");
                    app.active.notice = Some(notice.clone());
                    app.results.notice = Some(notice);
                }
                ReplyKind::Audit => {}
                _ => app.notice = Some(message),
            }
        }
        _ => {}
    }
}

pub fn poll_due(app: &App) -> bool {
    let refreshing = app
        .active
        .last_seen
        .is_none_or(|t| t.elapsed().as_secs() >= 1);
    match app.screen {
        // Discovery also runs off the active screen, so the intake view can name the running job
        // and history keeps listing a job that started after its page was fetched.
        Screen::Intake | Screen::History => refreshing,
        Screen::Active => match &app.active.summary {
            Some(summary) => !summary.processing.terminal() && refreshing,
            // Nothing shown yet: discovery asks for the tracked job once it answers.
            None => false,
        },
        _ => false,
    }
}
