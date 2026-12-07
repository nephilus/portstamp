use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use portstamp::protocol::{PAGE_SIZE, Processing, Request, terminal_text};

use super::model::{App, Confirm, Screen, processing_active};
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
            app.active.notice = None;
            client.send(Request::Export {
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
            app.results.notice = None;
            client.send(Request::Export {
                job: app.results.job,
            });
        }
        _ => {}
    }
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
