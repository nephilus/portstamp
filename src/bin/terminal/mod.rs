use crossterm::event::{self, DisableBracketedPaste, EnableBracketedPaste, Event, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::io::{self, Stdout, stdout};
use std::time::Duration;

use portstamp::protocol::Request;

pub mod approval;
mod approval_sign;
mod model;
pub mod release_approval;
mod release_sign;
mod rpc;
mod ui;
mod update;

use model::{App, ReleaseStage, Screen};
use rpc::Client;
use ui::draw;
use update::{apply, handle, poll_due};

const TICK: Duration = Duration::from_millis(100);
const STATUS_INTERVAL: Duration = Duration::from_secs(3);

pub fn run(socket: &std::path::Path) -> io::Result<()> {
    let mut client = Client::spawn(socket);
    let mut app = App::new();
    client.send(Request::Intake { offset: 0 });
    with_terminal(false, |terminal| {
        event_loop(&mut app, &mut client, terminal)
    })
}

type Console = Terminal<CrosstermBackend<Stdout>>;

fn with_terminal(paste: bool, run: impl FnOnce(&mut Console) -> io::Result<()>) -> io::Result<()> {
    let mut terminal = Terminal::new(CrosstermBackend::new(stdout()))?;
    enable_raw_mode()?;
    let result = (|| {
        execute!(terminal.backend_mut(), EnterAlternateScreen)?;
        if paste {
            execute!(terminal.backend_mut(), EnableBracketedPaste)?;
        }
        terminal.clear()?;
        run(&mut terminal)
    })();
    let restore_paste = if paste {
        execute!(terminal.backend_mut(), DisableBracketedPaste)
    } else {
        Ok(())
    };
    let restore_screen = execute!(terminal.backend_mut(), LeaveAlternateScreen);
    let restore_mode = disable_raw_mode();
    result
        .and(restore_paste)
        .and(restore_screen)
        .and(restore_mode)
}

fn event_loop(app: &mut App, client: &mut Client, terminal: &mut Console) -> io::Result<()> {
    let mut last_status = std::time::Instant::now();
    // Ask immediately, then once a second, so a warning or hold is visible even on an idle
    // screen. jobd still enforces every effect; this only drives the console banner.
    let mut last_audit = last_status - Duration::from_secs(10);
    while !app.quit {
        while let Some(answer) = client.try_recv() {
            apply(app, client, answer.kind, answer.result);
        }
        if client.pending() == 0 && last_audit.elapsed() >= Duration::from_secs(1) {
            last_audit = std::time::Instant::now();
            client.send(Request::Audit);
        }
        if poll_due(app) && client.pending() == 0 && last_status.elapsed() >= STATUS_INTERVAL {
            last_status = std::time::Instant::now();
            // Discovery finds the newest job still being processed; the tracked job is always
            // asked for by its own ID, so a finished job keeps its state.
            client.send(Request::Active);
            if app.active.job > 0 {
                client.send(Request::Status {
                    job: app.active.job,
                });
            }
        }
        if app.screen == Screen::Release
            && app.release.stage == ReleaseStage::Status
            && client.pending() == 0
            && app
                .release
                .last_seen
                .is_none_or(|seen| seen.elapsed().as_secs() >= 1)
        {
            app.release.last_seen = Some(std::time::Instant::now());
            client.send(Request::ReleaseStatus {
                job: app.release.job,
            });
        }
        terminal.draw(|frame| draw(frame, app))?;
        if event::poll(TICK)? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => {
                    handle(app, client, key);
                    last_status = std::time::Instant::now();
                }
                Event::Resize(..) => terminal.clear()?,
                _ => {}
            }
        }
    }
    Ok(())
}
