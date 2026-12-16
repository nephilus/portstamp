use portstamp::audit::AuditState;
use portstamp::protocol::{Coverage, Processing, terminal_text};
use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::Line;
use ratatui::widgets::{Clear, Paragraph};

use super::model::{
    App, Confirm, ReleaseField, ReleaseStage, Row, Screen, coverage_label, coverage_short,
    display_width, disposition_label, human_bytes, processing_label,
};

const ACCENT: Style = Style::new().add_modifier(Modifier::BOLD);
const DIM: Style = Style::new().add_modifier(Modifier::DIM);
const ALERT: Style = Style::new().add_modifier(Modifier::REVERSED);
const FOOTER: u16 = 2;

pub fn draw(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let header = (3 + u16::from(app.connection.is_some())).min(area.height.saturating_sub(FOOTER));
    let banner = audit_banner(app);
    let banner_height = banner.len() as u16;
    let [head, audit, body, foot] = Layout::vertical([
        Constraint::Length(header),
        Constraint::Length(banner_height),
        Constraint::Min(1),
        Constraint::Length(FOOTER),
    ])
    .areas(area);
    draw_header(frame, head, app);
    if banner_height > 0 {
        frame.render_widget(Paragraph::new(banner), audit);
    }
    match app.screen {
        Screen::Intake => draw_intake(frame, body, app),
        Screen::Review => draw_review(frame, body, app),
        Screen::Active => draw_active(frame, body, app),
        Screen::History => draw_history(frame, body, app),
        Screen::Results => draw_results(frame, body, app),
        Screen::Release => draw_release(frame, body, app),
    }
    draw_footer(frame, foot, app);
    if let Some(confirm) = app.confirm {
        draw_confirm(frame, area, confirm, app.intake.root_folders);
    }
}

fn draw_header(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines = vec![
        Line::styled(
            fit(" PORTSTAMP  DEVELOPMENT / REPORT-ONLY", area.width),
            ACCENT,
        ),
        Line::from(fit(
            " local intake, staging, extraction and scan evidence",
            area.width,
        )),
        Line::from(fit(" no upload; authorization records only", area.width)),
    ];
    if let Some(connection) = &app.connection {
        let text = format!(" {connection} (r to retry)");
        lines.push(Line::styled(fit(&text, area.width), ALERT));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

/// The persistent audit line. A low-space warning stays visible while work continues; a hold
/// names the reason and that only authenticated ST clearance resumes work. Development without a
/// source is labelled rather than silently treated as healthy.
fn audit_banner(app: &App) -> Vec<Line<'static>> {
    let Some(status) = &app.audit.status else {
        return Vec::new();
    };
    if let Some(hold) = &status.hold {
        let record_age = unix_age(status.last_record_unix);
        return vec![
            Line::styled(
                format!(
                    " AUDIT HOLD {}: work stopped at a safe boundary; console stays up{}",
                    terminal_text(&hold.id),
                    if status.state == AuditState::Warning {
                        " (and audit space is low)"
                    } else {
                        ""
                    }
                ),
                ALERT,
            ),
            Line::styled(
                format!(
                    " {}; free {}; last audit record {}. ST: verify a fresh record reached disk, then import a signed clearance.",
                    fit(&terminal_text(&hold.reason), 36),
                    human_bytes(status.free_bytes),
                    record_age
                ),
                ALERT,
            ),
        ];
    }
    if !status.monitored {
        return vec![Line::styled(
            " AUDIT HEALTH NOT MONITORED (development); a durable hold still blocks work",
            DIM,
        )];
    }
    match status.state {
        AuditState::Ok if status.fresh => Vec::new(),
        AuditState::Warning => vec![
            Line::styled(
                format!(
                    " AUDIT WARNING: {} free ({} audit log); auditing continues",
                    human_bytes(status.free_bytes),
                    human_bytes(status.log_bytes)
                ),
                ALERT,
            ),
            Line::styled(
                format!(
                    " {} — ST action: free audit space or add protected capacity before the critical threshold.",
                    fit(&terminal_text(&status.reason), 46)
                ),
                ALERT,
            ),
        ],
        AuditState::Critical => vec![
            Line::styled(
                " AUDIT HEALTH CRITICAL: work is withheld; only authenticated ST clearance resumes it",
                ALERT,
            ),
            Line::styled(
                format!(
                    " {} — free {}; last audit record {}. A stale or missing source also fails closed.",
                    fit(&terminal_text(&status.reason), 34),
                    human_bytes(status.free_bytes),
                    unix_age(status.last_record_unix)
                ),
                ALERT,
            ),
        ],
        _ => vec![
            Line::styled(
                " AUDIT HEALTH UNAVAILABLE: work is withheld (fail closed)",
                ALERT,
            ),
            Line::styled(
                format!(
                    " {} — only authenticated ST clearance after a fresh audit record resumes work.",
                    fit(&terminal_text(&status.reason), 40)
                ),
                ALERT,
            ),
        ],
    }
}

fn unix_age(unix: u64) -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    if unix == 0 {
        "never observed".into()
    } else {
        format!("{}s ago", now.saturating_sub(unix))
    }
}

fn draw_footer(frame: &mut Frame, area: Rect, app: &App) {
    let keys = match app.screen {
        Screen::Intake => {
            " arrows move/page  space select  a all  c clear  r refresh  enter review  h/q"
        }
        Screen::Review => " enter start job  esc back",
        Screen::Active if app.active_is_terminal() => {
            " l release  o objects  e export receipt  h history  r refresh  q quit"
        }
        Screen::Active
            if app
                .active
                .summary
                .as_ref()
                .is_some_and(|s| s.processing == Processing::CapacityHeld) =>
        {
            " t retry capacity  c cancel  r refresh  h history  q quit"
        }
        Screen::Active => " r refresh  c cancel  o objects  w allowlist request  q quit",
        Screen::History => {
            " up/down move  left/right page  r refresh  enter reattach  i intake  q quit"
        }
        Screen::Results => {
            " arrows move/page  enter expand  d detail  l release  e export  esc back  q quit"
        }
        Screen::Release => match app.release.stage {
            ReleaseStage::Form => {
                " type text  tab/enter next  enter on justification submits  esc back"
            }
            ReleaseStage::Waiting => " waiting for jobd to record the request  esc status",
            ReleaseStage::Status => {
                " d deliver when issued  r refresh  n new request  esc back  q quit"
            }
            ReleaseStage::DeliveryWaiting => " starting the delivery  esc status",
        },
    };
    let mut lines = vec![Line::from(fit(keys, area.width))];
    let notice = app
        .notice
        .as_ref()
        .or(app.results.notice.as_ref())
        .or(app.active.notice.as_ref());
    if let Some(notice) = notice {
        lines.push(Line::styled(
            fit(&format!(" {}", terminal_text(notice)), area.width),
            ALERT,
        ));
    } else if let Some(connection) = &app.connection {
        let text = format!(" jobd unreachable at {connection}; retrying");
        lines.push(Line::styled(fit(&text, area.width), ALERT));
    }
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw_intake(frame: &mut Frame, area: Rect, app: &App) {
    let intake = &app.intake;
    let [title, capacity, missing, list] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
    ])
    .areas(area);
    let page = if intake.offset > 0 {
        format!("  from entry {}", intake.offset + 1)
    } else {
        String::new()
    };
    let more = if intake.more { "  more: right" } else { "" };
    frame.render_widget(
        Paragraph::new(fit(&format!(" intake{page}{more}"), title.width)),
        title,
    );
    let selected = app.selected_count();
    let count = if app.intake.root_folders {
        format!(
            "{} {}",
            selected,
            if selected == 1 { "folder" } else { "folders" }
        )
    } else {
        format!("{selected} files")
    };
    let text = format!(
        " free {}  selected {} ({})  after staging {}",
        human_bytes(intake.free_bytes),
        human_bytes(app.selected_bytes()),
        count,
        human_bytes(intake.free_bytes.saturating_sub(app.selected_bytes()))
    );
    frame.render_widget(Paragraph::new(fit(&text, capacity.width)), capacity);
    let warning = match app.intake_shortfall() {
        Some(short) => {
            let text = format!(
                " free space is {} short of the requirement; staging will be refused",
                human_bytes(short)
            );
            Line::styled(fit(&text, area.width), ALERT)
        }
        None => match app.running {
            Some(job) => {
                let text = format!(" job {job} is running; h history to follow it");
                Line::styled(fit(&text, area.width), ACCENT)
            }
            None => Line::styled(
                fit(" space check is a preview; jobd re-checks", area.width),
                DIM,
            ),
        },
    };
    frame.render_widget(Paragraph::new(warning), missing);
    if intake.entries.is_empty() {
        frame.render_widget(Paragraph::new(" no entries; r to refresh"), list);
        return;
    }
    let height = list.height as usize;
    let start = page_start(intake.cursor, height);
    let lines: Vec<Line> = intake
        .entries
        .iter()
        .enumerate()
        .skip(start)
        .take(height)
        .map(|(i, entry)| {
            let selected = intake.selected.contains(&entry.token);
            let mark = if selected { "[x]" } else { "[ ]" };
            let text = format!(
                " {mark} {}  {}",
                terminal_text(&entry.name),
                human_bytes(entry.bytes)
            );
            let text = fit(&text, list.width);
            let style = match (i == intake.cursor, selected) {
                (true, _) => ALERT,
                (false, true) => ACCENT,
                (false, false) => Style::new(),
            };
            Line::styled(text, style)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), list);
}

fn draw_review(frame: &mut Frame, area: Rect, app: &App) {
    let [title, hint, list] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(1),
    ])
    .areas(area);
    let title_text = if app.intake.root_folders {
        " review root folders (each selected folder becomes one child job)"
    } else {
        " review selection"
    };
    frame.render_widget(Paragraph::new(fit(title_text, title.width)), title);
    frame.render_widget(
        Paragraph::new(fit(
            if app.intake.root_folders {
                " enter starts the root run; esc returns to intake"
            } else {
                " enter starts the job; esc returns to intake"
            },
            hint.width,
        )),
        hint,
    );
    let summary = if app.intake.root_folders {
        let selected = app.selected_count();
        format!(
            " {} {} selected on this page, {} across their files",
            selected,
            if selected == 1 { "folder" } else { "folders" },
            human_bytes(app.selected_bytes())
        )
    } else {
        format!(
            " {} files selected on this page, {} to stage",
            app.selected_count(),
            human_bytes(app.selected_bytes())
        )
    };
    let mut lines = vec![
        Line::styled(fit(&summary, list.width), ACCENT),
        Line::from(fit(
            &format!(" free space {}", human_bytes(app.intake.free_bytes)),
            list.width,
        )),
    ];
    for entry in &app.intake.entries {
        if app.intake.selected.contains(&entry.token) {
            let text = format!(
                "   {}  {}",
                terminal_text(&entry.name),
                human_bytes(entry.bytes)
            );
            lines.push(Line::from(fit(&text, list.width)));
        }
    }
    if let Some(missing) = app.intake_shortfall() {
        let text = format!(
            " free space is {} short of the requirement; staging will be refused",
            human_bytes(missing)
        );
        lines.push(Line::styled(fit(&text, list.width), ALERT));
    }
    frame.render_widget(Paragraph::new(lines), list);
}

fn draw_active(frame: &mut Frame, area: Rect, app: &App) {
    let mut lines = vec![Line::from(fit(
        &format!(" active job {}", app.active.job),
        area.width,
    ))];
    match &app.active.summary {
        Some(summary) if summary.job == app.active.job => {
            lines.push(Line::from(format!(
                " processing  {}",
                processing_label(summary.processing)
            )));
            if summary.processing.terminal() {
                lines.push(Line::styled(
                    " this job is finished; its state is final",
                    ACCENT,
                ));
            }
            lines.push(Line::from(format!(
                " coverage    {}",
                coverage_label(summary.coverage)
            )));
            lines.push(Line::from(format!(
                " disposition {}",
                disposition_label(summary.disposition)
            )));
            if summary.total > 0 {
                let bar_width = (area.width as usize).saturating_sub(16).max(4);
                let ratio = (summary.done as f64 / summary.total as f64).min(1.0);
                let filled = (ratio * bar_width as f64).round() as usize;
                lines.push(Line::from(format!(
                    " progress    [{}{}] {}/{}",
                    "#".repeat(filled.min(bar_width)),
                    ".".repeat(bar_width.saturating_sub(filled)),
                    summary.done,
                    summary.total
                )));
            }
            if !summary.detail.is_empty() {
                lines.push(Line::from(format!(
                    " detail      {}",
                    terminal_text(&summary.detail)
                )));
            }
            match app.active.last_seen {
                Some(seen) if seen.elapsed().as_secs() < 5 => {
                    lines.push(Line::styled(
                        format!(" last checked {}s ago", seen.elapsed().as_secs()),
                        DIM,
                    ));
                }
                _ => lines.push(Line::styled(
                    " status is stale; jobd may be unreachable",
                    ALERT,
                )),
            }
        }
        Some(_) => lines.push(Line::from(" waiting for this job's status")),
        None => lines.push(Line::from(" waiting for jobd status")),
    }
    if let Some(job) = app.running
        && job != app.active.job
    {
        let text = format!(" job {job} is running now; h history to follow it");
        lines.push(Line::styled(fit(&text, area.width), DIM));
    }
    if let Some(error) = &app.active.error {
        lines.push(Line::styled(
            format!(" error {}", terminal_text(error)),
            ALERT,
        ));
    }
    if app.active_is_terminal() {
        lines.push(Line::from(""));
        lines.push(Line::styled(
            " l requests release authorization  o opens the object tree  e exports the receipt",
            ACCENT,
        ));
        lines.push(Line::styled(" a report is not a release", ACCENT));
        lines.push(Line::styled(" history reattaches this job later", DIM));
    }
    let lines: Vec<Line> = lines
        .into_iter()
        .map(|line| fit_line(line, area.width))
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

fn draw_history(frame: &mut Frame, area: Rect, app: &App) {
    let [title, list] = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(area);
    let page = if app.history.offset > 0 {
        format!("  from job {}", app.history.offset + 1)
    } else {
        String::new()
    };
    let more = if app.history.more {
        "  more: right"
    } else {
        ""
    };
    let heading = format!(" job history{page}{more}");
    frame.render_widget(Paragraph::new(fit(&heading, title.width)), title);
    if app.history.jobs.is_empty() {
        frame.render_widget(Paragraph::new(" no jobs recorded; r to refresh"), list);
        return;
    }
    let height = list.height as usize;
    let start = page_start(app.history.cursor, height);
    let lines: Vec<Line> = app
        .history
        .jobs
        .iter()
        .enumerate()
        .skip(start)
        .take(height)
        .map(|(i, job)| {
            let text = format!(
                " {}  {}  {}  {}  {}",
                job.job,
                processing_label(job.processing),
                coverage_short(job.coverage),
                disposition_label(job.disposition),
                terminal_text(&job.detail)
            );
            let text = fit(&text, list.width);
            let style = if i == app.history.cursor {
                ALERT
            } else {
                Style::new()
            };
            Line::styled(text, style)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), list);
}

fn draw_results(frame: &mut Frame, area: Rect, app: &App) {
    let [title, body] = Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(area);
    let page = if app.results.offset > 0 {
        format!("  from object {}", app.results.offset + 1)
    } else {
        String::new()
    };
    let more = if app.results.more {
        "  more: right"
    } else {
        ""
    };
    let heading = format!(" objects of job {}{page}{more}", app.results.job);
    let rows = app.visible_rows();
    if rows.is_empty() {
        frame.render_widget(Paragraph::new(fit(&heading, title.width)), title);
        frame.render_widget(Paragraph::new(" no objects recorded"), body);
        return;
    }
    let detail = app.results.detail.then(|| app.current_row()).flatten();
    let detail_height = detail.as_ref().map_or(0, |row| {
        4 + u16::try_from(row.object.hold_reasons.len()).unwrap_or(u16::MAX - 4)
    });
    let [list, detail_area] =
        Layout::vertical([Constraint::Min(1), Constraint::Length(detail_height)]).areas(body);
    let height = list.height as usize;
    let total = rows.len();
    let cursor = app.results.cursor.min(total - 1);
    let start = page_start(cursor, height);
    let lines: Vec<Line> = rows
        .iter()
        .enumerate()
        .skip(start)
        .take(height)
        .map(|(pos, row)| {
            let object = row.object;
            let name = object.ancestry.last().map(String::as_str).unwrap_or("");
            let marker = match (row.container, row.collapsed) {
                (false, _) => " ",
                (true, true) => "+",
                (true, false) => "-",
            };
            let text = format!(
                " {}{}{} {}  {}  {}  {}",
                "  ".repeat(row.depth),
                marker,
                if row.container { "/" } else { "" },
                terminal_text(name),
                human_bytes(object.bytes),
                coverage_short(object.coverage),
                terminal_text(&object.detail)
            );
            let text = fit(&text, list.width);
            let style = if pos == cursor {
                ALERT
            } else if object.coverage != Coverage::CompleteConfiguredInspection {
                Style::new().add_modifier(Modifier::BOLD)
            } else {
                Style::new()
            };
            Line::styled(text, style)
        })
        .collect();
    frame.render_widget(Paragraph::new(lines), list);
    if let Some(row) = detail {
        draw_detail(frame, detail_area, row, app.results.job);
    }
    let position = format!("row {}/{} ", cursor + 1, total);
    let x = title.right().saturating_sub(display_width(&position));
    frame.render_widget(
        Paragraph::new(fit(&heading, x.saturating_sub(title.x))),
        title,
    );
    frame.render_widget(
        Paragraph::new(position),
        Rect {
            x,
            width: title.right() - x,
            ..title
        },
    );
}

/// The operator release-authorization screen. Every typed field renders masked. The status view
/// reports the authorization and its separate delivery record; only a delivered record means the
/// registry confirmed the manifest digest.
fn draw_release(frame: &mut Frame, area: Rect, app: &App) {
    let release = &app.release;
    let mut lines = vec![
        Line::styled(
            fit(
                &format!(" release authorization / job {}", release.job),
                area.width,
            ),
            ACCENT,
        ),
        Line::from(fit(
            " masked entry; a request binds the recorded scan and manifests and authorizes nothing",
            area.width,
        )),
        Line::from(""),
    ];
    match release.stage {
        ReleaseStage::Form => {
            let destination = mask(&release.destination);
            let justification = mask(&release.justification);
            let destination_mark = if release.field == ReleaseField::Destination {
                ">"
            } else {
                " "
            };
            let profile_mark = if release.field == ReleaseField::Profile {
                ">"
            } else {
                " "
            };
            let justification_mark = if release.field == ReleaseField::Justification {
                ">"
            } else {
                " "
            };
            lines.push(Line::styled(
                fit(
                    &format!(
                        " {destination_mark} destination  [{destination}] ({} bytes)",
                        release.destination.len()
                    ),
                    area.width,
                ),
                if release.field == ReleaseField::Destination {
                    ALERT
                } else {
                    Style::new()
                },
            ));
            lines.push(Line::styled(
                fit(
                    &format!(
                        " {profile_mark} profile      [{}] (nonsecret name; the uploader holds the credential)",
                        terminal_text(&release.profile)
                    ),
                    area.width,
                ),
                if release.field == ReleaseField::Profile {
                    ALERT
                } else {
                    Style::new()
                },
            ));
            lines.push(Line::styled(
                fit(
                    &format!(
                        " {justification_mark} justification [{justification}] ({} bytes)",
                        release.justification.len()
                    ),
                    area.width,
                ),
                if release.field == ReleaseField::Justification {
                    ALERT
                } else {
                    Style::new()
                },
            ));
            if !release.profiles.is_empty() {
                lines.push(Line::from(""));
                lines.push(Line::from(fit(" uploader profiles:", area.width)));
                for profile in &release.profiles {
                    lines.push(Line::from(fit(
                        &format!(
                            "  {}  {}  {}",
                            terminal_text(&profile.name),
                            terminal_text(&profile.scheme),
                            terminal_text(&profile.destination)
                        ),
                        area.width,
                    )));
                }
            }
            lines.push(Line::from(""));
            lines.push(Line::from(fit(
                " enter continues destination, profile, justification; the last enter captures with a preflight",
                area.width,
            )));
        }
        ReleaseStage::Waiting => {
            lines.push(Line::styled(" recording the release request...", ACCENT));
        }
        ReleaseStage::DeliveryWaiting => {
            lines.push(Line::styled(" starting the delivery handoff...", ACCENT));
        }
        ReleaseStage::Status => match &release.status {
            Some(status) => {
                lines.push(Line::styled(
                    fit(
                        &format!(" state            {}", status.state.as_str().to_uppercase()),
                        area.width,
                    ),
                    ACCENT,
                ));
                lines.push(Line::from(fit(
                    &format!(" authorization id {}", terminal_text(&status.request_id)),
                    area.width,
                )));
                lines.push(Line::from(fit(
                    &format!(" destination      {}", terminal_text(&status.destination)),
                    area.width,
                )));
                if let Some(profile) = &status.profile {
                    lines.push(Line::from(fit(
                        &format!(" profile          {}", terminal_text(profile)),
                        area.width,
                    )));
                }
                lines.push(Line::from(fit(
                    &format!(
                        " manifest digest  {}",
                        terminal_text(&status.manifest_sha256)
                    ),
                    area.width,
                )));
                if let Some(expires) = status.expires_unix {
                    lines.push(Line::from(fit(
                        &format!(" decision expiry  unix {expires}"),
                        area.width,
                    )));
                }
                if let Some(expires) = status.capability_expires_unix {
                    lines.push(Line::from(fit(
                        &format!(" capability expiry unix {expires}"),
                        area.width,
                    )));
                }
                if let Some(delivery) = &status.delivery {
                    lines.push(Line::from(fit(
                        &format!(
                            " delivery         {}",
                            delivery.state.as_str().to_uppercase()
                        ),
                        area.width,
                    )));
                    if let Some(digest) = &delivery.oci_manifest_digest {
                        lines.push(Line::from(fit(
                            &format!(" pushed digest    {}", terminal_text(digest)),
                            area.width,
                        )));
                    }
                    if !delivery.detail.is_empty() {
                        lines.push(Line::from(fit(
                            &format!(" delivery detail  {}", terminal_text(&delivery.detail)),
                            area.width,
                        )));
                    }
                }
                if !status.detail.is_empty() {
                    lines.push(Line::from(fit(
                        &format!(" detail           {}", terminal_text(&status.detail)),
                        area.width,
                    )));
                }
                lines.push(Line::from(""));
                if status.delivery.as_ref().is_some_and(|delivery| {
                    delivery.state == portstamp::release::DeliveryState::Delivered
                }) {
                    lines.push(Line::styled(
                        " the registry confirmed the manifest digest; delivery is recorded",
                        ACCENT,
                    ));
                } else if status.state == portstamp::release::ReleaseState::Issued {
                    lines.push(Line::styled(
                        " an issued capability authorizes delivery; press d to deliver with the request's profile",
                        ACCENT,
                    ));
                } else {
                    lines.push(Line::styled(
                        " an authorization alone transfers nothing",
                        ACCENT,
                    ));
                }
            }
            None => lines.push(Line::from(
                " no release authorization recorded for this job; n starts a request",
            )),
        },
    }
    if let Some(notice) = &release.notice {
        lines.push(Line::from(""));
        lines.push(Line::styled(
            fit(&format!(" {}", terminal_text(notice)), area.width),
            ALERT,
        ));
    }
    let lines: Vec<Line> = lines
        .into_iter()
        .map(|line| fit_line(line, area.width))
        .collect();
    frame.render_widget(Paragraph::new(lines), area);
}

fn mask(text: &str) -> String {
    "*".repeat(text.chars().count().min(60))
}

fn draw_detail(frame: &mut Frame, area: Rect, row: Row<'_>, job: i64) {
    let object = row.object;
    let mut path = format!("job {job}");
    for part in &object.ancestry {
        path.push('/');
        path.push_str(&terminal_text(part));
    }
    let mut lines = vec![
        Line::from(fit(&format!(" path {path}"), area.width)),
        Line::from(fit(
            &format!(
                " bytes {}  coverage {}",
                object.bytes,
                coverage_label(object.coverage)
            ),
            area.width,
        )),
        Line::from(fit(
            &format!(" sha256 {}", terminal_text(&object.sha256)),
            area.width,
        )),
        Line::from(fit(
            &format!(" detail {}", terminal_text(&object.detail)),
            area.width,
        )),
    ];
    lines.extend(
        object
            .hold_reasons
            .iter()
            .map(|reason| Line::from(fit(&format!(" held: {}", reason.label()), area.width))),
    );
    frame.render_widget(Paragraph::new(lines), area);
}

/// First visible index for a cursor, so the selected row stays on screen without scrolling a
/// short list off the top.
fn page_start(cursor: usize, height: usize) -> usize {
    cursor.checked_div(height).unwrap_or(0) * height
}

fn fit_line(line: Line<'_>, width: u16) -> Line<'_> {
    let text: String = line
        .spans
        .iter()
        .map(|span| span.content.as_ref())
        .collect();
    Line::styled(fit(&text, width), line.style)
}

fn fit(text: &str, width: u16) -> String {
    if display_width(text) <= width {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut used = 0;
    for c in text.chars() {
        let w = if c.is_ascii() { 1 } else { 2 };
        if used + w > width {
            break;
        }
        used += w;
        out.push(c);
    }
    out
}

fn draw_confirm(frame: &mut Frame, area: Rect, confirm: Confirm, root_folders: bool) {
    let text = match confirm {
        Confirm::CancelJob => "Cancel this job? y/n",
        Confirm::StartJob if root_folders => "Start the root run for the selected folders? y/n",
        Confirm::StartJob => "Start the job for the selected files? y/n",
    };
    let width = (display_width(text) + 2).min(area.width);
    let height = 3.min(area.height);
    let popup = Rect {
        x: area.x + area.width.saturating_sub(width) / 2,
        y: area.y + area.height.saturating_sub(height) / 2,
        width,
        height,
    };
    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(fit(&format!(" {text}"), width)).style(ALERT),
        popup,
    );
}
