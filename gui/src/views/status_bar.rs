// theme-lint: 0
//! The status bar and the Log window.
//!
//! - Status bar: one CAPTION row. On the left the server state in sentence
//!   case ("Server stopped"), the open file, the analysis, the agents on the
//!   file and the running task. An engine that ended reads "zword-mcp
//!   stopped (signal 9)" in `bad` with a Restart action; a window with no
//!   agent session has a `warn` mark. On the right the Log action, the tab count,
//!   the [`widgets::flash`] notice and the last error (one plain sentence,
//!   cut with "…", the full text on hover). Clicking the error opens the
//!   Log; right-clicking dismisses it.
//! - Log: a table of time, level and message in CODE. Lines never wrap
//!   (the table scrolls sideways), a repeated `zword-mcp:` prefix is shown
//!   once, and the footer has Copy and Clear.

use std::borrow::Cow;
use std::time::{SystemTime, UNIX_EPOCH};

use egui::{
    Align, Align2, Color32, Context, Id, Layout, Rect, Response, Role, Sense, Stroke, Ui, Vec2,
    WidgetInfo, pos2, vec2,
};

use crate::model::{Activity, AppState, BinaryState, ServerState};
use crate::theme::{fonts, palette, text, tokens, widgets};

/// What the window adds to a tab's own state.
#[derive(Clone, Debug, Default)]
pub struct Extra {
    /// Agents on the active file.
    pub agents: usize,
    /// The analysis in a few words, and whether it needs attention.
    pub analysis: Option<(String, bool)>,
    /// "3 of 34 tabs loaded".
    pub tabs: Option<String>,
    /// Before opening a file, show where its analysis will be stored.
    pub store: Option<(&'static str, String)>,
}

/// Width of the determinate progress bar.
const PROGRESS_W: f32 = 120.0;

pub fn show(ui: &mut Ui, state: &mut AppState, show_log: &mut bool, extra: &Extra) {
    apply_clear(ui.ctx(), &mut state.activity);
    if take_request(ui.ctx(), HealthAction::ShowLog) {
        *show_log = true;
    }
    let health = health(ui.ctx());
    // The panel frame adds S1 above and below.
    let height = tokens::STATUS_H - 2.0 * tokens::S1;
    let width = ui.available_width();
    ui.allocate_ui_with_layout(
        vec2(width, height),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_min_size(vec2(width, height));
            if state.binary.is_none()
                && matches!(state.server, ServerState::Stopped)
                && health.stopped.is_none()
            {
                ui.label(text::caption("Ready"));
                if let Some((scope, tip)) = &extra.store {
                    widgets::vrule(ui);
                    ui.label(text::caption(*scope)).on_hover_text(tip);
                }
            } else {
                server(ui, &state.server, &health);
            }
            if let Some(binary) = &state.binary {
                widgets::vrule(ui);
                if file(ui, binary) {
                    *show_log = true;
                }
            }
            if let Some((analysis, attention)) = &extra.analysis {
                widgets::vrule(ui);
                let analysis = analysis_words(analysis);
                if *attention {
                    ui.label(
                        text::caption(format!("{} {analysis}", text::WARN_GLYPH))
                            .color(palette().warn),
                    );
                } else {
                    ui.label(text::caption(analysis));
                }
            }
            if extra.agents > 0 {
                widgets::vrule(ui);
                ui.label(
                    text::caption(text::counted(extra.agents, "agent", "agents"))
                        .color(palette().observed),
                )
                .on_hover_text("Agent sessions with this file open (Window > Agents)");
            }
            if let Some((task, fraction)) = &state.activity.task {
                widgets::vrule(ui);
                progress(ui, task, *fraction);
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let log = text_action(ui, "Log").on_hover_text("Show the activity log");
                if log.clicked() {
                    *show_log = !*show_log;
                }
                if let Some(tabs) = &extra.tabs {
                    widgets::vrule(ui);
                    ui.label(text::caption(tabs));
                }
                let notice = flash_notice(ui.ctx());
                // Leave room for errors and transient notices on narrow windows.
                if ui.available_width() >= 155.0
                    && (ui.available_width() >= 380.0
                        || (state.activity.last_error.is_none() && notice.is_none()))
                {
                    widgets::vrule(ui);
                    ui.label(text::caption("Inferred").color(palette().inferred))
                        .on_hover_text(
                            "Analysis results such as function boundaries, types and pseudocode.",
                        );
                    ui.label(text::caption("Observed").color(palette().observed))
                        .on_hover_text("Bytes and metadata read from the file.");
                }
                if let Some(notice) = notice {
                    widgets::vrule(ui);
                    let response = ui.label(text::caption(&notice).color(palette().text_strong));
                    response.widget_info(|| WidgetInfo::labeled(Role::Status, true, &notice));
                }
                // A file that failed to list already reads "Failed: file"
                // on the left; its error is not repeated here.
                // Nor is an ended engine's, which the left says.
                let repeated = state.activity.last_error.is_some()
                    && (state
                        .binary
                        .as_ref()
                        .is_some_and(|binary| binary.error == state.activity.last_error)
                        || health.stopped == state.activity.last_error);
                if state.activity.last_error.is_some() && !repeated {
                    widgets::vrule(ui);
                    match error_label(ui, state.activity.last_error.as_deref().unwrap_or("")) {
                        Some(ErrorClick::Open) => *show_log = true,
                        Some(ErrorClick::Dismiss) => state.activity.last_error = None,
                        None => {}
                    }
                }
            });
        },
    );
}

/// The server state: a square status mark and a sentence-case word.
fn server(ui: &mut Ui, server: &ServerState, health: &EngineHealth) {
    if health.stopped.is_some() || health.overdue {
        let (message, color, tip) = match health.stopped.as_deref() {
            Some(stopped) => (
                stopped,
                palette().bad,
                "The engine for this tab ended. Its last output is in the Log.",
            ),
            None => (
                "Engine delayed",
                palette().warn,
                "An engine operation is taking longer than expected or timed out. You can wait or restart the engine.",
            ),
        };
        mark(ui, color);
        let label = ui.label(text::caption(message).color(color));
        label.widget_info(|| WidgetInfo::labeled(Role::Status, true, message));
        label.on_hover_text(tip);
        let restart = text_action(ui, "Restart")
            .on_hover_text("Start zword-mcp again at the same place in this file");
        if restart.clicked() {
            request(ui.ctx(), HealthAction::Restart);
        }
        return;
    }
    match server {
        ServerState::Stopped => {
            mark(ui, palette().text_weak);
            ui.label(text::caption("Server stopped"));
        }
        ServerState::Starting(exe) => {
            ui.add(egui::Spinner::new().size(tokens::CAPTION));
            ui.label(text::caption(format!(
                "Starting zword-mcp{}",
                text::ELLIPSIS
            )))
            .on_hover_text(exe.display().to_string());
        }
        ServerState::Ready {
            info,
            executable,
            import_root,
        } => {
            let mut tip = format!(
                "{} {}\nProtocol {}\n{}\nImport root {}",
                info.name,
                info.version,
                info.protocol_version,
                executable.display(),
                import_root.display()
            );
            if let Some(missing) = &health.no_session {
                // The warn mark: the engine runs, but agents cannot attach.
                tip = format!(
                    "{} {}\n{}\nRetry from Window > Agents.\n\n{tip}",
                    text::WARN_GLYPH,
                    no_session_title(),
                    missing.reason
                );
                mark(ui, palette().warn);
            } else {
                mark(ui, palette().ok);
            }
            let version = info.version.split_whitespace().next().unwrap_or_default();
            ui.label(text::caption(format!("{} {version}", info.name)).color(palette().text))
                .on_hover_text(tip);
        }
        ServerState::Failed { message } => {
            mark(ui, palette().bad);
            let shown = text::error_text(message);
            ui.label(text::caption("Server failed").color(palette().bad))
                .on_hover_text(shown.detail.unwrap_or(shown.message));
        }
        ServerState::Attached { info, session_id } => {
            mark(ui, palette().ok);
            ui.label(text::caption("Local session").color(palette().text))
                .on_hover_text(format!(
                    "Session {session_id}\n{} {}",
                    info.name, info.version
                ));
        }
    }
}

// ---- Engine health ----------------------------------------------------------

/// The active tab's engine as the status bar and the Agents sidebar show
/// it. The tab publishes it each pass ([`publish_health`]); a click on
/// Restart, Retry or Log comes back through [`take_request`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct EngineHealth {
    /// The tab's own engine ended: "zword-mcp stopped (signal 9)".
    pub stopped: Option<String>,
    /// A request is slow or an edit timed out. The engine may still respond.
    pub overdue: bool,
    /// The engine runs, but this window has no agent session.
    pub no_session: Option<NoSession>,
}

/// Why this window has no agent session.
#[derive(Clone, Debug, PartialEq)]
pub struct NoSession {
    /// One plain sentence.
    pub reason: String,
    /// The session folder, when the reason is about it.
    pub folder: Option<String>,
}

/// What the status bar and the Agents sidebar ask of the active tab.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HealthAction {
    /// Start the active tab's engine again at the same place (Restart, and
    /// Retry for a missing session).
    Restart,
    /// Open the Log, where the engine's output is.
    ShowLog,
}

/// "This window has no agent session".
pub fn no_session_title() -> &'static str {
    "This window has no agent session"
}

fn health_id() -> Id {
    Id::unique("zword_engine_health")
}

/// Publish the active tab's engine health for this pass.
pub fn publish_health(ctx: &Context, health: EngineHealth) {
    let pass = ctx.cumulative_pass_nr();
    ctx.data_mut(|data| data.insert_temp(health_id(), (pass, health)));
}

/// The engine health published this pass (none when no tab is open).
pub fn health(ctx: &Context) -> EngineHealth {
    let pass = ctx.cumulative_pass_nr();
    ctx.data(|data| data.get_temp::<(u64, EngineHealth)>(health_id()))
        .filter(|(published, _)| *published == pass)
        .map(|(_, health)| health)
        .unwrap_or_default()
}

/// Ask for `action`; the active tab (or the status bar, for the Log) takes
/// it on the next pass.
pub fn request(ctx: &Context, action: HealthAction) {
    ctx.data_mut(|data| data.insert_temp(Id::unique(("zword_engine_request", action)), true));
    ctx.request_repaint();
}

/// Whether `action` was asked for since the last call.
pub fn take_request(ctx: &Context, action: HealthAction) -> bool {
    ctx.data_mut(|data| data.remove_temp::<bool>(Id::unique(("zword_engine_request", action))))
        .unwrap_or(false)
}

/// A status bar action: CAPTION text like the labels beside it, with no
/// frame or fill in any state. Hover and keyboard focus brighten it and
/// underline it; focus also draws the focus ring.
fn text_action(ui: &mut Ui, label: &str) -> Response {
    let label = crate::i18n::tr(label);
    let galley =
        ui.painter()
            .layout_no_wrap(label.to_owned(), fonts::caption(), Color32::PLACEHOLDER);
    let (rect, response) = ui.allocate_exact_size(galley.size(), Sense::click());
    let enabled = ui.is_enabled();
    response.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, label));
    if ui.is_rect_visible(rect) {
        let lit = response.hovered() || response.has_focus();
        let color = if !enabled {
            palette().text_disabled
        } else if lit {
            palette().text_strong
        } else {
            palette().text
        };
        let painter = ui.painter();
        painter.galley(rect.min, galley, color);
        if lit && enabled {
            let y = rect.bottom() - tokens::HAIRLINE / 2.0;
            painter.hline(rect.x_range(), y, Stroke::new(tokens::HAIRLINE, color));
        }
    }
    widgets::focus_ring(ui, &response);
    if response.hovered() && enabled {
        ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
    }
    response
}

/// A small square in a state colour (the classic look has no round dots).
fn mark(ui: &mut Ui, color: Color32) {
    let (rect, response) = ui.allocate_exact_size(Vec2::splat(tokens::S4), Sense::hover());
    ui.painter().rect_filled(
        Rect::from_center_size(rect.center(), Vec2::splat(tokens::S3)),
        0.0,
        color,
    );
    response.widget_info(|| WidgetInfo::labeled(Role::Image, true, "Server state"));
}

/// The open file's name, with where it came from on hover; "Failed:
/// file" in `bad` when the engine could not list it. True when the
/// failed label was clicked (to open the Log).
fn file(ui: &mut Ui, binary: &BinaryState) -> bool {
    let name = binary.shown_name.clone().unwrap_or_else(|| {
        binary
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    });
    let mut tip = binary.path.display().to_string();
    if let Some(id) = &binary.binary_id {
        tip.push_str(&format!("\nBinary ID {id}"));
    }
    if let Some(t) = binary.load_time {
        tip.push_str(&format!("\nFunctions listed in {:.2} s", t.as_secs_f64()));
    }
    if let Some(bytes) = binary.unexplored_bytes {
        tip.push_str(&format!(
            "\n{} not reached by discovery",
            text::counted(bytes as usize, "executable byte", "executable bytes")
        ));
    }
    if !binary.not_read.is_empty() {
        tip.push_str(&format!("\nNot read: {}", binary.not_read.join("; ")));
    }
    if let Some(error) = &binary.error {
        let reason = super::file_summary::failure_reason(error);
        let label = failed_label(&name);
        let response = ui
            .add(egui::Label::new(text::caption(&label).color(palette().bad)).sense(Sense::click()))
            .on_hover_text(format!("{reason}\n{tip}\nClick to open the log"));
        response.widget_info(|| WidgetInfo::labeled(Role::Status, true, &label));
        return response.clicked();
    }
    ui.label(text::caption(name).color(palette().text))
        .on_hover_text(tip);
    false
}

/// "Failed: notes.txt".
fn failed_label(name: &str) -> String {
    format!("Failed: {name}")
}

/// The analysis words a tab reports, in the toolbar's form: sentence
/// case, " · " between parts, "12 of 133" progress, and no raw error text
/// (that is in the toolbar's tooltip and the Log).
fn analysis_words(raw: &str) -> String {
    let raw = raw.trim();
    if crate::i18n::is_chinese() {
        if let Some(rest) = raw.strip_prefix("analyzing ")
            && let Some((counts, _unit)) = rest.split_once(' ')
            && let Some((done, total)) = counts.split_once('/')
            && let (Ok(done), Ok(total)) = (done.parse::<usize>(), total.parse::<usize>())
        {
            return format!("分析中 {}", text::progress(done, Some(total)));
        }
        if raw.starts_with("failed: ") || raw == "failed" {
            return "分析失败".to_owned();
        }
        if raw == "preparing analysis" {
            return format!("准备分析{}", text::ELLIPSIS);
        }
        if let Some(rest) = raw.strip_prefix("paused (")
            && let Some((reason, totals)) = rest.split_once(')')
        {
            let totals = totals.trim_start_matches(':').trim();
            let mut words = format!("分析已暂停 · {reason}");
            if !totals.is_empty() {
                words.push_str(" · ");
                words.push_str(totals);
            }
            return words;
        }
        if let Some(totals) = raw.strip_prefix("analyzed: ") {
            return format!("已分析 · {totals}");
        }
        return crate::i18n::tr(&text::sentence_case(raw)).to_owned();
    }
    if let Some(rest) = raw.strip_prefix("analyzing ")
        && let Some((counts, unit)) = rest.split_once(' ')
        && let Some((done, total)) = counts.split_once('/')
        && let (Ok(done), Ok(total)) = (done.parse::<usize>(), total.parse::<usize>())
    {
        return format!("Analyzing {} {unit}", text::progress(done, Some(total)));
    }
    if raw.starts_with("failed: ") || raw == "failed" {
        return "Analysis failed".to_owned();
    }
    if raw == "preparing analysis" {
        return format!("Preparing analysis{}", text::ELLIPSIS);
    }
    if let Some(rest) = raw.strip_prefix("paused (")
        && let Some((reason, totals)) = rest.split_once(')')
    {
        let totals = totals.trim_start_matches(':').trim();
        let mut words = format!("Analysis paused · {reason}");
        if !totals.is_empty() {
            words.push_str(" · ");
            words.push_str(totals);
        }
        return words;
    }
    if let Some(totals) = raw.strip_prefix("analyzed: ") {
        return format!("Analyzed · {totals}");
    }
    text::sentence_case(raw)
}

/// The running task: a square bar and a percentage, or a spinner.
fn progress(ui: &mut Ui, task: &str, fraction: Option<f32>) {
    match fraction {
        Some(fraction) => {
            ui.label(text::caption(text::sentence_case(task)));
            ui.add(
                egui::ProgressBar::new(fraction)
                    .desired_width(PROGRESS_W)
                    .desired_height(tokens::S2)
                    .corner_radius(tokens::RADIUS)
                    .fill(palette().observed),
            );
            ui.label(text::caption(text::percent(fraction)));
        }
        None => {
            ui.add(egui::Spinner::new().size(tokens::CAPTION));
            ui.label(text::caption(text::sentence_case(task)));
        }
    }
}

/// The flash notice for this pass, docked in the status bar so the
/// floating notice is not drawn as well.
fn flash_notice(ctx: &Context) -> Option<String> {
    let notice = widgets::flash_text(ctx)?;
    widgets::dock_flash(ctx);
    Some(notice)
}

enum ErrorClick {
    Open,
    Dismiss,
}

/// The last error as one plain sentence, cut with "…" at the room left;
/// the whole text (and the failing tool) on hover.
fn error_label(ui: &mut Ui, raw: &str) -> Option<ErrorClick> {
    let mut shown = text::error_text(raw);
    shown.message = keep_identifier_case(shown.message);
    let line = one_line(&shown.message);
    let response = ui
        .add(
            egui::Label::new(
                text::caption(format!("{} {line}", text::BAD_GLYPH)).color(palette().bad),
            )
            .truncate()
            .show_tooltip_when_elided(false)
            .sense(Sense::click()),
        )
        .on_hover_ui(|ui| {
            ui.set_max_width(tokens::MIN_CENTER);
            ui.label(text::ui(&shown.message));
            if let Some(detail) = &shown.detail {
                ui.label(text::code_meta(detail));
            }
            ui.label(text::caption(
                "Click to open the log, right-click to dismiss",
            ));
        });
    response.widget_info(|| WidgetInfo::labeled(Role::Status, true, &shown.message));
    if response.clicked() {
        Some(ErrorClick::Open)
    } else if response.secondary_clicked() {
        Some(ErrorClick::Dismiss)
    } else {
        None
    }
}

/// Sentence case must not change a leading name: "zword-mcp not found"
/// stays as it is, not "Zword-mcp".
fn keep_identifier_case(message: String) -> String {
    let first = message.split_whitespace().next().unwrap_or_default();
    let identifier = first.contains(['-', '_', '/', '.', ':'])
        || first.chars().skip(1).any(|c| c.is_ascii_digit());
    let mut chars = message.chars();
    match chars.next() {
        Some(c) if identifier && c.is_uppercase() => c.to_lowercase().chain(chars).collect(),
        _ => message,
    }
}

fn one_line(text: &str) -> Cow<'_, str> {
    if text.contains(['\n', '\r']) {
        Cow::Owned(text.split_whitespace().collect::<Vec<_>>().join(" "))
    } else {
        Cow::Borrowed(text)
    }
}

// ---- Log lines -------------------------------------------------------------

/// How serious a log line is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    Info,
    Warn,
    Error,
}

impl Level {
    /// The level column: "Info", "▲ Warn", "⚠ Error".
    pub fn label(self) -> String {
        match self {
            Level::Info => "Info".to_owned(),
            Level::Warn => format!("{} Warn", text::WARN_GLYPH),
            Level::Error => format!("{} Error", text::BAD_GLYPH),
        }
    }

    fn color(self) -> Color32 {
        match self {
            Level::Info => palette().text_muted,
            Level::Warn => palette().warn,
            Level::Error => palette().bad,
        }
    }
}

/// One log line as the Log shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LogLine<'a> {
    pub level: Level,
    pub message: Cow<'a, str>,
}

/// Drop a source prefix that is repeated by its own text:
/// "zword-mcp: zword-mcp: up to 4 workers" -> "zword-mcp: up to 4 workers",
/// "zword-mcp: zword-mcp worker 1: …" -> "zword-mcp worker 1: …".
pub fn collapse_prefixes(line: &str) -> &str {
    let mut line = line;
    while let Some((head, rest)) = line.split_once(": ") {
        let repeated = !head.is_empty()
            && !head.contains(char::is_whitespace)
            && rest
                .strip_prefix(head)
                .is_some_and(|after| after.starts_with([':', ' ']));
        if !repeated {
            break;
        }
        line = rest;
    }
    line
}

/// The level of a raw log line and its message: repeated prefixes
/// collapsed, and a leading "error:" or "warning:" moved to the level.
pub fn parse_line(raw: &str) -> LogLine<'_> {
    let line = collapse_prefixes(raw.trim_end());
    for (marker, level) in [
        ("error: ", Level::Error),
        ("fatal: ", Level::Error),
        ("warning: ", Level::Warn),
        ("warn: ", Level::Warn),
    ] {
        if let Some(rest) = strip_prefix_ignore_case(line, marker) {
            return LogLine {
                level,
                message: Cow::Borrowed(rest),
            };
        }
    }
    // Engine stderr: "zword-mcp: …" or "zword-mcp worker 2: …".
    let body = source_body(line);
    let level = if strip_prefix_ignore_case(body, "error: ").is_some()
        || strip_prefix_ignore_case(body, "fatal: ").is_some()
    {
        Level::Error
    } else if strip_prefix_ignore_case(body, "warning: ").is_some()
        || strip_prefix_ignore_case(body, "warn: ").is_some()
    {
        Level::Warn
    } else {
        let lower = body.to_ascii_lowercase();
        if lower.contains("panicked") {
            Level::Error
        } else if [
            "could not",
            "did not start",
            "cannot ",
            "unable to",
            "failed",
        ]
        .iter()
        .any(|word| lower.contains(word))
            || tool_prefixed(body)
        {
            Level::Warn
        } else {
            Level::Info
        }
    };
    LogLine {
        level,
        message: Cow::Borrowed(line),
    }
}

/// The text after a `zword-mcp:` or `zword-mcp worker N:` source.
fn source_body(line: &str) -> &str {
    let Some(rest) = line.strip_prefix("zword-mcp") else {
        return line;
    };
    match rest.split_once(": ") {
        Some((between, body))
            if between.is_empty()
                || between
                    .strip_prefix(" worker ")
                    .is_some_and(|slot| slot.chars().all(|c| c.is_ascii_digit())) =>
        {
            body
        }
        _ => line,
    }
}

/// "read_pinned_function: …": a tool that failed and was worked around.
fn tool_prefixed(line: &str) -> bool {
    text::error_text(line).detail.is_some()
}

fn strip_prefix_ignore_case<'a>(line: &'a str, prefix: &str) -> Option<&'a str> {
    let head = line.get(..prefix.len())?;
    head.eq_ignore_ascii_case(prefix)
        .then(|| &line[prefix.len()..])
}

/// When each line of `activity.log` arrived; lines are matched from the
/// end, so a time list that is short (or long) never shifts the rest.
fn line_time(activity: &Activity, index: usize) -> Option<SystemTime> {
    let shift = activity.log_times.len() as isize - activity.log.len() as isize;
    let at = index as isize + shift;
    usize::try_from(at)
        .ok()
        .and_then(|at| activity.log_times.get(at))
        .copied()
}

/// "14:03:27" in local time.
pub fn clock(time: SystemTime) -> String {
    let secs = match time.duration_since(UNIX_EPOCH) {
        Ok(since) => since.as_secs() as i64,
        Err(before) => -(before.duration().as_secs() as i64),
    };
    hms(local_seconds_of_day(secs))
}

fn hms(seconds_of_day: u32) -> String {
    let s = seconds_of_day % 86_400;
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

#[cfg(unix)]
fn local_seconds_of_day(secs: i64) -> u32 {
    let time = secs as libc::time_t;
    // SAFETY: `tm` is plain data (a null zone pointer is valid), and
    // localtime_r writes only into it.
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let ok = unsafe { !libc::localtime_r(&time, &mut tm).is_null() };
    if ok {
        (tm.tm_hour * 3600 + tm.tm_min * 60 + tm.tm_sec) as u32
    } else {
        secs.rem_euclid(86_400) as u32
    }
}

#[cfg(not(unix))]
fn local_seconds_of_day(secs: i64) -> u32 {
    secs.rem_euclid(86_400) as u32
}

/// The Log as plain text, one tab-separated line each (Copy).
pub fn log_text(activity: &Activity) -> String {
    let mut out = String::new();
    for (index, raw) in activity.log.iter().enumerate() {
        let line = parse_line(raw);
        let time = line_time(activity, index).map(clock).unwrap_or_default();
        let level = match line.level {
            Level::Info => "info",
            Level::Warn => "warn",
            Level::Error => "error",
        };
        out.push_str(&format!("{time}\t{level}\t{}\n", line.message));
    }
    out
}

// ---- Clear -------------------------------------------------------------------

/// A Clear from the Log, applied by the status bar (which holds the state
/// mutably) on the next pass. It names the lines that were shown, so it
/// never clears lines that arrived since, or another tab's log.
#[derive(Clone, Debug, PartialEq)]
struct ClearRequest {
    count: usize,
    last: String,
    last_time: Option<SystemTime>,
}

fn clear_id() -> Id {
    Id::unique("status_bar.log_clear")
}

fn request_clear(ctx: &Context, activity: &Activity) {
    let Some(last) = activity.log.last() else {
        return;
    };
    let request = ClearRequest {
        count: activity.log.len(),
        last: last.clone(),
        last_time: line_time(activity, activity.log.len() - 1),
    };
    ctx.data_mut(|data| data.insert_temp(clear_id(), request));
    ctx.request_repaint();
}

fn apply_clear(ctx: &Context, activity: &mut Activity) {
    let Some(request) = ctx.data_mut(|data| {
        let request = data.get_temp::<ClearRequest>(clear_id());
        data.remove::<ClearRequest>(clear_id());
        request
    }) else {
        return;
    };
    clear_lines(activity, &request);
}

fn clear_lines(activity: &mut Activity, request: &ClearRequest) {
    let count = request.count;
    let matches = count > 0
        && activity.log.get(count - 1) == Some(&request.last)
        && line_time(activity, count - 1) == request.last_time;
    if !matches {
        return;
    }
    let times = (count as isize + activity.log_times.len() as isize - activity.log.len() as isize)
        .clamp(0, activity.log_times.len() as isize) as usize;
    activity.log.drain(..count);
    activity.log_times.drain(..times);
}

// ---- Log window ----------------------------------------------------------------

pub fn log_window(ctx: &Context, state: &AppState, open: &mut bool) {
    let mut close = false;
    widgets::dialog("Log")
        .open(open)
        .resizable(true)
        .default_size([760.0, 340.0])
        .show(ctx, |ui| {
            close = widgets::dialog_header(ui, "Log");
            log_body(ui, &state.activity);
        });
    if close {
        *open = false;
    }
}

/// The Log's table and footer (the Log dialog and its own window).
pub fn log_body(ui: &mut Ui, activity: &Activity) {
    let lines: Vec<LogLine<'_>> = activity.log.iter().map(|l| parse_line(l)).collect();
    // The footer first, so the table takes the room that is left.
    egui::Panel::bottom("log.footer")
        .resizable(false)
        .show_separator_line(false)
        .frame(egui::Frame::NONE)
        .show(ui, |ui| {
            ui.add_space(tokens::S2);
            widgets::rule(ui);
            ui.add_space(tokens::S2);
            footer(ui, activity, &lines);
        });
    if lines.is_empty() {
        widgets::empty_state(ui, "Nothing logged yet", None);
        ui.allocate_space(ui.available_size());
    } else {
        table(ui, activity, &lines);
    }
}

/// "12 lines · 1 error" and the Copy and Clear actions.
fn footer(ui: &mut Ui, activity: &Activity, lines: &[LogLine<'_>]) {
    ui.horizontal(|ui| {
        ui.set_min_height(tokens::ROW);
        let errors = lines.iter().filter(|l| l.level == Level::Error).count();
        let warnings = lines.iter().filter(|l| l.level == Level::Warn).count();
        let mut meta = text::counted(lines.len(), "line", "lines");
        if warnings > 0 {
            meta.push_str(&format!(
                " · {}",
                text::counted(warnings, "warning", "warnings")
            ));
        }
        if errors > 0 {
            meta.push_str(&format!(" · {}", text::counted(errors, "error", "errors")));
        }
        ui.label(text::caption(meta));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            let empty = activity.log.is_empty();
            let clear = ui
                .add_enabled(!empty, widgets::small_action("Clear"))
                .on_hover_text("Remove these lines from the log");
            widgets::focus_ring(ui, &clear);
            if clear.clicked() {
                request_clear(ui.ctx(), activity);
            }
            let copy = ui
                .add_enabled(!empty, widgets::small_action("Copy"))
                .on_hover_text("Copy the whole log");
            widgets::focus_ring(ui, &copy);
            if copy.clicked() {
                copy_all(ui.ctx(), activity);
            }
        });
    });
}

fn copy_all(ctx: &Context, activity: &Activity) {
    ctx.copy_text(log_text(activity));
    widgets::flash(
        ctx,
        format!(
            "Copied {}",
            text::counted(activity.log.len(), "log line", "log lines")
        ),
    );
}

/// Column geometry of the log table.
struct Columns {
    time: f32,
    level: f32,
    message: f32,
}

fn table(ui: &mut Ui, activity: &Activity, lines: &[LogLine<'_>]) {
    let font = text::code_font(ui.style());
    let row_h = widgets::code_row_height(ui);
    let header_h = tokens::ROW;
    let pad = tokens::CELL_PAD_X;
    let measure = |ui: &Ui, s: &str| {
        ui.painter()
            .layout_no_wrap(s.to_owned(), font.clone(), palette().text)
            .size()
            .x
    };
    let char_w = measure(ui, "0000000000") / 10.0;
    let level_w = [Level::Info, Level::Warn, Level::Error]
        .iter()
        .map(|level| measure(ui, &level.label()))
        .fold(0.0, f32::max);
    let longest = lines
        .iter()
        .map(|line| line.message.chars().count())
        .max()
        .unwrap_or(0);
    let columns = Columns {
        time: measure(ui, "00:00:00") + 2.0 * pad,
        level: level_w + 2.0 * pad,
        message: longest as f32 * char_w + 2.0 * pad,
    };
    let selected_id = ui.scope_id().with("log.selected");
    // A cleared or trimmed log (or another tab's, shown in the same
    // window) can be shorter than the row selected before.
    let mut selected = ui
        .data(|data| data.get_temp::<usize>(selected_id))
        .filter(|&row| row < lines.len());
    // Cmd+C (the Edit menu's Copy) copies the selected line, as its menu
    // entry does, unless a text field has the keyboard.
    let copy_key = !ui.ctx().egui_wants_keyboard_input()
        && ui.input(|input| input.events.iter().any(|e| matches!(e, egui::Event::Copy)));
    if copy_key && let Some(row) = selected {
        copy_line(ui.ctx(), activity, row);
    }

    widgets::code_frame().show(ui, |ui| {
        egui::ScrollArea::both()
            .id_salt("log.table")
            .auto_shrink([false, false])
            .stick_to_bottom(true)
            .show_viewport(ui, |ui, viewport| {
                let width =
                    (columns.time + columns.level + columns.message).max(ui.available_width());
                let total = vec2(width, header_h + lines.len() as f32 * row_h);
                let (rect, response) = ui.allocate_exact_size(total, Sense::click());
                let row_at = |pos: egui::Pos2| {
                    let y = pos.y - rect.top() - header_h;
                    (y >= 0.0)
                        .then(|| (y / row_h) as usize)
                        .filter(|&row| row < lines.len())
                };
                let hovered = response.hover_pos().and_then(row_at);
                if response.clicked() || response.secondary_clicked() {
                    selected = response.interact_pointer_pos().and_then(row_at);
                }
                row_menu(&response, activity, selected);
                let painter = ui.painter();
                let first = ((viewport.min.y - header_h) / row_h).floor().max(0.0) as usize;
                let last = (((viewport.max.y - header_h) / row_h).ceil().max(0.0) as usize)
                    .min(lines.len());
                for (index, line) in lines.iter().enumerate().take(last).skip(first) {
                    let top = rect.top() + header_h + index as f32 * row_h;
                    let row = Rect::from_min_size(pos2(rect.left(), top), vec2(width, row_h));
                    widgets::code_row(
                        painter,
                        row,
                        widgets::RowState {
                            selected: selected == Some(index),
                            hovered: hovered == Some(index),
                            ..Default::default()
                        },
                    );
                    let y = row.center().y;
                    let mut x = rect.left() + pad;
                    let time = line_time(activity, index).map(clock).unwrap_or_default();
                    painter.text(
                        pos2(x, y),
                        Align2::LEFT_CENTER,
                        time,
                        font.clone(),
                        palette().text_weak,
                    );
                    x += columns.time;
                    painter.text(
                        pos2(x, y),
                        Align2::LEFT_CENTER,
                        line.level.label(),
                        font.clone(),
                        line.level.color(),
                    );
                    x += columns.level;
                    let color = if line.level == Level::Error {
                        palette().bad
                    } else {
                        palette().code_text
                    };
                    painter.text(
                        pos2(x, y),
                        Align2::LEFT_CENTER,
                        line.message.as_ref(),
                        font.clone(),
                        color,
                    );
                }
                // The column header stays at the top of the view.
                let head = Rect::from_min_size(
                    pos2(rect.left(), rect.top() + viewport.min.y),
                    vec2(width, header_h),
                );
                painter.rect_filled(head, 0.0, palette().bg_faint);
                painter.hline(
                    head.x_range(),
                    head.bottom() - tokens::HAIRLINE / 2.0,
                    Stroke::new(tokens::HAIRLINE, palette().line),
                );
                let mut x = head.left() + pad;
                for (title, w) in [
                    ("Time", columns.time),
                    ("Level", columns.level),
                    ("Message", columns.message),
                ] {
                    painter.text(
                        pos2(x, head.center().y),
                        Align2::LEFT_CENTER,
                        title,
                        crate::theme::fonts::caption(),
                        palette().text_muted,
                    );
                    x += w;
                }
                response.widget_info(|| {
                    WidgetInfo::labeled(
                        Role::List,
                        true,
                        format!("Log, {}", text::counted(lines.len(), "line", "lines")),
                    )
                });
            });
    });
    ui.data_mut(|data| match selected {
        Some(row) => {
            data.insert_temp(selected_id, row);
        }
        None => data.remove::<usize>(selected_id),
    });
}

fn copy_line(ctx: &Context, activity: &Activity, index: usize) {
    if let Some(raw) = activity.log.get(index) {
        ctx.copy_text(parse_line(raw).message.into_owned());
        widgets::flash(ctx, "Copied the log line");
    }
}

/// Right-click on a row: copy it, or the whole log.
fn row_menu(response: &Response, activity: &Activity, selected: Option<usize>) {
    response.context_menu(|ui| {
        if let Some(index) = selected
            && ui.button(text::ui("Copy Line")).clicked()
        {
            copy_line(ui.ctx(), activity, index);
            ui.close();
        }
        if ui.button(text::ui("Copy All")).clicked() {
            copy_all(ui.ctx(), activity);
            ui.close();
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_prefixes_collapse() {
        assert_eq!(
            collapse_prefixes("zword-mcp: zword-mcp: up to 4 analysis worker processes"),
            "zword-mcp: up to 4 analysis worker processes"
        );
        assert_eq!(
            collapse_prefixes("zword-mcp: zword-mcp worker 1: started"),
            "zword-mcp worker 1: started"
        );
        assert_eq!(
            collapse_prefixes("zword-mcp: zword-mcp: zword-mcp: deep"),
            "zword-mcp: deep"
        );
        // A different source, or a name inside the text, stays.
        assert_eq!(
            collapse_prefixes("zword-mcp: zword: note"),
            "zword-mcp: zword: note"
        );
        assert_eq!(
            collapse_prefixes("starting /tmp/zword-mcp"),
            "starting /tmp/zword-mcp"
        );
        assert_eq!(
            collapse_prefixes("zword-mcp: zword-mcpx is not this"),
            "zword-mcp: zword-mcpx is not this"
        );
        assert_eq!(collapse_prefixes(""), "");
    }

    #[test]
    fn levels_come_from_the_line() {
        let line = parse_line("error: list_functions: image segment extends beyond the file");
        assert_eq!(line.level, Level::Error);
        assert_eq!(
            line.message,
            "list_functions: image segment extends beyond the file"
        );

        let line = parse_line("zword-mcp: zword-mcp: up to 4 analysis worker processes");
        assert_eq!(line.level, Level::Info);
        assert_eq!(line.message, "zword-mcp: up to 4 analysis worker processes");

        let line = parse_line("Warning: the store is shared");
        assert_eq!(line.level, Level::Warn);
        assert_eq!(line.message, "the store is shared");

        assert_eq!(
            parse_line("zword-mcp: zword-mcp: analysis worker 2 did not start: no memory").level,
            Level::Warn
        );
        assert_eq!(
            parse_line("zword-mcp: zword-mcp worker 3: error: lost").level,
            Level::Error
        );
        assert_eq!(
            parse_line("zword-mcp: warning: deadline raised").level,
            Level::Warn
        );
        assert_eq!(
            parse_line("could not stop zword-mcp (broken pipe)").level,
            Level::Warn
        );
        assert_eq!(
            parse_line("read_pinned_function: not pinned; decoding linearly").level,
            Level::Warn
        );
        assert_eq!(
            parse_line("zword-mcp: thread 'main' panicked at src/lib.rs").level,
            Level::Error
        );
        for info in [
            "starting /Users/x/zword-mcp",
            "zword-mcp 0.2.1 ready (protocol 2025-06-18), import root /tmp/i",
            "listed 223 functions of /tmp/ls in 0.42 s",
            "Saved annotations at 0x1000007f4",
            "Agent opened artifact 0123abcd in a new tab",
        ] {
            assert_eq!(parse_line(info).level, Level::Info, "{info}");
        }
        assert_eq!(Level::Warn.label(), "▲ Warn");
        assert_eq!(Level::Error.label(), "⚠ Error");
    }

    #[test]
    fn clock_reads_hours_minutes_seconds() {
        assert_eq!(hms(0), "00:00:00");
        assert_eq!(hms(14 * 3600 + 3 * 60 + 27), "14:03:27");
        assert_eq!(hms(86_399), "23:59:59");
        let shown = clock(SystemTime::now());
        assert_eq!(shown.len(), 8);
        assert_eq!(shown.as_bytes()[2], b':');
    }

    fn activity(lines: &[&str]) -> Activity {
        let mut activity = Activity::default();
        for line in lines {
            activity.log(*line);
        }
        activity
    }

    #[test]
    fn times_follow_their_lines() {
        let mut a = activity(&["one", "two"]);
        assert_eq!(a.log_times.len(), 2);
        assert!(line_time(&a, 0).is_some());
        // A time list that is short matches from the end.
        a.log_times.remove(0);
        assert_eq!(line_time(&a, 0), None);
        assert!(line_time(&a, 1).is_some());
        let copied = log_text(&a);
        assert!(copied.starts_with("\tinfo\tone\n"), "{copied}");
        assert!(copied.ends_with("\tinfo\ttwo\n"));
        // The model keeps both lists the same length when it trims.
        let mut b = Activity::default();
        for n in 0..2001 {
            b.log(format!("line {n}"));
        }
        assert_eq!(b.log.len(), b.log_times.len());
    }

    #[test]
    fn clear_removes_only_the_lines_shown() {
        let ctx = Context::default();
        let mut a = activity(&["one", "error: two"]);
        request_clear(&ctx, &a);
        a.log("three");
        apply_clear(&ctx, &mut a);
        assert_eq!(a.log, vec!["three".to_owned()]);
        assert_eq!(a.log_times.len(), 1);
        // A request only runs once.
        apply_clear(&ctx, &mut a);
        assert_eq!(a.log.len(), 1);
        // Another log (another tab) is left alone.
        let other = activity(&["x", "y"]);
        request_clear(&ctx, &other);
        let mut mine = activity(&["a", "b"]);
        apply_clear(&ctx, &mut mine);
        assert_eq!(mine.log.len(), 2);
    }

    #[test]
    fn cmd_c_copies_the_selected_log_line() {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        let log = activity(&["one", "two", "three"]);
        let run = |events: Vec<egui::Event>| {
            let input = egui::RawInput {
                screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(800.0, 400.0))),
                events,
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| log_body(ui, &log));
            out.textures_delta.clear();
            out.platform_output
                .commands
                .into_iter()
                .find_map(|command| match command {
                    egui::OutputCommand::CopyText(text) => Some(text),
                    _ => None,
                })
        };
        run(Vec::new());
        // Nothing selected: Copy copies nothing.
        assert_eq!(run(vec![egui::Event::Copy]), None);
        // Select a row (press and release on it), then Copy.
        let at = egui::pos2(200.0, 60.0);
        let button = |pressed| egui::Event::PointerButton {
            pos: at,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        run(vec![egui::Event::PointerMoved(at), button(true)]);
        run(vec![button(false)]);
        let copied = run(vec![egui::Event::Copy]).expect("the selected line is copied");
        assert!(
            ["one", "two", "three"].contains(&copied.as_str()),
            "{copied}"
        );
    }

    /// One pass at `time`, with or without the status bar; true when the
    /// floating flash notice was drawn.
    fn pass(ctx: &Context, time: f64, state: Option<&mut AppState>) -> bool {
        let input = egui::RawInput {
            time: Some(time),
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(1200.0, 800.0))),
            ..Default::default()
        };
        let mut show_log = false;
        let mut state = state;
        let mut out = ctx.run_ui(input, |ui| {
            if let Some(state) = state.as_deref_mut() {
                show(ui, state, &mut show_log, &Extra::default());
            }
        });
        out.textures_delta.clear();
        ctx.memory(|memory| {
            memory
                .areas()
                .visible_layer_ids()
                .iter()
                .any(|layer| layer.order == egui::Order::Tooltip)
        })
    }

    #[test]
    fn flash_shows_in_the_status_bar_and_expires() {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        let mut state = AppState::default();
        pass(&ctx, 0.0, Some(&mut state));
        widgets::flash(&ctx, "Zoom 110%");
        // Without a status bar the floating notice shows (from its second
        // pass; egui sizes a new area first).
        pass(&ctx, 0.1, None);
        assert!(pass(&ctx, 0.2, None));
        // Docked: the status bar shows it, so no floating notice is drawn.
        assert!(!pass(&ctx, 0.3, Some(&mut state)));
        assert!(!pass(&ctx, 0.4, Some(&mut state)));
        assert_eq!(flash_notice(&ctx).as_deref(), Some("Zoom 110%"));
        // About two seconds later it is gone.
        let later = 0.1 + tokens::FLASH_SECS + 0.5;
        assert!(!pass(&ctx, later, Some(&mut state)));
        assert_eq!(flash_notice(&ctx), None);
        const { assert!(tokens::FLASH_SECS > 1.0 && tokens::FLASH_SECS <= 2.5) };
    }

    /// The status bar's text and its warn/bad marks for one pass with
    /// `health` published.
    fn bar(
        ctx: &Context,
        state: &mut AppState,
        health: EngineHealth,
    ) -> (Vec<String>, Vec<Color32>) {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(1200.0, 800.0))),
            ..Default::default()
        };
        let mut show_log = false;
        let mut out = ctx.run_ui(input, |ui| {
            publish_health(ui.ctx(), health.clone());
            show(ui, state, &mut show_log, &Extra::default());
        });
        out.textures_delta.clear();
        let mut texts = Vec::new();
        let mut fills = Vec::new();
        for shape in out.shapes {
            match shape.shape {
                egui::Shape::Text(text) => texts.push(text.galley.text().to_owned()),
                egui::Shape::Rect(rect) => fills.push(rect.fill),
                _ => {}
            }
        }
        (texts, fills)
    }

    fn ready() -> ServerState {
        ServerState::Ready {
            info: crate::mcp::client::ServerInfo {
                name: "zword-mcp".into(),
                version: "0.2.2".into(),
                protocol_version: "2025-06-18".into(),
            },
            executable: "/x/zword-mcp".into(),
            import_root: "/x/import".into(),
        }
    }

    #[test]
    fn delayed_engine_offers_restart_without_reporting_a_crash() {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        let mut state = AppState::default();
        state.server = ready();
        let (texts, fills) = bar(
            &ctx,
            &mut state,
            EngineHealth {
                overdue: true,
                ..Default::default()
            },
        );
        assert!(texts.iter().any(|label| label == "Engine delayed"));
        assert!(texts.iter().any(|label| label == "Restart"));
        assert!(fills.contains(&palette().warn));
    }

    #[test]
    fn an_ended_engine_reads_bad_with_restart() {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        let stopped = "zword-mcp stopped (signal 9)".to_owned();
        let mut state = AppState::default();
        state.server = ServerState::Failed {
            message: stopped.clone(),
        };
        state.activity.error(stopped.clone());
        let health = EngineHealth {
            stopped: Some(stopped.clone()),
            overdue: false,
            no_session: None,
        };
        let (texts, fills) = bar(&ctx, &mut state, health);
        assert!(texts.contains(&stopped), "{texts:?}");
        assert!(texts.iter().any(|text| text == "Restart"), "{texts:?}");
        assert!(!texts.iter().any(|text| text == "Server failed"));
        // Said once: not again as the last error on the right.
        assert_eq!(
            texts
                .iter()
                .filter(|text| text.contains("signal 9"))
                .count(),
            1
        );
        assert!(fills.contains(&palette().bad));
        // Without a published health (no tab), a failed server reads as before.
        let (texts, _) = bar(&ctx, &mut state, EngineHealth::default());
        assert!(
            texts.iter().any(|text| text == "Server failed"),
            "{texts:?}"
        );
    }

    /// Rects (filled or stroked) and lines drawn over `area` in one pass
    /// with the pointer at `pointer`, and where the text `label` is.
    fn drawn_over(
        ctx: &Context,
        state: &mut AppState,
        health: &EngineHealth,
        pointer: Option<egui::Pos2>,
        label: &str,
    ) -> (Option<Rect>, usize, usize) {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(1200.0, 800.0))),
            events: pointer
                .map(|at| vec![egui::Event::PointerMoved(at)])
                .unwrap_or_default(),
            ..Default::default()
        };
        let mut show_log = false;
        let mut out = ctx.run_ui(input, |ui| {
            publish_health(ui.ctx(), health.clone());
            show(ui, state, &mut show_log, &Extra::default());
        });
        out.textures_delta.clear();
        let at = out.shapes.iter().find_map(|shape| match &shape.shape {
            egui::Shape::Text(text) if text.galley.text() == label => {
                Some(text.galley.rect.translate(text.pos.to_vec2()))
            }
            _ => None,
        });
        let Some(area) = at else {
            return (None, 0, 0);
        };
        let mut boxes = 0;
        let mut lines = 0;
        for shape in &out.shapes {
            match &shape.shape {
                egui::Shape::Rect(rect)
                    if rect.rect.intersects(area)
                        && (rect.fill != Color32::TRANSPARENT || rect.stroke.width > 0.0) =>
                {
                    boxes += 1;
                }
                egui::Shape::LineSegment { points, .. } if area.expand(2.0).contains(points[0]) => {
                    lines += 1;
                }
                _ => {}
            }
        }
        (Some(area), boxes, lines)
    }

    #[test]
    fn restart_and_log_are_flat_text_even_when_hovered() {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        let stopped = "zword-mcp stopped (signal 9)".to_owned();
        let mut state = AppState::default();
        let health = EngineHealth {
            stopped: Some(stopped),
            overdue: false,
            no_session: None,
        };
        for label in ["Restart", "Log"] {
            let (area, boxes, lines) = drawn_over(&ctx, &mut state, &health, None, label);
            let area = area.unwrap_or_else(|| panic!("no {label}"));
            assert_eq!((boxes, lines), (0, 0), "{label} at rest");
            let mut hovered = (None, 0, 0);
            for _ in 0..3 {
                hovered = drawn_over(&ctx, &mut state, &health, Some(area.center()), label);
            }
            assert_eq!(hovered.1, 0, "{label} hovered draws no frame or fill");
            assert_eq!(hovered.2, 1, "{label} hovered is underlined");
        }
    }

    #[test]
    fn a_window_without_a_session_has_a_warn_mark() {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        let mut state = AppState::default();
        state.server = ready();
        let (_, fills) = bar(&ctx, &mut state, EngineHealth::default());
        assert!(fills.contains(&palette().ok) && !fills.contains(&palette().warn));
        let health = EngineHealth {
            stopped: None,
            overdue: false,
            no_session: Some(NoSession {
                reason: "The session folder is not private.".into(),
                folder: None,
            }),
        };
        let (texts, fills) = bar(&ctx, &mut state, health);
        assert!(fills.contains(&palette().warn) && !fills.contains(&palette().ok));
        assert!(
            texts.iter().any(|text| text == "zword-mcp 0.2.2"),
            "{texts:?}"
        );
    }

    #[test]
    fn health_lasts_one_pass_and_requests_are_taken_once() {
        let ctx = Context::default();
        let health = EngineHealth {
            stopped: Some("zword-mcp exited (code 1)".into()),
            overdue: false,
            no_session: None,
        };
        ctx.run_ui(Default::default(), |ui| {
            publish_health(ui.ctx(), health.clone());
            assert_eq!(super::health(ui.ctx()), health);
        })
        .textures_delta
        .clear();
        ctx.run_ui(Default::default(), |ui| {
            assert_eq!(super::health(ui.ctx()), EngineHealth::default());
        })
        .textures_delta
        .clear();
        assert!(!take_request(&ctx, HealthAction::Restart));
        request(&ctx, HealthAction::Restart);
        assert!(!take_request(&ctx, HealthAction::ShowLog));
        assert!(take_request(&ctx, HealthAction::Restart));
        assert!(!take_request(&ctx, HealthAction::Restart));
        // The Agents sidebar's Log opens the Log on the next pass.
        request(&ctx, HealthAction::ShowLog);
        let mut state = AppState::default();
        let mut show_log = false;
        ctx.run_ui(Default::default(), |ui| {
            show(ui, &mut state, &mut show_log, &Extra::default());
        })
        .textures_delta
        .clear();
        assert!(show_log);
    }

    #[test]
    fn errors_keep_a_leading_name() {
        let shown = |raw: &str| keep_identifier_case(text::error_text(raw).message);
        assert_eq!(
            shown("zword-mcp not found at /x (from --server)"),
            "zword-mcp not found at /x (from --server)"
        );
        assert_eq!(
            shown("list_functions: image segment extends beyond the file"),
            "Image segment extends beyond the file"
        );
        assert_eq!(shown("timed out"), "Timed out");
    }

    #[test]
    fn analysis_reads_like_the_toolbar() {
        assert_eq!(
            analysis_words("analyzed: 131 complete · 2 partial"),
            "Analyzed · 131 complete · 2 partial"
        );
        assert_eq!(
            analysis_words("analyzing 1200/4500 functions"),
            "Analyzing 1,200 of 4,500 functions"
        );
        assert_eq!(
            analysis_words("paused (time budget): 3 complete · 0 partial"),
            "Analysis paused · time budget · 3 complete · 0 partial"
        );
        assert_eq!(
            analysis_words("failed: analyze_binary: lost"),
            "Analysis failed"
        );
        assert_eq!(analysis_words("not analyzed"), "Not analyzed");
        assert_eq!(analysis_words("preparing analysis"), "Preparing analysis…");
    }

    /// The status bar's text for `state`, after two passes.
    fn bar_texts(state: &mut AppState) -> Vec<String> {
        let ctx = Context::default();
        crate::theme::install(&ctx);
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(egui::Pos2::ZERO, vec2(1400.0, 200.0))),
            ..Default::default()
        };
        let mut show_log = false;
        let mut output = ctx.run_ui(input.clone(), |ui| {
            show(ui, state, &mut show_log, &Extra::default())
        });
        output.textures_delta.clear();
        let mut output = ctx.run_ui(input, |ui| {
            show(ui, state, &mut show_log, &Extra::default())
        });
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn evidence_legend_is_visible_in_the_window() {
        let mut state = AppState::default();
        state.begin_open("/x/program.exe".into(), 1);
        let labels = bar_texts(&mut state);
        for label in ["Observed", "Inferred"] {
            assert!(labels.iter().any(|t| t == label), "{labels:?}");
        }
    }

    #[test]
    fn a_failed_file_reads_failed_once() {
        let mut state = AppState::default();
        state.begin_open("/x/notes.txt".into(), 1);
        state.apply(crate::worker::Event::FunctionsFailed {
            generation: 1,
            message: "list_functions: Native analysis needs an ELF, PE, or Mach-O image".into(),
        });
        let shown = bar_texts(&mut state);
        assert!(shown.iter().any(|t| t == "Failed: notes.txt"), "{shown:?}");
        assert!(
            !shown
                .iter()
                .any(|t| t.contains("list_functions") || t.contains("Native analysis")),
            "{shown:?}"
        );
        // Another error later still shows on the right.
        state.activity.error("open_binary: the store is locked");
        let shown = bar_texts(&mut state);
        assert!(
            shown.iter().any(|t| t.contains("The store is locked")),
            "{shown:?}"
        );
    }

    #[test]
    fn errors_read_as_one_line() {
        assert_eq!(one_line("a\nb  c"), "a b c");
        assert!(matches!(one_line("plain"), Cow::Borrowed("plain")));
    }
}
