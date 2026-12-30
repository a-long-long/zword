// theme-lint: 0
//! The Agents sidebar (Window > Agents), docked on the right like the Files
//! sidebar on the left: every local Zword session, who is connected to it,
//! which files it has open, and when it last changed.
//!
//! Sessions an agent uses, or that a tab follows, come first, most recent
//! first. This window's own per-tab engines with no agent fold into one
//! "N tab engines" line, so 36 open tabs do not bury two agents. Each
//! session is two dense rows: who and which files (UI size) with the last
//! activity on the right, then the session ID (CODE_META) and its actions.
//!
//! When the active tab's engine runs without a local session, a block at
//! the top says so ("This window has no agent session"), why, and offers
//! Retry and the Log.

use egui::{Align, CursorIcon, Label, Layout, Sense, Ui, vec2};

use crate::mcp::session::DiscoveryError;
use crate::theme::{fonts, palette, text, tokens, widgets};
use crate::views::status_bar::{self, HealthAction, NoSession};

/// A filter appears above the list once there are more sessions than this.
pub const FILTER_AFTER: usize = 8;

/// Characters of a session or binary ID shown when nothing names it.
const SHORT_ID: usize = 8;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AgentSession {
    pub id: String,
    pub pid: u32,
    /// Every client as (name, role label), one entry per connection.
    pub clients: Vec<(String, &'static str)>,
    pub agents: usize,
    /// Open binaries.
    pub binaries: Vec<SessionFile>,
    /// Seconds since a change was last seen, if any was, when listed.
    pub idle_secs: Option<u64>,
    /// Seconds since the session started, when listed.
    pub started_secs_ago: Option<u64>,
    /// This window's own server for a tab (label).
    pub own: Option<String>,
    /// The index of that tab.
    pub own_tab: Option<usize>,
    /// A tab attached to this session.
    pub attached_tab: Option<usize>,
}

/// A binary a session has open.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SessionFile {
    pub id: String,
    /// The tab (index and label) that shows it, if any.
    pub tab: Option<(usize, String)>,
    /// Its file name, when this window knows it.
    pub name: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum AgentsAction {
    Activate(usize),
    /// Show the session in a tab that follows it (an existing one if any).
    Attach(String),
    /// Show one of the session's binaries in a tab that follows it.
    Open {
        session: String,
        binary: String,
    },
    Detach(usize),
    Refresh,
}

/// Where a session is listed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Group {
    /// An agent is connected, or a tab follows it: listed first.
    Active,
    /// Anything else not owned by this window (another window's engine,
    /// a session whose agent left).
    Other,
    /// This window's own engine for a tab, with no agent: folded.
    OwnIdle,
}

impl AgentSession {
    pub fn group(&self) -> Group {
        if self.agents > 0 || self.attached_tab.is_some() {
            Group::Active
        } else if self.own.is_some() {
            Group::OwnIdle
        } else {
            Group::Other
        }
    }

    /// Seconds since its last activity (a change, else its start), as of
    /// when it was listed.
    pub fn activity_secs(&self) -> Option<u64> {
        self.idle_secs.or(self.started_secs_ago)
    }

    fn short_id(&self) -> &str {
        &self.id[..self.id.len().min(SHORT_ID)]
    }
}

impl SessionFile {
    /// Its file name, else the tab that shows it, else a short hash.
    fn shown(&self) -> (&str, bool) {
        match (&self.name, &self.tab) {
            (Some(name), _) => (name, true),
            (None, Some((_, label))) => (label, true),
            (None, None) => (&self.id[..self.id.len().min(SHORT_ID)], false),
        }
    }
}

/// Order sessions for the sidebar: agents and followed sessions first,
/// then other sessions, both most recently active first; then this
/// window's idle engines by tab name. Runs when the list is rebuilt, not
/// per frame.
pub fn arrange(sessions: &mut [AgentSession]) {
    sessions.sort_by(|a, b| {
        let by_activity = || {
            a.activity_secs()
                .unwrap_or(u64::MAX)
                .cmp(&b.activity_secs().unwrap_or(u64::MAX))
        };
        a.group().cmp(&b.group()).then_with(|| match a.group() {
            Group::OwnIdle => a.own.cmp(&b.own),
            _ => by_activity(),
        })
    });
}

/// A session's clients by name, agents first, each once with how many
/// connections it has: `("Alpine Edit", "Agent", 2)`.
pub fn distinct_clients<'a>(
    clients: &'a [(String, &'static str)],
) -> Vec<(&'a str, &'static str, usize)> {
    let mut distinct: Vec<(&'a str, &'static str, usize)> = Vec::new();
    for (name, role) in clients {
        match distinct
            .iter_mut()
            .find(|(seen, seen_role, _)| *seen == name.as_str() && seen_role == role)
        {
            Some((_, _, count)) => *count += 1,
            None => distinct.push((name, role, 1)),
        }
    }
    // Stable: agents first, otherwise in connection order.
    distinct.sort_by_key(|(_, role, _)| *role != "Agent");
    distinct
}

/// Who uses a session, for its header: the agents if any (else every
/// client), de-duplicated: "Alpine Edit ×2, Birch".
pub fn client_line(session: &AgentSession) -> String {
    let agents = session.agents > 0;
    let names = client_names(session, |role| !agents || role == "Agent");
    if names.is_empty() {
        "No clients".into()
    } else {
        names
    }
}

/// The other clients of a session an agent uses (this window's tabs
/// following it, other windows), de-duplicated: "zword-gui ×2".
pub fn viewer_line(session: &AgentSession) -> String {
    if session.agents == 0 {
        return String::new();
    }
    client_names(session, |role| role != "Agent")
}

fn client_names(session: &AgentSession, keep: impl Fn(&str) -> bool) -> String {
    let names: Vec<String> = distinct_clients(&session.clients)
        .into_iter()
        .filter(|(_, role, _)| keep(role))
        .map(|(name, role, count)| {
            let name = match (name.is_empty(), role) {
                (false, _) => name.to_owned(),
                (true, "Agent") => "Unnamed agent".to_owned(),
                (true, _) => "Unnamed client".to_owned(),
            };
            if count > 1 {
                format!("{name} ×{count}")
            } else {
                name
            }
        })
        .collect();
    names.join(", ")
}

/// "2 sessions · 1 agent": counts with the right singular or plural.
pub fn summary(sessions: usize, agents: usize) -> String {
    format!(
        "{} · {}",
        text::counted(sessions, "session", "sessions"),
        text::counted(agents, "agent", "agents")
    )
}

pub fn ago(secs: u64) -> String {
    match secs {
        0..=4 => "just now".into(),
        5..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86_399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

/// "changed 2m ago" or "started 1h ago", `aged` seconds after the session
/// was listed (relative times are formatted when drawn).
pub fn activity(session: &AgentSession, aged: u64) -> String {
    match (session.idle_secs, session.started_secs_ago) {
        (Some(secs), _) => format!("changed {}", ago(secs + aged)),
        (None, Some(secs)) => format!("started {}", ago(secs + aged)),
        (None, None) => String::new(),
    }
}

/// Whether a session matches the sidebar filter (lower case).
pub fn matches(session: &AgentSession, needle: &str) -> bool {
    if needle.is_empty() {
        return true;
    }
    let has = |text: &str| text.to_lowercase().contains(needle);
    session.id.starts_with(needle)
        || session.clients.iter().any(|(name, _)| has(name))
        || session.own.as_deref().is_some_and(has)
        || session.binaries.iter().any(|file| {
            file.id.starts_with(needle)
                || file.name.as_deref().is_some_and(has)
                || file.tab.as_ref().is_some_and(|(_, label)| has(label))
        })
}

/// Draw the sidebar. `aged` is how many seconds ago `sessions` was listed.
pub fn show(
    ui: &mut Ui,
    sessions: &[AgentSession],
    error: Option<&str>,
    refreshed_secs: Option<u64>,
    aged: u64,
) -> Vec<AgentsAction> {
    let mut actions = Vec::new();
    let agents: usize = sessions.iter().map(|s| s.agents).sum();
    widgets::pane_header_with(
        ui,
        "Agents",
        &summary(sessions.len(), agents),
        false,
        |ui| {
            if ui
                .add(widgets::small_action("Refresh"))
                .on_hover_text(match refreshed_secs {
                    Some(secs) => format!("Checked {}", ago(secs)),
                    None => "Look for sessions now".into(),
                })
                .clicked()
            {
                actions.push(AgentsAction::Refresh);
            }
        },
    );
    if let Some(missing) = status_bar::health(ui.ctx()).no_session {
        no_session_block(ui, &missing);
    }
    if let Some(error) = error {
        error_block(ui, error);
    }
    if sessions.is_empty() {
        widgets::empty_state(
            ui,
            "No local sessions. An agent's zword-mcp appears here while it runs.",
            None,
        );
        return actions;
    }
    let needle = filter(ui, sessions.len());
    let expanded_id = ui.scope_id().with("agents_own_expanded");
    let mut expanded = ui.data(|data| data.get_temp::<bool>(expanded_id).unwrap_or(false));
    egui::ScrollArea::vertical()
        .id_salt("agents_panel")
        .auto_shrink([false, false])
        .show(ui, |ui| {
            let listed = |group: Group| {
                sessions
                    .iter()
                    .filter(move |session| session.group() == group)
                    .filter(|session| matches(session, &needle))
            };
            let mut shown = 0;
            for session in listed(Group::Active).chain(listed(Group::Other)) {
                session_rows(ui, session, aged, &mut actions);
                widgets::rule(ui);
                shown += 1;
            }
            let own = listed(Group::OwnIdle).count();
            if own > 0 {
                // A filter shows the engines it matches without the fold.
                let open = expanded || !needle.is_empty();
                if needle.is_empty() {
                    own_engines_line(ui, own, &mut expanded);
                }
                if open {
                    for session in listed(Group::OwnIdle) {
                        own_engine_row(ui, session, aged, &mut actions);
                    }
                }
            } else if shown == 0 {
                ui.label(text::caption("No session matches the filter."));
            }
        });
    ui.data_mut(|data| data.insert_temp(expanded_id, expanded));
    actions
}

/// The filter field, once there are more than [`FILTER_AFTER`] sessions.
/// Returns its text in lower case.
fn filter(ui: &mut Ui, sessions: usize) -> String {
    if sessions <= FILTER_AFTER {
        return String::new();
    }
    let id = ui.scope_id().with("agents_filter");
    let mut filter = ui.data(|data| data.get_temp::<String>(id).unwrap_or_default());
    ui.add(
        egui::TextEdit::singleline(&mut filter)
            .hint_text("Filter sessions")
            .desired_width(f32::INFINITY),
    );
    let needle = filter.trim().to_lowercase();
    ui.data_mut(|data| data.insert_temp(id, filter));
    needle
}

/// A discovery error: a header, a muted detail, and the folder in mono
/// on its own line.
fn error_block(ui: &mut Ui, raw: &str) {
    let error = DiscoveryError::parse(raw);
    ui.add(
        Label::new(
            text::header(format!("{} {}", text::BAD_GLYPH, error.title)).color(palette().bad),
        )
        .truncate(),
    );
    if !error.detail.is_empty() {
        ui.add(Label::new(text::caption(&error.detail)).wrap());
    }
    if let Some(path) = &error.path {
        ui.add(Label::new(text::code_meta(path)).truncate())
            .on_hover_text(path);
    }
    widgets::rule(ui);
}

/// This window's engine runs without a local session, so no agent can
/// attach to it: why (the folder in mono on its own line when it is the
/// cause), Retry (a new engine for the tab, at the same place) and the
/// Log, where the engine's own words are.
fn no_session_block(ui: &mut Ui, missing: &NoSession) {
    let title = format!("{} {}", text::WARN_GLYPH, status_bar::no_session_title());
    ui.add(Label::new(text::header(&title).color(palette().warn)).truncate());
    ui.add(Label::new(text::caption(&missing.reason)).wrap());
    if let Some(folder) = &missing.folder {
        ui.add(Label::new(text::code_meta(folder)).truncate())
            .on_hover_text(folder);
    }
    ui.horizontal(|ui| {
        let retry = ui
            .add(widgets::small_action("Retry"))
            .on_hover_text("Start this tab's engine again, at the same place");
        widgets::focus_ring(ui, &retry);
        if retry.clicked() {
            status_bar::request(ui.ctx(), HealthAction::Restart);
        }
        let log = ui
            .add(widgets::small_action("Log"))
            .on_hover_text("Window > Log: the engine's output");
        widgets::focus_ring(ui, &log);
        if log.clicked() {
            status_bar::request(ui.ctx(), HealthAction::ShowLog);
        }
        ui.label(text::caption("Engine output: Window > Log").color(palette().text_muted));
    });
    widgets::rule(ui);
}

/// One ROW-high line: `right` is laid out first at the right edge, then
/// `left` gets the width that is left (so its text is cut before the
/// right part, never under it).
fn split_row(ui: &mut Ui, right: impl FnOnce(&mut Ui), left: impl FnOnce(&mut Ui)) {
    let width = ui.available_width();
    ui.allocate_ui_with_layout(
        vec2(width, tokens::ROW),
        Layout::right_to_left(Align::Center),
        |ui| {
            ui.set_min_size(vec2(width, tokens::ROW));
            right(ui);
            let rest = ui.available_width().max(0.0);
            ui.allocate_ui_with_layout(
                vec2(rest, tokens::ROW),
                Layout::left_to_right(Align::Center),
                |ui| {
                    ui.set_clip_rect(ui.max_rect().intersect(ui.clip_rect()));
                    left(ui);
                },
            );
        },
    );
}

fn session_rows(ui: &mut Ui, session: &AgentSession, aged: u64, actions: &mut Vec<AgentsAction>) {
    split_row(
        ui,
        |ui| {
            ui.label(text::caption(activity(session, aged)));
        },
        |ui| header(ui, session, actions),
    );
    split_row(
        ui,
        |ui| session_actions(ui, session, actions),
        |ui| {
            ui.add(Label::new(text::code_meta(session.short_id())).selectable(false))
                .on_hover_text(details(session));
            let viewers = viewer_line(session);
            let note = match (&session.own, session.attached_tab) {
                (Some(own), _) => format!("this window · {own}"),
                _ if !viewers.is_empty() => viewers,
                (None, Some(_)) => "attached".to_owned(),
                (None, None) if session.agents == 0 => "no agent".to_owned(),
                (None, None) => String::new(),
            };
            if !note.is_empty() {
                ui.add(Label::new(text::caption(note)).truncate());
            }
        },
    );
}

/// Who (agents in `text_strong`) and which files, at UI size, cut to fit.
fn header(ui: &mut Ui, session: &AgentSession, actions: &mut Vec<AgentsAction>) {
    let width = ui.available_width();
    let names = client_line(session);
    let color = if session.agents > 0 {
        palette().text_strong
    } else {
        palette().text
    };
    let files = &session.binaries;
    // Names take at most 60 % while files follow, the whole row otherwise.
    let names_max = if files.is_empty() {
        width
    } else {
        (width * 0.6).max(width - text_width(ui, files[0].shown().0))
    };
    ui.scope(|ui| {
        ui.set_max_width(names_max);
        ui.add(Label::new(text::ui(names).color(color)).truncate())
            .on_hover_text(details(session));
    });
    for (index, file) in files.iter().enumerate() {
        let left = files.len() - index;
        let room = ui.available_width();
        let more = if left > 1 {
            text_width(ui, &format!("+{}", left - 1)) + tokens::S3
        } else {
            0.0
        };
        // The first and the last file may be cut; one in between shows
        // whole or goes into "+N".
        let width = text_width(ui, file.shown().0);
        let shortest = if index == 0 || left == 1 {
            width.min(tokens::S6 * 2.0)
        } else {
            width
        };
        let separator = text_width(ui, "·") + 2.0 * ui.spacing().item_spacing.x;
        if room < separator + shortest + more {
            more_files(ui, &files[index..]);
            break;
        }
        ui.label(text::caption("·"));
        let room = ui.available_width() - more;
        ui.scope(|ui| {
            ui.set_max_width(room);
            file_link(ui, session, file, actions);
        });
    }
}

/// "+2", with the files it stands for on hover.
fn more_files(ui: &mut Ui, files: &[SessionFile]) {
    let names: Vec<&str> = files.iter().map(|file| file.shown().0).collect();
    ui.label(text::caption(format!("+{}", files.len())))
        .on_hover_text(names.join("\n"));
}

fn text_width(ui: &Ui, text: &str) -> f32 {
    ui.painter()
        .layout_no_wrap(text.to_owned(), fonts::ui(), palette().text)
        .size()
        .x
}

/// A file: shows its tab, or opens it in a tab that follows the session.
/// A short hash (CODE_META) when nothing in this window names it.
fn file_link(
    ui: &mut Ui,
    session: &AgentSession,
    file: &SessionFile,
    actions: &mut Vec<AgentsAction>,
) {
    let (shown, named) = file.shown();
    let action = match &file.tab {
        Some((index, _)) => Some(AgentsAction::Activate(*index)),
        None if session.own.is_none() => Some(AgentsAction::Open {
            session: session.id.clone(),
            binary: file.id.clone(),
        }),
        None => None,
    };
    let color = if action.is_some() {
        ui.visuals().hyperlink_color
    } else {
        palette().text_muted
    };
    let label = if named {
        text::ui(shown).color(color)
    } else {
        text::code_meta(shown).color(color)
    };
    let hint = match &file.tab {
        Some((_, tab)) => format!("Show its tab ({tab})\n{}", file.id),
        None if action.is_some() => format!(
            "Not open in this window. Open it in a tab that follows the session.\n{}",
            file.id
        ),
        None => file.id.clone(),
    };
    let sense = if action.is_some() {
        Sense::click()
    } else {
        Sense::hover()
    };
    let response = ui
        .add(Label::new(label).truncate().sense(sense).selectable(false))
        .on_hover_text(hint);
    if let Some(action) = action {
        let response = response.on_hover_cursor(CursorIcon::PointingHand);
        if response.clicked() {
            actions.push(action);
        }
    }
}

fn session_actions(ui: &mut Ui, session: &AgentSession, actions: &mut Vec<AgentsAction>) {
    match session.attached_tab {
        Some(tab) => {
            if ui
                .add(widgets::small_action("Detach"))
                .on_hover_text("Close the tab that follows this session")
                .clicked()
            {
                actions.push(AgentsAction::Detach(tab));
            }
            if ui
                .add(widgets::small_action("Show"))
                .on_hover_text("Show the tab that follows this session")
                .clicked()
            {
                actions.push(AgentsAction::Activate(tab));
            }
        }
        None if session.own.is_none() => {
            if ui
                .add(widgets::small_action("Attach"))
                .on_hover_text("Open a tab that follows this session")
                .clicked()
            {
                actions.push(AgentsAction::Attach(session.id.clone()));
            }
        }
        None => {
            if let Some(tab) = session.own_tab
                && ui
                    .add(widgets::small_action("Show"))
                    .on_hover_text("Show the tab this engine serves")
                    .clicked()
            {
                actions.push(AgentsAction::Activate(tab));
            }
        }
    }
}

/// "35 tab engines · Show": this window's idle engines, folded.
fn own_engines_line(ui: &mut Ui, count: usize, expanded: &mut bool) {
    split_row(
        ui,
        |_| {},
        |ui| {
            ui.label(text::caption(text::counted(
                count,
                "tab engine",
                "tab engines",
            )))
            .on_hover_text("This window's own engines, one per open tab, with no agent connected");
            ui.label(text::caption("·"));
            let label = if *expanded { "Hide" } else { "Show" };
            if ui.add(widgets::small_action(label)).clicked() {
                *expanded = !*expanded;
            }
        },
    );
}

/// One of this window's idle engines: its tab, then its session ID.
fn own_engine_row(ui: &mut Ui, session: &AgentSession, aged: u64, actions: &mut Vec<AgentsAction>) {
    split_row(
        ui,
        |ui| {
            ui.add(Label::new(text::code_meta(session.short_id())).selectable(false))
                .on_hover_text(details(session));
        },
        |ui| {
            let name = session.own.as_deref().unwrap_or_default();
            let response = ui
                .add(
                    Label::new(text::ui(name).color(palette().text))
                        .truncate()
                        .sense(Sense::click())
                        .selectable(false),
                )
                .on_hover_text(format!("Show its tab\n{}", activity(session, aged)))
                .on_hover_cursor(CursorIcon::PointingHand);
            if response.clicked()
                && let Some(tab) = session.own_tab
            {
                actions.push(AgentsAction::Activate(tab));
            }
        },
    );
}

/// The hover text of a session: every client, the full ID and process.
fn details(session: &AgentSession) -> String {
    let mut lines: Vec<String> = distinct_clients(&session.clients)
        .into_iter()
        .map(|(name, role, count)| {
            let name = if name.is_empty() { "unnamed" } else { name };
            if count > 1 {
                format!("{name} ({role}) ×{count}")
            } else {
                format!("{name} ({role})")
            }
        })
        .collect();
    lines.push(format!("Session {}", session.id));
    lines.push(format!("Process {}", session.pid));
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn session(id: char, clients: &[(&str, &'static str)]) -> AgentSession {
        AgentSession {
            id: id.to_string().repeat(24),
            pid: 42,
            clients: clients
                .iter()
                .map(|(name, role)| ((*name).to_owned(), *role))
                .collect(),
            agents: clients.iter().filter(|(_, role)| *role == "Agent").count(),
            ..Default::default()
        }
    }

    #[test]
    fn ages_read_naturally() {
        assert_eq!(ago(0), "just now");
        assert_eq!(ago(42), "42s ago");
        assert_eq!(ago(125), "2m ago");
        assert_eq!(ago(7300), "2h ago");
        assert_eq!(ago(200_000), "2d ago");
    }

    #[test]
    fn header_counts_read_as_words() {
        assert_eq!(summary(1, 0), "1 session · 0 agents");
        assert_eq!(summary(2, 1), "2 sessions · 1 agent");
        assert_eq!(summary(0, 0), "0 sessions · 0 agents");
        assert_eq!(summary(3, 2), "3 sessions · 2 agents");
    }

    #[test]
    fn relative_times_are_formatted_when_drawn() {
        let mut listed = session('a', &[("alpine", "Agent")]);
        listed.started_secs_ago = Some(50);
        assert_eq!(activity(&listed, 0), "started 50s ago");
        // The same cached entry, drawn 20 seconds later.
        assert_eq!(activity(&listed, 20), "started 1m ago");
        listed.idle_secs = Some(3);
        assert_eq!(activity(&listed, 0), "changed just now");
        assert_eq!(activity(&listed, 10), "changed 13s ago");
    }

    /// Agents and followed sessions first, most recent first; then other
    /// sessions; this window's idle engines last, by tab name.
    #[test]
    fn sessions_are_partitioned_and_ordered() {
        let mut own_zip = session('1', &[("zword-gui", "GUI")]);
        own_zip.own = Some("zip".into());
        own_zip.started_secs_ago = Some(1);
        let mut own_cat = session('2', &[("zword-gui", "GUI")]);
        own_cat.own = Some("cat".into());
        own_cat.started_secs_ago = Some(2);
        let mut old_agent = session('3', &[("birch", "Agent")]);
        old_agent.started_secs_ago = Some(900);
        let mut busy_agent = session('4', &[("alpine", "Agent")]);
        busy_agent.started_secs_ago = Some(3000);
        busy_agent.idle_secs = Some(5);
        let mut other = session('5', &[("zword-gui", "GUI")]);
        other.started_secs_ago = Some(0);
        let mut attached = session('6', &[]);
        attached.attached_tab = Some(3);
        attached.started_secs_ago = Some(60);
        // This window's engine with an agent connected is an agent session.
        let mut own_with_agent = session('7', &[("zword-gui", "GUI"), ("alpine", "Agent")]);
        own_with_agent.own = Some("ls".into());
        own_with_agent.started_secs_ago = Some(400);
        let mut sessions = vec![
            own_zip,
            other,
            own_cat,
            old_agent,
            attached,
            busy_agent,
            own_with_agent,
        ];
        arrange(&mut sessions);
        let order: Vec<char> = sessions
            .iter()
            .map(|s| s.id.chars().next().unwrap())
            .collect();
        assert_eq!(order, ['4', '6', '7', '3', '5', '2', '1']);
        let groups: Vec<Group> = sessions.iter().map(AgentSession::group).collect();
        assert_eq!(
            groups,
            [
                Group::Active,
                Group::Active,
                Group::Active,
                Group::Active,
                Group::Other,
                Group::OwnIdle,
                Group::OwnIdle
            ]
        );
    }

    #[test]
    fn clients_are_listed_once_with_a_count() {
        let listed = session(
            'a',
            &[
                ("zword-gui", "GUI"),
                ("alpine-edit", "Agent"),
                ("alpine-edit", "Agent"),
                ("birch", "Agent"),
            ],
        );
        assert_eq!(client_line(&listed), "alpine-edit ×2, birch");
        assert_eq!(viewer_line(&listed), "zword-gui");
        assert_eq!(
            distinct_clients(&listed.clients),
            [
                ("alpine-edit", "Agent", 2),
                ("birch", "Agent", 1),
                ("zword-gui", "GUI", 1)
            ]
        );
        let gui = session('b', &[("zword-gui", "GUI"), ("zword-gui", "GUI")]);
        assert_eq!(client_line(&gui), "zword-gui ×2");
        assert_eq!(viewer_line(&gui), "");
        assert_eq!(
            client_line(&session('c', &[("", "Agent")])),
            "Unnamed agent"
        );
        assert_eq!(client_line(&session('d', &[])), "No clients");
        assert!(details(&listed).contains("alpine-edit (Agent) ×2"));
    }

    #[test]
    fn files_show_a_name_a_tab_or_a_short_hash() {
        let named = SessionFile {
            id: "a".repeat(64),
            tab: Some((1, "ls (session)".into())),
            name: Some("ls".into()),
        };
        assert_eq!(named.shown(), ("ls", true));
        let tab_only = SessionFile {
            name: None,
            ..named.clone()
        };
        assert_eq!(tab_only.shown(), ("ls (session)", true));
        let unknown = SessionFile {
            id: "b".repeat(64),
            ..Default::default()
        };
        assert_eq!(unknown.shown(), ("bbbbbbbb", false));
    }

    #[test]
    fn the_filter_matches_names_files_and_ids() {
        let mut listed = session('a', &[("Alpine Edit", "Agent")]);
        listed.binaries.push(SessionFile {
            id: "c".repeat(64),
            name: Some("curl".into()),
            ..Default::default()
        });
        assert!(matches(&listed, ""));
        assert!(matches(&listed, "alpine"));
        assert!(matches(&listed, "cur"));
        assert!(matches(&listed, "aaaa"));
        assert!(matches(&listed, "cccc"));
        assert!(!matches(&listed, "zip"));
    }

    fn many_sessions() -> Vec<AgentSession> {
        let mut sessions: Vec<AgentSession> = (0..12)
            .map(|index| {
                let mut own = session('e', &[("zword-gui", "GUI")]);
                own.id = format!("{index:024x}");
                own.own = Some(format!("file-{index}"));
                own.own_tab = Some(index);
                own
            })
            .collect();
        let mut agent = session('a', &[("alpine-edit", "Agent"), ("alpine-edit", "Agent")]);
        agent.binaries.push(SessionFile {
            id: "f".repeat(64),
            tab: Some((3, "ls".into())),
            name: Some("ls".into()),
        });
        agent.idle_secs = Some(12);
        sessions.push(agent);
        arrange(&mut sessions);
        sessions
    }

    fn draw(ctx: &egui::Context, sessions: &[AgentSession], error: Option<&str>) -> Vec<String> {
        let mut texts = Vec::new();
        let mut out = ctx.run_ui(Default::default(), |ui| {
            show(ui, sessions, error, Some(3), 0);
        });
        out.textures_delta.clear();
        for shape in out.shapes {
            if let egui::Shape::Text(text) = shape.shape {
                texts.push(text.galley.text().to_owned());
            }
        }
        texts
    }

    #[test]
    fn a_window_without_a_session_says_why_with_retry() {
        let ctx = egui::Context::default();
        let missing = NoSession {
            reason: "The session folder is reached through a symbolic link.".into(),
            folder: Some("/tmp/zst/sessions".into()),
        };
        let mut texts = Vec::new();
        let mut out = ctx.run_ui(Default::default(), |ui| {
            status_bar::publish_health(
                ui.ctx(),
                status_bar::EngineHealth {
                    stopped: None,
                    overdue: false,
                    no_session: Some(missing.clone()),
                },
            );
            show(ui, &[], None, None, 0);
        });
        out.textures_delta.clear();
        for shape in out.shapes {
            if let egui::Shape::Text(text) = shape.shape {
                texts.push(text.galley.text().to_owned());
            }
        }
        let title = format!("{} This window has no agent session", text::WARN_GLYPH);
        for expected in [
            title.as_str(),
            missing.reason.as_str(),
            "/tmp/zst/sessions",
            "Retry",
            "Log",
        ] {
            assert!(texts.iter().any(|t| t == expected), "{expected}: {texts:?}");
        }
        // Without it, no block.
        assert!(!draw(&ctx, &[], None).contains(&title));
    }

    #[test]
    fn own_idle_engines_fold_into_one_line() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let sessions = many_sessions();
        let texts = draw(&ctx, &sessions, None);
        assert!(texts.iter().any(|t| t == "alpine-edit ×2"), "{texts:?}");
        assert!(texts.iter().any(|t| t == "12 tab engines"), "{texts:?}");
        assert!(!texts.iter().any(|t| t == "file-3"), "{texts:?}");
        // More than eight sessions: a filter field.
        assert!(texts.iter().any(|t| t == "Filter sessions"), "{texts:?}");
    }

    #[test]
    fn the_header_is_cut_before_the_activity() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut long = session(
            'a',
            &[("an agent with a very long client name indeed", "Agent")],
        );
        long.idle_secs = Some(30);
        long.binaries.push(SessionFile {
            id: "f".repeat(64),
            tab: Some((0, "a-file-with-a-long-name".into())),
            name: Some("a-file-with-a-long-name".into()),
        });
        let mut header_right = None;
        let mut activity_left = None;
        let mut out = ctx.run_ui(Default::default(), |ui| {
            ui.set_max_width(220.0);
            show(ui, std::slice::from_ref(&long), None, None, 0);
        });
        out.textures_delta.clear();
        for shape in out.shapes {
            if let egui::Shape::Text(text) = shape.shape {
                let rect = text.visual_bounding_rect();
                if text.galley.text().starts_with("an agent") {
                    header_right = Some(rect.right());
                }
                if text.galley.text() == "changed 30s ago" {
                    activity_left = Some(rect.left());
                }
            }
        }
        let (header_right, activity_left) = (header_right.unwrap(), activity_left.unwrap());
        assert!(
            header_right <= activity_left,
            "{header_right} > {activity_left}"
        );
    }

    #[test]
    fn draws_sessions_and_errors_without_actions() {
        let ctx = egui::Context::default();
        let sessions = vec![
            AgentSession {
                id: "0123456789abcdef01234567".into(),
                pid: 42,
                clients: vec![("Alpine Edit".into(), "Agent"), ("Zword".into(), "GUI")],
                agents: 1,
                binaries: vec![
                    SessionFile {
                        id: "a".repeat(64),
                        tab: Some((3, "ls".into())),
                        name: Some("ls".into()),
                    },
                    SessionFile {
                        id: "b".repeat(64),
                        ..Default::default()
                    },
                ],
                idle_secs: Some(12),
                started_secs_ago: Some(600),
                own: None,
                own_tab: None,
                attached_tab: Some(3),
            },
            AgentSession {
                id: "fedcba9876543210fedcba98".into(),
                own: Some("zip".into()),
                ..Default::default()
            },
        ];
        let error = DiscoveryError {
            title: "Session folder path is too long".into(),
            detail: "Set ZWORD_STATE_DIR to a shorter folder.".into(),
            path: Some("/private/tmp/zword/sessions".into()),
        }
        .to_string();
        let texts = draw(&ctx, &sessions, Some(&error));
        assert!(
            texts.contains(&"/private/tmp/zword/sessions".to_owned()),
            "{texts:?}"
        );
        assert!(
            texts
                .iter()
                .any(|t| t.ends_with("Session folder path is too long")),
            "{texts:?}"
        );
        let mut actions = Vec::new();
        let mut out = ctx.run_ui(Default::default(), |ui| {
            actions = show(ui, &sessions, Some("registry unreadable"), Some(3), 5);
        });
        out.textures_delta.clear();
        assert!(actions.is_empty());
    }
}
