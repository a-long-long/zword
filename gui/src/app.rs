// theme-lint: 0
//! The eframe application: the menus, the open tabs and the panes of the
//! active tab. Each [`Tab`] owns one document (its own worker and
//! `zword-mcp`); the app owns what they share: settings, the per-file
//! workspace shelf, session discovery, the window and the saved tab set.
//!
//! Submodules: `frame` (the eframe entry points and window chrome),
//! `commands` (menu and keyboard commands), `dialogs`, `lifecycle` (launch,
//! restore, per-frame polling, save and exit), `tabs` (the tab set) and
//! `agents` (sessions and the Agents sidebar).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

use egui::{RichText, Ui};
use serde::{Deserialize, Serialize};

use crate::mcp::locate;
use crate::mcp::session::SessionRole;
use crate::mcp::session::{SessionEntry, valid_session_id};
use crate::menu::{self, Command, MenuState};
use crate::model::{AppState, Settings};
use crate::session_view::Navigation;
use crate::shortcuts;
use crate::tab::{Tab, WindowBounds, Workspace};
use crate::tabset::{self, Groups, TabMeta, Tabbed};
use crate::theme;
use crate::views::agents_panel::{self, AgentSession, AgentsAction, SessionFile};
use crate::views::files_sidebar::{self, Arrange, FileGroup, FileRow, FilesAction, FilesState};
use crate::views::tab_strip::{self, StripAction, StripGroup, StripState, StripTab};
use crate::views::{settings, status_bar, style};
use crate::worker::{Event, ServerSettings, Worker};

mod agents;
mod commands;
mod dialogs;
mod firmware;
mod frame;
mod interop;
mod lifecycle;
mod tabs;
mod windows;

pub(crate) use agents::session_label;

pub use crate::tab::parse_hex_address;
pub use crate::views::inspection::DetailPanel;

/// Options from the command line.
#[derive(Debug, Default, Clone)]
pub struct LaunchOptions {
    pub file: Option<PathBuf>,
    /// More files from the command line, opened in tabs before `file`.
    pub more_files: Vec<PathBuf>,
    pub attach: Option<String>,
    /// Runtime override for the server executable.
    pub server: Option<PathBuf>,
    /// Runtime override for the server's store directory.
    pub store: Option<PathBuf>,
    /// Select this function address after the list loads (`--select`).
    pub select: Option<u64>,
    /// Select this pseudocode line once decompiled (`--line`, 1-based).
    pub line: Option<usize>,
    /// Save a PNG of the window once everything loaded, then exit.
    pub screenshot: Option<PathBuf>,
    /// Initial function filter (`--filter`).
    pub filter: Option<String>,
    /// The inspector pane opened at launch (`--panel`).
    pub panel: DetailPanel,
    /// Select callees on the references pane.
    pub show_callees: bool,
    /// Open the annotations editor for the initial selection.
    pub show_annotations: bool,
    pub string_query: Option<String>,
}

/// The single workspace of the one-document app (still written, so an
/// older build restores the active tab).
const WORKSPACE_KEY: &str = "zword_workspace_v1";
/// One workspace per file digest, for any binary opened again.
const SHELF_KEY: &str = "zword_workspaces_v1";
/// The open tabs, their order, groups and colours.
const TABS_KEY: &str = "zword_tabs_v1";
const LAYOUT_KEY: &str = "zword_layout_v1";

/// Which side panels are shown, kept across launches.
#[derive(Clone, Debug, Default, PartialEq, Deserialize, Serialize)]
#[serde(default)]
struct Layout {
    files: bool,
    arrange: Arrange,
    agents: bool,
}

/// Defaults of the Settings that bound loaded tabs (see `app/tabs.rs`).
pub use crate::model::{LIVE_TABS, RELEASE_AFTER};

#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default)]
struct SavedTab {
    path: PathBuf,
    workspace: Option<Workspace>,
    meta: TabMeta,
    /// An attached agent session's ID (then `path` is empty): the tab
    /// attaches again when first shown.
    session: Option<String>,
    /// The session tab's title when saved, shown until it attaches.
    label: Option<String>,
    /// The file opens as this view of a raw firmware image.
    firmware: Option<crate::mcp::firmware::Choice>,
}

#[derive(Default, Deserialize, Serialize)]
#[serde(default)]
struct SavedTabs {
    tabs: Vec<SavedTab>,
    groups: Groups,
    active: usize,
    window: Option<WindowBounds>,
}

pub struct ZwordApp {
    ctx: egui::Context,
    settings: Settings,
    tabs: Vec<Tab>,
    active: usize,
    shelf: crate::shelf::Shelf<Workspace>,
    /// Session discovery runs on its own worker (no server).
    discovery: Worker,
    discovery_events: Receiver<Event>,
    sessions: Vec<SessionEntry>,
    /// A session list has arrived at least once.
    sessions_listed: bool,
    discovery_error: Option<String>,
    discovered_at: Option<Instant>,
    /// Log and errors while no tab is open.
    home: AppState,
    show_settings: bool,
    show_log: bool,
    show_shortcuts: bool,
    show_about: bool,
    show_help: bool,
    zoom: f32,
    window: Option<WindowBounds>,
    options: LaunchOptions,
    home_capture_requested: bool,
    #[cfg(feature = "qa")]
    qa: Option<crate::qa_script::QaScript>,
    #[cfg(target_os = "macos")]
    native_menu: Option<crate::menu_native::NativeMenu>,
    /// Edit-menu actions turned into input for the next frame.
    injected: Vec<egui::Event>,
    /// Menu commands from a QA script.
    #[cfg(feature = "qa")]
    scripted: Vec<Command>,
    strip: StripState,
    /// Per session: a signature of its clients and files, and when it
    /// last changed.
    session_changes: HashMap<String, (u64, Option<Instant>)>,
    /// The session list changed since tabs' agent counts were taken.
    agent_counts_stale: bool,
    /// "An agent opened X in a background tab".
    notice: Option<Notice>,
    layout: Layout,
    files: FilesState,
    groups: Groups,
    /// Recently closed tabs, newest last.
    closed: Vec<SavedTab>,
    /// The Open Firmware Image dialog, while it is open.
    firmware: Option<firmware::FirmwareDialog>,
}

/// A short notice at the bottom right, with a button to show a tab.
struct Notice {
    text: String,
    /// The tab, by the binary it was opened for.
    binary: String,
    at: Instant,
}

const NOTICE_SECS: u64 = 12;

/// Reopen Closed Tab remembers this many.
const CLOSED_LIMIT: usize = 25;

/// The start screen's column width.
const START_WIDTH: f32 = 560.0;

/// How long closing the window waits for stopped servers to be reaped.
const EXIT_WAIT: Duration = Duration::from_millis(1500);

impl Tabbed for Tab {
    fn meta(&self) -> &TabMeta {
        &self.meta
    }
    fn meta_mut(&mut self) -> &mut TabMeta {
        &mut self.meta
    }
}

impl ZwordApp {
    pub fn new(cc: &eframe::CreationContext<'_>, options: LaunchOptions) -> Self {
        let settings: Settings = cc
            .storage
            .and_then(|s| eframe::get_value(s, eframe::APP_KEY))
            .unwrap_or_default();
        crate::i18n::set_language(settings.language);
        theme::set_choice(settings.theme);
        style::install(&cc.egui_ctx);
        crate::file_dialog::set_parent(cc);
        let mut app = Self::with_context(&cc.egui_ctx, settings, options.clone());
        #[cfg(target_os = "macos")]
        {
            app.native_menu = Some(crate::menu_native::NativeMenu::new(&cc.egui_ctx));
        }
        #[cfg(feature = "qa")]
        match crate::qa_script::QaScript::from_env() {
            Some(Ok(script)) => app.qa = Some(script),
            Some(Err(error)) => app.error(format!("QA script: {error}")),
            None => {}
        }
        #[cfg(not(feature = "qa"))]
        if std::env::var_os("ZWORD_GUI_QA_SCRIPT").is_some() {
            app.error("ZWORD_GUI_QA_SCRIPT is ignored: this build has no QA hook (feature qa).");
        }
        app.start(cc, options);
        app
    }

    /// The app without a window (tests use it directly).
    fn with_context(ctx: &egui::Context, settings: Settings, options: LaunchOptions) -> Self {
        // Zoom is a View menu command, so egui's own zoom keys would apply
        // it twice.
        ctx.options_mut(|options| options.zoom_with_keyboard = false);
        let repaint = ctx.clone();
        let (discovery, discovery_events) = Worker::new(move || repaint.request_repaint());
        ZwordApp {
            ctx: ctx.clone(),
            settings,
            tabs: Vec::new(),
            active: 0,
            shelf: Default::default(),
            discovery,
            discovery_events,
            sessions: Vec::new(),
            sessions_listed: false,
            discovery_error: None,
            discovered_at: None,
            home: AppState::default(),
            show_settings: false,
            show_log: false,
            show_shortcuts: false,
            show_about: false,
            show_help: false,
            zoom: ctx.zoom_factor(),
            window: None,
            options,
            home_capture_requested: false,
            #[cfg(feature = "qa")]
            qa: None,
            #[cfg(target_os = "macos")]
            native_menu: None,
            injected: Vec::new(),
            #[cfg(feature = "qa")]
            scripted: Vec::new(),
            strip: StripState::default(),
            session_changes: HashMap::new(),
            agent_counts_stale: true,
            notice: None,
            layout: Layout::default(),
            files: FilesState::default(),
            groups: Groups::default(),
            closed: Vec::new(),
            firmware: None,
        }
    }

    fn error(&mut self, message: impl Into<String>) {
        let message = message.into();
        match self.tabs.get_mut(self.active) {
            Some(tab) => tab.state.activity.error(message),
            None => self.home.activity.error(message),
        }
    }

    fn server_settings(&self) -> Result<ServerSettings, String> {
        let s = &self.settings;
        let saved_server = s.server_path.trim();
        let configured = self
            .options
            .server
            .as_deref()
            .or_else(|| (!saved_server.is_empty()).then(|| Path::new(saved_server)));
        let found = locate::find_server(configured).ok_or_else(|| match configured {
            Some(p) if self.options.server.is_some() => {
                format!("zword-mcp not found at {} (from --server)", p.display())
            }
            Some(p) => format!("zword-mcp not found at {}; fix it in Settings", p.display()),
            None => format!(
                "{} was not found beside zword-gui or on PATH. Choose the engine in Settings.",
                locate::executable_name()
            ),
        })?;
        let store = self
            .options
            .store
            .clone()
            .unwrap_or_else(|| PathBuf::from(s.store.trim()));
        if store.as_os_str().is_empty() {
            return Err("No store directory is available. Choose one in Settings.".into());
        }
        Ok(ServerSettings {
            executable: found.path().to_path_buf(),
            store,
            jobs: (s.jobs > 0).then_some(s.jobs),
            debug: s.debug_server_args(),
        })
    }
}

fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path)
        .map(|p| crate::tab::strip_verbatim(&p))
        .unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn app() -> ZwordApp {
        ZwordApp::with_context(
            &egui::Context::default(),
            Settings::default(),
            LaunchOptions {
                // No server: opening a file fails before anything starts.
                server: Some(PathBuf::from("/nonexistent/zword-mcp")),
                ..Default::default()
            },
        )
    }

    /// A tab that looks loaded, without a server.
    fn loaded(app: &ZwordApp, path: &str, id: char) -> Tab {
        let mut tab = Tab::new(&app.ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from(path), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some(id.to_string().repeat(64));
        binary.source_digest = Some([id as u8; 32]);
        tab
    }

    #[test]
    fn no_implicit_store_in_the_current_directory() {
        let mut app = app();
        app.options.server = Some(std::env::current_exe().unwrap());
        app.settings.store.clear();
        assert!(
            matches!(app.server_settings(), Err(message) if message.contains("store directory"))
        );
    }

    #[test]
    fn chosen_inputs_resolve_before_no_follow_checks() {
        let dir = tempfile::tempdir().unwrap();
        let original = dir.path().join("source");
        std::fs::write(&original, b"chosen").unwrap();
        let link = dir.path().join("link");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&original, &link).unwrap();
        #[cfg(windows)]
        if let Err(err) = std::os::windows::fs::symlink_file(&original, &link) {
            // Standard accounts without Developer Mode lack SeCreateSymbolicLinkPrivilege.
            assert_eq!(err.raw_os_error(), Some(1314));
            let target = canonical(&dir.path().join(".").join("source"));
            assert_eq!(
                crate::import_stage::read_input(&target, 6).unwrap(),
                b"chosen"
            );
            assert!(crate::import_stage::read_input(&canonical(dir.path()), 6).is_err());
            return;
        }
        let target = canonical(&link);
        assert_eq!(target, canonical(&original));
        assert!(crate::import_stage::read_input(&link, 6).is_err());
        assert_eq!(
            crate::import_stage::read_input(&target, 6).unwrap(),
            b"chosen"
        );
        std::fs::remove_file(&original).unwrap();
        assert!(crate::import_stage::read_input(&canonical(&link), 6).is_err());
    }

    #[test]
    fn saved_tabs_round_trip_and_read_old_saves() {
        let saved = SavedTabs {
            tabs: vec![
                SavedTab {
                    path: "/a".into(),
                    workspace: None,
                    meta: TabMeta {
                        pinned: true,
                        color: Some(crate::tabset::TagColor::Teal),
                        group: Some(3),
                        ..Default::default()
                    },
                    ..Default::default()
                },
                SavedTab {
                    path: "/b".into(),
                    ..Default::default()
                },
            ],
            groups: Groups::default(),
            active: 1,
            window: None,
        };
        let text = serde_json::to_string(&saved).unwrap();
        let back: SavedTabs = serde_json::from_str(&text).unwrap();
        assert_eq!(back.tabs.len(), 2);
        assert_eq!(back.active, 1);
        assert_eq!(back.tabs[0].meta, saved.tabs[0].meta);
        // Fields added later default.
        let old: SavedTabs = serde_json::from_str(r#"{"tabs":[{"path":"/c"}]}"#).unwrap();
        assert_eq!(old.tabs[0].meta, TabMeta::default());
    }

    #[test]
    fn restore_opens_only_the_active_tab() {
        let mut app = app();
        app.restore(SavedTabs {
            tabs: (0..30)
                .map(|i| SavedTab {
                    path: format!("/nonexistent/file{i}").into(),
                    ..Default::default()
                })
                .collect(),
            active: 7,
            window: None,
            groups: Groups::default(),
        });
        assert_eq!(app.tabs.len(), 30);
        assert_eq!(app.active, 7);
        // The active one tried to open (its file is missing) ...
        assert!(app.tabs[7].dormant.is_none());
        assert!(app.tabs[7].state.binary.as_ref().unwrap().error.is_some());
        // ... the others wait until shown.
        assert_eq!(
            app.tabs.iter().filter(|tab| tab.dormant.is_some()).count(),
            29
        );
        assert_eq!(app.tabs[3].label(), "file3");
        app.run_command(&app.ctx.clone(), Command::TabNumber(9));
        assert_eq!(app.active, 29);
        assert!(app.tabs[29].dormant.is_none());
    }

    #[test]
    fn session_tabs_come_back_in_order_and_attach_when_shown() {
        use crate::tabset::TagColor;
        let session = "0123456789abcdef01234567".to_owned();
        assert!(valid_session_id(&session));
        let mut app = app();
        // A file, an attached session and a missing file, in one group.
        app.groups.list.push(crate::tabset::Group {
            id: 4,
            name: "triage".into(),
            color: TagColor::Teal,
            collapsed: false,
        });
        let grouped = TabMeta {
            group: Some(4),
            color: Some(TagColor::Teal),
            ..Default::default()
        };
        let mut file = Tab::dormant(&app.ctx, "/nonexistent/a".into(), None);
        file.meta = grouped.clone();
        let mut attached = Tab::new(&app.ctx, LaunchOptions::default());
        attached.session.attached = true;
        attached.session.id = Some(session.clone());
        attached.meta = grouped.clone();
        let mut gone = Tab::dormant(&app.ctx, "/nonexistent/b".into(), None);
        gone.meta = grouped.clone();
        app.tabs = vec![file, attached, gone];
        app.active = 1;
        let saved = app.saved_tabs();
        assert_eq!(saved.tabs.len(), 3);
        assert_eq!(saved.active, 1);
        assert_eq!(saved.tabs[1].session.as_deref(), Some(session.as_str()));
        let text = serde_json::to_string(&saved).unwrap();
        let saved: SavedTabs = serde_json::from_str(&text).unwrap();
        // Restored without opening: the session tab waits under its title.
        let mut again = self::app();
        again.restore_dormant(saved);
        assert_eq!(again.tabs.len(), 3);
        assert_eq!(again.active, 1);
        assert_eq!(again.groups.list.len(), 1);
        assert!(again.tabs.iter().all(|tab| tab.meta.group == Some(4)));
        assert!(again.tabs[0].dormant.is_some() && again.tabs[2].dormant.is_some());
        let waiting = again.tabs[1].waiting_session.as_ref().expect("waiting");
        assert_eq!(waiting.id, session);
        assert!(!again.tabs[1].session.attached);
        assert!(matches!(
            tabs::tab_state(&again.tabs[1]),
            crate::views::tab_strip::TabState::Dormant
        ));
        // Saved again before it attached: still the session.
        let resaved = again.saved_tabs();
        assert_eq!(resaved.tabs[1].session.as_deref(), Some(session.as_str()));
        // Shown: it attaches (the worker tries the session) ...
        again.activate(1);
        assert!(again.tabs[1].waiting_session.is_none());
        assert!(again.tabs[1].session.attached);
        assert_eq!(again.tabs[1].session.id.as_deref(), Some(session.as_str()));
        // ... and a missing file says so when shown.
        again.activate(2);
        let error = again.tabs[2].state.binary.as_ref().unwrap().error.clone();
        assert!(
            error
                .as_deref()
                .is_some_and(|e| e.starts_with("File not found: ")),
            "{error:?}"
        );
        // An invalid session ID is not restored.
        let mut bad = self::app();
        bad.restore_dormant(SavedTabs {
            tabs: vec![SavedTab {
                session: Some("../x".into()),
                ..Default::default()
            }],
            ..Default::default()
        });
        assert!(bad.tabs.is_empty());
    }

    #[test]
    fn opening_a_file_keeps_the_saved_tabs() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("new.bin");
        std::fs::write(&file, b"data").unwrap();
        let saved = || SavedTabs {
            tabs: ["/nonexistent/a", "/nonexistent/b"]
                .iter()
                .map(|path| SavedTab {
                    path: PathBuf::from(path),
                    ..Default::default()
                })
                .collect(),
            active: 1,
            window: None,
            groups: Groups::default(),
        };
        let other = dir.path().join("other.bin");
        std::fs::write(&other, b"more").unwrap();
        let mut app = app();
        // No server in tests: `file` cannot start, `more_files` wait.
        let options = LaunchOptions {
            file: Some(file.clone()),
            more_files: vec![other],
            ..app.options.clone()
        };
        app.launch(Some(saved()), &options);
        let labels: Vec<String> = app.tabs.iter().map(Tab::label).collect();
        assert_eq!(labels, ["a", "b", "other.bin"]);
        assert_eq!(app.active, 2);
        // The saved tabs wait until shown; none was opened.
        assert!(app.tabs[0].dormant.is_some() && app.tabs[1].dormant.is_some());
        assert_eq!(app.saved_tabs().tabs.len(), 3);
        // Attaching restores nothing (and saves nothing).
        let mut attached = self::app();
        let options = LaunchOptions {
            attach: Some("1".repeat(24)),
            ..attached.options.clone()
        };
        attached.launch(None, &options);
        assert_eq!(attached.tabs.len(), 1);
        assert!(attached.tabs[0].session.attached);
    }

    #[test]
    fn a_missing_engine_reads_as_a_failed_server() {
        let mut app = app();
        let file = tempfile::NamedTempFile::new().unwrap();
        app.open(file.path().to_path_buf());
        assert!(app.tabs.is_empty());
        assert!(matches!(
            app.home.server,
            crate::model::ServerState::Failed { .. }
        ));
        assert!(app.home.activity.last_error.is_some());
    }

    #[test]
    fn same_file_focuses_its_tab() {
        let mut app = app();
        let file = tempfile::NamedTempFile::new().unwrap();
        let path = canonical(file.path());
        app.tabs.push(Tab::dormant(&app.ctx, path.clone(), None));
        app.tabs
            .push(Tab::dormant(&app.ctx, "/nonexistent/other".into(), None));
        app.active = 1;
        app.open(file.path().to_path_buf());
        assert_eq!(app.tabs.len(), 2);
        assert_eq!(app.active, 0);
    }

    #[test]
    fn tab_commands_switch_and_close() {
        let mut app = app();
        let ctx = app.ctx.clone();
        for (i, name) in ["/a", "/b", "/c"].iter().enumerate() {
            let tab = loaded(&app, name, char::from(b'a' + i as u8));
            app.tabs.push(tab);
        }
        app.run_command(&ctx, Command::NextTab);
        assert_eq!(app.active, 1);
        app.run_command(&ctx, Command::PreviousTab);
        app.run_command(&ctx, Command::PreviousTab);
        assert_eq!(app.active, 2);
        let first = app.tabs[0].uid;
        app.run_command(&ctx, Command::ActivateTab(first));
        app.run_command(&ctx, Command::CloseTab);
        assert_eq!(app.tabs.len(), 2);
        assert_eq!(app.tabs[app.active].label(), "b");
        app.tabs[1].meta.pinned = true;
        app.tabs.push(loaded(&app, "/d", 'd'));
        app.run_command(&ctx, Command::CloseOtherTabs);
        // The pinned tab stays.
        let labels: Vec<String> = app.tabs.iter().map(Tab::label).collect();
        assert_eq!(labels, ["b", "c"]);
        // Closed tabs keep their place on the shelf.
        assert!(app.shelf.get(&[b'a'; 32]).is_some());
    }

    #[test]
    fn idle_tabs_beyond_the_limit_are_released() {
        let mut app = app();
        let old = Instant::now() - RELEASE_AFTER * 2;
        for i in 0..LIVE_TABS + 3 {
            let mut tab = loaded(&app, &format!("/f{i}"), char::from(b'a' + i as u8));
            tab.shown_at = old + Duration::from_secs(i as u64);
            app.tabs.push(tab);
        }
        app.active = 0;
        app.release_idle();
        let released: Vec<usize> = (0..app.tabs.len())
            .filter(|&i| app.tabs[i].dormant.is_some())
            .collect();
        // The three least recently shown, never the active tab.
        assert_eq!(released, [1, 2, 3]);
        assert_eq!(app.tabs[1].label(), "f1");
        assert_eq!(
            app.tabs[1]
                .dormant
                .as_ref()
                .unwrap()
                .workspace
                .as_ref()
                .unwrap()
                .digest,
            [b'b'; 32]
        );
        // A recently shown tab is kept even over the limit.
        let mut app2 = self::app();
        for i in 0..LIVE_TABS + 1 {
            app2.tabs.push(loaded(&app2, &format!("/g{i}"), 'x'));
        }
        app2.release_idle();
        assert!(app2.tabs.iter().all(|tab| tab.dormant.is_none()));
        // Tabs whose server has a session are kept until a session list
        // says no agent uses it, and a tab saving an edit is kept.
        let mut app3 = self::app();
        for i in 0..LIVE_TABS + 2 {
            let mut tab = loaded(&app3, &format!("/h{i}"), char::from(b'a' + i as u8));
            tab.shown_at = old;
            tab.session.id = Some(format!("{:024x}", i + 1));
            app3.tabs.push(tab);
        }
        app3.tabs[1].begin_saving_for_test();
        app3.release_idle();
        assert!(app3.tabs.iter().all(|tab| tab.dormant.is_none()));
        app3.discovery_events_for_test(Vec::new());
        app3.release_idle();
        let released: Vec<usize> = (0..app3.tabs.len())
            .filter(|&i| app3.tabs[i].dormant.is_some())
            .collect();
        assert_eq!(released, [2, 3]);
    }

    #[test]
    fn pin_move_and_reopen_keep_the_strip_consistent() {
        let mut app = app();
        let ctx = app.ctx.clone();
        for (i, name) in ["/a", "/b", "/c", "/d"].iter().enumerate() {
            let tab = loaded(&app, name, char::from(b'a' + i as u8));
            app.tabs.push(tab);
        }
        let labels = |app: &ZwordApp| app.tabs.iter().map(Tab::label).collect::<Vec<_>>();
        app.active = 2;
        app.run_command(&ctx, Command::PinTab);
        assert_eq!(labels(&app), ["c", "a", "b", "d"]);
        assert_eq!(app.active, 0);
        // A drag cannot put an unpinned tab before a pinned one.
        app.strip_action(StripAction::Move {
            from: 3,
            to: 0,
            group: None,
        });
        assert_eq!(labels(&app), ["c", "d", "a", "b"]);
        assert_eq!(app.tabs[app.active].label(), "c");
        // Middle-click close, then reopen: same file, color, and its old
        // place in the strip.
        app.tabs[2].meta.color = Some(crate::tabset::TagColor::Red);
        app.strip_action(StripAction::Close(2));
        assert_eq!(labels(&app), ["c", "d", "b"]);
        assert!(app.menu_state().closed_tabs);
        app.run_command(&ctx, Command::ReopenClosedTab);
        assert_eq!(labels(&app), ["c", "d", "a", "b"]);
        assert_eq!(app.active, 2);
        assert_eq!(app.tabs[2].meta.color, Some(crate::tabset::TagColor::Red));
        // It reopens through the saved place (file missing here: an error,
        // not a crash).
        assert!(app.tabs[2].dormant.is_none());
        // New tabs never land among pinned tabs, nor inside a group.
        app.active = 0;
        assert_eq!(app.new_tab_index(), 1);
        app.new_group(1);
        app.tabs[2].meta.group = app.tabs[1].meta.group;
        app.active = 1;
        assert_eq!(app.new_tab_index(), 3);
    }

    #[test]
    fn groups_and_colours_follow_commands_and_drags() {
        use crate::tabset::TagColor;
        let mut app = app();
        let ctx = app.ctx.clone();
        for (i, name) in ["/a", "/b", "/c", "/d", "/e"].iter().enumerate() {
            let tab = loaded(&app, name, char::from(b'a' + i as u8));
            app.tabs.push(tab);
        }
        let labels = |app: &ZwordApp| app.tabs.iter().map(Tab::label).collect::<Vec<_>>();
        app.active = 1;
        app.run_command(&ctx, Command::NewGroup);
        app.run_command(&ctx, Command::TagColor(Some(TagColor::Teal)));
        let id = app.tabs[1].meta.group.expect("grouped");
        assert_eq!(app.groups.get(id).unwrap().name, "Group 1");
        assert_eq!(app.tabs[1].meta.color, Some(TagColor::Teal));
        // Add "d" to the group: it moves next to "b".
        app.strip_action(StripAction::AddToGroup(3, id));
        assert_eq!(labels(&app), ["a", "b", "d", "c", "e"]);
        assert_eq!(app.tabs[app.active].label(), "b");
        let menus = app.menu_state();
        assert_eq!(menus.groups, [(id, "Group 1".to_owned())]);
        assert_eq!(menus.active_group, Some(false));
        // Drag "e" next to "b" inside the group: it joins.
        app.strip_action(StripAction::Move {
            from: 4,
            to: 2,
            group: Some(id),
        });
        assert_eq!(labels(&app), ["a", "b", "e", "d", "c"]);
        assert_eq!(app.tabs[2].meta.group, Some(id));
        // Drag "b" out to the end: it leaves.
        app.strip_action(StripAction::Move {
            from: 1,
            to: 4,
            group: None,
        });
        assert_eq!(labels(&app), ["a", "e", "d", "c", "b"]);
        assert_eq!(app.tabs[4].meta.group, None);
        assert_eq!(app.tabs[app.active].label(), "b");
        // Rename, recolour, collapse, then close the group.
        app.strip_action(StripAction::RenameGroup(id, "libs".into()));
        app.strip_action(StripAction::GroupColor(id, TagColor::Purple));
        app.strip_action(StripAction::ToggleGroup(id));
        let group = app.groups.get(id).unwrap();
        assert_eq!(
            (group.name.as_str(), group.color, group.collapsed),
            ("libs", TagColor::Purple, true)
        );
        app.strip_action(StripAction::CloseGroup(id));
        assert_eq!(labels(&app), ["a", "c", "b"]);
        assert!(app.groups.list.is_empty());
        assert_eq!(app.tabs[app.active].label(), "b");
    }

    #[test]
    fn closing_tabs_never_loads_one_that_closes_next() {
        let mut app = app();
        let ctx = app.ctx.clone();
        app.tabs.push(loaded(&app, "/a", 'a'));
        for name in ["/b", "/c", "/d"] {
            app.tabs.push(Tab::dormant(&ctx, name.into(), None));
        }
        let group = app.groups.create();
        for tab in &mut app.tabs[1..] {
            tab.meta.group = Some(group);
        }
        app.active = 3;
        app.strip_action(StripAction::CloseGroup(group));
        assert_eq!(app.tabs.len(), 1);
        assert_eq!(app.active, 0);
        assert!(app.groups.list.is_empty());
        // Close Other Tabs from a not-loaded tab: the others close without
        // being opened, and the shown one opens in the next frame.
        app.tabs.push(Tab::dormant(&ctx, "/e".into(), None));
        app.tabs.push(Tab::dormant(&ctx, "/f".into(), None));
        app.active = 1;
        app.run_command(&ctx, Command::CloseOtherTabs);
        assert_eq!(app.tabs.len(), 1);
        assert_eq!(app.tabs[0].label(), "e");
        assert!(app.tabs[0].dormant.is_some());
        assert!(Command::from_id("tabnumber:0").is_none());
        app.run_command(&ctx, Command::TabNumber(0));
    }

    #[test]
    fn a_reopened_tab_goes_back_into_its_group() {
        let mut app = app();
        let ctx = app.ctx.clone();
        for (i, name) in ["/a", "/b", "/c", "/d"].iter().enumerate() {
            let tab = loaded(&app, name, char::from(b'a' + i as u8));
            app.tabs.push(tab);
        }
        let group = app.groups.create();
        app.tabs[1].meta.group = Some(group);
        app.tabs[2].meta.group = Some(group);
        app.active = 1;
        app.close(1);
        app.active = 2;
        app.run_command(&ctx, Command::ReopenClosedTab);
        let labels: Vec<String> = app.tabs.iter().map(Tab::label).collect();
        assert_eq!(labels, ["a", "b", "c", "d"]);
        assert_eq!(app.tabs[1].meta.group, Some(group));
        assert_eq!(app.tabs[app.active].label(), "b");
    }

    #[test]
    fn a_grouped_tab_can_start_a_new_group() {
        let mut app = app();
        let ctx = app.ctx.clone();
        for (i, name) in ["/a", "/b", "/c", "/d"].iter().enumerate() {
            let tab = loaded(&app, name, char::from(b'a' + i as u8));
            app.tabs.push(tab);
        }
        let labels = |app: &ZwordApp| app.tabs.iter().map(Tab::label).collect::<Vec<_>>();
        app.active = 0;
        app.run_command(&ctx, Command::NewGroup);
        let first = app.tabs[0].meta.group.unwrap();
        app.strip_action(StripAction::AddToGroup(1, first));
        app.strip_action(StripAction::AddToGroup(2, first));
        assert_eq!(labels(&app), ["a", "b", "c", "d"]);
        // "b" leaves Group 1 for a new group of its own, after Group 1.
        app.strip_action(StripAction::NewGroup(1));
        let second = app
            .tabs
            .iter()
            .find(|t| t.label() == "b")
            .unwrap()
            .meta
            .group;
        assert!(second.is_some_and(|id| id != first), "{second:?}");
        assert_eq!(app.groups.list.len(), 2);
        assert_eq!(labels(&app), ["a", "c", "b", "d"]);
        assert_eq!(app.tabs[0].meta.group, Some(first));
        assert_eq!(app.tabs[1].meta.group, Some(first));
        // The only tab of a group: the old group goes, the new one stays.
        app.strip_action(StripAction::NewGroup(2));
        let third = app.tabs[2].meta.group.unwrap();
        assert!(third != first && Some(third) != second);
        assert_eq!(app.groups.list.len(), 2);
        assert_eq!(app.tabs[app.active].label(), "a");
    }

    #[test]
    fn saved_tabs_keep_groups_and_colours() {
        use crate::tabset::TagColor;
        let mut app = app();
        for (i, name) in ["/a", "/b", "/c"].iter().enumerate() {
            let tab = loaded(&app, name, char::from(b'a' + i as u8));
            app.tabs.push(tab);
        }
        app.new_group(2);
        app.tabs[0].meta.color = Some(TagColor::Orange);
        app.tabs[1].meta.pinned = true;
        app.tidy_groups();
        let saved = app.saved_tabs();
        let json = serde_json::to_string(&saved).unwrap();
        let back: SavedTabs = serde_json::from_str(&json).unwrap();
        assert_eq!(back.groups, app.groups);
        assert_eq!(back.tabs.len(), 3);
        let mut restored = super::tests::app();
        restored.restore(back);
        let metas: Vec<_> = restored.tabs.iter().map(|tab| tab.meta.clone()).collect();
        let original: Vec<_> = app.tabs.iter().map(|tab| tab.meta.clone()).collect();
        assert_eq!(metas, original);
        assert_eq!(restored.groups.list.len(), 1);
        // Older saves without groups still load.
        let old: SavedTabs = serde_json::from_str(r#"{"tabs":[],"active":0}"#).unwrap();
        assert!(old.groups.list.is_empty());
    }

    #[test]
    fn agents_dock_on_the_right_when_toggled() {
        let mut app = app();
        let ctx = app.ctx.clone();
        let mut widths = Vec::new();
        for _ in 0..2 {
            let mut out = ctx.run_ui(Default::default(), |ui| {
                let before = ui.available_rect_before_wrap();
                app.agents_sidebar(ui);
                let after = ui.available_rect_before_wrap();
                assert_eq!(before.left(), after.left());
                widths.push(before.width() - after.width());
            });
            out.textures_delta.clear();
            app.run_command(&ctx, Command::ToggleAgents);
        }
        // Hidden: nothing taken; shown: a docked column on the right, not
        // a floating window.
        assert_eq!(widths[0], 0.0);
        assert!(widths[1] >= 220.0, "{widths:?}");
    }

    #[test]
    fn view_toggles_show_side_panels_and_rows_follow_tabs() {
        let mut app = app();
        let ctx = app.ctx.clone();
        assert!(!app.menu_state().files_visible);
        app.run_command(&ctx, Command::ToggleFiles);
        app.run_command(&ctx, Command::ToggleAgents);
        let menus = app.menu_state();
        assert!(menus.files_visible && menus.agents_visible);
        let json = serde_json::to_string(&app.layout).unwrap();
        assert_eq!(serde_json::from_str::<Layout>(&json).unwrap(), app.layout);
        app.tabs.push(loaded(&app, "/bin/ls", 'a'));
        app.tabs
            .push(Tab::dormant(&ctx, "/usr/bin/zip".into(), None));
        app.tabs[1].meta.pinned = true;
        let rows = app.file_rows();
        assert_eq!(rows.len(), 2);
        assert!(rows[0].active);
        assert_eq!(rows[1].note, "not loaded");
        assert!(rows[1].pinned);
        assert_eq!(rows[1].path.as_deref(), Some(Path::new("/usr/bin/zip")));
    }

    fn agent(name: &str, id: u64) -> crate::mcp::session::SessionClient {
        crate::mcp::session::SessionClient {
            client_id: id,
            name: name.into(),
            role: SessionRole::Agent,
        }
    }

    #[test]
    fn menu_attach_finds_its_session_after_the_list_changes() {
        let mut app = app();
        let ctx = app.ctx.clone();
        let (first, second) = ("4".repeat(24), "5".repeat(24));
        let entry = |id: &str| SessionEntry::for_test(id, vec![agent("alpine", 1)], vec![]);
        app.discovery_events_for_test(vec![entry(&first), entry(&second)]);
        let (key, _) = app.menu_state().sessions[1].clone();
        // Discovery reorders the list before the menu event is read.
        app.discovery_events_for_test(vec![entry(&second), entry(&first)]);
        app.run_command(&ctx, Command::AttachSession(key));
        assert_eq!(app.tabs.len(), 1);
        assert_eq!(app.tabs[0].session.id.as_deref(), Some(second.as_str()));
        assert_eq!(
            Command::from_id(&Command::AttachSession(key).id()),
            Some(Command::AttachSession(key))
        );
    }

    #[test]
    fn agents_are_counted_per_tab_and_listed_per_session() {
        let mut app = app();
        app.tabs.push(loaded(&app, "/bin/ls", 'a'));
        app.tabs.push(loaded(&app, "/usr/bin/zip", 'b'));
        app.tabs[0].session.id = Some("1".repeat(24));
        let gui = crate::mcp::session::SessionClient {
            client_id: 9,
            name: "Zword".into(),
            role: SessionRole::Gui,
        };
        let entries = vec![
            // This window's own server for "ls", with an agent attached.
            SessionEntry::for_test(
                &"1".repeat(24),
                vec![gui.clone(), agent("alpine", 1)],
                vec!["a".repeat(64)],
            ),
            // Another agent's session with ls and an unopened file.
            SessionEntry::for_test(
                &"2".repeat(24),
                vec![agent("birch", 2)],
                vec!["a".repeat(64), "c".repeat(64)],
            ),
            // A GUI-only session does not count.
            SessionEntry::for_test(&"3".repeat(24), vec![gui], vec!["b".repeat(64)]),
        ];
        app.discovery_events_for_test(entries.clone());
        assert_eq!(app.agents_on(&app.tabs[0]), 2);
        assert_eq!(app.agents_on(&app.tabs[1]), 0);
        app.refresh_agent_counts();
        let strip = app.strip_tabs();
        assert_eq!((strip[0].agents, strip[1].agents), (2, 0));
        // Counts are kept between frames: only a session list that changes
        // or a tab whose binary changes counts again.
        app.sessions.clear();
        app.refresh_agent_counts();
        assert_eq!(app.tabs[0].agents_here, 2);
        app.discovery_events_for_test(entries.clone());
        app.refresh_agent_counts();
        assert_eq!(app.tabs[0].agents_here, 2);
        app.tabs[1].state.binary.as_mut().unwrap().binary_id = Some("c".repeat(64));
        app.refresh_agent_counts();
        assert_eq!(app.tabs[1].agents_here, 1);
        app.tabs[1].state.binary.as_mut().unwrap().binary_id = Some("b".repeat(64));
        // A tab an agent is connected to is never released to save memory.
        assert!(app.agents_in_own_session(&app.tabs[0]));
        assert!(!app.agents_in_own_session(&app.tabs[1]));
        let listed = app.agent_sessions();
        assert_eq!(listed.len(), 3);
        assert_eq!(listed[0].own.as_deref(), Some("ls"));
        assert_eq!(listed[1].binaries[0].tab, Some((0, "ls".into())));
        assert_eq!(listed[1].binaries[1].tab, None);
        assert_eq!(listed[1].agents, 1);
        assert_eq!(listed[0].idle_secs, None);
        // A session that changes gets a "changed" time.
        let mut changed = entries;
        changed[1].open_binaries.pop();
        app.discovery_events_for_test(changed);
        assert_eq!(app.agent_sessions()[1].idle_secs, Some(0));
        assert_eq!(app.agent_sessions()[0].idle_secs, None);
    }

    #[test]
    fn agent_edits_mark_background_tabs_until_shown() {
        let mut app = app();
        app.tabs.push(loaded(&app, "/bin/ls", 'a'));
        app.tabs.push(loaded(&app, "/usr/bin/zip", 'b'));
        app.tabs[1].agent_unread = 3;
        app.tabs[1].agent_edit_at = Some(Instant::now());
        let strip = app.strip_tabs();
        assert_eq!(strip[1].unread, 3);
        assert!(strip[1].pulse > 0.5);
        assert_eq!(app.file_rows()[1].unread, 3);
        app.activate(1);
        assert_eq!(app.tabs[1].agent_unread, 0);
    }

    #[test]
    fn session_tabs_take_the_file_name_this_window_knows() {
        let mut app = app();
        let session_tab = |app: &ZwordApp, binary: &str| {
            let mut tab = Tab::new(&app.ctx, LaunchOptions::default());
            tab.attach_for(
                "1".repeat(24),
                crate::session_view::Navigation::parse(serde_json::json!({"binary_id": binary}))
                    .unwrap(),
            );
            tab
        };
        // Nothing known: the artifact ID stays.
        let unknown = "c".repeat(64);
        app.tabs.push(session_tab(&app, &unknown));
        assert!(!app.tab_label(0).contains(" (session)"));
        // A file tab with that SHA-256.
        let ls = crate::tab::hex_digest(&[b'a'; 32]);
        app.tabs.push(loaded(&app, "/bin/ls", 'a'));
        app.tabs.push(session_tab(&app, &ls));
        assert_eq!(app.tab_label(2), "ls (session)");
        // A place saved for the file, with no tab open.
        let mut saved = app.tabs[1].workspace(1.0, None).unwrap();
        saved.digest = [7; 32];
        saved.path = PathBuf::from("/usr/bin/zip");
        app.shelf.put(saved);
        app.tabs
            .push(session_tab(&app, &crate::tab::hex_digest(&[7; 32])));
        assert_eq!(app.tab_label(3), "zip (session)");
        // A tab restored but never opened has no saved digest: its file is
        // read in the background.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("never-opened.bin");
        std::fs::write(&path, b"not run, only hashed").unwrap();
        let digest: [u8; 32] = {
            use sha2::Digest;
            sha2::Sha256::digest(b"not run, only hashed").into()
        };
        app.tabs.push(Tab::dormant(&app.ctx, path, None));
        app.tabs
            .push(session_tab(&app, &crate::tab::hex_digest(&digest)));
        let started = Instant::now();
        while app.tab_label(5) != "never-opened.bin (session)" {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "{}",
                app.tab_label(5)
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// An attached session that opened a fat Mach-O knows the container
    /// and the slice; the window's file tab knows only the file's SHA-256.
    #[test]
    fn a_session_container_and_slice_are_one_named_file() {
        let mut app = app();
        app.tabs.push(loaded(&app, "/bin/ls", 'a'));
        let mut session = loaded(&app, "Artifact dddddddd", 'd');
        session.session.attached = true;
        session.session.id = Some("4".repeat(24));
        session.session.aliases.push("a".repeat(64));
        app.tabs.push(session);
        app.discovery_events_for_test(vec![SessionEntry::for_test(
            &"4".repeat(24),
            vec![agent("alpine", 1)],
            vec!["d".repeat(64), "a".repeat(64)],
        )]);
        let listed = app.agent_sessions();
        assert_eq!(listed[0].binaries.len(), 1, "{:?}", listed[0].binaries);
        assert_eq!(listed[0].binaries[0].tab, Some((0, "ls".into())));
        // The session tab, its heading and status bar take the file name,
        // and keep it once the file tab is gone.
        app.name_session_files();
        assert_eq!(app.tab_label(1), "ls (session)");
        app.tabs.remove(0);
        app.name_session_files();
        assert_eq!(app.tabs[0].label(), "ls");
        assert_eq!(app.tab_label(0), "ls (session)");
    }

    #[test]
    fn binary_ids_compare_with_digests_without_allocating() {
        let digest: [u8; 32] = std::array::from_fn(|i| (i * 37) as u8);
        let id = crate::tab::hex_digest(&digest);
        assert!(crate::tab::digest_is(&digest, &id));
        assert!(!crate::tab::digest_is(&digest, &id.to_uppercase()));
        assert!(!crate::tab::digest_is(&digest, &id[..63]));
        assert_eq!(crate::tab::parse_digest(&id), Some(digest));
        assert_eq!(crate::tab::parse_digest("zz"), None);
        assert_eq!(crate::tab::parse_digest(&"g".repeat(64)), None);
    }

    #[test]
    fn session_tabs_are_not_opened_twice_for_one_file() {
        let mut app = app();
        app.tabs.push(loaded(&app, "/bin/ls", 'a'));
        let session = "1".repeat(24);
        let other = "c".repeat(64);
        // Two navigations to the same file before its tab has loaded it.
        for _ in 0..2 {
            app.tabs[0].session.id = Some(session.clone());
            app.tabs[0].session.outbound =
                Navigation::parse(serde_json::json!({"binary_id": other}));
            app.route_agent_navigation();
        }
        assert_eq!(app.tabs.len(), 2);
        assert!(app.notice.as_ref().is_some_and(|n| n.binary == other));
        assert_eq!(app.tab_for_navigation(&other), Some(1));
        // Attaching to the session again shows a tab that follows it.
        app.attach(session.clone());
        assert_eq!(app.tabs.len(), 2);
        assert_eq!(app.active, 1);
        // The sidebar's link to a binary no tab has: a tab for it, once.
        let third = "d".repeat(64);
        app.open_session_binary(session.clone(), third.clone());
        app.open_session_binary(session.clone(), third.clone());
        assert_eq!(app.tabs.len(), 3);
        assert!(
            app.tabs[app.active]
                .session_binaries()
                .any(|id| id == third)
        );
        // Session tabs are listed with the agent sessions, not a folder.
        let rows = app.file_rows();
        assert!(rows[1].path.is_none() && rows[2].path.is_none());
        assert_eq!(rows[0].path.as_deref(), Some(Path::new("/bin/ls")));
    }

    #[test]
    fn session_tabs_open_after_a_group_never_inside_it() {
        let mut app = app();
        for (i, name) in ["/a", "/b", "/c", "/d", "/e"].iter().enumerate() {
            let tab = loaded(&app, name, char::from(b'a' + i as u8));
            app.tabs.push(tab);
        }
        app.new_group(1);
        let group = app.tabs[1].meta.group;
        app.tabs[2].meta.group = group;
        app.tabs[3].meta.group = group;
        let labels = |app: &ZwordApp| app.tabs.iter().map(|tab| tab.label()).collect::<Vec<_>>();
        let contiguous = |app: &mut ZwordApp| {
            let order = tabset::normalize(&mut app.tabs, &mut app.groups);
            order.iter().copied().eq(0..app.tabs.len())
        };
        // From the first, a middle and the last tab of the group.
        for (active, session) in [(1, '1'), (2, '2'), (3, '3')] {
            let before = app.tabs.len();
            app.active = active;
            app.attach(session.to_string().repeat(24));
            assert_eq!(app.tabs.len(), before + 1);
            assert_eq!(app.active, 4, "from tab {active}: {:?}", labels(&app));
            assert!(app.tabs[4].session.attached && app.tabs[4].meta.group.is_none());
            assert!(contiguous(&mut app));
            app.close(4);
        }
        // An agent in the session of the group's middle tab opens a file.
        app.active = 0;
        app.tabs[2].session.id = Some("4".repeat(24));
        app.tabs[2].session.outbound = crate::session_view::Navigation::parse(
            serde_json::json!({"binary_id": "f".repeat(64)}),
        );
        app.route_agent_navigation();
        assert_eq!(app.tabs.len(), 6);
        assert!(app.tabs[4].session.attached && app.tabs[4].meta.group.is_none());
        assert_eq!(app.tabs[5].label(), "e");
        assert!(contiguous(&mut app));
        assert_eq!(app.active, 0);
    }

    #[test]
    fn agent_navigation_opens_a_background_tab_with_a_notice() {
        let mut app = app();
        app.tabs.push(loaded(&app, "/bin/ls", 'a'));
        app.tabs.push(loaded(&app, "/usr/bin/zip", 'b'));
        app.active = 1;
        let navigate = |app: &mut ZwordApp, binary: char| {
            app.tabs[0].session.id = Some("1".repeat(24));
            app.tabs[0].session.outbound = crate::session_view::Navigation::parse(
                serde_json::json!({"binary_id": binary.to_string().repeat(64)}),
            );
            app.route_agent_navigation();
        };
        navigate(&mut app, 'c');
        assert_eq!(app.tabs.len(), 3);
        assert!(app.tabs[1].session.attached);
        // Focus stays where the user was.
        assert_eq!(app.tabs[app.active].label(), "zip");
        assert!(
            app.notice
                .as_ref()
                .is_some_and(|n| n.text.contains("cccccccc"))
        );
        // With "follow agents" on, the new tab is shown instead.
        app.settings.follow_agents = true;
        app.notice = None;
        navigate(&mut app, 'e');
        assert_eq!(app.tabs.len(), 4);
        assert_eq!(app.active, 1);
        assert!(app.notice.is_none());
        // A container's ID (the SHA-256 of the file) finds the tab that
        // shows one of its slices.
        let container = crate::tab::hex_digest(&[b'b'; 32]);
        assert!(app.tabs.iter().any(|tab| tab.shows_binary(&container)));
        // Navigation to a file already open goes to its tab.
        app.tabs[0].session.outbound = crate::session_view::Navigation::parse(
            serde_json::json!({"binary_id": "b".repeat(64)}),
        );
        app.route_agent_navigation();
        assert_eq!(app.tabs.len(), 4);
    }

    #[test]
    fn a_private_session_still_uses_the_configured_store() {
        let mut app = app();
        app.settings.private_session = true;
        app.options.store = None;
        app.settings.store = locate::default_store().display().to_string();
        assert_eq!(app.status_extra().store.unwrap().0, "Shared store");
        app.options.store = Some(PathBuf::from("scratch"));
        let (scope, tip) = app.status_extra().store.unwrap();
        assert_eq!(scope, "Custom store");
        assert!(tip.contains("scratch"));
    }

    #[test]
    fn status_bar_shows_analysis_agents_and_loaded_tabs() {
        let mut app = app();
        let ctx = app.ctx.clone();
        assert!(app.status_extra().analysis.is_none());
        app.tabs.push(loaded(&app, "/bin/ls", 'a'));
        app.tabs
            .push(Tab::dormant(&ctx, "/usr/bin/zip".into(), None));
        let extra = app.status_extra();
        assert_eq!(extra.analysis, Some(("not analyzed".to_owned(), false)));
        assert_eq!(extra.tabs.as_deref(), Some("1 of 2 tabs loaded"));
        assert_eq!(extra.agents, 0);
        app.discovery_events_for_test(vec![SessionEntry::for_test(
            &"2".repeat(24),
            vec![agent("birch", 2)],
            vec!["a".repeat(64)],
        )]);
        app.refresh_agent_counts();
        assert_eq!(app.status_extra().agents, 1);
    }

    #[test]
    fn recent_rows_stay_left_aligned_and_dense_inside_the_start_screen() {
        let mut app = app();
        app.settings.recent = vec!["/bin/ls".into(), "/usr/bin/zip".into()];
        let ctx = app.ctx.clone();
        let mut out = ctx.run_ui(
            egui::RawInput {
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1200.0, 800.0),
                )),
                ..Default::default()
            },
            |ui| {
                let left = ui.max_rect().left();
                ui.set_max_width(START_WIDTH);
                app.start_lists(ui);
                // The recent rows stay together in a short column.
                assert!(ui.min_rect().height() < 220.0, "{:?}", ui.min_rect());
                // A column, not rules across the whole window.
                assert!(
                    ui.min_rect().width() <= START_WIDTH + 0.5,
                    "{:?}",
                    ui.min_rect()
                );
                assert!((ui.min_rect().left() - left).abs() < 0.5);
            },
        );
        out.textures_delta.clear();
    }

    #[test]
    fn fresh_launch_centers_open_and_hides_empty_sections() {
        for size in [egui::vec2(1200.0, 800.0), egui::vec2(400.0, 240.0)] {
            let mut app = app();
            let ctx = app.ctx.clone();
            crate::theme::install(&ctx);
            let mut result = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(egui::Pos2::ZERO, size)),
                    ..Default::default()
                },
                |ui| app.start_screen(ui),
            );
            // This layout-only harness inspects shapes without a GPU backend.
            result.textures_delta.clear();
            let mut opened = false;
            for shape in result.shapes {
                if let egui::Shape::Text(label) = shape.shape {
                    let title = label.galley.text();
                    assert_ne!(title, "Active sessions");
                    assert_ne!(title, "No active sessions");
                    if title == "Open a binary…" {
                        let center = label.pos.x + label.galley.size().x / 2.0;
                        assert!((center - size.x / 2.0).abs() < 4.0, "{center}");
                        assert!(label.pos.y + label.galley.size().y < size.y);
                        opened = true;
                    }
                }
            }
            assert!(opened);
        }
    }

    #[test]
    fn window_menu_picks_tabs_by_id_after_they_move() {
        let mut app = app();
        let ctx = app.ctx.clone();
        for (i, name) in ["/a", "/b", "/c"].iter().enumerate() {
            let tab = loaded(&app, name, char::from(b'a' + i as u8));
            app.tabs.push(tab);
        }
        // The menu was built for this order...
        let state = app.menu_state();
        let c = state.tabs[2].id;
        assert_ne!(c, state.tabs[1].id);
        // ...then "a" closes and "c" moves first before the pick arrives.
        app.close(0);
        app.move_tab(1, 0);
        app.run_command(&ctx, Command::ActivateTab(c));
        assert_eq!(app.tabs[app.active].label(), "c");
        // A tab that has closed since is ignored.
        let b = app.tabs[1].uid;
        app.close(1);
        app.run_command(&ctx, Command::ActivateTab(b));
        assert_eq!(app.tabs[app.active].label(), "c");
        // Releasing a tab's documents keeps its ID.
        let uid = app.tabs[0].uid;
        app.tabs[0].release(&ctx, 1.0);
        assert_eq!(app.tabs[0].uid, uid);
    }

    #[test]
    fn applied_settings_restart_every_loaded_tab_when_shown() {
        let mut app = app();
        for (i, name) in ["/a", "/b", "/c"].iter().enumerate() {
            let tab = loaded(&app, name, char::from(b'a' + i as u8));
            app.tabs.push(tab);
        }
        app.tabs
            .push(Tab::dormant(&app.ctx, PathBuf::from("/d"), None));
        let mut session = Tab::new(&app.ctx, LaunchOptions::default());
        session.session.attached = true;
        app.tabs.push(session);
        // "c" is saving an edit.
        app.tabs[2].begin_saving_for_test();
        let uids: Vec<u64> = app.tabs.iter().map(|tab| tab.uid).collect();
        app.active = 1;
        app.apply_settings();
        // The shown tab restarted at once (here its server cannot start).
        assert!(!app.tabs[1].restart);
        assert!(app.tabs[1].binary_id().is_none());
        // Background tabs wait until shown; tabs not loaded and session
        // tabs have nothing to restart.
        assert!(app.tabs[0].restart);
        assert_eq!(app.tabs[0].binary_id(), Some("a".repeat(64).as_str()));
        assert!(app.tabs[2].restart);
        assert!(!app.tabs[3].restart);
        assert!(!app.tabs[4].restart);
        app.activate(0);
        assert!(!app.tabs[0].restart);
        assert!(app.tabs[0].binary_id().is_none());
        // A tab that is saving keeps its server until the save is done.
        app.activate(2);
        assert!(app.tabs[2].restart);
        assert!(app.tabs[2].binary_id().is_some());
        // Same tabs, same IDs, same order.
        assert_eq!(app.tabs.iter().map(|tab| tab.uid).collect::<Vec<_>>(), uids);
    }

    #[test]
    fn menu_state_lists_tabs_and_the_active_one() {
        let mut app = app();
        app.tabs.push(loaded(&app, "/bin/ls", 'a'));
        app.tabs.push(loaded(&app, "/usr/bin/zip", 'b'));
        app.active = 1;
        let state = app.menu_state();
        assert_eq!(state.tabs.len(), 2);
        assert!(state.tabs[1].active);
        assert_eq!(state.tabs[1].label, "zip");
        assert!(state.document);
    }

    /// Against a real zword-mcp (ZWORD_GUI_MCP, ZWORD_GUI_STORE,
    /// ZWORD_GUI_SAMPLE): two tabs load two files side by side, a released
    /// tab comes back to the same artifact, and a released tab whose file
    /// changed asks before opening it.
    #[test]
    fn live_tabs_load_release_and_guard_by_hash() {
        let (Ok(executable), Ok(base_store), Ok(sample)) = (
            std::env::var("ZWORD_GUI_MCP"),
            std::env::var("ZWORD_GUI_STORE"),
            std::env::var("ZWORD_GUI_SAMPLE"),
        ) else {
            eprintln!("skipped: no real MCP fixture");
            return;
        };
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let store = builder.tempdir_in(&base_store).unwrap();
        let files = tempfile::tempdir().unwrap();
        let first = files.path().join("first");
        let second = files.path().join("second");
        std::fs::copy(&sample, &first).unwrap();
        let mut bytes = std::fs::read(&sample).unwrap();
        bytes.extend_from_slice(&[0; 16]);
        std::fs::write(&second, &bytes).unwrap();
        let ctx = egui::Context::default();
        let mut app = ZwordApp::with_context(
            &ctx,
            Settings {
                auto_analysis: false,
                ..Settings::default()
            },
            LaunchOptions {
                server: Some(executable.into()),
                store: Some(store.path().to_path_buf()),
                ..Default::default()
            },
        );
        let settle = |app: &mut ZwordApp| {
            let deadline = Instant::now() + Duration::from_secs(120);
            loop {
                let active = app.active;
                for (index, tab) in app.tabs.iter_mut().enumerate() {
                    tab.poll(&ctx, index == active);
                }
                if app.tabs.iter().all(|tab| {
                    tab.dormant.is_some()
                        || tab.needs_attention()
                        || (tab.binary_id().is_some() && !tab.loading())
                }) {
                    return;
                }
                assert!(Instant::now() < deadline, "tabs did not load");
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        app.open(first.clone());
        app.open(second.clone());
        assert_eq!(app.tabs.len(), 2);
        assert_eq!(app.active, 1);
        settle(&mut app);
        let ids: Vec<String> = app
            .tabs
            .iter()
            .map(|t| t.binary_id().unwrap().to_owned())
            .collect();
        assert_ne!(ids[0], ids[1]);
        for tab in &app.tabs {
            assert!(!tab.state.binary.as_ref().unwrap().functions.is_empty());
        }
        // Release the background tab and show it again.
        app.tabs[0].release(&ctx, 1.0);
        assert!(app.tabs[0].dormant.is_some());
        assert!(app.tabs[0].engine().is_none());
        app.activate(0);
        settle(&mut app);
        assert_eq!(app.tabs[0].binary_id(), Some(ids[0].as_str()));
        // Settings > Apply: the shown tab gets a new server for the same
        // artifact; the other waits until it is shown.
        let before = app.tabs[0].engine().is_some();
        app.apply_settings();
        assert!(app.tabs[1].restart);
        settle(&mut app);
        assert!(before && app.tabs[0].engine().is_some());
        assert_eq!(app.tabs[0].binary_id(), Some(ids[0].as_str()));
        // A changed file is not reopened silently.
        app.tabs[1].release(&ctx, 1.0);
        let mut changed = std::fs::read(&second).unwrap();
        let last = changed.len() - 1;
        changed[last] = 1;
        std::fs::write(&second, &changed).unwrap();
        app.activate(1);
        settle(&mut app);
        assert!(app.tabs[1].needs_attention());
        assert!(app.tabs[1].binary_id().is_none());
        // Closing the window does not wait for the servers; they are
        // reaped right after.
        let started = Instant::now();
        app.shut_down();
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(
            crate::mcp::client::wait_for_stopped_servers(Duration::from_secs(10)),
            0
        );
    }
}
