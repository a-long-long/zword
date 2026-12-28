// theme-lint: 0
//! The Settings window: the engine, the store, analysis and agents, and
//! appearance.
//!
//! The window edits a draft copy of the settings, kept in egui memory while
//! it is open. Apply commits the draft; Cancel, × and Escape discard it, and
//! so does closing the window any other way. The engine and store lines show
//! what is in effect, including a `--server` or `--store` from the command
//! line, which wins over the saved setting.

use std::path::{Path, PathBuf};

use egui::{Align, Context, Id, Layout, RichText, Ui};

use crate::mcp::locate::{self, Found};
use crate::model::Settings;
use crate::theme::{self, palette, fonts, text, tokens, widgets};

/// The width of the path fields.
const FIELD_W: f32 = 440.0;

/// What the source note says for a command-line value.
pub const OVERRIDE_NOTE: &str = "from command line, overrides this setting";

pub enum SettingsAction {
    /// The draft was committed. `restart`: it changes how servers start,
    /// so open tabs restart on it.
    Apply { restart: bool },
}

/// Values from the command line that win over the saved settings.
#[derive(Clone, Copy, Debug, Default)]
pub struct Overrides<'a> {
    pub server: Option<&'a Path>,
    pub store: Option<&'a Path>,
}

/// Where an effective path comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    /// `--server` or `--store`.
    CommandLine,
    /// The path in this window.
    Setting,
    /// Found by searching (no path set).
    Search(&'static str),
    /// The default store.
    Default,
}

impl Source {
    pub fn note(&self) -> &'static str {
        match self {
            Source::CommandLine => OVERRIDE_NOTE,
            Source::Setting => "this setting",
            Source::Search(place) => place,
            Source::Default => "default",
        }
    }
}

/// The engine or store a server starts with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Effective {
    pub path: PathBuf,
    pub source: Source,
    /// False when the engine was not found there (or anywhere).
    pub found: bool,
}

impl Effective {
    /// One line: "Using PATH (SOURCE)", or what was not found.
    pub fn line(&self, what: &str) -> String {
        self.line_with(what, &self.path.display().to_string())
    }

    /// [`Effective::line`] with the path written as `path`.
    fn line_with(&self, what: &str, path: &str) -> String {
        let note = crate::i18n::tr(self.source.note());
        if crate::i18n::is_chinese() {
            if self.found {
                format!("正在使用 {path}（{note}）")
            } else if matches!(self.source, Source::Search(_)) {
                format!("{path} 未找到（不在 zword-gui 旁，也不在 PATH 中）")
            } else {
                format!("{what} 未找到于 {path}（{note}）")
            }
        } else if self.found {
            format!("Using {path} ({note})")
        } else if matches!(self.source, Source::Search(_)) {
            format!("{path} not found next to zword-gui or on PATH")
        } else {
            format!("{what} not found at {path} ({note})")
        }
    }
}

/// `path` cut in the middle with "…" to `keep` characters.
fn middle_elide(path: &str, keep: usize) -> String {
    let chars: Vec<char> = path.chars().collect();
    if chars.len() <= keep {
        return path.to_owned();
    }
    let head = keep / 3;
    let tail = keep.saturating_sub(head + 1);
    let mut out: String = chars[..head].iter().collect();
    out.push_str(text::ELLIPSIS);
    out.extend(&chars[chars.len() - tail..]);
    out
}

/// The engine a server would start with `saved` as the setting.
pub fn effective_server(saved: &str, overrides: Overrides<'_>) -> Effective {
    let saved = saved.trim();
    let configured = overrides
        .server
        .or_else(|| (!saved.is_empty()).then(|| Path::new(saved)));
    let source = if overrides.server.is_some() {
        Source::CommandLine
    } else {
        Source::Setting
    };
    match (locate::find_server(configured), configured) {
        (Some(Found::Configured(path)), _) => Effective {
            path,
            source,
            found: true,
        },
        (Some(found), _) => {
            let place = match &found {
                Found::BesideGui(_) => "found next to zword-gui",
                Found::OnPath(_) => "found on PATH",
                Found::Configured(_) => "configured",
                #[cfg(debug_assertions)]
                Found::RepoTarget(_) => "found in the repository target directory",
            };
            Effective {
                path: found.path().to_path_buf(),
                source: Source::Search(place),
                found: true,
            }
        }
        (None, Some(path)) => Effective {
            path: path.to_path_buf(),
            source,
            found: false,
        },
        (None, None) => Effective {
            path: PathBuf::from(locate::executable_name()),
            source: Source::Search("searched"),
            found: false,
        },
    }
}

/// The store a server would start with `saved` as the setting.
pub fn effective_store(saved: &str, overrides: Overrides<'_>) -> Effective {
    if let Some(path) = overrides.store {
        return Effective {
            path: path.to_path_buf(),
            source: Source::CommandLine,
            found: true,
        };
    }
    let path = PathBuf::from(saved.trim());
    let source = if path == locate::default_store() {
        Source::Default
    } else {
        Source::Setting
    };
    Effective {
        found: !path.as_os_str().is_empty(),
        path,
        source,
    }
}

fn draft_id() -> Id {
    Id::unique("settings.draft")
}

/// The draft the open window edits, if any.
pub fn draft(ctx: &Context) -> Option<Settings> {
    ctx.data(|data| data.get_temp::<Settings>(draft_id()))
}

/// Forget the draft (the window closed).
pub fn discard_draft(ctx: &Context) {
    ctx.data_mut(|data| data.remove::<Settings>(draft_id()));
}

/// Apply the appearance settings: the code size (CODE, CODE_BOLD and the
/// Monospace text style) and the theme. Cheap when nothing changed; call
/// every frame.
pub fn apply_appearance(ctx: &Context, settings: &Settings) {
    let size = settings.code_size();
    if theme::code_size(ctx) != size {
        theme::set_code_size(ctx, size);
    }
    if theme::theme_choice() != settings.theme {
        theme::set_theme(ctx, settings.theme);
    }
}

/// Show the window while `open`. Closing it, by Cancel, ×, Escape or
/// `open` turning false, discards the draft.
pub fn window(
    ctx: &Context,
    settings: &mut Settings,
    overrides: Overrides<'_>,
    open: &mut bool,
) -> Option<SettingsAction> {
    if !*open {
        discard_draft(ctx);
        return None;
    }
    let mut draft = draft(ctx).unwrap_or_else(|| settings.clone());
    let mut action = None;
    let mut close = false;
    widgets::dialog("Settings")
        .id(Id::unique("settings.window"))
        .show(ctx, |ui| {
            close = widgets::dialog_header(ui, "Settings");
            contents(ui, &mut draft, overrides);
            let changed = settings.differs(&draft);
            let restart = settings.needs_restart(&draft);
            ui.add_space(tokens::S2);
            let note = if restart {
                "Apply restarts the shown tab's engine now and other tabs' when you next show them. \
                 Tabs that follow an agent session keep its engine."
            } else {
                "Changes apply when you click Apply; Cancel or Esc discards them."
            };
            ui.label(text::caption(note));
            // The button row's own height, not the rest of the window.
            let buttons = ui.scope(|ui| {
                ui.set_max_height(
                    3.0 * tokens::S2 + tokens::HAIRLINE + tokens::INTERACT_H + tokens::S1,
                );
                widgets::dialog_buttons(ui, "Cancel", "Apply", changed)
            });
            match buttons.inner {
                Some(widgets::DialogButton::Primary) => {
                    settings.commit(&draft);
                    action = Some(SettingsAction::Apply { restart });
                    close = true;
                }
                Some(widgets::DialogButton::Cancel) => close = true,
                None => {}
            }
        });
    if close {
        *open = false;
        discard_draft(ctx);
    } else {
        ctx.data_mut(|data| data.insert_temp(draft_id(), draft));
    }
    action
}

fn section(ui: &mut Ui, title: &str) {
    ui.label(text::header(title));
    widgets::rule(ui);
}

/// A caption line under a field: muted, or `bad` for a problem.
fn note(ui: &mut Ui, line: &str, bad: bool) {
    let caption = text::caption(line);
    let caption = if bad {
        caption.color(palette().bad)
    } else {
        caption
    };
    ui.add(egui::Label::new(caption).wrap());
}

/// The effective engine or store on one line. A long path is cut in the
/// middle so the source note stays in view; the hover shows all of it.
fn path_note(ui: &mut Ui, effective: &Effective, what: &str) {
    let full = effective.line(what);
    let width = ui.available_width();
    let fits = |line: &str| {
        ui.painter()
            .layout_no_wrap(line.to_owned(), fonts::caption(), palette().text_muted)
            .size()
            .x
            <= width
    };
    let path = effective.path.display().to_string();
    let line = if fits(&full) {
        full.clone()
    } else {
        // The most path characters that fit.
        let (mut low, mut high) = (8, path.chars().count());
        while low < high {
            let mid = (low + high).div_ceil(2);
            if fits(&effective.line_with(what, &middle_elide(&path, mid))) {
                low = mid;
            } else {
                high = mid - 1;
            }
        }
        effective.line_with(what, &middle_elide(&path, low))
    };
    let caption = text::caption(line);
    let caption = if effective.found {
        caption
    } else {
        caption.color(palette().bad)
    };
    ui.add(egui::Label::new(caption).truncate())
        .on_hover_text(full);
}

/// A path field with a Browse… button.
fn path_row(
    ui: &mut Ui,
    value: &mut String,
    hint: &str,
    tooltip: &str,
    pick: impl FnOnce() -> Option<PathBuf>,
) {
    ui.horizontal(|ui| {
        ui.add(
            egui::TextEdit::singleline(value)
                .hint_text(text::caption(hint))
                .desired_width(FIELD_W),
        )
        .on_hover_text(tooltip);
        let browse = ui.add(widgets::action("Browse…"));
        widgets::focus_ring(ui, &browse);
        if browse.on_hover_text(tooltip).clicked()
            && let Some(path) = pick()
        {
            *value = path.display().to_string();
        }
    });
}

/// A checkbox with its tooltip.
fn check(ui: &mut Ui, value: &mut bool, label: &str, tooltip: &str) {
    let response = ui.checkbox(value, text::ui(label));
    widgets::focus_ring(ui, &response);
    response.on_hover_text(tooltip);
}

/// How many tabs keep their engine, and how long a hidden tab keeps it.
fn tab_limits(ui: &mut Ui, draft: &mut Settings) {
    use crate::model::{LIVE_TABS_RANGE, RELEASE_AFTER_RANGE};
    ui.horizontal(|ui| {
        ui.label(text::ui("Keep loaded"));
        let live = ui.add(
            egui::DragValue::new(&mut draft.live_tabs)
                .range(LIVE_TABS_RANGE)
                .suffix(" tabs"),
        );
        widgets::focus_ring(ui, &live);
        live.on_hover_text(
            "Tabs whose engine keeps running. Beyond this, the tab shown least recently \
             stops its engine once hidden long enough; it keeps its place and function list \
             and opens again when shown.",
        );
        ui.label(text::ui("for at least"));
        let after = ui.add(
            egui::DragValue::new(&mut draft.release_after_secs)
                .range(RELEASE_AFTER_RANGE)
                .suffix(" s"),
        );
        widgets::focus_ring(ui, &after);
        after.on_hover_text(
            "How long a tab beyond the limit stays loaded after it was last shown. A tab \
             that is analyzing, saving or used by an agent is never released.",
        );
    });
    note(
        ui,
        "Each loaded tab runs its own engine. Tabs passed while cycling (Ctrl+Tab) \
         open only when they stay shown.",
        false,
    );
}

/// The Debug section: the master switch, named debug-server profiles, and
/// the Unix socket directory. Profiles are validated before they are sent to
/// the engine as `--debug-profile NAME=JSON-ARRAY`.
fn debug_section(ui: &mut Ui, draft: &mut Settings) {
    check(
        ui,
        &mut draft.debug_enabled,
        "Enable dynamic debugging",
        "Starts zword-mcp with --enable-debugger so the Debug panel can control a live \
         process. Off by default; debugging runs, modifies and can kill processes.",
    );
    ui.collapsing(text::ui("Debug server profiles"), |ui| {
        note(
            ui,
            "A profile is the exact command that starts an external GDB RSP server \
             (gdbserver, lldb-server gdbserver or QEMU gdbstub). The GUI sends only its \
             name to the engine; it never builds a command from user input. The first \
             argument must be an absolute program path (no shell, minimal environment).",
            false,
        );
        ui.add_space(tokens::S2);
        let mut remove = None;
        for (index, profile) in draft.debug_profiles.iter_mut().enumerate() {
            if profile.args.is_empty() {
                profile.args.push(String::new());
            }
            let mut program = profile.args[0].clone();
            let mut rest = profile.args[1..].join(" ");
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut profile.name)
                        .hint_text(text::caption("name"))
                        .desired_width(90.0),
                );
                ui.label(text::caption("="));
                ui.add(
                    egui::TextEdit::singleline(&mut program)
                        .hint_text(text::caption("/abs/gdbserver"))
                        .desired_width(180.0),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut rest)
                        .hint_text(text::caption("arguments"))
                        .desired_width(220.0),
                );
                if ui
                    .add(widgets::small_action("×"))
                    .on_hover_text("Remove profile")
                    .clicked()
                {
                    remove = Some(index);
                }
            });
            profile.args.clear();
            profile.args.push(program);
            profile
                .args
                .extend(rest.split_whitespace().map(str::to_owned));
            if let Err(error) = profile.validate() {
                note(ui, &error, true);
            }
        }
        if let Some(index) = remove {
            draft.debug_profiles.remove(index);
        }
        if ui.add(widgets::small_action("Add profile")).clicked() {
            draft.debug_profiles.push(crate::model::DebugProfile {
                name: String::new(),
                args: vec![String::new(), String::new()],
            });
        }
        ui.add_space(tokens::S2);
        note(
            ui,
            "Example: name \"gdb\", program \"/usr/bin/gdbserver\", arguments \"- /abs/prog\". \
             Additional arguments are split on spaces.",
            false,
        );
    });
    path_row(
        ui,
        &mut draft.debug_socket_dir,
        "Optional Unix socket directory",
        "Directory holding Unix-domain sockets of debug servers started by the operator \
         (--debug-socket-dir). Unix hosts only; leave empty on Windows.",
        || {
            crate::file_dialog::new()
                .set_title("Debug socket directory")
                .pick_folder()
        },
    );
}

fn contents(ui: &mut Ui, draft: &mut Settings, overrides: Overrides<'_>) {
    ui.spacing_mut().item_spacing.y = tokens::S2;
    section(ui, "Engine");
    path_row(
        ui,
        &mut draft.server_path,
        "Empty: search next to zword-gui, then PATH",
        "The zword-mcp executable. Empty searches next to zword-gui, then absolute PATH entries.",
        || {
            crate::file_dialog::new()
                .set_title("zword-mcp executable")
                .pick_file()
        },
    );
    let server = effective_server(&draft.server_path, overrides);
    path_note(ui, &server, "zword-mcp");
    ui.add_space(tokens::S4);

    section(ui, "Store");
    path_row(
        ui,
        &mut draft.store,
        "A private folder",
        "Where analysis results are saved and shared with other Zword clients.",
        || {
            crate::file_dialog::new()
                .set_title("Zword store")
                .pick_folder()
        },
    );
    let store = effective_store(&draft.store, overrides);
    if store.found {
        path_note(ui, &store, "Store");
    } else {
        note(ui, "No store set", true);
    }
    note(
        ui,
        "It must be a private folder (Zword checks its access list); a new empty folder \
         under your profile works.",
        false,
    );
    ui.add_space(tokens::S4);

    section(ui, "Analysis and agents");
    ui.horizontal(|ui| {
        ui.label(text::ui("Analysis workers"));
        let workers = ui.add(egui::DragValue::new(&mut draft.jobs).range(0..=64));
        widgets::focus_ring(ui, &workers);
        workers.on_hover_text("The engine's --jobs. 0 lets the engine choose.");
        ui.label(text::caption("0 = engine default"));
    });
    check(
        ui,
        &mut draft.auto_analysis,
        "Analyze automatically on open",
        "Start whole-binary analysis when a file opens. Off: use Analyze when you need it.",
    );
    check(
        ui,
        &mut draft.private_session,
        "Disable agent attachment for this desktop",
        "For separate analysis data, choose a different store folder above.",
    );
    check(
        ui,
        &mut draft.follow_agents,
        "Switch to files that agents navigate to",
        "Off: an agent's file opens in a background tab and a notice offers to show it.",
    );
    ui.add_space(tokens::S4);

    section(ui, "Debug");
    debug_section(ui, draft);
    ui.add_space(tokens::S4);

    section(ui, "Tabs");
    tab_limits(ui, draft);
    ui.add_space(tokens::S4);

    section(ui, "Appearance");
    ui.horizontal(|ui| {
        ui.label(text::ui("Theme"));
        for theme in theme::ThemeChoice::ALL {
            ui.selectable_value(&mut draft.theme, theme, text::ui(theme.label()));
        }
    });
    ui.horizontal(|ui| {
        ui.label(text::ui("Language"));
        for language in crate::i18n::Language::ALL {
            ui.selectable_value(&mut draft.language, language, text::ui(language.label()));
        }
    });
    ui.add_space(tokens::S4);
    ui.horizontal(|ui| {
        ui.label(text::ui("Code font size"));
        let size = ui.add(
            egui::DragValue::new(&mut draft.code_size)
                .range(tokens::CODE_MIN..=tokens::CODE_MAX)
                .speed(0.1)
                .fixed_decimals(0)
                .suffix(" pt"),
        );
        widgets::focus_ring(ui, &size);
        size.on_hover_text(format!(
            "Pseudocode, disassembly, IR, hex, the Log and every address and name: {} to {} pt. \
             Menus and labels stay {} pt.",
            tokens::CODE_MIN,
            tokens::CODE_MAX,
            tokens::UI
        ));
    });
    draft.code_size = draft.code_size.round();
    // A sample at the draft size, so the change shows before Apply.
    egui::Frame::NONE
        .fill(palette().bg_code)
        .inner_margin(egui::Margin::symmetric(tokens::S3 as i8, tokens::S1 as i8))
        .show(ui, |ui| {
            ui.with_layout(Layout::left_to_right(Align::Min), |ui| {
                let size = draft.code_size();
                ui.label(
                    RichText::new("100000638")
                        .font(fonts::mono(size))
                        .color(palette().observed),
                );
                ui.label(
                    RichText::new("bl")
                        .font(fonts::mono_bold(size))
                        .color(palette().keyword),
                );
                ui.label(
                    RichText::new("_compare_names(v1, v2);")
                        .font(fonts::mono(size))
                        .color(palette().code_text),
                );
            });
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input(events: Vec<egui::Event>) -> egui::RawInput {
        egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1200.0, 900.0),
            )),
            events,
            ..Default::default()
        }
    }

    fn key(key: egui::Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    fn ctx() -> Context {
        let ctx = Context::default();
        theme::install(&ctx);
        ctx
    }

    /// Run one frame of the window; the texts it drew and its action.
    fn frame(
        ctx: &Context,
        settings: &mut Settings,
        overrides: Overrides<'_>,
        open: &mut bool,
        events: Vec<egui::Event>,
    ) -> (Vec<String>, Option<SettingsAction>) {
        let mut action = None;
        let mut out = ctx.run_ui(input(events), |ui| {
            action = window(ui.ctx(), settings, overrides, open);
        });
        out.textures_delta.clear();
        let texts = out
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        (texts, action)
    }

    #[test]
    fn command_line_paths_show_with_the_override_note() {
        // Any file that exists stands in for the engine.
        #[cfg(unix)]
        let engine = Path::new("/bin/ls");
        #[cfg(windows)]
        let engine = Path::new(r"C:\Windows\System32\cmd.exe");
        let store = Path::new("/tmp/zword-cli-store");
        let overrides = Overrides {
            server: Some(engine),
            store: Some(store),
        };
        let server = effective_server("/saved/zword-mcp", overrides);
        assert_eq!(server.path, engine);
        assert_eq!(server.source, Source::CommandLine);
        assert!(server.found);
        assert_eq!(
            effective_store("/saved/store", overrides).path,
            store,
            "--store wins over the saved store"
        );

        let ctx = ctx();
        let mut settings = Settings {
            server_path: "/saved/zword-mcp".into(),
            store: "/saved/store".into(),
            ..Default::default()
        };
        let mut open = true;
        let mut texts = Vec::new();
        for _ in 0..3 {
            (texts, _) = frame(&ctx, &mut settings, overrides, &mut open, vec![]);
        }
        let want_server = format!("Using {} ({OVERRIDE_NOTE})", engine.display());
        let want_store = format!("Using /tmp/zword-cli-store ({OVERRIDE_NOTE})");
        assert!(texts.contains(&want_server), "{texts:?}");
        assert!(texts.contains(&want_store), "{texts:?}");
        // The saved values stay in the fields.
        assert!(texts.iter().any(|t| t == "/saved/zword-mcp"), "{texts:?}");

        // A long path is cut in the middle; the note stays whole.
        let long = format!("/Users/someone/{}/zword-mcp", "deep/".repeat(40));
        let overrides = Overrides {
            server: Some(Path::new(&long)),
            store: Some(store),
        };
        for _ in 0..3 {
            (texts, _) = frame(&ctx, &mut settings, overrides, &mut open, vec![]);
        }
        let line = texts
            .iter()
            .find(|t| t.starts_with("zword-mcp not found at"))
            .expect("the engine line");
        assert!(
            line.contains('…') && line.contains("/zword-mcp ("),
            "{line}"
        );
        assert!(line.ends_with(&format!("({OVERRIDE_NOTE})")), "{line}");
    }

    #[test]
    fn middle_elide_keeps_both_ends() {
        assert_eq!(middle_elide("/a/b", 10), "/a/b");
        assert_eq!(middle_elide("/abcdefghij/zword-mcp", 12), "/abc…ord-mcp");
    }

    #[test]
    fn saved_paths_name_their_source() {
        let none = Overrides::default();
        let missing = effective_server("/nonexistent/zword-mcp", none);
        assert!(!missing.found);
        assert_eq!(
            missing.line("zword-mcp"),
            "zword-mcp not found at /nonexistent/zword-mcp (this setting)"
        );
        let default = locate::default_store().display().to_string();
        assert_eq!(effective_store(&default, none).source, Source::Default);
        assert_eq!(effective_store("/a/store", none).source, Source::Setting);
        assert!(!effective_store("  ", none).found);
    }

    #[test]
    fn the_draft_is_discarded_on_close() {
        let ctx = ctx();
        let mut settings = Settings::default();
        let saved = settings.clone();
        let mut open = true;
        frame(&ctx, &mut settings, Overrides::default(), &mut open, vec![]);
        // An edit lands in the draft, not in the settings.
        let mut edited = draft(&ctx).expect("a draft while open");
        edited.jobs = 7;
        edited.code_size = 16.0;
        ctx.data_mut(|data| data.insert_temp(draft_id(), edited));
        frame(&ctx, &mut settings, Overrides::default(), &mut open, vec![]);
        assert_eq!(settings, saved);
        // Escape closes the window and drops the draft.
        let (_, action) = frame(
            &ctx,
            &mut settings,
            Overrides::default(),
            &mut open,
            vec![key(egui::Key::Escape)],
        );
        assert!(action.is_none());
        assert!(!open);
        assert!(draft(&ctx).is_none());
        assert_eq!(settings, saved);
        // Reopened, it starts from the settings again.
        open = true;
        frame(&ctx, &mut settings, Overrides::default(), &mut open, vec![]);
        assert_eq!(draft(&ctx).map(|d| d.jobs), Some(saved.jobs));
        // Closed from outside (the menu or a test): also dropped.
        let mut edited = draft(&ctx).unwrap();
        edited.jobs = 3;
        ctx.data_mut(|data| data.insert_temp(draft_id(), edited));
        open = false;
        frame(&ctx, &mut settings, Overrides::default(), &mut open, vec![]);
        assert!(draft(&ctx).is_none());
        assert_eq!(settings, saved);
    }

    #[test]
    fn apply_commits_the_draft() {
        let ctx = ctx();
        let mut settings = Settings::default();
        let mut open = true;
        frame(&ctx, &mut settings, Overrides::default(), &mut open, vec![]);
        let mut edited = draft(&ctx).unwrap();
        edited.code_size = 16.0;
        ctx.data_mut(|data| data.insert_temp(draft_id(), edited));
        frame(&ctx, &mut settings, Overrides::default(), &mut open, vec![]);
        let (_, action) = frame(
            &ctx,
            &mut settings,
            Overrides::default(),
            &mut open,
            vec![key(egui::Key::Enter)],
        );
        assert!(matches!(
            action,
            Some(SettingsAction::Apply { restart: false })
        ));
        assert_eq!(settings.code_size, 16.0);
        assert!(!open);
        assert!(draft(&ctx).is_none());
    }

    #[test]
    fn code_font_16_sets_monospace_and_code_only() {
        let ctx = ctx();
        let settings = Settings {
            code_size: 16.0,
            ..Default::default()
        };
        apply_appearance(&ctx, &settings);
        for theme in [egui::Theme::Dark, egui::Theme::Light] {
            let style = ctx.style_of(theme);
            assert_eq!(
                style.text_styles[&egui::TextStyle::Monospace],
                fonts::mono(16.0)
            );
            assert_eq!(text::code_font(&style), fonts::mono(16.0));
            assert_eq!(text::code_bold_font(&style), fonts::mono_bold(16.0));
            // The chrome stays at its size.
            assert_eq!(style.text_styles[&egui::TextStyle::Body], fonts::ui());
            assert_eq!(style.text_styles[&egui::TextStyle::Button], fonts::ui());
            assert_eq!(style.text_styles[&egui::TextStyle::Small], fonts::caption());
        }
        apply_appearance(&ctx, &Settings::default());
        assert_eq!(theme::code_size(&ctx), tokens::CODE);
    }
}
