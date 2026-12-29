// theme-lint: 0
//! Command dispatch: the menu state, this frame's commands from the menus
//! and keyboard, and running them (tab commands go to the active tab).

use super::*;

use crate::rails::{self, Rail};

impl ZwordApp {
    pub(super) fn menu_state(&self) -> MenuState {
        let ctx = &self.ctx;
        let mut state = MenuState {
            mac: shortcuts::is_mac(),
            modal: self.confirming_close(),
            typing: ctx.text_edit_focused(),
            zoom: ctx.zoom_factor(),
            functions_visible: rails::shown(ctx, Rail::Functions),
            inspector_visible: rails::shown(ctx, Rail::Inspector),
            recent: self.settings.recent.clone(),
            closed_tabs: !self.closed.is_empty(),
            files_visible: self.layout.files,
            agents_visible: self.layout.agents,
            groups: self
                .groups
                .list
                .iter()
                .map(|group| (group.id, group.name.clone()))
                .collect(),
            sessions: self
                .sessions
                .iter()
                .map(|entry| {
                    let own = self.own_tab(&entry.session_id);
                    let label = match own {
                        Some(tab) => {
                            format!("{} (this window: {})", session_label(entry), tab.label())
                        }
                        None => session_label(entry),
                    };
                    (menu::session_key(&entry.session_id), label)
                })
                .collect(),
            own_sessions: self
                .sessions
                .iter()
                .filter(|entry| self.own_tab(&entry.session_id).is_some())
                .map(|entry| menu::session_key(&entry.session_id))
                .collect(),
            tabs: self
                .tabs
                .iter()
                .enumerate()
                .map(|(index, tab)| menu::TabEntry {
                    id: tab.uid,
                    label: self.tab_label(index),
                    active: index == self.active,
                })
                .collect(),
            ..Default::default()
        };
        state.interop_busy = super::interop::busy(ctx);
        state.saving = super::interop::saving(ctx);
        if let Some(tab) = self.tabs.get(self.active) {
            tab.fill_menu_state(&mut state);
            state.code_keys = tab.find_pane().is_some();
            let noun = |kinds: Vec<&str>| menu::history_noun(&kinds).to_owned();
            state.undo = tab.history_next(false).map(noun);
            state.redo = tab.history_next(true).map(noun);
            state.active_pinned = tab.meta.pinned;
            state.active_color = tab.meta.color;
            state.active_group = tab
                .meta
                .group
                .and_then(|id| self.groups.get(id))
                .map(|group| group.collapsed);
        }
        state
    }

    /// This frame's commands from the menu bar and the keyboard. Also
    /// takes the answers of imports and exports (see `app::interop`).
    pub(super) fn commands(&mut self, ctx: &egui::Context, menus: &[menu::Menu]) -> Vec<Command> {
        self.poll_interop(ctx);
        #[cfg(feature = "qa")]
        let mut commands = std::mem::take(&mut self.scripted);
        #[cfg(not(feature = "qa"))]
        let mut commands = Vec::new();
        #[cfg(target_os = "macos")]
        {
            if let Some(native) = &mut self.native_menu {
                native.update(menus);
                commands.extend(native.take_commands());
            }
        }
        if let Some(tab) = self.tabs.get_mut(self.active) {
            commands.extend(tab.take_commands());
            commands.extend(tab.take_palette_commands());
        }
        let keys = menu::Keys::of(ctx);
        for command in ctx.input_mut(|input| menu::take_shortcuts(input, menus, keys)) {
            if !commands.contains(&command) {
                commands.push(command);
            }
        }
        self.feed_palette();
        commands
    }

    /// Give an open palette the commands, as the menus would offer them
    /// with the palette closed, and the window's tabs.
    pub(super) fn feed_palette(&mut self) {
        if !self
            .tabs
            .get(self.active)
            .is_some_and(|tab| tab.palette_open())
        {
            return;
        }
        let mut state = self.menu_state();
        state.modal = self.tabs[self.active].modal_besides_palette();
        // The palette's own field is typing: the bare keys still belong
        // to their commands.
        state.typing = false;
        let commands = crate::quick_open::palette_commands(&menu::build(&state), state.mac);
        self.tabs[self.active].set_palette(commands, state.tabs);
    }

    pub(super) fn run_command(&mut self, ctx: &egui::Context, command: Command) {
        let count = self.tabs.len();
        match command {
            Command::About => self.show_about = true,
            Command::Help => self.show_help = true,
            Command::Shortcuts => self.show_shortcuts = true,
            Command::Settings => self.show_settings = true,
            Command::Quit => self.request_quit(ctx),
            Command::Open => self.pick_files(),
            Command::OpenFirmware => self.pick_firmware(ctx),
            Command::OpenRecent(index) => {
                if let Some(path) = self.settings.recent.get(index).cloned() {
                    self.open(PathBuf::from(path));
                }
            }
            Command::AttachSession(key) => {
                if let Some(entry) = self
                    .sessions
                    .iter()
                    .find(|entry| menu::session_key(&entry.session_id) == key)
                {
                    let id = entry.session_id.clone();
                    self.attach(id);
                }
            }
            Command::DetachSession => {
                if self
                    .tabs
                    .get(self.active)
                    .is_some_and(|tab| tab.session.attached)
                {
                    self.close(self.active);
                }
            }
            Command::Cut => self.injected.push(egui::Event::Cut),
            Command::Copy => {
                // The panes copy their code selection (or the function);
                // a text field, a label or a window copies its own, and
                // an open Log copies its selected line.
                let copied = !self.show_log
                    && shortcuts::panes_have_keys(ctx)
                    && !ctx.text_edit_focused()
                    && self
                        .tabs
                        .get_mut(self.active)
                        .is_some_and(|tab| tab.copy_selection(ctx));
                if !copied {
                    self.injected.push(egui::Event::Copy);
                }
            }
            Command::Undo | Command::Redo if ctx.text_edit_focused() => {
                // The system menu took the field's own ⌘Z or ⇧⌘Z: hand it
                // back.
                let modifiers = if command == Command::Redo {
                    egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT)
                } else {
                    egui::Modifiers::COMMAND
                };
                self.injected.push(key_event(egui::Key::Z, modifiers));
            }
            Command::Paste => {
                if let Ok(text) = arboard::Clipboard::new().and_then(|mut c| c.get_text()) {
                    self.injected.push(egui::Event::Paste(text));
                }
            }
            Command::SelectAll => self
                .injected
                .push(key_event(egui::Key::A, egui::Modifiers::COMMAND)),
            Command::ShowLog => self.show_log = true,
            Command::ToggleFunctions => toggle_rail(ctx, Rail::Functions),
            Command::ToggleInspector => toggle_rail(ctx, Rail::Inspector),
            Command::ToggleFiles => self.layout.files = !self.layout.files,
            Command::ToggleAgents => self.layout.agents = !self.layout.agents,
            Command::ZoomIn | Command::ZoomOut | Command::ZoomReset => {
                let zoom = match command {
                    Command::ZoomIn => zoom_step(ctx.zoom_factor(), true),
                    Command::ZoomOut => zoom_step(ctx.zoom_factor(), false),
                    _ => 1.0,
                };
                ctx.set_zoom_factor(zoom);
                crate::theme::widgets::flash(ctx, zoom_label(zoom));
            }
            Command::CloseTab => self.close(self.active),
            Command::CloseOtherTabs => {
                self.close_tabs(
                    self.tabs
                        .iter()
                        .enumerate()
                        .filter(|(i, tab)| *i != self.active && !tab.meta.pinned)
                        .map(|(_, tab)| tab.uid)
                        .collect(),
                );
            }
            Command::ActivateTab(uid) => {
                if let Some(index) = self.tab_index(uid) {
                    self.activate(index);
                }
            }
            Command::ReopenClosedTab => self.reopen_closed(),
            Command::PinTab if count > 0 => self.toggle_pin(self.active),
            Command::TagColor(color) if count > 0 => self.tabs[self.active].meta.color = color,
            Command::NewGroup if count > 0 => self.new_group(self.active),
            Command::AddToGroup(id) if count > 0 => {
                if self.groups.get(id).is_some() {
                    self.set_group(self.active, Some(id));
                }
            }
            Command::RemoveFromGroup if count > 0 => self.set_group(self.active, None),
            Command::ToggleGroupCollapsed | Command::CloseGroup if count > 0 => {
                if let Some(id) = self.tabs[self.active].meta.group {
                    if command == Command::CloseGroup {
                        self.close_group(id);
                    } else {
                        self.strip_action(StripAction::ToggleGroup(id));
                    }
                }
            }
            Command::TabNumber(n) if count > 0 => {
                self.activate(if n >= 9 {
                    count - 1
                } else {
                    n.saturating_sub(1)
                });
            }
            Command::QuickOpen | Command::CommandPalette | Command::GoToAddress => {
                if let Some(tab) = self.tabs.get_mut(self.active) {
                    tab.run_command(ctx, command);
                }
                // Listed from the first frame the palette shows.
                self.feed_palette();
            }
            Command::CancelSave => self.cancel_save(ctx),
            Command::SavePseudocode
            | Command::SaveAllPseudocode
            | Command::ImportInterop
            | Command::ImportAnnotations
            | Command::LoadDebugInfo
            | Command::ExportAnnotations
            | Command::ExportInterop(_)
            | Command::ApplySignatures => self.run_interop(ctx, command),
            Command::NextTab if count > 1 => self.cycle_to((self.active + 1) % count),
            Command::PreviousTab if count > 1 => self.cycle_to((self.active + count - 1) % count),
            other => {
                if let Some(tab) = self.tabs.get_mut(self.active) {
                    tab.run_command(ctx, other);
                }
            }
        }
    }
}

use crate::menu::zoom_step;

/// A key press with `modifiers`, as the keyboard sends it.
fn key_event(key: egui::Key, modifiers: egui::Modifiers) -> egui::Event {
    egui::Event::Key {
        key,
        physical_key: Some(key),
        pressed: true,
        repeat: false,
        modifiers,
    }
}

/// "Zoom 125%".
pub(crate) fn zoom_label(zoom: f32) -> String {
    format!("Zoom {:.0}%", zoom * 100.0)
}

/// View > Functions Sidebar or Inspector: a pane the user folded to its
/// strip opens; otherwise the pane is shown or hidden.
fn toggle_rail(ctx: &egui::Context, rail: Rail) {
    if rails::shown(ctx, rail) && crate::pane_layout::user_folded(ctx, rail) {
        crate::pane_layout::unfold(ctx, rail);
    } else {
        rails::toggle(ctx, rail);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zoom_commands_flash_the_level() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        assert_eq!(zoom_label(0.67), "Zoom 67%");
        assert_eq!(zoom_label(1.25), "Zoom 125%");
        let mut app = ZwordApp::with_context(&ctx, Settings::default(), LaunchOptions::default());
        // The zoom takes effect at the start of the next pass.
        let mut pass = |command: Option<Command>| {
            let mut out = ctx.run_ui(Default::default(), |ui| {
                if let Some(command) = command {
                    app.run_command(ui.ctx(), command);
                }
            });
            out.textures_delta.clear();
        };
        pass(Some(Command::ZoomIn));
        pass(None);
        assert_eq!(ctx.zoom_factor(), 1.1);
        assert_eq!(
            crate::theme::widgets::flash_text(&ctx).as_deref(),
            Some("Zoom 110%")
        );
        pass(Some(Command::ZoomReset));
        pass(None);
        assert_eq!(ctx.zoom_factor(), 1.0);
        assert_eq!(
            crate::theme::widgets::flash_text(&ctx).as_deref(),
            Some("Zoom 100%")
        );
    }

    /// One pass of `app`'s dialogs at 800 x 600, the pointer at the
    /// bottom left.
    fn dialogs_pass(ctx: &egui::Context, app: &mut ZwordApp) {
        let menus = menu::build(&app.menu_state());
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(800.0, 600.0),
            )),
            events: vec![egui::Event::PointerMoved(egui::pos2(10.0, 590.0))],
            ..Default::default()
        };
        let mut out = ctx.run_ui(input, |ui| app.dialogs(ui.ctx(), &menus));
        out.textures_delta.clear();
    }

    #[test]
    fn settings_shortcuts_and_about_keep_the_keys_from_the_panes() {
        for command in [Command::Settings, Command::Shortcuts, Command::About] {
            let ctx = egui::Context::default();
            crate::theme::install(&ctx);
            let mut app =
                ZwordApp::with_context(&ctx, Settings::default(), LaunchOptions::default());
            dialogs_pass(&ctx, &mut app);
            assert!(
                shortcuts::panes_have_keys(&ctx),
                "{command:?}: nothing open"
            );
            app.run_command(&ctx, command);
            for _ in 0..3 {
                dialogs_pass(&ctx, &mut app);
            }
            assert!(
                !shortcuts::panes_have_keys(&ctx),
                "{command:?} in front keeps the keys"
            );
        }
        // The Log is a tool window: the panes keep their keys.
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut app = ZwordApp::with_context(&ctx, Settings::default(), LaunchOptions::default());
        app.run_command(&ctx, Command::ShowLog);
        for _ in 0..3 {
            dialogs_pass(&ctx, &mut app);
        }
        assert!(shortcuts::panes_have_keys(&ctx));
    }

    #[test]
    fn copy_and_undo_go_to_the_field_or_the_panes() {
        let ctx = egui::Context::default();
        let mut app = ZwordApp::with_context(&ctx, Settings::default(), LaunchOptions::default());
        // No code to copy: the copy goes to whatever has the selection.
        app.run_command(&ctx, Command::Copy);
        assert_eq!(app.injected, [egui::Event::Copy]);
        app.injected.clear();
        // The system menu took a field's ⌘Z and ⇧⌘Z: they go back to it.
        let mut text = String::new();
        for _ in 0..3 {
            let mut out = ctx.run_ui(Default::default(), |ui| {
                ui.text_edit_singleline(&mut text).request_focus();
            });
            out.textures_delta.clear();
        }
        app.run_command(&ctx, Command::Undo);
        app.run_command(&ctx, Command::Redo);
        assert_eq!(
            app.injected,
            [
                key_event(egui::Key::Z, egui::Modifiers::COMMAND),
                key_event(
                    egui::Key::Z,
                    egui::Modifiers::COMMAND.plus(egui::Modifiers::SHIFT)
                ),
            ]
        );
    }

    #[test]
    fn the_menu_state_reads_zoom_typing_and_rails() {
        let ctx = egui::Context::default();
        let mut app = ZwordApp::with_context(&ctx, Settings::default(), LaunchOptions::default());
        let state = app.menu_state();
        assert_eq!(state.zoom, 1.0);
        assert!(!state.typing);
        assert!(state.functions_visible && state.inspector_visible);
        app.run_command(&ctx, Command::ToggleInspector);
        assert!(!app.menu_state().inspector_visible);
        app.run_command(&ctx, Command::ToggleFunctions);
        assert!(!app.menu_state().functions_visible);
        app.run_command(&ctx, Command::ToggleInspector);
        assert!(app.menu_state().inspector_visible);
    }

    /// A tab that looks loaded, without a server.
    fn loaded(app: &ZwordApp, path: &str, id: char) -> Tab {
        let mut tab = Tab::new(&app.ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from(path), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some(id.to_string().repeat(64));
        tab
    }

    /// One frame as `ZwordApp::ui` runs it, minus the panels: commands,
    /// then the active tab's windows (the palette).
    fn palette_frame(ctx: &egui::Context, app: &mut ZwordApp, events: Vec<egui::Event>) {
        let mut out = ctx.run_ui(
            egui::RawInput {
                events,
                ..Default::default()
            },
            |ui| {
                let ctx = ui.ctx().clone();
                let menus = menu::build(&app.menu_state());
                for command in app.commands(&ctx, &menus) {
                    app.run_command(&ctx, command);
                }
                let active = app.active;
                if let Some(tab) = app.tabs.get_mut(active) {
                    tab.windows(&ctx);
                }
            },
        );
        out.textures_delta.clear();
    }

    fn enter() -> egui::Event {
        key_event(egui::Key::Enter, egui::Modifiers::NONE)
    }

    #[test]
    fn the_palette_runs_commands_and_shows_tabs() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut app = ZwordApp::with_context(&ctx, Settings::default(), LaunchOptions::default());
        app.tabs.push(loaded(&app, "/samples/ls", 'a'));
        app.tabs.push(loaded(&app, "/samples/cat", 'b'));
        app.active = 0;
        assert!(rails::shown(&ctx, Rail::Inspector));
        // ⇧⌘P: the palette, listing the commands from its first frame.
        app.run_command(&ctx, Command::CommandPalette);
        assert!(app.tabs[0].palette_open());
        palette_frame(&ctx, &mut app, Vec::new());
        palette_frame(
            &ctx,
            &mut app,
            vec![egui::Event::Text("toggle inspector".into())],
        );
        palette_frame(&ctx, &mut app, vec![enter()]);
        assert!(!app.tabs[0].palette_open());
        // The pick runs as the menu item does, on the next frame.
        palette_frame(&ctx, &mut app, Vec::new());
        assert!(!rails::shown(&ctx, Rail::Inspector));
        // Quick Open: a tab's name shows that tab.
        app.run_command(&ctx, Command::QuickOpen);
        palette_frame(&ctx, &mut app, Vec::new());
        palette_frame(&ctx, &mut app, vec![egui::Event::Text("cat".into())]);
        palette_frame(&ctx, &mut app, vec![enter()]);
        palette_frame(&ctx, &mut app, Vec::new());
        assert_eq!(app.active, 1);
    }
}
