// theme-lint: 0
//! One frame of the window: the eframe entry points, the menu bar and
//! tab strip, side panels, the start screen, dropped files, the QA script
//! hook and repaint scheduling. The detached windows are in `windows.rs`.

use super::windows::Detachable;
use super::*;
use crate::pane_layout;
use crate::rails::Rail;
use crate::i18n;
use crate::theme::{palette, fonts, text, tokens, widgets};

impl ZwordApp {
    pub(super) fn status_extra(&self) -> status_bar::Extra {
        let Some(tab) = self.tabs.get(self.active) else {
            let store = self
                .options
                .store
                .as_deref()
                .unwrap_or_else(|| Path::new(self.settings.store.trim()));
            let scope = if store == locate::default_store() {
                "Shared store"
            } else {
                "Custom store"
            };
            let tip = format!(
                "Analysis is shared by clients using this folder.\n{}\nChoose another folder in Settings to keep it separate. A private session only hides the connection.",
                text::display_label(&store.display().to_string())
            );
            return status_bar::Extra {
                store: Some((scope, tip)),
                ..Default::default()
            };
        };
        let loaded = self
            .tabs
            .iter()
            .filter(|tab| tab.dormant.is_none() && tab.waiting_session.is_none())
            .count();
        status_bar::Extra {
            store: None,
            agents: tab.agents_here,
            analysis: tab.binary_id().map(|_| {
                let (text, tone) = tab.analysis_summary();
                (
                    text,
                    matches!(
                        tone,
                        crate::views::file_summary::Tone::Warn
                            | crate::views::file_summary::Tone::Bad
                    ),
                )
            }),
            tabs: (self.tabs.len() > 1).then(|| {
                if i18n::is_chinese() {
                    format!("已加载 {loaded}/{} 个标签页", self.tabs.len())
                } else {
                    format!("{loaded} of {} tabs loaded", self.tabs.len())
                }
            }),
        }
    }

    /// A launch without a file has no tab to drive the screenshot script.
    /// Wait for the first layout passes, keeping scripted persistence off.
    fn capture_start(&mut self, ctx: &egui::Context) {
        let Some(path) = self.options.screenshot.as_ref() else {
            return;
        };
        if self.home_capture_requested
            || self.options.file.is_some()
            || self.options.attach.is_some()
        {
            return;
        }
        if ctx.cumulative_pass_nr() < 2 {
            ctx.request_repaint();
            return;
        }
        self.home_capture_requested = true;
        crate::screenshot::save_and_close(ctx, path.clone());
    }

    /// Keep the launch action in the visual centre of an empty workspace.
    /// Populated lists scroll together on short or zoomed windows.
    pub(super) fn start_screen(&mut self, ui: &mut Ui) {
        let width = ui.available_width().min(START_WIDTH);
        let available = ui.available_height();
        let rows = self.settings.recent.len().min(8) + self.sessions.len();
        let height = if rows == 0 {
            218.0
        } else {
            270.0 + rows as f32 * 26.0
        };
        let inset = ((available - height) * 0.43).max(0.0);
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.add_space(inset);
                ui.vertical_centered(|ui| {
                    ui.set_max_width(width);
                    self.start_sections(ui);
                });
            });
    }

    pub(super) fn start_sections(&mut self, ui: &mut Ui) {
        ui.spacing_mut().item_spacing.y = tokens::S2;
        let texture = ui
            .ctx()
            .data_mut(|data| data.get_temp::<egui::TextureHandle>(egui::Id::unique("start_mark")))
            .or_else(|| {
                let mark = eframe::icon_data::from_png_bytes(include_bytes!(
                    "../../assets/zword-window.png"
                ))
                .ok()?;
                let image = egui::ColorImage::from_rgba_unmultiplied(
                    [mark.width as usize, mark.height as usize],
                    &mark.rgba,
                );
                let handle = ui
                    .ctx()
                    .load_texture("Zword", image, egui::TextureOptions::LINEAR);
                ui.ctx().data_mut(|data| {
                    data.insert_temp(egui::Id::unique("start_mark"), handle.clone())
                });
                Some(handle)
            });
        if let Some(mark) = texture {
            ui.image((mark.id(), egui::Vec2::splat(80.0)));
        }
        ui.label(
            RichText::new("Zword")
                .font(fonts::sans_semibold(29.0))
                .color(palette().text_strong),
        );
        ui.add_space(tokens::S6);
        let shortcut = shortcuts::native(shortcuts::OPEN);
        let open = ui.add_sized(
            [196.0_f32.min(ui.available_width()), 38.0],
            egui::Button::new(
                RichText::new(i18n::tr("Open a binary…"))
                    .font(fonts::sans_semibold(14.0))
                    .color(palette().bg_code),
            )
            .fill(palette().text_strong)
            .stroke(egui::Stroke::NONE)
            .corner_radius(5.0),
        );
        widgets::focus_ring(ui, &open);
        if open
            .on_hover_text(if i18n::is_chinese() {
                format!("打开二进制文件（{shortcut}）")
            } else {
                format!("Open a binary ({shortcut})")
            })
            .clicked()
        {
            self.pick_files();
        }
        ui.add_space(tokens::S2);
        ui.label(
            text::ui(if i18n::is_chinese() {
                format!("将文件拖放到此处，或按 {shortcut}")
            } else {
                format!("Drop files here or press {shortcut}")
            })
            .color(palette().text_muted),
        );
        if let Some(error) = &self.home.activity.last_error {
            ui.add_space(tokens::S5);
            ui.label(text::ui(error).color(palette().bad));
            if ui.add(widgets::action("Engine settings…")).clicked() {
                self.show_settings = true;
            }
        }
        if self.settings.recent.is_empty()
            && self.sessions.is_empty()
            && self.discovery_error.is_none()
        {
            return;
        }
        ui.add_space(tokens::S6);
        ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
            self.start_lists(ui);
        });
    }

    pub(super) fn start_lists(&mut self, ui: &mut Ui) {
        let recent = self.settings.recent.clone();
        if !recent.is_empty() {
            ui.add_space(tokens::S5);
            section(ui, "Recent");
            let mut chosen = None;
            for name in recent.into_iter().take(8) {
                ui.horizontal(|ui| {
                    let path = PathBuf::from(&name);
                    let folder = path
                        .parent()
                        .and_then(|folder| folder.file_name())
                        .map(|folder| folder.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let name_width = ui.available_width() * 0.64;
                    let tip = text::display_label(&name);
                    let file = ui
                        .allocate_ui(egui::vec2(name_width, 23.0), |ui| {
                            ui.set_min_width(name_width);
                            ui.add(
                                widgets::action(&text::display_label(&crate::tab::file_label(
                                    &path,
                                )))
                                .truncate(),
                            )
                        })
                        .inner;
                    widgets::focus_ring(ui, &file);
                    if file.on_hover_text(&tip).clicked() {
                        chosen = Some(path);
                    }
                    ui.add(
                        egui::Label::new(text::caption(text::display_label(&folder))).truncate(),
                    )
                    .on_hover_text(tip);
                });
            }
            if let Some(path) = chosen {
                self.open(path);
            }
        }
        if self.sessions.is_empty() && self.discovery_error.is_none() {
            return;
        }
        ui.add_space(tokens::S5);
        let mut refresh = false;
        ui.horizontal(|ui| {
            ui.label(text::header("Active sessions"));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                refresh = ui
                    .add(widgets::small_action("Refresh"))
                    .on_hover_text(i18n::tr("Look for agent sessions again"))
                    .clicked();
            });
        });
        widgets::rule(ui);
        let mut chosen = None;
        for entry in &self.sessions {
            let label = session_label(entry);
            let session = ui.add(widgets::action(&label));
            widgets::focus_ring(ui, &session);
            if session
                .on_hover_text(if i18n::is_chinese() {
                    format!(
                        "{}，{}。点击连接。",
                        text::counted(entry.clients.len(), "client", "clients"),
                        text::counted(entry.open_binaries.len(), "artifact", "artifacts")
                    )
                } else {
                    format!(
                        "{}, {}. Click to attach.",
                        text::counted(entry.clients.len(), "client", "clients"),
                        text::counted(entry.open_binaries.len(), "artifact", "artifacts")
                    )
                })
                .clicked()
            {
                chosen = Some(entry.session_id.clone());
            }
        }
        if let Some(id) = chosen {
            self.attach(id);
        } else if self.sessions.is_empty() {
            let label = if self.discovery_error.is_some() {
                "Sessions unavailable"
            } else {
                "No active sessions"
            };
            ui.label(text::caption(label))
                .on_hover_text(self.discovery_error.as_deref().unwrap_or_default());
        }
        if refresh {
            self.discovery.discover_sessions();
        }
    }

    /// Feed this frame's scripted input and run its menu, dump, shot and
    /// quit steps.
    #[cfg(feature = "qa")]
    pub(super) fn run_qa_script(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        let windows = self.open_windows();
        let Some(script) = self.qa.as_mut() else {
            return;
        };
        let output = script.feed(raw_input, Instant::now());
        if let Some(path) = output.menu_dump {
            #[cfg(target_os = "macos")]
            let text = crate::menu_native::describe_main_menu();
            #[cfg(not(target_os = "macos"))]
            let text = "no system menu bar on this platform".to_owned();
            match std::fs::write(&path, text) {
                Ok(()) => eprintln!("QA menu bar saved to {}", path.display()),
                Err(error) => eprintln!("QA menu dump: {error}"),
            }
        }
        if let Some(id) = output.menu {
            match Command::from_id(&id) {
                Some(command) => self.scripted.push(command),
                None => eprintln!("QA script: no menu command {id}"),
            }
        }
        if let Some(path) = output.shot {
            // Each detached window is shot too, beside the main one:
            // `05-graph.png` and `05-graph-agents.png`.
            for window in windows {
                let shot = window_shot_path(&path, window.title());
                let info = ctx.input_for(window.viewport_id(), |input| input.viewport().outer_rect);
                if let Some(rect) = info {
                    eprintln!(
                        "QA window {} at {:.0},{:.0} {:.0}x{:.0}",
                        window.title(),
                        rect.left(),
                        rect.top(),
                        rect.width(),
                        rect.height()
                    );
                }
                ctx.send_viewport_cmd_to(
                    window.viewport_id(),
                    egui::ViewportCommand::Screenshot(egui::ScreenshotCallback::new(
                        move |image| match crate::screenshot::save_png(&shot, &image) {
                            Ok(()) => eprintln!("QA screenshot saved to {}", shot.display()),
                            Err(error) => eprintln!("QA screenshot: {error}"),
                        },
                    )),
                );
            }
            ctx.request_screenshot(
                move |image| match crate::screenshot::save_png(&path, &image) {
                    Ok(()) => eprintln!("QA screenshot saved to {}", path.display()),
                    Err(error) => eprintln!("QA screenshot: {error}"),
                },
            );
        }
        if output.quit {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if script.finished() {
            self.qa = None;
        } else {
            ctx.request_repaint_after(Duration::from_millis(30));
        }
    }

    /// Remember where the window is, for the next launch.
    pub(super) fn track_window(&mut self, frame: &eframe::Frame) {
        if let Some(window) = frame.winit_window()
            && !window.is_maximized()
            && window.is_minimized() != Some(true)
            && let Ok(position) = window.outer_position()
        {
            let size = window.outer_size();
            self.window = Some(WindowBounds {
                x: position.x,
                y: position.y,
                width: size.width,
                height: size.height,
            });
        }
    }

    pub(super) fn open_dropped(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .map(|f| f.path().to_path_buf())
                .filter(|p| !p.as_os_str().is_empty())
                .collect()
        });
        if !dropped.is_empty() {
            self.open_many(dropped);
        }
    }

    /// The in-window menus (not on macOS) with the active tab's toolbar,
    /// then the tab strip.
    pub(super) fn menu_bar_and_strip(
        &mut self,
        ui: &mut Ui,
        menus: &[menu::Menu],
        commands: &mut Vec<Command>,
    ) {
        // On macOS the menus are in the system menu bar: with no tab there
        // is no toolbar either, so no empty bar.
        if self.tabs.is_empty() && shortcuts::is_mac() {
            return;
        }
        egui::Panel::top("menu").show(ui, |ui| {
            egui::MenuBar::new().ui(ui, |ui| {
                if !shortcuts::is_mac() {
                    if let Some(command) = menu::show(ui, menus) {
                        commands.push(command);
                    }
                    if !self.tabs.is_empty() {
                        widgets::vrule(ui);
                    }
                }
                if let Some(tab) = self.tabs.get_mut(self.active) {
                    tab.toolbar(ui);
                }
            });
        });
        if self.tabs.is_empty() {
            return;
        }
        let tabs = self.strip_tabs();
        let groups = self.strip_groups();
        let mut actions = Vec::new();
        egui::Panel::top("tab_strip")
            .frame(egui::Frame::NONE.fill(ui.visuals().panel_fill))
            .show(ui, |ui| {
                actions = tab_strip::show(ui, &tabs, &groups, &mut self.strip);
            });
        for action in actions {
            self.strip_action(action);
        }
    }

    /// The Files sidebar on the left (View > Files). A row's menu is the
    /// tab strip's tab menu, and its picks act as they do in the strip.
    pub(super) fn files_sidebar(&mut self, ui: &mut Ui) {
        if !self.layout.files || self.tabs.is_empty() {
            return;
        }
        let rows = self.file_rows();
        let groups: Vec<FileGroup> = self
            .groups
            .list
            .iter()
            .map(|group| FileGroup {
                id: group.id,
                name: group.name.clone(),
                color: group.color,
            })
            .collect();
        let mut actions = Vec::new();
        egui::Panel::left("files_sidebar")
            .resizable(true)
            .default_size(220.0)
            .min_size(160.0)
            .max_size(480.0)
            .show(ui, |ui| {
                actions =
                    files_sidebar::show(ui, &rows, &groups, self.layout.arrange, &mut self.files);
            });
        for action in actions {
            match action {
                FilesAction::Activate(index) => self.activate(index),
                FilesAction::Close(index) => self.close(index),
                FilesAction::Arrange(arrange) => self.layout.arrange = arrange,
                FilesAction::Tab(action) => self.strip_action(action),
            }
        }
    }

    /// Run one command: a detached window or split view's own, a key the
    /// pinned pseudocode takes, else the app's.
    pub(super) fn dispatch(&mut self, ctx: &egui::Context, command: Command) {
        if self.window_command(ctx, command) {
            return;
        }
        let log_dialog = self.show_log && !self.window_detached(Detachable::Log);
        let field = command == Command::Copy && (ctx.text_edit_focused() || log_dialog);
        if !field
            && let Some(tab) = self.tabs.get_mut(self.active)
            && tab.pinned_command(ctx, command)
        {
            return;
        }
        // A Log in its own window leaves ⌘C in this one to the code.
        if command == Command::Copy && self.show_log && !log_dialog {
            self.show_log = false;
            self.run_command(ctx, command);
            self.show_log = true;
            return;
        }
        self.run_command(ctx, command);
    }

    pub(super) fn schedule_repaints(&mut self, ctx: &egui::Context) {
        // Keep polling while background work runs (events also wake us).
        if self.tabs.iter().any(Tab::busy) {
            ctx.request_repaint_after(Duration::from_millis(100));
        }
        // Sessions come and go and agents open files: look again now and
        // then (more often while the Agents sidebar is open).
        let every = Duration::from_secs(if self.layout.agents { 2 } else { 5 });
        if self.discovered_at.is_none_or(|at| at.elapsed() > every) {
            self.discovered_at = Some(Instant::now());
            self.discovery.discover_sessions();
        }
        ctx.request_repaint_after(every);
        if self.tabs.iter().any(|tab| tab.agent_pulse() > 0.0) {
            ctx.request_repaint_after(Duration::from_millis(50));
        }
    }
}

/// `shot.png` → `shot-agents.png`, for a detached window's QA shot.
#[cfg(feature = "qa")]
fn window_shot_path(shot: &Path, title: &str) -> PathBuf {
    let stem = shot
        .file_stem()
        .map(|stem| stem.to_string_lossy().into_owned())
        .unwrap_or_default();
    shot.with_file_name(format!("{stem}-{}.png", title.to_lowercase()))
}

/// This frame has a Copy (⌘C or Edit > Copy) that no text field takes.
pub(super) fn copy_requested(ctx: &egui::Context) -> bool {
    !ctx.text_edit_focused()
        && ctx.input(|input| {
            input
                .events
                .iter()
                .any(|event| matches!(event, egui::Event::Copy))
        })
}

/// A start-screen section header: HEADER text over a 1px rule.
fn section(ui: &mut Ui, title: &str) {
    ui.label(text::header(title));
    widgets::rule(ui);
}

/// "Drop to open 3 files".
pub(super) fn drop_label(files: usize) -> String {
    if i18n::is_chinese() {
        format!("拖放以打开 {}", text::counted(files, "file", "files"))
    } else {
        format!("Drop to open {}", text::counted(files, "file", "files"))
    }
}

/// While files are dragged over the window: dim it, outline it in
/// `focus` and say how many files a drop opens.
pub(super) fn drop_overlay(ctx: &egui::Context) {
    let files = ctx.input(|input| input.raw.hovered_files.len());
    if files == 0 {
        return;
    }
    let painter = ctx.layer_painter(egui::LayerId::new(
        egui::Order::Foreground,
        egui::Id::unique("drop_overlay"),
    ));
    paint_drop_overlay(&painter, ctx.content_rect(), files);
}

fn paint_drop_overlay(painter: &egui::Painter, rect: egui::Rect, files: usize) {
    painter.rect_filled(rect, 0.0, palette().bg_code.gamma_multiply(0.86));
    painter.rect_stroke(
        rect.shrink(tokens::S4),
        0.0,
        egui::Stroke::new(tokens::HAIRLINE, palette().focus),
        egui::StrokeKind::Inside,
    );
    painter.text(
        rect.center(),
        egui::Align2::CENTER_CENTER,
        drop_label(files),
        fonts::header(),
        palette().text_strong,
    );
}

impl eframe::App for ZwordApp {
    #[cfg(feature = "qa")]
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        // A covered window gets no egui pass, and a script's input and
        // captures need one.
        if self.qa.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
            // The detached windows too: one may cover another.
            for window in self.open_windows() {
                ctx.send_viewport_cmd_to(
                    window.viewport_id(),
                    egui::ViewportCommand::RequestPaintWhileHidden,
                );
            }
            ctx.request_repaint_after(Duration::from_millis(30));
        }
    }

    fn raw_input_hook(&mut self, ctx: &egui::Context, raw_input: &mut egui::RawInput) {
        // eframe calls this for each detached window's pass too: the edits
        // the menu injects, and a QA script's input, are the main window's.
        if raw_input.viewport_id != egui::ViewportId::ROOT {
            return;
        }
        raw_input.events.append(&mut self.injected);
        #[cfg(feature = "qa")]
        self.run_qa_script(ctx, raw_input);
        #[cfg(not(feature = "qa"))]
        let _ = ctx;
    }

    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.track_window(frame);
        self.zoom = ctx.zoom_factor();
        crate::i18n::set_language(self.settings.language);
        settings::apply_appearance(&ctx, &self.settings);
        crate::views::debug::publish_settings(&ctx, &self.settings);
        self.poll_discovery();
        self.poll_tabs(&ctx);
        self.open_dropped(&ctx);

        self.refresh_agent_counts();
        let mut state = self.menu_state();
        self.fill_window_menu_state(&mut state);
        let menus = menu::build(&state);
        let mut commands = self.commands(&ctx, &menus);
        if let Some(tab) = self.tabs.get_mut(self.active) {
            // The pinned pseudocode takes its keys before the tab's own.
            tab.pinned_keys(&ctx);
            tab.frame(&ctx);
        }
        self.menu_bar_and_strip(ui, &menus, &mut commands);
        // Dialogs open below the toolbar and tab strip.
        crate::theme::widgets::set_chrome_bottom(&ctx, ui.available_rect_before_wrap().top());
        for command in commands {
            self.dispatch(&ctx, command);
        }
        self.refresh_agent_counts();
        let active = self.active;
        let extra = self.status_extra();
        egui::Panel::bottom("status").show(ui, |ui| match self.tabs.get_mut(active) {
            Some(tab) => status_bar::show(ui, &mut tab.state, &mut self.show_log, &extra),
            None => status_bar::show(ui, &mut self.home, &mut self.show_log, &extra),
        });
        self.files_sidebar(ui);
        // In its own window, the Agents pane leaves the main one.
        if !self.window_detached(Detachable::Agents) {
            self.agents_sidebar(ui);
        }
        let active = self.active;
        let log_detached = self.window_detached(Detachable::Log);
        if let Some(tab) = self.tabs.get_mut(active) {
            // The code pane keeps MIN_CENTER: the side panes shrink, then
            // fold, before it narrows.
            let plan = pane_layout::plan(&ctx, ui.available_width(), tab.has_inspector());
            pane_layout::side_panel(ui, Rail::Functions, plan.functions, |ui| {
                // Widget state (scroll offsets, filters, the marked word,
                // listing caches) belongs to this tab, not to whichever
                // tab is drawn next in the same place.
                ui.push_id(("tab", tab.uid), |ui| tab.function_rail(ui));
            });
            // Flush: the panes draw their own surfaces and insets.
            egui::CentralPanel::default()
                .frame(egui::Frame::NONE.fill(palette().bg_panel))
                .show(ui, |ui| {
                    ui.push_id(("tab", tab.uid), |ui| tab.panes_with(ui, plan.inspector));
                });
            tab.track_code_selection(&ctx);
            // Copy (⌘C, Edit > Copy) takes the code selection, unless a
            // text field has the keyboard or the Log (which copies its
            // selected line) is open.
            if copy_requested(&ctx)
                && (!self.show_log || log_detached)
                && !tab.pinned_command(&ctx, Command::Copy)
            {
                tab.copy_selection(&ctx);
            }
            tab.windows(&ctx);
        } else {
            egui::CentralPanel::default()
                .frame(
                    egui::Frame::central_panel(ui.style())
                        .fill(palette().bg_code)
                        .inner_margin(egui::Margin::symmetric(tokens::S6 as i8, tokens::S5 as i8)),
                )
                .show(ui, |ui| self.start_screen(ui));
            self.capture_start(&ctx);
        }
        // A Log in its own window is not also a dialog.
        let log = self.show_log;
        self.show_log &= !log_detached;
        self.dialogs(&ctx, &menus);
        self.show_log = if log_detached { log } else { self.show_log };
        self.take_window_requests();
        self.detached_windows(&ctx, frame);
        drop_overlay(&ctx);
        self.guard_window_close(&ctx);
        self.schedule_repaints(&ctx);
    }

    fn save(&mut self, storage: &mut dyn eframe::Storage) {
        self.save_state(storage);
    }

    /// After the last save: stop every tab's server (see
    /// [`ZwordApp::exit`]).
    fn on_exit(&mut self, _gl: Option<&eframe::glow::Context>) {
        self.exit();
    }

    fn persist_egui_memory(&self) -> bool {
        self.options.screenshot.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_screen_screenshot_requests_capture_without_a_tab() {
        let ctx = egui::Context::default();
        let options = LaunchOptions {
            screenshot: Some("home.png".into()),
            ..Default::default()
        };
        let mut app = ZwordApp::with_context(&ctx, Settings::default(), options);
        let mut requests = 0;
        for _ in 0..5 {
            let mut output = ctx.run_ui(Default::default(), |ui| app.capture_start(ui.ctx()));
            output.textures_delta.clear();
            requests += output.viewport_output[&egui::ViewportId::ROOT]
                .commands
                .iter()
                .filter(|cmd| matches!(cmd, egui::ViewportCommand::Screenshot(_)))
                .count();
        }
        assert_eq!(requests, 1);
        assert!(app.options.screenshot.is_some());
    }

    #[test]
    fn hovered_files_show_the_drop_overlay() {
        assert_eq!(drop_label(1), "Drop to open 1 file");
        assert_eq!(drop_label(3), "Drop to open 3 files");
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1000.0, 700.0));
        let input = |files: usize| egui::RawInput {
            screen_rect: Some(screen),
            hovered_files: vec![egui::HoveredFile::default(); files],
            ..Default::default()
        };
        let mut out = ctx.run_ui(input(2), |ui| drop_overlay(ui.ctx()));
        out.textures_delta.clear();
        let texts: Vec<String> = out
            .shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect();
        assert_eq!(texts, ["Drop to open 2 files"]);
        // The dim covers the window; the outline is the 1px focus color.
        assert!(out.shapes.iter().any(|clipped| matches!(
            &clipped.shape,
            egui::Shape::Rect(rect) if rect.rect == screen && rect.fill != egui::Color32::TRANSPARENT
        )));
        assert!(out.shapes.iter().any(|clipped| matches!(
            &clipped.shape,
            egui::Shape::Rect(rect)
                if rect.stroke == egui::Stroke::new(tokens::HAIRLINE, palette().focus)
        )));
        // Nothing while no file is dragged over.
        let mut out = ctx.run_ui(input(0), |ui| drop_overlay(ui.ctx()));
        out.textures_delta.clear();
        assert!(out.shapes.is_empty());
    }

    #[test]
    fn copy_goes_to_the_code_unless_a_field_has_the_keyboard() {
        let ctx = egui::Context::default();
        let run = |events: Vec<egui::Event>, field: bool| {
            let mut requested = false;
            let mut text = String::from("abc");
            let mut out = ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ui| {
                    let edit = ui.text_edit_singleline(&mut text);
                    if field {
                        edit.request_focus();
                    } else {
                        edit.surrender_focus();
                    }
                    requested = copy_requested(ui.ctx());
                },
            );
            out.textures_delta.clear();
            requested
        };
        assert!(!run(Vec::new(), false));
        assert!(run(vec![egui::Event::Copy], false));
        run(Vec::new(), true);
        assert!(!run(vec![egui::Event::Copy], true));
    }
}
