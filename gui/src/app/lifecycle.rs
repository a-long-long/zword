// theme-lint: 0
//! Starting and stopping: launch and restore of the saved tabs, polling
//! every tab each frame, saving state and shutting down.

use super::*;
use crate::analysis_job;
use crate::tab::{ANALYSIS_DWELL, LOAD_DWELL};
use crate::theme::widgets;

/// Store identities, not positions. A batch is all-or-nothing, including
/// when a tab has moved since the close was requested.
#[derive(Clone)]
enum CloseTarget {
    Window,
    Tabs(Vec<u64>),
    Restart(u64),
}

impl CloseTarget {
    fn includes(&self, uid: u64) -> bool {
        match self {
            Self::Window => true,
            Self::Tabs(ids) => ids.contains(&uid),
            Self::Restart(id) => *id == uid,
        }
    }
}

#[derive(Clone)]
struct ClosePrompt {
    target: CloseTarget,
    /// Only a prompt that explicitly mentioned an outstanding save can
    /// interrupt one. Normal discard confirmation never grants that.
    interrupt: bool,
}

fn close_prompt_id() -> egui::Id {
    egui::Id::unique("zword.discard_edits")
}

/// The user acted in the tab this frame: a click below the toolbar and tab
/// strip, or a key without Cmd, Ctrl or Alt (those may be cycling tabs).
fn acted_in_tab(ctx: &egui::Context) -> bool {
    let top = crate::theme::widgets::chrome_bottom(ctx);
    ctx.input(|input| {
        let clicked = input.pointer.any_pressed()
            && input
                .pointer
                .press_origin()
                .is_some_and(|origin| origin.y >= top);
        clicked
            || input.events.iter().any(|event| match event {
                egui::Event::Key {
                    pressed: true,
                    modifiers,
                    ..
                } => !(modifiers.command || modifiers.ctrl || modifiers.alt),
                egui::Event::Text(_) => true,
                _ => false,
            })
    })
}

/// What is saved of `tab` for the next launch: a file with its place,
/// or an attached session by its ID (and title). None for a new tab.
fn saved_tab(tab: &Tab, zoom: f32, window: Option<WindowBounds>) -> Option<SavedTab> {
    let session = tab
        .waiting_session
        .as_ref()
        .map(|waiting| waiting.id.clone())
        .or_else(|| {
            tab.session
                .attached
                .then(|| tab.session.id.clone())
                .flatten()
        });
    if let Some(id) = session {
        return Some(SavedTab {
            session: Some(id),
            label: Some(tab.label()),
            meta: tab.meta.clone(),
            ..Default::default()
        });
    }
    if tab.session.attached {
        return None;
    }
    Some(SavedTab {
        path: tab.path()?.to_path_buf(),
        workspace: tab.workspace(zoom, window),
        meta: tab.meta.clone(),
        firmware: tab.firmware.clone(),
        ..Default::default()
    })
}

impl ZwordApp {
    /// Open what the command line asks for, or restore the saved tabs.
    pub(super) fn start(&mut self, cc: &eframe::CreationContext<'_>, options: LaunchOptions) {
        let app = self;
        let scripted = options.screenshot.is_some();
        if !scripted
            && let Some(shelf) = cc
                .storage
                .and_then(|storage| eframe::get_value(storage, SHELF_KEY))
        {
            app.shelf = shelf;
        }
        if !scripted
            && let Some(layout) = cc
                .storage
                .and_then(|storage| eframe::get_value(storage, LAYOUT_KEY))
        {
            app.layout = layout;
        }
        // The saved tab set comes back for a plain launch and for one that
        // opens files (those are added to it), not for an attach or a
        // scripted screenshot run, which also do not save it.
        let saved = (!scripted && options.attach.is_none())
            .then(|| {
                cc.storage
                    .and_then(|storage| eframe::get_value::<SavedTabs>(storage, TABS_KEY))
                    .or_else(|| {
                        // The one-document app's workspace.
                        let workspace = cc.storage.and_then(|storage| {
                            eframe::get_value::<Option<Workspace>>(storage, WORKSPACE_KEY).flatten()
                        })?;
                        Some(SavedTabs {
                            window: workspace.window,
                            tabs: vec![SavedTab {
                                path: workspace.path.clone(),
                                workspace: Some(workspace),
                                meta: TabMeta::default(),
                                ..Default::default()
                            }],
                            groups: Groups::default(),
                            active: 0,
                        })
                    })
            })
            .flatten();
        // A window saved on a display that is gone comes back onto a
        // screen.
        if let (Some(saved), Some(window)) =
            (saved.as_ref().and_then(|s| s.window), cc.winit_window())
        {
            let on_screen = window.available_monitors().any(|monitor| {
                let origin = monitor.position();
                let size = monitor.size();
                saved.intersects(WindowBounds {
                    x: origin.x,
                    y: origin.y,
                    width: size.width,
                    height: size.height,
                })
            });
            if !on_screen
                && !window.is_maximized()
                && let Some(monitor) = window
                    .primary_monitor()
                    .or_else(|| window.available_monitors().next())
            {
                let mut position = monitor.position();
                let area = monitor.size();
                let size = window.outer_size();
                position.x += (area.width.saturating_sub(size.width) / 2) as i32;
                position.y += (area.height.saturating_sub(size.height) / 2) as i32;
                window.set_outer_position(position);
            }
        }
        app.launch(saved, &options);
        app.discovery.discover_sessions();
    }

    /// Attach, or bring back the saved tabs and open the command line's
    /// files among them.
    pub(super) fn launch(&mut self, saved: Option<SavedTabs>, options: &LaunchOptions) {
        if let Some(id) = &options.attach {
            self.attach(id.clone());
            return;
        }
        let Some(file) = options.file.clone() else {
            if let Some(saved) = saved {
                self.restore(saved);
            }
            return;
        };
        if let Some(saved) = saved {
            // The saved tabs stay unopened; the command line's file is shown.
            self.restore_dormant(saved);
        }
        self.add_waiting(options.more_files.clone());
        self.open_with(file, None, options.clone());
        let active = self.active;
        if let Some(tab) = self.tabs.get_mut(active) {
            tab.start_script();
        }
    }

    /// Recreate the saved tabs. Only the active one is opened now; the
    /// others open (with their file-hash check) when first shown.
    pub(super) fn restore(&mut self, saved: SavedTabs) {
        self.restore_dormant(saved);
        if !self.tabs.is_empty() {
            self.activate(self.active);
        }
    }

    /// Recreate the saved tabs without opening any; the saved active tab
    /// becomes the active index.
    pub(super) fn restore_dormant(&mut self, saved: SavedTabs) {
        self.groups = saved.groups;
        for entry in saved.tabs {
            let mut tab = match entry.session {
                Some(id) if valid_session_id(&id) => {
                    Tab::waiting_session(&self.ctx, id, entry.label)
                }
                // A session ID that is not one: nothing to attach to.
                Some(_) => continue,
                None => Tab::dormant(&self.ctx, entry.path, entry.workspace),
            };
            tab.meta = entry.meta;
            tab.firmware = entry.firmware;
            self.tabs.push(tab);
        }
        if !self.tabs.is_empty() {
            let order = tabset::normalize(&mut self.tabs, &mut self.groups);
            let active = tabset::apply_order(&mut self.tabs, &order, saved.active);
            self.active = active.min(self.tabs.len() - 1);
        }
    }

    /// Every tab's events and session, agent navigation, idle release,
    /// opening the shown tab if it is not loaded, and the queue of
    /// automatic analyses.
    pub(super) fn poll_tabs(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        let active = self.active;
        for (index, tab) in self.tabs.iter_mut().enumerate() {
            tab.note_shown(index == active, now);
            tab.poll(ctx, index == active);
            if let Some(digest) = tab.shelf_lookup()
                && let Some(saved) = self.shelf.get(&digest)
            {
                tab.restore_shelved(saved.clone());
            }
        }
        self.route_agent_navigation();
        self.name_session_files();
        self.sync_diffs();
        if let Some(tab) = self.tabs.get_mut(self.active)
            && tab.take_restart_confirmation()
        {
            let target = CloseTarget::Restart(tab.uid);
            if self.can_close(&target) {
                self.finish_close(target);
            }
        }
        // A shown tab that was saving when settings were applied restarts
        // once the save is done.
        self.restart_if_due(self.active);
        self.release_idle();
        self.load_shown(ctx, now);
        self.run_analysis_queue(ctx, now);
        if let Some(tab) = self.tabs.get_mut(self.active)
            && std::mem::take(&mut tab.ask_firmware)
            && let Some(path) = tab.path().map(Path::to_path_buf)
        {
            let uid = tab.uid;
            self.ask_firmware(ctx, path, Some(uid));
        }
        if let Some(path) = self
            .tabs
            .get_mut(self.active)
            .filter(|tab| !tab.writing() && !interop::busy_for(ctx, tab.uid))
            .and_then(|tab| tab.reopen.take())
        {
            self.reload_active(path);
        }
    }

    /// The shown tab opens its file once it stayed shown for
    /// [`LOAD_DWELL`], or at once when the user acts in it.
    pub(super) fn load_shown(&mut self, ctx: &egui::Context, now: Instant) {
        let Some(tab) = self
            .tabs
            .get(self.active)
            .filter(|tab| tab.dormant.is_some() || tab.waiting_session.is_some())
        else {
            return;
        };
        let shown = tab.shown_for(now).unwrap_or_default();
        if shown >= LOAD_DWELL || acted_in_tab(ctx) {
            self.load_dormant(self.active);
        } else {
            ctx.request_repaint_after(LOAD_DWELL - shown);
        }
    }

    /// Queue the shown tab's automatic analysis once it stayed shown for
    /// [`ANALYSIS_DWELL`], and start queued ones, longest waiting first,
    /// while fewer than [`analysis_job::MAX_SWEEPS`] run.
    pub(super) fn run_analysis_queue(&mut self, ctx: &egui::Context, now: Instant) {
        if let Some(tab) = self.tabs.get_mut(self.active)
            && tab.wants_auto_analysis()
        {
            let shown = tab.shown_for(now).unwrap_or_default();
            if shown >= ANALYSIS_DWELL {
                tab.queue_auto_analysis(now);
            } else {
                ctx.request_repaint_after(ANALYSIS_DWELL - shown);
            }
        }
        let running = self.tabs.iter().filter(|tab| tab.analyzing()).count();
        let waiting: Vec<(usize, Instant)> = self
            .tabs
            .iter()
            .enumerate()
            .filter_map(|(index, tab)| Some((index, tab.auto_analysis_queued()?)))
            .collect();
        for index in analysis_job::admit_queued(running, &waiting) {
            self.tabs[index].start_auto_analysis(ctx);
        }
    }

    pub(super) fn confirming_close(&self) -> bool {
        self.ctx
            .data(|data| data.get_temp::<ClosePrompt>(close_prompt_id()).is_some())
    }

    fn pending_for_close(&self, target: &CloseTarget) -> bool {
        self.tabs.iter().any(|tab| {
            target.includes(tab.uid)
                && (tab.has_pending_writes() || interop::edits_for(&self.ctx, tab.uid).is_some())
        })
    }

    fn fresh_write(&self, target: &CloseTarget) -> bool {
        self.tabs.iter().any(|tab| {
            target.includes(tab.uid)
                && ((tab.has_pending_writes() && !tab.write_overdue())
                    || interop::edits_for(&self.ctx, tab.uid)
                        .is_some_and(|at| at.elapsed() < crate::worker::OVERDUE))
        })
    }

    fn can_close(&self, target: &CloseTarget) -> bool {
        if self.confirming_close() {
            return false;
        }
        let waiting = close_prompt_id().with("waiting");
        if self.fresh_write(target) {
            // A quick save still vetoes close. For a slow one a second
            // click is unnecessary: offer recovery after the grace period.
            self.ctx
                .data_mut(|data| data.insert_temp(waiting, target.clone()));
            widgets::flash(
                &self.ctx,
                "Write in progress. You can interrupt it after five seconds.",
            );
            self.ctx.request_repaint_after(Duration::from_millis(100));
            return false;
        }
        self.ctx
            .data_mut(|data| data.remove::<CloseTarget>(waiting));
        let interrupt = self.pending_for_close(target);
        if interrupt
            || self
                .tabs
                .iter()
                .any(|tab| target.includes(tab.uid) && tab.has_unsaved_edits())
        {
            self.ctx.data_mut(|data| {
                data.insert_temp(
                    close_prompt_id(),
                    ClosePrompt {
                        target: target.clone(),
                        interrupt,
                    },
                )
            });
            return false;
        }
        true
    }

    pub(super) fn close_tabs(&mut self, ids: Vec<u64>) {
        let target = CloseTarget::Tabs(ids);
        if self.can_close(&target) {
            self.finish_close(target);
        }
    }

    pub(super) fn request_quit(&self, ctx: &egui::Context) {
        // Dispatch precedes the editors: defer the decision until they
        // have consumed all keyboard and pointer input for this frame.
        ctx.data_mut(|data| data.insert_temp(close_prompt_id().with("quit"), true));
    }

    fn finish_close(&mut self, target: CloseTarget) {
        match target {
            CloseTarget::Window => {
                // The platform can report our own Close as another native
                // request. Only discard after explicit confirmation.
                for tab in &mut self.tabs {
                    if tab.has_pending_writes() {
                        // The server is stopped at exit. Keep its tab intact
                        // so the workspace can still be saved.
                        self.ctx.data_mut(|data| {
                            data.insert_temp(close_prompt_id().with("approved"), true)
                        });
                    } else {
                        tab.discard_edits();
                    }
                }
                self.ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            CloseTarget::Restart(uid) => {
                if let Some(index) = self.tab_index(uid) {
                    self.restart_confirmed(index);
                }
            }
            CloseTarget::Tabs(ids) => {
                for id in ids.into_iter().rev() {
                    if let Some(index) = self.tab_index(id) {
                        self.close_confirmed_tab(index);
                    }
                }
            }
        }
    }

    /// Run after the editors, so a save submitted this frame also guards
    /// the native title-bar close and Alt+F4. on_exit is too late.
    pub(super) fn guard_window_close(&mut self, ctx: &egui::Context) {
        let quit = ctx
            .data_mut(|data| data.remove_temp::<bool>(close_prompt_id().with("quit")))
            .unwrap_or(false);
        let native = ctx.input(|input| input.viewport().close_requested());
        if native
            && ctx
                .data_mut(|data| data.remove_temp::<bool>(close_prompt_id().with("approved")))
                .unwrap_or(false)
        {
            return;
        }
        if native || quit {
            let allowed = self.can_close(&CloseTarget::Window);
            if native && !allowed {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            } else if quit && allowed {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }
        let waiting = close_prompt_id().with("waiting");
        if let Some(target) = ctx.data(|data| data.get_temp::<CloseTarget>(waiting)) {
            if !self.pending_for_close(&target) {
                ctx.data_mut(|data| data.remove::<CloseTarget>(waiting));
            } else if !self.fresh_write(&target) {
                self.can_close(&target);
            } else {
                ctx.request_repaint_after(Duration::from_millis(100));
            }
        }
        let Some(ClosePrompt { target, interrupt }) =
            ctx.data(|data| data.get_temp::<ClosePrompt>(close_prompt_id()))
        else {
            return;
        };
        let dirty: Vec<_> = self
            .tabs
            .iter()
            .enumerate()
            .filter(|(_, tab)| target.includes(tab.uid) && tab.has_unsaved_edits())
            .map(|(index, _)| index)
            .collect();
        let mut keep = false;
        let mut discard = false;
        let restarting = matches!(target, CloseTarget::Restart(_));
        let pending = interrupt && self.pending_for_close(&target);
        let modal = egui::Modal::new(close_prompt_id()).show(ctx, |ui| {
            let title = match (pending, restarting, dirty.as_slice()) {
                (true, true, _) => "Restart the engine during a save?".to_owned(),
                (true, false, _) => "Close during a save?".to_owned(),
                (false, true, _) => "Discard changes and restart the engine?".to_owned(),
                (_, _, [index]) => format!("Discard changes to {}?", self.tab_label(*index)),
                _ => format!("Discard changes in {} tabs?", dirty.len()),
            };
            widgets::confirmation(ui, &title);
            if pending {
                ui.label(
                    "The engine has not confirmed the save. It may already have applied the edit.",
                );
                ui.label("Unsaved drafts in the affected tabs will be lost.");
            }
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    keep = ui
                        .add(widgets::primary(if pending {
                            "Keep waiting"
                        } else {
                            "Keep Editing"
                        }))
                        .clicked();
                    let action = match (pending, restarting) {
                        (true, true) => "Restart anyway",
                        (true, false) => "Close anyway",
                        (false, true) => "Discard and Restart",
                        (false, false) => "Discard and Close",
                    };
                    discard = ui.add(widgets::action(action)).clicked();
                });
            });
        });
        let at_risk = pending || !dirty.is_empty();
        if keep || discard || modal.should_close() || !at_risk {
            self.respond_to_close(discard && at_risk);
        }
    }

    pub(super) fn respond_to_close(&mut self, discard: bool) {
        let Some(ClosePrompt { target, interrupt }) = self
            .ctx
            .data(|data| data.get_temp::<ClosePrompt>(close_prompt_id()))
        else {
            return;
        };
        self.ctx
            .data_mut(|data| data.remove::<ClosePrompt>(close_prompt_id()));
        if discard {
            // Recheck even after confirmation: a save can have begun
            // after the initial request.
            if !self.pending_for_close(&target) || (interrupt && !self.fresh_write(&target)) {
                if interrupt {
                    for tab in self.tabs.iter().filter(|tab| target.includes(tab.uid)) {
                        interop::interrupt_for(&self.ctx, tab.uid);
                    }
                }
                self.finish_close(target);
            }
        } else if let Some(index) = self
            .tabs
            .iter()
            .position(|tab| target.includes(tab.uid) && tab.has_unsaved_edits())
        {
            self.activate(index);
            self.tabs[index].reveal_draft(&self.ctx);
        }
    }

    /// Drop every tab: each server is killed without waiting for it.
    pub(super) fn shut_down(&mut self) {
        self.active = 0;
        self.firmware = None;
        self.tabs.clear();
    }

    pub(super) fn saved_tabs(&self) -> SavedTabs {
        SavedTabs {
            tabs: self
                .tabs
                .iter()
                .filter_map(|tab| saved_tab(tab, self.zoom, self.window))
                .collect(),
            active: self
                .tabs
                .iter()
                .take(self.active)
                .filter(|tab| saved_tab(tab, self.zoom, self.window).is_some())
                .count(),
            groups: self.groups.clone(),
            window: self.window,
        }
    }

    /// Save settings, the layout, the workspace shelf and the tab set
    /// (not for a scripted screenshot run; no tabs for an attach).
    pub(super) fn save_state(&mut self, storage: &mut dyn eframe::Storage) {
        if self.options.screenshot.is_some() {
            return;
        }
        eframe::set_value(storage, eframe::APP_KEY, &self.settings);
        eframe::set_value(storage, LAYOUT_KEY, &self.layout);
        if self.options.attach.is_some() {
            return;
        }
        let tabs: Vec<Option<Workspace>> = self
            .tabs
            .iter()
            .filter(|tab| !tab.session.attached)
            .map(|tab| tab.workspace(self.zoom, self.window))
            .collect();
        for workspace in tabs.into_iter().flatten() {
            self.shelf.put(workspace);
        }
        eframe::set_value(storage, SHELF_KEY, &self.shelf);
        eframe::set_value(storage, TABS_KEY, &self.saved_tabs());
        let active = self
            .tabs
            .get(self.active)
            .filter(|tab| !tab.session.attached)
            .and_then(|tab| tab.workspace(self.zoom, self.window));
        eframe::set_value(storage, WORKSPACE_KEY, &active);
    }

    /// After the last save: stop every tab's server at once (killed now,
    /// reaped in the background), then give the reapers a short, bounded
    /// time to finish so staged imports are removed before the process
    /// ends. No server outlives the app either way.
    pub(super) fn exit(&mut self) {
        let started = Instant::now();
        self.shut_down();
        let left = crate::mcp::client::wait_for_stopped_servers(EXIT_WAIT);
        if left > 0 {
            eprintln!(
                "zword-gui: {left} engine process(es) killed but not reaped after {} ms",
                started.elapsed().as_millis()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use egui::{ViewportCommand, ViewportEvent, ViewportId};

    fn app() -> ZwordApp {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut app = ZwordApp::with_context(&ctx, Settings::default(), LaunchOptions::default());
        for _ in 0..3 {
            app.tabs.push(Tab::new(&ctx, LaunchOptions::default()));
        }
        app
    }

    fn close_frame(app: &mut ZwordApp, native: bool) -> Vec<ViewportCommand> {
        let ctx = app.ctx.clone();
        let mut input = egui::RawInput::default();
        if native {
            input
                .viewports
                .entry(ViewportId::ROOT)
                .or_default()
                .events
                .push(ViewportEvent::Close);
        }
        let mut output = ctx.run_ui(input, |_| {
            if !native {
                app.run_command(&ctx, Command::Quit);
            }
            app.guard_window_close(&ctx);
        });
        output.textures_delta.clear();
        output.viewport_output[&ViewportId::ROOT].commands.clone()
    }

    #[test]
    fn native_and_menu_quit_guard_hidden_drafts_and_allow_explicit_discard() {
        let mut app = app();
        app.tabs[1].edit_type_for_test(None);
        assert!(close_frame(&mut app, true).contains(&ViewportCommand::CancelClose));
        assert!(app.confirming_close());
        app.respond_to_close(false);
        assert_eq!(app.active, 1);
        assert!(app.tabs[1].has_unsaved_edits());
        assert!(!close_frame(&mut app, false).contains(&ViewportCommand::Close));
        assert!(app.confirming_close());
        let ctx = app.ctx.clone();
        let mut output = ctx.run_ui(Default::default(), |_| app.respond_to_close(true));
        output.textures_delta.clear();
        assert!(
            output.viewport_output[&ViewportId::ROOT]
                .commands
                .contains(&ViewportCommand::Close)
        );
        assert!(!app.tabs[1].has_unsaved_edits());
        assert!(!close_frame(&mut app, true).contains(&ViewportCommand::CancelClose));
    }

    #[test]
    fn writes_veto_quit_even_if_submitted_after_a_discard_prompt() {
        let mut app = app();
        app.tabs[1].edit_bookmark_for_test();
        assert!(close_frame(&mut app, true).contains(&ViewportCommand::CancelClose));
        app.tabs[2].begin_saving_for_test();
        app.respond_to_close(true);
        assert!(app.tabs[1].has_unsaved_edits());
        assert!(!app.confirming_close());
        assert!(close_frame(&mut app, true).contains(&ViewportCommand::CancelClose));
        assert!(!close_frame(&mut app, false).contains(&ViewportCommand::Close));
        assert!(
            !app.confirming_close(),
            "a submitted write cannot be discarded"
        );
    }

    #[test]
    fn close_group_is_atomic_and_follows_the_original_tab_ids() {
        let mut app = app();
        let keep = app.tabs[0].uid;
        app.tabs[1].meta.group = Some(3);
        app.tabs[2].meta.group = Some(3);
        app.tabs[1].edit_type_for_test(None);
        app.strip_action(StripAction::CloseGroup(3));
        assert_eq!(app.tabs.len(), 3);
        assert!(app.confirming_close());
        app.tabs.swap(0, 1);
        app.respond_to_close(true);
        assert_eq!(app.tabs.len(), 1);
        assert_eq!(app.tabs[0].uid, keep);
    }

    #[test]
    fn close_other_tabs_keeps_pins_and_waits_for_a_bookmark_decision() {
        let mut app = app();
        let ctx = app.ctx.clone();
        crate::rails::set(&ctx, crate::rails::Rail::Inspector, false);
        app.tabs[1].edit_bookmark_for_test();
        app.tabs[2].meta.pinned = true;
        app.run_command(&ctx, Command::CloseOtherTabs);
        assert_eq!(app.tabs.len(), 3);
        assert!(app.confirming_close());
        app.respond_to_close(false);
        assert_eq!(app.active, 1);
        assert!(crate::rails::shown(&ctx, crate::rails::Rail::Inspector));
        app.run_command(&ctx, Command::CloseTab);
        assert!(app.confirming_close());
        app.respond_to_close(true);
        assert_eq!(app.tabs.len(), 2);
        assert!(app.tabs[1].meta.pinned);
    }

    #[test]
    fn pending_type_save_blocks_direct_close_detach_and_batch_routes() {
        let mut app = app();
        let ctx = app.ctx.clone();
        app.tabs[1].edit_type_for_test(Some(&ctx));
        app.tabs[1].meta.group = Some(3);
        app.tabs[2].meta.group = Some(3);
        app.run_command(&ctx, Command::CloseOtherTabs);
        app.close_group(3);
        app.strip_action(StripAction::Close(1));
        app.active = 1;
        app.tabs[1].session.attached = true;
        app.run_command(&ctx, Command::DetachSession);
        assert_eq!(app.tabs.len(), 3);
        assert!(!app.confirming_close());
        assert!(app.tabs[1].has_pending_writes());
    }

    #[test]
    fn slow_save_automatically_offers_close_anyway_and_requires_a_choice() {
        let mut app = app();
        let ctx = app.ctx.clone();
        app.tabs[1].begin_saving_for_test();
        assert!(close_frame(&mut app, true).contains(&ViewportCommand::CancelClose));
        assert!(!app.confirming_close());
        app.tabs[1].make_write_overdue();
        let mut labels = Vec::new();
        for _ in 0..3 {
            let mut frame = ctx.run_ui(Default::default(), |_| app.guard_window_close(&ctx));
            frame.textures_delta.clear();
            for shape in frame.shapes {
                if let egui::Shape::Text(text) = shape.shape {
                    labels.push(text.galley.text().to_owned());
                }
            }
        }
        assert!(
            labels.iter().any(|label| label == "Close anyway"),
            "{labels:?}"
        );
        app.respond_to_close(false);
        assert!(app.tabs[1].has_pending_writes());
        assert!(close_frame(&mut app, true).contains(&ViewportCommand::CancelClose));
        let mut frame = ctx.run_ui(Default::default(), |_| app.respond_to_close(true));
        frame.textures_delta.clear();
        assert!(
            frame.viewport_output[&ViewportId::ROOT]
                .commands
                .contains(&ViewportCommand::Close)
        );
        assert!(!close_frame(&mut app, true).contains(&ViewportCommand::CancelClose));
    }

    #[test]
    fn close_anyway_cannot_interrupt_a_new_write_in_another_tab() {
        let mut app = app();
        app.tabs[1].begin_saving_for_test();
        app.tabs[1].make_write_overdue();
        let ids = vec![app.tabs[1].uid, app.tabs[2].uid];
        app.close_tabs(ids.clone());
        assert!(app.confirming_close());
        app.tabs[2].begin_saving_for_test();
        app.respond_to_close(true);
        assert_eq!(app.tabs.len(), 3);
        app.tabs[2].make_write_overdue();
        app.close_tabs(ids);
        app.respond_to_close(true);
        assert_eq!(app.tabs.len(), 1);
    }

    #[test]
    fn restart_during_an_overdue_save_requires_explicit_confirmation() {
        use crate::views::status_bar::{self, HealthAction};
        let mut app = app();
        let ctx = app.ctx.clone();
        let tab = &mut app.tabs[0];
        tab.state
            .begin_open(PathBuf::from("/nonexistent/gui-restart"), 1);
        tab.begin_saving_for_test();
        tab.poll(&ctx, true);
        tab.make_write_overdue();
        let uid = tab.uid;
        status_bar::request(&ctx, HealthAction::Restart);
        app.poll_tabs(&ctx);
        assert!(app.confirming_close());
        app.respond_to_close(false);
        assert!(app.tabs[0].has_pending_writes());
        status_bar::request(&ctx, HealthAction::Restart);
        app.poll_tabs(&ctx);
        assert!(app.confirming_close());
        app.respond_to_close(true);
        assert_eq!(app.tabs[0].uid, uid);
        assert!(!app.tabs[0].has_pending_writes());
    }
}
