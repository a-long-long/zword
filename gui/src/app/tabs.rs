// theme-lint: 0
//! The tab set: opening, showing, closing and releasing tabs, their
//! groups, colors and pins, and what the strip and the Files sidebar show
//! for them.

use super::*;
use crate::tab::LaunchPlace;
use crate::views::diff::{DiffPeer, PeerNames};
use crate::views::tab_strip::TabState;

impl ZwordApp {
    /// Put the tabs in `order` (see [`tabset::normalize`]).
    pub(super) fn reorder(&mut self, order: Vec<usize>) {
        self.active = tabset::apply_order(&mut self.tabs, &order, self.active);
    }

    /// Keep groups together after tabs come or go.
    pub(super) fn tidy_groups(&mut self) {
        let order = tabset::normalize(&mut self.tabs, &mut self.groups);
        self.reorder(order);
    }

    pub(super) fn set_group(&mut self, index: usize, group: Option<u64>) {
        if index < self.tabs.len() {
            let order = tabset::set_group(&mut self.tabs, &mut self.groups, index, group);
            self.reorder(order);
        }
    }

    pub(super) fn new_group(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        let mut index = index;
        if self.tabs[index].meta.group.is_some() {
            // Out of its old group first (which may drop that group); the
            // new group starts where the tab lands.
            let order = tabset::set_group(&mut self.tabs, &mut self.groups, index, None);
            let moved = order.iter().position(|&i| i == index).unwrap_or(index);
            self.reorder(order);
            index = moved;
        }
        let id = self.groups.create();
        self.tabs[index].meta.group = Some(id);
        self.tabs[index].meta.pinned = false;
        self.tidy_groups();
    }

    pub(super) fn close_group(&mut self, id: u64) {
        self.close_tabs(
            self.tabs
                .iter()
                .filter(|tab| tab.meta.group == Some(id))
                .map(|tab| tab.uid)
                .collect(),
        );
    }

    pub(super) fn strip_groups(&self) -> Vec<StripGroup> {
        self.groups
            .list
            .iter()
            .map(|group| StripGroup {
                id: group.id,
                name: group.name.clone(),
                color: group.color,
                collapsed: group.collapsed,
            })
            .collect()
    }

    /// Open a file in a new tab, or show the tab that has it open.
    pub fn open(&mut self, path: PathBuf) {
        self.open_with(path, None, LaunchOptions::default());
    }

    /// Open several files: the last one now, the others when shown, so a
    /// long list does not start a server for each at once.
    pub fn open_many(&mut self, mut paths: Vec<PathBuf>) {
        let Some(last) = paths.pop() else {
            return;
        };
        self.add_waiting(paths);
        self.open(last);
    }

    /// Add tabs that open their file when first shown.
    pub(super) fn add_waiting(&mut self, paths: Vec<PathBuf>) {
        for path in paths {
            let path = canonical(&path);
            if !path.is_file()
                || self
                    .tabs
                    .iter()
                    .any(|tab| !tab.session.attached && tab.path() == Some(path.as_path()))
            {
                continue;
            }
            self.settings.remember(&path.display().to_string());
            let index = self.new_tab_index();
            self.tabs.insert(index, Tab::dormant(&self.ctx, path, None));
            if self.tabs.len() > 1 {
                self.active = index;
            }
        }
    }

    pub(super) fn open_with(
        &mut self,
        path: PathBuf,
        restore: Option<Workspace>,
        launch: LaunchOptions,
    ) {
        let path = canonical(&path);
        if let Some(index) = self
            .tabs
            .iter()
            .position(|tab| !tab.session.attached && tab.path() == Some(path.as_path()))
        {
            // The command line's --select, --line, --panel and --filter win
            // over the tab's saved place, which goes onto Back.
            if LaunchPlace::of(&launch).any() {
                if self.tabs[index].dormant.is_some() {
                    let ctx = self.ctx.clone();
                    let relaunched = self.tabs[index].relaunched(&ctx, launch);
                    self.tabs[index] = relaunched;
                } else {
                    self.tabs[index].apply_launch(launch);
                }
            }
            self.activate(index);
            return;
        }
        let mut tab = Tab::new(&self.ctx, launch).launched();
        if self.load(&mut tab, path, restore) {
            let index = self.new_tab_index();
            self.tabs.insert(index, tab);
            self.activate(index);
        }
    }

    /// Start `tab` on `path`. False when it cannot start (the error is
    /// logged).
    pub(super) fn load(
        &mut self,
        tab: &mut Tab,
        path: PathBuf,
        restore: Option<Workspace>,
    ) -> bool {
        let Some(metadata) = std::fs::metadata(&path).ok().filter(|info| info.is_file()) else {
            self.error(format!("{} is not a file", path.display()));
            return false;
        };
        match self.server_settings() {
            Ok(server) => {
                self.home.server = crate::model::ServerState::Stopped;
                self.settings.remember(&path.display().to_string());
                tab.open_file(
                    server,
                    path,
                    metadata.len(),
                    restore,
                    self.settings.private_session,
                    self.settings.auto_analysis,
                );
                true
            }
            Err(message) => {
                // The status bar says the server failed, not merely that it
                // is stopped: on the tab (kept when it was restored), and on
                // the home state while no tab is open.
                let failed = crate::model::ServerState::Failed {
                    message: message.clone(),
                };
                if self.tabs.is_empty() {
                    self.home.server = failed.clone();
                }
                tab.state.server = failed;
                self.error(message);
                self.show_settings = self.options.server.is_none();
                false
            }
        }
    }

    /// The place of the tab with [`Tab::uid`] `uid`.
    pub(super) fn tab_index(&self, uid: u64) -> Option<usize> {
        self.tabs.iter().position(|tab| tab.uid == uid)
    }

    /// Show a tab the user chose (a click, a menu, a tab number); a
    /// restored or released tab opens its file now.
    pub(super) fn activate(&mut self, index: usize) {
        if !self.show(index) {
            return;
        }
        if self.restart_if_due(index) {
            return;
        }
        self.load_dormant(index);
    }

    /// Show the next or previous tab (Ctrl+Tab): a tab that is not loaded
    /// opens only when it stays shown for [`crate::tab::LOAD_DWELL`] or the user acts
    /// in it, so cycling past tabs starts no engines.
    pub(super) fn cycle_to(&mut self, index: usize) {
        self.show(index);
    }

    /// Make `index` the shown tab. False if there is no such tab.
    fn show(&mut self, index: usize) -> bool {
        if index >= self.tabs.len() {
            return false;
        }
        if let Some(previous) = self.tabs.get_mut(self.active) {
            previous.shown_at = Instant::now();
        }
        self.active = index;
        self.tabs[index].shown_at = Instant::now();
        self.tabs[index].agent_unread = 0;
        true
    }

    /// Open the file of the tab at `index` if it is not loaded.
    pub(super) fn load_dormant(&mut self, index: usize) {
        if let Some(waiting) = self.tabs[index].waiting_session.take() {
            self.tabs[index].attach_session(waiting.id);
            return;
        }
        if let Some(dormant) = self.tabs[index].dormant.clone() {
            let mut tab = std::mem::replace(
                &mut self.tabs[index],
                Tab::new(&self.ctx, LaunchOptions::default()),
            );
            let meta = std::mem::take(&mut tab.meta);
            let path = canonical(&dormant.path);
            if !self.load(&mut tab, path.clone(), dormant.workspace.clone()) {
                tab.dormant = None;
                let found = path.exists();
                tab.state.begin_open(path.clone(), 0);
                if let Some(binary) = &mut tab.state.binary {
                    binary.loading = false;
                    binary.error = Some(if found {
                        "The file could not be opened.".into()
                    } else {
                        format!(
                            "File not found: {}. It was moved or deleted since the tab was saved.",
                            path.display()
                        )
                    });
                }
            }
            tab.meta = meta;
            self.tabs[index] = tab;
        }
    }

    /// Settings > Apply: every loaded tab that runs its own server takes
    /// the new settings. The shown tab restarts now, the others when they
    /// are next shown; tabs not loaded pick them up when they open.
    pub(super) fn apply_settings(&mut self) {
        for tab in &mut self.tabs {
            tab.restart = !tab.session.attached && tab.dormant.is_none() && tab.path().is_some();
        }
        if !self.tabs.is_empty() {
            self.restart_if_due(self.active);
        }
    }

    /// Restart the tab at `index` on new settings if it waits for that and
    /// is not in the middle of saving an edit. Its place, pin, colour and
    /// group stay. True if it restarted.
    pub(super) fn restart_if_due(&mut self, index: usize) -> bool {
        let Some(tab) = self.tabs.get(index) else {
            return false;
        };
        if !tab.restart || tab.writing() || interop::busy_for(&self.ctx, tab.uid) {
            return false;
        }
        self.restart_confirmed(index)
    }

    /// The automatic guard passed, or the user explicitly agreed to lose
    /// this tab's drafts and interrupt any overdue write.
    pub(super) fn restart_confirmed(&mut self, index: usize) -> bool {
        let tab = &self.tabs[index];
        if tab.session.attached || tab.dormant.is_some() || tab.path().is_none() {
            return false;
        }
        if let Some(workspace) = tab.shelf_place(self.zoom, self.window) {
            self.shelf.put(workspace);
        }
        let ctx = self.ctx.clone();
        // Stops the old server; the tab opens again with the new settings.
        self.tabs[index].release(&ctx, self.zoom);
        self.tabs[index].restart = false;
        if index == self.active {
            self.activate(index);
        }
        true
    }

    /// Open `path` afresh in the active tab (a changed file the user chose
    /// to open).
    pub(super) fn reload_active(&mut self, path: PathBuf) {
        let meta = std::mem::take(&mut self.tabs[self.active].meta);
        let uid = self.tabs[self.active].uid;
        let firmware = self.tabs[self.active].firmware.take();
        // Stop the old server before starting the new one.
        self.tabs[self.active] = Tab::new(&self.ctx, LaunchOptions::default());
        let mut fresh = Tab::new(&self.ctx, LaunchOptions::default());
        fresh.firmware = firmware;
        if self.load(&mut fresh, path, None) {
            fresh.uid = uid;
            fresh.meta = meta;
            self.tabs[self.active] = fresh;
        } else {
            self.tabs.remove(self.active);
            self.active = self.active.min(self.tabs.len().saturating_sub(1));
            self.tidy_groups();
        }
    }

    pub(super) fn attach(&mut self, id: String) {
        if !valid_session_id(&id) {
            self.error("Invalid Zword session ID.");
            return;
        }
        if let Some(index) = self
            .tabs
            .iter()
            .position(|tab| tab.session.attached && tab.session.id.as_ref() == Some(&id))
        {
            self.activate(index);
            return;
        }
        let mut tab = Tab::new(&self.ctx, LaunchOptions::default());
        tab.attach_session(id);
        let index = self.new_tab_index();
        self.tabs.insert(index, tab);
        self.activate(index);
    }

    /// A new tab goes right after the active one, never among pinned tabs
    /// and never inside a group.
    pub(super) fn new_tab_index(&self) -> usize {
        if self.tabs.is_empty() {
            0
        } else {
            self.index_after(self.active)
        }
    }

    /// The place for a new ungrouped tab next to the tab at `index`: right
    /// after it, or after the end of the group there. Never between two
    /// tabs of one group, whichever tab of the group `index` is.
    pub(super) fn index_after(&self, index: usize) -> usize {
        let mut at = (index + 1)
            .max(tabset::pinned_count(&self.tabs))
            .min(self.tabs.len());
        while at > 0
            && at < self.tabs.len()
            && self.tabs[at - 1].meta.group.is_some()
            && self.tabs[at - 1].meta.group == self.tabs[at].meta.group
        {
            at += 1;
        }
        at
    }

    pub(super) fn close(&mut self, index: usize) {
        if let Some(tab) = self.tabs.get(index) {
            self.close_tabs(vec![tab.uid]);
        }
    }

    pub(super) fn close_confirmed_tab(&mut self, index: usize) {
        let tab = self.tabs.remove(index);
        self.shelve(&tab);
        if !tab.session.attached
            && let Some(path) = tab.path()
        {
            self.closed.push(SavedTab {
                path: path.to_path_buf(),
                workspace: tab.workspace(self.zoom, self.window),
                meta: TabMeta {
                    closed_at: Some(index),
                    ..tab.meta.clone()
                },
                firmware: tab.firmware.clone(),
                ..Default::default()
            });
            if self.closed.len() > CLOSED_LIMIT {
                self.closed.remove(0);
            }
        }
        drop(tab);
        self.groups
            .list
            .retain(|group| self.tabs.iter().any(|tab| tab.meta.group == Some(group.id)));
        if self.tabs.is_empty() {
            self.active = 0;
            self.discovery.discover_sessions();
            return;
        }
        let next = if index < self.active || self.active >= self.tabs.len() {
            self.active.saturating_sub(1).min(self.tabs.len() - 1)
        } else {
            self.active
        };
        // Shown, but a tab not loaded yet opens in the next frame: closing
        // a group or other tabs must not start a server for a tab that is
        // closed right after.
        self.active = next;
        self.tabs[next].shown_at = Instant::now();
        self.tabs[next].agent_unread = 0;
    }

    /// Reopen the tab closed last, where it was and pinned as it was.
    /// Its group is joined again if it still exists.
    pub(super) fn reopen_closed(&mut self) {
        let Some(saved) = self.closed.pop() else {
            return;
        };
        if let Some(index) = self.tabs.iter().position(|tab| {
            !tab.session.attached
                && tab.path() == Some(saved.path.as_path())
                && tab.firmware == saved.firmware
        }) {
            self.activate(index);
            return;
        }
        let mut meta = saved.meta;
        let place = meta.closed_at.take();
        let mut tab = Tab::dormant(&self.ctx, saved.path, saved.workspace);
        tab.meta = meta;
        tab.firmware = saved.firmware;
        let index = reopen_index(
            place,
            self.new_tab_index(),
            self.tabs.len(),
            tabset::pinned_count(&self.tabs),
            tab.meta.pinned,
        );
        self.tabs.insert(index, tab);
        // Back into its group's run if the group is still there (else it
        // comes back ungrouped).
        self.active = index;
        self.tidy_groups();
        self.activate(self.active);
    }

    /// Move a tab within the strip, keeping the active tab active.
    pub(super) fn move_tab(&mut self, from: usize, to: usize) -> usize {
        let to = tabset::move_tab(&mut self.tabs, from, to);
        self.active = tabset::follow(self.active, from, to);
        to
    }

    pub(super) fn toggle_pin(&mut self, index: usize) {
        if index >= self.tabs.len() {
            return;
        }
        let to = tabset::pin_target(&self.tabs, index);
        self.tabs[index].meta.pinned = !self.tabs[index].meta.pinned;
        let tab = self.tabs.remove(index);
        self.tabs.insert(to, tab);
        self.active = tabset::follow(self.active, index, to);
    }

    pub(super) fn file_rows(&self) -> Vec<FileRow> {
        self.tabs
            .iter()
            .enumerate()
            .map(|(index, tab)| FileRow {
                index,
                label: self.tab_name(index),
                // A session tab's "path" is a title, not a file.
                path: tab
                    .path()
                    .filter(|_| !tab.session.attached)
                    .map(Path::to_path_buf),
                active: index == self.active,
                pinned: tab.meta.pinned,
                color: tab.meta.color,
                group: tab.meta.group,
                agents: tab.agents_here,
                unread: tab.agent_unread,
                state: tab_state(tab),
                note: tab_state(tab).note(),
                session: tab.session.attached,
            })
            .collect()
    }

    /// A tab's title. A tab following an agent session is named after its
    /// file when this window knows it (see [`Self::file_name_for`]), else
    /// it keeps the artifact ID; it ends in " (session)".
    pub(super) fn tab_label(&self, index: usize) -> String {
        let name = self.tab_name(index);
        if self.tabs[index].session.attached && self.session_file_name(index).is_some() {
            format!("{name} (session)")
        } else {
            name
        }
    }

    /// A tab's title without the session mark: the strip and the Files
    /// sidebar draw [`tab_strip::SESSION_GLYPH`] instead.
    pub(super) fn tab_name(&self, index: usize) -> String {
        self.session_file_name(index)
            .unwrap_or_else(|| self.tabs[index].label())
    }

    /// The file name a session tab shows, when this window knows it.
    fn session_file_name(&self, index: usize) -> Option<String> {
        let tab = &self.tabs[index];
        if !tab.session.attached {
            return None;
        }
        tab.state
            .binary
            .as_ref()
            .and_then(|binary| binary.shown_name.clone())
            .or_else(|| {
                tab.session_binaries()
                    .find_map(|binary| self.file_name_for(binary))
            })
    }

    /// Name each attached session's binary after its file, once a tab or a
    /// saved place shows which file it is. The name stays when that tab
    /// closes.
    pub(super) fn name_session_files(&mut self) {
        for index in 0..self.tabs.len() {
            let tab = &self.tabs[index];
            if !tab.session.attached || tab.state.binary.is_none() {
                continue;
            }
            let Some(name) = tab
                .session_binaries()
                .find_map(|binary| self.file_name_for(binary))
            else {
                continue;
            };
            if let Some(binary) = self.tabs[index].state.binary.as_mut()
                && binary.shown_name.as_ref() != Some(&name)
            {
                binary.shown_name = Some(name);
            }
        }
    }

    /// The open tabs, for every Diff view that compares with one: a diff
    /// goes when either tab closes or opens another file. Then what the
    /// views asked for: a picked tab opens its file, a function of the
    /// other build opens in its tab.
    pub(super) fn sync_diffs(&mut self) {
        let needed = self.tabs.iter().any(Tab::diff_needs_peers);
        if needed {
            let peers = self.diff_peers();
            for tab in &mut self.tabs {
                tab.set_diff_peers(&peers);
            }
        }
        for index in 0..self.tabs.len() {
            if let Some(uid) = self.tabs[index].take_diff_load()
                && let Some(peer) = self.tab_index(uid)
            {
                self.load_dormant(peer);
            }
            if let Some((uid, address)) = self.tabs[index].take_diff_jump()
                && let Some(peer) = self.tab_index(uid)
            {
                self.activate(peer);
                self.tabs[peer].open_diff_function(address);
            }
        }
        for tab in &mut self.tabs {
            tab.open_pending_diff_function();
        }
    }

    /// Every tab as a Diff view lists it.
    pub(super) fn diff_peers(&self) -> Vec<DiffPeer> {
        (0..self.tabs.len())
            .map(|index| {
                let tab = &self.tabs[index];
                let tip = match tab.path() {
                    Some(path) => path.display().to_string(),
                    None => self.tab_label(index),
                };
                DiffPeer {
                    uid: tab.uid,
                    label: self.tab_name(index),
                    binary_id: tab.binary_id().map(str::to_owned),
                    failed: tab.failed(),
                    tip,
                    names: PeerNames::of(tab.uid, tab.state.binary.as_ref()),
                }
            })
            .collect()
    }

    /// The file name of a binary ID, from what this window knows: a file
    /// tab with that SHA-256 (loaded or not), or a place saved for it.
    /// The engine's store keeps no file names.
    pub(super) fn file_name_for(&self, binary: &str) -> Option<String> {
        self.tabs
            .iter()
            .find(|tab| !tab.session.attached && tab.is_binary(binary))
            .map(Tab::label)
            .or_else(|| {
                let digest = crate::tab::parse_digest(binary)?;
                let saved = self.shelf.get(&digest)?;
                Some(crate::tab::file_label(&saved.path))
            })
    }

    pub(super) fn strip_tabs(&self) -> Vec<StripTab> {
        self.tabs
            .iter()
            .enumerate()
            .map(|(index, tab)| {
                let label = self.tab_name(index);
                let tooltip = match (&tab.session.id, tab.path()) {
                    (Some(session), _) if tab.session.attached => {
                        format!("{label}\nFollows agent session {}", &session[..8])
                    }
                    (_, Some(path)) => path.display().to_string(),
                    _ => label.clone(),
                };
                StripTab {
                    label,
                    tooltip,
                    active: index == self.active,
                    pinned: tab.meta.pinned,
                    color: tab.meta.color,
                    group: tab.meta.group,
                    state: tab_state(tab),
                    session: tab.session.attached,
                    agents: tab.agents_here,
                    unread: tab.agent_unread,
                    pulse: tab.agent_pulse(),
                }
            })
            .collect()
    }

    pub(super) fn strip_action(&mut self, action: StripAction) {
        match action {
            StripAction::Activate(index) => self.activate(index),
            StripAction::Close(index) => self.close(index),
            StripAction::CloseOthers(index) => {
                self.activate(index);
                self.run_command(&self.ctx.clone(), Command::CloseOtherTabs);
            }
            StripAction::CompareWith(index) => {
                if index < self.tabs.len() {
                    self.activate(index);
                    let ctx = self.ctx.clone();
                    self.tabs[index].start_compare(&ctx);
                }
            }
            StripAction::Move { from, to, group } => {
                if from >= self.tabs.len() {
                    return;
                }
                // Pinned tabs stay out of groups; a drop next to a group's
                // tab joins it, elsewhere leaves it.
                let group = group.filter(|_| !self.tabs[from].meta.pinned);
                let index = self.move_tab(from, to);
                self.tabs[index].meta.group = group;
                self.tidy_groups();
            }
            StripAction::Pin(index) => self.toggle_pin(index),
            StripAction::Color(index, color) => {
                if let Some(tab) = self.tabs.get_mut(index) {
                    tab.meta.color = color;
                }
            }
            StripAction::NewGroup(index) => self.new_group(index),
            StripAction::AddToGroup(index, id) => self.set_group(index, Some(id)),
            StripAction::Ungroup(index) => self.set_group(index, None),
            StripAction::ToggleGroup(id) => {
                if let Some(group) = self.groups.get_mut(id) {
                    group.collapsed = !group.collapsed;
                }
            }
            StripAction::RenameGroup(id, name) => {
                if let Some(group) = self.groups.get_mut(id)
                    && !name.is_empty()
                {
                    group.name = name;
                }
            }
            StripAction::GroupColor(id, color) => {
                if let Some(group) = self.groups.get_mut(id) {
                    group.color = color;
                }
            }
            StripAction::UngroupAll(id) => {
                for tab in &mut self.tabs {
                    if tab.meta.group == Some(id) {
                        tab.meta.group = None;
                    }
                }
                self.tidy_groups();
            }
            StripAction::CloseGroup(id) => self.close_group(id),
        }
    }

    /// Keep a tab's place on the shelf.
    pub(super) fn shelve(&mut self, tab: &Tab) {
        if self.options.screenshot.is_none()
            && !tab.session.attached
            && let Some(workspace) = tab.shelf_place(self.zoom, self.window)
        {
            self.shelf.put(workspace);
        }
    }

    /// Release the documents (and stop the engines) of idle tabs beyond
    /// the Settings' live tab limit, least recently shown first, once they
    /// have been hidden for the Settings' time. More than [`OVER_LIMIT`]
    /// beyond the limit, any hidden idle tab goes, however recently shown.
    pub(super) fn release_idle(&mut self) {
        let live = |tab: &Tab| {
            tab.dormant.is_none() && tab.waiting_session.is_none() && !tab.session.attached
        };
        // Whether an agent uses a tab's server is known only from a
        // session list; without one, keep every tab that has a session.
        let sessions_known = self.sessions_listed && self.discovery_error.is_none();
        let limit = self.settings.live_tabs();
        let release_after = self.settings.release_after();
        let mut count = self.tabs.iter().filter(|tab| live(tab)).count();
        while count > limit {
            let hidden_for = if count > limit + OVER_LIMIT {
                Duration::ZERO
            } else {
                release_after
            };
            let candidate = self
                .tabs
                .iter()
                .enumerate()
                .filter(|(index, tab)| {
                    *index != self.active
                        && live(tab)
                        && !tab.loading()
                        && !tab.analyzing()
                        && !tab.needs_attention()
                        && !tab.writing()
                        && !interop::busy_for(&self.ctx, tab.uid)
                        && !tab.debug_open()
                        && tab.binary_id().is_some()
                        && (sessions_known || tab.session.id.is_none())
                        && !self.agents_in_own_session(tab)
                        && tab.shown_at.elapsed() >= hidden_for
                })
                .min_by_key(|(_, tab)| tab.shown_at)
                .map(|(index, _)| index);
            let Some(index) = candidate else {
                return;
            };
            let (zoom, window) = (self.zoom, self.window);
            if let Some(workspace) = self.tabs[index].shelf_place(zoom, window) {
                self.shelf.put(workspace);
            }
            let ctx = self.ctx.clone();
            self.tabs[index].release(&ctx, zoom);
            count -= 1;
        }
    }

    pub(super) fn pick_files(&mut self) {
        if let Some(paths) = crate::file_dialog::new()
            .set_title("Open binaries")
            .pick_files()
        {
            self.open_many(paths);
        }
    }
}

/// How far beyond the live tab limit tabs may stay loaded while they wait
/// to have been hidden long enough.
pub(super) const OVER_LIMIT: usize = 2;

/// What the strip and the Files sidebar show of a tab's document.
pub(super) fn tab_state(tab: &Tab) -> TabState {
    if tab.failed() {
        TabState::Failed
    } else if tab.dormant.is_some() || tab.waiting_session.is_some() {
        TabState::Dormant
    } else if tab.loading() {
        TabState::Loading
    } else if tab.analyzing() {
        TabState::Analyzing(analysis_fraction(&tab.analysis_summary().0))
    } else {
        TabState::Live
    }
}

/// The fraction done of a running analysis, from its summary
/// ("analyzing 120/480 functions").
fn analysis_fraction(summary: &str) -> Option<f32> {
    let counts = summary
        .strip_prefix("analyzing ")?
        .split_whitespace()
        .next()?;
    let (done, total) = counts.split_once('/')?;
    let (done, total) = (done.parse::<u64>().ok()?, total.parse::<u64>().ok()?);
    (total > 0).then(|| (done as f64 / total as f64).clamp(0.0, 1.0) as f32)
}

/// Where a reopened tab goes: its old place when known (else `fallback`),
/// kept among the pinned tabs if it was pinned and after them if not.
fn reopen_index(
    place: Option<usize>,
    fallback: usize,
    len: usize,
    pinned: usize,
    was_pinned: bool,
) -> usize {
    let index = place.unwrap_or(fallback).min(len);
    if was_pinned {
        index.min(pinned)
    } else {
        index.max(pinned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tab::{ANALYSIS_DWELL, LOAD_DWELL};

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

    fn labels(app: &ZwordApp) -> Vec<String> {
        app.tabs.iter().map(Tab::label).collect()
    }

    #[test]
    fn reopen_closed_restores_the_place_and_the_pin() {
        let mut app = app();
        for (i, name) in ["/a", "/b", "/c", "/d", "/e"].iter().enumerate() {
            let tab = loaded(&app, name, char::from(b'a' + i as u8));
            app.tabs.push(tab);
        }
        app.tabs[0].meta.pinned = true;
        app.tabs[1].meta.pinned = true;
        app.tabs[1].meta.color = Some(crate::tabset::TagColor::Gray);
        app.active = 4;
        // A pinned tab in the middle of the pinned run.
        app.close(1);
        assert_eq!(labels(&app), ["a", "c", "d", "e"]);
        app.reopen_closed();
        assert_eq!(labels(&app), ["a", "b", "c", "d", "e"]);
        assert!(app.tabs[1].meta.pinned);
        assert_eq!(app.tabs[1].meta.color, Some(crate::tabset::TagColor::Gray));
        assert_eq!(app.tabs[1].meta.closed_at, None);
        assert_eq!(app.active, 1);
        // An unpinned tab far from the active one.
        app.active = 0;
        app.close(3);
        app.reopen_closed();
        assert_eq!(labels(&app), ["a", "b", "c", "d", "e"]);
        assert!(!app.tabs[3].meta.pinned);
        assert_eq!(app.active, 3);
        // Two closes reopen in reverse order, each in its place.
        app.close(4);
        app.close(2);
        app.reopen_closed();
        app.reopen_closed();
        assert_eq!(labels(&app), ["a", "b", "c", "d", "e"]);
    }

    #[test]
    fn reopened_tabs_stay_on_their_side_of_the_pins() {
        // Pinned: never after the pinned run; unpinned: never inside it.
        assert_eq!(reopen_index(Some(5), 9, 6, 2, true), 2);
        assert_eq!(reopen_index(Some(0), 9, 6, 2, false), 2);
        assert_eq!(reopen_index(Some(9), 0, 6, 2, false), 6);
        assert_eq!(reopen_index(None, 4, 6, 2, false), 4);
    }

    #[test]
    fn analysis_progress_reads_from_the_summary() {
        assert_eq!(analysis_fraction("analyzing 120/480 functions"), Some(0.25));
        assert_eq!(analysis_fraction("analyzing 0/0 functions"), None);
        assert_eq!(analysis_fraction("preparing analysis"), None);
        assert_eq!(analysis_fraction("analyzed: 3 complete"), None);
    }

    fn dormant_tabs(app: &mut ZwordApp, count: usize) {
        for i in 0..count {
            let tab = Tab::dormant(&app.ctx, format!("/nonexistent/f{i}").into(), None);
            app.tabs.push(tab);
        }
    }

    /// One frame's input for [`ZwordApp::load_shown`].
    fn frame_with(app: &mut ZwordApp, events: Vec<egui::Event>, now: Instant) {
        let ctx = app.ctx.clone();
        let raw = egui::RawInput {
            events,
            ..Default::default()
        };
        let mut out = ctx.run_ui(raw, |_| app.load_shown(&ctx, now));
        out.textures_delta.clear();
    }

    #[test]
    fn cycling_passes_tabs_without_opening_them() {
        let mut app = app();
        dormant_tabs(&mut app, 6);
        let ctx = app.ctx.clone();
        let now = Instant::now();
        // Ctrl+Tab every 400 ms: each tab is shown, none is opened.
        for step in 0..5 {
            app.run_command(&ctx, Command::NextTab);
            let at = now + Duration::from_millis(400 * step);
            for (index, tab) in app.tabs.iter_mut().enumerate() {
                tab.note_shown(index == app.active, at);
            }
            frame_with(&mut app, Vec::new(), at + Duration::from_millis(399));
        }
        assert_eq!(app.active, 5);
        assert!(app.tabs.iter().all(|tab| tab.dormant.is_some()));
        // Staying on one opens it.
        let at = now + Duration::from_secs(2);
        app.tabs[5].note_shown(false, at);
        app.tabs[5].note_shown(true, at);
        frame_with(&mut app, Vec::new(), at + LOAD_DWELL);
        assert!(app.tabs[5].dormant.is_none());
        assert_eq!(
            app.tabs.iter().filter(|tab| tab.dormant.is_none()).count(),
            1
        );
        // A chosen tab (a click in the strip, a tab number) opens at once.
        app.run_command(&ctx, Command::TabNumber(1));
        assert!(app.tabs[0].dormant.is_none());
    }

    #[test]
    fn acting_in_a_passed_tab_opens_it() {
        let mut app = app();
        dormant_tabs(&mut app, 3);
        let ctx = app.ctx.clone();
        let now = Instant::now();
        app.run_command(&ctx, Command::NextTab);
        app.tabs[1].note_shown(true, now);
        let key = |key, modifiers| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers,
        };
        // Another Ctrl+Tab is not acting in it.
        frame_with(
            &mut app,
            vec![key(egui::Key::Tab, egui::Modifiers::CTRL)],
            now,
        );
        assert!(app.tabs[1].dormant.is_some());
        // A plain key is.
        frame_with(
            &mut app,
            vec![key(egui::Key::ArrowDown, egui::Modifiers::NONE)],
            now,
        );
        assert!(app.tabs[1].dormant.is_none());
    }

    #[test]
    fn restart_and_idle_release_skip_drafts_and_submitted_type_writes() {
        let mut app = app();
        app.settings.live_tabs = 2;
        app.settings.release_after_secs = 30;
        for id in ['a', 'b', 'c', 'd'] {
            let mut tab = loaded(&app, &format!("/{id}"), id);
            tab.shown_at = Instant::now() - Duration::from_secs(60);
            app.tabs.push(tab);
        }
        app.tabs[0].edit_type_for_test(None);
        app.tabs[1].edit_bookmark_for_test();
        app.tabs[2].edit_type_for_test(Some(&app.ctx));
        app.apply_settings();
        app.active = 3;
        app.release_idle();
        for index in 0..3 {
            assert!(app.tabs[index].restart && app.tabs[index].dormant.is_none());
            assert!(!app.restart_if_due(index));
        }
        app.tabs[0].discard_edits();
        assert!(app.restart_if_due(0));
        assert!(app.tabs[0].dormant.is_some());
    }

    #[test]
    fn tab_limits_follow_the_settings() {
        let old = Instant::now() - Duration::from_secs(60);
        let tabs = |app: &mut ZwordApp, count: usize, shown: Instant| {
            for i in 0..count {
                let mut tab = loaded(app, &format!("/f{i}"), char::from(b'a' + i as u8));
                tab.shown_at = shown + Duration::from_millis(i as u64);
                app.tabs.push(tab);
            }
        };
        // Four loaded, two kept: the two shown least recently go once they
        // have been hidden the Settings' time.
        let mut app = app();
        app.settings.live_tabs = 2;
        app.settings.release_after_secs = 30;
        tabs(&mut app, 4, old);
        app.active = 3;
        app.release_idle();
        let dormant: Vec<bool> = app.tabs.iter().map(|tab| tab.dormant.is_some()).collect();
        assert_eq!(dormant, [true, true, false, false]);
        // A released tab keeps its list to paint at once.
        assert!(app.tabs[0].state.binary.as_ref().is_some_and(|b| b.kept));
        app.settings.release_after_secs = 120;
        let mut app = self::app();
        app.settings.live_tabs = 2;
        tabs(&mut app, 4, old);
        app.release_idle();
        assert!(
            app.tabs.iter().all(|tab| tab.dormant.is_none()),
            "hidden 60 s of 120"
        );
        // Far over the limit, recently shown tabs go too, down to the
        // limit plus two.
        let mut app = self::app();
        app.settings.live_tabs = 2;
        tabs(&mut app, 7, Instant::now());
        app.active = 6;
        app.release_idle();
        let live = app.tabs.iter().filter(|tab| tab.dormant.is_none()).count();
        assert_eq!(live, 2 + OVER_LIMIT);
        assert!(app.tabs[6].dormant.is_none(), "never the shown tab");
    }

    #[test]
    fn at_most_two_automatic_analyses_start_at_once() {
        let mut app = app();
        let ctx = app.ctx.clone();
        for (i, name) in ["/a", "/b", "/c", "/d"].iter().enumerate() {
            let mut tab = loaded(&app, name, char::from(b'a' + i as u8));
            tab.want_auto_analysis_for_test(1000);
            app.tabs.push(tab);
        }
        let now = Instant::now();
        let shown = |app: &mut ZwordApp, index: usize| {
            app.active = index;
            for (i, tab) in app.tabs.iter_mut().enumerate() {
                tab.note_shown(i == index, now);
            }
        };
        // Shown for less than the dwell: not queued.
        shown(&mut app, 0);
        app.run_analysis_queue(&ctx, now + ANALYSIS_DWELL / 2);
        assert!(app.tabs[0].wants_auto_analysis());
        assert_eq!(app.tabs[0].auto_analysis_queued(), None);
        // Past it: queued, and started at once while slots are free.
        app.run_analysis_queue(&ctx, now + ANALYSIS_DWELL);
        assert!(!app.tabs[0].wants_auto_analysis());
        // Three wait: the two waiting longest start (they fail at once
        // here: no server), the third at the next frame.
        let mut app = self::app();
        for (i, name) in ["/a", "/b", "/c"].iter().enumerate() {
            let mut tab = loaded(&app, name, char::from(b'a' + i as u8));
            tab.want_auto_analysis_for_test(1000);
            tab.queue_auto_analysis(now + Duration::from_millis(10 - i as u64));
            app.tabs.push(tab);
        }
        app.run_analysis_queue(&ctx, now);
        let started: Vec<bool> = app
            .tabs
            .iter()
            .map(|tab| !tab.wants_auto_analysis())
            .collect();
        assert_eq!(started, [false, true, true], "longest waiting first");
        app.run_analysis_queue(&ctx, now);
        assert!(!app.tabs[0].wants_auto_analysis());
    }

    #[test]
    fn launch_options_win_over_a_restored_tab_for_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ls");
        std::fs::write(&file, b"not run").unwrap();
        let file = canonical(&file);
        let mut app = app();
        app.restore_dormant(SavedTabs {
            tabs: vec![
                SavedTab {
                    path: "/nonexistent/other".into(),
                    ..Default::default()
                },
                SavedTab {
                    path: file.clone(),
                    meta: TabMeta {
                        pinned: true,
                        ..Default::default()
                    },
                    ..Default::default()
                },
            ],
            active: 0,
            ..Default::default()
        });
        // Pinned, so first; the other tab was the active one.
        assert_eq!(app.tabs[1].label(), "other");
        app.active = 1;
        let uid = app.tabs[0].uid;
        let options = LaunchOptions {
            file: Some(file.clone()),
            select: Some(0x1000016e0),
            ..app.options.clone()
        };
        app.launch(None, &options);
        // The same tab, shown and opened with the command line's place.
        assert_eq!(app.tabs.len(), 2);
        assert_eq!(app.active, 0);
        assert_eq!(app.tabs[0].uid, uid);
        assert!(app.tabs[0].meta.pinned);
        assert!(app.tabs[0].dormant.is_none());
        assert_eq!(
            app.tabs[0].launch_options_for_test().select,
            Some(0x1000016e0)
        );
        // A plain open of the same file changes nothing.
        let mut plain = self::app();
        plain
            .tabs
            .push(Tab::dormant(&plain.ctx, file.clone(), None));
        plain.open(file);
        assert_eq!(plain.tabs[0].launch_options_for_test().select, None);
    }

    #[test]
    fn session_tabs_carry_a_mark_not_a_suffix() {
        let mut app = app();
        app.tabs.push(loaded(&app, "/bin/ls", 'a'));
        let mut session = loaded(&app, "Artifact dddddddd", 'd');
        session.session.attached = true;
        session.session.id = Some("4".repeat(24));
        session.session.aliases.push("a".repeat(64));
        app.tabs.push(session);
        app.name_session_files();
        assert_eq!(app.tab_label(1), "ls (session)");
        let strip = app.strip_tabs();
        assert!(!strip[0].session);
        assert!(strip[1].session);
        assert_eq!(strip[1].label, "ls");
        let rows = app.file_rows();
        assert!(rows[1].session);
        assert_eq!(rows[1].label, strip[1].label);
        assert_eq!(rows[0].state, TabState::Live);
    }

    #[test]
    fn compare_with_follows_both_tabs() {
        let mut app = app();
        app.tabs.push(loaded(&app, "/chain-gcc", 'a'));
        app.tabs.push(loaded(&app, "/chain-clang", 'b'));
        let (gcc, clang) = (app.tabs[0].uid, app.tabs[1].uid);
        let peers = app.diff_peers();
        assert_eq!(peers.len(), 2);
        assert_eq!(peers[1].label, "chain-clang");
        assert_eq!(peers[1].binary_id.as_deref(), Some(&*"b".repeat(64)));
        assert_eq!(peers[1].tip, "/chain-clang");
        // Tab > Compare With… shows the Diff view asking which tab.
        app.strip_action(StripAction::CompareWith(0));
        assert_eq!(app.tabs[0].inspector_panel(), DetailPanel::Diff);
        assert!(app.tabs[0].diff_needs_peers());
        assert!(!app.tabs[1].diff_needs_peers());
        app.sync_diffs();
        assert!(app.tabs[0].compare_with_tab(clang));
        assert!(!app.tabs[0].compare_with_tab(gcc), "not with itself");
        app.sync_diffs();
        assert_eq!(app.tabs[0].diff_partner(), Some(clang));
        // The other tab closes: the diff goes.
        app.close(1);
        app.sync_diffs();
        assert_eq!(app.tabs[0].diff_partner(), None);
    }

    #[test]
    fn a_tab_picked_before_it_opened_is_opened() {
        let mut app = app();
        app.tabs.push(loaded(&app, "/chain-gcc", 'a'));
        app.tabs.push(Tab::dormant(
            &app.ctx,
            PathBuf::from("/nonexistent/chain-clang"),
            None,
        ));
        let clang = app.tabs[1].uid;
        app.strip_action(StripAction::CompareWith(0));
        app.sync_diffs();
        assert!(app.tabs[0].compare_with_tab(clang));
        // The pick asks the app to open the tab (here it cannot), and the
        // diff waits for no tab that failed.
        app.sync_diffs();
        assert!(app.tabs[1].dormant.is_none(), "the tab was opened");
        assert_eq!(app.active, 0, "the diff's tab stays shown");
        app.sync_diffs();
        assert!(app.tabs[1].failed());
        assert_eq!(app.tabs[0].diff_partner(), None);
    }
}
