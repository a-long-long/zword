// theme-lint: 0
//! Opening, attaching, restoring and releasing a tab's documents, the
//! analysis job, the changed-file prompt and the scripted `--screenshot` run.

use std::time::{Duration, Instant};

use super::*;
use crate::analysis_job;
use crate::session_view::ArtifactFacts;
use crate::theme::{text, tokens, widgets};

/// A shown tab that is not loaded opens its file after this long, unless
/// the user acts in it first: cycling through tabs passes it by.
pub(crate) const LOAD_DWELL: Duration = Duration::from_millis(500);
/// A shown tab's automatic analysis joins the queue after this long.
pub(crate) const ANALYSIS_DWELL: Duration = Duration::from_secs(2);

/// State of the tab's lifecycle, a field of [`Tab`].
#[derive(Default)]
pub(super) struct LifecycleState {
    /// Since when this tab is the shown one; `None` while hidden.
    shown_since: Option<Instant>,
    /// Since when its automatic analysis waits for one of the
    /// [`analysis_job::MAX_SWEEPS`] slots.
    queued_since: Option<Instant>,
    /// What the command line asked for explicitly: it wins over the place
    /// restored for the file, which goes onto Back.
    launch: LaunchPlace,
    /// The attached artifact's facts and stored analysis, read once per
    /// binary ID.
    source: Option<(String, Option<SourceStatus>)>,
    source_remote: crate::remote::Remote<SourceStatus>,
    pub(super) stored: functions::StoredStatuses,
}

/// The parts of a launch the user gave explicitly.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct LaunchPlace {
    /// `--select`, `--line` or `--panel`.
    pub location: bool,
    /// `--filter`.
    pub filter: bool,
    /// `--string-query`.
    pub strings: bool,
}

impl LaunchPlace {
    pub(crate) fn of(options: &LaunchOptions) -> Self {
        LaunchPlace {
            location: options.select.is_some()
                || options.line.is_some()
                || options.panel != DetailPanel::default()
                || options.show_callees
                || options.show_annotations,
            filter: options.filter.is_some(),
            strings: options.string_query.is_some(),
        }
    }

    pub(crate) fn any(self) -> bool {
        self.location || self.filter || self.strings
    }
}

/// What a session's artifact is and how far the store's analysis of it got,
/// read when a tab attaches to it.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct SourceStatus {
    pub facts: ArtifactFacts,
    /// The furthest stored sweep, when no job runs it.
    pub sweep: Option<Progress>,
    /// A job runs the sweep now: its progress label.
    pub running: Option<String>,
}

/// A tab that is not loaded: what to open when it is shown.
#[derive(Clone)]
pub(crate) struct Dormant {
    pub path: PathBuf,
    pub workspace: Option<Workspace>,
    /// The file's SHA-256 (its binary ID): saved with its workspace, or
    /// for a file restored but never opened, read in the background. For
    /// names and agent counts only; opening checks the file again.
    pub(super) digest: Arc<OnceLock<[u8; 32]>>,
}

/// An agent session tab restored at launch, not attached yet.
#[derive(Clone, Debug)]
pub(crate) struct WaitingSession {
    pub id: String,
    /// The tab's title when it was saved.
    pub label: Option<String>,
}

impl Dormant {
    pub(super) fn new(ctx: &egui::Context, path: PathBuf, workspace: Option<Workspace>) -> Self {
        let digest = Arc::new(OnceLock::new());
        match &workspace {
            Some(workspace) => {
                let _ = digest.set(workspace.digest);
            }
            None => hash_later(ctx, path.clone(), digest.clone()),
        }
        Dormant {
            path,
            workspace,
            digest,
        }
    }

    pub fn digest(&self) -> Option<&[u8; 32]> {
        self.digest.get()
    }
}

/// Files over this size are not read just to name a tab.
const HASH_LIMIT: u64 = 256 << 20;

/// Read `path`'s SHA-256 into `slot` on one shared background thread (the
/// file is only read, never run).
fn hash_later(ctx: &egui::Context, path: PathBuf, slot: Arc<OnceLock<[u8; 32]>>) {
    type Job = (PathBuf, Arc<OnceLock<[u8; 32]>>, egui::Context);
    static QUEUE: OnceLock<Option<std::sync::mpsc::Sender<Job>>> = OnceLock::new();
    let queue = QUEUE.get_or_init(|| {
        let (send, receive) = std::sync::mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("zword-gui-hash".into())
            .spawn(move || {
                for (path, slot, ctx) in receive {
                    if let Some(digest) = file_digest(&path) {
                        let _ = slot.set(digest);
                        ctx.request_repaint();
                    }
                }
            })
            .ok()
            .map(|_| send)
    });
    if let Some(queue) = queue {
        let _ = queue.send((path, slot, ctx.clone()));
    }
}

fn file_digest(path: &Path) -> Option<[u8; 32]> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut file = std::fs::File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    if !metadata.is_file() || metadata.len() > HASH_LIMIT {
        return None;
    }
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; 1 << 16];
    loop {
        match file.read(&mut buffer).ok()? {
            0 => break,
            count => hasher.update(&buffer[..count]),
        }
    }
    Some(hasher.finalize().into())
}

impl Tab {
    /// A tab that opens `path` (restoring `workspace`) when first shown.
    pub fn dormant(ctx: &egui::Context, path: PathBuf, workspace: Option<Workspace>) -> Self {
        let mut tab = Tab::new(ctx, LaunchOptions::default());
        tab.dormant = Some(Dormant::new(ctx, path, workspace));
        tab
    }

    /// A tab that attaches to the agent session `id` when first shown,
    /// titled `label` until then.
    pub fn waiting_session(ctx: &egui::Context, id: String, label: Option<String>) -> Self {
        let mut tab = Tab::new(ctx, LaunchOptions::default());
        tab.waiting_session = Some(WaitingSession { id, label });
        tab
    }

    /// Start the scripted `--screenshot` / `--select` run of the first tab.
    pub fn start_script(&mut self) {
        if self.options.screenshot.is_some()
            || self.options.select.is_some()
            || self.options.show_annotations
        {
            self.script = if self.state.binary.is_some() {
                Script::WaitList
            } else {
                Script::Shot
            };
        }
    }

    /// Open `path` in this tab with a fresh server. With `restore`, the
    /// file must still have the saved digest (else the changed-file prompt).
    pub fn open_file(
        &mut self,
        settings: ServerSettings,
        path: PathBuf,
        size: u64,
        restore: Option<Workspace>,
        private_session: bool,
        auto_analysis: bool,
    ) {
        self.dormant = None;
        // The shelf knows files by their digest, not views of them.
        self.shelf_lookup = restore.is_none() && self.firmware.is_none();
        self.worker.set_private_session(private_session);
        self.session = SessionUi::default();
        let generation = if let Some(choice) = &self.firmware {
            self.worker.open_firmware(
                settings,
                path.clone(),
                restore.as_ref().map(|workspace| workspace.digest),
                choice.clone(),
            )
        } else if let Some(workspace) = &restore {
            self.worker
                .open_verified(settings, path.clone(), workspace.digest)
        } else {
            self.worker.open(settings, path.clone())
        };
        if restore.is_some() {
            // Shown again after a release: its kept list stays in view.
            self.state.begin_reopen(path, generation);
        } else {
            self.state.begin_open(path, generation);
        }
        if let Some(choice) = &self.firmware {
            self.state.activity.log(format!(
                "Opening as a raw firmware image: {}",
                choice.describe()
            ));
        }
        self.reset_open_view();
        self.pending_workspace = restore;
        self.changed_workspace = None;
        self.auto_analysis = auto_analysis;
        self.analysis_file_size = self.options.screenshot.is_none().then_some(size);
    }

    pub(super) fn reset_open_view(&mut self) {
        self.analysis = None;
        self.analysis_progress = None;
        self.analysis_rate = Rate::default();
        self.analysis_error = None;
        self.analysis_cancelling = false;
        self.analysis_file_size = None;
        self.prompt_analysis = false;
        self.lifecycle.queued_since = None;
        self.lifecycle.source = None;
        self.lifecycle.source_remote.cancel();
        self.lifecycle.stored.reset();
        self.details.reset_selection();
        self.show_details = false;
        self.details.strings = Paged::default();
        self.details.hex_override = None;
        // A pinned view belongs to the file it was pinned in.
        self.panes.pinned = None;
        self.pending_instruction = None;
        self.quick_open.close();
        self.back.clear();
        self.forward.clear();
    }

    pub fn attach_session(&mut self, id: String) {
        if !valid_session_id(&id) {
            self.state.activity.error("Invalid Zword session ID.");
            return;
        }
        self.dormant = None;
        self.waiting_session = None;
        self.shelf_lookup = false;
        self.reset_open_view();
        self.pending_workspace = None;
        self.changed_workspace = None;
        self.session = SessionUi {
            attached: true,
            // Known from the start, so agent navigation and the Agents
            // sidebar find this tab while it connects.
            id: Some(id.clone()),
            ..SessionUi::default()
        };
        let generation = self.worker.attach(id);
        self.state.begin_open("Local session".into(), generation);
    }

    /// Attach to a session and show `navigation` (an artifact the agent
    /// asked for) in this tab.
    pub fn attach_for(&mut self, session_id: String, navigation: Navigation) {
        self.attach_session(session_id);
        self.session.navigation = Some(navigation);
        self.session.adopting = true;
    }

    /// The file digest to look up on the shelf, once, after an open.
    pub fn shelf_lookup(&mut self) -> Option<[u8; 32]> {
        if !self.shelf_lookup || self.binary_id().is_none() {
            return None;
        }
        self.shelf_lookup = false;
        if self.pending_workspace.is_some() {
            return None;
        }
        self.state.binary.as_ref().and_then(|b| b.source_digest)
    }

    pub fn restore_shelved(&mut self, saved: Workspace) {
        self.state.activity.log(format!(
            "Restored the last place in this file (saved for {})",
            saved.path.display()
        ));
        self.pending_workspace = Some(saved);
    }

    pub(super) fn apply_workspace(&mut self) {
        if self.binary_id().is_none() {
            return;
        }
        let Some(workspace) = self.pending_workspace.take() else {
            return;
        };
        self.details.debug.apply_plan(&workspace.debug);
        // What the command line gave wins, once: the first place restored
        // for this open.
        let launch = std::mem::take(&mut self.lifecycle.launch);
        let panes = workspace.panes;
        if !launch.filter {
            self.state.filter = workspace.filter;
        }
        if !launch.strings {
            self.details.string_input = workspace.string_query.clone();
            self.details.string_query = workspace.string_query;
        }
        if launch.location {
            // The command line's place is shown; the restored one is one
            // step back, after its own history and before anything this
            // open already did.
            let mut back = workspace.back;
            if workspace.location.meaningful() {
                back.push(workspace.location);
            }
            back.append(&mut self.back);
            self.back = last(back, HISTORY_LIMIT);
            self.forward.clear();
            self.restore_panes(panes);
            return;
        }
        self.details.direction = if workspace.show_callees {
            ReferenceDirection::Callees
        } else {
            ReferenceDirection::Callers
        };
        self.show_location(workspace.location);
        self.back = last(workspace.back, HISTORY_LIMIT);
        self.forward = last(workspace.forward, HISTORY_LIMIT);
        self.details.graph_viewport.restore(workspace.graph);
        self.restore_panes(panes);
    }

    /// Take the command line's explicit options in a tab that already
    /// exists for the file (restored, released or loaded): they win over
    /// its saved place, which goes onto Back. A loaded tab shows them now
    /// (the app starts the script that selects `--select`).
    pub fn apply_launch(&mut self, options: LaunchOptions) {
        let launch = LaunchPlace::of(&options);
        if let Some(filter) = &options.filter {
            self.state.filter = filter.clone();
        }
        if let Some(query) = &options.string_query {
            self.details.string_input = query.clone();
            self.details.string_query = query.clone();
        }
        if launch.location {
            self.details.panel = options.panel;
            self.details.direction = if options.show_callees {
                ReferenceDirection::Callees
            } else {
                ReferenceDirection::Callers
            };
        }
        self.options = options;
        self.lifecycle.launch = launch;
    }

    /// Mark the explicit command-line options this tab was made with
    /// ([`Tab::new`]) to win over the place restored for its file.
    pub fn launched(mut self) -> Self {
        self.lifecycle.launch = LaunchPlace::of(&self.options);
        self
    }

    pub(super) fn changed_workspace_prompt(&mut self, ctx: &egui::Context) {
        let Some(path) = self.changed_workspace.clone() else {
            return;
        };
        let modal = egui::Modal::new(egui::Id::unique("workspace_changed")).show(ctx, |ui| {
            widgets::confirmation(ui, "The saved file has changed");
            ui.label(text::ui(text::display_label(&path.display().to_string())));
            ui.add_space(tokens::S5);
            ui.horizontal(|ui| {
                if ui.add(widgets::action("Dismiss")).clicked() {
                    self.changed_workspace = None;
                }
                if ui.add(widgets::primary("Open changed file")).clicked() {
                    self.changed_workspace = None;
                    self.reopen = Some(path);
                }
            });
        });
        if modal.should_close() {
            self.changed_workspace = None;
        }
    }

    /// This tab's place for the shelf, which knows files by their digest:
    /// none for a view of a firmware image, whose addresses are its own.
    pub fn shelf_place(&self, zoom: f32, window: Option<WindowBounds>) -> Option<Workspace> {
        if self.firmware.is_some() {
            return None;
        }
        self.workspace(zoom, window)
    }

    /// This tab's place, to save (the window is the app's). `_zoom` is not
    /// saved: the zoom is an app setting, not a file's.
    pub fn workspace(&self, _zoom: f32, window: Option<WindowBounds>) -> Option<Workspace> {
        if let Some(dormant) = &self.dormant {
            return dormant.workspace.clone();
        }
        let binary = self.state.binary.as_ref()?;
        binary.binary_id.as_ref()?;
        let mut location = self.current_location();
        if let Some(instruction) = self.pending_instruction {
            location.instruction = Some(instruction);
        }
        Some(Workspace {
            path: binary.path.clone(),
            digest: binary.source_digest?,
            location,
            back: self.back.clone(),
            forward: self.forward.clone(),
            filter: self.state.filter.clone(),
            string_query: self.details.string_query.clone(),
            show_callees: self.details.direction == ReferenceDirection::Callees,
            graph: self.details.graph_viewport.snapshot(),
            window,
            panes: self.saved_panes(),
            debug: self.details.debug.plan(),
        })
    }

    pub(super) fn start_analysis(&mut self, ctx: &egui::Context) {
        let Some(binary_id) = self.binary_id().map(str::to_owned) else {
            return;
        };
        self.analysis_cancelling = false;
        self.analysis_error = None;
        self.analysis_rate = Rate::default();
        self.prompt_analysis = false;
        // Started (by the user or the queue): no automatic start later.
        self.analysis_file_size = None;
        self.lifecycle.queued_since = None;
        let sweep = self.analysis_progress.as_ref().map(|p| p.sweep_id.clone());
        match AnalysisTask::start(self.worker.clone(), binary_id, sweep, ctx.clone()) {
            Ok(task) => self.analysis = Some(task),
            Err(message) => self.analysis_error = Some(message),
        }
    }

    /// Read the analysis job's updates. Automatic analysis does not start
    /// here: the app queues it ([`Tab::queue_auto_analysis`]) once the tab
    /// has been shown for [`ANALYSIS_DWELL`], and starts at most
    /// [`analysis_job::MAX_SWEEPS`] at once.
    pub(super) fn poll_analysis(&mut self, ctx: &egui::Context, active: bool) {
        self.poll_source(ctx);
        if let Some(task) = &self.analysis {
            task.set_foreground(active);
        }
        while let Some(task) = &self.analysis {
            match task.read() {
                Ok(Ok(progress)) => {
                    self.analysis_rate.observe(&progress);
                    if progress.outcome != Outcome::Running {
                        self.analysis = None;
                        self.lifecycle.stored.reset();
                    }
                    self.analysis_progress = Some(progress);
                }
                Ok(Err(message)) => {
                    self.state.activity.error(message.clone());
                    self.analysis_error = Some(message);
                    self.analysis = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.analysis_error = Some("Analysis worker disconnected.".into());
                    self.analysis = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => break,
            }
        }
        if active && !self.lifecycle.source_remote.pending() {
            self.poll_stored_status(ctx);
        }
    }

    /// The analysis state in a few words, for the status bar and summary.
    pub fn analysis_summary(&self) -> (String, file_summary::Tone) {
        use file_summary::Tone;
        if self.analysis.is_some() {
            let text = match self.analysis_progress.as_ref().and_then(|p| p.counts) {
                Some((done, total)) => format!("analyzing {done}/{total} functions"),
                None => "preparing analysis".to_owned(),
            };
            return (text, Tone::Normal);
        }
        if let Some(message) = &self.analysis_error {
            return (format!("failed: {message}"), Tone::Bad);
        }
        let Some(progress) = &self.analysis_progress else {
            return match &self.session.analysis_label {
                Some(label) => (label.clone(), Tone::Normal),
                None => ("not analyzed".to_owned(), Tone::Muted),
            };
        };
        let totals = progress
            .totals
            .map(|[complete, partial, unsupported, failed]| {
                let mut text = format!("{complete} complete · {partial} partial");
                if unsupported > 0 {
                    text.push_str(&format!(" · {unsupported} unsupported"));
                }
                if failed > 0 {
                    text.push_str(&format!(" · {failed} failed"));
                }
                text
            });
        match &progress.outcome {
            Outcome::Finished(reason) if reason == "finished" => (
                format!(
                    "analyzed{}",
                    totals.map(|t| format!(": {t}")).unwrap_or_default()
                ),
                Tone::Normal,
            ),
            Outcome::Finished(reason) => (
                format!(
                    "paused ({}){}",
                    reason.replace('_', " "),
                    totals.map(|t| format!(": {t}")).unwrap_or_default()
                ),
                Tone::Warn,
            ),
            Outcome::Failed(message) => (format!("failed: {message}"), Tone::Bad),
            Outcome::Running => ("analyzing".to_owned(), Tone::Normal),
        }
    }

    pub(super) fn analysis_prompt(&mut self, ctx: &egui::Context) {
        if !self.prompt_analysis {
            return;
        }
        let modal = egui::Modal::new(egui::Id::unique("analyze_large_file")).show(ctx, |ui| {
            widgets::confirmation(ui, "Analyze this file?");
            ui.label("This file is at least 50 MB. Analysis can run in the background.");
            ui.add_space(tokens::S5);
            ui.horizontal(|ui| {
                if ui.add(widgets::action("Later")).clicked() {
                    self.prompt_analysis = false;
                }
                if ui.add(widgets::primary("Analyze")).clicked() {
                    self.start_analysis(ctx);
                }
            });
        });
        if modal.should_close() {
            self.prompt_analysis = false;
        }
    }

    pub(super) fn run_script(&mut self, ctx: &egui::Context) {
        match self.script {
            Script::Idle | Script::Done => {}
            Script::WaitList => {
                let Some(binary) = &self.state.binary else {
                    return;
                };
                if binary.error.is_some() || (!binary.loading && binary.binary_id.is_none()) {
                    self.script = Script::Shot;
                    return;
                }
                if binary.binary_id.is_none() || (binary.loading && binary.functions.is_empty()) {
                    return;
                }
                let loading = binary.loading;
                let target = match self.options.select {
                    Some(a) => self.state.function(a).map(|f| f.address).or_else(|| {
                        // Not loaded yet, or not a function start: wait for the full list.
                        (!binary.loading).then_some(a)
                    }),
                    None => {
                        if binary.loading && !self.state.filter.is_empty() {
                            return;
                        }
                        self.state.refresh_filter();
                        let binary = self.state.binary.as_ref().unwrap();
                        self.state
                            .filtered
                            .first()
                            .map(|&i| binary.functions[i].address)
                    }
                };
                if let Some(address) = target {
                    self.select(address);
                    self.scroll_list = true;
                } else if loading {
                    return;
                } else if self.details.panel != DetailPanel::Strings || self.options.line.is_some()
                {
                    self.state
                        .activity
                        .error("No function matches the initial selection.");
                    self.script = Script::Shot;
                    return;
                }
                self.script = Script::WaitPanes;
            }
            Script::WaitPanes => {
                if self.state.binary.as_ref().is_some_and(|b| b.loading) {
                    return;
                }
                if let Some(view) = &mut self.state.view {
                    if view.pseudocode_loading || view.disasm_loading {
                        return;
                    }
                    let line = match self.options.line {
                        Some(n) => Some(n.saturating_sub(1)),
                        None => view
                            .lines()
                            .iter()
                            .position(|l| !l.call_sites.is_empty())
                            .or_else(|| view.lines().iter().position(|l| l.source.is_some())),
                    };
                    if let Some(line) = line.filter(|l| *l < view.lines().len()) {
                        view.select_line(line);
                        view.scroll_pseudo_to = Some(line);
                    } else if let Some(line) = self.options.line {
                        self.state
                            .activity
                            .error(format!("Pseudocode line {line} was not returned."));
                    }
                }
                if self.options.show_annotations && self.state.view.is_some() {
                    self.details.annotation.open = true;
                    self.load_annotation();
                }
                self.script = Script::WaitDetails;
            }
            Script::WaitDetails => {
                if self.first_detail_reply_ready() {
                    self.script = Script::Settle(0);
                }
            }
            Script::Settle(n) => {
                self.script = if n >= 10 {
                    Script::Shot
                } else {
                    Script::Settle(n + 1)
                };
                ctx.request_repaint();
            }
            Script::Shot => {
                self.script = Script::Done;
                let Some(path) = self.options.screenshot.clone() else {
                    return;
                };
                crate::screenshot::save_and_close(ctx, path);
            }
        }
    }

    /// Stop the server and forget the documents (the tab becomes dormant
    /// at its current place). The function list, filter and sort stay, so
    /// the tab paints its list at once when shown again.
    pub fn release(&mut self, ctx: &egui::Context, zoom: f32) {
        let Some(path) = self.path().map(Path::to_path_buf) else {
            return;
        };
        let workspace = self.workspace(zoom, None);
        let meta = std::mem::take(&mut self.meta);
        let shown_at = self.shown_at;
        let unread = self.agent_unread;
        let uid = self.uid;
        let firmware = self.firmware.take();
        let kept = if self.dormant.is_some() {
            std::mem::take(&mut self.state)
        } else {
            self.state.keep_for_release()
        };
        *self = Tab::dormant(ctx, path, workspace);
        self.uid = uid;
        self.meta = meta;
        self.shown_at = shown_at;
        self.agent_unread = unread;
        self.state = kept;
        self.firmware = firmware;
    }

    /// A tab like this dormant one that opens with the command line's
    /// `options`: same ID, place in the strip, saved place and kept list.
    pub(crate) fn relaunched(&mut self, ctx: &egui::Context, options: LaunchOptions) -> Tab {
        let mut tab = Tab::new(ctx, options).launched();
        tab.uid = self.uid;
        tab.meta = std::mem::take(&mut self.meta);
        tab.shown_at = self.shown_at;
        tab.agent_unread = self.agent_unread;
        tab.dormant = self.dormant.take();
        tab.firmware = self.firmware.take();
        tab.state.binary = self.state.binary.take();
        tab
    }

    /// Note whether this tab is the shown one, each frame.
    pub fn note_shown(&mut self, shown: bool, now: Instant) {
        if !shown {
            self.lifecycle.shown_since = None;
        } else if self.lifecycle.shown_since.is_none() {
            self.lifecycle.shown_since = Some(now);
        }
    }

    /// How long this tab has been the shown one.
    pub fn shown_for(&self, now: Instant) -> Option<Duration> {
        self.lifecycle
            .shown_since
            .map(|since| now.saturating_duration_since(since))
    }

    /// The file is open, automatic analysis is on and has not started.
    pub fn wants_auto_analysis(&self) -> bool {
        self.auto_analysis
            && self.analysis_file_size.is_some()
            && self.analysis.is_none()
            && self.binary_id().is_some()
    }

    /// The tab was shown long enough: its automatic analysis waits for a
    /// slot (see [`analysis_job::admit_queued`]). A file too large to
    /// analyze unasked asks instead, without a slot.
    pub fn queue_auto_analysis(&mut self, now: Instant) {
        if !self.wants_auto_analysis() {
            return;
        }
        if self
            .analysis_file_size
            .is_some_and(|size| size >= AUTO_ANALYSIS_BYTES)
        {
            self.analysis_file_size = None;
            self.prompt_analysis = true;
            return;
        }
        self.lifecycle.queued_since.get_or_insert(now);
    }

    /// Since when the automatic analysis waits for a slot.
    pub fn auto_analysis_queued(&self) -> Option<Instant> {
        self.lifecycle
            .queued_since
            .filter(|_| self.wants_auto_analysis())
    }

    /// Start the queued automatic analysis (the app checked the slots).
    pub fn start_auto_analysis(&mut self, ctx: &egui::Context) {
        if self.wants_auto_analysis() {
            self.start_analysis(ctx);
        }
    }

    /// For an attached session's artifact: once per binary ID, read what
    /// it is and how far the store's analysis of it got (an agent may have
    /// analyzed it before this tab attached), and apply the answer.
    fn poll_source(&mut self, ctx: &egui::Context) {
        if !self.session.attached {
            return;
        }
        if let Some(Ok(status)) = self.lifecycle.source_remote.poll()
            && let Some((for_id, slot)) = &mut self.lifecycle.source
            && self
                .state
                .binary
                .as_ref()
                .and_then(|b| b.binary_id.as_ref())
                == Some(for_id)
        {
            *slot = Some(status.clone());
            let id = for_id.clone();
            self.apply_source(&id, status);
        }
        let Some(id) = self.binary_id().map(str::to_owned) else {
            return;
        };
        if self
            .lifecycle
            .source
            .as_ref()
            .is_some_and(|(for_id, _)| *for_id == id)
        {
            return;
        }
        self.lifecycle.source = Some((id.clone(), None));
        self.lifecycle
            .source_remote
            .request(ctx, &self.worker, move |worker, current| {
                Ok(read_source(worker, &id, current))
            });
    }

    fn apply_source(&mut self, id: &str, status: SourceStatus) {
        if let Some(binary) = self.state.binary.as_mut() {
            binary.path = PathBuf::from(session_view::artifact_label(id, Some(&status.facts)));
        }
        if self.analysis.is_some() || self.analysis_progress.is_some() {
            return;
        }
        if let Some(label) = status.running {
            // Notifications from the session update it from here on.
            self.session.analysis_label.get_or_insert(label);
        } else if let Some(sweep) = status.sweep {
            self.analysis_progress = Some(sweep);
        }
    }
}

/// What the engine holds for a session's artifact: its format,
/// architecture and size, and its furthest stored sweep, with a running
/// job's progress when one runs it. Each part is optional: an engine that
/// cannot answer one leaves it out.
fn read_source(worker: &Worker, id: &str, current: &dyn Fn() -> bool) -> SourceStatus {
    let mut status = SourceStatus::default();
    if let Ok(store) = worker.call(
        "list_store",
        serde_json::json!({ "binary_id": id, "limit": 1 }),
        current,
    ) {
        status.facts.size = store["binaries"]
            .as_array()
            .and_then(|entries| entries.iter().find(|entry| entry["binary_id"] == id))
            .and_then(input_size);
        status.sweep = analysis_job::stored_sweep(&store, id);
    }
    if let Some(sweep) = status
        .sweep
        .as_ref()
        .filter(|sweep| sweep.outcome == Outcome::Finished(analysis_job::NOT_FINISHED.into()))
        && let Ok(reply) = worker.call(
            "sweep_job_status",
            serde_json::json!({ "binary_id": id, "sweep_id": sweep.sweep_id }),
            current,
        )
        && reply["status"] == "running"
    {
        status.running = session_view::progress_label(&reply);
        status.sweep = None;
    }
    if let Ok(reply) = worker.call(
        "inspect_artifact",
        serde_json::json!({ "binary_id": id, "limit": 1 }),
        current,
    ) && let Ok(summary) = crate::overview::Summary::parse(&reply)
    {
        status.facts.format = summary.format.map(|format| heading::format_name(&format));
        status.facts.architecture = summary.architecture;
    }
    status
}

/// The size of a stored artifact's input. A view (a slice of a universal
/// file) records only its selection, so its size says nothing of the
/// artifact and is left out.
fn input_size(entry: &serde_json::Value) -> Option<u64> {
    let input = &entry["input"];
    let view = !entry["view"].is_null()
        || input["kind"]
            .as_str()
            .is_some_and(|kind| kind.ends_with("_view"));
    (!view).then(|| input["size"].as_u64()).flatten()
}

/// The last `limit` entries of `items`.
fn last<T>(items: Vec<T>, limit: usize) -> Vec<T> {
    let skip = items.len().saturating_sub(limit);
    items.into_iter().skip(skip).collect()
}

#[cfg(test)]
impl Tab {
    /// Automatic analysis on, for a file of `size` bytes not analyzed yet.
    pub(crate) fn want_auto_analysis_for_test(&mut self, size: u64) {
        self.auto_analysis = true;
        self.analysis_file_size = Some(size);
    }

    pub(crate) fn launch_options_for_test(&self) -> &LaunchOptions {
        &self.options
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::FunctionRow;

    /// A tab made with `options` that looks loaded, without a server,
    /// listing functions at 0x1000 and 0x2000.
    fn loaded(options: LaunchOptions) -> Tab {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, options).launched();
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some("a".repeat(64));
        binary.source_digest = Some([b'a'; 32]);
        binary.functions = [0x1000, 0x2000]
            .into_iter()
            .map(|address| FunctionRow {
                address,
                size: Some(0x20),
                ..Default::default()
            })
            .collect();
        tab
    }

    /// The place saved for the file: function 0x1000 in the Graph, one
    /// step of history, filter "main".
    fn saved_place() -> Workspace {
        let mut tab = loaded(LaunchOptions::default());
        tab.show_location(Location {
            function: Some(0x1000),
            instruction: None,
            bytes: None,
            panel: DetailPanel::Graph,
        });
        tab.back = vec![Location {
            function: None,
            instruction: None,
            bytes: None,
            panel: DetailPanel::Strings,
        }];
        tab.state.filter = "main".into();
        tab.workspace(1.0, None).unwrap()
    }

    #[test]
    fn a_view_has_no_size_of_its_own() {
        let file = serde_json::json!({ "input": { "kind": "file", "size": 154_400 } });
        assert_eq!(input_size(&file), Some(154_400));
        let slice = serde_json::json!({
            "input": { "kind": "mach_o_slice_view", "size": 80 },
            "view": { "parent_binary_id": "0daf", "selection": { "index": 1 } },
        });
        assert_eq!(input_size(&slice), None);
        assert_eq!(input_size(&serde_json::json!({})), None);
    }

    #[test]
    fn a_plain_open_restores_the_saved_place() {
        let mut tab = loaded(LaunchOptions::default());
        tab.pending_workspace = Some(saved_place());
        tab.apply_workspace();
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert_eq!(tab.details.panel, DetailPanel::Graph);
        assert_eq!(tab.state.filter, "main");
        assert_eq!(tab.back.len(), 1);
    }

    #[test]
    fn the_split_inspector_and_the_pinned_view_come_back() {
        use crate::mcp::tools::{Decompilation, PseudoLine};
        let mut tab = loaded(LaunchOptions::default());
        tab.show_location(Location {
            function: Some(0x1000),
            instruction: None,
            bytes: None,
            panel: DetailPanel::Disassembly,
        });
        tab.toggle_split_inspector();
        if let Some(split) = tab.panes.split.as_mut() {
            split.other = DetailPanel::Strings;
            split.lower_focused = true;
            split.fraction = 0.3;
        }
        // Pin 0x2000's pseudocode, cursor on its second line.
        let view = tab.state.view.as_mut().unwrap();
        view.address = 0x2000;
        view.pseudocode_loading = false;
        view.decompilation = Some(Decompilation {
            address: Some(0x2000),
            lines: (0..3)
                .map(|n| PseudoLine {
                    text: format!("line {n}"),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        });
        view.selected_line = Some(1);
        assert!(tab.pin_open_function());
        tab.panes.pinned.as_mut().unwrap().fraction = 0.7;
        tab.state.view.as_mut().unwrap().address = 0x1000;
        // Saved as JSON (as the shelf keeps it), then opened again.
        let saved = tab.workspace(1.0, None).unwrap();
        let json = serde_json::to_string(&saved).unwrap();
        let saved: Workspace = serde_json::from_str(&json).unwrap();
        let mut again = loaded(LaunchOptions::default());
        again.pending_workspace = Some(saved);
        again.apply_workspace();
        let split = again.panes.split.expect("split restored");
        assert_eq!(split.other, DetailPanel::Strings);
        assert!(split.lower_focused);
        assert!((split.fraction - 0.3).abs() < 1e-6);
        let pinned = again.panes.pinned.as_ref().expect("pin restored");
        assert_eq!(pinned.view.address, 0x2000);
        assert!(pinned.view.pseudocode_loading && pinned.view.decompilation.is_none());
        assert!((pinned.fraction - 0.7).abs() < 1e-6);
        // Without a server the read fails: the pin closes and says why.
        let ctx = egui::Context::default();
        for _ in 0..200 {
            again.poll_pin_restore(&ctx);
            if again.panes.pin_restore.is_none() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(again.panes.pinned.is_none());
        assert!(
            again
                .state
                .activity
                .log
                .iter()
                .any(|line| line.contains("pinned pseudocode of sub_2000 was not restored"))
        );
        // A workspace saved before panes were kept still reads.
        let mut old: serde_json::Value = serde_json::from_str(&json).unwrap();
        old.as_object_mut().unwrap().remove("panes");
        let old: Workspace = serde_json::from_value(old).unwrap();
        assert_eq!(old.panes, Default::default());
    }

    #[test]
    fn command_line_options_win_and_the_saved_place_goes_back() {
        let options = LaunchOptions {
            select: Some(0x2000),
            filter: Some("sub".into()),
            ..Default::default()
        };
        let mut tab = loaded(options);
        tab.pending_workspace = Some(saved_place());
        tab.apply_workspace();
        // Not shown: the command line's panel and filter stay.
        assert_eq!(tab.state.selected_function, None);
        assert_eq!(tab.details.panel, DetailPanel::Disassembly);
        assert_eq!(tab.state.filter, "sub");
        // The saved place is one step back, after its own history.
        assert_eq!(tab.back.len(), 2);
        assert_eq!(tab.back[1].function, Some(0x1000));
        assert_eq!(tab.back[1].panel, DetailPanel::Graph);
        // The script selects --select; Back returns to the saved place.
        let ctx = egui::Context::default();
        tab.start_script();
        tab.run_script(&ctx);
        assert_eq!(tab.state.selected_function, Some(0x2000));
        tab.history(true);
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert_eq!(tab.details.panel, DetailPanel::Graph);
        // It wins once: the next place restored for this tab applies.
        tab.pending_workspace = Some(saved_place());
        tab.apply_workspace();
        assert_eq!(tab.state.filter, "main");
    }

    #[test]
    fn a_place_restored_after_the_select_still_goes_back() {
        let options = LaunchOptions {
            select: Some(0x2000),
            panel: DetailPanel::Hex,
            ..Default::default()
        };
        let mut tab = loaded(options);
        let ctx = egui::Context::default();
        tab.start_script();
        tab.run_script(&ctx);
        assert_eq!(tab.state.selected_function, Some(0x2000));
        // The shelf's place arrives late (looked up once the digest was
        // known): it does not move the tab.
        tab.pending_workspace = Some(saved_place());
        tab.apply_workspace();
        assert_eq!(tab.state.selected_function, Some(0x2000));
        assert_eq!(tab.details.panel, DetailPanel::Hex);
        assert_eq!(tab.back.last().unwrap().function, Some(0x1000));
    }

    #[test]
    fn an_open_tab_takes_the_launch_options() {
        let mut tab = loaded(LaunchOptions::default());
        tab.apply_launch(LaunchOptions {
            select: Some(0x2000),
            panel: DetailPanel::References,
            show_callees: true,
            filter: Some("x".into()),
            ..Default::default()
        });
        assert_eq!(tab.details.panel, DetailPanel::References);
        assert_eq!(tab.details.direction, ReferenceDirection::Callees);
        assert_eq!(tab.state.filter, "x");
        assert_eq!(tab.options.select, Some(0x2000));
        assert!(tab.lifecycle.launch.location && tab.lifecycle.launch.filter);
    }

    #[test]
    fn launch_places_count_only_what_was_given() {
        assert!(!LaunchPlace::of(&LaunchOptions::default()).any());
        let place = LaunchPlace::of(&LaunchOptions {
            line: Some(3),
            ..Default::default()
        });
        assert!(place.location && !place.filter);
        assert!(
            LaunchPlace::of(&LaunchOptions {
                string_query: Some("x".into()),
                ..Default::default()
            })
            .strings
        );
    }

    /// eframe's storage, in memory.
    #[derive(Default)]
    struct Memory(std::collections::HashMap<String, String>);

    impl eframe::Storage for Memory {
        fn get_string(&self, key: &str) -> Option<String> {
            self.0.get(key).cloned()
        }
        fn set_string(&mut self, key: &str, value: String) {
            self.0.insert(key.to_owned(), value);
        }
        fn remove_string(&mut self, key: &str) {
            self.0.remove(key);
        }
        fn flush(&mut self) {}
    }

    #[test]
    fn places_saved_with_a_zoom_still_load() {
        let mut storage = Memory::default();
        eframe::set_value(&mut storage, "place", &saved_place());
        let text = eframe::Storage::get_string(&storage, "place").unwrap();
        // The graph viewport keeps its own zoom; the window's is gone.
        assert!(!text.contains("show_callees:false,zoom"), "{text}");
        // An older build wrote the window zoom into every place.
        let old = text.replacen("show_callees:false,", "show_callees:false,zoom:1.3,", 1);
        assert_ne!(old, text);
        eframe::Storage::set_string(&mut storage, "place", old);
        let back: Workspace = eframe::get_value(&storage, "place").expect("old place loads");
        assert_eq!(back.location.function, Some(0x1000));
    }

    #[test]
    fn a_released_tab_keeps_its_list_and_identity() {
        let ctx = egui::Context::default();
        let mut tab = loaded(LaunchOptions::default());
        tab.meta.pinned = true;
        let uid = tab.uid;
        tab.release(&ctx, 1.0);
        assert!(tab.dormant.is_some());
        assert_eq!(tab.uid, uid);
        assert!(tab.meta.pinned);
        assert_eq!(tab.binary_id(), None);
        let binary = tab.state.binary.as_ref().unwrap();
        assert!(binary.kept);
        assert_eq!(binary.functions.len(), 2);
        // A dormant tab is never taken for an open document.
        assert!(!tab.shows_binary(&"a".repeat(64)));
        assert!(!tab.loading() && !tab.failed());
        // Releasing again keeps the list.
        tab.release(&ctx, 1.0);
        assert_eq!(tab.state.binary.as_ref().unwrap().functions.len(), 2);
        // Relaunched with command-line options: same tab, list and place.
        let relaunched = tab.relaunched(
            &ctx,
            LaunchOptions {
                select: Some(0x2000),
                ..Default::default()
            },
        );
        assert_eq!(relaunched.uid, uid);
        assert!(relaunched.meta.pinned);
        assert!(relaunched.dormant.is_some());
        assert_eq!(relaunched.state.binary.as_ref().unwrap().functions.len(), 2);
        assert!(relaunched.lifecycle.launch.location);
    }

    #[test]
    fn automatic_analysis_waits_for_the_queue() {
        let ctx = egui::Context::default();
        let now = Instant::now();
        let mut tab = loaded(LaunchOptions::default());
        assert!(!tab.wants_auto_analysis());
        tab.want_auto_analysis_for_test(1000);
        assert!(tab.wants_auto_analysis());
        // Polling never starts it.
        tab.poll(&ctx, true);
        assert!(tab.wants_auto_analysis());
        assert_eq!(tab.auto_analysis_queued(), None);
        tab.queue_auto_analysis(now);
        tab.queue_auto_analysis(now + Duration::from_secs(5));
        assert_eq!(tab.auto_analysis_queued(), Some(now), "queued once");
        // Started (here it fails: no server): it leaves the queue.
        tab.start_auto_analysis(&ctx);
        assert!(!tab.wants_auto_analysis());
        assert_eq!(tab.auto_analysis_queued(), None);
        // A large file asks instead of queueing.
        let mut large = loaded(LaunchOptions::default());
        large.want_auto_analysis_for_test(AUTO_ANALYSIS_BYTES);
        large.queue_auto_analysis(now);
        assert!(large.needs_attention());
        assert_eq!(large.auto_analysis_queued(), None);
    }

    #[test]
    fn shown_time_counts_from_when_the_tab_was_shown() {
        let now = Instant::now();
        let mut tab = loaded(LaunchOptions::default());
        assert_eq!(tab.shown_for(now), None);
        tab.note_shown(true, now);
        tab.note_shown(true, now + Duration::from_secs(1));
        assert_eq!(
            tab.shown_for(now + Duration::from_secs(2)),
            Some(Duration::from_secs(2))
        );
        tab.note_shown(false, now);
        assert_eq!(tab.shown_for(now), None);
    }

    #[test]
    fn an_attached_artifact_takes_the_stored_analysis_and_a_readable_name() {
        let mut tab = loaded(LaunchOptions::default());
        tab.session.attached = true;
        let id = "a".repeat(64);
        let finished = Progress {
            sweep_id: "1".repeat(64),
            outcome: Outcome::Finished("finished".into()),
            counts: Some((133, 133)),
            totals: Some([131, 2, 0, 0]),
            sample: None,
        };
        tab.apply_source(
            &id,
            SourceStatus {
                facts: ArtifactFacts {
                    format: Some("Mach-O".into()),
                    architecture: Some("arm64e".into()),
                    size: Some(154_448),
                },
                sweep: Some(finished),
                running: None,
            },
        );
        assert_eq!(tab.label(), "Mach-O · arm64e · 150.8 KiB · aaaaaaaa");
        assert_eq!(
            tab.analyze_unavailable(),
            Some("This file is analyzed"),
            "Analyze is disabled"
        );
        assert!(
            tab.analysis_summary()
                .0
                .starts_with("analyzed: 131 complete")
        );
        // A sweep an agent runs now: its progress, Analyze still offered.
        let mut running = loaded(LaunchOptions::default());
        running.session.attached = true;
        running.apply_source(
            &id,
            SourceStatus {
                running: Some("12 / 133 functions".into()),
                ..Default::default()
            },
        );
        assert_eq!(running.analysis_summary().0, "12 / 133 functions");
        assert!(running.analysis_progress.is_none());
    }

    #[test]
    fn the_debug_plan_comes_back_with_the_workspace() {
        use crate::worker::debug::BreakpointAt;
        let mut tab = loaded(LaunchOptions::default());
        tab.details.panel = DetailPanel::Debug;
        tab.details.debug.profile = "gdb".into();
        tab.details.debug.load_address = "0x140001000".into();
        tab.details.debug.advance = true;
        tab.details.debug.watch_exprs = vec!["rcx + rdx".into()];
        tab.details.debug.plan_breakpoint(
            "software",
            &BreakpointAt::Static("0x1400014a4".into()),
            None,
            "rcx == 3",
        );
        let saved = tab.workspace(1.0, None).unwrap();
        let json = serde_json::to_string(&saved).unwrap();
        let saved: Workspace = serde_json::from_str(&json).unwrap();
        let mut again = loaded(LaunchOptions::default());
        again.pending_workspace = Some(saved);
        again.apply_workspace();
        assert_eq!(again.details.debug.profile, "gdb");
        assert_eq!(again.details.debug.load_address, "0x140001000");
        assert!(again.details.debug.advance);
        assert_eq!(
            again.details.debug.watch_exprs,
            vec!["rcx + rdx".to_owned()]
        );
        assert_eq!(again.details.debug.planned.len(), 1);
        assert_eq!(again.details.debug.planned[0].condition, "rcx == 3");
        assert_eq!(again.details.panel, DetailPanel::Debug);
        // A workspace saved before the debug plan existed still reads.
        let mut old: serde_json::Value = serde_json::from_str(&json).unwrap();
        old.as_object_mut().unwrap().remove("debug");
        let old: Workspace = serde_json::from_value(old).unwrap();
        assert!(old.debug.breakpoints.is_empty());
        assert!(old.debug.profile.is_empty());
    }
}
