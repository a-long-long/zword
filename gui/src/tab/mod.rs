// theme-lint: 0
//! One open document: a binary (or an attached session's artifact) with its
//! worker, function list, selection, history, inspector panes, analysis job
//! and session link. The app keeps one [`Tab`] per open file.

use std::path::{Path, PathBuf};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, OnceLock};

use egui::Ui;
use serde::{Deserialize, Serialize};

use crate::analysis_job::{AUTO_ANALYSIS_BYTES, AnalysisTask, Outcome, Progress, Rate};
use crate::mcp::inspection::{GraphDocument, SemanticDocument, SemanticKind};
use crate::mcp::session::valid_session_id;
use crate::mcp::tools::{HexBytes, ReferenceDirection, ReferenceRow, StringRow};
use crate::menu::{Command, MenuState};
use crate::model::{AppState, FunctionView};
use crate::quick_open::{QuickOpen, QuickOpenAction};
use crate::session_view::{self, Focus, FocusPublisher, Lines, Navigation};
use crate::shortcuts;
use crate::views::inspection::{self, AnnotationAction, AnnotationEditor, ByteRange, Paged};
use crate::views::{disassembly, file_summary, function_list, graph, pseudocode, semantic, style};
use crate::worker::{Event, ServerSettings, Worker};

use crate::app::LaunchOptions;
use crate::views::inspection::DetailPanel;

mod annotate;
mod changes;
mod debug;
mod decompile;
#[cfg(test)]
mod document_retry;
mod find;
mod flow;
mod functions;
mod heading;
mod health;
mod hex;
mod input;
mod inspector;
mod lifecycle;
mod nav;
mod panes;
mod save;
mod select;
mod session;
mod split;
mod step;

#[cfg(test)]
pub(crate) use functions::stored_result_count;
pub(crate) use lifecycle::{ANALYSIS_DWELL, Dormant, LOAD_DWELL, LaunchPlace, WaitingSession};
pub(crate) use session::SessionUi;

use annotate::AnnotateState;
use find::FindState;
use heading::HeadingState;
use health::HealthState;
use hex::HexState;
use input::InputState;
use inspector::Details;
use lifecycle::LifecycleState;
use nav::NavState;
use panes::PanesState;
use session::AnnotationRevert;

/// Progress of a scripted `--screenshot` run.
#[derive(Debug, Default, PartialEq)]
enum Script {
    #[default]
    Idle,
    WaitList,
    WaitPanes,
    WaitDetails,
    Settle(u32),
    Shot,
    Done,
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) enum InstructionTarget {
    Address(u64),
    Citation { line: usize, address: u64 },
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct Location {
    function: Option<u64>,
    instruction: Option<InstructionTarget>,
    bytes: Option<ByteRange>,
    panel: DetailPanel,
}

const HISTORY_LIMIT: usize = 128;

#[derive(Clone, Deserialize, Serialize)]
pub(crate) struct Workspace {
    pub path: PathBuf,
    pub digest: [u8; 32],
    location: Location,
    back: Vec<Location>,
    forward: Vec<Location>,
    filter: String,
    string_query: String,
    show_callees: bool,
    graph: graph::SavedViewport,
    #[serde(default)]
    pub window: Option<WindowBounds>,
    /// The split inspector and the pinned pseudocode.
    #[serde(default)]
    panes: split::SavedPanes,
    /// The Debug view's saved plan (profile, breakpoints, watches).
    #[serde(default)]
    debug: crate::debug::DebugPlan,
}

impl crate::shelf::Keyed for Workspace {
    fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

#[derive(Clone, Copy, Deserialize, Serialize)]
pub(crate) struct WindowBounds {
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
}

impl WindowBounds {
    pub fn intersects(self, other: Self) -> bool {
        let overlaps = |start: i32, size: u32, other: i32, other_size: u32| {
            let end = i64::from(start) + i64::from(size);
            let other_end = i64::from(other) + i64::from(other_size);
            i64::from(start).max(i64::from(other)) < end.min(other_end)
        };
        overlaps(self.x, self.width, other.x, other.width)
            && overlaps(self.y, self.height, other.y, other.height)
    }
}

impl Location {
    fn meaningful(self) -> bool {
        self.function.is_some()
            || self.bytes.is_some()
            || matches!(
                self.panel,
                DetailPanel::Strings
                    | DetailPanel::Overview
                    | DetailPanel::Search
                    | DetailPanel::Bookmarks
                    | DetailPanel::Changes
                    | DetailPanel::Classes
                    | DetailPanel::Globals
                    | DetailPanel::Diff
                    | DetailPanel::Types
            )
    }
}

#[derive(Default)]
enum Document<T> {
    #[default]
    Idle,
    Loading,
    Ready(Result<T, String>),
}

pub struct Tab {
    /// This tab's ID for the life of the window: menus pick tabs by it,
    /// not by their place in the strip (which changes under an open menu).
    /// A tab keeps it when its documents are released or reopened.
    pub(crate) uid: u64,
    pub(crate) state: AppState,
    pub(crate) worker: Worker,
    events: Receiver<Event>,
    pub(crate) show_details: bool,
    focus_filter: bool,
    scroll_list: bool,
    details: Details,
    data_request: u64,
    back: Vec<Location>,
    forward: Vec<Location>,
    pending_instruction: Option<InstructionTarget>,
    quick_open: QuickOpen,
    analysis: Option<AnalysisTask>,
    analysis_progress: Option<Progress>,
    analysis_rate: Rate,
    analysis_error: Option<String>,
    analysis_cancelling: bool,
    analysis_file_size: Option<u64>,
    auto_analysis: bool,
    prompt_analysis: bool,
    pub(crate) pending_workspace: Option<Workspace>,
    changed_workspace: Option<PathBuf>,
    /// Look the opened file's digest up on the shelf once it is known.
    shelf_lookup: bool,
    pub(crate) session: SessionUi,
    options: LaunchOptions,
    script: Script,
    overview: crate::overview::Overview,
    search: crate::search::Search,
    bookmarks: crate::bookmarks::Bookmarks,
    /// Saved place of a tab restored at launch and not opened yet, or of a
    /// tab whose documents were released to bound memory.
    pub(crate) dormant: Option<Dormant>,
    /// An agent session tab restored at launch: it attaches when shown.
    pub(crate) waiting_session: Option<WaitingSession>,
    pub(crate) meta: crate::tabset::TabMeta,
    /// Open the file as this view of a raw firmware image.
    pub(crate) firmware: Option<crate::mcp::firmware::Choice>,
    /// The user asked to open the file, which failed to open, as a raw
    /// firmware image: the app shows the dialog.
    pub(crate) ask_firmware: bool,
    /// The user chose to open a changed file anyway: the app reopens it.
    pub(crate) reopen: Option<PathBuf>,
    /// New settings were applied: restart this tab's server (with its
    /// place) when it is next shown.
    pub(crate) restart: bool,
    /// When the tab was last shown, for releasing idle tabs first.
    pub(crate) shown_at: std::time::Instant,
    /// Agents on this file: counted by the app from discovery, again only
    /// when the session list or this tab's [`Self::identity_changed`] says
    /// the count may have changed.
    pub(crate) agents_here: usize,
    /// What [`Self::is_binary`] matches, hashed, as last seen.
    identity: u64,
    /// "Mach-O · arm64e" for the summary shown before a function is
    /// selected, per binary ID.
    image_line: Option<(String, Result<String, String>)>,
    image_remote: crate::remote::Remote<String>,
    /// Agent edits since the tab was last shown.
    pub(crate) agent_unread: usize,
    /// When an agent last edited this tab's file.
    pub(crate) agent_edit_at: Option<std::time::Instant>,
    /// Each submodule's own state, for the work that lands there.
    input: InputState,
    nav: NavState,
    heading: HeadingState,
    panes: PanesState,
    hex: HexState,
    annotate: AnnotateState,
    lifecycle: LifecycleState,
    health: HealthState,
    find: FindState,
}

impl Tab {
    pub fn new(ctx: &egui::Context, options: LaunchOptions) -> Self {
        let repaint = ctx.clone();
        let (worker, events) = Worker::new(move || repaint.request_repaint());
        let mut state = AppState::default();
        if let Some(filter) = &options.filter {
            state.filter = filter.clone();
        }
        Tab {
            uid: next_tab_uid(),
            state,
            worker,
            events,
            show_details: false,
            focus_filter: false,
            scroll_list: false,
            details: Details::new(&options),
            data_request: 0,
            back: Vec::new(),
            forward: Vec::new(),
            pending_instruction: None,
            quick_open: QuickOpen::default(),
            analysis: None,
            analysis_progress: None,
            analysis_rate: Rate::default(),
            analysis_error: None,
            analysis_cancelling: false,
            analysis_file_size: None,
            auto_analysis: false,
            prompt_analysis: false,
            pending_workspace: None,
            changed_workspace: None,
            shelf_lookup: false,
            session: SessionUi::default(),
            options,
            script: Script::Idle,
            overview: Default::default(),
            search: Default::default(),
            bookmarks: Default::default(),
            dormant: None,
            waiting_session: None,
            meta: Default::default(),
            firmware: None,
            ask_firmware: false,
            reopen: None,
            restart: false,
            shown_at: std::time::Instant::now(),
            agents_here: 0,
            identity: 0,
            image_line: None,
            image_remote: Default::default(),
            agent_unread: 0,
            agent_edit_at: None,
            input: InputState::default(),
            nav: NavState::default(),
            heading: HeadingState::default(),
            panes: PanesState::default(),
            hex: HexState::default(),
            annotate: AnnotateState::default(),
            lifecycle: LifecycleState::default(),
            health: HealthState::default(),
            find: FindState::default(),
        }
    }

    pub fn binary_id(&self) -> Option<&str> {
        self.state.binary.as_ref()?.binary_id.as_deref()
    }

    fn selection(&self) -> u64 {
        self.state.view.as_ref().map_or(0, |view| view.selection)
    }

    fn next_data_request(&mut self) -> u64 {
        self.data_request += 1;
        self.data_request
    }

    fn apply_event(&mut self, event: Event) {
        match event {
            Event::Debug {
                generation,
                call,
                result,
            } => self.apply_debug(generation, call, result),
            Event::SessionList(_) => {}
            Event::LocalSession {
                generation,
                session_id,
            } => {
                if self
                    .state
                    .binary
                    .as_ref()
                    .is_some_and(|binary| binary.generation == generation)
                {
                    self.session.id = Some(session_id);
                }
            }
            ready @ Event::SessionAttached { .. } => {
                if let Event::SessionAttached {
                    generation,
                    session_id,
                    binary_id,
                    ..
                } = &ready
                    && self
                        .state
                        .binary
                        .as_ref()
                        .is_some_and(|binary| binary.generation == *generation)
                {
                    self.session.id = Some(session_id.clone());
                    // The session's artifact may open under another ID (a
                    // container as its slice): remember the one asked for.
                    if let Some(id) = binary_id
                        && !self.session.aliases.contains(id)
                    {
                        self.session.aliases.push(id.clone());
                    }
                    self.state.apply(ready);
                }
            }
            Event::WorkspaceChanged { generation } => {
                if let Some(binary) = self
                    .state
                    .binary
                    .as_ref()
                    .filter(|binary| binary.generation == generation)
                {
                    self.pending_workspace = None;
                    self.changed_workspace = Some(binary.path.clone());
                }
            }
            Event::Graph { selection, result } => {
                if selection == self.selection() {
                    self.details.graph = Document::Ready(result);
                }
            }
            Event::Semantic {
                selection,
                kind,
                result,
            } => {
                if selection == self.selection() {
                    let index = match kind {
                        SemanticKind::Ir => 0,
                        SemanticKind::Ssa => 1,
                        SemanticKind::Hir => 2,
                    };
                    self.details.semantic[index] = Document::Ready(result);
                }
            }
            Event::References {
                selection,
                direction,
                offset,
                result,
            } => {
                if selection == self.selection() {
                    self.details
                        .refs_mut(direction)
                        .finish(offset, result.map(Into::into));
                }
            }
            Event::Strings {
                generation,
                request,
                offset,
                result,
            } => {
                if self
                    .state
                    .binary
                    .as_ref()
                    .is_some_and(|binary| binary.generation == generation)
                    && self.details.string_request == request
                {
                    self.details.strings.finish(offset, result.map(Into::into));
                }
            }
            Event::Hex {
                selection,
                request,
                result,
            } => {
                if selection == self.selection()
                    && let Some(hex) = self
                        .details
                        .hex
                        .as_mut()
                        .filter(|hex| hex.request == request)
                {
                    hex.result = Some(result);
                }
            }
            Event::Annotations { selection, result } => {
                if selection == self.selection() {
                    if let Some(before) = self.session.annotation_before.take()
                        && before.selection == selection
                        && let Ok(after) = &result
                    {
                        let rename = (before.rename != after.rename)
                            .then(|| before.rename.unwrap_or_default());
                        let comment = (before.comment != after.comment)
                            .then(|| before.comment.unwrap_or_default());
                        if rename.is_some() || comment.is_some() {
                            self.session.annotation_revert = Some(AnnotationRevert {
                                selection,
                                revision: after.revision,
                                rename,
                                comment,
                            });
                        }
                    }
                    if let Ok(annotation) = &result
                        && let Some(address) = self.state.view.as_ref().map(function_entry)
                    {
                        self.state
                            .update_function_annotation(address, annotation.rename.clone());
                    }
                    self.details.annotation.loaded(result);
                }
            }
            Event::AnnotationSaved { selection, result } => {
                self.finish_restore(selection, result);
            }
            other => self.state.apply(other),
        }
    }
}

impl Drop for Tab {
    fn drop(&mut self) {
        // Closing a tab or the window must not wait for a server to exit.
        self.worker.stop_server_in_background();
    }
}

impl Tab {
    /// One frame of background work: events, restore, analysis, session.
    pub fn poll(&mut self, ctx: &egui::Context, active: bool) {
        while let Ok(event) = self.events.try_recv() {
            self.apply_event(event);
        }
        if self.bookmarks.saving() {
            self.bookmarks.poll_save();
        }
        if self.details.types.removing() {
            self.poll_type_removal(ctx);
        }
        if !active && self.annotate.pending_writes() {
            self.poll_hidden_writes(ctx);
        }
        self.apply_workspace();
        self.poll_pin_restore(ctx);
        self.poll_analysis(ctx, active);
        self.poll_session(ctx, active);
        self.poll_health(ctx, active);
        self.refresh_names();
        self.focus_requested_instruction();
    }

    /// The active tab's per-frame input, requests and scripted run.
    pub fn frame(&mut self, ctx: &egui::Context) {
        crate::views::global_card::publish(
            ctx,
            &self.worker,
            self.state.binary.as_ref(),
            self.state.view.as_ref(),
        );
        self.handle_input(ctx);
        self.ensure_detail_requested();
        self.run_script(ctx);
    }

    /// Dialogs and windows that belong to this tab.
    pub fn windows(&mut self, ctx: &egui::Context) {
        self.quick_open_window(ctx);
        self.step_picker_window(ctx);
        self.annotation_window(ctx);
        self.details_window(ctx);
        self.analysis_prompt(ctx);
        self.changed_workspace_prompt(ctx);
        self.ensure_detail_requested();
    }

    /// Whether background work wants another frame soon.
    pub fn busy(&self) -> bool {
        self.state.binary.as_ref().is_some_and(|b| b.loading)
            || self
                .state
                .view
                .as_ref()
                .is_some_and(|v| v.pseudocode_loading || v.disasm_loading)
            || self.script != Script::Idle && self.script != Script::Done
    }

    pub fn path(&self) -> Option<&Path> {
        if let Some(dormant) = &self.dormant {
            return Some(&dormant.path);
        }
        self.state
            .binary
            .as_ref()
            .map(|binary| binary.path.as_path())
    }

    /// The tab's title.
    pub fn label(&self) -> String {
        crate::theme::text::display_label(&self.tab_name())
    }

    fn tab_name(&self) -> String {
        if let Some(waiting) = &self.waiting_session {
            return waiting.label.clone().unwrap_or_else(|| {
                format!("Session {}", waiting.id.get(..8).unwrap_or(&waiting.id))
            });
        }
        if self.session.attached
            && let Some(name) = self
                .state
                .binary
                .as_ref()
                .and_then(|binary| binary.shown_name.clone())
        {
            return name;
        }
        match self.path() {
            Some(path) if self.session.attached && self.binary_id().is_none() => {
                path.display().to_string()
            }
            Some(path) => file_label(path),
            None => "New tab".into(),
        }
    }

    /// 1.0 right after an agent edit, fading to 0 over two seconds.
    pub fn agent_pulse(&self) -> f32 {
        self.agent_edit_at.map_or(0.0, |at| {
            (1.0 - at.elapsed().as_secs_f32() / PULSE_SECS).clamp(0.0, 1.0)
        })
    }

    /// Whether this tab shows the binary `id`: its own ID, the SHA-256 of
    /// the opened file (a container's ID), or an ID that opened as it.
    pub fn shows_binary(&self, id: &str) -> bool {
        self.binary_id() == Some(id)
            || self
                .state
                .binary
                .as_ref()
                .is_some_and(|binary| binary.answered_id.as_deref() == Some(id))
            || self.session.aliases.iter().any(|alias| alias == id)
            || self
                .state
                .binary
                .as_ref()
                .and_then(|binary| binary.source_digest)
                .is_some_and(|digest| digest_is(&digest, id))
    }

    /// The binary IDs this tab shows or is opening for its session: its
    /// own, the one being opened, and IDs that opened as it.
    pub fn session_binaries(&self) -> impl Iterator<Item = &str> {
        self.binary_id()
            .into_iter()
            .chain(self.session.pending_store.as_deref())
            .chain(
                self.session
                    .navigation
                    .as_ref()
                    .map(|navigation| navigation.binary_id.as_str()),
            )
            .chain(self.session.aliases.iter().map(String::as_str))
    }

    /// [`Self::shows_binary`], or for a tab not loaded yet, whether its
    /// file had this ID (SHA-256) when it was saved. For counts and names
    /// only: a not-loaded tab cannot take a navigation.
    pub fn is_binary(&self, id: &str) -> bool {
        self.shows_binary(id)
            || self
                .dormant
                .as_ref()
                .and_then(Dormant::digest)
                .is_some_and(|digest| digest_is(digest, id))
    }

    /// Whether the binary IDs this tab matches changed since the last
    /// call (always true the first time): its agent count may differ.
    pub fn identity_changed(&mut self) -> bool {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        self.session.attached.hash(&mut hasher);
        if let Some(binary) = &self.state.binary {
            binary.binary_id.hash(&mut hasher);
            binary.answered_id.hash(&mut hasher);
            binary.source_digest.hash(&mut hasher);
        }
        self.session.aliases.hash(&mut hasher);
        self.dormant
            .as_ref()
            .and_then(Dormant::digest)
            .hash(&mut hasher);
        // Never 0, so a new tab always counts once.
        let identity = hasher.finish() | 1;
        std::mem::replace(&mut self.identity, identity) != identity
    }

    /// The file or session could not be opened.
    pub fn failed(&self) -> bool {
        self.state
            .binary
            .as_ref()
            .is_some_and(|binary| binary.error.is_some())
    }

    pub fn loading(&self) -> bool {
        self.state
            .binary
            .as_ref()
            .is_some_and(|binary| binary.loading)
    }

    pub fn analyzing(&self) -> bool {
        self.analysis.is_some()
    }

    /// A close would discard text the user has edited.
    pub(crate) fn has_unsaved_edits(&self) -> bool {
        (self.details.annotation.open && self.details.annotation.dirty())
            || self.annotate.dirty_types()
            || self.bookmarks.dirty()
    }

    /// A bookmark draft lives in the inspector, which may have been
    /// switched away or folded while the close prompt was open.
    pub(crate) fn reveal_draft(&mut self, ctx: &egui::Context) {
        if self.bookmarks.dirty() {
            self.details.panel = DetailPanel::Bookmarks;
            input::show_rail(ctx, crate::rails::Rail::Inspector);
        }
    }

    /// A close would interrupt a submitted edit or lose its outcome.
    pub(crate) fn has_pending_writes(&self) -> bool {
        self.details.annotation.saving
            || self.annotate.pending_writes()
            || self.details.types.removing()
            || self.bookmarks.saving()
    }

    /// Automatic release and restart preserve even an untouched editor.
    pub fn writing(&self) -> bool {
        self.has_pending_writes()
            || self.details.annotation.open
            || self.annotate.type_editor_open()
            || self.bookmarks.draft.is_some()
    }

    #[cfg(test)]
    pub fn begin_saving_for_test(&mut self) {
        self.details.annotation.saving = true;
    }

    #[cfg(test)]
    pub(crate) fn edit_bookmark_for_test(&mut self) {
        self.bookmarks.edit(0x1000, "entry".into());
        assert!(self.writing() && !self.has_unsaved_edits());
        self.bookmarks
            .draft
            .as_mut()
            .unwrap()
            .note
            .push_str("edited");
        assert!(self.has_unsaved_edits());
    }

    /// Whether a changed-file prompt or analysis question waits here.
    pub fn needs_attention(&self) -> bool {
        self.changed_workspace.is_some() || self.prompt_analysis
    }

    /// An artifact an agent asked to see that this tab does not show.
    pub fn take_outbound(&mut self) -> Option<(String, Navigation)> {
        let navigation = self.session.outbound.take()?;
        let Some(session) = self.session.id.clone() else {
            self.state
                .activity
                .error("An agent asked to show another artifact, but this tab has no session.");
            return None;
        };
        Some((session, navigation))
    }

    /// Show an agent's navigation here (the binary matches).
    pub fn navigate_to(&mut self, navigation: Navigation) {
        self.session.navigation = Some(navigation);
    }

    pub fn engine(&self) -> Option<crate::mcp::client::ServerInfo> {
        self.worker.client().map(|client| client.info().clone())
    }
}

const PULSE_SECS: f32 = 2.0;

/// A new [`Tab::uid`]: never 0, never reused while the app runs.
fn next_tab_uid() -> u64 {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

pub(crate) fn hex_digest(digest: &[u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

const HEX: &[u8; 16] = b"0123456789abcdef";

/// Whether the binary ID `id` is `digest` in lowercase hex (no allocation:
/// this runs per tab and per session every frame).
pub(crate) fn digest_is(digest: &[u8; 32], id: &str) -> bool {
    let id = id.as_bytes();
    id.len() == 64
        && digest.iter().enumerate().all(|(index, byte)| {
            id[2 * index] == HEX[usize::from(byte >> 4)]
                && id[2 * index + 1] == HEX[usize::from(byte & 15)]
        })
}

/// A lowercase-hex binary ID as a digest.
pub(crate) fn parse_digest(id: &str) -> Option<[u8; 32]> {
    let id = id.as_bytes();
    if id.len() != 64 {
        return None;
    }
    let nibble = |c: u8| HEX.iter().position(|&h| h == c).map(|n| n as u8);
    let mut digest = [0; 32];
    for (index, byte) in digest.iter_mut().enumerate() {
        *byte = nibble(id[2 * index])? << 4 | nibble(id[2 * index + 1])?;
    }
    Some(digest)
}

pub(crate) fn file_label(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string())
}

/// Parse `0x...` or bare hex.
pub fn parse_hex_address(input: &str) -> Result<u64, String> {
    let input = input.trim();
    let digits = input
        .strip_prefix("0x")
        .or_else(|| input.strip_prefix("0X"))
        .unwrap_or(input);
    u64::from_str_radix(digits, 16).map_err(|_| "Enter a hexadecimal address.".into())
}

fn function_entry(view: &FunctionView) -> u64 {
    view.decompilation
        .as_ref()
        .and_then(|result| result.address)
        .unwrap_or(view.address)
}

/// Drop the `\\?\` prefix canonicalize adds on Windows; the server expects
/// ordinary paths under its import root.
pub(crate) fn strip_verbatim(path: &std::path::Path) -> PathBuf {
    let s = path.display().to_string();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => path.to_path_buf(),
    }
}

#[cfg(test)]
mod tests;
