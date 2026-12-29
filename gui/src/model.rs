// theme-lint: 0
//! One tab's document state. The worker's events are applied here; the
//! views read it and record user intent (selection, filter) back into it.
//! [`Settings`] are the app's, shared by every tab.

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::mcp::client::ServerInfo;
use crate::mcp::states::IndexState;
use crate::mcp::tools::{
    Decompilation, FunctionRow, Instruction, ListFunctions, PseudoLine, SourceSpan, Status,
};
use crate::theme::widgets::Sort;
use crate::worker::refine::{NameAnswer, RefineUpdate};
use crate::worker::{DisasmSource, Event, ExactInstructionReply, ExactInstructionRequest};

/// Persisted user settings.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Settings {
    /// Explicit zword-mcp path; empty means search (next to the GUI, PATH,
    /// repository target directory).
    pub server_path: String,
    /// Store directory shared with other zword clients.
    pub store: String,
    /// `--jobs` for the server; 0 means the server default.
    pub jobs: usize,
    pub auto_analysis: bool,
    pub private_session: bool,
    /// Show a file an agent navigates to at once, instead of opening it
    /// in a background tab with a notice.
    pub follow_agents: bool,
    /// The CODE size in points (`theme::tokens::CODE_MIN..=CODE_MAX`).
    pub code_size: f32,
    /// The interface theme: light (default) or dark.
    pub theme: crate::theme::ThemeChoice,
    /// The interface language: English or Simplified Chinese.
    pub language: crate::i18n::Language,
    /// Tabs whose documents (and engines) stay loaded; beyond this the
    /// least recently shown idle tab is released, keeping its place and
    /// function list, and read again when shown.
    pub live_tabs: usize,
    /// How long a tab must have been hidden before it is released, in
    /// seconds.
    pub release_after_secs: u64,
    /// Enable the engine's `debug_*` tools (`--enable-debugger`).
    pub debug_enabled: bool,
    /// Named debug server commands clients may start by name
    /// (`--debug-profile NAME=JSON-ARRAY`). The argument vector must be
    /// absolute program paths with no shell.
    pub debug_profiles: Vec<DebugProfile>,
    /// Directory holding the Unix-domain sockets of debug servers
    /// (`--debug-socket-dir`, Unix hosts only).
    pub debug_socket_dir: String,
    pub recent: Vec<String>,
}

/// One configured debug profile: a name and the exact argument vector of an
/// external GDB RSP server. The GUI sends only the name to the engine.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct DebugProfile {
    pub name: String,
    pub args: Vec<String>,
}

impl DebugProfile {
    /// Validate a profile before it is serialized for `--debug-profile`.
    /// Returns a human-readable reason when invalid.
    pub fn validate(&self) -> Result<(), String> {
        let name = self.name.trim();
        if name.is_empty()
            || name.contains(['=', '\n', '\r'])
            || name.chars().any(char::is_whitespace)
        {
            return Err("profile name must be a single word without '='".into());
        }
        if self.args.is_empty() {
            return Err(format!("profile {name:?} has no command"));
        }
        let program = PathBuf::from(&self.args[0]);
        if !program.is_absolute() {
            return Err(format!(
                "profile {name:?} must start with an absolute program path"
            ));
        }
        Ok(())
    }

    /// Serialize as `NAME=JSON-ARRAY` for `--debug-profile`.
    pub fn as_arg(&self) -> Result<String, String> {
        self.validate()?;
        Ok(format!(
            "{}={}",
            self.name.trim(),
            serde_json::to_string(&self.args).map_err(|e| format!("{e}"))?
        ))
    }
}

/// Default for [`Settings::live_tabs`].
pub const LIVE_TABS: usize = 16;
/// The range the Settings window offers for [`Settings::live_tabs`].
pub const LIVE_TABS_RANGE: std::ops::RangeInclusive<usize> = 2..=64;
/// Default for [`Settings::release_after_secs`].
pub const RELEASE_AFTER: Duration = Duration::from_secs(120);
/// The range the Settings window offers for [`Settings::release_after_secs`].
pub const RELEASE_AFTER_RANGE: std::ops::RangeInclusive<u64> = 10..=3600;

impl Default for Settings {
    fn default() -> Self {
        Settings {
            server_path: String::new(),
            store: crate::mcp::locate::default_store().display().to_string(),
            jobs: 0,
            auto_analysis: true,
            private_session: false,
            follow_agents: false,
            code_size: crate::theme::tokens::CODE,
            theme: crate::theme::ThemeChoice::Light,
            language: crate::i18n::Language::Chinese,
            live_tabs: LIVE_TABS,
            release_after_secs: RELEASE_AFTER.as_secs(),
            debug_enabled: false,
            debug_profiles: Vec::new(),
            debug_socket_dir: String::new(),
            recent: Vec::new(),
        }
    }
}

impl Settings {
    /// The code size to use: the saved one in range, or the default.
    pub fn code_size(&self) -> f32 {
        use crate::theme::tokens::{CODE, CODE_MAX, CODE_MIN};
        if self.code_size.is_finite() {
            self.code_size.round().clamp(CODE_MIN, CODE_MAX)
        } else {
            CODE
        }
    }

    /// How many tabs keep their documents loaded, in range.
    pub fn live_tabs(&self) -> usize {
        self.live_tabs
            .clamp(*LIVE_TABS_RANGE.start(), *LIVE_TABS_RANGE.end())
    }

    /// How long a tab is hidden before it may be released, in range.
    pub fn release_after(&self) -> Duration {
        Duration::from_secs(
            self.release_after_secs
                .clamp(*RELEASE_AFTER_RANGE.start(), *RELEASE_AFTER_RANGE.end()),
        )
    }

    /// Whether `draft` changes anything the Settings window edits (the
    /// recent list is not one of them).
    pub fn differs(&self, draft: &Settings) -> bool {
        let mut draft = draft.clone();
        draft.recent.clone_from(&self.recent);
        draft != *self
    }

    /// Debug startup arguments for `zword-mcp`, or `None` when debugging is
    /// disabled. Invalid profiles or socket directory are ignored here; the
    /// Settings window validates them before committing.
    pub fn debug_server_args(&self) -> Option<crate::mcp::client::DebugServerArgs> {
        if !self.debug_enabled {
            return None;
        }
        let profiles = self
            .debug_profiles
            .iter()
            .filter_map(|p| p.as_arg().ok())
            .collect();
        let socket_dir = (!self.debug_socket_dir.trim().is_empty())
            .then(|| PathBuf::from(self.debug_socket_dir.trim()));
        Some(crate::mcp::client::DebugServerArgs {
            profiles,
            socket_dir,
        })
    }

    /// Whether `draft` changes how servers start, so open tabs restart.
    pub fn needs_restart(&self, draft: &Settings) -> bool {
        self.server_path.trim() != draft.server_path.trim()
            || self.store.trim() != draft.store.trim()
            || self.jobs != draft.jobs
            || self.auto_analysis != draft.auto_analysis
            || self.private_session != draft.private_session
            || self.debug_enabled != draft.debug_enabled
            || self.debug_profiles != draft.debug_profiles
            || self.debug_socket_dir.trim() != draft.debug_socket_dir.trim()
    }

    /// Take the edited fields of `draft`; the recent list stays, since
    /// files opened while the window was open are in it.
    pub fn commit(&mut self, draft: &Settings) {
        let recent = std::mem::take(&mut self.recent);
        *self = draft.clone();
        self.recent = recent;
        self.code_size = self.code_size();
    }

    pub fn remember(&mut self, path: &str) {
        self.recent.retain(|p| p != path);
        self.recent.insert(0, path.to_string());
        self.recent.truncate(10);
    }
}

#[derive(Debug, Clone, Default)]
pub enum ServerState {
    #[default]
    Stopped,
    Starting(PathBuf),
    Ready {
        info: ServerInfo,
        executable: PathBuf,
        import_root: PathBuf,
    },
    Attached {
        info: ServerInfo,
        session_id: String,
    },
    Failed {
        message: String,
    },
}

/// The open binary and its function list.
#[derive(Debug, Default)]
pub struct BinaryState {
    pub path: PathBuf,
    pub generation: u64,
    pub binary_id: Option<String>,
    /// Another ID the engine answered for: a container opened as its
    /// slice reports the slice's ID in pages and notifications.
    pub answered_id: Option<String>,
    pub source_digest: Option<[u8; 32]>,
    /// The file's name when `path` is only a placeholder (an attached
    /// session's binary): learned from a tab or a saved place for the same
    /// file, as the engine's store keeps no file names.
    pub shown_name: Option<String>,
    pub functions: Vec<FunctionRow>,
    /// The shown (demangled) name per function, in `functions` order.
    display_names: Vec<String>,
    /// Lowercased `name address raw-names` per function, for filtering.
    search_keys: Vec<String>,
    /// Who wrote each annotated name (`by` of the annotation), when known.
    name_by: HashMap<u64, String>,
    /// Bumped whenever a row's name or status changes, so the filter and
    /// sort are recomputed.
    revision: u64,
    pub total: Option<usize>,
    pub loading: bool,
    pub list_status: Status,
    pub partial_reasons: Vec<String>,
    pub not_read: Vec<String>,
    pub unexplored_bytes: Option<u64>,
    /// The index summary's own status, whole warnings and name details.
    pub index: IndexState,
    /// What the engine answered for a filter text looked up as a name
    /// (`find_function`): the rows pseudocode prints under that spelling.
    name_answers: HashMap<String, NameAnswer>,
    pub load_time: Option<Duration>,
    pub error: Option<String>,
    /// Decompilation status per function address, once decompiled.
    pub decompiled: HashMap<u64, Status>,
    /// Outcomes read from a single stored native sweep. These remain
    /// separate from the decompilations the user opens in this tab.
    stored_status: HashMap<u64, Status>,
    /// The rows were kept from before the tab's documents were released, so
    /// the tab paints its list at once when shown again. The first page of
    /// the new listing replaces them (and a failed listing drops them).
    pub kept: bool,
}

impl BinaryState {
    pub(crate) fn replace_stored_status(&mut self, rows: HashMap<u64, Status>) {
        self.stored_status = rows;
        self.revision += 1;
    }

    /// A direct reply for an opened function takes precedence over a
    /// sweep, which may have used a different analysis profile.
    pub(crate) fn function_status(&self, address: u64) -> Option<&Status> {
        self.decompiled
            .get(&address)
            .or_else(|| self.stored_status.get(&address))
    }

    /// The word for the index badge: the index's own status when the
    /// engine reports one that is worse than the list's (an `unsupported`
    /// index still lists the names it read, as a `partial` answer).
    pub fn index_status(&self) -> &Status {
        match (&self.index.status, &self.list_status) {
            (Status::Missing | Status::Complete, list) => list,
            (index, _) => index,
        }
    }

    /// What the engine answered for `query` looked up as a name.
    pub fn name_answer(&self, query: &str) -> Option<&NameAnswer> {
        self.name_answers.get(query)
    }

    /// The shown name of `functions[index]` (see [`FunctionRow::display_name`]).
    pub fn shown_name(&self, index: usize) -> &str {
        self.display_names
            .get(index)
            .map(String::as_str)
            .unwrap_or_default()
    }

    /// Where the shown name of `functions[index]` comes from.
    pub fn name_source(&self, index: usize) -> NameSource {
        let row = &self.functions[index];
        NameSource::of(row, self.name_author(row.address))
    }

    /// The `by` of the annotation that named the function at `address`.
    pub fn name_author(&self, address: u64) -> Option<&str> {
        self.name_by.get(&address).map(String::as_str)
    }

    /// Hex digits for the address column: the widest address, at least 8.
    pub fn address_digits(&self) -> usize {
        let max = self.functions.last().map_or(0, |f| f.address);
        (64 - max.leading_zeros()).div_ceil(4).max(8) as usize
    }

    fn push_row(&mut self, row: FunctionRow) {
        let shown = row.display_name();
        self.search_keys.push(search_key(&row, &shown));
        self.display_names.push(shown);
        self.functions.push(row);
    }

    /// Replace the function list with `rows` read again (after a function
    /// was defined): names and their authors stay with their addresses.
    pub fn replace_functions(&mut self, mut rows: Vec<FunctionRow>, total: Option<usize>) {
        rows.sort_by_key(|row| row.address);
        rows.dedup_by_key(|row| row.address);
        self.functions.clear();
        self.display_names.clear();
        self.search_keys.clear();
        for row in rows {
            self.push_row(row);
        }
        self.total = total.map(|total| total.max(self.functions.len()));
        if self
            .total
            .is_some_and(|count| count > ListFunctions::MAX_ROWS)
        {
            self.list_status = Status::Partial;
            let limit = ListFunctions::limit_message();
            if !self.partial_reasons.contains(&limit) {
                self.partial_reasons.insert(0, limit);
            }
        }
        self.revision += 1;
    }

    /// Bumped whenever a row's name, author or the list itself changes.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// The function list alone, to keep while the tab's documents are
    /// released: no binary ID, digest or generation, so nothing takes it
    /// for an open document.
    pub fn keep_list(&mut self) -> BinaryState {
        BinaryState {
            path: self.path.clone(),
            functions: std::mem::take(&mut self.functions),
            display_names: std::mem::take(&mut self.display_names),
            search_keys: std::mem::take(&mut self.search_keys),
            name_by: std::mem::take(&mut self.name_by),
            revision: self.revision,
            total: self.total,
            list_status: self.list_status.clone(),
            partial_reasons: std::mem::take(&mut self.partial_reasons),
            not_read: std::mem::take(&mut self.not_read),
            unexplored_bytes: self.unexplored_bytes,
            index: std::mem::take(&mut self.index),
            decompiled: std::mem::take(&mut self.decompiled),
            stored_status: std::mem::take(&mut self.stored_status),
            kept: true,
            ..Default::default()
        }
    }

    /// Drop kept rows before the first rows of a new listing.
    fn drop_kept(&mut self) {
        if std::mem::take(&mut self.kept) {
            self.functions.clear();
            self.display_names.clear();
            self.search_keys.clear();
            self.name_by.clear();
            self.stored_status.clear();
            self.decompiled.clear();
            self.revision += 1;
        }
    }

    fn reindex(&mut self, index: usize) {
        let row = &self.functions[index];
        self.display_names[index] = row.display_name();
        self.search_keys[index] = search_key(row, &self.display_names[index]);
        self.revision += 1;
    }
}

/// Where following a first-pass `decompile` answer stands.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub enum RefineState {
    /// The answer has no `refinement`: it lacks nothing.
    #[default]
    Final,
    /// A first-pass answer nothing is repeating (yet).
    FirstPass,
    /// Waiting for, or making, repeat `attempt` of `of`.
    Retrying { attempt: u32, of: u32 },
    /// The better answer replaced the first pass after `attempts` repeats.
    Refined { attempts: u32 },
    /// No better answer came; the first pass stays.
    Ended { attempts: u32, reason: String },
}

impl RefineState {
    /// The shown pseudocode is a first pass (still, or for good).
    pub fn is_first_pass(&self) -> bool {
        !matches!(self, RefineState::Final | RefineState::Refined { .. })
    }
}

/// The selected function's panes.
#[derive(Debug, Default)]
pub struct FunctionView {
    pub selection: u64,
    pub address: u64,
    pub decompilation: Option<Decompilation>,
    pub decompile_error: Option<String>,
    /// The initial page was read, but a later page could not be retrieved.
    pub pseudocode_page_error: Option<String>,
    pub decompile_time: Option<Duration>,
    /// Where following a first-pass answer (`refinement`) stands.
    pub refine: RefineState,
    pub pseudocode_loading: bool,
    pub instructions: Vec<Instruction>,
    pub disasm_source: Option<DisasmSource>,
    pub disasm_loading: bool,
    pub disasm_error: Option<String>,
    pub disasm_warnings: Vec<String>,
    /// Selected pseudocode line.
    pub selected_line: Option<usize>,
    /// Selected instruction (by address), from a line or a click.
    pub selected_instruction: Option<u64>,
    /// A line's precise address and, when needed, its separate direct decode.
    citation: Option<CitationEvidence>,
    /// Ask the disassembly pane to scroll to this address once.
    pub scroll_disasm_to: Option<u64>,
    /// Ask the pseudocode pane to scroll to this line once.
    pub scroll_pseudo_to: Option<usize>,
    /// Ask the pseudocode pane to scroll to this offset once (F5 keeps
    /// the place it decompiles again).
    pub scroll_pseudo_offset: Option<f32>,
    /// The selection started from an instruction: highlight every line
    /// citing it (a line selection highlights only its own instructions).
    pub from_instruction: bool,
    /// Sites a data-flow question returned, sorted: highlighted in both
    /// code views (the instructions, and the lines citing them).
    pub marks: Vec<u64>,
}

#[derive(Debug, Default)]
enum CitationEvidence {
    #[default]
    Unrequested,
    Loading(ExactInstructionRequest),
    Answer(ExactInstructionReply),
}

impl FunctionView {
    pub fn lines(&self) -> &[PseudoLine] {
        self.decompilation
            .as_ref()
            .map(|d| d.lines.as_slice())
            .unwrap_or(&[])
    }

    /// Spans cited by the selected line.
    pub fn cited(&self) -> Vec<SourceSpan> {
        self.selected_line
            .and_then(|i| self.lines().get(i))
            .map(|l| l.cited().into_iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Whether an instruction is cited by the selected line.
    pub fn is_cited(&self, address: u64) -> bool {
        self.selected_line
            .and_then(|i| self.lines().get(i))
            .is_some_and(|l| l.cited().iter().any(|s| s.contains(address)))
    }

    /// Lines that cite an instruction.
    pub fn lines_citing(&self, address: u64) -> Vec<usize> {
        self.lines()
            .iter()
            .enumerate()
            .filter(|(_, l)| l.cited().iter().any(|s| s.contains(address)))
            .map(|(i, _)| i)
            .collect()
    }

    /// Select a pseudocode line and point the disassembly at what it cites:
    /// its call or branch instruction when it has one (the operation the line
    /// shows), otherwise its source instruction.
    pub fn select_line(&mut self, index: usize) {
        let target = self.lines().get(index).and_then(|l| {
            l.call_sites
                .first()
                .or(l.control.as_ref())
                .or(l.source.as_ref())
                .map(|s| s.address)
        });
        let changed = self.from_instruction
            || self.selected_line != Some(index)
            || self.citation_address() != target;
        self.selected_line = Some(index);
        self.from_instruction = false;
        self.scroll_pseudo_to = None;
        if changed {
            self.set_citation(target);
        } else {
            self.scroll_disasm_to = target;
        }
    }

    /// Select another precise citation on the current line.
    pub fn select_citation(&mut self, address: u64) {
        if self.cited().iter().any(|span| span.address == address) {
            self.from_instruction = false;
            if self.citation_address() != Some(address) {
                self.set_citation(Some(address));
            }
        }
    }

    fn set_citation(&mut self, address: Option<u64>) {
        self.selected_instruction = address;
        self.scroll_disasm_to = address;
        self.citation = address.map(|_| CitationEvidence::Unrequested);
    }

    pub fn clear_selection(&mut self) {
        self.selected_line = None;
        self.scroll_pseudo_to = None;
        self.from_instruction = false;
        self.set_citation(None);
    }

    pub fn citation_address(&self) -> Option<u64> {
        self.citation.as_ref()?;
        self.selected_instruction
    }

    pub fn loaded_instruction(&self, address: u64) -> Option<&Instruction> {
        self.instructions
            .iter()
            .find(|instruction| instruction.address == address)
    }

    pub fn exact_instruction(&self, address: u64) -> Option<&Instruction> {
        self.loaded_instruction(address)
            .or_else(|| match self.citation_reply() {
                Some(ExactInstructionReply::Decoded { instruction, .. })
                    if instruction.address == address =>
                {
                    Some(instruction)
                }
                _ => None,
            })
    }

    pub fn citation_waiting(&self) -> bool {
        self.citation_address().is_some_and(|address| {
            self.loaded_instruction(address).is_none() && self.citation_reply().is_none()
        })
    }

    pub fn citation_reply(&self) -> Option<&ExactInstructionReply> {
        match &self.citation {
            Some(CitationEvidence::Answer(reply)) => Some(reply),
            _ => None,
        }
    }

    pub fn citation_needs_read(&self) -> bool {
        matches!(self.citation, Some(CitationEvidence::Unrequested)) && self.citation_waiting()
    }

    pub fn begin_citation_read(
        &mut self,
        generation: u64,
        request: u64,
    ) -> Option<ExactInstructionRequest> {
        if !self.citation_needs_read() {
            return None;
        }
        let read = ExactInstructionRequest {
            generation,
            selection: self.selection,
            request,
            address: self.citation_address()?,
        };
        self.citation = Some(CitationEvidence::Loading(read));
        Some(read)
    }

    fn apply_citation_read(
        &mut self,
        request: ExactInstructionRequest,
        reply: ExactInstructionReply,
    ) {
        if matches!(self.citation, Some(CitationEvidence::Loading(expected)) if expected == request)
        {
            self.citation = Some(CitationEvidence::Answer(reply));
        }
    }

    /// Lines to highlight besides the selected one: those citing the
    /// selected instruction (when it was selected), and those citing a
    /// data-flow mark.
    pub fn highlighted_lines(&self) -> Vec<usize> {
        let mut lines = match (self.from_instruction, self.selected_instruction) {
            (true, Some(address)) => self.lines_citing(address),
            _ => Vec::new(),
        };
        if !self.marks.is_empty() {
            for (index, line) in self.lines().iter().enumerate() {
                if !lines.contains(&index) && line.cited().iter().any(|span| self.marks_span(span))
                {
                    lines.push(index);
                }
            }
            lines.sort_unstable();
        }
        lines
    }

    /// Whether a data-flow mark falls in `span`.
    fn marks_span(&self, span: &SourceSpan) -> bool {
        let first = self.marks.partition_point(|&mark| mark < span.address);
        self.marks
            .get(first)
            .is_some_and(|&mark| span.contains(mark))
    }

    /// Whether the instruction at `address` is a data-flow mark.
    pub fn is_marked(&self, address: u64) -> bool {
        self.marks.binary_search(&address).is_ok()
    }

    /// Select an instruction and point the pseudocode at a line citing it.
    pub fn select_instruction(&mut self, address: u64) {
        self.clear_selection();
        self.selected_instruction = Some(address);
        self.from_instruction = true;
        if let Some(&line) = self.lines_citing(address).first() {
            self.selected_line = Some(line);
            self.scroll_pseudo_to = Some(line);
        }
    }
}

/// Status bar and log.
#[derive(Debug, Default)]
pub struct Activity {
    pub task: Option<(String, Option<f32>)>,
    pub last_error: Option<String>,
    pub log: Vec<String>,
    /// When each `log` line arrived (same order; the Log's time column).
    pub log_times: Vec<std::time::SystemTime>,
}

impl Activity {
    pub fn log(&mut self, line: impl Into<String>) {
        self.log.push(line.into());
        self.log_times.push(std::time::SystemTime::now());
        if self.log.len() > 2000 {
            self.log.drain(..500);
            let extra = self.log_times.len().saturating_sub(self.log.len());
            self.log_times.drain(..extra);
        }
    }

    pub fn error(&mut self, message: impl Into<String>) {
        let message = message.into();
        self.log(format!("error: {message}"));
        self.last_error = Some(message);
    }
}

#[derive(Debug, Default)]
pub struct AppState {
    pub server: ServerState,
    pub binary: Option<BinaryState>,
    pub filter: String,
    /// How `filter` is read, and which rows it keeps.
    pub filter_mode: FilterMode,
    /// The function list's sort ([`ListColumn`] order); change it with
    /// [`AppState::set_sort`] to keep the selection in view.
    pub sort: Sort,
    /// Indices into `binary.functions` matching `filter`, in `sort` order.
    pub filtered: Vec<usize>,
    filtered_for: Option<FilterKey>,
    /// The filter text being looked up as a name the engine knows.
    name_lookup: NameLookup,
    /// The index badge was clicked: the tab opens Details.
    pub open_details: bool,
    /// Why the filter matches nothing by itself (a bad regex).
    filter_error: Option<String>,
    /// The filter text as the list last saw it, to tell a restored filter
    /// (a saved workspace, `--filter`) from a typed one.
    filter_seen: String,
    filter_restored: bool,
    /// The list should scroll to the selected function once.
    scroll_list: bool,
    pub selected_function: Option<u64>,
    pub view: Option<FunctionView>,
    pub activity: Activity,
    /// Live-debugging state of this binary (the Debug view reads it).
    pub debug: crate::debug::DebugSession,
}

impl AppState {
    pub fn begin_open(&mut self, path: PathBuf, generation: u64) {
        self.server = ServerState::Stopped;
        self.binary = Some(BinaryState {
            path,
            generation,
            loading: true,
            ..Default::default()
        });
        self.selected_function = None;
        self.view = None;
        self.filtered.clear();
        self.filtered_for = None;
        self.filter_error = None;
        self.activity.last_error = None;
        self.debug.reset();
    }

    /// [`Self::begin_open`] for a tab shown again after its documents
    /// were released: the kept function list of the same file stays in view
    /// until the new listing's first page.
    pub fn begin_reopen(&mut self, path: PathBuf, generation: u64) {
        let kept = self
            .binary
            .take()
            .filter(|binary| binary.kept && binary.path == path);
        self.begin_open(path, generation);
        if let (Some(mut kept), Some(binary)) = (kept, self.binary.as_mut()) {
            binary.functions = std::mem::take(&mut kept.functions);
            binary.display_names = std::mem::take(&mut kept.display_names);
            binary.search_keys = std::mem::take(&mut kept.search_keys);
            binary.name_by = std::mem::take(&mut kept.name_by);
            binary.revision = kept.revision + 1;
            binary.total = kept.total;
            binary.decompiled = std::mem::take(&mut kept.decompiled);
            binary.stored_status = std::mem::take(&mut kept.stored_status);
            binary.kept = true;
        }
    }

    /// What a released tab keeps to paint at once when shown again: its
    /// function list, filter and sort. The rest is read again.
    pub fn keep_for_release(&mut self) -> AppState {
        AppState {
            binary: self.binary.as_mut().map(BinaryState::keep_list),
            filter: self.filter.clone(),
            filter_mode: self.filter_mode,
            sort: self.sort,
            ..Default::default()
        }
    }

    pub fn begin_select(&mut self, address: u64, selection: u64) {
        self.selected_function = Some(address);
        self.view = Some(FunctionView {
            selection,
            address,
            pseudocode_loading: true,
            disasm_loading: true,
            ..Default::default()
        });
    }

    pub fn function(&self, address: u64) -> Option<&FunctionRow> {
        let binary = self.binary.as_ref()?;
        let i = binary
            .functions
            .binary_search_by_key(&address, |f| f.address)
            .ok()?;
        binary.functions.get(i)
    }

    /// Refresh one saved name from the server after an annotation edit.
    /// The name's author is kept while the name is unchanged and forgotten
    /// otherwise (see [`AppState::update_function_annotation_by`]).
    pub fn update_function_annotation(&mut self, address: u64, name: Option<String>) {
        let by = self
            .binary
            .as_ref()
            .filter(|binary| {
                binary
                    .functions
                    .binary_search_by_key(&address, |function| function.address)
                    .is_ok_and(|index| binary.functions[index].annotated_name == name)
            })
            .and_then(|binary| binary.name_author(address))
            .map(str::to_string);
        self.update_function_annotation_by(address, name, by);
    }

    /// Refresh one saved name and its author (the annotation's `by`:
    /// `user` for this GUI, an agent's name otherwise).
    /// Name a function that has no name of its own after the name a
    /// debug file (PDB, DWARF) gives it: loaded after the listing, which
    /// does not carry those names. A symbol or an annotation still wins.
    pub fn name_from_debug_info(&mut self, symbol: crate::mcp::interop::DebugName) {
        let Some(binary) = self.binary.as_mut() else {
            return;
        };
        let Ok(index) = binary
            .functions
            .binary_search_by_key(&symbol.address, |function| function.address)
        else {
            return;
        };
        if binary.functions[index].name.is_none() && !symbol.name.trim().is_empty() {
            binary.functions[index].name = Some(symbol.name);
            binary.functions[index].local_demangled = symbol.local_demangled;
            binary.reindex(index);
        }
    }

    pub fn update_function_annotation_by(
        &mut self,
        address: u64,
        name: Option<String>,
        by: Option<String>,
    ) {
        let Some(binary) = self.binary.as_mut() else {
            return;
        };
        let Ok(index) = binary
            .functions
            .binary_search_by_key(&address, |function| function.address)
        else {
            return;
        };
        let by = by.filter(|_| name.is_some());
        if binary.name_by.get(&address) != by.as_ref() {
            match by {
                Some(by) => binary.name_by.insert(address, by),
                None => binary.name_by.remove(&address),
            };
            binary.revision += 1;
        }
        if binary.functions[index].annotated_name != name {
            binary.functions[index].annotated_name = name;
            binary.reindex(index);
        }
    }

    /// Recompute `filtered` if the filter, its mode, the sort or the
    /// function list changed.
    pub fn refresh_filter(&mut self) {
        let Some(binary) = &self.binary else {
            self.filtered.clear();
            return;
        };
        let key = FilterKey {
            filter: self.filter.clone(),
            mode: self.filter_mode,
            sort: self.sort,
            rows: binary.functions.len(),
            decompiled: binary.decompiled.len(),
            revision: binary.revision,
        };
        if self.filtered_for.as_ref() == Some(&key) {
            return;
        }
        match matching(binary, &self.filter, self.filter_mode) {
            Ok(mut rows) => {
                sort_rows(binary, &mut rows, self.sort);
                self.filtered = rows;
                self.filter_error = None;
            }
            Err(error) => {
                self.filtered.clear();
                self.filter_error = Some(error);
            }
        }
        self.filtered_for = Some(key);
    }

    /// The filter text to look up with the engine now, if any: a single
    /// word in substring mode that names no listed function exactly,
    /// unasked so far and unchanged for [`NAME_LOOKUP_DELAY`]. Pseudocode
    /// prints some names in a spelling no row holds (`foo<int>::bar` as
    /// `foo_int::bar`, or cut with an eight-digit tag), which only the
    /// engine maps back. `Err(wait)` asks to be called again after `wait`.
    pub fn name_lookup_due(&mut self, now: Instant) -> Option<Result<String, Duration>> {
        let binary = self.binary.as_ref()?;
        let query = self.filter.trim();
        let looks_like_address = query.starts_with("0x")
            || query.starts_with("0X")
            || query.bytes().all(|b| b.is_ascii_digit());
        if self.filter_mode != FilterMode::Substring
            || binary.loading
            || binary.binary_id.is_none()
            || !(2..=512).contains(&query.len())
            || query.contains(char::is_whitespace)
            || looks_like_address
            || binary.name_answers.contains_key(query)
            || self.name_lookup.pending.is_some()
        {
            return None;
        }
        let lower = query.to_lowercase();
        let named = self.filtered.iter().take(4096).any(|&index| {
            binary.shown_name(index).to_lowercase() == lower
                || binary.functions[index]
                    .name
                    .as_deref()
                    .is_some_and(|raw| raw.to_lowercase() == lower)
        });
        if named {
            return None;
        }
        match &self.name_lookup.typed {
            Some((typed, since)) if typed == query => {
                let waited = now.saturating_duration_since(*since);
                if waited < NAME_LOOKUP_DELAY {
                    return Some(Err(NAME_LOOKUP_DELAY - waited));
                }
                self.name_lookup.pending = Some(query.to_owned());
                Some(Ok(query.to_owned()))
            }
            _ => {
                self.name_lookup.typed = Some((query.to_owned(), now));
                Some(Err(NAME_LOOKUP_DELAY))
            }
        }
    }

    /// Show every function again: no text, substring mode.
    pub fn clear_filter(&mut self) {
        self.filter.clear();
        self.filter_mode = FilterMode::Substring;
        self.filter_restored = false;
        self.filter_seen.clear();
        self.scroll_list = self.selected_function.is_some();
    }

    /// Whether the list hides any function.
    pub fn filter_active(&self) -> bool {
        !self.filter.trim().is_empty() || self.filter_mode != FilterMode::Substring
    }

    /// Why the filter matches nothing by itself (an invalid regex).
    pub fn filter_error(&self) -> Option<&str> {
        self.filter_error.as_deref()
    }

    /// Note the filter text the list shows this frame. A text that changed
    /// without being typed was restored (a saved workspace, `--filter`).
    pub fn note_filter(&mut self, typed: bool) {
        if typed {
            self.filter_restored = false;
        } else if self.filter != self.filter_seen {
            self.filter_restored = !self.filter.trim().is_empty();
        }
        if self.filter != self.filter_seen {
            self.filter_seen.clone_from(&self.filter);
        }
    }

    /// The filter was restored rather than typed, and still hides rows.
    pub fn filter_restored(&self) -> bool {
        self.filter_restored && self.filter_active()
    }

    /// Sort the list; the selection stays and the list scrolls to it.
    pub fn set_sort(&mut self, sort: Sort) {
        if self.sort != sort {
            self.sort = sort;
            self.scroll_list = self.selected_function.is_some();
        }
    }

    /// Ask the list to scroll to the selected function once.
    pub fn scroll_list_to_selection(&mut self) {
        self.scroll_list = true;
    }

    /// Take the pending scroll request.
    pub fn take_list_scroll(&mut self) -> bool {
        std::mem::take(&mut self.scroll_list)
    }

    /// Apply one worker event.
    pub fn apply(&mut self, event: Event) {
        match event {
            Event::ServerStarting {
                generation,
                executable,
            } => {
                if !self.is_open(generation) {
                    return;
                }
                self.activity
                    .log(format!("starting {}", executable.display()));
                self.server = ServerState::Starting(executable);
            }
            Event::ServerReady {
                generation,
                info,
                executable,
                import_root,
            } => {
                if !self.is_open(generation) {
                    return;
                }
                self.activity.log(format!(
                    "{} {} ready (protocol {}), import root {}",
                    info.name,
                    info.version,
                    info.protocol_version,
                    import_root.display()
                ));
                self.server = ServerState::Ready {
                    info,
                    executable,
                    import_root,
                };
            }
            Event::SessionAttached {
                generation,
                info,
                session_id,
                binary_id,
            } => {
                if let Some(binary) = self
                    .binary
                    .as_mut()
                    .filter(|binary| binary.generation == generation)
                {
                    if let Some(id) = binary_id {
                        binary.path = PathBuf::from(crate::session_view::artifact_label(&id, None));
                    }
                    self.server = ServerState::Attached { info, session_id };
                }
            }
            Event::LocalSession { .. } | Event::SessionList(_) => {}
            Event::ServerFailed {
                generation,
                message,
                stderr,
            } => {
                if !self.is_open(generation) {
                    return;
                }
                for line in stderr {
                    self.activity.log(format!("zword-mcp: {line}"));
                }
                self.activity.error(message.clone());
                self.server = ServerState::Failed { message };
            }
            Event::Progress { task, fraction } => {
                self.activity.task = Some((task, fraction));
            }
            Event::SourceVerified { generation, digest } => {
                if let Some(binary) = self
                    .binary
                    .as_mut()
                    .filter(|binary| binary.generation == generation)
                {
                    binary.source_digest = Some(digest);
                }
            }
            Event::WorkspaceChanged { .. } => {}
            Event::FunctionsPage { generation, page } => {
                let Some(binary) = self.binary.as_mut().filter(|b| b.generation == generation)
                else {
                    return;
                };
                binary.drop_kept();
                if binary.binary_id.is_none() {
                    binary.binary_id = page.binary_id.clone();
                } else if page.binary_id.is_some() && page.binary_id != binary.binary_id {
                    binary.answered_id = page.binary_id.clone();
                }
                binary.total = page.total.or(binary.total);
                binary.list_status = page.status.clone();
                if !page.partial_reasons.is_empty() {
                    binary.partial_reasons = page.partial_reasons.clone();
                }
                if !page.not_read.is_empty() {
                    binary.not_read = page.not_read.clone();
                }
                binary.unexplored_bytes = page.unexplored_bytes.or(binary.unexplored_bytes);
                if page.index != IndexState::default() {
                    binary.index = page.index.clone();
                }
                for row in page.rows {
                    binary.push_row(row);
                }
                binary.revision += 1;
                // Pages arrive in address order; keep the invariant if a
                // server ever pages differently.
                if !binary
                    .functions
                    .windows(2)
                    .all(|w| w[0].address <= w[1].address)
                {
                    let mut rows = std::mem::take(&mut binary.functions);
                    binary.display_names.clear();
                    binary.search_keys.clear();
                    rows.sort_by_key(|f| f.address);
                    rows.dedup_by_key(|f| f.address);
                    for row in rows {
                        binary.push_row(row);
                    }
                }
            }
            Event::FunctionsDone {
                generation,
                elapsed,
            } => {
                if let Some(binary) = self.binary.as_mut().filter(|b| b.generation == generation) {
                    binary.drop_kept();
                    binary.loading = false;
                    binary.load_time = Some(elapsed);
                    self.activity.log(format!(
                        "listed {} functions of {} in {:.2} s",
                        binary.functions.len(),
                        binary.path.display(),
                        elapsed.as_secs_f64()
                    ));
                    self.activity.task = None;
                }
            }
            Event::FunctionsFailed {
                generation,
                message,
            } => {
                if let Some(binary) = self.binary.as_mut().filter(|b| b.generation == generation) {
                    binary.drop_kept();
                    binary.loading = false;
                    binary.error = Some(message.clone());
                    self.activity.task = None;
                    self.activity.error(message);
                }
            }
            Event::Decompiled {
                selection,
                address,
                result,
                elapsed,
            } => {
                let status = result.coverage_status.clone();
                let annotation = (result.status.has_answer() && !result.annotations_unavailable)
                    .then(|| {
                        (
                            result.address.unwrap_or(address),
                            result.annotated_name.clone(),
                        )
                    });
                let Some(view) = self.view_for(selection) else {
                    return;
                };
                view.pseudocode_loading = result.next_offset.is_some();
                view.decompile_time = Some(elapsed);
                let first_pass = result.refinement.is_some() && result.status.has_answer();
                view.refine = if first_pass {
                    RefineState::FirstPass
                } else {
                    RefineState::Final
                };
                view.decompilation = Some(*result);
                // A first pass is not the function's recorded result: the
                // list takes the status once the repeats end.
                if !first_pass
                    && let Some(binary) = self.binary.as_mut()
                    && binary.decompiled.insert(address, status.clone()) != Some(status)
                {
                    binary.revision += 1;
                }
                if let Some((entry, name)) = annotation {
                    self.update_function_annotation(entry, name);
                }
                self.activity.task = None;
            }
            Event::DecompileMore {
                selection,
                lines,
                done,
            } => {
                let Some(view) = self.view_for(selection) else {
                    return;
                };
                if let Some(dec) = view.decompilation.as_mut() {
                    dec.lines.extend(lines);
                }
                view.pseudocode_loading = !done;
                if done {
                    self.activity.task = None;
                }
            }
            Event::DecompileRefreshed { selection, result } => {
                let Some(view) = self.view_for(selection) else {
                    return;
                };
                match result {
                    Ok(fresh) => {
                        if let Some(dec) = view.decompilation.as_mut() {
                            dec.refresh_names(*fresh);
                        }
                    }
                    Err(message) => self.activity.log(format!(
                        "The renamed pseudocode could not be read again ({message})"
                    )),
                }
            }
            Event::DecompileFailed {
                selection,
                address,
                message,
            } => {
                let Some(view) = self.view_for(selection) else {
                    return;
                };
                view.pseudocode_loading = false;
                view.decompile_error = Some(message.clone());
                if let Some(binary) = self.binary.as_mut()
                    && binary.decompiled.insert(address, Status::Failed) != Some(Status::Failed)
                {
                    binary.revision += 1;
                }
                self.activity.task = None;
                self.activity.error(message);
            }
            Event::Refinement {
                selection,
                address,
                update,
            } => {
                let Some(view) = self.view_for(selection) else {
                    return;
                };
                let mut annotation = None;
                let log = match update {
                    RefineUpdate::Retrying { attempt, of } => {
                        if view.refine.is_first_pass() {
                            view.refine = RefineState::Retrying { attempt, of };
                        }
                        return;
                    }
                    RefineUpdate::Refined { result, attempts } => {
                        if result.status.has_answer() && !result.annotations_unavailable {
                            annotation = Some((
                                result.address.unwrap_or(address),
                                result.annotated_name.clone(),
                            ));
                        }
                        // The same decompilation with its detail: a
                        // selected line stays where it still exists.
                        if view
                            .selected_line
                            .is_some_and(|line| line >= result.lines.len())
                        {
                            view.selected_line = None;
                        }
                        view.pseudocode_loading = false;
                        view.decompilation = Some(*result);
                        view.refine = RefineState::Refined { attempts };
                        format!(
                            "The refined answer for 0x{address:x} arrived after {}",
                            crate::theme::text::counted(attempts as usize, "repeat", "repeats")
                        )
                    }
                    RefineUpdate::Ended { attempts, reason } => {
                        let line = format!(
                            "0x{address:x} stays a first-pass answer after {}: {reason}",
                            crate::theme::text::counted(attempts as usize, "repeat", "repeats")
                        );
                        view.refine = RefineState::Ended { attempts, reason };
                        line
                    }
                };
                let status = view
                    .decompilation
                    .as_ref()
                    .map(|d| d.coverage_status.clone());
                self.activity.log(log);
                if let (Some(status), Some(binary)) = (status, self.binary.as_mut())
                    && binary.decompiled.insert(address, status.clone()) != Some(status)
                {
                    binary.revision += 1;
                }
                if let Some((entry, name)) = annotation {
                    self.update_function_annotation(entry, name);
                }
            }
            Event::NameLookup {
                generation,
                query,
                result,
            } => {
                if self.name_lookup.pending.as_deref() == Some(query.as_str()) {
                    self.name_lookup.pending = None;
                }
                let Some(binary) = self.binary.as_mut().filter(|b| b.generation == generation)
                else {
                    return;
                };
                let answer = result.unwrap_or_else(|message| {
                    self.activity
                        .log(format!("find_function for the filter failed ({message})"));
                    NameAnswer::default()
                });
                if binary.name_answers.len() >= NAME_ANSWERS {
                    binary.name_answers.clear();
                }
                binary.name_answers.insert(query, answer);
                binary.revision += 1;
            }
            Event::DecompilePagingFailed { selection, message } => {
                let Some(view) = self.view_for(selection) else {
                    return;
                };
                view.pseudocode_loading = false;
                view.pseudocode_page_error = Some(message.clone());
                self.activity.task = None;
                self.activity.error(message);
            }
            Event::Disassembly {
                selection,
                page,
                source,
                done,
            } => {
                let Some(view) = self.view_for(selection) else {
                    return;
                };
                view.disasm_source = Some(source);
                view.instructions.extend(page.instructions);
                view.disasm_warnings.extend(page.warnings);
                if done {
                    view.instructions.sort_by_key(|i| i.address);
                    view.instructions.dedup_by_key(|i| i.address);
                    view.disasm_loading = false;
                }
            }
            Event::DisassemblyFailed { selection, message } => {
                let Some(view) = self.view_for(selection) else {
                    return;
                };
                view.disasm_loading = false;
                view.disasm_error = Some(message.clone());
                self.activity.task = None;
                self.activity.error(message);
            }
            Event::ExactInstruction { request, reply } => {
                if self
                    .binary
                    .as_ref()
                    .is_some_and(|binary| binary.generation == request.generation)
                    && let Some(view) = self.view_for(request.selection)
                {
                    view.apply_citation_read(request, reply);
                }
            }
            // The application owns the panels' generation and request state.
            Event::Graph { .. }
            | Event::Semantic { .. }
            | Event::References { .. }
            | Event::Strings { .. }
            | Event::Hex { .. }
            | Event::Annotations { .. }
            | Event::AnnotationSaved { .. }
            | Event::Debug { .. } => {}
            Event::Log(line) => self.activity.log(line),
        }
    }

    fn is_open(&self, generation: u64) -> bool {
        self.binary
            .as_ref()
            .is_some_and(|binary| binary.generation == generation)
    }

    fn view_for(&mut self, selection: u64) -> Option<&mut FunctionView> {
        self.view.as_mut().filter(|v| v.selection == selection)
    }
}

// ---- Display names ---------------------------------------------------------

/// Where a function's shown name comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum NameSource {
    /// Renamed by the user of this GUI (annotation `by: user`).
    User,
    /// Renamed by an agent (any other annotation author).
    Agent,
    /// Renamed in the shared store; the author is not known yet.
    Store,
    /// Read from a symbol or export table of the file (observed).
    File,
    /// The name of the import a thunk jumps through.
    Import,
    /// Inferred by the engine (a helper signature, a kernelcache name).
    Engine,
    /// No name: `sub_<address>`.
    Auto,
}

impl NameSource {
    pub fn of(row: &FunctionRow, by: Option<&str>) -> NameSource {
        if row.annotated_name.is_some() {
            match by {
                Some(by) if by.eq_ignore_ascii_case("user") => NameSource::User,
                Some(_) => NameSource::Agent,
                None => NameSource::Store,
            }
        } else if row.name.is_none() {
            NameSource::Auto
        } else if row.name_inferred_from.is_some() {
            NameSource::Engine
        } else if row.is_thunk() {
            NameSource::Import
        } else {
            NameSource::File
        }
    }

    /// An annotation (a rename by the user or an agent) names the function.
    pub fn is_annotation(self) -> bool {
        matches!(
            self,
            NameSource::User | NameSource::Agent | NameSource::Store
        )
    }

    /// The "By" column: who renamed the function (empty when nobody did).
    pub fn by_label(self) -> &'static str {
        match self {
            NameSource::User => "User",
            NameSource::Agent => "Agent",
            NameSource::Store => "Store",
            _ => "",
        }
    }

    /// One sentence for tooltips.
    pub fn describe(self) -> &'static str {
        match self {
            NameSource::User => "Renamed by you",
            NameSource::Agent => "Renamed by an agent",
            NameSource::Store => "Renamed in the shared store",
            NameSource::File => "Name read from the file's symbol tables",
            NameSource::Import => "Name of the import this thunk jumps through",
            NameSource::Engine => "Name inferred by the engine",
            NameSource::Auto => "No table names this function",
        }
    }
}

impl FunctionRow {
    /// The name the GUI shows, by precedence: annotation, engine symbol,
    /// import-thunk name, then `sub_<address>`. A symbol shows as the
    /// engine's `demangled`; the Itanium C++ and Rust demanglings the
    /// worker caches stand in only when the engine gives none. A
    /// Mach-O symbol loses the one leading underscore its C linkage adds,
    /// and a version or `@plt` suffix is kept. The raw name stays in
    /// [`FunctionRow::name`] for tooltips and the filter.
    pub fn display_name(&self) -> String {
        self.display_name_for(false)
    }

    /// Terse remote rows may need the image format from the loaded list.
    pub(crate) fn display_name_for(&self, macho: bool) -> String {
        if let Some(name) = self
            .annotated_name
            .as_deref()
            .filter(|name| !name.trim().is_empty())
        {
            return crate::theme::text::display_label(name);
        }
        match self.name.as_deref().filter(|name| !name.is_empty()) {
            Some(raw) => symbol_display(
                raw,
                macho || self.is_macho(),
                self.local_demangled.as_deref(),
                self.demangled.as_deref(),
            ),
            None => format!("sub_{:x}", self.address),
        }
    }

    /// The row belongs to a Mach-O image: its evidence names a Mach-O
    /// table, its import comes from a Darwin library, or its name has the
    /// Mach-O `__Z` C++ prefix.
    pub fn is_macho(&self) -> bool {
        self.evidence.iter().any(|e| e.starts_with("macho_"))
            || self.library.as_deref().is_some_and(is_darwin_library)
            || self.name.as_deref().is_some_and(|n| n.starts_with("__Z"))
    }

    /// The function only jumps through an import (an import stub or PLT
    /// entry).
    pub fn is_thunk(&self) -> bool {
        self.import_thunk || self.evidence.iter().any(|e| e == "import_thunk")
    }

    /// The name comes from an import (a library, an import table).
    pub fn is_import(&self) -> bool {
        self.library.is_some() || self.named_by.iter().any(|table| table.contains("import"))
    }
}

fn is_darwin_library(library: &str) -> bool {
    library.ends_with(".dylib")
        || library.contains(".framework/")
        || [
            "/usr/lib/",
            "/System/",
            "@rpath/",
            "@executable_path/",
            "@loader_path/",
        ]
        .iter()
        .any(|prefix| library.starts_with(prefix))
}

fn symbol_parts(raw: &str) -> (&str, &str) {
    match raw.char_indices().skip(1).find(|&(_, c)| c == '@') {
        Some((at, _)) => raw.split_at(at),
        None => (raw, ""),
    }
}

/// No parsing here. The worker has already attempted demangling, including
/// failures. Preserve a version or PLT suffix even on a cached hit.
pub(crate) fn symbol_display(
    raw: &str,
    macho: bool,
    local: Option<&str>,
    engine: Option<&str>,
) -> String {
    let (base, suffix) = symbol_parts(raw);
    let base = match base.strip_prefix('_') {
        Some(stripped) if macho && !stripped.is_empty() => stripped,
        _ => base,
    };
    // The engine's demangling first, so every pane shows one name for a
    // symbol (the Overview, References and the pseudocode header take the
    // engine's). Ours stands in only where the engine gives none. A C
    // identifier with the same prefix must still follow the image's
    // linkage convention: only a normalized _Z or _R is a local match.
    let text = engine
        .filter(|text| !text.is_empty())
        .or_else(|| local.filter(|_| base.starts_with("_Z") || base.starts_with("_R")))
        .unwrap_or(base);
    if suffix.is_empty() {
        crate::theme::text::display_label(text)
    } else {
        crate::theme::text::display_label(&format!("{text}{suffix}"))
    }
}

/// Worker only. Also recognize Mach-O linkage underscores on short rows
/// that carry no image format of their own.
pub(crate) fn demangle_symbol(raw: &str) -> Option<Box<str>> {
    let (base, _) = symbol_parts(raw);
    let base = if base.starts_with("__Z") || base.starts_with("__R") {
        &base[1..]
    } else {
        base
    };
    demangle(base).map(String::into_boxed_str)
}

const MAX_MANGLED: usize = 4096;
const MAX_DEMANGLED: usize = 4096;

/// Substitutions can expand a short input enormously. Refuse the write
/// before growing the buffer, so even discarded output stays bounded.
#[derive(Default)]
struct SymbolWriter(String);

impl std::fmt::Write for SymbolWriter {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        if text.len() > MAX_DEMANGLED - self.0.len() {
            return Err(std::fmt::Error);
        }
        self.0.push_str(text);
        Ok(())
    }
}

/// Demangle an Itanium C++ (`_Z…`) or Rust (`_R…`, or legacy `_ZN…17h…E`)
/// symbol. None when it is neither or does not parse.
fn demangle(symbol: &str) -> Option<String> {
    use std::fmt::Write as _;

    if symbol.len() > MAX_MANGLED {
        return None;
    }
    if !symbol.starts_with("_Z") && !symbol.starts_with("_R") {
        return None;
    }
    // A file's symbols are untrusted input: never let a demangler bug take
    // the window down.
    std::panic::catch_unwind(|| {
        let mut out = SymbolWriter::default();
        if (symbol.starts_with("_R") || is_rust_legacy(symbol))
            && let Ok(text) = rustc_demangle::try_demangle(symbol)
        {
            write!(out, "{text:#}").ok()?;
        } else {
            cpp_demangle::Symbol::new(symbol)
                .ok()?
                .structured_demangle(&mut out, &Default::default())
                .ok()?;
        }
        (!out.0.is_empty()).then_some(out.0)
    })
    .ok()
    .flatten()
}

/// `_ZN…17h<16 hex digits>E`: the legacy Rust mangling, whose hash the
/// shown name drops.
fn is_rust_legacy(symbol: &str) -> bool {
    symbol.starts_with("_ZN")
        && symbol.len() > 24
        && symbol.ends_with('E')
        && symbol.is_char_boundary(symbol.len() - 20)
        && symbol[symbol.len() - 20..].starts_with("17h")
        && symbol[symbol.len() - 17..symbol.len() - 1]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
}

// ---- Filter and sort -------------------------------------------------------

/// How the function filter reads its text.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FilterMode {
    /// Every word is a substring of the name or address.
    #[default]
    Substring,
    /// A case-insensitive regex over the shown name, the raw name and the
    /// address.
    Regex,
    /// Named functions only (no `sub_`), then the words.
    Named,
    /// Renamed functions only (annotations), then the words.
    Renamed,
    /// Functions whose pseudocode is partial, then the words.
    Partial,
}

impl FilterMode {
    pub const ALL: [FilterMode; 5] = [
        FilterMode::Substring,
        FilterMode::Regex,
        FilterMode::Named,
        FilterMode::Renamed,
        FilterMode::Partial,
    ];

    pub fn label(self) -> &'static str {
        match self {
            FilterMode::Substring => "Substring",
            FilterMode::Regex => "Regex",
            FilterMode::Named => "Named",
            FilterMode::Renamed => "Renamed",
            FilterMode::Partial => "Partial",
        }
    }

    pub fn describe(self) -> &'static str {
        match self {
            FilterMode::Substring => "Names and addresses containing every word",
            FilterMode::Regex => "Names or addresses matching a regex (case-insensitive)",
            FilterMode::Named => "Functions with a name, not sub_",
            FilterMode::Renamed => "Functions renamed by you or an agent",
            FilterMode::Partial => {
                "Functions with partial pseudocode or a partial stored sweep result"
            }
        }
    }
}

/// The function list's columns, in order (`Sort::column` indexes these).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListColumn {
    Address,
    Name,
    Size,
    Status,
    By,
    Flags,
}

impl ListColumn {
    pub const ALL: [ListColumn; 6] = [
        ListColumn::Address,
        ListColumn::Name,
        ListColumn::Size,
        ListColumn::Status,
        ListColumn::By,
        ListColumn::Flags,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ListColumn::Address => "Address",
            ListColumn::Name => "Name",
            ListColumn::Size => "Size",
            ListColumn::Status => "Status",
            ListColumn::By => "By",
            ListColumn::Flags => "Flags",
        }
    }

    pub fn index(self) -> usize {
        self as usize
    }

    pub fn from_index(index: usize) -> ListColumn {
        ListColumn::ALL
            .get(index)
            .copied()
            .unwrap_or(ListColumn::Address)
    }
}

/// The filter text last seen and since when, and the lookup in flight.
#[derive(Debug, Default)]
struct NameLookup {
    typed: Option<(String, Instant)>,
    pending: Option<String>,
}

/// How long a filter text rests before the engine is asked about it.
pub const NAME_LOOKUP_DELAY: Duration = Duration::from_millis(350);
/// Most name answers kept per binary.
const NAME_ANSWERS: usize = 128;

/// What `filtered` was computed for.
#[derive(Clone, Debug, PartialEq, Eq)]
struct FilterKey {
    filter: String,
    mode: FilterMode,
    sort: Sort,
    rows: usize,
    decompiled: usize,
    revision: u64,
}

/// The filter text of a row: its shown name, its address bare and padded
/// to 16 digits, and its symbol spellings. The padded form lets an address
/// typed as the Address column shows it (`00003290`, 8 or 16 digits) find
/// its row, as `3290` and `0x3290` do.
fn search_key(row: &FunctionRow, shown: &str) -> String {
    let mut key = format!("{shown} {:x} {:016x}", row.address, row.address);
    for name in [
        row.name.as_deref(),
        row.demangled.as_deref(),
        row.local_demangled.as_deref(),
    ]
    .into_iter()
    .flatten()
    {
        key.push(' ');
        key.push_str(name);
    }
    key.to_lowercase()
}

/// Rows matching `filter` in `mode`, in address order.
fn matching(binary: &BinaryState, filter: &str, mode: FilterMode) -> Result<Vec<usize>, String> {
    let keep = |index: usize| {
        let row = &binary.functions[index];
        match mode {
            FilterMode::Substring | FilterMode::Regex => true,
            FilterMode::Named => row.annotated_name.is_some() || row.name.is_some(),
            FilterMode::Renamed => row.annotated_name.is_some(),
            FilterMode::Partial => binary.function_status(row.address) == Some(&Status::Partial),
        }
    };
    let pattern = filter.trim();
    if mode == FilterMode::Regex && !pattern.is_empty() {
        let regex = regex_lite::RegexBuilder::new(pattern)
            .case_insensitive(true)
            .size_limit(1 << 20)
            .nest_limit(64)
            .build()
            .map_err(|error| {
                let reason = error.to_string();
                let reason = reason.lines().last().unwrap_or_default().trim().to_string();
                format!("Invalid regex: {reason}")
            })?;
        return Ok((0..binary.functions.len())
            .filter(|&index| {
                let row = &binary.functions[index];
                regex.is_match(binary.shown_name(index))
                    || row.name.as_deref().is_some_and(|name| regex.is_match(name))
                    || regex.is_match(&format!("{:x}", row.address))
            })
            .collect());
    }
    let mut rows = filter_indices(&binary.search_keys, filter);
    // Rows the engine says the text names (a spelling pseudocode prints).
    if let Some(answer) = binary.name_answers.get(filter.trim()) {
        let before = rows.len();
        rows.extend(answer.addresses.iter().filter_map(|address| {
            binary
                .functions
                .binary_search_by_key(address, |row| row.address)
                .ok()
        }));
        if rows.len() > before {
            rows.sort_unstable();
            rows.dedup();
        }
    }
    rows.retain(|&index| keep(index));
    Ok(rows)
}

/// Order `rows` by `sort`; ties keep address order.
fn sort_rows(binary: &BinaryState, rows: &mut [usize], sort: Sort) {
    use std::cmp::Ordering;
    let f = &binary.functions;
    let status_rank = |index: usize| match binary.function_status(f[index].address) {
        Some(Status::Complete) => 0,
        Some(Status::Partial) => 1,
        Some(Status::Failed) => 2,
        Some(_) => 3,
        None => 4,
    };
    let flags = |index: usize| {
        let row = &f[index];
        (row.is_thunk() as u8) << 2 | (row.is_import() as u8) << 1 | !row.start_is_observed() as u8
    };
    let primary = |a: usize, b: usize| -> Ordering {
        match ListColumn::from_index(sort.column) {
            ListColumn::Address => Ordering::Equal,
            ListColumn::Name => binary
                .shown_name(a)
                .bytes()
                .map(|c| c.to_ascii_lowercase())
                .cmp(binary.shown_name(b).bytes().map(|c| c.to_ascii_lowercase())),
            ListColumn::Size => f[a].size.cmp(&f[b].size),
            ListColumn::Status => status_rank(a).cmp(&status_rank(b)),
            ListColumn::By => binary.name_source(a).cmp(&binary.name_source(b)),
            ListColumn::Flags => flags(b).cmp(&flags(a)),
        }
    };
    rows.sort_by(|&a, &b| {
        let order = primary(a, b);
        let order = if sort.descending {
            order.reverse()
        } else {
            order
        };
        let address = f[a].address.cmp(&f[b].address);
        order.then(
            if sort.column == ListColumn::Address.index() && sort.descending {
                address.reverse()
            } else {
                address
            },
        )
    });
}

/// Case-insensitive substring filter. Every whitespace-separated term must
/// match; `0x` prefixes are ignored so addresses can be pasted.
pub fn filter_indices(keys: &[String], filter: &str) -> Vec<usize> {
    let terms: Vec<String> = filter
        .split_whitespace()
        .map(|t| {
            let t = t.to_lowercase();
            t.strip_prefix("0x").map(str::to_string).unwrap_or(t)
        })
        .filter(|t| !t.is_empty())
        .collect();
    if terms.is_empty() {
        return (0..keys.len()).collect();
    }
    keys.iter()
        .enumerate()
        .filter(|(_, k)| terms.iter().all(|t| k.contains(t.as_str())))
        .map(|(i, _)| i)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_commit_keeps_recent_and_knows_what_restarts() {
        let mut saved = Settings {
            recent: vec!["/bin/ls".into()],
            ..Default::default()
        };
        let mut draft = saved.clone();
        draft.recent.clear();
        assert!(!saved.differs(&draft), "the recent list is not edited");
        draft.follow_agents = true;
        draft.code_size = 16.0;
        assert!(saved.differs(&draft));
        assert!(!saved.needs_restart(&draft));
        draft.jobs = 4;
        assert!(saved.needs_restart(&draft));
        saved.recent.insert(0, "/bin/cp".into());
        saved.commit(&draft);
        assert_eq!(saved.recent, ["/bin/cp", "/bin/ls"]);
        assert_eq!((saved.jobs, saved.code_size), (4, 16.0));
        assert!(saved.follow_agents);
    }

    #[test]
    fn tab_limits_are_settings_with_defaults_and_ranges() {
        let settings = Settings::default();
        assert_eq!(settings.live_tabs(), 16);
        assert_eq!(settings.release_after(), Duration::from_secs(120));
        // Out of range (an edited file) comes back into range.
        let odd = Settings {
            live_tabs: 0,
            release_after_secs: 1_000_000,
            ..Default::default()
        };
        assert_eq!(odd.live_tabs(), 2);
        assert_eq!(odd.release_after(), Duration::from_secs(3600));
        // Saved before the settings existed: the defaults.
        let old: Settings = serde_json::from_str(r#"{"jobs":2}"#).unwrap();
        assert_eq!((old.live_tabs(), old.release_after_secs), (16, 120));
        // Editing them needs no restart.
        let mut draft = settings.clone();
        draft.live_tabs = 4;
        draft.release_after_secs = 30;
        assert!(settings.differs(&draft));
        assert!(!settings.needs_restart(&draft));
    }

    #[test]
    fn debug_settings_validate_profiles_and_gate_the_engine_flag() {
        #[cfg(unix)]
        let (program, target, expected) = (
            "/usr/bin/gdbserver",
            "/abs/prog",
            r#"gdb=["/usr/bin/gdbserver","-","/abs/prog"]"#,
        );
        #[cfg(windows)]
        let (program, target, expected) = (
            r"C:\gdbserver.exe",
            r"C:\abs\prog.exe",
            r#"gdb=["C:\\gdbserver.exe","-","C:\\abs\\prog.exe"]"#,
        );
        let clean = DebugProfile {
            name: "gdb".into(),
            args: vec![program.into(), "-".into(), target.into()],
        };
        assert!(clean.validate().is_ok());
        assert_eq!(clean.as_arg().unwrap(), expected);
        // A relative program or an '=' in the name is refused.
        let relative = DebugProfile {
            name: "gdb".into(),
            args: vec!["gdbserver".into()],
        };
        assert!(relative.validate().is_err());
        let bad_name = DebugProfile {
            name: "a=b".into(),
            args: vec![program.into()],
        };
        assert!(bad_name.validate().is_err());

        let mut settings = Settings::default();
        assert!(settings.debug_server_args().is_none(), "off by default");
        settings.debug_enabled = true;
        settings.debug_profiles = vec![clean];
        settings.debug_socket_dir = "/tmp/socks".into();
        let args = settings.debug_server_args().unwrap();
        assert_eq!(args.profiles, [expected.to_string()]);
        assert_eq!(args.socket_dir, Some(PathBuf::from("/tmp/socks")));

        // Changing the debug switch or a profile restarts open tabs.
        let mut draft = settings.clone();
        draft.debug_profiles.clear();
        assert!(settings.needs_restart(&draft));
        draft = settings.clone();
        draft.debug_enabled = false;
        assert!(settings.needs_restart(&draft));
        draft = settings.clone();
        draft.debug_socket_dir = " /tmp/socks ".into();
        assert!(!settings.needs_restart(&draft), "trims the directory");
    }

    #[test]
    fn a_released_tab_keeps_its_list_until_the_new_listing() {
        let mut state = AppState::default();
        state.begin_open("/bin/ls".into(), 1);
        state.apply(Event::FunctionsPage {
            generation: 1,
            page: page(&[(0x1000, Some("main")), (0x2000, None)]),
        });
        state.filter = "main".into();
        state.sort = Sort {
            column: 1,
            descending: true,
        };
        state.update_function_annotation_by(0x2000, Some("helper".into()), Some("birch".into()));
        state
            .binary
            .as_mut()
            .unwrap()
            .replace_stored_status(HashMap::from([(0x1000, Status::Partial)]));
        let mut kept = state.keep_for_release();
        let binary = kept.binary.as_ref().unwrap();
        // The list, with its names, but nothing that names an open file.
        assert!(binary.kept && !binary.loading);
        assert_eq!(binary.functions.len(), 2);
        assert_eq!(binary.shown_name(1), "helper");
        assert_eq!(binary.name_author(0x2000), Some("birch"));
        assert!(binary.binary_id.is_none() && binary.source_digest.is_none());
        assert_eq!(
            (kept.filter.as_str(), kept.sort),
            (
                "main",
                Sort {
                    column: 1,
                    descending: true
                }
            )
        );
        kept.refresh_filter();
        assert_eq!(kept.filtered, [0]);
        // Shown again: the kept rows stay while the file opens...
        kept.begin_reopen("/bin/ls".into(), 2);
        let binary = kept.binary.as_ref().unwrap();
        assert!(binary.loading && binary.kept);
        assert_eq!(binary.functions.len(), 2);
        assert_eq!(binary.function_status(0x1000), Some(&Status::Partial));
        // ...and the first page of the new listing replaces them.
        kept.apply(Event::FunctionsPage {
            generation: 2,
            page: page(&[(0x1000, Some("main"))]),
        });
        let binary = kept.binary.as_ref().unwrap();
        assert_eq!(binary.function_status(0x1000), None);
        assert!(!binary.kept);
        assert_eq!(binary.functions.len(), 1);
        assert_eq!(binary.name_author(0x2000), None);
        // Another file, or a failed listing, keeps nothing.
        let mut other = state.keep_for_release();
        other.begin_reopen("/bin/cp".into(), 3);
        assert!(other.binary.as_ref().unwrap().functions.is_empty());
        let mut failed = AppState::default();
        failed.begin_open("/bin/ls".into(), 1);
        failed.apply(Event::FunctionsPage {
            generation: 1,
            page: page(&[(0x1000, Some("main"))]),
        });
        let mut failed = failed.keep_for_release();
        failed.begin_reopen("/bin/ls".into(), 4);
        failed.apply(Event::FunctionsFailed {
            generation: 4,
            message: "gone".into(),
        });
        assert!(failed.binary.as_ref().unwrap().functions.is_empty());
    }

    #[test]
    fn code_size_is_kept_in_range() {
        let mut settings = Settings::default();
        assert_eq!(settings.code_size(), crate::theme::tokens::CODE);
        settings.code_size = 40.0;
        assert_eq!(settings.code_size(), crate::theme::tokens::CODE_MAX);
        settings.code_size = f32::NAN;
        assert_eq!(settings.code_size(), crate::theme::tokens::CODE);
        // Saved before the setting existed.
        let old: Settings = serde_json::from_str(r#"{"jobs":2}"#).unwrap();
        assert_eq!((old.jobs, old.code_size()), (2, crate::theme::tokens::CODE));
    }
    use crate::mcp::tools::FunctionPage;

    fn page(rows: &[(u64, Option<&str>)]) -> FunctionPage {
        FunctionPage {
            status: Status::Complete,
            binary_id: Some("id".into()),
            rows: rows
                .iter()
                .map(|(a, n)| FunctionRow {
                    address: *a,
                    name: n.map(str::to_string),
                    ..Default::default()
                })
                .collect(),
            total: Some(3),
            ..Default::default()
        }
    }

    #[test]
    fn pages_accumulate_and_filter() {
        let mut state = AppState::default();
        state.begin_open("x.exe".into(), 1);
        state.apply(Event::FunctionsPage {
            generation: 1,
            page: page(&[(0x1000, Some("CreateFileW")), (0x2000, None)]),
        });
        state.apply(Event::FunctionsPage {
            generation: 1,
            page: page(&[(0x3000, Some("ReadFile"))]),
        });
        // A stale page from an earlier open is ignored.
        state.apply(Event::FunctionsPage {
            generation: 0,
            page: page(&[(0x4000, Some("Stale"))]),
        });
        assert_eq!(state.binary.as_ref().unwrap().functions.len(), 3);
        state.filter = "file".into();
        state.refresh_filter();
        assert_eq!(state.filtered, vec![0, 2]);
        state.filter = "0x2000".into();
        state.refresh_filter();
        assert_eq!(state.filtered, vec![1]);
        state.filter = "sub_ 2000".into();
        state.refresh_filter();
        assert_eq!(state.filtered, vec![1]);
        assert_eq!(
            state.function(0x3000).unwrap().name.as_deref(),
            Some("ReadFile")
        );
    }

    fn row(address: u64, name: Option<&str>) -> FunctionRow {
        FunctionRow::parse(&serde_json::json!({"address": address, "name": name})).unwrap()
    }

    #[test]
    fn debug_names_fill_only_unnamed_functions() {
        use crate::mcp::interop::DebugName;

        let mut state = AppState::default();
        state.begin_open(PathBuf::from("/x/t64.exe"), 1);
        let row = |address, name: Option<&str>| FunctionRow {
            address,
            name: name.map(str::to_owned),
            ..Default::default()
        };
        state.apply(Event::FunctionsPage {
            generation: 1,
            page: FunctionPage {
                binary_id: Some("t".into()),
                rows: vec![row(0x10, None), row(0x20, Some("start")), row(0x40, None)],
                ..Default::default()
            },
        });
        state.name_from_debug_info(DebugName::new(0x10, "scale"));
        state.name_from_debug_info(DebugName::new(0x20, "main"));
        state.name_from_debug_info(DebugName::new(0x30, "absent"));
        state.name_from_debug_info(DebugName::new(0x40, "_Z1fv"));
        let binary = state.binary.as_ref().unwrap();
        assert_eq!(binary.shown_name(0), "scale");
        assert_eq!(binary.shown_name(1), "start");
        assert_eq!(binary.shown_name(2), "f()");
        assert_eq!(binary.functions[2].name.as_deref(), Some("_Z1fv"));
        assert_eq!(binary.name_source(0), NameSource::File);
    }

    #[test]
    fn display_name_precedence_holds() {
        let thunk = FunctionRow {
            import_thunk: true,
            ..row(0x30, Some("puts"))
        };
        let symbol = row(0x40, Some("main"));
        let annotated = FunctionRow {
            annotated_name: Some("parse_args".into()),
            ..row(0x50, Some("main"))
        };
        let blank = FunctionRow {
            annotated_name: Some("  ".into()),
            ..row(0x60, None)
        };
        assert_eq!(annotated.display_name(), "parse_args");
        assert_eq!(symbol.display_name(), "main");
        assert_eq!(thunk.display_name(), "puts");
        assert_eq!(row(0x1000, None).display_name(), "sub_1000");
        assert_eq!(blank.display_name(), "sub_60");
    }

    #[test]
    fn demangling_stops_at_the_output_budget() {
        use std::fmt::Write as _;

        let mut writer = SymbolWriter::default();
        writer.write_str(&"x".repeat(MAX_DEMANGLED - 1)).unwrap();
        assert!(writer.write_str("π").is_err());
        assert_eq!(writer.0.len(), MAX_DEMANGLED - 1);
        writer.write_str("x").unwrap();
        assert_eq!(writer.0.len(), MAX_DEMANGLED);

        // S_ repeats the first argument's type. Check that a smaller
        // expansion succeeds before exercising the size limit.
        let parameter = "X".repeat(256);
        let short = format!("_Z1f256{parameter}S_");
        assert_eq!(
            demangle(&short).unwrap(),
            format!("f({parameter}, {parameter})")
        );
        let long = short + &"S_".repeat(20);
        assert!(long.len() < MAX_MANGLED);
        assert!(demangle(&long).is_none());
        assert_eq!(row(1, Some(&long)).display_name(), long);

        // A Rust v0 function with a large binder count uses the same sink.
        assert!(demangle("_RMC0FGZZ_Eu").is_none());
    }

    #[test]
    fn worker_caches_demangling_before_display_and_reindex() {
        let mut symbol = std::thread::spawn(|| row(1, Some("__Z1fv@plt")))
            .join()
            .unwrap();
        assert_eq!(symbol.local_demangled.as_deref(), Some("f()"));
        assert_eq!(symbol.display_name_for(true), "f()@plt");
        symbol.annotated_name = Some("renamed".into());
        let mut binary = BinaryState::default();
        binary.push_row(symbol);
        assert_eq!(binary.shown_name(0), "renamed");
        binary.functions[0].annotated_name = None;
        binary.reindex(0);
        assert_eq!(binary.shown_name(0), "f()@plt");
        assert!(binary.search_keys[0].contains("f()@plt"));
        // A cached miss must not trigger a fresh parse on the UI thread.
        binary.functions[0].local_demangled = None;
        binary.reindex(0);
        assert_eq!(binary.shown_name(0), "_Z1fv@plt");
        assert_eq!(binary.functions[0].display_name_for(true), "_Z1fv@plt");
    }

    #[test]
    fn symbols_are_demangled_with_their_suffix() {
        assert_eq!(
            row(1, Some("_Z9use_shapePK5Shape")).display_name(),
            "use_shape(Shape const*)"
        );
        assert_eq!(
            row(1, Some("_Z9use_shapePK5Shape@plt")).display_name(),
            "use_shape(Shape const*)@plt"
        );
        assert_eq!(
            row(1, Some("_ZNK6Circle4areaEv")).display_name(),
            "Circle::area() const"
        );
        assert_eq!(
            row(1, Some("puts@GLIBC_2.2.5")).display_name(),
            "puts@GLIBC_2.2.5"
        );
        assert_eq!(
            row(1, Some("_ZN4core3fmt5write17h0123456789abcdefE")).display_name(),
            "core::fmt::write"
        );
        assert_eq!(
            row(1, Some("_RNvCs1234_7mycrate3foo")).display_name(),
            "mycrate::foo"
        );
        // Not mangled, or not parsable: the name as it is.
        assert_eq!(row(1, Some("_init")).display_name(), "_init");
        assert_eq!(row(1, Some("_Zbogus")).display_name(), "_Zbogus");
        // The engine's demangling stands in where ours has none (Swift).
        let swift = FunctionRow {
            demangled: Some("Foo.bar()".into()),
            ..row(1, Some("$s3Foo3baryyF"))
        };
        assert_eq!(swift.display_name(), "Foo.bar()");
        // A hostile symbol never panics.
        let deep = format!("_Z{}", "PA".repeat(3000));
        let _ = row(1, Some(&deep)).display_name();
    }

    #[test]
    fn mach_o_symbols_lose_one_underscore_consistently() {
        let starts = |name: &str| FunctionRow {
            evidence: vec!["symbol".into(), "macho_function_starts".into()],
            ..row(1, Some(name))
        };
        let stub = |name: &str| FunctionRow {
            import_thunk: true,
            library: Some("/usr/lib/libSystem.B.dylib".into()),
            evidence: vec!["direct_call".into(), "import_thunk".into()],
            ..row(1, Some(name))
        };
        assert_eq!(stub("_strcoll").display_name(), "strcoll");
        assert_eq!(starts("_main").display_name(), "main");
        assert_eq!(starts("___error").display_name(), "__error");
        let terse = row(1, Some("__RNvCs1234_7mycrate3foo"));
        assert_eq!(terse.display_name(), "__RNvCs1234_7mycrate3foo");
        assert_eq!(terse.display_name_for(true), "mycrate::foo");
        assert_eq!(
            starts("__Z9use_shapePK5Shape").display_name(),
            "use_shape(Shape const*)"
        );
        // Even with no Mach-O evidence, the __Z prefix says Mach-O.
        assert_eq!(
            row(1, Some("__ZNK3Dog5speakEv")).display_name(),
            "Dog::speak() const"
        );
        // ELF and PE names keep their underscores.
        assert_eq!(row(1, Some("_start")).display_name(), "_start");
        let pe = FunctionRow {
            import_thunk: true,
            library: Some("KERNEL32.dll".into()),
            ..row(1, Some("_lstrlenA"))
        };
        assert_eq!(pe.display_name(), "_lstrlenA");
    }

    #[test]
    fn raw_names_stay_in_the_filter_keys() {
        let mut state = AppState::default();
        state.begin_open("x".into(), 1);
        state.apply(Event::FunctionsPage {
            generation: 1,
            page: FunctionPage {
                rows: vec![
                    row(0x1000, Some("_Z9use_shapePK5Shape")),
                    row(0x2000, Some("main")),
                ],
                ..page(&[])
            },
        });
        for filter in ["_Z9use", "use_shape(shape", "0x1000"] {
            state.filter = filter.into();
            state.refresh_filter();
            assert_eq!(state.filtered, vec![0], "{filter}");
        }
    }

    #[test]
    fn an_address_typed_as_the_column_shows_it_finds_its_row() {
        let mut state = AppState::default();
        state.begin_open("x".into(), 1);
        state.apply(Event::FunctionsPage {
            generation: 1,
            page: FunctionPage {
                rows: vec![
                    row(0x3290, Some("run_all")),
                    row(0x13290, Some("other")),
                    row(0x1_4000_3290, None),
                ],
                ..page(&[])
            },
        });
        // The 8- and 16-digit column spellings, with or without 0x, find
        // the same row as the bare hex; leading zeros keep 0x13290 out.
        for filter in [
            "00003290",
            "0x00003290",
            "0X00003290",
            "0000000000003290",
            "3290",
            "0x3290",
        ] {
            state.filter = filter.into();
            state.refresh_filter();
            let expected = if filter.contains("00003290") {
                vec![0]
            } else {
                vec![0, 1, 2]
            };
            assert_eq!(state.filtered, expected, "{filter}");
        }
        state.filter = "0000000140003290".into();
        state.refresh_filter();
        assert_eq!(state.filtered, vec![2]);
        state.filter = "00013290".into();
        state.refresh_filter();
        assert_eq!(state.filtered, vec![1]);
        // A name term is unchanged.
        state.filter = "run_all 00003290".into();
        state.refresh_filter();
        assert_eq!(state.filtered, vec![0]);
    }

    fn mixed() -> AppState {
        let mut state = AppState::default();
        state.begin_open("x".into(), 1);
        state.apply(Event::FunctionsPage {
            generation: 1,
            page: FunctionPage {
                rows: vec![
                    row(0x1000, Some("parse_args")),
                    row(0x2000, None),
                    row(0x3000, Some("print_long")),
                    row(0x4000, Some("_Z9use_shapePK5Shape")),
                ],
                ..page(&[])
            },
        });
        state
    }

    #[test]
    fn regex_filter_matches_names_and_addresses() {
        let mut state = mixed();
        state.filter_mode = FilterMode::Regex;
        state.filter = "^p(arse|rint)_".into();
        state.refresh_filter();
        assert_eq!(state.filtered, vec![0, 2]);
        // Shown and raw names both match; case is ignored.
        state.filter = r"USE_SHAPE\(".into();
        state.refresh_filter();
        assert_eq!(state.filtered, vec![3]);
        state.filter = "^_Z9".into();
        state.refresh_filter();
        assert_eq!(state.filtered, vec![3]);
        state.filter = "^2000$".into();
        state.refresh_filter();
        assert_eq!(state.filtered, vec![1]);
        state.filter = "(unclosed".into();
        state.refresh_filter();
        assert!(state.filtered.is_empty());
        assert!(state.filter_error().unwrap().starts_with("Invalid regex"));
        state.filter.clear();
        state.refresh_filter();
        assert_eq!(state.filtered.len(), 4);
        assert!(state.filter_error().is_none());
    }

    #[test]
    fn named_renamed_and_partial_filters_pick_their_rows() {
        let mut state = mixed();
        state.filter_mode = FilterMode::Named;
        state.refresh_filter();
        assert_eq!(state.filtered, vec![0, 2, 3]);
        state.filter_mode = FilterMode::Renamed;
        state.refresh_filter();
        assert!(state.filtered.is_empty());
        state.update_function_annotation_by(0x2000, Some("usage".into()), Some("agent-7".into()));
        state.refresh_filter();
        assert_eq!(state.filtered, vec![1]);
        let binary = state.binary.as_ref().unwrap();
        assert_eq!(binary.shown_name(1), "usage");
        assert_eq!(binary.name_source(1), NameSource::Agent);
        // Words narrow a mode further.
        state.filter = "zzz".into();
        state.refresh_filter();
        assert!(state.filtered.is_empty());
        state.filter.clear();
        // The author is kept while the name stays, forgotten when it changes.
        state.update_function_annotation(0x2000, Some("usage".into()));
        assert_eq!(
            state.binary.as_ref().unwrap().name_author(0x2000),
            Some("agent-7")
        );
        state.update_function_annotation(0x2000, Some("help".into()));
        let binary = state.binary.as_ref().unwrap();
        assert_eq!(binary.name_author(0x2000), None);
        assert_eq!(binary.name_source(1), NameSource::Store);
        // Partial: decompiled with partial pseudocode.
        state.filter_mode = FilterMode::Partial;
        state.begin_select(0x3000, 9);
        state.apply(Event::Decompiled {
            selection: 9,
            address: 0x3000,
            result: Box::new(Decompilation {
                coverage_status: Status::Partial,
                ..Default::default()
            }),
            elapsed: Default::default(),
        });
        state.refresh_filter();
        assert_eq!(state.filtered, vec![2]);
        state.clear_filter();
        state.refresh_filter();
        assert_eq!(state.filtered.len(), 4);
    }

    #[test]
    fn sorting_by_name_and_back_by_address() {
        let mut state = mixed();
        state.set_sort(Sort {
            column: ListColumn::Name.index(),
            descending: false,
        });
        state.refresh_filter();
        // parse_args, print_long, sub_2000, use_shape(...)
        assert_eq!(state.filtered, vec![0, 2, 1, 3]);
        state.set_sort(Sort {
            column: ListColumn::Address.index(),
            descending: true,
        });
        state.refresh_filter();
        assert_eq!(state.filtered, vec![3, 2, 1, 0]);
    }

    #[test]
    fn address_column_is_as_wide_as_the_widest_address() {
        let mut state = AppState::default();
        state.begin_open("x".into(), 1);
        assert_eq!(state.binary.as_ref().unwrap().address_digits(), 8);
        state.apply(Event::FunctionsPage {
            generation: 1,
            page: page(&[(0x1_0000_0588, None)]),
        });
        assert_eq!(state.binary.as_ref().unwrap().address_digits(), 9);
    }

    #[test]
    fn filter_large_list_is_fast() {
        let keys: Vec<String> = (0..50_000u64).map(|i| format!("sub_{i:x} {i:x}")).collect();
        let started = std::time::Instant::now();
        let hits = filter_indices(&keys, "abc");
        assert!(!hits.is_empty());
        assert!(started.elapsed() < std::time::Duration::from_millis(500));
    }

    #[test]
    fn renamed_names_replace_the_shown_text_and_keep_the_selection() {
        let reply = |signature: serde_json::Value, call: serde_json::Value| {
            serde_json::json!({
                "status": "complete",
                "decompilation": { "artifact_id": "d1" },
                "lines": [
                    signature,
                    { "text": "  return 1;", "source": { "address": "0x1004", "size": 4 } },
                    call,
                ],
            })
        };
        let first = Decompilation::parse(&reply(
            serde_json::json!({ "text": "int sub_1000(void)" }),
            serde_json::json!({ "text": "  sub_2000();" }),
        ));
        let mut state = AppState::default();
        state.begin_open("x".into(), 1);
        state.begin_select(0x1000, 7);
        state.apply(Event::Decompiled {
            selection: 7,
            address: 0x1000,
            result: Box::new(first),
            elapsed: Default::default(),
        });
        state.view.as_mut().unwrap().select_line(1);
        let renamed = || {
            Box::new(Decompilation::parse(&reply(
                serde_json::json!({ "text": "int sub_1000(void)", "annotated_text": "int parse_args(void)" }),
                serde_json::json!({ "text": "  sub_2000();", "annotated_text": "  usage();" }),
            )))
        };
        // A refresh for a function no longer open is dropped.
        state.apply(Event::DecompileRefreshed {
            selection: 6,
            result: Ok(renamed()),
        });
        assert_eq!(
            state.view.as_ref().unwrap().lines()[0].shown(),
            "int sub_1000(void)"
        );
        state.apply(Event::DecompileRefreshed {
            selection: 7,
            result: Ok(renamed()),
        });
        let view = state.view.as_ref().unwrap();
        let lines = view.lines();
        assert_eq!(lines[0].shown(), "int parse_args(void)");
        // Offsets and citations still index the stored text.
        assert_eq!(lines[0].text, "int sub_1000(void)");
        assert_eq!(lines[2].shown(), "  usage();");
        assert_eq!(lines[1].shown(), "  return 1;");
        assert_eq!(lines[1].source.as_ref().map(|s| s.address), Some(0x1004));
        assert_eq!(view.selected_line, Some(1));
        // An older engine has no annotated_text: the stored line shows.
        assert_eq!(
            PseudoLine::parse(&serde_json::json!({ "text": "x" })).shown(),
            "x"
        );
    }

    #[test]
    fn line_and_instruction_selection_link() {
        let mut view = FunctionView::default();
        let span = |a: u64, s: u64| SourceSpan {
            address: a,
            size: s,
            bytes: String::new(),
        };
        view.decompilation = Some(Decompilation {
            lines: vec![
                PseudoLine {
                    text: "int f() {".into(),
                    ..Default::default()
                },
                PseudoLine {
                    text: "return g();".into(),
                    source: Some(span(0x10, 3)),
                    call_sites: vec![span(0x20, 5)],
                    ..Default::default()
                },
            ],
            ..Default::default()
        });
        view.select_line(1);
        // The call site is what the line shows; scroll there.
        assert_eq!(view.scroll_disasm_to, Some(0x20));
        assert!(view.highlighted_lines().is_empty());
        assert!(view.is_cited(0x12));
        assert!(view.is_cited(0x20));
        assert!(!view.is_cited(0x13));
        view.selected_line = None;
        view.select_instruction(0x22);
        assert_eq!(view.selected_line, Some(1));
        assert_eq!(view.scroll_pseudo_to, Some(1));
        assert_eq!(view.highlighted_lines(), vec![1]);
    }

    #[test]
    fn missing_citation_uses_exact_evidence_without_inserting_a_graph_row() {
        let (mut state, instruction) = citation_state();
        let view = state.view.as_mut().unwrap();
        view.instructions.push(Instruction {
            address: 0x20,
            size: 4,
            ..Default::default()
        });
        let request = view.begin_citation_read(1, 1).unwrap();
        assert_eq!(request.address, 0x22);
        assert!(view.citation_waiting());
        assert!(view.begin_citation_read(1, 2).is_none());
        state.apply(Event::ExactInstruction {
            request,
            reply: ExactInstructionReply::Decoded {
                instruction: instruction.clone(),
                partial: false,
            },
        });
        let view = state.view.as_mut().unwrap();
        assert!(!view.citation_waiting());
        assert_eq!(view.exact_instruction(0x22), Some(&instruction));
        assert_eq!(view.instructions.len(), 1);
        assert!(view.loaded_instruction(0x22).is_none());
        view.instructions.push(instruction);
        view.select_line(1);
        assert!(view.begin_citation_read(1, 3).is_none());
    }

    #[test]
    fn exact_evidence_ignores_old_file_function_and_line_requests() {
        let (mut state, instruction) = citation_state();
        let view = state.view.as_mut().unwrap();
        let old = view.begin_citation_read(1, 1).unwrap();
        view.select_line(1);
        let current = view.begin_citation_read(1, 2).unwrap();
        assert_eq!(old.address, current.address);
        for request in [
            old,
            ExactInstructionRequest {
                generation: 0,
                ..current
            },
            ExactInstructionRequest {
                selection: 0,
                ..current
            },
            ExactInstructionRequest {
                address: 0x20,
                ..current
            },
        ] {
            state.apply(Event::ExactInstruction {
                request,
                reply: ExactInstructionReply::Decoded {
                    instruction: instruction.clone(),
                    partial: false,
                },
            });
            let view = state.view.as_ref().unwrap();
            assert!(view.citation_waiting());
            assert!(view.exact_instruction(0x22).is_none());
        }
        state.apply(Event::ExactInstruction {
            request: current,
            reply: ExactInstructionReply::Missing(String::new()),
        });
        let view = state.view.as_mut().unwrap();
        assert!(!view.citation_waiting());
        assert!(matches!(
            view.citation_reply(),
            Some(ExactInstructionReply::Missing(_))
        ));
        assert!(view.exact_instruction(0x22).is_none());
        view.select_instruction(0x20);
        assert_eq!(view.citation_address(), None);
    }

    fn citation_state() -> (AppState, Instruction) {
        let instruction = Instruction {
            address: 0x22,
            size: 1,
            bytes: "90".into(),
            text: "nop".into(),
            ..Default::default()
        };
        let line = PseudoLine {
            source: Some(SourceSpan {
                address: 0x22,
                size: 1,
                bytes: instruction.bytes.clone(),
            }),
            ..Default::default()
        };
        let mut state = AppState::default();
        state.begin_open(PathBuf::from("test.exe"), 1);
        state.begin_select(0x20, 1);
        let view = state.view.as_mut().unwrap();
        view.decompilation = Some(Decompilation {
            lines: vec![line.clone(), line],
            ..Default::default()
        });
        view.select_line(0);
        (state, instruction)
    }
}
