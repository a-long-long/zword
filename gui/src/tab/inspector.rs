// theme-lint: 0
//! The right inspector: its state, its views, and the references,
//! strings and document reads behind them.

use super::annotate::ListingContext;
use super::hex::HexRead;
use super::panes::{Pane, Viewport, paint_focus_rule};
use super::*;
use crate::item_menu::{ItemAction, ItemTarget};
use crate::mcp::xrefs::XrefTarget;
use crate::theme::{tokens, widgets};
use crate::views::calls::CallTrees;
use crate::views::changes::ChangesFeed;
use crate::views::classes::ClassBrowser;
use crate::views::debug::DebugViewState;
use crate::views::diff::{DiffAction, DiffPane, DiffPeer};
use crate::views::globals::{GlobalsContext, GlobalsView};
use crate::views::inspection::{
    ListContext, ListKey, ListState, RefMode, StringTable, StringsInput,
};
use crate::views::types::TypesView;
use crate::views::xrefs::Xrefs;

// The inspector's state is [`Details`] (the `details` field of [`Tab`]).

fn semantic_panel(panel: DetailPanel) -> Option<(usize, SemanticKind)> {
    match panel {
        DetailPanel::Ir => Some((0, SemanticKind::Ir)),
        DetailPanel::Ssa => Some((1, SemanticKind::Ssa)),
        DetailPanel::Hir => Some((2, SemanticKind::Hir)),
        _ => None,
    }
}

pub(super) struct Details {
    pub(super) panel: DetailPanel,
    pub(super) direction: ReferenceDirection,
    /// The References view shows Xrefs (else Callers or Callees, by
    /// `direction`).
    pub(super) xrefs_mode: bool,
    /// The References view shows the call tree (it wins over
    /// `xrefs_mode`).
    pub(super) calls_mode: bool,
    /// The References view shows data flow (the table is the tab's
    /// `nav.flow`).
    pub(super) flow_mode: bool,
    pub(super) callers: Paged<ReferenceRow>,
    pub(super) callees: Paged<ReferenceRow>,
    /// The Callers or Callees row the keys move.
    pub(super) ref_list: ListState,
    /// Cross-references to the open function, or to what X was pressed on.
    pub(super) xrefs: Xrefs,
    /// The call trees of the open function (or of the root kept while
    /// their rows are followed).
    pub(super) calls: CallTrees,
    pub(super) strings: Paged<StringRow>,
    /// The Strings table: its pages, sort, filter timing and users.
    pub(super) string_table: StringTable,
    pub(super) string_input: String,
    pub(super) string_query: String,
    pub(super) string_request: u64,
    pub(super) focus_strings: bool,
    pub(super) hex_override: Option<ByteRange>,
    pub(super) hex: Option<HexRead>,
    pub(super) annotation: AnnotationEditor,
    pub(super) graph: Document<GraphDocument>,
    pub(super) graph_viewport: graph::GraphViewport,
    pub(super) semantic: [Document<SemanticDocument>; 3],
    /// The Changes view (agents' and users' annotation changes).
    pub(super) changes: ChangesFeed,
    /// Who saved the function list's names ([`super::changes`]).
    pub(super) authors: super::changes::AuthorSync,
    /// A revert's notice, flashed when the inspector next draws.
    pub(super) feed_flash: Option<String>,
    /// The Classes view: C++ RTTI and vtables, Objective-C and Swift.
    pub(super) classes: ClassBrowser,
    /// The Globals view: the open function's globals and data symbols.
    pub(super) globals: GlobalsView,
    /// The Diff view: this build compared with another tab's.
    pub(super) diff: DiffPane,
    /// The Types view: stored structs, signatures and variable types.
    pub(super) types: TypesView,
    /// The Debug view's inputs (the session itself is in `AppState::debug`).
    pub(super) debug: DebugViewState,
}

impl Details {
    pub(super) fn new(options: &LaunchOptions) -> Self {
        let query = options.string_query.clone().unwrap_or_default();
        Self {
            panel: options.panel,
            direction: if options.show_callees {
                ReferenceDirection::Callees
            } else {
                ReferenceDirection::Callers
            },
            xrefs_mode: false,
            calls_mode: false,
            flow_mode: false,
            callers: Paged::default(),
            callees: Paged::default(),
            ref_list: ListState::default(),
            xrefs: Xrefs::default(),
            calls: CallTrees::default(),
            strings: Paged::default(),
            string_table: StringTable::default(),
            string_input: query.clone(),
            string_query: query,
            string_request: 0,
            focus_strings: false,
            hex_override: None,
            hex: None,
            annotation: AnnotationEditor::default(),
            graph: Document::Idle,
            graph_viewport: graph::GraphViewport::default(),
            semantic: Default::default(),
            changes: ChangesFeed::default(),
            authors: Default::default(),
            feed_flash: None,
            classes: ClassBrowser::default(),
            globals: GlobalsView::default(),
            diff: DiffPane::default(),
            types: TypesView::default(),
            debug: DebugViewState::default(),
        }
    }

    pub(super) fn refs(&self) -> &Paged<ReferenceRow> {
        match self.direction {
            ReferenceDirection::Callers => &self.callers,
            ReferenceDirection::Callees => &self.callees,
        }
    }

    pub(super) fn refs_mut(&mut self, direction: ReferenceDirection) -> &mut Paged<ReferenceRow> {
        match direction {
            ReferenceDirection::Callers => &mut self.callers,
            ReferenceDirection::Callees => &mut self.callees,
        }
    }

    /// The References view's sub tab.
    pub(super) fn ref_mode(&self) -> RefMode {
        if self.calls_mode {
            return RefMode::Calls;
        }
        if self.flow_mode {
            return RefMode::Flow;
        }
        match (self.xrefs_mode, self.direction) {
            (true, _) => RefMode::Xrefs,
            (false, ReferenceDirection::Callers) => RefMode::Callers,
            (false, ReferenceDirection::Callees) => RefMode::Callees,
        }
    }

    pub(super) fn set_ref_mode(&mut self, mode: RefMode) {
        self.xrefs_mode = mode == RefMode::Xrefs;
        self.calls_mode = mode == RefMode::Calls;
        self.flow_mode = mode == RefMode::Flow;
        if let Some(direction) = mode.direction() {
            if direction != self.direction {
                self.ref_list = ListState::default();
            }
            self.direction = direction;
        }
    }

    /// A new function: its callers and callees, documents and Hex read go.
    /// Cross-references stay (their target may be a global or a string),
    /// and so do the call trees (they follow the open function themselves,
    /// unless a row was followed).
    pub(super) fn reset_selection(&mut self) {
        self.callers = Paged::default();
        self.callees = Paged::default();
        self.ref_list = ListState::default();
        self.hex = None;
        self.annotation.selection_changed();
        self.graph = Document::Idle;
        self.graph_viewport = graph::GraphViewport::default();
        self.semantic = Default::default();
    }
}

impl Tab {
    pub(super) fn load_references(&mut self, offset: usize) {
        let (Some(binary_id), Some(view)) = (self.binary_id().map(str::to_owned), &self.state.view)
        else {
            return;
        };
        let direction = self.details.direction;
        if self.details.refs_mut(direction).start(offset) {
            self.worker
                .load_references(binary_id, view.address, view.selection, direction, offset);
        }
    }

    pub(super) fn ensure_detail_requested(&mut self) {
        self.poll_changes();
        // A function browsed to asks for nothing until its decompile does.
        if self.browsing_pending() {
            return;
        }
        if self
            .state
            .view
            .as_ref()
            .is_some_and(FunctionView::citation_needs_read)
            && let Some(binary) = &self.state.binary
            && let Some(binary_id) = binary.binary_id.clone()
        {
            let generation = binary.generation;
            let request = self.next_data_request();
            if let Some(read) = self
                .state
                .view
                .as_mut()
                .and_then(|view| view.begin_citation_read(generation, request))
            {
                self.worker.load_exact_instruction(binary_id, read);
            }
        }
        self.probe_hir();
        match self.details.panel {
            DetailPanel::References
                if !self.details.xrefs_mode
                    && !self.details.calls_mode
                    && !self.details.flow_mode
                    && self.details.refs().unrequested() =>
            {
                self.load_references(0)
            }
            DetailPanel::Hex => {
                if let Some(range) = self.active_bytes()
                    && self
                        .details
                        .hex
                        .as_ref()
                        .is_none_or(|old| old.range != range)
                {
                    self.load_hex(range);
                }
            }
            DetailPanel::Graph | DetailPanel::Ir | DetailPanel::Ssa | DetailPanel::Hir => {
                self.load_inspector_document();
            }
            _ => {}
        }
    }

    pub(super) fn load_inspector_document(&mut self) {
        let Some(binary_id) = self.binary_id().map(str::to_owned) else {
            return;
        };
        let Some(view) = self.state.view.as_ref() else {
            return;
        };
        let Some(decompilation) = view.decompilation.as_ref() else {
            return;
        };
        if self.details.panel == DetailPanel::Graph {
            if matches!(self.details.graph, Document::Idle)
                && let Some(id) = &decompilation.graph_artifact_id
            {
                self.details.graph = Document::Loading;
                self.worker
                    .load_graph(binary_id, view.address, id.clone(), view.selection);
            }
        } else if let Some((index, kind)) = semantic_panel(self.details.panel)
            && matches!(self.details.semantic[index], Document::Idle)
            && let Some(id) = &decompilation.artifact_id
        {
            self.details.semantic[index] = Document::Loading;
            self.worker
                .load_semantic(binary_id, view.address, id.clone(), view.selection, kind);
        }
    }

    pub(super) fn first_detail_reply_ready(&self) -> bool {
        if self
            .state
            .view
            .as_ref()
            .is_some_and(FunctionView::citation_waiting)
        {
            return false;
        }
        if self.options.show_annotations && self.state.view.is_some() {
            return !self.details.annotation.loading
                && (self.details.annotation.current.is_some()
                    || self.details.annotation.error.is_some());
        }
        match self.details.panel {
            DetailPanel::Disassembly => true,
            DetailPanel::References if self.details.calls_mode => {
                self.state.view.is_none() || self.details.calls.first_reply_ready()
            }
            DetailPanel::References if self.details.flow_mode => {
                self.nav.flow.table.first_reply_ready()
            }
            DetailPanel::References if self.details.xrefs_mode => {
                self.details.xrefs.first_reply_ready()
                    || (self.details.xrefs.implicit() && self.state.view.is_none())
            }
            DetailPanel::References => {
                self.state.view.is_none() || self.details.refs().first_reply_ready()
            }
            DetailPanel::Strings => {
                self.binary_id().is_none() || self.details.strings.first_reply_ready()
            }
            DetailPanel::Changes => {
                self.binary_id().is_none() || self.details.changes.read().is_some()
            }
            DetailPanel::Classes => {
                self.binary_id().is_none() || self.details.classes.first_reply_ready()
            }
            DetailPanel::Globals => {
                self.binary_id().is_none()
                    || self
                        .details
                        .globals
                        .first_reply_ready(self.open_function_graph())
            }
            DetailPanel::Diff => {
                self.binary_id().is_none() || self.details.diff.first_reply_ready()
            }
            DetailPanel::Types => {
                self.binary_id().is_none() || self.details.types.first_reply_ready()
            }
            DetailPanel::Hex => self.active_bytes().is_none_or(|range| {
                self.details
                    .hex
                    .as_ref()
                    .is_some_and(|hex| hex.range == range && hex.result.is_some())
            }),
            DetailPanel::Graph => !matches!(self.details.graph, Document::Loading),
            DetailPanel::Debug => true,
            panel => semantic_panel(panel).is_none_or(|(index, _)| {
                !matches!(self.details.semantic[index], Document::Loading)
            }),
        }
    }

    pub(super) fn inspect_action(&mut self, action: inspection::Action) {
        use inspection::Action;
        match action {
            Action::GoTo { address, function } => self.jump_to(address, function),
            Action::SelectGraphInstruction(address) => self.navigate(Location {
                instruction: Some(InstructionTarget::Address(address)),
                bytes: None,
                ..self.current_location()
            }),
            Action::ShowBytes(range) => self.show_bytes(range),
            Action::ReferenceMode(mode) => self.details.set_ref_mode(mode),
            Action::SearchStrings => {
                // The Strings view asks again with the filter as typed.
                self.details.string_query = self.details.string_input.clone();
                self.details.strings = Paged::default();
            }
            Action::Page(offset) => {
                if self.details.panel == DetailPanel::References {
                    self.load_references(offset);
                }
            }
            Action::Xrefs(target, label) => self.xrefs_to(target, label),
            // Item entries are carried out in `inspector`, which has the
            // context; one arriving here only selects.
            Action::Item(..) => {}
            Action::RetryHex => {
                if let Some(range) = self.active_bytes() {
                    self.load_hex(range);
                }
            }
        }
    }

    pub(super) fn inspector(&mut self, ui: &mut Ui) -> Option<inspection::Action> {
        self.take_click_focus(ui, Pane::Inspector);
        if let Some(notice) = self.details.feed_flash.take() {
            widgets::flash(ui.ctx(), notice);
        }
        let top = ui.cursor().top();
        let hidden: &[DetailPanel] = if self.hir_absent() {
            &[DetailPanel::Hir]
        } else {
            &[]
        };
        inspection::panel_tabs_with(ui, &mut self.details.panel, hidden);
        if self.panes.focus == Pane::Inspector {
            // The view tabs' rule, in focus.
            paint_focus_rule(ui, top + tokens::VIEW_TAB_H - tokens::HAIRLINE / 2.0);
        }
        self.panes.disasm = None;
        // Enter and X the menus took for the list on show (dropped when
        // another view is on show).
        let queued = std::mem::take(&mut self.input.list_keys);
        let action = match self.details.panel {
            DetailPanel::Disassembly => {
                self.disassembly_pane(ui);
                None
            }
            DetailPanel::References => self.references_pane(ui, &queued),
            DetailPanel::Strings => self.strings_pane(ui, &queued),
            DetailPanel::Hex => self.hex_panel(ui),
            DetailPanel::Graph => {
                let document = &mut self.details.graph;
                let selected = self
                    .state
                    .view
                    .as_ref()
                    .and_then(|view| view.selected_instruction);
                Self::show_document(
                    ui,
                    document,
                    self.state.view.as_ref(),
                    "graph",
                    |ui, graph| graph::show(ui, graph, &mut self.details.graph_viewport, selected),
                )
                .flatten()
                .map(inspection::Action::SelectGraphInstruction)
            }
            DetailPanel::Overview => {
                let binary = self
                    .state
                    .binary
                    .as_ref()
                    .and_then(|binary| Some((binary.generation, binary.binary_id.as_deref()?)));
                self.overview.show(ui, &self.worker, binary)
            }
            DetailPanel::Search => {
                let binary = self
                    .state
                    .binary
                    .as_ref()
                    .and_then(|binary| Some((binary.generation, binary.binary_id.as_deref()?)));
                let action = self.search.show(ui, &self.worker, binary);
                if let Some((item, target)) = self.search.take_item_action() {
                    self.item_action(ui.ctx(), item, target);
                }
                action
            }
            DetailPanel::Bookmarks => {
                let binary = self
                    .state
                    .binary
                    .as_ref()
                    .and_then(|binary| Some((binary.generation, binary.binary_id.as_deref()?)));
                let here = self.bookmark_target();
                self.bookmarks.show(ui, &self.worker, binary, here)
            }
            DetailPanel::Changes => self.changes_pane(ui, &queued),
            DetailPanel::Classes => self.classes_pane(ui, &queued),
            DetailPanel::Globals => self.globals_pane(ui, &queued),
            DetailPanel::Diff => self.diff_pane(ui, &queued),
            DetailPanel::Types => self.types_pane(ui, &queued),
            DetailPanel::Debug => {
                self.debug_pane(ui);
                None
            }
            panel => {
                let (index, kind) = semantic_panel(panel)?;
                let selected = self
                    .state
                    .view
                    .as_ref()
                    .and_then(|view| view.selected_instruction);
                // A click on a listing row selects its instruction.
                Self::show_document(
                    ui,
                    &mut self.details.semantic[index],
                    self.state.view.as_ref(),
                    kind.label(),
                    |ui, document| semantic::show_with(ui, document, selected),
                )
                .flatten()
                .map(inspection::Action::SelectGraphInstruction)
            }
        };
        // Item menu entries the lists hand on: carried out here, with the
        // context the copies need.
        match action {
            Some(inspection::Action::Item(item, target)) => {
                self.item_action(ui.ctx(), item, target);
                None
            }
            other => other,
        }
    }

    /// The References view: Callers, Callees, Xrefs or Calls.
    fn references_pane(&mut self, ui: &mut Ui, queued: &[ListKey]) -> Option<inspection::Action> {
        let mode = self.details.ref_mode();
        let mut action = inspection::reference_modes(ui, mode);
        let addr_width = self.list_digits();
        let focused = self.panes.focus == Pane::Inspector;
        let function = self.state.view.as_ref().map(|view| view.address);
        // Built from the fields, so the lists can be borrowed beside it.
        let context = ListingContext::of(self.state.binary.as_ref(), &self.annotate, function);
        let names = |address| context.name(address);
        let cx = ListContext {
            names: &names,
            addr_width,
            focused,
            queued,
        };
        let binary = self
            .state
            .binary
            .as_ref()
            .and_then(|binary| Some((binary.generation, binary.binary_id.as_deref()?)));
        let shown = match (mode, mode.direction()) {
            (RefMode::Calls, _) => self
                .details
                .calls
                .show(ui, &self.worker, binary, function, &cx),
            (RefMode::Flow, _) => self.nav.flow.table.show(ui, &self.worker, binary, &cx),
            (_, Some(direction)) => {
                let page = match direction {
                    ReferenceDirection::Callers => &self.details.callers,
                    ReferenceDirection::Callees => &self.details.callees,
                };
                inspection::references_with(
                    ui,
                    page,
                    direction,
                    function,
                    &mut self.details.ref_list,
                    &cx,
                )
            }
            (_, None) => self
                .details
                .xrefs
                .show(ui, &self.worker, binary, function, &cx),
        };
        action = action.or(shown);
        action
    }

    /// The Strings view.
    fn strings_pane(&mut self, ui: &mut Ui, queued: &[ListKey]) -> Option<inspection::Action> {
        let focus_search = std::mem::take(&mut self.details.focus_strings);
        if self.state.view.is_none()
            && self.binary_id().is_some()
            && ui.add(style::small_action("Details")).clicked()
        {
            self.show_details = !self.show_details;
        }
        let addr_width = self.list_digits();
        let focused = self.panes.focus == Pane::Inspector;
        let binary = self
            .state
            .binary
            .as_ref()
            .and_then(|binary| Some((binary.generation, binary.binary_id.clone()?)));
        let context = ListingContext::of(self.state.binary.as_ref(), &self.annotate, None);
        let names = |address| context.name(address);
        let cx = ListContext {
            names: &names,
            addr_width,
            focused,
            queued,
        };
        let details = &mut self.details;
        inspection::strings_with(
            ui,
            &mut details.string_table,
            &mut details.strings,
            StringsInput {
                query: &mut details.string_input,
                applied: &mut details.string_query,
                focus_search,
                worker: &self.worker,
                binary: binary
                    .as_ref()
                    .map(|(generation, id)| (*generation, id.as_str())),
            },
            &cx,
        )
    }

    /// The inspector lists' context: names, address width and keys.
    pub(super) fn with_list_context<R>(
        &self,
        queued: &[ListKey],
        entry: Option<u64>,
        run: impl FnOnce(&ListContext<'_>) -> R,
    ) -> R {
        let addr_width = self.list_digits();
        let focused = self.panes.focus == Pane::Inspector;
        let context = ListingContext::of(self.state.binary.as_ref(), &self.annotate, entry);
        let names = |address| context.name(address);
        let cx = ListContext {
            names: &names,
            addr_width,
            focused,
            queued,
        };
        run(&cx)
    }

    /// The Classes view.
    fn classes_pane(&mut self, ui: &mut Ui, queued: &[ListKey]) -> Option<inspection::Action> {
        let addr_width = self.list_digits();
        let focused = self.panes.focus == Pane::Inspector;
        let context = ListingContext::of(self.state.binary.as_ref(), &self.annotate, None);
        let names = |address| context.name(address);
        let cx = ListContext {
            names: &names,
            addr_width,
            focused,
            queued,
        };
        let binary = self
            .state
            .binary
            .as_ref()
            .and_then(|binary| Some((binary.generation, binary.binary_id.as_deref()?)));
        self.details.classes.show(ui, &self.worker, binary, &cx)
    }

    /// The open function's entry and its saved graph, for the Globals
    /// view.
    fn open_function_graph(&self) -> Option<(u64, Option<&str>)> {
        let view = self.state.view.as_ref()?;
        let graph = view
            .decompilation
            .as_ref()
            .and_then(|decompilation| decompilation.graph_artifact_id.as_deref());
        Some((function_entry(view), graph))
    }

    /// The Globals view.
    fn globals_pane(&mut self, ui: &mut Ui, queued: &[ListKey]) -> Option<inspection::Action> {
        let addr_width = self.list_digits();
        let focused = self.panes.focus == Pane::Inspector;
        let entry = self.state.view.as_ref().map(function_entry);
        let context = ListingContext::of(self.state.binary.as_ref(), &self.annotate, entry);
        let names = |address| context.name(address);
        let cx = ListContext {
            names: &names,
            addr_width,
            focused,
            queued,
        };
        let functions = self
            .state
            .binary
            .as_ref()
            .map_or(&[][..], |binary| binary.functions.as_slice());
        let is_code = |address| inside_function(functions, address);
        let function = self.state.view.as_ref().map(|view| {
            let graph = view
                .decompilation
                .as_ref()
                .and_then(|decompilation| decompilation.graph_artifact_id.as_deref());
            (function_entry(view), graph)
        });
        let gx = GlobalsContext {
            list: &cx,
            function,
            is_code: &is_code,
            saved: context.globals(),
        };
        let binary = self
            .state
            .binary
            .as_ref()
            .and_then(|binary| Some((binary.generation, binary.binary_id.as_deref()?)));
        self.details.globals.show(ui, &self.worker, binary, &gx)
    }

    /// The Diff view. A function of this tab's build opens here (the view
    /// stays); one of the other build opens in its tab (the app does).
    fn diff_pane(&mut self, ui: &mut Ui, queued: &[ListKey]) -> Option<inspection::Action> {
        let addr_width = self.list_digits();
        let focused = self.panes.focus == Pane::Inspector;
        let binary = self.binary_id().map(str::to_owned);
        let action = {
            let context = ListingContext::of(self.state.binary.as_ref(), &self.annotate, None);
            let names = |address| context.name(address);
            let cx = ListContext {
                names: &names,
                addr_width,
                focused,
                queued,
            };
            self.details
                .diff
                .show(ui, &self.worker, binary.as_deref(), &cx)
        };
        match action? {
            DiffAction::OpenHere(address) => {
                self.select(address);
                None
            }
            DiffAction::Inspect(action) => Some(action),
        }
    }

    /// Tab > Compare With…: the Diff view, asking which tab to compare
    /// with, in the inspector with the keys.
    pub fn start_compare(&mut self, ctx: &egui::Context) {
        self.details.panel = DetailPanel::Diff;
        self.details.diff.start_picking();
        crate::rails::set(ctx, crate::rails::Rail::Inspector, true);
        if crate::pane_layout::folded(ctx, crate::rails::Rail::Inspector) {
            crate::pane_layout::unfold(ctx, crate::rails::Rail::Inspector);
        }
        self.set_focus(Pane::Inspector);
    }

    /// Compare with the tab `uid` (as picking it in the Diff view does).
    #[cfg(test)]
    pub fn compare_with_tab(&mut self, uid: u64) -> bool {
        self.details.diff.choose(uid)
    }

    /// The tab this tab's Diff view compares with.
    #[cfg(test)]
    pub fn diff_partner(&self) -> Option<u64> {
        self.details.diff.partner()
    }

    /// The view on show in the inspector.
    #[cfg(test)]
    pub fn inspector_panel(&self) -> DetailPanel {
        self.details.panel
    }

    /// The Diff view needs the open tabs listed this frame.
    pub fn diff_needs_peers(&self) -> bool {
        self.details.diff.needs_peers()
    }

    /// The open tabs, for the Diff view: a diff goes when either tab
    /// closes or opens another file.
    pub fn set_diff_peers(&mut self, peers: &[DiffPeer]) {
        let binary = self.binary_id().map(str::to_owned);
        self.details.diff.sync(self.uid, binary.as_deref(), peers);
    }

    /// The other tab's function the Diff view asked to open there.
    pub fn take_diff_jump(&mut self) -> Option<(u64, u64)> {
        self.details.diff.take_jump()
    }

    /// The tab picked to compare with that must be loaded first.
    pub fn take_diff_load(&mut self) -> Option<u64> {
        self.details.diff.take_load()
    }

    /// Open this tab's function at `address` for another tab's diff: now,
    /// or once this tab has opened its file.
    pub fn open_diff_function(&mut self, address: u64) {
        if self.binary_id().is_some() {
            self.select(address);
        } else {
            self.details.diff.open_later(address);
        }
    }

    /// A function another tab's diff asked for before this tab was open.
    pub fn open_pending_diff_function(&mut self) {
        if self.binary_id().is_some()
            && let Some(address) = self.details.diff.take_pending_open()
        {
            self.select(address);
        }
    }

    /// Escape in the Diff view: back from a pair to its list, or from the
    /// tab picker to the diff shown before.
    pub fn close_diff_pair(&mut self) -> bool {
        self.details.panel == DetailPanel::Diff && self.details.diff.close_pair()
    }

    /// Hex digits of a list address: the functions table's width.
    fn list_digits(&self) -> usize {
        self.state
            .binary
            .as_ref()
            .map_or(8, |binary| binary.address_digits())
    }

    /// Show the cross-references to `target` in the References view, with
    /// the keys in the inspector.
    pub(super) fn xrefs_to(&mut self, target: XrefTarget, label: Option<String>) {
        self.details.panel = DetailPanel::References;
        self.details.set_ref_mode(RefMode::Xrefs);
        self.details.xrefs.open_labelled(target, label);
        self.panes.focus = Pane::Inspector;
    }

    /// The engine keeps no HIR for the open function: its view leaves the
    /// tab row (the read that says so is asked for by [`Self::probe_hir`]).
    /// Unknown counts as absent, so the tab does not flash in and out.
    pub(super) fn hir_absent(&self) -> bool {
        match &self.details.semantic[2] {
            Document::Ready(reply) => !semantic::has_document(SemanticKind::Hir, Some(reply)),
            _ => true,
        }
    }

    /// Ask whether the open function has an HIR document, so the HIR view
    /// shows only when it has.
    fn probe_hir(&mut self) {
        if !matches!(self.details.semantic[2], Document::Idle) {
            return;
        }
        let Some(binary_id) = self.binary_id().map(str::to_owned) else {
            return;
        };
        let Some(view) = self.state.view.as_ref() else {
            return;
        };
        let Some(id) = view
            .decompilation
            .as_ref()
            .and_then(|decompilation| decompilation.artifact_id.clone())
        else {
            return;
        };
        self.details.semantic[2] = Document::Loading;
        self.worker.load_semantic(
            binary_id,
            view.address,
            id,
            view.selection,
            SemanticKind::Hir,
        );
    }

    /// The disassembly listing of the open function, with names and
    /// comments from the listing context; Follow and the item menu go
    /// through [`Tab::follow_address`] and [`Tab::item_action`].
    fn disassembly_pane(&mut self, ui: &mut Ui) {
        let Some(view) = self.state.view.as_ref() else {
            widgets::empty_state(ui, self.no_instructions_line(), None);
            return;
        };
        disassembly::header(ui, view);
        self.find_bar(ui, find::FindPane::Disassembly);
        let addr_width = self.addr_width();
        let focused = self.panes.focus == Pane::Inspector;
        let viewport = Viewport::of(ui, "disassembly");
        // The context reads the tab while the listing changes the view:
        // the view is lent out for the call.
        let Some(mut view) = self.state.view.take() else {
            return;
        };
        // Under the rows: the fill of a Shift-click or drag range.
        let range_fill = ui.painter().add(egui::Shape::Noop);
        let action = {
            let context = self.listing_context();
            let names = |address| context.name(address);
            let comments = |address| context.comment(address).map(str::to_owned);
            disassembly::instructions_with(
                ui,
                &mut view,
                &disassembly::ListingContext {
                    names: &names,
                    comments: &comments,
                    show_bytes: self.opcode_bytes(),
                    addr_width,
                },
            )
        };
        let selected = view.selected_instruction.and_then(|address| {
            view.instructions
                .iter()
                .position(|instruction| instruction.address == address)
        });
        self.state.view = Some(view);
        self.paint_instruction_range(ui, range_fill, &viewport);
        if !self
            .state
            .view
            .as_ref()
            .is_some_and(|v| v.instructions.is_empty())
        {
            self.panes.disasm = Some(viewport);
        }
        // The cursor row's focus outline while the listing has the keys.
        if focused
            && let Some(index) = selected
            && let Some(&row) = self.listing_rows().get(index)
            && let Some(rect) = viewport.row_rect(ui.ctx(), row)
        {
            widgets::code_row(
                &ui.painter().with_clip_rect(viewport.rect),
                rect,
                widgets::RowState {
                    cursor: true,
                    pane_focused: true,
                    ..Default::default()
                },
            );
        }
        match action {
            Some(disassembly::DisasmAction::SelectInstruction(address)) => {
                if let Some(view) = self.state.view.as_mut() {
                    view.select_instruction(address);
                }
                self.details.hex_override = None;
                self.pending_instruction = None;
            }
            Some(disassembly::DisasmAction::Follow(address)) => self.follow_address(address),
            Some(disassembly::DisasmAction::Item(ItemAction::StepInto, _)) => {
                self.step_into_from(ui.ctx(), step::StepFrom::Listing);
            }
            Some(disassembly::DisasmAction::Item(action, target)) => {
                self.item_action(ui.ctx(), action, target);
            }
            None => {}
        }
    }

    /// The disassembly's line while no function is open: a failed file
    /// has none to select (its panel in the centre says why).
    pub(super) fn no_instructions_line(&self) -> &'static str {
        if self.failed() {
            "No instructions: Zword cannot analyze this file."
        } else {
            "Select a function to see its instructions."
        }
    }

    /// A graph, IR, SSA or HIR document: drawn once read, a spinner while
    /// it is read, a failure with Retry (which reads it again).
    pub(super) fn show_document<T, U>(
        ui: &mut Ui,
        document: &mut Document<T>,
        view: Option<&FunctionView>,
        label: &str,
        show: impl FnOnce(&mut Ui, &T) -> U,
    ) -> Option<U> {
        match document {
            Document::Ready(Ok(document)) => return Some(show(ui, document)),
            Document::Ready(Err(error)) => {
                if crate::views::document_retry::failed_with_retry(ui, error, label) {
                    *document = Document::Idle;
                }
            }
            Document::Idle if !view.is_some_and(|view| view.pseudocode_loading) => {
                let reason = if view.is_none() {
                    "Select a function.".into()
                } else {
                    format!("No saved {label} for this function.")
                };
                crate::theme::widgets::empty_state(ui, &reason, None);
            }
            Document::Loading => {
                ui.spinner();
            }
            Document::Idle => {
                ui.spinner();
            }
        }
        None
    }
}

/// Whether `address` lies inside a function of `functions` (sorted by
/// address): code, not a global. A function of unknown size holds only
/// its entry.
fn inside_function(functions: &[crate::mcp::tools::FunctionRow], address: u64) -> bool {
    let Some(index) = functions
        .partition_point(|function| function.address <= address)
        .checked_sub(1)
    else {
        return false;
    };
    let function = &functions[index];
    function.address == address
        || function.size.is_some_and(|size| {
            address
                .checked_sub(function.address)
                .is_some_and(|offset| offset < size)
        })
}

/// Item menus' Xrefs entry.
impl Tab {
    /// Cross-references to `target` in the References view: an item with
    /// an address (a function's entry, a global, a string, a line) by its
    /// address, a name without one by name. Callers is the sub tab the
    /// view falls back to.
    pub(crate) fn open_xrefs(&mut self, target: &ItemTarget) {
        let wanted = match (target, target.address()) {
            (_, Some(address)) => Some(XrefTarget::Address(address)),
            (ItemTarget::Name { name, .. }, None) if !name.trim().is_empty() => {
                Some(XrefTarget::Name(name.clone()))
            }
            _ => self.current_address().map(XrefTarget::Address),
        };
        self.details.direction = ReferenceDirection::Callers;
        match wanted {
            Some(wanted) => {
                let label = match target {
                    ItemTarget::String { text, .. } => Some(inspection::quoted(text)),
                    ItemTarget::Function { name, .. } | ItemTarget::Name { name, .. } => {
                        Some(name.clone())
                    }
                    _ => None,
                };
                self.xrefs_to(wanted, label)
            }
            None => {
                self.details.panel = DetailPanel::References;
                self.details.set_ref_mode(RefMode::Callers);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_code_address_lies_inside_a_listed_function() {
        let function = |address, size| crate::mcp::tools::FunctionRow {
            address,
            size,
            ..Default::default()
        };
        let functions = [function(0x1000, Some(0x40)), function(0x2000, None)];
        assert!(inside_function(&functions, 0x1000));
        assert!(inside_function(&functions, 0x103f));
        assert!(!inside_function(&functions, 0x1040), "past its end");
        assert!(!inside_function(&functions, 0xfff));
        assert!(
            inside_function(&functions, 0x2000),
            "an unknown size holds its entry"
        );
        assert!(!inside_function(&functions, 0x2004));
        assert!(!inside_function(&[], 0x2000));
    }

    #[test]
    fn classes_and_globals_start_empty_and_wait_for_a_binary() {
        let details = Details::new(&LaunchOptions::default());
        assert!(details.classes.rows().is_empty());
        assert!(!details.classes.first_reply_ready());
        assert_eq!(details.globals.selected(), None);
        assert!(details.globals.first_reply_ready(None), "nothing to ask");
    }

    #[test]
    fn the_calls_sub_tab_is_its_own_mode() {
        let mut details = Details::new(&LaunchOptions::default());
        assert_eq!(details.ref_mode(), RefMode::Callers);
        details.set_ref_mode(RefMode::Calls);
        assert_eq!(details.ref_mode(), RefMode::Calls);
        assert!(!details.xrefs_mode);
        assert_eq!(details.direction, ReferenceDirection::Callers, "kept");
        details.set_ref_mode(RefMode::Xrefs);
        assert_eq!(details.ref_mode(), RefMode::Xrefs);
        assert!(!details.calls_mode);
        details.set_ref_mode(RefMode::Calls);
        details.set_ref_mode(RefMode::Callees);
        assert_eq!(details.ref_mode(), RefMode::Callees);
        assert_eq!(RefMode::Calls.direction(), None);
        assert_eq!(RefMode::ALL.last(), Some(&RefMode::Calls));
    }

    #[test]
    fn the_calls_tree_reads_nothing_through_the_references_list() {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.details.panel = DetailPanel::References;
        tab.details.set_ref_mode(RefMode::Calls);
        tab.ensure_detail_requested();
        assert!(tab.details.refs().unrequested(), "no callers page");
        assert!(
            tab.first_detail_reply_ready(),
            "no function: nothing to wait for"
        );
    }
}
