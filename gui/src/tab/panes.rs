// theme-lint: 0
//! The panes of a tab: the function rail, the centre (pseudocode, or the
//! graph when it is in the main view) with its header, note and selection
//! summary, the inspector panel and the Details window. Also which pane has
//! the keyboard (the focus rule on its header) and where each code pane's
//! rows are on screen, for the cursor keys. The split inspector and the
//! pinned pseudocode are in `split.rs`; this file places them.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use egui::{Rect, Vec2, pos2, vec2};

use super::*;
use crate::item_menu::ItemAction;
use crate::pane_layout::{self, Fit};
use crate::rails::Rail;
use crate::theme::{palette, text, tokens, widgets};

/// The pane that takes the cursor keys. Set by a click in the pane or by
/// Tab / Shift+Tab, and drawn as the focus rule under its header.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Pane {
    /// The function list: the keys browse functions.
    #[default]
    Functions,
    /// The pseudocode: the keys move the line cursor.
    Pseudocode,
    /// The inspector: on Disassembly the keys move the instruction cursor.
    Inspector,
}

impl Pane {
    const ORDER: [Pane; 3] = [Pane::Functions, Pane::Pseudocode, Pane::Inspector];

    /// The pane Tab (or Shift+Tab, `back`) moves to.
    pub(super) fn cycle(self, back: bool) -> Pane {
        let index = Self::ORDER
            .iter()
            .position(|pane| *pane == self)
            .unwrap_or(0);
        let count = Self::ORDER.len();
        Self::ORDER[if back {
            (index + count - 1) % count
        } else {
            (index + 1) % count
        }]
    }
}

/// Where a code pane's rows were drawn last frame: its scroll area and the
/// rect it showed them in. Rows are packed at `row_height`.
#[derive(Clone, Copy, Debug)]
pub(super) struct Viewport {
    pub(super) scroll: egui::Id,
    pub(super) rect: Rect,
    pub(super) row_height: f32,
}

impl Viewport {
    /// The viewport of a code pane about to draw its rows in `ui` through
    /// a scroll area with `id_salt`, at the code row height.
    pub(super) fn of(ui: &Ui, id_salt: &str) -> Self {
        Self {
            scroll: ui.make_persistent_id(egui::IdSalt::new(id_salt)),
            rect: ui.available_rect_before_wrap(),
            row_height: widgets::code_row_height(ui),
        }
    }

    pub(super) fn offset(&self, ctx: &egui::Context) -> f32 {
        egui::scroll_area::State::load(ctx, self.scroll)
            .map_or(0.0, |state| state.clamped_offset().y)
    }

    /// Whether row `row` is wholly in view.
    pub(super) fn shows(&self, ctx: &egui::Context, row: usize) -> bool {
        row_visible(row, self.row_height, self.offset(ctx), self.rect.height())
    }

    /// The first row wholly in view.
    pub(super) fn first_row(&self, ctx: &egui::Context) -> usize {
        (self.offset(ctx).max(0.0) / self.row_height).ceil() as usize
    }

    /// Rows one PgUp or PgDn moves: a screen less one row of overlap.
    pub(super) fn page(&self) -> usize {
        page_rows(self.rect.height(), self.row_height)
    }

    /// The on-screen rect of row `row`, clipped to the viewport.
    pub(super) fn row_rect(&self, ctx: &egui::Context, row: usize) -> Option<Rect> {
        let top = self.rect.top() + row as f32 * self.row_height - self.offset(ctx);
        let rect = Rect::from_min_size(
            pos2(self.rect.left(), top),
            vec2(self.rect.width(), self.row_height),
        );
        rect.intersects(self.rect)
            .then(|| rect.intersect(self.rect))
    }
}

/// Whether row `row` (rows `row_height` apart from 0) lies wholly inside a
/// viewport `height` tall scrolled down by `offset`.
pub(super) fn row_visible(row: usize, row_height: f32, offset: f32, height: f32) -> bool {
    let top = row as f32 * row_height;
    // Half a point of slack for fractional scroll offsets.
    top >= offset - 0.5 && top + row_height <= offset + height + 0.5
}

/// Rows a page key moves in a viewport `height` tall: what fits, less one
/// row kept in view, at least one.
pub(super) fn page_rows(height: f32, row_height: f32) -> usize {
    if row_height <= 0.0 {
        return 1;
    }
    ((height / row_height).floor() as usize)
        .saturating_sub(1)
        .max(1)
}

/// Function and symbol names to their addresses, for following a callee in
/// the pseudocode, rebuilt when the list or the open function changes.
#[derive(Debug, Default)]
pub(super) struct Names {
    key: (u64, usize, usize, u64, u64, u64, usize),
    pub(super) map: HashMap<String, u64>,
}

/// The listing row of each instruction, for the open function.
#[derive(Debug, Default)]
pub(super) struct ListingRows {
    key: (u64, usize, usize),
    pub(super) rows: Vec<usize>,
}

/// State of the pane layout, a field of [`Tab`].
#[derive(Debug, Default)]
pub(super) struct PanesState {
    /// The pane that takes the cursor keys.
    pub(super) focus: Pane,
    /// The pseudocode rows last frame (none while no function is open).
    pub(super) pseudo: Option<Viewport>,
    /// Plate rows above the first pseudocode line last frame.
    pub(super) plate_rows: usize,
    /// The disassembly rows last frame (none while the inspector shows
    /// another view).
    pub(super) disasm: Option<Viewport>,
    /// Function rows a page key moves in the list.
    pub(super) list_page: usize,
    pub(super) names: Names,
    pub(super) listing_rows: ListingRows,
    /// The centre shows the graph instead of the pseudocode (Space in the
    /// pseudocode, View > Graph in Main View).
    pub(super) graph_main: bool,
    pub(super) main_graph: MainGraph,
    /// The inspector split top and bottom (View > Split Inspector).
    pub(super) split: Option<super::split::InspectorSplit>,
    /// A pseudocode view kept on one function (View > Pin Pseudocode).
    pub(super) pinned: Option<super::split::PinnedPseudo>,
    /// A pinned view restored from the workspace, reading its pseudocode.
    pub(super) pin_restore: Option<super::split::PinRestore>,
    /// The graph the Graph window shows, shared rather than copied each
    /// frame, with the document it was taken from.
    graph_window: Option<(GraphKey, Arc<GraphDocument>)>,
    /// The main graph's Window action was clicked: the app opens the
    /// Graph window.
    graph_window_request: bool,
}

/// Which graph document a shared copy was taken from.
type GraphKey = (u64, usize, usize);

/// The graph in the main view: its own viewport, so the inspector's copy
/// keeps its place as an overview.
#[derive(Debug, Default)]
pub(super) struct MainGraph {
    viewport: graph::GraphViewport,
    /// The decompilation the viewport was placed for.
    selection: Option<u64>,
    /// Frames the graph has been drawn since it was placed (up to 2): the
    /// first is drawn hidden at 100%, the second centres the cursor.
    frames: u8,
    /// The decompilation the inspector's graph was last fitted for, as an
    /// overview of the main view's.
    overview: Option<u64>,
}

impl MainGraph {
    /// Start again at 100%, to be centred on the cursor.
    fn reset(&mut self, selection: Option<u64>) {
        let mut viewport = graph::GraphViewport::default();
        if let Some(saved) = full_size() {
            viewport.restore(saved);
        }
        *self = Self {
            viewport,
            selection,
            frames: 0,
            overview: None,
        };
    }

    /// The selection to hand the graph this frame: none on the hidden
    /// first frame, then the cursor (or the entry block) so the view
    /// centres on it, then the cursor.
    fn selected(&self, cursor: Option<u64>, entry: u64) -> Option<u64> {
        match self.frames {
            0 => None,
            1 => cursor.or(Some(entry)),
            _ => cursor,
        }
    }
}

/// A graph viewport at 100%, already placed: the next change of selection
/// centres it. Written in the viewport's saved form, its public way in.
fn full_size() -> Option<graph::SavedViewport> {
    saved_viewport(Vec2::ZERO, 1.0)
}

fn saved_viewport(pan: Vec2, zoom: f32) -> Option<graph::SavedViewport> {
    serde_json::from_value(serde_json::json!({
        "pan": [pan.x, pan.y],
        "zoom": zoom,
        "fitted": true,
    }))
    .ok()
}

/// A viewport showing all of a graph laid out in `bounds` in a canvas of
/// `canvas` points, as the graph's own Fit does (at most 100%).
fn fitted(canvas: Vec2, bounds: Rect) -> Option<graph::SavedViewport> {
    let margin = Vec2::splat(tokens::S6 * 2.0);
    let room = (canvas - margin).max(Vec2::splat(1.0));
    let zoom = (room.x / bounds.width().max(1.0))
        .min(room.y / bounds.height().max(1.0))
        .clamp(0.01, 1.0);
    let pan = (canvas - bounds.size() * zoom) / 2.0 - bounds.min.to_vec2() * zoom;
    saved_viewport(pan, zoom)
}

impl Tab {
    /// Whether the tab has an inspector beside its code (once a file is
    /// open).
    pub fn has_inspector(&self) -> bool {
        self.state.binary.is_some()
    }

    /// The function header, the centre and the inspector, shown as
    /// `inspector` says (from [`pane_layout::plan`]).
    pub fn panes_with(&mut self, ui: &mut Ui, inspector: Fit) {
        self.function_header(ui);
        if let Some((function, note)) = &self.session.note
            && *function == self.state.selected_function
        {
            let mut dismiss = false;
            egui::Panel::top("agent_note").show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(text::caption("Agent note"));
                    ui.add(egui::Label::new(text::ui(note)).truncate())
                        .on_hover_text(note);
                    dismiss = ui.add(widgets::small_action("Dismiss")).clicked();
                });
            });
            if dismiss {
                self.session.note = None;
            }
        }
        // Always there while a function is open, one row tall, so a click
        // that selects a line never changes the code viewport's height.
        if let Some(view) = &self.state.view {
            egui::Panel::bottom("selection_summary")
                .exact_size(tokens::HEADER_H)
                .frame(
                    egui::Frame::NONE
                        .fill(palette().bg_faint)
                        .inner_margin(egui::Margin::symmetric(tokens::S3 as i8, tokens::S1 as i8)),
                )
                .show(ui, |ui| {
                    if view.selected_line.is_some() || view.selected_instruction.is_some() {
                        disassembly::selection_summary(ui, view);
                    } else {
                        ui.label(text::caption("No selection").color(palette().text_weak));
                    }
                });
        }
        let mut action = None;
        if self.has_inspector() {
            pane_layout::side_panel(ui, Rail::Inspector, inspector, |ui| {
                self.fit_overview(ui);
                // One view, or two halves when split.
                action = self.inspector_views(ui);
            });
        }
        let mut graph_action = None;
        egui::CentralPanel::default()
            .frame(widgets::code_frame())
            .show(ui, |ui| {
                self.take_click_focus(ui, Pane::Pseudocode);
                // The pinned view keeps the bottom of the centre, whatever
                // the live view above it shows.
                let pinned = self.pinned_panel(ui);
                // A data location's summary or a failed file's bytes take
                // the centre from the pseudocode.
                if self.hex_centre(ui) {
                    self.panes.pseudo = None;
                } else if self.panes.graph_main && self.state.view.is_some() {
                    graph_action = self.graph_main_pane(ui);
                } else {
                    self.pseudocode_pane(ui);
                }
                if let Some((whole, upper)) = pinned {
                    self.pinned_rule(ui, whole, upper);
                }
            });
        if let Some(action) = action.or(graph_action) {
            self.inspect_action(action);
        }
        // Read by the next frame's Escape: a text field that had the
        // keyboard loses it to Escape before the tab sees the key.
        self.input.text_focus = ui.ctx().text_edit_focused();
    }

    /// The centre: the pseudocode of the open function, or the file
    /// summary before one is open.
    fn pseudocode_pane(&mut self, ui: &mut Ui) {
        if self.state.view.is_none() {
            self.panes.pseudo = None;
            // Prose, not code: inset from the flush code surface.
            egui::Frame::NONE
                .inner_margin(egui::Margin::same(tokens::S4 as i8))
                .show(ui, |ui| {
                    if self.binary_id().is_none() {
                        self.placeholder(ui);
                        return;
                    }
                    if self.state.binary.is_some() {
                        let rows = self.file_summary_rows(ui.ctx());
                        let title = self.label();
                        file_summary::show(ui, &title, &rows, &file_summary::hint());
                    } else {
                        ui.centered_and_justified(|ui| {
                            ui.label(text::ui("Open or drop a binary").color(palette().text_muted));
                        });
                    }
                });
            return;
        }
        let focused = self.panes.focus == Pane::Pseudocode && !self.pinned_has_keys();
        let meta = self
            .state
            .view
            .as_ref()
            .and_then(|view| view.decompilation.as_ref())
            .map(|d| text::counted(d.lines.len(), "line", "lines"))
            .unwrap_or_default();
        let meta = self.find_meta(ui, find::FindPane::Pseudocode, meta);
        let pinned = self.pinned_pseudocode();
        let (graph, pin) = code_pane_header(ui, "Pseudocode", &meta, focused, |ui| {
            ui.label(text::caption("Inferred").color(palette().inferred))
                .on_hover_text("Pseudocode is inferred from the observed bytes.");
            let graph = ui
                .add(widgets::small_action("Graph"))
                .on_hover_text(format!("Show the graph here ({})", space_hint()))
                .clicked();
            let pin = ui
                .add(widgets::small_action(if pinned { "Repin" } else { "Pin" }))
                .on_hover_text(
                    "Keep this function's pseudocode below while you browse (View > Pin Pseudocode)",
                )
                .clicked();
            (graph, pin)
        });
        if graph {
            self.toggle_graph_main();
            return;
        }
        if pin && !self.pin_open_function() {
            widgets::flash(ui.ctx(), "Nothing to pin until the pseudocode is in");
        }
        self.find_bar(ui, find::FindPane::Pseudocode);
        self.refresh_names_map();
        let addr_width = self.addr_width();
        // Copy Function names the function as the list does now.
        let shown_name = self
            .state
            .binary
            .as_ref()
            .zip(self.state.view.as_ref())
            .map(|(binary, view)| super::split::function_name(binary, function_entry(view)));
        // Comments and the plate from the annotation reads; the plate falls
        // back to the open function's annotation, then the decompilation's.
        let notes = annotate::ListingContext::of(
            self.state.binary.as_ref(),
            &self.annotate,
            self.state.view.as_ref().map(function_entry),
        );
        let plate = notes
            .plate()
            .or_else(|| {
                self.details
                    .annotation
                    .current
                    .as_ref()
                    .and_then(|annotation| annotation.comment.as_deref())
            })
            .filter(|comment| !comment.trim().is_empty());
        let picked = self.selected_lines();
        let Some(view) = self.state.view.as_mut() else {
            return;
        };
        let context = pseudocode::PseudoContext {
            names: Some(&self.panes.names.map),
            comments: Some(notes.comments()),
            plate,
            focused,
            addr_width,
            function_name: shown_name.as_deref(),
        };
        self.panes.plate_rows =
            plate_rows(plate.or_else(|| view.decompilation.as_ref()?.annotated_comment.as_deref()));
        self.panes.pseudo = Some(Viewport::of(ui, "pseudocode"));
        let lines = self
            .session
            .lines
            .filter(|lines| view.selected_line == Some(lines.start));
        let action = pseudocode::lines_with(
            ui,
            view,
            lines.map(|lines| lines.start..lines.end).or(picked),
            &context,
        );
        self.input.marked = pseudocode::marked_token(ui);
        match action {
            Some(pseudocode::PseudoAction::SelectLine(i)) => {
                view.select_line(i);
                self.session.lines = None;
                self.session.awaiting_lines = false;
                self.details.hex_override = None;
                self.pending_instruction = None;
            }
            Some(pseudocode::PseudoAction::Follow(address)) => self.follow_address(address),
            Some(pseudocode::PseudoAction::Item(ItemAction::StepInto, _)) => {
                self.step_into_from(ui.ctx(), step::StepFrom::Pseudocode);
            }
            Some(pseudocode::PseudoAction::Item(action, target)) => {
                self.item_action(ui.ctx(), action, target);
            }
            None => {}
        }
    }

    /// The centre's graph: the open function's control flow at 100%,
    /// centred on the cursor, with its own viewport. A click on an
    /// instruction selects it.
    fn graph_main_pane(&mut self, ui: &mut Ui) -> Option<inspection::Action> {
        self.panes.pseudo = None;
        self.request_main_graph();
        // The graph is a canvas, not a listing: the panel surface, with the
        // inset the inspector's copy has.
        ui.painter()
            .rect_filled(ui.max_rect(), 0.0, palette().bg_panel);
        let focused = self.panes.focus == Pane::Pseudocode && !self.pinned_has_keys();
        let (back, window) = code_pane_header(ui, "Graph", "", focused, |ui| {
            let back = ui
                .add(widgets::small_action("Pseudocode"))
                .on_hover_text(format!("Show the pseudocode ({})", space_hint()))
                .clicked();
            let window = ui
                .add(widgets::small_action("Window"))
                .on_hover_text(
                    "Show the graph in its own window (Window > Graph in Separate Window)",
                )
                .clicked();
            (back, window)
        });
        if window {
            self.panes.graph_window_request = true;
        }
        if back {
            self.toggle_graph_main();
            return None;
        }
        let selection = Some(self.selection());
        let main = &mut self.panes.main_graph;
        if main.selection != selection {
            main.reset(selection);
        }
        let cursor = self
            .state
            .view
            .as_ref()
            .and_then(|view| view.selected_instruction);
        let hidden = main.frames == 0;
        let picked = egui::Frame::NONE
            .inner_margin(egui::Margin::symmetric(tokens::S4 as i8, 0))
            .show(ui, |ui| {
                if hidden {
                    ui.set_invisible();
                }
                Self::show_document(
                    ui,
                    &mut self.details.graph,
                    self.state.view.as_ref(),
                    "graph",
                    |ui, graph| {
                        let selected = main.selected(cursor, graph.entry);
                        let picked = graph::show(ui, graph, &mut main.viewport, selected);
                        main.frames = main.frames.saturating_add(1).min(2);
                        picked
                    },
                )
            })
            .inner
            .flatten();
        if main.frames < 2 {
            ui.ctx().request_repaint();
        }
        picked.map(inspection::Action::SelectGraphInstruction)
    }

    /// While the centre shows the graph, the inspector's Graph view is
    /// its overview: fitted whole, once per function.
    fn fit_overview(&mut self, ui: &Ui) {
        if !self.panes.graph_main || self.details.panel != DetailPanel::Graph {
            self.panes.main_graph.overview = None;
            return;
        }
        let selection = Some(self.selection());
        let Document::Ready(Ok(document)) = &self.details.graph else {
            return;
        };
        if self.panes.main_graph.overview == selection {
            return;
        }
        let font = text::code_font(ui.style());
        let (char_w, row) = ui.fonts_mut(|f| (f.glyph_width(&font, '0'), f.row_height(&font)));
        let metrics = graph::Metrics {
            char_w,
            line_h: row + tokens::CODE_ROW_EXTRA,
        };
        let bounds = self.details.graph_viewport.layout(document, metrics).bounds;
        // Under the view tabs and the graph's own header row.
        let canvas = ui.available_size()
            - vec2(
                0.0,
                tokens::VIEW_TAB_H + tokens::HEADER_H + tokens::HAIRLINE,
            );
        if let Some(saved) = fitted(canvas, bounds) {
            self.details.graph_viewport.restore(saved);
        }
        self.panes.main_graph.overview = selection;
    }

    /// Ask for the open function's graph if it was not read yet (the
    /// inspector asks only while its Graph view is on show).
    fn request_main_graph(&mut self) {
        if !matches!(self.details.graph, Document::Idle) || self.browsing_pending() {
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
            .and_then(|decompilation| decompilation.graph_artifact_id.clone())
        else {
            return;
        };
        self.details.graph = Document::Loading;
        self.worker
            .load_graph(binary_id, view.address, id, view.selection);
    }

    /// Hex digits of addresses in the code panes: one width for the whole
    /// binary, from its highest function address.
    pub(super) fn addr_width(&self) -> Option<usize> {
        let binary = self.state.binary.as_ref()?;
        let last = binary.functions.last()?;
        let end = last
            .address
            .saturating_add(last.size.unwrap_or(1).saturating_sub(1));
        Some(text::addr_width(end))
    }

    /// Rebuild the names map when the function list (an agent rename
    /// included), the open function, its annotation or the global names
    /// changed.
    pub(super) fn refresh_names_map(&mut self) {
        let Some(binary) = self.state.binary.as_ref() else {
            self.panes.names = Names::default();
            return;
        };
        let globals = self.listing_context().globals();
        let key = (
            binary.generation,
            binary.functions.len(),
            binary.functions.as_ptr() as usize,
            self.selection(),
            self.details
                .annotation
                .current
                .as_ref()
                .map_or(0, |annotation| annotation.revision),
            binary.revision(),
            globals as *const BTreeMap<u64, String> as usize,
        );
        if self.panes.names.key == key && !self.panes.names.map.is_empty() {
            return;
        }
        let mut map = names_map(&binary.functions);
        for (&address, name) in globals {
            map.entry(name.clone()).or_insert(address);
        }
        self.panes.names = Names { key, map };
    }

    /// The listing row of each instruction of the open function.
    pub(super) fn listing_rows(&mut self) -> &[usize] {
        let Some(view) = self.state.view.as_ref() else {
            return &[];
        };
        let key = (
            view.address,
            view.instructions.len(),
            view.instructions.as_ptr() as usize,
        );
        if self.panes.listing_rows.key != key || self.panes.listing_rows.rows.is_empty() {
            self.panes.listing_rows = ListingRows {
                key,
                rows: disassembly::Listing::build(&view.instructions, view.address)
                    .instruction_rows,
            };
        }
        &self.panes.listing_rows.rows
    }

    /// A press (either button) inside the pane `ui` shows gives it the
    /// cursor keys.
    pub(super) fn take_click_focus(&mut self, ui: &Ui, pane: Pane) {
        if ui.ctx().input(|i| i.pointer.any_pressed()) && ui.rect_contains_pointer(ui.max_rect()) {
            self.set_focus(pane);
        }
    }

    pub(super) fn details_window(&mut self, ctx: &egui::Context) {
        if !self.show_details {
            return;
        }
        let view = self.state.view.as_ref();
        let binary = self.state.binary.as_ref();
        // The raw symbol of the shown function, to match the names that
        // pseudocode and other tools print against the list.
        let symbol = view.and_then(|view| {
            let entry = view
                .decompilation
                .as_ref()
                .and_then(|d| d.address)
                .unwrap_or(view.address);
            self.state
                .function(entry)
                .and_then(|row| row.name.as_deref())
                .or_else(|| view.decompilation.as_ref().and_then(|d| d.name.as_deref()))
                .map(text::display_label)
        });
        let panel = self.details.panel;
        let references = self.details.refs();
        let strings = &self.details.strings;
        let mut citation = None;
        let mut close = false;
        style::dialog("Details")
            .open(&mut self.show_details)
            .default_width(510.0)
            .max_height(540.0)
            .show(ctx, |ui| {
                close = style::dialog_header(ui, "Details");
                egui::ScrollArea::vertical()
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        if let Some(view) = view {
                            citation = disassembly::source_details(ui, view);
                            widgets::rule(ui);
                            pseudocode::coverage_details(ui, view);
                            if let Some(symbol) = symbol.as_deref() {
                                ui.add(
                                    egui::Label::new(
                                        text::caption(format!("Symbol {symbol}"))
                                            .color(palette().observed),
                                    )
                                    .wrap(),
                                );
                            }
                        }
                        if let Some(binary) = binary {
                            widgets::rule(ui);
                            function_list::index_details(ui, binary);
                        }
                        match panel {
                            DetailPanel::References => references.diagnostics(ui, "References"),
                            DetailPanel::Strings => strings.diagnostics(ui, "String search"),
                            _ => {}
                        }
                    });
            });
        self.show_details &= !close;
        if let Some(address) = citation
            && let Some(view) = &mut self.state.view
        {
            view.select_citation(address);
            self.details.hex_override = None;
            self.pending_instruction = None;
        }
    }

    /// The function list on the left.
    pub fn function_rail(&mut self, ui: &mut Ui) {
        self.take_click_focus(ui, Pane::Functions);
        let focus = std::mem::take(&mut self.focus_filter);
        let scroll = std::mem::take(&mut self.scroll_list);
        self.panes.list_page = page_rows(ui.available_height(), tokens::ROW)
            .saturating_sub(3)
            .max(1);
        // Up/Down in the filter browse the list like the keys do in the
        // list itself: one Back entry for the whole run.
        let arrows =
            ui.input(|i| i.key_pressed(egui::Key::ArrowUp) || i.key_pressed(egui::Key::ArrowDown));
        let focused = self.panes.focus == Pane::Functions;
        match function_list::show_with(ui, &mut self.state, focus, scroll, focused) {
            Some(function_list::ListAction::Select(address)) if arrows => {
                self.browse_to(address);
            }
            Some(function_list::ListAction::Select(address)) => self.select(address),
            Some(function_list::ListAction::Item(action, target)) => {
                self.item_action(ui.ctx(), action, target);
            }
            None => {}
        }
        self.look_up_filter_name(ui.ctx());
        if std::mem::take(&mut self.state.open_details) {
            self.show_details = true;
        }
    }

    /// Ask the engine which functions the filter text names once it has
    /// rested: pseudocode prints some names in a spelling no row holds.
    fn look_up_filter_name(&mut self, ctx: &egui::Context) {
        match self.state.name_lookup_due(std::time::Instant::now()) {
            Some(Ok(name)) => {
                if let Some(binary) = &self.state.binary
                    && let Some(binary_id) = binary.binary_id.clone()
                {
                    self.worker
                        .find_printed_name(binary_id, binary.generation, name);
                }
            }
            Some(Err(wait)) => ctx.request_repaint_after(wait),
            None => {}
        }
    }
}

/// A 1px `focus` rule across `ui`'s width at `y` (a header rule drawn by a
/// view that does not know its pane has the keys).
pub(super) fn paint_focus_rule(ui: &Ui, y: f32) {
    let rect = ui.max_rect();
    ui.painter().hline(
        rect.x_range(),
        y,
        egui::Stroke::new(tokens::HAIRLINE, palette().focus),
    );
}

/// The rows a plate comment takes above the pseudocode (the pane draws one
/// `// ` row per line of the trimmed comment).
pub(super) fn plate_rows(plate: Option<&str>) -> usize {
    plate
        .map(str::trim)
        .filter(|plate| !plate.is_empty())
        .map_or(0, |plate| plate.lines().count())
}

/// Every function's shown name and raw symbol to its address. The first
/// function with a name keeps it.
pub(super) fn names_map(functions: &[crate::mcp::tools::FunctionRow]) -> HashMap<String, u64> {
    let mut names = HashMap::with_capacity(functions.len() * 2);
    for function in functions {
        names
            .entry(function.display_name())
            .or_insert(function.address);
        if let Some(raw) = function.name.as_ref().filter(|raw| !raw.is_empty()) {
            names.entry(raw.clone()).or_insert(function.address);
        }
    }
    names
}

/// A code pane's header: [`widgets::pane_header_with`], inset from the
/// flush code surface and level with the inspector's view tabs.
pub(super) fn code_pane_header<R>(
    ui: &mut Ui,
    title: &str,
    meta: &str,
    focused: bool,
    actions: impl FnOnce(&mut Ui) -> R,
) -> R {
    egui::Frame::NONE
        .inner_margin(egui::Margin {
            left: tokens::S4 as i8,
            right: tokens::S4 as i8,
            top: tokens::S1 as i8,
            bottom: 0,
        })
        .show(ui, |ui| {
            widgets::pane_header_with(ui, title, meta, focused, actions).1
        })
        .inner
}

/// "Space", as the key hints write it.
fn space_hint() -> String {
    text::key_hint(egui::KeyboardShortcut::new(
        egui::Modifiers::NONE,
        egui::Key::Space,
    ))
}

/// The Graph window (`app/windows.rs`).
impl Tab {
    /// What the Graph window shows: the open function's graph (read now if
    /// it was not), shared rather than copied each frame, with the cursor
    /// instruction and the function's name; or why there is none.
    pub fn graph_window_view(
        &mut self,
    ) -> Result<(Arc<GraphDocument>, Option<u64>, String), String> {
        let Some(view) = self.state.view.as_ref() else {
            self.panes.graph_window = None;
            return Err("Select a function to see its graph.".into());
        };
        let selected = view.selected_instruction;
        let entry = function_entry(view);
        self.request_main_graph();
        let name = self
            .state
            .binary
            .as_ref()
            .map(|binary| super::split::function_name(binary, entry))
            .unwrap_or_else(|| format!("sub_{entry:x}"));
        match &self.details.graph {
            Document::Ready(Ok(document)) => {
                let key = (
                    self.selection(),
                    document.blocks.as_ptr() as usize,
                    document.blocks.len(),
                );
                let graph = match &self.panes.graph_window {
                    Some((shared, graph)) if *shared == key => graph.clone(),
                    _ => {
                        let graph = Arc::new(document.clone());
                        self.panes.graph_window = Some((key, graph.clone()));
                        graph
                    }
                };
                Ok((graph, selected, name))
            }
            Document::Ready(Err(error)) => Err(text::error_text(error).message),
            Document::Loading => Err("Reading the graph…".into()),
            Document::Idle => Err(
                if self
                    .state
                    .view
                    .as_ref()
                    .is_some_and(|view| view.pseudocode_loading)
                {
                    "Decompiling…".into()
                } else {
                    format!("No saved graph for {name}.")
                },
            ),
        }
    }

    /// A click on an instruction in the Graph window selects it, as in the
    /// inspector's graph. `graph` is the graph it was made in (its shared
    /// copy's address): a click on a graph this tab no longer shows (the
    /// window drew another tab's, or the function before) is dropped.
    pub fn graph_window_pick(&mut self, graph: usize, address: u64) {
        let shown = self
            .panes
            .graph_window
            .as_ref()
            .is_some_and(|(_, shared)| Arc::as_ptr(shared) as usize == graph);
        if shown {
            self.inspect_action(inspection::Action::SelectGraphInstruction(address));
        }
    }

    /// The main graph's Window action was clicked since the last call.
    pub fn take_graph_window_request(&mut self) -> bool {
        std::mem::take(&mut self.panes.graph_window_request)
    }
}

impl Tab {
    /// Swap the centre between the pseudocode and the graph (Space in the
    /// pseudocode, View > Graph in Main View). The graph opens at 100%,
    /// centred on the cursor, and the centre takes the keys.
    pub(crate) fn toggle_graph_main(&mut self) {
        if self.panes.graph_main {
            self.panes.graph_main = false;
        } else if self.state.view.is_some() {
            self.panes.graph_main = true;
            self.panes.focus = Pane::Pseudocode;
            self.panes.main_graph.reset(None);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tab_cycles_the_three_panes_both_ways() {
        assert_eq!(Pane::Functions.cycle(false), Pane::Pseudocode);
        assert_eq!(Pane::Pseudocode.cycle(false), Pane::Inspector);
        assert_eq!(Pane::Inspector.cycle(false), Pane::Functions);
        assert_eq!(Pane::Functions.cycle(true), Pane::Inspector);
        assert_eq!(Pane::Inspector.cycle(true), Pane::Pseudocode);
    }

    #[test]
    fn rows_are_visible_only_when_wholly_in_view() {
        // 10 rows of 17 in view from the top.
        assert!(row_visible(0, 17.0, 0.0, 170.0));
        assert!(row_visible(9, 17.0, 0.0, 170.0));
        assert!(!row_visible(10, 17.0, 0.0, 170.0));
        // Scrolled by a row and a half: row 1 is cut at the top.
        assert!(!row_visible(1, 17.0, 25.5, 170.0));
        assert!(row_visible(2, 17.0, 25.5, 170.0));
        assert_eq!(page_rows(170.0, 17.0), 9);
        assert_eq!(page_rows(10.0, 17.0), 1);
        assert_eq!(page_rows(170.0, 0.0), 1);
    }

    #[test]
    fn the_viewport_finds_its_scroll_area_state() {
        let ctx = egui::Context::default();
        let mut found = None;
        for _ in 0..2 {
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| {
                let viewport = Viewport::of(ui, "pseudocode");
                egui::ScrollArea::both()
                    .id_salt("pseudocode")
                    .show(ui, |ui| ui.label("x"));
                found = Some(egui::scroll_area::State::load(ui.ctx(), viewport.scroll).is_some());
            });
            output.textures_delta.clear();
        }
        assert_eq!(found, Some(true));
    }

    #[test]
    fn plates_and_names() {
        assert_eq!(plate_rows(None), 0);
        assert_eq!(plate_rows(Some("  \n ")), 0);
        assert_eq!(plate_rows(Some("one\ntwo\n")), 2);
        let functions = vec![
            crate::mcp::tools::FunctionRow {
                address: 0x1000,
                name: Some("_main".into()),
                ..Default::default()
            },
            crate::mcp::tools::FunctionRow {
                address: 0x2000,
                ..Default::default()
            },
        ];
        let names = names_map(&functions);
        assert_eq!(names.get("_main"), Some(&0x1000));
        assert_eq!(names.get("sub_2000"), Some(&0x2000));
    }

    /// A tab that looks loaded, without a server, with `main` (0x1000,
    /// eight instructions) open.
    fn opened() -> Tab {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some("a".repeat(64));
        binary.functions = vec![crate::mcp::tools::FunctionRow {
            address: 0x1000,
            name: Some("main".into()),
            size: Some(0x20),
            ..Default::default()
        }];
        tab.select(0x1000);
        let view = tab.state.view.as_mut().unwrap();
        view.disasm_loading = false;
        view.instructions = (0..8)
            .map(|i| crate::mcp::tools::Instruction {
                address: 0x1000 + i * 4,
                size: 4,
                text: "nop".into(),
                block: Some(0x1000),
                ..Default::default()
            })
            .collect();
        tab
    }

    /// Two blocks of `main`: 0x1000..0x1010, then 0x1010..0x1020.
    fn main_graph() -> GraphDocument {
        let block = |address: u64, successors: Vec<u64>| crate::mcp::inspection::GraphBlock {
            address,
            instructions: (0..4)
                .map(|i| crate::mcp::tools::Instruction {
                    address: address + i * 4,
                    size: 4,
                    text: "nop".into(),
                    ..Default::default()
                })
                .collect(),
            successors,
        };
        GraphDocument {
            entry: 0x1000,
            status: crate::mcp::tools::Status::Complete,
            blocks: vec![block(0x1000, vec![0x1010]), block(0x1010, Vec::new())],
            total_blocks: 2,
            warnings: Vec::new(),
            read_error: None,
        }
    }

    fn press(key: egui::Key) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    fn keys(ctx: &egui::Context, tab: &mut Tab, events: Vec<egui::Event>) {
        let input = egui::RawInput {
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| tab.handle_input(ui.ctx()));
        output.textures_delta.clear();
    }

    #[test]
    fn graph_in_main_view_swaps_the_centre_and_takes_the_keys() {
        let mut tab = opened();
        assert!(!tab.panes.graph_main);
        tab.toggle_graph_main();
        assert!(tab.panes.graph_main);
        assert_eq!(tab.panes.focus, Pane::Pseudocode);
        // View > Graph in Main View carries the check mark.
        let mut state = crate::menu::MenuState::default();
        tab.fill_menu_state(&mut state);
        let menus = crate::menu::build(&state);
        let item = menus
            .iter()
            .flat_map(|menu| &menu.entries)
            .find_map(|entry| match entry {
                crate::menu::Entry::Item(item) if item.command == Command::GraphInMainView => {
                    Some(item)
                }
                _ => None,
            })
            .expect("Graph in Main View");
        assert_eq!(item.checked, Some(true));
        // The inspector keeps its view.
        assert_eq!(tab.details.panel, DetailPanel::Disassembly);
        tab.toggle_graph_main();
        assert!(!tab.panes.graph_main);
        // Nothing open: nothing to graph.
        let ctx = egui::Context::default();
        let mut empty = Tab::new(&ctx, LaunchOptions::default());
        empty.toggle_graph_main();
        assert!(!empty.panes.graph_main);
    }

    #[test]
    fn space_in_the_pseudocode_shows_the_graph_there() {
        let ctx = egui::Context::default();
        let mut tab = opened();
        tab.panes.focus = Pane::Pseudocode;
        keys(&ctx, &mut tab, vec![press(egui::Key::Space)]);
        assert!(tab.panes.graph_main);
        assert_eq!(tab.details.panel, DetailPanel::Disassembly);
        keys(&ctx, &mut tab, vec![press(egui::Key::Space)]);
        assert!(!tab.panes.graph_main);
        // In the inspector Space still swaps the inspector's view.
        tab.panes.focus = Pane::Inspector;
        keys(&ctx, &mut tab, vec![press(egui::Key::Space)]);
        assert!(!tab.panes.graph_main);
        assert_eq!(tab.details.panel, DetailPanel::Graph);
    }

    #[test]
    fn the_overview_fits_the_whole_graph() {
        let bounds = Rect::from_min_size(pos2(0.0, 0.0), vec2(1000.0, 2000.0));
        let saved = serde_json::to_value(fitted(vec2(332.0, 532.0), bounds).unwrap()).unwrap();
        // (532 - 32) / 2000: the height decides.
        assert_eq!(saved["zoom"], 0.25);
        assert_eq!(saved["pan"][0], (332.0 - 250.0) / 2.0);
        // A small graph is not blown up past 100%.
        let small = Rect::from_min_size(pos2(0.0, 0.0), vec2(100.0, 100.0));
        let saved = serde_json::to_value(fitted(vec2(332.0, 532.0), small).unwrap()).unwrap();
        assert_eq!(saved["zoom"], 1.0);
    }

    #[test]
    fn the_main_graph_is_placed_hidden_then_centred() {
        let mut main = MainGraph::default();
        main.reset(Some(7));
        assert_eq!(main.selection, Some(7));
        assert_eq!(main.selected(Some(0x1004), 0x1000), None);
        main.frames = 1;
        assert_eq!(main.selected(Some(0x1004), 0x1000), Some(0x1004));
        assert_eq!(main.selected(None, 0x1000), Some(0x1000));
        main.frames = 2;
        assert_eq!(main.selected(None, 0x1000), None);
        // The viewport starts at 100%, placed.
        let saved = serde_json::to_value(main.viewport.snapshot()).unwrap();
        assert_eq!(saved["zoom"], 1.0);
        assert_eq!(saved["fitted"], true);
    }

    /// The texts `tab.panes_with` paints in a window `width` wide.
    fn draw(ctx: &egui::Context, tab: &mut Tab, width: f32, inspector: Fit) -> Vec<String> {
        let input = egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(width, 700.0))),
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| tab.panes_with(ui, inspector));
        output.textures_delta.clear();
        output
            .shapes
            .iter()
            .filter_map(|shape| match &shape.shape {
                egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_main_graph_draws_at_full_size_on_the_cursor() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut tab = opened();
        tab.details.graph = Document::Ready(Ok(main_graph()));
        tab.state.view.as_mut().unwrap().selected_instruction = Some(0x1014);
        tab.toggle_graph_main();
        let fit = Fit::Shown {
            width: 300.0,
            max: 300.0,
        };
        let mut texts = Vec::new();
        for _ in 0..4 {
            texts = draw(&ctx, &mut tab, 1000.0, fit);
        }
        assert!(texts.iter().any(|text| text == "Graph"), "{texts:?}");
        assert!(texts.iter().any(|text| text == "Pseudocode"), "{texts:?}");
        assert!(
            !texts.iter().any(|text| text.contains("lines")),
            "{texts:?}"
        );
        let saved = serde_json::to_value(tab.panes.main_graph.viewport.snapshot()).unwrap();
        assert_eq!(saved["zoom"], 1.0);
        assert_eq!(tab.panes.main_graph.frames, 2);
        // Centred: the cursor's block is in the middle of the canvas, so
        // the pan is not where the hidden first frame left it.
        assert_ne!(saved["pan"][1], 0.0);
        // Back to the pseudocode: its header again.
        tab.toggle_graph_main();
        let texts = draw(&ctx, &mut tab, 1000.0, fit);
        let header = texts.iter().position(|text| text == "Pseudocode");
        assert!(header.is_some(), "{texts:?}");
        // Its Graph action follows the title (and its Inferred badge).
        assert_eq!(
            texts.get(header.unwrap() + 2).map(String::as_str),
            Some("Graph")
        );
        assert!(texts.iter().any(|text| text == "Decompiling…"), "{texts:?}");
    }

    /// At every inspector width the layout allows, from its minimum up,
    /// each text of the panes is drawn whole inside its clip (no heading
    /// loses its first letters under the code pane, none is cut at the far
    /// edge), and the code pane ends where the inspector begins.
    #[test]
    fn headings_are_whole_at_every_inspector_width() {
        use crate::pane_layout::{INSPECTOR_DEFAULT, INSPECTOR_MIN};
        for width in [INSPECTOR_MIN, 260.0, 300.0, 314.0, INSPECTOR_DEFAULT] {
            for window in [tokens::MIN_CENTER + width, 1000.0] {
                let ctx = egui::Context::default();
                crate::theme::install(&ctx);
                let mut tab = opened();
                tab.state.view.as_mut().unwrap().disasm_source =
                    Some(crate::worker::DisasmSource::PinnedGraph);
                let fit = Fit::Shown { width, max: width };
                let input = || egui::RawInput {
                    screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(window, 700.0))),
                    ..Default::default()
                };
                let mut texts = Vec::new();
                for _ in 0..3 {
                    let mut output = ctx.run_ui(input(), |ui| tab.panes_with(ui, fit));
                    output.textures_delta.clear();
                    texts = output
                        .shapes
                        .iter()
                        .filter_map(|shape| match &shape.shape {
                            egui::Shape::Text(text) => Some((
                                text.galley.text().to_owned(),
                                text.visual_bounding_rect(),
                                shape.clip_rect,
                            )),
                            _ => None,
                        })
                        .collect();
                }
                let left = window - width;
                let headings = texts
                    .iter()
                    .filter(|(text, ..)| text == "Disassembly")
                    .count();
                assert_eq!(headings, 2, "{width} in {window}: the tab and the header");
                for (text, rect, clip) in &texts {
                    assert!(
                        rect.left() >= clip.left() - 0.5 && rect.right() <= clip.right() + 0.5,
                        "{width} in {window}: {text:?} at {:?} is cut by {:?}",
                        rect.x_range(),
                        clip.x_range()
                    );
                    // The function header spans both panes.
                    if clip.width() >= window - 0.5 {
                        continue;
                    }
                    if rect.left() < left {
                        assert!(clip.right() <= left + 0.5, "{width} in {window}: {text:?}");
                    } else {
                        assert!(clip.left() >= left - 0.5, "{width} in {window}: {text:?}");
                    }
                }
            }
        }
    }

    #[test]
    fn the_disassembly_sits_on_the_code_background() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut tab = opened();
        let fit = Fit::Shown {
            width: 300.0,
            max: 300.0,
        };
        let input = || egui::RawInput {
            screen_rect: Some(Rect::from_min_size(pos2(0.0, 0.0), vec2(1000.0, 700.0))),
            ..Default::default()
        };
        let mut found = false;
        for _ in 0..2 {
            let mut output = ctx.run_ui(input(), |ui| tab.panes_with(ui, fit));
            output.textures_delta.clear();
            found = output.shapes.iter().any(|shape| matches!(
                &shape.shape,
                egui::Shape::Rect(rect)
                    if rect.fill == palette().bg_code && rect.rect.left() >= 690.0 && rect.rect.right() >= 999.0
            ));
        }
        assert!(found, "no code background under the disassembly");
    }
}
