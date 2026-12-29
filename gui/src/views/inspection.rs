// theme-lint: 0
//! The inspector's view list and its list panes: References (Callers,
//! Callees, Xrefs in [`super::xrefs`] and the Calls tree in
//! [`super::calls`]) and Strings, as dense tables with keyboard rows. The
//! Hex view is in [`super::hex`] and the annotation editor in
//! [`super::annotation`]; both are re-exported here. Classes and Globals
//! are in [`super::classes`] and [`super::globals`].

use std::time::{Duration, Instant};

use egui::{Align, Key, Layout, Modifiers, Ui};
use egui_extras::Column;
use serde::{Deserialize, Serialize};

use super::style;
use crate::item_menu::{ItemAction, ItemTarget, item_menu};
use crate::mcp::tools::{
    ReferenceDirection, ReferencePage, ReferenceRow, Status, StringPage, StringRow,
};
use crate::mcp::xrefs::{Users, XrefTarget};
use crate::overview::{Col, Measure, cell, error_line, status_badge, warning_line};
use crate::remote::Remote;
use crate::theme::{fonts, palette, text, tokens, widgets};
use crate::worker::Worker;
use crate::worker::xrefs::{Lookup, LookupFn, read_strings, read_users};

pub use super::annotation::{AnnotationAction, AnnotationEditor};
pub use super::hex::hex;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum DetailPanel {
    #[default]
    Disassembly,
    References,
    Strings,
    Hex,
    Graph,
    Ir,
    Ssa,
    Hir,
    Overview,
    Search,
    Bookmarks,
    /// The binary's annotations by who changed them last
    /// ([`super::changes`]).
    Changes,
    /// C++ classes from RTTI and vtables, Objective-C classes and Swift
    /// types ([`super::classes`]).
    Classes,
    /// The globals the open function uses and the data symbols, with what
    /// the engine says of each ([`super::globals`]).
    Globals,
    /// This build compared with another open tab's ([`super::diff`]).
    Diff,
    /// Stored structs, unions, enums, typedefs, signatures and variable
    /// types, with the declaration editor ([`super::types`]).
    Types,
    /// Live debugging through the engine's `debug_*` tools ([`super::debug`]).
    Debug,
}

impl DetailPanel {
    /// Every inspector pane with its label, in tab order.
    pub const ALL: [(DetailPanel, &'static str); 17] = [
        (DetailPanel::Disassembly, "Disassembly"),
        (DetailPanel::References, "References"),
        (DetailPanel::Strings, "Strings"),
        (DetailPanel::Hex, "Hex"),
        (DetailPanel::Graph, "Graph"),
        (DetailPanel::Ir, "IR"),
        (DetailPanel::Ssa, "SSA"),
        (DetailPanel::Hir, "HIR"),
        (DetailPanel::Overview, "Overview"),
        (DetailPanel::Search, "Search"),
        (DetailPanel::Bookmarks, "Bookmarks"),
        (DetailPanel::Changes, "Changes"),
        (DetailPanel::Classes, "Classes"),
        (DetailPanel::Globals, "Globals"),
        (DetailPanel::Diff, "Diff"),
        (DetailPanel::Types, "Types"),
        (DetailPanel::Debug, "Debug"),
    ];

    pub fn label(self) -> &'static str {
        Self::ALL
            .iter()
            .find(|(panel, _)| *panel == self)
            .map_or("", |(_, label)| label)
    }
}

/// The inspector's views as one dense row of square tabs, sized and
/// marked like the file tab strip. Views that do not fit go into a "»"
/// menu at the end of the row instead of wrapping onto a second row.
pub fn panel_tabs(ui: &mut Ui, active: &mut DetailPanel) {
    panel_tabs_with(ui, active, &[]);
}

/// [`panel_tabs`] without the `hidden` views (a view with nothing to
/// show for this binary, such as HIR when the engine keeps none). The
/// active view is always shown.
pub fn panel_tabs_with(ui: &mut Ui, active: &mut DetailPanel, hidden: &[DetailPanel]) {
    let shown = shown_panels(*active, hidden);
    if let Some(panel) = style::view_tabs(ui, "inspector_views", &shown, *active) {
        *active = panel;
    }
    ui.add_space(tokens::S1);
}

/// The views on the tab row: all but `hidden`, the active one kept.
pub fn shown_panels(
    active: DetailPanel,
    hidden: &[DetailPanel],
) -> Vec<(DetailPanel, &'static str)> {
    DetailPanel::ALL
        .into_iter()
        .filter(|(panel, _)| *panel == active || !hidden.contains(panel))
        .collect()
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ByteRange {
    pub address: u64,
    pub length: usize,
}

impl ByteRange {
    pub const PREVIEW_LENGTH: usize = 64;

    pub fn new(address: u64, length: u64) -> Self {
        Self {
            address,
            length: length.clamp(1, 256) as usize,
        }
    }
}

pub enum Action {
    GoTo {
        address: u64,
        function: Option<u64>,
    },
    SelectGraphInstruction(u64),
    ShowBytes(ByteRange),
    /// The References view's sub tab: Callers, Callees, Xrefs or Calls.
    ReferenceMode(RefMode),
    SearchStrings,
    Page(usize),
    RetryHex,
    /// Show the cross-references to a target in the References view,
    /// with what to call it (a string's text, a name).
    Xrefs(XrefTarget, Option<String>),
    /// An item menu entry for the tab to carry out.
    Item(ItemAction, ItemTarget),
}

/// The References view's sub tabs.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RefMode {
    #[default]
    Callers,
    Callees,
    Xrefs,
    /// Data flow ([`super::flow`]).
    Flow,
    /// The call tree ([`super::calls`]).
    Calls,
}

impl RefMode {
    pub const ALL: [RefMode; 5] = [
        RefMode::Callers,
        RefMode::Callees,
        RefMode::Xrefs,
        RefMode::Flow,
        RefMode::Calls,
    ];

    pub fn label(self) -> &'static str {
        match self {
            RefMode::Callers => "Callers",
            RefMode::Callees => "Callees",
            RefMode::Xrefs => "Xrefs",
            RefMode::Flow => "Flow",
            RefMode::Calls => "Calls",
        }
    }

    pub fn direction(self) -> Option<ReferenceDirection> {
        match self {
            RefMode::Callers => Some(ReferenceDirection::Callers),
            RefMode::Callees => Some(ReferenceDirection::Callees),
            RefMode::Xrefs | RefMode::Flow | RefMode::Calls => None,
        }
    }
}

/// A single in-flight request per list. New pages leave the visible rows in place.
pub struct Paged<T> {
    rows: Vec<T>,
    status: Option<Status>,
    total: Option<usize>,
    warnings: Vec<String>,
    pending: Option<usize>,
    next: Option<usize>,
    error: Option<(usize, String)>,
}

impl<T> Default for Paged<T> {
    fn default() -> Self {
        Self {
            rows: Vec::new(),
            status: None,
            total: None,
            warnings: Vec::new(),
            pending: None,
            next: None,
            error: None,
        }
    }
}

pub struct Page<T> {
    rows: Vec<T>,
    status: Status,
    total: Option<usize>,
    next: Option<usize>,
    warnings: Vec<String>,
}

impl From<ReferencePage> for Page<ReferenceRow> {
    fn from(page: ReferencePage) -> Self {
        Self {
            rows: page.rows,
            status: page.status,
            total: page.total,
            next: page.next_offset,
            warnings: page.warnings,
        }
    }
}

impl From<StringPage> for Page<StringRow> {
    fn from(page: StringPage) -> Self {
        Self {
            rows: page.rows,
            status: page.status,
            total: page.total,
            next: page.next_offset,
            warnings: page.warnings,
        }
    }
}

impl<T> Paged<T> {
    pub fn unrequested(&self) -> bool {
        self.pending.is_none() && !self.first_reply_ready()
    }

    pub fn first_reply_ready(&self) -> bool {
        self.status.is_some() || self.error.is_some()
    }

    pub fn start(&mut self, offset: usize) -> bool {
        if self.pending.is_some() {
            return false;
        }
        self.pending = Some(offset);
        self.error = None;
        true
    }

    pub fn finish(&mut self, offset: usize, result: Result<Page<T>, String>) {
        if self.pending != Some(offset) {
            return;
        }
        self.pending = None;
        match result {
            Ok(page) => {
                if offset == 0 {
                    self.rows.clear();
                    self.warnings.clear();
                }
                self.rows.extend(page.rows);
                if offset == 0 || self.status.is_none() || page.status != Status::Complete {
                    self.status = Some(page.status);
                }
                self.total = page.total.or(self.total);
                self.next = page.next.filter(|&next| next > offset);
                for warning in page.warnings {
                    if !self.warnings.contains(&warning) {
                        self.warnings.push(warning);
                    }
                }
                if page.next.is_some() && self.next.is_none() {
                    self.warnings
                        .push("The server returned a non-advancing page offset.".into());
                }
            }
            Err(message) => self.error = Some((offset, message)),
        }
    }

    pub fn rows(&self) -> &[T] {
        &self.rows
    }

    pub fn total(&self) -> Option<usize> {
        self.total
    }

    /// The offset of the next page, while there is one.
    pub fn next(&self) -> Option<usize> {
        self.next
    }

    pub fn pending(&self) -> bool {
        self.pending.is_some()
    }

    /// Every page is in: no next page, none in flight, no failed one.
    pub fn complete(&self) -> bool {
        self.first_reply_ready() && self.next.is_none() && self.pending.is_none()
    }

    /// The offset of the next page to ask for now, when the last row
    /// drawn is near the end of the rows loaded ([`widgets::wants_more`])
    /// and no page is in flight or failed.
    pub fn wants_page(&self, last_drawn: Option<usize>) -> Option<usize> {
        let next = self.next?;
        let last = last_drawn?;
        (self.pending.is_none()
            && self.error.is_none()
            && widgets::wants_more(last, self.rows.len(), self.total))
        .then_some(next)
    }

    /// The count line: status (when not complete), "N of M", a spinner
    /// while a page loads; an error with Retry. Returns Retry's page.
    fn status_line(&self, ui: &mut Ui, what: (&str, &str)) -> Option<Action> {
        let mut action = None;
        ui.horizontal_wrapped(|ui| {
            if let Some(status) = &self.status {
                if *status != Status::Complete {
                    status_badge(ui, status, &self.warnings.join("\n"));
                } else if !self.warnings.is_empty() {
                    ui.label(
                        text::caption(format!("{} Warnings", text::WARN_GLYPH))
                            .color(palette().warn),
                    )
                    .on_hover_text(self.warnings.join("\n"));
                }
                ui.label(text::caption(count_line(self.rows.len(), self.total, what)));
            }
            if self.pending.is_some() {
                ui.spinner();
            }
        });
        if let Some((offset, message)) = &self.error {
            ui.horizontal(|ui| {
                error_line(ui, message);
                if ui.add(widgets::small_action("Retry")).clicked() {
                    action = Some(Action::Page(*offset));
                }
            });
        }
        action
    }

    pub fn diagnostics(&self, ui: &mut Ui, label: &str) {
        if self.first_reply_ready() || self.pending.is_some() {
            widgets::rule(ui);
            ui.horizontal(|ui| {
                widgets::subheader(ui, label);
                if let Some(status) = &self.status {
                    status_badge(ui, status, "");
                }
                if self.pending.is_some() {
                    ui.spinner();
                }
            });
            if let Some((_, error)) = &self.error {
                error_line(ui, error);
            }
            for warning in &self.warnings {
                warning_line(ui, warning);
            }
        }
    }
}

/// "12 callers", "256 of 13,193 strings": loaded rows of the total, with
/// the noun's plural.
pub fn count_line(loaded: usize, total: Option<usize>, (one, many): (&str, &str)) -> String {
    match total.filter(|&total| total > loaded) {
        Some(total) => format!(
            "{} of {}",
            text::grouped(loaded as u64),
            text::counted(total, one, many)
        ),
        None => text::counted(loaded, one, many),
    }
}

// ---- Lists: shared rows, keys and table -------------------------------------

/// What the inspector lists need from the tab.
pub struct ListContext<'a> {
    /// The display name of the function (or global) at an address.
    pub names: &'a dyn Fn(u64) -> Option<String>,
    /// Hex digits of a listing address.
    pub addr_width: usize,
    /// The inspector has the keyboard: the arrows move the list's row.
    pub focused: bool,
    /// Enter and X taken by the menus' shortcuts (the macOS menu bar has
    /// X) while the list had the keyboard: they act on the list's row.
    pub queued: &'a [ListKey],
}

/// A key a list acts on while its pane has the keyboard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListKey {
    Up,
    Down,
    PageUp,
    PageDown,
    Home,
    End,
    /// Enter: follow the row.
    Follow,
    /// X: the row's cross-references.
    Xrefs,
}

impl ListKey {
    const KEYS: [(Key, ListKey); 8] = [
        (Key::ArrowUp, ListKey::Up),
        (Key::ArrowDown, ListKey::Down),
        (Key::PageUp, ListKey::PageUp),
        (Key::PageDown, ListKey::PageDown),
        (Key::Home, ListKey::Home),
        (Key::End, ListKey::End),
        (Key::Enter, ListKey::Follow),
        (Key::X, ListKey::Xrefs),
    ];

    /// The row the key moves to among `len` rows, `page` a page; `None`
    /// for Enter and X, or no rows. With no row yet, the keys start at the
    /// first (End at the last).
    pub fn step(self, current: Option<usize>, len: usize, page: usize) -> Option<usize> {
        let last = len.checked_sub(1)?;
        let page = page.max(1);
        Some(match (self, current) {
            (Self::Follow | Self::Xrefs, _) => return None,
            (Self::Home, _) => 0,
            (Self::End, _) => last,
            (_, None) => 0,
            (Self::Up, Some(at)) => at.min(last).saturating_sub(1),
            (Self::Down, Some(at)) => at.saturating_add(1).min(last),
            (Self::PageUp, Some(at)) => at.min(last).saturating_sub(page),
            (Self::PageDown, Some(at)) => at.saturating_add(page).min(last),
        })
    }
}

/// This frame's keys for a list drawn with `cx`: its own keys
/// ([`list_keys`]) and the Enter and X the menus took for it.
pub fn context_keys(ui: &Ui, cx: &ListContext) -> Vec<ListKey> {
    let mut keys = list_keys(ui, cx.focused);
    if cx.focused {
        keys.extend_from_slice(cx.queued);
    }
    keys
}

/// This frame's list keys, taken from egui so nothing else acts on them.
/// Only while the list's pane has the keyboard and nothing else does: no
/// text field or widget focus, no open menu, the pointer not over a
/// window.
pub fn list_keys(ui: &Ui, focused: bool) -> Vec<ListKey> {
    let ctx = ui.ctx();
    if !focused || !keys_free(ctx) {
        return Vec::new();
    }
    ctx.input_mut(|input| {
        let mut keys = Vec::new();
        for (key, list_key) in ListKey::KEYS {
            while input.consume_key(Modifiers::NONE, key) {
                keys.push(list_key);
            }
        }
        keys
    })
}

/// Nothing else has the keyboard: no text field or widget focus, no open
/// menu, the pointer not over a window.
pub(crate) fn keys_free(ctx: &egui::Context) -> bool {
    let over_window = ctx
        .pointer_hover_pos()
        .and_then(|at| ctx.layer_id_at(at))
        .is_some_and(|layer| layer.order == egui::Order::Middle);
    !egui::Popup::is_any_open(ctx)
        && !over_window
        && ctx.memory(|memory| memory.focused().is_none())
}

/// The selected row of a list and what the keys did with it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ListState {
    pub selected: Option<usize>,
    /// Rows a page, from the last frame drawn.
    pub page: usize,
    /// Scroll this row into view next frame.
    pub scroll_to: Option<usize>,
}

/// What the keys asked of a list beyond moving its row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListCommand {
    Follow(usize),
    Xrefs(usize),
}

impl ListState {
    /// Apply `keys` to a list of `len` rows: move the row (and scroll it
    /// into view), or return Enter or X on the selected row.
    pub fn apply(&mut self, keys: &[ListKey], len: usize) -> Option<ListCommand> {
        let mut command = None;
        for &key in keys {
            match key {
                ListKey::Follow => command = self.selected.map(ListCommand::Follow),
                ListKey::Xrefs => command = self.selected.map(ListCommand::Xrefs),
                _ => {
                    if let Some(row) = key.step(self.selected, len, self.page) {
                        self.selected = Some(row);
                        self.scroll_to = Some(row);
                    }
                }
            }
        }
        self.selected = self.selected.filter(|&row| row < len);
        command
    }
}

/// One column of a list: its header, whether it holds numbers (right
/// aligned), whether a click on the header sorts by it, and its width.
#[derive(Clone, Copy)]
pub struct ListColumn {
    pub label: &'static str,
    pub numeric: bool,
    pub sortable: bool,
    pub col: Col,
}

impl ListColumn {
    pub fn new(label: &'static str, col: Col) -> Self {
        Self {
            label,
            numeric: false,
            sortable: false,
            col,
        }
    }

    pub fn numeric(self) -> Self {
        Self {
            numeric: true,
            ..self
        }
    }

    pub fn sortable(self) -> Self {
        Self {
            sortable: true,
            ..self
        }
    }
}

/// What happened in a list this frame.
#[derive(Default)]
pub struct ListOutput {
    /// The first and last rows drawn.
    pub first: Option<usize>,
    pub last: Option<usize>,
    pub clicked: Option<usize>,
    pub double_clicked: Option<usize>,
    /// An item menu entry picked on a row (Select on the right-click).
    pub picked: Option<(ItemAction, ItemTarget, usize)>,
}

/// A dense list in the classic look: ROW pitch, CAPTION headers (sortable
/// ones with ▲/▼), select and hover fills, `rows` rows (rows `loaded`
/// says are not in yet draw "…"). Columns that do not fit leave, optional
/// ones first. `draw` draws one cell (row, column index into `columns`);
/// `target` is a row's item menu target.
#[allow(clippy::too_many_arguments)]
pub fn list_table(
    ui: &mut Ui,
    id: impl egui::AsIdSalt,
    columns: &[ListColumn],
    rows: usize,
    state: &mut ListState,
    sort: Option<&mut widgets::Sort>,
    loaded: impl Fn(usize) -> bool,
    target: impl Fn(usize) -> Option<ItemTarget>,
    draw: impl FnMut(&mut Ui, usize, usize),
) -> ListOutput {
    list_table_with(
        ui, id, columns, rows, state, sort, loaded, target, draw, None,
    )
}

/// A list's own row menu entries (drawn for a row) and the width they
/// need.
pub type RowMenu<'a> = (&'a mut dyn FnMut(&mut Ui, usize), f32);

/// [`list_table`] whose row menu starts with the list's own entries:
/// `menu` draws them for a row (above a rule and the item menu entries),
/// with the width they need.
#[allow(clippy::too_many_arguments)]
pub fn list_table_with(
    ui: &mut Ui,
    id: impl egui::AsIdSalt,
    columns: &[ListColumn],
    rows: usize,
    state: &mut ListState,
    mut sort: Option<&mut widgets::Sort>,
    loaded: impl Fn(usize) -> bool,
    target: impl Fn(usize) -> Option<ItemTarget>,
    mut draw: impl FnMut(&mut Ui, usize, usize),
    mut menu: Option<RowMenu<'_>>,
) -> ListOutput {
    let mut out = ListOutput::default();
    if rows == 0 {
        return out;
    }
    let specs: Vec<Col> = columns.iter().map(|column| column.col).collect();
    // Fixed columns whole, flexible ones share the rest (cut with "…");
    // optional ones leave only when even that does not fit.
    let widths = crate::overview::layout_columns(ui, &specs);
    let body_bottom = ui.max_rect().bottom();
    let mut table = widgets::table(ui, id)
        .resizable(false)
        .vscroll(true)
        .min_scrolled_height(0.0)
        .auto_shrink([false, false]);
    for &(_, width) in &widths {
        table = table.column(Column::exact(width).clip(true));
    }
    if let Some(row) = state.scroll_to.take().filter(|&row| row < rows) {
        table = table.scroll_to_row(row, None);
    }
    let selected = state.selected;
    let mut body_top = None::<f32>;
    table
        .header(tokens::ROW, |mut header| {
            for &(index, _) in &widths {
                let column = columns[index];
                header.col(|ui| {
                    let sort = if column.sortable {
                        sort.as_deref_mut()
                    } else {
                        None
                    };
                    let response =
                        widgets::column_header(ui, column.label, index, sort, column.numeric);
                    if index == 0 && widths.len() < columns.len() {
                        let hidden: Vec<&str> = (0..columns.len())
                            .filter(|i| !widths.iter().any(|&(shown, _)| shown == *i))
                            .map(|i| columns[i].label)
                            .collect();
                        response.on_hover_text(format!(
                            "Widen the inspector to show {}",
                            hidden.join(", ")
                        ));
                    }
                });
            }
        })
        .body(|body| {
            body.rows(tokens::ROW, rows, |mut row| {
                let index = row.index();
                out.first = Some(out.first.map_or(index, |first: usize| first.min(index)));
                out.last = Some(out.last.map_or(index, |last: usize| last.max(index)));
                if !loaded(index) {
                    row.col(|ui| {
                        body_top.get_or_insert(ui.max_rect().top());
                        ui.label(text::caption(text::ELLIPSIS));
                    });
                    return;
                }
                row.set_selected(selected == Some(index));
                for &(column, _) in &widths {
                    row.col(|ui| draw(ui, index, column));
                }
                let response = row.response();
                body_top.get_or_insert(response.rect.top());
                match menu.as_mut() {
                    Some((menu, width)) => {
                        let target = target(index);
                        if let Some(picked) =
                            row_menu(&response, target.as_ref(), *width, |ui| menu(ui, index))
                            && let Some(target) = target
                        {
                            out.picked = Some((picked, target, index));
                        }
                    }
                    None => {
                        if let Some(target) = target(index)
                            && let Some(picked) = item_menu(&response, &target)
                        {
                            out.picked = Some((picked, target, index));
                        }
                    }
                }
                if response.double_clicked() {
                    out.double_clicked = Some(index);
                } else if response.clicked() {
                    out.clicked = Some(index);
                }
            });
        });
    if let Some(top) = body_top {
        state.page = (((body_bottom - top) / tokens::ROW).floor() as usize).max(1);
    }
    out
}

/// A row menu: the list's own entries (`own`), then, under a rule, the
/// item menu entries for `target`. A right-click selects first, as
/// [`item_menu`] does.
fn row_menu(
    response: &egui::Response,
    target: Option<&ItemTarget>,
    own_width: f32,
    own: impl FnOnce(&mut Ui),
) -> Option<ItemAction> {
    let mut picked = None;
    let width = target.map_or(0.0, |target| {
        crate::item_menu::menu_width(&response.ctx, target)
    });
    egui::Popup::context_menu(response)
        .width(width.max(own_width))
        .show(|ui| {
            own(ui);
            if let Some(target) = target {
                widgets::rule(ui);
                picked = crate::item_menu::menu_items(ui, target);
            }
        });
    picked.or(response.secondary_clicked().then_some(ItemAction::Select))
}

/// A list's rows after a click, a double-click or a right-click: the
/// selection follows, and the row to follow (double-click) is returned.
pub fn take_pointer(state: &mut ListState, out: &ListOutput) -> Option<usize> {
    if let Some(index) = out.clicked.or(out.double_clicked) {
        state.selected = Some(index);
    }
    if let Some((ItemAction::Select, _, index)) = &out.picked {
        state.selected = Some(*index);
    }
    out.double_clicked
}

/// Hex digits for a list's addresses: the binary's width (as the
/// functions table pads), widened for a larger address in the rows.
pub fn list_digits(base: usize, largest: Option<u64>) -> usize {
    let needed = largest.map_or(0, |address| {
        (64 - address.leading_zeros()).div_ceil(4) as usize
    });
    base.max(needed).max(1)
}

/// A function's name for a list: the tab's display name (annotation,
/// demangled symbol), else the engine's, else `sub_<address>`.
pub fn function_name(cx: &ListContext<'_>, address: u64, engine: Option<&str>) -> String {
    (cx.names)(address)
        .or_else(|| engine.filter(|name| !name.is_empty()).map(str::to_owned))
        .unwrap_or_else(|| format!("sub_{address:x}"))
}

/// A name with a muted suffix on one baseline: `sub_100000790 · tail jump`.
pub fn name_with_suffix(
    ui: &Ui,
    name: &str,
    suffix: Option<&str>,
    color: egui::Color32,
) -> egui::text::LayoutJob {
    let code = text::code_font(ui.style());
    match suffix {
        Some(suffix) => text::baseline_job(&[
            (name, code, color),
            (
                &format!(" · {suffix}"),
                fonts::caption(),
                palette().text_muted,
            ),
        ]),
        None => text::baseline_job(&[(name, code, color)]),
    }
}

// ---- References: Callers and Callees ----------------------------------------

/// The References view's sub tabs: Callers, Callees, Xrefs, Calls.
pub fn reference_modes(ui: &mut Ui, mode: RefMode) -> Option<Action> {
    let mut action = None;
    ui.horizontal(|ui| {
        for choice in RefMode::ALL {
            if widgets::sub_tab(ui, mode == choice, choice.label()).clicked() {
                action = Some(Action::ReferenceMode(choice));
            }
        }
        ui.label(text::caption("Inferred").color(palette().inferred))
            .on_hover_text("References come from decoded direct transfers and operands");
    });
    action
}

/// Callers or Callees of the open function as a table: Address, Name (with
/// the transfer kind when not a call) and Sites. Pages come by themselves
/// near the end; Enter or a double-click follows the row, a right-click
/// opens the item menu.
pub fn references_with(
    ui: &mut Ui,
    page: &Paged<ReferenceRow>,
    direction: ReferenceDirection,
    function: Option<u64>,
    list: &mut ListState,
    cx: &ListContext<'_>,
) -> Option<Action> {
    let Some(function) = function else {
        widgets::empty_state(ui, "Select a function to see its references.", None);
        return None;
    };
    let noun = match direction {
        ReferenceDirection::Callers => ("caller", "callers"),
        ReferenceDirection::Callees => ("callee", "callees"),
    };
    let mut action = page.status_line(ui, noun);
    if page.rows.is_empty() {
        if page.status.as_ref().is_some_and(Status::has_answer) {
            let message = if page.status == Some(Status::Complete) {
                format!("No {} found.", noun.1)
            } else {
                format!(
                    "No {} found. The index is partial, so this is not evidence of none.",
                    noun.1
                )
            };
            widgets::empty_state(ui, &message, None);
        } else if page.pending.is_some() {
            ui.spinner();
        }
        return action;
    }
    let keys = context_keys(ui, cx);
    let command = list.apply(&keys, page.rows.len());
    let measure = Measure::new(ui);
    let digits = list_digits(
        cx.addr_width,
        page.rows
            .iter()
            .flat_map(|row| {
                row.address
                    .into_iter()
                    .chain(row.call_sites.iter().copied())
            })
            .max(),
    );
    let names: Vec<(String, Option<String>)> = page
        .rows
        .iter()
        .map(|row| reference_name(cx, row))
        .collect();
    let widest_name = names
        .iter()
        .map(|(name, kind)| name.chars().count() + kind.as_ref().map_or(0, |k| k.len() + 3))
        .max()
        .unwrap_or(8);
    let sites = measure.mono(digits).max(measure.caption(ui, "99 sites"));
    let columns = [
        ListColumn::new(
            "Address",
            Col::fixed(measure.mono(digits).max(measure.caption(ui, "Address"))),
        ),
        ListColumn::new(
            "Name",
            Col::flex(measure.mono(widest_name), measure.mono(10)),
        ),
        ListColumn::new("Sites", Col::fixed(sites).optional(1)),
    ];
    let mut site_pick = None;
    let out = list_table(
        ui,
        ("references", direction == ReferenceDirection::Callers),
        &columns,
        page.rows.len(),
        list,
        None,
        |_| true,
        |index| {
            let entry = &page.rows[index];
            let address = entry.address?;
            let name = names[index].0.clone();
            Some(if entry.navigable {
                ItemTarget::Function { address, name }
            } else {
                ItemTarget::Name {
                    address: Some(address),
                    name,
                }
            })
        },
        |ui, index, column| {
            let entry = &page.rows[index];
            let (name, kind) = &names[index];
            match column {
                0 => {
                    if let Some(address) = entry.address {
                        let (color, hover) = if entry.navigable {
                            (palette().observed, text::addr(address))
                        } else {
                            (
                                palette().observed_bytes,
                                format!("{}: an import slot, not code", text::addr(address)),
                            )
                        };
                        cell(
                            ui,
                            text::code(text::addr_col(address, digits)).color(color),
                            Some(&hover),
                        );
                    }
                }
                1 => {
                    let color = if entry.annotated_name.is_some() {
                        palette().comment
                    } else {
                        palette().code_text
                    };
                    let job = name_with_suffix(ui, name, kind.as_deref(), color);
                    cell(ui, job, Some(&reference_tip(entry, name, kind.as_deref())));
                }
                _ => {
                    if let Some(site) = call_site_cell(ui, entry, digits) {
                        site_pick = Some((site, index));
                    }
                }
            }
        },
    );
    let follow_row = |index: usize| -> Option<Action> {
        let entry = page.rows.get(index)?;
        Some(match direction {
            // A caller: the call site in it, else its entry.
            ReferenceDirection::Callers => {
                let caller = entry.address.filter(|_| entry.navigable);
                match entry.call_sites.first() {
                    Some(&site) => Action::GoTo {
                        address: site,
                        function: caller,
                    },
                    None => Action::GoTo {
                        address: entry.address?,
                        function: caller,
                    },
                }
            }
            // A callee: its entry (an import slot shows its bytes).
            ReferenceDirection::Callees => {
                let address = entry.address?;
                Action::GoTo {
                    address,
                    function: entry.navigable.then_some(address),
                }
            }
        })
    };
    if let Some(index) = take_pointer(list, &out) {
        action = follow_row(index).or(action);
    }
    if let Some((site, index)) = site_pick {
        list.selected = Some(index);
        let entry = &page.rows[index];
        action = Some(Action::GoTo {
            address: site,
            function: match direction {
                ReferenceDirection::Callers => entry.address.filter(|_| entry.navigable),
                ReferenceDirection::Callees => Some(function),
            },
        });
    }
    if let Some((picked, target, index)) = out.picked {
        action = match picked {
            ItemAction::Select => action,
            ItemAction::Follow => follow_row(index),
            _ => Some(Action::Item(picked, target)),
        };
    }
    match command {
        Some(ListCommand::Follow(index)) => action = follow_row(index).or(action),
        Some(ListCommand::Xrefs(index)) => {
            if let Some(address) = page.rows.get(index).and_then(|row| row.address) {
                action = Some(Action::Xrefs(
                    XrefTarget::Address(address),
                    Some(names[index].0.clone()),
                ));
            }
        }
        None => {}
    }
    if action.is_none()
        && let Some(offset) = page.wants_page(out.last)
    {
        action = Some(Action::Page(offset));
    }
    action
}

/// A reference row's name and its transfer kind when not a plain call:
/// the tab's display name for a function, the engine's for an import,
/// else `sub_<address>`; `tail_jump` reads "tail jump".
pub fn reference_name(cx: &ListContext<'_>, row: &ReferenceRow) -> (String, Option<String>) {
    let engine = row.annotated_name.as_deref().or(row.name.as_deref());
    let name = match row.address {
        Some(address) if row.navigable => function_name(cx, address, engine),
        Some(address) => engine
            .map(|name| strip_c_underscore(name).to_owned())
            .or_else(|| row.library.clone())
            .unwrap_or_else(|| format!("slot_{address:x}")),
        None => engine
            .map(str::to_owned)
            .or_else(|| row.library.clone())
            .unwrap_or_default(),
    };
    let kind = row
        .via
        .as_deref()
        .filter(|kind| *kind != "call")
        .map(|kind| kind.replace('_', " "));
    (name, kind)
}

/// An import's Mach-O C symbol without its leading underscore.
fn strip_c_underscore(name: &str) -> &str {
    match name.strip_prefix('_') {
        Some(rest) if !rest.starts_with('_') && !rest.is_empty() => rest,
        _ => name,
    }
}

fn reference_tip(row: &ReferenceRow, name: &str, kind: Option<&str>) -> String {
    let mut tip = name.to_owned();
    if let Some(kind) = kind {
        tip.push_str(&format!(" · {kind}"));
    }
    if let (Some(_), Some(original)) = (&row.annotated_name, &row.name) {
        tip.push_str(&format!("\nEngine name {original}"));
    } else if let Some(original) = row.name.as_deref().filter(|raw| *raw != name) {
        tip.push_str(&format!("\nSymbol {original}"));
    }
    if let Some(library) = &row.library {
        tip.push_str(&format!("\n{library}"));
    }
    tip.push_str("\nInferred from decoded instructions");
    tip
}

/// The Sites cell: one site's address, or "N sites" with a menu of them.
/// Returns the site picked.
fn call_site_cell(ui: &mut Ui, row: &ReferenceRow, digits: usize) -> Option<u64> {
    let count = row.call_site_count.max(row.call_sites.len());
    match row.call_sites.as_slice() {
        [] => {
            if count != 0 {
                cell(
                    ui,
                    text::caption(text::counted(count, "site", "sites")),
                    Some("The engine left the site addresses out"),
                );
            }
            None
        }
        &[site] if count == 1 => {
            cell(
                ui,
                text::code(text::addr_col(site, digits)).color(palette().observed),
                Some(&format!("{}: the one site", text::addr(site))),
            );
            None
        }
        sites => {
            let label = text::counted(count, "site", "sites");
            let response = ui
                .add(widgets::small_action(&label))
                .on_hover_text("Show the sites");
            let mut selected = None;
            egui::Popup::menu(&response).show(|ui| {
                egui::ScrollArea::vertical()
                    .max_height(tokens::ROW * 14.0)
                    .show(ui, |ui| {
                        for &site in sites {
                            if ui
                                .add(widgets::action(&text::addr(site)).frame_when_inactive(false))
                                .clicked()
                            {
                                selected = Some(site);
                                ui.close();
                            }
                        }
                        if count > sites.len() {
                            ui.label(text::caption(format!(
                                "{} more not listed",
                                text::grouped((count - sites.len()) as u64)
                            )));
                        }
                    });
            });
            selected
        }
    }
}

// ---- Strings ----------------------------------------------------------------

/// The Strings table's columns, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StringColumn {
    Address,
    Offset,
    Length,
    Encoding,
    Section,
    Refs,
    Text,
}

impl StringColumn {
    pub const ALL: [StringColumn; 7] = [
        StringColumn::Address,
        StringColumn::Offset,
        StringColumn::Length,
        StringColumn::Encoding,
        StringColumn::Section,
        StringColumn::Refs,
        StringColumn::Text,
    ];

    pub fn label(self) -> &'static str {
        match self {
            StringColumn::Address => "Address",
            StringColumn::Offset => "Off",
            StringColumn::Length => "Len",
            StringColumn::Encoding => "Enc",
            StringColumn::Section => "Section",
            StringColumn::Refs => "Refs",
            StringColumn::Text => "String",
        }
    }

    fn of(index: usize) -> Self {
        Self::ALL[index.min(Self::ALL.len() - 1)]
    }
}

/// The engine's order of strings (by file offset): no page has to wait
/// for the others to be sorted.
pub const NATURAL_SORT: widgets::Sort = widgets::Sort {
    column: StringColumn::Offset as usize,
    descending: false,
};

/// How long the filter waits after the last key before it asks again.
pub const FILTER_DELAY: Duration = Duration::from_millis(300);

/// The Strings table: 256-row pages of `search_strings` as the table
/// scrolls, a filter, a mapped-only toggle, sorting and each shown
/// string's users (Refs, from `xrefs`).
pub struct StringTable {
    binary: Option<(u64, String)>,
    remote: Remote<(usize, Result<StringPage, String>)>,
    /// Rows mapped to an address only.
    pub mapped_only: bool,
    pub sort: widgets::Sort,
    pub list: ListState,
    /// The selected string, by file offset (it keeps its place when the
    /// order changes).
    selected: Option<u64>,
    users: Lookup<Users>,
    /// The shown order: indexes into the loaded rows.
    order: Vec<usize>,
    order_key: Option<OrderKey>,
    /// The filter text changed at this time; it applies after
    /// [`FILTER_DELAY`].
    edited: Option<Instant>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct OrderKey {
    rows: usize,
    sort: widgets::Sort,
    mapped_only: bool,
    users: u64,
}

impl Default for StringTable {
    fn default() -> Self {
        Self {
            binary: None,
            remote: Remote::default(),
            mapped_only: false,
            sort: NATURAL_SORT,
            list: ListState::default(),
            selected: None,
            users: Lookup::new(read_users as LookupFn<Users>),
            order: Vec::new(),
            order_key: None,
            edited: None,
        }
    }
}

/// The shown order of `rows`: unmapped rows left out when `mapped_only`,
/// sorted by `sort` (the engine's order for [`NATURAL_SORT`]). Strings
/// with no count yet sort after the counted ones.
pub fn string_order(
    rows: &[StringRow],
    sort: widgets::Sort,
    mapped_only: bool,
    users: &dyn Fn(&StringRow) -> Option<usize>,
) -> Vec<usize> {
    let mut order: Vec<usize> = (0..rows.len())
        .filter(|&index| !mapped_only || rows[index].address.is_some())
        .collect();
    if sort == NATURAL_SORT {
        return order;
    }
    let column = StringColumn::of(sort.column);
    order.sort_by(|&a, &b| {
        let (a, b) = (&rows[a], &rows[b]);
        let ordering = match column {
            StringColumn::Address => (a.address.is_none(), a.address, a.file_offset).cmp(&(
                b.address.is_none(),
                b.address,
                b.file_offset,
            )),
            StringColumn::Offset => a.file_offset.cmp(&b.file_offset),
            StringColumn::Length => a.byte_length.cmp(&b.byte_length),
            StringColumn::Encoding => a.encoding.cmp(&b.encoding),
            StringColumn::Section => a.section.cmp(&b.section),
            StringColumn::Refs => match (users(a), users(b)) {
                (Some(x), Some(y)) => x.cmp(&y),
                (Some(_), None) => std::cmp::Ordering::Less,
                (None, Some(_)) => std::cmp::Ordering::Greater,
                (None, None) => std::cmp::Ordering::Equal,
            },
            StringColumn::Text => a.text.cmp(&b.text),
        };
        let ordering = if sort.descending && column != StringColumn::Refs {
            ordering.reverse()
        } else if sort.descending {
            // Uncounted rows stay last either way.
            match (users(a), users(b)) {
                (Some(_), Some(_)) => ordering.reverse(),
                _ => ordering,
            }
        } else {
            ordering
        };
        ordering.then(a.file_offset.cmp(&b.file_offset))
    });
    order
}

/// How many rows the table spans: in the engine's order the known total
/// (rows not loaded yet show "…"); filtered or sorted, the rows loaded.
pub fn string_extent(shown: usize, loaded: usize, total: Option<usize>, natural: bool) -> usize {
    match total {
        Some(total) if natural => shown + total.saturating_sub(loaded),
        _ => shown,
    }
}

impl StringTable {
    /// Start over for a new binary: rows, users and the request in flight.
    fn select_binary(&mut self, generation: u64, binary_id: &str, page: &mut Paged<StringRow>) {
        if self
            .binary
            .as_ref()
            .is_some_and(|(g, id)| *g == generation && id == binary_id)
        {
            return;
        }
        self.binary = Some((generation, binary_id.to_owned()));
        self.remote.cancel();
        self.users.reset();
        self.order_key = None;
        self.selected = None;
        self.list = ListState::default();
        *page = Paged::default();
    }

    /// Ask for the page at `offset` of the strings matching `query`.
    pub fn request(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        binary_id: &str,
        query: &str,
        offset: usize,
        page: &mut Paged<StringRow>,
    ) {
        if offset == 0 {
            // A new query: its rows replace the old ones as they come.
            self.remote.cancel();
            *page = Paged::default();
            self.order_key = None;
            self.list.selected = None;
            self.selected = None;
        }
        if !page.start(offset) {
            return;
        }
        let binary_id = binary_id.to_owned();
        let query = query.to_owned();
        self.remote.request(ctx, worker, move |worker, current| {
            Ok((
                offset,
                read_strings(worker, &binary_id, &query, offset, current),
            ))
        });
    }

    fn receive(&mut self, page: &mut Paged<StringRow>) {
        match self.remote.poll() {
            Some(Ok((offset, result))) => page.finish(offset, result.map(Into::into)),
            // A read that never answered (its thread could not start or
            // stopped) fails the page waiting, which offers Retry.
            Some(Err(message)) => {
                if let Some(offset) = page.pending {
                    page.finish(offset, Err(message));
                }
            }
            None => {}
        }
    }

    /// The users of the string at `address`, once counted.
    fn users_of(&self, address: Option<u64>) -> Option<&Users> {
        self.users
            .get(address?)
            .and_then(|users| users.as_ref().ok())
    }

    fn refresh_order(&mut self, rows: &[StringRow]) {
        let key = OrderKey {
            rows: rows.len(),
            sort: self.sort,
            mapped_only: self.mapped_only,
            users: if StringColumn::of(self.sort.column) == StringColumn::Refs {
                self.users.revision()
            } else {
                0
            },
        };
        if self.order_key == Some(key) {
            return;
        }
        let users = |row: &StringRow| {
            row.address
                .and_then(|address| self.users.get(address))
                .and_then(|users| users.as_ref().ok())
                .map(|users| users.total)
        };
        self.order = string_order(rows, self.sort, self.mapped_only, &users);
        self.order_key = Some(key);
        // The selected string keeps its row.
        self.list.selected = self.selected.and_then(|offset| {
            self.order
                .iter()
                .position(|&index| rows[index].file_offset == offset)
        });
    }
}

/// What Strings needs from the tab besides its table.
pub struct StringsInput<'a> {
    /// The filter as typed.
    pub query: &'a mut String,
    /// The filter the rows answer (saved with the workspace).
    pub applied: &'a mut String,
    pub focus_search: bool,
    pub worker: &'a Worker,
    /// The open binary: generation and ID.
    pub binary: Option<(u64, &'a str)>,
}

fn empty_strings(page: &Paged<StringRow>, applied: &str) -> String {
    if !page.complete()
        || page.status != Some(Status::Complete)
        || !page.warnings.is_empty()
        || page.error.is_some()
        || page.total.is_some_and(|n| n > 0)
    {
        "No matches in the strings indexed so far.".to_owned()
    } else if applied.is_empty() {
        "No strings found.".to_owned()
    } else {
        format!(
            "No strings match \u{201c}{}\u{201d}.",
            text::display_label(applied)
        )
    }
}

/// The Strings view: filter and toggle, count line, then the table.
pub fn strings_with(
    ui: &mut Ui,
    table: &mut StringTable,
    page: &mut Paged<StringRow>,
    input: StringsInput<'_>,
    cx: &ListContext<'_>,
) -> Option<Action> {
    let Some((generation, binary_id)) = input.binary else {
        widgets::empty_state(ui, "Open a binary to see its strings.", None);
        return None;
    };
    let ctx = ui.ctx().clone();
    table.select_binary(generation, binary_id, page);
    table.receive(page);
    if page.unrequested() {
        table.request(&ctx, input.worker, binary_id, input.applied, 0, page);
    }
    let mut action = None;
    // Filter and the mapped-only toggle.
    let mut search_now = false;
    ui.horizontal(|ui| {
        let id = ui.make_persistent_id("strings_filter");
        let output = egui::TextEdit::singleline(input.query)
            .id(id)
            .hint_text(text::caption(format!(
                "Filter strings ({})",
                text::key_hint(crate::shortcuts::FIND)
            )))
            .font(egui::TextStyle::Monospace)
            .desired_width((ui.available_width() - 120.0).max(90.0))
            .show(ui);
        if input.focus_search {
            output.response.request_focus();
        }
        if output.response.changed() {
            table.edited = Some(Instant::now());
        }
        if output.response.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            search_now = true;
        }
        // Down from the filter moves into the table (egui would move the
        // keyboard focus to the next widget instead).
        let has_keys = ui.memory(|memory| memory.focused() == Some(id));
        if (has_keys || output.response.lost_focus()) && ui.input(|i| i.key_pressed(Key::ArrowDown))
        {
            ui.memory_mut(|memory| {
                if let Some(id) = memory.focused() {
                    memory.surrender_focus(id);
                }
            });
            ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown));
            table.list.selected = Some(table.list.selected.unwrap_or(0));
        }
        let toggle = ui
            .add(widgets::small_action("Mapped only").selected(table.mapped_only))
            .on_hover_text("Hide strings outside every mapped segment (no address)");
        if toggle.clicked() {
            table.mapped_only = !table.mapped_only;
        }
    });
    if let Some(edited) = table.edited {
        let due = edited + FILTER_DELAY;
        let now = Instant::now();
        if now >= due || search_now {
            search_now = true;
        } else {
            ctx.request_repaint_after(due - now);
        }
    }
    if search_now {
        table.edited = None;
        if input.query.trim() != input.applied.trim() || page.error.is_some() {
            *input.applied = input.query.trim().to_owned();
            table.request(&ctx, input.worker, binary_id, input.applied, 0, page);
        }
    }
    if let Some(retry) = page.status_line(ui, ("string", "strings")) {
        action = Some(retry);
    }
    if let Some(Action::Page(offset)) = action {
        table.request(&ctx, input.worker, binary_id, input.applied, offset, page);
        action = None;
    }
    let rows = page.rows();
    if rows.is_empty() {
        if page.status.as_ref().is_some_and(Status::has_answer) {
            let message = empty_strings(page, input.applied);
            widgets::empty_state(ui, &message, None);
        }
        return action;
    }
    table.refresh_order(rows);
    let natural = table.sort == NATURAL_SORT;
    // Sorting by anything but the engine's order needs every row.
    if !natural && !page.complete() {
        ui.label(text::caption(format!(
            "Sorting: loading {}",
            count_line(rows.len(), page.total(), ("string", "strings"))
        )));
    }
    let refs_sorted = StringColumn::of(table.sort.column) == StringColumn::Refs;
    if refs_sorted {
        let counted = rows
            .iter()
            .filter(|row| row.address.is_some_and(|a| table.users.get(a).is_some()))
            .count();
        let mapped = rows.iter().filter(|row| row.address.is_some()).count();
        if counted < mapped {
            ui.label(text::caption(format!(
                "Counting users: {} of {}",
                text::grouped(counted as u64),
                text::grouped(mapped as u64)
            )));
        }
    }
    let extent = string_extent(table.order.len(), rows.len(), page.total(), natural);
    let keys = context_keys(ui, cx);
    let command = table.list.apply(&keys, extent);
    let measure = Measure::new(ui);
    let digits = list_digits(
        cx.addr_width,
        rows.iter().filter_map(|row| row.address).max(),
    );
    // Widths from the largest values, without formatting every row.
    let max_offset = rows.iter().map(|row| row.file_offset).max().unwrap_or(0);
    let offset_chars = format!("{max_offset:x}").len().max(4);
    let max_length = rows.iter().map(|row| row.byte_length).max().unwrap_or(0);
    let len_chars = text::grouped(max_length).len().max(3);
    let text_chars = rows.iter().map(|row| row.text.len()).max().unwrap_or(0);
    let section_width = measure
        .caption_widest(ui, rows.iter().filter_map(|row| row.section.as_deref()))
        .max(measure.caption(ui, "Section ▼"));
    let columns = [
        ListColumn::new(
            "Address",
            Col::fixed(measure.mono(digits).max(measure.caption(ui, "Address ▼"))),
        )
        .sortable(),
        ListColumn::new(
            "Off",
            Col::fixed(measure.mono(offset_chars).max(measure.caption(ui, "Off ▼"))).optional(1),
        )
        .numeric()
        .sortable(),
        ListColumn::new(
            "Len",
            Col::fixed(measure.mono(len_chars).max(measure.caption(ui, "Len ▼"))).optional(4),
        )
        .numeric()
        .sortable(),
        ListColumn::new(
            "Enc",
            Col::fixed(
                measure
                    .caption(ui, "utf16le")
                    .max(measure.caption(ui, "Enc ▼")),
            )
            .optional(3),
        )
        .sortable(),
        ListColumn::new(
            "Section",
            Col::flex(section_width, measure.caption(ui, "Sect…")).optional(2),
        )
        .sortable(),
        ListColumn::new(
            "Refs",
            Col::fixed(measure.mono(4).max(measure.caption(ui, "Refs ▼"))).optional(5),
        )
        .numeric()
        .sortable(),
        ListColumn::new(
            "String",
            Col::flex(measure.mono(text_chars.min(200)), measure.mono(12)),
        )
        .sortable(),
    ];
    let order = &table.order;
    let users = &table.users;
    let mut sort = table.sort;
    let out = list_table(
        ui,
        "strings_table",
        &columns,
        extent,
        &mut table.list,
        Some(&mut sort),
        |index| index < order.len(),
        |index| {
            let string = &rows[order[index]];
            Some(match string.address {
                Some(address) => ItemTarget::String {
                    address,
                    text: string.raw_text.as_ref().unwrap_or(&string.text).clone(),
                },
                None => ItemTarget::Line {
                    address: None,
                    text: string.raw_text.as_ref().unwrap_or(&string.text).clone(),
                },
            })
        },
        |ui, index, column| {
            string_cell(
                ui,
                &rows[order[index]],
                StringColumn::of(column),
                digits,
                users,
            )
        },
    );
    if sort != table.sort {
        table.sort = sort;
        table.order_key = None;
    }
    // Ask for the users of the strings on show (all of them when sorting
    // by Refs).
    table.users.forget_unsent();
    if refs_sorted {
        for row in rows {
            if let Some(address) = row.address {
                table.users.want(address);
            }
        }
    } else if let (Some(first), Some(last)) = (out.first, out.last) {
        for index in first..=last.min(table.order.len().saturating_sub(1)) {
            if let Some(address) = table.order.get(index).and_then(|&i| rows[i].address) {
                table.users.want(address);
            }
        }
    }
    table.users.pump(&ctx, input.worker, binary_id);
    // Paging: near the end in the engine's order; every page when sorted.
    let wanted_page = if natural {
        page.wants_page(out.last)
    } else {
        page.next()
            .filter(|_| !page.pending() && page.error.is_none())
    };
    // The selection follows the pointer and the keys.
    let follow = take_pointer(&mut table.list, &out);
    let selected_row = |index: usize| table.order.get(index).map(|&i| &rows[i]);
    table.selected = table
        .list
        .selected
        .and_then(selected_row)
        .map(|row| row.file_offset);
    let open = |string: &StringRow, users: Option<&Users>| -> Option<Action> {
        let address = string.address?;
        Some(match users.and_then(Users::single) {
            Some((site, function)) => Action::GoTo {
                address: site,
                function,
            },
            None => Action::Xrefs(XrefTarget::Address(address), Some(quoted(&string.text))),
        })
    };
    if let Some(index) = follow
        && let Some(string) = selected_row(index)
    {
        action = open(string, table.users_of(string.address)).or(action);
    }
    match command {
        Some(ListCommand::Follow(index)) => {
            if let Some(string) = selected_row(index) {
                action = open(string, table.users_of(string.address)).or(action);
            }
        }
        Some(ListCommand::Xrefs(index)) => {
            if let Some(string) = selected_row(index)
                && let Some(address) = string.address
            {
                action = Some(Action::Xrefs(
                    XrefTarget::Address(address),
                    Some(quoted(&string.text)),
                ));
            }
        }
        None => {}
    }
    if let Some((picked, target, index)) = out.picked {
        action = match picked {
            ItemAction::Select => action,
            ItemAction::Follow => {
                selected_row(index).and_then(|string| open(string, table.users_of(string.address)))
            }
            _ => Some(Action::Item(picked, target)),
        };
    }
    if let Some(offset) = wanted_page {
        let applied = input.applied.clone();
        table.request(&ctx, input.worker, binary_id, &applied, offset, page);
    }
    action
}

/// One cell of a string row.
fn string_cell(
    ui: &mut Ui,
    string: &StringRow,
    column: StringColumn,
    digits: usize,
    users: &Lookup<Users>,
) {
    match column {
        StringColumn::Address => match string.address {
            Some(address) => {
                cell(
                    ui,
                    text::code(text::addr_col(address, digits)).color(palette().observed),
                    Some(&format!("{} · observed", text::addr(address))),
                );
            }
            None => {
                cell(
                    ui,
                    text::caption("unmapped").color(palette().text_weak),
                    Some("No address: the bytes are outside every mapped segment"),
                );
            }
        },
        StringColumn::Offset => right(
            ui,
            text::code(format!("{:x}", string.file_offset)).color(palette().observed_bytes),
            &text::offset(string.file_offset),
        ),
        StringColumn::Length => right(
            ui,
            text::code(text::grouped(string.byte_length)).color(palette().code_text),
            &text::counted(string.byte_length as usize, "byte", "bytes"),
        ),
        StringColumn::Encoding => {
            cell(ui, text::caption(&string.encoding), None);
        }
        StringColumn::Section => {
            if let Some(section) = &string.section {
                cell(ui, text::caption(section), None);
            }
        }
        StringColumn::Refs => refs_cell(ui, string, users),
        StringColumn::Text => {
            let mut shown = string.text.clone();
            if string.text_truncated && !shown.ends_with(text::ELLIPSIS) {
                shown.push_str(text::ELLIPSIS);
            }
            let mut hover = text::display_label(&shown);
            if let Some(confidence) = &string.confidence {
                hover.push_str(&format!(
                    "\nThat these bytes are a string: {confidence} confidence (inferred)"
                ));
            }
            cell(ui, text::code(shown).color(palette().literal), Some(&hover));
        }
    }
}

/// A string as an Xrefs label: in quotes, escaped, cut at 40 characters.
pub fn quoted(text: &str) -> String {
    let escaped = text.escape_debug().to_string();
    let mut shown: String = escaped.chars().take(40).collect();
    if shown.len() < escaped.len() {
        shown.push_str(text::ELLIPSIS);
    }
    format!("\u{201c}{shown}\u{201d}")
}

/// A right-aligned cell with a tooltip.
fn right(ui: &mut Ui, text: egui::RichText, hover: &str) {
    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
        cell(ui, text, Some(hover));
    });
}

/// The Refs cell: how many references use the string; "…" while counted.
fn refs_cell(ui: &mut Ui, string: &StringRow, users: &Lookup<Users>) {
    let Some(address) = string.address else {
        return;
    };
    let (shown, color, hover) = match users.get(address) {
        None => (
            text::ELLIPSIS.to_owned(),
            palette().text_weak,
            "Counting…".to_owned(),
        ),
        Some(Err(error)) => (
            "?".to_owned(),
            palette().bad,
            text::error_text(error).message,
        ),
        Some(Ok(users)) => {
            let mut hover = match users.single() {
                Some((site, _)) => format!(
                    "Used once, at {}. Double-click to go there; X lists it.",
                    text::addr(site)
                ),
                None if users.total == 0 => "No reference found.".to_owned(),
                None => format!(
                    "Used by {}. Double-click or X lists them.",
                    text::counted(users.total, "reference", "references")
                ),
            };
            if users.partial {
                hover.push_str(
                    "\nThe reference index is partial: a missing reference is not evidence of none.",
                );
            }
            let color = if users.total == 0 {
                palette().text_weak
            } else {
                palette().inferred
            };
            (text::grouped(users.total as u64), color, hover)
        }
    };
    right(ui, text::code(shown).color(color), &hover);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn string(offset: u64, address: Option<u64>, length: u64, text: &str) -> StringRow {
        StringRow {
            address,
            file_offset: offset,
            byte_length: length,
            text: text.into(),
            raw_text: None,
            text_truncated: false,
            encoding: "ascii".into(),
            section: Some("__cstring".into()),
            confidence: None,
        }
    }

    #[test]
    fn the_last_page_of_a_partial_index_cannot_rule_out_a_string() {
        let mut page = Paged::<StringRow>::default();
        assert!(page.start(0));
        page.finish(
            0,
            Ok(Page {
                status: Status::Partial,
                rows: vec![],
                total: Some(0),
                next: None,
                warnings: vec![],
            }),
        );
        assert!(page.complete());
        assert!(empty_strings(&page, "word").contains("so far"));
        page.status = Some(Status::Complete);
        assert_eq!(empty_strings(&page, ""), "No strings found.");
        page.warnings.push("Stopped early".into());
        assert!(empty_strings(&page, "").contains("so far"));
    }

    #[test]
    fn a_strings_read_that_never_answers_fails_its_page() {
        let ctx = egui::Context::default();
        let (worker, _) = Worker::new(|| {});
        let mut table = StringTable::default();
        let mut page = Paged::<StringRow>::default();
        assert!(page.start(0));
        table
            .remote
            .request(&ctx, &worker, |_, _| panic!("the reply was lost"));
        for _ in 0..200 {
            table.receive(&mut page);
            if page.error.is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(page.pending, None, "no spinner for ever");
        assert_eq!(
            page.error,
            Some((0, "The request failed: the reply was lost".into()))
        );
        assert!(page.first_reply_ready());
    }

    #[test]
    fn list_keys_step_within_the_rows() {
        assert_eq!(ListKey::Down.step(None, 5, 3), Some(0));
        assert_eq!(ListKey::Down.step(Some(4), 5, 3), Some(4));
        assert_eq!(ListKey::Up.step(Some(0), 5, 3), Some(0));
        assert_eq!(ListKey::PageDown.step(Some(1), 5, 3), Some(4));
        assert_eq!(ListKey::PageUp.step(Some(4), 5, 3), Some(1));
        assert_eq!(ListKey::End.step(None, 5, 3), Some(4));
        assert_eq!(ListKey::Home.step(Some(3), 5, 3), Some(0));
        assert_eq!(ListKey::Down.step(None, 0, 3), None);
        assert_eq!(ListKey::Follow.step(Some(1), 5, 3), None);
    }

    #[test]
    fn a_list_moves_its_row_and_reports_enter_and_x() {
        let mut list = ListState {
            page: 10,
            ..Default::default()
        };
        assert_eq!(list.apply(&[ListKey::Follow], 3), None, "no row yet");
        assert_eq!(list.apply(&[ListKey::Down, ListKey::Down], 3), None);
        assert_eq!(list.selected, Some(1));
        assert_eq!(list.scroll_to, Some(1));
        assert_eq!(
            list.apply(&[ListKey::Follow], 3),
            Some(ListCommand::Follow(1))
        );
        assert_eq!(
            list.apply(&[ListKey::Xrefs], 3),
            Some(ListCommand::Xrefs(1))
        );
        list.selected = Some(9);
        list.apply(&[], 3);
        assert_eq!(list.selected, None, "a row past the end is dropped");
    }

    #[test]
    fn list_keys_need_the_pane_and_no_text_field() {
        let ctx = egui::Context::default();
        let mut input = egui::RawInput::default();
        input.events.push(egui::Event::Key {
            key: Key::ArrowDown,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        });
        let mut seen = (Vec::new(), Vec::new());
        let mut output = ctx.run_ui(input.clone(), |ui| {
            seen.0 = list_keys(ui, false);
            seen.1 = list_keys(ui, true);
        });
        output.textures_delta.clear();
        assert!(seen.0.is_empty(), "not focused: the keys stay");
        assert_eq!(seen.1, vec![ListKey::Down]);
        // Enter and X the menus took reach a focused list after its keys.
        let names = |_: u64| None;
        let queued = [ListKey::Xrefs];
        let mut cx = ListContext {
            names: &names,
            addr_width: 16,
            focused: false,
            queued: &queued,
        };
        let mut output = ctx.run_ui(input.clone(), |ui| {
            seen.0 = context_keys(ui, &cx);
        });
        output.textures_delta.clear();
        assert!(seen.0.is_empty(), "not focused: nothing queued applies");
        cx.focused = true;
        let mut output = ctx.run_ui(input, |ui| seen.1 = context_keys(ui, &cx));
        output.textures_delta.clear();
        assert_eq!(seen.1, vec![ListKey::Down, ListKey::Xrefs]);
    }

    #[test]
    fn strings_sort_and_filter_on_the_loaded_rows() {
        let rows = vec![
            string(30, Some(0x300), 5, "beta"),
            string(10, None, 9, "alpha"),
            string(20, Some(0x100), 7, "gamma"),
        ];
        let none = |_: &StringRow| None;
        assert_eq!(string_order(&rows, NATURAL_SORT, false, &none), [0, 1, 2]);
        assert_eq!(string_order(&rows, NATURAL_SORT, true, &none), [0, 2]);
        let by = |column: StringColumn, descending| widgets::Sort {
            column: column as usize,
            descending,
        };
        assert_eq!(
            string_order(&rows, by(StringColumn::Address, false), false, &none),
            [2, 0, 1],
            "unmapped rows last"
        );
        assert_eq!(
            string_order(&rows, by(StringColumn::Length, true), false, &none),
            [1, 2, 0]
        );
        assert_eq!(
            string_order(&rows, by(StringColumn::Text, false), false, &none),
            [1, 0, 2]
        );
        let users = |row: &StringRow| match row.address {
            Some(0x300) => Some(4),
            Some(0x100) => Some(1),
            _ => None,
        };
        assert_eq!(
            string_order(&rows, by(StringColumn::Refs, true), false, &users),
            [0, 2, 1],
            "uncounted rows last, also descending"
        );
    }

    #[test]
    fn the_extent_comes_from_the_total_in_the_engines_order() {
        assert_eq!(string_extent(256, 256, Some(13_193), true), 13_193);
        assert_eq!(string_extent(200, 256, Some(13_193), true), 13_137);
        assert_eq!(string_extent(256, 256, Some(13_193), false), 256);
        assert_eq!(string_extent(10, 10, None, true), 10);
    }

    #[test]
    fn paging_waits_for_the_end_of_the_loaded_rows() {
        let mut page: Paged<StringRow> = Paged::default();
        assert!(page.start(0));
        page.finish(
            0,
            Ok(Page {
                rows: (0..256).map(|i| string(i, Some(i), 4, "x")).collect(),
                status: Status::Complete,
                total: Some(13_193),
                next: Some(256),
                warnings: Vec::new(),
            }),
        );
        assert_eq!(page.wants_page(Some(10)), None, "far from the end");
        assert_eq!(page.wants_page(Some(200)), Some(256));
        assert_eq!(page.wants_page(Some(5_000)), Some(256), "scrolled far past");
        assert!(page.start(256));
        assert_eq!(page.wants_page(Some(5_000)), None, "one page at a time");
        page.finish(256, Err("boom".into()));
        assert_eq!(
            page.wants_page(Some(5_000)),
            None,
            "a failed page waits for Retry"
        );
        assert!(!page.complete());
    }

    #[test]
    fn list_addresses_pad_to_the_binary_and_widen_for_larger_ones() {
        assert_eq!(list_digits(9, Some(0x1_0000_4e06)), 9);
        assert_eq!(list_digits(8, Some(0x1_0000_4e06)), 9);
        assert_eq!(list_digits(9, None), 9);
        assert_eq!(list_digits(8, Some(0xffff_ffff_0000)), 12);
    }

    #[test]
    fn a_string_label_is_quoted_and_cut() {
        assert_eq!(quoted("usage: ls\n"), "\u{201c}usage: ls\\n\u{201d}");
        let long = quoted(&"a".repeat(60));
        assert!(long.ends_with("…\u{201d}"));
        assert_eq!(long.chars().count(), 43);
    }

    #[test]
    fn counts_have_plurals() {
        assert_eq!(count_line(1, Some(1), ("site", "sites")), "1 site");
        assert_eq!(count_line(2, None, ("site", "sites")), "2 sites");
        assert_eq!(
            count_line(256, Some(13_193), ("string", "strings")),
            "256 of 13,193 strings"
        );
    }

    #[test]
    fn reference_names_fall_back_and_carry_the_kind() {
        let names = |address: u64| (address == 0x10).then(|| "sort_compare".to_owned());
        let cx = ListContext {
            names: &names,
            addr_width: 16,
            focused: false,
            queued: &[],
        };
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/xrefs/callees-sort-compare.json");
        let reply: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let page = ReferencePage::parse(&reply, ReferenceDirection::Callees).unwrap();
        let (name, kind) = reference_name(&cx, &page.rows[0]);
        assert_eq!(name, "sub_100000790");
        assert_eq!(kind.as_deref(), Some("tail jump"));
        let named = ReferenceRow {
            address: Some(0x10),
            name: Some("_sort".into()),
            annotated_name: None,
            library: None,
            via: Some("call".into()),
            call_sites: vec![0x20],
            call_site_count: 1,
            navigable: true,
        };
        assert_eq!(
            reference_name(&cx, &named),
            ("sort_compare".to_owned(), None)
        );
        let import = ReferenceRow {
            address: Some(0x8000),
            name: Some("_strcoll".into()),
            navigable: false,
            via: Some("call_through_slot".into()),
            ..named
        };
        assert_eq!(
            reference_name(&cx, &import),
            ("strcoll".to_owned(), Some("call through slot".to_owned()))
        );
    }

    #[test]
    fn hidden_views_leave_the_row_but_the_active_one_stays() {
        let shown = shown_panels(DetailPanel::Disassembly, &[DetailPanel::Hir]);
        assert!(!shown.iter().any(|(panel, _)| *panel == DetailPanel::Hir));
        assert_eq!(shown.len(), DetailPanel::ALL.len() - 1);
        let shown = shown_panels(DetailPanel::Hir, &[DetailPanel::Hir]);
        assert!(shown.iter().any(|(panel, _)| *panel == DetailPanel::Hir));
    }
}
