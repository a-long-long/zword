// theme-lint: 0
//! The Types view: the binary's stored types (`types`) as one searchable,
//! paged list of structs, unions, enums, typedefs, function signatures,
//! variable and global types, and the platform's built-in library. The
//! selected entry shows its C declaration with Edit, Set Type, Go To and
//! Remove (asked first; Undo takes it back).
//!
//! Every stored type was stated by a user or an agent (Declared) or read
//! from a debug file (Observed); Zword infers none. The Source column says
//! which, row by row.
//!
//! The declaration editor ([`editor`]) and Set Type ([`set_type`]) are
//! dialogs the tab owns; this view asks for them with a [`TypesEvent`].

pub mod editor;
pub mod set_type;

use std::time::Instant;

use egui::{Align, Layout, Ui};

use super::inspection::{
    Action, FILTER_DELAY, ListColumn, ListCommand, ListContext, ListState, context_keys,
    count_line, list_table_with, take_pointer,
};
use crate::item_menu::{ItemAction, ItemTarget};
use crate::mcp::tools::Status;
use crate::mcp::types::{
    TypeFilter, TypeKind, TypePage, TypeRow, TypeSource, TypeStep, TypesQuery,
};
use crate::overview::{Col, Measure, cell, error_line, status_badge};
use crate::remote::Remote;
use crate::theme::{palette, text, tokens, widgets};
use crate::worker::Worker;
use crate::worker::types::TypeWrite;

/// Lines of a declaration the details show before they scroll.
const DECL_LINES: f32 = 8.0;
/// The Name column narrows no further than this many characters (a
/// function's `sub_…` name) while other columns can leave.
const NAME_MIN_CHARS: usize = 16;

/// A write of the type set the tab records for Undo and shows in the
/// views.
#[derive(Clone, Debug, PartialEq)]
pub struct Written {
    pub binary_id: String,
    /// What the write did, for Undo's notices ("Set type of x0").
    pub label: String,
    pub steps: Vec<TypeStep>,
    pub revision: Option<u64>,
    /// The flash and Log line.
    pub notice: String,
    /// The engine's partial, unsupported or failed message, shown as a
    /// warning in the Log.
    pub warning: Option<String>,
    /// A global whose facts change.
    pub global: Option<u64>,
}

/// What the Types view asks of the tab.
#[derive(Clone, Debug, PartialEq)]
pub enum TypesEvent {
    /// Open the declaration editor on a new type.
    New,
    /// Open the declaration editor on a stored definition.
    Edit(TypeRow),
    /// Set the type of a signature's function, a variable or a global
    /// again.
    SetType(TypeRow),
    /// A removal was written.
    Written(Written),
    /// Go to an entry's address (its function's for a signature or a
    /// variable).
    GoTo { address: u64, function: Option<u64> },
    /// An item menu entry on a row.
    Item(ItemAction, ItemTarget),
}

impl TypesEvent {
    /// The inspector action the event is, if it is one.
    pub fn action(&self) -> Option<Action> {
        match self {
            TypesEvent::GoTo { address, function } => Some(Action::GoTo {
                address: *address,
                function: *function,
            }),
            TypesEvent::Item(action, target) => Some(Action::Item(*action, target.clone())),
            _ => None,
        }
    }
}

/// The provenance mark for a source, its color and tooltip.
pub fn source_mark(ui: &mut Ui, source: TypeSource) -> egui::Response {
    let color = match source {
        TypeSource::DebugInfo => palette().observed,
        TypeSource::Inferred => palette().inferred,
        TypeSource::DebugInfoForced | TypeSource::Unverified => palette().warn,
        TypeSource::Builtin => palette().text_weak,
        TypeSource::Declared | TypeSource::Imported => palette().text_muted,
    };
    ui.label(text::caption(source_text(source)).color(color))
        .on_hover_text(source.tip())
}

/// The mark's text: the label, after ▲ when it warns.
fn source_text(source: TypeSource) -> String {
    if source.warns() {
        format!("{} {}", text::WARN_GLYPH, source.label())
    } else {
        source.label().to_owned()
    }
}

/// The list's own row menu entries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnEntry {
    Edit,
    SetType,
    Remove,
    CopyDecl,
}

/// The Types view's state.
#[derive(Default)]
pub struct TypesView {
    /// The binary the rows belong to: generation and ID.
    binary: Option<(u64, String)>,
    filter: TypeFilter,
    /// The search field, and what the rows were read for.
    search: String,
    applied: String,
    edited: Option<Instant>,
    rows: Vec<TypeRow>,
    skipped: usize,
    status: Option<Status>,
    total: Option<usize>,
    next: Option<usize>,
    counts: Vec<(String, usize)>,
    note: Option<String>,
    message: Option<String>,
    error: Option<(usize, String)>,
    pending: Option<usize>,
    remote: Remote<(usize, Result<TypePage, String>)>,
    /// Read the first page again (after a write).
    stale: bool,
    list: ListState,
    /// The selected entry, by kind and key, kept across reads.
    selected: Option<(TypeKind, String)>,
    /// The entry Remove asks about.
    confirm: Option<TypeRow>,
    remove: Remote<TypeWrite<usize>>,
    removing: Option<TypeRow>,
    remove_error: Option<String>,
    /// The view had the keyboard last frame (Escape cancels a removal).
    focused: bool,
}

impl TypesView {
    pub(crate) fn removing(&self) -> bool {
        self.remove.pending()
    }

    /// The first page for the filter on show is in (or failed).
    pub fn first_reply_ready(&self) -> bool {
        self.status.is_some() || self.error.is_some()
    }

    /// The rows loaded.
    pub fn rows(&self) -> &[TypeRow] {
        &self.rows
    }

    /// The type set changed: read the list again when it is next shown.
    pub fn invalidate(&mut self) {
        self.stale = true;
    }

    /// Show `filter` with `search` applied (a launch option or a test).
    pub fn set_query(&mut self, filter: TypeFilter, search: &str) {
        if self.filter != filter || self.applied != search.trim() {
            self.filter = filter;
            self.search = search.to_owned();
            self.apply_query();
        }
    }

    /// The selected row.
    pub fn selected_row(&self) -> Option<&TypeRow> {
        self.list.selected.and_then(|index| self.rows.get(index))
    }

    /// Select the row with `key` once it is loaded.
    pub fn select_key(&mut self, kind: TypeKind, key: &str) {
        self.selected = Some((kind, key.to_owned()));
        self.list.selected = self
            .rows
            .iter()
            .position(|row| row.kind == kind && row.key == key);
        self.list.scroll_to = self.list.selected;
    }

    fn select_binary(&mut self, generation: u64, binary_id: &str) {
        if self
            .binary
            .as_ref()
            .is_some_and(|(g, id)| *g == generation && id == binary_id)
        {
            return;
        }
        self.remote.cancel();
        self.remove.cancel();
        *self = Self {
            binary: Some((generation, binary_id.to_owned())),
            filter: self.filter,
            ..Self::default()
        };
    }

    fn query(&self) -> TypesQuery {
        TypesQuery {
            filter: self.filter,
            query: self.applied.clone(),
        }
    }

    /// Read the list again from its first page for the current filter.
    fn apply_query(&mut self) {
        self.applied = self.search.trim().to_owned();
        self.remote.cancel();
        self.pending = None;
        self.rows.clear();
        self.skipped = 0;
        self.status = None;
        self.total = None;
        self.next = None;
        self.error = None;
        self.list = ListState::default();
    }

    fn request(&mut self, ctx: &egui::Context, worker: &Worker, binary_id: &str, offset: usize) {
        if self.pending.is_some() {
            return;
        }
        self.pending = Some(offset);
        self.error = None;
        let binary_id = binary_id.to_owned();
        let query = self.query();
        self.remote.request(ctx, worker, move |worker, current| {
            Ok((
                offset,
                worker.read_types_page(&binary_id, &query, offset, current),
            ))
        });
    }

    /// Take a page that arrived.
    fn receive(&mut self, offset: usize, result: Result<TypePage, String>) {
        if self.pending != Some(offset) {
            return;
        }
        self.pending = None;
        match result {
            Ok(page) => {
                if offset == 0 {
                    self.rows.clear();
                    self.skipped = 0;
                    self.note = page.note;
                    self.message = page.message;
                    self.counts = page.counts;
                    self.status = Some(page.status);
                } else if page.status != Status::Complete && page.status != Status::NotFound {
                    self.status = Some(page.status);
                }
                self.rows.extend(page.rows);
                self.skipped += page.skipped;
                self.total = page.total.or(self.total);
                self.next = page.next_offset.filter(|&next| next > offset);
                // The selection follows its entry.
                if let Some((kind, key)) = &self.selected {
                    self.list.selected = self
                        .rows
                        .iter()
                        .position(|row| row.kind == *kind && &row.key == key);
                }
            }
            Err(message) => self.error = Some((offset, message)),
        }
    }

    fn poll(&mut self) -> Option<TypesEvent> {
        match self.remote.poll() {
            Some(Ok((offset, result))) => self.receive(offset, result),
            Some(Err(message)) => {
                if let Some(offset) = self.pending.take() {
                    self.error = Some((offset, message));
                }
            }
            None => {}
        }
        self.poll_removal()
    }

    pub(crate) fn poll_removal(&mut self) -> Option<TypesEvent> {
        let result = self.remove.poll()?;
        let row = self.removing.take()?;
        match result {
            Ok(write) if write.reply > 0 => {
                self.stale = true;
                let binary_id = self.binary.as_ref()?.1.clone();
                let what = row_title(&row);
                Some(TypesEvent::Written(Written {
                    binary_id,
                    label: format!("Remove {what}"),
                    steps: write.steps,
                    revision: write.revision,
                    notice: format!("Removed {what}"),
                    warning: None,
                    global: (row.kind == TypeKind::Global)
                        .then_some(row.address)
                        .flatten(),
                }))
            }
            Ok(_) => {
                self.stale = true;
                self.remove_error = Some(format!("{} was not stored any more.", row_title(&row)));
                None
            }
            Err(message) => {
                self.remove_error = Some(message);
                None
            }
        }
    }

    /// The Types view. `binary` is the tab's binary (generation, ID).
    pub fn show(
        &mut self,
        ui: &mut Ui,
        worker: &Worker,
        binary: Option<(u64, &str)>,
        cx: &ListContext<'_>,
    ) -> Option<TypesEvent> {
        let Some((generation, binary_id)) = binary else {
            widgets::empty_state(ui, "Open a binary to see its types.", None);
            return None;
        };
        let ctx = ui.ctx().clone();
        self.focused = cx.focused;
        self.select_binary(generation, binary_id);
        let mut event = self.poll();
        if self.pending.is_none() && (self.stale || !self.first_reply_ready()) {
            self.stale = false;
            self.request(&ctx, worker, binary_id, 0);
        }
        if self.header(ui) {
            event = Some(TypesEvent::New);
        }
        self.search_row(ui, &ctx);
        if let Some((offset, message)) = self.error.clone() {
            let mut retry = false;
            ui.horizontal(|ui| {
                error_line(ui, &message);
                retry = ui.add(widgets::small_action("Retry")).clicked();
            });
            if retry {
                self.request(&ctx, worker, binary_id, offset);
            }
        }
        if self.skipped > 0 {
            crate::overview::warning_line(
                ui,
                &crate::mcp::tools::malformed_rows(self.skipped, "type"),
            );
            if self.rows.is_empty() {
                if let Some(next) = self.next
                    && self.pending.is_none()
                    && self.error.is_none()
                    && ui.add(widgets::small_action("Load next page")).clicked()
                {
                    self.request(&ctx, worker, binary_id, next);
                }
                return event;
            }
        }
        if self.rows.is_empty() {
            if self.pending.is_some() {
                ui.spinner();
            } else if self.first_reply_ready() && self.error.is_none() {
                let message = match (&self.message, self.applied.is_empty()) {
                    (Some(message), _) => message.clone(),
                    (None, false) => format!("No types match \u{201c}{}\u{201d}.", self.applied),
                    (None, true) if self.filter == TypeFilter::All => {
                        "No types are stored. New Type… defines one; Set Type… (Y) applies one to a variable, a function or a global.".to_owned()
                    }
                    (None, true) => format!("No {} are stored.", self.filter.label().to_lowercase()),
                };
                ui.add(egui::Label::new(text::caption(message).color(palette().text_muted)).wrap());
            }
            return event;
        }
        // The details of the selected entry sit under the list.
        let mut picked = None;
        ui.with_layout(Layout::bottom_up(Align::LEFT), |ui| {
            if let Some(found) = self.details(ui, worker, binary_id) {
                picked = Some(found);
            }
            widgets::rule(ui);
            ui.with_layout(Layout::top_down(Align::LEFT), |ui| {
                if let Some(found) = self.table(ui, &ctx, worker, binary_id, cx) {
                    picked = Some(found);
                }
            });
        });
        picked.or(event)
    }

    /// The filters as sub tabs, the count and New Type…. True when New
    /// Type… was clicked.
    fn header(&mut self, ui: &mut Ui) -> bool {
        let mut pick = None;
        let mut new = false;
        // The filters wrap in a narrow inspector.
        ui.horizontal_wrapped(|ui| {
            for filter in TypeFilter::ALL {
                let label = match filter.count_key().and_then(|key| self.count(key)) {
                    Some(n) if n > 0 => format!("{} {}", filter.label(), text::grouped(n as u64)),
                    _ => filter.label().to_owned(),
                };
                if widgets::sub_tab(ui, self.filter == filter, &label).clicked() {
                    pick = Some(filter);
                }
            }
        });
        ui.horizontal(|ui| {
            if let Some(status) = &self.status {
                ui.label(text::caption(count_line(
                    self.rows.len(),
                    self.total,
                    ("type", "types"),
                )));
                if !matches!(status, Status::Complete | Status::NotFound) {
                    status_badge(ui, status, self.note.as_deref().unwrap_or_default());
                }
            }
            if self.pending.is_some() {
                ui.spinner();
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                new = ui
                    .add(widgets::small_action("New Type…"))
                    .on_hover_text("Write a struct, union, enum or typedef in C")
                    .clicked();
            });
        });
        if let Some(filter) = pick
            && filter != self.filter
        {
            self.filter = filter;
            self.apply_query();
        }
        new
    }

    fn count(&self, key: &str) -> Option<usize> {
        self.counts
            .iter()
            .find(|(kind, _)| kind == key)
            .map(|(_, n)| *n)
    }

    fn search_row(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let mut now = false;
        let output = egui::TextEdit::singleline(&mut self.search)
            .id(ui.make_persistent_id("types_search"))
            .hint_text(text::caption("Search types by name"))
            .font(egui::TextStyle::Monospace)
            .desired_width(ui.available_width())
            .show(ui);
        if output.response.changed() {
            self.edited = Some(Instant::now());
        }
        if output.response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
            now = true;
        }
        if let Some(edited) = self.edited {
            let due = edited + FILTER_DELAY;
            let at = Instant::now();
            if at >= due {
                now = true;
            } else if !now {
                ctx.request_repaint_after(due - at);
            }
        }
        if now {
            self.edited = None;
            if self.search.trim() != self.applied {
                self.apply_query();
            }
        }
    }

    fn table(
        &mut self,
        ui: &mut Ui,
        ctx: &egui::Context,
        worker: &Worker,
        binary_id: &str,
        cx: &ListContext<'_>,
    ) -> Option<TypesEvent> {
        let keys = context_keys(ui, cx);
        let command = self.list.apply(&keys, self.rows.len());
        let measure = Measure::new(ui);
        let widest = self
            .rows
            .iter()
            .map(|row| row.display_name().chars().count())
            .max()
            .unwrap_or(8);
        // Every mark a row can carry, the warning glyph included.
        let source_width = TypeSource::ALL
            .iter()
            .map(|source| source_text(*source))
            .chain(["Source".to_owned()])
            .map(|label| measure.caption(ui, &label))
            .fold(0.0, f32::max);
        let columns = [
            ListColumn::new(
                "Kind",
                Col::fixed(
                    measure
                        .caption(ui, "debug file")
                        .max(measure.caption(ui, "Kind")),
                ),
            ),
            // A function's name whole before who stored it: By leaves
            // first, then Size; the provenance mark stays longest.
            ListColumn::new(
                "Name",
                Col::flex(
                    measure.mono(widest) + tokens::S4,
                    measure.mono(widest.clamp(10, NAME_MIN_CHARS)),
                ),
            ),
            ListColumn::new("Size", Col::fixed(measure.mono(6)).optional(2)).numeric(),
            ListColumn::new("Source", Col::fixed(source_width).optional(3)),
            ListColumn::new(
                "By",
                Col::fixed(measure.caption(ui, "agent name")).optional(1),
            ),
        ];
        let rows = &self.rows;
        let mut own: Option<(usize, OwnEntry)> = None;
        let own_width = measure.caption(ui, "Copy Declaration") + tokens::S6;
        let mut own_menu = |ui: &mut Ui, index: usize| {
            let Some(row) = rows.get(index) else {
                return;
            };
            if row.editable()
                && row.source != TypeSource::Builtin
                && ui.button(text::ui("Edit…")).clicked()
            {
                own = Some((index, OwnEntry::Edit));
            }
            if set_type_applies(row) && ui.button(text::ui("Set Type…")).clicked() {
                own = Some((index, OwnEntry::SetType));
            }
            if ui.button(text::ui("Copy Declaration")).clicked() {
                own = Some((index, OwnEntry::CopyDecl));
            }
            if row.removable() && ui.button(text::ui("Remove…")).clicked() {
                own = Some((index, OwnEntry::Remove));
            }
        };
        let out = list_table_with(
            ui,
            ("types", self.filter.label()),
            &columns,
            rows.len(),
            &mut self.list,
            None,
            |_| true,
            |index| rows.get(index).and_then(item_target),
            |ui, index, column| {
                let row = &rows[index];
                match column {
                    0 => {
                        cell(
                            ui,
                            text::caption(row.kind.label()).color(palette().text_muted),
                            None,
                        );
                    }
                    1 => {
                        cell(ui, text::code(row.display_name()), row.display_decl());
                    }
                    2 => {
                        if let Some(size) = row.size {
                            cell(ui, text::code(text::addr(size)), None);
                        }
                    }
                    3 => {
                        source_mark(ui, row.source);
                    }
                    _ => {
                        let by = row.by.as_deref().unwrap_or_default();
                        cell(ui, text::caption(by).color(palette().text_weak), None);
                    }
                }
            },
            Some((&mut own_menu, own_width)),
        );
        let mut event = None;
        if let Some(index) = take_pointer(&mut self.list, &out) {
            event = self.activate(index);
        }
        match command {
            Some(ListCommand::Follow(index)) => event = self.activate(index).or(event),
            Some(ListCommand::Xrefs(index)) => {
                if let Some(target) = self.rows.get(index).and_then(item_target) {
                    event = Some(TypesEvent::Item(ItemAction::Xrefs, target));
                }
            }
            None => {}
        }
        if let Some((index, entry)) = own {
            self.list.selected = Some(index);
            let row = self.rows[index].clone();
            match entry {
                OwnEntry::Edit => event = Some(TypesEvent::Edit(row)),
                OwnEntry::SetType => event = Some(TypesEvent::SetType(row)),
                OwnEntry::Remove => self.ask_remove(row),
                OwnEntry::CopyDecl => {
                    let decl = row.c_text();
                    ctx.copy_text(decl);
                    widgets::flash(
                        ctx,
                        format!("Copied the declaration of {}", row.display_name()),
                    );
                }
            }
        }
        if let Some((picked, target, index)) = out.picked {
            match picked {
                ItemAction::Select => self.list.selected = Some(index),
                ItemAction::Follow => event = self.activate(index),
                _ => event = Some(TypesEvent::Item(picked, target)),
            }
        }
        if let Some(last) = out.last
            && let Some(next) = self.next
            && self.pending.is_none()
            && self.error.is_none()
            && widgets::wants_more(last, self.rows.len(), None)
        {
            self.request(ctx, worker, binary_id, next);
        }
        if let Some(row) = self.selected_row() {
            self.selected = Some((row.kind, row.key.clone()));
        }
        event
    }

    /// Enter or a double-click: a definition opens in the editor, an entry
    /// at an address goes there.
    fn activate(&mut self, index: usize) -> Option<TypesEvent> {
        let row = self.rows.get(index)?.clone();
        self.list.selected = Some(index);
        if row.editable() && row.source != TypeSource::Builtin {
            return Some(TypesEvent::Edit(row));
        }
        let address = row.address?;
        Some(TypesEvent::GoTo {
            address,
            function: matches!(row.kind, TypeKind::Signature | TypeKind::Variable)
                .then_some(address),
        })
    }

    fn ask_remove(&mut self, row: TypeRow) {
        self.remove_error = None;
        self.confirm = Some(row);
    }

    /// The selected entry: its declaration and actions, or the removal
    /// being confirmed.
    fn details(&mut self, ui: &mut Ui, worker: &Worker, binary_id: &str) -> Option<TypesEvent> {
        ui.add_space(tokens::S2);
        if let Some(row) = self.confirm.clone() {
            return self.confirm_ui(ui, worker, binary_id, row);
        }
        let row = self.selected_row()?.clone();
        let mut event = None;
        // Bottom-up: the actions first, then the declaration above them.
        ui.horizontal(|ui| {
            if row.editable()
                && row.source != TypeSource::Builtin
                && ui.add(widgets::small_action("Edit…")).clicked()
            {
                event = Some(TypesEvent::Edit(row.clone()));
            }
            if set_type_applies(&row) && ui.add(widgets::small_action("Set Type…")).clicked() {
                event = Some(TypesEvent::SetType(row.clone()));
            }
            if let Some(address) = row.address
                && ui.add(widgets::small_action("Go To")).clicked()
            {
                event = Some(TypesEvent::GoTo {
                    address,
                    function: matches!(row.kind, TypeKind::Signature | TypeKind::Variable)
                        .then_some(address),
                });
            }
            if row.removable() && ui.add(widgets::small_action("Remove…")).clicked() {
                self.ask_remove(row.clone());
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                source_mark(ui, row.source);
                if let Some(revision) = row.revision {
                    ui.label(
                        text::caption(format!("revision {revision}")).color(palette().text_weak),
                    );
                }
            });
        });
        if let Some(error) = &self.remove_error {
            error_line(ui, error);
        }
        let decl = row
            .display_decl()
            .map(str::to_owned)
            .unwrap_or_else(|| crate::mcp::text::line(&row.c_text()));
        let lines = decl.lines().count().max(1) as f32;
        let height = lines.min(DECL_LINES) * widgets::code_row_height(ui) + tokens::S4;
        // Its own top-down box of a fixed height: a scroll area laid out
        // bottom-up would take the whole pane.
        let size = egui::vec2(ui.available_width(), height + 2.0 * tokens::S2);
        ui.allocate_ui_with_layout(size, Layout::top_down(Align::LEFT), |ui| {
            widgets::code_frame().show(ui, |ui| {
                egui::ScrollArea::both()
                    .id_salt("types_decl")
                    .max_height(height)
                    .auto_shrink([false, true])
                    .show(ui, |ui| {
                        ui.add(egui::Label::new(text::code(decl)).extend());
                    });
            });
        });
        ui.horizontal(|ui| {
            ui.label(text::subheader(row_title(&row)));
            if let Some(size) = row.size {
                ui.label(text::caption(format!(
                    "{} ({})",
                    text::addr(size),
                    crate::mcp::types::bytes(size)
                )));
            }
            if let Some(fields) = row.field_count {
                ui.label(text::caption(text::counted(fields, "field", "fields")));
            }
        });
        event
    }

    fn confirm_ui(
        &mut self,
        ui: &mut Ui,
        worker: &Worker,
        binary_id: &str,
        row: TypeRow,
    ) -> Option<TypesEvent> {
        let removing = self.removing.is_some();
        let keys = self.focused;
        let pressed = widgets::confirm_buttons(ui, "Cancel", "Remove", !removing, keys);
        let escape = keys
            && widgets::is_front_dialog(ui)
            && ui.input_mut(|input| input.consume_key(egui::Modifiers::NONE, egui::Key::Escape));
        if let Some(error) = &self.remove_error {
            error_line(ui, error);
        }
        let undo = crate::shortcuts::native(crate::shortcuts::UNDO);
        let note = if row.kind.is_definition() {
            format!("Types and signatures that use it keep its name; Undo ({undo}) puts it back.")
        } else {
            format!("The pseudocode shows the engine's own type again; Undo ({undo}) puts it back.")
        };
        ui.label(text::caption(note).color(palette().text_muted));
        ui.label(text::ui(format!("Remove {}?", row_title(&row))).color(palette().text_strong));
        match pressed {
            Some(widgets::DialogButton::Primary) => {
                self.remove_error = None;
                self.removing = Some(row.clone());
                let binary_id = binary_id.to_owned();
                self.remove.request(ui.ctx(), worker, move |worker, _| {
                    worker.remove_type(&binary_id, &row)
                });
                self.confirm = None;
            }
            Some(widgets::DialogButton::Cancel) => self.confirm = None,
            None if escape && !removing => self.confirm = None,
            None => {}
        }
        if removing {
            ui.spinner();
        }
        None
    }
}

/// "struct conn", "function report", "global f_reverse".
pub fn row_title(row: &TypeRow) -> String {
    match row.kind {
        TypeKind::Variable => format!(
            "the type of {} in {}",
            row.display_name(),
            row.address.map_or_else(String::new, text::addr)
        ),
        TypeKind::Signature => format!("the signature of {}", row.display_name()),
        TypeKind::Global => format!("the type of {}", row.display_name()),
        kind => format!("{} {}", kind.label(), row.display_name()),
    }
}

/// Set Type applies to the row's own target (a function, a variable or a
/// global).
pub fn set_type_applies(row: &TypeRow) -> bool {
    matches!(
        row.kind,
        TypeKind::Signature | TypeKind::Variable | TypeKind::Global
    ) && row.address.is_some()
}

/// The item menu target of a row: a signature's function, a global.
fn item_target(row: &TypeRow) -> Option<ItemTarget> {
    let address = row.address?;
    match row.kind {
        TypeKind::Signature => Some(ItemTarget::Function {
            address,
            name: row.name.clone(),
        }),
        TypeKind::Global => Some(ItemTarget::Name {
            address: Some(address),
            name: row.name.clone(),
        }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn page(rows: serde_json::Value, next: Option<usize>) -> TypePage {
        TypePage::parse(&json!({
            "status": "complete", "total": 3, "rows": rows,
            "next_offset": next, "counts": {"struct": 2, "global": 1},
        }))
        .unwrap()
    }

    fn view() -> TypesView {
        let mut view = TypesView::default();
        view.select_binary(1, "b");
        view
    }

    #[test]
    fn skipped_type_rows_accumulate_and_reset_with_the_query() {
        let mut view = view();
        view.pending = Some(0);
        view.receive(0, Ok(page(json!([null]), Some(1))));
        assert_eq!(view.next, Some(1));
        assert_eq!(view.skipped, 1);
        view.pending = Some(1);
        view.receive(1, Ok(page(json!([{"kind":"struct","name":"ok"},{}]), None)));
        assert_eq!(view.skipped, 2);
        assert_eq!(view.status, Some(Status::Partial));
        assert_eq!(view.rows.len(), 1);
        view.apply_query();
        assert_eq!(view.skipped, 0);
    }

    #[test]
    fn pages_append_and_the_selection_follows_its_entry() {
        let mut view = view();
        view.pending = Some(0);
        view.receive(
            0,
            Ok(page(
                json!([
                    {"kind": "struct", "key": "a", "decl": "struct a {\n};"},
                    {"kind": "struct", "key": "b", "decl": "struct b {\n};"},
                ]),
                Some(2),
            )),
        );
        assert_eq!(view.next, Some(2));
        assert_eq!(view.count("struct"), Some(2));
        view.select_key(TypeKind::Struct, "b");
        assert_eq!(view.list.selected, Some(1));
        view.pending = Some(2);
        view.receive(
            2,
            Ok(page(
                json!([{"kind": "global", "key": "0x10", "type": "int"}]),
                None,
            )),
        );
        assert_eq!(view.rows().len(), 3);
        assert_eq!(view.next, None);
        // A reread that drops `a` keeps the selection on `b`.
        view.pending = Some(0);
        view.receive(
            0,
            Ok(page(
                json!([{"kind": "struct", "key": "b", "decl": "struct b {\n};"}]),
                None,
            )),
        );
        assert_eq!(view.list.selected, Some(0));
        assert_eq!(view.selected_row().unwrap().key, "b");
        // An answer for another offset is dropped.
        view.receive(7, Err("late".into()));
        assert!(view.error.is_none());
    }

    #[test]
    fn a_definition_opens_in_the_editor_and_an_entry_at_an_address_goes_there() {
        let mut view = view();
        view.pending = Some(0);
        view.receive(
            0,
            Ok(page(
                json!([
                    {"kind": "struct", "key": "a", "decl": "struct a {\n};"},
                    {"kind": "function_signature", "key": "0x40", "name": "f", "decl": "void f(void)"},
                    {"kind": "variable", "key": "0x40/x0", "type": "int"},
                    {"kind": "typedef", "key": "off_t", "decl": "typedef long off_t;", "source": "builtin"},
                ]),
                None,
            )),
        );
        assert!(matches!(view.activate(0), Some(TypesEvent::Edit(row)) if row.key == "a"));
        assert_eq!(
            view.activate(1),
            Some(TypesEvent::GoTo {
                address: 0x40,
                function: Some(0x40)
            })
        );
        assert!(matches!(
            view.activate(2),
            Some(TypesEvent::GoTo { address: 0x40, .. })
        ));
        // A built-in is not edited.
        assert_eq!(view.activate(3), None);
        assert!(set_type_applies(&view.rows[1]) && set_type_applies(&view.rows[2]));
        assert!(!set_type_applies(&view.rows[0]));
        assert_eq!(
            item_target(&view.rows[1]),
            Some(ItemTarget::Function {
                address: 0x40,
                name: "f".into()
            })
        );
        assert_eq!(row_title(&view.rows[2]), "the type of x0 in 0x40");
        assert_eq!(row_title(&view.rows[0]), "struct a");
    }

    #[test]
    fn a_new_filter_or_search_reads_from_the_first_page() {
        let mut view = view();
        view.rows = vec![TypeRow::parse(&json!({"kind": "struct", "key": "a"})).unwrap()];
        view.status = Some(Status::Complete);
        view.set_query(TypeFilter::Structs, " co ");
        assert!(view.rows.is_empty() && view.status.is_none());
        assert_eq!(view.query().query, "co");
        assert_eq!(view.query().filter, TypeFilter::Structs);
        // Another binary starts over, keeping the filter.
        view.select_binary(2, "c");
        assert_eq!(view.filter, TypeFilter::Structs);
        assert!(view.applied.is_empty());
        view.invalidate();
        assert!(view.stale);
    }
}
