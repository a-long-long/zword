// theme-lint: 0
//! The Classes view: C++ classes from RTTI and vtables (`list_classes`,
//! `read_class`), Objective-C classes and Swift types of a Mach-O image
//! (`metadata`), as one dense tree table.
//!
//! A class row opens (Enter, Right or its ▶) into its members: bases and
//! derived classes, each vtable with its slots, constructors, destructors
//! and methods (C++); superclass, methods, ivars, properties and protocols
//! (Objective-C); superclass, access function, fields, vtable entries and
//! conformances (Swift). A class is read only when it is opened. Enter or
//! a double-click on a slot or method opens its function; on a base or a
//! derived class it selects that class; X shows a row's cross-references.
//!
//! Names, bases, table addresses and slot values are observed; slot names
//! the engine made up (`Dog::slot_3`), tables found only from code, the end
//! of a table, constructors without symbols and that a method IMP starts a
//! function are inferred. The Basis column says which, row by row.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use egui::{Align2, Sense, Ui};

use super::calls::{Arrow, GLYPH_W, INDENT, tree_keys};
use super::inspection::{
    Action, FILTER_DELAY, ListColumn, ListCommand, ListContext, ListState, context_keys,
    count_line, function_name, list_digits, list_table_with, take_pointer,
};
use crate::item_menu::{ItemAction, ItemTarget};
use crate::mcp::classes::{
    ClassDetail, ClassPage, ClassRow, ClassSource, Member, MemberKind, MetadataSummary,
};
use crate::mcp::tools::Status;
use crate::mcp::xrefs::XrefTarget;
use crate::overview::{Col, Measure, cell, error_line, status_badge};
use crate::remote::Remote;
use crate::theme::{fonts, palette, text, tokens, widgets};
use crate::worker::Worker;

/// The pages of one source's class list.
#[derive(Default)]
struct SourceList {
    rows: Vec<ClassRow>,
    skipped: usize,
    status: Option<Status>,
    total: Option<usize>,
    next: Option<usize>,
    note: Option<String>,
    message: Option<String>,
    error: Option<(usize, String)>,
    pending: Option<usize>,
    remote: Remote<(usize, Result<ClassPage, String>)>,
}

impl SourceList {
    fn empty_message(&self, source: ClassSource, filter: &str) -> String {
        match (&self.message, &self.note, filter.is_empty()) {
            (Some(message), _, _) => message.clone(),
            (None, _, false) => {
                format!("No classes in the available metadata match \u{201c}{filter}\u{201d}.")
            }
            (None, Some(note), true) => note.clone(),
            (None, None, true) if source == ClassSource::Cpp => {
                "No RTTI or vtables in the available results. Classes without RTTI may be missing."
                    .into()
            }
            (None, None, true) => "No classes in the available metadata.".into(),
        }
    }

    fn reset(&mut self) {
        self.remote.cancel();
        *self = Self::default();
    }

    fn answered(&self) -> bool {
        self.status.is_some() || self.error.is_some()
    }

    fn request(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        binary_id: &str,
        source: ClassSource,
        filter: &str,
        offset: usize,
    ) {
        if self.pending.is_some() {
            return;
        }
        self.pending = Some(offset);
        self.error = None;
        let binary_id = binary_id.to_owned();
        let filter = filter.to_owned();
        self.remote.request(ctx, worker, move |worker, current| {
            Ok((
                offset,
                worker.read_class_page(&binary_id, source, &filter, offset, current),
            ))
        });
    }

    fn receive(&mut self, offset: usize, result: Result<ClassPage, String>) {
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
                    self.status = Some(page.status);
                } else if page.status != Status::Complete {
                    self.status = Some(page.status);
                }
                self.rows.extend(page.rows);
                self.skipped += page.skipped;
                self.total = page.total.or(self.total);
                self.next = page.next_offset.filter(|&next| next > offset);
            }
            Err(message) => self.error = Some((offset, message)),
        }
    }
}

/// One opened class: what has been read of it.
#[derive(Default)]
struct DetailState {
    detail: Option<ClassDetail>,
    /// A page that failed: its offset and why.
    error: Option<(usize, String)>,
    pending: Option<usize>,
    remote: Remote<ClassDetail>,
}

/// A class, by source and name.
type ClassKey = (ClassSource, String);

/// What a row of the tree is.
#[derive(Clone, Debug, PartialEq)]
enum RowKind {
    Class { index: usize, expanded: bool },
    Member(Member),
    Loading,
    Failed { offset: usize, message: String },
    More { offset: usize, left: Option<usize> },
}

/// One row of the flattened tree: its class (an index into the list's
/// rows) and what it is.
#[derive(Clone, Debug, PartialEq)]
struct TreeRow {
    class: usize,
    /// The member's place under its class (stable while the class is open).
    member: usize,
    kind: RowKind,
}

/// A row's identity across frames, so the selection stays on its row as
/// classes open and close above it.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RowId {
    Class(String),
    Member(String, usize),
    Meta(String),
}

/// The Classes view's state, a field of the tab's inspector.
pub struct ClassBrowser {
    binary: Option<(u64, String)>,
    pub source: ClassSource,
    /// The user picked the source (the first answers do not move it).
    picked: bool,
    summary: Option<Result<MetadataSummary, String>>,
    summary_remote: Remote<MetadataSummary>,
    lists: [SourceList; 3],
    details: HashMap<ClassKey, DetailState>,
    expanded: HashSet<ClassKey>,
    selected: Option<RowId>,
    pub list: ListState,
    pub filter: String,
    applied: String,
    edited: Option<Instant>,
}

impl Default for ClassBrowser {
    fn default() -> Self {
        Self {
            binary: None,
            source: ClassSource::Cpp,
            picked: false,
            summary: None,
            summary_remote: Remote::default(),
            lists: Default::default(),
            details: HashMap::new(),
            expanded: HashSet::new(),
            selected: None,
            list: ListState::default(),
            filter: String::new(),
            applied: String::new(),
            edited: None,
        }
    }
}

fn slot(source: ClassSource) -> usize {
    match source {
        ClassSource::Cpp => 0,
        ClassSource::Objc => 1,
        ClassSource::Swift => 2,
    }
}

impl ClassBrowser {
    fn list(&self) -> &SourceList {
        &self.lists[slot(self.source)]
    }

    fn list_mut(&mut self) -> &mut SourceList {
        &mut self.lists[slot(self.source)]
    }

    /// The first answer for the source on show is in (or failed).
    pub fn first_reply_ready(&self) -> bool {
        self.list().answered()
    }

    /// The class rows loaded for the source on show.
    pub fn rows(&self) -> &[ClassRow] {
        &self.list().rows
    }

    /// The binary changed: everything read goes, and every answer in
    /// flight for the old one is dropped.
    fn select_binary(&mut self, generation: u64, binary_id: &str) {
        if self
            .binary
            .as_ref()
            .is_some_and(|(g, id)| *g == generation && id == binary_id)
        {
            return;
        }
        self.summary_remote.cancel();
        for list in &mut self.lists {
            list.reset();
        }
        *self = Self {
            binary: Some((generation, binary_id.to_owned())),
            ..Self::default()
        };
    }

    /// The sources with classes to list: C++ always; Objective-C and Swift
    /// when the metadata summary has some.
    pub fn sources(&self) -> Vec<ClassSource> {
        ClassSource::ALL
            .into_iter()
            .filter(|source| match &self.summary {
                Some(Ok(summary)) => summary.has(*source),
                _ => *source == ClassSource::Cpp,
            })
            .collect()
    }

    /// Take the answers that arrived: list pages, the summary, classes.
    fn poll(&mut self) {
        for list in &mut self.lists {
            match list.remote.poll() {
                Some(Ok((offset, result))) => list.receive(offset, result),
                // The read never ran (no thread): the page waiting fails, so
                // the list offers Retry rather than spin.
                Some(Err(message)) => {
                    if let Some(offset) = list.pending.take() {
                        list.error = Some((offset, message));
                    }
                }
                None => {}
            }
        }
        if let Some(summary) = self.summary_remote.poll() {
            self.summary = Some(summary);
        }
        for state in self.details.values_mut() {
            if let Some(result) = state.remote.poll() {
                let Some(offset) = state.pending.take() else {
                    continue;
                };
                match (result, state.detail.as_mut()) {
                    (Ok(page), Some(detail)) if offset > 0 => detail.merge(page, offset),
                    (Ok(page), _) => state.detail = Some(page),
                    (Err(message), _) => state.error = Some((offset, message)),
                }
            }
        }
        // With no C++ classes, the first source that has some is shown.
        if !self.picked
            && self.source == ClassSource::Cpp
            && self.lists[0].answered()
            && self.lists[0].rows.is_empty()
            && self.lists[0].skipped == 0
            && self.applied.is_empty()
            && let Some(other) = self
                .sources()
                .into_iter()
                .find(|source| *source != ClassSource::Cpp)
        {
            self.source = other;
            self.list = ListState::default();
            self.selected = None;
        }
    }

    fn read_detail(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        binary_id: &str,
        key: &ClassKey,
        offset: usize,
    ) {
        let state = self.details.entry(key.clone()).or_default();
        if state.pending.is_some() {
            return;
        }
        state.pending = Some(offset);
        state.error = None;
        let (source, name) = key.clone();
        let binary_id = binary_id.to_owned();
        state.remote.request(ctx, worker, move |worker, current| {
            worker.read_class_detail(&binary_id, source, &name, offset, current)
        });
    }

    /// Open or close a class.
    fn toggle(&mut self, name: &str) {
        let key = (self.source, name.to_owned());
        if !self.expanded.remove(&key) {
            self.expanded.insert(key);
        } else if matches!(&self.selected, Some(RowId::Member(class, _) | RowId::Meta(class)) if class == name)
        {
            self.selected = Some(RowId::Class(name.to_owned()));
        }
    }

    /// The rows on show, and the classes open whose detail nobody has asked
    /// for yet.
    fn tree(&self) -> (Vec<TreeRow>, Vec<ClassKey>) {
        let mut rows = Vec::new();
        let mut wanted = Vec::new();
        for (index, class) in self.list().rows.iter().enumerate() {
            let key = (self.source, class.name.clone());
            let expanded = self.expanded.contains(&key);
            rows.push(TreeRow {
                class: index,
                member: 0,
                kind: RowKind::Class { index, expanded },
            });
            if !expanded {
                continue;
            }
            let meta = |kind| TreeRow {
                class: index,
                member: usize::MAX,
                kind,
            };
            let Some(state) = self.details.get(&key) else {
                wanted.push(key);
                rows.push(meta(RowKind::Loading));
                continue;
            };
            match &state.detail {
                Some(detail) => {
                    for (member, row) in detail.members().into_iter().enumerate() {
                        rows.push(TreeRow {
                            class: index,
                            member,
                            kind: RowKind::Member(row),
                        });
                    }
                    if let Some((offset, message)) = &state.error {
                        rows.push(meta(RowKind::Failed {
                            offset: *offset,
                            message: message.clone(),
                        }));
                    } else if state.pending.is_some() {
                        rows.push(meta(RowKind::Loading));
                    } else if let Some((offset, left)) = detail.more() {
                        rows.push(meta(RowKind::More { offset, left }));
                    }
                }
                None => rows.push(meta(match &state.error {
                    Some((offset, message)) => RowKind::Failed {
                        offset: *offset,
                        message: message.clone(),
                    },
                    None => RowKind::Loading,
                })),
            }
        }
        (rows, wanted)
    }

    fn row_id(&self, row: &TreeRow) -> RowId {
        let name = self.list().rows[row.class].name.clone();
        match row.kind {
            RowKind::Class { .. } => RowId::Class(name),
            RowKind::Member(_) => RowId::Member(name, row.member),
            _ => RowId::Meta(name),
        }
    }

    /// Select a class by name: open it and bring it into view. A class not
    /// in the rows loaded is looked up with the filter.
    fn reveal(&mut self, name: &str) {
        if self.list().rows.iter().any(|row| row.name == name) {
            self.expanded.insert((self.source, name.to_owned()));
            self.selected = Some(RowId::Class(name.to_owned()));
            self.list.scroll_to = None;
            self.list.selected = None;
        } else {
            self.filter = name.to_owned();
            let now = Instant::now();
            self.edited = Some(now.checked_sub(FILTER_DELAY).unwrap_or(now));
            self.selected = Some(RowId::Class(name.to_owned()));
        }
    }

    /// Apply the filter to every source (each list is read again).
    fn apply_filter(&mut self) {
        self.applied = self.filter.trim().to_owned();
        for list in &mut self.lists {
            list.reset();
        }
        self.list = ListState::default();
    }

    /// The Classes view. `binary` is the tab's binary (generation, ID).
    pub fn show(
        &mut self,
        ui: &mut Ui,
        worker: &Worker,
        binary: Option<(u64, &str)>,
        cx: &ListContext<'_>,
    ) -> Option<Action> {
        let Some((generation, binary_id)) = binary else {
            widgets::empty_state(ui, "Open a binary to see its classes.", None);
            return None;
        };
        let ctx = ui.ctx().clone();
        self.select_binary(generation, binary_id);
        self.poll();
        if self.summary.is_none() && !self.summary_remote.pending() {
            let id = binary_id.to_owned();
            self.summary_remote
                .request(&ctx, worker, move |worker, current| {
                    worker.read_metadata_summary(&id, current)
                });
        }
        let source = self.source;
        let applied = self.applied.clone();
        if !self.list().answered() && self.list().pending.is_none() {
            self.list_mut()
                .request(&ctx, worker, binary_id, source, &applied, 0);
        }
        self.header(ui);
        self.filter_row(ui, &ctx);
        let list = self.list();
        if let Some((offset, message)) = list.error.clone() {
            let mut retry = false;
            ui.horizontal(|ui| {
                error_line(ui, &message);
                retry = ui.add(widgets::small_action("Retry")).clicked();
            });
            if retry {
                self.list_mut()
                    .request(&ctx, worker, binary_id, source, &applied, offset);
            }
        }
        let list = self.list();
        if list.skipped > 0 {
            crate::overview::warning_line(
                ui,
                &crate::mcp::tools::malformed_rows(list.skipped, "class"),
            );
            if list.rows.is_empty() {
                if let Some(next) = list.next
                    && list.pending.is_none()
                    && list.error.is_none()
                    && ui.add(widgets::small_action("Load next page")).clicked()
                {
                    let source = self.source;
                    self.list_mut()
                        .request(&ctx, worker, binary_id, source, &applied, next);
                }
                return None;
            }
        }
        if list.rows.is_empty() {
            if list.pending.is_some() {
                ui.spinner();
            } else if list.answered() && list.error.is_none() {
                let message = list.empty_message(source, &applied);
                widgets::empty_state(ui, &message, None);
            }
            return None;
        }
        self.table(ui, &ctx, worker, binary_id, cx)
    }

    /// The sources as sub tabs, the count and the provenance mark.
    fn header(&mut self, ui: &mut Ui) {
        let sources = self.sources();
        let mut pick = None;
        ui.horizontal(|ui| {
            if sources.len() > 1 {
                for source in &sources {
                    let label = match (&self.summary, source) {
                        (Some(Ok(summary)), ClassSource::Objc) => {
                            format!(
                                "{} {}",
                                source.label(),
                                text::grouped(summary.objc_classes as u64)
                            )
                        }
                        (Some(Ok(summary)), ClassSource::Swift) => {
                            format!(
                                "{} {}",
                                source.label(),
                                text::grouped(summary.swift_types as u64)
                            )
                        }
                        _ => source.label().to_owned(),
                    };
                    if widgets::sub_tab(ui, self.source == *source, &label).clicked() {
                        pick = Some(*source);
                    }
                }
            } else {
                widgets::subheader(ui, self.source.label());
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(text::caption("Partly inferred").color(palette().inferred))
                    .on_hover_text(self.source.provenance());
                let list = self.list();
                if list.pending.is_some() {
                    ui.spinner();
                }
                if let Some(status) = &list.status {
                    let noun = match self.source {
                        ClassSource::Swift => ("type", "types"),
                        _ => ("class", "classes"),
                    };
                    ui.label(text::caption(count_line(list.rows.len(), list.total, noun)));
                    if *status != Status::Complete {
                        status_badge(ui, status, list.note.as_deref().unwrap_or_default());
                    }
                }
            });
        });
        if let Some(source) = pick
            && source != self.source
        {
            self.source = source;
            self.picked = true;
            self.list = ListState::default();
            self.selected = None;
        }
    }

    fn filter_row(&mut self, ui: &mut Ui, ctx: &egui::Context) {
        let mut now = false;
        ui.horizontal(|ui| {
            let id = ui.make_persistent_id("classes_filter");
            let hint = match self.source {
                ClassSource::Swift => "Filter types",
                _ => "Filter classes",
            };
            let output = egui::TextEdit::singleline(&mut self.filter)
                .id(id)
                .hint_text(text::caption(hint))
                .font(egui::TextStyle::Monospace)
                .desired_width(ui.available_width())
                .show(ui);
            if output.response.changed() {
                self.edited = Some(Instant::now());
            }
            if output.response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                now = true;
            }
        });
        if let Some(edited) = self.edited {
            let due = edited + FILTER_DELAY;
            let at = Instant::now();
            if at >= due || now {
                now = true;
            } else {
                ctx.request_repaint_after(due - at);
            }
        }
        if now {
            self.edited = None;
            if self.filter.trim() != self.applied {
                self.apply_filter();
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
    ) -> Option<Action> {
        let (mut rows, mut wanted) = self.tree();
        // Left and Right open and close before the rows are drawn.
        let mut changed = false;
        for arrow in tree_keys(ui, cx.focused) {
            changed |= self.arrow(arrow, &rows);
        }
        if changed {
            (rows, wanted) = self.tree();
        }
        for key in wanted {
            self.read_detail(ctx, worker, binary_id, &key, 0);
        }
        // The selection follows its row.
        let at = self
            .selected
            .clone()
            .and_then(|id| rows.iter().position(|row| self.row_id(row) == id));
        if at.is_some() && (changed || self.list.selected.is_none()) {
            self.list.scroll_to = at;
        }
        self.list.selected = at;
        let keys = context_keys(ui, cx);
        let command = self.list.apply(&keys, rows.len());
        let view = View {
            rows: &rows,
            classes: &self.lists[slot(self.source)].rows,
            cx,
        };
        let names: Vec<(String, Option<String>)> =
            (0..rows.len()).map(|index| view.name(index)).collect();
        let measure = Measure::new(ui);
        let digits = list_digits(
            cx.addr_width,
            (0..rows.len())
                .filter_map(|index| view.address(index))
                .max(),
        );
        let widest = rows
            .iter()
            .zip(&names)
            .map(|(row, (name, suffix))| {
                view.depth(row) as f32 * INDENT
                    + GLYPH_W
                    + measure.mono(name.chars().count())
                    + suffix
                        .as_ref()
                        .map_or(0.0, |s| measure.caption_estimate(s) + tokens::S2)
            })
            .fold(0.0, f32::max);
        let basis = measure
            .caption(ui, "Inferred")
            .max(measure.caption(ui, "Observed"))
            .max(measure.caption(ui, "Basis"));
        let columns = [
            ListColumn::new(
                "Name",
                Col::flex(widest + tokens::S4, GLYPH_W + measure.mono(12)),
            ),
            ListColumn::new("Basis", Col::fixed(basis).optional(2)),
            ListColumn::new(
                "Address",
                Col::fixed(measure.mono(digits).max(measure.caption(ui, "Address"))).optional(1),
            ),
        ];
        let own_width = measure.caption(ui, "Xrefs to Its Table") + tokens::S6;
        let mut toggled = None;
        let mut meta_pick = None;
        let mut own: Option<(usize, OwnEntry)> = None;
        let mut own_menu = |ui: &mut Ui, index: usize| {
            if let Some(entry) = view.own_menu(ui, index) {
                own = Some((index, entry));
            }
        };
        let out = list_table_with(
            ui,
            ("classes", self.source.label()),
            &columns,
            rows.len(),
            &mut self.list,
            None,
            |_| true,
            |index| view.target(index, &names[index].0),
            |ui, index, column| match column {
                0 => match view.name_cell(ui, index, &names[index]) {
                    Some(CellPick::Toggle) => toggled = Some(index),
                    Some(CellPick::Meta) => meta_pick = Some(index),
                    None => {}
                },
                1 => view.basis_cell(ui, index),
                _ => view.address_cell(ui, index, digits),
            },
            Some((&mut own_menu, own_width)),
        );
        let mut action = None;
        let mut ops: Vec<Op> = Vec::new();
        let activate = |index: usize, action: &mut Option<Action>, ops: &mut Vec<Op>| {
            let Some(row) = rows.get(index) else {
                return;
            };
            match &row.kind {
                RowKind::Class { .. } => ops.push(Op::Toggle(index)),
                RowKind::Member(member) => {
                    if let Some(class) = &member.class {
                        ops.push(Op::Reveal(class.clone()));
                    } else if let Some(address) = member.address {
                        *action = Some(Action::GoTo {
                            address,
                            function: member.function.then_some(address),
                        });
                    }
                }
                RowKind::More { offset, .. } | RowKind::Failed { offset, .. } => {
                    ops.push(Op::Read(row.class, *offset));
                }
                RowKind::Loading => {}
            }
        };
        if let Some(index) = take_pointer(&mut self.list, &out) {
            activate(index, &mut action, &mut ops);
        }
        if let Some(index) = meta_pick {
            self.list.selected = Some(index);
            activate(index, &mut action, &mut ops);
        }
        if let Some(index) = toggled {
            self.list.selected = Some(index);
            ops.push(Op::Toggle(index));
        }
        let xrefs = |index: usize| -> Option<Action> {
            let address = view.address(index)?;
            Some(Action::Xrefs(
                XrefTarget::Address(address),
                Some(names[index].0.clone()),
            ))
        };
        match command {
            Some(ListCommand::Follow(index)) => activate(index, &mut action, &mut ops),
            Some(ListCommand::Xrefs(index)) => action = xrefs(index).or(action),
            None => {}
        }
        match own {
            Some((index, OwnEntry::Toggle)) => {
                self.list.selected = Some(index);
                ops.push(Op::Toggle(index));
            }
            Some((index, OwnEntry::Xrefs)) => action = xrefs(index),
            Some((index, OwnEntry::CopyName)) => {
                let name = names[index].0.clone();
                let copied = match &rows[index].kind {
                    RowKind::Class { index, .. } => view.classes[*index].name.clone(),
                    _ => name.clone(),
                };
                ctx.copy_text(copied);
                widgets::flash(ctx, format!("Copied \u{201c}{name}\u{201d}"));
            }
            None => {}
        }
        if let Some((picked, target, index)) = out.picked {
            match picked {
                ItemAction::Select => self.list.selected = Some(index),
                ItemAction::Follow => activate(index, &mut action, &mut ops),
                _ => action = Some(Action::Item(picked, target)),
            }
        }
        // Pages of the list come by themselves near its end.
        if let Some(last) = out.last
            && let Some(next) = self.list().next
            && self.list().pending.is_none()
            && self.list().error.is_none()
            && widgets::wants_more(last, rows.len(), None)
        {
            let (source, applied) = (self.source, self.applied.clone());
            self.list_mut()
                .request(ctx, worker, binary_id, source, &applied, next);
        }
        if let Some(row) = self.list.selected.and_then(|index| rows.get(index)) {
            self.selected = Some(self.row_id(row));
        }
        for op in ops {
            match op {
                Op::Toggle(index) => {
                    if let Some(row) = rows.get(index) {
                        let name = self.list().rows[row.class].name.clone();
                        self.selected = Some(RowId::Class(name.clone()));
                        self.toggle(&name);
                    }
                }
                Op::Reveal(name) => self.reveal(&name),
                Op::Read(class, offset) => {
                    let key = (self.source, self.list().rows[class].name.clone());
                    self.read_detail(ctx, worker, binary_id, &key, offset);
                }
            }
        }
        action
    }

    /// Left or Right on the selected row: open a class or step into it,
    /// close it or step out to it. Returns whether a class opened or
    /// closed.
    fn arrow(&mut self, arrow: Arrow, rows: &[TreeRow]) -> bool {
        let Some(index) = self
            .selected
            .clone()
            .and_then(|id| rows.iter().position(|row| self.row_id(row) == id))
        else {
            if let Some(first) = rows.first() {
                self.selected = Some(self.row_id(first));
            }
            return false;
        };
        let row = &rows[index];
        let name = self.list().rows[row.class].name.clone();
        match (&row.kind, arrow) {
            (
                RowKind::Class {
                    expanded: false, ..
                },
                Arrow::Right,
            ) => {
                self.toggle(&name);
                true
            }
            (RowKind::Class { expanded: true, .. }, Arrow::Right) => {
                if let Some(next) = rows.get(index + 1).filter(|next| next.class == row.class) {
                    self.selected = Some(self.row_id(next));
                }
                false
            }
            (RowKind::Class { expanded: true, .. }, Arrow::Left) => {
                self.toggle(&name);
                true
            }
            (RowKind::Class { .. }, Arrow::Left) => false,
            (_, Arrow::Left) => {
                self.selected = Some(RowId::Class(name));
                false
            }
            (_, Arrow::Right) => false,
        }
    }
}

/// A change a row asked for, made once the rows are drawn.
enum Op {
    Toggle(usize),
    Reveal(String),
    Read(usize, usize),
}

/// What a click in the Name cell asked for.
enum CellPick {
    Toggle,
    Meta,
}

/// The view's own entries in a class row's menu.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OwnEntry {
    Toggle,
    Xrefs,
    CopyName,
}

/// One frame's rows with what drawing them needs.
struct View<'a> {
    rows: &'a [TreeRow],
    classes: &'a [ClassRow],
    cx: &'a ListContext<'a>,
}

impl View<'_> {
    fn depth(&self, row: &TreeRow) -> usize {
        match &row.kind {
            RowKind::Class { .. } => 0,
            RowKind::Member(member) => member.depth as usize,
            _ => 1,
        }
    }

    fn address(&self, index: usize) -> Option<u64> {
        let row = self.rows.get(index)?;
        match &row.kind {
            RowKind::Class { index, .. } => self.classes.get(*index)?.address,
            RowKind::Member(member) => member.address,
            _ => None,
        }
    }

    /// A row's name and its muted suffix.
    fn name(&self, index: usize) -> (String, Option<String>) {
        let row = &self.rows[index];
        match &row.kind {
            RowKind::Class { index, .. } => {
                let class = &self.classes[*index];
                let summary = class.summary();
                (
                    class.display_name().to_owned(),
                    (!summary.is_empty()).then_some(summary),
                )
            }
            RowKind::Member(member) => {
                let name = match (member.function, member.address) {
                    (true, Some(address)) => {
                        format!("{} {}", member.label, function_name(self.cx, address, None))
                    }
                    _ => member.label.clone(),
                };
                (name, member.detail.clone())
            }
            RowKind::Loading => (format!("Reading the class{}", text::ELLIPSIS), None),
            RowKind::Failed { message, .. } => (text::error_text(message).message, None),
            RowKind::More {
                left: Some(left), ..
            } => (format!("{} more", text::grouped(*left as u64)), None),
            RowKind::More { left: None, .. } => ("More".to_owned(), None),
        }
    }

    fn target(&self, index: usize, name: &str) -> Option<ItemTarget> {
        let row = self.rows.get(index)?;
        let RowKind::Member(member) = &row.kind else {
            return None;
        };
        let address = member.address?;
        Some(if member.function {
            ItemTarget::Function {
                address,
                name: function_name(self.cx, address, None),
            }
        } else {
            ItemTarget::Name {
                address: Some(address),
                name: name.to_owned(),
            }
        })
    }

    /// A class row's own menu entries (members use the item menu).
    fn own_menu(&self, ui: &mut Ui, index: usize) -> Option<OwnEntry> {
        let row = self.rows.get(index)?;
        let RowKind::Class { expanded, index } = row.kind else {
            return None;
        };
        let mut picked = None;
        let label = if expanded { "Close" } else { "Open" };
        let enter = ItemAction::Follow.shortcut().map(text::key_hint);
        let mut button = egui::Button::new(text::ui(label));
        if let Some(hint) = &enter {
            button = button.shortcut_text(text::caption(hint));
        }
        if ui.add(button).clicked() {
            picked = Some(OwnEntry::Toggle);
            ui.close();
        }
        let has_address = self.classes.get(index).and_then(|c| c.address).is_some();
        let mut xrefs = egui::Button::new(text::ui("Xrefs to Its Table"));
        if let Some(hint) = ItemAction::Xrefs.shortcut().map(text::key_hint) {
            xrefs = xrefs.shortcut_text(text::caption(hint));
        }
        if ui.add_enabled(has_address, xrefs).clicked() {
            picked = Some(OwnEntry::Xrefs);
            ui.close();
        }
        if ui.add(egui::Button::new(text::ui("Copy Name"))).clicked() {
            picked = Some(OwnEntry::CopyName);
            ui.close();
        }
        picked
    }

    fn name_cell(
        &self,
        ui: &mut Ui,
        index: usize,
        (name, suffix): &(String, Option<String>),
    ) -> Option<CellPick> {
        let row = &self.rows[index];
        ui.add_space(self.depth(row) as f32 * INDENT);
        let code = text::code_font(ui.style());
        let mut pick = None;
        match &row.kind {
            RowKind::Class { index, expanded } => {
                let class = &self.classes[*index];
                let (rect, response) =
                    ui.allocate_exact_size(egui::vec2(GLYPH_W, tokens::ROW), Sense::click());
                let color = if response.hovered() {
                    palette().text_strong
                } else {
                    palette().text_muted
                };
                ui.painter().text(
                    rect.center(),
                    Align2::CENTER_CENTER,
                    if *expanded { "▼" } else { "▶" },
                    fonts::caption(),
                    color,
                );
                if response.clicked() {
                    pick = Some(CellPick::Toggle);
                }
                let mut parts = vec![(name.as_str(), code, palette().code_text)];
                let suffix = suffix.as_ref().map(|s| format!("  {s}"));
                if let Some(suffix) = &suffix {
                    parts.push((suffix.as_str(), fonts::caption(), palette().text_muted));
                }
                let mark = class
                    .partial
                    .then(|| format!("  {} Partial", text::WARN_GLYPH));
                if let Some(mark) = &mark {
                    parts.push((mark.as_str(), fonts::caption(), palette().warn));
                }
                cell(ui, text::baseline_job(&parts), Some(&class_tip(class)));
            }
            RowKind::Member(member) => {
                ui.add_space(GLYPH_W);
                let color = match member.kind {
                    MemberKind::Base | MemberKind::Derived if member.class.is_some() => {
                        palette().text_strong
                    }
                    MemberKind::VTable | MemberKind::Record => palette().observed_bytes,
                    _ if member.function => palette().code_text,
                    _ => palette().text,
                };
                let mut parts = vec![(name.as_str(), code, color)];
                let suffix = suffix.as_ref().map(|s| format!("  {s}"));
                if let Some(suffix) = &suffix {
                    let tone = if member.inferred && member.kind == MemberKind::Slot {
                        palette().inferred
                    } else {
                        palette().text_muted
                    };
                    parts.push((suffix.as_str(), fonts::caption(), tone));
                }
                cell(
                    ui,
                    text::baseline_job(&parts),
                    Some(&member_tip(member, name)),
                );
            }
            RowKind::Loading => {
                ui.add_space(GLYPH_W);
                ui.add(egui::Spinner::new().size(tokens::CAPTION));
                cell(ui, text::caption(name), None);
            }
            RowKind::Failed { message, .. } => {
                ui.add_space(GLYPH_W);
                if ui.add(widgets::small_action("Retry")).clicked() {
                    pick = Some(CellPick::Meta);
                }
                cell(ui, text::caption(name).color(palette().bad), Some(message));
            }
            RowKind::More { .. } => {
                ui.add_space(GLYPH_W);
                if ui
                    .add(widgets::small_action(name))
                    .on_hover_text("Read the next page of this class")
                    .clicked()
                {
                    pick = Some(CellPick::Meta);
                }
            }
        }
        pick
    }

    fn basis_cell(&self, ui: &mut Ui, index: usize) {
        let (word, color, tip) = match &self.rows[index].kind {
            RowKind::Class { index, .. } => {
                let class = &self.classes[*index];
                match (class.source, class.inferred) {
                    (_, true) => (
                        "Inferred",
                        palette().inferred,
                        "A vtable without RTTI, found from code that stores its address",
                    ),
                    (ClassSource::Cpp, false) => (
                        "RTTI",
                        palette().observed,
                        "Read from the image's RTTI structures and symbols",
                    ),
                    _ => (
                        "Metadata",
                        palette().observed,
                        "Read from the image's metadata",
                    ),
                }
            }
            RowKind::Member(member) if member.inferred => {
                ("Inferred", palette().inferred, inferred_why(member))
            }
            RowKind::Member(_) => ("Observed", palette().observed, "Read from the image"),
            _ => return,
        };
        cell(ui, text::caption(word).color(color), Some(tip));
    }

    fn address_cell(&self, ui: &mut Ui, index: usize, digits: usize) {
        let Some(address) = self.address(index) else {
            return;
        };
        let code = matches!(&self.rows[index].kind, RowKind::Member(m) if m.function);
        let color = if code {
            palette().observed
        } else {
            palette().observed_bytes
        };
        cell(
            ui,
            text::code(text::addr_col(address, digits)).color(color),
            Some(&text::addr(address)),
        );
    }
}

/// Why a member is inferred, for its Basis tooltip.
fn inferred_why(member: &Member) -> &'static str {
    match member.kind {
        MemberKind::Slot if member.detail.is_some() => {
            "The slot's value is read from the table; its name is made up by the engine"
        }
        MemberKind::Slot | MemberKind::Method | MemberKind::AccessFunction => {
            "The address is read from the image; that a function starts there is inferred"
        }
        MemberKind::Constructor | MemberKind::Destructor => {
            "Found from a function that writes the class's vtable: a constructor or destructor, or code one was inlined into"
        }
        MemberKind::VTable => {
            "A table found from code that stores its address; its end is inferred"
        }
        _ => "Inferred by the engine",
    }
}

/// A class row's tooltip: name, kind, bases and where it comes from.
fn class_tip(class: &ClassRow) -> String {
    let mut tip = class.display_name().to_owned();
    if let Some(kind) = class.kind_text() {
        tip.push_str(&format!("\n{kind}"));
    }
    for base in class.bases.iter().take(8) {
        let mut line = format!("\nBase {}", base.name);
        if let Some(offset) = base.offset {
            line.push_str(&format!(" at offset {offset}"));
        }
        if base.is_virtual {
            line.push_str(" (virtual)");
        }
        tip.push_str(&line);
    }
    if let Some(address) = class.address {
        tip.push_str(&format!("\n{}", text::addr(address)));
    }
    tip.push_str("\nEnter opens it, X lists its table's references");
    text::display_text(&tip, 1024, true)
}

/// A member row's tooltip.
fn member_tip(member: &Member, name: &str) -> String {
    let mut tip = name.to_owned();
    if let Some(detail) = &member.detail {
        tip.push_str(&format!("\n{detail}"));
    }
    if let Some(address) = member.address {
        tip.push_str(&format!("\n{}", text::addr(address)));
    }
    if member.class.is_some() {
        tip.push_str("\nEnter selects this class");
    } else if member.function {
        tip.push_str("\nEnter opens the function");
    } else if member.address.is_some() {
        tip.push_str("\nEnter shows its bytes");
    }
    if member.inferred {
        tip.push_str(&format!("\n{}", inferred_why(member)));
    }
    text::display_text(&tip, 1024, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::classes::CppClass;
    use serde_json::json;

    #[test]
    fn empty_class_messages_are_scoped_to_the_available_metadata() {
        let list = SourceList::default();
        for source in [ClassSource::Cpp, ClassSource::Objc, ClassSource::Swift] {
            for filter in ["", "Dog"] {
                let line = list.empty_message(source, filter);
                assert!(
                    line.contains("available") && line.contains(filter),
                    "{line}"
                );
            }
        }
    }

    fn page() -> ClassPage {
        ClassPage::parse(
            ClassSource::Cpp,
            &json!({"status": "complete", "total": 2, "classes": [
                {"name": "Animal", "kind": "class", "source": "itanium_rtti", "vtables": 1,
                 "slots": 1, "derived": 1,
                 "vtable_list": [{"address": "0x140002510", "offset": 0, "slots": 1}]},
                {"name": "Dog", "kind": "si_class", "source": "itanium_rtti", "vtables": 1,
                 "slots": 1, "bases": [{"name": "Animal", "offset": 0, "virtual": false}]},
            ]}),
        )
        .unwrap()
    }

    #[test]
    fn skipped_class_rows_accumulate_until_the_list_is_reloaded() {
        let mut list = SourceList::default();
        for offset in [0, 2] {
            list.pending = Some(offset);
            list.receive(
                offset,
                ClassPage::parse(
                    ClassSource::Cpp,
                    &json!({
                        "status":"complete", "classes":[{"name":"ok"},null]
                    }),
                ),
            );
        }
        assert_eq!(list.skipped, 2);
        assert_eq!(list.status, Some(Status::Partial));
        list.pending = Some(0);
        list.receive(0, Ok(page()));
        assert_eq!(list.skipped, 0);
        assert_eq!(list.status, Some(Status::Complete));
    }

    fn dog() -> ClassDetail {
        ClassDetail::Cpp(
            CppClass::parse(
                &json!({"status": "complete", "class": {"name": "Dog", "source": "itanium_rtti",
                    "bases": [{"name": "Animal", "offset": 0}],
                    "vtables": [{"address": "0x140002440", "offset": 0, "slot_count": 1,
                        "slots": [{"index": 0, "name": "Dog::slot_0", "name_source": "inferred",
                                   "offset": "0x0", "target": "0x1400014f0"}]}]}}),
                0,
            )
            .unwrap(),
        )
    }

    fn browser() -> ClassBrowser {
        let mut browser = ClassBrowser {
            binary: Some((1, "a".into())),
            ..ClassBrowser::default()
        };
        browser.lists[0].pending = Some(0);
        browser.lists[0].receive(0, Ok(page()));
        browser
    }

    #[test]
    fn an_open_class_lists_its_members_under_it() {
        let mut browser = browser();
        let (rows, wanted) = browser.tree();
        assert_eq!(rows.len(), 2);
        assert!(wanted.is_empty(), "nothing open, nothing read");
        browser.toggle("Dog");
        let (rows, wanted) = browser.tree();
        assert_eq!(wanted, [(ClassSource::Cpp, "Dog".to_owned())]);
        assert_eq!(rows[2].kind, RowKind::Loading);
        let state = browser.details.entry(wanted[0].clone()).or_default();
        state.detail = Some(dog());
        let (rows, wanted) = browser.tree();
        assert!(wanted.is_empty());
        // Animal, Dog, then Dog's base, vtable and slot.
        assert_eq!(rows.len(), 5);
        let RowKind::Member(slot) = &rows[4].kind else {
            panic!("a member");
        };
        assert_eq!(slot.address, Some(0x1_4000_14f0));
        assert!(slot.function);
        assert_eq!(rows[4].class, 1);
    }

    #[test]
    fn the_selection_stays_on_its_row_and_left_steps_out() {
        let mut browser = browser();
        browser.toggle("Dog");
        browser
            .details
            .entry((ClassSource::Cpp, "Dog".into()))
            .or_default()
            .detail = Some(dog());
        let (rows, _) = browser.tree();
        browser.selected = Some(browser.row_id(&rows[4]));
        assert_eq!(browser.selected, Some(RowId::Member("Dog".into(), 2)));
        // Opening Animal above moves the row; its identity stays.
        browser.toggle("Animal");
        let (rows, _) = browser.tree();
        let at = rows
            .iter()
            .position(|row| Some(browser.row_id(row)) == browser.selected);
        assert_eq!(at, Some(5), "after Animal's loading row");
        assert!(!browser.arrow(Arrow::Left, &rows));
        assert_eq!(browser.selected, Some(RowId::Class("Dog".into())));
        // Left on an open class closes it.
        let (rows, _) = browser.tree();
        assert!(browser.arrow(Arrow::Left, &rows));
        assert!(!browser.expanded.contains(&(ClassSource::Cpp, "Dog".into())));
        // Right opens it again.
        let (rows, _) = browser.tree();
        assert!(browser.arrow(Arrow::Right, &rows));
    }

    #[test]
    fn a_base_selects_its_class_or_filters_for_it() {
        let mut browser = browser();
        browser.reveal("Animal");
        assert!(
            browser
                .expanded
                .contains(&(ClassSource::Cpp, "Animal".into()))
        );
        assert_eq!(browser.selected, Some(RowId::Class("Animal".into())));
        browser.reveal("Shape");
        assert_eq!(browser.filter, "Shape", "not loaded: looked up by name");
        assert!(browser.edited.is_some());
    }

    #[test]
    fn a_page_for_another_offset_or_binary_is_dropped() {
        let mut browser = browser();
        // An answer nobody waits for (pending is None) changes nothing.
        browser.lists[0].receive(0, Ok(ClassPage::default()));
        assert_eq!(browser.rows().len(), 2);
        // A new binary starts over.
        browser.select_binary(2, "b");
        assert!(browser.rows().is_empty());
        assert!(!browser.first_reply_ready());
        assert_eq!(browser.binary, Some((2, "b".to_owned())));
    }

    #[test]
    fn without_cpp_classes_the_metadata_list_is_shown() {
        let mut browser = ClassBrowser {
            binary: Some((1, "a".into())),
            ..ClassBrowser::default()
        };
        browser.lists[0].pending = Some(0);
        browser.lists[0].receive(
            0,
            Ok(ClassPage {
                status: Status::Complete,
                total: Some(0),
                ..ClassPage::default()
            }),
        );
        browser.summary = Some(Ok(MetadataSummary {
            objc_classes: 1,
            ..MetadataSummary::default()
        }));
        assert_eq!(browser.sources(), [ClassSource::Cpp, ClassSource::Objc]);
        browser.poll();
        assert_eq!(browser.source, ClassSource::Objc);
        // A source the user picked stays.
        browser.source = ClassSource::Cpp;
        browser.picked = true;
        browser.poll();
        assert_eq!(browser.source, ClassSource::Cpp);
    }

    #[test]
    fn a_list_read_that_never_ran_fails_its_page() {
        let ctx = egui::Context::default();
        let (worker, _) = Worker::new(|| {});
        let mut browser = ClassBrowser {
            binary: Some((1, "a".into())),
            ..ClassBrowser::default()
        };
        browser.lists[0].pending = Some(0);
        browser.lists[0].remote.request(&ctx, &worker, |_, _| {
            Err("Could not start the request".into())
        });
        for _ in 0..200 {
            browser.poll();
            if browser.first_reply_ready() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        // Not a spinner for ever: the page failed, and Retry asks again.
        assert_eq!(browser.lists[0].pending, None);
        assert_eq!(
            browser.lists[0].error,
            Some((0, "Could not start the request".into()))
        );
    }

    #[test]
    fn a_failed_class_read_offers_a_retry_row() {
        let mut browser = browser();
        browser.toggle("Dog");
        let state = browser
            .details
            .entry((ClassSource::Cpp, "Dog".into()))
            .or_default();
        state.error = Some((0, "read_class: busy".into()));
        let (rows, _) = browser.tree();
        assert_eq!(
            rows[2].kind,
            RowKind::Failed {
                offset: 0,
                message: "read_class: busy".into()
            }
        );
    }
}
