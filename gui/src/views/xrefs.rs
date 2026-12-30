// theme-lint: 0
//! Cross-references to an item: every site that calls, jumps to, reads,
//! writes or takes the address of a function, import, global or string,
//! from the engine's `xrefs`, as a table (Kind, Site, Function, Preview)
//! in the References view.
//!
//! Sites are observed instructions; that they refer to the target, and the
//! functions that hold them, are inferred. An empty answer is labelled as
//! the engine words it: the index is bounded, so it is not evidence that
//! nothing uses the target.

use egui::Ui;

use super::inspection::{
    Action, ListColumn, ListCommand, ListContext, ListState, context_keys, count_line,
    function_name, list_digits, list_table, name_with_suffix, take_pointer,
};
use crate::item_menu::{ItemAction, ItemTarget};
use crate::mcp::tools::Status;
use crate::mcp::xrefs::{XrefKind, XrefPage, XrefRow, XrefTarget};
use crate::overview::{Col, Measure, cell, error_line, status_badge};
use crate::remote::Remote;
use crate::theme::{fonts, palette, text, widgets};
use crate::worker::Worker;
use crate::worker::xrefs::{Lookup, LookupFn, read_preview, read_xrefs};

/// The table's columns, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum XrefColumn {
    Kind,
    Site,
    Function,
    Preview,
}

impl XrefColumn {
    pub const ALL: [XrefColumn; 4] = [
        XrefColumn::Kind,
        XrefColumn::Site,
        XrefColumn::Function,
        XrefColumn::Preview,
    ];

    fn of(index: usize) -> Self {
        Self::ALL[index.min(Self::ALL.len() - 1)]
    }
}

/// The engine's order (by site): no column header is marked.
pub const NATURAL_SORT: widgets::Sort = widgets::Sort {
    column: usize::MAX,
    descending: false,
};

/// Cross-references to one target, page by page.
pub struct Xrefs {
    binary: Option<(u64, String)>,
    target: Option<XrefTarget>,
    /// The target is the open function, and follows it (no X yet).
    implicit: bool,
    rows: Vec<XrefRow>,
    status: Option<Status>,
    total: Option<usize>,
    by_kind: Vec<(XrefKind, usize)>,
    next: Option<usize>,
    note: Option<String>,
    message: Option<String>,
    subject: Option<String>,
    warnings: Vec<String>,
    error: Option<(usize, String)>,
    pending: Option<usize>,
    remote: Remote<(usize, Result<XrefPage, String>)>,
    /// Show one kind only (by its label: a call through a slot is a call).
    pub filter: Option<String>,
    pub sort: widgets::Sort,
    pub list: ListState,
    previews: Lookup<String>,
    /// What the header calls an explicit target.
    label: Option<String>,
    /// Select the first row when it arrives.
    select_first: bool,
}

impl Default for Xrefs {
    fn default() -> Self {
        Self {
            binary: None,
            target: None,
            implicit: true,
            rows: Vec::new(),
            status: None,
            total: None,
            by_kind: Vec::new(),
            next: None,
            note: None,
            message: None,
            subject: None,
            warnings: Vec::new(),
            error: None,
            pending: None,
            remote: Remote::default(),
            filter: None,
            sort: NATURAL_SORT,
            list: ListState::default(),
            previews: Lookup::new(read_preview as LookupFn<String>),
            label: None,
            select_first: false,
        }
    }
}

impl Xrefs {
    /// Show the cross-references to `target` (X on an item). It stays the
    /// target until another X or a new binary.
    pub fn open(&mut self, target: XrefTarget) {
        self.open_labelled(target, None);
    }

    /// [`Xrefs::open`] with what the header calls the target (a string's
    /// text, a name); the first reference is selected once it is in, so
    /// Enter follows it.
    pub fn open_labelled(&mut self, target: XrefTarget, label: Option<String>) {
        let same = self.target.as_ref() == Some(&target);
        self.implicit = false;
        if !same {
            self.set_target(Some(target));
            self.label = label;
            self.select_first = true;
        } else if label.is_some() {
            self.label = label;
        }
    }

    pub fn target(&self) -> Option<&XrefTarget> {
        self.target.as_ref()
    }

    /// The target follows the open function (no X yet, or after
    /// "Open Function").
    pub fn implicit(&self) -> bool {
        self.implicit
    }

    fn set_target(&mut self, target: Option<XrefTarget>) {
        self.remote.cancel();
        self.target = target;
        self.label = None;
        self.select_first = false;
        self.clear_rows();
        self.filter = None;
        self.list = ListState::default();
    }

    fn clear_rows(&mut self) {
        self.rows.clear();
        self.status = None;
        self.total = None;
        self.by_kind.clear();
        self.next = None;
        self.note = None;
        self.message = None;
        self.subject = None;
        self.warnings.clear();
        self.error = None;
        self.pending = None;
    }

    /// The first page is in (or failed).
    pub fn first_reply_ready(&self) -> bool {
        self.status.is_some() || self.error.is_some()
    }

    pub fn rows(&self) -> &[XrefRow] {
        &self.rows
    }

    fn select_binary(&mut self, generation: u64, binary_id: &str) {
        if self
            .binary
            .as_ref()
            .is_some_and(|(g, id)| *g == generation && id == binary_id)
        {
            return;
        }
        // A target named before the first frame (X from another view)
        // belongs to this binary; a later new binary starts over.
        let first = self.binary.is_none();
        self.binary = Some((generation, binary_id.to_owned()));
        self.previews.reset();
        if !first {
            self.implicit = true;
            self.set_target(None);
        }
    }

    fn request(&mut self, ctx: &egui::Context, worker: &Worker, binary_id: &str, offset: usize) {
        let Some(target) = self.target.clone() else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        self.pending = Some(offset);
        self.error = None;
        let binary_id = binary_id.to_owned();
        self.remote.request(ctx, worker, move |worker, current| {
            Ok((
                offset,
                read_xrefs(worker, &binary_id, &target, offset, current),
            ))
        });
    }

    /// Take a page that arrived.
    pub fn receive_page(&mut self, offset: usize, result: Result<XrefPage, String>) {
        if self.pending != Some(offset) {
            return;
        }
        self.pending = None;
        match result {
            Ok(page) => {
                if offset == 0 {
                    self.rows.clear();
                    self.by_kind = page.by_kind;
                    self.note = page.note;
                    self.message = page.message;
                    self.subject = page.subject;
                    self.warnings = page.warnings;
                    self.status = Some(page.status);
                } else if page.status != Status::Complete {
                    self.status = Some(page.status);
                }
                self.rows.extend(page.rows);
                if std::mem::take(&mut self.select_first) && !self.rows.is_empty() {
                    self.list.selected = Some(0);
                }
                self.total = page.total.or(self.total);
                self.next = page.next_offset.filter(|&next| next > offset);
            }
            Err(message) => self.error = Some((offset, message)),
        }
    }

    /// The kinds with their counts, by label (a call through a slot is a
    /// call): from the engine's counts over every page.
    pub fn kinds(&self) -> Vec<(String, usize)> {
        let mut kinds: Vec<(String, usize)> = Vec::new();
        for (kind, count) in &self.by_kind {
            let label = kind.label();
            match kinds.iter_mut().find(|(known, _)| *known == label) {
                Some((_, total)) => *total += count,
                None => kinds.push((label, *count)),
            }
        }
        kinds
    }

    /// The rows shown, as indexes into the loaded rows: the kind filter,
    /// then the sort (the engine's order for [`NATURAL_SORT`]).
    pub fn order(&self, names: &dyn Fn(&XrefRow) -> String) -> Vec<usize> {
        let mut order: Vec<usize> = (0..self.rows.len())
            .filter(|&index| {
                self.filter
                    .as_ref()
                    .is_none_or(|label| self.rows[index].kind.label() == *label)
            })
            .collect();
        if self.sort == NATURAL_SORT {
            return order;
        }
        let rows = &self.rows;
        order.sort_by(|&a, &b| {
            let (x, y) = (&rows[a], &rows[b]);
            let ordering = match XrefColumn::of(self.sort.column) {
                XrefColumn::Kind => x.kind.label().cmp(&y.kind.label()),
                XrefColumn::Site => x.site.cmp(&y.site),
                XrefColumn::Function => names(x).cmp(&names(y)),
                XrefColumn::Preview => std::cmp::Ordering::Equal,
            };
            let ordering = if self.sort.descending {
                ordering.reverse()
            } else {
                ordering
            };
            ordering.then(x.site.cmp(&y.site))
        });
        order
    }

    /// The References view's Xrefs: the target line, the kinds, then the
    /// table. `function` is the open function, the target until an X.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        worker: &Worker,
        binary: Option<(u64, &str)>,
        function: Option<u64>,
        cx: &ListContext<'_>,
    ) -> Option<Action> {
        let Some((generation, binary_id)) = binary else {
            widgets::empty_state(ui, "Open a binary to see its cross-references.", None);
            return None;
        };
        let ctx = ui.ctx().clone();
        self.select_binary(generation, binary_id);
        if self.implicit {
            let wanted = function.map(XrefTarget::Address);
            if self.target != wanted {
                self.set_target(wanted);
            }
        }
        match self.remote.poll() {
            Some(Ok((offset, result))) => self.receive_page(offset, result),
            // A read that never answered fails the page waiting.
            Some(Err(message)) => {
                if let Some(offset) = self.pending {
                    self.receive_page(offset, Err(message));
                }
            }
            None => {}
        }
        let Some(target) = self.target.clone() else {
            widgets::empty_state(
                ui,
                "Select a function, or press X on an address, global or string.",
                None,
            );
            return None;
        };
        if !self.first_reply_ready() && self.pending.is_none() {
            self.request(&ctx, worker, binary_id, 0);
        }
        let mut action = None;
        // The target and the count. The status, count and action sit on the
        // right; the name takes what is left and is cut with "…", so a long
        // string never widens the inspector.
        let mut open_function = false;
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                open_function = !self.implicit
                    && function.is_some()
                    && ui
                        .add(widgets::small_action("Open Function"))
                        .on_hover_text("Show the cross-references to the open function")
                        .clicked();
                if self.pending.is_some() {
                    ui.spinner();
                }
                if let Some(status) = &self.status {
                    ui.label(text::caption(count_line(
                        self.rows.len(),
                        self.total,
                        ("reference", "references"),
                    )));
                    if *status != Status::Complete {
                        let mut tip = self.note.clone().unwrap_or_default();
                        for warning in &self.warnings {
                            tip.push('\n');
                            tip.push_str(warning);
                        }
                        status_badge(ui, status, tip.trim());
                    }
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.label(text::caption("To"));
                    let (name, address) = self.target_name(&target, cx);
                    let shown_address = address
                        .filter(|address| !name.contains(&format!("{address:x}")))
                        .map(text::addr);
                    let reserve = shown_address.as_ref().map_or(0.0, |address| {
                        let galley = ui.painter().layout_no_wrap(
                            address.clone(),
                            fonts::code_meta(),
                            palette().observed,
                        );
                        galley.size().x + ui.spacing().item_spacing.x
                    });
                    let hover = match address {
                        Some(address) => format!("{name}\n{}", text::addr(address)),
                        None => name.clone(),
                    };
                    let room = (ui.available_width() - reserve).max(0.0);
                    ui.scope(|ui| {
                        ui.set_max_width(room);
                        ui.add(
                            egui::Label::new(text::code(&name).color(palette().code_text))
                                .truncate(),
                        )
                        .on_hover_text(hover);
                    });
                    if let Some(address) = shown_address {
                        ui.label(text::code_meta(address).color(palette().observed));
                    }
                });
            });
        });
        if open_function {
            self.implicit = true;
            self.set_target(function.map(XrefTarget::Address));
        }
        if let Some((offset, message)) = &self.error {
            let offset = *offset;
            let mut retry = false;
            ui.horizontal(|ui| {
                error_line(ui, message);
                retry = ui.add(widgets::small_action("Retry")).clicked();
            });
            if retry {
                self.error = None;
                self.request(&ctx, worker, binary_id, offset);
            }
        }
        // The kinds, as a filter.
        let kinds = self.kinds();
        if kinds.len() > 1 {
            ui.horizontal_wrapped(|ui| {
                let total: usize = kinds.iter().map(|(_, count)| count).sum();
                if widgets::sub_tab(
                    ui,
                    self.filter.is_none(),
                    &format!("All {}", text::grouped(total as u64)),
                )
                .clicked()
                {
                    self.filter = None;
                    self.list = ListState::default();
                }
                for (label, count) in &kinds {
                    let selected = self.filter.as_deref() == Some(label.as_str());
                    if widgets::sub_tab(
                        ui,
                        selected,
                        &format!("{label} {}", text::grouped(*count as u64)),
                    )
                    .clicked()
                    {
                        self.filter = (!selected).then(|| label.clone());
                        self.list = ListState::default();
                    }
                }
            });
        }
        if self.rows.is_empty() {
            if let Some(message) = &self.message {
                widgets::empty_state(ui, message, None);
            } else if self.status.as_ref().is_some_and(Status::has_answer) {
                let note = self.note.clone().unwrap_or_else(|| {
                    "No reference found. The engine reads direct references only, so this is not evidence that nothing uses it.".into()
                });
                widgets::empty_state(ui, &note, None);
            }
            return action;
        }
        let names = |row: &XrefRow| match row.function {
            Some(function) => function_name(cx, function, row.function_name.as_deref()),
            None => String::new(),
        };
        let order = self.order(&names);
        let natural = self.sort == NATURAL_SORT && self.filter.is_none();
        // In the engine's order the table spans the total; rows not in
        // yet show "…".
        let extent = match self.total {
            Some(total) if natural => total.max(order.len()),
            _ => order.len(),
        };
        let keys = context_keys(ui, cx);
        let command = self.list.apply(&keys, order.len());
        let measure = Measure::new(ui);
        let digits = list_digits(
            cx.addr_width,
            self.rows.iter().filter_map(|row| row.site).max(),
        );
        let function_texts: Vec<String> = order
            .iter()
            .map(|&index| function_text(&self.rows[index], &names(&self.rows[index])))
            .collect();
        let widest_function = function_texts
            .iter()
            .map(|text| text.chars().count())
            .max()
            .unwrap_or(8);
        let kind_labels: Vec<String> = self.rows.iter().map(|row| row.kind.label()).collect();
        let columns = [
            ListColumn::new(
                "Kind",
                Col::fixed(
                    measure
                        .caption_widest(ui, kind_labels.iter().map(String::as_str))
                        .max(measure.caption(ui, "Kind ▼")),
                ),
            )
            .sortable(),
            ListColumn::new(
                "Site",
                Col::fixed(measure.mono(digits).max(measure.caption(ui, "Site ▼"))),
            )
            .sortable(),
            ListColumn::new(
                "Function",
                Col::flex(measure.mono(widest_function), measure.mono(10)),
            )
            .sortable(),
            ListColumn::new(
                "Preview",
                Col::flex(measure.mono(28), measure.mono(10))
                    .optional(1)
                    .yielding(),
            ),
        ];
        let rows = &self.rows;
        let previews = &self.previews;
        let mut sort = self.sort;
        let out = list_table(
            ui,
            ("xrefs", target.label()),
            &columns,
            extent,
            &mut self.list,
            Some(&mut sort),
            |index| index < order.len(),
            |index| {
                let row = &rows[order[index]];
                Some(ItemTarget::Line {
                    address: row.site,
                    text: row_line(row, &function_texts[index], previews, digits),
                })
            },
            |ui, index, column| {
                let row = &rows[order[index]];
                xref_cell(
                    ui,
                    row,
                    XrefColumn::of(column),
                    &function_texts[index],
                    previews,
                    digits,
                );
            },
        );
        if sort != self.sort {
            self.sort = sort;
        }
        // Previews of the sites on show.
        self.previews.forget_unsent();
        if let (Some(first), Some(last)) = (out.first, out.last) {
            for &index in order.iter().take(last + 1).skip(first) {
                let row = &self.rows[index];
                if let Some(site) = row.site.filter(|_| row.kind.is_code()) {
                    self.previews.want(site);
                }
            }
        }
        self.previews.pump(&ctx, worker, binary_id);
        let follow = |index: usize| -> Option<Action> {
            let row = self.rows.get(*order.get(index)?)?;
            Some(Action::GoTo {
                address: row.site?,
                function: row.function,
            })
        };
        if let Some(index) = take_pointer(&mut self.list, &out) {
            action = follow(index);
        }
        match command {
            Some(ListCommand::Follow(index)) => action = follow(index).or(action),
            Some(ListCommand::Xrefs(index)) => {
                if let Some(row) = order.get(index).and_then(|&i| self.rows.get(i))
                    && let Some(address) = row.function.or(row.site)
                {
                    action = Some(Action::Xrefs(
                        XrefTarget::Address(address),
                        row.function.map(|_| names(row)),
                    ));
                }
            }
            None => {}
        }
        if let Some((picked, target, index)) = out.picked {
            action = match picked {
                ItemAction::Select => action,
                ItemAction::Follow => follow(index),
                _ => Some(Action::Item(picked, target)),
            };
        }
        // Paging: near the end in the engine's order; every page when the
        // rows are filtered or sorted (the engine counts them all).
        let more = self
            .next
            .filter(|_| self.pending.is_none() && self.error.is_none());
        if let Some(offset) = more
            && (!natural
                || out
                    .last
                    .is_some_and(|last| widgets::wants_more(last, self.rows.len(), self.total)))
        {
            self.request(&ctx, worker, binary_id, offset);
        }
        action
    }

    /// The target's name and address for the header line.
    fn target_name(&self, target: &XrefTarget, cx: &ListContext<'_>) -> (String, Option<u64>) {
        match target {
            XrefTarget::Address(address) => {
                let name = self
                    .label
                    .clone()
                    .or_else(|| (cx.names)(*address))
                    .or_else(|| self.subject.clone())
                    .unwrap_or_else(|| text::addr(*address));
                (name, Some(*address))
            }
            XrefTarget::Name(name) => (name.clone(), None),
        }
    }
}

/// The Function cell's text: `name+0x14` (the site's offset in it).
fn function_text(row: &XrefRow, name: &str) -> String {
    match (row.function, row.site) {
        (Some(function), Some(site)) if site > function => format!("{name}+{:#x}", site - function),
        (Some(_), _) => name.to_owned(),
        (None, _) => match &row.section {
            Some(section) => format!("in {section}"),
            None => String::new(),
        },
    }
}

/// The row as one line of text (Copy Line).
fn row_line(row: &XrefRow, function: &str, previews: &Lookup<String>, digits: usize) -> String {
    let mut parts = vec![row.kind.label()];
    if let Some(site) = row.site {
        parts.push(text::addr_col(site, digits));
    }
    if !function.is_empty() {
        parts.push(function.to_owned());
    }
    if let Some(Ok(preview)) = row.site.and_then(|site| previews.get(site)) {
        parts.push(preview.clone());
    }
    parts.join("  ")
}

fn xref_cell(
    ui: &mut Ui,
    row: &XrefRow,
    column: XrefColumn,
    function: &str,
    previews: &Lookup<String>,
    digits: usize,
) {
    match column {
        XrefColumn::Kind => {
            let color = match row.kind {
                XrefKind::Write | XrefKind::ReadWrite => palette().warn,
                XrefKind::Read => palette().ok,
                XrefKind::Call | XrefKind::ImportCall => palette().keyword,
                _ => palette().text_muted,
            };
            cell(
                ui,
                text::caption(row.kind.label()).color(color),
                Some(row.kind.describe()),
            );
        }
        XrefColumn::Site => {
            if let Some(site) = row.site {
                cell(
                    ui,
                    text::code(text::addr_col(site, digits)).color(palette().observed),
                    Some(&format!(
                        "{}: the {} that refers to the target (observed)",
                        text::addr(site),
                        if row.kind.is_code() {
                            "instruction"
                        } else {
                            "data word"
                        }
                    )),
                );
            }
        }
        XrefColumn::Function => {
            if row.function.is_some() {
                let (name, offset) = match function.rfind('+') {
                    Some(at) => (&function[..at], Some(&function[at + 1..])),
                    None => (function, None),
                };
                let color = if row.annotated {
                    palette().comment
                } else {
                    palette().inferred
                };
                let job = match offset {
                    Some(offset) => text::baseline_job(&[
                        (name, text::code_font(ui.style()), color),
                        (
                            &format!("+{offset}"),
                            fonts::code_meta(),
                            palette().text_muted,
                        ),
                    ]),
                    None => name_with_suffix(ui, name, None, color),
                };
                cell(
                    ui,
                    job,
                    Some(&format!(
                        "{function}\nThe function that holds the site (inferred)"
                    )),
                );
            } else if !function.is_empty() {
                cell(ui, text::caption(function), None);
            }
        }
        XrefColumn::Preview => {
            if !row.kind.is_code() {
                let evidence = row.evidence.as_deref().unwrap_or("value").replace('_', " ");
                cell(
                    ui,
                    text::caption(format!("pointer ({evidence})")),
                    Some("A data word whose value is the target's address"),
                );
                return;
            }
            match row.site.and_then(|site| previews.get(site)) {
                Some(Ok(preview)) => {
                    cell(ui, text::code(preview).color(palette().code_text), None);
                }
                Some(Err(error)) => {
                    cell(
                        ui,
                        text::caption(text::ELLIPSIS).color(palette().text_weak),
                        Some(&text::error_text(error).message),
                    );
                }
                None => {
                    ui.label(text::caption(text::ELLIPSIS).color(palette().text_weak));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::xrefs::XrefPage;

    fn fixture(name: &str) -> XrefPage {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/xrefs")
            .join(name);
        XrefPage::parse(&serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()).unwrap()
    }

    fn loaded(pages: &[&str]) -> Xrefs {
        let mut xrefs = Xrefs::default();
        xrefs.open(XrefTarget::Name("strcoll".into()));
        let mut offset = 0;
        for name in pages {
            xrefs.pending = Some(offset);
            let page = fixture(name);
            let next = page.next_offset;
            xrefs.receive_page(offset, Ok(page));
            offset = next.unwrap_or(offset);
        }
        xrefs
    }

    #[test]
    fn pages_append_until_next_offset_ends() {
        let xrefs = loaded(&[
            "xrefs-strcoll-page1.json",
            "xrefs-strcoll-page2.json",
            "xrefs-strcoll-page3.json",
        ]);
        assert_eq!(xrefs.rows().len(), 9);
        assert_eq!(xrefs.total, Some(9));
        assert_eq!(xrefs.next, None);
        assert_eq!(
            xrefs.kinds(),
            vec![("jump".to_owned(), 8), ("offset".to_owned(), 1)]
        );
    }

    #[test]
    fn a_stale_page_is_dropped() {
        let mut xrefs = loaded(&["xrefs-strcoll-page1.json"]);
        xrefs.receive_page(8, Ok(fixture("xrefs-strcoll-page3.json")));
        assert_eq!(xrefs.rows().len(), 4, "no request was out for offset 8");
    }

    #[test]
    fn the_kind_filter_and_sort_order_the_rows() {
        let mut xrefs = loaded(&[
            "xrefs-strcoll-page1.json",
            "xrefs-strcoll-page2.json",
            "xrefs-strcoll-page3.json",
        ]);
        let names = |row: &XrefRow| format!("{:x}", row.function.unwrap_or(0));
        assert_eq!(xrefs.order(&names).len(), 9);
        xrefs.filter = Some("offset".into());
        let order = xrefs.order(&names);
        assert_eq!(order.len(), 1);
        assert_eq!(xrefs.rows()[order[0]].kind, XrefKind::Offset);
        xrefs.filter = None;
        xrefs.sort = widgets::Sort {
            column: XrefColumn::Site as usize,
            descending: true,
        };
        let order = xrefs.order(&names);
        let sites: Vec<u64> = order
            .iter()
            .map(|&i| xrefs.rows()[i].site.unwrap())
            .collect();
        assert!(sites.windows(2).all(|pair| pair[0] >= pair[1]));
    }

    #[test]
    fn a_new_target_starts_over_and_the_same_one_keeps_its_rows() {
        let mut xrefs = loaded(&["xrefs-strcoll-page1.json"]);
        xrefs.open(XrefTarget::Name("strcoll".into()));
        assert_eq!(xrefs.rows().len(), 4);
        assert!(!xrefs.implicit());
        xrefs.open(XrefTarget::Address(0x1_0000_c0d8));
        assert!(xrefs.rows().is_empty());
        assert!(!xrefs.first_reply_ready());
        assert_eq!(xrefs.target(), Some(&XrefTarget::Address(0x1_0000_c0d8)));
    }

    #[test]
    fn a_target_named_before_the_first_frame_stays_until_a_new_binary() {
        let mut xrefs = Xrefs::default();
        xrefs.open(XrefTarget::Address(0x1_0000_4e06));
        xrefs.select_binary(1, "ls");
        assert_eq!(xrefs.target(), Some(&XrefTarget::Address(0x1_0000_4e06)));
        assert!(!xrefs.implicit());
        xrefs.select_binary(1, "ls");
        assert!(!xrefs.implicit());
        xrefs.select_binary(2, "cp");
        assert_eq!(xrefs.target(), None);
        assert!(xrefs.implicit(), "a new binary follows its open function");
    }

    #[test]
    fn an_x_selects_the_first_reference_once_it_is_in() {
        let mut xrefs = Xrefs::default();
        xrefs.open_labelled(XrefTarget::Address(0x1_0000_4e06), Some("usage".into()));
        assert_eq!(xrefs.list.selected, None);
        xrefs.pending = Some(0);
        xrefs.receive_page(0, Ok(fixture("xrefs-string.json")));
        assert_eq!(xrefs.list.selected, Some(0));
        assert_eq!(xrefs.label.as_deref(), Some("usage"));
    }

    #[test]
    fn readers_and_writers_of_a_global() {
        let mut xrefs = Xrefs::default();
        xrefs.open(XrefTarget::Address(0x1_0000_c0d8));
        xrefs.pending = Some(0);
        xrefs.receive_page(0, Ok(fixture("xrefs-global.json")));
        let kinds: Vec<String> = xrefs.rows().iter().map(|row| row.kind.label()).collect();
        assert_eq!(kinds, ["write", "read"]);
        assert_eq!(
            xrefs.kinds(),
            vec![("read".to_owned(), 1), ("write".to_owned(), 1)]
        );
    }

    #[test]
    fn the_function_cell_carries_the_offset_of_the_site() {
        let row = XrefRow {
            kind: XrefKind::Offset,
            site: Some(0x1_0000_4308),
            target: None,
            function: Some(0x1_0000_42ec),
            function_name: None,
            annotated: false,
            section: None,
            evidence: None,
            confidence: None,
        };
        assert_eq!(function_text(&row, "usage"), "usage+0x1c");
        let entry = XrefRow {
            site: Some(0x1_0000_42ec),
            ..row.clone()
        };
        assert_eq!(function_text(&entry, "usage"), "usage");
        let word = XrefRow {
            kind: XrefKind::Pointer,
            function: None,
            section: Some("__const".into()),
            ..row
        };
        assert_eq!(function_text(&word, ""), "in __const");
    }
}
