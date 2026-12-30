// theme-lint: 0
//! Data flow: where a value comes from, where it goes, and what the
//! callers pass, as a table (Kind, Site, Function, Value) in the
//! References view, from the engine's `value_origin`, `value_uses` and
//! `caller_args`.
//!
//! Every source, use and call site is inferred; the sites are observed
//! instructions. A parameter source continues in the callers: its call
//! sites are asked for at once and follow the sources, so the argument
//! setup in each caller is one Enter away. The sites of every row are
//! highlighted in both code views ([`Flow::marks`]).

use egui::Ui;

use super::inspection::{
    Action, ListColumn, ListCommand, ListContext, ListState, context_keys, count_line,
    function_name, list_digits, list_table, name_with_suffix, take_pointer,
};
use crate::item_menu::{ItemAction, ItemTarget};
use crate::mcp::tools::Status;
use crate::overview::{Col, Measure, cell, error_line, status_badge};
use crate::remote::Remote;
use crate::theme::{fonts, palette, text, widgets};
use crate::worker::Worker;
use crate::worker::flow::{FlowKind, FlowPage, FlowQuestion, FlowRow, ROW_LIMIT, read_flow};

/// The table's columns, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FlowColumn {
    Kind,
    Site,
    Function,
    Value,
}

impl FlowColumn {
    pub const ALL: [FlowColumn; 4] = [
        FlowColumn::Kind,
        FlowColumn::Site,
        FlowColumn::Function,
        FlowColumn::Value,
    ];

    fn of(index: usize) -> Self {
        Self::ALL[index.min(Self::ALL.len() - 1)]
    }
}

/// One question for the table, as the tab asks it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowRequest {
    pub question: FlowQuestion,
    /// What the header names: the variable or parameter (`x1`, `v3`).
    pub subject: String,
    /// The function the question is about.
    pub function: Option<u64>,
    /// Rows known before the answer: a parameter's own row when its
    /// callers are asked at once.
    pub leading: Vec<FlowRow>,
}

impl FlowRequest {
    /// The header's verb.
    fn verb(&self) -> String {
        match &self.question {
            FlowQuestion::Origin { .. } => "Origin of".into(),
            FlowQuestion::Uses { .. } => "Uses of".into(),
            FlowQuestion::Callers { arg, .. } if self.leading.is_empty() => {
                format!("Argument {arg} passed for")
            }
            FlowQuestion::Callers { .. } => "Origin of".into(),
        }
    }

    /// What an empty answer says.
    fn empty_line(&self) -> &'static str {
        match &self.question {
            FlowQuestion::Origin { .. } => "No source in the available analysis.",
            FlowQuestion::Uses { .. } => "No use in the available analysis of this function.",
            FlowQuestion::Callers { .. } => {
                "No matching direct call in the available analysis. Calls through registers and tables are not listed."
            }
        }
    }
}

/// The answer to one question (the asked one, or the callers a parameter
/// source continues in), page by page.
#[derive(Debug, Default)]
struct Part {
    question: Option<FlowQuestion>,
    rows: Vec<FlowRow>,
    status: Option<Status>,
    total: Option<usize>,
    next: Option<usize>,
    function: Option<u64>,
    notes: Vec<String>,
    partial_reasons: Vec<String>,
    message: Option<String>,
    error: Option<(usize, String)>,
}

impl Part {
    fn new(question: FlowQuestion) -> Self {
        Self {
            question: Some(question),
            ..Default::default()
        }
    }

    fn receive(&mut self, offset: usize, result: Result<FlowPage, String>) {
        match result {
            Ok(page) => {
                if offset == 0 {
                    self.rows.clear();
                    self.status = Some(page.status);
                    self.function = page.function;
                    self.notes = page.notes;
                    self.partial_reasons = page.partial_reasons;
                    self.message = page.message;
                } else if page.status != Status::Complete {
                    self.status = Some(page.status);
                }
                let room = ROW_LIMIT.saturating_sub(self.rows.len());
                let cut = page.rows.len() > room;
                self.rows.extend(page.rows.into_iter().take(room));
                self.total = page.total.or(self.total);
                self.next = page
                    .next_offset
                    .filter(|&next| next > offset && !cut && self.rows.len() < ROW_LIMIT);
                self.error = None;
            }
            Err(message) => self.error = Some((offset, message)),
        }
    }

    fn answered(&self) -> bool {
        self.status.is_some() || self.error.is_some()
    }
}

/// Which part a page belongs to.
const ASKED: usize = 0;
const CALLERS: usize = 1;

/// The data-flow table and its requests.
#[derive(Default)]
pub struct Flow {
    binary: Option<(u64, String)>,
    request: Option<FlowRequest>,
    /// The asked question, then the callers of a parameter source.
    parts: Vec<Part>,
    /// The page in flight: (part, offset).
    pending: Option<(usize, usize)>,
    remote: Remote<(usize, usize, Result<FlowPage, String>)>,
    /// Other instructions to ask the first question at, in order, while
    /// the engine answers that one does not hold the value (`not_found`).
    fallbacks: Vec<FlowQuestion>,
    pub list: ListState,
    /// Bumped whenever the rows change, so the marks are applied again.
    revision: u64,
}

impl Flow {
    /// Ask `request` for the binary `binary_id` of `generation`; the
    /// first page goes out at once. Any earlier question is dropped.
    pub fn open(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        binary: (u64, &str),
        request: FlowRequest,
    ) {
        self.open_with(ctx, worker, binary, request, Vec::new());
    }

    /// [`Flow::open`], with other instructions to ask at while the engine
    /// answers `not_found` (the value is not at the first one).
    pub fn open_with(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        (generation, binary_id): (u64, &str),
        request: FlowRequest,
        fallbacks: Vec<FlowQuestion>,
    ) {
        self.remote.cancel();
        self.fallbacks = fallbacks;
        self.binary = Some((generation, binary_id.to_owned()));
        self.parts = vec![Part::new(request.question.clone())];
        self.request = Some(request);
        self.pending = None;
        self.list = ListState::default();
        self.list.selected = Some(0);
        self.revision += 1;
        self.ask(ctx, worker, ASKED, 0);
    }

    /// Forget the question and its marks.
    pub fn clear(&mut self) {
        self.remote.cancel();
        self.request = None;
        self.parts.clear();
        self.pending = None;
        self.list = ListState::default();
        self.revision += 1;
    }

    /// Forget a question asked about another binary (or another open of
    /// it) than `binary`, the tab's own: its rows, marks and pages in
    /// flight. The tab calls this every frame, so the marks do not reach
    /// another file while the table is hidden.
    pub fn follow(&mut self, binary: Option<(u64, &str)>) {
        let asked_other = self.binary.as_ref().is_some_and(|(g, id)| {
            binary.is_none_or(|(generation, binary_id)| *g != generation || id != binary_id)
        });
        if asked_other {
            self.clear();
            self.binary = None;
        }
    }

    pub fn request(&self) -> Option<&FlowRequest> {
        self.request.as_ref()
    }

    /// Bumped whenever the rows (and so the marks) change.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// No page in flight.
    pub fn idle(&self) -> bool {
        self.pending.is_none()
    }

    /// The first answer is in (or failed), or nothing was asked.
    pub fn first_reply_ready(&self) -> bool {
        self.parts.first().is_none_or(Part::answered)
    }

    /// Every row, in table order: the leading rows, the answer, then the
    /// callers a parameter source continues in.
    pub fn rows(&self) -> Vec<&FlowRow> {
        let leading = self.request.iter().flat_map(|request| &request.leading);
        leading
            .chain(self.parts.iter().flat_map(|part| &part.rows))
            .collect()
    }

    /// The instructions to highlight: every row's site and the
    /// instructions that define its value, sorted.
    pub fn marks(&self) -> Vec<u64> {
        let mut marks: Vec<u64> = self
            .rows()
            .into_iter()
            .flat_map(|row| row.marks.iter().copied())
            .collect();
        marks.sort_unstable();
        marks.dedup();
        marks
    }

    fn ask(&mut self, ctx: &egui::Context, worker: &Worker, part: usize, offset: usize) {
        let Some((_, binary_id)) = self.binary.clone() else {
            return;
        };
        let Some(question) = self.parts.get(part).and_then(|p| p.question.clone()) else {
            return;
        };
        if self.pending.is_some() {
            return;
        }
        self.pending = Some((part, offset));
        let fallbacks = if part == ASKED && offset == 0 {
            self.fallbacks.clone()
        } else {
            Vec::new()
        };
        self.remote.request(ctx, worker, move |worker, current| {
            let mut page = read_flow(worker, &binary_id, &question, offset, current);
            for fallback in fallbacks {
                if !matches!(&page, Ok(page) if page.status == Status::NotFound) {
                    break;
                }
                page = read_flow(worker, &binary_id, &fallback, offset, current);
            }
            Ok((part, offset, page))
        });
    }

    /// Take a page that arrived (the tab calls this every frame, so the
    /// marks follow while the table is hidden); a parameter source asks
    /// for its callers next.
    pub fn poll(&mut self, ctx: &egui::Context, worker: &Worker) {
        match self.remote.poll() {
            Some(Ok((part, offset, result))) => self.receive(part, offset, result),
            // A read that never answered fails the page waiting.
            Some(Err(message)) => {
                if let Some((part, offset)) = self.pending {
                    self.receive(part, offset, Err(message));
                }
            }
            None => {}
        }
        if self.pending.is_none()
            && let Some(question) = self.callers_question()
        {
            self.parts.push(Part::new(question));
            self.ask(ctx, worker, CALLERS, 0);
        }
    }

    /// Take the page `offset` of `part`.
    pub fn receive(&mut self, part: usize, offset: usize, result: Result<FlowPage, String>) {
        if self.pending != Some((part, offset)) {
            return;
        }
        self.pending = None;
        if let Some(target) = self.parts.get_mut(part) {
            target.receive(offset, result);
            self.revision += 1;
        }
    }

    /// The callers to ask for once the sources are in: a parameter
    /// source of a known function, asked about by `value_origin`.
    fn callers_question(&self) -> Option<FlowQuestion> {
        if self.parts.len() != 1 {
            return None;
        }
        let asked = self.parts.first()?;
        if !matches!(asked.question, Some(FlowQuestion::Origin { .. })) || asked.status.is_none() {
            return None;
        }
        let function = asked.function?;
        let arg = asked
            .rows
            .iter()
            .find_map(|row| row.kind.as_ref()?.parameter())?;
        Some(FlowQuestion::Callers { function, arg })
    }

    /// The References view's Flow: the question, then the table. Rows go
    /// back to the tab as [`Action::GoTo`] (Enter, double-click) and item
    /// menu entries.
    pub fn show(
        &mut self,
        ui: &mut Ui,
        worker: &Worker,
        binary: Option<(u64, &str)>,
        cx: &ListContext<'_>,
    ) -> Option<Action> {
        self.follow(binary);
        if binary.is_none() {
            widgets::empty_state(ui, "Open a binary to trace its values.", None);
            return None;
        }
        let ctx = ui.ctx().clone();
        self.poll(&ctx, worker);
        let Some(request) = self.request.clone() else {
            widgets::empty_state(
                ui,
                "Right-click a variable or parameter in the pseudocode, then pick Where Does This Come From or Where Does It Go.",
                None,
            );
            return None;
        };
        let mut clear = false;
        self.header(ui, &request, cx, &mut clear);
        if clear {
            self.clear();
            return None;
        }
        // Errors, with Retry, per part.
        for part in 0..self.parts.len() {
            if let Some((offset, message)) = self.parts[part].error.clone() {
                let mut retry = false;
                ui.horizontal(|ui| {
                    error_line(ui, &message);
                    retry = ui.add(widgets::small_action("Retry")).clicked();
                });
                if retry {
                    self.parts[part].error = None;
                    self.ask(&ctx, worker, part, offset);
                }
            }
        }
        let rows: Vec<FlowRow> = self.rows().into_iter().cloned().collect();
        if rows.is_empty() {
            if let Some(asked) = self.parts.first() {
                if let Some(message) = &asked.message {
                    widgets::empty_state(ui, &text::error_text(message).message, None);
                } else if asked.status.as_ref().is_some_and(Status::has_answer) {
                    widgets::empty_state(ui, request.empty_line(), None);
                }
            }
            return None;
        }
        self.table(ui, &ctx, worker, &rows, cx)
    }

    /// The question line: what was asked, about what, in which function;
    /// the count, the status and Clear on the right.
    fn header(&self, ui: &mut Ui, request: &FlowRequest, cx: &ListContext<'_>, clear: &mut bool) {
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                *clear = ui
                    .add(widgets::small_action("Clear"))
                    .on_hover_text("Clear the question and its highlights")
                    .clicked();
                if self.pending.is_some() {
                    ui.spinner();
                }
                let rows = self.rows().len();
                if self.parts.first().is_some_and(|part| part.status.is_some()) {
                    let total =
                        self.parts
                            .iter()
                            .try_fold(request.leading.len(), |sum, part| {
                                match (part.total, part.status.is_some()) {
                                    (Some(total), _) => Some(sum + total),
                                    (None, true) if part.next.is_none() => {
                                        Some(sum + part.rows.len())
                                    }
                                    _ => None,
                                }
                            });
                    ui.label(text::caption(count_line(rows, total, ("row", "rows"))));
                    let worst = self
                        .parts
                        .iter()
                        .filter_map(|part| part.status.as_ref())
                        .find(|status| **status != Status::Complete);
                    if let Some(status) = worst {
                        let tip: Vec<String> = self
                            .parts
                            .iter()
                            .flat_map(|part| part.partial_reasons.iter().chain(&part.notes))
                            .cloned()
                            .collect();
                        status_badge(ui, status, &tip.join("\n"));
                    }
                }
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.label(text::caption(request.verb()));
                    ui.label(text::code(&request.subject).color(palette().code_text));
                    if let Some(function) = request.function {
                        ui.label(text::caption("in"));
                        let name = function_name(cx, function, None);
                        ui.add(
                            egui::Label::new(text::code(&name).color(palette().inferred))
                                .truncate(),
                        )
                        .on_hover_text(format!("{name}\n{}", text::addr(function)));
                    }
                });
            });
        });
    }

    fn table(
        &mut self,
        ui: &mut Ui,
        ctx: &egui::Context,
        worker: &Worker,
        rows: &[FlowRow],
        cx: &ListContext<'_>,
    ) -> Option<Action> {
        let mut action = None;
        let keys = context_keys(ui, cx);
        let command = self.list.apply(&keys, rows.len());
        let measure = Measure::new(ui);
        let digits = list_digits(cx.addr_width, rows.iter().filter_map(|row| row.site).max());
        let function_texts: Vec<String> = rows.iter().map(|row| function_text(row, cx)).collect();
        let widest_function = function_texts
            .iter()
            .map(|text| text.chars().count())
            .max()
            .unwrap_or(8);
        let kinds: Vec<String> = rows.iter().map(FlowRow::kind_label).collect();
        let widest_value = rows
            .iter()
            .map(|row| row.value.chars().count())
            .max()
            .unwrap_or(8)
            .min(40);
        let columns = [
            ListColumn::new(
                "Kind",
                Col::fixed(
                    measure
                        .caption_widest(ui, kinds.iter().map(String::as_str))
                        .max(measure.caption(ui, "Kind")),
                ),
            ),
            ListColumn::new(
                "Site",
                Col::fixed(measure.mono(digits).max(measure.caption(ui, "Site"))),
            ),
            ListColumn::new(
                "Function",
                Col::flex(measure.mono(widest_function), measure.mono(10)),
            ),
            ListColumn::new(
                "Value",
                Col::flex(measure.mono(widest_value.max(5)), measure.mono(8)).optional(1),
            ),
        ];
        let id = self
            .request
            .as_ref()
            .map(|request| format!("{:?}", request.question))
            .unwrap_or_default();
        let out = list_table(
            ui,
            ("flow", id),
            &columns,
            rows.len(),
            &mut self.list,
            None,
            |_| true,
            |index| {
                let row = &rows[index];
                Some(ItemTarget::Line {
                    address: row.site,
                    text: row_line(row, &function_texts[index], digits),
                })
            },
            |ui, index, column| {
                flow_cell(
                    ui,
                    &rows[index],
                    FlowColumn::of(column),
                    &function_texts[index],
                    digits,
                );
            },
        );
        let follow = |index: usize| -> Option<Action> {
            let row = rows.get(index)?;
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
                if let Some(site) = rows.get(index).and_then(|row| row.site) {
                    action = Some(Action::Item(
                        ItemAction::Xrefs,
                        ItemTarget::Address(row_function(&rows[index]).unwrap_or(site)),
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
        // More pages near the end, part by part.
        if self.pending.is_none()
            && out
                .last
                .is_some_and(|last| widgets::wants_more(last, rows.len(), None))
            && let Some((part, offset)) = self
                .parts
                .iter()
                .enumerate()
                .find_map(|(index, part)| Some((index, part.next?)))
                .filter(|(part, _)| self.parts[*part].error.is_none())
        {
            self.ask(ctx, worker, part, offset);
        }
        action
    }
}

fn row_function(row: &FlowRow) -> Option<u64> {
    row.function
}

/// The Function cell's text: `name+0x14` (the site's offset in it).
fn function_text(row: &FlowRow, cx: &ListContext<'_>) -> String {
    let Some(function) = row.function else {
        return String::new();
    };
    let name = function_name(cx, function, row.function_name.as_deref());
    match row.site {
        Some(site) if site > function => format!("{name}+{:#x}", site - function),
        _ => name,
    }
}

/// The row as one line of text (Copy Line).
fn row_line(row: &FlowRow, function: &str, digits: usize) -> String {
    let mut parts = vec![row.kind_label()];
    if let Some(site) = row.site {
        parts.push(text::addr_col(site, digits));
    }
    if !function.is_empty() {
        parts.push(function.to_owned());
    }
    if !row.value.is_empty() {
        parts.push(row.value.clone());
    }
    parts.join("  ")
}

fn kind_color(kind: Option<&FlowKind>) -> egui::Color32 {
    match kind {
        Some(FlowKind::Constant) => palette().literal,
        Some(FlowKind::Parameter(_) | FlowKind::EntryRegister) => palette().inferred_type,
        Some(FlowKind::CallResult | FlowKind::CallArgument(_) | FlowKind::CallTarget) => {
            palette().keyword
        }
        // Warn is kept for warnings (with ▲): a store is not one.
        Some(FlowKind::StoreValue | FlowKind::StoreAddress) => palette().text,
        Some(FlowKind::Unknown) => palette().text_weak,
        Some(FlowKind::CallSite) => palette().keyword,
        _ => palette().text_muted,
    }
}

fn flow_cell(ui: &mut Ui, row: &FlowRow, column: FlowColumn, function: &str, digits: usize) {
    match column {
        FlowColumn::Kind => {
            let label = row.kind_label();
            let describe = row.kind.as_ref().map_or("", FlowKind::describe);
            let hover = match &row.status {
                Some(status) if *status != Status::Complete => {
                    format!("{describe}\nThis site's answer is {}", status.label())
                }
                _ => describe.to_owned(),
            };
            cell(
                ui,
                text::caption(label).color(kind_color(row.kind.as_ref())),
                Some(&hover),
            );
        }
        FlowColumn::Site => {
            if let Some(site) = row.site {
                cell(
                    ui,
                    text::code(text::addr_col(site, digits)).color(palette().observed),
                    Some(&format!(
                        "{}: the instruction (observed){}",
                        text::addr(site),
                        if row.marks.len() > 1 {
                            format!(
                                "\nHighlighted with {}",
                                row.marks
                                    .iter()
                                    .filter(|mark| **mark != site)
                                    .map(|mark| text::addr(*mark))
                                    .collect::<Vec<_>>()
                                    .join(", ")
                            )
                        } else {
                            String::new()
                        }
                    )),
                );
            }
        }
        FlowColumn::Function => {
            if row.function.is_some() {
                let (name, offset) = match function.rfind('+') {
                    Some(at) => (&function[..at], Some(&function[at + 1..])),
                    None => (function, None),
                };
                let job = match offset {
                    Some(offset) => text::baseline_job(&[
                        (name, text::code_font(ui.style()), palette().inferred),
                        (
                            &format!("+{offset}"),
                            fonts::code_meta(),
                            palette().text_muted,
                        ),
                    ]),
                    None => name_with_suffix(ui, name, None, palette().inferred),
                };
                cell(
                    ui,
                    job,
                    Some(&format!(
                        "{function}\nThe function that holds the site (inferred)"
                    )),
                );
            }
        }
        FlowColumn::Value => {
            let hover = match &row.note {
                Some(note) if !row.value.is_empty() => format!("{}\n{note}", row.value),
                Some(note) => note.clone(),
                None => row.value.clone(),
            };
            cell(
                ui,
                text::code(&row.value).color(palette().code_text),
                Some(&hover),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn origin() -> FlowRequest {
        FlowRequest {
            question: FlowQuestion::Origin {
                at: 0x100002440,
                what: "reg:x1".into(),
            },
            subject: "x1".into(),
            function: Some(0x100002404),
            leading: Vec::new(),
        }
    }

    #[test]
    fn empty_flow_answers_do_not_rule_out_missing_paths() {
        let mut request = origin();
        assert!(request.empty_line().contains("available analysis"));
        request.question = FlowQuestion::Uses {
            at: 0x10,
            what: "param:1".into(),
        };
        assert!(request.empty_line().contains("available analysis"));
        request.question = FlowQuestion::Callers {
            function: 0x10,
            arg: 1,
        };
        assert!(request.empty_line().contains("available analysis"));
        assert!(request.empty_line().contains("registers and tables"));
    }

    fn page(question: &FlowQuestion, reply: serde_json::Value) -> FlowPage {
        FlowPage::parse(question, &reply)
    }

    /// A flow with `request` asked (no request sent: no binary).
    fn asked(request: FlowRequest) -> Flow {
        let mut flow = Flow {
            parts: vec![Part::new(request.question.clone())],
            request: Some(request),
            ..Default::default()
        };
        flow.pending = Some((ASKED, 0));
        flow
    }

    #[test]
    fn a_parameter_source_continues_in_the_callers() {
        let request = origin();
        let question = request.question.clone();
        let mut flow = asked(request);
        assert!(!flow.first_reply_ready());
        flow.receive(
            ASKED,
            0,
            Ok(page(
                &question,
                json!({
                    "status": "complete",
                    "function": {"address": "0x100002404"},
                    "sources": [{"index": 2, "kind": "parameter", "place": "x1"}]
                }),
            )),
        );
        assert!(flow.first_reply_ready());
        assert_eq!(
            flow.callers_question(),
            Some(FlowQuestion::Callers {
                function: 0x100002404,
                arg: 2
            })
        );
        // The callers arrive after the source, and mark the setup.
        flow.parts.push(Part::new(flow.callers_question().unwrap()));
        assert_eq!(flow.callers_question(), None, "asked once");
        flow.pending = Some((CALLERS, 0));
        let callers = flow.parts[CALLERS].question.clone().unwrap();
        let revision = flow.revision();
        flow.receive(
            CALLERS,
            0,
            Ok(page(
                &callers,
                json!({
                    "status": "complete",
                    "subject": {"address": "0x100002404"},
                    "total": 1,
                    "call_sites": [{
                        "call_site": "0x1000023dc",
                        "caller": {"address": "0x10000232c"},
                        "defined_at": ["0x1000023d0"],
                        "sources": [{"address": "param1(x0)+0x24", "at": ["0x1000023d0"],
                                     "kind": "load"}]
                    }]
                }),
            )),
        );
        assert!(flow.revision() > revision);
        let kinds: Vec<String> = flow.rows().iter().map(|row| row.kind_label()).collect();
        assert_eq!(kinds, ["Parameter 2", "Call site"]);
        assert_eq!(flow.marks(), [0x1000023d0, 0x1000023dc]);
    }

    #[test]
    fn a_stale_page_is_dropped_and_clear_forgets_the_marks() {
        let request = FlowRequest {
            question: FlowQuestion::Uses {
                at: 0x100002404,
                what: "param:2".into(),
            },
            subject: "x1".into(),
            function: Some(0x100002404),
            leading: Vec::new(),
        };
        let question = request.question.clone();
        let mut flow = asked(request);
        let reply = json!({
            "status": "complete",
            "uses": [{"at": "0x100002440", "kind": "store_value"}],
            "next_offset": 1
        });
        // Not the page in flight.
        flow.receive(ASKED, 256, Ok(page(&question, reply.clone())));
        assert!(flow.rows().is_empty());
        flow.receive(ASKED, 0, Ok(page(&question, reply)));
        assert_eq!(flow.marks(), [0x100002440]);
        assert_eq!(flow.parts[ASKED].next, Some(1));
        assert_eq!(flow.callers_question(), None, "uses do not continue");
        flow.clear();
        assert!(flow.marks().is_empty());
        assert!(flow.request().is_none());
        assert!(flow.first_reply_ready());
    }

    #[test]
    fn a_question_about_another_file_is_forgotten() {
        let request = origin();
        let question = request.question.clone();
        let mut flow = asked(request);
        flow.binary = Some((1, "a".into()));
        let reply = json!({
            "status": "complete",
            "function": {"address": "0x100002404"},
            "sources": [{"kind": "load", "at": ["0x100002438"], "address": "x8"}]
        });
        flow.receive(ASKED, 0, Ok(page(&question, reply)));
        let marks = flow.marks();
        assert!(!marks.is_empty());
        flow.follow(Some((1, "a")));
        assert_eq!(flow.marks(), marks, "the same open keeps its question");
        flow.follow(Some((2, "a")));
        assert!(flow.request().is_none(), "opened again: forgotten");
        assert!(flow.marks().is_empty());

        let mut flow = asked(origin());
        flow.binary = Some((1, "a".into()));
        flow.follow(None);
        assert!(flow.request().is_none(), "closed: forgotten");
    }

    #[test]
    fn a_parameter_asked_directly_leads_with_its_own_row() {
        let parameter = FlowRow {
            kind: Some(FlowKind::Parameter(2)),
            site: Some(0x100002404),
            function: Some(0x100002404),
            value: "x1".into(),
            ..Default::default()
        };
        let request = FlowRequest {
            question: FlowQuestion::Callers {
                function: 0x100002404,
                arg: 2,
            },
            subject: "x1".into(),
            function: Some(0x100002404),
            leading: vec![parameter],
        };
        assert_eq!(request.verb(), "Origin of");
        let flow = asked(request);
        assert_eq!(flow.rows().len(), 1);
        let direct = FlowRequest {
            leading: Vec::new(),
            ..flow.request().unwrap().clone()
        };
        assert_eq!(direct.verb(), "Argument 2 passed for");
    }

    #[test]
    fn the_table_draws_its_rows_in_the_classic_look() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let request = origin();
        let question = request.question.clone();
        let mut flow = asked(request);
        flow.receive(
            ASKED,
            0,
            Ok(page(
                &question,
                json!({
                    "status": "partial",
                    "partial_reasons": ["a limit"],
                    "function": {"address": "0x100002404"},
                    "sources": [{"at": ["0x100002444"], "kind": "constant", "value": "0x10"}]
                }),
            )),
        );
        let (worker, _) = Worker::new(|| {});
        let names = |address: u64| (address == 0x100002404).then(|| "show_entry".to_owned());
        let cx = ListContext {
            names: &names,
            addr_width: 9,
            focused: false,
            queued: &[],
        };
        let mut texts = Vec::new();
        for _ in 0..2 {
            let mut out = ctx.run_ui(Default::default(), |ui| {
                flow.show(ui, &worker, Some((1, "b")), &cx);
            });
            out.textures_delta.clear();
            texts = out
                .shapes
                .iter()
                .filter_map(|clipped| match &clipped.shape {
                    egui::Shape::Text(text) => Some(text.galley.text().to_owned()),
                    _ => None,
                })
                .collect();
        }
        for expected in ["Origin of", "x1", "show_entry", "Constant", "0x10", "Clear"] {
            assert!(texts.iter().any(|t| t == expected), "{expected} {texts:?}");
        }
        assert!(texts.iter().any(|t| t.contains("Partial")), "{texts:?}");
        assert!(texts.iter().any(|t| t.contains("100002444")), "{texts:?}");
    }
}
