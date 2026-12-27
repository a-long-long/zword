// theme-lint: 0
//! Static stepping: Step Into (F7) and Step Over (F8). Zword never runs
//! the binary, so these move through the code, not through a process.
//!
//! Step Into opens the function a call calls, through the same follow as
//! Enter ([`Tab::follow_address`]), so it is a step in history and Back
//! (or Escape) returns to the call. A direct call's target is its
//! instruction's operand. An indirect call's targets are the engine's: the
//! open function's callees (`callees`) whose call sites include this
//! instruction. Several targets, or a line with several calls, are offered
//! in a small picker; with none, a status says why. Names elsewhere on
//! the line are never taken for the target (a function passed as an
//! argument is not the callee).
//!
//! Step Over puts the cursor on the next statement of the pseudocode (a
//! line that cites code) or the next instruction of the listing.

use std::collections::HashSet;

use egui::{Key, Modifiers};

use super::input::{CursorKey, has_word, shown_text};
use super::panes::Pane;
use super::*;
use crate::item_menu;
use crate::mcp::calls::CallDirection;
use crate::mcp::tools::{Instruction, ReferenceRow, Status};
use crate::remote::Remote;
use crate::theme::{palette, text, widgets};
use crate::views::disassembly::{self, TokenKind};
use crate::worker::sync::is_call;

/// The picker's width.
const PICKER_W: f32 = 360.0;

/// Pages of callees read at most for one indirect call (128 rows each).
const CALLEE_PAGES: usize = 8;

/// The open function's callees as the engine lists them.
#[derive(Debug, Clone, Default)]
pub(super) struct Callees {
    pub(super) rows: Vec<ReferenceRow>,
    pub(super) status: Status,
    /// The engine has more pages than were read.
    pub(super) more: bool,
}

/// Where a step starts: the pseudocode's line or the listing's
/// instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StepFrom {
    Pseudocode,
    Listing,
}

/// Step Into's state, a field of the tab's navigation.
#[derive(Default)]
pub(crate) struct StepState {
    /// The callees read for an indirect call.
    read: Remote<Callees>,
    /// What the read in flight is for.
    asked: Option<Ask>,
    /// The picker on screen.
    pub(super) picker: Option<Picker>,
    /// What the item menus' calls were worked out for: (selection, lines,
    /// instructions).
    published: Option<(u64, usize, usize)>,
    /// Where Step Into applies in the open function ([`item_menu::set_calls`]).
    calls: Vec<u64>,
}

impl std::fmt::Debug for StepState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StepState")
            .field("asked", &self.asked)
            .field("picker", &self.picker)
            .finish_non_exhaustive()
    }
}

/// An indirect call whose targets are being read.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ask {
    generation: u64,
    binary_id: String,
    function: u64,
    site: u64,
    /// The instruction as the listing shows it ("blr x8").
    call: String,
}

/// The small picker: the targets of an indirect call, or the calls of a
/// line with several.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Picker {
    pub(crate) title: String,
    /// Said under the title: what the list may leave out.
    pub(crate) note: Option<String>,
    pub(crate) choices: Vec<Choice>,
    pub(crate) selected: usize,
    /// The function it was made in (`None`: no function open, as for F5
    /// outside every function): another one closes it.
    function: Option<u64>,
}

impl Picker {
    /// F5 at an address no known function holds: offer Create Function
    /// Here (never a guessed function). Made where `function` is open.
    pub(crate) fn define_function(address: u64, function: Option<u64>) -> Self {
        Self {
            title: "No Function Here".into(),
            note: Some(format!("{} is in no known function.", text::addr(address))),
            choices: vec![Choice {
                label: item_menu::ItemAction::DefineFunction.label().to_owned(),
                detail: text::addr(address),
                goes: Goes::DefineFunction(address),
            }],
            selected: 0,
            function,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Choice {
    pub(crate) label: String,
    pub(crate) detail: String,
    pub(crate) goes: Goes,
}

/// What picking a [`Choice`] does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Goes {
    /// Open the function at this address (a target the engine lists).
    Function(u64),
    /// Step into the call at this instruction (one call of a line).
    Call(u64),
    /// Create Function Here at this address (F5 outside every function).
    DefineFunction(u64),
}

/// What Step Into does on a pseudocode line.
enum LineStep {
    NoCall,
    Site(u64),
    Pick(Picker),
}

/// The direct target of a call instruction: its operand address.
fn direct_target(instruction: &Instruction) -> Option<u64> {
    disassembly::tokenize(instruction.address, &instruction.text)
        .into_iter()
        .find_map(|token| match token.kind {
            TokenKind::Target(target) => Some(target),
            _ => None,
        })
}

/// How a callee row is reached, as the picker says it.
fn via_label(via: Option<&str>) -> &'static str {
    match via {
        Some("call") => "direct call",
        Some("tail_jump") => "tail call",
        Some("conditional_branch") => "conditional branch",
        Some("call_through_slot") | Some("jump_through_slot") => "through a pointer slot",
        Some("objc_message_send") => "message send",
        _ => "listed by the engine",
    }
}

/// Read the callees of the function at `function`, page by page.
fn read_callees(
    worker: &crate::worker::Worker,
    binary_id: &str,
    function: u64,
    current: &dyn Fn() -> bool,
) -> Result<Callees, String> {
    let mut callees = Callees::default();
    let mut offset = 0;
    for page in 0..CALLEE_PAGES {
        let read = crate::worker::calls::read_level(
            worker,
            binary_id,
            CallDirection::Outgoing,
            function,
            offset,
            current,
        )?;
        if page == 0 || read.status != Status::Complete {
            callees.status = read.status;
        }
        callees.rows.extend(read.rows);
        match read.next_offset.filter(|&next| next > offset) {
            Some(next) => offset = next,
            None => return Ok(callees),
        }
    }
    callees.more = true;
    Ok(callees)
}

impl Tab {
    /// Where F7 and F8 start from the focus: the listing when the
    /// disassembly or the graph has the keys, else the pseudocode.
    fn step_from(&self) -> StepFrom {
        let listing = match self.panes.focus {
            Pane::Inspector => matches!(
                self.details.panel,
                DetailPanel::Disassembly | DetailPanel::Graph
            ),
            Pane::Pseudocode => self.panes.graph_main,
            Pane::Functions => false,
        };
        if listing {
            StepFrom::Listing
        } else {
            StepFrom::Pseudocode
        }
    }

    /// F7: step into the call under the cursor.
    pub(crate) fn step_into(&mut self, ctx: &egui::Context) {
        let from = self.step_from();
        self.step_into_from(ctx, from);
    }

    /// Step into the call at the cursor of `from`. A pseudocode line with
    /// one call steps into it; with several, the marked name picks one
    /// it calls directly, else the picker asks which.
    pub(crate) fn step_into_from(&mut self, ctx: &egui::Context, from: StepFrom) {
        let Some(view) = self.state.view.as_ref() else {
            widgets::flash(ctx, "Open a function to step into its calls");
            return;
        };
        match (from, view.selected_line, view.selected_instruction) {
            (StepFrom::Pseudocode, Some(line), _) => {
                let marked = self.input.marked.clone();
                self.step_from_line(ctx, line, marked.as_deref());
            }
            (_, _, Some(site)) => self.step_from_site(ctx, site),
            _ => widgets::flash(ctx, "Put the cursor on a call to step into it"),
        }
    }

    /// Step into the call (or one of the calls) of pseudocode line
    /// `index`.
    fn step_from_line(&mut self, ctx: &egui::Context, index: usize, marked: Option<&str>) {
        let step = match self.state.view.as_ref() {
            None => return,
            Some(view) => match view.lines().get(index) {
                None => return,
                Some(line) => self.line_step(view, line, index, marked),
            },
        };
        match step {
            LineStep::NoCall => widgets::flash(ctx, "No call on this line"),
            LineStep::Site(site) => self.step_from_site(ctx, site),
            LineStep::Pick(picker) => self.nav.step.picker = Some(picker),
        }
    }

    /// What Step Into does on pseudocode `line` (number `index`).
    fn line_step(
        &self,
        view: &FunctionView,
        line: &crate::mcp::tools::PseudoLine,
        index: usize,
        marked: Option<&str>,
    ) -> LineStep {
        let mut sites: Vec<u64> = line.call_sites.iter().map(|site| site.address).collect();
        sites.sort_unstable();
        sites.dedup();
        match sites.as_slice() {
            [] => return LineStep::NoCall,
            [site] => return LineStep::Site(*site),
            _ => {}
        }
        // The marked name, when it is on the line and one of its calls
        // calls it directly.
        let names = Some(&self.panes.names.map);
        let named = marked
            .filter(|word| has_word(shown_text(line), word))
            .and_then(|word| pseudocode::follow_target(word, names));
        if let Some(address) = named
            && let Some(site) = sites
                .iter()
                .copied()
                .find(|site| view.exact_instruction(*site).and_then(direct_target) == Some(address))
        {
            return LineStep::Site(site);
        }
        let choices = sites
            .iter()
            .map(|&site| {
                let (label, kind) = match view.exact_instruction(site) {
                    Some(instruction) => match direct_target(instruction) {
                        Some(target) => (self.address_label(target), "call"),
                        None => (instruction.text.trim().to_owned(), "indirect call"),
                    },
                    None => (text::addr(site), "call"),
                };
                Choice {
                    label,
                    detail: format!("{kind} at {}", text::addr(site)),
                    goes: Goes::Call(site),
                }
            })
            .collect();
        LineStep::Pick(Picker {
            title: "Step Into Which Call?".into(),
            note: Some(format!("Line {} makes {} calls.", index + 1, sites.len())),
            choices,
            selected: 0,
            function: Some(function_entry(view)),
        })
    }

    /// Step into the call instruction at `site`.
    fn step_from_site(&mut self, ctx: &egui::Context, site: u64) {
        let Some(view) = self.state.view.as_ref() else {
            return;
        };
        let Some(instruction) = view.exact_instruction(site).cloned() else {
            let why = if view.disasm_loading {
                "The disassembly is still loading".to_owned()
            } else {
                format!("The instruction at {} is not decoded", text::addr(site))
            };
            widgets::flash(ctx, why);
            return;
        };
        let cited_call = view
            .lines()
            .iter()
            .any(|line| line.call_sites.iter().any(|span| span.address == site));
        let call = instruction.text.trim().to_owned();
        if !cited_call && !is_call(&instruction.text) {
            widgets::flash(ctx, format!("{call} is not a call; Enter follows a branch"));
            return;
        }
        match direct_target(&instruction) {
            Some(target) => self.step_to(ctx, target),
            None => self.ask_targets(ctx, site, call),
        }
    }

    /// Open the called function at `target` (a step in history).
    fn step_to(&mut self, ctx: &egui::Context, target: u64) {
        self.nav.step.picker = None;
        let known = self.containing_function(target).is_some();
        self.follow_address(target);
        if !known {
            widgets::flash(
                ctx,
                format!(
                    "No listed function holds {}: showing its bytes",
                    text::addr(target)
                ),
            );
        }
    }

    /// An indirect call: ask the engine which functions it calls.
    fn ask_targets(&mut self, ctx: &egui::Context, site: u64, call: String) {
        let Some(binary) = self.state.binary.as_ref() else {
            return;
        };
        let (Some(binary_id), Some(view)) = (binary.binary_id.clone(), self.state.view.as_ref())
        else {
            return;
        };
        let ask = Ask {
            generation: binary.generation,
            binary_id: binary_id.clone(),
            function: function_entry(view),
            site,
            call: call.clone(),
        };
        if self.nav.step.asked.as_ref() == Some(&ask) && self.nav.step.read.pending() {
            widgets::flash(ctx, format!("Still reading the targets of {call}…"));
            return;
        }
        let function = ask.function;
        self.nav.step.asked = Some(ask);
        self.nav.step.picker = None;
        self.nav
            .step
            .read
            .request(ctx, &self.worker, move |worker, current| {
                read_callees(worker, &binary_id, function, current)
            });
        widgets::flash(ctx, format!("Reading the known targets of {call}…"));
    }

    /// Each frame: take the targets read for an indirect call, close a
    /// picker left by another function, and tell the item menus where
    /// Step Into applies.
    pub(super) fn poll_step(&mut self, ctx: &egui::Context) {
        let open = self.state.binary.as_ref().and_then(|binary| {
            let view = self.state.view.as_ref()?;
            Some((
                binary.generation,
                binary.binary_id.clone()?,
                function_entry(view),
            ))
        });
        if let Some(result) = self.nav.step.read.poll()
            && let Some(ask) = self.nav.step.asked.take()
        {
            if open == Some((ask.generation, ask.binary_id.clone(), ask.function)) {
                self.step_targets(ctx, ask.site, &ask.call, result);
            } else {
                self.state.activity.log(format!(
                    "The targets of {} at {} came back after the tab moved on",
                    ask.call,
                    text::addr(ask.site)
                ));
            }
        }
        if self
            .nav
            .step
            .picker
            .as_ref()
            .is_some_and(|picker| open.as_ref().map(|(_, _, f)| *f) != picker.function)
        {
            self.nav.step.picker = None;
        }
        self.publish_calls(ctx);
    }

    /// The engine's callees answered for the indirect call at `site`:
    /// offer its targets, or say why there are none.
    pub(super) fn step_targets(
        &mut self,
        ctx: &egui::Context,
        site: u64,
        call: &str,
        result: Result<Callees, String>,
    ) {
        let callees = match result {
            Ok(callees) => callees,
            Err(error) => {
                let error = text::error_text(&error);
                self.state.activity.error(format!(
                    "Could not read the targets of {call} at {}: {}",
                    text::addr(site),
                    error.detail.as_deref().unwrap_or(&error.message)
                ));
                widgets::flash(
                    ctx,
                    format!("Could not read the targets of {call}: {}", error.message),
                );
                return;
            }
        };
        let mut choices = Vec::new();
        let mut slots = Vec::new();
        for row in callees
            .rows
            .iter()
            .filter(|row| row.call_sites.contains(&site))
        {
            let name = row.annotated_name.clone().or_else(|| row.name.clone());
            match (row.navigable, row.address) {
                (true, Some(address)) => choices.push(Choice {
                    label: name.unwrap_or_else(|| self.address_label(address)),
                    detail: format!(
                        "{} · {}",
                        text::addr(address),
                        via_label(row.via.as_deref())
                    ),
                    goes: Goes::Function(address),
                }),
                _ => slots.push(match (&name, &row.library) {
                    (Some(name), Some(library)) => format!("{name} ({library})"),
                    (Some(name), None) => name.clone(),
                    (None, _) => row.address.map_or_else(
                        || "a pointer slot".to_owned(),
                        |slot| format!("the slot at {}", text::addr(slot)),
                    ),
                }),
            }
        }
        let partial = callees.status != Status::Complete;
        if !choices.is_empty() {
            let mut notes = Vec::new();
            if !slots.is_empty() {
                notes.push(format!(
                    "Also through a pointer slot, not in this file: {}.",
                    slots.join(", ")
                ));
            }
            if partial {
                notes.push("The engine's call index is partial: there may be others.".into());
            }
            self.nav.step.picker = Some(Picker {
                title: format!("Step Into {call}"),
                note: (!notes.is_empty()).then(|| notes.join(" ")),
                choices,
                selected: 0,
                function: self.state.view.as_ref().map(function_entry),
            });
            return;
        }
        let why = if let Some(slot) = slots.first() {
            format!("{call} calls {slot} through a pointer slot: its code is not in this file")
        } else if partial {
            format!("No known target for {call}: the engine's call index is partial")
        } else if callees.more
            || callees
                .rows
                .iter()
                .any(|row| row.call_site_count > row.call_sites.len())
        {
            format!("No target listed for {call}: the engine lists some call sites only in part")
        } else {
            format!(
                "No resolved target for {call}: the engine does not follow calls through \
                 registers or virtual tables"
            )
        };
        self.state
            .activity
            .log(format!("Step Into at {}: {why}", text::addr(site)));
        widgets::flash(ctx, why);
    }

    /// Carry out a picker choice.
    fn pick_step(&mut self, ctx: &egui::Context, goes: Goes) {
        self.nav.step.picker = None;
        match goes {
            Goes::Function(address) => self.step_to(ctx, address),
            Goes::Call(site) => self.step_from_site(ctx, site),
            Goes::DefineFunction(address) => self.define_function_at(ctx, address),
        }
    }

    /// The picker, when one is open: a small dialog under the toolbar.
    /// Up and Down choose, Enter steps, Escape or × closes it.
    pub(super) fn step_picker_window(&mut self, ctx: &egui::Context) {
        let Some(picker) = self.nav.step.picker.clone() else {
            return;
        };
        let mut close = false;
        let mut picked = None;
        let mut selected = picker.selected;
        widgets::dialog(picker.title.clone())
            .id(egui::Id::unique("step_into_picker").with(self.uid))
            .default_width(PICKER_W)
            .show(ctx, |ui| {
                close = widgets::dialog_header(ui, &picker.title);
                if let Some(note) = &picker.note {
                    ui.label(text::caption(note).color(palette().text_muted));
                }
                let front = widgets::is_front_dialog(ui);
                if front {
                    ui.input_mut(|input| {
                        if input.consume_key(Modifiers::NONE, Key::ArrowDown) {
                            selected = (selected + 1).min(picker.choices.len().saturating_sub(1));
                        }
                        if input.consume_key(Modifiers::NONE, Key::ArrowUp) {
                            selected = selected.saturating_sub(1);
                        }
                        if input.consume_key(Modifiers::NONE, Key::Enter) {
                            picked = picker.choices.get(selected).map(|choice| choice.goes);
                        }
                    });
                }
                for (index, choice) in picker.choices.iter().enumerate() {
                    let row = ui.add(
                        egui::Button::selectable(index == selected, text::code(&choice.label))
                            .shortcut_text(text::caption(&choice.detail)),
                    );
                    if row.hovered() {
                        selected = index;
                    }
                    if row.clicked() {
                        picked = Some(choice.goes);
                    }
                }
                ui.add_space(crate::theme::tokens::S2);
                let defines = picker
                    .choices
                    .iter()
                    .all(|choice| matches!(choice.goes, Goes::DefineFunction(_)));
                // The keys as this platform writes them (↩ or Enter).
                let enter = text::key_name(Key::Enter, crate::shortcuts::is_mac());
                let hint = if defines {
                    format!("{enter} creates it · Esc closes")
                } else {
                    format!("{enter} steps in · Back returns to the call")
                };
                ui.label(text::caption(hint).color(palette().text_weak));
            });
        if let Some(open) = self.nav.step.picker.as_mut() {
            open.selected = selected;
        }
        if close {
            self.nav.step.picker = None;
        } else if let Some(goes) = picked {
            self.pick_step(ctx, goes);
        }
    }

    /// The picker on screen, if any.
    #[cfg(test)]
    pub(crate) fn step_picker(&self) -> Option<&Picker> {
        self.nav.step.picker.as_ref()
    }

    /// Tell the item menus where Step Into applies in the open function:
    /// its call instructions and their direct targets, and the first
    /// cited instruction of each pseudocode line that calls.
    fn publish_calls(&mut self, ctx: &egui::Context) {
        match self.state.view.as_ref() {
            Some(view) => {
                let key = (view.selection, view.lines().len(), view.instructions.len());
                if self.nav.step.published != Some(key) {
                    self.nav.step.published = Some(key);
                    let cited: HashSet<u64> = view
                        .lines()
                        .iter()
                        .flat_map(|line| line.call_sites.iter().map(|site| site.address))
                        .collect();
                    let mut calls: Vec<u64> = cited.iter().copied().collect();
                    calls.extend(
                        view.lines()
                            .iter()
                            .filter(|line| !line.call_sites.is_empty())
                            .filter_map(|line| line.source.as_ref().map(|span| span.address)),
                    );
                    for instruction in view.instructions.iter().filter(|instruction| {
                        cited.contains(&instruction.address) || is_call(&instruction.text)
                    }) {
                        calls.push(instruction.address);
                        calls.extend(direct_target(instruction));
                    }
                    self.nav.step.calls = calls;
                }
            }
            None => {
                if self.nav.step.published.take().is_some() {
                    self.nav.step.calls.clear();
                }
            }
        }
        item_menu::set_calls(ctx, self.nav.step.calls.clone());
    }

    /// F8: the cursor to the next statement (a pseudocode line that cites
    /// code) or the next instruction of the listing.
    pub(crate) fn step_over(&mut self, ctx: &egui::Context) {
        let Some(view) = self.state.view.as_ref() else {
            return;
        };
        match self.step_from() {
            StepFrom::Listing => {
                let before = view.selected_instruction;
                let last = view.instructions.last().map(|i| i.address);
                if before.is_some() && before == last {
                    widgets::flash(ctx, "This is the function's last instruction");
                    return;
                }
                self.step_instruction(ctx, CursorKey::Down);
            }
            StepFrom::Pseudocode => {
                let start = view.selected_line.map_or(0, |line| line + 1);
                let next = view
                    .lines()
                    .iter()
                    .enumerate()
                    .skip(start)
                    .find(|(_, line)| line.source.is_some())
                    .map(|(index, _)| index);
                match next {
                    Some(line) => self.cursor_to_line(ctx, line),
                    None if view.pseudocode_loading => {
                        widgets::flash(ctx, "The pseudocode is still loading")
                    }
                    None => widgets::flash(ctx, "This is the function's last statement"),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::{Decompilation, FunctionRow, PseudoLine, SourceSpan};
    use crate::menu::{Keys, build, take_shortcuts};

    /// A tab without a server: `main` at 0x1000 calling `helper` (0x2000)
    /// directly, something through `x8`, and `worker` (0x3000).
    fn loaded() -> Tab {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some("a".repeat(64));
        let row = |address, name: &str, size| FunctionRow {
            address,
            name: Some(name.into()),
            size: Some(size),
            ..Default::default()
        };
        binary.functions = vec![
            row(0x1000, "main", 0x20),
            row(0x2000, "helper", 0x10),
            row(0x3000, "worker", 0x10),
        ];
        tab.select(0x1000);
        open_main(&mut tab);
        tab
    }

    /// Fill the open `main`: its listing and pseudocode.
    fn open_main(tab: &mut Tab) {
        let view = tab.state.view.as_mut().unwrap();
        view.disasm_loading = false;
        view.pseudocode_loading = false;
        view.instructions = [
            "nop",
            "bl 0x2000",
            "blr x8",
            "bl 0x3000",
            "bl 0x2000",
            "mov x0, x1",
            "ret",
        ]
        .iter()
        .enumerate()
        .map(|(i, text)| Instruction {
            address: 0x1000 + 4 * i as u64,
            size: 4,
            bytes: "1f2003d5".into(),
            text: (*text).into(),
            raw_text: None,
            block: Some(0x1000),
        })
        .collect();
        let span = |address| SourceSpan {
            address,
            size: 4,
            bytes: "1f2003d5".into(),
        };
        let line = |text: &str, source: Option<u64>, calls: &[u64]| PseudoLine {
            text: text.into(),
            source: source.map(span),
            call_sites: calls.iter().copied().map(span).collect(),
            ..Default::default()
        };
        view.decompilation = Some(Decompilation {
            address: Some(0x1000),
            lines: vec![
                line("void main() {", None, &[]),
                line("helper();", Some(0x1004), &[0x1004]),
                // `helper` is an argument here, not the callee.
                line("(*x8)(helper);", Some(0x1008), &[0x1008]),
                line("x0 = worker(helper());", Some(0x100c), &[0x100c, 0x1010]),
                line("x0 = x1;", Some(0x1014), &[]),
                line("return;", Some(0x1018), &[]),
                line("}", None, &[]),
            ],
            ..Default::default()
        });
        tab.refresh_names_map();
    }

    fn on_line(tab: &mut Tab, line: usize) {
        tab.panes.focus = Pane::Pseudocode;
        tab.state.view.as_mut().unwrap().select_line(line);
    }

    fn on_instruction(tab: &mut Tab, address: u64) {
        tab.panes.focus = Pane::Inspector;
        tab.details.panel = DetailPanel::Disassembly;
        tab.state.view.as_mut().unwrap().select_instruction(address);
    }

    fn callee(address: u64, name: &str, sites: &[u64]) -> ReferenceRow {
        ReferenceRow {
            address: Some(address),
            name: Some(name.into()),
            annotated_name: None,
            library: None,
            via: Some("call".into()),
            call_sites: sites.to_vec(),
            call_site_count: sites.len(),
            navigable: true,
        }
    }

    fn flashed(ctx: &egui::Context) -> String {
        widgets::flash_text(ctx).unwrap_or_default()
    }

    #[test]
    fn f7_on_a_direct_call_opens_the_callee_and_back_returns() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        on_line(&mut tab, 1);
        let call = tab.current_location();
        let back = tab.back.len();
        assert!(tab.run_command(&ctx, Command::StepInto));
        assert_eq!(tab.state.selected_function, Some(0x2000));
        assert_eq!(tab.back.len(), back + 1, "a step in history");
        assert!(tab.forward.is_empty());
        // Back (also Escape) comes back to the call's line.
        tab.run_command(&ctx, Command::Back);
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert!(tab.pending_instruction == call.instruction);
        // In the listing: the cursor's bl.
        open_main(&mut tab);
        on_instruction(&mut tab, 0x100c);
        tab.run_command(&ctx, Command::StepInto);
        assert_eq!(tab.state.selected_function, Some(0x3000));
        let mut frame = egui::RawInput::default();
        frame.events.push(egui::Event::Key {
            key: Key::Escape,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        });
        let mut out = ctx.run_ui(frame, |ui| tab.handle_input(ui.ctx()));
        out.textures_delta.clear();
        assert_eq!(
            tab.state.selected_function,
            Some(0x1000),
            "Escape goes Back"
        );
    }

    #[test]
    fn f7_on_an_indirect_call_offers_the_engines_targets() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        on_line(&mut tab, 2);
        tab.run_command(&ctx, Command::StepInto);
        // Nothing guessed from the line's names: the engine is asked.
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert_eq!(
            tab.nav.step.asked.as_ref().map(|ask| ask.site),
            Some(0x1008)
        );
        assert_eq!(flashed(&ctx), "Reading the known targets of blr x8…");
        let callees = Callees {
            rows: vec![
                callee(0x2000, "helper", &[0x1004, 0x1010]),
                callee(0x2000, "helper", &[0x1008]),
                callee(0x3000, "worker", &[0x100c, 0x1008]),
            ],
            status: Status::Complete,
            more: false,
        };
        tab.step_targets(&ctx, 0x1008, "blr x8", Ok(callees));
        let picker = tab.step_picker().expect("a picker");
        assert_eq!(picker.title, "Step Into blr x8");
        let picked: Vec<(&str, Goes)> = picker
            .choices
            .iter()
            .map(|choice| (choice.label.as_str(), choice.goes))
            .collect();
        assert_eq!(
            picked,
            [
                ("helper", Goes::Function(0x2000)),
                ("worker", Goes::Function(0x3000))
            ]
        );
        assert_eq!(tab.state.selected_function, Some(0x1000));
        // Down and Enter in the picker: the second target, with history.
        let key = |key| egui::Event::Key {
            key,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        };
        crate::theme::install(&ctx);
        for events in [vec![], vec![key(Key::ArrowDown)], vec![key(Key::Enter)]] {
            let input = egui::RawInput {
                events,
                screen_rect: Some(egui::Rect::from_min_size(
                    egui::Pos2::ZERO,
                    egui::vec2(1000.0, 700.0),
                )),
                ..Default::default()
            };
            let mut out = ctx.run_ui(input, |ui| tab.step_picker_window(ui.ctx()));
            out.textures_delta.clear();
        }
        assert!(tab.step_picker().is_none());
        assert_eq!(tab.state.selected_function, Some(0x3000));
        tab.history(true);
        assert_eq!(tab.state.selected_function, Some(0x1000));
    }

    #[test]
    fn f7_on_an_indirect_call_without_targets_says_why() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        on_instruction(&mut tab, 0x1008);
        tab.run_command(&ctx, Command::StepInto);
        assert_eq!(
            tab.nav.step.asked.as_ref().map(|ask| ask.site),
            Some(0x1008)
        );
        let only_others = |status| Callees {
            rows: vec![callee(0x2000, "helper", &[0x1004])],
            status,
            more: false,
        };
        let cases = [
            (
                Ok(only_others(Status::Complete)),
                "No resolved target for blr x8: the engine does not follow calls through \
                 registers or virtual tables",
            ),
            (
                Ok(only_others(Status::Partial)),
                "No known target for blr x8: the engine's call index is partial",
            ),
            (
                Ok(Callees {
                    rows: vec![ReferenceRow {
                        library: Some("libSystem".into()),
                        via: Some("call_through_slot".into()),
                        navigable: false,
                        ..callee(0x8000, "free", &[0x1008])
                    }],
                    status: Status::Complete,
                    more: false,
                }),
                "blr x8 calls free (libSystem) through a pointer slot: its code is not in \
                 this file",
            ),
            (
                Err("The engine stopped".to_owned()),
                "Could not read the targets of blr x8: The engine stopped",
            ),
        ];
        for (result, why) in cases {
            tab.step_targets(&ctx, 0x1008, "blr x8", result);
            assert!(tab.step_picker().is_none(), "{why}");
            assert_eq!(tab.state.selected_function, Some(0x1000), "{why}");
            assert_eq!(flashed(&ctx).to_lowercase(), why.to_lowercase());
        }
    }

    #[test]
    fn a_line_with_several_calls_asks_which_unless_a_name_is_marked() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        on_line(&mut tab, 3);
        tab.input.marked = None;
        tab.run_command(&ctx, Command::StepInto);
        let picker = tab.step_picker().expect("a picker");
        assert_eq!(picker.title, "Step Into Which Call?");
        let labels: Vec<&str> = picker.choices.iter().map(|c| c.label.as_str()).collect();
        assert_eq!(labels, ["worker", "helper"]);
        assert_eq!(tab.state.selected_function, Some(0x1000));
        // The marked name picks its call.
        tab.nav.step.picker = None;
        tab.input.marked = Some("helper".into());
        tab.run_command(&ctx, Command::StepInto);
        assert_eq!(tab.state.selected_function, Some(0x2000));
    }

    #[test]
    fn f7_off_a_call_says_so_and_stays() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        on_instruction(&mut tab, 0x1014);
        tab.run_command(&ctx, Command::StepInto);
        assert_eq!(
            flashed(&ctx),
            "mov x0, x1 is not a call; Enter follows a branch"
        );
        on_line(&mut tab, 4);
        tab.run_command(&ctx, Command::StepInto);
        assert_eq!(flashed(&ctx), "No call on this line");
        assert_eq!(tab.state.selected_function, Some(0x1000));
        assert!(tab.back.is_empty());
    }

    #[test]
    fn f8_steps_to_the_next_statement_or_instruction() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        on_line(&mut tab, 0);
        let line = |tab: &Tab| tab.state.view.as_ref().unwrap().selected_line;
        tab.run_command(&ctx, Command::StepOver);
        assert_eq!(line(&tab), Some(1));
        for expected in [2, 3, 4, 5] {
            tab.run_command(&ctx, Command::StepOver);
            assert_eq!(line(&tab), Some(expected));
        }
        // The closing brace cites nothing: the last statement stays.
        tab.run_command(&ctx, Command::StepOver);
        assert_eq!(line(&tab), Some(5));
        assert_eq!(flashed(&ctx), "This is the function's last statement");
        // The listing: instruction by instruction.
        on_instruction(&mut tab, 0x1004);
        tab.run_command(&ctx, Command::StepOver);
        let at = |tab: &Tab| tab.state.view.as_ref().unwrap().selected_instruction;
        assert_eq!(at(&tab), Some(0x1008));
        on_instruction(&mut tab, 0x1018);
        tab.run_command(&ctx, Command::StepOver);
        assert_eq!(at(&tab), Some(0x1018));
        assert_eq!(flashed(&ctx), "This is the function's last instruction");
        assert!(tab.back.is_empty(), "F8 is no step in history");
    }

    #[test]
    fn step_keys_do_nothing_while_a_text_field_types() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        on_line(&mut tab, 1);
        let mut state = crate::menu::MenuState {
            mac: true,
            ..Default::default()
        };
        tab.fill_menu_state(&mut state);
        let mut text = String::new();
        let f7 = || egui::Event::Key {
            key: Key::F7,
            physical_key: Some(Key::F7),
            pressed: true,
            repeat: false,
            modifiers: Modifiers::NONE,
        };
        let mut taken = Vec::new();
        for typing in [true, false] {
            for _ in 0..3 {
                let input = egui::RawInput {
                    events: vec![f7()],
                    ..Default::default()
                };
                let mut out = ctx.run_ui(input, |ui| {
                    if typing {
                        ui.text_edit_singleline(&mut text).request_focus();
                    } else {
                        ui.memory_mut(|memory| memory.stop_text_input());
                    }
                    state.typing = ui.ctx().text_edit_focused();
                    let menus = build(&state);
                    let keys = Keys::of(ui.ctx());
                    taken = ui.input_mut(|input| take_shortcuts(input, &menus, keys));
                });
                out.textures_delta.clear();
            }
            if typing {
                assert!(taken.is_empty(), "{taken:?}");
            } else {
                assert_eq!(taken, [Command::StepInto]);
            }
        }
        for command in taken {
            tab.run_command(&ctx, command);
        }
        assert_eq!(tab.state.selected_function, Some(0x2000));
    }

    #[test]
    fn a_pointer_authenticated_call_asks_the_engine() {
        // A blraaz has no operand address: it is indirect.
        let ctx = egui::Context::default();
        let mut tab = loaded();
        tab.state.view.as_mut().unwrap().instructions[2].text = "blraaz x8".into();
        on_instruction(&mut tab, 0x1008);
        tab.run_command(&ctx, Command::StepInto);
        assert_eq!(flashed(&ctx), "Reading the known targets of blraaz x8…");
    }

    #[test]
    fn the_item_menus_learn_where_step_into_applies() {
        let ctx = egui::Context::default();
        let mut tab = loaded();
        tab.poll_step(&ctx);
        let calls = item_menu::calls(&ctx);
        for address in [0x1004, 0x1008, 0x100c, 0x1010, 0x2000, 0x3000] {
            assert!(calls.contains(&address), "{address:#x}: {calls:x?}");
        }
        for address in [0x1000, 0x1014, 0x1018] {
            assert!(!calls.contains(&address), "{address:#x}: {calls:x?}");
        }
        // The disassembly's Step Into on a call row.
        on_instruction(&mut tab, 0x1004);
        tab.step_into_from(&ctx, StepFrom::Listing);
        assert_eq!(tab.state.selected_function, Some(0x2000));
        // Another function: the picker made in main closes.
        tab.nav.step.picker = Some(Picker {
            title: "Step Into blr x8".into(),
            note: None,
            choices: Vec::new(),
            selected: 0,
            function: Some(0x1000),
        });
        tab.poll_step(&ctx);
        assert!(tab.step_picker().is_none());
    }
}
