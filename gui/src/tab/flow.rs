// theme-lint: 0
//! Data-flow questions and Create Function Here, from the item menus.
//!
//! A right-click on a variable or parameter in the pseudocode asks the
//! engine where its value comes from or goes; the answer fills the
//! References view's Flow table ([`crate::views::flow`]) and its sites are
//! highlighted in both code views until the next question or Clear.
//!
//! The engine traces values at instructions, not names, so the question is
//! read from the selected line: a parameter of the open function (by its
//! place in the signature), a variable passed to a call (that argument of
//! the call), stored or returned, or assigned a call's result. Anything
//! else says what it can trace instead.
//!
//! Create Function Here states a function start (`define_function`, by
//! the user), reads the function list again and opens the new function.

use super::panes::Pane;
use super::*;
use crate::item_menu::{self, ItemAction, ItemTarget};
use crate::mcp::tools::PseudoLine;
use crate::remote::Remote;
use crate::theme::{palette, text, widgets};
use crate::views::flow::{Flow, FlowRequest};
use crate::views::inspection::RefMode;
use crate::worker::flow::{Defined, FlowKind, FlowQuestion, FlowRow, define_function};

/// Data-flow and define-function state, a field of the tab's navigation.
#[derive(Default)]
pub(super) struct FlowState {
    /// The Flow table and its question.
    pub(super) table: Flow,
    /// A definition in flight.
    define: Remote<Defined>,
    defining: Option<u64>,
    /// The binary (generation, ID) the definition in flight is for.
    define_for: Option<(u64, String)>,
    /// What the marks were last applied for: (selection, table revision).
    applied: Option<(u64, u64)>,
    /// What the parameters were last read for: (selection, lines).
    published: Option<(u64, usize)>,
    /// The open function's parameter names, published for the item menus
    /// every frame the tab is active (the menus are shared by the tabs).
    parameters: Vec<String>,
}

impl std::fmt::Debug for FlowState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FlowState")
            .field("defining", &self.defining)
            .field("applied", &self.applied)
            .finish_non_exhaustive()
    }
}

// ---- Reading the question from the pseudocode ---------------------------------

const CONTROL: [&str; 7] = ["if", "while", "for", "switch", "return", "sizeof", "do"];

fn is_ident(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

/// `line` with its comments blanked (same length, so offsets hold).
fn code_only(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut rest = line;
    while !rest.is_empty() {
        if rest.starts_with("//") {
            out.extend(std::iter::repeat_n(' ', rest.len()));
            break;
        }
        if rest.starts_with("/*") {
            let end = rest.find("*/").map_or(rest.len(), |end| end + 2);
            out.extend(std::iter::repeat_n(' ', end));
            rest = &rest[end..];
            continue;
        }
        if rest.starts_with('"') {
            // A string literal: blank it, so its commas and parens do not
            // count.
            let body = &rest[1..];
            let end = body.find('"').map_or(rest.len(), |end| end + 2);
            out.push('"');
            out.extend(std::iter::repeat_n(' ', end.saturating_sub(2)));
            if end >= 2 {
                out.push('"');
            }
            rest = &rest[end..];
            continue;
        }
        let c = rest.chars().next().unwrap_or(' ');
        out.push(c);
        rest = &rest[c.len_utf8()..];
    }
    out
}

/// Byte offsets of `word` as a whole identifier in `code`.
fn word_at(code: &str, word: &str) -> Option<usize> {
    let mut from = 0;
    while let Some(found) = code[from..].find(word) {
        let start = from + found;
        let end = start + word.len();
        let before = code[..start].chars().next_back().is_some_and(is_ident);
        let after = code[end..].chars().next().is_some_and(is_ident);
        if !before && !after {
            return Some(start);
        }
        from = end;
    }
    None
}

/// The matching `)` of the `(` at `open`.
fn close_of(code: &str, open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (offset, c) in code[open..].char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(open + offset);
                }
            }
            _ => {}
        }
    }
    None
}

/// The calls written on a line: (name start, `(`, `)`), in the order they
/// run (an inner call before the one it is passed to, left to right).
fn calls(code: &str) -> Vec<(usize, usize, usize)> {
    let mut found = Vec::new();
    for (open, _) in code.match_indices('(') {
        let before = code[..open].trim_end();
        let name_start = before
            .char_indices()
            .rev()
            .take_while(|(_, c)| is_ident(*c))
            .last()
            .map(|(index, _)| index);
        let Some(start) = name_start else {
            continue;
        };
        let name = &before[start..];
        if name.is_empty()
            || CONTROL.contains(&name)
            || name.chars().next().is_some_and(|c| c.is_ascii_digit())
        {
            continue;
        }
        if let Some(close) = close_of(code, open) {
            found.push((start, open, close));
        }
    }
    found.sort_by_key(|&(_, _, close)| close);
    found
}

/// The parameter names of the function's signature: the first line at
/// the left margin that declares a function (`type name(params) {`).
pub(super) fn signature_parameters<'a>(lines: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    for line in lines {
        if line.starts_with(char::is_whitespace) {
            continue;
        }
        let code = code_only(line);
        let trimmed = code.trim();
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || ["struct ", "union ", "enum ", "typedef ", "extern ", "}"]
                .iter()
                .any(|prefix| trimmed.starts_with(prefix) && !trimmed.contains('('))
        {
            continue;
        }
        let Some(open) = code.find('(') else {
            continue;
        };
        let Some(close) = close_of(&code, open) else {
            continue;
        };
        return split_top(&code[open + 1..close])
            .into_iter()
            .filter_map(|param| parameter_name(param.trim()))
            .collect();
    }
    Vec::new()
}

/// `text` split at the commas outside parens and brackets.
fn split_top(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    for (index, c) in text.char_indices() {
        match c {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                parts.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
    }
    parts.push(&text[start..]);
    parts
}

/// The name a parameter declares: the last identifier, or the one after
/// `(*` for a function pointer.
fn parameter_name(param: &str) -> Option<String> {
    if param.is_empty() || param == "void" || param == "..." {
        return None;
    }
    let declarator = match param.find("(*") {
        Some(at) => &param[at + 2..],
        None => param.split('[').next().unwrap_or(param),
    };
    let declarator = match param.find("(*") {
        Some(_) => declarator
            .split(|c: char| !is_ident(c))
            .find(|part| !part.is_empty())?,
        None => declarator
            .rsplit(|c: char| !is_ident(c))
            .find(|part| !part.is_empty())?,
    };
    (!declarator.chars().next()?.is_ascii_digit()).then(|| declarator.to_owned())
}

/// What a variable does on a line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    /// Passed as argument `arg` (1 is the first) of the line's `call`-th
    /// call in the order the calls run, of `calls`.
    Argument { call: usize, calls: usize, arg: u32 },
    /// Returned.
    Returned,
    /// Stored to memory: through a pointer, a field, an element, a stack
    /// slot or a global.
    Stored,
    /// Assigned the result of the line's `call`-th call, of `calls`.
    CallResult { call: usize, calls: usize },
    /// None of these.
    Other,
}

/// The `=` of an assignment outside parens (not `==`, `<=`, `>=`, `!=`).
fn assignment(code: &str) -> Option<usize> {
    let bytes = code.as_bytes();
    let mut depth = 0i32;
    for (index, &b) in bytes.iter().enumerate() {
        match b {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth -= 1,
            b'=' if depth == 0 => {
                let before = index.checked_sub(1).map(|i| bytes[i]);
                let after = bytes.get(index + 1).copied();
                if after != Some(b'=') && !matches!(before, Some(b'=' | b'!' | b'<' | b'>')) {
                    return Some(index);
                }
            }
            _ => {}
        }
    }
    None
}

/// Whether an assignment's left side is memory, not a register variable.
fn stores_to_memory(lhs: &str) -> bool {
    let lhs = lhs.trim();
    let target = lhs
        .rsplit(|c: char| c.is_whitespace())
        .next()
        .unwrap_or(lhs);
    lhs.contains("->")
        || lhs.contains('[')
        || lhs.contains('.')
        || target.starts_with('*')
        || target.starts_with("local_")
        || target.starts_with("g_")
}

/// What `name` does on the line `text` (its first use there).
pub(super) fn role(text: &str, name: &str) -> Role {
    let code = code_only(text);
    let Some(at) = word_at(&code, name) else {
        return Role::Other;
    };
    let calls = calls(&code);
    // Inside a call's parentheses: the innermost call holding it.
    if let Some((call, &(_, open, close))) = calls
        .iter()
        .enumerate()
        .filter(|(_, (_, open, close))| *open < at && at < *close)
        .min_by_key(|(_, (_, open, close))| close - open)
    {
        let inside = &code[open + 1..close];
        let offset = at - open - 1;
        let mut start = 0;
        let mut arg = 1u32;
        for part in split_top(inside) {
            let end = start + part.len();
            if offset < end {
                break;
            }
            start = end + 1;
            arg += 1;
        }
        // `x8=…` passes the value in a named register, not by position.
        let argument = &inside[start.min(inside.len())..];
        let named = argument
            .split_once('=')
            .is_some_and(|(head, _)| head.trim().chars().all(is_ident) && !head.trim().is_empty());
        return if named {
            Role::Other
        } else {
            Role::Argument {
                call,
                calls: calls.len(),
                arg,
            }
        };
    }
    let trimmed = code.trim_start();
    if trimmed.starts_with("return") && !trimmed[6..].starts_with(is_ident) {
        return Role::Returned;
    }
    let Some(equals) = assignment(&code) else {
        return Role::Other;
    };
    let lhs = &code[..equals];
    if at > equals {
        return if stores_to_memory(lhs) {
            Role::Stored
        } else {
            Role::Other
        };
    }
    // Defined here: by the first call on the right side (the outermost,
    // run last of those it holds).
    match calls
        .iter()
        .enumerate()
        .filter(|(_, (start, _, _))| *start > equals)
        .min_by_key(|(_, (start, _, _))| *start)
    {
        Some((call, _)) => Role::CallResult {
            call,
            calls: calls.len(),
        },
        None => Role::Other,
    }
}

/// The call instruction of the line's `call`-th call, of `calls`: by
/// order when the line cites as many calls, or its only call.
fn call_site(line: &PseudoLine, call: usize, calls: usize) -> Option<u64> {
    let mut sites: Vec<u64> = line.call_sites.iter().map(|site| site.address).collect();
    sites.sort_unstable();
    match sites.as_slice() {
        [only] => Some(*only),
        many if many.len() == calls => many.get(call).copied(),
        _ => None,
    }
}

/// The instructions a line cites, its source first.
fn cited(line: &PseudoLine) -> Vec<u64> {
    let mut addresses: Vec<u64> = line.source.iter().map(|s| s.address).collect();
    for span in line.cited() {
        if !addresses.contains(&span.address) {
            addresses.push(span.address);
        }
    }
    addresses
}

/// The question an item menu entry asks about `name`, read from the
/// selected `line` of the function at `function` whose signature declares
/// `parameters`. `Err` says why there is none.
pub(super) fn flow_request(
    action: ItemAction,
    name: &str,
    function: u64,
    parameters: &[String],
    line: Option<&PseudoLine>,
) -> Result<FlowRequest, String> {
    let parameter = parameters
        .iter()
        .position(|p| p == name)
        .and_then(|index| u32::try_from(index + 1).ok());
    let request = |question, leading| FlowRequest {
        question,
        subject: name.to_owned(),
        function: Some(function),
        leading,
    };
    if let Some(arg) = parameter {
        let callers = FlowQuestion::Callers { function, arg };
        return match action {
            ItemAction::ValueUses => Ok(request(
                FlowQuestion::Uses {
                    at: function,
                    what: format!("param:{arg}"),
                },
                Vec::new(),
            )),
            ItemAction::CallerArgs => Ok(request(callers, Vec::new())),
            // A parameter's value comes from the callers: the parameter
            // first, then what each call passes.
            _ => Ok(request(
                callers,
                vec![FlowRow {
                    kind: Some(FlowKind::Parameter(arg)),
                    site: Some(function),
                    function: Some(function),
                    value: name.to_owned(),
                    note: Some(format!(
                        "{name} is parameter {arg} of this function: each caller sets it up"
                    )),
                    ..Default::default()
                }],
            )),
        };
    }
    if action == ItemAction::CallerArgs {
        return Err(format!("{name} is not a parameter of this function."));
    }
    let Some(line) = line else {
        return Err(format!("Select the line that uses {name} first."));
    };
    let shown = line.shown();
    let role = role(shown, name);
    match (action, role) {
        (ItemAction::ValueOrigin, Role::Argument { call, calls, arg }) => {
            let at = call_site(line, call, calls).ok_or_else(|| {
                format!("Zword cannot tell which call on this line passes {name}.")
            })?;
            Ok(request(
                FlowQuestion::Origin {
                    at,
                    what: format!("arg:{arg}"),
                },
                Vec::new(),
            ))
        }
        (ItemAction::ValueOrigin, Role::Returned | Role::Stored) => {
            let what = if role == Role::Returned {
                "return"
            } else {
                "store"
            };
            let at = *cited(line)
                .first()
                .ok_or_else(|| format!("This line cites no instruction to trace {name} at."))?;
            Ok(request(
                FlowQuestion::Origin {
                    at,
                    what: what.into(),
                },
                Vec::new(),
            ))
        }
        (ItemAction::ValueOrigin, Role::CallResult { .. }) => Err(format!(
            "{name} is the result of the call on this line. Where Does It Go follows it."
        )),
        (ItemAction::ValueOrigin, _) => Err(format!(
            "Zword traces {name} where it is passed to a call, stored or returned. Right-click it on such a line."
        )),
        (ItemAction::ValueUses, Role::CallResult { call, calls }) => {
            let at = call_site(line, call, calls)
                .ok_or_else(|| format!("Zword cannot tell which call on this line sets {name}."))?;
            Ok(request(
                FlowQuestion::Uses {
                    at,
                    what: "result".into(),
                },
                Vec::new(),
            ))
        }
        (_, _) => Err(format!(
            "Zword follows a parameter or a call's result. Right-click {name} where a call sets it."
        )),
    }
}

/// The other instructions a line cites, to ask at when the first does not
/// store or return (the engine answers `not_found`).
pub(super) fn fallbacks(request: &FlowRequest, line: Option<&PseudoLine>) -> Vec<FlowQuestion> {
    match (&request.question, line) {
        (FlowQuestion::Origin { at, what }, Some(line)) if what == "store" || what == "return" => {
            cited(line)
                .into_iter()
                .filter(|address| address != at)
                .map(|address| FlowQuestion::Origin {
                    at: address,
                    what: what.clone(),
                })
                .collect()
        }
        _ => Vec::new(),
    }
}

// ---- The tab ------------------------------------------------------------------

impl Tab {
    /// The shown lines of the open function's pseudocode.
    fn shown_lines(&self) -> Vec<&str> {
        self.state
            .view
            .as_ref()
            .map(|view| view.lines().iter().map(PseudoLine::shown).collect())
            .unwrap_or_default()
    }

    /// Where Does This Come From, Where Does It Go and Values Passed by
    /// Callers on `target`: ask, and show the answer in References > Flow.
    pub(crate) fn ask_flow(
        &mut self,
        ctx: &egui::Context,
        action: ItemAction,
        target: &ItemTarget,
    ) {
        let Some(name) = target.variable().map(str::to_owned) else {
            return;
        };
        let (Some(binary), Some(view)) = (self.state.binary.as_ref(), self.state.view.as_ref())
        else {
            widgets::flash(ctx, "Open a function to trace its values");
            return;
        };
        let Some(binary_id) = binary.binary_id.clone() else {
            return;
        };
        let generation = binary.generation;
        let function = function_entry(view);
        let parameters = signature_parameters(self.shown_lines());
        let line = view
            .selected_line
            .and_then(|index| view.lines().get(index))
            .cloned();
        match flow_request(action, &name, function, &parameters, line.as_ref()) {
            Ok(request) => {
                let fallbacks = fallbacks(&request, line.as_ref());
                self.nav.flow.table.open_with(
                    ctx,
                    &self.worker,
                    (generation, &binary_id),
                    request,
                    fallbacks,
                );
                self.nav.flow.applied = None;
                self.details.panel = DetailPanel::References;
                self.details.set_ref_mode(RefMode::Flow);
                self.panes.focus = Pane::Inspector;
            }
            Err(why) => widgets::flash(ctx, &why),
        }
    }

    /// Create Function Here: state a start at `address`, then read the
    /// list again and open the function ([`Tab::poll_flow`]).
    pub(crate) fn define_function_at(&mut self, ctx: &egui::Context, address: u64) {
        let Some(binary_id) = self.binary_id().map(str::to_owned) else {
            return;
        };
        if let Some(row) = self.state.function(address) {
            widgets::flash(
                ctx,
                format!(
                    "{} already starts at {}",
                    row.display_name(),
                    text::addr(address)
                ),
            );
            return;
        }
        if self.nav.flow.defining.is_some() {
            widgets::flash(ctx, "A function is being created; wait for it to finish");
            return;
        }
        self.nav.flow.defining = Some(address);
        self.nav.flow.define_for = self
            .state
            .binary
            .as_ref()
            .map(|binary| (binary.generation, binary_id.clone()));
        self.nav
            .flow
            .define
            .request(ctx, &self.worker, move |worker, current| {
                define_function(worker, &binary_id, address, current)
            });
        widgets::flash(
            ctx,
            format!("Creating a function at {}…", text::addr(address)),
        );
    }

    /// Whether a definition is in flight.
    #[cfg(test)]
    pub(crate) fn defining_function(&self) -> bool {
        self.nav.flow.defining.is_some()
    }

    /// Each frame: take flow pages and a finished definition, highlight
    /// the flow's sites in the open function, and tell the item menus the
    /// open function's parameters.
    pub(super) fn poll_flow(&mut self, ctx: &egui::Context) {
        let binary = self
            .state
            .binary
            .as_ref()
            .and_then(|binary| Some((binary.generation, binary.binary_id.clone()?)));
        self.nav
            .flow
            .table
            .follow(binary.as_ref().map(|(g, id)| (*g, id.as_str())));
        self.nav.flow.table.poll(ctx, &self.worker);
        if let Some(result) = self.nav.flow.define.poll() {
            let address = self.nav.flow.defining.take().unwrap_or_default();
            let asked_for = self.nav.flow.define_for.take();
            if asked_for.is_some() && asked_for == binary {
                self.defined(ctx, address, result);
            } else {
                // The tab moved to another file (or opened this one again):
                // the list read back belongs to the one asked about.
                self.state.activity.log(format!(
                    "A function start at {} was stated for a file no longer open here",
                    text::addr(address)
                ));
            }
        }
        if let Some(view) = self.state.view.as_mut() {
            let key = (view.selection, self.nav.flow.table.revision());
            if self.nav.flow.applied != Some(key) {
                view.marks = self.nav.flow.table.marks();
                self.nav.flow.applied = Some(key);
            }
            let published = (view.selection, view.lines().len());
            if self.nav.flow.published != Some(published) {
                self.nav.flow.published = Some(published);
                self.nav.flow.parameters =
                    signature_parameters(view.lines().iter().map(PseudoLine::shown));
            }
        } else if self.nav.flow.published.take().is_some() {
            self.nav.flow.parameters.clear();
        }
        item_menu::set_parameters(ctx, self.nav.flow.parameters.clone());
    }

    /// A definition finished: on success the list is replaced by the one
    /// read again and the new function opens (a step in history).
    fn defined(&mut self, ctx: &egui::Context, address: u64, result: Result<Defined, String>) {
        let defined = match result {
            Ok(defined) => defined,
            Err(error) => {
                let error = text::error_text(&error);
                self.state.activity.error(format!(
                    "Could not create a function at {}: {}",
                    text::addr(address),
                    error.detail.as_deref().unwrap_or(&error.message)
                ));
                widgets::flash(ctx, &error.message);
                return;
            }
        };
        if !defined.defined {
            let why = defined
                .refused
                .unwrap_or_else(|| "The engine refused the start.".into());
            self.state.activity.log(format!(
                "No function created at {}: {why}",
                text::addr(address)
            ));
            widgets::flash(ctx, text::sentence_case(&why));
            return;
        }
        let inside = defined
            .inside
            .map(|start| format!(" (inside {})", self.address_label(start)))
            .unwrap_or_default();
        match defined.functions {
            Some(rows) => {
                if let Some(binary) = self.state.binary.as_mut() {
                    binary.replace_functions(rows, defined.total);
                }
            }
            None => {
                self.state.activity.error(format!(
                    "Created a function at {} but could not read the list again: {}",
                    text::addr(address),
                    defined.relist_error.unwrap_or_default()
                ));
            }
        }
        self.state.activity.log(format!(
            "Created a function at {}{inside}",
            text::addr(address)
        ));
        widgets::flash(
            ctx,
            format!("Created a function at {}{inside}", text::addr(address)),
        );
        self.jump_to(address, Some(address));
    }

    /// Go to's data summary at an executable address no function holds:
    /// offer Create Function Here under it.
    pub(super) fn define_offer(&mut self, ui: &mut Ui, address: u64, executable: bool) {
        if !executable || self.binary_id().is_none() || self.containing_function(address).is_some()
        {
            return;
        }
        egui::Frame::NONE
            .inner_margin(egui::Margin::symmetric(crate::theme::tokens::S5 as i8, 0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        text::caption("No function holds this executable address.")
                            .color(palette().text_muted),
                    );
                    let busy = self.nav.flow.defining.is_some();
                    let create = ui
                        .add_enabled(
                            !busy,
                            widgets::small_action(ItemAction::DefineFunction.label()),
                        )
                        .on_hover_text(
                            "State a function start here (saved with the binary's annotations)",
                        );
                    if create.clicked() {
                        self.define_function_at(ui.ctx(), address);
                    }
                    if busy {
                        ui.spinner();
                    }
                });
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::tools::SourceSpan;

    const CALLEE: [&str; 6] = [
        "struct s_100002404_1 {",
        "    uint8_t pad_0[4];",
        "};",
        "// assumes: aapcs64 at 6 calls with inferred arguments",
        "uint64_t sub_100002404(uint64_t *x0, uint64_t x1, uint64_t x2) {",
        "    local_50 = x1;",
    ];

    fn span(address: u64) -> SourceSpan {
        SourceSpan {
            address,
            size: 4,
            bytes: String::new(),
        }
    }

    fn line(text: &str, source: u64, calls: &[u64]) -> PseudoLine {
        PseudoLine {
            text: text.into(),
            source: Some(span(source)),
            call_sites: calls.iter().copied().map(span).collect(),
            ..Default::default()
        }
    }

    #[test]
    fn the_signature_names_the_parameters_in_order() {
        assert_eq!(signature_parameters(CALLEE), ["x0", "x1", "x2"]);
        assert_eq!(
            signature_parameters(["int main(int argc, char **argv, char *envp[]) {"]),
            ["argc", "argv", "envp"]
        );
        assert!(signature_parameters(["void f(void) {"]).is_empty());
        assert_eq!(
            signature_parameters([
                "int sort(void *base, int (*compare)(const void *, const void *))"
            ]),
            ["base", "compare"]
        );
        assert!(signature_parameters(["    if (x) {", "struct s {"]).is_empty());
    }

    #[test]
    fn roles_read_calls_returns_and_stores() {
        assert_eq!(
            role("    v4 = sub_1000030a4(v1->field_4, v1->field_74);", "v1"),
            Role::Argument {
                call: 0,
                calls: 1,
                arg: 1
            }
        );
        // The second argument; the comma in the string does not count.
        assert_eq!(
            role("    printf(\"a, b\", v3) /* arguments inferred */;", "v3"),
            Role::Argument {
                call: 0,
                calls: 1,
                arg: 2
            }
        );
        // Inner calls run first: g is call 0, f is call 1.
        assert_eq!(
            role("    f(g(v2), v5);", "v5"),
            Role::Argument {
                call: 1,
                calls: 2,
                arg: 2
            }
        );
        assert_eq!(
            role("    f(g(v2), v5);", "v2"),
            Role::Argument {
                call: 0,
                calls: 2,
                arg: 1
            }
        );
        assert_eq!(role("    return v7;", "v7"), Role::Returned);
        assert_eq!(role("    local_50 = x1;", "x1"), Role::Stored);
        assert_eq!(role("    v1->field_8 = v3;", "v3"), Role::Stored);
        assert_eq!(role("    uint32_t v6 = v5 + v2;", "v5"), Role::Other);
        assert_eq!(
            role(
                "    uint32_t v8 = sub_100003228(v1->field_4) /* arguments inferred */;",
                "v8"
            ),
            Role::CallResult { call: 0, calls: 1 }
        );
        // A register passed by name is not a positional argument.
        assert_eq!(
            role("    v3 = div(x8=v1->field_68, x9=g_c8);", "v1"),
            Role::Other
        );
        // `if (v2 == 0)` is not an assignment, and `if` is not a call.
        assert_eq!(role("    if (v2 == 0) {", "v2"), Role::Other);
        assert_eq!(role("    v9 = 1;", "v3"), Role::Other, "not on the line");
    }

    #[test]
    fn a_parameter_comes_from_its_callers_and_goes_from_the_entry() {
        let params: Vec<String> = signature_parameters(CALLEE);
        let origin =
            flow_request(ItemAction::ValueOrigin, "x1", 0x100002404, &params, None).unwrap();
        assert_eq!(
            origin.question,
            FlowQuestion::Callers {
                function: 0x100002404,
                arg: 2
            }
        );
        assert_eq!(origin.leading.len(), 1);
        assert_eq!(origin.leading[0].kind, Some(FlowKind::Parameter(2)));
        let uses = flow_request(ItemAction::ValueUses, "x1", 0x100002404, &params, None).unwrap();
        assert_eq!(
            uses.question,
            FlowQuestion::Uses {
                at: 0x100002404,
                what: "param:2".into()
            }
        );
        let callers =
            flow_request(ItemAction::CallerArgs, "x2", 0x100002404, &params, None).unwrap();
        assert_eq!(
            callers.question,
            FlowQuestion::Callers {
                function: 0x100002404,
                arg: 3
            }
        );
        assert!(callers.leading.is_empty());
        assert!(flow_request(ItemAction::CallerArgs, "v1", 0x100002404, &params, None).is_err());
    }

    #[test]
    fn a_variable_is_asked_about_at_its_line() {
        let params: Vec<String> = Vec::new();
        let call = line(
            "    v4 = sub_1000030a4(v1->field_4, v3);",
            0x1000024a0,
            &[0x1000024b0],
        );
        let origin = flow_request(
            ItemAction::ValueOrigin,
            "v3",
            0x100002404,
            &params,
            Some(&call),
        )
        .unwrap();
        assert_eq!(
            origin.question,
            FlowQuestion::Origin {
                at: 0x1000024b0,
                what: "arg:2".into()
            }
        );
        let uses = flow_request(
            ItemAction::ValueUses,
            "v4",
            0x100002404,
            &params,
            Some(&call),
        )
        .unwrap();
        assert_eq!(
            uses.question,
            FlowQuestion::Uses {
                at: 0x1000024b0,
                what: "result".into()
            }
        );
        // A store asks at the line's first instruction, then the others.
        let mut store = line("    local_50 = v2;", 0x100002438, &[]);
        store.control = Some(span(0x100002440));
        let origin = flow_request(
            ItemAction::ValueOrigin,
            "v2",
            0x100002404,
            &params,
            Some(&store),
        )
        .unwrap();
        assert_eq!(
            origin.question,
            FlowQuestion::Origin {
                at: 0x100002438,
                what: "store".into()
            }
        );
        assert_eq!(
            fallbacks(&origin, Some(&store)),
            [FlowQuestion::Origin {
                at: 0x100002440,
                what: "store".into()
            }]
        );
        // Nothing to trace: the reason, not a request.
        let sum = line("    v6 = v5 + v2;", 0x100002500, &[]);
        let why = flow_request(
            ItemAction::ValueOrigin,
            "v5",
            0x100002404,
            &params,
            Some(&sum),
        )
        .unwrap_err();
        assert!(why.contains("passed to a call"), "{why}");
        assert!(
            flow_request(ItemAction::ValueOrigin, "v5", 0x100002404, &params, None).is_err(),
            "no line selected"
        );
    }

    #[test]
    fn marks_highlight_instructions_and_the_lines_citing_them() {
        let mut view = FunctionView::default();
        view.decompilation = Some(crate::mcp::tools::Decompilation {
            lines: vec![
                line("int f(int x0) {", 0x1000, &[]),
                line("    local_50 = x0;", 0x1004, &[]),
                line("    g(x0);", 0x1008, &[0x100c]),
            ],
            ..Default::default()
        });
        assert!(view.highlighted_lines().is_empty());
        view.marks = vec![0x1004, 0x100c];
        assert_eq!(view.highlighted_lines(), [1, 2]);
        assert!(view.is_marked(0x100c));
        assert!(!view.is_marked(0x1008));
    }

    #[test]
    fn a_relisted_function_list_keeps_its_order_and_grows() {
        use crate::mcp::tools::FunctionRow;
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.loading = false;
        binary.binary_id = Some("a".repeat(64));
        let row = |address, name: Option<&str>| FunctionRow {
            address,
            name: name.map(str::to_owned),
            ..Default::default()
        };
        binary.replace_functions(vec![row(0x2000, None), row(0x1000, Some("main"))], None);
        assert_eq!(binary.shown_name(0), "main");
        let revision = binary.revision();
        binary.replace_functions(
            vec![
                row(0x1000, Some("main")),
                row(0x1800, None),
                row(0x2000, None),
                row(0x1800, None),
            ],
            Some(3),
        );
        let addresses: Vec<u64> = binary.functions.iter().map(|f| f.address).collect();
        assert_eq!(addresses, [0x1000, 0x1800, 0x2000]);
        assert_eq!(binary.total, Some(3));
        assert!(binary.revision() > revision);
        assert_eq!(binary.shown_name(1), "sub_1800");
    }

    #[test]
    fn create_function_refuses_a_known_start_and_needs_a_binary() {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.define_function_at(&ctx, 0x1000);
        assert!(!tab.defining_function(), "no binary");
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.binary_id = Some("a".repeat(64));
        binary.replace_functions(
            vec![crate::mcp::tools::FunctionRow {
                address: 0x1000,
                name: Some("main".into()),
                ..Default::default()
            }],
            None,
        );
        tab.define_function_at(&ctx, 0x1000);
        assert!(!tab.defining_function(), "main already starts there");
        assert_eq!(
            widgets::flash_text(&ctx).as_deref(),
            Some("main already starts at 0x1000")
        );
        tab.define_function_at(&ctx, 0x1004);
        assert!(tab.defining_function());
    }

    #[test]
    fn each_tab_publishes_its_own_parameters_every_frame() {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.poll_flow(&ctx);
        // Another tab, active before this one, published its function's.
        item_menu::set_parameters(&ctx, vec!["x1".into()]);
        tab.poll_flow(&ctx);
        assert!(
            item_menu::parameters(&ctx).is_empty(),
            "no open function here, so no parameters"
        );
    }

    #[test]
    fn a_definition_for_a_file_no_longer_open_is_not_applied() {
        let ctx = egui::Context::default();
        let mut tab = Tab::new(&ctx, LaunchOptions::default());
        tab.state.begin_open(PathBuf::from("/nonexistent/ls"), 1);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.binary_id = Some("a".repeat(64));
        binary.loading = false;
        binary.replace_functions(
            vec![crate::mcp::tools::FunctionRow {
                address: 0x1000,
                ..Default::default()
            }],
            None,
        );
        tab.nav.flow.defining = Some(0x2000);
        tab.nav.flow.define_for = Some((1, "a".repeat(64)));
        tab.nav
            .flow
            .define
            .request(&ctx, &tab.worker.clone(), |_, _| {
                Ok(Defined {
                    address: 0x2000,
                    defined: true,
                    refused: None,
                    inside: None,
                    functions: Some(vec![crate::mcp::tools::FunctionRow {
                        address: 0x2000,
                        ..Default::default()
                    }]),
                    total: Some(1),
                    relist_error: None,
                })
            });
        // The tab opened another file before the answer came.
        tab.state.begin_open(PathBuf::from("/nonexistent/cat"), 2);
        let binary = tab.state.binary.as_mut().unwrap();
        binary.binary_id = Some("b".repeat(64));
        for _ in 0..200 {
            tab.poll_flow(&ctx);
            if !tab.defining_function() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!tab.defining_function());
        let binary = tab.state.binary.as_ref().unwrap();
        assert!(
            binary.functions.iter().all(|row| row.address != 0x2000),
            "ls's list is not put in cat's tab"
        );
        assert!(
            tab.state
                .activity
                .log
                .iter()
                .any(|line| line.contains("no longer open here"))
        );
    }
}
