// theme-lint: 0
//! Search the open binary for bytes, constants or instructions.
//!
//! Byte patterns go to `search_bytes` (hex with `??` wildcards), constants
//! to `search_constants` (a number, or the name of a well-known constant
//! such as `crc32`), and instruction patterns to `search_instructions`
//! (`bl ->malloc`, `mov r64, imm`). Matched bytes are observed; the
//! containing function and constant labels are inferred.

use egui::Ui;
use egui::text_selection::CCursorRange;
use serde_json::{Value, json};

use crate::item_menu::{ItemAction, ItemTarget, item_menu};
use crate::mcp::tools::{Status, parse_address};
use crate::overview::Col;
use crate::remote::Remote;
use crate::theme::{fonts, palette, text, widgets};
use crate::views::inspection::{Action, ByteRange};
use crate::worker::Worker;

/// Hits per page: the engine's largest page. More pages come by
/// themselves as the table nears the end of the rows loaded.
const PAGE: usize = 256;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Kind {
    #[default]
    Bytes,
    Constants,
    Instructions,
}

impl Kind {
    pub const ALL: [Kind; 3] = [Kind::Bytes, Kind::Constants, Kind::Instructions];

    fn index(self) -> usize {
        match self {
            Kind::Bytes => 0,
            Kind::Constants => 1,
            Kind::Instructions => 2,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Kind::Bytes => "Bytes",
            Kind::Constants => "Constants",
            Kind::Instructions => "Instructions",
        }
    }

    fn tool(self) -> &'static str {
        match self {
            Kind::Bytes => "search_bytes",
            Kind::Constants => "search_constants",
            Kind::Instructions => "search_instructions",
        }
    }

    fn hint(self) -> &'static str {
        match self {
            Kind::Bytes => "Hex bytes, ?? for any byte: 48 8b ?? 24",
            Kind::Constants => "Value (0x68, 104) or name (crc32, sha256_k)",
            Kind::Instructions => "Pattern: bl ->malloc; mov r64, imm",
        }
    }
}

/// The arguments for one page of a search. `None` for an empty query.
pub fn arguments(kind: Kind, binary_id: &str, query: &str, cursor: Option<&str>) -> Option<Value> {
    let query = query.trim();
    if query.is_empty() {
        return None;
    }
    let mut arguments = json!({
        "binary_id": binary_id,
        "limit": PAGE,
        "build_functions": true,
    });
    match kind {
        Kind::Bytes | Kind::Instructions => arguments["pattern"] = json!(query),
        Kind::Constants => {
            let number = query
                .strip_prefix("0x")
                .or_else(|| query.strip_prefix("0X"))
                .map(|digits| u64::from_str_radix(digits, 16).is_ok())
                .unwrap_or_else(|| query.parse::<i128>().is_ok());
            arguments[if number { "value" } else { "name" }] = json!(query);
        }
    }
    if let Some(cursor) = cursor {
        arguments["cursor"] = json!(cursor);
    }
    Some(arguments)
}

#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    pub address: Option<u64>,
    pub file_offset: Option<u64>,
    pub section: Option<String>,
    pub bytes: Option<String>,
    /// Instruction text or a constant's kind and width.
    pub text: Option<String>,
    pub function: Option<u64>,
    pub function_name: Option<String>,
    /// Original match text for Copy Line when the display text differs.
    pub raw_text: Option<String>,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Page {
    pub hits: Vec<Hit>,
    pub status: Status,
    pub total: Option<u64>,
    /// The scan stopped early: `total` is a lower bound.
    pub total_at_least: bool,
    pub next_cursor: Option<String>,
    pub message: Option<String>,
}

impl Page {
    pub fn parse(reply: &Value) -> Result<Self, String> {
        let status = Status::parse(&reply["status"]);
        let Some(hits) = reply["hits"].as_array() else {
            if matches!(status, Status::Unsupported | Status::NotFound) {
                return Ok(Self {
                    hits: Vec::new(),
                    status,
                    total: None,
                    total_at_least: false,
                    next_cursor: None,
                    message: Some(crate::mcp::tools::reply_message(
                        reply,
                        "The server cannot search this binary this way.",
                    )),
                });
            }
            return Err(crate::mcp::tools::reply_message(
                reply,
                "The server returned no search hits.",
            ));
        };
        let hits = hits
            .iter()
            .map(|hit| {
                let function = if hit["function"].is_object() {
                    &hit["function"]
                } else {
                    &hit["reached_in"]
                };
                let text = hit["text"].as_str().map(str::to_owned).or_else(|| {
                    hit["kind"]
                        .as_str()
                        .map(|kind| match hit["width"].as_u64() {
                            Some(width) => format!("{kind} · {width}-bit"),
                            None => kind.to_owned(),
                        })
                });
                let (text, raw_text) = text.as_deref().map_or((None, None), |value| {
                    let (shown, raw) = crate::mcp::text::listing(value);
                    (Some(shown), raw)
                });
                Hit {
                    raw_text,
                    address: parse_address(&hit["address"]),
                    file_offset: hit["file_offset"].as_u64(),
                    section: hit["section"].as_str().map(text::display_label),
                    bytes: hit["bytes"]
                        .as_str()
                        .filter(|s| {
                            s.len() <= crate::mcp::text::MAX_VALUE_BYTES
                                && s.bytes().all(|b| b.is_ascii_hexdigit() || b == b' ')
                        })
                        .map(str::to_owned),
                    text,
                    function: parse_address(&function["address"]),
                    function_name: function["name"].as_str().map(text::display_label),
                }
            })
            .collect();
        let (total, total_at_least) = match reply["total"].as_u64() {
            Some(total) => (Some(total), false),
            None => (reply["total_at_least"].as_u64(), true),
        };
        Ok(Self {
            hits,
            status,
            total,
            total_at_least,
            next_cursor: reply["next_cursor"].as_str().map(str::to_owned),
            message: None,
        })
    }
}

/// Whether `query` reads as a byte pattern: hex digit pairs and `?`/`??`
/// wildcards, spaced or not.
pub fn is_byte_pattern(query: &str) -> bool {
    let tokens: Vec<&str> = query.split_whitespace().collect();
    !tokens.is_empty()
        && tokens.iter().all(|token| {
            token.len() % 2 == 0 && token.chars().all(|c| c.is_ascii_hexdigit() || c == '?')
                || *token == "?"
        })
}

/// Whether a Bytes query looks like an instruction instead (`pacibsp`,
/// `bl ->malloc`, `mov x0, x1`): it starts with a mnemonic-like word and
/// is not a byte pattern. Such a query gets a "Search as instruction"
/// offer.
pub fn suggests_instruction(kind: Kind, query: &str) -> bool {
    let query = query.trim();
    let Some(first) = query.split_whitespace().next() else {
        return false;
    };
    kind == Kind::Bytes
        && !is_byte_pattern(query)
        && first.starts_with(|c: char| c.is_ascii_alphabetic())
        && first
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_'))
}

/// How many rows the hit table spans: the known total (a lower bound when
/// the scan stopped early), never fewer than the rows loaded.
pub fn extent(loaded: usize, total: Option<u64>) -> usize {
    total.map_or(loaded, |total| loaded.max(total as usize))
}

/// Whether to fetch the next page now: the last row drawn is within
/// [`crate::theme::tokens::PREFETCH_ROWS`] of the rows loaded, the engine gave a cursor
/// for more, and no page is in flight.
pub fn should_page(
    last_visible: Option<usize>,
    loaded: usize,
    total: Option<u64>,
    has_next: bool,
    pending: bool,
) -> bool {
    has_next
        && !pending
        && last_visible.is_some_and(|last| {
            widgets::wants_more(last, loaded, total.map(|total| total as usize))
        })
}

/// One mode's query and the rows that answer it. Each mode keeps its own,
/// so switching between Bytes, Constants and Instructions loses nothing.
#[derive(Default)]
struct Mode {
    query: String,
    /// The query the rows answer.
    asked: Option<String>,
    hits: Vec<Hit>,
    status: Option<Status>,
    total: Option<u64>,
    total_at_least: bool,
    next_cursor: Option<String>,
    message: Option<String>,
    error: Option<String>,
    selected: Option<usize>,
    remote: Remote<(bool, Page)>,
}

impl Mode {
    fn clear(&mut self) {
        self.remote.cancel();
        self.asked = None;
        self.hits.clear();
        self.status = None;
        self.total = None;
        self.total_at_least = false;
        self.next_cursor = None;
        self.message = None;
        self.error = None;
        self.selected = None;
    }

    fn start(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        kind: Kind,
        binary_id: &str,
        more: bool,
    ) {
        let query = if more {
            match &self.asked {
                Some(asked) => asked.clone(),
                None => return,
            }
        } else {
            self.clear();
            self.query.trim().to_owned()
        };
        let cursor = more.then(|| self.next_cursor.clone()).flatten();
        if more && cursor.is_none() {
            return;
        }
        let Some(arguments) = arguments(kind, binary_id, &query, cursor.as_deref()) else {
            return;
        };
        self.asked = Some(query);
        self.error = None;
        self.remote.request(ctx, worker, move |worker, current| {
            let reply = worker.call(kind.tool(), arguments, current)?;
            Ok((more, Page::parse(&reply)?))
        });
    }

    fn receive(&mut self) {
        match self.remote.poll() {
            Some(Ok((more, page))) => {
                if !more {
                    self.hits.clear();
                }
                self.hits.extend(page.hits);
                self.status = Some(page.status);
                self.total = page.total;
                self.total_at_least = page.total_at_least;
                self.next_cursor = page.next_cursor;
                self.message = page.message;
            }
            Some(Err(error)) => self.error = Some(error),
            None => {}
        }
    }

    /// "1,000 of 10,903", "256 of at least 300", "19".
    fn count(&self) -> String {
        let loaded = self.hits.len();
        match (self.total, self.total_at_least) {
            (Some(total), false) => text::progress(loaded, Some(total as usize)),
            (Some(total), true) => format!(
                "{} of at least {}",
                text::grouped(loaded as u64),
                text::grouped(total)
            ),
            (None, _) => text::grouped(loaded as u64),
        }
    }
}

#[derive(Default)]
pub struct Search {
    binary: Option<(u64, String)>,
    pub kind: Kind,
    /// Focus the query field (and select its text) next frame.
    pub focus: bool,
    modes: [Mode; 3],
    /// An item menu entry this pane does not carry out itself (Rename,
    /// Comment, Xrefs, Bookmark, Show in Graph, Ask Agent), for the tab.
    item_action: Option<(ItemAction, ItemTarget)>,
}

impl Search {
    fn select_binary(&mut self, generation: u64, binary_id: &str) {
        if self
            .binary
            .as_ref()
            .is_some_and(|(g, id)| *g == generation && id == binary_id)
        {
            return;
        }
        self.binary = Some((generation, binary_id.to_owned()));
        for mode in &mut self.modes {
            mode.clear();
        }
    }

    /// Set the query for `kind` (as typing it would).
    pub fn set_query(&mut self, kind: Kind, query: impl Into<String>) {
        self.modes[kind.index()].query = query.into();
    }

    /// Switch to `kind`, keeping each mode's query; its field takes the
    /// focus with the text selected, so typing replaces it.
    pub fn switch(&mut self, kind: Kind) {
        if self.kind != kind {
            self.kind = kind;
            self.focus = true;
        }
    }

    /// The item menu entry picked on a hit that the tab carries out
    /// (Rename, Comment, Xrefs, Bookmark, Show in Graph, Ask Agent). The
    /// tab takes it after [`Search::show`] with `if let`; until it does,
    /// those entries only select the hit.
    pub fn take_item_action(&mut self) -> Option<(ItemAction, ItemTarget)> {
        self.item_action.take()
    }

    fn mode(&mut self) -> &mut Mode {
        &mut self.modes[self.kind.index()]
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        worker: &Worker,
        binary: Option<(u64, &str)>,
    ) -> Option<Action> {
        let Some((generation, binary_id)) = binary else {
            widgets::empty_state(ui, "Open a binary to search it.", None);
            return None;
        };
        self.select_binary(generation, binary_id);
        for mode in &mut self.modes {
            mode.receive();
        }
        let ctx = ui.ctx().clone();
        ui.horizontal(|ui| {
            for kind in Kind::ALL {
                if widgets::sub_tab(ui, self.kind == kind, kind.label()).clicked() {
                    self.switch(kind);
                }
            }
        });
        let kind = self.kind;
        let focus = std::mem::take(&mut self.focus);
        let submit = query_field(ui, &mut self.modes[kind.index()].query, kind, focus);
        if submit {
            self.modes[kind.index()].start(&ctx, worker, kind, binary_id, false);
        }
        let typed = self.modes[kind.index()].query.trim().to_owned();
        if suggests_instruction(kind, &typed) {
            let mut instead = false;
            ui.horizontal(|ui| {
                ui.label(text::caption(format!(
                    "\u{201c}{typed}\u{201d} is not a byte pattern."
                )));
                instead = ui
                    .add(widgets::small_action("Search as Instruction"))
                    .on_hover_text("Search for it as an instruction pattern")
                    .clicked();
            });
            if instead {
                self.set_query(Kind::Instructions, typed);
                self.kind = Kind::Instructions;
                self.modes[Kind::Instructions.index()].start(
                    &ctx,
                    worker,
                    Kind::Instructions,
                    binary_id,
                    false,
                );
                return None;
            }
        }
        let mode = self.mode();
        ui.horizontal_wrapped(|ui| {
            if let Some(status) = &mode.status {
                if *status != Status::Complete {
                    crate::overview::status_badge(ui, status, "");
                }
                ui.label(text::caption(mode.count()));
            }
            if mode.remote.pending() {
                ui.spinner();
            }
        });
        let mut retry = false;
        if let Some(error) = &mode.error {
            ui.horizontal(|ui| {
                crate::overview::error_line(ui, error);
                retry =
                    mode.next_cursor.is_some() && ui.add(widgets::small_action("Retry")).clicked();
            });
        }
        if let Some(message) = &mode.message {
            ui.label(text::caption(message));
        }
        if mode.hits.is_empty() && mode.status.as_ref().is_some_and(Status::has_answer) {
            let note = if mode.total_at_least || mode.status != Some(Status::Complete) {
                "No hits in the part searched so far. This is not evidence of absence."
            } else {
                "No hits."
            };
            widgets::empty_state(ui, note, None);
        }
        if retry {
            self.modes[kind.index()].start(&ctx, worker, kind, binary_id, true);
        }
        let mut action = None;
        let mut picked = None;
        let last = hit_table(ui, &mut self.modes[kind.index()], &mut action, &mut picked);
        if let Some((item, target, index)) = picked {
            let mode = &mut self.modes[kind.index()];
            mode.selected = Some(index);
            match item {
                ItemAction::Select => {}
                ItemAction::Follow => {
                    action = target.address().map(|address| Action::GoTo {
                        address,
                        function: mode.hits[index].function,
                    });
                }
                ItemAction::OpenInHex => {
                    action = target.address().map(|address| {
                        Action::ShowBytes(ByteRange::new(
                            address,
                            mode.hits[index]
                                .byte_count()
                                .unwrap_or(ByteRange::PREVIEW_LENGTH as u64),
                        ))
                    });
                }
                ItemAction::CopyAddress => {
                    if let Some(address) = target.address() {
                        copy(&ctx, text::addr(address));
                    }
                }
                ItemAction::CopyLine => {
                    if let ItemTarget::Line { text, .. } = &target {
                        copy(&ctx, text.clone());
                    }
                }
                ItemAction::CopyName => {
                    if let Some(name) = &mode.hits[index].function_name {
                        copy(&ctx, name.clone());
                    }
                }
                _ => self.item_action = Some((item, target)),
            }
        }
        let mode = &mut self.modes[kind.index()];
        if should_page(
            last,
            mode.hits.len(),
            mode.total,
            mode.next_cursor.is_some(),
            mode.remote.pending() || mode.error.is_some(),
        ) {
            mode.start(&ctx, worker, kind, binary_id, true);
        }
        action
    }
}

/// The query field of `kind`'s mode and the Search action. Each mode has
/// its own field; `focus` puts the keyboard in it with the text selected,
/// so typing replaces it. True when the search should run.
fn query_field(ui: &mut Ui, query: &mut String, kind: Kind, focus: bool) -> bool {
    let id = ui.make_persistent_id(("search_query", kind.index()));
    ui.horizontal(|ui| {
        let mut output = egui::TextEdit::singleline(query)
            .id(id)
            .hint_text(text::caption(kind.hint()))
            .font(egui::TextStyle::Monospace)
            .desired_width((ui.available_width() - 70.0).max(90.0))
            .show(ui);
        if focus {
            output.response.request_focus();
            output
                .state
                .cursor
                .set_char_range(Some(CCursorRange::select_all_str(query)));
            output.state.store(ui.ctx(), output.response.id);
        }
        ui.add(widgets::action("Search")).clicked()
            || output.response.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))
    })
    .inner
}

fn copy(ctx: &egui::Context, value: String) {
    widgets::flash(ctx, format!("Copied {value}"));
    ctx.copy_text(value);
}

impl Hit {
    /// How many bytes the hit covers, from its byte text.
    pub fn byte_count(&self) -> Option<u64> {
        let bytes = self.bytes.as_deref()?;
        let count = bytes
            .split_whitespace()
            .map(|token| token.len().div_ceil(2))
            .sum::<usize>();
        (count > 0).then_some(count as u64)
    }

    /// The row as one line of text (Copy Line).
    pub fn line(&self, digits: usize) -> String {
        let mut parts = Vec::new();
        match (self.address, self.file_offset) {
            (Some(address), _) => parts.push(text::addr_col(address, digits)),
            (None, Some(offset)) => parts.push(text::offset(offset)),
            (None, None) => {}
        }
        parts.extend(self.bytes.clone());
        parts.extend(self.raw_text.as_ref().or(self.text.as_ref()).cloned());
        parts.extend(self.function_text());
        parts.join("  ")
    }

    /// The containing function: its name, else "in 0x…".
    fn function_text(&self) -> Option<String> {
        match (&self.function_name, self.function) {
            (Some(name), _) => Some(name.clone()),
            (None, Some(function)) => Some(format!("in {}", text::addr(function))),
            (None, None) => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum HitColumn {
    Address,
    Bytes,
    Text,
    Function,
    Section,
}

impl HitColumn {
    fn header(self) -> (&'static str, bool) {
        match self {
            HitColumn::Address => ("Address", false),
            HitColumn::Bytes => ("Bytes", false),
            HitColumn::Text => ("Match", false),
            HitColumn::Function => ("Function", false),
            HitColumn::Section => ("Section", false),
        }
    }
}

/// The hits as a dense table spanning the known total; rows not loaded
/// yet show "…". Returns the last row drawn. A click follows a hit; a
/// right-click opens the item menu (`picked`).
fn hit_table(
    ui: &mut Ui,
    mode: &mut Mode,
    action: &mut Option<Action>,
    picked: &mut Option<(ItemAction, ItemTarget, usize)>,
) -> Option<usize> {
    let rows = extent(mode.hits.len(), mode.total);
    if rows == 0 {
        return None;
    }
    let measure = crate::overview::Measure::new(ui);
    let hits = &mode.hits;
    let highest = hits
        .iter()
        .filter_map(|hit| hit.address.max(hit.function))
        .max()
        .unwrap_or(0);
    let digits = text::addr_width(highest);
    let widest = |text: &dyn Fn(&Hit) -> Option<usize>| hits.iter().filter_map(text).max();
    let mut kinds = vec![(
        HitColumn::Address,
        Col::fixed(
            measure
                .mono(digits)
                .max(measure.caption(ui, HitColumn::Address.header().0)),
        ),
    )];
    if let Some(chars) = widest(&|hit| hit.bytes.as_ref().map(|b| b.chars().count())) {
        kinds.push((
            HitColumn::Bytes,
            Col::flex(measure.mono(chars), measure.mono(11)).yielding(),
        ));
    }
    if let Some(chars) = widest(&|hit| hit.text.as_ref().map(|t| t.chars().count())) {
        kinds.push((
            HitColumn::Text,
            Col::flex(measure.mono(chars), measure.mono(12)),
        ));
    }
    if let Some(chars) = widest(&|hit| hit.function_text().map(|t| t.chars().count())) {
        kinds.push((
            HitColumn::Function,
            Col::flex(measure.mono(chars), measure.mono(10)).optional(2),
        ));
    }
    if hits.iter().any(|hit| hit.section.is_some()) {
        kinds.push((
            HitColumn::Section,
            Col::flex(
                measure
                    .caption_widest(ui, hits.iter().filter_map(|hit| hit.section.as_deref()))
                    .max(measure.caption(ui, HitColumn::Section.header().0)),
                measure.caption(ui, HitColumn::Section.header().0),
            )
            .optional(1),
        ));
    }
    let specs: Vec<Col> = kinds.iter().map(|(_, col)| *col).collect();
    let headers: Vec<(&str, bool)> = kinds.iter().map(|(kind, _)| kind.header()).collect();
    // Every column shown is whole: the section, then the function, leave
    // before anything is cut.
    let columns = crate::overview::layout_columns_whole(ui, &specs);
    let section_shown = columns
        .iter()
        .any(|&(column, _)| kinds[column].0 == HitColumn::Section);
    let selected = mode.selected;
    crate::overview::dense_table(
        ui,
        "search_hits",
        &headers,
        &columns,
        rows,
        true,
        |row, index| {
            let Some(hit) = hits.get(index) else {
                row.col(|ui| {
                    ui.label(text::caption(text::ELLIPSIS));
                });
                return;
            };
            row.set_selected(selected == Some(index));
            for &(column, _) in &columns {
                row.col(|ui| hit_cell(ui, hit, kinds[column].0, digits, section_shown));
            }
            let response = row.response();
            let Some(address) = hit.address else {
                return;
            };
            let target = ItemTarget::Line {
                address: Some(address),
                text: hit.line(digits),
            };
            if let Some(item) = item_menu(&response, &target) {
                *picked = Some((item, target, index));
            } else if response.clicked() {
                *picked = Some((ItemAction::Select, target, index));
                *action = Some(Action::GoTo {
                    address,
                    function: hit.function,
                });
            }
        },
    )
}

fn hit_cell(ui: &mut Ui, hit: &Hit, column: HitColumn, digits: usize, section_shown: bool) {
    use crate::overview::cell;
    match column {
        HitColumn::Address => {
            // Without a Section column, the section is on the address.
            let section = hit
                .section
                .as_ref()
                .filter(|_| !section_shown)
                .map(|section| format!("in {section}"));
            match (hit.address, hit.file_offset) {
                (Some(address), _) => cell(
                    ui,
                    text::code(text::addr_col(address, digits)).color(palette().observed),
                    section.as_deref(),
                ),
                (None, Some(offset)) => cell(
                    ui,
                    text::code_meta(text::offset(offset)).color(palette().observed_bytes),
                    Some("No address: the bytes are outside every mapped segment"),
                ),
                (None, None) => return,
            };
        }
        HitColumn::Bytes => {
            if let Some(bytes) = &hit.bytes {
                cell(ui, text::code(bytes).color(palette().observed_bytes), None);
            }
        }
        HitColumn::Text => {
            if let Some(text) = &hit.text {
                cell(ui, text::code(text).color(palette().code_text), None);
            }
        }
        HitColumn::Function => match (&hit.function_name, hit.function) {
            (Some(name), function) => {
                let hover = match function {
                    Some(function) => format!("{name}\nin {}", text::addr(function)),
                    None => name.clone(),
                };
                cell(
                    ui,
                    text::code(name).color(palette().inferred),
                    Some(&format!("{hover}\nInferred")),
                );
            }
            (None, Some(function)) => {
                // "in" is prose, the address is code: two runs on one
                // baseline.
                let job = text::baseline_job(&[
                    ("in ", fonts::caption(), palette().text_muted),
                    (
                        &text::addr(function),
                        fonts::code_meta(),
                        palette().inferred,
                    ),
                ]);
                cell(ui, job, Some("The function that holds it (inferred)"));
            }
            (None, None) => {}
        },
        HitColumn::Section => {
            if let Some(section) = &hit.section {
                cell(ui, text::caption(section), None);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/search")
            .join(name);
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    #[test]
    fn constants_are_values_or_well_known_names() {
        let value = arguments(Kind::Constants, "ab", "0x68", None).unwrap();
        assert_eq!(value["value"], "0x68");
        assert!(value.get("name").is_none());
        assert_eq!(
            arguments(Kind::Constants, "ab", "-104", None).unwrap()["value"],
            "-104"
        );
        let named = arguments(Kind::Constants, "ab", " crc32 ", Some("c1.x")).unwrap();
        assert_eq!(named["name"], "crc32");
        assert_eq!(named["cursor"], "c1.x");
        let bytes = arguments(Kind::Bytes, "ab", "c0 03 5f d6", None).unwrap();
        assert_eq!(bytes["pattern"], "c0 03 5f d6");
        assert_eq!(bytes["build_functions"], true);
        assert!(arguments(Kind::Instructions, "ab", "  ", None).is_none());
    }

    #[test]
    fn byte_hits_name_their_function_and_cursor() {
        let page = Page::parse(&fixture("search_bytes.json")).unwrap();
        assert_eq!(page.hits.len(), 2);
        let hit = &page.hits[0];
        assert_eq!(hit.address, Some(0x1_0000_0738));
        assert_eq!(hit.function, Some(0x1_0000_071c));
        assert_eq!(hit.bytes.as_deref(), Some("c0 03 5f d6"));
        assert_eq!(hit.section.as_deref(), Some("__text"));
        assert_eq!(page.total, Some(19));
        assert!(!page.total_at_least);
        assert!(page.next_cursor.is_some());
    }

    #[test]
    fn constant_and_instruction_hits_keep_text_and_empty_answers() {
        let page = Page::parse(&fixture("search_constants.json")).unwrap();
        assert_eq!(page.hits[0].text.as_deref(), Some("add x0, x0, #0x68"));
        assert_eq!(page.hits[0].function, Some(0x1_0000_0700));
        let empty = Page::parse(&fixture("search_instructions.json")).unwrap();
        assert!(empty.hits.is_empty());
        assert_eq!(empty.status, Status::Complete);
        assert_eq!(empty.next_cursor, None);

        let partial = Page::parse(&json!({
            "status": "partial", "total_at_least": 5, "next_cursor": "c",
            "hits": [{"address": "0x10", "kind": "data", "width": 32}],
        }))
        .unwrap();
        assert!(partial.total_at_least);
        assert_eq!(partial.total, Some(5));
        assert_eq!(partial.hits[0].text.as_deref(), Some("data · 32-bit"));
        let unsupported = Page::parse(&json!({
            "status": "unsupported", "message": "MIPS is not decoded",
        }))
        .unwrap();
        assert_eq!(unsupported.message.as_deref(), Some("MIPS is not decoded"));
        assert!(Page::parse(&json!({"status": "failed", "error": "x"})).is_err());
    }

    #[test]
    fn each_mode_keeps_its_own_query() {
        let mut search = Search::default();
        search.set_query(Kind::Bytes, "fd 7b ?? a9");
        search.switch(Kind::Constants);
        assert_eq!(search.kind, Kind::Constants);
        assert!(search.focus, "a mode switch focuses the field");
        assert_eq!(search.modes[Kind::Constants.index()].query, "");
        search.set_query(Kind::Constants, "0x68");
        search.focus = false;
        search.switch(Kind::Bytes);
        assert_eq!(search.modes[Kind::Bytes.index()].query, "fd 7b ?? a9");
        assert_eq!(search.modes[Kind::Constants.index()].query, "0x68");
        assert!(search.focus);
        // Picking the mode already shown changes nothing.
        search.focus = false;
        search.switch(Kind::Bytes);
        assert!(!search.focus);
    }

    #[test]
    fn a_mode_switch_selects_the_whole_query() {
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        let mut query = "pacibsp".to_owned();
        let mut id = None;
        for focus in [true, false] {
            let mut out = ctx.run_ui(Default::default(), |ui| {
                query_field(ui, &mut query, Kind::Instructions, focus);
                id = Some(ui.make_persistent_id(("search_query", Kind::Instructions.index())));
            });
            out.textures_delta.clear();
        }
        let id = id.unwrap();
        assert!(ctx.memory(|memory| memory.has_focus(id)));
        let state = egui::TextEdit::load_state(&ctx, id).unwrap();
        let range = state.cursor.char_range().unwrap();
        let (start, end) = (
            range.primary.index.min(range.secondary.index),
            range.primary.index.max(range.secondary.index),
        );
        assert_eq!((start.0, end.0), (0, "pacibsp".len()));
    }

    #[test]
    fn paging_starts_within_64_rows_of_the_end_when_more_exist() {
        // 256 loaded of 10,903: row 100 is far from the end, row 192 is
        // within 64 rows of it.
        assert!(!should_page(Some(100), 256, Some(10_903), true, false));
        assert!(should_page(Some(192), 256, Some(10_903), true, false));
        assert!(should_page(Some(5_000), 256, Some(10_903), true, false));
        // Not without a cursor, not while a page is in flight, not before
        // anything was drawn, and not past the known total.
        assert!(!should_page(Some(200), 256, Some(10_903), false, false));
        assert!(!should_page(Some(200), 256, Some(10_903), true, true));
        assert!(!should_page(None, 256, Some(10_903), true, false));
        assert!(!should_page(Some(250), 256, Some(256), true, false));
        // A scan that stopped early gives no total: the cursor decides.
        assert!(should_page(Some(250), 256, None, true, false));
        // The table spans the known total, never fewer than the rows loaded.
        assert_eq!(extent(256, Some(10_903)), 10_903);
        assert_eq!(extent(300, Some(256)), 300);
        assert_eq!(extent(19, None), 19);
        assert_eq!(
            arguments(Kind::Bytes, "ab", "c0 03", None).unwrap()["limit"],
            256
        );
    }

    #[test]
    fn mnemonics_typed_as_bytes_offer_an_instruction_search() {
        assert!(suggests_instruction(Kind::Bytes, "pacibsp"));
        assert!(suggests_instruction(Kind::Bytes, " bl ->malloc"));
        assert!(suggests_instruction(Kind::Bytes, "mov x0, x1"));
        assert!(suggests_instruction(Kind::Bytes, "add"));
        assert!(!suggests_instruction(Kind::Bytes, "fd 7b ?? a9"));
        assert!(!suggests_instruction(Kind::Bytes, "c0035fd6"));
        assert!(!suggests_instruction(Kind::Bytes, "dead"));
        assert!(!suggests_instruction(Kind::Bytes, ""));
        assert!(!suggests_instruction(Kind::Instructions, "pacibsp"));
        assert!(!suggests_instruction(Kind::Constants, "crc32"));
        assert!(is_byte_pattern("48 8b ?? 24"));
        assert!(!is_byte_pattern("48 8b ? 2"));
    }

    #[test]
    fn hits_copy_as_one_line_and_count_their_bytes() {
        let page = Page::parse(&fixture("search_bytes.json")).unwrap();
        let hit = &page.hits[0];
        assert_eq!(hit.byte_count(), Some(4));
        let line = hit.line(16);
        assert!(line.starts_with("0000000100000738  c0 03 5f d6"), "{line}");
        let outside = Hit {
            address: None,
            file_offset: Some(0x40),
            section: None,
            bytes: None,
            text: None,
            function: Some(0x1000),
            function_name: None,
            raw_text: None,
        };
        assert_eq!(outside.line(8), "off 0x40  in 0x1000");
    }
}
