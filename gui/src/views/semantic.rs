// theme-lint: 0
//! The engine's pinned IR, SSA and HIR documents as listings.
//!
//! - IR: one row per effect, under a label row for each block, with a
//!   1px rule between blocks: `x0 = add x0, 0x68`.
//! - SSA (schema 8): phis and statements, with per-variable versions:
//!   `x0#1 = ƒ(x0#0)`.
//! - SSA provenance (schema 9, what native profiles store): the summary,
//!   then one row per instruction with what became of it and the call it
//!   holds, then assumptions, issues and counts. The SSA values themselves
//!   are not stored, and the listing says so.
//! - Anything else (HIR, an unknown schema, a preview cut at its limit)
//!   shows the JSON.
//!
//! Every row carries the instruction it cites in a hex gutter; a click
//! returns it from [`show_with`]. "Raw JSON" toggles the document's JSON.

use std::fmt::Write as _;
use std::sync::Arc;

use egui::text::{LayoutJob, TextFormat};
use egui::{Color32, FontId, Id, Sense, Stroke, Ui, vec2};
use serde_json::Value;

use crate::mcp::inspection::{SemanticDocument, SemanticKind};
use crate::mcp::tools::Status;
use crate::theme::widgets::{self, RowState};
use crate::theme::{self, palette, text, tokens};

/// Show a document with no selection (the signature callers already use).
pub fn show(ui: &mut Ui, document: &SemanticDocument) {
    show_with(ui, document, None);
}

/// Show a document as a listing, or as JSON when "Raw JSON" is on or no
/// listing exists for its schema. Rows of the `selected` instruction are
/// filled, and scrolled into view when it changes. Returns the instruction
/// a click selected.
pub fn show_with(ui: &mut Ui, document: &SemanticDocument, selected: Option<u64>) -> Option<u64> {
    let raw_id = Id::unique(("zword.semantic.raw", document.kind.label()));
    let mut raw = ui.data(|data| data.get_temp::<bool>(raw_id).unwrap_or(false));
    let listing = cached_listing(ui, document);

    let meta = listing
        .as_deref()
        .map(|listing| listing.meta.clone())
        .unwrap_or_default();
    let (_, toggled) = widgets::pane_header_with(ui, document.kind.label(), &meta, false, |ui| {
        if document.lines.is_empty() {
            return false;
        }
        ui.add(widgets::small_action(RAW_LABEL).selected(raw))
            .on_hover_text("Show the saved JSON")
            .clicked()
    });
    // Provenance and status under the header, so a narrow pane never
    // overlaps them with the actions.
    let saved = saved_meta(document);
    if !saved.is_empty() || document.status != Status::Missing {
        ui.horizontal_wrapped(|ui| {
            if let Some(pin) = &document.pin {
                ui.label(text::caption(saved)).on_hover_text(format!(
                    "Artifact {}\nDocument SHA-256 {}",
                    pin.artifact_id, pin.digest,
                ));
            }
            if document.status != Status::Missing {
                ui.label(
                    text::caption(badge_text(&document.status))
                        .color(theme::status_color(&document.status)),
                );
            }
        });
    }
    if toggled {
        raw = !raw;
        ui.data_mut(|data| data.insert_temp(raw_id, raw));
    }

    let content = content(document, listing.as_deref(), raw);
    if let Some(message) = &document.message {
        let safe = text::display_label(message);
        let error = text::error_text(&safe);
        let response = ui.label(status_caption(&error.message, &document.status));
        if let Some(detail) = error.detail {
            response.on_hover_text(detail);
        }
    }
    if let Some(note) = listing
        .as_deref()
        .and_then(|listing| listing.note.as_deref())
        && !raw
    {
        ui.label(text::caption(note));
    }
    if document.display_truncated {
        ui.label(warn_caption("Showing a bounded preview of the saved JSON."));
    } else if listing.is_none() && !document.lines.is_empty() && !raw {
        ui.label(text::caption(
            "No listing for this document; showing its JSON.",
        ));
    }

    match content {
        Content::Empty => {
            if document.message.is_none() {
                ui.label(text::caption("The document has no lines to display."));
            }
            None
        }
        Content::Json(lines) => {
            json_rows(ui, document.kind, lines);
            None
        }
        Content::Listing(listing) => listing_rows(ui, document.kind, listing, selected),
    }
}

/// Whether a semantic document of `kind` may exist for the open function:
/// false once the engine said this pin has none (an unsupported selector or
/// "has no … document"). Used to hide the HIR view; IR and SSA are kept.
/// `reply` is the last read of that document, if any.
pub fn has_document(kind: SemanticKind, reply: Option<&Result<SemanticDocument, String>>) -> bool {
    match reply {
        Some(Ok(document)) if document.kind == kind && document.pin.is_none() => {
            let absent_message = document.message.as_deref().is_some_and(|message| {
                let message = message.to_ascii_lowercase();
                let wire = kind.label().to_ascii_lowercase();
                message.contains(&format!("has no {wire} document"))
                    || message.contains(&format!("no archived {wire} document"))
            });
            !(document.status == Status::Unsupported || absent_message)
        }
        Some(Err(message)) => {
            let message = message.to_ascii_lowercase();
            let wire = kind.label().to_ascii_lowercase();
            !message.contains(&format!("has no {wire} document"))
        }
        _ => true,
    }
}

const RAW_LABEL: &str = "Raw JSON";

/// What the body of the pane shows.
#[derive(Debug)]
enum Content<'a> {
    Empty,
    Json(&'a [String]),
    Listing(&'a Listing),
}

fn content<'a>(
    document: &'a SemanticDocument,
    listing: Option<&'a Listing>,
    raw: bool,
) -> Content<'a> {
    match listing {
        Some(listing) if !raw && !listing.rows.is_empty() => Content::Listing(listing),
        _ if document.lines.is_empty() => Content::Empty,
        _ => Content::Json(&document.lines),
    }
}

fn badge_text(status: &Status) -> String {
    let label = crate::i18n::tr(&text::sentence_case(status.label())).to_owned();
    if theme::status_warns(status) {
        format!("{} {label}", text::WARN_GLYPH)
    } else {
        label
    }
}

fn warn_caption(message: &str) -> egui::RichText {
    text::caption(format!("{} {message}", text::WARN_GLYPH)).color(palette().warn)
}

fn status_caption(message: &str, status: &Status) -> egui::RichText {
    match status {
        Status::Failed => text::caption(message).color(palette().bad),
        Status::Partial | Status::Unsupported => warn_caption(message),
        _ => text::caption(message),
    }
}

/// "Saved document · schema 60 · 1,198 bytes", in muted caption text
/// (provenance, not a warning).
fn saved_meta(document: &SemanticDocument) -> String {
    match &document.pin {
        Some(pin) => format!(
            "Saved document · schema {} · {}",
            pin.schema_version,
            text::counted(pin.byte_count, "byte", "bytes")
        ),
        None => String::new(),
    }
}

// ---- The listing model -----------------------------------------------------

/// What a piece of a row is: decides its colour and face.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tone {
    /// Operands and punctuation.
    Plain,
    /// Block labels.
    Label,
    /// Operations: `add`, `goto`, `call`.
    Keyword,
    Literal,
    /// Code addresses: targets, successors.
    Address,
    Muted,
    Comment,
    /// Inferred results: call arity, assumptions.
    Inferred,
    Warn,
}

/// What a row stands for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RowKind {
    /// A block label; a rule is drawn above every one but the first.
    Block,
    /// One effect, statement or instruction.
    Code,
    /// A group heading (Summary, Calls); a rule is drawn above it.
    Section,
}

#[derive(Clone, Debug)]
pub struct Row {
    pub kind: RowKind,
    /// The instruction the row cites, shown in the gutter and returned by
    /// a click.
    pub address: Option<u64>,
    /// A later row of the same instruction: its gutter address is dimmed.
    pub continued: bool,
    pub spans: Vec<(String, Tone)>,
    /// Shown on hover.
    pub hint: Option<String>,
}

impl Row {
    fn new(kind: RowKind, address: Option<u64>, line: Line) -> Self {
        Self {
            kind,
            address,
            continued: false,
            spans: line.spans,
            hint: None,
        }
    }

    /// The row's text without its gutter.
    pub fn text(&self) -> String {
        self.spans.iter().map(|(text, _)| text.as_str()).collect()
    }
}

/// A document as rows.
#[derive(Clone, Debug, Default)]
pub struct Listing {
    pub rows: Vec<Row>,
    /// Counts for the pane header: "3 instructions in 1 block".
    pub meta: String,
    /// What the listing cannot show (SSA values that are not stored).
    pub note: Option<String>,
    /// Hex digits of the gutter.
    pub addr_width: usize,
}

impl Listing {
    /// Each row as the pane shows it: the zero-padded gutter, then the text.
    pub fn lines(&self) -> Vec<String> {
        self.rows
            .iter()
            .map(|row| {
                format!(
                    "{}{GUTTER_GAP}{}{}",
                    self.gutter(row),
                    indent(row.kind),
                    row.text()
                )
            })
            .collect()
    }

    /// The gutter of a row: its zero-padded address, or blanks.
    fn gutter(&self, row: &Row) -> String {
        match row.address {
            Some(address) => text::addr_col(address, self.addr_width),
            None => " ".repeat(self.addr_width),
        }
    }

    fn finish(mut self) -> Self {
        let max = self
            .rows
            .iter()
            .filter_map(|row| row.address)
            .max()
            .unwrap_or(0);
        self.addr_width = text::addr_width(max);
        self
    }
}

/// Build the listing of a parsed document, by its shape: IR blocks with
/// effects, SSA definitions, or the SSA provenance tables. `None` for any
/// other document (HIR and unknown schemas show their JSON).
pub fn listing(document: &Value) -> Option<Listing> {
    let blocks = document["blocks"].as_array();
    if document["definitions"].is_array() {
        return blocks.map(|blocks| ssa_listing(document, blocks));
    }
    if let Some(blocks) = blocks
        && blocks.iter().all(|block| {
            block["instructions"]
                .as_array()
                .is_some_and(|rows| rows.iter().all(|row| row["effects"].is_array()))
        })
    {
        return Some(ir_listing(document, blocks));
    }
    if document["counts"].is_object()
        && let Some(instructions) = document["instructions"].as_array()
        && instructions.iter().all(Value::is_array)
    {
        return Some(provenance_listing(document, instructions));
    }
    None
}

/// Parse a document's JSON lines once and keep the listing for the kind's
/// pane (one per kind, so memory does not grow with every function).
fn cached_listing(ui: &Ui, document: &SemanticDocument) -> Option<Arc<Listing>> {
    if document.lines.is_empty() || document.display_truncated {
        return None;
    }
    let key = match &document.pin {
        Some(pin) => format!("{}:{}", pin.artifact_id, pin.digest),
        None => format!("{:p}", document.lines.as_ptr()),
    };
    let id = Id::unique(("zword.semantic.listing", document.kind.label()));
    type Cached = (String, Option<Arc<Listing>>);
    if let Some((cached_key, listing)) = ui.data(|data| data.get_temp::<Arc<Cached>>(id)).as_deref()
        && *cached_key == key
    {
        return listing.clone();
    }
    let listing = listing_of_lines(&document.lines).map(Arc::new);
    ui.data_mut(|data| data.insert_temp(id, Arc::new((key, listing.clone()))));
    listing
}

/// The listing of a document held as its pretty-printed JSON lines.
pub fn listing_of_lines(lines: &[String]) -> Option<Listing> {
    let json = lines.join("\n");
    let value: Value = serde_json::from_str(&json).ok()?;
    listing(&value)
}

// ---- Spans -----------------------------------------------------------------

#[derive(Default)]
struct Line {
    spans: Vec<(String, Tone)>,
}

impl Line {
    fn push(&mut self, text: &str, tone: Tone) -> &mut Self {
        if text.is_empty() {
            return self;
        }
        match self.spans.last_mut() {
            Some((last, last_tone)) if *last_tone == tone => last.push_str(text),
            _ => self.spans.push((text.to_owned(), tone)),
        }
        self
    }

    fn plain(&mut self, text: &str) -> &mut Self {
        self.push(text, Tone::Plain)
    }

    fn keyword(&mut self, text: &str) -> &mut Self {
        self.push(text, Tone::Keyword)
    }

    fn address(&mut self, address: u64) -> &mut Self {
        self.push(&text::addr(address), Tone::Address)
    }

    fn comment(&mut self, text: &str) -> &mut Self {
        self.push(&format!("  ; {text}"), Tone::Comment)
    }
}

/// An immediate: hex, except single digits.
fn literal(value: u64) -> String {
    if value < 10 {
        value.to_string()
    } else {
        format!("0x{value:x}")
    }
}

/// A signed displacement as ` + 0x10` or ` - 0x60`.
fn displacement(value: i64) -> String {
    if value < 0 {
        format!(" - {}", literal(value.unsigned_abs()))
    } else {
        format!(" + {}", literal(value.unsigned_abs()))
    }
}

/// `shift_arithmetic_right` -> `shift arithmetic right`.
fn words(name: &str) -> String {
    name.replace('_', " ")
}

fn op_name(op: &str) -> String {
    match op {
        "add" => "add",
        "subtract" => "sub",
        "multiply" => "mul",
        "shift_left" => "shl",
        "shift_right" => "shr",
        "shift_arithmetic_right" => "sar",
        "rotate_right" => "ror",
        "rotate_left" => "rol",
        "x86_shift_left" => "shl.x86",
        "x86_shift_right" => "shr.x86",
        "x86_shift_arithmetic_right" => "sar.x86",
        other => other,
    }
    .to_owned()
}

/// AArch64 and ARM condition codes.
fn condition_code(code: u64) -> String {
    const NAMES: [&str; 16] = [
        "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al",
        "nv",
    ];
    NAMES
        .get(code as usize)
        .map_or_else(|| format!("cc{code}"), |name| (*name).to_owned())
}

/// Keys whose numbers are code or data addresses: always hex.
fn is_address_key(key: &str) -> bool {
    matches!(
        key,
        "address"
            | "target"
            | "absolute"
            | "start"
            | "entry"
            | "link_address"
            | "value"
            | "immediate"
            | "import_slot"
    ) || key.ends_with("_address")
}

// ---- IR --------------------------------------------------------------------

fn register_bits(root: &str) -> u64 {
    let vector = root.starts_with("xmm")
        || root.starts_with("r5900_r")
        || (root.len() <= 3
            && root.starts_with('v')
            && root[1..].bytes().all(|byte| byte.is_ascii_digit())
            && root.len() > 1);
    if vector {
        128
    } else if matches!(
        root,
        "eax" | "ebx" | "ecx" | "edx" | "esp" | "ebp" | "esi" | "edi"
    ) || [
        "arm_", "mips", "r5900_f", "spu_", "ppc32_", "sparc32_", "xt_",
    ]
    .iter()
    .any(|prefix| root.starts_with(prefix))
    {
        32
    } else {
        64
    }
}

/// `x0`, the low 32 bits `x0:32`, or bits 8..16 `x0[8:16]`.
fn slice(out: &mut Line, slice: &Value) {
    let root = slice["root"].as_str().unwrap_or("?");
    let low = slice["low_bit"].as_u64().unwrap_or(0);
    let bits = slice["bits"].as_u64().unwrap_or(0);
    let name = if low == 0 && (bits == 0 || bits == register_bits(root)) {
        root.to_owned()
    } else if low == 0 {
        format!("{root}:{bits}")
    } else {
        format!("{root}[{low}:{}]", low + bits)
    };
    out.plain(&name);
}

/// An effective address without brackets: `sp - 0x60`, `x0 + x1*8`.
fn effective_address(out: &mut Line, address: &Value) {
    if let Some(segment) = address["segment"].as_str() {
        out.plain(&format!("{segment}:"));
    }
    let mut any = false;
    if address["base"].is_object() {
        slice(out, &address["base"]);
        any = true;
    }
    if address["index"].is_object() {
        if any {
            out.plain(" + ");
        }
        slice(out, &address["index"]);
        let scale = address["scale"].as_u64().unwrap_or(1);
        if scale != 1 {
            out.plain(&format!("*{scale}"));
        }
        any = true;
    }
    if let Some(absolute) = address["absolute"].as_u64() {
        if any {
            out.plain(" + ");
        }
        out.address(absolute);
        any = true;
    }
    let disp = address["displacement"].as_i64().unwrap_or(0);
    if !any {
        out.push(&literal(disp as u64), Tone::Literal);
    } else if disp != 0 {
        let text = displacement(disp);
        let (sign, number) = text.split_at(3);
        out.plain(sign).push(number, Tone::Literal);
    }
}

fn memory(out: &mut Line, address: &Value, bits: &Value) {
    out.plain(&format!("m{}[", bits.as_u64().unwrap_or(0)));
    effective_address(out, address);
    out.plain("]");
}

fn location(out: &mut Line, location: &Value) {
    match location["kind"].as_str() {
        Some("register") => slice(out, &location["slice"]),
        Some("memory") => memory(out, &location["address"], &location["bits"]),
        _ => generic(out, location, true),
    }
}

/// An IR value; `nested` operations are written `op(a, b)`.
fn value(out: &mut Line, value: &Value, nested: bool) {
    let operation = |out: &mut Line, name: &str, operands: &[&Value]| {
        out.keyword(name);
        out.plain(if nested { "(" } else { " " });
        for (index, operand) in operands.iter().enumerate() {
            if index > 0 {
                out.plain(", ");
            }
            self::value(out, operand, true);
        }
        if nested {
            out.plain(")");
        }
    };
    match value["kind"].as_str() {
        Some("read") => location(out, &value["location"]),
        Some("constant") => {
            out.push(
                &literal(value["value"].as_u64().unwrap_or(0)),
                Tone::Literal,
            );
        }
        Some("address") => effective_address(out, &value["address"]),
        Some("binary") => {
            let name = op_name(value["op"].as_str().unwrap_or("?"));
            operation(out, &name, &[&value["left"], &value["right"]]);
        }
        Some("extend") => {
            let signed = value["signed"].as_bool().unwrap_or(false);
            let name = format!(
                "{}{}",
                if signed { "sext" } else { "zext" },
                value["bits"].as_u64().unwrap_or(0)
            );
            operation(out, &name, &[&value["value"]]);
        }
        Some("select") => {
            out.keyword("select");
            out.plain(if nested { "(" } else { " " });
            condition(out, &value["condition"]);
            out.plain(", ");
            self::value(out, &value["when_true"], true);
            out.plain(", ");
            self::value(out, &value["when_false"], true);
            if nested {
                out.plain(")");
            }
        }
        _ => generic(out, value, nested),
    }
}

fn condition(out: &mut Line, condition: &Value) {
    match condition["kind"].as_str() {
        Some("nzcv" | "aarch64" | "arm32") => {
            out.keyword(&condition_code(condition["code"].as_u64().unwrap_or(99)));
        }
        Some("x86") => {
            out.keyword(condition["code"].as_str().unwrap_or("?"));
        }
        Some("zero") => {
            value(out, &condition["value"], true);
            let negate = condition["negate"].as_bool().unwrap_or(false);
            out.plain(if negate { " != " } else { " == " });
            out.push("0", Tone::Literal);
        }
        Some("bit") => {
            let set = condition["set"].as_bool().unwrap_or(true);
            out.keyword("bit").plain("(");
            value(out, &condition["value"], true);
            out.plain(", ")
                .push(
                    &condition["bit"].as_u64().unwrap_or(0).to_string(),
                    Tone::Literal,
                )
                .plain(if set { ") == 1" } else { ") == 0" });
        }
        Some("compare") => {
            let operands = condition["operands"].as_array();
            let operand = |index: usize| {
                operands
                    .and_then(|operands| operands.get(index))
                    .unwrap_or(&Value::Null)
            };
            value(out, operand(0), true);
            out.plain(&format!(" {} ", predicate(&condition["predicate"])));
            value(out, operand(1), true);
        }
        Some(_) => generic(out, condition, true),
        None => match condition.as_str() {
            Some(code) => {
                out.keyword(code);
            }
            None => {
                out.plain("?");
            }
        },
    }
}

fn predicate(predicate: &Value) -> &'static str {
    match predicate.as_str() {
        Some("eq") => "==",
        Some("ne") => "!=",
        Some("lt") => "<",
        Some("ge") => ">=",
        Some("le") => "<=",
        Some("gt") => ">",
        Some("ltu") => "<u",
        Some("geu") => ">=u",
        _ => "?",
    }
}

/// A control target: a direct address, an IR value, or a bare number.
fn target(out: &mut Line, target: &Value) {
    match target["kind"].as_str() {
        Some("direct") => {
            out.address(target["address"].as_u64().unwrap_or(0));
        }
        Some("indirect") => value(out, &target["value"], true),
        Some(_) => value(out, target, true),
        None => match target.as_u64() {
            Some(address) => {
                out.address(address);
            }
            None => {
                out.plain("?");
            }
        },
    }
}

/// Anything the listing has no special form for: `kind field, …` with
/// nested values as expressions and addresses in hex.
fn generic(out: &mut Line, node: &Value, nested: bool) {
    match node {
        Value::Object(map) => {
            let kind = map.get("kind").and_then(Value::as_str).unwrap_or("");
            if !kind.is_empty() {
                out.keyword(kind);
            }
            let fields: Vec<_> = map
                .iter()
                .filter(|(key, value)| *key != "kind" && !value.is_null())
                .collect();
            if fields.is_empty() {
                return;
            }
            out.plain(if nested {
                "("
            } else if kind.is_empty() {
                ""
            } else {
                " "
            });
            for (index, (key, field)) in fields.into_iter().enumerate() {
                if index > 0 {
                    out.plain(", ");
                }
                field_value(out, key, field);
            }
            if nested {
                out.plain(")");
            }
        }
        other => field_value(out, "", other),
    }
}

fn field_value(out: &mut Line, key: &str, field: &Value) {
    match field {
        Value::Object(map) if map.contains_key("kind") => {
            if !key.is_empty() {
                out.push(&format!("{key}="), Tone::Muted);
            }
            match key {
                "location" | "destination"
                    if map.contains_key("slice") || map.contains_key("address") =>
                {
                    location(out, field)
                }
                "condition" => condition(out, field),
                "target" => target(out, field),
                _ => value(out, field, true),
            }
        }
        Value::Object(map) if map.contains_key("root") => {
            if !key.is_empty() {
                out.push(&format!("{key}="), Tone::Muted);
            }
            slice(out, field);
        }
        Value::Object(map) if map.contains_key("displacement") => {
            if !key.is_empty() {
                out.push(&format!("{key}="), Tone::Muted);
            }
            out.plain("[");
            effective_address(out, field);
            out.plain("]");
        }
        Value::Array(items) => {
            if !key.is_empty() {
                out.push(&format!("{key}="), Tone::Muted);
            }
            out.plain("[");
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.plain(", ");
                }
                field_value(out, if is_address_key(key) { key } else { "" }, item);
            }
            out.plain("]");
        }
        Value::Number(number) => {
            if !key.is_empty() && !is_address_key(key) {
                out.push(&format!("{key}="), Tone::Muted);
            }
            match (number.as_u64(), is_address_key(key)) {
                (Some(address), true) if address >= 10 => {
                    out.address(address);
                }
                _ => {
                    out.push(&number.to_string(), Tone::Literal);
                }
            }
        }
        Value::Bool(true) => {
            out.plain(key);
        }
        Value::Bool(false) => {
            out.push(&format!("!{key}"), Tone::Muted);
        }
        Value::String(text) => {
            if !key.is_empty() && key != "op" {
                out.push(&format!("{key}="), Tone::Muted);
            }
            out.plain(text);
        }
        Value::Object(_) => generic(out, field, true),
        Value::Null => {}
    }
}

/// One IR effect as a statement.
fn effect(out: &mut Line, effect: &Value) {
    match effect["kind"].as_str() {
        Some("write") => {
            location(out, &effect["destination"]);
            out.plain(" = ");
            value(out, &effect["value"], false);
        }
        Some("store_pair") => {
            out.keyword("pair ");
            memory(out, &effect["address"], &effect["element_bits"]);
            out.plain(" = ");
            value(out, &effect["first"], true);
            out.plain(", ");
            value(out, &effect["second"], true);
        }
        Some("flags") => {
            out.plain("flags = ")
                .keyword(&op_name(effect["op"].as_str().unwrap_or("?")))
                .plain(" ");
            value(out, &effect["left"], true);
            out.plain(", ");
            value(out, &effect["right"], true);
        }
        Some("aarch64_conditional_compare") => {
            out.plain("flags = ").keyword("if ");
            out.keyword(&condition_code(effect["code"].as_u64().unwrap_or(99)));
            out.plain(" ")
                .keyword(&op_name(effect["op"].as_str().unwrap_or("?")))
                .plain(" ");
            value(out, &effect["left"], true);
            out.plain(", ");
            value(out, &effect["right"], true);
            out.plain(" ").keyword("else ");
            out.push(
                &literal(effect["fallback"].as_u64().unwrap_or(0)),
                Tone::Literal,
            );
        }
        Some("branch") => {
            if let Some(code) = effect["condition"].as_str() {
                out.keyword("if ").keyword(code).plain(" ");
            }
            out.keyword("goto ");
            target(out, &effect["target"]);
        }
        Some("aarch64_branch" | "arm32_branch") => {
            out.keyword("if ");
            condition(out, &effect["condition"]);
            out.plain(" ").keyword("goto ");
            target(out, &effect["target"]);
        }
        Some("mips_branch" | "riscv_branch") => {
            out.keyword("if ");
            value(out, &effect["left"], true);
            out.plain(&format!(" {} ", predicate(&effect["predicate"])));
            value(out, &effect["right"], true);
            out.plain(" ").keyword("goto ");
            target(out, &effect["target"]);
        }
        Some("call") => {
            out.keyword("call ");
            target(out, &effect["target"]);
        }
        Some("abi_call") => {
            out.keyword("call ");
            target(out, &effect["target"]);
            if let Some(convention) = effect["convention"].as_str() {
                out.comment(convention);
            }
        }
        Some("return") => {
            out.keyword("return");
            let pop = effect["stack_pop_bytes"].as_u64().unwrap_or(0);
            if pop > 0 {
                out.comment(&format!("pops {}", literal(pop)));
            }
        }
        Some("register_return" | "arm32_return" | "mips_return") => {
            out.keyword("return ");
            value(out, &effect["target"], true);
        }
        Some("nop") => {
            out.keyword("nop");
        }
        Some("opaque" | "bounded_opaque") => {
            out.push("opaque", Tone::Warn);
            if let Some(reason) = effect["reason"].as_str() {
                out.comment(reason);
            }
        }
        Some("aarch64_pointer_auth") => {
            if effect["destination"].is_object() {
                slice(out, &effect["destination"]);
                out.plain(" = ");
            }
            let op = match effect["op"].as_str() {
                Some("sign") => "pac",
                Some("authenticate") => "aut",
                Some("strip") => "xpac",
                _ => "pauth",
            };
            out.keyword(op);
            if let Some(key) = effect["key"].as_str() {
                out.keyword(key);
            }
            out.plain(" ");
            value(out, &effect["pointer"], true);
            if effect["modifier"].is_object() {
                out.plain(", ");
                value(out, &effect["modifier"], true);
            }
        }
        Some("aarch64_trap") => {
            out.keyword("trap ")
                .plain(effect["trap"].as_str().unwrap_or("?"));
            out.plain(", ").push(
                &literal(effect["immediate"].as_u64().unwrap_or(0)),
                Tone::Literal,
            );
        }
        Some("aarch64_divide") => {
            slice(out, &effect["destination"]);
            let signed = effect["signed"].as_bool().unwrap_or(false);
            out.plain(" = ")
                .keyword(if signed { "sdiv " } else { "udiv " });
            value(out, &effect["dividend"], true);
            out.plain(", ");
            value(out, &effect["divisor"], true);
        }
        _ => generic(out, effect, false),
    }
}

fn ir_listing(document: &Value, blocks: &[Value]) -> Listing {
    let mut rows = Vec::new();
    let mut instructions = 0usize;
    for block in blocks {
        let start = block["start"].as_u64();
        let mut label = Line::default();
        match start {
            Some(start) => label.push(&format!("{}:", text::addr(start)), Tone::Label),
            None => label.push("block:", Tone::Label),
        };
        if let Some(successors) = block["successors"]
            .as_array()
            .filter(|list| !list.is_empty())
        {
            let list: Vec<String> = successors
                .iter()
                .filter_map(Value::as_u64)
                .map(text::addr)
                .collect();
            label.comment(&format!("→ {}", list.join(", ")));
        }
        rows.push(Row::new(RowKind::Block, start, label));
        for instruction in block["instructions"].as_array().into_iter().flatten() {
            instructions += 1;
            let address = instruction["address"].as_u64();
            let status = instruction["status"].as_str().unwrap_or("");
            let mut hint = String::new();
            if let Some(address) = address {
                let _ = write!(hint, "{}", text::addr(address));
            }
            if let Some(size) = instruction["size"].as_u64() {
                let _ = write!(hint, " · {}", text::counted(size as usize, "byte", "bytes"));
            }
            if let Some(bytes) = instruction["bytes"].as_str() {
                let _ = write!(hint, " · {bytes}");
            }
            if !status.is_empty() {
                let _ = write!(hint, " · {status} lift");
            }
            let effects = instruction["effects"]
                .as_array()
                .map(Vec::as_slice)
                .unwrap_or_default();
            let mut lines: Vec<Line> = effects
                .iter()
                .map(|item| {
                    let mut line = Line::default();
                    effect(&mut line, item);
                    line
                })
                .collect();
            if lines.is_empty() {
                let mut line = Line::default();
                line.push("no effects", Tone::Muted);
                lines.push(line);
            }
            if status != "exact"
                && !status.is_empty()
                && let Some(last) = lines.last_mut()
            {
                last.push(&format!("  ; {status} lift"), Tone::Warn);
            }
            for (index, line) in lines.into_iter().enumerate() {
                let mut row = Row::new(RowKind::Code, address, line);
                row.continued = index > 0;
                row.hint = Some(hint.clone());
                rows.push(row);
            }
        }
    }
    let mut meta = format!(
        "{} in {}",
        text::counted(instructions, "instruction", "instructions"),
        text::counted(blocks.len(), "block", "blocks"),
    );
    let partial = document["partial_count"].as_u64().unwrap_or(0);
    let opaque = document["opaque_count"].as_u64().unwrap_or(0);
    if partial > 0 {
        let _ = write!(meta, " · {partial} partial");
    }
    if opaque > 0 {
        let _ = write!(meta, " · {opaque} opaque");
    }
    Listing {
        rows,
        meta,
        note: None,
        addr_width: 0,
    }
    .finish()
}

// ---- SSA (schema 8: definitions and bindings) ------------------------------

fn variable_name(variable: &Value) -> String {
    match variable["kind"].as_str() {
        Some("register") => variable["root"].as_str().unwrap_or("?").to_owned(),
        Some("segment_base") => format!("{}_base", variable["segment"].as_str().unwrap_or("?")),
        Some("memory") => "mem".to_owned(),
        Some("direction_flag") => "df".to_owned(),
        Some(other) => other.to_owned(),
        None => "?".to_owned(),
    }
}

/// `x0#1`: the variable and its version, counted per variable in
/// definition order.
fn definition_names(definitions: &[Value]) -> std::collections::HashMap<u64, String> {
    let mut versions: std::collections::HashMap<String, u64> = std::collections::HashMap::new();
    let mut ordered: Vec<&Value> = definitions.iter().collect();
    ordered.sort_by_key(|definition| definition["id"].as_u64().unwrap_or(u64::MAX));
    ordered
        .into_iter()
        .filter_map(|definition| {
            let id = definition["id"].as_u64()?;
            let name = variable_name(&definition["variable"]);
            let version = versions.entry(name.clone()).or_default();
            let label = format!("{name}#{version}");
            *version += 1;
            Some((id, label))
        })
        .collect()
}

fn ssa_listing(document: &Value, blocks: &[Value]) -> Listing {
    let definitions = document["definitions"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let names = definition_names(definitions);
    let name = |id: &Value| -> String {
        id.as_u64()
            .and_then(|id| names.get(&id).cloned())
            .unwrap_or_else(|| format!("#{}", id))
    };
    let list = |ids: &Value| -> String {
        ids.as_array()
            .into_iter()
            .flatten()
            .map(&name)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let origin = |id: &Value| -> Option<&Value> {
        let id = id.as_u64()?;
        definitions
            .iter()
            .find(|definition| definition["id"].as_u64() == Some(id))
            .map(|definition| &definition["origin"])
    };
    let mut rows = Vec::new();
    let mut statements = 0usize;
    let mut phis = 0usize;
    for block in blocks {
        let start = block["start"].as_u64();
        let mut label = Line::default();
        label.push(
            &format!("{}:", start.map_or_else(|| "block".to_owned(), text::addr)),
            Tone::Label,
        );
        rows.push(Row::new(RowKind::Block, start, label));
        for phi in block["phis"].as_array().into_iter().flatten() {
            phis += 1;
            let mut line = Line::default();
            line.plain(&name(phi)).plain(" = ").keyword("φ").plain("(");
            let inputs = origin(phi).and_then(|origin| origin["inputs"].as_array());
            for (index, input) in inputs.into_iter().flatten().enumerate() {
                if index > 0 {
                    line.plain(", ");
                }
                line.plain(&name(&input["definition"]));
                if let Some(predecessor) = input["predecessor"].as_u64() {
                    line.push(" from ", Tone::Muted).address(predecessor);
                }
            }
            line.plain(")");
            rows.push(Row::new(RowKind::Code, start, line));
        }
        for instruction in block["instructions"].as_array().into_iter().flatten() {
            let address = instruction["address"].as_u64();
            let mut lines = Vec::new();
            for binding in instruction["effects"].as_array().into_iter().flatten() {
                statements += 1;
                let mut line = Line::default();
                let writes = list(&binding["writes"]);
                let reads = list(&binding["reads"]);
                if writes.is_empty() {
                    line.keyword("use").plain(&format!("({reads})"));
                } else {
                    line.plain(&writes)
                        .plain(" = ")
                        .keyword("ƒ")
                        .plain(&format!("({reads})"));
                }
                line.comment(&format!(
                    "effect {}",
                    binding["effect_index"].as_u64().unwrap_or(0)
                ));
                lines.push(line);
            }
            let clobbers = list(&instruction["clobbers"]);
            if !clobbers.is_empty() {
                let mut line = Line::default();
                line.keyword("clobber ").plain(&clobbers);
                lines.push(line);
            }
            if lines.is_empty() {
                let mut line = Line::default();
                line.push("no effects", Tone::Muted);
                lines.push(line);
            }
            for (index, line) in lines.into_iter().enumerate() {
                let mut row = Row::new(RowKind::Code, address, line);
                row.continued = index > 0;
                rows.push(row);
            }
        }
    }
    let meta = format!(
        "{} · {} · {}",
        text::counted(statements, "statement", "statements"),
        text::counted(phis, "phi", "phis"),
        text::counted(blocks.len(), "block", "blocks"),
    );
    Listing {
        rows,
        meta,
        note: Some(
            "Statements name the IR effect they bind; open IR for the operations.".to_owned(),
        ),
        addr_width: 0,
    }
    .finish()
}

// ---- SSA provenance (schema 9) ---------------------------------------------

/// What became of an instruction: the engine's stored fate codes.
fn fate(code: u64) -> (&'static str, Tone) {
    match code {
        0 => ("lowered", Tone::Plain),
        1 => ("no effect", Tone::Muted),
        2 => ("opaque", Tone::Warn),
        3 => ("unreachable", Tone::Muted),
        4 => ("dead", Tone::Muted),
        5 => ("forwarded", Tone::Muted),
        6 => ("never executed", Tone::Muted),
        7 => ("unobserved", Tone::Muted),
        8 => ("structured", Tone::Muted),
        9 => ("output limit", Tone::Warn),
        _ => ("unknown fate", Tone::Warn),
    }
}

fn section(rows: &mut Vec<Row>, title: &str) {
    let mut line = Line::default();
    line.push(title, Tone::Muted);
    rows.push(Row::new(RowKind::Section, None, line));
}

fn call_line(line: &mut Line, call: &Value) {
    let tail = call["tail"].as_bool().unwrap_or(false);
    line.keyword(if tail { "tail call " } else { "call " });
    if let Some(name) = call["name"].as_str() {
        line.push(name, Tone::Label).plain(" ");
    }
    if let Some(target) = call["target"].as_u64() {
        line.address(target);
    } else if let Some(kind) = call["kind"].as_str() {
        line.push(&words(kind), Tone::Muted);
    }
    let mut detail = Vec::new();
    if let Some(convention) = call["convention"].as_str() {
        detail.push(convention.to_owned());
    }
    if let Some(arguments) = call["arguments"].as_u64() {
        let arity = call["arity"].as_str().map(words).unwrap_or_default();
        let counted = text::counted(arguments as usize, "argument", "arguments");
        detail.push(if arity.is_empty() {
            counted
        } else {
            format!("{counted} ({arity})")
        });
    }
    if let Some(library) = call["library"].as_str() {
        detail.push(library.to_owned());
    }
    if !detail.is_empty() {
        line.push(&format!("  ; {}", detail.join(" · ")), Tone::Inferred);
    }
}

fn provenance_listing(document: &Value, instructions: &[Value]) -> Listing {
    let mut rows = Vec::new();
    let summary = &document["summary"];
    if summary.is_object() {
        section(&mut rows, "Summary");
        let mut line = Line::default();
        if let Some(convention) = summary["convention"].as_str() {
            line.keyword(convention).plain(" ");
        }
        let params: Vec<&str> = summary["params"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|param| param["name"].as_str().unwrap_or("?"))
            .collect();
        line.plain(&format!("({})", params.join(", ")));
        if let Some(returns) = summary["returns"].as_str() {
            line.push(&format!("  returns {}", words(returns)), Tone::Inferred);
        }
        rows.push(Row::new(RowKind::Code, summary["entry"].as_u64(), line));
        if let Some(preserved) = summary["preserved"]
            .as_array()
            .filter(|list| !list.is_empty())
        {
            let names: Vec<&str> = preserved.iter().filter_map(Value::as_str).collect();
            let mut line = Line::default();
            line.push("preserves ", Tone::Muted)
                .plain(&names.join(", "));
            rows.push(Row::new(RowKind::Code, None, line));
        }
    }

    let calls = document["calls"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    section(&mut rows, "Instructions");
    let mut lowered = 0usize;
    // Calls line up after the longest fate this document uses.
    let pad = instructions
        .iter()
        .map(|instruction| fate(instruction[2].as_u64().unwrap_or(u64::MAX)).0.len())
        .max()
        .unwrap_or(0)
        + 2;
    for instruction in instructions {
        let Some(address) = instruction[0].as_u64() else {
            continue;
        };
        let code = instruction[2].as_u64().unwrap_or(u64::MAX);
        if code == 0 {
            lowered += 1;
        }
        let (name, tone) = fate(code);
        let cited: Vec<&Value> = calls
            .iter()
            .filter(|call| call["address"].as_u64() == Some(address))
            .collect();
        let mut line = Line::default();
        if cited.is_empty() {
            line.push(name, tone);
        } else {
            line.push(&format!("{name:<pad$}"), tone);
        }
        for call in cited {
            call_line(&mut line, call);
        }
        let mut row = Row::new(RowKind::Code, Some(address), line);
        let size = instruction[1].as_u64().unwrap_or(0);
        row.hint = Some(format!(
            "{} · {} · {name}",
            text::addr(address),
            text::counted(size as usize, "byte", "bytes")
        ));
        rows.push(row);
    }

    let assumptions = document["assumptions"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if !assumptions.is_empty() {
        section(&mut rows, "Assumptions");
        for assumption in assumptions {
            let mut line = Line::default();
            if let Some(id) = assumption["id"].as_u64() {
                line.push(&format!("#{id} "), Tone::Muted);
            }
            let mut kind = Line::default();
            plain_words(&mut kind, &assumption["kind"]);
            for (text, _) in kind.spans {
                line.push(&text, Tone::Inferred);
            }
            rows.push(Row::new(
                RowKind::Code,
                assumption["address"].as_u64(),
                line,
            ));
        }
    }
    let issues = document["issues"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    if !issues.is_empty() {
        section(&mut rows, "Issues");
        for issue in issues {
            let mut line = Line::default();
            line.push(&format!("{} ", text::WARN_GLYPH), Tone::Warn);
            plain_words(&mut line, issue);
            rows.push(Row::new(RowKind::Code, issue["address"].as_u64(), line));
        }
    }
    let counts = &document["counts"];
    let count = |key: &str| counts[key].as_u64().unwrap_or(0) as usize;
    section(&mut rows, "Counts");
    let mut line = Line::default();
    line.push(
        &[
            text::counted(count("blocks"), "block", "blocks"),
            text::counted(count("values"), "value", "values"),
            text::counted(count("phis"), "phi", "phis"),
            text::counted(count("variables"), "variable", "variables"),
            text::counted(count("tokens"), "token", "tokens"),
        ]
        .join(" · "),
        Tone::Muted,
    );
    rows.push(Row::new(RowKind::Code, None, line));

    let meta = format!(
        "{} · {} lowered · {}",
        text::counted(instructions.len(), "instruction", "instructions"),
        lowered,
        text::counted(calls.len(), "call", "calls"),
    );
    Listing {
        rows,
        meta,
        note: Some(format!(
            "SSA values are not stored with this pin ({} rebuilt on demand); listed: what became of each instruction, its calls and the summary.",
            text::counted(count("values"), "value", "values"),
        )),
        addr_width: 0,
    }
    .finish()
}

/// A small JSON value as words: `{"call_abi": {"convention": "aapcs64"}}`
/// -> `call abi aapcs64`, `{"kind": "inferred_call_abi"}` -> `inferred call abi`.
fn plain_words(out: &mut Line, value: &Value) {
    match value {
        Value::String(text) => {
            out.plain(&words(text));
        }
        Value::Object(map) => {
            let mut first = true;
            for (key, field) in map {
                if !first {
                    out.plain(" ");
                }
                first = false;
                match (key.as_str(), field) {
                    ("kind", Value::String(text)) => {
                        out.plain(&words(text));
                    }
                    (_, Value::Object(_) | Value::String(_)) => {
                        if key != "kind" && key != "convention" {
                            out.plain(&format!("{} ", words(key)));
                        }
                        plain_words(out, field);
                    }
                    (_, Value::Number(number)) => match number.as_u64() {
                        Some(address) if is_address_key(key) => {
                            out.plain(&format!("{} ", words(key))).address(address);
                        }
                        _ => {
                            out.plain(&format!("{} {number}", words(key)));
                        }
                    },
                    _ => {
                        out.plain(&words(key));
                    }
                }
            }
        }
        Value::Number(number) => {
            out.plain(&number.to_string());
        }
        _ => {}
    }
}

// ---- Painting --------------------------------------------------------------

fn tone_format(tone: Tone, font: &FontId, bold: &FontId) -> TextFormat {
    let (font, color) = match tone {
        Tone::Plain => (font, palette().code_text),
        Tone::Label => (bold, palette().text_strong),
        Tone::Keyword => (bold, palette().keyword),
        Tone::Literal => (font, palette().literal),
        Tone::Address => (font, palette().observed),
        Tone::Muted => (font, palette().text_muted),
        Tone::Comment => (font, palette().comment),
        Tone::Inferred => (font, palette().inferred),
        Tone::Warn => (font, palette().warn),
    };
    TextFormat::simple(font.clone(), color)
}

fn row_job(listing: &Listing, row: &Row, font: &FontId, bold: &FontId) -> LayoutJob {
    let mut job = LayoutJob::default();
    let gutter = listing.gutter(row);
    let gutter_color = if row.continued {
        palette().text_muted
    } else {
        palette().observed
    };
    job.append(&gutter, 0.0, TextFormat::simple(font.clone(), gutter_color));
    job.append(
        GUTTER_GAP,
        0.0,
        TextFormat::simple(font.clone(), palette().code_text),
    );
    job.append(
        indent(row.kind),
        0.0,
        TextFormat::simple(font.clone(), palette().code_text),
    );
    for (text, tone) in &row.spans {
        job.append(text, 0.0, tone_format(*tone, font, bold));
    }
    job
}

const GUTTER_GAP: &str = "  ";

/// Statements sit under their block label.
fn indent(kind: RowKind) -> &'static str {
    if kind == RowKind::Code { "    " } else { "" }
}

/// Scroll to the selected instruction when the selection changed since the
/// last frame (not when this pane's own click made it).
fn scroll_target(ui: &Ui, kind: SemanticKind, selected: Option<u64>) -> Option<u64> {
    let id = Id::unique(("zword.semantic.scrolled", kind.label()));
    let last = ui.data(|data| data.get_temp::<Option<u64>>(id)).flatten();
    if last == selected {
        return None;
    }
    ui.data_mut(|data| data.insert_temp(id, selected));
    selected
}

fn remember_selection(ui: &Ui, kind: SemanticKind, selected: Option<u64>) {
    let id = Id::unique(("zword.semantic.scrolled", kind.label()));
    ui.data_mut(|data| data.insert_temp(id, selected));
}

fn listing_rows(
    ui: &mut Ui,
    kind: SemanticKind,
    listing: &Listing,
    selected: Option<u64>,
) -> Option<u64> {
    let font = text::code_font(ui.style());
    let bold = text::code_bold_font(ui.style());
    let row_height = widgets::code_row_height(ui);
    let gutter_width = ui.fonts_mut(|fonts| {
        fonts
            .layout_no_wrap(
                format!("{}{GUTTER_GAP}", "0".repeat(listing.addr_width)),
                font.clone(),
                Color32::PLACEHOLDER,
            )
            .size()
            .x
    }) - tokens::S2;
    let mut scroll = egui::ScrollArea::both()
        .id_salt(("semantic", kind.label()))
        .auto_shrink([false, false]);
    if let Some(address) = scroll_target(ui, kind, selected)
        && let Some(index) = listing
            .rows
            .iter()
            .position(|row| row.kind == RowKind::Code && row.address == Some(address))
    {
        let offset = (index as f32 * row_height - ui.available_height() / 3.0).max(0.0);
        scroll = scroll.vertical_scroll_offset(offset);
    }
    let mut clicked = None;
    widgets::code_frame().show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        scroll.show_rows(ui, row_height, listing.rows.len(), |ui, range| {
            let width = ui.available_width();
            let clip = ui.clip_rect();
            let band = egui::Rect::from_x_y_ranges(
                ui.max_rect().left()..=ui.max_rect().left() + gutter_width + tokens::S2,
                clip.y_range(),
            );
            ui.painter().rect_filled(band, 0.0, palette().bg_faint);
            for index in range {
                let row = &listing.rows[index];
                let galley = ui.painter().layout_job(row_job(listing, row, &font, &bold));
                let size = vec2(width.max(galley.size().x + tokens::S4), row_height);
                let sense = if row.address.is_some() && row.kind != RowKind::Section {
                    Sense::click()
                } else {
                    Sense::hover()
                };
                let (rect, response) = ui.allocate_exact_size(size, sense);
                let painter = ui.painter();
                let state = RowState {
                    selected: row.kind != RowKind::Section
                        && row.address.is_some()
                        && row.address == selected,
                    hovered: response.hovered() && sense == Sense::click(),
                    ..RowState::default()
                };
                widgets::code_row(painter, rect, state);
                if index > 0 && row.kind != RowKind::Code {
                    painter.hline(
                        rect.x_range(),
                        rect.top() + 0.5,
                        Stroke::new(tokens::HAIRLINE, palette().line),
                    );
                }
                painter.galley(
                    rect.min + vec2(tokens::S1, ((row_height - galley.size().y) / 2.0).max(0.0)),
                    galley,
                    palette().code_text,
                );
                let response = match &row.hint {
                    Some(hint) => response.on_hover_text(hint),
                    None => response,
                };
                if response.clicked() {
                    clicked = row.address;
                }
            }
        });
    });
    if clicked.is_some() {
        remember_selection(ui, kind, clicked);
    }
    clicked
}

fn json_rows(ui: &mut Ui, kind: SemanticKind, lines: &[String]) {
    let font = text::code_font(ui.style());
    let row_height = widgets::code_row_height(ui);
    widgets::code_frame().show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        egui::ScrollArea::both()
            .id_salt(("semantic-json", kind.label()))
            .auto_shrink([false, false])
            .show_rows(ui, row_height, lines.len(), |ui, range| {
                let width = ui.available_width();
                for line in &lines[range] {
                    let galley = ui.painter().layout_no_wrap(
                        line.clone(),
                        font.clone(),
                        palette().code_text,
                    );
                    let size = vec2(width.max(galley.size().x + tokens::S4), row_height);
                    let (rect, _) = ui.allocate_exact_size(size, Sense::hover());
                    ui.painter().galley(
                        rect.min
                            + vec2(tokens::S1, ((row_height - galley.size().y) / 2.0).max(0.0)),
                        galley,
                        palette().code_text,
                    );
                }
            });
    });
}

#[cfg(test)]
mod tests;
