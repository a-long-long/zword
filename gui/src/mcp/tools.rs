// theme-lint: 0
//! Typed requests and replies for the zword-mcp tools the GUI uses.
//!
//! Requests build the documented argument objects. Replies are parsed from
//! the tool's JSON tolerantly: unknown keys are ignored and optional keys
//! default, so a newer server that adds fields keeps working. Anything the
//! GUI needs but cannot find is reported, never invented.

use super::states::{IndexState, LimitHit, Refinement, StateNote, UnappliedRelocations, Unknowns};
use super::text;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

/// Default `budget_ms` for calls that may build an index: long enough to
/// answer a cold binary in one call, short enough to report progress.
pub const PREPARE_BUDGET_MS: u64 = 15_000;

/// The answer state every zword result carries in `status`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Status {
    Complete,
    Partial,
    NotFound,
    Unsupported,
    Failed,
    Preparing,
    Busy,
    #[default]
    Missing,
    Other(String),
}

impl Status {
    pub fn parse(value: &Value) -> Status {
        match value.as_str() {
            Some("complete") => Status::Complete,
            Some("partial") => Status::Partial,
            Some("not_found") => Status::NotFound,
            Some("unsupported") => Status::Unsupported,
            Some("failed") => Status::Failed,
            Some("preparing") => Status::Preparing,
            Some("busy") => Status::Busy,
            Some(other) => Status::Other(text::label(other)),
            None => Status::Missing,
        }
    }

    pub fn label(&self) -> &str {
        match self {
            Status::Complete => "complete",
            Status::Partial => "partial",
            Status::NotFound => "not found",
            Status::Unsupported => "unsupported",
            Status::Failed => "failed",
            Status::Preparing => "preparing",
            Status::Busy => "busy",
            Status::Missing => "unknown",
            Status::Other(s) => s,
        }
    }

    /// The result is usable as an answer (possibly incomplete).
    pub fn has_answer(&self) -> bool {
        matches!(self, Status::Complete | Status::Partial | Status::Missing)
    }

    /// Losing rows makes a complete answer partial locally. Preserve the
    /// server's unknown, unsupported and error states.
    pub(super) fn with_skipped(self, skipped: usize) -> Self {
        if skipped > 0 && self == Self::Complete {
            Self::Partial
        } else {
            self
        }
    }
}

/// Keep usable rows and account for every entry omitted by a tolerant reader.
pub(super) fn parse_rows<T>(
    rows: &[Value],
    parse: impl FnMut(&Value) -> Option<T>,
) -> (Vec<T>, usize) {
    let parsed: Vec<_> = rows.iter().filter_map(parse).collect();
    let skipped = rows.len() - parsed.len();
    (parsed, skipped)
}

pub(crate) fn malformed_rows(count: usize, kind: &str) -> String {
    let noun = if count == 1 { "row" } else { "rows" };
    format!("Could not read {count} malformed {kind} {noun}.")
}

/// Progress of a `preparing` answer, to retry the same call.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Preparing {
    /// Fraction 0..=1 when the server reports one.
    pub progress: Option<f32>,
    pub stage: Option<String>,
}

impl Preparing {
    fn parse(reply: &Value) -> Preparing {
        let p = &reply["preparing"];
        let progress = ["progress", "fraction", "progress_fraction"]
            .iter()
            .find_map(|k| p[*k].as_f64().or_else(|| reply[*k].as_f64()))
            .map(|f| f as f32);
        let stage = ["stage", "index", "building", "phase"]
            .iter()
            .find_map(|k| p[*k].as_str())
            .map(text::label);
        Preparing { progress, stage }
    }
}

/// Why an answer is partial: one entry per incomplete source, as the server
/// spelled it, flattened to readable text.
pub fn partial_reasons(reply: &Value) -> Vec<String> {
    let mut out = Vec::new();
    match &reply["partial_reasons"] {
        Value::Object(map) => {
            for (source, reason) in map {
                out.push(format!("{source}: {}", describe_reason(reason)));
            }
        }
        Value::Array(items) => out.extend(items.iter().map(describe_reason)),
        Value::Null => {}
        other => out.push(describe_reason(other)),
    }
    if out.is_empty() {
        for key in ["index", "function_index", "reference_index"] {
            let completeness = &reply[key]["completeness"];
            if completeness.is_object() && completeness["state"] != "complete" {
                out.push(format!("{key}: {}", describe_reason(completeness)));
            }
        }
    }
    if out.is_empty()
        && let Some(sources) = reply["partial"].as_array()
    {
        out.extend(
            sources
                .iter()
                .map(|s| format!("{}: incomplete", s.as_str().unwrap_or("?"))),
        );
    }
    out.iter().map(|reason| text::label(reason)).collect()
}

/// A compact human description of one completeness record.
fn describe_reason(reason: &Value) -> String {
    match reason {
        Value::String(s) => s.clone(),
        Value::Object(map) => {
            let mut parts = Vec::new();
            if let Some(state) = map.get("state").and_then(Value::as_str) {
                parts.push(state.to_string());
            }
            if let Some(bounded) = map.get("bounded_by") {
                parts.push(format!("bounded by {}", compact_list(bounded)));
            }
            if let Some(reasons) = map.get("reasons").and_then(Value::as_array) {
                let names: Vec<String> = reasons
                    .iter()
                    .map(|r| match r {
                        Value::Object(o) => {
                            let kind = o
                                .get("kind")
                                .or_else(|| o.get("reason"))
                                .and_then(Value::as_str)
                                .unwrap_or("reason");
                            let detail = o.get("warning").and_then(Value::as_str);
                            match (o.get("bytes").and_then(Value::as_u64), detail) {
                                (Some(bytes), _) => format!("{kind} ({bytes} bytes)"),
                                (None, Some(text)) if kind == "warning" => text.to_string(),
                                (None, Some(text)) => format!("{kind}: {text}"),
                                (None, None) => kind.to_string(),
                            }
                        }
                        other => compact_list(other),
                    })
                    .collect();
                if !names.is_empty() {
                    parts.push(names.join(", "));
                }
            }
            if parts.is_empty() {
                reason.to_string()
            } else {
                parts.join("; ")
            }
        }
        other => compact_list(other),
    }
}

fn compact_list(v: &Value) -> String {
    match v {
        Value::Array(items) => items
            .iter()
            .map(|i| {
                i.as_str()
                    .map(str::to_string)
                    .unwrap_or_else(|| i.to_string())
            })
            .collect::<Vec<_>>()
            .join(", "),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Parse a hexadecimal `0x...` address.
pub fn parse_address(value: &Value) -> Option<u64> {
    match value {
        Value::String(s) => {
            let s = s.trim();
            let digits = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"))?;
            u64::from_str_radix(digits, 16).ok()
        }
        Value::Number(n) => n.as_u64(),
        _ => None,
    }
}

pub fn hex(address: u64) -> String {
    format!("0x{address:x}")
}

fn string_list(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|s| s.as_str().map(text::label))
                .collect()
        })
        .unwrap_or_default()
}

/// An error a tool reports inside an otherwise normal answer (an `error`
/// key), which must not be mistaken for an empty page.
#[derive(Debug, Clone, PartialEq)]
pub enum ReplyError {
    /// The page did not fit `max_reply_bytes`: repeat the call at the same
    /// offset with at least `required` bytes (at most `maximum`).
    BudgetTooSmall {
        offset: Option<u64>,
        required: Option<u64>,
        maximum: u64,
    },
    Other(String),
}

pub fn reply_error(reply: &Value) -> Option<ReplyError> {
    if reply["status"] == "reply_budget_too_small" || reply["error"] == "reply_budget_too_small" {
        return Some(ReplyError::BudgetTooSmall {
            offset: reply["retry_offset"].as_u64(),
            required: reply["required_bytes"].as_u64(),
            maximum: reply["maximum_reply_bytes"]
                .as_u64()
                .unwrap_or(Decompile::REPLY_BYTES as u64),
        });
    }
    let error = reply.get("error")?;
    if error.is_null() {
        return None;
    }
    let code = error
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| error.to_string());
    Some(ReplyError::Other(text::label(
        &match reply["message"].as_str() {
            Some(message) => format!("{code}: {message}"),
            None => code,
        },
    )))
}

/// The trust note of `store_provenance` when the records are not
/// authenticated (read from a store this installation did not write).
pub fn store_note(reply: &Value) -> Option<String> {
    let provenance = &reply["store_provenance"];
    if provenance["authenticated"].as_bool() != Some(false) {
        return None;
    }
    provenance["records"]
        .as_str()
        .or_else(|| provenance["note"].as_str())
        .map(text::label)
}

/// How a binary is named in a request.
#[derive(Debug, Clone, PartialEq)]
pub enum BinaryRef {
    /// A path relative to (or inside) the server's import root.
    Path(String),
    BinaryId(String),
}

impl BinaryRef {
    pub(crate) fn insert(&self, args: &mut Value) {
        match self {
            BinaryRef::Path(p) => args["path"] = json!(p),
            BinaryRef::BinaryId(id) => args["binary_id"] = json!(id),
        }
    }
}

// ---------------------------------------------------------------- list_functions

/// `list_functions` arguments.
#[derive(Debug, Clone)]
pub struct ListFunctions {
    pub binary: BinaryRef,
    pub offset: usize,
    pub limit: usize,
    pub budget_ms: u64,
}

impl ListFunctions {
    /// Largest page the tool accepts.
    pub const MAX_LIMIT: usize = 256;
    /// Bound retained rows and filter keys per tab, including a refresh
    /// after defining a function. Preserve the engine's actual total.
    pub const MAX_ROWS: usize = 1024 * Self::MAX_LIMIT;

    pub(crate) fn limit_message() -> String {
        format!(
            "The desktop list shows the first {} functions in address order.",
            Self::MAX_ROWS
        )
    }

    /// JSON reply bound for a full page (256 rows are about 48 KB).
    pub const REPLY_BYTES: usize = 192 * 1024;

    pub fn arguments(&self) -> Value {
        let mut args = json!({
            "offset": self.offset,
            "limit": self.limit.clamp(1, Self::MAX_LIMIT),
            "max_reply_bytes": Self::REPLY_BYTES,
            "budget_ms": self.budget_ms,
        });
        self.binary.insert(&mut args);
        args
    }
}

/// One function row.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct FunctionRow {
    pub address: u64,
    pub name: Option<String>,
    /// A name supplied through the store annotations.
    pub annotated_name: Option<String>,
    pub size: Option<u64>,
    /// Where the start comes from: `symbol_table`, `runtime_table`,
    /// `inferred`, ... (observed tables versus inference).
    pub confidence: Option<String>,
    /// Tables of the file that name the start (observed).
    pub named_by: Vec<String>,
    /// Set when the name is inferred, with its source.
    pub name_inferred_from: Option<String>,
    pub import_thunk: bool,
    /// `declared` by the file, or `next_start` (inferred up to the next start).
    pub extent: Option<String>,
    /// What supports the start (`unwind_table`, `direct_call`, ...).
    pub evidence: Vec<String>,
    /// The engine's demangled name, when it has one (`demangled`).
    pub demangled: Option<String>,
    /// C++ or Rust name computed once by the worker, before any UI reads.
    pub local_demangled: Option<Box<str>>,
    /// The library an import thunk jumps into (`library`).
    pub library: Option<String>,
}

impl FunctionRow {
    pub fn parse(row: &Value) -> Option<FunctionRow> {
        let address = parse_address(&row["address"]).or_else(|| parse_address(&row["entry"]))?;
        let size = row["size"]
            .as_u64()
            .or_else(|| parse_address(&row["end"])?.checked_sub(address));
        let name = row["name"].as_str().map(text::raw);
        Some(FunctionRow {
            address,
            local_demangled: name.as_deref().and_then(crate::model::demangle_symbol),
            name,
            annotated_name: row["annotation"]["name"].as_str().map(text::raw),
            size,
            confidence: row["confidence"]
                .as_str()
                .or_else(|| row["source"].as_str())
                .map(text::label),
            named_by: string_list(&row["named_by"]),
            name_inferred_from: row["name_inferred_from"].as_str().map(text::label),
            import_thunk: row["import_thunk"].as_bool().unwrap_or(false),
            extent: row["extent"].as_str().map(text::label),
            evidence: string_list(&row["evidence"]),
            demangled: row["demangled"].as_str().map(text::line),
            library: row["library"].as_str().map(text::label),
        })
    }

    /// The name is read from a table of the file (observed), not inferred.
    pub fn name_is_observed(&self) -> bool {
        self.annotated_name.is_none()
            && self.name.is_some()
            && self.name_inferred_from.is_none()
            && !self.import_thunk
    }

    /// The function start comes from a table rather than code discovery.
    pub fn start_is_observed(&self) -> bool {
        matches!(
            self.confidence.as_deref(),
            Some("symbol_table" | "runtime_table" | "symbol" | "export" | "pe_export")
        ) || !self.named_by.is_empty()
    }

    // `display_name` lives in `crate::model` (display names, demangling).
}

/// One page of `list_functions`.
#[derive(Debug, Clone, Default)]
pub struct FunctionPage {
    pub status: Status,
    pub binary_id: Option<String>,
    pub rows: Vec<FunctionRow>,
    pub total: Option<usize>,
    pub next_offset: Option<usize>,
    pub partial_reasons: Vec<String>,
    pub preparing: Option<Preparing>,
    pub message: Option<String>,
    /// Tables the index did not read (`index.not_read`).
    pub not_read: Vec<String>,
    /// Executable bytes no discovery reached (`index.unexplored_bytes`).
    pub unexplored_bytes: Option<u64>,
    /// The index summary's own status, whole warnings and name details.
    pub index: IndexState,
}

impl FunctionPage {
    pub fn parse(reply: &Value) -> FunctionPage {
        let status = Status::parse(&reply["status"]);
        let mut page = FunctionPage {
            preparing: (status == Status::Preparing).then(|| Preparing::parse(reply)),
            status,
            binary_id: reply["binary_id"]
                .as_str()
                .or_else(|| reply["resolved_input"]["binary_id"].as_str())
                .map(str::to_string),
            rows: Vec::new(),
            total: page_number(&reply["total"]),
            next_offset: page_number(&reply["next_offset"]),
            partial_reasons: partial_reasons(reply),
            message: reply["message"].as_str().map(text::label),
            not_read: string_list(&reply["index"]["not_read"]),
            unexplored_bytes: reply["index"]["unexplored_bytes"].as_u64(),
            index: IndexState::parse(reply),
        };
        if page.status.has_answer()
            && let Err(reason) = page.read_rows(reply)
        {
            page.status = Status::Failed;
            page.message = Some(reason.into());
            page.rows.clear();
            page.next_offset = None;
        }
        page
    }

    fn read_rows(&mut self, reply: &Value) -> Result<(), &'static str> {
        if self.status == Status::Missing {
            return Err("Missing function list status.");
        }
        let rows = reply
            .get("functions")
            .unwrap_or(&reply["rows"])
            .as_array()
            .ok_or("Missing function rows.")?;
        if rows.len() > ListFunctions::MAX_LIMIT {
            return Err("Too many rows in a function page.");
        }
        for row in rows {
            let row = FunctionRow::parse(row).ok_or("Invalid function address.")?;
            if self
                .rows
                .last()
                .is_some_and(|last| last.address >= row.address)
            {
                return Err("Duplicate or out-of-order function address.");
            }
            self.rows.push(row);
        }
        let offset = page_number(&reply["offset"]).ok_or("Invalid function page offset.")?;
        let total = self.total.ok_or("Invalid function count.")?;
        let end = offset
            .checked_add(rows.len())
            .ok_or("Function page overflow.")?;
        if end > total
            || (end < total && (rows.is_empty() || self.next_offset != Some(end)))
            || (end == total && !reply["next_offset"].is_null())
        {
            return Err("Incomplete or inconsistent function page.");
        }
        Ok(())
    }

    /// Check a complete page before appending any of it. A first request
    /// may name a container, but every continuation must name its exact slice.
    pub(crate) fn checked(
        reply: &Value,
        expected_id: &str,
        offset: usize,
        total: Option<usize>,
        last_address: Option<u64>,
    ) -> Result<Self, String> {
        let mut page = Self::parse(reply);
        if !page.status.has_answer() {
            return Err(format!(
                "list_functions: {}",
                page.message.as_deref().unwrap_or(page.status.label())
            ));
        }
        let Some(id) = page
            .binary_id
            .as_deref()
            .filter(|id| super::session::valid_binary_id(id))
        else {
            return Err("list_functions: Invalid binary ID.".into());
        };
        let selection = reply
            .get("image_selection")
            .unwrap_or(&reply["resolved_input"]["image_selection"]);
        let selected = offset == 0
            && selection["container_binary_id"].as_str() == Some(expected_id)
            && selection["binary_id"].as_str() == Some(id);
        if (id != expected_id && !selected)
            || reply["resolved_input"]["binary_id"]
                .as_str()
                .is_some_and(|resolved| resolved != id)
        {
            return Err("list_functions: The page belongs to a different binary.".into());
        }
        if page_number(&reply["offset"]) != Some(offset)
            || (total.is_some() && total != page.total)
            || last_address
                .zip(page.rows.first())
                .is_some_and(|(last, first)| first.address <= last)
        {
            return Err("list_functions: The function list changed between pages.".into());
        }
        // Only apply the local bound after validating the entire page,
        // including the server's continuation.
        if page
            .total
            .is_some_and(|count| count > ListFunctions::MAX_ROWS)
            && offset + page.rows.len() >= ListFunctions::MAX_ROWS
        {
            page.rows
                .truncate(ListFunctions::MAX_ROWS.saturating_sub(offset));
            page.status = Status::Partial;
            page.partial_reasons
                .insert(0, ListFunctions::limit_message());
            page.next_offset = None;
        }
        Ok(page)
    }
}

#[test]
fn function_list_limit_preserves_total_and_marks_only_truncated_lists_partial() {
    let id = "a".repeat(64);
    let limit = ListFunctions::MAX_ROWS;
    let check = |total: usize, offset: usize, next: Option<usize>| {
        let reply = json!({
            "binary_id": id, "status": "complete", "offset": offset, "total": total,
            "next_offset": next, "functions": [{"address":"0x10"},{"address":"0x20"}]
        });
        FunctionPage::checked(&reply, &id, offset, Some(total), None)
    };
    let exact = check(limit, limit - 2, None).unwrap();
    assert_eq!(exact.status, Status::Complete);
    assert_eq!(exact.rows.len(), 2);
    let over = check(limit + 1, limit - 1, None).unwrap();
    assert_eq!(over.total, Some(limit + 1));
    assert_eq!(over.status, Status::Partial);
    assert_eq!(over.partial_reasons, [ListFunctions::limit_message()]);
    assert_eq!(over.rows.len(), 1);
    let more = check(limit + 5, limit - 2, Some(limit)).unwrap();
    assert_eq!(more.status, Status::Partial);
    assert!(more.next_offset.is_none());
    assert!(check(limit + 5, limit - 2, Some(limit + 1)).is_err());
}

fn page_number(value: &Value) -> Option<usize> {
    usize::try_from(value.as_u64()?).ok()
}

// ---------------------------------------------------------------- decompile

/// `decompile` arguments, always with `compact_evidence` so each line cites
/// its source instruction.
#[derive(Debug, Clone)]
pub struct Decompile {
    pub binary: BinaryRef,
    pub address: u64,
    pub offset: usize,
    pub budget_ms: u64,
    pub max_bytes: usize,
}

impl Decompile {
    pub const MAX_BYTES: usize = 256 * 1024;
    /// JSON reply bound: evidence rows make the JSON several times larger
    /// than the text, so allow well over `MAX_BYTES`.
    pub const REPLY_BYTES: usize = 1536 * 1024;

    pub fn arguments(&self) -> Value {
        let mut args = json!({
            "address": hex(self.address),
            "compact_evidence": true,
            "detail": "full",
            "budget_ms": self.budget_ms,
            "max_bytes": self.max_bytes,
            "max_reply_bytes": Self::REPLY_BYTES,
        });
        if self.offset > 0 {
            args["offset"] = json!(self.offset);
        }
        self.binary.insert(&mut args);
        args
    }
}

/// Original instruction bytes a pseudocode line cites (observed).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct SourceSpan {
    pub address: u64,
    pub size: u64,
    pub bytes: String,
}

/// Invalid byte evidence must not turn into plausible hex via escaping.
fn instruction_bytes(v: &Value) -> Option<String> {
    let bytes = v["bytes"].as_str().unwrap_or_default();
    (bytes.len() <= 4096 && bytes.bytes().all(|b| b.is_ascii_hexdigit() || b == b' '))
        .then(|| bytes.to_owned())
}

impl SourceSpan {
    pub fn parse(v: &Value) -> Option<SourceSpan> {
        let address =
            parse_address(&v["address"]).or_else(|| parse_address(&v["instruction_address"]))?;
        let bytes = instruction_bytes(v)?;
        let size = v["size"].as_u64().unwrap_or_else(|| {
            (bytes.chars().filter(|c| c.is_ascii_hexdigit()).count() / 2) as u64
        });
        Some(SourceSpan {
            address,
            size,
            bytes,
        })
    }

    pub fn contains(&self, address: u64) -> bool {
        address
            .checked_sub(self.address)
            .is_some_and(|offset| offset < self.size.max(1))
    }
}

/// One line of pseudocode with its cited instructions.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct PseudoLine {
    /// Single-line display text. Token spans index this representation.
    pub text: String,
    /// The line with the current annotated names (a renamed function in
    /// its signature or at a call), when it differs from `text`.
    pub annotated_text: Option<String>,
    /// Original of the line shown, only when escaping or shortening changed it.
    pub raw_text: Option<String>,
    /// The lowest-address instruction the line cites.
    pub source: Option<SourceSpan>,
    /// Call instructions on the line.
    pub call_sites: Vec<SourceSpan>,
    /// A separate branch instruction for a condition.
    pub control: Option<SourceSpan>,
}

impl PseudoLine {
    pub fn parse(v: &Value) -> PseudoLine {
        if let Some(text) = v.as_str() {
            return Self::plain(text);
        }
        let call_sites = v["call_sites"]
            .as_array()
            .map(|a| a.iter().filter_map(SourceSpan::parse).collect())
            .unwrap_or_default();
        let text = v["text"].as_str().unwrap_or_default();
        let mut line = Self::plain(text);
        if let Some(annotated) = v["annotated_text"].as_str() {
            let annotated = without_inline_comment(text, annotated);
            if annotated != text {
                let (shown, original) = text::listing(&annotated);
                line.annotated_text = Some(shown);
                line.raw_text = original;
            }
        }
        PseudoLine {
            source: SourceSpan::parse(&v["source"]),
            call_sites,
            control: SourceSpan::parse(&v["control_source"]),
            ..line
        }
    }

    fn plain(s: &str) -> Self {
        let (text, raw_text) = text::listing(s);
        Self {
            text,
            raw_text,
            ..Default::default()
        }
    }

    pub fn copy_source(&self) -> &str {
        self.raw_text.as_deref().unwrap_or_else(|| self.shown())
    }

    /// The text to display: the annotated line when there is one.
    pub fn shown(&self) -> &str {
        self.annotated_text.as_deref().unwrap_or(&self.text)
    }

    /// Every cited instruction span, lowest first.
    pub fn cited(&self) -> Vec<&SourceSpan> {
        let mut spans: Vec<&SourceSpan> = self
            .source
            .iter()
            .chain(self.call_sites.iter())
            .chain(self.control.iter())
            .collect();
        spans.sort_by_key(|s| s.address);
        spans.dedup_by_key(|s| s.address);
        spans
    }
}

/// A `decompile` answer.
#[derive(Debug, Clone, Default)]
pub struct Decompilation {
    pub status: Status,
    pub binary_id: Option<String>,
    /// Function entry the server resolved.
    pub address: Option<u64>,
    /// An ELF symbol declares the resolved start, independently of any indexed name or extent.
    pub declared_elf_start: bool,
    pub name: Option<String>,
    pub annotated_name: Option<String>,
    pub annotated_comment: Option<String>,
    /// Saved name overlays were unavailable for this reply.
    pub annotations_unavailable: bool,
    /// The annotation revision the engine applied to this reply (none when
    /// the binary has no annotations or the engine does not say).
    pub annotation_revision: Option<u64>,
    pub named_by: Vec<String>,
    pub name_inferred_from: Option<String>,
    /// Pseudocode coverage (`decompilation.status`).
    pub coverage_status: Status,
    pub ir_status: Status,
    pub graph_status: Status,
    /// Overall analysis state (`analysis_status`), when reported.
    pub analysis_status: Status,
    /// Lowest confidence grade of the decompilation (`confidence.min`).
    pub confidence: Option<String>,
    pub lines: Vec<PseudoLine>,
    pub total_lines: Option<usize>,
    pub next_offset: Option<usize>,
    pub partial_reasons: Vec<String>,
    /// Keys whose content is inferred, as the server lists them.
    pub inferred: Vec<String>,
    pub artifact_id: Option<String>,
    pub graph_artifact_id: Option<String>,
    pub abi_assumed_calls: usize,
    pub heuristic_arity_calls: usize,
    pub unmodeled: Vec<String>,
    pub warnings: Vec<String>,
    pub preparing: Option<Preparing>,
    pub message: Option<String>,
    pub source_is: Option<String>,
    /// The server's explanation of the coverage status.
    pub note: Option<String>,
    /// Set when the saved records are not authenticated (`store_provenance`).
    pub store_note: Option<String>,
    /// The answer is the first pass alone (`refinement`): a repeat of the
    /// call has the function row, the index summary and the declaration's
    /// types.
    pub refinement: Option<Refinement>,
    /// Relocation sites of the function the object layout did not apply
    /// (`graph.unapplied_relocations`).
    pub unapplied_relocations: Option<UnappliedRelocations>,
    /// The answer's index summary: status, whole warnings, name details.
    pub index: IndexState,
    /// `decoded_names`: a lookup by a decoded C++ spelling was bounded.
    pub decoded_names: Option<StateNote>,
    /// `decompilation.unknown_count`: unresolved effects saved with the
    /// pinned decompilation.
    pub unknown_count: usize,
    /// Their reasons, read with [`Decompilation::unknowns_request`] after
    /// the answer (`None` until read, or when there are none).
    pub unknowns: Option<Unknowns>,
}

fn count_or_len(v: &Value) -> usize {
    v.as_u64()
        .map(|n| n as usize)
        .or_else(|| v.as_array().map(Vec::len))
        .unwrap_or(0)
}

impl Decompilation {
    /// Take the current names from `fresh`, the same function read again
    /// after an annotation changed. The engine applies names when it
    /// answers and never adds or removes lines, so the rows (and a
    /// selected line) stay; only the shown text and the name change. A
    /// different decompilation replaces this one.
    pub fn refresh_names(&mut self, fresh: Decompilation) {
        // A stored type changes the stored text itself: then the fresh
        // reply replaces the lines whole.
        let same = self.artifact_id == fresh.artifact_id
            && self.lines.len() == fresh.lines.len()
            && self
                .lines
                .iter()
                .zip(&fresh.lines)
                .all(|(line, fresh)| line.text == fresh.text);
        if !same {
            *self = fresh;
            return;
        }
        for (line, fresh) in self.lines.iter_mut().zip(fresh.lines) {
            if line.text == fresh.text {
                line.annotated_text = fresh.annotated_text;
                line.raw_text = fresh.raw_text;
            }
        }
        self.annotated_name = fresh.annotated_name;
        self.annotated_comment = fresh.annotated_comment;
        self.annotation_revision = fresh.annotation_revision;
    }

    pub fn parse(reply: &Value) -> Decompilation {
        let status = Status::parse(&reply["status"]);
        let dec = &reply["decompilation"];
        let function = &reply["function"];
        let address = parse_address(&reply["address"]);
        let declared_elf_start = reply["address_match"].as_str() == Some("elf_symbol")
            && address.is_some()
            && matches!(status, Status::Complete | Status::Partial);
        let lines: Vec<PseudoLine> = match &reply["lines"] {
            Value::Array(rows) => rows.iter().map(PseudoLine::parse).collect(),
            _ => reply["text"]
                .as_str()
                .or_else(|| reply["pseudocode"].as_str())
                .map(|t| t.lines().map(PseudoLine::plain).collect())
                .unwrap_or_default(),
        };
        let index = IndexState::parse(reply);
        let mut partial = partial_reasons(reply);
        partial.extend(partial_reasons(dec));
        // The index's own reasons are listed whole from `index`; the
        // flattened line would repeat them cut short.
        if !index.warnings.is_empty() {
            partial.retain(|reason| !reason.starts_with("index: "));
        }
        let unapplied_relocations =
            UnappliedRelocations::parse(&reply["graph"]["unapplied_relocations"]);
        let unmodeled = dec["unmodeled_instructions"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|u| {
                        text::line(&format!(
                            "{} {}",
                            u["address"].as_str().unwrap_or("?"),
                            u["text"].as_str().unwrap_or("")
                        ))
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut warnings = string_list(&reply["warnings"]);
        warnings.extend(string_list(&dec["warnings"]));
        Decompilation {
            preparing: (status == Status::Preparing).then(|| Preparing::parse(reply)),
            status,
            binary_id: reply["binary_id"]
                .as_str()
                .or_else(|| reply["resolved_input"]["binary_id"].as_str())
                .map(text::raw),
            address: address.or_else(|| parse_address(&function["address"])),
            declared_elf_start,
            name: function["name"]
                .as_str()
                .or_else(|| reply["name"].as_str())
                .map(text::label),
            annotated_name: reply["annotations"]["function"]["name"]
                .as_str()
                .or_else(|| function["annotation"]["name"].as_str())
                .or_else(|| reply["annotation"]["name"].as_str())
                .map(text::label),
            annotated_comment: reply["annotations"]["function"]["comment"]
                .as_str()
                .or_else(|| function["annotation"]["comment"].as_str())
                .or_else(|| reply["annotation"]["comment"].as_str())
                .map(text::raw),
            annotations_unavailable: reply["annotations"]["applied"].as_bool() == Some(false),
            annotation_revision: reply["annotations"]["revision"].as_u64(),
            named_by: string_list(&function["named_by"]),
            name_inferred_from: function["name_inferred_from"].as_str().map(text::label),
            coverage_status: Status::parse(&dec["status"]),
            ir_status: Status::parse(&dec["ir_status"]),
            graph_status: Status::parse(&reply["graph"]["status"]),
            analysis_status: Status::parse(&reply["analysis_status"]),
            confidence: match &dec["confidence"] {
                Value::Null => None,
                Value::String(s) => Some(text::label(s)),
                Value::Object(o) => o.get("min").and_then(Value::as_str).map(text::label),
                other => Some(text::label(&other.to_string())),
            },
            total_lines: reply["total"]
                .as_u64()
                .or_else(|| reply["total_lines"].as_u64())
                .or_else(|| dec["line_count"].as_u64())
                .map(|n| n as usize),
            lines,
            next_offset: reply["next_offset"].as_u64().map(|n| n as usize),
            partial_reasons: partial,
            inferred: string_list(&reply["inferred"]),
            artifact_id: dec["artifact_id"].as_str().map(text::raw),
            graph_artifact_id: dec["graph_artifact_id"].as_str().map(text::raw),
            abi_assumed_calls: count_or_len(&dec["abi_assumed_calls"])
                .max(count_or_len(&dec["confidence"]["abi_assumed_calls"]))
                .max(count_or_len(&reply["abi_assumed_calls"])),
            heuristic_arity_calls: count_or_len(&dec["heuristic_arity_calls"])
                .max(count_or_len(&dec["confidence"]["heuristic_arity_calls"]))
                .max(count_or_len(&reply["heuristic_arity_calls"])),
            unmodeled,
            warnings,
            message: reply["message"].as_str().map(text::label),
            source_is: reply["source_is"].as_str().map(text::label),
            note: dec["note"].as_str().map(text::label),
            store_note: store_note(reply),
            refinement: Refinement::parse(reply),
            unapplied_relocations,
            index,
            decoded_names: StateNote::parse(&reply["decoded_names"]),
            unknown_count: dec["unknown_count"].as_u64().unwrap_or(0) as usize,
            unknowns: None,
        }
    }

    /// `read_decompilation_diagnostics` arguments for this answer's
    /// unknowns, when it has some and they are not read yet.
    pub fn unknowns_request(&self) -> Option<Value> {
        if self.unknown_count == 0 || self.unknowns.is_some() || !self.status.has_answer() {
            return None;
        }
        Some(Unknowns::arguments(
            self.binary_id.as_deref()?,
            self.address?,
            self.artifact_id.as_deref()?,
        ))
    }

    /// Keep the unknowns read for `reply`, or why they were not.
    pub fn set_unknowns(&mut self, reply: Result<Value, String>) {
        let count = self.unknown_count;
        self.unknowns = Some(
            reply
                .and_then(|reply| Unknowns::parse(&reply, count))
                .unwrap_or_else(|message| Unknowns::failed(count, &message)),
        );
    }
}

// ---------------------------------------------------------------- disassembly

/// `read_pinned_function` arguments: the saved graph of a decompilation,
/// with every instruction and its original bytes.
#[derive(Debug, Clone)]
pub struct ReadPinnedFunction {
    pub binary_id: String,
    pub address: u64,
    pub graph_artifact_id: String,
    pub offset: usize,
    pub limit: usize,
}

impl ReadPinnedFunction {
    /// Largest block page the tool accepts.
    pub const MAX_LIMIT: usize = 16;
    /// JSON reply bound. The server default (16 KiB) often fits one large
    /// block per page; 16 blocks of ordinary size fit in this.
    pub const REPLY_BYTES: usize = 1024 * 1024;

    pub fn arguments(&self) -> Value {
        json!({
            "binary_id": self.binary_id,
            "address": hex(self.address),
            "artifact_id": self.graph_artifact_id,
            "offset": self.offset,
            "limit": self.limit.clamp(1, Self::MAX_LIMIT),
            "max_reply_bytes": Self::REPLY_BYTES,
        })
    }
}

/// `instructions_at` arguments: linear decoding from an address.
#[derive(Debug, Clone)]
pub struct InstructionsAt {
    pub binary_id: String,
    pub address: u64,
    pub count: usize,
}

impl InstructionsAt {
    pub const MAX_COUNT: usize = 64;

    pub fn arguments(&self) -> Value {
        json!({
            "binary_id": self.binary_id,
            "address": hex(self.address),
            "count": self.count.clamp(1, Self::MAX_COUNT),
        })
    }
}

/// One decoded instruction with its original bytes (observed).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Instruction {
    pub address: u64,
    pub size: u64,
    pub bytes: String,
    pub text: String,
    /// Original for copying if the display text differs.
    pub raw_text: Option<String>,
    /// Basic block start, when the instruction came from a graph.
    pub block: Option<u64>,
}

impl Instruction {
    pub fn parse(v: &Value) -> Option<Instruction> {
        let address = parse_address(&v["address"])?;
        let bytes = instruction_bytes(v)?;
        let size = v["size"].as_u64().unwrap_or_else(|| {
            (bytes.chars().filter(|c| c.is_ascii_hexdigit()).count() / 2) as u64
        });
        let text = v["text"]
            .as_str()
            .or_else(|| v["instruction"].as_str())
            .or_else(|| v["disassembly"].as_str())
            .map(text::listing)
            .unwrap_or_else(|| {
                let mnemonic = v["mnemonic"].as_str().unwrap_or("");
                let operands = v["operands"].as_str().unwrap_or("");
                text::listing(format!("{mnemonic} {operands}").trim())
            });
        let (text, raw_text) = text;
        Some(Instruction {
            raw_text,
            address,
            size,
            bytes,
            text,
            block: None,
        })
    }
}

/// A page of instructions from either reader.
#[derive(Debug, Clone, Default)]
pub struct InstructionPage {
    pub status: Status,
    pub instructions: Vec<Instruction>,
    /// For `read_pinned_function`: the next block offset.
    pub next_offset: Option<usize>,
    pub total_blocks: Option<usize>,
    pub warnings: Vec<String>,
    pub message: Option<String>,
}

impl InstructionPage {
    /// Parse a `read_pinned_function` reply (`blocks[].instructions`).
    pub fn parse_pinned(reply: &Value) -> InstructionPage {
        let mut instructions = Vec::new();
        let mut skipped = 0;
        for block in reply["blocks"].as_array().into_iter().flatten() {
            let start = parse_address(&block["start"]).or_else(|| parse_address(&block["address"]));
            for ins in block["instructions"].as_array().into_iter().flatten() {
                if let Some(mut i) = Instruction::parse(ins) {
                    i.block = start;
                    instructions.push(i);
                } else {
                    skipped += 1;
                }
            }
        }
        let mut warnings = string_list(&reply["warnings"]);
        warnings.extend(string_list(&reply["graph"]["warnings"]));
        if skipped > 0 {
            warnings.insert(0, malformed_rows(skipped, "instruction"));
        }
        InstructionPage {
            status: Status::parse(&reply["status"]).with_skipped(skipped),
            instructions,
            next_offset: reply["next_offset"].as_u64().map(|n| n as usize),
            total_blocks: reply["block_count"]
                .as_u64()
                .or_else(|| reply["total"].as_u64())
                .map(|n| n as usize),
            warnings,
            message: reply["message"].as_str().map(text::label),
        }
    }

    /// Parse an `instructions_at` reply.
    pub fn parse_linear(reply: &Value) -> InstructionPage {
        let rows = reply["instructions"]
            .as_array()
            .or_else(|| reply["rows"].as_array());
        let (instructions, skipped) =
            parse_rows(rows.map_or(&[], Vec::as_slice), Instruction::parse);
        let mut warnings = string_list(&reply["warnings"]);
        if skipped > 0 {
            warnings.insert(0, malformed_rows(skipped, "instruction"));
        }
        InstructionPage {
            status: Status::parse(&reply["status"]).with_skipped(skipped),
            instructions,
            next_offset: None,
            total_blocks: None,
            warnings,
            message: reply["message"].as_str().map(text::label),
        }
    }
}

#[cfg(test)]
mod instruction_tests {
    use super::*;

    #[test]
    fn both_instruction_readers_report_malformed_rows_and_keep_server_warnings() {
        let rows = json!([{"address":"0x10"}, {"address":"bad"}, null]);
        for page in [
            InstructionPage::parse_linear(&json!({
                "status": "complete", "rows": rows, "warnings": ["original"]
            })),
            InstructionPage::parse_pinned(&json!({
                "status": "complete", "blocks": [{"start":"0x10","instructions":rows}],
                "graph":{"warnings":["original"]}
            })),
        ] {
            assert_eq!(page.status, Status::Partial);
            assert_eq!(page.instructions.len(), 1);
            assert_eq!(page.instructions[0].address, 0x10);
            assert_eq!(
                page.warnings,
                ["Could not read 2 malformed instruction rows.", "original"]
            );
        }
        let failed =
            InstructionPage::parse_linear(&json!({"status":"failed","instructions":[null]}));
        assert_eq!(failed.status, Status::Failed);
        assert_eq!(
            failed.warnings,
            ["Could not read 1 malformed instruction row."]
        );
    }
}

/// A grouped call graph direction. Addresses and sites are kept separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceDirection {
    Callers,
    Callees,
}

impl ReferenceDirection {
    pub fn tool(self) -> &'static str {
        match self {
            Self::Callers => "callers",
            Self::Callees => "callees",
        }
    }

    pub fn arguments(self, binary_id: &str, address: u64, offset: usize) -> Value {
        json!({
            "binary_id": binary_id,
            "address": hex(address),
            "offset": offset,
            "limit": 32,
            "detail": "full",
            "budget_ms": PREPARE_BUDGET_MS,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReferenceRow {
    /// Function entry, direct target, or import slot. Slots are not code.
    pub address: Option<u64>,
    pub name: Option<String>,
    pub annotated_name: Option<String>,
    pub library: Option<String>,
    pub via: Option<String>,
    pub call_sites: Vec<u64>,
    pub call_site_count: usize,
    pub navigable: bool,
}

impl ReferenceRow {
    fn parse(row: &Value) -> Self {
        let address = parse_address(&row["address"]);
        let slot = parse_address(&row["slot_address"]);
        let call_sites: Vec<_> = row["call_sites"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(parse_address)
            .collect();
        Self {
            address: address.or(slot),
            name: row["name"].as_str().map(text::label),
            annotated_name: row["annotation"]["name"].as_str().map(text::label),
            library: row["library"].as_str().map(text::label),
            via: row["via"].as_str().map(text::label),
            call_site_count: ordinal(&row["call_site_count"])
                .unwrap_or_default()
                .max(call_sites.len()),
            call_sites,
            navigable: address.is_some() && slot.is_none(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct ReferencePage {
    pub status: Status,
    pub rows: Vec<ReferenceRow>,
    pub total: Option<usize>,
    pub next_offset: Option<usize>,
    pub warnings: Vec<String>,
    /// The bound that stopped the reference index (`coverage.limit_hit`):
    /// the rows are limited. Also the first of `warnings`.
    pub limit_hit: Option<LimitHit>,
}

impl ReferencePage {
    pub fn parse(reply: &Value, direction: ReferenceDirection) -> Result<Self, String> {
        let status = Status::parse(&reply["status"]);
        let rows = match reply[direction.tool()].as_array() {
            Some(rows) => rows.iter().map(ReferenceRow::parse).collect(),
            None if !status.has_answer() => Vec::new(),
            None => return Err(format!("{} reply has no reference rows", direction.tool())),
        };
        let limit_hit = LimitHit::parse(reply);
        let mut warnings = page_warnings(reply);
        if let Some(hit) = &limit_hit {
            warnings.insert(0, hit.describe());
        }
        Ok(Self {
            status,
            rows,
            total: ordinal(&reply["total"]),
            next_offset: ordinal(&reply["next_offset"]),
            warnings,
            limit_hit,
        })
    }
}

pub fn string_arguments(binary_id: &str, query: &str, offset: usize) -> Value {
    let mut args = json!({
        "binary_id": binary_id,
        "offset": offset,
        "limit": 32,
        "ignore_case": true,
    });
    if !query.is_empty() {
        args["query"] = json!(query);
    }
    args
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringRow {
    pub address: Option<u64>,
    pub file_offset: u64,
    pub byte_length: u64,
    pub text: String,
    /// Original for copying if the display text differs.
    pub raw_text: Option<String>,
    pub text_truncated: bool,
    pub encoding: String,
    pub section: Option<String>,
    pub confidence: Option<String>,
}

impl StringRow {
    fn parse(row: &Value) -> Result<Self, String> {
        let value = required_text(row, "text")?;
        let (text, raw_text) = text::listing(value);
        Ok(Self {
            address: parse_address(&row["address"]),
            file_offset: required_number(row, "file_offset")?,
            byte_length: required_number(row, "byte_length")?,
            text,
            raw_text,
            text_truncated: value.len() > text::MAX_VALUE_BYTES
                || row["text_truncated"].as_bool().unwrap_or(false),
            encoding: text::label(required_text(row, "encoding")?),
            section: row["section"].as_str().map(text::label),
            confidence: row["confidence"].as_str().map(text::label),
        })
    }
}

#[derive(Debug, Clone, Default)]
pub struct StringPage {
    pub status: Status,
    pub rows: Vec<StringRow>,
    pub total: Option<usize>,
    pub next_offset: Option<usize>,
    pub warnings: Vec<String>,
}

impl StringPage {
    pub fn parse(reply: &Value) -> Result<Self, String> {
        let status = Status::parse(&reply["status"]);
        let rows = match reply["strings"].as_array() {
            Some(rows) => rows
                .iter()
                .map(StringRow::parse)
                .collect::<Result<_, _>>()?,
            None if !status.has_answer() => Vec::new(),
            None => return Err("search_strings reply has no strings".into()),
        };
        let mut warnings = page_warnings(reply);
        warnings.extend(string_list(&reply["index"]["warnings"]));
        if let Some(stop) = reply.get("stopped").filter(|value| !value.is_null()) {
            warnings.push(format!(
                "String search stopped early ({})",
                text::label(&describe_reason(stop))
            ));
        }
        Ok(Self {
            status,
            rows,
            total: ordinal(&reply["total"]),
            next_offset: ordinal(&reply["next_offset"]),
            warnings,
        })
    }
}

fn ordinal(value: &Value) -> Option<usize> {
    usize::try_from(value.as_u64()?).ok()
}

fn page_warnings(reply: &Value) -> Vec<String> {
    let mut warnings = partial_reasons(reply);
    warnings.extend(string_list(&reply["warnings"]));
    for field in ["note", "message"] {
        if let Some(message) = reply[field].as_str() {
            warnings.push(text::label(message));
        }
    }
    warnings
}

fn required_number(reply: &Value, field: &str) -> Result<u64, String> {
    reply[field]
        .as_u64()
        .ok_or_else(|| format!("missing or invalid {field}"))
}

fn required_text<'a>(reply: &'a Value, field: &str) -> Result<&'a str, String> {
    reply[field]
        .as_str()
        .ok_or_else(|| format!("missing or invalid {field}"))
}

pub struct ReadNativeBytes<'a> {
    pub binary_id: &'a str,
    pub address: u64,
    pub length: usize,
}

impl ReadNativeBytes<'_> {
    const MAX_LENGTH: usize = 4096;

    fn length(&self) -> usize {
        self.length.clamp(1, Self::MAX_LENGTH)
    }

    pub fn arguments(&self) -> Value {
        json!({
            "binary_id": self.binary_id,
            "address": hex(self.address),
            "length": self.length(),
            "allow_short": true,
        })
    }

    pub fn parse(&self, reply: &Value) -> Result<HexBytes, String> {
        if reply["binary_id"].as_str() != Some(self.binary_id)
            || parse_address(&reply["address"]) != Some(self.address)
        {
            return Err("read_native_bytes returned a different binary or address".into());
        }
        let requested_length = self.length();
        let data = required_text(reply, "data_base64")?;
        if data.is_empty() || data.len() > 4 * requested_length.div_ceil(3) {
            return Err("read_native_bytes returned an invalid byte count".into());
        }
        let bytes = STANDARD
            .decode(data)
            .map_err(|error| format!("read_native_bytes returned invalid base64 ({error})"))?;
        if bytes.is_empty() || bytes.len() > requested_length {
            return Err("read_native_bytes returned an invalid byte count".into());
        }
        Ok(HexBytes {
            address: self.address,
            file_offset: required_number(reply, "file_offset")?,
            source_index: u32::try_from(required_number(reply, "source_index")?)
                .map_err(|_| "read_native_bytes returned an invalid source index")?,
            requested_length,
            bytes,
        })
    }
}

/// Observed bytes and their source coordinates from one bounded native read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HexBytes {
    pub address: u64,
    pub file_offset: u64,
    pub source_index: u32,
    pub requested_length: usize,
    pub bytes: Vec<u8>,
}

pub const FUNCTION_NAME: &str = "function_name";
pub const FUNCTION_COMMENT: &str = "function_comment";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FunctionAnnotations {
    pub rename: Option<String>,
    pub comment: Option<String>,
    pub rename_by: Option<String>,
    pub comment_by: Option<String>,
    pub revision: u64,
}

impl FunctionAnnotations {
    pub fn arguments(binary_id: &str, address: u64, kind: &str) -> Value {
        json!({
            "binary_id": binary_id,
            "address": hex(address),
            "kind": kind,
            "limit": 1,
            "detail": "full",
            "budget_ms": PREPARE_BUDGET_MS,
        })
    }

    pub fn parse(rename: &Value, comment: &Value) -> Result<Self, String> {
        let entry = |reply: &Value, kind: &str| {
            if reply["status"] != "complete" || !reply["next_offset"].is_null() {
                return Err(reply_message(
                    reply,
                    "annotations did not return a complete entry",
                ));
            }
            let rows = reply["entries"]
                .as_array()
                .ok_or("annotations reply has no entries")?;
            match rows.as_slice() {
                [] => Ok((None, None)),
                [row] if row["kind"] == kind => {
                    if row["value_truncated"] == true {
                        return Err("Cannot edit a truncated annotation.".to_owned());
                    }
                    let value = required_text(row, "value")?;
                    if value.len() > text::MAX_VALUE_BYTES {
                        return Err("Annotation exceeds the editor's size limit.".to_owned());
                    }
                    Ok((Some(value.to_owned()), row["by"].as_str().map(text::label)))
                }
                _ => Err("annotations returned unexpected entries".into()),
            }
        };
        let revision = required_number(rename, "revision")?;
        if required_number(comment, "revision")? != revision {
            return Err(
                "Annotations changed while loading. Reopen the editor to reload them.".into(),
            );
        }
        let (rename, rename_by) = entry(rename, FUNCTION_NAME)?;
        let (comment, comment_by) = entry(comment, FUNCTION_COMMENT)?;
        Ok(Self {
            rename,
            comment,
            rename_by,
            comment_by,
            revision,
        })
    }
}

pub fn annotation_edits(
    binary_id: &str,
    address: u64,
    rename: Option<&str>,
    comment: Option<&str>,
    expected_revision: u64,
) -> Option<Value> {
    let edits: Vec<_> = [(FUNCTION_NAME, rename), (FUNCTION_COMMENT, comment)]
        .into_iter()
        .filter_map(|(kind, value)| {
            let value = value?;
            Some(if value.is_empty() {
                json!({"kind": kind, "address": hex(address), "op": "remove"})
            } else {
                json!({"kind": kind, "address": hex(address), "value": value})
            })
        })
        .collect();
    (!edits.is_empty()).then(|| {
        json!({
            "binary_id": binary_id,
            "edits": edits,
            "by": "user",
            "expected_revision": expected_revision,
            "budget_ms": PREPARE_BUDGET_MS,
        })
    })
}

pub fn annotation_saved(reply: &Value) -> Result<(), String> {
    match reply["status"].as_str() {
        Some("applied" | "unchanged") => Ok(()),
        _ => {
            let message = reply["errors"]
                .as_array()
                .and_then(|errors| errors.first())
                .and_then(|first| first["message"].as_str())
                .or_else(|| reply["message"].as_str())
                .unwrap_or("annotations were not saved");
            Err(text::label(message))
        }
    }
}

pub const ADDRESS_COMMENT: &str = "address_comment";
pub const GLOBAL_NAME: &str = "global_name";
pub const VARIABLE_NAME: &str = "variable_name";

/// What the engine puts before an address comment it appends to an
/// annotated pseudocode line.
const INLINE_COMMENT: &str = "  // ";

/// `annotated` without the address comment the engine appends to it. The
/// GUI draws comments itself (in both code views, in the comment colour),
/// so the engine's copy would show twice. Names never hold `//`, so the
/// annotated line holds the stored line's separators and, when a comment
/// was appended, one more: the cut is at that one.
pub fn without_inline_comment(text: &str, annotated: &str) -> String {
    let stored = text.matches(INLINE_COMMENT).count();
    match annotated.match_indices(INLINE_COMMENT).nth(stored) {
        Some((at, _)) => annotated[..at].to_owned(),
        None => annotated.to_owned(),
    }
}

/// What an annotation edit names or comments.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AnnotationTarget {
    /// The function that starts at the address: its name and plate comment.
    Function(u64),
    /// A parameter or local of the function that starts at `function`, by
    /// the name the pseudocode prints (an earlier rename included).
    Local { function: u64, name: String },
    /// A global, a data address or a code label.
    Global(u64),
    /// The comment at an instruction or data address.
    AddressComment(u64),
}

impl AnnotationTarget {
    /// The address the target is at (a local's function entry).
    pub fn address(&self) -> u64 {
        match self {
            AnnotationTarget::Function(address)
            | AnnotationTarget::Global(address)
            | AnnotationTarget::AddressComment(address) => *address,
            AnnotationTarget::Local { function, .. } => *function,
        }
    }

    /// Whether the target has a name to edit.
    pub fn has_name(&self) -> bool {
        !matches!(self, AnnotationTarget::AddressComment(_))
    }

    /// Whether the target has a comment to edit.
    pub fn has_comment(&self) -> bool {
        matches!(
            self,
            AnnotationTarget::Function(_) | AnnotationTarget::AddressComment(_)
        )
    }
}

/// One change to the binary's annotations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnotationEdit {
    pub kind: &'static str,
    /// The address (a variable's function entry).
    pub address: u64,
    /// The identifier the pseudocode prints for the variable, as the
    /// engine generated it (`variable_name` only).
    pub variable: Option<String>,
    /// The new value; `None` removes the entry.
    pub value: Option<String>,
}

impl AnnotationEdit {
    /// The entry's key in the annotation set.
    pub fn key(&self) -> String {
        match &self.variable {
            Some(variable) => format!("{}/{variable}", hex(self.address)),
            None => hex(self.address),
        }
    }

    /// The edit as the `annotate` tool takes it.
    pub fn to_json(&self) -> Value {
        let mut edit = json!({"kind": self.kind, "address": hex(self.address)});
        if let Some(variable) = &self.variable {
            edit["variable"] = json!(variable);
        }
        match &self.value {
            Some(value) => edit["value"] = json!(value),
            None => edit["op"] = json!("remove"),
        }
        edit
    }
}

/// The `annotate` arguments for `edits`, by the user. With
/// `expected_revision` nothing is applied if the set changed since.
pub fn annotate_arguments(
    binary_id: &str,
    edits: &[AnnotationEdit],
    expected_revision: Option<u64>,
) -> Option<Value> {
    if edits.is_empty() {
        return None;
    }
    let mut args = json!({
        "binary_id": binary_id,
        "edits": edits.iter().map(AnnotationEdit::to_json).collect::<Vec<_>>(),
        "by": "user",
        "budget_ms": PREPARE_BUDGET_MS,
    });
    if let Some(revision) = expected_revision {
        args["expected_revision"] = json!(revision);
    }
    Some(args)
}

/// What `annotate` did with a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AnnotateReply {
    /// Saved (or already so) at this revision.
    Saved { revision: Option<u64> },
    /// The set changed since the expected revision; nothing was applied.
    Conflict { revision: Option<u64> },
    /// Refused (a bad name, a variable the pseudocode lacks) or failed.
    Failed(String),
}

impl AnnotateReply {
    pub fn parse(reply: &Value) -> Self {
        let revision = reply["revision"].as_u64();
        match reply["status"].as_str() {
            Some("applied" | "unchanged") => AnnotateReply::Saved { revision },
            Some("conflict") => AnnotateReply::Conflict { revision },
            _ => AnnotateReply::Failed(annotation_saved(reply).err().unwrap_or_default()),
        }
    }
}

/// Which annotations to list.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnnotationQuery {
    pub kind: Option<&'static str>,
    /// Entries at this address, and the variables of the function that
    /// starts there.
    pub address: Option<u64>,
    /// One entry, by key.
    pub key: Option<String>,
}

impl AnnotationQuery {
    /// Most entries one page holds (the engine's limit).
    pub const PAGE: usize = 256;

    pub fn arguments(&self, binary_id: &str, offset: usize) -> Value {
        let mut args = json!({
            "binary_id": binary_id,
            "detail": "full",
            "offset": offset,
            "limit": Self::PAGE,
            "budget_ms": PREPARE_BUDGET_MS,
        });
        if let Some(kind) = self.kind {
            args["kind"] = json!(kind);
        }
        if let Some(address) = self.address {
            args["address"] = json!(hex(address));
        }
        if let Some(key) = &self.key {
            args["key"] = json!(key);
        }
        args
    }
}

/// One saved annotation, as stated by a user or an agent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnnotationEntry {
    pub kind: String,
    pub key: String,
    /// The text: a name or a comment (a variable's `name`).
    pub value: String,
    /// The decompilation a variable name was checked against.
    pub pin: Option<String>,
    pub by: Option<String>,
}

impl AnnotationEntry {
    fn parse(row: &Value) -> Option<Self> {
        let value = &row["value"];
        Some(Self {
            kind: row["kind"].as_str()?.to_owned(),
            key: row["key"].as_str()?.to_owned(),
            value: value
                .as_str()
                .or_else(|| value["name"].as_str())
                .unwrap_or_default()
                .to_owned(),
            pin: value["pin"].as_str().map(str::to_owned),
            by: row["by"].as_str().map(text::label),
        })
    }

    /// The address of an address key (`0x…`).
    pub fn address(&self) -> Option<u64> {
        parse_address(&Value::String(self.key.clone())).filter(|_| !self.key.contains('/'))
    }

    /// The function entry and identifier of a variable key
    /// (`0x<entry>/<identifier>`).
    pub fn variable(&self) -> Option<(u64, &str)> {
        let (address, identifier) = self.key.split_once('/')?;
        let address = parse_address(&Value::String(address.to_owned()))?;
        (!identifier.is_empty()).then_some((address, identifier))
    }
}

/// One page of an `annotations` listing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AnnotationPage {
    pub revision: u64,
    pub entries: Vec<AnnotationEntry>,
    pub next_offset: Option<usize>,
    pub total: usize,
}

impl AnnotationPage {
    pub fn parse(reply: &Value) -> Result<Self, String> {
        if reply["status"] != "complete" {
            return Err(reply_message(reply, "annotations did not return a page"));
        }
        let rows = reply["entries"]
            .as_array()
            .ok_or("annotations reply has no entries")?;
        Ok(Self {
            revision: required_number(reply, "revision")?,
            entries: rows
                .iter()
                .map(|row| {
                    if row["value_truncated"] == true {
                        return Err("Cannot edit a truncated annotation.");
                    }
                    let entry = AnnotationEntry::parse(row).ok_or("Invalid annotation entry.")?;
                    if entry.kind.len() > text::MAX_VALUE_BYTES
                        || entry.key.len() > text::MAX_VALUE_BYTES
                        || entry.value.len() > text::MAX_VALUE_BYTES
                        || entry
                            .pin
                            .as_ref()
                            .is_some_and(|pin| pin.len() > text::MAX_VALUE_BYTES)
                    {
                        return Err("Annotation exceeds the editor's size limit.");
                    }
                    Ok(entry)
                })
                .collect::<Result<_, _>>()?,
            next_offset: reply["next_offset"].as_u64().map(|n| n as usize),
            total: reply["total"].as_u64().map_or(rows.len(), |n| n as usize),
        })
    }
}

pub fn reply_message(reply: &Value, fallback: &str) -> String {
    text::label(reply["message"].as_str().unwrap_or(fallback))
}

#[cfg(test)]
mod annotation_tests {
    use super::*;

    #[test]
    fn truncated_values_cannot_become_the_base_of_an_edit() {
        let names = json!({"status":"complete", "revision":7, "entries":[{
            "key":"0x1000", "kind":"function_name", "value":"short", "value_truncated":true
        }]});
        let comments = json!({"status":"complete", "revision":7, "entries":[]});
        assert!(
            FunctionAnnotations::parse(&names, &comments)
                .unwrap_err()
                .contains("truncated")
        );
        assert!(
            AnnotationPage::parse(&names)
                .unwrap_err()
                .contains("truncated")
        );
    }

    #[test]
    fn the_engines_inline_comment_is_left_to_the_views() {
        // Appended after a rename.
        assert_eq!(
            without_inline_comment("  v1 = 0;", "  count = 0;  // starts empty"),
            "  count = 0;"
        );
        // A comment that itself holds the separator is cut at its start.
        assert_eq!(
            without_inline_comment("  v1 = 0;", "  v1 = 0;  // a  // b"),
            "  v1 = 0;"
        );
        // The stored line's own separators stay.
        assert_eq!(
            without_inline_comment("  f(\"  // x\");", "  g(\"  // x\");"),
            "  g(\"  // x\");"
        );
        let line = PseudoLine::parse(&json!({
            "text": "  v1 = 0;",
            "annotated_text": "  v1 = 0;  // note",
            "source": {"address": "0x1000", "size": 4, "bytes": "00000000"},
        }));
        assert_eq!(line.annotated_text, None, "only the comment differed");
        assert_eq!(line.shown(), "  v1 = 0;");
    }

    #[test]
    fn edits_name_the_kind_address_and_variable() {
        let edits = [
            AnnotationEdit {
                kind: VARIABLE_NAME,
                address: 0x1000,
                variable: Some("v1".into()),
                value: Some("count".into()),
            },
            AnnotationEdit {
                kind: GLOBAL_NAME,
                address: 0x9000,
                variable: None,
                value: Some("table".into()),
            },
            AnnotationEdit {
                kind: ADDRESS_COMMENT,
                address: 0x1004,
                variable: None,
                value: None,
            },
        ];
        assert_eq!(edits[0].key(), "0x1000/v1");
        assert_eq!(edits[1].key(), "0x9000");
        let args = annotate_arguments("b", &edits, Some(4)).unwrap();
        assert_eq!(
            args["edits"],
            json!([
                {"kind": "variable_name", "address": "0x1000", "variable": "v1", "value": "count"},
                {"kind": "global_name", "address": "0x9000", "value": "table"},
                {"kind": "address_comment", "address": "0x1004", "op": "remove"},
            ])
        );
        assert_eq!(args["by"], "user");
        assert_eq!(args["expected_revision"], 4);
        assert!(
            annotate_arguments("b", &edits, None).unwrap()["expected_revision"].is_null(),
            "no revision check without a known revision"
        );
        assert_eq!(annotate_arguments("b", &[], Some(1)), None);
    }

    #[test]
    fn annotate_replies_and_listings_parse() {
        assert_eq!(
            AnnotateReply::parse(&json!({"status": "applied", "revision": 5})),
            AnnotateReply::Saved { revision: Some(5) }
        );
        assert_eq!(
            AnnotateReply::parse(&json!({"status": "conflict", "revision": 6})),
            AnnotateReply::Conflict { revision: Some(6) }
        );
        assert_eq!(
            AnnotateReply::parse(&json!({"status": "rejected",
                "errors": [{"index": 0, "message": "v9 is not a parameter or local"}]})),
            AnnotateReply::Failed("v9 is not a parameter or local".into())
        );
        let page = AnnotationPage::parse(&json!({
            "status": "complete", "revision": 9, "total": 3, "next_offset": null,
            "entries": [
                {"kind": "address_comment", "key": "0x1004", "value": "note", "by": "user"},
                {"kind": "variable_name", "key": "0x1000/v1",
                    "value": {"name": "count", "pin": "ab"}, "by": "agent"},
                {"kind": "tag", "key": "seen", "value": true},
            ],
        }))
        .unwrap();
        assert_eq!(page.revision, 9);
        assert_eq!(page.entries[0].address(), Some(0x1004));
        assert_eq!(page.entries[1].variable(), Some((0x1000, "v1")));
        assert_eq!(page.entries[1].address(), None);
        assert_eq!(page.entries[1].value, "count");
        assert_eq!(page.entries[1].pin.as_deref(), Some("ab"));
        assert!(AnnotationPage::parse(&json!({"status": "failed", "message": "x"})).is_err());
        let query = AnnotationQuery {
            kind: Some(ADDRESS_COMMENT),
            ..Default::default()
        };
        let args = query.arguments("b", 256);
        assert_eq!(args["kind"], "address_comment");
        assert_eq!(args["offset"], 256);
        assert!(args["address"].is_null());
    }

    #[test]
    fn the_applied_revision_is_kept_through_a_names_refresh() {
        let reply = |revision: u64, text: &str| {
            json!({"status": "complete", "lines": [{"text": "int f(void)", "annotated_text": text}],
                "decompilation": {"artifact_id": "a"},
                "annotations": {"applied": true, "revision": revision}})
        };
        let mut decompilation = Decompilation::parse(&reply(3, "int g(void)"));
        assert_eq!(decompilation.annotation_revision, Some(3));
        decompilation.refresh_names(Decompilation::parse(&reply(4, "int h(void)")));
        assert_eq!(decompilation.annotation_revision, Some(4));
        assert_eq!(decompilation.lines[0].shown(), "int h(void)");
        let plain = Decompilation::parse(&json!({"status": "complete", "lines": []}));
        assert_eq!(plain.annotation_revision, None);
    }
}
