// theme-lint: 0
//! Answer states the engine reports in structured fields, read tolerantly:
//! `refinement` (a first-pass answer and the call that returns the better
//! one), `graph.unapplied_relocations`, the index summary's status, whole
//! warnings and `name_details`, `decoded_names`, `coverage.limit_hit`, a
//! decompilation's unknowns and a symbol's `demangle_scheme`.
//!
//! Every reader returns `None` (or an empty list) when the field is absent,
//! as with an older engine, and keeps an enum value it does not know as
//! text rather than refusing the reply.

use serde_json::Value;

use super::text;
use super::tools::{Status, parse_address};

/// The engine's default `budget_ms`: a `retry` leaves out a smaller one.
pub const DEFAULT_BUDGET_MS: u64 = 2000;

// ---------------------------------------------------------------- refinement

/// `refinement.state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RefinementState {
    /// The call's budget ended before the second pass could answer.
    Pending,
    /// The second pass ran within the budget and produced no answer.
    Failed,
    /// A state this version does not know, as the engine spelled it.
    Other(String),
}

impl RefinementState {
    pub fn label(&self) -> &str {
        match self {
            RefinementState::Pending => "pending",
            RefinementState::Failed => "failed",
            RefinementState::Other(state) => state,
        }
    }
}

/// A `decompile` answer's `refinement`: the answer is the first pass alone
/// and a repeat of the call has more.
#[derive(Debug, Clone, PartialEq)]
pub struct Refinement {
    pub state: RefinementState,
    pub bounded_by: Option<String>,
    /// Whether a function index existed when the budget ended.
    pub index_stored: Option<bool>,
    /// What a repeat adds (`function`, `index`, `declaration_types`).
    pub pending: Vec<String>,
    pub budget_ms: Option<u64>,
    pub elapsed_ms: Option<u64>,
    pub retryable: bool,
    /// The call the engine names for the repeat: `retry.tool` and
    /// `retry.arguments`.
    pub retry: Option<(String, Value)>,
    pub message: Option<String>,
}

impl Refinement {
    /// The `refinement` of `reply`; `None` when it has none (an answer
    /// without it lacks nothing).
    pub fn parse(reply: &Value) -> Option<Refinement> {
        let block = reply.get("refinement")?.as_object()?;
        let field = |key: &str| block.get(key).unwrap_or(&Value::Null);
        let state = match field("state").as_str() {
            Some("pending") => RefinementState::Pending,
            Some("failed") => RefinementState::Failed,
            Some(other) => RefinementState::Other(text::label(other)),
            None => RefinementState::Other("unknown".into()),
        };
        let retry = field("retry")["tool"]
            .as_str()
            .filter(|tool| !tool.is_empty())
            .zip(Some(&field("retry")["arguments"]))
            .filter(|(_, arguments)| arguments.is_object())
            .map(|(tool, arguments)| (tool.to_owned(), arguments.clone()));
        Some(Refinement {
            retryable: field("retryable")
                .as_bool()
                .unwrap_or(state == RefinementState::Pending),
            state,
            bounded_by: field("bounded_by").as_str().map(text::label),
            index_stored: field("index_stored").as_bool(),
            pending: field("pending")
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .map(text::label)
                .collect(),
            budget_ms: field("budget_ms").as_u64(),
            elapsed_ms: field("elapsed_ms").as_u64(),
            retry,
            message: field("message").as_str().map(text::line),
        })
    }

    /// The call to repeat for the answer with the detail: the engine's
    /// `retry` when it is a `decompile` of this binary, else `own` (the
    /// call that was made) without a `budget_ms` under the default, which
    /// is what the engine's `retry` is.
    pub fn retry_call(&self, binary_id: &str, own: &Value) -> (String, Value) {
        if let Some((tool, arguments)) = &self.retry
            && tool == "decompile"
            && arguments["binary_id"].as_str() == Some(binary_id)
            && arguments.get("path").is_none()
        {
            return (tool.clone(), arguments.clone());
        }
        let mut arguments = own.clone();
        if arguments["budget_ms"]
            .as_u64()
            .is_some_and(|ms| ms < DEFAULT_BUDGET_MS)
            && let Some(map) = arguments.as_object_mut()
        {
            map.remove("budget_ms");
        }
        ("decompile".into(), arguments)
    }

    /// "function row, index summary, declaration types".
    pub fn pending_label(&self) -> String {
        self.pending
            .iter()
            .map(|item| match item.as_str() {
                "function" => "the function row (name and its source)".to_owned(),
                "index" => "the index summary".to_owned(),
                "declaration_types" => "the declaration's types from the symbol".to_owned(),
                other => other.replace('_', " "),
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

// ---------------------------------------------------- unapplied relocations

/// One relocation site of a function that the object layout did not apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelocationSite {
    /// `R_ARM_THM_JUMP8 (103)`, or `type 250`.
    pub kind: String,
    pub address: Option<u64>,
    /// The instruction that loads the site (a literal-pool word).
    pub loaded_by: Option<u64>,
}

/// `graph.unapplied_relocations` of a decompile answer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnappliedRelocations {
    /// The sites the engine listed (it lists the first few).
    pub sites: Vec<RelocationSite>,
    /// How many sites the function has, when the engine says.
    pub count: Option<usize>,
    /// The engine's list was cut (`; ...`).
    pub more: bool,
    /// The engine's explanation, whole.
    pub text: String,
}

impl UnappliedRelocations {
    /// From the field as a sentence (`... : TYPE (N) at 0x…; …`), a list of
    /// site objects, or an object holding such a list.
    pub fn parse(value: &Value) -> Option<UnappliedRelocations> {
        match value {
            Value::String(sentence) if !sentence.trim().is_empty() => {
                Some(Self::from_text(sentence))
            }
            Value::Array(rows) if !rows.is_empty() => Some(UnappliedRelocations {
                sites: rows.iter().filter_map(site_from_object).collect(),
                count: Some(rows.len()),
                more: false,
                text: String::new(),
            }),
            Value::Object(map) => {
                let rows = map.get("sites").and_then(Value::as_array);
                let sentence = ["message", "note", "warning", "text"]
                    .iter()
                    .find_map(|key| map.get(*key).and_then(Value::as_str));
                if rows.is_none() && sentence.is_none() {
                    return None;
                }
                let mut parsed = sentence.map(Self::from_text).unwrap_or_default();
                if let Some(rows) = rows {
                    parsed.sites = rows.iter().filter_map(site_from_object).collect();
                }
                parsed.count = map
                    .get("count")
                    .or_else(|| map.get("total"))
                    .and_then(Value::as_u64)
                    .map(|count| count as usize)
                    .or(parsed.count);
                parsed.more |= map.get("truncated").and_then(Value::as_bool) == Some(true);
                Some(parsed)
            }
            _ => None,
        }
    }

    fn from_text(sentence: &str) -> UnappliedRelocations {
        let mut parsed = UnappliedRelocations {
            text: text::line(sentence),
            ..Default::default()
        };
        parsed.count = sentence
            .split(" relocation site")
            .next()
            .filter(|head| head.len() < sentence.len())
            .and_then(|head| head.rsplit(' ').next())
            .and_then(|count| count.parse().ok());
        let Some((_, list)) = sentence.rsplit_once(": ") else {
            return parsed;
        };
        for item in list.split(';').map(str::trim) {
            if item == "..." || item == "…" {
                parsed.more = true;
                continue;
            }
            let Some((kind, rest)) = item.split_once(" at 0x") else {
                continue;
            };
            let (site, loaded) = match rest.split_once(", loaded by the instruction at 0x") {
                Some((site, loaded)) => (site, Some(loaded)),
                None => (rest, None),
            };
            let hex = |digits: &str| {
                let end = digits
                    .find(|c: char| !c.is_ascii_hexdigit())
                    .unwrap_or(digits.len());
                u64::from_str_radix(&digits[..end], 16).ok()
            };
            let Some(address) = hex(site) else {
                continue;
            };
            parsed.sites.push(RelocationSite {
                kind: text::label(kind.trim()),
                address: Some(address),
                loaded_by: loaded.and_then(hex),
            });
        }
        if parsed.sites.is_empty() {
            parsed.more = false;
        }
        parsed
    }

    /// Sites the function has beyond the listed ones, when known.
    pub fn unlisted(&self) -> Option<usize> {
        self.count
            .map(|count| count.saturating_sub(self.sites.len()))
            .filter(|rest| *rest > 0)
    }
}

fn site_from_object(row: &Value) -> Option<RelocationSite> {
    let kind = ["type", "kind", "name", "relocation"]
        .iter()
        .find_map(|key| match &row[*key] {
            Value::String(name) => Some(text::label(name)),
            Value::Number(number) => Some(format!("type {number}")),
            _ => None,
        });
    let address = ["address", "site"]
        .iter()
        .find_map(|key| parse_address(&row[*key]));
    if kind.is_none() && address.is_none() {
        return None;
    }
    Some(RelocationSite {
        kind: kind.unwrap_or_else(|| "unknown type".into()),
        address,
        loaded_by: ["loaded_by", "instruction"]
            .iter()
            .find_map(|key| parse_address(&row[*key])),
    })
}

// --------------------------------------------------------------------- index

/// A `{state, note}` record (`index.name_details`, `decoded_names`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateNote {
    /// `bounded`, or a state this version does not know.
    pub state: String,
    pub note: Option<String>,
}

impl StateNote {
    pub fn parse(value: &Value) -> Option<StateNote> {
        let map = value.as_object()?;
        let state = map.get("state").and_then(Value::as_str)?;
        Some(StateNote {
            state: text::label(state),
            note: ["note", "warning", "message"]
                .iter()
                .find_map(|key| map.get(*key).and_then(Value::as_str))
                .map(text::line),
        })
    }

    pub fn is_bounded(&self) -> bool {
        self.state == "bounded"
    }
}

/// What the index summary of an answer (`index`) says beyond its rows.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct IndexState {
    /// `index.status`: `complete`, `partial`, `unsupported`, ... `Missing`
    /// when the answer has no summary.
    pub status: Status,
    /// Every warning and reason of `index.completeness`, each whole.
    pub warnings: Vec<String>,
    /// `index.name_details`: the decoding of C++ names was bounded.
    pub name_details: Option<StateNote>,
}

impl IndexState {
    pub fn parse(reply: &Value) -> IndexState {
        let index = match &reply["index"] {
            Value::Object(_) => &reply["index"],
            _ => &reply["function_index"],
        };
        IndexState {
            status: Status::parse(&index["status"]),
            warnings: index_warnings(index),
            name_details: StateNote::parse(&index["name_details"]),
        }
    }
}

/// One line per reason of `index.completeness.reasons`, never cut short of
/// a rendered line's cap.
fn index_warnings(index: &Value) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let reasons = index["completeness"]["reasons"].as_array();
    for reason in reasons.into_iter().flatten() {
        let line = match reason {
            Value::String(reason) => reason.clone(),
            Value::Object(map) => {
                let get = |key: &str| map.get(key).and_then(Value::as_str);
                let kind = get("reason").or_else(|| get("kind")).unwrap_or("reason");
                match (get("warning"), map.get("bytes").and_then(Value::as_u64)) {
                    (Some(warning), _) if kind == "warning" => warning.to_owned(),
                    (Some(warning), _) => format!("{}: {warning}", kind.replace('_', " ")),
                    (None, bytes) => {
                        let mut line = kind.replace('_', " ");
                        if let Some(bytes) = bytes {
                            line.push_str(&format!(
                                " ({} bytes)",
                                crate::theme::text::grouped(bytes)
                            ));
                        }
                        if let Some(why) = get("why").or_else(|| get("note")) {
                            line.push_str(": ");
                            line.push_str(why);
                        }
                        line
                    }
                }
            }
            _ => continue,
        };
        let line = text::line(&line);
        if !line.is_empty() && !out.contains(&line) {
            out.push(line);
        }
    }
    out
}

/// The first `limit` characters of `warning` for a tooltip, cut at a word
/// with an ellipsis.
pub fn short(warning: &str, limit: usize) -> String {
    if warning.chars().count() <= limit {
        return warning.to_owned();
    }
    let cut: String = warning.chars().take(limit).collect();
    let cut = cut.rsplit_once(' ').map_or(cut.as_str(), |(head, _)| head);
    format!("{}…", cut.trim_end_matches([',', ';', ':', '(']))
}

// ----------------------------------------------------------------- limit hit

/// `coverage.limit_hit` of a reference answer: the bound that stopped the
/// index build, so the rows are limited.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimitHit {
    /// `graphs`, `instructions`, `references`, or a bound this version
    /// does not know.
    pub limit: String,
    pub value: Option<u64>,
    pub hard_cap: Option<u64>,
    /// The `build_reference_index` parameter that raises the bound.
    pub parameter: Option<String>,
}

impl LimitHit {
    /// From the answer's own `coverage`, or the coverage of the index
    /// summary it carries.
    pub fn parse(reply: &Value) -> Option<LimitHit> {
        let hit = [
            &reply["coverage"]["limit_hit"],
            &reply["reference_index"]["coverage"]["limit_hit"],
            &reply["index"]["coverage"]["limit_hit"],
            &reply["reference_index"]["limit_hit"],
        ]
        .into_iter()
        .find(|hit| hit.is_object())?;
        let limit = match &hit["limit"] {
            Value::String(limit) => text::label(limit),
            Value::Null => "a bound".to_owned(),
            other => text::label(&other.to_string()),
        };
        Some(LimitHit {
            limit,
            value: hit["value"].as_u64(),
            hard_cap: hit["hard_cap"].as_u64(),
            parameter: hit["mcp_parameter"].as_str().map(text::label),
        })
    }

    /// One sentence for the pane: which bound, its value, and what raises
    /// it.
    pub fn describe(&self) -> String {
        let grouped = crate::theme::text::grouped;
        let mut line = format!(
            "Results are limited: the reference index stopped at its bound on {}",
            self.limit.replace('_', " ")
        );
        if let Some(value) = self.value {
            line.push_str(&format!(" ({})", grouped(value)));
        }
        line.push('.');
        match (&self.parameter, self.hard_cap) {
            (_, Some(cap)) if self.value.is_some_and(|value| value >= cap) => {
                line.push_str(" The bound is at its largest value.");
            }
            (Some(parameter), Some(cap)) => line.push_str(&format!(
                " Building it again with a higher {parameter} (at most {}) indexes the rest.",
                grouped(cap)
            )),
            (Some(parameter), None) => line.push_str(&format!(
                " Building it again with a higher {parameter} indexes the rest."
            )),
            (None, _) => {}
        }
        line
    }
}

// ------------------------------------------------------------------ unknowns

/// Unresolved effects of a pinned decompilation, the reasons it is partial
/// (`decompilation.unknown_count` in a `decompile` answer, the rows from
/// `read_decompilation_diagnostics`). The desktop reads the first
/// [`Unknowns::READ`] once per decompilation, never per listed function.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Unknowns {
    /// The rows read, in the engine's order.
    pub rows: Vec<Unknown>,
    /// How many the decompilation has: the saved `unknown_count` and the
    /// `omitted_unknowns` the engine did not save.
    pub total: usize,
    /// The rows could not be read: why.
    pub error: Option<String>,
}

/// One unresolved effect: the instruction it starts at, when the engine
/// records one, and the reason in the engine's words.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unknown {
    pub address: Option<u64>,
    pub reason: String,
}

impl Unknowns {
    /// Rows read with the decompilation (one diagnostics page).
    pub const READ: usize = 8;
    /// Rows the status badge's hover names before "and N more".
    pub const HOVER: usize = 4;

    /// `read_decompilation_diagnostics` arguments for the first page.
    pub fn arguments(binary_id: &str, address: u64, artifact_id: &str) -> Value {
        serde_json::json!({
            "binary_id": binary_id,
            "address": super::tools::hex(address),
            "artifact_id": artifact_id,
            "offset": 0,
            "limit": Self::READ,
        })
    }

    /// The rows of a diagnostics page. `count` is the decompile answer's
    /// `unknown_count`, used when the page does not repeat it.
    pub fn parse(reply: &Value, count: usize) -> Result<Unknowns, String> {
        let rows = reply["unknowns"]
            .as_array()
            .ok_or("The diagnostics answer has no unknowns list.")?;
        let rows: Vec<Unknown> = rows
            .iter()
            .take(Self::READ)
            .filter_map(|row| {
                let reason = row["reason"].as_str().map(text::line)?;
                Some(Unknown {
                    address: parse_address(&row["address"]),
                    reason,
                })
            })
            .collect();
        let saved = reply["unknown_count"]
            .as_u64()
            .map_or(count, |n| n as usize);
        let omitted = reply["omitted_unknowns"].as_u64().unwrap_or(0) as usize;
        Ok(Unknowns {
            total: saved.saturating_add(omitted).max(rows.len()),
            rows,
            error: None,
        })
    }

    /// The rows were not read: the count stands, with the reason.
    pub fn failed(count: usize, message: &str) -> Unknowns {
        Unknowns {
            rows: Vec::new(),
            total: count,
            error: Some(text::line(message)),
        }
    }

    /// Unknowns the decompilation has beyond `shown` rows.
    pub fn more(&self, shown: usize) -> usize {
        self.total.saturating_sub(shown.min(self.rows.len()))
    }

    /// One line per row, at most `limit`, "address: reason" where the
    /// engine gives an address, then "and N more" for the rest. Empty when
    /// no row was read.
    pub fn lines(&self, limit: usize) -> Vec<String> {
        let mut lines: Vec<String> = self
            .rows
            .iter()
            .take(limit)
            .map(|row| match row.address {
                Some(address) => format!("{}: {}", super::tools::hex(address), row.reason),
                None => row.reason.clone(),
            })
            .collect();
        let more = self.more(lines.len());
        if more > 0 && !lines.is_empty() {
            lines.push(format!("and {more} more"));
        }
        lines
    }
}

// ----------------------------------------------------------- demangle scheme

/// A symbol's `demangle_scheme` in words: how much of the name the
/// engine's `demangled` holds.
pub fn demangle_scheme_label(scheme: &str) -> String {
    match scheme {
        "itanium" => "Itanium C++, decoded in full".into(),
        "itanium_name_only" => "Itanium C++, name only (no parameter types)".into(),
        "rust_legacy" => "Rust (legacy mangling)".into(),
        "rust_v0" => "Rust (v0 mangling)".into(),
        "msvc" => "MSVC C++".into(),
        "swift" => "Swift".into(),
        other => text::label(other).replace('_', " "),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn refinement_reads_the_documented_shape_and_survives_other_shapes() {
        let reply = json!({"status": "complete", "refinement": {
            "state": "pending", "bounded_by": "budget_ms", "index_stored": true,
            "budget_ms": 1, "elapsed_ms": 188, "retryable": true,
            "pending": ["function", "index", "declaration_types"],
            "retry": {"tool": "decompile", "arguments": {"binary_id": "b", "address": "0x4ac"}},
            "message": "This call's budget ended."
        }});
        let refinement = Refinement::parse(&reply).unwrap();
        assert_eq!(refinement.state, RefinementState::Pending);
        assert_eq!(refinement.index_stored, Some(true));
        assert_eq!(refinement.pending.len(), 3);
        assert!(refinement.retryable);
        assert_eq!(refinement.budget_ms, Some(1));
        assert!(refinement.pending_label().contains("index summary"));
        // The engine's retry is used for this binary only.
        let own = json!({"binary_id": "b", "address": "0x4ac", "budget_ms": 15000});
        assert_eq!(refinement.retry_call("b", &own).1["address"], "0x4ac");
        assert!(
            refinement
                .retry_call("b", &own)
                .1
                .get("budget_ms")
                .is_none()
        );
        assert_eq!(refinement.retry_call("other", &own).1, own);
        // A budget under the default is left out of our own repeat.
        let low = json!({"binary_id": "x", "address": "0x1", "budget_ms": 5});
        assert!(
            refinement
                .retry_call("x", &low)
                .1
                .get("budget_ms")
                .is_none()
        );

        assert!(Refinement::parse(&json!({"status": "complete"})).is_none());
        assert!(Refinement::parse(&json!({"refinement": null})).is_none());
        assert!(Refinement::parse(&json!({"refinement": "soon"})).is_none());
        let failed = Refinement::parse(&json!({"refinement": {"state": "failed"}})).unwrap();
        assert_eq!(failed.state, RefinementState::Failed);
        assert!(!failed.retryable);
        assert!(failed.retry.is_none());
        let unknown =
            Refinement::parse(&json!({"refinement": {"state": "queued", "retry": 4}})).unwrap();
        assert_eq!(unknown.state, RefinementState::Other("queued".into()));
        assert_eq!(unknown.state.label(), "queued");
        let bare = Refinement::parse(&json!({"refinement": {}})).unwrap();
        assert_eq!(bare.state.label(), "unknown");
    }

    #[test]
    fn unapplied_relocations_list_each_site() {
        let sentence = "unapplied relocations: 6 relocation sites of this function were not \
            applied by the object layout, so what is read there is the object's stored bytes \
            (or the marker or trap the layout wrote for a branch), not a linked target or \
            address: R_ARM_THM_JUMP8 (103) at 0x10014; type 250 at 0x10020, loaded by the \
            instruction at 0x10018; R_ARM_CALL (28) at 0x1002c; R_ARM_JUMP24 (29) at 0x10030; ...";
        let parsed = UnappliedRelocations::parse(&json!(sentence)).unwrap();
        assert_eq!(parsed.count, Some(6));
        assert_eq!(parsed.sites.len(), 4);
        assert!(parsed.more);
        assert_eq!(parsed.unlisted(), Some(2));
        assert_eq!(parsed.sites[0].kind, "R_ARM_THM_JUMP8 (103)");
        assert_eq!(parsed.sites[0].address, Some(0x10014));
        assert_eq!(parsed.sites[1].kind, "type 250");
        assert_eq!(parsed.sites[1].loaded_by, Some(0x10018));
        assert!(parsed.text.starts_with("unapplied relocations"));

        // The layout that does not list its sites: the sentence alone.
        let unlisted = UnappliedRelocations::parse(&json!(
            "unapplied relocations: relocations of this object's code were not applied and \
             the layout does not list every site: any instruction of this function may hold \
             or load the object's stored bytes, not a linked value"
        ))
        .unwrap();
        assert!(unlisted.sites.is_empty() && !unlisted.more && unlisted.count.is_none());

        // Structured shapes a later engine could send.
        let rows = json!([{"type": "R_ARM_ABS32", "address": "0x20"}, {"type": 7, "site": 64}]);
        let parsed = UnappliedRelocations::parse(&rows).unwrap();
        assert_eq!(parsed.sites[0].address, Some(0x20));
        assert_eq!(parsed.sites[1].kind, "type 7");
        let object = json!({"count": 9, "sites": [{"kind": "R_X", "address": "0x8"}], "note": "n"});
        let parsed = UnappliedRelocations::parse(&object).unwrap();
        assert_eq!((parsed.count, parsed.sites.len()), (Some(9), 1));
        for absent in [json!(null), json!(""), json!([]), json!(3), json!({})] {
            assert!(UnappliedRelocations::parse(&absent).is_none(), "{absent}");
        }
    }

    #[test]
    fn index_state_keeps_every_warning_whole_and_the_real_status() {
        let long = "w".repeat(900);
        let reply = json!({"status": "partial", "index": {
            "status": "unsupported",
            "completeness": {"state": "unsupported", "reasons": [
                {"reason": "warning", "warning": long},
                {"reason": "warning", "warning": "2 relocations were not applied"},
                {"reason": "unreached_executable_bytes", "bytes": 4084, "why": "padding"},
                "plain reason", 7,
                {"reason": "warning", "warning": "2 relocations were not applied"}
            ]},
            "name_details": {"state": "bounded", "warning": "decoded until the bound"}
        }});
        let index = IndexState::parse(&reply);
        assert_eq!(index.status, Status::Unsupported);
        assert_eq!(index.warnings.len(), 4);
        assert_eq!(index.warnings[0].len(), 900);
        assert_eq!(
            index.warnings[2],
            "unreached executable bytes (4,084 bytes): padding"
        );
        let details = index.name_details.unwrap();
        assert!(details.is_bounded());
        assert_eq!(details.note.as_deref(), Some("decoded until the bound"));

        let older = IndexState::parse(&json!({"status": "complete"}));
        assert_eq!(older, IndexState::default());
        let odd = IndexState::parse(&json!({"index": {"status": "resting", "name_details": 1}}));
        assert_eq!(odd.status.label(), "resting");
        assert!(odd.name_details.is_none());
        assert!(StateNote::parse(&json!({"note": "no state"})).is_none());
        let other = StateNote::parse(&json!({"state": "sampled"})).unwrap();
        assert!(!other.is_bounded());
    }

    #[test]
    fn short_cuts_at_a_word() {
        assert_eq!(short("abc def", 20), "abc def");
        assert_eq!(
            short("relocatable arm ELF object (layout", 30),
            "relocatable arm ELF object…"
        );
    }

    #[test]
    fn limit_hit_names_the_bound_and_its_value() {
        let reply = json!({"coverage": {"budget_limited": true, "limit_hit": {
            "limit": "graphs", "value": 262144, "hard_cap": 1048576,
            "cli_option": "--max-graphs", "mcp_parameter": "max_graphs"}}});
        let hit = LimitHit::parse(&reply).unwrap();
        assert_eq!(hit.limit, "graphs");
        assert_eq!(
            hit.describe(),
            "Results are limited: the reference index stopped at its bound on graphs \
             (262,144). Building it again with a higher max_graphs (at most 1,048,576) \
             indexes the rest."
        );
        let nested = json!({"reference_index": {"coverage": {"limit_hit": {
            "limit": "table_rows", "value": 8, "hard_cap": 8}}}});
        let hit = LimitHit::parse(&nested).unwrap();
        assert!(
            hit.describe()
                .contains("bound on table rows (8). The bound is at its largest")
        );
        let stored = json!({"coverage": {"limit_hit": {"limit": "graphs", "value": 2}}});
        assert!(
            LimitHit::parse(&stored)
                .unwrap()
                .describe()
                .ends_with("(2).")
        );
        let odd = json!({"coverage": {"limit_hit": {"limit": 4}}});
        assert_eq!(LimitHit::parse(&odd).unwrap().limit, "4");
        for absent in [
            json!({}),
            json!({"coverage": {"limit_hit": null}}),
            json!({"coverage": 1}),
        ] {
            assert!(LimitHit::parse(&absent).is_none());
        }
    }

    #[test]
    fn demangle_schemes_read_as_words() {
        assert!(demangle_scheme_label("itanium_name_only").contains("name only"));
        assert_eq!(demangle_scheme_label("d_lang"), "d lang");
    }
}
