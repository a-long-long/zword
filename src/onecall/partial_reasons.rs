//! Why a decompilation is partial, for the answer of `decompile`.
//!
//! The decompiler saves a reason for each gap it leaves. This module puts
//! them in the answer: one row for each kind of reason, with how often it
//! applies and where first, so that no answer says `partial` and nothing
//! more. The gaps with a field of their own in `decompilation` (a landing
//! pad that is not shown, a part of another function) come first, then the
//! reasons with a code.

use std::{collections::HashMap, path::Path};

use serde_json::{Value, json};

use super::{Session, hex};
use crate::{
    decomp_store,
    decompile::{ReasonCode, Unknown, pipeline},
    store,
};

/// Most kinds of reasons an answer names. It says how many there are.
const MAX_REASONS: usize = 6;
/// Most characters of one reason. Those of today's decompiler are shorter;
/// an old saved one can quote its whole list of issues.
const MAX_REASON_CHARS: usize = 240;
/// What the decompiler saves for a graph with gaps. The graph's own warnings
/// say which gaps, and stand in its place.
const GRAPH_PARTIAL: &str = "source IR coverage is partial";

struct Reason {
    text: String,
    code: Option<ReasonCode>,
    at: Option<u64>,
    count: usize,
}

/// `partial_reasons` of the answer for the decompilation `artifact_id`, whose
/// `decompilation` object is built.
pub(super) fn of(
    session: &Session<'_>,
    entry: u64,
    decompilation: &Value,
    artifact_id: &str,
    graph_artifact_id: &str,
) -> Value {
    let (saved, warnings) = saved(
        session.root,
        session.binary_id,
        entry,
        artifact_id,
        graph_artifact_id,
    );
    json!({"decompilation": completeness(named(decompilation), saved, &warnings)})
}

/// The reasons saved with a decompilation, and the warnings of its graph
/// where one of them says that the graph has gaps.
fn saved(
    root: &Path,
    binary: &str,
    entry: u64,
    artifact_id: &str,
    graph_artifact_id: &str,
) -> (Vec<Unknown>, Vec<String>) {
    let saved = decomp_store::read_decompilation_diagnostics(root, binary, entry, artifact_id)
        .unwrap_or_else(|_| {
            vec![Unknown {
                address: None,
                reason: "the saved reasons could not be read".to_owned(),
                code: None,
            }]
        });
    let warnings = if saved.iter().any(|saved| saved.reason == GRAPH_PARTIAL) {
        store::graph_warnings(root, binary, entry, graph_artifact_id).unwrap_or_default()
    } else {
        Vec::new()
    };
    (saved, warnings)
}

/// Take [`ReasonCode::ParameterOrder`] back from an `answer` whose header is a
/// declaration with every parameter: that says how they follow each other.
/// Every other reason stays, and without one the decompilation is complete.
/// Returns whether the answer had that reason.
pub(crate) fn order_is_declared(root: &Path, binary: &str, answer: &mut Value) -> bool {
    let coded = answer["partial_reasons"]["decompilation"]["reasons"]
        .as_array()
        .is_some_and(|rows| rows.iter().any(|row| !row["code"].is_null()));
    let entry = answer["address"]
        .as_str()
        .and_then(|address| u64::from_str_radix(address.strip_prefix("0x")?, 16).ok());
    let decompilation = &answer["decompilation"];
    let (true, Some(entry), Some(artifact), Some(graph)) = (
        coded,
        entry,
        decompilation["artifact_id"].as_str(),
        decompilation["graph_artifact_id"].as_str(),
    ) else {
        return false;
    };
    let (mut saved, warnings) = saved(root, binary, entry, artifact, graph);
    let all = saved.len();
    saved.retain(|unknown| unknown.code != Some(ReasonCode::ParameterOrder));
    let answered = all - saved.len();
    if answered == 0 {
        return false;
    }
    let count = decompilation["unknown_count"].as_u64().unwrap_or(0);
    let rest = (!saved.is_empty()).then(|| completeness(named(decompilation), saved, &warnings));
    answer["decompilation"]["unknown_count"] = json!(count.saturating_sub(answered as u64));
    if let Some(rest) = rest {
        answer["partial_reasons"]["decompilation"] = rest;
        return true;
    }
    for key in ["status", "ssa_status"] {
        answer["decompilation"][key] = json!("complete");
    }
    if answer["decompilation"]["ir_status"] == "complete" && answer["graph"]["status"] == "complete"
    {
        answer["analysis_status"] = json!("complete");
    }
    // Another source of the answer may be partial for itself.
    if let Some(reasons) = answer["partial_reasons"].as_object_mut() {
        reasons.remove("decompilation");
        if reasons.is_empty() {
            answer["status"] = json!("complete");
            if let Some(answer) = answer.as_object_mut() {
                answer.remove("partial_reasons");
            }
        }
    }
    true
}

/// The reasons that have a field of their own in `decompilation`.
fn named(decompilation: &Value) -> Vec<Value> {
    [
        ("function_end", "paths"),
        ("landing_pads", "not_shown"),
        ("x87_result", "return"),
        ("unwind_part", "part_of"),
    ]
    .into_iter()
    .filter_map(|(key, value)| {
        let found = decompilation.get(key)?;
        (key != "landing_pads" || found[value] != 0)
            .then(|| json!({"reason": key, value: found[value], "why": found["note"]}))
    })
    .collect()
}

/// Whether the row `named` says what the saved `reason` says.
fn says(named: &Value, reason: &str) -> bool {
    match named["reason"].as_str() {
        Some("function_end") => reason.starts_with(crate::analysis::FUNCTION_END_WARNING_PREFIX),
        Some("landing_pads") => {
            reason.contains("landing pad")
                && reason.contains(" not shown")
                && !reason.starts_with("in a")
        }
        Some("x87_result") => {
            reason.starts_with("the long double result ") && reason.ends_with(" is not shown")
        }
        Some("unwind_part") => reason.starts_with("unwind part of "),
        _ => false,
    }
}

fn completeness(mut rows: Vec<Value>, saved: Vec<Unknown>, warnings: &[String]) -> Value {
    let mut reasons: Vec<Reason> = Vec::new();
    let mut kinds: HashMap<String, usize> = HashMap::new();
    let mut add = |text: String, code: Option<ReasonCode>, at: Option<u64>| {
        if rows.iter().any(|row| says(row, &text)) {
            return;
        }
        if let Some(&kind) = kinds.get(&text) {
            reasons[kind].count += 1;
            return;
        }
        kinds.insert(text.clone(), reasons.len());
        reasons.push(Reason {
            text,
            code,
            at,
            count: 1,
        });
    };
    for Unknown {
        address,
        reason,
        code,
    } in saved
    {
        if reason != GRAPH_PARTIAL {
            add(reason, code, address);
        }
    }
    for warning in warnings
        .iter()
        .filter(|warning| pipeline::leaves_gap(warning))
    {
        let (text, at) = without_address(warning);
        add(text, None, at);
    }
    // One with a code is always shown.
    reasons.sort_by_key(|reason| reason.code.is_none());
    if rows.is_empty() && reasons.is_empty() {
        // Nothing says more than the status itself.
        reasons.push(Reason {
            text: GRAPH_PARTIAL.to_owned(),
            code: None,
            at: None,
            count: 1,
        });
    }
    let kinds = rows.len() + reasons.len();
    let room = MAX_REASONS.saturating_sub(rows.len());
    rows.extend(reasons.into_iter().take(room).map(|reason| {
        let mut text = reason.text;
        if let Some((end, _)) = text.char_indices().nth(MAX_REASON_CHARS) {
            text.truncate(end);
            text.push_str("...");
        }
        let mut row = json!({"reason": text});
        if let Some(code) = reason.code {
            row["code"] = json!(code);
        }
        if reason.count > 1 {
            row["count"] = json!(reason.count);
        }
        if let Some(at) = reason.at {
            row["at"] = json!(hex(at));
        }
        row
    }));
    let mut out = json!({"state": "incomplete"});
    if rows.len() < kinds {
        out["reasons_shown"] = json!(format!("{} of {kinds}", rows.len()));
    }
    out["reasons"] = Value::Array(rows);
    out
}

/// A graph warning without the first address it names, so that the same gap
/// at several places is one kind, and that address.
fn without_address(warning: &str) -> (String, Option<u64>) {
    const AT: &str = " at 0x";
    let found = warning.find(AT).and_then(|at| {
        let digits = &warning[at + AT.len()..];
        let end = digits
            .find(|c: char| !c.is_ascii_hexdigit())
            .unwrap_or(digits.len());
        let address = u64::from_str_radix(&digits[..end], 16).ok()?;
        Some((format!("{}{}", &warning[..at], &digits[end..]), address))
    });
    match found {
        Some((text, address)) => (text, Some(address)),
        None => (warning.to_owned(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unknown(address: Option<u64>, reason: &str) -> Unknown {
        Unknown {
            address,
            reason: reason.to_owned(),
            code: None,
        }
    }

    #[test]
    fn each_kind_of_reason_is_one_row_with_its_count_and_first_place() {
        let saved = vec![
            unknown(None, GRAPH_PARTIAL),
            unknown(
                Some(0x10),
                "instruction is not modeled; its results are unknown",
            ),
            unknown(
                Some(0x20),
                "instruction is not modeled; its results are unknown",
            ),
            unknown(None, "2 unknown values are read"),
        ];
        let warnings = [
            "noreturn: call at 0x5 to 0x6: it does not return".to_owned(),
            "ARM32 control flow at 0x30 reaches data or changes mode".to_owned(),
            "ARM32 control flow at 0x40 reaches data or changes mode".to_owned(),
        ];
        assert_eq!(
            completeness(Vec::new(), saved, &warnings),
            json!({
                "state": "incomplete",
                "reasons": [
                    {
                        "reason": "instruction is not modeled; its results are unknown",
                        "count": 2,
                        "at": "0x10",
                    },
                    {"reason": "2 unknown values are read"},
                    {
                        "reason": "ARM32 control flow reaches data or changes mode",
                        "count": 2,
                        "at": "0x30",
                    },
                ],
            })
        );
    }

    #[test]
    fn a_reason_with_a_field_of_its_own_is_said_once() {
        let decompilation = json!({
            "landing_pads": {"not_shown": 2, "note": "pads"},
            "x87_result": {"return": "0x40105e", "note": "st(0)"},
        });
        let saved = vec![
            unknown(
                Some(0x40105e),
                "the long double result the return at 0x40105e leaves in st(0) is not shown",
            ),
            unknown(
                Some(0x401008),
                "2 landing pads not shown: code the unwinder enters when a call raises (the exception table)",
            ),
            unknown(
                Some(0x401010),
                "in a landing pad: the long double result the return at 0x401010 leaves in st(0) is not shown",
            ),
        ];
        let reasons = completeness(named(&decompilation), saved, &[]);
        assert_eq!(
            reasons["reasons"],
            json!([
                {"reason": "landing_pads", "not_shown": 2, "why": "pads"},
                {"reason": "x87_result", "return": "0x40105e", "why": "st(0)"},
                {
                    "reason": "in a landing pad: the long double result the return at 0x401010 leaves in st(0) is not shown",
                    "at": "0x401010",
                },
            ])
        );
        // Landing pads that are all shown are no reason.
        let shown = json!({"landing_pads": {"not_shown": 0, "shown": 1}});
        assert!(named(&shown).is_empty());
    }

    /// The order of the parameters is the one reason a declaration answers,
    /// so the answer always has it.
    #[test]
    fn a_reason_with_a_code_comes_first() {
        let mut saved: Vec<_> = (0..9)
            .map(|kind| unknown(None, &format!("reason {kind}")))
            .collect();
        saved.push(Unknown {
            code: Some(ReasonCode::ParameterOrder),
            ..unknown(None, "the order")
        });
        let reasons = completeness(Vec::new(), saved, &[]);
        assert_eq!(reasons["reasons_shown"], "6 of 10");
        assert_eq!(
            reasons["reasons"][0],
            json!({"reason": "the order", "code": "parameter_order"})
        );
        assert_eq!(reasons["reasons"][1], json!({"reason": "reason 0"}));
    }

    #[test]
    fn many_reasons_are_counted_and_none_is_an_answer_without_one() {
        let saved = (0..9)
            .map(|kind| unknown(None, &format!("reason {kind}")))
            .collect();
        let reasons = completeness(Vec::new(), saved, &[]);
        assert_eq!(reasons["reasons_shown"], "6 of 9");
        assert_eq!(reasons["reasons"].as_array().map(Vec::len), Some(6));
        let long = completeness(Vec::new(), vec![unknown(None, &"é".repeat(5000))], &[]);
        let text = long["reasons"][0]["reason"].as_str().unwrap_or_default();
        assert_eq!(text.chars().count(), MAX_REASON_CHARS + 3);
        for saved in [Vec::new(), vec![unknown(None, GRAPH_PARTIAL)]] {
            let reasons = completeness(Vec::new(), saved, &[]);
            assert_eq!(reasons["reasons"], json!([{"reason": GRAPH_PARTIAL}]));
        }
    }
}
