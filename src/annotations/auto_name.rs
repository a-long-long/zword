//! Offline naming suggestions and an evidence bundle for refining names with
//! an external agent. The CLI `auto-name` command and the MCP `auto_name` tool
//! both call [`run`] and write back only through [`tools::annotate`].
//!
//! zword makes no network connection: this module never calls a model. It
//! gathers the evidence a naming decision needs (pseudocode, called names,
//! string literals, parameter and local identifiers), proposes conservative
//! names from explicit offline rules, and returns both the suggestions and a
//! compact evidence bundle so a user or an agent can review, refine and apply
//! them as annotations.

use std::collections::BTreeSet;

use anyhow::{Result, ensure};
use serde_json::{Value, json};

use super::tools::{self, Writer};
use crate::{
    decomp_store,
    decompile::tokens::TokenKind,
    onecall::{self, DecompileOptions, FunctionListing, MAX_PAGE, Session, Subject},
};

/// Maximum functions one call examines.
pub const MAX_FUNCTIONS: usize = 256;
/// Default functions one call examines.
pub const DEFAULT_FUNCTIONS: usize = 64;
/// Pseudocode bytes kept per function in the evidence bundle.
const MAX_EVIDENCE_TEXT_BYTES: usize = 4096;
/// Total pseudocode bytes kept in one evidence bundle.
const MAX_EVIDENCE_TOTAL_BYTES: usize = 256 * 1024;
/// Lines read from one function's stored pseudocode.
const MAX_LINES: usize = 4096;
/// Distinct calls or strings listed per function.
const MAX_FACTS: usize = 32;

#[derive(Debug, Clone)]
pub struct Options {
    /// How many functions to examine (1..=MAX_FUNCTIONS).
    pub limit: usize,
    /// Apply the resulting edits with `annotate`.
    pub apply: bool,
    /// Agent-refined edits to apply instead of the offline suggestions.
    pub edits: Option<Vec<Value>>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            limit: DEFAULT_FUNCTIONS,
            apply: false,
            edits: None,
        }
    }
}

struct Rule {
    family: &'static str,
    /// Lower-case substrings of called names that identify this family.
    calls: &'static [&'static str],
    /// Proposed name when this is the only matching family.
    name: &'static str,
    /// Short explanation attached to the suggestion.
    reason: &'static str,
}

/// Conservative, high-signal API families. A function is only named from a
/// rule when exactly one family matches and the function has no table,
/// inferred or saved name of its own.
const RULES: &[Rule] = &[
    Rule {
        family: "open_file",
        calls: &[
            "createfilea",
            "createfilew",
            "createfile",
            "fopen",
            "_open",
            "openfile",
        ],
        name: "open_file",
        reason: "calls a file-open API",
    },
    Rule {
        family: "close_file",
        calls: &["closehandle", "fclose", "_close"],
        name: "close_file",
        reason: "calls a file-close API",
    },
    Rule {
        family: "read_file",
        calls: &["readfile", "fread", "_read"],
        name: "read_file",
        reason: "calls a file-read API",
    },
    Rule {
        family: "write_file",
        calls: &["writefile", "fwrite", "_write"],
        name: "write_file",
        reason: "calls a file-write API",
    },
    Rule {
        family: "allocate",
        calls: &[
            "malloc",
            "calloc",
            "realloc",
            "globalalloc",
            "localalloc",
            "virtualalloc",
        ],
        name: "allocate_memory",
        reason: "calls a memory-allocation API",
    },
    Rule {
        family: "free",
        calls: &["free", "globalfree", "localfree", "virtualfree"],
        name: "free_memory",
        reason: "calls a memory-free API",
    },
    Rule {
        family: "format_output",
        calls: &[
            "printf",
            "fprintf",
            "sprintf",
            "snprintf",
            "wsprintf",
            "outputdebugstring",
        ],
        name: "format_output",
        reason: "calls a printf-style formatting API",
    },
    Rule {
        family: "message_box",
        calls: &["messageboxa", "messageboxw", "messageboxex"],
        name: "show_message",
        reason: "calls a message-box API",
    },
    Rule {
        family: "terminate",
        calls: &["exitprocess", "abort", "_exit", "exit"],
        name: "terminate_process",
        reason: "calls a process-termination API",
    },
    Rule {
        family: "load_library",
        calls: &["loadlibrarya", "loadlibraryw", "loadlibraryex", "dlopen"],
        name: "load_library",
        reason: "calls a dynamic-library load API",
    },
    Rule {
        family: "resolve_symbol",
        calls: &["getprocaddress", "dlsym"],
        name: "resolve_symbol",
        reason: "calls a dynamic-symbol resolution API",
    },
    Rule {
        family: "start_thread",
        calls: &["createthread", "beginthreadex", "pthread_create"],
        name: "start_thread",
        reason: "calls a thread-creation API",
    },
    Rule {
        family: "string_length",
        calls: &["strlen", "wcslen", "lstrlena", "lstrlenw"],
        name: "string_length",
        reason: "calls a string-length API",
    },
    Rule {
        family: "copy_memory",
        calls: &["memcpy", "memmove", "strcpy", "strncpy", "wcscpy"],
        name: "copy_buffer",
        reason: "calls a buffer or string copy API",
    },
    Rule {
        family: "compare",
        calls: &["memcmp", "strcmp", "strncmp", "wcscmp"],
        name: "compare_buffers",
        reason: "calls a buffer or string compare API",
    },
];

fn parse_addr(text: &str) -> Result<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    ensure!(
        (1..=16).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit()),
        "address must be 1 to 16 hexadecimal digits, as 0x401000"
    );
    Ok(u64::from_str_radix(digits, 16)?)
}

/// Whether a displayed name is a generated placeholder rather than a stated,
/// observed or inferred name we should keep.
fn is_placeholder(name: &str) -> bool {
    let rest = name
        .strip_prefix("sub_")
        .or_else(|| name.strip_prefix("j_"))
        .or_else(|| name.strip_prefix("g_"));
    match rest {
        Some(digits) => !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_hexdigit()),
        None => false,
    }
}

struct Evidence {
    address: u64,
    shown_name: Option<String>,
    named: bool,
    calls: Vec<String>,
    strings: Vec<String>,
    identifiers: Vec<String>,
    text: String,
    truncated: bool,
}

fn collect_evidence(session: &Session<'_>, limit: usize) -> Result<Vec<Evidence>> {
    let mut rows = Vec::new();
    let mut offset = 0;
    while rows.len() < limit {
        let listing = onecall::list_functions(
            session,
            &FunctionListing {
                offset,
                limit: (limit - rows.len()).min(MAX_PAGE),
                ..Default::default()
            },
        )?;
        let page = listing["functions"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if page.is_empty() {
            break;
        }
        for row in page {
            if let Some(address) = row["address"].as_str().and_then(|s| parse_addr(s).ok()) {
                let name = row["name"].as_str().map(str::to_owned);
                let named = row["named_by"].is_array()
                    || row["name_inferred_from"].is_string()
                    || row["import_thunk"].as_bool() == Some(true)
                    || name.as_deref().is_some_and(|n| !is_placeholder(n));
                rows.push((address, name, named));
            }
        }
        match listing["next_offset"].as_u64() {
            Some(next) if next > offset as u64 => offset = next as usize,
            _ => break,
        }
    }
    rows.truncate(limit);

    let mut evidence = Vec::new();
    let mut total_text_bytes = 0;
    for (address, shown_name, named) in rows {
        let answer = match onecall::decompile(
            session,
            &Subject::Address(address),
            DecompileOptions {
                max_bytes: 1,
                tables_first: true,
                ..Default::default()
            },
        ) {
            Ok(answer) => answer,
            Err(_) => continue,
        };
        let (Some(artifact), Some(line_count)) = (
            answer["decompilation"]["artifact_id"].as_str(),
            answer["decompilation"]["line_count"].as_u64(),
        ) else {
            continue;
        };
        let self_name = shown_name
            .clone()
            .unwrap_or_else(|| format!("sub_{address:x}"));
        let mut calls = BTreeSet::new();
        let mut strings = BTreeSet::new();
        let mut identifiers = BTreeSet::new();
        let mut text = String::new();
        let mut truncated = false;
        let mut at = 0;
        let budget =
            MAX_EVIDENCE_TEXT_BYTES.min(MAX_EVIDENCE_TOTAL_BYTES.saturating_sub(total_text_bytes));
        while at < (line_count as usize).min(MAX_LINES) {
            let page = decomp_store::read_decompilation_page(
                session.root,
                session.binary_id,
                address,
                artifact,
                at,
                decomp_store::MAX_DECOMPILATION_PAGE_LINES,
            )?;
            if page.lines.is_empty() {
                break;
            }
            at += page.lines.len();
            for line in &page.lines {
                for token in &line.tokens {
                    let slice = line
                        .text
                        .get(token.start as usize..token.start as usize + usize::from(token.len));
                    let Some(word) = slice else { continue };
                    match token.kind {
                        TokenKind::Import | TokenKind::Function => {
                            if word != self_name && calls.len() < MAX_FACTS {
                                calls.insert(word.to_owned());
                            }
                        }
                        TokenKind::String => {
                            if strings.len() < MAX_FACTS {
                                strings.insert(word.trim_matches('"').to_owned());
                            }
                        }
                        TokenKind::Local | TokenKind::Param => {
                            if identifiers.len() < MAX_FACTS {
                                identifiers.insert(word.to_owned());
                            }
                        }
                        _ => {}
                    }
                }
                if text.len() < budget {
                    let room = budget - text.len();
                    if line.text.len() > room {
                        text.push_str(&line.text[..room]);
                        truncated = true;
                    } else {
                        text.push_str(&line.text);
                    }
                    text.push('\n');
                } else {
                    truncated = true;
                }
            }
            if truncated && text.len() >= budget {
                break;
            }
        }
        total_text_bytes += text.len();
        evidence.push(Evidence {
            address,
            shown_name,
            named,
            calls: calls.into_iter().collect(),
            strings: strings.into_iter().collect(),
            identifiers: identifiers.into_iter().collect(),
            text,
            truncated,
        });
    }
    Ok(evidence)
}

fn rule_for(calls: &[String]) -> Option<&'static Rule> {
    let lower: Vec<String> = calls.iter().map(|c| c.to_ascii_lowercase()).collect();
    let mut matched: Vec<&'static Rule> = Vec::new();
    for rule in RULES {
        if lower
            .iter()
            .any(|call| rule.calls.iter().any(|p| call.contains(p)))
        {
            matched.push(rule);
        }
    }
    // Only a single unambiguous family gives a function name.
    if matched.len() == 1 {
        Some(matched[0])
    } else {
        None
    }
}

fn evidence_json(item: &Evidence, suggestions: &[Value]) -> Value {
    json!({
        "address": onecall::hex(item.address),
        "shown_name": item.shown_name,
        "named": item.named,
        "calls": item.calls,
        "strings": item.strings,
        "identifiers": item.identifiers,
        "pseudocode": item.text,
        "pseudocode_truncated": item.truncated,
        "suggestions": suggestions,
    })
}

/// Gather offline naming suggestions and the evidence an agent needs to
/// refine them, and optionally apply edits through `annotate`.
pub fn run(session: &Session<'_>, options: &Options, writer: &Writer) -> Result<Value> {
    ensure!(
        (1..=MAX_FUNCTIONS).contains(&options.limit),
        "limit must be between 1 and {MAX_FUNCTIONS}"
    );
    let evidence = collect_evidence(session, options.limit)?;
    let mut suggestions = Vec::new();
    let mut edits = Vec::new();
    let mut rows = Vec::new();
    for item in &evidence {
        let mut item_suggestions = Vec::new();
        // Only a single unambiguous API family names an unnamed function.
        if !item.named
            && let Some(rule) = rule_for(&item.calls)
            && crate::ident::is_plain_annotation(rule.name)
        {
            let edit = json!({
                "kind": "function_name",
                "address": onecall::hex(item.address),
                "value": rule.name,
            });
            item_suggestions.push(json!({
                "confidence": "medium",
                "reason": rule.reason,
                "edit": edit.clone(),
            }));
            suggestions.push(item_suggestions.last().unwrap().clone());
            edits.push(edit);
        }
        // Error-like strings are advisory evidence (a comment, not a rename),
        // because the same text can be a log, a diagnostic or an assertion.
        let error_strings: Vec<&String> = item
            .strings
            .iter()
            .filter(|s| {
                let low = s.to_ascii_lowercase();
                low.contains("error") || low.contains("failed") || low.contains("cannot")
            })
            .collect();
        if !error_strings.is_empty() {
            let reason = format!(
                "references error text {}",
                error_strings[..error_strings.len().min(2)]
                    .iter()
                    .map(|s| format!("{s:?}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            item_suggestions.push(json!({
                "confidence": "low",
                "reason": reason,
                "suggested_comment": reason,
            }));
        }
        rows.push(evidence_json(item, &item_suggestions));
    }

    let mut answer = json!({
        "status": "ok",
        "binary_id": session.binary_id,
        "functions_examined": rows.len(),
        "suggestion_count": suggestions.len(),
        "suggestions": suggestions,
        "edits": edits,
        "evidence": rows,
        "note": "Offline rule suggestions are conservative (one unambiguous API \
                 family, unnamed functions only). zword makes no network connection: \
                 to refine names by function using the evidence bundle, review or \
                 replace `edits` and apply them with `annotate` (or --apply / --edits).",
    });

    if options.apply {
        let to_apply = options.edits.clone().unwrap_or(edits);
        if to_apply.is_empty() {
            answer["status"] = json!("no_edits");
            answer["apply_result"] = json!({
                "status": "unchanged",
                "message": "no offline suggestions to apply; refine `edits` from the evidence and pass them explicitly",
            });
        } else {
            let result = tools::annotate(session, &to_apply, writer)?;
            answer["status"] = json!("applied");
            answer["apply_result"] = result;
        }
    }
    Ok(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calls(names: &[&str]) -> Vec<String> {
        names.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn single_family_gives_a_name() {
        assert_eq!(
            rule_for(&calls(&["malloc"])).map(|r| r.name),
            Some("allocate_memory")
        );
        assert_eq!(
            rule_for(&calls(&["CreateFileW"])).map(|r| r.name),
            Some("open_file")
        );
        assert_eq!(
            rule_for(&calls(&["printf"])).map(|r| r.name),
            Some("format_output")
        );
    }

    #[test]
    fn ambiguous_or_unknown_calls_do_not_name() {
        assert!(rule_for(&calls(&["malloc", "printf"])).is_none());
        assert!(rule_for(&calls(&["sub_401000"])).is_none());
        assert!(rule_for(&[]).is_none());
    }

    #[test]
    fn placeholder_names_are_recognized() {
        assert!(is_placeholder("sub_10000"));
        assert!(is_placeholder("j_401000"));
        assert!(is_placeholder("g_2000"));
        assert!(!is_placeholder("sub_z"));
        assert!(!is_placeholder("main"));
        assert!(!is_placeholder("open_file"));
    }
}
