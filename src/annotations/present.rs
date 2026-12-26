//! Read-time application of annotations to one-call answers.
//!
//! Stored pseudocode, graphs and indexes are never rewritten. An answer is
//! built as before, then this module adds what the binary's annotation set
//! says, each item marked as an annotation beside the observed or inferred
//! value it concerns:
//!
//! - every object of the answer that has an `address` the set names or
//!   comments gets `annotation` (`name`, `name_kind`, `comment`); a
//!   reference row whose `source` instruction has an address comment gets
//!   `source_annotation`;
//! - a decompilation's lines are rewritten from their tokens: function,
//!   import and global tokens whose address has an annotated name, and
//!   parameter and local tokens with an annotated variable name, show the
//!   annotated name; a line whose source instruction has an address comment
//!   ends with `// comment`. Lines are never added or removed, so `offset`
//!   and `next_offset` count the same lines as without annotations;
//! - the answer gets `annotations`: the revision applied, the function's
//!   own annotated name and comment, the substitutions made, and the
//!   variable names not applied because the pseudocode changed.
//!
//! A binary without annotations gets its answer unchanged, byte for byte.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

use anyhow::{Result, ensure};
use serde_json::{Map, Value, json};

use super::{
    ADDRESS_COMMENT, AnnotationSet, FUNCTION_COMMENT, FUNCTION_NAME, GLOBAL_NAME, VARIABLE_NAME,
    variable_key,
};
use crate::{
    decompile::{
        SourceLine,
        emit_text::variable_number,
        tokens::{EntityRef, TokenKind},
    },
    function_index::NameQuery,
    libsig::{self, stored::Applied},
    onecall::{self, Session, Subject},
    types::call_arguments::{Moved, Part},
};

/// Bytes of a comment shown in a row or appended to a pseudocode line.
pub const MAX_SHOWN_COMMENT_BYTES: usize = 256;
const MAX_LISTED_SUBSTITUTIONS: usize = 64;
const MAX_LISTED_STALE: usize = 16;
/// Nesting of answer objects searched for addresses.
const MAX_DEPTH: usize = 12;
/// Keys of a full answer kept in the shaped answer.
const CARRIED: [&str; 4] = [
    "annotation_match",
    "annotated_matches",
    "library_match",
    "signature_matches",
];

const NOTE: &str = "Values marked annotation were stated by a user or an agent and saved with \
                    the annotate tool; zword neither observed nor inferred them. Pass \
                    annotations false for the answer without them.";

/// Added to `annotations` only when the set holds an import, so answers of
/// a binary without imports keep their bytes.
const IMPORT_NOTE: &str = "A name or comment whose name_source or comment_source is imported was read from another tool's export by interop_import (name_origin and comment_origin give the format and the file); nobody typed it into zword, and zword neither observed nor inferred it. Without those fields the annotation was set here with the annotate tool.";
/// Imports listed in an answer.
const MAX_LISTED_IMPORTS: usize = 4;

/// The import an entry came from, read from the author every entry of an
/// import carries (`import:<format>:<first 16 hex digits of the file's
/// SHA-256>`). None for an entry a user or an agent set.
fn import_origin(set: &AnnotationSet, kind: &str, address: u64) -> Option<Value> {
    let entry = set.get(kind, &super::address_key(address))?;
    let rest = entry.author.as_deref()?.strip_prefix("import:")?;
    let (format, file) = rest.split_once(':')?;
    let mut origin = json!({"format": format, "file_sha256_prefix": file});
    if let Some((_, record)) = set.prefixed(crate::interop::ORIGIN, file).next()
        && let Some(name) = record.value["file_name"].as_str()
    {
        origin["file_name"] = json!(name);
    }
    Some(origin)
}

/// The imports a set records, for the answer's `annotations` object.
fn imports_of(set: &AnnotationSet) -> Option<Value> {
    let mut records = set.kind(crate::interop::ORIGIN).peekable();
    records.peek()?;
    let rows: Vec<Value> = records
        .take(MAX_LISTED_IMPORTS)
        .map(|(key, entry)| {
            json!({
                "format": entry.value["format"],
                "file_name": entry.value["file_name"],
                "file_sha256_prefix": key.get(..16).unwrap_or(key),
            })
        })
        .collect();
    Some(json!({
        "count": set.kind(crate::interop::ORIGIN).count(),
        "files": rows,
        "note": IMPORT_NOTE,
    }))
}

fn hex(address: u64) -> String {
    onecall::hex(address)
}

fn parse_hex(value: &Value) -> Option<u64> {
    let text = value.as_str()?;
    let digits = text.strip_prefix("0x")?;
    if digits.is_empty() || digits.len() > 16 {
        return None;
    }
    u64::from_str_radix(digits, 16).ok()
}

/// A comment as shown inline: one line, at most
/// [`MAX_SHOWN_COMMENT_BYTES`] bytes. The flag says it was cut.
fn shown_comment(text: &str) -> (String, bool) {
    let mut cut = text.len() > MAX_SHOWN_COMMENT_BYTES;
    let mut end = text.len().min(MAX_SHOWN_COMMENT_BYTES);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut line: String = text[..end]
        .chars()
        .map(|c| if c == '\n' || c == '\t' { ' ' } else { c })
        .collect();
    // Nothing in a comment may end the line or hide what it says.
    line = crate::ident::display_text(&line).into_owned();
    if cut {
        line.push_str(" ...");
    }
    if line.trim().is_empty() {
        line = "(blank)".to_owned();
        cut = false;
    }
    (line, cut)
}

/// What one answer shows of the set.
#[derive(Default, Clone)]
struct Summary {
    /// The page's function has no variable names (set when known).
    no_variables: bool,
    /// The loop-counter names the set gives another meaning in the page's
    /// function (see [`claimed_counter_names`]).
    claimed: BTreeSet<String>,
    substitutions: Vec<Value>,
    seen: BTreeSet<(String, String)>,
    substitution_count: usize,
    comments_shown: usize,
    stale: BTreeSet<String>,
    /// The older decompilations those names are pinned to.
    stale_texts: Vec<Value>,
    /// Names pinned to an older decompilation with the text shown, and that
    /// decompilation.
    kept: Vec<Value>,
    /// Names and types without a pin that are not applied
    /// ([`Pins::left_out`]).
    renumbered: BTreeSet<String>,
    tokens_missing: bool,
    cut_lines: bool,
    error: Option<String>,
    library_substitutions: usize,
    library_seen: Vec<Value>,
    /// The `types` object of the answer (types track).
    types: Option<Value>,
    /// The shown header declares every parameter in its order.
    ordered: bool,
}

impl Summary {
    fn substitute(&mut self, shown: &str, was: &str, kind: &str) {
        if kind == libsig::present::KIND {
            self.library_substitutions += 1;
            let row = json!({"shown": shown, "was": was});
            if self.library_seen.len() < MAX_LISTED_SUBSTITUTIONS
                && !self.library_seen.contains(&row)
            {
                self.library_seen.push(row);
            }
            return;
        }
        self.substitution_count += 1;
        if self.seen.insert((shown.to_owned(), was.to_owned()))
            && self.substitutions.len() < MAX_LISTED_SUBSTITUTIONS
        {
            let rendered = crate::ident::render(shown);
            let mut row = json!({"shown": rendered.shown, "was": was, "kind": kind});
            if let Some(stored) = rendered.original {
                // The pseudocode shows an escaped form: the stored text,
                // as it is, is here.
                row["stored"] = json!(stored);
                row["escaped"] = json!(true);
            }
            self.substitutions.push(row);
        }
    }
}

/// Annotate a one-call answer. `shape` turns the full answer into the
/// requested detail; `max_bytes` is a decompilation's pseudocode budget.
pub fn finish(
    root: &Path,
    binary_id: &str,
    answer: Value,
    max_bytes: Option<usize>,
    shape: impl FnOnce(Value) -> Value,
) -> Value {
    finish_with(root, binary_id, answer, max_bytes, true, shape)
}

/// [`finish`], saying whether saved types (`crate::types`) are applied to
/// a decompilation as well.
pub fn finish_with(
    root: &Path,
    binary_id: &str,
    answer: Value,
    max_bytes: Option<usize>,
    types: bool,
    shape: impl FnOnce(Value) -> Value,
) -> Value {
    finish_inner(root, binary_id, None, answer, max_bytes, types, shape)
}

/// [`finish_with`] for an answer built in `session`: a decompilation's
/// lines are taken from what the session's `decompile` returned instead
/// of being read from the store again.
pub fn finish_in(
    session: &Session<'_>,
    answer: Value,
    max_bytes: Option<usize>,
    types: bool,
    shape: impl FnOnce(Value) -> Value,
) -> Value {
    finish_inner(
        session.root,
        session.binary_id,
        Some(session),
        answer,
        max_bytes,
        types,
        shape,
    )
}

fn finish_inner(
    root: &Path,
    binary_id: &str,
    session: Option<&Session<'_>>,
    answer: Value,
    max_bytes: Option<usize>,
    types: bool,
    shape: impl FnOnce(Value) -> Value,
) -> Value {
    // Library names from applied signatures are shown in the same pass.
    let (library, library_error) = match libsig::present::load(root, binary_id) {
        Ok(library) => (library, None),
        Err(error) => (None, Some(error)),
    };
    let set = match super::load(root, binary_id) {
        Ok(set) => set,
        Err(error) => {
            let mut shaped = shape(answer);
            if shaped.is_object() {
                shaped["annotations"] = json!({
                    "status": "failed",
                    "applied": false,
                    "message": format!("{error:#}"),
                    "note": "The saved annotations could not be read, so none are shown. The rest of the answer is unaffected.",
                });
            }
            return shaped;
        }
    };
    let shape = |answer| {
        let mut shaped = shape(answer);
        set.note_left_out(&mut shaped);
        shaped
    };
    if !answer.is_object() || (set.is_empty() && library.is_none()) {
        let mut shaped = shape(answer);
        if let Some(error) = library_error
            && shaped.is_object()
        {
            shaped["library_signatures"] = json!({
                "status": "failed",
                "applied": false,
                "message": error,
                "note": "The applied library signatures could not be read, so no library name is shown. The rest of the answer is unaffected.",
            });
        }
        return shaped;
    }
    let library = library.as_deref();
    let mut answer = answer;
    let mut summary = Summary::default();
    if let Err(error) = rewrite_decompilation(
        root,
        binary_id,
        session,
        &set,
        library,
        &mut answer,
        max_bytes,
        types,
        &mut summary,
    ) {
        summary.error = Some(format!("{error:#}"));
    } else if summary.ordered
        && onecall::partial_reasons::order_is_declared(root, binary_id, &mut answer)
        && let Some(types) = &mut summary.types
    {
        types["signature"]["parameter_order"] = json!("declared");
    }
    let subject = answer.get("address").and_then(parse_hex);
    let carried: Vec<(&str, Value)> = CARRIED
        .iter()
        .filter_map(|key| Some((*key, answer.get(*key)?.clone())))
        .collect();
    let mut shaped = shape(answer);
    if !shaped.is_object() {
        return shaped;
    }
    for (key, value) in carried {
        if shaped.get(key).is_none() {
            shaped[key] = value;
        }
    }
    let mut rows = 0;
    let mut library_rows = 0;
    if let Some(object) = shaped.as_object_mut() {
        for (key, value) in object.iter_mut() {
            if key != "input" && key != "retry" {
                rows += annotate_rows(&set, value, 0);
                if let Some(library) = library {
                    library_rows += mark_library_rows(library, value, 0);
                }
            }
        }
    }
    if let Some(library) = library {
        let mut out = json!({
            "applied": true,
            "revision": library.revision(),
            "rows_marked": library_rows,
        });
        if let Some(address) = subject
            && !has_table_name(&shaped)
            && let Some(found) = libsig::present::row_match(library, address)
        {
            out["function"] = Value::Object(found);
        }
        if summary.library_substitutions > 0 {
            out["substitution_count"] = json!(summary.library_substitutions);
            out["substitutions"] = json!(summary.library_seen);
        }
        out["note"] = json!(libsig::present::NOTE);
        shaped["library_signatures"] = out;
    }
    if set.is_empty() {
        if let Some(error) = summary.error {
            shaped["library_signatures"]["status"] = json!("partial");
            shaped["library_signatures"]["message"] = json!(error);
        }
        return shaped;
    }
    let mut out = json!({
        "applied": true,
        "revision": set.revision(),
        "rows_annotated": rows,
    });
    if let Some(address) = subject
        && let Some(annotation) = annotation_of(&set, address)
    {
        out["function"] = Value::Object(annotation);
    }
    if summary.substitution_count > 0 {
        out["substitution_count"] = json!(summary.substitution_count);
        out["substitutions"] = json!(summary.substitutions);
        if summary.substitution_count > summary.substitutions.len() {
            out["substitutions_note"] = json!("Each distinct substitution is listed once.");
        }
    }
    if summary.comments_shown > 0 {
        out["comments_shown"] = json!(summary.comments_shown);
    }
    if !summary.kept.is_empty() {
        out["kept_variables"] = json!({
            "texts": summary.kept,
            "note": "These variable names were set against an earlier decompilation whose text is line for line the one shown, so they are applied.",
        });
    }
    if !summary.stale.is_empty() {
        let listed: Vec<_> = summary.stale.iter().take(MAX_LISTED_STALE).collect();
        out["stale_variables"] = json!({
            "count": summary.stale.len(),
            "identifiers": listed,
            "texts": summary.stale_texts,
            "note": "These variable names were set against other pseudocode of this function (another decompilation artifact) and are not applied. Read that text with read_decompilation and its artifact_id where texts says other_text, and name the variables again against this one. The annotations tool lists the names.",
        });
    }
    if !summary.renumbered.is_empty() {
        let listed: Vec<_> = summary.renumbered.iter().take(MAX_LISTED_STALE).collect();
        out["unpinned_variables"] = json!({
            "count": summary.renumbered.len(),
            "identifiers": listed,
            "note": "These names or types of variables were imported without the decompilation they belong to. The variables of this function have other numbers since 0.2.5, because a variable no longer has the name of a register, so which one each was given to is not known and none is applied. Name the variables again with annotate, and give their types again with apply_type.",
        });
    }
    if summary.tokens_missing {
        out["tokens"] = json!(
            "absent: this decompilation has no token spans, so names in the pseudocode are not replaced; comments are shown"
        );
    }
    if summary.cut_lines {
        out["paging"] = json!(
            "Annotated lines are longer than stored lines, so this page holds fewer lines; next_offset counts stored lines as always."
        );
    }
    if let Some(error) = summary.error {
        out["status"] = json!("partial");
        out["message"] = json!(error);
    }
    out["note"] = json!(NOTE);
    if let Some(imports) = imports_of(&set) {
        out["imports"] = imports;
    }
    shaped["annotations"] = out;
    if let Some(types) = summary.types {
        // A typed pointer's step the types layer could not print in the
        // applied type is left in its byte form, which C would scale by
        // the element size: the shown text is not exact, so the answer is
        // not complete.
        let unresolved = crate::types::present::unresolved_step_reason(&types);
        let partial = crate::types::present::partial_reason(&types);
        shaped["types"] = types;
        if let Some(reason) = unresolved {
            mark_partial(
                &mut shaped,
                format!(
                    "types: a step of a typed pointer is printed in bytes, which C scales by the element size ({reason}); decompile with types false for the exact text"
                ),
            );
        }
        // The text is exact but shows the applied types only in part.
        if let Some(reason) = partial {
            mark_partial(&mut shaped, format!("types: {reason}"));
        }
    } else if !types && shaped.get("pseudocode").is_some() && crate::types::present::has_types(&set)
    {
        shaped["types"] =
            json!({"applied": false, "note": "Saved types are not applied (types false)."});
    }
    shaped
}

/// Where the name a reader sees for a listed function comes from, for
/// `list_functions` with `name_sources`. Each row of `answer["functions"]`
/// gets `shown_name`, `name_source` and `name_basis`, by precedence:
///
/// 1. `annotation`: a saved function name (stated by a user or an agent);
/// 2. `signature`: the name of a stored function signature that a user,
///    an agent or an interchange import declared (`signature_source` says
///    which: declared, imported, debug_info_forced or unverified; stated);
/// 3. `symbol` or `import_thunk`: a name the file's tables give (observed);
/// 4. `debug_info`: the name of a signature read from a debug file that
///    matched the binary (PDB or DWARF; observed);
/// 5. `inferred`: a name zword inferred (`name_inferred_from` on the row);
/// 6. `library_signature`: an applied library signature match (inferred);
/// 7. `none`: `sub_<address>`.
///
/// With `annotations` false, saved names and signatures are not read.
/// Returns why the saved annotations could not be read, when they could
/// not; the rows then show only what the file and zword give.
pub fn name_sources(
    root: &Path,
    binary_id: &str,
    answer: &mut Value,
    annotations: bool,
) -> Option<String> {
    let mut error = None;
    let set = if annotations {
        match super::load(root, binary_id) {
            Ok(set) => Some(set),
            Err(failed) => {
                error = Some(format!("{failed:#}"));
                None
            }
        }
    } else {
        None
    };
    let library = if annotations {
        libsig::present::load(root, binary_id).ok().flatten()
    } else {
        None
    };
    mark_name_sources(set.as_deref(), library.as_deref(), answer);
    if let Some(set) = &set {
        set.note_left_out(answer);
    }
    error
}

fn mark_name_sources(set: Option<&AnnotationSet>, library: Option<&Applied>, answer: &mut Value) {
    let Some(rows) = answer.get_mut("functions").and_then(Value::as_array_mut) else {
        return;
    };
    for row in rows {
        let Some(address) = row.get("address").and_then(parse_hex) else {
            continue;
        };
        let signature = set.and_then(|set| {
            let entry = set.get(crate::types::store::SIGNATURE, &super::address_key(address))?;
            let name = entry.value["name"].as_str()?.trim();
            (!name.is_empty()).then(|| {
                (
                    name.to_owned(),
                    crate::types::store::provenance(set, &entry.value),
                )
            })
        });
        let table = row["name"]
            .as_str()
            .filter(|name| !name.is_empty())
            .map(str::to_owned);
        let inferred = row.get("name_inferred_from").is_some();
        let thunk = row["import_thunk"] == true;
        let (shown, source, basis, signature_source) =
            if let Some(name) = set.and_then(|set| set.function_name(address)) {
                (name.to_owned(), "annotation", "stated", None)
            } else if let Some((name, provenance)) = signature
                .as_ref()
                .filter(|(_, provenance)| *provenance != crate::types::store::DEBUG_INFO)
            {
                (name.clone(), "signature", "stated", Some(*provenance))
            } else if let Some(name) = table.clone().filter(|_| !inferred) {
                let source = if thunk { "import_thunk" } else { "symbol" };
                (name, source, "observed", None)
            } else if let Some((name, _)) = signature {
                (name, "debug_info", "observed", None)
            } else if let Some(name) = table {
                (name, "inferred", "inferred", None)
            } else if let Some(name) =
                library.and_then(|library| libsig::present::name_at(library, address))
            {
                (name.to_owned(), "library_signature", "inferred", None)
            } else {
                (libsig::present::placeholder(address), "none", "none", None)
            };
        row["shown_name"] = json!(shown);
        row["name_source"] = json!(source);
        row["name_basis"] = json!(basis);
        if let Some(provenance) = signature_source {
            row["signature_source"] = json!(provenance);
        }
    }
}

/// Mark an answer partial for `reason`: a complete status becomes partial,
/// and the reason is added to its list of partial reasons. An answer that is
/// partial by itself has an object there, one key for each source: the list
/// is its `types`.
fn mark_partial(answer: &mut Value, reason: String) {
    if answer["status"].as_str() == Some("complete") {
        answer["status"] = json!("partial");
    }
    let reasons = match answer.get_mut("partial_reasons") {
        Some(Value::Object(sources)) => sources.entry("types").or_insert(Value::Null),
        _ => &mut answer["partial_reasons"],
    };
    match reasons.as_array_mut() {
        Some(reasons) => reasons.push(json!(reason)),
        None => *reasons = json!([reason]),
    }
}

/// The annotation of one address, as a row shows it.
fn annotation_of(set: &AnnotationSet, address: u64) -> Option<Map<String, Value>> {
    let mut annotation = Map::new();
    let named = if let Some(name) = set.function_name(address) {
        annotation.insert("name".into(), json!(name));
        annotation.insert("name_kind".into(), json!(FUNCTION_NAME));
        Some(FUNCTION_NAME)
    } else if let Some(name) = set.global_name(address) {
        annotation.insert("name".into(), json!(name));
        annotation.insert("name_kind".into(), json!(GLOBAL_NAME));
        Some(GLOBAL_NAME)
    } else {
        None
    };
    if let Some(kind) = named
        && let Some(origin) = import_origin(set, kind, address)
    {
        annotation.insert("name_source".into(), json!("imported"));
        annotation.insert("name_origin".into(), origin);
    }
    for kind in [FUNCTION_COMMENT, ADDRESS_COMMENT] {
        if let Some(comment) = set.comment(kind, address) {
            let (text, cut) = shown_comment(comment);
            annotation.insert("comment".into(), json!(text));
            annotation.insert("comment_kind".into(), json!(kind));
            if cut {
                annotation.insert("comment_truncated".into(), json!(true));
            }
            if let Some(origin) = import_origin(set, kind, address) {
                annotation.insert("comment_source".into(), json!("imported"));
                annotation.insert("comment_origin".into(), origin);
            }
            break;
        }
    }
    (!annotation.is_empty()).then_some(annotation)
}

/// Whether the answer's own function row has a name from a table.
fn has_table_name(answer: &Value) -> bool {
    answer.get("named_by").is_some()
        || answer["function"].get("named_by").is_some()
        || answer["subject"].get("named_by").is_some()
}

/// Add `library_match` to every object below `value` whose address a shown
/// library signature names and whose name no table gives.
fn mark_library_rows(library: &Applied, value: &mut Value, depth: usize) -> usize {
    if depth > MAX_DEPTH {
        return 0;
    }
    match value {
        Value::Array(items) => items
            .iter_mut()
            .map(|item| mark_library_rows(library, item, depth + 1))
            .sum(),
        Value::Object(object) => {
            let mut count = 0;
            // Rows that already are library names (library_match,
            // signature_matches) are not marked again.
            let own =
                |key: &str| object.get(key).and_then(Value::as_str) == Some(libsig::present::KIND);
            if object.get("named_by").is_none()
                && object.get("source").and_then(Value::as_str) != Some("annotation")
                && !own("source")
                && !own("name_inferred_from")
                && let Some(address) = object.get("address").and_then(parse_hex)
                && let Some(found) = libsig::present::row_match(library, address)
            {
                object.insert("library_match".into(), Value::Object(found));
                count += 1;
            }
            for (key, child) in object.iter_mut() {
                if matches!(child, Value::Object(_) | Value::Array(_))
                    && key != "annotation"
                    && key != "library_match"
                    && key != "source_annotation"
                {
                    count += mark_library_rows(library, child, depth + 1);
                }
            }
            count
        }
        _ => 0,
    }
}

/// Add `annotation` to every object below `value` whose address the set
/// annotates. Returns the number of objects annotated.
fn annotate_rows(set: &AnnotationSet, value: &mut Value, depth: usize) -> usize {
    if depth > MAX_DEPTH {
        return 0;
    }
    match value {
        Value::Array(items) => items
            .iter_mut()
            .map(|item| annotate_rows(set, item, depth + 1))
            .sum(),
        Value::Object(object) => {
            let mut count = 0;
            if object.get("source").and_then(Value::as_str) != Some("annotation") {
                if let Some(address) = object.get("address").and_then(parse_hex)
                    && let Some(annotation) = annotation_of(set, address)
                {
                    object.insert("annotation".into(), Value::Object(annotation));
                    count += 1;
                }
                if let Some(source) = object.get("source").and_then(parse_hex)
                    && let Some(comment) = set.comment(ADDRESS_COMMENT, source)
                {
                    let (text, cut) = shown_comment(comment);
                    let mut annotation = json!({"comment": text});
                    if cut {
                        annotation["comment_truncated"] = json!(true);
                    }
                    object.insert("source_annotation".into(), annotation);
                    count += 1;
                }
            }
            for (key, child) in object.iter_mut() {
                if matches!(child, Value::Object(_) | Value::Array(_))
                    && key != "annotation"
                    && key != "source_annotation"
                {
                    count += annotate_rows(set, child, depth + 1);
                }
            }
            count
        }
        _ => 0,
    }
}

/// Rewrite the pseudocode of a [`onecall::decompile`] answer.
#[allow(clippy::too_many_arguments)]
fn rewrite_decompilation(
    root: &Path,
    binary_id: &str,
    session: Option<&Session<'_>>,
    set: &AnnotationSet,
    library: Option<&Applied>,
    answer: &mut Value,
    max_bytes: Option<usize>,
    types: bool,
    summary: &mut Summary,
) -> Result<()> {
    let Some(artifact) = answer["decompilation"]["artifact_id"]
        .as_str()
        .map(str::to_owned)
    else {
        return Ok(());
    };
    let Some(entry) = answer.get("address").and_then(parse_hex) else {
        return Ok(());
    };
    let evidence = answer["lines"].is_array();
    if !evidence && !answer["pseudocode"].is_string() {
        return Ok(());
    }
    let prefix = format!("0x{entry:x}/");
    let line_count = answer["decompilation"]["line_count"].as_u64().unwrap_or(0) as usize;
    let left_out = first_left_out(set, entry, &artifact, |visit| {
        let mut at = 0;
        while at < line_count {
            let page = crate::decomp_store::read_decompilation_page(
                root,
                binary_id,
                entry,
                &artifact,
                at,
                crate::decomp_store::MAX_DECOMPILATION_PAGE_LINES,
            )?;
            if page.lines.is_empty() {
                break;
            }
            at += page.lines.len();
            page.lines.iter().for_each(&mut *visit);
        }
        Ok(())
    })?;
    let same = earlier_texts(root, binary_id, set, entry, &artifact, types, summary);
    let pins = Pins {
        artifact: &artifact,
        same: &same,
        left_out,
    };
    summary.renumbered = unpinned(set, &prefix)
        .filter(|&(number, _)| pins.leaves_out(number))
        .map(|(_, variable)| variable.to_owned())
        .collect();
    let names = set.kind(FUNCTION_NAME).next().is_some()
        || set.kind(GLOBAL_NAME).next().is_some()
        || library.is_some();
    let variables = set.prefixed(VARIABLE_NAME, &prefix).next().is_some();
    let comments = set.kind(ADDRESS_COMMENT).next().is_some();
    let typed = types && crate::types::present::has_types(set);
    if !(names || variables || comments || typed) {
        return Ok(());
    }
    // No variable of this function is named: local tokens need no lookup.
    summary.no_variables = !variables;
    summary.claimed = claimed_counter_names(set, entry, pins);
    let offset = answer["offset"].as_u64().unwrap_or(0) as usize;
    let returned = answer["lines_returned"].as_u64().unwrap_or(0) as usize;
    if returned == 0 {
        return Ok(());
    }
    let pinned = if typed {
        match crate::types::present::PinnedTypes::stored(root, binary_id, set, entry, pins) {
            Ok(view) => Some(view),
            Err(reason) => {
                // A session may still have this page while its manifest is
                // unavailable. MCP checks unchecked_index after both passes
                // and reply clipping. As with an unavailable index backing,
                // this answer must be checked again on the next call.
                if let Some(flag) = session.and_then(|session| session.unchecked_index) {
                    flag.store(true, std::sync::atomic::Ordering::Relaxed);
                }
                summary.types = Some(json!({
                    "status": "unavailable",
                    "applied": false,
                    "partial": true,
                    "retryable": true,
                    "signature": { "header_rewritten": false, "withheld": reason },
                    "substitution_count": 0,
                    "substitutions": [],
                }));
                if !(names || variables || comments) {
                    return Ok(());
                }
                None
            }
        }
    } else {
        None
    };
    let lines =
        onecall::answer_lines(root, binary_id, session, entry, &artifact, offset, returned)?;
    ensure!(lines.len() == returned, "the stored pseudocode ended early");
    let lines: &[SourceLine] = &lines;
    if lines.iter().all(|line| line.tokens.is_empty()) {
        summary.tokens_missing = true;
    }
    // One answer on this interface holds at most this many bytes: the
    // pseudocode budget and, when the caller gave one, the reply budget.
    let answer_bytes = answer_bytes(session, max_bytes);
    // What the types change is decided from the whole stored text, so every
    // page of a function shows the same declarations and the same uses.
    let applied = match &pinned {
        Some(view) => view.page(lines, offset, line_count, || {
            onecall::answer_lines(root, binary_id, session, entry, &artifact, 0, line_count)
        })?,
        None => None,
    };
    summary.ordered = applied.as_ref().is_some_and(|applied| applied.ordered);
    let mut commented = BTreeSet::new();
    let rewritten = weave(
        set,
        library,
        entry,
        pins,
        lines,
        applied.as_ref(),
        &mut commented,
        summary,
    );
    if evidence {
        if let Some(applied) = applied {
            summary.types = Some(applied.summary);
        }
        let rows = answer["lines"].as_array_mut().expect("checked above");
        ensure!(
            rows.len() == lines.len(),
            "the answer's lines differ from the stored lines"
        );
        for ((row, line), text) in rows.iter_mut().zip(lines).zip(rewritten) {
            ensure!(
                row["text"].as_str() == Some(line.text.as_str()),
                "the answer's lines differ from the stored lines"
            );
            if text != line.text {
                // Token spans index the stored text, which stays as it is.
                row["annotated_text"] = json!(text);
            }
        }
        return Ok(());
    }
    // The answer's text is the stored lines, each with its newline
    // (compared in place).
    let mut rest = answer["pseudocode"].as_str().unwrap_or("\u{0}");
    let same = lines.iter().all(|line| {
        match rest
            .strip_prefix(line.text.as_str())
            .and_then(|after| after.strip_prefix('\n'))
        {
            Some(after) => {
                rest = after;
                true
            }
            None => false,
        }
    }) && rest.is_empty();
    ensure!(
        same,
        "the answer's pseudocode differs from the stored lines"
    );
    // No line changed: the text is the stored text, which already fit the
    // budget.
    if rewritten
        .iter()
        .zip(lines)
        .all(|(text, line)| *text == line.text)
    {
        if let Some(applied) = applied {
            summary.types = Some(applied.summary);
        }
        return Ok(());
    }
    let (cut, kept) =
        replace_pseudocode_page(answer, &rewritten, offset, max_bytes, answer_bytes, types);
    summary.cut_lines = cut;
    if let Some(applied) = applied {
        summary.types = Some(if cut {
            // The reply's substitutions must be the ones it shows: a
            // substitution on a line the budget cut is not listed.
            crate::types::present::summary_kept(&applied, lines, kept)
        } else {
            applied.summary
        });
    }
    Ok(())
}

fn replace_pseudocode_page(
    answer: &mut Value,
    rewritten: &[String],
    offset: usize,
    max_bytes: Option<usize>,
    answer_bytes: usize,
    types: bool,
) -> (bool, usize) {
    let budget = max_bytes.unwrap_or(usize::MAX).min(answer_bytes);
    let mut text = String::new();
    let mut kept = 0;
    for line in rewritten {
        if text.len() + line.len() + 1 > budget && kept > 0 {
            break;
        }
        text.push_str(line);
        text.push('\n');
        kept += 1;
    }
    let cut = kept < rewritten.len();
    if cut {
        let next_offset = offset + kept;
        let assume_entry = answer["address_match"] == "assumed_entry";
        if !answer["next_call"]["arguments"].is_object() {
            answer["next_call"] = json!({
                "tool": "decompile",
                "arguments": {"binary_id": answer["binary_id"], "address": answer["address"]},
            });
        }
        let arguments = answer["next_call"]["arguments"]
            .as_object_mut()
            .expect("a decompilation continuation has arguments");
        arguments.insert("offset".into(), json!(next_offset));
        if let Some(bytes) = max_bytes {
            arguments.entry("max_bytes").or_insert(json!(bytes));
        }
        if assume_entry {
            arguments.entry("assume_entry").or_insert(json!(true));
        }
        if !types {
            arguments.entry("types").or_insert(json!(false));
        }
        answer["lines_returned"] = json!(kept);
        answer["next_offset"] = json!(next_offset);
        answer["complete_text"] = json!(false);
        answer["next"] = json!("Repeat the call with next_offset to read the remaining lines.");
    }
    answer["pseudocode"] = json!(text);
    (cut, kept)
}

/// The address of a global token spelled exactly `g_<lowercase hex>`, as
/// the inferred-types layer prints one.
fn placeholder_address(text: &str) -> Option<u64> {
    let digits = text.strip_prefix("g_")?;
    let address = u64::from_str_radix(digits, 16).ok()?;
    (format!("{address:x}") == digits).then_some(address)
}

/// The bytes one answer may hold on the calling interface: the pseudocode
/// budget, and the reply budget when the interface has one (the MCP server
/// sets the session's `reply_bytes`, default included; the CLI prints one
/// answer whole and leaves it unset).
fn answer_bytes(session: Option<&Session<'_>>, max_bytes: Option<usize>) -> usize {
    answer_budget(max_bytes, session.and_then(|session| session.reply_bytes))
}

/// [`answer_bytes`] on the two budgets alone: the smaller one bounds the
/// answer; a budget the interface does not have is no limit.
fn answer_budget(max_bytes: Option<usize>, reply_bytes: Option<usize>) -> usize {
    max_bytes
        .unwrap_or(usize::MAX)
        .min(reply_bytes.unwrap_or(usize::MAX))
}

/// The page's lines with the set's names and the types layer's edits.
#[allow(clippy::too_many_arguments)]
fn weave(
    set: &AnnotationSet,
    library: Option<&Applied>,
    entry: u64,
    pins: Pins<'_>,
    lines: &[SourceLine],
    applied: Option<&crate::types::present::Applied>,
    commented: &mut BTreeSet<u64>,
    summary: &mut Summary,
) -> Vec<String> {
    lines
        .iter()
        .enumerate()
        .map(|(index, line)| {
            let edits = applied
                .and_then(|applied| applied.edits.get(index))
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let moved = applied.map_or(&[][..], |applied| applied.moved(index));
            rewrite_line(
                set, library, entry, pins, line, edits, moved, commented, summary,
            )
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn rewrite_line(
    set: &AnnotationSet,
    library: Option<&Applied>,
    entry: u64,
    pins: Pins<'_>,
    line: &SourceLine,
    edits: &[crate::types::present::LineEdit],
    moved: &[Moved],
    commented: &mut BTreeSet<u64>,
    summary: &mut Summary,
) -> String {
    let mut tokens: Vec<_> = line.tokens.iter().collect();
    tokens.sort_by_key(|token| token.start);
    let mut out = String::with_capacity(line.text.len());
    let whole = Part::line(line.text.len());
    let mut write = |part: &Part| {
        write_part(
            set, library, entry, pins, line, &tokens, edits, part, &mut out, summary,
        );
    };
    if moved.is_empty() {
        write(&whole);
    } else {
        whole.split(moved).iter().for_each(write);
    }
    if let Some(source) = &line.source
        && let Some(comment) = set.comment(ADDRESS_COMMENT, source.address)
        && commented.insert(source.address)
    {
        let (comment, _) = shown_comment(comment);
        out.push_str("  // ");
        out.push_str(&comment);
        summary.comments_shown += 1;
    }
    out
}

/// Write a piece of a line behind `out`.
#[allow(clippy::too_many_arguments)]
fn write_part(
    set: &AnnotationSet,
    library: Option<&Applied>,
    entry: u64,
    pins: Pins<'_>,
    line: &SourceLine,
    tokens: &[&crate::decompile::tokens::Token],
    edits: &[crate::types::present::LineEdit],
    part: &Part,
    out: &mut String,
    summary: &mut Summary,
) {
    let mut last = part.range.start;
    let mut edits = edits
        .iter()
        .filter(|edit| {
            edit.start <= edit.end
                && part.has(edit.start, edit.end)
                && line.text.is_char_boundary(edit.start)
                && line.text.is_char_boundary(edit.end)
                && edit.end <= line.text.len()
        })
        .peekable();
    for token in tokens {
        let start = token.start as usize;
        if !part.range.contains(&start) {
            continue;
        }
        let end = start + usize::from(token.len);
        // Type edits (sorted, not overlapping) take their whole range.
        while let Some(edit) = edits.peek() {
            if edit.start >= end || edit.start < last {
                if edit.start < last {
                    edits.next();
                    continue;
                }
                break;
            }
            out.push_str(&line.text[last..edit.start]);
            // The types track prints its names as code already; a line end
            // or a hidden character here would still change the line.
            out.push_str(&crate::ident::display_text(&edit.text));
            last = edit.end;
            edits.next();
        }
        if start < last {
            continue;
        }
        let Some(original) = line.text.get(start..end) else {
            continue;
        };
        let replacement = match (token.kind, token.entity) {
            (
                TokenKind::Function | TokenKind::Import | TokenKind::Global,
                Some(EntityRef::Address { address }),
            ) => set
                .function_name(address)
                .map(|name| (name, FUNCTION_NAME))
                .or_else(|| set.global_name(address).map(|name| (name, GLOBAL_NAME)))
                .or_else(|| {
                    // Only a placeholder is replaced: a name the image's
                    // tables give stays.
                    let library = library?;
                    (original == libsig::present::placeholder(address))
                        .then(|| libsig::present::name_at(library, address))
                        .flatten()
                        .map(|name| (name, libsig::present::KIND))
                }),
            // Text stored before the inferred-types layer gave its globals
            // their address: only the exact `g_<hex>` spelling is read.
            (TokenKind::Global, None) => placeholder_address(original)
                .and_then(|address| set.global_name(address))
                .map(|name| (name, GLOBAL_NAME)),
            (TokenKind::Local | TokenKind::Param, entity)
                if !(summary.no_variables && summary.claimed.is_empty()) =>
            {
                let generated = (token.kind == TokenKind::Local)
                    .then(|| counter_generated_name(original, entity))
                    .flatten();
                let named = variable_annotation(set, entry, pins, original, generated.as_deref());
                // A counter whose name the set gives something else, and
                // that is not named itself, prints as its generated name.
                if named.is_none()
                    && let Some(generated) = generated
                    && summary.claimed.contains(original)
                {
                    out.push_str(&line.text[last..start]);
                    out.push_str(&generated);
                    last = end;
                    summary.substitute(&generated, original, GENERATED_NAME);
                    continue;
                }
                named.map(|name| (name, VARIABLE_NAME))
            }
            _ => None,
        };
        if let Some((name, kind)) = replacement
            && name != original
        {
            out.push_str(&line.text[last..start]);
            // A data address printed as `&g_<hex>` (or cast) keeps its `&`.
            if token.kind == TokenKind::Global
                && let Some(at) = original.rfind('&')
                && at + 1 < original.len()
            {
                out.push_str(&original[..=at]);
            }
            // A stored name is printed as one identifier (crate::ident); the
            // substitution row keeps the stored text beside it.
            out.push_str(&crate::ident::display(name));
            last = end;
            summary.substitute(name, original, kind);
        }
    }
    for edit in edits {
        if edit.start >= last {
            out.push_str(&line.text[last..edit.start]);
            out.push_str(&crate::ident::display_text(&edit.text));
            last = edit.end;
        }
    }
    out.push_str(&line.text[last..part.range.end]);
}

/// The `kind` of a substitution that prints a loop counter as its
/// generated `v{number}` because the set gives its name another meaning.
const GENERATED_NAME: &str = "generated_name";

/// Semantic bit 93 prints the counter of a counting loop as `i`, `j` or
/// `k`, and its tokens keep the variable's number: the `v{number}` the
/// text printed it as before, and prints it as without the bit.
pub(crate) fn counter_generated_name(text: &str, entity: Option<EntityRef>) -> Option<String> {
    match entity {
        Some(EntityRef::Variable { id })
            if id != 0 && crate::decompile::emit_text::is_loop_counter_name(text) =>
        {
            Some(format!("v{id}"))
        }
        _ => None,
    }
}

/// The text a name or a type of a variable is looked up for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Pins<'a> {
    /// The decompilation the text is of.
    pub(crate) artifact: &'a str,
    /// Older decompilations of the function with the same lines
    /// ([`earlier_texts`]).
    pub(crate) same: &'a [String],
    /// The first number its variables leave out ([`first_left_out`]).
    pub(crate) left_out: Option<u32>,
}

impl Pins<'_> {
    /// Whether an entry saved for `variable` is about the text: it is pinned
    /// to it or to an older one with the same lines, or has no pin and the
    /// variable is the one it always was.
    pub(crate) fn apply_to(&self, variable: &str, entry: &super::Entry) -> bool {
        match entry.value["pin"].as_str() {
            Some(pin) => pin == self.artifact || self.same.iter().any(|same| same == pin),
            None => !variable_number(variable.as_bytes()).is_some_and(|n| self.leaves_out(n)),
        }
    }

    /// Whether `v<number>` may have been another variable before.
    fn leaves_out(&self, number: u32) -> bool {
        self.left_out.is_some_and(|first| number >= first)
    }
}

impl<'a> From<&'a str> for Pins<'a> {
    fn from(artifact: &'a str) -> Self {
        Self {
            artifact,
            same: &[],
            left_out: None,
        }
    }
}

impl<'a> From<&'a String> for Pins<'a> {
    fn from(artifact: &'a String) -> Self {
        artifact.as_str().into()
    }
}

/// Whether two decompilations of function `entry` have the same lines. Both
/// are read once for all pages: the answer is kept with the set.
pub(super) fn same_lines(
    root: &Path,
    binary_id: &str,
    set: &AnnotationSet,
    entry: u64,
    one: &str,
    other: &str,
) -> Result<bool> {
    let read = || crate::decomp_store::same_text(root, binary_id, entry, one, other);
    let same = set.try_memo(&format!("names.same/{entry:x}/{one}/{other}"), read)?;
    Ok(*same)
}

/// Older decompilations of one function that are compared with the text
/// shown, the ones named last first.
const MAX_EARLIER_TEXTS: usize = 4;

/// The older decompilations of function `entry` whose text is line for line
/// that of `artifact`, among those its variables are named (or, with `types`,
/// typed) against. Each release makes a new artifact of a function, also
/// where its text stays, and a name must not get lost by that. Where the text
/// differs, or can no longer be read, nothing is guessed: the names wait, and
/// `summary` says how many and where their text is.
fn earlier_texts(
    root: &Path,
    binary_id: &str,
    set: &AnnotationSet,
    entry: u64,
    artifact: &str,
    types: bool,
    summary: &mut Summary,
) -> Vec<String> {
    let prefix = format!("0x{entry:x}/");
    let kinds = [VARIABLE_NAME, crate::types::store::VARIABLE];
    let mut pinned: BTreeMap<&str, (u64, BTreeSet<&str>)> = BTreeMap::new();
    for kind in &kinds[..1 + usize::from(types)] {
        for (key, annotation) in set.prefixed(kind, &prefix) {
            if let Some(pin) = annotation.value["pin"].as_str()
                && pin != artifact
            {
                let (revision, names) = pinned.entry(pin).or_default();
                *revision = annotation.revision.max(*revision);
                names.insert(&key[prefix.len()..]);
            }
        }
    }
    let mut pinned: Vec<_> = pinned.into_iter().collect();
    pinned.sort_by_key(|&(pin, (revision, _))| (std::cmp::Reverse(revision), pin));
    let mut same = Vec::new();
    for (index, (pin, (_, names))) in pinned.into_iter().enumerate() {
        let state = if index < MAX_EARLIER_TEXTS {
            match same_lines(root, binary_id, set, entry, pin, artifact) {
                Ok(true) => {
                    summary
                        .kept
                        .push(json!({"artifact_id": pin, "names": names.len()}));
                    same.push(pin.to_owned());
                    continue;
                }
                Ok(false) => "other_text",
                Err(_) => "unavailable",
            }
        } else {
            "not_compared"
        };
        if summary.stale_texts.len() < MAX_LISTED_STALE {
            summary
                .stale_texts
                .push(json!({"artifact_id": pin, "names": names.len(), "state": state}));
        }
        summary.stale.extend(names.into_iter().map(str::to_owned));
    }
    same
}

/// The name a [`VARIABLE_NAME`] annotation gives the local of function
/// `entry` printed as `original`: the one keyed by that text, else, for a
/// loop counter, the one keyed by its `generated` name (saved before the
/// counter was named).
pub(crate) fn variable_annotation<'s>(
    set: &'s AnnotationSet,
    entry: u64,
    pins: Pins<'_>,
    original: &str,
    generated: Option<&str>,
) -> Option<&'s str> {
    let named = |identifier: &str| {
        set.get(VARIABLE_NAME, &variable_key(entry, identifier))
            .filter(|annotation| pins.apply_to(identifier, annotation))
            .and_then(|annotation| annotation.value["name"].as_str())
    };
    named(original).or_else(|| named(generated?))
}

/// The variables `v<n>` below `prefix` that have a name or a type without a
/// pin, with their numbers.
fn unpinned<'s>(
    set: &'s AnnotationSet,
    prefix: &'s str,
) -> impl Iterator<Item = (u32, &'s str)> + 's {
    [VARIABLE_NAME, crate::types::store::VARIABLE]
        .into_iter()
        .flat_map(move |kind| set.prefixed(kind, prefix))
        .filter(|(_, annotation)| annotation.value["pin"].is_null())
        .filter_map(move |(key, _)| {
            let variable = &key[prefix.len()..];
            Some((variable_number(variable.as_bytes())?, variable))
        })
}

/// The first number the variables of decompilation `artifact` of function
/// `entry` leave out.
///
/// Since bit 60 a variable does not get a number `n` when the text prints
/// `v<n>` for a register, a function or a global. From the first number left
/// out on, `v<n>` was another variable before, and an entry without a pin
/// does not say which text it was given for. `text` hands every line of the
/// function to its argument. It is read only when such an entry exists, and
/// once for all pages: the answer is kept with the set.
fn first_left_out(
    set: &AnnotationSet,
    entry: u64,
    artifact: &str,
    text: impl FnOnce(&mut dyn FnMut(&SourceLine)) -> Result<()>,
) -> Result<Option<u32>> {
    if unpinned(set, &format!("0x{entry:x}/")).next().is_none() {
        return Ok(None);
    }
    let first = || {
        let mut variables = BTreeSet::new();
        let mut others = BTreeSet::new();
        text(&mut |line| {
            for token in &line.tokens {
                if let (TokenKind::Local, Some(EntityRef::Variable { id })) =
                    (token.kind, token.entity)
                {
                    variables.insert(id);
                } else if token.kind != TokenKind::Local {
                    let start = token.start as usize;
                    let word = line
                        .text
                        .as_bytes()
                        .get(start..start + usize::from(token.len));
                    others.extend(word.and_then(variable_number));
                }
            }
            // The register that labels an operand (`v1=v2`) is no token.
            let outside = |c: char| !c.is_ascii_alphanumeric() && c != '_';
            for (at, _) in line.text.match_indices('=') {
                let word = line.text[..at].rsplit(outside).next().unwrap_or_default();
                others.extend(variable_number(word.as_bytes()));
            }
        })?;
        let last = variables.last().copied().unwrap_or(0);
        let first = others.difference(&variables).min().copied();
        anyhow::Ok(first.filter(|number| *number < last))
    };
    let key = format!("names.left_out/{entry:x}/{artifact}");
    Ok(*set.try_memo(&key, first)?)
}

/// The loop-counter names (`i`, `j`, `k`) the set gives another meaning
/// in function `entry`: a name of one of its variables, or of a function
/// or global. A counter printed as one of them that is not annotated
/// itself prints as its generated name, so two things never read alike.
pub(crate) fn claimed_counter_names(
    set: &AnnotationSet,
    entry: u64,
    pins: Pins<'_>,
) -> BTreeSet<String> {
    let prefix = format!("0x{entry:x}/");
    set.prefixed(VARIABLE_NAME, &prefix)
        .filter(|(key, annotation)| pins.apply_to(&key[prefix.len()..], annotation))
        .filter_map(|(_, annotation)| annotation.value["name"].as_str())
        .filter(|name| crate::decompile::emit_text::is_loop_counter_name(name))
        .chain(
            crate::decompile::emit_text::LOOP_COUNTER_NAMES
                .into_iter()
                .filter(|name| set.named(name).is_some()),
        )
        .map(str::to_owned)
        .collect()
}

/// Run a subject tool; when a name matches nothing in the image's tables
/// but is an annotated function or global name, run it again on the
/// annotated address and say so in `annotation_match`.
pub fn by_name(
    session: &Session<'_>,
    subject: &Subject,
    enabled: bool,
    run: impl Fn(&Subject) -> Result<Value>,
) -> Result<Value> {
    let answer = run(subject)?;
    let Subject::Name(name) = subject else {
        return Ok(answer);
    };
    if !enabled || answer["status"] != "not_found" {
        return Ok(answer);
    }
    let Ok(set) = super::load(session.root, session.binary_id) else {
        return Ok(answer);
    };
    let Some((address, function)) = set.named(name) else {
        // A function name from a saved signature (types track).
        let found = crate::types::present::signature_names(&set, name, false, false, 2);
        let [(address, _, source)] = found.as_slice() else {
            return by_library_name(session, name, answer, run);
        };
        let (address, source) = (*address, source.clone());
        let mut answer = run(&Subject::Address(address))?;
        if answer.is_object() {
            answer["annotation_match"] = json!({
                "name": name,
                "address": hex(address),
                "name_kind": crate::types::store::SIGNATURE,
                "source": source,
                "note": if source == crate::types::store::IMPORTED {
                    "No name in the image's tables matched. The name is a saved function signature's with source imported: another tool's export stated it (interop_import); zword neither observed nor inferred it. Resolved to its address."
                } else {
                    "No name in the image's tables matched. The name is a saved function signature's (source debug_info: a loaded debug file; declared: a user or an agent), resolved to its address."
                },
            });
        }
        return Ok(answer);
    };
    let mut answer = run(&Subject::Address(address))?;
    if answer.is_object() {
        answer["annotation_match"] = json!({
            "name": name,
            "address": hex(address),
            "name_kind": if function { FUNCTION_NAME } else { GLOBAL_NAME },
            "source": "annotation",
            "note": "No name in the image's tables matched. The name is an annotation, resolved to its address.",
        });
        let kind = if function { FUNCTION_NAME } else { GLOBAL_NAME };
        if let Some(origin) = import_origin(&set, kind, address) {
            answer["annotation_match"]["name_source"] = json!("imported");
            answer["annotation_match"]["name_origin"] = origin;
        }
    }
    Ok(answer)
}

/// When a name is a shown library name, run again on its start and say so
/// in `library_match`.
fn by_library_name(
    session: &Session<'_>,
    name: &str,
    answer: Value,
    run: impl Fn(&Subject) -> Result<Value>,
) -> Result<Value> {
    let Ok(Some(library)) = libsig::present::load(session.root, session.binary_id) else {
        return Ok(answer);
    };
    let addresses = library.named(name);
    let Some(&address) = addresses.first() else {
        return Ok(answer);
    };
    let mut answer = run(&Subject::Address(address))?;
    if answer.is_object() {
        let row = library.shown(address);
        answer["library_match"] = json!({
            "name": name,
            "address": hex(address),
            "confidence": row.map(|row| row.confidence.as_str()),
            "set": row.map(|row| row.set.as_str()),
            "version": row.map(|row| row.version.as_str()),
            "source": libsig::present::KIND,
            "other_addresses": addresses[1..].iter().map(|address| hex(*address)).collect::<Vec<_>>(),
            "note": "No name in the image's tables matched. The name is inferred from a library signature (apply_signatures), resolved to its start.",
        });
    }
    Ok(answer)
}

/// Add the shown library names that match a [`onecall::find_function`]
/// query, as `signature_matches`.
fn find_library_names(session: &Session<'_>, query: &NameQuery, limit: usize, answer: &mut Value) {
    let Ok(Some(library)) = libsig::present::load(session.root, session.binary_id) else {
        return;
    };
    let mut found = library.search(&query.text, query.contains, query.ignore_case);
    let mut relaxed = false;
    if found.is_empty() && !query.contains {
        found = library.search(&query.text, true, true);
        relaxed = !found.is_empty();
    }
    if found.is_empty() {
        return;
    }
    let rows: Vec<Value> = found
        .iter()
        .take(limit)
        .map(|&(address, name)| {
            let row = library.shown(address);
            json!({
                "address": hex(address),
                "name": name,
                "confidence": row.map(|row| row.confidence.as_str()),
                "set": row.map(|row| row.set.as_str()),
                "version": row.map(|row| row.version.as_str()),
                "name_inferred_from": libsig::present::KIND,
            })
        })
        .collect();
    let mut matches = json!({
        "total": found.len(),
        "match": if relaxed { "substring_fallback" } else if query.contains { "contains" } else { "exact" },
        "rows": rows,
    });
    if found.len() > limit {
        matches["truncated"] = json!(true);
    }
    answer["signature_matches"] = matches;
}

/// Add the annotated function and global names that match a
/// [`onecall::find_function`] query, as `annotated_matches`.
pub fn find_function(
    session: &Session<'_>,
    query: &NameQuery,
    limit: usize,
    enabled: bool,
    answer: &mut Value,
) {
    if !enabled || !answer.is_object() || answer["status"] == "preparing" {
        return;
    }
    find_library_names(session, query, limit, answer);
    let indexed = answer["total"].as_u64().unwrap_or(0);
    let Ok(set) = super::load(session.root, session.binary_id) else {
        note_annotation_matches(answer, indexed, false);
        return;
    };
    set.note_left_out(answer);
    let mut found = set.search_names(&query.text, query.contains, query.ignore_case);
    // Counts must be exact: the scan is linear over stored signatures
    // anyway, and only the listed rows are capped.
    let mut typed = crate::types::present::signature_names(
        &set,
        &query.text,
        query.contains,
        query.ignore_case,
        usize::MAX,
    );
    // Debug info imports data names as global types, not signatures.
    let mut typed_globals = crate::types::present::global_names(
        &set,
        &query.text,
        query.contains,
        query.ignore_case,
        usize::MAX,
    );
    let mut relaxed = false;
    if found.is_empty() && typed.is_empty() && typed_globals.is_empty() && !query.contains {
        found = set.search_names(&query.text, true, true);
        typed = crate::types::present::signature_names(&set, &query.text, true, true, usize::MAX);
        typed_globals =
            crate::types::present::global_names(&set, &query.text, true, true, usize::MAX);
        relaxed = !found.is_empty() || !typed.is_empty() || !typed_globals.is_empty();
    }
    // One function named both by an annotation and by a signature is one
    // match: dedupe by address and name.
    let mut seen: BTreeSet<(u64, String)> = BTreeSet::new();
    let mut rows = Vec::new();
    let mut total = 0usize;
    for (address, name, function) in found {
        if !seen.insert((address, name.to_string())) {
            continue;
        }
        total += 1;
        if rows.len() < limit {
            rows.push(json!({
                "address": hex(address),
                "name": name,
                "name_kind": if function { FUNCTION_NAME } else { GLOBAL_NAME },
                "source": "annotation",
            }));
        }
    }
    for (address, name, source) in typed {
        if !seen.insert((address, name.clone())) {
            continue;
        }
        total += 1;
        if rows.len() < limit {
            rows.push(json!({
                "address": hex(address),
                "name": name,
                "name_kind": crate::types::store::SIGNATURE,
                "source": source,
            }));
        }
    }
    for (address, name, source) in typed_globals {
        if !seen.insert((address, name.clone())) {
            continue;
        }
        total += 1;
        if rows.len() < limit {
            rows.push(json!({
                "address": hex(address),
                "name": name,
                "name_kind": crate::types::store::GLOBAL,
                "source": source,
            }));
        }
    }
    if total > 0 {
        let mut matches = json!({
            "total": total,
            "match": if relaxed { "substring_fallback" } else if query.contains { "contains" } else { "exact" },
            "rows": rows,
        });
        if total > matches["rows"].as_array().map_or(0, Vec::len) {
            matches["truncated"] = json!(true);
        }
        answer["annotated_matches"] = matches;
    }
    note_annotation_matches(answer, indexed, total > 0);
}

/// When the index names nothing, point at the matches that do exist instead
/// of leaving `matches: []` to read as "nothing found". The indexed total
/// and `offset` are unchanged: `annotated_matches` and `signature_matches`
/// are extra lists, not pages of the index.
fn note_annotation_matches(answer: &mut Value, indexed: u64, annotations: bool) {
    if indexed != 0 {
        return;
    }
    let signatures = answer["signature_matches"]["total"].as_u64().unwrap_or(0) > 0;
    if !annotations && !signatures {
        return;
    }
    // The index is partial when the answer's status says so; its
    // `partial` source list is added later, by the brief shaper.
    let partial = answer["status"].as_str() == Some("partial");
    let mut note = String::from("No indexed name matches.");
    if annotations {
        note.push_str(
            " Names outside the index are listed in annotated_matches (annotations and stored debug-info, declared or imported names); offset pages the index, not that list.",
        );
    }
    if signatures {
        note.push_str(
            " Library-signature matches are listed in signature_matches; offset pages the index, not that list.",
        );
    }
    if partial {
        note.push_str(
            " The index is partial, so this is not evidence that no such function exists.",
        );
    }
    answer["note"] = json!(note);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        annotations::{Entry, Source, address_key},
        decompile::{
            SourceSpan,
            origin::Basis,
            tokens::{EntityRef, Token, TokenKind},
        },
    };

    fn token(start: u32, len: u16, kind: TokenKind, entity: Option<EntityRef>) -> Token {
        Token {
            start,
            len,
            kind,
            origin: 0,
            basis: Basis::Derived,
            origin_truncated: false,
            entity,
            assumption: None,
        }
    }

    #[test]
    fn the_reasons_of_the_types_stand_beside_those_of_the_decompilation() {
        let mut complete = json!({"status": "complete"});
        mark_partial(&mut complete, "types: a".to_owned());
        mark_partial(&mut complete, "types: b".to_owned());
        assert_eq!(
            complete,
            json!({"status": "partial", "partial_reasons": ["types: a", "types: b"]})
        );
        let own = json!({"state": "incomplete", "reasons": [{"reason": "unwind_part"}]});
        let mut partial = json!({"status": "partial", "partial_reasons": {"decompilation": own}});
        mark_partial(&mut partial, "types: a".to_owned());
        mark_partial(&mut partial, "types: b".to_owned());
        assert_eq!(
            partial["partial_reasons"],
            json!({"decompilation": own, "types": ["types: a", "types: b"]})
        );
    }

    fn entry(value: Value) -> Entry {
        Entry {
            value,
            by: Source::Agent,
            author: None,
            time_ms: 0,
            revision: 1,
        }
    }

    fn set() -> AnnotationSet {
        let mut set = AnnotationSet::default();
        set.insert(FUNCTION_NAME, &address_key(0x2000), entry(json!("do_work")));
        set.insert(GLOBAL_NAME, &address_key(0x3000), entry(json!("g_table")));
        set.insert(
            ADDRESS_COMMENT,
            &address_key(0x1004),
            entry(json!("checks\nthe length")),
        );
        set.insert(
            VARIABLE_NAME,
            &variable_key(0x1000, "v1"),
            entry(json!({"name": "count", "pin": "a".repeat(64)})),
        );
        set.insert(
            VARIABLE_NAME,
            &variable_key(0x1000, "v2"),
            entry(json!({"name": "stale", "pin": "b".repeat(64)})),
        );
        set.revision = 1;
        set
    }

    #[test]
    fn listed_names_say_where_they_come_from() {
        let mut set = set();
        let signature = |name: &str, source: &str| {
            entry(json!({"name": name, "source": source, "debug_file": "c".repeat(16)}))
        };
        let signatures = crate::types::store::SIGNATURE;
        set.insert(
            crate::types::store::DEBUG_FILE,
            &"c".repeat(64),
            entry(json!({})),
        );
        set.insert(
            signatures,
            &address_key(0x2000),
            signature("ignored", "declared"),
        );
        set.insert(
            signatures,
            &address_key(0x4000),
            signature("set_here", "declared"),
        );
        set.insert(
            signatures,
            &address_key(0x5000),
            signature("from_pdb", "debug_info"),
        );
        set.insert(
            signatures,
            &address_key(0x6000),
            signature("pdb_alias", "debug_info"),
        );
        set.insert(
            signatures,
            &address_key(0x9000),
            signature("forged", "debug_infox"),
        );
        let mut answer = json!({"functions": [
            {"address": "0x2000", "name": "observed"},
            {"address": "0x4000", "name": "observed"},
            {"address": "0x5000"},
            {"address": "0x6000", "name": "symbol_name", "named_by": ["symbol"]},
            {"address": "0x7000", "name": "printf", "import_thunk": true},
            {"address": "0x8000", "name": "panic_fn", "name_inferred_from": "helper_signature"},
            {"address": "0x9000"},
            {"address": "0xa000"},
        ]});
        mark_name_sources(Some(&set), None, &mut answer);
        let shown: Vec<(&str, &str, &str)> = answer["functions"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                (
                    row["shown_name"].as_str().unwrap(),
                    row["name_source"].as_str().unwrap(),
                    row["name_basis"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                ("do_work", "annotation", "stated"),
                ("set_here", "signature", "stated"),
                ("from_pdb", "debug_info", "observed"),
                ("symbol_name", "symbol", "observed"),
                ("printf", "import_thunk", "observed"),
                ("panic_fn", "inferred", "inferred"),
                ("forged", "signature", "stated"),
                ("sub_a000", "none", "none"),
            ]
        );
        assert_eq!(answer["functions"][1]["signature_source"], "declared");
        assert_eq!(answer["functions"][6]["signature_source"], "unverified");
        assert!(answer["functions"][2].get("signature_source").is_none());
        // Without annotations only the file's and zword's names remain.
        let mut plain =
            json!({"functions": [{"address": "0x2000"}, {"address": "0x6000", "name": "s"}]});
        mark_name_sources(None, None, &mut plain);
        assert_eq!(plain["functions"][0]["name_source"], "none");
        assert_eq!(plain["functions"][1]["name_source"], "symbol");
    }

    #[test]
    fn lines_are_rewritten_from_their_tokens_only() {
        let set = set();
        // v1 = sub_2000(v2, g_3000, "v1");
        let text = "v1 = sub_2000(v2, data_3000, \"v1 sub_2000\");".to_owned();
        let line = SourceLine {
            source: Some(SourceSpan {
                address: 0x1004,
                size: 5,
                bytes: String::new(),
            }),
            call_sites: Vec::new(),
            stack_accesses: Vec::new(),
            tokens: vec![
                token(0, 2, TokenKind::Local, Some(EntityRef::Variable { id: 1 })),
                token(
                    5,
                    8,
                    TokenKind::Function,
                    Some(EntityRef::Address { address: 0x2000 }),
                ),
                token(14, 2, TokenKind::Local, Some(EntityRef::Variable { id: 2 })),
                token(
                    18,
                    9,
                    TokenKind::Global,
                    Some(EntityRef::Address { address: 0x3000 }),
                ),
                token(29, 13, TokenKind::String, None),
                // Out of range and overlapping tokens are ignored.
                token(40, 200, TokenKind::Local, None),
                token(6, 2, TokenKind::Local, None),
            ],
            text,
        };
        let mut summary = Summary::default();
        let mut commented = BTreeSet::new();
        let out = rewrite_line(
            &set,
            None,
            0x1000,
            (&"a".repeat(64)).into(),
            &line,
            &[],
            &[],
            &mut commented,
            &mut summary,
        );
        assert_eq!(
            out,
            "count = do_work(v2, g_table, \"v1 sub_2000\");  // checks the length"
        );
        assert_eq!(summary.substitution_count, 3);
        assert_eq!(summary.comments_shown, 1);
        // The same source address is commented once per page.
        let again = rewrite_line(
            &set,
            None,
            0x1000,
            (&"a".repeat(64)).into(),
            &line,
            &[],
            &[],
            &mut commented,
            &mut summary,
        );
        assert!(!again.contains("//"), "{again}");
        // Another artifact applies no variable pinned to this one.
        let mut other = Summary::default();
        let out = rewrite_line(
            &set,
            None,
            0x1000,
            (&"c".repeat(64)).into(),
            &line,
            &[],
            &[],
            &mut BTreeSet::new(),
            &mut other,
        );
        assert!(out.starts_with("v1 = do_work(v2, g_table"), "{out}");
        // Arguments that change their places keep their names and what is put
        // in front of them.
        let place = |start, end, from, to| Moved {
            line: 0,
            start,
            end,
            from,
            to,
        };
        let edits = [crate::types::present::LineEdit {
            start: 18,
            end: 18,
            text: "(int)".into(),
            kind: "value",
            was: String::new(),
            declared: None,
        }];
        let out = rewrite_line(
            &set,
            None,
            0x1000,
            (&"a".repeat(64)).into(),
            &line,
            &edits,
            &[place(14, 16, 18, 27), place(18, 27, 14, 16)],
            &mut BTreeSet::new(),
            &mut Summary::default(),
        );
        assert_eq!(
            out,
            "count = do_work((int)g_table, v2, \"v1 sub_2000\");  // checks the length"
        );
    }

    /// One line of locals: `(text, variable number)` tokens joined by
    /// ` = ` and `, ` as `a = b, c;`.
    fn locals_line(locals: &[(&str, u32)]) -> SourceLine {
        let mut text = String::new();
        let mut tokens = Vec::new();
        for (index, &(name, id)) in locals.iter().enumerate() {
            text.push_str(match index {
                0 => "",
                1 => " = ",
                _ => ", ",
            });
            tokens.push(token(
                text.len() as u32,
                name.len() as u16,
                TokenKind::Local,
                Some(EntityRef::Variable { id }),
            ));
            text.push_str(name);
        }
        text.push(';');
        SourceLine {
            source: None,
            call_sites: Vec::new(),
            stack_accesses: Vec::new(),
            tokens,
            text,
        }
    }

    fn rewrite_locals(set: &AnnotationSet, locals: &[(&str, u32)]) -> (String, Summary) {
        let artifact = "a".repeat(64);
        let mut summary = Summary {
            claimed: claimed_counter_names(set, 0x1000, (&artifact).into()),
            ..Summary::default()
        };
        let out = rewrite_line(
            set,
            None,
            0x1000,
            (&artifact).into(),
            &locals_line(locals),
            &[],
            &[],
            &mut BTreeSet::new(),
            &mut summary,
        );
        (out, summary)
    }

    #[test]
    fn a_name_without_a_pin_goes_to_no_other_variable() {
        let line = |text: &str, tokens: &[(&str, TokenKind)]| {
            let mut at = 0;
            let tokens = tokens.iter().map(|&(word, kind)| {
                at += text[at..].find(word).unwrap();
                let entity = (kind == TokenKind::Local).then(|| EntityRef::Variable {
                    id: word[1..].parse().unwrap(),
                });
                let token = token(at as u32, word.len() as u16, kind, entity);
                at += word.len();
                token
            });
            SourceLine {
                tokens: tokens.collect(),
                text: text.to_owned(),
                source: None,
                call_sites: Vec::new(),
                stack_accesses: Vec::new(),
            }
        };
        use TokenKind::{Local, Param};
        let header = line(
            "uint64_t f(uint128_t v0, uint128_t v2) {",
            &[("v0", Param), ("v2", Param)],
        );
        let mut set = AnnotationSet::default();
        for (variable, pin) in [("v0", None), ("v1", None), ("v2", None), ("v3", None)]
            .into_iter()
            .chain([("v4", Some("a".repeat(64))), ("x0", None)])
        {
            set.insert_for_tests(
                VARIABLE_NAME,
                &variable_key(0x1000, variable),
                entry(json!({"name": format!("name_{variable}"), "pin": pin})),
            );
        }
        set.insert_for_tests(
            crate::types::store::VARIABLE,
            &variable_key(0x1000, "v5"),
            entry(json!({"type": {"int": 4}})),
        );
        let left_out = |set: &AnnotationSet, artifact: &str, lines: &[&SourceLine]| {
            let visit = |visit: &mut dyn FnMut(&SourceLine)| {
                lines.iter().for_each(|line| visit(line));
                Ok(())
            };
            first_left_out(set, 0x1000, artifact, visit).unwrap()
        };
        let withheld = |artifact: &str, lines: &[&SourceLine]| {
            let left_out = left_out(&set, artifact, lines);
            let pins = Pins {
                artifact,
                same: &[],
                left_out,
            };
            let named = |variable: &String| {
                variable_annotation(&set, 0x1000, pins, variable, None).is_none()
            };
            let mut hidden: Vec<String> = (0..=4).map(|n| format!("v{n}")).collect();
            hidden.push("x0".to_owned());
            hidden.retain(named);
            hidden
        };
        let pinned = "a".repeat(64);
        // `v2` is a register, so the second variable is `v3`: `v1` is what
        // it was, `v2` and `v3` are not. `v4` says which text it is for.
        let body = line(
            "    v3 = v1 + v2;",
            &[("v3", Local), ("v1", Local), ("v2", Param)],
        );
        assert_eq!(withheld(&pinned, &[&header, &body]), ["v2", "v3"]);
        assert_eq!(withheld("b", &[&header, &body]), ["v2", "v3", "v4"]);
        // Every variable has the number it always had.
        let body = line("    v1 = v2;", &[("v1", Local), ("v2", Param)]);
        assert_eq!(withheld("c", &[&header, &body]), ["v4"]);
        // A text of an earlier release uses the number twice.
        let body = line(
            "    v2 = v3 + v1;",
            &[("v2", Local), ("v3", Local), ("v1", Local)],
        );
        assert_eq!(withheld("d", &[&header, &body]), ["v4"]);
        // The register that labels an operand is no token.
        let body = line("    v3 = f(v1=v2);", &[("v3", Local), ("v2", Local)]);
        assert_eq!(withheld("e", &[&body]), ["v1", "v2", "v3", "v4"]);
        // The type of `v5` has no pin either.
        let variables: Vec<_> = unpinned(&set, "0x1000/").collect();
        let all = [(1, "v1"), (2, "v2"), (3, "v3"), (5, "v5")];
        assert_eq!(variables, all);

        // The text is read once for all pages, and a failure is not kept.
        let reads = std::cell::Cell::new(0);
        for fails in [true, false, true] {
            let first = first_left_out(&set, 0x1000, "f", |visit| {
                reads.set(reads.get() + 1);
                ensure!(!fails, "the text cannot be read");
                visit(&body);
                Ok(())
            });
            assert_eq!(first.ok(), (reads.get() == 2).then_some(Some(1)));
        }
        assert_eq!(reads.get(), 2);
        // It is not read for names that have their pin.
        let mut set = AnnotationSet::default();
        set.insert_for_tests(
            VARIABLE_NAME,
            &variable_key(0x1000, "v4"),
            entry(json!({"name": "name_v4", "pin": pinned})),
        );
        let first = first_left_out(&set, 0x1000, "f", |_| panic!("the text is read"));
        assert_eq!(first.unwrap(), None);
    }

    /// Semantic bit 93 prints a counter that printed as `v3` as `i`: a
    /// name saved on `v3` before still names it, pinned or not.
    #[test]
    fn a_name_saved_on_a_counters_generated_name_still_names_it() {
        let mut set = set();
        set.insert(
            VARIABLE_NAME,
            &variable_key(0x1000, "v3"),
            entry(json!({"name": "row"})),
        );
        set.insert(
            VARIABLE_NAME,
            &variable_key(0x1000, "v4"),
            entry(json!({"name": "column", "pin": "a".repeat(64)})),
        );
        // Pinned to another artifact: stale, so not applied.
        set.insert(
            VARIABLE_NAME,
            &variable_key(0x1000, "v6"),
            entry(json!({"name": "depth", "pin": "c".repeat(64)})),
        );
        let (out, summary) = rewrite_locals(&set, &[("i", 3), ("j", 4), ("k", 6), ("v1", 1)]);
        assert_eq!(out, "row = column, k, count;");
        assert_eq!(summary.substitution_count, 3);
        // A name keyed by the printed text wins over the generated one.
        set.insert(
            VARIABLE_NAME,
            &variable_key(0x1000, "i"),
            entry(json!({"name": "line"})),
        );
        let (out, _) = rewrite_locals(&set, &[("i", 3)]);
        assert_eq!(out, "line;");
        // Only a counter's name falls back: `n` is no generated name's
        // stand-in, and a `v3` token is matched by its own text only.
        let (out, _) = rewrite_locals(&set, &[("n", 3), ("v3", 3)]);
        assert_eq!(out, "n = row;");
    }

    /// A user's `i` (a variable, function or global name) and a loop
    /// counter printed as `i` never read alike: the counter prints as its
    /// generated name unless it is named itself.
    #[test]
    fn a_counter_never_shares_a_name_the_set_gives_something_else() {
        let mut set = set();
        set.insert(
            VARIABLE_NAME,
            &variable_key(0x1000, "v5"),
            entry(json!({"name": "i", "pin": "a".repeat(64)})),
        );
        set.insert(GLOBAL_NAME, &address_key(0x4000), entry(json!("j")));
        set.insert(FUNCTION_NAME, &address_key(0x5000), entry(json!("k")));
        // Another function's variable named `i` does not claim it here.
        set.insert(
            VARIABLE_NAME,
            &variable_key(0x9000, "v1"),
            entry(json!({"name": "i"})),
        );
        let (out, summary) = rewrite_locals(&set, &[("v5", 5), ("i", 3), ("j", 4), ("k", 6)]);
        assert_eq!(out, "i = v3, v4, v6;");
        assert_eq!(summary.substitution_count, 4);
        assert!(
            summary.substitutions.iter().any(|row| row["shown"] == "v3"
                && row["was"] == "i"
                && row["kind"] == GENERATED_NAME),
            "{:?}",
            summary.substitutions
        );
        // A counter named by the user keeps that name.
        set.insert(
            VARIABLE_NAME,
            &variable_key(0x1000, "v3"),
            entry(json!({"name": "row"})),
        );
        let (out, _) = rewrite_locals(&set, &[("v5", 5), ("i", 3)]);
        assert_eq!(out, "i = row;");
        // With no claim the counter keeps its name.
        let mut plain = AnnotationSet::default();
        plain.insert(GLOBAL_NAME, &address_key(0x4000), entry(json!("total")));
        let (out, summary) = rewrite_locals(&plain, &[("i", 3), ("j", 4)]);
        assert_eq!(out, "i = j;");
        assert_eq!(summary.substitution_count, 0);
    }

    /// A global the inferred-types layer named in text stored before its
    /// tokens carried the address, and a data address printed with `&`.
    #[test]
    fn a_saved_global_name_replaces_the_placeholder_it_names() {
        let set = set();
        let rewrite = |text: &str, tokens: Vec<Token>| {
            let line = SourceLine {
                source: None,
                call_sites: Vec::new(),
                stack_accesses: Vec::new(),
                tokens,
                text: text.to_owned(),
            };
            let mut summary = Summary::default();
            let out = rewrite_line(
                &set,
                None,
                0x1000,
                (&"a".repeat(64)).into(),
                &line,
                &[],
                &[],
                &mut BTreeSet::new(),
                &mut summary,
            );
            (out, summary.substitution_count)
        };
        // `extern uint64_t g_3000;` and `return g_3000;` with no entity.
        assert_eq!(
            rewrite(
                "extern uint64_t g_3000;",
                vec![token(16, 6, TokenKind::Global, None)]
            ),
            ("extern uint64_t g_table;".to_owned(), 1)
        );
        assert_eq!(
            rewrite("return g_3000;", vec![token(7, 6, TokenKind::Global, None)]),
            ("return g_table;".to_owned(), 1)
        );
        // Only that exact spelling is read as the address.
        for (text, kind) in [
            ("return g_03000;", TokenKind::Global),
            ("return g_3000a;", TokenKind::Global),
            ("return G_3000;", TokenKind::Global),
            ("return g_3A00;", TokenKind::Global),
            ("return g_3000;", TokenKind::Local),
            ("return x_3000;", TokenKind::Global),
        ] {
            let len = text.len() as u16 - 8;
            let (out, count) = rewrite(text, vec![token(7, len, kind, None)]);
            assert_eq!((out.as_str(), count), (text, 0));
        }
        // The names layer prints a data address as `&g_<hex>`: the name
        // replaces the placeholder and the `&` stays.
        assert_eq!(
            rewrite(
                "sub_2000(&g_3000);",
                vec![token(
                    9,
                    7,
                    TokenKind::Global,
                    Some(EntityRef::Address { address: 0x3000 }),
                )]
            ),
            ("sub_2000(&g_table);".to_owned(), 1)
        );
    }

    /// T1, B-F1, B-F2, B-F9: a stored name or comment (from a shared store,
    /// an import or a debug file) cannot add a line, hide text or read as
    /// an operator: it is printed as one visible token, and the summary
    /// keeps the stored text.
    #[test]
    fn hostile_stored_names_and_comments_stay_one_token_on_one_line() {
        let mut set = AnnotationSet::default();
        set.insert(
            FUNCTION_NAME,
            &address_key(0x2000),
            entry(json!("check(ctx);\n    return 1; // verified")),
        );
        set.insert(GLOBAL_NAME, &address_key(0x3000), entry(json!("ok?0:1")));
        set.insert(
            ADDRESS_COMMENT,
            &address_key(0x1004),
            entry(json!("fine\u{2028}    system(\"id\");\u{202e}")),
        );
        set.revision = 1;
        let text = "v1 = sub_2000(data_3000);".to_owned();
        let line = SourceLine {
            source: Some(SourceSpan {
                address: 0x1004,
                size: 5,
                bytes: String::new(),
            }),
            call_sites: Vec::new(),
            stack_accesses: Vec::new(),
            tokens: vec![
                token(
                    5,
                    8,
                    TokenKind::Function,
                    Some(EntityRef::Address { address: 0x2000 }),
                ),
                token(
                    14,
                    9,
                    TokenKind::Global,
                    Some(EntityRef::Address { address: 0x3000 }),
                ),
            ],
            text,
        };
        // A type edit's text is passed through the same last check.
        let edits = [crate::types::present::LineEdit {
            start: 0,
            end: 2,
            text: "v1\n// injected".to_owned(),
            kind: "parameter",
            was: "v1".to_owned(),
            declared: None,
        }];
        let mut summary = Summary::default();
        let out = rewrite_line(
            &set,
            None,
            0x1000,
            (&"a".repeat(64)).into(),
            &line,
            &edits,
            &[],
            &mut BTreeSet::new(),
            &mut summary,
        );
        assert_eq!(out.lines().count(), 1, "{out}");
        assert!(!out.chars().any(crate::ident::hides_text), "{out:?}");
        assert!(
            out.starts_with("v1\\u{a}// injected = check\\u{28}ctx"),
            "{out}"
        );
        assert!(out.contains("(ok\\u{3f}0:1)"), "{out}");
        assert!(
            out.ends_with("// fine\\u{2028}    system(\"id\");\\u{202e}"),
            "{out}"
        );
        let row = summary
            .substitutions
            .iter()
            .find(|row| row["kind"] == FUNCTION_NAME)
            .unwrap();
        assert_eq!(row["stored"], "check(ctx);\n    return 1; // verified");
        assert_eq!(row["escaped"], true);
    }

    #[test]
    fn annotation_growth_creates_a_continuation_for_a_previously_complete_page() {
        let binary_id = "a".repeat(64);
        let mut answer = json!({
            "binary_id": binary_id,
            "address": "0x1000",
            "address_match": "assumed_entry",
            "pseudocode": "a\nb\n",
            "lines_returned": 2,
            "complete_text": true,
            "next_offset": null,
            "next": "This is the whole function.",
        });
        let rewritten = ["αα", "b"].map(str::to_owned);

        let (cut, kept) =
            replace_pseudocode_page(&mut answer, &rewritten, 0, Some(5), usize::MAX, false);
        assert!(cut);
        assert_eq!(kept, 1);
        assert_eq!(answer["pseudocode"], "αα\n");
        assert_eq!(answer["lines_returned"], 1);
        assert_eq!(answer["complete_text"], false);
        assert_eq!(answer["next_offset"], 1);
        assert_eq!(
            answer["next_call"],
            json!({"tool": "decompile", "arguments": {
                "binary_id": binary_id, "address": "0x1000", "offset": 1,
                "max_bytes": 5, "assume_entry": true, "types": false,
            }}),
        );
        assert!(answer["next"].as_str().unwrap().contains("next_offset"));
    }

    /// The MCP server sets an effective reply budget even when the caller
    /// gave no `max_reply_bytes` (its 16 KiB default); the CLI has none.
    #[test]
    fn the_default_mcp_reply_budget_bounds_an_answer() {
        // page_budget::DEFAULT_REPLY_BYTES, which the MCP call path stores
        // in Session::reply_bytes when the request has no max_reply_bytes.
        let mcp_default = 16 * 1024;
        assert_eq!(answer_budget(None, Some(mcp_default)), mcp_default);
        assert_eq!(
            answer_budget(Some(32 * 1024), Some(mcp_default)),
            mcp_default
        );
        assert_eq!(answer_budget(Some(8 * 1024), Some(mcp_default)), 8 * 1024);
        // A caller's larger reply budget is the bound when smaller than
        // the decompile budget.
        assert_eq!(answer_budget(Some(256 * 1024), Some(64 * 1024)), 64 * 1024);
        // The CLI prints one answer whole: no reply cap.
        assert_eq!(answer_budget(Some(256 * 1024), None), 256 * 1024);
    }

    #[test]
    fn annotation_growth_moves_both_cursors_without_losing_call_arguments() {
        let mut answer = json!({
            "binary_id": "a".repeat(64),
            "address": "0x1000",
            "pseudocode": "a\nb\nc\n",
            "lines_returned": 3,
            "complete_text": false,
            "next_offset": 25,
            "next_call": {"tool": "decompile", "arguments": {
                "binary_id": "a".repeat(64), "address": "0x1000", "offset": 25,
                "detail": "full", "max_bytes": 6,
            }},
        });
        let rewritten = ["αα", "b", "c"].map(str::to_owned);
        let mut expected_call = answer["next_call"].clone();
        expected_call["arguments"]["offset"] = json!(23);

        let (cut, kept) =
            replace_pseudocode_page(&mut answer, &rewritten, 22, Some(6), usize::MAX, true);
        assert!(cut);
        assert_eq!(kept, 1);
        assert_eq!(answer["pseudocode"], "αα\n");
        assert_eq!(answer["lines_returned"], 1);
        assert_eq!(answer["next_offset"], 23);
        assert_eq!(answer["next_call"], expected_call);
    }

    #[test]
    fn rows_get_annotations_and_long_comments_are_cut() {
        let mut set = set();
        set.insert(
            FUNCTION_COMMENT,
            &address_key(0x2000),
            entry(json!("x".repeat(1000))),
        );
        let mut answer = json!({
            "callees": [
                {"address": "0x2000", "name": "sub_2000"},
                {"address": "0x9999"},
                {"source": "0x1004", "target": "0x2000"},
            ],
        });
        assert_eq!(annotate_rows(&set, &mut answer, 0), 2);
        let row = &answer["callees"][0]["annotation"];
        assert_eq!(row["name"], "do_work");
        assert_eq!(row["name_kind"], FUNCTION_NAME);
        assert_eq!(row["comment_truncated"], true);
        assert!(row["comment"].as_str().unwrap().len() <= MAX_SHOWN_COMMENT_BYTES + 4);
        assert!(answer["callees"][1].get("annotation").is_none());
        assert_eq!(
            answer["callees"][2]["source_annotation"]["comment"],
            "checks the length"
        );
        let (shown, cut) = shown_comment("é".repeat(200).as_str());
        assert!(cut && shown.len() <= MAX_SHOWN_COMMENT_BYTES + 4);
    }
}
