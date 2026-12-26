//! The annotation tools shared by the CLI and the MCP server: `annotate`,
//! `annotations` (list, search, history), `export_annotations` and
//! `import_annotations`. Requests arrive as JSON values so both front ends
//! parse them the same way.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    path::Path,
};

use anyhow::{Result, bail, ensure};
use serde_json::{Map, Value, json};

use super::{
    ADDRESS_COMMENT, AnnotationSet, Applied, Edit, Entry, FORMAT_VERSION, FUNCTION_COMMENT,
    FUNCTION_NAME, GLOBAL_NAME, Outcome, Source, TAG, VARIABLE_NAME, WriteOptions, address_key,
    entry_json, load, parse_address_key, parse_variable_key, read_revision, variable_key,
};
use crate::{
    decomp_store,
    decompile::tokens::TokenKind,
    onecall::{self, DecompileOptions, Detail, Session, Subject},
};

/// Edits one `annotate` call applies.
pub const MAX_BATCH_EDITS: usize = 4096;
pub const DEFAULT_LIST: usize = 64;
pub const MAX_LIST: usize = 256;
/// Bytes of a value a brief listing shows before cutting it.
const BRIEF_VALUE_BYTES: usize = 512;
/// Revisions one history call reads.
const MAX_HISTORY_SCAN: u64 = 2048;
/// Serialized bytes of entries one export page holds.
pub const MAX_EXPORT_PAGE_BYTES: usize = 1024 * 1024;
/// Edit results an `annotate` answer lists one by one.
const MAX_LISTED_OUTCOMES: usize = 256;
/// The interchange document's format name.
pub const EXPORT_FORMAT: &str = "zword-annotations";
/// Times the names of a batch are compared with a set that other clients
/// change meanwhile. After that nothing is applied.
const MAX_NAME_CHECKS: usize = 16;
/// Pseudocode lines read to check a variable identifier.
const MAX_CHECKED_LINES: usize = 1 << 20;

const ADDRESS_KINDS: [&str; 5] = [
    FUNCTION_NAME,
    FUNCTION_COMMENT,
    ADDRESS_COMMENT,
    GLOBAL_NAME,
    super::FUNCTION_DEFINITION,
];

fn parse_address(text: &str) -> Result<u64> {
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

/// Who writes and how, for [`annotate`] and [`import`].
#[derive(Debug, Clone, Default)]
pub struct Writer {
    pub by: Source,
    pub author: Option<String>,
    pub expected_revision: Option<u64>,
}

impl Writer {
    fn options(&self) -> WriteOptions<'_> {
        WriteOptions {
            by: self.by,
            author: self.author.as_deref(),
            expected_revision: self.expected_revision,
        }
    }
}

/// One requested edit, before the key is checked against the pseudocode.
struct Requested {
    remove: bool,
    kind: String,
    key: String,
    value: Option<Value>,
    /// For a variable name: the address the caller gave and the identifier.
    variable: Option<(u64, String)>,
}

fn text_field<'a>(item: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>> {
    match item.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => Ok(Some(text)),
        Some(_) => bail!("{name} must be a string"),
    }
}

fn parse_item(item: &Value) -> Result<Requested> {
    let item = item
        .as_object()
        .ok_or_else(|| anyhow::anyhow!("an edit is an object"))?;
    for key in item.keys() {
        ensure!(
            [
                "op", "kind", "address", "variable", "key", "value", "name", "comment", "text"
            ]
            .contains(&key.as_str()),
            "unknown field {key}: an edit has op, kind, address, variable, key and value"
        );
    }
    let remove = match text_field(item, "op")? {
        None | Some("set") => false,
        Some("remove") => true,
        Some(other) => bail!("op must be set or remove, not {other}"),
    };
    let kind = text_field(item, "kind")?
        .ok_or_else(|| anyhow::anyhow!("kind is required"))?
        .to_owned();
    // A definition is checked against the image before it is saved.
    ensure!(
        kind != super::FUNCTION_DEFINITION,
        "function starts are defined with define-function (MCP define_function), which checks \
         each address against the image"
    );
    // value, or the alias that reads naturally for the kind.
    let mut value = None;
    for name in ["value", "name", "comment", "text"] {
        if let Some(given) = item.get(name).filter(|value| !value.is_null()) {
            ensure!(value.is_none(), "give the value once, as value");
            value = Some(given.clone());
        }
    }
    let address = text_field(item, "address")?
        .map(parse_address)
        .transpose()?;
    let given_key = text_field(item, "key")?;
    let mut variable = None;
    let key = match kind.as_str() {
        FUNCTION_NAME | FUNCTION_COMMENT | ADDRESS_COMMENT | GLOBAL_NAME => {
            match (address, given_key) {
                (Some(address), None) => address_key(address),
                (None, Some(key)) => key.to_owned(),
                _ => bail!("{kind} needs address"),
            }
        }
        VARIABLE_NAME => match (address, text_field(item, "variable")?, given_key) {
            (Some(address), Some(identifier), None) => {
                variable = Some((address, identifier.to_owned()));
                variable_key(address, identifier)
            }
            (None, None, Some(key)) => {
                let (address, identifier) = parse_variable_key(key).ok_or_else(|| {
                    anyhow::anyhow!("the key of variable_name is 0x<function entry>/<identifier>")
                })?;
                variable = Some((address, identifier.to_owned()));
                key.to_owned()
            }
            _ => bail!(
                "variable_name needs address (the function) and variable (the identifier the pseudocode prints, as v3)"
            ),
        },
        _ => match (given_key, address) {
            (Some(key), None) => key.to_owned(),
            (None, Some(address)) => address_key(address),
            _ => bail!("{kind} needs key"),
        },
    };
    if kind == TAG && value.is_none() && !remove {
        value = Some(Value::Bool(true));
    }
    if remove {
        ensure!(value.is_none(), "a removal takes no value");
    } else {
        ensure!(value.is_some(), "a set needs value");
    }
    Ok(Requested {
        remove,
        kind,
        key,
        value,
        variable,
    })
}

/// The pseudocode a variable name is checked against.
struct Pseudocode {
    entry: u64,
    artifact: String,
    identifiers: BTreeSet<String>,
    /// Names the text prints for a loop counter. The counter prints as
    /// `v<n>` once another variable has the name.
    counters: BTreeSet<String>,
}

/// Decompile the function at `address` and collect the identifiers of its
/// parameters and locals. `Err(answer)` is a decompile answer without
/// pseudocode (preparing, unsupported, not found).
fn pseudocode(
    session: &Session<'_>,
    address: u64,
) -> Result<std::result::Result<Pseudocode, Value>> {
    let answer = onecall::decompile(
        session,
        &Subject::Address(address),
        DecompileOptions {
            max_bytes: 1,
            tables_first: true,
            ..Default::default()
        },
    )?;
    let (Some(artifact), Some(entry)) = (
        answer["decompilation"]["artifact_id"].as_str(),
        answer["address"]
            .as_str()
            .and_then(|text| parse_address(text).ok()),
    ) else {
        return Ok(Err(answer));
    };
    let line_count = answer["decompilation"]["line_count"].as_u64().unwrap_or(0) as usize;
    let mut identifiers = BTreeSet::new();
    let mut counters = BTreeSet::new();
    let mut at = 0;
    while at < line_count.min(MAX_CHECKED_LINES) {
        let page = decomp_store::read_decompilation_page(
            session.root,
            session.binary_id,
            entry,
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
                if matches!(token.kind, TokenKind::Local | TokenKind::Param) {
                    let start = token.start as usize;
                    if let Some(text) = line.text.get(start..start + usize::from(token.len)) {
                        // A loop counter is named by the name it printed as
                        // before (and prints as when the set gives its name
                        // another meaning) as well.
                        if token.kind == TokenKind::Local
                            && let Some(generated) =
                                super::present::counter_generated_name(text, token.entity)
                        {
                            identifiers.insert(generated);
                            counters.insert(text.to_owned());
                        }
                        identifiers.insert(text.to_owned());
                    }
                }
            }
        }
    }
    Ok(Ok(Pseudocode {
        entry,
        artifact: artifact.to_owned(),
        identifiers,
        counters,
    }))
}

fn error_row(index: usize, message: impl Into<String>) -> Value {
    json!({"index": index, "message": message.into()})
}

/// The edits after which two variables of a text would read as one: a
/// variable has the name the text gives another one, and that one has no
/// other name when the batch is applied. Two can swap their names, and one
/// can take the name of another that moves away. `code` has the texts the
/// batch names variables of, by function, and `same` says whether two
/// decompilations of a function have the same lines.
fn shared_names(
    set: &AnnotationSet,
    edits: &[(usize, Edit)],
    code: &BTreeMap<u64, &Pseudocode>,
    same: impl Fn(u64, &str, &str) -> bool,
) -> Vec<Value> {
    let edits = || {
        edits
            .iter()
            .filter(|(_, edit)| edit.kind() == VARIABLE_NAME)
            .filter_map(|(index, edit)| {
                let (entry, identifier) = parse_variable_key(edit.key())?;
                Some((*index, edit, entry, identifier))
            })
    };
    // The names in these functions as the batch leaves them.
    let functions: BTreeSet<u64> = edits().map(|(_, _, entry, _)| entry).collect();
    let prefixes: Vec<String> = functions.iter().map(|e| format!("0x{e:x}/")).collect();
    let mut after: BTreeMap<&str, &Value> = prefixes
        .iter()
        .flat_map(|prefix| set.prefixed(VARIABLE_NAME, prefix))
        .map(|(key, saved)| (key, &saved.value))
        .collect();
    for (_, edit, _, _) in edits() {
        match edit {
            Edit::Set { key, value, .. } | Edit::Restore { key, value, .. } => {
                after.insert(key, value);
            }
            Edit::Remove { key, .. } => {
                after.remove(key.as_str());
            }
        }
    }
    let owners: HashMap<(u64, &str), (&str, &Value)> = after
        .iter()
        .filter_map(|(key, value)| {
            let (entry, identifier) = parse_variable_key(key)?;
            Some(((entry, value["name"].as_str()?), (identifier, *value)))
        })
        .collect();
    // Two entries are about one text unless their pins say otherwise.
    let one_text =
        |entry: u64, one: &Value, other: &Value| match (one["pin"].as_str(), other["pin"].as_str())
        {
            (Some(one), Some(other)) => one == other || same(entry, one, other),
            _ => true,
        };
    let mut errors = Vec::new();
    for (index, edit, entry, identifier) in edits() {
        let message = if let Some(value) = after.get(edit.key()) {
            let taken = value["name"].as_str().filter(|name| {
                *name != identifier
                    && code.get(&entry).is_some_and(|code| {
                        code.identifiers.contains(*name) && !code.counters.contains(*name)
                    })
            });
            let Some(taken) = taken else { continue };
            let moves = after.get(variable_key(entry, taken).as_str());
            if moves.is_some_and(|other| {
                one_text(entry, other, value) && other["name"].as_str() != Some(taken)
            }) {
                continue;
            }
            format!(
                "{taken} is already the name of another variable of the pseudocode of {}: choose a name for {identifier} that the text does not use, or give {taken} another name in the same batch",
                onecall::hex(entry),
            )
        } else {
            // Without its name the variable is what the text calls it.
            let was = set.get(VARIABLE_NAME, edit.key());
            let owner = owners.get(&(entry, identifier));
            let (Some(was), Some((other, value))) = (was, owner) else {
                continue;
            };
            if !one_text(entry, &was.value, value) {
                continue;
            }
            format!(
                "{identifier} is the name of {other} now: give {other} another name in the same batch"
            )
        };
        errors.push(error_row(index, message));
    }
    errors
}

#[cfg(test)]
thread_local! {
    /// For tests: another client that writes after the names of a batch were
    /// compared and before it is applied.
    static OTHER_CLIENT: std::cell::Cell<Option<fn(&Session<'_>)>> =
        const { std::cell::Cell::new(None) };
}

/// Apply a batch of edits given as JSON objects, atomically.
pub fn annotate(session: &Session<'_>, items: &[Value], writer: &Writer) -> Result<Value> {
    ensure!(
        (1..=MAX_BATCH_EDITS).contains(&items.len()),
        "edits must hold 1 to {MAX_BATCH_EDITS} edits"
    );
    let mut errors = Vec::new();
    let mut requested = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        match parse_item(item) {
            Ok(edit) => requested.push(Some(edit)),
            Err(error) => {
                errors.push(error_row(index, format!("{error:#}")));
                requested.push(None);
            }
        }
    }
    // Variable names are checked against the function's pseudocode, and
    // pinned to it.
    let mut functions: HashMap<u64, std::result::Result<Pseudocode, String>> = HashMap::new();
    let mut edits = Vec::with_capacity(items.len());
    for (index, edit) in requested.into_iter().enumerate() {
        let Some(mut edit) = edit else { continue };
        if edit.kind == VARIABLE_NAME
            && !edit.remove
            && let Some((address, identifier)) = edit.variable.clone()
        {
            if !functions.contains_key(&address) {
                let checked = match pseudocode(session, address)? {
                    Ok(code) => Ok(code),
                    Err(answer) if answer["status"] == "preparing" => return Ok(answer),
                    Err(answer) => Err(format!(
                        "the function at {} has no pseudocode to name variables in ({}: {})",
                        onecall::hex(address),
                        answer["status"].as_str().unwrap_or("failed"),
                        answer["message"].as_str().unwrap_or("no message"),
                    )),
                };
                functions.insert(address, checked);
            }
            match &functions[&address] {
                Err(message) => {
                    errors.push(error_row(index, message.clone()));
                    continue;
                }
                Ok(code) if !code.identifiers.contains(&identifier) => {
                    let known: Vec<&String> = code.identifiers.iter().take(32).collect();
                    errors.push(error_row(
                        index,
                        format!(
                            "{identifier} is not a parameter or local of the pseudocode of {} (artifact {}); it has {known:?}",
                            onecall::hex(code.entry),
                            code.artifact
                        ),
                    ));
                    continue;
                }
                Ok(code) => {
                    edit.key = variable_key(code.entry, &identifier);
                    let name = edit.value.take().unwrap_or(Value::Null);
                    let name = match name {
                        Value::Object(object) => object.get("name").cloned().unwrap_or(Value::Null),
                        other => other,
                    };
                    edit.value = Some(json!({"name": name, "pin": code.artifact}));
                }
            }
        }
        // B-F1, B-F2: a name an agent gives is printed as code. Lookalike
        // or invisible letters, and operators outside a C++ template list,
        // would make the pseudocode read as something else: refused here
        // (and escaped where a stored one is shown).
        if matches!(edit.kind.as_str(), FUNCTION_NAME | GLOBAL_NAME)
            && !edit.remove
            && let Some(name) = edit.value.as_ref().and_then(Value::as_str)
            && !crate::ident::is_plain_annotation(name)
        {
            errors.push(error_row(
                index,
                format!(
                    "{name:?} is not a plain name: use ASCII letters, digits and _ $ @ . :, with < > , * & and spaces only inside a balanced C++ template list and ~ only after :: (a destructor)"
                ),
            ));
            continue;
        }
        edits.push((
            index,
            if edit.remove {
                Edit::Remove {
                    kind: edit.kind,
                    key: edit.key,
                }
            } else {
                Edit::Set {
                    kind: edit.kind,
                    key: edit.key,
                    value: edit.value.unwrap_or(Value::Null),
                }
            },
        ));
    }
    let batch: Vec<Edit> = edits.iter().map(|(_, edit)| edit.clone()).collect();
    let code: BTreeMap<u64, &Pseudocode> = functions
        .values()
        .filter_map(|code| code.as_ref().ok())
        .map(|code| (code.entry, code))
        .collect();
    let names = batch.iter().any(|edit| edit.kind() == VARIABLE_NAME);
    let mut tries = 0;
    loop {
        let set = load(session.root, session.binary_id)?;
        if errors.is_empty() {
            errors = shared_names(&set, &edits, &code, |entry, one, other| {
                // A text that cannot be read shows no names.
                let (root, binary_id) = (session.root, session.binary_id);
                super::present::same_lines(root, binary_id, &set, entry, one, other)
                    .unwrap_or(false)
            });
        }
        if !errors.is_empty() {
            return Ok(json!({
                "status": "rejected",
                "binary_id": session.binary_id,
                "revision": set.revision(),
                "errors": errors,
                "message": "No edit was applied: a batch applies all of its edits or none. Fix the listed edits and send the batch again.",
            }));
        }
        // The names of the variables were compared with this revision. If
        // another client changed it since, they are compared again.
        let mut options = writer.options();
        if names && options.expected_revision.is_none() {
            options.expected_revision = Some(set.revision());
        }
        #[cfg(test)]
        if let Some(write) = OTHER_CLIENT.get() {
            write(session);
        }
        let applied = super::apply(session.root, session.binary_id, &batch, &options)?;
        let changed = matches!(applied, Applied::Conflict { .. });
        let asked = writer.expected_revision.is_some();
        tries += 1;
        if changed && !asked && tries < MAX_NAME_CHECKS {
            continue;
        }
        let mut answer = applied_json(session.binary_id, &edits, applied);
        if changed && !asked {
            answer["message"] = json!(
                "Other clients kept changing the annotations while the names of this batch were compared with them. Nothing was applied. Send the batch again."
            );
        }
        return Ok(answer);
    }
}

fn outcomes_json(edits: &[(usize, Edit)], outcomes: &[Outcome]) -> (Value, Value) {
    let mut counts: Map<String, Value> = Map::new();
    let mut rows = Vec::new();
    for ((index, edit), outcome) in edits.iter().zip(outcomes) {
        let count = counts.entry(outcome.as_str()).or_insert(json!(0));
        *count = json!(count.as_u64().unwrap_or(0) + 1);
        if rows.len() < MAX_LISTED_OUTCOMES {
            let mut row = json!({
                "index": index,
                "kind": edit.kind(),
                "key": edit.key(),
                "outcome": outcome.as_str(),
            });
            if let Some(previous) = outcome.previous() {
                row["previous"] = brief_entry(previous);
            }
            rows.push(row);
        }
    }
    (Value::Object(counts), Value::Array(rows))
}

fn applied_json(binary_id: &str, edits: &[(usize, Edit)], applied: Applied) -> Value {
    match applied {
        Applied::Applied { revision, outcomes } | Applied::Unchanged { revision, outcomes } => {
            let changed = outcomes
                .iter()
                .any(|outcome| !matches!(outcome, Outcome::Unchanged | Outcome::Absent));
            let (counts, rows) = outcomes_json(edits, &outcomes);
            let mut answer = json!({
                "status": if changed { "applied" } else { "unchanged" },
                "binary_id": binary_id,
                "revision": revision,
                "outcomes": counts,
                "edits": rows,
                "next": "Annotated names and comments now appear in decompile, callers, callees, xrefs, find_function, function_at and list_functions, marked as annotations. List them with the annotations tool.",
            });
            if outcomes.len() > MAX_LISTED_OUTCOMES {
                answer["edits_listed"] = json!(MAX_LISTED_OUTCOMES);
            }
            answer
        }
        Applied::Rejected { revision, errors } => json!({
            "status": "rejected",
            "binary_id": binary_id,
            "revision": revision,
            "errors": errors
                .iter()
                .map(|error| error_row(
                    edits.get(error.index).map_or(error.index, |(index, _)| *index),
                    error.message.clone()
                ))
                .collect::<Vec<_>>(),
            "message": "No edit was applied: a batch applies all of its edits or none.",
        }),
        Applied::Conflict { revision, expected } => json!({
            "status": "conflict",
            "binary_id": binary_id,
            "revision": revision,
            "expected_revision": expected,
            "message": "The annotations changed since expected_revision. Nothing was applied. List them again and resend the batch with the new revision, or without expected_revision.",
        }),
    }
}

fn brief_value(value: &Value) -> (Value, bool) {
    match value {
        Value::String(text) if text.len() > BRIEF_VALUE_BYTES => {
            let mut end = BRIEF_VALUE_BYTES;
            while !text.is_char_boundary(end) {
                end -= 1;
            }
            (json!(text[..end]), true)
        }
        Value::Array(_) | Value::Object(_)
            if serde_json::to_vec(value).map_or(0, |bytes| bytes.len()) > BRIEF_VALUE_BYTES =>
        {
            (json!("(structured value; pass detail full)"), true)
        }
        other => (other.clone(), false),
    }
}

fn brief_entry(entry: &Entry) -> Value {
    let (value, cut) = brief_value(&entry.value);
    let mut row = json!({
        "value": value,
        "by": entry.by,
        "time_ms": entry.time_ms,
        "revision": entry.revision,
    });
    if let Some(author) = &entry.author {
        row["author"] = json!(author);
    }
    if cut {
        row["value_truncated"] = json!(true);
    }
    row
}

/// What [`list`] returns.
#[derive(Debug, Clone, Default)]
pub struct Listing {
    pub kind: Option<String>,
    /// Case-insensitive substring of the key or the text of the value.
    pub query: Option<String>,
    /// Entries of this address: its names and comments, and the variables
    /// of the function that starts there.
    pub address: Option<String>,
    pub offset: usize,
    pub limit: usize,
    pub detail: Detail,
    /// Show the history of one entry (`kind` and `address` or `key`).
    pub history: bool,
    pub key: Option<String>,
    /// History: read revisions below this one.
    pub before: Option<u64>,
    /// Only keys that start with this text, compared byte for byte (for
    /// example `bookmark.` for the GUI's bookmark notes).
    pub key_prefix: Option<String>,
}

/// List or search the annotations of a binary, or the history of one.
pub fn list(root: &Path, binary_id: &str, listing: &Listing) -> Result<Value> {
    ensure!(
        (1..=MAX_LIST).contains(&listing.limit),
        "limit must be between 1 and {MAX_LIST}"
    );
    if let Some(query) = &listing.query {
        ensure!(
            !query.is_empty() && query.len() <= onecall::MAX_QUERY_BYTES,
            "query must be 1 to {} bytes",
            onecall::MAX_QUERY_BYTES
        );
    }
    if let Some(prefix) = &listing.key_prefix {
        ensure!(
            !prefix.is_empty() && prefix.len() <= onecall::MAX_QUERY_BYTES,
            "key_prefix must be 1 to {} bytes",
            onecall::MAX_QUERY_BYTES
        );
        ensure!(
            !listing.history,
            "key_prefix lists entries; history needs kind and address or one key"
        );
    }
    let set = load(root, binary_id)?;
    if listing.history {
        return history(root, binary_id, set.revision(), listing);
    }
    let address = listing.address.as_deref().map(parse_address).transpose()?;
    let address_key = address.map(address_key);
    let variable_prefix = address.map(|address| format!("0x{address:x}/"));
    let query = listing.query.as_deref().map(str::to_lowercase);
    // A key prefix reads only the keys that have it.
    let candidates: Box<dyn Iterator<Item = (&str, &str, &Entry)>> =
        match listing.key_prefix.as_deref() {
            Some(prefix) => Box::new(set.iter_prefixed(prefix)),
            None => Box::new(set.iter()),
        };
    let mut matched = candidates.filter(|(kind, key, entry)| {
        if listing
            .kind
            .as_deref()
            .is_some_and(|wanted| wanted != *kind)
        {
            return false;
        }
        if listing.key.as_deref().is_some_and(|wanted| wanted != *key) {
            return false;
        }
        if let (Some(address_key), Some(prefix)) = (&address_key, &variable_prefix) {
            let hit = if *kind == VARIABLE_NAME {
                key.starts_with(prefix.as_str())
            } else {
                key == address_key
            };
            if !hit {
                return false;
            }
        }
        if let Some(query) = &query {
            let text = match &entry.value {
                Value::String(text) => text.to_lowercase(),
                Value::Object(object) => object
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_lowercase(),
                _ => String::new(),
            };
            if !key.to_lowercase().contains(query) && !text.contains(query) {
                return false;
            }
        }
        true
    });
    let mut rows = Vec::new();
    let mut total = 0;
    for (kind, key, entry) in matched.by_ref() {
        if total >= listing.offset && rows.len() < listing.limit {
            rows.push(match listing.detail {
                Detail::Full => entry_json(kind, key, entry),
                Detail::Brief => {
                    let mut row = brief_entry(entry);
                    row["kind"] = json!(kind);
                    row["key"] = json!(key);
                    row
                }
            });
        }
        total += 1;
    }
    let end = listing.offset.saturating_add(rows.len());
    let kinds: Map<String, Value> = set
        .kinds()
        .map(|(kind, count)| (kind.to_owned(), json!(count)))
        .collect();
    let mut answer = json!({
        "status": "complete",
        "binary_id": binary_id,
        "revision": set.revision(),
        "source": "annotation",
        "kinds": kinds,
        "total": total,
        "offset": listing.offset,
        "next_offset": (end < total).then_some(end),
        "entries": rows,
        "note": "Every entry was stated by a user or an agent (by), not observed or inferred by zword. A variable_name value pins the decompilation artifact it was checked against.",
    });
    // Only a filtered answer names its prefix, so other answers keep their
    // bytes.
    if let Some(prefix) = &listing.key_prefix {
        answer["key_prefix"] = json!(prefix);
    }
    set.note_left_out(&mut answer);
    Ok(answer)
}

fn history(root: &Path, binary_id: &str, newest: u64, listing: &Listing) -> Result<Value> {
    let kind = listing
        .kind
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("history needs kind and address or key"))?;
    let key = match (&listing.key, &listing.address) {
        (Some(key), None) => key.clone(),
        (None, Some(address)) if ADDRESS_KINDS.contains(&kind) => {
            address_key(parse_address(address)?)
        }
        _ => bail!(
            "history needs kind and address or key (for variable_name the key 0x<entry>/<identifier>)"
        ),
    };
    let start = listing
        .before
        .map_or(newest, |before| before.saturating_sub(1).min(newest));
    let stop = start.saturating_sub(MAX_HISTORY_SCAN);
    let mut rows = Vec::new();
    let mut revision = start;
    while revision > stop && rows.len() < listing.limit {
        if let Some(logged) = read_revision(root, binary_id, revision)? {
            for edit in logged
                .edits
                .iter()
                .filter(|edit| edit.kind == kind && edit.key == key)
            {
                let mut row = json!({
                    "revision": revision,
                    "time_ms": edit.time_ms,
                    "by": edit.by,
                });
                if let Some(author) = &edit.author {
                    row["author"] = json!(author);
                }
                match &edit.value {
                    Some(value) => row["value"] = brief_value(value).0,
                    None => row["removed"] = json!(true),
                }
                rows.push(row);
            }
        }
        revision -= 1;
    }
    Ok(json!({
        "status": if revision == 0 { "complete" } else { "partial" },
        "binary_id": binary_id,
        "revision": newest,
        "kind": kind,
        "key": key,
        "history": rows,
        "next_before": (revision > 0).then_some(revision + 1),
        "note": "Newest first. Each row is one revision that set or removed the entry. When status is partial, repeat with before set to next_before for older revisions.",
    }))
}

/// The interchange document of a binary's annotations, or one page of it.
/// `offset` counts entries; a page holds at most `max_bytes` of entries.
pub fn export(
    root: &Path,
    binary_id: &str,
    offset: usize,
    max_bytes: usize,
    expected_revision: Option<u64>,
) -> Result<Value> {
    let set = load(root, binary_id)?;
    if let Some(expected) = expected_revision
        && expected != set.revision()
    {
        return Ok(json!({
            "status": "conflict",
            "binary_id": binary_id,
            "revision": set.revision(),
            "expected_revision": expected,
            "message": "The annotations changed while the export was paged. Start again at offset 0.",
        }));
    }
    let mut entries = Vec::new();
    let mut bytes = 0;
    let mut next = None;
    for (position, (kind, key, entry)) in set.iter().enumerate().skip(offset) {
        let row = entry_json(kind, key, entry);
        let size = serde_json::to_vec(&row)?.len() + 1;
        if bytes + size > max_bytes && !entries.is_empty() {
            next = Some(position);
            break;
        }
        bytes += size;
        entries.push(row);
    }
    let mut document = json!({
        "format": EXPORT_FORMAT,
        "version": FORMAT_VERSION,
        "binary_id": binary_id,
        "revision": set.revision(),
        "entry_count": set.len(),
        "entries": entries,
    });
    if offset > 0 || next.is_some() {
        document["offset"] = json!(offset);
        document["next_offset"] = json!(next);
        document["note"] = json!(
            "One page of the document. Repeat with offset set to next_offset and revision set to this revision; the pages' entries together are the set."
        );
    }
    set.note_left_out(&mut document);
    Ok(document)
}

/// The whole interchange document, written to `out` as [`export`] with no
/// paging would give it (pretty-printed), one entry at a time: the
/// document is never held in memory. Returns the revision, the entry count
/// and the bytes written.
pub fn export_to(
    root: &Path,
    binary_id: &str,
    out: impl std::io::Write,
) -> Result<(u64, usize, u64)> {
    use serde::ser::{SerializeMap, SerializeSeq};

    struct Entries<'a>(&'a super::AnnotationSet);
    impl serde::Serialize for Entries<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
            for (kind, key, entry) in self.0.iter() {
                seq.serialize_element(&entry_json(kind, key, entry))?;
            }
            seq.end()
        }
    }
    struct Document<'a> {
        header: Map<String, Value>,
        set: &'a super::AnnotationSet,
    }
    impl serde::Serialize for Document<'_> {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            // The keys in the order the document's map holds them.
            let mut map = serializer.serialize_map(Some(self.header.len()))?;
            for (key, value) in &self.header {
                if key == "entries" {
                    map.serialize_entry(key, &Entries(self.set))?;
                } else {
                    map.serialize_entry(key, value)?;
                }
            }
            map.end()
        }
    }
    struct Counting<W> {
        inner: W,
        bytes: u64,
    }
    impl<W: std::io::Write> std::io::Write for Counting<W> {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            let written = self.inner.write(buf)?;
            self.bytes += written as u64;
            Ok(written)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            self.inner.flush()
        }
    }

    let set = load(root, binary_id)?;
    let mut header = json!({
        "format": EXPORT_FORMAT,
        "version": FORMAT_VERSION,
        "binary_id": binary_id,
        "revision": set.revision(),
        "entry_count": set.len(),
        "entries": Value::Null,
    });
    set.note_left_out(&mut header);
    let Value::Object(header) = header else {
        unreachable!("an object literal")
    };
    let mut out = Counting {
        inner: std::io::BufWriter::with_capacity(1 << 16, out),
        bytes: 0,
    };
    serde_json::to_writer_pretty(&mut out, &Document { header, set: &set })?;
    std::io::Write::flush(&mut out)?;
    Ok((set.revision(), set.len(), out.bytes))
}

/// One entry of an interchange document as read for an import: the fields
/// an import uses, each as given (checked when the entry is converted).
#[derive(serde::Deserialize, Default)]
pub struct ImportRow {
    #[serde(default)]
    kind: Value,
    #[serde(default)]
    key: Value,
    #[serde(default)]
    value: Value,
    #[serde(default)]
    by: Value,
    #[serde(default)]
    author: Value,
    #[serde(default)]
    time_ms: Value,
}

/// An interchange document as read for an import: its header and its
/// entries, nothing else (other keys are ignored, as [`import`] ignores
/// them).
#[derive(serde::Deserialize, Default)]
pub struct ImportDocument {
    #[serde(default)]
    format: Value,
    #[serde(default)]
    version: Value,
    #[serde(default)]
    binary_id: Value,
    #[serde(default)]
    next_offset: Value,
    /// `None` when the document has no entries array.
    #[serde(default, deserialize_with = "entries_or_none")]
    entries: Option<Vec<ImportRow>>,
}

fn entries_or_none<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Vec<ImportRow>>, D::Error> {
    // Anything but an array is "no entries array", as in `import`.
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Option<Vec<ImportRow>>;
        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("an entries array")
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(
            self,
            mut seq: A,
        ) -> Result<Self::Value, A::Error> {
            let mut rows = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(1 << 16));
            while let Some(row) = seq.next_element::<RowOrOther>()? {
                if rows.len() > super::MAX_ENTRIES {
                    // Counted, not kept: the import refuses the document.
                    rows.push(ImportRow::default());
                    continue;
                }
                rows.push(row.0);
            }
            Ok(Some(rows))
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut map: A,
        ) -> Result<Self::Value, A::Error> {
            while map
                .next_entry::<serde::de::IgnoredAny, serde::de::IgnoredAny>()?
                .is_some()
            {}
            Ok(None)
        }
        fn visit_unit<E>(self) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
            Ok(None)
        }
        fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
            Ok(None)
        }
    }
    /// An entry that is not an object reads as one without fields.
    struct RowOrOther(ImportRow);
    impl<'de> serde::Deserialize<'de> for RowOrOther {
        fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            match Value::deserialize(deserializer)? {
                Value::Object(mut object) => {
                    let mut take = |key: &str| object.remove(key).unwrap_or(Value::Null);
                    Ok(RowOrOther(ImportRow {
                        kind: take("kind"),
                        key: take("key"),
                        value: take("value"),
                        by: take("by"),
                        author: take("author"),
                        time_ms: take("time_ms"),
                    }))
                }
                _ => Ok(RowOrOther(ImportRow::default())),
            }
        }
    }
    deserializer.deserialize_any(Visitor)
}

/// [`import`] of a document read with [`ImportDocument`]: the entries are
/// moved into the batch instead of being copied.
pub fn import_document(
    root: &Path,
    binary_id: &str,
    document: ImportDocument,
    replace: bool,
    allow_other_binary: bool,
    writer: &Writer,
) -> Result<Value> {
    let header = Header {
        format: &document.format,
        version: &document.version,
        binary_id: &document.binary_id,
        next_offset: &document.next_offset,
    };
    import_rows(
        root,
        binary_id,
        header,
        document.entries,
        replace,
        allow_other_binary,
        writer,
    )
}

struct Header<'a> {
    format: &'a Value,
    version: &'a Value,
    binary_id: &'a Value,
    next_offset: &'a Value,
}

/// Merge (`replace` false) or replace the set with an interchange
/// document, as one revision.
pub fn import(
    root: &Path,
    binary_id: &str,
    document: &Value,
    replace: bool,
    allow_other_binary: bool,
    writer: &Writer,
) -> Result<Value> {
    // The text of a NID database (`crate::vita::nid_db`), not a document.
    if let Value::String(text) = document {
        ensure!(
            !replace,
            "a NID database adds names; replace does not apply to it"
        );
        return crate::vita::nid_db::import(root, binary_id, text, writer);
    }
    let header = Header {
        format: &document["format"],
        version: &document["version"],
        binary_id: &document["binary_id"],
        next_offset: document.get("next_offset").unwrap_or(&Value::Null),
    };
    let rows = document["entries"].as_array().map(|entries| {
        entries
            .iter()
            .map(|row| ImportRow {
                kind: row["kind"].clone(),
                key: row["key"].clone(),
                value: row["value"].clone(),
                by: row["by"].clone(),
                author: row["author"].clone(),
                time_ms: row["time_ms"].clone(),
            })
            .collect::<Vec<_>>()
    });
    import_rows(
        root,
        binary_id,
        header,
        rows,
        replace,
        allow_other_binary,
        writer,
    )
}

fn import_rows(
    root: &Path,
    binary_id: &str,
    document: Header<'_>,
    entries: Option<Vec<ImportRow>>,
    replace: bool,
    allow_other_binary: bool,
    writer: &Writer,
) -> Result<Value> {
    let rejected = |message: String| {
        json!({
            "status": "rejected",
            "binary_id": binary_id,
            "message": message,
        })
    };
    if *document.format != EXPORT_FORMAT || *document.version != FORMAT_VERSION {
        return Ok(rejected(format!(
            "the document is not a {EXPORT_FORMAT} document of version {FORMAT_VERSION}"
        )));
    }
    let source = document.binary_id.as_str().unwrap_or_default();
    if !source.eq_ignore_ascii_case(binary_id) && !allow_other_binary {
        return Ok(rejected(format!(
            "the document holds the annotations of binary {source}; pass allow_other_binary to apply them to {binary_id} (addresses are kept as they are)"
        )));
    }
    if !document.next_offset.is_null() {
        return Ok(rejected(
            "the document is one page of a paged export: join the pages' entries first".to_owned(),
        ));
    }
    let Some(entries) = entries else {
        return Ok(rejected("the document has no entries array".to_owned()));
    };
    if entries.len() > super::MAX_ENTRIES {
        return Ok(rejected(format!(
            "the document holds more than {} entries",
            super::MAX_ENTRIES
        )));
    }
    // The batch takes each entry's value; nothing is copied.
    let mut batch = Vec::with_capacity(entries.len());
    let mut errors = Vec::new();
    for (index, row) in entries.into_iter().enumerate() {
        let parsed = (|| -> Result<Edit> {
            let Value::String(kind) = row.kind else {
                bail!("kind is missing");
            };
            let Value::String(key) = row.key else {
                bail!("key is missing");
            };
            let by = match &row.by {
                Value::Null => None,
                Value::String(by) => Some(by.parse()?),
                _ => bail!("by must be agent or user"),
            };
            let author = match row.author {
                Value::Null => None,
                Value::String(author) => Some(author),
                _ => bail!("author must be a string"),
            };
            let time_ms = match &row.time_ms {
                Value::Null => None,
                value => Some(
                    value
                        .as_u64()
                        .ok_or_else(|| anyhow::anyhow!("time_ms must be a number"))?,
                ),
            };
            Ok(Edit::Restore {
                kind,
                key,
                value: row.value,
                by,
                author,
                time_ms,
            })
        })();
        match parsed {
            Ok(edit) => batch.push(edit),
            Err(error) => errors.push(error_row(index, format!("{error:#}"))),
        }
    }
    if !errors.is_empty() {
        return Ok(json!({
            "status": "rejected",
            "binary_id": binary_id,
            "errors": errors.into_iter().take(MAX_LISTED_OUTCOMES).collect::<Vec<_>>(),
            "message": "Nothing was imported.",
        }));
    }
    let imported = batch.len();
    if replace {
        let present: std::collections::HashSet<(&str, &str)> =
            batch.iter().map(|edit| (edit.kind(), edit.key())).collect();
        let set = super::load_stored(root, binary_id)?;
        let removals: Vec<Edit> = set
            .iter()
            .filter(|(kind, key, _)| !present.contains(&(*kind, *key)))
            .map(|(kind, key, _)| Edit::remove(kind, key))
            .collect();
        drop(present);
        batch.extend(removals);
    }
    let applied = super::apply(root, binary_id, &batch, &writer.options())?;
    // The answer needs each edit's index, kind and key only.
    let edits: Vec<(usize, Edit)> = batch
        .into_iter()
        .enumerate()
        .map(|(position, edit)| {
            let index = if position < imported {
                position
            } else {
                usize::MAX
            };
            let edit = match edit {
                Edit::Remove { .. } => edit,
                other => Edit::remove(other.kind(), other.key()),
            };
            (index, edit)
        })
        .collect();
    let mut answer = applied_json(binary_id, &edits, applied);
    answer["mode"] = json!(if replace { "replace" } else { "merge" });
    // Per-edit rows of an import are rarely useful and can be many.
    if let Some(object) = answer.as_object_mut() {
        object.remove("edits");
        object.remove("edits_listed");
        object.remove("next");
    }
    Ok(answer)
}

/// Whether `key` is a canonical key of an address-keyed kind.
pub fn is_address_key(kind: &str, key: &str) -> bool {
    ADDRESS_KINDS.contains(&kind) && parse_address_key(key).is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        annotations::NOTE,
        strings::{fixtures, import_fixture},
    };

    /// A name saved for an older decompilation says something about the text
    /// where that one has the same lines, and only there.
    #[test]
    fn names_of_an_older_text_count_where_its_lines_are_the_same() {
        let named = |variable: &str, name: &str, pin: &str| {
            let value = json!({"name": name, "pin": pin.repeat(64)});
            (variable_key(0x1000, variable), value)
        };
        let set = |entries: &[(String, Value)]| {
            let mut set = AnnotationSet::default();
            for (key, value) in entries {
                let entry = json!({"value": value, "time_ms": 0, "revision": 1});
                let entry = serde_json::from_value(entry).unwrap();
                set.insert_for_tests(VARIABLE_NAME, key, entry);
            }
            set
        };
        let code = Pseudocode {
            entry: 0x1000,
            artifact: "a".repeat(64),
            identifiers: ["v1", "v3"].map(str::to_owned).into(),
            counters: BTreeSet::new(),
        };
        let errors = |set: &AnnotationSet, edit: Edit, same: bool| {
            shared_names(
                set,
                &[(0, edit)],
                &[(0x1000, &code)].into(),
                |entry, _, _| {
                    assert_eq!(entry, 0x1000);
                    same
                },
            )
            .len()
        };
        // v3 is shown by its older name, so v1 can have the one of the text.
        let old = set(&[named("v3", "width", "b")]);
        let (key, value) = named("v1", "v3", "a");
        let edit = || Edit::set(VARIABLE_NAME, key.clone(), value.clone());
        assert_eq!(
            (errors(&old, edit(), true), errors(&old, edit(), false)),
            (0, 1)
        );
        // Without the older name v3 is v3 again, as v1 is.
        let both = set(&[named("v3", "width", "b"), named("v1", "v3", "a")]);
        let edit = || Edit::Remove {
            kind: VARIABLE_NAME.to_owned(),
            key: variable_key(0x1000, "v3"),
        };
        assert_eq!(
            (errors(&both, edit(), true), errors(&both, edit(), false)),
            (1, 0)
        );
    }

    #[test]
    fn edits_are_parsed_strictly() {
        let item = parse_item(&json!({"kind": "function_name", "address": "401000", "name": "f"}))
            .unwrap();
        assert_eq!(
            (item.key.as_str(), item.value),
            ("0x401000", Some(json!("f")))
        );
        let tag = parse_item(&json!({"kind": "tag", "key": "seen"})).unwrap();
        assert_eq!(tag.value, Some(json!(true)));
        let variable = parse_item(
            &json!({"kind": "variable_name", "address": "0x10", "variable": "v2", "value": "n"}),
        )
        .unwrap();
        assert_eq!(variable.key, "0x10/v2");
        for (bad, needle) in [
            (json!([]), "object"),
            (
                json!({"kind": "tag", "key": "a", "colour": 1}),
                "unknown field",
            ),
            (json!({"kind": "note", "key": "a"}), "needs value"),
            (
                json!({"kind": "note", "key": "a", "value": "x", "text": "y"}),
                "once",
            ),
            (
                json!({"kind": "note", "key": "a", "op": "drop", "value": "x"}),
                "op must",
            ),
            (
                json!({"kind": "tag", "key": "a", "op": "remove", "value": true}),
                "no value",
            ),
            (
                json!({"kind": "function_name", "value": "f"}),
                "needs address",
            ),
            (
                json!({"kind": "function_name", "address": "0xzz", "value": "f"}),
                "hexadecimal",
            ),
            (
                json!({"kind": "function_name", "address": "0x".to_owned() + &"f".repeat(17), "value": "f"}),
                "hexadecimal",
            ),
            (
                json!({"kind": "variable_name", "address": "0x10", "value": "n"}),
                "variable",
            ),
            (json!({"kind": 7, "key": "a", "value": "x"}), "string"),
        ] {
            let error = format!("{:#}", parse_item(&bad).err().unwrap());
            assert!(error.contains(needle), "{bad}: {error}");
        }
    }

    /// Another client that writes each time between the comparison of the
    /// names and the batch: nothing is applied that was not compared with the
    /// set it goes into.
    #[test]
    fn a_batch_whose_names_are_never_compared_in_time_is_not_applied() {
        let scratch = fixtures::Scratch::new("annot-race");
        let root = &scratch.0;
        let id = import_fixture(root, &fixtures::elf64());
        let open = || bail!("the image is not needed");
        let session = Session::new(root, &id, &open);
        let writer = Writer {
            by: Source::Agent,
            author: None,
            expected_revision: None,
        };
        let key = variable_key(0x1000, "v3");
        let named = Edit::set(VARIABLE_NAME, &*key, json!({"name": "width", "pin": null}));
        super::super::apply(root, &id, &[named], &writer.options()).unwrap();
        fn note(session: &Session<'_>) {
            let set = load(session.root, session.binary_id).unwrap();
            let comment = Edit::set(ADDRESS_COMMENT, address_key(set.revision()), "seen");
            let options = WriteOptions::default();
            super::super::apply(session.root, session.binary_id, &[comment], &options).unwrap();
        }
        let removal = [json!({"kind": VARIABLE_NAME, "key": key, "op": "remove"})];
        OTHER_CLIENT.set(Some(note));
        let answer = annotate(&session, &removal, &writer).unwrap();
        OTHER_CLIENT.set(None);
        assert_eq!(answer["status"], "conflict", "{answer}");
        let message = answer["message"].as_str().unwrap();
        assert!(message.starts_with("Other clients kept"), "{message}");
        let set = load(root, &id).unwrap();
        assert!(set.get(VARIABLE_NAME, &key).is_some());
        assert_eq!(set.kind(ADDRESS_COMMENT).count(), MAX_NAME_CHECKS);
        // Alone it goes through at once.
        let answer = annotate(&session, &removal, &writer).unwrap();
        assert_eq!(answer["status"], "applied", "{answer}");
        assert!(load(root, &id).unwrap().get(VARIABLE_NAME, &key).is_none());
    }

    #[test]
    fn streamed_export_and_typed_import_match_the_document_forms() {
        let scratch = fixtures::Scratch::new("annot-stream");
        let root = &scratch.0;
        let id = import_fixture(root, &fixtures::elf64());
        let writer = Writer {
            by: Source::User,
            author: Some("me".to_owned()),
            expected_revision: None,
        };
        let mut edits: Vec<Edit> = (0..300)
            .map(|index| Edit::set(ADDRESS_COMMENT, address_key(0x1000 + index), "c \"q\" é"))
            .collect();
        edits.push(Edit::set(
            "type.struct",
            "s",
            json!({"a": [1, 2, {"b": null}]}),
        ));
        super::super::apply(root, &id, &edits, &writer.options()).unwrap();
        // The streamed file is the whole document, pretty-printed, byte
        // for byte.
        let document = export(root, &id, 0, usize::MAX, None).unwrap();
        let mut streamed = Vec::new();
        let (revision, count, bytes) = export_to(root, &id, &mut streamed).unwrap();
        assert_eq!(streamed, serde_json::to_vec_pretty(&document).unwrap());
        assert_eq!((revision, count, bytes), (1, 301, streamed.len() as u64));
        // An empty set streams as the empty document.
        let other = fixtures::Scratch::new("annot-stream-empty");
        let other_id = import_fixture(&other.0, &fixtures::elf64());
        let mut empty = Vec::new();
        export_to(&other.0, &other_id, &mut empty).unwrap();
        assert_eq!(
            empty,
            serde_json::to_vec_pretty(&export(&other.0, &other_id, 0, usize::MAX, None).unwrap())
                .unwrap()
        );
        // The typed import answers as the general one, on a good document
        // and on bad ones.
        let cases = [
            document.clone(),
            json!({"format": "zword-annotations", "version": 1, "binary_id": other_id, "entries": "x"}),
            json!({"format": "zword-annotations", "version": 1, "binary_id": other_id,
                   "entries": [{"kind": "note", "key": "k", "value": "v", "by": 3}, 7]}),
            json!({"format": "other", "version": 1, "entries": []}),
        ];
        for (index, case) in cases.iter().enumerate() {
            let mut case = case.clone();
            if index == 0 {
                case["binary_id"] = json!(other_id);
            }
            let general = import(&other.0, &other_id, &case, false, false, &writer).unwrap();
            let fresh = fixtures::Scratch::new("annot-stream-typed");
            let fresh_id = import_fixture(&fresh.0, &fixtures::elf64());
            assert_eq!(fresh_id, other_id);
            let typed: ImportDocument =
                serde_json::from_slice(&serde_json::to_vec(&case).unwrap()).unwrap();
            let typed = import_document(&fresh.0, &fresh_id, typed, false, false, &writer).unwrap();
            assert_eq!(typed, general, "case {index}");
        }
    }

    #[test]
    fn a_key_prefix_lists_only_keys_that_start_with_it() {
        let scratch = fixtures::Scratch::new("annot-prefix");
        let root = &scratch.0;
        let id = import_fixture(root, &fixtures::elf64());
        let writer = Writer {
            by: Source::User,
            author: None,
            expected_revision: None,
        };
        // A key prefix is exact and case-sensitive, and pages like any
        // listing.
        let bookmarks = [0x401000_u64, 0x401010, 0x402000];
        let edits: Vec<Edit> = bookmarks
            .iter()
            .map(|address| Edit::set(NOTE, format!("bookmark.0x{address:x}"), "here"))
            .chain([
                Edit::set(NOTE, "Bookmark.0x1".to_owned(), "case"),
                Edit::set(NOTE, "bookmarks_old".to_owned(), "not a bookmark key"),
                Edit::set(TAG, "bookmark.reviewed".to_owned(), true),
            ])
            .collect();
        let applied = super::super::apply(root, &id, &edits, &writer.options()).unwrap();
        assert!(matches!(applied, Applied::Applied { .. }), "{applied:?}");
        let prefixed = |offset, limit, kind: Option<&str>| {
            list(
                root,
                &id,
                &Listing {
                    key_prefix: Some("bookmark.".to_owned()),
                    kind: kind.map(str::to_owned),
                    offset,
                    limit,
                    ..Default::default()
                },
            )
            .unwrap()
        };
        let first = prefixed(0, 2, Some(NOTE));
        assert_eq!(first["key_prefix"], "bookmark.");
        assert_eq!(first["total"], 3, "{first}");
        assert_eq!(first["next_offset"], 2);
        assert_eq!(first["entries"][0]["key"], "bookmark.0x401000");
        let rest = prefixed(2, 2, Some(NOTE));
        assert_eq!(rest["entries"][0]["key"], "bookmark.0x402000");
        assert!(rest["next_offset"].is_null());
        // Without a kind every kind's keys with the prefix match.
        assert_eq!(prefixed(0, 64, None)["total"], 4);
        // The counts of kinds stay the whole set's.
        assert_eq!(first["kinds"][NOTE], 5);
        for bad in [String::new(), "b".repeat(onecall::MAX_QUERY_BYTES + 1)] {
            let refused = list(
                root,
                &id,
                &Listing {
                    key_prefix: Some(bad),
                    limit: 1,
                    ..Default::default()
                },
            );
            assert!(refused.is_err());
        }
        let history = list(
            root,
            &id,
            &Listing {
                key_prefix: Some("bookmark.".to_owned()),
                history: true,
                kind: Some(NOTE.to_owned()),
                key: Some("bookmark.0x401000".to_owned()),
                limit: 1,
                ..Default::default()
            },
        );
        assert!(history.is_err());
    }

    #[test]
    fn export_list_and_import_round_trip_and_refuse_bad_documents() {
        let scratch = fixtures::Scratch::new("annot-tools");
        let root = &scratch.0;
        let id = import_fixture(root, &fixtures::elf64());
        let writer = Writer {
            by: Source::User,
            author: Some("me".to_owned()),
            expected_revision: None,
        };
        let edits: Vec<Edit> = (0..40)
            .map(|index| Edit::set(NOTE, format!("n{index:02}"), "x".repeat(600)))
            .collect();
        super::super::apply(root, &id, &edits, &writer.options()).unwrap();

        // Pages of a listing; long values are cut in brief.
        let listing = Listing {
            limit: 16,
            ..Default::default()
        };
        let page = list(root, &id, &listing).unwrap();
        assert_eq!(
            (page["total"].clone(), page["next_offset"].clone()),
            (json!(40), json!(16))
        );
        assert_eq!(page["entries"][0]["value_truncated"], true);
        let searched = list(
            root,
            &id,
            &Listing {
                query: Some("N3".to_owned()),
                limit: 64,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(searched["total"], 10);
        assert!(searched.get("key_prefix").is_none());

        // An export in pages joins to the whole set.
        let mut entries = Vec::new();
        let mut offset = 0;
        loop {
            let page = export(root, &id, offset, 4096, Some(1)).unwrap();
            entries.extend(page["entries"].as_array().unwrap().iter().cloned());
            match page["next_offset"].as_u64() {
                Some(next) => offset = next as usize,
                None => break,
            }
        }
        assert_eq!(entries.len(), 40);
        assert_eq!(
            export(root, &id, 0, 4096, Some(9)).unwrap()["status"],
            "conflict"
        );
        let whole = export(root, &id, 0, usize::MAX, None).unwrap();
        assert!(whole.get("next_offset").is_none());

        // Unchanged on a second import; replace with a part removes the rest.
        let again = import(root, &id, &whole, false, false, &writer).unwrap();
        assert_eq!(again["status"], "unchanged", "{again}");
        let mut part = whole.clone();
        part["entries"].as_array_mut().unwrap().truncate(5);
        let replaced = import(root, &id, &part, true, false, &writer).unwrap();
        assert_eq!(replaced["outcomes"]["removed"], 35, "{replaced}");

        let other = {
            let mut document = whole.clone();
            document["binary_id"] = json!("ab".repeat(32));
            document
        };
        for (document, needle) in [
            (json!({"format": "other"}), "not a zword-annotations"),
            (other.clone(), "allow_other_binary"),
            (
                json!({"format": EXPORT_FORMAT, "version": 1, "binary_id": id}),
                "no entries",
            ),
            (
                json!({"format": EXPORT_FORMAT, "version": 1, "binary_id": id, "entries": [], "next_offset": 3}),
                "paged",
            ),
        ] {
            let answer = import(root, &id, &document, false, false, &writer).unwrap();
            assert_eq!(answer["status"], "rejected", "{answer}");
            assert!(
                answer["message"].as_str().unwrap().contains(needle),
                "{answer}"
            );
        }
        for entry in [
            json!({"kind": "note", "key": "a", "value": "x", "by": "robot"}),
            json!({"kind": "note", "key": "a", "value": "x", "author": 5}),
            json!({"kind": "note", "value": "x"}),
            json!({"kind": "note", "key": "a", "value": "x", "time_ms": -1}),
            json!({"kind": "function_name", "key": "0x10", "value": "sub_10"}),
        ] {
            let document =
                json!({"format": EXPORT_FORMAT, "version": 1, "binary_id": id, "entries": [entry]});
            let answer = import(root, &id, &document, false, false, &writer).unwrap();
            assert_eq!(answer["status"], "rejected", "{entry}: {answer}");
        }
        let moved = import(root, &id, &other, false, true, &writer).unwrap();
        assert_eq!(moved["status"], "applied", "{moved}");
    }
}
