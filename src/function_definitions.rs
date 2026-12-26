//! Function starts a user defined for one binary: `zword define-function`
//! and the MCP `define_function` tool (issue #22).
//!
//! A definition says "a function starts at this address". It is neither
//! observed in the image nor inferred by zword: it is the user's statement,
//! and every answer labels it so (confidence `user`, evidence
//! `user_definition`). Definitions are saved with the binary's annotations
//! (kind [`FUNCTION_DEFINITION`], key the address), so they are durable,
//! shared by every process on the store, and written atomically with any
//! name given for them.
//!
//! Discovery seeds every definition as a function start and traverses its
//! body ([`crate::discovery::UserStart`]). The function index records the
//! digest of the definitions it was built with and is rebuilt when they
//! change; a sweep planned with definitions has its own sweep ID.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::Arc,
};

use anyhow::{Result, ensure};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::{
    analysis::{self, InstructionSet, Limits},
    annotations::{
        self, AnnotationSet, Applied, Edit, FUNCTION_DEFINITION, FUNCTION_NAME, Outcome,
        WriteOptions, address_key, parse_address_key, tools::Writer,
    },
    arm32::ArmMode,
    discovery::UserStart,
    function_index::{Containing, ExtentKind, FunctionIndex},
    onecall::{self, Session},
};

/// Entries one request may define or remove.
pub const MAX_BATCH: usize = 4096;
/// Rows of each kind a reply lists; the counts cover every entry.
const MAX_LISTED_ROWS: usize = 256;
/// Functions one request analyzes to check that a start is not inside one
/// of their decoded instructions. Starts inside further functions are
/// reported as not checked.
const MAX_BOUNDARY_CHECKS: usize = 512;
const BOUNDARY_LIMITS: Limits = Limits {
    max_instructions: 100_000,
    max_blocks: 10_000,
};

/// The definitions of one binary at one annotation revision.
#[derive(Debug, Default)]
pub struct Definitions {
    /// By address.
    pub starts: Vec<UserStart>,
    /// SHA-256 of the definitions, or `None` when there are none. A
    /// function index and a sweep plan record the digest they were made
    /// with.
    pub digest: Option<String>,
}

fn mode_name(mode: Option<ArmMode>) -> &'static str {
    match mode {
        Some(ArmMode::Thumb) => "thumb",
        Some(ArmMode::Arm) => "arm",
        None => "native",
    }
}

/// The definitions in an annotation set (built once per set).
pub fn of_set(set: &AnnotationSet) -> Arc<Definitions> {
    set.memo("function_definitions/v1", || {
        let mut starts: Vec<UserStart> = set
            .kind(FUNCTION_DEFINITION)
            .filter_map(|(key, entry)| {
                let address = parse_address_key(key)?;
                let arm_mode = match entry.value.get("arm_mode").and_then(Value::as_str) {
                    Some("thumb") => Some(ArmMode::Thumb),
                    Some("arm") => Some(ArmMode::Arm),
                    _ => None,
                };
                Some(UserStart { address, arm_mode })
            })
            .collect();
        starts.sort_by_key(|start| start.address);
        let digest = (!starts.is_empty()).then(|| {
            let mut hasher = Sha256::new();
            hasher.update(b"zword-function-definitions-v1\n");
            for start in &starts {
                hasher.update(format!(
                    "{:x} {}\n",
                    start.address,
                    mode_name(start.arm_mode)
                ));
            }
            format!("{:x}", hasher.finalize())
        });
        Definitions { starts, digest }
    })
}

/// The current definitions of a binary.
pub fn load(root: &std::path::Path, binary_id: &str) -> Result<Arc<Definitions>> {
    Ok(of_set(annotations::load(root, binary_id)?.as_ref()))
}

/// One entry of a request: an address (hexadecimal; bit 0 set selects
/// Thumb on ARM32) and an optional name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Requested {
    pub address: String,
    pub name: Option<String>,
}

/// Read a list of entries: a JSON array of `{"address", "name"}` objects
/// or address strings (or an object whose `functions` is such an array),
/// or text with one `address [name]` per line, separated by a tab or
/// spaces; blank lines and lines starting with `#` are skipped.
pub fn parse_list(text: &str) -> Result<Vec<Requested>> {
    let trimmed = text.trim_start();
    if trimmed.starts_with('[') || trimmed.starts_with('{') {
        let value: Value = serde_json::from_str(trimmed)?;
        let rows = match &value {
            Value::Array(rows) => rows,
            Value::Object(object) => object
                .get("functions")
                .and_then(Value::as_array)
                .ok_or_else(|| anyhow::anyhow!("a JSON object list holds a functions array"))?,
            _ => unreachable!("checked by the first character"),
        };
        return rows.iter().map(requested_of_json).collect();
    }
    let mut rows = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (address, name) = match line.split_once('\t') {
            Some((address, name)) => (address.trim(), Some(name.trim())),
            None => match line.split_once(char::is_whitespace) {
                Some((address, name)) => (address, Some(name.trim())),
                None => (line, None),
            },
        };
        rows.push(Requested {
            address: address.to_owned(),
            name: name.filter(|name| !name.is_empty()).map(str::to_owned),
        });
    }
    Ok(rows)
}

/// One entry given as JSON: an address string, or `{"address", "name"}`.
pub fn requested_of_json(row: &Value) -> Result<Requested> {
    match row {
        Value::String(address) => Ok(Requested {
            address: address.clone(),
            name: None,
        }),
        Value::Object(object) => {
            for key in object.keys() {
                ensure!(
                    key == "address" || key == "name",
                    "unknown field {key}: an entry has address and name"
                );
            }
            let address = object
                .get("address")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("an entry needs an address string"))?;
            let name = match object.get("name") {
                None | Some(Value::Null) => None,
                Some(Value::String(name)) => Some(name.clone()),
                Some(_) => anyhow::bail!("name must be a string"),
            };
            Ok(Requested {
                address: address.to_owned(),
                name,
            })
        }
        _ => anyhow::bail!("an entry is an address string or an object with address and name"),
    }
}

fn parse_hex(text: &str) -> std::result::Result<u64, String> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .unwrap_or(text);
    if !(1..=16).contains(&digits.len()) || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("the address must be 1 to 16 hexadecimal digits, as 0x401000".to_owned());
    }
    u64::from_str_radix(digits, 16).map_err(|error| error.to_string())
}

fn rejected(index: usize, address: &str, reason: impl Into<String>) -> Value {
    json!({"index": index, "address": address, "reason": reason.into()})
}

/// A start that passed every check.
struct Accepted {
    index: usize,
    address: u64,
    arm_mode: Option<ArmMode>,
    name: Option<String>,
    /// Checks that could not be made, with why.
    unchecked: Vec<&'static str>,
    /// What the index knew at the address before this request.
    known: Option<Value>,
    conflict: Option<Value>,
    /// The function whose inferred next-start extent held the address; it
    /// now ends at the defined start.
    follows: Option<Value>,
}

/// The decoded instructions of one indexed function, as `(start, end)`.
type Instructions = std::result::Result<Vec<(u64, u64)>, String>;

fn instructions_of(image: &crate::image::Image, entry: u64) -> Instructions {
    match analysis::analyze_function(image, entry, BOUNDARY_LIMITS) {
        Ok(graph) => {
            let mut spans: Vec<(u64, u64)> = graph
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .map(|instruction| {
                    (
                        instruction.address,
                        instruction
                            .address
                            .saturating_add(u64::from(instruction.size.max(1))),
                    )
                })
                .collect();
            spans.sort_unstable();
            Ok(spans)
        }
        Err(error) => Err(format!("{error:#}").chars().take(256).collect()),
    }
}

fn function_record(index: &FunctionIndex, function: &crate::function_index::Function) -> Value {
    let mut row = json!({
        "start": onecall::hex(function.address),
        "end": onecall::hex(function.end),
        "extent": function.extent_kind(),
        "confidence": function.confidence(),
    });
    if let Some(name) = index.function_name(function) {
        row["name"] = json!(name.name);
    }
    row
}

/// What a request checks its starts against: the image and the function
/// index as they were before the request.
struct Checker<'a> {
    image: &'a crate::image::Image,
    isa: InstructionSet,
    code: Vec<crate::discovery::ExecutableRange>,
    index: &'a FunctionIndex,
    /// The decoded instructions of indexed functions, by start.
    bodies: HashMap<u64, Instructions>,
    /// Discovery's decoded instructions, for instruction sets whose
    /// alignment does not settle the boundary. Made once, when first needed.
    decoded: Option<crate::discovery::DecodedSet>,
}

/// Whether every instruction of the set has one width, so that alignment
/// alone puts a start on an instruction boundary.
fn fixed_width(isa: InstructionSet) -> bool {
    matches!(
        isa,
        InstructionSet::Aarch64
            | InstructionSet::Arm32(ArmMode::Arm)
            | InstructionSet::MipsI
            | InstructionSet::R5900
            | InstructionSet::Mips(_)
            | InstructionSet::Sparc(_)
            | InstructionSet::Cell(_)
    )
}

impl Checker<'_> {
    /// Check one requested start. `Err` is the reason it is refused.
    fn check(
        &mut self,
        requested: &Requested,
        position: usize,
    ) -> std::result::Result<Accepted, String> {
        let given = parse_hex(requested.address.trim())?;
        let (address, arm_mode) = match self.isa.arm_mode() {
            // Bit 0 selects Thumb, as in an ARM function symbol.
            Some(_) if given & 1 == 1 => (given & !1, Some(ArmMode::Thumb)),
            Some(_) => (given, Some(ArmMode::Arm)),
            None => (given, None),
        };
        let decoder = match arm_mode {
            Some(mode) => InstructionSet::Arm32(mode),
            None => self.isa,
        };
        if address >= decoder.address_space_end() {
            return Err(format!(
                "{} is outside the 32-bit address space of this image",
                onecall::hex(address)
            ));
        }
        if !self.image.is_executable_address(address) {
            return Err(format!(
                "{} is not inside an executable segment of this image",
                onecall::hex(address)
            ));
        }
        if !self
            .code
            .get(self.code.partition_point(|range| range.end <= address))
            .is_some_and(|range| range.start <= address)
        {
            return Err(format!(
                "{} is executable but outside the code discovery reads (for a Mach-O, its \
                 instruction sections; never its header)",
                onecall::hex(address)
            ));
        }
        if !decoder.is_aligned(address) {
            return Err(format!(
                "{} is not aligned to an instruction boundary of {}",
                onecall::hex(given),
                match decoder {
                    InstructionSet::Arm32(ArmMode::Thumb) => "Thumb (2 bytes)",
                    InstructionSet::Arm32(ArmMode::Arm) =>
                        "ARM (4 bytes; set bit 0 of the address for a Thumb start)",
                    _ => "this architecture",
                }
            ));
        }
        if let Some(name) = &requested.name {
            annotations::validate_name(name)?;
            if !crate::ident::is_plain_annotation(name) {
                return Err(format!(
                    "{name:?} is not a plain name: use ASCII letters, digits and _ $ @ . :, with \
                     < > , * & and spaces only inside a balanced C++ template list"
                ));
            }
        }
        let mut accepted = Accepted {
            index: position,
            address,
            arm_mode,
            name: requested.name.clone(),
            unchecked: Vec::new(),
            known: None,
            conflict: None,
            follows: None,
        };
        if let Some(function) = self.index.at_entry(address) {
            accepted.known = Some(function_record(self.index, &function));
            return Ok(accepted);
        }
        let mut boundary_checked = fixed_width(decoder);
        if let Containing::Inside(function) = self.index.containing(address) {
            let mut on_body = false;
            if self.bodies.len() >= MAX_BOUNDARY_CHECKS
                && !self.bodies.contains_key(&function.address)
            {
                accepted.unchecked.push(
                    "enclosing_function: this request already analyzed its limit of enclosing \
                     functions",
                );
            } else {
                let image = self.image;
                let spans = self
                    .bodies
                    .entry(function.address)
                    .or_insert_with(|| instructions_of(image, function.address));
                if let Ok(spans) = spans {
                    let after = spans.partition_point(|(start, _)| *start <= address);
                    if let Some(&(start, end)) = after.checked_sub(1).map(|at| &spans[at]) {
                        if start < address && address < end {
                            return Err(format!(
                                "{} is inside the instruction at {} of the function at {}",
                                onecall::hex(address),
                                onecall::hex(start),
                                onecall::hex(function.address)
                            ));
                        }
                        on_body = start == address;
                    }
                }
            }
            let record = function_record(self.index, &function);
            if on_body || function.extent_kind() == ExtentKind::Declared {
                let mut conflict = record;
                conflict["note"] = json!(if on_body {
                    "The start is an instruction of this function's decoded body. The \
                     definition makes it a function start; the enclosing function keeps its \
                     start and body."
                } else {
                    "The start is inside this function's declared extent. The definition makes \
                     it a function start; the declared extent is not shortened."
                });
                accepted.conflict = Some(conflict);
            } else {
                // Only the inferred next-start extent holds it: the function
                // now ends at the defined start.
                accepted.follows = Some(record);
            }
        }
        if !boundary_checked {
            let image = self.image;
            let decoded = self.decoded.get_or_insert_with(|| {
                crate::discovery::discover_with_decoded(
                    image,
                    crate::function_index::DISCOVERY_LIMITS,
                )
                .1
            });
            if decoded.is_interior(address) {
                let start = (1..16)
                    .filter_map(|back| address.checked_sub(back))
                    .find(|&start| {
                        decoded.is_start(start) && decoded.instruction_end(start) > address
                    });
                return Err(match start {
                    Some(start) => format!(
                        "{} is inside the decoded instruction at {}",
                        onecall::hex(address),
                        onecall::hex(start)
                    ),
                    None => format!("{} is inside a decoded instruction", onecall::hex(address)),
                });
            }
            boundary_checked = true;
        }
        debug_assert!(boundary_checked);
        Ok(accepted)
    }
}

fn row(accepted: &Accepted, outcome: &str) -> Value {
    let mut row = json!({
        "index": accepted.index,
        "address": onecall::hex(accepted.address),
        "outcome": outcome,
        "provenance": "user",
    });
    if let Some(mode) = accepted.arm_mode {
        row["arm_mode"] = json!(mode_name(Some(mode)));
    }
    if let Some(name) = &accepted.name {
        row["name"] = json!(name);
    }
    if let Some(known) = &accepted.known {
        row["already_indexed"] = known.clone();
    }
    if let Some(conflict) = &accepted.conflict {
        row["inside_function"] = conflict.clone();
    }
    if let Some(follows) = &accepted.follows {
        row["follows_function"] = follows.clone();
    }
    if !accepted.unchecked.is_empty() {
        row["not_checked"] = json!(accepted.unchecked);
    }
    row
}

/// Define the requested function starts (or with `remove`, delete their
/// definitions) for the session's binary. Each entry is checked on its
/// own: refused entries are listed with their reasons and the others are
/// saved together as one annotation revision.
pub fn define(
    session: &Session<'_>,
    requests: &[Requested],
    remove: bool,
    writer: &Writer,
) -> Result<Value> {
    ensure!(
        (1..=MAX_BATCH).contains(&requests.len()),
        "a request defines 1 to {MAX_BATCH} function starts"
    );
    if remove {
        return remove_definitions(session, requests, writer);
    }
    let (_, image) = match session.image()? {
        Ok(opened) => opened,
        Err(message) => {
            return Ok(json!({
                "status": "unsupported",
                "binary_id": session.binary_id,
                "message": message,
            }));
        }
    };
    let Some(isa) = InstructionSet::for_image(image) else {
        return Ok(json!({
            "status": "unsupported",
            "binary_id": session.binary_id,
            "message": format!(
                "zword decodes no {} {} code, so it cannot traverse a function defined in it",
                image.info.architecture, image.info.format
            ),
        }));
    };
    let index = match session.functions(0, 1)? {
        Ok(index) => index,
        Err(answer) => return Ok(answer),
    };
    let mut checker = Checker {
        image,
        isa,
        code: crate::discovery::user_start_code_ranges(image)?,
        index: &index,
        bodies: HashMap::new(),
        decoded: None,
    };
    let mut refused = Vec::new();
    let mut accepted: Vec<Accepted> = Vec::new();
    let mut seen = HashSet::new();
    for (position, requested) in requests.iter().enumerate() {
        match checker.check(requested, position) {
            Ok(entry) if !seen.insert(entry.address) => refused.push(rejected(
                position,
                &requested.address,
                format!("{} is listed twice", onecall::hex(entry.address)),
            )),
            Ok(entry) => accepted.push(entry),
            Err(reason) => refused.push(rejected(position, &requested.address, reason)),
        }
    }
    if accepted.is_empty() {
        return Ok(json!({
            "status": "failed",
            "binary_id": session.binary_id,
            "defined": 0,
            "refused_count": refused.len(),
            "refused": refused.iter().take(MAX_LISTED_ROWS).collect::<Vec<_>>(),
            "message": "No start was defined: every entry was refused. Each refused entry says why.",
        }));
    }
    let mut edits = Vec::with_capacity(accepted.len() * 2);
    for entry in &accepted {
        let mut value = Map::new();
        if let Some(mode) = entry.arm_mode {
            value.insert("arm_mode".into(), json!(mode_name(Some(mode))));
        }
        edits.push(Edit::set(
            FUNCTION_DEFINITION,
            address_key(entry.address),
            Value::Object(value),
        ));
        if let Some(name) = &entry.name {
            edits.push(Edit::set(
                FUNCTION_NAME,
                address_key(entry.address),
                name.clone(),
            ));
        }
    }
    let options = WriteOptions {
        by: writer.by,
        author: writer.author.as_deref(),
        expected_revision: writer.expected_revision,
    };
    let applied = annotations::apply(session.root, session.binary_id, &edits, &options)?;
    let (revision, outcomes) = match applied {
        Applied::Applied { revision, outcomes } | Applied::Unchanged { revision, outcomes } => {
            (revision, outcomes)
        }
        Applied::Rejected { revision, errors } => {
            return Ok(json!({
                "status": "failed",
                "binary_id": session.binary_id,
                "revision": revision,
                "errors": errors,
                "message": "The annotation store refused the batch; nothing was saved.",
            }));
        }
        Applied::Conflict { revision, expected } => {
            return Ok(json!({
                "status": "conflict",
                "binary_id": session.binary_id,
                "revision": revision,
                "expected_revision": expected,
                "message": "The binary's annotations changed since expected_revision. Nothing was saved.",
            }));
        }
    };
    session.forget_function_index();
    // One outcome per edit; a definition's outcome is the first of its pair.
    let mut outcome_of = outcomes.iter();
    let mut rows = Vec::new();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut conflicts = 0;
    for entry in &accepted {
        let outcome = outcome_of.next().map_or("unchanged", definition_outcome);
        if entry.name.is_some() {
            outcome_of.next();
        }
        *counts.entry(outcome).or_default() += 1;
        conflicts += usize::from(entry.conflict.is_some());
        if rows.len() < MAX_LISTED_ROWS {
            rows.push(row(entry, outcome));
        }
    }
    let changed = counts.keys().any(|outcome| *outcome != "unchanged");
    Ok(json!({
        "status": if changed { "applied" } else { "unchanged" },
        "binary_id": session.binary_id,
        "revision": revision,
        "defined": accepted.len(),
        "outcomes": counts,
        "conflict_count": conflicts,
        "refused_count": refused.len(),
        "functions": rows,
        "refused": refused.iter().take(MAX_LISTED_ROWS).collect::<Vec<_>>(),
        "provenance": "user: each start is your statement, neither observed in the image nor inferred by zword",
        "next": "The function index is rebuilt with these starts on its next use, so functions, function_at, find_function, decompile and list_functions report them with confidence user. Run sweep-prepare (start_sweep) to plan a sweep that includes them. List them with annotations --kind function_definition; remove one with remove-function-definition.",
    }))
}

fn definition_outcome(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Created => "defined",
        Outcome::Changed(_) => "changed",
        Outcome::Unchanged => "unchanged",
        Outcome::Removed(_) => "removed",
        Outcome::Absent => "absent",
    }
}

fn remove_definitions(
    session: &Session<'_>,
    requests: &[Requested],
    writer: &Writer,
) -> Result<Value> {
    let set = annotations::load(session.root, session.binary_id)?;
    let mut refused = Vec::new();
    let mut keys = Vec::new();
    let mut seen = HashSet::new();
    for (position, requested) in requests.iter().enumerate() {
        let given = match parse_hex(requested.address.trim()) {
            Ok(address) => address,
            Err(reason) => {
                refused.push(rejected(position, &requested.address, reason));
                continue;
            }
        };
        // A Thumb start is saved at its even address.
        let address = if set.get(FUNCTION_DEFINITION, &address_key(given)).is_none()
            && given & 1 == 1
            && set
                .get(FUNCTION_DEFINITION, &address_key(given & !1))
                .is_some()
        {
            given & !1
        } else {
            given
        };
        if seen.insert(address) {
            keys.push((position, address));
        }
    }
    if keys.is_empty() {
        return Ok(json!({
            "status": "failed",
            "binary_id": session.binary_id,
            "removed": 0,
            "refused": refused,
            "message": "No definition was removed: every entry was refused.",
        }));
    }
    let edits: Vec<Edit> = keys
        .iter()
        .map(|(_, address)| Edit::remove(FUNCTION_DEFINITION, address_key(*address)))
        .collect();
    let options = WriteOptions {
        by: writer.by,
        author: writer.author.as_deref(),
        expected_revision: writer.expected_revision,
    };
    let (revision, outcomes) =
        match annotations::apply(session.root, session.binary_id, &edits, &options)? {
            Applied::Applied { revision, outcomes } | Applied::Unchanged { revision, outcomes } => {
                (revision, outcomes)
            }
            Applied::Rejected { revision, errors } => {
                return Ok(json!({
                    "status": "failed", "binary_id": session.binary_id, "revision": revision,
                    "errors": errors,
                }));
            }
            Applied::Conflict { revision, expected } => {
                return Ok(json!({
                    "status": "conflict", "binary_id": session.binary_id, "revision": revision,
                    "expected_revision": expected,
                }));
            }
        };
    session.forget_function_index();
    let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
    let mut rows = Vec::new();
    for ((position, address), outcome) in keys.iter().zip(&outcomes) {
        let outcome = definition_outcome(outcome);
        *counts.entry(outcome).or_default() += 1;
        if rows.len() < MAX_LISTED_ROWS {
            rows.push(
                json!({"index": position, "address": onecall::hex(*address), "outcome": outcome}),
            );
        }
    }
    let removed = counts.get("removed").copied().unwrap_or(0);
    Ok(json!({
        "status": if removed > 0 { "applied" } else { "unchanged" },
        "binary_id": session.binary_id,
        "revision": revision,
        "removed": removed,
        "outcomes": counts,
        "functions": rows,
        "refused": refused.iter().take(MAX_LISTED_ROWS).collect::<Vec<_>>(),
        "next": "The function index is rebuilt without these starts on its next use. A name saved with a definition stays as an annotation (annotate with op remove deletes it).",
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_are_read_as_json_or_text() {
        let text = "# from a symbol list\n0x1000\tparse_header\n\n0X2000  helper\n0x3000\n";
        assert_eq!(
            parse_list(text).unwrap(),
            [
                Requested {
                    address: "0x1000".into(),
                    name: Some("parse_header".into())
                },
                Requested {
                    address: "0X2000".into(),
                    name: Some("helper".into())
                },
                Requested {
                    address: "0x3000".into(),
                    name: None
                },
            ]
        );
        let json = r#"[{"address":"0x10","name":"a"},"0x20"]"#;
        assert_eq!(parse_list(json).unwrap().len(), 2);
        let wrapped = r#"{"functions":[{"address":"0x10"}]}"#;
        assert_eq!(parse_list(wrapped).unwrap()[0].address, "0x10");
        assert!(parse_list(r#"[{"address":"0x10","size":4}]"#).is_err());
        assert!(parse_list(r#"[7]"#).is_err());
        assert_eq!(parse_hex("0x1f"), Ok(0x1f));
        assert!(parse_hex("0x").is_err() && parse_hex("0x12345678901234567").is_err());
    }

    #[test]
    fn removal_counts_the_whole_batch_even_when_only_the_last_row_changed() -> Result<()> {
        use crate::strings::{fixtures, import_fixture};
        let scratch = fixtures::Scratch::new("definition-counts");
        let root = &scratch.0;
        let id = import_fixture(root, &fixtures::elf64());
        let session = Session::new(root, &id, &|| panic!("removal needs no image"));
        let count = MAX_LISTED_ROWS + 1;
        let requests: Vec<_> = (0..count)
            .map(|i| Requested {
                address: address_key(0x1000 + 4 * i as u64),
                name: None,
            })
            .collect();
        let edits: Vec<_> = requests
            .iter()
            .map(|r| Edit::set(FUNCTION_DEFINITION, r.address.clone(), json!({})))
            .collect();
        let remove = || define(&session, &requests, true, &Writer::default());
        annotations::apply(root, &id, &edits, &WriteOptions::default())?;
        let all = remove()?;
        assert_eq!(all["status"], "applied");
        assert_eq!(all["removed"], count);
        assert_eq!(all["outcomes"]["removed"], count);
        assert_eq!(all["functions"].as_array().unwrap().len(), MAX_LISTED_ROWS);

        annotations::apply(
            root,
            &id,
            &edits[MAX_LISTED_ROWS..],
            &WriteOptions::default(),
        )?;
        let last = remove()?;
        assert_eq!(last["status"], "applied");
        assert_eq!(last["removed"], 1);
        assert_eq!(last["outcomes"]["absent"], MAX_LISTED_ROWS);
        assert!(load(root, &id)?.starts.is_empty());
        let repeated = remove()?;
        assert_eq!(repeated["status"], "unchanged");
        assert_eq!(repeated["removed"], 0);
        assert_eq!(repeated["outcomes"]["absent"], count);
        assert_eq!(repeated["revision"], last["revision"]);
        Ok(())
    }

    #[test]
    fn the_digest_names_the_set_of_starts_and_modes() {
        let set = |edits: &[(u64, Option<&str>)]| {
            let mut entries = AnnotationSet::default();
            for &(address, mode) in edits {
                let value = match mode {
                    Some(mode) => json!({"arm_mode": mode}),
                    None => json!({}),
                };
                entries.insert_for_tests(
                    FUNCTION_DEFINITION,
                    &address_key(address),
                    annotations::Entry {
                        value,
                        by: annotations::Source::User,
                        author: None,
                        time_ms: 0,
                        revision: 1,
                    },
                );
            }
            entries
        };
        let empty = of_set(&set(&[]));
        assert!(empty.starts.is_empty() && empty.digest.is_none());
        let one = of_set(&set(&[(0x1000, None)]));
        let thumb = of_set(&set(&[(0x1000, Some("thumb"))]));
        assert_eq!(
            one.starts,
            [UserStart {
                address: 0x1000,
                arm_mode: None
            }]
        );
        assert_eq!(thumb.starts[0].arm_mode, Some(ArmMode::Thumb));
        assert!(one.digest.is_some() && one.digest != thumb.digest);
        assert_eq!(one.digest, of_set(&set(&[(0x1000, None)])).digest);
    }
}
