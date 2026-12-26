//! Function and variable names from a NID database the user supplies.
//!
//! zword brings no database. A file in the YAML form the VitaSDK tools use
//! is read here, and the names it gives the imports and exports of one
//! module are saved as annotations of that binary: they are the user's
//! statement, shown as such, and change no plan or observed name.
//!
//! ```yaml
//! version: 2
//! firmware: 3.60
//! modules:
//!   SceLibKernel:
//!     nid: 0x49C42940
//!     libraries:
//!       SceLibKernel:
//!         kernel: false
//!         nid: 0xCAE9ACE6
//!         functions:
//!           sceKernelPuts: 0x023EAA62
//!         variables:
//!           __stack_chk_guard: 0x93B8AA67
//! ```
//!
//! All 156 files of the 3.60 database of `vita-headers` (revision c00157c2)
//! are read by this. There is one file a module there: a folder of them, or
//! the files joined with `---` lines, is one database. The reader takes the
//! part of YAML it needs, block mappings of plain or quoted scalars, and
//! refuses anything else (lists, anchors, tags, merge keys, flow and block
//! text, octal numbers) with its line number, so a file is read whole or not
//! at all.
//!
//! A NID with two names in the database gets neither, and the reply lists
//! them. A name that reads as one zword makes, or as a word of the
//! pseudocode, is refused.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io::Read as _;
use std::path::Path;

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use super::layout::Module;
use super::module::LinkedKind;
use crate::annotations::tools::Writer;
use crate::annotations::{self, Applied, Edit, FUNCTION_NAME, GLOBAL_NAME, WriteOptions};

pub const MAX_DATABASE_BYTES: usize = 32 << 20;
const MAX_NAMES: usize = 1 << 20;
const MAX_LIBRARIES: usize = 1 << 16;
/// Files read from one folder.
const MAX_FILES: usize = 4096;
/// Conflicting names a reply lists, and names listed for one NID.
const MAX_CONFLICTS: usize = 32;
const MAX_CONFLICT_NAMES: usize = 8;
/// `modules`, a module, `libraries`, a library, `functions`, a function.
const DEPTH: usize = 6;

/// Names by library NID, kind and NID.
#[derive(Default)]
pub struct Database {
    names: HashMap<Key, String>,
    /// NIDs the file gives different names, with the first of them. They are
    /// not in `names`.
    conflicts: HashMap<Key, Vec<String>>,
}

type Key = (u32, LinkedKind, u32);

struct LibraryRow {
    nid: Option<u32>,
    line: usize,
    symbols: Vec<(LinkedKind, u32, String)>,
}

/// One `key: value` line: its indentation, key and value.
fn line_parts(line: &str) -> Result<Option<(usize, String, String)>> {
    let text = line.trim_start_matches(' ');
    let indent = line.len() - text.len();
    let text = text.trim_end();
    if text.is_empty() || text.starts_with('#') {
        return Ok(None);
    }
    ensure!(!text.starts_with('\t'), "a tab in the indentation");
    let (key, rest) = scalar(text, true)?;
    let rest = rest
        .strip_prefix(':')
        .context("expected `key:` or `key: value`")?;
    ensure!(
        rest.is_empty() || rest.starts_with(' '),
        "expected a space after `:`"
    );
    let rest = rest.trim_start();
    if rest.is_empty() || rest.starts_with('#') {
        return Ok(Some((indent, key, String::new())));
    }
    let (value, rest) = scalar(rest, false)?;
    let rest = rest.trim_start();
    ensure!(
        rest.is_empty() || rest.starts_with('#'),
        "text after the value"
    );
    ensure!(!value.is_empty(), "an empty value");
    Ok(Some((indent, key, value)))
}

/// The plain or quoted scalar at the start of `text`, and what follows it.
fn scalar(text: &str, key: bool) -> Result<(String, &str)> {
    if let Some(quote) = text.chars().next().filter(|c| matches!(c, '"' | '\'')) {
        let body = &text[1..];
        let end = body.find(quote).context("a quote is not closed")?;
        ensure!(
            !body[..end].contains('\\'),
            "escapes in quoted text are not read"
        );
        ensure!(
            !body[end + 1..].starts_with(quote),
            "escapes in quoted text are not read"
        );
        return Ok((body[..end].to_owned(), &body[end + 1..]));
    }
    ensure!(
        !text.starts_with([
            '-', '?', '&', '*', '!', '|', '>', '{', '}', '[', ']', '%', '@', '`', ',', ':'
        ]),
        "only block mappings of plain values are read, not lists, anchors, tags or other YAML forms"
    );
    let end = if key {
        text.find(':').unwrap_or(text.len())
    } else {
        text.find(" #").unwrap_or(text.len())
    };
    Ok((text[..end].trim_end().to_owned(), &text[end..]))
}

fn number(text: &str) -> Result<u32> {
    let parsed = match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(digits) if digits.bytes().all(|byte| byte.is_ascii_hexdigit()) => {
            u32::from_str_radix(digits, 16).ok()
        }
        // 010 is 8 to some readers of YAML and 10 to others.
        None if text.bytes().all(|byte| byte.is_ascii_digit())
            && (text == "0" || !text.starts_with('0')) =>
        {
            text.parse().ok()
        }
        _ => None,
    };
    parsed.context("expected a 32-bit number for the NID")
}

impl Database {
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(
            text.len() <= MAX_DATABASE_BYTES,
            "the NID database is over {} MiB",
            MAX_DATABASE_BYTES >> 20
        );
        let mut libraries: Vec<LibraryRow> = Vec::new();
        let mut count = 0_usize;
        // The open mappings: the indentation of their keys, and the key.
        let mut path: Vec<(usize, String)> = Vec::with_capacity(DEPTH);
        // A key without a value: the next line may be indented further.
        let mut opened = true;
        let mut modules = false;
        // A byte order mark is no part of the text (YAML 1.2, section 5.2).
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        for (index, line) in text.lines().enumerate() {
            let number_of_line = index + 1;
            let mut step = || -> Result<()> {
                if line.trim_end() == "---" {
                    path.clear();
                    opened = true;
                    return Ok(());
                }
                let Some((indent, key, value)) = line_parts(line)? else {
                    return Ok(());
                };
                ensure!(key != "<<", "merge keys are not read");
                let deepest = path.last().map(|(indent, _)| *indent);
                if deepest.is_none_or(|deepest| indent > deepest) {
                    ensure!(opened, "indented under a line that holds a value");
                    ensure!(path.len() < DEPTH, "nested deeper than a NID database");
                    ensure!(!path.is_empty() || indent == 0, "the first key is indented");
                } else {
                    while path.last().is_some_and(|(open, _)| *open > indent) {
                        path.pop();
                    }
                    ensure!(
                        path.pop().is_some_and(|(open, _)| open == indent),
                        "the indentation matches no open mapping"
                    );
                }
                opened = value.is_empty();
                path.push((indent, key));
                let keys: Vec<&str> = path.iter().map(|(_, key)| key.as_str()).collect();
                match keys[..] {
                    ["modules"] => modules = true,
                    ["modules", _, "libraries", _] => {
                        ensure!(libraries.len() < MAX_LIBRARIES, "too many libraries");
                        libraries.push(LibraryRow {
                            nid: None,
                            line: number_of_line,
                            symbols: Vec::new(),
                        });
                    }
                    ["modules", _, "libraries", _, "nid"] => {
                        let library = libraries.last_mut().context("no library")?;
                        ensure!(library.nid.is_none(), "the library has a second nid");
                        library.nid = Some(number(&value)?);
                    }
                    [
                        "modules",
                        _,
                        "libraries",
                        _,
                        group @ ("functions" | "variables"),
                        name,
                    ] => {
                        ensure!(count < MAX_NAMES, "more than {MAX_NAMES} names");
                        count += 1;
                        let kind = if group == "functions" {
                            LinkedKind::Function
                        } else {
                            LinkedKind::Variable
                        };
                        let row = (kind, number(&value)?, name.to_owned());
                        libraries
                            .last_mut()
                            .context("no library")?
                            .symbols
                            .push(row);
                    }
                    _ => {}
                }
                Ok(())
            };
            step().with_context(|| format!("line {number_of_line} of the NID database"))?;
        }
        ensure!(
            modules,
            "the file has no `modules:` mapping: not a NID database"
        );
        let mut database = Self::default();
        for library in libraries {
            if library.symbols.is_empty() {
                continue;
            }
            let Some(nid) = library.nid else {
                bail!("the library on line {} has names and no nid", library.line);
            };
            for (kind, symbol, name) in library.symbols {
                let key = (nid, kind, symbol);
                match database.names.entry(key) {
                    Entry::Vacant(entry) => {
                        entry.insert(name);
                    }
                    Entry::Occupied(entry) if *entry.get() != name => {
                        let names = database
                            .conflicts
                            .entry(key)
                            .or_insert_with(|| vec![entry.get().clone()]);
                        if names.len() < MAX_CONFLICT_NAMES && !names.contains(&name) {
                            names.push(name);
                        }
                    }
                    Entry::Occupied(_) => {}
                }
            }
        }
        for key in database.conflicts.keys() {
            database.names.remove(key);
        }
        Ok(database)
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub fn name(&self, library: u32, kind: LinkedKind, nid: u32) -> Option<&str> {
        self.names.get(&(library, kind, nid)).map(String::as_str)
    }
}

/// The databases in a folder, one file a module, as one. Files that do not
/// end in `.yml` or `.yaml`, and links, are not read.
pub fn read_directory(directory: &Path) -> Result<String> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory)? {
        let entry = entry?;
        let path = entry.path();
        let extension = path.extension().and_then(|text| text.to_str());
        if entry.file_type()?.is_file() && matches!(extension, Some("yml" | "yaml")) {
            ensure!(
                files.len() < MAX_FILES,
                "the folder has more than {MAX_FILES} NID database files"
            );
            files.push(path);
        }
    }
    ensure!(
        !files.is_empty(),
        "{} has no .yml file",
        directory.display()
    );
    files.sort();
    let mut all = String::new();
    for path in files {
        let mut text = String::new();
        // One byte more than fits is enough to refuse it below.
        let room = (MAX_DATABASE_BYTES - all.len().min(MAX_DATABASE_BYTES)) as u64 + 1;
        std::fs::File::open(&path)?
            .take(room)
            .read_to_string(&mut text)
            .with_context(|| format!("reading {}", path.display()))?;
        ensure!(
            all.len() + text.len() + 8 <= MAX_DATABASE_BYTES,
            "the NID database files are over {} MiB together",
            MAX_DATABASE_BYTES >> 20
        );
        // Checked here for the line number in its own file.
        Database::parse(&text).with_context(|| format!("reading {}", path.display()))?;
        all.push_str("---\n");
        all.push_str(text.strip_prefix('\u{feff}').unwrap_or(&text));
        all.push('\n');
    }
    Ok(all)
}

/// Whether a name has the form `Library_0xNID` zword gives what has none.
fn is_layout_name(name: &str) -> bool {
    name.rsplit_once("_0x").is_some_and(|(_, digits)| {
        digits.len() == 8 && digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    })
}

/// Save the names `text`, a NID database, gives the imports and exports of
/// a stored Vita module. An address that already has an annotated name
/// keeps it.
pub fn import(root: &Path, binary_id: &str, text: &str, writer: &Writer) -> Result<Value> {
    let snapshot = crate::store::open_snapshot(root, binary_id)?;
    ensure!(
        super::probe_file(&snapshot)?.is_some(),
        "the document is not JSON; a NID database applies to a PlayStation Vita module only"
    );
    let database = Database::parse(text)?;
    ensure!(
        std::fs::metadata(&snapshot)?.len() <= super::MAX_INPUT_BYTES,
        "the module is too large"
    );
    let module = Module::load(&std::fs::read(&snapshot)?)?;
    let saved = annotations::load(root, binary_id)?;
    let (mut edits, mut unmatched, mut kept, mut refused) = (Vec::new(), 0, 0, 0);
    let mut seen = std::collections::HashSet::new();
    let tables = &module.tables;
    let (mut left_out, mut conflicting) = (0, 0);
    let mut conflicts = Vec::new();
    for linked in tables.imports.iter().chain(&tables.exports) {
        // What the image does not have there: another function can be there.
        let Some(placed) = linked.placed else {
            left_out += 1;
            continue;
        };
        let library = tables.libraries[linked.library].nid;
        if let Some(names) = database.conflicts.get(&(library, linked.kind, linked.nid)) {
            conflicting += 1;
            if conflicts.len() < MAX_CONFLICTS {
                conflicts.push(json!({
                    "library_nid": format!("0x{library:08X}"),
                    "nid": format!("0x{:08X}", linked.nid),
                    "names": names,
                }));
            }
            continue;
        }
        let Some(name) = database.name(library, linked.kind, linked.nid) else {
            unmatched += 1;
            continue;
        };
        let (kind, address) = match linked.kind {
            LinkedKind::Function => (FUNCTION_NAME, placed & !1),
            LinkedKind::Variable => (GLOBAL_NAME, placed),
        };
        let key = annotations::address_key(u64::from(address));
        if !seen.insert((kind, key.clone())) {
            continue;
        }
        if annotations::validate_name(name).is_err()
            || annotations::is_reserved_word(name)
            || is_layout_name(name)
        {
            refused += 1;
        } else if saved.get(kind, &key).is_some() {
            kept += 1;
        } else {
            edits.push(Edit::set(kind, key, name));
        }
    }
    let names = edits.len();
    let mut reply = json!({
        "status": "complete",
        "binary_id": binary_id,
        "source": "nid_database",
        "database_names": database.len(),
        "database_conflicts": database.conflicts.len(),
        "names": names,
        "already_named": kept,
        "not_in_database": unmatched,
        "names_refused": refused,
        "not_in_image": left_out,
        "with_conflicting_names": conflicting,
        "conflicting_names": conflicts,
    });
    let revision = if edits.is_empty() {
        annotations::revision(root, binary_id)?
    } else {
        let options = WriteOptions {
            by: writer.by,
            author: writer.author.as_deref(),
            expected_revision: writer.expected_revision,
        };
        match annotations::apply_owned(root, binary_id, edits, &options)? {
            Applied::Applied { revision, .. } | Applied::Unchanged { revision, .. } => revision,
            Applied::Rejected { revision, errors } => {
                reply["status"] = json!("failed");
                reply["errors"] = json!(errors);
                revision
            }
            Applied::Conflict { revision, expected } => {
                reply["status"] = json!("conflict");
                reply["expected_revision"] = json!(expected);
                revision
            }
        }
    };
    reply["revision"] = json!(revision);
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "---\n# a comment\nversion: 2\nfirmware: 3.60\nmodules:\n  SceLibKernel:\n    nid: 0x49C42940\n    libraries:\n      SceLibKernel:\n        kernel: false\n        functions:\n          sceKernelPuts: 0x023EAA62 # trailing\n          \"quoted\": 7\n        variables:\n          guard: 0x93B8AA67\n        nid: 0xCAE9ACE6\n      SceEmpty:\n        nid: 1\n";

    #[test]
    fn reads_the_names_by_library_and_nid() {
        let database = Database::parse(SAMPLE).unwrap();
        assert_eq!(database.len(), 3);
        let name = |kind, nid| database.name(0xcae9_ace6, kind, nid);
        assert_eq!(
            name(LinkedKind::Function, 0x023e_aa62),
            Some("sceKernelPuts")
        );
        assert_eq!(name(LinkedKind::Function, 7), Some("quoted"));
        assert_eq!(name(LinkedKind::Variable, 0x93b8_aa67), Some("guard"));
        assert_eq!(name(LinkedKind::Function, 0x93b8_aa67), None);
        // CRLF is the same file.
        assert_eq!(
            Database::parse(&SAMPLE.replace('\n', "\r\n"))
                .unwrap()
                .len(),
            3
        );
    }

    #[test]
    fn refuses_other_yaml_with_the_line() {
        let wrap = |line: &str| {
            format!(
                "modules:\n  M:\n    libraries:\n      L:\n        nid: 1\n        functions:\n{line}\n"
            )
        };
        for line in [
            "          - a",
            "          a: &x 1",
            "          a: *x",
            "          a: !!int 1",
            "          a: {b: 1}",
            "          a: 0x1FFFFFFFF",
            "          a: one",
            "          a:",
            "          a: 1\n            b: 2",
            "         \ta: 1",
            "          a: 1\n         b: 2",
            "          'a: 1",
            "          a",
        ] {
            let error = format!("{:#}", Database::parse(&wrap(line)).err().expect(line));
            assert!(
                error.contains("line 7") || error.contains("line 8"),
                "{line}: {error}"
            );
        }
        assert!(Database::parse("version: 2\n").is_err());
        assert!(Database::parse("").is_err());
        let unnamed =
            "modules:\n  M:\n    libraries:\n      L:\n        functions:\n          a: 1\n";
        assert!(Database::parse(unnamed).is_err());
    }
}
