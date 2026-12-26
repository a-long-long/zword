//! Find the PDB of a PE on local disk, match it, and load it.
//!
//! The image's CodeView (RSDS) record names a PDB and its identity (GUID,
//! age). Candidates are searched in this order, all on local disk and
//! never over a network:
//!
//! 1. the operator's symbol path (`--symbol-path` or `ZWORD_SYMBOL_PATH`,
//!    semicolon separated): each directory as a symbol store
//!    (`<root>/<name>/<GUID><age>/<name>`, as symchk and symstore write it)
//!    and then as a flat directory (`<root>/<name>`). `srv*` and `cache*`
//!    entries contribute their local directories only; their server URLs
//!    are listed as not contacted;
//! 2. the directory of the input file, when the caller named the input by
//!    path;
//! 3. the path the record names, only when it is absolute and inside a
//!    configured symbol root or an import root. The sample controls that
//!    string: a path outside those roots, a relative path, a UNC or device
//!    path is never opened.
//!
//! Each candidate is opened through a held handle of the root it belongs
//! to ([`ImportRootAnchor`]), so a link or `..` cannot leave the root. A
//! candidate is applied only when the GUID and age read from the PDB itself
//! equal the image's; a mismatched PDB is reported (`found_mismatched`,
//! with both identities) and never applied. The load is the ordinary
//! debug-info import (`load_debug_info`, source `debug_info`), which checks
//! the identity again.

use std::{
    collections::HashSet,
    fs::File,
    io::{Seek, SeekFrom},
    path::{Component, Path, PathBuf, Prefix},
    time::{Duration, Instant},
};

use anyhow::{Context, Result};
use serde_json::{Value, json};

use super::{debug, embedded, model::DebugIdentity, pdb, store as type_store, tools};
use crate::{
    annotations::{self, AnnotationSet, Edit, Source, tools::Writer},
    onecall::Session,
    store::{self, ImportRootAnchor},
};

/// Environment variable read when no symbol path option is given.
pub const SYMBOL_PATH_ENV: &str = "ZWORD_SYMBOL_PATH";
/// Bytes of a symbol path text.
pub const MAX_SYMBOL_PATH_BYTES: usize = 32 * 1024;
/// Directories of a symbol path.
pub const MAX_SYMBOL_ROOTS: usize = 32;
/// Candidate files tried for one image.
pub const MAX_CANDIDATES: usize = 64;
/// Time one search may take (reading candidates to check their identity).
pub const SEARCH_BUDGET: Duration = Duration::from_secs(20);
/// Notes kept in a reply.
const MAX_NOTES: usize = 16;
/// Author recorded on an automatic import.
pub const AUTHOR: &str = "zword pdb auto-load";

/// One configured symbol directory.
struct SymbolRoot {
    shown: String,
    anchor: std::result::Result<ImportRootAnchor, String>,
}

/// The operator's symbol path: local directories only.
#[derive(Default)]
pub struct SymbolPath {
    roots: Vec<SymbolRoot>,
    notes: Vec<String>,
}

fn is_remote(entry: &str) -> bool {
    let lower = entry.to_ascii_lowercase();
    // `\\?\C:\...` is a local drive in verbatim form; other `\\` and `//`
    // paths are network shares or devices.
    let verbatim_disk = lower.strip_prefix(r"\\?\").is_some_and(|rest| {
        rest.as_bytes().get(1) == Some(&b':') && rest.as_bytes()[0].is_ascii_alphabetic()
    });
    lower.starts_with("http://")
        || lower.starts_with("https://")
        || ((entry.starts_with("\\\\") || entry.starts_with("//")) && !verbatim_disk)
}

impl SymbolPath {
    /// The symbol path of `option`, else of [`SYMBOL_PATH_ENV`], else none.
    pub fn from_option_or_env(option: Option<&str>) -> Self {
        match option {
            Some(text) => Self::parse(text),
            None => match std::env::var(SYMBOL_PATH_ENV) {
                Ok(text) => Self::parse(&text),
                Err(_) => Self::default(),
            },
        }
    }

    /// Parse a semicolon-separated list of directories. `srv*CACHE*URL`,
    /// `symsrv*DLL*CACHE*URL` and `cache*DIR` keep their local directories.
    pub fn parse(text: &str) -> Self {
        let mut out = Self::default();
        if text.len() > MAX_SYMBOL_PATH_BYTES {
            out.notes.push(format!(
                "the symbol path is {} bytes; at most {MAX_SYMBOL_PATH_BYTES} are read, so none was used",
                text.len()
            ));
            return out;
        }
        for entry in text.split(';').map(str::trim).filter(|e| !e.is_empty()) {
            let lower = entry.to_ascii_lowercase();
            let directories: Vec<&str> = if lower.starts_with("srv*")
                || lower.starts_with("symsrv*")
                || lower.starts_with("cache*")
            {
                let skip = if lower.starts_with("symsrv*") { 2 } else { 1 };
                let mut local = Vec::new();
                for part in entry.split('*').skip(skip) {
                    if part.is_empty() {
                        out.notes.push(format!(
                            "{entry}: an empty cache field (the debugger's default store) is not read"
                        ));
                    } else if is_remote(part) {
                        out.notes.push(format!(
                            "{part}: symbol servers and network shares are not contacted"
                        ));
                    } else {
                        local.push(part);
                    }
                }
                local
            } else if is_remote(entry) {
                out.notes.push(format!(
                    "{entry}: symbol servers and network shares are not contacted"
                ));
                Vec::new()
            } else {
                vec![entry]
            };
            for directory in directories {
                if out.roots.len() >= MAX_SYMBOL_ROOTS {
                    out.notes.push(format!(
                        "the symbol path names more than {MAX_SYMBOL_ROOTS} directories; the rest are not searched"
                    ));
                    return out;
                }
                out.add(directory);
            }
        }
        out
    }

    fn add(&mut self, directory: &str) {
        let anchor = std::path::absolute(directory)
            .and_then(|path| path.canonicalize())
            .map_err(|error| format!("not opened: {error}"))
            .and_then(|path| {
                if path.is_dir() {
                    ImportRootAnchor::new(&path).map_err(|error| format!("not opened: {error:#}"))
                } else {
                    Err("not a directory".to_owned())
                }
            });
        self.roots.push(SymbolRoot {
            shown: directory.to_owned(),
            anchor,
        });
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// The configured directories and what became of them, for a reply.
    pub fn describe(&self) -> Value {
        json!({
            "roots": self.roots.iter().map(|root| match &root.anchor {
                Ok(anchor) => json!({"path": anchor.path().display().to_string()}),
                Err(error) => json!({"path": root.shown, "unavailable": error}),
            }).collect::<Vec<_>>(),
            "notes": self.notes,
        })
    }

    fn anchors(&self) -> impl Iterator<Item = &ImportRootAnchor> {
        self.roots
            .iter()
            .filter_map(|root| root.anchor.as_ref().ok())
    }
}

/// The PDB an image's CodeView record names (observed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeView {
    pub path: String,
    pub guid: [u8; 16],
    pub age: u32,
}

/// The CodeView RSDS record of an image file; None for an image without
/// one (or a file that is not an image).
pub fn codeview(image: &Path) -> Result<Option<CodeView>> {
    let file = File::open(image).with_context(|| format!("opening {}", image.display()))?;
    let data = object::read::ReadCache::new(file);
    let Ok(parsed) = object::File::parse(&data) else {
        return Ok(None);
    };
    Ok(match object::Object::pdb_info(&parsed) {
        Ok(Some(info)) => Some(CodeView {
            path: String::from_utf8_lossy(info.path()).into_owned(),
            guid: info.guid(),
            age: info.age(),
        }),
        _ => None,
    })
}

fn hex_upper(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02X}")).collect()
}

/// A GUID as Windows prints it (the form `load_debug_info` records).
pub fn guid_text(guid: &[u8; 16]) -> String {
    format!(
        "{:08X}-{:04X}-{:04X}-{}-{}",
        u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]),
        u16::from_le_bytes([guid[4], guid[5]]),
        u16::from_le_bytes([guid[6], guid[7]]),
        hex_upper(&guid[8..10]),
        hex_upper(&guid[10..16])
    )
}

/// The directory name of a symbol store entry: GUID without dashes, then
/// the age in hexadecimal.
pub fn store_key(guid: &[u8; 16], age: u32) -> String {
    format!("{}{age:X}", guid_text(guid).replace('-', ""))
}

/// The file name of the PDB the record names, when it is a plain `.pdb`
/// file name (the sample controls it: no separators, devices, or dots-only
/// names reach a lookup).
pub fn pdb_name(path: &str) -> std::result::Result<&str, &'static str> {
    let name = path.rsplit(['\\', '/']).next().unwrap_or("");
    if name.is_empty() || name.len() > 255 {
        return Err("the CodeView record names no PDB file name");
    }
    if name.chars().any(|c| {
        c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|' | '\u{fffd}')
    }) {
        return Err("the PDB file name holds characters no file name has");
    }
    if name.trim_end_matches(['.', ' ']).len() != name.len() || name.starts_with(' ') {
        return Err("the PDB file name ends with a dot or a space");
    }
    if !name.to_ascii_lowercase().ends_with(".pdb") || name.len() <= 4 {
        return Err("the CodeView record names a file without the .pdb extension");
    }
    Ok(name)
}

/// Is `path` (absolute, without `.` or `..`) below `root`? A textual test
/// before any open; the root's anchor checks again while opening.
fn inside(root: &Path, path: &Path) -> bool {
    fn parts(path: &Path) -> Option<Vec<String>> {
        let mut out = Vec::new();
        for component in path.components() {
            match component {
                Component::Prefix(prefix) => match prefix.kind() {
                    Prefix::Disk(drive) | Prefix::VerbatimDisk(drive) => {
                        out.push(format!("{}:", char::from(drive.to_ascii_uppercase())));
                    }
                    _ => return None,
                },
                Component::RootDir => out.push("/".to_owned()),
                Component::Normal(name) => {
                    let name = name.to_string_lossy();
                    out.push(if cfg!(windows) {
                        name.to_lowercase()
                    } else {
                        name.into_owned()
                    });
                }
                Component::CurDir | Component::ParentDir => return None,
            }
        }
        Some(out)
    }
    match (parts(root), parts(path)) {
        (Some(root), Some(path)) => path.len() > root.len() && path.starts_with(&root),
        _ => false,
    }
}

/// Where to look for one image's PDB.
#[derive(Default)]
pub struct Search<'a> {
    pub symbols: Option<&'a SymbolPath>,
    /// The input's own directory and the root it is opened through (the
    /// MCP import root; for the CLI, an anchor of that directory).
    pub input_dir: Option<(PathBuf, &'a ImportRootAnchor)>,
    /// Import roots: the record's own path may be read inside them.
    pub import_roots: Vec<&'a ImportRootAnchor>,
}

/// What a search found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Matched,
    NotFound,
    FoundMismatched,
    Unsupported,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Matched => "matched",
            Self::NotFound => "not_found",
            Self::FoundMismatched => "found_mismatched",
            Self::Unsupported => "unsupported",
        }
    }
}

/// A matching PDB, open.
pub struct Found {
    pub path: PathBuf,
    pub file: File,
}

pub struct Located {
    pub state: State,
    pub found: Option<Found>,
    pub searched: Vec<Value>,
    pub mismatched: Vec<Value>,
    pub notes: Vec<String>,
}

/// A path as a reply shows it: without the verbatim prefix Windows
/// canonical paths carry and callers never typed.
fn display(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    match text.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => path.to_owned(),
    }
}

struct Candidate<'a> {
    path: PathBuf,
    via: &'static str,
    anchor: &'a ImportRootAnchor,
}

/// Read a candidate's identity from its own info and DBI streams.
fn candidate_identity(file: &mut File) -> std::result::Result<([u8; 16], u32), (bool, String)> {
    let length = file
        .metadata()
        .map_err(|error| (false, error.to_string()))?
        .len();
    if length > debug::MAX_PDB_FILE_BYTES {
        return Err((
            false,
            format!(
                "{length} bytes; PDBs of at most {} bytes are read",
                debug::MAX_PDB_FILE_BYTES
            ),
        ));
    }
    let identity = pdb::identity_file(file)
        .map_err(|message| (message.starts_with("unsupported"), message))?;
    match (identity.pdb_guid, identity.pdb_age) {
        (Some(guid), Some(age)) => Ok((guid, age)),
        _ => Err((false, "the PDB states no GUID or age".to_owned())),
    }
}

/// Search for the PDB `record` names. Reads at most [`MAX_CANDIDATES`]
/// files within [`SEARCH_BUDGET`].
pub fn locate(record: &CodeView, search: &Search<'_>) -> Located {
    locate_outside(record, search, None)
}

/// [`locate`] that never reads a candidate inside the store at `store`:
/// a link beside the input that leads into the store is not followed.
fn locate_outside(record: &CodeView, search: &Search<'_>, store: Option<&Path>) -> Located {
    let started = Instant::now();
    let mut located = Located {
        state: State::NotFound,
        found: None,
        searched: Vec::new(),
        mismatched: Vec::new(),
        notes: Vec::new(),
    };
    let name = match pdb_name(&record.path) {
        Ok(name) => Some(name),
        Err(reason) => {
            located.notes.push(reason.to_owned());
            None
        }
    };
    let mut candidates = Vec::new();
    let symbols: Vec<&ImportRootAnchor> = search
        .symbols
        .map(|symbols| symbols.anchors().collect())
        .unwrap_or_default();
    if let Some(name) = name {
        let key = store_key(&record.guid, record.age);
        let mut names = vec![name.to_owned()];
        if name.to_ascii_lowercase() != name {
            names.push(name.to_ascii_lowercase());
        }
        for anchor in &symbols {
            for name in &names {
                candidates.push(Candidate {
                    path: anchor.path().join(name).join(&key).join(name),
                    via: "symbol_store",
                    anchor,
                });
            }
            candidates.push(Candidate {
                path: anchor.path().join(name),
                via: "symbol_dir",
                anchor,
            });
        }
        if let Some((directory, anchor)) = &search.input_dir {
            candidates.push(Candidate {
                path: directory.join(name),
                via: "input_dir",
                anchor,
            });
        }
    }
    // The record's own path: absolute, and inside a root this server or
    // operator configured. Never a relative, UNC or device path.
    let original = Path::new(&record.path);
    let shown = |result: &str, reason: &str| json!({"path": record.path, "via": "original_path", "result": result, "reason": reason});
    let mut original_entry = None;
    if name.is_none() {
        // No usable file name: the record's path is not used either.
    } else if record.path.contains('\0') || !original.is_absolute() {
        original_entry = Some(shown(
            "skipped",
            "not an absolute path on this host; only its file name is looked up",
        ));
    } else if let Some(anchor) = symbols
        .iter()
        .chain(&search.import_roots)
        .find(|anchor| inside(anchor.path(), original))
    {
        candidates.push(Candidate {
            path: original.to_owned(),
            via: "original_path",
            anchor,
        });
    } else {
        original_entry = Some(shown(
            "refused",
            "outside every configured symbol root and import root; not opened",
        ));
    }
    let mut seen = HashSet::new();
    let mut unsupported = false;
    for (index, mut candidate) in candidates.into_iter().enumerate() {
        if index >= MAX_CANDIDATES {
            located.notes.push(format!(
                "more than {MAX_CANDIDATES} candidate paths; the rest were not tried"
            ));
            break;
        }
        if started.elapsed() > SEARCH_BUDGET {
            located.notes.push(format!(
                "the search reached its {} s bound; the rest were not tried",
                SEARCH_BUDGET.as_secs()
            ));
            break;
        }
        let mut row = json!({
            "path": display(&candidate.path).display().to_string(),
            "via": candidate.via,
        });
        let opened = match store {
            Some(store) => candidate
                .anchor
                .resolve_file_outside_store(&candidate.path, store),
            None => candidate.anchor.resolve_file(&candidate.path),
        };
        let (resolved, mut file) = match opened {
            Ok(opened) => opened,
            Err(_) => {
                row["result"] = json!("absent");
                located.searched.push(row);
                continue;
            }
        };
        if !seen.insert(resolved.clone()) {
            continue;
        }
        candidate.path = display(&resolved);
        row["path"] = json!(candidate.path.display().to_string());
        match candidate_identity(&mut file) {
            Ok((guid, age)) if guid == record.guid && age == record.age => {
                row["result"] = json!("matched");
                located.searched.push(row);
                if file.seek(SeekFrom::Start(0)).is_ok() {
                    located.state = State::Matched;
                    located.found = Some(Found {
                        path: candidate.path,
                        file,
                    });
                    break;
                }
            }
            Ok((guid, age)) => {
                row["result"] = json!("mismatched");
                located.searched.push(row);
                located.mismatched.push(json!({
                    "path": candidate.path.display().to_string(),
                    "path_basename": candidate.path.file_name().map(|name| name.to_string_lossy().into_owned()),
                    "guid": guid_text(&guid),
                    "age": age,
                    "reason": if guid == record.guid { "the GUID matches but the age differs" } else { "the GUID differs" },
                }));
            }
            Err((is_unsupported, message)) => {
                unsupported |= is_unsupported;
                row["result"] = json!(if is_unsupported {
                    "unsupported"
                } else {
                    "unreadable"
                });
                row["reason"] = json!(message);
                located.searched.push(row);
            }
        }
    }
    if let Some(entry) = original_entry {
        located.searched.push(entry);
    }
    if located.found.is_none() {
        located.state = if !located.mismatched.is_empty() {
            State::FoundMismatched
        } else if unsupported {
            State::Unsupported
        } else {
            State::NotFound
        };
    }
    if let Some(symbols) = search.symbols {
        located.notes.extend(symbols.notes.iter().cloned());
        for root in &symbols.roots {
            if let Err(error) = &root.anchor {
                located
                    .notes
                    .push(format!("symbol path {}: {error}", root.shown));
            }
        }
    }
    located.notes.truncate(MAX_NOTES);
    located
}

/// The reply block for one record and what was found.
fn block(record: &CodeView, state: &str) -> Value {
    json!({
        "state": state,
        "path_basename": pdb_name(&record.path).ok(),
        "guid": guid_text(&record.guid),
        "age": record.age,
        "codeview_path": record.path,
        "source": "observed: the image's CodeView record and the identity stated by the PDB; nothing is downloaded",
    })
}

fn add_located(value: &mut Value, located: &Located) {
    value["searched"] = json!(located.searched);
    if !located.mismatched.is_empty() {
        value["mismatched"] = json!(located.mismatched);
        value["message"] = json!(
            "A PDB of this name was found but its GUID or age differs from the image's; it was not applied. load_debug_info with force imports it, marked forced."
        );
    }
    if !located.notes.is_empty() {
        value["notes"] = json!(located.notes);
    }
}

/// Does an identity as an import stores it name the PDB of the record?
fn names_pdb(identity: &Value, record: &CodeView) -> bool {
    identity["pdb_guid"] == guid_text(&record.guid).as_str() && identity["pdb_age"] == record.age
}

/// What an import of the matching PDB leaves in the set when its entries are
/// removed: a later decompile does not load a PDB of this identity again.
pub(super) fn marker(identity: Value) -> Edit {
    Edit::set(
        type_store::CONFIG,
        embedded::MARKER_KEY,
        json!({"format": "pdb", "identity": identity}),
    )
}

/// The matching PDB already imported for this image, if any; or the
/// identity of another PDB imported (a forced import).
fn imported(set: &AnnotationSet, record: &CodeView) -> Option<(bool, Value)> {
    let mut other = None;
    let mut earlier = None;
    for (sha256, entry) in set.kind(type_store::DEBUG_FILE) {
        let value = &entry.value;
        if value["format"] != "pdb" {
            continue;
        }
        let identity = &value["identity"];
        let row = json!({
            "sha256": sha256,
            "path_basename": value["path"].as_str().and_then(|path| path.rsplit(['\\', '/']).next()),
            "guid": identity["pdb_guid"],
            "age": identity["pdb_age"],
            "match": value["match"]["result"],
        });
        if !names_pdb(identity, record) {
            other.get_or_insert(row);
        } else if value["reader"] == debug::READER {
            return Some((true, row));
        } else {
            earlier.get_or_insert(row);
        }
    }
    earlier
        .map(|row| (true, row))
        .or_else(|| other.map(|row| (false, row)))
}

/// The PE image of a session and its CodeView record, or the reason there
/// is nothing to look for. `Ok(None)`: not a PE (no `pdb` block).
fn session_record(session: &Session<'_>) -> Result<Option<std::result::Result<CodeView, Value>>> {
    let target = match tools::target(session)? {
        Ok(target) => target,
        Err(_) => return Ok(None),
    };
    if target.format != "pe" {
        return Ok(None);
    }
    Ok(Some(codeview(&target.path)?.ok_or_else(|| {
        json!({
            "state": "unsupported",
            "reason": "the PE has no CodeView (RSDS) debug record naming a PDB",
        })
    })))
}

/// Find, match and load the PDB of the session's image before a
/// decompile. `None` for an image that is not a PE. Never fails the
/// caller: a failure is reported as state `failed`.
pub fn auto_load(session: &Session<'_>, search: &Search<'_>, store_root: &Path) -> Option<Value> {
    match try_auto_load(session, search, store_root) {
        Ok(value) => value,
        Err(error) => Some(json!({
            "state": "failed",
            "reason": format!("{error:#}"),
        })),
    }
}

fn try_auto_load(
    session: &Session<'_>,
    search: &Search<'_>,
    store_root: &Path,
) -> Result<Option<Value>> {
    let record = match session_record(session)? {
        None => return Ok(None),
        Some(Err(answer)) => return Ok(Some(answer)),
        Some(Ok(record)) => record,
    };
    let set = annotations::load(session.root, session.binary_id)?;
    let mut earlier = None;
    match imported(&set, &record) {
        Some((true, row)) => {
            let mut value = block(&record, "loaded");
            value["already_loaded"] = json!(true);
            let sha256 = row["sha256"].as_str().unwrap_or_default().to_owned();
            value["debug_file"] = row;
            let stored = set.get(type_store::DEBUG_FILE, &sha256);
            if stored.is_some_and(|entry| entry.value["reader"] == debug::READER) {
                return Ok(Some(value));
            }
            value["message"] = json!(
                "An earlier version imported this PDB, and it has not been read again. Prototypes whose parameters that import may have mixed up are withheld; load_debug_info with the PDB replaces them."
            );
            let Some((attempt, first)) = debug::attempt(&set, &sha256) else {
                return Ok(Some(value));
            };
            earlier = Some((value, attempt, first));
        }
        Some((false, row)) => {
            let mut value = block(&record, "skipped");
            value["reason"] = json!(
                "a PDB of another identity is already imported (forced); it is not replaced automatically"
            );
            value["debug_file"] = row;
            return Ok(Some(value));
        }
        None => {}
    }
    let removed = || {
        let mut value = block(&record, "removed");
        embedded::removed(&mut value, "the PDB");
        Ok(Some(value))
    };
    let marked = set.get(type_store::CONFIG, embedded::MARKER_KEY);
    if earlier.is_none() && marked.is_some_and(|it| names_pdb(&it.value["identity"], &record)) {
        return removed();
    }
    let revision = set.revision();
    drop(set);
    // The PDB is pinned into this store: one of its own files is never
    // the PDB.
    let mut located = locate_outside(&record, search, Some(store_root));
    let Some(mut found) = located.found.take() else {
        if let Some((value, ..)) = earlier {
            return Ok(Some(value));
        }
        let mut value = block(&record, located.state.as_str());
        add_located(&mut value, &located);
        return Ok(Some(value));
    };
    let Some((mut value, attempt, first)) = earlier else {
        // Versions before 0.2.5 left no marker, but the log has the removal.
        // It is asked once: the import or the marker follows. Where the
        // store takes no write, the next decompile asks again.
        let (root, id) = (session.root, session.binary_id);
        // The PDB is hashed only if the log has a debug file at all.
        let mut hash = None;
        let this_file = |key: &str| -> Result<bool> {
            if hash.is_none() {
                hash = Some(debug::digest_file(&mut found.file, &found.path)?.0);
            }
            Ok(hash.as_deref() == Some(key))
        };
        match annotations::was_removed(root, id, revision, type_store::DEBUG_FILE, this_file) {
            Ok(false) => {}
            Ok(true) => {
                let identity = debug::identity_json(&DebugIdentity {
                    pdb_guid: Some(record.guid),
                    pdb_age: Some(record.age),
                    ..Default::default()
                });
                let marker = [marker(identity)];
                let _ = annotations::apply(root, id, &marker, &tools::options(&auto_writer()));
                return removed();
            }
            Err(error) => {
                let mut value = block(&record, "failed");
                value["reason"] = json!(format!("{error:#}"));
                value["message"] = json!(
                    "Whether this PDB was removed before is not known, so it is not loaded by itself. types-load (load_debug_info) loads it."
                );
                return Ok(Some(value));
            }
        }
        found.file.rewind()?;
        return load_found(session, store_root, &record, &located, found, None).map(Some);
    };
    // The attempt is recorded first: it is made once, and not at all where
    // the store takes no write.
    let again = annotations::apply(
        session.root,
        session.binary_id,
        &[attempt],
        &tools::options(&auto_writer()),
    )
    .and_then(|_| load_found(session, store_root, &record, &located, found, Some(first)));
    match again {
        Ok(again) if again["state"] == "loaded" => return Ok(Some(again)),
        Ok(again) => value["reason"] = again["reason"].clone(),
        Err(error) => value["reason"] = json!(format!("{error:#}")),
    }
    Ok(Some(value))
}

fn auto_writer() -> Writer {
    Writer {
        by: Source::Agent,
        author: Some(AUTHOR.to_owned()),
        expected_revision: None,
    }
}

/// Load the PDB a search found, `again` if an import of that revision has it.
fn load_found(
    session: &Session<'_>,
    store_root: &Path,
    record: &CodeView,
    located: &Located,
    found: Found,
    again: Option<u64>,
) -> Result<Value> {
    let pinned = store::pin_input_from_file(found.file, store_root, debug::MAX_PDB_FILE_BYTES)
        .with_context(|| format!("pinning {}", found.path.display()))?;
    let answer = debug::load_debug_info_with_display(
        session,
        &debug::Load {
            path: Some(pinned.path().to_owned()),
            force: false,
            replace: false,
            dry_run: false,
            again,
        },
        &auto_writer(),
        Some(&found.path),
    )?;
    drop(pinned);
    let status = answer["status"].as_str().unwrap_or("failed");
    let state = match status {
        "applied" | "partial" | "unchanged" => "loaded",
        "refused" => "found_mismatched",
        "unsupported" => "unsupported",
        _ => "failed",
    };
    let mut value = block(record, state);
    value["path"] = json!(found.path.display().to_string());
    add_located(&mut value, located);
    value["import"] = json!({
        "status": status,
        "revision": answer["revision"],
        "imported": answer["imported"],
        "sha256": answer["debug_file"]["sha256"],
        "match": answer["debug_file"]["match"],
        "partial": answer["debug_file"]["partial"],
        "problem_count": answer["debug_file"]["problem_count"],
        "provenance": type_store::DEBUG_INFO,
    });
    debug::again_notes(&answer, &mut value);
    if state != "loaded" {
        value["reason"] = answer["message"]
            .as_str()
            .or(answer["reason"].as_str())
            .map_or(Value::Null, |text| json!(text));
    }
    Ok(value)
}

/// The `pdb` block of an inspection: what a search finds, without loading
/// (decompile loads it). `set` is the binary's annotation set, when the
/// store holds one. `None` for an image without a PE CodeView record
/// reader result (not a PE).
pub fn inspect(
    image: &Path,
    is_pe: bool,
    search: &Search<'_>,
    set: Option<&AnnotationSet>,
) -> Option<Value> {
    if !is_pe {
        return None;
    }
    let record = match codeview(image) {
        Ok(Some(record)) => record,
        Ok(None) => {
            return Some(json!({
                "state": "unsupported",
                "reason": "the PE has no CodeView (RSDS) debug record naming a PDB",
            }));
        }
        Err(error) => return Some(json!({"state": "failed", "reason": format!("{error:#}")})),
    };
    if let Some((matching, row)) = set.and_then(|set| imported(set, &record)) {
        let mut value = block(&record, if matching { "loaded" } else { "skipped" });
        value["debug_file"] = row;
        return Some(value);
    }
    let located = locate(&record, search);
    let mut value = block(&record, located.state.as_str());
    if let Some(found) = &located.found {
        value["path"] = json!(found.path.display().to_string());
        value["next"] = json!("decompile loads this PDB (pdb false skips it)");
    }
    add_located(&mut value, &located);
    Some(value)
}

/// The block as a reply shows it: whole for detail full; for brief, the
/// state, identity, file and reasons, with the search counted.
pub fn shown(block: Value, brief: bool) -> Value {
    if !brief {
        return block;
    }
    let Value::Object(map) = &block else {
        return block;
    };
    let mut out = serde_json::Map::new();
    for key in [
        "state",
        "path_basename",
        "guid",
        "age",
        "path",
        "already_loaded",
        "reason",
        "message",
    ] {
        if let Some(value) = map.get(key) {
            out.insert(key.to_owned(), value.clone());
        }
    }
    if let Some(Value::Array(rows)) = map.get("mismatched") {
        out.insert(
            "mismatched".to_owned(),
            json!(
                rows.iter()
                    .map(|row| json!({"path_basename": row["path_basename"], "guid": row["guid"], "age": row["age"]}))
                    .collect::<Vec<_>>()
            ),
        );
    }
    if let Some(Value::Array(rows)) = map.get("searched") {
        out.insert("searched_count".to_owned(), json!(rows.len()));
    }
    if let Some(status) = map.get("import").and_then(|import| import.get("status")) {
        out.insert("import_status".to_owned(), status.clone());
    }
    Value::Object(out)
}

/// The state shown when the caller turned the search off.
pub fn disabled() -> Value {
    json!({"state": "disabled", "reason": "pdb false: no PDB was searched for or loaded"})
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::{lookup, strings::fixtures::Scratch};

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/types/pdb/");

    fn fixture(name: &str) -> PathBuf {
        PathBuf::from(FIXTURES).join(name)
    }

    fn record() -> CodeView {
        codeview(&fixture("t64.exe"))
            .unwrap()
            .expect("t64.exe has RSDS")
    }

    fn with_path(path: &str) -> CodeView {
        CodeView {
            path: path.to_owned(),
            ..record()
        }
    }

    fn anchored(path: &Path) -> ImportRootAnchor {
        fs::create_dir_all(path).unwrap();
        ImportRootAnchor::new(&path.canonicalize().unwrap()).unwrap()
    }

    fn symbol_path(paths: &[&Path]) -> SymbolPath {
        SymbolPath::parse(
            &paths
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(";"),
        )
    }

    #[test]
    fn the_record_and_names_are_read() {
        let record = record();
        assert_eq!(record.path, "t64.pdb");
        let id = pdb::identity(&fs::read(fixture("t64.pdb")).unwrap()).unwrap();
        assert_eq!(id.pdb_guid, Some(record.guid));
        assert_eq!(id.pdb_age, Some(record.age));
        assert_eq!(store_key(&record.guid, record.age).len(), 32 + 1);
        assert_eq!(pdb_name(r"C:\build\out\app.pdb"), Ok("app.pdb"));
        assert_eq!(pdb_name("../../x.pdb"), Ok("x.pdb"));
        for bad in [
            "",
            r"C:\x\",
            "..",
            "x.dll",
            "a:b.pdb",
            "x.pdb.",
            ".pdb",
            "con\u{1}.pdb",
        ] {
            assert!(pdb_name(bad).is_err(), "{bad}");
        }
        assert!(codeview(&fixture("t.c")).unwrap().is_none());
    }

    #[test]
    fn symbol_paths_keep_local_directories_only() {
        let scratch = Scratch::new("symbols-parse");
        let cache = scratch.0.join("cache");
        fs::create_dir_all(&cache).unwrap();
        let text = format!(
            "srv*{}*https://msdl.microsoft.com/download/symbols;\\\\server\\share;{};http://x",
            cache.display(),
            scratch.0.join("missing").display()
        );
        let parsed = SymbolPath::parse(&text);
        assert_eq!(parsed.roots.len(), 2, "{}", parsed.describe());
        assert!(parsed.roots[0].anchor.is_ok());
        assert!(parsed.roots[1].anchor.is_err());
        assert_eq!(parsed.notes.len(), 3, "{:?}", parsed.notes);
        assert!(SymbolPath::parse(&"x;".repeat(MAX_SYMBOL_PATH_BYTES)).is_empty());
    }

    #[test]
    fn a_matching_pdb_is_found_in_a_symbol_store_and_a_mismatched_one_is_reported() {
        let scratch = Scratch::new("symbols-store");
        let record = record();
        let root = scratch.0.join("symbols");
        let entry = root
            .join("t64.pdb")
            .join(store_key(&record.guid, record.age));
        fs::create_dir_all(&entry).unwrap();
        fs::copy(fixture("t64.pdb"), entry.join("t64.pdb")).unwrap();
        // Another build's entry in the same store is not this one.
        let other = root
            .join("t64.pdb")
            .join("00000000000000000000000000000000F");
        fs::create_dir_all(&other).unwrap();
        fs::copy(fixture("c64.pdb"), other.join("t64.pdb")).unwrap();
        let symbols = symbol_path(&[&root]);
        let search = Search {
            symbols: Some(&symbols),
            ..Default::default()
        };
        let located = locate(&record, &search);
        assert_eq!(located.state, State::Matched, "{:?}", located.searched);
        let found = located.found.unwrap();
        assert!(found.path.ends_with(Path::new("t64.pdb")));
        assert!(
            found
                .path
                .parent()
                .unwrap()
                .ends_with(store_key(&record.guid, record.age))
        );
        assert_eq!(located.searched[0]["via"], "symbol_store");
        drop(found);

        // Only a flat mismatched file: found_mismatched, both identities.
        let flat = scratch.0.join("flat");
        fs::create_dir_all(&flat).unwrap();
        fs::copy(fixture("c64.pdb"), flat.join("t64.pdb")).unwrap();
        let symbols = symbol_path(&[&flat]);
        let search = Search {
            symbols: Some(&symbols),
            ..Default::default()
        };
        let located = locate(&record, &search);
        assert_eq!(located.state, State::FoundMismatched);
        assert!(located.found.is_none());
        let other = pdb::identity(&fs::read(fixture("c64.pdb")).unwrap()).unwrap();
        assert_eq!(
            located.mismatched[0]["guid"],
            guid_text(&other.pdb_guid.unwrap())
        );
        let mut reply = block(&record, located.state.as_str());
        add_located(&mut reply, &located);
        assert_eq!(reply["guid"], guid_text(&record.guid));
        assert_eq!(reply["path_basename"], "t64.pdb");
    }

    /// A file of 4 GiB is extended sparsely; Windows CI would write the
    /// zeros, so the test runs on Unix only.
    #[cfg(unix)]
    #[test]
    fn large_sparse_candidate_checks_guid_and_age() {
        let scratch = Scratch::new("symbols-large-candidate");
        let root = scratch.0.join("symbols");
        fs::create_dir_all(&root).unwrap();
        let path = root.join("t64.pdb");
        fs::copy(fixture("t64.pdb"), &path).unwrap();
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len((1u64 << 32) + 4096).unwrap();
        drop(file);
        let symbols = symbol_path(&[&root]);
        let search = Search {
            symbols: Some(&symbols),
            ..Default::default()
        };
        let record = record();
        assert_eq!(locate(&record, &search).state, State::Matched);
        let mut wrong_guid = record.clone();
        wrong_guid.guid[0] ^= 1;
        assert_eq!(locate(&wrong_guid, &search).state, State::FoundMismatched);
        let mut wrong_age = record;
        wrong_age.age = wrong_age.age.wrapping_add(1);
        assert_eq!(locate(&wrong_age, &search).state, State::FoundMismatched);
    }

    #[test]
    fn the_input_directory_is_searched() {
        let scratch = Scratch::new("symbols-input-dir");
        let input = scratch.0.join("in");
        let anchor = anchored(&input);
        fs::copy(fixture("t64.pdb"), input.join("t64.pdb")).unwrap();
        let search = Search {
            input_dir: Some((anchor.path().to_owned(), &anchor)),
            ..Default::default()
        };
        let located = locate(&record(), &search);
        assert_eq!(located.state, State::Matched);
        assert_eq!(located.searched[0]["via"], "input_dir");
        drop(located);
        // Nothing there: not_found, with what was tried.
        fs::remove_file(input.join("t64.pdb")).unwrap();
        let located = locate(&record(), &search);
        assert_eq!(located.state, State::NotFound);
        assert_eq!(located.searched[0]["result"], "absent");
    }

    #[test]
    fn a_record_path_outside_the_roots_is_never_opened() {
        let scratch = Scratch::new("symbols-confined");
        let outside = scratch.0.join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::copy(fixture("t64.pdb"), outside.join("evil.pdb")).unwrap();
        let outside_pdb = outside.canonicalize().unwrap().join("evil.pdb");
        let input = scratch.0.join("deep").join("er").join("in");
        let input_anchor = anchored(&input);
        // `..\..\evil.pdb` would reach this copy from the input directory.
        fs::copy(fixture("t64.pdb"), scratch.0.join("deep").join("evil.pdb")).unwrap();
        let symbols_dir = scratch.0.join("symbols");
        fs::create_dir_all(&symbols_dir).unwrap();
        let symbols = symbol_path(&[&symbols_dir]);
        let imports = anchored(&scratch.0.join("imports"));
        let search = Search {
            symbols: Some(&symbols),
            input_dir: Some((input_anchor.path().to_owned(), &input_anchor)),
            import_roots: vec![&imports],
        };
        for path in [
            outside_pdb.display().to_string(),
            r"C:\Windows\System32\evil.pdb".to_owned(),
            r"\\server\share\evil.pdb".to_owned(),
            r"..\..\evil.pdb".to_owned(),
            "../../evil.pdb".to_owned(),
            format!("{}/../outside/evil.pdb", symbols_dir.display()),
        ] {
            let located = locate(&with_path(&path), &search);
            assert_eq!(
                located.state,
                State::NotFound,
                "{path}: {:?}",
                located.searched
            );
            let last = located.searched.last().unwrap();
            assert_eq!(last["via"], "original_path", "{path}");
            assert!(
                last["result"] == "refused" || last["result"] == "skipped",
                "{path}: {last}"
            );
            assert!(
                located
                    .searched
                    .iter()
                    .all(|row| row["result"] != "matched" && row["result"] != "mismatched"),
                "{path}: {:?}",
                located.searched
            );
        }
        // Inside a configured symbol root (in a subdirectory no name lookup
        // reaches), the record's own path is read.
        let nested = symbols_dir.join("build").join("out");
        fs::create_dir_all(&nested).unwrap();
        fs::copy(fixture("t64.pdb"), nested.join("kept.pdb")).unwrap();
        let inside_path = nested.canonicalize().unwrap().join("kept.pdb");
        let located = locate(&with_path(&inside_path.display().to_string()), &search);
        assert_eq!(located.state, State::Matched, "{:?}", located.searched);
        assert_eq!(located.searched.last().unwrap()["via"], "original_path");
        assert_eq!(located.searched.last().unwrap()["result"], "matched");
    }

    /// A PDB name beside the input that links into the store is not read:
    /// the store's own files are never the PDB. The real file is.
    #[cfg(unix)]
    #[test]
    fn auto_load_never_reads_a_pdb_through_a_link_into_the_store() {
        let scratch = Scratch::new("symbols-store-link");
        let store_root = scratch.0.join("store");
        let input = scratch.0.join("in");
        let anchor = anchored(&input);
        fs::copy(fixture("t64.exe"), input.join("t64.exe")).unwrap();
        let snapshot = store::snapshot_input(&input.join("t64.exe"), &store_root, 1 << 24).unwrap();
        fs::copy(fixture("t64.pdb"), store_root.join("planted.pdb")).unwrap();
        std::os::unix::fs::symlink(store_root.join("planted.pdb"), input.join("t64.pdb")).unwrap();
        let open = || {
            let image = lookup::open_image_in_store(&store_root, &snapshot.binary_id)?;
            Ok((snapshot.path.clone(), image))
        };
        let session = Session::new(&store_root, &snapshot.binary_id, &open);
        let search = Search {
            input_dir: Some((anchor.path().to_owned(), &anchor)),
            ..Default::default()
        };
        let refused = auto_load(&session, &search, &store_root).unwrap();
        assert_eq!(refused["state"], "not_found", "{refused}");
        fs::remove_file(input.join("t64.pdb")).unwrap();
        fs::copy(fixture("t64.pdb"), input.join("t64.pdb")).unwrap();
        let loaded = auto_load(&session, &search, &store_root).unwrap();
        assert_eq!(loaded["state"], "loaded", "{loaded}");
    }

    #[test]
    fn auto_load_imports_a_matching_pdb_once() {
        let scratch = Scratch::new("symbols-auto-load");
        let store_root = scratch.0.join("store");
        let input = scratch.0.join("in");
        let anchor = anchored(&input);
        fs::copy(fixture("t64.exe"), input.join("t64.exe")).unwrap();
        let snapshot = store::snapshot_input(&input.join("t64.exe"), &store_root, 1 << 24).unwrap();
        let open = || {
            let image = lookup::open_image_in_store(&store_root, &snapshot.binary_id)?;
            Ok((snapshot.path.clone(), image))
        };
        let session = Session::new(&store_root, &snapshot.binary_id, &open);
        let search = Search {
            input_dir: Some((anchor.path().to_owned(), &anchor)),
            ..Default::default()
        };
        // No PDB yet.
        let none = auto_load(&session, &search, &store_root).unwrap();
        assert_eq!(none["state"], "not_found", "{none}");
        // A PDB of another build next to the input: reported, not applied.
        fs::copy(fixture("c64.pdb"), input.join("t64.pdb")).unwrap();
        let mismatched = auto_load(&session, &search, &store_root).unwrap();
        assert_eq!(mismatched["state"], "found_mismatched", "{mismatched}");
        assert!(
            annotations::load(&store_root, &snapshot.binary_id)
                .unwrap()
                .is_empty()
        );
        // The matching PDB: loaded through load_debug_info.
        fs::copy(fixture("t64.pdb"), input.join("t64.pdb")).unwrap();
        let loaded = auto_load(&session, &search, &store_root).unwrap();
        assert_eq!(loaded["state"], "loaded", "{loaded}");
        assert_eq!(loaded["import"]["match"]["result"], "match", "{loaded}");
        assert_eq!(loaded["import"]["provenance"], "debug_info");
        let set = annotations::load(&store_root, &snapshot.binary_id).unwrap();
        let (_, entry) = set.kind(type_store::DEBUG_FILE).next().unwrap();
        assert_eq!(entry.value["identity"]["pdb_guid"], loaded["guid"]);
        // Again: already loaded, no second import.
        let again = auto_load(&session, &search, &store_root).unwrap();
        assert_eq!(again["already_loaded"], true, "{again}");
        assert_eq!(
            annotations::load(&store_root, &snapshot.binary_id)
                .unwrap()
                .revision(),
            set.revision()
        );
        let inspected = inspect(&snapshot.path, true, &search, Some(&set)).unwrap();
        assert_eq!(inspected["state"], "loaded", "{inspected}");
        let fresh = inspect(&snapshot.path, true, &search, None).unwrap();
        assert_eq!(fresh["state"], "matched", "{fresh}");
    }

    /// A store with `t64.exe`. `test` gets its session and the automatic
    /// load, where the PDB lies or lies not beside it.
    fn with_program(name: &str, test: impl FnOnce(&Session<'_>, &dyn Fn(bool) -> Value)) {
        let scratch = Scratch::new(name);
        let store_root = scratch.0.join("store");
        let input = scratch.0.join("in");
        let anchor = anchored(&input);
        for file in ["t64.exe", "t64.pdb"] {
            fs::copy(fixture(file), input.join(file)).unwrap();
        }
        let snapshot = store::snapshot_input(&input.join("t64.exe"), &store_root, 1 << 24).unwrap();
        let id = snapshot.binary_id.as_str();
        let open = || {
            let image = lookup::open_image_in_store(&store_root, id)?;
            Ok((snapshot.path.clone(), image))
        };
        let session = Session::new(&store_root, id, &open);
        let load = |there: bool| {
            let input_dir = there.then(|| (anchor.path().to_owned(), &anchor));
            let search = Search {
                input_dir,
                ..Default::default()
            };
            auto_load(&session, &search, &store_root).unwrap()
        };
        test(&session, &load);
    }

    /// A store in which an earlier version imported `t64.pdb`: its record
    /// does not say which reader it was. `test` gets the automatic load,
    /// the store and the binary's id.
    fn with_older_import(name: &str, test: impl FnOnce(&dyn Fn(bool) -> Value, &Path, &str)) {
        with_program(name, |session, load| {
            let (store_root, id) = (session.root, session.binary_id);
            assert_eq!(load(true)["import"]["status"], "applied");
            let set = annotations::load(store_root, id).unwrap();
            let (sha256, entry) = set.kind(type_store::DEBUG_FILE).next().unwrap();
            let mut value = entry.value.clone();
            value.as_object_mut().unwrap().remove("reader").unwrap();
            let older = Edit::set(type_store::DEBUG_FILE, sha256, value);
            write(store_root, id, older);
            let marker = Edit::remove(type_store::CONFIG, embedded::MARKER_KEY);
            write(store_root, id, marker);
            test(load, store_root, id);
        });
    }

    /// Remove what a debug file brought, as `types-remove --debug-file`.
    fn remove_import(session: &Session<'_>) {
        let set = annotations::load(session.root, session.binary_id).unwrap();
        let debug_file = set.kind(type_store::DEBUG_FILE).next().unwrap().0;
        let request = tools::Remove {
            debug_file: Some(debug_file.to_owned()),
            ..Default::default()
        };
        let answer = tools::remove(session, &request, &auto_writer()).unwrap();
        assert_eq!(answer["status"], "applied", "{answer}");
    }

    fn load_file(session: &Session<'_>, name: &str, force: bool) -> Value {
        let request = debug::Load {
            path: Some(fixture(name)),
            force,
            ..Default::default()
        };
        debug::load_debug_info(session, &request, &auto_writer()).unwrap()
    }

    fn signatures(session: &Session<'_>) -> usize {
        let set = annotations::load(session.root, session.binary_id).unwrap();
        set.kind(type_store::SIGNATURE).count()
    }

    #[test]
    fn a_removed_pdb_is_not_loaded_again() {
        with_program("symbols-removed", |session, load| {
            assert_eq!(load(true)["import"]["status"], "applied");
            remove_import(session);
            let before = revision(session.root, session.binary_id);
            for there in [true, false] {
                let block = load(there);
                assert_eq!(block["state"], "removed", "{block}");
                assert!(block["reason"].is_string(), "{block}");
            }
            assert_eq!(signatures(session), 0);
            assert_eq!(revision(session.root, session.binary_id), before);
            // An explicit load is the user's word, until it is removed too.
            assert_eq!(load_file(session, "t64.pdb", false)["status"], "applied");
            let block = load(true);
            assert_eq!(block["state"], "loaded", "{block}");
            assert_eq!(block["already_loaded"], true, "{block}");
            assert!(signatures(session) > 0);
            remove_import(session);
            assert_eq!(load(true)["state"], "removed");
        });
    }

    #[test]
    fn removing_another_pdb_does_not_keep_the_matching_one_away() {
        with_program("symbols-removed-other", |session, load| {
            let forced = load_file(session, "c64.pdb", true);
            assert_eq!(forced["debug_file"]["forced"], true, "{forced}");
            assert_eq!(load(true)["state"], "skipped");
            remove_import(session);
            let block = load(true);
            assert_eq!(block["state"], "loaded", "{block}");
            assert_eq!(block["import"]["status"], "applied", "{block}");
        });
    }

    #[test]
    fn a_first_load_hashes_the_pdb_for_its_import_only() {
        with_program("symbols-hashed-once", |session, load| {
            let (store_root, id) = (session.root, session.binary_id);
            let named = Edit::set(annotations::FUNCTION_NAME, "0x140001000", "ours");
            write(store_root, id, named);
            let before = debug::DIGESTS.get();
            assert_eq!(load(true)["import"]["status"], "applied");
            assert_eq!(debug::DIGESTS.get(), before + 1);
        });
    }

    #[test]
    fn a_removal_an_earlier_version_made_is_found_in_the_log_once() {
        with_program("symbols-removed-older", |session, load| {
            let (store_root, id) = (session.root, session.binary_id);
            assert_eq!(load(true)["import"]["status"], "applied");
            remove_import(session);
            let marker = Edit::remove(type_store::CONFIG, embedded::MARKER_KEY);
            write(store_root, id, marker);
            // Without the PDB there is nothing to load or to look up.
            assert_eq!(load(false)["state"], "not_found");
            let before = revision(store_root, id);
            assert_eq!(load(true)["state"], "removed");
            assert_eq!(signatures(session), 0);
            let after = revision(store_root, id);
            assert_eq!(after, before + 1);
            assert_eq!(load(true)["state"], "removed");
            assert_eq!(load(false)["state"], "removed");
            assert_eq!(revision(store_root, id), after);
        });
    }

    /// What a user writes; the import does not count its own removals.
    fn write(store_root: &Path, id: &str, edit: Edit) {
        let writer = Writer {
            author: None,
            ..auto_writer()
        };
        annotations::apply(store_root, id, &[edit], &tools::options(&writer)).unwrap();
    }

    fn revision(store_root: &Path, id: &str) -> u64 {
        annotations::load(store_root, id).unwrap().revision()
    }

    #[test]
    fn an_older_import_is_read_again_once() {
        with_older_import("symbols-read-again", |load, store_root, id| {
            // Not found: the import stays, with the advice.
            let before = revision(store_root, id);
            let kept = load(false);
            assert_eq!(kept["already_loaded"], true, "{kept}");
            assert!(kept["message"].is_string(), "{kept}");
            assert_eq!(revision(store_root, id), before);
            let read = load(true);
            assert_eq!(read["import"]["status"], "applied", "{read}");
            let after = revision(store_root, id);
            let marked = load(true);
            assert_eq!(marked["already_loaded"], true, "{marked}");
            assert!(marked["message"].is_null(), "{marked}");
            assert_eq!(revision(store_root, id), after);
        });
    }

    #[test]
    fn reading_an_import_again_keeps_what_was_declared_and_named() {
        with_older_import("symbols-read-again-declared", |load, store_root, id| {
            let set = annotations::load(store_root, id).unwrap();
            let mut keys = set
                .kind(type_store::SIGNATURE)
                .map(|(key, _)| key.to_owned());
            let (declared, named) = (keys.next().unwrap(), keys.next().unwrap());
            let mine = json!({"source": type_store::DECLARED, "name": "mine", "params": []});
            write(
                store_root,
                id,
                Edit::set(type_store::SIGNATURE, declared.as_str(), mine),
            );
            write(
                store_root,
                id,
                Edit::set(annotations::FUNCTION_NAME, named.as_str(), "ours"),
            );
            let value = |kind: &str, key: &str| {
                let set = annotations::load(store_root, id).unwrap();
                set.get(kind, key).unwrap().value.clone()
            };
            let before = value(type_store::SIGNATURE, &declared);
            assert_eq!(load(true)["import"]["status"], "applied");
            assert_eq!(value(type_store::SIGNATURE, &declared), before);
            assert_eq!(value(annotations::FUNCTION_NAME, &named), "ours");
        });
    }

    #[test]
    fn what_was_removed_stays_away_when_an_import_is_read_again() {
        with_older_import("symbols-read-again-removed", |load, store_root, id| {
            let set = annotations::load(store_root, id).unwrap();
            let gone: Vec<(&str, String)> = [type_store::SIGNATURE, type_store::STRUCT]
                .into_iter()
                .map(|kind| (kind, set.kind(kind).next().unwrap().0.to_owned()))
                .collect();
            for (kind, key) in &gone {
                write(store_root, id, Edit::remove(kind, key.as_str()));
            }
            // One that was removed and is declared again is no gap.
            let declared = set.kind(type_store::SIGNATURE).nth(1).unwrap().0;
            let mine = json!({"source": type_store::DECLARED, "name": "mine", "params": []});
            write(
                store_root,
                id,
                Edit::remove(type_store::SIGNATURE, declared),
            );
            write(
                store_root,
                id,
                Edit::set(type_store::SIGNATURE, declared, mine),
            );
            let read = load(true);
            assert_eq!(read["import"]["status"], "applied", "{read}");
            assert_eq!(read["import"]["skipped_removed"], 2, "{read}");
            assert!(read["message"].is_string(), "{read}");
            let set = annotations::load(store_root, id).unwrap();
            for (kind, key) in &gone {
                assert!(set.get(kind, key).is_none(), "{kind} {key}");
            }
            let entry = set.get(type_store::SIGNATURE, declared).unwrap();
            assert_eq!(entry.value["name"], "mine");
            assert!(set.kind(type_store::SIGNATURE).count() > 1);
        });
    }

    #[test]
    fn an_older_import_stays_where_the_store_takes_no_write() {
        with_older_import("symbols-read-again-refused", |load, store_root, id| {
            // A file where new revisions are staged.
            let set = ["objects", &id[..2], id, "annotations", "v1", "tmp"];
            let staging = store_root.join(set.iter().collect::<PathBuf>());
            fs::remove_dir_all(&staging).unwrap();
            fs::write(&staging, b"").unwrap();
            let before = revision(store_root, id);
            let kept = load(true);
            assert_eq!(kept["state"], "loaded", "{kept}");
            assert_eq!(kept["already_loaded"], true, "{kept}");
            assert!(kept["message"].is_string(), "{kept}");
            assert!(kept["reason"].is_string(), "{kept}");
            assert_eq!(revision(store_root, id), before);
        });
    }
}
