//! Load the DWARF an ELF carries in its own sections before a decompile,
//! as Ghidra applies it on import.
//!
//! The probe reads the ELF header and section headers of the stored
//! snapshot and looks up `.debug_info` by name; nothing else is read for a
//! binary without debug info. A binary with it is imported once through the
//! ordinary debug-info import (`load_debug_info`, source `debug_info`,
//! identity `same_file`): what is applied is observed metadata of the
//! binary's own bytes, never inferred. The snapshot is the store's verified
//! copy, so no path outside the store is opened.
//!
//! An import of the binary's own DWARF (automatic or `types-load`) writes a
//! marker ([`MARKER_KEY`] of `type.config`) in the same revision. Removing
//! the imported entries (`types-remove --debug-file`) leaves the marker, so
//! a later decompile does not import them again; an explicit `types-load`
//! does. An import of a PE's matching PDB writes the same marker with the
//! PDB's identity ([`super::symbols`]).
//!
//! An import by an earlier version is made again, once: that version did not
//! read the registers in location lists, nor how a class is passed. What a
//! user or an agent declared or removed stays so. What the earlier import
//! stored at an address where the file, read whole, has nothing is removed.
//! A separate debug file is not read again by itself: its path is not kept.
//!
//! From a relocatable object that version read wrong names and addresses,
//! because it did not apply the object's relocations. There the next
//! decompile also removes what the first import wrote, and until then every
//! answer leaves the wrong entries out and says so ([`wrong_entries`]). What
//! came from a separate debug file is removed, and the reply says so.

use std::{fs::File, path::Path};

use object::{Object, ObjectSection, SectionKind};
use serde_json::{Value, json};

use super::{debug, store as type_store, tools};
use crate::{
    annotations::{self, AnnotationSet, Applied, Edit, Source, WriteOptions, tools::Writer},
    image::{RelocatableObject, relocatable_object},
    onecall::Session,
    store,
};

/// Problems of the debug information that the reply of a `decompile` quotes;
/// `types` has the rest.
const MAX_PROBLEMS: usize = 3;

/// Author recorded on an automatic import.
pub const AUTHOR: &str = "zword debug-info auto-load";
/// The `type.config` key an automatic import writes.
pub const MARKER_KEY: &str = "auto_debug_info";
/// Attempts to replace an earlier import while others write annotations.
const MAX_ATTEMPTS: usize = 3;
/// What the probe and the import observe.
const SOURCE: &str =
    "observed: the DWARF sections of the binary itself (identity same_file); nothing is inferred";

/// Say in the block of an automatic load that the user removed what was
/// imported from `what`.
pub(super) fn removed(block: &mut Value, what: &str) {
    block["state"] = json!("removed");
    block["reason"] = json!(format!(
        "{what} was loaded before and its entries were removed since; it is not loaded again. types-load (load_debug_info) imports it again."
    ));
}

/// Does the file at `path` carry DWARF of its own: an ELF with a
/// `.debug_info` section holding bytes? Reads the headers only.
pub fn has_embedded_dwarf(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let cache = object::read::ReadCache::new(file);
    let Ok(object) = object::File::parse(&cache) else {
        return false;
    };
    if object.format() != object::BinaryFormat::Elf {
        return false;
    }
    object
        .section_by_name(".debug_info")
        .is_some_and(|section| {
            section.size() > 0 && section.kind() != SectionKind::UninitializedData
        })
}

/// Edits that remove from `set` what an earlier version read from the
/// relocatable object `binary_id` without its relocations.
pub(crate) fn wrong_entries(root: &Path, binary_id: &str, set: &AnnotationSet) -> Vec<Edit> {
    if debug::unplaced_files(set).next().is_some()
        && !is_linked(root, binary_id)
        && store::open_snapshot(root, binary_id).is_ok_and(|path| is_object(&path))
    {
        return debug::unplaced_entries(set, |_, _| false);
    }
    Vec::new()
}

/// Whether the first bytes of the stored file say that it is no relocatable
/// object. Every answer asks this for a file with DWARF, and opening the
/// snapshot can mean to read and hash all of it.
fn is_linked(root: &Path, binary_id: &str) -> bool {
    let kind = store::object_directory(root, binary_id, false)
        .and_then(|directory| relocatable_object(&directory.join("input.bin")));
    kind.is_ok_and(|kind| kind.is_none())
}

fn is_object(snapshot: &Path) -> bool {
    matches!(
        relocatable_object(snapshot),
        Ok(Some(RelocatableObject::Elf))
    )
}

/// The block an opted-out decompile reports.
pub fn disabled(reason: &str) -> Value {
    json!({"state": "disabled", "reason": reason})
}

/// The DWARF debug-file record imported for this binary that matched it
/// (its own sections, or a separate file of the same build ID), and
/// whether only forced imports are recorded.
fn imported(set: &AnnotationSet) -> (Option<Value>, bool) {
    let mut forced = false;
    for (sha256, entry) in set.kind(type_store::DEBUG_FILE) {
        let value = &entry.value;
        if value["format"] != "dwarf" {
            continue;
        }
        let result = value["match"]["result"].as_str().unwrap_or("");
        if result == "same_file" || result == "match" {
            return (
                Some(json!({
                    "sha256": sha256,
                    "path_basename": value["path"],
                    "match": result,
                    "partial": value["partial"],
                })),
                false,
            );
        }
        forced = true;
    }
    (None, forced)
}

/// Find and load the DWARF of the session's ELF before a decompile. `None`
/// when the binary carries none (or is not an ELF): the reply then has no
/// block, as before. Never fails the caller: a failure is state `failed`.
pub fn auto_load(session: &Session<'_>) -> Option<Value> {
    let snapshot = store::open_snapshot(session.root, session.binary_id).ok()?;
    let object = is_object(&snapshot);
    let failed = |error: anyhow::Error| {
        json!({
            "state": "failed",
            "format": "dwarf",
            "reason": format!("{error:#}"),
        })
    };
    if !has_embedded_dwarf(&snapshot) {
        if !object {
            return None;
        }
        return take_back(session).unwrap_or_else(|error| Some(failed(error)));
    }
    for _ in 0..MAX_ATTEMPTS {
        match load(session, object) {
            Ok(Some(block)) => return Some(block),
            Ok(None) => {}
            Err(error) => return Some(failed(error)),
        }
    }
    Some(failed(anyhow::anyhow!(
        "the annotations changed each time the binary's DWARF was read; the next decompile reads it again"
    )))
}

/// Remove what an earlier version read for a relocatable object without
/// applying relocations, from files that are not read again here. None when
/// there is nothing of the kind.
fn take_back(session: &Session<'_>) -> anyhow::Result<Option<Value>> {
    let set = annotations::load_stored(session.root, session.binary_id)?;
    let files: Vec<&str> = debug::unplaced_files(&set)
        .map(|(sha256, value)| value["path"].as_str().unwrap_or(sha256))
        .collect();
    if files.is_empty() {
        return Ok(None);
    }
    let edits = debug::unplaced_entries(&set, |_, _| false);
    let removed = edits.len();
    let options = WriteOptions {
        by: Source::Agent,
        author: Some(AUTHOR),
        expected_revision: Some(set.revision()),
    };
    // After a conflict the next decompile removes them.
    let applied = annotations::apply_owned(session.root, session.binary_id, edits, &options)?;
    match applied {
        Applied::Applied { .. } => {}
        Applied::Rejected { .. } => anyhow::bail!(
            "wrong names that an earlier version read from {} could not be removed",
            files.join(", ")
        ),
        _ => return Ok(None),
    }
    Ok(Some(json!({
        "format": "dwarf",
        "state": "removed",
        "removed": removed,
        "reason": format!(
            "an earlier version read {} without applying the relocations of this relocatable object, so names and addresses were wrong; what it imported was removed. types-load (load_debug_info) with the path of the file imports it again.",
            files.join(", ")
        ),
    })))
}

fn block() -> Value {
    json!({
        "format": "dwarf",
        "path": "(the binary itself)",
        "source": SOURCE,
    })
}

fn writer() -> Writer {
    Writer {
        by: Source::Agent,
        author: Some(AUTHOR.to_owned()),
        expected_revision: None,
    }
}

/// One attempt to load the binary's DWARF, for a relocatable `object` or a
/// linked file. None when the annotations changed while an import that
/// replaces a wrong one was made.
fn load(session: &Session<'_>, object: bool) -> anyhow::Result<Option<Value>> {
    let mut block = block();
    let mut set = annotations::load_stored(session.root, session.binary_id)?;
    // The revision that imported wrong entries from the object itself.
    let wrong = debug::unplaced_files(&set)
        .filter(|(_, value)| object && value["match"]["result"] == "same_file")
        .find_map(|(sha256, _)| Some(set.get(type_store::DEBUG_FILE, sha256)?.revision));
    if let Some(first) = wrong {
        drop(set);
        let again = import(session, Some(first));
        let read = again.as_ref().is_ok_and(|again| {
            again["state"] == "loaded" || again["import"]["status"] == "conflict"
        });
        if !read {
            // The wrong entries go even when no right ones take their place.
            take_back(session)?;
        }
        return again
            .map(|again| Some(again).filter(|again| again["import"]["status"] != "conflict"));
    }
    if object && let Some(taken) = take_back(session)? {
        block["taken_back"] = taken["reason"].clone();
        set = annotations::load_stored(session.root, session.binary_id)?;
    }
    match imported(&set) {
        (Some(row), _) => {
            block["state"] = json!("loaded");
            block["already_loaded"] = json!(true);
            let sha256 = row["sha256"].as_str().unwrap_or_default().to_owned();
            let own = row["match"] == "same_file";
            block["debug_file"] = row;
            let stored = set.get(type_store::DEBUG_FILE, &sha256);
            if stored.is_some_and(|entry| entry.value["reader"] == debug::READER) {
                return Ok(Some(block));
            }
            block["message"] = json!(
                "An earlier version imported this debug information, and it has not been read again. Parameter names that need what that version did not read are withheld; types-load (load_debug_info) reads it again."
            );
            let attempt = debug::attempt(&set, &sha256).filter(|_| own);
            let Some((attempt, first)) = attempt else {
                return Ok(Some(block));
            };
            drop(set);
            // The attempt is recorded first: it is made once, and not at all
            // where the store takes no write.
            let writer = writer();
            let options = tools::options(&writer);
            let again = annotations::apply(session.root, session.binary_id, &[attempt], &options)
                .and_then(|_| import(session, Some(first)));
            match again {
                Ok(again) if again["state"] == "loaded" => return Ok(Some(again)),
                Ok(again) => block["reason"] = again["reason"].clone(),
                Err(error) => block["reason"] = json!(format!("{error:#}")),
            }
            return Ok(Some(block));
        }
        (None, true) => {
            block["state"] = json!("skipped");
            block["reason"] = json!(
                "a debug file of another identity is already imported (forced); it is not replaced automatically. types-load imports the binary's own DWARF."
            );
            return Ok(Some(block));
        }
        (None, false) => {}
    }
    if set.get(type_store::CONFIG, MARKER_KEY).is_some() {
        removed(&mut block, "the binary's DWARF");
        return Ok(Some(block));
    }
    drop(set);
    let mut loaded = import(session, None)?;
    if !block["taken_back"].is_null() {
        loaded["taken_back"] = block["taken_back"].take();
    }
    Ok(Some(loaded))
}

/// Import the binary's own DWARF, `again` if an import of that revision has
/// it.
fn import(session: &Session<'_>, again: Option<u64>) -> anyhow::Result<Value> {
    let mut block = block();
    let request = debug::Load {
        again,
        ..Default::default()
    };
    let answer = debug::load_debug_info(session, &request, &writer())?;
    let status = answer["status"].as_str().unwrap_or("failed");
    block["state"] = json!(match status {
        "applied" | "partial" | "unchanged" => "loaded",
        "not_found" => "not_found",
        "unsupported" => "unsupported",
        _ => "failed",
    });
    block["import"] = json!({
        "status": status,
        "revision": answer["revision"],
        "imported": answer["imported"],
        "sha256": answer["debug_file"]["sha256"],
        "match": answer["debug_file"]["match"],
        "partial": answer["debug_file"]["partial"],
        "problem_count": answer["debug_file"]["problem_count"],
        "provenance": type_store::DEBUG_INFO,
    });
    let file = &answer["debug_file"];
    if file["counts"]["units_failed"].as_u64().unwrap_or(0) > 0 {
        block["import"]["units"] = file["counts"]["units"].clone();
        block["import"]["units_failed"] = file["counts"]["units_failed"].clone();
    }
    if let Some(problems) = file["problems"].as_array().filter(|all| !all.is_empty()) {
        block["import"]["problems"] = problems.iter().take(MAX_PROBLEMS).cloned().collect();
    }
    debug::again_notes(&answer, &mut block);
    if block["state"] != "loaded" {
        block["reason"] = answer["message"]
            .as_str()
            .or(answer["reason"].as_str())
            .map_or(Value::Null, |text| json!(text));
    }
    if !answer["taken_back"].is_null() {
        block["import"]["taken_back"] = answer["taken_back"].clone();
        block["import"]["taken_back_note"] = answer["taken_back_note"].clone();
    }
    Ok(block)
}

/// Put the block of a decompile into its `reply`, beside what the reply
/// says of entries that were left out.
pub fn show_in(reply: &mut Value, block: Value, brief: bool) {
    let left_out = reply["debug_info"]["left_out"].take();
    reply["debug_info"] = shown(block, brief);
    if !left_out.is_null() {
        reply["debug_info"]["left_out"] = left_out;
    }
}

/// The block as a reply shows it: whole for detail full; for brief, the
/// state, the file and the reason, with the import's status and counts and
/// what it could not read.
fn shown(block: Value, brief: bool) -> Value {
    if !brief {
        return block;
    }
    let Value::Object(map) = &block else {
        return block;
    };
    let mut out = serde_json::Map::new();
    for key in [
        "state",
        "format",
        "path",
        "already_loaded",
        "reason",
        "taken_back",
        "message",
    ] {
        if let Some(value) = map.get(key) {
            out.insert(key.to_owned(), value.clone());
        }
    }
    if let Some(import) = map.get("import") {
        out.insert("import_status".to_owned(), import["status"].clone());
        out.insert("imported".to_owned(), import["imported"].clone());
        for key in ["units", "units_failed", "problems"] {
            if let Some(value) = import.get(key) {
                out.insert(key.to_owned(), value.clone());
            }
        }
        if !import["taken_back_note"].is_null() {
            out.insert("taken_back".to_owned(), import["taken_back_note"].clone());
        }
    }
    Value::Object(out)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::{annotations::Edit, lookup, strings::fixtures::Scratch};

    /// Its record does not say which reader made it, as in 0.2.4.
    #[test]
    fn an_older_import_of_linked_dwarf_is_read_again_once() {
        let scratch = Scratch::new("embedded-read-again");
        let store_root = scratch.0.join("store");
        let file = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/types/dwarf/locals_gcc_dwarf5_O0.elf");
        let snapshot = store::snapshot_input(&file, &store_root, 1 << 24).unwrap();
        let id = snapshot.binary_id.as_str();
        let open = || {
            let image = lookup::open_image_in_store(&store_root, id)?;
            Ok((snapshot.path.clone(), image))
        };
        let session = Session::new(&store_root, id, &open);
        let load = || auto_load(&session).unwrap();
        let set = || annotations::load(&store_root, id).unwrap();
        // A user: what the import removes itself is not counted.
        let write = |edit: Edit| {
            let writer = Writer {
                author: None,
                ..writer()
            };
            annotations::apply(&store_root, id, &[edit], &tools::options(&writer)).unwrap();
        };
        let older = |result: &str| {
            let set = set();
            let (sha256, entry) = set.kind(type_store::DEBUG_FILE).next().unwrap();
            let mut value = entry.value.clone();
            value.as_object_mut().unwrap().remove("reader");
            value["match"]["result"] = json!(result);
            write(Edit::set(type_store::DEBUG_FILE, sha256, value));
        };
        assert_eq!(load()["import"]["status"], "applied");
        assert!(load()["message"].is_null());

        // The path of a separate debug file is not kept.
        older("match");
        let before = set().revision();
        let kept = load();
        assert_eq!(kept["already_loaded"], true, "{kept}");
        assert!(kept["message"].is_string(), "{kept}");
        assert_eq!(set().revision(), before);

        older("same_file");
        let gone = set()
            .kind(type_store::SIGNATURE)
            .next()
            .unwrap()
            .0
            .to_owned();
        write(Edit::remove(type_store::SIGNATURE, gone.as_str()));
        let read = load();
        assert_eq!(read["import"]["status"], "applied", "{read}");
        assert_eq!(read["import"]["skipped_removed"], 1, "{read}");
        assert!(set().get(type_store::SIGNATURE, &gone).is_none());
        let after = set().revision();
        let loaded = load();
        assert_eq!(loaded["already_loaded"], true, "{loaded}");
        assert!(loaded["message"].is_null(), "{loaded}");
        assert_eq!(set().revision(), after);
    }

    /// An ELF fixture in a store of its own.
    struct Linked {
        _scratch: Scratch,
        root: PathBuf,
        id: String,
        path: PathBuf,
    }

    impl Linked {
        fn new(name: &str, fixture: &str, change: impl FnOnce(&mut Vec<u8>)) -> Self {
            let scratch = Scratch::new(name);
            let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/types/dwarf");
            let mut bytes = std::fs::read(fixtures.join(fixture)).unwrap();
            change(&mut bytes);
            let file = scratch.0.join("changed.elf");
            std::fs::write(&file, bytes).unwrap();
            let root = scratch.0.join("store");
            let snapshot = store::snapshot_input(&file, &root, 1 << 24).unwrap();
            Self {
                _scratch: scratch,
                root,
                id: snapshot.binary_id.clone(),
                path: snapshot.path.clone(),
            }
        }

        fn load(&self) -> Value {
            let open = || {
                let image = lookup::open_image_in_store(&self.root, &self.id)?;
                Ok((self.path.clone(), image))
            };
            auto_load(&Session::new(&self.root, &self.id, &open)).unwrap()
        }

        fn get(&self, kind: &str, key: &str) -> Option<Value> {
            let set = annotations::load(&self.root, &self.id).unwrap();
            set.get(kind, key).map(|entry| entry.value.clone())
        }

        fn write(&self, author: Option<&str>, edit: Edit) {
            let writer = Writer {
                author: author.map(str::to_owned),
                ..writer()
            };
            let options = tools::options(&writer);
            annotations::apply(&self.root, &self.id, &[edit], &options).unwrap();
        }

        fn revision(&self) -> u64 {
            annotations::load(&self.root, &self.id).unwrap().revision()
        }

        /// The record of the file as another version left it.
        fn older(&self) {
            let set = annotations::load(&self.root, &self.id).unwrap();
            let (sha256, entry) = set.kind(type_store::DEBUG_FILE).next().unwrap();
            let mut value = entry.value.clone();
            let record = value.as_object_mut().unwrap();
            record.remove("reader").unwrap();
            record.remove("read_again");
            self.write(None, Edit::set(type_store::DEBUG_FILE, sha256, value));
        }

        /// An entry an import could have left at the wrong address.
        fn wrong(&self, name: &str) -> Value {
            let set = annotations::load(&self.root, &self.id).unwrap();
            let (sha256, _) = set.kind(type_store::DEBUG_FILE).next().unwrap();
            json!({
                "source": type_store::DEBUG_INFO,
                "name": name,
                "params": [],
                "debug_file": type_store::debug_ref(sha256),
            })
        }
    }

    #[test]
    fn an_older_import_loses_what_the_file_does_not_state() {
        use type_store::{GLOBAL, SIGNATURE};
        let file = Linked::new("embedded-outdated", "locals_gcc_dwarf5_O0.elf", |_| {});
        assert_eq!(file.load()["import"]["status"], "applied");
        let set = |kind, key: &str, value: &Value| {
            file.write(None, Edit::set(kind, key, value.clone()));
        };
        let wrong = file.wrong("wrong");
        set(SIGNATURE, "0x10", &wrong);
        set(GLOBAL, "0x20", &wrong);
        let mut others = Vec::new();
        for (key, field, value) in [
            ("0x30", "source", json!(type_store::DECLARED)),
            ("0x40", "debug_file", json!("another")),
            ("0x50", "forced", json!(true)),
        ] {
            let mut entry = wrong.clone();
            entry[field] = value;
            set(SIGNATURE, key, &entry);
            others.push((key, entry));
        }
        set(SIGNATURE, "0x60", &wrong);
        file.older();
        let edited = file.wrong("edited");
        set(SIGNATURE, "0x60", &edited);
        others.push(("0x60", edited));

        let before = file.revision();
        let read = file.load();
        assert_eq!(read["import"]["status"], "applied", "{read}");
        assert_eq!(read["import"]["outdated_removed"], 2, "{read}");
        let message = read["message"].as_str().unwrap();
        assert!(message.starts_with("2 signatures and globals"), "{read}");
        // The attempt, and one edit with all that was read and removed.
        assert_eq!(file.revision(), before + 2);
        assert_eq!(file.get(SIGNATURE, "0x10"), None);
        assert_eq!(file.get(GLOBAL, "0x20"), None);
        for (key, entry) in &others {
            assert_eq!(file.get(SIGNATURE, key).as_ref(), Some(entry), "{key}");
        }
        let next = file.load();
        assert_eq!(next["already_loaded"], true, "{next}");
        assert!(next["message"].is_null(), "{next}");
    }

    /// Clang lists the entry of `axle_label` and `axle_check` last and does
    /// not say so. 0.2.4 gave their names to the first block it lists.
    #[test]
    fn a_split_function_moves_to_its_entry() {
        use type_store::SIGNATURE;
        // The symbol of `axle_check` has another name: its entry is not known.
        let rename = |bytes: &mut Vec<u8>| {
            let (start, size) = {
                let object = object::File::parse(&**bytes).unwrap();
                let names = object.section_by_name(".strtab").unwrap();
                names.file_range().unwrap()
            };
            let names = &mut bytes[start as usize..(start + size) as usize];
            let symbol = b"\0axle_check\0";
            let at = names.windows(symbol.len()).position(|name| name == symbol);
            names[at.unwrap() + 1] = b'b';
        };
        let file = Linked::new("embedded-split", "split_clang_dwarf5.elf", rename);
        let read = file.load();
        assert_eq!(read["import"]["status"], "partial", "{read}");
        assert_eq!(read["import"]["problem_count"], 1, "{read}");
        for (key, name) in [("0x20133f", "axle_label"), ("0x201360", "axle_check")] {
            assert_eq!(file.get(SIGNATURE, key), None);
            file.write(None, Edit::set(SIGNATURE, key, file.wrong(name)));
        }
        file.older();
        let read = file.load();
        assert_eq!(read["import"]["outdated_removed"], 2, "{read}");
        for (key, name) in [
            ("0x20133f", None),
            ("0x201330", Some("axle_label")),
            ("0x201360", None),
            ("0x201350", None),
            ("0x201310", Some("axle_weigh")),
        ] {
            let entry = file.get(SIGNATURE, key);
            let shown = entry.as_ref().map(|entry| entry["name"].as_str().unwrap());
            assert_eq!(shown, name, "{key}");
        }
    }

    /// What an import removes is not what a user removed: a version that
    /// finds it again brings it back.
    #[test]
    fn the_first_bytes_tell_a_linked_file() {
        let fixture = "locals_gcc_dwarf5_O0.elf";
        let linked = Linked::new("embedded-first-bytes", fixture, |_| {});
        assert!(is_linked(&linked.root, &linked.id));
        // The type of the file is that of an object.
        let object = Linked::new("embedded-object", fixture, |bytes| bytes[16] = 1);
        assert!(!is_linked(&object.root, &object.id));
        // Another store does not have the file.
        assert!(!is_linked(&object.root, &linked.id));
    }

    #[test]
    fn a_later_version_undoes_what_an_import_removed() {
        use type_store::SIGNATURE;
        let file = Linked::new("embedded-undoes", "locals_gcc_dwarf5_O0.elf", |_| {});
        file.load();
        let set = annotations::load(&file.root, &file.id).unwrap();
        let mut keys = set.kind(SIGNATURE).map(|(key, _)| key);
        let (own, theirs) = (keys.next().unwrap(), keys.next().unwrap());
        file.older();
        file.write(Some(AUTHOR), Edit::remove(SIGNATURE, own));
        file.write(None, Edit::remove(SIGNATURE, theirs));
        let read = file.load();
        assert_eq!(read["import"]["skipped_removed"], 1, "{read}");
        assert!(file.get(SIGNATURE, own).is_some());
        assert!(file.get(SIGNATURE, theirs).is_none());
        // Its own entries are no edits of a user.
        file.write(
            Some(AUTHOR),
            Edit::set(SIGNATURE, "0x10", file.wrong("wrong")),
        );
        file.older();
        let read = file.load();
        assert_eq!(read["import"]["outdated_removed"], 1, "{read}");
        assert!(file.get(SIGNATURE, "0x10").is_none());
        assert!(file.get(SIGNATURE, theirs).is_none());
    }

    #[test]
    fn a_reading_that_is_cut_removes_nothing() {
        use type_store::SIGNATURE;
        let second_unit = |bytes: &mut Vec<u8>| {
            let second = {
                let object = object::File::parse(&**bytes).unwrap();
                let info = object.section_by_name(".debug_info").unwrap();
                let start = info.file_range().unwrap().0 as usize;
                let length = bytes[start..start + 4].try_into().unwrap();
                start + 4 + u32::from_le_bytes(length) as usize
            };
            bytes[second..second + 4].copy_from_slice(&0x7000_0000u32.to_le_bytes());
        };
        let file = Linked::new("embedded-cut", "c_gcc_dwarf4_O0.elf", second_unit);
        let first = file.load();
        assert_eq!(first["import"]["status"], "partial", "{first}");
        assert!(first["import"]["imported"]["function_signature"].as_u64() > Some(0));
        let wrong = file.wrong("wrong");
        file.write(None, Edit::set(SIGNATURE, "0x10", wrong.clone()));
        file.older();
        let read = file.load();
        assert_eq!(read["import"]["status"], "partial", "{read}");
        assert_eq!(read["import"]["outdated_kept"], 1, "{read}");
        assert!(read["import"]["outdated_removed"].is_null(), "{read}");
        assert!(read["message"].is_string(), "{read}");
        assert_eq!(file.get(SIGNATURE, "0x10"), Some(wrong));
    }
}
