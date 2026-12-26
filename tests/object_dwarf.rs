//! Debug information of relocatable objects (`.o`, the output of `ld -r`,
//! kernel modules) through the `zword` CLI: names, prototypes and members
//! are those `readelf` lists, at the addresses of the object's layout, and
//! a store that holds what 0.2.4 read from such an object is put right. The
//! objects are described in `tests/fixtures/object_dwarf/README.md`.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::{Value, json};
use zword::{
    annotations::{self, Edit, Source, WriteOptions},
    types::{embedded, store as types},
};

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

/// The answer to a call, whatever its exit status says.
fn ask(store: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(store)
        .answer()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
        panic!(
            "{args:?} printed invalid JSON ({error}): {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn object(name: &str) -> String {
    fixture("object_dwarf")
        .join(name)
        .to_str()
        .unwrap()
        .to_owned()
}

/// The stored prototype of the function `name`.
fn signature(store: &Path, id: &str, name: &str) -> Value {
    let listed = ask(
        store,
        &["types", id, "--kind", "signature", "--name", name, "--full"],
    );
    assert_eq!(listed["total"], 1, "{name}: {listed}");
    listed["rows"][0].clone()
}

const GEARS: [(&str, &str); 2] = [
    (
        "wheel_turns",
        "int wheel_turns(struct wheel *wheel, int times)",
    ),
    (
        "wheel_count",
        "unsigned int wheel_count(const struct wheel *start)",
    ),
];
const AXLE: [(&str, &str); 3] = [
    ("axle_weigh", "(struct axle *axle, long int extra)"),
    ("axle_label", "const char *axle_label(struct axle *axle)"),
    ("axle_check", "int axle_check(struct axle *checked)"),
];
const FAR: [(&str, &str); 2] = [
    ("near_first", "int near_first(int nearest)"),
    ("far_second", "int *far_second(int *farthest, int step)"),
];

/// The prototype of each function is at the address `find-function` and
/// `decompile` give it, and the import is whole.
#[test]
fn prototypes_are_at_the_addresses_of_the_layout() {
    let scratch = fixtures::Scratch::new("object-dwarf");
    let both: Vec<(&str, &str)> = GEARS.into_iter().chain(AXLE).collect();
    for (name, functions, pointer) in [
        ("one-x86_64.o", &GEARS[..], 8),
        ("pair-x86_64.o", &both[..], 8),
        ("sections-x86_64.o", &both[..], 8),
        ("compressed-x86_64.o", &both[..], 8),
        ("pair-aarch64.o", &both[..], 8),
        ("pair-arm.o", &both[..], 4),
        ("far-arm.o", &FAR[..], 4),
    ] {
        let store = scratch.0.join(name);
        let loaded = ask(&store, &["types-load", &object(name)]);
        assert_eq!(loaded["status"], "applied", "{name}: {loaded}");
        let file = &loaded["debug_file"];
        assert_eq!(file["match"]["result"], "same_file", "{name}: {loaded}");
        assert!(
            file["relocations"]["applied"].as_u64().unwrap() > 0,
            "{name}: {loaded}"
        );
        assert_eq!(
            loaded["imported"]["function_signature"],
            functions.len(),
            "{name}: {loaded}"
        );
        let id = loaded["binary_id"].as_str().unwrap();
        for (function, prototype) in functions {
            let row = signature(&store, id, function);
            assert!(
                row["decl"].as_str().unwrap().contains(prototype),
                "{name}: {row}"
            );
            let found = ask(&store, &["find-function", id, function]);
            assert_eq!(
                found["matches"][0]["address"], row["address"],
                "{name}: {function}: {found}"
            );
            let answer = ask(&store, &["decompile", id, function]);
            assert_eq!(
                answer["address"], row["address"],
                "{name}: {function}: {answer}"
            );
            assert_eq!(answer["function"]["name"], *function, "{name}: {answer}");
        }
        if functions.len() > 2 || name == "one-x86_64.o" {
            let listed = ask(&store, &["types", id, "--name", "wheel", "--full"]);
            let definition = &listed["rows"][0]["definition"];
            assert_eq!(definition["size"], 3 * pointer, "{name}: {listed}");
        }
        // The names of AAPCS32 parameters are not put into the text yet.
        if pointer == 8 {
            let answer = ask(&store, &["decompile", id, "wheel_turns"]);
            let text = answer["pseudocode"].as_str().unwrap();
            assert!(text.contains(GEARS[0].1), "{name}: {text}");
            assert!(text.contains("wheel->teeth"), "{name}: {text}");
            assert!(text.contains("wheel_limit"), "{name}: {text}");
        }
    }
}

/// `module.ko.debug` beside `module.ko`: the build IDs match, and its
/// addresses become the module's.
#[test]
fn a_debug_file_beside_its_module_is_relocated_to_the_modules_layout() {
    let scratch = fixtures::Scratch::new("object-dwarf-ko");
    let store = scratch.0.join("store");
    let module = object("module.ko");
    let loaded = ask(&store, &["types-load", &module, &object("module.ko.debug")]);
    assert_eq!(loaded["status"], "applied", "{loaded}");
    let id = loaded["binary_id"].as_str().unwrap();
    for (function, prototype) in GEARS.into_iter().chain(AXLE) {
        let row = signature(&store, id, function);
        assert!(row["decl"].as_str().unwrap().contains(prototype), "{row}");
        let found = ask(&store, &["find-function", id, function]);
        assert_eq!(found["matches"][0]["address"], row["address"], "{found}");
    }
    // A linked file states addresses that are none of the module's.
    let linked = fixture("types/dwarf/c_gcc_dwarf5_O0.debug");
    let refused = ask(
        &store,
        &["types-load", &module, linked.to_str().unwrap(), "--force"],
    );
    assert_eq!(refused["status"], "unsupported", "{refused}");
}

/// Objects zword does not lay out, or whose debug information it does not
/// read, say so and get no name.
#[test]
fn i386_and_coff_objects_stay_unsupported() {
    let scratch = fixtures::Scratch::new("object-dwarf-unsupported");
    let store = scratch.0.join("store");
    let coff = fixture("relocatable/demo-mingw-x86_64.obj");
    for path in [object("one-i386.o"), coff.to_str().unwrap().to_owned()] {
        let answer = ask(&store, &["types-load", &path]);
        assert_eq!(answer["status"], "unsupported", "{path}: {answer}");
        assert!(answer["message"].is_string(), "{path}: {answer}");
    }
}

/// What 0.2.4 wrote for `one-x86_64.o`: every name read as the first string
/// (`wheel_count`) and every function at address 0 or at an offset.
fn as_0_2_4_left_it(id: &str) -> Vec<Edit> {
    let file = types::debug_ref(id);
    vec![
        Edit::set(
            types::STRUCT,
            "wheel_count",
            json!({"source": "debug_info", "size": 24, "fields": [], "debug_file": file}),
        ),
        Edit::set(
            types::SIGNATURE,
            "0x10000",
            json!({
                "source": "debug_info",
                "name": "wheel_count",
                "return": {"kind": "void"},
                "params": [],
                "debug_file": file,
            }),
        ),
        Edit::set(
            types::DEBUG_FILE,
            id,
            json!({
                "path": "(the binary itself)",
                "sha256": id,
                "format": "dwarf",
                "match": {"result": "same_file"},
                "partial": false,
                "source": "debug_info",
            }),
        ),
        Edit::set(
            types::CONFIG,
            embedded::MARKER_KEY,
            json!({"format": "dwarf", "path": "(the binary itself)"}),
        ),
    ]
}

/// Write `edits` to the annotations of `id` as `by`.
fn write(store: &Path, id: &str, edits: Vec<Edit>, by: Source) {
    let options = WriteOptions {
        by,
        author: None,
        expected_revision: None,
    };
    let applied = annotations::apply_owned(store, id, edits, &options).unwrap();
    assert!(
        matches!(applied, annotations::Applied::Applied { .. }),
        "{applied:?}"
    );
}

/// A store of 0.2.4 is read again by the next decompile, once; what a user
/// set stays. Until then no answer shows a wrong name, and each says so.
#[test]
fn a_store_with_wrong_names_of_an_object_is_put_right_once() {
    let scratch = fixtures::Scratch::new("object-dwarf-upgrade");
    let store = scratch.0.join("store");
    let first = ask(
        &store,
        &[
            "decompile",
            &object("one-x86_64.o"),
            "wheel_turns",
            "--no-debug-info",
        ],
    );
    let id = first["binary_id"].as_str().unwrap();
    write(&store, id, as_0_2_4_left_it(id), Source::Agent);
    let stored = annotations::load_stored(&store, id).unwrap();
    assert!(stored.get(types::STRUCT, "wheel_count").is_some());
    let left_out = |answer: &Value| {
        let note = answer["debug_info"]["left_out"].as_str();
        assert!(
            note.is_some_and(|note| note.starts_with("3 entries")),
            "{answer}"
        );
    };
    let count = ask(&store, &["find-function", id, "wheel_count"]);
    left_out(&count);
    assert!(count["annotated_matches"].is_null(), "{count}");
    let listed = ask(&store, &["types", id]);
    left_out(&listed);
    assert_eq!(listed["total"], 0, "{listed}");
    let listed = ask(&store, &["annotations", id]);
    left_out(&listed);
    assert!(!listed.to_string().contains("wheel_count"), "{listed}");
    let plain = ask(
        &store,
        &[
            "decompile",
            id,
            "0x10000",
            "--no-debug-info",
            "--detail",
            "full",
        ],
    );
    left_out(&plain);
    assert_eq!(plain["debug_info"]["state"], "disabled", "{plain}");
    assert_eq!(plain["function"]["name"], "wheel_turns", "{plain}");
    let text = plain["pseudocode"].as_str().unwrap();
    assert!(!text.contains("wheel_count"), "{text}");
    // By hand: a name, a comment, and a structure of the user's own.
    let limit = annotations::address_key(0x10010);
    assert!(
        count["matches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["address"] == limit.as_str()),
        "{count}"
    );
    write(
        &store,
        id,
        vec![
            Edit::set(annotations::FUNCTION_NAME, limit.clone(), "count_kinds"),
            Edit::set(annotations::FUNCTION_COMMENT, "0x10000", "checked by hand"),
        ],
        Source::User,
    );
    let declared = ask(
        &store,
        &["types-define", id, "--c", "struct mine { int a; };"],
    );
    assert_ne!(declared["status"], "failed", "{declared}");

    let answer = ask(
        &store,
        &["decompile", id, "0x10000", "--budget-ms", "60000"],
    );
    let block = &answer["debug_info"];
    assert_eq!(block["state"], "loaded", "{block}");
    assert!(block["taken_back"].is_string(), "{block}");
    assert!(block["left_out"].is_null(), "{block}");
    let text = answer["pseudocode"].as_str().unwrap();
    assert!(text.contains(GEARS[0].1), "{text}");

    let set = annotations::load_stored(&store, id).unwrap();
    assert!(set.get(types::STRUCT, "wheel_count").is_none());
    assert!(set.get(types::STRUCT, "wheel").is_some());
    assert!(set.get(types::STRUCT, "mine").is_some());
    let user = |kind: &str, key: &str| set.get(kind, key).unwrap().value.clone();
    assert_eq!(user(annotations::FUNCTION_NAME, &limit), "count_kinds");
    assert_eq!(
        user(annotations::FUNCTION_COMMENT, "0x10000"),
        "checked by hand"
    );
    let row = signature(&store, id, "wheel_count");
    assert_eq!(row["address"], limit.as_str(), "{row}");

    // Once: the next decompile finds the import and writes nothing.
    let again = ask(&store, &["decompile", id, "0x10000"]);
    assert_eq!(again["debug_info"]["already_loaded"], true, "{again}");
    assert!(again["debug_info"]["taken_back"].is_null(), "{again}");
    let after = annotations::load(&store, id).unwrap();
    assert_eq!(after.revision(), set.revision());

    // Entries removed on purpose are not brought back.
    let removed = ask(&store, &["types-remove", id, "--debug-file", id]);
    assert_ne!(removed["status"], "failed", "{removed}");
    let last = ask(&store, &["decompile", id, "0x10000"]);
    assert_eq!(last["debug_info"]["state"], "removed", "{last}");
}

/// `one-x86_64.o`, whose only unit has a relocation three bytes before its
/// place: it writes the length of a location, and the entries behind it
/// cannot be read.
fn with_a_damaged_unit(folder: &Path) -> String {
    let mut object = std::fs::read(fixture("object_dwarf/one-x86_64.o")).unwrap();
    let number = |at: usize, bytes: usize| {
        (0..bytes).fold(0, |n, byte| {
            n | usize::from(object[at + byte]) << (8 * byte)
        })
    };
    let (sections, count) = (number(0x28, 8), number(0x3c, 2));
    // `.rela.debug_info`: the relocations of the section with the most.
    let (table, bytes) = (0..count)
        .map(|index| sections + 64 * index)
        .filter(|&header| number(header + 4, 4) == 4)
        .map(|header| (number(header + 0x18, 8), number(header + 0x20, 8)))
        .max_by_key(|&(_, bytes)| bytes)
        .unwrap();
    let row = (table..table + bytes)
        .step_by(24)
        .find(|&row| number(row, 8) == 0x13b)
        .unwrap();
    object[row] -= 3;
    let path = folder.join("damaged.o");
    std::fs::write(&path, object).unwrap();
    path.to_str().unwrap().to_owned()
}

/// Nothing is taken of a unit that cannot be read to its end, because a
/// prototype before the damage may lack a parameter. The answer says how
/// many units that were and why, and the store of an earlier version loses
/// the prototype it has of that unit.
#[test]
fn a_unit_that_cannot_be_read_is_left_out_and_named() {
    let scratch = fixtures::Scratch::new("object-dwarf-damaged");
    let object = with_a_damaged_unit(&scratch.0);
    let check = |answer: &Value| {
        let import = &answer["debug_info"];
        assert_eq!(import["import_status"], "partial", "{answer}");
        assert_eq!(
            (&import["units"], &import["units_failed"]),
            (&json!(1), &json!(1))
        );
        let problems = import["problems"].to_string();
        assert!(problems.contains("nothing of it was taken"), "{problems}");
        let name = answer["pseudocode"].as_str().unwrap();
        assert!(name.contains("wheel_turns("), "{name}");
        assert!(!name.contains("struct wheel"), "{name}");
    };
    let prototypes = |store: &Path, id: &str| {
        let set = annotations::load_stored(store, id).unwrap();
        set.kind(types::SIGNATURE).count()
    };

    let fresh = scratch.0.join("fresh");
    let answer = ask(&fresh, &["decompile", &object, "wheel_turns"]);
    check(&answer);
    assert_eq!(prototypes(&fresh, answer["binary_id"].as_str().unwrap()), 0);

    let earlier = scratch.0.join("earlier");
    let first = ask(
        &earlier,
        &["decompile", &object, "wheel_turns", "--no-debug-info"],
    );
    let id = first["binary_id"].as_str().unwrap();
    write(&earlier, id, as_0_2_4_left_it(id), Source::Agent);
    assert_eq!(prototypes(&earlier, id), 1);
    let answer = ask(&earlier, &["decompile", id, "0x10000"]);
    check(&answer);
    assert!(answer["debug_info"]["taken_back"].is_string(), "{answer}");
    assert_eq!(prototypes(&earlier, id), 0);
}

/// What a user took out of an import of 0.2.4 stays away: with the whole file
/// removed nothing is read again, and a single entry is not imported again.
#[test]
fn what_a_user_removed_from_an_import_of_0_2_4() {
    let scratch = fixtures::Scratch::new("object-dwarf-removed");
    let path = object("one-x86_64.o");
    let start = |store: &Path| {
        let first = ask(
            store,
            &["decompile", &path, "wheel_turns", "--no-debug-info"],
        );
        let id = first["binary_id"].as_str().unwrap().to_owned();
        write(store, &id, as_0_2_4_left_it(&id), Source::Agent);
        id
    };

    let store = scratch.0.join("file");
    let id = start(&store);
    let removed = ask(&store, &["types-remove", &id, "--debug-file", &id]);
    assert_eq!(removed["removed"], 3, "{removed}");
    let answer = ask(&store, &["decompile", &id, "0x10000"]);
    assert_eq!(answer["debug_info"]["state"], "removed", "{answer}");
    assert!(answer["debug_info"]["left_out"].is_null(), "{answer}");

    let store = scratch.0.join("entry");
    let id = start(&store);
    let removed = ask(
        &store,
        &[
            "types-remove",
            &id,
            "--kind",
            "signature",
            "--address",
            "0x10000",
        ],
    );
    assert_eq!(removed["removed"], 1, "{removed}");
    let answer = ask(
        &store,
        &["decompile", &id, "0x10000", "--budget-ms", "60000"],
    );
    let block = &answer["debug_info"];
    assert_eq!(block["state"], "loaded", "{answer}");
    let note = block["message"].as_str().unwrap();
    assert!(note.starts_with("Entries removed after"), "{answer}");
    let set = annotations::load(&store, &id).unwrap();
    assert!(set.get(types::SIGNATURE, "0x10000").is_none());
    assert!(set.get(types::STRUCT, "wheel").is_some());
}

/// The addresses of a linked file need no relocation, so its import is not
/// taken back when this version reads the file again. Types stay, and only a
/// prototype at an address the file does not state goes, as in every import
/// of an earlier version. (When this test was written such a prototype
/// stayed; the rule changed because a wrong name that nothing corrects stays
/// until somebody notices it.)
#[test]
fn an_import_of_a_linked_file_is_read_again_and_not_taken_back() {
    let scratch = fixtures::Scratch::new("object-dwarf-linked");
    let store = scratch.0.join("store");
    let elf = fixture("types/dwarf/locals_gcc_dwarf5_O0.elf");
    let first = ask(
        &store,
        &[
            "decompile",
            elf.to_str().unwrap(),
            "check_serial",
            "--no-debug-info",
        ],
    );
    let id = first["binary_id"].as_str().unwrap();
    write(&store, id, as_0_2_4_left_it(id), Source::Agent);
    let before = annotations::load_stored(&store, id).unwrap();
    let answer = ask(&store, &["decompile", id, "check_serial"]);
    let block = &answer["debug_info"];
    assert_eq!(block["import_status"], "applied", "{answer}");
    assert!(
        block["left_out"].is_null() && block["taken_back"].is_null(),
        "{answer}"
    );
    let after = annotations::load(&store, id).unwrap();
    assert!(after.revision() > before.revision());
    assert!(after.get(types::STRUCT, "wheel_count").is_some());
    assert!(after.get(types::SIGNATURE, "0x10000").is_none());
    let note = block["message"].as_str().unwrap();
    assert!(
        note.contains("of the earlier import were removed"),
        "{note}"
    );
    let again = ask(&store, &["decompile", id, "check_serial"]);
    assert_eq!(again["debug_info"]["already_loaded"], true, "{again}");
    assert_eq!(
        annotations::load(&store, id).unwrap().revision(),
        after.revision()
    );
    let listed = ask(&store, &["types", id]);
    assert!(listed["debug_info"].is_null(), "{listed}");
}

/// What 0.2.4 read from a separate debug file cannot be read again without
/// the file: it is removed, and the answer says which file to load.
#[test]
fn wrong_names_from_a_separate_file_are_removed_and_named() {
    let scratch = fixtures::Scratch::new("object-dwarf-upgrade-ko");
    let store = scratch.0.join("store");
    let first = ask(&store, &["decompile", &object("module.ko"), "wheel_turns"]);
    assert!(first["debug_info"].is_null(), "{first}");
    let id = first["binary_id"].as_str().unwrap();
    let debug = "d".repeat(64);
    let file = types::debug_ref(&debug);
    let edits = vec![
        Edit::set(
            types::STRUCT,
            "wheel_count",
            json!({"source": "debug_info", "size": 24, "fields": [], "debug_file": file}),
        ),
        Edit::set(
            types::DEBUG_FILE,
            debug.clone(),
            json!({
                "path": "module.ko.debug",
                "sha256": debug,
                "format": "dwarf",
                "match": {"result": "match"},
                "source": "debug_info",
            }),
        ),
    ];
    write(&store, id, edits, Source::Agent);
    let answer = ask(&store, &["decompile", id, "wheel_turns"]);
    let block = &answer["debug_info"];
    assert_eq!(block["state"], "removed", "{answer}");
    let reason = block["reason"].as_str().unwrap();
    assert!(reason.contains("module.ko.debug"), "{reason}");
    let set = annotations::load_stored(&store, id).unwrap();
    assert!(set.get(types::STRUCT, "wheel_count").is_none());
    assert_eq!(set.kind(types::DEBUG_FILE).count(), 0);
    let again = ask(&store, &["decompile", id, "wheel_turns"]);
    assert!(again["debug_info"].is_null(), "{again}");
}
