//! Types and debug info through the `zword` CLI: load DWARF from an ELF and
//! a PDB for a PE (the fixtures of `tests/fixtures/types`), refuse a debug
//! file of another build, define and apply C types, and see them in
//! `decompile`, with `--no-types` giving the text without them.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn run(store: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(store)
        .output()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{args:?} failed: {stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim())
        .unwrap_or_else(|error| panic!("{args:?} printed invalid JSON ({error}): {stdout}"))
}

/// Every file below `root`.
fn walk(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(path);
            }
        }
    }
    files
}

fn fixture(name: &str, into: &Path) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/types")
        .join(name);
    std::fs::create_dir_all(into).unwrap();
    let target = into.join(source.file_name().unwrap());
    std::fs::copy(&source, &target).unwrap();
    target
}

#[test]
fn dwarf_of_the_binary_is_loaded_and_applied() {
    let scratch = fixtures::Scratch::new("types-dwarf");
    let store = scratch.0.join("store");
    let elf = fixture("dwarf/c_gcc_dwarf4_O0.elf", &scratch.0.join("in"));
    let elf = elf.to_str().unwrap();
    // The binary carries DWARF, which a decompile loads unless told not to.
    let plain = run(&store, &["decompile", elf, "process", "--no-debug-info"]);
    assert_eq!(plain["debug_info"]["state"], "disabled", "{plain}");
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    let plain_text = plain["pseudocode"].as_str().unwrap().to_owned();
    assert!(
        plain_text.contains("uint64_t process(uint64_t rdi"),
        "{plain_text}"
    );

    let loaded = run(&store, &["types-load", &id]);
    assert_eq!(loaded["status"], "applied", "{loaded}");
    assert_eq!(loaded["debug_file"]["match"]["result"], "same_file");
    assert!(loaded["imported"]["function_signature"].as_u64().unwrap() >= 5);

    let typed = run(&store, &["decompile", &id, "process"]);
    let text = typed["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("int process(node_t *n, int count, const char *label)"),
        "{text}"
    );
    assert!(text.contains("g_counter = total + g_counter;"), "{text}");
    assert_eq!(typed["types"]["applied"], true);
    assert_eq!(typed["types"]["signature"]["source"], "debug_info");
    // Same line count: paging keeps its meaning.
    assert_eq!(text.lines().count(), plain_text.lines().count());
    // Without types, the stored text.
    let untyped = run(&store, &["decompile", &id, "process", "--no-types"]);
    assert_eq!(untyped["pseudocode"].as_str().unwrap(), plain_text);
    assert_eq!(untyped["types"]["applied"], false);

    let listed = run(&store, &["types", &id, "--name", "node", "--full"]);
    let row = &listed["rows"][0];
    assert_eq!(row["source"], "debug_info", "{listed}");
    assert_eq!(row["definition"]["size"], 128);

    // A debug file of another build is refused, then forced.
    let other = fixture("dwarf/c_gcc_dwarf5_O0.debug", &scratch.0.join("in"));
    let refused = run(&store, &["types-load", &id, other.to_str().unwrap()]);
    assert_eq!(refused["status"], "refused", "{refused}");
    let forced = run(
        &store,
        &[
            "types-load",
            &id,
            other.to_str().unwrap(),
            "--force",
            "--dry-run",
        ],
    );
    assert_eq!(forced["debug_file"]["forced"], true, "{forced}");
    // T2: stored, a forced import leaves the matched entries in place and
    // marks its own.
    let forced = run(
        &store,
        &["types-load", &id, other.to_str().unwrap(), "--force"],
    );
    assert_eq!(forced["status"], "applied", "{forced}");
    assert!(forced["skipped_matched"].as_u64().unwrap() > 0, "{forced}");
    let listed = run(&store, &["types", &id, "--name", "node", "--full"]);
    assert_eq!(listed["rows"][0]["source"], "debug_info", "{listed}");
    let forced_file = forced["debug_file"]["sha256"].as_str().unwrap().to_owned();
    let removed = run(&store, &["types-remove", &id, "--debug-file", &forced_file]);
    assert_eq!(removed["status"], "applied", "{removed}");

    // Removing the import restores the plain text.
    let file = loaded["debug_file"]["sha256"].as_str().unwrap();
    let removed = run(&store, &["types-remove", &id, "--debug-file", file]);
    assert_eq!(removed["status"], "applied", "{removed}");
    let again = run(&store, &["decompile", &id, "process"]);
    assert_eq!(again["pseudocode"].as_str().unwrap(), plain_text);
}

#[test]
fn embedded_dwarf_is_loaded_by_the_first_decompile() {
    let scratch = fixtures::Scratch::new("types-dwarf-auto");
    let store = scratch.0.join("store");
    let elf = fixture("dwarf/locals_gcc_dwarf5_O0.elf", &scratch.0.join("in"));
    let elf = elf.to_str().unwrap();

    // No load call: the first decompile imports the binary's own DWARF.
    let first = run(
        &store,
        &["decompile", elf, "check_serial", "--detail", "full"],
    );
    let id = first["binary_id"].as_str().unwrap().to_owned();
    let block = &first["debug_info"];
    assert_eq!(block["state"], "loaded", "{block}");
    assert_eq!(block["format"], "dwarf", "{block}");
    assert_eq!(block["import"]["match"]["result"], "same_file", "{block}");
    assert_eq!(block["import"]["provenance"], "debug_info", "{block}");
    assert!(block["source"].as_str().unwrap().starts_with("observed"));
    let text = first["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("int check_serial(const char *key, struct serial *result)"),
        "{text}"
    );
    assert_eq!(first["types"]["applied"], true, "{first}");
    assert_eq!(first["types"]["signature"]["source"], "debug_info");
    // Locals at frame slots are named.
    for local in ["checksum", "length", "parts"] {
        assert!(
            text.contains(local),
            "{local} missing:
{text}"
        );
    }
    // The record of the file says where the facts came from.
    let listed = run(&store, &["types", &id, "--kind", "debug_file", "--full"]);
    let row = &listed["rows"][0]["value"];
    assert_eq!(row["format"], "dwarf", "{listed}");
    assert_eq!(row["match"]["result"], "same_file", "{listed}");

    // Loaded once: the second decompile reads what was stored.
    let second = run(&store, &["decompile", &id, "check_serial"]);
    assert_eq!(second["debug_info"]["state"], "loaded", "{second}");
    assert_eq!(second["debug_info"]["already_loaded"], true, "{second}");
    assert_eq!(second["pseudocode"], first["pseudocode"]);

    // Removed by the operator: not loaded again.
    let sha256 = block["import"]["sha256"].as_str().unwrap();
    let removed = run(&store, &["types-remove", &id, "--debug-file", sha256]);
    assert_eq!(removed["status"], "applied", "{removed}");
    let after = run(&store, &["decompile", &id, "check_serial"]);
    assert_eq!(after["debug_info"]["state"], "removed", "{after}");
    let after_text = after["pseudocode"].as_str().unwrap();
    assert!(
        !after_text.contains("struct serial *result"),
        "{after_text}"
    );

    // Opted out on a fresh store: nothing is imported or shown.
    let other = scratch.0.join("store-opt-out");
    let skipped = run(
        &other,
        &["decompile", elf, "check_serial", "--no-debug-info"],
    );
    assert_eq!(skipped["debug_info"]["state"], "disabled", "{skipped}");
    let skipped_text = skipped["pseudocode"].as_str().unwrap();
    // The type here is the one `strlen` gives, not the debug information's.
    assert!(
        skipped_text.contains("check_serial(const char *rdi, uint64_t rsi"),
        "{skipped_text}"
    );
    assert_eq!(skipped_text, after_text);
    let listed = run(&other, &["types", &id, "--kind", "debug_file"]);
    assert_eq!(listed["rows"].as_array().map(Vec::len), Some(0), "{listed}");
}

#[test]
fn a_binary_without_debug_info_gets_no_debug_block() {
    let scratch = fixtures::Scratch::new("types-dwarf-none");
    let store = scratch.0.join("store");
    let elf = fixture("dwarf/locals_gcc_O0_nodebug.elf", &scratch.0.join("in"));
    let answer = run(
        &store,
        &["decompile", elf.to_str().unwrap(), "check_serial"],
    );
    assert!(answer.get("debug_info").is_none(), "{answer}");
    let id = answer["binary_id"].as_str().unwrap();
    let listed = run(&store, &["types", id, "--kind", "debug_file"]);
    assert_eq!(listed["rows"].as_array().map(Vec::len), Some(0), "{listed}");
}

#[test]
fn declared_types_are_laid_out_and_applied() {
    let scratch = fixtures::Scratch::new("types-declared");
    let store = scratch.0.join("store");
    let elf = fixture("dwarf/c_gcc_dwarf4_O0.elf", &scratch.0.join("in"));
    let elf = elf.to_str().unwrap();
    let first = run(&store, &["decompile", elf, "process"]);
    let id = first["binary_id"].as_str().unwrap().to_owned();

    let defined = run(
        &store,
        &[
            "types-define",
            &id,
            "--c",
            "struct item { struct item *next; long id; int tag[4]; unsigned f : 3; };",
        ],
    );
    assert_eq!(defined["status"], "applied", "{defined}");
    let fields = &defined["types"][0]["fields"];
    assert_eq!(fields[1]["offset"], 8);
    assert_eq!(fields[2]["offset"], 16);
    assert_eq!(defined["types"][0]["size"], 40);

    let bad = run(
        &store,
        &["types-define", &id, "--c", "struct x { conn_t a; };"],
    );
    assert_eq!(bad["status"], "rejected", "{bad}");
    assert!(bad["errors"][0]["line"].as_u64().is_some());

    let applied = run(
        &store,
        &[
            "types-apply",
            &id,
            "--address",
            "0x1175",
            "--signature",
            "int process(struct item *items, int count, const char *label)",
        ],
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    let typed = run(&store, &["decompile", &id, "process"]);
    let text = typed["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("int process(struct item *items, int count, const char *label)"),
        "{text}"
    );
    let builtin = run(
        &store,
        &[
            "types",
            &id,
            "--builtin",
            "--name",
            "timespec",
            "--kind",
            "struct",
        ],
    );
    assert_eq!(builtin["source"], "builtin", "{builtin}");
}

#[test]
fn a_pdb_is_matched_by_guid_and_age() {
    let scratch = fixtures::Scratch::new("types-pdb");
    let store = scratch.0.join("store");
    let exe = fixture("pdb/t64.exe", &scratch.0.join("in"));
    let pdb = fixture("pdb/t64.pdb", &scratch.0.join("debug-files"));
    let other = fixture("pdb/c64.pdb", &scratch.0.join("in"));
    let exe = exe.to_str().unwrap();
    let refused = run(&store, &["types-load", exe, other.to_str().unwrap()]);
    assert_eq!(refused["status"], "refused", "{refused}");
    let loaded = run(&store, &["types-load", exe, pdb.to_str().unwrap()]);
    assert_eq!(loaded["status"], "applied", "{loaded}");
    assert_eq!(loaded["debug_file"]["match"]["result"], "match");
    let id = loaded["binary_id"].as_str().unwrap().to_owned();
    // E2: the stored record names the file, not its host path; no store
    // file holds the directory it was read from.
    let directory = scratch.0.join("debug-files");
    let directory = directory.to_str().unwrap();
    for entry in walk(&store) {
        let bytes = std::fs::read(&entry).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(
            !text.contains(directory) && !text.contains(&directory.replace('\\', "\\\\")),
            "{} holds the debug file's directory",
            entry.display()
        );
    }
    // A name from the PDB resolves to its address.
    let helper = run(&store, &["decompile", &id, "helper"]);
    let text = helper["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("int __cdecl helper(int x, struct Node *n)"),
        "{text}"
    );
    assert_eq!(helper["annotation_match"]["source"], "debug_info");
    let main = run(&store, &["decompile", &id, "main"]);
    let text = main["pseudocode"].as_str().unwrap();
    assert!(text.contains("g_root.callback = "), "{text}");
    // L2: find-function says where a name the index does not hold is, and
    // it searches the data names debug info stored, not only functions.
    let found = run(&store, &["find-function", &id, "helper"]);
    assert_eq!(found["status"], "partial", "{found}");
    assert_eq!(found["total"], 0, "{found}");
    assert_eq!(found["annotated_matches"]["total"], 1, "{found}");
    let helper_row = &found["annotated_matches"]["rows"][0];
    assert_eq!(helper_row["name"], "helper", "{found}");
    assert_eq!(helper_row["address"], "0x1400011c0", "{found}");
    assert_eq!(helper_row["source"], "debug_info", "{found}");
    let note = found["note"].as_str().unwrap_or_default();
    assert!(note.contains("annotated_matches"), "{found}");
    assert!(note.contains("not evidence"), "{found}");
    let global = run(&store, &["find-function", &id, "g_counter"]);
    assert_eq!(global["total"], 0, "{global}");
    assert_eq!(global["annotated_matches"]["total"], 1, "{global}");
    let global_row = &global["annotated_matches"]["rows"][0];
    assert_eq!(global_row["name_kind"], "type.global", "{global}");
    assert_eq!(global_row["name"], "g_counter", "{global}");
    assert_eq!(global_row["address"], "0x140003000", "{global}");
    assert_eq!(global_row["source"], "debug_info", "{global}");
}

/// The PDB beside the input is found with a relative --store (the default
/// `.zword` under the working directory is relative).
#[test]
fn a_pdb_beside_the_input_is_found_with_a_relative_store() {
    let scratch = fixtures::Scratch::new("types-pdb-relative-store");
    fixture("pdb/t64.exe", &scratch.0.join("in"));
    fixture("pdb/t64.pdb", &scratch.0.join("in"));
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .current_dir(&scratch.0)
        .args([
            "decompile",
            "in/t64.exe",
            "helper",
            "--store",
            "relative-store",
        ])
        .output()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let helper: Value = serde_json::from_str(stdout.trim()).unwrap();
    assert_eq!(helper["pdb"]["state"], "loaded", "{}", helper["pdb"]);
    assert!(scratch.0.join("relative-store").is_dir());
}
