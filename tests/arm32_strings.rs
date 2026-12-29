//! The functions that use a string in ARM32 code, through the CLI.
//!
//! The images in `tests/fixtures/arm32_strings` are GCC output (see its
//! README). Which function uses which string is in their source.

use std::{collections::BTreeSet, fs, path::PathBuf, process::Command};

use object::{Object, ObjectSymbol};
use serde_json::Value;

const IMAGES: [&str; 5] = [
    "thumb-shared.elf",
    "thumb-fixed.elf",
    "a32-shared.elf",
    "a32-fixed.elf",
    "a32-fixed-pool.elf",
];

/// The strings, each with the function whose code has its address.
const USES: [(&str, &str); 16] = [
    ("set path:%s\n", "set_path"),
    ("%s/%s", "set_path"),
    ("config.dat", "set_path"),
    ("comparison: %s", "compare"),
    ("the first is larger", "compare"),
    ("not larger", "compare"),
    ("nothing to report", "report"),
    ("one: %s", "report"),
    ("two of %s", "report"),
    ("three", "report"),
    ("four times %s", "report"),
    ("end of the report", "report"),
    ("name: %s", "name"),
    ("the root folder", "start"),
    ("another", "start"),
    ("a text", "start"),
];

fn zword(args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .output()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
        panic!(
            "{error}: {stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[test]
fn strings_of_arm32_code_have_the_functions_that_use_them() {
    let root = std::env::temp_dir().join(format!("zword-arm32-strings-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let store = root.join("store");
    let store = store.to_str().unwrap();
    for name in IMAGES {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/arm32_strings")
            .join(name);
        let bytes = fs::read(&path).unwrap();
        let image = object::File::parse(&*bytes).unwrap();
        // The address in the symbol table, without the bit for Thumb code.
        let entry = |function: &str| {
            let symbol = image.symbols().find(|symbol| symbol.name() == Ok(function));
            format!("{:#x}", symbol.unwrap().address() & !1)
        };
        let path = path.to_str().unwrap();
        let find = |text: &str| {
            let found = zword(&[
                "find-string",
                path,
                text,
                "--exact",
                "--detail",
                "full",
                "--store",
                store,
            ]);
            assert_eq!(found["strings"][0]["text"], text, "{name}: {found}");
            found
        };
        for (text, user) in USES {
            let found = find(text);
            let row = &found["strings"][0];
            assert_eq!(row["references_state"], "found", "{name}: {row}");
            assert_eq!(row["functions"][0]["name"], user, "{name}: {row}");
            let users: BTreeSet<_> = row["functions"]
                .as_array()
                .unwrap()
                .iter()
                .map(|function| function["address"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(users, BTreeSet::from([entry(user)]), "{name}: {text}");
            // The same from the address.
            let address = row["address"].as_str().unwrap();
            let found = zword(&["xrefs", path, address, "--store", store]);
            assert_eq!(found["total"], row["references_total"], "{found}");
            let function = &found["references"][0]["function"];
            assert_eq!(function["address"], entry(user), "{found}");
            assert_eq!(function["name"], user, "{found}");
        }
        // No list of functions has a mapping symbol for a name.
        let callers = zword(&["callers", path, "compare", "--store", store]).to_string();
        assert!(callers.contains("\"start\""), "{name}: {callers}");
        assert!(!callers.contains("\"$"), "{name}: {callers}");
        let text = zword(&["decompile", path, "compare", "--store", store]);
        let text = text["pseudocode"].as_str().unwrap();
        assert!(text.contains(" compare("), "{name}: {text}");
        // Only a table has the address of this one, and the index does not
        // claim to know every use.
        let found = find("name in a table");
        let row = &found["strings"][0];
        assert_eq!(row["references_total"], 0, "{name}: {row}");
        assert_eq!(row["references_state"], "partial", "{name}: {row}");
    }
    fs::remove_dir_all(&root).unwrap();
}

/// A variable of AArch64 code keeps its name where a mapping symbol marks the
/// same address.
#[test]
fn a_variable_is_not_shown_as_a_mapping_symbol() {
    let root = std::env::temp_dir().join(format!("zword-a64-mapping-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let store = root.join("store");
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/every_kind/a64.elf");
    let found = zword(&[
        "function-at",
        path.to_str().unwrap(),
        "0x220408",
        "--store",
        store.to_str().unwrap(),
    ]);
    assert_eq!(found["data_symbol"]["name"], "sink", "{found}");
    fs::remove_dir_all(&root).unwrap();
}

/// The same through a sweep and its reference index, which has the addresses
/// that the code of the stored graphs builds.
#[test]
fn a_reference_index_of_a_sweep_has_the_strings_of_arm32_code() {
    let root = std::env::temp_dir().join(format!("zword-arm32-sweep-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let store = root.join("store");
    let store = store.to_str().unwrap();
    for name in IMAGES {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/arm32_strings")
            .join(name);
        let sweep = zword(&["sweep-prepare", path.to_str().unwrap(), "--store", store]);
        let id = sweep["binary_id"].as_str().unwrap();
        let sweep = sweep["sweep_id"].as_str().unwrap();
        zword(&["sweep-run", id, sweep, "--all", "--store", store]);
        zword(&["strings-build", id, "--store", store]);
        let users = |text: &str| {
            let found = zword(&["strings-xrefs", id, "--query", text, "--store", store]);
            assert_eq!(found["total"], 1, "{name}: {text}: {found}");
            found
        };
        assert_eq!(users("config.dat")["status"], "index_not_built");
        zword(&["xref-build", id, sweep, "--include-data", "--store", store]);
        for (text, user) in USES {
            let found = users(text);
            assert_eq!(found["status"], "partial", "{name}: {found}");
            let row = &found["strings"][0];
            // The sweep may end at the `switch` of `report`. The index then
            // does not say that no code uses the strings behind it.
            if user == "report" && row["reference_total"] == 0 {
                assert_eq!(row["references_state"], "partial", "{name}: {row}");
                continue;
            }
            assert_eq!(row["references_state"], "found", "{name}: {row}");
            assert_eq!(row["reference_total"], 1, "{name}: {row}");
            assert_eq!(row["references"][0]["function_name"], user, "{name}: {row}");
            assert_eq!(
                row["references"][0]["kind"], "data_address",
                "{name}: {row}"
            );
        }
        let found = users("name in a table");
        assert_eq!(found["strings"][0]["references_state"], "partial");
        let note = found["references_note"].as_str().unwrap();
        assert!(note.contains("32-bit ARM code"), "{note}");
    }
    fs::remove_dir_all(&root).unwrap();
}
