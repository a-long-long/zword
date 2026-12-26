//! A function with two statements of its prototype: its own Itanium symbol
//! (`classes.signature`, basis `mangled_symbol`) and a prototype imported
//! from another tool's export (`types.signature`, source `imported`).
//!
//! Through the `zword` CLI on `tests/fixtures/classes/hier-gcc-O2`: one
//! precedence decides the declaration line, both sources are reported with
//! their basis, and a disagreement is stated (`saved_signature.conflict`).
//! The XML is hand-written in the shape Ghidra's XML exporter writes.

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::{Value, json};

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const USE_ANIMAL: &str = "_Z10use_animalPK6Animal";
const MAKE_DOG: &str = "_Z16make_and_use_dogi";
const DROP: &str = "_Z4dropP5Shape";
/// `extern "C" int zw_entry()`: a symbol that is not mangled.
const PLAIN: &str = "zw_entry";
const LEFT: &str = "left_to_saved_types_and_annotations";

fn zword(store: &Path, args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(store)
        .answer()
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

fn fixture() -> String {
    let path: PathBuf =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/classes/hier-gcc-O2");
    path.to_str().unwrap().to_owned()
}

/// A Ghidra export stating `prototypes` as `(entry, name, prototype)`.
/// `Animal` and `Shape` are structures of the file, as Ghidra writes the
/// classes it knows.
fn ghidra_xml(binary_id: &str, prototypes: &[(&str, &str, &str)]) -> String {
    let functions: String = prototypes
        .iter()
        .map(|(entry, name, prototype)| {
            format!(
                r#"    <FUNCTION ENTRY_POINT="{}" NAME="{name}" LIBRARY_FUNCTION="n">
      <TYPEINFO_CMT>{prototype}</TYPEINFO_CMT>
    </FUNCTION>
"#,
                entry.trim_start_matches("0x")
            )
        })
        .collect();
    format!(
        r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="hier-gcc-O2">
  <DATATYPES>
    <STRUCTURE NAME="Animal" NAMESPACE="/hier.cpp" SIZE="0x8">
      <MEMBER OFFSET="0x0" DATATYPE="Animal *" DATATYPE_NAMESPACE="/hier.cpp" NAME="vptr" SIZE="0x8" />
    </STRUCTURE>
    <STRUCTURE NAME="Shape" NAMESPACE="/hier.cpp" SIZE="0x8">
      <MEMBER OFFSET="0x0" DATATYPE="Shape *" DATATYPE_NAMESPACE="/hier.cpp" NAME="vptr" SIZE="0x8" />
    </STRUCTURE>
  </DATATYPES>
  <PROPERTIES><PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{binary_id}"/></PROPERTIES>
  <FUNCTIONS>
{functions}  </FUNCTIONS>
</PROGRAM>"#
    )
}

/// The declaration line of a `decompile` answer.
fn header(answer: &Value) -> String {
    let text = answer["pseudocode"].as_str().unwrap();
    text.lines()
        .find(|line| line.ends_with(") {") && !line.starts_with(' '))
        .unwrap_or_else(|| panic!("no declaration: {text}"))
        .to_owned()
}

/// The binary's ID and the entry of each of `names`, read in a store of
/// their own so the store under test has not decompiled them.
fn entries(scratch: &Path, names: &[&str]) -> (String, Vec<String>) {
    let store = scratch.join("store-entries");
    let path = fixture();
    let mut id = String::new();
    let entries = names
        .iter()
        .map(|name| {
            let answer = zword(&store, &["decompile", &path, name]);
            id = answer["binary_id"].as_str().unwrap().to_owned();
            answer["address"].as_str().unwrap().to_owned()
        })
        .collect();
    (id, entries)
}

/// Import `prototypes` (`(symbol, name, prototype)`) into `store`. With
/// `decompile_first`, each function is decompiled before the import;
/// otherwise the binary is only known to the store through `PLAIN`.
fn import(
    scratch: &Path,
    store: &Path,
    prototypes: &[(&str, &str, &str)],
    decompile_first: bool,
) -> String {
    let symbols: Vec<&str> = prototypes.iter().map(|row| row.0).collect();
    let (id, addresses) = entries(scratch, &symbols);
    let path = fixture();
    if decompile_first {
        for symbol in &symbols {
            zword(store, &["decompile", &path, symbol]);
        }
    } else if !symbols.contains(&PLAIN) {
        zword(store, &["decompile", &path, PLAIN]);
    } else {
        zword(store, &["inspect", &path]);
    }
    let rows: Vec<(&str, &str, &str)> = prototypes
        .iter()
        .zip(&addresses)
        .map(|(row, address)| (address.as_str(), row.1, row.2))
        .collect();
    let xml = scratch.join("export.xml");
    std::fs::write(&xml, ghidra_xml(&id, &rows)).unwrap();
    let imported = zword(store, &["interop-import", &id, xml.to_str().unwrap()]);
    assert_eq!(imported["status"], "applied", "{imported:#}");
    assert_eq!(
        imported["written"]["type.function_signature"],
        prototypes.len(),
        "every prototype is promoted: {imported:#}"
    );
    id
}

/// What every answer for a function with both sources says of them.
fn assert_both_sources(answer: &Value) {
    let saved = &answer["types"]["signature"];
    assert_eq!(saved["source"], "imported", "{answer:#}");
    assert_eq!(saved["from"], "ghidra_xml", "{answer:#}");
    assert!(
        answer["types"]["imported_note"]
            .as_str()
            .unwrap()
            .contains("neither observed nor inferred"),
        "{answer:#}"
    );
    let symbol = &answer["classes"]["signature"];
    assert_eq!(symbol["basis"], "mangled_symbol", "{answer:#}");
    assert_eq!(symbol["inferred_placement"], true, "{answer:#}");
    assert_eq!(
        symbol["saved_signature"]["source"], "imported",
        "{answer:#}"
    );
    assert_eq!(
        symbol["saved_signature"]["compared_by"], "spelling",
        "{answer:#}"
    );
    assert!(
        symbol["precedence_note"]
            .as_str()
            .unwrap()
            .contains("not checked against the symbol"),
        "{answer:#}"
    );
}

#[test]
fn agreeing_prototypes_show_the_import_and_report_the_symbol_without_a_conflict() {
    let scratch = fixtures::Scratch::new("typed-imported-agree");
    let store = scratch.0.join("store");
    let id = import(
        &scratch.0,
        &store,
        &[
            // The symbol says `int`: the same spelling.
            (MAKE_DOG, "make_and_use_dog", "int make_and_use_dog(int k)"),
            // Ghidra prints no `const`: the symbol says `Animal const*`.
            (USE_ANIMAL, "use_animal", "int use_animal(Animal * a)"),
        ],
        true,
    );

    let dog = zword(&store, &["decompile", &id, MAKE_DOG]);
    // The saved signature has the line; the symbol is reported beside it.
    assert_eq!(header(&dog), "int make_and_use_dog(int k) {", "{dog:#}");
    assert_eq!(dog["types"]["signature"]["header_rewritten"], true);
    assert_both_sources(&dog);
    let symbol = &dog["classes"]["signature"];
    assert_eq!(symbol["declaration"], LEFT, "{dog:#}");
    assert_eq!(symbol["symbol"], "make_and_use_dog(int)");
    assert_eq!(
        symbol["saved_signature"],
        json!({
            "source": "imported",
            "comparison": "same",
            "conflict": false,
            "compared_by": "spelling",
            "parameters": [
                {"parameter": 1, "symbol": "int", "saved": "int", "comparison": "same"},
            ],
        }),
        "{dog:#}"
    );
    // The symbol's types are placed on the stored locations, not on the
    // names the import gave them.
    assert_eq!(
        symbol["parameters"],
        json!([{"parameter": 1, "location": "rdi", "type": "int"}])
    );

    let animal = zword(&store, &["decompile", &id, USE_ANIMAL]);
    assert_eq!(header(&animal), "int use_animal(Animal *a) {", "{animal:#}");
    assert_both_sources(&animal);
    let compared = &animal["classes"]["signature"]["saved_signature"];
    assert_eq!(compared["comparison"], "qualifiers_differ", "{animal:#}");
    assert_eq!(compared["conflict"], false, "{animal:#}");
    assert_eq!(
        compared["parameters"],
        json!([{
            "parameter": 1,
            "symbol": "Animal const*",
            "saved": "Animal *",
            "comparison": "qualifiers_differ",
        }]),
        "{animal:#}"
    );
}

#[test]
fn conflicting_prototypes_are_marked_and_neither_source_is_dropped() {
    let scratch = fixtures::Scratch::new("typed-imported-conflict");
    let store = scratch.0.join("store");
    let id = import(
        &scratch.0,
        &store,
        &[
            // The symbol says `use_animal(Animal const*)`.
            (USE_ANIMAL, "use_animal", "int use_animal(char * a)"),
            // The symbol says one parameter; the import names two.
            (
                MAKE_DOG,
                "make_and_use_dog",
                "int make_and_use_dog(int k, int extra)",
            ),
            // Two again, with Ghidra's generated names: nothing of the
            // import reaches the declaration line.
            (DROP, "drop", "void drop(Shape * param_1, int param_2)"),
        ],
        true,
    );

    let animal = zword(&store, &["decompile", &id, USE_ANIMAL]);
    // One precedence: the saved signature has the line.
    assert_eq!(header(&animal), "int use_animal(char *a) {", "{animal:#}");
    assert_eq!(animal["types"]["signature"]["header_rewritten"], true);
    assert_eq!(
        animal["types"]["signature"]["decl"],
        "int use_animal(char *a)"
    );
    assert_both_sources(&animal);
    let symbol = &animal["classes"]["signature"];
    assert_eq!(symbol["declaration"], LEFT, "{animal:#}");
    assert_eq!(symbol["symbol"], "use_animal(Animal const*)");
    assert_eq!(
        symbol["saved_signature"],
        json!({
            "source": "imported",
            "comparison": "different",
            "conflict": true,
            "compared_by": "spelling",
            "parameters": [{
                "parameter": 1,
                "symbol": "Animal const*",
                "saved": "char *",
                "comparison": "different",
            }],
        }),
        "{animal:#}"
    );
    // The text is not counted as a substitution of the class layer.
    let without = zword(&store, &["decompile", &id, USE_ANIMAL, "--no-classes"]);
    assert_eq!(header(&without), header(&animal));
    assert!(without.get("classes").is_none(), "{without:#}");
    assert_eq!(without["types"]["signature"]["source"], "imported");

    // Without the saved types the symbol's types have the line, and the
    // answer still says a saved signature disagrees.
    let bare = zword(
        &store,
        &[
            "decompile",
            &id,
            USE_ANIMAL,
            "--no-types",
            "--no-annotations",
        ],
    );
    assert_eq!(
        header(&bare),
        "uint32_t use_animal(Animal const* rdi) {",
        "{bare:#}"
    );
    let symbol = &bare["classes"]["signature"];
    assert_eq!(symbol["declaration"], "symbol_types", "{bare:#}");
    assert_eq!(symbol["saved_signature"]["source"], "imported", "{bare:#}");
    assert_eq!(symbol["saved_signature"]["conflict"], true, "{bare:#}");

    // A parameter count the pseudocode does not have: the import's
    // prototype is not written, its parameter name is.
    let dog = zword(&store, &["decompile", &id, MAKE_DOG]);
    assert_eq!(dog["types"]["signature"]["header_rewritten"], false);
    assert_eq!(
        header(&dog),
        "uint64_t make_and_use_dog(uint64_t k) {",
        "{dog:#}"
    );
    assert_both_sources(&dog);
    let symbol = &dog["classes"]["signature"];
    assert_eq!(symbol["declaration"], LEFT, "{dog:#}");
    assert_eq!(
        symbol["saved_signature"],
        json!({
            "source": "imported",
            "comparison": "parameter_count_differs",
            "conflict": true,
            "compared_by": "spelling",
            "symbol_parameters": 1,
            "saved_parameters": 2,
        }),
        "{dog:#}"
    );

    // Nothing of the import rewrote the line: the symbol's types have it,
    // and the conflict is stated all the same.
    let drop = zword(&store, &["decompile", &id, DROP]);
    assert_eq!(drop["types"]["signature"]["header_rewritten"], false);
    assert_eq!(header(&drop), "void drop(Shape* rdi) {", "{drop:#}");
    assert_both_sources(&drop);
    let symbol = &drop["classes"]["signature"];
    assert_eq!(symbol["declaration"], "symbol_types", "{drop:#}");
    assert_eq!(
        symbol["saved_signature"]["comparison"], "parameter_count_differs",
        "{drop:#}"
    );
    assert_eq!(symbol["saved_signature"]["conflict"], true, "{drop:#}");
}

#[test]
fn an_import_for_a_symbol_that_is_not_mangled_reports_the_import_alone() {
    let scratch = fixtures::Scratch::new("typed-imported-plain");
    let store = scratch.0.join("store");
    let path = fixture();
    let before = zword(&store, &["decompile", &path, PLAIN]);
    assert_eq!(header(&before), "uint64_t zw_entry() {", "{before:#}");
    assert!(before.get("classes").is_none(), "{before:#}");
    let id = import(
        &scratch.0,
        &store,
        &[(PLAIN, "zw_entry", "int zw_entry(void)")],
        true,
    );
    let after = zword(&store, &["decompile", &id, PLAIN]);
    assert_eq!(header(&after), "int zw_entry(void) {", "{after:#}");
    assert_eq!(after["types"]["signature"]["source"], "imported");
    assert_eq!(after["types"]["signature"]["header_rewritten"], true);
    // No symbol states a prototype: nothing is compared and nothing claims
    // a mangled-symbol basis.
    assert!(after["classes"]["signature"].is_null(), "{after:#}");
}

#[test]
fn the_answer_is_the_same_whether_the_import_came_before_or_after_the_first_decompile() {
    let scratch = fixtures::Scratch::new("typed-imported-order");
    let prototypes = [
        (USE_ANIMAL, "use_animal", "int use_animal(char * a)"),
        (MAKE_DOG, "make_and_use_dog", "int make_and_use_dog(int k)"),
    ];
    let first = scratch.0.join("store-decompiled-first");
    let second = scratch.0.join("store-imported-first");
    let id = import(&scratch.0, &first, &prototypes, true);
    assert_eq!(import(&scratch.0, &second, &prototypes, false), id);
    for symbol in [USE_ANIMAL, MAKE_DOG] {
        let after = zword(&first, &["decompile", &id, symbol]);
        let before = zword(&second, &["decompile", &id, symbol]);
        assert_both_sources(&after);
        for key in ["pseudocode", "classes", "types", "annotations", "function"] {
            assert_eq!(after[key], before[key], "{symbol} {key}");
        }
        // And the same again from each store.
        for (store, answer) in [(&first, &after), (&second, &before)] {
            assert_eq!(&zword(store, &["decompile", &id, symbol]), answer);
        }
    }
}
