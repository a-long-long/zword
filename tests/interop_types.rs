//! Prototypes of a Ghidra export reach `decompile` through the `zword` CLI,
//! labelled as imported; saved types a user or a debug file stated are never
//! replaced; prototypes with unknown types stay text; and a binary without
//! imports gets none of the import fields.
//!
//! The XML here is hand-written in the shape Ghidra's XML exporter writes
//! (the real exports are checked in `docs/coming-from-ghidra.md`).

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

fn run(store: &Path, args: &[&str]) -> Value {
    let mut command = Command::new(env!("CARGO_BIN_EXE_zword"));
    command.args(args);
    // The fixture carries DWARF, which a decompile loads by default. These
    // tests are about prototypes from an export; where they want the DWARF
    // they load it with types-load.
    if args.first() == Some(&"decompile") {
        command.arg("--no-debug-info");
    }
    let output = command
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

fn fixture(into: &Path) -> PathBuf {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/types/dwarf/c_gcc_dwarf4_O0.elf");
    std::fs::create_dir_all(into).unwrap();
    let target = into.join(source.file_name().unwrap());
    std::fs::copy(&source, &target).unwrap();
    target
}

/// A Ghidra export of the fixture: `process` (0x1175) renamed and typed by
/// its user with Ghidra's spellings, `other` typed with a type the file
/// does not define, and a function start zword's index does not have.
fn ghidra_xml(binary_id: &str, other: &str, prototype: &str) -> String {
    let other = other.trim_start_matches("0x");
    format!(
        r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="c_gcc_dwarf4_O0.elf">
  <DATATYPES>
    <STRUCTURE NAME="node" NAMESPACE="/a.c" SIZE="0x18">
      <MEMBER OFFSET="0x0" DATATYPE="node *" DATATYPE_NAMESPACE="/a.c" NAME="next" SIZE="0x8" />
    </STRUCTURE>
    <TYPE_DEF NAME="node_t" NAMESPACE="/a.c" DATATYPE="node" DATATYPE_NAMESPACE="/a.c" />
    <TYPE_DEF NAME="twice" NAMESPACE="/a.c" DATATYPE="int" DATATYPE_NAMESPACE="/" />
    <TYPE_DEF NAME="twice" NAMESPACE="/b.c" DATATYPE="char" DATATYPE_NAMESPACE="/" />
  </DATATYPES>
  <COMMENTS><COMMENT ADDRESS="1175" TYPE="plate">walks the list</COMMENT></COMMENTS>
  <PROPERTIES><PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{binary_id}"/></PROPERTIES>
  <SYMBOL_TABLE><SYMBOL ADDRESS="1175" NAME="process_nodes" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
  <FUNCTIONS>
    <FUNCTION ENTRY_POINT="1175" NAME="process_nodes" LIBRARY_FUNCTION="n">
      <TYPEINFO_CMT>{prototype}</TYPEINFO_CMT>
    </FUNCTION>
    <FUNCTION ENTRY_POINT="{other}" NAME="FUN_{other}" LIBRARY_FUNCTION="n">
      <TYPEINFO_CMT>int FUN_{other}(HWND__ * window, twice value)</TYPEINFO_CMT>
    </FUNCTION>
    <FUNCTION ENTRY_POINT="1176" NAME="inner" LIBRARY_FUNCTION="n">
      <TYPEINFO_CMT>int inner(int a)</TYPEINFO_CMT>
    </FUNCTION>
  </FUNCTIONS>
</PROGRAM>"#
    )
}

const PROTOTYPE: &str = "int process_nodes(node_t * n, uint count, char * label)";

fn write(path: &Path, text: &str) -> String {
    std::fs::write(path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

fn entry(store: &Path, id: &str, kind: &str, address: &str) -> Value {
    let listed = run(
        store,
        &[
            "annotations",
            id,
            "--kind",
            kind,
            "--address",
            address,
            "--full",
        ],
    );
    listed["entries"][0].clone()
}

#[test]
fn an_imported_prototype_is_applied_and_labelled() {
    let scratch = fixtures::Scratch::new("interop-types-apply");
    let store = scratch.0.join("store");
    let elf = fixture(&scratch.0.join("in"));
    let elf = elf.to_str().unwrap();
    let plain = run(&store, &["decompile", elf, "process"]);
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    let plain_text = plain["pseudocode"].as_str().unwrap().to_owned();
    assert_eq!(plain["address"], "0x1175");
    let other = run(&store, &["decompile", &id, "main"])["address"]
        .as_str()
        .unwrap()
        .to_owned();
    let xml = write(
        &scratch.0.join("export.xml"),
        &ghidra_xml(&id, &other, PROTOTYPE),
    );

    let dry = run(&store, &["interop-import", &id, &xml, "--dry-run"]);
    assert_eq!(dry["status"], "dry_run", "{dry:#}");
    assert_eq!(dry["would_write"]["type.function_signature"], 1, "{dry:#}");
    let imported = run(&store, &["interop-import", &id, &xml]);
    assert_eq!(imported["status"], "applied", "{imported:#}");
    assert_eq!(imported["verification"]["recorded_sha256"], "match");
    let types = &imported["types"];
    assert_eq!(types["mode"], "apply", "{imported:#}");
    assert_eq!(types["source"], "imported");
    assert_eq!(types["origin"]["format"], "ghidra_xml");
    assert_eq!(types["prototypes"]["stated"], 3, "{imported:#}");
    assert_eq!(types["prototypes"]["promoted"], 1);
    assert_eq!(types["prototypes"]["kept_as_text"], 2);
    // A signature is saved only where zword has a function to show it on.
    assert_eq!(imported["skipped"]["type_no_function"], 1, "{imported:#}");
    assert_eq!(
        imported["skipped_examples"]["type_no_function"][0]["address"],
        "0x1176"
    );
    // node (the struct, printed bare), node_t and uint.
    assert_eq!(types["typedefs_from_file"], 3, "{imported:#}");
    assert_eq!(imported["written"]["type.function_signature"], 1);
    assert_eq!(imported["written"]["type.typedef"], 3);
    assert_eq!(imported["written"]["interop.prototype"], 3);
    // The unknown type is reported with the text, and not guessed.
    assert_eq!(imported["skipped"]["type_unknown"], 1, "{imported:#}");
    let example = &imported["skipped_examples"]["type_unknown"][0];
    assert_eq!(example["address"], other.as_str(), "{imported:#}");
    assert!(
        example["why"].as_str().unwrap().contains("HWND__"),
        "{example}"
    );
    assert!(
        example["prototype"]
            .as_str()
            .unwrap()
            .contains("HWND__ * window"),
        "{example}"
    );
    let kept = entry(&store, &id, "interop.prototype", &other);
    assert!(
        kept["value"]["c"].as_str().unwrap().contains("HWND__"),
        "the text stays stored: {kept}"
    );
    assert_eq!(
        entry(&store, &id, "type.function_signature", &other),
        Value::Null,
        "nothing is saved as a type for it"
    );

    let saved = entry(&store, &id, "type.function_signature", "0x1175");
    assert_eq!(saved["value"]["source"], "imported", "{saved}");
    assert_eq!(saved["value"]["from"], "ghidra_xml");
    assert_eq!(saved["value"]["origin"]["format"], "ghidra_xml");
    assert_eq!(
        saved["value"]["origin"]["file_sha256"],
        imported["origin"]["sha256"]
    );
    assert_eq!(saved["value"]["stated"], PROTOTYPE);
    assert_eq!(saved["author"], imported["author"]);

    let typed = run(&store, &["decompile", &id, "process"]);
    let text = typed["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("int process_nodes(node_t *n, uint count, char *label)"),
        "{text}"
    );
    assert_eq!(text.lines().count(), plain_text.lines().count());
    let shown = &typed["types"];
    assert_eq!(shown["applied"], true, "{typed:#}");
    assert_eq!(shown["signature"]["source"], "imported", "{typed:#}");
    assert_eq!(shown["signature"]["from"], "ghidra_xml");
    assert_eq!(shown["signature"]["header_rewritten"], true);
    assert_eq!(shown["signature"]["origin"]["format"], "ghidra_xml");
    assert!(
        shown["imported_note"]
            .as_str()
            .unwrap()
            .contains("neither observed nor inferred"),
        "{typed:#}"
    );
    assert!(
        shown["types_used"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["name"] == "typedef node_t" && row["source"] == "imported"),
        "{typed:#}"
    );
    // The Ghidra-supplied name and comment say where they came from.
    let function = &typed["annotations"]["function"];
    assert_eq!(function["name"], "process_nodes", "{typed:#}");
    assert_eq!(function["name_source"], "imported", "{typed:#}");
    assert_eq!(function["name_origin"]["format"], "ghidra_xml");
    assert_eq!(function["name_origin"]["file_name"], "export.xml");
    assert_eq!(function["comment"], "walks the list");
    assert_eq!(function["comment_source"], "imported");
    assert_eq!(typed["annotations"]["imports"]["count"], 1, "{typed:#}");
    assert_eq!(
        typed["annotations"]["imports"]["files"][0]["format"],
        "ghidra_xml"
    );
    // Without types and annotations, the stored text.
    let bare = run(
        &store,
        &[
            "decompile",
            &id,
            "process",
            "--no-types",
            "--no-annotations",
        ],
    );
    assert_eq!(bare["pseudocode"].as_str().unwrap(), plain_text);

    // The same file again changes nothing.
    let again = run(&store, &["interop-import", &id, &xml]);
    assert_eq!(again["status"], "unchanged", "{again:#}");

    // A name typed here afterwards is a hand annotation again.
    let renamed = run(
        &store,
        &[
            "annotate",
            &id,
            "--kind",
            "function_name",
            "--address",
            "0x1175",
            "--value",
            "walk_list",
        ],
    );
    assert_eq!(renamed["status"], "applied", "{renamed}");
    let after = run(&store, &["decompile", &id, "process"]);
    let function = &after["annotations"]["function"];
    assert_eq!(function["name"], "walk_list");
    assert_eq!(function["name_source"], Value::Null, "{after:#}");
    assert_eq!(function["comment_source"], "imported");

    // types text keeps prototypes as text only.
    let (fresh, _) = (scratch.0.join("store-text"), ());
    run(&fresh, &["decompile", elf, "process"]);
    let text_only = run(&fresh, &["interop-import", &id, &xml, "--types", "text"]);
    assert_eq!(text_only["status"], "applied", "{text_only:#}");
    assert_eq!(text_only["types"]["mode"], "text");
    assert_eq!(text_only["written"]["type.function_signature"], Value::Null);
    assert_eq!(text_only["written"]["interop.prototype"], 3);
}

#[test]
fn an_import_never_replaces_a_declared_or_debug_info_signature() {
    let scratch = fixtures::Scratch::new("interop-types-kept");
    let elf = fixture(&scratch.0.join("in"));
    let elf = elf.to_str().unwrap();

    // Declared by a user.
    let store = scratch.0.join("declared");
    let id = run(&store, &["decompile", elf, "process"])["binary_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let other = run(&store, &["decompile", &id, "main"])["address"]
        .as_str()
        .unwrap()
        .to_owned();
    let xml = write(
        &scratch.0.join("export.xml"),
        &ghidra_xml(&id, &other, PROTOTYPE),
    );
    let applied = run(
        &store,
        &[
            "types-apply",
            &id,
            "--address",
            "0x1175",
            "--signature",
            "long process(void *items, long count, const char *label)",
        ],
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    let imported = run(
        &store,
        &["interop-import", &id, &xml, "--on-conflict", "overwrite"],
    );
    assert_eq!(imported["status"], "applied", "{imported:#}");
    assert_eq!(imported["skipped"]["type_kept"], 1, "{imported:#}");
    assert!(imported["types"]["retained_imported_signatures"].is_null());
    assert_eq!(
        imported["skipped_examples"]["type_kept"][0]["kept_source"],
        "declared"
    );
    assert_eq!(imported["types"]["prototypes"]["promoted"], 0);
    assert_eq!(imported["written"]["type.function_signature"], Value::Null);
    let typed = run(&store, &["decompile", &id, "process"]);
    assert_eq!(
        typed["types"]["signature"]["source"], "declared",
        "{typed:#}"
    );
    assert_eq!(typed["types"]["imported_note"], Value::Null);
    assert!(
        typed["pseudocode"]
            .as_str()
            .unwrap()
            .contains("long process_nodes(void *items, long count, const char *label)"),
        "{typed:#}"
    );

    // Read from the binary's DWARF.
    let store = scratch.0.join("debug");
    run(&store, &["decompile", elf, "process"]);
    let loaded = run(&store, &["types-load", &id]);
    assert_eq!(loaded["status"], "applied", "{loaded}");
    let imported = run(
        &store,
        &["interop-import", &id, &xml, "--on-conflict", "overwrite"],
    );
    assert_eq!(imported["status"], "applied", "{imported:#}");
    // Both functions have a signature from the debug file.
    assert_eq!(imported["skipped"]["type_kept"], 2, "{imported:#}");
    assert!(imported["types"]["retained_imported_signatures"].is_null());
    assert_eq!(imported["types"]["prototypes"]["promoted"], 0);
    assert_eq!(
        imported["skipped_examples"]["type_kept"][0]["kept_source"],
        "debug_info"
    );
    let typed = run(&store, &["decompile", &id, "process"]);
    assert_eq!(
        typed["types"]["signature"]["source"], "debug_info",
        "{typed:#}"
    );
    assert!(
        typed["pseudocode"]
            .as_str()
            .unwrap()
            .contains("int process_nodes(node_t *n, int count, const char *label)"),
        "{typed:#}"
    );
}

#[test]
fn text_only_replacement_reports_the_imported_signature_that_survives() {
    let scratch = fixtures::Scratch::new("interop-kept-import");
    let store = scratch.0.join("store");
    let image = fixtures::write(&scratch.0, &fixtures::elf64_code(&[0x89, 0xf8, 0xc3]));
    let plain = run(&store, &["decompile", image.to_str().unwrap(), "0x1000"]);
    let id = plain["binary_id"].as_str().unwrap();
    let xml = |types: &str, prototype: &str| {
        format!(
            r#"<?xml version="1.0"?>
<PROGRAM NAME="fixture">
  <PROPERTIES>
    <PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{id}"/>
  </PROPERTIES>
  <DATATYPES>{types}</DATATYPES>
  <FUNCTIONS><FUNCTION ENTRY_POINT="1000" NAME="inspect">
    <TYPEINFO_CMT>{prototype}</TYPEINFO_CMT>
  </FUNCTION></FUNCTIONS>
</PROGRAM>"#
        )
    };
    let first = write(
        &scratch.0.join("first.xml"),
        &xml("", "int inspect(int original)"),
    );
    let saved = run(&store, &["interop-import", id, &first]);
    assert_eq!(saved["written"]["type.function_signature"], 1, "{saved}");
    let signature = || entry(&store, id, "type.function_signature", "0x1000");
    let original = signature();
    assert_eq!(original["value"]["source"], "imported");
    let text = "int inspect(Parcel *replacement)";
    let tags = r#"<STRUCTURE NAME="Parcel" NAMESPACE="/new" SIZE="0x20"/>
                  <UNION NAME="Parcel" NAMESPACE="/other" SIZE="0x8"/>"#;
    let new = write(&scratch.0.join("new.xml"), &xml(tags, text));
    let args = ["interop-import", id, &new, "--on-conflict", "overwrite"];
    let mut preview = args.to_vec();
    preview.push("--dry-run");
    let dry = run(&store, &preview);
    assert_eq!(dry["status"], "dry_run");
    assert_eq!(dry["revision"], saved["revision"]);
    let applied = run(&store, &args);
    assert_eq!(applied["status"], "applied", "{applied}");
    assert_eq!(applied["written"]["interop.prototype"], 1);
    let raw = entry(&store, id, "interop.prototype", "0x1000");
    assert_eq!(raw["value"]["c"], text);
    let again = run(&store, &args);
    assert_eq!(again["status"], "unchanged", "{again}");
    assert_eq!(again["revision"], applied["revision"]);
    assert_eq!(signature()["value"], original["value"]);
    let typed = run(&store, &["decompile", id, "0x1000"]);
    assert_eq!(
        typed["types"]["signature"]["origin"],
        original["value"]["origin"]
    );
    for answer in [&dry, &applied, &again] {
        assert_eq!(answer["skipped"]["type_unknown"], 1);
        assert_eq!(answer["types"]["prototypes"]["promoted"], 0);
        let kept = &answer["types"]["retained_imported_signatures"];
        assert_eq!(kept["count"], 1, "{answer}");
        assert_eq!(kept["addresses"], serde_json::json!(["0x1000"]));
    }
}

/// Every key below `value`, as a path.
fn keys(value: &Value, path: &str, out: &mut Vec<String>) {
    match value {
        Value::Object(object) => {
            for (key, child) in object {
                let path = format!("{path}/{key}");
                out.push(path.clone());
                keys(child, &path, out);
            }
        }
        Value::Array(items) => {
            for item in items {
                keys(item, path, out);
            }
        }
        _ => {}
    }
}

#[test]
fn a_binary_without_imports_gets_no_import_fields() {
    let scratch = fixtures::Scratch::new("interop-types-none");
    let store = scratch.0.join("store");
    let elf = fixture(&scratch.0.join("in"));
    let elf = elf.to_str().unwrap();
    let plain = run(&store, &["decompile", elf, "process"]);
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    for (kind, value) in [
        ("function_name", "walk_list"),
        ("function_comment", "typed by hand"),
    ] {
        let set = run(
            &store,
            &[
                "annotate",
                &id,
                "--kind",
                kind,
                "--address",
                "0x1175",
                "--value",
                value,
            ],
        );
        assert_eq!(set["status"], "applied", "{set}");
    }
    let applied = run(
        &store,
        &[
            "types-apply",
            &id,
            "--address",
            "0x1175",
            "--signature",
            "int process(void *items, int count, const char *label)",
        ],
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    let typed = run(&store, &["decompile", &id, "process"]);
    // Exactly the fields these objects had before imports were labelled.
    assert_eq!(
        typed["annotations"]["function"],
        serde_json::json!({
            "name": "walk_list",
            "name_kind": "function_name",
            "comment": "typed by hand",
            "comment_kind": "function_comment",
        })
    );
    let mut found = Vec::new();
    keys(&typed, "", &mut found);
    for path in &found {
        for field in [
            "imports",
            "imported_note",
            "name_source",
            "name_origin",
            "comment_source",
            "comment_origin",
            "origin",
            "from",
        ] {
            assert!(
                !path.ends_with(&format!("/{field}")),
                "{path} in an answer without imports: {typed:#}"
            );
        }
    }
    assert_eq!(typed["types"]["signature"]["source"], "declared");
    let mut top: Vec<&str> = typed["annotations"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    top.sort_unstable();
    assert_eq!(
        top,
        ["applied", "function", "note", "revision", "rows_annotated"],
        "{typed:#}"
    );
    let mut top: Vec<&str> = typed["types"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    top.sort_unstable();
    assert_eq!(
        top,
        [
            "abi",
            "applied",
            "note",
            "revision",
            "signature",
            "substitution_count",
            "substitutions",
            "variable_sources"
        ],
        "{typed:#}"
    );
}

#[test]
fn imported_receiver_fields_need_a_matching_applied_layout() {
    let scratch = fixtures::Scratch::new("imported-receiver");
    let store = scratch.0.join("store");
    // A sectionless ELF. Two 32-bit reads from the first argument at byte
    // 24, followed by their sum. No symbol or debug information names it.
    let code = [
        0x8b, 0x4f, 0x18, 0x8b, 0x57, 0x18, 0x01, 0xd1, 0x89, 0xc8, 0xc3,
    ];
    let image = fixtures::write(&scratch.0, &fixtures::elf64_code(&code));
    let plain = run(&store, &["decompile", image.to_str().unwrap(), "0x1000"]);
    let id = plain["binary_id"].as_str().unwrap();
    let raw = plain["pseudocode"].as_str().unwrap();
    assert_eq!(raw.matches("rdi[6]").count(), 2, "{raw}");

    let xml = write(
        &scratch.0.join("receiver.xml"),
        &format!(
            r#"<?xml version="1.0"?>
<PROGRAM NAME="receiver.elf">
  <PROPERTIES>
    <PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{id}"/>
  </PROPERTIES>
  <DATATYPES>
    <STRUCTURE NAME="Parcel" NAMESPACE="/parts" SIZE="0x20">
      <MEMBER OFFSET="0x18" DATATYPE="uint" DATATYPE_NAMESPACE="/" NAME="xml_only" SIZE="0x4"/>
    </STRUCTURE>
  </DATATYPES>
  <FUNCTIONS>
    <FUNCTION ENTRY_POINT="1000" NAME="Parcel::read_total" LIBRARY_FUNCTION="n">
      <TYPEINFO_CMT>unsigned Parcel::read_total(Parcel *item)</TYPEINFO_CMT>
    </FUNCTION>
  </FUNCTIONS>
</PROGRAM>"#
        ),
    );
    let imported = run(&store, &["interop-import", id, &xml]);
    assert_eq!(imported["verification"]["recorded_sha256"], "match");
    assert_eq!(imported["written"]["interop.struct"], 1, "{imported}");
    assert_eq!(imported["written"]["type.function_signature"], 1);
    assert!(imported["written"]["type.struct"].is_null());

    let read = || run(&store, &["decompile", id, "0x1000"]);
    let unresolved = |answer: Value| {
        let types = &answer["types"];
        assert_eq!(types["signature"]["source"], "imported", "{answer}");
        assert_eq!(types["signature"]["header_rewritten"], true);
        assert_eq!(types["fields_unresolved"]["count"], 2, "{answer}");
        let text = answer["pseudocode"].as_str().unwrap();
        assert_eq!(text.matches("((uint32_t *)item)[6]").count(), 2, "{text}");
        assert!(!text.contains("item->"), "{text}");
    };
    unresolved(read());

    // Same starting byte, wrong width. Neither half of a wide field is
    // evidence of a four-byte member.
    let wide = "struct Parcel { unsigned char pad[24]; unsigned long long wide; };";
    let defined = run(&store, &["types-define", id, "--c", wide]);
    assert_eq!(defined["status"], "applied", "{defined}");
    unresolved(read());

    // Parcel.lanes[1] starts at byte 16. The union at byte 24 has one
    // matching width. Its first member is deliberately too small.
    let layout = "union Mark { unsigned short narrow; unsigned score; };
                  struct Lane { unsigned long long serial; union Mark mark; };
                  struct Parcel { struct Lane lanes[2]; };";
    let defined = run(&store, &["types-define", id, "--c", layout, "--replace"]);
    assert_eq!(defined["status"], "applied", "{defined}");
    assert!(defined["types"].as_array().unwrap().iter().any(|row| {
        row["name"] == "Parcel" && row["source"] == "declared" && row["size"] == 32
    }));
    let typed = read();
    let text = typed["pseudocode"].as_str().unwrap();
    let member = "item->lanes[1].mark.score";
    assert_eq!(text.matches(member).count(), 2, "{text}");
    assert!(!text.contains("xml_only"), "{text}");
    assert_eq!(typed["types"]["signature"]["source"], "imported");
    assert!(typed["types"]["fields_unresolved"].is_null());
    let rows = typed["types"]["substitutions"].as_array().unwrap();
    assert!(
        rows.iter().any(|row| {
            row["kind"] == "field" && row["was"] == "rdi[6]" && row["shown"] == member
        })
    );
    let bare = run(
        &store,
        &["decompile", id, "0x1000", "--no-types", "--no-annotations"],
    );
    assert_eq!(bare["pseudocode"], plain["pseudocode"]);
}

/// A struct type applied to a variable the readable-text layer declares
/// `uint32_t *` reaches the subscript accesses and the declaration; a type
/// the pseudocode cannot show is stored but reported partial, not applied.
#[test]
fn an_applied_struct_type_reaches_a_pointer_variable() {
    let scratch = fixtures::Scratch::new("interop-types-pointer");
    let store = scratch.0.join("store");
    // call sub_2000; mov ecx, [rax+0x38]; mov edx, [rax+0x38]; add ecx,
    // edx; mov eax, ecx; ret. The loaded pointer is read twice through
    // `uint32_t *`, which the inferred-types layer prints `v1[0xe]`.
    let code = [
        0xe8_u8, 0xfb, 0x0f, 0x00, 0x00, 0x8b, 0x48, 0x38, 0x8b, 0x50, 0x38, 0x01, 0xd1, 0x89,
        0xc8, 0xc3,
    ];
    let image = fixtures::write(&scratch.0, &fixtures::elf64_code(&code));
    let image = image.to_str().unwrap();
    let plain = run(&store, &["decompile", image, "0x1000"]);
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    let text = plain["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("uint32_t *v1 = (uint32_t *)sub_2000(/* unknown arguments */)"),
        "{text}"
    );
    assert!(text.contains("v1[0xe] + v1[0xe]"), "{text}");

    let defined = run(
        &store,
        &[
            "types-define",
            &id,
            "--c",
            "struct account { unsigned char pad[0x38]; unsigned balance; unsigned other; };",
        ],
    );
    assert_eq!(defined["status"], "applied", "{defined}");
    let applied = run(
        &store,
        &[
            "types-apply",
            &id,
            "--address",
            "0x1000",
            "--variable",
            "v1",
            "--type",
            "struct account *",
        ],
    );
    assert_eq!(applied["status"], "applied", "{applied}");
    let typed = run(&store, &["decompile", &id, "0x1000"]);
    let text = typed["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("struct account *v1 = (struct account *)sub_2000(/* unknown arguments */)"),
        "{text}"
    );
    assert!(text.contains("return v1->balance + v1->balance;"), "{text}");
    let shown = &typed["types"];
    assert_eq!(shown["applied"], true, "{typed:#}");
    assert_eq!(
        shown["variables_used"],
        serde_json::json!(["v1"]),
        "{typed:#}"
    );
    assert!(
        shown["substitutions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["kind"] == "field" && row["shown"] == "v1->balance"),
        "{typed:#}"
    );

    // A type the pseudocode cannot show is stored, but not reported
    // applied: nothing decompile prints changes.
    let unmatched = run(
        &store,
        &[
            "types-apply",
            &id,
            "--address",
            "0x1000",
            "--variable",
            "rsp-0x20",
            "--type",
            "struct account *",
        ],
    );
    assert_eq!(unmatched["status"], "partial", "{unmatched}");
    assert_eq!(unmatched["stored"], true, "{unmatched}");
    assert!(
        unmatched["message"]
            .as_str()
            .unwrap()
            .contains("no access through the stack slot"),
        "{unmatched}"
    );
}

/// A global type is checked too: an address no instruction references is
/// stored but reported partial, naming that cause.
#[test]
fn a_global_type_no_function_references_is_reported_partial() {
    let scratch = fixtures::Scratch::new("interop-types-global");
    let store = scratch.0.join("store");
    let image = fixtures::write(&scratch.0, &fixtures::elf64_code(&[0xc3]));
    let image = image.to_str().unwrap();
    let plain = run(&store, &["decompile", image, "0x1000"]);
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    let defined = run(
        &store,
        &[
            "types-define",
            &id,
            "--c",
            "struct account { unsigned balance; };",
        ],
    );
    assert_eq!(defined["status"], "applied", "{defined}");
    let applied = run(
        &store,
        &[
            "types-apply",
            &id,
            "--address",
            "0x7000",
            "--global",
            "--type",
            "struct account",
        ],
    );
    assert_eq!(applied["status"], "partial", "{applied}");
    assert_eq!(applied["stored"], true, "{applied}");
    let message = applied["message"].as_str().unwrap();
    assert!(
        message.contains("no decompiled function is known to show it")
            || message.contains("reference check failed"),
        "{applied}"
    );
}

/// Ghidra keeps one name at several addresses (C++ overloads) and ends a
/// namespace path with `::`: every address keeps a name, the lowest address
/// the name itself and the others a suffix the reply lists.
#[test]
fn overloaded_names_in_one_namespace_are_all_kept() {
    let scratch = fixtures::Scratch::new("interop-overloads");
    let store = scratch.0.join("store");
    let elf = fixture(&scratch.0.join("in"));
    let elf = elf.to_str().unwrap();
    let plain = run(&store, &["decompile", elf, "process"]);
    let id = plain["binary_id"].as_str().unwrap().to_owned();
    let main = run(&store, &["decompile", &id, "main"])["address"]
        .as_str()
        .unwrap()
        .to_owned();
    let number = |text: &str| u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap();
    let (low, high) = if number(&main) < 0x1175 {
        (main.clone(), "0x1175".to_owned())
    } else {
        ("0x1175".to_owned(), main.clone())
    };
    // The higher address comes first in the file: address order decides.
    let symbol = |at: &str| {
        format!(
            r#"<SYMBOL ADDRESS="{}" NAME="MapAnim" NAMESPACE="ns::Handlers::" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/>"#,
            at.trim_start_matches("0x")
        )
    };
    let xml = write(
        &scratch.0.join("export.xml"),
        &format!(
            r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="c_gcc_dwarf4_O0.elf">
  <PROPERTIES><PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{id}"/></PROPERTIES>
  <SYMBOL_TABLE>
    {}
    {}
  </SYMBOL_TABLE>
</PROGRAM>"#,
            symbol(&high),
            symbol(&low)
        ),
    );
    let imported = run(&store, &["interop-import", &id, &xml]);
    assert_eq!(imported["status"], "applied", "{imported:#}");
    assert_eq!(imported["written"]["function_name"], 2, "{imported:#}");
    assert!(
        imported["skipped"].get("name_taken").is_none(),
        "{imported:#}"
    );
    let renamed = &imported["renamed_duplicates"];
    assert_eq!(renamed["count"], 1, "{imported:#}");
    assert_eq!(
        renamed["entries"][0],
        serde_json::json!({
            "address": high,
            "name": "ns::Handlers::MapAnim",
            "stored_as": "ns::Handlers::MapAnim_2",
        }),
        "{imported:#}"
    );
    assert_eq!(
        entry(&store, &id, "function_name", &low)["value"],
        "ns::Handlers::MapAnim"
    );
    assert_eq!(
        entry(&store, &id, "function_name", &high)["value"],
        "ns::Handlers::MapAnim_2"
    );
    let shown = run(&store, &["decompile", &id, &high]);
    assert!(
        shown["pseudocode"]
            .as_str()
            .unwrap()
            .contains("ns::Handlers::MapAnim_2"),
        "{shown:#}"
    );
    // Importing the file again changes nothing and reports the same name.
    let again = run(&store, &["interop-import", &id, &xml]);
    assert_eq!(again["status"], "unchanged", "{again:#}");
    assert_eq!(again["renamed_duplicates"], *renamed, "{again:#}");
}
