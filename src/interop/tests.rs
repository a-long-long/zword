//! Import and export against a store, on the native fixtures.
//!
//! The IDA files here are hand-written from IDA's documented syntax, not
//! produced by IDA.

use std::{collections::BTreeMap, path::Path};

use serde_json::{Value, json};

use super::{cli, model::Format, *};
use crate::{
    annotations::{self, Edit, WriteOptions},
    onecall::Session,
    strings::{fixtures, import_fixture},
};

/// The ELF fixture: base 0x400000, `main` at 0x400100, `helper` at
/// 0x400110, `.rodata` at 0x600200, `.data` at 0x700280.
fn elf_store(name: &str) -> (fixtures::Scratch, String) {
    let scratch = fixtures::Scratch::new(name);
    let binary_id = import_fixture(&scratch.0, &fixtures::elf64());
    (scratch, binary_id)
}

/// The ELF fixture imported through a local path, so the store's path cache
/// records the file name the input had.
fn named_elf_store(name: &str, file_name: &str) -> (fixtures::Scratch, String) {
    let scratch = fixtures::Scratch::new(name);
    let path = scratch.0.join(file_name);
    std::fs::write(&path, fixtures::elf64()).unwrap();
    let target = crate::onecall::import_path(&scratch.0, &path, 1 << 20).unwrap();
    (scratch, target.binary_id)
}

/// The PE fixture (base 0x140000000) imported through a local path, which
/// also writes its PE resource link record.
fn named_pe_store(name: &str, file_name: &str) -> (fixtures::Scratch, String) {
    let scratch = fixtures::Scratch::new(name);
    let path = scratch.0.join(file_name);
    std::fs::write(&path, fixtures::pe64()).unwrap();
    let target = crate::onecall::import_path(&scratch.0, &path, 1 << 20).unwrap();
    (scratch, target.binary_id)
}

fn with_session<T>(root: &Path, binary_id: &str, run: impl FnOnce(&Session<'_>) -> T) -> T {
    let open = || {
        let snapshot = store::open_snapshot(root, binary_id)?;
        let image = crate::lookup::open_image(&snapshot, |path| {
            crate::native_view::ImageSource::resolve_in_store(root, path)
        })?;
        Ok((snapshot, image))
    };
    let session = Session::new(root, binary_id, &open);
    run(&session)
}

fn import_text(root: &Path, binary_id: &str, text: &str, options: &ImportOptions) -> Value {
    with_session(root, binary_id, |session| {
        import(
            session,
            &Input::Text {
                name: "fixture",
                bytes: text.as_bytes(),
            },
            options,
        )
        .unwrap()
    })
}

/// The set without import records, as `(kind, key) -> value`.
fn entries(root: &Path, binary_id: &str) -> BTreeMap<(String, String), Value> {
    annotations::load(root, binary_id)
        .unwrap()
        .iter()
        .filter(|(kind, _, _)| *kind != ORIGIN)
        .map(|(kind, key, entry)| ((kind.to_owned(), key.to_owned()), entry.value.clone()))
        .collect()
}

const IDC: &str = r#"// Hand-written IDC in IDA's documented syntax (not produced by IDA).
// Imagebase    : 400000
#include <idc.idc>
static main(void) {
	set_name	(0X400100,	"start_parser");
	set_name	(0X400110,	"helper");
	set_name	(0X400120,	"sub_400120");
	set_name	(0X600200,	"g_greeting");
	set_name	(0X600210,	"bad name with spaces");
	set_cmt	(0X400100,	"loads the \"greeting\"",	0);
	set_cmt	(0X400100,	"called once",	1);
	set_func_cmt	(0X400100,	"Entry of the parser.",	0);
	add_func	(0X400120,	0X400129);
	SetType	(0X400100,	"int __cdecl start_parser(void);");
	SetType	(0X600200,	"char g_greeting[14];");
	op_hex	(0X400100,	1);
}
"#;

#[test]
fn an_idc_import_is_one_revision_of_import_annotations() {
    let (scratch, binary_id) = elf_store("interop-idc");
    let root = &scratch.0;
    let dry = import_text(
        root,
        &binary_id,
        IDC,
        &ImportOptions {
            dry_run: true,
            ..Default::default()
        },
    );
    assert_eq!(dry["status"], "dry_run", "{dry:#}");
    assert_eq!(annotations::revision(root, &binary_id).unwrap(), 0);
    assert_eq!(dry["format"]["id"], "idc");
    assert_eq!(dry["format"]["detected"], true);
    let applied = import_text(root, &binary_id, IDC, &ImportOptions::default());
    assert_eq!(applied["status"], "applied", "{applied:#}");
    assert_eq!(applied["revision"], 1);
    assert_eq!(applied["would_write"], Value::Null);
    assert_eq!(applied["written"], dry["would_write"]);
    let skipped = &applied["skipped"];
    assert_eq!(skipped["generated"], 1, "{applied:#}");
    assert_eq!(skipped["invalid"], 1);
    assert_eq!(
        skipped["same_as_observed"], 1,
        "helper is the symbol table's name"
    );
    let set = annotations::load(root, &binary_id).unwrap();
    let author = applied["author"].as_str().unwrap().to_owned();
    assert!(author.starts_with("import:idc:"));
    let name = set.get(FUNCTION_NAME, "0x400100").unwrap();
    assert_eq!(name.value, "start_parser");
    assert_eq!(name.author.as_deref(), Some(author.as_str()));
    assert_eq!(
        set.get(GLOBAL_NAME, "0x600200").unwrap().value,
        "g_greeting"
    );
    assert_eq!(
        set.get(ADDRESS_COMMENT, "0x400100").unwrap().value,
        "loads the \"greeting\"\ncalled once"
    );
    assert_eq!(
        set.get(FUNCTION_COMMENT, "0x400100").unwrap().value,
        "Entry of the parser."
    );
    assert_eq!(
        set.get(PROTOTYPE, "0x400100").unwrap().value["c"],
        "int __cdecl start_parser(void);"
    );
    assert_eq!(
        set.get(DATA_TYPE, "0x600200").unwrap().value["c"],
        "char g_greeting[14];"
    );
    assert_eq!(
        set.get(FUNCTION, "0x400120").unwrap().value,
        json!({"end": "0x400129", "from": "idc"})
    );
    let origin = set.kind(ORIGIN).next().unwrap().1;
    assert_eq!(origin.value["format"], "idc");
    assert_eq!(origin.value["sha256"].as_str().unwrap().len(), 64);
    // The same file again changes nothing.
    let again = import_text(root, &binary_id, IDC, &ImportOptions::default());
    assert_eq!(again["status"], "unchanged", "{again:#}");
    assert_eq!(annotations::revision(root, &binary_id).unwrap(), 1);
}

#[test]
fn conflicting_qualified_tags_cannot_supply_a_bare_prototype_type() {
    let set = annotations::AnnotationSet::default();
    let target = promote::Target {
        abi: crate::types::model::Abi::SYSV_X86_64,
        platform: crate::types::builtin::Platform::Posix,
        format: "elf".to_owned(),
        architecture: "x86_64".to_owned(),
    };
    let resolve = |declarations: &str| {
        let xml = format!("<PROGRAM><DATATYPES>{declarations}</DATATYPES></PROGRAM>");
        let mut parsed = Parsed::default();
        ghidra_xml::read(xml.as_bytes(), 4096, &mut parsed).unwrap();
        let (file, conflicts) = file_types(&parsed, &set, None);
        let promoter = Promoter::new(&set, &target, &file, Format::GhidraXml, &"ab".repeat(32))
            .with_tag_conflicts(&conflicts);
        promoter.promote("unsigned read_total(Parcel *item)")
    };
    let a = r#"<STRUCTURE NAME="Parcel" NAMESPACE="/parts" SIZE="0x20"/>"#;
    let b = r#"<UNION NAME="Parcel" NAMESPACE="/wire" SIZE="0x8"/>"#;
    assert!(resolve(a).is_ok());
    assert!(resolve(b).is_ok());
    let ab = resolve(&format!("{a}{b}"));
    let ba = resolve(&format!("{b}{a}"));
    let aba = resolve(&format!("{a}{b}{a}"));
    for result in [ab, ba, aba] {
        assert_eq!(result.unwrap_err().reason, "type_unknown");
    }
}

#[test]
fn only_an_overwritten_exact_tag_key_stops_competing_on_the_first_import() {
    for (space, overwrite) in [
        ("/wire", true),
        ("/wire", false),
        ("/other", true),
        ("/other", false),
    ] {
        let (scratch, id) = elf_store("interop-tag-replace");
        let root = &scratch.0;
        let old = format!(
            r#"<?xml version="1.0"?>
<PROGRAM NAME="fixture">
  <PROPERTIES>
    <PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{id}"/>
  </PROPERTIES>
  <DATATYPES><UNION NAME="Parcel" NAMESPACE="/wire" SIZE="0x8"/></DATATYPES>
</PROGRAM>"#
        );
        let saved = import_text(root, &id, &old, &ImportOptions::default());
        assert_eq!(saved["written"][STRUCT], 1, "{saved}");
        let new = format!(
            r#"<?xml version="1.0"?>
<PROGRAM NAME="fixture">
  <PROPERTIES>
    <PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{id}"/>
  </PROPERTIES>
  <DATATYPES><STRUCTURE NAME="Parcel" NAMESPACE="{space}" SIZE="0x20"/></DATATYPES>
  <FUNCTIONS><FUNCTION ENTRY_POINT="400100" NAME="FUN_00400100">
    <TYPEINFO_CMT>int FUN_00400100(Parcel *item)</TYPEINFO_CMT>
  </FUNCTION></FUNCTIONS>
</PROGRAM>"#
        );
        let mut options = ImportOptions {
            overwrite,
            dry_run: true,
            ..Default::default()
        };
        let dry = import_text(root, &id, &new, &options);
        assert_eq!(dry["status"], "dry_run");
        assert_eq!(annotations::revision(root, &id).unwrap(), 1);
        options.dry_run = false;
        let first = import_text(root, &id, &new, &options);
        assert_eq!(first["status"], "applied", "{first}");
        assert_eq!(dry["would_write"], first["written"]);
        let replaced = overwrite && space == "/wire";
        let set = annotations::load(root, &id).unwrap();
        let tag = &set.get(STRUCT, "/wire/Parcel").unwrap().value;
        assert_eq!(tag["kind"], if replaced { "struct" } else { "union" });
        assert_eq!(
            set.get(STRUCT, "/other/Parcel").is_some(),
            space == "/other"
        );
        let alias = set.get(type_store::TYPEDEF, "Parcel");
        assert_eq!(
            first["types"]["prototypes"]["promoted"],
            u64::from(replaced),
            "{first}"
        );
        assert_eq!(
            set.get(type_store::SIGNATURE, "0x400100").is_some(),
            replaced
        );
        if replaced {
            let alias = alias.unwrap();
            assert_eq!(alias.value["type"], "struct Parcel");
            assert_eq!(alias.value["c"], "struct Parcel");
        } else {
            assert!(alias.is_none());
            assert_eq!(first["skipped"]["type_unknown"], 1);
        }
        let again = import_text(root, &id, &new, &options);
        assert_eq!(again["status"], "unchanged", "{again}");
        assert_eq!(again["revision"], first["revision"]);
        assert_eq!(again["types"]["prototypes"], first["types"]["prototypes"]);
    }
}

#[test]
fn addresses_are_moved_to_the_image_base_and_the_move_is_reported() {
    let (scratch, binary_id) = elf_store("interop-rebase");
    let root = &scratch.0;
    // A Ghidra export of the same file loaded at 0x100000 (as Ghidra loads
    // position-independent ELF files).
    let xml = format!(
        r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="fixture" IMAGE_BASE="100000">
  <MEMORY_MAP><MEMORY_SECTION NAME=".text" START_ADDR="100100" LENGTH="0x40" PERMISSIONS="rx"/></MEMORY_MAP>
  <COMMENTS><COMMENT ADDRESS="100107" TYPE="end-of-line">the greeting</COMMENT></COMMENTS>
  <PROPERTIES><PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{binary_id}"/></PROPERTIES>
  <SYMBOL_TABLE><SYMBOL ADDRESS="100100" NAME="parse_all" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
  <FUNCTIONS><FUNCTION ENTRY_POINT="100100" NAME="parse_all" LIBRARY_FUNCTION="n"><ADDRESS_RANGE START="100100" END="100107"/></FUNCTION></FUNCTIONS>
</PROGRAM>"#
    );
    let applied = import_text(root, &binary_id, &xml, &ImportOptions::default());
    assert_eq!(applied["status"], "applied", "{applied:#}");
    assert_eq!(applied["addresses"]["delta"], "0x300000");
    assert_eq!(applied["addresses"]["rebased"], true);
    assert_eq!(applied["verification"]["recorded_sha256"], "match");
    assert_eq!(applied["verification"]["sections"]["matched"], 1);
    assert_eq!(applied["functions"]["matched_zword"], 1);
    let set = annotations::load(root, &binary_id).unwrap();
    assert_eq!(
        set.get(FUNCTION_NAME, "0x400100").unwrap().value,
        "parse_all"
    );
    assert_eq!(
        set.get(ADDRESS_COMMENT, "0x400107").unwrap().value,
        "the greeting"
    );
    // The caller's base wins over the file's.
    let moved = import_text(
        root,
        &binary_id,
        &xml,
        &ImportOptions {
            dry_run: true,
            image_base: Some(0x400000),
            allow_other_binary: true,
            ..Default::default()
        },
    );
    assert_eq!(moved["addresses"]["base"], "argument");
    assert_eq!(moved["addresses"]["delta"], "0x0");
}

#[test]
fn a_file_of_another_binary_is_refused_unless_allowed() {
    let (scratch, binary_id) = elf_store("interop-wrong");
    let root = &scratch.0;
    let other = "ab".repeat(32);
    let text = format!("# zword-binary-id: {other}\n0000000000400100 T parse_all\n");
    let refused = import_text(root, &binary_id, &text, &ImportOptions::default());
    assert_eq!(refused["status"], "rejected", "{refused:#}");
    assert_eq!(refused["reason"], "wrong_binary");
    assert_eq!(refused["verification"]["recorded_sha256"], "mismatch");
    assert_eq!(annotations::revision(root, &binary_id).unwrap(), 0);
    let allowed = import_text(
        root,
        &binary_id,
        &text,
        &ImportOptions {
            allow_other_binary: true,
            ..Default::default()
        },
    );
    assert_eq!(allowed["status"], "applied", "{allowed:#}");
    // Addresses that fall outside the image: another binary or another base.
    let far = "0000000080000000 T a\n0000000080000010 T b\n0000000080000020 D c\n";
    let refused = import_text(root, &binary_id, far, &ImportOptions::default());
    assert_eq!(refused["status"], "rejected", "{refused:#}");
    assert_eq!(refused["verification"]["addresses_outside_image"], 3);
}

#[test]
fn a_ghidra_export_of_another_program_is_refused_by_its_program_name() {
    let (scratch, binary_id) = named_elf_store("interop-program-name", "vmcrack.exe");
    let root = &scratch.0;
    // No hash, no sections, and no name at an address the image's tables
    // know: the program name is the only statement of which binary the
    // file describes.
    let xml = r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="keygenme.exe" IMAGE_BASE="400000">
  <SYMBOL_TABLE><SYMBOL ADDRESS="400120" NAME="serial_check" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#;
    let refused = import_text(root, &binary_id, xml, &ImportOptions::default());
    assert_eq!(refused["status"], "rejected", "{refused:#}");
    assert_eq!(refused["reason"], "wrong_binary");
    assert_eq!(refused["verification"]["verdict"], "wrong_binary");
    assert_eq!(refused["verification"]["recorded_sha256"], "absent");
    assert_eq!(
        refused["verification"]["program_name"]["stated"],
        "keygenme.exe"
    );
    assert_eq!(
        refused["verification"]["program_name"]["input"],
        "vmcrack.exe"
    );
    assert_eq!(refused["verification"]["program_name"]["match"], false);
    assert_eq!(refused["verification"]["program_name"]["checked"], true);
    assert_eq!(refused["verification"]["program_name"]["complete"], true);
    let reason = refused["verification"]["reasons"][0].as_str().unwrap();
    assert!(
        reason.contains("keygenme.exe") && reason.contains("vmcrack.exe"),
        "{refused:#}"
    );
    let message = refused["message"].as_str().unwrap();
    assert!(message.contains("keygenme.exe"), "{message}");
    assert!(message.contains("vmcrack.exe"), "{message}");
    assert_eq!(annotations::revision(root, &binary_id).unwrap(), 0);
    // The escape hatch imports the file as it does any wrong_binary.
    let allowed = import_text(
        root,
        &binary_id,
        xml,
        &ImportOptions {
            allow_other_binary: true,
            ..Default::default()
        },
    );
    assert_eq!(allowed["status"], "applied", "{allowed:#}");
    let set = annotations::load(root, &binary_id).unwrap();
    let imported = set
        .get(FUNCTION_NAME, "0x400120")
        .or_else(|| set.get(GLOBAL_NAME, "0x400120"))
        .unwrap();
    assert_eq!(imported.value, "serial_check");
}

#[test]
fn a_matching_program_name_stays_unverified_and_a_matching_hash_stays_same_binary() {
    let (scratch, binary_id) = named_elf_store("interop-program-match", "preview.exe");
    let root = &scratch.0;
    let xml = |name: &str, properties: &str| {
        format!(
            r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="{name}" IMAGE_BASE="400000">
  {properties}
  <SYMBOL_TABLE><SYMBOL ADDRESS="400120" NAME="renamed_entry" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#
        )
    };
    // The program name agrees: no stronger verdict than today's.
    let matching = import_text(
        root,
        &binary_id,
        &xml("preview.exe", ""),
        &ImportOptions::default(),
    );
    assert_eq!(matching["status"], "applied", "{matching:#}");
    assert_eq!(
        matching["verification"]["verdict"], "unverified",
        "{matching:#}"
    );
    assert_eq!(
        matching["verification"]["program_name"]["stated"],
        "preview.exe"
    );
    assert_eq!(
        matching["verification"]["program_name"]["input"],
        "preview.exe"
    );
    assert_eq!(matching["verification"]["program_name"]["match"], true);
    // A matching hash is positive evidence: same_binary, whatever the
    // stated program name says.
    let (hashed_scratch, hashed_id) = named_elf_store("interop-program-hash", "preview.exe");
    let properties = format!(
        r#"<PROPERTIES><PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{hashed_id}"/></PROPERTIES>"#
    );
    let hashed = import_text(
        &hashed_scratch.0,
        &hashed_id,
        &xml("keygenme.exe", &properties),
        &ImportOptions::default(),
    );
    assert_eq!(hashed["status"], "applied", "{hashed:#}");
    assert_eq!(hashed["verification"]["recorded_sha256"], "match");
    assert_eq!(
        hashed["verification"]["verdict"], "same_binary",
        "{hashed:#}"
    );
    // The hash already decided the file: the name is reported, not checked.
    assert_eq!(
        hashed["verification"]["program_name"]["stated"],
        "keygenme.exe"
    );
    assert_eq!(hashed["verification"]["program_name"]["match"], Value::Null);
    assert_eq!(hashed["verification"]["program_name"]["checked"], false);
    assert_eq!(
        hashed["verification"]["program_name"]["complete"],
        Value::Null
    );
}

#[test]
fn one_disagreeing_observed_name_does_not_block_the_program_name_check() {
    let (scratch, binary_id) = named_elf_store("interop-program-compared", "vmcrack.exe");
    let root = &scratch.0;
    // 0x400100 is `main` in the image's tables; one compared name is not
    // enough to decide the file either way, so the mismatching program
    // name decides it.
    let xml = r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="keygenme.exe" IMAGE_BASE="400000">
  <SYMBOL_TABLE><SYMBOL ADDRESS="400100" NAME="serial_check" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#;
    let refused = import_text(root, &binary_id, xml, &ImportOptions::default());
    assert_eq!(refused["status"], "rejected", "{refused:#}");
    assert_eq!(refused["reason"], "wrong_binary");
    assert_eq!(refused["verification"]["observed_names"]["compared"], 1);
    assert_eq!(refused["verification"]["observed_names"]["agree"], 0);
    assert_eq!(
        refused["verification"]["program_name"]["input"],
        "vmcrack.exe"
    );
    assert_eq!(refused["verification"]["program_name"]["match"], false);
}

#[test]
fn any_recorded_name_of_the_same_bytes_matches_the_program_name() {
    let (scratch, binary_id) = named_elf_store("interop-program-copy", "vmcrack.exe");
    let root = &scratch.0;
    // The same bytes imported again under another local name are the same
    // binary: either recorded name is evidence of it.
    std::fs::write(root.join("copy.bin"), fixtures::elf64()).unwrap();
    let target = crate::onecall::import_path(root, &root.join("copy.bin"), 1 << 20).unwrap();
    assert_eq!(target.binary_id, binary_id);
    let xml = r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="vmcrack.exe" IMAGE_BASE="400000">
  <SYMBOL_TABLE><SYMBOL ADDRESS="400120" NAME="renamed_entry" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#;
    let reply = import_text(root, &binary_id, xml, &ImportOptions::default());
    assert_eq!(reply["status"], "applied", "{reply:#}");
    assert_eq!(reply["verification"]["verdict"], "unverified", "{reply:#}");
    assert_eq!(reply["verification"]["program_name"]["match"], true);
    // The reply names the recorded name the file's name matched, not the
    // newest copy.
    assert_eq!(
        reply["verification"]["program_name"]["input"],
        "vmcrack.exe"
    );
}

#[test]
fn enough_agreeing_names_keep_same_binary_whatever_the_program_name() {
    let (scratch, binary_id) = named_elf_store("interop-program-agree", "vmcrack.exe");
    let root = &scratch.0;
    // Eight names at an address the image calls `main` decide same_binary;
    // one name elsewhere gives the import something to write.
    let mut symbols = String::new();
    for _ in 0..8 {
        symbols.push_str(r#"<SYMBOL ADDRESS="400100" NAME="main" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/>"#);
    }
    symbols.push_str(r#"<SYMBOL ADDRESS="400120" NAME="renamed_entry" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/>"#);
    let xml = format!(
        r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="keygenme.exe" IMAGE_BASE="400000">
  <SYMBOL_TABLE>{symbols}</SYMBOL_TABLE>
</PROGRAM>"#
    );
    let reply = import_text(root, &binary_id, &xml, &ImportOptions::default());
    assert_eq!(reply["status"], "applied", "{reply:#}");
    assert_eq!(reply["verification"]["observed_names"]["compared"], 8);
    assert_eq!(reply["verification"]["observed_names"]["agree"], 8);
    assert_eq!(reply["verification"]["verdict"], "same_binary", "{reply:#}");
    assert_eq!(reply["verification"]["program_name"]["checked"], false);
    assert_eq!(reply["verification"]["program_name"]["match"], Value::Null);
}

#[test]
fn an_export_without_a_program_name_keeps_its_verdict() {
    let (scratch, binary_id) = named_elf_store("interop-program-absent", "vmcrack.exe");
    let root = &scratch.0;
    let xml = r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM IMAGE_BASE="400000">
  <SYMBOL_TABLE><SYMBOL ADDRESS="400120" NAME="renamed_entry" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#;
    let reply = import_text(root, &binary_id, xml, &ImportOptions::default());
    assert_eq!(reply["status"], "applied", "{reply:#}");
    assert_eq!(reply["verification"]["verdict"], "unverified", "{reply:#}");
    assert_eq!(reply["verification"]["program_name"]["stated"], Value::Null);
    assert_eq!(reply["verification"]["program_name"]["input"], Value::Null);
    assert_eq!(reply["verification"]["program_name"]["match"], Value::Null);
    assert_eq!(reply["verification"]["program_name"]["checked"], false);
    assert_eq!(reply["verification"]["program_name"]["note"], Value::Null);
}

#[test]
fn a_program_name_is_not_checked_when_the_input_name_is_unknown() {
    // The fixture was imported by content, not through a path: the store
    // records no input file name, so there is nothing to compare with.
    let (scratch, binary_id) = elf_store("interop-program-unknown");
    let root = &scratch.0;
    let xml = r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="keygenme.exe" IMAGE_BASE="400000">
  <SYMBOL_TABLE><SYMBOL ADDRESS="400120" NAME="renamed_entry" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#;
    let reply = import_text(root, &binary_id, xml, &ImportOptions::default());
    assert_eq!(reply["status"], "applied", "{reply:#}");
    assert_eq!(reply["verification"]["verdict"], "unverified", "{reply:#}");
    assert_eq!(
        reply["verification"]["program_name"]["stated"],
        "keygenme.exe"
    );
    assert_eq!(reply["verification"]["program_name"]["input"], Value::Null);
    assert_eq!(reply["verification"]["program_name"]["match"], Value::Null);
    // The check ran and every record was read: no recorded name exists.
    assert_eq!(reply["verification"]["program_name"]["checked"], true);
    assert_eq!(reply["verification"]["program_name"]["complete"], true);
}

#[test]
fn the_pe_resource_record_names_the_input_when_the_path_cache_is_gone() {
    let (scratch, binary_id) = named_pe_store("interop-program-pe", "vmcrack.exe");
    let root = &scratch.0;
    // The image's first import from a path kept its name in the PE
    // resource link record; drop the path cache so only that record can
    // answer.
    std::fs::remove_dir_all(root.join("path-cache")).unwrap();
    let xml = r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="keygenme.exe" IMAGE_BASE="140000000">
  <SYMBOL_TABLE><SYMBOL ADDRESS="140002000" NAME="serial_check" NAMESPACE="" TYPE="global" SOURCE_TYPE="USER_DEFINED" PRIMARY="y"/></SYMBOL_TABLE>
</PROGRAM>"#;
    let refused = import_text(root, &binary_id, xml, &ImportOptions::default());
    assert_eq!(refused["status"], "rejected", "{refused:#}");
    assert_eq!(refused["reason"], "wrong_binary");
    assert_eq!(
        refused["verification"]["program_name"]["input"],
        "vmcrack.exe"
    );
    assert_eq!(refused["verification"]["program_name"]["match"], false);
}

#[test]
fn names_are_compared_with_the_images_own_names() {
    let observed = vec![("_main", None), ("?f@@YAXXZ", Some("void f(void)"))];
    assert!(names_agree("main", &observed));
    assert!(names_agree("ns::main", &observed));
    assert!(names_agree("void f(void)", &observed));
    assert!(!names_agree("parse", &observed));
    assert!(is_generated("sub_401000"));
    assert!(is_generated("FUN_00401000"));
    assert!(is_generated("s_Hello_world_00402010"));
    assert!(is_generated("DAT_140001000"));
    assert!(!is_generated("sub_parser"));
    assert!(!is_generated("s_table"));
    assert!(is_generated_prototype(
        "undefined __fastcall FUN_140001008(undefined8 param_1)"
    ));
    assert!(!is_generated_prototype("int parse(char *text)"));
    assert_eq!(
        program_names_match("vmcrack.exe", "VMCRACK.dll"),
        Some(true)
    );
    assert_eq!(program_names_match("preview", "preview.bin"), Some(true));
    assert_eq!(
        program_names_match("keygenme.EXE", "vmcrack.exe"),
        Some(false)
    );
    assert_eq!(
        program_names_match("/tmp/keygenme.exe", "keygenme"),
        Some(true)
    );
    assert_eq!(program_names_match("CAFÉ.EXE", "café.exe"), Some(true));
    assert_eq!(program_names_match("Кейген.exe", "кейген.bin"), Some(true));
    assert_eq!(program_names_match("", "preview"), None);
    let (text, cleaned, cut) = clean_comment("a\r\nb\u{1}c");
    assert_eq!((text.as_str(), cleaned, cut), ("a\nb c", true, false));
    let (text, _, cut) = clean_comment(&"é".repeat(3000));
    assert!(cut && text.len() <= MAX_COMMENT_BYTES && text.is_char_boundary(text.len()));
}

#[test]
fn an_oversized_tag_replacement_does_not_hide_the_retained_definition() {
    let (scratch, id) = elf_store("interop-refused-tag");
    let root = &scratch.0;
    let old = json!({"kind": "union", "size": 8, "members": []});
    let edit = Edit::set(STRUCT, "/wire/Parcel", old.clone());
    let result = annotations::apply(root, &id, &[edit], &WriteOptions::default()).unwrap();
    assert!(matches!(result, Applied::Applied { .. }));
    // The member list fits the XML parser, but exceeds the annotation limit.
    let members = r#"<MEMBER OFFSET="0" DATATYPE="int" NAME="value" SIZE="4"/>"#.repeat(2048);
    let xml = format!(
        r#"<?xml version="1.0"?>
<PROGRAM NAME="fixture">
  <PROPERTIES>
    <PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{id}"/>
  </PROPERTIES>
  <DATATYPES>
    <STRUCTURE NAME="Parcel" NAMESPACE="/wire" SIZE="0x20">{members}</STRUCTURE>
  </DATATYPES>
  <FUNCTIONS><FUNCTION ENTRY_POINT="400100" NAME="inspect">
    <TYPEINFO_CMT>int inspect(Parcel *item)</TYPEINFO_CMT>
  </FUNCTION></FUNCTIONS>
</PROGRAM>"#
    );
    let options = ImportOptions {
        overwrite: true,
        ..Default::default()
    };
    let answer = import_text(root, &id, &xml, &options);
    assert_eq!(answer["skipped"]["invalid"], 1, "{answer}");
    assert_eq!(answer["skipped"]["type_unknown"], 1);
    let set = annotations::load(root, &id).unwrap();
    assert_eq!(set.get(STRUCT, "/wire/Parcel").unwrap().value, old);
    assert!(set.get(type_store::TYPEDEF, "Parcel").is_none());
    assert!(set.get(type_store::SIGNATURE, "0x400100").is_none());
    assert!(set.get(PROTOTYPE, "0x400100").is_some());
}

// Replace one tag kind with the other at a qualified key, or add the other
// kind at a second namespace, and import the same file twice.
fn check_tag_replacement(label: &str, union_first: bool, namespace: &str, overwrite: bool) {
    let (scratch, id) = elf_store(label);
    let root = &scratch.0;
    let (old_tag, new_tag) = if union_first {
        ("UNION", "STRUCTURE")
    } else {
        ("STRUCTURE", "UNION")
    };
    let new_kind = if union_first { "struct" } else { "union" };
    let old = tag_prototype(
        &id,
        0x400110,
        &format!(r#"<{old_tag} NAME="Parcel" NAMESPACE="/parts" SIZE="8"/>"#),
        "int seed(void)",
    );
    let new = tag_prototype(
        &id,
        0x400100,
        &format!(r#"<{new_tag} NAME="Parcel" NAMESPACE="{namespace}" SIZE="32"/>"#),
        "int main(Parcel *item)",
    );
    let options = ImportOptions {
        overwrite,
        ..Default::default()
    };
    let seeded = import_text(root, &id, &old, &options);
    assert_eq!(seeded["revision"], 1, "{seeded}");
    let prior = annotations::load(root, &id).unwrap();
    let dry = import_text(
        root,
        &id,
        &new,
        &ImportOptions {
            dry_run: true,
            ..options.clone()
        },
    );
    let once = import_text(root, &id, &new, &options);
    let twice = import_text(root, &id, &new, &options);
    assert_eq!(dry["would_write"], once["written"], "{dry} {once}");
    assert_eq!(once["status"], "applied", "{once}");
    assert_eq!(once["revision"], 2);
    assert_eq!(twice["status"], "unchanged", "{twice}");
    assert_eq!(twice["revision"], once["revision"]);
    assert_eq!(
        twice["skipped"]["type_unknown"],
        once["skipped"]["type_unknown"]
    );
    assert_eq!(twice["types"]["prototypes"], once["types"]["prototypes"]);
    let set = annotations::load(root, &id).unwrap();
    assert_eq!(
        set.get(PROTOTYPE, "0x400100").unwrap().value["c"],
        "int main(Parcel *item)"
    );
    let replaced = overwrite && namespace == "/parts";
    if replaced {
        // Only the new kind is left under the bare name.
        assert_eq!(once["written"][type_store::SIGNATURE], 1, "{once}");
        assert_eq!(once["types"]["prototypes"]["promoted"], 1);
        let alias = set.get(type_store::TYPEDEF, "Parcel").unwrap();
        assert_eq!(
            alias.value["type"],
            format!("{new_kind} Parcel"),
            "{alias:?}"
        );
        assert_eq!(
            set.get(STRUCT, "/parts/Parcel").unwrap().value["kind"],
            new_kind
        );
    } else {
        // Both kinds compete for the bare name, or the old one is kept.
        assert_eq!(once["skipped"]["type_unknown"], 1, "{once}");
        assert_eq!(once["types"]["prototypes"]["promoted"], 0);
        assert!(set.get(type_store::TYPEDEF, "Parcel").is_none());
        assert!(set.get(type_store::SIGNATURE, "0x400100").is_none());
        assert_eq!(
            set.get(STRUCT, "/parts/Parcel"),
            prior.get(STRUCT, "/parts/Parcel")
        );
        if namespace != "/parts" {
            assert!(set.get(STRUCT, &format!("{namespace}/Parcel")).is_some());
        }
    }
}

#[test]
fn replacing_the_same_tag_key_is_idempotent() {
    for union_first in [true, false] {
        check_tag_replacement("interop-replace-tag", union_first, "/parts", true);
    }
}

#[test]
fn a_tag_in_another_namespace_stays_ambiguous_on_replay() {
    for union_first in [true, false] {
        check_tag_replacement("interop-other-tag", union_first, "/wire", true);
    }
}

#[test]
fn a_kept_tag_of_the_other_kind_still_withholds_promotion() {
    for union_first in [true, false] {
        check_tag_replacement("interop-kept-tag", union_first, "/parts", false);
    }
}

#[test]
fn existing_annotations_are_kept_unless_overwrite() {
    let (scratch, binary_id) = elf_store("interop-conflict");
    let root = &scratch.0;
    annotations::apply(
        root,
        &binary_id,
        &[
            Edit::set(FUNCTION_NAME, "0x400100", "mine"),
            Edit::set(GLOBAL_NAME, "0x700280", "taken_name"),
        ],
        &WriteOptions::default(),
    )
    .unwrap();
    let text = "0000000000400100 T theirs\n0000000000600200 D taken_name\n";
    let kept = import_text(root, &binary_id, text, &ImportOptions::default());
    // The name another address has is kept with a suffix, not skipped.
    assert_eq!(kept["status"], "applied", "{kept:#}");
    assert_eq!(kept["skipped"]["conflict"], 1);
    assert!(kept["skipped"].get("name_taken").is_none(), "{kept:#}");
    assert_eq!(kept["renamed_duplicates"]["count"], 1, "{kept:#}");
    assert_eq!(
        kept["renamed_duplicates"]["entries"][0],
        json!({"address": "0x600200", "name": "taken_name", "stored_as": "taken_name_2"})
    );
    let set = annotations::load(root, &binary_id).unwrap();
    assert_eq!(set.get(FUNCTION_NAME, "0x400100").unwrap().value, "mine");
    assert_eq!(
        set.get(GLOBAL_NAME, "0x600200").unwrap().value,
        "taken_name_2"
    );
    let overwritten = import_text(
        root,
        &binary_id,
        text,
        &ImportOptions {
            overwrite: true,
            ..Default::default()
        },
    );
    assert_eq!(overwritten["status"], "applied", "{overwritten:#}");
    let set = annotations::load(root, &binary_id).unwrap();
    assert_eq!(set.get(FUNCTION_NAME, "0x400100").unwrap().value, "theirs");
    assert_eq!(
        set.get(GLOBAL_NAME, "0x700280").unwrap().value,
        "taken_name"
    );
}

fn seed(root: &Path, binary_id: &str) {
    let applied = annotations::apply(
        root,
        binary_id,
        &[
            Edit::set(FUNCTION_NAME, "0x400100", "start_parser"),
            Edit::set(FUNCTION_NAME, "0x400120", "code_marker"),
            Edit::set(GLOBAL_NAME, "0x600200", "g_greeting"),
            Edit::set(GLOBAL_NAME, "0x700280", "g_rw$quoted"),
            Edit::set(
                ADDRESS_COMMENT,
                "0x400100",
                "line one\nline two, with \"quotes\"\ttab",
            ),
            Edit::set(ADDRESS_COMMENT, "0x600210", "wide string, ünïcode"),
            Edit::set(FUNCTION_COMMENT, "0x400100", "Entry of the parser."),
            Edit::set(
                PROTOTYPE,
                "0x400100",
                json!({"c": "int start_parser(char *text)", "from": "idc"}),
            ),
            Edit::set(
                DATA_TYPE,
                "0x600200",
                json!({"c": "char[14]", "from": "ghidra_xml"}),
            ),
            Edit::set(
                FUNCTION,
                "0x400120",
                json!({"end": "0x400129", "from": "idc"}),
            ),
            Edit::set(annotations::NOTE, "summary", "a note\nover two lines"),
            Edit::set(annotations::TAG, "reviewed", true),
        ],
        &WriteOptions::default(),
    )
    .unwrap();
    assert!(
        matches!(applied, annotations::Applied::Applied { .. }),
        "{applied:?}"
    );
}

fn export_text(root: &Path, binary_id: &str, format: Format) -> (Value, String) {
    with_session(root, binary_id, |session| {
        cli::render(session, format, "ZwordAnnotations").unwrap()
    })
}

#[test]
fn csv_symbols_and_map_exports_import_back_to_the_same_set() {
    let (scratch, binary_id) = elf_store("interop-roundtrip-a");
    let root = &scratch.0;
    seed(root, &binary_id);
    let carried = |entries: BTreeMap<(String, String), Value>, kinds: &[&str]| {
        entries
            .into_iter()
            .filter(|((kind, _), _)| kinds.contains(&kind.as_str()))
            .map(|(key, mut value)| {
                // `from` names the format an entry was read from.
                if let Some(object) = value.as_object_mut() {
                    object.remove("from");
                }
                (key, value)
            })
            .collect::<BTreeMap<_, _>>()
    };
    let all = [
        FUNCTION_NAME,
        GLOBAL_NAME,
        ADDRESS_COMMENT,
        FUNCTION_COMMENT,
        PROTOTYPE,
        DATA_TYPE,
        FUNCTION,
    ];
    let names = [FUNCTION_NAME, GLOBAL_NAME];
    for (format, kinds) in [
        (Format::Csv, &all[..]),
        (Format::Symbols, &names[..]),
        (Format::Map, &names[..]),
    ] {
        let (reply, text) = export_text(root, &binary_id, format);
        assert_eq!(reply["status"], "complete", "{reply:#}");
        assert_eq!(reply["not_exported"]["tag"], 1, "{reply:#}");
        let (fresh, fresh_id) = elf_store(&format!("interop-roundtrip-{}", format.id()));
        assert_eq!(fresh_id, binary_id);
        let imported = import_text(&fresh.0, &fresh_id, &text, &ImportOptions::default());
        assert_eq!(
            imported["status"],
            "applied",
            "{}: {imported:#}\n{text}",
            format.id()
        );
        assert_eq!(imported["format"]["id"], format.id());
        assert_eq!(imported["verification"]["recorded_sha256"], "match");
        assert_eq!(
            carried(entries(&fresh.0, &fresh_id), kinds),
            carried(entries(root, &binary_id), kinds),
            "{}\n{text}",
            format.id()
        );
    }
}

#[test]
fn a_saved_imported_alias_cannot_override_a_conflicting_new_tag() {
    for space in ["/wire", "/other"] {
        let (scratch, id) = elf_store("interop-stale-tag");
        let root = &scratch.0;
        let xml = |aggregate: &str, prototype: &str| {
            format!(
                r#"<?xml version="1.0"?>
<PROGRAM NAME="fixture">
  <PROPERTIES>
    <PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{id}"/>
  </PROPERTIES>
  <DATATYPES>{aggregate}</DATATYPES>
  <FUNCTIONS><FUNCTION ENTRY_POINT="400100" NAME="inspect">
    <TYPEINFO_CMT>{prototype}</TYPEINFO_CMT>
  </FUNCTION></FUNCTIONS>
</PROGRAM>"#
            )
        };
        let old = xml(
            r#"<UNION NAME="Parcel" NAMESPACE="/wire" SIZE="0x8"/>"#,
            "int inspect(Parcel *original)",
        );
        let options = ImportOptions {
            overwrite: true,
            ..Default::default()
        };
        let imported = import_text(root, &id, &old, &options);
        assert_eq!(imported["written"][type_store::TYPEDEF], 1, "{imported}");
        let saved = |kind: &str, key: &str| {
            let set = annotations::load(root, &id).unwrap();
            set.get(kind, key).unwrap().value.clone()
        };
        let alias = saved(type_store::TYPEDEF, "Parcel");
        assert_eq!(alias["type"], "union Parcel");
        let original = saved(type_store::SIGNATURE, "0x400100");
        let tag = format!(r#"<STRUCTURE NAME="Parcel" NAMESPACE="{space}" SIZE="0x20"/>"#);
        let new = xml(&tag, "int inspect(Parcel *replacement)");
        for expected in ["applied", "unchanged"] {
            let result = import_text(root, &id, &new, &options);
            assert_eq!(result["status"], expected, "{result}");
            assert_eq!(result["skipped"]["type_unknown"], 1, "{result}");
            assert_eq!(result["types"]["prototypes"]["promoted"], 0);
            assert_eq!(saved(type_store::TYPEDEF, "Parcel"), alias);
            assert_eq!(saved(type_store::SIGNATURE, "0x400100"), original);
        }
        let explicit = xml(&tag, "int inspect(struct Parcel *replacement)");
        let result = import_text(root, &id, &explicit, &options);
        assert_eq!(result["written"][type_store::SIGNATURE], 1, "{result}");
        assert_eq!(saved(type_store::TYPEDEF, "Parcel"), alias);
    }
}

fn tag_prototype(id: &str, address: u64, tags: &str, prototype: &str) -> String {
    format!(
        r#"<?xml version="1.0"?>
<PROGRAM NAME="fixture">
  <PROPERTIES>
    <PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{id}"/>
  </PROPERTIES>
  <DATATYPES>{tags}</DATATYPES>
  <FUNCTIONS><FUNCTION ENTRY_POINT="{address:x}" NAME="FUN_{address:08x}">
    <TYPEINFO_CMT>{prototype}</TYPEINFO_CMT>
  </FUNCTION></FUNCTIONS>
</PROGRAM>"#
    )
}

#[test]
fn a_saved_alias_chain_cannot_hide_a_changed_or_ambiguous_tag() {
    for space in ["/wire", "/other"] {
        let (scratch, id) = elf_store("interop-nested-tag");
        let root = &scratch.0;
        let options = ImportOptions {
            overwrite: true,
            ..Default::default()
        };
        let alias = r#"<TYPE_DEF NAME="Alias" DATATYPE="Parcel"/>"#;
        let old = format!(r#"<UNION NAME="Parcel" NAMESPACE="/wire" SIZE="0x8"/>{alias}"#);
        let original = tag_prototype(&id, 0x400100, &old, "int inspect(Alias *original)");
        let first = import_text(root, &id, &original, &options);
        assert_eq!(first["written"][type_store::TYPEDEF], 2, "{first}");
        let saved = |kind: &str, key: &str| {
            let set = annotations::load(root, &id).unwrap();
            set.get(kind, key).unwrap().value.clone()
        };
        let outer = saved(type_store::TYPEDEF, "Alias");
        let inner = saved(type_store::TYPEDEF, "Parcel");
        let signature = saved(type_store::SIGNATURE, "0x400100");
        assert_eq!(outer["type"], "typedef Parcel");
        assert_eq!(inner["type"], "union Parcel");
        let again = import_text(root, &id, &original, &options);
        assert_eq!(again["status"], "unchanged");
        assert_eq!(again["types"]["prototypes"]["promoted"], 1);
        let new = format!(r#"<STRUCTURE NAME="Parcel" NAMESPACE="{space}" SIZE="0x20"/>{alias}"#);
        let update = tag_prototype(&id, 0x400100, &new, "int inspect(Alias *replacement)");
        for expected in ["applied", "unchanged"] {
            let result = import_text(root, &id, &update, &options);
            assert_eq!(result["status"], expected, "{result}");
            assert_eq!(result["skipped"]["type_unknown"], 1, "{result}");
            let types = &result["types"];
            assert_eq!(types["prototypes"]["promoted"], 0);
            assert_eq!(types["retained_imported_signatures"]["count"], 1);
            assert_eq!(saved(type_store::TYPEDEF, "Alias"), outer);
            assert_eq!(saved(type_store::TYPEDEF, "Parcel"), inner);
            assert_eq!(saved(type_store::SIGNATURE, "0x400100"), signature);
        }
    }
}

#[test]
fn an_explicit_tag_target_must_match_the_saved_alias_on_reuse() {
    let (scratch, id) = elf_store("interop-explicit-tag");
    let root = &scratch.0;
    let options = ImportOptions {
        overwrite: true,
        ..Default::default()
    };
    let apply = |at, target: &str| {
        let tags = format!(
            r#"<UNION NAME="Parcel" NAMESPACE="/wire" SIZE="0x8"/>
               <STRUCTURE NAME="Parcel" NAMESPACE="/parts" SIZE="0x20"/>
               <TYPE_DEF NAME="Parcel" DATATYPE="{target}"/>"#
        );
        let xml = tag_prototype(&id, at, &tags, "int inspect(Parcel *item)");
        import_text(root, &id, &xml, &options)
    };
    let first = apply(0x400100, "union Parcel");
    assert_eq!(first["types"]["prototypes"]["promoted"], 1, "{first}");
    let again = apply(0x400100, "union Parcel");
    assert_eq!(again["status"], "unchanged", "{again}");
    assert_eq!(again["revision"], first["revision"]);
    assert_eq!(again["types"]["prototypes"], first["types"]["prototypes"]);
    for bad in ["Parcel", "struct Parcel", "union Other"] {
        let refused = apply(0x400110, bad);
        assert_eq!(refused["skipped"]["type_unknown"], 1, "{refused}");
        assert_eq!(refused["types"]["prototypes"]["promoted"], 0);
        let set = annotations::load(root, &id).unwrap();
        assert!(set.get(type_store::SIGNATURE, "0x400110").is_none());
    }
    let fresh = apply(0x400110, "union Parcel");
    assert_eq!(fresh["written"][type_store::SIGNATURE], 1, "{fresh}");
    let set = annotations::load(root, &id).unwrap();
    let alias = set.get(type_store::TYPEDEF, "Parcel").unwrap();
    assert_eq!(alias.value["type"], "union Parcel");
}

#[test]
fn an_imported_type_is_not_written_back_in_zwords_rendering() {
    let (scratch, binary_id) = elf_store("interop-export-imported");
    let root = &scratch.0;
    let xml = format!(
        r#"<?xml version="1.0" standalone="yes"?>
<PROGRAM NAME="fixture" IMAGE_BASE="400000">
  <PROPERTIES><PROPERTY NAME="Program Information.Executable SHA256" TYPE="string" VALUE="{binary_id}"/></PROPERTIES>
  <FUNCTIONS><FUNCTION ENTRY_POINT="400100" NAME="FUN_00400100" LIBRARY_FUNCTION="n">
    <TYPEINFO_CMT>uint __fastcall FUN_00400100(char * text)</TYPEINFO_CMT>
  </FUNCTION></FUNCTIONS>
</PROGRAM>"#
    );
    let applied = import_text(root, &binary_id, &xml, &ImportOptions::default());
    assert_eq!(applied["status"], "applied", "{applied:#}");
    assert_eq!(applied["types"]["prototypes"]["promoted"], 1, "{applied:#}");
    let set = annotations::load(root, &binary_id).unwrap();
    let saved = set.get("type.function_signature", "0x400100").unwrap();
    assert_eq!(saved.value["source"], "imported");
    assert_eq!(
        saved.value["name"],
        Value::Null,
        "FUN_ is Ghidra's own name"
    );
    assert_eq!(saved.value["decl"], "uint __fastcall f(char *text)");
    for format in [Format::GhidraScript, Format::IdaPython, Format::Csv] {
        let (reply, text) = export_text(root, &binary_id, format);
        assert_eq!(
            reply["not_exported"]["type.function_signature:imported"], 1,
            "{reply:#}"
        );
        assert_eq!(
            reply["not_exported"]["type.typedef:imported"], 1,
            "{reply:#}"
        );
        assert!(
            reply["not_exported_why"]["type.function_signature:imported"]
                .as_str()
                .unwrap()
                .contains("interop.prototype"),
            "{reply:#}"
        );
        // The other tool's own text goes back, not a placeholder name.
        assert!(
            text.contains("uint __fastcall FUN_00400100(char * text)"),
            "{}\n{text}",
            format.id()
        );
        assert!(!text.contains(" f(char"), "{}\n{text}", format.id());
    }
    // A text-only import of the same file stores the same prototype text.
    let (fresh, fresh_id) = elf_store("interop-export-imported-text");
    let text_only = import_text(
        &fresh.0,
        &fresh_id,
        &xml,
        &ImportOptions {
            types: TypesMode::Text,
            ..Default::default()
        },
    );
    assert_eq!(text_only["types"]["mode"], "text", "{text_only:#}");
    let plain = annotations::load(&fresh.0, &fresh_id).unwrap();
    assert!(plain.get("type.function_signature", "0x400100").is_none());
    assert_eq!(
        plain.get(PROTOTYPE, "0x400100").unwrap().value,
        set.get(PROTOTYPE, "0x400100").unwrap().value
    );
    assert_eq!(
        export_text(&fresh.0, &fresh_id, Format::Csv)
            .1
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>(),
        export_text(root, &binary_id, Format::Csv)
            .1
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect::<Vec<_>>(),
        "the export is the same with and without the saved type"
    );
}

#[test]
fn script_exports_carry_every_entry_and_check_the_input() {
    let (scratch, binary_id) = elf_store("interop-scripts");
    let root = &scratch.0;
    seed(root, &binary_id);
    // Entries of the types track (its schema: declaration text in `decl`).
    annotations::apply(
        root,
        &binary_id,
        &[
            Edit::set(
                "type.function_signature",
                "0x400120",
                json!({"source": "declared", "decl": "void code_marker(void)", "params": []}),
            ),
            Edit::set(
                "type.global",
                "0x700280",
                json!({"source": "declared", "type": "char[10]", "decl": "char g_rw[10]"}),
            ),
            Edit::set(
                "type.struct",
                "point",
                json!({"decl": "struct point { int x; };"}),
            ),
        ],
        &WriteOptions::default(),
    )
    .unwrap();
    let (reply, python) = export_text(root, &binary_id, Format::IdaPython);
    assert_eq!(reply["written"]["type.*"], 2, "{reply:#}");
    assert_eq!(reply["not_exported"]["type.struct"], 1, "{reply:#}");
    assert!(python.contains("(0x400120, \"void code_marker(void)\"),"));
    assert!(python.contains("(0x700280, \"char g_rw[10]\"),"));
    assert_eq!(reply["written"][FUNCTION_NAME], 2, "{reply:#}");
    assert_eq!(reply["not_exported"]["note"], 1);
    assert!(python.contains(&format!("ZWORD_BINARY_ID = \"{binary_id}\"")));
    assert!(python.contains("ZWORD_IMAGE_BASE = 0x400000"));
    assert!(python.contains("(0x400100, \"start_parser\", True),"));
    assert!(python.contains("(0x700280, \"g_rw$quoted\", False),"));
    assert!(python.contains("(0x400120, 0x400129),"));
    assert!(python.contains("(0x600210, \"wide string, ünïcode\"),"));
    assert!(python.contains("# note summary:\n# a note\n# over two lines"));
    let (reply, java) = export_text(root, &binary_id, Format::GhidraScript);
    assert_eq!(reply["save_as"], "ZwordAnnotations.java");
    assert!(java.contains("public class ZwordAnnotations extends GhidraScript"));
    assert!(java.contains("static final long ZWORD_IMAGE_BASE = 0x400000L;"));
    assert!(java.contains("N\\t400100\\tstart_parser\\n"));
    assert!(java.contains("C\\t400100\\tline one\\\\nline two, with \\\"quotes\\\"\\\\ttab\\n"));
    assert!(java.contains("\\u00fc"), "non-ASCII is escaped");
    // Paging cuts at line ends and joins back to the whole.
    let (first, next) = cli::page(&java, 0, 200).unwrap();
    assert!(first.ends_with('\n') && next.is_some());
    let mut joined = first.to_owned();
    let mut offset = next;
    while let Some(at) = offset {
        let (page, next) = cli::page(&java, at, 200).unwrap();
        joined.push_str(page);
        offset = next;
    }
    assert_eq!(joined, java);
    assert!(cli::page(&java, java.len() + 1, 200).is_err());
}

#[test]
fn hostile_inputs_fail_cleanly_and_write_nothing() {
    let (scratch, binary_id) = elf_store("interop-hostile");
    let root = &scratch.0;
    let deep = format!("<?xml version=\"1.0\"?><PROGRAM>{}", "<A>".repeat(100));
    let billion = "<?xml version=\"1.0\"?><!DOCTYPE PROGRAM [<!ENTITY a \"aaaaaaaaaa\"><!ENTITY b \"&a;&a;&a;&a;&a;&a;&a;&a;&a;&a;\"><!ENTITY c \"&b;&b;&b;&b;&b;&b;&b;&b;&b;&b;\">]><PROGRAM IMAGE_BASE=\"400000\"><COMMENTS><COMMENT ADDRESS=\"400100\" TYPE=\"end-of-line\">&c;&c;&c;</COMMENT></COMMENTS></PROGRAM>";
    let external = "<?xml version=\"1.0\"?><!DOCTYPE PROGRAM [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><PROGRAM><COMMENTS><COMMENT ADDRESS=\"400100\" TYPE=\"end-of-line\">&x;</COMMENT></COMMENTS></PROGRAM>";
    let garbage: String = (0..20_000u32)
        .map(|i| char::from(b'!' + (i % 90) as u8))
        .collect();
    for (text, format) in [
        (deep.as_str(), None),
        ("<?xml version=\"1.0\"?><PROGRAM><SYMBOL", None),
        ("set_name(0x400100, \"never closed", Some(Format::Idc)),
        (garbage.as_str(), None),
        ("\u{0}\u{1}\u{2}", Some(Format::Map)),
        ("", Some(Format::Csv)),
    ] {
        let reply = import_text(
            root,
            &binary_id,
            text,
            &ImportOptions {
                format,
                ..Default::default()
            },
        );
        assert!(
            matches!(
                reply["status"].as_str(),
                Some("failed" | "unchanged" | "rejected")
            ),
            "{reply:#}"
        );
    }
    // Entities are never expanded: the text stays as written.
    for text in [billion, external] {
        let reply = import_text(
            root,
            &binary_id,
            text,
            &ImportOptions {
                dry_run: true,
                allow_other_binary: true,
                ..Default::default()
            },
        );
        assert_eq!(reply["status"], "dry_run", "{reply:#}");
        assert_eq!(reply["read"]["counts"]["doctype_skipped"], 1);
        assert!(
            reply["warnings"][0]
                .as_str()
                .unwrap()
                .contains("not expanded")
        );
    }
    assert_eq!(annotations::revision(root, &binary_id).unwrap(), 0);
    // Bad addresses: beyond 64 bits, negative after the move.
    let reply = import_text(
        root,
        &binary_id,
        "# zword-image-base: 0x500000\n0000000000000010 T low\n1ffffffffffffffff T wide\n",
        &ImportOptions::default(),
    );
    assert_eq!(reply["status"], "rejected", "{reply:#}");
    assert_eq!(annotations::revision(root, &binary_id).unwrap(), 0);
    // Format detection.
    assert_eq!(detect(IDC.as_bytes()), Some(Format::Idc));
    assert_eq!(
        detect(b"  Address         Publics by Value\n 0001:00000000 a\n"),
        Some(Format::Map)
    );
    assert_eq!(detect(b"0000000000401000 T main\n"), Some(Format::Symbols));
    assert_eq!(detect(b"address,name\n0x1,a\n"), Some(Format::Csv));
    assert_eq!(detect(b"\x00\x01binary"), None);
}

#[test]
fn ten_thousand_names_import_within_the_speed_goal() {
    let (scratch, binary_id) = elf_store("interop-speed");
    let root = &scratch.0;
    let mut text = String::new();
    for index in 0..10_000u64 {
        text.push_str(&format!("{:016x} D name_{index}\n", 0x600200 + index * 8));
    }
    let started = std::time::Instant::now();
    let reply = import_text(root, &binary_id, &text, &ImportOptions::default());
    let elapsed = started.elapsed();
    assert_eq!(reply["status"], "applied", "{reply:#}");
    assert_eq!(reply["written"][GLOBAL_NAME], 10_000);
    // A debug build is far slower than the release build the goal is for.
    assert!(elapsed.as_secs() < 30, "{elapsed:?}");
    let (reply, python) = export_text(root, &binary_id, Format::IdaPython);
    assert_eq!(reply["written"][GLOBAL_NAME], 10_000);
    assert!(python.len() > 10_000 * 20);
}

#[test]
fn a_fresh_alias_chain_and_its_replay_spend_the_same_budget_in_either_order() {
    for (target, fits) in [("Link1", true), ("Link0", false)] {
        let mut tags = format!(
            r#"<STRUCTURE NAME="Link16" SIZE="8"/><TYPE_DEF NAME="Extra" DATATYPE="{target}"/>"#
        );
        for i in 0..16 {
            tags.push_str(&format!(
                r#"<TYPE_DEF NAME="Link{i}" DATATYPE="Link{}"/>"#,
                i + 1
            ));
        }
        for prototype in [
            "int inspect(Link0 *a, Extra *b)",
            "int inspect(Extra *b, Link0 *a)",
        ] {
            let (scratch, id) = elf_store("interop-alias-order");
            let xml = tag_prototype(&id, 0x400100, &tags, prototype);
            let apply = || import_text(&scratch.0, &id, &xml, &ImportOptions::default());
            let first = apply();
            let again = apply();
            assert_eq!(first["status"], "applied", "{first}");
            assert_eq!(again["status"], "unchanged", "{again}");
            assert_eq!(again["revision"], first["revision"]);
            assert_eq!(
                first["types"]["prototypes"], again["types"]["prototypes"],
                "{target} {prototype} first={first} again={again}"
            );
            assert_eq!(first["types"]["prototypes"]["promoted"], u64::from(fits));
            let set = annotations::load(&scratch.0, &id).unwrap();
            assert_eq!(set.get(type_store::SIGNATURE, "0x400100").is_some(), fits);
            assert_eq!(set.get(type_store::TYPEDEF, "Extra").is_some(), fits);
            if !fits {
                assert_eq!(first["skipped"]["type_unknown"], 1);
                assert_eq!(again["skipped"]["type_unknown"], 1);
                assert!(set.get(type_store::TYPEDEF, "Link0").is_none());
            }
        }
    }
}

#[test]
fn an_explicit_scalar_typedef_spends_the_same_step_when_saved() {
    let mut tags = r#"<TYPE_DEF NAME="Link15" DATATYPE="int"/>"#.to_owned();
    for i in 0..15 {
        tags.push_str(&format!(
            r#"<TYPE_DEF NAME="Link{i}" DATATYPE="Link{}"/>"#,
            i + 1
        ));
    }
    let extra = format!(r#"{tags}<TYPE_DEF NAME="Extra" DATATYPE="Link0"/>"#);
    for prior in [false, true] {
        let (scratch, id) = elf_store("interop-saved-scalar-budget");
        let apply = |at, tags: &str, prototype: &str| {
            let xml = tag_prototype(&id, at, tags, prototype);
            import_text(&scratch.0, &id, &xml, &ImportOptions::default())
        };
        if prior {
            let old = apply(0x400100, &tags, "int inspect(Link0 *a)");
            assert_eq!(old["written"][type_store::TYPEDEF], 16, "{old}");
        }
        let new = apply(0x400110, &extra, "int inspect(Extra *b)");
        assert_eq!(new["skipped"]["type_unknown"], 1, "prior={prior} {new}");
        assert_eq!(new["types"]["prototypes"]["promoted"], 0);
    }
}

#[test]
fn duplicate_function_entries_do_not_mix_signature_and_prototype_text() {
    let valid = "int inspect(int value)";
    let ambiguous = "int inspect(Parcel *item)";
    let tags = r#"<STRUCTURE NAME="Parcel" NAMESPACE="/parts" SIZE="32"/>
                  <UNION NAME="Parcel" NAMESPACE="/wire" SIZE="8"/>"#;
    for (first, last) in [(valid, valid), (ambiguous, valid), (valid, ambiguous)] {
        let (scratch, id) = elf_store("interop-duplicate-prototypes");
        let xml = tag_prototype(&id, 0x400100, tags, first).replace(
            "</FUNCTIONS>",
            &format!(
                r#"<FUNCTION ENTRY_POINT="400100" NAME="FUN_00400100">
                <TYPEINFO_CMT>{last}</TYPEINFO_CMT></FUNCTION></FUNCTIONS>"#
            ),
        );
        let answer = import_text(&scratch.0, &id, &xml, &ImportOptions::default());
        assert_eq!(answer["read"]["counts"]["prototypes"], 2, "{answer}");
        let set = annotations::load(&scratch.0, &id).unwrap();
        let sig = set.get(type_store::SIGNATURE, "0x400100");
        // The last usable row decides, whatever came before it.
        assert_eq!(sig.is_some(), last == valid, "{answer}");
        if let Some(sig) = sig {
            let text = set.get(PROTOTYPE, "0x400100").unwrap();
            assert_eq!(sig.value["source"], "imported");
            assert_eq!(
                sig.value["origin"]["file_sha256"],
                answer["origin"]["sha256"]
            );
            assert_eq!(sig.value["stated"], text.value["c"], "{answer}");
        }
    }
}

// Two rows at one address in a single file, the second one decisive.
fn import_two_rows(
    label: &str,
    tags: &str,
    first: &str,
    last: &str,
) -> (fixtures::Scratch, String, Value) {
    let (scratch, id) = elf_store(label);
    let xml = tag_prototype(&id, 0x400100, tags, first).replace(
        "</FUNCTIONS>",
        &format!(
            r#"<FUNCTION ENTRY_POINT="400100" NAME="FUN_00400100">
            <TYPEINFO_CMT>{last}</TYPEINFO_CMT></FUNCTION></FUNCTIONS>"#
        ),
    );
    let options = ImportOptions::default();
    let answer = import_text(&scratch.0, &id, &xml, &options);
    let again = import_text(&scratch.0, &id, &xml, &options);
    assert_eq!(again["status"], "unchanged", "{again}");
    assert_eq!(again["revision"], answer["revision"]);
    (scratch, id, answer)
}

#[test]
fn a_superseded_row_stages_none_of_its_typedefs() {
    let tags = r#"<TYPE_DEF NAME="Handle" DATATYPE="long"/>"#;
    let last = "int inspect(int value)";
    let (scratch, id, answer) = import_two_rows(
        "interop-superseded-alias",
        tags,
        "int inspect(Handle h)",
        last,
    );
    assert_eq!(answer["skipped"]["type_duplicate"], 1, "{answer}");
    assert_eq!(answer["types"]["prototypes"]["promoted"], 1);
    assert_eq!(answer["types"]["typedefs_from_file"], 0);
    let set = annotations::load(&scratch.0, &id).unwrap();
    assert!(set.get(type_store::TYPEDEF, "Handle").is_none());
    let sig = set.get(type_store::SIGNATURE, "0x400100").unwrap();
    assert_eq!(sig.value["stated"], last);
    assert_eq!(set.get(PROTOTYPE, "0x400100").unwrap().value["c"], last);
}

#[test]
fn a_trailing_generated_row_does_not_displace_the_stated_prototype() {
    let valid = "int inspect(int value)";
    let generated = "undefined8 FUN_00400100(undefined8 param_1)";
    let (scratch, id, answer) = import_two_rows("interop-trailing-generated", "", valid, generated);
    assert_eq!(answer["types"]["prototypes"]["promoted"], 1, "{answer}");
    let set = annotations::load(&scratch.0, &id).unwrap();
    assert_eq!(set.get(PROTOTYPE, "0x400100").unwrap().value["c"], valid);
    let sig = set.get(type_store::SIGNATURE, "0x400100").unwrap();
    assert_eq!(sig.value["stated"], valid);
}

#[test]
fn repeated_rows_never_replace_a_declared_signature() {
    let (scratch, id) = elf_store("interop-repeat-declared");
    let root = &scratch.0;
    let declared = json!({"source": "declared", "decl": "void inspect(void)", "params": []});
    let edit = Edit::set(type_store::SIGNATURE, "0x400100", declared.clone());
    annotations::apply(root, &id, &[edit], &WriteOptions::default()).unwrap();
    let tags = r#"<STRUCTURE NAME="Parcel" NAMESPACE="/parts" SIZE="32"/>
                  <TYPE_DEF NAME="Handle" DATATYPE="long"/>"#;
    let xml = tag_prototype(&id, 0x400100, tags, "int inspect(Handle h)").replace(
        "</FUNCTIONS>",
        r#"<FUNCTION ENTRY_POINT="400100" NAME="FUN_00400100">
        <TYPEINFO_CMT>int inspect(Parcel *p)</TYPEINFO_CMT></FUNCTION></FUNCTIONS>"#,
    );
    let options = ImportOptions {
        overwrite: true,
        ..Default::default()
    };
    let answer = import_text(root, &id, &xml, &options);
    assert_eq!(answer["types"]["prototypes"]["promoted"], 0, "{answer}");
    let set = annotations::load(root, &id).unwrap();
    assert_eq!(
        set.get(type_store::SIGNATURE, "0x400100").unwrap().value,
        declared
    );
    assert!(set.get(type_store::TYPEDEF, "Handle").is_none());
    assert!(set.get(type_store::TYPEDEF, "Parcel").is_none());
    let again = import_text(root, &id, &xml, &options);
    assert_eq!(again["status"], "unchanged", "{again}");
}

#[test]
fn a_saved_callback_cannot_hide_a_conflicting_argument_or_return_alias() {
    for callback in ["int (*)(Parcel *)", "Parcel *(*)(int)"] {
        let (scratch, id) = elf_store("interop-saved-callback");
        let alias = format!(r#"<TYPE_DEF NAME="Visit" DATATYPE="{callback}"/>"#);
        let old = format!(r#"<UNION NAME="Parcel" NAMESPACE="/wire" SIZE="8"/>{alias}"#);
        let new = format!(r#"<STRUCTURE NAME="Parcel" NAMESPACE="/other" SIZE="32"/>{alias}"#);
        let apply = |at, tags: &str| {
            let xml = tag_prototype(&id, at, tags, "int inspect(Visit cb)");
            import_text(&scratch.0, &id, &xml, &ImportOptions::default())
        };
        let first = apply(0x400100, &old);
        assert_eq!(first["written"][type_store::TYPEDEF], 2, "{first}");
        let again = apply(0x400100, &old);
        assert_eq!(again["types"]["prototypes"]["promoted"], 1, "{again}");
        let update = apply(0x400110, &new);
        assert_eq!(update["skipped"]["type_unknown"], 1, "{update}");
        let set = annotations::load(&scratch.0, &id).unwrap();
        let saved = set.get(type_store::SIGNATURE, "0x400100").unwrap();
        assert_eq!(
            saved.value["origin"]["file_sha256"],
            first["origin"]["sha256"]
        );
        assert!(set.get(type_store::SIGNATURE, "0x400110").is_none());
        assert!(set.get(PROTOTYPE, "0x400110").is_some());
    }
}

// All of these cases import the update at a second function. A signature
// there cannot have survived from the first file.
fn check_parcel_reimport(
    label: &str,
    seed: Option<(&str, u64)>,
    update: &str,
    prototype: &str,
    promote: bool,
) {
    let (scratch, id) = elf_store(label);
    let root = &scratch.0;
    let options = ImportOptions {
        overwrite: true,
        ..Default::default()
    };
    let wire = r#"<UNION NAME="Parcel" NAMESPACE="/wire" SIZE="8"/>"#;
    let parts = r#"<STRUCTURE NAME="Parcel" NAMESPACE="/parts" SIZE="32"/>"#;
    let apply_twice = |at, declarations: &str| {
        let xml = tag_prototype(&id, at, declarations, prototype);
        let revision = annotations::revision(root, &id).unwrap();
        let first = import_text(root, &id, &xml, &options);
        assert_eq!(first["status"], "applied", "{first}");
        assert_eq!(first["revision"], revision + 1);
        let again = import_text(root, &id, &xml, &options);
        assert_eq!(again["status"], "unchanged", "{again}");
        assert_eq!(again["revision"], first["revision"]);
        assert_eq!(annotations::revision(root, &id).unwrap(), revision + 1);
        assert_eq!(
            again["types"]["prototypes"], first["types"]["prototypes"],
            "first={first} again={again}"
        );
        assert_eq!(
            again["skipped"]["type_unknown"],
            first["skipped"]["type_unknown"]
        );
        first
    };
    if let Some((original, count)) = seed {
        let saved = apply_twice(0x400100, &format!("{wire}{original}"));
        assert_eq!(saved["written"][type_store::TYPEDEF], count, "{saved}");
        assert_eq!(saved["written"][type_store::SIGNATURE], 1, "{saved}");
    }
    let before = annotations::load(root, &id).unwrap();
    assert!(before.get(type_store::SIGNATURE, "0x400110").is_none());
    let result = apply_twice(0x400110, &format!("{wire}{parts}{update}"));
    let after = annotations::load(root, &id).unwrap();
    for kind in [
        type_store::TYPEDEF,
        type_store::SIGNATURE,
        PROTOTYPE,
        STRUCT,
    ] {
        for (key, entry) in before.kind(kind) {
            assert_eq!(after.get(kind, key), Some(entry), "{kind} {key}");
        }
    }
    let text = &after.get(PROTOTYPE, "0x400110").unwrap().value;
    assert_eq!(text["c"], prototype);
    assert_eq!(text["from"], "ghidra_xml");
    let counts = &result["types"]["prototypes"];
    assert_eq!(counts["stated"], 1, "{result}");
    assert_eq!(counts["promoted"], u64::from(promote), "{result}");
    assert_eq!(counts["kept_as_text"], u64::from(!promote), "{result}");
    let signature = after.get(type_store::SIGNATURE, "0x400110");
    if promote {
        assert_eq!(result["written"][type_store::SIGNATURE], 1, "{result}");
        let value = &signature.unwrap().value;
        assert_eq!(value["stated"], prototype);
        assert_eq!(value["source"], "imported");
        assert_eq!(value["origin"]["file_sha256"], result["origin"]["sha256"]);
    } else {
        assert_eq!(result["skipped"]["type_unknown"], 1, "{result}");
        assert!(result["written"][type_store::SIGNATURE].is_null());
        assert!(signature.is_none());
        assert!(
            after
                .kind(type_store::TYPEDEF)
                .eq(before.kind(type_store::TYPEDEF))
        );
    }
}

const VIA_EXPLICIT_PARCEL: &str = r#"
    <TYPE_DEF NAME="Parcel" DATATYPE="union Parcel"/>
    <TYPE_DEF NAME="Alias" DATATYPE="Parcel"/>"#;

#[test]
fn alias_reimport_fresh_chain_reaches_explicit_union() {
    check_parcel_reimport(
        "parcel-fresh",
        None,
        VIA_EXPLICIT_PARCEL,
        "int inspect(Alias *p)",
        true,
    );
}

#[test]
fn alias_reimport_preserves_equivalent_direct_union() {
    let direct = r#"<TYPE_DEF NAME="Alias" DATATYPE="union Parcel"/>"#;
    check_parcel_reimport(
        "parcel-equivalent",
        Some((direct, 1)),
        VIA_EXPLICIT_PARCEL,
        "int inspect(Alias *p)",
        true,
    );
}

#[test]
fn alias_reimport_matching_inner_tag_cannot_hide_changed_outer_alias() {
    let seed = r#"<TYPE_DEF NAME="Alias" DATATYPE="Parcel"/>"#;
    let changed = r#"
        <TYPE_DEF NAME="Parcel" DATATYPE="union Parcel"/>
        <TYPE_DEF NAME="Alias" DATATYPE="struct Parcel"/>"#;
    check_parcel_reimport(
        "parcel-outer",
        Some((seed, 2)),
        changed,
        "int inspect(Alias *p)",
        false,
    );
}

fn check_direct_callback(label: &str, original: &str, target: &str, promote: bool) {
    let definition = |ty: &str| format!(r#"<TYPE_DEF NAME="Visit" DATATYPE="{ty}"/>"#);
    check_parcel_reimport(
        label,
        Some((&definition(original), 1)),
        &definition(target),
        "int inspect(Visit cb)",
        promote,
    );
}

const UNION_ARGUMENT: &str = "int (*)(union Parcel *)";
const UNION_RESULT: &str = "union Parcel *(*)(int)";

#[test]
fn alias_reimport_callback_argument_explicit_match() {
    check_direct_callback("parcel-arg-same", UNION_ARGUMENT, UNION_ARGUMENT, true);
}

#[test]
fn alias_reimport_callback_argument_ambiguous() {
    check_direct_callback(
        "parcel-arg-bare",
        UNION_ARGUMENT,
        "int (*)(Parcel *)",
        false,
    );
}

#[test]
fn alias_reimport_callback_argument_contradicted() {
    check_direct_callback(
        "parcel-arg-changed",
        UNION_ARGUMENT,
        "int (*)(struct Parcel *)",
        false,
    );
}

#[test]
fn alias_reimport_callback_result_explicit_match() {
    check_direct_callback("parcel-ret-same", UNION_RESULT, UNION_RESULT, true);
}

#[test]
fn alias_reimport_callback_result_ambiguous() {
    check_direct_callback("parcel-ret-bare", UNION_RESULT, "Parcel *(*)(int)", false);
}

#[test]
fn alias_reimport_callback_result_contradicted() {
    check_direct_callback(
        "parcel-ret-changed",
        UNION_RESULT,
        "struct Parcel *(*)(int)",
        false,
    );
}

fn check_omitted_callback_alias(label: &str, alias: &str, target: &str, promote: bool) {
    let (scratch, id) = elf_store(label);
    let root = &scratch.0;
    let options = ImportOptions {
        overwrite: true,
        ..Default::default()
    };
    let wire = r#"<UNION NAME="Parcel" NAMESPACE="/wire" SIZE="8"/>"#;
    let seed = format!(r#"{wire}<TYPE_DEF NAME="{alias}" DATATYPE="{target}"/>"#);
    let old = tag_prototype(&id, 0x400100, &seed, &format!("int seed({alias} *v)"));
    let saved = import_text(root, &id, &old, &options);
    assert_eq!(saved["written"][type_store::SIGNATURE], 1, "{saved}");
    let before = annotations::load(root, &id).unwrap();
    let prior = before.get(type_store::TYPEDEF, alias).unwrap();
    assert_eq!(prior.value["source"], "imported");
    assert_eq!(
        prior.value["origin"]["file_sha256"],
        saved["origin"]["sha256"]
    );

    // Visit is new. Only the previous file declared its second argument.
    let update = format!(
        r#"{wire}<STRUCTURE NAME="Parcel" NAMESPACE="/parts" SIZE="32"/>
        <TYPE_DEF NAME="Visit" DATATYPE="int (*)(union Parcel *, {alias} *)"/>"#
    );
    let text = "int inspect(Visit cb)";
    let xml = tag_prototype(&id, 0x400110, &update, text);
    let apply = || import_text(root, &id, &xml, &options);
    let first = apply();
    assert_eq!(first["status"], "applied", "{first}");
    assert_eq!(first["types"]["prototypes"]["promoted"], u64::from(promote));
    let after = entries(root, &id);
    let again = apply();
    assert_eq!(again["status"], "unchanged", "{again}");
    assert_eq!(again["revision"], first["revision"]);
    assert_eq!(entries(root, &id), after);
    for answer in [&first, &again] {
        let counts = &answer["types"]["prototypes"];
        assert_eq!(counts["stated"], 1);
        assert_eq!(counts["promoted"], u64::from(promote), "{answer}");
        assert_eq!(counts["kept_as_text"], u64::from(!promote));
        assert!(answer["types"]["retained_imported_signatures"].is_null());
        if !promote {
            assert_eq!(answer["skipped"]["type_unknown"], 1);
        }
    }
    let set = annotations::load(root, &id).unwrap();
    assert_eq!(set.get(type_store::TYPEDEF, alias), Some(prior));
    assert_eq!(
        set.get(type_store::SIGNATURE, "0x400100"),
        before.get(type_store::SIGNATURE, "0x400100")
    );
    assert_eq!(set.get(PROTOTYPE, "0x400110").unwrap().value["c"], text);
    assert_eq!(set.get(type_store::TYPEDEF, "Visit").is_some(), promote);
    let signature = set.get(type_store::SIGNATURE, "0x400110");
    assert_eq!(signature.is_some(), promote);
    if let Some(entry) = signature {
        assert_eq!(entry.value["stated"], text);
        assert_eq!(
            entry.value["origin"]["file_sha256"],
            first["origin"]["sha256"]
        );
    }
}

#[test]
fn alias_reimport_omitted_scalar_stays_available_on_replay() {
    check_omitted_callback_alias("visit-stored-scalar", "StoredScalar", "int", true);
}

#[test]
fn alias_reimport_omitted_disputed_alias_stays_text_on_replay() {
    check_omitted_callback_alias("visit-disputed", "StoredParcel", "Parcel", false);
}

fn check_single_prototype_keep(label: &str, typed: bool, same_text: bool, overwrite: bool) {
    let (scratch, id) = elf_store(label);
    let root = &scratch.0;
    let tags = r#"<STRUCTURE NAME="Parcel" NAMESPACE="/parts" SIZE="32"/>
                  <UNION NAME="Parcel" NAMESPACE="/wire" SIZE="8"/>"#;
    let explicit = r#"<TYPE_DEF NAME="Parcel" DATATYPE="union Parcel"/>"#;
    let declarations = if typed {
        format!("{tags}{explicit}")
    } else {
        tags.to_owned()
    };
    let old = "int inspect(Parcel *v)";
    let seed = tag_prototype(&id, 0x400100, &declarations, old);
    let initial = import_text(root, &id, &seed, &ImportOptions::default());
    assert_eq!(initial["status"], "applied", "{initial}");
    assert_eq!(initial["types"]["prototypes"]["promoted"], u64::from(typed));
    let before = annotations::load(root, &id).unwrap();
    let key = "0x400100";
    assert_eq!(before.get(PROTOTYPE, key).unwrap().value["c"], old);
    assert_eq!(before.get(type_store::SIGNATURE, key).is_some(), typed);

    // File B offers a known type at one address with no duplicate rows.
    let (alias, definition, text) = if same_text {
        ("Parcel", explicit, old)
    } else {
        (
            "Alternate",
            r#"<TYPE_DEF NAME="Alternate" DATATYPE="int"/>"#,
            "int inspect(Alternate *v)",
        )
    };
    let xml = tag_prototype(&id, 0x400100, definition, text);
    let apply = |dry_run| {
        let options = ImportOptions {
            overwrite,
            dry_run,
            ..Default::default()
        };
        import_text(root, &id, &xml, &options)
    };
    let dry = apply(true);
    assert_eq!(dry["status"], "dry_run");
    assert_eq!(dry["revision"], initial["revision"]);
    let first = apply(false);
    assert_eq!(dry["would_write"], first["written"]);
    let again = apply(false);
    assert_eq!(again["status"], "unchanged", "{again}");
    assert_eq!(again["revision"], first["revision"]);
    let promote = same_text || overwrite;
    for result in [&dry, &first, &again] {
        let counts = &result["types"]["prototypes"];
        assert_eq!(counts["stated"], 1);
        assert_eq!(counts["promoted"], u64::from(promote), "{result}");
        assert_eq!(counts["kept_as_text"], u64::from(!promote));
        let retained = &result["types"]["retained_imported_signatures"];
        if typed && !promote {
            assert_eq!(retained["count"], 1);
            assert_eq!(retained["addresses"], json!([key]));
        } else {
            assert!(retained.is_null());
        }
        if !promote {
            assert_eq!(result["skipped"]["type_kept"], 1);
        }
    }
    let after = annotations::load(root, &id).unwrap();
    let signature = after.get(type_store::SIGNATURE, key);
    let raw = after.get(PROTOTYPE, key).unwrap();
    assert_eq!(after.get(type_store::TYPEDEF, alias).is_some(), promote);
    if promote {
        assert_eq!(first["status"], "applied");
        assert_eq!(first["written"][type_store::SIGNATURE], 1);
        assert_eq!(first["written"][type_store::TYPEDEF], 1);
        assert_eq!(raw.value["c"], text);
        let saved = &signature.unwrap().value;
        assert_eq!(saved["stated"], raw.value["c"]);
        assert_eq!(saved["origin"]["file_sha256"], first["origin"]["sha256"]);
    } else {
        assert_eq!(first["status"], "unchanged");
        assert_eq!(first["revision"], initial["revision"]);
        assert_eq!(Some(raw), before.get(PROTOTYPE, key));
        assert_eq!(signature, before.get(type_store::SIGNATURE, key));
        assert!(first["written"][type_store::SIGNATURE].is_null());
        assert!(first["written"][type_store::TYPEDEF].is_null());
    }
}

#[test]
fn single_prototype_keep_blocks_different_signature_and_alias() {
    check_single_prototype_keep("single-different", false, false, false);
}

#[test]
fn single_prototype_keep_accepts_same_text_with_new_type_evidence() {
    check_single_prototype_keep("single-same", false, true, false);
}

#[test]
fn single_prototype_overwrite_replaces_the_ambiguous_text() {
    check_single_prototype_keep("single-replace", false, false, true);
}

#[test]
fn single_prototype_keep_reports_the_old_imported_signature() {
    check_single_prototype_keep("single-retained", true, false, false);
}

#[test]
fn alias_reimport_nested_callback_budget_is_stable_on_replay() {
    // J has 68 positions including its result. Its nested callback, W and S
    // each have two. Visiting S along both paths can charge it twice.
    for (last, expected) in [(50, Some(1)), (51, None), (53, Some(0))] {
        let (scratch, id) = elf_store("visit-budget");
        let mut tags = r#"<STRUCTURE NAME="Parcel" NAMESPACE="/parts" SIZE="32"/>
            <UNION NAME="Parcel" NAMESPACE="/wire" SIZE="8"/>
            <TYPE_DEF NAME="S" DATATYPE="int(*)(int)"/>
            <TYPE_DEF NAME="W" DATATYPE="int(*)(S)"/>"#
            .to_owned();
        let mut args = "int(*)(W),S,union Parcel*".to_owned();
        for i in 0..64u8 {
            let name = format!("{}{}", char::from(b'A' + i / 10), i % 10);
            let count = if i == 63 { last } else { 62 };
            let params = vec!["int"; count].join(",");
            let target = format!("int(*)({params})");
            assert!(target.len() <= 256);
            tags.push_str(&format!(r#"<TYPE_DEF NAME="{name}" DATATYPE="{target}"/>"#));
            args.push(',');
            args.push_str(&name);
        }
        let callback = format!("int(*)({args})");
        assert!(callback.len() <= 256);
        tags.push_str(&format!(r#"<TYPE_DEF NAME="J" DATATYPE="{callback}"/>"#));
        let xml = tag_prototype(&id, 0x400100, &tags, "int inspect(J cb)");
        let apply = || import_text(&scratch.0, &id, &xml, &ImportOptions::default());
        let first = apply();
        let again = apply();
        assert_eq!(first["status"], "applied");
        assert_eq!(again["status"], "unchanged");
        assert_eq!(again["revision"], first["revision"]);
        let counts = &first["types"]["prototypes"];
        assert_eq!(counts["stated"], 1);
        if let Some(promoted) = expected {
            assert_eq!(counts["promoted"], promoted, "tail={last}");
        }
        assert_eq!(again["types"]["prototypes"], *counts, "tail={last}");
        assert_eq!(
            again["skipped"]["type_unknown"],
            first["skipped"]["type_unknown"]
        );
        assert!(again["types"]["retained_imported_signatures"].is_null());
    }
}

#[test]
fn single_prototype_keep_checks_the_signature_even_when_the_saved_text_matches() {
    let (scratch, id) = elf_store("single-keep-repair");
    let root = &scratch.0;
    let key = "0x400100";
    let apply = |xml: &str, overwrite, dry_run| {
        let options = ImportOptions {
            overwrite,
            dry_run,
            ..Default::default()
        };
        import_text(root, &id, xml, &options)
    };
    let old = "int inspect(int value)";
    let text = "int inspect(Parcel *v)";
    let tags = r#"<UNION NAME="Parcel" NAMESPACE="/wire" SIZE="8"/>
                  <STRUCTURE NAME="Parcel" NAMESPACE="/parts" SIZE="32"/>"#;
    let known = format!(r#"{tags}<TYPE_DEF NAME="Parcel" DATATYPE="union Parcel"/>"#);
    let a = tag_prototype(&id, 0x400100, "", old);
    let b = tag_prototype(&id, 0x400100, tags, text);
    let c = tag_prototype(&id, 0x400100, &known, text);
    let seed = apply(&a, false, false);
    assert_eq!(seed["written"][type_store::SIGNATURE], 1);
    let raw = apply(&b, true, false);
    assert_eq!(raw["written"][PROTOTYPE], 1);
    assert_eq!(raw["skipped"]["type_unknown"], 1);
    assert_eq!(raw["types"]["retained_imported_signatures"]["count"], 1);
    let saved = annotations::load(root, &id).unwrap();
    let sig = saved.get(type_store::SIGNATURE, key).unwrap();
    assert_eq!(sig.value["stated"], old);
    assert_eq!(sig.value["origin"]["file_sha256"], seed["origin"]["sha256"]);
    assert_eq!(saved.get(PROTOTYPE, key).unwrap().value["c"], text);
    assert!(saved.get(type_store::TYPEDEF, "Parcel").is_none());

    // C can resolve B's text, but keep leaves A's signature in use.
    let dry = apply(&c, false, true);
    assert_eq!(dry["status"], "dry_run");
    let first = apply(&c, false, false);
    let again = apply(&c, false, false);
    assert_eq!(dry["would_write"], first["written"]);
    for result in [&dry, &first, &again] {
        let types = &result["types"];
        assert_eq!(types["prototypes"]["stated"], 1);
        assert_eq!(types["prototypes"]["promoted"], 0);
        assert_eq!(types["prototypes"]["kept_as_text"], 1);
        assert_eq!(types["typedefs_from_file"], 0);
        let retained = &types["retained_imported_signatures"];
        assert_eq!(retained["count"], 1);
        assert_eq!(retained["addresses"], json!([key]));
        assert_eq!(result["skipped"]["type_kept"], 1);
        assert_eq!(result["revision"], raw["revision"]);
    }
    for result in [&first, &again] {
        assert_eq!(result["status"], "unchanged");
        assert_eq!(result["written"], json!({}));
    }
    let after = annotations::load(root, &id).unwrap();
    assert_eq!(after.get(type_store::SIGNATURE, key), Some(sig));
    assert_eq!(after.get(PROTOTYPE, key), saved.get(PROTOTYPE, key));
    assert!(after.get(type_store::TYPEDEF, "Parcel").is_none());

    let replace = apply(&c, true, false);
    assert_eq!(replace["written"][type_store::SIGNATURE], 1);
    assert_eq!(replace["written"][type_store::TYPEDEF], 1);
    assert_eq!(replace["types"]["prototypes"]["promoted"], 1);
    assert!(replace["types"]["retained_imported_signatures"].is_null());
    let repeated = apply(&c, true, false);
    assert_eq!(repeated["status"], "unchanged");
    assert_eq!(repeated["revision"], replace["revision"]);
    let set = annotations::load(root, &id).unwrap();
    let final_sig = &set.get(type_store::SIGNATURE, key).unwrap().value;
    assert_eq!(final_sig["stated"], text);
    assert_eq!(
        final_sig["origin"]["file_sha256"],
        replace["origin"]["sha256"]
    );
}

#[test]
fn single_prototype_keep_accepts_identical_types_from_a_different_origin() {
    let (scratch, id) = elf_store("single-keep-origin");
    let root = &scratch.0;
    let xml = tag_prototype(&id, 0x400100, "", "int inspect(int value)");
    let changed = xml.replace("<DATATYPES>", "<DATATYPES>\n");
    let apply = |file: &str| import_text(root, &id, file, &ImportOptions::default());
    let seed = apply(&xml);
    assert_eq!(seed["written"][type_store::SIGNATURE], 1);
    let before = entries(root, &id);
    for file in [&xml, &changed, &changed] {
        let reply = apply(file);
        if file == &changed {
            assert_ne!(reply["origin"]["sha256"], seed["origin"]["sha256"]);
        }
        assert_eq!(reply["status"], "unchanged");
        assert_eq!(reply["revision"], seed["revision"]);
        assert_eq!(reply["types"]["prototypes"]["promoted"], 1);
        assert!(reply["types"]["retained_imported_signatures"].is_null());
        assert_eq!(entries(root, &id), before);
    }
}

#[test]
fn single_prototype_keep_counts_an_equivalent_duplicate_like_one_row() {
    let (scratch, id) = elf_store("single-duplicate-origin");
    let root = &scratch.0;
    let text = "int inspect(int value)";
    let xml = tag_prototype(&id, 0x400100, "", text);
    let repeated = xml.replace(
        "</FUNCTIONS>",
        &format!(
            r#"<FUNCTION ENTRY_POINT="400100" NAME="FUN_00400100">
            <TYPEINFO_CMT>{text}</TYPEINFO_CMT></FUNCTION></FUNCTIONS>"#
        ),
    );
    let apply = |file: &str| import_text(root, &id, file, &ImportOptions::default());
    let seed = apply(&xml);
    assert_eq!(seed["written"][type_store::SIGNATURE], 1);
    let before = entries(root, &id);
    for result in [apply(&repeated), apply(&repeated)] {
        assert_ne!(result["origin"]["sha256"], seed["origin"]["sha256"]);
        assert_eq!(result["read"]["counts"]["prototypes"], 2);
        assert_eq!(result["skipped"]["type_duplicate"], 1);
        assert_eq!(result["types"]["prototypes"]["stated"], 1);
        assert_eq!(result["types"]["prototypes"]["promoted"], 1);
        assert!(result["types"]["retained_imported_signatures"].is_null());
        assert_eq!(result["status"], "unchanged");
        assert_eq!(result["revision"], seed["revision"]);
        assert_eq!(entries(root, &id), before);
    }
}

#[test]
fn single_prototype_keep_excludes_a_name_only_record_from_the_retained_count() {
    let (scratch, id) = elf_store("single-name-only");
    let root = &scratch.0;
    let key = "0x400100";
    // A synthetic debug name has no parameter or return information.
    let name = json!({
        "source": type_store::DEBUG_INFO, "name": "inspect", "name_only": true,
        "debug_file": "ab".repeat(8),
    });
    let edits = [
        Edit::set(type_store::DEBUG_FILE, "ab".repeat(32), json!({})),
        Edit::set(type_store::SIGNATURE, key, name.clone()),
    ];
    let edit = annotations::apply(root, &id, &edits, &WriteOptions::default()).unwrap();
    assert!(matches!(edit, Applied::Applied { .. }));
    let before = annotations::load(root, &id).unwrap();
    assert_eq!(
        type_store::provenance(&before, &name),
        type_store::DEBUG_INFO
    );
    assert!(type_store::signature_from_json(&name).is_err());
    let tags = r#"<UNION NAME="Parcel" NAMESPACE="/wire" SIZE="8"/>
                  <STRUCTURE NAME="Parcel" NAMESPACE="/parts" SIZE="32"/>"#;
    let text = "int inspect(Parcel *v)";
    let xml = tag_prototype(&id, 0x400100, tags, text);
    let apply = |xml: &str| {
        let options = ImportOptions {
            overwrite: true,
            ..Default::default()
        };
        import_text(root, &id, xml, &options)
    };
    let raw = apply(&xml);
    assert_eq!(raw["skipped"]["type_unknown"], 1);
    assert!(raw["types"]["retained_imported_signatures"].is_null());
    let set = annotations::load(root, &id).unwrap();
    assert_eq!(set.get(type_store::SIGNATURE, key).unwrap().value, name);
    let known = r#"<TYPE_DEF NAME="Parcel" DATATYPE="union Parcel"/>"#;
    let update = tag_prototype(&id, 0x400100, known, text);
    let answer = apply(&update);
    assert_eq!(answer["written"][type_store::SIGNATURE], 1);
    assert_eq!(answer["types"]["prototypes"]["promoted"], 1);
    assert!(answer["types"]["retained_imported_signatures"].is_null());
    let after = annotations::load(root, &id).unwrap();
    let typed = &after.get(type_store::SIGNATURE, key).unwrap().value;
    assert_eq!(typed["source"], type_store::IMPORTED);
    assert_eq!(typed["stated"], text);
    assert_eq!(apply(&update)["status"], "unchanged");
}

#[test]
fn outer_alias_cache_cannot_change_the_treatment_of_an_omitted_middle_name() {
    let evaluate = |saved_outer: bool, state_middle: bool, state_inner: bool| {
        let (scratch, id) = elf_store("omitted-alias-middle");
        let root = &scratch.0;
        let wire = r#"<UNION NAME="Parcel" NAMESPACE="/wire" SIZE="8"/>"#;
        let parts = r#"<STRUCTURE NAME="Parcel" NAMESPACE="/parts" SIZE="32"/>"#;
        let inner = r#"<TYPE_DEF NAME="ParcelCore" DATATYPE="union Parcel"/>"#;
        let middle = r#"<TYPE_DEF NAME="ParcelBridge" DATATYPE="ParcelCore"/>"#;
        let outer = r#"<TYPE_DEF NAME="ParcelWrap" DATATYPE="ParcelBridge"/>"#;
        let old_outer = if saved_outer { outer } else { "" };
        let old_types = format!("{wire}{inner}{middle}{old_outer}");
        let old = if saved_outer {
            "int seed(ParcelWrap *p)"
        } else {
            "int seed(ParcelBridge *p)"
        };
        let apply = |at, tags: &str, text: &str| {
            let xml = tag_prototype(&id, at, tags, text);
            import_text(root, &id, &xml, &ImportOptions::default())
        };
        let seed = apply(0x400100, &old_types, old);
        assert_eq!(seed["written"][type_store::SIGNATURE], 1);
        let before = annotations::load(root, &id).unwrap();
        assert!(before.get(type_store::TYPEDEF, "ParcelCore").is_some());
        assert!(before.get(type_store::TYPEDEF, "ParcelBridge").is_some());
        assert_eq!(
            before.get(type_store::TYPEDEF, "ParcelWrap").is_some(),
            saved_outer
        );

        let stated_middle = if state_middle { middle } else { "" };
        let stated_inner = if state_inner { inner } else { "" };
        let update = format!("{wire}{parts}{stated_inner}{stated_middle}{outer}");
        let text = "int inspect(ParcelWrap *p)";
        let first = apply(0x400110, &update, text);
        let again = apply(0x400110, &update, text);
        assert_eq!(first["status"], "applied");
        assert_eq!(again["status"], "unchanged");
        assert_eq!(again["revision"], first["revision"]);
        let counts = &first["types"]["prototypes"];
        assert_eq!(again["types"]["prototypes"], *counts);
        assert_eq!(counts["stated"], 1);
        let after = annotations::load(root, &id).unwrap();
        for name in ["ParcelCore", "ParcelBridge"] {
            assert_eq!(
                after.get(type_store::TYPEDEF, name),
                before.get(type_store::TYPEDEF, name)
            );
        }
        let promoted = counts["promoted"].as_u64().unwrap();
        assert_eq!(
            after.get(type_store::SIGNATURE, "0x400110").is_some(),
            promoted == 1
        );
        assert_eq!(
            after.get(type_store::TYPEDEF, "ParcelWrap").is_some(),
            saved_outer || promoted == 1
        );
        assert_eq!(after.get(PROTOTYPE, "0x400110").unwrap().value["c"], text);
        if !state_inner {
            assert_eq!(first["skipped"]["type_unknown"], 1);
            assert_eq!(again["skipped"]["type_unknown"], 1);
            assert_eq!(counts["kept_as_text"], 1);
        }
        promoted
    };
    let cases = [(true, true), (true, false), (false, false), (false, true)];
    for (state_middle, state_inner) in cases {
        let fresh = evaluate(false, state_middle, state_inner);
        let cached = evaluate(true, state_middle, state_inner);
        assert_eq!(fresh, cached, "middle={state_middle} inner={state_inner}");
        assert_eq!(fresh, u64::from(state_inner));
    }
}
