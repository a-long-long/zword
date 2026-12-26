//! C++ classes of 32-bit PE images through the `zword` CLI.
//!
//! Real compiler output (`tests/fixtures/classes/build-i686.sh`): `hier.cpp`
//! built by MinGW GCC for i686 (Itanium typeinfo with 4-byte words, bound by
//! pseudo-relocations) and by Clang's i686 MSVC ABI with LLD (MSVC RTTI with
//! absolute 32-bit addresses), the latter with and without base
//! relocations.
//!
//! Hand-built images (`tests/common/pe32_rtti.rs`): MSVC RTTI and static
//! MinGW typeinfo whose every address is a literal of the documented
//! layout, so the expected values below are not read back from the tool.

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
#[path = "common/pe32_rtti.rs"]
mod pe32;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/classes")
        .join(name)
}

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

fn names(answer: &Value) -> Vec<String> {
    answer["classes"]
        .as_array()
        .unwrap_or_else(|| panic!("no class list: {answer}"))
        .iter()
        .map(|row| row["name"].as_str().unwrap().to_owned())
        .collect()
}

/// Direct bases: `(name, offset, virtual)`.
fn bases(answer: &Value) -> Vec<(String, i64, bool)> {
    answer["class"]["bases"]
        .as_array()
        .unwrap_or_else(|| panic!("no bases: {answer}"))
        .iter()
        .filter(|base| base["direct"] == true)
        .map(|base| {
            (
                base["name"].as_str().unwrap().to_owned(),
                base["offset"].as_i64().unwrap(),
                base["virtual"].as_bool().unwrap(),
            )
        })
        .collect()
}

/// The vtables of a class: `(address, subobject offset, slot targets)`.
fn tables(answer: &Value) -> Vec<(String, i64, Vec<String>)> {
    answer["class"]["vtables"]
        .as_array()
        .unwrap_or_else(|| panic!("no vtables: {answer}"))
        .iter()
        .map(|table| {
            (
                table["address"].as_str().unwrap().to_owned(),
                table["offset"].as_i64().unwrap(),
                table["slots"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|slot| slot["target"].as_str().unwrap_or("-").to_owned())
                    .collect(),
            )
        })
        .collect()
}

const CLASSES: [&str; 14] = [
    "Animal",
    "Base",
    "Box<double>",
    "Box<int>",
    "Circle",
    "Diamond",
    "Dog",
    "Left",
    "Named",
    "Printable",
    "Right",
    "Shape",
    "Square",
    "Widget",
];

/// The hierarchies of `hier.cpp` (single, multiple and virtual inheritance,
/// an abstract class, two template instantiations) are recovered from each
/// 32-bit compiler's output.
#[test]
fn classes_of_real_i386_compiler_output_are_recovered() {
    let scratch = fixtures::Scratch::new("classes-i386-real");
    let store = scratch.0.join("store");
    for (file, abi, source) in [
        ("hier-mingw-i686-O2.exe", "itanium", "itanium_rtti"),
        ("hier-msvc-i686-O2.exe", "msvc", "msvc_rtti"),
        ("hier-msvc-i686-O2-fixed.exe", "msvc", "msvc_rtti"),
    ] {
        let path = fixture(file);
        let path = path.to_str().unwrap();
        let list = zword(&store, &["classes", path, "--limit", "100"]);
        assert_eq!(list["status"], "complete", "{file}: {list}");
        assert_eq!(list["abi"], abi, "{file}: {list}");
        let found = names(&list);
        for class in CLASSES {
            assert!(
                found.iter().any(|name| name == class),
                "{file}: {class} in {found:?}"
            );
        }
        // Single inheritance.
        let dog = zword(&store, &["class", path, "Dog"]);
        assert_eq!(
            bases(&dog),
            vec![("Animal".to_owned(), 0, false)],
            "{file}: {dog}"
        );
        assert_eq!(dog["class"]["source"], source, "{file}: {dog}");
        // Animal declares six virtual functions and a virtual destructor:
        // seven slots under the MSVC ABI, eight under the Itanium ABI (two
        // destructor entries).
        let animal = zword(&store, &["class", path, "Animal"]);
        let animal_tables = tables(&animal);
        assert_eq!(animal_tables.len(), 1, "{file}: {animal}");
        assert_eq!(
            animal_tables[0].2.len(),
            if abi == "msvc" { 7 } else { 8 },
            "{file}: {animal}"
        );
        // Slots are four bytes apart.
        let slots = animal["class"]["vtables"][0]["slots"].as_array().unwrap();
        assert_eq!(slots[1]["offset"], "0x4", "{file}: {animal}");
        assert_eq!(slots[6]["offset"], "0x18", "{file}: {animal}");
        // Dog overrides slot 0 (`speak`) and inherits slot 1 (`eat`).
        let dog_tables = tables(&dog);
        assert_eq!(dog_tables.len(), 1, "{file}: {dog}");
        assert_ne!(dog_tables[0].2[0], animal_tables[0].2[0], "{file}");
        assert_eq!(dog_tables[0].2[1], animal_tables[0].2[1], "{file}");
        // Multiple inheritance: `Named { vptr, int }` is eight bytes, so
        // Printable sits at offset 8 and has its own table.
        let widget = zword(&store, &["class", path, "Widget"]);
        assert_eq!(
            bases(&widget),
            vec![
                ("Named".to_owned(), 0, false),
                ("Printable".to_owned(), 8, false)
            ],
            "{file}: {widget}"
        );
        let widget_tables = tables(&widget);
        assert_eq!(
            widget_tables
                .iter()
                .map(|table| table.1)
                .collect::<Vec<_>>(),
            vec![0, 8],
            "{file}: {widget}"
        );
        // Virtual inheritance.
        let left = zword(&store, &["class", path, "Left"]);
        let left_bases = bases(&left);
        assert_eq!(left_bases.len(), 1, "{file}: {left}");
        assert_eq!(left_bases[0].0, "Base", "{file}: {left}");
        assert!(left_bases[0].2, "{file}: virtual base: {left}");
        let diamond = zword(&store, &["class", path, "Diamond"]);
        let diamond_bases: Vec<String> = bases(&diamond).into_iter().map(|b| b.0).collect();
        for base in ["Left", "Right"] {
            assert!(
                diamond_bases.iter().any(|name| name == base),
                "{file}: {base} in {diamond}"
            );
        }
        // The abstract class: its `area` slot is the pure-call routine or a
        // null word, not a method of its own, and both templates derive
        // from it.
        let shape = zword(&store, &["class", path, "Shape"]);
        let derived: Vec<&str> = shape["class"]["derived"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for class in ["Circle", "Square", "Box<int>", "Box<double>"] {
            assert!(derived.contains(&class), "{file}: {class} in {shape}");
        }
        let missing = zword(&store, &["class", path, "NoSuchClass"]);
        assert_eq!(missing["status"], "not_found");
    }
}

/// 32-bit MSVC RTTI stated with absolute addresses: every class, base,
/// vftable and slot of the hand-built image, with and without base
/// relocations.
#[test]
fn hand_built_msvc_rtti_of_a_pe32_is_read() {
    let scratch = fixtures::Scratch::new("classes-i386-msvc");
    let store = scratch.0.join("store");
    for relocations in [true, false] {
        let path = fixtures::write(&scratch.0, &pe32::msvc_rtti().finish(relocations));
        let path = path.to_str().unwrap();
        let list = zword(&store, &["classes", path, "--limit", "100"]);
        assert_eq!(list["status"], "complete", "{list}");
        assert_eq!(list["abi"], "msvc", "{list}");
        let mut found = names(&list);
        found.sort();
        assert_eq!(
            found,
            [
                "Base",
                "Circle",
                "Left",
                "Named",
                "Printable",
                "Shape",
                "Widget"
            ],
            "{list}"
        );
        assert_eq!(list["vtables"], 8, "{list}");

        let shape = zword(&store, &["class", path, "Shape"]);
        assert_eq!(shape["class"]["kind"], "single", "{shape}");
        assert_eq!(shape["class"]["raw_name"], ".?AUShape@@", "{shape}");
        assert_eq!(shape["class"]["evidence"]["type_info"], "0x403000");
        assert_eq!(shape["class"]["evidence"]["hierarchy"], "0x402000");
        assert_eq!(
            tables(&shape),
            vec![(
                "0x402304".to_owned(),
                0,
                vec![
                    "0x401000".to_owned(),
                    "0x401008".to_owned(),
                    "0x401010".to_owned()
                ]
            )],
            "{shape}"
        );
        let slots = shape["class"]["vtables"][0]["slots"].as_array().unwrap();
        assert_eq!(slots[2]["offset"], "0x8", "{shape}");

        let circle = zword(&store, &["class", path, "Circle"]);
        assert_eq!(
            bases(&circle),
            vec![("Shape".to_owned(), 0, false)],
            "{circle}"
        );
        assert_eq!(
            tables(&circle),
            vec![(
                "0x402314".to_owned(),
                0,
                vec![
                    "0x401018".to_owned(),
                    "0x401020".to_owned(),
                    "0x401010".to_owned()
                ]
            )],
            "{circle}"
        );

        let widget = zword(&store, &["class", path, "Widget"]);
        assert_eq!(widget["class"]["kind"], "multiple", "{widget}");
        assert_eq!(
            bases(&widget),
            vec![
                ("Named".to_owned(), 0, false),
                ("Printable".to_owned(), 8, false)
            ],
            "{widget}"
        );
        assert_eq!(
            tables(&widget),
            vec![
                ("0x402334".to_owned(), 0, vec!["0x401038".to_owned()]),
                ("0x40233c".to_owned(), 8, vec!["0x401040".to_owned()]),
            ],
            "{widget}"
        );

        let left = zword(&store, &["class", path, "Left"]);
        assert_eq!(left["class"]["kind"], "virtual", "{left}");
        // A virtual base reports `vdisp`, its offset in the virtual base
        // table, as the x86-64 reader does.
        assert_eq!(bases(&left), vec![("Base".to_owned(), 4, true)], "{left}");
        assert_eq!(
            tables(&left),
            vec![("0x40234c".to_owned(), 8, vec!["0x401050".to_owned()])],
            "{left}"
        );

        // A class is also found by the address of its descriptor or table.
        let by_table = zword(&store, &["class", path, "0x40233c"]);
        assert_eq!(by_table["class"]["name"], "Widget", "{by_table}");
    }
}

/// Where the image has base relocations, a word that is not relocated is
/// not a pointer: tables whose pointers the loader would not rebase are not
/// RTTI. The same bytes without a relocation directory are read (nothing
/// in the image says they are not addresses).
#[test]
fn msvc_rtti_words_without_relocations_are_not_pointers() {
    let scratch = fixtures::Scratch::new("classes-i386-msvc-reloc");
    let store = scratch.0.join("store");
    // A second Circle: locator at 0x2400, vftable at 0x2420, written as
    // plain numbers (no relocation rows).
    let build = |relocations: bool| {
        let mut pe = pe32::msvc_rtti();
        pe.u32(0x2400, 0);
        pe.u32(0x2404, 0);
        pe.u32(0x2408, 0);
        pe.u32(0x240c, pe32::va(0x3020));
        pe.u32(0x2410, pe32::va(0x2040));
        pe.u32(0x2420, pe32::va(0x2400));
        pe.u32(0x2424, pe32::function(13));
        pe.finish(relocations)
    };
    let path = fixtures::write(&scratch.0, &build(true));
    let circle = zword(&store, &["class", path.to_str().unwrap(), "Circle"]);
    assert_eq!(
        tables(&circle)
            .iter()
            .map(|t| t.0.as_str())
            .collect::<Vec<_>>(),
        ["0x402314"],
        "{circle}"
    );
    let path = fixtures::write(&scratch.0, &build(false));
    let circle = zword(&store, &["class", path.to_str().unwrap(), "Circle"]);
    assert_eq!(
        tables(&circle)
            .iter()
            .map(|t| t.0.as_str())
            .collect::<Vec<_>>(),
        ["0x402314", "0x402424"],
        "{circle}"
    );
}

/// Itanium typeinfo with 4-byte words in an image that defines the typeinfo
/// classes itself (a static MinGW i686 link): no import, symbol or
/// pseudo-relocation names them.
#[test]
fn hand_built_static_mingw_typeinfo_of_a_pe32_is_read() {
    let scratch = fixtures::Scratch::new("classes-i386-itanium");
    let store = scratch.0.join("store");
    for relocations in [true, false] {
        let path = fixtures::write(&scratch.0, &pe32::itanium_static_rtti().finish(relocations));
        let path = path.to_str().unwrap();
        let list = zword(&store, &["classes", path, "--limit", "100"]);
        assert_eq!(list["status"], "complete", "{list}");
        assert_eq!(list["abi"], "itanium", "{list}");
        let found = names(&list);
        for class in [
            "Shape",
            "Circle",
            "Named",
            "Printable",
            "Widget",
            "Base",
            "Left",
        ] {
            assert!(
                found.iter().any(|name| name == class),
                "{class} in {found:?}"
            );
        }
        let shape = zword(&store, &["class", path, "Shape"]);
        assert_eq!(shape["class"]["kind"], "class", "{shape}");
        assert_eq!(shape["class"]["evidence"]["type_info"], "0x402080");
        assert_eq!(
            tables(&shape),
            vec![(
                "0x402108".to_owned(),
                0,
                vec!["0x401010".to_owned(), "0x401018".to_owned()]
            )],
            "{shape}"
        );
        let circle = zword(&store, &["class", path, "Circle"]);
        assert_eq!(circle["class"]["kind"], "si_class", "{circle}");
        assert_eq!(
            bases(&circle),
            vec![("Shape".to_owned(), 0, false)],
            "{circle}"
        );
        assert_eq!(
            tables(&circle),
            vec![(
                "0x402118".to_owned(),
                0,
                vec!["0x401020".to_owned(), "0x401018".to_owned()]
            )],
            "{circle}"
        );
        let widget = zword(&store, &["class", path, "Widget"]);
        assert_eq!(widget["class"]["kind"], "vmi_class", "{widget}");
        assert_eq!(
            bases(&widget),
            vec![
                ("Named".to_owned(), 0, false),
                ("Printable".to_owned(), 8, false)
            ],
            "{widget}"
        );
        assert_eq!(
            tables(&widget),
            vec![
                ("0x402140".to_owned(), 0, vec!["0x401038".to_owned()]),
                ("0x40214c".to_owned(), 8, vec!["0x401040".to_owned()]),
            ],
            "{widget}"
        );
        let left = zword(&store, &["class", path, "Left"]);
        // A virtual base reports the offset of its vbase offset in the
        // vtable (-12: three words before the address point).
        assert_eq!(bases(&left), vec![("Base".to_owned(), -12, true)], "{left}");
        assert_eq!(
            tables(&left),
            vec![
                ("0x402168".to_owned(), 0, vec!["0x401058".to_owned()]),
                ("0x402178".to_owned(), 8, vec!["0x401050".to_owned()]),
            ],
            "{left}"
        );
        let info = zword(&store, &["class", path, "__cxxabiv1::__class_type_info"]);
        assert_eq!(
            bases(&info),
            vec![("std::type_info".to_owned(), 0, false)],
            "{info}"
        );
    }
}

/// Corrupted copies of every 32-bit fixture: the class tools answer or fail
/// cleanly, never panic, and always return.
#[test]
fn corrupted_i386_rtti_never_panics() {
    let scratch = fixtures::Scratch::new("classes-i386-hostile");
    let store = scratch.0.join("store");
    let inputs = scratch.0.join("inputs");
    std::fs::create_dir_all(&inputs).unwrap();
    let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let sources: Vec<(&str, Vec<u8>)> = vec![
        (
            "mingw",
            std::fs::read(fixture("hier-mingw-i686-O2.exe")).unwrap(),
        ),
        (
            "msvc",
            std::fs::read(fixture("hier-msvc-i686-O2.exe")).unwrap(),
        ),
        (
            "msvc-fixed",
            std::fs::read(fixture("hier-msvc-i686-O2-fixed.exe")).unwrap(),
        ),
    ];
    for (name, original) in &sources {
        for round in 0..4 {
            let mut bytes = original.clone();
            // Damage the RTTI data (within 2 KiB of the type names) with
            // random words, all-ones words and words that point back into
            // the same tables. Code and headers are left alone.
            let anchor = [&b"6Animal"[..], b"AUAnimal"]
                .iter()
                .find_map(|name| bytes.windows(name.len()).position(|w| w == *name))
                .expect("type name in fixture");
            let low = anchor.saturating_sub(2048).max(1024);
            let high = (anchor + 2048).min(bytes.len() - 4);
            for _ in 0..48 {
                let at = low + (next() as usize) % (high - low);
                let value = match round {
                    0 => next() as u32,
                    1 => u32::MAX,
                    2 => 0x40_2000 + (next() as u32 & 0xffc),
                    _ => 0x7fff_fffc,
                };
                bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
            let path = inputs.join(format!("{round}-{name}.exe"));
            std::fs::write(&path, &bytes).unwrap();
            for args in [
                vec!["classes", path.to_str().unwrap()],
                vec!["class", path.to_str().unwrap(), "Dog"],
                vec!["class", path.to_str().unwrap(), "0x402010"],
            ] {
                let output = Command::new(env!("CARGO_BIN_EXE_zword"))
                    .args(&args)
                    .arg("--store")
                    .arg(&store)
                    .output()
                    .expect("running zword");
                assert_ne!(
                    output.status.code(),
                    Some(101),
                    "{args:?} panicked: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(
                    !String::from_utf8_lossy(&output.stderr).contains("panicked"),
                    "{args:?}: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
        }
    }
}

/// Microsoft's linker can merge `.rdata` into `.text` (the 32-bit Visual
/// C++ runtime and MFC DLLs are linked so): the locators, hierarchies and
/// vftables then lie in an executable section. They are read from there
/// when the data sections name MSVC types but state no locator, and the
/// model says that a table's end is less certain in such a section.
#[test]
fn msvc_rtti_merged_into_the_code_section_is_read_and_marked_partial() {
    let scratch = fixtures::Scratch::new("classes-i386-msvc-merged");
    let store = scratch.0.join("store");
    for relocations in [true, false] {
        let mut pe = pe32::msvc_rtti();
        pe.rdata_is_executable();
        let path = fixtures::write(&scratch.0, &pe.finish(relocations));
        let path = path.to_str().unwrap();
        let list = zword(&store, &["classes", path, "--limit", "100"]);
        assert_eq!(list["abi"], "msvc", "{list}");
        assert_eq!(list["status"], "partial", "{list}");
        assert!(
            list["partial_reasons"]
                .as_array()
                .unwrap()
                .iter()
                .any(|reason| reason
                    .as_str()
                    .is_some_and(|text| text.contains("share an executable section"))),
            "{list}"
        );
        let mut found = names(&list);
        found.sort();
        assert_eq!(
            found,
            [
                "Base",
                "Circle",
                "Left",
                "Named",
                "Printable",
                "Shape",
                "Widget"
            ],
            "{list}"
        );
        assert_eq!(list["vtables"], 8, "{list}");
        // A table ends at the next table's locator word, which is an
        // address of the same section but no slot.
        let shape = zword(&store, &["class", path, "Shape"]);
        assert_eq!(
            tables(&shape),
            vec![(
                "0x402304".to_owned(),
                0,
                vec![
                    "0x401000".to_owned(),
                    "0x401008".to_owned(),
                    "0x401010".to_owned()
                ]
            )],
            "{shape}"
        );
        let left = zword(&store, &["class", path, "Left"]);
        assert_eq!(
            tables(&left),
            vec![("0x40234c".to_owned(), 8, vec!["0x401050".to_owned()])],
            "{left}"
        );
    }
}
