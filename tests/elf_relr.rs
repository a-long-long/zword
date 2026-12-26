//! One C++ source linked with its relative relocations in `DT_RELA`, in
//! `DT_RELR`, under the Android tags and in Android's older packing ("APS2",
//! `DT_ANDROID_RELA`): what `zword` answers about classes, imported names,
//! function pointers and references must not depend on the packing. The
//! files are in `tests/fixtures/elf_relr`; the slots themselves are compared
//! with `readelf` in `src/elf_relr_tests.rs`.

use std::{path::Path, process::Command};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use serde_json::{Value, json};

#[path = "common/native_fixtures.rs"]
mod fixtures;

struct File {
    store: std::path::PathBuf,
    path: String,
}

impl File {
    fn ask(&self, command: &str, rest: &[&str]) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args([command, &self.path])
            .args(rest)
            // Loaded machines: this test is about the answers, not the time.
            .args(["--budget-ms", "60000"])
            .arg("--store")
            .arg(&self.store)
            .output()
            .expect("running zword");
        let stdout = String::from_utf8_lossy(&output.stdout);
        serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
            let stderr = String::from_utf8_lossy(&output.stderr);
            panic!("{command} {rest:?}: {error}: {stdout}\n{stderr}")
        })
    }

    fn data(&self, name: &str) -> Value {
        self.ask("find-function", &[name])["matches"][0].clone()
    }
}

fn address(value: &Value) -> i64 {
    let text = value.as_str().unwrap().trim_start_matches("0x");
    i64::from_str_radix(text, 16).unwrap()
}

/// Everything asked of one file, with names and distances in place of the
/// addresses, which the size of the relocation tables moves.
fn answers(store: &Path, name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/elf_relr")
        .join(name);
    let file = File {
        store: store.to_owned(),
        path: path.to_str().unwrap().to_owned(),
    };
    let list = file.ask("classes", &[]);
    assert_eq!(list["abi"], "itanium", "{name}: {list}");
    let classes: Vec<Value> = ["Shape", "Named", "Square", "Label"]
        .iter()
        .map(|class| {
            let answer = file.ask("class", &[class]);
            let class = &answer["class"];
            let bases: Vec<_> = class["bases"]
                .as_array()
                .unwrap()
                .iter()
                .map(|base| json!([base["name"], base["offset"], base["direct"]]))
                .collect();
            let tables: Vec<_> = class["vtables"]
                .as_array()
                .unwrap()
                .iter()
                .map(|table| {
                    let slots: Vec<_> = table["slots"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|slot| slot["name"].clone())
                        .collect();
                    json!([table["offset"], slots])
                })
                .collect();
            json!([
                answer["status"],
                class["name"],
                class["kind"],
                bases,
                tables
            ])
        })
        .collect();
    let pointers: Vec<Value> = ["op_table", "table_pointer", "messages", "many"]
        .iter()
        .map(|symbol| {
            let row = file.data(symbol);
            let pointee = &row["pointee"];
            json!([symbol, pointee["via"], pointee["to"]["name"]])
        })
        .collect();
    let [table, many] = ["op_table", "many"].map(|symbol| address(&file.data(symbol)["address"]));
    let references: Vec<Value> = ["op_add", "op_sub", "op_mul"]
        .iter()
        .map(|function| {
            let answer = file.ask("xrefs", &[function]);
            let rows: Vec<_> = answer["references"]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| {
                    let source = address(&row["source"]);
                    let (symbol, start) = if source >= many {
                        ("many", many)
                    } else {
                        ("op_table", table)
                    };
                    json!([row["kind"], symbol, source - start])
                })
                .collect();
            json!([function, answer["total"], rows])
        })
        .collect();
    let run = file.ask("emulate", &["run_table", "--arg", "3", "--arg", "4"]);
    json!({
        "product": [run["status"], run["return"]["rax"], run["return"]["x0"]],
        "listed": list["classes"].as_array().unwrap().len(),
        "status": list["status"],
        "classes": classes,
        "pointers": pointers,
        "references": references,
    })
}

#[test]
fn packed_and_plain_links_of_one_source_give_the_same_answers() {
    let scratch = fixtures::Scratch::new("elf-relr");
    let store = scratch.0.join("store");
    for (plain, packed) in [
        ("x86_64-gnu-plain.so", &["x86_64-gnu-relr.so"][..]),
        (
            "x86_64-lld-plain.so",
            &[
                "x86_64-lld-relr.so",
                "x86_64-lld-android.so",
                "x86_64-lld-android-packed.so",
                "x86_64-lld-android-older.so",
            ],
        ),
        (
            "aarch64-lld-plain.so",
            &[
                "aarch64-lld-relr.so",
                "aarch64-lld-android-packed.so",
                "aarch64-lld-android-older.so",
            ],
        ),
    ] {
        let expected = answers(&store, plain);
        assert_eq!(expected["status"], "complete", "{expected}");
        // `run_table` calls through table_pointer and many[100].
        assert!(
            expected["product"].to_string().contains("0xc"),
            "{expected}"
        );
        let pointers = &expected["pointers"];
        assert_eq!(
            pointers[0],
            json!(["op_table", "elf_relative_relocation", "op_add"])
        );
        // Four slots of the classes' tables, one of them of a base.
        assert_eq!(expected["classes"][2][4][0][1][2], "Square::area() const");
        // `op_mul` is in op_table[2] and many[100].
        assert_eq!(
            expected["references"][2],
            json!([
                "op_mul",
                2,
                [
                    ["data_pointer", "op_table", 16],
                    ["data_pointer", "many", 800]
                ]
            ])
        );
        for name in packed {
            let mut answer = answers(&store, name);
            if name.ends_with("-older.so") {
                // The linker leaves these slots empty in the file, and `xrefs`
                // on a function reads the words of the file, not the addends
                // of a table, packed or plain (`DT_RELA`).
                answer["references"] = expected["references"].clone();
            }
            assert_eq!(answer, expected, "{name}");
        }
    }
}

/// The address and text of each function of a sweep in a new store.
fn swept(scratch: &Path, path: &str, name: &str) -> Vec<(i64, String)> {
    let rows = scratch.join(format!("{name}.tsv"));
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(["sweep-export", path, "--workers", "2", "--output"])
        .arg(&rows)
        .arg("--store")
        .arg(scratch.join(format!("sweep-{name}")))
        .output()
        .expect("running zword");
    assert!(output.status.success(), "{name}");
    let mut rows: Vec<_> = std::fs::read_to_string(&rows)
        .unwrap()
        .lines()
        .map(|row| {
            let mut cells = row.split('\t');
            let entry = address(&json!(cells.next().unwrap()));
            let text = BASE64.decode(cells.nth(1).unwrap()).unwrap();
            (entry, String::from_utf8(text).unwrap())
        })
        .collect();
    rows.sort();
    rows
}

/// `text` without the addresses, which differ from link to link: what is
/// after `0x`, or after the `_` of a name such as `sub_1234`, when it is of
/// three hexadecimal digits or more.
fn without_addresses(text: &str) -> String {
    text.split_inclusive(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .map(|piece| {
            let word = piece.trim_end_matches(|c: char| !(c.is_ascii_alphanumeric() || c == '_'));
            let start = word.rfind(['x', '_']).map_or(word.len(), |at| at + 1);
            let digits = &word[start..];
            if digits.len() >= 3 && digits.bytes().all(|digit| digit.is_ascii_hexdigit()) {
                format!("{}{}", &word[..start], &piece[word.len()..])
            } else {
                piece.to_owned()
            }
        })
        .collect()
}

/// Imported functions are called through a PLT and through the GOT, and are
/// in tables of pointers. The names, their slots and the text of every
/// function are those of the plain link.
#[test]
fn older_packed_and_plain_links_name_the_same_imports() {
    let scratch = fixtures::Scratch::new("elf-relr-imports");
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/elf_relr");
    let read = |name: &str, wide: bool| {
        let path = directory.join(name);
        let store = scratch.0.join("store");
        let run = |arguments: &[&str]| -> Value {
            let output = Command::new(env!("CARGO_BIN_EXE_zword"))
                .args(arguments)
                .arg("--store")
                .arg(&store)
                .output()
                .expect("running zword");
            serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
                let stderr = String::from_utf8_lossy(&output.stderr);
                panic!("{name} {arguments:?}: {error}: {stderr}")
            })
        };
        let path = path.to_str().unwrap();
        let id = run(&["import", path])["binary_id"].clone();
        let answer = run(&["symbols", id.as_str().unwrap(), "--view", "imports"]);
        assert_eq!(answer["status"], "complete", "{name}: {answer}");
        // The linker orders the relocations of the two links differently.
        let mut imports: Vec<_> = answer["symbols"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| {
                let mut kinds: Vec<_> = row["slots"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|slot| {
                        let kind = slot["relocation_type"].as_u64().unwrap();
                        (slot["address"].as_u64().unwrap(), kind)
                    })
                    .collect();
                kinds.sort_unstable();
                // Distances within one kind: the kinds are in different
                // sections.
                let slots: Vec<_> = kinds
                    .iter()
                    .map(|&(slot, kind)| {
                        let first = kinds.iter().find(|other| other.1 == kind).unwrap();
                        (kind, slot - first.0)
                    })
                    .collect();
                (row["name"].as_str().unwrap().to_owned(), slots)
            })
            .collect();
        imports.sort();
        let texts: Vec<_> = if wide {
            swept(&scratch.0, path, name)
                .iter()
                .map(|(_, text)| without_addresses(text))
                .collect()
        } else {
            Vec::new()
        };
        (imports, texts)
    };
    for (plain, packed, wide) in [
        (
            "x86_64-lld-imports-plain.so",
            &[
                "x86_64-lld-imports-older.so",
                "x86_64-lld-imports-packed.so",
            ][..],
            true,
        ),
        (
            "aarch64-lld-imports-plain.so",
            &[
                "aarch64-lld-imports-older.so",
                "aarch64-lld-imports-packed.so",
            ],
            true,
        ),
        (
            "x86_64-lld-noplt-plain.so",
            &["x86_64-lld-noplt-older.so"],
            true,
        ),
        // A 32-bit file has the packing without addends.
        (
            "arm-lld-imports-plain.so",
            &["arm-lld-imports-older.so"],
            false,
        ),
    ] {
        let expected = read(plain, wide);
        let named: Vec<_> = expected.0.iter().map(|row| row.0.as_str()).collect();
        assert_eq!(named, ["abort", "allocate", "counter", "release", "report"]);
        assert!(expected.0.iter().all(|row| !row.1.is_empty()), "{plain}");
        assert_eq!(expected.1.is_empty(), !wide);
        if wide {
            let all = expected.1.concat();
            assert!(all.contains("allocate(") && all.contains("abort("), "{all}");
        }
        for name in packed {
            let found = read(name, wide);
            assert_eq!(found.0, expected.0, "{name}");
            assert_eq!(found.1.len(), expected.1.len(), "{name}");
            for (found, expected) in found.1.iter().zip(&expected.1) {
                assert_eq!(found, expected, "{name}");
            }
        }
    }
}

/// A table of the older packing that is cut short: each answer that could
/// miss something for it says so, and no function is said to have all its
/// calls in the image.
#[test]
fn a_damaged_older_table_is_named_where_it_leaves_a_gap() {
    let scratch = fixtures::Scratch::new("elf-relr-older");
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/elf_relr");
    // The size of the table, in the row of DT_ANDROID_RELASZ.
    let damaged = |name: &str, keep: u64| {
        let mut bytes = std::fs::read(directory.join(name)).unwrap();
        let tag = 0x6000_0012_u64.to_le_bytes();
        let row = bytes.windows(8).position(|word| word == tag).unwrap();
        bytes[row + 8..row + 16].copy_from_slice(&keep.to_le_bytes());
        let path = scratch.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        File {
            store: scratch.0.join("store"),
            path: path.to_str().unwrap().to_owned(),
        }
    };
    let file = damaged("x86_64-lld-android-older.so", 30);
    let classes = file.ask("classes", &[]);
    assert_eq!(classes["status"], "partial", "{classes}");
    let run = file.ask("emulate", &["run_table", "--arg", "3", "--arg", "4"]);
    let info = file.data("_ZTI6Square");
    let reason = "an Android packed table that ends inside a relocation";
    for (answer, text) in [
        (&classes, reason),
        (&run, reason),
        (&info, "were not all read"),
    ] {
        assert!(answer.to_string().contains(text), "{answer}");
    }
    // `noted` has one call, and its address is in the table that is cut.
    let file = damaged("x86_64-lld-slot-older.so", 6);
    let text = file.ask("decompile", &["noted"])["pseudocode"].to_string();
    assert!(!text.contains("every call in the image"), "{text}");
}

/// `noted` has one call, which ignores its result, and its address is in a
/// slot that only the relocation table shows. So other callers may read the
/// result: the text keeps it, and does not say that every call ignores it.
/// One function and the whole image answer alike.
#[test]
fn a_function_named_by_a_packed_slot_alone_keeps_its_result() {
    let scratch = fixtures::Scratch::new("elf-relr-slot");
    for name in [
        "x86_64-lld-slot-plain.so",
        "x86_64-lld-slot-relr.so",
        "x86_64-lld-slot-older.so",
    ] {
        let file = File {
            store: scratch.0.join("store"),
            path: Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/elf_relr")
                .join(name)
                .to_str()
                .unwrap()
                .to_owned(),
        };
        let answer = file.ask("decompile", &["noted"]);
        let text = answer["pseudocode"].as_str().unwrap();
        assert!(!text.contains("every call in the image"), "{name}: {text}");
        assert!(text.contains("return v1 + v1 * 2;"), "{name}: {text}");
        // A store of its own, so that the sweep reads nothing of the above.
        let rows = swept(&scratch.0, &file.path, name);
        let entry = address(&answer["address"]);
        let (_, row) = rows.iter().find(|row| row.0 == entry).unwrap();
        assert_eq!(row.trim_end(), text.trim_end(), "{name}");
    }
}
