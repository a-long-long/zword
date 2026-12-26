//! A PE image with more import slots than releases up to 0.2.4 read (8,192)
//! keeps the names of its imports (PR #65): a call through a slot is named,
//! a function ends at an import that does not return, and a sweep and a
//! one-function command answer alike.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use fixture::{Body, Library, image, kernel32, libraries};
use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "pe_import_fixture.rs"]
mod fixture;

struct Store(PathBuf);

impl Store {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("zword-pe-large-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(root.join("state")).unwrap();
        Self(root)
    }

    fn run(&self, args: &[&str]) -> Value {
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(args)
            .args(["--store", self.0.join("store").to_str().unwrap()])
            .env("ZWORD_STATE_DIR", self.0.join("state"))
            .answer()
            .expect("running zword");
        let stdout = String::from_utf8_lossy(&output.stdout);
        serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
            panic!(
                "zword {args:?}: {error}: {stdout}{}",
                String::from_utf8_lossy(&output.stderr)
            )
        })
    }

    fn import(&self, bytes: &[u8]) -> String {
        let path = self.0.join("input.bin");
        fs::write(&path, bytes).unwrap();
        let imported = self.run(&["import", path.to_str().unwrap()]);
        imported["binary_id"].as_str().unwrap().to_owned()
    }

    fn text(&self, id: &str, address: &str, artifact: &str) -> String {
        let page = self.run(&[
            "read-decompilation",
            id,
            address,
            artifact,
            "--limit",
            "128",
        ]);
        let lines = page["lines"].as_array().unwrap_or_else(|| panic!("{page}"));
        lines
            .iter()
            .map(|line| line["text"].as_str().unwrap())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn decompile(&self, id: &str, address: &str) -> (String, String) {
        let answer = self.run(&[
            "decompile",
            id,
            address,
            "--detail",
            "full",
            "--budget-ms",
            "600000",
        ]);
        let artifact = answer["decompilation"]["artifact_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{answer}"));
        (
            answer["status"].as_str().unwrap().to_owned(),
            self.text(id, address, artifact),
        )
    }

    /// The status and text of every function of a new sweep.
    fn sweep(&self, id: &str) -> BTreeMap<String, (String, String)> {
        let plan = self.run(&["sweep-prepare", id]);
        let sweep = plan["sweep_id"].as_str().unwrap();
        let done = self.run(&["sweep-run", id, sweep, "--all", "--workers", "2"]);
        assert_eq!(done["progress"]["pending"], 0, "{done}");
        let page = self.run(&["sweep-page", id, sweep, "--limit", "128"]);
        page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| {
                let row = &entry["result"];
                let address = match &row["address"] {
                    Value::String(text) => text.clone(),
                    number => format!("{:#x}", number.as_u64().unwrap()),
                };
                let artifact = row["decompilation_artifact_id"].as_str().unwrap();
                let text = self.text(id, &address, artifact);
                (address, (row["status"].as_str().unwrap().to_owned(), text))
            })
            .collect()
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(Path::new(&self.0));
    }
}

fn large(count: usize, spread: usize, delay: bool) -> Vec<Library> {
    let mut all = libraries(count, spread, delay, false);
    all.push(kernel32());
    all
}

#[test]
fn imports_of_a_large_image_are_named_everywhere() {
    for wide in [true, false] {
        for (count, spread, delay) in [(8_190, 3, false), (8_191, 3, false), (50_000, 60, true)] {
            let all = large(count, spread, delay);
            let functions = [
                (Body::Call, count),
                (Body::CallLast, count + 1),
                (Body::Call, 5),
            ];
            let image = image(wide, &all, &functions);
            let store = Store::new(&format!("named-{wide}-{count}"));
            let id = store.import(&image.bytes);
            let at = |index: usize| format!("{:#x}", image.functions[index]);

            let swept = store.sweep(&id);
            assert_eq!(swept.len(), 4, "{:?}", swept.keys());
            for (address, answer) in &swept {
                assert_eq!(*answer, store.decompile(&id, address), "{wide} {count}");
            }
            let (status, text) = &swept[&at(0)];
            assert!(text.contains("Sleep(1)"), "{wide} {count}\n{text}");
            assert_eq!(status, "complete", "{text}");
            let (status, text) = &swept[&at(1)];
            assert!(text.contains("ExitProcess("), "{wide} {count}\n{text}");
            assert_eq!(status, "complete", "{text}");
            let (_, text) = &swept[&at(2)];
            assert!(text.contains("Import000005("), "{wide} {count}\n{text}");

            let found = store.run(&["find-function", &id, "ExitProcess"]);
            assert_eq!(found["total"], 1, "{found}");
            let callees = store.run(&["callees", &id, &at(1)]);
            assert_eq!(callees["callees"][0]["name"], "ExitProcess", "{callees}");
            assert_eq!(callees["callees"][0]["import"], true, "{callees}");
        }
    }
}

/// With a library entry that cannot be read, the rest is named, and no
/// answer says that the lost import is none.
#[test]
fn an_unreadable_part_of_a_large_table_is_stated() {
    for wide in [true, false] {
        let all = large(9_000, 1, false);
        let mut image = image(wide, &all, &[(Body::Call, 9_000), (Body::Call, 5)]);
        // The library name of KERNEL32.dll.
        let at = image.descriptors[0] + 20 + 12;
        image.bytes[at..at + 4].copy_from_slice(&0x7000_0000_u32.to_le_bytes());
        let store = Store::new(&format!("damaged-{wide}"));
        let id = store.import(&image.bytes);
        let at = |index: usize| format!("{:#x}", image.functions[index]);

        let swept = store.sweep(&id);
        for (address, answer) in &swept {
            assert_eq!(*answer, store.decompile(&id, address), "{wide}");
        }
        assert_eq!(swept[&at(0)].0, "partial");
        assert!(swept[&at(1)].1.contains("Import000005("));

        let answer = store.run(&["decompile", &id, &at(0), "--detail", "full"]);
        assert!(
            answer["graph"]["unread_imports"]
                .to_string()
                .contains("not in the readable part of the import table"),
            "{answer}"
        );
        let callees = store.run(&["callees", &id, &at(0)]);
        let note = callees["callees"][0]["note"].as_str().unwrap_or_default();
        assert!(note.contains("may be an import"), "{callees}");
        let found = store.run(&["find-function", &id, "ExitProcess"]);
        assert_eq!(found["total"], 0, "{found}");
        assert_eq!(found["status"], "partial", "{found}");
        assert!(found.to_string().contains("not evidence"), "{found}");
    }
}

/// `find-function` says that the import table could not be read only of an
/// image whose table was not, and that no import has the name only of one
/// whose table was read or that has none.
#[test]
fn a_name_is_said_to_be_absent_only_when_the_imports_were_read() {
    const ABSENT: &str = "No function, import, or named address has this name.";
    for wide in [true, false] {
        let small = [kernel32()];
        for (name, libraries, damaged) in [
            ("intact", &small[..], false),
            ("none", &[][..], false),
            ("damaged", &small[..], true),
        ] {
            let mut image = image(wide, libraries, &[]);
            // The code is the entry function alone, so the index is complete.
            let section = 0x98 + if wide { 240 } else { 224 };
            let code = if wide { 9_u32 } else { 1 };
            image.bytes[section + 8..section + 12].copy_from_slice(&code.to_le_bytes());
            if damaged {
                let at = image.descriptors[0] + 12;
                image.bytes[at..at + 4].copy_from_slice(&0x7000_0000_u32.to_le_bytes());
            }
            let store = Store::new(&format!("absent-{wide}-{name}"));
            let id = store.import(&image.bytes);
            let found = store.run(&["find-function", &id, "CreateFileW"]);
            assert_eq!(found["total"], 0, "{found}");
            assert_eq!(found["status"], "complete", "{wide} {name}: {found}");
            let note = found["note"].as_str().unwrap();
            assert_eq!(note == ABSENT, !damaged, "{wide} {name}: {note}");
            assert_eq!(
                note.contains("import table could not be read"),
                damaged,
                "{wide} {name}: {note}"
            );
        }
    }
}

/// A sweep of a large image keeps answering when its input leaves the store:
/// each command is a process that never saw the input.
#[test]
fn a_store_without_the_input_still_answers() {
    for wide in [true, false] {
        let image = image(wide, &large(8_200, 3, false), &[(Body::Call, 8_200)]);
        let store = Store::new(&format!("detached-{wide}"));
        let id = store.import(&image.bytes);
        let swept = store.sweep(&id);
        let address = format!("{:#x}", image.functions[0]);
        let before = store.run(&["read", &id, &address]);
        let plan = store.run(&["sweep-prepare", &id]);
        let object = store
            .0
            .join("store/objects/sha256")
            .join(&id[..2])
            .join(&id);
        for name in ["input.bin", "input.bin.verify"] {
            let _ = fs::remove_file(object.join(name));
        }
        let after = store.run(&["read", &id, &address]);
        assert_eq!(after, before, "{wide}");
        assert_eq!(after["graph"], before["graph"]);
        let saved = store.run(&["decompile-id", &id, "--address", &address]);
        let artifact = saved["artifact_id"]
            .as_str()
            .unwrap_or_else(|| panic!("{saved}"));
        assert_eq!(saved["note"], Value::Null, "{saved}");
        assert_eq!(store.text(&id, &address, artifact), swept[&address].1);
        let again = store.run(&["sweep-prepare", &id]);
        assert_eq!(again["sweep_id"], plan["sweep_id"], "{again}");
    }
}
