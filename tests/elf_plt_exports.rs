//! PLT calls of an ELF shared object to its own exports (issue #25).
//!
//! The fixtures under `tests/fixtures/elf_plt` are built from the issue's
//! reproduction: `obj_new` calls `obj_release` and `obj_rename` jumps to it,
//! both through the PLT stub whose `JUMP_SLOT` relocation names
//! `obj_release`, which the library itself defines. Before the fix the call
//! printed as `sub_<stub>(...)` and `callers obj_release` answered 0.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const FILES: [&str; 2] = ["libplt-gcc-O2.x64.so", "libplt-clang-O2.a64.so"];

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/elf_plt")
        .join(name)
}

fn zword(scratch: &fixtures::Scratch, arguments: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(arguments)
        .arg("--store")
        .arg(scratch.0.join("store"))
        .answer()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

fn answer(scratch: &fixtures::Scratch, command: &str, file: &str, subject: &str) -> Value {
    let path = fixture(file);
    let answer = zword(scratch, &[command, path.to_str().unwrap(), subject]);
    serde_json::from_str(&answer).expect("JSON output")
}

/// A call through the PLT takes what the declaration of the library's own
/// function says. A declaration with the name of an import says nothing about
/// the import.
#[test]
fn a_plt_call_is_compared_with_the_declaration_of_the_librarys_own_function() {
    for file in FILES {
        let scratch = fixtures::Scratch::new(&format!("plt-declared-{file}"));
        let path = fixture(file);
        let path = path.to_str().unwrap();
        let address = |name: &str| answer(&scratch, "decompile", file, name)["address"].clone();
        let declare = |name: &str, declaration: &str| {
            let address = address(name);
            let address = address.as_str().unwrap();
            let apply = ["types-apply", path, "--address", address];
            let applied = zword(
                &scratch,
                &[&apply[..], &["--signature", declaration]].concat(),
            );
            let applied: Value = serde_json::from_str(&applied).expect("JSON output");
            assert_eq!(applied["stored"], true, "{file}: {applied}");
        };
        let caller = |status: &str| {
            let reply = answer(&scratch, "decompile", file, "obj_new");
            assert_eq!(reply["status"], status, "{file}: {reply}");
            reply["pseudocode"].as_str().unwrap().to_owned()
        };
        let inferred = " obj_release(v1) /* arguments inferred */;";
        assert!(caller("complete").contains(inferred), "{file}");

        declare("obj_release", "void obj_release(void *o)");
        let text = caller("complete");
        assert!(text.contains(" obj_release(v1);"), "{file}:\n{text}");

        // The code ends in a jump to `free`, which could read `why`.
        declare("obj_release", "void obj_release(void *o, long why)");
        let text = caller("partial");
        assert!(text.contains(inferred), "{file}:\n{text}");

        declare("obj_release", "void obj_release(void)");
        let text = caller("complete");
        assert!(text.contains(" obj_release();"), "{file}:\n{text}");

        let strdup = |text: &str| {
            let line = text.lines().find(|line| line.contains("strdup("));
            line.unwrap().to_owned()
        };
        declare("obj_rename", "void strdup(void)");
        assert_eq!(strdup(&caller("complete")), strdup(&text), "{file}");
    }
}

/// The call prints under the symbol's name, like the imports beside it, and
/// the graph carries the evidence: the stub, its slot, the symbol and where
/// the library defines it, and that another definition may answer.
#[test]
fn a_plt_call_of_the_librarys_own_export_is_named() {
    for file in FILES {
        let scratch = fixtures::Scratch::new(&format!("plt-name-{file}"));
        let obj_new = answer(&scratch, "decompile", file, "obj_new");
        let text = obj_new["pseudocode"].as_str().expect("pseudocode");
        assert!(text.contains("    obj_release(v1)"), "{file}:\n{text}");
        assert!(
            text.contains("malloc(0x10)") && text.contains("strdup("),
            "{file}:\n{text}"
        );
        assert!(!text.contains("sub_"), "{file}:\n{text}");
        // The tail jump of obj_rename goes through the same stub.
        let obj_rename = answer(&scratch, "decompile", file, "obj_rename");
        let text = obj_rename["pseudocode"].as_str().expect("pseudocode");
        assert!(text.contains("void obj_rename("), "{file}:\n{text}");
        assert!(
            text.contains("obj_release(") && text.contains("/* tail call */"),
            "{file}:\n{text}"
        );
        assert!(!text.contains("sub_"), "{file}:\n{text}");

        let definition = answer(&scratch, "decompile", file, "obj_release")["address"]
            .as_str()
            .unwrap()
            .to_owned();
        let graph = zword(
            &scratch,
            &[
                "read",
                obj_new["binary_id"].as_str().unwrap(),
                obj_new["address"].as_str().unwrap(),
                "--artifact-id",
                obj_new["decompilation"]["graph_artifact_id"]
                    .as_str()
                    .unwrap(),
            ],
        );
        let graph: Value = serde_json::from_str(&graph).expect("JSON output");
        let warnings: Vec<&str> = graph["warnings"]
            .as_array()
            .expect("graph warnings")
            .iter()
            .filter_map(Value::as_str)
            .collect();
        let expected = format!(
            ", bound to the symbol obj_release, which this image defines at {definition}; the \
             call is a call to the symbol: another object's definition may answer it at run time"
        );
        assert!(
            warnings.iter().any(|warning| {
                warning.starts_with("plt export: stub 0x")
                    && warning.contains(" jumps through slot 0x")
                    && warning.ends_with(&expected)
            }),
            "{file}: {warnings:?}"
        );
        // Evidence about a callee does not make the function partial.
        assert_eq!(obj_new["status"], "complete", "{file}: {obj_new}");
    }
}

/// `callers`, `xrefs` and `callees` attach the call sites to the export,
/// say that they go through the PLT, and word the evidence as a call to the
/// symbol.
#[test]
fn callers_xrefs_and_callees_follow_the_plt_stub_to_the_export() {
    for file in FILES {
        let scratch = fixtures::Scratch::new(&format!("plt-refs-{file}"));
        let callers = answer(&scratch, "callers", file, "obj_release");
        assert_eq!(callers["total"], 2, "{file}: {callers}");
        let rows = callers["callers"].as_array().expect("callers");
        let row = |name: &str| {
            rows.iter()
                .find(|row| row["name"] == name)
                .unwrap_or_else(|| panic!("{file}: no caller {name}: {callers}"))
        };
        assert_eq!(row("obj_new")["via"], "call_through_plt", "{file}");
        assert_eq!(row("obj_rename")["via"], "jump_through_plt", "{file}");
        let plt = &callers["plt"];
        assert_eq!(plt["symbol"], "obj_release", "{file}: {callers}");
        assert_eq!(plt["interposable"], true, "{file}: {callers}");
        let stub = plt["stubs"][0]["stub"].as_str().expect("the stub");
        assert_eq!(row("obj_new")["plt_stub"], stub, "{file}");
        assert_eq!(row("obj_rename")["plt_stub"], stub, "{file}");
        assert!(
            plt["note"].as_str().is_some_and(|note| note
                .contains("these are calls to the symbol, not provably to this definition")),
            "{file}: {callers}"
        );
        // Asked at the stub, the answer is the stub's callers, as before.
        let at_stub = answer(&scratch, "callers", file, stub);
        assert_eq!(at_stub["total"], 2, "{file}: {at_stub}");
        assert!(at_stub.get("plt").is_none(), "{file}: {at_stub}");

        let xrefs = answer(&scratch, "xrefs", file, "obj_release");
        assert_eq!(xrefs["total"], 2, "{file}: {xrefs}");
        for reference in xrefs["references"].as_array().expect("references") {
            assert_eq!(reference["target"], stub, "{file}: {xrefs}");
            assert_eq!(reference["through_plt"]["stub"], stub, "{file}: {xrefs}");
        }
        assert_eq!(xrefs["plt"]["symbol"], "obj_release", "{file}: {xrefs}");

        let callees = answer(&scratch, "callees", file, "obj_new");
        let own = callees["callees"]
            .as_array()
            .expect("callees")
            .iter()
            .find(|row| row["address"] == stub)
            .unwrap_or_else(|| panic!("{file}: the stub is not a callee: {callees}"));
        assert_eq!(own["name"], "obj_release@plt", "{file}: {callees}");
        assert_eq!(own["via"], "call", "{file}: {callees}");
        assert_eq!(
            own["plt_stub_of"]["name"], "obj_release",
            "{file}: {callees}"
        );
        assert_eq!(
            own["plt_stub_of"]["address"], callers["subject"]["function"]["address"],
            "{file}: {callees}"
        );
        assert_eq!(
            own["plt_stub_of"]["interposable"], true,
            "{file}: {callees}"
        );
        // A function nothing calls through the PLT has no such section.
        let none = answer(&scratch, "callers", file, "obj_new");
        assert!(none.get("plt").is_none(), "{file}: {none}");
    }
}

/// A whole-image sweep prints the same names.
#[test]
fn sweep_rows_name_the_call() {
    use base64::Engine as _;
    for file in FILES {
        let scratch = fixtures::Scratch::new(&format!("plt-sweep-{file}"));
        let address = answer(&scratch, "decompile", file, "obj_new")["address"]
            .as_str()
            .unwrap()
            .to_owned();
        let export = scratch.0.join("export.tsv");
        zword(
            &scratch,
            &[
                "sweep-export",
                fixture(file).to_str().unwrap(),
                "--output",
                export.to_str().unwrap(),
                "--workers",
                "1",
            ],
        );
        let rows = std::fs::read_to_string(&export).unwrap();
        let row: Vec<&str> = rows
            .lines()
            .map(|line| line.split('\t').collect::<Vec<_>>())
            .find(|row| row[0] == address)
            .unwrap_or_else(|| panic!("{file}: no row for {address}"));
        let text = base64::engine::general_purpose::STANDARD
            .decode(row[2])
            .unwrap();
        let text = String::from_utf8(text).unwrap();
        assert!(text.contains("obj_release(v1)"), "{file}:\n{text}");
        assert!(!text.contains("sub_"), "{file}:\n{text}");
    }
}
