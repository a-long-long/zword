//! User-defined function starts through the `zword` binary (issue #22):
//! define-function, its batch form, remove-function-definition, and what
//! function-at, decompile, the function index and sweeps then report.
//!
//! The fixtures are stripped (fixtures/function_definitions/README.md):
//! nothing in them names `hidden_square`, whose start is 0x200110 in
//! hidden.elf and 0x1000002ec in hidden.macho (llvm-objdump-18 before
//! stripping). Every command runs in a new process, so what a later
//! command sees was read back from the store.

use std::{path::Path, process::Command};

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const ELF: &[u8] = include_bytes!("fixtures/function_definitions/hidden.elf");
const MACHO: &[u8] = include_bytes!("fixtures/function_definitions/hidden.macho");

/// Run one command against `store`: its exit success and the last JSON
/// document it printed.
fn zword(store: &Path, args: &[&str]) -> (bool, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .arg("--store")
        .arg(store)
        .answer()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let last = stdout.lines().last().unwrap_or_default();
    let value = serde_json::from_str(last).unwrap_or_else(|error| {
        panic!(
            "{args:?} printed invalid JSON ({error}): {stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.success(), value)
}

fn ok(store: &Path, args: &[&str]) -> Value {
    let (success, value) = zword(store, args);
    assert!(success, "{args:?} failed: {value}");
    value
}

fn refused(store: &Path, args: &[&str]) -> Value {
    let (success, value) = zword(store, args);
    assert!(!success, "{args:?} succeeded: {value}");
    value
}

/// The function function-at reports as starting at `address`, if any.
fn start_at(store: &Path, path: &str, address: &str) -> Option<Value> {
    let found = ok(store, &["function-at", path, address, "--detail", "full"]);
    (found["match"] == "entry" && found["function"]["address"] == address)
        .then(|| found["function"].clone())
}

/// What one fixture defines, refuses and decompiles.
struct Case {
    name: &'static str,
    bytes: &'static [u8],
    hidden: &'static str,
    /// A start that is already a function (the entry).
    known: &'static str,
    /// Addresses refused, with a word of the reason.
    invalid: &'static [(&'static str, &'static str)],
    /// Text the pseudocode of hidden_square holds.
    pseudocode: &'static str,
}

const CASES: [Case; 2] = [
    Case {
        name: "elf",
        bytes: ELF,
        hidden: "0x200110",
        known: "0x200100",
        invalid: &[
            // Inside `leal 0x1(%rdi), %eax` (0x2000f0..0x2000f3) of add_one,
            // which discovery decodes through main's tail jump.
            ("0x2000f1", "inside the decoded instruction at 0x2000f0"),
            ("0x900000", "not inside an executable segment"),
            ("0xzz", "hexadecimal"),
        ],
        pseudocode: "7",
    },
    Case {
        name: "macho",
        bytes: MACHO,
        hidden: "0x1000002ec",
        known: "0x1000002e8",
        invalid: &[
            ("0x1000002ee", "not aligned"),
            // The Mach-O header is in the executable __TEXT segment but
            // outside its instruction sections.
            ("0x100000000", "outside the code discovery reads"),
            ("0x300000000", "not inside an executable segment"),
        ],
        pseudocode: "7",
    },
];

#[test]
fn a_defined_start_becomes_a_function_and_survives_new_processes() {
    for case in CASES {
        let scratch = fixtures::Scratch::new(&format!("define-{}", case.name));
        let path = fixtures::write(&scratch.0, case.bytes);
        let path = path.to_str().unwrap();
        let store = scratch.0.join("store");
        let name = case.name;

        // Discovery alone does not find the start.
        assert!(
            start_at(&store, path, case.hidden).is_none(),
            "{name}: discovery already finds {}",
            case.hidden
        );
        let before = ok(
            &store,
            &["function-at", path, case.known, "--detail", "full"],
        );
        let index_before = before["index"]["index_id"].clone();
        assert!(index_before.is_string(), "{name}: {before}");

        let defined = ok(
            &store,
            &[
                "define-function",
                path,
                "--address",
                case.hidden,
                "--name",
                "hidden_square",
            ],
        );
        assert_eq!(defined["status"], "applied", "{name}: {defined}");
        assert_eq!(defined["defined"], 1);
        let row = &defined["functions"][0];
        assert_eq!(row["address"], case.hidden, "{name}: {defined}");
        assert_eq!(row["outcome"], "defined");
        assert_eq!(row["provenance"], "user");
        assert_eq!(row["name"], "hidden_square");
        // Defining it again changes nothing.
        let again = ok(&store, &["define-function", path, "--address", case.hidden]);
        assert_eq!(again["status"], "unchanged", "{name}: {again}");

        // A new process sees the start, labelled as the user's, with the
        // name saved with it; the index was rebuilt.
        let function = start_at(&store, path, case.hidden)
            .unwrap_or_else(|| panic!("{name}: {} is not a function", case.hidden));
        assert_eq!(function["confidence"], "user", "{name}: {function}");
        assert!(
            function["evidence"]
                .as_array()
                .unwrap()
                .contains(&Value::from("user_definition")),
            "{name}: {function}"
        );
        let after = ok(
            &store,
            &["function-at", path, case.hidden, "--detail", "full"],
        );
        assert_ne!(after["index"]["index_id"], index_before, "{name}: {after}");
        assert_eq!(
            after["function"]["annotation"]["name"], "hidden_square",
            "{name}: {after}"
        );

        let decompiled = ok(&store, &["decompile", path, case.hidden]);
        assert_ne!(decompiled["status"], "unsupported", "{name}: {decompiled}");
        let text = decompiled["pseudocode"].as_str().unwrap_or_default();
        assert!(text.contains("hidden_square"), "{name}: {text}");
        assert!(text.contains(case.pseudocode), "{name}: {text}");

        // A sweep planned now includes the start, and functions finds it.
        let prepared = ok(&store, &["sweep-prepare", path]);
        assert!(
            prepared["user_definitions"].is_string(),
            "{name}: {prepared}"
        );
        let found = ok(&store, &["functions", path, "--address", case.hidden]);
        assert_eq!(found["total"], 1, "{name}: {found}");
        assert_eq!(found["sweep_id"], prepared["sweep_id"], "{name}: {found}");

        // The definitions are listed with the binary's annotations.
        let listed = ok(
            &store,
            &["annotations", path, "--kind", "function_definition"],
        );
        assert_eq!(listed["total"], 1, "{name}: {listed}");
        assert_eq!(listed["entries"][0]["key"], case.hidden, "{name}: {listed}");
        assert_eq!(listed["entries"][0]["by"], "user");

        // The generic annotate command cannot write a definition unchecked.
        let edits = format!(
            r#"[{{"kind":"function_definition","address":"{}","value":{{}}}}]"#,
            case.known
        );
        let sneaked = ok(&store, &["annotate", path, "--edits", &edits]);
        assert_eq!(sneaked["status"], "rejected", "{name}: {sneaked}");

        // Removal: the start is no longer a function, in a new process.
        let removed = ok(
            &store,
            &["remove-function-definition", path, "--address", case.hidden],
        );
        assert_eq!(removed["status"], "applied", "{name}: {removed}");
        assert_eq!(removed["removed"], 1);
        assert!(
            start_at(&store, path, case.hidden).is_none(),
            "{name}: {} is still a function after removal",
            case.hidden
        );
        let restored = ok(
            &store,
            &["function-at", path, case.known, "--detail", "full"],
        );
        assert_eq!(
            restored["index"]["index_id"], index_before,
            "{name}: {restored}"
        );
        let absent = ok(
            &store,
            &["remove-function-definition", path, "--address", case.hidden],
        );
        assert_eq!(absent["status"], "unchanged", "{name}: {absent}");
    }
}

#[test]
fn a_seeded_sweep_can_finish_by_id_after_the_definition_is_removed() {
    for case in CASES {
        let scratch = fixtures::Scratch::new(&format!("define-sweep-{}", case.name));
        let path = fixtures::write(&scratch.0, case.bytes);
        let path = path.to_str().unwrap();
        let store = scratch.0.join("store");
        let plain = ok(&store, &["sweep-prepare", path]);
        assert!(plain.get("user_definitions").is_none());
        ok(&store, &["define-function", path, "--address", case.hidden]);
        let prepared = ok(&store, &["sweep-prepare", path]);
        let id = prepared["binary_id"].as_str().unwrap();
        let sweep = prepared["sweep_id"].as_str().unwrap();
        assert_ne!(plain["sweep_id"], sweep);
        let digest = prepared["user_definitions"].as_str().unwrap();
        let count = prepared["candidate_count"].as_u64().unwrap();
        assert_eq!(plain["candidate_count"], count - 1);

        let slice = ok(&store, &["sweep-run", id, sweep, "--max-candidates", "1"]);
        assert_eq!(slice["processed_this_call"], 1);
        assert_eq!(slice["pending"], count - 1);
        assert_eq!(slice["user_definitions"], digest);
        ok(
            &store,
            &["remove-function-definition", id, "--address", case.hidden],
        );
        assert_eq!(ok(&store, &["sweep-prepare", id]), plain);
        let finished = ok(&store, &["sweep-run", id, sweep, "--all", "--workers", "1"]);
        assert_eq!(finished["stop_reason"], "finished", "{finished}");
        assert_eq!(finished["published"], count - 1);
        let progress = ok(&store, &["sweep-progress", id, sweep]);
        assert_eq!(progress["sweep_id"], sweep);
        assert_eq!(progress["user_definitions"], digest);
        assert_eq!(progress["pending"], 0);
        assert_eq!(progress["failed"], 0);
        assert_eq!(progress["unsupported"], 0);

        let page = ok(&store, &["sweep-page", id, sweep]);
        let hidden = u64::from_str_radix(&case.hidden[2..], 16).unwrap();
        let entry = page["entries"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["candidate"]["address"] == hidden)
            .unwrap();
        assert_eq!(entry["candidate"]["confidence"], "user");
        assert_eq!(entry["candidate"]["evidence"][0]["kind"], "user_definition");
        assert_eq!(entry["result"]["address"], hidden);
        assert!(entry["result"]["graph_artifact_id"].is_string(), "{entry}");
        assert!(
            entry["result"]["decompilation_artifact_id"].is_string(),
            "{entry}"
        );
    }
}

#[test]
fn invalid_starts_are_refused_one_by_one_and_the_batch_keeps_the_rest() {
    for case in CASES {
        let scratch = fixtures::Scratch::new(&format!("define-invalid-{}", case.name));
        let path = fixtures::write(&scratch.0, case.bytes);
        let path = path.to_str().unwrap();
        let store = scratch.0.join("store");
        let name = case.name;
        for (address, reason) in case.invalid {
            let reply = refused(&store, &["define-function", path, "--address", address]);
            assert_eq!(reply["status"], "failed", "{name} {address}: {reply}");
            assert_eq!(reply["defined"], 0);
            let message = reply["refused"][0]["reason"].as_str().unwrap();
            assert!(message.contains(reason), "{name} {address}: {message}");
        }
        // Nothing was saved by the refused requests.
        let listed = ok(
            &store,
            &["annotations", path, "--kind", "function_definition"],
        );
        assert_eq!(listed["total"], 0, "{name}: {listed}");

        // A batch: a tab-separated list with a comment, the hidden start,
        // the entry (already a function), a duplicate and the invalid ones.
        let mut list = String::from("# address\tname\n");
        list.push_str(&format!("{}\thidden_square\n", case.hidden));
        list.push_str(&format!("{}\n", case.known));
        list.push_str(&format!("{} again\n", case.hidden));
        for (address, _) in case.invalid {
            list.push_str(&format!("{address}\n"));
        }
        let file = scratch.0.join("starts.tsv");
        std::fs::write(&file, list).unwrap();
        let batch = ok(
            &store,
            &["define-function", path, "--from", file.to_str().unwrap()],
        );
        assert_eq!(batch["status"], "applied", "{name}: {batch}");
        assert_eq!(batch["defined"], 2, "{name}: {batch}");
        assert_eq!(
            batch["refused_count"],
            1 + case.invalid.len(),
            "{name}: {batch}"
        );
        assert!(
            batch["refused"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("listed twice"),
            "{name}: {batch}"
        );
        let known = &batch["functions"][1];
        assert_eq!(known["address"], case.known, "{name}: {batch}");
        assert_eq!(
            known["already_indexed"]["start"], case.known,
            "{name}: {batch}"
        );

        // JSON lists work too, and removal takes one.
        let json = scratch.0.join("starts.json");
        std::fs::write(
            &json,
            format!(r#"[{{"address":"{}"}},"{}"]"#, case.hidden, case.known),
        )
        .unwrap();
        let removed = ok(
            &store,
            &[
                "remove-function-definition",
                path,
                "--from",
                json.to_str().unwrap(),
            ],
        );
        assert_eq!(removed["removed"], 2, "{name}: {removed}");
    }
}

#[test]
fn a_start_inside_a_known_function_is_reported_as_a_conflict() {
    // (fixture, start of hidden_square, the function its inferred extent
    // fell in, an instruction of hidden_square after its first, and for
    // x86-64 an address inside its first instruction `imull %edi, %edi`).
    for (name, bytes, hidden, preceding, inner, inside) in [
        (
            "elf",
            ELF,
            "0x200110",
            "0x200100",
            "0x200113",
            Some("0x200111"),
        ),
        (
            "macho",
            MACHO,
            "0x1000002ec",
            "0x1000002e8",
            "0x1000002f0",
            None,
        ),
    ] {
        let scratch = fixtures::Scratch::new(&format!("define-conflict-{name}"));
        let path = fixtures::write(&scratch.0, bytes);
        let path = path.to_str().unwrap();
        let store = scratch.0.join("store");
        // Only main's inferred next-start extent held the hidden start: not
        // a conflict, and main now ends there.
        let first = ok(&store, &["define-function", path, "--address", hidden]);
        assert_eq!(first["conflict_count"], 0, "{name}: {first}");
        assert_eq!(
            first["functions"][0]["follows_function"]["start"], preceding,
            "{name}: {first}"
        );
        if let Some(inside) = inside {
            let reply = refused(&store, &["define-function", path, "--address", inside]);
            let reason = reply["refused"][0]["reason"].as_str().unwrap();
            assert!(
                reason.contains(&format!("inside the instruction at {hidden}")),
                "{name}: {reason}"
            );
        }
        // An instruction of the now indexed hidden_square: a conflict that
        // is reported, and the user's start wins for its address only.
        let reply = ok(&store, &["define-function", path, "--address", inner]);
        assert_eq!(reply["status"], "applied", "{name}: {reply}");
        assert_eq!(reply["conflict_count"], 1, "{name}: {reply}");
        let conflict = &reply["functions"][0]["inside_function"];
        assert_eq!(conflict["start"], hidden, "{name}: {reply}");
        assert_eq!(conflict["confidence"], "user", "{name}: {reply}");
        let user = start_at(&store, path, inner).expect("the defined start");
        assert_eq!(user["confidence"], "user");
        assert!(start_at(&store, path, hidden).is_some(), "{name}");
    }
}

#[test]
fn a_batch_over_the_limit_is_refused_before_anything_is_read() {
    let scratch = fixtures::Scratch::new("define-limit");
    let path = fixtures::write(&scratch.0, ELF);
    let path = path.to_str().unwrap();
    let store = scratch.0.join("store");
    let list: String = (0..4097)
        .map(|i| format!("0x{:x}\n", 0x200000 + i))
        .collect();
    let file = scratch.0.join("many.txt");
    std::fs::write(&file, list).unwrap();
    let reply = refused(
        &store,
        &["define-function", path, "--from", file.to_str().unwrap()],
    );
    assert_eq!(reply["status"], "error", "{reply}");
    assert!(
        reply["message"].as_str().unwrap().contains("1 to 4096"),
        "{reply}"
    );
}
