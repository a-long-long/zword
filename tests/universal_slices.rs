//! Universal Mach-O files through the `zword` binary: the default slice,
//! an explicitly named slice, the arm64e.x1 slice (analyzed with the arm64e
//! rules since sweep v147), and the exit status of a command that produced
//! nothing.
//!
//! `fixtures/universal/x1-universal.macho` has the slices of macOS 27
//! `/bin/ls`: x86_64 (0), arm64e (1) and arm64e.x1 (2, cpu_subtype
//! 0x8000000c). Its functions `_add_one`, `_twice` and `_main` are at
//! 0x100000388, 0x100000390 and 0x1000003a8 in the arm64 slices, from
//! `llvm-objdump-18 -d` and `llvm-nm-18` (fixtures/universal/README.md).

use std::{path::Path, process::Command};

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const UNIVERSAL: &[u8] = include_bytes!("fixtures/universal/x1-universal.macho");

/// Run one command against `store`: its exit success and the last JSON
/// document it printed (sweep commands print progress lines first).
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

/// A command that must exit non-zero; returns what it printed.
fn refused(store: &Path, args: &[&str]) -> Value {
    let (success, value) = zword(store, args);
    assert!(!success, "{args:?} succeeded: {value}");
    value
}

fn slice<'a>(selection: &'a Value, index: u64) -> &'a Value {
    selection["slices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["index"] == index)
        .unwrap_or_else(|| panic!("slice {index} missing from {selection}"))
}

#[test]
fn a_universal_binary_is_swept_through_its_default_slice() {
    let scratch = fixtures::Scratch::new("universal-sweep");
    let path = fixtures::write(&scratch.0, UNIVERSAL);
    let path = path.to_str().unwrap();
    let store = scratch.0.join("store");
    let output = scratch.0.join("functions.tsv");
    let export = ok(
        &store,
        &[
            "sweep-export",
            path,
            "--output",
            output.to_str().unwrap(),
            "--workers",
            "1",
        ],
    );
    let selection = &export["image_selection"];
    assert_eq!(selection["container"], "universal_macho", "{export}");
    assert_eq!(selection["selected_by"], "default");
    assert_eq!(selection["slice_index"], 1);
    assert_eq!(selection["architecture"], "arm64e");
    assert_eq!(selection["slice_count"], 3);
    assert_eq!(selection["binary_id"], export["binary_id"]);
    assert_eq!(slice(selection, 1)["analyzable"], "yes");
    assert_eq!(slice(selection, 0)["architecture"], "x86_64");
    assert_eq!(slice(selection, 0)["analyzable"], "not_checked");
    // The arm64e.x1 slice is analyzable now; arm64e stays the default and
    // x1 is listed without being opened.
    let x1 = slice(selection, 2);
    assert_eq!(x1["architecture"], "arm64e.x1");
    assert_eq!(x1["cpu_subtype"], "0x8000000c");
    assert_eq!(x1["analyzable"], "not_checked", "{x1}");
    assert!(x1["reason"].is_null(), "{x1}");
    assert!(
        selection["choose_another"]
            .as_str()
            .unwrap()
            .contains("macho-slice-select")
    );
    assert_ne!(export["status"], "failed", "{export}");
    assert!(export["candidate_count"].as_u64().unwrap() >= 3, "{export}");
    assert!(export["exported"].as_u64().unwrap() >= 3, "{export}");
    let rows = std::fs::read_to_string(&output).unwrap();
    for start in ["0x100000388", "0x100000390", "0x1000003a8"] {
        assert!(rows.contains(start), "{start} missing from\n{rows}");
    }

    // sweep-prepare given the same path names the same slice and sweep.
    let prepared = ok(&store, &["sweep-prepare", path]);
    assert_eq!(prepared["binary_id"], export["binary_id"]);
    assert_eq!(prepared["sweep_id"], export["sweep_id"]);
    assert_eq!(prepared["image_selection"]["architecture"], "arm64e");
    // functions finds the slice's sweep from the container's path.
    let found = ok(&store, &["functions", path, "--address", "0x100000390"]);
    assert_eq!(found["binary_id"], export["binary_id"], "{found}");
    assert_eq!(found["total"], 1, "{found}");
    assert_eq!(found["image_selection"]["slice_index"], 1);
}

#[test]
fn one_call_commands_take_the_default_or_the_named_slice() {
    let scratch = fixtures::Scratch::new("universal-onecall");
    let path = fixtures::write(&scratch.0, UNIVERSAL);
    let path = path.to_str().unwrap();
    let store = scratch.0.join("store");

    let default = ok(
        &store,
        &["decompile", path, "0x100000390", "--detail", "full"],
    );
    assert_eq!(default["image_selection"]["architecture"], "arm64e");
    assert_eq!(default["image_selection"]["selected_by"], "default");
    assert!(
        default["pseudocode"].as_str().unwrap().contains("add_one"),
        "{default}"
    );
    // The input record names the container the path was imported as.
    let container = default["image_selection"]["container_binary_id"].clone();
    assert_eq!(default["input"]["binary_id"], container, "{default}");
    assert_ne!(default["binary_id"], container);

    // decompile-at takes the same slice, by the path and by the ID.
    for target in [path, container.as_str().unwrap()] {
        let at = ok(&store, &["decompile-at", target, "0x100000390"]);
        assert_eq!(at["image_selection"]["slice_index"], 1, "{at}");
        assert_eq!(at["binary_id"], default["binary_id"], "{at}");
        assert!(at.to_string().contains("add_one"), "{at}");
    }

    let x86 = ok(&store, &["find-function", path, "--image", "0", "_main"]);
    assert_eq!(x86["image_selection"]["architecture"], "x86_64", "{x86}");
    assert_eq!(x86["image_selection"]["selected_by"], "request");
    assert_eq!(x86["image_selection"]["requested"], "0");

    // The container's binary ID selects the same default slice.
    let by_id = ok(
        &store,
        &["find-function", container.as_str().unwrap(), "_twice"],
    );
    assert_eq!(by_id["binary_id"], default["binary_id"], "{by_id}");

    // A named arm64e.x1 slice is analyzed. Its code is the arm64e slice's
    // (see fixtures/universal/README.md), and so is its pseudocode.
    let x1 = ok(
        &store,
        &[
            "decompile",
            path,
            "--image",
            "arm64e.x1",
            "0x100000390",
            "--detail",
            "full",
        ],
    );
    assert_eq!(x1["image_selection"]["architecture"], "arm64e.x1", "{x1}");
    assert_eq!(x1["image_selection"]["slice_index"], 2);
    assert_eq!(x1["image_selection"]["selected_by"], "request");
    assert_ne!(x1["binary_id"], default["binary_id"]);
    assert_eq!(x1["pseudocode"], default["pseudocode"], "{x1}");
    let selected = ok(
        &store,
        &["macho-slice-select", container.as_str().unwrap(), "2"],
    );
    assert_eq!(selected["binary_id"], x1["binary_id"], "{selected}");
    // A name no slice has lists the slices.
    let missing = refused(&store, &["decompile", path, "--image", "ppc", "_main"]);
    assert!(
        missing["message"]
            .as_str()
            .unwrap()
            .contains("0: x86_64, 1: arm64e, 2: arm64e.x1"),
        "{missing}"
    );
}

/// Rows that cannot be written while the sweep runs are read from the store
/// behind it, and standard error says why. Address, status and text of each row
/// are the same; the row of a function that was analyzed on its own names the
/// records of that analysis.
#[test]
fn an_export_says_why_it_reads_the_store() {
    let scratch = fixtures::Scratch::new("universal-export-reason");
    let path = fixtures::write(&scratch.0, UNIVERSAL);
    let path = path.to_str().unwrap();
    let export = |store: &str| {
        let output = scratch.0.join(format!("{store}.tsv"));
        let done = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(["sweep-export", path, "--workers", "1", "--output"])
            .arg(&output)
            .arg("--store")
            .arg(scratch.0.join(store))
            .answer()
            .expect("running zword");
        assert!(done.status.success(), "{done:?}");
        let events = String::from_utf8(done.stderr).unwrap();
        let mut events = events
            .lines()
            .filter_map(|line| serde_json::from_str::<Value>(line).ok())
            .filter(|event| event["event"] == "export_from_store");
        let reason = events
            .next()
            .map(|event| event["reason"].as_str().unwrap().to_owned());
        (std::fs::read_to_string(output).unwrap(), reason)
    };
    let (rows, reason) = export("fresh");
    assert_eq!(reason, None);
    // One function analyzed on its own before the sweep.
    ok(
        &scratch.0.join("asked"),
        &["decompile-at", path, "0x100000390"],
    );
    let (asked, reason) = export("asked");
    let texts = |rows: &str| -> Vec<Vec<String>> {
        rows.lines()
            .map(|row| row.split('\t').take(3).map(str::to_owned).collect())
            .collect()
    };
    assert_eq!(texts(&rows).len(), 3, "{rows}");
    assert_eq!(texts(&asked), texts(&rows));
    let reason = reason.expect("a reason");
    assert!(reason.contains("analyzed one by one"), "{reason}");
}

/// Slice `index` of the fixture as a thin file (`lipo -thin`): its fat
/// entry gives offset and size, big-endian.
fn thin_slice(index: usize) -> &'static [u8] {
    let entry = 8 + index * 20;
    let word = |at: usize| u32::from_be_bytes(UNIVERSAL[at..at + 4].try_into().unwrap()) as usize;
    let (offset, size) = (word(entry + 8), word(entry + 12));
    &UNIVERSAL[offset..offset + size]
}

#[test]
fn a_thin_arm64e_x1_image_is_swept_like_its_arm64e_twin() {
    let scratch = fixtures::Scratch::new("universal-thin-x1");
    let x1 = thin_slice(2);
    assert_eq!(
        u32::from_le_bytes(x1[8..12].try_into().unwrap()),
        0x8000_000c
    );
    let arm64e = thin_slice(1);
    assert_eq!(
        u32::from_le_bytes(arm64e[8..12].try_into().unwrap()),
        0x8000_0002
    );
    let x1 = fixtures::write(&scratch.0, x1);
    let arm64e = fixtures::write(&scratch.0, arm64e);
    let (x1, arm64e) = (x1.to_str().unwrap(), arm64e.to_str().unwrap());
    let store = scratch.0.join("store");

    let decompiled = ok(&store, &["decompile", x1, "0x100000390"]);
    assert!(
        decompiled["pseudocode"]
            .as_str()
            .unwrap()
            .contains("add_one"),
        "{decompiled}"
    );
    let prepared = ok(&store, &["sweep-prepare", x1]);
    assert_eq!(prepared["discovery_status"], "complete", "{prepared}");
    let rows = |path: &str, name: &str| {
        let output = scratch.0.join(name);
        let export = ok(
            &store,
            &[
                "sweep-export",
                path,
                "--output",
                output.to_str().unwrap(),
                "--workers",
                "1",
            ],
        );
        assert_ne!(export["status"], "failed", "{export}");
        (export, std::fs::read_to_string(&output).unwrap())
    };
    let (x1_export, x1_rows) = rows(x1, "x1.tsv");
    let (arm64e_export, arm64e_rows) = rows(arm64e, "arm64e.tsv");
    // The same code gives the same candidates, statuses and pseudocode; the
    // plans differ (v202 and v201).
    assert_eq!(
        x1_export["candidate_count"],
        arm64e_export["candidate_count"]
    );
    assert_ne!(x1_export["sweep_id"], arm64e_export["sweep_id"]);
    let text = |rows: &str| -> Vec<(String, String, String)> {
        rows.lines()
            .map(|row| {
                let fields: Vec<&str> = row.split('\t').collect();
                (
                    fields[0].to_owned(),
                    fields[1].to_owned(),
                    fields[2].to_owned(),
                )
            })
            .collect()
    };
    assert_eq!(text(&x1_rows), text(&arm64e_rows));
    for start in ["0x100000388", "0x100000390", "0x1000003a8"] {
        assert!(x1_rows.contains(start), "{start} missing from\n{x1_rows}");
    }
    let found = ok(&store, &["functions", x1]);
    assert!(found["total"].as_u64().unwrap() >= 3, "{found}");
}

#[test]
fn a_sweep_whose_discovery_failed_exits_non_zero_with_status_failed() {
    let scratch = fixtures::Scratch::new("universal-failed-discovery");
    // An ELF identification and nothing after it: discovery cannot parse
    // the image, and that is a failure, not an unsupported input.
    let mut truncated = b"\x7fELF\x02\x01\x01".to_vec();
    truncated.resize(40, 0);
    let path = fixtures::write(&scratch.0, &truncated);
    let path = path.to_str().unwrap();
    let store = scratch.0.join("store");
    let prepared = refused(&store, &["sweep-prepare", path]);
    assert_eq!(prepared["status"], "failed", "{prepared}");
    assert_eq!(prepared["discovery_status"], "failed");
    assert_eq!(prepared["candidate_count"], 0);
    assert!(
        prepared["message"]
            .as_str()
            .unwrap()
            .starts_with("discovery failed and found no function candidates"),
        "{prepared}"
    );
    let output = scratch.0.join("failed.tsv");
    let export = refused(
        &store,
        &["sweep-export", path, "--output", output.to_str().unwrap()],
    );
    assert_eq!(export["status"], "failed", "{export}");
    assert!(!output.exists());
    let sweep_id = prepared["sweep_id"].as_str().unwrap();
    let run = refused(&store, &["sweep-run", path, sweep_id]);
    assert_eq!(run["status"], "failed", "{run}");
    let all = refused(&store, &["sweep-run", path, sweep_id, "--all"]);
    assert_eq!(all["status"], "failed", "{all}");
    let found = refused(&store, &["functions", path]);
    assert_eq!(found["status"], "failed", "{found}");
}
