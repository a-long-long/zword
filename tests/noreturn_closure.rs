//! Calls that do not return, and calls that end a function (issue #24).
//!
//! The fixtures under `tests/fixtures/noreturn` are built from the issue's
//! reproduction (`noreturn_chain.c`: `die_oom` calls `die_msg` calls `leave`
//! calls `exit`) and from `unproven.c`, whose callee ends in a call through a
//! pointer and so cannot be proven. In both the call is the last instruction
//! of its function and the next function follows. Before the fix the
//! pseudocode ran on into that function and the row was `complete`.

use std::path::{Path, PathBuf};
use std::process::Command;

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "common/native_fixtures.rs"]
mod fixtures;

const FUNCTION_END: &str = "__function_end(); /* the call does not return here, or control continues outside this function */";
const NO_FALLTHROUGH: &str = "__no_fallthrough(); /* inferred after call */";

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/noreturn")
        .join(name)
}

fn zword(scratch: &fixtures::Scratch, arguments: &[&str]) -> String {
    zword_in(&scratch.0.join("store"), arguments)
}

fn zword_in(store: &Path, arguments: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(arguments)
        .arg("--store")
        .arg(store)
        .answer()
        .expect("running zword");
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("UTF-8 output")
}

fn decompile(scratch: &fixtures::Scratch, file: &str, function: &str) -> Value {
    let path = fixture(file);
    let answer = zword(scratch, &["decompile", path.to_str().unwrap(), function]);
    serde_json::from_str(&answer).expect("JSON output")
}

/// The warnings of the stored graph of the function a decompile answered.
fn graph_warnings(scratch: &fixtures::Scratch, answer: &Value) -> Vec<String> {
    let graph = zword(
        scratch,
        &[
            "read",
            answer["binary_id"].as_str().unwrap(),
            answer["address"].as_str().unwrap(),
            "--artifact-id",
            answer["decompilation"]["graph_artifact_id"]
                .as_str()
                .unwrap(),
        ],
    );
    let graph: Value = serde_json::from_str(&graph).expect("JSON output");
    graph["warnings"]
        .as_array()
        .expect("graph warnings")
        .iter()
        .map(|warning| warning.as_str().unwrap().to_owned())
        .collect()
}

fn text(answer: &Value) -> &str {
    answer["pseudocode"].as_str().expect("pseudocode")
}

/// The text ends the path after `call` with `statement` and prints nothing
/// of the function that follows.
fn assert_ends_after(answer: &Value, call: &str, statement: &str) {
    let text = text(answer);
    let lines: Vec<&str> = text.lines().map(str::trim).collect();
    let at = lines
        .iter()
        .position(|line| line.starts_with(call))
        .unwrap_or_else(|| panic!("no call of {call}:\n{text}"));
    assert_eq!(lines[at + 1], statement, "{text}");
    assert_eq!(lines[at + 2], "}", "{text}");
    assert!(
        !text.contains("unrelated_next") && !text.contains(" puts("),
        "the next function's code is shown:\n{text}"
    );
}

/// The chain of the issue, three calls deep before `exit`: the caller's path
/// ends at the call, the function is complete, and the graph says why.
#[test]
fn a_chain_of_calls_that_do_not_return_is_proven() {
    for (file, callee) in [
        ("chain-gcc-O2.x64", "die_oom"),
        ("chain-clang-O2.x64", "die_oom"),
        ("chain-clang-O2.a64", "die_oom"),
    ] {
        let scratch = fixtures::Scratch::new(&format!("noreturn-{file}"));
        let answer = decompile(&scratch, file, "xmalloc_like");
        assert_eq!(answer["status"], "complete", "{file}: {answer}");
        assert_eq!(answer["graph"]["status"], "complete", "{file}: {answer}");
        assert_ends_after(&answer, callee, NO_FALLTHROUGH);
        let warnings = graph_warnings(&scratch, &answer);
        assert!(
            warnings.iter().any(|warning| {
                warning.starts_with("noreturn: call at 0x")
                    && warning.contains(": every path of the ")
                    && warning.ends_with(
                        " instructions reachable from it ends in a call that does not return",
                    )
            }),
            "{file}: {warnings:?}"
        );
        // Each link of the chain ends in its own call.
        for (function, call) in [
            ("die_oom", "die_msg"),
            ("die_msg", "leave"),
            ("leave", "exit"),
        ] {
            let link = decompile(&scratch, file, function);
            assert_eq!(link["status"], "complete", "{file} {function}: {link}");
            assert_ends_after(&link, call, NO_FALLTHROUGH);
        }
    }
}

/// Without symbols the same holds: the unwind rows bound the functions.
#[test]
fn the_chain_is_proven_without_symbols() {
    let scratch = fixtures::Scratch::new("noreturn-stripped");
    let named = decompile(&scratch, "chain-gcc-O2.x64", "xmalloc_like");
    let address = named["address"].as_str().unwrap();
    let answer = decompile(&scratch, "chain-gcc-O2-stripped.x64", address);
    assert_eq!(answer["status"], "complete", "{answer}");
    assert_ends_after(&answer, "sub_", NO_FALLTHROUGH);
}

/// A callee that is not proven: the path ends at the function's end with a
/// statement that says what is not known, the function is partial, and the
/// answer names the reason. Nothing of the next function is shown.
#[test]
fn an_unproven_call_at_the_end_of_a_function_ends_the_path_and_is_partial() {
    for file in ["unproven-gcc-O2.x64", "unproven-clang-O2.a64"] {
        let scratch = fixtures::Scratch::new(&format!("noreturn-{file}"));
        let answer = decompile(&scratch, file, "checked_alloc");
        assert_eq!(answer["status"], "partial", "{file}: {answer}");
        assert_eq!(answer["graph"]["status"], "partial", "{file}: {answer}");
        assert_eq!(
            answer["partial"],
            serde_json::json!(["decompilation"]),
            "{file}"
        );
        let reason = &answer["partial_reasons"]["decompilation"]["reasons"][0];
        assert_eq!(reason["reason"], "function_end", "{file}: {answer}");
        assert_eq!(reason["paths"], 1, "{file}: {answer}");
        assert_eq!(
            answer["decompilation"]["function_end"]["paths"], 1,
            "{file}"
        );
        assert_ends_after(&answer, "stop(3)", FUNCTION_END);
        let warnings = graph_warnings(&scratch, &answer);
        assert!(
            warnings.iter().any(|warning| {
                warning.starts_with("function end: call at 0x")
                    && warning.contains(": a declared function starts at 0x")
                    && warning.ends_with(
                        ", after it; the call does not return here, or control continues \
                         outside this function",
                    )
            }),
            "{file}: {warnings:?}"
        );
        // `stop` itself ends in a call through a pointer, at its own end.
        let stop = decompile(&scratch, file, "stop");
        assert_eq!(stop["status"], "partial", "{file}: {stop}");
        assert!(text(&stop).contains(FUNCTION_END), "{file}: {stop}");
        assert!(!text(&stop).contains("malloc"), "{file}: {stop}");
    }
    // Without symbols, by the unwind rows.
    let scratch = fixtures::Scratch::new("noreturn-unproven-stripped");
    let named = decompile(&scratch, "unproven-gcc-O2.x64", "checked_alloc");
    let address = named["address"].as_str().unwrap();
    let answer = decompile(&scratch, "unproven-gcc-O2-stripped.x64", address);
    assert_eq!(answer["status"], "partial", "{answer}");
    assert_ends_after(&answer, "sub_", FUNCTION_END);
}

/// A whole-image sweep gives the same rows: the proven caller complete, the
/// unproven one partial, neither with the next function's code.
#[test]
fn sweep_rows_carry_the_same_statuses() {
    use base64::Engine as _;
    for (file, function, status, statement) in [
        (
            "chain-gcc-O2.x64",
            "xmalloc_like",
            "complete",
            NO_FALLTHROUGH,
        ),
        (
            "chain-clang-O2.a64",
            "xmalloc_like",
            "complete",
            NO_FALLTHROUGH,
        ),
        (
            "unproven-gcc-O2.x64",
            "checked_alloc",
            "partial",
            FUNCTION_END,
        ),
        (
            "unproven-clang-O2.a64",
            "checked_alloc",
            "partial",
            FUNCTION_END,
        ),
    ] {
        let scratch = fixtures::Scratch::new(&format!("noreturn-sweep-{file}"));
        let address = decompile(&scratch, file, function)["address"]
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
        assert_eq!(row[1], status, "{file}");
        let text = base64::engine::general_purpose::STANDARD
            .decode(row[2])
            .unwrap();
        let text = String::from_utf8(text).unwrap();
        assert!(text.contains(statement), "{file}:\n{text}");
        assert!(!text.contains("unrelated_next"), "{file}:\n{text}");
    }
}

/// What a function calls is settled the same whatever is asked first: one
/// function decompiled alone, from a store that holds nothing else, has the
/// status and the text of its row in a sweep, on one worker and on four.
#[test]
fn a_function_alone_reads_as_it_does_in_a_sweep() {
    use base64::Engine as _;
    for file in [
        "cycles-gcc-O1.x64",
        "cycles-clang-O1.a64",
        "chain-gcc-O2.x64",
        "handlers-clang-O1.macho",
        "mac-x64-clang-O1.macho",
        "mac-x64-rust-O2.dylib",
        "mac-a64-clang-O1.macho",
        "mac-a64-rust-O2.dylib",
        "arm32-thumb.so",
        "arm32-arm.so",
        "arm32-thumb-names.so",
    ] {
        let scratch = fixtures::Scratch::new(&format!("noreturn-alone-{file}"));
        let path = fixture(file);
        let path = path.to_str().unwrap();
        let [rows, on_four] = ["1", "4"].map(|workers| {
            let export = scratch.0.join(format!("{workers}.tsv"));
            zword_in(
                &scratch.0.join(format!("sweep-{workers}")),
                &[
                    "sweep-export",
                    path,
                    "--output",
                    export.to_str().unwrap(),
                    "--workers",
                    workers,
                ],
            );
            std::fs::read_to_string(&export).unwrap()
        });
        assert_eq!(rows, on_four, "{file}");
        assert!(rows.lines().count() >= 5, "{file}:\n{rows}");
        for line in rows.lines() {
            let row: Vec<&str> = line.split('\t').collect();
            let swept = base64::engine::general_purpose::STANDARD
                .decode(row[2])
                .unwrap();
            let swept = String::from_utf8(swept).unwrap();
            let store = scratch.0.join(format!("alone-{}", row[0]));
            let alone: Value =
                serde_json::from_str(&zword_in(&store, &["decompile", path, row[0]])).unwrap();
            let at = format!("{file} {}", row[0]);
            assert_eq!(alone["status"], row[1], "{at}");
            assert_eq!(text(&alone).trim_end(), swept.trim_end(), "{at}");
        }
    }
}

/// The bytes of a Mach-O fixture with one of its two tables unusable: the
/// size of `LC_FUNCTION_STARTS` set to 0, or the version of the
/// compact-unwind index to 2.
fn macho_without(file: &str, table: &str) -> Vec<u8> {
    let mut bytes = std::fs::read(fixture(file)).unwrap();
    let word = |bytes: &[u8], at: usize| {
        u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
    };
    let mut at = 32;
    for _ in 0..word(&bytes, 16) {
        // LC_FUNCTION_STARTS: cmd, cmdsize, dataoff, datasize.
        if table == "starts" && word(&bytes, at) == 0x26 {
            bytes[at + 12..at + 16].fill(0);
            return bytes;
        }
        at += word(&bytes, at + 4);
    }
    assert_eq!(table, "unwind");
    // `section_64`: sectname, segname, addr, size, offset.
    let name = b"__unwind_info\0\0\0__TEXT\0";
    let section = bytes
        .windows(name.len())
        .position(|window| window == name)
        .unwrap();
    let index = word(&bytes, section + 48);
    assert_eq!(word(&bytes, index), 1);
    bytes[index] = 2;
    bytes
}

/// A call in AArch64 Mach-O code of a function that never returns ends its
/// path wherever it stands, where the image's tables list the function and
/// name no exception table for it. That of `catches` has a landing pad that
/// returns, so nothing is concluded for it, nor without the tables.
#[test]
fn a_macho_function_without_a_handler_that_only_aborts_ends_its_callers() {
    let file = "handlers-clang-O1.macho";
    let scratch = fixtures::Scratch::new("noreturn-macho");
    let known = "; LC_FUNCTION_STARTS lists it, and its unwind rows name no exception table";
    for (caller, callee, result) in [
        ("_calls", "dies(", "+ 1"),
        ("_calls_deeper", "dies_too(", "+ 2"),
    ] {
        let answer = decompile(&scratch, file, caller);
        assert_eq!(answer["status"], "complete", "{caller}: {answer}");
        let shown = text(&answer);
        let lines: Vec<&str> = shown.lines().map(str::trim).collect();
        let at = lines.iter().position(|line| line.contains(callee));
        let at = at.unwrap_or_else(|| panic!("{caller} calls {callee}:\n{shown}"));
        assert_eq!(lines[at + 1], NO_FALLTHROUGH, "{shown}");
        assert!(shown.contains(result), "{shown}");
        assert!(
            graph_warnings(&scratch, &answer)
                .iter()
                .any(|warning| warning.starts_with("noreturn: call at 0x")
                    && warning.ends_with(known)),
            "{caller}: {answer}"
        );
    }
    let answer = decompile(&scratch, file, "_calls_catcher");
    assert!(!text(&answer).contains(NO_FALLTHROUGH), "{answer}");
    assert!(text(&answer).contains("+ 3"), "{answer}");

    for table in ["starts", "unwind"] {
        let scratch = fixtures::Scratch::new(&format!("noreturn-macho-{table}"));
        let path = scratch.0.join("without.macho");
        std::fs::write(&path, macho_without(file, table)).unwrap();
        for caller in ["_calls", "_calls_deeper", "_calls_catcher"] {
            let answer = zword(&scratch, &["decompile", path.to_str().unwrap(), caller]);
            let answer: Value = serde_json::from_str(&answer).expect("JSON output");
            assert!(
                !text(&answer).contains(NO_FALLTHROUGH),
                "{caller} without {table}: {answer}"
            );
        }
    }
}

/// `mac-x64.cpp` for x86-64 and for AArch64.
const MAC_FILES: [&str; 2] = ["mac-x64-clang-O1.macho", "mac-a64-clang-O1.macho"];
/// The functions of `mac-x64.cpp` that never return, by the caller of each,
/// and whether they have no exception table.
const MAC: [(&str, &str, bool); 9] = [
    ("_calls_dies", "dies(", true),
    ("_calls_dies_framed", "dies_framed(", true),
    ("_calls_throws_always", "throws_always(", true),
    ("_calls_dies_four", "dies_four(", true),
    ("_calls_dies_guarded", "dies_guarded(", false),
    ("_calls_dies_in_handler", "dies_in_handler(", false),
    ("_calls_throws_again", "throws_again(", false),
    ("_calls_dies_noexcept", "dies_noexcept(", false),
    ("_calls_ring", "ring(", false),
];

/// Asserts that the answer ends the path of its call of `callee`, and that the
/// code another path reaches behind it is still there.
fn assert_ends_at(answer: &Value, callee: &str) {
    assert_eq!(answer["status"], "complete", "{answer}");
    let shown = text(answer);
    let lines: Vec<&str> = shown.lines().map(str::trim).collect();
    // The header can name the caller `calls_dies(`.
    let calls = |line: &&str| line.contains(callee) && !line.ends_with('{');
    let at = lines.iter().position(calls);
    let at = at.unwrap_or_else(|| panic!("no call of {callee}:\n{shown}"));
    assert_eq!(lines[at + 1], NO_FALLTHROUGH, "{shown}");
    assert!(shown.contains("+ 3"), "{shown}");
    assert!(!shown.contains("sink"), "{shown}");
}

/// In Mach-O code a call of a function that never returns ends its path,
/// however deep the function that ends the process is called. The unwind
/// rows of the functions between, those of the compact index or the frame
/// description one of them refers to, name no exception table, or no path from
/// a landing pad of the table returns either. A function with a pad that does
/// return, or with one that calls such a function, ends no path.
#[test]
fn a_mac_function_that_never_returns_ends_its_callers() {
    for file in MAC_FILES {
        ends_the_callers_of_what_never_returns(file);
    }
}

fn ends_the_callers_of_what_never_returns(file: &str) {
    let scratch = fixtures::Scratch::new(&format!("noreturn-{file}"));
    for (caller, callee, free) in MAC {
        let answer = decompile(&scratch, file, caller);
        assert_ends_at(&answer, callee);
        let known = if free {
            "reachable from it ends in a call that does not return; LC_FUNCTION_STARTS lists it, \
             and its unwind rows name no exception table"
        } else {
            "reachable from it and its landing pads ends in a call that does not return; \
             LC_FUNCTION_STARTS lists it, and its exception table was read"
        };
        let warnings = graph_warnings(&scratch, &answer);
        assert!(
            warnings
                .iter()
                .any(|warning| warning.starts_with("noreturn: call at 0x")
                    && warning.ends_with(known)),
            "{caller}: {warnings:?}"
        );
    }
    for caller in [
        "_calls_catches",
        "_calls_catches_guarded",
        "_calls_open_ring",
    ] {
        let answer = decompile(&scratch, file, caller);
        assert!(!text(&answer).contains(NO_FALLTHROUGH), "{answer}");
        assert!(text(&answer).contains("sink"), "{answer}");
    }
    for table in ["starts", "unwind"] {
        let scratch = fixtures::Scratch::new(&format!("noreturn-{file}-{table}"));
        let path = scratch.0.join("without.macho");
        std::fs::write(&path, macho_without(file, table)).unwrap();
        for (caller, ..) in MAC {
            let answer = zword(&scratch, &["decompile", path.to_str().unwrap(), caller]);
            let answer: Value = serde_json::from_str(&answer).expect("JSON output");
            assert!(text(&answer).contains("sink"), "{table}: {answer}");
        }
    }
}

/// `mac-traps.cpp` for x86-64 and for AArch64.
const MAC_TRAPS: [&str; 2] = ["mac-x64-traps-O1.macho", "mac-a64-traps-O1.macho"];

/// A trap that a Mach-O function branches to ends its path as a call of `abort`
/// does: the program decided for it. One right behind a call that returns proves
/// nothing, and neither does one that a debugger goes on behind. `always_traps`
/// reaches its trap from the entry without a condition. It makes no call that
/// anything could come back from, so it always counted as one that never
/// returns.
#[test]
fn a_trap_a_mac_function_branches_to_ends_its_callers() {
    for file in MAC_TRAPS {
        let scratch = fixtures::Scratch::new(&format!("noreturn-{file}"));
        let decided = "reachable from it ends in a call that does not return or in a trap it \
                       branches to; LC_FUNCTION_STARTS lists it, and its unwind rows name no \
                       exception table";
        for (caller, callee, known) in [
            ("_calls_dies_or_traps", "dies_or_traps(", decided),
            ("_calls_dies_by_switch", "dies_by_switch(", decided),
            (
                "_calls_always_traps",
                "always_traps(",
                "reachable from it returns",
            ),
        ] {
            let answer = decompile(&scratch, file, caller);
            assert_ends_at(&answer, callee);
            let warnings = graph_warnings(&scratch, &answer);
            assert!(
                warnings
                    .iter()
                    .any(|warning| warning.starts_with("noreturn: call at 0x")
                        && warning.ends_with(known)),
                "{file} {caller}: {warnings:?}"
            );
        }
        for caller in [
            "_calls_traps_after_call",
            "_calls_breaks",
            "_calls_breaks_and_dies",
        ] {
            let answer = decompile(&scratch, file, caller);
            assert!(!text(&answer).contains(NO_FALLTHROUGH), "{file}: {answer}");
            assert!(text(&answer).contains("sink"), "{file}: {answer}");
        }
    }
}

/// Where a landing pad of a function is not known it may return: the table has
/// an encoding that is not read, a pad outside the function or between two
/// AArch64 instructions, or a row out of order, where the reader stops. The
/// functions without a table stay proven.
#[test]
fn an_exception_table_that_does_not_read_proves_nothing() {
    /// The exception table of `dies_guarded` in each file: no base, no types, a
    /// call-site table in ULEB128 of eight bytes, and its two rows.
    const TABLES: [(usize, [u8; 12]); 2] = [
        (0xda0, [0xff, 0xff, 1, 8, 6, 0xa, 0x12, 0, 0x10, 0x12, 0, 0]),
        (
            0xe5c,
            [0xff, 0xff, 1, 8, 0x10, 8, 0x1c, 0, 0x18, 0x18, 0, 0],
        ),
    ];
    for (file, (at, rows)) in MAC_FILES.into_iter().zip(TABLES) {
        let bytes = std::fs::read(fixture(file)).unwrap();
        assert_eq!(bytes[at..at + rows.len()], rows, "{file}");
        let mut changes = vec![
            ("encoding", 2, 5),
            ("outside", 6, 0x40),
            ("order", 8, 5),
            ("same", 0, 0xff),
        ];
        if file.starts_with("mac-a64") {
            changes.push(("between", 6, 0x1e));
        }
        for (name, offset, value) in changes {
            let mut bytes = bytes.clone();
            bytes[at + offset] = value;
            reads_a_changed_table(file, name, bytes);
        }
    }
}

/// What the callers in `mac-x64.cpp` show where the table of `dies_guarded` is
/// changed as `name` says.
fn reads_a_changed_table(file: &str, name: &str, bytes: Vec<u8>) {
    let scratch = fixtures::Scratch::new(&format!("noreturn-{file}-table-{name}"));
    let path = scratch.0.join("changed.macho");
    std::fs::write(&path, bytes).unwrap();
    let answer = |caller: &str| -> Value {
        let answer = zword(&scratch, &["decompile", path.to_str().unwrap(), caller]);
        serde_json::from_str(&answer).expect("JSON output")
    };
    let guarded = answer("_calls_dies_guarded");
    if name == "same" {
        assert_ends_at(&guarded, "dies_guarded(");
    } else {
        assert!(text(&guarded).contains("sink"), "{name}: {guarded}");
    }
    assert_ends_at(&answer("_calls_dies_four"), "dies_four(");
    assert_ends_at(&answer("_calls_throws_again"), "throws_again(");
}

/// The same for the panics of Rust code. `calls_guarded` ends in a call of a
/// function that panics and runs a destructor; its text ran on into the next
/// function, `catches_panic`. That one calls the same function and returns, from
/// its landing pad, so the code behind a call of it stays.
#[test]
fn a_rust_function_that_panics_ends_its_callers_and_one_that_catches_does_not() {
    for file in ["mac-x64-rust-O2.dylib", "mac-a64-rust-O2.dylib"] {
        let scratch = fixtures::Scratch::new(&format!("noreturn-{file}"));
        let answer = decompile(&scratch, file, "_calls_guarded");
        assert_ends_after(&answer, "panics_guarded(", NO_FALLTHROUGH);
        let shown = text(&answer);
        assert!(
            shown.contains("+ 3") && !shown.contains("return 1"),
            "{shown}"
        );

        let answer = decompile(&scratch, file, "_calls_catcher");
        let shown = text(&answer);
        assert!(shown.contains("catches_panic("), "{shown}");
        assert!(!shown.contains(NO_FALLTHROUGH), "{shown}");
    }
}

/// The bytes of a fixture with those at each file offset replaced.
fn changed(file: &str, changes: &[(usize, &[u8], &[u8])]) -> Vec<u8> {
    let mut bytes = std::fs::read(fixture(file)).unwrap();
    for (at, old, new) in changes {
        assert_eq!(bytes[*at..*at + old.len()], **old, "0x{at:x}");
        bytes[*at..*at + new.len()].copy_from_slice(new);
    }
    bytes
}

/// The functions of `mac-a64-rust-O2.dylib` and which of them have a landing
/// pad.
const MAC_A64_RUST: [(&str, bool); 6] = [
    ("_calls_catcher", false),
    ("_calls_guarded", false),
    ("_catches_panic", true),
    ("_panics_guarded", true),
    ("_panics_with_guard", true),
    ("_raise", false),
];

/// LLD leaves a function to its frame description where it cannot describe the
/// frame in the compact index of an AArch64 Mach-O file, and lists its
/// exception table without the flag in the row. Every function of the file was
/// partial for it. The table is known where the description names the same one,
/// and a function for which the two do not agree is the only one that is
/// partial for it. A call of that one ends no path.
#[test]
fn a_mac_function_left_to_its_frame_description_has_the_table_both_name() {
    const FILE: &str = "mac-a64-rust-O2.dylib";
    const PREFIX: &str = "Mach-O exception cleanup metadata: ";
    /// The descriptor of `catches_panic` and that of `panics_guarded`: a
    /// function offset and the offset of its table.
    const CATCHES: usize = 0x788;
    const GUARDED: usize = 0x790;
    /// The frame description of `panics_guarded`: its start and its table.
    const START: usize = 0x1848;
    const TABLE: usize = 0x1859;
    const UNLISTED: &str = "the frame description names an exception table that the compact-unwind index does not list";
    type Change = (usize, &'static [u8], &'static [u8]);
    type Case<'a> = (&'a str, &'a [Change], &'a [(&'a str, &'a str)]);
    let cases: [Case; 6] = [
        ("same", &[], &[]),
        (
            "other",
            &[(GUARDED + 4, &[0x1c, 7], &[0x28, 7])],
            &[(
                "_panics_guarded",
                "the compact-unwind index and the frame description name different exception tables",
            )],
        ),
        (
            "none",
            &[(
                TABLE,
                &[0xc3, 0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                &[0; 8],
            )],
            &[(
                "_panics_guarded",
                "the compact-unwind index names an exception table and the frame description none",
            )],
        ),
        (
            "missing",
            &[(START, &[0xd0], &[0xd4])],
            &[(
                "_panics_guarded",
                "the frame description its compact-unwind row refers to was not found",
            )],
        ),
        (
            "row",
            &[(CATCHES, &[0xfc, 5], &[0xe0, 5])],
            &[
                (
                    "_calls_guarded",
                    "compact-unwind LSDA descriptor disagrees with its function row",
                ),
                ("_catches_panic", UNLISTED),
            ],
        ),
        (
            "between",
            &[(CATCHES, &[0xfc, 5], &[0xf0, 5])],
            &[
                (
                    "_calls_guarded",
                    "a compact-unwind LSDA descriptor points into the function",
                ),
                ("_catches_panic", UNLISTED),
            ],
        ),
    ];
    for (name, changes, doubtful) in cases {
        let scratch = fixtures::Scratch::new(&format!("mac-rows-{name}"));
        let path = scratch.0.join("changed.dylib");
        std::fs::write(&path, changed(FILE, changes)).unwrap();
        for (function, has_pad) in MAC_A64_RUST {
            let answer = zword(&scratch, &["decompile", path.to_str().unwrap(), function]);
            let answer: Value = serde_json::from_str(&answer).expect("JSON output");
            let warnings = graph_warnings(&scratch, &answer);
            let said: Vec<_> = warnings
                .iter()
                .filter_map(|warning| warning.strip_prefix(PREFIX))
                .collect();
            let expected: Vec<_> = doubtful
                .iter()
                .filter(|(doubted, _)| *doubted == function)
                .map(|(_, reason)| *reason)
                .collect();
            assert_eq!(said, expected, "{name} {function}");
            // A function whose table is not known may return. The text of its
            // caller then runs on into the next function.
            let runs_on = function == "_calls_guarded"
                && doubtful
                    .iter()
                    .any(|(doubted, _)| *doubted == "_panics_guarded");
            if !has_pad {
                let status = if expected.is_empty() && !runs_on {
                    "complete"
                } else {
                    "partial"
                };
                assert_eq!(answer["status"], status, "{name}: {answer}");
            }
            if function == "_calls_guarded" {
                let ends = text(&answer).contains(NO_FALLTHROUGH);
                assert_eq!(ends, !runs_on, "{name}: {answer}");
            }
        }
    }
}

/// LLD writes such rows for Intel, too, where the table of the index is shown.
/// One that the frame description contradicts is not known.
#[test]
fn an_intel_mac_table_that_the_frame_description_contradicts_is_not_read() {
    const FILE: &str = "mac-x64-rust-O2.dylib";
    const NOTE: &str = "// exception table not read: ";
    /// The descriptor of `panics_guarded`, and its frame description.
    const GUARDED: usize = 0x768;
    const START: usize = 0x17e8;
    const TABLE: usize = 0x17f9;
    let answers = |name: &str, bytes: &[u8]| {
        let scratch = fixtures::Scratch::new(&format!("mac-rows-x64-{name}"));
        let path = scratch.0.join("changed.dylib");
        std::fs::write(&path, bytes).unwrap();
        ["_panics_guarded", "_panics_with_guard", "_catches_panic"].map(|function| {
            let answer = zword(&scratch, &["decompile", path.to_str().unwrap(), function]);
            let answer: Value = serde_json::from_str(&answer).expect("JSON output");
            text(&answer).to_owned()
        })
    };
    let same = answers("same", &changed(FILE, &[]));
    for shown in &same {
        assert!(!shown.contains(NOTE), "{shown}");
        assert!(shown.contains("landing pad"), "{shown}");
    }
    // Whether `panics_guarded` returns is not known then, since 0.2.6: the code
    // behind its call is shown, a trap.
    let [_, with_guard, catches] = &same;
    let ended = "__no_fallthrough(); /* inferred after call */";
    assert_eq!(catches.matches(ended).count(), 1, "{catches}");
    let others = [with_guard.clone(), catches.replace(ended, "__trap();")];
    type Change = (usize, &'static [u8], &'static [u8]);
    let cases: [(&str, Change, &str); 3] = [
        (
            "other",
            (GUARDED + 4, &[0xf8, 6], &[4, 7]),
            "the compact-unwind index and the frame description name different exception tables",
        ),
        (
            "none",
            (
                TABLE,
                &[0xff, 0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
                &[0; 8],
            ),
            "the compact-unwind index names an exception table and the frame description none",
        ),
        (
            "missing",
            (START, &[0x38], &[0x39]),
            "the frame description its compact-unwind row refers to was not found",
        ),
    ];
    for (name, change, reason) in cases {
        let [guarded, left @ ..] = answers(name, &changed(FILE, &[change]));
        let note = guarded.lines().find(|line| line.starts_with(NOTE));
        let note = note.unwrap_or_else(|| panic!("{name}:\n{guarded}"));
        assert!(note.contains(reason), "{name}: {note}");
        assert_eq!(left, others, "{name}");
    }
}

/// The images of `arm32.cpp`, and which of the two starts in [`ARM32`] is that
/// of a function in it. Only the last has symbols for its own functions.
const ARM32_IMAGES: [(&str, usize); 3] = [
    ("arm32-thumb.so", 0),
    ("arm32-arm.so", 1),
    ("arm32-thumb-names.so", 0),
];
/// The functions of `arm32.cpp`: where each starts in the Thumb images and in
/// the A32 one.
const ARM32: [(&str, [u64; 2]); 17] = [
    ("calls_maybe", [0x14e8, 0x14e8]),
    ("calls_on", [0x14fc, 0x1500]),
    ("dies", [0x150a, 0x1514]),
    ("dies_deeper", [0x1514, 0x1520]),
    ("calls", [0x1524, 0x1538]),
    ("calls_deeper", [0x1544, 0x1560]),
    ("other_dies", [0x1564, 0x1588]),
    ("calls_other", [0x1570, 0x1594]),
    ("calls_weak", [0x159c, 0x15c8]),
    ("stops", [0x15bc, 0x15f0]),
    ("calls_stops", [0x15c4, 0x15fc]),
    ("leaves", [0x15e4, 0x1628]),
    ("calls_leaves", [0x15ec, 0x1634]),
    ("catches", [0x160c, 0x1660]),
    ("calls_catcher", [0x163c, 0x1698]),
    ("exit", [0x1656, 0x16bc]),
    ("calls_exit", [0x165e, 0x16c8]),
];

fn arm32_start(function: &str, column: usize) -> u64 {
    let known = ARM32.iter().find(|(name, _)| *name == function);
    known.unwrap_or_else(|| panic!("{function}")).1[column]
}

/// The line behind the call of `callee`, by its name or by its address.
fn line_after_call(text: &str, callee: &str, column: usize) -> String {
    let mut calls = vec![format!("{callee}(")];
    if ARM32.iter().any(|(name, _)| *name == callee) {
        calls.push(format!("sub_{:x}(", arm32_start(callee, column)));
    }
    let word = |character: char| character.is_ascii_alphanumeric() || character == '_';
    let mut lines = text.lines().map(str::trim);
    lines
        .by_ref()
        .find(|line| {
            calls.iter().any(|call| {
                line.split_once(call.as_str())
                    .is_some_and(|(before, _)| !before.ends_with(word))
            })
        })
        .unwrap_or_else(|| panic!("no call of {callee}:\n{text}"));
    lines.next().unwrap_or_default().to_owned()
}

/// 32-bit ARM code. A call whose callee is proven never to return ends its
/// path, one behind which the constants of the function stand ends it with an
/// open end if the callee is not proven, and all others do not. The callee is
/// not proven where the call changes the instruction set, where only a weak
/// symbol names it and where it ends in a call through a pointer.
#[test]
fn arm32_calls_end_a_path_by_proof_or_before_the_constants_of_the_function() {
    for (file, column) in ARM32_IMAGES {
        let scratch = fixtures::Scratch::new(&format!("noreturn-{file}"));
        let of = |function: &str| {
            let start = format!("0x{:x}", arm32_start(function, column));
            decompile(&scratch, file, &start)
        };
        let (behind, open) = if file.ends_with("-names.so") {
            ("data follows the call at 0x", ": data follows it at 0x")
        } else {
            (
                "a constant that the function loads follows the call at 0x",
                ": a constant that this function loads follows it at 0x",
            )
        };
        for (caller, callee, reason) in [
            ("calls", "dies", "does not return"),
            ("calls_deeper", "dies_deeper", "does not return"),
            ("calls_on", "dies", "does not return"),
            // Its last instruction may be continued by a handler of the
            // signal it raises, so the call site has to agree.
            ("calls_stops", "stops", behind),
        ] {
            let what = format!("{file} {caller}");
            let answer = of(caller);
            assert_eq!(answer["status"], "complete", "{what}: {answer}");
            let after = line_after_call(text(&answer), callee, column);
            assert_eq!(after, NO_FALLTHROUGH, "{what}: {answer}");
            let warnings = graph_warnings(&scratch, &answer);
            assert!(
                warnings
                    .iter()
                    .any(|warning| warning.starts_with("noreturn: call at 0x")
                        && warning.contains(reason)),
                "{what}: {warnings:?}"
            );
            let returns = text(&answer).contains("return ");
            assert_eq!(returns, caller != "calls_on", "{what}: {answer}");
        }
        for (caller, callee) in [
            ("calls_other", "other_dies"),
            ("calls_weak", "weak_dies"),
            ("calls_leaves", "leaves"),
        ] {
            let what = format!("{file} {caller}");
            let answer = of(caller);
            assert_eq!(answer["status"], "partial", "{what}: {answer}");
            let after = line_after_call(text(&answer), callee, column);
            assert_eq!(after, FUNCTION_END, "{what}: {answer}");
            let warnings = graph_warnings(&scratch, &answer);
            assert!(
                warnings
                    .iter()
                    .any(|warning| warning.starts_with("function end: call at 0x")
                        && warning.contains(open)),
                "{what}: {warnings:?}"
            );
        }
        // A call through a pointer at the end of a function: the exception
        // index says where the next one starts.
        let leaves = of("leaves");
        assert_eq!(leaves["status"], "partial", "{file}: {leaves}");
        assert!(text(&leaves).contains(FUNCTION_END), "{file}: {leaves}");
        // A call under a condition, one of a function that catches what its
        // callees raise, and one of the library's own `exit`, which returns.
        for (caller, callee) in [
            ("calls_maybe", "dies"),
            ("calls_catcher", "catches"),
            ("calls_exit", "exit"),
        ] {
            let what = format!("{file} {caller}");
            let answer = of(caller);
            let shown = text(&answer);
            // `blne` behind an `it` is not modeled in Thumb code, and the text
            // says so where the call stands.
            if shown.contains("Thumb IT predicated instruction effects are unsupported") {
                assert_eq!((caller, column), ("calls_maybe", 0), "{what}: {shown}");
                assert_eq!(answer["status"], "partial", "{what}: {answer}");
            } else {
                line_after_call(shown, callee, column);
            }
            for end in [NO_FALLTHROUGH, FUNCTION_END] {
                assert!(!shown.contains(end), "{what}: {shown}");
            }
            assert!(shown.contains("return "), "{what}: {shown}");
        }
    }
}

/// The words behind a call that does not return are no code: what one of them
/// loads, read as an instruction, is no constant of the function, and the path
/// behind the next call stays.
#[test]
fn an_arm32_word_that_reads_as_a_load_ends_no_path() {
    let file = "arm32-words.so";
    let scratch = fixtures::Scratch::new("noreturn-words");
    for (function, callee, end, status) in [
        ("through", "*(uint32_t*)arm_r1)(", FUNCTION_END, "partial"),
        ("direct", "sub_1cc(", NO_FALLTHROUGH, "complete"),
    ] {
        let answer = decompile(&scratch, file, function);
        assert_eq!(answer["status"], status, "{function}: {answer}");
        let shown = text(&answer);
        let mut lines = shown.lines().map(str::trim);
        let call = lines.by_ref().any(|line| line.contains(callee));
        assert!(call, "{function}: {shown}");
        assert_eq!(lines.next(), Some(end), "{function}: {shown}");
        assert!(shown.contains(" work("), "{function}: {shown}");
        let returned = |line: &str| line.contains("return ") && line.ends_with(" + 1;");
        assert!(shown.lines().any(returned), "{function}: {shown}");
    }
}

/// What the exception index of an ARM32 image says is needed for a proof that
/// ends a path wherever the call stands: without the index a function may
/// have a handler nobody knows of. A call behind which nothing continues ends
/// its path all the same.
#[test]
fn an_arm32_proof_stands_alone_only_with_the_exception_index() {
    for (file, column) in ARM32_IMAGES {
        // No program header names the index, or it is not made of whole rows.
        for (what, field, value) in [("none", 0, 0_u32), ("cut", 16, 12)] {
            let scratch = fixtures::Scratch::new(&format!("noreturn-{what}-{file}"));
            let mut bytes = std::fs::read(fixture(file)).unwrap();
            let headers: Vec<usize> = (0..usize::from(bytes[44]))
                .map(|index| 52 + 32 * index)
                .filter(|&at| bytes[at..at + 4] == 0x7000_0001_u32.to_le_bytes())
                .collect();
            assert_eq!(headers.len(), 1, "{file}");
            let at = headers[0] + field;
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
            let path = scratch.0.join(file);
            std::fs::write(&path, bytes).unwrap();
            for (caller, ends) in [("calls_on", false), ("calls", true)] {
                let start = format!("0x{:x}", arm32_start(caller, column));
                let answer = zword(&scratch, &["decompile", path.to_str().unwrap(), &start]);
                let answer: Value = serde_json::from_str(&answer).expect("JSON output");
                let after = line_after_call(text(&answer), "dies", column);
                assert_eq!(after == NO_FALLTHROUGH, ends, "{file} {what}: {answer}");
                assert!(text(&answer).contains("return "), "{file} {what}: {answer}");
            }
        }
    }
}

/// Two pairs of C++ functions that call each other. Every path of
/// `leave_type` and `leave_error` ends in `exit`, so a call to them ends its
/// path wherever it stands, and what its caller catches is still shown. The
/// other pair may throw instead, so nothing is concluded for a caller that
/// goes on after the call.
#[test]
fn a_cycle_that_only_exits_ends_its_callers_and_one_that_throws_does_not() {
    for file in ["cycles-gcc-O1.x64", "cycles-clang-O1.a64"] {
        let scratch = fixtures::Scratch::new(&format!("noreturn-{file}"));
        let shown = |function: &str| {
            let answer = decompile(&scratch, file, function);
            assert_eq!(answer["status"], "complete", "{file} {function}: {answer}");
            text(&answer).to_owned()
        };
        for function in ["caught_leave", "plain_leave"] {
            let text = shown(function);
            assert!(text.contains(NO_FALLTHROUGH), "{file}: {text}");
            assert!(!text.contains("return 7;"), "{file}: {text}");
        }
        assert!(!shown("caught_leave").contains("return 1;"), "{file}");
        assert!(shown("plain_leave").contains("return 1;"), "{file}");
        for (function, after) in [("caught_throw", "return 1;"), ("plain_throw", "return 7;")] {
            let text = shown(function);
            assert!(text.contains(after), "{file}: {text}");
        }
        // The pads of an AArch64 ELF function are not shown.
        if file.ends_with(".x64") {
            for function in ["caught_leave", "caught_throw"] {
                let text = shown(function);
                assert!(text.contains("__cxa_begin_catch("), "{file}: {text}");
                assert!(text.contains("return 0xffffffff;"), "{file}: {text}");
            }
        }
    }
}
