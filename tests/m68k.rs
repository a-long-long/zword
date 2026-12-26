//! End-to-end checks of raw 68000-family images through the CLI.
//!
//! The fixtures are `tests/fixtures/m68k/rom.bin` (assembled from `rom.s`)
//! and `prog.bin` (compiled from `prog.c`). Expected addresses come from
//! the sources and the assembler's symbol table (see the fixture README),
//! never from zword's output.

use std::{fs, path::PathBuf, process::Command};

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("zword-m68k-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn fixture(name: &str) -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/m68k")
        .join(name)
        .to_str()
        .unwrap()
        .to_owned()
}

fn run(args: &[&str]) -> (bool, String, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .answer()
        .expect("running zword");
    (
        output.status.success(),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn zword(args: &[&str]) -> Value {
    let (ok, stdout, stderr) = run(args);
    assert!(ok, "zword {args:?} failed: {stdout}{stderr}");
    serde_json::from_str(stdout.trim()).unwrap_or_else(|error| panic!("{error}: {stdout}"))
}

fn zword_fails(args: &[&str]) -> String {
    let (ok, stdout, stderr) = run(args);
    assert!(!ok, "zword {args:?} succeeded: {stdout}");
    stdout + &stderr
}

fn texts(graph: &Value) -> Vec<String> {
    graph["blocks"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|block| block["instructions"].as_array().unwrap())
        .map(|instruction| instruction["text"].as_str().unwrap().to_owned())
        .collect()
}

fn decompile(id: &str, address: &str, store: &str) -> Value {
    zword(&["decompile", id, address, "--assume-entry", "--store", store])
}

/// Addresses of the candidates of a finished sweep.
fn sweep(id: &str, store: &str) -> (Value, Vec<u64>) {
    let prepared = zword(&["sweep-prepare", id, "--store", store]);
    let sweep_id = prepared["sweep_id"].as_str().unwrap();
    let finished = zword(&["sweep-run", id, sweep_id, "--all", "--store", store]);
    assert_eq!(finished["stop_reason"], "finished", "{finished}");
    let page = zword(&["sweep-page", id, sweep_id, "--store", store]);
    let addresses = page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| entry["candidate"]["address"].as_u64().unwrap())
        .collect();
    (finished, addresses)
}

#[test]
fn mega_drive_rom_is_recognized_and_its_vectors_are_entries() {
    let root = scratch("rom");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let rom = fixture("rom.bin");

    // No --arch and no --base: the ROM header says what the file is.
    let inspect = zword(&["firmware", "inspect", &rom, "--store", store]);
    assert_eq!(inspect["payload_kind"], "sega_mega_drive");
    let details = &inspect["m68k"];
    assert_eq!(details["architecture"], "m68k");
    assert_eq!(details["base"], 0);
    assert_eq!(details["base_state"], "platform");
    assert_eq!(details["initial_ssp"], 0x00ff_fe00);
    assert_eq!(details["reset_pc"], 0x200);
    assert_eq!(details["rom_header"]["system_type"], "SEGA MEGA DRIVE");
    assert_eq!(details["rom_header"]["domestic_title"], "ZWORD TEST IMAGE");
    assert_eq!(details["rom_header"]["ram_start"], 0x00ff_0000);
    assert_eq!(details["rom_header"]["rom_end"], 0x2c7);

    let selected = zword(&["firmware", "select", &rom, "--store", store]);
    let view = &selected["view"];
    assert_eq!(view["architecture"], "m68k");
    assert_eq!(view["entry"], 0x200);
    // The vector table and the ROM header are data; code starts at 0x200.
    let segments = view["segments"].as_array().unwrap();
    assert_eq!(segments.len(), 3);
    assert_eq!(segments[0]["executable"], false);
    assert_eq!(segments[1]["address"], 0x100);
    assert_eq!(segments[1]["executable"], false);
    assert_eq!(segments[2]["address"], 0x200);
    assert_eq!(segments[2]["executable"], true);
    // Each distinct handler once, named by the first vector that holds it.
    let entries: Vec<(u64, &str)> = view["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            (
                entry["address"].as_u64().unwrap(),
                entry["name"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        entries,
        [
            (0x2a4, "bus_error"),
            (0x29c, "autovector_level_4"),
            (0x28c, "autovector_level_6"),
            (0x29e, "trap_0"),
        ]
    );
    let id = selected["binary_id"].as_str().unwrap();

    // Disassembly of the reset routine, in Motorola syntax.
    zword(&["analyze-id", id, "--address", "0x200", "--store", store]);
    let graph = zword(&["read", id, "0x200", "--store", store]);
    assert_eq!(graph["architecture"], "m68k");
    assert_eq!(graph["status"], "complete");
    assert_eq!(
        texts(&graph),
        [
            "move.w #$2700,sr",
            "lea ($ff0000).l,a0",
            "move.w #$3f,d0",
            "clr.l (a0)+",
            "dbf d0,$20e",
            "lea ($2a6,pc),a0",
            "moveq #$5,d1",
            "bsr.w $234",
            "move.w d0,($ff0004).l",
            "moveq #$3,d0",
            "jsr ($242,pc)",
            "move.w d0,($ff0006).l",
            "bsr.s $254",
            "bra.s $232",
        ]
    );
    assert_eq!(
        graph["call_targets"],
        serde_json::json!([0x234, 0x242, 0x254])
    );

    // `scale` (d0.w = 10 * d0.w + 7, at most 999) lifts completely; D0 at
    // the return is shown as the function's value.
    let scale = decompile(id, "0x242", store);
    assert_eq!(scale["status"], "complete", "{scale}");
    let text = scale["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("* 0xa") && text.contains("+ 7") && text.contains("0x3e7"),
        "{text}"
    );
    assert!(text.contains("return"), "{text}");

    // `checksum` sums big-endian words through a post-incremented A0. It
    // returns with its counter in D1 and the end of the words in A0: with
    // no convention chosen either may be a result, so the text names them
    // and the function is partial.
    let checksum = decompile(id, "0x234", store);
    assert_eq!(checksum["status"], "partial", "{checksum}");
    let text = checksum["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("return v3; /* d1 (written on some paths), a0 (written on some paths): left for the caller, may be a result */"),
        "{text}"
    );
    assert!(text.contains("m68k_a0") && text.contains("+ 2"), "{text}");

    // The reset routine calls with no known convention and writes SR:
    // partial, with the instructions named.
    let start = decompile(id, "0x200", store);
    assert_eq!(start["status"], "partial", "{start}");
    let unmodeled = start["decompilation"]["unmodeled_instructions"].to_string();
    assert!(unmodeled.contains("move.w #$2700,sr"), "{unmodeled}");
    assert!(unmodeled.contains("bsr.w $234"), "{unmodeled}");

    // A jump through a table of offsets is not followed: the graph says so.
    let dispatch = decompile(id, "0x254", store);
    assert_eq!(dispatch["graph"]["status"], "partial", "{dispatch}");
    assert_eq!(dispatch["status"], "partial");

    // A BCD instruction is named as not modelled.
    let case3 = decompile(id, "0x288", store);
    assert_eq!(case3["status"], "partial", "{case3}");
    assert!(
        case3.to_string().contains("m68k abcd is not modelled"),
        "{case3}"
    );

    // An interrupt handler ends in rte, which is not modelled.
    let vblank = decompile(id, "0x28c", store);
    assert_eq!(vblank["status"], "partial");
    assert!(
        vblank.to_string().contains("m68k rte is not modelled"),
        "{vblank}"
    );

    // The sweep starts at the reset vector and the other vectors and
    // follows direct calls. Nothing is decoded speculatively: the cases of
    // the jump table and the data after the code are not functions.
    let (finished, addresses) = sweep(id, store);
    assert_eq!(
        addresses,
        [0x200, 0x234, 0x242, 0x254, 0x28c, 0x29c, 0x29e, 0x2a4]
    );
    let progress = &finished["progress"];
    assert_eq!(progress["failed"], 0, "{finished}");
    assert_eq!(progress["unsupported"], 0, "{finished}");
    assert_eq!(progress["discovery_status"], "partial");
    assert!(
        progress["discovery_warnings"]
            .to_string()
            .contains("no calling convention is assumed"),
        "{finished}"
    );
    // An odd address is never code.
    let error = zword_fails(&["analyze-id", id, "--address", "0x201", "--store", store]);
    assert!(!error.is_empty());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn raw_image_at_a_user_given_base() {
    let root = scratch("prog");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let program = fixture("prog.bin");
    let common = [
        program.as_str(),
        "--arch",
        "m68k",
        "--base",
        "0x400000",
        "--store",
        store,
    ];

    // The base is the user's to give, and entries must be code addresses.
    let error = zword_fails(&["firmware", "inspect", &program, "--arch", "m68k"]);
    assert!(error.contains("--arch m68k needs --base"), "{error}");
    let odd = [
        &["firmware", "inspect"][..],
        &common,
        &["--entry", "0x400081"],
    ]
    .concat();
    assert!(zword_fails(&odd).contains("odd or outside the image's code"));
    let outside = [
        &["firmware", "inspect"][..],
        &common,
        &["--entry", "0x500000"],
    ]
    .concat();
    assert!(zword_fails(&outside).contains("odd or outside the image's code"));
    // 219 bytes cannot hold a vector table.
    let vectors = [&["firmware", "inspect"][..], &common, &["--vectors"]].concat();
    assert!(zword_fails(&vectors).contains("exception vector table"));
    // Not a Mega Drive ROM: without --arch the file is not taken for 68000.
    let plain = zword(&["firmware", "inspect", &program, "--store", store]);
    assert!(plain.get("m68k").is_none(), "{plain}");

    let select = [
        &["firmware", "select"][..],
        &common,
        &["--entry", "0x400080"],
    ]
    .concat();
    let selected = zword(&select);
    assert_eq!(selected["payload_kind"], "m68k_raw");
    let view = &selected["view"];
    assert_eq!(view["base"], 0x40_0000);
    assert_eq!(view["base_state"], "user_supplied");
    assert_eq!(view["entry"], 0x40_0080);
    assert_eq!(view["segments"][0]["address"], 0x40_0000);
    let id = selected["binary_id"].as_str().unwrap();

    // `length`: a byte loop over the string argument on the stack. With no
    // convention chosen the pointer it leaves in A0 may be a result: it is
    // named and the function is partial.
    let length = decompile(id, "0x400000", store);
    assert_eq!(length["status"], "partial", "{length}");
    let text = length["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("return v2; /* a0 = v1: left for the caller, may be a result */"),
        "{text}"
    );
    assert!(
        text.contains("m68k_sp + 4") && text.contains("uint8_t"),
        "{text}"
    );
    assert!(text.contains("return 0;"), "{text}");

    // `mix`: shifts by a constant and by a register, a save and restore of
    // D2 on the stack. The restored D2 is not reported; the scratch D1 is.
    let mix = decompile(id, "0x400054", store);
    assert_eq!(mix["status"], "partial", "{mix}");
    let text = mix["pseudocode"].as_str().unwrap();
    assert!(
        text.contains("/* d1 = ") && !text.contains("d2 = "),
        "{text}"
    );
    assert!(text.contains("<< 7") && text.contains("<< 5"), "{text}");
    assert!(
        text.contains("0x3f"),
        "a register count is taken modulo 64: {text}"
    );

    // `entry` calls the others: partial, since no convention is assumed.
    let entry = decompile(id, "0x400080", store);
    assert_eq!(entry["status"], "partial", "{entry}");
    for callee in ["sub_400018", "sub_400000", "sub_400054", "sub_400038"] {
        assert!(entry.to_string().contains(callee), "{callee}: {entry}");
    }

    // The sweep finds the four callees from the one entry the user gave.
    let (finished, addresses) = sweep(id, store);
    assert_eq!(
        addresses,
        [0x40_0000, 0x40_0018, 0x40_0038, 0x40_0054, 0x40_0080]
    );
    assert_eq!(finished["progress"]["failed"], 0, "{finished}");

    // The same bytes as a 68020 image select a different view.
    let other = zword(&[
        "firmware", "select", &program, "--arch", "m68020", "--base", "0x400000", "--store", store,
    ]);
    assert_eq!(other["view"]["architecture"], "m68020");
    assert_ne!(other["binary_id"], selected["binary_id"]);
    assert!(other["view"].get("entry").is_none_or(Value::is_null));
    fs::remove_dir_all(root).unwrap();
}

/// The pseudocode and status of the function at `address`.
fn shown(id: &str, address: &str, store: &str) -> (String, String) {
    let reply = decompile(id, address, store);
    (
        reply["pseudocode"].as_str().unwrap().to_owned(),
        reply["status"].as_str().unwrap().to_owned(),
    )
}

/// With no convention chosen, a value a function leaves for its caller
/// outside D0 is named in the text and makes the function partial: it is
/// never dropped from a function reported complete.
#[test]
fn values_left_outside_d0_are_named_and_partial() {
    let root = scratch("results");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let selected = zword(&[
        "firmware",
        "select",
        &fixture("results.bin"),
        "--arch",
        "m68k",
        "--base",
        "0x1000",
        "--store",
        store,
    ]);
    assert!(selected["view"].get("abi").is_none(), "{selected}");
    assert_eq!(selected["m68k"]["abi"], "none");
    let id = selected["binary_id"].as_str().unwrap();
    let left = ": left for the caller, may be a result */";

    // double_in_d1: the result is in D1 only.
    let (text, status) = shown(id, "0x1000", store);
    assert_eq!(status, "partial", "{text}");
    assert!(
        text.contains(&format!("return; /* d1 = m68k_d0 + m68k_d0{left}")),
        "{text}"
    );
    // entry_in_a0: a pointer in A0.
    let (text, status) = shown(id, "0x1006", store);
    assert_eq!(status, "partial", "{text}");
    assert!(
        text.contains("/* a0 = ") && text.contains("0x106e"),
        "{text}"
    );
    assert!(text.contains(left), "{text}");
    // below_ten: a compare and a return; the answer is the carry flag.
    let (text, status) = shown(id, "0x1010", store);
    assert_eq!(status, "partial", "{text}");
    assert!(
        text.contains("c = (uint16_t)m68k_d0 < 0xa")
            && text.contains("z = (uint16_t)m68k_d0 == 0xa"),
        "{text}"
    );
    assert!(text.contains(left), "{text}");
    // Its caller branches on what the call left: partial, as every caller
    // is without a convention.
    let (text, status) = shown(id, "0x1016", store);
    assert_eq!(status, "partial", "{text}");
    assert!(text.contains("sub_1010("), "{text}");
    // restores: D2, D3 and A2 are saved, used and reloaded from their own
    // slots. Nothing but D0 is handed back, and the function is complete.
    let (text, status) = shown(id, "0x101e", store);
    assert_eq!(status, "complete", "{text}");
    assert!(text.contains("return m68k_d0 + m68k_d0;"), "{text}");
    assert!(!text.contains("left for the caller"), "{text}");
    // framed: the same through `link`/`unlk` and one push.
    let (text, status) = shown(id, "0x1032", store);
    assert_eq!(status, "complete", "{text}");
    assert!(!text.contains("left for the caller"), "{text}");
    // divide: quotient in D0, remainder in D1. The return statement shows
    // the first and names the second. (The divide itself is lifted as
    // partial: a quotient that overflows is not modelled.)
    let (text, status) = shown(id, "0x104c", store);
    assert_eq!(status, "partial", "{text}");
    assert!(
        text.contains("% (uint32_t)0xa") && text.contains("/* d1 = "),
        "{text}"
    );
    // clobbers_d2: a register a C caller would expect back.
    let (text, status) = shown(id, "0x105e", store);
    assert_eq!(status, "partial", "{text}");
    assert!(
        text.contains(&format!("return m68k_d0 + 1; /* d2 = m68k_d0 + 1{left}")),
        "{text}"
    );
    // branches: D0 is written on one path only, so no return statement
    // shows it. It is named; and the test a branch read leaves no flag
    // result.
    let (text, status) = shown(id, "0x1066", store);
    assert_eq!(status, "partial", "{text}");
    assert!(
        text.contains(&format!("/* d0 (written on some paths){left}")),
        "{text}"
    );
    assert!(!text.contains("z = "), "{text}");

    // The reasons are in the diagnostics of each result.
    for (address, reason) in [
        (
            "0x1010",
            "the condition codes of a compare or test reach the return unread; they may be a result",
        ),
        (
            "0x1000",
            "a value the function wrote is left in a register other than d0 at the return; it may be a result",
        ),
    ] {
        let reply = decompile(id, address, store);
        let artifact = reply["decompilation"]["artifact_id"].as_str().unwrap();
        let diagnostics = zword(&[
            "read-decompilation-diagnostics",
            id,
            address,
            artifact,
            "--store",
            store,
        ]);
        assert_eq!(diagnostics["unknown_count"], 1, "{diagnostics}");
        assert_eq!(
            diagnostics["unknowns"][0]["reason"], reason,
            "{diagnostics}"
        );
    }
    fs::remove_dir_all(root).unwrap();
}

/// `--abi gcc`: calls keep the stack pointer and the preserved registers,
/// stack arguments are read by name and shown at calls, memory prints in
/// the target's byte order and results have their width.
#[test]
fn the_gcc_convention_recovers_arguments_and_results() {
    let root = scratch("gcc");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let program = fixture("prog.bin");
    let common = ["--arch", "m68k", "--base", "0x400000", "--store", store];

    let error = zword_fails(
        &[
            &["firmware", "select", &program, "--abi", "pascal"],
            &common[..],
        ]
        .concat(),
    );
    assert!(
        error.contains("unknown --abi pascal: none or gcc"),
        "{error}"
    );

    let plain = zword(&[&["firmware", "select", &program], &common[..]].concat());
    let selected = zword(
        &[
            &["firmware", "select", &program, "--abi", "gcc"],
            &common[..],
        ]
        .concat(),
    );
    // The convention is part of the view, so its graphs and plans are its
    // own.
    assert_eq!(selected["view"]["abi"], "gcc");
    assert_eq!(selected["view"]["architecture"], "m68k_gcc");
    assert_eq!(selected["m68k"]["abi"], "gcc");
    assert_eq!(plain["view"]["architecture"], "m68k");
    assert_ne!(selected["binary_id"], plain["binary_id"]);
    let id = selected["binary_id"].as_str().unwrap();

    // `length`: the parameter by name, the result 32 bits wide, no byte
    // swap in sight.
    let (text, status) = shown(id, "0x400000", store);
    assert_eq!(status, "complete", "{text}");
    assert!(
        text.contains("uint32_t sub_400000(uint32_t stack_4)"),
        "{text}"
    );
    assert!(text.contains("uint32_t v1 = stack_4;"), "{text}");
    assert!(
        !text.contains("__byte_swap") && !text.contains("uint64_t"),
        "{text}"
    );

    // `mix` saves D2 and reloads it: the save is not shown, and says so.
    let (text, status) = shown(id, "0x400054", store);
    assert_eq!(status, "complete", "{text}");
    assert!(
        text.contains("// assumes: saves of m68k_d2 not shown"),
        "{text}"
    );
    assert!(!text.contains("m68k_d2;"), "{text}");

    // `entry`: four calls with their stack arguments, results flowing from
    // one call into the next. What rests on the convention is marked.
    let (text, status) = shown(id, "0x400080", store);
    assert_eq!(status, "complete", "{text}");
    assert!(
        text.contains("// assumes: m68k_gcc at 4 calls with inferred arguments"),
        "{text}"
    );
    let confidence = &decompile(id, "0x400080", store)["decompilation"]["confidence"];
    assert_eq!(confidence["abi_assumed_calls"], 4, "{confidence}");
    assert_eq!(confidence["min"], "medium", "{confidence}");
    for line in [
        "uint32_t sub_400080(uint32_t stack_4, uint32_t stack_8)",
        "sub_400018(v2, v1) /* arguments inferred */",
        "sub_400000(0x4000ca) /* arguments inferred */",
        "sub_400054(v4, 5) /* arguments inferred */",
        "return sub_400038(v5, 0xfffffc18, 0x3e8) /* arguments inferred */;",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
    assert!(
        !text.contains("__byte_swap") && !text.contains("unknown"),
        "{text}"
    );

    // The same function with no convention: partial, every call unknown.
    let plain_id = plain["binary_id"].as_str().unwrap();
    let (text, status) = shown(plain_id, "0x400080", store);
    assert_eq!(status, "partial", "{text}");
    assert!(text.contains("/* unknown arguments */"), "{text}");

    // A frame pointer, a pointer result read from A0 and three saved
    // registers restored through the frame.
    let selected = zword(&[
        "firmware",
        "select",
        &fixture("abi.bin"),
        "--arch",
        "m68k",
        "--base",
        "0x8000",
        "--abi",
        "gcc",
        "--entry",
        "0x8078",
        "--store",
        store,
    ]);
    let id = selected["binary_id"].as_str().unwrap();
    // `weigh`: first * 3 + second * 5 + third.
    let (text, status) = shown(id, "0x8054", store);
    assert_eq!(status, "complete", "{text}");
    assert!(
        text.contains("uint32_t sub_8054(uint32_t stack_4, uint32_t stack_8, uint32_t stack_c)"),
        "{text}"
    );
    assert!(
        text.contains("// assumes: saves of m68k_a6 not shown"),
        "{text}"
    );
    // `find`: the list walk.
    let (text, status) = shown(id, "0x8000", store);
    assert_eq!(status, "complete", "{text}");
    assert!(text.contains("*(uint32_t*)(v1 + 4)"), "{text}");
    // `entry`: the pointer `find` returns is read from A0.
    let (text, status) = shown(id, "0x8078", store);
    assert_eq!(status, "complete", "{text}");
    for line in [
        "saves of m68k_a6, m68k_d2, m68k_d3, m68k_a2 not shown",
        "sub_8000(v1, v2) /* arguments inferred */;",
        "= __result_m68k_a0();",
        "return 0xffffffff;",
        "sub_8030(v1) /* arguments inferred */",
        "return sub_8054(",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
    assert!(!text.contains("__byte_swap"), "{text}");
    assert!(!text.contains("left for the caller"), "{text}");

    // The sweep finds the callees and nothing fails.
    let (finished, addresses) = sweep(id, store);
    assert_eq!(addresses, [0x8000, 0x8030, 0x8054, 0x8078]);
    let progress = &finished["progress"];
    assert_eq!(progress["failed"], 0, "{finished}");
    assert_eq!(progress["partial"], 0, "{finished}");
    assert_eq!(progress["complete"], 4, "{finished}");

    // --abi is refused where it means nothing.
    let error = zword_fails(&[
        "firmware", "inspect", &program, "--arch", "arm", "--abi", "gcc",
    ]);
    assert!(
        error.contains("--abi is for a raw 68000-family image"),
        "{error}"
    );
    fs::remove_dir_all(root).unwrap();
}
