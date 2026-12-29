//! End-to-end checks of firmware operations through the CLI.
//!
//! Fixtures are built here byte by byte. Expected values come from the
//! fixture layout (addresses, strings, digests computed by the test's own
//! reference SHA-1 vectors), never from zword's output.

use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

const BASE: u64 = 0x1_8000_0000;

fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("zword-firmware-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn zword(args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .answer()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "zword {args:?} failed: {}{}",
        stdout,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_str(stdout.trim()).unwrap_or_else(|error| panic!("{error}: {stdout}"))
}

fn put(image: &mut [u8], offset: usize, insn: u32) {
    image[offset..offset + 4].copy_from_slice(&insn.to_le_bytes());
}

/// ADR Xd, target (A64: immlo in bits 29-30, immhi in bits 5-23).
fn adr(pc: u64, target: u64, rd: u32) -> u32 {
    let delta = (target as i64 - pc as i64) as u64 & 0x1f_ffff;
    0x1000_0000 | (((delta >> 2) as u32 & 0x7_ffff) << 5) | ((delta as u32 & 3) << 29) | rd
}

/// BL target (imm26 word displacement).
fn bl(pc: u64, target: u64) -> u32 {
    0x9400_0000 | (((target as i64 - pc as i64) / 4) as u32 & 0x03ff_ffff)
}

/// A raw AArch64 iBoot-like image linked at BASE: banner block, a reset
/// path that compares ADR(_start) with its literal link address, `main`
/// calling `panic(__func__, fmt)`, and a console command table.
fn iboot_image() -> Vec<u8> {
    let mut image = vec![0_u8; 0x3000];
    put(&mut image, 0x000, 0x1400_0100); // b 0x400
    let banner = b"iBoot for j42d, Copyright 2007-2015, Apple Inc.";
    image[0x200..0x200 + banner.len()].copy_from_slice(banner);
    image[0x240..0x247].copy_from_slice(b"RELEASE");
    image[0x280..0x28f].copy_from_slice(b"iBoot-2817.1.94");
    put(&mut image, 0x400, adr(0x400, 0, 0)); // adr x0, _start
    put(
        &mut image,
        0x404,
        0x5800_0001 | (((0x800 - 0x404) / 4) << 5),
    ); // ldr x1, =BASE
    put(&mut image, 0x408, 0xeb01_001f); // cmp x0, x1
    put(&mut image, 0x40c, bl(0x40c, 0x500)); // bl main
    put(&mut image, 0x410, 0x1400_0000); // b .
    image[0x800..0x808].copy_from_slice(&BASE.to_le_bytes());
    // main: stp; mov x29, sp; adr x0, "main_loop"; adr x1, fmt; bl panic; ldp; ret
    put(&mut image, 0x500, 0xa9bf_7bfd);
    put(&mut image, 0x504, 0x9100_03fd);
    put(&mut image, 0x508, adr(0x508, 0x1000, 0));
    put(&mut image, 0x50c, adr(0x50c, 0x1010, 1));
    put(&mut image, 0x510, bl(0x510, 0x600));
    put(&mut image, 0x514, 0xa8c1_7bfd);
    put(&mut image, 0x518, 0xd65f_03c0);
    put(&mut image, 0x600, 0xd65f_03c0); // panic: ret
    put(&mut image, 0x700, 0xd65f_03c0); // command handlers
    put(&mut image, 0x740, 0xd65f_03c0);
    put(&mut image, 0x780, 0xd65f_03c0);
    // Strings and a 24-byte-record command table in the data page.
    let strings: [(usize, &[u8]); 8] = [
        (0x1000, b"main_loop\0"),
        (0x1010, b"unexpected state %d\0"),
        (0x1100, b"help\0"),
        (0x1110, b"reset\0"),
        (0x1120, b"go\0"),
        (0x1130, b"list commands\0"),
        (0x1150, b"reboot the device\0"),
        (0x1170, b"jump to an address\0"),
    ];
    for (offset, text) in strings {
        image[offset..offset + text.len()].copy_from_slice(text);
    }
    let table = [
        (0x1100, 0x700, 0x1130),
        (0x1110, 0x740, 0x1150),
        (0x1120, 0x780, 0x1170),
    ];
    for (index, (name, handler, help)) in table.iter().enumerate() {
        let record = 0x2000 + index * 24;
        for (slot, offset) in [name, handler, help].iter().enumerate() {
            image[record + slot * 8..record + slot * 8 + 8]
                .copy_from_slice(&(BASE + **offset as u64).to_le_bytes());
        }
    }
    image
}

fn der(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag];
    let length = value.len();
    if length < 128 {
        encoded.push(length as u8);
    } else {
        let bytes = (length as u32).to_be_bytes();
        let first = bytes.iter().position(|&byte| byte != 0).unwrap();
        encoded.push(0x80 | (4 - first) as u8);
        encoded.extend_from_slice(&bytes[first..]);
    }
    encoded.extend_from_slice(value);
    encoded
}

fn im4p(kind: &[u8; 4], payload: &[u8], keybag: bool) -> Vec<u8> {
    let mut value = der(0x16, b"IM4P");
    value.extend(der(0x16, kind));
    value.extend(der(0x16, b"iBoot-2817.1.94"));
    value.extend(der(0x04, payload));
    if keybag {
        let mut entries = Vec::new();
        for (kind, fill) in [(1_u8, 0x11_u8), (2, 0x22)] {
            let mut entry = der(0x02, &[kind]);
            entry.extend(der(0x04, &[fill; 16]));
            entry.extend(der(0x04, &[fill + 1; 32]));
            entries.extend(der(0x30, &entry));
        }
        value.extend(der(0x04, &der(0x30, &entries)));
    }
    der(0x30, &value)
}

fn hex(value: &Value) -> u64 {
    match value {
        Value::Number(number) => number.as_u64().unwrap(),
        Value::String(text) => u64::from_str_radix(text.trim_start_matches("0x"), 16).unwrap(),
        other => panic!("not an address: {other}"),
    }
}

#[test]
fn iboot_inspect_select_and_native_analysis() {
    let root = scratch("iboot");
    let store = root.join("store");
    let path = root.join("iBoot.raw");
    fs::write(&path, iboot_image()).unwrap();
    let path_text = path.to_str().unwrap();
    let store_text = store.to_str().unwrap();

    let report = zword(&["firmware", "inspect", path_text]);
    assert_eq!(report["payload_kind"], "iboot_family");
    let iboot = &report["iboot"];
    assert_eq!(iboot["banner"]["family"], "iBoot");
    assert_eq!(iboot["banner"]["version"], "2817.1.94");
    assert_eq!(iboot["architecture"], "aarch64");
    assert_eq!(hex(&iboot["base"]["base"]), BASE);
    assert_eq!(iboot["base"]["state"], "inferred");
    assert_eq!(
        iboot["base"]["evidence"][0]["kind"],
        "self_relocation_compare"
    );
    assert_eq!(hex(&iboot["base"]["evidence"][0]["literal_offset"]), 0x800);
    assert_eq!(iboot["layout"]["state"], "inferred_layout");
    assert_eq!(iboot["layout"]["code_end"], 0x1000);
    assert_eq!(report["symbol_summary"]["commands"], 3);

    let commands = zword(&[
        "firmware",
        "iboot-symbols",
        path_text,
        "--symbol-kind",
        "commands",
    ]);
    let names: Vec<_> = commands["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|record| {
            (
                record["name"].as_str().unwrap().to_owned(),
                hex(&record["handler"]),
            )
        })
        .collect();
    assert_eq!(
        names,
        [
            ("help".to_owned(), BASE + 0x700),
            ("reset".to_owned(), BASE + 0x740),
            ("go".to_owned(), BASE + 0x780)
        ]
    );
    assert_eq!(commands["records"][1]["help"], "reboot the device");

    // A user base overrides inference and is labelled.
    let overridden = zword(&["firmware", "inspect", path_text, "--base", "0x40000000"]);
    assert_eq!(overridden["iboot"]["base"]["state"], "user_supplied");
    assert_eq!(hex(&overridden["iboot"]["base"]["base"]), 0x4000_0000);

    let selected = zword(&["firmware", "select", path_text, "--store", store_text]);
    assert_eq!(selected["status"], "complete");
    let id = selected["binary_id"].as_str().unwrap().to_owned();
    assert_eq!(selected["view"]["architecture"], "aarch64");
    assert_eq!(selected["view"]["base_state"], "inferred");
    assert_eq!(hex(&selected["view"]["segments"][0]["address"]), BASE);
    assert_eq!(selected["view"]["segments"][0]["executable"], true);
    assert_eq!(selected["view"]["segments"][1]["executable"], false);

    let main = format!("0x{:x}", BASE + 0x500);
    let decompiled = zword(&[
        "decompile",
        &id,
        &main,
        "--store",
        store_text,
        "--assume-entry",
    ]);
    let text = decompiled["pseudocode"].as_str().unwrap_or_default();
    assert!(
        text.contains(&format!("{:x}", BASE + 0x600)),
        "pseudocode should show the call to panic: {decompiled}"
    );
    let callers = zword(&[
        "callers",
        &id,
        &format!("0x{:x}", BASE + 0x600),
        "--store",
        store_text,
        "--budget-ms",
        "60000",
    ]);
    assert!(
        callers.to_string().contains(&format!("{:x}", BASE + 0x510)),
        "callers of panic should include the call site in main: {callers}"
    );

    // A whole-image sweep reaches the reset path, main and panic.
    let prepared = zword(&["sweep-prepare", &id, "--store", store_text]);
    let sweep = prepared["sweep_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{prepared}"))
        .to_owned();
    zword(&[
        "sweep-run",
        &id,
        &sweep,
        "--store",
        store_text,
        "--all",
        "--workers",
        "1",
    ]);
    let page = zword(&["sweep-page", &id, &sweep, "--store", store_text]);
    let text = page.to_string();
    for offset in [0_u64, 0x500, 0x600] {
        let address = BASE + offset;
        assert!(
            text.contains(&format!("{address:x}")) || text.contains(&address.to_string()),
            "sweep should discover 0x{address:x}: {page}"
        );
    }
    let _ = fs::remove_dir_all(&root);
}

/// A 32-bit ARM boot image linked at 0x5ff00000: `b reset`, then
/// `sub r0, pc, #0x48` (= _start), `ldr r1, [pc, #0x1b4]` (literal at
/// 0x200 = link address), `cmp r0, r1`, `bl 0x100`; 0x100: `bx lr`.
#[test]
fn arm32_raw_image_selects_and_decompiles() {
    let base = 0x5ff0_0000_u64;
    let mut image = vec![0_u8; 0x2000];
    put(&mut image, 0x00, 0xea00_0000 | ((0x40 - 8) / 4));
    put(&mut image, 0x40, 0xe24f_0048);
    put(&mut image, 0x44, 0xe59f_11b4);
    put(&mut image, 0x48, 0xe150_0001);
    put(
        &mut image,
        0x4c,
        0xeb00_0000 | (((0x100 - 0x4c - 8) / 4) & 0x00ff_ffff),
    );
    put(&mut image, 0x50, 0xeaff_fffe); // b .
    put(&mut image, 0x100, 0xe12f_ff1e); // bx lr
    image[0x200..0x204].copy_from_slice(&(base as u32).to_le_bytes());
    image[0x1000..0x101f].copy_from_slice(b"Copyright Apple Inc. string pad");
    let root = scratch("arm32");
    let path = root.join("LLB.raw");
    fs::write(&path, &image).unwrap();
    let store = root.join("store");
    let selected = zword(&[
        "firmware",
        "select",
        path.to_str().unwrap(),
        "--store",
        store.to_str().unwrap(),
    ]);
    assert_eq!(selected["view"]["architecture"], "arm");
    assert_eq!(hex(&selected["base"]["base"]), base);
    let id = selected["binary_id"].as_str().unwrap();
    let decompiled = zword(&[
        "decompile",
        id,
        &format!("0x{base:x}"),
        "--store",
        store.to_str().unwrap(),
        "--assume-entry",
    ]);
    assert!(
        decompiled
            .to_string()
            .contains(&format!("{:x}", base + 0x100)),
        "the reset path calls 0x{:x}: {decompiled}",
        base + 0x100
    );
    let _ = fs::remove_dir_all(&root);
}

/// `--code` states where the code of a raw image is: a function defined at a
/// Thumb address there decompiles, and the view says whose word it is. Without
/// the option the view is what it was.
#[test]
fn code_ranges_of_a_raw_image_are_the_users_word() {
    let root = scratch("code-ranges");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/raw_arm32/thumb.bin"
    );
    let base = ["--arch", "arm", "--base", "0x20040000", "--store", store];
    let select = |more: &[&str]| {
        let args = [&["firmware", "select", path][..], &base[..], more].concat();
        zword(&args)
    };
    let inferred = select(&[]);
    assert_eq!(inferred["view"]["layout_state"], "inferred_layout");
    // The id 0.2.6 gives this view.
    assert_eq!(
        inferred["binary_id"],
        "0b953f4b4a9ade57e2da08ca0e21b2400ffcc1f61aa57cc561e880d0557ec36a"
    );

    let stated = select(&["--code", "0x20040000:0x20040318"]);
    let id = stated["binary_id"].as_str().unwrap();
    assert_ne!(id, inferred["binary_id"]);
    assert_eq!(stated["view"]["layout_state"], "user_supplied");
    assert_eq!(stated["layout"]["state"], "user_supplied");
    let segments = stated["view"]["segments"].as_array().unwrap();
    let shape: Vec<_> = segments
        .iter()
        .map(|segment| (segment["name"].as_str().unwrap(), &segment["executable"]))
        .collect();
    assert_eq!(shape, [("code", &true.into()), ("data", &false.into())]);
    let plan = zword(&["sweep-prepare", id, "--store", store]).to_string();
    let warning = "the code ranges are supplied by the user";
    assert!(plan.contains(warning), "{plan}");
    // The same ranges in another order and in parts are the same view.
    let parts = [
        "--code",
        "0x20040100:0x20040318",
        "--code",
        "0x20040000:0x20040100",
    ];
    assert_eq!(select(&parts)["binary_id"], id);

    // The references know the Thumb code too: `mix` has six callers, of which
    // four stand in a table and nothing leads to the others.
    let callers = zword(&["callers", id, "0x2004019c", "--store", store]);
    let rows = callers["callers"].as_array().unwrap();
    let rows: Vec<_> = rows.iter().map(|row| row["address"].as_str()).collect();
    let expected = [
        "0x200401dc",
        "0x200401f4",
        "0x20040220",
        "0x2004023c",
        "0x20040288",
        "0x200402c4",
    ];
    assert_eq!(rows, expected.map(Some), "{callers}");

    // `leftover`, which nothing leads to, by its Thumb address.
    zword(&[
        "define-function",
        id,
        "--address",
        "0x20040289",
        "--store",
        store,
    ]);
    let text = zword(&["decompile", id, "0x20040289", "--store", store]).to_string();
    assert!(text.contains("sub_20040288"), "{text}");

    // Where no code is, nothing is read as code: the first byte is no entry.
    let later = select(&["--code", "0x20040100:0x20040318"]);
    assert!(later["view"]["entry"].is_null(), "{later}");

    for (ranges, message) in [
        (&["0x20040010:0x20040010"][..], "is empty"),
        (&["0x20040020:0x20040010"], "ends before it starts"),
        (&["0x20040001:0x20040010"], "not aligned"),
        (&["0x2003fff0:0x20040010"], "outside the image"),
        (&["0x20040000:0x20050000"], "outside the image"),
        (&["20040000:20040010"], "invalid --code"),
        (&["0x20040000"], "invalid --code"),
        (
            &["0x20040000:0x20040020", "0x20040010:0x20040030"],
            "overlaps",
        ),
    ] {
        let mut args = [&["firmware", "select", path][..], &base[..]].concat();
        args.extend(ranges.iter().flat_map(|range| ["--code", range]));
        let error = zword_fails(&args);
        assert!(error.contains(message), "{ranges:?}: {error}");
    }
    // Other operations and layouts that are not inferred refuse it.
    let code = ["--code", "0x20040000:0x20040010"];
    let error = zword_fails(&[&["firmware", "inspect", path][..], &code[..]].concat());
    assert!(error.contains("--code is for select"), "{error}");
    let cortex = [
        "firmware", "select", path, "--arch", "cortex-m", "--base", "0x0",
    ];
    let error = zword_fails(&[&cortex[..], &code[..]].concat());
    assert!(error.contains("--code is for select"), "{error}");
    let _ = fs::remove_dir_all(&root);
}

/// AArch64 code is aligned to four bytes.
#[test]
fn code_ranges_of_an_aarch64_image_hold_whole_instructions() {
    let root = scratch("code-ranges-a64");
    let (path, store) = (root.join("a64.raw"), root.join("store"));
    let mut image = [0_u8; 0x20];
    put(&mut image, 0, 0xd65f_03c0); // ret
    fs::write(&path, image).unwrap();
    let common = [
        "firmware",
        "select",
        path.to_str().unwrap(),
        "--arch",
        "aarch64",
        "--base",
        "0x8000",
        "--store",
        store.to_str().unwrap(),
        "--code",
    ];
    let stated = zword(&[&common[..], &["0x8000:0x8004"]].concat());
    assert_eq!(stated["view"]["layout_state"], "user_supplied");
    let error = zword_fails(&[&common[..], &["0x8000:0x8006"]].concat());
    assert!(error.contains("multiples of 4"), "{error}");
    let _ = fs::remove_dir_all(&root);
}

/// A Cortex-M flash dump for base 0x08000000: initial SP, a reset vector to
/// 0x08000040 (`movs r0, #42; bx lr`) and, reached by no vector or call,
/// 0x08000050: `adds r0, #1; bx lr`.
fn cortex_m_flash() -> [u8; 0x54] {
    let mut image = [0; 0x54];
    put(&mut image, 0, 0x2000_8000);
    put(&mut image, 4, 0x0800_0041);
    image[0x40..0x44].copy_from_slice(&[0x2a, 0x20, 0x70, 0x47]);
    image[0x50..].copy_from_slice(&[0x01, 0x30, 0x70, 0x47]);
    image
}

/// Run zword expecting failure; return its stdout and stderr.
fn zword_fails(args: &[&str]) -> String {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .answer()
        .expect("running zword");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(!output.status.success(), "zword {args:?} succeeded: {text}");
    text
}

#[test]
fn cortex_m_flash_uses_the_thumb_reset_vector() {
    let root = scratch("cortex-m");
    let path = root.join("flash.bin");
    let store = root.join("store");
    fs::write(&path, cortex_m_flash()).unwrap();
    let path = path.to_str().unwrap();
    let store = store.to_str().unwrap();
    let args = [
        path,
        "--arch",
        "cortex-m",
        "--base",
        "0x08000000",
        "--store",
        store,
    ];
    let inspect = zword(&[&["firmware", "inspect"][..], &args].concat());
    assert_eq!(inspect["payload_kind"], "cortex_m");
    assert_eq!(inspect["cortex_m"]["initial_sp"], 0x2000_8000);
    assert_eq!(inspect["cortex_m"]["reset_vector"], 0x0800_0041);
    let selected = zword(&[&["firmware", "select"][..], &args].concat());
    let view = &selected["view"];
    assert_eq!(view["entry"], 0x0800_0040);
    assert_eq!(view["entry"], inspect["cortex_m"]["entry"]);
    assert_eq!(view["entry_mode"], "thumb");
    assert_eq!(view["segments"][0]["executable"], false);
    let id = selected["binary_id"].as_str().unwrap();
    zword(&[
        "analyze-id",
        id,
        "--address",
        "0x08000040",
        "--store",
        store,
    ]);
    let graph = zword(&["read", id, "0x08000040", "--store", store]);
    assert_eq!(graph["arm_mode"], "thumb");
    let insns = &graph["blocks"][0]["instructions"];
    assert_eq!(insns[0]["address"], 0x0800_0040);
    assert_eq!(insns[0]["bytes"], "2a20");
    assert!(insns[0]["text"].as_str().unwrap().starts_with("mov"));
    assert_eq!(insns[1]["bytes"], "7047");
    assert!(insns[1]["text"].as_str().unwrap().starts_with("bx"));
    fs::remove_dir_all(root).unwrap();
}

/// A Cortex-M core executes only Thumb, so any flash address reads and
/// decompiles as Thumb without a sweep spreading the mode from the reset
/// handler. A plain `--arch arm` view of the same bytes knows no mode there.
#[test]
fn cortex_m_flash_decodes_non_entry_functions_as_thumb() {
    let root = scratch("cortex-m-callee");
    let path = root.join("flash.bin");
    fs::write(&path, cortex_m_flash()).unwrap();
    let path = path.to_str().unwrap();
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let base = ["--base", "0x08000000", "--store", store];
    let selected = zword(
        &[
            &["firmware", "select", path, "--arch", "cortex-m"][..],
            &base,
        ]
        .concat(),
    );
    let id = selected["binary_id"].as_str().unwrap();
    // No analyze-id or sweep has run. Nothing calls 0x08000050, so its
    // ownership needs --assume-entry; its Thumb mode comes from the core.
    let decompiled = zword(&[
        "decompile",
        id,
        "0x08000050",
        "--assume-entry",
        "--store",
        store,
    ]);
    let text = decompiled.to_string();
    assert!(text.contains("+ 1"), "adds r0, #1 returns r0 + 1: {text}");
    zword(&[
        "analyze-id",
        id,
        "--address",
        "0x08000050",
        "--store",
        store,
    ]);
    let graph = zword(&["read", id, "0x08000050", "--store", store]);
    assert_eq!(graph["arm_mode"], "thumb");
    let insns = &graph["blocks"][0]["instructions"];
    assert_eq!(insns[0]["address"], 0x0800_0050);
    assert_eq!(insns[0]["bytes"], "0130");
    assert!(insns[0]["text"].as_str().unwrap().starts_with("add"));
    assert_eq!(insns[1]["bytes"], "7047");
    // Odd addresses and the non-executable initial vectors stay unverified.
    for address in ["0x08000051", "0x08000004"] {
        let error = zword_fails(&["analyze-id", id, "--address", address, "--store", store]);
        assert!(error.contains("no verified ARM32 code mode"), "{error}");
    }

    let selected = zword(&[&["firmware", "select", path, "--arch", "arm"][..], &base].concat());
    let id = selected["binary_id"].as_str().unwrap();
    assert!(selected["view"].get("entry_mode").is_none());
    for operation in [
        &["decompile", id, "0x08000050", "--assume-entry"][..],
        &["analyze-id", id, "--address", "0x08000050"],
    ] {
        let error = zword_fails(&[operation, &["--store", store]].concat());
        assert!(
            error.contains("0x8000050 has no verified ARM32 code mode"),
            "{error}"
        );
    }
    fs::remove_dir_all(root).unwrap();
}

/// A thin arm64 Mach-O (MH_EXECUTE) with one r-x `__TEXT` segment mapping
/// file offset 0x1000 at `vmaddr`.
fn macho_app(vmaddr: u64, code: &[u8]) -> Vec<u8> {
    let mut image = Vec::new();
    for word in [0xfeed_facf_u32, 0x0100_000c, 0, 2, 1, 72, 0, 0] {
        image.extend(word.to_le_bytes());
    }
    image.extend(0x19_u32.to_le_bytes());
    image.extend(72_u32.to_le_bytes());
    let mut name = [0_u8; 16];
    name[..6].copy_from_slice(b"__TEXT");
    image.extend(name);
    for value in [vmaddr, 0x1000, 0x1000, code.len() as u64] {
        image.extend(value.to_le_bytes());
    }
    for word in [5_u32, 5, 0, 0] {
        image.extend(word.to_le_bytes());
    }
    image.resize(0x1000, 0);
    image.extend_from_slice(code);
    image.resize(0x2000, 0);
    image
}

#[test]
fn sep_firmware_children_select_as_their_own_images() {
    let mut image = vec![0_u8; 0x2000];
    image[0x400..0x404].copy_from_slice(&4_u32.to_le_bytes());
    image[0x404..0x408].copy_from_slice(&0x1000_u32.to_le_bytes());
    image[0x408..0x418].copy_from_slice(b"Built by legion2");
    let vm = 0x10_0000_u64;
    // app code: bl +8 ; ret ; ret
    let mut code = Vec::new();
    for word in [0x9400_0002_u32, 0xd65f_03c0, 0xd65f_03c0] {
        code.extend(word.to_le_bytes());
    }
    image.extend(macho_app(vm, &code));
    let root = scratch("sep");
    let path = root.join("sep-firmware.im4p");
    fs::write(&path, im4p(b"sepi", &image, false)).unwrap();
    let apps = zword(&["firmware", "sep-apps", path.to_str().unwrap()]);
    assert_eq!(apps["kind"], "sep_firmware");
    assert_eq!(apps["legion"]["header_offset"], 0x1000);
    // No init name at the reconstructed header slot: the table is reported, not guessed.
    assert_eq!(apps["app_table"]["state"], "unrecognized");
    let children = apps["children"].as_array().unwrap();
    assert_eq!(children.len(), 2);
    assert_eq!(children[0]["role"], "kernel_or_root");
    assert_eq!(children[0]["size"], 0x2000);
    assert_eq!(children[1]["format"], "macho");
    assert_eq!(children[1]["file_offset"], 0x2000);
    assert_eq!(children[1]["segments"][0]["file_offset"], 0x3000);

    let store = root.join("store");
    let selected = zword(&[
        "firmware",
        "select",
        path.to_str().unwrap(),
        "--child",
        "1",
        "--store",
        store.to_str().unwrap(),
    ]);
    assert_eq!(selected["view"]["base_state"], "declared");
    assert_eq!(hex(&selected["view"]["segments"][0]["address"]), vm);
    let id = selected["binary_id"].as_str().unwrap();
    let decompiled = zword(&[
        "decompile",
        id,
        &format!("0x{vm:x}"),
        "--store",
        store.to_str().unwrap(),
        "--assume-entry",
    ]);
    assert!(
        decompiled.to_string().contains(&format!("{:x}", vm + 8)),
        "the app calls 0x{:x}: {decompiled}",
        vm + 8
    );
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn encrypted_im4p_is_reported_and_a_wrong_key_fails_without_output() {
    let root = scratch("encrypted");
    let path = root.join("iBSS.im4p");
    // The payload is opaque ciphertext; its keybags are fixture values.
    fs::write(&path, im4p(b"ibss", &[0x5a; 4096], true)).unwrap();
    let path_text = path.to_str().unwrap();
    let report = zword(&["firmware", "inspect", path_text]);
    assert_eq!(report["status"], "encrypted");
    let keybags = report["encryption"]["keybags"].as_array().unwrap();
    assert_eq!(keybags.len(), 2);
    assert_eq!(keybags[0]["kind"], 1);
    assert_eq!(keybags[0]["kind_name"], "production");
    assert_eq!(keybags[0]["wrapped_iv"], "11".repeat(16));
    assert_eq!(keybags[1]["kind_name"], "development");
    assert_eq!(keybags[1]["wrapped_key"], "23".repeat(32));

    let store = root.join("store");
    let wrong = zword(&[
        "firmware",
        "decrypt",
        path_text,
        "--iv-key",
        &"00".repeat(48),
        "--store",
        store.to_str().unwrap(),
    ]);
    assert_eq!(wrong["status"], "failed");
    assert_eq!(
        wrong["decryption"]["reason"],
        "decrypted_payload_unrecognized"
    );
    assert!(wrong.get("binary_id").is_none());
    let _ = fs::remove_dir_all(&root);
}

fn dt_property(name: &str, value: &[u8]) -> Vec<u8> {
    let mut encoded = vec![0_u8; 32];
    encoded[..name.len()].copy_from_slice(name.as_bytes());
    encoded.extend((value.len() as u32).to_le_bytes());
    encoded.extend_from_slice(value);
    encoded.resize(encoded.len().div_ceil(4) * 4, 0);
    encoded
}

fn dt_node(properties: &[Vec<u8>], children: &[Vec<u8>]) -> Vec<u8> {
    let mut encoded = (properties.len() as u32).to_le_bytes().to_vec();
    encoded.extend((children.len() as u32).to_le_bytes());
    for property in properties {
        encoded.extend(property);
    }
    for child in children {
        encoded.extend(child);
    }
    encoded
}

#[test]
fn devicetree_and_trust_cache_payloads_decode_from_im4p() {
    let root = scratch("dt");
    let mut reg = Vec::new();
    for word in [0x3510_0000_u32, 0x2, 0x8000, 0] {
        reg.extend(word.to_le_bytes());
    }
    let tree = dt_node(
        &[
            dt_property("name", b"device-tree\0"),
            dt_property("compatible", b"J42dAP\0AppleTV5,3\0"),
        ],
        &[dt_node(
            &[dt_property("name", b"arm-io\0")],
            &[dt_node(
                &[dt_property("name", b"wdt\0"), dt_property("reg", &reg)],
                &[],
            )],
        )],
    );
    let path = root.join("DeviceTree.im4p");
    fs::write(&path, im4p(b"dtre", &tree, false)).unwrap();
    let nodes = zword(&["firmware", "devicetree", path.to_str().unwrap()]);
    let paths: Vec<_> = nodes["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|node| node["path"].as_str().unwrap().to_owned())
        .collect();
    assert_eq!(paths, ["/", "/arm-io", "/arm-io/wdt"]);
    let node = zword(&[
        "firmware",
        "devicetree",
        path.to_str().unwrap(),
        "--node-path",
        "/arm-io/wdt",
    ]);
    assert_eq!(node["properties"][1]["value"]["kind"], "reg");
    // Default cells (2, 2): low word first.
    assert_eq!(
        node["properties"][1]["value"]["entries"][0]["address"],
        0x2_3510_0000_u64
    );
    assert_eq!(node["properties"][1]["value"]["entries"][0]["size"], 0x8000);

    let mut cache = 2_u32.to_le_bytes().to_vec();
    cache.extend([0xee; 16]);
    cache.extend(1_u32.to_le_bytes());
    cache.extend([0xab; 20]);
    cache.extend([2, 1, 3, 0]);
    let path = root.join("StaticTrustCache.im4p");
    fs::write(&path, im4p(b"trst", &cache, false)).unwrap();
    let page = zword(&["firmware", "trustcache", path.to_str().unwrap()]);
    assert_eq!(page["version"], 2);
    assert_eq!(page["entry_count"], 1);
    assert_eq!(page["entries"][0]["cdhash"], "ab".repeat(20));
    assert_eq!(page["entries"][0]["hash_type_name"], "sha256");
    assert_eq!(page["entries"][0]["flag_names"][0], "amfid");
    assert_eq!(page["entries"][0]["constraint_category"], 3);
    let _ = fs::remove_dir_all(&root);
}

/// A minimal IPSW: BuildManifest.plist naming a present SEP (with the
/// given digest) and an absent iBoot.
fn write_ipsw(path: &Path, sep: &[u8], sep_digest: &[u8]) {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let manifest = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>ProductVersion</key><string>9.0</string>
<key>SupportedProductTypes</key><array><string>AppleTV5,3</string></array>
<key>BuildIdentities</key><array><dict>
<key>ApChipID</key><string>0x7000</string><key>ApBoardID</key><string>0x34</string>
<key>Info</key><dict><key>DeviceClass</key><string>j42dap</string></dict>
<key>Manifest</key><dict>
<key>SEP</key><dict><key>Digest</key><data>{}</data><key>Info</key><dict><key>Path</key><string>Firmware/sep.im4p</string></dict></dict>
<key>iBoot</key><dict><key>Digest</key><data>{}</data><key>Info</key><dict><key>Path</key><string>Firmware/iBoot.im4p</string></dict></dict>
</dict></dict></array></dict></plist>"#,
        STANDARD.encode(sep_digest),
        STANDARD.encode([0_u8; 20]),
    );
    let file = fs::File::create(path).unwrap();
    let mut writer = zip::ZipWriter::new(file);
    let options = zip::write::SimpleFileOptions::default();
    writer.start_file("BuildManifest.plist", options).unwrap();
    writer.write_all(manifest.as_bytes()).unwrap();
    writer.start_file("Firmware/sep.im4p", options).unwrap();
    writer.write_all(sep).unwrap();
    writer.finish().unwrap();
}

#[test]
fn ipsw_components_map_identities_and_verify_digests() {
    let root = scratch("ipsw");
    let sep = im4p(b"sepi", b"sep", false);
    // Digest from the test's own RFC 3174 implementation, not zword's.
    let digest = sha1_reference(&sep);
    let path = root.join("fixture.ipsw");
    write_ipsw(&path, &sep, &digest);
    let report = zword(&[
        "firmware",
        "components",
        path.to_str().unwrap(),
        "--product-type",
        "AppleTV5,3",
        "--verify-digests",
    ]);
    assert_eq!(report["matching_identities"], 1);
    let components = report["identities"][0]["components"].as_array().unwrap();
    assert_eq!(components[0]["name"], "SEP");
    assert_eq!(components[0]["path"], "Firmware/sep.im4p");
    assert_eq!(components[0]["verification"]["state"], "matched");
    assert_eq!(components[1]["verification"]["state"], "member_missing");
    let none = zword(&[
        "firmware",
        "components",
        path.to_str().unwrap(),
        "--board",
        "n71ap",
    ]);
    assert_eq!(none["matching_identities"], 0);
    let _ = fs::remove_dir_all(&root);
}

/// Reference SHA-1 (RFC 3174 algorithm, written independently here).
fn sha1_reference(message: &[u8]) -> Vec<u8> {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];
    let mut data = message.to_vec();
    let bit_length = (message.len() as u64) * 8;
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend(bit_length.to_be_bytes());
    for block in data.chunks(64) {
        let mut w = [0_u32; 80];
        for t in 0..16 {
            w[t] = u32::from_be_bytes(block[4 * t..4 * t + 4].try_into().unwrap());
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (t, word) in w.iter().enumerate() {
            let (f, k) = if t < 20 {
                ((b & c) | ((!b) & d), 0x5A827999)
            } else if t < 40 {
                (b ^ c ^ d, 0x6ED9EBA1)
            } else if t < 60 {
                ((b & c) | (b & d) | (c & d), 0x8F1BBCDC)
            } else {
                (b ^ c ^ d, 0xCA62C1D6)
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(*word);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        for (slot, value) in h.iter_mut().zip([a, b, c, d, e]) {
            *slot = slot.wrapping_add(value);
        }
    }
    h.iter().flat_map(|word| word.to_be_bytes()).collect()
}

#[test]
fn reference_sha1_matches_rfc_3174() {
    assert_eq!(
        sha1_reference(b"abc"),
        [
            0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e, 0x25, 0x71, 0x78, 0x50,
            0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d
        ]
    );
}
