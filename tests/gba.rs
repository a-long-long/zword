//! End-to-end checks of Game Boy Advance ROMs through the CLI and MCP.
//!
//! The ROMs are built from the sources in `tests/fixtures/gba`; expected
//! addresses and instruction sets come from the symbols of the ELF files
//! they were made from (`*.functions.txt`), never from zword's output.

use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use serde_json::{Value, json};

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

/// Where the mixed ROM keeps the code it copies to IWRAM, and its size.
const MIXED_MAP: &str = "0x8000734:0x3000000:0xa4";
/// The same for the assembled ROM and EWRAM.
const ASM_MAP: &str = "0x80001fc:0x2000000:0x60";
/// The same for the ROM of single cases and IWRAM.
const CASES_MAP: &str = "0x8000ca4:0x3000000:0x50";
const PATHS_MAP: &str = "0x8000334:0x3000000:0x48";

/// The same for the ROM of large frames and veneers.
const FRAMES_MAP: &str = "0x8002148:0x3000000:0x10";

fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("zword-gba-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

fn folder() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gba")
}

fn fixture(name: &str) -> String {
    folder().join(name).to_str().unwrap().to_owned()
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

fn pseudocode(file: &str, address: &str, store: &str) -> (String, String) {
    let result = zword(&["decompile", file, address, "--store", store]);
    (
        result["status"].as_str().unwrap().to_owned(),
        result["pseudocode"]
            .as_str()
            .unwrap_or_else(|| panic!("{result}"))
            .to_owned(),
    )
}

/// `(instruction set, name)` by address, from the ELF symbols.
fn symbols(name: &str) -> BTreeMap<u64, (String, String)> {
    fs::read_to_string(folder().join(format!("{name}.functions.txt")))
        .unwrap()
        .lines()
        .map(|line| {
            let fields = line.split_whitespace().collect::<Vec<_>>();
            (
                u64::from_str_radix(fields[0], 16).unwrap(),
                (fields[1].to_owned(), fields[2].to_owned()),
            )
        })
        .collect()
}

/// `(status, pseudocode)` by address, from a sweep of a new export.
fn exported(id: &str, root: &Path, store: &str) -> BTreeMap<u64, (String, String)> {
    let output = root.join(format!("{id}.tsv"));
    zword(&[
        "sweep-export",
        id,
        "--output",
        output.to_str().unwrap(),
        "--store",
        store,
    ]);
    fs::read_to_string(output)
        .unwrap()
        .lines()
        .map(|line| {
            let fields = line.split('\t').collect::<Vec<_>>();
            (
                u64::from_str_radix(&fields[0][2..], 16).unwrap(),
                (fields[1].to_owned(), decoded(fields[2])),
            )
        })
        .collect()
}

/// The text a base64 field holds.
fn decoded(field: &str) -> String {
    use base64::Engine;
    let bytes = base64::engine::general_purpose::STANDARD.decode(field);
    String::from_utf8(bytes.unwrap()).unwrap()
}

/// The pseudocode of `text` without its note of assumptions.
fn code(text: &str) -> &str {
    match text.strip_prefix("// assumes: ") {
        Some(rest) => rest.split_once('\n').unwrap().1,
        None => text,
    }
    .trim_end()
}

/// `(instruction set, status)` by address, from a finished sweep.
fn sweep(id: &str, store: &str) -> BTreeMap<u64, (String, String)> {
    let prepared = zword(&["sweep-prepare", id, "--store", store]);
    let sweep_id = prepared["sweep_id"].as_str().unwrap();
    let finished = zword(&["sweep-run", id, sweep_id, "--all", "--store", store]);
    assert_eq!(finished["stop_reason"], "finished", "{finished}");
    let page = zword(&[
        "sweep-page",
        id,
        sweep_id,
        "--limit",
        "128",
        "--store",
        store,
    ]);
    page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let candidate = &entry["candidate"];
            (
                candidate["address"].as_u64().unwrap(),
                (
                    candidate["arm_mode"].as_str().unwrap().to_owned(),
                    entry["result"]["status"].as_str().unwrap().to_owned(),
                ),
            )
        })
        .collect()
}

#[test]
fn a_rom_is_recognized_and_described() {
    let root = scratch("inspect");
    let rom = fixture("mixed.gba");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let inspected = zword(&["firmware", "inspect", &rom, "--store", store]);
    let gba = &inspected["gba"];
    assert_eq!(gba["recognized_by"], "header_checks");
    let header = &gba["header"];
    assert_eq!(header["title"]["text"], "ZWORDTEST");
    assert_eq!(header["game_code"]["text"], "ZWTE");
    assert_eq!(header["maker_code"]["text"], "ZW");
    assert_eq!(header["software_version"], 1);
    assert_eq!(header["logo"], "blank");
    assert_eq!(header["complement_valid"], true);
    assert_eq!(header["boots_on_hardware"], false);
    assert_eq!(gba["save"]["status"], "inferred");
    assert_eq!(gba["save"]["save_type"], "sram");
    assert_eq!(gba["save"]["evidence"][0]["id"], "SRAM_V113");
    let names = gba["memory_map"]
        .as_array()
        .unwrap()
        .iter()
        .map(|region| region["name"].as_str().unwrap())
        .collect::<Vec<_>>();
    for name in ["ewram", "iwram", "io", "palette", "vram", "oam", "rom"] {
        assert!(names.contains(&name), "{names:?}");
    }
    let assembled = zword(&["firmware", "inspect", &fixture("asm.gba"), "--store", store]);
    assert_eq!(assembled["gba"]["save"]["save_type"], "flash");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_sweep_finds_every_function_in_its_instruction_set() {
    let root = scratch("sweep");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    // (image, copied range). Every start has a symbol: the tail that two
    // routines of libgcc's division share is a part of the first.
    for (name, map) in [
        ("mixed", MIXED_MAP),
        ("asm", ASM_MAP),
        ("cases", CASES_MAP),
        ("frames", FRAMES_MAP),
        ("paths", PATHS_MAP),
    ] {
        let rom = fixture(&format!("{name}.gba"));
        let view = zword(&["firmware", "select", &rom, "--map", map, "--store", store]);
        let id = view["binary_id"].as_str().unwrap();
        let found = sweep(id, store);
        let expected = symbols(name);
        for (address, (mode, symbol)) in &expected {
            let entry = found
                .get(address)
                .unwrap_or_else(|| panic!("{name}: {symbol} at 0x{address:x} is not found"));
            assert_eq!(&entry.0, mode, "{name}: {symbol}");
        }
        let others = found
            .keys()
            .filter(|address| !expected.contains_key(address))
            .copied()
            .collect::<Vec<_>>();
        assert_eq!(others, [0_u64; 0], "{name}");
        // The text of every function, as it was read against the sources
        // when it was recorded. After a wanted change, copy what the
        // failure prints over the file.
        let texts = exported(id, &root, store);
        assert_eq!(
            texts.keys().collect::<Vec<_>>(),
            found.keys().collect::<Vec<_>>(),
            "{name}"
        );
        let mut listing = String::new();
        for (address, (status, text)) in &texts {
            assert_eq!(status, &found[address].1, "{name}: 0x{address:x}");
            listing += &format!("==== 0x{address:x} {status}\n{}\n", text.trim_end());
        }
        let recorded = fs::read_to_string(folder().join(format!("{name}.pseudocode.txt")))
            .unwrap_or_default()
            .replace("\r\n", "\n");
        assert!(listing == recorded, "{name}.pseudocode.txt:\n{listing}");
        // A function that declares a result returns one on every path.
        for (address, (status, text)) in &texts {
            let text = code(text);
            if status == "complete" && !text.starts_with("void ") {
                assert!(
                    !text.contains("return;"),
                    "{name}: 0x{address:x} returns nothing:\n{text}"
                );
            }
        }
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn pseudocode_names_registers_bios_calls_and_switches() {
    let root = scratch("text");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let mixed = fixture("mixed.gba");
    let asm = fixture("asm.gba");

    // load_palette: DMA registers.
    let (status, text) = pseudocode(&mixed, "0x80001ac", store);
    assert_eq!(status, "complete", "{text}");
    assert!(
        text.contains("REG_DMA3SAD") && text.contains("REG_DMA3DAD"),
        "{text}"
    );
    // stop: two stores through a pointer that may be a device's. `a = b = 0`
    // would write the second one first.
    let (status, text) = pseudocode(&mixed, "0x80001fc", store);
    assert_eq!(status, "complete", "{text}");
    assert!(
        text.contains("    *(uint32_t*)(arm_r0 + 8) = 0;\n    *(uint32_t*)(arm_r0 + 0xc) = 0;\n"),
        "{text}"
    );
    // bios_div: one SWI.
    let (status, text) = pseudocode(&mixed, "0x8000554", store);
    assert_eq!(status, "complete", "{text}");
    assert!(text.contains("gba_swi_div"), "{text}");
    // bios_div_arm: the number is in the top bits of the immediate.
    let (status, text) = pseudocode(&mixed, "0x8000564", store);
    assert_eq!(status, "complete", "{text}");
    assert!(text.contains("gba_swi_div"), "{text}");
    // score: a jump table of eight cases.
    let (status, text) = pseudocode(&mixed, "0x8000268", store);
    assert_eq!(status, "complete", "{text}");
    assert!(
        text.contains("switch (") && text.contains("case 7:"),
        "{text}"
    );
    assert!(!text.contains("__opaque"), "{text}");
    // The save-memory byte is loaded once, and stored once: neither its
    // value nor the sum is ever a constant.
    let (status, text) = pseudocode(&asm, "0x80001c0", store);
    assert_eq!(status, "complete", "{text}");
    assert_eq!(
        code(&text),
        "uint32_t sub_80001c0(uint32_t arm_r0) {\n    extern uint8_t g_e000000;\n    \
         uint8_t v1 = g_e000000;\n    uint32_t v2 = arm_r0 + v1;\n    g_e000000 = v2;\n    \
         return v2;\n}"
    );
    // A constant in the ROM is read: the palette's address comes from the
    // literal pool.
    let (status, text) = pseudocode(&mixed, "0x80001ac", store);
    assert_eq!(status, "complete", "{text}");
    assert!(
        text.contains("(0x80006d8, 0x5000000, 8)") && !text.contains("g_80001"),
        "{text}"
    );
    // The case tables of the assembled ROM, with two SWIs.
    let (status, text) = pseudocode(&asm, "0x800011c", store);
    assert_eq!(status, "complete", "{text}");
    assert!(text.contains("case 0: case 4:"), "{text}");
    assert!(
        text.contains("gba_swi_div") && text.contains("gba_swi_sqrt"),
        "{text}"
    );
    let _ = fs::remove_dir_all(root);
}

#[test]
fn unmapped_memory_is_explained_and_never_read() {
    let root = scratch("memory");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let rom = fixture("mixed.gba");
    let id = zword(&["import", &rom, "--store", store])["binary_id"]
        .as_str()
        .unwrap()
        .to_owned();
    for (address, reason) in [
        ("0x4000000", "I/O registers"),
        ("0x3000000", "iwram"),
        ("0xe000000", "holds no bytes"),
        ("0xa000100", "read 0x8000100"),
        ("0x8100000", "past the end of the ROM image"),
    ] {
        let error = zword_fails(&["read-native-bytes", &id, address, "--store", store]);
        assert!(error.contains(reason), "{address}: {error}");
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_mapped_copy_is_analysed_where_it_runs() {
    let root = scratch("copy");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let rom = fixture("mixed.gba");
    let view = zword(&[
        "firmware", "select", &rom, "--map", MIXED_MAP, "--store", store,
    ]);
    assert_eq!(view["ram_copies"][0]["state"], "user_supplied");
    let id = view["binary_id"].as_str().unwrap();
    let blend = zword(&["decompile", id, "0x3000060", "--store", store]);
    assert_eq!(blend["status"], "complete", "{blend}");
    assert!(blend["pseudocode"].as_str().unwrap().contains("0x3ff"));
    // draw, in the ROM, loads its address and calls it through a register.
    let callers = zword(&["callers", id, "0x3000060", "--store", store]);
    assert!(callers.to_string().contains("0x80002e4"), "{callers}");
    // The linker's veneer jumps to the ARM function it stands for.
    let callers = zword(&["callers", id, "0x80004c8", "--store", store]);
    assert!(callers.to_string().contains("0x80006a0"), "{callers}");
    // The bytes it was copied from are data there.
    let source = zword(&["function-at", id, "0x8000798", "--store", store]);
    assert_ne!(source["match"], "entry", "{source}");

    for (arguments, message) in [
        (["--map", "0x8000734:0x6000000:0xa4"], "EWRAM"),
        (["--map", "0x8000734:0x3000000:0x1000"], "after the header"),
        (["--map", "0x8000734"], "ROM_ADDRESS:RAM_ADDRESS:SIZE"),
        (["--entry", "0x4000000"], "not in the ROM's code"),
        (["--entry", "0x80000a0"], "not in the ROM's code"),
        (["--base", "0x3000000"], "0x2000000"),
        (["--abi", "gcc"], "do not apply"),
        // The console enters the ROM in ARM state.
        (["--entry", "0x8000000:thumb"], "in ARM state"),
        (["--entry", "0x8000001"], "in ARM state"),
        (["--entry", "0x8000002:thumb"], "in ARM state"),
    ] {
        let error = zword_fails(&[
            "firmware",
            "select",
            &rom,
            arguments[0],
            arguments[1],
            "--store",
            store,
        ]);
        assert!(error.contains(message), "{arguments:?}: {error}");
    }
    let error = zword_fails(&[
        "firmware",
        "select",
        &rom,
        "--map",
        "0x8000100:0x3000000:0x20",
        "--map",
        "0x8000200:0x3000010:0x20",
        "--store",
        store,
    ]);
    assert!(error.contains("overlap"), "{error}");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn an_unrecognized_header_opens_only_on_request() {
    let root = scratch("request");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let mut bytes = fs::read(fixture("mixed.gba")).unwrap();
    bytes[0xb2] = 0;
    let path = root.join("homebrew.gba");
    fs::write(&path, &bytes).unwrap();
    let path = path.to_str().unwrap();
    zword_fails(&["decompile", path, "0x8000000", "--store", store]);
    let view = zword(&[
        "firmware", "select", path, "--arch", "gba", "--store", store,
    ]);
    assert_eq!(view["gba"]["recognized_by"], "user");
    assert_eq!(view["gba"]["header"]["fixed_byte_valid"], false);
    let id = view["binary_id"].as_str().unwrap();
    let read_keys = zword(&["decompile", id, "0x80001ec", "--store", store]);
    assert!(
        read_keys["pseudocode"]
            .as_str()
            .unwrap()
            .contains("REG_KEYINPUT"),
        "{read_keys}"
    );
    // Without a branch in the first word the user has to name an entry.
    bytes[3] = 0;
    fs::write(path, &bytes).unwrap();
    let error = zword_fails(&[
        "firmware", "select", path, "--arch", "gba", "--store", store,
    ]);
    assert!(error.contains("--entry"), "{error}");
    zword(&[
        "firmware",
        "select",
        path,
        "--arch",
        "gba",
        "--entry",
        "0x80001ed",
        "--store",
        store,
    ]);
    let _ = fs::remove_dir_all(root);
}

/// Each function shows one rule a wrong answer to which would still look
/// like plausible code. The sources are in `cases.s`.
#[test]
fn devices_resets_pools_and_far_calls_keep_what_they_do() {
    let root = scratch("cases");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let rom = fixture("cases.gba");
    let view = zword(&[
        "firmware", "select", &rom, "--map", CASES_MAP, "--store", store,
    ]);
    let texts = exported(view["binary_id"].as_str().unwrap(), &root, store);
    let addresses = symbols("cases")
        .into_iter()
        .map(|(address, (_, name))| (name, address))
        .collect::<BTreeMap<_, _>>();
    let text = |name: &str| {
        let (status, text) = &texts[&addresses[name]];
        assert_eq!(
            status == "partial",
            name == "calls_far_endless",
            "{name}: {status}\n{text}"
        );
        code(text)
    };
    let count = |name: &str, part: &str| text(name).matches(part).count();
    let in_order = |name: &str, parts: &[&str]| {
        let mut rest = text(name);
        for part in parts {
            let (_, after) = rest
                .split_once(part)
                .unwrap_or_else(|| panic!("{name}: {part} is missing or early:\n{}", text(name)));
            rest = after;
        }
    };

    // The GPIO port is a device, in every mirror of the ROM.
    in_order("gpio_read", &["return ", "REG_GPIO_DATA"]);
    in_order("gpio_wait", &["do {", "REG_GPIO_DATA", "} while ("]);
    in_order(
        "gpio_send",
        &[
            "REG_GPIO_CONTROL /* 0x80000c8 */ = 1;",
            "REG_GPIO_DIRECTION /* 0x80000c6 */ = 7;",
            "REG_GPIO_DATA = 1;",
            "REG_GPIO_DATA = 5;",
            "return ",
            "REG_GPIO_DATA",
        ],
    );
    in_order(
        "gpio_mirror",
        &[
            "v1 = REG_GPIO_DATA_WS1;",
            "return v1 - ",
            "REG_GPIO_DATA_WS1",
        ],
    );

    // Every store to a device is a command of its own.
    in_order(
        "flash_id",
        &[
            "g_e005555 = 0xaa;",
            "g_e002aaa = 0x55;",
            "g_e005555 = 0x90;",
            "g_e000000",
        ],
    );
    in_order(
        "fifo_two",
        &["REG_FIFO_A = arm_r0;", "REG_FIFO_A = arm_r1;"],
    );
    in_order(
        "dma_restart",
        &[
            "REG_DMA3CNT_L = 0;",
            "REG_DMA3SAD /* 0x40000d4 */ = arm_r0;",
            "REG_DMA3CNT_L = 0x84000010;",
        ],
    );
    in_order(
        "timer_restart",
        &["REG_TM0CNT_H = 0;", "REG_TM0CNT_H = 0x80;"],
    );
    in_order("timer_stop", &["= 0;", "= 0xc0;"]);
    in_order("pointer_pair", &["= 0xaa;", "= 0x55;"]);
    assert_eq!(count("pointer_pair", "*(uint16_t*)arm_r0"), 4);
    // ... but not one to a stack slot that is written again before a read.
    assert_eq!(count("spill_twice", "local_4 = "), 1);

    // Every load of a device is read once, in program order.
    in_order(
        "vcount_delta",
        &["v1 = REG_VCOUNT;", "return (REG_VCOUNT) - ", "v1;"],
    );
    assert_eq!(count("vcount_wait", "= REG_VCOUNT;"), 2);
    assert_eq!(count("pending", "REG_IE"), 1);
    in_order(
        "save_delta",
        &["v1 = g_e000000;", "return v1 - ", "g_e000000"],
    );
    in_order("save_branch", &["= g_e000010;", "if (arm_r0 == 0)"]);
    in_order("save_wake", &["= g_e000020;", "return 1;"]);

    // SoftReset and HardReset do not return.
    for name in ["reset_soft", "reset_hard"] {
        assert!(text(name).starts_with("void "), "{}", text(name));
        assert!(!text(name).contains("return"), "{}", text(name));
    }
    in_order(
        "reset_when_zero",
        &[
            "if (arm_r0 == 0) {",
            "__gba_swi_soft_reset_0x0();",
            "}",
            "return arm_r0 + 1;",
        ],
    );

    // Each return of a function with a result gives it.
    in_order(
        "argument_or_sum",
        &["return arm_r0 + arm_r1;", "return arm_r0;"],
    );
    in_order(
        "status_or_one",
        &["v1 = sub_8000308(", "return v1;", "return 1;"],
    );

    // A BL is a jump only where the code it reaches takes back a frame.
    in_order(
        "calls_far_saver",
        &["sub_8000c60(", " + arm_r0;", "g_2000300 = "],
    );
    in_order("calls_far_custom", &["sub_8000c6c(", "g_2000304 = "]);
    in_order("calls_far_endless", &["sub_8000c74(", "g_2000308 = "]);
    assert_eq!(count("long_function", "sub_"), 1);
    in_order(
        "long_function",
        &["return arm_r0 << 1;", "g_2000400 = arm_r0 + 1;", "return "],
    );
    let endless = zword(&[
        "decompile",
        view["binary_id"].as_str().unwrap(),
        "0x8000390",
        "--store",
        store,
    ]);
    assert!(
        endless
            .to_string()
            .contains("it may be a jump within the function"),
        "{endless}"
    );

    // A literal pool word in RAM that the function may write is read.
    in_order(
        "patch_own_pool",
        &["g_3000010 = arm_r0;", "return g_3000010;"],
    );
    in_order(
        "patch_by_pointer",
        &["*(uint32_t*)arm_r0 = arm_r1;", "return g_3000020;"],
    );
    in_order("keep_own_pool", &["return arm_r0 + 0x3456789a;"]);
    let _ = fs::remove_dir_all(root);
}

/// A register jump is what the instruction before it says only where every
/// way to it passes that one, whichever way was read first; a DMA transfer
/// reads and writes buffers on the stack; and work RAM repeats. The sources
/// are in `paths.s`.
#[test]
fn a_second_way_a_transfer_or_a_mirror_changes_what_is_known() {
    let root = scratch("paths");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let rom = fixture("paths.gba");
    let view = zword(&[
        "firmware", "select", &rom, "--map", PATHS_MAP, "--store", store,
    ]);
    let id = view["binary_id"].as_str().unwrap();
    let texts = exported(id, &root, store);
    let addresses = symbols("paths")
        .into_iter()
        .map(|(address, (_, name))| (name, address))
        .collect::<BTreeMap<_, _>>();
    let get = |name: &str| {
        let (status, text) = &texts[&addresses[name]];
        (status.as_str(), code(text))
    };
    for name in [
        "return_then_jump",
        "jump_then_return",
        "return_drop_then_jump",
        "skip_after_call",
        "skip_before_call",
        "enter_then_jump",
        "jump_then_enter",
        "call_then_jump",
        "jump_then_call",
    ] {
        let (status, text) = get(name);
        assert_eq!(status, "partial", "{name}:\n{text}");
        assert!(text.contains("__jump_indirect("), "{name}:\n{text}");
        let address = format!("0x{:x}", addresses[name]);
        let answer = zword(&["decompile", id, &address, "--store", store]);
        let graph = zword(&[
            "read",
            id,
            &address,
            "--artifact-id",
            answer["decompilation"]["graph_artifact_id"]
                .as_str()
                .unwrap(),
            "--store",
            store,
        ]);
        assert!(
            graph["warnings"]
                .to_string()
                .contains("reached by a branch past the instruction"),
            "{name}: {}",
            graph["warnings"]
        );
    }
    // `return r0 ? 3 : r0;`
    let (status, text) = get("return_shared");
    assert_eq!(status, "complete", "{text}");
    assert!(text.contains("uint32_t sub_"), "{text}");
    assert!(text.contains("return ") && text.contains('3'), "{text}");

    let count = |name: &str, part: &str| get(name).1.matches(part).count();
    let in_order = |name: &str, parts: &[&str]| {
        let (status, text) = get(name);
        assert_eq!(status, "complete", "{name}:\n{text}");
        let mut rest = text;
        for part in parts {
            let (_, after) = rest
                .split_once(part)
                .unwrap_or_else(|| panic!("{name}: {part} is missing or early:\n{text}"));
            rest = after;
        }
    };
    // What the first transfer brought is read before the second starts.
    in_order(
        "dma_twice",
        &[
            "REG_DMA3CNT_L = 0x84000001;",
            "v1 = *(uint32_t*)(arm_r13 - 8);",
            "REG_DMA3CNT_L = 0x84000001;",
            "return (v1 * (v1 + 1)) ^ *(uint32_t*)(arm_r13 - 8);",
        ],
    );
    assert_eq!(count("dma_out", "*(uint32_t*)(arm_r13 - 8) = "), 2);
    in_order("dma_in", &["= 0x84000001;", "return *(uint32_t*)"]);
    in_order("dma_away", &["= 0x84000001;", "return arm_r1;"]);
    in_order(
        "mirror_store",
        &[
            "v1 = g_3007f20;",
            "g_3ffff20 = arm_r0;",
            "return v1 * (v1 + 1);",
        ],
    );
    in_order(
        "patch_by_mirror",
        &["g_3ff8010 = arm_r0;", "return g_3000010;"],
    );
    in_order(
        "keep_beside_mirror",
        &["g_3ff8030 = arm_r0;", "return 0x23456789;"],
    );
    // The word it stores to holds the address: the next call finds another.
    in_order(
        "patch_own_address",
        &["*(uint32_t*)(g_3000044) = arm_r0;", "return g_3000040;"],
    );
    let _ = fs::remove_dir_all(root);
}

/// What a second review found: large frames, veneers, calls under a
/// condition, loads that are not aligned.
#[test]
fn large_frames_veneers_and_conditional_calls_keep_what_they_do() {
    let root = scratch("frames");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let rom = fixture("frames.gba");
    let view = zword(&[
        "firmware", "select", &rom, "--map", FRAMES_MAP, "--store", store,
    ]);
    let id = view["binary_id"].as_str().unwrap();
    let addresses = symbols("frames")
        .into_iter()
        .map(|(address, (_, name))| (name, address))
        .collect::<BTreeMap<_, _>>();
    let at = |name: &str| format!("0x{:x}", addresses[name]);
    // Far jumps to the end of a function are no calls.
    for (name, early) in [
        ("large_frame", "return arm_r0 << 1;"),
        ("pool_frame", "return arm_r0 << 1;"),
        ("frame_pointer", "return 1;"),
    ] {
        let (status, text) = pseudocode(id, &at(name), store);
        assert_eq!(status, "complete", "{name}: {text}");
        assert!(text.contains(early), "{name}: {text}");
        assert!(!code(&text)[10..].contains("sub_"), "{name}: {text}");
    }
    // A target that shows nothing is said, though B may reach it.
    let near = zword(&["decompile", id, &at("calls_near_endless"), "--store", store]);
    assert_eq!(near["status"], "partial", "{near}");
    let calls = near["undecided_calls"].as_array().unwrap();
    assert_eq!(calls.len(), 1, "{near}");
    assert!(
        calls[0].as_str().unwrap().contains(&at("near_endless")),
        "{near}"
    );
    // The console rotates: the bytes at the address are not the result.
    for name in ["rotated_word", "rotated_half", "rotated_signed"] {
        let (_, text) = pseudocode(id, &at(name), store);
        assert!(text.contains("g_8001fe9;"), "{name}: {text}");
        assert!(!text.contains("return 0x"), "{name}: {text}");
    }
    // Both veneers lead to the copied code, and its callers include them.
    for (veneer, target) in [
        ("thumb_veneer", "work_ram_sum"),
        ("arm_veneer", "work_ram_twice"),
    ] {
        let (status, text) = pseudocode(id, &at(veneer), store);
        assert_eq!(status, "complete", "{veneer}: {text}");
        let call = format!("sub_{:x}(", addresses[target]);
        assert!(text.contains(&call), "{veneer}: {text}");
        let callers = zword(&["callers", id, &at(target), "--store", store]);
        assert!(
            callers["callers"].to_string().contains(&at(veneer)),
            "{target}: {callers}"
        );
    }
    for (name, call) in [
        ("call_if", "if (arm_r1 != 0) ((uint32_t (*)())arm_r1)("),
        ("call_if_loaded", "((uint32_t (*)())*(uint32_t*)arm_r1)("),
    ] {
        let (status, text) = pseudocode(id, &at(name), store);
        assert_eq!(status, "complete", "{name}: {text}");
        assert!(text.contains(call), "{name}: {text}");
        assert!(text.contains("arm_r0"), "{name}: {text}");
    }
    let _ = fs::remove_dir_all(root);
}

/// The end of a function, read alone, releases a frame it never made: that
/// is no function with stack parameters. The functions themselves, which end
/// there, stay as `mixed.pseudocode.txt` has them.
#[test]
fn the_end_of_a_function_alone_is_partial_and_says_why() {
    let root = scratch("fragment");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let rom = fixture("mixed.gba");
    // POP {r4, r5, r6, LR}; BX LR of arm_apply, and POP {r4, r5, r6};
    // POP {r0}; BX r0 of move_wander.
    let view = zword(&[
        "firmware",
        "select",
        &rom,
        "--entry",
        "0x8000548:arm",
        "--entry",
        "0x8000238:thumb",
        "--store",
        store,
    ]);
    let id = view["binary_id"].as_str().unwrap();
    for address in ["0x8000548", "0x8000238"] {
        let found = zword(&["decompile", id, address, "--store", store]);
        let text = found["pseudocode"].as_str().unwrap();
        assert_eq!(found["status"], "partial", "{address}: {found}");
        assert!(
            text.contains("pops a stack frame the function did not make"),
            "{address}: {text}"
        );
        assert!(!text.contains("stack_"), "{address}: {text}");
    }
    let _ = fs::remove_dir_all(root);
}

/// The advice for memory without bytes is one that works.
#[test]
fn advice_for_an_unmapped_function_works() {
    let root = scratch("advice");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let rom = fixture("frames.gba");
    for address in ["0x3000000", "0x3000001", "0x2000000"] {
        for entry in [&[][..], &["--assume-entry"]] {
            let mut arguments = vec!["decompile", &rom, address, "--store", store];
            arguments.extend(entry);
            let error = zword_fails(&arguments);
            assert!(
                error.contains("--map ROM_ADDRESS:RAM_ADDRESS:SIZE"),
                "{arguments:?}: {error}"
            );
            assert!(!error.contains("--entry"), "{arguments:?}: {error}");
        }
    }
    let _ = fs::remove_dir_all(root);
}

#[test]
fn an_assumed_entry_takes_its_state_from_bit_0() {
    let root = scratch("assumed");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let rom = fixture("mixed.gba");
    // Inside load_palette, where no function starts.
    let error = zword_fails(&[
        "decompile",
        &rom,
        "0x80001ae",
        "--assume-entry",
        "--store",
        store,
    ]);
    assert!(
        error.contains("0x80001af") && error.contains("firmware select FILE --entry"),
        "{error}"
    );
    let thumb = zword(&[
        "decompile",
        &rom,
        "0x80001af",
        "--assume-entry",
        "--store",
        store,
    ]);
    assert_eq!(thumb["address"], "0x80001ae", "{thumb}");
    assert!(
        thumb["pseudocode"]
            .as_str()
            .unwrap()
            .contains("REG_DMA3SAD"),
        "{thumb}"
    );
    // The state of a function that was found is known.
    let found = zword(&[
        "decompile",
        &rom,
        "0x80001ac",
        "--assume-entry",
        "--store",
        store,
    ]);
    assert_eq!(found["status"], "complete", "{found}");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_multiboot_program_is_noticed_and_mapped_where_it_runs() {
    let root = scratch("multiboot");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let rom = fixture("multiboot.gba");
    let hint = "--base 0x2000000";
    let inspected = zword(&["inspect", &rom]);
    let warning = inspected["gba"]["load_address_warning"].as_str().unwrap();
    assert!(warning.contains(hint), "{warning}");
    for arguments in [
        ["decompile", &rom, "0x8000000"],
        ["prepare", &rom, "--store"],
        ["find-string", &rom, "ZWORD"],
        ["callers", &rom, "0x8000000"],
    ] {
        let mut arguments = arguments.to_vec();
        if arguments[2] != "--store" {
            arguments.push("--store");
        }
        arguments.push(store);
        let answer = zword(&arguments);
        assert!(
            answer["load_address_warning"]
                .as_str()
                .is_some_and(|warning| warning.contains(hint)),
            "{arguments:?}: {answer}"
        );
    }
    // No cartridge image says so.
    for name in ["mixed.gba", "asm.gba", "cases.gba", "frames.gba"] {
        let inspected = zword(&["inspect", &fixture(name)]);
        assert!(inspected["gba"].get("load_address_warning").is_none());
    }

    let view = zword(&[
        "firmware",
        "select",
        &rom,
        "--base",
        "0x2000000",
        "--store",
        store,
    ]);
    assert_eq!(view["load_address"]["state"], "user_supplied");
    // GBATEK, "GBA Cartridge Header": the BIOS enters a program it received
    // at 0xc0, and overwrites the first word.
    assert_eq!(view["load_address"]["entry"], 0x0200_00c0, "{view}");
    let id = view["binary_id"].as_str().unwrap();
    let found = sweep(id, store);
    let expected = symbols("multiboot");
    for (address, (mode, name)) in &expected {
        let entry = found
            .get(address)
            .unwrap_or_else(|| panic!("{name} at 0x{address:x} is not found: {found:x?}"));
        assert_eq!(&entry.0, mode, "{name}");
    }
    // The entry has no symbol.
    let others = found
        .keys()
        .filter(|address| !expected.contains_key(address))
        .collect::<Vec<_>>();
    assert_eq!(others, [&0x0200_00c0], "{found:x?}");
    let show = zword(&["decompile", id, "0x200010c", "--store", store]);
    assert!(
        show["pseudocode"]
            .as_str()
            .unwrap()
            .contains("g_5000000 = arm_r0;"),
        "{show}"
    );
    assert!(show.get("load_address_warning").is_none(), "{show}");
    let error = zword_fails(&[
        "firmware",
        "select",
        &rom,
        "--base",
        "0x2000000",
        "--map",
        "0x80000c0:0x3000000:0x10",
        "--store",
        store,
    ]);
    assert!(error.contains("--map"), "{error}");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn strings_of_a_rom_are_found_at_the_address_they_are_used_at() {
    let root = scratch("strings");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let rom = fixture("cases.gba");
    let found = zword(&["find-string", &rom, "PRESS START", "--store", store]);
    let row = &found["strings"][0];
    assert_eq!(row["text"], "PRESS START TO ZWORD", "{found}");
    assert_eq!(row["address"], "0x8000c8c", "{found}");
    assert!(row.to_string().contains("0x8000c78"), "{found}");
    // The same function with `adr r0` for its load from the literal pool.
    let mut bytes = fs::read(&rom).unwrap();
    assert_eq!(bytes[0xc7a..0xc7c], [0x03, 0x48]);
    bytes[0xc7a..0xc7c].copy_from_slice(&[0x04, 0xa0]);
    let made = root.join("adr.gba");
    fs::write(&made, bytes).unwrap();
    let made = zword(&[
        "find-string",
        made.to_str().unwrap(),
        "PRESS START",
        "--store",
        store,
    ]);
    let row = &made["strings"][0];
    assert_eq!(row["address"], "0x8000c8c", "{made}");
    assert_eq!(row["references"], found["strings"][0]["references"]);
    assert!(row.to_string().contains("0x8000c78"), "{made}");
    let prepared = zword(&["prepare", &rom, "--store", store]);
    assert_eq!(prepared["status"], "ready", "{prepared}");
    let id = prepared["binary_id"].as_str().unwrap();
    let built = zword(&["strings-build", id, "--store", store]);
    assert_eq!(built["status"], "complete", "{built}");
    assert_eq!(built["format"], "gba", "{built}");
    // In a view, and in a multiboot program at its own address.
    let view = zword(&[
        "firmware", "select", &rom, "--map", CASES_MAP, "--store", store,
    ]);
    let id = view["binary_id"].as_str().unwrap();
    let found = zword(&["find-string", id, "PRESS START", "--store", store]);
    assert_eq!(found["strings"][0]["address"], "0x8000c8c", "{found}");
    let view = zword(&[
        "firmware",
        "select",
        &rom,
        "--base",
        "0x2000000",
        "--store",
        store,
    ]);
    let id = view["binary_id"].as_str().unwrap();
    let found = zword(&["find-string", id, "PRESS START", "--store", store]);
    assert_eq!(found["strings"][0]["address"], "0x2000c8c", "{found}");
    let _ = fs::remove_dir_all(root);
}

/// The displacement of the entry branch can spell the magic of another
/// format in the first two bytes of the file.
#[test]
fn a_rom_whose_entry_branch_looks_like_a_signature_is_still_a_rom() {
    let root = scratch("magic");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    // "MZ", COFF i386 and AMD64, gzip, "PK", "BM".
    for low in [0x5a4d_u32, 0x014c, 0x8664, 0x8b1f, 0x4b50, 0x4d42] {
        let mut bytes = fs::read(fixture("mixed.gba")).unwrap();
        bytes[..4].copy_from_slice(&(0xea00_0000 | low).to_le_bytes());
        let target = low as usize * 4 + 8;
        bytes.resize(target + 16, 0);
        // MOV r0, #7; BX lr.
        bytes[target..target + 4].copy_from_slice(&0xe3a0_0007_u32.to_le_bytes());
        bytes[target + 4..target + 8].copy_from_slice(&0xe12f_ff1e_u32.to_le_bytes());
        let path = root.join(format!("{low:x}.gba"));
        fs::write(&path, bytes).unwrap();
        let path = path.to_str().unwrap();
        let inspected = zword(&["inspect", path]);
        assert_eq!(inspected["kind"], "gba", "{low:x}: {inspected}");
        let (status, text) = pseudocode(path, "0x8000000", store);
        assert_eq!(status, "complete", "{low:x}: {text}");
        assert!(text.contains("return 7;"), "{low:x}: {text}");
    }
    let _ = fs::remove_dir_all(root);
}

/// The end of a `__gnu_thumb1_case_*` routine: it goes on behind the call by
/// as much as the table there says.
#[test]
fn a_return_address_that_was_moved_on_is_no_return() {
    let root = scratch("moved");
    let store = root.join("store");
    let mut bytes = fs::read(fixture("asm.gba")).unwrap();
    // `keys` becomes MOV r1, LR; ADD LR, r1; BX LR.
    for (index, half) in [0x4671_u16, 0x448e, 0x4770].iter().enumerate() {
        bytes[0x10c + 2 * index..][..2].copy_from_slice(&half.to_le_bytes());
    }
    let rom = root.join("moved.gba");
    fs::write(&rom, bytes).unwrap();
    let (status, text) = pseudocode(rom.to_str().unwrap(), "0x800010c", store.to_str().unwrap());
    assert_eq!(status, "partial", "{text}");
    assert!(text.contains("__jump_indirect("), "{text}");
    let _ = fs::remove_dir_all(root);
}

#[test]
fn a_map_is_refused_where_it_means_nothing() {
    let root = scratch("cortex");
    let store = root.join("store");
    let store = store.to_str().unwrap();
    let error = zword_fails(&[
        "firmware",
        "select",
        &fixture("mixed.gba"),
        "--arch",
        "cortex-m",
        "--base",
        "0x8000000",
        "--map",
        MIXED_MAP,
        "--store",
        store,
    ]);
    assert!(
        error.contains("--map is for a Game Boy Advance ROM"),
        "{error}"
    );
    let _ = fs::remove_dir_all(root);
}

struct Server {
    child: std::process::Child,
    reader: BufReader<std::process::ChildStdout>,
    next: u64,
}

impl Server {
    fn start(store: &Path) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_zword-mcp"))
            .arg("--store")
            .arg(store)
            .arg("--import-root")
            .arg(folder())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("starting zword-mcp");
        let reader = BufReader::new(child.stdout.take().unwrap());
        let mut server = Self {
            child,
            reader,
            next: 0,
        };
        server.request(
            "initialize",
            json!({
                "protocolVersion": "2025-03-26",
                "capabilities": {},
                "clientInfo": {"name": "gba-test", "version": "1"},
            }),
        );
        server.send(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));
        server
    }

    fn send(&mut self, message: &Value) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        self.send(&json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        loop {
            let mut line = String::new();
            assert!(
                self.reader.read_line(&mut line).unwrap() > 0,
                "server closed stdout"
            );
            if let Ok(message) = serde_json::from_str::<Value>(&line)
                && message["id"] == id
            {
                assert!(message.get("error").is_none(), "{message}");
                return message["result"].clone();
            }
        }
    }

    /// The answer of a tool call, which is repeated as it is while the reply
    /// says that its budget ended.
    fn call(&mut self, tool: &str, arguments: Value) -> Value {
        let asking = ask_again::Asking::new();
        loop {
            let result = self.request("tools/call", json!({"name": tool, "arguments": arguments}));
            assert_ne!(result["isError"], true, "{tool}: {result}");
            let text = result["content"][0]["text"].as_str().unwrap();
            let reply =
                serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_owned()));
            if asking.again(&reply).is_none() {
                return reply;
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn mcp_opens_maps_and_decompiles_a_rom() {
    let root = scratch("mcp");
    let mut server = Server::start(&root.join("store"));
    let imported = server.call("import_artifact", json!({"path": fixture("asm.gba")}));
    let id = imported["binary_id"].as_str().unwrap();
    // Directly from the imported ROM.
    let command = server.call(
        "decompile",
        json!({"binary_id": id, "address": "0x800011c", "budget_ms": 60000}),
    );
    let command = command.to_string();
    assert!(
        command.contains("switch (") && command.contains("gba_swi_sqrt"),
        "{command}"
    );
    let inspected = server.call(
        "apple_firmware",
        json!({"binary_id": id, "operation": "inspect"}),
    );
    assert_eq!(inspected["gba"]["header"]["title"]["text"], "ZWORDASM");
    assert_eq!(inspected["gba"]["save"]["save_type"], "flash");
    // With the overlay where it runs.
    let view = server.call(
        "apple_firmware",
        json!({
            "binary_id": id,
            "operation": "select",
            "map": [ASM_MAP],
            "entry": ["0x2000034:arm"],
        }),
    );
    let view = view["binary_id"].as_str().unwrap();
    let mask = server.call(
        "decompile",
        json!({"binary_id": view, "address": "0x2000034", "budget_ms": 60000}),
    );
    assert!(mask.to_string().contains("0xffffff"), "{mask}");
    // A string, and a multiboot program with the warning and its remedy.
    let found = server.call(
        "find_string",
        json!({"binary_id": id, "text": "FLASH1M", "budget_ms": 60000}),
    );
    assert!(found.to_string().contains("FLASH1M_V102"), "{found}");
    let imported = server.call("import_artifact", json!({"path": fixture("multiboot.gba")}));
    let id = imported["binary_id"].as_str().unwrap();
    let entry = server.call(
        "decompile",
        json!({"binary_id": id, "address": "0x8000000", "budget_ms": 60000}),
    );
    assert!(
        entry.to_string().contains("load_address_warning"),
        "{entry}"
    );
    let view = server.call(
        "apple_firmware",
        json!({"binary_id": id, "operation": "select", "base": "0x2000000"}),
    );
    let view = view["binary_id"].as_str().unwrap();
    let keys = server.call(
        "decompile",
        json!({"binary_id": view, "address": "0x200011c", "budget_ms": 60000}),
    );
    assert!(keys.to_string().contains("REG_KEYINPUT"), "{keys}");
    drop(server);
    let _ = fs::remove_dir_all(root);
}

/// The MCP and the command line answer the same.
#[test]
fn mcp_and_the_command_line_give_the_same_answers() {
    let root = scratch("same");
    let store = root.join("store-cli");
    let store = store.to_str().unwrap();
    let rom = fixture("frames.gba");
    let mut server = Server::start(&root.join("store-mcp"));
    let imported = server.call("import_artifact", json!({"path": rom}));
    let selected = server.call(
        "apple_firmware",
        json!({
            "binary_id": imported["binary_id"],
            "operation": "select",
            "map": [FRAMES_MAP],
        }),
    );
    let view = zword(&[
        "firmware", "select", &rom, "--map", FRAMES_MAP, "--store", store,
    ]);
    let id = view["binary_id"].as_str().unwrap();
    assert_eq!(selected["binary_id"], id, "{selected}");

    let prepared = server.call("prepare_sweep", json!({"binary_id": id}));
    let sweep_id = prepared["sweep_id"].as_str().unwrap();
    for _ in 0..64 {
        let slice = server.call(
            "run_sweep_slice",
            json!({"binary_id": id, "sweep_id": sweep_id, "max_candidates": 32}),
        );
        if slice["pending"] == 0 {
            break;
        }
    }
    let page = server.call(
        "read_sweep_page",
        json!({
            "binary_id": id,
            "sweep_id": sweep_id,
            "limit": 128,
            "max_reply_bytes": 1_572_864,
        }),
    );
    let by_mcp = page["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|entry| {
            let candidate = &entry["candidate"];
            let field = |value: &Value| {
                let text = value.as_str();
                text.unwrap_or_else(|| panic!("{entry}")).to_owned()
            };
            (
                // Agents read addresses in hexadecimal.
                u64::from_str_radix(field(&candidate["address"]).trim_start_matches("0x"), 16)
                    .unwrap(),
                (
                    field(&candidate["arm_mode"]),
                    field(&entry["result"]["status"]),
                ),
            )
        })
        .collect::<BTreeMap<_, _>>();
    assert_eq!(by_mcp, sweep(id, store));

    for address in by_mcp.keys() {
        let address = format!("0x{address:x}");
        let ours = zword(&["decompile", id, &address, "--store", store]);
        let theirs = server.call(
            "decompile",
            json!({"binary_id": id, "address": address, "budget_ms": 60000}),
        );
        for field in ["status", "pseudocode", "undecided_calls"] {
            assert_eq!(theirs[field], ours[field], "{address} {field}: {theirs}");
        }
    }
    for address in ["0x3000000", "0x3000008", "0x8001fc8", "0x800010c"] {
        let ours = zword(&["callers", id, address, "--store", store]);
        let theirs = server.call("callers", json!({"binary_id": id, "address": address}));
        assert_eq!(theirs["callers"], ours["callers"], "{address}");
    }
    let ours = zword(&["find-string", id, "FUNCTION ENDS", "--store", store]);
    let theirs = server.call(
        "find_string",
        json!({"binary_id": id, "text": "FUNCTION ENDS", "budget_ms": 60000}),
    );
    assert_eq!(theirs["matches"], ours["matches"], "{theirs}");
    drop(server);
    let _ = fs::remove_dir_all(root);
}
