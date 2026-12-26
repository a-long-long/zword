//! ARM32 code modes of stripped ELF images through the CLI.
//!
//! The fixtures in `tests/fixtures/arm32_modes` are real clang/LLD and GCC
//! links with every symbol stripped (see its README). Expected expressions
//! come from the C sources and the reference disassembly next to them, never
//! from zword's output.

use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

const CORTEX_M: &[u8] = include_bytes!("fixtures/arm32_modes/cortex-m.elf");
const CORTEX_A: &[u8] = include_bytes!("fixtures/arm32_modes/cortex-a.elf");
const CORTEX_A_PIE: &[u8] = include_bytes!("fixtures/arm32_modes/cortex-a-pie.elf");
const CORTEX_A_VECTORS: &[u8] = include_bytes!("fixtures/arm32_modes/cortex-a-vectors.elf");
const CORTEX_A_BRANCHES: &[u8] = include_bytes!("fixtures/arm32_modes/cortex-a-branches.elf");
const CORTEX_A_UNIFORM: &[u8] = include_bytes!("fixtures/arm32_modes/cortex-a-uniform.elf");

fn scratch(name: &str) -> PathBuf {
    let path =
        std::env::temp_dir().join(format!("zword-arm32-modes-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    path
}

/// One `zword` call; its JSON reply, whatever the exit status.
fn zword(args: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(args)
        .answer()
        .expect("running zword");
    let stdout = String::from_utf8_lossy(&output.stdout);
    serde_json::from_str(stdout.trim()).unwrap_or_else(|error| {
        panic!(
            "{error}: {stdout}{}",
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

fn decompile(root: &PathBuf, input: &str, address: &str, assume_entry: bool) -> Value {
    let store = root.join("store");
    let mut args = vec![
        "decompile",
        input,
        address,
        "--store",
        store.to_str().unwrap(),
    ];
    if assume_entry {
        args.push("--assume-entry");
    }
    zword(&args)
}

fn pseudocode(reply: &Value) -> &str {
    reply["pseudocode"]
        .as_str()
        .unwrap_or_else(|| panic!("no pseudocode: {reply}"))
}

fn unverified(reply: &Value, address: &str) {
    assert_eq!(reply["status"], "error", "{reply}");
    assert_eq!(
        reply["message"],
        format!("{address} has no verified ARM32 code mode"),
        "{reply}"
    );
}

fn write(root: &PathBuf, name: &str, bytes: &[u8]) -> String {
    let path = root.join(name);
    fs::write(&path, bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

/// Replace the one occurrence of `from` in `bytes` with `to`.
fn patch(bytes: &mut [u8], from: &[u8], to: &[u8]) {
    let at: Vec<_> = bytes
        .windows(from.len())
        .enumerate()
        .filter(|(_, window)| *window == from)
        .map(|(at, _)| at)
        .collect();
    assert_eq!(at.len(), 1, "{from:02x?} occurs {} times", at.len());
    bytes[at[0]..at[0] + to.len()].copy_from_slice(to);
}

/// A stripped Cortex-M image declares a Thumb-only core in `.ARM.attributes`
/// (profile 'M', no A32), and its entry point and reset vector are odd:
/// every function decodes as Thumb, the ones the entry calls and one that
/// nothing reaches. Without that evidence the mode stays unverified.
#[test]
fn stripped_cortex_m_functions_decode_as_thumb_from_the_elf_metadata() {
    let root = scratch("cortex-m");
    let input = write(&root, "cortex-m.elf", CORTEX_M);

    // scale: add.w r0, r0, r0, lsl #1; adds r0, #7; bx lr.
    let scale = decompile(&root, &input, "0x08000038", false);
    assert_eq!(scale["status"], "complete", "{scale}");
    let text = pseudocode(&scale);
    assert!(text.contains("<< 1") && text.contains("+ 7"), "{text}");
    // uncalled: eor r0, r0, #0x5a; add.w r0, r0, #0x100; bx lr.
    let uncalled = decompile(&root, &input, "0x08000048", true);
    assert_eq!(uncalled["status"], "complete", "{uncalled}");
    let text = pseudocode(&uncalled);
    assert!(
        text.contains("^ 0x5a") && text.contains("+ 0x100"),
        "{text}"
    );

    // An even entry point with an odd reset vector is still a Thumb-only
    // core: the vector table is how a Cortex-M core enters its code.
    let entry = 0x0800_0011_u32.to_le_bytes();
    let even_entry = 0x0800_0010_u32.to_le_bytes();
    let mut bytes = CORTEX_M.to_vec();
    assert_eq!(bytes[24..28], entry);
    bytes[24..28].copy_from_slice(&even_entry);
    let input = write(&root, "even-entry.elf", &bytes);
    let reply = decompile(&root.join("even-entry"), &input, "0x08000048", true);
    assert!(pseudocode(&reply).contains("^ 0x5a"), "{reply}");

    // With the reset vector even as well, nothing corroborates Thumb.
    patch(&mut bytes[28..], &entry, &even_entry);
    let input = write(&root, "even-vector.elf", &bytes);
    unverified(
        &decompile(&root.join("even-vector"), &input, "0x08000048", true),
        "0x8000048",
    );

    // An application-profile core may run A32: the attributes no longer say
    // Thumb only, and nothing else gives this unreached address a mode.
    // Tag_CPU_arch_profile (7) 'M', Tag_ARM_ISA_use (8) 0, Tag_THUMB_ISA_use (9) 2.
    let mut bytes = CORTEX_M.to_vec();
    patch(&mut bytes, &[7, b'M', 8, 0, 9, 2], &[7, b'A', 8, 0, 9, 2]);
    let input = write(&root, "a-profile.elf", &bytes);
    unverified(
        &decompile(&root.join("a-profile"), &input, "0x08000048", true),
        "0x8000048",
    );

    // A core that declares A32 code is not Thumb-only either.
    let mut bytes = CORTEX_M.to_vec();
    patch(&mut bytes, &[7, b'M', 8, 0, 9, 2], &[7, b'M', 8, 1, 9, 2]);
    let input = write(&root, "arm-isa.elf", &bytes);
    unverified(
        &decompile(&root.join("arm-isa"), &input, "0x08000048", true),
        "0x8000048",
    );
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn thumb_predicated_integer_write_resolves_the_zero_fallback() {
    let root = scratch("predicated-select");
    let mut bytes = CORTEX_M.to_vec();
    // Replace scale with cmp r0, #0; it ne; movne r0, #1; bx lr.
    patch(
        &mut bytes,
        &[0x00, 0xeb, 0x40, 0x00, 0x07, 0x30, 0x70, 0x47],
        &[0x00, 0x28, 0x18, 0xbf, 0x01, 0x20, 0x70, 0x47],
    );
    let input = write(&root, "predicated-select.elf", &bytes);
    let reply = decompile(&root, &input, "0x08000038", false);
    assert_eq!(reply["status"], "complete", "{reply}");
    let text = pseudocode(&reply);
    assert!(text.contains("arm_r0 != 0"), "{text}");
    assert!(!text.contains('?'), "{text}");
    fs::remove_dir_all(root).unwrap();
}

/// The pseudocode of `address` in a `sweep-export` of `input` into a store
/// under `root`.
fn swept(root: &Path, input: &str, address: &str) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let export = root.join("sweep.tsv");
    let store = root.join("sweep-store");
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(["sweep-export", input, "--output"])
        .arg(&export)
        .arg("--store")
        .arg(&store)
        .args(["--workers", "1"])
        .output()
        .expect("running zword sweep-export");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let rows = fs::read_to_string(&export).unwrap();
    let row = rows
        .lines()
        .find(|row| row.starts_with(&format!("{address}\t")))
        .unwrap_or_else(|| panic!("no {address} row: {rows}"));
    let encoded = row.split('\t').nth(2).expect("a pseudocode column");
    String::from_utf8(STANDARD.decode(encoded).unwrap()).unwrap()
}

/// A flag-setting subtraction of the value it then tests, with a
/// predicated write of an immediate on NE (profile bit 62): on EQ the
/// retained difference `x - k` is zero, so the select is the comparison.
/// The patched instructions are written here, not taken from any other
/// program. Direct decompilation and the sweep export agree.
#[test]
fn predicated_write_over_an_equal_subtraction_resolves_to_zero() {
    let root = scratch("subtract-zero");
    // Thumb, in place of scale: subs r0, #1; it ne; movne r0, #1; bx lr.
    let mut thumb = CORTEX_M.to_vec();
    patch(
        &mut thumb,
        &[0x00, 0xeb, 0x40, 0x00, 0x07, 0x30, 0x70, 0x47],
        &[0x01, 0x38, 0x18, 0xbf, 0x01, 0x20, 0x70, 0x47],
    );
    // A32, in place of add_bias: subs r0, r0, #8; movne r0, #1; bx lr.
    let add_bias = [
        0x12, 0x0c, 0x80, 0xe2, 0x34, 0x00, 0x80, 0xe2, 0x1e, 0xff, 0x2f, 0xe1,
    ];
    let mut a32 = CORTEX_A.to_vec();
    patch(
        &mut a32,
        &add_bias,
        &[
            0x08, 0x00, 0x50, 0xe2, 0x01, 0x00, 0xa0, 0x13, 0x1e, 0xff, 0x2f, 0xe1,
        ],
    );
    // A32: subs r0, r0, #1; mvnne r0, #0; bx lr. The NE arm stays all ones.
    let mut all_ones = CORTEX_A.to_vec();
    patch(
        &mut all_ones,
        &add_bias,
        &[
            0x01, 0x00, 0x50, 0xe2, 0x00, 0x00, 0xe0, 0x13, 0x1e, 0xff, 0x2f, 0xe1,
        ],
    );
    for (name, bytes, address, wanted, absent) in [
        (
            "thumb",
            thumb,
            "0x8000038",
            "arm_r0 != 1",
            &["?", "- 1"][..],
        ),
        ("a32", a32, "0x10094", "arm_r0 != 8", &["?", "- 8"][..]),
        ("all-ones", all_ones, "0x10094", "arm_r0 != 1", &["- 1"][..]),
    ] {
        let root = root.join(name);
        fs::create_dir_all(&root).unwrap();
        let input = write(&root, &format!("{name}.elf"), &bytes);
        let reply = decompile(&root, &input, address, false);
        assert_eq!(reply["status"], "complete", "{name}: {reply}");
        let text = pseudocode(&reply);
        assert!(text.contains(wanted), "{name}: {text}");
        for part in absent {
            assert!(!text.contains(part), "{name}: {part}: {text}");
        }
        // The direct reply ends its text with a line break; the export row
        // holds the text without it.
        let exported = swept(&root, &input, address);
        assert_eq!(text.strip_suffix('\n'), Some(exported.as_str()), "{name}");
    }
    fs::remove_dir_all(root).unwrap();
}

/// A stripped ARMv7-A image may mix A32 and T32, and nothing in the file
/// names a function's mode: the function index infers it from the encoding
/// of the call that reaches the function (`bl` from A32 code stays A32,
/// `blx` switches to T32), and decompile uses that inferred mode. A start the
/// index does not know keeps an explicit unverified mode.
#[test]
fn stripped_cortex_a_functions_take_the_mode_of_the_call_that_reaches_them() {
    let root = scratch("cortex-a");
    let input = write(&root, "cortex-a.elf", CORTEX_A);

    // add_bias (A32): x + 0x1234.
    let add_bias = decompile(&root, &input, "0x10094", false);
    assert_eq!(add_bias["status"], "complete", "{add_bias}");
    assert!(pseudocode(&add_bias).contains("+ 0x1234"), "{add_bias}");
    // thumb_mix (T32, reached by blx): (a << 2) - b.
    let thumb_mix = decompile(&root, &input, "0x100a0", false);
    assert_eq!(thumb_mix["status"], "complete", "{thumb_mix}");
    let text = pseudocode(&thumb_mix);
    assert!(text.contains("<< 2") && text.contains("- arm_r1"), "{text}");

    // Asserted as an entry in a fresh store, no index row speaks for the
    // address, and the file itself names no mode for it.
    unverified(
        &decompile(&root.join("assumed"), &input, "0x10094", true),
        "0x10094",
    );
    fs::remove_dir_all(root).unwrap();
}

/// In a stripped position-independent ARMv7-A image, two functions are
/// reached only through a table of relocated pointers in `.data`. The T32
/// function's `R_ARM_RELATIVE` word has bit 0 set, an interworking pointer,
/// so its start decodes as Thumb; the A32 function's word has bit 0 clear,
/// and on a core whose attributes declare A32 code that pointer selects
/// A32. Asserted as entries or found through the function index, both
/// decode in their own mode. A core that declares no A32 code keeps the
/// even pointer's start unverified.
#[test]
fn a_relocated_pointer_gives_an_unreached_start_its_mode() {
    let root = scratch("cortex-a-pie");
    let input = write(&root, "cortex-a-pie.elf", CORTEX_A_PIE);
    for assume_entry in [true, false] {
        let store = root.join(format!("store-{assume_entry}"));
        // via_pointer (T32 at 0x16c, word 0x16d): add.w r0, r0, r0, lsl #2; subs r0, #3.
        let via_pointer = decompile(&store, &input, "0x16c", assume_entry);
        assert_eq!(via_pointer["status"], "complete", "{via_pointer}");
        let text = pseudocode(&via_pointer);
        assert!(text.contains("<< 2") && text.contains("- 3"), "{text}");
        // arm_pointed (A32 at 0x174, word 0x174): add r0, r0, #77.
        let arm_pointed = decompile(&store, &input, "0x174", assume_entry);
        assert_eq!(arm_pointed["status"], "complete", "{arm_pointed}");
        assert!(pseudocode(&arm_pointed).contains("+ 0x4d"), "{arm_pointed}");
    }
    // Tag_CPU_arch_profile (7) 'A', Tag_ARM_ISA_use (8) 1 -> 0.
    let mut bytes = CORTEX_A_PIE.to_vec();
    patch(&mut bytes, &[7, b'A', 8, 1], &[7, b'A', 8, 0]);
    let input = write(&root, "thumb-only.elf", &bytes);
    unverified(
        &decompile(&root.join("thumb-only"), &input, "0x174", true),
        "0x174",
    );
    fs::remove_dir_all(root).unwrap();
}

/// A stripped ARMv7-A image in the style of u-boot (see the fixture README):
/// the entry is an exception vector table whose reset path reads and writes
/// CP15 before it calls C. The function index reaches every function from
/// the A32 entry: the handlers that the `ldr pc` vectors load, the C
/// functions they and the reset path call, the function the reset path
/// leaves to by `ldr pc`, the one reached only through a relocated pointer
/// in `.data`, and the one `board_init` tail-calls after popping LR. Each
/// decodes as A32, coprocessor transfers print as ACLE intrinsics, and a
/// start nothing in the file names keeps its explicit unverified mode.
#[test]
fn a_cortex_a_vector_table_image_reaches_its_functions_in_a32() {
    let root = scratch("cortex-a-vectors");
    let input = write(&root, "cortex-a-vectors.elf", CORTEX_A_VECTORS);
    let complete = |address: &str, wanted: &[&str]| {
        let reply = decompile(&root, &input, address, false);
        assert_eq!(reply["status"], "complete", "{address}: {reply}");
        assert_eq!(reply["address"], address, "{reply}");
        let text = pseudocode(&reply);
        for part in wanted {
            assert!(text.contains(part), "{address}: {part}: {text}");
        }
    };
    // do_undefined, called by the handler the undefined-instruction
    // vector loads: sink = regs[0] + 1.
    complete("0x23c", &["*(uint32_t*)arm_r0 + 1"]);
    // low_byte: (unsigned char)(x + 3), add and uxtb.
    complete("0x254", &["(arm_r0 + 3) & 0xff"]);
    // via_table, only in .data's table: x + 77.
    complete("0x234", &["arm_r0 + 0x4d"]);
    // read_sctlr and write_vbar (tail-called after pop {r4, r5, r6, lr}).
    complete("0x260", &["return __arm_mrc(15, 0, 1, 0, 0);"]);
    complete("0x268", &["__arm_mcr(15, 0, arm_r0, 12, 0, 0);"]);
    // finish, which the reset path enters by ldr pc: sink += 2 forever.
    complete("0x2c0", &["while (true)", "+ 2"]);
    // The reset path: SCTLR read and written, BPIALL, then board_init.
    let entry = decompile(&root, &input, "0x1bc", false);
    let text = pseudocode(&entry);
    for part in [
        "__arm_mrc(15, 0, 1, 0, 0)",
        "__arm_mcr(15, 0, ",
        "__arm_mcr(15, 0, 0, 7, 5, 6);",
        "sub_270(",
    ] {
        assert!(text.contains(part), "{part}: {text}");
    }
    // Asserted as entries in a fresh store: the relocated pointer still
    // gives via_table its mode; nothing in the file names write_vbar's.
    let fresh = root.join("assumed");
    let via_table = decompile(&fresh, &input, "0x234", true);
    assert!(
        pseudocode(&via_table).contains("arm_r0 + 0x4d"),
        "{via_table}"
    );
    unverified(&decompile(&fresh, &input, "0x268", true), "0x268");
    fs::remove_dir_all(root).unwrap();
}

/// A start of a stripped all-A32 image that no call, symbol or relocation
/// reaches (see the fixture README), asserted as an entry: every start
/// the function index found has the A32 mode, and the image's attributes
/// and symbols name no T32 code, so it decodes as A32 and the answer says
/// the mode is inferred. A core that declares no A32 code keeps the start
/// unverified.
#[test]
fn an_unreached_start_of_an_all_a32_image_takes_the_index_mode() {
    let root = scratch("cortex-a-uniform");
    let input = write(&root, "cortex-a-uniform.elf", CORTEX_A_UNIFORM);
    // pointed: eor r0, r0, #0x5a0; eor r0, r0, #5; add r0, r0, #0x77.
    for store in ["fresh", "indexed"] {
        let store = root.join(store);
        if store.ends_with("indexed") {
            let leaf = decompile(&store, &input, "0x100a4", false);
            assert_eq!(leaf["status"], "complete", "{leaf}");
            assert!(leaf.get("arm_mode").is_none(), "{leaf}");
        }
        let pointed = decompile(&store, &input, "0x10094", true);
        assert_eq!(pointed["status"], "complete", "{pointed}");
        assert_eq!(pointed["address_match"], "assumed_entry", "{pointed}");
        assert_eq!(pointed["arm_mode"]["mode"], "arm", "{pointed}");
        assert_eq!(pointed["arm_mode"]["confidence"], "inferred", "{pointed}");
        assert!(
            pointed["arm_mode"]["indexed_starts"].as_u64() >= Some(16),
            "{pointed}"
        );
        assert!(pseudocode(&pointed).contains("+ 0x77"), "{pointed}");
    }
    // Tag_CPU_arch_profile (7) 'A', Tag_ARM_ISA_use (8) 1 -> 0.
    let mut bytes = CORTEX_A_UNIFORM.to_vec();
    patch(&mut bytes, &[7, b'A', 8, 1], &[7, b'A', 8, 0]);
    let input = write(&root, "no-a32.elf", &bytes);
    unverified(
        &decompile(&root.join("no-a32"), &input, "0x10094", true),
        "0x10094",
    );
    fs::remove_dir_all(root).unwrap();
}

/// The A32 answer of an assumed `pointed` (see the fixture README), with
/// its mode reported as inferred from the function index.
fn assert_inferred_a32(reply: &Value) {
    assert_eq!(reply["status"], "complete", "{reply}");
    assert_eq!(reply["address_match"], "assumed_entry", "{reply}");
    assert_eq!(reply["arm_mode"]["mode"], "arm", "{reply}");
    assert_eq!(reply["arm_mode"]["confidence"], "inferred", "{reply}");
    assert!(pseudocode(reply).contains("+ 0x77"), "{reply}");
}

/// Requests on one store answer the same whatever came first: the graph an
/// assumed entry decodes in the mode inferred from the index is saved
/// apart, and a plain request never reuses it (it still refuses the start,
/// which nothing gives a mode), while an assumed request still reports the
/// mode as inferred after a plain one.
#[test]
fn an_inferred_index_mode_does_not_depend_on_request_order() {
    let root = scratch("cortex-a-uniform-order");
    let input = write(&root, "cortex-a-uniform.elf", CORTEX_A_UNIFORM);
    let plain =
        |store: &PathBuf| unverified(&decompile(store, &input, "0x10094", false), "0x10094");
    let assumed = |store: &PathBuf| assert_inferred_a32(&decompile(store, &input, "0x10094", true));

    let store = root.join("plain-first");
    plain(&store);
    assumed(&store);
    plain(&store);
    assumed(&store);

    let store = root.join("assumed-first");
    assumed(&store);
    plain(&store);
    assumed(&store);
    plain(&store);
    fs::remove_dir_all(root).unwrap();
}

/// Thumb evidence anywhere in the image keeps the unreached start
/// unverified: with one `bl` turned into a `blx` to the same leaf, the
/// index finds a T32 start among the A32 ones, so no one mode is inferred
/// for an assumed entry, plain or assumed, in either order.
#[test]
fn an_image_with_t32_evidence_gives_no_index_mode() {
    let root = scratch("cortex-a-uniform-blx");
    // 0x10230: bl 0x10108 <leaf8> -> blx 0x10108 (A2, H = 0, same target).
    let mut bytes = CORTEX_A_UNIFORM.to_vec();
    patch(
        &mut bytes,
        &[0xb4, 0xff, 0xff, 0xeb],
        &[0xb4, 0xff, 0xff, 0xfa],
    );
    let input = write(&root, "blx.elf", &bytes);
    let store = root.join("store");
    for assume_entry in [true, false, true] {
        let reply = decompile(&store, &input, "0x10094", assume_entry);
        unverified(&reply, "0x10094");
        assert!(reply.get("arm_mode").is_none(), "{reply}");
    }
    fs::remove_dir_all(root).unwrap();
}

/// Functions that only a direct branch from another function reaches, with
/// no pop of LR right before it (see the fixture README and listing), take
/// the branch's mode: a branch never changes the instruction set.
/// `arm_tail` and `arm_cond_tail` decode as A32 from the `b` and `bne` of
/// the leaf `arm_caller`, `popped_tail` as A32 from a `b` two instructions
/// after `pop {r4, lr}`, `thumb_tail` as T32 from the `b.w` of
/// `thumb_caller`. A branch that stays inside its own function starts
/// nothing: the loop head of `arm_caller` and `next_tail`, right after
/// `next_caller`, resolve to the function they lie in. Nor does a branch
/// after a call that left LR unrestored: `unpopped_target`, inside the
/// extent of `popped_tail` but not in its code, has no indexed function and
/// keeps its explicit unverified mode as an asserted entry, as a start
/// asserted in a store with no index does.
#[test]
fn a_branch_from_another_function_gives_its_target_the_branch_mode() {
    let root = scratch("cortex-a-branches");
    let input = write(&root, "cortex-a-branches.elf", CORTEX_A_BRANCHES);
    let complete = |address: &str, wanted: &str| {
        let reply = decompile(&root, &input, address, false);
        assert_eq!(reply["status"], "complete", "{address}: {reply}");
        assert_eq!(reply["address"], address, "{reply}");
        let text = pseudocode(&reply);
        assert!(text.contains(wanted), "{address}: {wanted}: {text}");
    };
    // arm_tail: add r0, r0, #42; bx lr.
    complete("0x10074", "arm_r0 + 0x2a");
    // arm_cond_tail: sub r0, r0, #5; bx lr.
    complete("0x1007c", "arm_r0 - 5");
    // popped_tail: rsb r0, r0, #9; bx lr.
    complete("0x10084", "9 - arm_r0");
    // thumb_tail: lsls r0, r0, #3; bx lr.
    complete("0x10094", "arm_r0 << 3");
    for (caller, target) in [("0x100b4", "sub_10094("), ("0x100cc", "sub_10084(")] {
        let reply = decompile(&root, &input, caller, false);
        let text = pseudocode(&reply);
        assert!(
            text.contains(target) && text.contains("/* tail call */"),
            "{text}"
        );
    }
    let in_function = decompile(&root, &input, "0x100bc", false);
    let text = pseudocode(&in_function);
    assert!(
        text.contains("^ 0x55") && !text.contains("/* tail call */"),
        "{text}"
    );
    let with_live_frame = decompile(&root, &input, "0x100e0", false);
    let text = pseudocode(&with_live_frame);
    assert!(
        text.contains("| 0x30") && !text.contains("/* tail call */"),
        "{text}"
    );
    for (address, owner) in [("0x1009c", "0x10098"), ("0x100c4", "0x100bc")] {
        let reply = decompile(&root, &input, address, false);
        assert_eq!(reply["address_match"], "body", "{address}: {reply}");
        assert_eq!(reply["address"], owner, "{address}: {reply}");
    }
    let unpopped = decompile(&root, &input, "0x1008c", false);
    assert_eq!(unpopped["status"], "partial", "{unpopped}");
    assert_eq!(unpopped["address_match"], "unresolved", "{unpopped}");
    unverified(&decompile(&root, &input, "0x1008c", true), "0x1008c");
    let fresh = root.join("assumed");
    unverified(&decompile(&fresh, &input, "0x10074", true), "0x10074");
    fs::remove_dir_all(root).unwrap();
}

/// The Cortex-M3 entry calls `scale(sink)` and `distance(sink, 5)`. Under
/// AAPCS32 the calls show their arguments and results, nothing after a call
/// reads an unknown stack pointer or register, and the save of r7 and LR is
/// left out as the save of a preserved register and the return address.
#[test]
fn aapcs32_calls_show_their_arguments_and_keep_the_stack_pointer() {
    let root = scratch("aapcs32");
    let input = write(&root, "cortex-m.elf", CORTEX_M);
    let reply = decompile(&root, &input, "0x08000010", false);
    assert_eq!(reply["status"], "complete", "{reply}");
    let text = pseudocode(&reply);
    // sink is the word at 0x20000000 (.bss); scale and distance as above.
    assert!(
        text.contains("g_20000000 = sub_8000038(g_20000000)"),
        "{text}"
    );
    assert!(
        text.contains("g_20000000 = sub_8000040(g_20000000, 5)"),
        "{text}"
    );
    for absent in ["(?)", "unknown_arm_r", "= arm_r7", "= arm_r14", "__opaque"] {
        assert!(!text.contains(absent), "{absent}: {text}");
    }
    fs::remove_dir_all(root).unwrap();
}
