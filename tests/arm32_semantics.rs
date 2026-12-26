//! ARM32 decompilation of clang-built Cortex-M3 code (semantic row 85, IR
//! schema 61), through the CLI.
//!
//! The fixtures are the flash images in `tests/fixtures/arm32_semantics/`
//! (see its README for the source, compiler and flags). The expected text
//! comes from the source and the clang listing of each function, never from
//! zword's output.

use std::{fs, path::PathBuf, process::Command};

use serde_json::Value;

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

const FIXTURES: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/fixtures/arm32_semantics"
);
const CONTROL_GAP: &str = "ARM32 control or predication effect is unsupported";

fn scratch(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!("zword-arm32-{name}-{}", std::process::id()));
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

/// The flash image `cortexm-<opt>.bin`, selected as Cortex-M flash at
/// 0x08000000 (every address decodes as Thumb), in a store of the test's
/// own.
struct Flash {
    root: PathBuf,
    store: String,
    id: String,
}

impl Flash {
    fn select(test: &str, opt: &str) -> Self {
        let root = scratch(&format!("{test}-{opt}"));
        let store = root.join("store").to_str().unwrap().to_owned();
        let path = format!("{FIXTURES}/cortexm-{opt}.bin");
        let selected = zword(&[
            "firmware",
            "select",
            &path,
            "--arch",
            "cortex-m",
            "--base",
            "0x08000000",
            "--store",
            &store,
        ]);
        assert_eq!(selected["view"]["entry_mode"], "thumb");
        let id = selected["binary_id"].as_str().unwrap().to_owned();
        Self { root, store, id }
    }

    /// The pseudocode of the function at `address`, which nothing need
    /// call (`--assume-entry`); a second request reads the stored artifact
    /// back with the same bytes.
    fn decompile(&self, address: &str) -> String {
        let args = [
            "decompile",
            &self.id,
            address,
            "--assume-entry",
            "--store",
            &self.store,
        ];
        let first = zword(&args);
        let again = zword(&args);
        assert_eq!(first["pseudocode"], again["pseudocode"], "{address}");
        assert_eq!(
            first["decompilation"]["artifact_id"], again["decompilation"]["artifact_id"],
            "{address}"
        );
        first["pseudocode"]
            .as_str()
            .unwrap_or_else(|| panic!("{address}: {first}"))
            .to_owned()
    }
}

impl Drop for Flash {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn has(text: &str, needle: &str) {
    assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
}

fn lacks(text: &str, needle: &str) {
    assert!(!text.contains(needle), "unexpected {needle:?} in:\n{text}");
}

/// `classify` at -O0: `cmp r0, #5; bhi default; ldr r1, [sp]; tbb [pc, r1]`
/// with the byte table at 0x08000116. The table branch is the jump through
/// twice the table byte the switch value indexes, added to PC (0x08000116).
#[test]
fn a_thumb_table_branch_jumps_through_its_byte_table() {
    let flash = Flash::select("table", "O0");
    let text = flash.decompile("0x08000104");
    lacks(&text, CONTROL_GAP);
    has(&text, "__jump_indirect(");
    has(&text, "*(uint8_t*)(");
    has(&text, "0x8000116");
    has(&text, "<< 1");
}

/// `classify` built by GCC at -O0: `cmp r3, #5; bhi default; adr r2, #4;
/// ldr.w pc, [r2, r3, lsl #2]` over a table of addresses at 0x08000148
/// (the word-aligned PC, 0x08000144, plus 4). The jump goes through the
/// table word the switch value indexes.
#[test]
fn a_jump_table_load_of_pc_reads_the_adr_table() {
    let flash = Flash::select("load", "gcc-O0");
    let text = flash.decompile("0x08000134");
    lacks(&text, CONTROL_GAP);
    lacks(&text, "ARM32 scalar effect is unsupported");
    has(&text, "* 4 + 0x8000148)");
    has(&text, "__jump_indirect(");
    has(
        &text,
        "ARM32 interworking branch target alignment and execution mode are unsupported",
    );
}

/// `call_hook` at -O0 calls the hook with `blx r1`, after loading it from
/// its stack slot; at -O2 it tail-calls it with `bx r1`, which AAPCS32 (IR
/// schema 61) prints as the tail call it is, the interworking still noted.
#[test]
fn register_calls_and_branches_are_indirect_transfers() {
    let o0 = Flash::select("register", "O0");
    let text = o0.decompile("0x0800014c");
    lacks(&text, CONTROL_GAP);
    // The call goes through the hook loaded from its slot at SP - 0x10
    // (`local_10`, from the global `hook`), as an AAPCS32 call: `v` is its
    // argument in r0, and the call rests on that convention. Valid C casts
    // the loaded word to a function pointer of the convention's width.
    has(&text, "local_10 = g_20000000;");
    // R1 has the pointer and is no argument.
    has(&text, "((uint32_t (*)())local_10)(arm_r0");
    lacks(&text, "arm_r0, v");
    has(&text, "// assumes: aapcs32 at 1 call");
    lacks(&text, "(?)");
    let o2 = Flash::select("register", "O2");
    let text = o2.decompile("0x0800013c");
    lacks(&text, CONTROL_GAP);
    has(&text, "/* tail call */");
    has(
        &text,
        "ARM32 interworking branch target alignment and execution mode are unsupported",
    );
}

/// Leaf functions at -O0 keep their locals at fixed offsets below the entry
/// SP (`sub sp, #0x10`): they print as named frame slots, not as
/// `arm_r13` arithmetic.
#[test]
fn leaf_frame_slots_are_named_by_their_entry_offset() {
    let flash = Flash::select("frame", "O0");
    // locals(a, b): x = a + 1 at SP - 0xc, y = b * 3 at SP - 0x10.
    let text = flash.decompile("0x08000174");
    lacks(&text, "arm_r13");
    has(&text, "local_c = arm_r0 + 1;");
    has(&text, "local_10 = arm_r1 + (arm_r1 << 1);");
    has(&text, "return local_c + local_10;");
    // sum(values, count): total at SP - 0xc, i at SP - 0x10.
    let text = flash.decompile("0x08000060");
    lacks(&text, "arm_r13");
    has(&text, "while (local_10 < arm_r1)");
    has(&text, "return local_c;");
    // first_nonzero(p): p at SP - 8, the result at SP - 4.
    let text = flash.decompile("0x080000d4");
    lacks(&text, "arm_r13");
    has(&text, "local_8 = arm_r0;");
}

/// `locals` built by GCC at -O0 computes `b * 3` as `mov r3, r2; lsls r3,
/// r3, #1; add r3, r2`. The 16-bit shift by an immediate sets N, Z and C,
/// so it was an unsupported effect that left every register unknown and
/// the frame unnamed.
#[test]
fn a_thumb_shift_by_an_immediate_keeps_the_leaf_frame() {
    let flash = Flash::select("shift", "gcc-O0");
    // x = a + 1 at SP - 0xc, y = b * 3 at SP - 0x10 (r7 = SP - 0x18).
    let text = flash.decompile("0x080001ac");
    lacks(&text, "ARM32 scalar effect is unsupported");
    lacks(&text, "arm_r13");
    has(&text, "local_c = arm_r0 + 1;");
    has(&text, "local_10 = (arm_r1 << 1) + arm_r1;");
    has(&text, "return local_10 + local_c;");
}

/// `system.c` at -O2 (clang), as raw Cortex-M flash: FreeRTOS's way of
/// starting the first task (`msr msp, r0; cpsie i; cpsie f; dsb; isb;
/// svc 0`) and of entering a critical section (`mrs r0, basepri; msr
/// basepri, r1; isb; dsb`), and the hints. Each prints as a named
/// intrinsic instead of an unsupported effect that loses every register.
#[test]
fn system_instructions_print_as_named_intrinsics() {
    let flash = Flash::select("system", "system-O2");
    let text = flash.decompile("0x08000008");
    lacks(&text, "ARM32 scalar effect is unsupported");
    lacks(&text, CONTROL_GAP);
    for line in [
        "__msr_msp(arm_r0=v1);",
        "__enable_irq();",
        "__enable_fault_irq();",
        "__dsb_0xf();",
        "__isb_0xf();",
        "__svc_0x0(arm_r0=v1,",
    ] {
        has(&text, line);
    }
    let text = flash.decompile("0x08000024");
    // Valid C names a system intrinsic's result in its name instead of
    // selecting it from the call.
    has(&text, "uint32_t v1 = __mrs_basepri__arm_r0();");
    has(&text, "__msr_basepri(arm_r1=0x50);");
    has(&text, "return v1;");
    has(
        &flash.decompile("0x08000038"),
        "return __mrs_primask__arm_r0();",
    );
    has(&flash.decompile("0x08000040"), "__msr_psp(arm_r0=arm_r0);");
    let text = flash.decompile("0x0800004c");
    has(&text, "__sev();");
    has(&text, "__wfe();");
    has(&text, "__yield();");
    has(&flash.decompile("0x08000048"), "__bkpt_0x3();");
    let o0 = Flash::select("system", "O0");
    has(&o0.decompile("0x08000040"), "__disable_irq();");
    has(&o0.decompile("0x08000044"), "__enable_irq();");
    has(&o0.decompile("0x08000048"), "__wfi();");
}

/// `syscall2` is `svc #2; adds r0, #1; bx lr`. Under the current profile a
/// stripped Cortex-M ELF function continues after the SVC, whose handler
/// returns to the next instruction; the raw flash view of the same bytes
/// keeps the SVC a trap that ends the function, as it was released.
#[test]
fn an_elf_supervisor_call_returns_to_the_next_instruction() {
    let root = scratch("svc-elf");
    let store = root.join("store").to_str().unwrap().to_owned();
    let elf = format!("{FIXTURES}/cortexm-system-O2.elf");
    let reply = zword(&[
        "decompile",
        &elf,
        "0x08000054",
        "--assume-entry",
        "--store",
        &store,
    ]);
    let text = reply["pseudocode"]
        .as_str()
        .unwrap_or_else(|| panic!("{reply}"));
    // The call may read R0 to R7 and R12 (semantic bit 86; earlier
    // profiles list R0 to R3 only, which `decompile::arm_semantics_tests`
    // keeps).
    has(
        text,
        "__svc_0x2__arm_r0(arm_r0=arm_r0, arm_r1=arm_r1, arm_r12=arm_r12, arm_r2=arm_r2, \
         arm_r3=arm_r3, arm_r4=arm_r4, arm_r5=arm_r5, arm_r6=arm_r6, arm_r7=arm_r7) + 1;",
    );
    lacks(text, "__unknown_continuation");
    let _ = fs::remove_dir_all(&root);
    let flash = Flash::select("svc-raw", "system-O2");
    let text = flash.decompile("0x08000054");
    has(&text, "__svc_0x2(");
    has(&text, "__unknown_continuation();");
}
