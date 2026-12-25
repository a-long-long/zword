//! Functions whose paths meet in one return, some with a result and some
//! with the return register as the function received it, on the CPUs whose
//! return register is also the first argument register. Earlier releases
//! printed them as an empty or shortened `void` function marked complete.
//!
//! Every body is written here as instruction words; what it returns is read
//! from those words, never from zword's output.

use crate::analysis::{AnalysisProfile, Limits, analyze_function_with_profile};
use crate::decompile::DecompilationStatus;
use crate::decompile::calls::{Callee, CalleeSource, NoCallees};
use crate::decompile::pair_results::{ResultRead, ResultUse};
use crate::decompile::pipeline::{GraphSideInfo, Output, build_options, native};
use crate::decompile::profile;
use crate::image::Image;
use crate::ir::lift_function_for_profile;

pub(super) const BASE: u32 = 0x1_0000;
pub(super) const CODE: u32 = 0x100;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Cpu {
    Arm,
    Thumb,
    Aarch64,
}

/// A little-endian ELF executable whose one segment holds `code` at its
/// entry, `BASE + CODE`.
pub(super) fn elf(cpu: Cpu, code: &[u8]) -> Vec<u8> {
    let entry = BASE + CODE + u32::from(cpu == Cpu::Thumb);
    let size = CODE + code.len() as u32;
    let mut file = b"\x7fELF".to_vec();
    file.extend([if cpu == Cpu::Aarch64 { 2 } else { 1 }, 1, 1]);
    file.resize(16, 0);
    file.extend(2u16.to_le_bytes());
    file.extend(if cpu == Cpu::Aarch64 { 183u16 } else { 40 }.to_le_bytes());
    file.extend(1u32.to_le_bytes());
    if cpu == Cpu::Aarch64 {
        for word in [u64::from(entry), 64, 0] {
            file.extend(word.to_le_bytes());
        }
        file.extend(0u32.to_le_bytes());
        for half in [64u16, 56, 1, 64, 0, 0] {
            file.extend(half.to_le_bytes());
        }
        for word in [1u32, 5] {
            file.extend(word.to_le_bytes());
        }
        for word in [0, BASE, BASE, size, size, 0x1000] {
            file.extend(u64::from(word).to_le_bytes());
        }
    } else {
        for word in [entry, 52, 0, 0x0500_0400] {
            file.extend(word.to_le_bytes());
        }
        for half in [52u16, 32, 1, 40, 0, 0] {
            file.extend(half.to_le_bytes());
        }
        for word in [1, 0, BASE, BASE, size, size, 5, 0x1000] {
            file.extend(word.to_le_bytes());
        }
    }
    file.resize(CODE as usize, 0);
    file.extend(code);
    file
}

pub(super) fn decompile(cpu: Cpu, code: &[u8]) -> Output {
    decompile_as(cpu, code, None, profile::current(), &NoCallees)
}

/// The output of `code`, its graph labelled with another `format` when one
/// is given, under what `dispatcher` selects for it.
pub(super) fn decompile_as(
    cpu: Cpu,
    code: &[u8],
    format: Option<&str>,
    dispatcher: &'static profile::SemanticProfile,
    callees: &dyn CalleeSource,
) -> Output {
    let image = Image::open_snapshot_bytes("shared.elf".as_ref(), elf(cpu, code).into()).unwrap();
    let mut graph = analyze_function_with_profile(
        &image,
        u64::from(BASE + CODE),
        Limits {
            max_instructions: 256,
            max_blocks: 64,
        },
        AnalysisProfile::Current,
        None,
    )
    .unwrap();
    if let Some(format) = format {
        graph.format = format.to_owned();
        if format == "macho" && cpu == Cpu::Thumb {
            graph.schema_version = crate::analysis::MACHO_ARMV7_THUMB_SCHEMA;
        }
    }
    let profile = profile::for_graph(dispatcher, &graph);
    let ir = lift_function_for_profile(&graph, profile);
    let side = GraphSideInfo::for_semantics(&graph, profile, callees);
    native(ir, side, profile, &build_options(profile), callees)
}

pub(super) fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn halves(halves: &[u16]) -> Vec<u8> {
    halves.iter().flat_map(|half| half.to_le_bytes()).collect()
}

/// The text of a function declared with a result, complete, without a
/// `return;`.
fn assert_result(name: &str, cpu: Cpu, code: &[u8], shown: &[&str]) {
    let output = decompile(cpu, code);
    let text = output.decompilation.text();
    assert_eq!(
        output.decompilation.status,
        DecompilationStatus::Complete,
        "{name}: {text}"
    );
    assert!(!text.contains("void "), "{name}: {text}");
    assert!(!text.contains("return;"), "{name}: {text}");
    for shown in shown {
        assert!(text.contains(shown), "{name}: no {shown} in {text}");
    }
}

#[test]
fn an_a32_result_joined_with_the_first_argument_is_returned() {
    for (name, code, shown) in [
        // cmp r0, r1; bxne lr; mov r0, r2; bx lr
        (
            "bxne",
            &[0xe150_0001, 0x112f_ff1e, 0xe1a0_0002, 0xe12f_ff1e][..],
            &["arm_r0", "arm_r2"][..],
        ),
        // push {r4, lr}; cmp r0, r1; popne {r4, pc}; mov r0, r2; pop {r4, pc}
        (
            "popne",
            &[
                0xe92d_4010,
                0xe150_0001,
                0x18bd_8010,
                0xe1a0_0002,
                0xe8bd_8010,
            ],
            &["arm_r0", "arm_r2"],
        ),
        // cmp r0, r1; bne out; mov r0, r2; out: bx lr
        (
            "branch",
            &[0xe150_0001, 0x1a00_0000, 0xe1a0_0002, 0xe12f_ff1e],
            &["arm_r0", "arm_r2"],
        ),
        // cmp r0, #0; bxeq lr; ldr r0, [r0]; bx lr
        (
            "load",
            &[0xe350_0000, 0x012f_ff1e, 0xe590_0000, 0xe12f_ff1e],
            &["arm_r0", "*(uint32_t*)"],
        ),
        // cmp r0, #0; bxne lr; mvn r0, #0; bx lr
        (
            "constant",
            &[0xe350_0000, 0x112f_ff1e, 0xe3e0_0000, 0xe12f_ff1e],
            &["arm_r0", "0xffffffff"],
        ),
    ] {
        assert_result(name, Cpu::Arm, &words(code), shown);
    }
}

/// Instructions only the native lifter reads do not hide the result: a
/// conditional compare on the way, a division that is the result, and the
/// signing of the return address.
#[test]
fn native_instructions_do_not_hide_the_result() {
    for (name, code) in [
        // cbz x0, out; cmp x1, #1; ccmp x2, #4, #0, ne;
        // csel x0, x1, x2, eq; out: ret
        (
            "ccmp",
            &[
                0xb400_0080_u32,
                0xf100_043f,
                0xfa44_1840,
                0x9a82_0020,
                0xd65f_03c0,
            ][..],
        ),
        // cbz x0, out; udiv x0, x1, x2; out: ret
        ("udiv", &[0xb400_0040, 0x9ac2_0820, 0xd65f_03c0]),
        // paciasp; cbz x0, out; ldr x0, [x0]; out: autiasp; ret
        (
            "paciasp",
            &[
                0xd503_233f,
                0xb400_0040,
                0xf940_0000,
                0xd503_23bf,
                0xd65f_03c0,
            ],
        ),
    ] {
        assert_result(name, Cpu::Aarch64, &words(code), &["return"]);
    }
    // cbz x0, out; stxr w0, x1, [x2]; out: ret: the status of the store is
    // no result.
    let store = words(&[0xb400_0040, 0xc800_7c41, 0xd65f_03c0]);
    let text = decompile(Cpu::Aarch64, &store).decompilation.text();
    assert!(text.contains("void "), "{text}");
}

/// A register only the shown result reads is a parameter of the header.
#[test]
fn a_register_the_result_reads_is_declared() {
    // cmp r0, #0; ldrne r0, [r1]; bx lr
    let code = words(&[0xe350_0000, 0x1591_0000, 0xe12f_ff1e]);
    let text = decompile(Cpu::Arm, &code).decompilation.text();
    assert!(
        text.contains("(uint32_t arm_r0, uint32_t arm_r1)"),
        "{text}"
    );
    // cbz x0, out; ldr x0, [x1]; out: ret
    let code = words(&[0xb400_0040, 0xf940_0020, 0xd65f_03c0]);
    let text = decompile(Cpu::Aarch64, &code).decompilation.text();
    assert!(
        text.contains("(uint64_t x0, uint64_t *x1)") || text.contains("(uint64_t x0, uint64_t x1)"),
        "{text}"
    );
}

#[test]
fn a_thumb_result_joined_with_the_first_argument_is_returned() {
    // cmp r0, r1; bne out; mov r0, r2; out: bx lr
    let branch = halves(&[0x4288, 0xd100, 0x4610, 0x4770]);
    assert_result("branch", Cpu::Thumb, &branch, &["arm_r0", "arm_r2"]);
    // cmp r0, r1; it ne; bxne lr; mov r0, r2; bx lr: a return in an IT block
    // is not modeled, and the function says so.
    let it = halves(&[0x4288, 0xbf18, 0x4770, 0x4610, 0x4770]);
    assert_eq!(
        decompile(Cpu::Thumb, &it).decompilation.status,
        DecompilationStatus::Partial
    );
    // cbz r0, out; ldr r0, [r0]; out: bx lr
    let load = halves(&[0xb100, 0x6800, 0x4770]);
    assert_result("cbz", Cpu::Thumb, &load, &["arm_r0", "*(uint32_t*)"]);
}

#[test]
fn an_aarch64_result_joined_with_the_first_argument_is_returned() {
    // cbz x0, out; ldr x0, [x0]; out: ret
    let load = words(&[0xb400_0040, 0xf940_0000, 0xd65f_03c0]);
    assert_result("cbz", Cpu::Aarch64, &load, &["x0", "*(uint64_t*)"]);
}

/// Control: functions without a result keep `void` and complete. What they
/// leave in the return register is scratch that another instruction reads,
/// a base register moved by the access itself, or nothing.
#[test]
fn functions_without_a_result_stay_void_and_complete() {
    for (name, cpu, code) in [
        // cmp r0, #0; bxeq lr; ldr r0, [pc, #4]; str r1, [r0]; bx lr
        (
            "a32 store address",
            Cpu::Arm,
            words(&[
                0xe350_0000,
                0x012f_ff1e,
                0xe59f_0004,
                0xe580_1000,
                0xe12f_ff1e,
                0x0001_2000,
            ]),
        ),
        // loop: subs r2, r2, #1; strbpl r1, [r0], #1; bpl loop; bx lr
        (
            "a32 fill",
            Cpu::Arm,
            words(&[0xe252_2001, 0x54c0_1001, 0x5aff_fffc, 0xe12f_ff1e]),
        ),
        // cmp r0, #0; strne r1, [r0]; bx lr
        (
            "a32 store",
            Cpu::Arm,
            words(&[0xe350_0000, 0x1580_1000, 0xe12f_ff1e]),
        ),
        // cbz x0, out; ldr x8, [x0]; str x1, [x8]; out: ret
        (
            "a64 store",
            Cpu::Aarch64,
            words(&[0xb400_0060, 0xf940_0008, 0xf900_0101, 0xd65f_03c0]),
        ),
    ] {
        let output = decompile(cpu, &code);
        let text = output.decompilation.text();
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Complete,
            "{name}: {text}"
        );
        assert!(text.contains("void "), "{name}: {text}");
    }
}

/// Valid A32 extra loads the analysis refused as "invalid reserved bits".
#[test]
fn a32_extra_loads_do_not_end_the_function() {
    for (name, code, shown) in [
        // ldrsh r5, [r4, #12] with its low registers: ldrsh r0, [r0, #12]
        ("ldrsh", [0xe1d0_00fc, 0xe12f_ff1e], "int16_t"),
        // ldrsb r0, [r0]
        ("ldrsb", [0xe1d0_00d0, 0xe12f_ff1e], "int8_t"),
        // ldrsb r0, [r0, r1]
        ("ldrsb register", [0xe190_00d1, 0xe12f_ff1e], "int8_t"),
    ] {
        assert_result(name, Cpu::Arm, &words(&code), &[shown]);
    }
}

/// The constant of a Thumb-2 `movw` is the one its bytes hold in a new graph
/// and in the live listing; a graph for a plan saved before 0.2.5 keeps the
/// constant that plan stated, and the lifted code is the same.
#[test]
fn thumb_wide_constants_are_listed_as_encoded() {
    // movw r0, #0x1234; bx lr
    let code = halves(&[0xf241, 0x2034, 0x4770]);
    let image =
        Image::open_snapshot_bytes("wide.elf".as_ref(), elf(Cpu::Thumb, &code).into()).unwrap();
    let limits = Limits {
        max_instructions: 256,
        max_blocks: 64,
    };
    let start = u64::from(BASE + CODE);
    let [new, before] = [AnalysisProfile::Current, AnalysisProfile::PreOutputs025].map(|profile| {
        let graph = analyze_function_with_profile(&image, start, limits, profile, None).unwrap();
        graph.blocks[0].instructions[0].text.to_string()
    });
    assert_eq!(new, "mov r0, 0x1234");
    assert_eq!(before, "mov r0, 0x10234");
    let window = crate::instruction_window::instructions_at(&image, start, 1).unwrap();
    assert_eq!(window.instructions[0].instruction, "mov r0, 0x1234");
    assert_result("movw", Cpu::Thumb, &code, &["return 0x1234;"]);
}

/// `T *f(T *p) { g(p); return p; }`: the argument is put back in the
/// return register behind the call.
#[test]
fn an_argument_restored_behind_a_call_is_returned() {
    // push {r4, lr}; mov r4, r0; bl g; mov r0, r4; pop {r4, pc}; g: bx lr
    let a32 = words(&[
        0xe92d_4010,
        0xe1a0_4000,
        0xeb00_0001,
        0xe1a0_0004,
        0xe8bd_8010,
        0xe12f_ff1e,
    ]);
    assert_result("a32", Cpu::Arm, &a32, &["return arm_r0;"]);
    // stp x19, x30, [sp, #-16]!; mov x19, x0; bl g; mov x0, x19;
    // ldp x19, x30, [sp], #16; ret; g: ret
    let a64 = words(&[
        0xa9bf_7bf3,
        0xaa00_03f3,
        0x9400_0004,
        0xaa13_03e0,
        0xa8c1_7bf3,
        0xd65f_03c0,
        0xd65f_03c0,
    ]);
    assert_result("a64", Cpu::Aarch64, &a64, &["return x0;"]);
}

/// Go's register allocator loads a variable back into the register it had
/// after every call, used or not: such a load alone is no result there.
#[test]
fn a_reload_from_the_stack_is_told_from_other_writes() {
    use super::shared_results::written_unread;
    // str x30, [sp, #-32]!; str x0, [sp, #8]; cbz x1, out; bl g;
    // ldr x0, [sp, #8]; out: ldr x30, [sp], #32; ret; g: ret
    let reload = words(&[
        0xf81e_0ffe,
        0xf900_07e0,
        0xb400_0061,
        0x9400_0004,
        0xf940_07e0,
        0xf842_07fe,
        0xd65f_03c0,
        0xd65f_03c0,
    ]);
    let output = decompile(Cpu::Aarch64, &reload);
    assert_eq!(written_unread(&output.ir, "x0", true), Some(true));
    assert_eq!(written_unread(&output.ir, "x0", false), Some(false));
    // cbz x0, out; ldr x0, [x0]; out: ret
    let load = words(&[0xb400_0040, 0xf940_0000, 0xd65f_03c0]);
    let output = decompile(Cpu::Aarch64, &load);
    assert_eq!(written_unread(&output.ir, "x0", false), Some(true));
}

/// Raw views, GBA ROMs and Mach-O images, whose keys carry no
/// explicit-returns bit, state their results as ELF does: with one shared
/// return and with two.
#[test]
fn raw_views_and_macho_images_state_their_results() {
    let a32 = [
        (
            "shared",
            vec![0xe150_0001, 0x112f_ff1e, 0xe1a0_0002, 0xe12f_ff1e],
        ),
        // cmp r0, #0; beq out; ldr r0, [r0]; bx lr; out: bx lr
        (
            "two returns",
            vec![
                0xe350_0000,
                0x0a00_0001,
                0xe590_0000,
                0xe12f_ff1e,
                0xe12f_ff1e,
            ],
        ),
    ];
    // cmp r0, #0; beq out; movs r0, #3; out: bx lr
    let t32 = ("shared", vec![0xd000_2800, 0x4770_2003]);
    let a64 = [
        ("shared", vec![0xb400_0040, 0xf940_0000, 0xd65f_03c0]),
        // cbz x0, out; ldr x0, [x0]; ret; out: ret
        (
            "two returns",
            vec![0xb400_0060, 0xf940_0000, 0xd65f_03c0, 0xd65f_03c0],
        ),
    ];
    let cases = a32
        .iter()
        .map(|case| (Cpu::Arm, "raw_firmware", case))
        .chain(a32.iter().map(|case| (Cpu::Arm, crate::gba::FORMAT, case)))
        .chain([(Cpu::Thumb, "macho", &t32)])
        .chain(a64.iter().map(|case| (Cpu::Aarch64, "raw_firmware", case)))
        .chain(a64.iter().map(|case| (Cpu::Aarch64, "macho", case)));
    for (cpu, format, (name, code)) in cases {
        let code = words(code);
        let output = decompile_as(cpu, &code, Some(format), profile::current(), &NoCallees);
        let text = output.decompilation.text();
        let at = format!("{format} {name}: {text}");
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Complete,
            "{at}"
        );
        assert!(!text.contains("void ") && !text.contains("return;"), "{at}");
        let register = if cpu == Cpu::Aarch64 { "x0" } else { "arm_r0" };
        assert!(text.contains(register), "{at}");
    }
}

fn undecided(output: &Output) -> bool {
    output
        .decompilation
        .confidence
        .as_ref()
        .is_some_and(|confidence| confidence.undecided_result)
}

const CONDITIONAL_CALL: [(Cpu, &[u32]); 2] = [
    // push {r4, lr}; cmp r0, #0; beq out; bl g; out: pop {r4, pc}; g: bx lr
    (
        Cpu::Arm,
        &[
            0xe92d_4010,
            0xe350_0000,
            0x0a00_0000,
            0xeb00_0000,
            0xe8bd_8010,
            0xe12f_ff1e,
        ],
    ),
    // stp x29, x30, [sp, #-16]!; cbz x0, out; bl g;
    // out: ldp x29, x30, [sp], #16; ret; g: ret
    (
        Cpu::Aarch64,
        &[
            0xa9bf_7bfd,
            0xb400_0040,
            0x9400_0003,
            0xa8c1_7bfd,
            0xd65f_03c0,
            0xd65f_03c0,
        ],
    ),
];

/// `if (p) g(p);` and `return p ? g(p) : p;` are the same code: the text
/// and the status stay, no value is made up, and both the comment and the
/// answer say that the result is not decided.
#[test]
fn a_result_only_a_call_can_have_left_is_undecided() {
    for (cpu, code) in CONDITIONAL_CALL {
        let code = words(code);
        let before = profile::before_outputs_025();
        let before = decompile_as(cpu, &code, None, before, &NoCallees);
        let output = decompile(cpu, &code);
        let text = output.decompilation.text();
        assert_eq!(output.decompilation.status, before.decompilation.status);
        assert!(undecided(&output) && !undecided(&before), "{text}");
        assert!(
            text.contains("whether it returns a result is not decided"),
            "{text}"
        );
        assert!(
            text.contains("void ") && !text.contains("return "),
            "{text}"
        );
        let body = |text: &str| {
            text.lines()
                .filter(|line| !line.trim_start().starts_with("//"))
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(body(&text), body(&before.decompilation.text()));
    }
}

/// A callee documented to return nothing leaves no result, so nothing is
/// open.
#[test]
fn a_callee_without_a_result_leaves_nothing_undecided() {
    struct Void;
    impl CalleeSource for Void {
        fn returns_void(&self, _callee: &Callee<'_>) -> bool {
            true
        }
    }
    for (cpu, code) in CONDITIONAL_CALL {
        let output = decompile_as(cpu, &words(code), None, profile::current(), &Void);
        let text = output.decompilation.text();
        assert!(!undecided(&output), "{text}");
        assert!(
            text.contains("void ") && !text.contains("return "),
            "{text}"
        );
    }
}

/// `void f(p) { p->next = g(p); }` and `int f(p) { return p->next = g(p); }` are
/// the same ARM32 code, and so are a `void` function and one with a result whose
/// last call is `g(p)`. The text shows what is in R0 and says what it takes it
/// for, also where another path leaves the argument there. A value that nothing but
/// the return takes is a result, and AArch64 text has no such line.
#[test]
fn arm32_text_says_that_a_value_no_return_was_given_is_taken_for_the_result() {
    const CALL: &str = "the result is what the function called last left in arm_r0:";
    const USED: &str = "the result is a value that the code itself reads and left in arm_r0:";
    const OPEN: &str = "whether it returns a result is not decided: a path leaves arm_r0 as received, and nothing shows whether the value another path leaves there is for the caller";
    let shapes: [(&[u32], &str, &str); 7] = [
        // push {r4, lr}; mov r4, r0; bl g; str r0, [r4]; pop {r4, pc}; g: bx lr
        (
            &[
                0xe92d_4010,
                0xe1a0_4000,
                0xeb00_0001,
                0xe584_0000,
                0xe8bd_8010,
                0xe12f_ff1e,
            ],
            CALL,
            "return v1;",
        ),
        // push {r4, lr}; bl g; pop {r4, pc}; g: bx lr
        (
            &[0xe92d_4010, 0xeb00_0000, 0xe8bd_8010, 0xe12f_ff1e],
            CALL,
            "return sub_",
        ),
        // ldr r0, [r1]; add r0, r0, #1; str r0, [r1]; bx lr
        (
            &[0xe591_0000, 0xe280_0001, 0xe581_0000, 0xe12f_ff1e],
            USED,
            "return ",
        ),
        // cmp r1, #0; beq out; ldr r0, [r2]; str r0, [r3]; bx lr; out: bx lr
        (
            &[
                0xe351_0000,
                0x0a00_0002,
                0xe592_0000,
                0xe583_0000,
                0xe12f_ff1e,
                0xe12f_ff1e,
            ],
            OPEN,
            "return arm_r0;",
        ),
        // ldr r0, [r1]; add r0, r0, #1; bx lr
        (&[0xe591_0000, 0xe280_0001, 0xe12f_ff1e], "", "return "),
        // The first with mov r0, r4 in front of the pop.
        (
            &[
                0xe92d_4010,
                0xe1a0_4000,
                0xeb00_0002,
                0xe584_0000,
                0xe1a0_0004,
                0xe8bd_8010,
                0xe12f_ff1e,
            ],
            "",
            "return arm_r0;",
        ),
        // push {r4, lr}; bl g; add r0, r0, #1; pop {r4, pc}; g: bx lr
        (
            &[
                0xe92d_4010,
                0xeb00_0001,
                0xe280_0001,
                0xe8bd_8010,
                0xe12f_ff1e,
            ],
            "",
            "return ",
        ),
    ];
    for (code, line, shown) in shapes {
        let output = decompile(Cpu::Arm, &words(code));
        let text = output.decompilation.text();
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Complete,
            "{text}"
        );
        assert!(text.contains(shown), "{text}");
        assert_eq!(undecided(&output), !line.is_empty(), "{text}");
        for possible in [CALL, USED, OPEN] {
            assert_eq!(text.contains(possible), line == possible, "{text}");
        }
        let before = profile::before_outputs_025();
        let before = decompile_as(Cpu::Arm, &words(code), None, before, &NoCallees);
        assert!(
            !before
                .decompilation
                .text()
                .contains("nothing shows that it is for")
        );
        // A raw view states the returns that differ as well.
        if line == OPEN {
            let code = words(code);
            let raw = Some("raw_firmware");
            let raw = decompile_as(Cpu::Arm, &code, raw, profile::current(), &NoCallees);
            let text = raw.decompilation.text();
            assert!(text.contains(OPEN) && text.contains(shown), "{text}");
            assert!(!text.contains("return;"), "{text}");
        }
    }
    // stp x29, x30, [sp, #-16]!; bl g; ldp x29, x30, [sp], #16; ret; g: ret
    let code = [
        0xa9bf_7bfd,
        0x9400_0003,
        0xa8c1_7bfd,
        0xd65f_03c0,
        0xd65f_03c0,
    ];
    let output = decompile(Cpu::Aarch64, &words(&code));
    assert!(!undecided(&output), "{}", output.decompilation.text());
}

/// What a function declared without a result left on one path does not hide
/// that the result of a call on another path is open.
#[test]
fn a_leftover_beside_a_result_leaves_it_undecided() {
    const NOTHING: u64 = (BASE + CODE + 32) as u64;
    const SOMETHING: u64 = NOTHING + 4;
    /// The addresses of functions declared without a result.
    struct Declared(&'static [u64]);
    impl CalleeSource for Declared {
        fn name(&self, address: u64) -> Option<String> {
            (address >= NOTHING).then(|| format!("callee_{address:x}"))
        }

        fn declared_void(&self, callee: &Callee<'_>) -> bool {
            matches!(callee, Callee::Address(address) if self.0.contains(address))
        }
    }
    let code = words(&[
        0xa9bf_7bfd, // stp x29, x30, [sp, #-16]!
        0xb400_00a0, // cbz x0, out
        0xb400_0061, // cbz x1, second
        0x9400_0005, // bl nothing
        0x1400_0002, // b out
        0x9400_0004, // second: bl something
        0xa8c1_7bfd, // out: ldp x29, x30, [sp], #16
        0xd65f_03c0, // ret
        0xd65f_03c0, // nothing: ret
        0xd65f_03c0, // something: ret
    ]);
    for (declared, open) in [
        (Declared(&[NOTHING]), true),
        (Declared(&[NOTHING, SOMETHING]), false),
    ] {
        let output = decompile_as(Cpu::Aarch64, &code, None, profile::current(), &declared);
        let text = output.decompilation.text();
        assert_eq!(undecided(&output), open, "{text}");
        assert!(
            text.contains("void ") && !text.contains("return "),
            "{text}"
        );
    }
}

/// What an instruction leaves in the return register is no result where
/// another reads it, where no return is reached, or where the access moved
/// its own base; a register cleared before every return is what it was.
/// Where the value reaches a return beside the entry value, the comment
/// says that this is open and the code stays the same.
#[test]
fn dead_writes_of_the_return_register_are_no_result() {
    for (name, open, code) in [
        // cbz x0, ok; mov x0, #1; b .; ok: ret
        (
            "a tail that never returns",
            false,
            &[0xb400_0060, 0xd280_0020, 0x1400_0000, 0xd65f_03c0][..],
        ),
        // cbz x1, out; loop: str xzr, [x0], #8; subs x1, x1, #1; b.ne loop;
        // out: ret
        (
            "a base moved by write-back",
            true,
            &[
                0xb400_0081,
                0xf800_841f,
                0xf100_0421,
                0x54ff_ffc1,
                0xd65f_03c0,
            ],
        ),
        // sub sp, sp, #16; str x0, [sp, #8]; ldr x0, [sp, #8]; cbz x0, out;
        // ldr x0, [sp, #8]; str wzr, [x0]; out: add sp, sp, #16; ret
        (
            "unoptimized reloads",
            false,
            &[
                0xd100_43ff,
                0xf900_07e0,
                0xf940_07e0,
                0xb400_0060,
                0xf940_07e0,
                0xb900_001f,
                0x9100_43ff,
                0xd65f_03c0,
            ],
        ),
        // cbz x0, out; add x0, x0, #8; str x1, [x0]; out: ret
        (
            "an address in the register",
            true,
            &[0xb400_0060, 0x9100_2000, 0xf900_0001, 0xd65f_03c0],
        ),
    ] {
        let before = profile::before_outputs_025();
        let before = decompile_as(Cpu::Aarch64, &words(code), None, before, &NoCallees);
        let output = decompile(Cpu::Aarch64, &words(code));
        let text = output.decompilation.text();
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Complete,
            "{name}: {text}"
        );
        let body = |text: &str| -> Vec<String> {
            text.lines()
                .filter(|line| !(open && line.starts_with("//")))
                .map(str::to_owned)
                .collect()
        };
        assert_eq!(body(&text), body(&before.decompilation.text()), "{name}");
        // Earlier layers take the reloaded argument for a result already.
        assert!(
            name == "unoptimized reloads" || text.contains("void ") && !text.contains("return "),
            "{name}: {text}"
        );
        assert_eq!(undecided(&output), open, "{name}: {text}");
    }
    // -fzero-call-used-regs: cbz x0, out; str x1, [x0]; out: mov x0, #0; ret
    let zeroed = words(&[0xb400_0040, 0xf900_0001, 0xd280_0000, 0xd65f_03c0]);
    let before = profile::before_outputs_025();
    let before = decompile_as(Cpu::Aarch64, &zeroed, None, before, &NoCallees);
    let output = decompile(Cpu::Aarch64, &zeroed);
    assert_eq!(output.decompilation.text(), before.decompilation.text());
    assert!(!undecided(&output));
}

/// A value of the function's own that its instructions read as well can be
/// the result or scratch: `while (a >= b) a -= b; return a;` and a loop that
/// only counts are the same code. The text stays `void` and says so.
#[test]
fn a_value_the_code_also_reads_is_undecided() {
    for (name, cpu, code) in [
        // while (a >= b) a -= b; return a;
        (
            "remainder",
            Cpu::Arm,
            &[
                0xe150_0001,
                0x312f_ff1e,
                0xe040_0001,
                0xe151_0000,
                0x9aff_fffc,
                0xe12f_ff1e,
            ][..],
        ),
        (
            "remainder",
            Cpu::Aarch64,
            &[
                0x6b01_001f,
                0x5400_0083,
                0x4b01_0000,
                0x6b00_003f,
                0x54ff_ffc9,
                0xd65f_03c0,
            ],
        ),
        // while (a != b) if (a > b) a -= b; else b -= a; return a;
        (
            "gcd",
            Cpu::Arm,
            &[
                0xe150_0001,
                0x012f_ff1e,
                0xe150_0001,
                0x8040_0001,
                0x9041_1000,
                0xe151_0000,
                0x1aff_fffa,
                0xe12f_ff1e,
            ],
        ),
        (
            "gcd",
            Cpu::Aarch64,
            &[
                0x6b01_001f,
                0x5400_00a1,
                0x1400_0009,
                0x4b01_0000,
                0x6b00_003f,
                0x5400_00c0,
                0x6b01_001f,
                0x54ff_ff88,
                0x4b00_0021,
                0x6b00_003f,
                0x54ff_ff81,
                0xd65f_03c0,
            ],
        ),
        // while (*p) p++; return p;
        (
            "pointer walk",
            Cpu::Arm,
            &[
                0xe5d0_3000,
                0xe353_0000,
                0x012f_ff1e,
                0xe5f0_3001,
                0xe353_0000,
                0x1aff_fffc,
                0xe12f_ff1e,
            ],
        ),
        (
            "pointer walk",
            Cpu::Aarch64,
            &[
                0x3940_0001,
                0x3400_0061,
                0x3840_1c01,
                0x35ff_ffe1,
                0xd65f_03c0,
            ],
        ),
        // cbz x1, out; ldr x0, [x0]; cbz x0, out; str x1, [x2]; out: ret
        (
            "tested before the return",
            Cpu::Aarch64,
            &[
                0xb400_0081,
                0xf940_0000,
                0xb400_0040,
                0xf900_0041,
                0xd65f_03c0,
            ],
        ),
        // No result: while (n--) *d++ = 0;
        (
            "fill",
            Cpu::Arm,
            &[
                0xe351_0000,
                0x012f_ff1e,
                0xe080_1001,
                0xe3a0_3000,
                0xe4c0_3001,
                0xe151_0000,
                0x1aff_fffc,
                0xe12f_ff1e,
            ],
        ),
        (
            "fill",
            Cpu::Aarch64,
            &[
                0x3400_00a1,
                0x8b21_4001,
                0x3800_141f,
                0xeb01_001f,
                0x54ff_ffc1,
                0xd65f_03c0,
            ],
        ),
        // No result: while (n > 0) n--;
        (
            "countdown",
            Cpu::Arm,
            &[
                0xe350_0000,
                0xd12f_ff1e,
                0xe250_0001,
                0x012f_ff1e,
                0xe250_0001,
                0x1aff_fffb,
                0xe12f_ff1e,
            ],
        ),
        (
            "countdown",
            Cpu::Aarch64,
            &[
                0x7100_001f,
                0x5400_006d,
                0x7100_0400,
                0x54ff_ffe1,
                0xd65f_03c0,
            ],
        ),
    ] {
        let code = words(code);
        let before = profile::before_outputs_025();
        let before = decompile_as(cpu, &code, None, before, &NoCallees);
        let output = decompile(cpu, &code);
        let text = output.decompilation.text();
        let at = format!("{name} {}: {text}", cpu as u8);
        assert_eq!(
            output.decompilation.status,
            DecompilationStatus::Complete,
            "{at}"
        );
        assert!(text.contains("void ") && !text.contains("return "), "{at}");
        assert!(undecided(&output) && !undecided(&before), "{at}");
        assert!(
            text.contains(
                "nothing shows whether the value another path leaves there is for the caller"
            ) && !text.contains("can be a leftover"),
            "{at}"
        );
    }
}

/// Control: where nothing is written to the return register, or every path
/// writes it, nothing is open.
#[test]
fn a_loop_that_leaves_the_return_register_alone_is_decided() {
    for (name, cpu, code) in [
        // while (*p & 1);
        (
            "wait",
            Cpu::Arm,
            &[0xe590_3000, 0xe313_0001, 0x1aff_fffc, 0xe12f_ff1e][..],
        ),
        (
            "wait",
            Cpu::Aarch64,
            &[0xb940_0001, 0x3707_ffe1, 0xd65f_03c0],
        ),
        // cbz x0, out; ldr x8, [x0]; str x1, [x8]; out: ret
        (
            "store",
            Cpu::Aarch64,
            &[0xb400_0060, 0xf940_0008, 0xf900_0101, 0xd65f_03c0],
        ),
    ] {
        let output = decompile(cpu, &words(code));
        let text = output.decompilation.text();
        assert!(
            text.contains("void ") && !undecided(&output),
            "{name}: {text}"
        );
    }
}

/// `decompile` of a Go function for AArch64 whose prologue may grow the
/// stack (`bl runtime.morestack_noctxt; b entry`), with `body` where a word
/// of the image is not zero and with `grow` around the growth call. The
/// other path returns with the register as the function received it. The
/// body goes on at `next` or returns.
fn grown(
    body: Vec<crate::ir::Effect>,
    next: Option<u64>,
    before: Vec<crate::ir::Effect>,
    convention: crate::ir::CallConvention,
    after: Vec<crate::ir::Effect>,
) -> Output {
    use crate::decompile::emit::tests::side;
    use crate::decompile::ssa_build::tests::{
        absolute, based, block, branch, call, function, load, read, write,
    };
    use crate::ir::{Aarch64Condition, BinaryOp, Effect, FlagRule};

    let ret = || Effect::RegisterReturn {
        target: read("x30"),
    };
    let mut grow = before;
    grow.push(write("x3", read("x30")));
    grow.push(call(convention, Some(0x40)));
    grow.extend(after);
    grow.push(branch(0, None));
    let mut body = body;
    body.push(next.map_or_else(ret, |next| branch(next, None)));
    let ir = function(vec![
        block(
            0,
            &[0x20, 3],
            vec![
                write("x16", load(based("x28", 0x10))),
                Effect::Flags {
                    op: BinaryOp::Subtract,
                    rule: FlagRule::Aarch64Subtract,
                    left: read("sp"),
                    right: read("x16"),
                    bits: 64,
                },
                Effect::Aarch64Branch {
                    target: 0x20,
                    condition: Aarch64Condition::Nzcv { code: 9 },
                },
            ],
        ),
        block(
            3,
            &[0x18, 4],
            vec![Effect::Aarch64Branch {
                target: 0x18,
                condition: Aarch64Condition::Zero {
                    value: load(absolute(0x5000)),
                    negate: false,
                },
            }],
        ),
        block(4, next.as_slice(), body),
        block(0x18, &[], vec![ret()]),
        block(0x20, &[0], grow),
    ]);
    // The profile a function with such returns selects.
    let code = words(&[0xb400_0040, 0xf940_0000, 0xd65f_03c0]);
    let image = elf(Cpu::Aarch64, &code);
    let image = Image::open_snapshot_bytes("shared.elf".as_ref(), image.into()).unwrap();
    let limits = Limits {
        max_instructions: 16,
        max_blocks: 8,
    };
    let entry = u64::from(BASE + CODE);
    let analysis = AnalysisProfile::Current;
    let graph = analyze_function_with_profile(&image, entry, limits, analysis, None).unwrap();
    let profile = profile::for_graph(profile::current(), &graph);
    assert!(profile.has_shared_results());
    let side = side("elf", "aarch64");
    native(ir, Some(side), profile, &build_options(profile), &NoCallees)
}

/// What a Go prologue loads back behind its stack-growth call is the
/// argument it stored in front of it: no value of the function's own. The
/// note stays where the instructions do not prove that, and where another
/// path leaves a value (`time.appendInt` returns what `growslice` left).
#[test]
fn an_argument_a_go_restart_loads_back_is_as_received() {
    use crate::decompile::ssa_build::tests::{
        add, based, call, constant, load, read, store, write,
    };
    use crate::ir::CallConvention::{Aapcs64, GoInternalArm64, GoMorestackArm64};

    let slot = |offset| based("sp", offset);
    let spill = || vec![store(slot(8), read("x0")), store(slot(16), read("x1"))];
    let reload = || vec![write("x0", load(slot(8))), write("x1", load(slot(16)))];
    // A path that calls and does not come back, as `throw` does.
    let throws = || vec![write("x0", constant(5)), call(GoInternalArm64, Some(6))];
    let joined = |mut first: Vec<_>, second: Vec<_>| {
        first.extend(second);
        first
    };

    let output = grown(throws(), Some(4), spill(), GoMorestackArm64, reload());
    let text = output.decompilation.text();
    assert!(text.contains("void ") && !undecided(&output), "{text}");

    for (name, before, convention, after) in [
        (
            "a second store",
            joined(spill(), vec![store(slot(8), read("x1"))]),
            GoMorestackArm64,
            reload(),
        ),
        (
            "a store over half of it",
            joined(spill(), vec![store(slot(12), read("x1"))]),
            GoMorestackArm64,
            reload(),
        ),
        (
            "a store through a pointer",
            joined(spill(), vec![store(based("x1", 0), read("x2"))]),
            GoMorestackArm64,
            reload(),
        ),
        (
            "its address stored before",
            joined(
                vec![store(based("x26", 0), add(read("sp"), constant(8)))],
                spill(),
            ),
            GoMorestackArm64,
            reload(),
        ),
        (
            "a second call",
            spill(),
            GoMorestackArm64,
            joined(vec![call(Aapcs64, Some(0x41))], reload()),
        ),
        ("a call of another routine", spill(), Aapcs64, reload()),
        (
            "another slot",
            spill(),
            GoMorestackArm64,
            vec![write("x0", load(slot(16)))],
        ),
    ] {
        let output = grown(throws(), Some(4), before, convention, after);
        let text = output.decompilation.text();
        assert!(
            text.contains("void ") && undecided(&output),
            "{name}: {text}"
        );
    }

    // A result on another path: what a call left, and a value the code
    // also reads.
    for (name, body, wording) in [
        (
            "a call",
            vec![call(GoInternalArm64, Some(5))],
            "can be a leftover",
        ),
        (
            "a value also read",
            vec![
                write("x0", load(based("x0", 0))),
                store(based("x1", 0), read("x0")),
            ],
            "nothing shows whether the value another path leaves there is for the caller",
        ),
    ] {
        let output = grown(body, Some(0x18), spill(), GoMorestackArm64, reload());
        let text = output.decompilation.text();
        assert!(
            text.contains("void ") && undecided(&output),
            "{name}: {text}"
        );
        assert!(text.contains(wording), "{name}: {text}");
    }

    // `return g(5);` on one path shows a result: nothing is open.
    let body = vec![write("x0", constant(5)), call(GoInternalArm64, Some(6))];
    let output = grown(body, None, spill(), GoMorestackArm64, reload());
    let text = output.decompilation.text();
    assert!(!text.contains("void ") && !undecided(&output), "{text}");
}

/// A PE function states its result as an ELF function does, also where
/// another output of bit 60 (here two writes to one address) selects the bit.
#[test]
fn a_pe_function_states_its_shared_result() {
    // cbz x0, out; ldr x0, [x0]; out: ret
    let alone = vec![0xb400_0040, 0xf940_0000, 0xd65f_03c0];
    // str w1, [x2]; str w3, [x2]; and the same
    let with_stores = [&[0xb900_0041, 0xb900_0043][..], &alone].concat();
    // cmp r0, r1; bxne lr; mov r0, r2; bx lr
    let a32 = vec![0xe150_0001, 0x112f_ff1e, 0xe1a0_0002, 0xe12f_ff1e];
    for (cpu, code, stores, formats) in [
        (Cpu::Aarch64, alone, 0, &["elf", "pe"][..]),
        (Cpu::Aarch64, with_stores, 2, &["elf", "pe"]),
        (Cpu::Arm, a32, 0, &["elf", "raw_firmware"]),
    ] {
        for &format in formats {
            let current = profile::current();
            let code = words(&code);
            let output = decompile_as(cpu, &code, Some(format), current, &NoCallees);
            let text = output.decompilation.text();
            assert!(output.profile.has_shared_results(), "{format}");
            assert_eq!(text.matches("*x2 = ").count(), stores, "{format}: {text}");
            assert!(!text.contains("void "), "{format}: {text}");
            assert!(!text.contains("return;"), "{format}: {text}");
            assert!(!undecided(&output), "{format}: {text}");
        }
    }
}

/// What the callers of the function at the entry do with X0, and whether it
/// is declared without a result.
struct Callers {
    read: Option<ResultRead>,
    void: bool,
}

impl CalleeSource for Callers {
    fn result_read(&self, address: u64) -> Option<ResultRead> {
        assert_eq!(address, u64::from(BASE + CODE));
        self.read
    }

    fn returns_void(&self, callee: &Callee<'_>) -> bool {
        self.void && matches!(callee, Callee::Address(at) if *at == u64::from(BASE + CODE))
    }
}

fn used(by: ResultUse, low_half: bool) -> Callers {
    let read = ResultRead {
        call: 0x1_2344,
        by,
        low_half,
        kept: false,
    };
    Callers {
        read: Some(read),
        void: false,
    }
}

const BY_CALLER: &str = "x0 is its result although a path leaves it as received: the code after the call at 0x12344 uses it";

/// `while (b) { t = a % b; a = b; b = t; } return a;` as Clang compiles it.
const GCD: [u32; 7] = [
    0x3400_00c1, // cbz w1, out
    0x1ac1_0808, // loop: udiv w8, w0, w1
    0x1b01_8108, // msub w8, w8, w1, w0
    0x2a01_03e0, // mov w0, w1
    0x2a08_03e1, // mov w1, w8
    0x35ff_ff88, // cbnz w8, loop
    0xd65f_03c0, // out: ret
];

/// Where the body does not say for whom a value is, a caller that uses the
/// register does; its low half alone declares 32 bits.
#[test]
fn a_caller_decides_an_undecided_result() {
    let gcd = words(&GCD);
    for format in ["elf", "macho", "pe", "raw_firmware"] {
        let run = |callees: &dyn CalleeSource| {
            let current = profile::current();
            decompile_as(Cpu::Aarch64, &gcd, Some(format), current, callees)
        };
        let open = run(&NoCallees);
        let text = open.decompilation.text();
        assert!(undecided(&open) && text.contains("void "), "{text}");
        for (by, low_half, declared) in [
            (ResultUse::Read, false, "uint64_t "),
            (ResultUse::Read, true, "uint32_t "),
            (ResultUse::Kept, true, "uint32_t "),
        ] {
            let output = run(&used(by, low_half));
            let text = output.decompilation.text();
            let at = format!("{format} {by:?}: {text}");
            assert_eq!(
                output.decompilation.status,
                DecompilationStatus::Complete,
                "{at}"
            );
            let header = text.lines().find(|line| line.ends_with(") {")).unwrap();
            assert!(header.starts_with(declared), "{at}");
            assert!(text.contains(BY_CALLER) && !undecided(&output), "{at}");
            assert!(
                text.contains("return ") && !text.contains("return;"),
                "{at}"
            );
        }
    }
}

/// An AArch64 executable of `code` whose symbol table names the function at
/// its entry `symbol`.
fn elf_with_symbol(code: &[u8], symbol: &str) -> Vec<u8> {
    let mut file = elf(Cpu::Aarch64, code);
    let mut section = |bytes: &[u8]| {
        file.resize(file.len().next_multiple_of(8), 0);
        let at = file.len() as u64;
        file.extend(bytes);
        (at, bytes.len() as u64)
    };
    let mut row = vec![0; 24];
    row.extend(1u32.to_le_bytes());
    // A global function of section 1.
    row.extend([0x12, 0, 1, 0]);
    row.extend(u64::from(BASE + CODE).to_le_bytes());
    row.extend((code.len() as u64).to_le_bytes());
    let symbols = section(&row);
    let names = section(format!("\0{symbol}\0").as_bytes());
    let titles = section(b"\0.text\0.symtab\0.strtab\0.shstrtab\0");
    let text = (u64::from(CODE), code.len() as u64);
    let mut headers = vec![0; 64];
    // sh_name, sh_type, sh_flags, sh_addr, place, sh_link, sh_info, sh_entsize.
    for (name, kind, flags, address, (at, size), link, info, each) in [
        (
            1u32,
            1u32,
            6u64,
            u64::from(BASE + CODE),
            text,
            0u32,
            0u32,
            0u64,
        ),
        (7, 2, 0, 0, symbols, 3, 1, 24),
        (15, 3, 0, 0, names, 0, 0, 0),
        (23, 3, 0, 0, titles, 0, 0, 0),
    ] {
        headers.extend(name.to_le_bytes());
        headers.extend(kind.to_le_bytes());
        for word in [flags, address, at, size] {
            headers.extend(word.to_le_bytes());
        }
        headers.extend(link.to_le_bytes());
        headers.extend(info.to_le_bytes());
        headers.extend(4u64.to_le_bytes());
        headers.extend(each.to_le_bytes());
    }
    let (at, _) = section(&headers);
    file[0x28..0x30].copy_from_slice(&at.to_le_bytes());
    file[0x3a..0x40].copy_from_slice(&[64, 0, 5, 0, 4, 0]);
    file
}

/// The output for the function at the entry of an AArch64 image in a store,
/// with the answers the image itself gives.
fn from_image(code: &[u32], symbol: Option<&str>) -> Output {
    use crate::strings::fixtures;
    let root = fixtures::Scratch::new("shared-results");
    let code = words(code);
    let file = symbol.map_or_else(
        || elf(Cpu::Aarch64, &code),
        |symbol| elf_with_symbol(&code, symbol),
    );
    let path = fixtures::write(&root.0, &file);
    let snapshot = crate::store::snapshot_input(&path, &root.0, 1 << 16).unwrap();
    let image = Image::open(&snapshot.path).unwrap();
    let names = crate::decompile::callees::for_binary(&root.0, &snapshot.binary_id, Some(&image));
    let limits = Limits {
        max_instructions: 256,
        max_blocks: 64,
    };
    let entry = u64::from(BASE + CODE);
    let graph =
        analyze_function_with_profile(&image, entry, limits, AnalysisProfile::Current, None)
            .unwrap();
    let profile = profile::for_graph(profile::current(), &graph);
    let ir = lift_function_for_profile(&graph, profile);
    let side = GraphSideInfo::for_semantics(&graph, profile, names.as_ref());
    native(ir, side, profile, &build_options(profile), names.as_ref())
}

/// A function around `body` that calls the one at the entry, itself `at`
/// words behind it.
fn caller(at: u32, body: &[u32]) -> Vec<u32> {
    // stp x29, x30, [sp, #-16]!; bl entry; ...; ldp x29, x30, [sp], #16; ret
    let call = 0x9400_0000 | (at + 1).wrapping_neg() & 0x03ff_ffff;
    [&[0xa9bf_7bfd, call][..], body, &[0xa8c1_7bfd, 0xd65f_03c0]].concat()
}

/// `f: if (p) g(p);` and `return p ? g(p) : p;` are the same code, and so are
/// a caller that reads the result and one that knows its own `p` to be in X0
/// still. The second is possible only where nothing under `f` sets X0.
#[test]
fn a_caller_shows_no_result_where_nothing_sets_the_register() {
    // mov w1, #2; str w1, [x0, #4]
    let reads = [0x5280_0041, 0xb900_0401];
    for (name, g, decided) in [
        ("str w1, [x0]; ret", &[0xb900_0001, 0xd65f_03c0][..], false),
        // b +4; str w1, [x0]; ret
        (
            "a jump to such code",
            &[0x1400_0001, 0xb900_0001, 0xd65f_03c0],
            false,
        ),
        ("cmp x0, #1; ret", &[0xf100_041f, 0xd65f_03c0], false),
        ("br x2", &[0xd61f_0040], false),
        ("ldr x0, [x0]; ret", &[0xf940_0000, 0xd65f_03c0], true),
        ("add x0, x0, #8; ret", &[0x9100_2000, 0xd65f_03c0], true),
        // b +4; mov w0, #1; ret
        (
            "a jump to code that sets it",
            &[0x1400_0001, 0x5280_0020, 0xd65f_03c0],
            true,
        ),
        // adrp x16, .; ldr x17, [x16, #8]; add x16, x16, #8; br x17
        (
            "an import stub",
            &[0x9000_0010, 0xf940_0611, 0x9100_2210, 0xd61f_0220],
            true,
        ),
        // stp x29, x30, [sp, #-16]!; blr x1; ldp x29, x30, [sp], #16; ret
        (
            "a call through a register",
            &[0xa9bf_7bfd, 0xd63f_0020, 0xa8c1_7bfd, 0xd65f_03c0],
            true,
        ),
    ] {
        // stp x29, x30, [sp, #-16]!; cbz x0, out; bl g;
        // out: ldp x29, x30, [sp], #16; ret
        let mut code = vec![
            0xa9bf_7bfd,
            0xb400_0040,
            0x9400_0003,
            0xa8c1_7bfd,
            0xd65f_03c0,
        ];
        code.extend(g);
        code.extend(caller(code.len() as u32, &reads));
        let output = from_image(&code, None);
        let text = output.decompilation.text();
        let found = "x0 is its result although a path leaves it as received";
        assert_eq!(text.contains(found), decided, "{name}: {text}");
        assert_eq!(undecided(&output), !decided, "{name}: {text}");
        assert_eq!(text.contains("void "), !decided, "{name}: {text}");
    }
}

/// `GCD` with 64-bit values.
const GCD_64: [u32; 7] = [
    0xb400_00c1, // cbz x1, out
    0x9ac1_0808, // loop: udiv x8, x0, x1
    0x9b01_8108, // msub x8, x8, x1, x0
    0xaa01_03e0, // mov x0, x1
    0xaa08_03e1, // mov x1, x8
    0xb5ff_ff88, // cbnz x8, loop
    0xd65f_03c0, // out: ret
];

/// The header declares 32 bits only for a function whose own values have no
/// more, and only where no caller seen uses more. A caller that tests a bit
/// of W0 says nothing of the width while another passes the result on.
#[test]
fn a_result_is_as_wide_as_the_values_of_the_function() {
    let low = [0x3600_0040, 0xd503_201f]; // tbz w0, #0, +8; nop
    let hands_on = [0x9400_0003]; // bl to the RET behind the caller's own
    let whole = [0xaa00_03e8]; // mov x8, x0
    for (name, gcd, others, declared) in [
        ("64 bits", GCD_64, &hands_on[..], "uint64_t "),
        ("32 bits", GCD, &hands_on, "uint32_t "),
        ("32 bits, used whole", GCD, &whole, "uint64_t "),
    ] {
        let mut code = gcd.to_vec();
        code.extend(caller(code.len() as u32, &low));
        code.extend(caller(code.len() as u32, others));
        code.push(0xd65f_03c0);
        let output = from_image(&code, None);
        let text = output.decompilation.text();
        assert!(!undecided(&output), "{name}: {text}");
        let header = text.lines().find(|line| line.ends_with(") {")).unwrap();
        assert!(header.starts_with(declared), "{name}: {text}");
    }
}

/// A prototype without a result that the function's own symbol names comes
/// before what a caller does.
#[test]
fn a_function_named_as_one_without_a_result_gets_none_from_callers() {
    let mut code = GCD_64.to_vec();
    code.extend(caller(code.len() as u32, &[0xaa00_03e8])); // mov x8, x0
    for (symbol, decided) in [("free", false), ("greatest_common", true)] {
        let output = from_image(&code, Some(symbol));
        let text = output.decompilation.text();
        assert!(text.contains(symbol), "{text}");
        assert_eq!(undecided(&output), !decided, "{text}");
        assert_eq!(text.contains("void "), !decided, "{text}");
    }
}

/// Other argument registers kept beside X0, a declaration without a result
/// and callers that use nothing leave the question open.
#[test]
fn callers_that_do_not_say_it_leave_a_result_undecided() {
    let gcd = words(&GCD);
    let mut declared = used(ResultUse::Read, false);
    declared.void = true;
    let none = Callers {
        read: None,
        void: false,
    };
    for callees in [used(ResultUse::KeptWithOthers, false), declared, none] {
        let current = profile::current();
        let output = decompile_as(Cpu::Aarch64, &gcd, None, current, &callees);
        let text = output.decompilation.text();
        assert!(undecided(&output) && text.contains("void "), "{text}");
        assert!(!text.contains(BY_CALLER), "{text}");
    }
}

/// The function whose every return leaves X0 as received: `memset` returns
/// its argument, `void` code is the same. The prototype its symbol names
/// decides, then a caller where something under the function sets X0, so
/// that no caller can know the value is its own; otherwise the text says who
/// uses it.
#[test]
fn a_function_that_leaves_its_argument_alone_says_what_is_known() {
    // str w1, [x0]; ret
    let store = [0xb900_0001, 0xd65f_03c0];
    // cbz x1, out; mov w0, #1; brk #1; out: str w1, [x0]; ret
    let stops = [
        0xb400_0061,
        0x5280_0020,
        0xd420_0020,
        0xb900_0001,
        0xd65f_03c0,
    ];
    let reads = [0xaa00_03e8]; // mov x8, x0
    let writes = [0x5280_00a0]; // mov w0, #5
    const DECLARED: &str = "x0 is its result although a path leaves it as received: the declaration known for its name has one";
    const CALLED: &str =
        "x0 is its result although a path leaves it as received: the code after the call at";
    const OPEN: &str = "whether it returns its argument is not decided: x0 is left as received, and the code after the call at 0x";
    let rows: [(&str, &[u32], &[u32], Option<&str>, Option<&str>); 8] = [
        ("a caller uses it", &store, &reads, None, Some(OPEN)),
        ("no caller uses it", &store, &writes, None, None),
        ("a path sets it", &stops, &reads, None, Some(CALLED)),
        ("a path sets it, unused", &stops, &writes, None, None),
        ("memset", &store, &writes, Some("memset"), Some(DECLARED)),
        ("declared without one", &store, &reads, Some("free"), None),
        ("declared as a number", &store, &reads, Some("sqrt"), None),
        (
            "a name of its own",
            &store,
            &reads,
            Some("fill"),
            Some(OPEN),
        ),
    ];
    for (name, body, after, symbol, says) in rows {
        let mut code = body.to_vec();
        code.extend(caller(code.len() as u32, after));
        let output = from_image(&code, symbol);
        let text = output.decompilation.text();
        for known in [DECLARED, CALLED, OPEN] {
            assert_eq!(text.contains(known), says == Some(known), "{name}: {text}");
        }
        assert_eq!(undecided(&output), says == Some(OPEN), "{name}: {text}");
        let result = matches!(says, Some(DECLARED | CALLED));
        assert_eq!(text.contains("return x0;"), result, "{name}: {text}");
        let header = text.lines().find(|line| line.ends_with(") {")).unwrap();
        assert_eq!(header.starts_with("void "), !result, "{name}: {text}");
    }
}

/// The prototype decides for 32-bit ARM code as well, whose callers are not
/// asked, and for a result the function's own code leaves open.
#[test]
fn the_name_of_a_function_decides_its_result() {
    struct Named(&'static str);
    impl CalleeSource for Named {
        fn defined_name(&self, _: u64) -> Option<String> {
            Some(self.0.to_owned())
        }
    }
    // str r1, [r0]; bx lr
    let a32 = [0xe580_1000, 0xe12f_ff1e];
    for (cpu, code) in [(Cpu::Arm, &a32[..]), (Cpu::Aarch64, &GCD)] {
        for (symbol, result) in [("memset", true), ("free", false), ("fill", false)] {
            let current = profile::current();
            let output = decompile_as(cpu, &words(code), None, current, &Named(symbol));
            let text = output.decompilation.text();
            let found = text.contains("the declaration known for its name has one");
            assert_eq!(found, result, "{symbol}: {text}");
            // The parameter of `memset` is a `void *`.
            let header = text.lines().find(|line| line.ends_with(") {")).unwrap();
            assert_eq!(header.starts_with("void "), !result, "{symbol}: {text}");
        }
    }
}

/// A piece of code that hands back a callee-saved register or frees the frame
/// of its caller returns nothing whatever its caller does with X0.
#[test]
fn callers_make_no_result_of_what_is_none() {
    // GCD with `mov x22, #0`, `ldp x20, x19, [sp, #16]` or
    // `add sp, sp, #32` in front of its return.
    let piece = |word: u32| {
        let mut code = GCD.to_vec();
        code.insert(6, word);
        code
    };
    for (name, code) in [
        ("sets x22", piece(0xd280_0016)),
        ("loads x19 and x20", piece(0xa941_4ff4)),
        ("frees a frame", piece(0x9100_83ff)),
    ] {
        let current = profile::current();
        let callees = used(ResultUse::Read, false);
        let output = decompile_as(Cpu::Aarch64, &words(&code), None, current, &callees);
        let text = output.decompilation.text();
        assert!(text.contains("void "), "{name}: {text}");
        assert!(!text.contains(BY_CALLER), "{name}: {text}");
    }

    // A function that saves what it uses is no such piece: stp x20, x19,
    // [sp, #-16]!; ...; ldp x20, x19, [sp], #16.
    let mut saving = GCD.to_vec();
    saving.insert(6, 0xa8c1_4ff4);
    saving.insert(0, 0xa9bf_4ff4);
    let current = profile::current();
    let callees = used(ResultUse::Read, false);
    let output = decompile_as(Cpu::Aarch64, &words(&saving), None, current, &callees);
    let text = output.decompilation.text();
    assert!(text.contains(BY_CALLER), "{text}");
}
