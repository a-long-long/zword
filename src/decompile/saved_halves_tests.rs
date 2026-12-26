//! The saves of D8 to D15 (`saved_halves`). Every body is written here as
//! instruction words; what it does is read from those words, never from
//! zword's output.

use super::calls::NoCallees;
use super::profile;
use super::shared_returns_tests::{Cpu, decompile, decompile_as, words};

/// `double f(double x) { g(1, 2, 3, 4); return x; }` keeps `x` in D8.
const ARM: [u32; 12] = [
    0xe92d_4010, // push {r4, lr}
    0xed2d_8b02, // vpush {d8}
    0xeeb0_8b40, // vmov.f64 d8, d0
    0xe3a0_0001, // mov r0, #1
    0xe3a0_1002, // mov r1, #2
    0xe3a0_2003, // mov r2, #3
    0xe3a0_3004, // mov r3, #4
    0xeb00_0002, // bl g
    0xeeb0_0b48, // vmov.f64 d0, d8
    0xecbd_8b02, // vpop {d8}
    0xe8bd_8010, // pop {r4, pc}
    0xe12f_ff1e, // g: bx lr
];

/// `double f(double x) { g(); return x; }`, the same.
const AARCH64: [u32; 9] = [
    0xa9be_7bfd, // stp x29, x30, [sp, #-32]!
    0xfd00_0be8, // str d8, [sp, #16]
    0x1e60_4008, // fmov d8, d0
    0x9400_0005, // bl g
    0x1e60_4100, // fmov d0, d8
    0xfd40_0be8, // ldr d8, [sp, #16]
    0xa8c2_7bfd, // ldp x29, x30, [sp], #32
    0xd65f_03c0, // ret
    0xd65f_03c0, // g: ret
];

/// The text without its first line, which names the saves it leaves out.
fn body(text: &str) -> &str {
    text.split_once('\n').unwrap().1
}

/// The save is no statement, and in 32-bit code its slots, the lowest ones of
/// the frame, are no arguments of `g`. Earlier outputs keep their text, with
/// those arguments in it.
#[test]
fn a_save_of_d8_is_named_and_not_shown() {
    for (cpu, code, register, saves, shown) in [
        (
            Cpu::Arm,
            &ARM[..],
            "arm_d8",
            "saves of arm_r4, arm_r14, arm_d8 not shown",
            "(1, 2, 3, 4, /*?*/ (uint32_t)arm_d8, /*?*/ (uint32_t)(arm_d8 >> 32))",
        ),
        (
            Cpu::Aarch64,
            &AARCH64[..],
            "v8",
            "saves of x29, x30, v8 not shown",
            "= v8;",
        ),
    ] {
        let code = words(code);
        let text = decompile(cpu, &code).decompilation.text();
        assert!(text.lines().next().unwrap().contains(saves), "{text}");
        assert!(!body(&text).contains(register), "{text}");
        assert_eq!(text.contains("(1, 2, 3, 4"), cpu == Cpu::Arm, "{text}");

        let earlier = profile::before_outputs_025();
        let before = decompile_as(cpu, &code, None, earlier, &NoCallees);
        let before = before.decompilation.text();
        assert!(before.contains(shown), "{before}");
    }
}

/// `g(sp)` can read what stands in the slot, so the store of the word at that
/// address stays. No caller relies on the upper half of V8, so a store of the
/// whole register is a statement as well.
#[test]
fn a_store_that_is_more_than_a_save_stays() {
    // push {r4, lr}; vpush {d8}; mov r0, sp; bl g; vpop {d8}; pop {r4, pc}
    let given = [
        0xe92d_4010,
        0xed2d_8b02,
        0xe1a0_000d,
        0xeb00_0001,
        0xecbd_8b02,
        0xe8bd_8010,
        0xe12f_ff1e,
    ];
    let mut whole = AARCH64;
    whole[1] = 0x3d80_07e8; // str q8, [sp, #16]
    whole[5] = 0x3dc0_07e8; // ldr q8, [sp, #16]
    for (cpu, code, register) in [
        (Cpu::Arm, &given[..], "arm_d8"),
        (Cpu::Aarch64, &whole[..], "v8"),
    ] {
        let text = decompile(cpu, &words(code)).decompilation.text();
        assert!(text.contains(&format!("= {register};")), "{text}");
        assert!(!text.contains(&format!("{register} not shown")), "{text}");
    }
}
