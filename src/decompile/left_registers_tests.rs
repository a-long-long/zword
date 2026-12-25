//! Tests of the registers a function leaves changed for its caller
//! (`left_registers`): its own text and the text of the caller name the same
//! ones, and what a function gives back is not among them.

use super::entry_registers::bit;
use super::entry_registers_tests::Piece::{self, Call, Code, Jump};
use super::entry_registers_tests::{
    AARCH64, ARM, Counted, I386, NOT_DECLARED, PE64, POP_RBX, PUSH_RBX, Program, RBX_IS_RDI, RET,
    X86_64, parameters,
};
use super::left_registers::{BodyLeft, FLAGS, Left, resolve};
use super::profile;
use super::{Decompilation, DecompilationStatus};
use crate::ir::CallConvention;

/// ret
const RET_A64: Piece = Code(&[0xc0, 0x03, 0x5f, 0xd6]);
/// stp x29, x30, [sp, #-32]!; stp x20, x19, [sp, #16]
const OPEN: Piece = Code(&[0xfd, 0x7b, 0xbe, 0xa9, 0xf4, 0x4f, 0x01, 0xa9]);
/// ldp x20, x19, [sp, #16]; ldp x29, x30, [sp], #32; ret
const CLOSE: Piece = Code(&[
    0xf4, 0x4f, 0x41, 0xa9, 0xfd, 0x7b, 0xc2, 0xa8, 0xc0, 0x03, 0x5f, 0xd6,
]);
const LEFT: &str = "left for the caller";

/// The comment of the one line that leaves registers.
fn comment(text: &str) -> &str {
    let mut found = text.lines().filter(|line| line.contains(": left for the"));
    let line = found.next().unwrap_or_else(|| panic!("{text}"));
    assert!(found.next().is_none(), "{text}");
    line.rsplit("/* ").next().unwrap()
}

/// The text of a function that is complete, before the layer.
fn before(program: &Program, number: u64) -> String {
    let answer: Decompilation = program.answer(number, profile::before_outputs_025());
    answer.text()
}

#[test]
fn a_fragment_names_what_it_leaves_and_its_caller_reads_that() {
    let program = Program::new(
        AARCH64,
        &[
            // bl f1; add x0, x19, #1
            &[OPEN, Call(1), Code(&[0x60, 0x06, 0x00, 0x91]), CLOSE],
            // mov x19, x2; ret
            &[Code(&[0xf3, 0x03, 0x02, 0xaa]), RET_A64],
        ],
    );
    let text = program.text(1);
    assert_eq!(comment(&text), "x19 = x2: left for the caller */", "{text}");
    assert!(
        text.contains("x19 is left for the caller, which shows it as __result_x19()"),
        "{text}"
    );
    assert_eq!(parameters(&text, 1), ["x0", "x1", "x2"], "{text}");
    let text = program.text(0);
    // f1 reads X2 alone, so nothing says that it takes the two before it.
    assert!(text.contains("f1(/*?*/ x0, /*?*/ x1, x2)"), "{text}");
    assert!(text.contains("__result_x19()"), "{text}");
    assert!(!text.contains(LEFT), "{text}");
    // The release before said nothing of it.
    assert!(!before(&program, 1).contains(LEFT));
    assert!(!before(&program, 0).contains("__result_x19()"));
}

/// The analysis follows the jump at the end of an outlined fragment, where no
/// symbol names the function it goes to. That function saves what the
/// fragment has set, and gives it back.
#[test]
fn a_register_set_in_front_of_a_save_is_left_for_the_caller() {
    // mov x19, x2, and add x0, x19, #1
    const SET: Piece = Code(&[0xf3, 0x03, 0x02, 0xaa]);
    const USE: Piece = Code(&[0x60, 0x06, 0x00, 0x91]);
    // b +4; and in the function: mov x19, x0; str x1, [x19]
    const ON: Piece = Code(&[0x01, 0x00, 0x00, 0x14]);
    const BODY: Piece = Code(&[0xf3, 0x03, 0x00, 0xaa, 0x61, 0x02, 0x00, 0xf9]);
    // eor x16, x30, x30, lsl #1; tbz x16, #62, +8; brk #0xc471
    const CHECK: Piece = Code(&[
        0xd0, 0x07, 0x1e, 0xca, 0x50, 0x00, 0xf0, 0xb6, 0x20, 0x8e, 0x38, 0xd4,
    ]);
    let program = Program::new(
        AARCH64,
        &[
            &[OPEN, Call(1), USE, CLOSE],
            &[SET, ON, OPEN, BODY, CLOSE],
            // With the check of the return address, which can end in a trap.
            &[OPEN, Call(3), USE, CLOSE],
            &[SET, CHECK, ON, OPEN, BODY, CLOSE],
        ],
    );
    let text = program.text(0);
    assert!(text.contains("__result_x19()"), "{text}");
    for (number, fragment) in [(0, 1), (2, 3)] {
        let text = program.answer(fragment, profile::current()).text();
        assert!(text.contains("x19"), "{text}");
        let text = program.answer(number, profile::current()).text();
        assert!(!text.contains(NOT_DECLARED), "{text}");
        assert_eq!(parameters(&text, number), ["x0", "x1", "x2"], "{text}");
    }
    let answer = program.answer(2, profile::current());
    assert_eq!(answer.status, DecompilationStatus::Partial);
}

#[test]
fn an_arm32_fragment_does_so_too() {
    let program = Program::new(
        ARM,
        &[
            // push {r4, lr}; bl f1; add r0, r4, #1; pop {r4, pc}
            &[
                Code(&[0x10, 0x40, 0x2d, 0xe9]),
                Call(1),
                Code(&[0x01, 0x00, 0x84, 0xe2, 0x10, 0x80, 0xbd, 0xe8]),
            ],
            // mov r4, r2; bx lr
            &[Code(&[0x02, 0x40, 0xa0, 0xe1, 0x1e, 0xff, 0x2f, 0xe1])],
        ],
    );
    let text = program.text(1);
    let left = "arm_r4 = arm_r2: left for the caller */";
    assert_eq!(comment(&text), left, "{text}");
    let text = program.text(0);
    assert!(text.contains("__result_arm_r4()"), "{text}");
}

#[test]
fn an_x86_64_fragment_does_so_too() {
    let program = Program::new(
        X86_64,
        &[
            // push rbx; call f1; lea rax, [rbx + 1]; pop rbx; ret
            &[
                PUSH_RBX,
                Call(1),
                Code(&[0x48, 0x8d, 0x43, 0x01]),
                POP_RBX,
                RET,
            ],
            &[RBX_IS_RDI, RET],
            // It saves RBX, and gives it back on one path. The other goes on
            // behind a call that never returns.
            &[
                PUSH_RBX,
                RBX_IS_RDI,
                // test esi, esi; je +2; pop rbx; ret; add rsp, 8
                Code(&[0x85, 0xf6, 0x74, 0x02, 0x5b, 0xc3, 0x48, 0x83, 0xc4, 0x08]),
                RET,
            ],
        ],
    )
    .asking();
    let text = program.text(1);
    assert_eq!(
        comment(&text),
        "rbx = rdi: left for the caller */",
        "{text}"
    );
    assert_eq!(parameters(&text, 1), ["rdi"], "{text}");
    let text = program.text(0);
    assert!(text.contains("__result_rbx()"), "{text}");
    assert!(text.contains("f1(rdi)"), "{text}");
    let text = program.answer(2, profile::current()).text();
    assert!(
        !text.contains(LEFT) && !text.contains("may be left"),
        "{text}"
    );
}

/// On x86 no caller asks what the functions it calls leave changed
/// (`asks_what_is_left`), so their bodies are not read for it. Such a function
/// says itself what it leaves, and does not promise that a caller shows it.
#[test]
fn on_x86_only_the_function_that_leaves_a_register_says_so() {
    let caller: &[Piece] = &[
        PUSH_RBX,
        Call(1),
        // lea eax, [rbx + 1], and [ebx + 1] in 32-bit code
        Code(&[0x8d, 0x43, 0x01]),
        POP_RBX,
        RET,
    ];
    let sets: &[Piece] = &[RBX_IS_RDI, RET];
    // mov ebx, [esp + 4]; ret
    let sets_32: &[Piece] = &[Code(&[0x8b, 0x5c, 0x24, 0x04, 0xc3])];
    // mov rbx, rdi; mov r12, rdi; ret
    let two: &[Piece] = &[RBX_IS_RDI, Code(&[0x49, 0x89, 0xfc]), RET];
    // stp x19, x30, [sp, #-16]!; bl f1; add x0, x19, #1
    // ldp x19, x30, [sp], #16; ret
    let a64: &[Piece] = &[
        Code(&[0xf3, 0x7b, 0xbf, 0xa9]),
        Call(1),
        Code(&[
            0x60, 0x06, 0x00, 0x91, 0xf3, 0x7b, 0xc1, 0xa8, 0xc0, 0x03, 0x5f, 0xd6,
        ]),
    ];
    // mov x19, x0; ret
    let sets_64: &[Piece] = &[Code(&[0xf3, 0x03, 0x00, 0xaa, 0xc0, 0x03, 0x5f, 0xd6])];
    for (machine, functions, line, asked) in [
        (X86_64, &[caller, sets], "rbx is left for the caller", false),
        (
            X86_64,
            &[caller, two],
            "rbx, r12 are left for the caller",
            false,
        ),
        (
            I386,
            &[caller, sets_32],
            "ebx is left for the caller",
            false,
        ),
        (
            AARCH64,
            &[a64, sets_64],
            "x19 is left for the caller, which shows it as __result_x19()",
            true,
        ),
    ] {
        let program = Program::new(machine, functions);
        let text = program.text(1);
        let mut lines = text.lines();
        let assumed = lines.find_map(|line| line.strip_prefix("// assumes: "));
        let mut parts = assumed.unwrap_or_default().split("; ");
        assert!(parts.any(|part| part == line), "{text}");
        let source = Counted(&program.callees, Default::default());
        let text = program.answer_with(0, profile::current(), &source).text();
        assert_eq!(!source.1.into_inner().is_empty(), asked, "{text}");
        assert_eq!(text.contains("__result_"), asked, "{text}");
    }
}

#[test]
fn what_a_part_loads_is_read_in_a_statement() {
    // ldr x19, [x0, #8]; ret
    let program = Program::new(AARCH64, &[&[Code(&[0x13, 0x04, 0x40, 0xf9]), RET_A64]]);
    let text = program.text(0);
    let comment = comment(&text);
    assert!(comment.starts_with("x19 = "), "{text}");
    assert!(!comment.contains("x0"), "{text}");
    let mut lines = text.lines();
    assert!(
        lines.any(|line| line.contains("x0 + 8") && !line.contains(LEFT)),
        "{text}"
    );
}

#[test]
fn registers_nobody_expects_anything_in_and_the_flags_are_named_where_made() {
    let program = Program::new(
        AARCH64,
        &[
            // mov x19, x0; mov x9, x1; bl f1; cset w0, eq
            &[
                OPEN,
                Code(&[0xf3, 0x03, 0x00, 0xaa, 0xe9, 0x03, 0x01, 0xaa]),
                Call(1),
                Code(&[0xe0, 0x17, 0x9f, 0x1a]),
                CLOSE,
            ],
            // ldr x8, [x19]; cmp x8, x9; ret: X8 is used up.
            &[
                Code(&[0x68, 0x02, 0x40, 0xf9, 0x1f, 0x01, 0x09, 0xeb]),
                RET_A64,
            ],
            // bl f3; add x0, x8, #1
            &[OPEN, Call(3), Code(&[0x00, 0x05, 0x00, 0x91]), CLOSE],
            // mov x8, x2; ret
            &[Code(&[0xe8, 0x03, 0x02, 0xaa]), RET_A64],
            // ldr x0, [x8], #8; ret: the address counts up, and is left so.
            &[Code(&[0x00, 0x85, 0x40, 0xf8]), RET_A64],
        ],
    )
    .asking();
    let text = program.text(1);
    assert!(comment(&text).starts_with("nzcv = "), "{text}");
    assert!(!comment(&text).contains("x8 ="), "{text}");
    assert_eq!(parameters(&text, 1), ["x9", "x19"], "{text}");
    let text = program.text(0);
    assert!(text.contains("__result_nzcv()"), "{text}");
    let text = program.text(3);
    assert_eq!(comment(&text), "x8 = x2: left for the caller */", "{text}");
    assert_eq!(parameters(&text, 3), ["x0", "x1", "x2"], "{text}");
    let text = program.text(2);
    assert!(text.contains("__result_x8()"), "{text}");
    assert!(text.contains("f3(/*?*/ x0, /*?*/ x1, x2)"), "{text}");
    let text = program.answer(4, profile::current()).text();
    assert!(!text.contains(LEFT), "{text}");
}

/// `int minus(int x) { return x - 1; }` of Clang without optimization is
/// `subs w0, w8, #1`. The caller gets the difference, and no flags.
#[test]
fn flags_beside_a_result_are_not_for_the_caller() {
    let program = Program::new(
        AARCH64,
        &[
            // sub sp, sp, #16; str w0, [sp, #12]; ldr w8, [sp, #12]
            // subs w0, w8, #1; add sp, sp, #16; ret
            &[
                Code(&[
                    0xff, 0x43, 0x00, 0xd1, 0xe0, 0x0f, 0x00, 0xb9, 0xe8, 0x0f, 0x40, 0xb9, 0x00,
                    0x05, 0x00, 0x71, 0xff, 0x43, 0x00, 0x91,
                ]),
                RET_A64,
            ],
            // subs w8, w0, #1; mov w0, w8; ret
            &[
                Code(&[0x08, 0x04, 0x00, 0x71, 0xe0, 0x03, 0x08, 0x2a]),
                RET_A64,
            ],
            // subs w8, w2, #1; ret: a part that leaves both.
            &[Code(&[0x48, 0x04, 0x00, 0x71]), RET_A64],
        ],
    );
    for (number, result) in [(0, "local_4 - 1;"), (1, "x0 - 1;")] {
        let text = program.answer(number, profile::current()).text();
        assert!(!text.contains(LEFT) && !text.contains("nzcv"), "{text}");
        assert!(text.contains(result), "{text}");
    }
    let text = program.text(2);
    for register in ["nzcv = ", "x8 = "] {
        assert!(comment(&text).contains(register), "{text}");
    }
}

#[test]
fn a_jump_takes_along_what_was_left_before_it() {
    let program = Program::new(
        AARCH64,
        &[
            // bl f1; add x0, x19, x20
            &[OPEN, Call(1), Code(&[0x60, 0x02, 0x14, 0x8b]), CLOSE],
            // mov x19, x0; b f2
            &[Code(&[0xf3, 0x03, 0x00, 0xaa]), Jump(2)],
            // mov x20, x1; ret
            &[Code(&[0xf4, 0x03, 0x01, 0xaa]), RET_A64],
        ],
    );
    let text = program.text(1);
    // The code behind the jump is a part of this function.
    let left = "x19 = x0, x20 = x1: left for the caller */";
    assert_eq!(comment(&text), left, "{text}");
    assert!(
        text.contains(
            "x19, x20 are left for the caller, which shows them as __result_<register>()"
        ),
        "{text}"
    );
    let text = program.text(0);
    for register in ["x19", "x20"] {
        assert!(text.contains(&format!("__result_{register}()")), "{text}");
    }
}

#[test]
fn a_register_changed_on_one_path_is_not_known_behind_the_call() {
    let program = Program::new(
        AARCH64,
        &[
            // bl f1; add x0, x19, #1
            &[OPEN, Call(1), Code(&[0x60, 0x06, 0x00, 0x91]), CLOSE],
            // cbz x0, +8; mov x19, x1; ret
            &[
                Code(&[0x40, 0x00, 0x00, 0xb4, 0xf3, 0x03, 0x01, 0xaa]),
                RET_A64,
            ],
        ],
    );
    let text = program.text(1);
    assert!(
        text.contains("x19 may be left with another value than at the entry"),
        "{text}"
    );
    assert!(!text.contains("__result_"), "{text}");
    let answer = program.answer(0, profile::current());
    assert_eq!(answer.status, DecompilationStatus::Partial);
    assert!(
        !answer.text().contains("__result_x19()"),
        "{}",
        answer.text()
    );
}

#[test]
fn an_epilogue_of_its_own_gives_back_what_the_caller_saved() {
    let program = Program::new(
        AARCH64,
        &[
            // ldp x20, x19, [sp, #16]; add sp, sp, #32; ret
            &[
                Code(&[0xf4, 0x4f, 0x41, 0xa9, 0xff, 0x83, 0x00, 0x91]),
                RET_A64,
            ],
            // Saves and gives back in one function.
            &[OPEN, Code(&[0xf3, 0x03, 0x00, 0xaa]), Call(2), CLOSE],
            // mov w0, #1; ret. A return alone may return what is in D0.
            &[Code(&[0x20, 0x00, 0x80, 0x52]), RET_A64],
            // mov sp, x1; mov x19, x2; ret: it goes on with another stack.
            &[
                Code(&[0x3f, 0x00, 0x00, 0x91, 0xf3, 0x03, 0x02, 0xaa]),
                RET_A64,
            ],
        ],
    );
    let text = program.answer(0, profile::current()).text();
    assert!(
        text.contains("x19, x20 are loaded from the frame of the caller"),
        "{text}"
    );
    assert!(!text.contains(LEFT), "{text}");
    for number in [1, 2] {
        let text = program.text(number);
        assert!(!text.contains(LEFT), "{text}");
        assert!(!text.contains("frame of the caller"), "{text}");
    }
    let text = program.answer(3, profile::current()).text();
    assert!(!text.contains(LEFT), "{text}");
}

/// MSVC saves RBX in the words that the caller leaves free above the return
/// address, and code it splits off gives it back from there. The caller goes on
/// with its own value, also where it calls the split code itself.
#[test]
fn code_split_off_gives_back_what_stands_above_the_return_address() {
    // mov [rsp+8], rbx; sub rsp, 32; mov rbx, rcx; mov rcx, rdx
    const BEGIN: Piece = Code(&[
        0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8b, 0xd9, 0x48, 0x8b, 0xca,
    ]);
    // mov [rbx], eax; mov rax, rbx; add rsp, 32; mov rbx, [rsp+8]; ret
    const END: Piece = Code(&[
        0x89, 0x03, 0x48, 0x8b, 0xc3, 0x48, 0x83, 0xc4, 0x20, 0x48, 0x8b, 0x5c, 0x24, 0x08, 0xc3,
    ]);
    let program = Program::new(
        PE64,
        &[
            &[BEGIN, Call(1), END],
            // mov [rsp+8], rbx; mov rbx, rdx; jmp f2
            &[
                Code(&[0x48, 0x89, 0x5c, 0x24, 0x08, 0x48, 0x8b, 0xda]),
                Jump(2),
            ],
            // lea rax, [rbx + rcx]; mov rbx, [rsp+8]; ret
            &[Code(&[
                0x48, 0x8d, 0x04, 0x0b, 0x48, 0x8b, 0x5c, 0x24, 0x08, 0xc3,
            ])],
            &[BEGIN, Call(2), END],
        ],
    )
    .asking();
    let texts = [0, 3].map(|number| program.answer(number, profile::current()).text());
    for text in &texts {
        for wrong in ["unknown_rbx", "__result_rbx", LEFT] {
            assert!(!text.contains(wrong), "{text}");
        }
    }
    let text = program.answer(2, profile::current()).text();
    assert!(!text.contains(LEFT), "{text}");
}

/// The part that opens the frame can be shared as well. A function that calls
/// it has saved the registers, and gives them back through another part.
#[test]
fn a_shared_prologue_saves_for_the_function_that_calls_it() {
    let program = Program::new(
        AARCH64,
        &[
            // mov x3, x30; bl f1; mov x30, x3; stp x29, x30, [sp, #16];
            // mov x19, x0; bl f3; add x0, x19, #1; ldp x29, x30, [sp, #16];
            // mov x1, x30; bl f2; mov x30, x1; ret
            &[
                Code(&[0xe3, 0x03, 0x1e, 0xaa]),
                Call(1),
                Code(&[0xfe, 0x03, 0x03, 0xaa, 0xfd, 0x7b, 0x01, 0xa9]),
                Code(&[0xf3, 0x03, 0x00, 0xaa]),
                Call(3),
                Code(&[0x60, 0x06, 0x00, 0x91, 0xfd, 0x7b, 0x41, 0xa9]),
                Code(&[0xe1, 0x03, 0x1e, 0xaa]),
                Call(2),
                Code(&[0xfe, 0x03, 0x01, 0xaa]),
                RET_A64,
            ],
            // sub sp, sp, #32; stp x20, x19, [sp]; ret
            &[
                Code(&[0xff, 0x83, 0x00, 0xd1, 0xf4, 0x4f, 0x00, 0xa9]),
                RET_A64,
            ],
            // ldp x20, x19, [sp]; add sp, sp, #32; ret
            &[
                Code(&[0xf4, 0x4f, 0x40, 0xa9, 0xff, 0x83, 0x00, 0x91]),
                RET_A64,
            ],
            &[RET_A64],
            // mov x19, x1; bl f0; add x0, x0, x19
            &[
                OPEN,
                Code(&[0xf3, 0x03, 0x01, 0xaa]),
                Call(0),
                Code(&[0x00, 0x00, 0x13, 0x8b]),
                CLOSE,
            ],
            // As f0, with bl f6; add x0, x20, #1 in the middle.
            &[
                Code(&[0xe3, 0x03, 0x1e, 0xaa]),
                Call(1),
                Code(&[0xfe, 0x03, 0x03, 0xaa, 0xfd, 0x7b, 0x01, 0xa9]),
                Call(6),
                Code(&[0x80, 0x06, 0x00, 0x91, 0xfd, 0x7b, 0x41, 0xa9]),
                Code(&[0xe1, 0x03, 0x1e, 0xaa]),
                Call(2),
                Code(&[0xfe, 0x03, 0x01, 0xaa]),
                RET_A64,
            ],
            // mov x20, x0; ret
            &[Code(&[0xf4, 0x03, 0x00, 0xaa]), RET_A64],
        ],
    );
    let text = program.answer(0, profile::current()).text();
    assert!(!text.contains("left"), "{text}");
    let text = program.text(4);
    assert!(text.contains("return f0() + x1;"), "{text}");
    // Behind the prologue X20 is a variable of the function, which f6 sets.
    let text = program.answer(5, profile::current()).text();
    assert!(!parameters(&text, 5).contains(&"x20".to_owned()), "{text}");
    assert!(text.contains("__result_x20()"), "{text}");
}

/// A function that is not known gives the registers back as well, with what
/// the part has put into them before it jumped there.
#[test]
fn a_jump_through_a_pointer_takes_along_what_was_left_before_it() {
    let program = Program::new(
        AARCH64,
        &[
            // bl f1; add x0, x0, x20
            &[OPEN, Call(1), Code(&[0x00, 0x00, 0x14, 0x8b]), CLOSE],
            // mov x20, x0; ldr x16, [x1]; br x16
            &[Code(&[
                0xf4, 0x03, 0x00, 0xaa, 0x30, 0x00, 0x40, 0xf9, 0x00, 0x02, 0x1f, 0xd6,
            ])],
        ],
    );
    // Nothing says where the pointer leads, so the code of f1 is not known to
    // its end. That it sets X20 is.
    let text = program.answer(1, profile::current()).text();
    assert!(
        text.contains("x20 may be left with another value than at the entry"),
        "{text}"
    );
    let answer = program.answer(0, profile::current());
    assert_eq!(answer.status, DecompilationStatus::Partial);
    let text = answer.text();
    assert!(!text.contains("+ x20"), "{text}");
}

/// What one part leaves can be there for the next part alone.
#[test]
fn what_one_part_leaves_is_given_to_the_next() {
    // mov x19, x0; ret, and mov x19, x1; ret
    const FIRST: &[Piece] = &[Code(&[0xf3, 0x03, 0x00, 0xaa]), RET_A64];
    const SECOND: &[Piece] = &[Code(&[0xf3, 0x03, 0x01, 0xaa]), RET_A64];
    // ldr x0, [x20]: a register that the caller must have set for this code,
    // so the functions called may do the like.
    const USE: Piece = Code(&[0x80, 0x02, 0x40, 0xf9]);
    let program = Program::new(
        AARCH64,
        &[
            &[OPEN, USE, Call(2), Call(4), CLOSE],
            // cbz x0, +8: past the second part.
            &[
                OPEN,
                USE,
                Call(2),
                Code(&[0x40, 0x00, 0x00, 0xb4]),
                Call(3),
                Call(4),
                CLOSE,
            ],
            FIRST,
            SECOND,
            // ldr x0, [x19]; ret
            &[Code(&[0x60, 0x02, 0x40, 0xf9]), RET_A64],
            // bl f6, which sets X19 on one path only; bl f4
            &[OPEN, USE, Call(6), Call(4), CLOSE],
            // cbz x0, +8; mov x19, x1; ret
            &[
                Code(&[0x40, 0x00, 0x00, 0xb4, 0xf3, 0x03, 0x01, 0xaa]),
                RET_A64,
            ],
            // The first without a use of X20.
            &[OPEN, Call(2), Call(4), CLOSE],
        ],
    )
    .asking();
    let text = program.text(0);
    assert!(text.contains("= __result_x19()"), "{text}");
    assert!(text.contains("x19="), "{text}");
    let text = program.text(1);
    assert_eq!(text.matches("= __result_x19()").count(), 2, "{text}");
    assert!(text.contains("x19="), "{text}");
    let answer = program.answer(5, profile::current());
    assert_eq!(answer.status, DecompilationStatus::Partial);
    assert!(!answer.text().contains("x19="), "{}", answer.text());
    // Nothing in its own code speaks for such a register: it does not ask.
    let text = program.text(7);
    assert!(
        !text.contains("x19=") && !text.contains("__result_"),
        "{text}"
    );
}

#[test]
fn an_answer_holds_what_every_way_out_sets() {
    const CONVENTION: CallConvention = CallConvention::Aapcs64;
    let x19 = bit(CONVENTION, "x19").unwrap();
    let x20 = bit(CONVENTION, "x20").unwrap();
    let left = |some, all| Left { some, all };
    let returns = |some, all| BodyLeft {
        returned: Some(left(some, all)),
        ..BodyLeft::default()
    };
    let bodies = |address: u64| match address {
        // Sets X19, and jumps to a function that sets X20 and the flags, or
        // returns with both.
        1 => Some(BodyLeft {
            jumps: vec![(2, left(x19, x19))],
            ..returns(x19 | x20, x19 | x20)
        }),
        2 => Some(returns(x20, x20 | FLAGS)),
        // Jumps to one that is not known, with X19 set on both ways.
        3 => Some(BodyLeft {
            jumps: vec![(9, left(x19, x19))],
            ..returns(x19, x19)
        }),
        // Jumps in a circle, and never returns.
        4 => Some(BodyLeft {
            returned: None,
            jumps: vec![(4, left(x19, x19))],
            ..BodyLeft::default()
        }),
        5 => Some(BodyLeft::nothing()),
        // The jump goes to one that leaves nothing.
        6 => Some(BodyLeft {
            returned: None,
            jumps: vec![(5, left(x19, x19)), (2, left(0, 0))],
            ..BodyLeft::default()
        }),
        // Calls a prologue that saves X19 behind others.
        7 => Some(BodyLeft {
            calls: vec![9, 5, 8, 2],
            ..returns(x19 | x20, x19 | x20 | FLAGS)
        }),
        8 => Some(BodyLeft {
            saves: x19,
            ..BodyLeft::nothing()
        }),
        // What was set before the jump is no matter of the prologue there.
        10 => Some(BodyLeft {
            returned: None,
            jumps: vec![(7, left(x19, x19))],
            ..BodyLeft::default()
        }),
        // A jump through a pointer keeps the preserved ones alone.
        12 => Some(BodyLeft {
            returned: None,
            away: Some(left(x20, x20 | FLAGS)),
            ..BodyLeft::default()
        }),
        13 => Some(BodyLeft {
            returned: None,
            jumps: vec![(12, left(x19, x19)), (2, left(0, 0))],
            ..BodyLeft::default()
        }),
        // Jumps to 15, which sets X19 on one of its ways out and is not known
        // to its end.
        14 => Some(BodyLeft {
            returned: None,
            jumps: vec![(15, left(x20, x20 | FLAGS))],
            ..BodyLeft::default()
        }),
        15 => Some(BodyLeft {
            open: true,
            ..returns(x19, x19)
        }),
        // More calls than are asked about.
        11 => Some(BodyLeft {
            calls: vec![5; 65],
            ..returns(x19, x19)
        }),
        _ => None,
    };
    let answer = |entry| resolve(CONVENTION, entry, bodies);
    assert_eq!(answer(1), left(x19 | x20, x19 | x20));
    assert_eq!(answer(2), left(x20, x20 | FLAGS));
    assert_eq!(answer(3), left(x19, x19));
    assert_eq!(answer(14), left(x19 | x20, x20));
    assert_eq!(answer(15), left(x19, 0));
    assert_eq!(answer(4), Left::default());
    assert_eq!(answer(5), Left::default());
    assert_eq!(answer(6), left(x19 | x20, 0));
    assert_eq!(answer(7), left(x20, x20 | FLAGS));
    assert_eq!(answer(8), Left::default());
    assert_eq!(answer(10), left(x19 | x20, x19 | x20 | FLAGS));
    assert_eq!(answer(11), left(x19, 0));
    assert_eq!(answer(12), left(x20, x20));
    assert_eq!(answer(13), left(x19 | x20, x20));
    // A chain longer than the bound is not known to its end, but for what is
    // set in front of that.
    let chain = |end: u64| {
        resolve(CONVENTION, 0, |address| {
            Some(if address == end {
                returns(0, 0)
            } else {
                BodyLeft {
                    jumps: vec![(address + 1, left(x19, x19))],
                    ..BodyLeft::default()
                }
            })
        })
    };
    assert_eq!(chain(63), left(x19, x19));
    assert_eq!(chain(64), left(x19, x19));
}
