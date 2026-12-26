//! x86-64 frame locals (bits 125 and 126), from instruction bytes.

use super::frame_stack_tests::{Named, block, has, run_with};
use super::profile::{self, SemanticProfile};
use super::tokens::TokenKind;

const PUSH_RBP: &[u8] = &[0x55];
const SET_RBP: &[u8] = &[0x48, 0x89, 0xe5]; // mov rbp, rsp
const POP_RBP: &[u8] = &[0x5d];
const RET: &[u8] = &[0xc3];

fn text(instructions: &[&[u8]], dispatcher: &'static SemanticProfile) -> String {
    let graph = block("elf", instructions);
    let source = Named {
        format: "elf",
        names: &[],
    };
    let output = run_with(&graph, dispatcher, &source);
    output.decompilation.text()
}

/// The text before bit 126 and with it; the status is the same.
fn texts(instructions: &[&[u8]]) -> (String, String) {
    named_texts(&[], instructions)
}

/// `texts`, with the names of the callees `[0xe8, k]` stands for.
fn named_texts(names: &'static [&'static str], instructions: &[&[u8]]) -> (String, String) {
    let graph = block("elf", instructions);
    let source = Named {
        format: "elf",
        names,
    };
    let before = run_with(&graph, profile::before_frame_effect_operands(), &source);
    let after = run_with(&graph, profile::current(), &source);
    assert!(!before.profile.has_frame_effect_operands());
    assert!(after.profile.has_frame_effect_operands());
    assert_eq!(before.decompilation.status, after.decompilation.status);
    (before.decompilation.text(), after.decompilation.text())
}

#[test]
fn a_divisor_read_from_the_frame_is_the_named_slot() {
    let (before, after) = texts(&[
        PUSH_RBP,
        SET_RBP,
        &[0x48, 0x89, 0x7d, 0xe8],                // mov [rbp-0x18], rdi
        &[0x48, 0xc7, 0x45, 0xf0, 0x03, 0, 0, 0], // mov qword [rbp-0x10], 3
        &[0x48, 0x8b, 0x45, 0xe8],                // mov rax, [rbp-0x18]
        &[0xba, 0, 0, 0, 0],                      // mov edx, 0
        &[0x48, 0xf7, 0x75, 0xf0],                // div qword [rbp-0x10]
        &[0x48, 0x89, 0xd0],                      // mov rax, rdx
        POP_RBP,
        RET,
    ]);
    // Before, the divide's operand keeps the whole frame as memory.
    assert!(before.contains("(rsp - 8 - 0x10)"), "{before}");
    has(&after, "uint64_t var_10;");
    has(&after, "var_10 = 3;");
    has(
        &after,
        "return (uint64_t)((uint64_t)rdi % (uint64_t)(var_10));",
    );
    assert!(!after.contains("rsp"), "{after}");
    // The names of bit 125 change nothing here.
    assert_eq!(
        text(
            &[
                PUSH_RBP,
                SET_RBP,
                &[0x48, 0x89, 0x7d, 0xe8],
                &[0x48, 0xc7, 0x45, 0xf0, 0x03, 0, 0, 0],
                &[0x48, 0x8b, 0x45, 0xe8],
                &[0xba, 0, 0, 0, 0],
                &[0x48, 0xf7, 0x75, 0xf0],
                &[0x48, 0x89, 0xd0],
                POP_RBP,
                RET,
            ],
            profile::before_frame_local_names(),
        ),
        before
    );
}

#[test]
fn a_frame_operand_read_before_any_store_keeps_the_frame_as_memory() {
    // The divisor's slot is never stored: C would read an uninitialised
    // variable, so the frame is decided as before the bit.
    let (before, after) = texts(&[
        PUSH_RBP,
        SET_RBP,
        &[0x48, 0x89, 0x7d, 0xe8], // mov [rbp-0x18], rdi
        &[0x48, 0x8b, 0x45, 0xe8], // mov rax, [rbp-0x18]
        &[0xba, 0, 0, 0, 0],       // mov edx, 0
        &[0x48, 0xf7, 0x75, 0xf0], // div qword [rbp-0x10]
        &[0x48, 0x89, 0xd0],       // mov rax, rdx
        POP_RBP,
        RET,
    ]);
    assert_eq!(before, after);
    assert!(after.contains("(rsp - 8 - 0x10)"), "{after}");
}

#[test]
fn a_frame_operand_of_another_width_keeps_the_frame_as_memory() {
    // The slot is stored at 64 bits and divided by at 32: no one slot of
    // the operand's width holds what the divide reads.
    let (before, after) = texts(&[
        PUSH_RBP,
        SET_RBP,
        &[0x89, 0x7d, 0xec],                      // mov [rbp-0x14], edi
        &[0x48, 0xc7, 0x45, 0xf0, 0x03, 0, 0, 0], // mov qword [rbp-0x10], 3
        &[0x8b, 0x45, 0xec],                      // mov eax, [rbp-0x14]
        &[0xba, 0, 0, 0, 0],                      // mov edx, 0
        &[0xf7, 0x75, 0xf0],                      // div dword [rbp-0x10]
        &[0x89, 0xd0],                            // mov eax, edx
        POP_RBP,
        RET,
    ]);
    assert_eq!(before, after);
}

/// What gives a slot the name of the source looks at the tokens: a name
/// without one stayed `var_10` beside the `x` of the other lines. The tokens
/// are part of a stored document, and those of an older plan stay as they were.
#[test]
fn the_name_of_a_frame_operand_is_a_token() {
    let store: &[u8] = &[0xf2, 0x0f, 0x11, 0x45, 0xf0]; // movsd [rbp-0x10], xmm0
    let operands: [(&str, &[&[u8]]); 3] = [
        ("src=var_10", &[&[0x66, 0x0f, 0x2f, 0x45, 0xf0]]), // comisd xmm0, [rbp-0x10]
        ("(var_10)", &[&[0xf2, 0x0f, 0x58, 0x45, 0xf0]]),   // addsd xmm0, [rbp-0x10]
        (
            "(var_10)",
            &[
                &[0x48, 0x89, 0xf8],       // mov rax, rdi
                &[0x31, 0xd2],             // xor edx, edx
                &[0x48, 0xf7, 0x75, 0xf0], // div qword [rbp-0x10]
            ],
        ),
    ];
    for (expected, operand) in operands {
        let after: &[&[u8]] = if operand.len() == 1 && operand[0][0] == 0x66 {
            &[&[0x0f, 0x97, 0xc0], POP_RBP, RET] // seta al
        } else {
            &[POP_RBP, RET]
        };
        let mut code = vec![PUSH_RBP, SET_RBP, store];
        code.extend(operand);
        code.extend(after);
        let graph = block("elf", &code);
        let source = Named {
            format: "elf",
            names: &[],
        };
        for (profile, today) in [
            (profile::current(), true),
            (profile::before_outputs_025(), false),
        ] {
            let output = run_with(&graph, profile, &source).decompilation;
            let text = output.text();
            assert!(text.contains(expected), "{expected}: {text}");
            for line in &output.lines {
                for (at, name) in line.text.match_indices("var_10") {
                    let named = line.tokens.iter().any(|token| {
                        token.kind == TokenKind::Local
                            && token.start as usize == at
                            && usize::from(token.len) == name.len()
                    });
                    let operand = line.text.contains(expected);
                    assert_eq!(named, today || !operand, "{}", line.text);
                }
            }
        }
    }
}

#[test]
fn an_integer_converted_from_the_frame_is_the_named_slot() {
    let (before, after) = texts(&[
        PUSH_RBP,
        SET_RBP,
        &[0x48, 0x89, 0x7d, 0xf8],             // mov [rbp-8], rdi
        &[0xf2, 0x48, 0x0f, 0x2a, 0x45, 0xf8], // cvtsi2sd xmm0, qword [rbp-8]
        POP_RBP,
        RET,
    ]);
    assert!(before.contains("(rsp - 8 - 8)"), "{before}");
    assert!(after.contains("src=var_8"), "{after}");
    assert!(!after.contains("rsp"), "{after}");
}

#[test]
fn an_integer_a_prototype_points_to_is_declared_though_never_read() {
    // `int status; waitpid(-1, &status, 0);` with status never read: the
    // prototype's `int *` sizes the object at the frame address.
    let (before, after) = named_texts(
        &["waitpid"],
        &[
            PUSH_RBP,
            SET_RBP,
            &[0x48, 0x83, 0xec, 0x10],       // sub rsp, 0x10
            &[0x48, 0x8d, 0x45, 0xfc],       // lea rax, [rbp-4]
            &[0x48, 0x89, 0xc6],             // mov rsi, rax
            &[0xbf, 0xff, 0xff, 0xff, 0xff], // mov edi, -1
            &[0xba, 0, 0, 0, 0],             // mov edx, 0
            &[0xe8, 0],                      // call waitpid
            &[0xc9],                         // leave
            RET,
        ],
    );
    assert!(before.contains("rsp - 0xc"), "{before}");
    has(&after, "uint32_t var_4;");
    assert!(after.contains("waitpid(0xffffffff, &var_4, 0)"), "{after}");
}

#[test]
fn an_integer_pointer_that_may_start_an_array_declares_nothing() {
    // `int fds[2]; pipe(fds); return fds[1];`: the prototype points to an
    // `int`, and nothing else starts where one `int` would end.
    let (before, after) = named_texts(
        &["pipe"],
        &[
            PUSH_RBP,
            SET_RBP,
            &[0x48, 0x83, 0xec, 0x10], // sub rsp, 0x10
            &[0x48, 0x8d, 0x45, 0xf8], // lea rax, [rbp-8]
            &[0x48, 0x89, 0xc7],       // mov rdi, rax
            &[0xe8, 0],                // call pipe
            &[0x8b, 0x45, 0xfc],       // mov eax, [rbp-4]
            &[0xc9],                   // leave
            RET,
        ],
    );
    assert_eq!(before, after);
    assert!(after.contains("pipe(rsp - 0x10)"), "{after}");
}

/// The text before the 0.2.5 outputs and with them.
fn width_texts(instructions: &[&[u8]]) -> (String, String) {
    (
        text(instructions, profile::before_outputs_025()),
        text(instructions, profile::current()),
    )
}

const LOAD_EAX: &[u8] = &[0x8b, 0x44, 0x24, 0xfc]; // mov eax, [rsp-4]

#[test]
fn a_slot_one_width_of_which_stays_memory_is_named_at_none() {
    // Two halves are stored and read as a whole. The upper half lies inside
    // the whole, so the whole stays memory; the lower half is part of it.
    let halves: &[&[u8]] = &[
        &[0x66, 0x89, 0x7c, 0x24, 0xfc], // mov [rsp-4], di
        &[0x66, 0x89, 0x74, 0x24, 0xfe], // mov [rsp-2], si
        &[0x0f, 0xb7, 0x54, 0x24, 0xfe], // movzx edx, word [rsp-2]
        LOAD_EAX,
        &[0x01, 0xd0], // add eax, edx
        RET,
    ];
    let (before, after) = width_texts(halves);
    assert!(before.contains("local_4 = "), "{before}");
    assert!(before.contains("*(uint32_t*)(rsp - 4)"), "{before}");
    assert!(!after.contains("local_"), "{after}");
    has(&after, "*(uint16_t*)(rsp - 4) = rdi;");
    has(&after, "*(uint16_t*)(rsp - 2) = rsi;");
    assert!(after.contains("*(uint32_t*)(rsp - 4)"), "{after}");

    // The wide load reaches the return address above the frame.
    let above: &[&[u8]] = &[
        &[0x89, 0x7c, 0x24, 0xfc],       // mov [rsp-4], edi
        &[0x48, 0x8b, 0x44, 0x24, 0xfc], // mov rax, [rsp-4]
        RET,
    ];
    let (before, after) = width_texts(above);
    assert!(before.contains("local_4 = "), "{before}");
    assert!(!after.contains("local_"), "{after}");
    has(&after, "*(uint32_t*)(rsp - 4) = rdi;");
    assert!(after.contains("*(uint64_t*)(rsp - 4)"), "{after}");
}

#[test]
fn a_slot_reused_at_two_widths_alone_keeps_both_names() {
    // Nothing else touches the bytes, and each load reads the store of its
    // own width.
    let (before, after) = width_texts(&[
        &[0x89, 0x7c, 0x24, 0xfc], // mov [rsp-4], edi
        LOAD_EAX,
        &[0x66, 0x89, 0x74, 0x24, 0xfc], // mov [rsp-4], si
        &[0x0f, 0xb7, 0x54, 0x24, 0xfc], // movzx edx, word [rsp-4]
        &[0x01, 0xd0],                   // add eax, edx
        RET,
    ]);
    assert_eq!(before, after);
    assert!(!after.contains("(rsp"), "{after}");
}
