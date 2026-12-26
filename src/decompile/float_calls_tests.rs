//! Tests of the floats-and-saves layer (`float_calls`): the alignment
//! pushes the text hides, the pop that drops one before a return, the
//! unwind codes that name XMM saves, and the layer's place among the
//! profiles. The System V floating-point arguments and the XMM6-XMM15
//! saves of compiled code are checked on the fixtures of
//! `tests/float_calls.rs`.

use super::float_calls::*;
use crate::decompile::calls::{CalleeSource, NoCallees};
use crate::decompile::emit::tests::side;
use crate::decompile::pipeline;
use crate::decompile::profile;
use crate::decompile::ssa_build::BuildOptions;
use crate::decompile::ssa_build::tests::{
    add, based, call, constant, instruction, load, read, store, straight_line, write,
};
use crate::decompile::stack_arguments::StackReads;
use crate::decompile::unwind_parts::saved_xmm_codes;
use crate::ir::{BinaryOp, CallConvention, Effect, FunctionIr, InstructionIr, LiftStatus, Value};

fn sub(left: Value, right: Value) -> Value {
    Value::Binary {
        op: BinaryOp::Subtract,
        left: Box::new(left),
        right: Box::new(right),
        bits: 64,
    }
}

/// One instruction of `bytes`; its effects read the state before it.
fn at(address: u64, bytes: &str, effects: Vec<Effect>) -> InstructionIr {
    let status = if effects
        .iter()
        .any(|effect| matches!(effect, Effect::AbiCall { .. }))
    {
        LiftStatus::Partial
    } else {
        LiftStatus::Exact
    };
    let mut instruction = instruction(address, status, effects);
    instruction.bytes = bytes.into();
    instruction
}

fn ret() -> Effect {
    Effect::Return { stack_pop_bytes: 0 }
}

/// `push rax; call f; lea rax, [rbx + 1]; pop <dropped>; ret`, a System V
/// function that realigns its stack with a push of RAX around a call and
/// drops the slot with a pop into `dropped` (1 byte, `58+r`).
fn realigned(dropped: &str, pop: &str) -> FunctionIr {
    straight_line(vec![
        at(
            0,
            "50",
            vec![
                write("rsp", sub(read("rsp"), constant(8))),
                store(based("rsp", -8), read("rax")),
            ],
        ),
        at(
            1,
            "e800000000",
            vec![call(CallConvention::SysvAmd64, Some(6))],
        ),
        at(
            6,
            "488d4301",
            vec![write("rax", add(read("rbx"), constant(1)))],
        ),
        at(
            10,
            pop,
            vec![
                write(dropped, load(based("rsp", 0))),
                write("rsp", add(read("rsp"), constant(8))),
            ],
        ),
        at(11, "c3", vec![ret()]),
    ])
}

fn text(ir: &FunctionIr, format: &str, profile: &'static profile::SemanticProfile) -> String {
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    pipeline::native(
        ir.clone(),
        Some(side(format, "x86_64")),
        profile,
        &options,
        &NoCallees,
    )
    .decompilation
    .text()
}

#[test]
fn a_push_is_read_from_its_bytes() {
    let ir = realigned("rcx", "59");
    let output = {
        let options = BuildOptions {
            call_results: true,
            ..BuildOptions::default()
        };
        crate::decompile::ssa_build::build(&ir, &options).expect("builds")
    };
    let found = pushes(&ir, &output.function);
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].1, "rax");
    // `41 57` is `push r15`; `59` is a pop, `48 89 ...` no push.
    let one = |bytes: &str| {
        let ir = straight_line(vec![at(0, bytes, vec![ret()])]);
        let build =
            crate::decompile::ssa_build::build(&ir, &BuildOptions::default()).expect("builds");
        pushes(&ir, &build.function)
            .first()
            .map(|&(_, register)| register)
    };
    assert_eq!(one("4157"), Some("r15"));
    assert_eq!(one("55"), Some("rbp"));
    assert_eq!(one("59"), None);
    assert_eq!(one("4889e5"), None);
}

#[test]
fn an_alignment_push_prints_no_store() {
    let ir = realigned("rcx", "59");
    let now = text(&ir, "elf", profile::current());
    assert!(!now.contains("= rax;"), "{now}");
    assert!(
        now.contains("the stack-alignment push of rax not shown"),
        "{now}"
    );
    // Earlier profiles keep their text.
    let before = text(&ir, "elf", profile::before_floats_and_saves());
    assert!(before.contains("= rax;"), "{before}");
    assert!(!before.contains("stack-alignment"), "{before}");
}

#[test]
fn a_pop_of_rax_that_drops_the_slot_returns_no_result() {
    // `push rax; call f; pop rax; ret`: what the return leaves in RAX is
    // the entry value the push saved, no result.
    let ir = straight_line(vec![
        at(
            0,
            "50",
            vec![
                write("rsp", sub(read("rsp"), constant(8))),
                store(based("rsp", -8), read("rax")),
            ],
        ),
        at(
            1,
            "e800000000",
            vec![call(CallConvention::SysvAmd64, Some(6))],
        ),
        at(
            6,
            "58",
            vec![
                write("rax", load(based("rsp", 0))),
                write("rsp", add(read("rsp"), constant(8))),
            ],
        ),
        at(7, "c3", vec![ret()]),
    ]);
    let now = text(&ir, "elf", profile::current());
    assert!(!now.contains("return rax"), "{now}");
    assert!(!now.contains("= rax;"), "{now}");
    assert!(
        now.contains("the stack-alignment push of rax not shown"),
        "{now}"
    );
    let before = text(&ir, "elf", profile::before_floats_and_saves());
    assert!(before.contains("return rax"), "{before}");
}

#[test]
fn a_push_whose_slot_is_read_back_stays() {
    // `push rdi; call f; pop rax; ret` hands the saved RDI back in RAX:
    // the slot is read, and the push is a store the text shows.
    let ir = straight_line(vec![
        at(
            0,
            "57",
            vec![
                write("rsp", sub(read("rsp"), constant(8))),
                store(based("rsp", -8), read("rdi")),
            ],
        ),
        at(
            1,
            "e800000000",
            vec![call(CallConvention::SysvAmd64, Some(6))],
        ),
        at(
            6,
            "58",
            vec![
                write("rax", load(based("rsp", 0))),
                write("rsp", add(read("rsp"), constant(8))),
            ],
        ),
        at(7, "c3", vec![ret()]),
    ]);
    let now = text(&ir, "elf", profile::current());
    assert!(!now.contains("stack-alignment"), "{now}");
    assert!(now.contains("rdi"), "{now}");
}

const CALL: &[u8] = &[0xe8, 0x00, 0x10, 0, 0];
const RET: &[u8] = &[0xc3];
const DROP_SLOT: &[u8] = &[0x48, 0x83, 0xc4, 8]; // add rsp, 8

fn lifted(format: &str, blocks: &[(&[&[u8]], &[usize])], callees: &dyn CalleeSource) -> String {
    lifted_under(format, blocks, callees, profile::current())
}

fn lifted_under(
    format: &str,
    blocks: &[(&[&[u8]], &[usize])],
    callees: &dyn CalleeSource,
    requested: &'static profile::SemanticProfile,
) -> String {
    let graph = super::system_float_values_tests::graph(format, "x86_64", 0x1000, blocks);
    let selected = profile::for_graph_with_callees(requested, &graph, callees);
    let ir = crate::ir::lift_function_for_schema(&graph, selected.ir_schema);
    let side = pipeline::GraphSideInfo::for_semantics(&graph, selected, callees);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    pipeline::native(ir, side, selected, &options, callees)
        .decompilation
        .text()
}

/// A direct callee with no prototype. Its body reads RDI and the first
/// stack slot, and XMM0 when the caller sets it.
struct Reads {
    expect_float: bool,
}

impl CalleeSource for Reads {
    fn stack_argument_reads(&self, address: u64, convention: CallConvention) -> Option<StackReads> {
        (address >= 0x2000 && convention == CallConvention::SysvAmd64).then_some(StackReads {
            registers: 1,
            slots: 1,
        })
    }

    fn float_argument_reads(&self, address: u64, convention: CallConvention) -> Option<u8> {
        assert!(self.expect_float, "the caller never wrote an XMM argument");
        assert!(address >= 0x2000);
        assert_eq!(convention, CallConvention::SysvAmd64);
        Some(1)
    }
}

#[test]
fn a_sysv_stack_argument_push_is_not_alignment() {
    // push rdi; call; add rsp, 8; ret
    let code: &[&[u8]] = &[&[0x57], CALL, DROP_SLOT, RET];
    let now = lifted(
        "elf",
        &[(code, &[])],
        &Reads {
            expect_float: false,
        },
    );
    assert!(now.contains("/*?*/ r9, rdi)"), "{now}");
    assert!(!now.contains("stack-alignment"), "{now}");
    // Without callee evidence the same push might realign the frame.
    // That purpose is an assumption, even when no local reads it.
    let unknown = lifted("elf", &[(code, &[])], &NoCallees);
    assert!(
        unknown.lines().any(|line| line.starts_with("// assumes:")
            && line.contains("stack-alignment push of rdi not shown")),
        "{unknown}"
    );
}

#[test]
fn sysv_xmm_reads_do_not_justify_integer_stack_argument_positions() {
    // push rdi; movsd xmm0, [rbx]; call; add rsp, 8; ret
    let code: &[&[u8]] = &[&[0x57], &[0xf2, 0x0f, 0x10, 0x03], CALL, DROP_SLOT, RET];
    let now = lifted("elf", &[(code, &[])], &Reads { expect_float: true });
    assert!(now.contains("(rdi, /*double*/ "), "{now}");
    assert!(!now.contains("/*?*/ r9,"), "{now}");
    // The callee reads this slot, even though the mixed argument order
    // stopped recovery. Its store still has to be visible.
    assert!(!now.contains("stack-alignment"), "{now}");
    assert!(now.contains("= rdi;"), "{now}");
    assert!(now.contains("more arguments unknown"), "{now}");

    // Another push, two slots above the argument, can still be padding.
    // push rax; sub rsp, 8; push rdi; movsd xmm0, [rbx]; call;
    // add rsp, 24; ret
    let padded: &[&[u8]] = &[
        &[0x50],
        &[0x48, 0x83, 0xec, 8],
        &[0x57],
        &[0xf2, 0x0f, 0x10, 0x03],
        CALL,
        &[0x48, 0x83, 0xc4, 24],
        RET,
    ];
    let padded = lifted("elf", &[(padded, &[])], &Reads { expect_float: true });
    assert!(
        padded.contains("stack-alignment push of rax not shown"),
        "{padded}"
    );
    assert!(padded.contains("= rdi;"), "{padded}");
}

#[test]
fn an_entry_or_call_result_xmm_alone_never_asks_the_callee() {
    // movsd [rdi], xmm1 makes this a floating-point function. XMM0 at
    // the first call is the entry value, at the second the first result.
    let code: &[&[u8]] = &[&[0xf2, 0x0f, 0x11, 0x0f], CALL, CALL, RET];
    let now = lifted(
        "elf",
        &[(code, &[])],
        &Reads {
            expect_float: false,
        },
    );
    assert!(
        now.contains("sub_2009(") && now.contains("sub_200e("),
        "{now}"
    );
    assert!(!now.contains("/*xmm0*/"), "{now}");
}

#[test]
fn alignment_pushes_exclude_escaped_slots_nonentry_pushes_and_preserved_registers() {
    // push rax; mov rdi, rsp; call; add rsp, 8; ret
    let escaped: &[&[u8]] = &[&[0x50], &[0x48, 0x89, 0xe7], CALL, DROP_SLOT, RET];
    let now = lifted("elf", &[(escaped, &[])], &NoCallees);
    assert!(
        !now.contains("stack-alignment") && now.contains("= rax;"),
        "{now}"
    );
    // jmp next; next: push rax; call; add rsp, 8; ret. The 0.2.5 outputs
    // know the push there too (`made_room_tests`).
    let now = lifted_under(
        "elf",
        &[
            (&[&[0xeb, 0]], &[1]),
            (&[&[0x50], CALL, DROP_SLOT, RET], &[]),
        ],
        &NoCallees,
        profile::before_outputs_025(),
    );
    assert!(
        !now.contains("stack-alignment") && now.contains("= rax;"),
        "{now}"
    );
    // push rbx; call; pop rbx; ret
    let kept: &[&[u8]] = &[&[0x53], CALL, &[0x5b], RET];
    let now = lifted("elf", &[(kept, &[])], &NoCallees);
    assert!(
        !now.contains("stack-alignment") && now.contains("saves of rbx"),
        "{now}"
    );
}

#[test]
fn microsoft_xmm_saves_need_evidence_and_an_unused_slot() {
    struct Unwind;
    impl CalleeSource for Unwind {
        fn saved_vector_registers(&self, _entry: u64) -> Option<u16> {
            Some(1 << 6)
        }
    }
    let save = |body: &[&[u8]], source: &dyn CalleeSource| {
        let mut code: Vec<&[u8]> = vec![
            &[0x48, 0x83, 0xec, 0x28], // sub rsp, 0x28
            &[0x0f, 0x29, 0x34, 0x24], // movaps [rsp], xmm6
        ];
        code.extend_from_slice(body);
        code.push(&[0x48, 0x83, 0xc4, 0x28]);
        code.push(RET);
        lifted("pe", &[(&code, &[])], source)
    };
    let hidden = save(&[], &Unwind);
    assert!(hidden.contains("saves of xmm6 not shown"), "{hidden}");
    for now in [
        save(&[], &NoCallees), // no unwind entry and no whole restore
        save(&[&[0x48, 0x8b, 0x44, 0x24, 8]], &Unwind), // mov rax, [rsp+8]
        save(
            &[&[0x48, 0x8d, 0x44, 0x24, 8], &[0x48, 0x89, 0x01]],
            &Unwind,
        ), // lea rax, [rsp+8]; mov [rcx], rax
    ] {
        assert!(
            !now.contains("saves of xmm6") && now.contains("= xmm6;"),
            "{now}"
        );
    }
}

#[test]
fn unwind_codes_name_the_xmm_registers_they_save() {
    // UWOP_ALLOC_SMALL; UWOP_SAVE_XMM128 xmm6 (slot 3 of the frame);
    // UWOP_SAVE_XMM128_FAR xmm15; UWOP_PUSH_NONVOL rbx. Codes are listed in
    // reverse prologue order, two bytes each: offset in the prologue, then
    // the operation in the low nibble and its info in the high one.
    let codes = [
        0x10, 0x68, 0x03, 0x00, // save xmm6 at 3 * 16
        0x0c, 0xf9, 0x00, 0x01, 0x00, 0x00, // save xmm15, far: 32-bit offset
        0x08, 0x42, // alloc small
        0x04, 0x30, // push rbx
    ];
    assert_eq!(saved_xmm_codes(&codes), Some((1 << 6) | (1 << 15)));
    // No save.
    assert_eq!(saved_xmm_codes(&[0x04, 0x30]), Some(0));
    assert_eq!(saved_xmm_codes(&[]), Some(0));
    // A save whose slots run past the array, and an unknown code, decode
    // to nothing.
    assert_eq!(saved_xmm_codes(&[0x10, 0x68]), None);
    assert_eq!(saved_xmm_codes(&[0x04, 0x0b]), None);
}

#[test]
fn the_layer_is_bit_55_over_current_signature_reads() {
    assert_eq!(
        profile::before_source_conditions(),
        profile::with_floats_and_saves(profile::before_floats_and_saves())
    );
    assert_eq!(
        profile::before_source_conditions().id,
        profile::before_floats_and_saves().id | (1 << 55)
    );
    assert!(profile::before_source_conditions().has_floats_and_saves());
    assert!(!profile::before_floats_and_saves().has_floats_and_saves());
    assert!(profile::before_floats_and_saves().has_call_boundaries());
    assert!(profile::before_floats_and_saves().has_current_signature_reads());
    assert_eq!(
        profile::before_floats_and_saves(),
        profile::with_current_signature_reads(profile::before_current_signature_reads())
    );
    assert_eq!(
        profile::without_floats_and_saves(profile::before_source_conditions()),
        profile::before_floats_and_saves()
    );
    // The source-conditions layer (bit 54) applies over it.
    assert!(profile::current().has_floats_and_saves());
    assert_eq!(
        profile::before_same_callee_answers(),
        profile::with_source_conditions(profile::before_source_conditions())
    );
    // The same-answers layer (bit 56) applies over it.
    assert_eq!(
        profile::before_arm32_tail_entries(),
        profile::with_same_callee_answers(profile::before_same_callee_answers())
    );
}
