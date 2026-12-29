//! Tests of the argument registers a callee reads.
//!
//! Bit `i` stands for the `i`th integer argument register of the
//! convention as the conventions list them: Microsoft x64 RCX, RDX, R8,
//! R9; System V AMD64 RDI, RSI, RDX, RCX, R8, R9. The expected masks are
//! written from the instructions of each body by hand.

use super::*;
use crate::arm32::ArmMode;
use crate::decompile::second_registers::AfterCall;
use crate::decompile::ssa_build::tests::{
    add, based, block, call, compare, constant, function, instruction, load, read, store,
    straight_line, write,
};
use crate::ir::{Effect, FunctionIr, LiftStatus};

fn ret() -> Effect {
    Effect::Return { stack_pop_bytes: 0 }
}

fn program(effects: Vec<Effect>) -> FunctionIr {
    straight_line(
        effects
            .into_iter()
            .enumerate()
            .map(|(index, effect)| {
                let status = match effect {
                    Effect::AbiCall { .. } => LiftStatus::Partial,
                    _ => LiftStatus::Exact,
                };
                instruction(0x1000 + index as u64, status, vec![effect])
            })
            .collect(),
    )
}

fn reads(ir: &FunctionIr, convention: CallConvention) -> BodyReads {
    jump_reads(ir, convention, &[])
}

fn jump_reads(ir: &FunctionIr, convention: CallConvention, tail_jumps: &[u64]) -> BodyReads {
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let build = ssa_build::build(ir, &options).expect("builds");
    body_reads(&build.function, convention, tail_jumps)
}

#[test]
fn registers_read_before_written_are_read() {
    // rax = rcx + r8: the first and third Microsoft x64 argument registers.
    let ir = program(vec![write("rax", add(read("rcx"), read("r8"))), ret()]);
    let found = reads(&ir, CallConvention::MicrosoftX64);
    assert_eq!(found.direct, 0b0101);
    assert!(found.forwarded.is_empty());
    // The same body under System V: RCX is the fourth register, R8 the
    // fifth.
    let found = reads(&ir, CallConvention::SysvAmd64);
    assert_eq!(found.direct, 0b1_1000);
}

#[test]
fn a_register_written_first_or_only_observed_is_not_read() {
    // RDX is set before it is read; RCX and R9 reach the return untouched.
    let ir = program(vec![
        write("rdx", constant(7)),
        write("rax", add(read("rdx"), constant(1))),
        ret(),
    ]);
    assert_eq!(
        reads(&ir, CallConvention::MicrosoftX64),
        BodyReads::default()
    );
    // A body that only returns reads nothing.
    let ir = program(vec![ret()]);
    assert_eq!(
        reads(&ir, CallConvention::MicrosoftX64),
        BodyReads::default()
    );
}

#[test]
fn zeroing_a_register_with_itself_is_not_a_read() {
    // xor r9, r9; sub r8, r8: both registers become zero whatever they
    // held. rax = r9 + r8 then reads only the zeros.
    let xor = |root: &str| crate::ir::Value::Binary {
        op: crate::ir::BinaryOp::Xor,
        left: Box::new(read(root)),
        right: Box::new(read(root)),
        bits: 64,
    };
    let sub = |root: &str| crate::ir::Value::Binary {
        op: crate::ir::BinaryOp::Subtract,
        left: Box::new(read(root)),
        right: Box::new(read(root)),
        bits: 64,
    };
    let ir = program(vec![
        write("r9", xor("r9")),
        write("r8", sub("r8")),
        write("rax", add(read("r9"), read("r8"))),
        ret(),
    ]);
    assert_eq!(reads(&ir, CallConvention::MicrosoftX64).direct, 0);
    // xor r9, rdx reads both.
    let ir = program(vec![
        write(
            "r9",
            crate::ir::Value::Binary {
                op: crate::ir::BinaryOp::Xor,
                left: Box::new(read("r9")),
                right: Box::new(read("rdx")),
                bits: 64,
            },
        ),
        write("rax", read("r9")),
        ret(),
    ]);
    assert_eq!(reads(&ir, CallConvention::MicrosoftX64).direct, 0b1010);
}

/// An instruction that clears a register whatever it held reads nothing of
/// it. `BodyReads::direct` counts the half it names; `taken` does not.
/// `cmp r0, #4; movhi r3, #1; movls r3, #0`: one of the two writes runs, so
/// what a caller left in R3 is not read. It is where the function uses R3
/// between them, or where neither may run.
#[test]
fn a_register_written_under_two_opposite_conditions_is_not_read() {
    let (movls, movne) = ("0030a093", "0030a013");
    let (nop, store) = ("00f020e3", "003081e5"); // str r3, [r1]
    for (between, second, taken, direct) in [
        (nop, movls, 0b0001, 0b1001),
        (nop, movne, 0b1001, 0b1001),
        (store, movls, 0b1011, 0b1011),
    ] {
        let next = |code: &'static str| (code, "next", &[][..]);
        let code = [
            next("040050e3"), // cmp r0, #4
            next("0130a083"), // movhi r3, #1
            next(between),
            next(second),
            next("0300a0e1"),            // mov r0, r3
            ("1eff2fe1", "return", &[]), // bx lr
        ];
        let mut graph =
            crate::decompile::tail_paths_tests::graph_of("elf", "arm", &[(0x1000, &code)]);
        graph.arm_mode = Some(ArmMode::Arm);
        let ir = crate::ir::lift_function_for_profile(&graph, crate::decompile::profile::current());
        for convention in [CallConvention::Aapcs32, CallConvention::Aapcs32Vfp] {
            let found = reads(&ir, convention);
            assert_eq!(
                (found.taken, found.direct),
                (taken, direct),
                "{between} {second}"
            );
        }
    }
}

/// `f(a, b, c) { return g(a, c); }`: C is handed on in another register by a
/// jump, too.
#[test]
fn an_argument_that_a_jump_hands_on_in_another_register_is_one() {
    let code = [
        ("0210a0e1", "next", &[][..]), // mov r1, r2
        ("fd0300ea", "branch", &[]),   // b 0x2000
    ];
    let mut graph = crate::decompile::tail_paths_tests::graph_of("elf", "arm", &[(0x1000, &code)]);
    graph.arm_mode = Some(ArmMode::Arm);
    let ir = crate::ir::lift_function_for_profile(&graph, crate::decompile::profile::current());
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let build = ssa_build::build(&ir, &options).expect("builds");
    for (jumps, moved) in [(&[0x1004][..], 0b100), (&[], 0)] {
        let convention = CallConvention::Aapcs32;
        let found = lifted_body_reads(&ir, None, &build.function, convention, jumps, true);
        assert_eq!(found.moved, moved, "{jumps:x?}");
    }
}

/// The lift gives every ARM32 call the integer convention. A caller in a
/// hard-float file asks with the other one, and what the body hands on is the
/// same: seen by callers with the 0.2.5 outputs, not by earlier ones.
#[test]
fn what_an_arm32_body_hands_on_is_known_to_a_hard_float_caller() {
    let code = [
        ("10402de9", "next", &[][..]),   // push {r4, lr}
        ("0110a0e3", "next", &[]),       // mov r1, #1
        ("0020a0e3", "next", &[]),       // mov r2, #0
        ("fb0300eb", "call", &[0x1010]), // bl 0x2000
        ("1080bde8", "return", &[]),     // pop {r4, pc}
    ];
    let mut graph = crate::decompile::tail_paths_tests::graph_of("elf", "arm", &[(0x1000, &code)]);
    graph.arm_mode = Some(ArmMode::Arm);
    let ir = crate::ir::lift_function_for_profile(&graph, crate::decompile::profile::current());
    for (convention, before) in [
        (CallConvention::Aapcs32, &[(0x2000, 0b1001)][..]),
        (CallConvention::Aapcs32Vfp, &[]),
    ] {
        let found = || reads(&ir, convention);
        assert_eq!(with_taken(found()).forwarded, before);
        let _layer = taken_reads(true);
        assert_eq!(with_taken(found()).forwarded, [(0x2000, 0b1001)]);
    }
}

/// A store of an argument register makes no parameter where it may only make
/// room or serve `va_arg`. What the function moves for a call is one, though it
/// is no read.
#[test]
fn a_register_that_is_only_kept_is_no_parameter_and_one_that_is_moved_is() {
    let (call, link) = ("fa0300eb", "10402de9"); // bl; push {r4, lr}
    let (back, nop) = ("1080bde8", "00f020e3"); // pop {r4, pc}
    for (code, taken, used) in [
        // push {r3, lr}; ldr r0, [r0]; mov r3, #4; bl; pop {r3, pc}
        (
            ["08402de9", "000090e5", "0430a0e3", call, nop, "0880bde8"],
            0b1001,
            0b0001,
        ),
        // The same with str r3, [r0] in front of the mov.
        (
            ["08402de9", "003080e5", "0430a0e3", call, nop, "0880bde8"],
            0b1001,
            0b1001,
        ),
        // push {r1, r2, r3}; push {r4, lr}; ldr r1, [sp, #8]; bl; ...
        (
            ["0e002de9", link, "08109de5", call, nop, back],
            0b1110,
            0b0010,
        ),
        // mov r4, r2; bl; mov r2, r4; bl
        ([link, "0240a0e1", call, "0420a0e1", call, back], 0, 0b100),
        // mov r1, r2; bl
        ([link, "0210a0e1", nop, call, nop, back], 0, 0b100),
        // mov r4, r2, and nothing more of it
        ([link, "0240a0e1", nop, call, nop, back], 0, 0b100),
        // mov r2, #0; mov r4, r2, and bl; mov r4, r2
        ([link, "0020a0e3", "0240a0e1", call, nop, back], 0, 0),
        ([link, nop, call, "0240a0e1", nop, back], 0, 0),
        // R2 as it came reaches the call, and nothing says that it is one.
        ([link, "0010a0e3", nop, call, nop, back], 0, 0),
    ] {
        let line = |(index, bytes): (usize, &&'static str)| {
            let next = 0x1004 + 4 * index as u64;
            match *bytes {
                "fa0300eb" => (*bytes, "call", vec![next]),
                "1080bde8" | "0880bde8" => (*bytes, "return", vec![]),
                _ => (*bytes, "next", vec![]),
            }
        };
        let lines: Vec<_> = code.iter().enumerate().map(line).collect();
        let lines: Vec<_> = (lines.iter())
            .map(|(bytes, flow, next)| (*bytes, *flow, &next[..]))
            .collect();
        let mut graph =
            crate::decompile::tail_paths_tests::graph_of("elf", "arm", &[(0x1000, &lines)]);
        graph.arm_mode = Some(ArmMode::Arm);
        let ir = crate::ir::lift_function_for_profile(&graph, crate::decompile::profile::current());
        let options = BuildOptions {
            call_results: true,
            ..BuildOptions::default()
        };
        let build = ssa_build::build(&ir, &options).expect("builds");
        let convention = CallConvention::Aapcs32;
        let found = lifted_body_reads(&ir, None, &build.function, convention, &[], true);
        let _layer = taken_reads(true);
        let found = with_taken(found);
        assert_eq!(found.direct, taken, "{code:?}");
        assert_eq!(used_of(&found, convention) | found.moved, used, "{code:?}");
    }
}

/// The words on the stack in which a 32-bit ARM function got its arguments: it
/// reads them behind what it pushes itself, two of them with one instruction. A
/// jump that leaves the stack as it was hands all of them on.
#[test]
fn an_arm32_body_reads_its_arguments_on_the_stack() {
    let (push, pop) = ("10402de9", "1080bde8"); // push {r4, lr}; pop {r4, pc}
    for (code, read, handed) in [
        // ldrd r2, r3, [sp, #8]; ldr r1, [sp, #20]
        (&[push, "d820cde1", "14109de5", pop][..], 0b1011, 0),
        // str ip, [sp, #8]; ldr r1, [sp, #8]: a place of its own now.
        (&[push, "08c08de5", "08109de5", pop], 0, 0),
        // ldr r3, [sp]; b 0x2000
        (&["00309de5", "fd0300ea"], 0b1, u32::MAX),
        // str r3, [sp]; b 0x2000
        (&["00308de5", "fd0300ea"], 0, !0b1),
    ] {
        let lines: Vec<(&str, &str, &[u64])> = code
            .iter()
            .map(|&bytes| match bytes {
                "1080bde8" => (bytes, "return", &[][..]),
                "fd0300ea" => (bytes, "branch", &[][..]),
                _ => (bytes, "next", &[][..]),
            })
            .collect();
        let mut graph =
            crate::decompile::tail_paths_tests::graph_of("elf", "arm", &[(0x1000, &lines)]);
        graph.arm_mode = Some(ArmMode::Arm);
        let ir = crate::ir::lift_function_for_profile(&graph, crate::decompile::profile::current());
        let options = BuildOptions {
            call_results: true,
            ..BuildOptions::default()
        };
        let build = ssa_build::build(&ir, &options).expect("builds");
        for convention in [CallConvention::Aapcs32, CallConvention::Aapcs32Vfp] {
            let found = body_reads(&build.function, convention, &[0x1004]);
            assert_eq!(found.stack, read, "{code:?}");
            let jumps = found.stack_forwarded;
            let expected = (handed != 0).then_some((0x2000, handed));
            assert_eq!(jumps, Vec::from_iter(expected), "{code:?}");
        }
    }
}

#[test]
fn clearing_half_a_register_is_a_read_in_the_earlier_answer_only() {
    let body = |code: &[&str]| {
        let code: Vec<(&str, &str, &[u64])> = code
            .iter()
            .map(|&bytes| {
                (
                    bytes,
                    if bytes == "c3" { "return" } else { "next" },
                    &[][..],
                )
            })
            .collect();
        let graph =
            crate::decompile::tail_paths_tests::graph_of("elf", "x86_64", &[(0x1000, &code)]);
        let ir =
            crate::ir::lift_function_for_schema(&graph, super::super::profile::current().ir_schema);
        let found = reads(&ir, CallConvention::SysvAmd64);
        (found.direct, found.taken)
    };
    // xor edx, edx and sub edx, edx; mov eax, edx; ret
    assert_eq!(body(&["31d2", "89d0", "c3"]), (0b100, 0));
    assert_eq!(body(&["29d2", "89d0", "c3"]), (0b100, 0));
    // cmp esi, edi; sbb edx, edx; mov eax, edx; ret: the carry.
    assert_eq!(body(&["39fe", "19d2", "89d0", "c3"]), (0b111, 0b011));
    // xor edx, esi and sbb edx, esi read both.
    assert_eq!(body(&["31f2", "89d0", "c3"]), (0b110, 0b110));
    assert_eq!(body(&["19f2", "89d0", "c3"]), (0b110, 0b110));
    // add eax, edx; xor edx, edx
    assert_eq!(body(&["01d0", "31d2", "c3"]), (0b100, 0b100));
    // mov [rdi], rsi; xor eax, eax; ret: a setter that returns 0 is no
    // variadic function, which `test al, al; mov [rsp+8], rsi` is.
    assert_eq!(body(&["488937", "31c0", "c3"]), (0b01, 0b11));
    assert_eq!(body(&["84c0", "4889742408", "c3"]), (0, 0));

    let answer = || {
        for_caller(Some(BodyReads {
            direct: 0b100,
            ..BodyReads::default()
        }))
        .map(|reads| reads.direct)
    };
    assert_eq!(answer(), Some(0b100));
    {
        let _new = taken_reads(true);
        assert_eq!(answer(), Some(0));
    }
    assert_eq!(answer(), Some(0b100));
}

#[test]
fn pe_zeroed_arguments_prove_all_entry_uses_and_keep_the_shared_lower_bound() {
    use crate::strings::fixtures;
    let check = |code: &[u8], before, after| {
        let scratch = fixtures::Scratch::new("pe-zeroed");
        let path = fixtures::write(&scratch.0, &fixtures::pe64_sections(code, &[0; 16]));
        let image = Image::open(&path).unwrap();
        let entry = image.info.entry.unwrap();
        let convention = CallConvention::MicrosoftX64;
        let old = analyze(&image, entry, convention).unwrap();
        assert_eq!(old.direct, before, "{code:x?}");
        for enabled in [true, false] {
            let (plain, closed) = analyze_pair(&image, entry, convention, enabled);
            assert_eq!(plain.as_ref(), Some(&old), "{code:x?}");
            let Some(CachedBody::Body(reads)) = closed else {
                panic!("{code:x?}")
            };
            assert_eq!(
                reads.direct,
                if enabled { after } else { before },
                "{code:x?}"
            );
            assert_eq!(reads.forwarded, old.forwarded);
        }
    };
    // xor r8d,r8d; mov rax,[rcx]; ret and sub r9d,r9d; ret.
    check(&[0x45, 0x33, 0xc0, 0x48, 0x8b, 1, 0xc3], 5, 1);
    check(&[0x45, 0x2b, 0xc9, 0xc3], 8, 0);
    // The old mask misses a return alias. Dropping R9 would hide R8 too.
    check(&[0x4c, 0x89, 0xc0, 0x45, 0x33, 0xc9, 0xc3], 8, 8);
    // A branch consumes ZF, which is independent of incoming EDX.
    check(&[0x33, 0xd2, 0x74, 1, 0xc3, 0xc3], 2, 0);
    // Different operands, a partial write and genuine low reads.
    check(&[0x45, 0x33, 0xc1, 0xc3], 12, 12);
    check(&[0x66, 0x45, 0x33, 0xc0, 0xc3], 4, 4);
    check(&[0x41, 0x8b, 0xc0, 0x45, 0x33, 0xc0, 0xc3], 4, 4);
    check(&[0x41, 0x0f, 0xb6, 0xc0, 0x45, 0x33, 0xc0, 0xc3], 4, 4);
    // A home-space spill or a load using R8 as its base precedes the clear.
    check(
        &[0x44, 0x89, 0x44, 0x24, 0x18, 0x45, 0x33, 0xc0, 0xc3],
        4,
        4,
    );
    check(&[0x41, 0x8a, 0, 0x45, 0x33, 0xc0, 0xc3], 4, 4);
    // mov r8b,[rcx] keeps the upper portion of the incoming register.
    check(&[0x44, 0x8a, 1, 0x41, 0x8b, 0xc0, 0xc3], 5, 5);
    // A conditional clear leaves the original value on one side of a join.
    check(
        &[
            0x85, 0xc9, 0x74, 3, 0x45, 0x33, 0xc0, 0x41, 0x8b, 0xc0, 0xc3,
        ],
        5,
        5,
    );

    // The pinned lift leaves 0f 01 fa opaque. Its summary stays open.
    let bytes = fixtures::pe64_sections(&[0x45, 0x33, 0xc0, 0x0f, 1, 0xfa, 0xc3], &[0; 16]);
    let scratch = fixtures::Scratch::new("pe-zeroed-opaque");
    let image = Image::open(&fixtures::write(&scratch.0, &bytes)).unwrap();
    let entry = image.info.entry.unwrap();
    let abi = CallConvention::MicrosoftX64;
    assert_eq!(analyze_pair(&image, entry, abi, false).1, None);
    assert_eq!(analyze_pair(&image, entry, abi, true).1, None);
}

#[test]
fn one_reading_of_a_body_answers_whichever_is_asked_first() {
    use crate::strings::fixtures;
    let codes: [&[u8]; 5] = [
        // xor r8d,r8d; mov rax,[rcx]; ret: R8 is read by the earlier rule only.
        &[0x45, 0x33, 0xc0, 0x48, 0x8b, 1, 0xc3],
        // mov rax,[rdx]; ret
        &[0x48, 0x8b, 2, 0xc3],
        // An instruction without a model leaves the body open.
        &[0x45, 0x33, 0xc0, 0x0f, 1, 0xfa, 0xc3],
        // jmp to itself: no way out.
        &[0xeb, 0xfe],
        // fldz, eight times fstp st(0) and ret need a model of the clearing.
        &[
            0xd9, 0xee, 0xd9, 0xee, 0xdd, 0xd8, 0xdd, 0xd8, 0x48, 0x8b, 1, 0xc3,
        ],
    ];
    let abis = [CallConvention::MicrosoftX64, CallConvention::SysvAmd64];
    for (code, abi) in codes.iter().flat_map(|code| abis.map(|abi| (code, abi))) {
        let scratch = fixtures::Scratch::new("one-reading");
        let path = fixtures::write(&scratch.0, &fixtures::pe64_sections(code, &[0; 16]));
        let image = || Image::open(&path).unwrap();
        let entry = image().info.entry.unwrap();
        let plain = analyze(&image(), entry, abi);
        let closed = [false, true].map(|rule| analyze_pair(&image(), entry, abi, rule).1);
        for first in [None, Some(false), Some(true)] {
            let reads = StoredReads::of_image(image());
            match first {
                None => {
                    assert_eq!(reads.cached_body(entry, abi), plain, "{code:x?}");
                    let known = usize::from(abi == CallConvention::SysvAmd64);
                    assert_eq!(reads.closed.lock().unwrap().len(), known);
                }
                Some(rule) => {
                    let found = reads.closed_body(entry, abi, rule);
                    assert_eq!(found, closed[usize::from(rule)], "{code:x?}");
                    assert_eq!(reads.bodies.lock().unwrap().len(), 1);
                }
            }
            for _ in 0..2 {
                assert_eq!(reads.cached_body(entry, abi), plain, "{code:x?}");
                let kept = [false, true].map(|rule| reads.closed_body(entry, abi, rule));
                assert_eq!(kept, closed, "{code:x?}");
            }
        }
    }
}

#[test]
fn pe_zeroed_arguments_keep_lower_inputs_across_calls_and_joins() {
    use crate::decompile::{callees, calls::CalleeSource, pipeline, profile};
    use crate::strings::fixtures;

    let root = fixtures::Scratch::new("pe-handoff");
    let check = |wrapper: &[u8], leaf: &[u8], expected| {
        let mut text = [0xcc; 0x90];
        // The entry passes its incoming registers to an unnamed wrapper.
        text[..14].copy_from_slice(&[
            0x48, 0x83, 0xec, 0x28, 0xe8, 0x17, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3,
        ]);
        text[0x20..0x20 + wrapper.len()].copy_from_slice(wrapper);
        text[0x80..0x80 + leaf.len()].copy_from_slice(leaf);
        let path = fixtures::write(&root.0, &fixtures::pe64_sections(&text, &[0; 16]));
        let snapshot = crate::store::snapshot_input(&path, &root.0, 4096).unwrap();
        let image = Image::open(&snapshot.path).unwrap();
        let names = callees::for_binary(&root.0, &snapshot.binary_id, Some(&image));
        let graph =
            crate::analysis::analyze_function(&image, image.info.entry.unwrap(), LIMITS).unwrap();
        let run = |profile| {
            pipeline::run_with(
                &graph,
                &pipeline::Context::for_profile(profile),
                names.as_ref(),
            )
            .decompilation
            .text()
        };
        let old = run(profile::before_pe_zeroed_arguments());
        let now = run(profile::current());
        let call = |text: &str| {
            text.lines()
                .find(|line| line.contains("sub_140001020("))
                .unwrap()
                .to_owned()
        };
        assert!(call(&old).contains("r9)"), "{old}");
        if expected == 9 {
            assert_eq!(call(&now), call(&old));
        } else {
            assert!(call(&now).contains("sub_140001020(rcx)"), "{now}");
        }
        let abi = CallConvention::MicrosoftX64;
        let answer = || names.closed_argument_reads(0x1_4000_1020, abi);
        assert_eq!(answer(), Some(9));
        let _new = pe_zeroed_arguments(true);
        assert_eq!(answer(), Some(expected));
        assert_eq!(names.argument_reads(0x1_4000_1020, abi), Some(9));
        {
            let _old = pe_zeroed_arguments(false);
            assert_eq!(answer(), Some(9));
        }
        assert_eq!(answer(), Some(expected));
    };
    let clear = [0x45, 0x33, 0xc9, 0xc3]; // xor r9d,r9d; ret
    // A single transparent wrapper reads RCX and can drop R9.
    let mut straight = vec![
        0x48, 0x83, 0xec, 0x28, 0x48, 0x83, 0xc1, 8, 0xe8, 0x53, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28,
        0xc3,
    ];
    check(&straight, &clear, 1);
    // A helper may preserve a volatile register which the wrapper
    // returns by copying it into RAX after the call.
    straight.splice(13..13, [0x4c, 0x89, 0xc0]);
    check(&straight, &clear, 9);
    // test rcx,rcx; jz return_r8; call leaf; ret; return_r8: mov rax,r8; ret.
    let alternative = [
        0x48, 0x85, 0xc9, 0x74, 14, 0x48, 0x83, 0xec, 0x28, 0xe8, 0x52, 0, 0, 0, 0x48, 0x83, 0xc4,
        0x28, 0xc3, 0x4c, 0x89, 0xc0, 0xc3,
    ];
    check(&alternative, &clear, 9);
    // A join that conditionally clears R9 can still hand it on. Preserve
    // the call even if another summary would miss the helper's uses.
    let joined = [
        0x48, 0x83, 0xec, 0x28, 0x48, 0x85, 0xc9, 0x74, 3, 0x45, 0x33, 0xc9, 0x8b, 0xd1, 0x44,
        0x8b, 0xc1, 0xe8, 0x4a, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3,
    ];
    check(&joined, &[0x4c, 0x89, 0xc8, 0xc3], 9);
    check(&joined, &[0xff, 0xe0], 9);
    check(&joined, &[0x0f, 1, 0xfa, 0xc3], 9);
    check(
        &joined,
        &[0xe8, 4, 0, 0, 0, 0x4c, 0x89, 0xc8, 0xc3, 0xc3],
        9,
    );
}

#[test]
fn pe_zeroed_arguments_preserve_floating_and_stack_positions_at_the_call() {
    use crate::decompile::{callees, calls::CalleeSource, pipeline, profile};
    use crate::strings::fixtures;

    let root = fixtures::Scratch::new("pe-other");
    for leaf in [
        // movd eax,xmm1; xor r9d,r9d; ret
        &[0x66, 0x0f, 0x7e, 0xc8, 0x45, 0x33, 0xc9, 0xc3][..],
        // The fifth argument, a load crossing into it, and one beyond
        // the stack summary's slot mask.
        &[0x48, 0x8b, 0x44, 0x24, 0x28, 0x45, 0x33, 0xc9, 0xc3],
        &[0x48, 0x8b, 0x44, 0x24, 0x24, 0x45, 0x33, 0xc9, 0xc3],
        &[
            0x48, 0x8b, 0x84, 0x24, 0x30, 0x01, 0, 0, 0x45, 0x33, 0xc9, 0xc3,
        ],
    ] {
        let mut text = [0xcc; 0x50];
        text[..14].copy_from_slice(&[
            0x48, 0x83, 0xec, 0x28, 0xe8, 0x17, 0, 0, 0, 0x48, 0x83, 0xc4, 0x28, 0xc3,
        ]);
        text[0x20..0x20 + leaf.len()].copy_from_slice(leaf);
        let path = fixtures::write(&root.0, &fixtures::pe64_sections(&text, &[0; 16]));
        let snapshot = crate::store::snapshot_input(&path, &root.0, 4096).unwrap();
        let image = Image::open(&snapshot.path).unwrap();
        let names = callees::for_binary(&root.0, &snapshot.binary_id, Some(&image));
        let graph =
            crate::analysis::analyze_function(&image, image.info.entry.unwrap(), LIMITS).unwrap();
        let call = |profile| {
            let text = pipeline::run_with(
                &graph,
                &pipeline::Context::for_profile(profile),
                names.as_ref(),
            )
            .decompilation
            .text();
            let line = text
                .lines()
                .find(|line| line.contains("sub_140001020("))
                .unwrap();
            assert!(line.contains("r9)"), "{leaf:x?} {text}");
            line.to_owned()
        };
        assert_eq!(
            call(profile::current()),
            call(profile::before_pe_zeroed_arguments())
        );
        let _new = pe_zeroed_arguments(true);
        assert_eq!(
            names.closed_argument_reads(0x1_4000_1020, CallConvention::MicrosoftX64),
            Some(8)
        );
    }
}

#[test]
fn a_variadic_prologue_saving_every_register_is_not_a_read_of_each() {
    // The System V variadic prologue: the register save area receives
    // RSI, RDX, RCX, R8 and R9, and AL (the vector register count) is
    // tested. The fixed parameter RDI is used as a pointer.
    let mut effects = vec![compare(read("rax"), constant(0))];
    for (slot, root) in ["rsi", "rdx", "rcx", "r8", "r9"].iter().enumerate() {
        effects.push(store(based("rsp", -0xa8 + 8 * slot as i64), read(root)));
    }
    effects.push(write("rax", load(based("rdi", 0))));
    effects.push(ret());
    let ir = program(effects.clone());
    assert_eq!(reads(&ir, CallConvention::SysvAmd64).direct, 0b1);
    // Without the AL test the stores are reads like any other.
    effects.remove(0);
    let ir = program(effects);
    assert_eq!(reads(&ir, CallConvention::SysvAmd64).direct, 0b11_1111);
}

#[test]
fn a_spill_of_an_argument_register_is_a_read() {
    // mov [rsp+8], rcx: the home-space spill MSVC writes for a parameter.
    let ir = program(vec![store(based("rsp", 8), read("rcx")), ret()]);
    assert_eq!(reads(&ir, CallConvention::MicrosoftX64).direct, 0b0001);
}

#[test]
fn registers_handed_unchanged_to_a_call_are_forwarded_not_read() {
    // RDX is set for the call; RCX, R8 and R9 still hold their entry
    // values when the call to 0x9000 reads its arguments.
    let ir = program(vec![
        write("rdx", constant(2)),
        call(CallConvention::MicrosoftX64, None),
        ret(),
    ]);
    let found = reads(&ir, CallConvention::MicrosoftX64);
    assert_eq!(found.direct, 0);
    assert_eq!(found.forwarded, vec![(0x9000, 0b1101)]);
    // Only what the destination reads of them counts: R8 and R9 here.
    assert_eq!(found.resolve(|_| Some(0b1110)), 0b1100);
    // A destination without an answer contributes nothing.
    assert_eq!(found.resolve(|_| None), 0);
    // A call under another convention hands nothing on.
    let found = reads(&ir, CallConvention::SysvAmd64);
    assert!(found.forwarded.is_empty());
}

#[test]
fn registers_in_place_at_a_jump_out_are_forwarded() {
    // rcx += 8, then a jump to 0x5000, which is not part of the body: RDX,
    // R8 and R9 reach it as they came, RCX does not (and was read).
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rcx", add(read("rcx"), constant(8))),
            Effect::Branch {
                target: crate::ir::ControlTarget::Direct { address: 0x5000 },
                condition: None,
            },
        ],
    )]);
    // The jump (instruction 1) is one the graph names as a jump to a
    // function start.
    let found = jump_reads(&ir, CallConvention::MicrosoftX64, &[1]);
    assert_eq!(found.direct, 0b0001);
    assert_eq!(found.forwarded, vec![(0x5000, 0b1110)]);
    // An exit the graph does not name (a traversal cut short) continues
    // in the same function: nothing is handed on there.
    let found = reads(&ir, CallConvention::MicrosoftX64);
    assert_eq!(found.direct, 0b0001);
    assert!(found.forwarded.is_empty());
}

#[test]
fn forwarding_is_followed_through_chains_without_looping() {
    let body = |direct: u32, forwarded: Vec<(u64, u32)>| BodyReads {
        direct,
        forwarded,
        exact: false,
        ..BodyReads::default()
    };
    // A hands RCX and RDX to B; B reads RDX and hands RCX back to A. Only
    // RDX is read anywhere on the chain.
    let table = |address: u64| match address {
        0xa => Some(body(0, vec![(0xb, 0b11)])),
        0xb => Some(body(0b10, vec![(0xa, 0b01)])),
        _ => None,
    };
    assert_eq!(resolve_reads(0xa, table), Some(0b10));
    assert_eq!(resolve_reads(0xb, table), Some(0b10));
    assert_eq!(resolve_reads(0xc, table), None);
    // F0 -> F1 -> F2 -> F3 -> F4 forward RCX, and only F4 reads it: four
    // steps are past the depth, three are not.
    let chain = |reader: u64| {
        move |address: u64| {
            (address <= 4).then(|| {
                if address == reader {
                    body(1, Vec::new())
                } else {
                    body(0, vec![(address + 1, 1)])
                }
            })
        }
    };
    assert_eq!(MAX_DEPTH, 3);
    assert_eq!(resolve_reads(0, chain(4)), Some(0));
    assert_eq!(resolve_reads(0, chain(3)), Some(1));
}

#[test]
fn a_register_never_named_is_not_handed_on_after_an_unmodeled_instruction() {
    // An unmodeled instruction, then a jump to the function at 0x5000.
    // The body names no argument register; without the instruction all
    // four Microsoft x64 registers reach the jump as they came, after it
    // none is known to.
    let jump = |first: Vec<Effect>| {
        let mut effects = first;
        effects.push(Effect::Branch {
            target: crate::ir::ControlTarget::Direct { address: 0x5000 },
            condition: None,
        });
        let jump = effects.len() as u64 - 1;
        jump_reads(
            &function(vec![block(0, &[], effects)]),
            CallConvention::MicrosoftX64,
            &[jump],
        )
    };
    assert_eq!(jump(Vec::new()).forwarded, vec![(0x5000, 0b1111)]);
    let found = jump(vec![Effect::Opaque {
        reason: "not modeled".to_owned(),
    }]);
    assert_eq!(found, BodyReads::default());
}

#[test]
fn one_answer_looks_at_a_bounded_number_of_bodies() {
    // Function 0 hands RCX to the functions 1 to 200, and only `reader`
    // reads it. One answer looks at no more than MAX_BODIES bodies (64:
    // function 0 and the destinations 1 to 63, in order).
    fn body(
        reader: u64,
        asked: &std::cell::Cell<usize>,
    ) -> impl FnMut(u64) -> Option<BodyReads> + '_ {
        move |address: u64| {
            asked.set(asked.get() + 1);
            Some(if address == 0 {
                BodyReads {
                    direct: 0,
                    forwarded: (1..=200).map(|destination| (destination, 1)).collect(),
                    exact: false,
                    ..BodyReads::default()
                }
            } else {
                BodyReads {
                    direct: u32::from(address == reader),
                    forwarded: Vec::new(),
                    exact: false,
                    ..BodyReads::default()
                }
            })
        }
    }
    assert_eq!(MAX_BODIES, 64);
    let asked = std::cell::Cell::new(0);
    assert_eq!(resolve_reads(0, body(63, &asked)), Some(1));
    assert_eq!(asked.get(), 64);
    let asked = std::cell::Cell::new(0);
    assert_eq!(resolve_reads(0, body(64, &asked)), Some(0));
    assert_eq!(asked.get(), 64);
    let asked = std::cell::Cell::new(0);
    assert_eq!(resolve_reads(0, body(200, &asked)), Some(0));
    assert_eq!(asked.get(), 64);
}

#[test]
fn a_body_read_while_the_capture_failed_is_not_remembered() {
    use sha2::{Digest, Sha256};
    use std::sync::atomic::{AtomicU64, Ordering};

    // An x86-64 ELF whose one segment maps `mov rax, rdi; ret` at 0x1000
    // (read, execute): under System V the function reads its first argument.
    let code = [0x48_u8, 0x89, 0xf8, 0xc3];
    let mut bytes = vec![0_u8; 0x100 + code.len()];
    bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    bytes[16..18].copy_from_slice(&2_u16.to_le_bytes());
    bytes[18..20].copy_from_slice(&62_u16.to_le_bytes());
    bytes[24..32].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[32..40].copy_from_slice(&64_u64.to_le_bytes());
    bytes[54..56].copy_from_slice(&56_u16.to_le_bytes());
    bytes[56..58].copy_from_slice(&1_u16.to_le_bytes());
    bytes[64..68].copy_from_slice(&1_u32.to_le_bytes());
    bytes[68..72].copy_from_slice(&5_u32.to_le_bytes());
    bytes[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
    bytes[80..88].copy_from_slice(&0x1000_u64.to_le_bytes());
    bytes[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes());
    bytes[0x100..].copy_from_slice(&code);
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let path = std::env::temp_dir().join(format!(
        "zword-callee-reads-{}-{}.elf",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&path, &bytes).unwrap();
    let pages = crate::image::input::PagedSnapshot::capture(
        std::fs::File::open(&path).unwrap(),
        bytes.len() as u64,
        &format!("{:x}", Sha256::digest(&bytes)),
        16,
    )
    .unwrap();
    let handle = Image::open_paged_snapshot(&path, std::sync::Arc::clone(&pages)).unwrap();
    let _ = std::fs::remove_file(&path);

    let mut reads = StoredReads::new(PathBuf::from("unused"), "unused".to_owned());
    reads.use_owned_snapshot(handle.owned_snapshot().expect("a verified capture"));
    let convention = CallConvention::SysvAmd64;
    let key = (0x1000_u64, std::mem::discriminant(&convention));
    let remembered = |reads: &StoredReads| reads.bodies.lock().unwrap().contains_key(&key);
    // The reader's own handle opens while the capture reads well.
    assert!(reads.image().is_some());
    assert_eq!(handle.capture_failure(), None);

    // The function's bytes cannot be read: there is no answer, the capture
    // is marked, and "no answer" is not what later callers are told.
    pages.forget_resident_pages();
    pages.inject_read_failures(usize::MAX);
    assert!(reads.body(0x1000, convention).is_none());
    assert_eq!(reads.argument_reads(0x1000, convention), None);
    let cause = handle.capture_failure().expect("the capture is marked");
    assert!(cause.contains("injected page read failure"), "{cause}");
    assert!(!remembered(&reads));

    // Reads work again: the body is analyzed and answered, and still not
    // remembered for a capture that failed once.
    pages.inject_read_failures(0);
    assert!(reads.body(0x1000, convention).is_some());
    assert!(reads.argument_reads(0x1000, convention).is_some());
    assert!(!remembered(&reads));
}

/// Answers whose callers have all been started are forgotten, and those of
/// functions without a known caller stay. The pass over them comes again
/// once a quarter as many have come to those that stayed: 10,000 answers
/// that never settle are looked at a few times each, not once per call.
#[test]
fn settled_signatures_are_forgotten_in_time_proportional_to_their_number() {
    const KEPT: usize = 100;
    let reads = StoredReads::new(PathBuf::from("unused"), "unused".to_owned());
    let profile: ProfileId = 1;
    // Every fourth function settles, once 50 later ones have come.
    let settles = |entry: u64| entry.is_multiple_of(4);
    let mut looked_at = 0;
    let mut most = 0;
    for entry in 0..10_000 {
        reads.publish_signature(entry, &[profile], None);
        reads.forget_signatures(KEPT, |known| {
            looked_at += 1;
            settles(known) && known + 50 <= entry
        });
        most = most.max(reads.signatures.lock().unwrap().len());
        if entry < KEPT as u64 {
            assert_eq!(looked_at, 0, "a small reader keeps every answer");
        }
    }
    assert!(looked_at < 10 * 10_000, "{looked_at} looks");
    // Past those that stay, a quarter of them and the 50 not settled yet.
    assert!(most <= 7_500 * 5 / 4 + 50, "{most} answers held");
    for entry in 0..10_000 {
        assert!(reads.knows_signature(entry, profile) || settles(entry));
    }
    assert!(!reads.knows_signature(0, profile));
}

/// A caller under another profile takes the answer that is there under the
/// profile which the graph of the callee selects, and leaves its own there.
#[test]
fn a_signature_is_read_once_for_each_profile_the_callee_selects() {
    use crate::{
        decompile::{calls::NoCallees, profile},
        strings::fixtures,
    };
    // mov dword ptr [rdi], 1; ret
    let code = [0xc7, 0x07, 1, 0, 0, 0, 0xc3];
    let scratch = fixtures::Scratch::new("signature-by-selection");
    let path = fixtures::write(&scratch.0, &fixtures::elf64_code(&code));
    let image = || Image::open(&path).unwrap();
    let asked = profile::callee_reader(profile::current());
    let analysis = signature_analysis_profile(&image(), asked);
    let graph = crate::analysis::analyze_function_with_profile(
        &image(),
        0x1000,
        SIGNATURE_LIMITS,
        analysis,
        None,
    )
    .unwrap();
    let selected = profile::for_graph_with_callees(asked, &graph, &NoCallees);
    assert_ne!(selected.id, asked.id);
    let again = profile::for_graph_with_callees(selected, &graph, &NoCallees);
    assert_eq!(again.id, selected.id);

    let read = StoredReads::of_image(image());
    let answer = read.body_signature(0x1000, asked, &NoCallees);
    let answer = answer.expect("the body has a signature");
    let same = read.body_signature(0x1000, selected, &NoCallees).unwrap();
    assert!(Arc::ptr_eq(&answer, &same));

    let reads = StoredReads::of_image(image());
    reads.publish_signature(0x1000, &[selected.id], Some(answer.clone()));
    assert!(!reads.knows_signature(0x1000, asked.id));
    let same = reads.body_signature(0x1000, asked, &NoCallees).unwrap();
    assert!(Arc::ptr_eq(&answer, &same));
    assert!(reads.knows_signature(0x1000, asked.id));
}

#[test]
fn arm32_tail_evidence_matches_the_v134_fallback_with_or_without_user_entries() {
    use crate::annotations::{Source, tools::Writer};
    use crate::function_definitions::{self, Requested};
    use crate::function_index::{self, Stored};
    use crate::onecall::Session;
    use crate::strings::{fixtures, import_fixture};

    let bytes = include_bytes!("../../tests/fixtures/arm32_modes/cortex-a-branches.elf");
    let scratch = fixtures::Scratch::new("arm32-tail-index");
    let root = &scratch.0;
    let id = import_fixture(root, bytes);
    let open = || {
        Ok((
            crate::store::open_snapshot(root, &id)?,
            crate::lookup::open_image_in_store(root, &id)?,
        ))
    };
    let (snapshot, opened) = open().unwrap();
    let crate::lookup::OpenedImage::Image(image) = opened else {
        panic!("expected a native ELF image");
    };
    assert!(matches!(
        function_index::load(root, &id).unwrap(),
        Stored::Absent
    ));
    let read = || StoredReads::new(root.clone(), id.clone());
    let fallback = read().read_arm32_tail_entries().unwrap();
    assert!(fallback.contains(&(0x10074, ArmMode::Arm)));
    assert!(fallback.contains(&(0x10094, ArmMode::Thumb)));
    assert!(!fallback.iter().any(|(address, _)| *address == 0x1008c));

    let cached = function_index::build(root, &id, &snapshot, &image).unwrap();
    assert!(cached.is_arm32_tail_evidence_index());
    assert_eq!(read().read_arm32_tail_entries().unwrap(), fallback);

    let session = Session::new(root, &id, &open);
    function_definitions::define(
        &session,
        &[Requested {
            address: "0x1008c".to_owned(),
            name: Some("unrelated_user_entry".to_owned()),
        }],
        false,
        &Writer {
            by: Source::User,
            ..Default::default()
        },
    )
    .unwrap();
    let with_user = function_index::build(root, &id, &snapshot, &image).unwrap();
    assert!(with_user.header.user_definitions.is_some());
    assert!(with_user.at_entry(0x1008c).is_some());
    assert!(!with_user.is_arm32_tail_evidence_index());
    assert_eq!(read().read_arm32_tail_entries().unwrap(), fallback);

    let reads = read();
    let token = super::super::cancel::CancelToken::new();
    token.cancel();
    assert!(!super::super::cancel::scoped(Some(token.id()), || {
        reads.discovered_arm32_tail_entry(0x10094, ArmMode::Thumb)
    }));
    assert!(reads.arm32_tail_entries.lock().unwrap().is_none());
    assert!(reads.discovered_arm32_tail_entry(0x10094, ArmMode::Thumb));
}

#[test]
fn arm32_tail_evidence_is_never_cached_after_a_failed_capture_read() {
    use crate::strings::fixtures;
    use sha2::{Digest, Sha256};

    let bytes = include_bytes!("../../tests/fixtures/arm32_modes/cortex-a-branches.elf");
    let scratch = fixtures::Scratch::new("arm32-tail-capture");
    let path = scratch.0.join("input.elf");
    std::fs::write(&path, bytes).unwrap();
    let pages = crate::image::input::PagedSnapshot::capture(
        std::fs::File::open(&path).unwrap(),
        bytes.len() as u64,
        &format!("{:x}", Sha256::digest(bytes)),
        16,
    )
    .unwrap();
    let handle = Image::open_paged_snapshot(&path, Arc::clone(&pages)).unwrap();
    let mut reads = StoredReads::new(scratch.0.clone(), "unused".to_owned());
    reads.use_owned_snapshot(handle.owned_snapshot().unwrap());
    assert!(reads.image().is_some());
    pages.forget_resident_pages();
    pages.inject_read_failures(usize::MAX);
    assert!(!reads.discovered_arm32_tail_entry(0x10094, ArmMode::Thumb));
    assert!(handle.capture_failure().is_some());
    assert!(reads.arm32_tail_entries.lock().unwrap().is_none());
}

/// An exact empty answer needs every body on the way to be exact: one
/// that only hands its registers on to a function reading none of them
/// reads none; an inexact body anywhere leaves no exact answer.
#[test]
fn exact_reads_follow_only_exact_bodies() {
    let body = |direct: u32, forwarded: Vec<(u64, u32)>, exact: bool| BodyReads {
        direct,
        forwarded,
        exact,
        ..BodyReads::default()
    };
    let table = |inexact: u64| {
        move |address: u64| {
            Some(match address {
                // Hands r1 and r2 to 2 and r0 to 3.
                1 => body(0, vec![(2, 0b0110), (3, 0b0001)], inexact != 1),
                // Reads nothing and hands r1 back to 1 (a cycle).
                2 => body(0, vec![(1, 0b0010)], inexact != 2),
                3 => body(0, Vec::new(), inexact != 3),
                _ => return None,
            })
        }
    };
    assert_eq!(resolve_exact_reads(1, table(0)), Some(0));
    for inexact in [1, 2, 3] {
        assert_eq!(resolve_exact_reads(1, table(inexact)), None, "{inexact}");
    }
    // A read anywhere on the chain is in the answer.
    let reads_r2 = |address: u64| {
        Some(match address {
            1 => body(0, vec![(2, 0b0110)], true),
            _ => body(0b0100, Vec::new(), true),
        })
    };
    assert_eq!(resolve_exact_reads(1, reads_r2), Some(0b0100));
    // A destination without an answer leaves none.
    let missing = |address: u64| (address == 1).then(|| body(0, vec![(9, 1)], true));
    assert_eq!(resolve_exact_reads(1, missing), None);
}

/// A reader keeps one answer of a function once for every profile it
/// answers under, and answers each profile as a map by entry and profile
/// would: the first answer a profile gets is kept, a profile without one
/// has none, and a profile past the bits is kept by its id.
#[test]
fn signatures_keep_one_answer_for_the_profiles_it_answers() {
    let signature = |name: &str| {
        Some(Arc::new(BodySignature {
            name: name.to_owned(),
            params: Vec::new(),
            returns: BodyReturn::Void,
        }))
    };
    let mut signatures = Signatures::default();
    let (a, b, c) = (signature("a"), signature("b"), None);
    // One answer under profiles 10 and 11 (bits 1 and 2), and one under a
    // profile past the bits.
    signatures.insert(
        0x1000,
        &[(10, Some(1 << 1)), (11, Some(1 << 2)), (99, None)],
        &a,
    );
    assert_eq!(signatures.by_entry[&0x1000].len(), 1);
    for (profile, bit) in [(10, Some(1 << 1)), (11, Some(1 << 2)), (99, None)] {
        let held = signatures.get(0x1000, profile, bit).unwrap();
        assert!(Arc::ptr_eq(held.as_ref().unwrap(), a.as_ref().unwrap()));
    }
    // A profile with no answer has none, at this entry or another.
    assert!(signatures.get(0x1000, 12, Some(1 << 3)).is_none());
    assert!(signatures.get(0x2000, 10, Some(1 << 1)).is_none());
    // The first answer a profile got is kept; a new profile takes the new
    // answer, and the same answer again joins the record that holds it.
    signatures.insert(0x1000, &[(10, Some(1 << 1)), (12, Some(1 << 3))], &b);
    let held = signatures.get(0x1000, 10, Some(1 << 1)).unwrap();
    assert!(Arc::ptr_eq(held.as_ref().unwrap(), a.as_ref().unwrap()));
    let held = signatures.get(0x1000, 12, Some(1 << 3)).unwrap();
    assert!(Arc::ptr_eq(held.as_ref().unwrap(), b.as_ref().unwrap()));
    signatures.insert(0x1000, &[(13, Some(1 << 4))], &a);
    assert_eq!(signatures.by_entry[&0x1000].len(), 2);
    // "No signature" is an answer too, kept once.
    signatures.insert(0x3000, &[(10, Some(1 << 1))], &c);
    signatures.insert(0x3000, &[(11, Some(1 << 2))], &c);
    assert_eq!(signatures.by_entry[&0x3000].len(), 1);
    assert_eq!(signatures.get(0x3000, 11, Some(1 << 2)), Some(&None));
    assert_eq!(signatures.len(), 3);
}

/// A reader keeps the answers read under a sweep plan's analyzer apart from
/// those of one-function commands (`Current`): a process that ran both, or
/// sweeps of plans with different analyzers, never hands one's answer to
/// the other. A plan that analyzes under `Current` shares the commands'.
#[test]
fn signatures_read_under_a_plans_analyzer_are_kept_apart() {
    use crate::analysis::AnalysisProfile;
    let latest = super::super::profile::current().id;
    let before = super::super::profile::before_current_signature_reads().id;
    assert_eq!(signature_partition(latest), None);
    {
        let _plan = plan_analysis(AnalysisProfile::PreShiftedDispatch);
        let shifted = signature_partition(latest);
        assert!(shifted.is_some());
        // Profiles before the layer read with the pinned analyzer anyway.
        assert_eq!(signature_partition(before), None);
        {
            let _other = plan_analysis(AnalysisProfile::PrePeTolerantDirectory);
            assert!(signature_partition(latest).is_some());
            assert_ne!(signature_partition(latest), shifted);
        }
        assert_eq!(signature_partition(latest), shifted);
        let _current = plan_analysis(AnalysisProfile::Current);
        assert_eq!(signature_partition(latest), None);
    }
    assert_eq!(signature_partition(latest), None);
}

/// What a callee does with R1 is read with the analyzer of the plan that
/// asks, and `Current` outside a sweep, and one answer never stands for the
/// other. `mcount` never writes R1. The analyzer before the APCS frames does
/// not follow its return, so a plan with that analyzer cannot settle it.
#[test]
fn a_plan_reads_the_second_result_register_with_its_own_analyzer() {
    use crate::analysis::AnalysisProfile;
    let bytes = include_bytes!("../../tests/fixtures/arm32_apcs/idiom.elf");
    let image =
        || Image::open_snapshot_bytes("idiom.elf".as_ref(), bytes.as_slice().into()).unwrap();
    // By the reference disassembly next to the file.
    const MCOUNT: u64 = 0x10000;
    let ask = |reads: &StoredReads| {
        let start = (MCOUNT, ArmMode::Arm);
        let answer = reads.second_register(start, CallConvention::Aapcs32);
        answer.map(|answer| answer.after)
    };
    let old = || plan_analysis(AnalysisProfile::PreArm32ApcsFrames);

    let reads = StoredReads::of_image(image());
    assert_eq!(ask(&reads), Some(AfterCall::Kept));
    {
        let _plan = old();
        assert_eq!(ask(&reads), Some(AfterCall::Unsettled));
        let _current = plan_analysis(AnalysisProfile::Current);
        assert_eq!(ask(&reads), Some(AfterCall::Kept));
    }
    // The other way round: the plan asks first.
    let reads = StoredReads::of_image(image());
    {
        let _plan = old();
        assert_eq!(ask(&reads), Some(AfterCall::Unsettled));
    }
    assert_eq!(ask(&reads), Some(AfterCall::Kept));
}

/// Whether a callee reads what its caller left in R0 is asked of the lift its
/// own text has: `add_count` reads it with `vldr` alone, which the lift that
/// arguments are counted with does not know.
#[test]
fn a_read_of_r0_by_a_vfp_load_is_seen() {
    let hard = CallConvention::Aapcs32Vfp;
    for (file, mode) in [
        (
            &include_bytes!("../../tests/fixtures/second_registers/floats.arm")[..],
            ArmMode::Arm,
        ),
        (
            include_bytes!("../../tests/fixtures/second_registers/floats.thumb"),
            ArmMode::Thumb,
        ),
    ] {
        let image = Image::open_snapshot_bytes("floats".as_ref(), file.into()).unwrap();
        assert!(image.arm32_vfp_arguments());
        let symbols = image.function_symbols(1 << 10).unwrap().entries;
        let reads = StoredReads::of_image(image);
        for (name, expected) in [
            ("add_count", true),
            ("saved_unheard_of", true),
            ("halve", false),
            ("loop_add_count", false),
        ] {
            let mut symbols = symbols.values();
            let symbol = symbols.find(|symbol| symbol.name.as_deref() == Some(name));
            let start = (symbol.unwrap().address, mode);
            let answer = reads.second_register(start, hard).unwrap();
            assert_eq!(answer.first_read, expected, "{mode:?} {name}");
        }
    }
}

/// A push of R3 that only makes room is no use of it, also where a pop gives it
/// back in front of a jump to another function, unless that one takes it.
#[test]
fn a_push_for_room_is_no_use_of_the_last_register() {
    let hard = CallConvention::Aapcs32Vfp;
    let _taken = taken_reads(true);
    for (file, thumb) in [
        (
            &include_bytes!("../../tests/fixtures/made_room/room.arm")[..],
            false,
        ),
        (
            include_bytes!("../../tests/fixtures/made_room/room.thumb"),
            true,
        ),
    ] {
        let image = Image::open_snapshot_bytes("room".as_ref(), file.into()).unwrap();
        let symbols = image.function_symbols(1 << 10).unwrap().entries;
        let reads = StoredReads::of_image(image);
        for (name, uses) in [
            ("call", false),
            ("jump", false),
            ("jump_with_three", false),
            ("leave_early", false),
            ("put_back", false),
            ("takes_four", true),
            // A pop or a load has it back for a use.
            ("jump_with_four", true),
            ("read_back", true),
            // A call may take it from the stack.
            ("on_the_stack", false),
        ] {
            let mut symbols = symbols.values();
            let symbol = symbols.find(|symbol| symbol.name.as_deref() == Some(name));
            let start = symbol.unwrap().address;
            let found = reads.used_reads(start, hard);
            let context = format!("{name}, Thumb {thumb}: {found:?}");
            let found = found.unwrap_or_default();
            let used = (found.used | found.moved) & 0b1000 != 0;
            assert_eq!(used, uses, "{context}");
            let open = if name == "on_the_stack" { 0b1000 } else { 0 };
            assert_eq!(found.open, open, "{context}");
            if uses || open != 0 {
                assert_eq!(found.registers & 0b1000 != 0, uses, "{context}");
                let read = reads.argument_reads(start, hard).unwrap();
                assert!(read & 0b1000 != 0, "{context}: {read:#b}");
            }
        }
    }
}

/// A plan of an older release still counts every push of R3 as a read, whatever
/// the push is for, and whichever of the two plans asks first.
#[test]
fn an_older_plan_keeps_its_mask_of_a_pushed_register() {
    let hard = CallConvention::Aapcs32Vfp;
    for file in [
        &include_bytes!("../../tests/fixtures/made_room/room.arm")[..],
        include_bytes!("../../tests/fixtures/made_room/room.thumb"),
    ] {
        for new_first in [false, true] {
            let image = Image::open_snapshot_bytes("room".as_ref(), file.into()).unwrap();
            let symbols = image.function_symbols(1 << 10).unwrap().entries;
            let reads = StoredReads::of_image(image);
            for new in [new_first, !new_first] {
                let _layer = taken_reads(new);
                for (name, now) in [("call", 0), ("on_the_stack", 0b1000), ("read_back", 0b1000)] {
                    let mut symbols = symbols.values();
                    let symbol = symbols.find(|symbol| symbol.name.as_deref() == Some(name));
                    let found = reads.argument_reads(symbol.unwrap().address, hard);
                    let expected = if new { now } else { 0b1000 };
                    assert_eq!(found, Some(expected), "{name}, new {new}");
                }
            }
        }
    }
}

/// A hard-float caller asks under its own convention, and the lift gives the
/// calls of the callee the base one. What the callee hands on by such a call it
/// reads where the function behind does. R2 and R3 of `stop` come to a function
/// that saves them for `va_arg`, and are no arguments. Earlier profiles keep
/// the answers they had.
#[test]
fn a_hard_float_caller_sees_what_a_call_hands_on() {
    for (file, mode, earlier) in [
        (
            &include_bytes!("../../tests/fixtures/arm_float_arguments/a32-chain.elf")[..],
            ArmMode::Arm,
            [Some(1), Some(0), Some(0), Some(0b1110), Some(0), None],
        ),
        (
            include_bytes!("../../tests/fixtures/arm_float_arguments/t32-chain.elf"),
            ArmMode::Thumb,
            [1, 0b1000, 0b1000, 0b1111, 0b1000, 0b1000].map(Some),
        ),
    ] {
        let image = Image::open_snapshot_bytes("chain".as_ref(), file.into()).unwrap();
        assert!(image.arm32_vfp_arguments());
        let symbols = image.function_symbols(1 << 10).unwrap().entries;
        let start = |name: &str| {
            let mut symbols = symbols.values();
            let symbol = symbols.find(|symbol| symbol.name.as_deref() == Some(name));
            symbol.unwrap().address
        };
        let reads = StoredReads::of_image(image);
        let (hard, base) = (CallConvention::Aapcs32Vfp, CallConvention::Aapcs32);
        let asked = [
            ("triple", hard, 1),
            ("above", hard, 1),
            ("below", hard, 0),
            ("fail", hard, 0b1111),
            ("stop", hard, 1),
            ("stop", base, 1),
        ];
        for ((name, convention, now), before) in asked.into_iter().zip(earlier) {
            let ask = || reads.argument_reads(start(name), convention);
            assert_eq!(ask(), before, "{mode:?} {name}");
            let _new = taken_reads(true);
            assert_eq!(ask(), Some(now), "{mode:?} {name}");
        }
    }
}

/// A plan of an older release asks nothing of a callee's code that came with the
/// 0.2.5 outputs. A log with such an answer is refused for it, so its document
/// could not be read again.
#[test]
fn an_older_plan_asks_nothing_new_of_a_callee() {
    use crate::analysis::{AnalysisProfile, analyze_function_with_profile};
    use crate::decompile::calls::CalleeSource;
    use crate::decompile::{pipeline, profile};
    use std::cell::Cell;
    struct Asked<'a>(&'a StoredReads, Cell<usize>);
    impl CalleeSource for Asked<'_> {
        fn argument_reads(&self, address: u64, convention: CallConvention) -> Option<u32> {
            self.0.argument_reads(address, convention)
        }
        fn closed_argument_reads(&self, address: u64, convention: CallConvention) -> Option<u32> {
            self.0.closed_argument_reads(address, convention, |_| None)
        }
        fn argument_reads_at_most(&self, _: u64, _: CallConvention) -> Option<u32> {
            self.1.set(self.1.get() + 1);
            None
        }
        fn guarded_reads(&self, _: u64, _: CallConvention) -> Option<(u32, bool)> {
            self.1.set(self.1.get() + 1);
            None
        }
        fn used_reads(&self, address: u64, convention: CallConvention) -> Option<UsedReads> {
            self.1.set(self.1.get() + 1);
            self.0.used_reads(address, convention)
        }
    }
    for file in [
        &include_bytes!("../../tests/fixtures/arm_float_arguments/a32-pairs.elf")[..],
        include_bytes!("../../tests/fixtures/arm_float_arguments/s32-pairs.elf"),
        include_bytes!("../../tests/fixtures/arm_float_arguments/t32-pairs.elf"),
    ] {
        let image = Image::open_snapshot_bytes("pairs".as_ref(), file.into()).unwrap();
        let symbols = image.function_symbols(1 << 10).unwrap().entries;
        let reads = StoredReads::of_image(image);
        let image = reads.image().unwrap();
        let asked = |dispatcher| {
            let callees = Asked(&reads, Cell::new(0));
            for symbol in symbols.values() {
                let analysis = AnalysisProfile::Current;
                let start = symbol.address;
                let Ok(graph) = analyze_function_with_profile(image, start, LIMITS, analysis, None)
                else {
                    continue;
                };
                pipeline::run_with(
                    &graph,
                    &pipeline::Context::for_profile(dispatcher),
                    &callees,
                );
            }
            callees.1.get()
        };
        assert_eq!(asked(profile::before_outputs_025()), 0);
        assert_ne!(asked(profile::current()), 0);
    }
}

/// `short_name` adds R3 to its push of LR to make room, and a call in it has R3
/// set, so that the word may be an argument on the stack. That is no use of R3,
/// for a call of `short_name` or of `long_name`, which jumps there and saves LR
/// itself. No answer says that R3 is not read either, and at `short_name` one
/// has it as open. `short_name` leaves its first argument alone.
#[test]
fn a_push_of_the_return_address_shows_no_argument() {
    let file = include_bytes!("../../tests/fixtures/arm_float_arguments/t32-chain.elf");
    let image = Image::open_snapshot_bytes("chain".as_ref(), file[..].into()).unwrap();
    let symbols = image.function_symbols(1 << 10).unwrap().entries;
    let reads = StoredReads::of_image(image);
    let _new = taken_reads(true);
    let hard = CallConvention::Aapcs32Vfp;
    for (name, uses) in [("short_name", 0b110), ("long_name", 0b111)] {
        let mut symbols = symbols.values();
        let symbol = symbols.find(|symbol| symbol.name.as_deref() == Some(name));
        let start = symbol.unwrap().address;
        let used = reads.used_reads(start, hard).unwrap();
        assert_eq!(used.used & 0b1111, uses, "{name}");
        if name == "short_name" {
            assert_eq!((used.registers & 0b1111, used.open), (uses, 0b1000));
            assert_eq!(reads.argument_reads(start, hard), Some(0b1110));
        }
        let exact = reads.guarded_reads(start, hard, |_| Some(0));
        assert!(exact.is_none_or(|(_, whole)| !whole), "{name}: {exact:?}");
    }
}

/// The use of the limits is known for a body with a Thumb IT block as well:
/// where a graph fits smaller limits, an analysis under those makes the same.
#[test]
fn a_thumb_it_block_does_not_hide_the_use_of_the_limits() {
    use crate::analysis::{
        AnalysisProfile, FunctionGraph, analyze_function_tracking_limits,
        analyze_function_with_profile,
    };
    use object::{Object as _, ObjectSymbol as _};

    const FIXTURE: &[u8] = include_bytes!("../../tests/fixtures/second_registers/second.thumb");
    let image = Image::open_snapshot_bytes("second.thumb".as_ref(), FIXTURE.into()).unwrap();
    let current = AnalysisProfile::Current;
    let limits = |max_instructions| Limits {
        max_instructions,
        max_blocks: 512,
    };
    let shown = |graph: &FunctionGraph| {
        serde_json::to_string(&(&graph.blocks, graph.status, &graph.warnings)).unwrap()
    };
    let file = object::File::parse(FIXTURE).unwrap();
    let (mut conditional, mut repaired) = (0, 0);
    for symbol in file.symbols() {
        if symbol.kind() != object::SymbolKind::Text || symbol.address() == 0 {
            continue;
        }
        let entry = symbol.address() & !1;
        let (graph, used) =
            analyze_function_tracking_limits(&image, entry, limits(4096), current, None);
        let Ok(graph) = graph else { continue };
        let mut instructions = graph.blocks.iter().flat_map(|block| &block.instructions);
        if !instructions.any(|instruction| instruction.thumb_it.is_some()) {
            continue;
        }
        conditional += 1;
        let entered = |warning: &String| warning.contains("enters a Thumb IT slot");
        repaired += usize::from(graph.warnings.iter().any(entered));
        assert!(used.fits(SIGNATURE_LIMITS), "{entry:#x}");
        assert!(!used.fits(limits(1)), "{entry:#x}");
        for smaller in (1..64).map(limits).filter(|smaller| used.fits(*smaller)) {
            let again = analyze_function_with_profile(&image, entry, smaller, current, None);
            assert_eq!(shown(&again.unwrap()), shown(&graph), "{entry:#x}");
        }
    }
    // `broken`, `into_it` and the three `by_if_*`.
    assert_eq!((conditional, repaired), (5, 1));
}

/// A Thumb callee whose body holds a coprocessor word, and its caller.
///
/// `distance` of the Cortex-M fixture (0x08000040, called by the reset
/// handler as `distance(sink, 5)`) is replaced by
///
/// ```text
/// nop
/// mcr p0, #0, r0, c5, c6, #0    @ ee05 0016
/// bx  lr
/// ```
///
/// which reads R0 and writes no core register. The lift before the Thumb
/// coprocessor layer (bit 85) reads the word as a shifted-register
/// operation that writes R0 from registers that are no arguments (the
/// function prints `return 0;`), so the summary says, exactly, that the
/// body reads no argument register, and the caller passes none. Under the layer the word
/// is a coprocessor transfer the summary does not model: there is no exact
/// answer and the caller keeps the registers it sets.
#[test]
fn a_thumb_coprocessor_callee_is_summarized_under_the_layer_its_caller_has() {
    use crate::decompile::calls::CalleeSource;
    use crate::decompile::pipeline::{GraphSideInfo, build_options, native};
    use crate::decompile::profile;
    use sha2::{Digest, Sha256};

    struct Stored(StoredReads);
    impl CalleeSource for Stored {
        fn argument_reads(&self, address: u64, convention: CallConvention) -> Option<u32> {
            self.0.argument_reads(address, convention)
        }
        fn closed_argument_reads(&self, address: u64, convention: CallConvention) -> Option<u32> {
            self.0.closed_argument_reads(address, convention, |_| None)
        }
    }

    let mut bytes = include_bytes!("../../tests/fixtures/arm32_modes/cortex-m.elf").to_vec();
    assert_eq!(
        bytes[0x140..0x148],
        [0x40, 0x1a, 0x48, 0xbf, 0x40, 0x42, 0x70, 0x47]
    );
    bytes[0x140..0x148].copy_from_slice(&[0x00, 0xbf, 0x05, 0xee, 0x16, 0x00, 0x70, 0x47]);
    let scratch = crate::strings::fixtures::Scratch::new("thumb-coprocessor-callee");
    let path = scratch.0.join("callee.elf");
    std::fs::write(&path, &bytes).unwrap();
    let pages = crate::image::input::PagedSnapshot::capture(
        std::fs::File::open(&path).unwrap(),
        bytes.len() as u64,
        &format!("{:x}", Sha256::digest(&bytes)),
        16,
    )
    .unwrap();
    let image = Image::open_paged_snapshot(&path, pages).unwrap();
    const CALLER: u64 = 0x0800_0010;
    const CALLEE: u64 = 0x0800_0040;
    let convention = CallConvention::Aapcs32;

    // The shared summary keeps both lifts: the earlier one's answer, which
    // is wrong, and the one under the layer.
    let summary = analyze(&image, CALLEE, convention).unwrap();
    assert_eq!((summary.direct, summary.exact), (0, true));
    let layered = summary.thumb_coprocessors.as_deref().unwrap();
    assert_eq!((layered.direct, layered.exact), (0, false));
    assert_eq!(layered.thumb_coprocessors, None);
    // A body without such a word has one answer.
    let scale = analyze(&image, 0x0800_0038, convention).unwrap();
    assert_eq!((scale.direct, scale.exact), (1, true));
    assert_eq!(scale.thumb_coprocessors, None);

    let mut reads = StoredReads::new(scratch.0.clone(), "unused".to_owned());
    reads.use_owned_snapshot(image.owned_snapshot().expect("a verified capture"));
    let callees = Stored(reads);
    let text = |entry: u64, dispatcher: &'static profile::SemanticProfile| {
        let graph = crate::analysis::analyze_function_with_profile(
            &image,
            entry,
            LIMITS,
            crate::analysis::AnalysisProfile::Current,
            None,
        )
        .unwrap();
        let profile = profile::for_graph(dispatcher, &graph);
        assert_eq!(
            profile.has_thumb_coprocessors(),
            dispatcher.has_thumb_coprocessors()
        );
        let ir = crate::ir::lift_function_for_profile(&graph, profile);
        let side = GraphSideInfo::for_semantics(&graph, profile, &callees);
        let output = native(ir, side, profile, &build_options(profile), &callees);
        assert_eq!(
            output.decompilation.status,
            crate::decompile::DecompilationStatus::Complete
        );
        output.decompilation.text()
    };
    let before = profile::before_thumb_coprocessors();
    let now = profile::current();

    // Before the layer, both from the one shared cache and in either order:
    // the caller drops the argument the callee reads.
    for _ in 0..2 {
        let old = text(CALLER, before);
        assert!(old.contains("g_20000000 = sub_8000040();"), "{old}");
        let new = text(CALLER, now);
        assert!(
            new.contains("g_20000000 = sub_8000040(g_20000000, 5) /* arguments inferred */;"),
            "{new}"
        );
        // The other callee, which has no such word, is answered alike.
        for text in [&old, &new] {
            assert!(
                text.contains("g_20000000 = sub_8000038(g_20000000) /* arguments inferred */;"),
                "{text}"
            );
        }
    }
    // The scope ends with the decompilation that opened it.
    assert_eq!(callees.0.argument_reads(CALLEE, convention), Some(0));
    {
        let _layer = thumb_coprocessor_reads(true);
        assert_eq!(callees.0.argument_reads(CALLEE, convention), None);
        assert_eq!(callees.0.argument_reads(0x0800_0038, convention), Some(1));
        assert_eq!(
            callees
                .0
                .closed_argument_reads(CALLEE, convention, |_| None),
            None
        );
        {
            let _earlier = thumb_coprocessor_reads(false);
            assert_eq!(callees.0.argument_reads(CALLEE, convention), Some(0));
        }
        assert_eq!(callees.0.argument_reads(CALLEE, convention), None);
    }
    assert_eq!(callees.0.argument_reads(CALLEE, convention), Some(0));
    assert_eq!(
        callees
            .0
            .closed_argument_reads(CALLEE, convention, |_| None),
        Some(0)
    );

    // What the callee prints on its own, under each.
    let old = text(CALLEE, before);
    assert!(
        old.contains("uint32_t sub_8000040() {\n    return 0;"),
        "{old}"
    );
    let new = text(CALLEE, now);
    assert!(new.contains("__arm_mcr(0, 0, arm_r0, 5, 6, 0);"), "{new}");

    // The callee evidence a plan records is named apart under the layer.
    assert_ne!(
        crate::decompile::callees::source_digest_for_profile(now.id),
        crate::decompile::callees::source_digest_for_profile(before.id)
    );
}

/// Which functions of a compiled file take or return a floating-point value
/// (`tests/fixtures/float_calls/handed.c`). The answer is the same whichever
/// function is asked first, and a function that only hands its parameters on
/// passes what the last one takes. An import answers by its declaration.
#[test]
fn a_function_that_hands_floats_on_passes_them() {
    let sysv = CallConvention::SysvAmd64;
    let cases = [
        ("sum", true),
        ("scale", true),
        ("through", true),
        ("own_through", true),
        ("raised", true),
        ("own_raised", true),
        ("nested", true),
        ("ints", false),
        ("plain", false),
    ];
    for bytes in [
        &include_bytes!("../../tests/fixtures/float_calls/handed-O0.so")[..],
        include_bytes!("../../tests/fixtures/float_calls/handed-O2.so"),
    ] {
        let open = || Image::open_snapshot_bytes("handed.so".as_ref(), bytes.into()).unwrap();
        let symbols = open().function_symbols(1 << 10).unwrap();
        let address = |name: &str| {
            symbols
                .entries
                .values()
                .find(|symbol| symbol.name.as_deref() == Some(name))
                .unwrap_or_else(|| panic!("{name}"))
                .address
        };
        // Both imports of the file take two numbers.
        let image = open();
        let declared = |stub: u64| {
            crate::analysis::import_stub_slot(&image, stub)?;
            Some(crate::decompile::arm_vectors::Reads {
                read: 0b11,
                double: 0b11,
                ..Default::default()
            })
        };
        for reversed in [false, true] {
            let reads = StoredReads::of_image(open());
            let mut order = cases.to_vec();
            if reversed {
                order.reverse();
            }
            for (name, expected) in order {
                let found = reads.passes_floats(address(name), sysv, &mut |stub| declared(stub));
                assert_eq!(found, expected, "{name}, reversed: {reversed}");
            }
            let other = CallConvention::MicrosoftX64;
            assert!(!reads.passes_floats(address("sum"), other, &mut |_| None));
        }
        // Without a declaration nothing says what the import takes; the one
        // number that comes back says that `own_raised` returns one.
        let reads = StoredReads::of_image(open());
        let raised = reads
            .vector_argument_reads(address("raised"), sysv, &mut |_| None)
            .unwrap();
        assert!(raised.read != 0 || raised.open != 0, "{raised:?}");
        assert!(reads.passes_floats(address("own_raised"), sysv, &mut |_| None));
    }
}

/// Which functions of a call cycle pass a floating-point value
/// (`tests/fixtures/float_calls/cycle.s`) does not depend on what was asked
/// before, nor on the number of threads that ask. `pick` hands its argument on
/// to `many` and to `store`, which takes it; `many` calls so many others that
/// the reads of `pick` as a whole end in front of `store`.
#[test]
fn a_call_cycle_passes_floats_whatever_was_asked_first() {
    const FILE: &[u8] = include_bytes!("../../tests/fixtures/float_calls/cycle.so");
    const SYSV: CallConvention = CallConvention::SysvAmd64;
    fn passes(reads: &StoredReads, at: u64) -> bool {
        reads.passes_floats(at, SYSV, &mut |_| None)
    }
    fn whole(reads: &StoredReads, at: u64) -> bool {
        let reads = reads.vector_argument_reads(at, SYSV, &mut |_| None);
        reads.unwrap().passes()
    }
    let open = || Image::open_snapshot_bytes("cycle.so".as_ref(), FILE.into()).unwrap();
    let symbols = open().function_symbols(1 << 10).unwrap();
    let address = |name: &str| {
        let mut all = symbols.entries.values();
        let found = all.find(|symbol| symbol.name.as_deref() == Some(name));
        found.unwrap_or_else(|| panic!("{name}")).address
    };
    let names = [
        "alone", "beside", "behind", "pick", "many", "store", "step_0",
    ];
    let entries = names.map(address);
    let expected = [true, false, true, true, false, true, false];
    for (&entry, expected) in entries.iter().zip(expected) {
        assert_eq!(
            passes(&StoredReads::of_image(open()), entry),
            expected,
            "0x{entry:x}"
        );
    }
    assert!(!whole(&StoredReads::of_image(open()), address("pick")));
    for first in 0..entries.len() {
        let questions: [fn(&StoredReads, u64) -> bool; 2] = [passes, whole];
        for asked in questions {
            let reads = StoredReads::of_image(open());
            asked(&reads, entries[first]);
            for step in 1..=entries.len() {
                let at = (first + step) % entries.len();
                assert_eq!(
                    passes(&reads, entries[at]),
                    expected[at],
                    "{} behind {}",
                    names[at],
                    names[first]
                );
            }
        }
        for threads in [2, 3, 8] {
            let reads = StoredReads::of_image(open());
            std::thread::scope(|scope| {
                for thread in 0..threads {
                    let (reads, entries) = (&reads, &entries);
                    scope.spawn(move || {
                        for step in 0..entries.len() {
                            let at = (first + thread * 3 + step) % entries.len();
                            if step % 2 == 1 {
                                whole(reads, entries[at]);
                            }
                            assert_eq!(passes(reads, entries[at]), expected[at], "{}", names[at]);
                        }
                    });
                }
            });
        }
    }
}

/// The graph of a callee that is only lifted is the whole one without its
/// text and the notes on its own callees.
#[test]
fn a_callee_that_is_only_lifted_has_the_same_graph_without_text() {
    use crate::callee_effects::{
        CALLEE_OVERWRITES_PRESERVED_WARNING_PREFIX, CALLEE_PRESERVES_WARNING_PREFIX,
        CALLEE_WRITES_WARNING_PREFIX,
    };
    let notes = [
        CALLEE_PRESERVES_WARNING_PREFIX,
        CALLEE_WRITES_WARNING_PREFIX,
        CALLEE_OVERWRITES_PRESERVED_WARNING_PREFIX,
        crate::analysis::SLOT_CALL_WARNING_PREFIX,
    ];
    let files: [(&str, &[u8]); 10] = [
        (
            "ELF i386",
            include_bytes!("../../tests/fixtures/result_table/i386"),
        ),
        (
            "ELF x86-64",
            include_bytes!("../../tests/fixtures/classes/hier-gcc-O2"),
        ),
        (
            "ELF x86-64, linked with stubs",
            include_bytes!("../../tests/fixtures/elf_plt/libplt-gcc-O2.x64.so"),
        ),
        (
            "ELF AArch64",
            include_bytes!("../../tests/fixtures/noreturn/cycles-clang-O1.a64"),
        ),
        (
            "ELF ARM32",
            include_bytes!("../../tests/fixtures/arm32_apcs/apcs-O2.elf"),
        ),
        (
            "Mach-O AArch64",
            include_bytes!("../../tests/fixtures/macho_catch/lld-arm64-catch"),
        ),
        (
            "Mach-O x86-64",
            include_bytes!("../../tests/fixtures/macho_scalar/stack.macho"),
        ),
        (
            "PE x86-64",
            include_bytes!("../../tests/fixtures/classes/hier-msvc-O0.exe"),
        ),
        (
            "PE x86-64 of GCC",
            include_bytes!("../../tests/fixtures/classes/hier-mingw-O2.exe"),
        ),
        (
            "PE i386",
            include_bytes!("../../tests/fixtures/classes/hier-msvc-i686-O2.exe"),
        ),
    ];
    let schema = super::super::profile::profile(super::super::profile::NATIVE_HIR_PROFILE)
        .unwrap()
        .ir_schema;
    // The one the reads are found with, that of `callee_effects` and that of
    // the i386 summaries.
    let profiles = |image: &Image| {
        [
            pinned_analysis_profile(image),
            crate::analysis::AnalysisProfile::PreFunctionBounds,
            crate::analysis::AnalysisProfile::PreXbeKernelImports,
        ]
    };
    let (mut without_text, mut without_notes) = (0, 0);
    let (mut found, mut closed, mut summaries) = (0, 0, 0);
    for (name, bytes) in files {
        let image = Image::open_snapshot_bytes("program".as_ref(), bytes.into()).unwrap();
        let convention = match (image.info.format.as_str(), image.info.architecture.as_str()) {
            ("pe", "x86_64") => CallConvention::MicrosoftX64,
            (_, "x86_64") => CallConvention::SysvAmd64,
            (_, "aarch64") => CallConvention::Aapcs64,
            _ => CallConvention::Aapcs32,
        };
        let mut work: Vec<u64> = image.info.entry.into_iter().collect();
        work.extend(image.exported_entries(1 << 12).unwrap_or_default());
        if let Ok(symbols) = image.function_symbols(1 << 12) {
            work.extend(symbols.entries.into_values().map(|symbol| symbol.address));
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut functions = 0;
        while let Some(entry) = work.pop() {
            if seen.len() == 300 || !seen.insert(entry) {
                continue;
            }
            // Everything a caller is told of the function's code, and what is
            // kept of it, from both graphs.
            let answers = || {
                (
                    analyze(&image, entry, convention),
                    analyze_pair(&image, entry, convention, false),
                    analyze_pair(&image, entry, convention, true),
                    crate::callee_effects::summarize_uncached(&image, entry),
                )
            };
            let code = answers();
            crate::analysis::WHOLE_CALLEES.set(true);
            let whole = answers();
            crate::analysis::WHOLE_CALLEES.set(false);
            assert_eq!(whole, code, "{name} {entry:#x}");
            found += usize::from(code.0.is_some());
            closed += usize::from(code.1.1.is_some());
            summaries += usize::from(code.3.0 != Default::default());
            for (which, profile) in profiles(&image).into_iter().enumerate() {
                let whole = crate::analysis::analyze_function_with_profile(
                    &image, entry, LIMITS, profile, None,
                );
                let code = crate::analysis::analyze_callee_code(&image, entry, LIMITS, profile);
                let (Ok(mut whole), Ok(mut code)) = (whole, code) else {
                    continue;
                };
                let lifted = code.to_lift().clone();
                if let Some(block) = code.only_block() {
                    let texts = |block: &crate::analysis::Block| -> Vec<String> {
                        let records = block.instructions.iter();
                        records.map(|record| record.text.clone()).collect()
                    };
                    let shown = texts(&whole.blocks[0]);
                    assert_eq!(shown, texts(block), "{name} {entry:#x} {which}");
                }
                let mut code = lifted;
                functions += 1;
                work.extend(&whole.call_targets);
                let place = format!("{name} {entry:#x} {which}");
                let lift = |graph| {
                    let ir = crate::ir::lift_function_for_schema(graph, schema);
                    serde_json::to_value(ir).unwrap()
                };
                assert_eq!(lift(&whole), lift(&code), "{place}");
                let before = whole.warnings.len();
                whole
                    .warnings
                    .retain(|warning| !notes.iter().any(|note| warning.starts_with(note)));
                without_notes += before - whole.warnings.len();
                for graph in [&mut whole, &mut code] {
                    let blocks = graph.blocks.iter_mut();
                    for record in blocks.flat_map(|block| &mut block.instructions) {
                        without_text += usize::from(record.text.is_empty());
                        record.text.clear();
                    }
                }
                assert_eq!(
                    serde_json::to_value(&whole).unwrap(),
                    serde_json::to_value(&code).unwrap(),
                    "{place}"
                );
            }
        }
        assert!(functions > 1, "{name}: {functions}");
    }
    assert!(
        without_text > 500 && without_notes > 5,
        "{without_text} {without_notes}"
    );
    assert!(
        found > 50 && closed > 20 && summaries > 20,
        "{found} {closed} {summaries}"
    );
}

/// The PLT entries of GNU ld and LLD, far slots and the change from Thumb
/// included; the header of the table and an ordinary jump are none.
#[test]
fn arm32_plt_entries_are_recognised() {
    let code =
        |words: &[u32]| -> Vec<u8> { words.iter().flat_map(|word| word.to_le_bytes()).collect() };
    let near = [0xe28f_c600, 0xe28c_ca01, 0xe5bc_fba4];
    for words in [
        &near[..],
        &[0x46c0_4778, near[0], near[1], near[2]],
        &[0xe7fd_4778, near[0], near[1], near[2]],
        &[0xe28f_c200, 0xe28c_c600, 0xe28c_ca01, 0xe5bc_fba4],
        &[0xe59f_c004, 0xe08c_c00f, 0xe59c_f000, 0x0000_1ba0],
    ] {
        assert!(super::is_arm32_plt_code(&code(words)), "{words:x?}");
    }
    for words in [
        &[0xe52d_e004, 0xe59f_e004, 0xe08f_e00e, 0xe5be_f008][..],
        &[near[0], near[2]],
        &near[..2],
        &[0xe59c_f000],
        &[],
    ] {
        assert!(!super::is_arm32_plt_code(&code(words)), "{words:x?}");
    }
}

/// `file`, a linked ARM ELF, with a dynamic relocation of `kind` at `word` in
/// the place of its build attributes, which say nothing the tests ask.
fn relocated(file: &[u8], word: u32, kind: u32) -> Vec<u8> {
    let u32_at = |at: usize| u32::from_le_bytes(file[at..at + 4].try_into().unwrap());
    let sections = u32_at(0x20) as usize;
    let count = usize::from(u16::from_le_bytes([file[0x30], file[0x31]]));
    // `SHT_ARM_ATTRIBUTES`.
    let attributes = (0..count)
        .map(|index| sections + 40 * index)
        .find(|&header| u32_at(header + 4) == 0x7000_0003)
        .unwrap();
    let rows = u32_at(attributes + 16) as usize;
    assert!(u32_at(attributes + 20) >= 8);
    let mut changed = file.to_vec();
    let mut put = |at: usize, value: u32| {
        changed[at..at + 4].copy_from_slice(&value.to_le_bytes());
    };
    // Type, flags, size and size of a row: `SHT_REL`, `SHF_ALLOC`.
    for (field, value) in [(4, 9), (8, 2), (20, 8), (36, 8)] {
        put(attributes + field, value);
    }
    put(rows, word);
    put(rows + 4, kind);
    changed
}

/// A function that ends with a jump into a linker's stub is known as far as
/// the stub is: its constant has to be the one the program reads, and to lead
/// to a function that the file names or calls.
#[test]
fn a_jump_into_a_stub_is_known_where_the_stub_leads_to_a_function() {
    // `a_jumps_t` is `b` to `ldr pc, [pc, #-4]` with the address of `t_keeps`.
    const A_JUMPS_T: u32 = 0x1010c;
    const STUB: u32 = 0x10130;
    let words = |first: u32, second: u32| [first.to_le_bytes(), second.to_le_bytes()].concat();
    for file in [
        &include_bytes!("../../tests/fixtures/second_registers/modes")[..],
        include_bytes!("../../tests/fixtures/second_registers/modes.stripped"),
    ] {
        let stub = words(0xe51f_f004, 0x100e9);
        let at = file.windows(8).position(|bytes| bytes == stub).unwrap();
        let ask = |start: u32, bytes: &[u8]| {
            let image = Image::open_snapshot_bytes("modes".as_ref(), bytes.into()).unwrap();
            let start = (u64::from(start), ArmMode::Arm);
            let answer =
                StoredReads::of_image(image).second_register(start, CallConvention::Aapcs32);
            answer.map(|answer| answer.after)
        };
        assert_eq!(ask(A_JUMPS_T, file), Some(AfterCall::Kept));
        for changed in [
            // The `bx lr` of `t_keeps`: no function starts there.
            words(0xe51f_f004, 0x100eb),
            // `ldr pc, [ip]`: no stub that is known.
            words(0xe59c_f000, 0x100e9),
        ] {
            let mut bytes = file.to_vec();
            bytes[at..at + 8].copy_from_slice(&changed);
            assert_eq!(
                ask(A_JUMPS_T, &bytes),
                Some(AfterCall::Unsettled),
                "{changed:x?}"
            );
        }
        // The loader puts the address of a symbol there (`R_ARM_ABS32`), or
        // the one that is there and the load address (`R_ARM_RELATIVE`).
        for (kind, expected) in [(2, AfterCall::Unsettled), (23, AfterCall::Kept)] {
            let bytes = relocated(file, STUB + 4, kind);
            for start in [A_JUMPS_T, STUB] {
                assert_eq!(ask(start, &bytes), Some(expected), "{kind} {start:#x}");
            }
        }
    }
}

/// The image keeps the answers about its x86-64 stubs in fewer places than
/// there are stubs here, and none stands for another target.
#[test]
fn a_kept_stub_slot_is_the_one_of_its_target() {
    use crate::analysis::import_stub_slot;
    // jmp qword ptr [rip+distance]; nop
    let stubs = 6000u32;
    let mut code = Vec::new();
    for number in 0..stubs {
        code.extend([0xff, 0x25]);
        code.extend((16 * number).to_le_bytes());
        code.extend([0x66, 0x90]);
    }
    let image = crate::decompile::float_look::tests::program(&code, 62, &[]);
    for _ in 0..2 {
        for number in 0..u64::from(stubs) {
            let at = 0x1000 + 8 * number;
            assert_eq!(import_stub_slot(&image, at), Some(at + 6 + 16 * number));
            assert_eq!(import_stub_slot(&image, at), Some(at + 6 + 16 * number));
            assert_eq!(import_stub_slot(&image, at + 6), None);
        }
    }
    let behind = 0x1000 + 8 * u64::from(stubs);
    assert_eq!(import_stub_slot(&image, behind), None);
    assert_eq!(import_stub_slot(&image, u64::MAX), None);
}

/// The stubs of a library's own functions, and the definitions behind them.
type OwnStubs = Vec<(u64, crate::image::ElfSlotDefinition)>;

/// The two libraries of `fixtures/stub_reads`, and [`OwnStubs`] of each.
fn stub_libraries() -> [(Image, CallConvention, OwnStubs); 2] {
    let files: [(&[u8], CallConvention); 2] = [
        (
            include_bytes!("../../tests/fixtures/stub_reads/x86_64.so"),
            CallConvention::SysvAmd64,
        ),
        (
            include_bytes!("../../tests/fixtures/stub_reads/aarch64.so"),
            CallConvention::Aapcs64,
        ),
    ];
    files.map(|(bytes, convention)| {
        let image = Image::open_snapshot_bytes("stubs".as_ref(), bytes.into()).unwrap();
        let own = |stub| {
            Some((
                stub,
                crate::analysis::plt_own_definition(&image, stub)?.clone(),
            ))
        };
        let stubs = (0..0x2000).step_by(16).filter_map(own).collect();
        (image, convention, stubs)
    })
}

/// A library calls its own functions through stubs. With the 0.2.7 outputs a
/// stub is asked like the function behind it, also where a function hands its
/// arguments on to one. The code of an IFUNC chooses a function and is not it, a
/// weak function is there to be replaced, and one with a variable argument list
/// does not show all that it is given. That a stub reads nothing more is not said:
/// another file can bring the function.
#[test]
fn the_function_behind_a_stub_says_what_the_stub_reads() {
    let _taken = taken_reads(true);
    for (image, convention, stubs) in stub_libraries() {
        let reads = StoredReads::of_image(image);
        let ask = |entry| {
            let closed = reads.closed_argument_reads(entry, convention, |_| None);
            let last = reads.reads_argument_from(entry, convention, 1);
            (reads.argument_reads(entry, convention), closed, last)
        };
        for name in [
            "ignores", "warns", "turns", "solves", "chosen", "weakly", "logs", "adds",
        ] {
            let found = stubs.iter().find(|(_, definition)| definition.name == name);
            let (stub, _) = found.unwrap_or_else(|| panic!("no stub of {name}"));
            let before = ask(*stub);
            assert_eq!(before.0.unwrap_or(0), 0, "{convention:?} {name}");
            assert_eq!((before.1, before.2), (None, false), "{convention:?} {name}");
            let _behind = reads_behind_stubs(true);
            let read = match (name, convention) {
                ("ignores", _) => Some((0b1, false)),
                ("warns", _) => Some((0b10, true)),
                ("turns", _) => Some((0b11, true)),
                ("solves", CallConvention::SysvAmd64) => Some((0b11_1111, true)),
                ("solves", _) => Some((0b1111_1111, true)),
                _ => None,
            };
            let Some((mask, last)) = read else {
                assert_eq!(ask(*stub), before, "{convention:?} {name}");
                continue;
            };
            assert_eq!(
                ask(*stub),
                (Some(mask), None, last),
                "{convention:?} {name}"
            );
        }
    }
}

/// The compiler keeps every register that may hold a variable argument, side by
/// side up to the last one. Where it keeps one of them alone, that one counts as
/// read, and nothing that is read is lost.
#[test]
fn a_function_with_a_variable_argument_list_keeps_the_registers_side_by_side() {
    for (image, convention, stubs) in stub_libraries() {
        let reads = StoredReads::of_image(image);
        for (name, variadic) in [
            ("logs", true),
            ("adds", true),
            ("opens", false),
            ("solves", false),
            ("takes_pair", false),
            ("takes_parts", false),
        ] {
            let (_, definition) = (stubs.iter())
                .find(|(_, definition)| definition.name == name)
                .unwrap_or_else(|| panic!("no stub of {name}"));
            let body = reads.body(definition.address, convention).unwrap();
            assert_eq!(body.variadic, variadic, "{convention:?} {name}");
            if name == "opens" {
                assert_eq!(body.direct & 0b111, 0b111, "{convention:?} {name}");
            }
        }
    }
}

/// The lift that the bodies are read with does not know `aese`, and says nothing
/// of a register behind it. What the lift of today shows is added for a caller
/// that asks a stub.
#[test]
fn a_body_with_an_unknown_instruction_is_read_with_the_lift_of_today_as_well() {
    let [_, (image, convention, stubs)] = stub_libraries();
    let (stub, definition) = (stubs.iter())
        .find(|(_, definition)| definition.name == "encrypts")
        .expect("a stub of it");
    let reads = StoredReads::of_image(image);
    let body = reads.body(definition.address, convention).unwrap();
    assert!(body.opaque);
    assert_eq!(body.direct, 0b11);
    let _behind = reads_behind_stubs(true);
    assert_eq!(reads.argument_reads(*stub, convention), Some(0b111));
    assert_eq!(
        reads.argument_reads(definition.address, convention),
        Some(0b11)
    );
}

/// What stands above the part of a register that an instruction writes is not
/// read with the part, and CPUID looks at ECX for some leaves only.
#[test]
fn the_rest_of_a_register_is_not_read_with_the_part_that_was_written() {
    let read = |code: &[u8]| {
        let image = crate::decompile::float_look::tests::program(code, 62, &[]);
        let body = analyze(&image, 0x1000, CallConvention::SysvAmd64).unwrap();
        (body.direct, body.rest)
    };
    let (load, store) = ([0x66, 0x8b, 0x0f], [0x66, 0x89, 0x4c, 0x24, 0xf8]);
    // mov cx, [rdi]; mov [rsp-8], cx; ret
    assert_eq!(
        read(&[&load[..], &store, &[0xc3]].concat()),
        (0b1001, 0b1000)
    );
    // mov cx, [rdi]; mov [rsp-8], ecx; ret
    assert_eq!(
        read(&[&load[..], &store[1..], &[0xc3]].concat()),
        (0b1001, 0)
    );
    // mov ch, [rdi]; mov [rsp-8], cl; ret
    let low = [0x8a, 0x2f, 0x88, 0x4c, 0x24, 0xf8, 0xc3];
    assert_eq!(read(&low), (0b1001, 0));
    // mov eax, leaf; cpuid; mov [rdi], eax; ret
    for (leaf, rest) in [(0, 0b1000), (1, 0b1000), (4, 0), (7, 0)] {
        let code = [0xb8, leaf, 0, 0, 0, 0x0f, 0xa2, 0x89, 0x07, 0xc3];
        assert_eq!(read(&code), (0b1001, rest), "leaf {leaf}");
    }
    // cpuid; mov [rdi], eax; ret: the leaf is not known.
    assert_eq!(read(&[0x0f, 0xa2, 0x89, 0x07, 0xc3]), (0b1001, 0));
}
