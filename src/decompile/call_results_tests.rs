use crate::decompile::emit::tests::{check_traces, run, side, text};
use crate::decompile::ssa_build::tests::{
    absolute, call, constant, instruction, read, store, straight_line, write,
};
use crate::ir::{CallConvention, Effect, FunctionIr, LiftStatus};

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

fn after_call(convention: CallConvention, link: Option<u64>, register: &str) -> FunctionIr {
    // call f; mov [0x5000], <register>; ret.
    let ret = match convention {
        CallConvention::Aapcs64 => Effect::RegisterReturn {
            target: read("x30"),
        },
        _ => Effect::Return { stack_pop_bytes: 0 },
    };
    program(vec![
        call(convention, link),
        store(absolute(0x5000), read(register)),
        ret,
    ])
}

#[test]
fn rdx_after_a_system_v_call_is_its_second_result() {
    // System V AMD64 returns an INTEGER pair in RAX, then RDX.
    let ir = after_call(CallConvention::SysvAmd64, None, "rdx");
    let output = run(&ir, Some(side("elf", "x86_64")));
    let printed = text(&output);
    assert!(printed.contains("__result_rdx()"), "{printed}");
    assert!(!printed.contains("unknown"), "{printed}");
    assert!(check_traces("rdx result", &ir, &output) > 0);
}

#[test]
fn rdx_after_a_microsoft_x64_call_stays_unknown() {
    // Microsoft x64 returns integers in RAX alone.
    let ir = after_call(CallConvention::MicrosoftX64, None, "rdx");
    let printed = text(&run(&ir, Some(side("pe", "x86_64"))));
    assert!(printed.contains("unknown_rdx"), "{printed}");
    assert!(!printed.contains("__result_"), "{printed}");
}

#[test]
fn aapcs64_names_x1_to_x3_and_nothing_further() {
    // AAPCS64 returns a 16-byte composite in X0 and X1; Swift's convention
    // up to four words in X0 to X3. X4 is no result register.
    let ir = after_call(CallConvention::Aapcs64, Some(0x1001), "x1");
    let printed = text(&run(&ir, Some(side("elf", "aarch64"))));
    assert!(printed.contains("__result_x1()"), "{printed}");
    let ir = after_call(CallConvention::Aapcs64, Some(0x1001), "x4");
    let printed = text(&run(&ir, Some(side("elf", "aarch64"))));
    assert!(printed.contains("unknown_x4"), "{printed}");
}

#[test]
fn a_register_a_leaf_callee_writes_is_its_output() {
    // X8 is no result register, but the graph says the callee (at 0x9000,
    // calling nothing) leaves a value of its own in it.
    let ir = after_call(CallConvention::Aapcs64, Some(0x1001), "x8");
    let mut outputs = side("elf", "aarch64");
    outputs.callee_outputs = vec![(0x9000, vec!["x8".to_owned()])];
    let output = run(&ir, Some(outputs));
    let printed = text(&output);
    assert!(printed.contains("__result_x8()"), "{printed}");
    assert!(!printed.contains("unknown"), "{printed}");
    // Another callee's list does not apply.
    let mut other = side("elf", "aarch64");
    other.callee_outputs = vec![(0x9004, vec!["x8".to_owned()])];
    let printed = text(&run(&ir, Some(other)));
    assert!(printed.contains("unknown_x8"), "{printed}");
}

#[test]
fn the_first_result_stays_the_value_of_the_call() {
    // call f; mov [0x5000], rax; mov [0x5008], rdx; ret (System V).
    let ir = program(vec![
        call(CallConvention::SysvAmd64, None),
        store(absolute(0x5000), read("rax")),
        store(absolute(0x5008), read("rdx")),
        Effect::Return { stack_pop_bytes: 0 },
    ]);
    let printed = text(&run(&ir, Some(side("elf", "x86_64"))));
    let call_line = printed
        .lines()
        .position(|line| line.contains("sub_9000("))
        .expect("the call is printed");
    let lines: Vec<&str> = printed.lines().collect();
    assert!(
        lines[call_line].contains(" = sub_9000("),
        "the call's value is its RAX result: {printed}"
    );
    assert!(
        lines[call_line + 1].contains("= __result_rdx();"),
        "RDX right after the call: {printed}"
    );
}

#[test]
fn a_register_only_a_later_call_could_take_is_not_a_result() {
    // bl f; mov x0, #1; bl g; ret. X1 after f is a candidate argument of g
    // and nothing else: no code reads it, so it is not named, and g's
    // argument list ends before it.
    let ir = program(vec![
        call(CallConvention::Aapcs64, Some(0x1001)),
        write("x0", constant(1)),
        call(CallConvention::Aapcs64, Some(0x1003)),
        Effect::RegisterReturn {
            target: read("x30"),
        },
    ]);
    let printed = text(&run(&ir, Some(side("elf", "aarch64"))));
    assert!(!printed.contains("__result_"), "{printed}");
    assert!(!printed.contains("unknown"), "{printed}");
    assert!(printed.contains("sub_9000(1);"), "{printed}");
}

/// `*at = -half(*at)` with the result in D1: `fneg d1, d0` takes the upper half
/// of the register over in a mode of the processor alone. `half` leaves nothing
/// there, and the text needs no name for it. An operand of an addition is
/// another matter.
#[test]
fn a_register_that_an_operation_only_merges_into_is_not_read() {
    use crate::decompile::DecompilationStatus;
    use crate::decompile::entry_registers_tests::{AARCH64, Piece, Program};
    use crate::decompile::profile;
    use Piece::{Call, Code};
    // stp x29, x30, [sp, #-32]!; str x19, [sp, #16]; mov x19, x0; ldr d0, [x0]
    let saves = Code(&[
        253, 123, 190, 169, 243, 11, 0, 249, 243, 3, 0, 170, 0, 0, 64, 253,
    ]);
    // str d1, [x19]; ldr x19, [sp, #16]; ldp x29, x30, [sp], #32; ret
    let ends = Code(&[
        97, 2, 0, 253, 243, 11, 64, 249, 253, 123, 194, 168, 192, 3, 95, 214,
    ]);
    // fneg d1, d0, and fadd d1, d1, d0
    let negates = [saves, Call(2), Code(&[1, 64, 97, 30]), ends];
    let adds = [saves, Call(2), Code(&[33, 40, 96, 30]), ends];
    // fadd d0, d0, d0; ret
    let half = [Code(&[0, 40, 96, 30, 192, 3, 95, 214])];
    let program = Program::new(AARCH64, &[&negates, &adds, &half]);
    let answer = |number| {
        let answer = program.answer(number, profile::current());
        (answer.status, answer.text())
    };
    let (status, text) = answer(0);
    assert_eq!(status, DecompilationStatus::Complete, "{text}");
    assert!(text.contains("_negate__v1(fpcr=fpcr, v0="), "{text}");
    assert!(
        !text.contains("v1=") && !text.contains("__result_v1"),
        "{text}"
    );
    let (status, text) = answer(1);
    assert_eq!(status, DecompilationStatus::Partial, "{text}");
    assert!(text.contains("src1=unknown_v1_"), "{text}");
}
