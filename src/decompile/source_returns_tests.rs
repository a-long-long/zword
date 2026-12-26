//! Tests of the source-returns layer (`PassSet::SOURCE_RETURNS`) on
//! hand-written x86-64 System V code shaped as GCC builds it without
//! optimization: a frame-pointer prologue, every variable in the frame, one
//! epilogue reached from each return.

use crate::decompile::emit::tests::{check_traces, run_profile, side, text};
use crate::decompile::profile;
use crate::decompile::ssa_build::tests::{
    absolute, add, based, branch, compare, constant, function, load, read, store, write,
};
use crate::decompile::structure_check::{self, TextCheck};
use crate::ir::{Effect, FunctionIr, InstructionIr, IrBlock, LiftStatus};

use super::source_returns::unoptimized_frame;

/// One instruction with its own bytes and effects.
fn insn(address: u64, bytes: &str, effects: Vec<Effect>) -> InstructionIr {
    InstructionIr {
        address,
        size: (bytes.len() / 2) as u32,
        bytes: bytes.into(),
        status: LiftStatus::Exact,
        effects,
        pe_import: None,
    }
}

/// A block of instructions laid out one after another from `start`, each
/// `(bytes, effects)`.
fn code(start: u64, successors: &[u64], instructions: Vec<(&str, Vec<Effect>)>) -> IrBlock {
    let mut address = start;
    let instructions = instructions
        .into_iter()
        .map(|(bytes, effects)| {
            let made = insn(address, bytes, effects);
            address += u64::from(made.size);
            made
        })
        .collect();
    IrBlock {
        start,
        successors: successors.to_vec(),
        instructions,
    }
}

/// `push rbp; mov rbp, rsp; mov [rbp-8], rdi`: the prologue of an
/// unoptimized frame that keeps its one argument in the frame. Ten bytes.
fn prologue() -> Vec<(&'static str, Vec<Effect>)> {
    vec![
        (
            "55",
            vec![
                store(based("rsp", -8), read("rbp")),
                write("rsp", add(read("rsp"), constant(-8i64 as u64))),
            ],
        ),
        ("4889e5", vec![write("rbp", read("rsp"))]),
        ("48897df8", vec![store(based("rbp", -8), read("rdi"))]),
    ]
}

/// `cmp qword [rbp-8], 0` and a conditional jump to `target`. Eight bytes.
fn test_argument(target: u64, code: &str) -> Vec<(&'static str, Vec<Effect>)> {
    let condition = code.to_owned();
    vec![
        (
            "48837df800",
            vec![compare(load(based("rbp", -8)), constant(0))],
        ),
        (
            "0f8400",
            vec![Effect::Branch {
                target: crate::ir::ControlTarget::Direct { address: target },
                condition: Some(condition),
            }],
        ),
    ]
}

/// `pop rbp; ret`, the epilogue.
fn epilogue() -> Vec<(&'static str, Vec<Effect>)> {
    vec![
        (
            "5d",
            vec![
                write("rbp", load(based("rsp", 0))),
                write("rsp", add(read("rsp"), constant(8))),
            ],
        ),
        ("c3", vec![Effect::Return { stack_pop_bytes: 0 }]),
    ]
}

fn jump(target: u64) -> (&'static str, Vec<Effect>) {
    ("eb", vec![branch(target, None)])
}

fn layered(ir: &FunctionIr) -> String {
    let output = run_profile(ir, Some(side("elf", "x86_64")), profile::current());
    assert!(check_traces("source returns", ir, &output) > 0);
    match structure_check::check(ir, &output, 1..9) {
        TextCheck::Passed { compared } => assert!(compared > 0),
        other => panic!("{other:?}\n{}", text(&output)),
    }
    text(&output)
}

fn before(ir: &FunctionIr) -> String {
    let output = run_profile(
        ir,
        Some(side("elf", "x86_64")),
        profile::before_source_returns(),
    );
    text(&output)
}

/// `void f(long p) { if (p == 0) return; *(long *)0x2000 = p; }` as GCC
/// builds it at -O0: the `return;` jumps to a block that holds only a
/// `nop` and falls into the epilogue; the end of the body jumps over it.
fn early_void_return() -> FunctionIr {
    let mut entry = prologue();
    entry.extend(test_argument(0x20, "e"));
    function(vec![
        code(0, &[0x20, 0x10], entry),
        code(
            0x10,
            &[0x21],
            vec![
                ("488b55f8", vec![write("rdx", load(based("rbp", -8)))]),
                ("488915", vec![store(absolute(0x2000), read("rdx"))]),
                jump(0x21),
            ],
        ),
        code(0x20, &[0x21], vec![("90", vec![Effect::Nop])]),
        code(0x21, &[], epilogue()),
    ])
}

#[test]
fn a_void_return_prints_where_its_nop_block_stands() {
    let ir = early_void_return();
    assert!(unoptimized_frame(
        &ir,
        Some(crate::ir::CallConvention::SysvAmd64),
        &["rdi"]
    ));
    let printed = layered(&ir);
    assert!(printed.contains("if (rdi == 0) return;"), "{printed}");
    assert!(printed.ends_with("    g_2000 = rdi;\n}"), "{printed}");
    // Without the layer the rest of the function is wrapped in an `if`.
    let old = before(&ir);
    assert!(old.contains("if (rdi != 0)"), "{old}");
}

/// `long f(long p) { if (p == 0) return -1; *(long *)0x2000 = p; return 0; }`
/// with a block that prints nothing between the returns and the epilogue
/// (as a folded stack canary check leaves one).
fn two_value_returns() -> FunctionIr {
    let mut entry = prologue();
    entry.extend(test_argument(0x20, "ne"));
    function(vec![
        code(0, &[0x20, 0x10], entry),
        code(
            0x10,
            &[0x2a],
            vec![
                ("48c7c0", vec![write("rax", constant(u64::MAX))]),
                jump(0x2a),
            ],
        ),
        code(
            0x20,
            &[0x2a],
            vec![
                ("488b55f8", vec![write("rdx", load(based("rbp", -8)))]),
                ("488915", vec![store(absolute(0x2000), read("rdx"))]),
                ("b80000", vec![write("rax", constant(0))]),
            ],
        ),
        code(
            0x2a,
            &[0x40],
            vec![("4831c9", vec![write("rcx", constant(0))]), jump(0x40)],
        ),
        code(0x40, &[], epilogue()),
    ])
}

#[test]
fn each_return_value_prints_where_it_is_set() {
    let ir = two_value_returns();
    assert!(unoptimized_frame(
        &ir,
        Some(crate::ir::CallConvention::SysvAmd64),
        &["rdi"]
    ));
    let printed = layered(&ir);
    assert_eq!(printed.matches("return").count(), 2, "{printed}");
    assert!(!printed.contains(" = 0;\n    }"), "{printed}");
    // The source-structure layer below returns each value where it is set
    // too (a short tail that only returns the join of the values its ways
    // in set); without both layers the two values meet in a variable before
    // one `return`.
    let below = before(&ir);
    assert_eq!(below.matches("return").count(), 2, "{below}");
    let old = text(&run_profile(
        &ir,
        Some(side("elf", "x86_64")),
        profile::before_source_structure(),
    ));
    assert_eq!(old.matches("return").count(), 1, "{old}");
}

/// `long f(long p) { if (p) { if (*(long *)0x1000) *(long *)0x2000 = 1; }
/// *(long *)0x3000 = 2; return 0; }`: the code after the `if`s, with its
/// return, is reached from three places.
fn shared_tail() -> FunctionIr {
    let mut entry = prologue();
    entry.extend(test_argument(0x17, "e"));
    function(vec![
        code(0, &[0x17, 0x10], entry),
        code(
            0x10,
            &[0x17, 0x14],
            vec![
                ("48833c", vec![compare(load(absolute(0x1000)), constant(0))]),
                ("74", vec![branch(0x17, Some("e"))]),
            ],
        ),
        code(
            0x14,
            &[0x17],
            vec![("48c704", vec![store(absolute(0x2000), constant(1))])],
        ),
        code(
            0x17,
            &[0x1d],
            vec![
                ("48c705", vec![store(absolute(0x3000), constant(2))]),
                ("b80000", vec![write("rax", constant(0))]),
            ],
        ),
        code(0x1d, &[], epilogue()),
    ])
}

#[test]
fn a_tail_with_statements_is_printed_once() {
    let ir = shared_tail();
    assert!(unoptimized_frame(
        &ir,
        Some(crate::ir::CallConvention::SysvAmd64),
        &["rdi"]
    ));
    let printed = layered(&ir);
    assert_eq!(printed.matches("g_3000 = 2;").count(), 1, "{printed}");
    assert_eq!(printed.matches("return").count(), 1, "{printed}");
}

/// `void f(long p) { if (p == 0) return; if (*(long *)0x1000) *(long
/// *)0x2000 = 1; }`: the last `if` reaches the epilogue directly when its
/// test fails, and so does its arm.
fn final_if() -> FunctionIr {
    let mut entry = prologue();
    entry.extend(test_argument(0x20, "e"));
    function(vec![
        code(0, &[0x20, 0x10], entry),
        code(
            0x10,
            &[0x21, 0x14],
            vec![
                ("48833c", vec![compare(load(absolute(0x1000)), constant(0))]),
                ("74", vec![branch(0x21, Some("e"))]),
            ],
        ),
        code(
            0x14,
            &[0x21],
            vec![
                ("48c704", vec![store(absolute(0x2000), constant(1))]),
                jump(0x21),
            ],
        ),
        code(0x20, &[0x21], vec![("90", vec![Effect::Nop])]),
        code(0x21, &[], epilogue()),
    ])
}

#[test]
fn an_if_at_the_end_of_a_void_function_stays_an_if() {
    let ir = final_if();
    assert!(unoptimized_frame(
        &ir,
        Some(crate::ir::CallConvention::SysvAmd64),
        &["rdi"]
    ));
    let printed = layered(&ir);
    assert!(printed.contains("if (rdi == 0) return;"), "{printed}");
    assert!(
        printed.ends_with("    if (g_1000 != 0) g_2000 = 1;\n}"),
        "{printed}"
    );
    assert_eq!(printed.matches("return").count(), 1, "{printed}");
    // Without the layer the last test returns early.
    let old = before(&ir);
    assert!(old.contains("g_1000 == 0) return;"), "{old}");
}

#[test]
fn an_argument_read_in_another_block_is_no_unoptimized_frame() {
    // The second block reads `rdi`, which an unoptimized frame would have
    // reloaded from its slot: the function keeps the layout below the
    // layer.
    let mut ir = early_void_return();
    ir.blocks[1].instructions[0].effects = vec![write("rdx", read("rdi"))];
    assert!(!unoptimized_frame(
        &ir,
        Some(crate::ir::CallConvention::SysvAmd64),
        &["rdi"]
    ));
    let output = run_profile(&ir, Some(side("elf", "x86_64")), profile::current());
    assert_eq!(text(&output), before(&ir));
}

#[test]
fn a_function_without_a_frame_pointer_is_no_unoptimized_frame() {
    let mut ir = early_void_return();
    ir.blocks[0].instructions.remove(1);
    assert!(!unoptimized_frame(
        &ir,
        Some(crate::ir::CallConvention::SysvAmd64),
        &["rdi"]
    ));
}

#[test]
fn zeroing_idioms_read_nothing() {
    // `xor ecx, ecx` and `pxor xmm2, xmm2` in the epilogue, as GCC's
    // register clearing leaves them, keep the frame unoptimized.
    let mut ir = early_void_return();
    let epilogue = ir.blocks.last_mut().unwrap();
    epilogue.instructions.insert(
        0,
        insn(
            0x21,
            "31c9",
            vec![write(
                "rcx",
                crate::ir::Value::Binary {
                    op: crate::ir::BinaryOp::Xor,
                    left: Box::new(read("rcx")),
                    right: Box::new(read("rcx")),
                    bits: 64,
                },
            )],
        ),
    );
    assert!(unoptimized_frame(
        &ir,
        Some(crate::ir::CallConvention::SysvAmd64),
        &["rdi"]
    ));
    epilogue_mut(&mut ir).instructions[0].bytes = "4889c8".into();
    assert!(!unoptimized_frame(
        &ir,
        Some(crate::ir::CallConvention::SysvAmd64),
        &["rdi"]
    ));
}

fn epilogue_mut(ir: &mut FunctionIr) -> &mut IrBlock {
    ir.blocks.last_mut().unwrap()
}

/// `call f` (the call result in `rax`).
fn call_f() -> (&'static str, Vec<Effect>) {
    (
        "e8",
        vec![crate::decompile::ssa_build::tests::call(
            crate::ir::CallConvention::SysvAmd64,
            None,
        )],
    )
}

/// `long g(long p) { long q; if (p == 0 || (q = f()) == 0) return -1;
/// *(long *)0x2000 = q; return 0; }`: the second test of the condition first
/// calls and stores its result, with the instruction `assign`, and falls into
/// the return both tests reach.
fn assigned_operand(assign: &'static str) -> FunctionIr {
    let mut entry = prologue();
    entry.extend(test_argument(0x1a, "e"));
    function(vec![
        code(0, &[0x1a, 0x10], entry),
        code(
            0x10,
            &[0x30, 0x1a],
            vec![
                call_f(),
                (assign, vec![store(based("rbp", -0x10), read("rax"))]),
                (
                    "48837df0",
                    vec![compare(load(based("rbp", -0x10)), constant(0))],
                ),
                ("75", vec![branch(0x30, Some("ne"))]),
            ],
        ),
        code(
            0x1a,
            &[0x40],
            vec![
                ("48c7c0", vec![write("rax", constant(u64::MAX))]),
                jump(0x40),
            ],
        ),
        code(
            0x30,
            &[0x40],
            vec![
                ("488b55f0", vec![write("rdx", load(based("rbp", -0x10)))]),
                ("488915", vec![store(absolute(0x2000), read("rdx"))]),
                ("b80000", vec![write("rax", constant(0))]),
                jump(0x40),
            ],
        ),
        code(0x40, &[], epilogue()),
    ])
}

/// `mov [rbp-0x10], rax`.
const ASSIGN: &str = "488945f0";

/// Stored with `xchg [rbp-0x10], rax`, an access that orders the others, the
/// value is assigned in front of the test and not inside it.
#[test]
fn a_store_that_orders_the_others_is_no_operand_of_a_test() {
    let inside = "= sub_9000(/* unknown arguments */)) == 0";
    let plain = layered(&assigned_operand(ASSIGN));
    assert!(plain.contains(inside), "{plain}");
    let exchanged = layered(&assigned_operand("488745f0"));
    assert!(exchanged.contains("= sub_9000("), "{exchanged}");
    assert!(!exchanged.contains(inside), "{exchanged}");
}

#[test]
fn a_test_that_assigns_first_prints_in_one_condition() {
    let ir = assigned_operand(ASSIGN);
    assert!(unoptimized_frame(
        &ir,
        Some(crate::ir::CallConvention::SysvAmd64),
        &["rdi"]
    ));
    let printed = layered(&ir);
    // The assignment prints where the test reads it, as C writes it.
    let prior = text(&run_profile(
        &ir,
        Some(side("elf", "x86_64")),
        profile::before_frame_types(),
    ));
    assert!(
        prior.contains("rdi == 0 || (local_18 = sub_9000(/* unknown arguments */)) == 0"),
        "{prior}"
    );
    assert_eq!(printed, prior.replace("local_18", "var_10"));
    assert!(
        printed.contains("rdi == 0 || (var_10 = sub_9000(/* unknown arguments */)) == 0"),
        "{printed}"
    );
    assert_eq!(
        printed.matches("return 0xffffffffffffffff;").count(),
        1,
        "{printed}"
    );
}

/// `void h(long *p) { while (p != 0 && *p != 0) p++; }`: the loop's test is
/// two tests, the second in a block of its own.
fn two_test_loop() -> FunctionIr {
    let mut entry = prologue();
    entry.push(jump(0x1c));
    function(vec![
        code(0, &[0x1c], entry),
        code(
            0x10,
            &[0x1c],
            vec![
                ("488b45f8", vec![write("rax", load(based("rbp", -8)))]),
                (
                    "4883c008",
                    vec![write("rax", add(read("rax"), constant(8)))],
                ),
                ("488945f8", vec![store(based("rbp", -8), read("rax"))]),
            ],
        ),
        code(
            0x1c,
            &[0x2f, 0x23],
            vec![
                (
                    "48837df800",
                    vec![compare(load(based("rbp", -8)), constant(0))],
                ),
                ("740c", vec![branch(0x2f, Some("e"))]),
            ],
        ),
        code(
            0x23,
            &[0x10, 0x2f],
            vec![
                ("488b45f8", vec![write("rax", load(based("rbp", -8)))]),
                ("488b00", vec![write("rax", load(based("rax", 0)))]),
                ("4885c0", vec![compare(read("rax"), constant(0))]),
                ("75eb", vec![branch(0x10, Some("ne"))]),
            ],
        ),
        code(0x2f, &[], epilogue()),
    ])
}

#[test]
fn a_loop_test_of_two_tests_prints_in_the_while() {
    let ir = two_test_loop();
    assert!(unoptimized_frame(
        &ir,
        Some(crate::ir::CallConvention::SysvAmd64),
        &["rdi"]
    ));
    let printed = layered(&ir);
    assert!(printed.contains(" && "), "{printed}");
    assert!(!printed.contains("break"), "{printed}");
}

/// `void f(long p) { if (p == 0 || (*(long *)0x1000 && *(long *)0x1008))
/// *(long *)0x2000 = 1; *(long *)0x3000 = 2; }`: the first test jumps to
/// the arm, the other two fall into it or jump past it.
fn mixed_condition() -> FunctionIr {
    let mut entry = prologue();
    entry.extend(test_argument(0x18, "e"));
    function(vec![
        code(0, &[0x18, 0x10], entry),
        code(
            0x10,
            &[0x20, 0x14],
            vec![
                ("48833c", vec![compare(load(absolute(0x1000)), constant(0))]),
                ("74", vec![branch(0x20, Some("e"))]),
            ],
        ),
        code(
            0x14,
            &[0x20, 0x18],
            vec![
                ("48833c", vec![compare(load(absolute(0x1008)), constant(0))]),
                ("74", vec![branch(0x20, Some("e"))]),
            ],
        ),
        code(
            0x18,
            &[0x20],
            vec![(
                "48c7042500200000",
                vec![store(absolute(0x2000), constant(1))],
            )],
        ),
        code(
            0x20,
            &[0x28],
            vec![(
                "48c7042500300000",
                vec![store(absolute(0x3000), constant(2))],
            )],
        ),
        code(0x28, &[], epilogue()),
    ])
}

#[test]
fn a_condition_of_both_operators_prints_whole() {
    let ir = mixed_condition();
    assert!(unoptimized_frame(
        &ir,
        Some(crate::ir::CallConvention::SysvAmd64),
        &["rdi"]
    ));
    let printed = layered(&ir);
    assert!(
        printed.contains("if (rdi == 0 || (g_1000 != 0 && g_1008 != 0)) g_2000 = 1;"),
        "{printed}"
    );
    assert_eq!(printed.matches("g_2000 = 1;").count(), 1, "{printed}");
    assert!(!printed.contains("goto"), "{printed}");
}

/// `void f(long p) { if (p && *(long *)0x1000 == 0) *(long *)0x2000 = 1;
/// else while (*(long *)0x3000) *(long *)0x3000 = 0; }`: both tests jump
/// to the `else` arm, a loop, which is not copied.
fn condition_before_loop() -> FunctionIr {
    let mut entry = prologue();
    entry.extend(test_argument(0x1d, "e"));
    function(vec![
        code(0, &[0x1d, 0x10], entry),
        code(
            0x10,
            &[0x1d, 0x14],
            vec![
                ("48833c", vec![compare(load(absolute(0x1000)), constant(0))]),
                ("75", vec![branch(0x1d, Some("ne"))]),
            ],
        ),
        code(
            0x14,
            &[0x2a],
            vec![
                (
                    "48c7042500200000",
                    vec![store(absolute(0x2000), constant(1))],
                ),
                jump(0x2a),
            ],
        ),
        code(0x1d, &[0x26], vec![jump(0x26)]),
        code(
            0x1e,
            &[0x26],
            vec![(
                "48c7042500300000",
                vec![store(absolute(0x3000), constant(0))],
            )],
        ),
        code(
            0x26,
            &[0x1e, 0x2a],
            vec![
                ("48833c", vec![compare(load(absolute(0x3000)), constant(0))]),
                ("75", vec![branch(0x1e, Some("ne"))]),
            ],
        ),
        code(0x2a, &[], epilogue()),
    ])
}

#[test]
fn a_condition_whose_arm_is_a_loop_prints_whole() {
    let ir = condition_before_loop();
    assert!(unoptimized_frame(
        &ir,
        Some(crate::ir::CallConvention::SysvAmd64),
        &["rdi"]
    ));
    let printed = layered(&ir);
    assert!(!printed.contains("goto"), "{printed}");
    assert!(
        printed.contains("rdi == 0 || g_1000 != 0") || printed.contains("rdi != 0 && g_1000 == 0"),
        "{printed}"
    );
    assert_eq!(printed.matches("g_2000 = 1;").count(), 1, "{printed}");
}

/// What an optimizing compiler that keeps the frame pointer makes of small
/// functions: `push rbp; mov rbp, rsp`, then, by `kind`:
/// - 0: `call f; test rax, rax; je 0x10; pop rbp; ret`, with `mov rax, -1`
///   and a jump back at 0x10 (what passes);
/// - 1: `test rdi, rdi` on the parameter where it came, before the call;
/// - 2: after the test, `mov rdi, rax; call g` on the tested value;
/// - 3: a jump to another function at 0x10 (a tail call);
/// - 4: the block at 0x10 moved before the entry (a cold part);
/// - 5: `pop rbp; ret` right after the test, returning the call's result.
fn frame_pointer_optimized(kind: u8) -> FunctionIr {
    let base: u64 = if kind == 4 { 0x100 } else { 0 };
    let mut entry = vec![
        (
            "55",
            vec![
                store(based("rsp", -8), read("rbp")),
                write("rsp", add(read("rsp"), constant(-8i64 as u64))),
            ],
        ),
        ("4889e5", vec![write("rbp", read("rsp"))]),
    ];
    if kind == 1 {
        entry.push(("4885ff", vec![compare(read("rdi"), constant(0))]));
    } else {
        entry.push(("909090", vec![Effect::Nop]));
    }
    entry.push(call_f());
    entry.push(("4885c0", vec![compare(read("rax"), constant(0))]));
    let cold = if kind == 4 { 0x10 } else { 0x20 };
    entry.push(("74", vec![branch(cold, Some("e"))]));
    let mut fall = Vec::new();
    if kind == 2 {
        fall.push(("4889c7", vec![write("rdi", read("rax"))]));
        fall.push(call_f());
    } else {
        fall.push(("909090", vec![Effect::Nop]));
        fall.push(("90", vec![Effect::Nop]));
    }
    let tail = kind == 3;
    let last = if tail { jump(0x1000) } else { jump(base + 0xc) };
    let back = [base + 0xc];
    if kind == 5 {
        return function(vec![
            code(base, &[cold, base + 0xc], entry),
            code(base + 0xc, &[], epilogue()),
            code(
                cold,
                &back,
                vec![("48c7c0", vec![write("rax", constant(u64::MAX))]), last],
            ),
        ]);
    }
    function(vec![
        code(base, &[cold, base + 0xc], entry),
        code(base + 0xc, &[base + 0x10], fall),
        code(base + 0x10, &[], epilogue()),
        code(
            cold,
            if tail { &[] } else { &back },
            vec![("48c7c0", vec![write("rax", constant(u64::MAX))]), last],
        ),
    ])
}

#[test]
fn frame_pointer_code_that_keeps_values_in_registers_is_no_unoptimized_frame() {
    let sysv = Some(crate::ir::CallConvention::SysvAmd64);
    let frame = |kind| unoptimized_frame(&frame_pointer_optimized(kind), sysv, &["rdi"]);
    // Without the tells, the frame alone passes.
    assert!(frame(0));
    // The parameter is tested where it came, not stored first.
    assert!(!frame(1));
    // The value the test read is used after it.
    assert!(!frame(2));
    // A jump to another function ends a path.
    assert!(!frame(3));
    // A block stands before the entry.
    assert!(!frame(4));
    // The call's result the test read is returned as it came.
    assert!(!frame(5));
}
