//! Tests of the source-structure layer (`PassSet::SOURCE_STRUCTURE`):
//! rotated loops printed as `while`, error paths nested under their test,
//! and a loop left through blocks that only jump on left by `break`.
//!
//! Each program is written by hand with the control flow named in its
//! comment. Every text is checked three ways: the statement tree runs as
//! the IR does on six seeds (`check_traces`), the printed text runs as the
//! IR does on eight seeds (`structure_check::check`), and every instruction
//! is cited. The same program under the profile below the layer keeps the
//! shape it had, so archived texts are unchanged.

use crate::decompile::emit::tests::{check_citations, check_traces, run_profile, side, text};
use crate::decompile::pipeline::Output;
use crate::decompile::profile::{self, SemanticProfile};
use crate::decompile::ssa_build::tests::{
    absolute, add, based, block, branch, call, compare, constant, function, load, read, store,
    write,
};
use crate::decompile::structure_check::{TextCheck, check};
use crate::ir::{BinaryOp, CallConvention, Effect, FunctionIr, Value};

fn ret() -> Effect {
    Effect::Return { stack_pop_bytes: 0 }
}

fn masked(root: &str, mask: u64) -> Effect {
    write(
        root,
        Value::Binary {
            op: BinaryOp::And,
            left: Box::new(read(root)),
            right: Box::new(constant(mask)),
            bits: 64,
        },
    )
}

fn decrement(root: &str) -> Effect {
    write(root, add(read(root), constant(u64::MAX)))
}

/// Run under `selected` as a PE x86-64 image; the tree and the text must
/// both run as the IR does, and every instruction must be cited.
fn checked_under(
    name: &str,
    ir: &FunctionIr,
    selected: &'static SemanticProfile,
) -> (Output, String) {
    let output = run_profile(ir, Some(side("pe", "x86_64")), selected);
    assert_eq!(check_traces(name, ir, &output), 6, "{name}: tree seeds");
    match check(ir, &output, 1..9) {
        TextCheck::Passed { compared } => assert_eq!(compared, 8, "{name}: text seeds"),
        other => panic!("{name}: {other:?}\n{}", text(&output)),
    }
    check_citations(name, &output);
    let printed = text(&output);
    (output, printed)
}

/// The text under today's profile and under the one below the layer.
fn both(name: &str, ir: &FunctionIr) -> (String, String) {
    let current = profile::current();
    assert!(current.has_source_structure());
    let below = profile::before_source_structure();
    assert!(!below.has_source_structure());
    let (_, now) = checked_under(name, ir, current);
    let (_, before) = checked_under(&format!("{name} (below the layer)"), ir, below);
    (now, before)
}

/// 48 stores of `rax`: a tail far longer than any that is copied.
fn long_tail() -> Vec<Effect> {
    let mut effects = Vec::new();
    for slot in 0..48u64 {
        effects.push(store(absolute(0xa000 + slot * 8), read("rax")));
    }
    effects.push(write("rax", constant(0)));
    effects.push(ret());
    effects
}

/// ```c
/// rcx = *(rdx + 8);               // 0: the first node
/// if (rcx == 0) goto L20;         // the guard before the loop
/// do {                            // 4: the loop, tested at its end
///     *0x9000 += 1;
///     rcx = *(rcx + 8);           // the next node
/// } while (rcx != 0);
/// goto L20;                       // 7
/// L20: tail; return 0;            // 0x20
/// ```
/// A compiler's rotated walk of a list, `for (p = q->next; p; p = p->next)`:
/// the guard and the loop's own test read the same variable.
fn rotated(tail: Vec<Effect>) -> FunctionIr {
    function(vec![
        block(
            0,
            &[0x20, 3],
            vec![
                write("rcx", load(based("rdx", 8))),
                compare(read("rcx"), constant(0)),
                branch(0x20, Some("e")),
            ],
        ),
        block(
            3,
            &[3, 7],
            vec![
                store(absolute(0x9000), add(load(absolute(0x9000)), constant(1))),
                write("rcx", load(based("rcx", 8))),
                compare(read("rcx"), constant(0)),
                branch(3, Some("ne")),
            ],
        ),
        block(7, &[0x20], vec![branch(0x20, None)]),
        block(0x20, &[], tail),
    ])
}

#[test]
fn a_guarded_do_while_is_a_while_when_both_tests_print_alike() {
    // The tail after the loop is laid out once: the guard wraps the loop.
    let ir = rotated(long_tail());
    let (now, before) = both("rotated_long_tail", &ir);
    assert!(before.contains("do {"), "{before}");
    assert!(
        !now.contains("do {") && !now.contains("while (true)"),
        "{now}"
    );
    assert_eq!(now.matches("while (").count(), 1, "{now}");
    assert_eq!(now.matches("return").count(), 1, "{now}");
    // A short tail: copied to the guard or laid out once after the loop,
    // the loop is a `while` either way, followed by one `return`.
    let ir = rotated(vec![write("rax", constant(0)), ret()]);
    let (now, before) = both("rotated_short_tail", &ir);
    assert!(before.contains("do {"), "{before}");
    assert!(
        !now.contains("do {") && !now.contains("while (true)"),
        "{now}"
    );
    assert_eq!(now.matches("while (").count(), 1, "{now}");
    assert_eq!(now.matches("return").count(), 1, "{now}");
}

/// The guard tests `rdx` and the loop `rcx`: the loop stays a
/// `do`/`while` under the layer.
#[test]
fn a_guard_that_tests_something_else_keeps_the_do_while() {
    let mut ir = rotated(long_tail());
    ir.blocks[0].instructions[1].effects = vec![compare(read("rdx"), constant(0))];
    let (now, before) = both("rotated_other_guard", &ir);
    assert!(before.contains("do {"), "{before}");
    assert!(now.contains("do {"), "{now}");
    // The long tail stores RAX, which nothing sets.
    let note =
        "// assumes: rax is read as the function received it, and is not declared as a parameter\n";
    assert_eq!(now, format!("{note}{before}"));
}

/// ```c
/// if (rcx == 0) {                 // 0
///     sub_9000(); sub_9000();     // 4, 5: the second does not return
/// }
/// rax = 5; return;                // 2
/// ```
/// The arm that does not return is longer: before the layer the shorter
/// arm, the one that returns, was nested and the error path came last.
#[test]
fn an_arm_that_does_not_return_is_nested_under_its_test() {
    let ir = function(vec![
        block(
            0,
            &[4, 2],
            vec![compare(read("rcx"), constant(0)), branch(4, Some("e"))],
        ),
        block(2, &[], vec![write("rax", constant(5)), ret()]),
        block(4, &[5], vec![call(CallConvention::MicrosoftX64, Some(5))]),
        block(5, &[], vec![call(CallConvention::MicrosoftX64, None)]),
    ]);
    let (now, before) = both("noreturn_arm", &ir);
    let returned = |text: &str| text.find("return 5;").expect(text);
    let stopped = |text: &str| text.find("__no_fallthrough").expect(text);
    // Before: `if (rcx != 0) return 5;` and the calls after it.
    assert!(returned(&before) < stopped(&before), "{before}");
    // Now: the calls under the `if`, then `return 5;`.
    assert!(stopped(&now) < returned(&now), "{now}");
    assert!(now.find("if (").expect(&now) < stopped(&now), "{now}");
    assert_eq!(now.matches("return").count(), 1, "{now}");
}

/// ```c
/// rcx &= 7; rdx &= 7; goto L0x20;
/// L0x10: if (rcx == rdx) goto L0x30;   // a `break` through 0x30
///        rax += 1; rcx--;
/// L0x20: if (rcx != 0) goto L0x10;     // the loop's test
///        goto L0x40;                   // 0x22: only jumps on
/// L0x30: goto L0x40;                   // only jumps on
/// L0x40: return rcx;
/// ```
/// Both ways out of the loop pass a block that only jumps to 0x40. Before
/// the layer the second copied the return into the loop.
#[test]
fn a_loop_left_through_empty_blocks_to_one_place_breaks() {
    let ir = function(vec![
        block(
            0,
            &[0x20],
            vec![masked("rcx", 7), masked("rdx", 7), branch(0x20, None)],
        ),
        block(
            0x10,
            &[0x30, 0x12],
            vec![compare(read("rcx"), read("rdx")), branch(0x30, Some("e"))],
        ),
        block(
            0x12,
            &[0x20],
            vec![
                write("rax", add(read("rax"), constant(1))),
                decrement("rcx"),
                branch(0x20, None),
            ],
        ),
        block(
            0x20,
            &[0x10, 0x22],
            vec![compare(read("rcx"), constant(0)), branch(0x10, Some("ne"))],
        ),
        block(0x22, &[0x40], vec![branch(0x40, None)]),
        block(0x30, &[0x40], vec![branch(0x40, None)]),
        block(0x40, &[], vec![write("rax", read("rcx")), ret()]),
    ]);
    let (now, before) = both("empty_exits", &ir);
    assert_eq!(before.matches("return").count(), 2, "{before}");
    assert!(!before.contains("break;"), "{before}");
    assert_eq!(now.matches("return").count(), 1, "{now}");
    assert!(now.contains("break;"), "{now}");
    assert!(!now.contains("goto"), "{now}");
}

/// ```c
/// if (rcx == 0) rax = rdx + 1;    // 0, 0x10
/// else rax = *0x9000;             // 2
/// goto L30;                       // 0x20: where a canary check stood
/// L30: return rax;                // 0x30: the one epilogue
/// ```
/// The epilogue only returns the value each way into it sets, through a
/// block that prints nothing: under the layer each way returns its own
/// value, as a source writes the early return a compiler joined; below it
/// the arms meet before one `return`.
#[test]
fn a_joined_return_value_is_returned_where_it_is_set() {
    let ir = function(vec![
        block(
            0,
            &[0x10, 2],
            vec![compare(read("rcx"), constant(0)), branch(0x10, Some("e"))],
        ),
        block(
            2,
            &[0x20],
            vec![write("rax", load(absolute(0x9000))), branch(0x20, None)],
        ),
        block(
            0x10,
            &[0x20],
            vec![
                write("rax", add(read("rdx"), constant(1))),
                branch(0x20, None),
            ],
        ),
        block(0x20, &[0x30], vec![branch(0x30, None)]),
        block(0x30, &[], vec![ret()]),
    ]);
    let (now, before) = both("joined_return", &ir);
    assert_eq!(before.matches("return").count(), 1, "{before}");
    assert_eq!(now.matches("return").count(), 2, "{now}");
}
