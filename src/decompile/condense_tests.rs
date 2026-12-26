//! Tests of the condensed forms of the printed text. Each fixture is run
//! through the native pipeline; the statement tree is compared with the
//! IR's trace (`emit::tests::check_traces`), the printed text itself is
//! run by the mechanised check (`structure_check::check`), and the text is
//! compared with the form written out by hand from the fixture.

use crate::decompile::emit::tests::{check_citations, check_traces, run, run_profile, side, text};
use crate::decompile::pipeline::Output;
use crate::decompile::profile;
use crate::decompile::ssa_build::tests::{
    absolute, based, block, branch, call, compare, constant, function, load, read, store, write,
};
use crate::decompile::structure_check::{self, TextCheck};
use crate::ir::{CallConvention, Effect, FunctionIr};

fn ret() -> Effect {
    Effect::Return { stack_pop_bytes: 0 }
}

/// Run a fixture as a PE x86-64 function and check its tree and its text.
fn checked(name: &str, ir: &FunctionIr, format: &str) -> (Output, String) {
    checked_output(name, ir, run(ir, Some(side(format, "x86_64"))))
}

/// The same under the current profile, and under the one 0.2.4 served.
fn checked_now(name: &str, ir: &FunctionIr, format: &str) -> (Output, String) {
    let side = Some(side(format, "x86_64"));
    checked_output(name, ir, run_profile(ir, side, profile::current()))
}

fn checked_before(name: &str, ir: &FunctionIr, format: &str) -> (Output, String) {
    let side = Some(side(format, "x86_64"));
    checked_output(
        name,
        ir,
        run_profile(ir, side, profile::before_outputs_025()),
    )
}

fn checked_output(name: &str, ir: &FunctionIr, output: Output) -> (Output, String) {
    check_citations(name, &output);
    assert!(
        check_traces(name, ir, &output) > 0,
        "{name}: no trace compared"
    );
    match structure_check::check(ir, &output, 1..9) {
        TextCheck::Passed { compared } => assert!(compared > 0, "{name}: nothing compared"),
        other => panic!("{name}: {other:?}\n{}", text(&output)),
    }
    let printed = text(&output);
    (output, printed)
}

/// Lines of the body, without the header comment and the signature.
fn body(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| !line.starts_with("//"))
        .skip(1)
        .map(str::trim)
        .collect()
}

#[test]
fn a_call_whose_result_only_the_next_test_reads_is_printed_in_the_test() {
    // `rax = f(); if (rax == 0) { *0x2000 = 1; } return;` with the
    // comparison right after the call.
    let ir = function(vec![
        block(
            0,
            &[0x10, 3],
            vec![
                call(CallConvention::MicrosoftX64, None),
                compare(read("rax"), constant(0)),
                branch(0x10, Some("ne")),
            ],
        ),
        block(3, &[0x10], vec![store(absolute(0x2000), constant(1))]),
        block(0x10, &[], vec![write("rax", constant(7)), ret()]),
    ]);
    let (_, printed) = checked("folded test", &ir, "pe");
    assert_eq!(
        body(&printed),
        [
            "if (sub_9000() == 0) *(uint64_t*)0x2000 = 1;",
            "return 7;",
            "}"
        ],
        "{printed}"
    );
}

#[test]
fn a_call_read_twice_keeps_its_variable() {
    // The result is compared and then stored: two reads.
    let ir = function(vec![
        block(
            0,
            &[0x10, 3],
            vec![
                call(CallConvention::MicrosoftX64, None),
                compare(read("rax"), constant(0)),
                branch(0x10, Some("e")),
            ],
        ),
        block(3, &[0x10], vec![store(absolute(0x2000), read("rax"))]),
        block(0x10, &[], vec![write("rax", constant(7)), ret()]),
    ]);
    let (_, printed) = checked("two reads", &ir, "pe");
    assert!(
        printed.contains("uint64_t v1 = sub_9000();"),
        "the result keeps its variable:\n{printed}"
    );
}

#[test]
fn a_call_is_not_folded_past_a_load_its_reader_also_makes() {
    // `rax = f(); return rax + *(rcx + 8);` The load would be evaluated in
    // an unspecified order with the call, which may change that memory.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rdi", read("rcx")),
            call(CallConvention::MicrosoftX64, None),
            write(
                "rax",
                crate::decompile::ssa_build::tests::add(read("rax"), load(based("rdi", 8))),
            ),
            ret(),
        ],
    )]);
    let (_, printed) = checked("load beside the call", &ir, "pe");
    assert!(
        printed.contains("= sub_9000("),
        "the call stays a statement of its own:\n{printed}"
    );
}

#[test]
fn a_call_whose_result_is_returned_is_printed_in_the_return() {
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rcx", constant(3)),
            call(CallConvention::MicrosoftX64, None),
            ret(),
        ],
    )]);
    let (_, printed) = checked("returned call", &ir, "pe");
    assert_eq!(body(&printed), ["return sub_9000(3);", "}"], "{printed}");
}

#[test]
fn a_load_read_twice_with_no_write_between_is_read_again_in_place() {
    // `x = *(rcx + 8); if (x == 5) return 1; return x;`: nothing writes
    // memory between the load and either read.
    let ir = function(vec![
        block(
            0,
            &[0x10, 3],
            vec![
                write("rax", load(based("rcx", 8))),
                compare(read("rax"), constant(5)),
                branch(0x10, Some("e")),
            ],
        ),
        block(3, &[], vec![ret()]),
        block(0x10, &[], vec![write("rax", constant(1)), ret()]),
    ]);
    let (_, printed) = checked("reread load", &ir, "pe");
    assert!(
        !printed.contains("v1"),
        "the load has no variable:\n{printed}"
    );
    assert_eq!(
        printed.matches("*(uint64_t*)(rcx + 8)").count(),
        2,
        "{printed}"
    );

    // A store between the load and its second read keeps the variable.
    let ir = function(vec![
        block(
            0,
            &[0x10, 4],
            vec![
                write("rax", load(based("rcx", 8))),
                store(based("rdx", 0), constant(9)),
                compare(read("rax"), constant(5)),
                branch(0x10, Some("e")),
            ],
        ),
        block(4, &[], vec![ret()]),
        block(0x10, &[], vec![write("rax", constant(1)), ret()]),
    ]);
    let (_, printed) = checked("load across a store", &ir, "pe");
    assert!(
        printed.contains("uint64_t v1 = *(uint64_t*)(rcx + 8);"),
        "{printed}"
    );
}

#[test]
fn stores_of_one_value_to_disjoint_bytes_print_as_one_assignment() {
    let ir = function(vec![block(
        0,
        &[],
        vec![
            store(based("rcx", 0), constant(0)),
            store(based("rcx", 8), constant(0)),
            store(based("rcx", 0x10), constant(0)),
            write("rax", constant(1)),
            ret(),
        ],
    )]);
    let (_, printed) = checked("chained stores", &ir, "pe");
    assert_eq!(
        body(&printed),
        [
            "*(uint64_t*)rcx = *(uint64_t*)(rcx + 8) = *(uint64_t*)(rcx + 0x10) = 0;",
            "return 1;",
            "}"
        ],
        "{printed}"
    );

    // Overlapping bytes keep their order: two lines.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            store(based("rcx", 0), constant(0)),
            store(based("rcx", 4), constant(0)),
            write("rax", constant(1)),
            ret(),
        ],
    )]);
    let (_, printed) = checked("overlapping stores", &ir, "pe");
    assert_eq!(body(&printed).len(), 4, "{printed}");
}

#[test]
fn a_mips_device_address_keeps_the_reset_and_configuration_writes() {
    use crate::ir::{Effect, MIPS_O32_IR_SCHEMA_VERSION, Value};
    let mut ir = function(vec![block(
        0,
        &[],
        vec![
            store(
                absolute(0xbf80_105a),
                Value::Constant {
                    value: 0x40,
                    bits: 16,
                },
            ),
            store(
                absolute(0xbf80_105a),
                Value::Constant {
                    value: 0x25,
                    bits: 16,
                },
            ),
            Effect::MipsReturn {
                target: crate::mips_ir::read_gpr(31),
            },
        ],
    )]);
    ir.schema_version = MIPS_O32_IR_SCHEMA_VERSION;
    let output = run(&ir, Some(side("ps-x-exe", "mipsel")));
    let printed = text(&output);
    assert!(printed.contains("0xbf80105a = 0x40;"), "{printed}");
    assert!(printed.contains("0xbf80105a = 0x25;"), "{printed}");
    check_citations("MIPS device writes", &output);
}

#[test]
fn a_store_overwritten_before_any_read_is_left_out_and_counted() {
    let ir = function(vec![block(
        0,
        &[],
        vec![
            store(based("rcx", 0), constant(1)),
            store(based("rdx", 0), constant(3)),
            store(based("rcx", 0), constant(2)),
            write("rax", constant(1)),
            ret(),
        ],
    )]);
    let (_, printed) = checked("overwritten store", &ir, "pe");
    assert!(
        printed.starts_with("// assumes: 1 store overwritten before any read not shown"),
        "{printed}"
    );
    assert_eq!(
        body(&printed),
        [
            "*(uint64_t*)rdx = 3;",
            "*(uint64_t*)rcx = 2;",
            "return 1;",
            "}"
        ],
        "{printed}"
    );

    // A load between the two keeps the first store.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            store(based("rcx", 0), constant(1)),
            write("rax", load(based("rdx", 0))),
            store(based("rcx", 0), constant(2)),
            ret(),
        ],
    )]);
    let (_, printed) = checked("store read between", &ir, "pe");
    assert!(printed.contains("*(uint64_t*)rcx = 1;"), "{printed}");
}

const OVERWRITTEN: &str = "1 store overwritten before any read not shown";

/// `slot = 1; slot = 2; return slot;` with `before` ahead of the pair and
/// `after` behind it, for the slot at entry offset -0x18.
fn slot_pair(before: Vec<Effect>, between: Vec<Effect>, after: Vec<Effect>) -> FunctionIr {
    let mut effects = before;
    effects.push(store(based("rsp", -0x18), constant(1)));
    effects.extend(between);
    effects.push(store(based("rsp", -0x18), constant(2)));
    effects.extend(after);
    effects.push(write("rax", load(based("rsp", -0x18))));
    effects.push(ret());
    function(vec![block(0, &[], effects)])
}

fn frame_address(root: &str, offset: i64) -> Effect {
    write(
        root,
        crate::ir::Value::Address {
            address: based("rsp", offset),
            bits: 64,
        },
    )
}

#[test]
fn an_overwritten_store_to_another_address_prints() {
    // The fixture of the test above under the current profile: the address
    // is no slot of the frame, so both writes print, in their order.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            store(based("rcx", 0), constant(1)),
            store(based("rdx", 0), constant(3)),
            store(based("rcx", 0), constant(2)),
            write("rax", constant(1)),
            ret(),
        ],
    )]);
    let (_, printed) = checked_now("both writes", &ir, "pe");
    let at = |line: &str| {
        printed
            .find(line)
            .unwrap_or_else(|| panic!("no {line}: {printed}"))
    };
    assert!(at("*rcx = 1;") < at("*rdx = 3;") && at("*rdx = 3;") < at("*rcx = 2;"));
    assert!(!printed.contains("overwritten"), "{printed}");
    let (_, printed) = checked_before("one write", &ir, "pe");
    assert!(printed.contains(OVERWRITTEN), "{printed}");
}

#[test]
fn an_overwritten_slot_is_left_out_only_while_nothing_else_can_reach_it() {
    let pass = |offset| {
        vec![
            frame_address("rcx", offset),
            call(CallConvention::MicrosoftX64, None),
        ]
    };
    let publish = || {
        vec![
            frame_address("rax", -0x18),
            store(based("rcx", 0), read("rax")),
        ]
    };
    for (name, ir, left_out) in [
        ("no address", slot_pair(vec![], vec![], vec![]), true),
        (
            "a write elsewhere between",
            slot_pair(vec![], vec![store(based("rcx", 0), constant(3))], vec![]),
            true,
        ),
        (
            "passed before",
            slot_pair(pass(-0x18), vec![], vec![]),
            false,
        ),
        (
            "an address below passed before",
            slot_pair(pass(-0x20), vec![], vec![]),
            false,
        ),
        (
            "an address above passed before",
            slot_pair(pass(-0x10), vec![], vec![]),
            true,
        ),
        ("passed after", slot_pair(vec![], vec![], pass(-0x18)), true),
        ("stored before", slot_pair(publish(), vec![], vec![]), false),
        (
            "stored between",
            slot_pair(vec![], publish(), vec![]),
            false,
        ),
    ] {
        let (_, printed) = checked_now(name, &ir, "pe");
        assert_eq!(printed.contains(OVERWRITTEN), left_out, "{name}: {printed}");
        let (_, before) = checked_before(name, &ir, "pe");
        assert!(before.contains(OVERWRITTEN), "{name}: {before}");
        if left_out {
            assert_eq!(printed, before, "{name}");
        }
    }
}

#[test]
fn an_address_that_leaves_on_a_path_to_the_pair_keeps_both_writes() {
    // `if (rdx != 0) f(&slot); slot = 1; slot = 2; return slot;` and the
    // same with the call in a loop behind the pair.
    let pair = |tail: Vec<Effect>| {
        let mut effects = vec![
            store(based("rsp", -0x18), constant(1)),
            store(based("rsp", -0x18), constant(2)),
        ];
        effects.extend(tail);
        effects
    };
    let pass = || {
        vec![
            frame_address("rcx", -0x18),
            call(CallConvention::MicrosoftX64, None),
        ]
    };
    let arm = function(vec![
        block(
            0,
            &[0x10, 3],
            vec![compare(read("rdx"), constant(0)), branch(0x10, Some("e"))],
        ),
        block(3, &[0x10], pass()),
        block(
            0x10,
            &[],
            pair(vec![write("rax", load(based("rsp", -0x18))), ret()]),
        ),
    ]);
    let (_, printed) = checked_now("one arm", &arm, "pe");
    assert!(!printed.contains(OVERWRITTEN), "{printed}");

    let mut around = pass();
    around.extend([compare(read("rax"), constant(0)), branch(0x10, Some("ne"))]);
    let turn = function(vec![
        block(0, &[0x10], vec![write("rbx", constant(0))]),
        block(0x10, &[0x10, 0x20], pair(around)),
        block(0x20, &[], vec![write("rax", constant(1)), ret()]),
    ]);
    let (_, printed) = checked_now("around a loop", &turn, "pe");
    assert!(!printed.contains(OVERWRITTEN), "{printed}");
}

#[test]
fn a_join_variable_is_declared_at_its_first_assignment_only_in_the_function_block() {
    // A loop: `x = 0; y = rcx; while (y != 0) { x += y; y -= 1; }`. Both
    // join variables are first assigned in the function's own block,
    // before anything reads them: declared there.
    let ir = crate::decompile::emit::tests::while_loop();
    let (_, printed) = checked("declared at assignment", &ir, "pe");
    let lines = body(&printed);
    assert_eq!(
        lines[..3],
        [
            "uint64_t v1 = 0;",
            "uint64_t v2 = rcx;",
            "while (v2 != 0) {"
        ],
        "{printed}"
    );

    // `if (rcx != 0) x = 1; else { *0x2000 = rcx; x = 2; }` then a tail
    // that reads x: x is first assigned inside an arm, so it is declared
    // after the header, where every arm and the tail see it.
    let ir = function(vec![
        block(
            0,
            &[0x10, 3],
            vec![
                write("rax", constant(1)),
                compare(read("rcx"), constant(0)),
                branch(0x10, Some("ne")),
            ],
        ),
        block(
            3,
            &[0x10],
            vec![
                store(absolute(0x2000), read("rcx")),
                write("rax", constant(2)),
            ],
        ),
        // A tail long enough not to be copied into both arms.
        block(
            0x10,
            &[],
            vec![
                store(absolute(0x3000), read("rax")),
                store(absolute(0x3010), read("rcx")),
                store(absolute(0x3020), read("rax")),
                store(absolute(0x3030), read("rcx")),
                store(absolute(0x3040), read("rax")),
                store(absolute(0x3050), read("rcx")),
                ret(),
            ],
        ),
    ]);
    let (_, printed) = checked("declared after the header", &ir, "pe");
    let lines = body(&printed);
    assert_eq!(lines.first(), Some(&"uint64_t v1;"), "{printed}");
    assert!(
        !lines.iter().any(|line| line.starts_with("uint64_t v1 =")),
        "{printed}"
    );
}

#[test]
fn only_the_store_into_the_argument_slot_is_left_out_with_its_stack_argument() {
    // Microsoft x64: `rsp -= 0x38; [rsp+0x20] = r10; [rsp+0x30] = r10;
    // f(1, 2, 3, 4, r10)`. The fifth argument is read from `rsp + 0x20` at
    // the call (32 bytes of home space, then the stack arguments); the
    // slot at `rsp + 0x28` is not written, so the argument list ends after
    // the fifth. The store at `rsp + 0x30` holds the same value but is not
    // the argument the call shows: it stays in the text, at entry offset
    // -0x38 + 0x30 = -8. (r10 is volatile, so neither store
    // is a save of a callee-saved register.)
    use crate::decompile::ssa_build::tests::add;
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rsp", add(read("rsp"), constant((-0x38i64) as u64))),
            store(based("rsp", 0x20), read("r10")),
            store(based("rsp", 0x30), read("r10")),
            write("r9", constant(4)),
            write("r8", constant(3)),
            write("rdx", constant(2)),
            write("rcx", constant(1)),
            call(CallConvention::MicrosoftX64, None),
            write("rsp", add(read("rsp"), constant(0x38))),
            ret(),
        ],
    )]);
    let (_, printed) = checked("argument slot", &ir, "pe");
    assert!(
        printed.contains("sub_9000(1, 2, 3, 4, /*?*/ r10)"),
        "the fifth argument is shown by the call:\n{printed}"
    );
    assert!(
        printed.contains("*(uint64_t*)(rsp - 8) = r10;"),
        "the store outside the argument slot is shown:\n{printed}"
    );
    assert!(
        printed.contains("1 store of stack arguments shown only as the arguments of their calls"),
        "{printed}"
    );
}

#[test]
fn a_run_of_stores_is_chained_eight_at_a_time() {
    // Ten stores of 0 to `rcx + 8 * i`: the first eight print as one
    // chained assignment, the last two as a second one.
    let mut effects: Vec<Effect> = (0..10)
        .map(|index| store(based("rcx", 8 * index), constant(0)))
        .collect();
    effects.push(write("rax", constant(1)));
    effects.push(ret());
    let ir = function(vec![block(0, &[], effects)]);
    let (_, printed) = checked("long chain", &ir, "pe");
    let lines = body(&printed);
    assert_eq!(
        lines,
        [
            "*(uint64_t*)rcx = *(uint64_t*)(rcx + 8) = *(uint64_t*)(rcx + 0x10) = \
             *(uint64_t*)(rcx + 0x18) = *(uint64_t*)(rcx + 0x20) = *(uint64_t*)(rcx + 0x28) = \
             *(uint64_t*)(rcx + 0x30) = *(uint64_t*)(rcx + 0x38) = 0;",
            "*(uint64_t*)(rcx + 0x40) = *(uint64_t*)(rcx + 0x48) = 0;",
            "return 1;",
            "}"
        ],
        "{printed}"
    );
}

#[test]
fn a_store_overwritten_only_far_later_stays_printed() {
    // `*rcx = 1;` then 70 stores to other bytes, then `*rcx = 2;`. The
    // search for the overwriting store looks at 64 values after a store,
    // so the first store is kept: the text shows more than it must, never
    // less.
    let mut effects = vec![store(based("rcx", 0), constant(1))];
    effects.extend((1..=70).map(|index| store(based("rdx", 8 * index), constant(index as u64))));
    effects.push(store(based("rcx", 0), constant(2)));
    effects.push(write("rax", constant(1)));
    effects.push(ret());
    let ir = function(vec![block(0, &[], effects)]);
    let (_, printed) = checked("far overwrite", &ir, "pe");
    assert!(printed.contains("*(uint64_t*)rcx = 1;"), "{printed}");
    assert!(printed.contains("*(uint64_t*)rcx = 2;"), "{printed}");
    assert!(
        !printed.contains("overwritten before any read"),
        "{printed}"
    );
}

#[test]
fn an_else_if_line_does_not_run_the_silent_statements_of_the_inner_else() {
    // `if (rcx == 0) *0x2000 = 1; else if (r8 != 0) *0x2008 = 2; else {
    // rax = *r11; *r9 = rax; *r10 = rax; *r9 = 7; }` and then a shared tail
    // too long to copy into the arms. `*r9 = rax` is overwritten before any
    // read, so it is not printed; it reads the load its own arm makes, so
    // the mechanised check must run it inside that arm, after the load. The
    // `} else if` line records only the left-out statements of the outer
    // else arm (here none): recording the inner else arm's there ran the
    // store before the load (found on ntdll 0x18011a090).
    let tail: Vec<Effect> = (0..48)
        .map(|index| store(absolute(0x3000 + 0x10 * index), read("rcx")))
        .chain([ret()])
        .collect();
    let ir = function(vec![
        block(
            0,
            &[0x60, 2],
            vec![compare(read("rcx"), constant(0)), branch(0x60, Some("e"))],
        ),
        block(
            2,
            &[0x50, 4],
            vec![compare(read("r8"), constant(0)), branch(0x50, Some("ne"))],
        ),
        block(
            4,
            &[0x80],
            vec![
                write("rax", load(based("r11", 0))),
                store(based("r9", 0), read("rax")),
                store(based("r10", 0), read("rax")),
                store(based("r9", 0), constant(7)),
            ],
        ),
        block(0x50, &[0x80], vec![store(absolute(0x2008), constant(2))]),
        block(0x60, &[0x80], vec![store(absolute(0x2000), constant(1))]),
        block(0x80, &[], tail),
    ]);
    let (_, printed) = checked("else-if silent statements", &ir, "pe");
    assert!(
        printed.contains("} else if ("),
        "the outer else arm prints as an else-if:
{printed}"
    );
    assert!(
        printed.contains("1 store overwritten before any read not shown"),
        "{printed}"
    );
}

#[test]
fn opaque_notes_cost_grows_linearly_with_the_effects() {
    // Each instruction is a call and the opaque memory side it shares, so
    // every opaque reason goes on its call's line. The planner's work over
    // the note list must not grow with the square of their number.
    use crate::decompile::condense::NOTE_PROBES;
    use crate::decompile::ssa_build::tests::instruction;
    use crate::ir::{IrBlock, LiftStatus};
    let count: u64 = 2_000;
    let mut instructions: Vec<_> = (0..count)
        .map(|index| {
            instruction(
                index,
                LiftStatus::Exact,
                vec![
                    call(CallConvention::MicrosoftX64, None),
                    Effect::Opaque {
                        reason: "memory side".to_owned(),
                    },
                ],
            )
        })
        .collect();
    instructions.push(instruction(count, LiftStatus::Exact, vec![ret()]));
    let ir = function(vec![IrBlock {
        start: 0,
        successors: Vec::new(),
        instructions,
    }]);
    NOTE_PROBES.with(|probes| probes.set(0));
    let output = run(&ir, Some(side("pe", "x86_64")));
    let probes = NOTE_PROBES.with(|probes| probes.get());
    eprintln!("note probes: {probes}");
    let printed = text(&output);
    assert!(
        printed.matches("memory side").count() as u64 >= count,
        "every reason is a comment:\n{}",
        &printed[..printed.len().min(2_000)]
    );
    assert!(
        probes <= 8 * count,
        "{probes} note probes for {count} opaque effects"
    );
}
