//! Switch statements from jump tables: recognition, layout, text and the
//! tree evaluator. Expected values are computed by hand from the fixture.

use crate::decompile::emit::tests::{check_citations, run, side, text};
use crate::decompile::emit_text::case_labels;
use crate::decompile::eval::{self, Exit, Machine, V};
use crate::decompile::pipeline::{GraphSideInfo, Output};
use crate::decompile::ssa_build::tests::{
    add, based, block, branch, compare, constant, function, read, slice, store, write,
};
use crate::ir::{
    BinaryOp, ControlTarget, Effect, EffectiveAddress, EffectiveAddressParts, FunctionIr, IrBlock,
    Location, Value,
};
use crate::jump_table::{IndexRemapEvidence, JumpTableEntry, JumpTableEvidence, SelectorProof};
use crate::ssa::Variable;

const TABLE: u64 = 0x5000;

fn and(left: Value, right: Value) -> Value {
    Value::Binary {
        op: BinaryOp::And,
        left: Box::new(left),
        right: Box::new(right),
        bits: 64,
    }
}

/// `jmp [TABLE + index * 8]`.
fn dispatch(index: &str) -> Effect {
    Effect::Branch {
        target: ControlTarget::Indirect {
            value: Value::Read {
                location: Box::new(Location::Memory {
                    address: EffectiveAddress::from(EffectiveAddressParts {
                        segment: None,
                        linear_bits: None,
                        base: None,
                        index: Some(slice(index, 0, 64)),
                        index_signed: false,
                        scale: 8,
                        displacement: TABLE as i64,
                        address_bits: 64,
                        absolute: None,
                    }),
                    bits: 64,
                }),
            },
        },
        condition: None,
    }
}

fn ret() -> Effect {
    Effect::Return { stack_pop_bytes: 0 }
}

/// Evidence for a table of 8-byte absolute destinations at `TABLE`.
pub(crate) fn evidence(targets: &[u64]) -> JumpTableEvidence {
    JumpTableEvidence {
        encoding: "absolute64".to_owned(),
        selector: "rcx".to_owned(),
        guard_address: 0,
        alternate_guard_address: None,
        index_remap: None,
        selector_proof: None,
        reentry_guards: Vec::new(),
        default_address: Some(0x100),
        table_address: TABLE,
        table_file_offset: TABLE,
        target_base: None,
        entries: targets
            .iter()
            .enumerate()
            .map(|(index, &target)| JumpTableEntry {
                index: index as u32,
                entry_address: TABLE + 8 * index as u64,
                file_offset: TABLE + 8 * index as u64,
                bytes: target
                    .to_le_bytes()
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect(),
                target_address: target,
            })
            .collect(),
        assumptions: Vec::new(),
    }
}

pub(crate) fn pe_side(jump: u64, table: JumpTableEvidence) -> GraphSideInfo {
    GraphSideInfo {
        jump_tables: vec![(jump, table)],
        ..side("pe", "x86_64")
    }
}

/// ```text
/// 0x00: rcx &= 3; if (rcx > 3) goto 0x100      (never taken)
/// 0x03: jmp [0x5000 + rcx * 8]                 0 -> 0x10, 1 -> 0x20, 2 -> 0x10, 3 -> 0x30
/// 0x10: rax = 1; return
/// 0x20: [0x6000] = 2; goto 0x30
/// 0x30: rax = rcx + 7; return
/// 0x100: rax = 0; return
/// ```
pub(crate) fn table_dispatch() -> FunctionIr {
    function(vec![
        block(
            0,
            &[0x100, 3],
            vec![
                write("rcx", and(read("rcx"), constant(3))),
                compare(read("rcx"), constant(3)),
                branch(0x100, Some("a")),
            ],
        ),
        block(3, &[0x10, 0x20, 0x30], vec![dispatch("rcx")]),
        block(0x10, &[], vec![write("rax", constant(1)), ret()]),
        block(
            0x20,
            &[0x30],
            vec![
                store(
                    EffectiveAddress::from(EffectiveAddressParts {
                        absolute: Some(0x6000),
                        ..based("rcx", 0).into_parts()
                    }),
                    constant(2),
                ),
                branch(0x30, None),
            ],
        ),
        block(
            0x30,
            &[],
            vec![
                write(
                    "rax",
                    Value::Binary {
                        op: BinaryOp::Add,
                        left: Box::new(read("rcx")),
                        right: Box::new(constant(7)),
                        bits: 64,
                    },
                ),
                ret(),
            ],
        ),
        block(0x100, &[], vec![write("rax", constant(0)), ret()]),
    ])
}

pub(crate) fn table_side() -> GraphSideInfo {
    pe_side(3, evidence(&[0x10, 0x20, 0x10, 0x30]))
}

/// Run the tree on seeds 1 to 8 and compare each with the IR trace, both
/// with the table as image memory. Returns the trees' traces.
fn traces(ir: &FunctionIr, output: &Output) -> Vec<(u64, eval::TreeTrace)> {
    let emitted = output.emitted.as_ref().expect("the emitter ran");
    let function = output.ssa.hir().expect("native HIR");
    (1..=8)
        .map(|seed| {
            let expected = eval::run_ir_with_image(ir, seed, 64, &emitted.tree.image).unwrap();
            let actual =
                eval::run_tree(function, &emitted.tree, &emitted.calls, seed, 10_000).unwrap();
            eval::check_refines_tree(&expected, &actual)
                .unwrap_or_else(|error| panic!("seed {seed}: {error}\n{}", text(output)));
            (seed, actual)
        })
        .collect()
}

#[test]
fn a_guarded_jump_table_is_a_switch_whose_cases_list_the_table_entries() {
    let ir = table_dispatch();
    let output = run(&ir, Some(table_side()));
    let text = text(&output);
    check_citations("table_dispatch", &output);
    assert!(text.contains("switch ("), "{text}");
    // Entries 0 and 2 share a destination, 1 and 3 have their own; the
    // destinations are laid out in address order 0x10, 0x20, 0x30.
    let first = text.find("case 0: case 2:").expect("entries 0 and 2");
    let second = text.find("case 1:").expect("entry 1");
    let third = text.find("case 3:").expect("entry 3");
    assert!(first < second && second < third, "{text}");
    // 0x20 continues in 0x30, the next case: it falls into it.
    assert!(!text[second..third].contains("break"), "{text}");
    assert!(!text.contains("goto"), "{text}");
    assert!(!text.contains("__jump_indirect"), "{text}");
    // The guard proves the dispatch goes nowhere else: complete.
    assert_eq!(
        output.decompilation.status,
        crate::decompile::DecompilationStatus::Complete,
        "{text}\n{:?}",
        output.decompilation.unknowns
    );
}

#[test]
fn remapped_switch_reads_both_spans_and_keeps_repeated_case_labels() {
    let map = TABLE - 4;
    let mut ir = table_dispatch();
    ir.blocks[1] = block(
        3,
        &[0x10, 0x20, 0x30],
        vec![
            write(
                "r8",
                Value::Extend {
                    value: Box::new(Value::Read {
                        location: Box::new(Location::Memory {
                            address: based("rcx", map as i64),
                            bits: 8,
                        }),
                    }),
                    bits: 64,
                    signed: false,
                },
            ),
            dispatch("r8"),
        ],
    );
    let mut proof = evidence(&[0x10, 0x20, 0x10, 0x30]);
    proof.index_remap = Some(IndexRemapEvidence {
        address: map,
        file_offset: map,
        bytes: "00010002".into(),
    });
    for (entry, slot) in proof.entries.iter_mut().zip([0, 1, 0, 2]) {
        entry.entry_address = TABLE + slot * 8;
        entry.file_offset = entry.entry_address;
    }
    let output = run(&ir, Some(pe_side(4, proof.clone())));
    let source = text(&output);
    assert!(
        source.contains("switch (") && source.contains("case 0: case 2:"),
        "{source}"
    );
    assert!(!source.contains("__jump_indirect"), "{source}");
    let tree = &output.emitted.as_ref().unwrap().tree;
    for (address, byte) in (map..TABLE).zip([0, 1, 0, 2]) {
        assert!(tree.image.contains(&(address, byte)));
    }
    traces(&ir, &output);

    proof.entries[2].bytes = "2000000000000000".into();
    let conflicted = run(&ir, Some(pe_side(4, proof)));
    assert!(text(&conflicted).contains("__jump_indirect"));
}

#[test]
fn rounded_switch_checks_each_original_selector_before_rendering_cases() {
    let mut ir = table_dispatch();
    ir.blocks[1] = block(
        3,
        &[0x10, 0x20, 0x30],
        vec![
            write(
                "r8",
                Value::Binary {
                    op: BinaryOp::ShiftRight,
                    left: Box::new(and(add(read("rcx"), constant(1)), constant(!1))),
                    right: Box::new(constant(1)),
                    bits: 64,
                },
            ),
            dispatch("r8"),
        ],
    );
    let mut proof = evidence(&[0x10, 0x20, 0x30]);
    proof.selector_proof = Some(SelectorProof::RoundedUnsigned {
        compare_address: 1,
        source: "rcx".into(),
        input_upper_bound: 3,
        addend: 1,
        mask: !1,
        shift: 1,
        calculation_addresses: vec![3],
    });
    // CLI and MCP can transport the mask without losing low bits in a JSON number.
    let mut serialized = serde_json::to_value(&proof).unwrap();
    assert_eq!(serialized["selector_proof"]["mask"], "0xfffffffffffffffe");
    let roundtrip: JumpTableEvidence = serde_json::from_value(serialized.clone()).unwrap();
    assert_eq!(roundtrip.selector_proof, proof.selector_proof);
    serialized["selector_proof"]["mask"] = serde_json::Value::from(!1_u64);
    let roundtrip: JumpTableEvidence = serde_json::from_value(serialized).unwrap();
    assert_eq!(roundtrip.selector_proof, proof.selector_proof);
    let output = run(&ir, Some(pe_side(4, proof.clone())));
    let source = text(&output);
    assert!(
        source.contains("switch (") && source.contains("case 1: case 2:"),
        "{source}"
    );
    assert!(!source.contains("__jump_indirect"), "{source}");
    traces(&ir, &output);

    let Some(SelectorProof::RoundedUnsigned { addend, .. }) = &mut proof.selector_proof else {
        unreachable!()
    };
    *addend = 0;
    let mismatched = run(&ir, Some(pe_side(4, proof)));
    assert!(text(&mismatched).contains("__jump_indirect"));
}

#[test]
fn the_tree_of_a_switch_runs_each_case_as_computed_by_hand() {
    let ir = table_dispatch();
    let output = run(&ir, Some(table_side()));
    let rcx = Variable::Register { root: "rcx".into() };
    let rax = Variable::Register { root: "rax".into() };
    let mut seen = [false; 4];
    for (seed, trace) in traces(&ir, &output) {
        let Some(V::Int(Some(entry))) = Some(Machine::new(seed).variable(&rcx)) else {
            panic!("seed {seed}: rcx has an initial value");
        };
        let index = (entry & 3) as usize;
        seen[index] = true;
        // By hand: entries 0 and 2 return 1; entry 1 stores 2 at 0x6000 and
        // returns 1 + 7; entry 3 returns 3 + 7.
        let expected: u128 = match index {
            0 | 2 => 1,
            1 => 8,
            _ => 10,
        };
        assert!(
            matches!(trace.exit, Exit::Return { .. }),
            "{:?}",
            trace.exit
        );
        let returned = trace
            .observed
            .iter()
            .find(|(variable, _)| *variable == rax)
            .map(|(_, value)| value.clone());
        assert_eq!(returned, Some(V::Int(Some(expected))), "seed {seed}");
        let stores = trace
            .events
            .iter()
            .filter(|event| {
                matches!(
                    event,
                    eval::Event::Store {
                        address: 0x6000,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(stores, usize::from(index == 1), "seed {seed}");
    }
    // The seeds reach more than one case.
    assert!(
        seen.iter().filter(|&&reached| reached).count() >= 2,
        "{seen:?}"
    );
}

#[test]
fn a_table_whose_bytes_disagree_with_its_destinations_stays_an_indirect_jump() {
    let ir = table_dispatch();
    let mut table = evidence(&[0x10, 0x20, 0x10, 0x30]);
    // Entry 3's bytes name 0x10, its recorded destination 0x30.
    table.entries[3].bytes = "1000000000000000".to_owned();
    let output = run(&ir, Some(pe_side(3, table)));
    let text = text(&output);
    assert!(!text.contains("switch ("), "{text}");
    assert!(text.contains("__jump_indirect"), "{text}");
}

#[test]
fn a_guard_that_admits_more_values_than_the_table_lists_is_no_switch() {
    let ir = table_dispatch();
    // Three entries, but the guard lets 0 ..= 3 through.
    let output = run(&ir, Some(pe_side(3, evidence(&[0x10, 0x20, 0x10]))));
    let text = text(&output);
    assert!(!text.contains("switch ("), "{text}");
}

/// The dispatch inside a loop: each case goes back to the loop header,
/// one leaves the loop.
///
/// ```text
/// 0x00: rax = 0
/// 0x10: rcx = [0x7000]; rcx &= 1; if (rcx > 1) goto 0x40
/// 0x13: jmp [0x5000 + rcx * 8]            0 -> 0x20, 1 -> 0x30
/// 0x20: rax += 1; [0x7000] = rax; goto 0x10
/// 0x30: return
/// 0x40: return
/// ```
pub(crate) fn looped_dispatch() -> FunctionIr {
    let mut blocks = vec![
        block(
            0,
            &[0x10],
            vec![write("rax", constant(0)), branch(0x10, None)],
        ),
        block(
            0x10,
            &[0x40, 0x14],
            vec![
                write(
                    "rcx",
                    crate::decompile::ssa_build::tests::load(EffectiveAddress::from(
                        EffectiveAddressParts {
                            absolute: Some(0x7000),
                            ..based("rcx", 0).into_parts()
                        },
                    )),
                ),
                write("rcx", and(read("rcx"), constant(1))),
                compare(read("rcx"), constant(1)),
                branch(0x40, Some("a")),
            ],
        ),
        block(0x14, &[0x20, 0x30], vec![dispatch("rcx")]),
        block(
            0x20,
            &[0x10],
            vec![
                write(
                    "rax",
                    Value::Binary {
                        op: BinaryOp::Add,
                        left: Box::new(read("rax")),
                        right: Box::new(constant(1)),
                        bits: 64,
                    },
                ),
                store(
                    EffectiveAddress::from(EffectiveAddressParts {
                        absolute: Some(0x7000),
                        ..based("rcx", 0).into_parts()
                    }),
                    read("rax"),
                ),
                branch(0x10, None),
            ],
        ),
        block(0x30, &[], vec![ret()]),
        block(0x40, &[], vec![ret()]),
    ];
    blocks.sort_by_key(|block: &IrBlock| block.start);
    function(blocks)
}

#[test]
fn a_switch_inside_a_loop_continues_the_loop_and_keeps_the_trace() {
    let ir = looped_dispatch();
    let output = run(&ir, Some(pe_side(0x14, evidence(&[0x20, 0x30]))));
    let text = text(&output);
    check_citations("looped_dispatch", &output);
    assert!(text.contains("switch ("), "{text}");
    assert!(
        text.contains("case 0:") && text.contains("case 1:"),
        "{text}"
    );
    assert!(!text.contains("__jump_indirect"), "{text}");
    traces(&ir, &output);
}

/// A guard that does send values elsewhere, and a table entry that goes
/// where the guard does.
///
/// ```text
/// 0x00: rcx &= 7; if (rcx > 2) goto 0x100      (taken for 3 ..= 7)
/// 0x03: jmp [0x5000 + rcx * 8]                 0 -> 0x10, 1 -> 0x100, 2 -> 0x20
/// 0x10: rax = 1; return
/// 0x20: rax = rcx + 5; return
/// 0x100: rax = 0; return
/// ```
pub(crate) fn defaulted_dispatch() -> FunctionIr {
    function(vec![
        block(
            0,
            &[0x100, 3],
            vec![
                write("rcx", and(read("rcx"), constant(7))),
                compare(read("rcx"), constant(2)),
                branch(0x100, Some("a")),
            ],
        ),
        block(3, &[0x10, 0x20, 0x100], vec![dispatch("rcx")]),
        block(0x10, &[], vec![write("rax", constant(1)), ret()]),
        block(
            0x20,
            &[],
            vec![
                write(
                    "rax",
                    Value::Binary {
                        op: BinaryOp::Add,
                        left: Box::new(read("rcx")),
                        right: Box::new(constant(5)),
                        bits: 64,
                    },
                ),
                ret(),
            ],
        ),
        block(0x100, &[], vec![write("rax", constant(0)), ret()]),
    ])
}

#[test]
fn the_default_of_a_folded_guard_takes_values_past_the_table_and_entries_that_go_there() {
    let ir = defaulted_dispatch();
    let output = run(&ir, Some(pe_side(3, evidence(&[0x10, 0x100, 0x20]))));
    let text = text(&output);
    check_citations("defaulted_dispatch", &output);
    assert!(text.contains("switch ("), "{text}");
    assert!(text.contains("default:"), "{text}");
    // Entry 1 goes where the guard sends 3 ..= 7: it is the default's, and
    // no case lists it.
    assert!(
        text.contains("case 0:") && text.contains("case 2:"),
        "{text}"
    );
    assert!(!text.contains("case 1:"), "{text}");
    assert!(!text.contains("__jump_indirect"), "{text}");
    let rcx = Variable::Register { root: "rcx".into() };
    let rax = Variable::Register { root: "rax".into() };
    let mut reached = [false; 8];
    let emitted = output.emitted.as_ref().expect("the emitter ran");
    let function = output.ssa.hir().expect("native HIR");
    for seed in 1..=64 {
        let Some(V::Int(Some(entry))) = Some(Machine::new(seed).variable(&rcx)) else {
            panic!("seed {seed}: rcx has an initial value");
        };
        let index = (entry & 7) as usize;
        reached[index] = true;
        let expected = eval::run_ir_with_image(&ir, seed, 64, &emitted.tree.image).unwrap();
        let actual = eval::run_tree(function, &emitted.tree, &emitted.calls, seed, 10_000).unwrap();
        eval::check_refines_tree(&expected, &actual)
            .unwrap_or_else(|error| panic!("seed {seed}: {error}\n{text}"));
        // By hand: 0 returns 1, 2 returns 2 + 5, 1 and 3 ..= 7 return 0.
        let value: u128 = match index {
            0 => 1,
            2 => 7,
            _ => 0,
        };
        let returned = actual
            .observed
            .iter()
            .find(|(variable, _)| *variable == rax)
            .map(|(_, value)| value.clone());
        assert_eq!(returned, Some(V::Int(Some(value))), "seed {seed}\n{text}");
    }
    // The seeds reach a case, the entry that goes to the default, and a
    // value past the table.
    assert!(reached[0] || reached[2], "{reached:?}");
    assert!(reached[1], "{reached:?}");
    assert!(reached[3..].iter().any(|&seen| seen), "{reached:?}");
}

/// The shape of a C `switch` without `default`: the guard skips to where the
/// cases meet. With `phi`, the cases set RAX, which the join reads, so the
/// guard's arm copies 0 into the join's variable; without, the cases store
/// and nothing is copied on the guard's arm.
///
/// ```text
/// 0x00: [rax = 0]; rcx &= 3; if (rcx > 1) goto 0x100
/// 0x0n: jmp [0x5000 + rcx * 8]          0 -> 0x10, 1 -> 0x20
/// 0x10: rax = 1  or  [0x7000] = 1; goto 0x100
/// 0x20: rax = 2  or  [0x7008] = 2; goto 0x100
/// 0x100: [0x6000] = rax; ... [0x6078] = rax; return
/// ```
pub(crate) fn joined_dispatch(phi: bool) -> (FunctionIr, u64) {
    let mut guard = Vec::new();
    if phi {
        guard.push(write("rax", constant(0)));
    }
    guard.extend([
        write("rcx", and(read("rcx"), constant(3))),
        compare(read("rcx"), constant(1)),
        branch(0x100, Some("a")),
    ]);
    let jump = guard.len() as u64;
    let case = |value: u64| {
        if phi {
            write("rax", constant(value))
        } else {
            store(
                EffectiveAddress::from(EffectiveAddressParts {
                    absolute: Some(0x7000 + 8 * (value - 1)),
                    ..based("rcx", 0).into_parts()
                }),
                constant(value),
            )
        }
    };
    let ir = function(vec![
        block(0, &[0x100, jump], guard),
        block(jump, &[0x10, 0x20], vec![dispatch("rcx")]),
        block(0x10, &[0x100], vec![case(1), branch(0x100, None)]),
        block(0x20, &[0x100], vec![case(2), branch(0x100, None)]),
        block(0x100, &[], join_tail()),
    ]);
    (ir, jump)
}

/// `[0x6000] = rax; [0x6008] = rax; ... [0x6078] = rax; return`: sixteen
/// stores, too long to be copied into each case.
fn join_tail() -> Vec<Effect> {
    let mut effects: Vec<Effect> = (0..16)
        .map(|index| {
            store(
                EffectiveAddress::from(EffectiveAddressParts {
                    absolute: Some(0x6000 + 8 * index),
                    ..based("rcx", 0).into_parts()
                }),
                read("rax"),
            )
        })
        .collect();
    effects.push(ret());
    effects
}

#[test]
fn a_guard_that_skips_to_the_join_prints_no_empty_default() {
    let rcx = Variable::Register { root: "rcx".into() };
    let rax = Variable::Register { root: "rax".into() };
    for phi in [true, false] {
        let (ir, jump) = joined_dispatch(phi);
        let output = run(&ir, Some(pe_side(jump, evidence(&[0x10, 0x20]))));
        let text = text(&output);
        check_citations("joined_dispatch", &output);
        assert!(text.contains("switch ("), "{text}");
        assert!(!text.contains("__jump_indirect"), "{text}");
        // C11 6.8.1: a label, `default:` included, labels a statement; one
        // right before `}` labels none, and the text does not compile.
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        for pair in lines.windows(2) {
            assert!(
                !((pair[0] == "default:" || pair[0].starts_with("case ")) && pair[1] == "}"),
                "{text}"
            );
        }
        let emitted = output.emitted.as_ref().expect("the emitter ran");
        let function = output.ssa.hir().expect("native HIR");
        for seed in 1..=16 {
            let machine = Machine::new(seed);
            let (Some(V::Int(Some(entry))), Some(V::Int(Some(initial)))) =
                (Some(machine.variable(&rcx)), Some(machine.variable(&rax)))
            else {
                panic!("seed {seed}: rcx and rax have initial values");
            };
            let expected = eval::run_ir_with_image(&ir, seed, 64, &emitted.tree.image).unwrap();
            let actual =
                eval::run_tree(function, &emitted.tree, &emitted.calls, seed, 10_000).unwrap();
            eval::check_refines_tree(&expected, &actual).unwrap_or_else(|error| {
                panic!(
                    "seed {seed}: {error}
{text}"
                )
            });
            let stored = |address: u64| {
                actual.events.iter().find_map(|event| match event {
                    eval::Event::Store {
                        address: at, value, ..
                    } if *at == address => Some(*value),
                    _ => None,
                })
            };
            // By hand. With the variable: rcx & 3 is 0 -> 1 at 0x6000, 1 ->
            // 2, 2 or 3 -> 0. Without: 0 -> 1 at 0x7000, 1 -> 2 at 0x7008,
            // and 0x6000 receives the entry RAX on every path.
            let index = entry & 3;
            if phi {
                let value = [1, 2, 0, 0][index as usize];
                assert_eq!(
                    stored(0x6000),
                    Some(Some(value)),
                    "seed {seed}
{text}"
                );
            } else {
                assert_eq!(
                    stored(0x6000),
                    Some(Some(initial)),
                    "seed {seed}
{text}"
                );
                assert_eq!(
                    stored(0x7000),
                    (index == 0).then_some(Some(1)),
                    "seed {seed}
{text}"
                );
                assert_eq!(
                    stored(0x7008),
                    (index == 1).then_some(Some(2)),
                    "seed {seed}
{text}"
                );
            }
        }
    }
}

#[test]
fn a_signed_guard_is_no_switch() {
    // `if ((int64_t)rcx > 2) goto 0x100` lets every negative value through
    // to the dispatch, which the three entries do not cover.
    let mut ir = defaulted_dispatch();
    let Effect::Branch { condition, .. } = &mut ir.blocks[0].instructions[2].effects[0] else {
        panic!("the guard's branch");
    };
    *condition = Some("g".to_owned());
    let output = run(&ir, Some(pe_side(3, evidence(&[0x10, 0x100, 0x20]))));
    let text = text(&output);
    assert!(!text.contains("switch ("), "{text}");
    assert!(text.contains("__jump_indirect"), "{text}");
}

#[test]
fn case_labels_merge_runs_of_three_or_more_values() {
    // By hand: 0, 1, 2 is a run of three; 5 stands alone; 7, 8 is a run of
    // two, printed one by one.
    assert_eq!(
        case_labels(&[8, 0, 2, 1, 5, 7]),
        "case 0 ... 2: case 5: case 7: case 8:"
    );
    assert_eq!(case_labels(&[3]), "case 3:");
    assert_eq!(case_labels(&[16, 17, 18, 19]), "case 0x10 ... 0x13:");
}

/// The variable an unoptimized function keeps in its frame: the 64 bits at
/// `rsp - 0x18`.
fn frame_variable() -> Value {
    Value::Read {
        location: Box::new(Location::Memory {
            address: based("rsp", -0x18),
            bits: 64,
        }),
    }
}

/// `table_dispatch` as unoptimized code writes it: the guard compares the
/// variable read from memory and the dispatch reads it again.
///
/// ```text
/// 0x00: rdx = [rsp - 0x18]; if (rdx > 3) goto 0x100
/// 0x04: rax = [rsp - 0x18]; jmp [0x5000 + rax * 8]
/// ```
fn reloaded_dispatch() -> FunctionIr {
    let mut ir = table_dispatch();
    ir.blocks[0] = block(
        0,
        &[0x100, 3],
        vec![
            write("rdx", frame_variable()),
            compare(read("rdx"), constant(3)),
            branch(0x100, Some("a")),
        ],
    );
    ir.blocks[1] = block(
        3,
        &[0x10, 0x20, 0x30],
        vec![write("rax", frame_variable()), dispatch("rax")],
    );
    ir
}

/// The table of `table_side` behind the jump at 4, the second instruction
/// of the dispatch block.
fn reloaded_side() -> GraphSideInfo {
    pe_side(4, evidence(&[0x10, 0x20, 0x10, 0x30]))
}

#[test]
fn a_selector_read_again_from_the_compared_memory_is_a_switch_under_its_layer() {
    use crate::decompile::emit::tests::run_profile;
    use crate::decompile::profile;
    let ir = reloaded_dispatch();
    let layer = profile::with_unoptimized_switches(profile::native());
    assert!(layer.has_unoptimized_switches() && !profile::native().has_unoptimized_switches());
    // Without the layer the text stays as it was.
    let before = text(&run_profile(&ir, Some(reloaded_side()), profile::native()));
    assert!(before.contains("__jump_indirect"), "{before}");
    assert!(!before.contains("switch ("), "{before}");
    let output = run_profile(&ir, Some(reloaded_side()), layer);
    let source = text(&output);
    check_citations("reloaded_dispatch", &output);
    assert!(source.contains("switch ("), "{source}");
    assert!(source.contains("case 0: case 2:"), "{source}");
    assert!(!source.contains("__jump_indirect"), "{source}");
    // The tree runs each case as the IR does.
    traces(&ir, &output);

    // A store to the variable between the guard and the dispatch: the
    // second read may see another value, so there is no switch.
    let mut stored = reloaded_dispatch();
    stored.blocks[1] = block(
        3,
        &[0x10, 0x20, 0x30],
        vec![
            store(based("rsp", -0x18), read("rsi")),
            write("rax", frame_variable()),
            dispatch("rax"),
        ],
    );
    let source = text(&run_profile(
        &stored,
        Some(pe_side(5, evidence(&[0x10, 0x20, 0x10, 0x30]))),
        layer,
    ));
    assert!(!source.contains("switch ("), "{source}");
    assert!(source.contains("__jump_indirect"), "{source}");
    // A read of another variable is no selector either.
    let mut other = reloaded_dispatch();
    other.blocks[1] = block(
        3,
        &[0x10, 0x20, 0x30],
        vec![
            write(
                "rax",
                Value::Read {
                    location: Box::new(Location::Memory {
                        address: based("rsp", -0x20),
                        bits: 64,
                    }),
                },
            ),
            dispatch("rax"),
        ],
    );
    let source = text(&run_profile(&other, Some(reloaded_side()), layer));
    assert!(!source.contains("switch ("), "{source}");
}

/// A dispatch that computes the address of its jump in the selector's own
/// register, and paths that return what the register holds: the selector
/// behind the guard, the address behind entry 1.
///
/// ```text
/// 0x00: rax = rdi & 3; if (rax > 3) goto 0x100      (never taken)
/// 0x03: rax = [0x5000 + rax * 8]; jmp rax           0, 2 -> 0x10, 1 -> 0x20, 3 -> 0x30
/// 0x10: rax = 1; goto 0x100
/// 0x20: [0x6000] = 2; goto 0x100
/// 0x30: rax = 3; goto 0x100
/// 0x100: return
/// ```
fn dispatch_over_its_selector() -> FunctionIr {
    let Effect::Branch {
        target: ControlTarget::Indirect { value: row },
        ..
    } = dispatch("rax")
    else {
        unreachable!("an indirect jump");
    };
    let leave = |effect| vec![effect, branch(0x100, None)];
    let absolute = EffectiveAddress::from(EffectiveAddressParts {
        absolute: Some(0x6000),
        ..based("rcx", 0).into_parts()
    });
    function(vec![
        block(
            0,
            &[0x100, 3],
            vec![
                write("rax", and(read("rdi"), constant(3))),
                compare(read("rax"), constant(3)),
                branch(0x100, Some("a")),
            ],
        ),
        block(
            3,
            &[0x10, 0x20, 0x30],
            vec![
                write("rax", row),
                Effect::Branch {
                    target: ControlTarget::Indirect { value: read("rax") },
                    condition: None,
                },
            ],
        ),
        block(0x10, &[0x100], leave(write("rax", constant(1)))),
        block(0x20, &[0x100], leave(store(absolute, constant(2)))),
        block(0x30, &[0x100], leave(write("rax", constant(3)))),
        block(0x100, &[], vec![ret()]),
    ])
}

/// The jump reads the address alone, so the address could take over the
/// variable of the selector, and `switch` then tested the address. A profile
/// of 0.2.5 keeps that text; with semantic bit 89 the selector is read at the
/// jump.
#[test]
fn the_address_of_a_jump_does_not_take_over_the_variable_its_switch_tests() {
    use crate::decompile::emit::tests::run_profile;
    use crate::decompile::profile;
    let ir = dispatch_over_its_selector();
    let shown = |profile| run_profile(&ir, Some(reloaded_side()), profile);
    // The seeds on which the tree does what the code does.
    let right = |output: &Output| {
        let emitted = output.emitted.as_ref().expect("the emitter ran");
        let function = output.ssa.hir().expect("native HIR");
        let runs = |seed: &u64| {
            let expected = eval::run_ir_with_image(&ir, *seed, 64, &emitted.tree.image).unwrap();
            eval::run_tree(function, &emitted.tree, &emitted.calls, *seed, 10_000)
                .is_ok_and(|actual| eval::check_refines_tree(&expected, &actual).is_ok())
        };
        (1..=8).filter(runs).count()
    };
    let old = shown(profile::before_outputs_026());
    let new = shown(profile::current());
    for output in [&old, &new] {
        let source = text(output);
        assert_eq!(source.matches("switch (").count(), 1, "{source}");
        assert!(source.contains("case 0: case 2:"), "{source}");
    }
    assert!(right(&old) < 8, "{}", text(&old));
    assert_eq!(right(&new), 8, "{}", text(&new));
    check_citations("dispatch_over_its_selector", &new);
}

/// `mfence` between the comparison and the second read: another thread may
/// have written the variable, so the value that passed the guard is not
/// known to be the one the jump uses. `sfence` orders no load.
#[test]
fn a_selector_read_again_behind_a_fence_is_not_the_compared_one() {
    use crate::decompile::emit::tests::run_profile;
    use crate::decompile::profile;
    let shown = |bytes: &str| {
        let mut ir = reloaded_dispatch();
        ir.blocks[1] = block(
            3,
            &[0x10, 0x20, 0x30],
            vec![Effect::Nop, write("rax", frame_variable()), dispatch("rax")],
        );
        ir.blocks[1].instructions[0].bytes = bytes.into();
        let side = pe_side(5, evidence(&[0x10, 0x20, 0x10, 0x30]));
        text(&run_profile(&ir, Some(side), profile::current()))
    };
    let source = shown("0faef8");
    assert!(source.contains("switch ("), "{source}");
    assert!(source.contains("__sfence();"), "{source}");
    let source = shown("0faef0");
    assert!(!source.contains("switch ("), "{source}");
    assert!(source.contains("__jump_indirect"), "{source}");
}

/// Clang's unoptimized form: the guard's block stores the selector to a
/// frame slot, tests the register, and the dispatch reads the slot.
///
/// ```text
/// 0x00: [rsp - 0x18] = rcx; if (rcx > 3) goto 0x100
/// 0x03: rax = [rsp - 0x18]; jmp [0x5000 + rax * 8]
/// ```
#[test]
fn a_selector_read_from_the_slot_the_guard_stored_it_to_is_a_switch_under_its_layer() {
    use crate::decompile::emit::tests::run_profile;
    use crate::decompile::profile;
    let mut ir = table_dispatch();
    ir.blocks[0] = block(
        0,
        &[0x100, 3],
        vec![
            store(based("rsp", -0x18), read("rcx")),
            compare(read("rcx"), constant(3)),
            branch(0x100, Some("a")),
        ],
    );
    ir.blocks[1] = block(
        3,
        &[0x10, 0x20, 0x30],
        vec![write("rax", frame_variable()), dispatch("rax")],
    );
    let layer = profile::with_unoptimized_switches(profile::native());
    let before = text(&run_profile(&ir, Some(reloaded_side()), profile::native()));
    assert!(before.contains("__jump_indirect"), "{before}");
    let output = run_profile(&ir, Some(reloaded_side()), layer);
    let source = text(&output);
    assert!(source.contains("switch ("), "{source}");
    assert!(source.contains("case 0: case 2:"), "{source}");
    assert!(!source.contains("__jump_indirect"), "{source}");
    traces(&ir, &output);
    // Another register stored: the slot does not hold the selector.
    ir.blocks[0].instructions[0].effects[0] = store(based("rsp", -0x18), read("rdx"));
    let source = text(&run_profile(&ir, Some(reloaded_side()), layer));
    assert!(!source.contains("switch ("), "{source}");
}

/// ```text
/// 0x00: rcx &= mask                            (no guard)
/// 0x01: jmp [0x5000 + rcx * 8]                 0 -> 0x10, 1 -> 0x20, 2 -> 0x10, 3 -> 0x30
/// 0x10: rax = 1; return
/// 0x20: [0x6000] = 2; goto 0x30
/// 0x30: rax = rcx + 7; return
/// ```
fn masked_dispatch(mask: u64) -> FunctionIr {
    let mut ir = table_dispatch();
    ir.blocks[0] = block(
        0,
        &[0x10, 0x20, 0x30],
        vec![
            write("rcx", and(read("rcx"), constant(mask))),
            dispatch("rcx"),
        ],
    );
    ir.blocks.remove(1);
    ir.blocks.retain(|block| block.start != 0x100);
    ir
}

/// The evidence the masked x86-64 reader records: the AND is the guard and
/// there is no default.
fn masked_evidence() -> JumpTableEvidence {
    JumpTableEvidence {
        encoding: "x86_64_absolute_u64".to_owned(),
        default_address: None,
        ..evidence(&[0x10, 0x20, 0x10, 0x30])
    }
}

/// A table whose selector is masked to its low two bits has a row for each
/// of the four values the mask leaves: the dispatch is a switch on the
/// masked value with those four labels and no default, complete, and it
/// runs as the IR does.
#[test]
fn a_masked_jump_table_is_a_switch_on_the_mask_without_a_default() {
    let ir = masked_dispatch(3);
    let output = run(&ir, Some(pe_side(1, masked_evidence())));
    let text = text(&output);
    check_citations("masked_dispatch", &output);
    assert!(text.contains("switch ("), "{text}");
    assert!(text.contains("case 0: case 2:"), "{text}");
    assert!(
        text.contains("case 1:") && text.contains("case 3:"),
        "{text}"
    );
    assert!(!text.contains("default:"), "{text}");
    assert!(!text.contains("__jump_indirect"), "{text}");
    assert_eq!(
        output.decompilation.status,
        crate::decompile::DecompilationStatus::Complete,
        "{text}\n{:?}",
        output.decompilation.unknowns
    );
    traces(&ir, &output);
}

/// The mask must leave exactly the rows' values: with `rcx & 7` eight values
/// reach a four-row table, and evidence of another encoding (not the x86-64
/// reader's) without a default is no masked table either. The jump stays.
#[test]
fn a_masked_switch_needs_the_rows_of_every_value_the_mask_leaves() {
    let wide = run(&masked_dispatch(7), Some(pe_side(1, masked_evidence())));
    assert!(text(&wide).contains("__jump_indirect"), "{}", text(&wide));
    let other = JumpTableEvidence {
        default_address: None,
        ..evidence(&[0x10, 0x20, 0x10, 0x30])
    };
    let foreign = run(&masked_dispatch(3), Some(pe_side(1, other)));
    assert!(
        text(&foreign).contains("__jump_indirect"),
        "{}",
        text(&foreign)
    );
}

/// A64 code of a hardened arm64e jump table behind a guard:
///
/// ```text
/// 0x1000: cmp w0, #2; b.hi 0x1044
/// 0x1008: mov w16, w0 (or `copy`); cmp x16, #2; csel x16, x16, xzr, ls
///         adrp x17, 0x2000; add x17, x17, #0
///         ldrsw x16, [x17, x16, lsl #2]; 0x1020: adr x17, 0x1020
///         add x16, x17, x16; br x16      rows 0xc, 0x14, 0x1c
/// 0x102c: mov w0, #10; ret
/// 0x1034: mov w0, #20; ret
/// 0x103c: mov w0, #30; ret
/// 0x1044: mov w0, #0; ret
/// ```
fn clamped_graph(encoding: &str, copy: u32) -> crate::analysis::FunctionGraph {
    use crate::analysis::{AnalysisStatus, Block, InstructionRecord};
    const RET: u32 = 0xd65f_03c0;
    let record = |address: u64, word: u32, flow: &str, successors: &[u64]| InstructionRecord {
        address,
        size: 4,
        bytes: crate::analysis::RecordBytes::from_hex(&format!("{:08x}", word.swap_bytes()))
            .unwrap(),
        text: String::new(),
        flow: flow.to_owned().into(),
        successors: successors.into(),
        thumb_it: None,
        jump_table: None,
        go_call: None,
        pe_import: None,
        xbe_kernel_import: None,
    };
    let straight = |start: u64, words: &[u32]| {
        let mut instructions = Vec::new();
        for (index, &word) in words.iter().enumerate() {
            let address = start + 4 * index as u64;
            let last = index + 1 == words.len();
            let next = [address + 4];
            instructions.push(record(
                address,
                word,
                if last && word == RET {
                    "return"
                } else {
                    "next"
                },
                if last { &[] } else { &next },
            ));
        }
        instructions
    };
    let rows = [0xc_i32, 0x14, 0x1c];
    let evidence = JumpTableEvidence {
        encoding: encoding.to_owned(),
        selector: "x16".to_owned(),
        guard_address: 0x1010,
        alternate_guard_address: None,
        index_remap: None,
        selector_proof: None,
        reentry_guards: Vec::new(),
        default_address: None,
        table_address: 0x2000,
        table_file_offset: 0x2000,
        target_base: Some(0x1020),
        entries: rows
            .iter()
            .enumerate()
            .map(|(index, &row)| JumpTableEntry {
                index: index as u32,
                entry_address: 0x2000 + 4 * index as u64,
                file_offset: 0x2000 + 4 * index as u64,
                bytes: crate::analysis::hex(&row.to_le_bytes()),
                target_address: 0x1020 + row as u64,
            })
            .collect(),
        assumptions: Vec::new(),
    };
    let mut dispatch = straight(
        0x1008,
        &[
            copy,
            0xf100_0a1f,
            0x9a9f_9210,
            0xb000_0011,
            0x9100_0231,
            0xb8b0_7a30,
            0x1000_0011,
            0x8b10_0230,
            0xd61f_0200,
        ],
    );
    let jump = dispatch.last_mut().unwrap();
    jump.flow = "indirect_branch".to_owned().into();
    jump.successors = [0x102c, 0x1034, 0x103c].as_slice().into();
    jump.jump_table = Some(Box::new(evidence));
    let mut guard = straight(0x1000, &[0x7100_081f, 0x5400_0208]);
    guard[1].flow = "conditional_branch".to_owned().into();
    guard[1].successors = [0x1044, 0x1008].as_slice().into();
    let mut graph = crate::decompile::macho_cleanup::tests::fixture();
    graph.format = "macho".to_owned();
    graph.architecture = "aarch64".to_owned();
    graph.entry = 0x1000;
    graph.status = AnalysisStatus::Complete;
    graph.exception_cleanup = None;
    graph.warnings = Vec::new();
    graph.call_targets = Vec::new();
    graph.limits.max_instructions = 64;
    let block = |instructions: Vec<InstructionRecord>, successors: &[u64]| Block {
        start: instructions[0].address,
        instructions,
        successors: successors.into(),
    };
    graph.blocks = vec![
        block(guard, &[0x1044, 0x1008]),
        block(dispatch, &[0x102c, 0x1034, 0x103c]),
        block(straight(0x102c, &[0x5280_0140, RET]), &[]),
        block(straight(0x1034, &[0x5280_0280, RET]), &[]),
        block(straight(0x103c, &[0x5280_03c0, RET]), &[]),
        block(straight(0x1044, &[0x5280_0000, RET]), &[]),
    ];
    graph.instruction_count = graph.blocks.iter().map(|b| b.instructions.len()).sum();
    graph
}

/// The guarded readers record Clang's hardened dispatch with the guard's
/// default (`cmp w0, #2; b.hi 0x1044`). Under the guarded clamp layer
/// (bit 73) the clamp after the guard is evaluated for each value the
/// guard admits, so the table is a switch with three cases and the
/// function is complete; the profile below the layer keeps the indirect
/// jump, as do the graphs a table without a default selects nothing for.
#[test]
fn a_guarded_table_with_a_clamped_row_is_a_switch_under_bit_73() {
    use crate::decompile::pipeline::{Context, run_with};
    use crate::decompile::profile;
    const MOV_W16_W0: u32 = 0x2a00_03f0;
    const MOV_X16_X0: u32 = 0xaa00_03f0;
    let guarded = |copy| {
        let mut graph = clamped_graph("aarch64_pc_relative_i32", copy);
        let jump = graph.blocks[1].instructions.last_mut().unwrap();
        jump.jump_table.as_mut().unwrap().default_address = Some(0x1044);
        graph
    };
    let graph = guarded(MOV_W16_W0);
    let selected = profile::for_graph(profile::current(), &graph);
    assert!(selected.has_guarded_clamps());
    let output = run_with(
        &graph,
        &Context::for_profile(profile::current()),
        &crate::decompile::calls::NoCallees,
    );
    let printed = output.decompilation.text();
    assert!(printed.contains("switch ("), "{printed}");
    for case in ["case 0:", "case 1:", "case 2:"] {
        assert!(printed.contains(case), "{case}\n{printed}");
    }
    assert!(!printed.contains("__jump_indirect"), "{printed}");
    assert_eq!(
        output.decompilation.status,
        crate::decompile::DecompilationStatus::Complete,
        "{printed}\n{:?}",
        output.decompilation.unknowns
    );
    let before = run_with(
        &graph,
        &Context::for_profile(profile::before_guarded_clamps()),
        &crate::decompile::calls::NoCallees,
    );
    let printed = before.decompilation.text();
    assert!(printed.contains("__jump_indirect"), "{printed}");
    assert!(!printed.contains("switch ("), "{printed}");
    // A row of the whole of X0 behind a guard of W0 has no switch: a value
    // above 2^32 passes the guard and takes row 0.
    let wide = run_with(
        &guarded(MOV_X16_X0),
        &Context::for_profile(profile::current()),
        &crate::decompile::calls::NoCallees,
    );
    let printed = wide.decompilation.text();
    assert!(printed.contains("__jump_indirect"), "{printed}");
    // No default, no layer.
    let unguarded = clamped_graph("aarch64_pc_relative_i32", MOV_W16_W0);
    assert!(!profile::for_graph(profile::current(), &unguarded).has_guarded_clamps());
}

/// A clamped table (`cmp x16, #2; csel x16, x16, xzr, ls`) behind a guard
/// that admits 0 to 2 is a switch with those three cases: the clamp is
/// evaluated for each admitted value. The same evidence under the guarded
/// readers' encoding, which has no clamp to evaluate and no default, stays
/// an indirect jump, as every earlier graph's does; and so does a table
/// whose row is the whole of X0 where the guard compared only W0 (a value
/// above 2^32 passes the guard and takes row 0, which no case shows).
#[test]
fn a_clamped_arm64e_table_behind_a_guard_is_a_switch() {
    use crate::decompile::pipeline::{Context, run_with};
    const MOV_W16_W0: u32 = 0x2a00_03f0;
    const MOV_X16_X0: u32 = 0xaa00_03f0;
    let clamped = clamped_graph(crate::aarch64_jump_table::CLAMPED_ENCODING, MOV_W16_W0);
    let output = run_with(
        &clamped,
        &Context::for_profile(crate::decompile::profile::current()),
        &crate::decompile::calls::NoCallees,
    );
    let printed = output.decompilation.text();
    assert!(printed.contains("switch ("), "{printed}");
    for case in ["case 0:", "case 1:", "case 2:"] {
        assert!(printed.contains(case), "{case}\n{printed}");
    }
    assert!(!printed.contains("__jump_indirect"), "{printed}");
    assert_eq!(
        output.decompilation.status,
        crate::decompile::DecompilationStatus::Complete,
        "{printed}\n{:?}",
        output.decompilation.unknowns
    );
    for graph in [
        clamped_graph("aarch64_pc_relative_i32", MOV_W16_W0),
        clamped_graph(crate::aarch64_jump_table::CLAMPED_ENCODING, MOV_X16_X0),
    ] {
        let output = run_with(
            &graph,
            &Context::for_profile(crate::decompile::profile::current()),
            &crate::decompile::calls::NoCallees,
        );
        let printed = output.decompilation.text();
        assert!(printed.contains("__jump_indirect"), "{printed}");
        assert!(!printed.contains("switch ("), "{printed}");
    }
}
