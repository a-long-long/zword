//! Tests of pruned SSA construction.
//!
//! Expected reaching definitions come from the legacy maximal SSA after
//! trivial-phi removal, and expected behaviour from the IR evaluator. Both
//! are independent of the builder under test.

use std::collections::{BTreeMap, HashMap};

use super::*;
use crate::analysis::BoundaryConfidence;
use crate::decompile::dom::tests::Rng;
use crate::decompile::eval::{self, HirError};
use crate::decompile::{listing, profile};
use crate::ir::{EffectiveAddressParts, X86BitCountOp, X86BitUpdate};
use crate::ssa::{self, DefinitionId, DefinitionOrigin, FunctionSsa};

pub(crate) fn instruction(address: u64, status: LiftStatus, effects: Vec<Effect>) -> InstructionIr {
    InstructionIr {
        address,
        size: 1,
        bytes: "90".into(),
        status,
        effects,
        pe_import: None,
    }
}

/// One exact single-effect instruction per effect, at consecutive addresses.
pub(crate) fn block(start: u64, successors: &[u64], effects: Vec<Effect>) -> IrBlock {
    IrBlock {
        start,
        successors: successors.to_vec(),
        instructions: effects
            .into_iter()
            .enumerate()
            .map(|(offset, effect)| {
                instruction(start + offset as u64, LiftStatus::Exact, vec![effect])
            })
            .collect(),
    }
}

pub(crate) fn function(blocks: Vec<IrBlock>) -> FunctionIr {
    FunctionIr {
        schema_version: crate::ir::IR_SCHEMA_VERSION,
        source_schema_version: 1,
        entry: 0,
        status: AnalysisStatus::Complete,
        boundary_confidence: BoundaryConfidence::Unknown,
        blocks,
        exact_count: 0,
        partial_count: 0,
        opaque_count: 0,
        lift_coverage: Vec::new(),
    }
}

pub(crate) fn slice(root: &str, low_bit: u8, bits: u8) -> RegisterSlice {
    RegisterSlice {
        root: root.into(),
        low_bit,
        bits,
    }
}

pub(crate) fn location(root: &str, low_bit: u8, bits: u8) -> Location {
    Location::Register {
        slice: slice(root, low_bit, bits),
    }
}

pub(crate) fn read_bits(root: &str, bits: u8) -> Value {
    Value::Read {
        location: Box::new(location(root, 0, bits)),
    }
}

pub(crate) fn read(root: &str) -> Value {
    read_bits(root, 64)
}

pub(crate) fn write(root: &str, value: Value) -> Effect {
    Effect::Write {
        destination: location(root, 0, 64),
        value,
        zero_extend_upper: false,
    }
}

pub(crate) fn constant(value: u64) -> Value {
    Value::Constant { value, bits: 64 }
}

pub(crate) fn add(left: Value, right: Value) -> Value {
    Value::Binary {
        op: BinaryOp::Add,
        left: Box::new(left),
        right: Box::new(right),
        bits: 64,
    }
}

pub(crate) fn absolute(address: u64) -> EffectiveAddress {
    EffectiveAddress::from(EffectiveAddressParts {
        segment: None,
        linear_bits: None,
        base: None,
        index: None,
        index_signed: false,
        scale: 1,
        displacement: 0,
        address_bits: 64,
        absolute: Some(address),
    })
}

pub(crate) fn based(root: &str, displacement: i64) -> EffectiveAddress {
    EffectiveAddress::from(EffectiveAddressParts {
        base: Some(slice(root, 0, 64)),
        displacement,
        absolute: None,
        ..absolute(0).into_parts()
    })
}

pub(crate) fn memory(address: EffectiveAddress, bits: u16) -> Location {
    Location::Memory { address, bits }
}

pub(crate) fn store(address: EffectiveAddress, value: Value) -> Effect {
    Effect::Write {
        destination: memory(address, 64),
        value,
        zero_extend_upper: false,
    }
}

pub(crate) fn load(address: EffectiveAddress) -> Value {
    Value::Read {
        location: Box::new(memory(address, 64)),
    }
}

pub(crate) fn compare(left: Value, right: Value) -> Effect {
    Effect::Flags {
        op: BinaryOp::Subtract,
        rule: FlagRule::X86Subtract,
        left,
        right,
        bits: 64,
    }
}

pub(crate) fn branch(target: u64, code: Option<&str>) -> Effect {
    Effect::Branch {
        target: ControlTarget::Direct { address: target },
        condition: code.map(str::to_owned),
    }
}

pub(crate) fn call(convention: CallConvention, link_address: Option<u64>) -> Effect {
    Effect::AbiCall {
        target: ControlTarget::Direct { address: 0x9000 },
        convention,
        link_address,
        go_evidence: None,
    }
}

pub(crate) fn bounded_opaque(registers: &[&str], flags: bool, memory: bool) -> Effect {
    Effect::BoundedOpaque {
        reason: "not modeled".to_owned(),
        registers: registers.iter().map(|root| (*root).to_owned()).collect(),
        segment_bases: Vec::new(),
        flags,
        direction_flag: false,
        memory,
    }
}

pub(crate) fn straight_line(instructions: Vec<InstructionIr>) -> FunctionIr {
    let mut ir = function(vec![IrBlock {
        start: 0,
        successors: Vec::new(),
        instructions,
    }]);
    ir.status = AnalysisStatus::Partial;
    ir
}

/// The IR of every fixture in the legacy SSA builder's tests.
pub(crate) fn legacy_fixtures() -> Vec<(String, FunctionIr)> {
    let mut fixtures: Vec<(String, FunctionIr)> = Vec::new();
    let mut add_fixture = |name: &str, ir: FunctionIr| fixtures.push((name.to_owned(), ir));

    add_fixture(
        "straight_line_read_uses_last_definition",
        function(vec![block(
            0,
            &[],
            vec![
                write("rax", constant(1)),
                Effect::Write {
                    destination: location("rax", 8, 8),
                    value: Value::Constant { value: 2, bits: 8 },
                    zero_extend_upper: false,
                },
                write("rcx", read("rax")),
            ],
        )]),
    );

    let mut arm_return = function(vec![block(
        0,
        &[],
        vec![Effect::Write {
            destination: location("arm_r0", 0, 32),
            value: Value::Constant { value: 7, bits: 32 },
            zero_extend_upper: false,
        }],
    )]);
    arm_return.blocks[0].instructions[0]
        .effects
        .push(Effect::Arm32Return {
            target: read_bits("arm_r14", 32),
        });
    add_fixture(
        "arm32_return_restores_r0_in_the_same_instruction",
        arm_return,
    );

    let xmm_write = |root: &str, bits: u8, value: Value, zero_extend_upper: bool| Effect::Write {
        destination: location(root, 0, bits),
        value,
        zero_extend_upper,
    };
    add_fixture(
        "xmm_writes_read_the_prior_root_only_when_preserving_lanes",
        function(vec![block(
            0,
            &[],
            vec![
                xmm_write(
                    "xmm0",
                    128,
                    Value::Constant {
                        value: 0,
                        bits: 128,
                    },
                    false,
                ),
                xmm_write("xmm0", 32, read_bits("xmm1", 32), false),
                xmm_write("xmm2", 128, read_bits("xmm0", 128), false),
                xmm_write("xmm2", 64, read_bits("xmm1", 64), true),
            ],
        )]),
    );

    let mut parallel = block(0, &[], vec![write("rax", constant(1))]);
    parallel.instructions[0]
        .effects
        .push(write("rcx", read("rax")));
    add_fixture(
        "instruction_effects_read_pre_instruction_state",
        function(vec![parallel]),
    );

    add_fixture(
        "x86_bit_and_multiply_effects",
        function(vec![block(
            0,
            &[],
            vec![
                Effect::X86BitTest {
                    target: location("rax", 0, 16),
                    index: read_bits("rax", 16),
                    update: Some(X86BitUpdate::Complement),
                    bits: 16,
                },
                Effect::X86BitCount {
                    op: X86BitCountOp::ForwardScan,
                    destination: slice("rax", 0, 16),
                    source: read_bits("rcx", 16),
                },
                Effect::X86WideMultiply {
                    multiplier: read_bits("rax", 8),
                    bits: 8,
                    signed: false,
                    ia32: false,
                    accumulator: None,
                    product_high: None,
                },
                Effect::X86WideMultiply {
                    multiplier: constant(9),
                    bits: 16,
                    signed: true,
                    ia32: false,
                    accumulator: None,
                    product_high: None,
                },
                Effect::X86WideMultiply {
                    multiplier: constant(9),
                    bits: 32,
                    signed: false,
                    ia32: false,
                    accumulator: None,
                    product_high: None,
                },
            ],
        )]),
    );

    add_fixture(
        "diamond_uses_predecessor_specific_phi_inputs",
        function(vec![
            block(3, &[], vec![write("rax", read("rax"))]),
            block(2, &[3], vec![write("rax", constant(2))]),
            block(0, &[1, 2], vec![]),
            block(1, &[3], vec![write("rax", constant(1))]),
        ]),
    );

    add_fixture(
        "opaque_barrier_clobbers_registers_and_memory",
        function(vec![block(
            0,
            &[],
            vec![
                write("rax", constant(1)),
                store(absolute(0x1000), read("rax")),
                Effect::Opaque {
                    reason: "side effects unknown".to_owned(),
                },
                write("rcx", read("rax")),
                write("rdx", load(absolute(0x1000))),
            ],
        )]),
    );

    for (convention, root, bits) in [
        (CallConvention::MicrosoftX64, "rdi", 64),
        (CallConvention::SysvAmd64, "rdi", 64),
        (CallConvention::MicrosoftX64, "xmm6", 128),
        (CallConvention::SysvAmd64, "xmm6", 128),
        (CallConvention::MicrosoftX64, "xmm5", 128),
    ] {
        let target = location(root, 0, bits);
        add_fixture(
            &format!("x86_call_clobbers_{}_{root}", convention.name()),
            function(vec![block(
                0,
                &[],
                vec![
                    Effect::Write {
                        destination: target.clone(),
                        value: Value::Constant {
                            value: 1,
                            bits: u16::from(bits),
                        },
                        zero_extend_upper: false,
                    },
                    call(convention, None),
                    Effect::Write {
                        destination: target.clone(),
                        value: Value::Read {
                            location: Box::new(target),
                        },
                        zero_extend_upper: false,
                    },
                ],
            )]),
        );
    }

    for root in ["v7", "v8", "v15", "v16"] {
        let vector = location(root, 0, 128);
        add_fixture(
            &format!("aapcs64_call_and_vector_{root}"),
            function(vec![block(
                0,
                &[],
                vec![
                    Effect::Write {
                        destination: vector.clone(),
                        value: Value::Constant {
                            value: 1,
                            bits: 128,
                        },
                        zero_extend_upper: false,
                    },
                    call(CallConvention::Aapcs64, Some(2)),
                    Effect::Write {
                        destination: vector.clone(),
                        value: Value::Read {
                            location: Box::new(vector),
                        },
                        zero_extend_upper: false,
                    },
                ],
            )]),
        );
    }

    let amd64 = ["rsp", "rbp", "r14", "rbx", "r12", "r13", "r15"];
    let arm64 = [
        "sp", "x18", "x28", "x29", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27",
        "x30",
    ];
    for (index, (convention, roots, rule, link)) in [
        (
            CallConvention::GoInternalAmd64,
            amd64.as_slice(),
            FlagRule::X86Logic,
            None,
        ),
        (
            CallConvention::GoInternalArm64,
            arm64.as_slice(),
            FlagRule::Aarch64Logic,
            Some(0x104),
        ),
        (
            CallConvention::GoUnresolved,
            amd64.as_slice(),
            FlagRule::X86Logic,
            None,
        ),
        (
            CallConvention::GoUnresolved,
            arm64.as_slice(),
            FlagRule::Aarch64Logic,
            Some(0x104),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let mut effects: Vec<_> = roots.iter().map(|root| write(root, constant(1))).collect();
        effects.push(Effect::Flags {
            op: BinaryOp::And,
            rule,
            left: constant(1),
            right: constant(2),
            bits: 64,
        });
        effects.push(call(convention, link));
        effects.extend(roots.iter().map(|root| write(root, read(root))));
        add_fixture(
            &format!("go_call_{index}_{}", convention.name()),
            function(vec![block(0, &[], effects)]),
        );
    }

    add_fixture(
        "entry_loop_phi_includes_external_state_and_backedge",
        function(vec![block(0, &[0], vec![write("rax", read("rax"))])]),
    );

    let bounded = straight_line(vec![
        instruction(0, LiftStatus::Exact, vec![write("rax", constant(1))]),
        instruction(1, LiftStatus::Exact, vec![write("rbx", constant(2))]),
        instruction(
            2,
            LiftStatus::Exact,
            vec![store(absolute(0x1000), read("rax"))],
        ),
        instruction(
            3,
            LiftStatus::Opaque,
            vec![bounded_opaque(&["rbx", "xmm9"], false, false)],
        ),
        instruction(4, LiftStatus::Exact, vec![write("rcx", read("rax"))]),
        instruction(5, LiftStatus::Exact, vec![write("rdx", read("rbx"))]),
        instruction(
            6,
            LiftStatus::Exact,
            vec![write("rsi", load(absolute(0x1000)))],
        ),
    ]);
    let mut unbounded = bounded.clone();
    unbounded.blocks[0].instructions[3]
        .effects
        .push(Effect::Opaque {
            reason: "unbounded".to_owned(),
        });
    add_fixture("bounded_opaque_clobbers_only_its_listed_state", bounded);
    add_fixture("bounded_opaque_with_an_unbounded_effect", unbounded);

    add_fixture(
        "bounded_instruction_keeps_its_modeled_writes",
        straight_line(vec![
            instruction(0, LiftStatus::Exact, vec![write("rbx", constant(1))]),
            instruction(1, LiftStatus::Exact, vec![write("rax", constant(60))]),
            instruction(
                2,
                LiftStatus::Partial,
                vec![
                    Effect::X86System {
                        op: X86SystemOp::Syscall,
                    },
                    bounded_opaque(&["rax", "rcx", "r11"], true, true),
                ],
            ),
            instruction(3, LiftStatus::Exact, vec![write("rdx", read("rbx"))]),
            instruction(4, LiftStatus::Exact, vec![write("rsi", read("rax"))]),
            instruction(
                5,
                LiftStatus::Partial,
                vec![
                    write("rdi", constant(5)),
                    bounded_opaque(&["rax", "rdi"], false, false),
                ],
            ),
            instruction(6, LiftStatus::Exact, vec![write("r8", read("rdi"))]),
            instruction(7, LiftStatus::Exact, vec![write("r9", read("rax"))]),
        ]),
    );

    add_fixture(
        "x86_core_effects_bind_reads_and_ordered_outputs",
        function(vec![block(
            0,
            &[],
            vec![
                Effect::X86CompareExchange {
                    destination: memory(absolute(0x2000), 64),
                    source: read("rcx"),
                    bits: 64,
                    ia32: false,
                },
                Effect::X86CompareExchange {
                    destination: location("rax", 0, 64),
                    source: read("rcx"),
                    bits: 64,
                    ia32: false,
                },
                Effect::X86String {
                    op: X86StringOp::Move,
                    element_bits: 8,
                    repeat: X86Repeat::Count,
                    ia32: false,
                    registers: None,
                },
                Effect::X86String {
                    op: X86StringOp::Scan,
                    element_bits: 8,
                    repeat: X86Repeat::WhileNotEqual,
                    ia32: false,
                    registers: None,
                },
                Effect::X86String {
                    op: X86StringOp::Load,
                    element_bits: 32,
                    repeat: X86Repeat::None,
                    ia32: false,
                    registers: None,
                },
                Effect::X86System {
                    op: X86SystemOp::Cpuid,
                },
                Effect::X86System {
                    op: X86SystemOp::Rdtsc,
                },
                Effect::X86RotateCarry {
                    destination: location("rbx", 0, 32),
                    count: Value::Constant { value: 1, bits: 8 },
                    left: true,
                    bits: 32,
                },
                Effect::X86DoubleShift {
                    destination: memory(absolute(0x2000), 64),
                    source: read("rdx"),
                    count: Box::new(Value::Constant { value: 3, bits: 8 }),
                    left: false,
                    bits: 64,
                },
                Effect::X86LoadAh {
                    ia32: false,
                    ah: None,
                },
                Effect::X86CountBranch {
                    target: 0,
                    counter: slice("rcx", 0, 64),
                    decrement: true,
                    zero_flag: Some(true),
                },
                Effect::X86FlagUpdate {
                    flag: X86Flag::Direction,
                    update: X86BitUpdate::Set,
                },
                Effect::Flags {
                    op: BinaryOp::Add,
                    rule: FlagRule::X86Add,
                    left: read("rax"),
                    right: read("rbx"),
                    bits: 64,
                },
                Effect::X86String {
                    op: X86StringOp::Store,
                    element_bits: 8,
                    repeat: X86Repeat::None,
                    ia32: false,
                    registers: None,
                },
            ],
        )]),
    );
    fixtures
}

/// Control-flow shapes the legacy tests do not cover.
pub(crate) fn shaped_fixtures() -> Vec<(String, FunctionIr)> {
    let mut fixtures = Vec::new();
    // A counted loop: rcx counts down, rax accumulates, memory is written
    // each iteration. Blocks: 0 entry, 0x10 header, 0x20 body, 0x30 exit.
    fixtures.push((
        "counted_loop_with_store".to_owned(),
        function(vec![
            block(
                0,
                &[0x10],
                vec![write("rax", constant(0)), write("rcx", constant(3))],
            ),
            IrBlock {
                start: 0x10,
                successors: vec![0x30, 0x20],
                instructions: vec![
                    instruction(
                        0x10,
                        LiftStatus::Exact,
                        vec![compare(read("rcx"), constant(0))],
                    ),
                    instruction(0x1f, LiftStatus::Exact, vec![branch(0x30, Some("e"))]),
                ],
            },
            IrBlock {
                start: 0x20,
                successors: vec![0x10],
                instructions: vec![
                    instruction(
                        0x20,
                        LiftStatus::Exact,
                        vec![write("rax", add(read("rax"), read("rcx")))],
                    ),
                    instruction(
                        0x21,
                        LiftStatus::Exact,
                        vec![store(based("rsp", 8), read("rax"))],
                    ),
                    instruction(
                        0x22,
                        LiftStatus::Exact,
                        vec![write("rcx", add(read("rcx"), constant(u64::MAX)))],
                    ),
                    instruction(0x23, LiftStatus::Exact, vec![branch(0x10, None)]),
                ],
            },
            block(0x30, &[], vec![Effect::Return { stack_pop_bytes: 0 }]),
        ]),
    ));
    // A diamond whose arms both write rcx and rax; only rax is read after
    // the join, and a call in one arm leaves rdx unknown.
    let mut call_arm = block(
        0x20,
        &[0x30],
        vec![write("rax", constant(2)), write("rcx", constant(8))],
    );
    call_arm.instructions.push(instruction(
        0x22,
        LiftStatus::Partial,
        vec![call(CallConvention::SysvAmd64, None)],
    ));
    call_arm.instructions.push(instruction(
        0x23,
        LiftStatus::Exact,
        vec![write("rax", add(read("rax"), read("rbx")))],
    ));
    fixtures.push((
        "diamond_with_dead_variable_and_call".to_owned(),
        function(vec![
            IrBlock {
                start: 0,
                successors: vec![0x10, 0x20],
                instructions: vec![
                    instruction(
                        0,
                        LiftStatus::Exact,
                        vec![compare(read("rdi"), constant(5))],
                    ),
                    instruction(0xf, LiftStatus::Exact, vec![branch(0x20, Some("b"))]),
                ],
            },
            block(
                0x10,
                &[0x30],
                vec![
                    write("rax", constant(1)),
                    write("rcx", constant(7)),
                    branch(0x30, None),
                ],
            ),
            call_arm,
            block(
                0x30,
                &[],
                vec![
                    write("rax", add(read("rax"), read("rdx"))),
                    Effect::Return { stack_pop_bytes: 0 },
                ],
            ),
        ]),
    ));
    // Nested loops with a conditional exit from the inner loop and an
    // edge that leaves the recovered blocks.
    fixtures.push((
        "nested_loops_and_leaving_edge".to_owned(),
        function(vec![
            block(0, &[0x10], vec![write("rsi", constant(0))]),
            IrBlock {
                start: 0x10,
                successors: vec![0x20],
                instructions: vec![instruction(
                    0x10,
                    LiftStatus::Exact,
                    vec![write("rdi", read("rsi"))],
                )],
            },
            IrBlock {
                start: 0x20,
                successors: vec![0x40, 0x30],
                instructions: vec![
                    instruction(
                        0x20,
                        LiftStatus::Exact,
                        vec![write("rdi", add(read("rdi"), constant(1)))],
                    ),
                    instruction(
                        0x21,
                        LiftStatus::Exact,
                        vec![compare(read("rdi"), constant(4))],
                    ),
                    instruction(0x2f, LiftStatus::Exact, vec![branch(0x40, Some("ae"))]),
                ],
            },
            IrBlock {
                start: 0x30,
                successors: vec![0x20],
                instructions: vec![
                    instruction(
                        0x30,
                        LiftStatus::Exact,
                        vec![compare(load(based("rdi", 0)), constant(0))],
                    ),
                    // The fallthrough at 0x32 is not a recovered block.
                    instruction(0x31, LiftStatus::Exact, vec![branch(0x20, Some("ne"))]),
                ],
            },
            IrBlock {
                start: 0x40,
                successors: vec![0x10, 0x50],
                instructions: vec![
                    instruction(
                        0x40,
                        LiftStatus::Exact,
                        vec![write("rsi", add(read("rsi"), read("rdi")))],
                    ),
                    instruction(
                        0x41,
                        LiftStatus::Exact,
                        vec![compare(read("rsi"), constant(9))],
                    ),
                    instruction(0x4f, LiftStatus::Exact, vec![branch(0x10, Some("b"))]),
                ],
            },
            block(
                0x50,
                &[],
                vec![
                    write("rax", read("rsi")),
                    Effect::Return { stack_pop_bytes: 0 },
                ],
            ),
        ]),
    ));
    fixtures
}

pub(crate) fn options(observe_all_exits: bool) -> BuildOptions {
    BuildOptions {
        record_bindings: true,
        observe_all_exits,
        ..BuildOptions::default()
    }
}

fn text(ir: &FunctionIr, function: &Function) -> String {
    listing::render(ir, function, profile::native()).text()
}

/// Optimistic copy propagation over phis. `inputs[id]` lists the inputs of
/// a phi and is `None` for any other definition. A phi, or a cycle of phis,
/// whose inputs from outside are all one definition is replaced by it; the
/// result maps every definition to its representative.
fn remove_redundant_phis(inputs: &[Option<Vec<u32>>]) -> Vec<u32> {
    const TOP: u32 = u32::MAX;
    let mut representative: Vec<u32> = inputs
        .iter()
        .enumerate()
        .map(|(id, inputs)| if inputs.is_some() { TOP } else { id as u32 })
        .collect();
    loop {
        let mut changed = false;
        for (id, inputs) in inputs.iter().enumerate() {
            let Some(inputs) = inputs else { continue };
            if representative[id] == id as u32 {
                continue;
            }
            let mut meet = TOP;
            for &input in inputs {
                let source = representative[input as usize];
                if source == TOP || source == meet {
                    continue;
                }
                if meet == TOP {
                    meet = source;
                } else {
                    // Two different definitions flow in: the phi is needed.
                    meet = id as u32;
                    break;
                }
            }
            if representative[id] != meet {
                representative[id] = meet;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for (id, slot) in representative.iter_mut().enumerate() {
        if *slot == TOP {
            *slot = id as u32;
        }
    }
    representative
}

fn canonical(ssa: &FunctionSsa) -> Vec<DefinitionId> {
    let inputs: Vec<_> = ssa
        .definitions
        .iter()
        .map(|definition| match &definition.origin {
            DefinitionOrigin::Phi { inputs, .. } => {
                Some(inputs.iter().map(|input| input.definition).collect())
            }
            _ => None,
        })
        .collect();
    remove_redundant_phis(&inputs)
}

fn canonical_values(function: &Function) -> Vec<ValueId> {
    let inputs: Vec<_> = function
        .values
        .iter()
        .map(|value| match &value.op {
            Op::Phi { inputs, .. } => Some(inputs.iter().map(|&(_, value)| value).collect()),
            _ => None,
        })
        .collect();
    remove_redundant_phis(&inputs)
}

/// A reaching definition on the new side, with a created and an uncreated
/// unknown of the same instruction and variable made equal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Norm {
    Value(ValueId),
    Unknown(InsnIx, VarId),
    /// One unknown that stands for the unknowns of several paths.
    Merged(ValueId),
    /// Such an unknown that was removed because nothing read it as a value.
    Dropped(u32),
}

struct Matcher<'a> {
    name: &'a str,
    ir: &'a FunctionIr,
    ssa: &'a FunctionSsa,
    canon: Vec<DefinitionId>,
    function: &'a Function,
    vars: BTreeMap<Variable, VarId>,
    insn_at: HashMap<u64, InsnIx>,
    reads: HashMap<(InsnIx, VarId), Reach>,
    writes: HashMap<(InsnIx, VarId), Reach>,
    phi_block: HashMap<ValueId, BlockId>,
    /// Values after removing redundant phis. Minimal SSA can keep a cycle
    /// of phis that all carry one definition in an irreducible graph.
    canon_values: Vec<ValueId>,
    dropped: &'a [(VarId, Vec<InsnIx>)],
    memo: HashMap<DefinitionId, Norm>,
}

impl<'a> Matcher<'a> {
    fn new(name: &'a str, ir: &'a FunctionIr, ssa: &'a FunctionSsa, build: &'a Build) -> Self {
        let function = &build.function;
        let bindings = build.bindings.as_ref().expect("bindings were requested");
        let mut reads = HashMap::new();
        for &(instruction, var, reach) in &bindings.reads {
            // An instruction reads the state before it: the first record.
            reads.entry((instruction, var)).or_insert(reach);
        }
        Self {
            name,
            ir,
            ssa,
            canon: canonical(ssa),
            function,
            vars: function
                .vars
                .iter()
                .enumerate()
                .map(|(index, var)| (var.variable.clone(), index as VarId))
                .collect(),
            insn_at: function
                .insns
                .iter()
                .enumerate()
                .map(|(index, insn)| (insn.address, index as InsnIx))
                .collect(),
            reads,
            writes: bindings
                .writes
                .iter()
                .map(|&(instruction, var, reach)| ((instruction, var), reach))
                .collect(),
            phi_block: function
                .blocks
                .iter()
                .enumerate()
                .flat_map(|(index, block)| block.phis.iter().map(move |&phi| (phi, index as u32)))
                .collect(),
            canon_values: canonical_values(function),
            dropped: &bindings.dropped,
            memo: HashMap::new(),
        }
    }

    fn norm(&self, reach: Reach, var: VarId) -> Norm {
        let _ = var;
        match reach {
            Reach::Lazy { cause, var } => Norm::Unknown(cause, var),
            Reach::Dropped(index) => Norm::Dropped(index),
            Reach::Value(id) => {
                let id = self.canon_values[id as usize];
                let value = self.function.value(id);
                match value.op {
                    Op::Unknown { .. } if self.function.origins.members(value.origin).len() > 1 => {
                        Norm::Merged(id)
                    }
                    Op::Unknown { var, cause } => Norm::Unknown(cause, var),
                    _ => Norm::Value(id),
                }
            }
        }
    }

    /// The legacy block a HIR block stands for; `None` is the entry edge.
    fn legacy_block(&self, block: BlockId) -> Option<u64> {
        let block = &self.function.blocks[block as usize];
        match block.kind {
            BlockKind::EntryStub => None,
            _ if block.insn_count == 0 => Some(block.start),
            _ => {
                let insn = &self.function.insns[block.first_insn as usize];
                Some(self.ir.blocks[insn.ir_block as usize].start)
            }
        }
    }

    fn fail<T>(&self, what: String) -> Result<T, String> {
        Err(format!(
            "{}: {what}\n{}",
            self.name,
            text(self.ir, self.function)
        ))
    }

    /// The instructions whose unknowns a legacy definition carries: its
    /// own, or those of every unknown its phis merge. `None` when anything
    /// else, or another variable, flows in.
    fn legacy_unknown_causes(&self, legacy: DefinitionId, var: &Variable) -> Option<Vec<u64>> {
        let mut causes = Vec::new();
        let mut seen = vec![self.canon[legacy as usize]];
        let mut pending = seen.clone();
        while let Some(current) = pending.pop() {
            let definition = &self.ssa.definitions[current as usize];
            if definition.variable != *var {
                return None;
            }
            match &definition.origin {
                DefinitionOrigin::Unknown {
                    instruction,
                    preserved_low64_from: None,
                    ..
                } => causes.push(*instruction),
                DefinitionOrigin::Phi { inputs, .. } => {
                    for input in inputs {
                        let source = self.canon[input.definition as usize];
                        if !seen.contains(&source) {
                            seen.push(source);
                            pending.push(source);
                        }
                    }
                }
                // A write that copies an unknown carries that unknown.
                DefinitionOrigin::Effect { instruction, .. } => {
                    let index = self.insn_at.get(instruction)?;
                    let target = self.vars.get(var)?;
                    let written = *self.writes.get(&(*index, *target))?;
                    let members: Vec<InsnIx> = match self.norm(written, *target) {
                        Norm::Unknown(cause, _) => vec![cause],
                        Norm::Merged(id) => self
                            .function
                            .origins
                            .members(self.function.value(id).origin)
                            .to_vec(),
                        Norm::Dropped(index) => self.dropped[index as usize].1.clone(),
                        Norm::Value(_) => return None,
                    };
                    causes.extend(
                        members
                            .iter()
                            .map(|&cause| self.function.insns[cause as usize].address),
                    );
                }
                _ => return None,
            }
        }
        causes.sort_unstable();
        causes.dedup();
        Some(causes)
    }

    fn matches(&mut self, legacy: DefinitionId, actual: Norm) -> Result<(), String> {
        let legacy = self.canon[legacy as usize];
        // An unknown here stands for exactly the unknowns that reach the
        // read in the legacy SSA, whether through phis or not.
        let unknown = match actual {
            Norm::Unknown(cause, var) => Some((var, vec![cause])),
            Norm::Merged(id) => match self.function.value(id).op {
                Op::Unknown { var, .. } => Some((
                    var,
                    self.function
                        .origins
                        .members(self.function.value(id).origin)
                        .to_vec(),
                )),
                _ => None,
            },
            Norm::Dropped(index) => Some(self.dropped[index as usize].clone()),
            Norm::Value(_) => None,
        };
        let definition = &self.ssa.definitions[legacy as usize];
        if let Some((var, causes)) = unknown
            && matches!(
                definition.origin,
                DefinitionOrigin::Unknown {
                    preserved_low64_from: None,
                    ..
                } | DefinitionOrigin::Phi { .. }
            )
        {
            let variable = &self.function.vars[usize::from(var)].variable;
            let mut actual_causes: Vec<u64> = causes
                .iter()
                .map(|&cause| self.function.insns[cause as usize].address)
                .collect();
            actual_causes.sort_unstable();
            let expected = self.legacy_unknown_causes(legacy, variable);
            return if expected.as_ref() == Some(&actual_causes) {
                Ok(())
            } else {
                self.fail(format!(
                    "legacy d{legacy} carries the unknowns of {expected:x?}; \
                     the builder's unknown carries {actual_causes:x?}"
                ))
            };
        }
        if let Some(&known) = self.memo.get(&legacy) {
            return if known == actual {
                Ok(())
            } else {
                self.fail(format!(
                    "legacy d{legacy} resolved to {known:?} and to {actual:?}"
                ))
            };
        }
        self.memo.insert(legacy, actual);
        let definition = &self.ssa.definitions[legacy as usize];
        let Some(&var) = self.vars.get(&definition.variable) else {
            return self.fail(format!(
                "{:?} is not a tracked variable",
                definition.variable
            ));
        };
        match (&definition.origin, actual) {
            (DefinitionOrigin::LiveIn, Norm::Value(id))
                if self.function.value(id).op == Op::LiveIn(var) =>
            {
                Ok(())
            }
            (
                DefinitionOrigin::Unknown {
                    instruction,
                    preserved_low64_from: Some(previous),
                    ..
                },
                Norm::Value(id),
            ) => {
                // The low half of the prior value inserted into an unknown.
                let Op::Insert { lo: 0, into, v } = self.function.value(id).op else {
                    return self.fail(format!("v{id} does not preserve a low half"));
                };
                let Op::Extract { lo: 0, v: prior } = self.function.value(v).op else {
                    return self.fail(format!("v{v} is not the low half of a prior value"));
                };
                let unknown = &self.function.value(into).op;
                let cause_matches = matches!(unknown, Op::Unknown { var: unknown_var, cause }
                    if *unknown_var == var
                        && self.function.insns[*cause as usize].address == *instruction);
                if !cause_matches || self.function.value(v).bits != 64 {
                    return self.fail(format!("v{id} does not merge into an unknown of the call"));
                }
                let prior = self.norm(Reach::Value(prior), var);
                self.matches(*previous, prior)
            }
            (DefinitionOrigin::Effect { instruction, .. }, actual) => {
                // The committed value may be a copy of an earlier one.
                let written = self
                    .insn_at
                    .get(instruction)
                    .and_then(|&index| self.writes.get(&(index, var)))
                    .map(|&written| self.norm(written, var));
                if written == Some(actual) {
                    Ok(())
                } else {
                    self.fail(format!(
                        "legacy d{legacy} is the write of {:?} at {instruction:#x}; \
                         the builder committed {written:?} there but the read saw {actual:?}",
                        definition.variable
                    ))
                }
            }
            (DefinitionOrigin::Phi { block, inputs }, actual) => {
                let here = match actual {
                    Norm::Value(id) => match &self.function.value(id).op {
                        Op::Phi {
                            var: phi_var,
                            inputs: actual_inputs,
                        } if *phi_var == var
                            && self.legacy_block(self.phi_block[&id]) == Some(*block) =>
                        {
                            Some((id, actual_inputs))
                        }
                        _ => None,
                    },
                    Norm::Unknown(..) | Norm::Merged(_) | Norm::Dropped(_) => None,
                };
                let Some((id, actual_inputs)) = here else {
                    // The legacy phi joins definitions that are different
                    // effects but one value here, such as the same copy on
                    // both paths: every input must be that value.
                    for input in inputs {
                        self.matches(input.definition, actual)?;
                    }
                    return Ok(());
                };
                if actual_inputs.len() != inputs.len() {
                    return self.fail(format!("phi v{id} has a different number of inputs"));
                }
                for &(from, value) in actual_inputs.iter() {
                    let predecessor = self.legacy_block(from);
                    let Some(input) = inputs.iter().find(|input| input.predecessor == predecessor)
                    else {
                        return self.fail(format!("phi v{id} has an input from {predecessor:?}"));
                    };
                    let value = self.norm(Reach::Value(value), var);
                    self.matches(input.definition, value)?;
                }
                Ok(())
            }
            // The legacy SSA leaves DF unknown after a call; the builder
            // gives it the value both x86-64 conventions return it with.
            (DefinitionOrigin::Unknown { instruction, .. }, Norm::Value(id))
                if definition.variable == Variable::DirectionFlag
                    && self.function.value(id).op == Op::constant(0)
                    && self.function.value(id).basis == Basis::Assumed
                    && self
                        .ir
                        .blocks
                        .iter()
                        .flat_map(|block| &block.instructions)
                        .any(|insn| {
                            insn.address == *instruction
                                && insn
                                    .effects
                                    .iter()
                                    .any(|effect| matches!(effect, Effect::AbiCall { .. }))
                        }) =>
            {
                Ok(())
            }
            (origin, actual) => self.fail(format!(
                "legacy d{legacy} ({:?}, {origin:?}) does not correspond to {actual:?}",
                definition.variable
            )),
        }
    }
}

/// Check every read the legacy SSA binds against the pruned SSA. Returns
/// the number of reads compared.
fn check_against_legacy(name: &str, ir: &FunctionIr) -> usize {
    let legacy = ssa::build_ssa(ir);
    assert!(!legacy.blocks.is_empty(), "{name}: legacy SSA was cleared");
    let build = build(ir, &options(false)).unwrap_or_else(|error| panic!("{name}: {error:?}"));
    build
        .function
        .validate()
        .unwrap_or_else(|error| panic!("{name}: {error}"));
    let mut matcher = Matcher::new(name, ir, &legacy, &build);
    let mut compared = 0;
    for block in &legacy.blocks {
        for instruction in &block.instructions {
            let index = matcher.insn_at[&instruction.address];
            let opaque = build.function.insns[index as usize].fate == Fate::Opaque;
            for effect in &instruction.effects {
                for &definition in &effect.reads {
                    let variable = &legacy.definitions[definition as usize].variable;
                    let reach = matcher
                        .vars
                        .get(variable)
                        .and_then(|&var| Some((var, *matcher.reads.get(&(index, var))?)));
                    let Some((var, reach)) = reach else {
                        // Only the calls and control effects of an
                        // instruction with unknown results are lowered.
                        assert!(
                            opaque,
                            "{name}: no read of {variable:?} at {:#x}\n{}",
                            instruction.address,
                            text(ir, &build.function)
                        );
                        continue;
                    };
                    let actual = matcher.norm(reach, var);
                    matcher
                        .matches(definition, actual)
                        .unwrap_or_else(|error| panic!("{error}"));
                    compared += 1;
                }
            }
            if let Some(definition) = instruction.integer_return_register {
                let home = build
                    .function
                    .blocks
                    .iter()
                    .find(|block| {
                        (block.first_insn..block.first_insn + block.insn_count).contains(&index)
                    })
                    .expect("instruction has a block");
                let Terminator::Return { values, .. } = &home.term else {
                    panic!(
                        "{name}: return at {:#x} is not a return",
                        instruction.address
                    );
                };
                let (loc, value) = values
                    .iter()
                    .find(|(loc, _)| matches!(loc, RetLoc::Integer(_)))
                    .unwrap_or_else(|| panic!("{name}: return lacks its integer register"));
                let actual = matcher.norm(Reach::Value(*value), loc.var());
                matcher
                    .matches(definition, actual)
                    .unwrap_or_else(|error| panic!("{error}"));
                compared += 1;
            }
        }
    }
    // Pruning never adds a phi, and never creates an unknown nobody reads.
    let legacy_phis: usize = legacy.blocks.iter().map(|block| block.phis.len()).sum();
    assert!(build.stats.phis <= legacy_phis, "{name}");
    assert!(
        build.stats.definitions() <= legacy.definitions.len(),
        "{name}: {} definitions, legacy {}",
        build.stats.definitions(),
        legacy.definitions.len()
    );
    assert_no_unused_unknown(name, ir, &build.function);
    compared
}

fn assert_no_unused_unknown(name: &str, ir: &FunctionIr, function: &Function) {
    for (id, value) in function.values.iter().enumerate() {
        if matches!(value.op, Op::Unknown { .. }) {
            assert!(
                value.uses > 0,
                "{name}: unknown v{id} has no use\n{}",
                text(ir, function)
            );
            assert!(value.tainted && value.basis == Basis::Unknown);
        }
    }
}

#[derive(Default)]
struct Tally {
    compared: usize,
    unmodeled: BTreeMap<String, usize>,
}

/// IR trace == HIR trace from several initial states, with exits that
/// observe the default state and exits that observe every variable.
fn check_traces(name: &str, ir: &FunctionIr, seeds: std::ops::Range<u64>, tally: &mut Tally) {
    for observe_all in [false, true] {
        let build =
            build(ir, &options(observe_all)).unwrap_or_else(|error| panic!("{name}: {error:?}"));
        let function = &build.function;
        function
            .validate()
            .unwrap_or_else(|error| panic!("{name}: {error}\n{}", text(ir, function)));
        assert_no_unused_unknown(name, ir, function);
        for seed in seeds.clone() {
            let expected = match eval::run_ir(ir, seed, 48) {
                Ok(trace) => trace,
                Err(eval::Unmodeled(what)) => {
                    *tally.unmodeled.entry(what).or_default() += 1;
                    continue;
                }
            };
            let actual = match eval::run_hir(function, seed, 48) {
                Ok(trace) => trace,
                Err(HirError::Unmodeled(eval::Unmodeled(what))) => {
                    *tally.unmodeled.entry(what).or_default() += 1;
                    continue;
                }
                Err(HirError::Invalid(what)) => panic!(
                    "{name}, seed {seed}: invalid HIR: {what}\n{}",
                    text(ir, function)
                ),
            };
            eval::check_refines(&expected, &actual).unwrap_or_else(|error| {
                panic!(
                    "{name}, seed {seed}, observe_all {observe_all}: {error}\n{ir:#?}\n{}",
                    text(ir, function)
                )
            });
            tally.compared += 1;
        }
    }
}

#[test]
fn pruned_reaching_definitions_equal_the_legacy_ones_on_every_legacy_fixture() {
    let fixtures = legacy_fixtures();
    assert_eq!(fixtures.len(), 25);
    let mut compared = 0;
    for (name, ir) in fixtures.iter().chain(&shaped_fixtures()) {
        compared += check_against_legacy(name, ir);
    }
    // Every fixture binds reads; the total guards against a vacuous pass.
    assert!(compared > 150, "{compared}");
}

#[test]
fn evaluator_agrees_on_every_fixture() {
    let mut tally = Tally::default();
    for (name, ir) in legacy_fixtures().iter().chain(&shaped_fixtures()) {
        check_traces(name, ir, 1..7, &mut tally);
    }
    // Fixtures with string, bit-scan, vector or system effects are outside
    // the evaluator's subset and are counted, not passed.
    eprintln!("compared {}, skipped {:?}", tally.compared, tally.unmodeled);
    assert!(tally.compared >= 200, "{}", tally.compared);
    let skipped: usize = tally.unmodeled.values().sum();
    assert!(skipped <= 80, "{:?}", tally.unmodeled);
}

#[test]
fn entry_loop_phi_joins_the_external_edge_through_an_entry_stub() {
    let ir = function(vec![block(0, &[0], vec![write("rax", read("rax"))])]);
    let function = build(&ir, &options(false)).unwrap().function;
    assert_eq!(function.blocks.len(), 2);
    assert_eq!(function.blocks[0].kind, BlockKind::EntryStub);
    assert!(function.blocks[0].phis.is_empty() && function.blocks[0].preds.is_empty());
    let header = &function.blocks[1];
    assert_eq!(header.preds, [0, 1]);
    assert_eq!(header.phis.len(), 1);
    let Op::Phi { inputs, .. } = &function.value(header.phis[0]).op else {
        panic!("expected a phi");
    };
    // External state on the stub edge, the loop's own write on the backedge.
    let rax = function
        .vars
        .iter()
        .position(|var| var.variable == register("rax"))
        .unwrap() as VarId;
    assert_eq!(inputs.len(), 2);
    assert_eq!(inputs[0].0, 0);
    assert_eq!(function.value(inputs[0].1).op, Op::LiveIn(rax));
    assert_eq!(inputs[1], (1, header.phis[0]));
    assert_eq!(function.blocks[1].term, Terminator::Jump(1));
}

#[test]
fn no_phi_is_placed_for_a_variable_that_is_dead_at_a_join() {
    let (_, ir) = shaped_fixtures().remove(1);
    let build = build(&ir, &options(false)).unwrap();
    let function = &build.function;
    let var = |root: &str| {
        function
            .vars
            .iter()
            .position(|var| var.variable == register(root))
            .unwrap() as VarId
    };
    let join = function
        .blocks
        .iter()
        .find(|block| block.start == 0x30)
        .unwrap();
    assert_eq!(join.preds.len(), 2);
    let phi_vars: Vec<VarId> = join
        .phis
        .iter()
        .map(|&phi| match function.value(phi).op {
            Op::Phi { var, .. } => var,
            _ => panic!("not a phi"),
        })
        .collect();
    // rax differs per arm and is read; rdx is unknown after the call in one
    // arm and read; memory is unknown after the call and observed at the
    // return. rcx is written in both arms and never read again: no phi.
    assert!(phi_vars.contains(&var("rax")));
    assert!(phi_vars.contains(&var("rdx")));
    assert!(!phi_vars.contains(&var("rcx")));
    // Flags are unknown after the call but nothing reads them afterwards.
    let flags = function
        .vars
        .iter()
        .position(|var| var.variable == Variable::Flags)
        .unwrap() as VarId;
    assert!(!phi_vars.contains(&flags));
    // The legacy builder places one phi per tracked variable here.
    let legacy = ssa::build_ssa(&ir);
    let legacy_join = legacy
        .blocks
        .iter()
        .find(|block| block.start == 0x30)
        .unwrap();
    assert_eq!(legacy_join.phis.len(), function.vars.len());
    assert!(join.phis.len() < legacy_join.phis.len());
}

#[test]
fn unknowns_are_created_only_for_state_that_is_read() {
    // The call leaves rax, rcx, rdx, rsi, rdi, flags and memory unknown.
    // Only rax is read afterwards.
    let mut body = block(0, &[], vec![write("rcx", constant(1))]);
    body.instructions.push(instruction(
        1,
        LiftStatus::Partial,
        vec![call(CallConvention::SysvAmd64, None)],
    ));
    body.instructions.push(instruction(
        2,
        LiftStatus::Exact,
        vec![write("rbx", read("rax"))],
    ));
    body.instructions.push(instruction(
        3,
        LiftStatus::Exact,
        vec![Effect::Return { stack_pop_bytes: 0 }],
    ));
    let ir = function(vec![body]);
    let build = build(&ir, &options(false)).unwrap();
    let function = &build.function;
    let unknown_vars: Vec<String> = function
        .values
        .iter()
        .filter_map(|value| match value.op {
            Op::Unknown { var, cause } => {
                assert_eq!(function.insns[cause as usize].address, 1);
                Some(function.var_name(var))
            }
            _ => None,
        })
        .collect();
    // rax is read by the next instruction and is the return register;
    // memory is observed at the return. Nothing else is created.
    let mut sorted = unknown_vars.clone();
    sorted.sort();
    assert_eq!(sorted, ["memory", "rax"], "{}", text(&ir, function));
    assert_eq!(build.stats.unknowns, 2);
    // The legacy builder defines an unknown for every clobbered variable.
    let legacy = ssa::build_ssa(&ir);
    let legacy_unknowns = legacy
        .definitions
        .iter()
        .filter(|definition| matches!(definition.origin, DefinitionOrigin::Unknown { .. }))
        .count();
    assert!(legacy_unknowns >= 8, "{legacy_unknowns}");
    // The value computed from the unknown is tainted; the constant is not.
    let rbx = function
        .values
        .iter()
        .find(|value| matches!(value.op, Op::Unknown { .. }) && value.class == Class::Int)
        .unwrap();
    assert!(rbx.tainted);
    assert!(function.values.iter().any(|value| !value.tainted));
    assert_eq!(function.status, Status::Partial);
}

#[test]
fn every_value_carries_the_instruction_it_came_from() {
    for (name, ir) in legacy_fixtures().iter().chain(&shaped_fixtures()) {
        let function = build(ir, &options(false)).unwrap().function;
        for (id, value) in function.values.iter().enumerate() {
            let members = function.origins.members(value.origin);
            match &value.op {
                Op::LiveIn(_) => assert!(members.is_empty(), "{name}: v{id}"),
                Op::Unknown { cause, .. } => {
                    // Its cause, and for a merged unknown every other cause.
                    assert_eq!(members[0], *cause, "{name}: v{id}");
                    assert!(
                        members
                            .iter()
                            .all(|&at| (at as usize) < function.insns.len())
                    );
                    assert_eq!(value.basis, Basis::Unknown);
                }
                Op::Phi { .. } => {
                    // The first instruction of the join block, when it has one.
                    let home = function
                        .blocks
                        .iter()
                        .find(|block| block.phis.contains(&(id as ValueId)))
                        .unwrap();
                    if home.insn_count > 0 {
                        assert_eq!(members, [home.first_insn], "{name}: v{id}");
                    }
                    assert_eq!(value.basis, Basis::Derived);
                }
                _ => {
                    assert_eq!(members.len(), 1, "{name}: v{id} {:?}", value.op);
                    assert!((members[0] as usize) < function.insns.len());
                }
            }
        }
        // Each placed value is in the block of its instruction.
        for block in &function.blocks {
            for &id in &block.body {
                let instruction = function.origins.members(function.value(id).origin)[0];
                assert!(
                    (block.first_insn..block.first_insn + block.insn_count).contains(&instruction),
                    "{name}: v{id}"
                );
            }
        }
    }
}

#[test]
fn a_malformed_effect_degrades_its_instruction_only() {
    // The second write names bits 60..76 of a 64-bit root.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            write("rbx", constant(1)),
            Effect::Write {
                destination: location("rax", 60, 16),
                value: Value::Constant { value: 3, bits: 16 },
                zero_extend_upper: false,
            },
            write("rcx", read("rbx")),
            write("rdx", read("rax")),
            Effect::Return { stack_pop_bytes: 0 },
        ],
    )]);
    let build = build(&ir, &options(false)).unwrap();
    let function = &build.function;
    function.validate().unwrap();
    assert!(function.has_issue(IssueKind::MalformedEffect));
    assert_eq!(function.status, Status::Partial);
    assert_eq!(function.insns[1].fate, Fate::Opaque);
    assert_eq!(function.insns[0].fate, Fate::Lowered);
    let bindings = build.bindings.as_ref().unwrap();
    let reach = |instruction: InsnIx, root: &str| {
        let var = function
            .vars
            .iter()
            .position(|var| var.variable == register(root))
            .unwrap() as VarId;
        bindings
            .reads
            .iter()
            .find(|(at, read, _)| *at == instruction && *read == var)
            .map(|(_, _, reach)| *reach)
            .unwrap()
    };
    // Everything is unknown after the malformed instruction, from it.
    for (instruction, root) in [(2, "rbx"), (3, "rax")] {
        match reach(instruction, root) {
            // A whole-register copy does not create the unknown it moves.
            Reach::Lazy { cause, .. } => assert_eq!(cause, 1),
            Reach::Dropped(_) => panic!("one cause cannot be a merged unknown"),
            Reach::Value(id) => {
                assert!(matches!(
                    function.value(id).op,
                    Op::Unknown { cause: 1, .. }
                ));
            }
        }
    }
    // The copies are observed at the return, so the unknowns exist there.
    assert!(build.stats.unknowns >= 1);
}

#[test]
fn edges_follow_the_recorded_successors() {
    // The branch target 0x40 is a block, but the graph did not record it as
    // a successor: the taken edge leaves through a stub.
    let ir = function(vec![
        IrBlock {
            start: 0,
            successors: vec![0x10],
            instructions: vec![
                instruction(
                    0,
                    LiftStatus::Exact,
                    vec![compare(read("rax"), constant(1))],
                ),
                instruction(0xf, LiftStatus::Exact, vec![branch(0x40, Some("e"))]),
            ],
        },
        block(0x10, &[], vec![Effect::Return { stack_pop_bytes: 0 }]),
        block(0x40, &[], vec![Effect::Return { stack_pop_bytes: 0 }]),
    ]);
    let function = build(&ir, &options(false)).unwrap().function;
    function.validate().unwrap();
    let Terminator::Branch { then_, else_, .. } = function.blocks[0].term else {
        panic!("expected a branch: {:?}", function.blocks[0].term);
    };
    assert_eq!(function.blocks[then_ as usize].kind, BlockKind::Leave);
    assert!(matches!(
        &function.blocks[then_ as usize].term,
        Terminator::Unrecovered { target: Some(0x40), targets, .. } if targets.is_empty()
    ));
    assert_eq!(function.blocks[else_ as usize].start, 0x10);
    assert!(function.has_issue(IssueKind::UnreachableBlock));
    assert!(function.has_issue(IssueKind::MissingSuccessor));

    // A recorded successor the last instruction does not explain makes the
    // continuation unresolved instead of dropping the edge.
    let mut extra = ir.clone();
    extra.blocks[0].successors = vec![0x10, 0x40];
    extra.blocks[0].instructions[1].effects = vec![branch(0x77, Some("e"))];
    let function = build(&extra, &options(false)).unwrap().function;
    function.validate().unwrap();
    let Terminator::Unrecovered {
        target: None,
        targets,
        ..
    } = &function.blocks[0].term
    else {
        panic!("expected an unresolved continuation");
    };
    assert_eq!(targets.len(), 2);
    assert!(function.has_issue(IssueKind::UnresolvedContinuation));
}

#[test]
fn register_slots_preserve_first_seen_ids_and_widths() {
    let mut vars = Vars::default();
    let budget = Budget::new(0);
    let roots = [
        "r15", "x30", "r9", "v0", "rax", "sp", "rdi", "rsi", "rbp", "rsp", "x0", "rbx", "rdx",
        "rcx", "r8", "v31", "r10", "r11", "r12", "r13", "r14",
    ];
    let fallback = [
        "eax", "esp", "RAX", "r8d", "r08", "r16", "r7", "r10b", "r15 ", "rax\0", "r", "rip",
        "xmm0", "r5900_r1", "x31", "v32", "arm_r13", "",
    ];
    for (index, &root) in roots.iter().chain(&fallback).enumerate() {
        assert_eq!(vars.lookup_register(root), None, "{root:?}");
        assert_eq!(vars.intern_register(root, &budget), Ok(index as VarId));
        let var = &vars.list[index];
        assert_eq!(var.variable, register(root));
        assert_eq!((var.bits, var.class), var_type(&var.variable));
        assert_eq!(vars.registers.contains_key(root), index >= roots.len());
    }
    for (index, &root) in roots.iter().chain(&fallback).enumerate() {
        let variable = register(root);
        assert_eq!(vars.lookup(&variable), Some(index as VarId));
        assert_eq!(vars.intern(&variable, &budget), Ok(index as VarId));
    }
    assert_eq!(vars.list.len(), roots.len() + fallback.len());
}

#[test]
fn register_slots_obey_the_shared_variable_limit() {
    let mut vars = Vars::default();
    let mut budget = Budget::new(0);
    budget.enter(Stage::Rename);
    assert_eq!(vars.intern_register("r15", &budget), Ok(0));
    let filler = Var {
        variable: Variable::Memory,
        bits: 0,
        class: Class::Mem,
    };
    vars.list.resize(MAX_VARIABLES - 1, filler);
    assert_eq!(
        vars.intern_register("rax", &budget),
        Ok((MAX_VARIABLES - 1) as VarId)
    );
    for root in ["r8", "v2", "r8w"] {
        assert_eq!(
            vars.intern_register(root, &budget),
            Err(Stop::Limit(budget.limit()))
        );
        assert_eq!(vars.lookup_register(root), None);
    }
    assert_eq!(vars.intern_register("r15", &budget), Ok(0));
    assert_eq!(vars.list.len(), MAX_VARIABLES);
}

#[test]
fn rejected_inputs_and_exhausted_budgets_are_reported() {
    let good = function(vec![block(0, &[], vec![write("rax", constant(1))])]);
    let mut unsupported = good.clone();
    unsupported.schema_version = 3;
    assert_eq!(
        build(&unsupported, &options(false)).unwrap_err(),
        BuildError::UnsupportedSchema
    );
    let mut missing = good.clone();
    missing.entry = 0x77;
    assert_eq!(
        build(&missing, &options(false)).unwrap_err(),
        BuildError::MissingEntry
    );
    let mut duplicate = good.clone();
    duplicate.blocks.push(duplicate.blocks[0].clone());
    assert_eq!(
        build(&duplicate, &options(false)).unwrap_err(),
        BuildError::DuplicateBlock
    );
    // Every budget from zero up to the cost of the build ends in a limit,
    // never in a panic or a partial function.
    let (_, ir) = shaped_fixtures().remove(0);
    let needed = build(&ir, &options(false)).unwrap().stats.work;
    assert!(needed > 20);
    let mut stages = Vec::new();
    for budget in 0..needed {
        let options = BuildOptions {
            work_budget: budget,
            ..BuildOptions::default()
        };
        match build(&ir, &options) {
            Err(BuildError::Limit(limit)) => {
                if !stages.contains(&limit.stage) {
                    stages.push(limit.stage);
                }
            }
            other => panic!("budget {budget} of {needed}: {other:?}"),
        }
    }
    assert!(stages.len() >= 4, "{stages:?}");
    let exact = BuildOptions {
        work_budget: needed,
        ..BuildOptions::default()
    };
    assert!(build(&ir, &exact).is_ok());
}

#[test]
fn mid_block_control_effects_split_the_block() {
    // A conditional branch in the middle of a block: the fallthrough is
    // the rest of the block, the taken edge is the recorded successor.
    let ir = function(vec![
        IrBlock {
            start: 0,
            successors: vec![0x20],
            instructions: vec![
                instruction(
                    0,
                    LiftStatus::Exact,
                    vec![compare(read("rdi"), constant(0))],
                ),
                instruction(1, LiftStatus::Exact, vec![branch(0x20, Some("e"))]),
                instruction(2, LiftStatus::Exact, vec![write("rax", constant(5))]),
                instruction(3, LiftStatus::Exact, vec![branch(0x20, None)]),
            ],
        },
        block(
            0x20,
            &[],
            vec![
                write("rbx", read("rax")),
                Effect::Return { stack_pop_bytes: 0 },
            ],
        ),
    ]);
    let built = build(&ir, &options(false)).unwrap();
    let function = &built.function;
    function.validate().unwrap();
    assert_eq!(function.blocks.len(), 3);
    assert_eq!(function.blocks[0].insn_count, 2);
    let tail = function
        .blocks
        .iter()
        .find(|block| block.start == 2)
        .unwrap();
    assert_eq!(tail.insn_count, 2);
    let join = function
        .blocks
        .iter()
        .find(|block| block.start == 0x20)
        .unwrap();
    assert_eq!(join.preds.len(), 2);
    assert_eq!(join.phis.len(), 1);
    let mut tally = Tally::default();
    check_traces("mid_block_branch", &ir, 1..9, &mut tally);
    assert_eq!(tally.compared, 16);
}

#[test]
fn unknowns_that_meet_become_one_unknown_with_every_cause() {
    // An opaque instruction, then a loop that reads rax and calls: at the
    // loop header rax is unknown from the opaque instruction on entry and
    // from the call around the backedge.
    let mut header = block(
        0x80,
        &[0x80],
        vec![write("rsi", add(read("rsi"), read("rax")))],
    );
    header.instructions.push(instruction(
        0x82,
        LiftStatus::Partial,
        vec![call(CallConvention::MicrosoftX64, None)],
    ));
    header.instructions.push(instruction(
        0xbf,
        LiftStatus::Exact,
        vec![branch(0x80, None)],
    ));
    let ir = function(vec![
        IrBlock {
            start: 0,
            successors: vec![0x80],
            instructions: vec![instruction(
                0,
                LiftStatus::Opaque,
                vec![Effect::Opaque {
                    reason: "generated".to_owned(),
                }],
            )],
        },
        header,
    ]);
    let built = build(&ir, &options(false)).unwrap();
    let function = &built.function;
    function.validate().unwrap();
    let addresses = |id: ValueId| -> Vec<u64> {
        function
            .origins
            .members(function.value(id).origin)
            .iter()
            .map(|&instruction| function.insns[instruction as usize].address)
            .collect()
    };
    let unknowns: BTreeMap<String, Vec<u64>> = function
        .values
        .iter()
        .enumerate()
        .filter_map(|(id, value)| match value.op {
            Op::Unknown { var, cause } => {
                assert_eq!(
                    function.insns[cause as usize].address,
                    addresses(id as u32)[0]
                );
                assert!(value.uses > 0 && value.tainted);
                Some((function.var_name(var), addresses(id as u32)))
            }
            _ => None,
        })
        .collect();
    // rax and memory meet from both instructions. rsi is preserved by the
    // call, so only the opaque instruction leaves it unknown. The call's
    // candidate arguments rcx, rdx, r8 and r9 are unknown on every path and
    // nothing reads them: they are not created, and not listed.
    assert_eq!(
        unknowns,
        BTreeMap::from([
            ("memory".to_owned(), vec![0, 0x82]),
            ("rax".to_owned(), vec![0, 0x82]),
            ("rsi".to_owned(), vec![0]),
        ]),
        "{}",
        text(&ir, function)
    );
    let loop_block = function
        .blocks
        .iter()
        .find(|block| block.start == 0x80)
        .unwrap();
    let phi_vars: Vec<String> = loop_block
        .phis
        .iter()
        .map(|&phi| match function.value(phi).op {
            Op::Phi { var, .. } => function.var_name(var),
            _ => panic!("not a phi"),
        })
        .collect();
    // rsi joins its unknown with the loop's own addition: a real phi.
    assert_eq!(phi_vars, ["rsi"]);
    let site = function
        .values
        .iter()
        .find_map(|value| match &value.op {
            Op::Call(site) => Some(site),
            _ => None,
        })
        .unwrap();
    let args: Vec<String> = site
        .args
        .iter()
        .map(|arg| {
            let ArgLoc::Register(var) = arg.loc;
            function.var_name(var)
        })
        .collect();
    // Even the stack pointer is unknown here, since the opaque instruction.
    assert_eq!(args, Vec::<String>::new());
    assert_eq!(built.stats.unknowns, 3);
    assert_eq!(built.stats.phis, 1);
    // The legacy builder keeps a phi per variable and every unknown.
    assert!(check_against_legacy("merged unknowns", &ir) > 5);
    let mut tally = Tally::default();
    check_traces("merged unknowns", &ir, 1..5, &mut tally);
    assert_eq!(tally.compared, 8);
}

pub(crate) struct Generator {
    pub(crate) rng: Rng,
}

const ROOTS: [&str; 6] = ["rax", "rbx", "rcx", "rdx", "rsi", "rdi"];
const CODES: [&str; 8] = ["e", "ne", "b", "ae", "l", "ge", "s", "be"];
const SPAN: u64 = 0x40;

impl Generator {
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.rng.below(items.len() as u64) as usize]
    }

    fn root(&mut self) -> &'static str {
        self.pick(&ROOTS)
    }

    fn address(&mut self) -> EffectiveAddress {
        match self.rng.below(3) {
            0 => absolute(0x1000 + 4 * self.rng.below(4)),
            1 => based("rbx", self.rng.below(3) as i64 * 8),
            _ => EffectiveAddress::from(EffectiveAddressParts {
                base: Some(slice("rbx", 0, 64)),
                index: Some(slice(self.root(), 0, 32)),
                scale: self.pick(&[1, 2, 8]),
                displacement: -8,
                absolute: None,
                ..absolute(0).into_parts()
            }),
        }
    }

    /// A value of exactly `bits` bits.
    fn value(&mut self, bits: u16, depth: u32) -> Value {
        match self.rng.below(if depth >= 2 { 4 } else { 9 }) {
            0 => Value::Constant {
                value: match self.rng.below(3) {
                    0 => self.rng.below(4),
                    1 => self.rng.next(),
                    _ => u64::MAX,
                },
                bits,
            },
            1 | 2 => Value::Read {
                location: Box::new(Location::Register {
                    slice: RegisterSlice {
                        root: self.root().into(),
                        low_bit: if bits == 8 && self.rng.below(3) == 0 {
                            8
                        } else {
                            0
                        },
                        bits: bits as u8,
                    },
                }),
            },
            3 => Value::Read {
                location: Box::new(memory(self.address(), bits)),
            },
            4 | 5 => {
                let op = self.pick(&[
                    BinaryOp::Add,
                    BinaryOp::Subtract,
                    BinaryOp::Multiply,
                    BinaryOp::Xor,
                    BinaryOp::And,
                    BinaryOp::Or,
                    BinaryOp::X86ShiftLeft,
                    BinaryOp::X86ShiftRight,
                    BinaryOp::X86ShiftArithmeticRight,
                    BinaryOp::RotateLeft,
                    BinaryOp::ShiftRight,
                ]);
                let narrow = self.pick(&[8, 16, 32, 64]).min(bits);
                let count = self.pick(&[8, bits]).min(bits);
                Value::Binary {
                    op,
                    left: Box::new(self.value(narrow, depth + 1)),
                    right: Box::new(self.value(count, depth + 1)),
                    bits,
                }
            }
            6 => {
                let narrow = self.pick(&[8, 16, 32]).min(bits);
                Value::Extend {
                    value: Box::new(self.value(narrow, depth + 1)),
                    bits,
                    signed: self.rng.below(2) == 0,
                }
            }
            7 => Value::Select {
                condition: SelectCondition::X86 {
                    code: self.pick(&CODES).to_owned(),
                },
                when_true: Box::new(self.value(bits, depth + 1)),
                when_false: Box::new(self.value(bits, depth + 1)),
                bits,
            },
            _ => Value::Address {
                address: self.address(),
                bits,
            },
        }
    }

    fn register_write(&mut self) -> Effect {
        let (low_bit, bits, zero_extend_upper) = self.pick(&[
            (0u8, 64u8, false),
            (0, 32, true),
            (0, 16, false),
            (0, 8, false),
            (8, 8, false),
        ]);
        Effect::Write {
            destination: location(self.root(), low_bit, bits),
            value: self.value(u16::from(bits), 0),
            zero_extend_upper,
        }
    }

    fn flags(&mut self) -> Effect {
        let bits = self.pick(&[8, 16, 32, 64]);
        let (op, rule) = self.pick(&[
            (BinaryOp::Subtract, FlagRule::X86Subtract),
            (BinaryOp::Add, FlagRule::X86Add),
            (BinaryOp::And, FlagRule::X86Logic),
            (BinaryOp::Add, FlagRule::X86Increment),
            (BinaryOp::Subtract, FlagRule::X86SubtractBorrow),
            (BinaryOp::X86ShiftLeft, FlagRule::X86Shift),
        ]);
        Effect::Flags {
            op,
            rule,
            left: self.value(bits, 1),
            right: if rule == FlagRule::X86Shift {
                Value::Constant {
                    value: self.rng.below(4),
                    bits: 8,
                }
            } else {
                self.value(bits, 1)
            },
            bits,
        }
    }

    fn body_instruction(&mut self, address: u64) -> InstructionIr {
        match self.rng.below(20) {
            0..=7 => instruction(address, LiftStatus::Exact, vec![self.register_write()]),
            8..=10 => {
                let bits = self.pick(&[8, 16, 32, 64]);
                let effect = Effect::Write {
                    destination: memory(self.address(), bits),
                    value: self.value(bits, 0),
                    zero_extend_upper: false,
                };
                instruction(address, LiftStatus::Exact, vec![effect])
            }
            11 | 12 => instruction(address, LiftStatus::Exact, vec![self.flags()]),
            13 => {
                // An arithmetic instruction: result and flags from one state.
                let (target, source) = (self.root(), self.root());
                instruction(
                    address,
                    LiftStatus::Exact,
                    vec![
                        write(target, add(read(target), read(source))),
                        Effect::Flags {
                            op: BinaryOp::Add,
                            rule: FlagRule::X86Add,
                            left: read(target),
                            right: read(source),
                            bits: 64,
                        },
                    ],
                )
            }
            14 => {
                // An exchange: both writes read the state before it.
                let (left, right) = (self.root(), self.root());
                let effects = if left == right {
                    vec![Effect::Nop]
                } else {
                    vec![write(left, read(right)), write(right, read(left))]
                };
                instruction(address, LiftStatus::Exact, effects)
            }
            15 => instruction(
                address,
                LiftStatus::Partial,
                vec![call(
                    self.pick(&[CallConvention::SysvAmd64, CallConvention::MicrosoftX64]),
                    None,
                )],
            ),
            16 => instruction(
                address,
                LiftStatus::Opaque,
                vec![Effect::Opaque {
                    reason: "generated".to_owned(),
                }],
            ),
            17 => {
                let registers = [self.root(), self.root()];
                instruction(
                    address,
                    LiftStatus::Opaque,
                    vec![bounded_opaque(
                        &registers,
                        self.rng.below(2) == 0,
                        self.rng.below(3) == 0,
                    )],
                )
            }
            18 => {
                let bits = self.pick(&[8, 16, 32, 64]);
                instruction(
                    address,
                    LiftStatus::Exact,
                    vec![Effect::X86WideMultiply {
                        multiplier: self.value(bits, 1),
                        bits,
                        signed: self.rng.below(2) == 0,
                        ia32: false,
                        accumulator: None,
                        product_high: None,
                    }],
                )
            }
            _ => instruction(
                address,
                LiftStatus::Exact,
                vec![Effect::X86FlagUpdate {
                    flag: self.pick(&[X86Flag::Carry, X86Flag::Direction]),
                    update: self.pick(&[
                        X86BitUpdate::Set,
                        X86BitUpdate::Reset,
                        X86BitUpdate::Complement,
                    ]),
                }],
            ),
        }
    }

    pub(crate) fn function(&mut self) -> FunctionIr {
        let count = 1 + self.rng.below(6);
        let mut blocks = Vec::new();
        for index in 0..count {
            let start = index * SPAN;
            let mut instructions: Vec<InstructionIr> = (0..self.rng.below(5))
                .map(|offset| self.body_instruction(start + offset))
                .collect();
            let end = start + SPAN - 1;
            let next = start + SPAN;
            let has_next = index + 1 < count;
            let target = self.rng.below(count) * SPAN;
            let mut successors = Vec::new();
            let effect = match self.rng.below(if index + 1 == count { 3 } else { 7 }) {
                0 | 1 => Effect::Return { stack_pop_bytes: 0 },
                2 => {
                    successors.push(target);
                    branch(target, None)
                }
                3 | 4 | 5 => {
                    successors.push(target);
                    if has_next && target != next {
                        successors.push(next);
                    }
                    branch(target, Some(self.pick(&CODES)))
                }
                _ => {
                    if has_next {
                        successors.push(next);
                    }
                    Effect::Nop
                }
            };
            instructions.push(instruction(end, LiftStatus::Exact, vec![effect]));
            blocks.push(IrBlock {
                start,
                successors,
                instructions,
            });
        }
        let mut ir = function(blocks);
        ir.status = AnalysisStatus::Partial;
        ir
    }
}

#[test]
fn random_programs_keep_their_trace_and_their_legacy_reaching_definitions() {
    let mut generator = Generator {
        rng: Rng(0x0dec_0de5),
    };
    let mut tally = Tally::default();
    let mut reads = 0;
    let mut phis = (0usize, 0usize);
    for round in 0..500 {
        let ir = generator.function();
        let name = format!("random program {round}");
        check_traces(&name, &ir, 1..4, &mut tally);
        reads += check_against_legacy(&name, &ir);
        let legacy = ssa::build_ssa(&ir);
        phis.0 += legacy
            .blocks
            .iter()
            .map(|block| block.phis.len())
            .sum::<usize>();
        phis.1 += build(&ir, &options(false)).unwrap().stats.phis;
    }
    eprintln!(
        "compared {} traces and {reads} reads, skipped {:?}, phis {} legacy and {} pruned",
        tally.compared, tally.unmodeled, phis.0, phis.1
    );
    // 500 programs, 3 seeds, 2 exit modes: nearly all must be compared.
    assert!(tally.compared >= 2700, "{}", tally.compared);
    assert!(reads > 5000, "{reads}");
    assert!(phis.1 * 2 < phis.0, "{phis:?}");
}

/// Go arm64 calls. Expected results follow the "Go internal ABI
/// specification", arm64 architecture: integer results in R0 upward, R28
/// the goroutine and R29 the frame pointer fixed across calls, RSP
/// restored by every callee; and the stack-growth prologue the Go
/// toolchain emits (`bl runtime.morestack_noctxt; b entry`), which resumes
/// on a moved stack with no register kept and restarts the function.
mod go_arm64 {
    use super::*;
    use crate::decompile::emit::tests::{run, side, text};

    fn ret() -> Effect {
        Effect::RegisterReturn {
            target: read("x30"),
        }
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
                    instruction(index as u64, status, vec![effect])
                })
                .collect(),
        )
    }

    #[test]
    fn a_go_internal_call_returns_its_first_result_in_x0() {
        let ir = program(vec![
            call(CallConvention::GoInternalArm64, Some(1)),
            write("x0", add(read("x0"), constant(1))),
            ret(),
        ]);
        let shown = text(&run(&ir, Some(side("elf", "aarch64"))));
        assert!(!shown.contains("unknown_x0"), "{shown}");
        // x0 after the call is its result, read once by the return.
        assert!(shown.contains("return sub_9000() + 1;"), "{shown}");
    }

    #[test]
    fn an_unresolved_go_call_names_x0_and_keeps_nothing() {
        // An unresolved callee may be assembly that follows no Go ABI: x0
        // is what it left there, and nothing is kept, not even SP.
        let ir = program(vec![
            call(CallConvention::GoUnresolved, Some(1)),
            write("x0", add(read("x0"), constant(1))),
            store(absolute(0x5000), read("x2")),
            store(absolute(0x5008), read("sp")),
            ret(),
        ]);
        let shown = text(&run(&ir, Some(side("elf", "aarch64"))));
        assert!(!shown.contains("unknown_x0"), "{shown}");
        assert!(shown.contains("return v1 + 1;"), "{shown}");
        assert!(shown.contains("unknown_x2"), "{shown}");
        assert!(shown.contains("unknown_sp"), "{shown}");
    }

    /// entry: cbz x16 (a stand-in for the stack bound test), grow;
    /// [0x5000] = x0; ret. grow: bl; b `resume`.
    fn stack_growth(resume: u64) -> FunctionIr {
        let mut ir = function(vec![
            IrBlock {
                start: 0x1000,
                successors: vec![0x1010, 0x1001],
                instructions: vec![instruction(
                    0x1000,
                    LiftStatus::Exact,
                    vec![Effect::Aarch64Branch {
                        target: 0x1010,
                        condition: crate::ir::Aarch64Condition::Zero {
                            value: read("x16"),
                            negate: false,
                        },
                    }],
                )],
            },
            IrBlock {
                start: 0x1001,
                successors: Vec::new(),
                instructions: vec![
                    instruction(
                        0x1001,
                        LiftStatus::Exact,
                        vec![store(absolute(0x5000), read("x0"))],
                    ),
                    instruction(0x1002, LiftStatus::Exact, vec![ret()]),
                ],
            },
            IrBlock {
                start: 0x1010,
                successors: vec![resume],
                instructions: vec![
                    instruction(
                        0x1010,
                        LiftStatus::Partial,
                        vec![call(CallConvention::GoUnresolved, Some(0x1011))],
                    ),
                    instruction(0x1011, LiftStatus::Exact, vec![branch(resume, None)]),
                ],
            },
        ]);
        ir.entry = 0x1000;
        ir
    }

    #[test]
    fn the_stack_growth_call_keeps_nothing() {
        // Back to the entry: the call does not return there, so what it
        // left in x0 is no result.
        let shown = text(&run(&stack_growth(0x1000), Some(side("elf", "aarch64"))));
        assert!(shown.contains("unknown_x0"), "{shown}");
        assert!(!shown.contains("= sub_9000("), "{shown}");
        // An ordinary continuation names the call's result.
        let shown = text(&run(&stack_growth(0x1001), Some(side("elf", "aarch64"))));
        assert!(!shown.contains("unknown_x0"), "{shown}");
        assert!(shown.contains("= sub_9000("), "{shown}");
    }
}

mod compare_exchange {
    use super::*;
    use crate::decompile::emit::tests::{check_traces, run, side, text};

    /// mov rax, #5; mov rcx, #9; lock cmpxchg [0x2000], rcx (or ecx, cl);
    /// mov [0x3000], rax; ret. The IR evaluator's CMPXCHG (an independent
    /// implementation of the Intel SDM rule: store the source when the
    /// accumulator equals the destination, otherwise load the destination
    /// into the accumulator) is the oracle; the seeds give memory at 0x2000
    /// values that both equal and differ from 5.
    fn exchange(bits: u16) -> FunctionIr {
        straight_line(vec![
            instruction(0x1000, LiftStatus::Exact, vec![write("rax", constant(5))]),
            instruction(0x1001, LiftStatus::Exact, vec![write("rcx", constant(9))]),
            instruction(
                0x1002,
                LiftStatus::Exact,
                vec![
                    Effect::X86Lock,
                    Effect::X86CompareExchange {
                        destination: memory(absolute(0x2000), bits),
                        source: Value::Read {
                            location: Box::new(location("rcx", 0, bits as u8)),
                        },
                        bits,
                        ia32: false,
                    },
                ],
            ),
            instruction(
                0x1003,
                LiftStatus::Exact,
                vec![store(absolute(0x3000), read("rax"))],
            ),
            instruction(
                0x1004,
                LiftStatus::Exact,
                vec![Effect::Return { stack_pop_bytes: 0 }],
            ),
        ])
    }

    #[test]
    fn a_memory_compare_exchange_is_its_single_thread_meaning() {
        for bits in [8, 16, 32, 64] {
            let ir = exchange(bits);
            let output = run(&ir, Some(side("pe", "x86_64")));
            let shown = text(&output);
            assert!(!shown.contains("__x86_compare_exchange"), "{bits}: {shown}");
            assert!(shown.contains("0x2000"), "{bits}: {shown}");
            assert!(
                check_traces(&format!("cmpxchg{bits}"), &ir, &output) > 0,
                "{bits}: {shown}"
            );
        }
    }

    /// mov rax, 0x1122334455667705; mov rcx, 9; cmpxchg [0x2000], rcx
    /// twice (or ecx, cx, cl); mov [0x3000], rax; ret. Whatever the seeded
    /// memory holds, one of the two takes each path: a first that fails
    /// loads the element, so the second finds them equal, and a first that
    /// succeeds stores 9, which the second's accumulator differs from. The
    /// accumulator's upper bits tell the widths apart (Intel SDM CMPXCHG:
    /// on failure a 32-bit accumulator is zero-extended, an 8- or 16-bit
    /// one keeps the bits above; on success it is not written).
    #[test]
    fn both_paths_keep_or_clear_the_upper_accumulator_bits_by_width() {
        for bits in [8, 16, 32, 64] {
            let exchange = || Effect::X86CompareExchange {
                destination: memory(absolute(0x2000), bits),
                source: Value::Read {
                    location: Box::new(location("rcx", 0, bits as u8)),
                },
                bits,
                ia32: false,
            };
            let ir = straight_line(vec![
                instruction(
                    0x1000,
                    LiftStatus::Exact,
                    vec![write("rax", constant(0x1122_3344_5566_7705))],
                ),
                instruction(0x1001, LiftStatus::Exact, vec![write("rcx", constant(9))]),
                instruction(0x1002, LiftStatus::Exact, vec![exchange()]),
                instruction(0x1003, LiftStatus::Exact, vec![exchange()]),
                instruction(
                    0x1004,
                    LiftStatus::Exact,
                    vec![store(absolute(0x3000), read("rax"))],
                ),
                instruction(
                    0x1005,
                    LiftStatus::Exact,
                    vec![Effect::Return { stack_pop_bytes: 0 }],
                ),
            ]);
            let output = run(&ir, Some(side("pe", "x86_64")));
            let shown = text(&output);
            assert!(!shown.contains("__x86_compare_exchange"), "{bits}: {shown}");
            assert_eq!(
                check_traces(&format!("cmpxchg twice {bits}"), &ir, &output),
                6,
                "{bits}: {shown}"
            );
        }
    }

    /// The element CMPXCHG loads is read by the comparison and by the
    /// value stored back; the text reads it once, as the instruction does,
    /// not once per reader (`condense_loads` refuses the read half of one
    /// instruction that also stores to the same address).
    #[test]
    fn a_memory_compare_exchange_reads_its_element_once() {
        for bits in [8, 16, 32, 64] {
            let ir = exchange(bits);
            let output = run(&ir, Some(side("pe", "x86_64")));
            let shown = text(&output);
            let element = format!("*(uint{bits}_t*)0x2000");
            let reads = shown
                .lines()
                .filter(|line| !line.starts_with("//"))
                .map(|line| line.matches(&element).count())
                .sum::<usize>();
            assert_eq!(
                reads, 2,
                "{bits}: one load and one store:
{shown}"
            );
        }
    }

    #[test]
    fn a_register_compare_exchange_stays_an_effect() {
        let ir = straight_line(vec![instruction(
            0x1000,
            LiftStatus::Exact,
            vec![
                Effect::X86CompareExchange {
                    destination: location("rbx", 0, 64),
                    source: read("rcx"),
                    bits: 64,
                    ia32: false,
                },
                write("rdx", read("rbx")),
                Effect::Return { stack_pop_bytes: 0 },
            ],
        )]);
        let shown = text(&run(&ir, Some(side("pe", "x86_64"))));
        assert!(shown.contains("__x86_compare_exchange"), "{shown}");
    }
}

#[test]
fn bit_test_updates_and_system_calls_agree_with_the_evaluator() {
    let bts =
        |target: Location, index: Value, update: X86BitUpdate, bits: u16| Effect::X86BitTest {
            target,
            index,
            update: Some(update),
            bits,
        };
    let fixtures = vec![
        (
            "bts_btr_btc_registers",
            function(vec![
                block(
                    0,
                    &[],
                    vec![
                        bts(location("rax", 0, 64), constant(70), X86BitUpdate::Set, 64),
                        bts(
                            location("rcx", 0, 32),
                            read_bits("rdx", 32),
                            X86BitUpdate::Reset,
                            32,
                        ),
                        bts(
                            location("rdx", 0, 16),
                            constant(9),
                            X86BitUpdate::Complement,
                            16,
                        ),
                        // The flags of the last update are observed.
                        branch(0x40, Some("b")),
                    ],
                ),
                block(0x40, &[], vec![]),
            ]),
        ),
        (
            "bts_memory",
            function(vec![block(
                0,
                &[],
                vec![
                    bts(
                        memory(based("rbx", 8), 32),
                        Value::Constant { value: 31, bits: 8 },
                        X86BitUpdate::Set,
                        32,
                    ),
                    write("rax", load(based("rbx", 8))),
                ],
            )]),
        ),
        (
            "windows_and_linux_system_calls",
            function(vec![block(
                0,
                &[],
                vec![
                    write("rbx", constant(7)),
                    Effect::X86System {
                        op: X86SystemOp::WindowsSystemCall,
                    },
                    write("rsi", read("rbx")),
                    Effect::X86System {
                        op: X86SystemOp::LinuxSystemCall,
                    },
                    write("rdi", read("rsi")),
                ],
            )]),
        ),
    ];
    let mut tally = Tally::default();
    for (name, ir) in &fixtures {
        check_traces(name, ir, 1..17, &mut tally);
    }
    assert!(tally.unmodeled.is_empty(), "{:?}", tally.unmodeled);
    // Three fixtures, sixteen seeds, both exit observation modes.
    assert_eq!(tally.compared, 3 * 16 * 2);
}

#[test]
fn system_calls_define_what_their_kernel_conventions_leave_undetermined() {
    let access = |op| effect_access(&Effect::X86System { op }).expect("modeled");
    let reg = |root: &str| Variable::Register { root: root.into() };
    // Windows x64 system service: the volatile registers of the Microsoft
    // x64 convention, the flags and memory.
    let (reads, writes) = access(X86SystemOp::WindowsSystemCall);
    for root in ["rax", "r10", "rdx", "r8", "r9", "rsp"] {
        assert!(reads.contains(&reg(root)), "{root}");
    }
    for root in [
        "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm5",
    ] {
        assert!(writes.contains(&reg(root)), "{root}");
    }
    for root in ["rbx", "rbp", "rsi", "rdi", "r12", "r15", "xmm6", "rsp"] {
        assert!(!writes.contains(&reg(root)), "{root}");
    }
    assert!(writes.contains(&Variable::Flags) && writes.contains(&Variable::Memory));
    // ELF SYSCALL: RAX, RCX and R11 (SDM SYSCALL; System V ABI A.2.1), and
    // the flags, which a BSD kernel uses to report failure.
    let (reads, writes) = access(X86SystemOp::LinuxSystemCall);
    for root in ["rax", "rdi", "rsi", "rdx", "r10", "r8", "r9"] {
        assert!(reads.contains(&reg(root)), "{root}");
    }
    for root in ["rax", "rcx", "r11"] {
        assert!(writes.contains(&reg(root)), "{root}");
    }
    for root in ["rbx", "rdi", "rsi", "r8", "r12", "xmm0"] {
        assert!(!writes.contains(&reg(root)), "{root}");
    }
    assert!(writes.contains(&Variable::Flags), "{writes:?}");
    assert!(!writes.contains(&Variable::DirectionFlag));
}

#[test]
fn a_bit_test_update_whose_flags_are_dead_does_not_read_the_incoming_flags() {
    // call; bts eax, 3: the call leaves the flags unknown, and only the
    // flags of the bit test would read them.
    let ir = function(vec![block(
        0,
        &[],
        vec![
            call(CallConvention::SysvAmd64, None),
            Effect::X86BitTest {
                target: location("rax", 0, 32),
                index: Value::Constant { value: 3, bits: 8 },
                update: Some(X86BitUpdate::Set),
                bits: 32,
            },
            Effect::Return { stack_pop_bytes: 0 },
        ],
    )]);
    let mut ir = ir;
    ir.schema_version = crate::ir::NATIVE_IR_SCHEMA_VERSION;
    let output = crate::decompile::pipeline::native(
        ir,
        None,
        profile::native(),
        &BuildOptions {
            call_results: true,
            ..BuildOptions::default()
        },
        &crate::decompile::calls::NoCallees,
    );
    let text = output.decompilation.text();
    assert!(!text.contains("unknown_"), "{text}");
    assert!(
        !output
            .decompilation
            .unknowns
            .iter()
            .any(|unknown| unknown.reason.contains("unknown values")),
        "{text}"
    );
}

#[test]
fn both_x86_64_conventions_return_with_the_direction_flag_clear() {
    for convention in [CallConvention::SysvAmd64, CallConvention::MicrosoftX64] {
        // call; movsb: the string move reads DF after the call.
        let ir = function(vec![block(
            0,
            &[],
            vec![
                call(convention, None),
                Effect::X86String {
                    op: X86StringOp::Move,
                    element_bits: 8,
                    repeat: X86Repeat::None,
                    ia32: false,
                    registers: None,
                },
            ],
        )]);
        let built = build(
            &ir,
            &BuildOptions {
                call_results: true,
                ..BuildOptions::default()
            },
        )
        .unwrap();
        let function = built.function;
        let df = function
            .vars
            .iter()
            .position(|var| var.variable == Variable::DirectionFlag)
            .expect("DF is read");
        assert!(!function.values.iter().any(|value| matches!(
            value.op,
            Op::Unknown { var, .. } if usize::from(var) == df
        )));
        assert!(
            function
                .values
                .iter()
                .any(|value| value.op == Op::constant(0)
                    && value.bits == function.vars[df].bits
                    && value.basis == Basis::Assumed)
        );
    }
}

mod aarch64_dit {
    use super::*;
    use crate::decompile::emit::tests::{
        check_citations, check_traces as check_emitted, run_profile, side, text,
    };
    use crate::decompile::tokens::TokenKind;
    use crate::ir::{AARCH64_DIT_BIT_MASK, AARCH64_DIT_IR_SCHEMA_VERSION};

    fn program(effects: Vec<(&str, Effect)>) -> FunctionIr {
        let instructions = effects
            .into_iter()
            .enumerate()
            .map(|(index, (bytes, effect))| {
                let status = match &effect {
                    Effect::Opaque { .. } => LiftStatus::Opaque,
                    Effect::BoundedOpaque { .. } => LiftStatus::Partial,
                    _ => LiftStatus::Exact,
                };
                InstructionIr {
                    address: index as u64 * 4,
                    size: 4,
                    bytes: bytes.into(),
                    status,
                    effects: vec![effect],
                    pe_import: None,
                }
            })
            .collect();
        let mut ir = function(vec![IrBlock {
            start: 0,
            successors: vec![],
            instructions,
        }]);
        ir.schema_version = AARCH64_DIT_IR_SCHEMA_VERSION;
        ir
    }

    fn ret() -> Effect {
        Effect::RegisterReturn {
            target: read("x30"),
        }
    }

    #[test]
    fn dit_writes_are_observable_and_a_read_uses_the_written_value() {
        let ir = program(vec![
            (
                "a1421bd5",
                write(
                    "dit",
                    Value::Binary {
                        op: BinaryOp::And,
                        left: Box::new(read("x1")),
                        right: Box::new(constant(AARCH64_DIT_BIT_MASK)),
                        bits: 64,
                    },
                ),
            ),
            ("a0423bd5", write("x0", read("dit"))),
            ("5f4003d5", write("dit", constant(0))),
            ("c0035fd6", ret()),
        ]);
        let result = run_profile(&ir, Some(side("macho", "aarch64")), profile::current());
        let shown = text(&result);
        assert!(shown.contains("x1 & 0x1000000"), "{shown}");
        assert!(shown.contains("__aarch64_write_dit(0);"), "{shown}");
        assert!(shown.contains("return "), "{shown}");
        assert!(!shown.contains("unknown_dit"), "{shown}");

        let provenance = result.provenance.as_ref().unwrap();
        let writes: Vec<_> = result
            .decompilation
            .lines
            .iter()
            .flat_map(|line| {
                line.tokens.iter().filter_map(|token| {
                    let start = token.start as usize;
                    (token.kind == TokenKind::Intrinsic
                        && &line.text[start..start + usize::from(token.len)]
                            == "__aarch64_write_dit")
                        .then(|| {
                            let members = provenance.members(token.origin);
                            assert_eq!(members.len(), 1);
                            provenance.instructions[members[0] as usize].0
                        })
                })
            })
            .collect();
        assert_eq!(writes, [0, 8]);
        check_citations("DIT write provenance", &result);
        assert_eq!(check_emitted("DIT write and precise read", &ir, &result), 6);
        let mut tally = Tally::default();
        super::check_traces("DIT HIR events", &ir, 1..7, &mut tally);
        assert_eq!(tally.compared, 12, "{:?}", tally.unmodeled);
    }

    #[test]
    fn dit_read_after_call_or_opaque_clobber_is_unknown() {
        let cases = [
            ("00040094", call(CallConvention::Aapcs64, Some(8)), true),
            (
                "00040094",
                call(CallConvention::GoInternalArm64, Some(8)),
                true,
            ),
            (
                "00000000",
                Effect::Opaque {
                    reason: "unmodeled".to_owned(),
                },
                true,
            ),
            ("00000000", bounded_opaque(&["dit"], false, false), true),
            ("00000000", bounded_opaque(&["x2"], false, false), false),
        ];
        for (bytes, between, unknown) in cases {
            let ir = program(vec![
                ("5f4103d5", write("dit", constant(AARCH64_DIT_BIT_MASK))),
                (bytes, between),
                ("a0423bd5", write("x0", read("dit"))),
                ("c0035fd6", ret()),
            ]);
            let result = run_profile(&ir, Some(side("macho", "aarch64")), profile::current());
            let shown = text(&result);
            assert!(shown.contains("__aarch64_write_dit(0x1000000);"), "{shown}");
            assert_eq!(shown.contains("unknown_dit_4"), unknown, "{shown}");
            if !unknown {
                assert!(shown.contains("return 0x1000000;"), "{shown}");
            }
            assert_eq!(check_emitted("DIT reaching definition", &ir, &result), 6);
        }
    }
}

mod segment_base_vars {
    use super::*;
    use crate::decompile::limits::{Budget, WORK_BUDGET};

    #[test]
    fn segment_base_pseudo_registers_are_interned_once_and_found_by_name() {
        let mut vars = Vars::new(true);
        let budget = Budget::new(WORK_BUDGET);
        let first = vars.intern_register("es_base", &budget).unwrap();
        assert_eq!(vars.lookup_register("es_base"), Some(first));
        assert_eq!(
            vars.lookup(&Variable::SegmentBase {
                segment: "es".into()
            }),
            Some(first)
        );
        assert_eq!(vars.intern_register("es_base", &budget).unwrap(), first);
        assert_eq!(vars.list.len(), 1);
    }

    #[test]
    fn earlier_profiles_do_not_intern_segment_bases_in_other() {
        let mut vars = Vars::new(false);
        let budget = Budget::new(WORK_BUDGET);
        let first = vars.intern_register("es_base", &budget).unwrap();
        assert_eq!(
            vars.lookup(&Variable::SegmentBase {
                segment: "es".into()
            }),
            None
        );
        // Without the `self.other` entry, a second reference creates a new
        // variable instead of resolving to the first one: renaming cannot
        // find the segment-base variable by its `Variable::SegmentBase` key.
        assert_eq!(vars.intern_register("es_base", &budget).unwrap(), first + 1);
        assert_eq!(vars.list.len(), 2);
    }
}
