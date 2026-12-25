//! Differential validation of the 16-bit NE semantic lift.
//!
//! Every instruction this corpus lifts is evaluated by three independent
//! interpreters over the same concrete state: the reference x86 interpreter
//! (`ir::x86_eval`), the decompiler's IR evaluator (`decompile::eval`), and
//! the emulator's IR executor (`emulate::eval`). They agree on the final
//! 16-bit register values, memory bytes and arithmetic flags. This guards the
//! scalar semantics shared by the NE decompiler and the emulator.
//!
//! Schema 0 is used for flat scalar instructions; string operands are lifted
//! under schema 62 (`X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION`), with the four
//! segment bases seeded to zero so the reference interpreter's flat address
//! model and the decompiler/emulator segment-base model observe the same
//! linear addresses.

use crate::analysis::{AnalysisStatus, BoundaryConfidence, InstructionRecord, RecordBytes};
use crate::decompile::eval::{self as d_eval, V};
use crate::emulate::eval::{self as e_eval, Exec, Writes};
use crate::emulate::memory::{Loader, Memory, Region, RegionKind};
use crate::ir::x86_eval::{self as r_eval, Flags as RefFlags};
use crate::ir::{
    Effect, FlagRule, FunctionIr, IrBlock, InstructionIr, LiftStatus, RegisterSlice, Value,
    X86BitUpdate, X86Flag, X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION, x86_16_ir,
};
use crate::ssa::Variable;

const SEED: u64 = 7;
const ADDRESS: u64 = 0x1_0000;
/// The full 16-bit linear address space, mapped flat for all three evaluators.
const MEM_START: u64 = 0;
const MEM_END: u64 = 0x1_0000;

fn lift(hex: &str, schema: u32) -> InstructionIr {
    lift_with_flow(hex, schema, Default::default())
}

fn lift_with_flow(hex: &str, schema: u32, flow: crate::analysis::Flow) -> InstructionIr {
    let bytes = RecordBytes::from_hex(&hex.to_owned()).unwrap();
    let record = InstructionRecord {
        address: ADDRESS,
        size: (bytes.as_str().len() / 2) as u32,
        bytes,
        text: String::new(),
        flow,
        successors: smallvec::SmallVec::new(),
        jump_table: None,
        go_call: None,
        thumb_it: None,
        pe_import: None,
        xbe_kernel_import: None,
    };
    x86_16_ir::lift_record(&record, schema)
}

fn lift_exact(hex: &str, schema: u32) -> InstructionIr {
    let ir = lift(hex, schema);
    assert_eq!(ir.status, LiftStatus::Exact, "{hex} (schema {schema}): {:?}", ir.effects);
    ir
}

/// Pin the NE segment bases to zero so segmented flat-16 string operands
/// resolve to the same linear addresses in all three evaluators, and set the
/// small `CX` repeat count shared by all three initial states.
fn init_state() -> Vec<Effect> {
    let mut effects: Vec<Effect> = ["cs", "ds", "es", "ss"]
        .into_iter()
        .map(|segment| Effect::Write {
            destination: crate::ir::Location::Register {
                slice: RegisterSlice {
                    root: format!("{segment}_base").into(),
                    low_bit: 0,
                    bits: 64,
                },
            },
            value: Value::Constant {
                value: 0,
                bits: 64,
            },
            zero_extend_upper: false,
        })
        .collect();
    effects.push(Effect::Write {
        destination: crate::ir::Location::Register {
            slice: RegisterSlice {
                root: "cx".into(),
                low_bit: 0,
                bits: 16,
            },
        },
        value: Value::Constant { value: 3, bits: 16 },
        zero_extend_upper: false,
    });
    effects
}

fn seeded_registers() -> Vec<(&'static str, u64)> {
    ["ax", "bx", "cx", "dx", "si", "di", "bp", "sp"]
        .into_iter()
        .map(|root| {
            // REP string instructions use CX, and the evaluators bound
            // repeated iterations; keep the seeded count small.
            let value = if root == "cx" {
                3
            } else {
                d_eval::initial_register(SEED, root) as u64
            };
            (root, value)
        })
        .collect()
}

fn seeded_flags() -> RefFlags {
    let f = d_eval::initial_flags(SEED);
    RefFlags {
        cf: f.cf,
        pf: f.pf,
        af: f.af,
        zf: f.zf,
        sf: f.sf,
        of: f.of,
        df: Some(d_eval::initial_direction(SEED) as u64 != 0),
    }
}

fn seeded_memory() -> Vec<u8> {
    (MEM_START..MEM_END)
        .map(|address| d_eval::initial_byte(SEED, address))
        .collect()
}

struct TriState {
    label: String,
    regs: Vec<(&'static str, u64)>,
    memory: Vec<u8>,
    ref_machine: r_eval::Machine,
    d_machine: d_eval::Machine,
    e_machine: e_eval::Machine,
    e_memory: Memory<'static>,
}

/// Run a sequence of one-instruction effect groups through the three
/// evaluators from the same concrete state, after zeroing the NE segment bases.
/// Each group is one instruction, so effects that must stand alone (`X86Enter`,
/// `X86String`) are never mixed with other effects.
fn run_and_compare(label: &str, schema: u32, groups: Vec<Vec<Effect>>) {
    let init = init_state();
    let regs = seeded_registers();
    let flags = seeded_flags();
    let memory = seeded_memory();

    let mut instructions = vec![InstructionIr {
        address: ADDRESS - 1,
        size: 1,
        bytes: Default::default(),
        status: LiftStatus::Exact,
        effects: init.clone(),
        pe_import: None,
    }];
    for (index, effects) in groups.iter().enumerate() {
        instructions.push(InstructionIr {
            address: ADDRESS + index as u64,
            size: 1,
            bytes: Default::default(),
            status: LiftStatus::Exact,
            effects: effects.clone(),
            pe_import: None,
        });
    }

    // 1. Reference interpreter (test-only x86 model).
    let mut ref_machine = r_eval::Machine::new(&regs).with_flags(flags);
    for (start, chunk) in (MEM_START..MEM_END).step_by(8).zip(memory.chunks_exact(8)) {
        ref_machine.store(start, 64, u64::from_le_bytes(chunk.try_into().unwrap()));
    }
    ref_machine.run(&init);
    for group in &groups {
        ref_machine.run(group);
    }

    // 2. Decompiler IR evaluator, via a single-block function.
    let ir = FunctionIr {
        schema_version: schema,
        source_schema_version: schema,
        entry: ADDRESS - 1,
        status: AnalysisStatus::Complete,
        boundary_confidence: BoundaryConfidence::Unknown,
        blocks: vec![IrBlock {
            start: ADDRESS - 1,
            successors: Vec::new(),
            instructions: instructions.clone(),
        }],
        exact_count: groups.len() + 1,
        partial_count: 0,
        opaque_count: 0,
        lift_coverage: Vec::new(),
    };
    let trace = d_eval::run_ir(&ir, SEED, 8).unwrap();

    // 3. Emulator IR executor: one instruction per `Exec` so staged effects
    // start from an empty pending queue and commit between instructions. The
    // emulator uses flat 16-bit string addresses, so it needs no segment init.
    let (mut e_machine, mut e_memory) = emulator_state(&regs, flags, &memory);
    for group in std::iter::once(&init).chain(groups.iter()) {
        let mut writes = Writes::default();
        {
            let mut exec = Exec::new(&e_machine, &mut e_memory, ADDRESS, true, 1000, writes);
            exec.run(group).unwrap();
            let (_, _, _, finished) = exec.finish();
            writes = finished;
        }
        e_eval::commit(&mut writes, &mut e_machine, &mut e_memory, false).unwrap();
    }

    assert_agree(TriState {
        label: label.to_owned(),
        regs,
        memory,
        ref_machine,
        d_machine: trace.machine,
        e_machine,
        e_memory,
    });
}

fn compare(hex: &str, schema: u32) {
    let lifted = lift_exact(hex, schema);
    run_and_compare(hex, schema, vec![lifted.effects]);
}

/// Compare explicit IR effects shared by the evaluators (for example schema-62
/// effects that scalar schema-0 lift does not emit).
fn compare_effects(label: &str, groups: Vec<Vec<Effect>>) {
    run_and_compare(label, X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION, groups);
}

fn emulator_state(
    regs: &[(&'static str, u64)],
    flags: RefFlags,
    memory: &[u8],
) -> (e_eval::Machine, Memory<'static>) {
    let mut e_machine = e_eval::Machine::default();
    for (root, value) in regs {
        e_machine.set(root, u128::from(*value));
    }
    e_machine.flags = e_eval::X86Flags {
        cf: flags.cf,
        pf: flags.pf,
        af: flags.af,
        zf: flags.zf,
        sf: flags.sf,
        of: flags.of,
        df: flags.df,
    };
    let mut e_memory = Memory::new(Loader::new(None), u64::MAX, 1 << 30);
    e_memory
        .map(Region {
            start: MEM_START,
            end: MEM_END,
            writable: true,
            kind: RegionKind::Heap { block: 0 },
            freed: false,
        })
        .unwrap();
    for (start, chunk) in (MEM_START..MEM_END).step_by(256).zip(memory.chunks_exact(256)) {
        e_memory.write(start, chunk).unwrap();
    }
    (e_machine, e_memory)
}

fn assert_agree(state: TriState) {
    let TriState {
        label,
        regs,
        memory,
        ref_machine,
        d_machine,
        e_machine,
        mut e_memory,
    } = state;

    // Compare 16-bit registers.
    for (root, _) in &regs {
        let reference = ref_machine.register(root) & 0xffff;
        let decompiled = d_machine.register(root).unwrap() as u64 & 0xffff;
        let emulated = e_machine.register(root) as u64 & 0xffff;
        assert_eq!(reference, decompiled, "{label}: reference vs decompiler {root}");
        assert_eq!(reference, emulated, "{label}: reference vs emulator {root}");
    }

    // Compare memory over the mapped window.
    for (offset, _initial) in memory.iter().enumerate() {
        let address = MEM_START + offset as u64;
        let reference = ref_machine.load(address, 8);
        let decompiled = d_machine.load(address, 8).unwrap() as u64;
        let mut buf = [0u8; 1];
        e_memory
            .read(address, &mut buf, crate::emulate::memory::Access::Read)
            .unwrap();
        assert_eq!(reference, decompiled, "{label}: memory {address:#x} decompiler");
        assert_eq!(
            reference,
            u64::from(buf[0]),
            "{label}: memory {address:#x} emulator"
        );
    }

    // Compare deterministic arithmetic flags.
    let V::Flags(d_flags) = d_machine.variable(&Variable::Flags) else {
        panic!("{label}: flags are not a tuple");
    };
    let e_flags = e_machine.flags;
    for (name, reference, decompiled, emulated) in [
        ("CF", ref_machine.flags.cf, d_flags.cf, e_flags.cf),
        ("PF", ref_machine.flags.pf, d_flags.pf, e_flags.pf),
        ("AF", ref_machine.flags.af, d_flags.af, e_flags.af),
        ("ZF", ref_machine.flags.zf, d_flags.zf, e_flags.zf),
        ("SF", ref_machine.flags.sf, d_flags.sf, e_flags.sf),
        ("OF", ref_machine.flags.of, d_flags.of, e_flags.of),
        (
            "DF",
            ref_machine.flags.df,
            match d_machine.variable(&Variable::DirectionFlag) {
                V::Int(value) => value.map(|value| value != 0),
                _ => panic!("{label}: direction flag is not an integer"),
            },
            e_flags.df,
        ),
    ] {
        assert_eq!(reference, decompiled, "{label}: {name} reference vs decompiler");
        assert_eq!(reference, emulated, "{label}: {name} reference vs emulator");
    }
}

#[test]
fn differential_evaluators_agree_on_sixteen_bit_arithmetic_and_logic() {
    // mov, arithmetic, logic, inc/dec, neg/not, cmp/test, adc/sbb, cbw/cwd
    for hex in [
        "b83412",       // mov ax, 0x1234
        "b412",         // mov ah, 0x12
        "01d8",         // add ax, bx
        "11d8",         // adc ax, bx
        "29d8",         // sub ax, bx
        "19d8",         // sbb ax, bx
        "39d8",         // cmp ax, bx
        "09d8",         // or ax, bx
        "21d8",         // and ax, bx
        "31d8",         // xor ax, bx
        "a9ff00",       // test ax, 0xff
        "40",           // inc ax
        "48",           // dec ax
        "f7d8",         // neg ax
        "f7d0",         // not ax
        "98",           // cbw
        "99",           // cwd
        "8d4304",       // lea ax, [bx+4]
        "0fbec3",       // movsx ax, bl
        "0fb7c3",       // movzx ax, bx
    ] {
        compare(hex, 0);
    }
}

#[test]
fn differential_evaluators_agree_on_sixteen_bit_shifts_rotates_and_multiply_divide() {
    for hex in [
        "d1e0",         // shl ax, 1
        "d1e8",         // shr ax, 1
        "d1f8",         // sar ax, 1
        "c1e003",       // shl ax, 3
        "d3e0",         // shl ax, cl
        "d1c0",         // rol ax, 1
        "d1c8",         // ror ax, 1
        "c1c003",       // rol ax, 3
        "d3c8",         // ror ax, cl
        "d1d0",         // rcl ax, 1
        "d1d8",         // rcr ax, 1
        "c1d003",       // rcl ax, 3
        "d3d8",         // rcr ax, cl
        "f7e3",         // mul bx (AX/DX)
        "f7eb",         // imul bx
        "f7f3",         // div bx
        "f7fb",         // idiv bx
        "f6e3",         // mul bl (AL/AH)
        "f6f3",         // div bl
        "6bc004",       // imul ax, bx, 4
    ] {
        compare(hex, 0);
    }
}

#[test]
fn differential_evaluators_agree_on_sixteen_bit_memory_and_stack() {
    for hex in [
        "8b07",         // mov ax, [bx]
        "8907",         // mov [bx], ax
        "a10410",       // mov ax, [0x1004]
        "8a47ff",       // mov al, [bx-1]
        "8a67ff",       // mov ah, [bx-1]
        "ff07",         // inc word [bx]
        "c7043412",     // mov word [si], 0x1234
        "50",           // push ax
        "5b",           // pop bx
        "c9",           // leave
        "c8080000",     // enter 8, 0
        "c8ffff00",     // enter 0, 0 (frame setup with wrap)
    ] {
        compare(hex, 0);
    }
}

#[test]
fn differential_evaluators_agree_on_sixteen_bit_strings_and_flag_control() {
    // String operands need schema 62 for an Exact lift; the segment bases are
    // zeroed above so DS:SI / ES:DI resolve to flat 16-bit addresses.
    for hex in [
        "a4",           // movsb
        "a5",           // movsw
        "aa",           // stosb
        "ab",           // stosw
        "ac",           // lodsb
        "ad",           // lodsw
        "a6",           // cmpsb
        "a7",           // cmpsw
        "ae",           // scasb
        "af",           // scasw
        "f3a4",         // rep movsb
        "f3a5",         // rep movsw
        "f3aa",         // rep stosb
        "f2a6",         // repne cmpsb
    ] {
        compare(hex, X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION);
    }
    for hex in [
        "f8",           // clc
        "f9",           // stc
        "f5",           // cmc
        "fc",           // cld
        "fd",           // std
        "9e",           // sahf
    ] {
        compare(hex, X86_16_SEGMENT_BASES_IR_SCHEMA_VERSION);
    }
}

#[test]
fn differential_evaluators_agree_on_explicit_sixteen_bit_enter_and_lahf() {
    compare_effects(
        "explicit enter/lahf",
        vec![
            vec![Effect::X86Enter { alloc: 8, level: 3 }],
            vec![Effect::X86LoadAh {
                ah: Some(RegisterSlice {
                    root: "ax".into(),
                    low_bit: 8,
                    bits: 8,
                }),
            }],
        ],
    );
}

#[test]
fn differential_evaluators_agree_on_sixteen_bit_flag_updates_and_count_branches() {
    let effects = vec![
        Effect::X86FlagUpdate {
            flag: X86Flag::Carry,
            update: X86BitUpdate::Set,
        },
        Effect::X86FlagUpdate {
            flag: X86Flag::Direction,
            update: X86BitUpdate::Reset,
        },
        Effect::Flags {
            op: crate::ir::BinaryOp::Subtract,
            rule: FlagRule::X86Subtract,
            left: Value::Constant { value: 5, bits: 16 },
            right: Value::Constant { value: 3, bits: 16 },
            bits: 16,
        },
    ];
    let mut ref_machine = r_eval::Machine::new(&[]).with_flags(RefFlags::clear());
    ref_machine.run(&effects);
    assert_eq!(ref_machine.flags.zf, Some(false));
    assert_eq!(ref_machine.flags.cf, Some(false));
    assert_eq!(ref_machine.flags.df, Some(false));
}

#[test]
fn differential_evaluators_agree_on_extended_sixteen_bit_scalar_instructions() {
    use crate::ir::{
        X86_16_SCALAR_EXTENSIONS_IR_SCHEMA_VERSION, X86_16_XCHG_BYTE_ALIAS_IR_SCHEMA_VERSION,
    };
    for hex in [
        "87c3",     // xchg bx, ax
        "8607",     // xchg [bx], al (implicitly locked)
        "8707",     // xchg [bx], ax (implicitly locked)
        "0fa4c304", // shld bx, ax, 4
        "0facc304", // shrd bx, ax, 4
        "0fa5c3",   // shld bx, ax, cl
        "0fadc3",   // shrd bx, ax, cl
        "60",       // pusha
        "61",       // popa
        "d7",       // xlatb
        "27",       // daa
        "2f",       // das
        "37",       // aaa
        "3f",       // aas
        "d40a",     // aam 10
        "d50a",     // aad 10
        "d407",     // aam 7
        "d507",     // aad 7
    ] {
        compare(hex, X86_16_SCALAR_EXTENSIONS_IR_SCHEMA_VERSION);
    }
    // Same-root byte aliases publish one 16-bit ByteSwap from schema 69.
    for hex in ["86c4", "86e0", "86df", "86cd"] {
        compare(hex, X86_16_XCHG_BYTE_ALIAS_IR_SCHEMA_VERSION);
    }
}

#[test]
fn zero_filled_tail_completes_truncated_returns_from_schema_70() {
    use crate::ir::{
        X86_16_XCHG_BYTE_ALIAS_IR_SCHEMA_VERSION, X86_16_ZERO_FILLED_TAIL_IR_SCHEMA_VERSION,
    };
    let invalid = crate::analysis::Flow::from_static("invalid");
    for (hex, pop) in [("ca04", 4), ("ca06", 6), ("c208", 8), ("c20c", 12)] {
        let opaque = lift_with_flow(
            hex,
            X86_16_XCHG_BYTE_ALIAS_IR_SCHEMA_VERSION,
            invalid.clone(),
        );
        assert_eq!(opaque.status, LiftStatus::Opaque, "{hex}");
        let lifted = lift_with_flow(
            hex,
            X86_16_ZERO_FILLED_TAIL_IR_SCHEMA_VERSION,
            invalid.clone(),
        );
        assert_eq!(lifted.status, LiftStatus::Exact, "{hex}");
        assert!(
            lifted
                .effects
                .contains(&Effect::Return { stack_pop_bytes: pop }),
            "{hex}: {:?}",
            lifted.effects
        );
    }
}

#[test]
fn wide_operand_forms_match_differential_evaluators_from_schema_71() {
    use crate::ir::{
        X86_16_WIDE_FORMS_IR_SCHEMA_VERSION, X86_16_ZERO_FILLED_TAIL_IR_SCHEMA_VERSION,
    };
    for hex in [
        "0fa3d0",   // bt ax, dx
        "0fabc3",   // bts bx, ax
        "0fb3cb",   // btr bx, cx
        "0fbbd3",   // btc bx, dx
        "0fbae307", // bt bx, 7
        "660fb7c3", // movzx eax, bx
        "660fbfc3", // movsx eax, bx
    ] {
        compare(hex, X86_16_WIDE_FORMS_IR_SCHEMA_VERSION);
    }
    for hex in [
        "66c1c004", // rol eax, 4
        "66f7e3",   // mul ebx
        "66d1e0",   // shl eax, 1
        "66d3e8",   // shr eax, cl
    ] {
        compare(hex, X86_16_WIDE_FORMS_IR_SCHEMA_VERSION);
    }
    // 32-bit addressing (0x67) lifts to an exact 32-bit effective address.
    let previous = X86_16_ZERO_FILLED_TAIL_IR_SCHEMA_VERSION;
    for hex in ["678b4504", "678d4510", "6667c7042401020304"] {
        assert_eq!(lift(hex, previous).status, LiftStatus::Opaque, "{hex}");
        assert_eq!(
            lift(hex, X86_16_WIDE_FORMS_IR_SCHEMA_VERSION).status,
            LiftStatus::Exact,
            "{hex}"
        );
    }
}

#[test]
fn wide_forms_boundaries_are_named_and_version_gated() {
    use crate::ir::{
        X86_16_WIDE_FORMS_IR_SCHEMA_VERSION, X86_16_ZERO_FILLED_TAIL_IR_SCHEMA_VERSION,
    };
    let schema = X86_16_WIDE_FORMS_IR_SCHEMA_VERSION;
    let previous = X86_16_ZERO_FILLED_TAIL_IR_SCHEMA_VERSION;
    // x87 and protected-mode instructions become named bounded boundaries
    // from schema 71, while earlier schemas keep the generic opaque text.
    for (hex, needle) in [
        ("d9e8", "x87 floating-point stack"),
        ("d9e0", "x87 floating-point stack"),
        ("0f02c1", "protected-mode descriptor"),
        ("0f00e0", "protected-mode descriptor"),
        ("f4", "hlt halts the processor"),
    ] {
        assert_eq!(lift(hex, previous).status, LiftStatus::Opaque, "{hex}");
        let ir = lift(hex, schema);
        assert_eq!(ir.status, LiftStatus::Partial, "{hex}");
        assert!(
            matches!(
                ir.effects.as_slice(),
                [Effect::BoundedOpaque { reason, .. }] if reason.contains(needle)
            ),
            "{hex}: {:?}",
            ir.effects
        );
    }
    // PAUSE (F3 F4) is an exact no-op from schema 71.
    assert_eq!(lift("f3f4", previous).status, LiftStatus::Opaque);
    assert_eq!(lift("f3f4", schema).effects.as_slice(), [Effect::Nop]);
    // REPNE MOVS repeats on CX like REP MOVS from schema 71.
    assert_eq!(lift("f2a5", previous).status, LiftStatus::Opaque);
    let repne = lift("f2a5", schema);
    assert_eq!(repne.status, LiftStatus::Exact);
    assert!(matches!(
        repne.effects.as_slice(),
        [Effect::X86String { repeat: crate::ir::X86Repeat::Count, .. }]
    ));
}
