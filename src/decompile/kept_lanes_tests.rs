//! The upper part of a vector register that a scalar floating-point
//! instruction keeps. Functions are given by their instruction bytes, and
//! the profile is the one their graph selects.

use super::calls::NoCallees;
use super::hir::IssueKind;
use super::listing::issue_reason;
use super::pipeline::{GraphSideInfo, build_options, native};
use super::profile;
use super::system_float_values_tests::graph;
use super::tail_paths_tests::name_tail_jumps;
use super::{Decompilation, DecompilationStatus};
use crate::analysis::FunctionGraph;
use crate::ir::lift_function_for_profile;

const ENTRY: u64 = 0x1_4000_1000;
const RET: &[u8] = &[0xc3];
const FROM_EDI: &[u8] = &[0xf2, 0x0f, 0x2a, 0xc7]; // cvtsi2sd xmm0, edi
const JUMP: &[u8] = &[0xe9, 0x00, 0x10, 0x00, 0x00]; // jmp to another function

/// The text of `graph` before the 0.2.5 outputs and with them.
fn texts(graph: &FunctionGraph) -> [String; 2] {
    outputs(graph).map(|decompilation| decompilation.text())
}

fn outputs(graph: &FunctionGraph) -> [Decompilation; 2] {
    let new = profile::for_graph(profile::current(), graph);
    assert!(new.has_outputs_025_later());
    let before = profile::for_graph(profile::before_outputs_025(), graph);
    [before, new].map(|profile| {
        let ir = lift_function_for_profile(graph, profile);
        let side = GraphSideInfo::for_semantics(graph, profile, &NoCallees);
        native(ir, side, profile, &build_options(profile), &NoCallees).decompilation
    })
}

/// Whether `text` reads the register `name`, and not only as the label of a
/// part an operation keeps (`xmm0=0`).
fn reads(text: &str, name: &str) -> bool {
    text.match_indices(name).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let behind = text[at + name.len()..].chars().next();
        !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
            && !behind.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '=')
    })
}

fn flow(mut graph: FunctionGraph, returns: &[u8]) -> FunctionGraph {
    let mut jumps = Vec::new();
    for block in &mut graph.blocks {
        let successors = block.successors.clone();
        let last = block.instructions.len() - 1;
        for (position, insn) in block.instructions.iter_mut().enumerate() {
            if insn.bytes.as_slice() == returns {
                insn.flow = "return".into();
            } else if insn.bytes.as_slice() == JUMP {
                insn.flow = "branch".into();
                jumps.push((insn.address, insn.address + 5 + 0x1000));
            } else if position == last {
                insn.successors = successors.clone().into();
            } else {
                insn.successors = vec![insn.address + u64::from(insn.size)].into();
            }
        }
    }
    name_tail_jumps(&mut graph, &jumps);
    graph
}

fn x86(format: &str, units: &[(&[&[u8]], &[usize])]) -> FunctionGraph {
    flow(graph(format, "x86_64", ENTRY, units), RET)
}

fn a64(words: &[u32]) -> FunctionGraph {
    let code: Vec<[u8; 4]> = words
        .iter()
        .chain([&0xd65f_03c0])
        .map(|word| word.to_le_bytes())
        .collect();
    let code: Vec<&[u8]> = code.iter().map(<[u8; 4]>::as_slice).collect();
    flow(
        graph("elf", "aarch64", ENTRY, &[(&code, &[])]),
        &0xd65f_03c0_u32.to_le_bytes(),
    )
}

/// `double f(int n) { return n; }` and its like take nothing in XMM0.
#[test]
fn a_conversion_does_not_read_the_register_it_writes() {
    for code in [
        &[FROM_EDI][..],
        &[&[0xf2, 0x48, 0x0f, 0x2a, 0xc7]], // cvtsi2sd xmm0, rdi
        &[&[0xf3, 0x0f, 0x2a, 0xc7]],       // cvtsi2ss xmm0, edi
        &[&[0xf3, 0x0f, 0x5a, 0x07]],       // cvtss2sd xmm0, [rdi]
        &[&[0xf2, 0x0f, 0x5a, 0x07]],       // cvtsd2ss xmm0, [rdi]
        &[&[0xf2, 0x0f, 0x51, 0x07]],       // sqrtsd xmm0, [rdi]
        &[&[0xf3, 0x0f, 0x51, 0x07]],       // sqrtss xmm0, [rdi]
        &[&[0x66, 0x0f, 0x12, 0x07], FROM_EDI], // movlpd xmm0, [rdi]
        &[FROM_EDI, &[0xf2, 0x0f, 0x58, 0xc0]], // addsd xmm0, xmm0
        &[FROM_EDI, &[0x0f, 0x28, 0xc8], &[0xf2, 0x0f, 0x59, 0xc1]], // through xmm1
    ] {
        let code: Vec<&[u8]> = code.iter().copied().chain([RET]).collect();
        let [_, new] = texts(&x86("elf", &[(&code, &[])]));
        assert!(new.contains("rdi"), "{code:x?} {new}");
        assert!(!reads(&new, "xmm0"), "{code:x?} {new}");
    }
}

/// Through a join and into the function called last.
#[test]
fn joins_and_calls_read_the_scalar() {
    let twice: &[u8] = &[0xf2, 0x0f, 0x58, 0xc0]; // addsd xmm0, xmm0
    let test: &[u8] = &[0x85, 0xff]; // test edi, edi
    let skip: &[u8] = &[0x74, 0x04]; // je over the addition
    let mut joined = x86(
        "elf",
        &[
            (&[FROM_EDI, test, skip], &[2, 1]),
            (&[twice], &[2]),
            (&[RET], &[]),
        ],
    );
    joined.blocks[0].instructions[2].flow = "conditional_branch".into();
    // On Windows the position alone says that the last function takes it.
    let from_ecx: &[u8] = &[0xf2, 0x0f, 0x2a, 0xc1]; // cvtsi2sd xmm0, ecx
    let called = x86("pe", &[(&[from_ecx, JUMP], &[])]);
    for (graph, from) in [(joined, "rdi"), (called, "rcx")] {
        let [_, new] = texts(&graph);
        assert!(new.contains(from), "{new}");
        assert!(!reads(&new, "xmm0"), "{new}");
    }
}

/// The left operand of an addition, and what a store of the register or an
/// instruction on its upper part reads, stay what the function received.
#[test]
fn what_is_read_stays_the_entry_value() {
    for code in [
        &[&[0xf2, 0x0f, 0x58, 0x07][..]][..], // addsd xmm0, [rdi]
        &[FROM_EDI, &[0x0f, 0x11, 0x06]],     // movups [rsi], xmm0
        &[FROM_EDI, &[0x0f, 0x17, 0x06]],     // movhps [rsi], xmm0
        &[
            &[0xf3, 0x0f, 0x10, 0x0f],
            &[0xf3, 0x0f, 0x10, 0xc1],
            &[0x0f, 0x11, 0x06],
        ], // movss
    ] {
        let code: Vec<&[u8]> = code.iter().copied().chain([RET]).collect();
        let [old, new] = texts(&x86("elf", &[(&code, &[])]));
        assert!(reads(&new, "xmm0"), "{code:x?} {new}");
        assert_eq!(old, new, "{code:x?}");
    }
}

/// Under a control of FPCR `fsqrt d0, d1` keeps the upper half of V0, and
/// `fadd d0, d1, d1` that of its first operand, V1. That control is clear
/// wherever a function is called, so V0 is no argument of the first either: the
/// text of 0.2.4 had it where all of the result is stored.
#[test]
fn an_aarch64_operation_does_not_read_the_register_it_writes() {
    const LOAD_D1: u32 = 0xfd40_0001; // ldr d1, [x0]
    for (word, keeps) in [
        (0x1e61_2820, false), // fadd d0, d1, d1
        (0x1e61_3820, false), // fsub d0, d1, d1
        (0x1e61_0820, false), // fmul d0, d1, d1
        (0x1e61_1820, false), // fdiv d0, d1, d1
        (0x1f41_0420, false), // fmadd d0, d1, d1, d1
        (0x1e61_4820, false), // fmax d0, d1, d1
        (0x1e60_c020, true),  // fabs d0, d1
        (0x1e61_4020, true),  // fneg d0, d1
        (0x1e61_c020, true),  // fsqrt d0, d1
        (0x1e62_4020, true),  // fcvt s0, d1
        (0x1e65_4020, true),  // frintm d0, d1
        (0x1e62_0000, true),  // scvtf d0, w0
        (0x9e63_0000, true),  // ucvtf d0, x0
    ] {
        let [_, new] = texts(&a64(&[LOAD_D1, word]));
        assert!(new.contains("x0"), "{word:x} {new}");
        assert!(!reads(&new, "v0"), "{word:x} {new}");
        // str q0, [x1] stores all of V0.
        let [old, stored] = texts(&a64(&[LOAD_D1, word, 0x3d80_0020]));
        assert!(!reads(&stored, "v0"), "{word:x} {stored}");
        assert_eq!(reads(&old, "v0"), keeps, "{word:x} {old}");
        if !keeps {
            assert_eq!(old, stored, "{word:x}");
        }
    }
}

/// Without the parameter in V0 the text is whole. What the function reads
/// itself and leaves in X0 is still no proof of a result.
#[test]
fn a_value_the_function_reads_itself_stays_undecided() {
    const LOAD_D1: u32 = 0xfd40_0001; // ldr d1, [x0]
    const NEGATE: u32 = 0x1e61_4020; // fneg d0, d1
    const STORE_D0: u32 = 0xfd00_0020; // str d0, [x1]
    const LOAD_X0: u32 = 0xf940_0000; // ldr x0, [x0]
    for (code, decided) in [
        (&[LOAD_X0, LOAD_D1, NEGATE, STORE_D0][..], false),
        // mov x0, #1 and ldr x0, [x1, #8] behind the store
        (&[LOAD_D1, NEGATE, STORE_D0, 0xd280_0020], true),
        (&[LOAD_D1, NEGATE, STORE_D0, 0xf940_0420], true),
    ] {
        let [_, new] = outputs(&a64(code));
        let text = new.text();
        assert!(text.contains("return ") && !reads(&text, "v0"), "{text}");
        let reasons: Vec<_> = new.unknowns.iter().map(|one| one.reason.as_str()).collect();
        if decided {
            assert_eq!(new.status, DecompilationStatus::Complete, "{text}");
            assert!(reasons.is_empty(), "{reasons:?}");
        } else {
            assert_eq!(new.status, DecompilationStatus::Partial, "{text}");
            assert_eq!(reasons, [issue_reason(IssueKind::UsedResultNotProven)]);
        }
    }
}
