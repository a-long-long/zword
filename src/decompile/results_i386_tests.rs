use super::super::DecompilationStatus::{Complete, Partial};
use super::super::calls::{Callee, CalleeSource, Prototype};
use super::super::entry_registers_tests::Piece::{self, Call, Code, Jump};
use super::super::entry_registers_tests::{PE32, Program, RET};
use super::super::pipeline::{Context, Output, run_with};
use super::super::profile;
use super::super::protos::{Family, lookup};
use super::super::{Decompilation, DecompilationStatus};
use crate::analysis::{AnalysisProfile, FunctionGraph};
use crate::x86_32_abi::tests::{block, graph, importing_graph};
use crate::x86_32_abi::{CALLEE_STACK_WARNING_PREFIX, CalleeStack};
use crate::x86_32_results::Leaves;

/// The callee of the graphs of [`calling`].
const CALLEE: u64 = 0x402000;

/// The function's own declaration is the one of the import `0`.
struct Declared(Option<&'static str>);

impl CalleeSource for Declared {
    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        let found = lookup(Family::Windows, None, self.0?)?.prototype;
        matches!(callee, Callee::Address(0x401000)).then(|| Prototype {
            parameters: found
                .param_kinds(super::super::protos::DataModel::Ilp32)
                .len() as u8,
            variadic: false,
            row: found.row_id().0,
        })
    }
}

fn now(graph: &FunctionGraph) -> Output {
    of(graph, None)
}

fn of(graph: &FunctionGraph, name: Option<&'static str>) -> Output {
    let context = Context::for_profile(profile::current());
    run_with(graph, &context, &Declared(name))
}

fn reasons(output: &Output) -> Vec<&str> {
    let unknowns = output.decompilation.unknowns.iter();
    unknowns.map(|unknown| unknown.reason.as_str()).collect()
}

fn straight(code: &[u8]) -> FunctionGraph {
    graph(vec![block(0x401000, code, &[])])
}

/// A graph of `code` whose callee at `CALLEE` has the evidence `leaves`.
fn calling(code: &[u8], leaves: &str) -> FunctionGraph {
    let mut graph = straight(code);
    let mut summary = CalleeStack::default();
    summary.pops = Ok(0);
    summary.leaves = Leaves::from_word(leaves);
    assert!(summary.leaves.is_some());
    graph.warnings.extend(crate::callee_effects::warnings(
        CALLEE_STACK_WARNING_PREFIX,
        &[(CALLEE, summary.words())].into(),
    ));
    graph
}

/// `mov edx, [esp+8]; mov eax, [esp+4]; ret`.
const PAIR: [u8; 9] = [0x8b, 0x54, 0x24, 0x08, 0x8b, 0x44, 0x24, 0x04, 0xc3];
/// `call 0x402000; ret` and `jmp 0x402000`.
const CALL: [u8; 6] = [0xe8, 0xfb, 0x0f, 0, 0, 0xc3];
const JUMP: [u8; 5] = [0xe9, 0xfb, 0x0f, 0, 0];
/// `push [esp+4]; call [0x402060]; pop ecx; ret`.
const IMPORT: [u8; 12] = [
    0xff, 0x74, 0x24, 0x04, 0xff, 0x15, 0x60, 0x20, 0x40, 0x00, 0x59, 0xc3,
];

#[test]
fn a_64_bit_result_shows_both_halves() {
    let output = now(&straight(&PAIR));
    let text = output.decompilation.text();
    assert!(text.contains("uint64_t sub_401000("), "{text}");
    assert!(
        text.contains("return (uint64_t)stack_8 << 32 | (uint32_t)stack_4;"),
        "{text}"
    );
    assert_eq!(output.decompilation.status, Complete, "{text}");
}

#[test]
fn a_high_half_of_zero_is_left_out() {
    // xor edx, edx; mov eax, [esp+4]; ret
    let output = now(&straight(&[0x33, 0xd2, 0x8b, 0x44, 0x24, 0x04, 0xc3]));
    let text = output.decompilation.text();
    assert!(text.contains("uint64_t sub_401000("), "{text}");
    assert!(text.contains("return (uint32_t)stack_4;"), "{text}");
    assert_eq!(output.decompilation.status, Complete, "{text}");
}

#[test]
fn a_text_of_an_earlier_release_keeps_32_bits() {
    let context = Context::for_profile(profile::before_outputs_025());
    let output = run_with(&straight(&PAIR), &context, &Declared(None));
    let text = output.decompilation.text();
    assert!(text.contains("uint32_t sub_401000("), "{text}");
    assert_eq!(output.decompilation.status, Complete, "{text}");
}

#[test]
fn a_value_left_in_edx_on_one_of_two_returns_is_named() {
    // test ecx, ecx; je L; PAIR; L: mov eax, [esp+4]; ret
    let output = now(&graph(vec![
        block(0x401000, &[0x85, 0xc9, 0x74, 0x09], &[0x401004, 0x40100d]),
        block(0x401004, &PAIR, &[]),
        block(0x40100d, &PAIR[4..], &[]),
    ]));
    let text = output.decompilation.text();
    assert!(text.contains("uint32_t sub_401000("), "{text}");
    assert!(
        text.contains("/* edx = stack_8: may be the second half of the result */"),
        "{text}"
    );
    let expected = "a value is left in edx at the return; it may be the second half of the result";
    assert_eq!(reasons(&output), [expected], "{text}");
}

/// The declaration knows what the code does not show.
#[test]
fn the_functions_own_declaration_decides() {
    // `atoi` returns 32 bits: EDX is what the code left there.
    let output = of(&straight(&PAIR), Some("atoi"));
    let text = output.decompilation.text();
    assert!(text.contains("uint32_t sub_401000("), "{text}");
    assert_eq!(output.decompilation.status, Complete, "{text}");
    // `_atoi64` that hands on a callee's 64 bits returns them.
    let output = of(&calling(&CALL, "edx:eax"), Some("_atoi64"));
    let expected = "the function returns 64 bits in EDX and EAX, which the text does not show";
    assert_eq!(reasons(&output), [expected]);
    assert_eq!(output.decompilation.status, Partial);
}

#[test]
fn a_call_whose_import_returns_more_than_eax_keeps_the_function_partial() {
    for (name, returns) in [
        ("atof", "returns a floating-point value in ST0"),
        ("_atoi64", "returns 64 bits in EDX and EAX"),
        ("lldiv", "returns a structure"),
    ] {
        let output = now(&importing_graph(&IMPORT, &[name]));
        let expected = format!("32-bit call: the import {returns}, which the text does not show");
        assert!(
            reasons(&output).contains(&expected.as_str()),
            "{name}: {:?}",
            reasons(&output)
        );
        assert_eq!(output.decompilation.status, Partial, "{name}");
    }
}

/// Knows the callee of the graphs of [`calling`] and every import as
/// `_atoi64`, as the callees of a program do.
struct Known;

impl CalleeSource for Known {
    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        let found = lookup(Family::Windows, None, "_atoi64")?.prototype;
        matches!(callee, Callee::Address(CALLEE) | Callee::Slot(_)).then(|| Prototype {
            parameters: 1,
            variadic: false,
            row: found.row_id().0,
        })
    }
}

/// The rule for all 32-bit code names the half at the return as well, where
/// the callee's declaration has 64 bits. One reason says it.
#[test]
fn a_half_that_a_known_callee_leaves_in_edx_is_one_reason() {
    // jmp [0x402060]
    let jump = [0xff, 0x25, 0x60, 0x20, 0x40, 0x00];
    for (graph, what) in [
        (calling(&CALL, "edx:eax"), "call: the function at 0x402000"),
        (calling(&CALL, "edx:eax?"), "call: the function at 0x402000"),
        (
            calling(&JUMP, "edx:eax"),
            "tail call: the function at 0x402000",
        ),
        (importing_graph(&IMPORT, &["_atoi64"]), "call: the import"),
        (
            importing_graph(&jump, &["_atoi64"]),
            "tail call: the import",
        ),
    ] {
        let context = Context::for_profile(profile::current());
        let output = run_with(&graph, &context, &Known);
        let found = reasons(&output);
        let halves: Vec<_> = found
            .iter()
            .filter(|reason| reason.to_lowercase().contains("edx"))
            .collect();
        assert_eq!(halves.len(), 1, "{what}: {found:?}");
        assert!(
            halves[0].starts_with(&format!("32-bit {what}")),
            "{found:?}"
        );
    }
}

#[test]
fn a_call_whose_import_returns_eax_leaves_the_function_complete() {
    let output = now(&importing_graph(&IMPORT, &["atoi"]));
    let text = output.decompilation.text();
    assert_eq!(output.decompilation.status, Complete, "{text}");
}

/// EDX of a call whose value the function overwrites is not handed on.
#[test]
fn a_64_bit_result_the_function_cuts_leaves_it_complete() {
    // The call, `xor edx, edx; test edx, edx` and `pop ecx; ret`.
    let code = [&IMPORT[..10], &[0x33, 0xd2, 0x85, 0xd2], &IMPORT[10..]].concat();
    let output = now(&importing_graph(&code, &["_atoi64"]));
    let text = output.decompilation.text();
    assert_eq!(reasons(&output), [""; 0], "{text}");
}

#[test]
fn what_a_callee_leaves_is_said_at_the_call_and_at_the_jump() {
    for (leaves, returns) in [
        ("st0", "returns a floating-point value in ST0"),
        ("xmm0", "returns a floating-point value in XMM0"),
        ("edx:eax", "returns 64 bits in EDX and EAX"),
        ("edx:eax?", "may return 64 bits in EDX and EAX"),
    ] {
        for (code, kind) in [(&CALL[..], "call"), (&JUMP, "tail call")] {
            let output = now(&calling(code, leaves));
            let expected = format!(
                "32-bit {kind}: the function at 0x402000 {returns}, which the text does not show"
            );
            assert!(
                reasons(&output).contains(&expected.as_str()),
                "{leaves}: {:?}",
                reasons(&output)
            );
        }
    }
}

/// The conventions that 32-bit calls are shown with use no XMM register, so
/// the text of the call leaves the number out.
#[test]
fn a_number_the_callee_takes_in_an_xmm_register_is_missed_at_the_call() {
    // movss xmm0, [esp+4]; movss xmm1, [esp+8]
    const LOADS: Piece = Code(&[
        0xf3, 0x0f, 0x10, 0x44, 0x24, 0x04, 0xf3, 0x0f, 0x10, 0x4c, 0x24, 0x08,
    ]);
    let program = Program::new(
        PE32,
        &[
            &[LOADS, Call(3), RET],
            &[LOADS, Jump(3)],
            &[LOADS, Call(4), RET],
            // comiss xmm0, xmm1; mov eax, 0; seta al; ret
            &[
                Code(&[0x0f, 0x2f, 0xc1, 0xb8, 0, 0, 0, 0, 0x0f, 0x97, 0xc0]),
                RET,
            ],
            // mov eax, 1; ret
            &[Code(&[0xb8, 1, 0, 0, 0]), RET],
        ],
    );
    let missed = |answer: Decompilation| -> (DecompilationStatus, Vec<String>) {
        let reasons = answer.unknowns.into_iter().map(|unknown| unknown.reason);
        let taken = reasons.filter(|reason| reason.contains("takes a value in"));
        (answer.status, taken.collect())
    };
    let answer = |number| missed(program.answer(number, profile::current()));
    let says = |kind| {
        let reason = format!(
            "32-bit {kind}: the function at 0x1180 takes a value in xmm0, xmm1, which the text does not show"
        );
        (Partial, vec![reason])
    };
    assert_eq!(answer(0), says("call"));
    assert_eq!(answer(2), (Complete, vec![]));
    // The analysis follows this jump, so the text shows the comparison.
    assert_eq!(answer(1), (Complete, vec![]));
    // jmp 0x1180, not followed
    let mut jumps = graph(vec![block(0x1080, &[0xe9, 0xfb, 0, 0, 0], &[])]);
    let profile = AnalysisProfile::I386Outputs025;
    crate::x86_32_abi::annotate(program.image(), &mut jumps, profile);
    assert_eq!(missed(now(&jumps).decompilation), says("tail call"));
}

#[test]
fn a_floating_point_result_of_its_own_keeps_the_function_partial() {
    // movsd xmm0, [esp+4]; ret
    let code = [0xf2, 0x0f, 0x10, 0x44, 0x24, 0x04, 0xc3];
    let output = now(&straight(&code));
    assert_eq!(output.decompilation.status, Partial);
    assert!(
        reasons(&output)
            .iter()
            .any(|reason| reason.contains("floating-point")),
        "{:?}",
        reasons(&output)
    );
}

/// The check of the stack cookie returns with EDX as it was.
#[test]
fn a_64_bit_result_passes_the_check_of_the_stack_cookie() {
    // mov edx, [esp+8]; mov eax, [esp+4]; call 0x402000; ret
    let code = [&PAIR[..8], &[0xe8, 0xf3, 0x0f, 0, 0, 0xc3]].concat();
    let text = now(&calling(&code, "kept")).decompilation.text();
    assert!(text.contains("uint64_t sub_401000("), "{text}");
    assert!(text.contains("uint32_t v1 = stack_8;"), "{text}");
    assert!(text.contains("return (uint64_t)v1 << 32 | "), "{text}");
}
