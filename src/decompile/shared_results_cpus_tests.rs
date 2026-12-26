//! `shared_returns_tests` for the other CPUs whose first argument register is
//! the return register: PowerPC, RISC-V, SPARC, AVR and Xtensa. Released
//! 0.2.4 printed the functions with a result here as `void`, complete, and
//! most of them empty.
//!
//! The bodies are instructions GCC and Clang wrote for the C line above each,
//! or the same with one instruction changed; what they return is read from
//! the instructions.

use super::pipeline::{self, Context};
use super::profile;
use super::tail_paths_tests::graph_of;
use crate::decompile::DecompilationStatus;

/// The instructions of one block in hex, each with its flow, and the blocks
/// that follow it.
type Unit<'a> = (&'a [(&'a str, &'static str)], &'a [usize]);

const START: u64 = 0x1000;

/// The status and the text of the function made of `units`, block behind
/// block from [`START`] on.
fn shown(architecture: &str, units: &[Unit<'_>]) -> (DecompilationStatus, String) {
    let size = |unit: &Unit<'_>| -> u64 {
        let digits = unit.0.iter().map(|(bytes, _)| bytes.len() as u64);
        digits.sum::<u64>() / 2
    };
    let mut starts = vec![START];
    for unit in units {
        starts.push(starts.last().unwrap() + size(unit));
    }
    let next: Vec<Vec<u64>> = units
        .iter()
        .map(|unit| unit.1.iter().map(|&unit| starts[unit]).collect())
        .collect();
    let code: Vec<Vec<(&str, &'static str, &[u64])>> = units
        .iter()
        .zip(&next)
        .map(|(unit, next)| {
            let code = unit.0.iter();
            // A SPARC transfer goes on in its delay slot.
            code.map(|&(bytes, flow)| match flow {
                "sparc_delay" => (bytes, NEXT, &next[..]),
                _ => (bytes, flow, &next[..]),
            })
            .collect()
        })
        .collect();
    let blocks: Vec<_> = starts
        .iter()
        .zip(&code)
        .map(|(&start, code)| (start, &code[..]))
        .collect();
    let mut graph = graph_of("elf", architecture, &blocks);
    let flows = units.iter().flat_map(|unit| unit.0);
    let records = graph
        .blocks
        .iter_mut()
        .flat_map(|block| &mut block.instructions);
    for (record, &(_, flow)) in records.zip(flows) {
        record.flow = flow.to_owned().into();
    }
    let context = Context::for_profile(profile::current());
    let output = pipeline::run_with(&graph, &context, &super::calls::NoCallees);
    let status = output.decompilation.status;
    (status, output.decompilation.text())
}

/// The function is declared with a result, complete, and states it at every
/// return.
fn assert_result(name: &str, architecture: &str, units: &[Unit<'_>], values: &[&str]) {
    let (status, text) = shown(architecture, units);
    let place = format!("{architecture} {name}: {text}");
    assert_eq!(status, DecompilationStatus::Complete, "{place}");
    assert!(!text.contains("void "), "{place}");
    assert!(!text.contains("return;"), "{place}");
    for value in values {
        assert!(text.contains(value), "no {value} in {place}");
    }
}

/// The function stays `void` and complete.
fn assert_void(name: &str, architecture: &str, units: &[Unit<'_>]) {
    let (status, text) = shown(architecture, units);
    let place = format!("{architecture} {name}: {text}");
    assert_eq!(status, DecompilationStatus::Complete, "{place}");
    assert!(text.contains("void "), "{place}");
}

const NEXT: &str = "next";
const CONDITIONAL: &str = "conditional_branch";
const RETURN: &str = "return";
const CALL: &str = "call";
const SLOT: &str = "sparc_delay_end";
const DELAYED: &str = "sparc_delay";

/// The words of big-endian PowerPC code as `architecture` stores them.
fn power(architecture: &str, units: &[Unit<'_>]) -> Vec<(Vec<(String, &'static str)>, Vec<usize>)> {
    let stored = |word: &str| -> String {
        if architecture != "ppc64le" {
            return word.to_owned();
        }
        let bytes: Vec<&str> = (0..4).map(|at| &word[2 * at..2 * at + 2]).collect();
        bytes.into_iter().rev().collect()
    };
    let units = units.iter();
    units
        .map(|unit| {
            let code = unit.0.iter().map(|&(word, flow)| (stored(word), flow));
            (code.collect(), unit.1.to_vec())
        })
        .collect()
}

/// Calls `check` with the units of [`power`].
fn on_power(architecture: &str, units: &[Unit<'_>], check: impl Fn(&[Unit<'_>])) {
    let owned = power(architecture, units);
    let code: Vec<Vec<(&str, &'static str)>> = owned
        .iter()
        .map(|unit| {
            unit.0
                .iter()
                .map(|(word, flow)| (&word[..], *flow))
                .collect()
        })
        .collect();
    let units: Vec<Unit<'_>> = code
        .iter()
        .zip(&owned)
        .map(|(code, unit)| (&code[..], &unit.1[..]))
        .collect();
    check(&units);
}

const POWER: [(&str, &str); 4] = [
    ("ppc", "ppc32_r3"),
    ("ppc_espresso", "ppc32_r3"),
    ("ppc64", "ppc_r3"),
    ("ppc64le", "ppc_r3"),
];

#[test]
fn a_powerpc_result_that_meets_the_argument_is_returned() {
    for (architecture, argument) in POWER {
        // int either(int x, int y) { return y ? 3 : x; }
        // cmpwi r4, 0; beqlr; li r3, 3; blr
        let either: &[Unit<'_>] = &[
            (&[("2c040000", NEXT), ("4d820020", CONDITIONAL)], &[2, 1]),
            (&[("38600003", NEXT)], &[]),
            (&[("4e800020", RETURN)], &[]),
        ];
        on_power(architecture, either, |units| {
            assert_result("either", architecture, units, &[argument, "3"]);
        });
        // void sets(int *p, int v) { if (v) *p = v; }
        // cmpwi r4, 0; beqlr; stw r4, 0(r3); blr
        let sets: &[Unit<'_>] = &[
            (&[("2c040000", NEXT), ("4d820020", CONDITIONAL)], &[2, 1]),
            (&[("90830000", NEXT)], &[]),
            (&[("4e800020", RETURN)], &[]),
        ];
        on_power(architecture, sets, |units| {
            assert_void("sets", architecture, units)
        });
    }
}

/// int calls_or(int x, int *p) { return *p ? g(x) + 1 : x; }, and the same
/// function without the two instructions that make the result:
/// void calls(int x, int *p) { if (*p) g(x); }
#[test]
fn a_powerpc_call_leaves_a_result_only_where_the_function_uses_it() {
    let code = |result: [&'static str; 2]| {
        [
            // lwz r10, 0(r4); cmpwi r10, 0; beqlr
            vec![
                ("81440000", NEXT),
                ("2c0a0000", NEXT),
                ("4d820020", CONDITIONAL),
            ],
            // stwu r1, -16(r1); mflr r0; stw r0, 20(r1); bl g; lwz r0, 20(r1);
            // addi r1, r1, 16; addi r9, r3, 1; mtlr r0; mr r3, r9
            vec![
                ("9421fff0", NEXT),
                ("7c0802a6", NEXT),
                ("90010014", NEXT),
                ("48000101", CALL),
                ("80010014", NEXT),
                ("38210010", NEXT),
                (result[0], NEXT),
                ("7c0803a6", NEXT),
                (result[1], NEXT),
            ],
            vec![("4e800020", RETURN)],
        ]
    };
    let [first, call, last] = code(["39230001", "7d234b78"]);
    let units: [Unit<'_>; 3] = [(&first, &[2, 1]), (&call, &[]), (&last, &[])];
    assert_result("calls_or", "ppc", &units, &["ppc32_r3", "+ 1"]);
    let [first, call, last] = code(["60000000", "60000000"]);
    let units: [Unit<'_>; 3] = [(&first, &[2, 1]), (&call, &[]), (&last, &[])];
    assert_void("calls", "ppc", &units);
}

/// `andi.` writes R3 and compares it with 0. Where the condition is what the
/// function wants, the value in R3 is no result. The compare between the two
/// writes other bits of the condition register.
#[test]
fn a_powerpc_value_made_for_its_condition_is_no_result() {
    // cmpwi r5, 0; beqlr; andi. r3, r4, 1; cmpwi cr1, r4, 9; beqlr;
    // stw r4, 0(r6); blr
    let units: [Unit<'_>; 4] = [
        (&[("2c050000", NEXT), ("4d820020", CONDITIONAL)], &[3, 1]),
        (
            &[
                ("70830001", NEXT),
                ("2c840009", NEXT),
                ("4d820020", CONDITIONAL),
            ],
            &[3, 2],
        ),
        (&[("90860000", NEXT)], &[]),
        (&[("4e800020", RETURN)], &[]),
    ];
    let (_, text) = shown("ppc", &units);
    assert!(text.contains("void "), "{text}");
    assert!(text.contains("is not decided"), "{text}");
}

#[test]
fn a_riscv_result_that_meets_the_argument_is_returned() {
    // long either(long x, long y) { return y ? 3 : x; }
    // beqz a1, 1f; li a0, 3; 1: ret
    let either: [Unit<'_>; 3] = [
        (&[("91c1", CONDITIONAL)], &[2, 1]),
        (&[("0d45", NEXT)], &[]),
        (&[("8280", RETURN)], &[]),
    ];
    assert_result("either", "riscv64", &either, &["a0", "3"]);
    // void sets(long *p, long v) { if (v) *p = v; }
    // beqz a1, 1f; sd a1, 0(a0); 1: ret
    let sets: [Unit<'_>; 3] = [
        (&[("91c1", CONDITIONAL)], &[2, 1]),
        (&[("0ce1", NEXT)], &[]),
        (&[("8280", RETURN)], &[]),
    ];
    assert_void("sets", "riscv64", &sets);
    // long calls_or(long x, long *p) { return *p ? g(x) + 1 : x; }, then the
    // same with c.nop for the addition: void calls(long x, long *p).
    for (made, returns) in [("0505", true), ("0100", false)] {
        let calls: [Unit<'_>; 3] = [
            (&[("8c61", NEXT), ("81c9", CONDITIONAL)], &[2, 1]),
            (
                &[
                    ("4111", NEXT),
                    ("06e4", NEXT),
                    ("ef00c000", CALL),
                    (made, NEXT),
                    ("a260", NEXT),
                    ("4101", NEXT),
                ],
                &[],
            ),
            (&[("8280", RETURN)], &[]),
        ];
        if returns {
            assert_result("calls_or", "riscv64", &calls, &["a0", "+ 1"]);
        } else {
            assert_void("calls", "riscv64", &calls);
        }
    }
}

/// A leaf function works in the registers of its caller.
#[test]
fn a_sparc_result_that_meets_the_argument_is_returned() {
    // long either(long x, long y) { return y ? 3 : x; }
    // brz %o1, 1f; nop; mov 3, %o0; 1: retl; nop
    let units: [Unit<'_>; 3] = [
        (&[("02ca4003", DELAYED), ("01000000", SLOT)], &[2, 1]),
        (&[("90102003", NEXT)], &[]),
        (&[("81c3e008", DELAYED), ("01000000", SLOT)], &[]),
    ];
    assert_result("either", "sparcv9", &units, &["sparc_o0", "3"]);
    // void sets(long *p, long v) { if (v) *p = v; }: stx %o1, [%o0]
    let units: [Unit<'_>; 3] = [
        (&[("02ca4003", DELAYED), ("01000000", SLOT)], &[2, 1]),
        (&[("d2720000", NEXT)], &[]),
        (&[("81c3e008", DELAYED), ("01000000", SLOT)], &[]),
    ];
    assert_void("sets", "sparcv9", &units);
}

/// The `restore` of every function with a register window copies %i0 to %o0,
/// where a result is. The function has one only if it set %i0 for it.
#[test]
fn a_sparc_window_hands_on_a_result_only_where_the_function_made_one() {
    // long calls_or(long x, long *p) { return *p ? g(x) + 1 : x; }: save;
    // load *p; branch; call g with mov %i0, %o0 in the slot; the result; ret;
    // restore
    let architectures: [(&str, &[(&str, &'static str)]); 2] = [
        (
            "sparcv9",
            &[
                ("9de3bf50", NEXT),
                ("f25e4000", NEXT),
                ("02ce4005", DELAYED),
                ("01000000", SLOT),
            ],
        ),
        (
            "sparc",
            &[
                ("9de3bfa0", NEXT),
                ("f2064000", NEXT),
                ("80a66000", NEXT),
                ("02800005", DELAYED),
                ("01000000", SLOT),
            ],
        ),
    ];
    for (architecture, first) in architectures {
        for (name, made, returns) in [
            // add %o0, 1, %i0
            ("calls_or", "b0022001", true),
            // mov %o0, %i0: { return *p ? g(x) : x; }
            ("hands_on", "b0100008", true),
            // mov 7, %i0: { if (!*p) return x; g(x); return 7; }
            ("constant", "b0102007", true),
            // nop: void calls(long x, long *p) { if (*p) g(x); }
            ("calls", "01000000", false),
        ] {
            let units: [Unit<'_>; 4] = [
                (first, &[3, 1]),
                (&[("40000005", DELAYED), ("90100018", SLOT)], &[2]),
                (&[(made, NEXT)], &[]),
                (&[("81c7e008", DELAYED), ("81e80000", SLOT)], &[]),
            ];
            if returns {
                assert_result(name, architecture, &units, &[]);
            } else {
                assert_void(name, architecture, &units);
            }
        }
    }
}

#[test]
fn an_avr_result_that_meets_the_argument_is_returned() {
    // int either(int x, int y) { return y ? 3 : x; }
    // cp r22, r1; cpc r23, r1; breq 1f; ldi r24, 3; ldi r25, 0; 1: ret
    let units: [Unit<'_>; 3] = [
        (
            &[("6115", NEXT), ("7105", NEXT), ("11f0", CONDITIONAL)],
            &[2, 1],
        ),
        (&[("83e0", NEXT), ("90e0", NEXT)], &[]),
        (&[("0895", RETURN)], &[]),
    ];
    assert_result("either", "avr", &units, &["avr_w24", "3"]);
    // void sets(int *p, int v) { if (v) *p = v; }
    // movw r30, r24; cp r22, r1; cpc r23, r1; breq 1f; std Z+1, r23; st Z, r22
    let units: [Unit<'_>; 3] = [
        (
            &[
                ("fc01", NEXT),
                ("6115", NEXT),
                ("7105", NEXT),
                ("11f0", CONDITIONAL),
            ],
            &[2, 1],
        ),
        (&[("7183", NEXT), ("6083", NEXT)], &[]),
        (&[("0895", RETURN)], &[]),
    ];
    assert_void("sets", "avr", &units);
}

/// In windowed code A2 is the function's own register: its calls pass
/// arguments and get results in others.
#[test]
fn an_xtensa_result_that_meets_the_argument_is_returned() {
    // int either(int x, int y) { return y ? 3 : x; }
    // entry a1, 32; beqz a3, 1f; movi a2, 3; 1: retw
    let units: [Unit<'_>; 3] = [
        (&[("364100", NEXT), ("162300", CONDITIONAL)], &[2, 1]),
        (&[("22a003", NEXT)], &[]),
        (&[("900000", RETURN)], &[]),
    ];
    assert_result("either", "xtensa", &units, &["xt_a2", "3"]);
    // The same of the other ABI: beqz a3, 1f; movi a2, 3; 1: ret
    let units: [Unit<'_>; 3] = [
        (&[("162300", CONDITIONAL)], &[2, 1]),
        (&[("22a003", NEXT)], &[]),
        (&[("800000", RETURN)], &[]),
    ];
    assert_result("either", "xtensa_call0", &units, &["xt_a2", "3"]);
    // int calls_or(int x, int y) { return y ? g(x) + 1 : x; }
    // entry a1, 32; beqz a3, 1f; mov a10, a2; call8 g; addi a2, a10, 1; 1: retw
    let units: [Unit<'_>; 3] = [
        (&[("364100", NEXT), ("168300", CONDITIONAL)], &[2, 1]),
        (&[("20a220", NEXT), ("250200", CALL), ("22ca01", NEXT)], &[]),
        (&[("900000", RETURN)], &[]),
    ];
    assert_result("calls_or", "xtensa", &units, &["xt_a2", "+ 1"]);
    // void calls(int x, int y) { if (y) g(x); }
    let units: [Unit<'_>; 3] = [
        (&[("364100", NEXT), ("165300", CONDITIONAL)], &[2, 1]),
        (&[("20a220", NEXT), ("250200", CALL)], &[]),
        (&[("900000", RETURN)], &[]),
    ];
    assert_void("calls", "xtensa", &units);
}
