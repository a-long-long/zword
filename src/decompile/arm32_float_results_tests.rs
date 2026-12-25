//! What stands in R0 behind a hard-float ARM32 call whose result is in D0, and
//! in X0 behind an AArch64 call whose result is in V0, and what a call leaves in
//! D0 to D3 in front of a return (`arm32_float_results::forget_beside`,
//! `left_floats::settle_joins`). Every body is written here as instruction
//! words, and what is known of a callee beside it.

use super::arm_vectors::{FloatResult, Reads};
use super::calls::{CalleeSource, FloatLane, Pe32ImportThunk};
use super::hir::IssueKind;
use super::listing::issue_reason;
use super::profile;
use super::second_registers::{AfterCall, SecondRegister};
use super::shared_returns_tests::{Cpu, decompile_as, words};
use crate::arm32::ArmMode;
use crate::ir::CallConvention;

/// The address of the first word.
const START: u64 = 0x1_0100;

const PUSH: u32 = 0xe92d_4010; // push {r4, lr}
const POP: u32 = 0xe8bd_8010; // pop {r4, pc}
const RETURN: u32 = 0xe12f_ff1e; // bx lr

/// `bl`, from the word at one index to the one at another.
fn call(from: usize, to: usize) -> u32 {
    let distance = to as i64 - from as i64 - 2;
    0xeb00_0000 | (distance as u32 & 0x00ff_ffff)
}

/// Two functions of a hard-float file: `g`, with its result and what it leaves in
/// R0, which takes a `double` in D0 where it returns one, and `h`, which takes and
/// returns a `double` and reads R0 or not. In an AArch64 file the registers are X0
/// and V0.
struct Callees {
    g: u64,
    h: u64,
    result: FloatResult,
    after: AfterCall,
    reads: bool,
}

impl CalleeSource for Callees {
    fn arm32_vfp_arguments(&self) -> bool {
        true
    }

    fn vector_argument_reads(&self, address: u64, convention: CallConvention) -> Option<Reads> {
        let result = match address {
            _ if address == self.g => self.result,
            _ if address == self.h => FloatResult::One(FloatLane::Double),
            _ => return None,
        };
        let a64 = convention == CallConvention::Aapcs64;
        let takes = result.floating();
        Some(Reads {
            read: match (takes, a64) {
                (false, _) => 0,
                (true, true) => 1,
                (true, false) => 3,
            },
            double: takes.into(),
            result,
            integer: match a64 && address == self.g {
                true => self.after,
                false => AfterCall::Unsettled,
            },
            ..Reads::default()
        })
    }

    fn argument_reads(&self, address: u64, _: CallConvention) -> Option<u32> {
        match address {
            _ if address == self.g => Some(0),
            _ if address == self.h => Some(u32::from(self.reads)),
            _ => None,
        }
    }

    fn second_register(
        &self,
        address: u64,
        _: ArmMode,
        _: CallConvention,
    ) -> Option<SecondRegister> {
        Some(SecondRegister {
            after: AfterCall::GivenUp,
            unread: false,
            first_read: address == self.h && self.reads,
            first_after: if address == self.g {
                self.after
            } else {
                AfterCall::GivenUp
            },
        })
    }
}

/// `double f(int k, double p) { if (k == 1) return p; return p * p; }` moves
/// nothing where it returns `p`, and the text said `return;` there: GSL's
/// `gsl_ran_geometric_pdf` and `gsl_asinh`.
#[test]
fn a_return_of_the_parameter_in_d0_is_shown() {
    const COMPARE: u32 = 0xe350_0001; // cmp r0, #1
    const SKIP: u32 = 0x0a00_0001; // beq, over two words
    const SQUARE: u32 = 0xee20_0b00; // vmul.f64 d0, d0, d0
    let missing = issue_reason(IssueKind::FloatReturnNotRendered);
    let code = [COMPARE, SKIP, SQUARE, RETURN, RETURN];
    let (text, reasons) = run(&code, (8, 9), AfterCall::GivenUp, false);
    assert!(text.contains("return /*double*/ arm_d0;"), "{text}");
    assert_eq!(text.matches("return /*double*/ ").count(), 2, "{text}");
    assert!(!reasons.contains(missing), "{text}: {reasons}");
    // `vmov r0, r1, d0` first: R0 has the low word there, which the text
    // returned (`ceil`).
    let code = [0xec51_0b10, COMPARE, SKIP, SQUARE, RETURN, RETURN];
    let (text, reasons) = run(&code, (8, 9), AfterCall::GivenUp, false);
    assert!(text.contains("return /*double*/ arm_d0;"), "{text}");
    assert_eq!(text.matches("return /*double*/ ").count(), 2, "{text}");
    assert!(!reasons.contains(missing), "{text}: {reasons}");
    // `vmov.f64 d0, #1.0` for the product: nothing says that the function has
    // a parameter in D0.
    let code = [COMPARE, SKIP, 0xeeb7_0b00, RETURN, RETURN];
    let (text, reasons) = run(&code, (8, 9), AfterCall::GivenUp, false);
    assert!(!text.contains("arm_d0;"), "{text}");
    assert!(reasons.contains(missing), "{text}: {reasons}");
    // Both make a value.
    let code = [COMPARE, SKIP, SQUARE, RETURN, SQUARE, RETURN];
    let (text, reasons) = run(&code, (8, 9), AfterCall::GivenUp, false);
    assert!(!text.contains("return;"), "{text}");
    assert!(!reasons.contains(missing), "{text}: {reasons}");
}

/// The text and the reasons of `code`, which has `g` and `h` at these indices.
fn run(code: &[u32], (g, h): (usize, usize), after: AfterCall, reads: bool) -> (String, String) {
    run_with(
        code,
        (g, h),
        FloatResult::One(FloatLane::Double),
        after,
        reads,
    )
}

fn run_with(
    code: &[u32],
    (g, h): (usize, usize),
    result: FloatResult,
    after: AfterCall,
    reads: bool,
) -> (String, String) {
    run_on(Cpu::Arm, code, (g, h), result, after, reads)
}

fn run_on(
    cpu: Cpu,
    code: &[u32],
    (g, h): (usize, usize),
    result: FloatResult,
    after: AfterCall,
    reads: bool,
) -> (String, String) {
    let at = |index: usize| START + 4 * index as u64;
    let callees = Callees {
        g: at(g),
        h: at(h),
        result,
        after,
        reads,
    };
    let output = decompile_as(cpu, &words(code), None, profile::current(), &callees);
    let unknowns = output.decompilation.unknowns.iter();
    let reasons: Vec<&str> = unknowns.map(|unknown| unknown.reason.as_str()).collect();
    (output.decompilation.text(), reasons.join("; "))
}

const PUSH_A64: u32 = 0xa9be_4ffd; // stp x29, x19, [sp, #-32]!
const SAVE_A64: u32 = 0xf900_0bfe; // str x30, [sp, #16]
const LOAD_A64: u32 = 0xf940_0bfe; // ldr x30, [sp, #16]
const POP_A64: u32 = 0xa8c2_4ffd; // ldp x29, x19, [sp], #32
const RETURN_A64: u32 = 0xd65f_03c0; // ret

/// `body` in an AArch64 function, with a `bl` to `g` at `GX` and to `h` at `HX`,
/// both behind the function.
fn run_a64(body: &[u32], after: AfterCall, reads: bool) -> (String, String) {
    let mut code = vec![PUSH_A64, SAVE_A64];
    code.extend(body);
    code.extend([LOAD_A64, POP_A64, RETURN_A64]);
    let (g, h) = (code.len(), code.len() + 1);
    for (at, word) in code.iter_mut().enumerate() {
        match *word {
            GX => *word = 0x9400_0000 | (g - at) as u32,
            HX => *word = 0x9400_0000 | (h - at) as u32,
            _ => {}
        }
    }
    code.extend([RETURN_A64, RETURN_A64]);
    let result = FloatResult::One(FloatLane::Double);
    run_on(Cpu::Aarch64, &code, (g, h), result, after, reads)
}

/// Words that are no instructions.
const GX: u32 = 1;
const HX: u32 = 2;

/// `double f(int n, double x) { return h(n, g(x)); }` in AArch64 code, or with
/// an `h` that has no `n`: `g` returns in V0, so X0 behind it is no result.
#[test]
fn what_stands_in_x0_behind_a_double_is_no_result() {
    let list = |after, reads| {
        let (text, reasons) = run_a64(&[GX, HX], after, reads);
        let list = text.split("sub_10120(").nth(1).unwrap_or_default();
        (list.to_owned(), format!("{reasons}: {text}"))
    };
    for after in [AfterCall::Kept, AfterCall::GivenUp] {
        let (shown, context) = list(after, false);
        assert!(shown.starts_with("/*double*/ "), "{after:?} {context}");
        assert!(!context.contains("= sub_1011c("), "{after:?} {context}");
    }
    let (shown, context) = list(AfterCall::Kept, true);
    assert!(shown.starts_with("x0, /*double*/ "), "{context}");

    // Not known, or `h` contradicts what the code of `g` says: the text shows
    // what it did, a result.
    for (after, reads) in [
        (AfterCall::Unsettled, false),
        (AfterCall::Unsettled, true),
        (AfterCall::GivenUp, true),
    ] {
        let (open, context) = list(after, reads);
        assert!(!open.starts_with("/*double*/ "), "{after:?} {context}");
        assert!(!open.starts_with("x0"), "{after:?} {context}");
    }
}

/// What the function puts in X0 itself is an argument, whether or not `h` is
/// seen to read it, and what it does with X0 behind a `g` that leaves it alone it
/// does with its own value.
#[test]
fn a_value_in_x0_from_before_the_call_is_the_functions() {
    let put = [
        0xaa00_03f3, // mov x19, x0
        GX,
        0xaa13_03e0, // mov x0, x19
        HX,
    ];
    for after in [AfterCall::Kept, AfterCall::GivenUp] {
        let (text, reasons) = run_a64(&put, after, false);
        let shown = text.contains("sub_10128(x0, /*double*/ ");
        assert!(shown, "{after:?} {reasons}: {text}");
    }
    let stored = [
        0xaa01_03f3, // mov x19, x1
        GX,
        0xf900_0260, // str x0, [x19]
    ];
    let (text, reasons) = run_a64(&stored, AfterCall::Kept, false);
    assert!(text.contains("= x0;"), "{reasons}: {text}");
    let (text, reasons) = run_a64(&stored, AfterCall::GivenUp, false);
    assert!(!text.contains("= x0;"), "{reasons}: {text}");
    assert!(text.contains("= sub_10120("), "{reasons}: {text}");
}

/// `double f(int n, double x) { return h(n, g(x)); }`, or with an `h` that has
/// no `n`. What stands in R0 between the calls is `n` where `g` leaves it
/// alone, and nothing where it does not.
#[test]
fn what_stands_in_r0_behind_a_double_is_no_result() {
    let code = [PUSH, call(1, 4), call(2, 5), POP, RETURN, RETURN];
    let list = |after, reads| {
        let (text, reasons) = run(&code, (4, 5), after, reads);
        let list = text.split("sub_10114(").nth(1).unwrap_or_default();
        (list.to_owned(), format!("{reasons}: {text}"))
    };
    for after in [AfterCall::Kept, AfterCall::GivenUp] {
        let (shown, context) = list(after, false);
        assert!(shown.starts_with("/*double*/ "), "{after:?} {context}");
        // Beside the line on what `h` leaves.
        let text = context.replace("called last left in arm_r0:", "");
        assert!(!text.contains("arm_r0"), "{after:?} {context}");
    }
    let (shown, context) = list(AfterCall::Kept, true);
    assert!(shown.starts_with("arm_r0, /*double*/ "), "{context}");

    // Not known, or `h` contradicts what the code of `g` says: the text shows
    // what it did, a result.
    let (open, context) = list(AfterCall::Unsettled, true);
    assert!(!open.starts_with("/*double*/ "), "{context}");
    assert!(!open.starts_with("arm_r0"), "{context}");
    let (given_up, context) = list(AfterCall::GivenUp, true);
    assert_eq!(given_up, open, "{context}");
}

/// The same with a value that the function puts back in R0 for `h`: it is an
/// argument, whether or not `h` is seen to read it.
#[test]
fn what_the_function_puts_in_r0_is_an_argument() {
    let code = [
        PUSH,
        call(1, 6),
        0xe1a0_4000, // mov r4, r0
        0xe1a0_0004, // mov r0, r4
        call(4, 7),
        POP,
        RETURN,
        RETURN,
    ];
    let (text, reasons) = run(&code, (6, 7), AfterCall::Kept, false);
    assert!(
        text.contains("sub_1011c(arm_r0, /*double*/ "),
        "{reasons}: {text}"
    );
}

/// An import of a hard-float file that nothing declares, by its name.
struct Import(&'static str);

impl CalleeSource for Import {
    fn arm32_vfp_arguments(&self) -> bool {
        true
    }

    fn pe32_import_thunk(&self, _: u64) -> Option<Pe32ImportThunk> {
        Some(Pe32ImportThunk {
            slot: 0x2_0000,
            library: String::new(),
            name: Some(self.0.to_owned()),
            ordinal: None,
        })
    }
}

/// `f() + f()` reads D0 behind the call of an import, so that is its result. A
/// helper of the run-time ABI returns in R0 and R1 in hard-float code too.
#[test]
fn a_run_time_helper_leaves_no_result_in_d0() {
    let code = words(&[
        PUSH,
        call(1, 5),
        0xee30_0b00, // vadd.f64 d0, d0, d0
        0xed81_0b00, // vstr d0, [r1]
        POP,
        RETURN,
    ]);
    for (name, named) in [("made_elsewhere", true), ("__aeabi_l2d", false)] {
        let output = decompile_as(Cpu::Arm, &code, None, profile::current(), &Import(name));
        let text = output.decompilation.text();
        assert_eq!(text.contains("__result_arm_d0()"), named, "{text}");
        assert_eq!(text.contains("unknown_arm_d0"), !named, "{text}");
    }
}

/// `h`, which reads D1 alone.
struct ReadsSecond;

impl CalleeSource for ReadsSecond {
    fn arm32_vfp_arguments(&self) -> bool {
        true
    }

    fn vector_argument_reads(&self, _: u64, _: CallConvention) -> Option<Reads> {
        Some(Reads {
            read: 0b1100,
            double: 0b10,
            ..Reads::default()
        })
    }
}

/// `f() { h(?, 2.0); }`: what the caller had in D0 stands in front of the
/// argument in D1. The text names the register, so the header declares it, with
/// the same mark. Put back for the call, it is a parameter.
#[test]
fn the_header_marks_a_floating_point_register_that_is_only_handed_on() {
    let untouched = words(&[
        PUSH,
        0xeeb0_1b00, // vmov.f64 d1, #2.0
        call(2, 4),
        POP,
        RETURN,
    ]);
    let kept = words(&[
        PUSH,
        0xeeb0_2b40, // vmov.f64 d2, d0
        0xeeb0_0b01, // vmov.f64 d0, #2.125
        0xeeb0_1b00, // vmov.f64 d1, #2.0
        0xeeb0_0b42, // vmov.f64 d0, d2
        call(5, 7),
        POP,
        RETURN,
    ]);
    for (code, header) in [
        (untouched, "(/*?*/ uint64_t arm_d0) {"),
        (kept, "(uint64_t arm_d0) {"),
    ] {
        let output = decompile_as(Cpu::Arm, &code, None, profile::current(), &ReadsSecond);
        let text = output.decompilation.text();
        assert!(text.contains(header), "{header}: {text}");
        assert!(text.contains("(/*?*/ /*double*/ arm_d0, "), "{text}");
    }
}

/// `void f(int n, int *p, double x) { g(x); *p = n; }` behind a `g` that leaves
/// R0 alone. One that does not cannot have its result in D0, whatever its code
/// seems to say, and the text keeps the value.
#[test]
fn an_instruction_reads_the_value_from_before_the_call() {
    let code = [
        PUSH,
        0xe1a0_4001, // mov r4, r1
        call(2, 5),
        0xe584_0000, // str r0, [r4]
        POP,
        RETURN,
        RETURN,
    ];
    let (text, reasons) = run(&code, (5, 6), AfterCall::Kept, false);
    assert!(text.contains("= arm_r0;"), "{reasons}: {text}");
    let (text, reasons) = run(&code, (5, 6), AfterCall::GivenUp, false);
    assert!(!text.contains("= arm_r0;"), "{reasons}: {text}");
    assert!(text.contains("= sub_10114("), "{reasons}: {text}");
}

/// `n++; if (m) x = g(x); *p = n; return 2.0;`: what R0 holds where the paths
/// join is stored, and it is there at the return as well. The store has the
/// value from before the call.
#[test]
fn an_instruction_and_a_return_read_the_value_from_before_the_call() {
    let code = [
        PUSH,
        0xe1a0_4002,              // mov r4, r2
        0xe280_0001,              // add r0, r0, #1
        0xe351_0000,              // cmp r1, #0
        call(4, 8) ^ 0xf000_0000, // blne g
        0xe584_0000,              // str r0, [r4]
        0xeeb0_0b00,              // vmov.f64 d0, #2.0
        POP,
        RETURN,
        RETURN,
    ];
    let (text, reasons) = run(&code, (8, 9), AfterCall::Kept, false);
    assert!(text.contains("arm_r0 + 1;"), "{reasons}: {text}");
    assert!(!text.contains("= sub_10120("), "{reasons}: {text}");
}

/// `return n ? g(x) : h(x);` ends with two calls, and what they leave in R0 at
/// the return says so, whatever it is.
#[test]
fn a_return_keeps_what_its_last_calls_left() {
    let code = [
        PUSH,
        0xe350_0000, // cmp r0, #0
        0x0a00_0001, // beq, to the call of h
        call(3, 7),
        0xea00_0000, // b, to the pop
        call(5, 8),
        POP,
        RETURN,
        RETURN,
    ];
    let (open, _) = run(&code, (7, 8), AfterCall::Unsettled, false);
    assert!(open.contains("sub_1011c(") && open.contains("sub_10120("));
    for after in [AfterCall::Kept, AfterCall::GivenUp] {
        let (text, reasons) = run(&code, (7, 8), after, false);
        assert_eq!(text, open, "{after:?} {reasons}");
    }
}

/// Calls in a row that leave R0 alone: behind each of them the function goes on
/// with what it had there in front of the first.
#[test]
fn a_value_is_kept_over_calls_in_a_row() {
    let code = [
        PUSH,
        0xe1a0_4001, // mov r4, r1
        call(2, 9),
        0xe584_0000, // str r0, [r4]
        call(4, 9),
        0xe584_0004, // str r0, [r4, #4]
        call(6, 9),
        0xe584_0008, // str r0, [r4, #8]
        POP,
        RETURN,
        RETURN,
    ];
    let (text, reasons) = run(&code, (9, 10), AfterCall::Kept, false);
    let stored = text.lines().filter(|line| line.contains("= arm_r0;"));
    assert_eq!(stored.count(), 3, "{reasons}: {text}");
}

/// `double f(double x) { double r = g(x); calls++; return r; }`: Clang makes the
/// address of `calls` in R0, and it is there at the return. A value that stands
/// in D0 for the return alone is the result; one that `g` left there and nothing
/// uses is shown, and is not decided; and where the code uses it, R0 stays.
#[test]
fn a_leftover_in_r0_is_no_result_beside_a_value_in_d0() {
    const COUNT: [u32; 5] = [
        0xe300_01dc, // movw r0, #0x1dc
        0xe340_0003, // movt r0, #3
        0xe590_1000, // ldr r1, [r0]
        0xe281_1001, // add r1, r1, #1
        0xe580_1000, // str r1, [r0]
    ];
    const DOUBLE: &str = "/*double*/ uint64_t sub_10100(";
    const SHOWN: &str = "whether it returns the floating-point result of the call at 0x10104 is \
                         not decided: nothing uses the value, and it is still in arm_d0 at a \
                         return, but arm_r0 holds one there too, which the code reads as well";
    const KEPT: &str = "whether the value in arm_r0 is the result is not decided: the code reads \
                        it as well, and the floating-point result of the call at 0x10104 is still \
                        in arm_d0 at a return";
    let returned = "return /*double*/ v1;";
    // The instructions between the call of `g` and the counter, those behind
    // the counter, and what the text has.
    let shapes: [(&[u32], &[u32], FloatLane, [&str; 3]); 7] = [
        (&[], &[], FloatLane::Double, [DOUBLE, SHOWN, returned]),
        (
            &[],
            &[],
            FloatLane::Float,
            [
                "/*float*/ uint32_t sub_10100(",
                SHOWN,
                "return /*float*/ v1;",
            ],
        ),
        // vmov.f64 d8, d0, and vmov.f64 d0, d8 at the end
        (
            &[0xeeb0_8b40],
            &[0xeeb0_0b48],
            FloatLane::Double,
            [DOUBLE, "", returned],
        ),
        // vadd.f64 d0, d0, d0
        (
            &[],
            &[0xee30_0b00],
            FloatLane::Double,
            [DOUBLE, "", "return "],
        ),
        // movw r2, #0x200; movt r2, #3; vstr d0, [r2]
        (
            &[0xe300_2200, 0xe340_2003, 0xed82_0b00],
            &[],
            FloatLane::Double,
            ["uint32_t sub_10100(", KEPT, "return 0x301dc;"],
        ),
        // mov r0, #3
        (
            &[],
            &[0xe3a0_0003],
            FloatLane::Double,
            ["uint32_t sub_10100(", "", "return 3;"],
        ),
        // mov r0, r1
        (
            &[],
            &[0xe1a0_0001],
            FloatLane::Double,
            ["uint32_t sub_10100(", "", "return "],
        ),
    ];
    for (before, behind, lane, [header, line, shown]) in shapes {
        let mut code = vec![PUSH, 0];
        code.extend(before.iter().chain(&COUNT).chain(behind));
        code.extend([POP, RETURN, RETURN]);
        let g = code.len() - 2;
        code[1] = call(1, g);
        let (text, reasons) = run_with(
            &code,
            (g, g + 1),
            FloatResult::One(lane),
            AfterCall::GivenUp,
            false,
        );
        let context = format!("{before:x?} {behind:x?} {reasons}: {text}");
        assert!(text.contains(&format!("\n{header}")), "{header} {context}");
        assert!(text.contains(shown), "{shown} {context}");
        assert_eq!(text.contains(SHOWN), line == SHOWN, "{context}");
        assert_eq!(text.contains(KEPT), line == KEPT, "{context}");
        assert_eq!(reasons, "", "{context}");
    }
}

/// A value in D0 that the function stores, or needs for the next round of a loop,
/// stands there whether or not it is the result. One that is written for the
/// return is the result, and so is one that a loop only computes the next one
/// from.
#[test]
fn a_value_in_d0_that_is_needed_elsewhere_is_no_proven_result() {
    const STORE: u32 = 0xed81_0b00; // vstr d0, [r1]
    // D4 is no register of a result, which goes up to D3.
    const STORE_SUM: u32 = 0xed81_4b00; // vstr d4, [r1]
    const MULTIPLY: u32 = 0xee20_0b01; // vmul.f64 d0, d0, d1
    const ADD: u32 = 0xee34_4b00; // vadd.f64 d4, d4, d0
    const COUNT: u32 = 0xe252_2001; // subs r2, r2, #1
    // `bne` over this many instructions.
    let again = |count: u32| 0x1a00_0000 | (0u32.wrapping_sub(count + 2) & 0x00ff_ffff);
    let shapes: [(&[u32], bool); 7] = [
        // for (...) { sum += x; x *= y; }
        (&[ADD, MULTIPLY, COUNT, again(3), STORE_SUM, RETURN], true),
        // for (...) { *p = x; x *= y; }
        (&[STORE, MULTIPLY, COUNT, again(3), RETURN], true),
        // *p = x * y;
        (&[MULTIPLY, STORE, RETURN], true),
        // The first loop, and `return sum + y;`: vadd.f64 d0, d4, d1
        (
            &[
                ADD,
                MULTIPLY,
                COUNT,
                again(3),
                STORE_SUM,
                0xee34_0b01,
                RETURN,
            ],
            false,
        ),
        // *p = x * y; return *p;: vmul.f64 d4, d0, d1 and vmov.f64 d0, d4
        (&[0xee20_4b01, STORE_SUM, 0xeeb0_0b44, RETURN], false),
        // for (...) x *= y; return x;
        (&[MULTIPLY, COUNT, again(2), RETURN], false),
        // for (...) x = *--p + y * x; return x;: vldmdb r1!, {d7},
        // vmla.f64 d7, d1, d0 and vmov.f64 d0, d7
        (
            &[
                0xed31_7b02,
                0xee01_7b00,
                0xeeb0_0b47,
                COUNT,
                again(4),
                RETURN,
            ],
            false,
        ),
    ];
    let reason = issue_reason(IssueKind::UsedResultNotProven);
    for (code, doubt) in shapes {
        let (text, reasons) = run(code, (100, 101), AfterCall::GivenUp, false);
        let context = format!("{code:x?} {reasons}: {text}");
        assert!(text.contains("return /*double*/ "), "{context}");
        assert_eq!(reasons.contains(reason), doubt, "{context}");
    }
}

/// A `float` on one path and a `double` on the other have no common width: the
/// header has that of D0. Plans from before 0.2.5 keep the text of 0.2.4.
#[test]
fn a_result_of_two_widths_is_as_wide_as_d0() {
    let code = words(&[
        0xe350_0000, // cmp r0, #0
        0x0a00_0001, // beq, to the double
        0xee00_1a10, // vmov s0, r1
        RETURN,
        0xec43_2b10, // vmov d0, r2, r3
        RETURN,
    ]);
    for (profile, header) in [
        (profile::before_outputs_025(), "uint128_t sub_10100("),
        (profile::current(), "uint64_t sub_10100("),
    ] {
        let import = Import("made_elsewhere");
        let output = decompile_as(Cpu::Arm, &code, None, profile, &import);
        let text = output.decompilation.text();
        assert!(text.contains(header), "{header}: {text}");
    }
}

/// `if (!n) x = g(x); return x;` has the code of a function that returns
/// nothing. The value on that path is in D0, not in D1 to D3, and there is none
/// where `g` neither takes nor returns one.
#[test]
fn what_a_call_left_on_one_path_is_named_in_d0() {
    let code = [
        PUSH,
        0xe350_0000,              // cmp r0, #0
        call(2, 4) & 0x0fff_ffff, // bleq g
        POP,
        RETURN,
        RETURN,
    ];
    for (result, named) in [
        (FloatResult::One(FloatLane::Double), &["d0"][..]),
        (FloatResult::Open, &["d0"]),
        (FloatResult::No, &[]),
    ] {
        let (text, reasons) = run_with(&code, (4, 5), result, AfterCall::Kept, false);
        let left = |register: &&str| reasons.contains(&format!("a value is left in {register} at"));
        let found: Vec<&str> = ["d0", "d1", "d2", "d3"].into_iter().filter(left).collect();
        assert_eq!(found, named, "{result:?} {reasons}: {text}");
    }
}

/// `n = g(p); if (!n) h(n); return n;`: what `g` left in D0 to D3 on one path and
/// `h` on the other is no value of the function's, as behind a single call. It
/// writes none of the four.
#[test]
fn what_two_calls_left_is_no_value_of_the_functions() {
    for (second, result) in [
        (5, FloatResult::No),
        (6, FloatResult::No),
        (5, FloatResult::Open),
    ] {
        let code = [
            PUSH,
            call(1, 5),                    // bl g
            0xe350_0000,                   // cmp r0, #0
            call(3, second) & 0x0fff_ffff, // bleq, to g or to h
            POP,
            RETURN,
            RETURN,
        ];
        let (text, reasons) = run_with(&code, (5, 6), result, AfterCall::Kept, false);
        let left = |register: &&str| reasons.contains(&format!("a value is left in {register} at"));
        let found = ["d0", "d1", "d2", "d3"].into_iter().filter(left).count();
        assert_eq!(found, 0, "{second} {result:?} {reasons}: {text}");
    }
}
