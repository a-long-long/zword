//! The returns whose result is in the floating-point return register
//! (`float_returns`), on the shapes compilers write.

use super::*;
use crate::decompile::calls::Prototype;
use crate::decompile::pipeline::{GraphSideInfo, native};
use crate::decompile::profile::{self, SemanticProfile};
use crate::decompile::protos;
use crate::decompile::ssa_build::BuildOptions;

pub(in crate::decompile) type Unit<'a> = (&'a [&'a [u8]], &'a [usize]);

/// The callee at 0x2000 is the library function `name`. By their code 0x3000
/// returns one floating-point value, 0x5000 two, 0x6000 a `double`, and
/// 0x7000 none that its own code does not read. Nothing is known of any
/// other.
pub(in crate::decompile) struct Known(pub &'static str);

impl CalleeSource for Known {
    fn name(&self, address: u64) -> Option<String> {
        (address == 0x2000).then(|| self.0.to_owned())
    }

    fn prototype(&self, callee: &Callee<'_>) -> Option<Prototype> {
        let row = protos::lookup_exact(protos::Family::Posix, self.0)?;
        (*callee == Callee::Address(0x2000)).then(|| Prototype {
            parameters: row.param_count() as u8,
            variadic: row.is_variadic(),
            row: row.row_id().0,
        })
    }

    fn vector_argument_reads(
        &self,
        address: u64,
        _: CallConvention,
    ) -> Option<crate::decompile::arm_vectors::Reads> {
        let result = match address {
            0x3000 => FloatResult::One(FloatLane::Register),
            0x5000 => FloatResult::Two,
            0x6000 => FloatResult::One(FloatLane::Double),
            0x7000 => FloatResult::No,
            _ => return None,
        };
        Some(crate::decompile::arm_vectors::Reads {
            result,
            ..Default::default()
        })
    }
}

pub(in crate::decompile) fn output(
    architecture: &str,
    units: &[Unit<'_>],
    callees: &dyn CalleeSource,
    base: &'static SemanticProfile,
) -> (String, bool) {
    let format = "elf";
    let graph =
        crate::decompile::system_float_values_tests::graph(format, architecture, 0x1000, units);
    let selected = profile::for_graph_with_callees(base, &graph, callees);
    let ir = crate::ir::lift_function_for_schema(&graph, selected.ir_schema);
    let side = GraphSideInfo::for_semantics(&graph, selected, callees);
    let options = BuildOptions {
        call_results: true,
        ..BuildOptions::default()
    };
    let output = native(ir, side, selected, &options, callees);
    // Why the result in the floating-point return register can be open: the
    // text does not show it, the function used it as well, or the second
    // register may hold a result too.
    let open = [
        IssueKind::FloatReturnNotRendered,
        IssueKind::UsedResultNotProven,
        IssueKind::SecondFloatResultNotProven,
        IssueKind::FloatLeft(FloatRegister::V1),
    ]
    .map(crate::decompile::listing::issue_reason);
    let partial = output
        .decompilation
        .unknowns
        .iter()
        .any(|unknown| open.contains(&unknown.reason.as_str()));
    (output.decompilation.text(), partial)
}

fn a64(units: &[Unit<'_>]) -> (String, bool) {
    output("aarch64", units, &Known("exp"), profile::current())
}

fn x64(units: &[Unit<'_>]) -> (String, bool) {
    output("x86_64", units, &Known("exp"), profile::current())
}

/// The declaration in a text, without what comes before it.
fn header(text: &str) -> &str {
    text.lines()
        .find(|line| line.ends_with(") {"))
        .unwrap_or_default()
}

// AArch64.
const RET: &[u8] = &[0xc0, 0x03, 0x5f, 0xd6];
/// `mov x0, #0x3cb0000000000000`.
const EPSILON: &[u8] = &[0x00, 0x96, 0xe7, 0xd2];
/// `fmov d1, x0`.
const TO_D1: &[u8] = &[0x01, 0x00, 0x67, 0x9e];
/// `fmul d0, d0, d1`.
const MULTIPLY: &[u8] = &[0x00, 0x08, 0x61, 0x1e];
/// `fmov d0, x0`.
const TO_D0: &[u8] = &[0x00, 0x00, 0x67, 0x9e];
/// `mov x0, #0`.
const ZERO: &[u8] = &[0x00, 0x00, 0x80, 0xd2];
/// `stp x29, x30, [sp, #-16]!` and `ldp x29, x30, [sp], #16`.
const SAVE: &[u8] = &[0xfd, 0x7b, 0xbf, 0xa9];
const RESTORE: &[u8] = &[0xfd, 0x7b, 0xc1, 0xa8];

/// `bl` or `b` at `at` to `to`.
fn a64_to(opcode: u32, at: u64, to: u64) -> [u8; 4] {
    (opcode | ((to.wrapping_sub(at) >> 2) as u32 & 0x03ff_ffff)).to_le_bytes()
}

#[test]
fn the_bits_of_a_constant_on_their_way_to_a_vector_register_are_no_result() {
    // `double f(double x) { return x * 2.2204460492503131e-16; }`
    let (text, partial) = a64(&[(&[EPSILON, TO_D1, MULTIPLY, RET], &[])]);
    assert!(header(&text).starts_with("/*double*/ uint64_t "), "{text}");
    assert!(text.contains("return /*double*/ "), "{text}");
    assert!(!partial, "{text}");
    // Released 0.2.4 returned the constant.
    let (before, _) = output(
        "aarch64",
        &[(&[EPSILON, TO_D1, MULTIPLY, RET], &[])],
        &Known("exp"),
        profile::before_outputs_025(),
    );
    assert!(before.contains("return 0x3cb0000000000000;"), "{before}");
}

#[test]
fn a_value_made_in_the_integer_register_for_the_return_stays_in_doubt() {
    // `fmul d0, d0, d1; mov x0, #0; ret`: an instruction made both.
    let (text, partial) = a64(&[(&[MULTIPLY, ZERO, RET], &[])]);
    assert!(text.contains("return 0;"), "{text}");
    assert!(partial, "{text}");
}

#[test]
fn the_result_of_a_library_function_that_returns_a_double_is_one() {
    // `double f(double x) { return exp(x); }`, called and as a jump.
    let call = a64_to(0x9400_0000, 0x1004, 0x2000);
    let (text, partial) = a64(&[(&[SAVE, &call, RESTORE, RET], &[])]);
    assert!(header(&text).starts_with("/*double*/ uint64_t "), "{text}");
    assert!(text.contains("return /*double*/ "), "{text}");
    assert!(!partial, "{text}");
    let jump = a64_to(0x1400_0000, 0x1000, 0x2000);
    let (text, _) = a64(&[(&[&jump], &[])]);
    assert!(header(&text).starts_with("/*double*/ uint64_t "), "{text}");
    assert!(text.contains("return /*double*/ exp("), "{text}");
    // `labs` returns an integer.
    let functions: [&[&[u8]]; 2] = [&[SAVE, &call, RESTORE, RET], &[&jump]];
    for units in functions {
        let known = Known("labs");
        let (text, _) = output("aarch64", &[(units, &[])], &known, profile::current());
        assert!(!text.contains("/*double*/"), "{text}");
    }
}

#[test]
fn the_result_of_a_function_whose_code_returns_a_float_is_no_integer() {
    let call = a64_to(0x9400_0000, 0x1004, 0x3000);
    let (text, _) = a64(&[(&[SAVE, &call, RESTORE, RET], &[])]);
    assert!(!header(&text).starts_with("uint64_t "), "{text}");
    let call = a64_to(0x9400_0000, 0x1004, 0x6000);
    let (text, partial) = a64(&[(&[SAVE, &call, RESTORE, RET], &[])]);
    assert!(header(&text).starts_with("/*double*/ uint64_t "), "{text}");
    assert!(!partial, "{text}");
    // A complex number: the text shows one register of two.
    let call = a64_to(0x9400_0000, 0x1004, 0x5000);
    let (text, partial) = a64(&[(&[SAVE, &call, RESTORE, RET], &[])]);
    assert!(partial, "{text}");
    // Nothing is known of the callee, or that its code also reads what it
    // leaves there (`return *p = x;`): the text is as before.
    for callee in [0x4000, 0x7000] {
        let call = a64_to(0x9400_0000, 0x1004, callee);
        let (text, _) = a64(&[(&[SAVE, &call, RESTORE, RET], &[])]);
        assert!(header(&text).starts_with("uint64_t "), "{text}");
    }
}

#[test]
fn a_number_moved_out_of_the_integer_register_is_the_result() {
    // `mov x0, #0x3cb0000000000000; fmov d0, x0; ret`: `return DBL_EPSILON;`
    let (text, partial) = a64(&[(&[EPSILON, TO_D0, RET], &[])]);
    assert!(header(&text).starts_with("/*double*/ uint64_t "), "{text}");
    assert!(
        text.contains("return /*double*/ 0x3cb0000000000000;"),
        "{text}"
    );
    assert!(!partial, "{text}");
}

// x86-64.
const X_RET: &[u8] = &[0xc3];
/// `addsd xmm0, xmm1`.
const X_ADD: &[u8] = &[0xf2, 0x0f, 0x58, 0xc1];
/// `mov rax, rdi`.
const X_COPY: &[u8] = &[0x48, 0x89, 0xf8];
/// `sub rsp, 8` and `add rsp, 8`.
const X_DOWN: &[u8] = &[0x48, 0x83, 0xec, 8];
const X_UP: &[u8] = &[0x48, 0x83, 0xc4, 8];
/// `addsd xmm1, xmm0`.
const X_ADD_SECOND: &[u8] = &[0xf2, 0x0f, 0x58, 0xc8];
/// `pxor xmm2, xmm2`.
const X_CLEAR_THIRD: &[u8] = &[0x66, 0x0f, 0xef, 0xd2];

/// `call` or `jmp` at `at` to `to`.
fn x64_to(opcode: u8, at: u64, to: u64) -> [u8; 5] {
    let [a, b, c, d] = (to.wrapping_sub(at + 5) as u32).to_le_bytes();
    [opcode, a, b, c, d]
}

#[test]
fn an_x86_64_function_that_returns_what_exp_returned_returns_a_double() {
    let call = x64_to(0xe8, 0x1004, 0x2000);
    let (text, partial) = x64(&[(&[X_DOWN, &call, X_UP, X_RET], &[])]);
    assert!(header(&text).starts_with("/*double*/ uint64_t "), "{text}");
    assert!(text.contains("return /*double*/ "), "{text}");
    assert!(!partial, "{text}");
    let jump = x64_to(0xe9, 0x1000, 0x2000);
    let (text, _) = x64(&[(&[&jump], &[])]);
    assert!(header(&text).starts_with("/*double*/ uint64_t "), "{text}");
    assert!(text.contains("return /*double*/ exp("), "{text}");
}

#[test]
fn a_structure_of_a_long_and_a_double_stays_in_doubt() {
    // `struct { long a; double b; } f(long a, double b, double c)`:
    // `addsd xmm0, xmm1; mov rax, rdi; ret`.
    let (text, partial) = x64(&[(&[X_ADD, X_COPY, X_RET], &[])]);
    assert!(text.contains("return rdi;"), "{text}");
    assert!(partial, "{text}");
}

#[test]
fn a_second_value_nothing_reads_is_the_other_half_of_a_complex_number() {
    // `addsd xmm0, xmm1; addsd xmm1, xmm0; ret`.
    let (text, partial) = x64(&[(&[X_ADD, X_ADD_SECOND, X_RET], &[])]);
    assert!(partial, "{text}");
    // Alone, the first is the result.
    let (text, partial) = x64(&[(&[X_ADD, X_RET], &[])]);
    assert!(header(&text).starts_with("double "), "{text}");
    assert!(!partial, "{text}");
}

/// `b *= 0.5` at the end of a round makes a value for the next one, and the
/// last product is in the register when the loop is over. GSL's `zuf_set` does
/// that and returns nothing.
#[test]
fn a_value_made_for_the_next_round_of_a_loop_is_no_proven_result() {
    // `addsd xmm2, xmm0`, `mulsd xmm0, xmm1`, `sub edi, 1`, `jne` over the
    // four of them, `movsd [rsi], xmm2`.
    let add: &[u8] = &[0xf2, 0x0f, 0x58, 0xd0];
    let multiply: &[u8] = &[0xf2, 0x0f, 0x59, 0xc1];
    let count: &[u8] = &[0x83, 0xef, 1];
    let again: &[u8] = &[0x75, 0xf3];
    let store: &[u8] = &[0xf2, 0x0f, 0x11, 0x16];
    let looped: &[&[u8]] = &[add, multiply, count, again];
    let (text, partial) = x64(&[(looped, &[0, 1]), (&[store, X_RET], &[])]);
    assert!(partial, "{text}");
    // `return x + y;` behind the loop makes one for the return.
    let after: &[&[u8]] = &[store, X_ADD, X_RET];
    let (text, partial) = x64(&[(looped, &[0, 1]), (after, &[])]);
    assert!(header(&text).contains("double"), "{text}");
    assert!(!partial, "{text}");
    // `for (...) x *= y; return x;`: a round takes the product for nothing but
    // the next one.
    let product: &[&[u8]] = &[multiply, count, &[0x75, 0xf7]];
    let (text, partial) = x64(&[(product, &[0, 1]), (&[X_RET], &[])]);
    assert!(header(&text).contains("double"), "{text}");
    assert!(!partial, "{text}");

    // The same in AArch64 code: `fadd d2, d2, d0`, `fmul d0, d0, d1`,
    // `subs w0, w0, #1`, `b.ne`, `str d2, [x1]`.
    let add: &[u8] = &[0x42, 0x28, 0x60, 0x1e];
    let count: &[u8] = &[0x00, 0x04, 0x00, 0x71];
    let again: &[u8] = &[0xa1, 0xff, 0xff, 0x54];
    let store: &[u8] = &[0x22, 0x00, 0x00, 0xfd];
    let looped: &[&[u8]] = &[add, MULTIPLY, count, again];
    let (text, partial) = a64(&[(looped, &[0, 1]), (&[store, RET], &[])]);
    assert!(partial, "{text}");
}

/// `double f(double x, double y, int n) { if (!n) return x + x; do x *= x;
/// while (x > y); return x; }`. The comparison reads the product, and nothing
/// but the other return tells that it is the result: the text said `return;`,
/// as for GSL's `gsl_expm1`.
#[test]
fn a_value_the_function_reads_is_the_result_where_another_return_tells_its_type() {
    // `test edi, edi`, `jne`; `addsd xmm0, xmm0`, `ret`; `mulsd xmm0, xmm0`,
    // `ucomisd xmm0, xmm1`, `ja`; `ret`.
    let test: &[&[u8]] = &[&[0x85, 0xff], &[0x75, 0x05]];
    let twice: &[&[u8]] = &[&[0xf2, 0x0f, 0x58, 0xc0], X_RET];
    let square: &[u8] = &[0xf2, 0x0f, 0x59, 0xc0];
    let compare: &[u8] = &[0x66, 0x0f, 0x2e, 0xc1];
    let looped: &[&[u8]] = &[square, compare, &[0x77, 0xf6]];
    let units: &[Unit<'_>] = &[
        (test, &[1, 2]),
        (twice, &[]),
        (looped, &[2, 3]),
        (&[X_RET], &[]),
    ];
    let (text, partial) = x64(units);
    assert!(header(&text).contains("double"), "{text}");
    assert_eq!(text.matches("return /*double*/ ").count(), 2, "{text}");
    assert!(!text.contains("return;"), "{text}");
    assert!(!partial, "{text}");

    // `cbnz w0`; `fadd d0, d0, d0`, `ret`; `fmul d0, d0, d0`, `fcmp d0, d1`,
    // `b.gt`; `ret`.
    let test: &[u8] = &[0x60, 0x00, 0x00, 0x35];
    let twice: &[u8] = &[0x00, 0x28, 0x60, 0x1e];
    let square: &[u8] = &[0x00, 0x08, 0x60, 0x1e];
    let compare: &[u8] = &[0x00, 0x20, 0x61, 0x1e];
    let again: &[u8] = &[0xcc, 0xff, 0xff, 0x54];
    let units: &[Unit<'_>] = &[
        (&[test], &[1, 2]),
        (&[twice, RET], &[]),
        (&[square, compare, again], &[2, 3]),
        (&[RET], &[]),
    ];
    let (text, partial) = a64(units);
    assert!(header(&text).contains("double"), "{text}");
    assert_eq!(text.matches("return /*double*/ ").count(), 2, "{text}");
    assert!(!text.contains("return;"), "{text}");
    assert!(!partial, "{text}");

    // `cbnz w0`; `fadd d0, d0, d0`, `ret`; `ret`: what the function received
    // in D0 is not shown there, and the function is partial.
    let units: &[Unit<'_>] = &[(&[test], &[1, 2]), (&[twice, RET], &[]), (&[RET], &[])];
    let (text, partial) = a64(units);
    assert!(partial, "{text}");
}

#[test]
fn a_value_that_is_stored_as_well_is_no_proven_result() {
    // `for (...) { *p = x; x *= y; }`: `movsd [rsi], xmm0`, `mulsd xmm0, xmm1`,
    // `sub edi, 1`, `jne`.
    let store: &[u8] = &[0xf2, 0x0f, 0x11, 0x06];
    let multiply: &[u8] = &[0xf2, 0x0f, 0x59, 0xc1];
    let looped: &[&[u8]] = &[store, multiply, &[0x83, 0xef, 1], &[0x75, 0xf3]];
    let (text, partial) = x64(&[(looped, &[0, 1]), (&[X_RET], &[])]);
    assert!(partial, "{text}");
    // `str d0, [x1]`, `fmul d0, d0, d1`, `subs w0, w0, #1`, `b.ne`.
    let looped: &[&[u8]] = &[
        &[0x20, 0x00, 0x00, 0xfd],
        MULTIPLY,
        &[0x00, 0x04, 0x00, 0x71],
        &[0xa1, 0xff, 0xff, 0x54],
    ];
    let (text, partial) = a64(&[(looped, &[0, 1]), (&[RET], &[])]);
    assert!(partial, "{text}");
}

/// `mulsd xmm0, xmm1; test edi, edi; jne`, a return, and on the other path a
/// call. What the call takes is made for it, or for both.
#[test]
fn a_value_that_a_call_takes_on_another_path_is_no_proven_result() {
    let first: &[&[u8]] = &[&[0xf2, 0x0f, 0x59, 0xc1], &[0x85, 0xff], &[0x75, 0x01]];
    // `sub rsp, 8`, `call`, `add rsp, 8` behind 9 bytes.
    let call = |to: u32| [&[0xe8_u8][..], &(to - 0x1012).to_le_bytes()].concat();
    for (name, to, used) in [
        ("lround", 0x2000, true),
        ("abs", 0x2000, false),
        ("__stack_chk_fail", 0x2000, false),
        // Its code reads none, and nothing is known of the last one.
        ("abs", 0x7000, false),
        ("abs", 0x4000, true),
    ] {
        let call = call(to);
        let last: &[&[u8]] = &[&[0x48, 0x83, 0xec, 8], &call, &[0x48, 0x83, 0xc4, 8], X_RET];
        let units: &[Unit<'_>] = &[(first, &[1, 2]), (&[X_RET], &[]), (last, &[])];
        let returns = found("x86_64", units, &Known(name));
        assert!(returns.alone.contains(&0x1008), "{name}: {returns:?}");
        assert_eq!(returns.used.contains(&0x1008), used, "{name}: {returns:?}");
    }
}

/// `addss xmm0, xmm1` and `movq xmm0, rax`.
const X_ADD_SINGLE: &[u8] = &[0xf3, 0x0f, 0x58, 0xc1];
const X_FROM_RAX: &[u8] = &[0x66, 0x48, 0x0f, 0x6e, 0xc0];

#[test]
fn a_structure_of_a_double_and_a_long_stays_in_doubt() {
    // `struct { double a; long b; } f(...)`, and what Rust returns for
    // `Some(x)`: `mov eax, 1` is a write nothing reads.
    const ONE: &[u8] = &[0xb8, 1, 0, 0, 0];
    let (text, partial) = x64(&[(&[X_ADD, ONE, X_RET], &[])]);
    assert!(partial, "{text}");
}

#[test]
fn two_singles_in_one_register_are_no_double() {
    // The low half of the result is two `float`s: `addss` made one, and
    // `movq xmm0, rax` or `movsd xmm0, [rsp - 8]` puts them together.
    const LOAD: &[u8] = &[0xf2, 0x0f, 0x10, 0x44, 0x24, 0xf8];
    let known = Known("exp");
    for copy in [X_FROM_RAX, LOAD] {
        let pair = found("x86_64", &[(&[X_ADD_SINGLE, copy, X_RET], &[])], &known);
        assert!(!pair.open.is_empty() && pair.open == pair.alone, "{pair:?}");
        // With a computation in double precision it is a `double`.
        let double = found("x86_64", &[(&[X_ADD, copy, X_RET], &[])], &known);
        assert!(
            !double.alone.is_empty() && double.open.is_empty(),
            "{double:?}"
        );
        // The function's own single is one.
        let single = found("x86_64", &[(&[copy, X_ADD_SINGLE, X_RET], &[])], &known);
        assert!(
            !single.alone.is_empty() && single.open.is_empty(),
            "{single:?}"
        );
    }
}

#[test]
fn a_float_complex_of_gcc_is_no_double() {
    // `conjf` at -O2. The function computes with no `X86Float` instruction;
    // `movss` says that it handles singles.
    const CONJF: &[&[u8]] = &[
        &[0x66, 0x0f, 0x6f, 0xc8],             // movdqa xmm1, xmm0
        &[0x66, 0x48, 0x0f, 0x7e, 0xc0],       // movq rax, xmm0
        &[0x0f, 0xc6, 0xc9, 0x55],             // shufps xmm1, xmm1, 0x55
        &[0x66, 0x0f, 0x6f, 0xc1],             // movdqa xmm0, xmm1
        &[0x0f, 0x57, 0x05, 0xd4, 0x0f, 0, 0], // xorps xmm0, [rip + 0xfd4]
        &[0x89, 0x44, 0x24, 0xf8],             // mov [rsp - 8], eax
        &[0xf3, 0x0f, 0x11, 0x44, 0x24, 0xfc], // movss [rsp - 4], xmm0
        &[0xf3, 0x0f, 0x7e, 0x44, 0x24, 0xf8], // movq xmm0, [rsp - 8]
        X_RET,
    ];
    let (text, partial) = x64(&[(CONJF, &[])]);
    assert!(partial, "{text}");
    assert!(header(&text).starts_with("/*double*/ uint64_t "), "{text}");
}

#[test]
fn two_singles_put_together_in_a_vector_register_are_shown_both() {
    // `unpcklps xmm0, xmm1; ret`: `CMPLXF(x, y)`. The text had the first.
    const JOIN: &[u8] = &[0x0f, 0x14, 0xc1];
    // `shufps xmm1, xmm0, 1; shufps xmm1, xmm0, 0xe2; movaps xmm0, xmm1`,
    // which Clang ends `conjf` with.
    const SHUFFLE: &[u8] = &[0x0f, 0xc6, 0xc8, 0x01, 0x0f, 0xc6, 0xc8, 0xe2];
    const COPY: &[u8] = &[0x0f, 0x28, 0xc1];
    let shuffled: &[&[u8]] = &[&SHUFFLE[..4], &SHUFFLE[4..], COPY, X_RET];
    for code in [&[JOIN, X_RET][..], shuffled] {
        let (text, partial) = x64(&[(code, &[])]);
        assert!(partial, "{text}");
        assert!(header(&text).starts_with("/*double*/ uint64_t "), "{text}");
        let returned = text.lines().find(|line| line.contains("return ")).unwrap();
        assert!(returned.contains("<< 0x20"), "{text}");
    }
    // `cvtps2pd`, `addss` and the like leave one `float`.
    let (text, partial) = x64(&[(&[X_ADD_SINGLE, X_RET], &[])]);
    assert!(header(&text).starts_with("float "), "{text}");
    assert!(!partial, "{text}");
}

#[test]
fn an_element_moved_down_is_one_float() {
    const ALL_SECOND: &[u8] = &[0x0f, 0xc6, 0xc0, 0x55]; // shufps xmm0, xmm0, 0x55
    const SECOND_KEPT: &[u8] = &[0x0f, 0xc6, 0xc0, 0xe5]; // shufps xmm0, xmm0, 0xe5
    const HIGH: &[u8] = &[0x0f, 0x15, 0xc0]; // unpckhps xmm0, xmm0
    const ALL_LAST: &[u8] = &[0x66, 0x0f, 0x70, 0xc0, 0xff]; // pshufd xmm0, xmm0, 0xff
    const COPY: &[u8] = &[0x0f, 0x28, 0xc8]; // movaps xmm1, xmm0
    // The end of a sum over four elements, and an element by itself.
    for code in [
        &[COPY, ALL_SECOND, X_ADD_SINGLE, X_RET][..],
        &[COPY, HIGH, X_ADD_SINGLE, X_RET],
        &[ALL_SECOND, X_RET],
        &[SECOND_KEPT, X_RET],
        &[HIGH, X_RET],
        &[ALL_LAST, X_RET],
    ] {
        let (text, partial) = x64(&[(code, &[])]);
        let first = header(&text);
        let float = first.starts_with("float ") || first.starts_with("/*float*/ uint32_t ");
        assert!(float, "{code:x?}\n{text}");
        assert!(!partial, "{code:x?}\n{text}");
    }
}

/// What the text says where the integer return register may hold a second
/// result.
const BESIDE: &str = "rax holds a value the function has read; an integer returned beside the floating-point result would not be shown";

#[test]
fn an_integer_kept_beside_a_value_made_of_it_is_returned_too() {
    const LOAD: &[u8] = &[0x48, 0x8b, 0x47, 0x10]; // mov rax, [rdi + 16]
    const COUNT: &[u8] = &[0x48, 0x8d, 0x48, 0x01]; // lea rcx, [rax + 1]
    const STORE: &[u8] = &[0x48, 0x89, 0x4f, 0x10]; // mov [rdi + 16], rcx
    const NUMBER: &[u8] = &[0xf2, 0x0f, 0x10, 0x47, 0x18]; // movsd xmm0, [rdi + 24]
    // `struct { long a; double b; } f(S *s) { long n = s->n; s->n = n + 1;
    // return (R){n, s->d}; }`.
    let pair = [LOAD, COUNT, STORE, NUMBER, X_RET];
    let (text, partial) = x64(&[(&pair, &[])]);
    assert!(partial, "{text}");
    // `s->n++; return s->d;` counts in place, and an address that is read
    // through and a value that is compared are used up.
    const IN_PLACE: &[u8] = &[0x48, 0xff, 0xc0]; // inc rax
    const STORE_RAX: &[u8] = &[0x48, 0x89, 0x47, 0x10]; // mov [rdi + 16], rax
    const THROUGH: &[u8] = &[0xf2, 0x0f, 0x10, 0x40, 0x18]; // movsd xmm0, [rax + 24]
    const FROM: &[u8] = &[0xf2, 0x48, 0x0f, 0x2a, 0xc0]; // cvtsi2sd xmm0, rax
    // The text says what it cannot show, except where the function made no
    // integer or used it for the number itself: converted, or as the address
    // of it in `return s->child->value;`.
    for (code, said) in [
        (&[LOAD, IN_PLACE, STORE_RAX, NUMBER, X_RET][..], true),
        (&[LOAD, THROUGH, X_RET], false),
        (&[LOAD, COUNT, STORE, FROM, X_RET], false),
        (&[NUMBER, X_RET], false),
    ] {
        let (text, partial) = x64(&[(code, &[])]);
        assert!(header(&text).contains("double"), "{text}");
        assert!(!partial, "{text}");
        assert_eq!(text.contains(BESIDE), said, "{text}");
    }
}

/// What [`find`] says of one block of x86-64 or AArch64 code.
fn found(architecture: &str, units: &[Unit<'_>], callees: &dyn CalleeSource) -> Returns {
    let graph =
        crate::decompile::system_float_values_tests::graph("elf", architecture, 0x1000, units);
    let ir = crate::ir::lift_function_for_schema(&graph, profile::current().ir_schema);
    let convention = if architecture == "aarch64" {
        FloatConvention::Aapcs64
    } else {
        FloatConvention::SysVAmd64
    };
    find(&ir, convention, callees, true)
}

#[test]
fn registers_cleared_before_a_return_hold_no_result() {
    // `-fzero-call-used-regs`: `pxor xmm0, xmm0; pxor xmm2, xmm2; ret`.
    const CLEAR: &[u8] = &[0x66, 0x0f, 0xef, 0xc0];
    let known = Known("exp");
    let cleared = found("x86_64", &[(&[CLEAR, X_CLEAR_THIRD, X_RET], &[])], &known);
    assert_eq!(cleared, Returns::default());
    // `return 0.0;` clears the result alone.
    let zero = found("x86_64", &[(&[CLEAR, X_RET], &[])], &known);
    assert_eq!(zero.alone, BTreeSet::from([0x1004]));
    assert!(zero.open.is_empty());
}

#[test]
fn a_value_the_function_stores_or_a_path_without_one_decides_nothing() {
    let known = Known("exp");
    // `movsd [rsi], xmm0` behind `addsd xmm0, xmm1`: read by the store.
    const STORE: &[u8] = &[0xf2, 0x0f, 0x11, 0x06];
    let stored = found("x86_64", &[(&[X_ADD, STORE, X_RET], &[])], &known);
    assert_eq!(stored, Returns::default());
    // `test edi, edi; je L; addsd xmm0, xmm1; L: ret`: on one path the
    // register is as the function received it.
    const TEST: &[u8] = &[0x85, 0xff];
    const SKIP: &[u8] = &[0x74, 0x04];
    let units: &[Unit<'_>] = &[(&[TEST, SKIP], &[2, 1]), (&[X_ADD], &[2]), (&[X_RET], &[])];
    assert_eq!(found("x86_64", units, &known), Returns::default());
    // Where the other path calls `exp`, both leave one.
    let call = x64_to(0xe8, 0x1004, 0x2000);
    const FURTHER: &[u8] = &[0x74, 0x06];
    let units: &[Unit<'_>] = &[
        (&[TEST, FURTHER], &[2, 1]),
        (&[&call, X_RET], &[]),
        (&[X_ADD], &[3]),
        (&[X_RET], &[]),
    ];
    let both = found("x86_64", units, &known);
    assert_eq!(both.alone, BTreeSet::from([0x1009, 0x100e]));
    assert_eq!(both.calls, BTreeMap::from([(0x1004, FloatLane::Double)]));
}

/// A function that clears a buffer with `v0`, calls the function at `callee`
/// on one path and leaves: `body` stands behind the store, `after` behind
/// the call.
fn clears_a_buffer(callee: u64, body: &[&[u8]], after: &[&[u8]]) -> [(String, bool); 2] {
    // movi v0.2d, #0; str q0, [x1]; cbz w0, +8 (past the call alone).
    const CLEAR: &[u8] = &[0x00, 0xe4, 0x00, 0x6f];
    const STORE: &[u8] = &[0x20, 0x00, 0x80, 0x3d];
    let skip = (0x3400_0000u32 | (2 + after.len() as u32) << 5).to_le_bytes();
    let mut first: Vec<&[u8]> = vec![SAVE, CLEAR, STORE];
    first.extend(body);
    first.push(&skip);
    let at = 0x1000 + 4 * first.len() as u64;
    let call = a64_to(0x9400_0000, at, callee);
    let mut second: Vec<&[u8]> = vec![&call];
    second.extend(after);
    let units: [Unit<'_>; 3] = [(&first, &[2, 1]), (&second, &[2]), (&[RESTORE, RET], &[])];
    [profile::before_outputs_025(), profile::current()]
        .map(|base| output("aarch64", &units, &Known("labs"), base))
}

#[test]
fn what_a_function_without_a_float_left_is_no_result_on_any_path() {
    // `void f(int on, uint128_t *p) { *p = 0; if (on) labs(on); }`: the
    // zero is in `v0` at the return where nothing is called.
    let [(_, before), (text, partial)] = clears_a_buffer(0x2000, &[], &[]);
    assert!(before);
    assert!(!partial, "{text}");
    assert!(!text.contains("/*double*/"), "{text}");
    assert!(text.contains("labs("), "{text}");
    // The call decides it: nothing is assumed.
    assert!(!text.contains(LEFTOVER), "{text}");
}

/// What the text says where a register only cleared memory.
const LEFTOVER: &str = "and then only cleared memory";

#[test]
fn a_register_that_only_cleared_memory_is_named_as_a_leftover() {
    // Nothing is known of the callee.
    let [(_, before), (text, partial)] = clears_a_buffer(0x4000, &[], &[]);
    assert!(before);
    assert!(!partial, "{text}");
    assert!(!text.contains("return /*"), "{text}");
    assert!(
        text.contains("zero at 0x1004 and then only cleared memory"),
        "{text}"
    );
    // `pxor xmm0, xmm0; movups [rsi], xmm0; ret`.
    const CLEAR: &[u8] = &[0x66, 0x0f, 0xef, 0xc0];
    const STORE: &[u8] = &[0x0f, 0x11, 0x06];
    let (text, partial) = x64(&[(&[CLEAR, STORE, X_RET], &[])]);
    assert!(!partial, "{text}");
    assert!(!text.contains("return"), "{text}");
    // `movsd [rsi], xmm0` stores half of it, as `*p = 0; return 0.0;` does.
    const HALF: &[u8] = &[0xf2, 0x0f, 0x11, 0x06];
    let known = Known("exp");
    let whole = found("x86_64", &[(&[CLEAR, STORE, X_RET], &[])], &known);
    assert_eq!(whole.leftover, Some(0x1000));
    let half = found("x86_64", &[(&[CLEAR, HALF, X_RET], &[])], &known);
    assert!(!half.holds_none());
    // `stp q0, q0, [x1]` stores all of it twice, `stp d0, d0, [x1]` half.
    const PAIR: &[u8] = &[0x20, 0x00, 0x00, 0xad];
    const HALVES: &[u8] = &[0x20, 0x00, 0x00, 0x6d];
    const VECTOR: &[u8] = &[0x00, 0xe4, 0x00, 0x6f];
    for (store, leftover) in [(PAIR, Some(0x1000)), (HALVES, None)] {
        let pair = found("aarch64", &[(&[VECTOR, store, RET], &[])], &known);
        assert_eq!(pair.leftover, leftover);
    }
    // Cleared again behind the store: `return 0.0;`.
    let zero = found("x86_64", &[(&[CLEAR, STORE, CLEAR, X_RET], &[])], &known);
    assert_eq!(zero.alone, BTreeSet::from([0x100b]));
    assert!(!zero.holds_none());
}

#[test]
fn a_value_a_path_may_return_keeps_the_report() {
    // `fmul d0, d0, d1; str d0, [x1]`: `return *p = a * b;`.
    const KEEP: &[u8] = &[0x20, 0x00, 0x00, 0xfd];
    let [_, (text, partial)] = clears_a_buffer(0x4000, &[MULTIPLY, KEEP], &[]);
    assert!(partial || text.contains("return /*double*/ "), "{text}");
    // The other register is made for the return on one path: the tag of
    // Rust's `Option<f64>`, whose payload the call may have overwritten.
    let [_, (text, partial)] = clears_a_buffer(0x2000, &[], &[ZERO]);
    assert!(partial, "{text}");
    // `fmul d0, d0, d1`, which nothing reads, is a result.
    let [_, (text, partial)] = clears_a_buffer(0x2000, &[MULTIPLY], &[]);
    assert!(partial, "{text}");
}
