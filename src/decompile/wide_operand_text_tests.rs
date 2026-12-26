//! The printed form of the x86 one-operand multiplies and divides (MUL,
//! IMUL, DIV, IDIV; IR `X86WideMultiply`, `X86Divide`) under the
//! explicit-operands layer (`PassSet::EXPLICIT_OPERANDS`, issue #15). The
//! instruction reads RAX (and RDX:RAX for a divide) implicitly and its
//! explicit operand (Intel SDM, each instruction's Operation section). The
//! text names the implicit registers and gives the operand as `src=`, the
//! value it reads, so that an operand that is itself RAX or RDX, or one in
//! memory, is in the text; `include/zword.h` computes the results from
//! exactly these.

use crate::decompile::emit::tests::{check_citations, run_profile, side, text};
use crate::decompile::profile;
use crate::decompile::ssa_build::tests::{
    absolute, based, block, constant, function, memory, read, read_bits, store, write,
};
use crate::ir::{Effect, Value};

fn multiply(multiplier: Value, bits: u16, signed: bool) -> Effect {
    Effect::X86WideMultiply {
        multiplier,
        bits,
        signed,
        ia32: false,
        accumulator: None,
        product_high: None,
    }
}

fn divide(divisor: Value, bits: u16, signed: bool) -> Effect {
    Effect::X86Divide {
        divisor,
        bits,
        signed,
        ia32: false,
        dividend_low: None,
        dividend_high: None,
    }
}

/// `mov rax, rcx` (and whatever `before` sets), the effect, and both
/// halves stored, so that each is printed as a result of the call.
fn emitted(
    before: Vec<Effect>,
    effect: Effect,
    profile: &'static profile::SemanticProfile,
) -> String {
    let mut body = vec![write("rax", read("rcx"))];
    body.extend(before);
    body.push(effect);
    body.push(store(absolute(0x2000), read("rax")));
    body.push(store(absolute(0x2008), read("rdx")));
    body.push(Effect::Return { stack_pop_bytes: 0 });
    let ir = function(vec![block(0, &[], body)]);
    let output = run_profile(&ir, Some(side("pe", "x86_64")), profile);
    check_citations("wide operands", &output);
    text(&output)
}

fn layer() -> &'static profile::SemanticProfile {
    profile::with_explicit_operands(profile::native())
}

/// The call's inputs are `expected`, followed by the results it writes.
fn has(text: &str, expected: &str) {
    let expected = format!("{expected}, &");
    assert!(text.contains(&expected), "missing {expected:?} in\n{text}");
}

/// `mul rdx` and `mul qword ptr [rdx]` printed alike before the layer, as
/// the registers each reads; with it the operand is `src=`: RDX's value,
/// or the memory read at RDX.
#[test]
fn an_operand_in_rdx_and_one_at_rdx_print_apart() {
    let in_rdx = multiply(read("rdx"), 64, false);
    let at_rdx = multiply(
        Value::Read {
            location: Box::new(memory(based("rdx", 0), 64)),
        },
        64,
        false,
    );
    for effect in [&in_rdx, &at_rdx] {
        has(
            &emitted(Vec::new(), effect.clone(), profile::native()),
            "__x86_wide_multiply_bits64(rax=rcx, rdx=rdx",
        );
    }
    has(
        &emitted(Vec::new(), in_rdx, layer()),
        "__x86_wide_multiply_bits64(rax=rcx, src=rdx",
    );
    has(
        &emitted(Vec::new(), at_rdx, layer()),
        "__x86_wide_multiply_bits64(rax=rcx, src=*(uint64_t*)(rdx)",
    );
}

/// `mul rax` squares RAX: the operand is RAX's value before. `imul edx`
/// reads the low half of RDX, printed narrowed to the width.
#[test]
fn an_operand_in_rax_or_a_narrow_rdx_is_its_value_read() {
    has(
        &emitted(Vec::new(), multiply(read("rax"), 64, false), layer()),
        "__x86_wide_multiply_bits64(rax=rcx, src=rcx",
    );
    has(
        &emitted(
            Vec::new(),
            multiply(read_bits("rdx", 32), 32, true),
            layer(),
        ),
        "__x86_wide_multiply_bits32_signed(rax=rcx, src=(uint32_t)rdx",
    );
}

/// A divide reads RDX:RAX and its divisor: `div rax` names both halves of
/// the dividend and gives RAX's value again as `src`, where the text before
/// the layer gave no register of the divisor's own; `idiv rcx` gives RCX.
#[test]
fn a_divide_names_its_dividend_and_gives_its_divisor() {
    let zero_high = || vec![write("rdx", constant(0))];
    has(
        &emitted(zero_high(), divide(read("rax"), 64, false), layer()),
        "__x86_divide_bits64(rax=rcx, rdx=0, src=rcx",
    );
    has(
        &emitted(
            zero_high(),
            divide(read("rax"), 64, false),
            profile::native(),
        ),
        "__x86_divide_bits64(rax=rcx, rdx=0",
    );
    has(
        &emitted(Vec::new(), divide(read("rcx"), 64, true), layer()),
        "__x86_divide_bits64_signed(rax=rcx, rdx=rdx, src=rcx",
    );
}
