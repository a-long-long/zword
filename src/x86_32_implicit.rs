//! 32-bit x86 instructions with operands they do not name, from the outputs
//! of 0.2.5 (semantic profile bit 60): the one-operand multiplies and the
//! divides, the string instructions, those that set one flag, and
//! `endbr32`. Earlier outputs leave them opaque. The effects are those of
//! 64-bit code with the registers of 32-bit code (`X86Implicit`).

use iced_x86::{Instruction, Mnemonic};

use super::super::{X86BitUpdate, X86Flag};
use super::{Effect, LiftStatus, Operands, location_bits, read, shared, x86_core};

/// A string instruction, with or without a repeat prefix.
pub(super) fn string(instruction: &Instruction) -> Option<(LiftStatus, Vec<Effect>)> {
    let (op, element_bits) = x86_core::string_operation(instruction.code())?;
    Some(
        match x86_core::lift_string(instruction, op, element_bits, true) {
            Some(effect) => (LiftStatus::Exact, vec![effect]),
            None => shared::bounded(
                instruction,
                "string instruction form is not modeled for 32-bit x86",
            ),
        },
    )
}

pub(super) fn lift(operands: Operands<'_>) -> Option<Vec<Effect>> {
    match operands.instruction.mnemonic() {
        Mnemonic::Mul | Mnemonic::Imul | Mnemonic::Div | Mnemonic::Idiv
            if operands.instruction.op_count() == 1 =>
        {
            multiply_or_divide(operands)
        }
        Mnemonic::Endbr32 => Some(vec![Effect::X86Endbranch]),
        Mnemonic::Clc => set_flag(X86Flag::Carry, X86BitUpdate::Reset),
        Mnemonic::Stc => set_flag(X86Flag::Carry, X86BitUpdate::Set),
        Mnemonic::Cmc => set_flag(X86Flag::Carry, X86BitUpdate::Complement),
        Mnemonic::Cld => set_flag(X86Flag::Direction, X86BitUpdate::Reset),
        Mnemonic::Std => set_flag(X86Flag::Direction, X86BitUpdate::Set),
        _ => None,
    }
}

fn set_flag(flag: X86Flag, update: X86BitUpdate) -> Option<Vec<Effect>> {
    Some(vec![Effect::X86FlagUpdate { flag, update }])
}

fn multiply_or_divide(operands: Operands<'_>) -> Option<Vec<Effect>> {
    let operand = operands.location(0)?;
    let bits = location_bits(&operand);
    let operand = read(operand);
    Some(vec![match operands.instruction.mnemonic() {
        mnemonic @ (Mnemonic::Mul | Mnemonic::Imul) => Effect::X86WideMultiply {
            multiplier: operand,
            bits,
            signed: mnemonic == Mnemonic::Imul,
            ia32: true,
            accumulator: None,
            product_high: None,
        },
        mnemonic => Effect::X86Divide {
            divisor: operand,
            bits,
            signed: mnemonic == Mnemonic::Idiv,
            ia32: true,
            dividend_low: None,
            dividend_high: None,
        },
    }])
}

#[cfg(test)]
#[path = "x86_32_implicit_tests.rs"]
mod tests;
