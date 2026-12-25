//! A32 and Thumb data processing that earlier releases leave partial, under
//! the 0.2.5 output generation (`PassSet::ARM32_PREDICATED_EFFECTS`), IR
//! schema 61 only.
//!
//! - `ADC`, `SBC` and, in A32, `RSC`: the carry is a value, 1 or 0 by the
//!   condition CS, as `ADC` and `SBC` of A64 have it. With S the flags are
//!   those of the sum with the carry.
//! - A logical operation or a move that sets the flags and whose operand the
//!   shifter shifted. N and Z describe the result and C is the last bit the
//!   shifter put out ([`FlagRule::Arm32Shifter`], with that bit as a value).
//! - `ORRS` and, in Thumb, `ORNS`, and `BICS`, `EORS` and `MVNS` of a 32-bit
//!   Thumb word: no earlier form had them.
//! - An operand shifted by a register, in every operation, and `RRX`.
//!
//! What names the PC, and in Thumb SP, stays partial, and an instruction in an
//! IT block keeps its earlier lift.

use super::super::decode_hex_into;
use super::{
    ArmMode, BinaryOp, Effect, FlagRule, InstructionIr, InstructionRecord, LiftStatus, Lifted,
    SelectCondition, Value, arithmetic_flags, binary, constant, read, thumb_expand_immediate,
    wide_alu, write,
};

const PC: u32 = 15;

/// The A32 numbers of the operations.
const AND: u32 = 0;
const EOR: u32 = 1;
const SUB: u32 = 2;
const RSB: u32 = 3;
const ADD: u32 = 4;
const ADC: u32 = 5;
const SBC: u32 = 6;
const RSC: u32 = 7;
const ORR: u32 = 12;
const MOV: u32 = 13;

/// The second operand of a data-processing instruction.
struct Operand {
    value: Value,
    carry: Carry,
}

/// What the shifter leaves in C.
enum Carry {
    Kept,
    Known(bool),
    /// 1 or 0.
    Bit(Value),
}

fn and(left: Value, right: Value) -> Value {
    binary(BinaryOp::And, left, right, 32)
}

fn or(left: Value, right: Value) -> Value {
    binary(BinaryOp::Or, left, right, 32)
}

fn not(value: Value) -> Value {
    binary(BinaryOp::Xor, value, constant(u32::MAX), 32)
}

fn subtract(left: Value, right: Value) -> Value {
    binary(BinaryOp::Subtract, left, right, 32)
}

fn right_shift(value: Value, count: Value) -> Value {
    binary(BinaryOp::ShiftRight, value, count, 32)
}

/// `set` where C is set before the instruction, and `clear` where it is not.
fn by_carry(set: u32, clear: u32) -> Value {
    Value::Select {
        condition: SelectCondition::Arm32 { code: 2 },
        when_true: Box::new(constant(set)),
        when_false: Box::new(constant(clear)),
        bits: 32,
    }
}

/// An operand shifted by an immediate, 0 to 31 as the word has it.
fn immediate_shift(rm: u32, kind: u32, amount: u32) -> Operand {
    let bit = |place: u32| {
        let moved = match place {
            0 => read(rm),
            _ => right_shift(read(rm), constant(place)),
        };
        Carry::Bit(and(moved, constant(1)))
    };
    let shifted = |op, count| binary(op, read(rm), constant(count), 32);
    let (value, carry) = match (kind, amount) {
        (0, 0) => (read(rm), Carry::Kept),
        (0, _) => (shifted(BinaryOp::ShiftLeft, amount), bit(32 - amount)),
        (1, 0) => (constant(0), bit(31)),
        (1, _) => (shifted(BinaryOp::ShiftRight, amount), bit(amount - 1)),
        (2, 0) => (shifted(BinaryOp::ShiftArithmeticRight, 31), bit(31)),
        (2, _) => (
            shifted(BinaryOp::ShiftArithmeticRight, amount),
            bit(amount - 1),
        ),
        // RRX.
        (_, 0) => (
            or(shifted(BinaryOp::ShiftRight, 1), by_carry(1 << 31, 0)),
            bit(0),
        ),
        _ => (shifted(BinaryOp::RotateRight, amount), bit(amount - 1)),
    };
    Operand { value, carry }
}

/// An operand shifted by the low byte of a register. The shifts of the IR
/// give 0, or copies of the sign, for a count past 31, as the shifter does;
/// a rotation goes round by the count modulo 32. A count of 0 leaves C.
fn register_shift(rm: u32, kind: u32, rs: u32) -> Operand {
    let count = || and(read(rs), constant(0xff));
    let before = || subtract(count(), constant(1));
    // 1 for a count of 0.
    let none = || right_shift(before(), constant(31));
    let some = || binary(BinaryOp::Xor, none(), constant(1), 32);
    let (op, out) = match kind {
        0 => (
            BinaryOp::ShiftLeft,
            and(
                right_shift(read(rm), subtract(constant(32), count())),
                constant(1),
            ),
        ),
        1 => (
            BinaryOp::ShiftRight,
            and(right_shift(read(rm), before()), constant(1)),
        ),
        2 => (
            BinaryOp::ShiftArithmeticRight,
            and(
                binary(BinaryOp::ShiftArithmeticRight, read(rm), before(), 32),
                some(),
            ),
        ),
        _ => (
            BinaryOp::RotateRight,
            and(
                right_shift(
                    binary(BinaryOp::RotateRight, read(rm), count(), 32),
                    constant(31),
                ),
                some(),
            ),
        ),
    };
    Operand {
        value: binary(op, read(rm), count(), 32),
        carry: Carry::Bit(or(out, and(none(), by_carry(1, 0)))),
    }
}

/// The effects of `operation` on `left` and `right`. `rd` is absent for an
/// instruction that only compares.
fn effects(
    operation: u32,
    rd: Option<u32>,
    left: Value,
    right: Operand,
    sets_flags: bool,
) -> Option<Lifted> {
    let logical = match operation {
        AND => Some(BinaryOp::And),
        EOR => Some(BinaryOp::Xor),
        ORR => Some(BinaryOp::Or),
        MOV => None,
        _ => {
            let (left, right) = match operation {
                RSB | RSC => (right.value, left),
                _ => (left, right.value),
            };
            return arithmetic(operation, rd, left, right, sets_flags);
        }
    };
    let result = match logical {
        Some(op) => binary(op, left.clone(), right.value.clone(), 32),
        None => right.value.clone(),
    };
    let mut effects = match rd {
        Some(rd) => write(rd, result.clone(), false)?.1,
        None => Vec::new(),
    };
    if sets_flags {
        let (op, left, operand) = match logical {
            Some(op) => (op, left, right.value),
            None => (BinaryOp::Or, constant(0), right.value),
        };
        let (rule, op, left, right) = match right.carry {
            Carry::Kept => (FlagRule::Arm32LogicKeepCv, op, left, operand),
            Carry::Known(false) => (FlagRule::Arm32LogicClearC, op, left, operand),
            Carry::Known(true) => (FlagRule::Arm32LogicSetC, op, left, operand),
            Carry::Bit(bit) => (FlagRule::Arm32Shifter, BinaryOp::Or, result, bit),
        };
        effects.push(Effect::Flags {
            op,
            rule,
            left,
            right,
            bits: 32,
        });
    }
    Some((LiftStatus::Exact, effects))
}

fn arithmetic(
    operation: u32,
    rd: Option<u32>,
    left: Value,
    right: Value,
    sets_flags: bool,
) -> Option<Lifted> {
    let (op, rule, carry) = match operation {
        ADD => (BinaryOp::Add, FlagRule::Arm32Add, None),
        SUB | RSB => (BinaryOp::Subtract, FlagRule::Arm32Subtract, None),
        ADC => (
            BinaryOp::Add,
            FlagRule::Aarch64AddCarry,
            Some(by_carry(1, 0)),
        ),
        // The borrow is the complement of C.
        SBC | RSC => (
            BinaryOp::Subtract,
            FlagRule::Aarch64SubtractCarry,
            Some(by_carry(0, 1)),
        ),
        _ => return None,
    };
    let Some(carry) = carry else {
        return if sets_flags {
            arithmetic_flags(rd, op, left, right)
        } else {
            write(rd?, binary(op, left, right, 32), false)
        };
    };
    // `sbc r1, r1, r1` makes 0 or -1 of the carry. What R1 held before goes
    // into neither the result nor the flags, so it is not read.
    let (value, left, right) = if op == BinaryOp::Subtract && left == right {
        (by_carry(0, u32::MAX), constant(0), constant(0))
    } else {
        let pair = binary(op, left.clone(), right.clone(), 32);
        (binary(op, pair, carry, 32), left, right)
    };
    let (_, mut effects) = write(rd?, value, false)?;
    if sets_flags {
        effects.push(Effect::Flags {
            op,
            rule,
            left,
            right,
            bits: 32,
        });
    }
    Some((LiftStatus::Exact, effects))
}

/// The lift of an A32 data-processing word as if its condition were always.
fn a32(word: u32) -> Option<Lifted> {
    let immediate = word & 0x0200_0000 != 0;
    // Bits 7 and 4 of a register form are both set in a multiplication and
    // an extra load or store.
    if word >> 28 == 15 || word & 0x0c00_0000 != 0 || !immediate && word & 0x90 == 0x90 {
        return None;
    }
    let sets_flags = word & 0x0010_0000 != 0;
    let field = |low: u32| (word >> low) & 15;
    let (opcode, rn, rd, rs, rm) = (field(21), field(16), field(12), field(8), field(0));
    let by_register = !immediate && word & 0x10 != 0;
    let compares = (8..=11).contains(&opcode);
    let moves = matches!(opcode, 13 | 15);
    if rd == PC
        || compares && !(sets_flags && rd == 0)
        || if moves { rn != 0 } else { rn == PC }
        || !immediate && rm == PC
        || by_register && rs == PC
    {
        return None;
    }
    let kind = (word >> 5) & 3;
    let mut right = if immediate {
        let rotation = rs * 2;
        let value = (word & 0xff).rotate_right(rotation);
        Operand {
            value: constant(value),
            carry: if rotation == 0 {
                Carry::Kept
            } else {
                Carry::Known(value >> 31 != 0)
            },
        }
    } else if by_register {
        register_shift(rm, kind, rs)
    } else {
        immediate_shift(rm, kind, (word >> 7) & 31)
    };
    let operation = match opcode {
        8..=11 => [AND, EOR, SUB, ADD][opcode as usize - 8],
        14 | 15 => {
            right.value = not(right.value);
            if opcode == 14 { AND } else { MOV }
        }
        _ => opcode,
    };
    let left = if moves { constant(0) } else { read(rn) };
    effects(
        operation,
        (!compares).then_some(rd),
        left,
        right,
        sets_flags,
    )
}

/// The lift of a 32-bit Thumb data-processing word.
fn t32(first: u16, second: u16) -> Option<Lifted> {
    let sets_flags = first & 0x10 != 0;
    let (rn, rm) = (u32::from(first & 15), u32::from(second & 15));
    let rd = u32::from((second >> 8) & 15);
    let general = |register: u32| !matches!(register, 13 | PC);
    // A shift by a register is a MOV of its own.
    if first & 0xff80 == 0xfa00 && second & 0xf0f0 == 0xf000 {
        if ![rn, rd, rm].into_iter().all(general) {
            return None;
        }
        let right = register_shift(rn, u32::from((first >> 5) & 3), rm);
        return effects(MOV, Some(rd), constant(0), right, sets_flags);
    }
    if second & 0x8000 != 0 {
        return None;
    }
    let mut right = match wide_alu::family(first, false) {
        0xea00 if general(rm) => {
            let amount = u32::from(((second >> 10) & 0x1c) | ((second >> 6) & 3));
            immediate_shift(rm, u32::from((second >> 4) & 3), amount)
        }
        0xf000 => {
            let immediate = (u32::from(first & 0x0400) << 1)
                | u32::from(((second & 0x7000) >> 4) | (second & 0xff));
            let (value, rule) = thumb_expand_immediate(immediate)?;
            Operand {
                value,
                carry: match rule? {
                    FlagRule::Arm32LogicClearC => Carry::Known(false),
                    FlagRule::Arm32LogicSetC => Carry::Known(true),
                    _ => Carry::Kept,
                },
            }
        }
        _ => return None,
    };
    let opcode = (first >> 5) & 15;
    let operation = match opcode {
        0 | 1 => AND,
        2 | 3 if rn == PC => MOV,
        2 | 3 => ORR,
        4 => EOR,
        8 => ADD,
        10 => ADC,
        11 => SBC,
        13 => SUB,
        14 => RSB,
        _ => return None,
    };
    if matches!(opcode, 1 | 3) {
        right.value = not(right.value);
    }
    // TST, TEQ, CMN and CMP are AND, EOR, ADD and SUB without a result.
    let compares = rd == PC && sets_flags && matches!(opcode, 0 | 4 | 8 | 13);
    if !(general(rn) || operation == MOV) || !(general(rd) || compares) {
        return None;
    }
    let left = if operation == MOV {
        constant(0)
    } else {
        read(rn)
    };
    effects(
        operation,
        (!compares).then_some(rd),
        left,
        right,
        sets_flags,
    )
}

/// The lift of a 16-bit Thumb word outside an IT block: `ADCS`, `SBCS` and
/// `RORS`.
fn t16(halfword: u16) -> Option<Lifted> {
    let (rd, rm) = (u32::from(halfword & 7), u32::from((halfword >> 3) & 7));
    let plain = |value| Operand {
        value,
        carry: Carry::Kept,
    };
    match halfword {
        0x4140..=0x417f => effects(ADC, Some(rd), read(rd), plain(read(rm)), true),
        0x4180..=0x41bf => effects(SBC, Some(rd), read(rd), plain(read(rm)), true),
        0x41c0..=0x41ff => effects(MOV, Some(rd), constant(0), register_shift(rd, 3, rm), true),
        _ => None,
    }
}

/// The lift of `record`, which the earlier lift `lifted` leaves open, as if
/// an A32 condition were always.
pub(in crate::ir) fn lift(
    record: &InstructionRecord,
    mode: ArmMode,
    lifted: &InstructionIr,
) -> Option<InstructionIr> {
    if lifted.status == LiftStatus::Exact
        || record.flow != "next"
        || record.thumb_it.is_some()
        || record.successors[..] != [u64::from((record.address as u32).wrapping_add(record.size))]
    {
        return None;
    }
    let mut bytes = [0; 4];
    let length = decode_hex_into(&record.bytes, &mut bytes)?;
    if length != record.size as usize {
        return None;
    }
    let half = |at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
    let (status, effects) = match (mode, length) {
        (ArmMode::Arm, 4) => a32(u32::from_le_bytes(bytes)),
        (ArmMode::Thumb, 4) => t32(half(0), half(2)),
        (ArmMode::Thumb, 2) => t16(half(0)),
        _ => None,
    }?;
    Some(InstructionIr {
        status,
        effects,
        ..lifted.clone()
    })
}

#[cfg(test)]
#[path = "arm32_carry_tests.rs"]
mod tests;
