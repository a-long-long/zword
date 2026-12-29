//! Branch-condition recovery: what a condition code means on the flag tuple
//! a flag rule produced.
//!
//! The table maps a flag rule and a condition code to a relational
//! predicate over the operands of the flag-setting operation, or over its
//! result. A pair without a row keeps its exact form, a condition code
//! evaluated on the flag tuple, so nothing becomes wrong, only less direct.
//!
//! Every row is exact at the IR's modular widths, including the cases real
//! compilers rely on: after `test` or `and` the overflow flag is clear, so
//! the signed conditions compare the result with zero; `inc` and `dec` keep
//! the carry flag, so the unsigned conditions read the previous tuple. A
//! condition that reads a flag the rule leaves undefined is reported as
//! undefined: it never becomes a constant or a comparison.

use crate::ir::{BinaryOp, FlagRule};

use super::hir::{CondCode, Flag, FloatPred, Function, Op, Pred, ValueId, X86Cc};

/// What a condition, or one flag, equals on the tuple of a flag rule with
/// operands `a` and `b`. `result` is the rule's own operation applied to
/// the operands at the operand width.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// `pred(a, b)`.
    Compare(Pred),
    /// `pred(result, 0)`.
    ResultZero(Pred),
    /// `pred(a, 0)`: the first operand is the result itself.
    LeftZero(Pred),
    /// `b != 0`, or `b == 0` where the flag must be clear.
    RightSet(bool),
    /// The unsigned carry out of a sum: `result <u a` when `set`, otherwise
    /// its negation `result >=u a`.
    SumCarry {
        set: bool,
    },
    Constant(bool),
    /// The same condition, or flag, of the tuple before the rule ran.
    Previous,
    /// It reads a flag the rule leaves undefined.
    Undefined,
}

impl Form {
    /// Whether the form is a relational predicate or a constant, rather
    /// than something still stated in terms of flags.
    pub fn is_relational(self) -> bool {
        matches!(
            self,
            Self::Compare(_)
                | Self::ResultZero(_)
                | Self::LeftZero(_)
                | Self::RightSet(_)
                | Self::SumCarry { .. }
                | Self::Constant(_)
        )
    }
}

/// The operation whose result the rule's result flags describe.
pub fn result_op(rule: FlagRule, op: BinaryOp) -> Option<BinaryOp> {
    match rule {
        FlagRule::X86Add | FlagRule::X86Increment | FlagRule::Aarch64Add | FlagRule::Arm32Add => {
            Some(BinaryOp::Add)
        }
        FlagRule::X86Subtract
        | FlagRule::X86Decrement
        | FlagRule::Aarch64Subtract
        | FlagRule::Arm32Subtract => Some(BinaryOp::Subtract),
        FlagRule::X86Logic
        | FlagRule::Aarch64Logic
        | FlagRule::Arm32LogicKeepCv
        | FlagRule::Arm32LogicClearC
        | FlagRule::Arm32LogicSetC => Some(op),
        // N and Z describe the shifted value; C, the last bit out, is no
        // relation of it.
        FlagRule::Arm32ShiftCarry => matches!(
            op,
            BinaryOp::ShiftLeft | BinaryOp::ShiftRight | BinaryOp::ShiftArithmeticRight
        )
        .then_some(op),
        FlagRule::X86Shift => matches!(
            op,
            BinaryOp::X86ShiftLeft | BinaryOp::X86ShiftRight | BinaryOp::X86ShiftArithmeticRight
        )
        .then_some(op),
        _ => None,
    }
}

/// The form of an x86 condition code on the tuple of `rule`.
///
/// `X86Shift` has no row here: what its flags mean depends on the count,
/// see `x86_shift_recipe`.
pub fn x86_recipe(rule: FlagRule, cc: X86Cc) -> Option<Form> {
    use Form::{Compare, Constant, Previous, ResultZero, SumCarry, Undefined};
    use X86Cc::{A, Ae, B, Be, E, G, Ge, L, Le, Ne, No, Np, Ns, O, P, S};
    Some(match rule {
        FlagRule::X86Subtract => match cc {
            E => Compare(Pred::Eq),
            Ne => Compare(Pred::Ne),
            B => Compare(Pred::Ult),
            Ae => Compare(Pred::Uge),
            Be => Compare(Pred::Ule),
            A => Compare(Pred::Ugt),
            L => Compare(Pred::Slt),
            Ge => Compare(Pred::Sge),
            Le => Compare(Pred::Sle),
            G => Compare(Pred::Sgt),
            S => ResultZero(Pred::Slt),
            Ns => ResultZero(Pred::Sge),
            O | No | P | Np => return None,
        },
        // DEC computes the subtraction's flags and keeps the carry flag.
        FlagRule::X86Decrement => match cc {
            E => Compare(Pred::Eq),
            Ne => Compare(Pred::Ne),
            L => Compare(Pred::Slt),
            Ge => Compare(Pred::Sge),
            Le => Compare(Pred::Sle),
            G => Compare(Pred::Sgt),
            S => ResultZero(Pred::Slt),
            Ns => ResultZero(Pred::Sge),
            B | Ae => Previous,
            Be | A | O | No | P | Np => return None,
        },
        FlagRule::X86Add => match cc {
            E => ResultZero(Pred::Eq),
            Ne => ResultZero(Pred::Ne),
            S => ResultZero(Pred::Slt),
            Ns => ResultZero(Pred::Sge),
            B => SumCarry { set: true },
            Ae => SumCarry { set: false },
            _ => return None,
        },
        FlagRule::X86Increment => match cc {
            E => ResultZero(Pred::Eq),
            Ne => ResultZero(Pred::Ne),
            S => ResultZero(Pred::Slt),
            Ns => ResultZero(Pred::Sge),
            B | Ae => Previous,
            _ => return None,
        },
        // CF and OF are clear, so the signed conditions test the result's
        // sign and the unsigned ones its zero flag.
        FlagRule::X86Logic => match cc {
            E | Be => ResultZero(Pred::Eq),
            Ne | A => ResultZero(Pred::Ne),
            S | L => ResultZero(Pred::Slt),
            Ns | Ge => ResultZero(Pred::Sge),
            Le => ResultZero(Pred::Sle),
            G => ResultZero(Pred::Sgt),
            B | O => Constant(false),
            Ae | No => Constant(true),
            P | Np => return None,
        },
        // SF, ZF, AF and PF are undefined after IMUL.
        FlagRule::X86SignedMultiply | FlagRule::X86UnsignedMultiply => match cc {
            O | No | B | Ae => return None,
            _ => Undefined,
        },
        FlagRule::X86Undefined => Undefined,
        FlagRule::X86Rotate => match cc {
            E | Ne | S | Ns | P | Np => Previous,
            _ => return None,
        },
        FlagRule::X86StoreAh => match cc {
            O | No => Previous,
            _ => return None,
        },
        FlagRule::X86Andn => match cc {
            B | O => Constant(false),
            Ae | No => Constant(true),
            P | Np => Undefined,
            _ => return None,
        },
        FlagRule::X86Blsi | FlagRule::X86Blsr | FlagRule::X86Bzhi => match cc {
            O => Constant(false),
            No => Constant(true),
            P | Np => Undefined,
            _ => return None,
        },
        // ZF is clear after BLSMSK.
        FlagRule::X86Blsmsk => match cc {
            O | E => Constant(false),
            No | Ne => Constant(true),
            P | Np => Undefined,
            _ => return None,
        },
        // SF, AF and PF are undefined after BEXTR.
        FlagRule::X86Bextr => match cc {
            B | O => Constant(false),
            Ae | No => Constant(true),
            E | Ne | Be | A => return None,
            S | Ns | P | Np | L | Ge | Le | G => Undefined,
        },
        _ => return None,
    })
}

/// The form of an x86 condition code after a shift by a constant count.
/// `count` is the count after the instruction's masking, `bits` the operand
/// width. A zero count leaves every flag as it was.
pub fn x86_shift_recipe(op: BinaryOp, count: u32, bits: u16, cc: X86Cc) -> Option<Form> {
    use X86Cc::{A, Ae, B, Be, E, G, Ge, L, Le, Ne, No, Np, Ns, O, P, S};
    if !matches!(
        op,
        BinaryOp::X86ShiftLeft | BinaryOp::X86ShiftRight | BinaryOp::X86ShiftArithmeticRight
    ) {
        return None;
    }
    if count == 0 {
        return Some(Form::Previous);
    }
    // CF is undefined when SHL or SHR shifts every bit out and beyond.
    let carry_undefined = op != BinaryOp::X86ShiftArithmeticRight && count >= u32::from(bits);
    // OF is defined only for a count of one.
    let overflow_undefined = count > 1;
    Some(match cc {
        E => Form::ResultZero(Pred::Eq),
        Ne => Form::ResultZero(Pred::Ne),
        S => Form::ResultZero(Pred::Slt),
        Ns => Form::ResultZero(Pred::Sge),
        B | Ae | Be | A if carry_undefined => Form::Undefined,
        O | No | L | Ge | Le | G if overflow_undefined => Form::Undefined,
        P | Np | B | Ae | Be | A | O | No | L | Ge | Le | G => return None,
    })
}

/// The form of an A64 or Arm condition code, 0 through 13, on the NZCV
/// tuple of `rule`.
pub fn nzcv_recipe(rule: FlagRule, code: u8) -> Option<Form> {
    use Form::{Compare, Constant, LeftZero, Previous, ResultZero, RightSet, SumCarry};
    if code >= 14 {
        return None;
    }
    Some(match rule {
        // C is set when the subtraction does not borrow.
        FlagRule::Aarch64Subtract | FlagRule::Arm32Subtract => match code {
            0 => Compare(Pred::Eq),
            1 => Compare(Pred::Ne),
            2 => Compare(Pred::Uge),
            3 => Compare(Pred::Ult),
            4 => ResultZero(Pred::Slt),
            5 => ResultZero(Pred::Sge),
            8 => Compare(Pred::Ugt),
            9 => Compare(Pred::Ule),
            10 => Compare(Pred::Sge),
            11 => Compare(Pred::Slt),
            12 => Compare(Pred::Sgt),
            13 => Compare(Pred::Sle),
            _ => return None,
        },
        FlagRule::Aarch64Add | FlagRule::Arm32Add => match code {
            0 => ResultZero(Pred::Eq),
            1 => ResultZero(Pred::Ne),
            2 => SumCarry { set: true },
            3 => SumCarry { set: false },
            4 => ResultZero(Pred::Slt),
            5 => ResultZero(Pred::Sge),
            _ => return None,
        },
        // C and V are clear.
        FlagRule::Aarch64Logic => match code {
            0 => ResultZero(Pred::Eq),
            1 => ResultZero(Pred::Ne),
            4 | 11 => ResultZero(Pred::Slt),
            5 | 10 => ResultZero(Pred::Sge),
            12 => ResultZero(Pred::Sgt),
            13 => ResultZero(Pred::Sle),
            2 | 6 | 8 => Constant(false),
            _ => Constant(true),
        },
        FlagRule::Arm32LogicKeepCv => match code {
            0 => ResultZero(Pred::Eq),
            1 => ResultZero(Pred::Ne),
            4 => ResultZero(Pred::Slt),
            5 => ResultZero(Pred::Sge),
            2 | 3 | 6 | 7 => Previous,
            _ => return None,
        },
        FlagRule::Arm32LogicClearC => match code {
            0 => ResultZero(Pred::Eq),
            1 => ResultZero(Pred::Ne),
            4 => ResultZero(Pred::Slt),
            5 => ResultZero(Pred::Sge),
            2 | 8 => Constant(false),
            3 | 9 => Constant(true),
            6 | 7 => Previous,
            _ => return None,
        },
        // C is a bit of the operand: the conditions that read it stay
        // flag tests.
        FlagRule::Arm32ShiftCarry => match code {
            0 => ResultZero(Pred::Eq),
            1 => ResultZero(Pred::Ne),
            4 => ResultZero(Pred::Slt),
            5 => ResultZero(Pred::Sge),
            6 | 7 => Previous,
            _ => return None,
        },
        // HI and LS read both operands and stay flag tests.
        FlagRule::Arm32Shifter => match code {
            0 => LeftZero(Pred::Eq),
            1 => LeftZero(Pred::Ne),
            4 => LeftZero(Pred::Slt),
            5 => LeftZero(Pred::Sge),
            2 => RightSet(true),
            3 => RightSet(false),
            6 | 7 => Previous,
            _ => return None,
        },
        // With C set, HI is "not zero" and LS is "zero".
        FlagRule::Arm32LogicSetC => match code {
            0 | 9 => ResultZero(Pred::Eq),
            1 | 8 => ResultZero(Pred::Ne),
            4 => ResultZero(Pred::Slt),
            5 => ResultZero(Pred::Sge),
            2 => Constant(true),
            3 => Constant(false),
            6 | 7 => Previous,
            _ => return None,
        },
        _ => return None,
    })
}

/// Signed conditions on A64 addition with a constant operand. The
/// condition uses the mathematical signed sum: N xor V tests whether it
/// is negative, even if the truncated result wrapped. Negating the known
/// operand gives a representable comparison threshold except at signed
/// minimum, where every possible sum is negative.
pub fn aarch64_signed_add_recipe(code: u8, constant: u128, bits: u16) -> Option<(Form, u128)> {
    let pred = match code {
        10 => Pred::Sge,
        11 => Pred::Slt,
        12 => Pred::Sgt,
        13 => Pred::Sle,
        _ => return None,
    };
    if !(1..=128).contains(&bits) {
        return None;
    }
    let mask = u128::MAX >> (128 - bits);
    let constant = constant & mask;
    if constant == (1 << (bits - 1)) {
        Some((Form::Constant(matches!(pred, Pred::Slt | Pred::Sle)), 0))
    } else {
        Some((Form::Compare(pred), constant.wrapping_neg() & mask))
    }
}

/// The form of a condition code on the tuple of `rule`.
pub fn recipe(rule: FlagRule, cc: CondCode) -> Option<Form> {
    match cc {
        CondCode::X86(code) if !rule.uses_nzcv() => x86_recipe(rule, code),
        CondCode::Aarch64(code) | CondCode::Arm32(code) if rule.uses_nzcv() => {
            nzcv_recipe(rule, code)
        }
        _ => None,
    }
}

/// The form of one flag of the tuple of `rule`.
pub fn flag_recipe(rule: FlagRule, which: Flag) -> Option<Form> {
    use Form::{Compare, Constant, LeftZero, Previous, ResultZero, RightSet, SumCarry, Undefined};
    if rule.uses_nzcv() {
        return Some(match (rule, which) {
            (FlagRule::Aarch64Subtract | FlagRule::Arm32Subtract, Flag::Zero) => Compare(Pred::Eq),
            (FlagRule::Aarch64Subtract | FlagRule::Arm32Subtract, Flag::Carry) => {
                Compare(Pred::Uge)
            }
            (FlagRule::Aarch64Add | FlagRule::Arm32Add, Flag::Carry) => SumCarry { set: true },
            (
                FlagRule::Aarch64Subtract
                | FlagRule::Arm32Subtract
                | FlagRule::Aarch64Add
                | FlagRule::Arm32Add
                | FlagRule::Aarch64Logic
                | FlagRule::Arm32LogicKeepCv
                | FlagRule::Arm32LogicClearC
                | FlagRule::Arm32LogicSetC
                | FlagRule::Arm32ShiftCarry,
                Flag::Negative,
            ) => ResultZero(Pred::Slt),
            (
                FlagRule::Aarch64Add
                | FlagRule::Arm32Add
                | FlagRule::Aarch64Logic
                | FlagRule::Arm32LogicKeepCv
                | FlagRule::Arm32LogicClearC
                | FlagRule::Arm32LogicSetC
                | FlagRule::Arm32ShiftCarry,
                Flag::Zero,
            ) => ResultZero(Pred::Eq),
            (FlagRule::Aarch64Logic, Flag::Carry | Flag::Overflow) => Constant(false),
            (FlagRule::Arm32LogicKeepCv, Flag::Carry | Flag::Overflow) => Previous,
            (FlagRule::Arm32LogicClearC, Flag::Carry) => Constant(false),
            (FlagRule::Arm32LogicSetC, Flag::Carry) => Constant(true),
            (FlagRule::Arm32Shifter, Flag::Negative) => LeftZero(Pred::Slt),
            (FlagRule::Arm32Shifter, Flag::Zero) => LeftZero(Pred::Eq),
            (FlagRule::Arm32Shifter, Flag::Carry) => RightSet(true),
            (
                FlagRule::Arm32LogicClearC
                | FlagRule::Arm32LogicSetC
                | FlagRule::Arm32ShiftCarry
                | FlagRule::Arm32Shifter,
                Flag::Overflow,
            ) => Previous,
            _ => return None,
        });
    }
    Some(match (rule, which) {
        (FlagRule::X86Subtract, Flag::Carry) => Compare(Pred::Ult),
        (FlagRule::X86Subtract | FlagRule::X86Decrement, Flag::Zero) => Compare(Pred::Eq),
        (FlagRule::X86Add, Flag::Carry) => SumCarry { set: true },
        (FlagRule::X86Add | FlagRule::X86Increment | FlagRule::X86Logic, Flag::Zero) => {
            ResultZero(Pred::Eq)
        }
        (
            FlagRule::X86Subtract
            | FlagRule::X86Decrement
            | FlagRule::X86Add
            | FlagRule::X86Increment
            | FlagRule::X86Logic,
            Flag::Sign,
        ) => ResultZero(Pred::Slt),
        (FlagRule::X86Increment | FlagRule::X86Decrement, Flag::Carry) => Previous,
        (FlagRule::X86Logic, Flag::Carry | Flag::Overflow) => Constant(false),
        (FlagRule::X86Logic, Flag::Adjust) => Undefined,
        (
            FlagRule::X86SignedMultiply | FlagRule::X86UnsignedMultiply,
            Flag::Zero | Flag::Sign | Flag::Parity | Flag::Adjust,
        ) => Undefined,
        (FlagRule::X86Undefined, _) => Undefined,
        (FlagRule::X86Rotate, Flag::Zero | Flag::Sign | Flag::Parity | Flag::Adjust) => Previous,
        (FlagRule::X86StoreAh, Flag::Overflow) => Previous,
        (
            FlagRule::X86Andn
            | FlagRule::X86Blsi
            | FlagRule::X86Blsr
            | FlagRule::X86Blsmsk
            | FlagRule::X86Bextr
            | FlagRule::X86Bzhi,
            Flag::Parity | Flag::Adjust,
        ) => Undefined,
        (FlagRule::X86Bextr, Flag::Sign) => Undefined,
        (
            FlagRule::X86Andn
            | FlagRule::X86Blsi
            | FlagRule::X86Blsr
            | FlagRule::X86Blsmsk
            | FlagRule::X86Bextr
            | FlagRule::X86Bzhi,
            Flag::Overflow,
        ) => Constant(false),
        (FlagRule::X86Andn | FlagRule::X86Bextr, Flag::Carry) => Constant(false),
        (FlagRule::X86Blsmsk, Flag::Zero) => Constant(false),
        _ => return None,
    })
}

/// The relation an A64 condition code tests after a floating-point compare.
///
/// FCMP sets NZCV to 0110 for equal, 1000 for less than, 0010 for greater
/// than and 0011 for unordered operands. A condition that holds for
/// unordered operands is therefore the negation of an ordered relation: LT
/// (N != V) holds for "less than" and for "unordered", which is "not
/// greater than or equal".
pub fn float_recipe(code: u8) -> Option<FloatPred> {
    Some(match code {
        0 => FloatPred::Oeq,
        1 => FloatPred::Une,
        2 => FloatPred::Uge,
        3 => FloatPred::Olt,
        4 => FloatPred::Olt,
        5 => FloatPred::Uge,
        6 => FloatPred::Uno,
        7 => FloatPred::Ord,
        8 => FloatPred::Ugt,
        9 => FloatPred::Ole,
        10 => FloatPred::Oge,
        11 => FloatPred::Ult,
        12 => FloatPred::Ogt,
        13 => FloatPred::Ule,
        _ => return None,
    })
}

/// Where the flag tuple of a condition that kept its exact form comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlagSource {
    /// A flag rule without a row for the condition code.
    Rule(FlagRule),
    /// A join of several tuples.
    Phi,
    /// The flags are not determined: after a call or an unmodeled
    /// instruction.
    Unknown,
    /// The flags the function was entered with.
    LiveIn,
    /// A result of an instruction kept as an intrinsic.
    Intrinsic,
    /// A conditionally updated tuple.
    Select,
    Other,
}

/// What a one-bit condition value is, for reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shape {
    /// A comparison, a floating-point relation, a constant, or a boolean
    /// combination of those: no flag is named.
    Relational,
    /// A condition code on a flag tuple.
    Flags { source: FlagSource, cc: CondCode },
    /// One bit of something else: a flag, an extracted bit, a live-in bit.
    Bit,
}

/// Classify a condition value. A boolean combination is relational only
/// when every part is; otherwise the first part that is not decides.
pub fn shape(function: &Function, condition: ValueId) -> Shape {
    // Conditions are shallow; the bound only guards against a malformed
    // function.
    let mut pending = vec![condition];
    let mut visited = 0;
    while let Some(id) = pending.pop() {
        visited += 1;
        if visited > 64 {
            return Shape::Bit;
        }
        let Some(value) = function.values.get(id as usize) else {
            return Shape::Bit;
        };
        match &value.op {
            Op::Cmp { .. } | Op::FloatCmp { .. } | Op::Const(_) => {}
            Op::Select { c, t, f } if value.bits == 1 => pending.extend([*f, *t, *c]),
            Op::Bin(BinaryOp::And | BinaryOp::Or | BinaryOp::Xor, a, b) if value.bits == 1 => {
                pending.extend([*b, *a]);
            }
            Op::Not(v) if value.bits == 1 => pending.push(*v),
            Op::Cond { cc, flags } => {
                let source = match function.values.get(*flags as usize).map(|value| &value.op) {
                    Some(Op::Flags { rule, .. }) => FlagSource::Rule(*rule),
                    Some(Op::Phi { .. }) => FlagSource::Phi,
                    Some(Op::Unknown { .. }) => FlagSource::Unknown,
                    Some(Op::LiveIn(_)) => FlagSource::LiveIn,
                    Some(Op::Result { .. }) => FlagSource::Intrinsic,
                    Some(Op::Select { .. }) => FlagSource::Select,
                    _ => FlagSource::Other,
                };
                return Shape::Flags { source, cc: *cc };
            }
            _ => return Shape::Bit,
        }
    }
    Shape::Relational
}

#[cfg(test)]
#[path = "conditions_tests.rs"]
pub(crate) mod tests;
