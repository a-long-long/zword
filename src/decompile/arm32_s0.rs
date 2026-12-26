//! Bit 116. A hard-float function can receive two singles or a double in
//! D0. Give the low word a float parameter only for an unambiguous S0
//! input. The parameter is the only type changed. Helpers still consume
//! bits and still see the same FPSCR word and exception operations.

use super::*;
use crate::decompile::hir::{Status, ValueOp};
use crate::ir::{ARM32_FPSCR, Arm32FloatOp, CallConvention};
use crate::ssa::{Read, simple_effect_variables};

/// These are the single-precision operations with floating-point inputs.
/// Integer-to-float and precision-changing conversions are not evidence.
fn single(op: Arm32FloatOp) -> bool {
    use Arm32FloatOp::*;
    matches!(
        op,
        Add | Subtract
            | Multiply
            | Divide
            | NegatedMultiply
            | MultiplyAccumulate
            | MultiplySubtract
            | NegatedMultiplyAccumulate
            | NegatedMultiplySubtract
            | FusedMultiplyAdd
            | FusedMultiplySubtract
            | FusedNegatedMultiplyAdd
            | FusedNegatedMultiplySubtract
            | SquareRoot
            | Compare
            | CompareSignaling
            | ToSigned
            | ToUnsigned
            | ToSignedRounded
            | ToUnsignedRounded
            | ToSignedFixed
            | ToUnsignedFixed
    )
}

/// Check the original effects too. A dead high-word read (or an integer
/// use of S0) may no longer be in the simplified function.
fn exact_uses(ir: &FunctionIr) -> bool {
    let [block] = ir.blocks.as_slice() else {
        return false;
    };
    if !block.successors.is_empty() || block.instructions.len() > 128 {
        return false;
    }
    let mut seen = false;
    for insn in &block.instructions {
        if insn.status != LiftStatus::Exact || insn.effects.len() > 8 {
            return false;
        }
        for effect in &insn.effects {
            match effect {
                Effect::Arm32Float {
                    op,
                    bits: 32,
                    operands,
                    ..
                } if single(*op) => {
                    if operands.len() != op.operand_count() {
                        return false;
                    }
                    for operand in operands {
                        if let IrValue::Read { location } = operand
                            && let Location::Register { slice } = location.as_ref()
                            && slice.root == "arm_d0"
                        {
                            if slice.bits != 32 || slice.low_bit != 0 {
                                return false;
                            }
                            seen = true;
                        }
                    }
                }
                Effect::Arm32Float {
                    op: Arm32FloatOp::TransferFlags,
                    ..
                }
                | Effect::Nop => {}
                Effect::Arm32Return {
                    target: IrValue::Read { location },
                } => {
                    let Location::Register { slice } = location.as_ref() else {
                        return false;
                    };
                    if slice.root != "arm_r14" {
                        return false;
                    }
                }
                Effect::Write { .. } | Effect::Flags { .. } => {
                    let mut reads_d0 = false;
                    if simple_effect_variables(
                        effect,
                        ir.schema_version,
                        &mut |read| {
                            reads_d0 |= matches!(read, Read::Root("arm_d0"));
                        },
                        &mut |_| {},
                    ) != Some(true)
                        || reads_d0
                    {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    seen
}

/// All surviving S0 uses must enter arithmetic, comparison, or conversion
/// operands (including the corresponding cumulative exception expressions).
/// Permit a lane-preserving D0 write only at a return that shows S0 alone.
pub(super) fn input(
    ir: &FunctionIr,
    f: &Function,
    tree: &Tree,
    summary: &FunctionSummary,
) -> Option<ValueId> {
    let [param] = summary.params.as_slice() else {
        return None;
    };
    let ParamPlace::Register(var) = param.place else {
        return None;
    };
    let [block] = f.blocks.as_slice() else {
        return None;
    };
    let Terminator::Return { values, target, .. } = &block.term else {
        return None;
    };
    if summary.convention != Some(CallConvention::Aapcs32Vfp)
        || param.confidence == Confidence::Low
        || param.name != "arm_d0"
        || !f.var_is(var, "arm_d0")
        || summary.call_count != 0
        || summary.tail_call_count != 0
        || ir.status != crate::analysis::AnalysisStatus::Complete
        || ir.partial_count != 0
        || ir.opaque_count != 0
        || f.status != Status::Complete
        || !f.issues.is_empty()
        || f.omitted_issues != 0
        || !block.phis.is_empty()
        || f.values.len() > 2048
        || values.len() > 64
        || !exact_uses(ir)
    {
        return None;
    }
    let root = f
        .values
        .iter()
        .position(|v| matches!(v.op, Op::LiveIn(x) if x == var))? as ValueId;
    if f.value(root).bits != 64 || tree.var(root).is_some() {
        return None;
    }
    let low = |id| matches!(f.value(id).op, Op::Extract { lo: 0, v } if v == root && f.value(id).bits == 32);
    let mut used = false;
    for (index, value) in f.values.iter().enumerate() {
        let id = index as ValueId;
        if value.tainted
            || matches!(value.op, Op::LiveIn(x) if x == var && id != root)
            || matches!(
                value.op,
                Op::Unknown { .. } | Op::Call(_) | Op::OpaqueEffect { .. } | Op::Phi { .. }
            )
        {
            return None;
        }
        if low(id) {
            // A temporary may be initialized by print_low, which can
            // remove the extract. Only inline operands get the bit copy.
            if tree.var(id).is_some()
                || !matches!(tree.kind.get(index), Some(Kind::Fold | Kind::Trivial))
            {
                return None;
            }
            continue;
        }
        if let Op::Insert { lo: 0, into, v } = value.op
            && into == root
            && f.value(v).bits == 32
            && !low(v)
            && value.uses == 1
            && tree.kind.get(index) == Some(&Kind::Skip)
            && values.contains(&(RetLoc::Vector(var), id))
            && emit::float_returned(f, values) == Some(v)
        {
            continue;
        }
        if let Op::Intrinsic { name, args } = &value.op {
            if args.len() > 4 || args.contains(&root) {
                return None;
            }
            if args.iter().copied().any(low) {
                let IntrinsicDef::Value {
                    op: ValueOp::Arm32Float { op, bits: 32, .. },
                } = f.intrinsics.get(*name as usize)?
                else {
                    return None;
                };
                let (&control, operands) = args.split_last()?;
                if !single(*op)
                    || operands.len() != op.operand_count()
                    || !matches!(f.value(control).op, Op::LiveIn(v) if f.var_is(v, ARM32_FPSCR))
                {
                    return None;
                }
                used = true;
            }
            continue;
        }
        let mut bad = false;
        value.op.for_each_operand(|v| bad |= v == root || low(v));
        if bad {
            return None;
        }
    }
    if target.is_some_and(|v| v == root || low(v))
        || values
            .iter()
            .any(|&(loc, v)| low(v) || (v == root && loc != RetLoc::Vector(var)))
    {
        return None;
    }
    used.then_some(root)
}
