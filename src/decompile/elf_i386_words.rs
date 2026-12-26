//! Incoming words of a straight-line i386 ELF leaf. Even consecutive
//! reads can be parts of one object. Do not infer a convention or use
//! the words to recover arguments at a call.

use crate::analysis::{AnalysisStatus, BoundaryConfidence};
use crate::ir::{
    BinaryOp, Effect, FlagRule, FunctionIr, InstructionIr, LiftStatus, Location, RegisterSlice,
    SelectCondition, Value,
};

use super::calls::{CallTable, entry_stack_offset};
use super::conditions::{Form, x86_recipe};
use super::confidence::Confidence;
use super::hir::{AssumptionKind, Function, Op, Status, Terminator, VarId, X86Cc};
use super::origin::{Basis, EMPTY_ORIGIN, MAX_ORIGIN_MEMBERS};
use super::stack_arguments::IncomingParam;
use super::summary::{self, FunctionSummary, MAX_STACK_PARAMETERS, Param, ParamPlace, Returns};
use super::tokens::TokenKind;
use super::{Decompilation, DecompilationStatus};

pub(super) const ASSUMPTION: &str = "inferred 32-bit stack words at hex byte offsets from entry ESP. Source parameter count, types and calling convention are unknown";

fn slot(offset: i64) -> Option<u16> {
    (offset % 4 == 0 && (4..=4 * MAX_STACK_PARAMETERS as i64).contains(&offset))
        .then(|| 1 << (offset / 4 - 1))
}

fn scratch(slice: &RegisterSlice) -> Option<u8> {
    match (slice.root.as_str(), slice.low_bit, slice.bits) {
        ("eax", 0, 32) => Some(1),
        ("ecx", 0, 32) => Some(2),
        ("edx", 0, 32) => Some(4),
        _ => None,
    }
}

/// The one word an operand reads, or zero for a constant or a register
/// already defined here. Never allow ESP itself as a scalar.
fn operand(value: &Value, defined: u8) -> Option<u16> {
    let location = match value {
        Value::Constant { bits: 32, .. } => return Some(0),
        Value::Read { location } => location.as_ref(),
        _ => return None,
    };
    match location {
        Location::Register { slice } => (defined & scratch(slice)? != 0).then_some(0),
        Location::Memory { address, bits: 32 }
            if address.address_bits == 32
                && address.absolute.is_none()
                && address.segment.is_none()
                && address.linear_bits.is_none()
                && address.index.is_none()
                && address.base.as_ref().is_some_and(|base| {
                    base.root == "esp" && base.bits == 32 && base.low_bit == 0
                }) =>
        {
            slot(address.displacement)
        }
        _ => None,
    }
}

fn register(value: &Value) -> Option<&RegisterSlice> {
    let Value::Read { location } = value else {
        return None;
    };
    let Location::Register { slice } = location.as_ref() else {
        return None;
    };
    Some(slice)
}

/// Check the unsimplified effects too. A dead store, a temporary pivot,
/// an alias, or a read folded away by the simplifier can invalidate the
/// interpretation. Track the last local flag writer even when it leaves
/// some flags undefined, so an older comparison cannot supply them.
fn reads(insn: &InstructionIr, defined: &mut u8, flags: &mut Option<FlagRule>) -> Option<u16> {
    // The lift drops explicit ES/CS/SS/DS. Exclude any legacy prefix
    // rather than interpreting a prefixed access as a plain stack load.
    if matches!(
        u8::from_str_radix(insn.bytes.get(..2)?, 16).ok()?,
        0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf0 | 0xf2 | 0xf3
    ) {
        return None;
    }
    if let [
        Effect::Flags {
            op: BinaryOp::Subtract,
            rule: FlagRule::X86Subtract,
            left,
            right,
            bits: 32,
        },
    ] = insn.effects.as_slice()
    {
        let mask = operand(left, *defined)? | operand(right, *defined)?;
        *flags = Some(FlagRule::X86Subtract);
        return Some(mask);
    }
    let [
        Effect::Write {
            destination: Location::Register { slice },
            value,
            zero_extend_upper: false,
        },
        rest @ ..,
    ] = insn.effects.as_slice()
    else {
        return (insn.effects == [Effect::Nop]).then_some(0);
    };
    let mask = match value {
        Value::Binary {
            op,
            left,
            right,
            bits: 32,
        } => {
            let expected = match op {
                BinaryOp::Add => FlagRule::X86Add,
                BinaryOp::Subtract => FlagRule::X86Subtract,
                BinaryOp::Multiply => FlagRule::X86SignedMultiply,
                BinaryOp::And | BinaryOp::Or | BinaryOp::Xor => FlagRule::X86Logic,
                _ => return None,
            };
            let mask = operand(left, *defined)? | operand(right, *defined)?;
            if !rest.is_empty() {
                if !matches!(
                    rest,
                    [Effect::Flags { op: same, rule, left: a, right: b, bits: 32 }]
                        if same == op && *rule == expected && a == left.as_ref() && b == right.as_ref()
                ) {
                    return None;
                }
                *flags = Some(expected);
            }
            mask
        }
        Value::Select {
            condition: SelectCondition::X86 { code },
            when_true,
            when_false,
            bits: 32,
        } if rest.is_empty() => {
            // Register CMOV reads its destination on the false arm.
            // Only a relational condition on a local result is admitted.
            let inputs = scratch(slice)? | scratch(register(when_true)?)?;
            let form = x86_recipe((*flags)?, X86Cc::parse(code)?)?;
            if register(when_false)? != slice
                || *defined & inputs != inputs
                || !matches!(form, Form::Compare(_) | Form::ResultZero(_))
            {
                return None;
            }
            0
        }
        _ if rest.is_empty() => operand(value, *defined)?,
        _ => return None,
    };
    *defined |= scratch(slice)?;
    Some(mask)
}

fn esp(function: &Function) -> Option<VarId> {
    function.vars.iter().enumerate().find_map(|(i, var)| {
        (var.bits == 32 && function.var_is(i as VarId, "esp")).then_some(i as VarId)
    })
}

fn words(ir: &FunctionIr, function: &Function, calls: &CallTable) -> Option<u32> {
    let [code] = ir.blocks.as_slice() else {
        return None;
    };
    let [block] = function.blocks.as_slice() else {
        return None;
    };
    let (ret, body) = code.instructions.split_last()?;
    if ir.status != AnalysisStatus::Complete
        || ir.entry != function.entry
        || !code.successors.is_empty()
        || ir.partial_count != 0
        || ir.opaque_count != 0
        || ir.exact_count != code.instructions.len()
        || code.instructions.len() > MAX_ORIGIN_MEMBERS
        || code
            .instructions
            .iter()
            .any(|insn| insn.status != LiftStatus::Exact)
        || ret.bytes != "c3"
        || ret.effects != [Effect::Return { stack_pop_bytes: 0 }]
        || function.status != Status::Complete
        || function.boundary_confidence != BoundaryConfidence::Verified
        || !function.issues.is_empty()
        || function.omitted_issues != 0
        || function
            .assumptions
            .iter()
            .any(|a| a.kind != AssumptionKind::ReturnObservation)
        || !function.intrinsics.is_empty()
        || !block.phis.is_empty()
        || !matches!(
            block.term,
            Terminator::Return {
                target: None,
                stack_pop_bytes: 0,
                ..
            }
        )
    {
        return None;
    }

    let mut evidence = [0; MAX_ORIGIN_MEMBERS];
    let mut observed = 0u16;
    let mut defined = 0;
    let mut flags = None;
    for (insn, read) in body.iter().zip(&mut evidence) {
        *read = reads(insn, &mut defined, &mut flags)?;
        observed |= *read;
    }
    if observed == 0 || observed & (observed + 1) != 0 {
        return None;
    }
    let sp = esp(function)?;
    let mut used = 0u16;
    for (value, live) in function
        .values
        .iter()
        .zip(summary::real_uses(function, calls, false))
    {
        if value.tainted || matches!(value.op, Op::Unknown { .. }) {
            return None;
        }
        if live {
            match value.op {
                Op::LiveIn(var) if var == sp => {}
                Op::Const(_) | Op::Bin(..) | Op::Not(_) | Op::Neg(_) => {}
                Op::Cmp { .. } if value.bits == 1 => {}
                Op::Select { c, .. }
                    if value.bits == 32 && matches!(function.value(c).op, Op::Cmp { .. }) => {}
                Op::Load { mem, addr }
                    if value.bits == 32 && matches!(function.value(mem).op, Op::LiveIn(_)) =>
                {
                    let word = slot(entry_stack_offset(function, addr, sp)?)?;
                    if function.origins.truncated(value.origin)
                        || !function
                            .origins
                            .members(value.origin)
                            .iter()
                            .any(|&i| evidence.get(i as usize) == Some(&word))
                    {
                        return None;
                    }
                    used |= word;
                }
                _ => return None,
            }
        }
    }
    (used == observed).then_some(used.count_ones())
}

pub(super) fn infer(
    ir: &FunctionIr,
    function: &Function,
    calls: &CallTable,
    summary: &mut FunctionSummary,
) -> bool {
    // `preserved` only includes ESP when the value reaching the return
    // really is the matching LiveIn. A zero pop alone cannot prove this.
    if summary.convention.is_some()
        || !summary.params.is_empty()
        || summary.returns != Returns::Value
        || summary.return_register.as_deref() != Some("eax")
        || summary.stack_pop_bytes != Some(0)
        || !summary.preserved.iter().any(|name| name == "esp")
        || !calls.calls.is_empty()
    {
        return false;
    }
    let Some(count) = words(ir, function, calls) else {
        return false;
    };
    for i in 1..=count {
        let offset = 4 * i;
        let name = format!("stack_{offset:x}");
        if summary.name.as_ref() == Some(&name) || calls.definition_name.as_ref() == Some(&name) {
            summary.params.clear();
            return false;
        }
        summary.params.push(Param {
            name,
            place: ParamPlace::Stack { offset },
            confidence: Confidence::Low,
        });
    }
    true
}

/// The only summaries with parameters and no convention are the
/// contiguous, low-confidence incoming words added above.
pub(super) fn inferred(summary: &FunctionSummary) -> bool {
    summary.convention.is_none()
        && (1..=MAX_STACK_PARAMETERS).contains(&summary.params.len())
        && summary.params.iter().enumerate().all(|(index, param)| {
            let offset = 4 * (index as u32 + 1);
            param.confidence == Confidence::Low && param.place == ParamPlace::Stack { offset }
        })
}

pub(super) fn incoming(
    function: &Function,
    summary: &FunctionSummary,
) -> (Option<VarId>, Vec<IncomingParam>) {
    let params = summary
        .params
        .iter()
        .filter_map(|param| {
            let ParamPlace::Stack { offset } = param.place else {
                return None;
            };
            Some(IncomingParam {
                offset: offset.into(),
                name: param.name.clone(),
                bits: 32,
            })
        })
        .collect();
    (esp(function), params)
}

/// A declaration has no instruction origin. Require a separate token
/// citing the load for every word, after folding and all output limits.
pub(super) fn printed(text: &Decompilation, summary: &FunctionSummary) -> bool {
    text.status == DecompilationStatus::Complete
        && !text.coverage.output_limited
        && text.unknowns.is_empty()
        && text.omitted_unknowns == 0
        && summary.params.iter().all(|param| {
            text.lines.iter().any(|line| {
                line.tokens.iter().any(|token| {
                    let start = token.start as usize;
                    token.kind == TokenKind::Param
                        && token.basis == Basis::Assumed
                        && token.origin != EMPTY_ORIGIN
                        && !token.origin_truncated
                        && line.text.get(start..start + usize::from(token.len))
                            == Some(param.name.as_str())
                })
            })
        })
}

#[cfg(test)]
#[path = "elf_i386_words_tests.rs"]
mod tests;
