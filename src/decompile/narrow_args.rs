//! Narrow arguments written over a register a call left unknown.
//!
//! `mov dl, 1` before a call writes only the low byte of RDX. When the
//! register's upper bits are what an earlier call left (unknown under the
//! convention), the argument reads as `(unknown & ~0xff) | 1` although the
//! caller defined exactly one byte. Both x86-64 conventions leave the bits
//! of an argument above its type's width undefined: the Microsoft x64
//! convention says so for every scalar argument, and the System V AMD64
//! ABI for integer arguments narrower than 64 bits (clang extends `bool`
//! and `char` to 32 bits, which a byte write does not do, so a caller that
//! writes one byte passes a byte). A caller that writes only the low bits
//! of an argument register passes an argument of that width, and the
//! callee reads no more of it. The merged value is then the low bits
//! extended with zeroes: a refinement of the machine state, in which the
//! upper bits are not defined, chosen so the text shows the argument the
//! caller wrote. The convention of the call is already an assumption the
//! function's confidence counts.
//!
//! Only a merge read by call arguments alone is rewritten: any other read
//! of the register still sees what the machine holds. Only a merge over
//! what a call left is: over what an unmodeled instruction left unknown the
//! upper bits may be meaningful (`calls::narrow_argument` follows the same
//! rule).

use super::hir::{Function, Op, Terminator, ValueId};
use super::origin::InsnIx;
use crate::ir::CallConvention;

/// Rewrite the narrow argument merges of `function`; returns how many.
pub fn narrow_arguments(function: &mut Function) -> u32 {
    // Most functions have no such merge.
    let merges = |id: ValueId| {
        let Op::Insert { lo: 0, into, v } = function.value(id).op else {
            return false;
        };
        let into = function.value(into);
        matches!(function.value(v).bits, 8 | 16)
            && into.bits == function.value(id).bits
            && matches!(into.op, Op::Phi { .. } | Op::Unknown { .. })
    };
    if !(0..function.values.len()).any(|id| merges(id as ValueId)) {
        return 0;
    }
    function.recount();
    let count = function.values.len();
    // How many times each value is read as a call argument.
    let mut argument_reads = vec![0u32; count];
    let mut count_args = |site: &super::hir::CallSite| {
        let x86_64 = matches!(
            site.convention,
            Some(CallConvention::SysvAmd64 | CallConvention::MicrosoftX64)
        );
        for arg in site.args.iter().filter(|_| x86_64) {
            if let Some(slot) = argument_reads.get_mut(arg.value as usize) {
                *slot += 1;
            }
        }
    };
    for value in &function.values {
        if let Op::Call(site) = &value.op {
            count_args(site);
        }
    }
    for block in &function.blocks {
        if let Terminator::TailCall { site, .. } = &block.term {
            count_args(site);
        }
    }
    // The instructions of the function's calls: an unknown one of them
    // caused is what a call left.
    let calls_at: std::collections::BTreeSet<InsnIx> = function
        .values
        .iter()
        .filter(|value| matches!(value.op, Op::Call(_)))
        .flat_map(|value| function.origins.members(value.origin).iter().copied())
        .collect();
    let mut changed = 0;
    for id in 0..count {
        let value = &function.values[id];
        let Op::Insert { lo: 0, into, v } = value.op else {
            continue;
        };
        // Reads by calls of another convention are not counted, so such a
        // merge is left as it is.
        if value.uses == 0 || argument_reads[id] != value.uses {
            continue;
        }
        let into_value = function.value(into);
        let narrow = function.value(v).bits;
        let call_unknown = |id: ValueId| matches!(function.value(id).op, Op::Unknown { cause, .. } if calls_at.contains(&cause));
        // A join (a loop that writes the low byte before each call) counts
        // when some path brings what a call left and none brings what an
        // unmodeled instruction left.
        // A join counts when every path brings what a call left: a path
        // that brings a value the function knows (its entry value, a
        // constant) passes that value's upper bits too, as the machine does.
        let over_call = match &into_value.op {
            Op::Phi { inputs, .. } => {
                !inputs.is_empty() && inputs.iter().all(|&(_, input)| call_unknown(input))
            }
            _ => call_unknown(into),
        };
        if !over_call
            || into_value.bits != value.bits
            || !matches!(narrow, 8 | 16)
            || narrow >= value.bits
        {
            continue;
        }
        function.values[id].op = Op::Ext {
            signed: false,
            v: v as ValueId,
        };
        changed += 1;
    }
    if changed > 0 {
        function.recount();
    }
    changed
}

#[cfg(test)]
#[path = "narrow_args_tests.rs"]
mod tests;
