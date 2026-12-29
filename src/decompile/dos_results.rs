//! Values a function of a DOS program leaves for its caller outside AX.
//!
//! DOS code follows no one convention: compilers return in AX, or in DX and
//! AX, and hand-written code in any register, in the carry flag or in the
//! direction flag. The analysis follows each function over its paths
//! (`crate::mz_frame`) and notes at every return the registers that hold a
//! value an instruction of the function made, without those it gives back
//! from its own stack. The text names each after the return statement, and
//! the function is partial with a reason, because nothing says which of
//! them are results and which are leftovers.

use std::collections::BTreeMap;

use super::hir::{Function, IssueKind, Op, RetLoc, Terminator};
use super::m68k_results::{add_issue, unknown_on_a_path};
use super::origin::{InsnIx, OriginId};
use crate::mz_frame::{DIRECTION, FLAGS, REGISTERS};
use crate::ssa::Variable;

/// The bits of the registers beside AX.
const REST: u16 = !(1 | FLAGS | DIRECTION);

/// By the address of a return: the registers it leaves, by the bits of
/// [`crate::mz_frame::Return::left`].
pub(crate) type Left = BTreeMap<u64, u16>;

fn registers(left: u16) -> impl Iterator<Item = &'static str> {
    REGISTERS
        .into_iter()
        .enumerate()
        .filter(move |(index, _)| left & 1 << index != 0)
        .map(|(_, name)| name)
}

/// The registers the builder observes at each return.
pub(crate) fn observed(left: &Left) -> BTreeMap<u64, Vec<&'static str>> {
    left.iter()
        .map(|(&address, &left)| (address, registers(left).collect()))
        .collect()
}

/// The name of an unknown value of a DOS program where paths with different
/// unknowns meet: it is what the first left, or one of the others. `name` is
/// that of the first, and all of it for every other program.
pub(super) fn with_other_causes(
    mut name: String,
    function: &Function,
    origin: OriginId,
    cause: InsnIx,
) -> String {
    const NAMED: usize = 3;
    if !function.dos_program {
        return name;
    }
    let mut others = (function.origins.members(origin).iter())
        .filter(|&&other| other != cause)
        .filter_map(|&other| function.insns.get(other as usize));
    for insn in others.by_ref().take(NAMED) {
        name = format!("{name}_or_{:x}", insn.address);
    }
    if others.next().is_some() {
        name.push_str("_or_later");
    }
    name
}

/// Makes a built function partial at each return that leaves such a value,
/// and keeps for the text those it can print.
pub(crate) fn settle(function: &mut Function, left: &Left) {
    let mut issues = Vec::new();
    for position in 0..function.blocks.len() {
        let block = &function.blocks[position];
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        let last = (block.first_insn + block.insn_count).checked_sub(1);
        let Some((address, left)) = last
            .and_then(|last| function.insns.get(last as usize))
            .and_then(|insn| Some((insn.address, *left.get(&insn.address)?)))
        else {
            continue;
        };
        let mut found = false;
        let mut keep = Vec::with_capacity(values.len());
        let mut unshown = None;
        for &(loc, value) in values {
            let received =
                |var| matches!(function.value(value).op, Op::LiveIn(same) if same == var);
            match loc {
                RetLoc::Left(var) if received(var) => keep.push(false),
                RetLoc::Left(_) => {
                    found = true;
                    keep.push(!unknown_on_a_path(function, value));
                }
                // AX where the return statement does not show it.
                RetLoc::Integer(var)
                    if left & 1 != 0
                        && function.var_is(var, REGISTERS[0])
                        && !super::summary::returned_value(function, var, value)
                        && !received(var) =>
                {
                    found = true;
                    keep.push(true);
                    if !unknown_on_a_path(function, value) {
                        unshown = Some((RetLoc::Left(var), value));
                    }
                }
                _ => keep.push(true),
            }
        }
        if found {
            issues.push((IssueKind::DosValueLeftInRegister, address));
        }
        if left & FLAGS != 0 {
            issues.push((IssueKind::DosFlagsLeft, address));
        }
        if left & DIRECTION != 0 {
            issues.push((IssueKind::DosDirectionLeft, address));
        }
        if let Terminator::Return { values, .. } = &mut function.blocks[position].term {
            let mut keep = keep.into_iter();
            values.retain(|_| keep.next().unwrap_or(true));
            values.extend(unshown);
        }
    }
    for (kind, address) in issues {
        add_issue(function, kind, address);
    }
    function
        .issues
        .sort_by_key(|issue| (issue.kind, issue.address));
}

/// In a function with a result every return shows AX, also what the function
/// received there or does not know (`explicit_returns`). What [`settle`] kept
/// of AX to name it behind the statement is then said already.
pub(crate) fn settle_shown(function: &mut Function, left: &Left) {
    if !function.explicit_returns {
        return;
    }
    for block in &mut function.blocks {
        let Terminator::Return { values, .. } = &mut block.term else {
            continue;
        };
        let vars = &function.vars;
        values.retain(|(loc, _)| {
            !matches!(loc, RetLoc::Left(var) if matches!(&vars[usize::from(*var)].variable,
                Variable::Register { root } if root == REGISTERS[0]))
        });
    }
    // Where a return leaves nothing but AX, nothing is left for a reason.
    let others = |address: Option<u64>| {
        address
            .and_then(|address| left.get(&address))
            .is_none_or(|left| left & REST != 0)
    };
    function
        .issues
        .retain(|issue| issue.kind != IssueKind::DosValueLeftInRegister || others(issue.address));
}
