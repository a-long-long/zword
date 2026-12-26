//! Dead-code elimination by mark and sweep.
//!
//! The roots are what an observer can see: stores, calls, opaque effects,
//! intrinsics with a side effect or a memory result, and everything a
//! terminator reads. Whatever the roots do not reach is removed, including
//! flag tuples nobody tests and unknown values nobody reads. The value
//! arena is then renumbered densely and the origin table rebuilt, so the
//! stored function carries nothing dead.
//!
//! No instruction is lost silently. An instruction that some value cited
//! before simplification and none cites afterwards is recorded as
//! eliminated, with the reason.

use super::hir::{Elimination, Fate, Function, Op, ValueId};
use super::origin::InsnIx;
use super::simplify::Records;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Outcome {
    pub removed_values: usize,
    pub eliminated_dead: u32,
    pub eliminated_forwarded: u32,
    /// Instructions of blocks removed because a branch tests a constant.
    pub never_executed: u32,
}

/// Remove what nothing observable depends on. `records` describes the
/// instructions before simplification.
pub fn run(function: &mut Function, records: &Records) -> Outcome {
    if function.device_memory {
        return run_with_devices(function, records);
    }
    remove::<false>(function, records)
}

#[cold]
#[inline(never)]
fn run_with_devices(function: &mut Function, records: &Records) -> Outcome {
    remove::<true>(function, records)
}

/// `DEVICES`: loads may reach a device, and those are kept. Compiled apart,
/// because the call that marks them costs this pass, which every function
/// runs several times, its registers.
fn remove<const DEVICES: bool>(function: &mut Function, records: &Records) -> Outcome {
    let count = function.values.len();
    let mut live = vec![false; count];
    let mut pending: Vec<ValueId> = Vec::new();
    fn mark(id: ValueId, live: &mut [bool], pending: &mut Vec<ValueId>) {
        if let Some(seen) = live.get_mut(id as usize)
            && !std::mem::replace(seen, true)
        {
            pending.push(id);
        }
    }
    for block in &function.blocks {
        for &id in block.phis.iter().chain(&block.body) {
            if function.is_root(id) {
                mark(id, &mut live, &mut pending);
            }
        }
        block
            .term
            .for_each_operand(|operand| mark(operand, &mut live, &mut pending));
    }
    if DEVICES {
        function.mark_device_roots(&mut live, &mut pending);
    }
    while let Some(id) = pending.pop() {
        function.values[id as usize]
            .op
            .for_each_operand(|operand| mark(operand, &mut live, &mut pending));
    }

    // Renumber the survivors densely, keeping their order.
    let mut remap = vec![ValueId::MAX; count];
    let mut kept = 0;
    for id in 0..count {
        if live[id] {
            remap[id] = kept;
            kept += 1;
        }
    }
    let removed_values = count - kept as usize;
    for block in &mut function.blocks {
        block.phis.retain(|&id| live[id as usize]);
        block.body.retain(|&id| live[id as usize]);
    }
    if removed_values > 0 {
        let mut id = 0;
        function.values.retain(|_| {
            let keep = live[id];
            id += 1;
            keep
        });
        for value in &mut function.values {
            value.op.map_operands(|operand| remap[operand as usize]);
        }
        for block in &mut function.blocks {
            block
                .phis
                .iter_mut()
                .for_each(|id| *id = remap[*id as usize]);
            block
                .body
                .iter_mut()
                .for_each(|id| *id = remap[*id as usize]);
            block.term.map_operands(|operand| remap[operand as usize]);
        }
    }

    // Keep only the origin sets a surviving value names, and the set of
    // each block's last instruction, which its terminator line cites.
    let mut used = vec![false; function.origins.len()];
    for value in &function.values {
        if let Some(used) = used.get_mut(value.origin as usize) {
            *used = true;
        }
    }
    let last_instructions: Vec<InsnIx> = function
        .blocks
        .iter()
        .filter(|block| block.insn_count > 0)
        .map(|block| block.first_insn + block.insn_count - 1)
        .collect();
    let (origins, renamed) = function.origins.rebuild(&used, &last_instructions);
    for value in &mut function.values {
        value.origin = renamed.get(value.origin as usize).copied().unwrap_or(0);
    }
    function.origins = origins;

    // Fates. A phi cites the first instruction of its block only to have a
    // position, so phis do not count as citing.
    let mut cited = vec![false; function.insns.len()];
    for value in &function.values {
        if matches!(value.op, Op::Phi { .. }) {
            continue;
        }
        for &instruction in function.origins.members(value.origin) {
            if let Some(cited) = cited.get_mut(instruction as usize) {
                *cited = true;
            }
        }
    }
    let mut outcome = Outcome {
        removed_values,
        ..Outcome::default()
    };
    for (index, insn) in function.insns.iter_mut().enumerate() {
        match insn.fate {
            Fate::Eliminated {
                reason: Elimination::NeverExecuted,
            } => outcome.never_executed += 1,
            Fate::Lowered
                if records.cited.get(index).copied().unwrap_or(false)
                    && !cited[index]
                    && !records.control.get(index).copied().unwrap_or(false) =>
            {
                let reason = if records.forwarded.get(index).copied().unwrap_or(false) {
                    outcome.eliminated_forwarded += 1;
                    Elimination::Forwarded
                } else {
                    outcome.eliminated_dead += 1;
                    Elimination::Dead
                };
                insn.fate = Fate::Eliminated { reason };
            }
            _ => {}
        }
    }
    outcome
}
