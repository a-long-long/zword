//! Which overwritten stores the text may leave out (`PassSet::SHOWN_STORES`,
//! semantic bit 60).
//!
//! `condense` leaves out a store that a later store of the same block
//! overwrites whole with no load, call or other memory effect between the
//! two. Only the function itself reads a slot of its own frame, so nothing
//! can tell that the first store ran. Any other address may be a device
//! register, a volatile variable or memory another thread reads, where both
//! writes count: a flash controller is unlocked by two keys written to one
//! register. Before this pass the text left such a store out as well, in a
//! function reported complete.
//!
//! With the pass a store is left out only when both stores have a proven
//! offset from the entry stack pointer ([`entry_stack_offset`]) and the
//! address of the slot cannot have left the function before the second store
//! ([`Escapes`]).

use super::calls::entry_stack_offset;
use super::hir::{ArgLoc, Class, Function, Op, Target, ValueId, VarId};
use crate::ir::BinaryOp;

/// Passes over the blocks before a fixed point is given up: every slot then
/// counts as escaped.
const MAX_PASSES: usize = 16;

/// Where the addresses of a function's frame leave it: the lowest entry
/// offset of a frame address stored to memory or handed to a call or another
/// effect, at each place and on every path to each block. A callee, another
/// thread or a handler may reach any slot at or above such an address from
/// then on (`quiet_argument_stores` counts slots the same way).
///
/// The result of arithmetic on a frame address counts as the address it was
/// made from, except its exclusive-or with another value: that is a stack
/// cookie, a number no one can follow to the frame. A call without a known convention may be handed any address.
/// A return ends the frame, so what it hands back is no escape. The address
/// of a slot the caller owns is not looked for: its pointer to its own
/// outgoing arguments is outside every convention.
pub(super) struct Escapes {
    /// Escapes of each block: position in the body and lowest offset.
    points: Vec<Vec<(usize, i64)>>,
    /// The lowest offset that left on some path to the start of each block.
    before: Vec<i64>,
}

impl Escapes {
    pub(super) fn new(function: &Function, sp: VarId) -> Self {
        let low = lowest_frame_offsets(function, sp);
        let of = |id: ValueId| low.get(id as usize).copied().unwrap_or(i64::MIN);
        let mut points = Vec::with_capacity(function.blocks.len());
        for block in &function.blocks {
            let mut here = Vec::new();
            for (position, &id) in block.body.iter().enumerate() {
                let mut lowest = i64::MAX;
                match &function.value(id).op {
                    Op::Store { v, .. } => lowest = of(*v),
                    Op::Call(site) if site.convention.is_none() => lowest = i64::MIN,
                    Op::Call(site) => {
                        for arg in &site.args {
                            let ArgLoc::Register(var) = arg.loc;
                            if var != sp {
                                lowest = lowest.min(of(arg.value));
                            }
                        }
                        if let Target::Indirect { value } = site.target {
                            lowest = lowest.min(of(value));
                        }
                    }
                    Op::Intrinsic { args, .. } if function.value(id).class == Class::Tuple => {
                        for &arg in args {
                            lowest = lowest.min(of(arg));
                        }
                    }
                    _ => {}
                }
                if lowest != i64::MAX {
                    here.push((position, lowest));
                }
            }
            points.push(here);
        }
        let mut before = vec![i64::MAX; function.blocks.len()];
        let mut settled = false;
        for _ in 0..MAX_PASSES {
            settled = true;
            for (index, block) in function.blocks.iter().enumerate() {
                let after = points[index]
                    .iter()
                    .fold(before[index], |low, &(_, offset)| low.min(offset));
                for &next in &block.succs {
                    if after < before[next as usize] {
                        before[next as usize] = after;
                        settled = false;
                    }
                }
            }
            if settled {
                break;
            }
        }
        if !settled {
            before.fill(i64::MIN);
        }
        Self { points, before }
    }

    /// Whether the slot ending at entry offset `end` may be reached from
    /// outside the function when the value at `position` of `block` runs.
    pub(super) fn reaches(&self, block: usize, position: usize, end: i64) -> bool {
        self.before[block] < end
            || self.points[block]
                .iter()
                .any(|&(at, offset)| at < position && offset < end)
    }
}

/// The lowest entry offset of a frame address each value is made from, or
/// `i64::MAX` for a value made from none.
fn lowest_frame_offsets(function: &Function, sp: VarId) -> Vec<i64> {
    let mut low: Vec<i64> = (0..function.values.len())
        .map(|id| entry_stack_offset(function, id as ValueId, sp).unwrap_or(i64::MAX))
        .collect();
    let exact: Vec<bool> = low.iter().map(|&offset| offset != i64::MAX).collect();
    let carries = |op: &Op| {
        matches!(
            op,
            Op::Phi { .. }
                | Op::Bin(..)
                | Op::Not(_)
                | Op::Neg(_)
                | Op::Ext { .. }
                | Op::Extract { .. }
                | Op::Insert { .. }
                | Op::Select { .. }
                | Op::Intrinsic { .. }
                | Op::Result { .. }
        )
    };
    for _ in 0..MAX_PASSES {
        let mut settled = true;
        for &id in function
            .blocks
            .iter()
            .flat_map(|block| block.phis.iter().chain(&block.body))
        {
            let value = function.value(id);
            if exact[id as usize] || value.class == Class::Mem || !carries(&value.op) {
                continue;
            }
            if let Op::Bin(BinaryOp::Xor, a, b) = value.op
                && exact[a as usize] != exact[b as usize]
            {
                continue;
            }
            let mut lowest = low[id as usize];
            value
                .op
                .for_each_operand(|operand| lowest = lowest.min(low[operand as usize]));
            if lowest < low[id as usize] {
                low[id as usize] = lowest;
                settled = false;
            }
        }
        if settled {
            return low;
        }
    }
    low.fill(i64::MIN);
    low
}

/// The stack pointer of a function no convention is known for (an i386 or
/// ARM32 leaf, an ARM or 68000 view), by the registers it names. Each of
/// these belongs to one instruction set, or to two that use it alike.
const STACK_POINTERS: [&str; 5] = ["esp", "arm_r13", "rsp", "sp", "m68k_sp"];

pub(super) fn is_stack_pointer(root: &str) -> bool {
    STACK_POINTERS.contains(&root)
}

#[cfg(test)]
#[path = "overwritten_tests.rs"]
pub(super) mod tests;
