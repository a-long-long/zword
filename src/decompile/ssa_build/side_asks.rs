//! Which functions called are worth asking what they do with the registers in
//! which their convention passes nothing (`entry_registers`,
//! `left_registers`). The answer takes a look at the whole body of the callee,
//! and nearly every callee keeps the convention. So only a function whose own
//! code shows that something else may go on asks:
//!
//! - It sets such a register, no instruction reads it, and the value is still
//!   there at a call or at a jump out of the function. A compiler makes no
//!   value that nobody needs, so the callee may read it, and without the
//!   question the text loses it. That call alone is asked about.
//! - It reads a register that a call may have changed, or that the convention
//!   preserves and the function never set. One of the functions it calls may
//!   have put something there, and each is asked about.
//!
//! What a function called reads is asked only where
//! [`entry_registers::asks_callees`] says so. What it leaves changed is asked in
//! the second case alone, and only where
//! [`entry_registers::asks_what_is_left`] says so.
//!
//! What this leaves out: a function that hands on what it received in such a
//! register without touching it, a value that the function reads as well, a
//! register that an earlier call may have changed where nothing else speaks
//! for the question, and a register that a callee sets although the caller had
//! a value of its own there that it had read before.

use smallvec::SmallVec;

use super::{Builder, NodeExit, Plan, Unknowns};
use crate::decompile::entry_registers::{self, bit};
use crate::decompile::hir::{Op, VarId};
use crate::decompile::left_registers::preserved;
use crate::decompile::result_addresses;
use crate::ir::CallConvention;
use crate::ssa::Variable;

/// The calls and jumps a function asks about.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::decompile) enum Sites {
    #[default]
    Nothing,
    /// The calls and jumps at these addresses, in rising order.
    At(Vec<u64>),
    Everything,
}

impl Sites {
    pub(in crate::decompile) fn has(&self, address: u64) -> bool {
        match self {
            Self::Nothing => false,
            Self::At(calls) => calls.binary_search(&address).is_ok(),
            Self::Everything => true,
        }
    }
}

/// What a function asks of those it calls and jumps to.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(in crate::decompile) struct Asks {
    /// What do they read, and what do they leave changed?
    pub inputs: Sites,
    /// What does each function called leave changed?
    pub left: bool,
}

/// What one block does with the registers looked at, as masks.
#[derive(Clone, Copy, Default)]
struct Block {
    /// Set there last, by a value that nothing reads on any path.
    unread: u32,
    /// Read, set or changed by a call.
    touched: u32,
}

/// A call or jump out, by its address, and the registers in which it would
/// find what its block was entered with.
type Open = (usize, u64, u32);

impl Builder<'_> {
    /// The calls and jumps out at which a register of `convention`'s callees
    /// that passes no argument holds a value that nothing reads.
    fn unread_at(&self, convention: CallConvention) -> Vec<u64> {
        let bits: Vec<u32> = self
            .var_list()
            .iter()
            .map(|var| match &var.variable {
                // What X8 passes is shown by `result_addresses`.
                Variable::Register { root } if root != result_addresses::REGISTER => {
                    bit(convention, root).unwrap_or(0)
                }
                _ => 0,
            })
            .collect();
        let all = bits.iter().fold(0, |all, bit| all | bit);
        if all == 0 {
            return Vec::new();
        }
        let mask = |vars: &[VarId]| {
            let vars = vars.iter();
            vars.fold(0, |mask, &var| mask | bits[usize::from(var)])
        };
        let preserved = preserved(convention);
        let memory = self.vars.lookup(&Variable::Memory);
        let named = |names: &[&str]| -> SmallVec<[VarId; 4]> {
            let names = names.iter();
            names
                .filter_map(|name| self.vars.lookup_register(name))
                .collect()
        };
        let stack = named(&["rsp", "sp", "arm_r13", "esp"]);
        let frame = named(&["rbp", "x29", "arm_r11", "arm_r7", "ebp"]);
        let frames = mask(&frame);
        // What an instruction with these uses sets without a reader in the
        // function: a register given back from the frame is for the caller, and
        // a frame pointer is for whoever walks the stack.
        let expected = |uses: &[VarId]| {
            let has = |vars: &[VarId]| uses.iter().any(|used| vars.contains(used));
            if !has(&stack) && !has(&frame) {
                0
            } else if memory.is_some_and(|memory| uses.contains(&memory)) {
                preserved
            } else if uses.iter().all(|used| stack.contains(used)) {
                frames
            } else {
                0
            }
        };
        // Every register that may pass something is listed as read by a call,
        // also RAX and R10 of System V AMD64, which its text does not show.
        let taken = |plan: &Plan, called: CallConvention| {
            let listed = called.input_registers().iter();
            let listed = listed.filter_map(|root| bit(called, root));
            mask(&plan.uses) & !listed.fold(0, |mask, bit| mask | bit)
        };
        let range =
            |block: usize| self.block_first[block] as usize..self.block_first[block + 1] as usize;
        // The registers read behind each block. A jump out of the function
        // finds them all, and is what is looked for here.
        let mut behind: Vec<u32> = (0..self.cfg.nodes.len())
            .map(|block| {
                let bits = bits.iter().enumerate();
                match self.cfg.nodes[block].exit {
                    NodeExit::Jump { node: None, .. } => 0,
                    _ => bits
                        .filter(|&(var, bit)| *bit != 0 && self.exit_uses.get(block, var))
                        .fold(0, |mask, (_, bit)| mask | bit),
                }
            })
            .collect();
        let through: Vec<(u32, u32)> = (0..self.cfg.nodes.len())
            .map(|block| {
                self.plans[range(block)]
                    .iter()
                    .rev()
                    .fold((0, all), |(read, kept), plan| {
                        let (uses, set) = match plan.unknowns {
                            Some(Unknowns::Call(called)) => (taken(plan, called), all & !preserved),
                            Some(Unknowns::All) => (all, all),
                            _ => (mask(&plan.uses), mask(&plan.defs)),
                        };
                        (read & !set | uses, kept & !set)
                    })
            })
            .collect();
        loop {
            let mut changed = false;
            for (block, next) in self.cfg.successors.iter().enumerate().rev() {
                let read = next.iter().fold(behind[block], |mask, &next| {
                    let (read, kept) = through[next as usize];
                    mask | read | behind[next as usize] & kept
                });
                changed |= read != behind[block];
                behind[block] = read;
            }
            if !changed {
                break;
            }
        }
        let mut found = Vec::new();
        let mut open: Vec<Open> = Vec::new();
        let mut blocks = Vec::with_capacity(self.cfg.nodes.len());
        for (index, node) in self.cfg.nodes.iter().enumerate() {
            let range = range(index);
            // The registers read behind the place reached so far.
            let mut read = behind[index];
            let mut block = Block::default();
            let first_open = open.len();
            if let (NodeExit::Jump { node: None, .. }, Some(last)) =
                (&node.exit, range.clone().next_back())
            {
                open.push((index, self.function.insns[last].address, all));
            }
            for at in range.rev() {
                let plan = &self.plans[at];
                match plan.unknowns {
                    Some(Unknowns::Call(called)) => {
                        read &= preserved;
                        open[first_open..]
                            .iter_mut()
                            .for_each(|(.., wanted)| *wanted &= preserved);
                        open.push((index, self.function.insns[at].address, all & !read));
                        block.touched |= all & !preserved;
                        read |= taken(plan, called);
                    }
                    Some(Unknowns::All) => {
                        open.truncate(first_open);
                        block.touched = all;
                        read = all;
                    }
                    _ => {
                        let (uses, defs) = (mask(&plan.uses), mask(&plan.defs));
                        if uses | defs == 0 {
                            continue;
                        }
                        let mut unread = defs & !read;
                        if unread != 0 {
                            unread &= !expected(&plan.uses);
                        }
                        if unread != 0 {
                            for (_, address, wanted) in &mut open[first_open..] {
                                if *wanted & unread != 0 {
                                    found.push(*address);
                                    *wanted = 0;
                                }
                            }
                            block.unread |= unread & !block.touched;
                        }
                        let seen = uses | defs;
                        open[first_open..]
                            .iter_mut()
                            .for_each(|(.., wanted)| *wanted &= !seen);
                        block.touched |= seen;
                        read = read & !defs | uses;
                    }
                }
            }
            blocks.push(block);
        }
        // What comes in from the blocks in front.
        open.retain(|(.., wanted)| *wanted != 0);
        if !open.is_empty() && blocks.iter().any(|block| block.unread != 0) {
            let mut entered = vec![0u32; blocks.len()];
            loop {
                let mut changed = false;
                for (index, before) in self.cfg.predecessors.iter().enumerate() {
                    let comes = before.iter().fold(0, |mask, &from| {
                        let from = from as usize;
                        mask | blocks[from].unread | entered[from] & !blocks[from].touched
                    });
                    changed |= comes != entered[index];
                    entered[index] = comes;
                }
                if !changed {
                    break;
                }
            }
            let reached = open
                .iter()
                .filter(|&&(index, _, wanted)| entered[index] & wanted != 0);
            found.extend(reached.map(|&(_, address, _)| address));
        }
        found.sort_unstable();
        found.dedup();
        found
    }

    /// Whether an instruction reads a register, or the flags of AArch64, as a
    /// call left it. Behind [`Function::recount`](crate::decompile::hir::Function).
    fn reads_behind_a_call(&self, convention: CallConvention) -> bool {
        self.function.values.iter().any(|value| {
            let Op::Unknown { var, cause } = value.op else {
                return false;
            };
            value.uses != 0
                && matches!(self.plans[cause as usize].unknowns, Some(Unknowns::Call(_)))
                && match &self.var_list()[usize::from(var)].variable {
                    Variable::Register { root } => bit(convention, root).is_some(),
                    Variable::Nzcv => convention == CallConvention::Aapcs64,
                    _ => false,
                }
        })
    }

    /// What the function built asks about under `convention`, its own.
    pub(super) fn side_asks(&self, convention: CallConvention) -> Asks {
        let convention = entry_registers::any_kind(convention);
        let left = entry_registers::asks_what_is_left(convention)
            && (self.reads_behind_a_call(convention)
                || entry_registers::is_used(&self.function, convention, true));
        let inputs = if !entry_registers::asks_callees() {
            Sites::Nothing
        } else if left {
            Sites::Everything
        } else {
            match self.unread_at(convention) {
                calls if calls.is_empty() => Sites::Nothing,
                calls => Sites::At(calls),
            }
        };
        Asks { inputs, left }
    }
}
