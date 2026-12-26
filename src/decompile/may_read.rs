//! Which argument registers a function may read, as an upper bound.
//!
//! `callee_reads` says which registers a body reads at least: enough to show
//! an argument the caller handed on. Leaving one out needs the opposite. A
//! register the caller put a value in for itself is still in place at a call
//! (`mov rsi, [rdi]; mov eax, [rsi]; mov edi, eax; call f`), and it is no
//! argument of `f` where nothing that runs from there can read it: not the
//! body, not a function the body hands the register on to, and nothing
//! behind an instruction, an exit or a limit past which nobody looked. Every
//! such place counts as a read here.
//!
//! A read is what decides something: a value that is stored, loaded through,
//! branched on, returned or handed to a call. `xor esi, esi` names the
//! register and reads nothing.

use std::collections::HashMap;

use crate::ir::{BinaryOp, CallConvention};
use crate::ssa::Variable;

use super::calls::argument_registers;
use super::hir::{ArgLoc, Function, Op, Target, Terminator, ValueId};

/// Values looked at for one register handed to one call.
const MAX_JOINED: usize = 64;

/// What one body may read of its caller's argument registers, as masks over
/// [`argument_registers`] of the convention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MayRead {
    /// Registers the body may read itself, or hand to code nobody looked at.
    pub own: u32,
    /// Registers the body leaves alone up to a return, where they may be its
    /// result: a function may return its argument. One that returns a
    /// floating-point number does not.
    pub result: u32,
    /// Registers that reach another function of the image as they came, by
    /// its address.
    pub handed: Vec<(u64, u32)>,
}

impl Default for MayRead {
    /// Nothing is known: the body may read them all.
    fn default() -> Self {
        Self {
            own: u32::MAX,
            result: 0,
            handed: Vec::new(),
        }
    }
}

struct Walk<'a> {
    function: &'a Function,
    /// The bit of each variable that is an argument register.
    bits: HashMap<usize, u32>,
    demanded: Vec<bool>,
    work: Vec<ValueId>,
    found: MayRead,
}

/// What `function`, built from a body every instruction of which is modeled
/// and every edge of which was followed, may read. `tail_jumps`: as for
/// `callee_reads::body_reads`.
pub(super) fn may_read(
    function: &Function,
    convention: CallConvention,
    tail_jumps: &[u64],
) -> MayRead {
    let mut bits = HashMap::new();
    // Argument registers the body never names: they reach every exit as they
    // came, and no call lies on the way (a call names them all).
    let mut unnamed = 0;
    let registers = argument_registers(convention);
    for (index, root) in registers.iter().enumerate().take(32) {
        let known = function.vars.iter().position(
            |var| matches!(&var.variable, Variable::Register { root: name } if name == root),
        );
        match known {
            Some(var) => {
                bits.insert(var, 1 << index);
            }
            None => unnamed |= 1 << index,
        }
    }
    let mut walk = Walk {
        function,
        bits,
        demanded: vec![false; function.values.len()],
        work: Vec::new(),
        found: MayRead {
            own: 0,
            result: 0,
            handed: Vec::new(),
        },
    };
    let mut results: Vec<ValueId> = Vec::new();
    // The first argument register may be the result as well: a function that
    // leaves it alone may return its argument.
    let returned = super::ssa_build::integer_return_register(convention)
        .and_then(|result| registers.iter().position(|root| *root == result))
        .map_or(0, |index| 1u32 << index);
    for block in &function.blocks {
        for &id in &block.body {
            walk.value(id, convention);
        }
        let last = block
            .insn_count
            .checked_sub(1)
            .and_then(|last| function.insns.get((block.first_insn + last) as usize));
        match &block.term {
            Terminator::Jump(_) | Terminator::NoReturn => {}
            Terminator::Branch { cond, .. } => walk.demand(*cond),
            Terminator::Switch { sel, .. } => walk.demand(*sel),
            Terminator::Return { values, .. } => {
                results.extend(values.iter().map(|&(_, value)| value));
                walk.found.result |= unnamed & returned;
            }
            Terminator::IndirectJump {
                target, targets, ..
            } if !targets.is_empty() => {
                walk.demand(*target);
            }
            Terminator::Unrecovered {
                target: Some(destination),
                targets,
                values,
            } if targets.is_empty()
                && last.is_some_and(|insn| tail_jumps.contains(&insn.address)) =>
            {
                walk.hand(*destination, unnamed);
                for &(loc, value) in values {
                    let var = usize::from(loc.var());
                    walk.passed(Some(*destination), var, value);
                }
            }
            // An exit nobody followed.
            Terminator::IndirectJump { .. }
            | Terminator::Unrecovered { .. }
            | Terminator::TailCall { .. } => return MayRead::default(),
        }
    }
    walk.finish(&results)
}

/// Whether calls under both conventions take their integer arguments in the
/// same registers. The lift gives every ARM32 call the integer convention
/// (`calls::assume_aapcs32_vfp`), also in a body asked about for a
/// hard-float caller.
pub(super) fn same_core_registers(one: CallConvention, two: CallConvention) -> bool {
    use CallConvention::{Aapcs32, Aapcs32Vfp};
    one == two || matches!((one, two), (Aapcs32, Aapcs32Vfp) | (Aapcs32Vfp, Aapcs32))
}

impl Walk<'_> {
    fn demand(&mut self, id: ValueId) {
        if let Some(slot) = self.demanded.get_mut(id as usize)
            && !std::mem::replace(slot, true)
        {
            self.work.push(id);
        }
    }

    fn hand(&mut self, destination: u64, bits: u32) {
        if bits == 0 {
            return;
        }
        let handed = &mut self.found.handed;
        match handed.iter_mut().find(|(known, _)| *known == destination) {
            Some((_, mask)) => *mask |= bits,
            None => handed.push((destination, bits)),
        }
    }

    /// The bit of the argument register whose entry value `id` is.
    fn entry(&self, id: ValueId) -> u32 {
        match self.function.values.get(id as usize).map(|value| &value.op) {
            Some(Op::LiveIn(var)) => self.bits.get(&usize::from(*var)).copied().unwrap_or(0),
            _ => 0,
        }
    }

    /// The register `var` holds `value` where control goes to the function at
    /// `destination`, or to one nobody can name. Its own entry value is
    /// handed on, on whichever path it is still in place; any other is
    /// something the body put there.
    fn passed(&mut self, destination: Option<u64>, var: usize, value: ValueId) {
        let bit = self.bits.get(&var).copied().unwrap_or(0);
        let Some(destination) = destination.filter(|_| bit != 0) else {
            return self.demand(value);
        };
        let mut seen: Vec<ValueId> = Vec::new();
        let mut work = vec![value];
        while let Some(id) = work.pop() {
            if seen.contains(&id) {
                continue;
            }
            if seen.len() == MAX_JOINED {
                self.found.own = u32::MAX;
                return;
            }
            seen.push(id);
            if self.entry(id) == bit {
                self.hand(destination, bit);
                continue;
            }
            match self.function.values.get(id as usize).map(|value| &value.op) {
                Some(Op::Phi { inputs, .. }) => {
                    work.extend(inputs.iter().map(|&(_, input)| input));
                }
                // What stands above a part the body wrote.
                Some(Op::Insert { into, v, .. }) => {
                    self.demand(*v);
                    work.push(*into);
                }
                // A write under a condition.
                Some(Op::Select { c, t, f }) => {
                    self.demand(*c);
                    work.extend([*t, *f]);
                }
                _ => self.demand(id),
            }
        }
    }

    /// An instruction's value: what it reads when it has an effect.
    fn value(&mut self, id: ValueId, convention: CallConvention) {
        let function = self.function;
        let Some(value) = function.values.get(id as usize) else {
            return;
        };
        match &value.op {
            Op::Call(site) => {
                let destination = match site.target {
                    Target::Indirect { value } => {
                        self.demand(value);
                        None
                    }
                    Target::Direct { address } => Some(address),
                };
                if !site
                    .convention
                    .is_some_and(|known| same_core_registers(known, convention))
                {
                    self.found.own = u32::MAX;
                    return;
                }
                for arg in &site.args {
                    let ArgLoc::Register(var) = arg.loc;
                    self.passed(destination, usize::from(var), arg.value);
                }
            }
            Op::OpaqueEffect { .. } => self.found.own = u32::MAX,
            Op::Store { addr, v, .. } => {
                self.demand(*addr);
                self.demand(*v);
            }
            Op::Load { addr, .. } => self.demand(*addr),
            op if function.is_root(id) => {
                let mut operands = Vec::new();
                op.for_each_operand(|operand| operands.push(operand));
                operands
                    .into_iter()
                    .for_each(|operand| self.demand(operand));
            }
            _ => {}
        }
    }

    /// The answer, `results` being what the returns leave in the registers of
    /// an integer result.
    fn finish(mut self, results: &[ValueId]) -> MayRead {
        self.found.own |= self.follow();
        results.iter().for_each(|&result| self.demand(result));
        self.found.result |= self.follow();
        self.found.result &= !self.found.own;
        self.found.handed.sort_unstable();
        self.found
    }

    /// The registers whose entry value reaches one of the values in `work`.
    fn follow(&mut self) -> u32 {
        let function = self.function;
        let mut found = 0;
        while let Some(id) = self.work.pop() {
            found |= self.entry(id);
            match &function.value(id).op {
                // A compiler that saw the callee may know that the call left
                // the register alone, and read it afterwards.
                Op::Unknown { var, .. } => {
                    found |= self.bits.get(&usize::from(*var)).copied().unwrap_or(0);
                }
                Op::Bin(BinaryOp::Xor | BinaryOp::Subtract, a, b)
                | Op::Flags {
                    op: BinaryOp::Xor | BinaryOp::Subtract,
                    a,
                    b,
                    prev: None,
                    ..
                } if super::callee_reads::same_bits(function, *a, *b) => {}
                // Its operands are looked at where it stands.
                Op::Call(_) => {}
                op => op.for_each_operand(|operand| {
                    if let Some(slot) = self.demanded.get_mut(operand as usize)
                        && !std::mem::replace(slot, true)
                    {
                        self.work.push(operand);
                    }
                }),
            }
        }
        found
    }
}

/// The argument registers the function at `entry` may read: those its body
/// may, and those it hands on to a function that may. What lies past
/// [`MAX_DEPTH`] functions or [`MAX_BODIES`] bodies counts as read; a
/// register that only comes back to a function on the way does not. `None`
/// when nothing is known. `returns_float` says that the function at an address
/// returns a floating-point number ([`MayRead::result`]).
///
/// [`MAX_DEPTH`]: super::callee_reads::MAX_DEPTH
/// [`MAX_BODIES`]: super::callee_reads::MAX_BODIES
pub(super) fn resolve(
    entry: u64,
    mut body: impl FnMut(u64) -> Option<MayRead>,
    mut returns_float: impl FnMut(u64) -> bool,
) -> Option<u32> {
    fn visit(
        entry: u64,
        chain: &mut Vec<u64>,
        budget: &mut usize,
        body: &mut dyn FnMut(u64) -> Option<MayRead>,
        returns_float: &mut dyn FnMut(u64) -> bool,
    ) -> u32 {
        let Some(left) = budget.checked_sub(1) else {
            return u32::MAX;
        };
        *budget = left;
        let Some(reads) = body(entry) else {
            return u32::MAX;
        };
        let mut mask = reads.own;
        if reads.result != 0 && !returns_float(entry) {
            mask |= reads.result;
        }
        chain.push(entry);
        for (destination, handed) in reads.handed {
            let open = handed & !mask;
            if open == 0 || chain.contains(&destination) {
                continue;
            }
            mask |= if chain.len() > super::callee_reads::MAX_DEPTH {
                open
            } else {
                open & visit(destination, chain, budget, body, returns_float)
            };
        }
        chain.pop();
        mask
    }
    let mut budget = super::callee_reads::MAX_BODIES;
    let mask = visit(
        entry,
        &mut Vec::new(),
        &mut budget,
        &mut body,
        &mut returns_float,
    );
    (mask != u32::MAX).then_some(mask)
}

#[cfg(test)]
#[path = "may_read_tests.rs"]
mod tests;
