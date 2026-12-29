//! The arguments that the code of an ARM64 function shows for certain.
//!
//! A call hands on what its function received by leaving the register alone.
//! Only the callee then shows that there is an argument, and one that it does
//! not have would stand in the header of every function that calls it. So this
//! says less than `BodyReads`. A register is no argument here where
//!
//! - the body stores it, or one in front of it, in its own frame. A function
//!   with a variable argument list does that for `va_arg`, also with a single
//!   register (`open`, `fcntl`), and code that is not optimized does it with
//!   every argument, while it copies registers that hold nothing. Neither
//!   computes with the register first, as a function does that only keeps an
//!   argument there over a call ([`before_use`]);
//! - the body stores all of them anywhere: it saves the state of the caller;
//! - it, or one in front of it, reaches a system call as received. What a system
//!   call takes depends on its number, and the lift lists all it can take;
//! - a call has a number directly in front of it. That can be the tag of a
//!   value in two registers whose second one holds nothing, as in Rust's
//!   `handle_error(CapacityOverflow)`;
//! - it is handed on, and the body never uses one in front of it. The tag can
//!   also be a parameter that the function moves to its place: with `mov x2, x1;
//!   mov x1, x0; bl f` it has two parameters, and X3 holds nothing. Only the
//!   first register is often not used, as an object that has no contents;
//! - it stands behind one that has no use, and the body reads it only where paths
//!   join. That can be a variable without a first value.

use std::cell::OnceCell;

use smallvec::{SmallVec, smallvec};

use super::callee_reads::BodyReads;
use super::calls::{argument_registers, stack_pointer, unnamed_may_change};
use super::hir::{ArgLoc, Function, IntrinsicDef, Op, Target, Terminator, ValueId, VarId};
use super::stack_arguments::deep_stack_offset;
use crate::ir::{Aarch64SystemOp, BinaryOp, CallConvention, Effect};

/// Constants from here on can be addresses.
const FIRST_ADDRESS: u128 = 0x1000;
const END_OF_ADDRESSES: u128 = 1 << 48;

/// Values looked at for what one value holds.
const MAX_JOINED: usize = 64;

/// Registers as masks over [`argument_registers`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Shown {
    /// Those the body reads, or moves for a call.
    pub(super) read: u32,
    /// Those it hands on as it received them, by the function they go to.
    pub(super) handed: Vec<(u64, u32)>,
}

/// What a call or jump finds in one argument register.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Holds {
    /// What the function received in it.
    Received,
    Number,
    Other,
}

/// Whether a value is, on one path at least, a constant that is no address.
pub(super) fn is_number(function: &Function, value: ValueId) -> bool {
    fn look(function: &Function, value: ValueId, depth: u8) -> bool {
        let Some(depth) = depth.checked_sub(1) else {
            return false;
        };
        match &function.value(value).op {
            Op::Const(constant) => {
                function.value(value).bits <= 32
                    || !(FIRST_ADDRESS..END_OF_ADDRESSES).contains(&constant.get())
            }
            Op::Ext { v, .. } | Op::Extract { v, .. } => look(function, *v, depth),
            Op::Select { t, f, .. } => [t, f].iter().any(|&&v| look(function, v, depth)),
            Op::Phi { inputs, .. } => inputs.iter().any(|&(_, v)| look(function, v, depth)),
            _ => false,
        }
    }
    look(function, value, 4)
}

fn calls_the_system(effect: &Effect) -> bool {
    use Aarch64SystemOp::{HypervisorCall, SecureMonitorCall, SupervisorCall};
    matches!(
        effect,
        Effect::Aarch64System {
            op: SupervisorCall | HypervisorCall | SecureMonitorCall,
            ..
        }
    )
}

/// The registers whose received value the function does something with other than
/// to leave it there for a call, as a mask over `vars`.
pub(super) fn uses_received(function: &Function, vars: &[Option<VarId>]) -> u32 {
    let mut used = 0u32;
    // `there`: the register in which a call finds it.
    let mut mark = |value: ValueId, there: Option<VarId>| {
        if let Op::LiveIn(var) = function.value(value).op
            && there != Some(var)
            && let Some(index) = vars.iter().position(|&known| known == Some(var))
        {
            used |= 1 << index;
        }
    };
    for block in &function.blocks {
        for &id in &block.body {
            match &function.value(id).op {
                Op::Call(site) => {
                    if let Target::Indirect { value } = site.target {
                        mark(value, None);
                    }
                    for arg in site.args.iter() {
                        let ArgLoc::Register(var) = arg.loc;
                        mark(arg.value, Some(var));
                    }
                }
                op => op.for_each_operand(|value| mark(value, None)),
            }
        }
        if let Terminator::Branch { cond: value, .. } | Terminator::Switch { sel: value, .. } =
            &block.term
        {
            mark(*value, None);
        }
    }
    used
}

/// What a move from another register copies: `mov x20, x2` is an OR with zero.
fn moved(function: &Function, op: &Op) -> Option<ValueId> {
    let zero = |value: ValueId| matches!(&function.value(value).op, Op::Const(c) if c.get() == 0);
    match *op {
        Op::Bin(BinaryOp::Or, none, value) if zero(none) => Some(value),
        Op::Bin(BinaryOp::Or, value, none) if zero(none) => Some(value),
        _ => None,
    }
}

/// Whether a value is what the function received in `var`, on every path, also
/// where it was put away in another register in between.
fn is_received(function: &Function, value: ValueId, var: VarId) -> bool {
    let mut seen: SmallVec<[ValueId; 8]> = smallvec![value];
    let mut next = 0;
    while let Some(&value) = seen.get(next) {
        next += 1;
        let mut look = |value: ValueId| {
            if !seen.contains(&value) {
                seen.push(value);
            }
        };
        match &function.value(value).op {
            Op::LiveIn(from) if *from == var => {}
            Op::Phi { inputs, .. } => inputs.iter().for_each(|&(_, input)| look(input)),
            Op::Extract { v, .. } | Op::Ext { v, .. } => look(*v),
            op => match moved(function, op) {
                Some(value) => look(value),
                None => return false,
            },
        }
        if seen.len() > MAX_JOINED {
            return false;
        }
    }
    true
}

/// Whether an operation computes with what the function received in `var`, or
/// takes it as an address. To move or store it is no use.
fn computes_with(function: &Function, op: &Op, var: VarId) -> bool {
    match op {
        Op::Store { addr, .. } => is_received(function, *addr, var),
        Op::Phi { .. }
        | Op::Select { .. }
        | Op::Extract { .. }
        | Op::Ext { .. }
        | Op::Insert { .. }
        | Op::Call(_)
        | Op::Intrinsic { .. } => false,
        op if moved(function, op).is_some() => false,
        op => {
            let mut used = false;
            op.for_each_operand(|value| used = used || is_received(function, value, var));
            used
        }
    }
}

/// The blocks that control can reach before a block in front of them has computed
/// with what the function received in `var`.
fn before_use(function: &Function, var: VarId) -> Vec<bool> {
    let mut reached = vec![false; function.blocks.len()];
    let mut waiting = vec![0];
    while let Some(at) = waiting.pop() {
        let at = at as usize;
        if std::mem::replace(&mut reached[at], true) {
            continue;
        }
        let block = &function.blocks[at];
        let mut ops = block.body.iter().map(|&id| &function.value(id).op);
        if !ops.any(|op| computes_with(function, op, var)) {
            waiting.extend(block.term.successors());
        }
    }
    reached
}

/// What the body of `function` shows, whose reads are `reads`.
pub(super) fn of_body(
    function: &Function,
    convention: CallConvention,
    tail_jumps: &[u64],
    reads: &BodyReads,
) -> Shown {
    let registers = argument_registers(convention);
    let named = |root: &str| {
        (0..function.vars.len())
            .filter_map(|index| VarId::try_from(index).ok())
            .find(|&var| function.var_is(var, root))
    };
    let vars: Vec<Option<VarId>> = registers.iter().map(|root| named(root)).collect();
    // The registers of which a value holds, on one path at least, what the
    // function received. All of them where that takes too many steps.
    let received = |value: ValueId| {
        let (mut seen, mut work, mut mask) = (vec![value], vec![value], 0u32);
        while let Some(value) = work.pop() {
            let mut look = |value: ValueId| {
                if !seen.contains(&value) {
                    seen.push(value);
                    work.push(value);
                }
            };
            match &function.value(value).op {
                Op::LiveIn(var) => {
                    let index = vars.iter().position(|&known| known == Some(*var));
                    mask |= index.map_or(0, |index| 1 << index);
                }
                Op::Phi { inputs, .. } => inputs.iter().for_each(|&(_, input)| look(input)),
                Op::Extract { v, .. } | Op::Ext { v, .. } => look(*v),
                Op::Insert { into, v, .. } => {
                    look(*into);
                    look(*v);
                }
                _ => {}
            }
            if seen.len() > MAX_JOINED {
                return (1u32 << registers.len()) - 1;
            }
        }
        mask
    };
    let first = |mask: u32| mask.trailing_zeros() as usize;
    let sp = stack_pointer(convention).and_then(named);
    let (mut end, mut stored) = (registers.len(), 0u32);
    let early: [OnceCell<Vec<bool>>; 8] = Default::default();
    let kept_first = |index: usize, block: usize| {
        let blocks = || vars[index].map(|var| before_use(function, var));
        early[index]
            .get_or_init(|| blocks().unwrap_or_default())
            .get(block)
            != Some(&false)
    };
    let body = function.blocks.iter().flat_map(|block| &block.body);
    let places = (function.blocks.iter().enumerate())
        .flat_map(|(at, block)| block.body.iter().map(move |&id| (at, id)));
    for (block, id) in places {
        if let Op::Store { addr, v, .. } = function.value(id).op {
            let held = received(v);
            stored |= held;
            if sp.is_some_and(|sp| deep_stack_offset(function, addr, sp).is_some()) {
                let kept = (0..end).find(|&at| held >> at & 1 != 0 && kept_first(at, block));
                end = kept.unwrap_or(end);
            }
        }
        if let Op::Intrinsic { name, args } = &function.value(id).op
            && let Some(IntrinsicDef::Effect { effect, .. }) =
                function.intrinsics.get(*name as usize)
            && calls_the_system(effect)
        {
            end = args
                .iter()
                .fold(end, |end, &arg| end.min(first(received(arg))));
        }
    }
    if stored == (1 << registers.len()) - 1 {
        end = 0;
    }
    let read = reads.taken & !reads.rest | reads.moved;
    let mut shown = Shown {
        read: read & ((1u32 << end) - 1),
        handed: Vec::new(),
    };
    let uses: OnceCell<u32> = OnceCell::new();
    let used =
        |index: usize| *uses.get_or_init(|| uses_received(function, &vars)) >> index & 1 != 0;
    let mut hand = |to: u64, holds: &dyn Fn(usize) -> Holds| {
        let mut mask = 0u32;
        for index in 0..end {
            // Only the first register may be one that the body does not use.
            let front = index.wrapping_sub(1);
            let gap = index > 1 && (read | mask) >> front & 1 == 0 && !used(front);
            if index > 0 && holds(front) == Holds::Number || gap {
                break;
            }
            mask |= u32::from(holds(index) == Holds::Received) << index;
        }
        if mask != 0 {
            shown.handed.push((to, mask));
        }
    };
    let of_value = |index: usize, value: ValueId| match function.value(value).op {
        Op::LiveIn(var) if vars[index] == Some(var) => Holds::Received,
        _ if is_number(function, value) => Holds::Number,
        _ => Holds::Other,
    };
    for &id in body {
        if let Op::Call(site) = &function.value(id).op
            && let Target::Direct { address } = site.target
            && site.convention == Some(convention)
        {
            hand(address, &|index| {
                let of = |var| (site.args.iter()).find(|arg| arg.loc == ArgLoc::Register(var));
                let arg = vars[index].and_then(of);
                arg.map_or(Holds::Other, |arg| of_value(index, arg.value))
            });
        }
    }
    for (at, block) in function.blocks.iter().enumerate() {
        let Terminator::Unrecovered {
            target: Some(destination),
            targets,
            values,
        } = &block.term
        else {
            continue;
        };
        let jump = block
            .insn_count
            .checked_sub(1)
            .and_then(|last| function.insns.get((block.first_insn + last) as usize));
        if !targets.is_empty() || !jump.is_some_and(|jump| tail_jumps.contains(&jump.address)) {
            continue;
        }
        let kept = !unnamed_may_change(function, at);
        hand(*destination, &|index| match vars[index] {
            // The body never names it.
            None if kept => Holds::Received,
            None => Holds::Other,
            Some(var) => (values.iter())
                .find(|(loc, _)| loc.var() == var)
                .map_or(Holds::Other, |&(_, value)| of_value(index, value)),
        });
    }
    // Behind a register that has no use, one that is read only where paths join
    // can be a variable that had no first value.
    let kept = (shown.handed.iter()).fold(read, |kept, &(_, mask)| kept | mask);
    let gap = (1..end).find(|&index| kept >> index & 1 == 0);
    for index in gap.unwrap_or(end)..end {
        if shown.read >> index & 1 != 0 && !used(index) {
            shown.read &= !(1 << index);
        }
    }
    shown
}
