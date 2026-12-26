//! What a call under the hard-float convention finds in R0 where the function
//! put nothing there.
//!
//! AAPCS32 with floating-point registers (`aapcs32_vfp`) passes a `double` in
//! D0, so a function of doubles leaves R0 as it received it, and every call it
//! makes leaves a word of its own there. Behind a loop or a condition the two
//! meet:
//!
//! ```c
//! while (x > least)       // R0: what the caller had there,
//!     x = halve(x);       // or what the last call of `halve` left
//! ```
//!
//! The inferred list of arguments takes the result of an earlier call for
//! something the function set, as in `h(g(x))`, and a join with one counted
//! too: `halve` was called with an argument it does not have, and the function
//! got a parameter in front of its own.
//!
//! Such an argument stays in the text, marked as one the callee may not take
//! (`Confidence::Low`, printed `/*?*/`) and named by the register, and makes no
//! parameter ([`RecoveredCall::marked`](super::calls::RecoveredCall::marked)),
//! where nothing speaks for it:
//!
//! - it is the only one of the call in a core register, and the convention is
//!   `aapcs32_vfp`. The floating-point ones are counted on their own;
//! - every value in the join is what the function received in R0 or what a call
//!   left there, and there is one of each;
//! - no instruction and no other argument uses what the function received
//!   there, by itself or joined. A function that has the parameter uses it, if
//!   only to save it (`-O0`) or to test it (`p = p ? p : make(); use(p)`);
//! - the code of no callee it goes to is seen to read R0, by the lift of the
//!   callee's own text ([`second_registers::of_call`]) or by the older one that
//!   arguments are counted with, which knows less of the VFP instructions and
//!   follows the value into calls.

use super::by_value::ByValue;
use super::calls::{ArgPlace, CallTable, CalleeSource, RecoveredArg, Source};
use super::confidence::Confidence;
use super::hir::{CallSite, Function, Op, RetLoc, Target, Terminator, ValueId, VarId};
use super::second_registers;
use crate::arm32::ArmMode;
use crate::ir::{CallConvention, FunctionIr};

const REGISTER: &str = "arm_r0";

/// Values one join is followed through.
const MOST: usize = 64;

pub(crate) fn mark(
    ir: &FunctionIr,
    mode: ArmMode,
    function: &Function,
    calls: &mut CallTable,
    callees: &dyn CalleeSource,
) {
    let mut found = Vec::new();
    // There is one value the function received in R0.
    let mut received = None;
    for (index, call) in calls.calls.iter().enumerate() {
        // A call with floating-point arguments has the source of those: whether
        // the callee reads R0 is asked below.
        let counted = match call.arity {
            Source::Heuristic => true,
            Source::Summary => call.args.iter().any(|arg| arg.float.is_some()),
            _ => false,
        };
        if call.convention != Some(CallConvention::Aapcs32Vfp) || !counted {
            continue;
        }
        let entry = only_argument(&call.args)
            .filter(|&(_, register, _)| {
                call.target.is_some() && function.var_is(register, REGISTER)
            })
            .and_then(|(_, register, value)| received_or_left(function, register, value));
        if entry.is_some() {
            found.push(index);
            received = entry;
        }
    }
    let Some(entry) = received else {
        return;
    };
    let read = |&index: &usize| {
        let call = &calls.calls[index];
        let counted = call
            .target
            .zip(call.convention)
            .and_then(|(callee, convention)| callees.argument_reads(callee, convention));
        counted.is_some_and(|reads| reads & 1 != 0)
            || second_registers::of_call(ir, mode, function, call, callees)
                .is_some_and(|answer| answer.first_read)
    };
    if !is_only_handed_on(function, calls, entry) || found.iter().any(read) {
        return;
    }
    for index in found {
        let call = &mut calls.calls[index];
        let Some((position, ..)) = only_argument(&call.args) else {
            continue;
        };
        call.args[position].value = entry;
        call.args[position].confidence = Confidence::Low;
        call.marked = true;
    }
}

/// The only argument of a call beside those in floating-point registers: its
/// place in the list, its register and its value.
fn only_argument(args: &[RecoveredArg]) -> Option<(usize, VarId, ValueId)> {
    let mut core = args.iter().enumerate().filter(|(_, arg)| {
        // A floating-point one on the stack says that the registers are taken.
        arg.float.is_none() || !matches!(arg.place, ArgPlace::Register(_))
    });
    let (position, arg) = core.next()?;
    match arg.place {
        ArgPlace::Register(register) if core.next().is_none() && !arg.unknown => {
            Some((position, register, arg.value))
        }
        _ => None,
    }
}

/// The value the function received in `register`, where `value` joins it with
/// what calls left there and with nothing else.
fn received_or_left(function: &Function, register: VarId, value: ValueId) -> Option<ValueId> {
    if !matches!(function.value(value).op, Op::Phi { .. } | Op::Select { .. }) {
        return None;
    }
    let mut entry = None;
    let mut left = false;
    let mut seen = Vec::new();
    let mut work = vec![value];
    while let Some(id) = work.pop() {
        if seen.contains(&id) {
            continue;
        }
        if seen.len() == MOST {
            return None;
        }
        seen.push(id);
        match &function.value(id).op {
            Op::LiveIn(same) if *same == register => entry = Some(id),
            Op::CallResult {
                loc: RetLoc::Integer(same),
                ..
            } if *same == register => left = true,
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            Op::Select { t, f, .. } => work.extend([*t, *f]),
            _ => return None,
        }
    }
    entry.filter(|_| left)
}

/// Whether nothing but joins, returns and arguments of the kind above has
/// `entry`, or a join it is in. A call and a return list every register of the
/// convention, whether or not the value means something there.
fn is_only_handed_on(function: &Function, calls: &CallTable, entry: ValueId) -> bool {
    let mut joins = ByValue::default();
    for (index, value) in function.values.iter().enumerate() {
        let join = index as ValueId;
        match &value.op {
            Op::Phi { inputs, .. } => {
                for &(_, input) in inputs {
                    joins.push(input, join);
                }
            }
            Op::Select { t, f, .. } => {
                joins.push(*t, join);
                joins.push(*f, join);
            }
            _ => {}
        }
    }
    joins.settle();
    let joined = reached(&joins, entry, function.values.len());
    let used = |id: ValueId| joined[id as usize];
    let through =
        |site: &CallSite| matches!(site.target, Target::Indirect { value } if used(value));
    let read = function.values.iter().any(|value| match &value.op {
        Op::Phi { .. } => false,
        Op::Select { c, .. } => used(*c),
        Op::Call(site) => through(site),
        op => {
            let mut read = false;
            op.for_each_operand(|operand| read |= used(operand));
            read
        }
    });
    let tested = function.blocks.iter().any(|block| match &block.term {
        Terminator::Branch { cond, .. } => used(*cond),
        Terminator::Switch { sel, .. } => used(*sel),
        Terminator::IndirectJump { target, .. } => used(*target),
        Terminator::TailCall { site, .. } => through(site),
        _ => false,
    });
    // The argument in question is a join; `entry` itself stands in a list only
    // where something speaks for it, or in front of a register the function set.
    let passed = calls.calls.iter().any(|call| {
        only_argument(&call.args).is_none_or(|(.., value)| value == entry)
            && call
                .args
                .iter()
                .any(|arg| arg.confidence != Confidence::Low && used(arg.value))
    });
    !(read || tested || passed)
}

/// For each of `count` values, whether it is `entry` or takes it through any
/// number of `joins`, the joins each value is in. Every join is looked at once.
fn reached(joins: &ByValue<ValueId>, entry: ValueId, count: usize) -> Vec<bool> {
    let mut reached = vec![false; count];
    reached[entry as usize] = true;
    let mut work = vec![entry];
    while let Some(id) = work.pop() {
        for &join in joins.of(id) {
            if !std::mem::replace(&mut reached[join as usize], true) {
                work.push(join);
            }
        }
    }
    reached
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each join stands in front of the one it takes, so that a pass over the
    /// values in their order finds one more of them, and there would be as many
    /// passes as joins. The last two take each other.
    #[test]
    fn a_long_chain_of_joins_is_followed_once() {
        const JOINS: ValueId = 200_000;
        let mut joins = ByValue::default();
        for id in 0..JOINS {
            joins.push(id + 1, id);
        }
        joins.push(0, 1);
        joins.settle();
        let count = JOINS as usize + 2;
        let from_the_end = reached(&joins, JOINS, count);
        assert!(from_the_end[..count - 1].iter().all(|&found| found));
        assert!(!from_the_end[count - 1]);
        let from_the_front = reached(&joins, 0, count);
        assert_eq!(from_the_front.iter().filter(|&&found| found).count(), 2);
    }
}
