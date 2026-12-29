//! Results that only some paths of a function set (0.2.7).
//!
//! `T *f(flags, p) { T *r; if (flags & 1) r = p->next; return r; }` leaves its
//! result open on one path, and so do the parts that a compiler splits off a
//! function and jumps to in the middle of it. Clang leaves the return register
//! alone on that path. At the return it holds a value that the function made, or
//! what the function received there. No caller sets the return register where it
//! passes no argument, so the text showed such a function as `void`, complete.
//!
//! That is right for `void f(flags, p) { if (flags & 1) g(p); }`, whose return
//! holds the same: what `g` left is no result. What tells the two apart is an
//! instruction that makes a value in the return register and for nothing else
//! (`return_uses/written.rs`): a compiler writes no register for nothing. Where
//! one is found, the return shows the value and says that the register may be as
//! the function received it. A read for its effect alone, as of a device, has the
//! same instructions, so the function is `partial`, with that reason.
//!
//! This is for RAX, and says nothing of XMM0: what stands there on some paths alone
//! is mostly what a copy or a call left. In 32-bit x86 code the same question finds
//! the flags of an `or eax, edx` and the value an early return left, and most
//! functions it finds return nothing. Where return and argument share a register
//! (`x0`, `r0`, `a0`), what the function received there is an argument, and the
//! shared-results layer decides.

use super::condense_demand::{report_returns, return_address};
use super::emit::returned_at;
use super::hir::{Function, IssueKind, Op, RetLoc, Terminator, ValueId, VarId};
use super::return_uses;
use crate::ir::FunctionIr;
use crate::ssa::Variable;

/// Values looked at behind one return.
const MAX_VALUES: usize = 4096;

/// Sets `Function::one_path_result` for an x86-64 function with a return whose
/// register holds such a value on some path alone, if the function makes one for
/// a return. It is `partial` then.
///
/// Where no return would show RAX even so, the function stays as it was: the rule
/// changes a text only together with the value it is about.
pub(super) fn settle(function: &mut Function, ir: &FunctionIr) {
    function.one_path_result = None;
    let joined = returns_of_joins(function);
    let Some(&(var, _)) = joined.first() else {
        return;
    };
    let variable = &function.vars[usize::from(var)].variable;
    if !matches!(variable, Variable::Register { root } if root == "rax") {
        return;
    }
    // The value has to reach one of these returns. The code of a function that this
    // one ends in a jump to can stand here as well, with a result at its own.
    let returns: Vec<u64> = joined.iter().map(|&(_, address)| address).collect();
    if !return_uses::makes_an_integer_result(ir, &returns) {
        return;
    }
    function.one_path_result = Some(var);
    let shown: Vec<u64> = shown_at(function, &returns);
    if shown.is_empty() {
        function.one_path_result = None;
        return;
    }
    report_returns(function, IssueKind::ResultOnOnePath, &shown);
}

/// Those of `returns` that show the integer register.
fn shown_at(function: &Function, returns: &[u64]) -> Vec<u64> {
    let blocks = function.blocks.iter();
    let shown = blocks.filter_map(|block| {
        let Terminator::Return { values, .. } = &block.term else {
            return None;
        };
        let address = return_address(function, block);
        (returns.contains(&address) && shows_integer(function, values)).then_some(address)
    });
    shown.collect()
}

fn shows_integer(function: &Function, values: &[(RetLoc, ValueId)]) -> bool {
    matches!(returned_at(function, values), Some((RetLoc::Integer(_), _)))
}

/// The integer return register and the address of each return that some path
/// reaches with a value of the function there and another with what the register
/// held at the entry. Not those that show the register already, as one that
/// returns a pair does.
fn returns_of_joins(function: &Function) -> Vec<(VarId, u64)> {
    let blocks = function.blocks.iter();
    let joined = blocks.filter_map(|block| {
        let Terminator::Return { values, .. } = &block.term else {
            return None;
        };
        if shows_integer(function, values) {
            return None;
        }
        values.iter().find_map(|&(loc, value)| match loc {
            RetLoc::Integer(var) if is_joined(function, var, value) => {
                Some((var, return_address(function, block)))
            }
            _ => None,
        })
    });
    joined.collect()
}

/// `false` where a path leaves what a called function left there: that is the
/// matter of `void_callees`.
fn is_joined(function: &Function, var: VarId, value: ValueId) -> bool {
    let Op::Phi { .. } = function.value(value).op else {
        return false;
    };
    let (mut own, mut entry) = (false, false);
    let mut seen = std::collections::HashSet::new();
    let mut work: smallvec::SmallVec<[ValueId; 16]> = smallvec::smallvec![value];
    while let Some(id) = work.pop() {
        if !seen.insert(id) {
            continue;
        }
        if seen.len() > MAX_VALUES {
            return false;
        }
        match &function.value(id).op {
            Op::LiveIn(same) if *same == var => entry = true,
            Op::Unknown { var: source, .. } if function.copied_unknowns && *source != var => {
                own = true;
            }
            Op::Unknown { .. } => return false,
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            _ => own = true,
        }
    }
    own && entry
}
