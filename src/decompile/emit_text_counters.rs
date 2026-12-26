//! Semantic bit 93: the counters of counting loops named `i`, `j` and `k`.
//!
//! A counter is a variable every assignment of which is zero, the variable
//! plus one, or a join of those, and which is joined with zero on entry to
//! a loop and with its own successor around it: the variable of
//! `for (i = 0; ...; i++)`. Which variables are counters is derived from
//! the function's values; the names themselves are the usual convention of
//! C text, not evidence from the image, and the tokens keep the variable's
//! own entity and basis. A name already given a meaning in the text is
//! never reused, and at most three counters are named, in block order.

use super::super::emit::{Tree, VarIx};
use super::super::hir::{Class, Function, Op, ValueId};
use crate::ir::BinaryOp;

/// The names, in the order the counters take them.
pub(super) const NAMES: [&str; 3] = ["i", "j", "k"];

/// Extensions and low parts followed from a value to the variable.
const MAX_VIEWS: usize = 4;

/// The counters of `function` with the names they print as. `taken` says
/// whether the rest of the text already uses a name.
pub(super) fn counters(
    function: &Function,
    tree: &Tree,
    taken: impl Fn(&str) -> bool,
) -> Vec<(VarIx, &'static str)> {
    let constant = |id: ValueId, want: u128| matches!(function.value(id).op, Op::Const(constant) if constant.get() == want);
    let member = |id: ValueId, var: VarIx| tree.var(id) == Some(var);
    // The variable's value, or its low bits or an extension of them: how
    // x86-64 code reads a 32-bit counter kept in a 64-bit register.
    let viewed = |mut id: ValueId, var: VarIx| {
        for _ in 0..MAX_VIEWS {
            if member(id, var) {
                return true;
            }
            id = match function.value(id).op {
                Op::Extract { lo: 0, v } | Op::Ext { v, .. } => v,
                _ => return false,
            };
        }
        false
    };
    // The variable plus one, read through any such views.
    let step = |mut id: ValueId, var: VarIx| {
        for _ in 0..MAX_VIEWS {
            match function.value(id).op {
                Op::Bin(BinaryOp::Add, a, b) => {
                    return (viewed(a, var) && constant(b, 1))
                        || (viewed(b, var) && constant(a, 1));
                }
                Op::Extract { lo: 0, v } | Op::Ext { v, .. } => id = v,
                _ => return false,
            }
        }
        false
    };
    // A join of zero with the variable's successor, in block order.
    let mut candidates: Vec<VarIx> = Vec::new();
    for block in &function.blocks {
        for &phi in &block.phis {
            let Some(var) = tree.var(phi) else {
                continue;
            };
            let value = function.value(phi);
            if candidates.contains(&var)
                || value.class != Class::Int
                || !matches!(value.bits, 32 | 64)
                || tree
                    .vars
                    .get(var as usize)
                    .is_none_or(|info| info.bits != value.bits)
            {
                continue;
            }
            let Op::Phi { inputs, .. } = &value.op else {
                continue;
            };
            let zero = inputs.iter().any(|&(_, input)| constant(input, 0));
            let stepped = inputs.iter().any(|&(_, input)| step(input, var));
            if zero && stepped {
                candidates.push(var);
            }
        }
    }
    if candidates.is_empty() {
        return Vec::new();
    }
    // Every assignment of a counter is zero, its successor, a join of
    // those, or a view of its own value.
    let mut rejected = vec![false; candidates.len()];
    for id in 0..function.values.len() as ValueId {
        let Some(var) = tree.var(id) else {
            continue;
        };
        let Some(index) = candidates.iter().position(|&known| known == var) else {
            continue;
        };
        let counts = match &function.value(id).op {
            Op::Const(constant) => constant.get() == 0,
            Op::Phi { inputs, .. } => inputs
                .iter()
                .all(|&(_, input)| constant(input, 0) || member(input, var)),
            Op::Extract { lo: 0, v } | Op::Ext { v, .. } => viewed(*v, var) || step(id, var),
            Op::Bin(..) => step(id, var),
            _ => false,
        };
        if !counts {
            rejected[index] = true;
        }
    }
    let mut names = NAMES.iter().copied().filter(|&name| !taken(name));
    candidates
        .into_iter()
        .zip(rejected)
        .filter(|&(_, rejected)| !rejected)
        .map_while(|(var, _)| Some((var, names.next()?)))
        .collect()
}
