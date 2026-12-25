//! Cumulative floating-point status that nothing reads.
//!
//! An AArch64 floating-point operation ORs the exceptions it raises into
//! FPSR, and an x86 SSE one into the MXCSR flags (`mxcsr_status`). The
//! effect intrinsic therefore reads the old flags and writes the new ones.
//! When nothing reads the new flags, the old ones reach nothing the
//! function computes, stores, compares, returns or passes on: that input
//! and that output are dead together. This pass drops both from the
//! intrinsic (its last write and the matching read), so that old flags a
//! call left unknown are not counted as read. Every other input and output
//! of the operation stays as it is.

use super::hir::{Function, IntrinsicDef, Op, ValueId, VarId};
use crate::ssa::Variable;

/// The cumulative status registers this pass drops when their update is
/// dead.
const STATUS: [&str; 2] = ["fpsr", "mxcsr_status"];

/// Drop every dead status update, until dropping one leaves no further
/// one dead (a chain of operations each reading the flags the previous
/// one left). Returns whether anything changed.
pub fn run(function: &mut Function) -> bool {
    let mut changed = false;
    // Each round drops at least one write; there are at most as many as
    // intrinsics.
    for _ in 0..=function.intrinsics.len() {
        if !run_once(function) {
            break;
        }
        changed = true;
    }
    changed
}

fn is_status_var(function: &Function, id: VarId) -> bool {
    function.vars.get(usize::from(id)).is_some_and(|var| {
        matches!(&var.variable, Variable::Register { root } if STATUS.contains(&root.as_str()))
    })
}

fn status_io(function: &Function, def: &IntrinsicDef) -> Option<(usize, u8)> {
    let IntrinsicDef::Effect { reads, writes, .. } = def else {
        return None;
    };
    let &last = writes.last()?;
    if !is_status_var(function, last) {
        return None;
    }
    let read = reads.iter().position(|&var| var == last)?;
    Some((read, (writes.len() - 1) as u8))
}

fn run_once(function: &mut Function) -> bool {
    // Every update this pass could remove has a matching read and final write.
    if !function
        .intrinsics
        .iter()
        .any(|def| status_io(function, def).is_some())
    {
        return false;
    }
    // The status read position of each effect intrinsic that updates a
    // status register as its last write.
    let status_read = |id: ValueId| -> Option<usize> {
        let Op::Intrinsic { name, .. } = &function.values.get(id as usize)?.op else {
            return None;
        };
        let (read, _) = status_io(function, function.intrinsics.get(*name as usize)?)?;
        Some(read)
    };
    // A value of a status register: the status result of an intrinsic, a
    // join, the entry value or an unknown of one.
    let is_status_value = |id: ValueId| match function.values.get(id as usize).map(|v| &v.op) {
        Some(Op::Result { of, index }) => function
            .values
            .get(*of as usize)
            .and_then(|value| match &value.op {
                Op::Intrinsic { name, .. } => function.intrinsics.get(*name as usize),
                _ => None,
            })
            .is_some_and(|def| match def {
                IntrinsicDef::Effect { writes, .. } => {
                    usize::from(*index) + 1 == writes.len()
                        && writes
                            .last()
                            .is_some_and(|&var| is_status_var(function, var))
                }
                IntrinsicDef::Value { .. } | IntrinsicDef::Fence { .. } => false,
            }),
        Some(Op::Phi { var, .. } | Op::LiveIn(var) | Op::Unknown { var, .. }) => {
            is_status_var(function, *var)
        }
        _ => false,
    };
    // Status values something needs: read by anything but a status join or
    // the status input of an operation that only adds its own flags, and,
    // backwards, what those read.
    let mut needed = vec![false; function.values.len()];
    let mut work: Vec<ValueId> = Vec::new();
    let need = |id: ValueId, needed: &mut Vec<bool>, work: &mut Vec<ValueId>| {
        if let Some(slot) = needed.get_mut(id as usize)
            && !*slot
        {
            *slot = true;
            work.push(id);
        }
    };
    for block in &function.blocks {
        for &id in block.phis.iter().chain(&block.body) {
            let Some(value) = function.values.get(id as usize) else {
                continue;
            };
            let join = matches!(&value.op, Op::Phi { var, .. } if is_status_var(function, *var));
            let status_input = match &value.op {
                Op::Intrinsic { args, .. } => status_read(id)
                    .and_then(|position| args.get(position))
                    .copied(),
                _ => None,
            };
            value.op.for_each_operand(|operand| {
                if is_status_value(operand) && !join && status_input != Some(operand) {
                    need(operand, &mut needed, &mut work);
                }
            });
        }
        block.term.for_each_operand(|operand| {
            if is_status_value(operand) {
                need(operand, &mut needed, &mut work);
            }
        });
    }
    while let Some(id) = work.pop() {
        match &function.values[id as usize].op {
            Op::Phi { inputs, .. } => {
                for &(_, input) in inputs.iter() {
                    if is_status_value(input) {
                        need(input, &mut needed, &mut work);
                    }
                }
            }
            Op::Result { of, .. } => {
                let of = *of;
                if let (Some(position), Op::Intrinsic { args, .. }) =
                    (status_read(of), &function.values[of as usize].op)
                    && let Some(&input) = args.get(position)
                {
                    need(input, &mut needed, &mut work);
                }
            }
            _ => {}
        }
    }
    // The needed status results, by intrinsic and write index.
    let mut used_results: Vec<(ValueId, u8)> = Vec::new();
    for (id, value) in function.values.iter().enumerate() {
        if let Op::Result { of, index } = value.op
            && needed[id]
        {
            used_results.push((of, index));
        }
    }
    let mut changed = false;
    for id in 0..function.values.len() {
        let Op::Intrinsic { name, .. } = &function.values[id].op else {
            continue;
        };
        let name = *name as usize;
        let Some((position, index)) = function
            .intrinsics
            .get(name)
            .and_then(|def| status_io(function, def))
        else {
            continue;
        };
        if used_results.contains(&(id as ValueId, index)) {
            continue;
        }
        // A result value of the dropped write may still exist unused; it
        // would name a write that is gone.
        if function.values.iter().any(
            |value| matches!(value.op, Op::Result { of, index: i } if of == id as ValueId && i == index),
        ) {
            for value in &mut function.values {
                if matches!(value.op, Op::Result { of, index: i } if of == id as ValueId && i == index)
                {
                    value.op = Op::constant(0);
                }
            }
        }
        if let Some(IntrinsicDef::Effect { reads, writes, .. }) = function.intrinsics.get_mut(name)
        {
            reads.remove(position);
            writes.pop();
        }
        if let Op::Intrinsic { args, .. } = &mut function.values[id].op {
            let mut list = args.to_vec();
            if position < list.len() {
                list.remove(position);
            }
            *args = list.into_boxed_slice();
        }
        changed = true;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::hir::{Class, Terminator};
    use crate::decompile::rules::tests::Sketch;
    use crate::ir::{Aarch64FloatOp, Effect};

    #[test]
    fn drops_only_the_unobserved_cumulative_status() {
        let mut sketch = Sketch::new();
        let value = sketch.int(64);
        let previous = sketch.int(64);
        let Op::LiveIn(status) = sketch.function.value(previous).op else {
            panic!("expected the incoming status value");
        };
        sketch.function.vars[usize::from(status)].variable = Variable::Register {
            root: "fpsr".into(),
        };
        sketch.function.intrinsics.push(IntrinsicDef::Effect {
            effect: Box::new(Effect::Aarch64Float {
                op: Aarch64FloatOp::Add,
                bits: 64,
                operands: Vec::new(),
                destination: None,
                merge_from: None,
            }),
            reads: vec![0, status],
            writes: vec![0, status],
            side_effect: false,
        });
        let update = sketch.place(
            Op::Intrinsic {
                name: 0,
                args: Box::new([value, previous]),
            },
            0,
            Class::Tuple,
        );
        let result = sketch.op(
            Op::Result {
                of: update,
                index: 0,
            },
            64,
        );
        let next_status = sketch.op(
            Op::Result {
                of: update,
                index: 1,
            },
            64,
        );
        let live = sketch.returning(next_status);
        let mut observed = live.clone();
        assert!(!run(&mut observed));
        assert_eq!(observed.values, live.values);
        assert_eq!(observed.intrinsics, live.intrinsics);

        let mut dead = live;
        dead.blocks[0].term = Terminator::NoReturn;
        assert!(run(&mut dead));
        assert!(!run(&mut dead));
        let IntrinsicDef::Effect { reads, writes, .. } = &dead.intrinsics[0] else {
            panic!("expected the effect to remain");
        };
        assert_eq!(reads, &[0]);
        assert_eq!(writes, &[0]);
        assert_eq!(
            dead.value(update).op,
            Op::Intrinsic {
                name: 0,
                args: Box::new([value])
            }
        );
        assert_eq!(
            dead.value(result).op,
            Op::Result {
                of: update,
                index: 0
            }
        );
        assert_eq!(dead.value(next_status).op, Op::constant(0));
    }
}
