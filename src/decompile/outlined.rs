//! Registers a function hands back against its calling convention.
//!
//! LLVM's machine outliner moves equal pieces of several functions into one
//! that each of them calls. Such a piece follows no convention: it may set
//! argument registers for the call behind it, set or restore callee-saved
//! registers and take or free the frame of its caller. What it leaves in
//! the return register is a value its callers share with it, not a result.
//!
//! A piece is recognized by its code: a return that a callee-saved register
//! or the stack pointer reaches with another value than the caller's. Go's
//! convention keeps no register but the stack pointer for the caller (its
//! assembler takes X27 for itself), so only that one tells there.

use smallvec::SmallVec;

use super::calls::entry_stack_offset;
use super::hir::{Function, Op, RetLoc, Terminator, ValueId, VarId};

/// Whether some return leaves a callee-saved register or the stack pointer
/// with another value than the caller's, or with one these rules do not
/// know. The link register is not asked about: no caller expects it back.
/// `go`: the function follows one of Go's conventions.
pub(super) fn hands_back(function: &Function, go: bool) -> bool {
    // No register of the function when no instruction names it.
    let sp = (0..function.vars.len() as VarId).find(|&var| function.var_is(var, "sp"));
    function.blocks.iter().any(|block| {
        let Terminator::Return { values, .. } = &block.term else {
            return false;
        };
        values.iter().any(|&(loc, value)| {
            matches!(loc, RetLoc::Preserved(var)
                if (!go || Some(var) == sp)
                    && !function.var_is(var, "x30")
                    && !as_received(function, var, value, sp))
        })
    })
}

/// Whether every path leaves in `value` what `var` held at the entry: the
/// entry value, or what the function loads from its own frame, where it
/// saved the register.
fn as_received(function: &Function, var: VarId, value: ValueId, sp: Option<VarId>) -> bool {
    let offset = |address: ValueId| entry_stack_offset(function, address, sp?);
    if Some(var) == sp {
        return offset(value) == Some(0);
    }
    let mut seen: SmallVec<[ValueId; 16]> = SmallVec::new();
    let mut work: SmallVec<[ValueId; 16]> = smallvec::smallvec![value];
    while let Some(id) = work.pop() {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        match &function.value(id).op {
            Op::LiveIn(same) if *same == var => {}
            Op::Load { addr, .. } if offset(*addr).is_some_and(|offset| offset < 0) => {}
            Op::Phi { inputs, .. } if seen.len() < 64 => {
                work.extend(inputs.iter().map(|&(_, input)| input));
            }
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::ssa_build::{
        build,
        tests::{add, based, block, branch, constant, function, load, options, read, store, write},
    };
    use crate::ir::{Effect, FunctionIr};

    fn handed_back(ir: &FunctionIr, go: bool) -> bool {
        let built = build(ir, &options(false)).unwrap().function;
        hands_back(&built, go)
    }

    fn straight(mut effects: Vec<Effect>) -> FunctionIr {
        effects.push(Effect::RegisterReturn {
            target: read("x30"),
        });
        function(vec![block(0, &[], effects)])
    }

    #[test]
    fn a_shared_piece_is_told_by_the_registers_it_hands_back() {
        let saved = || store(based("sp", -16), read("x27"));
        let restored = || write("x27", load(based("sp", -16)));
        let five = || write("x27", constant(5));
        for (name, effects, c, go) in [
            ("nothing", vec![], false, false),
            (
                "an argument register",
                vec![write("x1", constant(5))],
                false,
                false,
            ),
            // X27 belongs to the caller in C, and to Go's assembler in Go.
            ("a callee-saved register", vec![five()], true, false),
            (
                "saved and loaded back",
                vec![saved(), five(), restored()],
                false,
                false,
            ),
            (
                "loaded from the frame of the caller",
                vec![write("x27", load(based("sp", 16)))],
                true,
                false,
            ),
            (
                "the frame of the caller",
                vec![write("sp", add(read("sp"), constant(32)))],
                true,
                true,
            ),
        ] {
            let ir = straight(effects);
            assert_eq!(handed_back(&ir, false), c, "{name}");
            assert_eq!(handed_back(&ir, true), go, "{name}, Go");
        }
    }

    #[test]
    fn one_path_that_hands_a_register_back_is_enough() {
        // cbz x0, out; x20 = 5; out: ret
        let ir = |body: Vec<Effect>| {
            let mut body = body;
            body.push(branch(2, None));
            function(vec![
                block(
                    0,
                    &[2, 1],
                    vec![
                        write("x9", read("sp")),
                        Effect::Aarch64Branch {
                            target: 2,
                            condition: crate::ir::Aarch64Condition::Zero {
                                value: read("x0"),
                                negate: false,
                            },
                        },
                    ],
                ),
                block(1, &[2], body),
                block(
                    2,
                    &[],
                    vec![Effect::RegisterReturn {
                        target: read("x30"),
                    }],
                ),
            ])
        };
        assert!(handed_back(&ir(vec![write("x20", constant(5))]), false));
        assert!(!handed_back(&ir(vec![write("x8", constant(5))]), false));
    }
}
