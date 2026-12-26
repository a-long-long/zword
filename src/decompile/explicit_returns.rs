//! The explicit-returns layer (`PassSet::EXPLICIT_RETURNS`, semantic
//! profile bit 99): no `return;` in a function declared with a result.
//!
//! The bit is selected only for graphs of ARM32 and AArch64 ELF images
//! (`profile::select_rendering`, `sweep::takes_explicit_returns`): there
//! the return register is the first argument register and the layer has
//! something to state. Of those, only little-endian ELF64 AArch64 and
//! little-endian ELF32 ARM images plan a sweep key with the bit; a graph
//! of another one made for a one-function request carries
//! `analysis::BARE_RETURNS_WARNING` and is not given the bit either
//! ([`sweep_keeps_bare_returns`]), so the request prints what the sweep
//! does. A graph of another image is not asked and keeps its
//! profile; the rules below for a return register that is no argument
//! register hold for a function built under the bit directly.
//!
//! A return shows the integer return register's value only where the
//! function produced it on every path (`summary::returned_value`): not
//! where the register holds its own entry value, an unknown, or a join
//! that some path reaches with either. A function with one such return
//! and another that shows a value was declared with a result
//! (`summary::Returns::Sometimes`) and printed `return;` on that path: a
//! constraint violation in C99 and later, and text that hides what the
//! path returns. On AAPCS32 and AAPCS64 the return register is also the
//! first argument register, so `if (x == 0) return x;` compiles to a
//! return of the register's entry value and the hidden value was a
//! parameter.
//!
//! Under the layer every return of such a function states what the
//! register holds there, in the words the text already has for each kind
//! of value:
//!
//! - the register's entry value, where the register is an argument
//!   register of the convention (R0, X0), prints as the parameter where
//!   it is one of the function's parameters (`return arm_r0;`), and
//!   otherwise as the entry register with a note that the path left it as
//!   the function received it (`return x0; /* x0 as the function received
//!   it */`);
//! - an unknown prints as the unknown it is (`unknown_rax_401234`) and is
//!   counted as a live unknown, so the function is partial as any function
//!   that reads an unknown is;
//! - a join of those prints as its variable, assigned on each path, with a
//!   note where one of them is an entry register that is no parameter.
//!
//! Three kinds of return keep `return;`, alone or joined with other values.
//! One is a path that ends behind a call to a callee declared without a
//! result, on every CPU: what such a call left in the register was made an
//! unknown because the callee set no result
//! (`readable_declarations::forget_void_results`,
//! `calls::forget_void_results`; `Function::void_leftovers`), so the path
//! returns none, and stating that unknown would make a function partial
//! for a value no one claims. Another is what the stack-growth restart of a
//! Go prologue left there (`bl runtime.morestack_noctxt; b <entry>`, the
//! callee named by Go's function table): the runtime restores the arguments
//! and runs the function again from its entry, so that unknown never
//! reaches a return as a result, and a Go function whose return leaves the
//! register alone keeps its text and its status ([`list_restart_calls`]).
//! The third, where the return register is no
//! argument register (RAX under System V AMD64 and Microsoft x64), is a
//! path that leaves it as the function received it. No caller set that
//! value, so the path returns no result and
//! the function is most likely one without a result whose other returns
//! show what a call left in the register (`void f(p) { if (!p) return;
//! g(p); }`). C has no valued `return` that leaves the register alone:
//! `return rax;` would read a value the function never reads. Declaring
//! such a function `void` needs its callers' agreement and is not this
//! layer's.
//!
//! The declared result is typed from the returns that show a value without
//! the layer (`emit::declared_returned`), as the callers read it.
//!
//! Nothing else changes: a function whose returns show no value stays
//! `void`, one the return-types layer made `void` because every caller in
//! the image ignores its result stays `void` (`return_uses`; the layer
//! is not asked then, and that index of callers exists for x86-64 images
//! and the handlers of a Cortex-M vector table only, so an AArch64 or
//! ARM32 function whose callers all ignore its result is declared with
//! one, with and without this layer), one whose returns all show a value
//! prints as before, and a
//! function that returns a floating-point register keeps the rules and the
//! issue of `xmm_results`. The summary is the one read before the layer
//! is set (`pipeline`): it still says `Returns::Sometimes`, and a register
//! the function only hands back at such a return is not made a parameter,
//! so callers read the function as they did and pass what they passed.

use super::calls::{Callee, CalleeSource, Start};
use super::emit;
use super::hir::{Function, Op, RetLoc, Target, Terminator};
use crate::ir::CallConvention;

/// Whether some return of `function` shows the integer return register's
/// value while another, which also observes that register, shows nothing:
/// the function the layer changes. A function with a return that shows a
/// floating-point register is not one.
///
/// Read with the layer off (`Function::explicit_returns` unset): with it
/// on every such return shows a value. `entry` says whether the return
/// register is an argument register ([`result_is_argument`]); without it
/// a return of the register's entry value is not one the layer states.
pub(crate) fn mixed(function: &Function, entry: bool) -> bool {
    debug_assert!(!function.explicit_returns);
    let mut shown = false;
    let mut bare = false;
    for block in &function.blocks {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        match emit::returned_at(function, values) {
            Some((RetLoc::Integer(_), _)) => shown = true,
            Some(_) => return false,
            None => bare |= emit::left_integer(function, values, entry).is_some(),
        }
    }
    shown && bare
}

/// Decide the layer for `function`: set `Function::explicit_returns` where
/// its returns are [`mixed`], clear it elsewhere. Run again after the
/// function's return values changed. `entry` as for [`mixed`].
///
/// `callees` says which callees are documented to return nothing
/// (`CalleeSource::returns_void`): what such a call left in the return
/// register is an unknown since the function was built
/// (`calls::forget_void_results`), and it is listed with the leftovers the
/// readable-declarations layer forgot (`Function::void_leftovers`) before
/// the returns are read again. So is the stack-growth restart of a Go
/// prologue ([`list_restart_calls`]).
pub(crate) fn settle(
    function: &mut Function,
    enabled: bool,
    entry: bool,
    callees: &dyn CalleeSource,
) {
    function.explicit_returns = false;
    function.explicit_entry_returns = false;
    if !enabled || !mixed(function, entry) {
        return;
    }
    let listed = list_void_calls(function, callees) | list_restart_calls(function, callees);
    if listed && !mixed(function, entry) {
        return;
    }
    function.explicit_returns = true;
    function.explicit_entry_returns = entry;
}

/// List the direct calls of `function` to callees documented to return
/// nothing among its void leftovers. Whether any was added.
fn list_void_calls(function: &mut Function, callees: &dyn CalleeSource) -> bool {
    let mut added = false;
    for index in 0..function.values.len() {
        let value = &function.values[index];
        let Op::Call(site) = &value.op else { continue };
        let Target::Direct { address } = site.target else {
            continue;
        };
        if !callees.returns_void(&Callee::Address(address)) {
            continue;
        }
        let Some(&cause) = function.origins.members(value.origin).first() else {
            continue;
        };
        if !function.void_leftovers.contains(&cause) {
            function.void_leftovers.push(cause);
            added = true;
        }
    }
    added
}

/// List the stack-growth restarts of a Go function among its void
/// leftovers: a direct call to `runtime.morestack` or
/// `runtime.morestack_noctxt`, named by Go's function table
/// (`CalleeSource::start` says [`Start::Go`], which no other image's names
/// do), in a block that then jumps to the function's entry. Whether any was
/// added.
///
/// The runtime grows the stack and runs the function again from its entry
/// with the arguments the prologue spilled, so what the call left in the
/// return register (an unknown: the call keeps no argument register,
/// `CallConvention::GoMorestackArm64`) is never a result of the function:
/// like the leftover of a callee without a result, a return it reaches is
/// not stated.
fn list_restart_calls(function: &mut Function, callees: &dyn CalleeSource) -> bool {
    let mut added = false;
    for block in 0..function.blocks.len() {
        // The block of the function's first instruction: block zero, or
        // the block after it where the restart makes the entry a loop.
        let Terminator::Jump(target) = function.blocks[block].term else {
            continue;
        };
        if function
            .blocks
            .get(target as usize)
            .is_none_or(|entry| entry.start != function.entry)
        {
            continue;
        }
        for at in 0..function.blocks[block].body.len() {
            let value = function.value(function.blocks[block].body[at]);
            let Op::Call(site) = &value.op else { continue };
            let Target::Direct { address } = site.target else {
                continue;
            };
            if callees.start(address) != Some(Start::Go)
                || !callees
                    .name(address)
                    .is_some_and(|name| is_stack_growth(&name))
            {
                continue;
            }
            let Some(&cause) = function.origins.members(value.origin).first() else {
                continue;
            };
            if !function.void_leftovers.contains(&cause) {
                function.void_leftovers.push(cause);
                added = true;
            }
        }
    }
    added
}

/// Whether `name` is one of the two stack-growth entries of the Go runtime,
/// as a symbol or as text (`runtime.morestack_noctxt`,
/// `runtime_morestack_noctxt`), with or without the `abi0` suffix of an
/// assembly routine's symbol.
fn is_stack_growth(name: &str) -> bool {
    let base = name
        .strip_suffix(".abi0")
        .or_else(|| name.strip_suffix("_abi0"))
        .unwrap_or(name);
    matches!(
        base,
        "runtime.morestack"
            | "runtime.morestack_noctxt"
            | "runtime_morestack"
            | "runtime_morestack_noctxt"
    )
}

/// Whether the integer return register the returns of `function` observe
/// is also one of `convention`'s integer argument registers: R0 under
/// AAPCS32 and X0 under AAPCS64, not RAX under System V AMD64 or
/// Microsoft x64. Only then is the register's entry value one a caller
/// passed.
pub(crate) fn result_is_argument(function: &Function, convention: CallConvention) -> bool {
    let registers = super::calls::argument_registers(convention);
    function.blocks.iter().any(|block| match &block.term {
        Terminator::Return { values, .. } => values.iter().any(|(loc, _)| {
            matches!(loc, RetLoc::Integer(var)
                if registers.iter().any(|root| function.var_is(*var, root)))
        }),
        _ => false,
    })
}

/// Whether the layer can change a function of `graph`: it has two return
/// instructions. A function with one return has one return statement,
/// which shows a value or none.
///
/// Read once for a graph whose answers the selecting thread holds
/// (`graph_facts`): a sweep selects several times from one graph.
pub(crate) fn candidate(graph: &crate::analysis::FunctionGraph) -> bool {
    super::graph_facts::once(graph, super::graph_facts::Fact::TwoReturns, 0, || {
        has_two_returns(graph)
    })
}

/// Whether the analysis marked `graph` as one of an image whose sweep
/// plans a key without the layer (`analysis::BARE_RETURNS_WARNING`: a
/// big-endian ELF image of these CPUs, an ELF32 AArch64 one). A
/// one-function request then leaves the layer out too, so both give one
/// text.
pub(crate) fn sweep_keeps_bare_returns(graph: &crate::analysis::FunctionGraph) -> bool {
    graph
        .warnings
        .iter()
        .any(|warning| warning.starts_with(crate::analysis::BARE_RETURNS_WARNING_PREFIX))
}

/// Whether `graph` has two return instructions.
pub(crate) fn has_two_returns(graph: &crate::analysis::FunctionGraph) -> bool {
    graph
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .filter(|record| record.flow == "return")
        .nth(1)
        .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decompile::calls::NoCallees;
    use crate::decompile::hir::{Op, ValueId, VarId};
    use crate::decompile::rules::tests::Sketch;
    use crate::ssa::Variable;

    /// A sketch whose first variable is the integer return register `rax`,
    /// with the register's entry value.
    fn sketch() -> (Sketch, VarId, ValueId) {
        let mut sketch = Sketch::new();
        let entry = sketch.int(64);
        let Op::LiveIn(rax) = sketch.function.value(entry).op else {
            panic!("expected an entry value");
        };
        sketch.function.vars[usize::from(rax)].variable = Variable::Register { root: "rax".into() };
        (sketch, rax, entry)
    }

    /// End a new block of `sketch` in a return that observes `value` in the
    /// integer return register.
    fn ret(sketch: &mut Sketch, rax: VarId, value: ValueId) -> u32 {
        let block = sketch.block();
        sketch.function.blocks[block as usize].term = Terminator::Return {
            values: vec![(RetLoc::Integer(rax), value)],
            target: None,
            stack_pop_bytes: 0,
        };
        block
    }

    fn values(function: &Function, block: u32) -> &[(RetLoc, ValueId)] {
        match &function.blocks[block as usize].term {
            Terminator::Return { values, .. } => values,
            _ => panic!("expected a return"),
        }
    }

    fn shown(function: &Function, block: u32) -> Option<ValueId> {
        emit::returned(function, values(function, block))
    }

    /// One return leaves the register as it came and another sets it: the
    /// layer shows the entry value at the first, and only while it is on.
    #[test]
    fn a_return_of_the_entry_value_is_shown_beside_a_return_that_shows_a_value() {
        let (mut sketch, rax, entry) = sketch();
        let bare = ret(&mut sketch, rax, entry);
        let five = sketch.k(5, 64);
        let set = ret(&mut sketch, rax, five);
        let function = &mut sketch.function;
        assert!(mixed(function, true));
        assert_eq!(shown(function, bare), None);
        assert_eq!(shown(function, set), Some(five));
        assert_eq!(
            emit::returned_entry_register(function, values(function, bare)),
            None
        );

        settle(function, true, true, &NoCallees);
        assert!(function.explicit_returns);
        assert_eq!(shown(function, bare), Some(entry));
        assert_eq!(shown(function, set), Some(five));
        assert_eq!(
            emit::returned_entry_register(function, values(function, bare)),
            Some((rax, false))
        );
        // The return that sets the register names no entry register.
        assert_eq!(
            emit::returned_entry_register(function, values(function, set)),
            None
        );
        // Settling again reads the returns as they are without the layer.
        settle(function, true, true, &NoCallees);
        assert!(function.explicit_returns);

        settle(function, false, true, &NoCallees);
        assert!(!function.explicit_returns);
        assert_eq!(shown(function, bare), None);
        assert_eq!(shown(function, set), Some(five));
    }

    /// A function whose returns all show a value, or all show none, is not
    /// one the layer changes: the second stays `void`.
    #[test]
    fn returns_that_agree_are_left_alone() {
        let (mut sketch, rax, entry) = sketch();
        let one = ret(&mut sketch, rax, entry);
        let two = ret(&mut sketch, rax, entry);
        assert!(!mixed(&sketch.function, true));
        settle(&mut sketch.function, true, true, &NoCallees);
        assert!(!sketch.function.explicit_returns);
        assert_eq!(shown(&sketch.function, one), None);
        assert_eq!(shown(&sketch.function, two), None);

        let (mut sketch, rax, _) = self::sketch();
        let five = sketch.k(5, 64);
        let six = sketch.k(6, 64);
        ret(&mut sketch, rax, five);
        ret(&mut sketch, rax, six);
        assert!(!mixed(&sketch.function, true));
        settle(&mut sketch.function, true, true, &NoCallees);
        assert!(!sketch.function.explicit_returns);
    }

    /// One return alone, whose register some path sets and another leaves,
    /// shows nothing with the layer or without it.
    #[test]
    fn a_single_return_is_left_alone() {
        let (mut sketch, rax, entry) = sketch();
        let five = sketch.k(5, 64);
        let block = sketch.block();
        let join = sketch.op(
            Op::Phi {
                var: rax,
                inputs: vec![(0, entry), (0, five)].into(),
            },
            64,
        );
        sketch.function.blocks[block as usize].term = Terminator::Return {
            values: vec![(RetLoc::Integer(rax), join)],
            target: None,
            stack_pop_bytes: 0,
        };
        assert!(!mixed(&sketch.function, true));
        settle(&mut sketch.function, true, true, &NoCallees);
        assert!(!sketch.function.explicit_returns);
        assert_eq!(shown(&sketch.function, block), None);
    }

    /// An unknown in the register is shown as the unknown, a join of the
    /// entry value and a value as the join. The unknown names no entry
    /// register; the join names the one a path reaches it with.
    #[test]
    fn an_unknown_and_a_join_are_shown_as_they_are() {
        let (mut sketch, rax, entry) = sketch();
        let five = sketch.k(5, 64);
        let set = ret(&mut sketch, rax, five);
        let block = sketch.block();
        let cause = sketch.function.blocks[block as usize].first_insn;
        let unknown = sketch.op(Op::Unknown { var: rax, cause }, 64);
        sketch.function.blocks[block as usize].term = Terminator::Return {
            values: vec![(RetLoc::Integer(rax), unknown)],
            target: None,
            stack_pop_bytes: 0,
        };
        let joined = sketch.block();
        let join = sketch.op(
            Op::Phi {
                var: rax,
                inputs: vec![(0, entry), (0, five)].into(),
            },
            64,
        );
        sketch.function.blocks[joined as usize].term = Terminator::Return {
            values: vec![(RetLoc::Integer(rax), join)],
            target: None,
            stack_pop_bytes: 0,
        };
        let function = &mut sketch.function;
        assert!(mixed(function, true));
        assert_eq!(shown(function, block), None);
        assert_eq!(shown(function, joined), None);
        settle(function, true, true, &NoCallees);
        assert_eq!(shown(function, set), Some(five));
        assert_eq!(shown(function, block), Some(unknown));
        assert_eq!(shown(function, joined), Some(join));
        for at in [set, block] {
            assert_eq!(
                emit::returned_entry_register(function, values(function, at)),
                None
            );
        }
        assert_eq!(
            emit::returned_entry_register(function, values(function, joined)),
            Some((rax, true))
        );
    }

    /// A return that observes no integer return register has nothing to
    /// state: it does not make the function one of the layer's, and the
    /// layer shows nothing there.
    #[test]
    fn a_return_without_the_register_states_nothing() {
        let (mut sketch, rax, _) = sketch();
        let five = sketch.k(5, 64);
        ret(&mut sketch, rax, five);
        let empty = sketch.block();
        sketch.function.blocks[empty as usize].term = Terminator::Return {
            values: Vec::new(),
            target: None,
            stack_pop_bytes: 0,
        };
        assert!(!mixed(&sketch.function, true));
        sketch.function.explicit_returns = true;
        assert_eq!(shown(&sketch.function, empty), None);
    }

    /// The mark is written only where it is set, so a function of an
    /// earlier profile serializes as it did, and a marked one reads back.
    #[test]
    fn the_mark_is_serialized_only_when_set() {
        let (mut sketch, rax, entry) = sketch();
        ret(&mut sketch, rax, entry);
        let five = sketch.k(5, 64);
        ret(&mut sketch, rax, five);
        let plain = serde_json::to_string(&sketch.function).unwrap();
        assert!(!plain.contains("explicit_returns"));
        let read: Function = serde_json::from_str(&plain).unwrap();
        assert!(!read.explicit_returns);
        settle(&mut sketch.function, true, true, &NoCallees);
        let marked = serde_json::to_string(&sketch.function).unwrap();
        assert!(marked.contains("\"explicit_returns\":true"));
        assert!(marked.contains("\"explicit_entry_returns\":true"));
        let read: Function = serde_json::from_str(&marked).unwrap();
        assert!(read.explicit_returns && read.explicit_entry_returns);
        settle(&mut sketch.function, false, true, &NoCallees);
        assert_eq!(serde_json::to_string(&sketch.function).unwrap(), plain);
    }

    /// Where the return register is no argument register (RAX), a return
    /// that leaves it as the function received it, alone or joined with a
    /// value, stays `return;`: no caller set that value. An unknown is
    /// still stated, and a function whose only such returns hold the
    /// entry value is not one the layer changes.
    #[test]
    fn the_entry_value_of_a_register_that_is_no_argument_is_not_stated() {
        let (mut sketch, rax, entry) = sketch();
        let bare = ret(&mut sketch, rax, entry);
        let five = sketch.k(5, 64);
        let set = ret(&mut sketch, rax, five);
        assert!(mixed(&sketch.function, true));
        assert!(!mixed(&sketch.function, false));
        settle(&mut sketch.function, true, false, &NoCallees);
        assert!(!sketch.function.explicit_returns);
        assert!(!sketch.function.explicit_entry_returns);
        assert_eq!(shown(&sketch.function, bare), None);
        assert_eq!(shown(&sketch.function, set), Some(five));

        // With an unknown at a third return the function is the layer's:
        // the unknown is stated, the entry value and its join are not.
        let block = sketch.block();
        let cause = sketch.function.blocks[block as usize].first_insn;
        let unknown = sketch.op(Op::Unknown { var: rax, cause }, 64);
        sketch.function.blocks[block as usize].term = Terminator::Return {
            values: vec![(RetLoc::Integer(rax), unknown)],
            target: None,
            stack_pop_bytes: 0,
        };
        let joined = sketch.block();
        let join = sketch.op(
            Op::Phi {
                var: rax,
                inputs: vec![(0, entry), (0, five)].into(),
            },
            64,
        );
        sketch.function.blocks[joined as usize].term = Terminator::Return {
            values: vec![(RetLoc::Integer(rax), join)],
            target: None,
            stack_pop_bytes: 0,
        };
        let function = &mut sketch.function;
        assert!(mixed(function, false));
        settle(function, true, false, &NoCallees);
        assert!(function.explicit_returns);
        assert!(!function.explicit_entry_returns);
        assert_eq!(shown(function, set), Some(five));
        assert_eq!(shown(function, block), Some(unknown));
        assert_eq!(shown(function, bare), None);
        assert_eq!(shown(function, joined), None);
        for at in [set, block, bare, joined] {
            assert_eq!(
                emit::returned_entry_register(function, values(function, at)),
                None
            );
        }
        // The same returns where the register is an argument register.
        settle(function, true, true, &NoCallees);
        assert!(function.explicit_entry_returns);
        assert_eq!(shown(function, bare), Some(entry));
        assert_eq!(shown(function, joined), Some(join));
        assert_eq!(shown(function, block), Some(unknown));
        // A join that a path reaches with the entry value says so.
        assert_eq!(
            emit::returned_entry_register(function, values(function, bare)),
            Some((rax, false))
        );
        assert_eq!(
            emit::returned_entry_register(function, values(function, joined)),
            Some((rax, true))
        );
        for at in [set, block] {
            assert_eq!(
                emit::returned_entry_register(function, values(function, at)),
                None
            );
        }
    }

    /// What a callee declared without a result left in the register is an
    /// unknown no one set: a return it reaches, alone or joined, stays
    /// `return;` under the layer, whether or not the register is an
    /// argument register, and a function with no other bare return is not
    /// the layer's. Any other unknown is stated.
    #[test]
    fn a_void_callees_leftover_is_not_stated() {
        for entry in [false, true] {
            let (mut sketch, rax, _) = sketch();
            let five = sketch.k(5, 64);
            let set = ret(&mut sketch, rax, five);
            let block = sketch.block();
            let cause = sketch.function.blocks[block as usize].first_insn;
            let leftover = sketch.op(Op::Unknown { var: rax, cause }, 64);
            let left = ret(&mut sketch, rax, leftover);
            let join = sketch.op(
                Op::Phi {
                    var: rax,
                    inputs: vec![(0, leftover), (0, five)].into(),
                },
                64,
            );
            let joined = ret(&mut sketch, rax, join);
            let function = &mut sketch.function;
            // Not listed, it is an unknown like any other.
            assert!(mixed(function, entry));
            settle(function, true, entry, &NoCallees);
            assert!(function.explicit_returns);
            assert_eq!(shown(function, left), Some(leftover));
            assert_eq!(shown(function, joined), Some(join));

            function.void_leftovers.push(cause);
            settle(function, false, false, &NoCallees);
            assert!(!mixed(function, entry));
            settle(function, true, entry, &NoCallees);
            assert!(!function.explicit_returns);
            assert_eq!(shown(function, left), None);
            assert_eq!(shown(function, joined), None);
            assert_eq!(shown(function, set), Some(five));

            // Beside a return of another unknown the function is the
            // layer's, and the leftover still is not stated.
            let other = sketch.block();
            let other_cause = sketch.function.blocks[other as usize].first_insn;
            assert_ne!(cause, other_cause);
            let unknown = sketch.op(
                Op::Unknown {
                    var: rax,
                    cause: other_cause,
                },
                64,
            );
            let lost = ret(&mut sketch, rax, unknown);
            let function = &mut sketch.function;
            settle(function, true, entry, &NoCallees);
            assert!(function.explicit_returns);
            assert_eq!(shown(function, lost), Some(unknown));
            assert_eq!(shown(function, left), None);
            assert_eq!(shown(function, joined), None);
        }
    }
}
