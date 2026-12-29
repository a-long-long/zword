//! The floats-and-saves layer (`PassSet::FLOATS_AND_SAVES`,
//! docs/pseudocode-semantics.md "Floating-point calls and frame saves").
//!
//! - System V AMD64 floating-point arguments. The convention numbers its
//!   XMM argument registers by value class, not by argument position, so
//!   the recovery before the layer showed no XMM argument at a call and the
//!   function stayed partial for it. Under the layer the builder lists the
//!   XMM registers that hold a value the text does not show otherwise at a
//!   call (`xmm_results::Sites`), and call recovery shows them after the
//!   integer arguments where the callee's evidence says it takes them: a
//!   declared prototype, or the callee's own reads of XMM0-XMM7
//!   (`CalleeSource::float_argument_reads`). See
//!   `calls::sysv_float_arguments`.
//! - Alignment pushes. An x86-64 compiler realigns the stack with a push of
//!   a register it does not save (`push rax`), and drops the slot again by
//!   a pop into a dead register or by `add rsp, 8`. The push stored the
//!   register's entry value to a slot nothing reads, which printed as
//!   `local_18 = rax;`. A push of a register the convention does not
//!   preserve, in the entry block, whose slot nothing printed reads, whose
//!   address the function does not let go of and whose value no call takes
//!   as a stack argument, is hidden as a save is
//!   (`emit::hide_saves`), and the text says so. Where the pop that drops
//!   the slot is into the integer return register (`pop rax` before a
//!   `ret`), the return observes the register's own entry value, which is
//!   no result ([`restore_popped_returns`]).
//! - Microsoft x64 saves of XMM6-XMM15. The convention preserves the low
//!   128 bits of these registers; a prologue stores their entry values to
//!   the frame and the epilogue loads them back. Such a store, in the entry
//!   block, of the whole register, to a slot nothing printed reads and
//!   whose address does not escape, is hidden as the saves of the integer
//!   preserved registers are, when the function's x64 unwind codes say the
//!   register is saved (`UWOP_SAVE_XMM128`, `CalleeSource::
//!   saved_vector_registers`) or the function has no unwind entry and loads
//!   the slot back whole.

use super::hir::{Function, Op, RetLoc, Terminator, ValueId};
use super::origin::InsnIx;
use crate::ir::{CallConvention, FunctionIr};
use crate::ssa::Variable;

/// The 64-bit general register a one-byte `push r64` (`50+r`, with
/// `41 50+r` for R8-R15) stores, from the instruction's bytes.
fn pushed_register(bytes: &str) -> Option<&'static str> {
    stack_register(bytes, 0x50)
}

/// The 64-bit general register of a one-byte `push r64` (`base` 0x50) or
/// `pop r64` (0x58), with the prefix `41` for R8-R15.
fn stack_register(bytes: &str, base: u8) -> Option<&'static str> {
    const LOW: [&str; 8] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
    const HIGH: [&str; 8] = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    let byte = |at: usize| u8::from_str_radix(bytes.get(at..at + 2)?, 16).ok();
    match bytes.len() {
        2 => {
            let opcode = byte(0)?;
            (base..=base + 7)
                .contains(&opcode)
                .then(|| LOW[usize::from(opcode - base)])
        }
        4 if byte(0)? == 0x41 => {
            let opcode = byte(2)?;
            (base..=base + 7)
                .contains(&opcode)
                .then(|| HIGH[usize::from(opcode - base)])
        }
        _ => None,
    }
}

/// The instructions of `function` (by index) that push a 64-bit general
/// register, with the register: the stores the layer may take for
/// alignment pushes. Only x86-64 code has them.
pub(crate) fn pushes(ir: &FunctionIr, function: &Function) -> Vec<(InsnIx, &'static str)> {
    (0..function.insns.len() as InsnIx)
        .filter_map(|index| Some((index, pushed_by(ir, function, index)?)))
        .collect()
}

/// The register the instruction `at` pushes, when it is a `push r64`.
pub(crate) fn pushed_by(ir: &FunctionIr, function: &Function, at: InsnIx) -> Option<&'static str> {
    short_instruction(ir, function, at).and_then(pushed_register)
}

/// The register the instruction `at` pops, when it is a `pop r64`.
pub(crate) fn popped_by(ir: &FunctionIr, function: &Function, at: InsnIx) -> Option<&'static str> {
    short_instruction(ir, function, at).and_then(|bytes| stack_register(bytes, 0x58))
}

/// The bytes of the instruction `at` if it is no longer than a `push r64` or
/// `pop r64`: one byte, or two with a REX prefix.
fn short_instruction<'a>(ir: &'a FunctionIr, function: &Function, at: InsnIx) -> Option<&'a str> {
    let insn = function.insns.get(at as usize)?;
    if insn.size > 2 {
        return None;
    }
    let block = ir.blocks.get(insn.ir_block as usize)?;
    let instruction = block.instructions.get(insn.ir_index as usize)?;
    (instruction.address == insn.address).then_some(instruction.bytes.as_str())
}

/// Whether `id` is the store of an alignment push: a push (one of
/// `pushes`) of a register the convention does not preserve, of that
/// register's entry value, in the entry block. What reads its slot is the
/// caller's to check.
pub(crate) fn alignment_push(
    function: &Function,
    id: ValueId,
    convention: CallConvention,
    pushes: &[(InsnIx, &'static str)],
) -> Option<String> {
    let Op::Store { v, .. } = function.value(id).op else {
        return None;
    };
    let Op::LiveIn(var) = function.value(v).op else {
        return None;
    };
    let Some(Variable::Register { root }) =
        function.vars.get(usize::from(var)).map(|var| &var.variable)
    else {
        return None;
    };
    if function.value(v).bits != 64
        || convention.preserves_register(root)
        || !function.blocks.first()?.body.contains(&id)
    {
        return None;
    }
    (push_of(function, id, pushes)? == root).then(|| root.clone())
}

/// The register that the instruction of `id` pushes, when it is one of `pushes`.
pub(crate) fn push_of(
    function: &Function,
    id: ValueId,
    pushes: &[(InsnIx, &'static str)],
) -> Option<&'static str> {
    let instruction = *function
        .origins
        .members(function.value(id).origin)
        .first()?;
    let push = pushes.iter().find(|&&(at, _)| at == instruction)?;
    Some(push.1)
}

/// The floats-and-saves layer: a return that observes, in the integer
/// return register, what a pop loaded from the slot of an alignment push
/// of that same register ([`alignment_push`]) observes the register's
/// entry value, which `summary::returned_value` takes for no result. The
/// slot must be written by that push alone and its address must not
/// escape; as for a hidden save, no access through another pointer is
/// assumed to reach it. Returns how many observations were changed.
pub(crate) fn restore_popped_returns(
    ir: &FunctionIr,
    function: &mut Function,
    convention: CallConvention,
) -> usize {
    if !matches!(
        convention,
        CallConvention::SysvAmd64 | CallConvention::MicrosoftX64
    ) {
        return 0;
    }
    let Some(sp) = function
        .vars
        .iter()
        .position(|var| matches!(&var.variable, Variable::Register { root } if root == "rsp"))
    else {
        return 0;
    };
    let sp = sp as super::hir::VarId;
    // Only a return that observes, in the integer return register, a
    // 64-bit load of a frame slot below the entry stack pointer asks for
    // the pushes.
    let observed: Vec<(usize, usize, ValueId)> = function
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(block, value)| match &value.term {
            Terminator::Return { values, .. } => values
                .iter()
                .enumerate()
                .filter_map(|(position, &(loc, value))| match loc {
                    RetLoc::Integer(var) if function.var_is(var, "rax") => {
                        let loaded = function.value(value);
                        let Op::Load { addr, .. } = loaded.op else {
                            return None;
                        };
                        (loaded.bits == 64
                            && super::calls::entry_stack_offset(function, addr, sp)
                                .is_some_and(|offset| offset < 0))
                        .then_some((block, position, value))
                    }
                    _ => None,
                })
                .collect::<Vec<_>>(),
            _ => Vec::new(),
        })
        .collect();
    if observed.is_empty() {
        return 0;
    }
    let pushes = pushes(ir, function);
    let frame = super::calls::Frame::new(function, sp);
    // The offsets every store of the function writes, by store.
    let stores: Vec<(ValueId, i64, i64)> = function
        .values
        .iter()
        .enumerate()
        .filter_map(|(id, value)| match value.op {
            Op::Store { addr, v, .. } => Some((
                id as ValueId,
                super::calls::entry_stack_offset(function, addr, sp)?,
                i64::from(function.value(v).bits.div_ceil(8)),
            )),
            _ => None,
        })
        .collect();
    let mut changed = 0;
    for (block, position, load) in observed {
        let Op::Load { addr, .. } = function.value(load).op else {
            continue;
        };
        let Some(offset) = super::calls::entry_stack_offset(function, addr, sp) else {
            continue;
        };
        if function.value(load).bits != 64 || frame.escapes(offset) {
            continue;
        }
        let writers: Vec<&(ValueId, i64, i64)> = stores
            .iter()
            .filter(|&&(_, at, bytes)| at < offset + 8 && offset < at + bytes)
            .collect();
        let &[&(store, at, 8)] = writers.as_slice() else {
            continue;
        };
        if at != offset {
            continue;
        }
        let Some(root) = alignment_push(function, store, convention, &pushes) else {
            continue;
        };
        if root != "rax" {
            continue;
        }
        let Op::Store { v, .. } = function.value(store).op else {
            continue;
        };
        if let Terminator::Return { values, .. } = &mut function.blocks[block].term {
            values[position].1 = v;
            changed += 1;
        }
    }
    changed
}

/// Whether the entry block of `function` stores the entry value of one of
/// XMM6-XMM15 whole: only then is the callee source asked what the unwind
/// codes save (`CalleeSource::saved_vector_registers`).
pub(crate) fn saves_vector_registers(function: &Function) -> bool {
    let Some(entry) = function.blocks.first() else {
        return false;
    };
    entry.body.iter().any(|&id| {
        let Op::Store { v, .. } = function.value(id).op else {
            return false;
        };
        let Op::LiveIn(var) = function.value(v).op else {
            return false;
        };
        function.value(v).bits == 128
            && matches!(
                function.vars.get(usize::from(var)).map(|var| &var.variable),
                Some(Variable::Register { root }) if root
                    .strip_prefix("xmm")
                    .and_then(|number| number.parse::<u8>().ok())
                    .is_some_and(|number| (6..16).contains(&number))
            )
    })
}

/// The floats-and-saves layer's places for System V AMD64 (`xmm_results::
/// sites_from` of `entries`): the XMM registers listed at a call or a jump
/// out of the function only where an instruction of the function wrote one
/// of them for it (`xmm_results::WRITTEN`). An entry value or an earlier
/// call's result alone is as often scratch the call hands on, and call
/// recovery asks the callee about a call only when the caller wrote one of
/// its XMM registers (`calls::sysv_float_arguments`): listing the others
/// would only make the builder keep values no text shows.
pub(crate) fn written_sites(entries: &[super::xmm_results::Hidden]) -> super::xmm_results::Sites {
    let mut sites = super::xmm_results::sites_from(entries);
    let written: std::collections::BTreeSet<u64> = entries
        .iter()
        .filter(|entry| {
            entry.kind == super::hir::IssueKind::FloatCallArgumentNotRendered
                && entry.origins & super::xmm_results::WRITTEN != 0
        })
        .map(|entry| entry.site)
        .collect();
    sites.arguments.retain(|site, _| written.contains(site));
    sites.spare.retain(|site, _| written.contains(site));
    sites
}
