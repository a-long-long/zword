//! The second integer return register (the pair-results layer,
//! `PassSet::PAIR_RESULTS`, docs/pseudocode-semantics.md "Pair results").
//!
//! The System V AMD64 and AAPCS64 conventions return a 16-byte aggregate
//! (a structure of two 8-byte integers, an `__int128`) in a register pair:
//! the low half in the integer return register (RAX, X0) and the high half
//! in the next (RDX, X1). The native pipeline observes only the first at a
//! return, so a value a function leaves in the second is dead to it: the
//! text drops it, and with it any parameter only it reads.
//!
//! This pass decides, from the lifted IR before construction, which returns
//! the second register reaches holding a value an instruction of the
//! function wrote: on some path from the entry, or from the last call, an
//! instruction writes it. A value the function received there and passes
//! on untouched is not such a value, and neither is what a call left there
//! (every call of these conventions may overwrite the register). Where one
//! return is reached with such a value, the builder observes the register
//! at every return of the function (`RetLoc::Second`), so each return shows
//! the pair whole.
//!
//! Whether that value is a result is decided by evidence, in this order:
//!
//! - the function's own prototype (`CalleeSource::prototype`): a `void` or
//!   scalar result of at most 8 bytes says no, an `__int128` says yes;
//! - every caller in the image overwrites the result registers before
//!   reading them (`CalleeSource::unread_result`, x86-64): no, unless an
//!   exported caller can hand RDX on (call-boundaries layer);
//! - what the callers do with the second register after the call
//!   (`CalleeSource::second_result`, [`SecondResult`]): a caller that reads
//!   it before writing it says yes; every caller overwriting it, with
//!   nothing else able to reach the entry, says no. Under semantic profile
//!   bit 67 (`PassSet::X1_PAST_BRANCHES`) an AArch64 caller that reads X1
//!   only past the conditional branches after its `bl`
//!   ([`SecondResult::ReadPastBranch`]) says yes where every return of the
//!   function holds an X1 the function wrote ([`every_return_written`]);
//!   the read alone may be of a join the path from the call does not use.
//!   Under semantic profile bit 72 (`PassSet::CALL_READS`) two more AArch64
//!   answers count. Where the straight code after a call reaches a direct
//!   call with X1 untouched ([`SecondResult::CallReaches`]), that call reads
//!   X1 when its callee takes two or more integer arguments by its
//!   prototype, or its register summary reads X1 ([`reads_second_argument`]):
//!   yes. Where the straight code after every call writes X1 before reading
//!   it, and nothing else can reach the entry ([`SecondResult::Overwritten`]:
//!   no other branch to it, no `adr` or `adrp` of its page, no pointer of the
//!   image to it, no export, not the entry point): no.
//!   Under semantic profile bit 92 (`PassSet::PAIR_RESULT_CALLS`) an x86-64
//!   call that a caller reaches with RDX untouched is no overwrite: RDX is
//!   the callee's third argument register
//!   ([`SecondResult::RdxReachesCalls`]). The straight code reaching a
//!   callee whose prototype takes three or more integer arguments says
//!   yes. Each reached callee proven not to read it (a prototype of fewer,
//!   not variadic; a body of the image that writes RDX or returns before
//!   reading it) leaves the answer the callers gave without the call.
//!   Anything else (a variadic callee, a call through a pointer, a body
//!   that reads RDX, which a variadic function's register save does too)
//!   says nothing either way.
//!
//! Where the evidence says no, nothing is observed and the text is the
//! text of the layer below. Where it says yes, every return shows the pair
//! (`return zw_pair(low, high);` in a function declared `uint128_t`) and
//! the function may be complete. Where nothing says either, only a value
//! made for the return alone is reported ([`unused_returns`]): no pair is
//! claimed, such a return shows the first register's value as before and
//! names the second's in a comment after it, the parameter it reads stays,
//! and the function is partial, with the reason that a value is left in
//! the register at the return and may be the second half of the result.
//! A temporary the function consumes changes nothing.
//! The function's own code is no evidence: a value computed and left in
//! the register is what a result looks like, and also what a temporary the
//! compiler did not need again looks like.

use std::collections::{BTreeSet, HashSet};

use serde::{Deserialize, Serialize};
use yaxpeax_arm::armv8::a64::{Instruction, Opcode, Operand};

use super::calls::{Callee, CalleeSource};
use super::hir::{Function, Issue, IssueKind, MAX_ISSUES, Op, RetLoc, Terminator, ValueId};
use super::protos::{self, DataModel, TypeKind};
use crate::image::Image;
use crate::ir::{CallConvention, Effect, FunctionIr, Location, Value};
use crate::ssa::{Read, Variable, effect_variables, simple_effect_variables};

/// A convention that returns a 16-byte aggregate in a register pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PairConvention {
    /// RAX, then RDX.
    SysVAmd64,
    /// X0, then X1.
    Aapcs64,
}

impl PairConvention {
    /// The pair convention a function's convention returns under. Go's
    /// register ABI returns its results by its own assignment, and the
    /// Microsoft x64 convention returns a 16-byte aggregate through memory.
    pub(crate) const fn of(convention: CallConvention) -> Option<Self> {
        match convention {
            CallConvention::SysvAmd64 => Some(Self::SysVAmd64),
            CallConvention::Aapcs64 => Some(Self::Aapcs64),
            _ => None,
        }
    }

    /// The register that holds the high half.
    pub(crate) const fn second_register(self) -> &'static str {
        match self {
            Self::SysVAmd64 => "rdx",
            Self::Aapcs64 => "x1",
        }
    }

    /// The registers that only ever carry an argument, never a result: the
    /// integer argument registers after the result registers' own.
    pub(crate) const fn argument_only_registers(self) -> &'static [&'static str] {
        match self {
            Self::SysVAmd64 => &["rdi", "rsi", "rcx", "r8", "r9"],
            Self::Aapcs64 => &["x2", "x3", "x4", "x5", "x6", "x7"],
        }
    }

    /// The issue of a function that leaves a value there unproven.
    pub(crate) const fn issue(self) -> IssueKind {
        match self {
            Self::SysVAmd64 => IssueKind::SecondResultInRdx,
            Self::Aapcs64 => IssueKind::SecondResultInX1,
        }
    }
}

/// What says whether the second register holds a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Evidence {
    /// A prototype or a caller says it does.
    Returned,
    /// Nothing says either.
    Unknown,
}

/// The plan of one function: where the second register is observed and
/// what the evidence says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Plan {
    pub convention: PairConvention,
    /// The returns the register reaches with a value the function wrote.
    pub written: BTreeSet<u64>,
    /// Every return of the function: where the builder observes it.
    pub returns: BTreeSet<u64>,
    pub evidence: Evidence,
}

/// The plan for a function of `convention`, or `None` where nothing is to
/// be shown: the convention returns no pair, no return is reached with a
/// value the function wrote, or the evidence says the register holds no
/// result. `call_boundaries`: the call-boundaries layer, under which the
/// callers of a function the image exports are not all in the image.
pub(crate) fn plan(
    ir: &FunctionIr,
    convention: CallConvention,
    callees: &dyn CalleeSource,
    call_boundaries: bool,
    x1_past_branches: bool,
    a64_gaps: bool,
    call_reads: bool,
    unread_view: super::return_uses::UnreadView,
) -> Option<Plan> {
    let convention = PairConvention::of(convention)?;
    let (written, returns) = written_returns(ir, convention);
    if written.is_empty() {
        return None;
    }
    let past_branches = x1_past_branches
        && convention == PairConvention::Aapcs64
        && every_return_written(ir, convention);
    let view = SecondResultView {
        // A forwarded value alone is no evidence of a pair. Only the
        // export check asks the index for the forwarding chain.
        call_boundaries: false,
        past_branches,
        extensions: a64_gaps,
        call_reads: call_reads && convention == PairConvention::Aapcs64,
        rdx_calls: unread_view.second_calls && convention == PairConvention::SysVAmd64,
    };
    let evidence = evidence(ir, callees, call_boundaries, view, unread_view)?;
    if evidence == Evidence::Returned {
        return Some(Plan {
            convention,
            written,
            returns,
            evidence,
        });
    }
    // Without evidence either way, only a value made for the return alone
    // is reported (see [`unused_returns`]); the register is observed at
    // those returns only.
    let unused = unused_returns(ir, convention);
    if unused.is_empty() {
        return None;
    }
    Some(Plan {
        convention,
        written: unused.clone(),
        returns: unused,
        evidence,
    })
}

/// What one instruction does with the second register, for
/// [`unused_returns`].
#[derive(Clone, Copy, Default)]
struct Use {
    /// It reads the register (a call reads it as an argument; an effect
    /// this pass cannot read may).
    reads: bool,
    /// It ends the value the register held (a call clobbers it).
    ends: bool,
    /// It writes the whole register with a value of its own, as the
    /// explicit destination of an ordinary instruction.
    defines: bool,
    /// It reads the flags (or may).
    flags_read: bool,
    /// It writes the flags.
    flags_written: bool,
}

/// The returns at which, on every path, the second register holds a value
/// an instruction of the function wrote and nothing read: the last write
/// before the return, whose only use is that return. A return where a
/// register that is only ever an argument holds such a value too is left
/// out (see the body). A value the function
/// computes into a caller-saved register and never reads is what a result
/// looks like; a temporary the function consumes (`shl rdx, 9; add rax,
/// rdx`), the value it received (passed through), what a call left there
/// (or kept, `callee_effects::keep_across_calls`), a write of part of the
/// register, an implicit output (`div`, `cqo`, a base register's
/// writeback) and a `pop` into the register, which only restores the stack
/// pointer whatever was pushed, are not. Nor is a value whose instruction
/// is there for the flags it sets, which something reads (`and edx, 0x40;
/// jne`): a compiler writes such a dead register rather than spend a
/// `test`. A call, a jump out of the function and an effect this pass
/// cannot read count as reads; a return does not.
pub(crate) fn unused_returns(ir: &FunctionIr, convention: PairConvention) -> BTreeSet<u64> {
    let mut found = unused_at_returns(ir, convention, convention.second_register());
    if found.is_empty() {
        return found;
    }
    // A function that also leaves such a value in a register that is only
    // ever an argument hands its caller an argument list for a call to
    // come, as the machine outliner's fragments do (`OUTLINED_FUNCTION_3`:
    // `mov x4, sp; mov x1, x2; mov w2, #0x10; ret`): what it leaves in the
    // second register is one of those arguments, not half of a result.
    for root in convention.argument_only_registers() {
        for address in unused_at_returns(ir, convention, root) {
            found.remove(&address);
        }
        if found.is_empty() {
            break;
        }
    }
    found
}

/// [`unused_returns`] for the register `root`.
fn unused_at_returns(ir: &FunctionIr, convention: PairConvention, root: &str) -> BTreeSet<u64> {
    let schema = ir.schema_version;
    // Every block's steps in one list: block `b`'s are `starts[b]..starts[b + 1]`.
    let mut starts = Vec::with_capacity(ir.blocks.len() + 1);
    starts.push(0);
    for block in &ir.blocks {
        starts.push(starts[starts.len() - 1] + block.instructions.len());
    }
    let span = |position: usize| starts[position]..starts[position + 1];
    let all_uses: Vec<Use> = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .map(|instruction| instruction_use(instruction, schema, root, convention))
        .collect();
    let uses = |position: usize| &all_uses[span(position)];
    let index: std::collections::HashMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let returns_here =
        |block: &crate::ir::IrBlock| block.instructions.last().is_some_and(is_return);
    // Backward: whether some path from the end of each block reads the
    // register before anything ends it.
    let live_out_of = |live_in: &[bool], position: usize| {
        let block = &ir.blocks[position];
        let mut live = false;
        let mut leaves = block.successors.is_empty() && !returns_here(block);
        for successor in &block.successors {
            match index.get(successor) {
                Some(&next) => live |= live_in[next],
                None => leaves = true,
            }
        }
        live || leaves
    };
    let register_back = |live: bool, step: &Use| step.reads || (live && !step.ends);
    let flags_back = |live: bool, step: &Use| step.flags_read || (live && !step.flags_written);
    // Whether what each instruction leaves in the register (or in the
    // flags) is read after it; `None` when the liveness does not settle.
    let after = |step_back: &dyn Fn(bool, &Use) -> bool| -> Option<Vec<bool>> {
        let mut live_in = vec![false; ir.blocks.len()];
        let mut settled = false;
        for _ in 0..MAX_PASSES {
            let mut changed = false;
            for position in (0..ir.blocks.len()).rev() {
                let live = uses(position)
                    .iter()
                    .rev()
                    .fold(live_out_of(&live_in, position), step_back);
                if live != live_in[position] {
                    live_in[position] = live;
                    changed = true;
                }
            }
            if !changed {
                settled = true;
                break;
            }
        }
        settled.then(|| {
            let mut after = vec![false; all_uses.len()];
            for position in 0..ir.blocks.len() {
                let mut live = live_out_of(&live_in, position);
                let block_after = &mut after[span(position)];
                for (at, step) in uses(position).iter().enumerate().rev() {
                    block_after[at] = live;
                    live = step_back(live, step);
                }
            }
            after
        })
    };
    let Some(live_after) = after(&register_back) else {
        return BTreeSet::new();
    };
    let Some(flags_after) = after(&flags_back) else {
        return BTreeSet::new();
    };
    // Forward: whether every path brings such a value (`Some(true)`).
    let out_of = |position: usize, state: bool| {
        uses(position)
            .iter()
            .zip(
                live_after[span(position)]
                    .iter()
                    .zip(&flags_after[span(position)]),
            )
            .fold(state, |state, (step, (&read_after, &flags_read_after))| {
                if step.defines {
                    !read_after && !(step.flags_written && flags_read_after)
                } else if step.ends {
                    false
                } else {
                    state
                }
            })
    };
    let mut state: Vec<Option<bool>> = vec![None; ir.blocks.len()];
    let mut work = Vec::new();
    if let Some(&first) = index.get(&ir.entry) {
        state[first] = Some(false);
        work.push(first);
    }
    while let Some(position) = work.pop() {
        let Some(here) = state[position] else {
            continue;
        };
        let out = out_of(position, here);
        for successor in &ir.blocks[position].successors {
            let Some(&next) = index.get(successor) else {
                continue;
            };
            let joined = match state[next] {
                None => out,
                Some(known) => known && out,
            };
            if state[next] != Some(joined) {
                state[next] = Some(joined);
                work.push(next);
            }
        }
    }
    ir.blocks
        .iter()
        .enumerate()
        .filter(|(position, block)| {
            returns_here(block) && state[*position].is_some_and(|here| out_of(*position, here))
        })
        .filter_map(|(_, block)| block.instructions.last().map(|last| last.address))
        .collect()
}

/// [`Use`] of one instruction.
fn instruction_use(
    instruction: &crate::ir::InstructionIr,
    schema: u32,
    root: &str,
    convention: PairConvention,
) -> Use {
    let mut found = Use::default();
    let mut written = false;
    let mut identity = false;
    for effect in &instruction.effects {
        match effect {
            // A call clobbers the flags too.
            Effect::Call { .. } | Effect::AbiCall { .. } => {
                found.reads = true;
                found.ends = true;
                found.flags_written = true;
            }
            Effect::Opaque { .. } => {
                found.reads = true;
                found.ends = true;
                found.flags_read = true;
            }
            Effect::BoundedOpaque { registers, .. } => {
                found.reads = true;
                found.flags_read = true;
                if registers.iter().any(|register| register == root) {
                    found.ends = true;
                }
            }
            _ if keeps(effect, root) => identity = true,
            _ => {
                let (mut reads, mut writes) = (false, false);
                let (mut flags_read, mut flags_written) = (false, false);
                let mut on_read = |variable: Read<'_>| {
                    reads |= names(&variable, root);
                    flags_read |= flags(&variable);
                };
                let mut on_write = |variable: Read<'_>| {
                    writes |= names(&variable, root);
                    flags_written |= flags(&variable);
                };
                let answered =
                    match simple_effect_variables(effect, schema, &mut on_read, &mut on_write) {
                        Some(answered) => answered,
                        None => match effect_variables(effect, schema) {
                            Some((read, write)) => {
                                for variable in read {
                                    on_read(Read::Variable(variable));
                                }
                                for variable in write {
                                    on_write(Read::Variable(variable));
                                }
                                true
                            }
                            None => false,
                        },
                    };
                if !answered {
                    found.reads = true;
                    found.ends = true;
                    found.flags_read = true;
                }
                found.reads |= reads;
                found.flags_read |= flags_read;
                found.flags_written |= flags_written;
                written |= writes;
            }
        }
    }
    if written {
        found.ends = true;
        // A write that also reads the register's other bits merges into
        // it: no value of its own unless the instruction names the whole
        // register as its destination (`xor rdx, rdi` reads and replaces).
        found.defines = !identity && explicit_destination(instruction, convention, root);
    }
    found
}

fn names(variable: &Read<'_>, root: &str) -> bool {
    match variable {
        Read::Root(name) => *name == root,
        Read::Variable(variable) => register_is(variable, root),
    }
}

/// Whether a variable is the flags (x86 RFLAGS, A64 NZCV).
fn flags(variable: &Read<'_>) -> bool {
    matches!(
        variable,
        Read::Variable(Variable::Flags) | Read::Variable(Variable::Nzcv)
    )
}

fn register_is(variable: &Variable, root: &str) -> bool {
    matches!(variable, Variable::Register { root: name } if name == root)
}

/// Whether the instruction names the whole second register as its own
/// destination: RDX or EDX as the first operand of an x86-64 instruction
/// other than `pop`; X1 or W1 as the destination of an A64 instruction
/// (both of a pair load), not as a base register written back.
fn explicit_destination(
    instruction: &crate::ir::InstructionIr,
    convention: PairConvention,
    root: &str,
) -> bool {
    let Some(bytes) = crate::ir::decode_hex(instruction.bytes.as_str()) else {
        return false;
    };
    match convention {
        PairConvention::SysVAmd64 => {
            use iced_x86::{Mnemonic, OpKind, Register};
            let whole = match root {
                "rdx" => [Register::RDX, Register::EDX],
                "rdi" => [Register::RDI, Register::EDI],
                "rsi" => [Register::RSI, Register::ESI],
                "rcx" => [Register::RCX, Register::ECX],
                "r8" => [Register::R8, Register::R8D],
                "r9" => [Register::R9, Register::R9D],
                _ => return false,
            };
            let decoded = crate::analysis::decode_x86(64, &bytes, instruction.address);
            !decoded.is_invalid()
                && decoded.mnemonic() != Mnemonic::Pop
                && decoded.op_count() > 0
                && decoded.op0_kind() == OpKind::Register
                && whole.contains(&decoded.op0_register())
        }
        PairConvention::Aapcs64 => {
            let Some(number) = root.strip_prefix('x').and_then(|n| n.parse::<u16>().ok()) else {
                return false;
            };
            let Ok(decoded) = crate::aarch64::decode(&bytes) else {
                return false;
            };
            let operands = &decoded.operands;
            let x1 = |operand: &Operand| {
                matches!(operand, Operand::Register(_, n) | Operand::RegisterOrSP(_, n)
                    if *n == number)
            };
            let written_back = operands.iter().any(|operand| {
                matches!(
                    operand,
                    Operand::RegPreIndex(n, _, true)
                        | Operand::RegPostIndex(n, _)
                        | Operand::RegPostIndexReg(n, _)
                    if *n == number
                )
            });
            let pair = matches!(
                decoded.opcode,
                Opcode::LDP | Opcode::LDPSW | Opcode::LDNP | Opcode::LDXP | Opcode::LDAXP
            );
            !written_back && (x1(&operands[0]) || (pair && x1(&operands[1])))
        }
    }
}

/// The returns the second register reaches, on some path, with a value an
/// instruction of the function wrote since the entry or the last call;
/// and every return. An effect whose variables are unknown changes
/// nothing: the function is partial for it already.
pub(crate) fn written_returns(
    ir: &FunctionIr,
    convention: PairConvention,
) -> (BTreeSet<u64>, BTreeSet<u64>) {
    let root = convention.second_register();
    let schema = ir.schema_version;
    // Per instruction: `Some(true)` writes the register, `Some(false)` is
    // a call, `None` neither. A block passes on what its last such
    // instruction says, or what it was entered with.
    let last_steps: Vec<Option<bool>> = ir
        .blocks
        .iter()
        .map(|block| {
            block
                .instructions
                .iter()
                .map(|instruction| {
                    let mut result = None;
                    for effect in &instruction.effects {
                        match effect {
                            Effect::Call { .. } | Effect::AbiCall { .. } => result = Some(false),
                            Effect::Opaque { .. } | Effect::BoundedOpaque { .. } => {}
                            // The register written with its own value: what
                            // a callee known to keep it leaves after the
                            // call (`callee_effects::keep_across_calls`).
                            // Its value is the one before the call.
                            _ if keeps(effect, root) => {
                                if result == Some(false) {
                                    result = None;
                                }
                            }
                            _ => {
                                if writes_root(effect, schema, root) {
                                    result = Some(true);
                                }
                            }
                        }
                    }
                    result
                })
                .fold(None, |last, step| step.or(last))
        })
        .collect();
    let index: std::collections::HashMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let mut entry_in = vec![false; ir.blocks.len()];
    let mut reached = vec![false; ir.blocks.len()];
    let mut work: Vec<usize> = Vec::new();
    if let Some(&first) = index.get(&ir.entry) {
        reached[first] = true;
        work.push(first);
    }
    let out_of = |block: usize, written: bool| last_steps[block].unwrap_or(written);
    while let Some(block) = work.pop() {
        let out = out_of(block, entry_in[block]);
        for successor in &ir.blocks[block].successors {
            let Some(&next) = index.get(successor) else {
                continue;
            };
            if !reached[next] || (out && !entry_in[next]) {
                reached[next] = true;
                entry_in[next] |= out;
                work.push(next);
            }
        }
    }
    let mut written = BTreeSet::new();
    let mut returns = BTreeSet::new();
    for (position, block) in ir.blocks.iter().enumerate() {
        let Some(last) = block.instructions.last() else {
            continue;
        };
        if !reached[position] || !is_return(last) {
            continue;
        }
        returns.insert(last.address);
        if out_of(position, entry_in[position]) {
            written.insert(last.address);
        }
    }
    (written, returns)
}

/// Whether every return of `ir` that the entry reaches holds, on every path
/// to it, a value of the second register an instruction of the function
/// wrote after its last call (a must-reach form of [`written_returns`]),
/// and there is such a return.
pub(crate) fn every_return_written(ir: &FunctionIr, convention: PairConvention) -> bool {
    let root = convention.second_register();
    let schema = ir.schema_version;
    let last_steps: Vec<Option<bool>> = ir
        .blocks
        .iter()
        .map(|block| {
            block
                .instructions
                .iter()
                .map(|instruction| {
                    let mut result = None;
                    for effect in &instruction.effects {
                        match effect {
                            Effect::Call { .. } | Effect::AbiCall { .. } => result = Some(false),
                            Effect::Opaque { .. } | Effect::BoundedOpaque { .. } => {}
                            _ if keeps(effect, root) => {
                                if result == Some(false) {
                                    result = None;
                                }
                            }
                            _ => {
                                if writes_root(effect, schema, root) {
                                    result = Some(true);
                                }
                            }
                        }
                    }
                    result
                })
                .fold(None, |last, step| step.or(last))
        })
        .collect();
    let index: std::collections::HashMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let Some(&first) = index.get(&ir.entry) else {
        return false;
    };
    // Reached blocks, and whether every path to a block's entry carries a
    // written value: the greatest fixed point from "written" everywhere but
    // the entry.
    let mut reached = vec![false; ir.blocks.len()];
    let mut entry_in = vec![true; ir.blocks.len()];
    entry_in[first] = false;
    reached[first] = true;
    let mut work = vec![first];
    while let Some(block) = work.pop() {
        let out = last_steps[block].unwrap_or(entry_in[block]);
        for successor in &ir.blocks[block].successors {
            let Some(&next) = index.get(successor) else {
                continue;
            };
            let met = if next == first {
                false
            } else {
                entry_in[next] && out
            };
            if !reached[next] || met != entry_in[next] {
                reached[next] = true;
                entry_in[next] = met;
                work.push(next);
            }
        }
    }
    let mut any = false;
    for (position, block) in ir.blocks.iter().enumerate() {
        let Some(last) = block.instructions.last() else {
            continue;
        };
        if !reached[position] || !is_return(last) {
            continue;
        }
        if !last_steps[position].unwrap_or(entry_in[position]) {
            return false;
        }
        any = true;
    }
    any
}

fn is_return(instruction: &crate::ir::InstructionIr) -> bool {
    instruction.effects.iter().any(|effect| {
        matches!(
            effect,
            Effect::Return { .. } | Effect::RegisterReturn { .. }
        )
    })
}

/// Whether one effect writes the whole register `root` with its own value.
fn keeps(effect: &Effect, root: &str) -> bool {
    let Effect::Write {
        destination: destination @ Location::Register { slice },
        value: Value::Read { location },
        zero_extend_upper,
    } = effect
    else {
        return false;
    };
    slice.root == root
        && **location == *destination
        && (slice.bits == slice.root_bits() || !*zero_extend_upper)
}

/// Whether one effect writes the register `root` (any part of it).
fn writes_root(effect: &Effect, schema: u32, root: &str) -> bool {
    let mut found = false;
    let mut on_write = |variable: Read<'_>| {
        found |= match variable {
            Read::Root(name) => name == root,
            Read::Variable(Variable::Register { root: name }) => name == root,
            Read::Variable(_) => false,
        };
    };
    match simple_effect_variables(effect, schema, &mut |_| {}, &mut on_write) {
        Some(_) => found,
        None => effect_variables(effect, schema).is_some_and(|(_, writes)| {
            writes.iter().any(
                |variable| matches!(variable, Variable::Register { root: name } if name == root),
            )
        }),
    }
}

/// What the evidence says (see the module documentation); `None` where it
/// says the register holds no result.
///
/// `view.past_branches`: a caller's read of the register past its
/// branches ([`SecondResult::ReadPastBranch`]) counts, as it does where
/// every return of the function holds a value of the register the
/// function wrote, under semantic profile bit 67. `view.extensions`: a read
/// by an instruction only the extension decoder classifies
/// ([`SecondResult::ReadThroughExtension`]) counts as the read it is, under
/// semantic profile bit 69. `view.rdx_calls`: an x86-64 call reached with
/// RDX untouched ([`SecondResult::RdxReachesCalls`]) is judged by what its
/// callee does with its third argument, under semantic profile bit 92;
/// `unread_view` is what the profile reads of the callers' unread-result
/// evidence.
fn evidence(
    ir: &FunctionIr,
    callees: &dyn CalleeSource,
    call_boundaries: bool,
    view: SecondResultView,
    unread_view: super::return_uses::UnreadView,
) -> Option<Evidence> {
    let entry = ir.entry;
    if let Some(prototype) = callees.prototype(&Callee::Address(entry))
        && let Some(row) = protos::by_row_id(protos::RowId(prototype.row))
        && !row.is_unprototyped()
    {
        let result = row.return_type();
        if result.is_void() {
            return None;
        }
        if let TypeKind::Int(kind) = result.resolved().kind()
            && kind.bytes(DataModel::Lp64) == 16
        {
            return Some(Evidence::Returned);
        }
        if result.size(DataModel::Lp64).is_some_and(|size| size <= 8) {
            return None;
        }
    }
    let own: HashSet<u64> = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .map(|instruction| instruction.address)
        .collect();
    let own_jumps = |jumps: &[u64]| jumps.iter().all(|jump| own.contains(jump));
    // The call-boundaries layer: callers outside the image may read what
    // an exported function leaves in either register.
    let outside = || call_boundaries && callees.exported_entry(entry);
    // Only `ReachedCalls::second` is read here.
    let unread_view = unread_view.without_float_calls();
    if super::return_uses::unread_result_for(callees, entry, unread_view).is_some_and(|unread| {
        own_jumps(&unread.jumps)
            // RDX that reaches a call is not known to be unread: the
            // second-register evidence below says what the callee does.
            && !(view.rdx_calls && unread.reached_calls.visible(unread_view).second)
            && !(call_boundaries
                && (super::return_uses::called_outside(callees, entry, &unread.handed_on)
                    || super::return_uses::rdx_forwarded_outside(callees, entry)))
    }) {
        return None;
    }
    match callees.second_result(entry, view).as_deref() {
        Some(SecondResult::Read { .. }) => Some(Evidence::Returned),
        Some(SecondResult::ReadPastBranch { .. }) if view.past_branches => Some(Evidence::Returned),
        Some(SecondResult::ReadThroughExtension { past_branch, .. })
            if view.extensions && (!past_branch || view.past_branches) =>
        {
            Some(Evidence::Returned)
        }
        Some(SecondResult::Unread { jumps, .. }) if own_jumps(jumps) && !outside() => None,
        Some(SecondResult::RdxReachesCalls {
            reached,
            unresolved,
            otherwise,
        }) if view.rdx_calls => {
            let mut unknown = *unresolved;
            for call in reached {
                match reads_third_argument(callees, call) {
                    // The compiler set every argument of the call, and it
                    // left RDX to the function's result.
                    Some(true) if call.straight => return Some(Evidence::Returned),
                    Some(true) | None => unknown = true,
                    Some(false) => {}
                }
            }
            match otherwise.as_deref() {
                Some(SecondResult::Unread { jumps, .. })
                    if !unknown && own_jumps(jumps) && !outside() =>
                {
                    None
                }
                _ => Some(Evidence::Unknown),
            }
        }
        Some(SecondResult::CallReaches { calls }) if view.call_reads => {
            if calls
                .iter()
                .any(|&(_, callee)| reads_second_argument(callees, callee))
            {
                Some(Evidence::Returned)
            } else {
                Some(Evidence::Unknown)
            }
        }
        Some(SecondResult::Overwritten { jumps, .. })
            if view.call_reads && own_jumps(jumps) && !outside() =>
        {
            None
        }
        _ => Some(Evidence::Unknown),
    }
}

/// `callees::objc_arc_runtime_prototype`'s reserved row.
const RESERVED_ARC_ROW: u32 = u32::MAX - 1;
/// `callees::darwin_runtime_prototype`'s reserved row.
const RESERVED_DARWIN_ROW: u32 = u32::MAX - 2;

/// Whether a direct call of `callee` reads X1 as an argument under AAPCS64:
/// the callee's prototype takes two or more integer register arguments
/// before any it cannot place (a structure, an array), or, with no
/// prototype, its register summary has it read X1 before writing it
/// (`CalleeSource::argument_reads`). A variadic callee's named
/// parameters count; the arm64 Darwin convention passes the rest on the
/// stack.
pub(crate) fn reads_second_argument(callees: &dyn CalleeSource, callee: u64) -> bool {
    if let Some(prototype) = callees.prototype(&Callee::Address(callee)) {
        // The reserved rows of the documented runtime contracts (the
        // Objective-C ARC entry points and the Darwin `libSystem` routines
        // of `callees`) count integer and pointer parameters only.
        if matches!(prototype.row, RESERVED_ARC_ROW | RESERVED_DARWIN_ROW) {
            return prototype.parameters >= 2;
        }
        let Some(row) =
            protos::by_row_id(protos::RowId(prototype.row)).filter(|row| !row.is_unprototyped())
        else {
            return false;
        };
        let mut integers = 0u32;
        for param in row.params() {
            match param.ty.resolved().kind() {
                TypeKind::Int(kind) => {
                    integers += if kind.bytes(DataModel::Lp64) == 16 {
                        2
                    } else {
                        1
                    };
                }
                TypeKind::Bool
                | TypeKind::Pointer { .. }
                | TypeKind::Enum(_)
                | TypeKind::Handle
                | TypeKind::VaList
                | TypeKind::Function(_) => integers += 1,
                TypeKind::Float(_) => {}
                _ => return false,
            }
            if integers >= 2 {
                return true;
            }
        }
        return false;
    }
    callees
        .argument_reads(callee, CallConvention::Aapcs64)
        .is_some_and(|mask| mask & 0b10 != 0)
}

/// Whether the call `reached` reads RDX as its third integer argument
/// under the System V AMD64 convention: `Some(true)` when the callee's
/// prototype takes three or more integer register arguments before any it
/// cannot place; `Some(false)` when the prototype takes fewer and is not
/// variadic, or, with no prototype, the callee is code of the image whose
/// body writes RDX, returns or traps before reading it
/// (`ReachedCall::reads`); `None` otherwise. A body that reads RDX is not
/// taken for a callee with a third argument: a variadic function saves
/// every argument register on entry.
pub(crate) fn reads_third_argument(
    callees: &dyn CalleeSource,
    reached: &ReachedCall,
) -> Option<bool> {
    let callee = if reached.slot {
        Callee::Slot(reached.callee)
    } else {
        Callee::Address(reached.callee)
    };
    if let Some(prototype) = callees.prototype(&callee) {
        if matches!(prototype.row, RESERVED_ARC_ROW | RESERVED_DARWIN_ROW) {
            return (prototype.parameters >= 3).then_some(true);
        }
        let row =
            protos::by_row_id(protos::RowId(prototype.row)).filter(|row| !row.is_unprototyped())?;
        let mut integers = 0u32;
        for param in row.params() {
            match param.ty.resolved().kind() {
                TypeKind::Int(kind) => {
                    integers += if kind.bytes(DataModel::Lp64) == 16 {
                        2
                    } else {
                        1
                    };
                }
                TypeKind::Bool
                | TypeKind::Pointer { .. }
                | TypeKind::Enum(_)
                | TypeKind::Handle
                | TypeKind::VaList
                | TypeKind::Function(_) => integers += 1,
                TypeKind::Float(_) => {}
                // An aggregate may take registers or none.
                _ => return None,
            }
            if integers >= 3 {
                return Some(true);
            }
        }
        return (!row.is_variadic()).then_some(false);
    }
    match reached.reads {
        Some(false) => Some(false),
        _ => None,
    }
}

/// Which [`SecondResult`] answers a profile reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SecondResultView {
    /// The RDX forwarding check for [`SecondResult::Forwarded`] (bit 52).
    pub call_boundaries: bool,
    /// [`SecondResult::ReadPastBranch`] (semantic profile bit 67, where
    /// every return of the function holds an X1 it wrote).
    pub past_branches: bool,
    /// [`SecondResult::ReadThroughExtension`] (semantic profile bit 69).
    pub extensions: bool,
    /// [`SecondResult::CallReaches`] and [`SecondResult::Overwritten`]
    /// (semantic profile bit 72).
    pub call_reads: bool,
    /// [`SecondResult::RdxReachesCalls`] (semantic profile bit 92); a
    /// profile without it is given the answer that takes each reached call
    /// for an overwrite, as before.
    pub rdx_calls: bool,
}

/// What a callee source answers for `second_result`: `answer`, but no
/// [`SecondResult::Forwarded`] without `view.call_boundaries` (bit 52), no
/// [`SecondResult::ReadPastBranch`] without `view.past_branches` (semantic
/// profile bit 67) and no [`SecondResult::ReadThroughExtension`] without
/// `view.extensions` (bit 69), and no [`SecondResult::CallReaches`] or
/// [`SecondResult::Overwritten`] without `view.call_reads` (bit 72), so a
/// profile before the bit reads, and records, what it read before the
/// answer existed. A [`SecondResult::RdxReachesCalls`] without
/// `view.rdx_calls` (bit 92) is the answer it wraps, seen by the same
/// rules.
pub(crate) fn visible_second_result(
    answer: Option<std::sync::Arc<SecondResult>>,
    view: SecondResultView,
) -> Option<std::sync::Arc<SecondResult>> {
    let answer = match answer.as_deref() {
        Some(SecondResult::RdxReachesCalls { otherwise, .. }) if !view.rdx_calls => otherwise
            .as_deref()
            .map(|inner| std::sync::Arc::new(inner.clone())),
        _ => answer,
    };
    answer.filter(|answer| match **answer {
        SecondResult::Forwarded { .. } => view.call_boundaries,
        SecondResult::ReadPastBranch { .. } => view.past_branches,
        SecondResult::ReadThroughExtension { .. } => view.extensions,
        SecondResult::CallReaches { .. } | SecondResult::Overwritten { .. } => view.call_reads,
        _ => true,
    })
}

/// Makes a built function partial where the pair it shows is not proven:
/// the evidence does not say the register holds a result, or a return
/// shows no integer value beside it, shows a floating-point value instead,
/// or a value of the register no instruction of the function made (what a
/// call left there). Each return the register reaches with a value the
/// function wrote gets the issue.
pub(crate) fn settle(function: &mut Function, plan: &Plan) {
    // A function that leaves nothing in its first register (it never names
    // it) hands its callers a register, as a machine outliner's fragment
    // hands on an argument, but returns no pair: nothing is claimed.
    let first_anywhere = function.blocks.iter().any(|block| {
        matches!(&block.term, Terminator::Return { values, .. }
            if values.iter().any(|(loc, _)| matches!(loc, RetLoc::Integer(_))))
    });
    if !first_anywhere {
        for block in &mut function.blocks {
            if let Terminator::Return { values, .. } = &mut block.term {
                values.retain(|(loc, _)| !matches!(loc, RetLoc::Second(_)));
            }
        }
        return;
    }
    let mut proven = plan.evidence == Evidence::Returned;
    for block in &function.blocks {
        let Terminator::Return { values, .. } = &block.term else {
            continue;
        };
        let Some(&(_, high)) = values
            .iter()
            .find(|(loc, _)| matches!(loc, RetLoc::Second(_)))
        else {
            proven = false;
            continue;
        };
        if super::emit::pair_returned(function, values).is_none()
            || unknown_on_a_path(function, high)
        {
            proven = false;
        }
    }
    if proven {
        return;
    }
    // No pair is claimed: only a return the register reaches with a value
    // the function wrote names it. At any other the register holds what
    // the function received or what a call left, which is no value of the
    // function's own. Nor is a value some path brings from a call named:
    // the text would read an unknown to show it, which a reader of the
    // text cannot run past.
    let mut shown = Vec::with_capacity(function.blocks.len());
    let mut named = BTreeSet::new();
    for block in &function.blocks {
        let Terminator::Return { values, .. } = &block.term else {
            shown.push(true);
            continue;
        };
        let last = (block.first_insn + block.insn_count).checked_sub(1);
        let address = last
            .and_then(|last| function.insns.get(last as usize))
            .map(|insn| insn.address)
            .filter(|address| plan.written.contains(address));
        let known = values.iter().all(|&(loc, value)| {
            !matches!(loc, RetLoc::Second(_)) || !unknown_on_a_path(function, value)
        });
        let second = values
            .iter()
            .any(|(loc, _)| matches!(loc, RetLoc::Second(_)));
        // Without evidence, the first register must hold a value the
        // function made too: with what it received there, or nothing it
        // returns, there is no result the second could be half of.
        let first = plan.evidence == Evidence::Returned
            || values.iter().any(|&(loc, value)| {
                matches!(loc, RetLoc::Integer(var)
                    if super::summary::returned_value(function, var, value))
            });
        if let Some(address) = address
            && known
            && second
            && first
        {
            named.insert(address);
        }
        shown.push(address.is_some() && known && first);
    }
    for (block, shown) in function.blocks.iter_mut().zip(shown) {
        if let Terminator::Return { values, .. } = &mut block.term
            && !shown
        {
            values.retain(|(loc, _)| !matches!(loc, RetLoc::Second(_)));
        }
    }
    // Without evidence, a function is partial for this reason only where a
    // return names the value: one the construction found otherwise than
    // [`unused_returns`] did (an unknown on some path) is left as it was.
    let addresses = if plan.evidence == Evidence::Unknown {
        named
    } else {
        plan.written.clone()
    };
    let kind = plan.convention.issue();
    for &address in &addresses {
        let issue = Issue {
            kind,
            address: Some(address),
        };
        if function.issues.contains(&issue) {
            continue;
        }
        if function.issues.len() < MAX_ISSUES {
            function.issues.push(issue);
        } else if function.issues.iter().any(|issue| issue.kind == kind) {
            function.omitted_issues += 1;
        } else {
            // The printer reads the issue to tell a proven pair from one
            // that is not (`emit::pair_proven`): one is kept, in place of
            // the last other issue.
            function.issues.pop();
            function.issues.push(issue);
            function.omitted_issues += 1;
        }
    }
    function
        .issues
        .sort_by_key(|issue| (issue.kind, issue.address));
}

/// After the layers that leave a return no value (`readable_declarations`'
/// void callee leftovers, the return-types layer): a return that shows no
/// first value shows no second either, and without evidence the function
/// is no longer partial for a second register it does not name.
pub(crate) fn unsettle(function: &mut Function, plan: &Plan) {
    if plan.evidence != Evidence::Unknown {
        return;
    }
    let mut named = BTreeSet::new();
    let mut changed = false;
    for block in &mut function.blocks {
        let Terminator::Return { values, .. } = &mut block.term else {
            continue;
        };
        let second = values
            .iter()
            .any(|(loc, _)| matches!(loc, RetLoc::Second(_)));
        if !second {
            continue;
        }
        let first = values
            .iter()
            .any(|(loc, _)| matches!(loc, RetLoc::Integer(_)));
        if first {
            let last = (block.first_insn + block.insn_count).checked_sub(1);
            if let Some(insn) = last.and_then(|last| function.insns.get(last as usize)) {
                named.insert(insn.address);
            }
        } else {
            values.retain(|(loc, _)| !matches!(loc, RetLoc::Second(_)));
            changed = true;
        }
    }
    let kind = plan.convention.issue();
    let before = function.issues.len();
    function.issues.retain(|issue| {
        issue.kind != kind
            || issue
                .address
                .is_some_and(|address| named.contains(&address))
    });
    if function.issues.len() == before && !changed {
        return;
    }
    function.recount();
    // The status as simplification derives it, which the issue alone may
    // have made partial.
    let partial = !function.issues.is_empty()
        || function.unknown_count() > 0
        || function.blocks.iter().any(|block| {
            matches!(
                block.term,
                Terminator::Unrecovered { .. } | Terminator::IndirectJump { .. }
            )
        });
    if function.status == super::hir::Status::Partial && !partial {
        function.status = super::hir::Status::Complete;
    }
}

/// Whether some path brings to `value`, through joins, an unknown or what
/// a call left in a register after its first result: a call's further
/// result (`call_results::name_extra_results`, printed `__result_rdx()`),
/// which a reader of the text cannot run past either.
fn unknown_on_a_path(function: &Function, value: ValueId) -> bool {
    let mut seen: Vec<ValueId> = Vec::new();
    let mut work = vec![(value, 0u8)];
    while let Some((id, depth)) = work.pop() {
        if seen.contains(&id) {
            continue;
        }
        seen.push(id);
        match &function.value(id).op {
            Op::Unknown { .. } => return true,
            Op::CallResult { loc, .. }
                if !matches!(loc, RetLoc::Integer(_) | RetLoc::Memory(_)) =>
            {
                return true;
            }
            Op::Phi { inputs, .. } => {
                if depth >= 8 || seen.len() >= 64 {
                    return true;
                }
                work.extend(inputs.iter().map(|&(_, input)| (input, depth + 1)));
            }
            _ => {}
        }
    }
    false
}

/// What the callers in the image do with the second integer return
/// register after a call of a function (`CalleeSource::second_result`).
/// Only direct calls are seen; a byte sequence that only looks like a call
/// is followed as one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecondResult {
    /// The code after the call at `call` reads the register before writing
    /// it, on some path: the register holds a value the caller uses, which
    /// under the convention only the callee's result can be.
    Read { call: u64 },
    /// A return in each listed caller can forward RDX from the call,
    /// independently of RAX. This is no proof of a read. An exported
    /// caller can have readers outside the image (x86-64, bit 52).
    Forwarded { callers: Vec<u64> },
    /// No call's straight code reads the register, but the code after the
    /// call at `call`, followed past the conditional branches on their
    /// fall-through path, reads it before writing it (AArch64 only). The
    /// read may be of a join the path from the call does not use, so it
    /// counts only with proof from the function itself (semantic profile
    /// bit 67, `every_return_written`).
    ReadPastBranch { call: u64 },
    /// No call's code reads the register as the vendored decoder reads it,
    /// but the code after the call at `call` reads it where the extension
    /// decoder (`crate::aarch64_ext`) classifies an instruction the vendored
    /// decoder rejects (FEAT_CPA's `addpt`, `subpt`, `maddpt`, `msubpt`, and
    /// the FEAT_CSSC `smax`/`umin`/`abs`/`cnt`/`ctz` group); `past_branch`
    /// as for [`SecondResult::ReadPastBranch`]. Seen only under semantic
    /// profile bit 69 (AArch64 only).
    ReadThroughExtension { call: u64, past_branch: bool },
    /// No call's code reads X1 as the answers above say, but the straight
    /// code after each call listed, `(call, callee)`, reaches a direct call
    /// (`bl`) of `callee` before anything names X1: that call is handed the
    /// callee's X1 as its second integer argument, which it reads when
    /// [`reads_second_argument`] says so (AArch64 only; at most
    /// [`MAX_REACHED_CALLS`] calls). Seen only under semantic profile bit 72.
    CallReaches { calls: Vec<(u64, u64)> },
    /// The straight code after every call (`bl`) writes X1 before anything
    /// reads it, and nothing else may reach the entry: `jumps` are the only
    /// other branches to it, no `adr` names it and no `adrp` its page
    /// ([`A64Callers`]), and no pointer, relative offset, export or entry
    /// point of the image names it (`A64Taken`, Mach-O only). Seen only
    /// under semantic profile bit 72.
    Overwritten { calls: Vec<u64>, jumps: Vec<u64> },
    /// Every call site overwrites the register on every path before
    /// reading it, and nothing else may reach the entry (x86-64 only, from
    /// the same address evidence as `return_uses::UnreadResult`).
    Unread { calls: Vec<u64>, jumps: Vec<u64> },
    /// No caller's code reads RDX as [`SecondResult::Read`] says, but the
    /// code after some call of the function reaches the calls `reached`
    /// (at most [`MAX_REACHED_CALLS`]) before anything writes RDX: each is
    /// handed what the function left there as its third integer argument
    /// (x86-64 only). `unresolved`: so is a call through a register or a
    /// computed address, or more calls than are listed. `otherwise` is the
    /// answer that takes each of those calls for an overwrite of RDX
    /// ([`SecondResult::Unread`], [`SecondResult::Forwarded`] or none),
    /// which is what a profile before semantic bit 92 is given.
    RdxReachesCalls {
        reached: Vec<ReachedCall>,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        unresolved: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        otherwise: Option<Box<SecondResult>>,
    },
}

/// A call that the code after a call of a function reaches while RDX is
/// as that function left it ([`SecondResult::RdxReachesCalls`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReachedCall {
    /// The call of the function.
    pub call: u64,
    /// The reached call's target, or the slot `call [rip + slot]` loads it
    /// from when `slot` is set.
    pub callee: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub slot: bool,
    /// Every path from `call` runs the same instructions up to the reached
    /// call: no transfer of control lies between.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub straight: bool,
    /// For a callee that is code of the image: whether its body reads RDX
    /// as it found it (`return_uses::CallerIndex::callee_reads_rdx`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reads: Option<bool>,
}

/// The direct calls (`bl`) of one AArch64 image, read once from its bytes,
/// for [`SecondResult::Read`] evidence. No address that may be taken is
/// read, so this index never says [`SecondResult::Unread`].
///
/// Every callee's answer is settled while the index is built, and the code
/// is not kept: the bytes are read in pieces of [`PIECE_BYTES`] twice, once
/// to count each callee's calls and once to follow the code after the calls
/// of each callee with few enough of them. What is kept is one row for each
/// callee some caller of which reads X1 after the call.
#[derive(Debug, Default)]
#[allow(clippy::type_complexity)]
pub struct A64Callers {
    /// `(target, call)` of each callee with at most
    /// [`super::return_uses::MAX_CALL_SITES`] calls, the code after one of
    /// which reads X1 before writing it: the first such call, by the
    /// address after it. Sorted by target.
    reading: Vec<(u64, u64)>,
    /// `(target, call)` as `reading`, of each callee with no call in it
    /// whose code after a call reads X1 past the conditional branches after
    /// it, on their fall-through path, before writing it.
    reading_past_branch: Vec<(u64, u64)>,
    /// `(target, call, past_branch)` of each callee with no row in either
    /// list above, the code after one of whose calls reads X1 where the
    /// extension decoder classifies an instruction the vendored decoder
    /// rejects ([`SecondResult::ReadThroughExtension`]).
    reading_extension: Vec<(u64, u64, bool)>,
    /// `(target, calls)` of each callee with no row in the lists above,
    /// some of whose calls reach a direct call with X1 untouched
    /// ([`SecondResult::CallReaches`]): `(call, callee)` of at most
    /// [`MAX_REACHED_CALLS`] of them. Sorted by target.
    reaching_call: Vec<(u64, Box<[(u64, u64)]>)>,
    /// `(target, calls, jumps)` of each callee with no row in the lists
    /// above, the straight code after every call of which writes X1 before
    /// reading it, that no `adr` names and no `adrp` reaches the page of:
    /// its calls and the other direct branches to it
    /// ([`SecondResult::Overwritten`]). Sorted by target.
    overwritten: Vec<(u64, Box<[u64]>, Box<[u64]>)>,
}

/// Calls one [`SecondResult::CallReaches`] answer lists.
pub const MAX_REACHED_CALLS: usize = 8;

/// What the straight code after a call does first with X1
/// ([`Walker::x1_fate_after`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fate {
    /// An instruction writes the whole register before anything reads it.
    Written,
    /// A direct call (`bl`) of the target comes first.
    Call(u64),
    /// Anything else: a read, another transfer of control, an instruction
    /// the reading does not classify, a failed read, the bound.
    Other,
}

/// The target of a direct branch that is not a call at `at`: `b`, `b.cond`
/// (and `bc.cond`), `cbz`, `cbnz`, `tbz` and `tbnz`; `None` for any other
/// word.
fn branch_target(at: u64, word: u32) -> Option<u64> {
    let scaled = |bits: u32, width: u32| {
        let shift = 32 - width;
        i64::from(((bits << shift) as i32) >> shift) * 4
    };
    let offset = if word & 0xfc00_0000 == 0x1400_0000 {
        scaled(word & 0x03ff_ffff, 26)
    } else if word & 0xff00_0000 == 0x5400_0000 || word & 0x7e00_0000 == 0x3400_0000 {
        scaled((word >> 5) & 0x7_ffff, 19)
    } else if word & 0x7e00_0000 == 0x3600_0000 {
        scaled((word >> 5) & 0x3fff, 14)
    } else {
        return None;
    };
    Some(at.wrapping_add_signed(offset))
}

/// What an `adr` at `at` names, or the page an `adrp` there names, as
/// `(address, is_page)`; `None` for any other word.
fn address_formed(at: u64, word: u32) -> Option<(u64, bool)> {
    let page = match word & 0x9f00_0000 {
        0x1000_0000 => false,
        0x9000_0000 => true,
        _ => return None,
    };
    let immediate = ((word >> 5) & 0x7_ffff) << 2 | (word >> 29) & 3;
    let offset = i64::from(((immediate << 11) as i32) >> 11);
    Some(if page {
        ((at & !0xfff).wrapping_add_signed(offset << 12), true)
    } else {
        (at.wrapping_add_signed(offset), false)
    })
}

/// Executable bytes one index reads.
const MAX_CODE_BYTES: u64 = 256 << 20;
/// Bytes of one read of the code while an index is built.
const PIECE_BYTES: usize = 64 * 1024;
/// Passes over the blocks before the liveness of [`unused_returns`] gives
/// up its fixed point, and with it any return.
const MAX_PASSES: usize = 64;

/// Where an index reads executable bytes: the image, or bytes given.
trait Code {
    /// At most `buffer.len()` bytes at `address` of the executable segment
    /// `segment` (an index into the segments read, by start): the bytes
    /// read, or `None` where the read fails.
    fn read<'a>(&self, segment: usize, address: u64, buffer: &'a mut [u8]) -> Option<&'a [u8]>;
}

impl Code for Image {
    fn read<'a>(&self, _: usize, address: u64, buffer: &'a mut [u8]) -> Option<&'a [u8]> {
        // An image's bytes at an address are the same whichever of its
        // executable segments names it: they agree on their file backing.
        self.read_code_into(address, buffer).ok()
    }
}

/// Bytes given, by start address, ascending.
struct Given(Vec<(u64, Vec<u8>)>);

impl Code for Given {
    fn read<'a>(&self, segment: usize, address: u64, buffer: &'a mut [u8]) -> Option<&'a [u8]> {
        let (start, bytes) = self.0.get(segment)?;
        let offset = usize::try_from(address.checked_sub(*start)?).ok()?;
        let available = bytes.get(offset..)?;
        let length = available.len().min(buffer.len());
        buffer[..length].copy_from_slice(&available[..length]);
        Some(&buffer[..length])
    }
}

/// The 4-byte aligned words of one segment, from the pieces it is read in.
struct Words {
    start: u64,
    /// The bytes of a word the last piece ended inside of.
    carry: [u8; 4],
    carried: usize,
    /// The offset into the segment of the next byte.
    offset: u64,
}

impl Words {
    fn new(start: u64) -> Self {
        Self {
            start,
            carry: [0; 4],
            carried: 0,
            offset: 0,
        }
    }

    /// Feed the next piece: `each(address, word)` for every word it ends.
    fn feed(&mut self, piece: &[u8], mut each: impl FnMut(u64, u32)) {
        // A64 instructions are 4-byte aligned: the bytes before the first
        // aligned address are not read.
        let skip = self.start.wrapping_neg() % 4;
        let mut rest = piece;
        if self.offset < skip {
            let dropped = ((skip - self.offset) as usize).min(rest.len());
            rest = &rest[dropped..];
            self.offset += dropped as u64;
        }
        if self.carried > 0 {
            let take = (4 - self.carried).min(rest.len());
            self.carry[self.carried..self.carried + take].copy_from_slice(&rest[..take]);
            self.carried += take;
            self.offset += take as u64;
            rest = &rest[take..];
            if self.carried < 4 {
                return;
            }
            self.carried = 0;
            each(
                self.start.wrapping_add(self.offset - 4),
                u32::from_le_bytes(self.carry),
            );
        }
        let mut words = rest.chunks_exact(4);
        for word in &mut words {
            each(
                self.start.wrapping_add(self.offset),
                u32::from_le_bytes(word.try_into().expect("four bytes")),
            );
            self.offset += 4;
        }
        let tail = words.remainder();
        self.carry[..tail.len()].copy_from_slice(tail);
        self.carried = tail.len();
        self.offset += tail.len() as u64;
    }
}

/// The target of a `bl` at `at`; `None` for any other word.
fn bl_target(at: u64, word: u32) -> Option<u64> {
    if word & 0xfc00_0000 != 0x9400_0000 {
        return None;
    }
    // imm26, sign-extended, in words.
    let offset = (i64::from((word << 6) as i32) >> 6) * 4;
    Some(at.wrapping_add_signed(offset))
}

/// The target of every `bl`: 32-bit offsets from a base while they fit,
/// whole addresses from the first that does not.
enum Targets {
    Narrow { base: u64, rows: Vec<u32> },
    Wide(Vec<u64>),
}

impl Targets {
    fn push(&mut self, target: u64) {
        if let Self::Narrow { base, rows } = self {
            if let Some(offset) = target
                .checked_sub(*base)
                .and_then(|offset| u32::try_from(offset).ok())
            {
                rows.push(offset);
                return;
            }
            let base = *base;
            *self = Self::Wide(
                rows.iter()
                    .map(|&offset| base + u64::from(offset))
                    .collect(),
            );
        }
        if let Self::Wide(rows) = self {
            rows.push(target);
        }
    }

    /// The targets of at most `most` calls, sorted.
    fn with_at_most(self, most: usize) -> Vec<u64> {
        fn runs<T: Ord + Copy>(
            mut rows: Vec<T>,
            most: usize,
            whole: impl Fn(T) -> u64,
        ) -> Vec<u64> {
            rows.sort_unstable();
            let mut found: Vec<u64> = rows
                .chunk_by(|a, b| a == b)
                .filter(|run| run.len() <= most)
                .map(|run| whole(run[0]))
                .collect();
            found.shrink_to_fit();
            found
        }
        match self {
            Self::Narrow { base, rows } => runs(rows, most, |offset| base + u64::from(offset)),
            Self::Wide(rows) => runs(rows, most, |target| target),
        }
    }
}

/// The words the code after a call is read from: those of the piece in
/// hand, and any other as the bytes of the segments read (the segment with
/// the greatest start at or below the address, within the bytes read of
/// it).
struct Walker<'a, C: Code + ?Sized> {
    code: &'a C,
    /// `(start, bytes read)` of each segment, by start.
    extents: &'a [(u64, u64)],
    /// The piece in hand: its segment, its address and its bytes.
    segment: usize,
    at: u64,
    piece: &'a [u8],
}

impl<C: Code + ?Sized> Walker<'_, C> {
    fn word_at(&self, address: u64) -> Option<[u8; 4]> {
        let segment = self
            .extents
            .partition_point(|(start, _)| *start <= address)
            .checked_sub(1)?;
        let (start, length) = self.extents[segment];
        if (address - start).checked_add(4)? > length {
            return None;
        }
        if segment == self.segment
            && let Some(within) = address.checked_sub(self.at)
            && let Ok(within) = usize::try_from(within)
            && let Some(word) = within
                .checked_add(4)
                .and_then(|end| self.piece.get(within..end))
        {
            return word.try_into().ok();
        }
        let mut word = [0; 4];
        let mut filled = 0;
        while filled < 4 {
            let read = self.code.read(
                segment,
                address.checked_add(filled as u64)?,
                &mut word[filled..],
            )?;
            if read.is_empty() {
                return None;
            }
            filled += read.len();
        }
        Some(word)
    }

    /// Whether the code from `start` reads X1 before anything writes it.
    /// `Some(false)`: the straight code, up to the first transfer of
    /// control, reads it, so on that one path every run from the call reads
    /// the callee's X1. A read past a branch may be of a join whose value on
    /// this path nothing uses (an undefined input): with `past_branches`
    /// the reading continues at the fall-through of a conditional branch
    /// (whose condition may itself read X1), and a read only past one is
    /// `Some(true)`. It stops, `None`, at a write, any other transfer of
    /// control, an instruction this reading does not classify, or the
    /// bound.
    ///
    /// With `extensions` a word the extension decoder classifies
    /// ([`extension_x1_access`]) is read as that decoder reads it, first,
    /// as `crate::aarch64::decode_x1` does.
    fn x1_read_after(&self, start: u64, past_branches: bool, extensions: bool) -> Option<bool> {
        use iced_x86::FlowControl;
        let mut address = start;
        let mut branched = false;
        for _ in 0..super::return_uses::MAX_STEPS {
            let word = self.word_at(address)?;
            if extensions
                && let Some(access) = crate::aarch64_ext::decode(u32::from_le_bytes(word))
                    .map(|ext| extension_x1_access(&ext))
            {
                match access {
                    Access::Read => return Some(branched),
                    Access::Write | Access::Unknown => return None,
                    Access::None => {}
                }
                address = address.wrapping_add(4);
                continue;
            }
            let instruction = crate::aarch64::decode(&word).ok()?;
            match x1_access(&instruction) {
                Access::Read => return Some(branched),
                Access::Write | Access::Unknown => return None,
                Access::None => {}
            }
            match crate::aarch64::flow(&instruction) {
                Some(FlowControl::Next) => {}
                Some(FlowControl::ConditionalBranch) if past_branches => branched = true,
                _ => return None,
            }
            address = address.wrapping_add(4);
        }
        None
    }

    /// What the straight code from `start` does first with X1
    /// ([`Fate`]), read as [`Self::x1_read_after`] reads it with the
    /// extension decoder, up to the first transfer of control.
    fn x1_fate_after(&self, start: u64) -> Fate {
        use iced_x86::FlowControl;
        let mut address = start;
        for _ in 0..super::return_uses::MAX_STEPS {
            let Some(word) = self.word_at(address) else {
                return Fate::Other;
            };
            let raw = u32::from_le_bytes(word);
            if let Some(ext) = crate::aarch64_ext::decode(raw) {
                match extension_x1_access(&ext) {
                    Access::Write => return Fate::Written,
                    Access::None => {
                        address = address.wrapping_add(4);
                        continue;
                    }
                    Access::Read | Access::Unknown => return Fate::Other,
                }
            }
            if let Some(target) = bl_target(address, raw) {
                return Fate::Call(target);
            }
            let Ok(instruction) = crate::aarch64::decode(&word) else {
                return Fate::Other;
            };
            match x1_access(&instruction) {
                Access::Write => return Fate::Written,
                Access::None => {}
                Access::Read | Access::Unknown => return Fate::Other,
            }
            if crate::aarch64::flow(&instruction) != Some(FlowControl::Next) {
                return Fate::Other;
            }
            address = address.wrapping_add(4);
        }
        Fate::Other
    }
}

impl A64Callers {
    /// The index of an AArch64 image; `None` for any other image, or when a
    /// bound is reached or a read fails.
    pub fn build(image: &Image) -> Option<Self> {
        if image.info.architecture != "aarch64" {
            return None;
        }
        let mut segments: Vec<(u64, u64)> = Vec::new();
        let mut total = 0u64;
        for segment in &image.info.segments {
            let backed = segment.file_size.min(segment.memory_size);
            if backed == 0 || !segment.executable {
                continue;
            }
            total = total.checked_add(backed)?;
            if total > MAX_CODE_BYTES {
                return None;
            }
            segments.push((segment.address, backed));
        }
        segments.sort_by_key(|(start, _)| *start);
        Self::index(image, &segments)
    }

    /// The index of the given executable bytes.
    pub fn scan(mut code: Vec<(u64, Vec<u8>)>) -> Self {
        code.sort_by_key(|(start, _)| *start);
        let segments: Vec<(u64, u64)> = code
            .iter()
            .map(|(start, bytes)| (*start, bytes.len() as u64))
            .collect();
        Self::index(&Given(code), &segments).unwrap_or_default()
    }

    /// The index of the code of `segments`, `(start, bytes)` by start.
    fn index<C: Code + ?Sized>(code: &C, segments: &[(u64, u64)]) -> Option<Self> {
        let &(lowest, _) = segments.first()?;
        let mut buffer = vec![0u8; PIECE_BYTES];
        // Every segment is read from its start, in pieces; `each` sees the
        // piece in hand (its segment and address) with each word it ends.
        let mut read_all = |extents: &[(u64, u64)],
                            each: &mut dyn FnMut(usize, u64, &[u8], u64, u32)|
         -> Option<Vec<u64>> {
            let mut lengths = Vec::with_capacity(extents.len());
            for (segment, &(start, length)) in extents.iter().enumerate() {
                let mut words = Words::new(start);
                let mut read = 0u64;
                while read < length {
                    let at = start.checked_add(read)?;
                    let want = (length - read).min(PIECE_BYTES as u64) as usize;
                    let piece = code.read(segment, at, &mut buffer[..want])?;
                    if piece.is_empty() {
                        break;
                    }
                    words.feed(piece, |address, word| {
                        each(segment, at, piece, address, word);
                    });
                    read += piece.len() as u64;
                }
                lengths.push(read);
            }
            Some(lengths)
        };
        // First the number of calls of each target.
        let mut targets = Targets::Narrow {
            // A `bl` reaches 128 MiB back.
            base: lowest.saturating_sub(128 << 20),
            rows: Vec::new(),
        };
        // And every address an `adr` forms, and every page an `adrp` does.
        let mut formed: Vec<u64> = Vec::new();
        let mut pages: Vec<u64> = Vec::new();
        let lengths = read_all(segments, &mut |_, _, _, address, word| {
            if let Some(target) = bl_target(address, word) {
                targets.push(target);
            } else if let Some((named, page)) = address_formed(address, word) {
                if page {
                    if pages.last() != Some(&named) {
                        pages.push(named);
                    }
                } else {
                    formed.push(named);
                }
            }
        })?;
        formed.sort_unstable();
        formed.dedup();
        pages.sort_unstable();
        pages.dedup();
        let extents: Vec<(u64, u64)> = segments
            .iter()
            .zip(lengths)
            .map(|(&(start, _), length)| (start, length))
            .collect();
        let few = targets.with_at_most(super::return_uses::MAX_CALL_SITES);
        // Then, from the same bytes, the code after each call of a target
        // with few calls: the first call (by the address after it) whose
        // code reads X1 is the target's answer.
        let mut first: Vec<Option<u64>> = vec![None; few.len()];
        // The first call whose code reads X1 only past a branch.
        let mut first_past: Vec<Option<u64>> = vec![None; few.len()];
        // The first call whose code reads X1 only as the extension decoder
        // reads it, and whether only past a branch.
        let mut first_extension: Vec<Option<(u64, bool)>> = vec![None; few.len()];
        // What the straight code after each call does first with X1, for a
        // target none of whose calls read it so far: the calls that write
        // it, those that reach a direct call, and whether any does else.
        let mut written: Vec<Vec<u64>> = vec![Vec::new(); few.len()];
        let mut reached: Vec<Vec<(u64, u64)>> = vec![Vec::new(); few.len()];
        let mut other = vec![false; few.len()];
        // The direct branches to each target that are not calls.
        let mut jumps: Vec<(usize, u64)> = Vec::new();
        if !few.is_empty() {
            read_all(&extents, &mut |segment, at, piece, address, word| {
                if let Some(target) = branch_target(address, word) {
                    if let Ok(index) = few.binary_search(&target) {
                        jumps.push((index, address));
                    }
                    return;
                }
                let Some(target) = bl_target(address, word) else {
                    return;
                };
                let Ok(index) = few.binary_search(&target) else {
                    return;
                };
                let next = address.wrapping_add(4);
                if first[index].is_some_and(|known| known <= next) {
                    return;
                }
                let walker = Walker {
                    code,
                    extents: &extents,
                    segment,
                    at,
                    piece,
                };
                match walker.x1_read_after(next, true, false) {
                    Some(false) => first[index] = Some(next),
                    Some(true) if first_past[index].is_none_or(|known| next < known) => {
                        first_past[index] = Some(next);
                    }
                    Some(true) => {}
                    None => {
                        if let Some(past) = walker.x1_read_after(next, true, true)
                            && first_extension[index].is_none_or(|(known, known_past)| {
                                (past, next) < (known_past, known)
                            })
                        {
                            first_extension[index] = Some((next, past));
                        }
                    }
                }
                if first[index].is_none() && !other[index] {
                    let call = next.wrapping_sub(4);
                    match walker.x1_fate_after(next) {
                        Fate::Written => written[index].push(call),
                        Fate::Call(callee) => {
                            if reached[index].len() < MAX_REACHED_CALLS {
                                reached[index].push((call, callee));
                            }
                        }
                        Fate::Other => other[index] = true,
                    }
                }
            })?;
        }
        jumps.sort_unstable();
        let taken = |target: u64| {
            formed.binary_search(&target).is_ok() || pages.binary_search(&(target & !0xfff)).is_ok()
        };
        let unanswered = |index: usize| {
            first[index].is_none()
                && first_past[index].is_none()
                && first_extension[index].is_none()
        };
        let mut reaching_call = Vec::new();
        let mut overwritten = Vec::new();
        for (index, &target) in few.iter().enumerate() {
            if !unanswered(index) {
                continue;
            }
            if !reached[index].is_empty() {
                let mut calls = std::mem::take(&mut reached[index]);
                calls.sort_unstable();
                reaching_call.push((target, calls.into_boxed_slice()));
            } else if !other[index] && !written[index].is_empty() && !taken(target) {
                let mut calls = std::mem::take(&mut written[index]);
                calls.sort_unstable();
                let start = jumps.partition_point(|&(at, _)| at < index);
                let end = jumps.partition_point(|&(at, _)| at <= index);
                let to: Box<[u64]> = jumps[start..end].iter().map(|&(_, site)| site).collect();
                overwritten.push((target, calls.into_boxed_slice(), to));
            }
        }
        reaching_call.shrink_to_fit();
        overwritten.shrink_to_fit();
        let mut reading_extension: Vec<(u64, u64, bool)> = few
            .iter()
            .zip(&first)
            .zip(&first_past)
            .zip(first_extension)
            .filter(|(((_, straight), past), _)| straight.is_none() && past.is_none())
            .filter_map(|(((&target, _), _), found)| {
                let (next, past) = found?;
                Some((target, next.wrapping_sub(4), past))
            })
            .collect();
        reading_extension.shrink_to_fit();
        let mut reading_past_branch: Vec<(u64, u64)> = few
            .iter()
            .zip(&first)
            .zip(first_past)
            .filter(|((_, straight), _)| straight.is_none())
            .filter_map(|((&target, _), next)| Some((target, next?.wrapping_sub(4))))
            .collect();
        reading_past_branch.shrink_to_fit();
        let mut reading: Vec<(u64, u64)> = few
            .iter()
            .zip(first)
            .filter_map(|(&target, next)| Some((target, next?.wrapping_sub(4))))
            .collect();
        reading.shrink_to_fit();
        Some(Self {
            reading,
            reading_past_branch,
            reading_extension,
            reaching_call,
            overwritten,
        })
    }

    /// [`SecondResult::Read`] when the code after some `bl` of the entry
    /// reads X1 before writing it and the entry has at most
    /// [`super::return_uses::MAX_CALL_SITES`] of them;
    /// [`SecondResult::ReadPastBranch`] when it does so only past the
    /// conditional branches after the call; `None` otherwise.
    pub fn second_result(&self, entry: u64) -> Option<SecondResult> {
        let find = |rows: &[(u64, u64)]| {
            rows.binary_search_by_key(&entry, |&(target, _)| target)
                .ok()
                .map(|at| rows[at].1)
        };
        if let Some(call) = find(&self.reading) {
            return Some(SecondResult::Read { call });
        }
        if let Some(call) = find(&self.reading_past_branch) {
            return Some(SecondResult::ReadPastBranch { call });
        }
        if let Ok(at) = self
            .reading_extension
            .binary_search_by_key(&entry, |&(target, ..)| target)
        {
            let (_, call, past_branch) = self.reading_extension[at];
            return Some(SecondResult::ReadThroughExtension { call, past_branch });
        }
        if let Ok(at) = self
            .reaching_call
            .binary_search_by_key(&entry, |(target, _)| *target)
        {
            return Some(SecondResult::CallReaches {
                calls: self.reaching_call[at].1.to_vec(),
            });
        }
        self.overwritten
            .binary_search_by_key(&entry, |(target, ..)| *target)
            .ok()
            .map(|at| {
                let (_, calls, jumps) = &self.overwritten[at];
                SecondResult::Overwritten {
                    calls: calls.to_vec(),
                    jumps: jumps.to_vec(),
                }
            })
    }
}

/// The code addresses an AArch64 Mach-O image may hand out other than by a
/// direct call, read once from its bytes and its loader metadata, for
/// [`SecondResult::Overwritten`]: every rebase target of its chained or
/// opcode fixups (which must decode completely), and every 4-byte aligned
/// code address that a 64-bit value, a 32-bit offset from the value's own
/// address, or a 32-bit offset from the Mach-O header forms at any 4-byte
/// aligned offset of its data segments other than `__LINKEDIT` and of its
/// `__TEXT` sections that hold no instructions other than `__unwind_info`
/// and `__eh_frame` (which name every function, and no caller), and its
/// entry point. An export is asked of the symbol table per entry
/// (`callee_reads`). A superset: a value that only looks like an address
/// takes one more function out of the answers.
#[derive(Debug, Default)]
pub struct A64Taken {
    addresses: Vec<u64>,
}

/// Bytes of data and non-instruction sections one [`A64Taken`] reads.
const MAX_TAKEN_BYTES: u64 = 256 << 20;
/// Rebase targets one [`A64Taken`] reads; more leave none.
const MAX_TAKEN_REBASES: usize = 1 << 22;

impl A64Taken {
    /// The addresses of an AArch64 Mach-O image; `None` for any other
    /// image, or when its fixups do not decode completely, a bound is
    /// reached or a read fails.
    pub fn build(image: &Image) -> Option<Self> {
        if image.info.architecture != "aarch64" || image.info.format != "macho" {
            return None;
        }
        let fixups = image.macho_fixups()?;
        if !fixups.is_exhaustive() {
            return None;
        }
        let code: Vec<(u64, u64)> = image
            .info
            .segments
            .iter()
            .filter(|segment| segment.executable)
            .map(|segment| {
                (
                    segment.address,
                    segment.address.saturating_add(segment.memory_size),
                )
            })
            .collect();
        let in_code = |address: u64| {
            address.is_multiple_of(4)
                && code
                    .iter()
                    .any(|&(start, end)| (start..end).contains(&address))
        };
        let (pointers, truncated) = crate::macho_fixups::code_pointers(image, MAX_TAKEN_REBASES);
        if truncated {
            return None;
        }
        let mut addresses: Vec<u64> = pointers.iter().map(|pointer| pointer.target).collect();
        // Every rebase, also one whose target the list of code pointers
        // leaves out (a high byte, an address not known to start an
        // instruction): its target may still be code.
        for fixup in &fixups.fixups {
            if let crate::macho_fixups::FixupTarget::Rebase { target, .. } = fixup.target
                && in_code(target)
            {
                addresses.push(target);
            }
        }
        addresses.extend(image.info.entry);
        let base = fixups.image_base;
        let mut total = 0u64;
        let scan = |start: u64, bytes: &[u8], addresses: &mut Vec<u64>| {
            let skip = (start.wrapping_neg() % 4) as usize;
            let mut offset = skip;
            while offset + 4 <= bytes.len() {
                let at = start.wrapping_add(offset as u64);
                let word =
                    u32::from_le_bytes(bytes[offset..offset + 4].try_into().expect("four bytes"));
                for named in [
                    at.wrapping_add_signed(i64::from(word as i32)),
                    base.wrapping_add(u64::from(word)),
                ] {
                    if in_code(named) {
                        addresses.push(named);
                    }
                }
                if offset + 8 <= bytes.len() {
                    let value = u64::from_le_bytes(
                        bytes[offset..offset + 8].try_into().expect("eight bytes"),
                    );
                    if in_code(value) {
                        addresses.push(value);
                    }
                }
                offset += 4;
            }
        };
        for (index, segment) in image.info.segments.iter().enumerate() {
            if segment.executable
                || !segment.readable
                || segment.name.as_deref() == Some("__LINKEDIT")
            {
                continue;
            }
            let backed = segment.file_size.min(segment.memory_size);
            total = total.checked_add(backed)?;
            if total > MAX_TAKEN_BYTES {
                return None;
            }
            // Whole, so that a value across two reads is seen.
            let mut bytes = Vec::with_capacity(backed as usize);
            while (bytes.len() as u64) < backed {
                let chunk = image
                    .read_data_chunk(
                        index,
                        bytes.len() as u64,
                        (backed - bytes.len() as u64).min(64 * 1024) as usize,
                    )
                    .ok()?;
                if chunk.is_empty() {
                    return None;
                }
                bytes.extend_from_slice(&chunk);
            }
            scan(segment.address, &bytes, &mut addresses);
        }
        for section in &fixups.sections {
            const INSTRUCTIONS: u32 = 0x8000_0000 | 0x0000_0400;
            if !in_code(section.address & !3)
                || section.flags & INSTRUCTIONS != 0
                || matches!(section.name.as_str(), "__unwind_info" | "__eh_frame")
                || section.size == 0
            {
                continue;
            }
            total = total.checked_add(section.size)?;
            if total > MAX_TAKEN_BYTES {
                return None;
            }
            let mut bytes = vec![0u8; usize::try_from(section.size).ok()?];
            let mut filled = 0usize;
            while filled < bytes.len() {
                let read = image
                    .read_code_into(
                        section.address.checked_add(filled as u64)?,
                        &mut bytes[filled..],
                    )
                    .ok()?
                    .len();
                if read == 0 {
                    return None;
                }
                filled += read;
            }
            scan(section.address, &bytes, &mut addresses);
        }
        addresses.sort_unstable();
        addresses.dedup();
        addresses.shrink_to_fit();
        Some(Self { addresses })
    }

    /// Whether the image may hand out `entry` other than by a direct call.
    pub fn contains(&self, entry: u64) -> bool {
        self.addresses.binary_search(&entry).is_ok()
    }
}

/// What one instruction does with a register the walk follows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Access {
    /// It reads the register's value (before any write of it).
    Read,
    /// It overwrites the whole register without reading it.
    Write,
    /// It names the register in a way this reading does not classify.
    Unknown,
    /// It does not name the register.
    None,
}

/// How an operand names X1 (or W1).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mention {
    No,
    Register,
    Address,
    Other,
}

fn mention(operand: &Operand) -> Mention {
    match *operand {
        Operand::Register(_, 1) | Operand::RegisterOrSP(_, 1) | Operand::RegShift(_, _, _, 1) => {
            Mention::Register
        }
        Operand::RegisterPair(_, number) if number <= 1 => Mention::Other,
        Operand::RegRegOffset(base, index, ..) if base == 1 || index == 1 => Mention::Address,
        Operand::RegPreIndex(1, ..) | Operand::RegPostIndex(1, ..) => Mention::Address,
        Operand::RegPostIndexReg(base, index) if base == 1 || index == 1 => Mention::Address,
        _ => Mention::No,
    }
}

/// Whether an A64 instruction may write X1: one that is not a transfer of
/// control (`blr x1` or `cbz x1` only read it) and that [`x1_access`] says
/// writes it or does not classify, or that names X1 first (the destination
/// of the data-processing instructions, such as `eor x1, x1, x0`, which
/// [`x1_access`] reports as the read it does first). A superset; it selects
/// the graphs semantic profile bit 67 may change
/// (`ir::graph_may_write_aarch64_x1`).
pub(crate) fn may_write_x1(instruction: &Instruction) -> bool {
    if crate::aarch64::flow(instruction) != Some(iced_x86::FlowControl::Next) {
        return false;
    }
    match x1_access(instruction) {
        Access::Write | Access::Unknown => true,
        Access::None => false,
        Access::Read => mention(&instruction.operands[0]) == Mention::Register,
    }
}

/// What an A64 instruction does with X1. An address operand is read before
/// anything is written; a store reads its data registers; a load writes
/// its destination registers; `cbz`, `tbz` and the conditional compares
/// read their first operand; the data-processing instructions listed
/// write their first operand and read the others. `movk` and `bfm` keep
/// the bits of X1 they do not write, which a later reader may ignore, and
/// are not classified, as is any other instruction that names X1.
/// What an instruction of the extension decoder (`crate::aarch64_ext`)
/// does with X1: the FEAT_CPA and FEAT_CSSC data-processing instructions
/// read their source registers and then write their destination (register
/// 31 is SP for `addpt`'s and `subpt`'s Rd and Rn, XZR otherwise, never
/// X1); every other one that is not known to leave X1 alone is not
/// classified.
pub(crate) fn extension_x1_access(ext: &crate::aarch64_ext::Ext) -> Access {
    use crate::aarch64_ext::{Ext, MinMaxOperand};
    let (reads, written): (Vec<u8>, u8) = match ext {
        Ext::PointerAdd { rd, rn, rm, .. } => (vec![*rn, *rm], *rd),
        Ext::PointerMultiplyAdd { rd, rn, rm, ra, .. } => (vec![*rn, *rm, *ra], *rd),
        Ext::MinMax {
            rd, rn, operand, ..
        } => match operand {
            MinMaxOperand::Register(rm) => (vec![*rn, *rm], *rd),
            MinMaxOperand::Immediate(_) => (vec![*rn], *rd),
        },
        Ext::Count { rd, rn, .. } => (vec![*rn], *rd),
        _ => return Access::Unknown,
    };
    if reads.contains(&1) {
        Access::Read
    } else if written == 1 {
        Access::Write
    } else {
        Access::None
    }
}

pub(crate) fn x1_access(instruction: &Instruction) -> Access {
    let mentions: [Mention; 4] = std::array::from_fn(|at| mention(&instruction.operands[at]));
    if mentions.iter().all(|mention| *mention == Mention::No) {
        return Access::None;
    }
    if mentions.contains(&Mention::Other) {
        return Access::Unknown;
    }
    if mentions.contains(&Mention::Address) {
        return Access::Read;
    }
    use Opcode::*;
    let opcode = instruction.opcode;
    let pair_load = matches!(opcode, LDP | LDPSW | LDNP | LDXP | LDAXP);
    let load = pair_load
        || matches!(
            opcode,
            LDR | LDRB
                | LDRH
                | LDRSB
                | LDRSH
                | LDRSW
                | LDUR
                | LDURB
                | LDURH
                | LDURSB
                | LDURSH
                | LDURSW
                | LDTR
                | LDTRB
                | LDTRH
                | LDTRSB
                | LDTRSH
                | LDTRSW
                | LDAR
                | LDARB
                | LDARH
                | LDLAR
                | LDLARB
                | LDLARH
                | LDAPR
                | LDAPRB
                | LDAPRH
                | LDAPUR
                | LDAPURB
                | LDAPURH
                | LDAPURSB
                | LDAPURSH
                | LDAPURSW
                | LDAXR
                | LDAXRB
                | LDAXRH
                | LDXR
                | LDXRB
                | LDXRH
                | LDRAA
                | LDRAB
        );
    let store = matches!(
        opcode,
        STR | STRB
            | STRH
            | STRW
            | STUR
            | STURB
            | STURH
            | STP
            | STNP
            | STLR
            | STLLR
            | STLRB
            | STLLRB
            | STLRH
            | STLLRH
            | STTR
            | STTRB
            | STTRH
            | STLUR
            | STLURB
            | STLURH
    );
    let reads_first = matches!(opcode, CBZ | CBNZ | TBZ | TBNZ | CCMP | CCMN);
    let data = matches!(
        opcode,
        MOVN | MOVZ
            | ADC
            | ADCS
            | SBC
            | SBCS
            | AND
            | ORR
            | ORN
            | EOR
            | EON
            | BIC
            | BICS
            | ANDS
            | ADDS
            | ADD
            | SUBS
            | SUB
            | UBFM
            | SBFM
            | ADR
            | ADRP
            | EXTR
            | CSEL
            | CSNEG
            | CSINC
            | CSINV
            | RBIT
            | REV16
            | REV
            | REV32
            | CLZ
            | CLS
            | MADD
            | MSUB
            | SMADDL
            | SMSUBL
            | SMULH
            | UMADDL
            | UMSUBL
            | UMULH
            | UDIV
            | SDIV
            | LSLV
            | LSRV
            | ASRV
            | RORV
    );
    if store || reads_first {
        return Access::Read;
    }
    let destinations = if pair_load {
        2
    } else if load || data {
        1
    } else {
        return Access::Unknown;
    };
    if mentions[destinations..].contains(&Mention::Register) {
        // A load names no source register outside its address.
        return if load { Access::Unknown } else { Access::Read };
    }
    Access::Write
}

#[cfg(test)]
#[path = "pair_results_tests.rs"]
mod tests;
