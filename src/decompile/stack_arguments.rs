//! The call-boundaries layer (`PassSet::CALL_BOUNDARIES`,
//! docs/pseudocode-semantics.md "Call boundaries"): what crosses a call.
//!
//! - Stack arguments. An x86-64 call passes its fifth (Microsoft x64) or
//!   seventh (System V AMD64) and later arguments in the caller's
//!   outgoing-argument area: the slots above the home space (Microsoft) or at
//!   the stack pointer (System V) when the call is made. Call recovery took
//!   them only past a full set of register arguments the caller set or a
//!   prototype counted, so a call whose caller hands on registers it never
//!   set (a compiler drops a constant argument its callee does not read)
//!   lost its stack arguments and printed their stores as dead locals. The
//!   layer takes a stack argument only on two pieces of evidence that
//!   agree: the callee reads the slot (its own body, or the body a direct
//!   tail jump of it hands its stack to unchanged, `callee_reads`), and the
//!   caller stored to that slot of its outgoing area after any earlier call
//!   and join, right before the call. The register positions before the
//!   first stack argument are shown with what the caller left in them,
//!   marked `/*?*/` where the callee does not read them.
//! - Incoming stack parameters. A function whose header declares
//!   `stack_28` reads it under that name, with the width its loads read,
//!   instead of `*(uint32_t*)(rsp + 0x28)` under a `uint64_t stack_28`.
//! - Exported results. A function a table the loader reads exports to other
//!   modules (`CalleeSource::exported_entry`) may be called from outside the
//!   image, so the image's own call sites are not evidence that its result
//!   is unread: the return-types, pair-results and float-results layers
//!   leave such a function's result in place.

use crate::ir::{BinaryOp, CallConvention};

use super::calls::{
    entry_stack_offset, incoming_stack_base, stack_argument_slot_bytes, stack_pointer,
};
use super::hir::{ArgLoc, Function, Op, Target, Terminator, Value, ValueId, VarId};
use crate::ssa::Variable;

/// Incoming stack slots one answer describes, bit `i` for slot `i`.
pub const MAX_SLOTS: usize = 32;
/// Add and subtract steps followed from an address back to the stack
/// pointer's entry value.
const MAX_OFFSET_STEPS: usize = 16;

/// What the function at an address reads of its arguments
/// (`CalleeSource::stack_argument_reads`): the argument registers of the
/// convention, as a mask over `argument_registers`, and the incoming stack
/// parameter slots, bit `i` for the slot `i` words above the first
/// (`incoming_stack_base`). Both are lower bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StackReads {
    pub registers: u32,
    pub slots: u32,
}

/// How many bytes of each incoming slot the caller must supply, measured
/// from the low end of the slot. Zero means no known read. An incomplete
/// body can rule out a narrow store but cannot certify that it suffices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StackWidths {
    pub bytes: [u8; super::calls::MAX_STACK_ARGUMENTS],
    pub exact: bool,
}

/// The conventions whose stack arguments the layer takes.
pub(crate) fn takes_stack_arguments(convention: CallConvention) -> bool {
    matches!(
        convention,
        CallConvention::MicrosoftX64 | CallConvention::SysvAmd64 | CallConvention::M68kGcc
    )
}

/// The conventions whose incoming slots are read in a body. A 32-bit ARM call
/// asks about them where its own list ends in front of one
/// (`calls::arm::stack_arguments`).
pub(crate) fn reads_stack_slots(convention: CallConvention) -> bool {
    takes_stack_arguments(convention) || is_aapcs32(convention)
}

const fn is_aapcs32(convention: CallConvention) -> bool {
    matches!(
        convention,
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp
    )
}

/// The offset of `value` from the stack pointer's entry value, following
/// additions and subtractions of constants (an unsimplified body computes
/// `rsp - 8 + 0x30` in two steps).
pub(crate) fn deep_stack_offset(function: &Function, value: ValueId, sp: VarId) -> Option<i64> {
    let (base, offset) = base_and_offset(function, value)?;
    matches!(function.value(base).op, Op::LiveIn(var) if var == sp).then_some(offset)
}

/// The value that `value` lies a constant above or below, and how far above.
pub(crate) fn base_and_offset(function: &Function, value: ValueId) -> Option<(ValueId, i64)> {
    let mut offset = 0i64;
    let mut at = value;
    for _ in 0..MAX_OFFSET_STEPS {
        let current = function.values.get(at as usize)?;
        let constant = |id: ValueId| match function.values.get(id as usize).map(|value| &value.op) {
            Some(Op::Const(constant)) => match current.bits {
                64 => Some(constant.get() as u64 as i64),
                32 => Some(i64::from(constant.get() as u32 as i32)),
                _ => None,
            },
            _ => None,
        };
        match &current.op {
            Op::Bin(crate::ir::BinaryOp::Add, a, b) => {
                if let Some(constant) = constant(*b) {
                    offset = offset.checked_add(constant)?;
                    at = *a;
                } else {
                    offset = offset.checked_add(constant(*a)?)?;
                    at = *b;
                }
            }
            Op::Bin(crate::ir::BinaryOp::Subtract, a, b) => {
                offset = offset.checked_sub(constant(*b)?)?;
                at = *a;
            }
            _ => return Some((at, offset)),
        }
    }
    None
}

/// The incoming stack slots a built (unsimplified) callee body reads, and
/// those it hands on, plus the interior slots of wide stores that earlier
/// profiles skipped. A slot is read where the body
/// loads from it and never stores to it;
/// a slot the body stores to is its own. A direct tail jump made with the
/// stack pointer at its entry value hands every slot the body did not store
/// to the destination (`tail_jumps` as for `callee_reads::body_reads`).
pub(crate) fn body_slots(
    function: &Function,
    convention: CallConvention,
    tail_jumps: &[u64],
    widths: &mut StackWidths,
) -> (u32, Vec<(u64, u32)>, u32) {
    if !reads_stack_slots(convention) {
        return (0, Vec::new(), 0);
    }
    let (Some(base), Some(root)) = (incoming_stack_base(convention), stack_pointer(convention))
    else {
        return (0, Vec::new(), 0);
    };
    let word = stack_argument_slot_bytes(convention);
    let sp = function
        .vars
        .iter()
        .position(|var| matches!(&var.variable, Variable::Register { root: name } if name == root))
        .map(|index| index as VarId);
    let Some(sp) = sp else {
        // The body never names the stack pointer: it reads no slot, and a
        // tail jump hands every slot on as it came.
        return (
            0,
            forwarded_at_jumps(function, None, tail_jumps, u32::MAX).0,
            0,
        );
    };
    let slot = |offset: i64| -> Option<u32> {
        let relative = offset.checked_sub(base)?;
        if relative < 0 {
            return None;
        }
        let index = relative / word;
        (index < MAX_SLOTS as i64).then(|| 1u32 << index)
    };
    // A slot whose address the body hands on (a variadic function's
    // `va_start` points its overflow area there) is not counted: how many
    // stack arguments a variadic callee reads is the caller's to say, and
    // an alignment push before a call stores to the slot too.
    let (mut read, mut stored) = (0u32, 0u32);
    let mut interior = 0u32;
    // A helper may read more through a pointer to an incoming slot.
    // Register forwarding tracks entry values, not computed addresses.
    widths.exact = !function.blocks.iter().any(|block| {
        matches!(
            block.term,
            Terminator::TailCall { .. }
                | Terminator::IndirectJump { .. }
                | Terminator::Unrecovered { .. }
        )
    });
    for value in &function.values {
        match &value.op {
            Op::Call(_) => widths.exact = false,
            Op::Load { addr, .. } => {
                if let Some(offset) = deep_stack_offset(function, *addr, sp) {
                    // Preserve the original mask for existing profiles.
                    // For widths include every byte of crossing loads.
                    read |= slot(offset).unwrap_or(0);
                    let end = offset.saturating_add(i64::from(value.bits.div_ceil(8)));
                    let limit = base + word * widths.bytes.len() as i64;
                    let start = offset.clamp(base, limit);
                    for index in
                        (start - base) / word..(end.clamp(base, limit) - base + word - 1) / word
                    {
                        let bytes = (end - base - index * word).min(word) as u8;
                        let width = &mut widths.bytes[index as usize];
                        *width = (*width).max(bytes);
                        // 8 bytes are two words of the arguments.
                        if is_aapcs32(convention) {
                            read |= 1 << index;
                        }
                    }
                } else {
                    // A second load through an unresolved address may
                    // extend a known read to the rest of its slot.
                    widths.exact = false;
                }
            }
            Op::Store { addr, v, .. } => {
                // A pointer-sized value may publish the address, including
                // through a join that deep_stack_offset cannot resolve.
                let source = function.value(*v);
                let offset = deep_stack_offset(function, *addr, sp);
                let bytes = i64::from(source.bits.div_ceil(8)).max(1);
                // Saving an unmodified entry register in the local frame
                // or home space cannot expose a computed slot address.
                let save = matches!(source.op, Op::LiveIn(var) if var != sp)
                    && offset.is_some_and(|start| {
                        let end = start.saturating_add(bytes);
                        end <= 0 || (start >= word && end <= base)
                    });
                if source.bits >= 64 && !matches!(source.op, Op::Const(_)) && !save {
                    widths.exact = false;
                }
                if let Some(offset) = offset {
                    let last = offset.saturating_add(bytes - 1);
                    for byte in [offset, last] {
                        if let Some(bit) = slot(byte) {
                            stored |= bit;
                        }
                    }
                    // A wide, unaligned store can cross more than two
                    // slots. Keep those between its endpoints separately
                    // so both old and new callers can use the same cache.
                    if bytes > word {
                        let first = offset.max(base);
                        let last = last.min(base + word * MAX_SLOTS as i64 - 1);
                        if first <= last {
                            let low = (first - base) / word;
                            let high = (last - base) / word;
                            interior |=
                                (u32::MAX << low) & (u32::MAX >> (MAX_SLOTS as i64 - 1 - high));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    let read = read & !stored;
    for (index, width) in widths.bytes.iter_mut().enumerate() {
        if (stored | interior) & (1 << index) != 0 {
            *width = 0;
        }
    }
    let (forwarded, _) = forwarded_at_jumps(function, Some(sp), tail_jumps, !stored);
    (read, forwarded, interior & !stored)
}

/// The first stack slot from which on `function`, all of whose code is known,
/// reads none, at most `MAX_STACK_ARGUMENTS`, and the functions it jumps on to
/// with the stack as it came. A slot that it writes as well counts as read.
/// `None` where that is not known, which is so for a variadic function:
/// `va_start` stores the address of a slot, and `va_arg` reads through it.
pub(crate) fn end_of_reads(
    function: &Function,
    convention: CallConvention,
    tail_jumps: &[u64],
) -> Option<(u8, Vec<u64>)> {
    let base = incoming_stack_base(convention)?;
    let word = stack_argument_slot_bytes(convention);
    // Without a return address in front of it, the first slot has the address
    // of the empty frame, which a body uses for other reasons.
    if base < word {
        return None;
    }
    let root = stack_pointer(convention)?;
    let sp = function
        .vars
        .iter()
        .position(|var| matches!(&var.variable, Variable::Register { root: name } if name == root))
        .map(|index| index as VarId);
    let exits = function.blocks.iter().filter(|block| match &block.term {
        Terminator::TailCall { .. } => true,
        Terminator::IndirectJump { targets, .. } | Terminator::Unrecovered { targets, .. } => {
            targets.is_empty()
        }
        _ => false,
    });
    let (jumps, listed) = forwarded_at_jumps(function, sp, tail_jumps, u32::MAX);
    if listed != exits.count() {
        return None;
    }
    let end = match sp {
        Some(sp) => last_read(function, sp, base, word)?,
        None => 0,
    };
    Some((end, jumps.into_iter().map(|(to, _)| to).collect()))
}

/// The first slot of `word` bytes, from `base` above the stack pointer at the
/// entry, from which on no load of the body lies. `None` where a load may lie
/// there and it is not known in which slot, or where the body uses the address
/// of a word above its return address for anything but a load or store of its
/// own: it may keep the address or pass it on.
fn last_read(function: &Function, sp: VarId, base: i64, word: i64) -> Option<u8> {
    let places = places(function, sp)?;
    let above = |id: ValueId| {
        matches!(places[id as usize],
            Some(Place::At(offset) | Place::Near(offset)) if offset >= word)
    };
    let limit = base + word * super::calls::MAX_STACK_ARGUMENTS as i64;
    let mut end = 0;
    let mut given = false;
    for value in &function.values {
        match &value.op {
            Op::Load { addr, .. } => match places[*addr as usize] {
                Some(Place::At(offset)) => {
                    let behind = offset.saturating_add(i64::from(value.bits.div_ceil(8)));
                    end = end.max((behind.clamp(base, limit) - base + word - 1) / word);
                }
                Some(Place::Near(offset)) if offset >= word => return None,
                Some(Place::Open) => return None,
                _ => {}
            },
            Op::Store { v, .. } => given |= above(*v),
            // The value has a place of its own.
            Op::Bin(BinaryOp::Add | BinaryOp::Subtract, ..) | Op::Phi { .. } => {}
            op => op.for_each_operand(|operand| given |= above(operand)),
        }
    }
    for block in &function.blocks {
        if !matches!(block.term, Terminator::Return { .. }) {
            block
                .term
                .for_each_operand(|operand| given |= above(operand));
        }
    }
    (!given).then_some(end as u8)
}

/// Where a value points.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// Not to the stack, as far as the code shows.
    Elsewhere,
    /// So far above the stack pointer at the entry.
    At(i64),
    /// Into an object there, or to one of several places, this the highest.
    Near(i64),
    /// To the stack, and it is not known where.
    Open,
}

/// Rounds after which a join in a loop keeps its place: a pointer that runs
/// over an array of the frame does not leave it.
const PLACE_ROUNDS: usize = 4;

/// The [`Place`] of each value of `function`, where they can be told; `None`
/// for a value that nothing reaches.
fn places(function: &Function, sp: VarId) -> Option<Vec<Option<Place>>> {
    use Place::{At, Elsewhere, Near, Open};
    let constant = |id: ValueId| match function.value(id) {
        Value {
            op: Op::Const(constant),
            bits: 32,
            ..
        } => Some(i64::from(constant.get() as u32 as i32)),
        Value {
            op: Op::Const(constant),
            ..
        } => Some(constant.get() as u64 as i64),
        _ => None,
    };
    let away = |place: Place, by: Option<i64>| match (place, by) {
        (At(offset), Some(by)) => At(offset.saturating_add(by)),
        (Near(offset), Some(by)) => Near(offset.saturating_add(by)),
        (At(offset) | Near(offset), None) => Near(offset),
        (Elsewhere | Open, _) => place,
    };
    let join = |a: Place, b: Place| match (a, b) {
        _ if a == b => a,
        (Open, _) | (_, Open) => Open,
        (At(a) | Near(a), At(b) | Near(b)) => Near(a.max(b)),
        (Elsewhere, At(offset) | Near(offset)) | (At(offset) | Near(offset), Elsewhere) => {
            Near(offset)
        }
        (Elsewhere, Elsewhere) => Elsewhere,
    };
    let mut places: Vec<Option<Place>> = vec![None; function.values.len()];
    for round in 0..2 * PLACE_ROUNDS {
        let mut settled = true;
        for (id, value) in function.values.iter().enumerate() {
            let at = |id: ValueId| places[id as usize];
            let place = match &value.op {
                Op::LiveIn(var) if *var == sp => Some(At(0)),
                Op::Unknown { var, .. } if *var == sp => Some(Open),
                Op::Phi { .. } if round >= PLACE_ROUNDS && places[id].is_some() => continue,
                Op::Phi { inputs, .. } => inputs
                    .iter()
                    .filter_map(|&(_, input)| at(input))
                    .reduce(join),
                Op::Select { t, f, .. } => at(*t).into_iter().chain(at(*f)).reduce(join),
                Op::Bin(BinaryOp::Add, a, b) => match (at(*a), at(*b)) {
                    (Some(Elsewhere), Some(place)) => Some(away(place, constant(*a))),
                    (Some(place), Some(Elsewhere)) => Some(away(place, constant(*b))),
                    (Some(_), Some(_)) => Some(Open),
                    _ => None,
                },
                Op::Bin(BinaryOp::Subtract, a, b) => match (at(*a), at(*b)) {
                    (Some(place), Some(Elsewhere)) => {
                        Some(away(place, constant(*b).map(i64::wrapping_neg)))
                    }
                    // How far one address lies from another.
                    (Some(_), Some(_)) => Some(Elsewhere),
                    _ => None,
                },
                // An aligned address lies at most so high.
                Op::Bin(BinaryOp::And, a, b)
                    if constant(*b).is_some_and(|mask| (-4096..0).contains(&mask)) =>
                {
                    at(*a).map(|place| away(place, None))
                }
                Op::Bin(..)
                | Op::Not(_)
                | Op::Neg(_)
                | Op::Ext { .. }
                | Op::Extract { .. }
                | Op::Insert { .. } => {
                    let mut from_stack = false;
                    value.op.for_each_operand(|operand| {
                        from_stack |= !matches!(at(operand), None | Some(Elsewhere));
                    });
                    Some(if from_stack { Open } else { Elsewhere })
                }
                _ => Some(Elsewhere),
            };
            settled &= places[id] == place;
            places[id] = place;
        }
        if settled {
            return Some(places);
        }
    }
    None
}

/// The slots `handed` each direct tail jump of the body hands on, by its
/// destination: those a jump made with the stack pointer at its entry
/// value leaves in place. And the number of these jumps.
fn forwarded_at_jumps(
    function: &Function,
    sp: Option<VarId>,
    tail_jumps: &[u64],
    handed: u32,
) -> (Vec<(u64, u32)>, usize) {
    let mut forwarded: Vec<(u64, u32)> = Vec::new();
    let mut jumps = 0;
    if handed == 0 {
        return (forwarded, jumps);
    }
    for (index, block) in function.blocks.iter().enumerate() {
        // The destination and the stack pointer's value at the jump, when
        // the block ends in a direct tail jump: a jump the graph names as
        // one to another function's start, or a tail call to a direct
        // target.
        let (destination, sp_value) = match &block.term {
            Terminator::Unrecovered {
                target: Some(destination),
                targets,
                values,
            } => {
                let tail = targets.is_empty()
                    && block
                        .insn_count
                        .checked_sub(1)
                        .and_then(|last| function.insns.get((block.first_insn + last) as usize))
                        .is_some_and(|insn| tail_jumps.contains(&insn.address));
                if !tail {
                    continue;
                }
                let value = sp.and_then(|sp| {
                    values
                        .iter()
                        .find(|(loc, _)| loc.var() == sp)
                        .map(|&(_, value)| value)
                });
                (*destination, value)
            }
            Terminator::TailCall { site, .. } => {
                let Target::Direct { address } = site.target else {
                    continue;
                };
                let value = sp.and_then(|sp| {
                    site.args
                        .iter()
                        .find(|arg| arg.loc == ArgLoc::Register(sp))
                        .map(|arg| arg.value)
                });
                (address, value)
            }
            // A jump through a constant pointer slot (a PLT stub the body
            // runs into): the slot stands for the destination, which the
            // callee source reads when it names an export of the image.
            Terminator::IndirectJump {
                target,
                targets,
                values,
            } if targets.is_empty() => {
                let Some(Op::Load { addr, .. }) =
                    function.values.get(*target as usize).map(|value| &value.op)
                else {
                    continue;
                };
                let Some(Op::Const(slot)) =
                    function.values.get(*addr as usize).map(|value| &value.op)
                else {
                    continue;
                };
                let value = sp.and_then(|sp| {
                    values
                        .iter()
                        .find(|(loc, _)| loc.var() == sp)
                        .map(|&(_, value)| value)
                });
                (slot.get() as u64, value)
            }
            _ => continue,
        };
        let at_entry = match (sp, sp_value) {
            // A register the body never names holds its entry value at the
            // jump unless a call or an unmodeled instruction on the way may
            // have changed it.
            (None, _) => !super::calls::unnamed_may_change(function, index),
            (Some(sp), Some(value)) => deep_stack_offset(function, value, sp) == Some(0),
            // Not observed at the jump: not known to be at its entry value.
            (Some(_), None) => false,
        };
        if !at_entry {
            continue;
        }
        jumps += 1;
        let destination = &destination;
        match forwarded
            .iter_mut()
            .find(|(known, _)| *known == *destination)
        {
            Some((_, mask)) => *mask |= handed,
            None => forwarded.push((*destination, handed)),
        }
    }
    forwarded.sort_unstable();
    (forwarded, jumps)
}

/// Where the reads of the function at `entry` end ([`end_of_reads`]), if the
/// functions it jumps on to with the stack as it came, and those they jump to,
/// are all known to read nothing of it. `body` gives the answer for one body.
pub(crate) fn resolve_end(
    entry: u64,
    mut body: impl FnMut(u64) -> Option<(u8, Vec<u64>)>,
) -> Option<u8> {
    let (end, mut work) = body(entry)?;
    let mut seen = vec![entry];
    while let Some(address) = work.pop() {
        if seen.contains(&address) {
            continue;
        }
        if seen.len() == super::callee_reads::MAX_BODIES {
            return None;
        }
        seen.push(address);
        let (reads, next) = body(address)?;
        if reads != 0 {
            return None;
        }
        work.extend(next);
    }
    Some(end)
}

/// The incoming stack slots the function at `entry` reads, following what
/// each body hands on through at most `callee_reads::MAX_DEPTH` functions
/// and `callee_reads::MAX_BODIES` bodies; `None` when the body at `entry`
/// has no answer. A function already on the chain reads nothing more.
pub(crate) fn resolve_slots(
    entry: u64,
    mut body: impl FnMut(u64) -> Option<(u32, Vec<(u64, u32)>)>,
) -> Option<u32> {
    let mut budget = super::callee_reads::MAX_BODIES;
    fn visit(
        entry: u64,
        chain: &mut Vec<u64>,
        budget: &mut usize,
        body: &mut dyn FnMut(u64) -> Option<(u32, Vec<(u64, u32)>)>,
    ) -> Option<u32> {
        *budget = budget.checked_sub(1)?;
        let (mut mask, forwarded) = body(entry)?;
        if chain.len() >= super::callee_reads::MAX_DEPTH {
            return Some(mask);
        }
        chain.push(entry);
        for (destination, handed) in forwarded {
            if handed & !mask == 0 || chain.contains(&destination) {
                continue;
            }
            if let Some(read) = visit(destination, chain, budget, body) {
                mask |= handed & read;
            }
        }
        chain.pop();
        Some(mask)
    }
    visit(entry, &mut Vec::new(), &mut budget, &mut body)
}

/// An incoming stack parameter the header declares, as the body reads it:
/// its offset from the stack pointer's entry value, its name and the width
/// of its widest load (at most 64 bits).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct IncomingParam {
    pub offset: i64,
    pub name: String,
    pub bits: u16,
}

/// The stack parameters `summary` declares that the body loads from their
/// own first byte, with the width of the widest such load. Never
/// substitute the parameter's entry value for bytes the body writes.
pub(crate) fn incoming_params(
    function: &Function,
    summary: &super::summary::FunctionSummary,
) -> (Option<VarId>, Vec<IncomingParam>) {
    let Some(convention) = summary.convention.filter(|c| takes_stack_arguments(*c)) else {
        return (None, Vec::new());
    };
    let Some(root) = stack_pointer(convention) else {
        return (None, Vec::new());
    };
    let Some(sp) = function
        .vars
        .iter()
        .position(|var| matches!(&var.variable, Variable::Register { root: name } if name == root))
        .map(|index| index as VarId)
    else {
        return (None, Vec::new());
    };
    let mut params: Vec<IncomingParam> = summary
        .params
        .iter()
        .filter_map(|param| match param.place {
            super::summary::ParamPlace::Stack { offset } => Some(IncomingParam {
                offset: i64::from(offset),
                name: param.name.clone(),
                bits: 0,
            }),
            _ => None,
        })
        .collect();
    if params.is_empty() {
        return (None, params);
    }
    for value in &function.values {
        if let Op::Load { addr, .. } = &value.op
            && value.bits <= 64
            && let Some(offset) = entry_stack_offset(function, *addr, sp)
            && let Some(param) = params.iter_mut().find(|param| param.offset == offset)
        {
            param.bits = param.bits.max(value.bits);
        }
    }
    params.retain(|param| matches!(param.bits, 8 | 16 | 32 | 64));
    // The summary checks stores starting at the slot, and declares
    // intervening positions when a later slot is read. Check the whole
    // byte range before using any of those names in the body.
    for value in &function.values {
        if params.is_empty() {
            break;
        }
        if let Op::Store { addr, v, .. } = &value.op
            && let Some(start) = entry_stack_offset(function, *addr, sp)
        {
            let end = start.saturating_add(i64::from(function.value(*v).bits.div_ceil(8)));
            params.retain(|param| {
                end <= param.offset || param.offset + i64::from(param.bits / 8) <= start
            });
        }
    }
    (Some(sp), params)
}

#[cfg(test)]
#[path = "stack_arguments_tests.rs"]
mod tests;
