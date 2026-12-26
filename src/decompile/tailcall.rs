//! Jumps to another function's start.
//!
//! The graph of a function follows every jump, so a function that ends in
//! a jump to another function (a tail call, or a cold stub that jumps back
//! into a hot function) records that function's blocks as its own. The
//! graph is observed and is stored as recorded. The decompiler instead
//! leaves out a block that a table names as a function start when only
//! jumps reach it: each such jump becomes a tail call to that start (see
//! `calls::prepare`), and the blocks only reachable through it are not
//! decompiled as part of this function.
//!
//! The decision rests on the name source: a symbol, an export or Go's
//! function table names the start. It is not made for the function's own
//! entry, for a start that a conditional branch or a fall-through also
//! reaches, for a start inside a block, nor for a compiler-split fragment
//! (`Start::Fragment`), which runs in its parent's frame.
//!
//! On x86-64 the analysis already leaves such jumps out of the graph where
//! the stack pointer is as at entry over every path (the graph's tail
//! jumps, `GraphSideInfo::tail_jumps`); a start still in the graph is one
//! it kept. Whichever stage left a start out, `calls::prepare` converts
//! the jump exactly once and only in tail position (`calls::
//! in_tail_position`: stack pointer as at entry, and on AArch64 a link
//! register that still holds the caller's return address). A start whose
//! jump is not in tail position is put back (`trim_except`): its blocks
//! are decompiled as part of the function, as before it was left out.
//! Putting one back can expose a jump to a further start that is refused
//! in turn; the pipeline repeats until no jump is refused.
//!
//! Under the called-starts layer (`PassSet::CALLED_STARTS`) an ARM32
//! function also leaves out a start that no table names but that a direct
//! call of the image enters in the instruction set the function runs in
//! (`CalleeSource::called_start`, `arm32_calls`): a stripped image names
//! no function, and the call is the evidence that a function begins there.
//! Every other rule of the decision stays as it is.
//!
//! The ARM32 tail-entry layer adds an inferred boundary when a direct
//! jump hands off from an entry stub or a frame epilogue to code that
//! saves LR in its own frame and has a disjoint, modeled return path.
//! It also accepts starts independently inferred by the ARM32 ELF
//! discovery from a branch that leaves its function.

use crate::arm32::ArmMode;
use crate::ir::{ControlTarget, Effect, FunctionIr, IrBlock, LiftStatus, decode_hex_into};

use super::calls::{CalleeSource, Start};
use super::id_hash::{InputMap, InputSet};

/// Most blocks one function is trimmed over.
const MAX_BLOCKS: usize = 1 << 16;

/// The ARM32 evidence available to decide which direct jumps leave the graph.
#[derive(Clone, Copy)]
pub(crate) struct ArmStarts {
    pub mode: ArmMode,
    pub frame_entries: bool,
}

/// The unconditional direct destination of an instruction, when that is
/// its only control effect.
pub(crate) fn jump_destination(effects: &[Effect]) -> Option<u64> {
    let mut destination = None;
    for effect in effects {
        match effect {
            Effect::Branch {
                target: ControlTarget::Direct { address },
                condition: None,
            } if destination.is_none() => destination = Some(*address),
            Effect::Branch { .. }
            | Effect::Aarch64Branch { .. }
            | Effect::Arm32Branch { .. }
            | Effect::MipsBranch { .. }
            | Effect::RiscvBranch { .. }
            | Effect::X86CountBranch { .. }
            | Effect::Return { .. }
            | Effect::RegisterReturn { .. }
            | Effect::Arm32Return { .. }
            | Effect::MipsReturn { .. }
            | Effect::Call { .. }
            | Effect::AbiCall { .. } => return None,
            _ => {}
        }
    }
    destination
}

/// Leave out of `ir` every block that starts a named function other than
/// this one and that only unconditional jumps reach, with the blocks only
/// reachable through such a block. Returns the starts left out, ascending;
/// the jumps to them are still in `ir`, now to an address without a block.
pub fn trim(ir: &mut FunctionIr, callees: &dyn CalleeSource) -> Vec<u64> {
    trim_except(ir, callees, &[], None)
}

/// As [`trim`], keeping the starts in `kept` (ascending) as part of the
/// function: the pipeline passes the starts whose jump turned out not to
/// be in tail position (see `calls::refused_tail_targets`). `arm` carries
/// the ARM32 mode and the enabled boundary evidence.
pub(crate) fn trim_except(
    ir: &mut FunctionIr,
    callees: &dyn CalleeSource,
    kept: &[u64],
    arm: Option<ArmStarts>,
) -> Vec<u64> {
    let starts = tail_starts(ir, callees, kept, arm);
    leave_out(ir, &starts);
    starts
}

/// The starts [`trim_except`] leaves out of `ir`, ascending, without
/// changing it.
pub(crate) fn tail_starts(
    ir: &FunctionIr,
    callees: &dyn CalleeSource,
    kept: &[u64],
    arm: Option<ArmStarts>,
) -> Vec<u64> {
    if ir.blocks.len() > MAX_BLOCKS {
        return Vec::new();
    }
    let mut starts = jumps_out(ir, callees, kept, arm);
    if ir.blocks.len() >= 2 {
        starts.extend(starts_in_graph(ir, callees, kept, arm));
    }
    starts.sort_unstable();
    starts.dedup();
    starts
}

/// Named starts that a direct jump of `ir` reaches without the graph
/// holding a block there: the graph did not follow the jump (its target
/// lies outside the image's own code, as a dyld cache image's jump into
/// the cache's selector stubs does). A name source that knows what starts
/// there makes the jump a tail call; `calls::prepare` still converts it
/// only in tail position.
fn jumps_out(
    ir: &FunctionIr,
    callees: &dyn CalleeSource,
    kept: &[u64],
    arm: Option<ArmStarts>,
) -> Vec<u64> {
    let blocks: InputSet<u64> = ir.blocks.iter().map(|block| block.start).collect();
    ir.blocks
        .iter()
        .filter_map(|block| jump_destination(&block.instructions.last()?.effects))
        .filter(|destination| {
            *destination != ir.entry
                && !blocks.contains(destination)
                && kept.binary_search(destination).is_err()
                && is_function_start(callees, *destination, arm)
        })
        .collect()
}

/// Whether a jump to `address` may leave the function for another's start:
/// a start a table names as a function (or Go's table lists), or, under
/// the called-starts layer, one no table names that a direct call of the
/// image enters in the function's own instruction set (`called`).
fn is_function_start(callees: &dyn CalleeSource, address: u64, arm: Option<ArmStarts>) -> bool {
    match callees.start(address) {
        Some(Start::Function | Start::Go) => true,
        Some(Start::Fragment) => false,
        None => arm.is_some_and(|arm| {
            callees.called_start(address, arm.mode)
                || (arm.frame_entries && callees.discovered_arm32_tail_entry(address, arm.mode))
        }),
    }
}

/// The named starts inside the graph that only jumps reach.
fn starts_in_graph(
    ir: &FunctionIr,
    callees: &dyn CalleeSource,
    kept: &[u64],
    arm: Option<ArmStarts>,
) -> Vec<u64> {
    let index: InputMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let Some(&entry) = index.get(&ir.entry) else {
        return Vec::new();
    };
    // For every block, whether all its predecessors reach it by a jump
    // that ends them, and whether it has any.
    let mut jumped = vec![true; ir.blocks.len()];
    let mut reached = vec![false; ir.blocks.len()];
    let framed_mode = arm.filter(|arm| arm.frame_entries).map(|arm| arm.mode);
    let mut framed_jump = framed_mode.map(|_| vec![true; ir.blocks.len()]);
    for (position, block) in ir.blocks.iter().enumerate() {
        let destination = block
            .instructions
            .last()
            .and_then(|last| jump_destination(&last.effects));
        for successor in &block.successors {
            let Some(&target) = index.get(successor) else {
                continue;
            };
            reached[target] = true;
            if destination != Some(*successor) || block.successors.len() != 1 {
                jumped[target] = false;
            } else if let (Some(mode), Some(framed_jump)) = (framed_mode, framed_jump.as_mut()) {
                framed_jump[target] &= arm_frame_exit(block, position == entry, *successor, mode);
            }
        }
    }
    let mut frame_checks = 16;
    let mut starts: Vec<u64> = ir
        .blocks
        .iter()
        .enumerate()
        .filter(|&(position, block)| {
            position != entry
                && block.start != ir.entry
                && reached[position]
                && jumped[position]
                && kept.binary_search(&block.start).is_err()
                && (is_function_start(callees, block.start, arm)
                    || callee_frame_entry(
                        callees,
                        ir,
                        &index,
                        entry,
                        position,
                        framed_mode,
                        framed_jump.as_deref(),
                        &mut frame_checks,
                    ))
        })
        .map(|(_, block)| block.start)
        .collect();
    starts.sort_unstable();
    starts
}

/// A direct, non-adjacent jump from a frameless entry block or immediately
/// after the function restores its saved link. The tail-call pass still
/// verifies the ABI state at this jump.
fn arm_frame_exit(block: &IrBlock, entry: bool, destination: u64, mode: ArmMode) -> bool {
    use crate::arm32::{DecodeProfile, decode_with_profile};

    let Some((jump, preceding)) = block.instructions.split_last() else {
        return false;
    };
    if jump.status != LiftStatus::Exact
        || jump.address.checked_add(u64::from(jump.size)) == Some(destination)
    {
        return false;
    }
    if entry
        && preceding.iter().all(|instruction| {
            instruction.status == LiftStatus::Exact
                && instruction.effects.iter().all(|effect| match effect {
                    Effect::Nop | Effect::Flags { .. } => true,
                    Effect::Write {
                        destination: crate::ir::Location::Register { slice },
                        ..
                    } => matches!(
                        slice.root.as_str(),
                        "arm_r0" | "arm_r1" | "arm_r2" | "arm_r3" | "arm_r12"
                    ),
                    _ => false,
                })
        })
    {
        return true;
    }
    let Some(previous) = preceding.last() else {
        return false;
    };
    let mut raw = [0; 4];
    decode_hex_into(&previous.bytes, &mut raw).is_some_and(|len| {
        len == previous.size as usize
            && len <= raw.len()
            && previous.status == LiftStatus::Exact
            && decode_with_profile(mode, &raw[..len], previous.address, DecodeProfile::System)
                .restores_link_register()
            && previous.effects.iter().any(|effect| matches!(
                effect,
                Effect::Write {
                    destination: crate::ir::Location::Register { slice },
                    value: crate::ir::Value::Read { location },
                    ..
                } if slice.root == "arm_r14" && matches!(location.as_ref(), crate::ir::Location::Memory { .. })
            ))
    })
}

/// A new frame whose first instruction saves the caller's link, and whose
/// recorded blocks lie on their own side of the caller. Splitting such a
/// path cannot turn a join back into an apparent separate function.
fn callee_frame_entry(
    callees: &dyn CalleeSource,
    ir: &FunctionIr,
    index: &InputMap<u64, usize>,
    entry: usize,
    candidate: usize,
    mode: Option<ArmMode>,
    framed_jump: Option<&[bool]>,
    remaining: &mut usize,
) -> bool {
    let Some(mode) = mode else {
        return false;
    };
    let start = ir.blocks[candidate].start;
    if *remaining == 0
        || !framed_jump.is_some_and(|framed| framed[candidate])
        || !arm_frame_prologue(&ir.blocks[candidate], mode)
        || callees.start(start).is_some()
    {
        return false;
    }
    *remaining -= 1;
    let mut caller = vec![false; ir.blocks.len()];
    let mut work = vec![entry];
    let is_above = start > ir.entry;
    while let Some(position) = work.pop() {
        if position == candidate || std::mem::replace(&mut caller[position], true) {
            continue;
        }
        let block = &ir.blocks[position];
        if (block.start >= start) == is_above {
            return false;
        }
        work.extend(
            block
                .successors
                .iter()
                .filter_map(|address| index.get(address)),
        );
    }
    let mut seen = vec![false; ir.blocks.len()];
    let mut returns = false;
    work.push(candidate);
    while let Some(position) = work.pop() {
        if std::mem::replace(&mut seen[position], true) {
            continue;
        }
        let block = &ir.blocks[position];
        if caller[position]
            || block.start < start
            || block
                .instructions
                .iter()
                .any(|instruction| instruction.status != LiftStatus::Exact)
            || block
                .successors
                .iter()
                .any(|address| !index.contains_key(address))
        {
            return false;
        }
        if !is_above && block.start >= ir.entry {
            return false;
        }
        returns |= block.instructions.last().is_some_and(|last| {
            last.effects
                .iter()
                .any(|effect| matches!(effect, Effect::Arm32Return { .. }))
        });
        work.extend(
            block
                .successors
                .iter()
                .filter_map(|address| index.get(address)),
        );
    }
    returns
}

fn arm_frame_prologue(block: &IrBlock, mode: ArmMode) -> bool {
    let Some(instruction) = block.instructions.first() else {
        return false;
    };
    if instruction.status != LiftStatus::Exact {
        return false;
    }
    let mut raw = [0; 4];
    match (mode, decode_hex_into(&instruction.bytes, &mut raw)) {
        // Thumb PUSH (T1), Thumb STMDB SP! (T2), and unconditional A32
        // STMDB SP!. In each form the register list has to include LR.
        (ArmMode::Thumb, Some(2)) => u16::from_le_bytes([raw[0], raw[1]]) & 0xff00 == 0xb500,
        (ArmMode::Thumb, Some(4)) => {
            u16::from_le_bytes([raw[0], raw[1]]) == 0xe92d
                && u16::from_le_bytes([raw[2], raw[3]]) & 0xe000 == 0x4000
        }
        (ArmMode::Arm, Some(4)) => u32::from_le_bytes(raw) & 0xffff_e000 == 0xe92d_4000,
        _ => false,
    }
}

/// Leave the blocks of `starts` (ascending) out of `ir`, with the blocks
/// only reachable through them.
pub fn leave_out(ir: &mut FunctionIr, starts: &[u64]) {
    if starts.is_empty() {
        return;
    }
    let index: InputMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let Some(&entry) = index.get(&ir.entry) else {
        return;
    };
    // What the entry reaches, with and without entering a left-out start.
    let reach = |blocked: &[u64]| {
        let mut seen = vec![false; ir.blocks.len()];
        let mut work = vec![entry];
        seen[entry] = true;
        while let Some(position) = work.pop() {
            for successor in &ir.blocks[position].successors {
                if blocked.binary_search(successor).is_ok() {
                    continue;
                }
                if let Some(&next) = index.get(successor)
                    && !std::mem::replace(&mut seen[next], true)
                {
                    work.push(next);
                }
            }
        }
        seen
    };
    let all = reach(&[]);
    let keep = reach(starts);
    // Only what the left-out starts alone made reachable goes; a block the
    // entry never reached stays, for the builder to report as unreachable.
    let mut position = 0;
    ir.blocks.retain(|_| {
        let kept = keep[position] || !all[position];
        position += 1;
        kept
    });
    let (mut exact, mut partial, mut opaque) = (0, 0, 0);
    for instruction in ir.blocks.iter().flat_map(|block| &block.instructions) {
        match instruction.status {
            LiftStatus::Exact => exact += 1,
            LiftStatus::Partial => partial += 1,
            LiftStatus::Opaque => opaque += 1,
        }
    }
    ir.exact_count = exact;
    ir.partial_count = partial;
    ir.opaque_count = opaque;
}

#[cfg(test)]
#[path = "tailcall_tests.rs"]
mod tests;
