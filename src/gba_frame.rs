//! Pops of a stack frame the function never made, in Game Boy Advance code.
//!
//! libgcc's assembly has several routines share one ending, so a piece that
//! only pops and returns can be listed as a function. Read alone, its `POP`
//! loads words above the stack pointer it was entered with, which looks like
//! stack parameters. It is none of those: AAPCS32 lets a function read its
//! stack parameters but not move SP past them, because the caller releases
//! them. A load or a `LDM SP` that leaves SP alone is therefore never one of
//! the pops found here, nor is a pop whose stack height is not known.

use std::collections::{BTreeMap, BTreeSet};

use crate::{
    analysis::{FunctionGraph, InstructionRecord},
    arm32::ArmMode,
    gba_flow::thumb_writes,
    ir::decode_hex_into,
};

/// Why a function with such a pop is partial, as its pseudocode says.
pub(crate) const FOREIGN_POP: &str = "this pops a stack frame the function did not make: the code is \
     likely the end of other functions, not one of its own";

/// What an instruction does to the stack pointer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Keep,
    /// Moves it down by so many bytes, or up when negative.
    Move(i64),
    /// Loads registers from it and moves it up past them.
    Pop(i64),
    /// Anything else that may write it.
    Unknown,
}

fn thumb_step(half: u16) -> Step {
    let listed = i64::from((half & 0x01ff).count_ones()) * 4;
    match half >> 8 {
        0xb4 | 0xb5 => Step::Move(listed),
        0xbc | 0xbd => Step::Pop(listed),
        0xb0 => {
            let size = i64::from(half & 0x7f) * 4;
            Step::Move(if half & 0x80 != 0 { size } else { -size })
        }
        // SWI keeps SP, and so does a call.
        0xdf | 0xf0.. => Step::Keep,
        _ if thumb_writes(half) >> 13 & 1 != 0 => Step::Unknown,
        _ => Step::Keep,
    }
}

fn arm_step(word: u32) -> Step {
    let field = |shift: u32| word >> shift & 15;
    let always = word >> 28 == 14;
    let load = word & 0x0010_0000 != 0;
    // Transfers with write-back: post-indexed, or W.
    let moves_base = word & 0x0120_0000 != 0x0100_0000;
    let step = match word >> 25 & 7 {
        // MSR: another mode has another SP.
        0 | 1 if word & 0x0db0_f000 == 0x0120_f000 && word & 0x0fff_fff0 != 0x012f_ff10 => {
            return Step::Unknown;
        }
        0 if word & 0x90 == 0x90 => {
            if field(12) == 13 || field(16) == 13 && moves_base {
                Step::Unknown
            } else {
                Step::Keep
            }
        }
        // ADD SP, SP, #n and SUB SP, SP, #n.
        1 if matches!(word & 0x0fef_f000, 0x028d_d000 | 0x024d_d000) => {
            let size = i64::from((word & 0xff).rotate_right(field(8) * 2));
            Step::Move(if word & 0x0080_0000 != 0 { -size } else { size })
        }
        // TST, TEQ, CMP and CMN write no register.
        0 | 1 if field(12) == 13 && word & 0x0180_0000 != 0x0100_0000 => Step::Unknown,
        0 | 1 => Step::Keep,
        // STR Rd, [SP, #-n]! and LDR Rd, [SP], #n.
        2 if word & 0x0fff_0000 == 0x052d_0000 => Step::Move(i64::from(word & 0xfff)),
        2 if word & 0x0fff_0000 == 0x049d_0000 && field(12) != 13 => {
            Step::Pop(i64::from(word & 0xfff))
        }
        2 | 3 if field(16) == 13 && moves_base || load && field(12) == 13 => Step::Unknown,
        2 | 3 => Step::Keep,
        4 => {
            let size = i64::from((word & 0xffff).count_ones()) * 4;
            match word & 0x0fff_0000 {
                0x092d_0000 => Step::Move(size),
                0x08bd_0000 if word & 0x2000 == 0 => Step::Pop(size),
                _ if field(16) == 13 && word & 0x0020_0000 != 0 => Step::Unknown,
                _ if load && word & 0x2000 != 0 => Step::Unknown,
                _ => Step::Keep,
            }
        }
        5 => Step::Keep,
        7 if word & 0x0100_0000 != 0 => Step::Keep,
        _ => Step::Unknown,
    };
    match step {
        Step::Keep => Step::Keep,
        _ if always => step,
        // Under a condition, SP afterwards is one of two values.
        _ => Step::Unknown,
    }
}

fn step(mode: ArmMode, record: &InstructionRecord) -> Step {
    let mut bytes = [0; 4];
    match (mode, decode_hex_into(&record.bytes, &mut bytes)) {
        (ArmMode::Thumb, Some(2 | 4)) => thumb_step(u16::from_le_bytes([bytes[0], bytes[1]])),
        (ArmMode::Arm, Some(4)) => arm_step(u32::from_le_bytes(bytes)),
        _ => Step::Unknown,
    }
}

/// The instructions of a GBA function that pop words above the stack pointer
/// it was entered with.
pub(crate) fn foreign_pops(graph: &FunctionGraph) -> BTreeSet<u64> {
    let mut found = BTreeSet::new();
    let Some(mode) = graph
        .arm_mode
        .filter(|_| graph.format == crate::gba::FORMAT)
    else {
        return found;
    };
    let blocks = graph
        .blocks
        .iter()
        .map(|block| (block.start, block))
        .collect::<BTreeMap<_, _>>();
    // Bytes on the stack at a block's start, `None` where that is not one
    // number. A block is read again only when it loses its number.
    let mut heights = BTreeMap::from([(graph.entry, Some(0_i64))]);
    let mut waiting = vec![graph.entry];
    while let Some(start) = waiting.pop() {
        let Some(block) = blocks.get(&start) else {
            continue;
        };
        let mut height = heights.get(&start).copied().flatten();
        for record in &block.instructions {
            height = height.and_then(|height| match step(mode, record) {
                Step::Keep => Some(height),
                Step::Move(size) => Some(height + size),
                Step::Pop(size) => Some(height - size),
                Step::Unknown => None,
            });
        }
        for &to in &block.successors {
            let merged = match heights.get(&to) {
                None => height,
                Some(&before) if before == height => continue,
                Some(None) => continue,
                Some(_) => None,
            };
            heights.insert(to, merged);
            waiting.push(to);
        }
    }
    for block in &graph.blocks {
        let mut height = heights.get(&block.start).copied().flatten();
        for record in &block.instructions {
            let Some(now) = height else { break };
            height = match step(mode, record) {
                Step::Keep => Some(now),
                Step::Move(size) => Some(now + size),
                Step::Pop(size) => {
                    if size > now {
                        found.insert(record.address);
                    }
                    Some(now - size)
                }
                Step::Unknown => None,
            };
        }
    }
    found
}

#[cfg(test)]
#[path = "gba_frame_tests.rs"]
mod tests;
