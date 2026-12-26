//! References from the code of a Game Boy Advance ROM (`crate::gba`).
//!
//! Beside direct branches, the calls and jumps through a register that
//! holds an address the code just loaded from its literal pool. ARMv4T has
//! no `BLX`, so this is how one instruction set calls the other and how the
//! ROM calls code in RAM. Values are followed along the function's straight
//! code only; one kept in a stack slot or across a call is not.
//!
//! An address in a literal pool and one that `ADR` makes from the program
//! counter are listed at the instruction that puts them in a register, whatever
//! becomes of the register. An offset that a later instruction adds is not.

use iced_x86::FlowControl;

use super::{RefKind, Scan};
use crate::{
    analysis::{InstructionDecoder, InstructionSet},
    arm32::{ArmMode, DecodeProfile},
    discovery::PoolRegisters,
    gba, gba_flow,
    image::Image,
};

/// Instructions one batch of functions reads to tell far jumps from calls.
/// They are counted by batch and not by image because a scan that stops at
/// its deadline goes on at the next batch with nothing but its rows: so an
/// index does not depend on where that was.
const MAX_FAR_STEPS: u64 = 1 << 19;

/// What the functions of one batch share: many call the same far targets.
pub(super) fn far_branches() -> gba_flow::FarBranches {
    gba_flow::FarBranches::new(MAX_FAR_STEPS)
}

/// Record the references of one function. A `BX` that a branch reaches past
/// the instruction that explains it is read as after that instruction: what
/// is recorded then holds on that way.
pub(super) fn scan(
    scan: &mut Scan<'_>,
    image: &Image,
    mode: ArmMode,
    far: &mut gba_flow::FarBranches,
) -> bool {
    let read = |address: u64, size: usize| image.read_code(address, size).ok();
    let mut registers = PoolRegisters::default();
    let mut pools = std::collections::BTreeSet::new();
    let mut run = scan.start;
    let mut cursor = scan.start;
    while cursor < scan.end {
        if pools.contains(&(cursor & !3)) {
            cursor = (cursor & !3) + 4;
            run = cursor;
            continue;
        }
        let pc = cursor;
        let want = (scan.end - pc).min(4) as usize;
        let Some(bytes) = read(pc, want) else {
            return pc != scan.start;
        };
        let decoded = InstructionDecoder::with_arm32_profile(
            InstructionSet::Arm32(mode),
            &bytes,
            pc,
            DecodeProfile::System,
        )
        .decode();
        let size = decoded.len();
        let Some(code) = bytes.get(..size).filter(|code| !code.is_empty()) else {
            scan.coverage.invalid_instructions += 1;
            return true;
        };
        scan.coverage.instructions_decoded += 1;
        scan.coverage.bytes_decoded += size as u64;
        cursor += size as u64;
        // The decoder gives an SWI under a condition no flow.
        let conditional = mode == ArmMode::Arm && gba::is_conditional_swi(code);
        let Some(flow) = decoded
            .flow()
            .or_else(|| conditional.then_some(FlowControl::Next))
            .or_else(|| gba_flow::missing_flow(mode, code))
            .filter(|_| gba_flow::on_arm7tdmi(mode, code))
        else {
            scan.coverage.invalid_instructions += 1;
            registers = PoolRegisters::default();
            continue;
        };
        let direct = decoded.direct_target(pc);
        let slot = super::arm32_literal_pool(mode, code, pc);
        pools.extend(slot.map(|slot| slot & !3));
        // A load from elsewhere than a word boundary rotates the word.
        let loaded = slot.filter(|slot| slot.is_multiple_of(4)).and_then(|slot| {
            let word = image.read_mapped_bytes(slot, 4).ok()?.bytes;
            Some((slot, u32::from_le_bytes(word.try_into().ok()?)))
        });
        // The address of a string, a table or a variable: every word of a
        // literal pool that is a mapped address.
        if let Some((_, word)) = loaded {
            scan.data(RefKind::ImmediateAddress, pc, word.into(), size);
        } else if let Some(made) = gba_flow::made_address(mode, code, pc) {
            scan.data(RefKind::DataAddress, pc, made, size);
        }
        let callee = direct
            .filter(|_| flow == FlowControl::Call && mode == ArmMode::Thumb)
            .and_then(|target| read(target, 2))
            .and_then(|bytes| Some(u16::from_le_bytes(*bytes.first_chunk()?)));
        let refined = gba_flow::refine(mode, code, run, pc, direct, flow, far, &read);
        let pointed = registers
            .step(mode, code, pc, loaded, callee)
            .map(|branch| branch.target);
        if let Some((target, _)) = gba_flow::state_change(mode, code, run, pc, &read) {
            scan.transfer(RefKind::Jump, pc, target, size);
        } else {
            match (refined, pointed.or(direct)) {
                (FlowControl::Call, Some(target)) => {
                    scan.transfer(RefKind::Call, pc, target, size);
                }
                (FlowControl::IndirectCall, _) if pointed.is_some() => {
                    scan.transfer(RefKind::Call, pc, pointed.unwrap_or_default(), size);
                }
                (FlowControl::IndirectBranch, _) if pointed.is_some() => {
                    scan.transfer(RefKind::Jump, pc, pointed.unwrap_or_default(), size);
                }
                (FlowControl::UnconditionalBranch, Some(target)) => {
                    scan.transfer(RefKind::Jump, pc, target, size);
                }
                (FlowControl::ConditionalBranch, Some(target)) => {
                    scan.transfer(RefKind::ConditionalBranch, pc, target, size);
                }
                _ => {}
            }
        }
        if matches!(
            refined,
            FlowControl::Return | FlowControl::UnconditionalBranch | FlowControl::IndirectBranch
        ) || !conditional && gba::is_reset(code)
        {
            registers = PoolRegisters::default();
            run = cursor;
        }
    }
    true
}

#[cfg(test)]
#[path = "gba_tests.rs"]
mod tests;
