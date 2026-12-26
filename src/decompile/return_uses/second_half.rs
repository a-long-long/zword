//! What the callers of a function of 32-bit code do with the second register
//! of its result (`pair_results`, semantic profile bit 60): EDX on i386, V1
//! under MIPS O32, R4 under the 32-bit PowerPC ABI, R1 on ARM.
//!
//! The direct calls of the image are read once from its code. The code behind a
//! call is analyzed and lifted as if a function began there, a few
//! instructions of it, so no decoder of its own is needed and the instruction
//! in a delay slot counts where it runs. A caller that reads the register
//! before anything writes it says that the function returns something in it.
//!
//! Nothing says no here. That takes a proof that the image names the function
//! nowhere else, and position-independent code forms such an address from
//! parts.

use iced_x86::{Decoder, DecoderOptions, FlowControl, InstructionInfoFactory};

mod arm32;

use super::super::pair_results::SecondResult;
use super::{MAX_CALL_SITES, RdxAccess, Sites, rdx_access};
use crate::analysis::{AnalysisProfile, Limits};
use crate::arm32::ArmMode;
use crate::image::Image;
use crate::ir::{Effect, InstructionIr, IrBlock, LiftStatus, Location, Value};
use crate::ssa::{Read, Variable, effect_variables, native_arm_effect_variables};
use crate::{mips64, power};

/// The code read behind one call.
const LIMITS: Limits = Limits {
    max_instructions: 48,
    max_blocks: 16,
};

/// The instructions of i386 and ARM32 code looked at behind one call before it
/// is analyzed ([`edx_may_be_read`]), more than [`LIMITS`] ever lets in.
const MAX_LOOKED_AT: usize = 256;

/// The code of an image read for its calls.
const MAX_CODE_BYTES: u64 = 512 << 20;

/// The CPUs whose calls are read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Cpu {
    I386,
    /// The MIPS I and R5900 lift, little-endian.
    MipsI,
    Mips32(mips64::Variant),
    Power(power::Variant),
    Arm32,
}

impl Cpu {
    fn of(image: &Image) -> Option<Self> {
        use super::super::abi::AbiId;
        let architecture = image.info.architecture.as_str();
        match AbiId::default_for(&image.info.format, architecture)? {
            AbiId::I386Cdecl => Some(Self::I386),
            AbiId::MipsO32 => Some(Self::MipsI),
            AbiId::Mips32O32 => mips64::Variant::for_architecture(architecture).map(Self::Mips32),
            AbiId::Ppc32Sysv => power::Variant::for_architecture(architecture).map(Self::Power),
            AbiId::Aapcs32 | AbiId::Aapcs32Vfp => Some(Self::Arm32),
            _ => None,
        }
    }

    /// The register, by its name in the lift.
    const fn register(self) -> &'static str {
        match self {
            Self::I386 => "edx",
            Self::MipsI => "mips_r3",
            Self::Mips32(_) => "mips32_r3",
            Self::Power(_) => "ppc32_r4",
            Self::Arm32 => "arm_r1",
        }
    }
}

/// The direct calls of an image: the address behind each, by its target. Code
/// of the Thumb instruction set has bit 0 set in both.
pub(in super::super) struct DirectCalls {
    cpu: Cpu,
    calls: Sites,
}

impl DirectCalls {
    /// `None` for an image of another CPU, and where a read fails.
    pub(in super::super) fn build(image: &Image) -> Option<Self> {
        let cpu = Cpu::of(image)?;
        let segments = image.info.segments.iter().filter(|part| part.executable);
        let segments: Vec<(u64, u64)> = segments
            .map(|part| (part.address, part.file_size.min(part.memory_size)))
            .filter(|&(_, backed)| backed != 0)
            .collect();
        let total = segments
            .iter()
            .try_fold(0u64, |sum, &(_, backed)| sum.checked_add(backed))?;
        let lowest = segments.iter().map(|part| part.0).min()?;
        let highest = segments
            .iter()
            .try_fold(0, |end, part| Some(part.0.checked_add(part.1)?.max(end)))?;
        if total > MAX_CODE_BYTES {
            return None;
        }
        let mut calls = Sites::for_code(lowest, highest);
        let arm32 = cpu == Cpu::Arm32;
        if arm32 {
            super::float_results::each_arm32_branch(image, &segments, |at, target, call| {
                if call {
                    calls.push(target, at + 4);
                }
            })?;
        }
        for &(start, backed) in segments.iter().filter(|_| !arm32) {
            let bytes = super::super::arm32_calls::read_segment(image, start, backed)?;
            cpu.each_call(&bytes, start, |target, next| {
                if image.is_executable_address(target) {
                    calls.push(target, next);
                }
            });
            if super::super::cancel::requested() {
                return None;
            }
        }
        calls.finish();
        Some(Self { cpu, calls })
    }

    /// What the callers do with the register, where one of them reads it.
    pub(in super::super) fn second_result(
        &self,
        image: &Image,
        analysis: AnalysisProfile,
        entry: u64,
    ) -> Option<SecondResult> {
        let sites = |place: u64| {
            let rows = self.calls.targeting(place);
            let next: Vec<u64> = rows.iter().take(MAX_CALL_SITES).map(|row| row.1).collect();
            next
        };
        let sites = if self.cpu == Cpu::Arm32 {
            // A branch to the same address in the other instruction set is
            // data, or code read in the wrong one.
            match crate::analysis::observed_arm_mode_with(image, entry, true) {
                Some(mode) => sites(super::float_results::place((entry, mode))),
                None => {
                    let (arm, thumb) = (sites(entry), sites(entry | 1));
                    if thumb.len() > arm.len() { thumb } else { arm }
                }
            }
        } else {
            sites(entry)
        };
        for next in sites {
            let counts = !self.begins(image, next) && !self.conditional(image, next);
            if counts && self.reads_first(image, analysis, next) {
                return Some(SecondResult::Read { call: next });
            }
        }
        None
    }

    /// Whether a function ends in front of `next`, or a function or data begins
    /// there: the call in front of it does not come back.
    fn begins(&self, image: &Image, next: u64) -> bool {
        let arm32 = self.cpu == Cpu::Arm32;
        let address = if arm32 { next & !1 } else { next };
        let extents = image.function_extents();
        let last = extents.range(..address).next_back();
        if last.is_some_and(|(_, end)| *end == Some(address)) || extents.contains_key(&address) {
            return true;
        }
        let called = |place: u64| self.calls.targeting(place).iter().next().is_some();
        if called(next) {
            return true;
        }
        // A halfword that fills the space up to the next function.
        let filled = next & 3 == 3 && called(next + 2) && {
            let mut filler = [0; 2];
            image
                .read_code_into(address, &mut filler)
                .is_ok_and(|filler| matches!(filler, [0, 0xbf] | [0xc0, 0x46] | [0, 0]))
        };
        filled || arm32 && image.arm32_location(address) == Some(crate::arm32::ArmLocation::Data)
    }

    /// Whether the call in front of `next` is made under a condition. A read
    /// behind it may stand under the opposite one, of what was there before.
    fn conditional(&self, image: &Image, next: u64) -> bool {
        if self.cpu != Cpu::Arm32 {
            return false;
        }
        let address = next & !1;
        if next & 1 == 0 {
            let mut word = [0; 4];
            let word = image.read_code_into(address.wrapping_sub(4), &mut word);
            // `blx` to an address has no condition.
            return word.is_ok_and(|word| word.last().is_none_or(|top| top >> 4 < 0xe));
        }
        // The call is the last instruction of an `it` block of up to four.
        (0..=6).any(|halves| {
            let mut it = [0; 2];
            let at = address.wrapping_sub(6 + 2 * halves);
            image.read_code_into(at, &mut it).is_ok_and(|it| match it {
                &[low, 0xbf] if low & 0xf != 0 => {
                    let between = 3 - u64::from((low & 0xf).trailing_zeros());
                    (between..=2 * between).contains(&halves)
                }
                _ => false,
            })
        })
    }

    /// Whether the code from `next`, the address behind a call, reads the
    /// register at a place that no path from there has written it for.
    fn reads_first(&self, image: &Image, analysis: AnalysisProfile, next: u64) -> bool {
        let may = match self.cpu {
            Cpu::I386 => edx_may_be_read(image, next),
            Cpu::Arm32 => arm32::may_be_read(image, next),
            _ => true,
        };
        may && self.reads_by_graph(image, analysis, next)
    }

    fn reads_by_graph(&self, image: &Image, analysis: AnalysisProfile, next: u64) -> bool {
        let (address, mode) = match self.cpu {
            Cpu::Arm32 if next & 1 == 1 => (next & !1, Some(ArmMode::Thumb)),
            Cpu::Arm32 => (next, Some(ArmMode::Arm)),
            _ => (next, None),
        };
        let graph =
            crate::analysis::analyze_function_with_profile(image, address, LIMITS, analysis, mode);
        let Ok(graph) = graph else {
            return false;
        };
        let profile = super::super::profile::current();
        let profile = super::super::profile::for_graph(profile, &graph);
        let ir = crate::ir::lift_function_for_profile(&graph, profile);
        let at = |start: u64| ir.blocks.iter().position(|block| block.start == start);
        // Whether a path comes to a block with the register as the call left
        // it, and whether one does after a write.
        let mut comes = vec![(false, false); ir.blocks.len()];
        let mut waiting = Vec::new();
        let first = at(ir.entry);
        if let Some(first) = first {
            comes[first].0 = true;
            waiting.push(first);
        }
        let mut reads = Vec::new();
        while let Some(index) = waiting.pop() {
            let block = &ir.blocks[index];
            let (kept, written) = comes[index];
            let access = self.first_access(block, ir.schema_version);
            if access == Access::Read {
                reads.push(index);
            }
            let none = access == Access::None;
            let leaves = (kept && none, written || !none);
            for to in block.successors.iter().filter_map(|&to| at(to)) {
                // Behind the call again, the register is new.
                if Some(to) == first {
                    continue;
                }
                let before = comes[to];
                let after = (before.0 || leaves.0, before.1 || leaves.1);
                if after != before {
                    comes[to] = after;
                    waiting.push(to);
                }
            }
        }
        reads.into_iter().any(|index| comes[index] == (true, false))
    }

    fn first_access(&self, block: &IrBlock, schema: u32) -> Access {
        for instruction in &block.instructions {
            match self.access(instruction, schema) {
                Access::None => {}
                access => return access,
            }
        }
        Access::None
    }

    /// What an instruction does with the register. One that is not modeled ends
    /// the path, and so does a call: what it is passed is not looked at.
    fn access(&self, instruction: &InstructionIr, schema: u32) -> Access {
        if self.cpu == Cpu::I386 {
            let Some(bytes) = crate::ir::decode_hex(&instruction.bytes) else {
                return Access::Ends;
            };
            let mut decoder =
                Decoder::with_ip(32, &bytes, instruction.address, DecoderOptions::NONE);
            let decoded = decoder.decode();
            let known = !decoded.is_invalid();
            return match rdx_access(&mut InstructionInfoFactory::new(), &decoded) {
                RdxAccess::Read if known => Access::Read,
                RdxAccess::None if known && !is_call(instruction) => Access::None,
                _ => Access::Ends,
            };
        }
        if instruction.status != LiftStatus::Exact {
            return Access::Ends;
        }
        let root = self.cpu.register();
        let is = |read: &Read<'_>| match read {
            Read::Root(name) => *name == root,
            Read::Variable(Variable::Register { root: name }) => name == root,
            Read::Variable(_) => false,
        };
        let mut ends = false;
        for effect in &instruction.effects {
            let (mut reads, mut writes) = (false, false);
            // Behind a write under a condition a read may stand under the
            // same one.
            if keeps(effect, root) {
                return Access::Ends;
            }
            match effect {
                Effect::Call { .. }
                | Effect::AbiCall { .. }
                | Effect::Opaque { .. }
                | Effect::BoundedOpaque { .. } => return Access::Ends,
                _ => {}
            }
            if let Some((read, written)) = effect_variables(effect, schema) {
                reads = read.into_iter().any(|one| is(&Read::Variable(one)));
                writes = written.into_iter().any(|one| is(&Read::Variable(one)));
            } else if native_arm_effect_variables(
                effect,
                &mut |one| reads |= is(&one),
                &mut |one| writes |= is(&one),
            )
            .is_none()
            {
                return Access::Ends;
            }
            // An effect behind another one of the instruction sees what that wrote.
            if reads && !ends {
                return Access::Read;
            }
            ends |= writes;
        }
        if ends { Access::Ends } else { Access::None }
    }
}

/// Whether an instruction writes a register or leaves it as it is.
fn keeps(effect: &Effect, root: &str) -> bool {
    let own = |value: &Value| {
        matches!(value, Value::Read { location }
            if matches!(&**location, Location::Register { slice } if slice.root == root))
    };
    matches!(effect, Effect::Write {
        destination: Location::Register { slice },
        value: Value::Select { when_true, when_false, .. },
        ..
    } if slice.root == root && (own(when_true) || own(when_false)))
}

/// What a path does first with the register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Access {
    None,
    Read,
    /// It writes the register, or nothing is known from there on.
    Ends,
}

fn is_call(instruction: &InstructionIr) -> bool {
    let call = |effect: &Effect| matches!(effect, Effect::Call { .. } | Effect::AbiCall { .. });
    instruction.effects.iter().any(call)
}

impl Cpu {
    /// Every direct call of a piece of code, by its target and the address
    /// behind it, past a delay slot. ARM code is read by the caller.
    fn each_call(self, code: &[u8], start: u64, mut each: impl FnMut(u64, u64)) {
        let words = |word: &dyn Fn([u8; 4]) -> u32, each: &mut dyn FnMut(u32, u64)| {
            for (index, bytes) in code.chunks_exact(4).enumerate() {
                let bytes = bytes.try_into().expect("four bytes");
                each(word(bytes), start + 4 * index as u64);
            }
        };
        let mips = |word: u32, at: u64, each: &mut dyn FnMut(u64, u64)| {
            if word >> 26 == 3 {
                // `jal`: a word of the 256 MiB the delay slot is in.
                let region = at.wrapping_add(4) & 0xf000_0000;
                each(region | u64::from(word & 0x03ff_ffff) << 2, at + 8);
            } else if word >> 16 == 0x0411 {
                // `bal`.
                let words = i64::from(word as u16 as i16) + 1;
                each(at.wrapping_add_signed(4 * words) & 0xffff_ffff, at + 8);
            }
        };
        match self {
            Self::I386 => {
                for (index, bytes) in code.windows(5).enumerate() {
                    if let &[0xe8, a, b, c, d] = bytes {
                        let next = start + index as u64 + 5;
                        let distance = i64::from(i32::from_le_bytes([a, b, c, d]));
                        each(next.wrapping_add_signed(distance) & 0xffff_ffff, next);
                    }
                }
            }
            Self::MipsI => words(&u32::from_le_bytes, &mut |word, at| {
                mips(word, at, &mut each);
            }),
            Self::Mips32(variant) => words(&|bytes| variant.word(bytes), &mut |word, at| {
                mips(word, at, &mut each);
            }),
            Self::Power(variant) => words(&|bytes| variant.word(bytes), &mut |word, at| {
                // `bl`: opcode 18, no absolute address, with the link bit.
                if word & 0xfc00_0003 == 0x4800_0001 {
                    let distance = i64::from((word << 6) as i32 >> 6) & !3;
                    each(at.wrapping_add_signed(distance) & 0xffff_ffff, at + 4);
                }
            }),
            Self::Arm32 => {}
        }
    }
}

/// Whether a path through the i386 code from `start` may come to a read of EDX
/// before anything writes it. This follows the instructions alone, which is
/// cheap: most code behind a call calls again or writes EDX. Where a path is
/// not followed the answer is yes, and the analysis decides.
fn edx_may_be_read(image: &Image, start: u64) -> bool {
    let mut factory = InstructionInfoFactory::new();
    let mut seen = std::collections::HashSet::new();
    let mut waiting = vec![start];
    while let Some(mut at) = waiting.pop() {
        while seen.insert(at) {
            if seen.len() > MAX_LOOKED_AT {
                return true;
            }
            let mut bytes = [0; 15];
            let Ok(bytes) = image.read_code_into(at, &mut bytes) else {
                break;
            };
            let decoded = Decoder::with_ip(32, bytes, at, DecoderOptions::NONE).decode();
            if decoded.is_invalid() {
                break;
            }
            match rdx_access(&mut factory, &decoded) {
                RdxAccess::Read => return true,
                RdxAccess::None => {}
                RdxAccess::Write | RdxAccess::Unknown => break,
            }
            match decoded.flow_control() {
                FlowControl::Next | FlowControl::Interrupt => at = decoded.next_ip(),
                FlowControl::ConditionalBranch => {
                    waiting.push(decoded.near_branch_target());
                    at = decoded.next_ip();
                }
                FlowControl::UnconditionalBranch => at = decoded.near_branch_target(),
                FlowControl::Call
                | FlowControl::IndirectCall
                | FlowControl::Return
                | FlowControl::Exception => break,
                FlowControl::IndirectBranch | FlowControl::XbeginXabortXend => return true,
            }
        }
    }
    false
}
