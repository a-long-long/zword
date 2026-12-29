use iced_x86::FlowControl;
use serde::{Deserialize, Serialize};
use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv7::{ConditionCode, DecodeError, InstDecoder, Instruction, Opcode, Operand};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ArmMode {
    Arm,
    Thumb,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ArmLocation {
    Code(ArmMode),
    Data,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DecodeProfile {
    Legacy,
    Transfers,
    Parallel,
    /// `Parallel`, and the A32 encodings the instruction decoder rejects as
    /// a class (`a32_system`): coprocessor transfers (`MCR`, `MRC`, `MCRR`,
    /// `MRRC`, `CDP`, `LDC`, `STC`), `SVC`, and the media instructions.
    /// ARM32 ELF analysis under the current profile (one-function commands,
    /// sweep v134) and v134 discovery only, so earlier graphs and plans stay
    /// as they were saved.
    System,
    /// `System`, and the A32 returns of an APCS frame ([`a32_apcs_return`]):
    /// `LDM sp, {..., fp, sp, pc}` and `LDMDB fp, {..., fp, sp, pc}` return,
    /// and with a condition they are conditional returns, as `POPcc
    /// {..., pc}` is under `System`. ARM32 ELF analysis under the current
    /// profile from the APCS analyzer on (one-function commands, sweep v134
    /// keys with semantic bit 97), for a function that opens with an APCS
    /// frame push ([`a32_apcs_prologue`]); every earlier graph keeps
    /// `System`.
    Frames,
    /// `System`, and the A32 `NOP` hint ([`A32_NOP`]) continues. The APCS
    /// analyzer's profile for a function without an APCS frame push at its
    /// entry, where a frame load of the PC stays the indirect branch it
    /// was; `Frames` has the hint too.
    Hints,
    /// `Frames` for the functions of a raw image, which begin where the
    /// processor starts: `CPS` and `CLREX` (`a32_system`) continue as well.
    /// Raw ARM32 views from 0.2.7 on; in ELF code they still end the path.
    RawFrames,
    /// `Hints` with what `RawFrames` adds.
    RawHints,
}

impl DecodeProfile {
    fn parallel(self) -> bool {
        matches!(
            self,
            Self::Parallel
                | Self::System
                | Self::Frames
                | Self::Hints
                | Self::RawFrames
                | Self::RawHints
        )
    }

    /// The A32 system encodings, the T32 stack return and the VFP words
    /// of `System`.
    fn system(self) -> bool {
        matches!(
            self,
            Self::System | Self::Frames | Self::Hints | Self::RawFrames | Self::RawHints
        )
    }

    /// The A32 `NOP` hint continues.
    fn hints(self) -> bool {
        self.frames() || matches!(self, Self::Hints | Self::RawHints)
    }

    /// The A32 returns of an APCS frame.
    fn frames(self) -> bool {
        matches!(self, Self::Frames | Self::RawFrames)
    }

    /// `CPS` and `CLREX` continue.
    fn processor_state(self) -> bool {
        matches!(self, Self::RawFrames | Self::RawHints)
    }
}

/// A32 instructions from a function's entry that are read for its APCS
/// frame push: `mov ip, sp`, an optional push of the argument registers of
/// a variadic function, the push itself; with room for a profiling call
/// before them.
pub(crate) const APCS_PROLOGUE_WORDS: usize = 8;

/// The frame push of the ARM Procedure Call Standard: `PUSH {..., fp, ip,
/// lr[, pc]}` with the condition always and without SP in its list.
/// `Some(true)` when the PC is listed.
pub(crate) fn a32_apcs_push(word: u32) -> Option<bool> {
    let list = word as u16;
    (word & 0xffff_0000 == 0xe92d_0000 && list & 0x7800 == 0x5800).then_some(list & 0x8000 != 0)
}

/// Whether the A32 code `bytes`, from a function's entry, opens with an
/// APCS frame push among its first instructions ([`a32_apcs_push`]); with
/// `with_pc`, one that lists the PC, as a frame the function returns from
/// by loading FP, SP and the PC has.
pub(crate) fn a32_apcs_prologue(bytes: &[u8], with_pc: bool) -> bool {
    bytes
        .chunks_exact(4)
        .take(APCS_PROLOGUE_WORDS)
        .filter_map(|word| a32_apcs_push(u32::from_le_bytes([word[0], word[1], word[2], word[3]])))
        .any(|pc| pc || !with_pc)
}

/// The A32 `NOP` hint with the condition always, which GCC emits to align
/// and in unoptimized code. The instruction decoder rejects it; under
/// `DecodeProfile::Frames` and `DecodeProfile::Hints` it continues at the
/// next instruction.
pub(crate) const A32_NOP: u32 = 0xe320_f000;

/// A load of the frame of the ARM Procedure Call Standard (APCS,
/// `-mapcs-frame`: the Linux kernel built with frame pointers).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ApcsLoad {
    /// 13 (`LDM sp, {...}`, increment after) or 11 (`LDMDB fp, {...}`).
    pub(crate) base: u32,
    pub(crate) list: u16,
    /// The condition field: 14 is always.
    pub(crate) condition: u8,
}

impl ApcsLoad {
    /// The displacement from the base of the word the lowest listed
    /// register is loaded from.
    pub(crate) fn start(self) -> i64 {
        if self.base == 13 {
            0
        } else {
            -4 * i64::from(self.list.count_ones())
        }
    }
}

/// The load of an APCS frame, `LDM sp, {..., fp, sp, ...}` or `LDMDB fp,
/// {..., fp, sp, ...}`: an A32 load multiple without write-back and without
/// the user-register bit whose list holds FP and SP and not IP. The frame
/// `MOV ip, sp; PUSH {..., fp, ip, lr, pc}` saved the caller's FP and SP
/// (as IP) in those words, so the load unwinds it whatever SP was
/// subtracted since. The PC or LR in the list says how it leaves: see
/// [`a32_apcs_return`] and [`a32_apcs_restore`].
fn a32_apcs_load(word: u32) -> Option<ApcsLoad> {
    let base = match word & 0x0fff_0000 {
        0x089d_0000 => 13,
        0x091b_0000 => 11,
        _ => return None,
    };
    let list = word as u16;
    let condition = (word >> 28) as u8;
    (condition != 15 && list & 0x3800 == 0x2800).then_some(ApcsLoad {
        base,
        list,
        condition,
    })
}

/// An APCS frame return: [`a32_apcs_load`] with the PC and without LR in
/// its list. It restores the callee-saved registers the frame holds, the
/// caller's FP and SP, and returns to the saved LR.
pub(crate) fn a32_apcs_return(word: u32) -> Option<ApcsLoad> {
    a32_apcs_load(word).filter(|load| load.list & 0xc000 == 0x8000)
}

/// An APCS frame restore that continues: [`a32_apcs_load`] with LR and
/// without the PC in its list, with the condition always, as GCC emits
/// before a tail call (`LDM sp, {fp, sp, lr}; B target`).
pub(crate) fn a32_apcs_restore(word: u32) -> Option<ApcsLoad> {
    a32_apcs_load(word).filter(|load| load.list & 0xc000 == 0x4000 && load.condition == 14)
}

#[path = "arm32_a32_extra.rs"]
mod a32_extra;
#[path = "arm32_a32_system.rs"]
mod a32_system;
#[path = "arm32_texts.rs"]
mod texts;
#[cfg(test)]
#[path = "arm32_texts_tests.rs"]
mod texts_tests;

#[derive(Debug, Clone, Copy)]
struct Direct {
    displacement: i32,
    pc_bias: u32,
    pc_alignment: u32,
    mode: ArmMode,
    flow: FlowControl,
}

#[derive(Debug)]
pub(crate) struct Decoded {
    instruction: Result<Instruction, DecodeError>,
    len: usize,
    flow: Option<FlowControl>,
    direct: Option<Direct>,
    extension: Option<Extension>,
    /// The instruction as [`texts`] corrects it: the A32 word, or the two
    /// halfwords of a T32 one with the first one high.
    corrected: Option<(ArmMode, u32)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VfpStack {
    pub(crate) load: bool,
    pub(crate) double: bool,
    pub(crate) first: u8,
    pub(crate) count: u8,
    pub(crate) condition: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum PreloadHint {
    DataRead,
    DataWrite,
    Instruction,
}

#[derive(Debug)]
enum Extension {
    Preload(PreloadHint, PreloadAddress),
    VfpStack(VfpStack),
    Vfp(VfpOperation, u32, Option<u8>),
    Parallel(ParallelOperation, [u8; 3], Option<u8>),
    /// An A32 encoding of `DecodeProfile::System`, with its flow.
    A32System(a32_system::Kind, u32, FlowControl),
    Unsupported,
}

#[derive(Debug, Clone, Copy)]
enum ParallelOperation {
    Uadd8,
    Sel,
}

#[derive(Debug)]
struct PreloadAddress {
    base: u8,
    positive: bool,
    offset: PreloadOffset,
}

#[derive(Debug)]
enum PreloadOffset {
    Immediate(u32),
    Register { index: u8, shift: u8, amount: u8 },
}

#[derive(Debug)]
enum VfpOperation {
    MoveRegister,
    MoveImmediate,
    MoveCore,
    Compare,
    ConvertInteger,
    MultiplyAccumulate,
    ReadStatus,
    Memory,
    /// Another VFP instruction IR schema 61 lifts (`DecodeProfile::System`
    /// only).
    Lifted,
}

impl Decoded {
    pub(crate) fn len(&self) -> usize {
        self.len
    }

    pub(crate) fn flow(&self) -> Option<FlowControl> {
        self.flow
    }

    pub(crate) fn direct_target(&self, address: u64) -> Option<u64> {
        self.direct?.target(address)
    }

    pub(crate) fn target_mode(&self) -> Option<ArmMode> {
        self.direct.map(|branch| branch.mode)
    }

    pub(crate) fn text(&self) -> String {
        if let Some((ArmMode::Arm, word)) = self.corrected
            && let Some(text) = texts::extend_and_add(word)
        {
            return text;
        }
        match &self.extension {
            Some(Extension::Preload(hint, address)) => return address.text(*hint),
            Some(Extension::Parallel(operation, [rd, rn, rm], condition)) => {
                let mnemonic = match operation {
                    ParallelOperation::Uadd8 => "uadd8",
                    ParallelOperation::Sel => "sel",
                };
                return format!(
                    "{mnemonic}{} {}, {}, {}",
                    condition_suffix(*condition),
                    core_register(*rd),
                    core_register(*rn),
                    core_register(*rm),
                );
            }
            Some(Extension::Vfp(operation, word, condition)) => {
                return operation.text(*word, *condition);
            }
            Some(Extension::A32System(kind, word, _)) => {
                if let Some(text) = kind.text(*word) {
                    return text;
                }
            }
            Some(Extension::VfpStack(stack)) => {
                let operation = if stack.load { "vpop" } else { "vpush" };
                let prefix = if stack.double { "d" } else { "s" };
                let registers = (stack.first..stack.first + stack.count)
                    .map(|register| format!("{prefix}{register}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                return format!(
                    "{operation}{} {{{registers}}}",
                    condition_suffix(stack.condition)
                );
            }
            _ => {}
        }
        if let Some((ArmMode::Thumb, word)) = self.corrected
            && let Some(text) = texts::coprocessor(word)
        {
            return text;
        }
        match &self.instruction {
            Ok(instruction) if self.corrected.is_some() => {
                texts::shift_amounts(instruction.to_string())
            }
            Ok(instruction) => instruction.to_string(),
            Err(error) => error.to_string(),
        }
    }

    pub(crate) fn vfp_stack(&self) -> Option<VfpStack> {
        match self.extension {
            Some(Extension::VfpStack(stack)) => Some(stack),
            _ => None,
        }
    }

    pub(crate) fn preload_hint(&self) -> Option<PreloadHint> {
        match self.extension {
            Some(Extension::Preload(hint, _)) => Some(hint),
            _ => None,
        }
    }

    pub(crate) fn unknown_flow(&self) -> bool {
        self.len != 0 && self.flow.is_none()
    }

    /// For an A32 return with a condition (`DecodeProfile::System`), the
    /// same return without the condition: the word whose execution is the
    /// conditional return's taken path.
    pub(crate) fn a32_return_word(&self) -> Option<u32> {
        match self.extension {
            Some(Extension::A32System(a32_system::Kind::ConditionalReturn, word, _)) => {
                Some(word & 0x0fff_ffff | 0xe000_0000)
            }
            _ => None,
        }
    }

    /// An unconditional pop of LR, without the PC, from the stack with
    /// write-back: `POP {..., lr}`, `LDMIA sp!, {..., lr}` or
    /// `LDR lr, [sp], #4`. Control continues at the next instruction with
    /// the caller's return address back in LR.
    pub(crate) fn restores_link_register(&self) -> bool {
        const LR: u16 = 1 << 14;
        const PC: u16 = 1 << 15;
        let Ok(instruction) = &self.instruction else {
            return false;
        };
        if instruction.condition != ConditionCode::AL || self.flow != Some(FlowControl::Next) {
            return false;
        }
        let [first, second, ..] = instruction.operands;
        let list = |operand| matches!(operand, Operand::RegList(mask) if mask & (LR | PC) == LR);
        match instruction.opcode {
            Opcode::POP => list(first),
            Opcode::LDM(true, false, _, false) => {
                matches!(first, Operand::RegWBack(reg, true) if reg.number() == 13) && list(second)
            }
            Opcode::LDR => {
                is_reg(first, 14)
                    && matches!(second, Operand::RegDerefPostindexOffset(reg, 4, true, _)
                        if reg.number() == 13)
            }
            _ => false,
        }
    }
}

/// The destination and its instruction set of the direct call (`BL`, or
/// `BLX` with an immediate) that the first instruction of `bytes` encodes
/// at `address` in `mode`; `None` for any other instruction, or for bytes
/// too short to hold it. Only the branch encodings are read, so this is
/// cheap enough to ask at every instruction of an image (`arm32_calls`).
pub(crate) fn direct_call(mode: ArmMode, bytes: &[u8], address: u64) -> Option<(u64, ArmMode)> {
    let direct = match (mode, bytes) {
        (ArmMode::Arm, [b0, b1, b2, b3, ..]) => {
            direct_a32(u32::from_le_bytes([*b0, *b1, *b2, *b3]))
        }
        (ArmMode::Thumb, [b0, b1, b2, b3, ..]) => direct_t32(
            u16::from_le_bytes([*b0, *b1]),
            u16::from_le_bytes([*b2, *b3]),
        ),
        _ => None,
    }?;
    if direct.flow != FlowControl::Call {
        return None;
    }
    Some((direct.target(address)?, direct.mode))
}

/// The address of the constant that `bytes`, one whole instruction at
/// `address` in `mode`, loads from beside the code: `LDR Rt, [PC, #imm]` or
/// `VLDR` of a single or double from there.
pub(crate) fn literal_address(mode: ArmMode, bytes: &[u8], address: u64) -> Option<u64> {
    let (offset, add) = match (mode, bytes) {
        (ArmMode::Arm, &[b0, b1, b2, b3]) => {
            let word = u32::from_le_bytes([b0, b1, b2, b3]);
            let offset = match word {
                _ if word >> 28 == 0xf => return None,
                _ if word & 0x0f7f_0000 == 0x051f_0000 => word & 0xfff,
                _ if word & 0x0f3f_0e00 == 0x0d1f_0a00 => (word & 0xff) * 4,
                _ => return None,
            };
            (offset, word & 1 << 23 != 0)
        }
        (ArmMode::Thumb, &[b0, 0x48..=0x4f]) => (u32::from(b0) * 4, true),
        (ArmMode::Thumb, &[b0, b1, b2, b3]) => {
            let first = u16::from_le_bytes([b0, b1]);
            let second = u32::from(u16::from_le_bytes([b2, b3]));
            let offset = match first {
                _ if first & 0xff7f == 0xf85f => second & 0xfff,
                _ if first & 0xff3f == 0xed1f && second & 0x0e00 == 0x0a00 => (second & 0xff) * 4,
                _ => return None,
            };
            (offset, first & 1 << 7 != 0)
        }
        _ => return None,
    };
    let ahead = match mode {
        ArmMode::Arm => 8,
        ArmMode::Thumb => 4,
    };
    let base = u32::try_from(address).ok()?.wrapping_add(ahead) & !3;
    Some(u64::from(if add {
        base.wrapping_add(offset)
    } else {
        base.wrapping_sub(offset)
    }))
}

/// The destination, its instruction set and the kind of the branch or call
/// to a fixed address that `bytes`, one whole instruction, encode at
/// `address` in `mode`.
pub(crate) fn direct(
    mode: ArmMode,
    bytes: &[u8],
    address: u64,
) -> Option<(u64, ArmMode, FlowControl)> {
    let direct = match (mode, bytes) {
        (ArmMode::Arm, &[b0, b1, b2, b3]) => direct_a32(u32::from_le_bytes([b0, b1, b2, b3])),
        (ArmMode::Thumb, &[b0, b1]) => direct_t16(u16::from_le_bytes([b0, b1])),
        (ArmMode::Thumb, &[b0, b1, b2, b3]) => {
            direct_t32(u16::from_le_bytes([b0, b1]), u16::from_le_bytes([b2, b3]))
        }
        _ => None,
    }?;
    Some((direct.target(address)?, direct.mode, direct.flow))
}

/// A stub that a linker puts between a branch and a target out of its reach
/// or in the other instruction set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Veneer {
    /// The address it leads to and the instruction set there.
    pub(crate) target: (u64, ArmMode),
    /// Its bytes from the first one on, with the constant.
    pub(crate) length: u64,
}

/// The veneer at `address`, whose code in `mode` starts with `bytes`: one of
/// the fixed stubs of GNU ld (`elf32-arm.c`, `elf32_arm_stub_*`) and LLD
/// (`Thunks.cpp`). They use IP alone, or take back what else they use.
///
/// Not among them, and so ordinary code to whoever reads them: the stubs for
/// TLS descriptors, which write R1, those for NaCl, the secure gateways of
/// v8-M (`sg; b.w`), the `bx` of a register for v4 (`tst; moveq pc; bx`), and
/// the ones without a constant for v6-M code that may not be read.
///
/// All of LLD's were compared with what it writes. Of GNU ld's these were seen
/// in files: `ldr pc, [pc, #-4]`, and `bx pc; b .-2` with `b`, `ldr ip, [pc];
/// add pc, ip, pc` or `ldr ip, [pc, #4]; add ip, pc, ip; bx ip` behind it. The
/// others are from its source.
pub(crate) fn veneer(mode: ArmMode, bytes: &[u8], address: u64) -> Option<Veneer> {
    let word = |index: usize| {
        let bytes = bytes.get(4 * index..4 * index + 4)?;
        Some(u32::from_le_bytes(bytes.try_into().ok()?))
    };
    let pc = |offset: u32| Some(u32::try_from(address).ok()?.wrapping_add(offset));
    let (pointer, length) = match mode {
        ArmMode::Thumb => {
            // The halves of a constant in `movw ip` and `movt ip`.
            let half = |first: u16, second: u16, operation: u16| {
                (first & 0xfbf0 == operation && second & 0x8f00 == 0x0c00).then_some(
                    u32::from(first & 15) << 12
                        | u32::from(first >> 10 & 1) << 11
                        | u32::from(second >> 12 & 7) << 8
                        | u32::from(second & 0xff),
                )
            };
            let mut code = [0_u16; 6];
            for (code, bytes) in code.iter_mut().zip(bytes.chunks_exact(2)) {
                *code = u16::from_le_bytes([bytes[0], bytes[1]]);
            }
            let aligned = address.is_multiple_of(4);
            match code {
                // `bx pc`, then `nop` or `b .-2`, which never runs. A `b` or one
                // of the A32 stubs is behind it; other code there is the target.
                [0x4778, 0x46c0 | 0xbf00 | 0xe7fd, ..] if aligned => {
                    let (next, behind) = (address + 4, &bytes[4..]);
                    let jump = behind.get(..4);
                    let jump = jump.and_then(|word| direct(ArmMode::Arm, word, next));
                    let (target, length) = match jump {
                        Some((target, mode, FlowControl::UnconditionalBranch)) => {
                            ((target, mode), 4)
                        }
                        _ => veneer(ArmMode::Arm, behind, next)
                            .map_or(((next, ArmMode::Arm), 0), |stub| (stub.target, stub.length)),
                    };
                    return Some(Veneer {
                        target,
                        length: length + 4,
                    });
                }
                // `ldr.w pc, [pc, #0]` and `[pc, #-0]`.
                [0xf8df | 0xf85f, 0xf000, ..] if aligned => (word(1)?, 8),
                // For v6-M. `push {r0}; ldr r0, [pc, #8]; mov ip, r0;
                // pop {r0}; bx ip`.
                [0xb401, 0x4802, 0x4684, 0xbc01, 0x4760, _] if aligned => (word(3)?, 16),
                // The same with `mov ip, pc; add ip, r0`.
                [0xb401, 0x4802, 0x46fc, 0x4484, 0xbc01, 0x4760] if aligned => {
                    (word(3)?.wrapping_add(pc(8)?), 16)
                }
                // The same with `add pc, ip`, which stays in Thumb code.
                [0xb401, 0x4802, 0x4684, 0xbc01, 0x44e7, _] if aligned => {
                    (word(3)?.wrapping_add(pc(12)?) | 1, 16)
                }
                // `push {r0, r1}; ldr r0, [pc, #4]; str r0, [sp, #4];
                // pop {r0, pc}`.
                [0xb403, 0x4801, 0x9001, 0xbd01, ..] if aligned => (word(2)?, 12),
                [low, low_next, high, high_next, rest @ ..] => {
                    let low = half(low, low_next, 0xf240)?;
                    let ip = low | half(high, high_next, 0xf2c0)? << 16;
                    match rest {
                        // `bx ip`.
                        [0x4760, _] => (ip, 10),
                        // `add ip, pc; bx ip`.
                        [0x44fc, 0x4760] => (ip.wrapping_add(pc(12)?), 12),
                        _ => return None,
                    }
                }
            }
        }
        ArmMode::Arm => {
            const BX_IP: u32 = 0xe12f_ff1c;
            let half = |word: u32, operation: u32| {
                (word & 0xfff0_f000 == operation).then_some(word >> 4 & 0xf000 | word & 0xfff)
            };
            match (word(0)?, word(1)?) {
                // `ldr pc, [pc, #-4]`.
                (0xe51f_f004, pointer) => (pointer, 8),
                // `ldr ip, [pc]; bx ip`.
                (0xe59f_c000, BX_IP) => (word(2)?, 12),
                // `ldr ip, [pc]; add pc, pc, ip`, or `add pc, ip, pc`.
                (0xe59f_c000, 0xe08f_f00c | 0xe08c_f00f) => (word(2)?.wrapping_add(pc(12)?), 12),
                // `ldr ip, [pc, #4]; add ip, pc, ip; bx ip`, or `add ip, ip, pc`.
                (0xe59f_c004, 0xe08f_c00c | 0xe08c_c00f) if word(2)? == BX_IP => {
                    (word(3)?.wrapping_add(pc(12)?), 16)
                }
                // `movw ip, #low; movt ip, #high`.
                (low, high) => {
                    let ip = half(low, 0xe300_c000)? | half(high, 0xe340_c000)? << 16;
                    match word(2)? {
                        BX_IP => (ip, 12),
                        // `add ip, ip, pc; bx ip`.
                        0xe08c_c00f if word(3)? == BX_IP => (ip.wrapping_add(pc(16)?), 16),
                        _ => return None,
                    }
                }
            }
        }
    };
    let target = match pointer % 4 {
        0 => (u64::from(pointer), ArmMode::Arm),
        2 => return None,
        _ => (u64::from(pointer - 1), ArmMode::Thumb),
    };
    Some(Veneer { target, length })
}

impl Direct {
    fn target(self, address: u64) -> Option<u64> {
        let pc = u32::try_from(address).ok()?.wrapping_add(self.pc_bias) & !(self.pc_alignment - 1);
        Some(u64::from(pc.wrapping_add_signed(self.displacement)))
    }
}

#[cfg(test)]
pub(crate) fn decode(mode: ArmMode, bytes: &[u8], address: u64) -> Decoded {
    decode_with_profile(mode, bytes, address, DecodeProfile::Transfers)
}

pub(crate) fn decode_with_profile(
    mode: ArmMode,
    bytes: &[u8],
    address: u64,
    profile: DecodeProfile,
) -> Decoded {
    decode_with_extra_loads(mode, bytes, address, profile, false)
}

/// [`decode_with_profile`], reading as well, where `extra_loads` is set, the
/// valid A32 extra loads and stores the instruction decoder refuses
/// (`a32_extra`), and with the operands it reads wrongly corrected
/// (`texts`). Every graph saved before 0.2.5 was decoded without them.
pub(crate) fn decode_with_extra_loads(
    mode: ArmMode,
    bytes: &[u8],
    address: u64,
    profile: DecodeProfile,
    extra_loads: bool,
) -> Decoded {
    let alignment = if mode == ArmMode::Arm { 4 } else { 2 };
    let width = match mode {
        ArmMode::Arm => 4,
        ArmMode::Thumb => match bytes.get(..2) {
            Some([lo, hi]) if u16::from_le_bytes([*lo, *hi]) >= 0xe800 => 4,
            _ => 2,
        },
    };
    if address % alignment != 0 || address > u64::from(u32::MAX) || bytes.len() < width {
        return Decoded {
            instruction: Err(DecodeError::ExhaustedInput),
            len: 0,
            flow: None,
            direct: None,
            extension: None,
            corrected: None,
        };
    }

    let bytes = &bytes[..width];
    let mut instruction = InstDecoder::default()
        .with_thumb_mode(mode == ArmMode::Thumb)
        .decode(&mut U8Reader::new(bytes));
    if extra_loads
        && instruction.is_err()
        && mode == ArmMode::Arm
        && let [b0, b1, b2, b3] = *bytes
        && let Some(read) = a32_extra::decode(u32::from_le_bytes([b0, b1, b2, b3]))
    {
        instruction = Ok(read);
    }
    let corrected = match *bytes {
        // The instruction decoder refuses some A32 words the extensions read.
        [b0, b1, b2, b3] if extra_loads && (mode == ArmMode::Arm || instruction.is_ok()) => Some((
            mode,
            match mode {
                ArmMode::Arm => u32::from_le_bytes([b0, b1, b2, b3]),
                ArmMode::Thumb => u32::from_le_bytes([b2, b3, b0, b1]),
            },
        )),
        _ => None,
    };
    if let (Some((mode, word)), Ok(instruction)) = (corrected, &mut instruction) {
        texts::correct(mode, word, instruction);
    }
    let extensions = profile != DecodeProfile::Legacy;
    let extension = match (extensions, mode, bytes) {
        (true, ArmMode::Arm, [a, b, c, d]) => {
            decode_extension(mode, u32::from_le_bytes([*a, *b, *c, *d]), profile)
        }
        (true, ArmMode::Thumb, [a, b, c, d]) => {
            decode_extension(mode, u32::from_le_bytes([*c, *d, *a, *b]), profile)
        }
        _ => None,
    };
    let direct = match (mode, bytes) {
        (ArmMode::Arm, [b0, b1, b2, b3]) => direct_a32(u32::from_le_bytes([*b0, *b1, *b2, *b3])),
        (ArmMode::Thumb, [lo, hi]) => direct_t16(u16::from_le_bytes([*lo, *hi])),
        (ArmMode::Thumb, [b0, b1, b2, b3]) => direct_t32(
            u16::from_le_bytes([*b0, *b1]),
            u16::from_le_bytes([*b2, *b3]),
        ),
        _ => unreachable!("validated ARM instruction width"),
    };
    let flow = direct
        .map(|branch| branch.flow)
        .or_else(|| match extension {
            Some(Extension::Unsupported) => None,
            Some(Extension::A32System(_, _, flow)) => Some(flow),
            Some(_) => Some(FlowControl::Next),
            None => {
                let instruction = instruction.as_ref().ok()?;
                if extensions && matches!(instruction.opcode, Opcode::PLD | Opcode::PLI) {
                    return None;
                }
                if mode == ArmMode::Arm && a32_stack_return_adjustment(bytes).is_some() {
                    return Some(FlowControl::Return);
                }
                if profile.system()
                    && mode == ArmMode::Thumb
                    && t32_stack_return_adjustment(bytes).is_some()
                {
                    return Some(FlowControl::Return);
                }
                if profile.frames()
                    && mode == ArmMode::Arm
                    && let [b0, b1, b2, b3] = *bytes
                    && a32_apcs_return(u32::from_le_bytes([b0, b1, b2, b3]))
                        .is_some_and(|load| load.condition == 14)
                {
                    return Some(FlowControl::Return);
                }
                decoded_flow(instruction)
            }
        });

    Decoded {
        instruction,
        len: width,
        flow,
        direct,
        extension,
        corrected,
    }
}

fn condition_suffix(condition: Option<u8>) -> &'static str {
    const SUFFIXES: [&str; 15] = [
        "eq", "ne", "hs", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "",
    ];
    SUFFIXES[usize::from(condition.unwrap_or(14))]
}

fn decode_extension(mode: ArmMode, word: u32, profile: DecodeProfile) -> Option<Extension> {
    if profile.parallel() {
        if let Some(instruction) = decode_parallel(mode, word) {
            return Some(instruction);
        }
    }
    if let Some(hint) = decode_preload(mode, word) {
        return Some(hint);
    }
    if word & 0x0c00_0e00 != 0x0c00_0a00 {
        if profile.hints() && mode == ArmMode::Arm && word == A32_NOP {
            return Some(Extension::A32System(
                a32_system::Kind::Nop,
                word,
                FlowControl::Next,
            ));
        }
        if profile.frames()
            && mode == ArmMode::Arm
            && a32_apcs_return(word).is_some_and(|load| load.condition != 14)
        {
            return Some(Extension::A32System(
                a32_system::Kind::ConditionalReturn,
                word,
                FlowControl::ConditionalBranch,
            ));
        }
        if profile.system() && mode == ArmMode::Arm {
            return a32_system::decode(word).or_else(|| {
                profile
                    .processor_state()
                    .then(|| a32_system::processor_state(word))
                    .flatten()
            });
        }
        return None;
    }
    let condition = (word >> 28) as u8;
    if (mode == ArmMode::Arm && condition == 15) || (mode == ArmMode::Thumb && condition != 14) {
        return None;
    }
    let condition = (mode == ArmMode::Arm).then_some(condition);
    // Arm ARM VPUSH/VPOP A1/A2 and T1/T2 have the same low 28 bits.
    let load = match word & 0x0fbf_0e00 {
        0x0d2d_0a00 => false,
        0x0cbd_0a00 => true,
        // The current ARM32 ELF analysis also continues after every other
        // VFP instruction IR schema 61 lifts (`crate::ir::arm32_vfp_modeled`):
        // arithmetic, comparisons, conversions and register transfers.
        _ => {
            return decode_vfp(word, condition).or_else(|| {
                (profile.system() && crate::ir::arm32_vfp_modeled(mode, word))
                    .then_some(Extension::Vfp(VfpOperation::Lifted, word, condition))
            });
        }
    };
    let vd = ((word >> 12) & 15) as u8;
    let high = ((word >> 22) & 1) as u8;
    let words = word as u8;
    let double = word & 0x100 != 0;
    let (first, count) = if double {
        if words & 1 != 0 || words > 32 {
            return Some(Extension::Unsupported);
        }
        (high * 16 + vd, words / 2)
    } else {
        (vd * 2 + high, words)
    };
    if count == 0 || count > 32 - first {
        return Some(Extension::Unsupported);
    }
    Some(Extension::VfpStack(VfpStack {
        load,
        double,
        first,
        count,
        condition,
    }))
}

fn decode_parallel(mode: ArmMode, word: u32) -> Option<Extension> {
    use ParallelOperation::{Sel, Uadd8};

    // Arm ARM UADD8 and SEL A1/T1. The Thumb unsigned-parallel table in
    // yaxpeax rejects UADD8 and its SEL decoder does not validate registers.
    let (operation, rd, condition) = match mode {
        ArmMode::Arm => {
            let condition = (word >> 28) as u8;
            if condition == 15 {
                return None;
            }
            let operation = match word & 0x0ff0_00f0 {
                0x0650_0090 => Uadd8,
                0x0680_00b0 => Sel,
                _ => return None,
            };
            if word & 0x0000_0f00 != 0x0000_0f00 {
                return Some(Extension::Unsupported);
            }
            (operation, (word >> 12) & 15, Some(condition))
        }
        ArmMode::Thumb => {
            let operation = match word & 0xfff0_f0f0 {
                0xfa80_f040 => Uadd8,
                0xfaa0_f080 => Sel,
                _ => return None,
            };
            (operation, (word >> 8) & 15, None)
        }
    };
    let registers = [rd as u8, ((word >> 16) & 15) as u8, (word & 15) as u8];
    if registers.contains(&15) || (mode == ArmMode::Thumb && registers.contains(&13)) {
        return Some(Extension::Unsupported);
    }
    Some(Extension::Parallel(operation, registers, condition))
}

fn decode_preload(mode: ArmMode, word: u32) -> Option<Extension> {
    use PreloadHint::{DataRead, DataWrite, Instruction};
    let base = ((word >> 16) & 15) as u8;
    let index = (word & 15) as u8;
    let positive = word & 0x0080_0000 != 0;
    let (hint, positive, offset) = match mode {
        ArmMode::Arm => {
            // PLD, PLDW, and PLI A1, with U, R, and the immediate/register bit
            // decoded independently. Require canonical fixed-one bits.
            let hint = match word & 0xfd70_f000 {
                0xf550_f000 => DataRead,
                0xf510_f000 => DataWrite,
                0xf450_f000 => Instruction,
                _ => return None,
            };
            if hint == DataWrite && base == 15 {
                return Some(Extension::Unsupported);
            }
            let offset = if word & 0x0200_0000 != 0 {
                if index == 15 || word & 0x10 != 0 {
                    return Some(Extension::Unsupported);
                }
                PreloadOffset::Register {
                    index,
                    shift: ((word >> 5) & 3) as u8,
                    amount: ((word >> 7) & 31) as u8,
                }
            } else {
                PreloadOffset::Immediate(word & 0xfff)
            };
            (hint, positive, offset)
        }
        ArmMode::Thumb => {
            let hint = match word & 0xff70_f000 {
                0xf810_f000 => DataRead,
                0xf830_f000 => DataWrite,
                0xf910_f000 => Instruction,
                _ => return None,
            };
            if base == 15 && hint == DataWrite {
                return Some(Extension::Unsupported);
            }
            let (positive, offset) = if base == 15 || positive {
                (positive, PreloadOffset::Immediate(word & 0xfff))
            } else if word & 0xf00 == 0xc00 {
                (false, PreloadOffset::Immediate(word & 0xff))
            } else if word & 0xfc0 == 0 {
                if matches!(index, 13 | 15) {
                    return Some(Extension::Unsupported);
                }
                (
                    true,
                    PreloadOffset::Register {
                        index,
                        shift: 0,
                        amount: ((word >> 4) & 3) as u8,
                    },
                )
            } else {
                return None;
            };
            (hint, positive, offset)
        }
    };
    Some(Extension::Preload(
        hint,
        PreloadAddress {
            base,
            positive,
            offset,
        },
    ))
}

impl PreloadAddress {
    fn text(&self, hint: PreloadHint) -> String {
        let mnemonic = match hint {
            PreloadHint::DataRead => "pld",
            PreloadHint::DataWrite => "pldw",
            PreloadHint::Instruction => "pli",
        };
        let offset = match self.offset {
            PreloadOffset::Immediate(offset) => immediate_offset(offset, self.positive),
            PreloadOffset::Register {
                index,
                shift,
                amount,
            } => {
                let shift = match (shift, amount) {
                    (0, 0) => String::new(),
                    (3, 0) => ", rrx".to_owned(),
                    (kind, amount) => {
                        let name = ["lsl", "lsr", "asr", "ror"][usize::from(kind)];
                        let amount = if amount == 0 { 32 } else { amount };
                        format!(", {name} #{amount}")
                    }
                };
                let sign = if self.positive { "" } else { "-" };
                format!(", {sign}{}{shift}", core_register(index))
            }
        };
        format!("{mnemonic} [{}{offset}]", core_register(self.base))
    }
}
fn core_register(register: u8) -> String {
    match register {
        13 => "sp".to_owned(),
        14 => "lr".to_owned(),
        15 => "pc".to_owned(),
        _ => format!("r{register}"),
    }
}

fn immediate_offset(offset: u32, positive: bool) -> String {
    if offset == 0 {
        return String::new();
    }
    let sign = if positive { "" } else { "-" };
    format!(", #{sign}{offset}")
}

fn decode_vfp(word: u32, condition: Option<u8>) -> Option<Extension> {
    // Arm ARM scalar VFP encodings. Match the operation and fixed bits before
    // accepting fallthrough, and constrain these forms to Armv7 S/D registers.
    let word = word & 0x0fff_ffff;
    let opcode = word & 0x0fbf_0e50;
    let rt = (word >> 12) & 15;
    let rn = (word >> 16) & 15;
    let operation = match opcode {
        0x0eb0_0a40 if word & 0x80 == 0 => VfpOperation::MoveRegister,
        0x0eb4_0a40 | 0x0eb5_0a40 if rn == 4 || word & 0x2f == 0 => VfpOperation::Compare,
        0x0eb8_0a40 => VfpOperation::ConvertInteger,
        _ if word & 0x0fb0_0ef0 == 0x0eb0_0a00 => VfpOperation::MoveImmediate,
        _ if word & 0x0fb0_0e10 == 0x0e00_0a00 => VfpOperation::MultiplyAccumulate,
        _ if word & 0x0fe0_0f7f == 0x0e00_0a10 => {
            if matches!(rt, 13 | 15) {
                return Some(Extension::Unsupported);
            }
            VfpOperation::MoveCore
        }
        _ if word & 0x0fff_0fff == 0x0ef1_0a10 => {
            if rt == 13 {
                return Some(Extension::Unsupported);
            }
            VfpOperation::ReadStatus
        }
        _ if word & 0x0f20_0e00 == 0x0d00_0a00 => {
            if word & 0x0010_0000 == 0 && rn == 15 {
                return Some(Extension::Unsupported);
            }
            VfpOperation::Memory
        }
        _ => return None,
    };
    Some(Extension::Vfp(operation, word, condition))
}

impl VfpOperation {
    fn text(&self, word: u32, condition: Option<u8>) -> String {
        let suffix = condition_suffix(condition);
        let double = word & 0x100 != 0;
        let precision = if double { "f64" } else { "f32" };
        let vd = ((word >> 12) & 15) as u8;
        let vn = ((word >> 16) & 15) as u8;
        let vm = (word & 15) as u8;
        let d = ((word >> 22) & 1) as u8;
        let n = ((word >> 7) & 1) as u8;
        let m = ((word >> 5) & 1) as u8;
        match self {
            Self::MoveRegister => {
                format!(
                    "vmov{suffix}.{precision} {}, {}",
                    vfp_register(vd, d, double),
                    vfp_register(vm, m, double)
                )
            }
            Self::Compare => {
                let mnemonic = if n == 0 { "vcmp" } else { "vcmpe" };
                let rhs = if vn == 4 {
                    vfp_register(vm, m, double)
                } else {
                    "#0.0".to_owned()
                };
                format!(
                    "{mnemonic}{suffix}.{precision} {}, {rhs}",
                    vfp_register(vd, d, double)
                )
            }
            Self::ConvertInteger => {
                let int = if n == 0 { "u32" } else { "s32" };
                format!(
                    "vcvt{suffix}.{precision}.{int} {}, {}",
                    vfp_register(vd, d, double),
                    vfp_register(vm, m, false)
                )
            }
            Self::MoveImmediate => {
                let exponent = if vn & 4 == 0 { 1 } else { -3 } + i32::from(vn & 3);
                let sign = if vn & 8 == 0 { 1.0 } else { -1.0 };
                let value = sign * (1.0 + f64::from(vm) / 16.0) * 2_f64.powi(exponent);
                format!(
                    "vmov{suffix}.{precision} {}, #{value:?}",
                    vfp_register(vd, d, double)
                )
            }
            Self::MultiplyAccumulate => {
                let mnemonic = if word & 0x40 == 0 { "vmla" } else { "vmls" };
                format!(
                    "{mnemonic}{suffix}.{precision} {}, {}, {}",
                    vfp_register(vd, d, double),
                    vfp_register(vn, n, double),
                    vfp_register(vm, m, double)
                )
            }
            Self::MoveCore => {
                let arm = core_register(vd);
                let vfp = vfp_register(vn, n, false);
                if word & 0x0010_0000 == 0 {
                    format!("vmov{suffix} {vfp}, {arm}")
                } else {
                    format!("vmov{suffix} {arm}, {vfp}")
                }
            }
            Self::ReadStatus => {
                let target = match vd {
                    15 => "apsr_nzcv".to_owned(),
                    _ => core_register(vd),
                };
                format!("vmrs{suffix} {target}, fpscr")
            }
            Self::Memory => {
                let load = word & 0x0010_0000 != 0;
                let mnemonic = if load { "vldr" } else { "vstr" };
                let offset = immediate_offset((word & 0xff) * 4, word & 0x0080_0000 != 0);
                format!(
                    "{mnemonic}{suffix} {}, [{}{offset}]",
                    vfp_register(vd, d, double),
                    core_register(vn)
                )
            }
            Self::Lifted => lifted_vfp_text(word, suffix),
        }
    }
}

/// The text of a `VfpOperation::Lifted` word (one `crate::ir::
/// arm32_vfp_modeled` accepts), in the GNU assembler's syntax.
fn lifted_vfp_text(word: u32, suffix: &str) -> String {
    let double = word & 0x100 != 0;
    let precision = if double { "f64" } else { "f32" };
    let field = |shift: u32, width: u32| ((word >> shift) & ((1 << width) - 1)) as u8;
    let (vd, d, vn, n, vm, m) = (
        field(12, 4),
        field(22, 1),
        field(16, 4),
        field(7, 1),
        field(0, 4),
        field(5, 1),
    );
    let op = word & 0x40 != 0;
    let high = word & 0x80 != 0;
    if word & 0x0e00_0000 == 0x0c00_0000 && word & 0x0fe0_0000 != 0x0c40_0000 {
        // VLDM or VSTM: `cond 110P UDWL Rn Vd 101 sz imm8`.
        let mnemonic = if word & 0x0010_0000 != 0 {
            "vldm"
        } else {
            "vstm"
        };
        let mode = if word & 0x0100_0000 != 0 { "db" } else { "ia" };
        let writeback = if word & 0x0020_0000 != 0 { "!" } else { "" };
        let count = (word & 0xff) as u8 / if double { 2 } else { 1 };
        let first = vfp_register(vd, d, double);
        let registers = if count > 1 {
            let last = if double {
                format!("d{}", d * 16 + vd + count - 1)
            } else {
                format!("s{}", vd * 2 + d + count - 1)
            };
            format!("{first}-{last}")
        } else {
            first
        };
        return format!(
            "{mnemonic}{mode}{suffix} {}{writeback}, {{{registers}}}",
            core_register(vn)
        );
    }
    if word & 0x0e00_0000 == 0x0c00_0000 {
        // VMOV of two core registers: `cond 1100 010 op Rt2 Rt 101 C 00 M 1 Vm`.
        let (rt, rt2) = (core_register(vd), core_register(vn));
        let extension = if double {
            vfp_register(vm, m, true)
        } else {
            let first = vm * 2 + m;
            format!("s{first}, s{}", first + 1)
        };
        return if word & 0x0010_0000 != 0 {
            format!("vmov{suffix} {rt}, {rt2}, {extension}")
        } else {
            format!("vmov{suffix} {extension}, {rt}, {rt2}")
        };
    }
    if word & 0x10 != 0 {
        return match word & 0x0ff0_0f7f {
            0x0ee0_0a10 => format!("vmsr{suffix} fpscr, {}", core_register(vd)),
            0x0ef0_0a10 if vd == 15 => format!("vmrs{suffix} APSR_nzcv, fpscr"),
            0x0ef0_0a10 => format!("vmrs{suffix} {}, fpscr", core_register(vd)),
            _ => {
                let (arm, vfp) = (core_register(vd), vfp_register(vn, n, false));
                if word & 0x0010_0000 != 0 {
                    format!("vmov{suffix} {arm}, {vfp}")
                } else {
                    format!("vmov{suffix} {vfp}, {arm}")
                }
            }
        };
    }
    let rd = vfp_register(vd, d, double);
    let rm = vfp_register(vm, m, double);
    let three = |mnemonic: &str| {
        format!(
            "{mnemonic}{suffix}.{precision} {rd}, {}, {rm}",
            vfp_register(vn, n, double)
        )
    };
    match (word >> 20) & 0xb {
        0x0 => three(if op { "vmls" } else { "vmla" }),
        0x1 => three(if op { "vnmla" } else { "vnmls" }),
        0x2 => three(if op { "vnmul" } else { "vmul" }),
        0x3 => three(if op { "vsub" } else { "vadd" }),
        0x8 => three("vdiv"),
        0x9 => three(if op { "vfnma" } else { "vfnms" }),
        0xa => three(if op { "vfms" } else { "vfma" }),
        _ if !op => {
            let exponent = if vn & 4 == 0 { 1 } else { -3 } + i32::from(vn & 3);
            let sign = if vn & 8 == 0 { 1.0 } else { -1.0 };
            let value = sign * (1.0 + f64::from(vm) / 16.0) * 2_f64.powi(exponent);
            format!("vmov{suffix}.{precision} {rd}, #{value:?}")
        }
        _ => match vn {
            0b0000 if high => format!("vabs{suffix}.{precision} {rd}, {rm}"),
            0b0000 => format!("vmov{suffix}.{precision} {rd}, {rm}"),
            0b0001 if high => format!("vsqrt{suffix}.{precision} {rd}, {rm}"),
            0b0001 => format!("vneg{suffix}.{precision} {rd}, {rm}"),
            0b0100 | 0b0101 => {
                let mnemonic = if high { "vcmpe" } else { "vcmp" };
                let right = if vn == 0b0101 { "#0.0".to_owned() } else { rm };
                format!("{mnemonic}{suffix}.{precision} {rd}, {right}")
            }
            0b0111 => {
                let (to, from) = if double {
                    ("f32", "f64")
                } else {
                    ("f64", "f32")
                };
                format!(
                    "vcvt{suffix}.{to}.{from} {}, {rm}",
                    vfp_register(vd, d, !double)
                )
            }
            0b1000 => {
                let int = if high { "s32" } else { "u32" };
                format!(
                    "vcvt{suffix}.{precision}.{int} {rd}, {}",
                    vfp_register(vm, m, false)
                )
            }
            0b1100 | 0b1101 => {
                let mnemonic = if high { "vcvt" } else { "vcvtr" };
                let int = if vn & 1 != 0 { "s32" } else { "u32" };
                format!(
                    "{mnemonic}{suffix}.{int}.{precision} {}, {rm}",
                    vfp_register(vd, d, false)
                )
            }
            _ => {
                // VCVT between floating point and fixed point, in place.
                let size = if high { 32 } else { 16 };
                let fraction = size - (i32::from(vm) << 1 | i32::from(m));
                let fixed = format!("{}{size}", if vn & 1 != 0 { 'u' } else { 's' });
                let (to, from) = if vn & 4 != 0 {
                    (fixed.as_str(), precision)
                } else {
                    (precision, fixed.as_str())
                };
                format!("vcvt{suffix}.{to}.{from} {rd}, {rd}, #{fraction}")
            }
        },
    }
}

fn vfp_register(register: u8, high: u8, double: bool) -> String {
    if double {
        format!("d{}", high * 16 + register)
    } else {
        format!("s{}", register * 2 + high)
    }
}

pub(crate) fn a32_stack_return_adjustment(bytes: &[u8]) -> Option<u32> {
    let word = u32::from_le_bytes(bytes.try_into().ok()?);
    // AL LDR PC, [SP], #+imm12 (A1). The load uses the old SP and
    // post-indexing writes back the adjusted SP.
    let offset = word & 0xfff;
    (word & 0xffff_f000 == 0xe49d_f000 && offset != 0).then_some(offset)
}

/// `LDR PC, [SP], #+imm8` (T32 `LDR` immediate, encoding T4, post-indexed
/// with write-back), the single-register `POP.W {pc}` that GCC emits after
/// `PUSH {lr}`: the return address is the word at the old SP, and SP moves
/// up by the offset. The load is an interworking branch (`LoadWritePC`), so
/// bit 0 of the word selects the state the caller resumes in.
///
/// The instruction decoder gives it no write-back and the earlier decode
/// profiles an indirect branch; `DecodeProfile::System` (ARM32 ELF analysis
/// under the current profile, sweep v134) reads it as the return it is.
pub(crate) fn t32_stack_return_adjustment(bytes: &[u8]) -> Option<u32> {
    let [b0, b1, b2, b3] = *bytes else {
        return None;
    };
    // 1111 1000 0101 1101 | 1111 1 P=0 U=1 W=1 imm8.
    let (first, second) = (u16::from_le_bytes([b0, b1]), u16::from_le_bytes([b2, b3]));
    let offset = u32::from(second & 0xff);
    (first == 0xf85d && second & 0xff00 == 0xfb00 && offset != 0).then_some(offset)
}

fn sign_extend(value: u32, bits: u32) -> i32 {
    ((value << (32 - bits)) as i32) >> (32 - bits)
}

fn direct_a32(word: u32) -> Option<Direct> {
    if word & 0x0e00_0000 != 0x0a00_0000 {
        return None;
    }

    let condition = word >> 28;
    let link_or_halfword = (word >> 24) & 1;
    let mut displacement = (word & 0x00ff_ffff) << 2;
    let (mode, flow) = if condition == 0xf {
        displacement |= link_or_halfword << 1;
        (ArmMode::Thumb, FlowControl::Call)
    } else if link_or_halfword != 0 {
        (ArmMode::Arm, FlowControl::Call)
    } else if condition == 0xe {
        (ArmMode::Arm, FlowControl::UnconditionalBranch)
    } else {
        (ArmMode::Arm, FlowControl::ConditionalBranch)
    };
    Some(Direct {
        displacement: sign_extend(displacement, 26),
        pc_bias: 8,
        pc_alignment: 1,
        mode,
        flow,
    })
}

fn direct_t16(halfword: u16) -> Option<Direct> {
    let value = u32::from(halfword);
    let (displacement, flow) = match halfword {
        0xd000..=0xddff => (
            sign_extend((value & 0xff) << 1, 9),
            FlowControl::ConditionalBranch,
        ),
        0xe000..=0xe7ff => (
            sign_extend((value & 0x7ff) << 1, 12),
            FlowControl::UnconditionalBranch,
        ),
        // CBZ and CBNZ encode a forward-only displacement as i:imm5:0.
        _ if (halfword & 0xf500) == 0xb100 => (
            (((value & 0x200) >> 3) | ((value & 0xf8) >> 2)) as i32,
            FlowControl::ConditionalBranch,
        ),
        _ => return None,
    };
    Some(Direct {
        displacement,
        pc_bias: 4,
        pc_alignment: 1,
        mode: ArmMode::Thumb,
        flow,
    })
}

fn direct_t32(first: u16, second: u16) -> Option<Direct> {
    if first & 0xf800 != 0xf000 {
        return None;
    }

    let first = u32::from(first);
    let second = u32::from(second);
    let sign = (first >> 10) & 1;
    let j1 = (second >> 13) & 1;
    let j2 = (second >> 11) & 1;
    let low = (second & 0x7ff) << 1;
    let encoding = second & 0xd000;

    if encoding == 0x8000 {
        if ((first >> 6) & 0xf) >= 0xe {
            return None;
        }
        let displacement = (sign << 20) | (j2 << 19) | (j1 << 18) | ((first & 0x3f) << 12) | low;
        return Some(Direct {
            displacement: sign_extend(displacement, 21),
            pc_bias: 4,
            pc_alignment: 1,
            mode: ArmMode::Thumb,
            flow: FlowControl::ConditionalBranch,
        });
    }

    let (mode, flow) = match encoding {
        0x9000 => (ArmMode::Thumb, FlowControl::UnconditionalBranch),
        0xc000 if second & 1 == 0 => (ArmMode::Arm, FlowControl::Call),
        0xd000 => (ArmMode::Thumb, FlowControl::Call),
        _ => return None,
    };
    let i1 = 1 ^ (j1 ^ sign);
    let i2 = 1 ^ (j2 ^ sign);
    let displacement = (sign << 24) | (i1 << 23) | (i2 << 22) | ((first & 0x3ff) << 12) | low;
    Some(Direct {
        displacement: sign_extend(displacement, 25),
        pc_bias: 4,
        pc_alignment: if mode == ArmMode::Arm { 4 } else { 1 },
        mode,
        flow,
    })
}

fn decoded_flow(instruction: &Instruction) -> Option<FlowControl> {
    let [first, second, third, _] = instruction.operands;
    let predicated = instruction.condition != ConditionCode::AL;
    let pc_dest = is_reg(first, 15);
    let flow = match instruction.opcode {
        Opcode::Invalid | Opcode::B | Opcode::BL | Opcode::CBZ | Opcode::CBNZ => return None,
        Opcode::BLX if matches!(first, Operand::Reg(_)) => FlowControl::IndirectCall,
        Opcode::BLX => return None,
        Opcode::BX if is_reg(first, 14) => FlowControl::Return,
        Opcode::BX | Opcode::BXJ | Opcode::TBB | Opcode::TBH | Opcode::RFE(..) | Opcode::ERET => {
            FlowControl::IndirectBranch
        }
        Opcode::POP if has_pc(first) => FlowControl::Return,
        Opcode::LDM(true, false, _, false)
            if !instruction.thumb
                && matches!(first, Operand::RegWBack(reg, true) if reg.number() == 13)
                && matches!(second, Operand::RegList(mask) if mask & 0xa000 == 0x8000) =>
        {
            FlowControl::Return
        }
        Opcode::LDM(..) if has_pc(second) => FlowControl::IndirectBranch,
        Opcode::MOV if pc_dest && is_reg(second, 14) && !instruction.s => FlowControl::Return,
        Opcode::ADD
            if !instruction.thumb
                && pc_dest
                && is_reg(second, 14)
                && matches!(third, Operand::Imm32(0))
                && !instruction.s =>
        {
            FlowControl::Return
        }
        Opcode::LDR
            if pc_dest
                && matches!(second, Operand::RegDerefPostindexOffset(reg, 4, true, true) if reg.number() == 13) =>
        {
            FlowControl::Return
        }
        Opcode::ADC
        | Opcode::ADD
        | Opcode::ADR
        | Opcode::AND
        | Opcode::ASR
        | Opcode::BIC
        | Opcode::EOR
        | Opcode::LDR
        | Opcode::LSL
        | Opcode::LSR
        | Opcode::MOV
        | Opcode::MVN
        | Opcode::ORN
        | Opcode::ORR
        | Opcode::ROR
        | Opcode::RRX
        | Opcode::RSB
        | Opcode::RSC
        | Opcode::SBC
        | Opcode::SUB
            if pc_dest =>
        {
            FlowControl::IndirectBranch
        }
        Opcode::UDF | Opcode::SVC | Opcode::BKPT | Opcode::HVC | Opcode::SMC => {
            FlowControl::Exception
        }
        // The next instructions acquire predicates from ITSTATE, which cannot be
        // represented by a single stateless decode.
        Opcode::IT | Opcode::ENTERX | Opcode::LEAVEX => return None,
        // These can read PC without changing control flow.
        Opcode::CMP
        | Opcode::CMN
        | Opcode::TEQ
        | Opcode::TST
        | Opcode::MRC2(..)
        | Opcode::STR
        | Opcode::STRB
        | Opcode::STRD
        | Opcode::STRH
        | Opcode::STM(..) => FlowControl::Next,
        // An unexpected PC register or writeback operand warrants a conservative stop.
        _ if pc_dest || has_pc(first) || has_pc(second) || has_pc(third) => return None,
        _ => FlowControl::Next,
    };

    if predicated && !matches!(flow, FlowControl::Next | FlowControl::IndirectCall) {
        return None;
    }
    Some(flow)
}

fn is_reg(operand: Operand, register: u8) -> bool {
    matches!(operand, Operand::Reg(reg) if reg.number() == register)
}

fn has_pc(operand: Operand) -> bool {
    match operand {
        Operand::RegList(mask) => mask & 0x8000 != 0,
        Operand::RegWBack(reg, true)
        | Operand::RegDerefPreindexOffset(reg, _, _, true)
        | Operand::RegDerefPostindexOffset(reg, _, _, true)
        | Operand::RegDerefPreindexReg(reg, _, _, true)
        | Operand::RegDerefPostindexReg(reg, _, _, true)
        | Operand::RegDerefPreindexRegShift(reg, _, _, true)
        | Operand::RegDerefPostindexRegShift(reg, _, _, true) => reg.number() == 15,
        _ => false,
    }
}

#[cfg(test)]
mod literal_tests {
    use super::{ArmMode, literal_address};

    #[test]
    fn a_load_from_beside_the_code_names_its_constant() {
        let arm = |word: u32| literal_address(ArmMode::Arm, &word.to_le_bytes(), 0x1000);
        // ldr r0, [pc, #4]; ldrne r0, [pc, #-4]; vldr s0, [pc, #8];
        // vldr d0, [pc, #-8]
        assert_eq!(arm(0xe59f_0004), Some(0x100c));
        assert_eq!(arm(0x151f_0004), Some(0x1004));
        assert_eq!(arm(0xed9f_0a02), Some(0x1010));
        assert_eq!(arm(0xed1f_0b02), Some(0x1000));
        // ldr r0, [r1, #4]; str r0, [pc, #4]; ldrb r0, [pc, #4];
        // ldr r0, [pc, #4]!; pld [pc, #4]; vstr s0, [pc, #8]
        for word in [
            0xe591_0004,
            0xe58f_0004,
            0xe5df_0004,
            0xe5bf_0004,
            0xf5df_f004,
            0xed8f_0a02,
        ] {
            assert_eq!(arm(word), None, "0x{word:x}");
        }
        let thumb = |bytes: &[u8], at: u64| literal_address(ArmMode::Thumb, bytes, at);
        // ldr r0, [pc, #8], at both alignments.
        assert_eq!(thumb(&[0x02, 0x48], 0x1000), Some(0x100c));
        assert_eq!(thumb(&[0x02, 0x48], 0x1002), Some(0x100c));
        // ldr.w r0, [pc, #8] and [pc, #-8]; vldr d0, [pc, #8]
        assert_eq!(thumb(&[0xdf, 0xf8, 0x08, 0x00], 0x1002), Some(0x100c));
        assert_eq!(thumb(&[0x5f, 0xf8, 0x08, 0x00], 0x1002), Some(0xffc));
        assert_eq!(thumb(&[0x9f, 0xed, 0x02, 0x0b], 0x1000), Some(0x100c));
        // ldr r0, [r1, #8]; ldr.w r0, [r1, #8]; vldr d0, [r1, #8];
        // half an instruction
        assert_eq!(thumb(&[0x88, 0x68], 0x1000), None);
        assert_eq!(thumb(&[0xd1, 0xf8, 0x08, 0x00], 0x1000), None);
        assert_eq!(thumb(&[0x91, 0xed, 0x02, 0x0b], 0x1000), None);
        assert_eq!(thumb(&[0xdf], 0x1000), None);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn arm(word: u32, address: u64) -> Decoded {
        decode(ArmMode::Arm, &word.to_le_bytes(), address)
    }

    fn thumb(halfwords: &[u16], address: u64) -> Decoded {
        let bytes: Vec<u8> = halfwords
            .iter()
            .flat_map(|word| word.to_le_bytes())
            .collect();
        decode(ArmMode::Thumb, &bytes, address)
    }

    fn assert_branch(
        decoded: Decoded,
        address: u64,
        length: usize,
        flow: FlowControl,
        target: u64,
        mode: ArmMode,
    ) {
        assert_eq!(decoded.len(), length);
        assert_eq!(decoded.flow(), Some(flow));
        assert_eq!(decoded.direct_target(address), Some(target));
        assert_eq!(decoded.target_mode(), Some(mode));
    }

    /// The stubs of GNU ld (`elf32-arm.c`, the `elf32_arm_stub_*` tables)
    /// and of LLD (`ARM/Thumbs.cpp`), as the halfwords or words they store.
    #[test]
    fn a_veneer_leads_where_its_constant_says() {
        const AT: u64 = 0x1_0000;
        let a32 = |words: &[u32]| {
            let bytes: Vec<u8> = words.iter().flat_map(|word| word.to_le_bytes()).collect();
            veneer(ArmMode::Arm, &bytes, AT).map(|stub| (stub.target, stub.length))
        };
        let t32_at = |halfwords: &[u16], address| {
            let bytes = halfwords.iter().flat_map(|half| half.to_le_bytes());
            let bytes = bytes.collect::<Vec<u8>>();
            veneer(ArmMode::Thumb, &bytes, address).map(|stub| (stub.target, stub.length))
        };
        let t32 = |halfwords: &[u16]| t32_at(halfwords, AT);
        let arm = |length| Some(((0x2_3454, ArmMode::Arm), length));
        let thumb = |length| Some(((0x2_3456, ArmMode::Thumb), length));
        // A pointer to that Thumb code, relative to a place in the stub.
        let from = |offset: u32| 0x2_3457 - (AT as u32 + offset);

        assert_eq!(a32(&[0xe51f_f004, 0x2_3454]), arm(8));
        assert_eq!(a32(&[0xe51f_f004, 0x2_3457]), thumb(8));
        assert_eq!(a32(&[0xe59f_c000, 0xe12f_ff1c, 0x2_3457]), thumb(12));
        for add in [0xe08f_f00c, 0xe08c_f00f] {
            assert_eq!(a32(&[0xe59f_c000, add, from(12) - 3]), arm(12));
        }
        let pic = [0xe59f_c004, 0xe08f_c00c, 0xe12f_ff1c, from(12)];
        assert_eq!(a32(&pic), thumb(16));
        let glue = [0xe59f_c004, 0xe08c_c00f, 0xe12f_ff1c, from(12)];
        assert_eq!(a32(&glue), thumb(16));
        assert_eq!(
            a32(&[0xe303_c457, 0xe340_c002, 0xe12f_ff1c]),
            thumb(12),
            "movw ip, #0x3457; movt ip, #2"
        );
        assert_eq!(from(16), 0x1_3447);
        let from_pc = [0xe303_c447, 0xe340_c001, 0xe08c_c00f, 0xe12f_ff1c];
        assert_eq!(a32(&from_pc), thumb(16));

        for never in [0x46c0, 0xbf00, 0xe7fd] {
            // `b` over fourteen words; a stub; `add r0, r0, #1`.
            let code = [0x4778, never, 0xc, 0xea00];
            assert_eq!(t32(&code), Some(((AT + 0x3c, ArmMode::Arm), 8)));
            assert_eq!(t32_at(&code, AT + 2), None);
            assert_eq!(t32(&[0x4778, never, 0xf004, 0xe51f, 0x3457, 2]), thumb(12));
            let code = [0x4778, never, 1, 0xe280];
            for code in [&code[..], &code[..2]] {
                assert_eq!(t32(code), Some(((AT + 4, ArmMode::Arm), 4)));
            }
        }
        for first in [0xf8df, 0xf85f] {
            assert_eq!(t32(&[first, 0xf000, 0x3457, 2]), thumb(8));
            assert_eq!(t32_at(&[first, 0xf000, 0x3457, 2], AT + 2), None);
        }
        // Every field of the constant: `movw ip, #0x3c57; movt ip, #2`.
        let moves = [0xf643, 0x4c57, 0xf2c0, 0x0c02, 0x4760, 0xbf00];
        let far = |length| Some(((0x2_3c56, ArmMode::Thumb), length));
        assert_eq!(t32(&moves), far(10));
        let from_pc = [0xf643, 0x4c4b, 0xf2c0, 0x0c01, 0x44fc, 0x4760];
        assert_eq!(t32(&from_pc), far(12));
        // v6-M.
        let with = |code: [u16; 6], word: u32| {
            let mut code = code.to_vec();
            code.extend([word as u16, (word >> 16) as u16]);
            t32(&code)
        };
        let code = [0xb401, 0x4802, 0x4684, 0xbc01, 0x4760, 0xbf00];
        assert_eq!(with(code, 0x2_3457), thumb(16));
        let code = [0xb401, 0x4802, 0x46fc, 0x4484, 0xbc01, 0x4760];
        assert_eq!(with(code, from(8)), thumb(16));
        let code = [0xb401, 0x4802, 0x4684, 0xbc01, 0x44e7, 0x46c0];
        assert_eq!(with(code, from(12)), thumb(16));
        let code = [0xb403, 0x4801, 0x9001, 0xbd01, 0x3457, 2];
        assert_eq!(with(code, 0), thumb(12));

        // A pointer no code can have, another register, a memory slot, and
        // stubs that are cut short.
        assert_eq!(a32(&[0xe51f_f004, 0x2_3456]), None);
        assert_eq!(a32(&[0xe59f_3000, 0xe12f_ff13, 0x2_3457]), None);
        assert_eq!(a32(&[0xe28f_c600, 0xe28c_ca10, 0xe5bc_f000]), None);
        assert_eq!(a32(&pic[..3]), None);
        assert_eq!(t32(&moves[..4]), None);
        assert_eq!(t32(&[0x4760]), None);
        assert_eq!(t32(&[0xf85f, 0xf000]), None);
    }

    /// Every stub that LLD 23.1.5 writes before a call or a jump out of reach,
    /// for five architectures, with addresses in it and relative to PC.
    #[test]
    fn a_stub_as_lld_writes_it_leads_to_its_target() {
        use ArmMode::{Arm, Thumb};
        const A32: (u64, ArmMode) = (0x401_0000, Arm);
        const T32: (u64, ArmMode) = (0x401_0004, Thumb);
        // The M profiles have no A32 code, and T32 code comes first.
        const ONLY: (u64, ArmMode) = (0x401_0000, Thumb);
        type Stub = (u64, ArmMode, &'static [u16], (u64, ArmMode));
        let stubs: &[Stub] = &[
            // v4T.
            (0x1_0038, Arm, &[0xf004, 0xe51f, 0x0000, 0x0401], A32),
            (
                0x1_0040,
                Arm,
                &[0xc000, 0xe59f, 0xff1c, 0xe12f, 0x0005, 0x0401],
                T32,
            ),
            (
                0x1_004c,
                Thumb,
                &[0x4778, 0xe7fd, 0xf004, 0xe51f, 0x0000, 0x0401],
                A32,
            ),
            (
                0x1_0058,
                Thumb,
                &[
                    0x4778, 0xe7fd, 0xc000, 0xe59f, 0xff1c, 0xe12f, 0x0005, 0x0401,
                ],
                T32,
            ),
            // v4T, relative.
            (
                0x1_0038,
                Arm,
                &[0xc000, 0xe59f, 0xf00c, 0xe08f, 0xffbc, 0x03ff],
                A32,
            ),
            (
                0x1_0044,
                Arm,
                &[
                    0xc004, 0xe59f, 0xc00c, 0xe08f, 0xff1c, 0xe12f, 0xffb5, 0x03ff,
                ],
                T32,
            ),
            (
                0x1_0054,
                Thumb,
                &[
                    0x4778, 0xe7fd, 0xc000, 0xe59f, 0xf00f, 0xe08c, 0xff9c, 0x03ff,
                ],
                A32,
            ),
            (
                0x1_0064,
                Thumb,
                &[
                    0x4778, 0xe7fd, 0xc004, 0xe59f, 0xc00c, 0xe08f, 0xff1c, 0xe12f, 0xff91, 0x03ff,
                ],
                T32,
            ),
            // v5TE.
            (0x1_0038, Arm, &[0xf004, 0xe51f, 0x0000, 0x0401], A32),
            (0x1_0040, Arm, &[0xf004, 0xe51f, 0x0005, 0x0401], T32),
            // v5TE, relative.
            (
                0x1_0038,
                Arm,
                &[
                    0xc004, 0xe59f, 0xc00c, 0xe08f, 0xff1c, 0xe12f, 0xffbc, 0x03ff,
                ],
                A32,
            ),
            (
                0x1_0048,
                Arm,
                &[
                    0xc004, 0xe59f, 0xc00c, 0xe08f, 0xff1c, 0xe12f, 0xffb1, 0x03ff,
                ],
                T32,
            ),
            // v6-M.
            (
                0x1_0008,
                Thumb,
                &[0xb403, 0x4801, 0x9001, 0xbd01, 0x0001, 0x0401],
                ONLY,
            ),
            // v6-M, relative.
            (
                0x1_008c,
                Thumb,
                &[
                    0xb401, 0x4802, 0x4684, 0xbc01, 0x44e7, 0x46c0, 0xff69, 0x03ff,
                ],
                ONLY,
            ),
            // v7-A.
            (
                0x1_0040,
                Arm,
                &[0xc000, 0xe300, 0xc401, 0xe340, 0xff1c, 0xe12f],
                A32,
            ),
            (
                0x1_004c,
                Arm,
                &[0xc005, 0xe300, 0xc401, 0xe340, 0xff1c, 0xe12f],
                T32,
            ),
            (
                0x1_0058,
                Thumb,
                &[0xf240, 0x0c00, 0xf2c0, 0x4c01, 0x4760],
                A32,
            ),
            (
                0x1_0062,
                Thumb,
                &[0xf240, 0x0c05, 0xf2c0, 0x4c01, 0x4760],
                T32,
            ),
            // v7-A, relative.
            (
                0x1_0040,
                Arm,
                &[
                    0xcfb0, 0xe30f, 0xc3ff, 0xe340, 0xc00f, 0xe08c, 0xff1c, 0xe12f,
                ],
                A32,
            ),
            (
                0x1_0050,
                Arm,
                &[
                    0xcfa5, 0xe30f, 0xc3ff, 0xe340, 0xc00f, 0xe08c, 0xff1c, 0xe12f,
                ],
                T32,
            ),
            (
                0x1_0060,
                Thumb,
                &[0xf64f, 0x7c94, 0xf2c0, 0x3cff, 0x44fc, 0x4760],
                A32,
            ),
            (
                0x1_006c,
                Thumb,
                &[0xf64f, 0x7c8d, 0xf2c0, 0x3cff, 0x44fc, 0x4760],
                T32,
            ),
            // v7-M.
            (
                0x1_000c,
                Thumb,
                &[0xf240, 0x0c01, 0xf2c0, 0x4c01, 0x4760],
                ONLY,
            ),
            // v7-M, relative.
            (
                0x1_000c,
                Thumb,
                &[0xf64f, 0x7ce9, 0xf2c0, 0x3cff, 0x44fc, 0x4760],
                ONLY,
            ),
        ];
        assert_eq!(stubs.len(), 24);
        for &(address, mode, code, target) in stubs {
            let bytes: Vec<u8> = code.iter().flat_map(|half| half.to_le_bytes()).collect();
            let stub = veneer(mode, &bytes, address).unwrap();
            assert_eq!(stub.target, target, "{address:#x} {code:04x?}");
            assert_eq!(stub.length, bytes.len() as u64, "{address:#x} {code:04x?}");
        }
    }

    #[test]
    fn verified_parallel_byte_forms_and_legacy_gate() {
        for (mode, word, expected) in [
            (ArmMode::Arm, 0xe652_1f93, "uadd8 r1, r2, r3"),
            (ArmMode::Arm, 0xd65d_ef93, "uadd8le lr, sp, r3"),
            (ArmMode::Arm, 0x1682_9fb1, "selne r9, r2, r1"),
            (ArmMode::Thumb, 0xfa82_f24c, "uadd8 r2, r2, r12"),
            (ArmMode::Thumb, 0xfaa4_f28c, "sel r2, r4, r12"),
        ] {
            let decoded = parallel_word(mode, word);
            assert_eq!(decoded.len(), 4);
            assert_eq!(decoded.flow(), Some(FlowControl::Next));
            assert_eq!(decoded.text(), expected);
            assert_eq!(decoded.direct_target(0x1000), None);
        }
        let bytes = [0x82, 0xfa, 0x4c, 0xf2];
        for profile in [DecodeProfile::Legacy, DecodeProfile::Transfers] {
            assert!(decode_with_profile(ArmMode::Thumb, &bytes, 0x1000, profile).unknown_flow());
        }
        for (mode, word) in [
            (ArmMode::Arm, 0xe652_ff93),   // PC destination
            (ArmMode::Arm, 0xe652_1e93),   // noncanonical fixed bits
            (ArmMode::Thumb, 0xfa8d_f24c), // SP first operand
            (ArmMode::Thumb, 0xfaa4_f28f), // PC second operand
            (ArmMode::Thumb, 0xfaa4_fd8c), // SP destination
        ] {
            let decoded = parallel_word(mode, word);
            assert!(decoded.unknown_flow(), "{word:08x}");
            assert!(matches!(decoded.extension, Some(Extension::Unsupported)));
        }
        assert!(decode_parallel(ArmMode::Arm, 0xf652_1f93).is_none());
        assert!(decode_parallel(ArmMode::Thumb, 0xfa82_f24c ^ 0x10).is_none());
    }

    #[test]
    fn thumb_strlen_rev_and_clz_already_fall_through() {
        for (address, bytes, expected) in [
            (0x103de, &[0x12, 0xba][..], "rev r2, r2"),
            (0x103e0, &[0xb2, 0xfa, 0x82, 0xf2][..], "clz.w r2, r2"),
        ] {
            for profile in [DecodeProfile::Transfers, DecodeProfile::Parallel] {
                let decoded = decode_with_profile(ArmMode::Thumb, bytes, address, profile);
                assert_eq!(decoded.len(), bytes.len());
                assert_eq!(decoded.flow(), Some(FlowControl::Next));
                assert_eq!(decoded.text(), expected);
            }
        }
    }

    fn parallel_word(mode: ArmMode, word: u32) -> Decoded {
        let bytes = match mode {
            ArmMode::Arm => word.to_le_bytes(),
            ArmMode::Thumb => word.rotate_right(16).to_le_bytes(),
        };
        decode_with_profile(mode, &bytes, 0x1000, DecodeProfile::Parallel)
    }

    #[test]
    fn verified_preload_forms_fall_through() {
        for (mode, word, hint, text) in [
            (
                ArmMode::Arm,
                0xf550_f004,
                PreloadHint::DataRead,
                "pld [r0, #-4]",
            ),
            (
                ArmMode::Arm,
                0xf792_f023,
                PreloadHint::DataWrite,
                "pldw [r2, r3, lsr #32]",
            ),
            (
                ArmMode::Arm,
                0xf5df_f010,
                PreloadHint::DataRead,
                "pld [pc, #16]",
            ),
            (
                ArmMode::Arm,
                0xf652_f063,
                PreloadHint::Instruction,
                "pli [r2, -r3, rrx]",
            ),
            (
                ArmMode::Thumb,
                0xf890_f000,
                PreloadHint::DataRead,
                "pld [r0]",
            ),
            (
                ArmMode::Thumb,
                0xf832_fc04,
                PreloadHint::DataWrite,
                "pldw [r2, #-4]",
            ),
            (
                ArmMode::Thumb,
                0xf81f_f010,
                PreloadHint::DataRead,
                "pld [pc, #-16]",
            ),
            (
                ArmMode::Thumb,
                0xf912_f023,
                PreloadHint::Instruction,
                "pli [r2, r3, lsl #2]",
            ),
            (
                ArmMode::Thumb,
                0xf99f_f080,
                PreloadHint::Instruction,
                "pli [pc, #128]",
            ),
        ] {
            let decoded = arm_or_thumb_word(mode, word);
            assert_eq!(decoded.flow(), Some(FlowControl::Next), "{word:08x}");
            assert_eq!(decoded.preload_hint(), Some(hint));
            assert_eq!(decoded.text(), text);
        }
        for word in [0xf81d_f00d, 0xf912_f02f, 0xf8bf_f000] {
            let decoded = arm_or_thumb_word(ArmMode::Thumb, word);
            assert!(decoded.unknown_flow(), "{word:08x}");
            assert_eq!(decoded.preload_hint(), None);
        }
    }

    #[test]
    fn verified_vfp_stack_forms_and_legacy_gate() {
        for (mode, word, stack, text) in [
            (
                ArmMode::Arm,
                0x1d6d_ea03,
                VfpStack {
                    load: false,
                    double: false,
                    first: 29,
                    count: 3,
                    condition: Some(1),
                },
                "vpushne {s29, s30, s31}",
            ),
            (
                ArmMode::Arm,
                0xecfd_eb04,
                VfpStack {
                    load: true,
                    double: true,
                    first: 30,
                    count: 2,
                    condition: Some(14),
                },
                "vpop {d30, d31}",
            ),
            (
                ArmMode::Thumb,
                0xed2d_8b06,
                VfpStack {
                    load: false,
                    double: true,
                    first: 8,
                    count: 3,
                    condition: None,
                },
                "vpush {d8, d9, d10}",
            ),
            (
                ArmMode::Thumb,
                0xecfd_ea03,
                VfpStack {
                    load: true,
                    double: false,
                    first: 29,
                    count: 3,
                    condition: None,
                },
                "vpop {s29, s30, s31}",
            ),
        ] {
            let decoded = arm_or_thumb_word(mode, word);
            assert_eq!(decoded.flow(), Some(FlowControl::Next));
            assert_eq!(decoded.vfp_stack(), Some(stack));
            assert_eq!(decoded.text(), text);
        }
        for word in [
            0xed2d_8b00,
            0xed2d_8b07,
            0xed2d_0b22,
            0xecfd_fb04,
            0xecfd_ea04,
        ] {
            let decoded = arm_or_thumb_word(ArmMode::Thumb, word);
            assert!(decoded.unknown_flow(), "{word:08x}");
            assert_eq!(decoded.vfp_stack(), None);
        }
        for bytes in [[0x2d, 0xed, 0x06, 0x8b], [0x90, 0xf8, 0, 0xf0]] {
            let legacy = decode_with_profile(ArmMode::Thumb, &bytes, 0x1000, DecodeProfile::Legacy);
            assert!(legacy.unknown_flow());
            assert_eq!(legacy.vfp_stack(), None);
            assert_eq!(legacy.preload_hint(), None);
            let original = InstDecoder::default()
                .with_thumb_mode(true)
                .decode(&mut U8Reader::new(&bytes))
                .map_or_else(
                    |error| error.to_string(),
                    |instruction| instruction.to_string(),
                );
            assert_eq!(legacy.text(), original);
        }
    }

    #[test]
    fn verified_scalar_vfp_forms_fall_through() {
        for (word, text) in [
            (0xeeb0_8b40, "vmov.f64 d8, d0"),
            (0xeeb7_8b00, "vmov.f64 d8, #1.0"),
            (0xeef8_fa0c, "vmov.f32 s31, #-3.5"),
            (0xeeb5_8bc0, "vcmpe.f64 d8, #0.0"),
            (0xeeb4_7bca, "vcmpe.f64 d7, d10"),
            (0xeef1_fa10, "vmrs apsr_nzcv, fpscr"),
            (0xed8d_7b02, "vstr d7, [sp, #8]"),
            (0xee07_5a90, "vmov s15, r5"),
            (0xeeb8_6b67, "vcvt.f64.u32 d6, s15"),
            (0xee06_7b08, "vmla.f64 d7, d6, d8"),
        ] {
            for mode in [ArmMode::Arm, ArmMode::Thumb] {
                let decoded = arm_or_thumb_word(mode, word);
                assert_eq!(decoded.flow(), Some(FlowControl::Next), "{word:08x}");
                assert_eq!(decoded.text(), text);
            }
        }
        for word in [0xeeb0_8bc0, 0xee17_fa90, 0xed8f_7b02] {
            assert!(
                arm_or_thumb_word(ArmMode::Thumb, word).unknown_flow(),
                "{word:08x}"
            );
        }
    }

    fn arm_or_thumb_word(mode: ArmMode, word: u32) -> Decoded {
        match mode {
            ArmMode::Arm => arm(word, 0x1000),
            ArmMode::Thumb => thumb(&[(word >> 16) as u16, word as u16], 0x1000),
        }
    }

    #[test]
    fn a32_displacements_and_interworking() {
        let address = 0x1000;
        assert_branch(
            arm(0xeaff_fffe, address),
            address,
            4,
            FlowControl::UnconditionalBranch,
            address,
            ArmMode::Arm,
        );
        assert_branch(
            arm(0x1a00_0001, address),
            address,
            4,
            FlowControl::ConditionalBranch,
            0x100c,
            ArmMode::Arm,
        );
        assert_branch(
            arm(0xeb00_0000, address),
            address,
            4,
            FlowControl::Call,
            0x1008,
            ArmMode::Arm,
        );
        assert_branch(
            arm(0xfb00_0000, address),
            address,
            4,
            FlowControl::Call,
            0x100a,
            ArmMode::Thumb,
        );
        assert_branch(
            arm(0xea00_0000, 0xffff_fffc),
            0xffff_fffc,
            4,
            FlowControl::UnconditionalBranch,
            4,
            ArmMode::Arm,
        );
    }

    #[test]
    fn thumb_displacements_and_interworking() {
        let address = 0x1002;
        assert_branch(
            thumb(&[0xe7fe], address),
            address,
            2,
            FlowControl::UnconditionalBranch,
            address,
            ArmMode::Thumb,
        );
        assert_branch(
            thumb(&[0xd1fe], address),
            address,
            2,
            FlowControl::ConditionalBranch,
            address,
            ArmMode::Thumb,
        );
        assert_branch(
            thumb(&[0xbbf8], address),
            address,
            2,
            FlowControl::ConditionalBranch,
            0x1084,
            ArmMode::Thumb,
        );
        assert_branch(
            thumb(&[0xf000, 0x8000], address),
            address,
            4,
            FlowControl::ConditionalBranch,
            0x1006,
            ArmMode::Thumb,
        );
        assert_branch(
            thumb(&[0xf47f, 0xaffe], address),
            address,
            4,
            FlowControl::ConditionalBranch,
            address,
            ArmMode::Thumb,
        );
        assert_branch(
            thumb(&[0xf7ff, 0xbffe], address),
            address,
            4,
            FlowControl::UnconditionalBranch,
            address,
            ArmMode::Thumb,
        );
        assert_branch(
            thumb(&[0xf000, 0xf800], address),
            address,
            4,
            FlowControl::Call,
            0x1006,
            ArmMode::Thumb,
        );
        assert_branch(
            thumb(&[0xf000, 0xe800], address),
            address,
            4,
            FlowControl::Call,
            0x1004,
            ArmMode::Arm,
        );
        assert_eq!(
            thumb(&[0xf000, 0xe801], address).direct_target(address),
            None
        );
    }

    #[test]
    fn pc_changes_and_uncertainty() {
        assert_eq!(arm(0xe12f_ff1e, 0).flow(), Some(FlowControl::Return));
        assert_eq!(arm(0xe12f_ff33, 0).flow(), Some(FlowControl::IndirectCall));
        assert_eq!(arm(0xe1a0_f00e, 0).flow(), Some(FlowControl::Return));
        assert_eq!(arm(0xe28e_f000, 0).flow(), Some(FlowControl::Return));
        assert_eq!(arm(0xe49d_f038, 0).flow(), Some(FlowControl::Return));
        assert_eq!(
            arm(0xe59d_f038, 0).flow(),
            Some(FlowControl::IndirectBranch)
        );
        assert_eq!(
            arm(0xe41d_f038, 0).flow(),
            Some(FlowControl::IndirectBranch)
        );
        assert!(arm(0x149d_f038, 0).unknown_flow());
        assert_eq!(
            arm(0xe59f_f000, 0).flow(),
            Some(FlowControl::IndirectBranch)
        );
        assert_eq!(arm(0xe8bd_8010, 0).flow(), Some(FlowControl::Return));
        assert_eq!(
            arm(0xe8fd_8010, 0).flow(),
            Some(FlowControl::IndirectBranch)
        );
        assert!(arm(0x112f_ff1e, 0).unknown_flow());
        assert_eq!(thumb(&[0xbd10], 0).flow(), Some(FlowControl::Return));
        assert_eq!(thumb(&[0x4770], 0).flow(), Some(FlowControl::Return));
        assert_eq!(thumb(&[0x4780], 0).flow(), Some(FlowControl::IndirectCall));
        assert_eq!(
            thumb(&[0xe8df, 0xf000], 0).flow(),
            Some(FlowControl::IndirectBranch)
        );
        assert!(thumb(&[0xbf08], 0).unknown_flow());
        assert_eq!(thumb(&[0xf000], 0).len(), 0);
        assert_eq!(thumb(&[0x4770], 1).len(), 0);
    }

    /// `LDR PC, [SP], #4` (`f85d fb04`, the `POP.W {pc}` GCC emits after
    /// `PUSH {lr}`) returns under `DecodeProfile::System` only; earlier
    /// profiles keep the indirect branch their graphs were saved with.
    /// Other loads of PC from the stack stay indirect branches.
    #[test]
    fn t32_stack_return_is_a_return_under_the_system_profile() {
        let system = |first: u16, second: u16| {
            let bytes: Vec<u8> = [first, second]
                .iter()
                .flat_map(|half| half.to_le_bytes())
                .collect();
            decode_with_profile(ArmMode::Thumb, &bytes, 0x800, DecodeProfile::System).flow()
        };
        assert_eq!(system(0xf85d, 0xfb04), Some(FlowControl::Return));
        assert_eq!(system(0xf85d, 0xfb0c), Some(FlowControl::Return));
        assert_eq!(
            t32_stack_return_adjustment(&[0x5d, 0xf8, 0x04, 0xfb]),
            Some(4)
        );
        for (first, second) in [
            (0xf85d, 0xfb00), // post-indexed by zero
            (0xf85d, 0xf904), // post-indexed down
            (0xf85d, 0xff04), // pre-indexed with write-back
            (0xf85c, 0xfb04), // a base other than SP
            (0xf85d, 0xeb04), // LDR LR, [SP], #4
        ] {
            assert_ne!(
                system(first, second),
                Some(FlowControl::Return),
                "{second:x}"
            );
        }
        for profile in [
            DecodeProfile::Legacy,
            DecodeProfile::Transfers,
            DecodeProfile::Parallel,
        ] {
            let decoded =
                decode_with_profile(ArmMode::Thumb, &[0x5d, 0xf8, 0x04, 0xfb], 0x800, profile);
            assert_eq!(decoded.flow(), Some(FlowControl::IndirectBranch));
        }
    }

    /// The returns of an APCS frame (`ldm sp, {..., fp, sp, pc}`, `ldmdb
    /// fp, {..., fp, sp, pc}`) return under `DecodeProfile::Frames` only,
    /// with a condition as a conditional branch; the `NOP` hint continues.
    /// Every earlier profile keeps the flow its graphs were saved with, and
    /// every other word decodes under `Frames` as under `System`.
    #[test]
    fn apcs_frame_returns_are_returns_under_the_frames_profile() {
        let flow = |word: u32, profile| {
            decode_with_profile(ArmMode::Arm, &word.to_le_bytes(), 0x8000, profile).flow()
        };
        let earlier = [
            DecodeProfile::Legacy,
            DecodeProfile::Transfers,
            DecodeProfile::Parallel,
            DecodeProfile::System,
        ];
        for word in [
            0xe89d_a800_u32, // ldm sp, {fp, sp, pc}
            0xe89d_a8f0,     // ldm sp, {r4-r7, fp, sp, pc}
            0xe91b_a800,     // ldmdb fp, {fp, sp, pc}
            0xe91b_aff0,     // ldmdb fp, {r4-r9, sl, fp, sp, pc}
        ] {
            assert_eq!(
                flow(word, DecodeProfile::Frames),
                Some(FlowControl::Return),
                "{word:08x}"
            );
            let load = a32_apcs_return(word).unwrap();
            assert_eq!(load.condition, 14);
            for profile in earlier {
                assert_ne!(flow(word, profile), Some(FlowControl::Return), "{word:08x}");
            }
            // With a condition: a branch to the return, or the next
            // instruction.
            let conditional = (word & 0x0fff_ffff) | 0xd000_0000;
            assert_eq!(
                flow(conditional, DecodeProfile::Frames),
                Some(FlowControl::ConditionalBranch),
                "{conditional:08x}"
            );
            assert_eq!(a32_apcs_return(conditional).unwrap().condition, 13);
            for profile in earlier {
                assert_eq!(flow(conditional, profile), None, "{conditional:08x}");
            }
        }
        // The frame restore before a tail call is no return.
        for word in [0xe89d_6800_u32, 0xe91b_6800] {
            assert!(a32_apcs_return(word).is_none());
            assert!(a32_apcs_restore(word).is_some());
            assert_eq!(
                flow(word, DecodeProfile::Frames),
                flow(word, DecodeProfile::System),
                "{word:08x}"
            );
        }
        // Loads that are no frame load: write-back, another base, a list
        // without SP or FP, the other addressing modes, the user-mode form.
        for word in [
            0xe8bd_a800_u32, // pop {fp, sp, pc}
            0xe894_a800,     // ldm r4, {fp, sp, pc}
            0xe89d_8800,     // ldm sp, {fp, pc}
            0xe89d_a000,     // ldm sp, {sp, pc}
            0xe99d_a800,     // ldmib sp, {fp, sp, pc}
            0xe81d_a800,     // ldmda sp, {fp, sp, pc}
            0xe89b_a800,     // ldm fp, {fp, sp, pc}
            0xe91d_a800,     // ldmdb sp, {fp, sp, pc}
            0xe8dd_a800,     // ldm sp, {fp, sp, pc}^
            0xf89d_a800,     // condition 15
        ] {
            assert!(a32_apcs_return(word).is_none(), "{word:08x}");
            assert!(a32_apcs_restore(word).is_none(), "{word:08x}");
            assert_eq!(
                flow(word, DecodeProfile::Frames),
                flow(word, DecodeProfile::System),
                "{word:08x}"
            );
        }
        // The hint, with or without the frame returns.
        for profile in [DecodeProfile::Frames, DecodeProfile::Hints] {
            assert_eq!(flow(A32_NOP, profile), Some(FlowControl::Next));
        }
        // Without a frame push at the function's entry (`Hints`) a frame
        // load of the PC is what it was under `System`.
        for word in [
            0xe89d_a800_u32,
            0xd89d_a800,
            0xe91b_a800,
            0x191b_a810,
            0xe89d_6800,
        ] {
            assert_eq!(
                flow(word, DecodeProfile::Hints),
                flow(word, DecodeProfile::System),
                "{word:08x}"
            );
        }
        for profile in earlier {
            assert_eq!(flow(A32_NOP, profile), None);
        }
        assert_eq!(
            decode_with_profile(
                ArmMode::Arm,
                &A32_NOP.to_le_bytes(),
                0x8000,
                DecodeProfile::Frames
            )
            .text(),
            "nop"
        );
        // A hint with a condition, and the other hints, are as before.
        for word in [0x1320_f000_u32, 0xe320_f001, 0xe320_f003] {
            assert_eq!(
                flow(word, DecodeProfile::Frames),
                flow(word, DecodeProfile::System),
                "{word:08x}"
            );
        }
    }

    /// The frame push of the APCS lists FP, IP and LR, with or without the
    /// PC, and a function opens with one when it is among its first words.
    #[test]
    fn an_apcs_prologue_is_a_frame_push_among_the_first_words() {
        assert_eq!(a32_apcs_push(0xe92d_d800), Some(true)); // push {fp, ip, lr, pc}
        assert_eq!(a32_apcs_push(0xe92d_dff0), Some(true)); // push {r4-sl, fp, ip, lr, pc}
        assert_eq!(a32_apcs_push(0xe92d_5800), Some(false)); // push {fp, ip, lr}
        for word in [
            0xe92d_4800_u32, // push {fp, lr}
            0xe92d_c800,     // push {fp, lr, pc}
            0xe92d_d000,     // push {ip, lr, pc}
            0xe92d_9800,     // push {fp, ip, pc}
            0xe92d_f800,     // push {fp, ip, sp, lr, pc}
            0x192d_d800,     // pushne {fp, ip, lr, pc}
            0xe90d_d800,     // stmdb sp, {fp, ip, lr, pc}
            0xe8bd_d800,     // pop {fp, ip, lr, pc}
        ] {
            assert_eq!(a32_apcs_push(word), None, "{word:08x}");
        }
        let code = |words: &[u32]| -> Vec<u8> {
            words.iter().flat_map(|word| word.to_le_bytes()).collect()
        };
        const MOV_IP_SP: u32 = 0xe1a0_c00d;
        // mov ip, sp; push {fp, ip, lr, pc}
        let framed = code(&[MOV_IP_SP, 0xe92d_d800, 0xe24c_b004]);
        assert!(a32_apcs_prologue(&framed, true));
        assert!(a32_apcs_prologue(&framed, false));
        // A variadic function pushes its argument registers first.
        assert!(a32_apcs_prologue(
            &code(&[MOV_IP_SP, 0xe92d_000f, 0xe92d_d800]),
            true
        ));
        // Without the PC the frame is none a load of the PC returns from.
        let unlisted = code(&[MOV_IP_SP, 0xe92d_5800]);
        assert!(!a32_apcs_prologue(&unlisted, true));
        assert!(a32_apcs_prologue(&unlisted, false));
        // No push, a push beyond the first words, or part of a word.
        assert!(!a32_apcs_prologue(&code(&[MOV_IP_SP, 0xe92d_4800]), false));
        let mut late = vec![A32_NOP; APCS_PROLOGUE_WORDS];
        late.push(0xe92d_d800);
        assert!(!a32_apcs_prologue(&code(&late), false));
        late.remove(0);
        assert!(a32_apcs_prologue(&code(&late), true));
        assert!(!a32_apcs_prologue(&code(&[0xe92d_d800])[..3], false));
        assert!(!a32_apcs_prologue(&[], false));
    }
}
