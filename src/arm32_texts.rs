//! Operands the instruction decoder reads wrongly, corrected from the
//! instruction's own bits.
//!
//! The decoder places or drops fields of these encodings, so its text
//! stated another constant, address or instruction than the bytes hold
//! (each was compared with GNU objdump over every immediate the encoding
//! can hold, or a large sample):
//!
//! - T32 `MOVW` and `MOVT`: the high four bits of the immediate were put at
//!   bit 16 instead of bit 12.
//! - T32 `SSAT` and `SSAT16`: the field is the width less one. T32 `BFI`
//!   and `BFC`: the most significant bit was given as the width.
//! - T32 `STRB`, `STRH` and `STR`: whether the offset is a register, 8 bits
//!   or 12 bits was read from the wrong bits.
//! - T32 extends (`UXTB.W`, `SXTAB`...): the rotation was read from the
//!   register number, and `SXTAB` was named `SXTAH`. T32 `PKHTB` was named
//!   `PKHBT`.
//! - T32 `HVC` lost its high four bits. A32 `MSR` with an immediate was
//!   given without its rotation.
//! - T32 `MCR`, `MRC`, `CDP`, `MCRR` and `MRRC` were read as `LDC` or `STC`
//!   or lost their operands ([`coprocessor`]).
//! - `LSR` and `ASR` by 32 and `RRX` were printed as a shift by 0
//!   ([`shift_amounts`]).
//! - A32 `MOV` of a shifted register and A32 `MVN` named R0, the field that is
//!   zero there, as a first source, and A32 `TST`, `TEQ`, `CMP` and `CMN`
//!   named it as a destination.
//! - T32 `LSR`, `ASR` and `ROR` by a register were named `LSL`, without
//!   the S of the forms that set flags; T32 `ROR` by an immediate was named
//!   `ASR`.
//! - A32 `UXTAB` and the other extends that add stated the word instead of
//!   their operands ([`extend_and_add`]).
//!
//! Only the text states these operands: the lifters read the bytes. Every
//! instruction keeps its length and its flow.

use yaxpeax_arm::armv7::{Instruction, Opcode, Operand, Reg, RegShift};

use super::ArmMode;
use super::a32_system::{self, Coprocessor, Kind};

fn register(number: u32) -> Reg {
    Reg::from_u8((number & 15) as u8)
}

/// `register` with a shift by an immediate, in the decoder's encoding.
fn shifted(number: u32, style: u32, amount: u32) -> RegShift {
    RegShift::from_raw((amount << 7 | style << 5 | number & 15) as u16)
}

/// Correct `instruction`, which the decoder read from `word`: the A32 word,
/// or the two halfwords of a T32 one with the first one high.
pub(super) fn correct(mode: ArmMode, word: u32, instruction: &mut Instruction) {
    let operands = &mut instruction.operands;
    if mode == ArmMode::Arm {
        // MSR (immediate): cond 0011 0R10 mask 1111 imm12, with a mask (the
        // hints have none).
        if word & 0x0fb0_f000 == 0x0320_f000 && word & 0x000f_0000 != 0 && word >> 28 != 15 {
            let value = (word & 0xff).rotate_right(word >> 7 & 30);
            for operand in operands {
                if matches!(operand, Operand::Imm12(_) | Operand::Imm32(_)) {
                    *operand = Operand::Imm32(value);
                }
            }
            return;
        }
        // Data processing: an immediate, a register, or a register shifted
        // by a register.
        let immediate = word & 0x0e00_0000 == 0x0200_0000;
        if !immediate && (word & 0x0e00_0000 != 0 || word & 0x90 == 0x90) {
            return;
        }
        match word >> 20 & 31 {
            // TST, TEQ, CMP, CMN: no destination, and always the flags.
            0x11 | 0x13 | 0x15 | 0x17 => {
                if let [Operand::Reg(_), first, second, Operand::Nothing] = *operands {
                    *operands = [first, second, Operand::Nothing, Operand::Nothing];
                    instruction.s = false;
                }
            }
            // MOV, MVN: no first source.
            0x1a | 0x1b | 0x1e | 0x1f => {
                if let [destination, Operand::Reg(_), source, Operand::Nothing] = *operands
                    && !matches!(source, Operand::Nothing)
                {
                    *operands = [destination, source, Operand::Nothing, Operand::Nothing];
                }
            }
            _ => {}
        }
        return;
    }
    const SHIFTS: [Opcode; 4] = [Opcode::LSL, Opcode::LSR, Opcode::ASR, Opcode::ROR];
    // LSL, LSR, ASR, ROR (register): 1111 1010 0 type S Rn, 1111 Rd 0000 Rm.
    if word & 0xff80_f0f0 == 0xfa00_f000 {
        instruction.opcode = SHIFTS[(word >> 21 & 3) as usize];
        instruction.s = word >> 20 & 1 != 0;
        return;
    }
    // LSR, ASR, ROR (immediate): 1110 1010 010 S 1111, 0 imm3 Rd imm2 type
    // Rm. LSL by 0 is MOV and ROR by 0 is RRX, which the decoder names.
    if word & 0xffef_8000 == 0xea4f_0000 {
        let (style, amount) = (word >> 4 & 3, word >> 10 & 0x1c | word >> 6 & 3);
        if style != 0 && (style != 3 || amount != 0) {
            instruction.opcode = SHIFTS[style as usize];
            instruction.thumb_w = true;
            let amount = if amount == 0 { 32 } else { amount };
            instruction.operands[2] = Operand::Imm32(amount);
        }
        return;
    }
    let (rn, rm) = (word >> 16, word);
    let destination = Operand::Reg(register(word >> 8));
    let imm12 = word >> 15 & 0x800 | word >> 4 & 0x700 | word & 0xff;
    match word & 0xfbf0_8000 {
        0xf240_0000 | 0xf2c0_0000 => {
            operands[1] = Operand::Imm32((word >> 16 & 15) << 12 | imm12);
            return;
        }
        0xf300_0000 | 0xf320_0000 => {
            operands[1] = Operand::Imm32((word & 31) + 1);
            return;
        }
        0xf360_0000 => {
            let low = word >> 10 & 0x1c | word >> 6 & 3;
            // A most significant bit below the lowest one is UNPREDICTABLE.
            let Some(width) = ((word & 31) + 1)
                .checked_sub(low)
                .filter(|&width| width != 0)
            else {
                return;
            };
            let (low, width) = (Operand::Imm12(low as u16), Operand::Imm12(width as u16));
            *operands = if instruction.opcode == Opcode::BFC {
                [destination, low, width, Operand::Nothing]
            } else {
                [destination, Operand::Reg(register(rn)), low, width]
            };
            return;
        }
        _ => {}
    }
    if word & 0xfff0_d000 == 0xf7e0_8000 {
        operands[0] = Operand::Imm32((word >> 16 & 15) << 12 | word & 0xfff);
    } else if word & 0xfff0_8000 == 0xeac0_0000 {
        instruction.opcode = if word & 0x20 != 0 {
            Opcode::PKHTB
        } else {
            Opcode::PKHBT
        };
    } else if word & 0xff80_f080 == 0xfa00_f080 {
        // An extend, with an addend unless Rn is 1111.
        if word >> 20 & 7 == 4 && rn & 15 != 15 {
            instruction.opcode = Opcode::SXTAB;
        }
        let source = match word >> 4 & 3 {
            0 => Operand::Reg(register(rm)),
            bytes => Operand::RegShift(shifted(rm, 3, bytes * 8)),
        };
        *operands = if rn & 15 == 15 {
            [destination, source, Operand::Nothing, Operand::Nothing]
        } else {
            let addend = Operand::Reg(register(rn));
            [destination, addend, source, Operand::Nothing]
        };
    } else if word & 0xff10_0000 == 0xf800_0000 {
        store(word, instruction);
    }
}

/// T32 `STRB`, `STRH` and `STR` (Arm ARM A6.3.10).
fn store(word: u32, instruction: &mut Instruction) {
    let (plain, unprivileged) = match word >> 21 & 3 {
        0 => (Opcode::STRB, Opcode::STRBT),
        1 => (Opcode::STRH, Opcode::STRHT),
        2 => (Opcode::STR, Opcode::STRT),
        _ => return,
    };
    let base = register(word >> 16);
    let imm8 = (word & 0xff) as u16;
    let (pre, add, write) = (word & 0x400 != 0, word & 0x200 != 0, word & 0x100 != 0);
    let mut opcode = plain;
    let address = if word & 0x0080_0000 != 0 {
        Operand::RegDerefPreindexOffset(base, (word & 0xfff) as u16, true, false)
    } else if word & 0xfc0 == 0 {
        let index = shifted(word, 0, word >> 4 & 3);
        Operand::RegDerefPreindexRegShift(base, index, true, false)
    } else if word & 0x800 == 0 {
        // Not an encoding.
        return;
    } else if pre && add && !write {
        opcode = unprivileged;
        Operand::RegDerefPreindexOffset(base, imm8, true, false)
    } else if pre {
        Operand::RegDerefPreindexOffset(base, imm8, add, write)
    } else {
        Operand::RegDerefPostindexOffset(base, imm8, add, write)
    };
    instruction.opcode = opcode;
    instruction.operands[1] = address;
}

/// The text of an A32 extend that adds a register (`SXTAB`, `UXTAH`...).
pub(super) fn extend_and_add(word: u32) -> Option<String> {
    if word & 0x0f80_03f0 != 0x0680_0070 || word >> 28 == 15 || word >> 16 & 15 == 15 {
        return None;
    }
    let name = match word >> 20 & 7 {
        0 => "sxtab16",
        2 => "sxtab",
        3 => "sxtah",
        4 => "uxtab16",
        6 => "uxtab",
        7 => "uxtah",
        _ => return None,
    };
    let register = |at: u32| super::core_register((word >> at & 15) as u8);
    let rotation = match word >> 10 & 3 {
        0 => String::new(),
        bytes => format!(", ror #{}", bytes * 8),
    };
    Some(format!(
        "{name}{} {}, {}, {}{rotation}",
        super::condition_suffix(Some((word >> 28) as u8)),
        register(12),
        register(16),
        register(0)
    ))
}

/// The text of a T32 `MCR`, `MRC`, `CDP`, `MCRR` or `MRRC` (encoding T1,
/// which has the bits of the A32 instruction with the condition always).
pub(super) fn coprocessor(word: u32) -> Option<String> {
    if word >> 26 != 0b11_1011 {
        return None;
    }
    let super::Extension::A32System(kind, ..) = a32_system::decode(word)? else {
        return None;
    };
    match kind {
        Kind::Coprocessor(Coprocessor::Ldc | Coprocessor::Stc) => None,
        Kind::Coprocessor(_) => kind.text(word),
        _ => None,
    }
}

/// `text` with the shifts the decoder prints as an amount of 0 stated as
/// what they are: a zero field is a shift by 32 for `LSR` and `ASR`, and
/// `RRX` for `ROR`.
pub(super) fn shift_amounts(text: String) -> String {
    // The rotation of an extend is a number of bytes: none is no rotation.
    if text.starts_with("sxt") || text.starts_with("uxt") {
        return match text.strip_suffix(", ror 0") {
            Some(plain) => plain.to_owned(),
            None => text,
        };
    }
    let Some(at) = text
        .rfind(" lsr 0")
        .or_else(|| text.rfind(" asr 0"))
        .or_else(|| text.rfind(" ror 0"))
    else {
        return text;
    };
    let (before, shift) = text.split_at(at);
    let after = &shift[6..];
    if !(after.is_empty() || after.starts_with(']')) {
        return text;
    }
    match &shift[1..4] {
        "ror" => format!("{before} rrx{after}"),
        name => format!("{before} {name} 32{after}"),
    }
}
