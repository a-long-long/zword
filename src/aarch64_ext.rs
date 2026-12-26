//! A64 encodings of arm64e.x1 code that the vendored decoder (yaxpeax-arm
//! 0.4) rejects or misreads, decoded in front of it.
//!
//! The arm64e.x1 slices of macOS 27 and iOS 27 binaries are built for
//! processors with FEAT_CSSC (`abs`, `cnt`, `ctz`, `smax`, `smin`, `umax`,
//! `umin`), FEAT_CPA (`addpt`, `subpt`, `maddpt`, `msubpt`) and
//! FEAT_PAuth_LR (`pacibsppc`, `autibsppc`, `retabsppc` and their
//! relatives). FEAT_CMPBR (`cb<cc>`, `cbb<cc>`, `cbh<cc>`) is decoded too,
//! for compilers that emit it. yaxpeax-arm 0.4 rejects every FEAT_CSSC,
//! FEAT_CPA and FEAT_CMPBR word, and it computes the label of the
//! PC-relative PAuth_LR forms (`AUTIASPPC`, `RETAASPPC`, ...) as
//! `-(0xffff - imm16) * 4` where the architecture specifies
//! `-(imm16 * 4)`; `objdump` and the IR (`aarch64_coverage`) use the
//! latter.
//!
//! `crate::image::Image::uses_arm64e_x1_decoder` selects this decoder for
//! arm64e.x1 images and for an arm64e member explicitly opened under the
//! x1 fileset policy. The member's observed subtype stays arm64e. Its
//! original fileset view keeps the vendored decoder.
//!
//! Encodings follow the Arm A-profile A64 ISA (DDI 0602 2024-12 and later):
//! data-processing (1 source) opcodes 000110 to 001000, data-processing (2
//! source) opcodes 011000 to 011011, min/max (immediate), the FEAT_CPA
//! forms of add/subtract (extended register space, op 001) and of
//! data-processing (3 source, op31 011), compare and branch (register and
//! immediate), and the PAuth_LR forms of data-processing (1 source) and
//! miscellaneous branch (immediate). The text of every form is checked
//! against `objdump` (Apple LLVM 21) in the tests below.

use std::fmt;

use iced_x86::FlowControl;
use yaxpeax_arm::armv8::a64::{Instruction, Opcode, Operand, SizeCode};

/// SMAX, UMAX, SMIN and UMIN (FEAT_CSSC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MinMax {
    SignedMax,
    UnsignedMax,
    SignedMin,
    UnsignedMin,
}

impl MinMax {
    pub(crate) fn signed(self) -> bool {
        matches!(self, Self::SignedMax | Self::SignedMin)
    }

    fn mnemonic(self) -> &'static str {
        match self {
            Self::SignedMax => "smax",
            Self::UnsignedMax => "umax",
            Self::SignedMin => "smin",
            Self::UnsignedMin => "umin",
        }
    }
}

/// The second operand of a min/max: a register, or the immediate, already
/// sign-extended (SMAX, SMIN) or zero-extended (UMAX, UMIN) from 8 bits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MinMaxOperand {
    Register(u8),
    Immediate(i64),
}

/// ABS, CNT and CTZ (FEAT_CSSC).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CountOp {
    Absolute,
    CountOnes,
    CountTrailingZeros,
}

impl CountOp {
    fn mnemonic(self) -> &'static str {
        match self {
            Self::Absolute => "abs",
            Self::CountOnes => "cnt",
            Self::CountTrailingZeros => "ctz",
        }
    }
}

/// The comparison of a compare-and-branch (FEAT_CMPBR): the branch is
/// taken when `Rt <condition> operand`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompareCondition {
    /// Signed greater than.
    Gt,
    /// Signed greater than or equal.
    Ge,
    /// Signed less than (immediate form only).
    Lt,
    /// Unsigned higher.
    Hi,
    /// Unsigned higher or same.
    Hs,
    /// Unsigned lower (immediate form only).
    Lo,
    Eq,
    Ne,
}

impl CompareCondition {
    fn suffix(self) -> &'static str {
        match self {
            Self::Gt => "gt",
            Self::Ge => "ge",
            Self::Lt => "lt",
            Self::Hi => "hi",
            Self::Hs => "hs",
            Self::Lo => "lo",
            Self::Eq => "eq",
            Self::Ne => "ne",
        }
    }
}

/// The compared width of a compare-and-branch: CBB (bytes), CBH
/// (halfwords) or CB on W or X registers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompareWidth {
    Byte,
    Half,
    Word,
    Double,
}

impl CompareWidth {
    pub(crate) fn bits(self) -> u8 {
        match self {
            Self::Byte => 8,
            Self::Half => 16,
            Self::Word => 32,
            Self::Double => 64,
        }
    }

    fn prefix(self) -> &'static str {
        match self {
            Self::Byte => "cbb",
            Self::Half => "cbh",
            Self::Word | Self::Double => "cb",
        }
    }

    /// The register view the text names: X for 64-bit, W otherwise.
    fn wide(self) -> bool {
        self == Self::Double
    }
}

/// The second operand of a compare-and-branch: a register, or an unsigned
/// 6-bit immediate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CompareOperand {
    Register(u8),
    Immediate(u8),
}

/// The new TIndex of TCHANGEF and TCHANGEB: Xn (its bits 6 to 0; the
/// instruction faults when bits 31 to 7 are not zero) or a 7-bit
/// immediate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TindexSource {
    Register(u8),
    Immediate(u8),
}

/// One instruction the vendored decoder has no opcode for. Register
/// numbers are the encoded 0 to 31; which of SP and the zero register 31
/// names follows each form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ext {
    /// `smax`, `umax`, `smin`, `umin` (register and immediate). Register 31
    /// is the zero register.
    MinMax {
        op: MinMax,
        wide: bool,
        rd: u8,
        rn: u8,
        operand: MinMaxOperand,
    },
    /// `abs`, `cnt`, `ctz`. Register 31 is the zero register.
    Count {
        op: CountOp,
        wide: bool,
        rd: u8,
        rn: u8,
    },
    /// `addpt Xd|SP, Xn|SP, Xm{, lsl #shift}` and `subpt` (FEAT_CPA). Rd and
    /// Rn 31 are SP, Rm 31 is XZR.
    PointerAdd {
        subtract: bool,
        rd: u8,
        rn: u8,
        rm: u8,
        shift: u8,
    },
    /// `maddpt Xd, Xn, Xm, Xa` and `msubpt` (FEAT_CPA). Register 31 is XZR.
    PointerMultiplyAdd {
        subtract: bool,
        rd: u8,
        rn: u8,
        rm: u8,
        ra: u8,
    },
    /// `cb<cc>`, `cbb<cc>`, `cbh<cc>` (FEAT_CMPBR): branch to `pc + offset`
    /// when `Rt <condition> operand`. Register 31 is the zero register.
    CompareBranch {
        condition: CompareCondition,
        width: CompareWidth,
        rt: u8,
        operand: CompareOperand,
        offset: i64,
    },
    /// `tchangef Xd, Xn|#imm7{, nb}` and `tchangeb` (FEAT_S1POE2,
    /// [`decode_tindex_change`]): TIndex receives the new index and Xd its
    /// previous value. Register 31 is the zero register.
    TindexChange {
        backward: bool,
        rd: u8,
        source: TindexSource,
        not_balanced: bool,
    },
}

impl Ext {
    pub(crate) fn flow(&self) -> FlowControl {
        match self {
            Self::CompareBranch { .. } => FlowControl::ConditionalBranch,
            _ => FlowControl::Next,
        }
    }

    pub(crate) fn direct_target(&self, address: u64) -> Option<u64> {
        match self {
            Self::CompareBranch { offset, .. } => Some(address.wrapping_add_signed(*offset)),
            _ => None,
        }
    }

    pub(crate) fn mnemonic(&self) -> String {
        match self {
            Self::MinMax { op, .. } => op.mnemonic().to_owned(),
            Self::Count { op, .. } => op.mnemonic().to_owned(),
            Self::PointerAdd { subtract, .. } => {
                if *subtract { "subpt" } else { "addpt" }.to_owned()
            }
            Self::PointerMultiplyAdd { subtract, .. } => {
                if *subtract { "msubpt" } else { "maddpt" }.to_owned()
            }
            Self::CompareBranch {
                condition, width, ..
            } => format!("{}{}", width.prefix(), condition.suffix()),
            Self::TindexChange { backward, .. } => {
                if *backward { "tchangeb" } else { "tchangef" }.to_owned()
            }
        }
    }
}

fn general(number: u8, wide: bool) -> String {
    match (number, wide) {
        (31, true) => "xzr".to_owned(),
        (31, false) => "wzr".to_owned(),
        (number, true) => format!("x{number}"),
        (number, false) => format!("w{number}"),
    }
}

fn x_or_sp(number: u8) -> String {
    if number == 31 {
        "sp".to_owned()
    } else {
        format!("x{number}")
    }
}

fn signed_hex(value: i64) -> String {
    if value < 0 {
        format!("#-{:#x}", value.unsigned_abs())
    } else {
        format!("#{value:#x}")
    }
}

impl fmt::Display for Ext {
    /// The objdump text, with a PC-relative label written as the vendored
    /// decoder writes one (`$+0x8`, `$-0x28`).
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mnemonic = self.mnemonic();
        match *self {
            Self::MinMax {
                wide,
                rd,
                rn,
                operand,
                ..
            } => {
                let right = match operand {
                    MinMaxOperand::Register(rm) => general(rm, wide),
                    MinMaxOperand::Immediate(value) => signed_hex(value),
                };
                write!(
                    formatter,
                    "{mnemonic} {}, {}, {right}",
                    general(rd, wide),
                    general(rn, wide)
                )
            }
            Self::Count { wide, rd, rn, .. } => write!(
                formatter,
                "{mnemonic} {}, {}",
                general(rd, wide),
                general(rn, wide)
            ),
            Self::PointerAdd {
                rd, rn, rm, shift, ..
            } => {
                write!(
                    formatter,
                    "{mnemonic} {}, {}, {}",
                    x_or_sp(rd),
                    x_or_sp(rn),
                    general(rm, true)
                )?;
                if shift != 0 {
                    write!(formatter, ", lsl #{shift}")?;
                }
                Ok(())
            }
            Self::PointerMultiplyAdd { rd, rn, rm, ra, .. } => write!(
                formatter,
                "{mnemonic} {}, {}, {}, {}",
                general(rd, true),
                general(rn, true),
                general(rm, true),
                general(ra, true)
            ),
            Self::CompareBranch {
                width,
                rt,
                operand,
                offset,
                ..
            } => {
                let right = match operand {
                    CompareOperand::Register(rm) => general(rm, width.wide()),
                    CompareOperand::Immediate(value) => format!("#{value:#x}"),
                };
                let label = if offset < 0 {
                    format!("$-{:#x}", offset.unsigned_abs())
                } else {
                    format!("$+{offset:#x}")
                };
                write!(
                    formatter,
                    "{mnemonic} {}, {right}, {label}",
                    general(rt, width.wide())
                )
            }
            Self::TindexChange {
                rd,
                source,
                not_balanced,
                ..
            } => {
                let source = match source {
                    TindexSource::Register(rn) => general(rn, true),
                    TindexSource::Immediate(value) => format!("#{value:#x}"),
                };
                write!(formatter, "{mnemonic} {}, {source}", general(rd, true))?;
                if not_balanced {
                    write!(formatter, ", nb")?;
                }
                Ok(())
            }
        }
    }
}

fn field(word: u32, low: u32, bits: u32) -> u32 {
    (word >> low) & ((1 << bits) - 1)
}

/// The instruction `word` encodes when the vendored decoder has no opcode
/// for it, or `None`.
pub(crate) fn decode(word: u32) -> Option<Ext> {
    let wide = word >> 31 == 1;
    let rd = field(word, 0, 5) as u8;
    let rn = field(word, 5, 5) as u8;
    let rm = field(word, 16, 5) as u8;
    // Data-processing (1 source): sf 1 S=0 11010110 opcode2=00000 opcode Rn Rd.
    if word & 0x7fff_0000 == 0x5ac0_0000 {
        let op = match field(word, 10, 6) {
            0b000110 => CountOp::CountTrailingZeros,
            0b000111 => CountOp::CountOnes,
            0b001000 => CountOp::Absolute,
            _ => return None,
        };
        return Some(Ext::Count { op, wide, rd, rn });
    }
    // Data-processing (2 source): sf 0 S=0 11010110 Rm 0110 op Rn Rd.
    if word & 0x7fe0_f000 == 0x1ac0_6000 {
        let op = [
            MinMax::SignedMax,
            MinMax::UnsignedMax,
            MinMax::SignedMin,
            MinMax::UnsignedMin,
        ][field(word, 10, 2) as usize];
        return Some(Ext::MinMax {
            op,
            wide,
            rd,
            rn,
            operand: MinMaxOperand::Register(rm),
        });
    }
    // Min/max (immediate): sf 0 0 1000111 opc imm8 Rn Rd, opc 0000 to 0011.
    if word & 0x7fc0_0000 == 0x11c0_0000 {
        let imm8 = field(word, 10, 8);
        let (op, value) = match field(word, 18, 4) {
            0b0000 => (MinMax::SignedMax, i64::from(imm8 as u8 as i8)),
            0b0001 => (MinMax::UnsignedMax, i64::from(imm8)),
            0b0010 => (MinMax::SignedMin, i64::from(imm8 as u8 as i8)),
            0b0011 => (MinMax::UnsignedMin, i64::from(imm8)),
            _ => return None,
        };
        return Some(Ext::MinMax {
            op,
            wide,
            rd,
            rn,
            operand: MinMaxOperand::Immediate(value),
        });
    }
    // ADDPT, SUBPT: 1 op 0 01011 000 Rm 001 imm3 Rn Rd.
    if word & 0xbfe0_e000 == 0x9a00_2000 {
        return Some(Ext::PointerAdd {
            subtract: word & (1 << 30) != 0,
            rd,
            rn,
            rm,
            shift: field(word, 10, 3) as u8,
        });
    }
    // MADDPT, MSUBPT: 1 00 11011 011 Rm o0 Ra Rn Rd.
    if word & 0xffe0_0000 == 0x9b60_0000 {
        return Some(Ext::PointerMultiplyAdd {
            subtract: word & (1 << 15) != 0,
            rd,
            rn,
            rm,
            ra: field(word, 10, 5) as u8,
        });
    }
    // Compare and branch: sf 111010 i cc ... imm9 Rt.
    if word & 0x7e00_0000 == 0x7400_0000 {
        return compare_branch(word);
    }
    None
}

/// TCHANGEF and TCHANGEB (FEAT_S1POE2; Arm A64 ISA, "TCHANGEF
/// (immediate)", "TCHANGEF (register)", "TCHANGEB (immediate)", "TCHANGEB
/// (register)"): `1101 0101 1000 0 B nB 0000000 Rn Rd` and `1101 0101 1001
/// 0 B nB 00000 imm7 Rd`, B (bit 18) for backward and nB (bit 17) for not
/// balanced. A word whose should-be-zero bits are set is left to the
/// vendored decoder. Not part of [`decode`]: an arm64e.x1 image decodes
/// these only where the analysis asks for them, as any other image does.
pub(crate) fn decode_tindex_change(word: u32) -> Option<Ext> {
    let source = if word & 0xfff9_fc00 == 0xd580_0000 {
        TindexSource::Register(field(word, 5, 5) as u8)
    } else if word & 0xfff9_f000 == 0xd590_0000 {
        TindexSource::Immediate(field(word, 5, 7) as u8)
    } else {
        return None;
    };
    Some(Ext::TindexChange {
        backward: word & (1 << 18) != 0,
        rd: field(word, 0, 5) as u8,
        source,
        not_balanced: word & (1 << 17) != 0,
    })
}

fn compare_branch(word: u32) -> Option<Ext> {
    let wide = word >> 31 == 1;
    let rt = field(word, 0, 5) as u8;
    let offset = sign_extend(field(word, 5, 9), 9) * 4;
    let cc = field(word, 21, 3);
    if word & (1 << 24) == 0 {
        // CB<cc>, CBB<cc>, CBH<cc> (register): bits 15:14 select the width.
        let condition = match cc {
            0b000 => CompareCondition::Gt,
            0b001 => CompareCondition::Ge,
            0b010 => CompareCondition::Hi,
            0b011 => CompareCondition::Hs,
            0b110 => CompareCondition::Eq,
            0b111 => CompareCondition::Ne,
            _ => return None,
        };
        let width = match (wide, field(word, 14, 2)) {
            (false, 0b00) => CompareWidth::Word,
            (true, 0b00) => CompareWidth::Double,
            (false, 0b10) => CompareWidth::Byte,
            (false, 0b11) => CompareWidth::Half,
            _ => return None,
        };
        Some(Ext::CompareBranch {
            condition,
            width,
            rt,
            operand: CompareOperand::Register(field(word, 16, 5) as u8),
            offset,
        })
    } else {
        // CB<cc> (immediate): bit 14 is zero.
        if word & (1 << 14) != 0 {
            return None;
        }
        let condition = match cc {
            0b000 => CompareCondition::Gt,
            0b001 => CompareCondition::Lt,
            0b010 => CompareCondition::Hi,
            0b011 => CompareCondition::Lo,
            0b110 => CompareCondition::Eq,
            0b111 => CompareCondition::Ne,
            _ => return None,
        };
        Some(Ext::CompareBranch {
            condition,
            width: if wide {
                CompareWidth::Double
            } else {
                CompareWidth::Word
            },
            rt,
            operand: CompareOperand::Immediate(field(word, 15, 6) as u8),
            offset,
        })
    }
}

pub(crate) fn sign_extend(value: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    (i64::from(value) << shift) >> shift
}

/// The vendored decoder's reading of `word`, corrected where it misreads a
/// FEAT_PAuth_LR form, or `None` when its reading stands:
/// - `AUTIASPPC`, `AUTIBSPPC`, `RETAASPPC` and `RETABSPPC` (immediate)
///   name the label `pc - imm16 * 4` (the address of the signing
///   instruction), not `pc - (0xffff - imm16) * 4`;
/// - `AUTIASPPCR` and `AUTIBSPPCR` with Rn 31 read XZR, not SP.
pub(crate) fn corrected(word: u32) -> Option<Instruction> {
    let pc_relative = |opcode| {
        let offset = -(i64::from(field(word, 5, 16)) * 4);
        Some(Instruction {
            opcode,
            operands: [
                Operand::PCOffset(offset),
                Operand::Nothing,
                Operand::Nothing,
                Operand::Nothing,
            ],
        })
    };
    match word & 0xffe0_001f {
        0xf380_001f => return pc_relative(Opcode::AUTIASPPC),
        0xf3a0_001f => return pc_relative(Opcode::AUTIBSPPC),
        0x5500_001f => return pc_relative(Opcode::RETAASPPC),
        0x5520_001f => return pc_relative(Opcode::RETABSPPC),
        _ => {}
    }
    let opcode = match word {
        0xdac1_93fe => Opcode::AUTIASPPCR,
        0xdac1_97fe => Opcode::AUTIBSPPCR,
        _ => return None,
    };
    Some(Instruction {
        opcode,
        operands: [
            Operand::Register(SizeCode::X, 31),
            Operand::Nothing,
            Operand::Nothing,
            Operand::Nothing,
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(word: u32) -> String {
        if let Some(ext) = decode(word) {
            return ext.to_string();
        }
        corrected(word).map_or_else(|| "-".to_owned(), |instruction| instruction.to_string())
    }

    /// Each word with the text `objdump -d` (Apple LLVM 21.0.0) prints for
    /// it, its label rewritten as an offset from the instruction. The
    /// first words of each group come from the arm64e.x1 slices of macOS
    /// 27.2.1 system binaries (`/usr/lib/dyld`, `/bin/ls`, `/usr/bin/ssh`,
    /// `/usr/bin/sqlite3`, `/usr/bin/curl`); the rest were assembled with
    /// `.inst` and disassembled by the same `objdump`.
    const OBJDUMP: &[(u32, &str)] = &[
        // FEAT_CSSC, register.
        (0x9aca_612a, "smax x10, x9, x10"),
        (0x1ad9_6119, "smax w25, w8, w25"),
        (0x9ac1_66b5, "umax x21, x21, x1"),
        (0x1ac8_6536, "umax w22, w9, w8"),
        (0x9ac9_6908, "smin x8, x8, x9"),
        (0x1acc_6b79, "smin w25, w27, w12"),
        (0x9ac9_6d96, "umin x22, x12, x9"),
        (0x1adf_6fff, "umin wzr, wzr, wzr"),
        // FEAT_CSSC, immediate.
        (0x91c4_814a, "umax x10, x10, #0x20"),
        (0x11c4_0908, "umax w8, w8, #0x2"),
        (0x11c8_1d08, "smin w8, w8, #0x7"),
        (0x11c9_9129, "smin w9, w9, #0x64"),
        (0x91c3_fc00, "smax x0, x0, #-0x1"),
        (0x11c2_0020, "smax w0, w1, #-0x80"),
        (0x91cf_fc00, "umin x0, x0, #0xff"),
        (0x11c8_0000, "smin w0, w0, #0x0"),
        // FEAT_CSSC, one source.
        (0xdac0_19d1, "ctz x17, x14"),
        (0x5ac0_1aa8, "ctz w8, w21"),
        (0xdac0_1c00, "cnt x0, x0"),
        (0x5ac0_1c41, "cnt w1, w2"),
        (0xdac0_2048, "abs x8, x2"),
        (0x5ac0_2118, "abs w24, w8"),
        // FEAT_CPA.
        (0x9a17_2260, "addpt x0, x19, x23"),
        (0x9a08_2f5b, "addpt x27, x26, x8, lsl #3"),
        (0x9a1f_23ff, "addpt sp, sp, xzr"),
        (0x9a01_3c20, "addpt x0, x1, x1, lsl #7"),
        (0xda04_2063, "subpt x3, x3, x4"),
        (0xda1f_37ff, "subpt sp, sp, xzr, lsl #5"),
        (0x9b6a_1d28, "maddpt x8, x9, x10, x7"),
        (0x9b6a_9d28, "msubpt x8, x9, x10, x7"),
        (0x9b7f_7fff, "maddpt xzr, xzr, xzr, xzr"),
        // FEAT_CMPBR, register.
        (0x74c0_0041, "cbeq w1, w0, $+0x8"),
        (0xf4c0_0041, "cbeq x1, x0, $+0x8"),
        (0x74c0_8041, "cbbeq w1, w0, $+0x8"),
        (0x74c0_c041, "cbheq w1, w0, $+0x8"),
        (0xf402_3fe3, "cbgt x3, x2, $-0x4"),
        (0x7422_0003, "cbge w3, w2, $+0x0"),
        (0xf45f_2000, "cbhi x0, xzr, $-0x400"),
        (0x7462_9fe3, "cbbhs w3, w2, $+0x3fc"),
        (0x74e2_dfc3, "cbhne w3, w2, $+0x3f8"),
        // FEAT_CMPBR, immediate.
        (0x75c0_0041, "cbeq w1, #0x0, $+0x8"),
        (0xf500_8041, "cbgt x1, #0x1, $+0x8"),
        (0x753f_bfe2, "cblt w2, #0x3f, $-0x4"),
        (0xf541_0041, "cbhi x1, #0x2, $+0x8"),
        (0x7561_0041, "cblo w1, #0x2, $+0x8"),
        (0xf5e1_0041, "cbne x1, #0x2, $+0x8"),
        // FEAT_PAuth_LR, as corrected.
        (0xf3a0_015f, "autibsppc $-0x28"),
        (0xf380_001f, "autiasppc $+0x0"),
        (0x5520_11df, "retabsppc $-0x238"),
        (0x5500_001f, "retaasppc $+0x0"),
        (0x553f_ffff, "retabsppc $-0x3fffc"),
        (0xdac1_93fe, "autiasppcr xzr"),
        (0xdac1_97fe, "autibsppcr xzr"),
    ];

    #[test]
    fn decoded_text_is_objdumps() {
        for &(word, wanted) in OBJDUMP {
            assert_eq!(text(word), wanted, "{word:#010x}");
        }
    }

    /// The TCHANGE words of LLVM's `arm-poe2.s` and dyld, as objdump
    /// prints them: each falls through, and the vendored decoder rejects
    /// them. `decode` leaves them alone; neighbours with a should-be-zero
    /// bit set are not TCHANGE.
    #[test]
    fn tindex_changes_fall_through_with_objdump_text() {
        use yaxpeax_arch::{Decoder, U8Reader};
        use yaxpeax_arm::armv8::a64::InstDecoder;
        for (word, wanted) in [
            (0xd590_0040_u32, "tchangef x0, #0x2"),
            (0xd594_0000, "tchangeb x0, #0x0"),
            (0xd590_0061, "tchangef x1, #0x3"),
            (0xd592_0061, "tchangef x1, #0x3, nb"),
            (0xd594_0121, "tchangeb x1, #0x9"),
            (0xd596_0121, "tchangeb x1, #0x9, nb"),
            (0xd580_0020, "tchangef x0, x1"),
            (0xd582_0020, "tchangef x0, x1, nb"),
            (0xd584_0020, "tchangeb x0, x1"),
            (0xd586_0020, "tchangeb x0, x1, nb"),
            (0xd590_0fff, "tchangef xzr, #0x7f"),
            (0xd584_03e3, "tchangeb x3, xzr"),
        ] {
            let decoded = decode_tindex_change(word).expect("TCHANGE");
            assert_eq!(decoded.to_string(), wanted, "{word:#010x}");
            assert_eq!(decoded.flow(), FlowControl::Next);
            assert_eq!(decoded.direct_target(0x1000), None);
            assert_eq!(decode(word), None, "{word:#010x}");
            let vendored = InstDecoder::default().decode(&mut U8Reader::new(&word.to_le_bytes()));
            assert!(vendored.is_err(), "{word:#010x}");
        }
        for word in [
            0xd580_0420_u32,
            0xd591_0040,
            0xd588_0020,
            0xd5a0_0040,
            0xd53b_4068,
        ] {
            assert_eq!(decode_tindex_change(word), None, "{word:#010x}");
        }
    }

    #[test]
    fn the_vendored_decoder_rejects_what_this_layer_decodes() {
        use yaxpeax_arch::{Decoder, U8Reader};
        use yaxpeax_arm::armv8::a64::InstDecoder;
        for &(word, _) in OBJDUMP {
            let decoded = InstDecoder::default().decode(&mut U8Reader::new(&word.to_le_bytes()));
            match (decode(word), corrected(word)) {
                (Some(_), _) => assert!(decoded.is_err(), "{word:#010x}"),
                (None, Some(fixed)) => {
                    let original = decoded.expect("the vendored decoder reads the PAuth_LR forms");
                    assert_eq!(original.opcode, fixed.opcode, "{word:#010x}");
                }
                (None, None) => panic!("{word:#010x} is not decoded"),
            }
        }
    }

    #[test]
    fn neighbors_and_unallocated_forms_are_left_to_the_vendored_decoder() {
        for word in [
            0x5ac0_1400, // CLS w0, w0: opcode 000101.
            0x5ac0_2400, // opcode 001001: unallocated.
            0x7ac0_6000, // S=1 in the 2-source min/max space.
            0x1ac0_7000, // opcode 011100: unallocated.
            0x11d0_0000, // min/max immediate opc 0100: unallocated.
            0x9a00_6000, // ADD extended space, option 011 with op 001 unset.
            0x9a20_2000, // bit 21 set: ADD (extended register).
            0x9b40_0000, // UMULH space.
            0x7480_0041, // CB<cc> register cc 100: unallocated.
            0xf400_8041, // CBB with sf set.
            0x7400_4041, // register form, bits 15:14 = 01.
            0x7520_ffe1, // immediate form with bit 14 set (objdump: unknown).
            0x7590_0041, // immediate cc 100: unallocated.
            0xd503_237f, // PACIBSP.
            0xdac1_a7fe, // PACIBSPPC, which the vendored decoder reads.
            0xdac1_941e, // AUTIBSPPCR x0, likewise.
        ] {
            assert!(decode(word).is_none(), "{word:#010x}");
            if word != 0xdac1_941e {
                assert!(corrected(word).is_none(), "{word:#010x}");
            }
        }
    }

    #[test]
    fn compare_branches_target_pc_relative_labels() {
        let ext = decode(0xf45f_2000).unwrap();
        assert_eq!(ext.flow(), FlowControl::ConditionalBranch);
        assert_eq!(ext.direct_target(0x1000), Some(0x0c00));
        let ext = decode(0x74c0_0041).unwrap();
        assert_eq!(ext.direct_target(0x10), Some(0x18));
        assert_eq!(decode(0x9a17_2260).unwrap().flow(), FlowControl::Next);
        assert_eq!(decode(0x9a17_2260).unwrap().direct_target(0x10), None);
    }
}
