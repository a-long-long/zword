//! Whether the ARM32 code behind a call may read R1 before it writes it, by
//! the encodings alone. That is cheap: most code behind a call never names the
//! register, writes it for the next call, or calls at once.

use iced_x86::FlowControl;

use super::super::super::float_look::arm32::{Kind, kind, split};
use super::MAX_LOOKED_AT;
use crate::arm32::ArmMode;
use crate::image::Image;

const R1: u32 = 1;

/// What an instruction does with R1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Use {
    None,
    /// It writes the register and does not read it.
    Write,
    /// It reads the register, or may.
    Read,
}

/// As `edx_may_be_read`, from the place `start`: an address with the
/// instruction set in bit 0.
pub(super) fn may_be_read(image: &Image, start: u64) -> bool {
    let (_, mode) = split(start);
    let mut seen = std::collections::HashSet::new();
    let mut waiting = vec![start & !1];
    while let Some(mut at) = waiting.pop() {
        // Instructions that an `it` in front covers.
        let mut covered = 0;
        while seen.insert(at) {
            if seen.len() > MAX_LOOKED_AT {
                return true;
            }
            let mut buffer = [0; 4];
            let Ok(bytes) = image.read_code_into(at, &mut buffer) else {
                break;
            };
            let Some((size, word)) = word(mode, bytes) else {
                break;
            };
            let next = at + size as u64;
            let on_condition = match mode {
                ArmMode::Arm => word >> 28 < 14,
                ArmMode::Thumb => covered > 0,
            };
            covered = covered.max(1) - 1;
            if mode == ArmMode::Thumb && size == 2 && word & 0xff00 == 0xbf00 && word & 15 != 0 {
                covered = 4 - (word & 15).trailing_zeros();
            }
            if let Some((target, to, flow)) = crate::arm32::direct(mode, &bytes[..size], at) {
                // `cbz` names a register.
                if size == 2 && word & 0xf500 == 0xb100 && word & 7 == R1 {
                    return true;
                }
                if to != mode && flow != FlowControl::Call {
                    return true;
                }
                match flow {
                    FlowControl::Call if on_condition => at = next,
                    FlowControl::Call => break,
                    FlowControl::ConditionalBranch => {
                        waiting.push(target);
                        at = next;
                    }
                    _ if on_condition => {
                        waiting.push(target);
                        at = next;
                    }
                    _ => at = target,
                }
                continue;
            }
            let used = match (mode, size) {
                (ArmMode::Arm, _) => a32(word),
                (ArmMode::Thumb, 2) => t16(word),
                _ => t32(word),
            };
            match used {
                Use::Read => return true,
                Use::Write if !on_condition => break,
                _ => {}
            }
            match kind(mode, size, word) {
                Kind::Plain | Kind::Float => {}
                Kind::Open => return true,
                Kind::Return | Kind::Call | Kind::Trap if on_condition => {}
                Kind::Return | Kind::Call | Kind::Trap => break,
            }
            at = next;
        }
    }
    false
}

/// The size of an instruction and its bits, the first halfword on top.
fn word(mode: ArmMode, bytes: &[u8]) -> Option<(usize, u32)> {
    match (mode, bytes) {
        (ArmMode::Arm, &[a, b, c, d]) => Some((4, u32::from_le_bytes([a, b, c, d]))),
        (ArmMode::Thumb, &[a, b, ref rest @ ..]) => {
            let first = u32::from(u16::from_le_bytes([a, b]));
            match *rest {
                _ if first < 0xe800 => Some((2, first)),
                [c, d] => Some((4, first << 16 | u32::from(u16::from_le_bytes([c, d])))),
                _ => None,
            }
        }
        _ => None,
    }
}

/// `written` where the instruction writes R1, `read` where it reads it.
fn used(read: bool, written: bool) -> Use {
    match (read, written) {
        (true, _) => Use::Read,
        (false, true) => Use::Write,
        (false, false) => Use::None,
    }
}

pub(super) fn a32(word: u32) -> Use {
    let field = |low: u32| word >> low & 15 == R1;
    let (rn, rd, rs, rm) = (field(16), field(12), field(8), field(0));
    // What is not told apart below may read all that it names.
    let named = used(rn || rd || rs || rm, false);
    if word >> 28 == 15 {
        return named;
    }
    let load = word >> 20 & 1 != 0;
    match word >> 25 & 7 {
        kind @ (0 | 1) => {
            let operation = word >> 21 & 15;
            // Multiplications, loads and stores of less than a word, and what
            // shares the place of the comparisons.
            if kind == 0 && word & 0x90 == 0x90 {
                // `strd` and `strexd` name the first of two registers.
                let pair = word & 0x0010_00f0 == 0xf0 && word >> 12 & 15 == 0
                    || word & 0x0ff0_00f0 == 0x01a0_0090 && word & 15 == 0;
                return if pair { Use::Read } else { named };
            }
            if operation >> 2 == 2 && !load {
                return match word & 0x0ff0_0000 {
                    // `movw`
                    0x0300_0000 => used(false, rd),
                    _ => named,
                };
            }
            let second = kind == 0 && (rm || word & 0x10 != 0 && rs);
            // `mov` and `mvn` read one operand, comparisons write none.
            let first = rn && !matches!(operation, 13 | 15);
            used(first || second, rd && operation >> 2 != 2)
        }
        2 => used(rn || !load && rd, load && rd),
        3 if word & 0x10 != 0 => named,
        3 => used(rn || rm || !load && rd, load && rd),
        4 => {
            let listed = word >> R1 & 1 != 0;
            used(rn || !load && listed, load && listed)
        }
        5 => Use::None,
        // Transfers between a coprocessor and core registers; addresses.
        6 => used(rn || rd && word & 0x0fe0_0000 == 0x0c40_0000, false),
        // A system call takes it.
        _ if word >> 24 & 1 != 0 => Use::Read,
        _ => used(rd && word & 0x10 != 0, false),
    }
}

pub(super) fn t16(word: u32) -> Use {
    let field = |low: u32| word >> low & 7 == R1;
    let (low, middle, high, top) = (field(0), field(3), field(6), field(8));
    let load = word >> 11 & 1 != 0;
    match word >> 12 {
        0 | 1 => used(middle || word & 0xfc00 == 0x1800 && high, low),
        2 if !load => used(false, top),
        2 | 3 => used(top, false),
        4 => match word >> 10 & 3 {
            // `rsb` with zero and `mvn` write what they do not read.
            0 if matches!(word >> 6 & 15, 9 | 15) => used(middle, low),
            0 => used(low || middle, false),
            1 => {
                let source = word >> 3 & 15 == R1;
                let target = word & 7 | word >> 4 & 8;
                match word >> 8 & 3 {
                    2 => used(source, target == R1),
                    3 => used(source, false),
                    _ => used(source || target == R1, false),
                }
            }
            _ => used(false, top),
        },
        5 => {
            let load = word >> 9 & 7 > 2;
            used(middle || high || !load && low, load && low)
        }
        6..=8 => used(middle || !load && low, load && low),
        9 => used(!load && top, load && top),
        10 => used(false, top),
        11 => match word >> 8 & 15 {
            // `sxth` and its like, and the reversals.
            2 | 10 => used(middle, low),
            4 | 5 => used(word >> R1 & 1 != 0, false),
            12 | 13 => used(false, word >> R1 & 1 != 0),
            _ => Use::None,
        },
        12 => {
            let listed = word >> R1 & 1 != 0;
            used(top || !load && listed, load && listed)
        }
        // A system call takes it.
        _ if word >> 8 == 0xdf => Use::Read,
        _ => Use::None,
    }
}

pub(super) fn t32(word: u32) -> Use {
    let field = |low: u32| word >> low & 15 == R1;
    let (rn, rt, rd, rm) = (field(16), field(12), field(8), field(0));
    let load = word >> 20 & 1 != 0;
    match word >> 24 {
        // Several registers.
        0xe8 | 0xe9 if word >> 22 & 1 == 0 => {
            let listed = word >> R1 & 1 != 0;
            used(rn || !load && listed, load && listed)
        }
        // `ldrd` and `strd`.
        0xe9 | 0xe8 if word >> 24 & 1 != 0 || word >> 21 & 1 != 0 => {
            used(rn || !load && (rt || rd), load && (rt || rd))
        }
        // Another register, shifted.
        0xea | 0xeb => used(rn || rm, rd),
        // With a constant.
        0xf0..=0xf7 if word >> 15 & 1 == 0 => match word >> 16 & 0x3f0 {
            // `movw`
            0x240 => used(false, rd),
            _ if word >> 25 & 1 == 0 => {
                let operation = word >> 21 & 15;
                let first = rn && !(matches!(operation, 2 | 3) && word >> 16 & 15 == 15);
                used(first, rd)
            }
            // `movt` keeps the lower half.
            0x2c0 => used(rd, false),
            0x360 => used(rn || rd, false),
            _ => used(rn, rd),
        },
        // One register from an address with a constant, or beside the code.
        0xf8 if load && (word >> 23 & 1 != 0 || word >> 16 & 15 == 15) => used(rn, rt),
        _ => used(rn || rt || rd || rm, false),
    }
}

#[cfg(test)]
#[path = "arm32_tests.rs"]
mod tests;
