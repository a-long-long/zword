//! The look at ARM32 code. A place is an address with the instruction set of
//! the code there in bit 0.
//!
//! Only whether an instruction touches one of D0 to D7 is read, not what it
//! does with them: most functions have no such instruction at all.

use iced_x86::FlowControl;

use super::{First, Found, Look, Step, behind, is_named};
use crate::arm32::ArmMode;
use crate::image::Image;

/// The instruction itself, where its condition holds: a second row for it.
const TAKEN: u64 = 1 << 63;

/// What the code in front of a function's own says: the stub of an import, or
/// one that a linker made.
pub(super) fn stub(image: &Image, place: u64) -> Option<Look> {
    let (address, mode) = split(place);
    if super::super::callee_reads::is_arm32_plt_entry(image, address) {
        return Some(Look::default());
    }
    let mut buffer = [0; 20];
    let code = image.read_code_into(address, &mut buffer).ok()?;
    let stub = crate::arm32::veneer(mode, code, address)?;
    Some(Look {
        first: vec![(stub.target.0, u16::MAX)],
        jumps: vec![stub.target.0],
        last: vec![stub.target.0],
        ..Look::default()
    })
}

pub(in crate::decompile) fn split(place: u64) -> (u64, ArmMode) {
    let mode = match place & 1 {
        1 => ArmMode::Thumb,
        _ => ArmMode::Arm,
    };
    (place & !(TAKEN | 1), mode)
}

/// What an instruction that is no direct branch does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::decompile) enum Kind {
    /// Nothing that matters here.
    Plain,
    /// It may read and write any of D0 to D7.
    Float,
    Return,
    /// A call through a register.
    Call,
    /// It may be the end of the function: a trap.
    Trap,
    /// It goes on at a place it does not tell.
    Open,
}

/// The instructions of Thumb code that run on a condition, by place.
pub(super) type Conditional = super::InputMap<u64, ()>;

pub(super) fn step(
    image: &Image,
    place: u64,
    bytes: &[u8],
    conditional: &mut Conditional,
) -> Found {
    let (address, mode) = split(place);
    let (size, word) = match (mode, bytes) {
        (ArmMode::Arm, &[a, b, c, d, ..]) => (4, u32::from_le_bytes([a, b, c, d])),
        (ArmMode::Thumb, &[a, b, ref rest @ ..]) => {
            let first = u32::from(u16::from_le_bytes([a, b]));
            match *rest {
                _ if first < 0xe800 => (2, first),
                [c, d, ..] => (4, first << 16 | u32::from(u16::from_le_bytes([c, d]))),
                _ => return Found::End,
            }
        }
        _ => return Found::End,
    };
    let thumb = place & 1;
    let next = place & !TAKEN | thumb;
    let next = next.wrapping_add(size as u64);
    let mut step = Step::new(Some(next));
    let direct = crate::arm32::direct(mode, &bytes[..size], address);
    let kind = match direct {
        Some(_) => Kind::Plain,
        None => kind(mode, size, word),
    };
    // `it` and the up to four instructions it covers.
    if thumb == 1 && size == 2 && word & 0xff00 == 0xbf00 && word & 15 != 0 {
        let mut at = 2;
        for _ in 0..4 - (word & 15).trailing_zeros() {
            conditional.insert(place + at as u64, ());
            let wide = matches!(bytes.get(at + 1), Some(0xe8..));
            at += if wide { 4 } else { 2 };
        }
        return Found::Step(step);
    }
    let on_condition = match mode {
        ArmMode::Arm => {
            word >> 28 < 14
                && !matches!(direct, Some((.., flow)) if flow == FlowControl::ConditionalBranch)
        }
        ArmMode::Thumb => conditional.contains_key(&place),
    };
    let plain = matches!(kind, Kind::Plain) && direct.is_none();
    if on_condition && !plain && place & TAKEN == 0 {
        step.next[1] = Some(place | TAKEN);
        return Found::Step(step);
    }
    if let Some((target, to, flow)) = direct {
        let inside = target | u64::from(to == ArmMode::Thumb);
        match flow {
            FlowControl::Call => {
                step.first = First::Called(target);
                step.next[0] = behind(image, address + size as u64).map(|_| next);
            }
            FlowControl::ConditionalBranch => step.next[1] = Some(inside),
            _ if is_named(image, target) => {
                step.first = First::Called(target);
                step.leaves = true;
                step.next[0] = None;
            }
            _ => step.next[0] = Some(inside),
        }
        return Found::Step(step);
    }
    match kind {
        Kind::Plain => {}
        Kind::Float => {
            step.reads = u16::MAX;
            step.first = First::Number;
        }
        Kind::Return => {
            step.leaves = true;
            step.next[0] = None;
        }
        Kind::Call => {
            step.first = First::Called(0);
            step.next[0] = behind(image, address + size as u64).map(|_| next);
        }
        Kind::Trap => step.next[0] = behind(image, address + size as u64).map(|_| next),
        Kind::Open => return Found::Open,
    }
    Found::Step(step)
}

/// The [`Kind`] of an instruction of `size` bytes, the first halfword of a wide
/// Thumb one on top.
pub(in crate::decompile) fn kind(mode: ArmMode, size: usize, word: u32) -> Kind {
    match (mode, size) {
        (ArmMode::Arm, _) => a32(word),
        (ArmMode::Thumb, 2) => t16(word),
        _ => t32(word),
    }
}

const PC: u32 = 15;

fn a32(word: u32) -> Kind {
    let rd = word >> 12 & 15;
    let rn = word >> 16 & 15;
    if word >> 28 == 15 {
        return match word >> 24 & 15 {
            2 | 3 => neon(word),
            4 if word >> 20 & 1 == 0 => element(word),
            12..=14 => coprocessor(word),
            _ => Kind::Plain,
        };
    }
    match word >> 25 & 7 {
        0 if word & 0x0fff_ffff == 0x012f_ff1e || word & 0x0fff_ffff == 0x01a0_f00e => Kind::Return,
        0 if word & 0x0fff_fff0 == 0x012f_ff30 => Kind::Call,
        0 if word & 0x0fff_ffd0 == 0x012f_ff10 => Kind::Open,
        // Multiplications and the loads and stores of less than a word.
        0 if word & 0x90 == 0x90 => Kind::Plain,
        // Comparisons, and what shares their place, write no register there.
        0 | 1 if word >> 23 & 3 == 2 => Kind::Plain,
        0 | 1 if rd == PC => Kind::Open,
        2 | 3 if word & 0x0ff0_00f0 == 0x07f0_00f0 => Kind::Trap,
        3 if word & 0x10 != 0 => Kind::Plain,
        2 | 3 if word >> 20 & 1 != 0 && rd == PC => load_of_pc(rn),
        4 if word >> 20 & 1 != 0 && word >> 15 & 1 != 0 => Kind::Return,
        6 => coprocessor(word),
        7 if word >> 24 & 1 == 0 => coprocessor(word),
        _ => Kind::Plain,
    }
}

fn t16(word: u32) -> Kind {
    match word {
        0x4770 | 0x46f7 => Kind::Return,
        _ if word & 0xff80 == 0x4780 => Kind::Call,
        _ if word & 0xff80 == 0x4700 => Kind::Open,
        // `add` and `mov` with PC as the destination.
        _ if word & 0xfd87 == 0x4487 => Kind::Open,
        _ if word & 0xff00 == 0xbd00 => Kind::Return,
        _ if word & 0xff00 == 0xde00 => Kind::Trap,
        _ => Kind::Plain,
    }
}

fn t32(word: u32) -> Kind {
    let rn = word >> 16 & 15;
    match word >> 24 {
        0xef | 0xff => neon(word),
        0xf9 if word >> 20 & 1 == 0 => element(word),
        0xec..=0xee | 0xfc..=0xfe => coprocessor(word),
        0xe8 | 0xe9 if word >> 22 & 1 == 0 && word >> 20 & 1 != 0 && word >> 15 & 1 != 0 => {
            Kind::Return
        }
        // `tbb` and `tbh`.
        0xe8 if word & 0xfff0_ffe0 == 0xe8d0_f000 => Kind::Open,
        0xf8 if word & 0xff70_f000 == 0xf850_f000 => load_of_pc(rn),
        // `subs pc, lr, #n`.
        0xf3 if word & 0xfff0_d000 == 0xf3d0_8000 => Kind::Open,
        0xf7 if word & 0xfff0_f000 == 0xf7f0_a000 => Kind::Trap,
        _ => Kind::Plain,
    }
}

/// `ldr pc, [rn, …]`: from the stack it is a return, and any other may be a
/// switch.
fn load_of_pc(rn: u32) -> Kind {
    if rn == 13 { Kind::Return } else { Kind::Open }
}

/// The double register whose number stands in the four bits from `low` on,
/// with the highest one in `high`.
fn double(word: u32, low: u32, high: u32) -> u32 {
    word >> low & 15 | (word >> high & 1) << 4
}

fn touches(low: bool) -> Kind {
    if low { Kind::Float } else { Kind::Plain }
}

/// Data processing of the Advanced SIMD registers.
fn neon(word: u32) -> Kind {
    let d = double(word, 12, 22);
    // One register and a constant.
    if word & 0x00b8_0090 == 0x0080_0010 {
        return touches(d < 8);
    }
    touches(d < 8 || double(word, 16, 7) < 8 || double(word, 0, 5) < 8)
}

/// A load or store of elements of up to four registers.
fn element(word: u32) -> Kind {
    touches(double(word, 12, 22) < 8)
}

/// VFP instructions are those of coprocessors 10 and 11.
fn coprocessor(word: u32) -> Kind {
    let double_registers = match word >> 8 & 15 {
        10 => false,
        11 => true,
        // The half-precision and dot product forms.
        8 | 9 | 12 | 13 => return Kind::Float,
        _ => return Kind::Plain,
    };
    // A load or store of one register or of several from the first one on.
    if word >> 25 & 7 == 6 && word >> 21 & 0xf != 2 {
        return touches(if double_registers {
            double(word, 12, 22) < 8
        } else {
            word >> 12 & 15 < 8
        });
    }
    Kind::Float
}
