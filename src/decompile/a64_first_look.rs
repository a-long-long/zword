//! Which argument registers the code of an ARM64 function may read, by a look at
//! its first instructions.
//!
//! `shown_arguments` says it for certain, from the lifted body. Most functions
//! write a register before anything can read what a caller left in it, or call
//! another function first. The words of the code say that much sooner. This is
//! only asked whether the longer look can find anything: a register that is
//! missing here is not looked for, and one that is there may still be none.

use smallvec::{SmallVec, smallvec};

use super::callee_reads::MAX_DEPTH;
use super::id_hash::InputMap;
use crate::image::Image;

/// Instructions looked at for one answer. Behind them everything may be read.
const MAX_INSTRUCTIONS: usize = 2048;
/// Bytes read at once.
const BYTES: usize = 64;

/// Bit n for Xn.
pub(super) fn may_read(image: &Image, entry: u64) -> u8 {
    let mut look = Look {
        image,
        left: MAX_INSTRUCTIONS,
        read: 0,
        asked: SmallVec::new(),
        start: 0,
        code: [0; BYTES],
        length: 0,
    };
    look.function(entry, u8::MAX, 0);
    look.read
}

struct Look<'a> {
    image: &'a Image,
    left: usize,
    read: u8,
    /// The functions looked at, with the registers, and how many calls away.
    asked: SmallVec<[(u64, u8, usize); 16]>,
    /// The code read last, and where it starts.
    start: u64,
    code: [u8; BYTES],
    length: usize,
}

impl Look<'_> {
    /// Follows the registers `given` from `entry` to where each is read, written
    /// or handed on to another function.
    fn function(&mut self, entry: u64, given: u8, calls: usize) {
        let given = given & !self.read;
        let known = |&(to, for_these, depth): &(u64, u8, usize)| {
            to == entry && given & !for_these == 0 && depth <= calls
        };
        if self.asked.iter().any(known) {
            return;
        }
        self.asked.push((entry, given, calls));
        let entry = crate::analysis::plt_own_definition(self.image, entry)
            .map_or(entry, |definition| definition.address);
        let mut seen: InputMap<u64, u8> = InputMap::default();
        let mut waiting: SmallVec<[(u64, u8); 8]> = smallvec![(entry, given)];
        while let Some((start, mut held)) = waiting.pop() {
            let known = seen.entry(start).or_insert(0);
            if held & !*known == 0 {
                continue;
            }
            *known |= held;
            let mut address = start;
            // The registers that can hold the target of a `switch`, bit n for Xn.
            let mut computed = 0u32;
            loop {
                held &= !self.read;
                if held == 0 {
                    break;
                }
                let Some(word) = self.word(address) else {
                    self.read |= held;
                    break;
                };
                let step = Step::of(word);
                self.read |= held & step.reads;
                held &= !step.writes;
                // One that goes into the frame is not shown, nor one behind it.
                let first = held & step.kept & (held & step.kept).wrapping_neg();
                held &= first.wrapping_sub(1);
                computed |= switch_target(word).map_or(0, |register| 1 << register);
                let to = |offset: i64| address.wrapping_add_signed(offset);
                match step.then {
                    Then::Next => {}
                    Then::Branch(offset) => waiting.push((to(offset), held)),
                    Then::Jump(offset) => {
                        waiting.push((to(offset), held));
                        break;
                    }
                    Then::Call(offset) => {
                        if calls < MAX_DEPTH {
                            self.function(to(offset), held, calls + 1);
                        }
                        break;
                    }
                    Then::End => break,
                    // A call through a pointer ends the function.
                    Then::Through(register) if computed >> register & 1 == 0 => break,
                    Then::Through(_) | Then::Unknown => {
                        self.read |= held;
                        break;
                    }
                }
                address = address.wrapping_add(4);
            }
        }
    }

    fn word(&mut self, address: u64) -> Option<u32> {
        self.left = self.left.checked_sub(1)?;
        let within = |start: u64, length: usize| {
            let at = usize::try_from(address.checked_sub(start)?).ok()?;
            (at.checked_add(4)? <= length).then_some(at)
        };
        let at = match within(self.start, self.length) {
            Some(at) => at,
            None => {
                let read = self.image.read_code_into(address, &mut self.code);
                (self.start, self.length) = (address, read.map_or(0, |code| code.len()));
                within(self.start, self.length)?
            }
        };
        Some(u32::from_le_bytes(self.code[at..at + 4].try_into().ok()?))
    }
}

/// Where the code goes behind an instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Then {
    Next,
    Branch(i64),
    Jump(i64),
    Call(i64),
    /// To where no argument register is followed: back, through a pointer, into
    /// the system, or nowhere.
    End,
    /// To where a register points.
    Through(u32),
    /// Anywhere: all registers may be read.
    Unknown,
}

/// What one instruction does with X0 to X7, bit n for Xn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Step {
    reads: u8,
    writes: u8,
    /// Stored in the frame.
    kept: u8,
    then: Then,
}

/// The register that an instruction gives what a `switch` jumps to: ADD with two
/// registers, and LDR with an index.
fn switch_target(word: u32) -> Option<u32> {
    let computes = word >> 24 == 0x8b || word & 0xffe0_0c00 == 0xf860_0800;
    computes.then_some(word & 31)
}

impl Step {
    fn of(word: u32) -> Self {
        let field = |low: u32| {
            let register = word >> low & 31;
            if register < 8 { 1u8 << register } else { 0 }
        };
        let bits = |low: u32, count: u32| word >> low & ((1 << count) - 1);
        // A signed count of instructions, in bytes.
        let offset = |low: u32, count: u32| {
            i64::from((word << (32 - low - count)) as i32 >> (32 - count)) * 4
        };
        let (d, n, a, m) = (field(0), field(5), field(10), field(16));
        let step = |reads: u8, writes: u8| Self {
            reads,
            writes: writes & !reads,
            kept: 0,
            then: Then::Next,
        };
        let go = |reads: u8, then: Then| Self {
            reads,
            writes: 0,
            kept: 0,
            then,
        };
        match bits(25, 4) {
            // Data processing with a constant.
            0b1000 | 0b1001 => match bits(23, 3) {
                0b000 | 0b001 => step(0, d),
                0b010 | 0b011 | 0b100 => step(n, d),
                // MOVK and BFM keep the rest of the register.
                0b101 if bits(29, 2) == 3 => step(d, 0),
                0b101 => step(0, d),
                0b110 if bits(29, 2) == 1 => step(d | n, 0),
                0b110 => step(n, d),
                _ => step(n | m, d),
            },
            // Branches and system instructions.
            0b1010 | 0b1011 => match bits(24, 8) {
                0x14..=0x17 => go(0, Then::Jump(offset(0, 26))),
                0x94..=0x97 => go(0, Then::Call(offset(0, 26))),
                0x54 => go(0, Then::Branch(offset(5, 19))),
                0x34 | 0x35 | 0xb4 | 0xb5 => go(d, Then::Branch(offset(5, 19))),
                0x36 | 0x37 | 0xb6 | 0xb7 => go(d, Then::Branch(offset(5, 14))),
                0xd4 => go(0, Then::End),
                // A hint, a barrier, MSR or MRS.
                0xd5 if bits(21, 1) == 1 => step(0, d),
                0xd5 => step(d, 0),
                // Through X16 or X17 goes a stub.
                0xd6 | 0xd7 if bits(21, 2) == 0 && !matches!(bits(5, 5), 16 | 17) => {
                    go(n, Then::Through(bits(5, 5)))
                }
                0xd6 | 0xd7 => go(n, Then::End),
                _ => go(0, Then::Unknown),
            },
            // Loads and stores.
            0b0100 | 0b0101 | 0b1100 | 0b1101 | 0b0110 | 0b0111 | 0b1110 | 0b1111
                if bits(27, 1) == 1 && bits(25, 1) == 0 =>
            {
                Self::of_memory(word, [d, n, a, m])
            }
            // Data processing with registers.
            0b0101 | 0b1101 => match bits(21, 8) {
                // Conditional comparisons write the flags alone.
                0b1101_0010 if bits(11, 1) == 1 => step(n, 0),
                0b1101_0010 => step(n | m, 0),
                // One operand.
                0b1101_0110 if bits(30, 1) == 1 && bits(16, 5) == 0 => step(n, d),
                // The same for a signed pointer, which it changes in place.
                0b1101_0110 if bits(30, 1) == 1 => step(d | n, 0),
                _ if bits(24, 5) == 0b1_1011 => step(n | m | a, d),
                _ => step(n | m, d),
            },
            // Vector and floating-point instructions. Some take a general
            // register or write one: FMOV and the conversions, and DUP, INS,
            // SMOV and UMOV.
            0b0111 | 0b1111 => {
                let converts = bits(24, 5) == 0b1_1110
                    && bits(29, 2) == 0
                    && (bits(21, 1) == 0 || bits(10, 6) == 0);
                let copies = bits(21, 8) == 0b0111_0000
                    && bits(29, 1) == 0
                    && bits(15, 1) == 0
                    && bits(10, 1) == 1;
                match (converts, copies) {
                    (true, _) if matches!(bits(16, 3), 2 | 3 | 7) => step(n, 0),
                    (true, _) => step(0, d),
                    (_, true) if matches!(bits(11, 4), 1 | 3) => step(n, 0),
                    (_, true) if matches!(bits(11, 4), 5 | 7) => step(0, d),
                    _ => step(0, 0),
                }
            }
            _ => go(0, Then::Unknown),
        }
    }

    /// A load or store, with X0 to X7 in the fields at bits 0, 5, 10 and 16.
    fn of_memory(word: u32, [t, n, t2, m]: [u8; 4]) -> Self {
        let bit = |at: u32| word >> at & 1 != 0;
        let load = bit(22);
        // The registers with the data are vector registers.
        let vector = bit(26);
        let pair = word >> 27 & 0b111 == 0b101;
        let single = word >> 27 & 0b111 == 0b111;
        let data = match (vector, pair) {
            (true, _) => 0,
            (false, true) => t | t2,
            (false, false) => t,
        };
        let step = |reads: u8, writes: u8| Self {
            reads,
            writes: writes & !reads,
            kept: 0,
            then: Then::Next,
        };
        // LDR from a place beside the code.
        if word >> 27 & 0b111 == 0b011 && !bit(24) {
            // PRFM has no register there.
            let prefetch = word >> 30 == 3 && !vector;
            return step(0, if prefetch { 0 } else { data });
        }
        if !pair && !single {
            // Exclusive, ordered, and structures of vectors.
            return step(t | n | t2 | m, 0);
        }
        // An index, or what an atomic operation takes.
        let index = if single && !bit(24) && bit(21) { m } else { 0 };
        let prefetch = single && !vector && word >> 30 == 3 && word >> 22 & 3 == 2;
        let atomic = single && !bit(24) && bit(21) && word >> 10 & 3 == 0;
        let loads = if single {
            word >> 22 & 3 != 0 || atomic
        } else {
            load
        };
        if prefetch {
            step(n | index, 0)
        } else if loads {
            step(n | index, data)
        } else if matches!(word >> 5 & 31, 29 | 31) {
            Self {
                kept: data,
                ..step(n | index, 0)
            }
        } else {
            step(n | index | data, 0)
        }
    }
}

#[cfg(test)]
#[path = "a64_first_look_tests.rs"]
mod tests;
