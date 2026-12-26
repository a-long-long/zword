//! What one A32 or T32 instruction does to the registers of a walk.
//!
//! The encodings are read from their words, as the lifter reads them. An
//! instruction that is not known here ends the walk of its body without an
//! answer. Vector registers hold no parameter this layer follows: only the
//! general registers such an instruction names matter.

use super::{ARM32, CONFLICT, Entry, Flow, Known, Offset, Source};
use super::{Table, WHOLE, Walk, cursor};
use crate::arm32::{ArmMode, direct};
use iced_x86::FlowControl;

const SP: u8 = ARM32.sp;
const LR: u8 = ARM32.link;
const PC: u8 = 15;

/// One decoded instruction.
pub(super) struct Step {
    pub(super) len: u8,
    pub(super) flow: Flow,
    /// Thumb ITSTATE for the following instructions, or zero.
    pub(super) it: u32,
}

/// Data-processing operations, by what they say of their operands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Alu {
    And,
    Bic,
    Or,
    Add,
    Sub,
    Mov,
    /// Any other one takes numbers.
    Number,
}

#[derive(Clone, Copy, Debug)]
enum Operand {
    Constant(u32),
    Register(u8),
    /// Shifted by a constant: the register, the kind (0 to 3 for LSL, LSR,
    /// ASR and ROR) and the amount as encoded.
    Shifted(u8, u8, u8),
    /// Shifted by a register.
    By(u8, u8),
}

/// How a transfer moves its base register.
#[derive(Clone, Copy)]
struct Index {
    offset: Offset,
    /// The offset counts for the access.
    before: bool,
    /// The base register is written.
    back: bool,
}

fn register(bits: u32) -> u8 {
    (bits & 15) as u8
}

fn shifted(reg: u8, kind: u32, amount: u32) -> Operand {
    if kind == 0 && amount == 0 {
        Operand::Register(reg)
    } else {
        Operand::Shifted(reg, kind as u8, amount as u8)
    }
}

fn offset(size: u32, up: bool) -> i32 {
    if up {
        size as i32
    } else {
        (size as i32).wrapping_neg()
    }
}

impl Walk<'_> {
    /// Apply the instruction at `pc`, or `None` when it is not known.
    pub(super) fn step(&mut self, pc: u64, mode: ArmMode) -> Option<Step> {
        // A32 and Thumb use a 32-bit program counter, including for
        // literal addresses and jump tables beside the code.
        if self.isa.word == 4 && pc > u64::from(u32::MAX) {
            return None;
        }
        let mut it = 0;
        let (len, flow) = if self.isa.word == 8 {
            let word = self.code.word(pc)?;
            (4, self.a64(word, pc)?)
        } else if mode == ArmMode::Arm {
            let word = self.code.word(pc)?;
            (4, self.a32(word, pc)?)
        } else {
            let first = u32::from(self.code.half(pc)?);
            if first >= 0xe800 {
                let second = u32::from(self.code.half(pc + 2)?);
                (4, self.t32(first, second, pc)?)
            } else if first & 0xff00 == 0xbf00 && first & 15 != 0 {
                // IT: the mask gives the count of what it predicates.
                if first >> 4 & 15 == 15 {
                    return None;
                }
                it = first & 255;
                (2, Flow::Next)
            } else {
                (2, self.t16(first, pc)?)
            }
        };
        Some(Step { len, flow, it })
    }

    /// `registers` go below the stack pointer, lowest first.
    fn push(&mut self, registers: u16) {
        let size = 4 * registers.count_ones() as i32;
        self.add(SP, SP, -size);
        let Source::Frame(sp) = self.get(SP).value else {
            for reg in (0..16u8).filter(|reg| registers >> reg & 1 != 0) {
                self.row.raise(self.get(reg), WHOLE);
            }
            return;
        };
        for (i, reg) in (0..16u8)
            .filter(|reg| registers >> reg & 1 != 0)
            .enumerate()
        {
            // The compilers push an argument register to move the stack
            // pointer. Only a load of the word reads it.
            self.put(sp + 4 * i as i16, 4, self.get(reg));
        }
    }

    /// The words above the stack pointer go to `registers`.
    fn pop(&mut self, registers: u16) {
        let sp = self.get(SP).value;
        for (i, reg) in (0..15u8)
            .filter(|reg| registers >> reg & 1 != 0)
            .enumerate()
        {
            let at = match sp {
                Source::Frame(sp) => sp.checked_add(4 * i as i16),
                _ => None,
            };
            if reg != SP {
                self.loaded(reg, at, 4);
            }
        }
        self.add(SP, SP, 4 * registers.count_ones() as i32);
    }

    /// A branch or a call to a fixed address.
    fn direct(&mut self, mode: ArmMode, bytes: &[u8], pc: u64) -> Option<Flow> {
        let (target, mode, flow) = direct(mode, bytes, pc)?;
        Some(match flow {
            FlowControl::Call => Flow::Call(target, mode),
            FlowControl::UnconditionalBranch => Flow::Branch(target),
            _ => {
                self.conditional = true;
                Flow::Branch(target)
            }
        })
    }

    /// What the last comparison says of its register where a branch on
    /// `condition` is not taken, and of a zero on both sides.
    pub(super) fn guard(&mut self, condition: u32) {
        if let Some((reg, 0, true)) = self.compared
            && condition < 2
        {
            self.tests_zero(reg, condition == 0);
        }
        self.bound = self
            .compared
            .and_then(|(reg, number, full)| match condition {
                8 => Some((reg, number.checked_add(1)?, full)),
                2 => Some((reg, number, full)),
                _ => None,
            });
    }

    /// The rows of a table that `reg`, a bounded number, selects from.
    fn rows(&mut self, reg: u8) -> Option<u32> {
        let held = self.get(reg);
        self.record(held.value, CONFLICT);
        self.row.raise(held, WHOLE);
        self.bounded(reg)
    }

    fn t16(&mut self, h: u32, pc: u64) -> Option<Flow> {
        let low = |at: u32| (h >> at & 7) as u8;
        let (d, n, m) = (low(0), low(3), low(6));
        let high = low(8);
        let byte = h & 255;
        // In an IT block these do not set the flags.
        let sets = !self.conditional;
        match h >> 11 {
            kind @ 0..=2 => {
                let operand = shifted(n, kind, h >> 6 & 31);
                self.alu(Alu::Mov, Some(d), 0, operand, sets);
            }
            3 => {
                let operand = if h & 0x400 != 0 {
                    Operand::Constant(m.into())
                } else {
                    Operand::Register(m)
                };
                let alu = if h & 0x200 != 0 { Alu::Sub } else { Alu::Add };
                self.alu(alu, Some(d), n, operand, sets);
            }
            4 => self.alu(Alu::Mov, Some(high), 0, Operand::Constant(byte), sets),
            5 => self.alu(Alu::Sub, None, high, Operand::Constant(byte), true),
            6 => self.alu(Alu::Add, Some(high), high, Operand::Constant(byte), sets),
            7 => self.alu(Alu::Sub, Some(high), high, Operand::Constant(byte), sets),
            8 if h & 0x400 == 0 => {
                let other = Operand::Register(n);
                match h >> 6 & 15 {
                    0 => self.alu(Alu::And, Some(d), d, other, sets),
                    2..=4 | 7 => self.alu(Alu::Mov, Some(d), 0, Operand::By(d, n), sets),
                    8 => self.alu(Alu::And, None, d, other, true),
                    // RSB and MVN take one register.
                    9 | 15 => self.alu(Alu::Number, Some(d), n, Operand::Constant(0), sets),
                    10 => self.alu(Alu::Sub, None, d, other, true),
                    11 => self.alu(Alu::Number, None, d, other, true),
                    12 => self.alu(Alu::Or, Some(d), d, other, sets),
                    14 => self.alu(Alu::Bic, Some(d), d, other, sets),
                    _ => self.alu(Alu::Number, Some(d), d, other, sets),
                }
            }
            8 => {
                let d = (h & 7 | h >> 4 & 8) as u8;
                let m = register(h >> 3);
                match h >> 8 & 3 {
                    0 => return self.write(Alu::Add, d, d, Operand::Register(m), pc + 4),
                    1 => self.alu(Alu::Sub, None, d, Operand::Register(m), true),
                    2 => return self.write(Alu::Mov, d, 0, Operand::Register(m), pc + 4),
                    _ => return Some(self.exchange(m, h & 0x80 != 0)),
                }
            }
            9 => self.literal(high, (pc + 4) & !3, (byte * 4) as i32, 4),
            10 | 11 => {
                let (load, width) = match h >> 9 & 7 {
                    0 => (false, 4),
                    1 => (false, 2),
                    2 => (false, 1),
                    3 | 6 => (true, 1),
                    4 => (true, 4),
                    _ => (true, 2),
                };
                self.transfer(load, d, n, Offset::Index(m, false), width);
            }
            kind @ 12..=17 => {
                let width = [4u8, 1, 2][(kind as usize - 12) / 2];
                let by = (h >> 6 & 31) * u32::from(width);
                self.transfer(kind & 1 != 0, d, n, Offset::Fixed(by as i32), width);
            }
            18 | 19 => {
                let by = Offset::Fixed((byte * 4) as i32);
                self.transfer(h & 0x800 != 0, high, SP, by, 4);
            }
            20 => self.address(high, ((pc + 4) & !3) + u64::from(byte * 4)),
            21 => self.add(high, SP, (byte * 4) as i32),
            22 | 23 => return self.t16_other(h, pc),
            24 | 25 => {
                let load = h & 0x800 != 0;
                let back = !load || byte >> high & 1 == 0;
                self.block(load, high, byte, (true, false, back));
            }
            26 | 27 => match h >> 8 & 15 {
                14 => return Some(Flow::Trap),
                15 => return Some(self.supervisor()),
                condition => {
                    self.guard(condition);
                    return self.direct(ArmMode::Thumb, &(h as u16).to_le_bytes(), pc);
                }
            },
            28 => return self.direct(ArmMode::Thumb, &(h as u16).to_le_bytes(), pc),
            _ => return None,
        }
        Some(Flow::Next)
    }

    /// The miscellaneous halfwords, 0xb000 to 0xbfff.
    fn t16_other(&mut self, h: u32, pc: u64) -> Option<Flow> {
        let (d, m) = ((h & 7) as u8, (h >> 3 & 7) as u8);
        match h >> 8 & 15 {
            0 => self.add(SP, SP, offset((h & 127) * 4, h & 0x80 == 0)),
            1 | 3 | 9 | 11 => {
                // CBZ and CBNZ compare with zero.
                self.read(d, 0);
                self.tests_zero(d, h & 0x800 == 0);
                return self.direct(ArmMode::Thumb, &(h as u16).to_le_bytes(), pc);
            }
            2 => self.extend(d, None, m),
            4 | 5 => self.push((h & 255 | (h & 0x100) << 6) as u16),
            12 | 13 => {
                self.pop((h & 255 | (h & 0x100) << 7) as u16);
                if h & 0x100 != 0 {
                    return Some(Flow::Return);
                }
            }
            // CPS. SETEND can change the byte order of later accesses.
            6 if h >> 4 & 15 == 5 => return Some(Flow::SetEndian),
            6 if matches!(h >> 4 & 15, 6 | 7) => {}
            // REV, REV16 and REVSH.
            10 if h & 0xc0 != 0x80 => self.number(Some(d), &[m]),
            14 => return Some(Flow::Trap),
            15 => {}
            _ => return None,
        }
        Some(Flow::Next)
    }

    fn t32(&mut self, a: u32, b: u32, pc: u64) -> Option<Flow> {
        let (n, t) = (register(a), register(b >> 12));
        let (d, m) = (register(b >> 8), register(b));
        let sets = a & 0x10 != 0;
        match a >> 9 & 15 {
            4 if a & 0x40 == 0 => {
                let up = match a >> 7 & 3 {
                    1 => true,
                    2 => false,
                    _ => return None,
                };
                return self.multiple(a & 0x10 != 0, n, b, (up, !up, a & 0x20 != 0));
            }
            4 => return self.t32_exclusive(a, b, pc),
            5 => {
                let amount = b >> 10 & 28 | b >> 6 & 3;
                return self.t32_alu(a, n, d, shifted(m, b >> 4 & 3, amount));
            }
            6 | 7 | 14 | 15 => return self.coprocessor(a << 16 | b),
            8 | 10 if b & 0x8000 == 0 => {
                return self.t32_alu(a, n, d, Operand::Constant(expand(a >> 10 & 1, b)));
            }
            9 | 11 if b & 0x8000 == 0 => {
                let small = (a & 0x400) << 1 | b >> 4 & 0x700 | b & 255;
                let (first, last) = (b >> 10 & 28 | b >> 6 & 3, b & 31);
                match a >> 4 & 31 {
                    0 if n == PC => self.address(d, ((pc + 4) & !3) + u64::from(small)),
                    10 if n == PC => {
                        self.address(d, ((pc + 4) & !3).wrapping_sub(small.into()));
                    }
                    0 => self.add(d, n, small as i32),
                    10 => self.add(d, n, -(small as i32)),
                    4 => self.constant(d, small | (a & 15) << 12),
                    12 => self.top(d),
                    // SSAT and USAT.
                    16 | 18 | 24 | 26 => self.number(Some(d), &[n]),
                    20 | 28 => self.extract(d, n, first, last + 1),
                    22 => self.insert(d, n, last as i32 - first as i32 + 1),
                    _ => return None,
                }
            }
            8..=11 => return self.t32_control(a, b, n, d, pc),
            // Element loads and stores of vectors.
            12 if a & 0x110 == 0x100 => self.elements(n, m),
            12 => return self.t32_transfer(a, b, n, t, pc),
            // REV, CLZ, SEL and the parallel and saturating sums.
            13 if a & 0x180 == 0x80 => self.number(Some(d), &[n, m]),
            13 if a & 0x100 == 0 && b & 0xf0f0 == 0xf000 => {
                self.alu(Alu::Mov, Some(d), 0, Operand::By(n, m), sets);
            }
            13 if a & 0x100 == 0 && b & 0xf080 == 0xf080 => {
                self.extend(d, (n != PC).then_some(n), m);
            }
            13 if a & 0x100 == 0 => return None,
            13 => {
                // Multiplications and divisions, of two words or of one.
                let long = a & 0x80 != 0;
                if long && a & 0x40 != 0 {
                    self.number(None, &[t, d]);
                } else if !long && t != PC {
                    self.number(None, &[t]);
                }
                self.number(None, &[n, m]);
                if long && !matches!(a >> 4 & 7, 1 | 3) {
                    self.number(Some(t), &[]);
                }
                self.number(Some(d), &[]);
            }
            _ => return None,
        }
        Some(Flow::Next)
    }

    /// Pairs, exclusive and ordered accesses, and the table branches.
    fn t32_exclusive(&mut self, a: u32, b: u32, pc: u64) -> Option<Flow> {
        let (n, t) = (register(a), register(b >> 12));
        let (d, m) = (register(b >> 8), register(b));
        let load = a & 0x10 != 0;
        if a & 0x120 != 0 {
            let index = Index {
                offset: Offset::Fixed(offset((b & 255) * 4, a & 0x80 != 0)),
                before: a & 0x100 != 0,
                back: a & 0x20 != 0,
            };
            return self.pair(load, [t, d], n, index);
        }
        if a & 0x80 == 0 {
            // LDREX and STREX, whose result says whether it stored.
            self.transfer(load, t, n, Offset::Fixed((b & 255) as i32 * 4), 4);
            if !load {
                self.number(Some(d), &[]);
            }
            return Some(Flow::Next);
        }
        let kind = b >> 4 & 15;
        let width = match kind {
            0 | 1 if load => {
                let rows = self.rows(m)?;
                return (n == PC).then_some(self.switch(Table {
                    address: pc + 4,
                    rows,
                    entry: Entry::Halfwords(1 + kind as u8),
                }));
            }
            4 | 8 | 12 => 1,
            5 | 9 | 13 => 2,
            10 | 14 => 4,
            _ => return None,
        };
        self.transfer(load, t, n, Offset::Fixed(0), width);
        if !load && !matches!(kind, 8..=10) {
            self.number(Some(m), &[]);
        }
        Some(Flow::Next)
    }

    /// The operations T32 gives four bits, with a constant or a shifted
    /// register.
    fn t32_alu(&mut self, a: u32, n: u8, d: u8, operand: Operand) -> Option<Flow> {
        let sets = a & 0x10 != 0;
        let to = (d != PC || !sets).then_some(d);
        let alu = match a >> 5 & 15 {
            0 => Alu::And,
            1 => Alu::Bic,
            2 if n == PC => Alu::Mov,
            2 => Alu::Or,
            3 if n == PC => return self.negated(to?, operand, sets),
            3 | 4 | 6 | 10 | 11 | 14 => Alu::Number,
            8 => Alu::Add,
            13 => Alu::Sub,
            _ => return None,
        };
        if to == Some(PC) || n == PC && alu != Alu::Mov {
            return None;
        }
        self.alu(alu, to, n, operand, sets);
        Some(Flow::Next)
    }

    /// MVN: a constant, or a number made of the operand.
    fn negated(&mut self, d: u8, operand: Operand, sets: bool) -> Option<Flow> {
        if d == PC {
            return None;
        }
        if let Operand::Constant(value) = operand {
            self.constant(d, !value);
        } else {
            self.operand(operand);
            self.number(Some(d), &[]);
        }
        self.flags(sets);
        Some(Flow::Next)
    }

    /// Branches, status registers, hints and barriers.
    fn t32_control(&mut self, a: u32, b: u32, n: u8, d: u8, pc: u64) -> Option<Flow> {
        if b & 0x5000 == 0 && a >> 6 & 15 < 14 {
            self.guard(a >> 6 & 15);
        }
        let bytes = (a | b << 16).to_le_bytes();
        if let Some(flow) = self.direct(ArmMode::Thumb, &bytes, pc) {
            return Some(flow);
        }
        if b & 0xd000 == 0x8000 {
            match a {
                0xf380..=0xf39f => {
                    self.flags(true); // MSR, including APSR_nzcvq.
                    self.number(None, &[n]);
                }
                0xf3e0..=0xf3ff => self.number(Some(d), &[]),
                0xf3af | 0xf3bf => {}
                _ => return None,
            }
            return Some(Flow::Next);
        }
        (a & 0xfff0 == 0xf7f0 && b & 0xf000 == 0xa000).then_some(Flow::Trap)
    }

    /// Loads and stores of one register.
    fn t32_transfer(&mut self, a: u32, b: u32, n: u8, t: u8, pc: u64) -> Option<Flow> {
        let width = match a >> 5 & 3 {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => return None,
        };
        let load = a & 0x10 != 0;
        if a & 0x100 != 0 && width == 4 {
            return None;
        }
        // A narrow load of the program counter is a hint.
        let hint = load && t == PC && width != 4;
        if n == PC {
            if !load {
                return None;
            }
            let base = (pc + 4) & !3;
            let by = offset(b & 0xfff, a & 0x80 != 0);
            if t == PC && !hint {
                return Some(Flow::JumpThrough(base.wrapping_add_signed(by.into())));
            }
            if !hint {
                self.literal(t, base, by, width);
            }
            return Some(Flow::Next);
        }
        let index = if a & 0x80 != 0 {
            Index {
                offset: Offset::Fixed((b & 0xfff) as i32),
                before: true,
                back: false,
            }
        } else if b & 0x800 != 0 {
            Index {
                offset: Offset::Fixed(offset(b & 255, b & 0x200 != 0)),
                before: b & 0x400 != 0,
                back: b & 0x100 != 0,
            }
        } else if b & 0x7c0 == 0 {
            let (m, shift) = (register(b), b >> 4 & 3);
            if t == PC && !hint {
                let rows = self.rows(m)?;
                let Some(Known::Address(address)) = self.known(n).filter(|_| shift == 2) else {
                    return None;
                };
                return Some(self.switch(Table {
                    address,
                    rows,
                    entry: Entry::Address,
                }));
            }
            Index {
                offset: Offset::Index(m, shift != 0),
                before: true,
                back: false,
            }
        } else {
            return None;
        };
        if hint {
            self.access(n, index.offset, 4, false);
            return Some(Flow::Next);
        }
        self.indexed(load, t, n, index, width)
    }

    fn a32(&mut self, w: u32, pc: u64) -> Option<Flow> {
        let condition = w >> 28;
        let (n, d, m) = (register(w >> 16), register(w >> 12), register(w));
        let up = w & 0x0080_0000 != 0;
        if condition == 15 {
            match w >> 24 & 15 {
                10 | 11 => return self.direct(ArmMode::Arm, &w.to_le_bytes(), pc),
                4 if w & 0x0010_0000 == 0 => self.elements(n, m),
                // PLD and PLI.
                4..=7 if w & 0x0030_0000 == 0x0010_0000 => {
                    let offset = if w & 0x0200_0000 != 0 {
                        Offset::Index(m, w & 0xfe0 != 0)
                    } else {
                        Offset::Fixed(offset(w & 0xfff, up))
                    };
                    if n != PC {
                        self.access(n, offset, 4, false);
                    }
                }
                // SETEND can change the byte order of later accesses.
                1 if w & !0x200 == 0xf101_0000 => return Some(Flow::SetEndian),
                // CPS, vector operations and barriers.
                1..=3 | 5 => {}
                _ => return None,
            }
            return Some(Flow::Next);
        }
        self.conditional = condition != 14;
        let load = w & 0x0010_0000 != 0;
        let before = w & 0x0100_0000 != 0;
        let back = !before || w & 0x0020_0000 != 0;
        match w >> 25 & 7 {
            0 if w & 0x90 == 0x90 => return self.a32_extra(w, pc),
            0 if w & 0x0190_0000 == 0x0100_0000 => return self.a32_other(w),
            1 if w & 0x0190_0000 == 0x0100_0000 => match w >> 20 & 31 {
                16 => self.constant(d, w & 0xfff | w >> 4 & 0xf000),
                20 => self.top(d),
                // MSR with a constant, and the hints.
                _ => self.flags(w & 0x0008_0000 != 0),
            },
            kind @ (0 | 1) => {
                let operand = if kind == 1 {
                    Operand::Constant((w & 255).rotate_right(w >> 7 & 30))
                } else if w & 0x10 != 0 {
                    Operand::By(m, register(w >> 8))
                } else {
                    shifted(m, w >> 5 & 3, w >> 7 & 31)
                };
                return self.a32_alu(w, operand, pc);
            }
            3 if w & 0x10 != 0 => return self.a32_media(w),
            kind @ (2 | 3) => {
                let width = if w & 0x0040_0000 != 0 { 1 } else { 4 };
                let index = Index {
                    offset: if kind == 2 {
                        Offset::Fixed(offset(w & 0xfff, up))
                    } else {
                        Offset::Index(m, w & 0xfe0 != 0)
                    },
                    before,
                    back,
                };
                if n != PC {
                    return self.indexed(load, d, n, index, width);
                }
                if !load || back {
                    return None;
                }
                match index.offset {
                    Offset::Fixed(by) if d == PC => {
                        return Some(Flow::JumpThrough((pc + 8).wrapping_add_signed(by.into())));
                    }
                    Offset::Fixed(by) => self.literal(d, pc + 8, by, width),
                    // LDRLS pc, [pc, index, LSL #2]
                    Offset::Index(..) | Offset::Word(_) => {
                        self.guard(if condition == 9 { 8 } else { 15 });
                        let rows = self.rows(m)?;
                        return (d == PC && width == 4 && up && w & 0xfe0 == 0x100).then_some(
                            self.switch(Table {
                                address: pc + 8,
                                rows,
                                entry: Entry::Address,
                            }),
                        );
                    }
                }
            }
            4 if w & 0x0040_0000 == 0 => {
                let back = w & 0x0020_0000 != 0;
                return self.multiple(load, n, w & 0xffff, (up, before, back));
            }
            4 => return None,
            5 => {
                self.guard(condition);
                return self.direct(ArmMode::Arm, &w.to_le_bytes(), pc);
            }
            7 if before => return Some(self.supervisor()),
            _ => return self.coprocessor(w),
        }
        Some(Flow::Next)
    }

    fn a32_alu(&mut self, w: u32, operand: Operand, pc: u64) -> Option<Flow> {
        let sets = w & 0x0010_0000 != 0;
        let (n, d) = (register(w >> 16), register(w >> 12));
        let alu = match w >> 21 & 15 {
            0 | 8 => Alu::And,
            2 | 10 => Alu::Sub,
            4 => Alu::Add,
            12 => Alu::Or,
            13 => Alu::Mov,
            14 => Alu::Bic,
            15 => return self.negated(d, operand, sets),
            _ => Alu::Number,
        };
        // TST, TEQ, CMP and CMN.
        if matches!(w >> 21 & 15, 8..=11) {
            self.alu(alu, None, n, operand, true);
            return Some(Flow::Next);
        }
        if n == PC && alu != Alu::Mov {
            return match (alu, operand) {
                // ADDLS pc, pc, index, LSL #2 goes into a list of branches.
                (Alu::Add, Operand::Shifted(m, 0, 2)) if d == PC => {
                    self.guard(if w >> 28 == 9 { 8 } else { 15 });
                    let rows = self.rows(m)?;
                    Some(self.switch(Table {
                        address: pc + 8,
                        rows,
                        entry: Entry::Branch,
                    }))
                }
                (Alu::Add | Alu::Sub, Operand::Constant(value)) if d != PC => {
                    self.flags(sets);
                    let by = offset(value, alu == Alu::Add);
                    self.address(d, (pc + 8).wrapping_add_signed(by.into()));
                    Some(Flow::Next)
                }
                _ => None,
            };
        }
        if sets
            && alu == Alu::Mov
            && let Operand::Register(m) = operand
        {
            self.row.raise(self.get(m), WHOLE);
        }
        let flow = self.write(alu, d, n, operand, pc + 8)?;
        self.flags(sets);
        Some(flow)
    }

    /// Multiplications, exclusive accesses, and the halfword, signed and
    /// doubleword transfers.
    fn a32_extra(&mut self, w: u32, pc: u64) -> Option<Flow> {
        let (n, d) = (register(w >> 16), register(w >> 12));
        let (s, m) = (register(w >> 8), register(w));
        let load = w & 0x0010_0000 != 0;
        let before = w & 0x0100_0000 != 0;
        let kind = w >> 5 & 3;
        if kind == 0 && !before {
            // The result is where other instructions have Rn, and its low
            // half or the addend where they have Rd.
            self.flags(w & 0x0010_0000 != 0); // MULS, MLAS and the long forms.
            let op = w >> 21 & 7;
            if matches!(op, 1..=3 | 5 | 7) {
                self.number(None, &[d]);
            }
            if matches!(op, 2 | 5 | 7) {
                self.number(None, &[n]);
            }
            self.number(None, &[m, s]);
            if op == 2 || op > 3 {
                self.number(Some(d), &[]);
            }
            self.number(Some(n), &[]);
            return Some(Flow::Next);
        }
        if kind == 0 {
            let width = match w >> 21 & 7 {
                4 => 4,
                6 => 1,
                7 => 2,
                _ => return None,
            };
            self.transfer(load, if load { d } else { m }, n, Offset::Fixed(0), width);
            if !load {
                self.number(Some(d), &[]);
            }
            return Some(Flow::Next);
        }
        let index = Index {
            offset: if w & 0x0040_0000 != 0 {
                Offset::Fixed(offset(w >> 4 & 0xf0 | w & 15, w & 0x0080_0000 != 0))
            } else {
                Offset::Index(m, false)
            },
            before,
            back: !before || w & 0x0020_0000 != 0,
        };
        if !load && kind != 1 {
            return if d & 1 == 0 && d != LR {
                self.pair(kind == 2, [d, d + 1], n, index)
            } else {
                None
            };
        }
        let width = if kind == 2 { 1 } else { 2 };
        if n != PC {
            return self.indexed(load, d, n, index, width);
        }
        let Offset::Fixed(by) = index.offset else {
            return None;
        };
        if !load || index.back || d == PC {
            return None;
        }
        self.literal(d, pc + 8, by, width);
        Some(Flow::Next)
    }

    /// Branches to a register, status registers, CLZ and the halfword
    /// multiplications.
    fn a32_other(&mut self, w: u32) -> Option<Flow> {
        let (n, d) = (register(w >> 16), register(w >> 12));
        let (s, m) = (register(w >> 8), register(w));
        let op = w >> 21 & 3;
        match w >> 4 & 15 {
            0 if op & 1 == 0 => self.number(Some(d), &[]),
            0 => {
                self.flags(true); // MSR register.
                self.number(None, &[m]);
            }
            1 if op == 1 => return Some(self.exchange(m, false)),
            1 if op == 3 => self.number(Some(d), &[m]),
            3 if op == 1 => return Some(self.exchange(m, true)),
            5 => self.number(Some(d), &[n, m]),
            7 if op == 1 => return Some(Flow::Trap),
            8 | 10 | 12 | 14 => {
                // The addend, of one word or of two.
                if op == 0 || op == 1 && w & 0x20 == 0 {
                    self.number(None, &[d]);
                } else if op == 2 {
                    self.number(None, &[n, d]);
                }
                self.number(None, &[m, s]);
                if op == 2 {
                    self.number(Some(d), &[]);
                }
                self.number(Some(n), &[]);
            }
            _ => return None,
        }
        Some(Flow::Next)
    }

    /// Extensions, bit fields, divisions and the parallel sums.
    fn a32_media(&mut self, w: u32) -> Option<Flow> {
        let (n, d) = (register(w >> 16), register(w >> 12));
        let (s, m) = (register(w >> 8), register(w));
        let (first, last) = (w >> 7 & 31, w >> 16 & 31);
        match w >> 20 & 31 {
            8..=15 if w >> 4 & 15 == 7 => self.extend(d, (n != PC).then_some(n), m),
            // Saturation and byte reversal take one register.
            kind @ 0..=15 if kind < 9 => self.number(Some(d), &[n, m]),
            0..=15 => self.number(Some(d), &[m]),
            kind @ 16..=24 => {
                if d != PC {
                    self.number(None, &[d]);
                }
                if kind == 20 {
                    self.number(Some(d), &[n]);
                }
                self.number(None, &[m, s]);
                self.number(Some(n), &[]);
            }
            26 | 27 | 30 | 31 if w >> 5 & 3 == 2 => self.extract(d, m, first, last + 1),
            28 | 29 if w >> 5 & 3 == 0 => {
                self.insert(d, m, last as i32 - first as i32 + 1);
            }
            31 if w & 0xf0 == 0xf0 => return Some(Flow::Trap),
            _ => return None,
        }
        Some(Flow::Next)
    }

    /// Coprocessor, floating-point and vector instructions, whose A32 and
    /// T32 words have the same low 28 bits.
    fn coprocessor(&mut self, w: u32) -> Option<Flow> {
        let (n, t) = (register(w >> 16), register(w >> 12));
        let load = w & 0x0010_0000 != 0;
        match w >> 24 & 15 {
            // Two core registers to or from the coprocessor.
            12 if w & 0x0fe0_0000 == 0x0c40_0000 => {
                if load {
                    self.number(Some(t), &[]);
                    self.number(Some(n), &[]);
                } else {
                    self.number(None, &[t, n]);
                }
            }
            12 | 13 => {
                let size = (w & 255) * 4;
                let up = w & 0x0080_0000 != 0;
                let (before, back) = (w & 0x0100_0000 != 0, w & 0x0020_0000 != 0);
                if n == PC {
                    return (before && !back).then_some(Flow::Next);
                }
                let (first, size) = match (before, back) {
                    // One register, at a distance.
                    (true, false) => (offset(size, up), 8),
                    _ if up => (0, size),
                    _ => (-(size as i32), size),
                };
                let at = self.access(n, Offset::Fixed(first), 8, back);
                if let Some(at) = at {
                    self.vector(load, at, size as i32);
                }
                if back {
                    self.add(n, n, offset((w & 255) * 4, up));
                }
            }
            // One core register to or from the coprocessor. As Rt the
            // program counter stands for the flags.
            14 if w & 0x10 != 0 && load => {
                if t != PC {
                    self.number(Some(t), &[]);
                }
                self.flags(t == PC);
            }
            14 if w & 0x10 != 0 => self.number(None, &[t]),
            14 | 15 => {}
            _ => return None,
        }
        Some(Flow::Next)
    }

    /// Vector loads and stores of elements at `n`, moved by `m` after.
    fn elements(&mut self, n: u8, m: u8) {
        if let Some(at) = self.access(n, Offset::Fixed(0), 8, m != PC) {
            self.vector(true, at, 32);
            self.vector(false, at, 32);
        }
        if m != PC {
            if m != SP {
                self.read(m, CONFLICT);
            }
            let moved = cursor(self.get(n).value);
            self.set(n, moved);
        }
    }

    /// `size` bytes of the frame at `at` go to or come from vector registers.
    pub(super) fn vector(&mut self, load: bool, at: i16, size: i32) {
        let (start, end) = (i32::from(at), i32::from(at) + size);
        for i in 0..self.state.slots.len() {
            let (slot, held) = self.state.slots[i];
            if i32::from(slot) + i32::from(self.isa.word) > start && i32::from(slot) < end {
                if load {
                    self.record(held.value, CONFLICT);
                    self.row.raise(held, WHOLE);
                } else {
                    // What a conditional store leaves there may be either.
                    self.state.slots[i].1.value = Source::Unknown;
                }
            }
        }
    }

    /// `to = n alu operand`, or a comparison of the two.
    fn alu(&mut self, alu: Alu, to: Option<u8>, n: u8, operand: Operand, sets: bool) {
        self.flags(sets);
        match (alu, operand, to) {
            (Alu::Mov, Operand::Constant(value), Some(to)) => self.constant(to, value),
            (Alu::Mov, Operand::Register(m), Some(to)) => {
                if sets {
                    // MOVS also reads the sign bit through N.
                    self.row.raise(self.get(m), WHOLE);
                }
                self.copy(to, m);
            }
            (Alu::Mov, Operand::Shifted(m, 0, by), _) => {
                // LSLS also reads bit 32 - by through C. At both cutoffs
                // (8 and 16), field already requires a whole ARM32 read.
                self.field(m, 32 - u32::from(by));
                self.number(to, &[]);
            }
            (Alu::Mov, ..) => {
                self.operand(operand);
                self.number(to, &[]);
            }
            (Alu::Add, Operand::Constant(value), Some(to)) => self.add(to, n, value as i32),
            (Alu::Sub, Operand::Constant(value), Some(to)) => {
                self.add(to, n, (value as i32).wrapping_neg());
            }
            (Alu::Sub, Operand::Constant(value), None) => {
                // A pointer is compared with zero as well.
                self.read(n, if value == 0 { 0 } else { CONFLICT });
                if !self.conditional {
                    self.compared = Some((n, value, true));
                }
            }
            (Alu::Add, Operand::Register(m), Some(to)) => self.sum(to, n, m, false),
            (Alu::Add, Operand::Shifted(m, 0, _), Some(to)) => self.sum(to, n, m, true),
            // A difference, a comparison and a test for zero of two words
            // are as common on addresses.
            (Alu::Sub | Alu::Or, Operand::Register(m), _) => {
                self.read(n, 0);
                self.read(m, 0);
                if let Some(to) = to {
                    self.set(to, Source::Unknown);
                }
            }
            (Alu::And, Operand::Constant(value), _) => self.mask(to, n, value),
            (Alu::Bic, Operand::Constant(value), _) => self.mask(to, n, !value),
            _ => {
                self.read(n, CONFLICT);
                self.operand(operand);
                self.number(to, &[]);
            }
        }
    }

    /// `d = n alu operand` where a register may be the program counter,
    /// which reads as `here`.
    fn write(&mut self, alu: Alu, d: u8, n: u8, operand: Operand, here: u64) -> Option<Flow> {
        let from = match operand {
            Operand::Register(m) => Some(m),
            _ => None,
        };
        if d == PC {
            // Through any other register this is a switch.
            return (alu == Alu::Mov && from == Some(LR)).then(|| self.exchange(LR, false));
        }
        match (alu, from) {
            (Alu::Mov, Some(PC)) => self.address(d, here),
            // The base of a table beside the code.
            (Alu::Add, Some(PC)) => {
                self.read(n, CONFLICT);
                self.set(d, Source::Unknown);
            }
            (_, Some(PC)) => return None,
            _ => self.alu(alu, Some(d), n, operand, false),
        }
        Some(Flow::Next)
    }

    /// Read an operand as a number.
    fn operand(&mut self, operand: Operand) {
        match operand {
            Operand::Constant(_) => {}
            Operand::Register(m) | Operand::Shifted(m, ..) => self.read(m, CONFLICT),
            Operand::By(m, s) => {
                self.read(m, CONFLICT);
                // A shift takes the low byte of its amount.
                self.low(s, 8);
            }
        }
    }

    /// The flags may no longer be those of the last comparison.
    fn flags(&mut self, set: bool) {
        if set {
            self.compared = None;
        }
    }

    fn address(&mut self, to: u8, address: u64) {
        self.set(to, Source::Address);
        self.note(to, Known::Address(address));
    }

    /// The high half of a constant goes into `to`.
    fn top(&mut self, to: u8) {
        self.number(None, &[to]);
        self.set(to, Source::Address);
    }

    /// `to` is the extension of the low half or byte of `from`, added to
    /// `plus` or not.
    fn extend(&mut self, to: u8, plus: Option<u8>, from: u8) {
        self.read(from, CONFLICT);
        if let Some(plus) = plus {
            let value = self.get(plus).value;
            self.read(plus, 0);
            self.set(to, cursor(value));
        } else {
            self.set(to, Source::Scalar);
        }
    }

    /// `count` bits of `from` from bit `first` on go to `to`.
    fn extract(&mut self, to: u8, from: u8, first: u32, count: u32) {
        if first == 0 {
            self.field(from, count);
        } else {
            self.low(from, (first + count).min(32));
        }
        self.set(to, Source::Scalar);
    }

    /// `count` low bits of `from`, or zeros, go into `to`.
    fn insert(&mut self, to: u8, from: u8, count: i32) {
        if from != PC {
            self.low(from, count.clamp(1, 32) as u32);
        }
        self.number(Some(to), &[to]);
    }

    /// `to` is loaded from beside the code.
    fn literal(&mut self, to: u8, base: u64, by: i32, width: u8) {
        let at = base.wrapping_add_signed(by.into());
        self.data(at, width.into());
        match (width == 4).then(|| self.code.word(at)).flatten() {
            Some(value) => self.constant(to, value),
            None => self.set(to, Source::Unknown),
        }
    }

    fn transfer(&mut self, load: bool, t: u8, n: u8, offset: Offset, width: u8) {
        let at = self.access(n, offset, width, false);
        if load {
            self.loaded(t, at, width);
        } else {
            self.stored(t, at, width);
        }
    }

    /// The base register `n` moves by `offset`.
    fn moved(&mut self, n: u8, offset: Offset) {
        match offset {
            Offset::Fixed(by) => self.add(n, n, by),
            Offset::Index(m, _) | Offset::Word(m) => {
                self.read(m, CONFLICT);
                let moved = cursor(self.get(n).value);
                self.set(n, moved);
            }
        }
    }

    fn indexed(&mut self, load: bool, t: u8, n: u8, index: Index, width: u8) -> Option<Flow> {
        let jumps = t == PC;
        if !index.before && !index.back || jumps && (!load || width != 4) {
            return None;
        }
        let here = if index.before {
            index.offset
        } else {
            Offset::Fixed(0)
        };
        if jumps && matches!(here, Offset::Index(..)) {
            return None;
        }
        let at = self.access(n, here, width, index.back);
        if !load {
            self.stored(t, at, width);
        }
        if index.back {
            self.moved(n, index.offset);
        }
        if jumps {
            // The word of the stack is where the caller goes on. Any other
            // one is a function's address.
            return Some(if n == SP {
                Flow::Return
            } else {
                Flow::JumpUnknown
            });
        }
        if load {
            self.loaded(t, at, width);
        }
        Some(Flow::Next)
    }

    /// LDRD and STRD.
    fn pair(&mut self, load: bool, pair: [u8; 2], n: u8, index: Index) -> Option<Flow> {
        if n == PC || pair.contains(&PC) {
            return None;
        }
        let here = if index.before {
            index.offset
        } else {
            Offset::Fixed(0)
        };
        let at = self.access(n, here, 8, index.back);
        let next = at.and_then(|at| at.checked_add(4));
        if !load {
            self.stored(pair[0], at, 4);
            self.stored(pair[1], next, 4);
        }
        if index.back {
            self.moved(n, index.offset);
        }
        if load {
            self.loaded(pair[0], at, 4);
            self.loaded(pair[1], next, 4);
        }
        Some(Flow::Next)
    }

    /// LDM and STM: `up` from the base or down to it, with the base word
    /// itself or (`apart`) without it, and `back` to the base register.
    fn multiple(
        &mut self,
        load: bool,
        n: u8,
        list: u32,
        (up, apart, back): (bool, bool, bool),
    ) -> Option<Flow> {
        let returns = load && list & 0x8000 != 0;
        let framed = matches!(self.get(n).value, Source::Frame(_));
        if n == SP && back && load == up && load != apart {
            if load {
                self.pop(list as u16);
            } else {
                self.push(list as u16);
            }
        } else if n == PC || list & 0x8000 != 0 && !(returns && framed) {
            return None;
        } else {
            self.block(load, n, list, (up, apart, back));
        }
        Some(if returns { Flow::Return } else { Flow::Next })
    }

    fn block(&mut self, load: bool, n: u8, list: u32, (up, apart, back): (bool, bool, bool)) {
        let size = 4 * list.count_ones() as i32;
        let first = match (up, apart) {
            (true, false) => 0,
            (true, true) => 4,
            (false, true) => -size,
            (false, false) => 4 - size,
        };
        let at = self.access(n, Offset::Fixed(first), 4, back);
        let registers = (0..15u8).filter(|reg| list >> reg & 1 != 0).enumerate();
        let slot = |i: usize| at.and_then(|at| at.checked_add(4 * i as i16));
        if !load {
            for (i, reg) in registers.clone() {
                self.stored(reg, slot(i), 4);
            }
        }
        if back {
            self.add(n, n, if up { size } else { -size });
        }
        if load {
            for (i, reg) in registers {
                self.loaded(reg, slot(i), 4);
            }
        }
    }

    /// BX or BLX to a register.
    fn exchange(&mut self, m: u8, links: bool) -> Flow {
        if !links && m == LR {
            self.linked();
            return Flow::Return;
        }
        self.read(m, CONFLICT);
        if links {
            Flow::CallUnknown
        } else {
            Flow::JumpUnknown
        }
    }

    /// SVC: code that is not known takes the registers.
    fn supervisor(&mut self) -> Flow {
        self.flags(true);
        for reg in 0..ARM32.params as u8 {
            let held = self.get(reg).passed();
            self.row.raise(held, WHOLE);
        }
        self.set(0, Source::Unknown);
        Flow::Next
    }
}

/// The constant of a T32 data-processing instruction.
fn expand(i: u32, b: u32) -> u32 {
    let byte = b & 255;
    let code = i << 11 | b >> 4 & 0x700 | byte;
    match code >> 8 & 15 {
        0 => byte,
        1 => byte << 16 | byte,
        2 => byte << 24 | byte << 8,
        3 => byte * 0x0101_0101,
        _ => (0x80 | code & 127).rotate_right(code >> 7),
    }
}
