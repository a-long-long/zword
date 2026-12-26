//! What one A64 instruction does to the registers of a walk.
//!
//! The rules are those of the x86-64 layer: a compiler copies a narrow value
//! with a 32-bit move, so a copy, a store or arithmetic of 64 bits reads the
//! whole register, and each use of a W register reads its low 32 bits. As in
//! `decode`, an instruction that is not known ends the walk of its body.

use super::{ADDRESS, CONFLICT, Entry, Flow, Known, Offset, Source, Table, WHOLE, Walk, cursor};
use crate::arm32::ArmMode;

/// Register 31: the stack pointer or zero, as the instruction has it.
const SP: u8 = super::A64.sp;
const LR: u8 = super::A64.link;

fn register(bits: u32) -> u8 {
    (bits & 31) as u8
}

fn signed(value: u32, bits: u32) -> i32 {
    ((value << (32 - bits)) as i32) >> (32 - bits)
}

impl Walk<'_> {
    /// Apply the instruction `w` at `pc`, or `None` when it is not known.
    pub(super) fn a64(&mut self, w: u32, pc: u64) -> Option<Flow> {
        match w >> 25 & 15 {
            // UDF.
            0 if w >> 16 == 0 => return Some(Flow::Trap),
            8 | 9 => self.constants(w, pc)?,
            10 | 11 => return self.control(w, pc),
            4 | 6 | 12 | 14 => self.memory(w, pc)?,
            5 | 13 => self.registers(w)?,
            7 | 15 => self.floats(w),
            _ => return None,
        }
        Some(Flow::Next)
    }

    /// A register read as zero or whole, or its low 32 bits as a number.
    fn take(&mut self, reg: u8, wide: bool, fact: u8) {
        if reg == 31 {
        } else if wide {
            self.read(reg, fact);
        } else {
            self.low(reg, 32);
        }
    }

    fn give(&mut self, reg: u8, value: Source) {
        if reg != 31 {
            self.set(reg, value);
        }
    }

    /// The numbers `reads` make a number in `to`.
    fn numbers(&mut self, to: u8, reads: &[u8], wide: bool) {
        for &reg in reads {
            self.take(reg, wide, CONFLICT);
        }
        self.give(to, Source::Scalar);
    }

    /// Data processing with a constant.
    fn constants(&mut self, w: u32, pc: u64) -> Option<()> {
        let (n, d) = (register(w >> 5), register(w));
        let wide = w >> 31 != 0;
        match w >> 23 & 7 {
            0 | 1 => {
                let offset = signed((w >> 5 & 0x7_ffff) << 2 | w >> 29 & 3, 21);
                let address = if wide {
                    (pc & !0xfff).wrapping_add_signed(i64::from(offset) << 12)
                } else {
                    pc.wrapping_add_signed(offset.into())
                };
                if d != 31 {
                    self.set(d, Source::Address);
                    self.note(d, Known::Address(address));
                }
            }
            2 => {
                let value = (w >> 10 & 0xfff) << (w >> 22 & 1) * 12;
                let subtracts = w >> 30 & 1 != 0;
                let sets = w >> 29 & 1 != 0;
                if sets && d == 31 {
                    self.compared = None;
                    // A pointer is compared with zero as well.
                    self.take(n, wide, if value == 0 { 0 } else { CONFLICT });
                    // Half of a register may be zero where a pointer is not.
                    if subtracts && (wide || value != 0) {
                        self.compared = Some((n, value, wide));
                    }
                } else if wide {
                    let by = if subtracts {
                        -(value as i32)
                    } else {
                        value as i32
                    };
                    let known = self.known_address(n);
                    self.add(d, n, by);
                    if let Some(address) = known {
                        self.set(d, Source::Address);
                        self.note(d, Known::Address(address.wrapping_add_signed(by.into())));
                    }
                } else {
                    self.numbers(d, &[n], false);
                }
                self.sets(sets && d != 31);
            }
            4 => {
                let mask = mask(wide, w >> 22 & 1, w >> 10 & 63, w >> 16 & 63)?;
                match (w >> 29 & 3, n) {
                    (1, 31) if d != SP => self.value(d, mask),
                    (0 | 3, _) if n != 31 => {
                        if wide {
                            let to = (d != 31).then_some(d);
                            self.keep(to, n, mask);
                        } else {
                            self.field(n, 32 - (mask as u32).leading_zeros());
                            self.give(d, Source::Scalar);
                        }
                        // As the destination of AND register 31 is SP.
                        if w >> 29 & 3 == 0 && d == SP {
                            self.set(SP, Source::Unknown);
                        }
                    }
                    _ => {
                        self.take(n, wide, CONFLICT);
                        self.set(d, Source::Unknown);
                    }
                }
                self.sets(w >> 29 & 3 == 3);
            }
            5 => {
                let value = u64::from(w >> 5 & 0xffff) << (w >> 21 & 3) * 16;
                match w >> 29 & 3 {
                    0 => self.give(d, Source::Scalar),
                    2 if d != 31 => self.value(d, value),
                    // MOVK keeps the rest of its destination.
                    3 => {
                        self.take(d, wide, CONFLICT);
                        self.give(d, Source::Address);
                    }
                    2 => {}
                    _ => return None,
                }
            }
            6 => {
                let size = if wide { 64 } else { 32 };
                let (first, last) = (w >> 16 & 63, w >> 10 & 63);
                if w >> 29 & 3 == 1 {
                    // BFM keeps the rest of its destination.
                    self.take(d, wide, CONFLICT);
                }
                if n != 31 {
                    if last < first || first == 0 {
                        self.field(n, (last + 1).min(size));
                    } else {
                        self.low(n, (last + 1).min(size));
                    }
                }
                self.give(d, Source::Scalar);
            }
            7 => self.numbers(d, &[n, register(w >> 16)], wide),
            _ => return None,
        }
        Some(())
    }

    /// A 64-bit AND with a constant, or a test of those bits.
    fn keep(&mut self, to: Option<u8>, from: u8, mask: u64) {
        let aligned = |mask| matches!(mask, 3 | 7 | 15 | 31 | 63);
        if let Ok(low) = u32::try_from(mask)
            && !aligned(!mask)
        {
            self.mask(to, from, low);
            return;
        }
        if aligned(!mask) {
            self.looks_at_alignment(from);
            self.read(from, 0);
        } else {
            self.low(from, 64 - mask.leading_zeros());
        }
        if let Some(to) = to {
            self.set(to, Source::Unknown);
        }
    }

    /// Branches and system instructions.
    fn control(&mut self, w: u32, pc: u64) -> Option<Flow> {
        let t = register(w);
        let wide = w >> 31 != 0;
        let branch =
            |bits: u32, width: u32| pc.wrapping_add_signed(i64::from(signed(bits, width)) * 4);
        if w & 0x7c00_0000 == 0x1400_0000 {
            let target = branch(w & 0x03ff_ffff, 26);
            return Some(if wide {
                Flow::Call(target, ArmMode::Arm)
            } else {
                Flow::Branch(target)
            });
        }
        if w & 0x7c00_0000 == 0x3400_0000 {
            let target = if w & 0x0200_0000 == 0 {
                self.take(t, wide, 0);
                if wide && t != 31 {
                    self.tests_zero(t, w & 0x0100_0000 == 0);
                }
                branch(w >> 5 & 0x7_ffff, 19)
            } else {
                let bit = w >> 19 & 31 | w >> 26 & 32;
                if t != 31 {
                    self.low(t, bit + 1);
                }
                branch(w >> 5 & 0x3fff, 14)
            };
            self.conditional = true;
            return Some(Flow::Branch(target));
        }
        match w >> 24 {
            0x54 => {
                self.guard(w & 15);
                self.conditional = w & 14 != 14;
                return Some(Flow::Branch(branch(w >> 5 & 0x7_ffff, 19)));
            }
            // RETAASPPC and RETABSPPC.
            0x55 if w & 31 == 31 => {
                self.linked();
                return Some(Flow::Return);
            }
            0xd4 if w >> 21 & 7 == 0 => {
                self.compared = None;
                for reg in 0..self.isa.params as u8 {
                    let held = self.get(reg).passed();
                    self.row.raise(held, WHOLE);
                }
                self.set(0, Source::Unknown);
            }
            0xd4 => return Some(Flow::Trap),
            0xd5 => match w >> 19 & 31 {
                // Hints and barriers, and the flags of the processor state.
                0 => self.sets(w >> 12 & 15 == 4), // CFINV, XAFLAG, AXFLAG.
                // SYS: cache and address-translation operations.
                1 => self.take(t, true, 0),
                2 | 3 => {
                    self.sets(w & !31 == 0xd51b_4200); // MSR NZCV, Xt.
                    self.take(t, true, CONFLICT);
                }
                5..=7 => self.give(t, Source::Unknown),
                _ => return None,
            },
            0xd6 | 0xd7 => return self.through(w),
            _ => return None,
        }
        Some(Flow::Next)
    }

    /// A branch to a register, authenticated or not.
    fn through(&mut self, w: u32) -> Option<Flow> {
        let n = register(w >> 5);
        match w >> 21 & 15 {
            2 if n == LR || w >> 10 & 3 != 0 => {
                // RETAASPPCR and RETABSPPCR take their modifier in Rm.
                if matches!(w & 0xffff_ffe0, 0xd65f_0be0 | 0xd65f_0fe0) {
                    self.take(register(w), true, 0);
                }
                self.linked();
                Some(Flow::Return)
            }
            1 | 9 => {
                if w >> 24 & 1 != 0 {
                    self.take(register(w), true, 0);
                }
                self.take(n, true, CONFLICT);
                Some(Flow::CallUnknown)
            }
            0 | 8 => {
                if w >> 24 & 1 != 0 {
                    self.take(register(w), true, 0);
                }
                let table = self.known_table(n);
                self.take(n, true, CONFLICT);
                Some(table.map_or(Flow::JumpUnknown, |table| self.switch(table)))
            }
            _ => None,
        }
    }

    /// Loads and stores.
    fn memory(&mut self, w: u32, pc: u64) -> Option<()> {
        let (n, t) = (register(w >> 5), register(w));
        let vector = w >> 26 & 1 != 0;
        let size = w >> 30;
        match w >> 27 & 7 {
            1 if vector => {
                // Elements and structures, with the base moved after.
                let m = register(w >> 16);
                let moves = w >> 23 & 1 != 0;
                if let Some(at) = self.access(n, Offset::Fixed(0), 16, moves) {
                    self.vector(true, at, 64);
                    self.vector(false, at, 64);
                }
                if moves {
                    self.take(m, true, CONFLICT);
                    let moved = cursor(self.get(n).value);
                    self.set(n, moved);
                }
            }
            1 => return self.exclusive(w),
            3 if w >> 24 & 1 == 0 => {
                let at = pc.wrapping_add_signed(i64::from(signed(w >> 5 & 0x7_ffff, 19)) * 4);
                if vector {
                    self.data(at, 4 << size);
                } else if size != 3 {
                    self.data(at, if size == 1 { 8 } else { 4 });
                    self.give(t, Source::Unknown);
                }
            }
            // LDAPUR and STLUR.
            3 if !vector && w >> 21 & 1 == 0 && w >> 10 & 3 == 0 => {
                let offset = Offset::Fixed(signed(w >> 12 & 0x1ff, 9));
                self.single(w, offset, true, false)?;
            }
            5 => {
                let load = w >> 22 & 1 != 0;
                let bytes = match (vector, size) {
                    (true, 0..=2) => 4 << size,
                    (false, 0) => 4,
                    (false, 1) if load => 4,
                    (false, 2) => 8,
                    _ => return None,
                };
                let by = Offset::Fixed(signed(w >> 15 & 127, 7) * bytes);
                let (before, back) = match w >> 23 & 3 {
                    1 => (false, true),
                    3 => (true, true),
                    _ => (true, false),
                };
                let here = if before { by } else { Offset::Fixed(0) };
                let at = self.access(n, here, 8, back);
                let pair = [t, register(w >> 10)];
                if vector {
                    if let Some(at) = at {
                        self.vector(load, at, 2 * bytes);
                    }
                } else if !load {
                    self.two(false, pair, at, bytes as u8);
                }
                if back {
                    let Offset::Fixed(by) = by else { return None };
                    self.add(n, n, by);
                }
                if !vector && load {
                    self.two(true, pair, at, bytes as u8);
                }
            }
            7 if w >> 24 & 1 != 0 => {
                let scale = if vector { size | w >> 21 & 4 } else { size };
                let offset = Offset::Fixed(((w >> 10 & 0xfff) << scale) as i32);
                self.single(w, offset, true, false)?;
            }
            7 if w >> 21 & 1 == 0 => {
                let offset = Offset::Fixed(signed(w >> 12 & 0x1ff, 9));
                let mode = w >> 10 & 3;
                self.single(w, offset, mode != 1, mode & 1 != 0)?;
            }
            7 if w >> 10 & 3 == 2 => {
                let m = register(w >> 16);
                let offset = match w >> 13 & 7 {
                    _ if m == 31 => Offset::Fixed(0),
                    2 | 6 => Offset::Word(m),
                    3 | 7 => Offset::Index(m, w >> 12 & 1 != 0 && size != 0),
                    _ => return None,
                };
                self.single(w, offset, true, false)?;
            }
            // LDADD and its like, SWP and LDAPR.
            7 if !vector && w >> 10 & 3 == 0 => {
                let width = 1 << size;
                if let Some(at) = self.access(n, Offset::Fixed(0), width, false) {
                    self.put(at, width, super::Held::default());
                }
                self.take(
                    register(w >> 16),
                    size == 3,
                    if size == 3 { 0 } else { CONFLICT },
                );
                self.give(t, Source::Unknown);
            }
            // LDRAA and LDRAB.
            7 if !vector && size == 3 => {
                let by = signed(w >> 12 & 0x1ff | w >> 13 & 0x200, 10) * 8;
                self.access(n, Offset::Fixed(by), 8, false);
                if w >> 11 & 1 != 0 {
                    self.add(n, n, by);
                }
                self.give(t, Source::Unknown);
            }
            _ => return None,
        }
        Some(())
    }

    fn two(&mut self, load: bool, pair: [u8; 2], at: Option<i16>, bytes: u8) {
        let next = at.and_then(|at| at.checked_add(bytes.into()));
        for (reg, at) in pair.into_iter().zip([at, next]) {
            if load {
                self.load(reg, at, bytes);
            } else {
                self.store(reg, at, bytes);
            }
        }
    }

    fn load(&mut self, to: u8, at: Option<i16>, width: u8) {
        if to != 31 {
            self.loaded(to, at, width);
        }
    }

    fn store(&mut self, from: u8, at: Option<i16>, width: u8) {
        if from != 31 {
            self.stored(from, at, width);
        } else if let Some(at) = at {
            self.put(at, width, super::Held::default());
        }
    }

    /// A load or a store of one register, at the size and in the direction
    /// the instruction gives.
    fn single(&mut self, w: u32, offset: Offset, before: bool, back: bool) -> Option<()> {
        let (n, t) = (register(w >> 5), register(w));
        let (size, kind) = (w >> 30, w >> 22 & 3);
        let vector = w >> 26 & 1 != 0;
        let here = if before { offset } else { Offset::Fixed(0) };
        if vector {
            let bytes = if kind & 2 != 0 { 16 } else { 1 << size };
            let at = self.access(n, here, bytes.max(2), back);
            if let Some(at) = at {
                self.vector(kind & 1 != 0, at, bytes.into());
            }
        } else if size == 3 && kind == 2 {
            // A prefetch says that the register is an address.
            let held = self.get(n);
            self.record(held.value, ADDRESS);
            self.row.raise(held, WHOLE);
            return Some(());
        } else {
            let width = 1 << size;
            let table = self.table_row(n, w);
            let at = self.access(n, here, width, back);
            if kind == 0 {
                self.store(t, at, width);
            }
            if back {
                let Offset::Fixed(by) = offset else {
                    return None;
                };
                self.add(n, n, by);
            }
            if kind != 0 {
                self.load(t, at, width);
                if let Some(table) = table
                    && t != 31
                {
                    self.note(t, table);
                }
            }
            return Some(());
        }
        if back {
            let Offset::Fixed(by) = offset else {
                return None;
            };
            self.add(n, n, by);
        }
        Some(())
    }

    /// Exclusive and ordered accesses, and CAS.
    fn exclusive(&mut self, w: u32) -> Option<()> {
        let (n, t) = (register(w >> 5), register(w));
        let (s, second) = (register(w >> 16), register(w >> 10));
        let (ordered, load, pair) = (w >> 23 & 1 != 0, w >> 22 & 1 != 0, w >> 21 & 1 != 0);
        let width = 1u8 << (w >> 30);
        // CASP.
        if pair && !ordered && w >> 31 == 0 {
            return None;
        }
        let at = self.access(n, Offset::Fixed(0), width, false);
        let wide = width == 8;
        if pair && ordered {
            self.take(s, wide, if wide { 0 } else { CONFLICT });
            self.store(t, at, width);
            self.give(s, Source::Unknown);
        } else if load {
            self.load(t, at, width);
            if pair {
                let next = at.and_then(|at| at.checked_add(width.into()));
                self.load(second, next, width);
            }
        } else {
            self.store(t, at, width);
            if pair {
                let next = at.and_then(|at| at.checked_add(width.into()));
                self.store(second, next, width);
            }
            if !ordered {
                self.give(s, Source::Scalar);
            }
        }
        Some(())
    }

    /// Data processing with registers alone.
    fn registers(&mut self, w: u32) -> Option<()> {
        let (n, d, m) = (register(w >> 5), register(w), register(w >> 16));
        let wide = w >> 31 != 0;
        if w >> 28 & 1 == 0 {
            return if w >> 24 & 1 == 0 {
                self.logical(w);
                Some(())
            } else {
                self.sums(w);
                Some(())
            };
        }
        match w >> 21 & 15 {
            0 => {
                self.numbers(d, &[n, m], wide);
                self.sets(w >> 29 & 1 != 0);
            }
            // CCMP and CCMN.
            2 => {
                self.take(
                    n,
                    wide,
                    if w >> 11 & 1 != 0 && m != 0 {
                        CONFLICT
                    } else {
                        0
                    },
                );
                if w >> 11 & 1 == 0 {
                    self.take(m, wide, 0);
                }
                self.compared = None;
            }
            // CSEL and its like choose between two words.
            4 => {
                self.take(n, wide, 0);
                self.take(m, wide, 0);
                self.give(
                    d,
                    if wide {
                        Source::Unknown
                    } else {
                        Source::Scalar
                    },
                );
            }
            // One operand: pointer authentication, or a count or reversal.
            6 if matches!(w, 0xdac1_a3fe | 0xdac1_a7fe | 0xdac1_83fe | 0xdac1_87fe) => {
                // Signing LR with the current PC does not redirect a return.
                self.read(LR, 0);
            }
            6 if matches!(w & 0xffff_fc1f, 0xdac1_901e | 0xdac1_941e) => {
                self.take(n, true, 0);
                self.read(LR, 0);
            }
            6 if w >> 30 & 1 != 0 && m == 1 => {
                self.take(d, true, 0);
                if w >> 10 & 63 < 8 {
                    self.take(if n == 31 { 31 } else { n }, true, 0);
                }
                self.give(d, Source::Unknown);
            }
            6 if w >> 30 & 1 != 0 => self.numbers(d, &[n], wide),
            6 => self.numbers(d, &[n, m], wide),
            kind @ 8.. => {
                // `a + n * m`. Only the addend may be an address.
                let a = register(w >> 10);
                let long = matches!(kind & 7, 1 | 5);
                self.take(n, wide && !long, CONFLICT);
                self.take(m, wide && !long, CONFLICT);
                let high = matches!(kind & 7, 2 | 6);
                let value = if a == 31 || high || !wide {
                    Source::Scalar
                } else {
                    cursor(self.get(a).value)
                };
                if !high {
                    self.take(a, wide, 0);
                }
                self.give(d, value);
            }
            _ => return None,
        }
        Some(())
    }

    /// AND, ORR, EOR and their like with a shifted register.
    fn logical(&mut self, w: u32) {
        let (n, d, m) = (register(w >> 5), register(w), register(w >> 16));
        let wide = w >> 31 != 0;
        let shift = w >> 10 & 63 != 0 || w >> 22 & 3 != 0;
        let (kind, not) = (w >> 29 & 3, w >> 21 & 1 != 0);
        if kind == 1 && !not && n == 31 && !shift {
            // MOV.
            if m == 31 {
                self.give(d, Source::Null);
            } else if !wide {
                self.low(m, 32);
                self.give(d, Source::Scalar);
            } else if d != 31 {
                self.copy(d, m);
            }
            return;
        }
        // A test for zero of one word or of two.
        let neutral = kind == 1 && !not && !shift || kind == 3 && !not && !shift && n == m;
        let fact = if neutral { 0 } else { CONFLICT };
        self.take(n, wide, fact);
        self.take(m, wide, fact);
        self.give(
            d,
            if wide && neutral {
                Source::Unknown
            } else {
                Source::Scalar
            },
        );
        self.sets(kind == 3);
    }

    /// ADD and SUB with a shifted or an extended register.
    fn sums(&mut self, w: u32) {
        let (n, d, m) = (register(w >> 5), register(w), register(w >> 16));
        let wide = w >> 31 != 0;
        let (subtracts, sets) = (w >> 30 & 1 != 0, w >> 29 & 1 != 0);
        let extended = w >> 21 & 1 != 0;
        let shift = if extended { w >> 10 & 7 } else { w >> 10 & 63 };
        self.sets(sets);
        if !wide {
            return self.numbers(d, &[n, m], false);
        }
        // The operand is the low half of a register.
        let half = extended && w >> 13 & 3 != 3;
        let left = !extended && w >> 22 & 3 == 0;
        // Only the form with an extended register names SP.
        let zero = !extended && n == 31;
        if subtracts || zero {
            // A difference and a comparison are as common on addresses.
            let neutral = !half && shift == 0 && !zero;
            let fact = if neutral { 0 } else { CONFLICT };
            let value = if half || shift != 0 {
                self.value_of(n, zero)
            } else {
                Source::Unknown
            };
            if !zero {
                self.read(n, if sets && d == 31 { fact } else { 0 });
            }
            self.take(m, !half, fact);
            if d != 31 || extended && !sets {
                self.set(d, cursor(value));
            }
            return;
        }
        let target = self.known_target(n, m, w);
        if d == 31 && !(extended && !sets) {
            self.read(n, 0);
            self.take(m, !half, 0);
        } else if half {
            let value = self.get(n).value;
            self.read(n, 0);
            self.take(m, false, CONFLICT);
            self.set(d, cursor(value));
        } else if m == 31 {
            self.add(d, n, 0);
        } else if shift != 0 && !left {
            self.read(n, 0);
            self.read(m, CONFLICT);
            self.set(d, Source::Unknown);
        } else {
            self.sum(d, n, m, shift != 0);
        }
        if let Some(target) = target {
            self.note(d, target);
        }
    }

    fn value_of(&self, reg: u8, zero: bool) -> Source {
        if zero {
            Source::Unknown
        } else {
            self.get(reg).value
        }
    }

    /// Floating-point and vector instructions: the conversions and moves
    /// that name a general register.
    fn floats(&mut self, w: u32) {
        // FCMP(E) and FCCMP(E) replace NZCV.
        self.sets(w & 0xff20_fc00 == 0x1e20_2000 || w & 0xff20_0c00 == 0x1e20_0400);
        let (n, d) = (register(w >> 5), register(w));
        let wide = w >> 31 != 0;
        let fixed = w & 0x5f20_0000 == 0x1e00_0000;
        if w & 0x5f20_fc00 == 0x1e20_0000 || fixed {
            let kind = w >> 16 & 7;
            if matches!(kind, 2 | 3) || kind == 7 && !fixed {
                self.take(n, wide, CONFLICT);
            } else {
                self.give(d, Source::Scalar);
            }
        } else if w & 0xbfe0_fc00 == 0x0e00_0c00 || w & 0xffe0_fc00 == 0x4e00_1c00 {
            // DUP and INS from a general register.
            self.take(n, w >> 16 & 15 == 8, CONFLICT);
        } else if w & 0xbfe0_ec00 == 0x0e00_2c00 {
            // SMOV and UMOV.
            self.give(d, Source::Scalar);
        }
    }

    fn sets(&mut self, flags: bool) {
        if flags {
            self.compared = None;
        }
    }

    fn value(&mut self, to: u8, value: u64) {
        self.constant(to, u32::try_from(value).unwrap_or(u32::MAX));
    }

    fn known_address(&self, reg: u8) -> Option<u64> {
        match self.known(reg)? {
            Known::Address(address) => Some(address),
            _ => None,
        }
    }

    /// Only the indexed loads whose exact row formula is known to the
    /// dispatch reader. A bound on Wm cannot constrain the high half of Xm.
    fn table_row(&self, n: u8, w: u32) -> Option<Known> {
        let table = self.known_address(n)?;
        let (size, word) = match w & 0xffe0_fc00 {
            0x3860_4800 => (1, true),  // LDRB Wt, [Xn, Wm, UXTW]
            0x3860_6800 => (1, false), // LDRB Wt, [Xn, Xm]
            0x7860_5800 => (2, true),  // LDRH Wt, [Xn, Wm, UXTW #1]
            0x7860_7800 => (2, false), // LDRH Wt, [Xn, Xm, LSL #1]
            0xb8a0_7800 => (4, false), // LDRSW Xt, [Xn, Xm, LSL #2]
            0xf860_7800 => (8, false), // LDR Xt, [Xn, Xm, LSL #3]
            _ => return None,
        };
        if !word && !self.bound?.2 {
            return None;
        }
        let rows = self.bounded(register(w >> 16))?;
        Some(Known::Row {
            table,
            rows,
            size,
            signed: size == 4,
        })
    }

    fn known_target(&self, n: u8, m: u8, w: u32) -> Option<Known> {
        let base = self.known_address(n)?;
        let Known::Row {
            table,
            rows,
            size,
            signed,
        } = self.known(m)?
        else {
            return None;
        };
        // Require the complete ADD encoding, including shift direction
        // and all six shift bits. No other extension is interchangeable.
        let shift = match (size, w & 0xffe0_fc00) {
            (1 | 2, 0x8b00_0800) => 2,
            (4, 0x8b00_0000) => 0,
            _ => return None,
        };
        Some(Known::Target(Table {
            address: table,
            rows,
            entry: Entry::Relative {
                size,
                signed,
                base,
                shift,
            },
        }))
    }

    fn known_table(&self, n: u8) -> Option<Table> {
        match self.known(n)? {
            Known::Target(table) => Some(table),
            Known::Row {
                table,
                rows,
                size: 8,
                ..
            } => Some(Table {
                address: table,
                rows,
                entry: Entry::Relative {
                    size: 8,
                    signed: false,
                    base: 0,
                    shift: 0,
                },
            }),
            _ => None,
        }
    }
}

/// The constant of a logical instruction.
fn mask(wide: bool, n: u32, last: u32, rotation: u32) -> Option<u64> {
    let length = (n << 6 | !last & 63)
        .checked_ilog2()
        .filter(|&length| length > 0)?;
    if !wide && n != 0 {
        return None;
    }
    let size = 1u32 << length;
    let (last, rotation) = (last & (size - 1), rotation & (size - 1));
    if last == size - 1 {
        return None;
    }
    let ones = (1u64 << (last + 1)) - 1;
    let every = if size == 64 {
        u64::MAX
    } else {
        (1 << size) - 1
    };
    let element = if rotation == 0 {
        ones
    } else {
        (ones >> rotation | ones << (size - rotation)) & every
    };
    let mut value = element;
    let mut filled = size;
    while filled < 64 {
        value |= value << filled;
        filled *= 2;
    }
    Some(if wide { value } else { value & 0xffff_ffff })
}
