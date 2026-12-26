//! Which addresses the ARM32 instructions of a function load from or form,
//! as far as that can be told from the instructions alone: for the layout
//! of a relocatable object, a function that reads a word whose relocation
//! was not applied, or takes the address of one, reads no linked value
//! there and is partial (`super::arm32_unapplied_relocations`).
//!
//! The tracker follows constants through the registers: a literal-pool
//! load, `adr`, a `MOVW`/`MOVT` pair, `add` and `sub` with the PC, with an
//! immediate of any encoding or with a register it knows, register copies,
//! the written-back base of a load, and a load through an address it knows
//! (an import or GOT slot holds an address in turn). A register holds a
//! small set of values ([`Values`]): an instruction under a condition
//! (an A32 condition field, a Thumb `IT` block) leaves both what was there
//! and what it writes, and the caller carries the sets over the edges of
//! the function's blocks, where the sets of the predecessors are united.
//! It reports
//!
//! - every load from an address it knows, with the width read,
//! - every address it sees formed, and every loaded word, as an address,
//! - a `MOVT` over a low half it does not know, as the 64 KiB the result
//!   lies in, and
//! - whether the function has a load it could not follow (through a
//!   register it does not know, other than the stack pointer).
//!
//! It is a conservative reading in one direction only: a register whose
//! writer is not decoded keeps its last known value, which can report an
//! address that is no longer there, never hide one this module decodes.
//! What it does not see: an address computed with a register it does not
//! know, a pointer that arrives in an argument, comes back from a call or
//! is loaded from memory the file does not hold (the stack, zero-fill),
//! and a register that held more than [`MAX_VALUES`] addresses.

/// How a function reaches an address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AddressUse {
    /// The instruction loads this many bytes from the address.
    Load,
    /// The instruction forms the address, or loads a word that is one.
    Form,
    /// The instruction (a `MOVT` over a low half that is not known) forms
    /// an address somewhere in this many bytes from the address.
    High,
}

/// The values a register is followed through at once.
pub(super) const MAX_VALUES: usize = 4;

/// What a register may hold: up to [`MAX_VALUES`] known constants, and
/// with `open` possibly a value that is not known as well.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Values {
    /// The known values, ascending; zero past `len`.
    items: [u32; MAX_VALUES],
    len: u8,
    open: bool,
    /// More values met than are kept: nothing is known, and nothing joined
    /// to it is (which ends the walk over a function's blocks).
    full: bool,
}

impl Values {
    /// Nothing is known of the register.
    pub(super) const UNKNOWN: Self = Self {
        items: [0; MAX_VALUES],
        len: 0,
        open: true,
        full: false,
    };

    const FULL: Self = Self {
        items: [0; MAX_VALUES],
        len: 0,
        open: true,
        full: true,
    };

    fn one(value: u32) -> Self {
        let mut items = [0; MAX_VALUES];
        items[0] = value;
        Self {
            items,
            len: 1,
            open: false,
            full: false,
        }
    }

    fn known(&self) -> &[u32] {
        &self.items[..usize::from(self.len)]
    }

    /// With `value` among the known ones; `None` when it does not fit.
    fn with(mut self, value: u32) -> Option<Self> {
        let len = usize::from(self.len);
        match self.items[..len].binary_search(&value) {
            Ok(_) => Some(self),
            Err(_) if len == MAX_VALUES => None,
            Err(at) => {
                self.items.copy_within(at..len, at + 1);
                self.items[at] = value;
                self.len += 1;
                Some(self)
            }
        }
    }

    /// Either of the two.
    pub(super) fn join(self, other: Self) -> Self {
        if self.full || other.full {
            return Self::FULL;
        }
        let mut joined = self;
        for &value in other.known() {
            match joined.with(value) {
                Some(with) => joined = with,
                None => return Self::FULL,
            }
        }
        joined.open |= other.open;
        joined
    }

    fn map(self, change: impl Fn(u32) -> u32) -> Self {
        let mut mapped = Self {
            len: 0,
            items: [0; MAX_VALUES],
            ..self
        };
        for &value in self.known() {
            // No more values than there were.
            mapped = mapped.with(change(value)).unwrap_or(mapped);
        }
        mapped
    }

    /// `combine` of every pair of known values; not known where either
    /// side is not, or where the pairs are more than are kept.
    fn zip(self, other: Self, combine: impl Fn(u32, u32) -> u32) -> Self {
        let mut zipped = Self {
            items: [0; MAX_VALUES],
            len: 0,
            open: self.open || other.open,
            full: false,
        };
        for &left in self.known() {
            for &right in other.known() {
                match zipped.with(combine(left, right)) {
                    Some(with) => zipped = with,
                    None => return Self::UNKNOWN,
                }
            }
        }
        zipped
    }
}

/// What the registers of a function hold at one place.
pub(super) type Registers = [Values; 16];

/// The registers of a function at its entry, or at a block nothing is
/// known to lead to.
pub(super) const UNKNOWN_REGISTERS: Registers = [Values::UNKNOWN; 16];

/// `into` with `from` joined to it; whether that changed `into`.
pub(super) fn join_registers(into: &mut Registers, from: &Registers) -> bool {
    let mut changed = false;
    for (into, from) in into.iter_mut().zip(from) {
        let joined = into.join(*from);
        changed |= joined != *into;
        *into = joined;
    }
    changed
}

/// The registers of a function whose value is a known constant, followed
/// instruction by instruction.
pub(super) struct AddressTracker<'a> {
    known: Registers,
    /// A load went through a register that is not known (the stack pointer
    /// apart).
    unfollowed: bool,
    /// The 32-bit little-endian word of the image at an address, when the
    /// address is mapped from the file.
    word_at: &'a dyn Fn(u64) -> Option<u32>,
}

impl<'a> AddressTracker<'a> {
    pub(super) fn new(word_at: &'a dyn Fn(u64) -> Option<u32>) -> Self {
        Self {
            known: UNKNOWN_REGISTERS,
            unfollowed: false,
            word_at,
        }
    }

    /// A block starts with nothing known of the registers.
    #[cfg(test)]
    pub(super) fn start_block(&mut self) {
        self.known = UNKNOWN_REGISTERS;
    }

    /// A block starts with `registers`.
    pub(super) fn enter(&mut self, registers: &Registers) {
        self.known = *registers;
    }

    /// The registers after the instructions stepped so far.
    pub(super) fn registers(&self) -> &Registers {
        &self.known
    }

    /// Whether a load stepped so far went through a register that is not
    /// known; `forget` starts the question anew.
    pub(super) fn has_unfollowed_load(&self) -> bool {
        self.unfollowed
    }

    pub(super) fn forget_unfollowed_loads(&mut self) {
        self.unfollowed = false;
    }

    fn set(&mut self, register: u32, value: Values) {
        if register < 15 {
            self.known[register as usize] = value;
        }
    }

    fn clobber_call(&mut self) {
        for register in [0, 1, 2, 3, 12, 14] {
            self.known[register] = Values::UNKNOWN;
        }
    }

    fn clobber_list(&mut self, list: u32) {
        for register in 0..15 {
            if list & (1 << register) != 0 {
                self.known[register] = Values::UNKNOWN;
            }
        }
    }

    /// A load of `width` bytes from `address` into `target` (`None`: no
    /// core register takes the value). `stack`: the base is the stack
    /// pointer, whose loads read no data of the image.
    fn load(
        &mut self,
        address: Values,
        width: u64,
        target: Option<u32>,
        stack: bool,
        uses: &mut dyn FnMut(u64, u64, AddressUse),
    ) {
        if address.open && !stack {
            self.unfollowed = true;
        }
        let mut loaded = Values {
            len: 0,
            items: [0; MAX_VALUES],
            ..address
        };
        for &address in address.known() {
            uses(u64::from(address), width, AddressUse::Load);
            let word = (width == 4)
                .then(|| (self.word_at)(u64::from(address)))
                .flatten();
            match word {
                Some(word) => {
                    uses(u64::from(word), 1, AddressUse::Form);
                    loaded = loaded.with(word).unwrap_or(loaded);
                }
                None => loaded.open = true,
            }
        }
        if let Some(target) = target {
            self.set(target, loaded);
        }
    }

    fn form(&mut self, register: u32, value: Values, uses: &mut dyn FnMut(u64, u64, AddressUse)) {
        for &value in value.known() {
            uses(u64::from(value), 1, AddressUse::Form);
        }
        self.set(register, value);
    }

    /// `MOVT`: the upper half of `register` is `high`.
    fn form_high(&mut self, register: u32, high: u32, uses: &mut dyn FnMut(u64, u64, AddressUse)) {
        let low = self.known[register as usize & 15];
        if low.open {
            uses(u64::from(high) << 16, 0x1_0000, AddressUse::High);
        }
        self.form(register, low.map(|low| low & 0xffff | high << 16), uses);
    }

    /// The instruction `bytes` at `address`: report what it loads and
    /// forms, and follow what it writes. `in_it_block`: a Thumb
    /// instruction that an `IT` puts under a condition (an A32 instruction
    /// carries its own).
    pub(super) fn step(
        &mut self,
        bytes: &[u8],
        address: u64,
        thumb: bool,
        in_it_block: bool,
        uses: &mut dyn FnMut(u64, u64, AddressUse),
    ) {
        let Ok(address) = u32::try_from(address) else {
            return;
        };
        let half = |at: usize| match (bytes.get(at), bytes.get(at + 1)) {
            (Some(&low), Some(&high)) => Some(u32::from(u16::from_le_bytes([low, high]))),
            _ => None,
        };
        let before = self.known;
        let conditional = match (thumb, bytes.len()) {
            (false, 4) => match (half(0), half(2)) {
                (Some(low), Some(high)) => {
                    let word = low | high << 16;
                    self.step_a32(word, address, uses);
                    word >> 28 < 0xe
                }
                _ => false,
            },
            (true, 2) => {
                if let Some(first) = half(0) {
                    self.step_t16(first, address, uses);
                }
                in_it_block
            }
            (true, 4) => {
                if let (Some(first), Some(second)) = (half(0), half(2)) {
                    self.step_t32(first, second, address, uses);
                }
                in_it_block
            }
            _ => false,
        };
        // An instruction that may not run leaves what was there as well.
        if conditional {
            let mut either = before;
            join_registers(&mut either, &self.known);
            self.known = either;
        }
    }

    fn step_a32(&mut self, word: u32, address: u32, uses: &mut dyn FnMut(u64, u64, AddressUse)) {
        if word >> 28 == 0xf {
            // Unconditional space: `blx <label>` is the one call.
            if word & 0x0e00_0000 == 0x0a00_0000 {
                self.clobber_call();
            }
            return;
        }
        let pc = address.wrapping_add(8);
        let register = |tracker: &Self, number: u32| {
            if number == 15 {
                Values::one(pc)
            } else {
                tracker.known[number as usize]
            }
        };
        let displaced = |base: Values, up: bool, offset: Values| {
            base.zip(offset, |base, offset| {
                if up {
                    base.wrapping_add(offset)
                } else {
                    base.wrapping_sub(offset)
                }
            })
        };
        // A register operand: as it is, or shifted left by a constant.
        let shifted = |tracker: &Self| {
            if word & 0x0000_0070 == 0 {
                let shift = (word >> 7) & 0x1f;
                register(tracker, word & 0xf).map(|value| value << shift)
            } else {
                Values::UNKNOWN
            }
        };
        let rn = (word >> 16) & 0xf;
        let rd = (word >> 12) & 0xf;
        let (pre, up, writeback) = (
            word & (1 << 24) != 0,
            word & (1 << 23) != 0,
            word & (1 << 21) != 0,
        );
        // ldr, ldrb: immediate and register offset.
        if word & 0x0c10_0000 == 0x0410_0000 {
            let offset = if word & (1 << 25) == 0 {
                Values::one(word & 0xfff)
            } else {
                shifted(self)
            };
            let base = register(self, rn);
            let moved = displaced(base, up, offset);
            let from = if pre { moved } else { base };
            let width = if word & (1 << 22) != 0 { 1 } else { 4 };
            if !pre || writeback {
                self.set(rn, moved);
            }
            self.load(from, width, Some(rd), rn == 13, uses);
            return;
        }
        // ldrh, ldrsb, ldrsh, ldrd (and the stores of their space).
        if word & 0x0e00_0090 == 0x0000_0090 && word & 0x60 != 0 {
            let load = word & (1 << 20) != 0;
            let kind = (word >> 5) & 3;
            let width = match (load, kind) {
                (true, 2) => 1,
                (true, _) => 2,
                (false, 2) => 8,
                (false, _) => 0,
            };
            let offset = if word & (1 << 22) != 0 {
                Values::one((word >> 4) & 0xf0 | word & 0xf)
            } else {
                register(self, word & 0xf)
            };
            let base = register(self, rn);
            let moved = displaced(base, up, offset);
            let from = if pre { moved } else { base };
            if !pre || writeback {
                self.set(rn, moved);
            }
            if width != 0 {
                self.load(from, width, Some(rd), rn == 13, uses);
                if width == 8 {
                    self.set(rd + 1, Values::UNKNOWN);
                }
            }
            return;
        }
        // vldr.
        if word & 0x0f30_0e00 == 0x0d10_0a00 {
            let offset = Values::one((word & 0xff) * 4);
            let from = displaced(register(self, rn), up, offset);
            let width = if word & (1 << 8) != 0 { 8 } else { 4 };
            self.load(from, width, None, rn == 13, uses);
            return;
        }
        // ldm (pop).
        if word & 0x0e10_0000 == 0x0810_0000 {
            self.clobber_list(word & 0xffff);
            if writeback {
                self.set(rn, Values::UNKNOWN);
            }
            return;
        }
        // bl.
        if word & 0x0f00_0000 == 0x0b00_0000 {
            self.clobber_call();
            return;
        }
        if word & 0x0c00_0000 != 0 {
            return;
        }
        // movw, movt.
        let wide = (word >> 4) & 0xf000 | word & 0xfff;
        match word & 0x0ff0_0000 {
            0x0300_0000 => return self.form(rd, Values::one(wide), uses),
            0x0340_0000 => return self.form_high(rd, wide, uses),
            _ => {}
        }
        // blx <register>, bx and the rest of the miscellaneous space.
        if word & 0x0190_0000 == 0x0100_0000 {
            if word & 0x0fff_fff0 == 0x012f_ff30 {
                self.clobber_call();
            }
            return;
        }
        // Multiplies write the register of bits 19:16.
        if word & 0x0e00_00f0 == 0x0000_0090 {
            self.set(rn, Values::UNKNOWN);
            return;
        }
        let operand = if word & (1 << 25) != 0 {
            Values::one((word & 0xff).rotate_right(2 * ((word >> 8) & 0xf)))
        } else {
            shifted(self)
        };
        let opcode = (word >> 21) & 0xf;
        match opcode {
            // add, sub: an address with an offset is an address.
            4 | 2 => {
                let value = displaced(register(self, rn), opcode == 4, operand);
                self.form(rd, value, uses);
            }
            // mov: a copy or a constant, formed where it was made.
            13 => self.set(rd, operand),
            // tst, teq, cmp, cmn write flags only.
            8..=11 => {}
            _ => self.set(rd, Values::UNKNOWN),
        }
    }

    fn step_t16(&mut self, first: u32, address: u32, uses: &mut dyn FnMut(u64, u64, AddressUse)) {
        let pc = address.wrapping_add(4);
        let aligned = pc & !3;
        let low = |shift: u32| (first >> shift) & 7;
        let sum = |a: Values, b: Values| a.zip(b, u32::wrapping_add);
        match first >> 11 {
            // lsls, lsrs, asrs with an immediate; `lsls rd, rm, #0` copies.
            0..=2 => {
                let value = if first & 0xffc0 == 0 {
                    self.known[low(3) as usize]
                } else {
                    Values::UNKNOWN
                };
                self.set(low(0), value);
            }
            // adds, subs: register and 3-bit immediate.
            3 => {
                let operand = if first & 0x0400 != 0 {
                    Values::one(low(6))
                } else {
                    self.known[low(6) as usize]
                };
                let base = self.known[low(3) as usize];
                let value = if first & 0x0200 == 0 {
                    sum(base, operand)
                } else {
                    sum(base, operand.map(u32::wrapping_neg))
                };
                self.form(low(0), value, uses);
            }
            // movs rd, #imm8.
            4 => self.set(low(8), Values::one(first & 0xff)),
            // cmp rn, #imm8.
            5 => {}
            // adds, subs rdn, #imm8.
            6 | 7 => {
                let operand = first & 0xff;
                let operand = if first >> 11 == 6 {
                    operand
                } else {
                    operand.wrapping_neg()
                };
                let value = sum(self.known[low(8) as usize], Values::one(operand));
                self.form(low(8), value, uses);
            }
            8 => {
                if first & 0x0400 == 0 {
                    // Register operations on low registers: tst, cmp, cmn
                    // write flags only.
                    if !matches!((first >> 6) & 0xf, 8 | 10 | 11) {
                        self.set(low(0), Values::UNKNOWN);
                    }
                    return;
                }
                let rm = (first >> 3) & 0xf;
                let rdn = (first >> 4) & 8 | low(0);
                let register = |tracker: &Self, number: u32| {
                    if number == 15 {
                        Values::one(pc)
                    } else {
                        tracker.known[number as usize]
                    }
                };
                match (first >> 8) & 3 {
                    // add rdn, rm: with the PC, the base of position-
                    // independent data.
                    0 => {
                        let value = sum(register(self, rdn), register(self, rm));
                        self.form(rdn, value, uses);
                    }
                    // cmp.
                    1 => {}
                    // mov rd, rm.
                    2 => {
                        let value = register(self, rm);
                        self.set(rdn, value);
                    }
                    // bx, blx.
                    _ => {
                        if first & 0x80 != 0 {
                            self.clobber_call();
                        }
                    }
                }
            }
            // ldr rt, <literal>.
            9 => {
                let from = aligned.wrapping_add((first & 0xff) * 4);
                self.load(Values::one(from), 4, Some(low(8)), false, uses);
            }
            // Loads and stores with a register offset.
            10 | 11 => {
                let from = sum(self.known[low(3) as usize], self.known[low(6) as usize]);
                match (first >> 9) & 7 {
                    3 | 6 => self.load(from, 1, Some(low(0)), false, uses),
                    4 => self.load(from, 4, Some(low(0)), false, uses),
                    5 | 7 => self.load(from, 2, Some(low(0)), false, uses),
                    _ => {}
                }
            }
            // ldr, ldrb, ldrh with a 5-bit offset (13, 15, 17); their
            // stores (12, 14, 16) write memory only.
            13 | 15 | 17 => {
                let (width, scale) = match first >> 11 {
                    13 => (4, 4),
                    15 => (1, 1),
                    _ => (2, 2),
                };
                let offset = ((first >> 6) & 0x1f) * scale;
                let from = sum(self.known[low(3) as usize], Values::one(offset));
                self.load(from, width, Some(low(0)), false, uses);
            }
            // ldr rt, [sp, #imm8].
            19 => self.set(low(8), Values::UNKNOWN),
            // adr.
            20 => {
                let value = aligned.wrapping_add((first & 0xff) * 4);
                self.form(low(8), Values::one(value), uses);
            }
            // add rd, sp, #imm8.
            21 => self.set(low(8), Values::UNKNOWN),
            // The miscellaneous space: pop writes its list, the extends
            // and reverses a low register.
            22 | 23 => {
                if first & 0xfe00 == 0xbc00 {
                    self.clobber_list(first & 0xff);
                } else if first & 0xff00 == 0xb200 || first & 0xff00 == 0xba00 {
                    self.set(low(0), Values::UNKNOWN);
                }
            }
            // ldm.
            25 => self.clobber_list(first & 0xff),
            _ => {}
        }
    }

    fn step_t32(
        &mut self,
        first: u32,
        second: u32,
        address: u32,
        uses: &mut dyn FnMut(u64, u64, AddressUse),
    ) {
        let aligned = address.wrapping_add(4) & !3;
        let rn = first & 0xf;
        let rt = second >> 12;
        let rd = (second >> 8) & 0xf;
        let register = |tracker: &Self, number: u32| {
            if number == 15 {
                Values::one(aligned)
            } else {
                tracker.known[number as usize]
            }
        };
        let displaced = |base: Values, up: bool, offset: u32| {
            base.map(|base| {
                if up {
                    base.wrapping_add(offset)
                } else {
                    base.wrapping_sub(offset)
                }
            })
        };
        // ldr, ldrb, ldrh, ldrsb, ldrsh: literal, 12-bit and 8-bit offsets
        // and a register offset.
        if first & 0xfe10 == 0xf810 {
            let size = (first >> 5) & 3;
            if size == 3 {
                return;
            }
            let base = register(self, rn);
            let from = if rn == 15 {
                displaced(base, first & 0x80 != 0, second & 0xfff)
            } else if first & 0x80 != 0 {
                displaced(base, true, second & 0xfff)
            } else if second & 0x0800 != 0 {
                let moved = displaced(base, second & 0x0200 != 0, second & 0xff);
                if second & 0x0100 != 0 {
                    self.set(rn, moved);
                }
                if second & 0x0400 != 0 { moved } else { base }
            } else if second & 0x0fc0 == 0 {
                let index = self.known[(second & 0xf) as usize & 15];
                let shift = (second >> 4) & 3;
                base.zip(index, |base, index| base.wrapping_add(index << shift))
            } else {
                Values::UNKNOWN
            };
            // A byte or halfword "load" of the PC is a preload hint.
            if rt == 15 && size != 2 {
                return;
            }
            self.load(from, 1 << size, Some(rt), rn == 13, uses);
            return;
        }
        // ldrd (the forms without an index are tbb, tbh and the
        // exclusives).
        if first & 0xfe50 == 0xe850 && first & 0x0120 != 0 {
            let base = register(self, rn);
            let moved = displaced(base, first & 0x80 != 0, (second & 0xff) * 4);
            let from = if first & 0x0100 != 0 { moved } else { base };
            if first & 0x20 != 0 {
                self.set(rn, moved);
            }
            self.load(from, 8, Some(rt), rn == 13, uses);
            self.set(rd, Values::UNKNOWN);
            return;
        }
        // vldr.
        if first & 0xff30 == 0xed10 && second & 0x0e00 == 0x0a00 {
            let from = displaced(register(self, rn), first & 0x80 != 0, (second & 0xff) * 4);
            let width = if second & 0x0100 != 0 { 8 } else { 4 };
            self.load(from, width, None, rn == 13, uses);
            return;
        }
        // pop.w, ldm.
        if first & 0xffd0 == 0xe890 || first & 0xffd0 == 0xe910 {
            self.clobber_list(second & 0xffff);
            if first & 0x20 != 0 {
                self.set(rn, Values::UNKNOWN);
            }
            return;
        }
        if first & 0xf800 == 0xf000 && second & 0x8000 != 0 {
            // bl, blx; the other branches write nothing.
            if second & 0x4000 != 0 {
                self.clobber_call();
            }
            return;
        }
        if first & 0xf800 == 0xf000 {
            let imm12 = (first & 0x0400) << 1 | (second >> 4) & 0x700 | second & 0xff;
            let wide = rn << 12 | imm12;
            match first & 0xfbf0 {
                // addw, subw: `adr.w` when the base is the PC.
                0xf200 => {
                    let value = displaced(register(self, rn), true, imm12);
                    return self.form(rd, value, uses);
                }
                0xf2a0 => {
                    let value = displaced(register(self, rn), false, imm12);
                    return self.form(rd, value, uses);
                }
                0xf240 => return self.form(rd, Values::one(wide), uses),
                0xf2c0 => return self.form_high(rd, wide, uses),
                _ => {}
            }
            // The operations with a modified immediate (bit 9 of the first
            // half clear); the flag-setting bit changes no result.
            let modified = (first & 0x0200 == 0).then(|| thumb_expand_imm(imm12));
            match (modified, first & 0xfbe0) {
                // add.w, sub.w (`cmn`, `cmp` when they write no register:
                // `set` keeps none for register 15).
                (Some(immediate), 0xf100) => {
                    let value = displaced(self.known[rn as usize], true, immediate);
                    self.form(rd, value, uses);
                }
                (Some(immediate), 0xf1a0) => {
                    let value = displaced(self.known[rn as usize], false, immediate);
                    self.form(rd, value, uses);
                }
                // mov.w rd, #immediate.
                (Some(immediate), 0xf040) if rn == 15 => self.set(rd, Values::one(immediate)),
                // The other immediate operations: the tests of each
                // (`rd` 15 with the flags set) write no register.
                _ => self.set(rd, Values::UNKNOWN),
            }
            return;
        }
        // Register operations.
        if first & 0xfe00 == 0xea00 {
            // The operand register as it is, or shifted left by a constant.
            let operand = if second & 0x8030 == 0 {
                let shift = (second >> 10) & 0x1c | (second >> 6) & 3;
                self.known[(second & 0xf) as usize & 15].map(|value| value << shift)
            } else {
                Values::UNKNOWN
            };
            match first & 0xffe0 {
                // add, sub rd, rn, rm (`cmn`, `cmp` write no register).
                0xeb00 | 0xeba0 => {
                    let up = first & 0xffe0 == 0xeb00;
                    let value = self.known[rn as usize].zip(operand, |base, operand| {
                        if up {
                            base.wrapping_add(operand)
                        } else {
                            base.wrapping_sub(operand)
                        }
                    });
                    self.form(rd, value, uses);
                }
                // mov rd, rm.
                0xea40 if rn == 15 && second & 0x70f0 == 0 => self.set(rd, operand),
                _ => self.set(rd, Values::UNKNOWN),
            }
            return;
        }
        // Shifts, extends and the other register data operations, the
        // multiplies and divides: the register of bits 11:8.
        if first & 0xff00 == 0xfa00 || first & 0xff80 == 0xfb00 || first & 0xff80 == 0xfb80 {
            self.set(rd, Values::UNKNOWN);
        }
    }
}

/// `ThumbExpandImm` of the 12 bits `i:imm3:imm8` of a T32 data operation.
fn thumb_expand_imm(imm12: u32) -> u32 {
    let byte = imm12 & 0xff;
    if imm12 & 0xc00 == 0 {
        match (imm12 >> 8) & 3 {
            0 => byte,
            1 => byte << 16 | byte,
            2 => byte << 24 | byte << 8,
            _ => byte << 24 | byte << 16 | byte << 8 | byte,
        }
    } else {
        (0x80 | byte & 0x7f).rotate_right(imm12 >> 7)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// (address, bytes, use) of what a run of instructions loads and forms,
    /// with `words` as the image.
    fn run(
        thumb: bool,
        start: u32,
        code: &[&[u8]],
        words: &[(u32, u32)],
    ) -> Vec<(u64, u64, AddressUse)> {
        let word_at = |address: u64| {
            words
                .iter()
                .find(|&&(at, _)| u64::from(at) == address)
                .map(|&(_, value)| value)
        };
        let mut tracker = AddressTracker::new(&word_at);
        tracker.start_block();
        let mut found = Vec::new();
        let mut address = u64::from(start);
        for bytes in code {
            tracker.step(bytes, address, thumb, false, &mut |at, width, how| {
                found.push((at, width, how));
            });
            address += bytes.len() as u64;
        }
        found
    }

    fn a32(words: &[u32]) -> Vec<Vec<u8>> {
        words
            .iter()
            .map(|word| word.to_le_bytes().to_vec())
            .collect()
    }

    fn halves(halves: &[u16]) -> Vec<u8> {
        halves.iter().flat_map(|half| half.to_le_bytes()).collect()
    }

    fn slices(code: &[Vec<u8>]) -> Vec<&[u8]> {
        code.iter().map(Vec::as_slice).collect()
    }

    use AddressUse::{Form, High, Load};

    #[test]
    fn a32_literal_loads_of_every_width_are_seen() {
        // ldr r0, [pc, #8]; ldrb r1, [pc, #-4]; ldrh r2, [pc, #0x14];
        // ldrsb r2, [pc, #4]; ldrd r2, [pc, #0x10]; vldr d0, [pc, #8];
        // vldr s0, [pc, #-8].
        let code = a32(&[
            0xe59f_0008,
            0xe55f_1004,
            0xe1df_21b4,
            0xe1df_20d4,
            0xe1cf_21d0,
            0xed9f_0b02,
            0xed1f_0a02,
        ]);
        assert_eq!(
            run(false, 0x1_0000, &slices(&code), &[]),
            [
                (0x1_0010, 4, Load),
                (0x1_0008, 1, Load),
                (0x1_0024, 2, Load),
                (0x1_0018, 1, Load),
                (0x1_0028, 8, Load),
                (0x1_0024, 8, Load),
                (0x1_0018, 4, Load),
            ]
        );
    }

    #[test]
    fn a32_addresses_are_followed_to_their_loads() {
        // adr r1, +0x10; ldr r0, [r1]; ldr r0, [r1, #4]
        let code = a32(&[0xe28f_1008, 0xe591_0000, 0xe591_0004]);
        assert_eq!(
            run(false, 0x1_0000, &slices(&code), &[]),
            [
                (0x1_0010, 1, Form),
                (0x1_0010, 4, Load),
                (0x1_0014, 4, Load)
            ]
        );
        // movw r1, #0x1234; movt r1, #2; mov r4, r1; ldrb r0, [r4, #1]
        let code = a32(&[0xe301_1234, 0xe340_1002, 0xe1a0_4001, 0xe5d4_0001]);
        assert_eq!(
            run(false, 0x1_0000, &slices(&code), &[]),
            [(0x1234, 1, Form), (0x2_1234, 1, Form), (0x2_1235, 1, Load)]
        );
        // ldr r3, [pc, #4]; add r3, pc, r3; ldr r0, [r3]: the literal is an
        // offset from the `add`, and the word there is an address in turn.
        let code = a32(&[0xe59f_3004, 0xe08f_3003, 0xe593_0000]);
        assert_eq!(
            run(
                false,
                0x1_0000,
                &slices(&code),
                &[(0x1_000c, 0x1000), (0x1_100c, 0x2_0000)]
            ),
            [
                (0x1_000c, 4, Load),
                (0x1000, 1, Form),
                (0x1_100c, 1, Form),
                (0x1_100c, 4, Load),
                (0x2_0000, 1, Form),
            ]
        );
        // ldr r3, [pc, #0]; ldr r3, [pc, r3]
        let code = a32(&[0xe59f_3000, 0xe79f_3003]);
        assert_eq!(
            run(false, 0x1_0000, &slices(&code), &[(0x1_0008, 0x40)]),
            [(0x1_0008, 4, Load), (0x40, 1, Form), (0x1_004c, 4, Load)]
        );
    }

    #[test]
    fn a32_writes_that_are_not_followed_forget_the_register() {
        // adr r1, +0x10; bl; ldr r0, [r1]: r1 does not survive the call.
        let code = a32(&[0xe28f_1008, 0xeb00_0000, 0xe591_0000]);
        assert_eq!(
            run(false, 0x1_0000, &slices(&code), &[]),
            [(0x1_0010, 1, Form)]
        );
        // adr r4, +0x10; eor r4, r4, r0; ldr r0, [r4]
        let code = a32(&[0xe28f_4008, 0xe024_4000, 0xe594_0000]);
        assert_eq!(
            run(false, 0x1_0000, &slices(&code), &[]),
            [(0x1_0010, 1, Form)]
        );
        // adr r4, +0x10; cmp r4, #0; str r0, [r4]; ldr r0, [r4]: neither a
        // compare nor a store writes the register.
        let code = a32(&[0xe28f_4008, 0xe354_0000, 0xe584_0000, 0xe594_0000]);
        assert_eq!(
            run(false, 0x1_0000, &slices(&code), &[]),
            [(0x1_0010, 1, Form), (0x1_0010, 4, Load)]
        );
    }

    #[test]
    fn thumb_literal_loads_and_addresses_are_seen() {
        // At 0x10002 (not word-aligned): ldr r0, [pc, #4]; adr r1, 8;
        // ldr r2, [r1, #4]; ldrb r2, [r1, #3]; ldrh r2, [r1, #2].
        let code = [
            halves(&[0x4801]),
            halves(&[0xa102]),
            halves(&[0x684a]),
            halves(&[0x78ca]),
            halves(&[0x884a]),
        ];
        assert_eq!(
            run(true, 0x1_0002, &slices(&code), &[]),
            [
                (0x1_0008, 4, Load),
                (0x1_0010, 1, Form),
                (0x1_0014, 4, Load),
                (0x1_0013, 1, Load),
                (0x1_0012, 2, Load),
            ]
        );
        // ldr.w r0, [pc, #-8]; ldrb.w r1, [pc, #4]; ldrsh.w r1, [pc, #4];
        // ldrd r0, r1, [pc, #8]; vldr d0, [pc, #-8]; adr.w r3, +0x20;
        // ldr.w r0, [r3, #0x10]
        let code = [
            halves(&[0xf85f, 0x0008]),
            halves(&[0xf89f, 0x1004]),
            halves(&[0xf9bf, 0x1004]),
            halves(&[0xe9df, 0x0102]),
            halves(&[0xed1f, 0x0b02]),
            halves(&[0xf20f, 0x0320]),
            halves(&[0xf8d3, 0x0010]),
        ];
        assert_eq!(
            run(true, 0x1_0000, &slices(&code), &[]),
            [
                (0x0_fffc, 4, Load),
                (0x1_000c, 1, Load),
                (0x1_0010, 2, Load),
                (0x1_0018, 8, Load),
                (0x1_000c, 8, Load),
                (0x1_0038, 1, Form),
                (0x1_0048, 4, Load),
            ]
        );
        // movw r1, #0x1234; movt r1, #2; mov r4, r1; ldr r0, [r4]
        let code = [
            halves(&[0xf241, 0x2134]),
            halves(&[0xf2c0, 0x0102]),
            halves(&[0x460c]),
            halves(&[0x6820]),
        ];
        assert_eq!(
            run(true, 0x1_0000, &slices(&code), &[]),
            [(0x1234, 1, Form), (0x2_1234, 1, Form), (0x2_1234, 4, Load)]
        );
        // ldr r3, [pc, #4]; add r3, pc; ldr r0, [r3]
        let code = [halves(&[0x4b01]), halves(&[0x447b]), halves(&[0x6818])];
        assert_eq!(
            run(true, 0x1_0000, &slices(&code), &[(0x1_0008, 0x100)]),
            [
                (0x1_0008, 4, Load),
                (0x100, 1, Form),
                (0x1_0106, 1, Form),
                (0x1_0106, 4, Load),
            ]
        );
    }

    #[test]
    fn thumb_table_branches_and_stores_are_not_loads() {
        // tbb [pc, r0]; strd r0, r1, [pc, #8] (unpredictable, a store);
        // str r0, [r1]; pld [pc, #4]
        let code = [
            halves(&[0xe8df, 0xf000]),
            halves(&[0xe9cf, 0x0102]),
            halves(&[0x6008]),
            halves(&[0xf89f, 0xf004]),
        ];
        assert_eq!(run(true, 0x1_0000, &slices(&code), &[]), []);
    }

    #[test]
    fn thumb_wide_additions_and_subtractions_are_followed() {
        // adr r3, +8; add.w r3, r3, #0x30; ldr r0, [r3];
        // sub.w r3, r3, #0x10; movs r2, #4; sub.w r3, r3, r2;
        // ldrb r0, [r3, #1]; mov.w r4, #0x10000; ldr r0, [r4, #4];
        // add.w r5, r4, r2, lsl #2; ldr r0, [r5]
        let code = [
            halves(&[0xa302]),
            halves(&[0xf103, 0x0330]),
            halves(&[0x6818]),
            halves(&[0xf1a3, 0x0310]),
            halves(&[0x2204]),
            halves(&[0xeba3, 0x0302]),
            halves(&[0x7858]),
            halves(&[0xf44f, 0x3480]),
            halves(&[0x6860]),
            halves(&[0xeb04, 0x0582]),
            halves(&[0x6828]),
        ];
        assert_eq!(
            run(true, 0x1_0000, &slices(&code), &[]),
            [
                (0x1_000c, 1, Form),
                (0x1_003c, 1, Form),
                (0x1_003c, 4, Load),
                (0x1_002c, 1, Form),
                (0x1_0028, 1, Form),
                (0x1_0029, 1, Load),
                (0x1_0004, 4, Load),
                (0x1_0010, 1, Form),
                (0x1_0010, 4, Load),
            ]
        );
        for (imm12, value) in [
            (0x0ab, 0xab),
            (0x1ab, 0x00ab_00ab),
            (0x2ab, 0xab00_ab00),
            (0x3ab, 0xabab_abab),
            (0x4ff, 0x7f80_0000),
            (0xb80, 0x1_0000),
            (0xfff, 0x1fe),
        ] {
            assert_eq!(thumb_expand_imm(imm12), value, "{imm12:#x}");
        }
    }

    #[test]
    fn a_conditional_write_leaves_both_values() {
        // adr r1, +0x10; movne r1, #0x1000; ldr r0, [r1]; addne r1, r1, #4;
        // ldrb r0, [r1]
        let code = a32(&[
            0xe28f_1008,
            0x13a0_1a01,
            0xe591_0000,
            0x1281_1004,
            0xe5d1_0000,
        ]);
        assert_eq!(
            run(false, 0x1_0000, &slices(&code), &[]),
            [
                (0x1_0010, 1, Form),
                (0x1000, 4, Load),
                (0x1_0010, 4, Load),
                (0x1004, 1, Form),
                (0x1_0014, 1, Form),
                (0x1000, 1, Load),
                (0x1004, 1, Load),
                (0x1_0010, 1, Load),
                (0x1_0014, 1, Load),
            ]
        );
        // Thumb: adr r3, +8; (it ne) movne r3, #0; ldr r0, [r3, #4]: the
        // write under the `IT` may not happen. A conditional write of a
        // value that is not known keeps the address as well.
        let word_at = |_: u64| None;
        for write in [0x2300u16, 0x4043] {
            let mut tracker = AddressTracker::new(&word_at);
            let mut found = Vec::new();
            let mut uses = |at, width, how| found.push((at, width, how));
            tracker.step(&halves(&[0xa302]), 0x1_0000, true, false, &mut uses);
            tracker.step(&halves(&[write]), 0x1_0002, true, true, &mut uses);
            tracker.step(&halves(&[0x6858]), 0x1_0004, true, false, &mut uses);
            let mut expected = vec![(0x1_000c, 1, Form)];
            if write == 0x2300 {
                expected.push((4, 4, Load));
            }
            expected.push((0x1_0010, 4, Load));
            assert_eq!(found, expected, "{write:#x}");
            // With the unknown value, the load is one that is not followed.
            assert_eq!(tracker.has_unfollowed_load(), write != 0x2300);
        }
    }

    #[test]
    fn a_movt_over_an_unknown_low_half_names_its_range() {
        // movt r1, #2; ldr r0, [r1]
        let code = a32(&[0xe340_1002, 0xe591_0000]);
        assert_eq!(
            run(false, 0x1_0000, &slices(&code), &[]),
            [(0x2_0000, 0x1_0000, High)]
        );
        let code = [halves(&[0xf2c0, 0x0102]), halves(&[0x6808])];
        assert_eq!(
            run(true, 0x1_0000, &slices(&code), &[]),
            [(0x2_0000, 0x1_0000, High)]
        );
    }

    #[test]
    fn loads_through_unknown_registers_are_counted_but_for_the_stack() {
        let word_at = |_: u64| None;
        // ldr r0, [sp, #4]; ldr.w r0, [sp, #4]; ldr r0, [sp, #4] (T16):
        // none reads data of the image.
        let mut tracker = AddressTracker::new(&word_at);
        tracker.step(
            &0xe59d_0004u32.to_le_bytes(),
            0x1_0000,
            false,
            false,
            &mut |_, _, _| {},
        );
        tracker.step(
            &halves(&[0xf8dd, 0x0004]),
            0x1_0000,
            true,
            false,
            &mut |_, _, _| {},
        );
        tracker.step(&halves(&[0x9801]), 0x1_0000, true, false, &mut |_, _, _| {});
        assert!(!tracker.has_unfollowed_load());
        // ldr r0, [r1]
        tracker.step(
            &0xe591_0000u32.to_le_bytes(),
            0x1_0000,
            false,
            false,
            &mut |_, _, _| {},
        );
        assert!(tracker.has_unfollowed_load());
        tracker.forget_unfollowed_loads();
        assert!(!tracker.has_unfollowed_load());
        // A load through a register a call may have changed.
        tracker.step(&halves(&[0x6808]), 0x1_0000, true, false, &mut |_, _, _| {});
        assert!(tracker.has_unfollowed_load());
    }

    #[test]
    fn joined_registers_hold_either_value_up_to_the_bound() {
        let mut joined = Values::one(8);
        for value in [4, 8, 12, 16] {
            joined = joined.join(Values::one(value));
        }
        assert_eq!(joined.known(), [4, 8, 12, 16]);
        assert!(!joined.open);
        // A value that is not known joins the known ones.
        let open = joined.join(Values::UNKNOWN);
        assert_eq!(open.known(), [4, 8, 12, 16]);
        assert!(open.open && !open.full);
        // One more than are kept: nothing is known, and it stays so.
        let full = joined.join(Values::one(20));
        assert!(full.full && full.open && full.known().is_empty());
        assert_eq!(full.join(Values::one(4)), full);
        assert_eq!(Values::one(4).join(full), full);
        // A walk over blocks ends: joining what is already there changes
        // nothing.
        let mut registers = UNKNOWN_REGISTERS;
        let mut other = UNKNOWN_REGISTERS;
        other[3] = Values::one(0x1_0000);
        assert!(join_registers(&mut registers, &other));
        assert!(!join_registers(&mut registers, &other));
        assert_eq!(registers[3].known(), [0x1_0000]);
        assert!(registers[3].open);
    }

    /// The reason a graph is partial and the warning that says how a
    /// one-function request prints its returns both survive a graph that
    /// already has every warning it keeps, each in its own place.
    #[test]
    fn the_reason_and_the_returns_warning_are_both_kept() {
        use super::super::{
            BARE_RETURNS_WARNING, MAX_WARNINGS, push_kept, push_reason, push_warning,
        };
        let reason = || "unapplied relocations: one".to_owned();
        for already in [
            0,
            1,
            MAX_WARNINGS - 2,
            MAX_WARNINGS - 1,
            MAX_WARNINGS,
            MAX_WARNINGS + 50,
        ] {
            for with_reason in [false, true] {
                let mut warnings = Vec::new();
                for index in 0..already {
                    push_warning(&mut warnings, format!("warning {index}"));
                }
                if with_reason {
                    push_reason(&mut warnings, reason());
                }
                push_kept(&mut warnings, BARE_RETURNS_WARNING.to_owned());
                let count = |text: &str| warnings.iter().filter(|w| *w == text).count();
                assert_eq!(count(BARE_RETURNS_WARNING), 1, "{already} {with_reason}");
                assert_eq!(count(&reason()), usize::from(with_reason), "{already}");
                assert!(warnings.len() <= MAX_WARNINGS + 1, "{already}");
                let kept = already + usize::from(with_reason);
                if kept < MAX_WARNINGS {
                    assert_eq!(warnings.len(), kept + 1);
                    assert_eq!(warnings.last().unwrap(), BARE_RETURNS_WARNING);
                } else if with_reason {
                    // The reason has the last place kept.
                    assert_eq!(warnings[MAX_WARNINGS - 1], reason());
                    assert_eq!(warnings[MAX_WARNINGS - 2], BARE_RETURNS_WARNING);
                } else {
                    assert_eq!(warnings[MAX_WARNINGS - 1], BARE_RETURNS_WARNING);
                }
            }
        }
    }

    /// The reason a graph is partial survives a graph that already has
    /// every warning it keeps: it takes the last kept place, and the note
    /// that warnings were omitted stays last.
    #[test]
    fn the_reason_is_kept_when_the_warnings_are_full() {
        use super::super::{MAX_WARNINGS, push_reason, push_warning};
        let reason = || "unapplied relocations: one".to_owned();
        for already in [0, 1, MAX_WARNINGS - 1, MAX_WARNINGS, MAX_WARNINGS + 50] {
            let mut warnings = Vec::new();
            for index in 0..already {
                push_warning(&mut warnings, format!("warning {index}"));
            }
            assert_eq!(warnings.len(), already.min(MAX_WARNINGS + 1));
            push_reason(&mut warnings, reason());
            assert_eq!(
                warnings.iter().filter(|w| **w == reason()).count(),
                1,
                "{already}"
            );
            assert!(warnings.len() <= MAX_WARNINGS + 1, "{already}");
            if already < MAX_WARNINGS {
                assert_eq!(warnings.len(), already + 1);
                assert_eq!(warnings.last(), Some(&reason()));
            } else {
                assert_eq!(warnings.len(), MAX_WARNINGS + 1);
                assert_eq!(warnings[MAX_WARNINGS - 1], reason());
                assert_eq!(
                    warnings[MAX_WARNINGS],
                    "additional warnings omitted after limit"
                );
                assert_eq!(
                    warnings[MAX_WARNINGS - 2],
                    format!("warning {}", MAX_WARNINGS - 2)
                );
            }
        }
    }

    #[test]
    fn truncated_and_odd_instructions_are_ignored() {
        let word_at = |_: u64| None;
        let mut tracker = AddressTracker::new(&word_at);
        for bytes in [&[][..], &[0x01], &[0x01, 0x48, 0x00], &[0; 6]] {
            for thumb in [false, true] {
                tracker.step(bytes, 0x1_0000, thumb, false, &mut |_, _, _| {
                    panic!("a use")
                });
                tracker.step(bytes, u64::MAX, thumb, false, &mut |_, _, _| {
                    panic!("a use")
                });
            }
        }
        // Every 16-bit pattern and a spread of 32-bit ones decode without
        // a panic, at the top of the address space too.
        for first in 0..=0xffffu32 {
            let bytes = (first as u16).to_le_bytes();
            tracker.step(&bytes, 0xffff_fffe, true, first & 1 != 0, &mut |_, _, _| {});
            for second in [0u32, 0x0f0f, 0xf0f0, 0xffff, 0x8000, 0x0800, 0x0a00] {
                let wide = halves(&[first as u16, second as u16]);
                tracker.step(&wide, 0xffff_fffc, true, second & 1 != 0, &mut |_, _, _| {});
                tracker.step(&wide, 0xffff_fffc, false, false, &mut |_, _, _| {});
                let swapped = halves(&[second as u16, first as u16]);
                tracker.step(&swapped, 0xffff_fffc, false, false, &mut |_, _, _| {});
            }
        }
    }
}
