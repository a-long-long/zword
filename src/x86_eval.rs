//! Test-only reference interpreter for scalar x86-64 effects.
//!
//! It runs one instruction's effects on a concrete machine state so tests can
//! compare the documented IR semantics with results worked out from the
//! instruction-set manual. Every effect reads the state before the
//! instruction and all writes commit together. An undefined flag is `None`.

use std::collections::{BTreeMap, BTreeSet};

use super::{
    BinaryOp, Effect, EffectiveAddress, FlagRule, Location, SelectCondition, Value, X86BcdOp,
    X86BitCountOp, X86BitUpdate, X86Flag, X86Repeat, X86StringOp,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Flags {
    pub cf: Option<bool>,
    pub pf: Option<bool>,
    pub af: Option<bool>,
    pub zf: Option<bool>,
    pub sf: Option<bool>,
    pub of: Option<bool>,
    pub df: Option<bool>,
}

impl Flags {
    /// Every flag defined and clear.
    pub fn clear() -> Self {
        Self {
            cf: Some(false),
            pf: Some(false),
            af: Some(false),
            zf: Some(false),
            sf: Some(false),
            of: Some(false),
            df: Some(false),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Machine {
    /// 64-bit register roots. An absent root reads as zero.
    pub registers: BTreeMap<String, u64>,
    /// Roots whose value an effect left undefined.
    pub undefined: BTreeSet<String>,
    pub flags: Flags,
    /// Bytes by linear address. An absent byte reads as zero.
    pub memory: BTreeMap<u64, u8>,
}

fn mask(bits: u16) -> u64 {
    u64::MAX >> (64 - bits)
}

fn msb(value: u64, bits: u16) -> bool {
    (value >> (bits - 1)) & 1 == 1
}

fn sized_signed(value: u128, bits: u16) -> i128 {
    if bits >= 128 {
        return value as i128;
    }
    let field = if bits == 64 {
        u64::MAX as u128
    } else {
        mask(bits) as u128
    };
    if (value >> (bits - 1)) & 1 == 1 {
        (value | !field) as i128
    } else {
        (value & field) as i128
    }
}

fn even_parity(value: u64) -> bool {
    (value as u8).count_ones().is_multiple_of(2)
}

impl Machine {
    pub fn new(registers: &[(&str, u64)]) -> Self {
        Self {
            registers: registers
                .iter()
                .map(|(root, value)| ((*root).to_owned(), *value))
                .collect(),
            undefined: BTreeSet::new(),
            flags: Flags::clear(),
            memory: BTreeMap::new(),
        }
    }

    pub fn with_flags(mut self, flags: Flags) -> Self {
        self.flags = flags;
        self
    }

    pub fn register(&self, root: &str) -> u64 {
        self.registers.get(root).copied().unwrap_or(0)
    }

    /// 16-bit ENTER with a nonzero nesting level. Stack offsets are used as
    /// flat addresses; display-chain reads observe earlier pushes.
    pub fn enter(&mut self, alloc: u16, level: u8) {
        assert!((1..=31).contains(&level), "enter nesting level");
        let m16 = mask(16);
        let mut bp = self.register("bp") & m16;
        let mut sp = self.register("sp") & m16;
        self.store(sp.wrapping_sub(2), 16, bp);
        sp = sp.wrapping_sub(2) & m16;
        let frame_temp = sp;
        for _ in 1..level {
            bp = bp.wrapping_sub(2) & m16;
            let entry = self.load(bp, 16);
            self.store(sp.wrapping_sub(2), 16, entry);
            sp = sp.wrapping_sub(2) & m16;
            self.store(sp.wrapping_sub(2), 16, frame_temp);
            sp = sp.wrapping_sub(2) & m16;
        }
        bp = frame_temp;
        sp = sp.wrapping_sub(u64::from(alloc)) & m16;
        self.registers.insert("bp".to_owned(), bp);
        self.registers.insert("sp".to_owned(), sp);
    }

    /// 16-bit PUSHA / POPA with flat stack addresses.
    pub fn stack_all(&mut self, pop: bool) {
        let m16 = mask(16);
        let mut sp = self.register("sp") & m16;
        if !pop {
            let saved_sp = sp;
            for root in ["ax", "cx", "dx", "bx", "bp", "si", "di"] {
                let value = self.register(root) & m16;
                self.store(sp.wrapping_sub(2), 16, value);
                sp = sp.wrapping_sub(2) & m16;
            }
            self.store(sp.wrapping_sub(2), 16, saved_sp);
            sp = sp.wrapping_sub(2) & m16;
        } else {
            for root in ["di", "si", "bp"] {
                self.registers.insert(root.to_owned(), self.load(sp, 16));
                sp = sp.wrapping_add(2) & m16;
            }
            // The saved SP word is discarded.
            sp = sp.wrapping_add(2) & m16;
            for root in ["bx", "dx", "cx", "ax"] {
                self.registers.insert(root.to_owned(), self.load(sp, 16));
                sp = sp.wrapping_add(2) & m16;
            }
            self.registers.insert("sp".to_owned(), sp);
            return;
        }
        self.registers.insert("sp".to_owned(), sp);
    }

    /// 16-bit XLAT with a flat table address.
    pub fn xlat(&mut self) {
        let address =
            ((self.register("bx") & mask(16)) + (self.register("ax") & mask(8))) & mask(16);
        let byte = self.load(address, 8);
        let ax = (self.register("ax") & !mask(8)) | byte;
        self.registers.insert("ax".to_owned(), ax);
    }

    /// A packed or unpacked BCD adjustment of `AL`/`AX` and the arithmetic
    /// flags. Undefined flags are `None`.
    /// A packed or unpacked BCD adjustment of `AL`/`AX` and the arithmetic
    /// flags. Undefined flags are `None`.
    pub fn bcd_adjust(&mut self, op: X86BcdOp, immediate: u8) {
        let (ax, [cf, pf, af, zf, sf, of]) = crate::ir::x86_bcd_adjust(
            (self.register("ax") & mask(16)) as u16,
            self.flags.cf,
            self.flags.af,
            op,
            immediate,
        );
        self.registers.insert("ax".to_owned(), u64::from(ax));
        self.flags = Flags {
            cf,
            pf,
            af,
            zf,
            sf,
            of,
            df: self.flags.df,
        };
    }

    pub fn load(&self, address: u64, bits: u16) -> u64 {
        (0..u64::from(bits / 8)).fold(0, |value, index| {
            let byte = self
                .memory
                .get(&address.wrapping_add(index))
                .copied()
                .unwrap_or(0);
            value | (u64::from(byte) << (index * 8))
        })
    }

    pub fn store(&mut self, address: u64, bits: u16, value: u64) {
        for index in 0..u64::from(bits / 8) {
            self.memory
                .insert(address.wrapping_add(index), (value >> (index * 8)) as u8);
        }
    }

    /// Run the effects of one instruction. Returns the target of a taken
    /// counted branch.
    pub fn run(&mut self, effects: &[Effect]) -> Option<u64> {
        let before = self.clone();
        let mut taken = None;
        for effect in effects {
            before.apply(effect, self, &mut taken);
        }
        taken
    }

    fn address(&self, address: &EffectiveAddress) -> u64 {
        let offset = match address.absolute {
            Some(absolute) => absolute,
            None => {
                let slice = |slice: &super::RegisterSlice| {
                    (self.register(&slice.root) >> slice.low_bit) & mask(u16::from(slice.bits))
                };
                let base = address.base.as_ref().map_or(0, slice);
                let index = address.index.as_ref().map_or(0, slice);
                base.wrapping_add(index.wrapping_mul(u64::from(address.scale)))
                    .wrapping_add(address.displacement as u64)
            }
        };
        let offset = offset & mask(u16::from(address.address_bits));
        match address.segment.as_deref() {
            Some(segment) => {
                let base = self.register(&format!("{segment}_base"));
                let linear = base.wrapping_add(offset);
                if address.linear_bits == Some(32) {
                    linear & mask(32)
                } else {
                    linear
                }
            }
            None => offset,
        }
    }

    fn read(&self, location: &Location) -> u64 {
        match location {
            Location::Register { slice } => {
                assert!(!self.undefined.contains(slice.root.as_str()));
                (self.register(&slice.root) >> slice.low_bit) & mask(u16::from(slice.bits))
            }
            Location::Memory { address, bits } => self.load(self.address(address), *bits),
        }
    }

    fn condition(&self, code: &str) -> bool {
        let flag = |flag: Option<bool>| flag.expect("condition reads an undefined flag");
        let flags = &self.flags;
        match code {
            "o" => flag(flags.of),
            "no" => !flag(flags.of),
            "b" => flag(flags.cf),
            "ae" => !flag(flags.cf),
            "e" => flag(flags.zf),
            "ne" => !flag(flags.zf),
            "be" => flag(flags.cf) || flag(flags.zf),
            "a" => !flag(flags.cf) && !flag(flags.zf),
            "s" => flag(flags.sf),
            "ns" => !flag(flags.sf),
            "p" => flag(flags.pf),
            "np" => !flag(flags.pf),
            "l" => flag(flags.sf) != flag(flags.of),
            "ge" => flag(flags.sf) == flag(flags.of),
            "le" => flag(flags.zf) || flag(flags.sf) != flag(flags.of),
            "g" => !flag(flags.zf) && flag(flags.sf) == flag(flags.of),
            other => panic!("unknown condition {other}"),
        }
    }

    fn width(value: &Value) -> u16 {
        match value {
            Value::Read { location } => match location.as_ref() {
                Location::Register { slice } => u16::from(slice.bits),
                Location::Memory { bits, .. } => *bits,
            },
            Value::Constant { bits, .. }
            | Value::Address { bits, .. }
            | Value::Extend { bits, .. }
            | Value::ByteSwap { bits, .. }
            | Value::Binary { bits, .. }
            | Value::Select { bits, .. } => *bits,
            Value::MultiplyHigh { .. } => 64,
            other => panic!("value is not evaluated: {other:?}"),
        }
    }

    pub fn value(&self, value: &Value) -> u64 {
        match value {
            Value::Read { location } => self.read(location),
            Value::Constant { value, bits } => value & mask(*bits),
            Value::Address { address, bits } => self.address(address) & mask(*bits),
            Value::Extend {
                value,
                bits,
                signed,
            } => {
                let width = Self::width(value);
                let inner = self.value(value);
                if *signed && msb(inner, width) {
                    (inner | !mask(width)) & mask(*bits)
                } else {
                    inner & mask(*bits)
                }
            }
            Value::ByteSwap {
                value,
                bits: 16,
                lane_bits: 16,
            } => u64::from((self.value(value) as u16).swap_bytes()),
            Value::ByteSwap {
                value,
                bits: 32,
                lane_bits: 32,
            } => u64::from((self.value(value) as u32).swap_bytes()),
            Value::MultiplyHigh {
                left,
                right,
                signed: false,
            } => ((u128::from(self.value(left)) * u128::from(self.value(right))) >> 64) as u64,
            Value::Select {
                condition: SelectCondition::X86 { code },
                when_true,
                when_false,
                bits,
            } => {
                let chosen = if self.condition(code) {
                    when_true
                } else {
                    when_false
                };
                self.value(chosen) & mask(*bits)
            }
            Value::Binary {
                op,
                left,
                right,
                bits,
            } => binary(*op, self.value(left), self.value(right), *bits),
            other => panic!("value is not evaluated: {other:?}"),
        }
    }

    fn write(&self, after: &mut Machine, destination: &Location, value: u64, zero_upper: bool) {
        match destination {
            Location::Register { slice } => {
                let bits = u16::from(slice.bits);
                let field = mask(bits) << slice.low_bit;
                let old = if zero_upper {
                    0
                } else {
                    after.register(&slice.root)
                };
                let new = (old & !field) | ((value & mask(bits)) << slice.low_bit);
                after.registers.insert(slice.root.as_str().to_owned(), new);
            }
            Location::Memory { address, bits } => {
                after.store(self.address(address), *bits, value);
            }
        }
    }

    /// A destination updated in place: a 32-bit register clears its upper half.
    fn update(&self, after: &mut Machine, destination: &Location, value: u64) {
        let zero_upper = matches!(destination, Location::Register { slice }
            if slice.bits == 32 && slice.low_bit == 0);
        self.write(after, destination, value, zero_upper);
    }

    fn apply(&self, effect: &Effect, after: &mut Machine, taken: &mut Option<u64>) {
        match effect {
            Effect::Nop | Effect::X86Lock => {}
            Effect::Write {
                destination,
                value,
                zero_extend_upper,
            } => self.write(after, destination, self.value(value), *zero_extend_upper),
            Effect::Flags {
                op,
                rule,
                left,
                right,
                bits,
            } => {
                after.flags =
                    self.flag_rule(*rule, *op, self.value(left), self.value(right), *bits);
            }
            Effect::X86BitTest {
                target,
                index,
                update,
                bits,
            } => {
                let value = self.read(target);
                let position = self.value(index) % u64::from(*bits);
                let old = (value >> position) & 1 == 1;
                after.flags = Flags {
                    cf: Some(old),
                    ..self.flags.clone()
                };
                let new = match update {
                    None => value,
                    Some(X86BitUpdate::Set) => value | (1 << position),
                    Some(X86BitUpdate::Reset) => value & !(1 << position),
                    Some(X86BitUpdate::Complement) => value ^ (1 << position),
                };
                if update.is_some() {
                    let zero_upper = matches!(target, Location::Register { slice }
                        if slice.bits == 32 && slice.low_bit == 0);
                    self.write(after, target, new & mask(*bits), zero_upper);
                }
            }
            Effect::X86FlagUpdate { flag, update } => {
                let target = match flag {
                    X86Flag::Carry => &mut after.flags.cf,
                    X86Flag::Direction => &mut after.flags.df,
                };
                *target = match update {
                    X86BitUpdate::Set => Some(true),
                    X86BitUpdate::Reset => Some(false),
                    X86BitUpdate::Complement => Some(!target.expect("defined flag")),
                };
            }
            Effect::X86LoadAh { ah, ia32, .. } => {
                let flags = &self.flags;
                let bit = |flag: Option<bool>, position: u32| {
                    u64::from(flag.expect("defined flag")) << position
                };
                let ah_value = bit(flags.sf, 7)
                    | bit(flags.zf, 6)
                    | bit(flags.af, 4)
                    | bit(flags.pf, 2)
                    | 2
                    | bit(flags.cf, 0);
                let slice = crate::ir::x86_load_ah_slice(ah.as_ref(), *ia32);
                let mask = !(0xff_u64 << slice.low_bit);
                let root = slice.root.as_str();
                let rax = (self.register(root) & mask) | (ah_value << slice.low_bit);
                after.registers.insert(root.to_owned(), rax);
            }
            Effect::X86BitCount {
                op,
                destination,
                source,
            } => {
                let bits = Self::width(source);
                let value = self.value(source);
                let unused = 64 - u32::from(bits);
                let count = match op {
                    X86BitCountOp::Population => value.count_ones(),
                    X86BitCountOp::LeadingZeros => value.leading_zeros() - unused,
                    X86BitCountOp::TrailingZeros => value.trailing_zeros().min(u32::from(bits)),
                    X86BitCountOp::ForwardScan | X86BitCountOp::ReverseScan => {
                        panic!("a bit scan is not evaluated")
                    }
                };
                let destination = Location::Register {
                    slice: destination.clone(),
                };
                self.update(after, &destination, u64::from(count));
                // POPCNT clears every flag but ZF, which tells a zero source;
                // of LZCNT and TZCNT that is CF, and ZF tells a zero count.
                let clear = (*op == X86BitCountOp::Population).then_some(false);
                let empty = value == 0;
                after.flags = Flags {
                    cf: clear.or(Some(empty)),
                    zf: Some(if clear.is_some() { empty } else { count == 0 }),
                    pf: clear,
                    af: clear,
                    sf: clear,
                    of: clear,
                    df: self.flags.df,
                };
            }
            Effect::X86RotateCarry {
                destination,
                count,
                left,
                bits,
            } => {
                let old = self.read(destination);
                let masked = self.value(count) & if *bits == 64 { 63 } else { 31 };
                let steps = match bits {
                    8 => masked % 9,
                    16 => masked % 17,
                    _ => masked,
                } as u32;
                let width = u32::from(*bits) + 1;
                let ring = (1u128 << width) - 1;
                let old_carry = self.flags.cf.expect("defined carry");
                let wide = u128::from(old) | (u128::from(old_carry) << bits);
                let rotated = if steps == 0 {
                    wide
                } else if *left {
                    ((wide << steps) | (wide >> (width - steps))) & ring
                } else {
                    ((wide >> steps) | (wide << (width - steps))) & ring
                };
                let new = rotated as u64 & mask(*bits);
                let carry = (rotated >> bits) & 1 == 1;
                self.update(after, destination, new);
                if masked != 0 {
                    after.flags.cf = Some(carry);
                    after.flags.of = match (masked, left) {
                        (1, true) => Some(msb(new, *bits) != carry),
                        (1, false) => Some(msb(old, *bits) != old_carry),
                        _ => None,
                    };
                }
            }
            Effect::X86DoubleShift {
                destination,
                source,
                count,
                left,
                bits,
            } => {
                let old = self.read(destination);
                let source = self.value(source);
                let count = (self.value(count) % if *bits == 64 { 64 } else { 32 }) as u32;
                let width = u32::from(*bits);
                if count == 0 {
                    self.update(after, destination, old);
                } else if count > width {
                    match destination {
                        Location::Register { slice } => {
                            after.undefined.insert(slice.root.as_str().to_owned());
                        }
                        Location::Memory { .. } => panic!("undefined memory is not evaluated"),
                    }
                    after.flags = Flags {
                        df: self.flags.df,
                        ..Flags::default()
                    };
                } else {
                    let (wide, carry) = if *left {
                        (
                            (u128::from(old) << count) | (u128::from(source) >> (width - count)),
                            (old >> (width - count)) & 1 == 1,
                        )
                    } else {
                        (
                            (u128::from(old) >> count) | (u128::from(source) << (width - count)),
                            (old >> (count - 1)) & 1 == 1,
                        )
                    };
                    let new = wide as u64 & mask(*bits);
                    self.update(after, destination, new);
                    after.flags = Flags {
                        cf: Some(carry),
                        pf: Some(even_parity(new)),
                        af: None,
                        zf: Some(new == 0),
                        sf: Some(msb(new, *bits)),
                        of: (count == 1).then_some(msb(old, *bits) != msb(new, *bits)),
                        df: self.flags.df,
                    };
                }
            }
            Effect::X86CompareExchange {
                destination,
                source,
                bits,
                ia32,
            } => {
                let root = super::X86Implicit::A.root(*ia32);
                let accumulator = self.register(root) & mask(*bits);
                let old = self.read(destination);
                after.flags = self.subtract(accumulator, old, false, *bits);
                if accumulator == old {
                    self.write(after, destination, self.value(source), false);
                } else {
                    let rax = if *bits == 32 {
                        old
                    } else {
                        (self.register(root) & !mask(*bits)) | old
                    };
                    after.registers.insert(root.to_owned(), rax);
                    if matches!(destination, Location::Memory { .. }) {
                        self.write(after, destination, old, false);
                    }
                }
            }
            Effect::X86CountBranch {
                target,
                counter,
                decrement,
                zero_flag,
            } => {
                let bits = u16::from(counter.bits);
                let value = self.register(&counter.root) & mask(bits);
                let branch = if *decrement {
                    value.wrapping_sub(1) & mask(bits) != 0
                        && zero_flag
                            .is_none_or(|expected| self.flags.zf.expect("defined ZF") == expected)
                } else {
                    value == 0
                };
                if branch {
                    *taken = Some(*target);
                }
            }
            Effect::X86String {
                op,
                element_bits,
                repeat,
                registers,
                ia32,
                ..
            } => self.string(after, *op, *element_bits, *repeat, registers, *ia32),
            Effect::X86Enter { alloc, level } => after.enter(*alloc, *level),
            Effect::X86StackAll { pop } => after.stack_all(*pop),
            Effect::X86Xlat { .. } => after.xlat(),
            Effect::X86BcdAdjust { op, immediate } => after.bcd_adjust(*op, *immediate),
            Effect::X86WideMultiply {
                multiplier,
                bits,
                signed,
                accumulator,
                product_high,
                ia32,
                ..
            } => {
                let bits = *bits;
                let Some(pair) = crate::ir::x86_wide_multiply_registers(
                    bits,
                    accumulator.as_ref(),
                    product_high.as_ref(),
                    *ia32,
                ) else {
                    panic!("wide multiply accumulator slices");
                };
                let bit_mask = u128::from(mask(bits));
                let multiplicand = u128::from(self.read(&Location::Register {
                    slice: pair.low.clone(),
                })) & bit_mask;
                let multiplier = u128::from(self.value(multiplier)) & bit_mask;
                let product: u128 = if *signed {
                    (sized_signed(multiplicand, bits) * sized_signed(multiplier, bits)) as u128
                } else {
                    multiplicand * multiplier
                };
                let low = product & bit_mask;
                let high = (product >> bits) & bit_mask;
                let overflow = if *signed {
                    sized_signed(low, bits) != product as i128
                } else {
                    product >> bits != 0
                };
                after.flags = Flags {
                    cf: Some(overflow),
                    of: Some(overflow),
                    df: self.flags.df,
                    ..Flags::default()
                };
                if bits == 8 && accumulator.is_none() && product_high.is_none() {
                    self.write(
                        after,
                        &Location::Register {
                            slice: pair.low.clone(),
                        },
                        (low | (high << 8)) as u64,
                        false,
                    );
                } else {
                    self.write(
                        after,
                        &Location::Register {
                            slice: pair.low.clone(),
                        },
                        low as u64,
                        bits == 32 && !*ia32,
                    );
                    if bits != 8 || product_high.is_some() {
                        self.write(
                            after,
                            &Location::Register {
                                slice: pair.high.clone(),
                            },
                            high as u64,
                            bits == 32 && !*ia32,
                        );
                    }
                }
            }
            Effect::X86Divide {
                divisor,
                bits,
                signed,
                dividend_low,
                dividend_high,
                ia32,
                ..
            } => {
                let bits = *bits;
                let Some(pair) = crate::ir::x86_divide_registers(
                    bits,
                    dividend_low.as_ref(),
                    dividend_high.as_ref(),
                    *ia32,
                ) else {
                    panic!("divide accumulator slices");
                };
                let bit_mask = u128::from(mask(bits));
                let low = u128::from(self.read(&Location::Register {
                    slice: pair.low.clone(),
                })) & bit_mask;
                let high = u128::from(self.read(&Location::Register {
                    slice: pair.high.clone(),
                })) & bit_mask;
                let divisor = u128::from(self.value(divisor)) & bit_mask;
                let dividend = if bits == 8 {
                    low | (high << 8)
                } else {
                    (high << bits) | low
                };
                let width = bits * 2;
                let outcome = if divisor == 0 {
                    Err(())
                } else if *signed {
                    let dividend = sized_signed(dividend, width);
                    let divisor = sized_signed(divisor, bits);
                    match dividend.checked_div(divisor) {
                        Some(quotient) if sized_signed(quotient as u128, bits) == quotient => Ok((
                            quotient as u128 & bit_mask,
                            (dividend % divisor) as u128 & bit_mask,
                        )),
                        _ => Err(()),
                    }
                } else {
                    let quotient = dividend / divisor;
                    if quotient > bit_mask {
                        Err(())
                    } else {
                        Ok((quotient, dividend % divisor))
                    }
                };
                let Ok((quotient, remainder)) = outcome else {
                    panic!("divide error (#DE)");
                };
                after.flags = Flags {
                    df: self.flags.df,
                    ..Flags::default()
                };
                self.write(
                    after,
                    &Location::Register {
                        slice: pair.low.clone(),
                    },
                    quotient as u64,
                    bits == 32 && !*ia32,
                );
                self.write(
                    after,
                    &Location::Register {
                        slice: pair.high.clone(),
                    },
                    remainder as u64,
                    bits == 32 && !*ia32,
                );
            }
            other => panic!("effect is not evaluated: {other:?}"),
        }
    }

    fn string(
        &self,
        after: &mut Machine,
        op: X86StringOp,
        bits: u16,
        repeat: X86Repeat,
        registers: &Option<crate::ir::X86StringRegisters>,
        ia32: bool,
    ) {
        let layout = crate::ir::x86_string_registers(registers, ia32);
        let address_mask = mask(layout.address_bits);
        let bytes = u64::from(bits / 8);
        let step = if self.flags.df.expect("defined DF") {
            bytes.wrapping_neg()
        } else {
            bytes
        };
        let mut rsi = self.register(layout.source_index.as_str()) & address_mask;
        let mut rdi = self.register(layout.destination_index.as_str()) & address_mask;
        let mut rcx = self.register(layout.counter.as_str()) & address_mask;
        let accumulator = self.register(layout.accumulator.as_str()) & mask(bits);
        loop {
            if repeat != X86Repeat::None && rcx == 0 {
                break;
            }
            // Later iterations observe the stores of earlier ones.
            match op {
                X86StringOp::Move => {
                    let element = after.load(rsi, bits);
                    after.store(rdi, bits, element);
                }
                X86StringOp::Store => after.store(rdi, bits, accumulator),
                X86StringOp::Load => {
                    let element = after.load(rsi, bits);
                    let rax = if bits == 32 {
                        element
                    } else {
                        (after.register(layout.accumulator.as_str()) & !mask(bits)) | element
                    };
                    after
                        .registers
                        .insert(layout.accumulator.as_str().to_owned(), rax & address_mask);
                }
                X86StringOp::Compare => {
                    let flags =
                        self.subtract(after.load(rsi, bits), after.load(rdi, bits), false, bits);
                    after.flags = flags;
                }
                X86StringOp::Scan => {
                    after.flags = self.subtract(accumulator, after.load(rdi, bits), false, bits);
                }
            }
            if op.reads_source_index() {
                rsi = rsi.wrapping_add(step) & address_mask;
            }
            if op.reads_destination_index() {
                rdi = rdi.wrapping_add(step) & address_mask;
            }
            if repeat == X86Repeat::None {
                break;
            }
            rcx = rcx.wrapping_sub(1) & address_mask;
            let zero = after.flags.zf;
            if (repeat == X86Repeat::WhileEqual && zero == Some(false))
                || (repeat == X86Repeat::WhileNotEqual && zero == Some(true))
            {
                break;
            }
        }
        if op.reads_source_index() {
            after
                .registers
                .insert(layout.source_index.as_str().to_owned(), rsi);
        }
        if op.reads_destination_index() {
            after
                .registers
                .insert(layout.destination_index.as_str().to_owned(), rdi);
        }
        if repeat != X86Repeat::None {
            after
                .registers
                .insert(layout.counter.as_str().to_owned(), rcx);
        }
    }

    fn result_flags(&self, result: u64, bits: u16) -> Flags {
        Flags {
            pf: Some(even_parity(result)),
            zf: Some(result == 0),
            sf: Some(msb(result, bits)),
            ..self.flags
        }
    }

    fn add(&self, left: u64, right: u64, carry: bool, bits: u16) -> Flags {
        let wide = u128::from(left) + u128::from(right) + u128::from(carry);
        let result = wide as u64 & mask(bits);
        Flags {
            cf: Some(wide >> bits != 0),
            af: Some((left ^ right ^ result) & 0x10 != 0),
            of: Some(msb((left ^ result) & (right ^ result), bits)),
            ..self.result_flags(result, bits)
        }
    }

    fn subtract(&self, left: u64, right: u64, borrow: bool, bits: u16) -> Flags {
        let result = left.wrapping_sub(right).wrapping_sub(u64::from(borrow)) & mask(bits);
        Flags {
            cf: Some(u128::from(left) < u128::from(right) + u128::from(borrow)),
            af: Some((left ^ right ^ result) & 0x10 != 0),
            of: Some(msb((left ^ right) & (left ^ result), bits)),
            ..self.result_flags(result, bits)
        }
    }

    fn flag_rule(&self, rule: FlagRule, op: BinaryOp, left: u64, right: u64, bits: u16) -> Flags {
        let carry = || self.flags.cf.expect("defined carry");
        let bmi = |result: u64, carry: bool, zero: Option<bool>, sign: Option<bool>| Flags {
            cf: Some(carry),
            pf: None,
            af: None,
            zf: zero.or(Some(result == 0)),
            sf: sign,
            of: Some(false),
            df: self.flags.df,
        };
        match rule {
            FlagRule::X86Add => self.add(left, right, false, bits),
            FlagRule::X86Subtract => self.subtract(left, right, false, bits),
            FlagRule::X86AddCarry => self.add(left, right, carry(), bits),
            FlagRule::X86SubtractBorrow => self.subtract(left, right, carry(), bits),
            FlagRule::X86Increment => Flags {
                cf: self.flags.cf,
                ..self.add(left, right, false, bits)
            },
            FlagRule::X86Decrement => Flags {
                cf: self.flags.cf,
                ..self.subtract(left, right, false, bits)
            },
            FlagRule::X86Logic => Flags {
                cf: Some(false),
                of: Some(false),
                af: None,
                ..self.result_flags(binary(op, left, right, bits), bits)
            },
            FlagRule::X86Shift => {
                let count = right & if bits == 64 { 63 } else { 31 };
                if count == 0 {
                    return self.flags;
                }
                let width = u64::from(bits);
                let result = binary(op, left, right, bits);
                let (carry, overflow) = match op {
                    BinaryOp::X86ShiftLeft | BinaryOp::ShiftLeft => {
                        let carry = (count < width).then(|| (left >> (width - count)) & 1 == 1);
                        (carry, carry.map(|carry| msb(result, bits) != carry))
                    }
                    BinaryOp::X86ShiftRight | BinaryOp::ShiftRight => (
                        (count < width).then(|| (left >> (count - 1)) & 1 == 1),
                        Some(msb(left, bits)),
                    ),
                    BinaryOp::X86ShiftArithmeticRight | BinaryOp::ShiftArithmeticRight => (
                        Some(if count >= width {
                            msb(left, bits)
                        } else {
                            (u128::from(left) >> (count - 1)) & 1 == 1
                        }),
                        Some(false),
                    ),
                    other => panic!("shift flag rule with {other:?}"),
                };
                Flags {
                    cf: carry,
                    of: if count == 1 { overflow } else { None },
                    af: None,
                    ..self.result_flags(result, bits)
                }
            }
            FlagRule::X86Rotate => {
                let masked = right & if bits == 64 { 63 } else { 31 };
                if masked == 0 {
                    return self.flags;
                }
                let result = binary(op, left, right, bits);
                let (carry, overflow) = match op {
                    BinaryOp::RotateLeft => {
                        (result & 1 == 1, msb(result, bits) != (result & 1 == 1))
                    }
                    BinaryOp::RotateRight => (
                        msb(result, bits),
                        msb(result, bits) != ((result >> (bits - 2)) & 1 == 1),
                    ),
                    other => panic!("rotate rule with {other:?}"),
                };
                Flags {
                    cf: Some(carry),
                    of: (masked == 1).then_some(overflow),
                    ..self.flags
                }
            }
            FlagRule::X86Andn => {
                let result = !left & right & mask(bits);
                bmi(result, false, None, Some(msb(result, bits)))
            }
            FlagRule::X86Blsi => {
                let result = left.wrapping_neg() & left & mask(bits);
                bmi(result, left != 0, None, Some(msb(result, bits)))
            }
            FlagRule::X86Blsr => {
                let result = left.wrapping_sub(1) & left & mask(bits);
                bmi(result, left == 0, None, Some(msb(result, bits)))
            }
            FlagRule::X86Blsmsk => {
                let result = (left.wrapping_sub(1) ^ left) & mask(bits);
                bmi(result, left == 0, Some(false), Some(msb(result, bits)))
            }
            FlagRule::X86Bextr => {
                let result = binary(BinaryOp::X86BitFieldExtract, left, right, bits);
                bmi(result, false, None, None)
            }
            FlagRule::X86Bzhi => {
                let result = binary(BinaryOp::X86ZeroHighBits, left, right, bits);
                bmi(
                    result,
                    (right & 0xff) > u64::from(bits - 1),
                    None,
                    Some(msb(result, bits)),
                )
            }
            FlagRule::X86SignedMultiply => {
                let product =
                    sized_signed(u128::from(left), bits) * sized_signed(u128::from(right), bits);
                let fits = sized_signed(product as u128, bits) == product;
                Flags {
                    cf: Some(!fits),
                    of: Some(!fits),
                    df: self.flags.df,
                    ..Flags::default()
                }
            }
            FlagRule::X86StoreAh => Flags {
                cf: Some(left & 1 != 0),
                pf: Some(left & 4 != 0),
                af: Some(left & 0x10 != 0),
                zf: Some(left & 0x40 != 0),
                sf: Some(left & 0x80 != 0),
                of: self.flags.of,
                df: self.flags.df,
            },
            other => panic!("flag rule is not evaluated: {other:?}"),
        }
    }
}

fn binary(op: BinaryOp, left: u64, right: u64, bits: u16) -> u64 {
    let width = u64::from(bits);
    let x86_count = right & if bits == 64 { 63 } else { 31 };
    let signed = |value: u64| {
        if msb(value, bits) {
            (value | !mask(bits)) as i64
        } else {
            value as i64
        }
    };
    let result = match op {
        BinaryOp::Add => left.wrapping_add(right),
        BinaryOp::Subtract => left.wrapping_sub(right),
        BinaryOp::Multiply => left.wrapping_mul(right),
        BinaryOp::Xor => left ^ right,
        BinaryOp::And => left & right,
        BinaryOp::Or => left | right,
        BinaryOp::ShiftLeft => {
            if right >= width {
                0
            } else {
                left << right
            }
        }
        BinaryOp::ShiftRight => {
            if right >= width {
                0
            } else {
                left >> right
            }
        }
        BinaryOp::ShiftArithmeticRight => (signed(left) >> right.min(width - 1)) as u64,
        BinaryOp::X86ShiftLeft => {
            if x86_count >= width {
                0
            } else {
                left << x86_count
            }
        }
        BinaryOp::X86ShiftRight => {
            if x86_count >= width {
                0
            } else {
                left >> x86_count
            }
        }
        BinaryOp::X86ShiftArithmeticRight => (signed(left) >> x86_count.min(width - 1)) as u64,
        BinaryOp::RotateLeft | BinaryOp::RotateRight => {
            let count = right % width;
            if count == 0 {
                left
            } else if op == BinaryOp::RotateLeft {
                (left << count) | (left >> (width - count))
            } else {
                (left >> count) | (left << (width - count))
            }
        }
        BinaryOp::X86BitFieldExtract => {
            let start = right & 0xff;
            let length = (right >> 8) & 0xff;
            if start >= width || length == 0 {
                0
            } else {
                let field = left >> start;
                if length >= 64 {
                    field
                } else {
                    field & ((1u64 << length) - 1)
                }
            }
        }
        BinaryOp::X86ZeroHighBits => {
            let index = right & 0xff;
            if index >= width {
                left
            } else {
                left & ((1u64 << index) - 1)
            }
        }
        BinaryOp::BitDeposit => {
            let mut result = 0;
            let mut next = 0;
            for position in 0..width {
                if (right >> position) & 1 == 1 {
                    result |= ((left >> next) & 1) << position;
                    next += 1;
                }
            }
            result
        }
        BinaryOp::BitExtract => {
            let mut result = 0;
            let mut next = 0;
            for position in 0..width {
                if (right >> position) & 1 == 1 {
                    result |= ((left >> position) & 1) << next;
                    next += 1;
                }
            }
            result
        }
    };
    result & mask(bits)
}
