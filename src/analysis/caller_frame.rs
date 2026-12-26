//! Where a RISC-V or PowerPC function has its caller's frame: the stack
//! pointer and the return address, both in registers.
//!
//! A jump to another function's start is a tail call where both are as at
//! entry: the function there returns to this one's caller. The registers are
//! followed over every path of the graph through constant additions, copies
//! and calls, which keep those the convention preserves. A register that
//! another instruction writes, and one on which two paths disagree, is not
//! known.
//!
//! Of the stack two words are followed: the one the return address was stored
//! to, and the back chain of PowerPC (`stwu r1,-n(r1)` stores the caller's
//! stack pointer where the new one points). That nothing else overwrites them
//! is assumed, as a function that did so could not return either.

use std::collections::{BTreeMap, VecDeque};

use super::{FunctionGraph, InstructionRecord, InstructionSet, record_bytes};
use crate::power::{self, Variant};
use crate::riscv::{self, Xlen};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    /// The stack pointer at entry plus this.
    Stack(i64),
    Constant(i64),
    /// The address the function returns to.
    Return,
}

impl Held {
    fn plus(self, value: i64) -> Option<Self> {
        match self {
            Self::Stack(offset) => offset.checked_add(value).map(Self::Stack),
            Self::Constant(constant) => constant.checked_add(value).map(Self::Constant),
            Self::Return => (value == 0).then_some(self),
        }
    }

    fn sum(left: Option<Self>, right: Option<Self>) -> Option<Self> {
        match (left?, right?) {
            (Self::Constant(value), other) | (other, Self::Constant(value)) => other.plus(value),
            _ => None,
        }
    }
}

/// The place of the link register of PowerPC behind its general registers;
/// that of RISC-V is `x1`.
const LR: usize = 32;

#[derive(Clone, Copy, PartialEq, Eq)]
struct State {
    registers: [Option<Held>; 33],
    /// Where on the stack the return address is.
    saved: Option<i64>,
    /// Where on the stack a stack pointer is, and which.
    chain: Option<(i64, i64)>,
}

/// Times one block is visited at most: a state only loses what it knows.
const MAX_VISITS: usize = 33 + 2 + 1;

impl State {
    const UNKNOWN: Self = Self {
        registers: [None; 33],
        saved: None,
        chain: None,
    };

    fn at_entry(isa: InstructionSet) -> Option<Self> {
        let (stack, link) = match isa {
            InstructionSet::Riscv(_) => (riscv::SP, usize::from(riscv::RA)),
            InstructionSet::Power(_) => (1, LR),
            _ => return None,
        };
        let mut state = Self::UNKNOWN;
        state.registers[usize::from(stack)] = Some(Held::Stack(0));
        state.registers[link] = Some(Held::Return);
        Some(state)
    }

    /// The offset of the stack pointer, where the link register has the
    /// address the function returns to.
    fn offset(&self, isa: InstructionSet) -> Option<i64> {
        let (stack, link) = match isa {
            InstructionSet::Riscv(_) => (usize::from(riscv::SP), usize::from(riscv::RA)),
            _ => (1, LR),
        };
        match (self.registers[stack], self.registers[link]) {
            (Some(Held::Stack(offset)), Some(Held::Return)) => Some(offset),
            _ => None,
        }
    }

    fn met(&self, other: &Self) -> Self {
        Self {
            registers: std::array::from_fn(|at| {
                self.registers[at].filter(|_| self.registers[at] == other.registers[at])
            }),
            saved: self.saved.filter(|_| self.saved == other.saved),
            chain: self.chain.filter(|_| self.chain == other.chain),
        }
    }

    fn call(&mut self, preserved: impl Fn(usize) -> bool) {
        for (at, register) in self.registers.iter_mut().enumerate() {
            if !preserved(at) {
                *register = None;
            }
        }
    }

    /// The stack offset `displacement` from what the register holds.
    fn place(&self, base: u8, displacement: i64) -> Option<i64> {
        match self.registers[usize::from(base)]?.plus(displacement)? {
            Held::Stack(offset) => Some(offset),
            _ => None,
        }
    }

    /// Store a register of the size of an address.
    fn store(&mut self, register: u8, at: Option<i64>) {
        let Some(at) = at else {
            return;
        };
        if self.registers[usize::from(register)] == Some(Held::Return) {
            self.saved = Some(at);
        } else if self.saved == Some(at) {
            self.saved = None;
        }
        if self.chain.is_some_and(|(place, _)| place == at) {
            self.chain = None;
        }
    }

    /// What a load of the size of an address gives.
    fn load(&self, at: Option<i64>) -> Option<Held> {
        let at = at?;
        if self.saved == Some(at) {
            return Some(Held::Return);
        }
        self.chain
            .filter(|&(place, _)| place == at)
            .map(|(_, stack)| Held::Stack(stack))
    }

    fn riscv(&mut self, xlen: Xlen, address: u64, bytes: &[u8]) {
        let (Some(instruction), _) = riscv::decode(xlen, address, bytes) else {
            *self = Self::UNKNOWN;
            return;
        };
        let (rd, rs1) = (instruction.rd, instruction.rs1);
        let held = |register: u8| match register {
            riscv::ZERO => Some(Held::Constant(0)),
            _ => self.registers.get(usize::from(register)).copied()?,
        };
        let wide = xlen == Xlen::Rv64;
        let value = match instruction.mnemonic {
            // A call that leaves its link elsewhere is of a routine with a
            // convention of its own (`__riscv_save_0` makes the frame).
            "jal" | "jalr" if rd == riscv::RA => {
                // sp, s0, s1 and s2 to s11.
                self.call(|at| matches!(at, 2 | 8 | 9 | 18..=27));
                return;
            }
            "jal" | "jalr" if rd != riscv::ZERO => {
                *self = Self::UNKNOWN;
                return;
            }
            "ecall" => {
                self.registers[10] = None;
                return;
            }
            "sd" | "sw" => {
                if (instruction.mnemonic == "sd") == wide {
                    self.store(instruction.rs2, self.place(rs1, instruction.imm));
                }
                return;
            }
            "ld" if wide => self.load(self.place(rs1, instruction.imm)),
            "lw" if !wide => self.load(self.place(rs1, instruction.imm)),
            "lui" => Some(Held::Constant(instruction.imm)),
            "addi" => held(rs1).and_then(|held| held.plus(instruction.imm)),
            "addiw" => match held(rs1) {
                Some(Held::Constant(value)) => Some(Held::Constant(i64::from(
                    value.wrapping_add(instruction.imm) as i32,
                ))),
                _ => None,
            },
            "add" => Held::sum(held(rs1), held(instruction.rs2)),
            "sub" => match held(instruction.rs2) {
                Some(Held::Constant(value)) => {
                    value.checked_neg().and_then(|value| held(rs1)?.plus(value))
                }
                _ => None,
            },
            _ => None,
        };
        if rd != riscv::ZERO && rd < riscv::FP {
            self.registers[usize::from(rd)] = value;
        }
    }

    fn power(&mut self, variant: Variant, address: u64, bytes: &[u8]) {
        let (Some(instruction), _) = power::decode(variant, address, bytes) else {
            *self = Self::UNKNOWN;
            return;
        };
        let word = instruction.word;
        if reads_own_address(word) {
            self.registers[LR] = None;
            return;
        }
        match power::flow_control(instruction.flow) {
            iced_x86::FlowControl::Call | iced_x86::FlowControl::IndirectCall => {
                self.call(|at| matches!(at, 1 | 14..=31));
                return;
            }
            // Under a condition the decoder names it a jump or a return.
            _ if links(word) => {
                self.call(|at| matches!(at, 1 | 14..=31));
                return;
            }
            _ if instruction.flow == power::Flow::Syscall => {
                self.call(|at| matches!(at, 1 | 2 | 13..=32));
                return;
            }
            _ => {}
        }
        let field = |shift: u32| (word >> shift & 31) as u8;
        let (rt, ra, rb) = (field(21), field(16), field(11));
        let low = i64::from(word as u16 as i16);
        let register = |register: u8| self.registers[usize::from(register)];
        // A base of register 0 is the number 0.
        let base = |register: u8| match register {
            0 => Some(Held::Constant(0)),
            _ => self.registers[usize::from(register)],
        };
        let wide = variant.wide();
        let extended = word >> 1 & 0x3ff;
        // Loads and stores of the size of an address, whose two low bits say
        // more in 64-bit code.
        let (store, store_update, load) = if wide {
            let kind = (word >> 26, word & 3);
            (kind == (62, 0), kind == (62, 1), kind == (58, 0))
        } else {
            (word >> 26 == 36, word >> 26 == 37, word >> 26 == 32)
        };
        let displacement = if wide { low & !3 } else { low };
        let (to, value) = match word >> 26 {
            _ if store => {
                self.store(rt, self.place(ra, displacement));
                return;
            }
            _ if load => (rt, self.load(self.place(ra, displacement))),
            _ if store_update || word >> 26 == 31 && extended == if wide { 181 } else { 183 } => {
                let moved = if store_update {
                    register(ra).and_then(|held| held.plus(displacement))
                } else {
                    Held::sum(register(ra), register(rb))
                };
                let stored = register(rt);
                let at = match moved {
                    Some(Held::Stack(at)) => Some(at),
                    _ => None,
                };
                self.store(rt, at);
                if let (Some(at), Some(Held::Stack(stack))) = (at, stored) {
                    self.chain = Some((at, stack));
                }
                (ra, moved)
            }
            14 => (rt, base(ra).and_then(|held| held.plus(low))),
            15 => (rt, base(ra).and_then(|held| held.plus(low << 16))),
            24 => {
                let bits = i64::from(word as u16);
                let value = match register(rt) {
                    Some(Held::Constant(value)) => Some(Held::Constant(value | bits)),
                    other => other.filter(|_| bits == 0),
                };
                (ra, value)
            }
            31 => match extended {
                266 => (rt, Held::sum(register(ra), register(rb))),
                444 => (ra, register(rt).filter(|_| rt == rb)),
                339 if word >> 11 & 0x3ff == 0x100 => (rt, self.registers[LR]),
                467 if word >> 11 & 0x3ff == 0x100 => {
                    self.registers[LR] = register(rt);
                    return;
                }
                _ => {
                    self.written(&instruction);
                    return;
                }
            },
            _ => {
                self.written(&instruction);
                return;
            }
        };
        self.registers[usize::from(to)] = value;
    }

    /// Forget what an instruction may write: its first operand where that is
    /// a general register, though a store reads it, and the base of a load or
    /// a store that updates it.
    fn written(&mut self, instruction: &power::Insn) {
        let operands = instruction.operands();
        if let Some(&power::Op::R(first)) = operands.first() {
            let last = if instruction.mnemonic == "lmw" {
                31
            } else {
                first
            };
            for register in first..=last {
                self.registers[usize::from(register)] = None;
            }
        }
        if instruction.mnemonic.ends_with('u') || instruction.mnemonic.ends_with("ux") {
            for operand in &operands[1.min(operands.len())..] {
                if let power::Op::Mem(_, base) | power::Op::R(base) = *operand {
                    self.registers[usize::from(base)] = None;
                }
            }
        }
    }

    fn step(&mut self, isa: InstructionSet, record: &InstructionRecord) {
        let mut buffer = [0; 15];
        match (isa, record_bytes(record, &mut buffer)) {
            (InstructionSet::Riscv(xlen), Some(bytes)) => self.riscv(xlen, record.address, bytes),
            (InstructionSet::Power(variant), Some(bytes)) => {
                self.power(variant, record.address, bytes);
            }
            _ => *self = Self::UNKNOWN,
        }
    }
}

/// The stack pointer before each instruction of `graph` that every path
/// reaches with one known value, as an offset from its value at entry, where
/// the link register has the address the function returns to. None of any
/// other instruction set.
pub(super) fn offsets(graph: &FunctionGraph, isa: InstructionSet) -> BTreeMap<u64, i64> {
    let index: BTreeMap<u64, usize> = graph
        .blocks
        .iter()
        .enumerate()
        .map(|(at, block)| (block.start, at))
        .collect();
    let (Some(&first), Some(start)) = (index.get(&graph.entry), State::at_entry(isa)) else {
        return BTreeMap::new();
    };
    let mut before: Vec<Option<State>> = vec![None; graph.blocks.len()];
    before[first] = Some(start);
    let mut found = BTreeMap::new();
    let mut queue = VecDeque::from([first]);
    let mut left = graph.blocks.len().saturating_mul(MAX_VISITS);
    while let Some(at) = queue.pop_front() {
        if left == 0 {
            return BTreeMap::new();
        }
        left -= 1;
        let Some(mut state) = before[at] else {
            continue;
        };
        for record in &graph.blocks[at].instructions {
            match state.offset(isa) {
                Some(offset) => found.insert(record.address, offset),
                None => found.remove(&record.address),
            };
            state.step(isa, record);
        }
        for successor in &graph.blocks[at].successors {
            let Some(&next) = index.get(successor) else {
                continue;
            };
            let met = before[next].map_or(state, |old| old.met(&state));
            if before[next] != Some(met) {
                before[next] = Some(met);
                queue.push_back(next);
            }
        }
    }
    found
}

/// Whether the PowerPC instruction `word` is a branch that writes the link
/// register, as every one with the link bit does, also where it is not taken:
/// `bc`, `b`, `bclr` and `bcctr`. The other instructions of opcode 19 are none.
fn links(word: u32) -> bool {
    let branch = match word >> 26 {
        16 | 18 => true,
        19 => matches!(word >> 1 & 0x3ff, 16 | 528),
        _ => false,
    };
    branch && word & 1 != 0
}

/// Whether it does so for the next instruction (`bcl 20,31,$+4`, `bl $+4`):
/// nothing else runs before that one.
fn reads_own_address(word: u32) -> bool {
    let displacement = match word >> 26 {
        16 => word & 0xfffe,
        18 => word & 0x03ff_fffe,
        _ => return false,
    };
    links(word) && displacement == 4
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The offset behind `words`, laid out from 0x1000.
    fn behind(isa: InstructionSet, words: &[u32]) -> Option<i64> {
        let mut state = State::at_entry(isa).unwrap();
        for (index, word) in words.iter().enumerate() {
            let address = 0x1000 + index as u64 * 4;
            match isa {
                InstructionSet::Riscv(xlen) => state.riscv(xlen, address, &word.to_le_bytes()),
                InstructionSet::Power(Variant::Ppc64Le) => {
                    state.power(Variant::Ppc64Le, address, &word.to_le_bytes());
                }
                InstructionSet::Power(variant) => {
                    state.power(variant, address, &word.to_be_bytes());
                }
                _ => unreachable!(),
            }
        }
        state.offset(isa)
    }

    #[test]
    fn a_riscv_function_gives_its_frame_back() {
        let isa = InstructionSet::Riscv(Xlen::Rv64);
        // addi sp,sp,-32; sd ra,24(sp); jal ra,+0x100; ld ra,24(sp);
        // addi sp,sp,32
        let frame = [
            0xfe01_0113,
            0x0011_3c23,
            0x1000_00ef,
            0x0181_3083,
            0x0201_0113,
        ];
        assert_eq!(behind(isa, &[]), Some(0));
        assert_eq!(behind(isa, &frame), Some(0));
        assert_eq!(behind(isa, &frame[..2]), Some(-32));
        // The link register has the address behind the call, or the word of
        // another slot (ld ra,16(sp)).
        assert_eq!(behind(isa, &frame[..3]), None);
        let other = [frame[0], frame[1], frame[2], 0x0101_3083, frame[4]];
        assert_eq!(behind(isa, &other), None);
        // lui t0,0xfffff; addi t0,t0,-16; add sp,sp,t0; and back:
        // lui t0,1; addi t0,t0,16; add sp,sp,t0
        let large = [
            0xffff_f2b7,
            0xff02_8293,
            0x0051_0133,
            0x0000_12b7,
            0x0102_8293,
            0x0051_0133,
        ];
        assert_eq!(behind(isa, &large[..3]), Some(-4112));
        assert_eq!(behind(isa, &large), Some(0));
        // addi s0,sp,0; sub sp,sp,a0; addi sp,s0,0
        let dynamic = [0x0001_0413, 0x40a1_0133, 0x0004_0113];
        assert_eq!(behind(isa, &dynamic[..2]), None);
        assert_eq!(behind(isa, &dynamic), Some(0));
        // jal t0,+0x100: a routine that makes the frame. fld ft1 and ft2
        // are no writes of ra and sp.
        assert_eq!(behind(isa, &[0x1000_02ef]), None);
        assert_eq!(behind(isa, &[0x0005_3087, 0x0005_3107]), Some(0));
        // A 32-bit function stores words: sw ra,12(sp); lw ra,12(sp).
        let isa = InstructionSet::Riscv(Xlen::Rv32);
        let frame = [
            0xff01_0113,
            0x0011_2623,
            0x1000_00ef,
            0x00c1_2083,
            0x0101_0113,
        ];
        assert_eq!(behind(isa, &frame), Some(0));
    }

    #[test]
    fn a_power_function_gives_its_frame_back() {
        // mflr r0; std r0,16(r1); stdu r1,-32(r1); bl; addi r1,r1,32;
        // ld r0,16(r1); mtlr r0
        let frame = [
            0x7c08_02a6,
            0xf801_0010,
            0xf821_ffe1,
            0x4800_0101,
            0x3821_0020,
            0xe801_0010,
            0x7c08_03a6,
        ];
        for variant in [Variant::Ppc64, Variant::Ppc64Le] {
            let isa = InstructionSet::Power(variant);
            assert_eq!(behind(isa, &frame), Some(0));
            assert_eq!(behind(isa, &frame[..3]), Some(-32));
            assert_eq!(behind(isa, &frame[..6]), None);
            // ld r1,0(r1): the back chain, in place of the addition.
            let mut chain = frame;
            chain[4] = 0xe821_0000;
            assert_eq!(behind(isa, &chain), Some(0));
        }
        // stwu r1,-16(r1); mflr r0; stw r0,20(r1); bcl 20,31,$+4;
        // mflr r30; bl; lwz r0,20(r1); mtlr r0; addi r1,r1,16
        let isa = InstructionSet::Power(Variant::Ppc32);
        let frame = [
            0x9421_fff0,
            0x7c08_02a6,
            0x9001_0014,
            0x429f_0005,
            0x7fc8_02a6,
            0x4800_0101,
            0x8001_0014,
            0x7c08_03a6,
            0x3821_0010,
        ];
        assert_eq!(behind(isa, &frame), Some(0));
        assert_eq!(behind(isa, &frame[..4]), None);
        for variant in [Variant::Ppc64, Variant::Ppc64Le, Variant::Ppc32] {
            let isa = InstructionSet::Power(variant);
            // Every branch with the link bit writes the link register: bl $+4;
            // bcl 12,2,$+4; bcl 12,2,$+0x100; beqlrl; beqctrl. The same ones
            // without it do not, nor do isync and crclr cr1*4+eq.
            for word in [
                0x4800_0005,
                0x4182_0005,
                0x4182_0101,
                0x4d82_0021,
                0x4d82_0421,
            ] {
                assert_eq!(behind(isa, &[word]), None, "{word:08x}");
                assert_eq!(behind(isa, &[word & !1]), Some(0), "{word:08x}");
                // mflr r0; the branch; mflr r30; mtlr r0
                let kept = [0x7c08_02a6, word, 0x7fc8_02a6, 0x7c08_03a6];
                let own_address = matches!(word, 0x4800_0005 | 0x4182_0005);
                let expected = own_address.then_some(0);
                assert_eq!(behind(isa, &kept), expected, "{word:08x}");
            }
            for word in [0x4c00_012c, 0x4cc6_3182] {
                assert_eq!(behind(isa, &[word]), Some(0), "{word:08x}");
            }
        }
        // addi r11,r1,16; bl; mr r1,r11: a call does not keep r11.
        let lost = [0x9421_fff0, 0x3961_0010, 0x4800_0101, 0x7d61_5b78];
        assert_eq!(behind(isa, &lost), None);
        // lwzu r9,4(r1) moves the stack pointer; lwz r9,4(r1) does not.
        assert_eq!(behind(isa, &[0x8521_0004]), None);
        assert_eq!(behind(isa, &[0x8121_0004]), Some(0));
    }
}
