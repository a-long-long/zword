//! What a function of a DOS program does with its stack, its registers and
//! the direction flag, followed over all its paths.
//!
//! The lift sees one instruction at a time. Three things need more:
//!
//! - whether a return leads to the caller. DOS code also jumps by pushing an
//!   address and returning to it, which looks the same;
//! - which registers and flags hold a value the function made when it
//!   returns. DOS code has no common convention: a result may be anywhere;
//! - whether the direction flag is known at a string instruction.
//!
//! Assumed, and each function that relies on it says so because it has a
//! call or an interrupt: a call leaves BP as it was, and SP too unless the
//! function called is known to take its arguments off the stack. A store into
//! the stack segment at an address that is not followed is taken not to reach
//! a saved register or the return address, which the return then says. Of a
//! store into another segment nothing is said: `docs/dos.md` does.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{
    Code, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind, Register,
    RflagsBits,
};

/// The registers followed, by index.
pub(crate) const REGISTERS: [&str; 9] = [
    "dos_ax", "dos_cx", "dos_dx", "dos_bx", "dos_si", "dos_di", "dos_bp", "dos_ds", "dos_es",
];
const BP: usize = 6;
/// How many comparisons whose flags reach one point are told apart. Past
/// that they count as one nothing reads.
const MAX_TESTS: usize = 64;
const MANY_TESTS: u64 = u64::MAX;
/// How many words of the stack are followed. Of one stored past that, nothing
/// is known, as of any other.
const MAX_SLOTS: usize = 64;
/// The bit of [`Return::left`] for flags a comparison or `stc` left, and for
/// a direction flag that is set.
pub(crate) const FLAGS: u16 = 1 << 9;
pub(crate) const DIRECTION: u16 = 1 << 10;

/// What an instruction is besides what its bytes say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Plain,
    /// A call, and by how much SP differs after it from before it, when that
    /// is known.
    Call(Option<i64>),
    /// A call of the next instruction: it pushes its own address.
    Address,
    /// An interrupt that comes back, and the registers it may change.
    Interrupt(u16),
}

/// The word a register or a word of the stack held when the function was
/// entered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Word {
    /// Of a register, by its index.
    Register(usize),
    /// Of the stack, by its offset: the offset of the return address at 0
    /// and, for a function called far, its segment at 2.
    Return(i64),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Held {
    /// The value the function was entered with.
    Entry,
    /// What a call or an interrupt left.
    Left,
    /// A value an instruction of the function wrote.
    Written,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    held: [Held; 9],
    /// The word at the entry that a register holds, where that is known.
    words: [Option<Word>; 9],
    /// SP and the address in BP, as offsets from SP at the entry.
    sp: Option<i64>,
    frame: Option<i64>,
    /// A call went by whose effect on SP is assumed.
    assumed: bool,
    /// Words of the stack that hold such a word.
    slots: BTreeMap<i64, Word>,
    /// A store into the stack went by whose place is not known.
    stored: bool,
    /// Instructions that only set flags and whose flags reach this point.
    tests: BTreeSet<u64>,
    /// The direction flag, where the function itself set it.
    direction: Option<bool>,
    /// Whether the function set it on a path to here.
    down: bool,
}

/// How a return leaves the function.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Return {
    pub kind: Target,
    /// The [`REGISTERS`] that hold a value the function made, by bit, with
    /// [`FLAGS`] and [`DIRECTION`].
    pub left: u16,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum Target {
    /// The caller.
    #[default]
    Caller,
    /// The caller, if the calls before left the stack as this function
    /// expects.
    Assumed,
    /// The caller, if no store into the stack before reached the return
    /// address.
    Stored,
    /// One of the function's returns is near and another far, of which only
    /// one leads to a given caller.
    Mixed,
    /// Not known: what is on top of the stack is not known to be the return
    /// address.
    Elsewhere,
}

/// What the lift has to know of the instructions of a function.
#[derive(Debug, Default)]
pub(crate) struct Facts {
    pub returns: BTreeMap<u64, Return>,
    /// The direction flag at the string instructions where it is known.
    pub direction: BTreeMap<u64, bool>,
    /// SP at each return, from SP at the entry, where it is known.
    pub depths: BTreeMap<u64, i64>,
}

/// The [`REGISTERS`] an interrupt may change, by bit.
pub(crate) fn interrupt_changes(vector: u8, service: Option<u8>) -> u16 {
    let changed = crate::ir::dos_interrupt_changes(vector, service);
    REGISTERS
        .iter()
        .enumerate()
        .filter(|(_, name)| changed.contains(name))
        .fold(0, |mask, (index, _)| mask | 1 << index)
}

pub(crate) struct Row {
    pub instruction: Instruction,
    pub kind: Kind,
}

pub(crate) struct Block {
    pub start: u64,
    pub successors: Vec<u64>,
    pub rows: Vec<Row>,
}

fn index(register: Register) -> Option<usize> {
    Some(match register {
        Register::DS => 7,
        Register::ES => 8,
        register => match register.full_register32() {
            Register::EAX => 0,
            Register::ECX => 1,
            Register::EDX => 2,
            Register::EBX => 3,
            Register::ESI => 4,
            Register::EDI => 5,
            Register::EBP => 6,
            _ => return None,
        },
    })
}

/// A register of 16 bits that is followed.
fn word(register: Register) -> Option<usize> {
    index(register).filter(|_| register.size() == 2 || register.is_segment_register())
}

fn writes(access: OpAccess) -> bool {
    !matches!(
        access,
        OpAccess::None | OpAccess::Read | OpAccess::CondRead | OpAccess::NoMemAccess
    )
}

/// Whether the only thing an instruction makes is flags.
fn only_flags(instruction: &Instruction) -> bool {
    use Mnemonic::*;
    match instruction.mnemonic() {
        Cmp | Test | Clc | Stc | Cmc | Sahf | Cmpsb | Cmpsw | Scasb | Scasw => true,
        // `or ax, ax` changes nothing else.
        And | Or => {
            instruction.op1_kind() == OpKind::Register
                && instruction.op0_kind() == OpKind::Register
                && instruction.op0_register() == instruction.op1_register()
        }
        _ => false,
    }
}

impl State {
    fn entry() -> Self {
        Self {
            held: [Held::Entry; 9],
            words: std::array::from_fn(|register| Some(Word::Register(register))),
            sp: Some(0),
            frame: None,
            assumed: false,
            slots: BTreeMap::from([0, 2].map(|offset| (offset, Word::Return(offset)))),
            stored: false,
            tests: BTreeSet::new(),
            direction: None,
            down: false,
        }
    }

    /// Whether joining `other` in changed this state.
    fn join(&mut self, other: &Self) -> bool {
        let before = self.clone();
        for (held, other) in self.held.iter_mut().zip(other.held) {
            *held = (*held).max(other);
        }
        for (word, other) in self.words.iter_mut().zip(other.words) {
            *word = word.filter(|_| *word == other);
        }
        if self.frame != other.frame {
            // It holds the entry value on one path and an address on the
            // other, or two addresses.
            self.held[BP] = Held::Written;
            self.words[BP] = None;
            self.frame = None;
        }
        if self.sp != other.sp {
            self.lose_stack();
        }
        self.assumed |= other.assumed;
        self.slots
            .retain(|offset, word| other.slots.get(offset) == Some(word));
        self.stored |= other.stored;
        self.down |= other.down;
        self.tests.extend(&other.tests);
        if self.tests.len() > MAX_TESTS || self.tests.contains(&MANY_TESTS) {
            self.tests = BTreeSet::from([MANY_TESTS]);
        }
        if self.direction != other.direction {
            self.direction = None;
        }
        *self != before
    }

    fn lose_stack(&mut self) {
        self.sp = None;
        // What is pushed from now on is taken to lie below the return
        // address, where that still is in its place.
        self.slots
            .retain(|&offset, word| *word == Word::Return(offset));
    }

    /// `size` bytes at `offset` get a new value: that of `register`, or
    /// another.
    fn store(&mut self, offset: i64, size: i64, register: Option<usize>) {
        self.slots
            .retain(|&slot, _| slot + 2 <= offset || slot >= offset + size);
        if let Some(word) = register.and_then(|register| self.words[register])
            && size == 2
            && self.slots.len() < MAX_SLOTS
        {
            self.slots.insert(offset, word);
        }
    }

    fn push(&mut self, size: i64, register: Option<usize>) {
        if let Some(sp) = self.sp {
            self.sp = Some(sp - size);
            self.store(sp - size, size, register);
        }
    }

    /// Code that is not read here uses the stack below SP.
    fn drop_below(&mut self) {
        if let Some(sp) = self.sp {
            self.slots.retain(|&offset, _| offset >= sp);
        }
    }

    fn write(&mut self, register: usize) {
        self.set(register, None);
    }

    fn set(&mut self, register: usize, word: Option<Word>) {
        self.held[register] = if word == Some(Word::Register(register)) {
            Held::Entry
        } else {
            Held::Written
        };
        self.words[register] = word;
        if register == BP {
            self.frame = None;
        }
    }

    /// `register` gets the word at `offset` of the stack.
    fn load(&mut self, register: usize, offset: Option<i64>) {
        let word = offset.and_then(|offset| self.slots.get(&offset)).copied();
        self.set(register, word);
    }

    fn pop(&mut self, register: Option<usize>) {
        if let Some(register) = register {
            self.load(register, self.sp);
        }
        self.sp = self.sp.map(|sp| sp + 2);
    }

    /// The offset of a memory operand in the frame: one that is only BP and
    /// a displacement.
    fn frame_offset(&self, instruction: &Instruction) -> Option<i64> {
        (instruction.memory_base() == Register::BP
            && instruction.memory_index() == Register::None
            && instruction.memory_segment() == Register::SS)
            .then_some(self.frame)
            .flatten()
            .map(|frame| frame + i64::from(instruction.memory_displacement32() as i16))
    }

    fn step(&mut self, row: &Row, info: &mut InstructionInfoFactory, read: &mut BTreeSet<u64>) {
        let instruction = &row.instruction;
        let address = instruction.ip();
        match row.kind {
            Kind::Call(change) => {
                for (register, held) in self.held.iter_mut().enumerate() {
                    if register != BP {
                        *held = Held::Left;
                        self.words[register] = None;
                    }
                }
                self.drop_below();
                // What the caller compared, the function called may read.
                read.append(&mut self.tests);
                self.direction = None;
                match change {
                    Some(change) => self.sp = self.sp.map(|sp| sp + change),
                    None => self.assumed = true,
                }
                return;
            }
            Kind::Address => {
                self.push(2, None);
                return;
            }
            Kind::Interrupt(changes) => {
                for (register, held) in self.held.iter_mut().enumerate() {
                    if changes & 1 << register != 0 {
                        *held = Held::Left;
                        self.words[register] = None;
                    }
                }
                self.drop_below();
                if changes & 1 << BP != 0 {
                    self.frame = None;
                }
                read.append(&mut self.tests);
                self.direction = None;
                // Direct disk access leaves the flags on the stack.
                if matches!(instruction.immediate8(), 0x25 | 0x26) {
                    self.push(2, None);
                }
                return;
            }
            Kind::Plain => {}
        }
        if instruction.rflags_read()
            & (RflagsBits::CF
                | RflagsBits::ZF
                | RflagsBits::SF
                | RflagsBits::OF
                | RflagsBits::PF
                | RflagsBits::AF)
            != 0
        {
            read.extend(&self.tests);
        }
        let (first, second) = (instruction.op0_kind(), instruction.op1_kind());
        let to = (first == OpKind::Register).then(|| instruction.op0_register());
        let from = (second == OpKind::Register).then(|| instruction.op1_register());
        let settled = match instruction.mnemonic() {
            Mnemonic::Push if instruction.stack_pointer_increment() == -2 => {
                self.push(2, to.and_then(word));
                true
            }
            Mnemonic::Pop if instruction.stack_pointer_increment() == 2 && to.is_some() => {
                self.pop(to.and_then(word));
                if to == Some(Register::SP) {
                    self.lose_stack();
                }
                true
            }
            Mnemonic::Pusha if instruction.code() == Code::Pushaw => {
                for register in [
                    Some(0),
                    Some(1),
                    Some(2),
                    Some(3),
                    None,
                    Some(6),
                    Some(4),
                    Some(5),
                ] {
                    self.push(2, register);
                }
                true
            }
            Mnemonic::Popa if instruction.code() == Code::Popaw => {
                for register in [
                    Some(5),
                    Some(4),
                    Some(6),
                    None,
                    Some(3),
                    Some(2),
                    Some(1),
                    Some(0),
                ] {
                    self.pop(register);
                }
                true
            }
            Mnemonic::Enter if instruction.code() == Code::Enterw_imm16_imm8 => {
                self.push(2, Some(BP));
                self.write(BP);
                if instruction.immediate8_2nd() == 0 {
                    self.frame = self.sp;
                    self.sp = self.sp.map(|sp| sp - i64::from(instruction.immediate16()));
                } else {
                    self.lose_stack();
                }
                true
            }
            Mnemonic::Leave if instruction.code() == Code::Leavew => {
                self.sp = self.frame;
                self.pop(Some(BP));
                true
            }
            Mnemonic::Mov => match (to, from) {
                (Some(Register::BP), Some(Register::SP)) => {
                    self.write(BP);
                    self.frame = self.sp;
                    true
                }
                (Some(Register::SP), Some(Register::BP)) => {
                    match self.frame {
                        Some(frame) => self.sp = Some(frame),
                        None => self.lose_stack(),
                    }
                    true
                }
                (Some(to), Some(from)) => match (word(to), word(from)) {
                    (Some(to), Some(from)) => {
                        // Of BP, `frame` tells more than its word.
                        self.set(to, self.words[from]);
                        true
                    }
                    _ => false,
                },
                (Some(register), None) if second == OpKind::Memory => {
                    match (word(register), self.frame_offset(instruction)) {
                        (Some(register), Some(offset)) => {
                            self.load(register, Some(offset));
                            true
                        }
                        _ => false,
                    }
                }
                (None, Some(register)) if first == OpKind::Memory => {
                    match (word(register), self.frame_offset(instruction)) {
                        (Some(register), Some(offset)) => {
                            self.store(offset, 2, Some(register));
                            true
                        }
                        _ => false,
                    }
                }
                _ => false,
            },
            Mnemonic::Lea if to == Some(Register::SP) => {
                let displacement = i64::from(instruction.memory_displacement32() as i16);
                let plain = instruction.memory_base() == Register::BP
                    && instruction.memory_index() == Register::None;
                match self.frame.filter(|_| plain) {
                    Some(frame) => self.sp = Some(frame + displacement),
                    None => self.lose_stack(),
                }
                true
            }
            Mnemonic::Add | Mnemonic::Sub
                if to == Some(Register::SP)
                    && matches!(second, OpKind::Immediate16 | OpKind::Immediate8to16) =>
            {
                let amount = i64::from(instruction.immediate(1) as i16);
                let amount = if instruction.mnemonic() == Mnemonic::Add {
                    amount
                } else {
                    -amount
                };
                self.sp = self.sp.map(|sp| sp + amount);
                true
            }
            Mnemonic::Inc | Mnemonic::Dec if to == Some(Register::SP) => {
                let up = instruction.mnemonic() == Mnemonic::Inc;
                self.sp = self.sp.map(|sp| if up { sp + 1 } else { sp - 1 });
                true
            }
            _ => false,
        };
        let used = info.info(instruction);
        if !settled {
            // The width of what `sp` moves by is known also where the
            // instruction is not modeled (`pushf`, `push eax`).
            let moves = i64::from(instruction.stack_pointer_increment());
            if moves < 0 {
                self.push(-moves, None);
            } else {
                self.sp = self.sp.map(|sp| sp + moves);
            }
            for used in used.used_registers() {
                if !writes(used.access()) {
                    continue;
                }
                if let Some(register) = index(used.register()) {
                    self.write(register);
                } else if used.register().full_register32() == Register::ESP && moves == 0 {
                    self.lose_stack();
                }
            }
            if first == OpKind::Memory && writes(used.op0_access()) {
                if let Some(offset) = self.frame_offset(instruction) {
                    let size = instruction.memory_size().size().max(1) as i64;
                    self.store(offset, size, None);
                } else if instruction.memory_segment() == Register::SS {
                    self.stored = true;
                }
            }
        }
        let changed = instruction.rflags_modified();
        if changed & RflagsBits::DF != 0 {
            self.direction = match instruction.mnemonic() {
                Mnemonic::Cld => Some(false),
                Mnemonic::Std => Some(true),
                // The flags come off the stack.
                _ => None,
            };
            self.down = self.direction == Some(true);
        }
        if only_flags(instruction) {
            self.tests = BTreeSet::from([address]);
        } else if changed & RflagsBits::CF != 0 && changed & RflagsBits::ZF != 0 {
            self.tests.clear();
        }
    }

    fn leaves(&self, instruction: &Instruction, read: &BTreeSet<u64>) -> Return {
        let far = matches!(instruction.code(), Code::Retfw | Code::Retfw_imm16);
        let address = |sp: i64| {
            let holds = |offset| self.slots.get(&(sp + offset)) == Some(&Word::Return(offset));
            holds(0) && (!far || holds(2))
        };
        let kind = match self.sp {
            Some(sp) if address(sp) && self.stored => Target::Stored,
            Some(sp) if address(sp) => Target::Caller,
            Some(sp) if !self.assumed || sp == 0 => Target::Elsewhere,
            _ => Target::Assumed,
        };
        let mut left = 0;
        for (register, held) in self.held.iter().enumerate() {
            left |= u16::from(*held == Held::Written) << register;
        }
        if self
            .tests
            .iter()
            .any(|test| *test == MANY_TESTS || !read.contains(test))
        {
            left |= FLAGS;
        }
        if self.down {
            left |= DIRECTION;
        }
        Return { kind, left }
    }
}

/// Follow the function that starts at `entry` over all its paths. `None`: that
/// took more than `most` visits of its blocks.
pub(crate) fn follow(entry: u64, blocks: &[Block], most: usize) -> Option<Facts> {
    let index: BTreeMap<u64, usize> = blocks
        .iter()
        .enumerate()
        .map(|(position, block)| (block.start, position))
        .collect();
    let mut facts = Facts::default();
    let Some(&first) = index.get(&entry) else {
        return Some(facts);
    };
    let mut info = InstructionInfoFactory::new();
    let mut read = BTreeSet::new();
    let mut states: Vec<Option<State>> = vec![None; blocks.len()];
    states[first] = Some(State::entry());
    let mut work = BTreeSet::from([first]);
    // A state only loses knowledge when another is joined in, so each block
    // is visited a bounded number of times: the registers rise twice at
    // most, a word, a slot, SP, BP and the direction are dropped once, and
    // each test arrives once.
    let mut visits = 0;
    while let Some(position) = work.pop_first() {
        visits += 1;
        if visits > most {
            return None;
        }
        let Some(mut state) = states[position].clone() else {
            continue;
        };
        for row in &blocks[position].rows {
            state.step(row, &mut info, &mut read);
        }
        for successor in &blocks[position].successors {
            let Some(&next) = index.get(successor) else {
                continue;
            };
            let changed = match &mut states[next] {
                Some(held) => held.join(&state),
                slot @ None => {
                    *slot = Some(state.clone());
                    true
                }
            };
            if changed {
                work.insert(next);
            }
        }
    }
    let (mut near, mut far) = (false, false);
    for (block, state) in blocks.iter().zip(states) {
        let Some(mut state) = state else {
            continue;
        };
        for row in &block.rows {
            let address = row.instruction.ip();
            if row.instruction.flow_control() == FlowControl::Return {
                let left = state.leaves(&row.instruction, &read);
                match row.instruction.code() {
                    Code::Retnw | Code::Retnw_imm16 => near = true,
                    Code::Retfw | Code::Retfw_imm16 => far = true,
                    _ => {}
                }
                if let Some(sp) = state.sp {
                    facts.depths.insert(address, sp);
                }
                facts.returns.insert(address, left);
            }
            if crate::ir::is_string_instruction(&row.instruction)
                && let Some(direction) = state.direction
            {
                facts.direction.insert(address, direction);
            }
            state.step(row, &mut info, &mut read);
        }
    }
    if near && far {
        for left in facts.returns.values_mut() {
            if matches!(left.kind, Target::Caller | Target::Stored) {
                left.kind = Target::Mixed;
            }
        }
    }
    Some(facts)
}
