//! The depth of the stack behind a call nothing is known of, from the
//! registers a 32-bit x86 function gives back (from 0.2.5,
//! [`ReadRule::Outputs025`](super::ReadRule::Outputs025)).
//!
//! A call through a pointer removes its arguments or leaves them, and the call
//! does not say which. Behind it the walk has lost the stack pointer, and what
//! the function itself removes was not known either.
//!
//! EBX, ESI, EDI and EBP belong to the caller. Where what one of them held at
//! the entry is in one word of the frame, the pop that writes the register
//! last before the function returns reads that word. So the stack pointer is
//! known there ([`Restores`], [`Saves::word_of`]). The rest is checked as in
//! every other function: the pops behind it have to find their own words, and
//! every return the return address.
//!
//! That a function gives these registers back is what the text of each call
//! rests on already. The depth stays unknown where
//!
//! - the value is in two words, or was copied to another register,
//! - a store may have reached the word: one that overlaps it, or one whose
//!   place in the frame is not known,
//! - a path comes to the pop without the save, or goes on from it to a write
//!   of the register.
//!
//! A callee that gets an address in the frame is not taken for one that writes
//! the word, and neither is a store through a pointer from memory or from a
//! callee: code that overwrites the registers its function saved is broken.

use std::collections::{BTreeMap, HashMap};

use iced_x86::{
    ConditionCode, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
    Register,
};

use super::{CallStep, EBP, ESP, ReadRule, VOLATILE, decode, index_of, reads_not_counted};
use crate::analysis::FunctionGraph;

/// EBX, EBP, ESI and EDI, by their bits of `REGISTERS`.
const PRESERVED: u8 = 1 << 3 | 1 << EBP | 1 << 6 | 1 << 7;

/// The pops that write a preserved register last before the function returns.
pub(super) struct Restores(BTreeMap<u64, bool>);

impl Restores {
    /// `None` for a function without such a pop.
    pub(super) fn of(graph: &FunctionGraph) -> Option<Self> {
        let mut factory = InstructionInfoFactory::new();
        // Each block's pops and writes of preserved registers, last first.
        let blocks: Vec<Vec<(u64, u8, bool)>> = graph
            .blocks
            .iter()
            .map(|block| {
                let records = block.instructions.iter().rev();
                records
                    .filter_map(|record| {
                        let Some(instruction) = decode(record) else {
                            return Some((record.address, PRESERVED, false));
                        };
                        let written = preserved_written(&mut factory, &instruction);
                        let pop = popped(&instruction).is_some();
                        (written != 0).then_some((record.address, written, pop))
                    })
                    .collect()
            })
            .collect();
        let numbers: HashMap<u64, usize> = (graph.blocks.iter().enumerate())
            .map(|(number, block)| (block.start, number))
            .collect();
        // The registers written on a path from each block's start.
        let mut ahead: Vec<u8> = blocks
            .iter()
            .map(|writes| writes.iter().fold(0, |all, (_, written, _)| all | written))
            .collect();
        let behind = |ahead: &[u8], number: usize| {
            let successors = graph.blocks[number].successors.iter();
            successors
                .filter_map(|successor| numbers.get(successor))
                .fold(0, |all, &next| all | ahead[next])
        };
        loop {
            let mut changed = false;
            for number in (0..blocks.len()).rev() {
                let written = ahead[number] | behind(&ahead, number);
                changed |= written != ahead[number];
                ahead[number] = written;
            }
            if !changed {
                break;
            }
        }
        let mut last = BTreeMap::new();
        for (number, writes) in blocks.iter().enumerate() {
            let mut later = behind(&ahead, number);
            for &(address, written, pop) in writes {
                if pop {
                    *last.entry(address).or_insert(true) &= later & written == 0;
                }
                later |= written;
            }
        }
        last.values().any(|&last| last).then_some(Self(last))
    }

    pub(super) fn is_last(&self, address: u64) -> bool {
        self.0.get(&address) == Some(&true)
    }
}

/// The 32-bit register a pop writes.
fn popped(instruction: &Instruction) -> Option<usize> {
    (instruction.mnemonic() == Mnemonic::Pop
        && instruction.op0_kind() == OpKind::Register
        && instruction.op0_register().size() == 4)
        .then(|| index_of(instruction.op0_register()))
        .flatten()
}

fn is_write(access: OpAccess) -> bool {
    matches!(
        access,
        OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
    )
}

/// Whether the instruction leaves its register as it is: `mov edi, edi`.
fn changes_nothing(instruction: &Instruction) -> bool {
    matches!(instruction.mnemonic(), Mnemonic::Mov | Mnemonic::Lea)
        && reads_not_counted(ReadRule::Outputs025, instruction).is_some()
}

/// The registers an instruction writes, in whole or in part. A call leaves the
/// preserved ones as they are.
fn written(factory: &mut InstructionInfoFactory, instruction: &Instruction) -> u8 {
    if changes_nothing(instruction) {
        return 0;
    }
    let used = factory.info(instruction).used_registers();
    used.iter()
        .filter(|used| is_write(used.access()))
        .filter_map(|used| index_of(used.register()))
        .fold(0, |all, index| all | 1 << index)
}

fn preserved_written(factory: &mut InstructionInfoFactory, instruction: &Instruction) -> u8 {
    match instruction.flow_control() {
        FlowControl::Call | FlowControl::IndirectCall => 0,
        _ => written(factory, instruction) & PRESERVED,
    }
}

/// Where the value is that a preserved register held at the entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Value {
    Known {
        /// The word of the frame that holds it, by its offset from the return
        /// address. Without one it is in the register alone.
        word: Option<i64>,
        /// Whether the register may hold it.
        held: bool,
    },
    /// Not known, or in more than one word.
    Unknown,
}

impl Value {
    fn join(self, other: Self) -> Self {
        match (self, other) {
            (
                Self::Known { word, held },
                Self::Known {
                    word: same,
                    held: other,
                },
            ) if word == same => Self::Known {
                word,
                held: held | other,
            },
            _ => Self::Unknown,
        }
    }

    /// The register is stored at `place`, or somewhere.
    fn store(&mut self, place: Option<i64>) {
        *self = match (*self, place) {
            (
                Self::Known {
                    word: None,
                    held: true,
                },
                Some(place),
            ) => Self::Known {
                word: Some(place),
                held: true,
            },
            // A value of the function's own.
            (known @ Self::Known { held: false, .. }, _) => known,
            _ => Self::Unknown,
        };
    }

    /// The register gets another value.
    fn write(&mut self) {
        *self = match *self {
            Self::Known {
                word: word @ Some(_),
                ..
            } => Self::Known { word, held: false },
            _ => Self::Unknown,
        };
    }

    /// The bytes from `start` to `end` no longer hold what they did.
    fn lose(&mut self, start: i64, end: i64) {
        if matches!(*self, Self::Known { word: Some(word), .. } if word < end && start < word + 4) {
            *self = Self::Unknown;
        }
    }
}

/// What a register may point to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Points {
    /// Nothing that comes from the stack pointer.
    Elsewhere,
    /// The frame, at this offset from the return address.
    At(i64),
    /// The frame, at a place that is not known.
    Frame,
}

impl Points {
    fn at(place: Option<i64>) -> Self {
        place.map_or(Self::Frame, Self::At)
    }

    fn plus(self, offset: i64) -> Self {
        match self {
            Self::At(place) => Self::At(place + offset),
            other => other,
        }
    }
}

/// Where a store goes.
enum Place {
    Elsewhere,
    Bytes(i64, i64),
    Frame,
}

/// The preserved registers and the pointers into the frame at one instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Saves {
    values: [Value; 8],
    /// ESP has no entry, and EBP only where the walk does not know it.
    points: [Points; 8],
}

/// The stack pointer and the frame pointer around one instruction.
#[derive(Debug, Clone, Copy)]
pub(super) struct Pointers {
    pub esp: Option<i64>,
    pub ebp: Option<i64>,
}

impl Saves {
    pub(super) fn entry() -> Self {
        Self {
            values: std::array::from_fn(|index| match PRESERVED & (1 << index) {
                0 => Value::Unknown,
                _ => Value::Known {
                    word: None,
                    held: true,
                },
            }),
            points: [Points::Elsewhere; 8],
        }
    }

    pub(super) fn join(&self, other: &Self) -> Self {
        Self {
            values: std::array::from_fn(|index| self.values[index].join(other.values[index])),
            points: std::array::from_fn(|index| {
                if self.points[index] == other.points[index] {
                    self.points[index]
                } else {
                    Points::Frame
                }
            }),
        }
    }

    /// The word that a pop which restores its register reads.
    pub(super) fn word_of(&self, instruction: &Instruction) -> Option<i64> {
        match self.values[popped(instruction)?] {
            Value::Known { word, .. } => word,
            Value::Unknown => None,
        }
    }

    fn points(&self, before: Pointers, register: Register) -> Points {
        match index_of(register) {
            Some(ESP) => Points::at(before.esp),
            Some(EBP) if before.ebp.is_some() => Points::at(before.ebp),
            Some(index) => self.points[index],
            None => Points::Elsewhere,
        }
    }

    /// What follows from one instruction. `before` and `after` are the
    /// pointers around it.
    pub(super) fn follow(
        &mut self,
        factory: &mut InstructionInfoFactory,
        (before, after): (Pointers, Pointers),
        instruction: &Instruction,
        step: Option<CallStep>,
    ) {
        if matches!(step, Some(CallStep::Frame { .. })) {
            // A helper that saves registers for its caller.
            self.values = [Value::Unknown; 8];
            self.points = [Points::Frame; 8];
            return;
        }
        if step.is_some() {
            for index in 0..8 {
                if VOLATILE & (1 << index) != 0 {
                    self.points[index] = Points::Elsewhere;
                }
            }
        } else {
            self.follow_stores(factory, before, instruction);
            let written = written(factory, instruction);
            let points = std::array::from_fn(|index| match written & (1 << index) {
                0 => self.points[index],
                _ => self.pointed(before, instruction, index),
            });
            self.points = points;
            for index in 0..8 {
                if written & (1 << index) != 0 {
                    self.values[index].write();
                }
            }
            if let Some(index) = popped(instruction) {
                self.pop(index, before.esp);
            } else if instruction.mnemonic() == Mnemonic::Leave {
                self.pop(EBP, before.ebp);
            }
        }
        // What lies below the stack pointer is no longer allocated.
        if let Some(esp) = after.esp {
            for value in &mut self.values {
                value.lose(i64::MIN / 2, esp);
            }
        }
    }

    /// The register `index` got what lies at the stack pointer `esp`. As a
    /// value of its own it is written already.
    fn pop(&mut self, index: usize, esp: Option<i64>) {
        let Value::Known {
            word: Some(word),
            held,
        } = &mut self.values[index]
        else {
            return;
        };
        match esp {
            Some(esp) if esp == *word => {
                self.values[index] = Value::Known {
                    word: None,
                    held: true,
                };
            }
            Some(_) => {}
            // It may be the word that has the value, which is still there.
            None => *held = true,
        }
    }

    /// The memory an instruction writes, and the preserved registers it
    /// copies.
    fn follow_stores(
        &mut self,
        factory: &mut InstructionInfoFactory,
        before: Pointers,
        instruction: &Instruction,
    ) {
        let operand = |number| {
            (number < instruction.op_count() && instruction.op_kind(number) == OpKind::Register)
                .then(|| index_of(instruction.op_register(number)))
                .flatten()
        };
        match instruction.mnemonic() {
            // They write below everything allocated.
            Mnemonic::Push | Mnemonic::Pushf | Mnemonic::Pushfd => {
                if let Some(index) = operand(0) {
                    let whole = instruction.op0_register().size() == 4;
                    let place = before.esp.filter(|_| whole).map(|esp| esp - 4);
                    self.values[index].store(place);
                }
                return;
            }
            Mnemonic::Enter => {
                self.values[EBP].store(before.esp.map(|esp| esp - 4));
                return;
            }
            Mnemonic::Pushad | Mnemonic::Pusha => {
                for value in &mut self.values {
                    value.store(None);
                }
                return;
            }
            _ => {}
        }
        let mut place = Place::Elsewhere;
        for memory in factory.info(instruction).used_memory() {
            if !is_write(memory.access()) {
                continue;
            }
            let (base, index) = (memory.base(), memory.index());
            let points = match (self.points(before, base), self.points(before, index)) {
                (points, Points::Elsewhere) if index == Register::None => points,
                (Points::Elsewhere, Points::Elsewhere) => Points::Elsewhere,
                _ => Points::Frame,
            };
            let size = memory.memory_size().size() as i64;
            place = match points.plus(i64::from(memory.displacement() as i32)) {
                Points::Elsewhere => Place::Elsewhere,
                Points::At(start) if size > 0 && instruction.mnemonic() != Mnemonic::Pop => {
                    let repeated = instruction.has_rep_prefix() || instruction.has_repne_prefix();
                    let end = if repeated { i64::MAX / 2 } else { start + size };
                    Place::Bytes(start, end)
                }
                _ => Place::Frame,
            };
            for value in &mut self.values {
                match place {
                    Place::Elsewhere => {}
                    Place::Bytes(start, end) => value.lose(start, end),
                    Place::Frame => value.lose(i64::MIN / 2, i64::MAX / 2),
                }
            }
        }
        // `mov [ebp-4], ebx`, `mov eax, ebx`, `xchg eax, ebx`.
        let copied = match instruction.mnemonic() {
            Mnemonic::Xchg => [operand(0), operand(1)],
            Mnemonic::Mov if !changes_nothing(instruction) => [operand(1), None],
            // `cmovne eax, ebx`.
            _ if instruction.condition_code() != ConditionCode::None => [operand(1), None],
            _ => [None; 2],
        };
        for index in copied.into_iter().flatten() {
            let whole = instruction.op_register(1).size() == 4;
            self.values[index].store(match place {
                Place::Bytes(start, _) if whole && instruction.op0_kind() == OpKind::Memory => {
                    Some(start)
                }
                _ => None,
            });
        }
    }

    /// Where the register `index`, which the instruction writes, points to.
    fn pointed(&self, before: Pointers, instruction: &Instruction, index: usize) -> Points {
        let operand = |number| {
            (number < instruction.op_count() && instruction.op_kind(number) == OpKind::Register)
                .then(|| instruction.op_register(number))
        };
        let immediate = || i64::from(instruction.immediate(1) as i32);
        let by_immediate = instruction.op_count() == 2
            && matches!(
                instruction.op1_kind(),
                OpKind::Immediate8to32 | OpKind::Immediate32
            );
        match instruction.mnemonic() {
            // `xor edi, edi`.
            _ if reads_not_counted(ReadRule::Outputs025, instruction).is_some() => {
                Points::Elsewhere
            }
            Mnemonic::Pop | Mnemonic::Popa | Mnemonic::Popad | Mnemonic::Leave => Points::Elsewhere,
            Mnemonic::Enter => Points::Frame,
            Mnemonic::Mov => {
                operand(1).map_or(Points::Elsewhere, |source| self.points(before, source))
            }
            Mnemonic::Lea => {
                let base = self.points(before, instruction.memory_base());
                match self.points(before, instruction.memory_index()) {
                    _ if instruction.memory_index() == Register::None => {
                        base.plus(i64::from(instruction.memory_displacement32() as i32))
                    }
                    Points::Elsewhere if base == Points::Elsewhere => Points::Elsewhere,
                    _ => Points::Frame,
                }
            }
            Mnemonic::Add if by_immediate => self.own(before, index).plus(immediate()),
            Mnemonic::Sub if by_immediate => self.own(before, index).plus(-immediate()),
            // Of the operands and, for `stosd`, of the register itself.
            _ => {
                let mut sources = (0..2)
                    .filter_map(operand)
                    .map(|used| self.points(before, used));
                if sources.any(|points| points != Points::Elsewhere)
                    || self.own(before, index) != Points::Elsewhere
                {
                    Points::Frame
                } else {
                    Points::Elsewhere
                }
            }
        }
    }

    fn own(&self, before: Pointers, index: usize) -> Points {
        self.points(before, super::REGISTERS[index].0)
    }
}

/// Whether an instruction reads through the stack pointer or takes it as a
/// value: where its place is not known, neither is what it reads.
pub(super) fn uses_stack_pointer(instruction: &Instruction) -> bool {
    if instruction.op0_kind() == OpKind::Register && instruction.op0_register() == Register::ESP
        || matches!(instruction.mnemonic(), Mnemonic::Cmp | Mnemonic::Test)
    {
        return false;
    }
    (0..instruction.op_count()).any(|number| match instruction.op_kind(number) {
        OpKind::Register => instruction.op_register(number) == Register::ESP,
        OpKind::Memory => {
            instruction.memory_base() == Register::ESP
                || instruction.memory_index() == Register::ESP
        }
        _ => false,
    })
}
