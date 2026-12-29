//! Which argument registers hold a value the function read itself after it
//! put it there.
//!
//! Compilers use a free argument register for a temporary: `mov r2, #0; mov
//! r3, #0; strd r2, r3, [sp]` in front of `exp(x)`, whose argument is in D0.
//! At the call the two still hold what the function wrote, and nothing of
//! the call says that it takes no such argument. That the function read the
//! registers does: a value put there for the callee is read by the callee.
//! Unoptimized code often sets the temporary several branches before the
//! call, so the whole function is followed. The reader can also lie on the
//! other side of a branch: `mov x4, x0` keeps a pointer for the normal path,
//! and the path that reports an error calls with it still in X4.
//!
//! One use of such a register says more: `mov x2, #0x407f800000000000; fmov
//! d0, x2; bl f`. X2 brought the number to the register that passes it
//! ([`ReadSince::brought`]).

use std::cell::{OnceCell, RefCell};
use std::collections::BTreeMap;
use std::ops::ControlFlow;
use std::rc::Rc;

use smallvec::{SmallVec, smallvec};

use super::guard_registers::Spent;
use crate::ir::{CallConvention, Effect, FunctionIr, InstructionIr, Location};
use crate::ssa::{Read, Variable, effect_variables, simple_effect_variables};

/// The answers for one function. The function is followed at the first
/// question about a register it did read like that.
pub(super) struct ReadSince<'a> {
    ir: &'a FunctionIr,
    /// What the stack protector spent, by address.
    spent: Vec<Spent>,
    /// Registers with a value from in front of an earlier call, by address
    /// (`kept_registers::carried`).
    carried: BTreeMap<u64, Vec<&'static str>>,
    /// Whether the lists of calls go on by what the callee reads
    /// (`calls::goes_on_by_reads`).
    goes_on: bool,
    /// Start and index of every block, by start.
    starts: OnceCell<Vec<(u64, usize)>>,
    /// Every block with one behind it, by the latter.
    edges: OnceCell<Vec<(usize, usize)>>,
    flow: RefCell<Option<Rc<Flow>>>,
}

/// The answer of [`ReadSince::brought`], as masks over the argument registers of
/// a convention.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Brought {
    /// A constant, only moved.
    pub moved: u32,
    /// Converted from an integer, or no constant of the block. `f(n,
    /// (double)n)` and `f(bits, x)` with the bits of `x` do that with an
    /// argument.
    pub doubtful: u32,
}

/// What an instruction makes the value of a register of.
enum Source {
    Constant,
    /// Of what the register held, as `movk` does.
    Itself,
    Other,
}

fn is_call(effect: &Effect) -> bool {
    matches!(effect, Effect::Call { .. } | Effect::AbiCall { .. })
}

/// How often [`Flow::needed`] goes over the blocks at most. Code without
/// loops takes two rounds, and each nested loop one more.
const NEEDED_ROUNDS: usize = 16;

/// The registers written on some path since the entry or the last call, as
/// masks over the argument registers of a convention.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct State {
    /// Written, and not read since.
    set: u32,
    /// Written, and read since.
    read: u32,
    /// Left by the stack protector, and not written since.
    spent: u32,
}

/// What one block does to a [`State`].
#[derive(Debug, Clone, Copy, Default)]
struct Step {
    /// The state behind the block where nothing reaches it.
    own: State,
    /// Registers read before the block writes them.
    reads: u32,
    /// Registers whose state in front of the block no longer matters.
    ends: u32,
}

/// Most blocks one question goes back through, and most it looks at on the
/// ways that leave the one to the call. Behind them the whole function is
/// followed, once for all questions.
const MAX_BLOCKS_BACK: usize = 32;
const MAX_BLOCKS_AHEAD: usize = 32;

struct Flow {
    convention: CallConvention,
    /// The state in front of each block.
    before: Vec<State>,
}

impl State {
    fn join(self, other: Self) -> Self {
        Self {
            set: self.set | other.set,
            read: self.read | other.read,
            spent: self.spent | other.spent,
        }
    }

    /// The state where `registers` are read further on, on this path or on
    /// another one.
    fn needed(self, registers: u32) -> Self {
        Self {
            set: self.set & !registers,
            read: self.read | self.set & registers,
            spent: self.spent,
        }
    }
}

/// The registers among `registers` that `instruction` reads and writes, as
/// masks; `None` for a call and for an instruction whose registers are not
/// known.
fn accesses(registers: &[&str], schema: u32, instruction: &InstructionIr) -> Option<(u32, u32)> {
    let (mut reads, mut writes) = (0, 0);
    for effect in &instruction.effects {
        let (read, written) = effect_accesses(registers, schema, effect)?;
        reads |= read;
        writes |= written;
    }
    Some((reads, writes))
}

/// The same for one effect.
fn effect_accesses(registers: &[&str], schema: u32, effect: &Effect) -> Option<(u32, u32)> {
    let bit = |variable: &Read<'_>| {
        registers
            .iter()
            .position(|register| is_register(variable, register))
            .map_or(0, |index| 1u32 << index)
    };
    if is_call(effect) {
        return None;
    }
    let (mut read, mut written) = (0, 0);
    let simple = simple_effect_variables(
        effect,
        schema,
        &mut |variable| read |= bit(&variable),
        &mut |variable| written |= bit(&variable),
    );
    if simple == Some(true) {
        return Some((read, written));
    }
    let (read, written) = match simple {
        None => effect_variables(effect, schema),
        Some(_) => None,
    }
    .or_else(|| super::ssa_build::registers_of(effect))?;
    let mask = |variables: &mut dyn Iterator<Item = Variable>| {
        variables.fold(0, |mask, one| mask | bit(&Read::Variable(one)))
    };
    Some((mask(&mut read.into_iter()), mask(&mut written.into_iter())))
}

/// Whether an instruction behind the last call of `front` may write one of
/// `registers`, by the first letter of what it writes.
fn sets_one(registers: &[&str], front: &[InstructionIr]) -> bool {
    let first = |root: &str| root.as_bytes().first().copied();
    let behind = front
        .iter()
        .rev()
        .take_while(|instruction| !instruction.effects.iter().any(is_call));
    behind
        .flat_map(|instruction| &instruction.effects)
        .any(|effect| match effect {
            Effect::Write {
                destination: Location::Register { slice },
                ..
            } => registers
                .iter()
                .any(|name| first(name) == first(&slice.root)),
            Effect::Write { .. } | Effect::Flags { .. } => false,
            _ => true,
        })
}

/// Whether an effect reads or writes memory, or may do so.
fn in_memory(effect: &Effect, schema: u32) -> bool {
    effect_variables(effect, schema)
        .or_else(|| super::ssa_build::registers_of(effect))
        .is_none_or(|(read, written)| {
            read.contains(&Variable::Memory) || written.contains(&Variable::Memory)
        })
}

/// What `instruction`, which writes `register`, makes its value of.
fn source(register: &str, schema: u32, instruction: &InstructionIr) -> Source {
    let own = |variable: &Variable| match variable {
        Variable::Register { root } => root.as_str() == register,
        _ => false,
    };
    let mut found = Source::Constant;
    for effect in &instruction.effects {
        let Some((read, written)) =
            effect_variables(effect, schema).or_else(|| super::ssa_build::registers_of(effect))
        else {
            return Source::Other;
        };
        if !written.iter().any(own) {
            continue;
        }
        if !read.iter().all(own) {
            return Source::Other;
        }
        if !read.is_empty() {
            found = Source::Itself;
        }
    }
    found
}

/// Whether `variable` is `register`. The names are a few bytes long, and most
/// differ in one of the first: no call to compare them.
fn is_register(variable: &Read<'_>, register: &str) -> bool {
    let root = match variable {
        Read::Root(root) => root,
        Read::Variable(Variable::Register { root }) => root.as_str(),
        Read::Variable(_) => return false,
    };
    root.len() == register.len() && root.bytes().zip(register.bytes()).all(|(a, b)| a == b)
}

impl Step {
    fn instruction(
        &mut self,
        registers: &[&str],
        schema: u32,
        instruction: &InstructionIr,
        spent: &[Spent],
    ) {
        // Every effect of an instruction reads the registers as they were in
        // front of it: `xor edi, edi` sets the register and the flags, and
        // the flags are no later reader of it.
        let Some((reads, writes)) = accesses(registers, schema, instruction) else {
            // Behind a call, or an instruction whose registers are not
            // known, nothing is.
            self.own = State::default();
            self.ends = u32::MAX;
            return;
        };
        self.own.read |= self.own.set & reads;
        self.own.set &= !reads;
        self.reads |= reads & !self.ends;
        self.own.set |= writes;
        self.own.read &= !writes;
        self.own.spent &= !writes;
        self.ends |= writes;
        let from = spent.partition_point(|spent| spent.address < instruction.address);
        for spent in spent[from..]
            .iter()
            .take_while(|spent| spent.address == instruction.address)
        {
            if let Some(index) = registers.iter().position(|root| spent.root == *root) {
                self.own.spent |= 1 << index;
            }
        }
    }

    fn after(&self, before: State) -> State {
        State {
            set: self.own.set | before.set & !self.ends & !self.reads,
            read: self.own.read | (before.read | before.set & self.reads) & !self.ends,
            spent: self.own.spent | before.spent & !self.ends,
        }
    }
}

impl<'a> ReadSince<'a> {
    /// `spent`: the registers of `ir` the stack protector left something in
    /// (`guard_registers::find`), by address.
    pub(super) fn new(ir: &'a FunctionIr, spent: Vec<Spent>) -> Self {
        Self {
            ir,
            spent,
            carried: BTreeMap::new(),
            goes_on: false,
            starts: OnceCell::new(),
            edges: OnceCell::new(),
            flow: RefCell::new(None),
        }
    }

    pub(super) fn with_carried(mut self, carried: BTreeMap<u64, Vec<&'static str>>) -> Self {
        self.carried = carried;
        self
    }

    pub(super) fn with_lists_by_reads(mut self, goes_on: bool) -> Self {
        self.goes_on = goes_on;
        self
    }

    pub(super) fn goes_on_by_reads(&self) -> bool {
        self.goes_on
    }

    /// The argument registers of `convention` that hold, at the call or jump at
    /// `address`, what they held in front of an earlier call that leaves them
    /// alone, as the mask of [`Self::at`].
    pub(super) fn carried(&self, address: u64, convention: CallConvention) -> u32 {
        let Some(carried) = self.carried.get(&address) else {
            return 0;
        };
        let registers = super::calls::argument_registers(convention)
            .iter()
            .enumerate();
        let registers = registers.filter(|(_, root)| carried.contains(*root));
        registers.fold(0, |mask, (index, _)| mask | 1 << index)
    }

    fn starts(&self) -> &[(u64, usize)] {
        self.starts.get_or_init(|| {
            let mut starts: Vec<_> = self
                .ir
                .blocks
                .iter()
                .enumerate()
                .map(|(index, block)| (block.start, index))
                .collect();
            starts.sort_unstable();
            starts
        })
    }

    fn edges(&self) -> &[(usize, usize)] {
        self.edges.get_or_init(|| {
            let mut edges: Vec<_> = self
                .ir
                .blocks
                .iter()
                .enumerate()
                .flat_map(|(index, block)| {
                    let next = block.successors.iter();
                    next.filter_map(move |&start| Some((self.block_at(start)?, index)))
                })
                .collect();
            edges.sort_unstable();
            edges
        })
    }

    fn block_at(&self, start: u64) -> Option<usize> {
        let starts = self.starts();
        let at = starts.binary_search_by_key(&start, |&(start, _)| start);
        Some(starts[at.ok()?].1)
    }

    /// Whether one path to the end of `front`, the first instructions of the
    /// block at `index`, reads what it last wrote to `register`, or one that
    /// leaves it behind that write. The paths are followed from there back to
    /// the write, which mostly is near. `None` when it is not within
    /// [`MAX_BLOCKS_BACK`].
    fn read_on_a_path(
        &self,
        register: &str,
        index: usize,
        front: &[InstructionIr],
    ) -> Option<bool> {
        let schema = self.ir.schema_version;
        let read = match back(register, schema, front, false) {
            ControlFlow::Break(answer) => return Some(answer == Some(true)),
            ControlFlow::Continue(read) => read,
        };
        let edges = self.edges();
        // The blocks gone through, each with whether a read follows it.
        let mut seen: SmallVec<[(usize, bool); MAX_BLOCKS_BACK]> = SmallVec::new();
        let mut work: SmallVec<[(usize, bool); 8]> = smallvec![(index, read)];
        let mut unread = SmallVec::new();
        while let Some((index, read)) = work.pop() {
            let first = edges.partition_point(|&(block, _)| block < index);
            for &(_, before) in edges[first..].iter().take_while(|(to, _)| *to == index) {
                if seen.contains(&(before, read)) {
                    continue;
                }
                if seen.len() == MAX_BLOCKS_BACK {
                    return None;
                }
                seen.push((before, read));
                let instructions = &self.ir.blocks[before].instructions;
                match back(register, schema, instructions, read) {
                    ControlFlow::Break(Some(true)) => return Some(true),
                    ControlFlow::Break(Some(false)) => {
                        if self.read_ahead(register, before, &mut unread)? {
                            return Some(true);
                        }
                    }
                    ControlFlow::Break(None) => {}
                    ControlFlow::Continue(read) => {
                        let read = read || self.read_ahead(register, before, &mut unread)?;
                        work.push((before, read));
                    }
                }
            }
        }
        Some(false)
    }

    /// Whether a path behind the block at `index` reads `register` before it
    /// writes it or a call ends it. `unread` has the blocks at whose start
    /// none does, for the next question about this register. `None` when that
    /// takes more than [`MAX_BLOCKS_AHEAD`].
    fn read_ahead(
        &self,
        register: &str,
        index: usize,
        unread: &mut SmallVec<[usize; MAX_BLOCKS_AHEAD]>,
    ) -> Option<bool> {
        let known = unread.len();
        let mut work: SmallVec<[usize; 8]> = smallvec![index];
        while let Some(index) = work.pop() {
            for &start in &self.ir.blocks[index].successors {
                let Some(next) = self.block_at(start).filter(|next| !unread.contains(next)) else {
                    continue;
                };
                if unread.len() == MAX_BLOCKS_AHEAD {
                    return None;
                }
                unread.push(next);
                let block = &self.ir.blocks[next];
                match ahead(register, self.ir.schema_version, &block.instructions) {
                    Some(true) => {
                        unread.truncate(known);
                        return Some(true);
                    }
                    Some(false) => {}
                    None => work.push(next),
                }
            }
        }
        Some(false)
    }

    /// The argument registers of `convention` that hold, at the call or jump
    /// at `address`, a value the function read after it wrote it, as a mask
    /// over the convention's argument registers. A register is among them
    /// where one path to the call is like that: what is set for a call is
    /// set on every path. So is one whose value a path that leaves the way
    /// to the call reads.
    ///
    /// None is given where the function did not read the one at `last` like
    /// that: it was set for the call, and what holds of a register before it
    /// changes nothing (`calls::settled_arguments`). That one is looked at
    /// alone, and mostly the instructions in front of the call say it.
    pub(super) fn at(&self, address: u64, convention: CallConvention, last: usize) -> u32 {
        let Some((index, instructions)) = self.in_front(address) else {
            return 0;
        };
        let Some(register) = super::calls::argument_registers(convention).get(last) else {
            return 0;
        };
        if self.read_on_a_path(register, index, instructions) == Some(false) {
            return 0;
        }
        let read = self.followed(convention, index, instructions).read;
        if read & (1 << last) == 0 { 0 } else { read }
    }

    /// The argument registers of `convention` that hold, at the call or jump
    /// at `address`, what the stack protector left there, as the mask of
    /// [`Self::at`]. One path to the call is enough: an argument is set on
    /// every one.
    pub(super) fn spent(&self, address: u64, convention: CallConvention) -> u32 {
        if self.spent.is_empty() {
            return 0;
        }
        self.in_front(address).map_or(0, |(index, front)| {
            self.followed(convention, index, front).spent
        })
    }

    /// The argument registers of `convention` that only brought a number to a
    /// floating-point argument register of the call or jump at `address`, as
    /// the mask of [`Self::at`]. Each was written in the block of the call and
    /// behind the call before it, every instruction that read it since put it,
    /// as it is or converted, into such a register alone, and that one holds
    /// it up to the call, where nothing else read it. Compilers build a
    /// constant in that way. What was loaded, computed or received may as well
    /// be an argument whose bits are passed twice.
    pub(super) fn brought(&self, address: u64, convention: CallConvention) -> Brought {
        // Under the Microsoft convention there are four, and an argument is in
        // one of the two registers of its position. A variadic callee gets it
        // in both.
        let floats = match convention {
            CallConvention::MicrosoftX64 => {
                let all: &'static [&'static str] = &super::calls::SYSV_VECTOR_ARGUMENTS;
                &all[..4]
            }
            _ => super::arm_vectors::registers(convention).unwrap_or(&[]),
        };
        let Some((_, front)) = self.in_front(address).filter(|_| !floats.is_empty()) else {
            return Brought::default();
        };
        if !sets_one(floats, front) {
            return Brought::default();
        }
        let registers = super::calls::argument_registers(convention);
        let schema = self.ir.schema_version;
        // Looked at from the call back: the registers written or put to
        // another use, those that went into a floating-point register, those
        // of them that were written, those converted on the way, and the
        // floating-point ones put to another use.
        let (mut done, mut filled, mut brought, mut converted, mut used) = (0, 0, 0, 0, 0);
        // Those of them whose value is not followed to its first write yet, and
        // those that hold no constant.
        let (mut followed, mut varied) = (0u32, 0u32);
        for instruction in front.iter().rev() {
            let Some((reads, writes)) = accesses(registers, schema, instruction) else {
                break;
            };
            let Some((float_reads, float_writes)) = accesses(floats, schema, instruction) else {
                break;
            };
            let new = writes & filled & !done;
            brought |= new;
            followed |= new;
            for (index, register) in registers.iter().enumerate() {
                let bit = 1 << index;
                if followed & writes & bit != 0 {
                    match source(register, schema, instruction) {
                        Source::Itself => continue,
                        Source::Constant => {}
                        Source::Other => varied |= bit,
                    }
                    followed &= !bit;
                }
            }
            done |= writes;
            if reads & !done == 0 {
                used |= float_reads | float_writes;
            } else if writes == 0
                && float_writes.is_power_of_two()
                && float_writes & used == 0
                && (convention != CallConvention::MicrosoftX64 || float_writes & reads == 0)
                && !instruction.effects.iter().any(|one| in_memory(one, schema))
            {
                filled |= reads;
                let is_move = |effect: &Effect| matches!(effect, Effect::Write { .. });
                if !instruction.effects.iter().all(is_move) {
                    converted |= reads & !done;
                }
            } else {
                done |= reads;
                used |= float_reads | float_writes;
            }
        }
        let doubtful = brought & (converted | varied | followed);
        Brought {
            moved: brought & !doubtful,
            doubtful,
        }
    }

    /// The block with the call at `address`, and what stands in front of the
    /// call there.
    fn in_front(&self, address: u64) -> Option<(usize, &'a [InstructionIr])> {
        let starts = self.starts();
        let after = starts.partition_point(|&(start, _)| start <= address);
        let &(_, index) = starts.get(after.checked_sub(1)?)?;
        let instructions = &self.ir.blocks[index].instructions;
        let end = instructions.partition_point(|instruction| instruction.address < address);
        Some((index, &instructions[..end]))
    }

    /// The registers at the end of `front`, the first instructions of the
    /// block at `index`, with the whole function followed.
    fn followed(&self, convention: CallConvention, index: usize, front: &[InstructionIr]) -> State {
        let registers = super::calls::argument_registers(convention);
        let known = self.flow.borrow().clone();
        let flow = known
            .filter(|flow| flow.convention == convention)
            .unwrap_or_else(|| {
                let flow = Rc::new(Flow::new(self.ir, self.starts(), convention, &self.spent));
                *self.flow.borrow_mut() = Some(Rc::clone(&flow));
                flow
            });
        // What lies in front of an earlier call of the block ends there, so a
        // block of many calls is read once for all of them.
        let start = front
            .iter()
            .rposition(|instruction| instruction.effects.iter().any(is_call))
            .unwrap_or(0);
        let mut step = Step::default();
        for instruction in &front[start..] {
            step.instruction(registers, self.ir.schema_version, instruction, &self.spent);
        }
        step.after(flow.before[index])
    }
}

/// What `instructions`, looked at from the last to the first, say of a
/// register that is read behind them or not: whether a read follows the write
/// they reach, nothing where a call ends it, or, without either, whether a
/// read was seen so far. One that also reads the register it writes reads the
/// value before. The same rules as [`Step::instruction`] for the way back.
fn back(
    register: &str,
    schema: u32,
    instructions: &[InstructionIr],
    mut read: bool,
) -> ControlFlow<Option<bool>, bool> {
    for instruction in instructions.iter().rev() {
        match accesses(&[register], schema, instruction) {
            // Behind a call no register is known to be written.
            None => return ControlFlow::Break(None),
            Some((_, written)) if written != 0 => return ControlFlow::Break(Some(read)),
            Some((one, _)) => read |= one != 0,
        }
    }
    ControlFlow::Continue(read)
}

/// Whether `instructions` read `register` before they write it or a call ends
/// it; `None` when they do none of it.
fn ahead(register: &str, schema: u32, instructions: &[InstructionIr]) -> Option<bool> {
    instructions.iter().find_map(
        |instruction| match accesses(&[register], schema, instruction) {
            None => Some(false),
            Some((0, 0)) => None,
            Some((read, _)) => Some(read != 0),
        },
    )
}

impl Flow {
    fn new(
        ir: &FunctionIr,
        starts: &[(u64, usize)],
        convention: CallConvention,
        spent: &[Spent],
    ) -> Self {
        let registers = super::calls::argument_registers(convention);
        let steps: Vec<Step> = ir
            .blocks
            .iter()
            .map(|block| {
                let mut step = Step::default();
                for instruction in &block.instructions {
                    step.instruction(registers, ir.schema_version, instruction, spent);
                }
                step
            })
            .collect();
        let next = |index: usize| {
            ir.blocks[index].successors.iter().filter_map(|successor| {
                let at = starts.binary_search_by_key(successor, |&(start, _)| start);
                at.ok().map(|at| starts[at].1)
            })
        };
        // The registers read behind each block, on some path, before they
        // are written again or a call ends them.
        let needed = Self::needed(starts, &steps, &next);
        // Every block is looked at, and again when more reaches it. A state
        // only grows, by at most three bits for each register.
        let mut before = vec![State::default(); ir.blocks.len()];
        let mut waiting = vec![true; ir.blocks.len()];
        let mut work: Vec<usize> = starts.iter().rev().map(|&(_, index)| index).collect();
        while let Some(index) = work.pop() {
            waiting[index] = false;
            let after = steps[index].after(before[index]).needed(needed[index]);
            for next in next(index) {
                let joined = before[next].join(after);
                if joined != before[next] {
                    before[next] = joined;
                    if !std::mem::replace(&mut waiting[next], true) {
                        work.push(next);
                    }
                }
            }
        }
        Self { convention, before }
    }

    fn needed<I: Iterator<Item = usize>>(
        starts: &[(u64, usize)],
        steps: &[Step],
        next: &impl Fn(usize) -> I,
    ) -> Vec<u32> {
        let mut behind = vec![0u32; steps.len()];
        for _ in 0..NEEDED_ROUNDS {
            let mut grown = false;
            for &(_, index) in starts.iter().rev() {
                let read = next(index).fold(0, |read, next| {
                    read | steps[next].reads | behind[next] & !steps[next].ends
                });
                grown |= read != behind[index];
                behind[index] = read;
            }
            if !grown {
                break;
            }
        }
        behind
    }
}

#[cfg(test)]
mod tests {
    use super::super::profile;
    use super::super::tail_paths_tests::{Code, graph_of};
    use super::*;

    /// RSI, RDX and RCX are the second, third and fourth argument registers.
    /// The whole function is followed only for one it did read.
    #[test]
    fn a_register_set_for_the_call_needs_no_look_at_the_function() {
        // mov esi, 1; mov edx, 2; test edi, edi; je 0x1013
        let entry: &[Code<'_>] = &[
            ("be01000000", "next", &[]),
            ("ba02000000", "next", &[]),
            ("85ff", "next", &[]),
            ("7405", "conditional_branch", &[0x1013, 0x100e]),
        ];
        // mov rax, rsi; nop
        let reads: &[Code<'_>] = &[("4889f0", "next", &[]), ("6690", "next", &[])];
        // mov ecx, 1; call; mov esi, 3; add esi, 1; mov edx, esi; call; ret
        let calls: &[Code<'_>] = &[
            ("b901000000", "next", &[]),
            ("e8e30f0000", "call", &[]),
            ("be03000000", "next", &[]),
            ("83c601", "next", &[]),
            ("89f2", "next", &[]),
            ("e8d40f0000", "call", &[]),
            ("c3", "return", &[]),
        ];
        let graph = graph_of(
            "elf",
            "x86_64",
            &[(0x1000, entry), (0x100e, reads), (0x1013, calls)],
        );
        let schema = profile::for_graph(profile::current(), &graph).ir_schema;
        let ir = crate::ir::lift_function_for_schema(&graph, schema);
        // The call, the last register the function set for it, and those it
        // read since.
        for (call, last, read) in [
            // One path read RSI, none RDX.
            (0x1018, 1, 0b0010),
            (0x1018, 2, 0),
            (0x1018, 3, 0),
            // `add` reads the value before it, `mov edx, esi` the new one.
            (0x1027, 1, 0b0010),
            (0x1027, 2, 0),
            // The first call ended what RCX held.
            (0x1027, 3, 0),
        ] {
            let since = ReadSince::new(&ir, Vec::new());
            let found = since.at(call, CallConvention::SysvAmd64, last);
            assert_eq!(found, read, "{call:#x} {last}");
            assert_eq!(since.flow.borrow().is_none(), read == 0, "{call:#x} {last}");
        }
        compare(&ir, CallConvention::SysvAmd64);
    }

    /// `mov x2, #0x407f800000000000; fmov d0, x2; bl f`: X2 only brought the
    /// number. Any other reader, a later use of D0, a load through the
    /// register and a call between leave it open.
    #[test]
    fn a_register_that_brings_a_number_to_its_register_is_named() {
        use CallConvention::{Aapcs32Vfp, Aapcs64, MicrosoftX64, SysvAmd64};
        const HIGH: &str = "0200d0d2"; // movz x2, #0x8000, lsl #32
        const LOW: &str = "e20fe8f2"; // movk x2, #0x407f, lsl #48
        const FILL: &str = "4000679e"; // fmov d0, x2
        const CONVERTED: u32 = 1 << 31;
        const LONG: &str = "48ba0000000000807f40"; // movabs rdx, 0x407f800000000000
        const WORD: [&str; 2] = ["002000e3", "802f43e3"]; // movw r2, #0; movt r2, #0x3f80
        for (convention, code, expected) in [
            (Aapcs64, &[HIGH, LOW, FILL][..], 0b100),
            // fmov s0, w2
            (Aapcs64, &[HIGH, LOW, "4000271e"], 0b100),
            // scvtf d0, w2; and one more reader that moves it
            (Aapcs64, &[HIGH, "4000621e"], CONVERTED | 0b100),
            (Aapcs64, &[HIGH, "4000621e", "4100679e"], CONVERTED | 0b100),
            // ldr x2, [x0]; mov x2, x9; mov x2, x9 and movk
            (Aapcs64, &["020040f9", FILL], CONVERTED | 0b100),
            (Aapcs64, &["e20309aa", FILL], CONVERTED | 0b100),
            (Aapcs64, &["e20309aa", LOW, FILL], CONVERTED | 0b100),
            // fmov d1, x2
            (Aapcs64, &[HIGH, LOW, FILL, "4100679e"], 0b100),
            // mov x3, #1: whether X2 is an argument then is for the caller.
            (Aapcs64, &[HIGH, LOW, FILL, "230080d2"], 0b100),
            // str x2, [x0]
            (Aapcs64, &[HIGH, LOW, FILL, "020000f9"], 0),
            (Aapcs64, &[HIGH, LOW, "020000f9", FILL], 0),
            // mov x4, x2
            (Aapcs64, &[HIGH, LOW, FILL, "e40302aa"], 0),
            // fadd d0, d0, d0
            (Aapcs64, &[HIGH, LOW, FILL, "0028601e"], 0),
            // ldr x2, [x0]; ldr d0, [x2]
            (Aapcs64, &["020040f9", "400040fd"], 0),
            // Written again for the call.
            (Aapcs64, &[HIGH, FILL, HIGH], 0),
            // Received, and not written here.
            (Aapcs64, &[FILL], 0),
            // movq xmm0, rdx; movd xmm0, edx; cvtsi2sd xmm0, edx
            (SysvAmd64, &[LONG, "66480f6ec2"], 0b100),
            (SysvAmd64, &[LONG, "660f6ec2"], 0b100),
            (SysvAmd64, &[LONG, "f20f2ac2"], CONVERTED | 0b100),
            // mov rdx, [rdi]
            (SysvAmd64, &["488b17", "66480f6ec2"], CONVERTED | 0b100),
            // mov [rsp], rdx
            (SysvAmd64, &[LONG, "66480f6ec2", "48891424"], 0),
            // movq xmm1, rdx: the two registers of one position.
            (SysvAmd64, &[LONG, "66480f6eca"], 0b100),
            (MicrosoftX64, &[LONG, "66480f6eca"], 0),
            (MicrosoftX64, &[LONG, "66480f6ec2"], 0b10),
            // ldr r2, [r0]; vmov s0, r2
            (Aapcs32Vfp, &["002090e5", "102a00ee"], CONVERTED | 0b100),
            // vmov s0, r2; mov r3, #0; vmov d0, r2, r3
            (Aapcs32Vfp, &[WORD[0], WORD[1], "102a00ee"], 0b100),
            (
                Aapcs32Vfp,
                &[WORD[0], WORD[1], "0030a0e3", "102b43ec"],
                0b1100,
            ),
        ] {
            let (format, architecture, call) = match convention {
                Aapcs64 => ("elf", "aarch64", "00040094"),
                Aapcs32Vfp => ("elf", "arm", "000400eb"),
                MicrosoftX64 => ("pe", "x86_64", "e800100000"),
                _ => ("elf", "x86_64", "e800100000"),
            };
            for between in [false, true] {
                let mut code: Vec<Code<'_>> =
                    code.iter().map(|&one| (one, "next", &[][..])).collect();
                if between {
                    // A call behind the first instruction ends what it wrote.
                    code.insert(1, (call, "call", &[]));
                }
                let size =
                    |code: &[Code<'_>]| code.iter().map(|one| one.0.len() as u64 / 2).sum::<u64>();
                let place = 0x1000 + size(&code);
                code.push((call, "call", &[]));
                let mut graph = graph_of(format, architecture, &[(0x1000, &code)]);
                if architecture == "arm" {
                    graph.arm_mode = Some(crate::arm32::ArmMode::Arm);
                }
                let chosen = profile::for_graph(profile::current(), &graph);
                let ir = crate::ir::lift_function_for_profile(&graph, chosen);
                let found = ReadSince::new(&ir, Vec::new()).brought(place, convention);
                let expected = match between {
                    // `movk` and `movt` write behind it, and so does the zero
                    // in R3.
                    true if code.len() > 4 && expected != 0 => continue,
                    true => 0,
                    false => expected,
                };
                let expected = match expected & !CONVERTED {
                    doubtful if expected & CONVERTED != 0 => Brought { moved: 0, doubtful },
                    moved => Brought { moved, doubtful: 0 },
                };
                assert_eq!(found, expected, "{convention:?} {code:?}");
            }
        }
    }

    /// Ask for every argument register in front of every instruction, and
    /// compare the way back from there with the function followed as a whole.
    /// How many answers were a read, and how many the way back left open.
    fn compare(ir: &FunctionIr, convention: CallConvention) -> (usize, usize) {
        let since = ReadSince::new(ir, Vec::new());
        let registers = super::super::calls::argument_registers(convention);
        let (mut read, mut open) = (0, 0);
        for (index, block) in ir.blocks.iter().enumerate() {
            for (at, instruction) in block.instructions.iter().enumerate() {
                let front = &block.instructions[..at];
                let all = since.followed(convention, index, front).read;
                for (last, register) in registers.iter().enumerate() {
                    let expected = all & (1 << last) != 0;
                    let place = format!("{:#x} {register}", instruction.address);
                    match since.read_on_a_path(register, index, front) {
                        Some(answer) => assert_eq!(answer, expected, "{place}"),
                        None => open += 1,
                    }
                    let found = since.at(instruction.address, convention, last);
                    assert_eq!(found, if expected { all } else { 0 }, "{place}");
                    read += usize::from(expected);
                }
            }
        }
        (read, open)
    }

    /// Around loops, across calls and in blocks no path reaches.
    #[test]
    fn the_way_back_and_the_whole_function_say_the_same() {
        const CODE: [(&str, &str); 7] = [
            ("be01000000", "next"), // mov esi, 1
            ("ba02000000", "next"), // mov edx, 2
            ("4889f0", "next"),     // mov rax, rsi
            ("83c601", "next"),     // add esi, 1
            ("89d6", "next"),       // mov esi, edx
            ("6690", "next"),       // nop
            ("e800100000", "call"), // call
        ];
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut pick = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 33) as usize % below
        };
        let (mut read, mut open) = (0, 0);
        for round in 0..200 {
            let blocks = if round % 8 == 0 { 60 } else { 2 + pick(8) };
            // Every block has a jump of two bytes behind its instructions.
            let bodies: Vec<Vec<usize>> = (0..blocks)
                .map(|_| {
                    let mostly_none = if round % 8 == 0 { 8 } else { 2 };
                    let some = pick(mostly_none) == 0;
                    (0..if some { 1 + pick(3) } else { 0 })
                        .map(|_| pick(CODE.len()))
                        .collect()
                })
                .collect();
            let mut start = 0x1000;
            let starts: Vec<u64> = bodies
                .iter()
                .map(|body| {
                    let this = start;
                    let bytes: usize = body.iter().map(|&one| CODE[one].0.len() / 2).sum();
                    start += bytes as u64 + 2;
                    this
                })
                .collect();
            let next: Vec<[u64; 2]> = (0..blocks)
                .map(|_| [starts[pick(blocks)], starts[pick(blocks)]])
                .collect();
            let code: Vec<Vec<Code<'_>>> = bodies
                .iter()
                .zip(&next)
                .map(|(body, next)| {
                    let body = body.iter().map(|&one| (CODE[one].0, CODE[one].1, &[][..]));
                    // je
                    body.chain([("7400", "conditional_branch", &next[..])])
                        .collect()
                })
                .collect();
            let blocks: Vec<(u64, &[Code<'_>])> = starts
                .iter()
                .zip(&code)
                .map(|(&start, code)| (start, code.as_slice()))
                .collect();
            let graph = graph_of("elf", "x86_64", &blocks);
            let schema = profile::for_graph(profile::current(), &graph).ir_schema;
            let ir = crate::ir::lift_function_for_schema(&graph, schema);
            let found = compare(&ir, CallConvention::SysvAmd64);
            read += found.0;
            open += found.1;
        }
        assert!(read > 1000 && open > 100, "{read} {open}");
    }

    /// The same in every function of a few programs GCC and Clang built.
    #[test]
    fn they_say_the_same_of_compiled_functions() {
        use crate::analysis::{AnalysisProfile, Limits, analyze_function_with_profile};
        use crate::image::Image;
        let mut functions = 0;
        for (bytes, convention) in [
            (
                &include_bytes!("../../tests/fixtures/explicit_returns/returns-gcc-O2.x64")[..],
                CallConvention::SysvAmd64,
            ),
            (
                &include_bytes!("../../tests/fixtures/classes/hier-gcc-O2")[..],
                CallConvention::SysvAmd64,
            ),
            (
                &include_bytes!("../../tests/fixtures/explicit_returns/returns-clang-O2.a64")[..],
                CallConvention::Aapcs64,
            ),
            (
                &include_bytes!("../../tests/fixtures/arm32_apcs/apcs-O0.elf")[..],
                CallConvention::Aapcs32,
            ),
            (
                &include_bytes!("../../tests/fixtures/arm32_apcs/apcs-O2.elf")[..],
                CallConvention::Aapcs32,
            ),
        ] {
            let image = Image::open_snapshot_bytes("program".as_ref(), bytes.into()).unwrap();
            let symbols = image.function_symbols(1 << 16).unwrap().entries;
            let mut read = 0;
            for symbol in symbols.into_values() {
                let limits = Limits {
                    max_instructions: 4096,
                    max_blocks: 512,
                };
                let current = AnalysisProfile::Current;
                let Ok(graph) =
                    analyze_function_with_profile(&image, symbol.address, limits, current, None)
                else {
                    continue;
                };
                let chosen = profile::for_graph(profile::current(), &graph);
                let ir = crate::ir::lift_function_for_profile(&graph, chosen);
                read += compare(&ir, convention).0;
                functions += 1;
            }
            assert!(read > 0, "{convention:?}");
        }
        assert!(functions > 50, "{functions}");
    }
}
