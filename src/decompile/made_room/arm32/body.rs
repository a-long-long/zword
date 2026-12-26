//! Pushes that only make room, in the body of a callee.
//!
//! A caller asks of every function it calls which argument registers the body
//! reads (`callee_reads`). So this goes over the instructions once and builds
//! nothing. The lift those answers come from does not say which registers a
//! call keeps either, and has lost the stack pointer behind the first one. A
//! callee gives it back as it got it, and no more than that is used of a call
//! here.
//!
//! A push counts only where all of this holds, which is less than `find` takes:
//!
//! - The stack pointer is known everywhere, and serves only pushes, pops and
//!   accesses at a fixed distance from it.
//! - Nothing reads the slot. A slot of R3 may be read by pops into R3, where
//!   nothing but the push has filled it and no instruction reads R3 behind
//!   the pop. A direct jump out hands it on.
//! - The slot lies below the stack pointer of every call that R3 may pass an
//!   argument to, which could find a fifth one there, and of every jump that
//!   is not followed.
//! - The function does not keep its arguments for `va_arg`.

use std::collections::HashMap;

use super::{ARGUMENTS, SP, WORD, is_filler, list, moved, whole_register};
use crate::ir::{
    BinaryOp, ControlTarget, Effect, EffectiveAddress, FunctionIr, InstructionIr, IrBlock,
    Location, Value,
};
use crate::ssa::{
    Read, Variable, effect_variables, native_arm_effect_variables, simple_effect_variables,
};

/// What [`unread`] finds.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Unread {
    /// The pushes, each by its address and the register it stores.
    pub pushes: Vec<(u64, &'static str)>,
    /// Those of R3 of which only this is not known: whether a call takes the
    /// word as an argument on the stack.
    pub open: Vec<(u64, &'static str)>,
    /// Those of R3 that the function reads as it came, in the slot or behind
    /// the pop. Of the others nothing is said then.
    pub read: Vec<(u64, &'static str)>,
    /// The functions that direct jumps out hand R3 to as a pop gave it back.
    pub handed_on: Vec<u64>,
}

/// The pushes of argument registers in the body `ir` that are no reads of them.
/// `tail_jumps` are the jumps to other functions, as in
/// `callee_reads::body_reads`.
pub(crate) fn unread(ir: &FunctionIr, tail_jumps: &[u64]) -> Option<Unread> {
    let instructions = ir.blocks.iter().flat_map(|block| &block.instructions);
    let mut lists = instructions.filter_map(|instruction| list(&instruction.effects));
    if !lists.any(|list| list.push && list.registers.iter().any(|root| argument(root).is_some())) {
        return None;
    }
    let numbers: HashMap<u64, usize> = (ir.blocks.iter().enumerate())
        .map(|(number, block)| (block.start, number))
        .collect();
    let mut found = Found::default();
    // A block is looked at again only where a path brings one of the two flags
    // that no other did.
    let mut before: Vec<Option<State>> = vec![None; ir.blocks.len()];
    let mut work = vec![(*numbers.get(&ir.entry)?, State::default())];
    while let Some((number, state)) = work.pop() {
        let met = match before[number] {
            None => state,
            Some(known) if known.sp != state.sp => return None,
            Some(known) => State {
                sp: known.sp,
                set: known.set || state.set,
                popped: known.popped || state.popped,
            },
        };
        if before[number].replace(met) == Some(met) {
            continue;
        }
        let block = &ir.blocks[number];
        let mut state = met;
        for instruction in &block.instructions {
            state = found.step(instruction, state, ir.schema_version, tail_jumps)?;
        }
        let last = block.instructions.last()?;
        for next in &block.successors {
            match numbers.get(next) {
                Some(&next) => work.push((next, state)),
                None if tail_jumps.contains(&last.address) => {}
                // Code of the function that was not read.
                None => return None,
            }
        }
        let ends = |effect: &Effect| {
            matches!(
                effect,
                Effect::Branch {
                    target: ControlTarget::Indirect { .. },
                    ..
                }
            )
        };
        if block.successors.is_empty() && last.effects.iter().any(ends) && returned(last).is_none()
        {
            if state.popped {
                return None;
            }
            found.open(state.sp);
        }
    }
    found.settle()
}

/// The registers of R0 to R3, a bit each, that jumps through a pointer out of
/// the body `ir` may hand on as the caller left them. The SSA form does not say
/// it of Thumb code: there only a part of `bx ip` is lifted, and all registers
/// count as changed behind it.
///
/// A compiler takes R3 first for the address. So where R3 is there as received,
/// it is an argument of the jump, and the others are. Elsewhere those below the
/// last one that the function set for the jump are.
pub(crate) fn received_at_jumps(ir: &FunctionIr) -> u32 {
    if !ir.blocks.iter().any(|block| leaves(block).is_some()) {
        return 0;
    }
    let numbers: HashMap<u64, usize> = (ir.blocks.iter().enumerate())
        .map(|(number, block)| (block.start, number))
        .collect();
    let mut before: Vec<Option<u32>> = vec![None; ir.blocks.len()];
    let mut work = Vec::new();
    work.extend(numbers.get(&ir.entry).map(|&entry| (entry, ALL)));
    while let Some((number, kept)) = work.pop() {
        let met = before[number].unwrap_or(ALL) & kept;
        if before[number].replace(met) == Some(met) {
            continue;
        }
        let block = &ir.blocks[number];
        let kept = kept_over(&block.instructions, met, ir.schema_version);
        let next = block.successors.iter().filter_map(|next| numbers.get(next));
        work.extend(next.map(|&next| (next, kept)));
    }
    let mut received = 0;
    for (block, kept) in ir.blocks.iter().zip(before) {
        let (Some(pointer), Some(kept)) = (leaves(block), kept) else {
            continue;
        };
        let front = &block.instructions[..block.instructions.len() - 1];
        let kept = kept_over(front, kept, ir.schema_version);
        let set = ALL & !kept & !whole_register(without_mode(pointer)).map_or(0, bit);
        received |= match set.checked_ilog2() {
            _ if kept & bit(ARGUMENTS[3]) != 0 => kept,
            Some(last) => kept & ((1 << last) - 1),
            None => 0,
        };
    }
    received
}

/// The pointer that `block` ends with a jump through, out of the function.
fn leaves(block: &IrBlock) -> Option<&Value> {
    let last = block.instructions.last()?;
    let pointer = last.effects.iter().find_map(|effect| match effect {
        Effect::Branch {
            target: ControlTarget::Indirect { value },
            ..
        } => Some(value),
        _ => None,
    })?;
    (block.successors.is_empty() && returned(last).is_none()).then_some(pointer)
}

/// R0 to R3.
const ALL: u32 = 0b1111;

/// The bit of an argument register, 0 of any other one.
fn bit(root: &str) -> u32 {
    let at = ARGUMENTS.iter().position(|argument| *argument == root);
    at.map_or(0, |at| 1 << at)
}

/// Those of the registers `kept` that `instructions` leave alone.
fn kept_over(instructions: &[InstructionIr], mut kept: u32, schema: u32) -> u32 {
    for instruction in instructions {
        if called(instruction).is_some() {
            return 0;
        }
        for effect in &instruction.effects {
            let write = &mut |variable: Read<'_>| kept &= !root(&variable).map_or(0, bit);
            if variables(effect, schema, &mut |_| {}, write).is_none() {
                return 0;
            }
        }
    }
    kept
}

/// The value of a pointer to code, without the operation that clears the bit
/// for the instruction set.
fn without_mode(value: &Value) -> &Value {
    match value {
        Value::Binary {
            op: BinaryOp::And,
            left,
            ..
        } => left,
        value => value,
    }
}

/// What is known in front of an instruction.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct State {
    /// How far the stack pointer lies from its value at the entry.
    sp: i64,
    /// R3 may hold a value the function put there.
    set: bool,
    /// R3 may hold what a pop gave back.
    popped: bool,
}

/// What the instructions do with the stack, each place by its distance from the
/// stack pointer at the entry.
#[derive(Default)]
struct Found {
    /// The words that pushes of argument registers fill, each with the address
    /// of the push and the register.
    slots: Vec<(u64, i64, &'static str)>,
    /// What an instruction, by its address, stores: where and how many bytes.
    stores: Vec<(u64, i64, i64)>,
    /// The words that pops into R3 read.
    pops: Vec<i64>,
    /// What else is read: where and how many bytes.
    loads: Vec<(i64, i64)>,
    /// Those of them that are no way to drop a word, and what is read behind a
    /// pop into R3.
    uses: Vec<(i64, i64)>,
    /// The lowest stack pointer from which on code that is not seen here may
    /// read the stack.
    open: Option<i64>,
    handed_on: Vec<u64>,
}

impl Found {
    /// The state behind `instruction`, `None` where nothing can be said.
    fn step(
        &mut self,
        instruction: &InstructionIr,
        state: State,
        schema: u32,
        tail_jumps: &[u64],
    ) -> Option<State> {
        let effects = instruction.effects.as_slice();
        if let Some(through_r3) = called(instruction) {
            if state.popped {
                return None;
            }
            // Its address in R3 is no fourth argument.
            if state.set && !through_r3 {
                self.open(state.sp);
            }
            return Some(State {
                sp: state.sp,
                ..State::default()
            });
        }
        if let Some(list) = list(effects) {
            return self.transfer(&list, instruction.address, state, moves(effects));
        }
        let mut next = state;
        if let Some(by) = returned(instruction) {
            self.loads.push((state.sp, WORD));
            next.sp += by;
            return Some(next);
        }
        if let Some((read, written)) = with_the_pc(instruction) {
            if read && state.popped {
                self.reads_popped()?;
            }
            if written {
                (next.set, next.popped) = (true, false);
            }
            return Some(next);
        }
        let known = self.loads.len();
        for effect in effects {
            if let Some(by) = moved(effect) {
                next.sp += by;
                continue;
            }
            let bases = self.accesses(effect, instruction.address, state.sp)?;
            let (mut stack, mut read, mut written, mut sets) = (0, false, false, false);
            variables(
                effect,
                schema,
                &mut |variable| {
                    stack += usize::from(root(&variable) == Some(SP));
                    read |= root(&variable).is_some_and(is_filler);
                },
                &mut |variable| {
                    sets |= root(&variable) == Some(SP);
                    written |= root(&variable).is_some_and(is_filler);
                },
            )?;
            if sets || stack != bases {
                return None;
            }
            if read && state.popped {
                self.reads_popped()?;
            }
            if written {
                (next.set, next.popped) = (true, false);
            }
            if tail_jumps.contains(&instruction.address) {
                match effect {
                    Effect::Branch {
                        target: ControlTarget::Direct { address },
                        condition: None,
                    } if state.popped => self.handed_on.push(*address),
                    _ if state.popped => return None,
                    _ => {}
                }
                if state.set {
                    self.open(state.sp);
                }
            }
        }
        if next.sp == state.sp {
            self.uses.extend_from_slice(&self.loads[known..]);
        }
        Some(next)
    }

    /// Notes that an instruction reads what a pop gave back in R3. `None` where
    /// that may be another word than the one a push of R3 stored.
    fn reads_popped(&mut self) -> Option<()> {
        let &place = self.pops.first()?;
        let mut slots = self.slots.iter();
        let pushed = slots.any(|&(_, slot, root)| slot == place && is_filler(root));
        if !pushed || self.pops.iter().any(|&other| other != place) {
            return None;
        }
        self.uses.push((place, WORD));
        Some(())
    }

    /// Notes a push or pop and gives the state behind it.
    fn transfer(
        &mut self,
        list: &super::List<'_>,
        at: u64,
        state: State,
        moved: i64,
    ) -> Option<State> {
        let mut next = State {
            sp: state.sp + moved,
            ..state
        };
        let lowest = if list.push { next.sp } else { state.sp };
        let words = list.registers.iter().enumerate();
        let words = words.map(|(place, root)| (lowest + WORD * place as i64, *root));
        if !list.push {
            for (place, root) in words {
                if is_filler(root) {
                    self.pops.push(place);
                    (next.set, next.popped) = (false, true);
                } else {
                    self.loads.push((place, WORD));
                }
            }
            return Some(next);
        }
        let mut arguments = ARGUMENTS.iter();
        if arguments.all(|register| list.registers.contains(register)) {
            return None;
        }
        for (place, root) in words {
            self.stores.push((at, place, WORD));
            if is_filler(root) && (state.popped || place == -WORD) {
                // Directly below the arguments on the stack it belongs to them.
                return None;
            }
            if let Some(root) = argument(root) {
                self.slots.push((at, place, root));
            }
        }
        Some(next)
    }

    /// Notes what `effect` stores and loads at a fixed distance from the stack
    /// pointer, and gives how often it uses the stack pointer for that. `None`
    /// for an effect that does not say what it does.
    fn accesses(&mut self, effect: &Effect, at: u64, sp: i64) -> Option<usize> {
        let place = |address: &EffectiveAddress| {
            let base = address.base.as_ref().is_some_and(|base| base.root == *SP);
            (base && address.index.is_none()).then_some(sp + address.displacement)
        };
        let mut bases = 0;
        match effect {
            Effect::Opaque { .. } | Effect::BoundedOpaque { .. } => return None,
            Effect::Write {
                destination, value, ..
            } => {
                if let Location::Memory { address, bits } = destination
                    && let Some(place) = place(address)
                {
                    self.stores.push((at, place, bytes(*bits)));
                    bases += 1;
                }
                let mut value = value;
                while let Value::Extend { value: inner, .. } = value {
                    value = inner;
                }
                if let Value::Read { location } = value
                    && let Location::Memory { address, bits } = &**location
                    && let Some(place) = place(address)
                {
                    self.loads.push((place, bytes(*bits)));
                    bases += 1;
                }
            }
            Effect::StoreWords32 { address, values } => {
                let plain = |value| whole_register(value).is_some_and(|root| root != SP);
                if let Some(place) = place(address)
                    && values.iter().all(plain)
                {
                    self.stores.push((at, place, WORD * values.len() as i64));
                    bases += 1;
                }
            }
            // `ldr pc, [sp], #4`
            Effect::Arm32Return {
                target: Value::Read { location },
            } => {
                if let Location::Memory { address, bits } = &**location
                    && let Some(place) = place(address)
                {
                    self.loads.push((place, bytes(*bits)));
                    bases += 1;
                }
            }
            _ => {}
        }
        Some(bases)
    }

    /// Notes that code which is not seen may read the stack from `sp` on.
    fn open(&mut self, sp: i64) {
        self.open = Some(self.open.map_or(sp, |open| open.min(sp)));
    }

    fn settle(self) -> Option<Unread> {
        let over = |slot: i64, at: i64, bytes: i64| at < slot + WORD && slot < at + bytes;
        let (mut pushes, mut open, mut read) = (Vec::new(), Vec::new(), Vec::new());
        let mut handed_on = self.handed_on;
        for &(push, slot, register) in &self.slots {
            let filled = |&(by, at, bytes): &(u64, i64, i64)| by != push && over(slot, at, bytes);
            let filled = self.stores.iter().any(filled);
            let among = |reads: &[(i64, i64)]| reads.iter().any(|&(at, by)| over(slot, at, by));
            let used = among(&self.uses);
            let popped = self.pops.contains(&slot) && (!is_filler(register) || filled);
            let is_read = used || popped || among(&self.loads);
            let taken = self.open.is_some_and(|sp| sp <= slot);
            match (is_read, is_filler(register)) {
                (false, _) if !taken => pushes.push((push, register)),
                (false, true) => open.push((push, register)),
                (true, true) if used && !filled => read.push((push, register)),
                (true, true) => return None,
                (_, false) => {}
            }
        }
        if !read.is_empty() {
            (pushes, open, handed_on) = Default::default();
        }
        handed_on.sort_unstable();
        handed_on.dedup();
        for list in [&mut pushes, &mut open, &mut read] {
            list.sort_unstable();
            list.dedup();
        }
        let found = [&pushes, &open, &read].iter().any(|list| !list.is_empty());
        found.then_some(Unread {
            pushes,
            open,
            read,
            handed_on,
        })
    }
}

fn bytes(bits: u16) -> i64 {
    i64::from(bits.div_ceil(8))
}

/// How far a push or pop moves the stack pointer.
fn moves(effects: &[Effect]) -> i64 {
    effects.iter().filter_map(moved).sum()
}

/// Whether an instruction is a call, and then whether R3 holds the callee.
fn called(instruction: &InstructionIr) -> Option<bool> {
    let calls = instruction.effects.iter().find_map(|effect| match effect {
        Effect::Call { target } | Effect::AbiCall { target, .. } => Some(target),
        _ => None,
    });
    if let Some(target) = calls {
        let ControlTarget::Indirect { value } = target else {
            return Some(false);
        };
        return Some(whole_register(without_mode(value)).is_some_and(is_filler));
    }
    // The lift has no `BLX Rm`. As a Thumb instruction the word is undefined.
    if !matches!(instruction.effects.as_slice(), [Effect::Opaque { .. }]) {
        return None;
    }
    let digits = instruction.bytes.as_str();
    let (low, rest) = digits.split_at_checked(2)?;
    let low = u8::from_str_radix(low, 16).ok()?;
    match rest {
        "47" if low & 0x87 == 0x80 => Some(low >> 3 & 15 == 3),
        "ff2fe1" if low >> 4 == 3 => Some(low & 15 == 3),
        _ => None,
    }
}

/// How far a Thumb `ldr pc, [sp], #4`, which returns, moves the stack pointer.
/// The analysis these answers come from takes it for a jump through a pointer.
fn returned(instruction: &InstructionIr) -> Option<i64> {
    let bytes = u32::from_str_radix(instruction.bytes.as_str(), 16).ok()?;
    let bytes = bytes.to_be_bytes();
    let by = crate::arm32::t32_stack_return_adjustment(&bytes)?;
    (instruction.size == 4).then_some(i64::from(by))
}

/// Whether an A32 instruction like `add r3, pc, r3`, which the lift has no value
/// for, reads and writes R3. `None` for any other one, and where the stack
/// pointer or a jump may be in it.
fn with_the_pc(instruction: &InstructionIr) -> Option<(bool, bool)> {
    if !matches!(instruction.effects.as_slice(), [Effect::Opaque { .. }]) {
        return None;
    }
    let word = u32::from_str_radix(instruction.bytes.as_str(), 16);
    let word = word
        .ok()
        .filter(|_| instruction.bytes.as_str().len() == 8)?
        .swap_bytes();
    let register = |at: u32| word >> at & 15;
    let (left, to) = (register(16), register(12));
    let (immediate, by_register) = (word >> 25 & 1 != 0, word >> 4 & 1 != 0);
    // Always run and a data operation. A comparison without flags, and two of
    // the bits of a shift by a register, stand for others. The second byte of a
    // 32-bit Thumb instruction is 0xe8 at least.
    if word >> 26 != 0b11_1000
        || word >> 23 & 3 == 2 && word >> 20 & 1 == 0
        || !immediate && by_register && word >> 7 & 1 != 0
        || to > 12
    {
        return None;
    }
    let mut operands = vec![left];
    if !immediate {
        operands.push(register(0));
        operands.extend(by_register.then(|| register(8)));
    }
    if operands.contains(&13) {
        return None;
    }
    Some((operands.contains(&3), to == 3))
}

/// The argument register `root` is.
fn argument(root: &str) -> Option<&'static str> {
    ARGUMENTS.into_iter().find(|argument| *argument == root)
}

/// The register a variable is.
fn root<'a>(variable: &'a Read<'_>) -> Option<&'a str> {
    match variable {
        Read::Root(root) => Some(root),
        Read::Variable(Variable::Register { root }) => Some(root),
        Read::Variable(_) => None,
    }
}

/// Passes what `effect` reads and writes, `None` where that is not known.
fn variables<'a>(
    effect: &'a Effect,
    schema: u32,
    read: &mut impl FnMut(Read<'a>),
    write: &mut impl FnMut(Read<'a>),
) -> Option<()> {
    if let Some(answered) = simple_effect_variables(effect, schema, read, write) {
        return answered.then_some(());
    }
    let Some((reads, writes)) = effect_variables(effect, schema) else {
        return native_arm_effect_variables(effect, read, write);
    };
    let (reads, writes) = (reads.into_iter(), writes.into_iter());
    reads.for_each(|variable| read(Read::Variable(variable)));
    writes.for_each(|variable| write(Read::Variable(variable)));
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::LiftStatus;

    fn unlifted(bytes: &str) -> InstructionIr {
        InstructionIr {
            address: 0x8000,
            size: bytes.len() as u32 / 2,
            bytes: bytes.into(),
            status: LiftStatus::Opaque,
            effects: vec![Effect::Opaque {
                reason: String::new(),
            }],
            pe_import: None,
        }
    }

    #[test]
    fn a_load_of_the_pc_from_the_stack_returns() {
        assert_eq!(returned(&unlifted("5df804fb")), Some(4)); // ldr pc, [sp], #4
        assert_eq!(returned(&unlifted("5df80cfb")), Some(12)); // ldr pc, [sp], #12
        assert_eq!(returned(&unlifted("5df8043b")), None); // pop.w {r3}
        assert_eq!(returned(&unlifted("7047")), None); // bx lr
    }

    /// The lift has no value for an operand that is the PC.
    #[test]
    fn a_data_operation_with_the_pc_says_what_it_does_to_r3() {
        let asked = |bytes: &str| with_the_pc(&unlifted(bytes));
        assert_eq!(asked("03308fe0"), Some((true, true))); // add r3, pc, r3
        assert_eq!(asked("0f2082e0"), Some((false, false))); // add r2, r2, pc
        assert_eq!(asked("0f3082e0"), Some((false, true))); // add r3, r2, pc
        assert_eq!(asked("03008fe0"), Some((true, false))); // add r0, pc, r3
        for bytes in [
            "0fd08de0", // add sp, sp, pc
            "0df0a0e1", // mov pc, sp
            "910203e0", // mul r3, r1, r2
            "013000e3", // movw r3, #1
            "13ff2fe1", // bx r3
            "03308f00", // addeq r3, pc, r3
            "03eb0103", // add.w r3, r3, r1
            "7b44",     // add r3, pc
        ] {
            assert_eq!(asked(bytes), None, "{bytes}");
        }
    }
}
