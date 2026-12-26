//! Whether an AArch64 body stores through an address it receives in X8, and
//! a short look at instruction words that rules most callees out.
//!
//! A function that reads X8 is not yet one that returns its result through
//! it: a fragment the compiler moved out finds there whatever the code around
//! it had, compares it or saves it. One that writes a large result stores
//! through the address, itself or in a function it hands the address on to
//! ([`own_stores`]), in X8 or as one of the arguments X0 to X7 (`memcpy(x8,
//! ..)`, a constructor). Only a store that is seen counts. What is not known
//! (a call through a pointer, an address kept in memory outside the frame, a
//! limit) is no store, and the function then claims no such parameter.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::FlowControl;

use super::pair_results::{Access, bl_target, branch_target, word_access};
use super::result_addresses::{Leaves, OwnCode, is_open, leaves, registers};
use crate::ir::{
    BinaryOp, ControlTarget, Effect, EffectiveAddress, FunctionIr, InstructionIr, Location,
    RegisterSlice, Value,
};

/// Instructions one body is followed over, each again when its block is come
/// to with something new.
const MAX_STEPS: usize = 1 << 16;
/// Instruction words [`leaves_unread`] looks at.
const MAX_WORDS: usize = 256;
/// The number of X8.
const X8: usize = 8;
/// The number this gives SP, behind X0 to X30.
const SP: usize = 31;

/// What a register or a stack slot holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Holds {
    /// An address of the body's own frame: the offset from SP at the entry.
    Frame(i64),
    /// The address the body received, or one computed from it.
    Address,
    Other,
}

impl Holds {
    /// What a place holds that is reached with either. An address on one path
    /// is enough: a store through it writes the result there.
    fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::Address, _) | (_, Self::Address) => Self::Address,
            (one, other) if one == other => one,
            _ => Self::Other,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct State {
    /// X0 to X30, and SP.
    registers: [Holds; 32],
    /// The frame slots of eight bytes that hold such an address.
    slots: BTreeSet<i64>,
}

/// One store of an instruction: where to, how many bytes, and what.
type Stored = (Holds, i64, Holds);

/// The number of a register: 0 to 30 for X0 to X30, and [`SP`].
pub(super) fn number(root: &str) -> Option<usize> {
    if root == "sp" {
        return Some(SP);
    }
    let number = root.strip_prefix('x')?.parse().ok()?;
    (number < SP).then_some(number)
}

fn constant(value: &Value) -> Option<i64> {
    match value {
        Value::Constant { value, .. } => Some(*value as i64),
        _ => None,
    }
}

impl State {
    fn register(&self, slice: &RegisterSlice) -> Holds {
        match number(&slice.root) {
            Some(number) if slice.low_bit == 0 && slice.bits == 64 => self.registers[number],
            _ => Holds::Other,
        }
    }

    fn address(&self, address: &EffectiveAddress) -> Holds {
        let part = |slice: &Option<RegisterSlice>| slice.as_ref().map(|slice| self.register(slice));
        match (part(&address.base), part(&address.index)) {
            (Some(Holds::Address), _) | (_, Some(Holds::Address)) => Holds::Address,
            (Some(Holds::Frame(at)), None) => Holds::Frame(at.wrapping_add(address.displacement)),
            _ => Holds::Other,
        }
    }

    fn value(&self, value: &Value) -> Holds {
        match value {
            Value::Read { location } => match &**location {
                Location::Register { slice } => self.register(slice),
                Location::Memory { address, bits } => match self.address(address) {
                    Holds::Frame(at) if *bits == 64 && self.slots.contains(&at) => Holds::Address,
                    _ => Holds::Other,
                },
            },
            Value::Address { address, bits: 64 } => self.address(address),
            Value::Binary {
                op,
                left,
                right,
                bits: 64,
            } => {
                let (first, second) = (self.value(left), self.value(right));
                match (op, first, second, constant(left), constant(right)) {
                    (BinaryOp::Add, Holds::Address, ..)
                    | (BinaryOp::Add, _, Holds::Address, ..) => Holds::Address,
                    (BinaryOp::Add, Holds::Frame(at), _, _, Some(by)) => {
                        Holds::Frame(at.wrapping_add(by))
                    }
                    (BinaryOp::Subtract, Holds::Frame(at), _, _, Some(by)) => {
                        Holds::Frame(at.wrapping_sub(by))
                    }
                    // The distance of two such addresses is none.
                    (BinaryOp::Subtract, Holds::Address, Holds::Other, ..) => Holds::Address,
                    // `mov` is `orr` with the zero register.
                    (BinaryOp::Or, holds, _, _, Some(0)) | (BinaryOp::Or, _, holds, Some(0), _) => {
                        holds
                    }
                    _ => Holds::Other,
                }
            }
            Value::Select {
                when_true,
                when_false,
                bits: 64,
                ..
            } => self.value(when_true).or(self.value(when_false)),
            _ => Holds::Other,
        }
    }

    /// Runs one instruction that calls nothing. Whether it stores through the
    /// address.
    fn run(&mut self, instruction: &InstructionIr, schema: u32) -> bool {
        // Every effect reads what was there in front of the instruction.
        let mut written: Vec<(usize, Holds)> = Vec::new();
        let mut stored: Vec<Stored> = Vec::new();
        let whole = |value: &Value, bits: u16| match bits {
            64 => self.value(value),
            _ => Holds::Other,
        };
        for effect in &instruction.effects {
            match effect {
                Effect::Write {
                    destination: Location::Register { slice },
                    value,
                    ..
                } => {
                    let full = slice.low_bit == 0 && slice.bits == 64;
                    let holds = if full {
                        self.value(value)
                    } else {
                        Holds::Other
                    };
                    written.extend(number(&slice.root).map(|number| (number, holds)));
                }
                Effect::Write {
                    destination: Location::Memory { address, bits },
                    value,
                    ..
                } => stored.push((
                    self.address(address),
                    i64::from(bits.div_ceil(8)),
                    whole(value, *bits),
                )),
                Effect::StorePair {
                    address,
                    element_bits,
                    first,
                    second,
                } => {
                    let bytes = i64::from(element_bits.div_ceil(8));
                    let place = self.address(address);
                    let next = match place {
                        Holds::Frame(at) => Holds::Frame(at.wrapping_add(bytes)),
                        place => place,
                    };
                    stored.push((place, bytes, whole(first, *element_bits)));
                    stored.push((next, bytes, whole(second, *element_bits)));
                }
                Effect::StoreMemoryLanes {
                    address,
                    register_bits,
                    values,
                    ..
                } => {
                    let bytes = i64::from(register_bits.div_ceil(8)) * values.len() as i64;
                    stored.push((self.address(address), bytes, Holds::Other));
                }
                effect => {
                    if let Effect::Aarch64StoreExclusive { address, bits, .. }
                    | Effect::Aarch64CompareAndSwap { address, bits, .. } = effect
                    {
                        let bytes = i64::from(bits.div_ceil(8));
                        stored.push((self.address(address), bytes, Holds::Other));
                    }
                    let other = |root: &str| number(root).map(|number| (number, Holds::Other));
                    if let Effect::BoundedOpaque { registers, .. } = effect {
                        written.extend(registers.iter().filter_map(|name| other(name)));
                    } else if registers(effect, schema, |_| {}, |root| written.extend(other(root)))
                        .is_none()
                    {
                        // Which registers it writes is not known.
                        written.extend((0..SP).map(|number| (number, Holds::Other)));
                    }
                }
            }
        }
        if is_open(instruction) {
            // Any register, as far as it is known.
            written.extend((0..SP).map(|number| (number, Holds::Other)));
        }
        for (place, bytes, holds) in stored {
            match place {
                Holds::Address => return true,
                Holds::Frame(at) => {
                    let reach = at.saturating_sub(7)..at.saturating_add(bytes);
                    let over: Vec<i64> = self.slots.range(reach).copied().collect();
                    over.iter().for_each(|slot| {
                        self.slots.remove(slot);
                    });
                    if holds == Holds::Address {
                        self.slots.insert(at);
                    }
                }
                Holds::Other => {}
            }
        }
        for (number, holds) in written {
            self.registers[number] = holds;
        }
        false
    }

    /// The registers that pass the address to the function at `target`.
    fn hand(&self, target: u64, hands: &mut BTreeSet<(u64, u8)>) {
        let passed = (0..=X8).filter(|&number| self.registers[number] == Holds::Address);
        hands.extend(passed.map(|number| (target, number as u8)));
    }

    /// Whether the address is where [`Self::hand`] does not look.
    fn holds_back(&self) -> bool {
        let mut others = self.registers[X8 + 1..SP].iter();
        !self.slots.is_empty() || others.any(|holds| *holds == Holds::Address)
    }

    /// Behind a call: AAPCS64 keeps X19 to X29 and SP. X8 stays only where
    /// the callee is known to write it nowhere.
    fn call(&mut self, keeps: bool) {
        let x8 = self.registers[X8];
        for number in (0..=18).chain([30]) {
            self.registers[number] = Holds::Other;
        }
        if keeps {
            self.registers[X8] = x8;
        }
    }

    /// Joins what another path brings; whether that says something new.
    fn join(&mut self, other: &Self) -> bool {
        let before = self.clone();
        for (here, there) in self.registers.iter_mut().zip(other.registers) {
            *here = here.or(there);
        }
        self.slots.extend(&other.slots);
        *self != before
    }
}

/// Whether the lifted body `ir` stores through the address it receives in
/// the register of this number, or an address computed from it. Otherwise the
/// functions it hands the address on to, with the number of the register each
/// gets it in. `keeps` is as for `result_addresses::own_code`. It is unsettled
/// where the graph ends at a limit and the address is then on the stack or in a
/// register that hands nothing on.
pub(crate) fn own_stores(
    ir: &FunctionIr,
    register: u8,
    mut keeps: impl FnMut(u64) -> bool,
) -> OwnCode<(u64, u8)> {
    let index: BTreeMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.start, index))
        .collect();
    let mut hands = BTreeSet::new();
    let mut states: Vec<Option<State>> = vec![None; ir.blocks.len()];
    let mut waiting = Vec::new();
    if let (Some(&entry), true) = (index.get(&ir.entry), usize::from(register) < SP) {
        let mut state = State {
            registers: [Holds::Other; 32],
            slots: BTreeSet::new(),
        };
        state.registers[SP] = Holds::Frame(0);
        state.registers[usize::from(register)] = Holds::Address;
        states[entry] = Some(state);
        waiting.push(entry);
    }
    let mut left = MAX_STEPS;
    let mut cut = false;
    while let Some(at) = waiting.pop() {
        let Some(mut state) = states[at].clone() else {
            continue;
        };
        let block = &ir.blocks[at];
        for instruction in &block.instructions {
            if left == 0 {
                return OwnCode::Unsettled(hands.into_iter().collect());
            }
            left -= 1;
            let target = instruction.effects.iter().find_map(|effect| match effect {
                Effect::AbiCall { target, .. } | Effect::Call { target } => Some(target),
                _ => None,
            });
            match target {
                Some(ControlTarget::Direct { address }) => {
                    state.hand(*address, &mut hands);
                    let asked = state.registers[X8] == Holds::Address;
                    state.call(asked && keeps(*address));
                }
                Some(ControlTarget::Indirect { .. }) => state.call(false),
                None => {
                    if state.run(instruction, ir.schema_version) {
                        return OwnCode::Yes;
                    }
                }
            }
        }
        if let Some(Leaves::To(target)) = block.instructions.last().map(leaves)
            && !index.contains_key(&target)
        {
            state.hand(target, &mut hands);
        }
        for successor in &block.successors {
            let Some(&next) = index.get(successor) else {
                // The graph ends at a limit: what follows is looked at as a
                // body of its own.
                state.hand(*successor, &mut hands);
                cut |= state.holds_back();
                continue;
            };
            let new = match &mut states[next] {
                Some(known) => known.join(&state),
                none => {
                    *none = Some(state.clone());
                    true
                }
            };
            if new && !waiting.contains(&next) {
                waiting.push(next);
            }
        }
    }
    let hands = hands.into_iter().collect();
    match cut {
        true => OwnCode::Unsettled(hands),
        false => OwnCode::Hands(hands),
    }
}

/// Whether no path from `entry` reads X8 before writing it, from the
/// instruction words alone (`word` gives the one at an address). `false` says
/// nothing: a path reads it, goes on through a pointer or outside what `word`
/// knows, or is longer than this looks.
///
/// Nearly every function writes X8 within a few instructions if it uses it at
/// all, and this saves reading its whole body. A call is followed into the
/// callee and behind it, as `result_addresses::own_code` does.
pub(crate) fn leaves_unread(entry: u64, word: impl Fn(u64) -> Option<[u8; 4]>) -> bool {
    let mut seen = BTreeSet::new();
    let mut waiting = vec![entry];
    while let Some(mut address) = waiting.pop() {
        while seen.insert(address) {
            if seen.len() > MAX_WORDS {
                return false;
            }
            let Some(bytes) = word(address) else {
                return false;
            };
            let raw = u32::from_le_bytes(bytes);
            let next = address.wrapping_add(4);
            let flow = match word_access(bytes, X8 as u8) {
                Some((Access::None, flow)) => flow,
                Some((Access::Write, _)) => break,
                _ => return false,
            };
            address = match flow {
                FlowControl::Next => next,
                FlowControl::Return => break,
                // BRK ends the program.
                _ if raw & 0xffe0_001f == 0xd420_0000 => break,
                FlowControl::UnconditionalBranch => match branch_target(address, raw) {
                    Some(target) => target,
                    None => return false,
                },
                FlowControl::ConditionalBranch | FlowControl::Call => {
                    let target = branch_target(address, raw).or_else(|| bl_target(address, raw));
                    let Some(target) = target else {
                        return false;
                    };
                    waiting.push(target);
                    next
                }
                _ => return false,
            };
        }
    }
    true
}

/// Whether the code at `entry` starts as a fragment does that a compiler
/// moved out of several functions, not as a function: in front of its first
/// jump or call it reads one of X9 to X17, which AAPCS64 gives no meaning at
/// an entry; it reads one of X19 and X23 to X28 other than to save it, or
/// writes one it has not saved; or it loads through X8, where the memory for a
/// result holds nothing yet. What such code finds in X8 is what the code
/// around the call has there. X20 to X22 say nothing: Swift passes the object
/// of a method, an error and an async context there.
///
/// Of 1,440 fragments that carry the name LLVM's outliner gives them, four
/// store through X8. Three of them read one of X9 to X17, and the fourth loads
/// through X8. None of 1,269 C, C++ and Rust functions that store through X8
/// has one of these signs.
pub(crate) fn is_fragment(entry: u64, word: impl Fn(u64) -> Option<[u8; 4]>) -> bool {
    const TEMPORARY: std::ops::RangeInclusive<u8> = 9..=17;
    const SAVED: [u8; 7] = [19, 23, 24, 25, 26, 27, 28];
    // The registers that hold a value of the code's own, or are saved.
    let mut settled = 0_u32;
    let mut address = entry;
    for _ in 0..MAX_WORDS {
        let Some(bytes) = word(address) else {
            return false;
        };
        let memory = memory_access(u32::from_le_bytes(bytes));
        if settled & 1 << X8 == 0
            && let Some((base, loads)) = memory
            && base == X8
        {
            if loads {
                return true;
            }
            settled |= 1 << X8;
        }
        // X29 is the frame pointer.
        let on_stack = memory.filter(|(base, _)| matches!(base, 29 | 31));
        for register in std::iter::once(X8 as u8).chain(TEMPORARY).chain(SAVED) {
            if settled & 1 << register != 0 {
                continue;
            }
            match word_access(bytes, register) {
                None => return false,
                Some((Access::None, _)) => {}
                Some((Access::Read, _)) if register == X8 as u8 => {}
                Some((Access::Read, _)) if TEMPORARY.contains(&register) => return true,
                Some((Access::Read, _)) if on_stack.is_none_or(|(_, loads)| loads) => return true,
                // Loaded back from the stack at the end of a function whose
                // start is elsewhere.
                Some((Access::Write, _)) if SAVED.contains(&register) && on_stack.is_none() => {
                    return true;
                }
                // Written, saved, or not known.
                Some(_) => settled |= 1 << register,
            }
        }
        match word_access(bytes, X8 as u8) {
            Some((_, FlowControl::Next)) => address = address.wrapping_add(4),
            _ => return false,
        }
    }
    false
}

/// The number of the base register of a load or store (31 for SP), and
/// whether the instruction loads, by itself or in one step with a store.
/// `None` for any other instruction, a load from a fixed address, a prefetch
/// and a copy of memory.
fn memory_access(word: u32) -> Option<(usize, bool)> {
    if word >> 25 & 0b101 != 0b100 {
        return None;
    }
    let bit = |at: u32| word >> at & 1 != 0;
    let vector = bit(26);
    let loads = match word >> 28 & 3 {
        // Exclusive and ordered, compare and swap (which does both), and
        // vector structures.
        0 => bit(22) || !vector && bit(21) && (bit(23) || !bit(31)),
        1 if bit(24) && word >> 10 & 3 == 0 => word >> 22 & 3 != 0,
        1 => return None,
        // Pairs.
        2 => bit(22),
        _ if vector => bit(22),
        // Atomic operations (which do both), and loads that authenticate the
        // address.
        _ if !bit(24) && bit(21) && word >> 10 & 3 != 2 => true,
        _ if word >> 30 == 3 && word >> 22 & 3 == 2 => return None,
        _ => word >> 22 & 3 != 0,
    };
    Some(((word >> 5 & 31) as usize, loads))
}

#[cfg(test)]
#[path = "result_address_stores_tests.rs"]
mod tests;
