//! The indirect result register of AArch64: what a callee does with X8, and
//! the calls that get an address there.
//!
//! A function that returns more than 16 bytes gets the address to write them
//! to in X8 (AAPCS64, "Result return"; the same on Linux, macOS and Windows).
//! X8 is no argument register, and a caller leaves other values there by
//! chance, so the callee's own code decides ([`resolve`]): it reads X8 before
//! it writes it, itself or in a function it hands the register on to
//! untouched, or it does not. A function called first can keep X8 as it is (a
//! stack probe, a prologue the compiler moved out), and the read then comes
//! behind that call ([`own_writes`]). Where a body on the way is not known
//! completely (it jumps or calls through a pointer or into an import, holds an
//! instruction that is not modeled, or lies past the bounds here) there is no
//! answer, and that is said, never taken for a no.
//!
//! A function that also stores through the address, itself or in a function
//! it hands it on to (`result_address_stores`), gets the address of its
//! result: X8 is its first parameter, and every call of it shows what it
//! passes there. Both sides ask the same question
//! (`CalleeSource::result_address`), so a declaration and its calls agree.
//! What such a function leaves in X0 is no result, unless a caller may read
//! it or the function makes it for its returns alone ([`LeftInX0`]).
//!
//! Any other call shows what its callee gets in X8 behind the arguments,
//! under the name of the register ([`CarriedAs::Input`]): where the callee
//! reads X8 and is not known to store through it, whatever is there, and where
//! the callee is not known, what the caller set there for the call ([`Set`]).
//! A frame address says that the call may write the object there ([`find`]):
//! the slot is no private local of the caller, and nothing it held before the
//! call is carried over it. Where the text cannot show such an address the
//! caller is partial, with the slot named
//! (`IssueKind::ResultAddressNotShown`). So it is where the callee reads X8
//! and a call in front left it unknown (`IssueKind::CalleeInputUnknown`).
//!
//! A shared library calls its own exported functions through PLT stubs. For
//! this question the stub is followed to the definition in the same file, a
//! weak one too, but not an IFUNC. Another object can replace the function;
//! the text says so in its line of assumptions.
//!
//! Where the callee is not known, X8 can hold a leftover as well. The sign
//! that it does not is that the register is set for the call: in the call's
//! own block, with nothing else reading it on the way, to a frame address, or
//! by a copy of a 64-bit register or one and a constant. In compiled C, C++,
//! Rust and Swift code, at calls of functions whose own code decides, 194 of
//! 196 values set by such an instruction that were no frame address went to a
//! callee that reads X8, and 145 of 145 values that were set in another way
//! did not. (Fragments that LLVM's outliner moved out are not counted.) Of
//! 1,967 calls with a frame address, 749 of the 759 whose callee reads X8 had
//! it set for the call and read the object behind it, and 3 of the 1,208
//! others. A frame address that was not set for the call is taken for a
//! leftover; if the object is read behind the call the text says so in its
//! line of assumptions (`CallTable::result_addresses`). Such an address is
//! shown only where it is still in X8 behind a call that got it as well
//! ([`still_there`]).
//!
//! Only addresses at a known offset from the stack pointer at the entry are
//! followed: not those in a frame that the function aligns itself, or whose
//! size it computes, nor an address with a variable part (`&a[i]`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::abi::DataModel;
use super::calls::{
    ArgPlace, CallTable, Callee, CalleeSource, CarriedAs, Prototype, RecoveredArg, RecoveredCall,
    entry_stack_offset,
};
use super::confidence::Confidence;
use super::hir::{
    self, ArgLoc, BlockId, CallSite, Function, IssueKind, Op, RetLoc, Status, Target, Terminator,
    ValueId, Var, VarId,
};
use super::origin::InsnIx;
use super::result_address_stores;
use super::xmm_results::{Hidden, WRITTEN};
use crate::ir::{
    BinaryOp, CallConvention, ControlTarget, Effect, EffectiveAddress, FunctionIr, InstructionIr,
    IrBlock, Location, RegisterSlice, Value,
};
use crate::ssa::{Read, Variable};

/// Bodies one answer looks at, the callee's included.
const MAX_BODIES: usize = 64;
/// Values, blocks and uses of frame addresses that one function's calls look
/// at together ([`frame_addresses`], [`Frame`]). Past it X8 counts as such an
/// address, and an object as read.
pub(super) const MAX_STEPS: usize = 1 << 20;
/// Slots a reason names, and characters of a callee's name in it.
const MAX_NAMED: usize = 4;
const MAX_NAME: usize = 100;

/// The register of the result address under AAPCS64.
pub(crate) const REGISTER: &str = "x8";

/// The issues of this layer. Each is of one call.
pub(crate) const KINDS: [IssueKind; 2] = [
    IssueKind::ResultAddressNotShown,
    IssueKind::CalleeInputUnknown,
];

/// What a callee's code does with the X8 it receives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResultAddress {
    /// It stores through the address it gets there, itself or in a function
    /// it hands it on to: the address of its result.
    Stores,
    /// It reads the register before writing it.
    Read,
    /// No path does.
    Unread,
    /// The code is not known completely.
    Unsettled,
}

/// The answer for one function, and what it rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Answer {
    pub address: ResultAddress,
    /// A PLT stub was followed to the definition of its symbol in the same
    /// file, which another object can replace.
    pub by_stub: bool,
    /// The function stores its result through X8, and a caller in the image
    /// may read X0 behind its call all the same
    /// (`pair_results::ResultsRead`). Looked at only where the function is
    /// asked about for itself.
    pub result_read: bool,
    /// A symbol table gives the function a mangled name of Swift. The name
    /// the text prints is the decoded one.
    pub swift: bool,
}

impl Answer {
    const BY_STUB: u8 = 8;
    const RESULT_READ: u8 = 16;
    const SWIFT: u8 = 32;

    pub(crate) fn code(self) -> u8 {
        let address = match self.address {
            ResultAddress::Read => 1,
            ResultAddress::Unread => 2,
            ResultAddress::Unsettled => 3,
            ResultAddress::Stores => 4,
        };
        let flag = |set: bool, flag: u8| if set { flag } else { 0 };
        address
            | flag(self.by_stub, Self::BY_STUB)
            | flag(self.result_read, Self::RESULT_READ)
            | flag(self.swift, Self::SWIFT)
    }

    pub(crate) fn from_code(code: u8) -> Option<Self> {
        let answer = Self {
            address: match code & 7 {
                1 => ResultAddress::Read,
                2 => ResultAddress::Unread,
                3 => ResultAddress::Unsettled,
                4 => ResultAddress::Stores,
                _ => return None,
            },
            by_stub: code & Self::BY_STUB != 0,
            result_read: code & Self::RESULT_READ != 0,
            swift: code & Self::SWIFT != 0,
        };
        (answer.code() == code).then_some(answer)
    }
}

/// One body on its own, for one question about X8: whether it reads what it
/// receives there ([`own_code`]), whether it writes it ([`own_writes`]), or
/// whether it stores through it (`result_address_stores::own_stores`, which
/// names a function together with the register that has the address there).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnCode<T = u64> {
    Yes,
    /// The code is not known where it matters. The functions it hands the
    /// question on to can only turn that into a yes.
    Unsettled(Vec<T>),
    /// The functions that decide it, in address order: those reached with the
    /// register untouched, or all that it calls.
    Hands(Vec<T>),
}

/// The answer for `entry`, from its body and those it hands the question on
/// to. `Read` is a yes to the question asked: for [`own_writes`] it says that
/// one of them writes the register.
pub(crate) fn resolve<T: Copy + Ord>(
    entry: T,
    mut body: impl FnMut(T) -> OwnCode<T>,
) -> ResultAddress {
    let mut seen = BTreeSet::from([entry]);
    let mut waiting = VecDeque::from([entry]);
    let mut settled = true;
    while let Some(address) = waiting.pop_front() {
        let next = match body(address) {
            OwnCode::Yes => return ResultAddress::Read,
            OwnCode::Unsettled(next) => {
                settled = false;
                next
            }
            OwnCode::Hands(next) => next,
        };
        for callee in next {
            if !seen.contains(&callee) && seen.len() == MAX_BODIES {
                settled = false;
            } else if seen.insert(callee) {
                waiting.push_back(callee);
            }
        }
    }
    if settled {
        ResultAddress::Unread
    } else {
        ResultAddress::Unsettled
    }
}

/// What the lifted body `ir` does with the X8 it receives, along every path
/// from its entry. `whole` says that its graph is complete, and `keeps` that a
/// function is known completely and writes X8 nowhere.
///
/// A call to such a function changes nothing. Behind any other call X8 may
/// still hold the address, or what that function left there: a read of it, or
/// code that is not known, leaves the question open. The functions called from
/// there on are not asked. AAPCS64 lets a call overwrite X8, so whoever passes
/// an address on sets the register again. A dump of the registers
/// ([`dumps_registers`]) is no read.
pub(crate) fn own_code(
    ir: &FunctionIr,
    whole: bool,
    mut keeps: impl FnMut(u64) -> bool,
) -> OwnCode {
    let index: BTreeMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(index, block)| (block.start, index))
        .collect();
    let Some(&entry) = index.get(&ir.entry) else {
        return OwnCode::Unsettled(Vec::new());
    };
    let mut settled = true;
    let mut hands = BTreeSet::new();
    let mut asked = 0;
    // Each block with the register untouched, and behind a call that may have
    // written it.
    let mut seen = vec![[false; 2]; ir.blocks.len()];
    let mut waiting = vec![(entry, false)];
    seen[entry][0] = true;
    'blocks: while let Some((at, mut behind)) = waiting.pop() {
        let block = &ir.blocks[at];
        let mut calls = false;
        for (place, instruction) in block.instructions.iter().enumerate() {
            let step = step(instruction, ir.schema_version);
            calls = matches!(step, Step::Calls(_));
            match step {
                Step::Reads if at == entry && !behind && dumps_registers(ir, block, place) => {}
                Step::Reads if !behind => return OwnCode::Yes,
                Step::Reads => {
                    settled = false;
                    continue 'blocks;
                }
                Step::Writes => continue 'blocks,
                Step::Calls(target) if !behind => {
                    settled &= target.is_some();
                    hands.extend(target);
                    asked += 1;
                    behind = asked > MAX_BODIES || !target.is_some_and(&mut keeps);
                }
                Step::Unknown => settled = false,
                Step::Calls(_) | Step::Nothing => {}
            }
        }
        match block.instructions.last().map_or(Leaves::Unknown, leaves) {
            Leaves::Returns => continue,
            // A jump through a table the graph does not hold in full can
            // lead elsewhere too.
            Leaves::Unknown => settled &= whole && (behind || !block.successors.is_empty()),
            Leaves::To(target) => {
                if !behind && !index.contains_key(&target) {
                    hands.insert(target);
                }
            }
            // A call that does not return ends the path.
            Leaves::On => settled &= calls || !block.successors.is_empty(),
        }
        for successor in &block.successors {
            match index.get(successor) {
                Some(&next) => {
                    if !std::mem::replace(&mut seen[next][usize::from(behind)], true) {
                        waiting.push((next, behind));
                    }
                }
                // The graph ends at a limit: what follows is looked at as a
                // body of its own.
                None if !behind => {
                    hands.insert(*successor);
                }
                None => settled = false,
            }
        }
    }
    let hands = hands.into_iter().collect();
    if settled {
        OwnCode::Hands(hands)
    } else {
        OwnCode::Unsettled(hands)
    }
}

/// Whether the instruction at `place` in the first block of `ir` is part of a
/// dump of the registers, as `getcontext` makes one: an unbroken row of stores
/// that keeps each of X8 to X17 as the function received it, in a body that
/// writes X8 nowhere. AAPCS64 gives X9 to X17 no meaning at an entry, so such
/// code asks what the registers hold, not what its caller passes. If it loads
/// X8 back, someone may use what it held, and it is a read.
///
/// A few of X9 to X17 beside X8 say the opposite: 19 fragments that LLVM's
/// outliner named store X8 with one to three of them, which the code around
/// the call has set.
fn dumps_registers(ir: &FunctionIr, block: &IrBlock, place: usize) -> bool {
    const DUMPED: u32 = 0x3_ff00;
    let (front, row) = block.instructions.split_at(place);
    if row.first().and_then(stored_registers).is_none() {
        return false;
    }
    let before = front.iter().rev().map_while(stored_registers).count();
    let (front, before) = front.split_at(place - before);
    let row = before.iter().chain(row).map_while(stored_registers);
    if row.fold(0, |all, one| all | one) & DUMPED != DUMPED || front.iter().any(is_open) {
        return false;
    }
    let mut written = 0_u32;
    let mut write = |root: &str| {
        written |= result_address_stores::number(root).map_or(0, |number| 1 << number);
    };
    for effect in front
        .iter()
        .flat_map(|instruction| instruction.effects.iter())
    {
        if let Effect::BoundedOpaque { registers, .. } = effect {
            registers.iter().for_each(|name| write(name));
        } else if registers(effect, ir.schema_version, |_| {}, &mut write).is_none() {
            return false;
        }
    }
    let mut body = ir.blocks.iter().flat_map(|block| &block.instructions);
    written & DUMPED == 0 && !body.any(|one| step(one, ir.schema_version) == Step::Writes)
}

/// The numbers of the registers, as bits, that an instruction stores whole and
/// does nothing else with. `None` for any other instruction, and for one that
/// stores to an address in X8.
fn stored_registers(instruction: &InstructionIr) -> Option<u32> {
    let number = |value: &Value| match value {
        Value::Read { location } => match &**location {
            Location::Register { slice } if slice.low_bit == 0 && slice.bits == 64 => {
                result_address_stores::number(&slice.root)
            }
            _ => None,
        },
        _ => None,
    };
    let elsewhere = |address: &EffectiveAddress| {
        let mut parts = address.base.iter().chain(&address.index);
        parts.all(|part| &*part.root != REGISTER)
    };
    match &instruction.effects[..] {
        [
            Effect::Write {
                destination: Location::Memory { address, bits: 64 },
                value,
                ..
            },
        ] if elsewhere(address) => Some(1 << number(value)?),
        [
            Effect::StorePair {
                address,
                element_bits: 64,
                first,
                second,
            },
        ] if elsewhere(address) => Some(1 << number(first)? | 1 << number(second)?),
        _ => None,
    }
}

/// Whether the lifted body `ir` writes X8 anywhere, or calls or jumps to a
/// function that may.
pub(crate) fn own_writes(ir: &FunctionIr, whole: bool) -> OwnCode {
    let starts: BTreeSet<u64> = ir.blocks.iter().map(|block| block.start).collect();
    let mut settled = whole;
    let mut hands = BTreeSet::new();
    for block in &ir.blocks {
        for instruction in &block.instructions {
            match step(instruction, ir.schema_version) {
                Step::Calls(target) => {
                    settled &= target.is_some();
                    hands.extend(target);
                }
                Step::Writes => return OwnCode::Yes,
                Step::Unknown => settled = false,
                Step::Reads => {
                    for effect in &instruction.effects {
                        match effect {
                            // A call through the register.
                            Effect::AbiCall { .. } | Effect::Call { .. } => settled = false,
                            effect => match access(effect, ir.schema_version) {
                                Some((_, true)) => return OwnCode::Yes,
                                Some(_) => {}
                                None => settled = false,
                            },
                        }
                    }
                }
                Step::Nothing => {}
            }
        }
        match block.instructions.last().map_or(Leaves::Unknown, leaves) {
            Leaves::To(target) if !starts.contains(&target) => {
                hands.insert(target);
            }
            Leaves::Unknown => settled &= !block.successors.is_empty(),
            _ => {}
        }
    }
    let hands = hands.into_iter().collect();
    if settled {
        OwnCode::Hands(hands)
    } else {
        OwnCode::Unsettled(hands)
    }
}

/// Where a block goes that ends with the register untouched.
pub(super) enum Leaves {
    /// To its successors, or nowhere the graph knows of.
    On,
    /// To its successors and to this address.
    To(u64),
    /// Back to the caller, or nowhere at all.
    Returns,
    /// Through a register.
    Unknown,
}

pub(super) fn leaves(instruction: &InstructionIr) -> Leaves {
    for effect in &instruction.effects {
        match effect {
            Effect::RegisterReturn { .. } | Effect::Aarch64Trap { .. } => return Leaves::Returns,
            Effect::Branch {
                target: ControlTarget::Direct { address },
                ..
            }
            | Effect::Aarch64Branch {
                target: address, ..
            } => return Leaves::To(*address),
            Effect::Branch { .. } => return Leaves::Unknown,
            _ => {}
        }
    }
    Leaves::On
}

/// What one instruction does with the register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Reads,
    Writes,
    /// It calls the function at an address, or one it does not name.
    Calls(Option<u64>),
    /// An effect that does not say.
    Unknown,
    Nothing,
}

/// Whether an instruction, or a part of what it does, is not modeled, so that
/// it may read or write any register. At a return that is how it leaves.
pub(super) fn is_open(instruction: &InstructionIr) -> bool {
    let has = |wanted: fn(&Effect) -> bool| instruction.effects.iter().any(wanted);
    has(|effect| matches!(effect, Effect::Opaque { .. })) && !has(is_return)
}

pub(super) fn is_return(effect: &Effect) -> bool {
    matches!(
        effect,
        Effect::Return { .. }
            | Effect::RegisterReturn { .. }
            | Effect::Arm32Return { .. }
            | Effect::MipsReturn { .. }
    )
}

fn step(instruction: &InstructionIr, schema: u32) -> Step {
    let (mut known, mut written) = (!is_open(instruction), false);
    for effect in &instruction.effects {
        match effect {
            Effect::AbiCall { target, .. } | Effect::Call { target } => {
                return match target {
                    ControlTarget::Direct { address } => Step::Calls(Some(*address)),
                    ControlTarget::Indirect { .. } => {
                        // The registers a jump to the same place reads.
                        let jump = Effect::Branch {
                            target: target.clone(),
                            condition: None,
                        };
                        match access(&jump, schema) {
                            Some((true, _)) => Step::Reads,
                            _ => Step::Calls(None),
                        }
                    }
                };
            }
            Effect::BoundedOpaque { registers, .. } => {
                known = false;
                written |= registers.iter().any(|name| &**name == REGISTER);
            }
            // `eor x8, x8, x8` gives 0 whatever the register held.
            Effect::Write {
                destination: Location::Register { slice },
                value:
                    Value::Binary {
                        op: BinaryOp::Xor | BinaryOp::Subtract,
                        left,
                        right,
                        ..
                    },
                ..
            } if slice.root == *REGISTER && left == right => written = true,
            _ => match access(effect, schema) {
                // The effects of an instruction read what was there in
                // front of it.
                Some((true, _)) => return Step::Reads,
                Some((false, writes)) => written |= writes,
                None => known = false,
            },
        }
    }
    match (written, known) {
        (true, _) => Step::Writes,
        (false, true) => Step::Nothing,
        (false, false) => Step::Unknown,
    }
}

/// Whether an effect reads and writes the register; `None` when that is not
/// known.
fn access(effect: &Effect, schema: u32) -> Option<(bool, bool)> {
    let (mut reads, mut writes) = (false, false);
    let read = |root: &str| reads |= root == REGISTER;
    registers(effect, schema, read, |root| writes |= root == REGISTER)?;
    Some((reads, writes))
}

/// Passes on the registers an effect reads and those it writes; `None` when
/// they are not known.
pub(super) fn registers(
    effect: &Effect,
    schema: u32,
    mut reads: impl FnMut(&str),
    mut writes: impl FnMut(&str),
) -> Option<()> {
    fn pass(variable: &Variable, found: &mut impl FnMut(&str)) {
        if let Variable::Register { root } = variable {
            found(root);
        }
    }
    fn each(read: &Read<'_>, found: &mut impl FnMut(&str)) {
        match read {
            Read::Root(root) => found(root),
            Read::Variable(variable) => pass(variable, found),
        }
    }
    let mut read = |read: Read<'_>| each(&read, &mut reads);
    let mut write = |write: Read<'_>| each(&write, &mut writes);
    // Nearly every effect is answered here, without a set of names.
    match crate::ssa::simple_effect_variables(effect, schema, &mut read, &mut write) {
        Some(true) => return Some(()),
        Some(false) => return None,
        None => {}
    }
    if let Some((read, written)) = crate::ssa::effect_variables(effect, schema) {
        read.iter().for_each(|variable| pass(variable, &mut reads));
        written
            .iter()
            .for_each(|variable| pass(variable, &mut writes));
        return Some(());
    }
    crate::ssa::native_arm_effect_variables(effect, &mut read, &mut write)
}

/// A call that gets an address of the caller's own stack in X8, and may
/// write the object there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Passed {
    /// The instruction that calls, or jumps to, the callee.
    pub address: u64,
    /// The frame addresses X8 holds there on some path, by their offsets from
    /// the stack pointer at the entry.
    pub slots: Vec<(i64, ValueId)>,
    /// Whether these are all, or the work limit was met.
    pub all: bool,
    /// The callee's code reads X8. Otherwise that code is not known.
    pub read: bool,
    /// The text shows what the call gets in X8.
    pub shown: bool,
}

/// What the text shows in X8 at a call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Shown {
    pub value: ValueId,
    pub carried: CarriedAs,
    /// The callee's code reads X8. Otherwise that is inferred.
    pub read: bool,
}

/// What [`find`] makes out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct ResultAddresses {
    pub passed: Vec<Passed>,
    /// Calls to callees that are not known, where a frame address in X8 is
    /// taken for a leftover although the object there is read behind.
    pub leftovers: usize,
    /// What the calls get in X8 whose callee reads it, or is taken to, by the
    /// instruction.
    pub shown: BTreeMap<InsnIx, Shown>,
    /// The addresses of calls whose callee reads X8 where a call in front, or
    /// an instruction that is not modeled, left it unknown.
    pub unknown: Vec<u64>,
    /// The calls whose callee stores through X8, and so declares it, where the
    /// text cannot show what the register holds.
    pub missing: BTreeSet<InsnIx>,
    /// Calls to callees that are not known, for which X8 was set to a value
    /// that is not known. None was seen in compiled code.
    pub copied: usize,
    /// An answer rests on this file's own definition behind a PLT stub.
    pub by_stub: bool,
    /// The function gets the address of its own result.
    pub own: Option<Own>,
    /// The function reads the X8 it receives, and declares no parameter for
    /// it.
    pub undeclared: bool,
}

/// A function that gets the address of its result in X8.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Own {
    /// X8, the first parameter.
    pub register: VarId,
    pub x0: LeftInX0,
}

/// What X0 holds at the returns of such a function. AAPCS64 returns nothing
/// there, not even the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LeftInX0 {
    /// Nothing a return would show.
    Nothing,
    /// A value that was used for something else before.
    Leftover,
    /// A result as well: a caller in the image may read it, or hands it on to
    /// code that may.
    CallerReads,
    /// A result as well: the function makes the value and uses it for nothing
    /// but its returns, and a compiler does not do that for a leftover.
    MadeForReturn,
    /// Swift can return one result in X0 and another through X8.
    Swift,
}

impl LeftInX0 {
    /// Whether the function is declared `void`.
    pub(crate) fn is_void(self) -> bool {
        matches!(self, Self::Nothing | Self::Leftover)
    }
}

impl ResultAddresses {
    /// What the text rests on, for its line of assumptions. `void` says that
    /// it returns nothing, `declared` that it has a parameter in X8.
    pub(crate) fn assumptions(&self, void: bool, declared: bool) -> Vec<String> {
        let mut parts = Vec::new();
        let mut at_calls = |count: usize, what: &str| {
            if count > 0 {
                let plural = if count == 1 { "" } else { "s" };
                parts.push(format!("{REGISTER} at {count} call{plural} {what}"));
            }
        };
        at_calls(
            self.shown.values().filter(|shown| !shown.read).count(),
            "is taken for an input of the function called, which is not known (inferred)",
        );
        at_calls(
            self.leftovers,
            "holds an address that was not set for the call; it is taken for a leftover, though \
             the function called is not known (inferred)",
        );
        at_calls(
            self.copied,
            "is set for a function that is not known, to a value that is not known, and is not \
             shown",
        );
        if self.undeclared && !declared {
            parts.push(format!(
                "{REGISTER} is read as the function received it, and is not declared as a \
                 parameter"
            ));
        }
        if self.by_stub {
            parts.push(
                "what a function called through a PLT stub does with x8 is read from its \
                 definition in this file, which another object can replace"
                    .to_owned(),
            );
        }
        let beside = |why: &str| {
            format!(
                "what a return shows is taken for a result beside the one written through x8, \
                 since {why}"
            )
        };
        match self.own.map(|own| own.x0) {
            Some(LeftInX0::Leftover) => parts.push(
                "what a return leaves in x0 or v0 is taken for a leftover, since the result is \
                 written through x8"
                    .to_owned(),
            ),
            // Another rule can find that such a function returns nothing.
            None | Some(_) if void => {}
            None | Some(LeftInX0::Nothing) => {}
            Some(LeftInX0::CallerReads) => parts.push(beside("a caller may read x0")),
            Some(LeftInX0::MadeForReturn) => {
                parts.push(beside("the function makes it for nothing else"));
            }
            Some(LeftInX0::Swift) => parts.push(beside("Swift can return both")),
        }
        parts
    }
}

/// The calls of `function`, built from `ir`, whose callee gets something in
/// X8, and the others that hold a frame address there, but for the callees
/// whose code, or whose declaration, says that they take none. The work of all
/// its calls together is `left` steps.
pub(crate) fn find(
    function: &Function,
    ir: &FunctionIr,
    table: &CallTable,
    callees: &dyn CalleeSource,
    mut left: usize,
) -> ResultAddresses {
    let mut found = ResultAddresses::default();
    // A function that names neither passes no address of its stack.
    let (Some(x8), Some(sp)) = (variable(function, REGISTER), variable(function, "sp")) else {
        return found;
    };
    let mut frame = None;
    let mut doubtful = Vec::new();
    for (index, block) in function.blocks.iter().enumerate() {
        let calls =
            block
                .body
                .iter()
                .enumerate()
                .filter_map(|(at, &id)| match &function.value(id).op {
                    Op::Call(site) => Some((Some(at), &**site, table.of_value(id))),
                    _ => None,
                });
        let jump = match &block.term {
            Terminator::TailCall { site, .. } => {
                Some((None, &**site, table.of_block(index as BlockId)))
            }
            _ => None,
        };
        for (at, site, call) in calls.chain(jump) {
            let Some(call) = call else { continue };
            let Some(passed) = passes(function, site, sp, x8) else {
                continue;
            };
            let answer = match site.target {
                Target::Direct { address } => callees.result_address(address, false),
                Target::Indirect { .. } => None,
            };
            let by_stub = answer.is_some_and(|answer| answer.by_stub);
            let answer = answer.map(|answer| answer.address);
            let stores = answer == Some(ResultAddress::Stores);
            let read = stores || answer == Some(ResultAddress::Read);
            let known = passed.filter(|&value| stores && is_known(function, value, &mut left));
            if stores && known.is_none() {
                found.missing.insert(call.instruction);
            }
            let Some(value) = passed else {
                // A callee that is not known gets a leftover, if anything.
                if read && let Some(insn) = function.insns.get(call.instruction as usize) {
                    found.by_stub |= by_stub;
                    found.unknown.push(insn.address);
                }
                continue;
            };
            if known.is_some() {
                found.by_stub |= by_stub;
                let shown = Shown {
                    value,
                    carried: CarriedAs::ResultAddress,
                    read: true,
                };
                found.shown.insert(call.instruction, shown);
                continue;
            }
            let (mut slots, all) = frame_addresses(function, sp, value, &mut left);
            let in_frame = !all || !slots.is_empty();
            let set = match answer {
                Some(ResultAddress::Unread) => Set::Not,
                _ if read => Set::ByCopy,
                _ => set_for(function, ir, call),
            };
            // The callee gets this, or is taken to.
            let input = match set {
                Set::ByCopy => true,
                Set::Otherwise => in_frame,
                Set::Not => false,
            };
            // The callee's own code is stronger evidence than a declaration.
            if !input && !in_frame || !read && declared(function, call, callees) {
                continue;
            }
            found.by_stub |= by_stub;
            if answer == Some(ResultAddress::Unread) {
                continue;
            }
            if !input {
                // A jump has nothing behind it.
                let Some(at) = at else { continue };
                if all {
                    let frame = frame.get_or_insert_with(|| Frame::new(function, x8, sp));
                    slots.retain(|&(offset, _)| frame.read_behind(index, at, offset, &mut left));
                    if slots.is_empty() {
                        continue;
                    }
                }
                doubtful.push((call, value, slots, all));
                continue;
            }
            let known = is_known(function, value, &mut left);
            let twice = !read && is_argument(call, value);
            let shown = known && all;
            if shown && !twice {
                let shown = Shown {
                    value,
                    carried: CarriedAs::Input,
                    read,
                };
                found.shown.insert(call.instruction, shown);
            }
            let Some(instruction) = function.insns.get(call.instruction as usize) else {
                continue;
            };
            if in_frame {
                found.passed.push(Passed {
                    address: instruction.address,
                    slots,
                    all,
                    read,
                    shown,
                });
            } else if !known && read {
                found.unknown.push(instruction.address);
            } else if !known {
                found.copied += 1;
            }
        }
    }
    // Unless a call in front got the address and it is still there: a compiler
    // that knows that the callee leaves X8 alone need not set it again, and the
    // object can be the result of both calls. One that is made again was made
    // for the instructions that read it.
    let got: Vec<(InsnIx, ValueId)> = found
        .shown
        .iter()
        .map(|(&call, shown)| (call, shown.value))
        .collect();
    for (call, value, slots, all) in doubtful {
        let instruction = function.insns.get(call.instruction as usize);
        let still = || {
            let same = got.iter().filter(|&&(_, got)| got == value);
            let calls: BTreeSet<u64> = same
                .filter_map(|&(call, _)| Some(function.insns.get(call as usize)?.address))
                .collect();
            !calls.is_empty() && still_there(function, ir, call, &calls)
        };
        let Some(instruction) = instruction.filter(|_| all && still()) else {
            found.leftovers += 1;
            continue;
        };
        if !is_argument(call, value) {
            let shown = Shown {
                value,
                carried: CarriedAs::Input,
                read: false,
            };
            found.shown.insert(call.instruction, shown);
        }
        found.passed.push(Passed {
            address: instruction.address,
            slots,
            all,
            read: false,
            shown: true,
        });
    }
    found
}

/// The variable of the register `name`, if the function names it.
fn variable(function: &Function, name: &str) -> Option<VarId> {
    let is = |var: &Var| matches!(&var.variable, Variable::Register { root } if root == name);
    let found = function.vars.iter().position(is)?;
    Some(found as VarId)
}

/// Whether `value` is an argument of `call` as well. It is not shown twice
/// where nothing says that the callee reads both.
fn is_argument(call: &RecoveredCall, value: ValueId) -> bool {
    let mut args = call.displayed_arguments().iter();
    args.any(|arg| arg.value == value)
}

/// Finds the calls ([`find`]) and gives them to `table` for the text, which
/// shows what they get. Where it cannot show a frame address, or what the
/// callee reads is not known, the function is partial. A function that gets
/// the address of its result itself returns nothing in X0 ([`own`]).
///
/// Under Go's register convention X8 is an argument register like X0, and
/// nothing of this is asked. What such a function has there when it is called
/// is a parameter if it reads it. If it is only listed at a call whose
/// arguments are inferred, no more is known of it than of X7 or X9.
pub(crate) fn settle(
    function: &mut Function,
    ir: &FunctionIr,
    table: &mut CallTable,
    callees: &dyn CalleeSource,
) {
    let (mut go, mut aapcs) = (false, false);
    for call in &table.calls {
        match call.convention {
            // As in `calls::function_convention`, where a jump to a Go
            // function says nothing of the one that jumps.
            Some(CallConvention::GoInternalArm64) => go |= !call.tail,
            Some(CallConvention::Aapcs64) => aapcs = true,
            _ => {}
        }
    }
    if go && !aapcs {
        return;
    }
    let Some(x8) = variable(function, REGISTER) else {
        return;
    };
    let mut found = ResultAddresses::default();
    if aapcs {
        found = find(function, ir, table, callees, MAX_STEPS);
        for call in &mut table.calls {
            let Some(shown) = found.shown.get(&call.instruction) else {
                continue;
            };
            call.carried = Some(RecoveredArg {
                unknown: false,
                place: ArgPlace::Register(x8),
                float: None,
                value: shown.value,
                confidence: if shown.read {
                    Confidence::Medium
                } else {
                    Confidence::Low
                },
            });
            call.carried_as = shown.carried;
        }
    }
    if !go && let Some(received) = Received::of(function, x8) {
        if received.is_found(function, table, x8, &found) {
            found.own = own(function, x8, &mut found, callees);
        }
        found.undeclared = found.own.is_none() && received.is_shown(function, table, |_| false);
    }
    // Also where the function never names X8 itself.
    for call in &mut table.calls {
        call.address_unknown = found.missing.contains(&call.instruction);
    }
    let hidden = found.passed.iter().filter(|passed| !passed.shown);
    let hidden = hidden.map(|passed| (IssueKind::ResultAddressNotShown, passed.address));
    let unknown = found.unknown.iter();
    let unknown = unknown.map(|&address| (IssueKind::CalleeInputUnknown, address));
    let issues: Vec<(IssueKind, u64)> = hidden.chain(unknown).collect();
    for &(kind, address) in &issues {
        super::m68k_results::add_issue(function, kind, address);
    }
    if !issues.is_empty() {
        function
            .issues
            .sort_by_key(|issue| (issue.kind, issue.address));
        if function.status == Status::Complete {
            function.status = Status::Partial;
        }
    }
    if found != ResultAddresses::default() {
        table.result_addresses = Some(Box::new(found));
    }
}

/// Takes the result registers out of the returns of a function that writes
/// its result through X8 and is `void`. For behind the floating-point layer,
/// which looks at the returns as they were: `hidden` are the values it found
/// that the text does not show. What the function received in V0, or a call
/// left there, is no result, so nothing is missing where a return leaves it. A
/// value of its own stays missing. Returns the values that are.
pub(crate) fn forget_leftover(
    function: &mut Function,
    table: &CallTable,
    mut hidden: Option<Vec<Hidden>>,
) -> Option<Vec<Hidden>> {
    let own = table.result_addresses.as_ref().and_then(|found| found.own);
    if !own.is_some_and(|own| own.x0.is_void()) {
        return hidden;
    }
    // Which values the function lacks is not always known (`discharge`).
    if let Some(hidden) = &mut hidden {
        let result = |kind: IssueKind| kind == IssueKind::FloatReturnNotRendered;
        hidden.retain(|entry| !result(entry.kind) || entry.origins & WRITTEN != 0);
        function.issues.retain(|issue| {
            let missing = |entry: &Hidden| {
                entry.kind == issue.kind && Some(entry.definition) == issue.address
            };
            !result(issue.kind) || hidden.iter().any(missing)
        });
    }
    for block in &mut function.blocks {
        if let Terminator::Return { values, .. } = &mut block.term {
            values.retain(|(loc, _)| !matches!(loc, RetLoc::Integer(_) | RetLoc::Vector(_)));
        }
    }
    function.recount();
    hidden
}

/// Whether `function` itself gets the address of its result in X8, and what
/// it leaves in X0 then.
fn own(
    function: &Function,
    x8: VarId,
    found: &mut ResultAddresses,
    callees: &dyn CalleeSource,
) -> Option<Own> {
    let answer = callees.result_address(function.entry, true)?;
    if answer.address != ResultAddress::Stores {
        return None;
    }
    found.by_stub |= answer.by_stub;
    let returns = || {
        let blocks = function.blocks.iter();
        blocks.filter_map(|block| match &block.term {
            Terminator::Return { values, .. } => Some(values),
            _ => None,
        })
    };
    let returned: Vec<ValueId> = returns()
        .filter_map(|values| super::emit::returned(function, values))
        .collect();
    // A return names X1 where callers read a pair.
    let pair = returns()
        .flatten()
        .any(|(loc, _)| matches!(loc, RetLoc::Second(_)));
    // What the function received, what a callee left and what is unknown can
    // be there by chance.
    let made = |&id: &ValueId| {
        let value = function.value(id);
        let returns = returned.iter().filter(|&&other| other == id).count();
        value.uses as usize <= returns
            && !matches!(
                value.op,
                Op::LiveIn(_)
                    | Op::Unknown { .. }
                    | Op::CallResult { .. }
                    | Op::Result { .. }
                    | Op::Phi { .. }
            )
    };
    // A jump to another function returns what that one leaves in X0.
    let jumps = |block: &super::hir::Block| matches!(block.term, Terminator::TailCall { .. });
    let x0 = if returned.is_empty() && !function.blocks.iter().any(jumps) {
        LeftInX0::Nothing
    } else if answer.swift {
        LeftInX0::Swift
    } else if answer.result_read || pair {
        LeftInX0::CallerReads
    } else if returned.iter().any(made) {
        LeftInX0::MadeForReturn
    } else {
        LeftInX0::Leftover
    };
    Some(Own { register: x8, x0 })
}

/// Whether each value holds what a register held at the entry, on some path.
pub(super) struct Received(Vec<bool>);

impl Received {
    /// Those of `register`, or `None` if no value is what it held.
    pub(super) fn of(function: &Function, register: VarId) -> Option<Self> {
        let is = |value: &hir::Value| matches!(value.op, Op::LiveIn(var) if var == register);
        let first = function.values.iter().position(is)?;
        let mut held = vec![false; first];
        held.extend(function.values[first..].iter().map(is));
        let joins = function.blocks.iter().flat_map(|block| &block.phis);
        let joins: Vec<ValueId> = joins.copied().collect();
        let mut left = MAX_STEPS;
        loop {
            let mut more = false;
            for &join in &joins {
                if !held[join as usize]
                    && let Op::Phi { inputs, .. } = &function.value(join).op
                    && inputs.iter().any(|&(_, input)| held[input as usize])
                {
                    held[join as usize] = true;
                    more = true;
                }
            }
            left = left.saturating_sub(joins.len());
            if !more {
                return Some(Self(held));
            }
            // Too much to follow: any join can hold it.
            if left == 0 {
                joins.iter().for_each(|&join| held[join as usize] = true);
                return Some(Self(held));
            }
        }
    }

    pub(super) fn contains(&self, value: ValueId) -> bool {
        self.0[value as usize]
    }

    /// Whether something of the function finds the value: an instruction, an
    /// argument register of a call, or a callee that gets it in `register`.
    /// Any other call lists the register among those it could read, and that
    /// says nothing.
    fn is_found(
        &self,
        function: &Function,
        table: &CallTable,
        register: VarId,
        found: &ResultAddresses,
    ) -> bool {
        self.is_read(
            function,
            table,
            |_| false,
            |site, call| {
                let gets = call.is_some_and(|call| found.shown.contains_key(&call.instruction));
                let mut args = site.args.iter();
                args.any(|arg| {
                    self.contains(arg.value) && (gets || arg.loc != ArgLoc::Register(register))
                })
            },
        )
    }

    /// Whether the text shows the value: an instruction reads it, a return
    /// gives it to the caller, or a call shows it. The operations `skip`
    /// holds for are not looked at.
    pub(super) fn is_shown(
        &self,
        function: &Function,
        table: &CallTable,
        skip: impl Fn(ValueId) -> bool,
    ) -> bool {
        let mut returned = function
            .blocks
            .iter()
            .filter_map(|block| match &block.term {
                Terminator::Return { values, .. } => super::emit::returned(function, values),
                _ => None,
            });
        let mut left = function.blocks.iter().flat_map(|block| {
            let values = match &block.term {
                Terminator::Return { values, .. } | Terminator::TailCall { values, .. } => {
                    values.as_slice()
                }
                _ => &[],
            };
            super::left_registers::shown(function, values)
        });
        returned.any(|value| self.contains(value))
            || left.any(|value| self.contains(value))
            || self.is_read(function, table, skip, |_, call| {
                call.is_some_and(|call| {
                    let shown = call.displayed_arguments().iter();
                    let mut shown = shown.chain(&call.carried).chain(&call.inputs);
                    shown.any(|arg| self.contains(arg.value))
                })
            })
    }

    /// Whether an instruction reads the value, calls through it, or `passes`
    /// holds for a call or a jump out of the function.
    fn is_read(
        &self,
        function: &Function,
        table: &CallTable,
        skip: impl Fn(ValueId) -> bool,
        passes: impl Fn(&CallSite, Option<&RecoveredCall>) -> bool,
    ) -> bool {
        let passes = |site: &CallSite, call: Option<&RecoveredCall>| {
            matches!(site.target, Target::Indirect { value } if self.contains(value))
                || passes(site, call)
        };
        function.blocks.iter().enumerate().any(|(index, block)| {
            let jumps = match &block.term {
                Terminator::TailCall { site, .. } => passes(site, table.of_block(index as BlockId)),
                _ => false,
            };
            jumps
                || block.body.iter().any(|&id| match &function.value(id).op {
                    Op::Call(site) => passes(site, table.of_value(id)),
                    _ if skip(id) => false,
                    op => {
                        let mut reads = false;
                        op.for_each_operand(|value| reads |= self.contains(value));
                        reads
                    }
                })
        })
    }
}

/// What X8 holds at a call under AAPCS64, or `Some(None)` where a call in
/// front, or an instruction that is not modeled, left it unknown: the call
/// does not list such a register. `None` if the call takes nothing there.
fn passes(function: &Function, site: &CallSite, sp: VarId, x8: VarId) -> Option<Option<ValueId>> {
    let lists = |var| {
        site.args
            .iter()
            .find(|arg| arg.loc == ArgLoc::Register(var))
    };
    // The stack check of Darwin hands X8 through. A call with a contract of
    // its own lists the registers that has, and never the stack pointer.
    if site.convention != Some(CallConvention::Aapcs64)
        || site.darwin_stack_check(function).is_some()
        || lists(sp).is_none()
    {
        return None;
    }
    Some(lists(x8).map(|passed| passed.value))
}

/// Whether the callee of `call` is bound to a declaration that needs no
/// memory of the caller for its result ([`declared_without`]).
fn declared(function: &Function, call: &RecoveredCall, callees: &dyn CalleeSource) -> bool {
    let import = call
        .import
        .and_then(|import| function.imports.get(import as usize));
    let callee = match (import, call.target, call.slot) {
        (Some(import), ..) => Callee::Import {
            library: &import.target.library.text,
            name: import.target.name.as_ref().map(|name| name.text.as_str()),
            ordinal: import.target.ordinal,
        },
        (None, Some(address), _) => Callee::Address(address),
        (None, None, Some(slot)) => Callee::Slot(slot),
        (None, None, None) => return false,
    };
    declared_without(callees, &callee, call.name.as_deref())
}

/// Whether `callee`, printed as `name`, is bound to a declaration whose
/// result needs no memory of the caller. A message send returns what its
/// method does, whatever is declared for it.
pub(crate) fn declared_without(
    callees: &dyn CalleeSource,
    callee: &Callee<'_>,
    name: Option<&str>,
) -> bool {
    !name.is_some_and(|name| name.trim_start_matches('_').starts_with("objc_msgSend"))
        && callees.prototype(callee).is_some_and(fits_registers)
}

/// Whether a name is that of a function that fills the memory its first
/// argument points to, whatever else is known of it. Mach-O and the checked
/// forms put underscores in front.
pub(crate) fn fills_memory(name: &str) -> bool {
    matches!(
        name.trim_start_matches('_'),
        "memcpy" | "memmove" | "memset" | "bzero" | "memcpy_chk" | "memmove_chk" | "memset_chk"
    )
}

/// Whether a name is that of a fragment LLVM's outliner moved out of several
/// functions. What it finds in X8 is what the code around the call has there.
pub(crate) fn is_outlined(name: &str) -> bool {
    name.trim_start_matches('_')
        .starts_with("OUTLINED_FUNCTION")
}

/// Whether AAPCS64 returns the result of `prototype` without an address in
/// X8: it is nothing, a pointer or a scalar. The table gives no size for a
/// structure. The two runtime contracts beside the table return a pointer or
/// nothing; any other row without a declaration says nothing here.
fn fits_registers(prototype: Prototype) -> bool {
    match super::protos::by_row_id(super::protos::RowId(prototype.row)) {
        Some(row) => {
            let result = row.return_type();
            result.is_void()
                || result.is_pointer_like()
                || result.size(DataModel::Lp64).is_some_and(|size| size <= 16)
        }
        None => super::pair_results::is_runtime_contract(prototype.row),
    }
}

/// The addresses of the function's own stack among the values that `value`
/// joins, each once, and whether these are all: each value looked at is one
/// step of the `left` ones.
fn frame_addresses(
    function: &Function,
    sp: VarId,
    value: ValueId,
    left: &mut usize,
) -> (Vec<(i64, ValueId)>, bool) {
    let mut found = Vec::new();
    let mut seen = BTreeSet::from([value]);
    let mut waiting = vec![value];
    while let Some(value) = waiting.pop() {
        if *left == 0 {
            return (found, false);
        }
        *left -= 1;
        if let Some(offset) = entry_stack_offset(function, value, sp) {
            // From the entry's stack pointer on, the stack is the caller's.
            if offset < 0 {
                found.push((offset, value));
            }
            continue;
        }
        let mut join = |value: ValueId| {
            if seen.insert(value) {
                waiting.push(value);
            }
        };
        match &function.value(value).op {
            Op::Phi { inputs, .. } => inputs.iter().for_each(|&(_, value)| join(value)),
            Op::Select { t, f, .. } => [*t, *f].into_iter().for_each(join),
            _ => {}
        }
    }
    found.sort_unstable();
    found.dedup_by_key(|&mut (offset, _)| offset);
    (found, true)
}

/// Whether `value` is known on every path: not what a call left in a
/// register, nor an instruction that is not modeled. `left` is as for
/// [`frame_addresses`].
pub(super) fn is_known(function: &Function, value: ValueId, left: &mut usize) -> bool {
    let mut seen = BTreeSet::from([value]);
    let mut waiting = vec![value];
    while let Some(value) = waiting.pop() {
        if *left == 0 {
            return false;
        }
        *left -= 1;
        match &function.value(value).op {
            Op::Unknown { .. } => return false,
            Op::Phi { inputs, .. } => {
                let inputs = inputs.iter().map(|&(_, input)| input);
                waiting.extend(inputs.filter(|&input| seen.insert(input)));
            }
            _ => {}
        }
    }
    true
}

/// How X8 comes to a call: by an instruction of the call's own block, with
/// nothing between the two that reads it, or not so. Compilers set the
/// register right in front of the call; a value that something else reads, or
/// that comes from another block, was put there for that.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Set {
    /// By one that copies a whole register, or adds a constant to it. That is
    /// how an address gets there.
    ByCopy,
    /// By any other one.
    Otherwise,
    Not,
}

fn set_for(function: &Function, ir: &FunctionIr, call: &RecoveredCall) -> Set {
    let Some(instruction) = function.insns.get(call.instruction as usize) else {
        return Set::Not;
    };
    let Some(before) = ir
        .blocks
        .get(instruction.ir_block as usize)
        .map(|block| &block.instructions)
        .filter(|block| {
            block
                .get(instruction.ir_index as usize)
                .is_some_and(|call| call.address == instruction.address)
        })
        .and_then(|block| block.get(..instruction.ir_index as usize))
    else {
        return Set::Not;
    };
    for instruction in before.iter().rev() {
        // An instruction that sets the register can read it too (`add x8,
        // x8, #16`): that makes the address and does not use it.
        let sets = instruction
            .effects
            .iter()
            .any(|effect| matches!(access(effect, ir.schema_version), Some((_, true))));
        if sets {
            return match instruction.effects.as_slice() {
                [Effect::Write { value, .. }] if is_copy(value) => Set::ByCopy,
                _ => Set::Otherwise,
            };
        }
        if matches!(
            step(instruction, ir.schema_version),
            Step::Reads | Step::Calls(_)
        ) {
            return Set::Not;
        }
    }
    Set::Not
}

/// Whether X8 is still at `call` what one of the calls at `got` found there: on
/// every way back to the entry, one of them comes before an instruction that
/// writes the register.
fn still_there(
    function: &Function,
    ir: &FunctionIr,
    call: &RecoveredCall,
    got: &BTreeSet<u64>,
) -> bool {
    let Some(place) = function.insns.get(call.instruction as usize) else {
        return false;
    };
    let mut before: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (index, block) in ir.blocks.iter().enumerate() {
        for &next in &block.successors {
            before.entry(next).or_default().push(index);
        }
    }
    let mut seen = vec![false; ir.blocks.len()];
    let mut waiting = vec![(place.ir_block as usize, place.ir_index as usize)];
    while let Some((index, end)) = waiting.pop() {
        let Some(block) = ir.blocks.get(index) else {
            return false;
        };
        let mut found = false;
        for instruction in block.instructions.iter().take(end).rev() {
            if got.contains(&instruction.address) {
                found = true;
                break;
            }
            if writes(instruction, ir.schema_version) {
                return false;
            }
        }
        if found {
            continue;
        }
        if block.start == ir.entry {
            return false;
        }
        let back = before.get(&block.start).map_or(&[][..], Vec::as_slice);
        if back.is_empty() {
            return false;
        }
        for &index in back {
            if !std::mem::replace(&mut seen[index], true) {
                waiting.push((index, usize::MAX));
            }
        }
    }
    true
}

/// Whether an instruction writes the register, or an effect does not say.
fn writes(instruction: &InstructionIr, schema: u32) -> bool {
    match step(instruction, schema) {
        Step::Writes | Step::Unknown => true,
        // `add x8, x8, #16` reads it and writes it.
        Step::Reads => {
            let mut effects = instruction.effects.iter();
            effects.any(|effect| !matches!(access(effect, schema), Some((_, false))))
        }
        Step::Calls(_) | Step::Nothing => false,
    }
}

/// Whether a value is what a whole register of 64 bits holds, or that and a
/// constant.
fn is_copy(value: &Value) -> bool {
    let whole = |slice: &RegisterSlice| slice.low_bit == 0 && slice.bits == 64;
    let register = |value: &Value| match value {
        Value::Read { location } => {
            matches!(&**location, Location::Register { slice } if whole(slice))
        }
        _ => false,
    };
    let constant = |value: &Value| match value {
        Value::Constant { value, .. } => Some(*value),
        _ => None,
    };
    match value {
        Value::Address { address, bits: 64 } => {
            address.base.as_ref().is_some_and(whole) && address.index.is_none()
        }
        Value::Binary {
            op,
            left,
            right,
            bits: 64,
        } => match op {
            BinaryOp::Add | BinaryOp::Subtract => register(left) && constant(right).is_some(),
            // `mov` is `orr` with the zero register.
            BinaryOp::Or => {
                register(left) && constant(right) == Some(0)
                    || constant(left) == Some(0) && register(right)
            }
            _ => false,
        },
        value => register(value),
    }
}

/// What the function does with the addresses of its own stack, for the
/// question whether an object is read behind a call.
struct Frame {
    blocks: Vec<FrameBlock>,
    /// Where registers are saved for the caller.
    saved: BTreeSet<i64>,
}

#[derive(Default)]
struct FrameBlock {
    /// In order, each with its place: 0 for a phi, one more than its position
    /// for a value of the body, `usize::MAX` for the end of the block.
    uses: Vec<(usize, Use)>,
    next: Vec<usize>,
    previous: Vec<usize>,
}

#[derive(Clone, Copy)]
enum Use {
    /// A load of the bytes from the first offset to the second.
    Loads(i64, i64),
    /// The address goes elsewhere: to a call, into memory, to the caller, or
    /// into a computation.
    LetsGo(i64),
    /// The address is in X8 at a call. That names where a result goes: an
    /// object starts there, and nothing reads it.
    Names(i64),
}

impl Frame {
    fn new(function: &Function, x8: VarId, sp: VarId) -> Self {
        let offset =
            |value: ValueId| entry_stack_offset(function, value, sp).filter(|&offset| offset < 0);
        let mut blocks: Vec<FrameBlock> = Vec::new();
        blocks.resize_with(function.blocks.len(), FrameBlock::default);
        let mut saved = BTreeSet::new();
        for (index, block) in function.blocks.iter().enumerate() {
            let mut uses = Vec::new();
            let phis = block.phis.iter().map(|&id| (0, id));
            let body = block.body.iter().enumerate().map(|(at, &id)| (at + 1, id));
            for (place, id) in phis.chain(body) {
                // One address computed from another is no use of it.
                if offset(id).is_some() {
                    continue;
                }
                if let Some((address, bytes)) = function.memory_read(id, true) {
                    if let Some(start) = offset(address) {
                        uses.push((place, Use::Loads(start, start.saturating_add(bytes))));
                    }
                    continue;
                }
                let mut add = |value: ValueId, found: fn(i64) -> Use| {
                    uses.extend(offset(value).map(|offset| (place, found(offset))));
                };
                match &function.value(id).op {
                    Op::Store { addr, v, .. } => {
                        if saves(function, *v) {
                            saved.extend(offset(*addr));
                        }
                        add(*v, Use::LetsGo);
                    }
                    Op::Call(site) => each_passed(site, x8, sp, add),
                    op => op.for_each_operand(|value| add(value, Use::LetsGo)),
                }
            }
            let mut end = |value: ValueId, found: fn(i64) -> Use| {
                uses.extend(offset(value).map(|offset| (usize::MAX, found(offset))));
            };
            match &block.term {
                Terminator::TailCall { site, .. } => each_passed(site, x8, sp, end),
                term => term.for_each_operand(|value| end(value, Use::LetsGo)),
            }
            blocks[index].uses = uses;
            for next in block.term.successors() {
                let next = next as usize;
                if next < blocks.len() {
                    blocks[index].next.push(next);
                    blocks[next].previous.push(index);
                }
            }
        }
        Self { blocks, saved }
    }

    /// Whether the object at `offset`, whose address the call at position
    /// `at` of `block` gets, is read behind that call: on some path, round a
    /// loop as well, a load overlaps it, or an address in it goes elsewhere.
    /// A store in front of the read does not count against it, since it may
    /// cover a part only. An address in X8 at a later call, or at this one when
    /// a loop comes back to it, is no read: the object is written again there.
    ///
    /// The size of the object is not known. It is taken to end at the next
    /// address above that the function saves a register at or has let go of
    /// on a path to this call, and otherwise at the stack pointer of the
    /// entry. An address that is let go of only behind the call may be a part
    /// of the object or another one, and counts as a part.
    fn read_behind(&self, block: usize, at: usize, offset: i64, left: &mut usize) -> bool {
        let call = (block, at + 1);
        let mut end = self
            .saved
            .range(offset.saturating_add(1)..)
            .next()
            .map_or(0, |&saved| saved);
        let spent = self.any(call, false, left, |found| {
            if let Use::LetsGo(start) | Use::Names(start) = found
                && start > offset
            {
                end = end.min(start);
            }
            false
        });
        spent
            || self.any(call, true, left, |found| match found {
                Use::Loads(from, to) => from < end && to > offset,
                Use::LetsGo(address) => (offset..end).contains(&address),
                Use::Names(_) => false,
            })
    }

    /// Whether `is` holds for a use on some path behind the call at a place
    /// of a block, or in front of it with the call's own; and in any case
    /// once no steps are `left`.
    fn any(
        &self,
        (block, call): (usize, usize),
        behind: bool,
        left: &mut usize,
        mut is: impl FnMut(Use) -> bool,
    ) -> bool {
        let mut seen = BTreeSet::new();
        // The call's own block is cut at the call, and looked at whole when a
        // loop leads back to it.
        let mut waiting = vec![(block, true)];
        while let Some((block, cut)) = waiting.pop() {
            let block = &self.blocks[block];
            *left = left.saturating_sub(block.uses.len() + 1);
            if *left == 0 {
                return true;
            }
            for &(place, found) in &block.uses {
                if (!cut || (place > call) == behind) && is(found) {
                    return true;
                }
            }
            let next = if behind { &block.next } else { &block.previous };
            for &next in next {
                if seen.insert(next) {
                    waiting.push((next, false));
                }
            }
        }
        false
    }
}

/// What a call does with each register it gets, but for the stack pointer.
fn each_passed(
    site: &CallSite,
    x8: VarId,
    sp: VarId,
    mut visit: impl FnMut(ValueId, fn(i64) -> Use),
) {
    if let Target::Indirect { value } = site.target {
        visit(value, Use::LetsGo);
    }
    for arg in &site.args {
        if arg.loc == ArgLoc::Register(x8) {
            visit(arg.value, Use::Names);
        } else if arg.loc != ArgLoc::Register(sp) {
            visit(arg.value, Use::LetsGo);
        }
    }
}

/// Whether a stored value is what a register that belongs to the caller held
/// at the entry, or its low part (D8 of V8).
fn saves(function: &Function, value: ValueId) -> bool {
    match function.value(value).op {
        Op::LiveIn(var) => is_saved(function, var),
        Op::Extract { lo: 0, v } => {
            matches!(function.value(v).op, Op::LiveIn(var) if is_saved(function, var))
        }
        _ => false,
    }
}

/// Whether AAPCS64 has a callee give the register back as it was, so that a
/// store of its entry value saves it.
fn is_saved(function: &Function, var: VarId) -> bool {
    let name = function.var_name(var);
    name.strip_prefix('x')
        .and_then(|number| number.parse::<u8>().ok())
        .is_some_and(|number| (19..=30).contains(&number))
        || name
            .strip_prefix('v')
            .and_then(|number| number.parse::<u8>().ok())
            .is_some_and(|number| (8..=15).contains(&number))
}

/// The reason of an issue of `kind`, one of [`KINDS`], for the call at
/// `address`, whose X8 the text cannot show. It begins with the text of the
/// kind (`listing::issue_reason`, [`is_reason`]).
pub(crate) fn reason(
    function: &Function,
    table: &CallTable,
    kind: IssueKind,
    address: Option<u64>,
) -> String {
    if kind == IssueKind::CalleeInputUnknown {
        unknown_input(function, table, address)
    } else {
        hidden_address(table, address)
    }
}

/// The kind with the registers and the name of the callee.
fn unknown_input(function: &Function, table: &CallTable, address: Option<u64>) -> String {
    let kind = super::listing::issue_reason(IssueKind::CalleeInputUnknown);
    let call = table.calls.iter().find(|call| {
        let instruction = function.insns.get(call.instruction as usize);
        instruction.map(|instruction| instruction.address) == address
    });
    let name = call.and_then(|call| match (&call.name, call.target) {
        (Some(name), _) => Some(name.chars().take(MAX_NAME).collect()),
        (None, target) => target.map(|target| format!("sub_{target:x}")),
    });
    let mut registers = Vec::new();
    let addresses = table.result_addresses.as_ref();
    let unknown = |at: u64| addresses.is_some_and(|found| found.unknown.contains(&at));
    if address.is_some_and(unknown) {
        registers.push(REGISTER);
    }
    let unknown = table.entry_registers.unknown.iter();
    let of_call = unknown.filter(|(at, _)| Some(*at) == address);
    registers.extend(of_call.flat_map(|(_, registers)| registers));
    registers.extend(call.and_then(|call| call.register_unmet));
    let registers = registers.join(", ");
    let fragments = &table.entry_registers.fragments;
    let fragment = address.and_then(|at| fragments.get(&at));
    let behind = fragment.map_or_else(String::new, |fragment| {
        let fragment: String = fragment.chars().take(MAX_NAME).collect();
        format!(", behind {fragment}")
    });
    match name {
        Some(name) if !registers.is_empty() => {
            format!("{kind}: {registers} for {name}{behind}")
        }
        _ if !registers.is_empty() => format!("{kind}: {registers}"),
        _ => kind.to_owned(),
    }
}

/// The kind with the slots, if they are all known, and with what is known of
/// the callee.
fn hidden_address(table: &CallTable, address: Option<u64>) -> String {
    let kind = super::listing::issue_reason(IssueKind::ResultAddressNotShown);
    let found = table.result_addresses.iter();
    let mut passed = found.flat_map(|found| &found.passed);
    let Some(passed) = passed.find(|passed| Some(passed.address) == address) else {
        return kind.to_owned();
    };
    let mut slots: Vec<String> = passed
        .slots
        .iter()
        .take(MAX_NAMED)
        .map(|&(offset, _)| format!("sp - 0x{:x}", offset.unsigned_abs()))
        .collect();
    if passed.slots.len() > MAX_NAMED {
        slots.push(format!("{} more", passed.slots.len() - MAX_NAMED));
    }
    let callee = if passed.read {
        "the callee reads x8"
    } else {
        "inferred: the callee is not known, and x8 is set for the call"
    };
    if !passed.all {
        return format!("{kind} ({callee})");
    }
    format!("{kind}: {} ({callee})", slots.join(" or "))
}

/// Whether an unknown's text is a [`reason`].
pub(crate) fn is_reason(text: &str) -> bool {
    KINDS
        .iter()
        .any(|&kind| text.starts_with(super::listing::issue_reason(kind)))
}

#[cfg(test)]
#[path = "result_addresses_tests.rs"]
mod tests;
