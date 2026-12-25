//! The second integer result register after a call: the callee's result, or
//! the caller's own value.
//!
//! A 32-bit ARM function returns a 64-bit integer in R0 and R1 (AAPCS32,
//! "Result Return"), and `call_results` names a read of R1 after a call as
//! the second half of that result. Every call gives R1 up under the
//! convention, but a compiler that has seen the body of the callee knows
//! whether it writes R1 (GCC's `-fipa-ra`, on at `-O2`) and keeps a value of
//! the caller there over the call: in zlib, `inflateResetKeep` calls
//! `inflateStateCheck` and goes on with its own parameter. The read then
//! printed as a result the callee does not have, and the parameter was
//! missing from the signature.
//!
//! So the callee's code decides ([`resolve`]):
//!
//! - Its whole code is known and nothing in it, or in what it calls, writes
//!   the register: the caller's value is still there ([`keep`]).
//! - Something writes it, or a call leaves the image or goes through a
//!   pointer (`bx` to a register is such a call at the end of a function): no
//!   compiler can count on the register, and a read of it after the call is a
//!   read of a result, named as before. Code written by hand can break the
//!   convention; that is not seen.
//! - Neither is known, because a body has an unresolved jump, a system call,
//!   an instruction that is not modeled or exceeds the bounds here: the text
//!   is the same as before, and the function is partial
//!   (`IssueKind::SecondResultNotProven`).
//!
//! A call bound to an import whose declaration returns nothing, a pointer or
//! at most 32 bits returns no second half: the value read is unknown, and the
//! function is partial.
//!
//! A function is its address and its instruction set ([`ArmEntry`]). A stripped
//! file does not say which set the code at an address is in, but the call
//! does: `BL` and a branch stay in the set of the caller, `BLX` with an
//! address changes it. Where a symbol of the file says otherwise than the
//! call, the callee is not known.
//!
//! The answer is a function of the image and of that start alone: the bodies
//! are visited breadth first from the callee, each body's calls in address
//! order, and members of a call cycle are bodies like any other.
//!
//! The same question says whether the callee reads what its caller left in R1
//! ([`SecondRegister::unread`]), and the list of arguments needs that
//! ([`mark_gaps`]): R1 is empty in front of an argument of 8 bytes. And it says
//! whether the callee reads what its caller left in R0
//! ([`SecondRegister::first_read`]), for `left_in_r0`, and what is in R0 behind
//! it ([`SecondRegister::first_after`]), for `arm32_float_results`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::abi::DataModel;
use super::calls::{
    ArgPlace, CallTable, Callee, CalleeSource, RecoveredArg, RecoveredCall, Source,
};
use super::confidence::Confidence;
use super::hir::{Function, Op, ValueId};
use super::origin::InsnIx;
use crate::arm32::{self, ArmMode};
use crate::ir::{
    CallConvention, ControlTarget, Effect, FunctionIr, InstructionIr, LiftStatus, Location,
    RegisterSlice, Value,
};
use crate::ssa::{Read, Variable};

/// Bodies one answer looks at, the callee's included.
const MAX_BODIES: usize = 64;

/// A function's address and the instruction set its code is in.
pub(crate) type ArmEntry = (u64, ArmMode);

/// What a callee does with the second integer result register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecondRegister {
    pub after: AfterCall,
    /// The callee's code is known not to read what its caller left in the
    /// register ([`passes_to`], [`resolve_unread`]). `false` says nothing.
    pub unread: bool,
    /// The callee's code is seen to read what its caller left in the first one,
    /// R0 ([`on_first`], [`resolve_first`]). `false` says nothing.
    pub first_read: bool,
    /// What `after` says of the second register, of R0. Only asked under the
    /// hard-float convention, where a callee can have its result in D0.
    pub first_after: AfterCall,
}

/// What a callee's code leaves in a register.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AfterCall {
    /// Nothing the callee runs writes it.
    Kept,
    /// The callee writes it, or calls code the image does not hold.
    GivenUp,
    /// The callee's code is not known completely.
    #[default]
    Unsettled,
}

impl AfterCall {
    pub(super) const fn code(self) -> u8 {
        match self {
            Self::Unsettled => 0,
            Self::Kept => 1,
            Self::GivenUp => 2,
        }
    }

    pub(super) const fn of_code(code: u8) -> Option<Self> {
        Some(match code {
            0 => Self::Unsettled,
            1 => Self::Kept,
            2 => Self::GivenUp,
            _ => return None,
        })
    }
}

impl SecondRegister {
    const UNREAD: u8 = 3;
    const FIRST_READ: u8 = 6;
    /// The codes for one [`Self::first_after`].
    const CODES: u8 = 12;

    /// The answer in a record of callee answers. 1 to 3 were answers for an
    /// address without its instruction set, which no release wrote, and are
    /// none here.
    pub(crate) fn code(self) -> u8 {
        let after = match self.after {
            AfterCall::Kept => 4,
            AfterCall::GivenUp => 5,
            AfterCall::Unsettled => 6,
        };
        let unread = if self.unread { Self::UNREAD } else { 0 };
        after
            + unread
            + if self.first_read { Self::FIRST_READ } else { 0 }
            + self.first_after.code() * Self::CODES
    }

    pub(crate) fn from_code(code: u8) -> Option<Self> {
        let code = code.checked_sub(4)?;
        let first_after = AfterCall::of_code(code / Self::CODES)?;
        let code = 4 + code % Self::CODES;
        let first_read = code > 9;
        let code = if first_read {
            code - Self::FIRST_READ
        } else {
            code
        };
        let unread = code > 6;
        let after = match if unread { code - Self::UNREAD } else { code } {
            4 => AfterCall::Kept,
            5 => AfterCall::GivenUp,
            6 => AfterCall::Unsettled,
            _ => return None,
        };
        Some(Self {
            after,
            unread,
            first_read,
            first_after,
        })
    }
}

/// The second integer result register of the 32-bit ARM conventions, the
/// only ones whose callees are asked about it.
pub(crate) const REGISTER: &str = "arm_r1";

/// The first one, which is the first argument register as well.
pub(crate) const FIRST: &str = "arm_r0";

/// Whether the callee's code is asked about [`REGISTER`] under `convention`.
pub(crate) fn asked(convention: CallConvention) -> bool {
    matches!(
        convention,
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp
    )
}

/// One body on its own, with all answers.
#[derive(Debug, Clone)]
pub(crate) struct Own {
    pub code: OwnCode,
    /// The same of R0.
    pub first: OwnCode,
    /// Where the body leaves unread what its caller put in the register: the
    /// functions it may go on to with that value still in place. `None` where
    /// it reads the value, or may ([`passes_to`]).
    pub passes_to: Option<Vec<ArmEntry>>,
    pub on_first: OnFirst,
}

/// What a body does with what its caller put in R0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OnFirst {
    Reads,
    /// It is not seen to read it. The functions it may go on to with that value
    /// still in place.
    GoesOn(Vec<ArmEntry>),
}

impl From<OwnCode> for Own {
    /// A start known as a whole: a linker's stub, which reads nothing and goes
    /// on to its target, or one of which nothing is known.
    fn from(code: OwnCode) -> Self {
        let passes_to = match &code {
            OwnCode::Hands(next) => Some(next.clone()),
            OwnCode::GivenUp | OwnCode::Unsettled => None,
        };
        Self {
            first: code.clone(),
            code,
            on_first: OnFirst::GoesOn(passes_to.clone().unwrap_or_default()),
            passes_to,
        }
    }
}

/// What one body leaves in a register, on its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnCode {
    GivenUp,
    Unsettled,
    /// Neither: the functions it calls or jumps to decide, in address order.
    Hands(Vec<ArmEntry>),
}

/// The answer for `entry`, from the bodies it reaches.
pub(crate) fn resolve(entry: ArmEntry, mut body: impl FnMut(ArmEntry) -> OwnCode) -> AfterCall {
    let mut seen = BTreeSet::from([entry]);
    let mut waiting = VecDeque::from([entry]);
    let mut settled = true;
    while let Some(start) = waiting.pop_front() {
        match body(start) {
            OwnCode::GivenUp => return AfterCall::GivenUp,
            OwnCode::Unsettled => settled = false,
            OwnCode::Hands(callees) => {
                for callee in callees {
                    if !seen.contains(&callee) && seen.len() == MAX_BODIES {
                        settled = false;
                    } else if seen.insert(callee) {
                        waiting.push_back(callee);
                    }
                }
            }
        }
    }
    if settled {
        AfterCall::Kept
    } else {
        AfterCall::Unsettled
    }
}

/// Whether the function at `entry` leaves unread what its caller put in the
/// register: it does so itself, and so does every function it goes on to with
/// the value in place. `body` is [`Own::passes_to`]. Not known past
/// [`MAX_BODIES`].
pub(crate) fn resolve_unread(
    entry: ArmEntry,
    mut body: impl FnMut(ArmEntry) -> Option<Vec<ArmEntry>>,
) -> bool {
    let mut seen = BTreeSet::from([entry]);
    let mut waiting = vec![entry];
    while let Some(start) = waiting.pop() {
        let Some(next) = body(start) else {
            return false;
        };
        for start in next {
            if seen.insert(start) {
                waiting.push(start);
            }
        }
        if seen.len() > MAX_BODIES {
            return false;
        }
    }
    true
}

/// Whether the function at `entry` is seen to read what its caller put in R0: it
/// does so itself, or a function it goes on to with the value in place. `body`
/// is [`Own::on_first`]. At most [`MAX_BODIES`] are looked at.
pub(crate) fn resolve_first(entry: ArmEntry, mut body: impl FnMut(ArmEntry) -> OnFirst) -> bool {
    let mut seen = BTreeSet::from([entry]);
    let mut waiting = vec![entry];
    while let Some(start) = waiting.pop() {
        let OnFirst::GoesOn(next) = body(start) else {
            return true;
        };
        for start in next {
            if seen.len() < MAX_BODIES && seen.insert(start) {
                waiting.push(start);
            }
        }
    }
    false
}

/// Where a direct call or branch leads: to `address`, which its effect names,
/// in the instruction set the instruction itself says. `None` where the bytes
/// are no such transfer to that address.
pub(crate) fn leads_to(
    instruction: &InstructionIr,
    mode: ArmMode,
    address: u64,
) -> Option<ArmEntry> {
    let mut bytes = [0; 4];
    let length = crate::ir::decode_hex_into(&instruction.bytes, &mut bytes)?;
    let (target, mode, _) = arm32::direct(mode, bytes.get(..length)?, instruction.address)?;
    (target == address).then_some((target, mode))
}

/// What the lifted body `ir`, code in `mode`, does with `register`, which is
/// [`REGISTER`] or [`FIRST`]. `whole` says that its graph is complete, and
/// `stub` what a linker's stub does that begins at an address, where one does.
/// Most bodies write the register early, and nothing is collected for those.
pub(crate) fn own_code(
    ir: &FunctionIr,
    register: &str,
    whole: bool,
    mode: ArmMode,
    stub: impl Fn(u64) -> Option<OwnCode>,
) -> OwnCode {
    if leaves_through_its_own_word(ir) {
        return OwnCode::Unsettled;
    }
    let mut callees = Vec::new();
    let mut targets = Vec::new();
    let mut stubs = Vec::new();
    let mut settled = whole;
    for block in &ir.blocks {
        // A stub is known as a whole, and how it jumps need not be.
        let leaves = block.successors.is_empty();
        if let Some(code) = leaves.then(|| stub(block.start)).flatten() {
            match code {
                OwnCode::Hands(next) => stubs.extend(next),
                _ => settled = false,
            }
            continue;
        }
        for instruction in &block.instructions {
            let mut call = false;
            for effect in &instruction.effects {
                match effect {
                    Effect::AbiCall { target, .. } => {
                        call = true;
                        match target {
                            ControlTarget::Direct { address } => {
                                callees.push((instruction, *address))
                            }
                            ControlTarget::Indirect { .. } => return OwnCode::GivenUp,
                        }
                    }
                    Effect::Branch {
                        target: ControlTarget::Direct { address },
                        ..
                    }
                    | Effect::Arm32Branch {
                        target: address, ..
                    } => targets.push((instruction, *address)),
                    // A graph with such a jump is complete where the jump is known
                    // to leave the function, and `bx` leads to a function: a call
                    // through a pointer. Any other may be a table and go on in a
                    // part of the function the graph does not hold.
                    Effect::Branch {
                        target: ControlTarget::Indirect { .. },
                        ..
                    } if block.successors.is_empty() => {
                        if whole || is_bx(instruction) {
                            return OwnCode::GivenUp;
                        }
                        settled = false;
                    }
                    _ => {}
                }
            }
            match access(instruction, ir.schema_version, register) {
                Some(access) if access.writes => return OwnCode::GivenUp,
                Some(_) => {}
                None => settled = false,
            }
            settled &= call || instruction.status == LiftStatus::Exact;
        }
    }
    if !settled {
        return OwnCode::Unsettled;
    }
    if !targets.is_empty() {
        let starts: BTreeSet<u64> = ir.blocks.iter().map(|block| block.start).collect();
        callees.extend(
            targets
                .into_iter()
                .filter(|(_, target)| !starts.contains(target)),
        );
    }
    let callees: Option<Vec<ArmEntry>> = callees
        .into_iter()
        .map(|(instruction, address)| leads_to(instruction, mode, address))
        .collect();
    let Some(mut callees) = callees else {
        return OwnCode::Unsettled;
    };
    callees.append(&mut stubs);
    callees.sort_unstable();
    callees.dedup();
    callees.shrink_to_fit();
    OwnCode::Hands(callees)
}

/// The functions the lifted body `ir` may go on to with its caller's value
/// still in [`REGISTER`], where it does not read that value itself; the
/// arguments are those of [`own_code`].
///
/// "Does not read" is a statement about every way from the entry: an
/// instruction writes the register before one reads it, or the function
/// returns or jumps to another function with the value still in place. A
/// return is no read, as in `callee_reads::body_reads`.
///
/// `None`, so that nothing is known, where such a way comes to an instruction
/// that reads the register, that is not modeled, or whose way on is not known,
/// and where it comes to a call: the value may be an argument of that call, and
/// may be read behind it if the callee keeps it. What a body does once it has
/// written the register is of no interest, so one with instructions that are
/// not modeled can have an answer.
pub(crate) fn passes_to(
    ir: &FunctionIr,
    whole: bool,
    mode: ArmMode,
    stub: impl Fn(u64) -> Option<OwnCode>,
) -> Option<Vec<ArmEntry>> {
    if leaves_through_its_own_word(ir) {
        return None;
    }
    let blocks = ir.blocks.iter().enumerate();
    let starts: BTreeMap<u64, usize> = blocks.map(|(index, block)| (block.start, index)).collect();
    let mut seen = vec![false; ir.blocks.len()];
    let mut waiting = vec![*starts.get(&ir.entry)?];
    let mut next = Vec::new();
    'blocks: while let Some(index) = waiting.pop() {
        if std::mem::replace(&mut seen[index], true) {
            continue;
        }
        let block = &ir.blocks[index];
        let leaves = block.successors.is_empty();
        if let Some(code) = leaves.then(|| stub(block.start)).flatten() {
            let OwnCode::Hands(targets) = code else {
                return None;
            };
            next.extend(targets);
            continue;
        }
        for instruction in &block.instructions {
            let access = access(instruction, ir.schema_version, REGISTER)?;
            if access.reads || !access.known || instruction.status != LiftStatus::Exact {
                return None;
            }
            if access.writes {
                continue 'blocks;
            }
            for effect in &instruction.effects {
                match effect {
                    Effect::AbiCall { .. } => return None,
                    Effect::Branch {
                        target: ControlTarget::Direct { address },
                        ..
                    }
                    | Effect::Arm32Branch {
                        target: address, ..
                    } if !starts.contains_key(address) => {
                        next.push(leads_to(instruction, mode, *address)?);
                    }
                    Effect::Branch {
                        target: ControlTarget::Indirect { .. },
                        ..
                    } if leaves => return None,
                    _ => {}
                }
            }
        }
        // Where the graph is not complete, a block may end because nothing is
        // known of what follows.
        if leaves && !whole {
            return None;
        }
        for successor in &block.successors {
            waiting.push(*starts.get(successor)?);
        }
    }
    next.sort_unstable();
    next.dedup();
    Some(next)
}

/// What the lifted body `ir`, code in `mode`, does with what its caller put in
/// R0. `stub` is that of [`own_code`].
///
/// This is evidence of a read and no proof that there is none: an instruction
/// that is not modeled is passed over, and what a call does with the value is
/// `callee_reads::argument_reads`' to say.
pub(crate) fn on_first(
    ir: &FunctionIr,
    mode: ArmMode,
    stub: impl Fn(u64) -> Option<OwnCode>,
) -> OnFirst {
    let blocks = ir.blocks.iter().enumerate();
    let starts: BTreeMap<u64, usize> = blocks.map(|(index, block)| (block.start, index)).collect();
    let mut seen = vec![false; ir.blocks.len()];
    let mut waiting: Vec<usize> = starts.get(&ir.entry).copied().into_iter().collect();
    let mut next = Vec::new();
    'blocks: while let Some(index) = waiting.pop() {
        if std::mem::replace(&mut seen[index], true) {
            continue;
        }
        let block = &ir.blocks[index];
        let leaves = block.successors.is_empty();
        if let Some(code) = leaves.then(|| stub(block.start)).flatten() {
            if let OwnCode::Hands(targets) = code {
                next.extend(targets);
            }
            continue;
        }
        for instruction in &block.instructions {
            let access = touched(instruction, ir.schema_version, FIRST);
            if access.reads {
                return OnFirst::Reads;
            }
            if access.writes {
                continue 'blocks;
            }
            for effect in &instruction.effects {
                match effect {
                    Effect::AbiCall { .. } | Effect::Call { .. } => continue 'blocks,
                    Effect::Branch {
                        target: ControlTarget::Direct { address },
                        ..
                    }
                    | Effect::Arm32Branch {
                        target: address, ..
                    } if !starts.contains_key(address) => {
                        next.extend(leads_to(instruction, mode, *address));
                    }
                    _ => {}
                }
            }
        }
        let on = block.successors.iter();
        waiting.extend(on.filter_map(|successor| starts.get(successor)).copied());
    }
    next.sort_unstable();
    next.dedup();
    OnFirst::GoesOn(next)
}

/// Whether a body is `push {r0, r1}; ...; pop {r0, pc}` in Thumb code: the
/// `pop` does not return but goes on at the word the body put in the place of
/// R1. LLD writes such stubs for v6-M (`arm32::veneer` reads the one with a
/// constant).
fn leaves_through_its_own_word(ir: &FunctionIr) -> bool {
    let [block] = ir.blocks.as_slice() else {
        return false;
    };
    let bytes = |instruction: Option<&InstructionIr>| instruction.map(|one| one.bytes.to_string());
    bytes(block.instructions.first()).as_deref() == Some("03b4")
        && bytes(block.instructions.last()).as_deref() == Some("01bd")
}

/// Whether an instruction is `bx` of a register other than PC. Compilers use
/// it to call and to return; a table is reached by a write of PC (`tbb`,
/// `ldr pc`, `mov pc`).
fn is_bx(instruction: &InstructionIr) -> bool {
    let bytes = &*instruction.bytes;
    let byte = |index: usize| {
        bytes
            .get(2 * index..2 * index + 2)
            .and_then(|text| u8::from_str_radix(text, 16).ok())
    };
    match (bytes.len(), byte(0), byte(1), byte(2), byte(3)) {
        (4, Some(low), Some(0x47), ..) => low & 0x87 == 0 && low != 0x78,
        (8, Some(low), Some(0xff), Some(0x2f), Some(high)) => {
            low & 0xf0 == 0x10 && low != 0x1f && high & 0x0f == 1
        }
        _ => false,
    }
}

pub(super) struct Access {
    reads: bool,
    pub(super) writes: bool,
    /// Every effect said what it does. Without it an instruction that is
    /// known to write the register may read it as well.
    known: bool,
}

/// Whether an instruction reads and writes `register`; `None` when an effect
/// does not say. What a call does is not counted.
pub(super) fn access(instruction: &InstructionIr, schema: u32, register: &str) -> Option<Access> {
    let access = touched(instruction, schema, register);
    // A write that was seen counts whatever else the instruction does.
    (access.known || access.writes).then_some(access)
}

/// Whether an instruction is seen to read and to write `register`.
fn touched(instruction: &InstructionIr, schema: u32, register: &str) -> Access {
    let named = |variable: &Variable| matches!(variable, Variable::Register { root: name } if name == register);
    let mut access = Access {
        reads: false,
        writes: false,
        known: true,
    };
    for effect in &instruction.effects {
        match effect {
            Effect::AbiCall { .. } => continue,
            Effect::BoundedOpaque { registers, .. } => {
                access.writes |= registers.iter().any(|name| &**name == register);
                access.known = false;
                continue;
            }
            Effect::Opaque { .. } | Effect::Call { .. } => {
                access.known = false;
                continue;
            }
            _ => {}
        }
        let is = |read: &Read<'_>| match read {
            Read::Root(name) => *name == register,
            Read::Variable(variable) => named(variable),
        };
        let (mut reads, mut writes) = (false, false);
        // Nearly every effect is answered here, without a set of names.
        let simple = crate::ssa::simple_effect_variables(
            effect,
            schema,
            &mut |read| reads |= is(&read),
            &mut |write| writes |= is(&write),
        );
        let told = match simple {
            Some(told) => told,
            None => match crate::ssa::effect_variables(effect, schema) {
                Some((read, written)) => {
                    reads = read.iter().any(named);
                    writes = written.iter().any(named);
                    true
                }
                None => crate::ssa::native_arm_effect_variables(
                    effect,
                    &mut |read| reads |= is(&read),
                    &mut |write| writes |= is(&write),
                )
                .is_some(),
            },
        };
        // What was passed before a walk gave up belongs to no answer.
        access.reads |= told && reads;
        access.writes |= told && writes;
        access.known &= told;
    }
    access
}

/// What one instruction does with the register, where it does anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    Reads,
    /// A call that was not asked about.
    Calls,
    /// A call known to leave the register alone.
    Keeps,
    /// It writes the register, or may.
    Writes,
}

/// The instructions of a block that do anything with the register, by
/// position.
type Steps = Vec<(usize, Step)>;

fn steps(ir: &FunctionIr, block: usize) -> Steps {
    let instructions = ir.blocks[block].instructions.iter().enumerate();
    instructions
        .filter_map(|(position, instruction)| {
            let access = access(instruction, ir.schema_version, REGISTER);
            let mut effects = instruction.effects.iter();
            let step = if access.as_ref().is_some_and(|access| access.reads) {
                Step::Reads
            } else if effects.any(|effect| matches!(effect, Effect::AbiCall { .. })) {
                Step::Calls
            } else if access.is_none_or(|access| access.writes) {
                Step::Writes
            } else {
                return None;
            };
            Some((position, step))
        })
        .collect()
}

/// Find the calls after which the register is read: from the reads back to
/// what comes before them. `keeps` is asked about such a call once, by block
/// and position, and says whether the callee leaves the register alone; then
/// what is read behind the call is read behind the ones in front as well.
/// Every other call, and a write, ends the way back.
///
/// `edges` are the pairs of a block and one it goes on to, sorted by the
/// second. A block is walked again only when something behind it turns out to
/// read the register, so twice at most. Returns the number of steps walked.
fn ask_from_reads(
    blocks: &mut [Steps],
    edges: &[(usize, usize)],
    mut keeps: impl FnMut(usize, usize) -> bool,
) -> usize {
    let mut walked = 0;
    // Whether the register is read behind a block, and in front of it.
    let mut behind = vec![false; blocks.len()];
    let mut before = vec![false; blocks.len()];
    let mut queued = vec![true; blocks.len()];
    // The last block first.
    let mut waiting: Vec<usize> = (0..blocks.len()).collect();
    while let Some(block) = waiting.pop() {
        queued[block] = false;
        let mut read = behind[block];
        for (position, step) in blocks[block].iter_mut().rev() {
            walked += 1;
            if *step == Step::Calls && read {
                *step = if keeps(block, *position) {
                    Step::Keeps
                } else {
                    Step::Writes
                };
            }
            read = match step {
                Step::Reads => true,
                Step::Keeps => read,
                Step::Calls | Step::Writes => false,
            };
        }
        if !read || std::mem::replace(&mut before[block], true) {
            continue;
        }
        let first = edges.partition_point(|&(_, to)| to < block);
        for &(from, _) in edges[first..].iter().take_while(|&&(_, to)| to == block) {
            if !std::mem::replace(&mut behind[from], true)
                && !std::mem::replace(&mut queued[from], true)
            {
                waiting.push(from);
            }
        }
    }
    walked
}

/// What the calls of a function whose second result register something reads
/// leave there, by the address of the call.
#[derive(Debug, Clone, Default)]
pub(crate) struct Calls {
    /// Calls whose callee is not known completely.
    pub unsettled: Vec<u64>,
    /// Calls of an import whose declaration has no second half.
    pub undeclared: Vec<u64>,
}

/// Ask about every direct call of `ir`, code in `mode`, after which the second
/// result register is read, and give the caller's value back after the calls
/// that keep it: a write of the register with its value from before the call,
/// as `callee_effects::keep_across_calls` adds for the registers of the
/// graph's own summaries.
///
/// The question starts at a read ([`ask_from_reads`]). What only another call
/// could take is not asked: nothing shows that it does, and the value would
/// print as an argument that the callee may not have.
///
/// A call under a condition is a block of its own with a way around it in A32
/// code (`arm32_ir::predicated`), and no call but an effect that is not
/// modeled in a Thumb IT block.
pub(crate) fn keep(
    ir: &mut FunctionIr,
    mode: Option<ArmMode>,
    callees: &dyn CalleeSource,
) -> Calls {
    let mut calls = Calls::default();
    // The call must be the only effect. `callee_effects::keep_across_calls`,
    // which adds the registers a callee keeps to a call, has nothing to add
    // for ARM32 (`annotate_callee_preserves`); if it ever has, a second write
    // of R1 in one instruction would be no valid IR.
    let direct = |instruction: &InstructionIr| match instruction.effects.as_slice() {
        [
            Effect::AbiCall {
                target: ControlTarget::Direct { address },
                convention,
                ..
            },
        ] if asked(*convention) => Some((*address, *convention)),
        _ => None,
    };
    let mut instructions = ir.blocks.iter().flat_map(|block| &block.instructions);
    if !instructions.any(|instruction| direct(instruction).is_some()) {
        return calls;
    }
    let mut blocks: Vec<Steps> = (0..ir.blocks.len()).map(|block| steps(ir, block)).collect();
    ask_from_reads(&mut blocks, &edges(ir), |block, position| {
        let instruction = &ir.blocks[block].instructions[position];
        let Some((callee, convention)) = direct(instruction) else {
            return false;
        };
        if has_one_register(callees, callee) {
            calls.undeclared.push(instruction.address);
            return false;
        }
        let start = mode.and_then(|mode| leads_to(instruction, mode, callee));
        let answer = match start {
            // Without a source of code nothing is known of any callee, and the
            // text is what it was.
            Some((callee, mode)) => callees
                .second_register(callee, mode, convention)
                .map_or(AfterCall::GivenUp, |answer| answer.after),
            None => AfterCall::Unsettled,
        };
        match answer {
            AfterCall::Kept => return true,
            AfterCall::Unsettled => calls.unsettled.push(instruction.address),
            AfterCall::GivenUp => {}
        }
        false
    });
    calls.unsettled.sort_unstable();
    calls.undeclared.sort_unstable();
    let slice = RegisterSlice {
        root: REGISTER.into(),
        low_bit: 0,
        bits: 32,
    };
    let kept = blocks.iter().enumerate().flat_map(|(block, steps)| {
        let kept = steps.iter().filter(|(_, step)| *step == Step::Keeps);
        kept.map(move |&(position, _)| (block, position))
    });
    for (block, position) in kept {
        ir.blocks[block].instructions[position]
            .effects
            .push(Effect::Write {
                destination: Location::Register {
                    slice: slice.clone(),
                },
                value: Value::Read {
                    location: Box::new(Location::Register {
                        slice: slice.clone(),
                    }),
                },
                zero_extend_upper: false,
            });
    }
    calls
}

/// The edges of `ir` between its own blocks, for [`ask_from_reads`].
fn edges(ir: &FunctionIr) -> Vec<(usize, usize)> {
    let blocks = ir.blocks.iter().enumerate();
    let mut starts: Vec<(u64, usize)> = blocks.map(|(index, block)| (block.start, index)).collect();
    starts.sort_unstable();
    let index = |address: &u64| {
        let found = starts.binary_search_by_key(address, |&(start, _)| start);
        found.ok().map(|found| starts[found].1)
    };
    let mut edges = Vec::new();
    for (from, block) in ir.blocks.iter().enumerate() {
        let next = block.successors.iter().filter_map(index);
        edges.extend(next.map(|to| (from, to)));
    }
    edges.sort_unstable_by_key(|&(_, to)| to);
    edges
}

/// Mark what stands in the gap in front of an argument of 8 bytes, where the
/// callee does not read it.
///
/// AAPCS32 passes such an argument in an even register and the next: behind one
/// word in R0 it is in R2 and R3, and nothing is passed in R1. The inferred list
/// counts up to the last register the function set, so what happened to be in
/// R1 was an argument like the others, and the function's own entry value there
/// one of its parameters. In Lua, `luaH_getn` calls `luaH_getint(t, key)` with a
/// 64-bit key and with R1 as it came, or as an earlier comparison left it.
///
/// The value stays in the text, marked as one the callee may not take
/// (`Confidence::Low`, printed `/*?*/`), and makes no parameter of the function
/// ([`RecoveredCall::marked`](super::calls::RecoveredCall::marked)), whatever
/// value it is.
///
/// The callee's code has to be known not to read R1
/// ([`SecondRegister::unread`]; [`passes_to`] says what counts). Where it goes on
/// to code that is not known, it is enough that it uses R2 and R3 and shows no
/// use of R1. If all it calls leaves R1 alone, and R1 is still not unread, it
/// reads it. A callee without code in the image is not known, and there the list
/// stays as it was. A list that a declaration counted has no
/// gap: such a declaration puts one parameter in each register
/// (`callees::convert`).
///
/// Only R1 is looked at. Behind three words an argument of 8 bytes is on the
/// stack and R3 is the gap, and a call through a register has its own rule
/// (`calls::called_through`).
pub(crate) fn mark_gaps(
    ir: &FunctionIr,
    mode: ArmMode,
    function: &Function,
    calls: &mut CallTable,
    callees: &dyn CalleeSource,
) {
    for call in &mut calls.calls {
        let inferred = matches!(call.arity, Source::Heuristic | Source::Summary);
        let [_, gap, low, high, ..] = &call.args[..] else {
            continue;
        };
        let holds = |arg: &RecoveredArg, name: &str| matches!(arg.place, ArgPlace::Register(var) if arg.float.is_none() && function.var_is(var, name));
        if !inferred || !holds(gap, REGISTER) || !holds(low, "arm_r2") || !holds(high, "arm_r3") {
            continue;
        }
        let Some(answer) = of_call(ir, mode, function, call, callees) else {
            continue;
        };
        let empty =
            |(address, convention)| super::calls::arm::leaves_a_gap(callees, address, convention);
        if answer.unread
            || answer.after != AfterCall::Kept
                && call.target.zip(call.convention).is_some_and(empty)
        {
            let gap = &mut call.args[1];
            gap.value = received(function, gap).unwrap_or(gap.value);
            gap.confidence = Confidence::Low;
            call.marked = true;
        }
    }
}

/// What the code of the function that `call` names does with the registers. The
/// call's own instruction says where it is and in which instruction set.
pub(super) fn of_call(
    ir: &FunctionIr,
    mode: ArmMode,
    function: &Function,
    call: &RecoveredCall,
    callees: &dyn CalleeSource,
) -> Option<SecondRegister> {
    let called = (call.instruction, call.target?, call.convention?);
    at_instruction(ir, mode, function, called, callees)
}

/// The same for a call at an instruction, of the function at an address, under
/// a convention.
pub(super) fn at_instruction(
    ir: &FunctionIr,
    mode: ArmMode,
    function: &Function,
    (at, target, convention): (InsnIx, u64, CallConvention),
    callees: &dyn CalleeSource,
) -> Option<SecondRegister> {
    if !asked(convention) {
        return None;
    }
    let insn = function.insns.get(at as usize)?;
    let block = ir.blocks.get(insn.ir_block as usize)?;
    let instruction = block.instructions.get(insn.ir_index as usize)?;
    let (callee, mode) = leads_to(instruction, mode, target)?;
    callees.second_register(callee, mode, convention)
}

/// The entry value of the register `arg` is in, where that reaches the call on
/// some path. A name for the join of it and another value would stand for one
/// the function may never have received: the text names the register.
fn received(function: &Function, arg: &RecoveredArg) -> Option<ValueId> {
    /// Values looked at.
    const MOST: usize = 64;
    let ArgPlace::Register(register) = arg.place else {
        return None;
    };
    let mut seen = Vec::new();
    let mut work = vec![arg.value];
    while let Some(id) = work.pop() {
        if seen.contains(&id) || seen.len() == MOST {
            continue;
        }
        seen.push(id);
        match &function.value(id).op {
            Op::LiveIn(entry) if *entry == register => return Some(id),
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            Op::Select { t, f, .. } => work.extend([*t, *f]),
            _ => {}
        }
    }
    None
}

/// Whether the function at `address` is bound to a declaration whose result
/// takes one register at most.
fn has_one_register(callees: &dyn CalleeSource, address: u64) -> bool {
    let callee = Callee::Address(address);
    if callees.returns_void(&callee) {
        return true;
    }
    let Some(row) = callees
        .prototype(&callee)
        .and_then(|prototype| super::protos::by_row_id(super::protos::RowId(prototype.row)))
    else {
        return false;
    };
    let result = row.return_type();
    result.is_void()
        || result.is_pointer_like()
        || result.size(DataModel::Ilp32).is_some_and(|size| size <= 4)
}

#[cfg(test)]
#[path = "second_registers_tests.rs"]
mod tests;
