//! Registers a function leaves changed for its caller, although its calling
//! convention preserves them or passes nothing in them.
//!
//! The other end of [`entry_registers`](super::entry_registers). A run of
//! instructions that a compiler moved out of several functions sets registers
//! that the code behind the call goes on with (`mov x19, x0; ldr x8, [x20];
//! cmp x8, x9; ret`). The convention says that the callee keeps X19, so the
//! text of the caller went on with what the register held before the call.
//! The text of the part itself was `void f() {}`, because none of the
//! registers is one of a result.
//!
//! Two kinds are told apart:
//!
//! - **Registers the convention preserves.** Every function gives them back as
//!   it got them, so any other value in one at a return is for the caller. A
//!   function that saves one in its frame means to give it back: where it does
//!   not, the path goes on behind a call that never returns. That holds as
//!   well where the function calls its prologue, a part that makes the frame
//!   and saves the registers in it ([`BodyLeft::saves`]). On Windows x64 the
//!   four words that the caller leaves free above the return address belong to
//!   the frame ([`is_own_frame`]). A load is taken for
//!   another value only in a register that the function stores nowhere, and
//!   only from memory that is not its own frame.
//! - **Registers no caller expects anything in, and the flags** (AArch64).
//!   Every function leaves something there. A value counts if the block that
//!   returns makes it and nothing reads it: a compiler drops an instruction
//!   whose result nobody needs ([`made_for_the_caller`]). Clang's code without
//!   optimization subtracts with `subs`, so flags beside a result that the
//!   function uses or returns say nothing.
//!
//! The answer for one body ([`body`]) is kept with the other reads of the
//! body, and [`resolve`] follows the jumps out of it, so that the function and
//! its callers have it from one source. The caller gets a new value for each
//! such register behind the call: `__result_x19()` where every return sets it
//! ([`Left::all`]), and an unknown one where only some do ([`Left::some`]).
//! The function names the value at its return: `return; /* x19 = x0: left for
//! the caller */`. On x86 only the function says so: its callers do not ask
//! ([`asks_what_is_left`]).
//!
//! What a function leaves because a function it calls left it there is not
//! followed. A function that it jumps to through a pointer, an import for one,
//! is taken to keep the convention, as every function called is.
//!
//! Under the 0.2.5 outputs alone (`PassSet::OUTPUTS_025_LATER`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use super::calls::{CallTable, CalleeSource, argument_registers};
use super::entry_registers::{
    MAX_BODIES, SideRegisters, asks_what_is_left, bit, is_own_frame, keeps_its_frame, names,
    registers, stack_offset, stack_pointer,
};
use super::hir::{Function, Op, RetLoc, Target, Terminator, ValueId, VarId};
use super::pair_results::{PairConvention, explicit_destination, is_return};
use super::pipeline::GraphSideInfo;
use super::result_addresses;
use crate::ir::{
    BinaryOp, CallConvention, ControlTarget, Effect, FunctionIr, InstructionIr, Location, Value,
};
use crate::ssa::{Read, Variable, effect_variables, simple_effect_variables};

/// The flags of AArch64 in an answer, behind the bits of the registers.
pub(super) const FLAGS: u32 = 1 << 31;
/// Their name in the text.
pub(crate) const FLAGS_NAME: &str = "nzcv";

/// Joins and values one question follows.
const MAX_FOLLOWED: usize = 64;

/// What is left at a way out, as masks over `entry_registers::registers`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Left {
    /// The preserved registers that hold something else than at the entry, on
    /// some path.
    pub some: u32,
    /// Those of them that every path sets, and what every return makes for the
    /// caller in the other registers and the flags.
    pub all: u32,
}

impl Left {
    /// What two ways out leave together.
    fn or(self, other: Self) -> Self {
        Self {
            some: self.some | other.some,
            all: self.all & other.all,
        }
    }
}

/// What the ways out of one body leave.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BodyLeft {
    /// The returns together. `None` if the body has none.
    pub returned: Option<Left>,
    /// The jumps to other functions, made with the stack as it was at the
    /// entry, by destination.
    pub jumps: Vec<(u64, Left)>,
    /// The jumps through a pointer together, made in the same way: an import,
    /// or a function that is not known. Like every function called it is taken
    /// to keep the convention.
    pub away: Option<Left>,
    /// Some way out is not known, or leaves in the middle of the frame.
    pub open: bool,
    /// The argument registers that a value left for the caller is made of, as
    /// the bits of `callee_reads::argument_registers`.
    pub arguments: u32,
    /// The preserved registers that it saves in a frame it makes for its
    /// caller.
    pub saves: u32,
    /// The functions it calls, where it leaves or reads a preserved register:
    /// one of them can be its prologue.
    pub calls: Vec<u64>,
}

impl BodyLeft {
    /// Of a body that leaves nothing, for which [`body`] keeps no answer.
    pub(super) fn nothing() -> Self {
        Self {
            returned: Some(Left::default()),
            ..Self::default()
        }
    }

    /// The preserved registers that it leaves, at any way out.
    fn preserved(&self, convention: CallConvention) -> u32 {
        let jumps = self.jumps.iter().map(|(_, left)| left);
        let left = self.returned.iter().chain(&self.away).chain(jumps);
        left.fold(0, |mask, left| mask | left.some | left.all) & preserved(convention)
    }

    /// Which of `asked` a function it calls has saved for it, up to where all
    /// are. `saves` gives [`Self::saves`] of a function.
    pub(super) fn saved_for(&self, asked: u32, mut saves: impl FnMut(u64) -> u32) -> u32 {
        let mut saved = 0;
        for &callee in self.calls.iter().take(MAX_BODIES) {
            if asked & !saved == 0 {
                break;
            }
            saved |= saves(callee);
        }
        saved & asked
    }

    /// Takes out the registers that a function it calls has saved for it.
    fn give_back(&mut self, convention: CallConvention, saves: impl FnMut(u64) -> u32) {
        let asked = self.preserved(convention);
        let given_back = self.saved_for(asked, saves);
        // A prologue behind the bound is not seen.
        let unsure = if self.calls.len() > MAX_BODIES {
            asked
        } else {
            0
        };
        let jumps = self.jumps.iter_mut().map(|(_, left)| left);
        for left in self.returned.iter_mut().chain(&mut self.away).chain(jumps) {
            left.some &= !given_back;
            left.all &= !(given_back | unsure);
        }
    }
}

/// Whether a way out of `function` leaves a register for the caller, as far as
/// its own code shows. What a function it jumps to does is not looked at.
pub(super) fn leaves(function: &Function, convention: CallConvention) -> bool {
    let exits = Exits::new(function, convention);
    let mut blocks = function.blocks.iter().enumerate();
    blocks.any(|(index, block)| {
        let (Terminator::Return { values, .. }
        | Terminator::TailCall { values, .. }
        | Terminator::IndirectJump { values, .. }
        | Terminator::Unrecovered { values, .. }) = &block.term
        else {
            return false;
        };
        if values.iter().any(|(loc, _)| matches!(loc, RetLoc::Left(_))) {
            return true;
        }
        let stack = exits.stack(values);
        // As in `body`: these returns belong to another function.
        if stack == Stack::Moved
            && (exits.returns_through_the_stack || exits.keeps_its_frame(index, values))
        {
            return false;
        }
        exits.left(values, stack, &mut Vec::new()) != Left::default()
    })
}

/// The functions that `ir` calls, each once.
fn calls(ir: &FunctionIr) -> Vec<u64> {
    let instructions = ir.blocks.iter().flat_map(|block| &block.instructions);
    let effects = instructions.flat_map(|instruction| &instruction.effects);
    let mut seen = BTreeSet::new();
    let direct = effects.filter_map(|effect| match effect {
        Effect::AbiCall {
            target: ControlTarget::Direct { address },
            ..
        } => Some(*address),
        _ => None,
    });
    direct.filter(|&address| seen.insert(address)).collect()
}

/// The names of the registers of an answer, the flags last.
pub(super) fn left_names(
    convention: CallConvention,
    mask: u32,
) -> impl Iterator<Item = &'static str> {
    let flags = (mask & FLAGS != 0).then_some(FLAGS_NAME);
    names(convention, mask).chain(flags)
}

/// What the body of `function`, built from `ir`, leaves for its caller.
/// `reads` are the registers of which it reads what they held at the entry.
/// `complete` says whether the graph is, and `tail_jumps` are the jumps to
/// another function's start. `None` where it leaves nothing and every way out
/// is known. The mask beside it has the registers of
/// `entry_registers::registers` that a return hands on in another one, which
/// is a read of them.
pub(super) fn body(
    ir: &FunctionIr,
    function: &Function,
    convention: CallConvention,
    tail_jumps: &[u64],
    reads: u32,
    complete: bool,
) -> (Option<Box<BodyLeft>>, u32) {
    if registers(convention).is_empty() {
        return (None, 0);
    }
    let made = made_for_the_caller(ir, convention);
    let exits = Exits::new(function, convention);
    let mut found = BodyLeft {
        open: !complete,
        ..BodyLeft::default()
    };
    // The values that are left, for what they are made of.
    let mut values_left: Vec<ValueId> = Vec::new();
    // The registers a return hands on by a plain copy.
    let mut copied: Vec<&str> = Vec::new();
    for (index, block) in function.blocks.iter().enumerate() {
        let last = block
            .insn_count
            .checked_sub(1)
            .and_then(|last| function.insns.get((block.first_insn + last) as usize))
            .map(|insn| insn.address);
        match &block.term {
            Terminator::Return { values, .. } => {
                let stack = exits.stack(values);
                match stack {
                    Stack::AsAtEntry => {}
                    // A function is called with its return address on top of
                    // the stack. Code that returns from elsewhere is a part of
                    // another function, which no call reaches.
                    Stack::Moved if exits.returns_through_the_stack => continue,
                    // Nor is this one of the function: a call before it never
                    // returns.
                    Stack::Moved if exits.keeps_its_frame(index, values) => continue,
                    Stack::Moved => found.saves |= exits.saved,
                    // It goes on somewhere else (`longjmp`).
                    Stack::Unknown => {
                        found.open = true;
                        continue;
                    }
                }
                let mut left = exits.left(values, stack, &mut values_left);
                let mine = last.and_then(|at| made.get(&at)).into_iter().flatten();
                for made in mine {
                    left.all |= made.bit;
                    values_left.extend(made_by(function, made.by));
                    copied.extend(made.copied);
                }
                found.returned = Some(found.returned.map_or(left, |known| known.or(left)));
            }
            Terminator::Unrecovered {
                target: Some(destination),
                targets,
                values,
            } if targets.is_empty()
                && last.is_some_and(|last| tail_jumps.contains(&last))
                && exits.stack(values) == Stack::AsAtEntry =>
            {
                let left = exits.left(values, Stack::AsAtEntry, &mut values_left);
                found.jumps.push((*destination, left));
            }
            Terminator::Unrecovered { .. } | Terminator::TailCall { .. } => found.open = true,
            Terminator::IndirectJump {
                targets, values, ..
            } if targets.is_empty() => {
                if exits.stack(values) != Stack::AsAtEntry {
                    found.open = true;
                    continue;
                }
                let left = exits.left(values, Stack::AsAtEntry, &mut values_left);
                found.away = Some(found.away.map_or(left, |known| known.or(left)));
            }
            _ => {}
        }
    }
    found.arguments = arguments_of(function, convention, &values_left);
    let mut read = 0;
    for root in copied {
        let mut arguments = argument_registers(convention).iter().take(32);
        if let Some(place) = arguments.position(|&argument| argument == root) {
            found.arguments |= 1 << place;
        }
        read |= bit(convention, root).unwrap_or(0);
    }
    if found.preserved(convention) | reads & preserved(convention) != 0 {
        found.calls = calls(ir);
    }
    let nothing = !found.open
        && found.saves == 0
        && found.calls.is_empty()
        && found.away.is_none()
        && found.jumps.is_empty()
        && found.returned.unwrap_or_default() == Left::default();
    ((!nothing).then(|| Box::new(found)), read)
}

/// The answer for the function at `entry`, from its body and those it jumps
/// to. `body` gives `None` for one that is not known.
pub(crate) fn resolve(
    convention: CallConvention,
    entry: u64,
    mut body: impl FnMut(u64) -> Option<BodyLeft>,
) -> Left {
    let mut found = Left {
        some: 0,
        all: u32::MAX,
    };
    let preserved = preserved(convention);
    let mut ends = false;
    // A way out with what it leaves, and the registers of which that is known.
    let mut end = |left: Left, known: u32| {
        ends = true;
        found.some |= left.some;
        found.all &= left.all & known;
    };
    let mut seen: BTreeSet<(u64, u32, u32)> = BTreeSet::new();
    // With what the bodies in front of a jump have left.
    let mut waiting = VecDeque::from([(entry, Left::default())]);
    while let Some((address, before)) = waiting.pop_front() {
        if !seen.insert((address, before.some, before.all)) {
            continue;
        }
        let Some(mut left) = body(address).filter(|_| seen.len() <= MAX_BODIES) else {
            // Whatever the function does, a register that was set in front of
            // the jump comes back with something else than at the entry.
            end(before, preserved);
            continue;
        };
        left.give_back(convention, |callee| {
            body(callee).map_or(0, |callee| callee.saves)
        });
        if left.open {
            end(before, preserved);
        }
        let behind = |left: Left| Left {
            some: before.some | left.some,
            all: before.all | left.all,
        };
        if let Some(returned) = left.returned {
            end(behind(returned), u32::MAX);
        }
        if let Some(away) = left.away {
            end(behind(away), preserved);
        }
        let jumps = left.jumps.iter();
        waiting.extend(jumps.map(|&(destination, left)| (destination, behind(left))));
    }
    if !ends {
        found.all = 0;
    }
    found.some = (found.some | found.all) & preserved;
    found
}

/// The registers of an answer that `convention` preserves.
pub(super) fn preserved(convention: CallConvention) -> u32 {
    let registers = registers(convention).iter().enumerate();
    registers
        .filter(|(_, root)| convention.preserves_register(root))
        .fold(0, |mask, (place, _)| mask | 1 << place)
}

/// Where the stack pointer is at a way out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stack {
    /// Where the function found it.
    AsAtEntry,
    /// Elsewhere: the function makes the frame of its caller, or gives it up.
    Moved,
    Unknown,
}

/// Looks at the preserved registers a function names, at its ways out.
struct Exits<'a> {
    function: &'a Function,
    sp: Option<VarId>,
    named: Vec<(VarId, u32)>,
    /// Those the function saves in its frame.
    saved: u32,
    /// Those it stores anywhere, or copies into a wider or narrower value,
    /// which can be on its way there.
    put_away: u32,
    returns_through_the_stack: bool,
    convention: CallConvention,
}

impl<'a> Exits<'a> {
    fn new(function: &'a Function, convention: CallConvention) -> Self {
        let vars = function.vars.iter().enumerate();
        let named = vars.filter_map(|(var, known)| match &known.variable {
            Variable::Register { root } if convention.preserves_register(root) => {
                Some((var as VarId, bit(convention, root)?))
            }
            _ => None,
        });
        let mut exits = Self {
            function,
            sp: stack_pointer(function),
            named: named.collect(),
            saved: 0,
            put_away: 0,
            returns_through_the_stack: matches!(
                convention,
                CallConvention::SysvAmd64 | CallConvention::MicrosoftX64
            ),
            convention,
        };
        if !exits.named.is_empty() {
            exits.look_for_saves();
        }
        exits
    }

    fn look_for_saves(&mut self) {
        let (mut saved, mut put_away) = (0, 0);
        let held = |id: ValueId| {
            let register = received(self.function, id);
            let mut named = self.named.iter();
            named
                .find(|(var, _)| register == Some(*var))
                .map_or(0, |(_, bit)| *bit)
        };
        for value in &self.function.values {
            match &value.op {
                Op::Store { addr, v, .. } => {
                    let bit = held(*v);
                    put_away |= bit;
                    if bit != 0 && self.is_own(*addr) {
                        saved |= bit;
                    }
                }
                Op::Ext { v, .. } | Op::Extract { v, .. } => put_away |= held(*v),
                Op::Insert { v, into, .. } => put_away |= held(*v) | held(*into),
                Op::Intrinsic { args, .. } => {
                    put_away |= args.iter().fold(0, |mask, &arg| mask | held(arg));
                }
                _ => {}
            }
        }
        (self.saved, self.put_away) = (saved, put_away);
    }

    /// Where the stack pointer is. A function that never names it leaves it
    /// where it was.
    fn stack(&self, values: &[(RetLoc, ValueId)]) -> Stack {
        let Some(sp) = self.sp else {
            return Stack::AsAtEntry;
        };
        let Some(&(_, value)) = values.iter().find(|(loc, _)| loc.var() == sp) else {
            return Stack::AsAtEntry;
        };
        match stack_offset(self.function, value, sp) {
            Some(0) => Stack::AsAtEntry,
            Some(_) => Stack::Moved,
            None => Stack::Unknown,
        }
    }

    /// Whether the return at the end of the block `index` belongs to the code
    /// behind a call that never returns.
    fn keeps_its_frame(&self, index: usize, values: &[(RetLoc, ValueId)]) -> bool {
        let function = self.function;
        self.sp
            .is_some_and(|sp| keeps_its_frame(function, sp, index, values))
    }

    /// What a way out with these `values` leaves. The values go to `kept`.
    fn left(&self, values: &[(RetLoc, ValueId)], stack: Stack, kept: &mut Vec<ValueId>) -> Left {
        let mut found = Left::default();
        for &(loc, value) in values {
            let Some(&(var, bit)) = self.named.iter().find(|(var, _)| *var == loc.var()) else {
                continue;
            };
            // Code that makes the frame of its caller saves registers for it.
            if stack != Stack::Moved && self.saved & bit != 0 {
                continue;
            }
            let (some, all) = self.changed(var, bit, value);
            if !some {
                continue;
            }
            found.some |= bit;
            kept.push(value);
            if all && !self.is_given_back(value, stack) {
                found.all |= bit;
            }
        }
        found
    }

    /// Whether `value` is loaded from the frame of the caller by a function
    /// that gives this frame up: it is what the caller saved there.
    fn is_given_back(&self, value: ValueId, stack: Stack) -> bool {
        stack == Stack::Moved
            && matches!(self.function.value(value).op, Op::Load { addr, .. }
                if self.offset(addr).is_some())
    }

    /// Whether `address` is in the frame of the function.
    fn is_own(&self, address: ValueId) -> bool {
        self.offset(address)
            .is_some_and(|offset| is_own_frame(self.convention, offset))
    }

    /// How far `address` lies above the stack pointer at the entry.
    fn offset(&self, address: ValueId) -> Option<i64> {
        stack_offset(self.function, address, self.sp?)
    }

    /// Whether `value`, in the register `var` with the bit `bit` at a way out,
    /// is another one than at the entry: on some path, and on all.
    fn changed(&self, var: VarId, bit: u32, value: ValueId) -> (bool, bool) {
        let mut seen = vec![value];
        let mut next = 0;
        let (mut some, mut all) = (false, true);
        while let Some(&id) = seen.get(next) {
            next += 1;
            match &self.function.value(id).op {
                Op::Phi { inputs, .. } if seen.len() + inputs.len() <= MAX_FOLLOWED => {
                    for &(_, input) in inputs {
                        if !seen.contains(&input) {
                            seen.push(input);
                        }
                    }
                }
                Op::Phi { .. } => all = false,
                // The function that a piece jumps to is read as one body with
                // it. It saves what the piece has set, and gives that back.
                Op::Load { addr, .. } if self.saved & bit == 0 => {
                    let kept = self.kept_at(*addr);
                    if kept.is_empty() || seen.len() + kept.len() > MAX_FOLLOWED {
                        let new = self.is_new(var, bit, id);
                        some |= new;
                        all &= new;
                    } else {
                        let unseen = kept.iter().filter(|value| !seen.contains(value));
                        let unseen: Vec<ValueId> = unseen.copied().collect();
                        seen.extend(unseen);
                    }
                }
                _ if self.is_new(var, bit, id) => some = true,
                _ => all = false,
            }
        }
        (some, all)
    }

    /// What the function stores at `address` in its own frame.
    fn kept_at(&self, address: ValueId) -> Vec<ValueId> {
        let Some(place) = self.offset(address).filter(|&place| place < 0) else {
            return Vec::new();
        };
        let stores = self
            .function
            .values
            .iter()
            .filter_map(|value| match value.op {
                Op::Store { addr, v, .. } => Some((addr, v)),
                _ => None,
            });
        stores
            .filter(|&(addr, _)| self.offset(addr) == Some(place))
            .map(|(_, value)| value)
            .collect()
    }

    /// Whether `id` is no value that `var` can have held at the entry.
    fn is_new(&self, var: VarId, bit: u32, id: ValueId) -> bool {
        match self.function.value(id).op {
            Op::Unknown { .. } | Op::CallResult { .. } => false,
            Op::Load { addr, .. } => !self.is_own(addr) && self.put_away & bit == 0,
            _ => received(self.function, id) != Some(var),
        }
    }
}

/// The register of which `id` is what it held at the entry, or cut out of that
/// or put together from it, or the same after additions that cancel out.
fn received(function: &Function, mut id: ValueId) -> Option<VarId> {
    let mut added = 0i128;
    for _ in 0..16 {
        id = match function.value(id).op {
            Op::LiveIn(var) => return (added == 0).then_some(var),
            Op::Ext { v, .. } | Op::Extract { v, .. } => v,
            Op::Bin(op @ (BinaryOp::Add | BinaryOp::Subtract), left, right) => {
                let Op::Const(constant) = &function.value(right).op else {
                    return None;
                };
                let constant = match function.value(id).bits {
                    32 => i128::from(constant.get() as u32 as i32),
                    _ => i128::from(constant.get() as u64 as i64),
                };
                added += if op == BinaryOp::Add {
                    constant
                } else {
                    -constant
                };
                left
            }
            _ => return None,
        };
    }
    None
}

/// The values the instruction at `address` makes.
fn made_by(function: &Function, address: u64) -> impl Iterator<Item = ValueId> + '_ {
    let values = function.values.iter().enumerate();
    values
        .filter(move |(_, value)| {
            let made = function.origins.members(value.origin);
            matches!(made, [made] if function
                .insns
                .get(*made as usize)
                .is_some_and(|insn| insn.address == address))
        })
        .map(|(id, _)| id as ValueId)
}

/// The argument registers whose entry value `values` are made of. What a call
/// takes is the call's.
fn arguments_of(function: &Function, convention: CallConvention, values: &[ValueId]) -> u32 {
    let mut found = 0;
    let mut seen: BTreeSet<ValueId> = values.iter().copied().collect();
    let mut waiting = values.to_vec();
    while let Some(id) = waiting.pop() {
        match &function.value(id).op {
            Op::LiveIn(var) => {
                let mut roots = argument_registers(convention).iter().take(32);
                if let Some(place) = roots.position(|root| function.var_is(*var, root)) {
                    found |= 1 << place;
                }
            }
            Op::Call(_) | Op::Store { .. } => {}
            Op::Load { addr, .. } => waiting.extend(seen.insert(*addr).then_some(*addr)),
            op => op.for_each_operand(|operand| {
                if seen.insert(operand) {
                    waiting.push(operand);
                }
            }),
        }
    }
    found
}

/// A register that no caller expects anything in, or the flags, with a value
/// made for the caller.
struct Made<'a> {
    bit: u32,
    /// The address of the instruction that makes it.
    by: u64,
    /// The register it is a plain copy of, if that holds there what it held at
    /// the entry.
    copied: Option<&'a str>,
}

/// What the block of each return makes in the registers that no caller expects
/// anything in, and in the flags, behind the last call and without reading it,
/// by the address of the return. Only under AAPCS64, whose compilers move
/// instructions out of functions with a call and a return.
fn made_for_the_caller(
    ir: &FunctionIr,
    convention: CallConvention,
) -> BTreeMap<u64, Vec<Made<'_>>> {
    let mut found = BTreeMap::new();
    if convention != CallConvention::Aapcs64 {
        return found;
    }
    let looked = !preserved(convention);
    for block in &ir.blocks {
        let Some((last, before)) = block.instructions.split_last() else {
            continue;
        };
        if !is_return(last) {
            continue;
        }
        let mut made = Vec::new();
        // What a later instruction reads or writes.
        let mut settled = 0u32;
        for instruction in before.iter().rev() {
            let Some((reads, writes)) = touched(instruction, ir.schema_version, convention) else {
                break;
            };
            let mut fresh = writes & looked & !settled;
            while fresh != 0 {
                let bit = fresh & fresh.wrapping_neg();
                fresh &= !bit;
                // Not the address that a load or a store counts up.
                let own = if bit == FLAGS {
                    let unread = writes & looked & !settled;
                    flags_alone(instruction, ir.schema_version, convention, unread)
                } else {
                    names(convention, bit).any(|root| {
                        explicit_destination(
                            instruction,
                            PairConvention::Aapcs64,
                            root,
                            ir.schema_version,
                        )
                    })
                };
                if own {
                    made.push(Made {
                        bit,
                        by: instruction.address,
                        copied: copy_of(instruction)
                            .filter(|root| is_untouched(ir, instruction.address, root)),
                    });
                }
            }
            settled |= reads | writes;
        }
        if !made.is_empty() {
            found.insert(last.address, made);
        }
    }
    found
}

/// Whether `instruction` is there for the flags it sets: it writes no register
/// but those in `unread`, which are left for the caller like the flags.
fn flags_alone(
    instruction: &InstructionIr,
    schema: u32,
    convention: CallConvention,
    unread: u32,
) -> bool {
    let mut alone = true;
    accesses(instruction, schema, |variable, written| {
        let root = match &variable {
            Read::Root(root) => root,
            Read::Variable(Variable::Register { root }) => &**root,
            Read::Variable(_) => return,
        };
        alone &= !written || bit(convention, root).is_some_and(|bit| bit & unread != 0);
    });
    alone
}

/// The register that an instruction only copies into another one.
fn copy_of(instruction: &InstructionIr) -> Option<&str> {
    let [
        Effect::Write {
            destination: Location::Register { slice: into },
            value: Value::Read { location },
            ..
        },
    ] = instruction.effects.as_slice()
    else {
        return None;
    };
    match &**location {
        Location::Register { slice }
            if slice.root != into.root && slice.bits == slice.root_bits() =>
        {
            Some(&*slice.root)
        }
        _ => None,
    }
}

/// Whether no instruction in front of the one at `address` writes `root`, of a
/// function with one block. Where there are more, that is not looked into.
fn is_untouched(ir: &FunctionIr, address: u64, root: &str) -> bool {
    let [block] = ir.blocks.as_slice() else {
        return false;
    };
    let before = block.instructions.iter();
    before
        .take_while(|instruction| instruction.address != address)
        .all(|instruction| {
            let mut writes = false;
            let known = accesses(instruction, ir.schema_version, |variable, written| {
                writes |= written && is_register(&variable, root);
            });
            known && !writes
        })
}

fn is_register(variable: &Read<'_>, name: &str) -> bool {
    match variable {
        Read::Root(root) => *root == name,
        Read::Variable(Variable::Register { root }) => *root == *name,
        Read::Variable(_) => false,
    }
}

/// The registers and flags an instruction reads and writes, `None` for a call
/// and for one that is not modeled.
fn touched(
    instruction: &InstructionIr,
    schema: u32,
    convention: CallConvention,
) -> Option<(u32, u32)> {
    let mask = |variable: &Read<'_>| match variable {
        Read::Root(root) => bit(convention, root).unwrap_or(0),
        Read::Variable(Variable::Register { root }) => bit(convention, root).unwrap_or(0),
        Read::Variable(Variable::Nzcv) => FLAGS,
        Read::Variable(_) => 0,
    };
    let (mut reads, mut writes) = (0, 0);
    accesses(instruction, schema, |variable, written| {
        *(if written { &mut writes } else { &mut reads }) |= mask(&variable);
    })
    .then_some((reads, writes))
}

/// Calls `on` with what the instruction reads (`false`) and writes (`true`).
/// Not so for a call and an instruction that is not modeled.
fn accesses<'a>(
    instruction: &'a InstructionIr,
    schema: u32,
    on: impl FnMut(Read<'a>, bool),
) -> bool {
    let on = std::cell::RefCell::new(on);
    let mut on_read = |variable: Read<'a>| (*on.borrow_mut())(variable, false);
    let mut on_write = |variable: Read<'a>| (*on.borrow_mut())(variable, true);
    for effect in &instruction.effects {
        if matches!(
            effect,
            Effect::Call { .. }
                | Effect::AbiCall { .. }
                | Effect::Opaque { .. }
                | Effect::BoundedOpaque { .. }
        ) {
            return false;
        }
        match simple_effect_variables(effect, schema, &mut on_read, &mut on_write) {
            Some(true) => {}
            Some(false) => return false,
            None => {
                let Some((read, write)) = effect_variables(effect, schema) else {
                    return false;
                };
                for variable in read {
                    on_read(Read::Variable(variable));
                }
                for variable in write {
                    on_write(Read::Variable(variable));
                }
            }
        }
    }
    true
}

/// The registers beside the preserved ones that each return of `ir` leaves for
/// the caller, by its address, for the builder
/// (`xmm_results::Sites::left_returns`): those the callers are told of as well.
pub(crate) fn observed(
    ir: &FunctionIr,
    convention: Option<CallConvention>,
    callees: &dyn CalleeSource,
) -> BTreeMap<u64, Vec<&'static str>> {
    let Some(convention) = convention else {
        return BTreeMap::new();
    };
    let made = made_for_the_caller(ir, convention);
    if made.is_empty() {
        return BTreeMap::new();
    }
    let Some(own) = callees.side_registers(ir.entry, convention) else {
        return BTreeMap::new();
    };
    let named = made.into_iter().filter_map(|(at, made)| {
        let mask = made.iter().fold(0, |mask, made| mask | made.bit) & own.left.all;
        (mask != 0).then(|| (at, left_names(convention, mask).collect()))
    });
    named.collect()
}

/// Adds what the function at `callee` leaves to what the graph knows of the
/// registers behind a call of it.
pub(crate) fn note(side: &mut GraphSideInfo, callee: u64, convention: CallConvention, left: Left) {
    let add = |list: &mut Vec<(u64, Vec<String>)>, mask: u32| {
        let mut wanted = left_names(convention, mask).peekable();
        if wanted.peek().is_none() {
            return;
        }
        let place = match list.iter().position(|(known, _)| *known == callee) {
            Some(place) => place,
            None => {
                list.push((callee, Vec::new()));
                list.len() - 1
            }
        };
        let known = &mut list[place].1;
        for root in wanted {
            if !known.iter().any(|known| known == root) {
                known.push(root.to_owned());
            }
        }
    };
    add(&mut side.callee_overwrites_preserved, left.some);
    add(&mut side.callee_outputs, left.all);
}

/// What the text says of the registers of this layer.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LeftRegisters {
    /// Left for the caller.
    left: Vec<&'static str>,
    /// Whether the caller shows them behind the call.
    shown: bool,
    /// Left with another value on some path only.
    unsure: Vec<&'static str>,
    /// Loaded from the frame of the caller, which the function gives up.
    given_back: Vec<&'static str>,
}

/// Marks the values that `function` leaves for its caller at its returns and
/// jumps, so that the text names them there ([`RetLoc::Left`]), and notes the
/// registers for the line of assumptions. Behind `calls::prepare`. `own` is
/// the answer of `entry_registers::own`.
pub(crate) fn settle(
    function: &mut Function,
    table: &mut CallTable,
    convention: Option<CallConvention>,
    landing_pad: bool,
    own: Option<SideRegisters>,
    callees: &dyn CalleeSource,
) {
    let Some(convention) = convention.filter(|_| !landing_pad) else {
        return;
    };
    let own = own.unwrap_or_default().left;
    if own == Left::default() {
        return;
    }
    let exits = Exits::new(function, convention);
    let mut steps = result_addresses::MAX_STEPS;
    let mut shown: Vec<(usize, usize)> = Vec::new();
    let mut given_back = 0;
    for (index, block) in function.blocks.iter().enumerate() {
        let (values, overwritten) = match &block.term {
            Terminator::Return { values, .. } => (values, 0),
            // The function behind the jump can set the register again.
            Terminator::TailCall { site, values, .. } => {
                let behind = match site.target {
                    Target::Direct { address } => callees.side_registers(address, convention),
                    Target::Indirect { .. } => None,
                };
                (values, behind.map_or(0, |behind| behind.left.some))
            }
            _ => continue,
        };
        let stack = exits.stack(values);
        if stack == Stack::Unknown {
            continue;
        }
        for (place, &(loc, value)) in values.iter().enumerate() {
            let named = exits.named.iter().find(|(var, _)| *var == loc.var());
            let Some(&(var, bit)) = named.filter(|(_, bit)| own.some & !overwritten & bit != 0)
            else {
                continue;
            };
            if !exits.changed(var, bit, value).0 {
                continue;
            }
            if exits.is_given_back(value, stack) {
                given_back |= bit;
            } else if result_addresses::is_known(function, value, &mut steps) {
                shown.push((index, place));
            }
        }
    }
    for (block, place) in shown {
        if let Terminator::Return { values, .. } | Terminator::TailCall { values, .. } =
            &mut function.blocks[block].term
        {
            values[place].0 = RetLoc::Left(values[place].0.var());
        }
    }
    table.left_registers = LeftRegisters {
        left: left_names(convention, own.all).collect(),
        shown: asks_what_is_left(convention),
        unsure: names(convention, own.some & !own.all & !given_back).collect(),
        given_back: names(convention, given_back).collect(),
    };
}

/// The values of this layer that a return or a jump out of the function names.
/// Those of the 68000 family are `m68k_results`'. Those of DOS programs
/// (`dos_results`) are among them: what the text names is printed there, so
/// it must not be read again behind a store.
pub(crate) fn shown<'a>(
    function: &'a Function,
    values: &'a [(RetLoc, ValueId)],
) -> impl Iterator<Item = ValueId> + 'a {
    values.iter().filter_map(|&(loc, value)| match loc {
        RetLoc::Left(var) if !function.var_name_ref(var).starts_with("m68k_") => Some(value),
        _ => None,
    })
}

/// The parts of the line of assumptions of this layer.
pub(crate) fn assumptions(table: &CallTable) -> Vec<String> {
    let found = &table.left_registers;
    let mut parts = Vec::new();
    match (found.left.as_slice(), found.shown) {
        ([], _) => {}
        ([one], true) => parts.push(format!(
            "{one} is left for the caller, which shows it as __result_{one}()"
        )),
        ([one], false) => parts.push(format!("{one} is left for the caller")),
        (several, true) => parts.push(format!(
            "{} are left for the caller, which shows them as __result_<register>()",
            several.join(", ")
        )),
        (several, false) => {
            parts.push(format!("{} are left for the caller", several.join(", ")));
        }
    }
    match found.unsure.as_slice() {
        [] => {}
        several => parts.push(format!(
            "{} may be left with another value than at the entry",
            several.join(", ")
        )),
    }
    match found.given_back.as_slice() {
        [] => {}
        [one] => parts.push(format!("{one} is loaded from the frame of the caller")),
        several => parts.push(format!(
            "{} are loaded from the frame of the caller",
            several.join(", ")
        )),
    }
    parts
}
