//! Callees that return nothing, and what they leave in the register that would
//! hold a result.
//!
//! A function can be declared without a result ([`is_declared`]), and its own
//! code can show that it has none ([`resolve`]): at every return the register
//! holds only what another such function left there. `void f(T *p) { ...;
//! free(p); }` ends in that way, and so does every function that calls `f`
//! last. Behind a call of one of them the register holds no value of the
//! callee, and none of the caller either.
//!
//! The code of another function shows that it does not touch the register at
//! all: `void f(T *p) { p->n = 0; }`, and as well `T *f(T *p)` that returns `p`
//! where `p` arrives in the register. Its text is `void`, unless something else
//! says more, and behind a call of it the register holds what the caller had
//! there. A compiler that sees the body of `f` can rely on that:
//! `int x = g(); f(p); return x;` with `x` in the register all the time.
//!
//! [`forget`] takes the results of both out of the function that is decompiled.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use super::callee_reads::MAX_BODIES;
use super::calls::{Callee, CalleeSource};
use super::hir::{
    ArgLoc, Block, CallSite, Function, Insn, Op, RetLoc, Target, Terminator, ValueId, VarId,
};
use super::library_types::VoidCallee;
use super::origin::{Basis, InsnIx};
use super::pipeline::GraphSideInfo;
use super::profile::SemanticProfile;
use super::protos::{self, Family};
use super::readable_declarations::Users;
use super::result_addresses::{is_open, is_return, registers};
use crate::ir::{
    CallConvention, ControlTarget, Effect, FunctionIr, InstructionIr, Location, Value,
};

/// Instruction words [`leaves_value`] looks at.
const MAX_WORDS: usize = 512;

/// Whether a function is declared without a result: `symbol`, as a symbol
/// table or an import table spells it, is that of a library function the
/// prototype tables of `family` declare `void`, or of an `operator delete`.
/// `library` is what an import table names beside it. `None` in place of the
/// family leaves the tables out.
///
/// On Windows a row can be the copy of another name's declaration, and then
/// its result can be wrong: `RtlEnterCriticalSection` returns an `NTSTATUS`,
/// and `EnterCriticalSection`, which it is the code of, is declared `void`.
/// Such a copy says nothing here.
pub(crate) fn is_declared(family: Option<Family>, library: Option<&str>, symbol: &str) -> bool {
    is_operator_delete(symbol)
        || family
            .and_then(|family| protos::lookup(family, library, symbol))
            // The byte count of `name@N` can contradict the row.
            .filter(|found| found.name.stack_bytes_agree != Some(false))
            .map(|found| found.prototype)
            .filter(|row| {
                row.family() != Family::Windows || row.source() != protos::RowSource::HeaderAlias
            })
            .is_some_and(|row| !row.is_unprototyped() && row.return_type().is_void())
}

/// Whether `symbol` is a global `operator delete` or `operator delete[]`. C++
/// declares every form of them `void`: with a size, an alignment or `nothrow`
/// as well.
///
/// The prototype tables have no row for them, because the names are mangled.
/// The Microsoft spelling says the result itself: `??3@YAX` is a function that
/// returns `X`, `void`.
pub(super) fn is_operator_delete(symbol: &str) -> bool {
    if symbol.starts_with('?') {
        return symbol.starts_with("??3@YAX") || symbol.starts_with("??_V@YAX");
    }
    // Mach-O puts an underscore in front, ELF a version behind.
    let symbol = symbol.split('@').next().unwrap_or(symbol);
    let symbol = symbol.strip_prefix('_').unwrap_or(symbol);
    let symbol = symbol.strip_prefix('_').unwrap_or(symbol);
    let Some(rest) = symbol
        .strip_prefix("ZdlPv")
        .or_else(|| symbol.strip_prefix("ZdaPv"))
    else {
        return false;
    };
    // `size_t` is `unsigned int`, `unsigned long` or `unsigned long long`.
    let rest = rest.strip_prefix(['j', 'm', 'y']).unwrap_or(rest);
    matches!(
        rest,
        "" | "St11align_val_t" | "RKSt9nothrow_t" | "St11align_val_tRKSt9nothrow_t"
    )
}

/// A function or an import slot that code calls or jumps to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Place {
    Address(u64),
    Slot(u64),
}

/// What is in the integer result register behind a call of a function whose
/// code sets no result there ([`CalleeSource::no_result`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoResult {
    /// What functions without a result left there.
    Leftover,
    /// What was there in front of the call.
    Kept,
}

/// What a function leaves in the register its convention returns an integer
/// in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Left {
    /// At every return only what a callee without a result left there.
    Nothing,
    /// At every return what it received there, an argument or not.
    Kept,
    /// The argument it received at one return, and at another what a callee
    /// without a result left there.
    Argument,
    /// A value of its own at a return.
    Value,
    /// Its code does not say.
    Unknown,
}

/// [`Left`], as one body alone answers it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum OwnLeft {
    /// No path to a return writes the register.
    Unwritten {
        /// The functions called, or jumped to, last. What one of them leaves
        /// is there at a return.
        calls: Vec<Place>,
        /// A path from the entry has no such call: what was in the register
        /// is there at a return.
        received: bool,
    },
    Value,
    Unknown,
}

impl OwnLeft {
    /// The answer for a function that is declared without a result.
    pub(crate) const NOTHING: Self = Self::Unwritten {
        calls: Vec::new(),
        received: false,
    };
}

/// A body [`resolve`] has read, and the callees it looked behind for that.
struct Read {
    own: OwnLeft,
    kept: BTreeSet<Place>,
}

/// What the answers for its callees say of a body.
enum Step {
    Settled(Left),
    /// These callees keep the register. What was there in front of the calls
    /// is to be found out.
    Behind(Vec<Place>),
    /// A callee has no answer yet.
    Open,
}

impl Read {
    /// `argument` says that the register passes an argument, and `shows` that a
    /// function whose code leaves [`Left::Argument`] returns it.
    fn step(
        &self,
        settled: &BTreeMap<Place, Left>,
        argument: bool,
        shows: &impl Fn(Place) -> bool,
    ) -> Step {
        let (calls, received) = match &self.own {
            OwnLeft::Unwritten { calls, received } => (calls, *received),
            OwnLeft::Value => return Step::Settled(Left::Value),
            OwnLeft::Unknown => return Step::Settled(Left::Unknown),
        };
        let mut kept = Vec::new();
        let (mut open, mut unknown) = (false, false);
        for call in calls {
            match settled.get(call) {
                Some(Left::Value) => return Step::Settled(Left::Value),
                Some(Left::Argument) if shows(*call) => return Step::Settled(Left::Value),
                Some(Left::Unknown) => unknown = true,
                Some(Left::Nothing | Left::Argument) => {}
                // The body was to look behind it.
                Some(Left::Kept) if self.kept.contains(call) => unknown = true,
                Some(Left::Kept) => kept.push(*call),
                None => open = true,
            }
        }
        if unknown {
            Step::Settled(Left::Unknown)
        } else if open {
            Step::Open
        } else if !kept.is_empty() {
            Step::Behind(kept)
        } else if received && calls.is_empty() {
            Step::Settled(Left::Kept)
        } else if received && argument {
            Step::Settled(Left::Argument)
        } else {
            Step::Settled(Left::Nothing)
        }
    }
}

/// The answer for the function at `entry`, from its body and those of the
/// functions it calls last. `body` answers for one of them, and looks behind
/// the calls of the functions it is given, which keep the register. A function
/// that is declared without a result answers with [`OwnLeft::NOTHING`].
/// `argument` says that the register passes an argument
/// ([`passes_argument`]), and `shows` that a function called last returns it
/// where its code does not tell ([`Left::Argument`]).
///
/// Each member of a cycle needs an answer without the others: what a function
/// leaves that only calls itself last is not known.
pub(crate) fn resolve(
    entry: Place,
    argument: bool,
    shows: impl Fn(Place) -> bool,
    mut body: impl FnMut(Place, &BTreeSet<Place>) -> OwnLeft,
) -> Left {
    let mut bodies: BTreeMap<Place, Read> = BTreeMap::new();
    let mut settled: BTreeMap<Place, Left> = BTreeMap::new();
    let mut next = entry;
    loop {
        let kept = BTreeSet::new();
        let own = body(next, &kept);
        bodies.insert(next, Read { own, kept });
        let mut moved = true;
        while std::mem::take(&mut moved) {
            for (&place, read) in &mut bodies {
                if settled.contains_key(&place) {
                    continue;
                }
                match read.step(&settled, argument, &shows) {
                    Step::Settled(left) => {
                        settled.insert(place, left);
                    }
                    Step::Behind(kept) => {
                        read.kept.extend(kept);
                        read.own = body(place, &read.kept);
                    }
                    Step::Open => continue,
                }
                moved = true;
            }
        }
        if let Some(&left) = settled.get(&entry) {
            return left;
        }
        // The next body that one without an answer waits for.
        let waiting = bodies
            .iter()
            .filter(|(place, _)| !settled.contains_key(*place));
        let mut wanted = waiting.flat_map(|(_, read)| match &read.own {
            OwnLeft::Unwritten { calls, .. } => calls.as_slice(),
            OwnLeft::Value | OwnLeft::Unknown => &[],
        });
        match wanted.find(|call| !bodies.contains_key(*call)) {
            Some(&call) if bodies.len() < MAX_BODIES => next = call,
            _ => return Left::Unknown,
        }
    }
}

/// Whether the register `convention` returns an integer in passes an argument as
/// well. A function can hand that back (`return memset(p, 0, n);`). What it
/// receives in another register is no value of it.
pub(crate) fn passes_argument(convention: CallConvention) -> bool {
    super::ssa_build::integer_return_register(convention)
        .is_some_and(|register| super::calls::argument_registers(convention).contains(&register))
}

/// The registers that pass an integer argument of `convention`, for a function
/// whose text counts such an argument as a value in the register of the result.
/// Up to 0.2.6 it did not, and the text showed the callee's result there.
pub(super) fn copied_arguments(
    convention: CallConvention,
    profile: &SemanticProfile,
) -> Option<&'static [&'static str]> {
    let counts = profile.has_outputs_027();
    counts.then(|| super::calls::argument_registers(convention))
}

/// The register `convention` returns a floating-point value in. An empty name
/// where the IR has no register for one: the instructions that set it are then
/// among those whose effects are not known.
fn float_result(convention: CallConvention) -> &'static str {
    match convention {
        // Whether the file passes such values in registers does not matter: one
        // that is made for a return is one either way.
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp => "arm_d0",
        CallConvention::MipsO32 => "r5900_f0",
        _ => {
            let registers = super::call_results::extra_result_registers(convention);
            let float = |name: &&&str| {
                ["v0", "xmm0", "fa0", "ppc_f1", "mips32_f0", "mips64_f0"].contains(*name)
            };
            registers.iter().find(float).copied().unwrap_or_default()
        }
    }
}

/// Ends the body `ir` in front of the other functions `exits` names, which the
/// analysis followed a jump into, or names as where the jump goes on without
/// having read them.
pub(crate) fn leave_at(ir: &mut Cow<'_, FunctionIr>, exits: impl Fn(u64) -> bool) {
    let entry = ir.entry;
    let blocks = ir.blocks.iter();
    let starts: BTreeSet<u64> = blocks
        .flat_map(|block| block.successors.iter().copied().chain([block.start]))
        .collect();
    let left: BTreeSet<u64> = starts
        .into_iter()
        .filter(|&start| start != entry && exits(start))
        .collect();
    if left.is_empty() {
        return;
    }
    let ir = ir.to_mut();
    let index: BTreeMap<u64, usize> = ir
        .blocks
        .iter()
        .enumerate()
        .map(|(at, block)| (block.start, at))
        .collect();
    let mut kept = BTreeSet::from([entry]);
    let mut waiting = vec![entry];
    while let Some(start) = waiting.pop() {
        let Some(&at) = index.get(&start) else {
            continue;
        };
        ir.blocks[at].successors.retain(|next| !left.contains(next));
        for &next in &ir.blocks[at].successors {
            if kept.insert(next) {
                waiting.push(next);
            }
        }
    }
    ir.blocks.retain(|block| kept.contains(&block.start));
}

/// Ends the body `ir` at the `jumps` that the analysis takes for the last
/// instruction of the function (`analysis::TAIL_JUMP_WARNING_PREFIX`). It does
/// not read on there, and the block still names where the jump goes, which
/// reads like a path that is not known.
pub(crate) fn leave_by(ir: &mut Cow<'_, FunctionIr>, jumps: &[u64]) {
    let starts: BTreeSet<u64> = ir.blocks.iter().map(|block| block.start).collect();
    let leaves = |block: &crate::ir::IrBlock| {
        let last = block.instructions.last();
        last.is_some_and(|last| jumps.contains(&last.address))
            && block.successors.iter().any(|next| !starts.contains(next))
    };
    if !ir.blocks.iter().any(leaves) {
        return;
    }
    for block in &mut ir.to_mut().blocks {
        if leaves(block) {
            block.successors.retain(|next| starts.contains(next));
        }
    }
}

/// What the lifted body `ir` leaves in the integer result register of
/// `convention`. `whole` says that its graph is complete, and the functions
/// `kept` names leave in the register what was there.
pub(crate) fn own_left(
    ir: &FunctionIr,
    whole: bool,
    convention: CallConvention,
    kept: &BTreeSet<Place>,
) -> OwnLeft {
    let Some(register) = super::ssa_build::integer_return_register(convention) else {
        return OwnLeft::Unknown;
    };
    let body = Body::new(ir);
    match own_left_in(&body, whole, register, kept) {
        OwnLeft::Unwritten { .. } if body.makes_float(convention) => OwnLeft::Value,
        left => left,
    }
}

/// The same for a register that holds no result: what `body` leaves in
/// `register`.
pub(crate) fn left_in(
    ir: &FunctionIr,
    whole: bool,
    register: &'static str,
    kept: &BTreeSet<Place>,
) -> OwnLeft {
    own_left_in(&Body::new(ir), whole, register, kept)
}

fn own_left_in(
    body: &Body<'_>,
    whole: bool,
    register: &'static str,
    kept: &BTreeSet<Place>,
) -> OwnLeft {
    let ir = body.ir;
    if body.open || !whole && body.unclear {
        return OwnLeft::Unknown;
    }
    if body.jumps.is_empty() && body.returns.is_empty() {
        return OwnLeft::Unknown;
    }
    let mut calls = BTreeSet::new();
    let mut ends = body.returns.clone();
    for &(at, place) in &body.jumps {
        if kept.contains(&place) {
            ends.push(at);
        } else {
            calls.insert(place);
        }
    }
    let (mut value, mut unknown) = (false, false);
    let (mut entered, mut inside) = (false, false);
    body.back(
        ends,
        register,
        |instruction, register| match last_touch(instruction, ir.schema_version, register) {
            Touch::None => true,
            Touch::Calls(Some(place)) if kept.contains(&place) => true,
            Touch::Calls(Some(place)) => {
                calls.insert(place);
                false
            }
            Touch::Writes => {
                value = true;
                false
            }
            Touch::Calls(None) | Touch::Unknown => {
                unknown = true;
                false
            }
        },
        |at_entry| {
            entered |= at_entry == register;
            inside |= at_entry != register;
        },
    );
    if value {
        return OwnLeft::Value;
    }
    // A register of the caller's own window is no argument.
    if unknown || inside {
        return OwnLeft::Unknown;
    }
    OwnLeft::Unwritten {
        calls: calls.into_iter().collect(),
        received: entered,
    }
}

/// Whether the body `ir` writes the integer result register of `convention`
/// and reads it nowhere before a return: a compiler does that for a result.
pub(crate) fn makes_result(ir: &FunctionIr, convention: CallConvention) -> bool {
    super::ssa_build::integer_return_register(convention)
        .is_none_or(|register| Body::new(ir).makes(register))
}

/// Whether the body `ir` makes a value in the second register of an integer
/// result of `convention` for nothing but a return, or may. Where the first one
/// passes an argument, that can stand for the other half as it is: `long long
/// f(int low, int *high)` sets the second register alone. SPARC code copies all
/// registers of its window at the end, so nothing is said of it.
pub(crate) fn makes_second(ir: &FunctionIr, convention: CallConvention) -> bool {
    use CallConvention::{Sparc32, Sparc64};
    if !passes_argument(convention) || matches!(convention, Sparc32 | Sparc64) {
        return false;
    }
    let second = super::call_results::extra_result_registers(convention).first();
    second.is_some_and(|second| {
        super::shared_results::written_unread(ir, second, true) != Some(false)
    })
}

/// What one body says of the registers of its result.
#[derive(Debug, Clone)]
pub(crate) struct LeftBody {
    pub left: OwnLeft,
    /// [`makes_result`].
    pub makes: bool,
    /// [`makes_second`], asked where the body does not write the first register.
    pub makes_second: bool,
}

/// The blocks of a lifted body, to be walked from its returns backwards.
struct Body<'a> {
    ir: &'a FunctionIr,
    before: Vec<Vec<usize>>,
    /// The blocks that end in a return.
    returns: Vec<usize>,
    /// The blocks with a successor that is not in the body.
    outside: Vec<usize>,
    /// Where jumps out of the body lead, each with its block.
    jumps: Vec<(usize, Place)>,
    /// The graph does not say where a path goes on.
    open: bool,
    /// A path ends, or goes on through a table, in a way that only a complete
    /// graph is right about.
    unclear: bool,
}

impl<'a> Body<'a> {
    fn new(ir: &'a FunctionIr) -> Self {
        let index: BTreeMap<u64, usize> = ir
            .blocks
            .iter()
            .enumerate()
            .map(|(at, block)| (block.start, at))
            .collect();
        let mut body = Self {
            ir,
            before: vec![Vec::new(); ir.blocks.len()],
            returns: Vec::new(),
            outside: Vec::new(),
            jumps: Vec::new(),
            open: false,
            unclear: false,
        };
        for (at, block) in ir.blocks.iter().enumerate() {
            for successor in &block.successors {
                match index.get(successor) {
                    Some(&next) => body.before[next].push(at),
                    None => {
                        body.open = true;
                        body.outside.push(at);
                    }
                }
            }
            let Some(last) = block.instructions.last() else {
                body.open |= block.successors.is_empty();
                continue;
            };
            let mut ends = calls(last);
            for effect in &last.effects {
                let target = match effect {
                    effect if is_return(effect) => {
                        body.returns.push(at);
                        ends = true;
                        continue;
                    }
                    Effect::Branch { target, .. } => match place(target, last) {
                        Some(Place::Address(address)) => address,
                        Some(slot) => {
                            body.jumps.push((at, slot));
                            ends = true;
                            continue;
                        }
                        None => {
                            // Through a table, or a pointer.
                            body.unclear = true;
                            body.open |= block.successors.is_empty();
                            continue;
                        }
                    },
                    Effect::Aarch64Branch { target, .. }
                    | Effect::Arm32Branch { target, .. }
                    | Effect::MipsBranch { target, .. }
                    | Effect::RiscvBranch { target, .. }
                    | Effect::X86CountBranch { target, .. } => *target,
                    _ => continue,
                };
                ends = true;
                if !index.contains_key(&target) {
                    body.jumps.push((at, Place::Address(target)));
                }
            }
            body.unclear |= !ends && block.successors.is_empty();
        }
        body
    }

    /// Follows what is in `register` at the end of the blocks `ends` backwards
    /// along every path, until `step` says that it ends at an instruction.
    /// `entered` is told of a path that reaches the entry. SPARC code moves the
    /// value with the register window: both are given the name it has there.
    fn back(
        &self,
        ends: Vec<usize>,
        register: &'static str,
        mut step: impl FnMut(&InstructionIr, &'static str) -> bool,
        mut entered: impl FnMut(&'static str),
    ) {
        let inner = in_window(register);
        let mut seen = vec![[false; 2]; self.ir.blocks.len()];
        for &at in &ends {
            seen[at][0] = true;
        }
        // Each block with whether the value is in the inner window behind it.
        let mut waiting: Vec<(usize, bool)> = ends.into_iter().map(|at| (at, false)).collect();
        while let Some((at, mut inside)) = waiting.pop() {
            let block = &self.ir.blocks[at];
            let mut code = block.instructions.iter().rev();
            let goes_on = code.all(|instruction| {
                let Some(inner) = inner else {
                    return step(instruction, register);
                };
                let (here, there) = match inside {
                    true => (inner, register),
                    false => (register, inner),
                };
                if shifts(instruction, there, here) {
                    inside = !inside;
                    return true;
                }
                // A function called keeps the window of its caller.
                inside && calls(instruction) || step(instruction, here)
            });
            if !goes_on {
                continue;
            }
            if block.start == self.ir.entry {
                entered(inner.filter(|_| inside).unwrap_or(register));
            }
            for &next in &self.before[at] {
                if !std::mem::replace(&mut seen[next][usize::from(inside)], true) {
                    waiting.push((next, inside));
                }
            }
        }
    }

    /// Whether a path writes `register` and reads it nowhere before a return,
    /// or may.
    fn makes(&self, register: &'static str) -> bool {
        let mut made = false;
        let schema = self.ir.schema_version;
        self.back(
            self.returns.clone(),
            register,
            |instruction, register| match last_touch(instruction, schema, register) {
                Touch::Writes | Touch::Unknown => {
                    made = true;
                    false
                }
                Touch::Calls(_) => false,
                // What is read was not made for the return.
                Touch::None => !reads(instruction, schema, register),
            },
            |_| {},
        );
        made
    }

    fn makes_float(&self, convention: CallConvention) -> bool {
        // The IR does not follow the x87 stack.
        let x87 = matches!(
            convention,
            CallConvention::I386(_) | CallConvention::SysvAmd64
        );
        let mut made = false;
        if x87 {
            self.back(
                self.returns.clone(),
                "",
                |instruction, _| {
                    made |= is_x87(instruction);
                    !made && !calls(instruction)
                },
                |_| {},
            );
        }
        made || self.makes(float_result(convention))
    }
}

/// The name that the register in which a SPARC function gets its first argument
/// and leaves its result has behind a `save` of its own. A function without one
/// works in the window of its caller.
fn in_window(register: &str) -> Option<&'static str> {
    match register {
        "sparc_o0" => Some("sparc_i0"),
        "sparc32_o0" => Some("sparc32_i0"),
        _ => None,
    }
}

/// Whether an instruction moves the register window and `to` has behind it what
/// `from` had in front of it.
fn shifts(instruction: &InstructionIr, from: &str, to: &str) -> bool {
    let is = |location: &Location, name: &str| matches!(location, Location::Register { slice } if *slice.root == *name);
    let mut effects = instruction.effects.iter();
    super::shared_results::moves_window(instruction)
        && effects.any(|effect| match effect {
            Effect::Write {
                destination, value, ..
            } => {
                is(destination, to)
                    && matches!(value, Value::Read { location } if is(location, from))
            }
            _ => false,
        })
}

/// Whether a register is read behind the calls of a body, before it is written
/// or another call follows; `true` as well where that is not known.
///
/// One walk over the body answers for the end of every block, so that a
/// question only looks at the instructions between its call and the next one.
struct ReadBehind<'a> {
    ir: &'a FunctionIr,
    register: &'static str,
    /// By block: whether it is read so behind the block's last instruction.
    at_end: Vec<bool>,
}

impl<'a> ReadBehind<'a> {
    fn new(body: &Body<'a>, register: &'static str) -> Self {
        let ir = body.ir;
        let first: Vec<Option<bool>> = ir
            .blocks
            .iter()
            .map(|block| reads_first(&block.instructions, ir.schema_version, register))
            .collect();
        let mut at_end = vec![false; first.len()];
        for &at in &body.outside {
            at_end[at] = true;
        }
        // The blocks it is read from the start of. Each is looked at once.
        let mut waiting: Vec<usize> = (0..first.len())
            .filter(|&at| first[at].unwrap_or(at_end[at]))
            .collect();
        while let Some(at) = waiting.pop() {
            for &previous in &body.before[at] {
                if !std::mem::replace(&mut at_end[previous], true) && first[previous].is_none() {
                    waiting.push(previous);
                }
            }
        }
        Self {
            ir,
            register,
            at_end,
        }
    }

    /// The answer for the call `insn`.
    fn call(&self, insn: &Insn) -> bool {
        let block = insn.ir_block as usize;
        let instructions = self.ir.blocks.get(block).and_then(|block| {
            let call = insn.ir_index as usize;
            block.instructions.get(call..)
        });
        let Some([call, behind @ ..]) = instructions else {
            return true;
        };
        if call.address != insn.address {
            return true;
        }
        reads_first(behind, self.ir.schema_version, self.register).unwrap_or(self.at_end[block])
    }
}

/// Whether the first of `instructions` that calls a function or does something
/// with `register` reads it, or may. `None` where none of them is such a one.
fn reads_first(instructions: &[InstructionIr], schema: u32, register: &str) -> Option<bool> {
    instructions.iter().find_map(|instruction| {
        if calls(instruction) {
            // It finds the register as it is.
            Some(false)
        } else if reads(instruction, schema, register) {
            Some(true)
        } else {
            (last_touch(instruction, schema, register) != Touch::None).then_some(false)
        }
    })
}

/// Whether an instruction is one of the x87 unit: its first byte, behind the
/// prefixes, is one of eight.
fn is_x87(instruction: &InstructionIr) -> bool {
    let bytes = instruction.bytes.digits();
    let mut pairs = bytes.chunks_exact(2);
    let prefixes: [&[u8]; 9] = [
        b"26", b"2e", b"36", b"3e", b"64", b"65", b"66", b"67", b"9b",
    ];
    let first = pairs.find(|pair| !prefixes.contains(pair));
    first.is_some_and(|pair| pair[0] == b'd' && matches!(pair[1], b'8'..=b'9' | b'a'..=b'f'))
}

fn calls(instruction: &InstructionIr) -> bool {
    let mut effects = instruction.effects.iter();
    effects.any(|effect| matches!(effect, Effect::Call { .. } | Effect::AbiCall { .. }))
}

/// Where a call or a jump leads, if its instruction says so.
fn place(target: &ControlTarget, instruction: &InstructionIr) -> Option<Place> {
    match target {
        ControlTarget::Direct { address } => Some(Place::Address(*address)),
        ControlTarget::Indirect { value } => {
            if let Some(import) = &instruction.pe_import {
                return Some(Place::Slot(import.target.slot_address));
            }
            let Value::Read { location } = value else {
                return None;
            };
            let Location::Memory { address, .. } = &**location else {
                return None;
            };
            (address.base.is_none() && address.index.is_none() && address.segment.is_none())
                .then(|| u64::try_from(address.displacement).ok())?
                .map(Place::Slot)
        }
    }
}

/// The last thing an instruction does with a register.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Touch {
    None,
    Writes,
    /// It calls a function, if that is known, and what is in the register
    /// behind the call is what the function left.
    Calls(Option<Place>),
    Unknown,
}

fn last_touch(instruction: &InstructionIr, schema: u32, register: &str) -> Touch {
    let mut known = !is_open(instruction);
    let mut written = false;
    for effect in &instruction.effects {
        match effect {
            Effect::AbiCall { target, .. } | Effect::Call { target } => {
                return Touch::Calls(place(target, instruction));
            }
            Effect::BoundedOpaque { registers, .. } => {
                written |= registers.iter().any(|name| &**name == register);
            }
            _ => {
                known &=
                    registers(effect, schema, |_| {}, |root| written |= root == register).is_some();
            }
        }
    }
    match (written, known) {
        (true, _) => Touch::Writes,
        (false, true) => Touch::None,
        (false, false) => Touch::Unknown,
    }
}

fn reads(instruction: &InstructionIr, schema: u32, register: &str) -> bool {
    let mut read = is_open(instruction);
    for effect in &instruction.effects {
        let known = registers(effect, schema, |root| read |= root == register, |_| {}).is_some();
        // What an instruction reads that is not modeled is not known: it may
        // be this.
        read |= !known || matches!(effect, Effect::BoundedOpaque { .. });
    }
    read
}

/// Whether the straight path from `entry` to a return, by the instruction words
/// of AArch64 alone (`word` gives the one at an address), leaves in X0 what an
/// instruction wrote, and has nothing to do with an address in X8. Then the
/// function leaves a value of its own ([`Left::Value`]), and its body need not
/// be read. `false` says nothing.
pub(crate) fn leaves_value(entry: u64, word: impl Fn(u64) -> Option<[u8; 4]>) -> bool {
    use iced_x86::FlowControl;

    use super::pair_results::{Access, word_access};
    let mut own = false;
    // X8 has not been written, and can hold the address of a result.
    let mut received = true;
    let mut address = entry;
    for _ in 0..MAX_WORDS {
        let Some(bytes) = word(address) else {
            return false;
        };
        let Some((access, flow)) = word_access(bytes, 0) else {
            return false;
        };
        if received {
            match word_access(bytes, 8) {
                Some((Access::None, _)) => {}
                Some((Access::Write, _)) => received = false,
                _ => return false,
            }
        }
        address = match flow {
            FlowControl::Return => return own,
            FlowControl::Call | FlowControl::IndirectCall => {
                if received {
                    return false;
                }
                own = false;
                address.wrapping_add(4)
            }
            FlowControl::Next | FlowControl::ConditionalBranch => {
                own |= access == Access::Write;
                address.wrapping_add(4)
            }
            FlowControl::UnconditionalBranch => {
                let raw = u32::from_le_bytes(bytes);
                match super::pair_results::branch_target(address, raw) {
                    // A loop, or another function.
                    Some(target) if target > address => target,
                    _ => return false,
                }
            }
            _ => return false,
        };
    }
    false
}

/// Joins followed from the result of one call.
const MAX_JOINS: usize = 256;
/// Names one note lists.
const MAX_NAMES: usize = 3;

/// The results of calls that [`forget`] took out of a function, and the jumps
/// to callees without one.
#[derive(Debug, Clone, Default)]
pub(crate) struct Leftovers {
    /// The calls, by their instructions.
    calls: Vec<Leftover>,
    /// The jumps, by their instructions.
    jumps: Vec<Jump>,
}

/// A jump to a callee without a result.
#[derive(Debug, Clone)]
struct Jump {
    instruction: InsnIx,
    callee: VoidCallee,
    /// The callee leaves the register as the jump finds it.
    keeps: bool,
}

#[derive(Debug, Clone)]
struct Leftover {
    cause: InsnIx,
    callee: VoidCallee,
    /// A return hands on what the callee left.
    returned: bool,
}

impl Leftovers {
    /// The callees whose leftover would have been a result.
    pub(super) fn returned(&self) -> Vec<VoidCallee> {
        let mut callees: Vec<VoidCallee> = Vec::new();
        for call in self.calls.iter().filter(|call| call.returned) {
            if !callees.contains(&call.callee) {
                callees.push(call.callee.clone());
            }
        }
        callees
    }

    /// The callee of the jump at an instruction, if it returns nothing.
    pub(super) fn jump(&self, instruction: InsnIx) -> Option<&VoidCallee> {
        let mut jumps = self.jumps.iter();
        jumps
            .find(|jump| jump.instruction == instruction)
            .map(|jump| &jump.callee)
    }
}

fn kept_jumps(function: &Function) -> impl Iterator<Item = InsnIx> + '_ {
    let jumps = function.leftovers.iter().flat_map(|found| &found.jumps);
    jumps.filter(|jump| jump.keeps).map(|jump| jump.instruction)
}

/// Whether the tail call that ends `block` leads to a function that leaves the
/// result register as it finds it.
pub(super) fn keeps_at_jump(function: &Function, block: &Block) -> bool {
    let last = (block.first_insn + block.insn_count).checked_sub(1);
    kept_jumps(function).any(|jump| Some(jump) == last)
}

/// Whether a tail call of `function` does.
pub(super) fn a_jump_keeps(function: &Function) -> bool {
    kept_jumps(function).next().is_some()
}

/// Who takes each value of a function.
struct Takers {
    /// The values that are made of it.
    values: Users,
    /// The blocks whose end reads it.
    ends: Users,
}

impl Takers {
    fn new(function: &Function) -> Self {
        Self {
            values: Users::new(function),
            ends: Users::ends(function),
        }
    }
}

/// Where the value of a register behind a call goes, through joins.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Reach {
    /// An instruction reads it, or it was not followed to its end.
    read: bool,
    /// A return hands it to the caller.
    returned: bool,
    /// A call finds it in the same register, which is one for an argument.
    passed: bool,
    /// An instruction writes the low bits of the register, and the rest stays
    /// (`mov al, 1`).
    kept_above: bool,
}

impl Reach {
    fn of(function: &Function, takers: &Takers, value: ValueId, var: VarId) -> Self {
        let mut found = Self::default();
        let mut set = vec![value];
        let mut at = 0;
        while at < set.len() {
            let id = set[at];
            at += 1;
            for &user in takers.values.of(id) {
                match &function.value(user).op {
                    Op::Phi { .. } if set.contains(&user) => {}
                    Op::Phi { .. } if set.len() < MAX_JOINS => set.push(user),
                    Op::Insert { lo: 0, into, v } if *into == id && *v != id => {
                        found.kept_above = true;
                        match set.len() < MAX_JOINS {
                            _ if set.contains(&user) => {}
                            true => set.push(user),
                            false => found.read = true,
                        }
                    }
                    Op::Call(site) => found.call(site, id, var),
                    _ => found.read = true,
                }
            }
            for &block in takers.ends.of(id) {
                found.end(&function.blocks[block as usize].term, id, var);
            }
        }
        found
    }

    /// The end `term` of a block reads `id`.
    fn end(&mut self, term: &Terminator, id: ValueId, var: VarId) {
        match term {
            Terminator::Return { values, target, .. } => {
                let back = *target == Some(id);
                self.read |= back;
                self.returned |= !back || values.iter().any(|&(_, value)| value == id);
            }
            Terminator::TailCall { site, .. } => self.call(site, id, var),
            // The state other exits leave is what a caller may look at.
            Terminator::IndirectJump { target, .. } => self.read |= *target == id,
            Terminator::Unrecovered { .. } => {}
            _ => self.read = true,
        }
    }

    fn call(&mut self, site: &CallSite, id: ValueId, var: VarId) {
        if let Target::Indirect { value } = site.target {
            self.read |= value == id;
        }
        for arg in &site.args {
            if arg.value == id {
                // Behind a write the function put it there itself.
                let left = arg.loc == ArgLoc::Register(var) && !arg.written;
                self.passed |= left;
                self.read |= !left;
            }
        }
    }
}

/// Takes the results of calls out of `function`, built from `ir`, whose callee
/// has none. Such a value becomes an unknown of its register, listed in
/// `Function::void_leftovers`: a return it reaches gives no result, no call
/// takes it for an argument, and whatever else reads it reads an unknown.
///
/// A callee whose name says that it returns nothing leaves none wherever the
/// register is read. What the code of another one left there is asked only
/// where no instruction reads the register: one that does says that there is a
/// result. The text of an x86-64 callee answers for its code, which is asked
/// where the text does not say (`library_types`).
///
/// Behind a callee whose code keeps the register and whose text is `void`, the
/// value is the one that was there in front of the call ([`keep`]).
///
/// A function that may return a floating-point value keeps what its returns
/// show: that value is not in this register.
pub(super) fn forget(
    function: &mut Function,
    ir: &FunctionIr,
    side: Option<&GraphSideInfo>,
    profile: &SemanticProfile,
    callees: &dyn CalleeSource,
) {
    let family = side.and_then(|side| Family::for_format(&side.format));
    let Some(convention) = super::calls::function_convention(ir, side, profile) else {
        return;
    };
    let Some(register) = super::ssa_build::integer_return_register(convention) else {
        return;
    };
    if super::calls::is_go_register_convention(convention) {
        return;
    }
    let by_text = matches!(
        convention,
        CallConvention::SysvAmd64 | CallConvention::MicrosoftX64
    );
    let same = |site: &CallSite| {
        site.convention.is_some_and(|convention| {
            !super::calls::is_go_register_convention(convention)
                && super::ssa_build::integer_return_register(convention).is_some()
        })
    };
    let argument = passes_argument(convention);
    let runtime = profile.has_outputs_027();
    if !by_text {
        let arguments = copied_arguments(convention, profile).unwrap_or_default();
        keep(
            function, family, runtime, callees, argument, arguments, same,
        );
    }
    let mut body = None;
    let mut read_behind = None;
    let mut takers = None;
    let mut found = Leftovers::default();
    let mut values = Vec::new();
    for (id, value) in function.values.iter().enumerate() {
        let Op::CallResult {
            call,
            loc: RetLoc::Integer(var),
        } = value.op
        else {
            continue;
        };
        if value.uses == 0 {
            continue;
        }
        let id = id as ValueId;
        let Op::Call(site) = &function.value(call).op else {
            continue;
        };
        let origin = function.value(call).origin;
        let Some(&cause) = function.origins.members(origin).first() else {
            continue;
        };
        if !same(site) {
            continue;
        }
        let named = declared(function, site, cause, family, runtime, callees);
        if named.is_none() && by_text {
            continue;
        }
        let takers = takers.get_or_insert_with(|| Takers::new(function));
        let reach = Reach::of(function, takers, id, var);
        if reach.kept_above && !reach.read {
            // The result is the part that is written.
            continue;
        }
        let callee = match named {
            Some(callee) if reach.read || reach.returned || reach.passed => callee,
            None if !reach.read && (reach.returned || reach.passed) => {
                let read_behind = read_behind.get_or_insert_with(|| {
                    ReadBehind::new(body.get_or_insert_with(|| Body::new(ir)), register)
                });
                let insn = function.insns.get(cause as usize);
                let read = insn.is_none_or(|insn| read_behind.call(insn));
                match (!read)
                    .then(|| by_code(site, argument, runtime, callees))
                    .flatten()
                {
                    Some(callee) => callee,
                    None => continue,
                }
            }
            _ => continue,
        };
        found.calls.push(Leftover {
            cause,
            callee,
            returned: reach.returned,
        });
        values.push((id, var));
    }
    for block in &function.blocks {
        let Terminator::TailCall { site, .. } = &block.term else {
            continue;
        };
        let Some(last) = (block.first_insn + block.insn_count).checked_sub(1) else {
            continue;
        };
        if !same(site) {
            continue;
        }
        let mut callee = declared(function, site, last, family, runtime, callees);
        let mut keeps = false;
        if callee.is_none() && !by_text {
            keeps = argument && no_result(site, runtime, callees) == Some(NoResult::Kept);
            callee = if keeps {
                shown_name(site, callees)
            } else {
                by_code(site, argument, runtime, callees)
            };
        }
        if let Some(callee) = callee {
            found.jumps.push(Jump {
                instruction: last,
                callee,
                keeps,
            });
        }
    }
    if found.calls.iter().any(|call| call.returned) || !found.jumps.is_empty() {
        let body = body.get_or_insert_with(|| Body::new(ir));
        if body.makes_float(convention) {
            let returned: Vec<bool> = found.calls.iter().map(|call| call.returned).collect();
            let mut keep = returned.iter().map(|returned| !returned);
            values.retain(|_| keep.next().unwrap_or(false));
            found.calls.retain(|call| !call.returned);
            found.jumps.clear();
        }
    }
    if found.calls.is_empty() && found.jumps.is_empty() {
        return;
    }
    for (call, &(id, var)) in found.calls.iter().zip(&values) {
        let cause = call.cause;
        let value = &mut function.values[id as usize];
        value.op = Op::Unknown { var, cause };
        value.basis = Basis::Unknown;
        if !function.void_leftovers.contains(&cause) {
            function.void_leftovers.push(cause);
        }
    }
    if !values.is_empty() {
        function.recount();
    }
    function.leftovers = Some(Box::new(found));
}

/// Puts in the place of a call's result what the register held in front of the
/// call, where the code of the callee keeps it there and shows no result.
/// `same` says of a call that its result is in the register, and `argument` that
/// the register passes one; `arguments` are the registers that do
/// ([`with_a_value`]). A callee whose name says that it returns nothing is left
/// to [`forget`].
fn keep(
    function: &mut Function,
    family: Option<Family>,
    runtime: bool,
    callees: &dyn CalleeSource,
    argument: bool,
    arguments: &[&str],
    same: impl Fn(&CallSite) -> bool,
) {
    let mut found = InFront::new();
    for (id, value) in function.values.iter().enumerate() {
        let Op::CallResult {
            call,
            loc: RetLoc::Integer(var),
        } = value.op
        else {
            continue;
        };
        let Op::Call(site) = &function.value(call).op else {
            continue;
        };
        let origin = function.value(call).origin;
        let Some(&cause) = function.origins.members(origin).first() else {
            continue;
        };
        if value.uses == 0
            || !same(site)
            || declared(function, site, cause, family, runtime, callees).is_some()
            || !keeps_result(site, runtime, callees)
        {
            continue;
        }
        if let Some(before) = in_front(site, var) {
            found.insert(id as ValueId, before);
        }
    }
    if !argument {
        found = with_a_value(function, found, arguments, |_| false);
    }
    put_in_place(function, &found);
}

/// Results of calls, each with what the register of the result held in front of
/// the call and whether the function wrote it.
type InFront = BTreeMap<ValueId, (ValueId, bool)>;

fn in_front(site: &CallSite, var: VarId) -> Option<(ValueId, bool)> {
    let mut args = site.args.iter();
    let arg = args.find(|arg| arg.loc == ArgLoc::Register(var))?;
    Some((arg.value, arg.written))
}

/// What was there can be such a result as well: for each, the value in front of
/// all the calls that stand behind each other. Each is defined behind its call,
/// so the way leads back to the entry.
fn at_first(found: &InFront) -> InFront {
    let mut first = InFront::new();
    let mut way: Vec<ValueId> = Vec::new();
    for &last in found.keys() {
        let mut id = last;
        let value = loop {
            if let Some(&known) = first.get(&id) {
                break known;
            }
            let before = found[&id];
            way.push(id);
            if !found.contains_key(&before.0) || way.len() > found.len() {
                break before;
            }
            id = before.0;
        };
        first.extend(way.drain(..).map(|id| (id, value)));
    }
    first
}

/// Those with a value of the function in front of them, on one path at least.
/// What the function received in a register that passes no argument is none, and
/// `left` says of other values that they are none. An argument it received in
/// one of the registers `arguments` names is a value: the function copied it
/// into the register of the result (`mov rax, rdi`).
fn with_a_value(
    function: &Function,
    found: InFront,
    arguments: &[&str],
    left: impl Fn(ValueId) -> bool,
) -> InFront {
    let first = at_first(&found);
    let is_argument = |var: VarId| arguments.iter().any(|name| function.var_is(var, name));
    let is_value = |id: ValueId| {
        let mut set = vec![id];
        let mut at = 0;
        while at < set.len() {
            match &function.value(set[at]).op {
                Op::LiveIn(var) if is_argument(*var) => return true,
                Op::LiveIn(_) | Op::Unknown { .. } => {}
                _ if left(set[at]) => {}
                Op::Phi { inputs, .. } if set.len() < MAX_JOINS => {
                    for &(_, input) in inputs {
                        // Behind a call that keeps it, it is what was in front.
                        let input = first.get(&input).map_or(input, |&(value, _)| value);
                        if !set.contains(&input) {
                            set.push(input);
                        }
                    }
                }
                _ => return true,
            }
            at += 1;
        }
        false
    };
    let mut with = found;
    with.retain(|id, _| first.get(id).is_some_and(|&(value, _)| is_value(value)));
    with
}

/// Marks the jumps `tails` of x86-64 code, by block, behind which the function
/// can have a result although the callee's text is `void`: `mov eax, 7; jmp f`
/// returns 7 where `f` leaves RAX alone. The text goes on to show the call as
/// the result, as it did up to 0.2.6.
///
/// A jump stays unmarked only where the callee's code shows that it writes over
/// the register. The register of a floating-point result is not looked at, so
/// all are marked in a function that returns such a value on another way.
pub(super) fn keep_at_jumps(function: &mut Function, callees: &dyn CalleeSource, tails: &[u32]) {
    let float = function.blocks.iter().any(|block| match &block.term {
        Terminator::Return { values, .. } => super::emit::returned_at(function, values)
            .is_some_and(|(place, _)| matches!(place, RetLoc::Vector(_))),
        _ => false,
    });
    let mut found = Vec::new();
    for &at in tails {
        let Some(block) = function.blocks.get(at as usize) else {
            continue;
        };
        let Terminator::TailCall { site, .. } = &block.term else {
            continue;
        };
        if (float || !writes_over(site, callees))
            && let Some(callee) = shown_name(site, callees)
            && let Some(instruction) = (block.first_insn + block.insn_count).checked_sub(1)
        {
            found.push(Jump {
                instruction,
                callee,
                keeps: true,
            });
        }
    }
    if !found.is_empty() {
        let leftovers = function.leftovers.get_or_insert_with(Default::default);
        leftovers.jumps.extend(found);
    }
}

/// Whether the code that `site` leads to is known to leave nothing in the
/// register of the result, also where that code is behind a stub for a function
/// of the file.
fn writes_over(site: &CallSite, callees: &dyn CalleeSource) -> bool {
    let Target::Direct { address } = site.target else {
        return false;
    };
    let writes = |address| callees.no_result(address, true) == Some(NoResult::Leftover);
    writes(address) || callees.export_definition(address).is_some_and(writes)
}

fn put_in_place(function: &mut Function, found: &InFront) -> InFront {
    if found.is_empty() {
        return InFront::new();
    }
    let first = at_first(found);
    let stands = |id: ValueId| first.get(&id).map_or(id, |&(value, _)| value);
    // Whether the function wrote what a later call finds there.
    let written = |site: &mut CallSite| {
        for arg in &mut site.args {
            if let Some(&(_, written)) = first.get(&arg.value) {
                arg.written = written;
            }
        }
    };
    for value in &mut function.values {
        if let Op::Call(site) = &mut value.op {
            written(site);
        }
        value.op.map_operands(stands);
    }
    for block in &mut function.blocks {
        if let Terminator::TailCall { site, .. } = &mut block.term {
            written(site);
        }
        block.term.map_operands(stands);
    }
    function.recount();
    first
}

/// The same as [`keep`] on x86-64, after the calls are typed. `typed` lists the
/// results of callees that return nothing. Of those whose own text says it, the
/// code is asked only where a return or an instruction takes what is in the
/// register. `runtime` is that of [`CalleeSource::no_result`].
///
/// With `arguments`, the answer of [`copied_arguments`], the code is asked about
/// every other callee as well: a text says nothing of its result where it is
/// partial, where many others were asked before it, and where it hands on what
/// a function without a result left. The arguments in the table of the calls are
/// put in place then too: a call can take what is in the register.
pub(super) fn keep_typed(
    function: &mut Function,
    runtime: bool,
    table: &mut super::calls::CallTable,
    callees: &dyn CalleeSource,
    typed: &[(ValueId, VoidCallee)],
    arguments: Option<&[&str]>,
) {
    let mut takers = None;
    let mut found = InFront::new();
    let mut waiting: Vec<ValueId> = Vec::new();
    // Each with whether its callee's own text says that it returns nothing.
    let mut listed: BTreeMap<ValueId, bool> = BTreeMap::new();
    for (id, callee) in typed {
        *listed.entry(*id).or_default() |= callee.from_body;
    }
    let by_text = |id: ValueId| listed.get(&id) == Some(&true);
    let result_of = |function: &Function, id: ValueId| match function.value(id).op {
        Op::CallResult {
            call,
            loc: RetLoc::Integer(var),
        } => Some((call, var)),
        _ => None,
    };
    let keeps = |function: &Function, call: ValueId| match &function.value(call).op {
        Op::Call(site) => keeps_result(site, runtime, callees),
        _ => false,
    };
    // Nearly no callee keeps the register, so its code is asked first.
    let mut ask = |id: ValueId, call: ValueId, var: VarId| {
        if !keeps(function, call) {
            return;
        }
        let takers = takers.get_or_insert_with(|| Takers::new(function));
        let reach = Reach::of(function, takers, id, var);
        if reach.returned || reach.read {
            waiting.push(id);
        }
    };
    for (id, callee) in typed {
        if let Some((call, var)) = result_of(function, *id).filter(|_| callee.from_body) {
            ask(*id, call, var);
        }
    }
    if arguments.is_some() {
        for (id, value) in function.values.iter().enumerate() {
            let id = id as ValueId;
            if value.uses != 0
                && !by_text(id)
                && let Some((call, var)) = result_of(function, id)
                && let Op::Call(site) = &function.value(call).op
                && matches!(site.target, Target::Direct { .. })
                && in_front(site, var).is_some_and(|(before, _)| {
                    !matches!(
                        function.value(before).op,
                        Op::LiveIn(same) if same == var
                    ) && !matches!(function.value(before).op, Op::Unknown { .. })
                })
            {
                ask(id, call, var);
            }
        }
    }
    while let Some(id) = waiting.pop() {
        let Some((call, var)) = result_of(function, id) else {
            continue;
        };
        let Op::Call(site) = &function.value(call).op else {
            continue;
        };
        if !keeps(function, call) {
            continue;
        }
        let Some(before) = in_front(site, var) else {
            continue;
        };
        found.insert(id, before);
        if (by_text(before.0) || arguments.is_some()) && !found.contains_key(&before.0) {
            waiting.push(before.0);
        }
    }
    if !found.is_empty() {
        // Each of `typed` that is not in `found` is a leftover.
        let left = |id: ValueId| listed.contains_key(&id);
        let found = with_a_value(function, found, arguments.unwrap_or_default(), left);
        let first = put_in_place(function, &found);
        if arguments.is_some() {
            table.replace_arguments(|id| first.get(&id).map_or(id, |&(value, _)| value));
        }
    }
}

/// The same for the results `typed` lists after the calls are typed, whose
/// callees return nothing by their declarations or their own texts. Only those
/// that no instruction reads and a return hands on are taken out: where
/// another path has a value, `readable_declarations::forget_void_results`
/// leaves them all.
pub(super) fn forget_typed(
    function: &mut Function,
    ir: &FunctionIr,
    side: Option<&GraphSideInfo>,
    profile: &SemanticProfile,
    typed: &[(ValueId, VoidCallee)],
) {
    let still_there = |&(id, _): &(ValueId, VoidCallee)| {
        matches!(
            function.value(id).op,
            Op::CallResult {
                loc: RetLoc::Integer(_),
                ..
            }
        )
    };
    if !typed.iter().any(still_there) {
        return;
    }
    let Some(convention) = super::calls::function_convention(ir, side, profile) else {
        return;
    };
    let Some(register) = super::ssa_build::integer_return_register(convention) else {
        return;
    };
    let body = Body::new(ir);
    if body.makes_float(convention) {
        return;
    }
    let mut read_behind = None;
    let mut takers = None;
    let mut found = Vec::new();
    for (id, callee) in typed {
        let Op::CallResult {
            call,
            loc: RetLoc::Integer(var),
        } = function.value(*id).op
        else {
            continue;
        };
        let origin = function.value(call).origin;
        let Some(&cause) = function.origins.members(origin).first() else {
            continue;
        };
        let Some(insn) = function.insns.get(cause as usize) else {
            continue;
        };
        let takers = takers.get_or_insert_with(|| Takers::new(function));
        let reach = Reach::of(function, takers, *id, var);
        if !reach.returned || reach.read || reach.passed || reach.kept_above {
            continue;
        }
        let read_behind = read_behind.get_or_insert_with(|| ReadBehind::new(&body, register));
        if !read_behind.call(insn) {
            found.push((*id, var, cause, callee.clone()));
        }
    }
    if found.is_empty() {
        return;
    }
    let mut leftovers = function.leftovers.take().unwrap_or_default();
    for (id, var, cause, callee) in found {
        let value = &mut function.values[id as usize];
        value.op = Op::Unknown { var, cause };
        value.basis = Basis::Unknown;
        if !function.void_leftovers.contains(&cause) {
            function.void_leftovers.push(cause);
        }
        leftovers.calls.push(Leftover {
            cause,
            callee,
            returned: true,
        });
    }
    function.leftovers = Some(leftovers);
    function.recount();
}

/// The callee of the call or jump at `instruction`, where its name says that
/// it returns nothing. `runtime` asks for the names of the runtimes as well.
fn declared(
    function: &Function,
    site: &CallSite,
    instruction: InsnIx,
    family: Option<Family>,
    runtime: bool,
    callees: &dyn CalleeSource,
) -> Option<VoidCallee> {
    let named = |callee: Callee<'_>, name: &dyn Fn() -> Option<String>| {
        let void = callees.declared_void(&callee) || runtime && callees.runtime_void(&callee);
        void.then_some(())?;
        Some(VoidCallee {
            name: name()?,
            by_symbol: callees.prototype(&callee).is_none(),
            from_body: false,
        })
    };
    let value = match site.target {
        Target::Direct { address } => {
            return named(Callee::Address(address), &|| callees.name(address));
        }
        Target::Indirect { value } => value,
    };
    let import = function.insns.get(instruction as usize)?.import;
    if let Some(import) = import.and_then(|import| function.imports.get(import as usize)) {
        let name = &import.target.name.as_ref()?.text;
        return is_declared(family, Some(&import.target.library.text), name).then(|| VoidCallee {
            name: name.to_string(),
            by_symbol: false,
            from_body: false,
        });
    }
    let slot = super::calls::loaded_slot(function, value)?;
    named(Callee::Slot(slot), &|| callees.slot_name(slot))
}

/// The same where its code shows it. Where the register passes no `argument`, a
/// callee that keeps it counts too, if the caller had no value there
/// ([`keep`]).
fn by_code(
    site: &CallSite,
    argument: bool,
    runtime: bool,
    callees: &dyn CalleeSource,
) -> Option<VoidCallee> {
    let nothing = match no_result(site, runtime, callees)? {
        NoResult::Leftover => true,
        NoResult::Kept => !argument,
    };
    nothing.then(|| shown_name(site, callees)).flatten()
}

/// Whether it is [`NoResult::Kept`].
fn keeps_result(site: &CallSite, runtime: bool, callees: &dyn CalleeSource) -> bool {
    match site.target {
        Target::Direct { address } => callees.keeps_result(address, runtime),
        _ => false,
    }
}

fn no_result(site: &CallSite, runtime: bool, callees: &dyn CalleeSource) -> Option<NoResult> {
    match site.target {
        Target::Direct { address } => callees.no_result(address, runtime),
        Target::Indirect { .. } => None,
    }
}

/// A callee whose code shows that it returns nothing, by the name it has in the
/// text.
fn shown_name(site: &CallSite, callees: &dyn CalleeSource) -> Option<VoidCallee> {
    let Target::Direct { address } = site.target else {
        return None;
    };
    Some(VoidCallee {
        name: callees
            .name(address)
            .unwrap_or_else(|| format!("sub_{address:x}")),
        by_symbol: false,
        from_body: true,
    })
}

/// The callee that left in `var` what `op` stands for, if [`forget`] took it
/// out.
fn left_by<'a>(function: &'a Function, var: VarId, op: &Op) -> Option<&'a VoidCallee> {
    let leftovers = function.leftovers.as_deref()?;
    let Op::Unknown { var: same, cause } = op else {
        return None;
    };
    let mut calls = leftovers.calls.iter().filter(|_| *same == var);
    calls
        .find(|call| call.cause == *cause)
        .map(|call| &call.callee)
}

pub(super) fn is_leftover(function: &Function, var: VarId, op: &Op) -> bool {
    left_by(function, var, op).is_some()
}

/// What a return holds in the integer result register where some path leaves
/// there only what a callee without a result left.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct LeftAtReturn {
    /// Another path has a value of the function there: a join of the two.
    pub joined: bool,
    /// The callees.
    names: BTreeSet<String>,
}

impl LeftAtReturn {
    /// What the text says of such a return.
    pub(super) fn note(&self, register: &str) -> String {
        let place = if self.joined { "on one path " } else { "" };
        let names: Vec<&str> = self.names.iter().map(String::as_str).collect();
        let who = match names.as_slice() {
            [name] => (*name).to_owned(),
            [names @ .., last] if names.len() < MAX_NAMES => {
                format!("{} or {last}", names.join(", "))
            }
            _ => "functions without a result".to_owned(),
        };
        format!("{place}{register} holds only what {who} left there")
    }
}

/// The tail calls `tails` of callees without a result, by block, that give the
/// caller nothing: behind a callee that keeps the register
/// ([`keeps_at_jump`]) it finds what the function had there, and the code of
/// one that leaves a floating-point result says more than its declaration.
pub(super) fn ends(function: &Function, tails: &[(u32, VoidCallee)]) -> Vec<(u32, String)> {
    let mut ends = Vec::new();
    if function.float_tail.is_some() {
        return ends;
    }
    for (at, callee) in tails {
        let float = function.float_tails.iter().any(|(tail, _)| tail == at);
        let block = function.blocks.get(*at as usize).filter(|_| !float);
        if block.is_some_and(|block| !keeps_at_jump(function, block)) {
            ends.push((*at, super::calls::sanitize(&callee.name)));
        }
    }
    ends
}

/// `None` where no path does, or where another one holds something that is
/// neither. With `entry`, what the function received in the register is a
/// value it can return.
pub(super) fn left_at_return(
    function: &Function,
    values: &[(RetLoc, ValueId)],
    entry: bool,
) -> Option<LeftAtReturn> {
    left_at_copy(function, values, None, entry)
}

/// The same for one of the places a return is laid out at, where the register
/// holds the value `here`, one of those the return joins.
pub(super) fn left_at_copy(
    function: &Function,
    values: &[(RetLoc, ValueId)],
    here: Option<ValueId>,
    entry: bool,
) -> Option<LeftAtReturn> {
    function.leftovers.as_deref()?;
    let (var, value) = values.iter().find_map(|&(loc, value)| match loc {
        RetLoc::Integer(var) => Some((var, here.unwrap_or(value))),
        _ => None,
    })?;
    let mut own = false;
    let mut names = BTreeSet::new();
    let mut set = vec![value];
    let mut at = 0;
    while at < set.len() {
        let op = &function.value(set[at]).op;
        at += 1;
        if let Some(callee) = left_by(function, var, op) {
            names.insert(super::calls::sanitize(&callee.name));
            continue;
        }
        match op {
            Op::Unknown { .. } => return None,
            Op::LiveIn(same) if *same == var && !entry => return None,
            Op::Phi { inputs, .. } => {
                for &(_, input) in inputs {
                    if !set.contains(&input) {
                        if set.len() == MAX_JOINS {
                            return None;
                        }
                        set.push(input);
                    }
                }
            }
            _ => own = true,
        }
    }
    (!names.is_empty()).then_some(LeftAtReturn { joined: own, names })
}

/// Which values of `function` are leftovers that nothing but returns reads. The
/// text names one where a join takes it (`v1 = unknown_x0_4010`), and nothing
/// is missing there: on that path the function gives its caller no result.
pub(super) fn only_returned(function: &Function) -> Vec<bool> {
    let mut only = vec![false; function.values.len()];
    if function.leftovers.is_none() {
        return only;
    }
    let mut takers = None;
    for (id, only) in only.iter_mut().enumerate() {
        let op = &function.values[id].op;
        if let Op::Unknown { var, .. } = *op
            && is_leftover(function, var, op)
        {
            let takers = takers.get_or_insert_with(|| Takers::new(function));
            let reach = Reach::of(function, takers, id as ValueId, var);
            *only = !reach.read && !reach.passed && !reach.kept_above;
        }
    }
    only
}

#[cfg(test)]
mod tests {
    use super::super::calls::NoCallees;
    use super::super::hir::{Arg, Block, Declared, Fate, Value as HirValue};
    use super::super::pipeline::{self, Context, SsaDocument};
    use super::super::profile;
    use super::super::tail_paths_tests::{Code, graph_of};
    use super::*;
    use crate::ir::{LiftStatus, lift_function_for_profile};

    #[test]
    fn every_global_operator_delete_returns_nothing() {
        for symbol in [
            "_ZdlPv",
            "_ZdaPv",
            "__ZdlPv",
            "_ZdlPvm",
            "_ZdlPvj",
            "_ZdaPvy",
            "_ZdlPvm@CXXABI_1.3.9",
            "_ZdlPv@@GLIBCXX_3.4",
            "_ZdlPvSt11align_val_t",
            "_ZdaPvmSt11align_val_t",
            "_ZdlPvRKSt9nothrow_t",
            "_ZdlPvSt11align_val_tRKSt9nothrow_t",
            "??3@YAXPEAX@Z",
            "??3@YAXPEAX_K@Z",
            "??3@YAXPAXI@Z",
            "??3@YAXPEAXW4align_val_t@std@@@Z",
            "??_V@YAXPEAX@Z",
            "??_V@YAXPAX@Z",
        ] {
            assert!(is_declared(None, None, symbol), "{symbol}");
        }
        for symbol in [
            // operator new, new[], a class's own destructor.
            "_Znwm",
            "_Znam",
            "??2@YAPEAX_K@Z",
            "??_U@YAPEAX_K@Z",
            "_ZN3FooD0Ev",
            // Parts of one, and names that only start alike.
            "_ZdlPv.cold",
            "_ZdlPvmm",
            "_ZdlPvPv",
            "operator_delete",
            "",
        ] {
            assert!(!is_declared(None, None, symbol), "{symbol}");
        }
    }

    #[test]
    fn a_library_row_says_whether_its_function_returns_something() {
        let posix = Some(Family::Posix);
        assert!(is_declared(posix, None, "free"));
        assert!(is_declared(posix, Some("libc.so.6"), "free@GLIBC_2.2.5"));
        assert!(!is_declared(posix, None, "malloc"));
        assert!(!is_declared(posix, None, "no_such_function"));
        assert!(!is_declared(None, None, "free"));
    }

    /// Numbers that are the same in every run.
    struct Draw(u64);

    impl Draw {
        fn below(&mut self, bound: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 32) as usize % bound
        }
    }

    const OTHER: &str = "e30304aa"; // mov x3, x4
    const READ: &str = "e20300aa"; // mov x2, x0
    const WRITE: &str = "200080d2"; // mov x0, #1
    const CALL: &str = "00000094"; // bl
    /// The start of no block.
    const OUTSIDE: usize = 999;

    fn start(block: usize) -> u64 {
        0x10_0000 + 0x100 * block as u64
    }

    /// A body of AArch64 code: the instructions of each block and where it
    /// goes on.
    fn lifted(blocks: &[(&[&str], &[usize])]) -> FunctionIr {
        let code: Vec<Vec<Code<'_>>> = blocks
            .iter()
            .map(|(code, _)| {
                let flow = |bytes: &str| if bytes == CALL { "call" } else { "next" };
                code.iter()
                    .map(|&bytes| (bytes, flow(bytes), &[][..]))
                    .collect()
            })
            .collect();
        let graph: Vec<(u64, &[Code<'_>])> = code
            .iter()
            .enumerate()
            .map(|(at, code)| (start(at), code.as_slice()))
            .collect();
        let graph = graph_of("elf", "aarch64", &graph);
        let mut ir = lift_function_for_profile(&graph, profile::current());
        assert_eq!(ir.blocks.len(), blocks.len());
        for (block, (_, next)) in ir.blocks.iter_mut().zip(blocks) {
            block.successors = next.iter().map(|&next| start(next)).collect();
        }
        ir
    }

    /// Every call of `ir`, as the function built from it has it.
    fn calls_of(ir: &FunctionIr) -> Vec<Insn> {
        let mut found = Vec::new();
        for (block, code) in (0..).zip(&ir.blocks) {
            for (index, instruction) in (0..).zip(&code.instructions) {
                if calls(instruction) {
                    found.push(Insn {
                        address: instruction.address,
                        size: 4,
                        status: LiftStatus::Exact,
                        fate: Fate::Lowered,
                        ir_block: block,
                        ir_index: index,
                        import: None,
                    });
                }
            }
        }
        found
    }

    /// What an instruction does that is not modeled is not known: it may be a
    /// write of the register, or a call on one path.
    #[test]
    fn an_instruction_that_is_not_modeled_leaves_nothing_known() {
        let nop = "1f2003d5";
        let mut ir = lifted(&[(&[CALL, nop, nop], &[])]);
        let not_modeled = || Effect::Opaque {
            reason: "not modeled".to_owned(),
        };
        let back = Effect::RegisterReturn {
            target: Value::Constant { value: 0, bits: 64 },
        };
        let left = |ir: &FunctionIr| own_left(ir, true, CallConvention::Aapcs64, &BTreeSet::new());
        // Of a return it says how the function leaves.
        ir.blocks[0].instructions[2].effects = vec![back, not_modeled()];
        let called = OwnLeft::Unwritten {
            calls: vec![Place::Address(start(0))],
            received: false,
        };
        assert_eq!(left(&ir), called);
        assert_eq!(answers(&ir), [false]);
        ir.blocks[0].instructions[1].effects = vec![not_modeled()];
        assert_eq!(left(&ir), OwnLeft::Unknown);
        assert_eq!(answers(&ir), [true]);
    }

    /// What bodies say of each other: each has its calls in the order they are
    /// in, the last one first, and `received` where a path has none that ends
    /// it. `resolve` looks behind those that keep the register.
    #[test]
    fn a_callee_that_keeps_the_register_shows_what_was_in_front_of_it() {
        /// The calls of one path, the last one first, then whether the body
        /// writes the register in front of them.
        type Path<'a> = (&'a [u64], bool);
        let answer_for = |argument: bool, bodies: &[Path<'_>]| {
            let mut asked = 0;
            let shows = |_| false;
            let left = resolve(Place::Address(0), argument, shows, |place, kept| {
                asked += 1;
                let Place::Address(at) = place else {
                    return OwnLeft::Unknown;
                };
                let Some(&(calls, written)) = bodies.get(at as usize) else {
                    return OwnLeft::Unknown;
                };
                let mut calls = calls.iter().map(|&call| Place::Address(call));
                match calls.find(|call| !kept.contains(call)) {
                    Some(call) => OwnLeft::Unwritten {
                        calls: vec![call],
                        received: false,
                    },
                    None if written => OwnLeft::Value,
                    None => OwnLeft::Unwritten {
                        calls: Vec::new(),
                        received: true,
                    },
                }
            });
            assert!(asked < 200, "{asked}");
            left
        };
        let answer = |bodies: &[Path<'_>]| {
            // What the register passes makes no difference for one path.
            let left = answer_for(true, bodies);
            assert_eq!(answer_for(false, bodies), left);
            left
        };
        let keeps: Path<'_> = (&[], false);
        // It keeps it itself, and behind a callee, or two, that do.
        assert_eq!(answer(&[keeps]), Left::Kept);
        assert_eq!(answer(&[(&[1], false), keeps]), Left::Kept);
        let two: [Path<'_>; 3] = [(&[1, 2], false), keeps, (&[1], false)];
        assert_eq!(answer(&two), Left::Kept);
        // It is written in front of the call, or the callee writes it.
        assert_eq!(answer(&[(&[1], true), keeps]), Left::Value);
        assert_eq!(answer(&[(&[1], false), (&[], true)]), Left::Value);
        // What the callee leaves is not known, or each waits for the other.
        assert_eq!(answer(&[(&[9], false)]), Left::Unknown);
        assert_eq!(answer(&[(&[0], false)]), Left::Unknown);
        assert_eq!(answer(&[(&[1], false), (&[0], false)]), Left::Unknown);
        // Each of a long chain looks behind the next one, up to the bound.
        let chain = |length: u64| {
            let calls: Vec<[u64; 1]> = (1..=length).map(|next| [next]).collect();
            let mut bodies: Vec<Path<'_>> = calls
                .iter()
                .map(|calls| (calls.as_slice(), false))
                .collect();
            bodies.push(keeps);
            answer(&bodies)
        };
        assert_eq!(chain(MAX_BODIES as u64 - 1), Left::Kept);
        assert_eq!(chain(MAX_BODIES as u64), Left::Unknown);
    }

    /// One path keeps the register, and another one ends in a call of a function
    /// without a result. That gives back an argument on the first path, if the
    /// register passes one. A caller cannot rely on what else was there.
    #[test]
    fn a_function_that_keeps_the_register_on_one_path_leaves_nothing_but_an_argument() {
        let one_path = |callee| OwnLeft::Unwritten {
            calls: vec![Place::Address(callee)],
            received: true,
        };
        let left = |argument| {
            let body = |place, _: &BTreeSet<Place>| match place {
                Place::Address(0) => one_path(1),
                _ => OwnLeft::NOTHING,
            };
            resolve(Place::Address(0), argument, |_| true, body)
        };
        assert_eq!(left(true), Left::Argument);
        assert_eq!(left(false), Left::Nothing);
        // One that calls such a function last has its result, if it has one.
        let behind = |shown: bool| {
            let shows = |place| shown && place == Place::Address(1);
            let body = |place, _: &BTreeSet<Place>| match place {
                Place::Address(0) => OwnLeft::Unwritten {
                    calls: vec![Place::Address(1)],
                    received: false,
                },
                Place::Address(1) => one_path(2),
                _ => OwnLeft::NOTHING,
            };
            resolve(Place::Address(0), true, shows, body)
        };
        assert_eq!(behind(true), Left::Value);
        assert_eq!(behind(false), Left::Nothing);
        for convention in [
            CallConvention::Aapcs64,
            CallConvention::Aapcs32,
            CallConvention::RiscvLp64,
            CallConvention::Ppc32Sysv,
            CallConvention::Sparc64,
        ] {
            assert!(passes_argument(convention), "{convention:?}");
        }
        for convention in [
            CallConvention::SysvAmd64,
            CallConvention::MicrosoftX64,
            CallConvention::Mips32O32,
            CallConvention::MipsN64,
        ] {
            assert!(!passes_argument(convention), "{convention:?}");
        }
    }

    #[test]
    fn a_body_says_what_it_does_with_the_register() {
        type Blocks<'a> = &'a [(&'a [&'a str], &'a [usize])];
        const RETURN: &str = "c0035fd6"; // ret
        const STOP: &str = "200020d4"; // brk #1
        let left = |blocks: Blocks<'_>, kept: &[Place]| {
            let kept = kept.iter().copied().collect();
            own_left(&lifted(blocks), true, CallConvention::Aapcs64, &kept)
        };
        let unwritten = |calls: &[Place], received| OwnLeft::Unwritten {
            calls: calls.to_vec(),
            received,
        };
        // CALL leads to itself, and stands behind one instruction here.
        let callee = Place::Address(start(0) + 4);
        let keeps: Blocks<'_> = &[(&[OTHER, READ, RETURN], &[])];
        assert_eq!(left(keeps, &[]), unwritten(&[], true));
        let writes: Blocks<'_> = &[(&[WRITE, OTHER, RETURN], &[])];
        assert_eq!(left(writes, &[]), OwnLeft::Value);
        // It looks behind the call of a callee that keeps the register.
        let calls: Blocks<'_> = &[(&[OTHER, CALL, OTHER, RETURN], &[])];
        assert_eq!(left(calls, &[]), unwritten(&[callee], false));
        assert_eq!(left(calls, &[callee]), unwritten(&[], true));
        let sets: Blocks<'_> = &[(&[WRITE, CALL, OTHER, RETURN], &[])];
        assert_eq!(left(sets, &[]), unwritten(&[callee], false));
        assert_eq!(left(sets, &[callee]), OwnLeft::Value);
        // One path has the call and the other one does not.
        let callee = Place::Address(start(1));
        let either: Blocks<'_> = &[(&[OTHER], &[1, 2]), (&[CALL], &[2]), (&[RETURN], &[])];
        assert_eq!(left(either, &[]), unwritten(&[callee], true));
        assert_eq!(left(either, &[callee]), unwritten(&[], true));
        // What a path without a return does is not at a return.
        for code in [OTHER, WRITE, CALL] {
            let stops: Blocks<'_> = &[(&[OTHER], &[1, 2]), (&[code, STOP], &[]), (&[RETURN], &[])];
            assert_eq!(left(stops, &[]), unwritten(&[], true), "{code}");
        }
    }

    /// The analysis names the function a jump leads to as where the block goes
    /// on, also where it did not read that function: a PLT stub of RISC-V.
    #[test]
    fn a_jump_to_a_function_that_was_not_read_leaves_the_body() {
        const JUMP: &str = "bff90014"; // b to OUTSIDE
        let left = |known: Option<u64>| {
            let mut ir = Cow::Owned(lifted(&[(&[WRITE, JUMP], &[OUTSIDE])]));
            leave_at(&mut ir, |start| Some(start) == known);
            own_left(&ir, true, CallConvention::Aapcs64, &BTreeSet::new())
        };
        let outside = start(OUTSIDE);
        assert_eq!(left(None), OwnLeft::Unknown);
        assert_eq!(
            left(Some(outside)),
            OwnLeft::Unwritten {
                calls: vec![Place::Address(outside)],
                received: false,
            }
        );
    }

    /// `restore` copies %i0 to %o0 at the end of every SPARC function with a
    /// window of its own. What it leaves is what the code did with %i0.
    #[test]
    fn a_register_window_is_no_value_of_the_function() {
        type Pair<'a> = (&'a str, &'a str);
        const NOP: &str = "01000000";
        const SAVE: Pair<'_> = ("9de3bf50", ""); // save %sp, -176, %sp
        const RETURN: Pair<'_> = ("81c7e008", "81e80000"); // ret; restore
        const LEAF: Pair<'_> = ("81c3e008", NOP); // retl; nop
        /// Each instruction with that in its delay slot. A block goes on in
        /// the next one.
        fn lifted(blocks: &[&[Pair<'_>]]) -> FunctionIr {
            let next: Vec<Vec<u64>> = (1..=blocks.len())
                .map(|next| Vec::from_iter((next < blocks.len()).then(|| start(next))))
                .collect();
            let mut code: Vec<Vec<Code<'_>>> = Vec::new();
            for (block, next) in std::iter::zip(blocks, &next) {
                let mut found: Vec<Code<'_>> = Vec::new();
                for &(instruction, slot) in *block {
                    found.push((instruction, "next", &[]));
                    if !slot.is_empty() {
                        found.push((slot, "sparc_delay_end", &next[..]));
                    }
                }
                code.push(found);
            }
            let graph: Vec<(u64, &[Code<'_>])> = code
                .iter()
                .enumerate()
                .map(|(at, code)| (start(at), code.as_slice()))
                .collect();
            let mut graph = graph_of("elf", "sparcv9", &graph);
            for block in &mut graph.blocks {
                for at in 1..block.instructions.len() {
                    if block.instructions[at].flow == "sparc_delay_end" {
                        block.instructions[at - 1].flow = "sparc_delay".to_owned().into();
                    }
                }
            }
            lift_function_for_profile(&graph, profile::current())
        }
        let left = |blocks: &[&[Pair<'_>]]| {
            let ir = lifted(blocks);
            own_left(&ir, true, CallConvention::Sparc64, &BTreeSet::new())
        };
        let received = OwnLeft::Unwritten {
            calls: Vec::new(),
            received: true,
        };
        assert_eq!(left(&[&[LEAF]]), received);
        assert_eq!(left(&[&[SAVE, RETURN]]), received);
        // mov %i0, %o0 in the slot of a call: %i0 is as it was behind it.
        let passes: &[Pair<'_>] = &[SAVE, ("40000100", "90100018")];
        assert_eq!(left(&[passes, &[RETURN]]), received);
        // mov 7, %o0 is an argument of the call.
        let sets: &[Pair<'_>] = &[SAVE, ("40000100", "90102007")];
        assert_eq!(left(&[sets, &[RETURN]]), received);
        // A leaf that sets %o0, a window that sets %i0, and what the callee
        // left: restore %g0, %o0, %o0.
        assert_eq!(left(&[&[("90102007", ""), LEAF]]), OwnLeft::Value);
        assert_eq!(left(&[&[SAVE, ("b0102007", ""), RETURN]]), OwnLeft::Value);
        let hands_on: Pair<'_> = ("81c7e008", "91e80008");
        assert_eq!(left(&[passes, &[hands_on]]), OwnLeft::Value);
        // A piece of code that only goes back to the window of its caller.
        assert_eq!(left(&[&[RETURN]]), OwnLeft::Unknown);
    }

    fn answers(ir: &FunctionIr) -> Vec<bool> {
        let read_behind = ReadBehind::new(&Body::new(ir), "x0");
        let calls = calls_of(ir);
        calls.iter().map(|call| read_behind.call(call)).collect()
    }

    /// The same answers by the definition: a walk along every path from each
    /// call.
    fn walked(ir: &FunctionIr) -> Vec<bool> {
        let walk = |call: &Insn| {
            let mut seen = BTreeSet::new();
            let mut waiting = vec![(call.ir_block as usize, call.ir_index as usize + 1)];
            while let Some((at, from)) = waiting.pop() {
                let block = &ir.blocks[at];
                match reads_first(&block.instructions[from..], ir.schema_version, "x0") {
                    Some(true) => return true,
                    Some(false) => continue,
                    None => {}
                }
                for next in &block.successors {
                    let next = ir.blocks.iter().position(|block| block.start == *next);
                    match next {
                        Some(next) if seen.insert(next) => waiting.push((next, 0)),
                        Some(_) => {}
                        None => return true,
                    }
                }
            }
            false
        };
        calls_of(ir).iter().map(walk).collect()
    }

    #[test]
    fn a_register_is_read_behind_a_call_along_every_path() {
        type Blocks<'a> = &'a [(&'a [&'a str], &'a [usize])];
        let cases: [(Blocks<'_>, &[bool]); 10] = [
            // In the block of the call: read, written first, before another
            // call.
            (&[(&[CALL, OTHER, READ, WRITE], &[])], &[true]),
            (&[(&[CALL, WRITE, READ], &[])], &[false]),
            (&[(&[CALL, CALL, READ], &[])], &[false, true]),
            (&[(&[CALL, OTHER], &[])], &[false]),
            // Behind it, on one of two paths.
            (
                &[(&[CALL], &[1, 2]), (&[WRITE], &[]), (&[READ], &[])],
                &[true],
            ),
            (
                &[(&[CALL], &[1, 2]), (&[WRITE], &[]), (&[OTHER], &[])],
                &[false],
            ),
            // A loop: around it to the read in front of the call, and one
            // that nothing leaves.
            (&[(&[OTHER, READ, CALL], &[1]), (&[OTHER], &[0])], &[true]),
            (
                &[(&[CALL], &[1]), (&[OTHER], &[2]), (&[OTHER], &[1])],
                &[false],
            ),
            // A successor that is not in the body is not known, unless the
            // register is written on the way.
            (&[(&[CALL], &[1]), (&[OTHER], &[1, OUTSIDE])], &[true]),
            (&[(&[CALL], &[1]), (&[WRITE], &[OUTSIDE])], &[false]),
        ];
        for (blocks, expected) in cases {
            let ir = lifted(blocks);
            assert_eq!(answers(&ir), expected, "{blocks:?}");
            assert_eq!(walked(&ir), expected, "{blocks:?}");
        }
        // A call that is not where the function has it.
        let ir = lifted(&[(&[CALL, WRITE], &[])]);
        let read_behind = ReadBehind::new(&Body::new(&ir), "x0");
        let call = calls_of(&ir).remove(0);
        assert!(!read_behind.call(&call));
        for (ir_block, ir_index) in [(0, 1), (0, 9), (9, 0)] {
            assert!(read_behind.call(&Insn {
                ir_block,
                ir_index,
                ..call.clone()
            }));
        }
    }

    #[test]
    fn the_table_answers_as_the_walk_does_on_any_shape() {
        let mut draw = Draw(0x2545_f491_4f6c_dd1d);
        let mut both = [0, 0];
        for _ in 0..500 {
            let count = 1 + draw.below(8);
            let blocks: Vec<(Vec<&str>, Vec<usize>)> = (0..count)
                .map(|_| {
                    let code = (0..1 + draw.below(3))
                        .map(|_| [OTHER, OTHER, OTHER, CALL, CALL, READ, WRITE][draw.below(7)])
                        .collect();
                    let next = (0..draw.below(3))
                        .map(|_| match draw.below(12) {
                            0 => OUTSIDE,
                            _ => draw.below(count),
                        })
                        .collect();
                    (code, next)
                })
                .collect();
            let blocks: Vec<(&[&str], &[usize])> = blocks
                .iter()
                .map(|(code, next)| (code.as_slice(), next.as_slice()))
                .collect();
            let ir = lifted(&blocks);
            let answers = answers(&ir);
            assert_eq!(answers, walked(&ir), "{blocks:?}");
            for answer in answers {
                both[usize::from(answer)] += 1;
            }
        }
        assert!(both.iter().all(|&count| count > 100), "{both:?}");
    }

    /// Every call used to walk the whole region by itself, and to look for
    /// each block of it from the first one on.
    #[test]
    fn many_calls_in_front_of_one_large_region_take_one_walk() {
        const CALLS: usize = 5_000;
        const REGION: usize = 15_000;
        for (last, expected) in [(READ, true), (OTHER, false)] {
            let next: Vec<Vec<usize>> = (0..CALLS)
                .map(|at| vec![at + 1, CALLS])
                .chain((CALLS..CALLS + REGION - 1).map(|at| vec![at + 1]))
                .chain([Vec::new()])
                .collect();
            let blocks: Vec<(&[&str], &[usize])> = next
                .iter()
                .enumerate()
                .map(|(at, next)| {
                    let code: &[&str] = match at {
                        _ if at < CALLS => &[CALL],
                        _ if next.is_empty() => match last {
                            READ => &[READ],
                            _ => &[OTHER],
                        },
                        _ => &[OTHER],
                    };
                    (code, next.as_slice())
                })
                .collect();
            let ir = lifted(&blocks);
            let started = std::time::Instant::now();
            let answers = answers(&ir);
            let taken = started.elapsed();
            assert_eq!(answers.len(), CALLS);
            assert!(answers.iter().all(|&answer| answer == expected));
            assert!(taken < std::time::Duration::from_secs(5), "{taken:?}");
        }
    }

    /// Function `of` with these values and blocks, which nothing else of it has
    /// to fit: all values are in the first block.
    fn function(of: &Function, ops: Vec<Op>, ends: Vec<Terminator>) -> Function {
        let mut function = of.clone();
        let value = of.values[0].clone();
        let block = Block {
            phis: Vec::new(),
            body: Vec::new(),
            ..of.blocks[0].clone()
        };
        let values = ops.into_iter().map(|op| HirValue {
            op,
            ..value.clone()
        });
        function.values = values.collect();
        let blocks = ends.into_iter().map(|term| Block {
            term,
            ..block.clone()
        });
        function.blocks = blocks.collect();
        function.blocks[0].body = (0..function.values.len() as ValueId).collect();
        function
    }

    fn any_function() -> Function {
        let code: [Code<'_>; 2] = [(WRITE, "next", &[]), ("c0035fd6", "return", &[])];
        let graph = graph_of("elf", "aarch64", &[(0x1000, &code)]);
        let context = Context::for_profile(profile::current());
        let output = pipeline::run_with(&graph, &context, &NoCallees);
        let SsaDocument::Pruned(ssa) = output.ssa else {
            panic!("not built");
        };
        ssa.function
    }

    /// [`Reach::of`] by the definition: all values first, then every end.
    fn reach(function: &Function, value: ValueId, var: VarId) -> Reach {
        fn call(found: &mut Reach, site: &CallSite, values: &[ValueId], var: VarId) {
            if let Target::Indirect { value } = site.target {
                found.read |= values.contains(&value);
            }
            for arg in site.args.iter().filter(|arg| values.contains(&arg.value)) {
                let left = arg.loc == ArgLoc::Register(var) && !arg.written;
                found.passed |= left;
                found.read |= !left;
            }
        }
        let mut found = Reach::default();
        let mut set = vec![value];
        let mut at = 0;
        while let Some(&id) = set.get(at) {
            at += 1;
            for (user, value) in (0..).zip(&function.values) {
                let mut uses = false;
                value.op.for_each_operand(|operand| uses |= operand == id);
                if !uses {
                    continue;
                }
                let joins = match &value.op {
                    Op::Phi { .. } => true,
                    Op::Insert { lo: 0, into, v } if *into == id && *v != id => {
                        found.kept_above = true;
                        true
                    }
                    Op::Call(site) => {
                        call(&mut found, site, &[id], var);
                        false
                    }
                    _ => {
                        found.read = true;
                        false
                    }
                };
                if joins && !set.contains(&user) {
                    match set.len() < MAX_JOINS {
                        true => set.push(user),
                        false => found.read = true,
                    }
                }
            }
        }
        for block in &function.blocks {
            match &block.term {
                Terminator::Return { values, target, .. } => {
                    found.read |= target.is_some_and(|target| set.contains(&target));
                    found.returned |= values.iter().any(|(_, value)| set.contains(value));
                }
                Terminator::TailCall { site, .. } => call(&mut found, site, &set, var),
                Terminator::IndirectJump { target, .. } => found.read |= set.contains(target),
                Terminator::Unrecovered { .. } => {}
                term => term.for_each_operand(|operand| found.read |= set.contains(&operand)),
            }
        }
        found
    }

    #[test]
    fn the_ends_that_take_a_value_are_found_as_by_a_look_at_all_of_them() {
        fn id(draw: &mut Draw, count: usize) -> ValueId {
            draw.below(count) as ValueId
        }
        fn list(draw: &mut Draw, count: usize) -> Vec<(RetLoc, ValueId)> {
            let mut list = Vec::new();
            for place in 0..draw.below(4) {
                let loc = match place {
                    0 => RetLoc::Integer(0),
                    _ => RetLoc::Live(place as VarId),
                };
                list.push((loc, id(draw, count)));
            }
            list
        }
        fn site(draw: &mut Draw, count: usize) -> CallSite {
            let target = match draw.below(6) {
                0 => Target::Indirect {
                    value: id(draw, count),
                },
                _ => Target::Direct { address: 0x2000 },
            };
            let mut args = Vec::new();
            for _ in 0..draw.below(3) {
                args.push(Arg {
                    loc: ArgLoc::Register(draw.below(4) as VarId / 3),
                    value: id(draw, count),
                    written: draw.below(6) == 0,
                    spare: false,
                    pointer: false,
                    declared: Declared::No,
                });
            }
            CallSite {
                target,
                convention: None,
                args,
                mem: id(draw, count),
                link_address: None,
                assumption: None,
            }
        }
        let any = any_function();
        let mut draw = Draw(0x9e37_79b9_7f4a_7c15);
        let mut seen = [[0, 0]; 4];
        for _ in 0..300 {
            let draw = &mut draw;
            let count = 4 + draw.below(24);
            let mut ops = Vec::new();
            for _ in 0..count {
                ops.push(match draw.below(20) {
                    0..=4 => Op::Phi {
                        var: 0,
                        inputs: (0..1 + draw.below(3))
                            .map(|_| (0, id(draw, count)))
                            .collect(),
                    },
                    5 => Op::Insert {
                        lo: 8 * (draw.below(3) as u8 / 2),
                        into: id(draw, count),
                        v: id(draw, count),
                    },
                    6 | 7 => Op::Call(Box::new(site(draw, count))),
                    8 => Op::Not(id(draw, count)),
                    _ => Op::Unknown { var: 0, cause: 0 },
                });
            }
            let mut ends = Vec::new();
            for _ in 0..1 + draw.below(8) {
                ends.push(match draw.below(12) {
                    0..=3 => Terminator::Return {
                        values: list(draw, count),
                        target: (draw.below(8) == 0).then(|| id(draw, count)),
                        stack_pop_bytes: 0,
                    },
                    4 | 5 => Terminator::TailCall {
                        site: Box::new(site(draw, count)),
                        values: list(draw, count),
                        words: Box::default(),
                    },
                    6 => Terminator::IndirectJump {
                        target: id(draw, count),
                        targets: Vec::new(),
                        values: list(draw, count),
                    },
                    7 | 8 => Terminator::Unrecovered {
                        target: None,
                        targets: Vec::new(),
                        values: list(draw, count),
                    },
                    9 => Terminator::Branch {
                        cond: id(draw, count),
                        then_: 0,
                        else_: 0,
                    },
                    10 => Terminator::Jump(0),
                    _ => Terminator::NoReturn,
                });
            }
            let function = function(&any, ops, ends);
            let takers = Takers::new(&function);
            for value in 0..count as ValueId {
                for var in [0, 1] {
                    let found = Reach::of(&function, &takers, value, var);
                    assert_eq!(found, reach(&function, value, var), "{value} {function:?}");
                    let flags = [found.read, found.returned, found.passed, found.kept_above];
                    for (seen, flag) in seen.iter_mut().zip(flags) {
                        seen[usize::from(flag)] += 1;
                    }
                }
            }
        }
        assert!(
            seen.as_flattened().iter().all(|&count| count > 100),
            "{seen:?}"
        );
    }

    /// The calls all lead into one chain of joins, whose last value every
    /// return hands on beside many others. Each call used to compare all that
    /// all returns list with all its joins.
    #[test]
    fn many_calls_and_returns_behind_a_chain_of_joins_take_one_index() {
        const CALLS: u32 = 4_000;
        const JOINS: u32 = 100;
        const RETURNS: u32 = 4_000;
        const LISTED: VarId = 30;
        let left = (0..CALLS).map(|cause| Op::Unknown { var: 0, cause });
        let joins = (0..JOINS).map(|join| Op::Phi {
            var: 0,
            inputs: match join {
                0 => (0..CALLS).map(|call| (0, call)).collect(),
                _ => Box::new([(0, CALLS + join - 1)]),
            },
        });
        let last = CALLS + JOINS - 1;
        let other = last + 1;
        let ops = left
            .chain(joins)
            .chain([Op::Unknown { var: 1, cause: 0 }])
            .collect();
        let values: Vec<(RetLoc, ValueId)> = (1..LISTED)
            .map(|var| (RetLoc::Live(var), other))
            .chain([(RetLoc::Integer(0), last)])
            .collect();
        let end = Terminator::Return {
            values,
            target: None,
            stack_pop_bytes: 0,
        };
        let ends = vec![end; RETURNS as usize];
        let function = function(&any_function(), ops, ends);
        let started = std::time::Instant::now();
        let takers = Takers::new(&function);
        for call in 0..CALLS {
            let found = Reach::of(&function, &takers, call, 0);
            assert!(found.returned && !found.read && !found.passed && !found.kept_above);
        }
        let taken = started.elapsed();
        assert!(taken < std::time::Duration::from_secs(5), "{taken:?}");
    }

    /// The declaration of `EnterCriticalSection` is `void`, and that of the
    /// native function it forwards to is only a copy of it.
    #[test]
    fn a_copied_declaration_on_windows_does_not_say_that_nothing_is_returned() {
        let windows = |name| is_declared(Some(Family::Windows), None, name);
        assert!(windows("EnterCriticalSection"));
        assert!(!windows("RtlEnterCriticalSection"));
        assert!(!windows("RtlLeaveCriticalSection"));
        assert!(is_declared(Some(Family::Posix), None, "free"));
    }
}
