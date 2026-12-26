//! Pushes of a 32-bit x86 function that only make room on the stack.
//!
//! `push ecx` is the shortest way to four bytes of stack, for a variable or
//! to have the stack aligned at a call. Nobody means the value: it is what
//! the register held at the entry. The text showed it all the same,
//! `local_8 = ecx;` in a function whose header has no `ecx`.
//!
//! What becomes of the word decides ([`find`]). The push is followed on every
//! path, byte by byte, until something overwrites the word or the function
//! returns:
//!
//! - Where nothing can read the word before that, the text leaves the push
//!   out and counts it (`emit::Tree::room_pushes`).
//! - Where its address goes to a call first, or a call may take the word as
//!   an argument, the push stays. So does one whose word is not known to lie
//!   below the stack pointer at a return: `push ecx; ret` jumps to what ECX
//!   holds. A register the text shows for such pushes
//!   alone is declared in the body as what it is, a value at entry
//!   (`emit::Tree::entry_names`).
//! - Where the function reads the word itself, the value was meant. The
//!   register is a parameter then (`x86_32_words`), and nothing changes here.
//!
//! ECX in front of the EDX of a callee that reads EDX alone is declared in the
//! same way: the call shows it as a guess ([`left_out`]), with a push or
//! without one.
//!
//! The address of a word is used where a call, or a load whose address is not
//! known, can come after a frame address at or below the word has become a
//! value: what lies there may be an object that reaches over the word.
//!
//! A function that aligns its stack (`and esp, -8`) has two frames, and how
//! far they are apart is not known. A word is only overwritten by a store in
//! its own frame. What the other frame may touch counts as read or used.
//!
//! On x86-64 a push that makes room is a slot of its own, which nothing reads
//! but the pop that drops it. In 32-bit code the word is a variable: later
//! stores and loads are the rule, and so the paths have to be followed.
//!
//! Under the 0.2.5 outputs alone (`PassSet::OUTPUTS_025_LATER`).

use std::collections::BTreeSet;

use super::calls::{ArgPlace, CallTable, RecoveredArg, RecoveredCall};
use super::confidence::Confidence;
use super::emit::{printed_operands, terminator_operands};
use super::entry_registers::stack_offset;
use super::hir::{
    ArgLoc, BlockId, CallSite, Class, Function, Op, RetLoc, Target, Terminator, ValueId, VarId,
};
use super::origin::InsnIx;
use crate::ir::{BinaryOp, CallConvention, FunctionIr};
use crate::ssa::Variable;

/// Most pushes of a register's value at entry in one function. With more
/// they all stay in the text.
const MAX_PUSHES: usize = 32;

/// Most steps from an address to the base of its frame.
const MAX_OFFSET_STEPS: usize = 32;

/// Rounds in which the lowest frame address of every value has to settle.
const MAX_ROUNDS: usize = 16;

/// The bytes of a word, as a mask.
const WORD: u8 = 0b1111;

/// The instructions of `function`, by index, that push EAX, ECX or EDX, with
/// the register: a call may overwrite these, so a push of one saves nothing.
/// Empty for code that is not 32-bit x86.
pub(crate) fn pushes(ir: &FunctionIr, function: &Function) -> Vec<(InsnIx, &'static str)> {
    if register(function, "esp").is_none() {
        return Vec::new();
    }
    let instructions = function.insns.iter().enumerate();
    instructions
        .filter(|(_, insn)| insn.size == 1)
        .filter_map(|(index, insn)| {
            let block = ir.blocks.get(insn.ir_block as usize)?;
            let instruction = block.instructions.get(insn.ir_index as usize)?;
            let register = match instruction.bytes.as_str() {
                "50" => "eax",
                "51" => "ecx",
                "52" => "edx",
                _ => return None,
            };
            (instruction.address == insn.address).then_some((index as InsnIx, register))
        })
        .collect()
}

/// What the text does with the pushes of one function.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct Found {
    /// The stores nothing can read, left out of the text.
    pub unread: Vec<ValueId>,
    /// The registers whose value at entry the text shows for other pushes,
    /// and in front of what a callee takes, alone.
    pub shown: Vec<VarId>,
}

/// The register `arg` of `call` shows at its own place although the code of
/// the callee does not read it (`I386Call::edx_alone`), where it holds what
/// it held at the entry.
fn left_out(function: &Function, call: &RecoveredCall, arg: &RecoveredArg) -> Option<VarId> {
    let ArgPlace::Register(var) = arg.place else {
        return None;
    };
    let untouched = matches!(function.value(arg.value).op, Op::LiveIn(same) if same == var);
    (takes_edx_alone(call) && arg.confidence == Confidence::Low && untouched).then_some(var)
}

fn takes_edx_alone(call: &RecoveredCall) -> bool {
    matches!(call.convention, Some(CallConvention::I386(call)) if call.edx_alone)
}

/// Whether the text of a function can show an entry value that is no
/// parameter ([`find`]), by its `pushes` and its calls.
pub(super) fn may_show(calls: &CallTable, pushes: &[(InsnIx, &'static str)]) -> bool {
    !pushes.is_empty() || calls.calls.iter().any(takes_edx_alone)
}

/// Follow the pushes of `function`. `pushes` are the instructions
/// ([`pushes`]), `printed` says which values the text shows. Registers are
/// only named for a function of a known convention: GCC passes arguments in
/// registers to the functions of its choice in 32-bit ELF code.
pub(super) fn find(
    function: &Function,
    calls: &CallTable,
    convention: Option<CallConvention>,
    pushes: &[(InsnIx, &'static str)],
    printed: &[bool],
) -> Found {
    let mut found = Found::default();
    let Some(sp) = register(function, "esp") else {
        return found;
    };
    let mut frame = Frame::new(function, sp);
    let mut stored = Vec::new();
    for (number, block) in function.blocks.iter().enumerate() {
        for (position, &id) in block.body.iter().enumerate() {
            if let Some((var, word)) = entry_push(function, &frame, pushes, id) {
                stored.push((number, position, id, var, word));
            }
        }
    }
    if stored.len() > MAX_PUSHES {
        stored.clear();
    }
    if !stored.is_empty() {
        frame.lowest = frame.lowest_places(function);
    }
    let mut kept = Vec::new();
    for (number, position, id, var, word) in stored {
        let walk = Walk {
            function,
            calls,
            frame: &frame,
            word,
            printed,
        };
        let reads = walk.from(number, position + 1);
        if reads == Reads::default() {
            found.unread.push(id);
        } else {
            kept.push(Kept { id, var, reads });
        }
    }
    if !matches!(convention, Some(CallConvention::I386(_))) {
        return found;
    }
    let guesses = calls.calls.iter().flat_map(|call| {
        let args = call.args.iter();
        args.filter_map(move |arg| left_out(function, call, arg))
    });
    let mut vars: Vec<VarId> = kept.iter().map(|push| push.var).chain(guesses).collect();
    vars.sort_unstable();
    vars.dedup();
    vars.retain(|&var| shown_for_pushes_alone(function, calls, printed, &found.unread, &kept, var));
    found.shown = vars;
    found
}

/// The register and the word, when `id` stores what one of `pushes` pushed
/// and that is what the register held at the entry.
fn entry_push(
    function: &Function,
    frame: &Frame,
    pushes: &[(InsnIx, &'static str)],
    id: ValueId,
) -> Option<(VarId, Place)> {
    let value = function.value(id);
    let Op::Store { addr, v, .. } = value.op else {
        return None;
    };
    let stored = function.value(v);
    let Op::LiveIn(var) = stored.op else {
        return None;
    };
    let instruction = *function.origins.members(value.origin).first()?;
    let at = pushes
        .binary_search_by_key(&instruction, |&(at, _)| at)
        .ok()?;
    (stored.bits == 32 && is_register(function, var, pushes[at].1))
        .then(|| frame.place(function, addr))
        .flatten()
        .map(|word| (var, word))
}

/// A push that stays in the text.
struct Kept {
    id: ValueId,
    var: VarId,
    reads: Reads,
}

/// What can happen to a pushed word before it is overwritten.
#[derive(Debug, Default, PartialEq, Eq)]
struct Reads {
    /// The function itself reads the word, or goes on where nothing is known
    /// of it.
    read: bool,
    /// Something can read the word through its address, a call may take it,
    /// whose stack pointer is not known, or a `ret` may.
    reached: bool,
    /// The calls that take the word as an argument, or may because the number
    /// of their arguments is not known, with its offset there.
    taken: BTreeSet<(ValueId, u32)>,
}

/// Whether the text shows what the register `var` held at the entry only as
/// what `kept` pushes stored and as arguments, none of which the callee is
/// known to read.
fn shown_for_pushes_alone(
    function: &Function,
    calls: &CallTable,
    printed: &[bool],
    hidden: &[ValueId],
    kept: &[Kept],
    var: VarId,
) -> bool {
    let is_entry = |id: ValueId| matches!(function.value(id).op, Op::LiveIn(same) if same == var);
    let pushed = |id: ValueId| kept.iter().find(|push| push.id == id && push.var == var);
    let unread_argument = |id: ValueId, call: &RecoveredCall| {
        let called = matches!(&function.value(id).op, Op::Call(site)
            if matches!(site.target, Target::Indirect { value } if is_entry(value)));
        let mut shown = call.args.iter().filter(|arg| is_entry(arg.value));
        let mut read = call.carried.iter().chain(&call.inputs);
        !called
            && !read.any(|arg| is_entry(arg.value))
            && shown.all(|arg| {
                let ArgPlace::Stack { offset } = arg.place else {
                    return left_out(function, call, arg).is_some();
                };
                let mut pushes = kept.iter().filter(|push| push.var == var);
                arg.confidence == Confidence::Low
                    && pushes
                        .any(|push| !push.reads.read && push.reads.taken.contains(&(id, offset)))
            })
    };
    let mut operands = Vec::new();
    for (number, block) in function.blocks.iter().enumerate() {
        terminator_operands(function, calls, number as BlockId, &mut operands);
        if operands.iter().any(|&operand| is_entry(operand)) {
            return false;
        }
        for &id in block.phis.iter().chain(&block.body) {
            if !printed[id as usize] || hidden.contains(&id) {
                continue;
            }
            if let Op::Phi { inputs, .. } = &function.value(id).op {
                if inputs.iter().any(|&(_, input)| is_entry(input)) {
                    return false;
                }
                continue;
            }
            printed_operands(function, calls, id, &mut operands);
            if !operands.iter().any(|&operand| is_entry(operand)) {
                continue;
            }
            let known = match calls.of_value(id) {
                Some(call) => unread_argument(id, call),
                None => pushed(id).is_some_and(|push| !push.reads.read),
            };
            if !known {
                return false;
            }
        }
    }
    true
}

/// What an offset in the frame counts from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Base {
    /// The stack pointer at the entry.
    Entry,
    /// The stack pointer after the function has aligned it.
    Aligned,
}

/// A place in the frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    base: Base,
    offset: i64,
}

/// The frame of a function.
struct Frame {
    sp: VarId,
    /// The value that `and esp, -8` leaves, with the lowest and the highest
    /// offset from the stack pointer at entry it can have.
    aligned: Option<(ValueId, i64, i64)>,
    /// By value: the lowest frame address it is made from. Empty until the
    /// function has a push to follow.
    lowest: Vec<Option<Place>>,
}

impl Frame {
    fn new(function: &Function, sp: VarId) -> Self {
        let mut frame = Self {
            sp,
            aligned: None,
            lowest: Vec::new(),
        };
        frame.aligned = (0..function.values.len() as ValueId).find_map(|id| {
            let (from, gap) = aligned(function, id)?;
            let highest = frame.place(function, from)?.offset;
            Some((id, highest - gap, highest))
        });
        frame
    }

    /// Where `value` points, if that is a known place of the frame.
    fn place(&self, function: &Function, value: ValueId) -> Option<Place> {
        let mut offset = 0_i64;
        let mut at = value;
        for _ in 0..MAX_OFFSET_STEPS {
            if self.aligned.is_some_and(|(aligned, ..)| aligned == at) {
                let base = Base::Aligned;
                return Some(Place { base, offset });
            }
            match function.value(at).op {
                Op::LiveIn(var) if var == self.sp => {
                    let base = Base::Entry;
                    return Some(Place { base, offset });
                }
                Op::Bin(BinaryOp::Add, a, b) => {
                    let (from, constant) = match (constant(function, a), constant(function, b)) {
                        (_, Some(constant)) => (a, constant),
                        (Some(constant), None) => (b, constant),
                        (None, None) => return None,
                    };
                    offset += constant;
                    at = from;
                }
                Op::Bin(BinaryOp::Subtract, a, b) => {
                    offset -= constant(function, b)?;
                    at = a;
                }
                _ => return None,
            }
        }
        None
    }

    /// The lowest and the highest offset from the stack pointer at entry that
    /// `place` can have.
    fn bounds(&self, place: Place) -> (i64, i64) {
        let (low, high) = match (place.base, self.aligned) {
            (Base::Aligned, Some((_, low, high))) => (low, high),
            _ => (0, 0),
        };
        (
            low.saturating_add(place.offset),
            high.saturating_add(place.offset),
        )
    }

    fn lower(&self, a: Place, b: Place) -> Place {
        if a.base == b.base {
            let offset = a.offset.min(b.offset);
            return Place { offset, ..a };
        }
        Place {
            base: Base::Entry,
            offset: self.bounds(a).0.min(self.bounds(b).0),
        }
    }

    /// The lowest frame address each value is made from. An index is taken
    /// for no negative one, as everywhere.
    fn lowest_places(&self, function: &Function) -> Vec<Option<Place>> {
        let mut lowest: Vec<Option<Place>> = (0..function.values.len() as ValueId)
            .map(|id| self.place(function, id))
            .collect();
        let known: Vec<bool> = lowest.iter().map(Option::is_some).collect();
        for _ in 0..MAX_ROUNDS {
            let mut settled = true;
            for block in &function.blocks {
                for &id in block.phis.iter().chain(&block.body) {
                    let value = function.value(id);
                    // What a load or a call gives is not made from their
                    // operands.
                    if known[id as usize]
                        || value.class == Class::Mem
                        || matches!(
                            value.op,
                            Op::Load { .. }
                                | Op::Store { .. }
                                | Op::Call(_)
                                | Op::CallResult { .. }
                        )
                    {
                        continue;
                    }
                    let mut low = lowest[id as usize];
                    value.op.for_each_operand(|operand| {
                        low = match (low, lowest[operand as usize]) {
                            (Some(a), Some(b)) => Some(self.lower(a, b)),
                            (a, b) => a.or(b),
                        };
                    });
                    if low != lowest[id as usize] {
                        lowest[id as usize] = low;
                        settled = false;
                    }
                }
            }
            if settled {
                return lowest;
            }
        }
        let bottom = Place {
            base: Base::Entry,
            offset: i64::MIN,
        };
        vec![Some(bottom); function.values.len()]
    }

    /// Whether an object at the address `value`, or at one it is made from,
    /// may reach over `word`.
    fn reaches(&self, value: ValueId, word: Place) -> bool {
        self.lowest[value as usize].is_some_and(|low| {
            if low.base == word.base {
                low.offset < word.offset + 4
            } else {
                self.bounds(low).0 < self.bounds(word).1 + 4
            }
        })
    }

    /// The bytes of `word` that an access of `bytes` bytes at `at` touches,
    /// and whether they are known: `None` of a word of the other frame, which
    /// the access may touch.
    fn touched(&self, at: Place, bytes: i64, word: Place) -> Option<u8> {
        if at.base == word.base {
            return Some((0..4).fold(0, |mask, byte| {
                let place = word.offset + byte;
                mask | (u8::from(at.offset <= place && place < at.offset + bytes) << byte)
            }));
        }
        let (at, word) = (self.bounds(at), self.bounds(word));
        (at.1.saturating_add(bytes) <= word.0 || word.1.saturating_add(4) <= at.0).then_some(0)
    }
}

/// The value `id` rounds down to a multiple of a power of two, and by how
/// much at most.
fn aligned(function: &Function, id: ValueId) -> Option<(ValueId, i64)> {
    let Op::Bin(BinaryOp::And, a, b) = function.value(id).op else {
        return None;
    };
    let (from, mask) = match constant(function, b) {
        Some(mask) => (a, mask),
        None => (b, constant(function, a)?),
    };
    let gap = !mask;
    ((1..=0xfff).contains(&gap) && gap & (gap + 1) == 0).then_some((from, gap))
}

/// The 32-bit constant `id`, with its sign.
fn constant(function: &Function, id: ValueId) -> Option<i64> {
    match function.value(id).op {
        Op::Const(constant) => Some(i64::from(constant.get() as u32 as i32)),
        _ => None,
    }
}

/// What one push leads to.
struct Walk<'a> {
    function: &'a Function,
    calls: &'a CallTable,
    frame: &'a Frame,
    word: Place,
    printed: &'a [bool],
}

/// What holds at one point of a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct State {
    /// The bytes of the word that still are what the push stored.
    left: u8,
    /// An address the word can be reached from has become a value that
    /// something other than the function's own known accesses may use.
    exposed: bool,
}

impl State {
    fn bit(self) -> u32 {
        1 << (u32::from(self.left) * 2 + u32::from(self.exposed))
    }
}

impl Walk<'_> {
    /// Follow every path from `position` in the block `number`.
    fn from(&self, number: usize, position: usize) -> Reads {
        let mut found = Reads::default();
        let mut seen = vec![0_u32; self.function.blocks.len()];
        let start = State {
            left: WORD,
            exposed: false,
        };
        let mut work = vec![(number, position, start)];
        while let Some((number, position, state)) = work.pop() {
            let block = &self.function.blocks[number];
            let Some(state) = self.block(&block.body[position..], state, &mut found) else {
                continue;
            };
            match block.term {
                // A jump is only a tail call where the stack pointer is the one
                // of the entry: nothing reads the frame any more.
                Terminator::TailCall { .. } | Terminator::NoReturn => continue,
                Terminator::Return { ref values, .. } => {
                    found.reached |= !self.is_given_up(values);
                    continue;
                }
                Terminator::Unrecovered { .. } => found.read = true,
                Terminator::IndirectJump { ref targets, .. } if targets.is_empty() => {
                    found.read = true;
                }
                _ => {}
            }
            for &next in &block.succs {
                let known = &mut seen[next as usize];
                if *known & state.bit() == 0 {
                    *known |= state.bit();
                    work.push((next as usize, 0, state));
                }
            }
        }
        found
    }

    /// Whether the word is known to lie below the stack pointer at a return
    /// with `values`. The `ret` takes the word the stack pointer points to for
    /// its return address, and leaves those above to the caller.
    fn is_given_up(&self, values: &[(RetLoc, ValueId)]) -> bool {
        let (function, sp) = (self.function, self.frame.sp);
        let left = values.iter().find(|(loc, _)| loc.var() == sp);
        let left = left.and_then(|&(_, value)| {
            // Paths that give up the frame each for itself meet at a return.
            self.frame.place(function, value).or_else(|| {
                let offset = stack_offset(function, value, sp)?;
                let base = Base::Entry;
                Some(Place { base, offset })
            })
        });
        left.is_some_and(|left| {
            if left.base == self.word.base {
                self.word.offset + 4 <= left.offset
            } else {
                self.frame.bounds(self.word).1 + 4 <= self.frame.bounds(left).0
            }
        })
    }

    /// Follow the word through `body`. `None` once all of it is overwritten.
    fn block(&self, body: &[ValueId], mut state: State, found: &mut Reads) -> Option<State> {
        for &id in body {
            let function = self.function;
            if let Some((addr, bytes)) = function.memory_read(id, true) {
                self.read(id, addr, bytes, state, found);
                continue;
            }
            match &function.value(id).op {
                &Op::Store { addr, v, .. } => {
                    let bytes = i64::from(function.value(v).bits.div_ceil(8));
                    match self.frame.place(function, addr) {
                        Some(at) => {
                            let written = self.frame.touched(at, bytes, self.word);
                            state.left &= !written.unwrap_or(0);
                            if state.left == 0 {
                                return None;
                            }
                            state.exposed |= self.frame.reaches(v, self.word);
                        }
                        // The address goes where others may find it.
                        None if self.frame.reaches(v, self.word) => {
                            state.exposed = true;
                            found.reached = true;
                        }
                        None => {}
                    }
                }
                Op::Call(site) => self.call(id, site, state, found),
                Op::OpaqueEffect { .. } => found.read = true,
                Op::Intrinsic { args, .. } => {
                    let is_effect = function.value(id).class == Class::Tuple;
                    found.reached |= (state.exposed && is_effect)
                        || args.iter().any(|&arg| self.frame.reaches(arg, self.word));
                }
                _ => {}
            }
        }
        Some(state)
    }

    /// A load of `bytes` bytes at `addr`, the value `id`.
    fn read(&self, id: ValueId, addr: ValueId, bytes: i64, state: State, found: &mut Reads) {
        // Of a pop that only drops the word nothing shows the value.
        if !self.printed[id as usize] {
            return;
        }
        let reads = match self.frame.place(self.function, addr) {
            Some(at) => {
                let touched = self.frame.touched(at, bytes, self.word);
                touched.is_none_or(|bytes| bytes & state.left != 0)
            }
            None => {
                found.reached |= state.exposed || self.frame.reaches(addr, self.word);
                return;
            }
        };
        // What was called with the address has filled the word.
        if state.exposed {
            found.reached |= reads;
        } else {
            found.read |= reads;
        }
    }

    fn call(&self, id: ValueId, site: &CallSite, state: State, found: &mut Reads) {
        let convention = match self.calls.of_value(id).and_then(|call| call.convention) {
            Some(CallConvention::I386(call)) => Some(call),
            _ => None,
        };
        // An address left in a register the convention does not pass goes
        // nowhere.
        let mut passed = site.args.iter().filter(|arg| {
            let ArgLoc::Register(var) = arg.loc;
            var != self.frame.sp
                && convention.is_none_or(|call| {
                    let mut registers = call.kind.argument_registers().iter();
                    registers.any(|name| is_register(self.function, var, name))
                })
        });
        found.reached |= state.exposed
            || passed.any(|arg| self.frame.reaches(arg.value, self.word))
            || matches!(site.target, Target::Indirect { value } if self.frame.reaches(value, self.word));
        // The words the callee takes, from the stack pointer up.
        let words = convention.and_then(|call| call.stack_words);
        let stack = site
            .args
            .iter()
            .find(|arg| arg.loc == ArgLoc::Register(self.frame.sp))
            .and_then(|arg| self.frame.place(self.function, arg.value))
            .filter(|stack| stack.base == self.word.base)
            .map(|stack| self.word.offset - stack.offset);
        match (stack, words) {
            // The word was given up before the call.
            (Some(..0), _) | (None, Some(0)) => {}
            (Some(offset), Some(words)) if offset >= 4 * i64::from(words) => {}
            (Some(offset), _) => {
                found.taken.insert((id, offset as u32));
            }
            (None, _) => found.reached = true,
        }
    }
}

fn is_register(function: &Function, var: VarId, name: &str) -> bool {
    matches!(function.vars.get(usize::from(var)).map(|var| &var.variable),
        Some(Variable::Register { root }) if root == name)
}

fn register(function: &Function, name: &str) -> Option<VarId> {
    (0..function.vars.len() as VarId).find(|&var| is_register(function, var, name))
}
