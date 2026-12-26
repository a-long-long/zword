//! Pushes of an x86-64 or ARM32 function that only make room on the stack, and
//! what the pops that drop such a slot leave behind.
//!
//! A compiler that wants eight bytes of stack, to keep RSP aligned at a call,
//! pushes a register it does not need (`push rax`, `push rcx`) and drops the
//! slot again with `add rsp, 8`, with `leave`, or with a pop into a register
//! that is free by then. Nobody means the value: it is what the register held
//! at the entry. The text took it for four things all the same.
//!
//! - An argument in a register: `push rax; call f; pop rcx; jmp g` left "RCX
//!   set" in front of the jump, and `g(a, b, c, rax)` came out of it.
//! - An argument on the stack: the slot lies where the seventh argument of a
//!   call lies.
//! - A result: `pop rax; ret` in a function without one.
//! - A parameter: `push rcx` reads RCX, so the header declared four
//!   parameters, and every caller passed four arguments.
//!
//! What the value is used for decides, not the push. A slot counts
//! ([`MadeRoom`]) where
//!
//! - a push of the entry value of a register that a call may overwrite is
//!   what fills it, and its address is not used as a value,
//! - no return is known to find the stack pointer at or below it: `push rax;
//!   ret` jumps to what RAX holds,
//! - every load of it is a pop of the whole slot, and the push and the pop
//!   are no move: a store or a call lies between them, or another block
//!   begins (`push rax; pop rdi` is a move), and
//! - no instruction reads what the pop put into its register, a copy into
//!   another register included. The value can only still be there at a call
//!   or a return.
//!
//! Whether a call or a return means the popped value then depends on where
//! it came from ([`MadeRoom::passed`]). RAX, R10 and R11 carry nothing into a
//! function that reads them nowhere, so what their push left is no argument
//! and no result. An argument register can hold an argument:
//!
//! - popped back into itself it was saved (`push rdi; call f; pop rdi; jmp
//!   g`), and a call or return after the pop means it as before,
//! - popped into another register it counts as an argument only where the
//!   callee is known to read that register, and
//! - popped into RAX in front of a return it is a result only where the
//!   function also hands the register to a call that may take it: `push rdi;
//!   call f; pop rax; ret` returns its argument. Elsewhere it is taken for no
//!   result, and the text says so ([`MadeRoom::no_result`]).
//!
//! A parameter that nothing but such a push reads is none
//! (`summary::real_uses`, [`callee_reads::BodyReads::taken`]). The push itself
//! is left out of the text, which names it (`emit::hide_saves`).
//!
//! ARM32 code makes room with R3 (`push {r3, lr}` ... `pop {r3, pc}`), an
//! argument register that comes back into itself. Five things differ
//! ([`arm32`]):
//!
//! - R3 popped back into itself is a leftover like one popped into another
//!   register, not a register put back. It is the last argument register: the
//!   call in between has overwritten those in front of it, so no compiler saves
//!   it alone.
//! - A word popped into R0 or R1, the result registers, keeps its push.
//! - A call that gets an argument in all four registers may find a fifth in the
//!   slot. No answer about a callee says what it reads of the stack, so the
//!   push stays.
//! - A pointer into the frame at or below the slot is enough for the push to
//!   stay, as is a stack pointer that is not known everywhere: what a pointer
//!   reaches lies above it.
//! - In a function that may keep its arguments for `va_arg` no push counts: R3
//!   lies directly below the arguments on the stack, or one push stores R0 to
//!   R3.
//!
//! What a callee's body reads is told from its instructions alone there
//! ([`arm32::body`]).
//!
//! Under the 0.2.5 outputs alone (`PassSet::OUTPUTS_025_LATER`).
//!
//! [`callee_reads::BodyReads::taken`]: super::callee_reads::BodyReads::taken

pub(crate) mod arm32;

use std::collections::BTreeSet;

use super::callee_reads::gives_the_same;
use super::calls::{self, ArgPlace, CallTable, RecoveredCall, Source};
use super::entry_registers::{keeps_its_frame, stack_offset};
use super::float_calls;
use super::hir::{
    ArgLoc, BlockId, CallSite, Class, Function, Op, RetLoc, Target, Terminator, Value, ValueId,
    VarId,
};
use super::origin::InsnIx;
use super::stack_arguments::deep_stack_offset;
use crate::ir::{BinaryOp, CallConvention, FunctionIr};
use crate::ssa::Variable;

/// One push that only makes room.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MadeRoom {
    /// The store of the push.
    pub store: ValueId,
    /// The entry value it stores.
    pub value: ValueId,
    /// Someone can have passed the value: the register is an argument
    /// register of the convention, or an instruction reads what the register
    /// held at the entry.
    pub passed: bool,
    /// What the pops that drop the slot loaded.
    pub popped: Vec<ValueId>,
    /// What pops loaded back into the register of a value that someone can
    /// have passed. Not into R3 of ARM32.
    pub restored: Vec<ValueId>,
    /// [`leave_returns`] took what a pop left in RAX for no result, although
    /// someone can have passed the value. The text says so.
    pub no_result: bool,
}

impl MadeRoom {
    /// Whether `read` holds for something a pop loaded from the slot.
    pub(super) fn read_by(&self, read: impl Fn(ValueId) -> bool) -> bool {
        let mut loaded = self.popped.iter().chain(&self.restored);
        loaded.any(|&id| read(id))
    }
}

impl Function {
    /// Whether `id` is what a pop left in a register only to drop a slot.
    pub(super) fn popped_leftover(&self, id: ValueId) -> bool {
        self.made_room.iter().any(|room| room.popped.contains(&id))
    }

    /// Whether `id` is an entry value that nobody passed and that only pushes
    /// for room store.
    pub(super) fn pushed_leftover(&self, id: ValueId) -> bool {
        self.made_room
            .iter()
            .any(|room| !room.passed && room.value == id)
    }

    /// Whether `id` is an entry value that a push stores to make room. The
    /// push of an argument register may pass it on the stack all the same.
    pub(super) fn pushed_for_room(&self, id: ValueId) -> bool {
        self.made_room.iter().any(|room| room.value == id)
    }

    /// The registers someone can have passed whose pushed value a pop left in
    /// RAX at a return that shows no result ([`MadeRoom::no_result`]).
    pub(super) fn popped_for_no_result(&self) -> Vec<&str> {
        let mut names = Vec::new();
        for room in self.made_room.iter().filter(|room| room.no_result) {
            if let Op::LiveIn(var) = self.value(room.value).op
                && let Variable::Register { root } = &self.vars[usize::from(var)].variable
                && !names.contains(&root.as_str())
            {
                names.push(root);
            }
        }
        names
    }

    /// Whether `id` is what the register `root` held at the entry.
    pub(super) fn is_entry_value(&self, id: ValueId, root: &str) -> bool {
        matches!(self.value(id).op, Op::LiveIn(var) if is_register(self, var, root))
    }

    /// Whether `id` is the store of a push that only makes room.
    pub(super) fn makes_room(&self, id: ValueId) -> bool {
        self.made_room.iter().any(|room| room.store == id)
    }
}

/// Find the pushes of `function` that only make room and note them in
/// [`Function::made_room`]. Before the calls are recovered; the values
/// [`leave_returns`] needs are added here.
pub(crate) fn settle(ir: &FunctionIr, function: &mut Function, convention: CallConvention) {
    let mut rooms = find(ir, function, convention);
    if is_arm32(convention) {
        rooms.retain(|room| {
            !body(function).any(|(_, _, value)| {
                matches!(&value.op, Op::Call(site) if may_pass(function, site, room, convention))
            })
        });
    } else if rooms.iter().any(|room| room.passed)
        && let Some(sp) = calls::stack_pointer(convention).and_then(|root| register(function, root))
    {
        let frame = calls::Frame::new(function, sp);
        rooms.retain(|room| {
            let block =
                body(function).find_map(|(block, id, _)| (id == room.store).then_some(block));
            !room.passed
                || !body(function).any(|(at, _, value)| {
                    matches!(&value.op, Op::Call(site) if Some(at) == block
                        && behind_unlisted(function, site, room, convention, &frame))
                })
        });
    }
    function.made_room = rooms;
    if !popped_results(function, &function.made_room).is_empty()
        && let Some(rax) = register(function, "rax")
        && entry_value(function, rax).is_none()
        && let Some(like) = function
            .made_room
            .first()
            .map(|room| function.value(room.value))
    {
        let value = Value {
            op: Op::LiveIn(rax),
            bits: 64,
            class: Class::Int,
            uses: 0,
            ..like.clone()
        };
        function.values.push(value);
    }
}

/// Where a value of RAX that reaches a return comes from.
#[derive(Debug, Clone, Copy)]
enum Shown {
    /// The value a block's return shows, by its place in the list.
    Return(BlockId, usize),
    /// An input of a join of RAX, by its place in the list.
    Join(ValueId, usize),
}

/// What the pops of `rooms` loaded and returns show in RAX, directly or
/// through joins. A join that brings a value the function made on another path
/// is left as it is: without the slot it would be no result at all
/// (`summary::returned_value`), and that value would be lost.
fn popped_results(function: &Function, rooms: &[MadeRoom]) -> Vec<(Shown, ValueId)> {
    let mut found = Vec::new();
    if rooms.iter().all(|room| room.popped.is_empty()) {
        return found;
    }
    let mut returns: Vec<(Shown, ValueId)> = Vec::new();
    for (block, value) in function.blocks.iter().enumerate() {
        let Terminator::Return { values, .. } = &value.term else {
            continue;
        };
        for (place, &(loc, value)) in values.iter().enumerate() {
            if let RetLoc::Integer(var) = loc
                && is_register(function, var, "rax")
            {
                returns.push((Shown::Return(block as BlockId, place), value));
            }
        }
    }
    let mut kept: Vec<ValueId> = Vec::new();
    for returned in returns {
        let mut joins: Vec<ValueId> = Vec::new();
        let mut popped = Vec::new();
        let mut made = false;
        let mut work = vec![returned];
        while let Some((shown, id)) = work.pop() {
            if rooms.iter().any(|room| room.popped.contains(&id)) {
                popped.push((shown, id));
                continue;
            }
            match &function.value(id).op {
                Op::Phi { .. } if joins.contains(&id) => {}
                Op::Phi { inputs, .. } if joins.len() < 64 => {
                    joins.push(id);
                    let inputs = inputs.iter().enumerate();
                    work.extend(inputs.map(|(place, &(_, input))| (Shown::Join(id, place), input)));
                }
                // What the function received, what a callee left and what is
                // unknown can be there by chance. An `Op::Result` is of an
                // instruction with several results, never of a call.
                Op::LiveIn(_) | Op::Unknown { .. } | Op::CallResult { .. } => {}
                _ => made = true,
            }
        }
        if made {
            kept.extend(joins);
        } else {
            found.extend(popped);
        }
    }
    // Two returns can show one join.
    found.retain(|(shown, _)| !matches!(shown, Shown::Join(join, _) if kept.contains(join)));
    found
}

/// A return that shows what the pop of a slot for room left in RAX shows the
/// entry value of RAX instead, which is no result
/// (`summary::returned_value`). A value someone can have passed stays where
/// one of the recovered calls may take it.
pub(crate) fn leave_returns(function: &mut Function, table: &CallTable) {
    let mut results = popped_results(function, &function.made_room);
    results.retain(|&(_, id)| {
        function
            .made_room
            .iter()
            .filter(|room| room.popped.contains(&id))
            .all(|room| !room.passed || !handed_to_a_call(function, table, room.value))
    });
    let Some(entry) = register(function, "rax")
        .filter(|_| !results.is_empty())
        .and_then(|rax| entry_value(function, rax))
    else {
        return;
    };
    for (shown, id) in results {
        for room in &mut function.made_room {
            room.no_result |= room.passed && room.popped.contains(&id);
        }
        match shown {
            Shown::Return(block, place) => {
                if let Terminator::Return { values, .. } = &mut function.blocks[block as usize].term
                {
                    values[place].1 = entry;
                }
            }
            Shown::Join(join, place) => {
                if let Op::Phi { inputs, .. } = &mut function.values[join as usize].op {
                    inputs[place].1 = entry;
                }
            }
        }
    }
    function.recount();
}

/// Whether a call may take the entry value `value` in the register that
/// holds it: the recovered list has the register, or the list is not known.
fn handed_to_a_call(function: &Function, table: &CallTable, value: ValueId) -> bool {
    let takes = |site: &CallSite, call: Option<&RecoveredCall>| {
        let mut held = site.args.iter().filter(|arg| arg.value == value);
        held.any(|arg| {
            let ArgLoc::Register(var) = arg.loc;
            call.is_none_or(|call| {
                call.args
                    .iter()
                    .any(|arg| arg.place == ArgPlace::Register(var))
                    || call.incomplete_arguments
                    || (call.args.is_empty() && call.arity == Source::Heuristic)
            })
        })
    };
    function.blocks.iter().enumerate().any(|(index, block)| {
        block.body.iter().any(|&id| match &function.value(id).op {
            Op::Call(site) => takes(site, table.of_value(id)),
            _ => false,
        }) || match &block.term {
            Terminator::TailCall { site, .. } => takes(site, table.of_block(index as BlockId)),
            _ => false,
        }
    })
}

/// The value that stands for what the 64-bit register `var` held at the entry.
fn entry_value(function: &Function, var: VarId) -> Option<ValueId> {
    function
        .values
        .iter()
        .position(|value| value.bits == 64 && matches!(value.op, Op::LiveIn(same) if same == var))
        .map(|id| id as ValueId)
}

fn is_arm32(convention: CallConvention) -> bool {
    matches!(
        convention,
        CallConvention::Aapcs32 | CallConvention::Aapcs32Vfp
    )
}

/// How the code of a convention pushes and pops.
enum Transfers<'a> {
    /// One register of eight bytes at a time.
    X64(&'a FunctionIr),
    /// Lists of registers of four bytes.
    Arm32(arm32::Transfers<'a>),
}

impl<'a> Transfers<'a> {
    /// The register that `at` pushes to the slot at `offset`.
    fn pushed(&self, function: &Function, at: InsnIx, offset: i64) -> Option<&'a str> {
        match self {
            Self::X64(ir) => float_calls::pushed_by(ir, function, at),
            Self::Arm32(transfers) => transfers.register(function, at, true, offset),
        }
    }

    /// The register that `at` pops the slot at `offset` into.
    fn popped(&self, function: &Function, at: InsnIx, offset: i64) -> Option<&'a str> {
        match self {
            Self::X64(ir) => float_calls::popped_by(ir, function, at),
            Self::Arm32(transfers) => transfers.register(function, at, false, offset),
        }
    }
}

/// The pushes of `function` that only make room. The function may be a built
/// one that no rule has simplified yet.
fn find(ir: &FunctionIr, function: &Function, convention: CallConvention) -> Vec<MadeRoom> {
    let arm32 = is_arm32(convention);
    if !arm32
        && !matches!(
            convention,
            CallConvention::SysvAmd64 | CallConvention::MicrosoftX64
        )
    {
        return Vec::new();
    }
    let word = if arm32 { arm32::WORD } else { 8 };
    let Some(sp) = calls::stack_pointer(convention).and_then(|root| register(function, root))
    else {
        return Vec::new();
    };
    // The stores to the stack of what a register held at the entry.
    let mut stored = Vec::new();
    for (block, id, value) in body(function) {
        if let Op::Store { addr, v, .. } = value.op
            && let Op::LiveIn(var) = function.value(v).op
            && i64::from(function.value(v).bits) == 8 * word
            && let Variable::Register { root } = &function.vars[usize::from(var)].variable
            && !convention.preserves_register(root)
            && !(arm32 && root == arm32::LINK)
            && let Some(offset) = deep_stack_offset(function, addr, sp)
            && let Some(&made) = function.origins.members(value.origin).first()
        {
            stored.push((block, id, v, offset, root.as_str(), made));
        }
    }
    if stored.is_empty() || arm32 && arm32::is_not_known(ir, function, sp) {
        return Vec::new();
    }
    let transfers = if arm32 {
        Transfers::Arm32(arm32::Transfers::new(ir))
    } else {
        Transfers::X64(ir)
    };
    // The pushes among them, with the block, the offset of the slot from the
    // stack pointer at the entry, the register and the instruction.
    let mut rooms: Vec<(MadeRoom, usize, i64, &str, InsnIx)> = Vec::new();
    for (block, store, value, offset, root, made) in stored {
        if transfers.pushed(function, made, offset) == Some(root) {
            let room = MadeRoom {
                store,
                value,
                passed: calls::argument_registers(convention).contains(&root),
                popped: Vec::new(),
                restored: Vec::new(),
                no_result: false,
            };
            rooms.push((room, block, offset, root, made));
        }
    }
    if rooms.is_empty() {
        return Vec::new();
    }
    // What fills and what reads the slots. An access at an address that is
    // not known is not taken to reach one, as for a save the text leaves out.
    let mut stores = Vec::new();
    let mut loads = Vec::new();
    for (block, id, value) in body(function) {
        let (addr, bits, list) = match value.op {
            Op::Store { addr, v, .. } => (addr, function.value(v).bits, &mut stores),
            Op::Load { addr, .. } => (addr, value.bits, &mut loads),
            _ => continue,
        };
        if let Some(offset) = deep_stack_offset(function, addr, sp) {
            list.push((id, block, offset, i64::from(bits.div_ceil(8))));
        }
    }
    let over = |list: &[(ValueId, usize, i64, i64)], slot: i64| {
        list.iter()
            .filter(|&&(_, _, at, bytes)| at < slot + word && slot < at + bytes)
            .copied()
            .collect::<Vec<_>>()
    };
    let mut escaped = escaped_offsets(function, sp);
    if arm32 {
        escaped.extend(joined_offsets(function, sp));
    }
    // Where the stack pointer is at each `ret` of x86-64 code, which takes the
    // word there for its return address. One behind a call that never returns
    // is another function's.
    let returned: Vec<i64> = function
        .blocks
        .iter()
        .enumerate()
        .filter_map(|(index, block)| match &block.term {
            Terminator::Return {
                values,
                target: None,
                ..
            } if !keeps_its_frame(function, sp, index, values) => {
                let left = values.iter().find(|(loc, _)| loc.var() == sp);
                left.and_then(|&(_, value)| stack_offset(function, value, sp))
            }
            _ => None,
        })
        .collect();
    // The register each pop filled.
    let mut homes: Vec<(ValueId, VarId)> = Vec::new();
    rooms.retain_mut(|(room, block, slot, root, push)| {
        let reaches = |&at: &i64| at < *slot + word && (arm32 || *slot <= at);
        if escaped.iter().any(reaches) || returned.iter().any(|&at| at < *slot + word) {
            return false;
        }
        let read = over(&loads, *slot);
        if !read.is_empty() && over(&stores, *slot).len() != 1 {
            return false;
        }
        for (id, popped_in, at, bytes) in read {
            let load = function.value(id);
            let Op::Load { mem, .. } = load.op else {
                return false;
            };
            let popped = function
                .origins
                .members(load.origin)
                .first()
                .and_then(|&made| transfers.popped(function, made, at));
            let Some((popped, home)) = popped
                .filter(|popped| !convention.preserves_register(popped))
                .filter(|popped| !arm32 || arm32::may_drop(popped))
                .and_then(|popped| Some((popped, register(function, popped)?)))
            else {
                return false;
            };
            // A list is several stores of one instruction.
            let last = function.value(mem);
            let behind_the_push = mem == room.store
                || matches!(last.op, Op::Store { .. })
                    && function.origins.members(last.origin).first() == Some(push);
            let moved = popped_in == *block && behind_the_push;
            if at != *slot || bytes != word || moved {
                return false;
            }
            homes.push((id, home));
            if room.passed && popped == *root && !(arm32 && arm32::is_filler(popped)) {
                room.restored.push(id);
            } else {
                room.popped.push(id);
            }
        }
        true
    });
    if rooms.is_empty() {
        return Vec::new();
    }
    let skip: Vec<ValueId> = rooms.iter().map(|(room, ..)| room.store).collect();
    let read = instruction_reads(function, &skip, &homes);
    let is_read = |id: ValueId| read.get(id as usize).is_none_or(|read| *read);
    rooms.retain(|(room, ..)| !room.read_by(is_read));
    let mut rooms: Vec<MadeRoom> = rooms.into_iter().map(|(room, ..)| room).collect();
    for room in &mut rooms {
        room.passed |= is_read(room.value);
    }
    rooms
}

/// The stores of pushes for room that are no reads of the pushed register in
/// a callee's body (`callee_reads`), where no call is recovered. A push stays
/// a read where its slot may pass an argument on the stack, where the popped
/// value is in an argument register at a call or a jump out, and where a
/// return shows it and a call finds the pushed register as it was.
pub(crate) fn unread_pushes(
    ir: &FunctionIr,
    function: &Function,
    convention: CallConvention,
) -> Vec<ValueId> {
    let rooms = find(ir, function, convention);
    if rooms.is_empty() {
        return Vec::new();
    }
    let registers: Vec<VarId> = calls::argument_registers(convention)
        .iter()
        .filter_map(|root| register(function, root))
        .collect();
    let popped_into = |(var, value): (VarId, ValueId), room: &MadeRoom| {
        registers.contains(&var) && room.read_by(|loaded| loaded == value)
    };
    let returned: Vec<ValueId> = popped_results(function, &rooms)
        .into_iter()
        .map(|(_, id)| id)
        .collect();
    let handed = |site: &CallSite, room: &MadeRoom| {
        let mut held = site.args.iter().map(|arg| {
            let ArgLoc::Register(var) = arg.loc;
            (var, arg.value)
        });
        held.any(|held| popped_into(held, room))
            || may_pass(function, site, room, convention)
            || (room.read_by(|id| returned.contains(&id))
                && site.args.iter().any(|arg| arg.value == room.value))
    };
    rooms
        .into_iter()
        .filter(|room| {
            !function.blocks.iter().any(|block| {
                block.body.iter().any(
                    |&id| matches!(&function.value(id).op, Op::Call(site) if handed(site, room)),
                ) || match &block.term {
                    Terminator::TailCall { site, .. } => handed(site, room),
                    Terminator::IndirectJump { values, .. }
                    | Terminator::Unrecovered { values, .. } => values
                        .iter()
                        .any(|&(loc, value)| popped_into((loc.var(), value), room)),
                    _ => false,
                }
            })
        })
        .map(|room| room.store)
        .collect()
}

/// Whether the push of `room` can pass an argument on the stack to the call
/// `site`: its arguments fill every register of `convention`, the last one on
/// some path at least, and the slot lies at or above the stack pointer it is
/// made with. A register that is not listed holds what an earlier call left,
/// which nobody passes.
fn may_pass(
    function: &Function,
    site: &CallSite,
    room: &MadeRoom,
    convention: CallConvention,
) -> bool {
    let held = |root: &str| {
        let var = register(function, root)?;
        site.args
            .iter()
            .find(|arg| arg.loc == ArgLoc::Register(var))
    };
    let last = calls::argument_registers(convention).last();
    let last = last.and_then(|root| held(root)).filter(|arg| {
        // The address of the callee is no argument: `blx r3`.
        !matches!(site.target, Target::Indirect { value } if value == arg.value)
            && (arg.written || calls::held(function, arg) == calls::Held::Set)
    });
    if last.is_none() {
        return false;
    }
    let Some(root) = calls::stack_pointer(convention) else {
        return true;
    };
    let (Some(sp), Op::Store { addr, .. }) =
        (register(function, root), &function.value(room.store).op)
    else {
        return true;
    };
    let slot = deep_stack_offset(function, *addr, sp);
    let at = held(root).and_then(|arg| deep_stack_offset(function, arg.value, sp));
    slot.zip(at).is_none_or(|(slot, at)| slot >= at)
}

/// Whether the push of `room` and the stores after it fill the stack arguments
/// of the call `site` without a gap, and one in front of it lies in a word that
/// the function also reads. The call does not show such a word nor what lies
/// behind it, so nothing in the text would name the pushed register. Where the
/// words are shown, [`calls`] decides on this one with what is known of the
/// callee. Asked of a push in the block of the call, where compilers push its
/// arguments.
fn behind_unlisted(
    function: &Function,
    site: &CallSite,
    room: &MadeRoom,
    convention: CallConvention,
    frame: &calls::Frame,
) -> bool {
    if !may_pass(function, site, room, convention) {
        return false;
    }
    let sp = calls::stack_pointer(convention).and_then(|root| register(function, root));
    let base = calls::outgoing_stack_base(convention);
    let (Some(sp), Some(base)) = (sp, base) else {
        return false;
    };
    let at = site.args.iter().find(|arg| arg.loc == ArgLoc::Register(sp));
    let Some(first) = at.and_then(|arg| deep_stack_offset(function, arg.value, sp)) else {
        return false;
    };
    let first = first + base;
    let mut words = BTreeSet::new();
    let mut memory = site.mem;
    for _ in 0..calls::MAX_STACK_ARGUMENTS {
        let Op::Store { mem_in, addr, .. } = function.value(memory).op else {
            return false;
        };
        let Some(offset) = deep_stack_offset(function, addr, sp) else {
            return false;
        };
        if memory == room.store {
            let between = || (first..offset).step_by(8);
            return between().all(|word| words.contains(&word))
                && between().any(|word| !frame.is_outgoing(word, 8));
        }
        words.insert(offset);
        memory = mem_in;
    }
    false
}

/// The offsets from the stack pointer at the entry of the stack addresses the
/// function uses as values. What a comparison or the flags of an addition take of an
/// address reaches no memory.
fn escaped_offsets(function: &Function, sp: VarId) -> Vec<i64> {
    let mut escaped = Vec::new();
    let mut escape = |id: ValueId| {
        if !matches!(function.value(id).op, Op::LiveIn(_))
            && let Some(offset) = deep_stack_offset(function, id, sp)
        {
            escaped.push(offset);
        }
    };
    for (_, _, value) in body(function) {
        match &value.op {
            Op::Load { .. } | Op::Flags { .. } => {}
            Op::Store { v, .. } => escape(*v),
            Op::Call(site) => {
                for arg in &site.args {
                    let ArgLoc::Register(var) = arg.loc;
                    if var != sp {
                        escape(arg.value);
                    }
                }
            }
            Op::Bin(BinaryOp::Add | BinaryOp::Subtract, a, b)
                if matches!(function.value(*b).op, Op::Const(_))
                    || matches!(function.value(*a).op, Op::Const(_)) => {}
            op => op.for_each_operand(&mut escape),
        }
    }
    escaped
}

/// The offsets of the stack addresses that joins bring together, a pointer
/// that walks through the frame among them.
fn joined_offsets(function: &Function, sp: VarId) -> Vec<i64> {
    let joins = function.blocks.iter().flat_map(|block| &block.phis);
    let mut joined = Vec::new();
    for &join in joins {
        if let Op::Phi { inputs, .. } = &function.value(join).op {
            let inputs = inputs.iter();
            joined.extend(inputs.filter_map(|&(_, id)| deep_stack_offset(function, id, sp)));
        }
    }
    joined
}

/// Which values an instruction reads: an operand of something the function
/// computes, stores, compares or jumps through, a join when the join is, and
/// the entry value of a register or a value of `homes`, each with the
/// register a pop put it into, that was copied into another register. That a
/// register still holds a value at a call or a return is no read, and neither
/// is a store of `skip`. `xor r, r` and `or r, -1` read nothing, and `sbb r, r`
/// the flag only ([`gives_the_same`]): that an instruction names a part of a register is no read of
/// it, as long as nothing reads the part.
pub(super) fn instruction_reads(
    function: &Function,
    skip: &[ValueId],
    homes: &[(ValueId, VarId)],
) -> Vec<bool> {
    let mut read = vec![false; function.values.len()];
    let mut work: Vec<ValueId> = Vec::new();
    let copied = |into: VarId, value: ValueId, work: &mut Vec<ValueId>| {
        let home = match function.value(value).op {
            Op::Extract { .. } => return work.push(value),
            Op::LiveIn(var) => Some(var),
            _ => homes
                .iter()
                .find(|&&(popped, _)| popped == value)
                .map(|&(_, home)| home),
        };
        if home.is_some_and(|home| home != into) {
            work.push(value);
        }
    };
    let handed = |site: &CallSite, work: &mut Vec<ValueId>| {
        if let Target::Indirect { value } = site.target {
            work.push(value);
        }
        for arg in &site.args {
            let ArgLoc::Register(var) = arg.loc;
            copied(var, arg.value, work);
        }
    };
    for block in &function.blocks {
        for &phi in &block.phis {
            if let Op::Phi { var, inputs } = &function.value(phi).op {
                inputs
                    .iter()
                    .for_each(|&(_, input)| copied(*var, input, &mut work));
            }
        }
        for &id in &block.body {
            match &function.value(id).op {
                Op::Phi { .. } | Op::Extract { .. } => {}
                Op::Call(site) => handed(site, &mut work),
                Op::Insert { v, .. } => work.push(*v),
                Op::Bin(op, a, b) if gives_the_same(function, *op, *a, *b) => {}
                Op::Flags { op, a, b, prev, .. } if gives_the_same(function, *op, *a, *b) => {
                    work.extend(*prev);
                }
                Op::Store { addr, v, .. } => {
                    work.push(*addr);
                    if !skip.contains(&id) {
                        work.push(*v);
                    }
                }
                op => op.for_each_operand(|operand| work.push(operand)),
            }
        }
        let values = match &block.term {
            Terminator::Jump(_) | Terminator::NoReturn => &[][..],
            Terminator::Branch { cond, .. } => {
                work.push(*cond);
                &[]
            }
            Terminator::Switch { sel, .. } => {
                work.push(*sel);
                &[]
            }
            Terminator::Return { values, target, .. } => {
                work.extend(*target);
                values
            }
            Terminator::TailCall {
                site,
                values,
                words,
            } => {
                handed(site, &mut work);
                work.extend(words.iter().copied());
                values
            }
            Terminator::IndirectJump { target, values, .. } => {
                work.push(*target);
                values
            }
            Terminator::Unrecovered { values, .. } => values,
        };
        for &(loc, value) in values {
            copied(loc.var(), value, &mut work);
        }
    }
    while let Some(id) = work.pop() {
        let Some(slot) = read.get_mut(id as usize) else {
            continue;
        };
        if std::mem::replace(slot, true) {
            continue;
        }
        match &function.value(id).op {
            Op::Phi { inputs, .. } => work.extend(inputs.iter().map(|&(_, input)| input)),
            Op::Insert { into, .. } => work.push(*into),
            Op::Extract { v, .. } => work.push(*v),
            _ => {}
        }
    }
    read
}

/// The values of the blocks in order, each with the number of its block.
fn body(function: &Function) -> impl Iterator<Item = (usize, ValueId, &Value)> {
    let blocks = function.blocks.iter().enumerate();
    blocks.flat_map(move |(number, block)| {
        let ids = block.body.iter();
        ids.map(move |&id| (number, id, function.value(id)))
    })
}

fn is_register(function: &Function, var: VarId, name: &str) -> bool {
    matches!(function.vars.get(usize::from(var)).map(|var| &var.variable),
        Some(Variable::Register { root }) if root == name)
}

fn register(function: &Function, name: &str) -> Option<VarId> {
    (0..function.vars.len() as VarId).find(|&var| is_register(function, var, name))
}
