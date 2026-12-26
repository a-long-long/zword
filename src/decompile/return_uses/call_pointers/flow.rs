//! An entry-relative walk of local bodies. Follow full-word copies,
//! including private frame slots, and inspect the actual addressing mode.
//! No instruction, path state or frame content outlives this walk.
//!
//! The walk joins states where control flow meets: the leaders are the
//! targets inside the body of the jumps the caller index holds. Some of
//! those are no jump, and only split a block. A register or a
//! slot that differs between two incoming paths becomes unknown, so a
//! block is walked again only when its incoming state grows, and the walk
//! terminates. Every recorded use comes from a state that some path into
//! the instruction really has, so evidence (positive or negative) found
//! along one path is kept.

use super::{
    ACROSS, ADDRESS, ARGS, BYTE, CONFLICT, Call, MAX_CALLS, OTHER, READ, Scan, Site, Source,
    Summary,
    tables::{self, Jump},
    widths::{self, Held},
};
use crate::decompile::{
    abi::DataModel,
    calls::Callee,
    protos::{self, TypeKind, TypeRef},
};
use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpAccess, OpKind,
    Register,
};
use smallvec::SmallVec;
use std::cmp::Reverse;
use std::collections::BinaryHeap;

/// Instructions decoded by the walk of one function, revisits included.
const STEPS: usize = 6144;
/// Segments looked at for an address.
pub(super) const SEGMENTS: usize = 64;
/// Frame slots tracked at once.
const SLOTS: usize = 32;
/// The longest instruction.
const MAX_INSTRUCTION: usize = 15;
/// Bytes from the bound of a switch to its jump, at most, and the leaders
/// looked at to find it.
const SWITCH: u64 = 256;
const LEADERS: usize = 8;
/// The largest displacement read as an access through a pointer.
pub(super) const FIELD: u64 = 4096;
const SYSV: &[Register] = &[
    Register::RDI,
    Register::RSI,
    Register::RDX,
    Register::RCX,
    Register::R8,
    Register::R9,
];
const MS: &[Register] = &[Register::RCX, Register::RDX, Register::R8, Register::R9];

/// The integer argument registers, in order.
pub(super) fn registers(windows: bool) -> &'static [Register] {
    if windows { MS } else { SYSV }
}

#[derive(Clone, Default, PartialEq, Eq)]
struct State {
    regs: [Source; 16],
    /// Sorted by offset.
    slots: SmallVec<[(i16, Source); 8]>,
    /// How much of the frame, from its lowest address on, no other code
    /// has an address of, counted from `i16::MIN`.
    private: u16,
    /// The argument registers that may hold their value at entry.
    held: Held,
}

fn parameter_or_frame(src: Source) -> bool {
    src.parameter().is_some() || matches!(src, Source::Frame(_))
}

/// The number of each general register, of any width, and 16 for every
/// other one. Several are asked for per instruction.
static GENERAL: [u8; 256] = {
    let mut numbers = [16; 256];
    let mut i = 0;
    while i < 16 {
        numbers[Register::RAX as usize + i] = i as u8;
        numbers[Register::EAX as usize + i] = i as u8;
        numbers[Register::AX as usize + i] = i as u8;
        // AL to BL, AH to BH, SPL to R15L.
        let low = Register::AL as usize + if i < 4 { i } else { i + 4 };
        numbers[low] = i as u8;
        if i < 4 {
            numbers[low + 4] = i as u8;
        }
        i += 1;
    }
    numbers
};

/// The number of a general register, of any width.
pub(super) fn general(reg: Register) -> Option<usize> {
    let at = usize::from(GENERAL[reg as usize]);
    (at < 16).then_some(at)
}

impl State {
    fn get(&self, reg: Register) -> Source {
        general(reg).map_or(Source::Unknown, |at| self.regs[at])
    }

    fn set(&mut self, reg: Register, src: Source) {
        if let Some(at) = general(reg) {
            self.regs[at] = src;
        }
    }

    /// `clone_from` that keeps this state's slot allocation.
    fn copy_from(&mut self, other: &Self) {
        self.regs = other.regs;
        self.private = other.private;
        self.held = other.held;
        self.slots.clear();
        self.slots.extend_from_slice(&other.slots);
    }

    /// Move the stack pointer. Where it is no longer known, after an
    /// `alloca` or a realigned frame, a store through it may reach any
    /// slot: none is tracked any more, only the registers.
    fn adjust(&mut self, by: Option<i64>) {
        let sp = match self.get(Register::RSP) {
            Source::Frame(sp) => by
                .and_then(|by| i16::try_from(by).ok())
                .and_then(|by| sp.checked_add(by)),
            _ => None,
        };
        self.set(Register::RSP, sp.map_or(Source::Unknown, Source::Frame));
        if sp.is_none() {
            self.escaped();
        }
    }

    fn frame(&self, ins: &Instruction) -> Option<i16> {
        if ins.memory_index() != Register::None
            || !ins.memory_base().is_gpr64()
            || matches!(ins.segment_prefix(), Register::FS | Register::GS)
        {
            return None;
        }
        let Source::Frame(base) = self.get(ins.memory_base()) else {
            return None;
        };
        base.checked_add(i16::try_from(ins.memory_displacement64() as i64).ok()?)
    }

    fn load(&self, offset: i16) -> Source {
        self.slots
            .iter()
            .find(|s| s.0 == offset)
            .map_or(Source::Unknown, |s| s.1)
    }

    fn check_read(&self, row: &mut Summary, offset: i16, size: usize) {
        for &(at, src) in &self.slots {
            let delta = i32::from(at) - i32::from(offset);
            if delta > -8 && delta < size as i32 && (delta != 0 || size != 8) {
                row.record(src, CONFLICT);
            }
        }
    }

    fn store(&mut self, offset: i16, size: usize, src: Source) {
        let start = i32::from(offset);
        let end = start + size as i32;
        self.slots
            .retain(|slot| i32::from(slot.0) + 8 <= start || i32::from(slot.0) >= end);
        if size == 8 && self.follows(src) && end <= self.private_end() && self.slots.len() < SLOTS {
            let at = self.slots.partition_point(|slot| slot.0 < offset);
            self.slots.insert(at, (offset, src));
        }
    }

    /// A frame address plus `by`.
    fn moved(&mut self, at: i16, by: Option<i64>) -> Source {
        let at = by
            .and_then(|by| i16::try_from(by).ok())
            .and_then(|by| at.checked_add(by));
        if at.is_none() {
            self.escaped();
        }
        at.map_or(Source::Unknown, Source::Frame)
    }

    /// Any slot may change from here on where this code does not show it.
    #[cold]
    fn escaped(&mut self) {
        self.private = 0;
        self.slots.clear();
    }

    /// Other code has the frame address `at`. An object extends upward from
    /// its address, so the slots below are not part of it.
    #[cold]
    fn expose(&mut self, at: i16) {
        self.private = self
            .private
            .min((i32::from(at) - i32::from(i16::MIN)) as u16);
        let end = self.private_end();
        self.slots
            .retain(|slot| i32::from(slot.0) + 8 <= end && parameter_or_frame(slot.1));
    }

    /// Whether a slot is worth following for `src`. Once a part of the
    /// frame is known elsewhere, only for an argument, or for an address
    /// that makes another part known.
    fn follows(&self, src: Source) -> bool {
        parameter_or_frame(src) || src != Source::Unknown && self.private == u16::MAX
    }

    fn private_end(&self) -> i32 {
        i32::from(i16::MIN) + i32::from(self.private)
    }

    /// Meet `other` in place, and whether that changed this state.
    fn join(&mut self, other: &Self) -> bool {
        let mut changed = false;
        for (mine, theirs) in self.regs.iter_mut().zip(&other.regs) {
            if *mine != Source::Unknown && *mine != *theirs {
                *mine = Source::Unknown;
                changed = true;
            }
        }
        changed |= self.held.join(other.held);
        if other.private < self.private {
            self.private = other.private;
            changed = true;
        }
        let slots = self.slots.len();
        if slots != 0 && self.slots != other.slots {
            self.slots.retain(|slot| other.slots.contains(slot));
            changed |= self.slots.len() != slots;
        }
        changed
    }
}

impl Summary {
    fn record(&mut self, src: Source, use_kind: u8) {
        if let Some(i) = src.parameter() {
            self.facts[i] |= READ | use_kind;
        }
    }
}

/// Where the level of a parameter's width stands above its use. A whole
/// parameter has none.
const LEVEL: u32 = 6;

/// The use a pointer parameter of this type makes of its argument.
pub(super) fn pointer(ty: TypeRef) -> Option<u8> {
    let TypeKind::Pointer { pointee, .. } = ty.resolved().kind() else {
        return None;
    };
    match pointee.resolved().kind() {
        TypeKind::Void => Some(ADDRESS),
        TypeKind::Int(k) if k.bytes(DataModel::Lp64) == 1 => Some(BYTE),
        TypeKind::Function(_) => None,
        _ => Some(OTHER),
    }
}

/// The id of the structure `pointee` names (`structs`), interned in
/// `table` with the first prototype parameter that names it; 0 for none.
fn structure(
    table: &mut Vec<((bool, &'static str), u32, u8)>,
    pointee: TypeRef,
    row: u32,
    index: usize,
) -> u8 {
    // A union and a structure of the same tag are different types.
    let key = match pointee.resolved().kind() {
        TypeKind::Struct(tag) => (false, tag),
        TypeKind::Union(tag) => (true, tag),
        _ => return 0,
    };
    if let Some(at) = table.iter().position(|known| known.0 == key) {
        return at as u8 + 1;
    }
    if table.len() >= super::structs::LIMIT {
        return 0;
    }
    table.push((key, row, index as u8));
    table.len() as u8
}

/// A call target's prototype, as the walk reads it.
#[derive(Clone)]
pub(super) enum Known {
    /// No prototype: a local function, by its index in `Scan::locals`, or
    /// an unknown slot.
    Local(u32),
    /// A prototype the positions cannot be read from.
    Opaque { returns: bool },
    Typed {
        /// The use of each position, and the level of its width above
        /// `LEVEL`.
        kinds: SmallVec<[u8; ARGS]>,
        /// Whether the positions after `kinds` may be arguments too.
        open: bool,
        result: Source,
        returns: bool,
        /// The id of the structure each pointer position points at
        /// (`structs`), 0 for none.
        tags: [u8; ARGS],
        /// The type id of each position (`pointees`), 0 for none.
        types: [u8; ARGS],
    },
}

/// The scratch of one walk, kept by the scan so its allocations are
/// reused from one function to the next.
#[derive(Default)]
pub(super) struct Walk {
    /// The starts of the blocks, ascending.
    pub(super) leaders: Vec<u64>,
    /// The state each block was last entered with, if `live`. Kept from
    /// body to body for its allocations.
    blocks: Vec<State>,
    live: Vec<bool>,
    queued: Vec<bool>,
    queue: BinaryHeap<Reverse<usize>>,
    /// The possible sites of the body, by offset.
    pub(super) sites: Vec<Site>,
    /// The jump tables of the body, by the address of the jump, and the
    /// targets of the one at hand.
    tables: Vec<(u64, Jump)>,
    targets: Vec<u64>,
}

impl Walk {
    /// Join `state` into the block at `at`, and whether that changed it.
    fn join(&mut self, at: usize, state: &State) -> bool {
        if std::mem::replace(&mut self.live[at], true) {
            self.blocks[at].join(state)
        } else {
            self.blocks[at].copy_from(state);
            true
        }
    }

    fn merge(&mut self, at: usize, state: &State) {
        if self.join(at, state) && !self.queued[at] {
            self.queued[at] = true;
            self.queue.push(Reverse(at));
        }
    }

    /// The leader at `address`, added if the index does not hold it (the
    /// target of a counting branch or of a table).
    fn leader(&mut self, address: u64) -> usize {
        match self.leaders.binary_search(&address) {
            Ok(at) => at,
            Err(at) => {
                self.leaders.insert(at, address);
                // The scan reuses its state storage across functions. Move
                // only the active prefix, using a spare for the new leader.
                // The first join overwrites it before the block can run.
                let active = self.leaders.len();
                if self.blocks.len() < active {
                    self.blocks.insert(at, State::default());
                } else {
                    self.blocks[at..active].rotate_right(1);
                }
                self.live.insert(at, false);
                self.queued.insert(at, false);
                // Shift the queued indexes at or past the new one.
                let queue = std::mem::take(&mut self.queue);
                self.queue = queue
                    .into_iter()
                    .map(|Reverse(i)| Reverse(if i >= at { i + 1 } else { i }))
                    .collect();
                at
            }
        }
    }
}

impl Scan<'_> {
    /// A site reached with different arguments along different paths
    /// keeps each distinct set. They are one observation of the site but
    /// every one of them must agree.
    fn local_call(
        &mut self,
        site: u64,
        target: u32,
        args: [Source; ARGS],
        held: Held,
    ) -> Option<()> {
        let body = &mut self.calls[self.walk_calls..];
        // Blocks are walked from low to high, so most sites are new.
        if site <= self.last_site {
            for seen in body.iter_mut().filter(|seen| seen.site == site) {
                if seen.target != target {
                    return None;
                }
                if seen.args == args {
                    seen.held.join(held);
                    return Some(());
                }
            }
        }
        if body.len() >= MAX_CALLS {
            return None;
        }
        self.last_site = self.last_site.max(site);
        self.calls.push(Call {
            caller: 0,
            site,
            target,
            args,
            held,
        });
        Some(())
    }

    fn registers(&self) -> &'static [Register] {
        registers(self.windows)
    }

    fn address(&self, addr: u64, relative: bool) -> Source {
        if addr == 0 {
            return Source::Null;
        }
        // A small immediate coinciding with a relative virtual address
        // in an image based at zero is not a relocated data pointer.
        if !relative && !self.absolute {
            return Source::Scalar;
        }
        let in_range = addr >= self.data.0 && addr < self.data.1;
        if in_range
            && self.segments.iter().take(SEGMENTS).any(|s| {
                s.readable && !s.executable && addr >= s.address && addr - s.address < s.memory_size
            })
        {
            if self.callees.byte_string_at(addr) {
                return Source::Bytes;
            }
            if relative || self.callees.data_name(addr).is_some() {
                return Source::Address;
            }
            return Source::Unknown;
        }
        if relative {
            Source::Unknown
        } else {
            Source::Scalar
        }
    }

    /// What a call target's prototype says of its integer argument
    /// positions and its result, looked up once per target.
    fn known(&mut self, slot: bool, address: u64) -> &Known {
        let callees = self.callees;
        let model = if self.windows {
            DataModel::Llp64
        } else {
            DataModel::Lp64
        };
        let key = address << 1 | u64::from(slot);
        if let Some(&index) = self.known.get(&key) {
            return &self.answers[index as usize];
        }
        let answer = (|| {
            let target = if slot {
                Callee::Slot(address)
            } else {
                Callee::Address(address)
            };
            let Some(proto) = callees.prototype(&target) else {
                self.locals.push(address);
                return Known::Local(self.locals.len() as u32 - 1);
            };
            let Some(sig) = protos::by_row_id(protos::RowId(proto.row)) else {
                return Known::Opaque { returns: true };
            };
            let returns = sig.noreturn() != protos::NoReturn::Never;
            if sig.is_unprototyped()
                || matches!(
                    sig.return_type().resolved().kind(),
                    TypeKind::Struct(_) | TypeKind::Union(_)
                )
            {
                return Known::Opaque { returns };
            }
            let mut kinds = SmallVec::new();
            let mut tags = [0; ARGS];
            let mut types = [0; ARGS];
            let mut open = sig.is_variadic();
            for (index, param) in sig.params().take(ARGS).enumerate() {
                types[index] = self.types.id(param.ty, model, proto.row, index);
                let bytes = match param.ty.resolved().kind() {
                    TypeKind::Pointer { pointee, .. } => {
                        tags[index] = structure(&mut self.structs, pointee, proto.row, index);
                        kinds.push(pointer(param.ty).unwrap_or(CONFLICT));
                        continue;
                    }
                    TypeKind::Int(kind) if kind.bytes(model) <= 8 => kind.bytes(model),
                    TypeKind::Bool => 1,
                    TypeKind::Enum(_) => 4,
                    // Mixed-class lowering can change the positional
                    // mapping. Never slide past an unknown slot.
                    _ => {
                        open = true;
                        break;
                    }
                };
                let level = widths::level(usize::from(bytes)) % widths::WHOLE;
                kinds.push(CONFLICT | level << LEVEL);
            }
            let result = match pointer(sig.return_type()) {
                Some(BYTE) => Source::Bytes,
                Some(_) => Source::Address,
                None => Source::Unknown,
            };
            Known::Typed {
                kinds,
                open,
                result,
                returns,
                tags,
                types,
            }
        })();
        let index = self.answers.len();
        self.answers.push(answer);
        self.known.insert(key, index as u32);
        &self.answers[index]
    }

    /// Keep what the body just walked, the row `row`, says of structures:
    /// the structure each typed frame address is, and each parameter.
    pub(super) fn keep_structs(&mut self, row: u32) {
        if self.row_tags != [0; ARGS] {
            self.found.uses.push((row, self.row_tags));
        }
        if self.frame_tags.is_empty() || self.frame_overflow {
            return;
        }
        let tags = &mut self.frame_tags;
        tags.sort_unstable();
        let mut objects: Vec<(i16, u8)> = Vec::with_capacity(tags.len());
        for &(at, id) in tags.iter() {
            match objects.last_mut() {
                Some(last) if last.0 == at => last.1 = super::structs::join(last.1, id),
                _ => objects.push((at, id)),
            }
        }
        self.found.frames.push((row, objects.into_boxed_slice()));
    }

    /// Whether the call can return.
    fn call(&mut self, ins: &Instruction, state: &mut State, row: &mut Summary) -> Option<bool> {
        let target = match ins.op0_kind() {
            OpKind::NearBranch64 => Some((false, ins.near_branch_target())),
            OpKind::Memory if ins.is_ip_rel_memory_operand() && !ins.has_segment_prefix() => {
                Some((true, ins.ip_rel_memory_address()))
            }
            OpKind::Memory | OpKind::Register
                if ins.is_call_near_indirect() || ins.is_jmp_near_indirect() =>
            {
                self.target_reads(ins, state, row);
                None
            }
            _ => return None,
        };
        self.enter(ins.ip(), target, state, row)
    }

    /// What an indirect call or jump does with its own operand: it calls a
    /// register, and reads a whole pointer from memory.
    fn target_reads(&mut self, ins: &Instruction, state: &mut State, row: &mut Summary) {
        self.entry_reads(ins, None, state, row);
        let (base, index) = (ins.memory_base(), ins.memory_index());
        if ins.op0_kind() == OpKind::Register {
            row.record(state.get(ins.op0_register()), CONFLICT);
        } else if let Some(at) = state.frame(ins) {
            row.record(state.load(at), CONFLICT);
        } else if index == Register::None
            && base.is_gpr64()
            && !ins.has_segment_prefix()
            && (ins.memory_displacement64() as i64).unsigned_abs() <= FIELD
        {
            row.record(state.get(base), OTHER);
        } else {
            row.record(state.get(base), CONFLICT);
            row.record(state.get(index), CONFLICT);
        }
    }

    /// Hand the registers to the code at `target`, an import slot or an
    /// address, or to code that is not known.
    fn enter(
        &mut self,
        site: u64,
        target: Option<(bool, u64)>,
        state: &mut State,
        row: &mut Summary,
    ) -> Option<bool> {
        let mut args = [Source::Unknown; ARGS];
        for (arg, &reg) in args.iter_mut().zip(self.registers()) {
            // The call leaves nothing known in them.
            *arg = std::mem::take(&mut state.regs[reg.number()]);
        }
        let mut result = Source::Unknown;
        let mut returns = true;
        let held = std::mem::take(&mut state.held);
        let elf = self.elf;
        let known = match target {
            Some((slot, address)) => self.known(slot, address),
            None => &Known::Opaque { returns: true },
        };
        let mut typed_tags = [0; ARGS];
        let mut typed_types = [0; ARGS];
        match known {
            Known::Typed {
                kinds,
                open,
                result: typed,
                returns: known,
                tags,
                types,
            } => {
                returns = *known;
                typed_tags = *tags;
                typed_types = *types;
                if held.live != 0 {
                    for i in 0..ARGS {
                        match kinds.get(i) {
                            Some(kind) => {
                                let level = match *kind >> LEVEL {
                                    0 => widths::WHOLE,
                                    level => level,
                                };
                                row.reads.hand(held, 1 << i, level);
                            }
                            None if *open => row.reads.hand(held, 1 << i, widths::WHOLE),
                            None => {}
                        }
                    }
                }
                for (src, &kind) in args.into_iter().zip(kinds.iter()) {
                    let kind = kind & ((1 << LEVEL) - 1);
                    if matches!(src, Source::Cursor(_)) {
                        row.record(src, kind & (CONFLICT | OTHER));
                    } else {
                        row.record(src, kind | ACROSS);
                    }
                }
                result = *typed;
                // A cheap prefilter only. The slot proof checks the exact
                // resolved types again, including the distinction between
                // a plain char and a one-byte integer.
                if elf && (result == Source::Bytes || kinds.contains(&BYTE)) {
                    row.slot_candidates |= super::string_slots::PROTOTYPE;
                }
            }
            Known::Opaque { returns: known } => {
                returns = *known;
                row.reads.hand(held, u8::MAX, widths::WHOLE);
            }
            &Known::Local(local) => match target {
                Some((false, _)) => {
                    self.local_call(site, local, args, held)?;
                    state.held.live = held.live;
                }
                _ => row.reads.hand(held, u8::MAX, widths::WHOLE),
            },
        }
        for (&src, &id) in args.iter().zip(&typed_types) {
            if let Source::Parameter(p) = src {
                self.types.hand(usize::from(p), id);
            }
        }
        for (&src, &tag) in args.iter().zip(&typed_tags) {
            match src {
                _ if tag == 0 => {}
                Source::Frame(at) if self.frame_tags.len() < super::structs::FRAME_OBJECTS => {
                    self.frame_tags.push((at, tag));
                }
                // Too many to keep: no frame object of this body is typed.
                Source::Frame(_) => self.frame_overflow = true,
                Source::Parameter(p) => {
                    let at = &mut self.row_tags[usize::from(p)];
                    *at = super::structs::join(*at, tag);
                }
                _ => {}
            }
        }
        let stored = state.slots.iter().map(|slot| slot.1);
        let lowest = args
            .into_iter()
            .chain(stored)
            .filter_map(|source| match source {
                Source::Frame(at) => Some(at),
                _ => None,
            })
            .min();
        if let Some(at) = lowest {
            state.expose(at);
        }
        // Red zone and Windows home space are not private across calls.
        if let Source::Frame(sp) = state.get(Register::RSP) {
            let low = i32::from(sp) + if self.windows { 32 } else { 0 };
            state.slots.retain(|slot| i32::from(slot.0) >= low);
        }
        state.set(Register::R10, Source::Unknown);
        state.set(Register::R11, Source::Unknown);
        state.set(Register::RAX, result);
        Some(returns)
    }

    /// What an instruction that is no call does with the values the
    /// argument registers still hold from entry. `reads` as for
    /// `widths::Entry::step`.
    fn entry_reads(
        &mut self,
        ins: &Instruction,
        reads: Option<bool>,
        state: &mut State,
        row: &mut Summary,
    ) {
        if state.held.live != 0 {
            let mut entry = widths::Entry {
                held: &mut state.held,
                reads: &mut row.reads,
                positions: &self.positions,
            };
            entry.step(ins, reads, &mut self.factory);
        }
    }

    /// What an instruction that is no call does to the state. `known` is
    /// what `plain` says of it, or `None`.
    fn step(
        &mut self,
        ins: &Instruction,
        known: Option<bool>,
        state: &mut State,
        row: &mut Summary,
    ) {
        let op = ins.mnemonic();
        let dst = ins.op0_register();
        let src = ins.op1_register();
        let memory = ins.op0_kind() == OpKind::Memory || ins.op1_kind() == OpKind::Memory;
        let frame = memory.then(|| state.frame(ins)).flatten();
        let base = ins.memory_base();
        let index = ins.memory_index();
        let width = if memory { ins.memory_size().size() } else { 0 };
        if matches!(op, Mnemonic::Nop | Mnemonic::Endbr64) {
            return;
        }
        if memory && op != Mnemonic::Lea {
            if let Some(at) = frame
                && !(op == Mnemonic::Mov && ins.op0_kind() == OpKind::Memory)
            {
                state.check_read(row, at, width);
            }
            let (left, right) = (state.get(base), state.get(index));
            if matches!(ins.segment_prefix(), Register::FS | Register::GS)
                || !base.is_gpr64()
                || width == 0
                || (ins.memory_displacement64() as i64).unsigned_abs() > FIELD
            {
                row.record(left, CONFLICT);
                row.record(right, CONFLICT);
            } else if index == Register::None {
                row.record(left, accessed(width));
            } else if ins.memory_index_scale() > 1 {
                // The scaled register counts elements of that size.
                row.record(left, if width == 1 { ADDRESS } else { OTHER });
                row.record(right, CONFLICT);
            } else {
                // One of the two is an address and the other an offset.
                // Only a register that holds a number tells which.
                let role = |other| match other {
                    Source::Scalar | Source::Null => accessed(width),
                    Source::Address | Source::Bytes | Source::Frame(_) => CONFLICT,
                    _ => 0,
                };
                row.record(left, role(right));
                row.record(right, role(left));
            }
            if matches!(right, Source::Frame(_)) {
                state.escaped();
            }
        }
        // An address plus or minus an integer is a cursor over the same
        // object. It is never an unchanged copy of the argument.
        let cursor = |value: Source| {
            value
                .parameter()
                .map_or(Source::Unknown, |p| Source::Cursor(p as u8))
        };
        match op {
            Mnemonic::Push if ins.stack_pointer_increment() == -8 => {
                state.adjust(Some(-8));
                let value = if dst.is_gpr64() {
                    state.get(dst)
                } else {
                    Source::Unknown
                };
                row.record(value, 0);
                if let Source::Frame(sp) = state.get(Register::RSP) {
                    state.store(sp, 8, value);
                }
            }
            Mnemonic::Pop if dst.is_gpr64() && dst != Register::RSP => {
                let value = match state.get(Register::RSP) {
                    Source::Frame(sp) => state.load(sp),
                    _ => Source::Unknown,
                };
                state.set(dst, value);
                state.adjust(Some(8));
            }
            Mnemonic::Leave => {
                state.set(Register::RSP, state.get(Register::RBP));
                state.set(Register::RBP, Source::Unknown);
                state.adjust(Some(8));
            }
            Mnemonic::Add | Mnemonic::Sub if dst == Register::RSP && immediate(ins.op1_kind()) => {
                let delta = ins.immediate(1) as i64;
                state.adjust(if op == Mnemonic::Add {
                    Some(delta)
                } else {
                    delta.checked_neg()
                });
            }
            Mnemonic::Mov if dst.is_gpr64() => {
                let value = match ins.op1_kind() {
                    OpKind::Register if src.is_gpr64() => state.get(src),
                    OpKind::Memory => frame.map_or(Source::Unknown, |at| state.load(at)),
                    k if immediate(k) => self.address(ins.immediate(1), false),
                    _ => Source::Unknown,
                };
                row.record(value, 0);
                state.set(dst, value);
            }
            Mnemonic::Mov if dst.is_gpr32() && ins.op1_kind() == OpKind::Immediate32 => {
                state.set(dst, self.address(ins.immediate(1), false));
            }
            Mnemonic::Mov if ins.op0_kind() == OpKind::Memory && width == 8 => {
                if self.elf
                    && let Source::Parameter(i) = state.get(base)
                {
                    row.slot_candidates |= 1 << i;
                }
                let value = if src.is_gpr64() {
                    state.get(src)
                } else if immediate(ins.op1_kind()) {
                    self.address(ins.immediate(1), false)
                } else {
                    Source::Unknown
                };
                row.record(value, 0);
                if let Some(at) = frame {
                    state.store(at, width, value);
                } else if matches!(state.get(base), Source::Frame(_))
                    || matches!(state.get(index), Source::Frame(_))
                {
                    state.escaped();
                } else if let Source::Frame(at) = value {
                    state.expose(at);
                }
            }
            Mnemonic::Lea if dst.is_gpr64() => {
                let displacement = ins.memory_displacement64() as i64;
                let (left, right) = (state.get(base), state.get(index));
                let value = if ins.is_ip_rel_memory_operand() {
                    self.address(ins.ip_rel_memory_address(), true)
                } else if let Some(offset) = frame {
                    Source::Frame(offset)
                } else if !base.is_gpr64()
                    || displacement.unsigned_abs() > FIELD
                    || matches!(ins.segment_prefix(), Register::FS | Register::GS)
                    || matches!(left, Source::Frame(_))
                    || matches!(right, Source::Frame(_))
                {
                    row.record(left, CONFLICT);
                    row.record(right, CONFLICT);
                    if matches!(left, Source::Frame(_)) || matches!(right, Source::Frame(_)) {
                        state.escaped();
                    }
                    Source::Unknown
                } else {
                    // A scaled register counts elements. Of two others
                    // either may be the address, as in a sum of registers.
                    let scaled = index != Register::None && ins.memory_index_scale() > 1;
                    row.record(left, 0);
                    row.record(right, if scaled { CONFLICT } else { 0 });
                    if index == Register::None && displacement == 0 {
                        left
                    } else if scaled || right.parameter().is_none() {
                        cursor(left)
                    } else if left == Source::Scalar {
                        cursor(right)
                    } else {
                        Source::Unknown
                    }
                };
                state.set(dst, value);
            }
            Mnemonic::Test if dst == src && dst.is_gpr64() => {
                row.record(state.get(dst), 0);
            }
            Mnemonic::Cmp
                if immediate(ins.op1_kind())
                    && ins.immediate(1) == 0
                    && (dst.is_gpr64() || width == 8) =>
            {
                row.record(frame.map_or_else(|| state.get(dst), |at| state.load(at)), 0);
            }
            Mnemonic::Inc | Mnemonic::Dec if dst.is_gpr64() => {
                let value = match state.get(dst) {
                    Source::Frame(at) => {
                        state.moved(at, Some(if op == Mnemonic::Inc { 1 } else { -1 }))
                    }
                    value => {
                        row.record(value, 0);
                        cursor(value)
                    }
                };
                state.set(dst, value);
            }
            Mnemonic::Add | Mnemonic::Sub if dst.is_gpr64() && immediate(ins.op1_kind()) => {
                let delta = ins.immediate(1) as i64;
                let value = match state.get(dst) {
                    Source::Frame(at) => state.moved(
                        at,
                        if op == Mnemonic::Add {
                            Some(delta)
                        } else {
                            delta.checked_neg()
                        },
                    ),
                    value => {
                        row.record(value, 0);
                        cursor(value)
                    }
                };
                state.set(dst, value);
            }
            Mnemonic::Add | Mnemonic::Sub
                if dst.is_gpr64() && ins.op1_kind() == OpKind::Register && src.is_gpr64() =>
            {
                let (left, right) = (state.get(dst), state.get(src));
                let value = if matches!(left, Source::Frame(_)) || matches!(right, Source::Frame(_))
                {
                    state.escaped();
                    Source::Unknown
                } else {
                    // A difference of two addresses is a number, and either
                    // term of a sum may be the address: neither says what
                    // the arguments are.
                    row.record(left, 0);
                    row.record(right, 0);
                    if op == Mnemonic::Sub && right != Source::Scalar {
                        Source::Unknown
                    } else if right.parameter().is_none() {
                        cursor(left)
                    } else if op == Mnemonic::Add && left.parameter().is_none() {
                        cursor(right)
                    } else {
                        Source::Unknown
                    }
                };
                state.set(dst, value);
            }
            Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Add | Mnemonic::Sub
                if width == 8
                    && ins.op0_kind() == OpKind::Memory
                    && frame.is_some()
                    && (matches!(op, Mnemonic::Inc | Mnemonic::Dec)
                        || immediate(ins.op1_kind())) =>
            {
                if let Some(at) = frame {
                    let value = match state.load(at) {
                        Source::Frame(_) => Source::Unknown,
                        value => cursor(value),
                    };
                    state.store(at, 8, value);
                }
            }
            _ => match known.or_else(|| plain(ins)) {
                Some(reads) => two_operands(ins, state, row, frame, reads),
                None => self.other(ins, state, row, frame, width),
            },
        }
    }

    /// Other operations kill their destinations. Reading an argument as
    /// an integer (even its low byte), or modifying only part of a spill,
    /// must not be mistaken for forwarding the original pointer.
    fn other(
        &mut self,
        ins: &Instruction,
        state: &mut State,
        row: &mut Summary,
        frame: Option<i16>,
        width: usize,
    ) {
        let info = self.factory.info(ins);
        let reads = |a| {
            matches!(
                a,
                OpAccess::Read | OpAccess::CondRead | OpAccess::ReadWrite | OpAccess::ReadCondWrite
            )
        };
        let writes = |a| {
            matches!(
                a,
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            )
        };
        if let Some(at) = frame {
            let a = if ins.op0_kind() == OpKind::Memory {
                info.op0_access()
            } else {
                info.op1_access()
            };
            if reads(a) {
                row.record(state.load(at), use_of(ins));
            }
            if writes(a) {
                state.store(at, width, Source::Unknown);
            }
        } else if info.used_memory().iter().any(|m| {
            writes(m.access())
                && (matches!(state.get(m.base()), Source::Frame(_))
                    || matches!(state.get(m.index()), Source::Frame(_)))
        }) {
            state.escaped();
        }
        for r in info.used_registers() {
            let reg = r.register();
            if !reg.is_gpr() || !reads(r.access()) {
                continue;
            }
            // The addressing registers have already supplied their evidence.
            // A second use in the same instruction must be checked too.
            if width != 0
                && (reg == ins.memory_base() || reg == ins.memory_index())
                && !(0..ins.op_count()).any(|i| {
                    ins.op_kind(i) == OpKind::Register
                        && ins.op_register(i).full_register() == reg
                        && reads(info.op_access(i))
                })
            {
                continue;
            }
            row.record(state.get(reg), use_of(ins));
            if matches!(state.get(reg), Source::Frame(_)) {
                state.escaped();
            }
        }
        for r in info.used_registers() {
            if writes(r.access()) {
                let value = if r.register().full_register() == ins.op0_register().full_register() {
                    written(ins)
                } else {
                    Source::Unknown
                };
                state.set(r.register(), value);
            }
        }
    }

    /// Walk every block reachable from the entry, joining states where
    /// paths meet. Bound exhaustion, an indirect branch that is neither a
    /// tail call nor a switch `tables` can read, or falling out of the
    /// observed range leaves no summary, including no caller vote.
    ///
    /// `walk.leaders` holds the starts of the blocks, the entry first.
    pub(super) fn read(&mut self, entry: u64, bytes: &[u8]) -> Option<Summary> {
        let mut walk = std::mem::take(&mut self.walk);
        let row = self.explore(&mut walk, entry, bytes);
        self.walk = walk;
        row
    }

    /// Set `walk.targets` to what the jump at `jump` can reach through the
    /// table it reads, or none for a tail call through a loaded pointer.
    fn targets(&mut self, walk: &mut Walk, entry: u64, bytes: &[u8], jump: u64) -> Option<()> {
        let bytes = &bytes[..bytes.len().min((jump - entry) as usize + MAX_INSTRUCTION)];
        walk.targets.clear();
        // A block entered again may start between the bound and the jump.
        let found = match walk.tables.iter().find(|table| table.0 == jump) {
            Some(known) => known.1,
            None => {
                let up = walk.leaders.partition_point(|&leader| leader <= jump);
                let found = walk.leaders[..up]
                    .iter()
                    .rev()
                    .take(LEADERS)
                    .take_while(|&&start| jump - start <= SWITCH)
                    .find_map(|&start| {
                        tables::find(&bytes[(start - entry) as usize..], start, jump)
                    })?;
                walk.tables.push((jump, found));
                found
            }
        };
        if let Jump::Table(table) = found {
            let rows = (self.read)(table.address, (table.rows * table.size) as usize)?;
            walk.targets.extend(table.targets(&rows));
            walk.targets.sort_unstable();
            walk.targets.dedup();
        }
        Some(())
    }

    fn explore(&mut self, walk: &mut Walk, entry: u64, bytes: &[u8]) -> Option<Summary> {
        let end = entry.checked_add(bytes.len() as u64)?;
        let mut decoder = Decoder::with_ip(64, bytes, entry, DecoderOptions::NONE);
        let mut ins = Instruction::default();
        if walk.blocks.len() < walk.leaders.len() {
            walk.blocks.resize(walk.leaders.len(), State::default());
        }
        walk.live.clear();
        walk.live.resize(walk.leaders.len(), false);
        walk.queued.clear();
        walk.queued.resize(walk.leaders.len(), false);
        walk.queue.clear();
        walk.tables.clear();
        self.walk_calls = self.calls.len();
        self.last_site = 0;
        self.frame_tags.clear();
        self.frame_overflow = false;
        self.row_tags = [0; ARGS];
        self.types.drop_row();

        let mut state = State::default();
        state.set(Register::RSP, Source::Frame(0));
        state.private = u16::MAX;
        for (i, &reg) in self.registers().iter().enumerate() {
            state.set(reg, Source::Parameter(i as u8));
        }
        state.held = Held::all(self.registers().len());
        let mut row = Summary {
            entry,
            ..Summary::default()
        };
        walk.merge(0, &state);
        let mut steps = STEPS;
        while let Some(Reverse(at)) = walk.queue.pop() {
            // Already walked by falling into it.
            if !std::mem::take(&mut walk.queued[at]) {
                continue;
            }
            let start = walk.leaders[at];
            let mut up = at + 1;
            state.copy_from(&walk.blocks[at]);
            let from = (start - entry) as usize;
            let mut site = walk.sites.partition_point(|site| site.offset < from);
            decoder
                .set_position(usize::try_from(start - entry).ok()?)
                .ok()?;
            decoder.set_ip(start);
            loop {
                steps = steps.checked_sub(1)?;
                decoder.decode_out(&mut ins);
                if ins.is_invalid() {
                    return None;
                }
                let offset = (ins.ip() - entry) as usize;
                while let Some(found) = walk.sites.get_mut(site)
                    && found.offset < offset + ins.len()
                {
                    found.inside |= found.offset >= offset;
                    found.real |=
                        found.offset == offset || found.target == ins.near_branch_target();
                    site += 1;
                }
                match ins.flow_control() {
                    FlowControl::Next if ins.mnemonic() == Mnemonic::Mov => {
                        self.entry_reads(&ins, Some(false), &mut state, &mut row);
                        if !moves(&ins, &mut state, &mut row) {
                            self.step(&ins, None, &mut state, &mut row);
                        }
                    }
                    FlowControl::Next => {
                        let known = plain(&ins);
                        self.entry_reads(&ins, known, &mut state, &mut row);
                        self.step(&ins, known, &mut state, &mut row);
                    }
                    FlowControl::Call | FlowControl::IndirectCall => {
                        // Code that would run on past its end calls a
                        // function that does not return.
                        if !self.call(&ins, &mut state, &mut row)? || ins.next_ip() >= end {
                            break;
                        }
                    }
                    FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                        if ins.op0_kind() != OpKind::NearBranch64 {
                            return None;
                        }
                        let target = ins.near_branch_target();
                        let jump = ins.flow_control() == FlowControl::UnconditionalBranch;
                        if target < entry || target >= end {
                            row.reads.kept |= state.held.live;
                            if jump {
                                self.call(&ins, &mut state, &mut row)?;
                                break;
                            }
                            // The unlikely part of a split function, or a
                            // tail call on a condition. The path that stays
                            // keeps its state.
                            let mut left = state.clone();
                            self.call(&ins, &mut left, &mut row)?;
                        } else {
                            // Only the counting branches read a general register.
                            if !jump
                                && matches!(
                                    ins.mnemonic(),
                                    Mnemonic::Loop
                                        | Mnemonic::Loope
                                        | Mnemonic::Loopne
                                        | Mnemonic::Jrcxz
                                        | Mnemonic::Jecxz
                                        | Mnemonic::Jcxz
                                )
                            {
                                self.entry_reads(&ins, None, &mut state, &mut row);
                                self.step(&ins, None, &mut state, &mut row);
                            }
                            let known = walk.leaders.len();
                            let leader = walk.leader(target);
                            if walk.leaders.len() != known {
                                up = 0;
                            }
                            walk.merge(leader, &state);
                            if jump {
                                break;
                            }
                        }
                    }
                    FlowControl::IndirectBranch
                        if ins.op0_kind() == OpKind::Memory
                            && ins.memory_index() == Register::None
                            && (ins.is_ip_rel_memory_operand()
                                || (ins.memory_displacement64() as i64).unsigned_abs()
                                    <= FIELD) =>
                    {
                        row.reads.kept |= state.held.live;
                        self.call(&ins, &mut state, &mut row)?;
                        break;
                    }
                    FlowControl::IndirectBranch => {
                        row.reads.kept |= state.held.live;
                        self.target_reads(&ins, &mut state, &mut row);
                        self.targets(walk, entry, bytes, ins.ip())?;
                        let targets = std::mem::take(&mut walk.targets);
                        if targets.is_empty() {
                            self.enter(ins.ip(), None, &mut state, &mut row)?;
                        }
                        for &target in &targets {
                            if target < entry || target >= end {
                                let mut left = state.clone();
                                self.enter(ins.ip(), None, &mut left, &mut row)?;
                            } else {
                                let leader = walk.leader(target);
                                walk.merge(leader, &state);
                            }
                        }
                        walk.targets = targets;
                        break;
                    }
                    FlowControl::Return if ins.mnemonic() == Mnemonic::Ret => {
                        row.reads.kept |= state.held.live;
                        break;
                    }
                    // Nothing runs on past a trap. Compilers put one after a
                    // call that does not return.
                    _ if matches!(
                        ins.mnemonic(),
                        Mnemonic::Ud2 | Mnemonic::Int3 | Mnemonic::Hlt
                    ) =>
                    {
                        break;
                    }
                    _ => return None,
                }
                // Falling into a leader joins its state there, and goes on
                // when that state is new and no earlier block is waiting.
                let next = ins.next_ip();
                while walk.leaders.get(up).is_some_and(|&leader| leader < next) {
                    up += 1;
                }
                if walk.leaders.get(up) == Some(&next) {
                    let first = !walk.live[up];
                    if !walk.join(up, &state) {
                        break;
                    }
                    if walk
                        .queue
                        .peek()
                        .is_some_and(|&Reverse(lowest)| lowest < up)
                    {
                        if !std::mem::replace(&mut walk.queued[up], true) {
                            walk.queue.push(Reverse(up));
                        }
                        break;
                    }
                    walk.queued[up] = false;
                    if !first {
                        state.copy_from(&walk.blocks[up]);
                    }
                    up += 1;
                }
            }
        }
        Some(row)
    }
}

/// `other` for an instruction `plain` knows, without looking up its
/// accesses.
#[inline(always)]
fn two_operands(
    ins: &Instruction,
    state: &mut State,
    row: &mut Summary,
    frame: Option<i16>,
    reads: bool,
) {
    let width = ins.memory_size().size();
    let (dst, src) = (ins.op0_register(), ins.op1_register());
    let stores = ins.op0_kind() == OpKind::Memory;
    let loads = ins.op1_kind() == OpKind::Memory;
    if let Some(at) = frame {
        if loads || reads {
            row.record(state.load(at), use_of(ins));
        }
        if stores && writes(ins.mnemonic()) {
            state.store(at, width, Source::Unknown);
        }
    } else if stores
        && writes(ins.mnemonic())
        && (matches!(state.get(ins.memory_base()), Source::Frame(_))
            || matches!(state.get(ins.memory_index()), Source::Frame(_)))
    {
        state.escaped();
    }
    let mut read = |state: &mut State, reg: Register| {
        if reg.is_gpr() {
            let value = state.get(reg);
            row.record(value, use_of(ins));
            if matches!(value, Source::Frame(_)) {
                state.escaped();
            }
        }
    };
    if reads {
        read(state, dst);
    }
    if !clears(ins) {
        read(state, src);
    }
    if dst.is_gpr() && writes(ins.mnemonic()) {
        state.set(dst, written(ins));
    }
}

/// What an access of `width` bytes says of the pointer it goes through.
fn accessed(width: usize) -> u8 {
    if width == 1 { BYTE } else { OTHER }
}

/// Clearing a register with itself reads nothing.
pub(super) fn clears(ins: &Instruction) -> bool {
    ins.op0_kind() == OpKind::Register
        && ins.op1_kind() == OpKind::Register
        && ins.op0_register() == ins.op1_register()
        && matches!(ins.mnemonic(), Mnemonic::Xor | Mnemonic::Sub)
}

/// What an operation other than a move says of a value it reads. Most read
/// a number. Some are as common on addresses, and say nothing of what the
/// value is: a comparison or a choice of two words, a difference (its low
/// half too, for a length), a carry added, a test for zero of two words at
/// once, and a check or round of the alignment.
fn use_of(ins: &Instruction) -> u8 {
    let word = match ins.op0_kind() {
        OpKind::Register => ins.op0_register().is_gpr64(),
        _ => ins.memory_size().size() == 8,
    };
    let constant = immediate(ins.op1_kind());
    let either = match ins.mnemonic() {
        Mnemonic::Cmp | Mnemonic::Or => word && !constant,
        Mnemonic::Sub => (word || ins.op0_register().is_gpr32()) && !constant,
        Mnemonic::Lea => ins.op0_register().is_gpr32(),
        Mnemonic::Adc | Mnemonic::Sbb => word && constant,
        Mnemonic::And | Mnemonic::Test => {
            constant && {
                let mask = ins.immediate(1) as i64;
                matches!(mask, 3 | 7 | 15 | 31 | 63)
                    || word && matches!(!mask, 3 | 7 | 15 | 31 | 63)
            }
        }
        // CMOVcc, of the instructions with a condition and a whole word.
        _ => word && ins.condition_code() != ConditionCode::None,
    };
    if either { 0 } else { CONFLICT }
}

/// What such an operation leaves in its first operand, a register.
fn written(ins: &Instruction) -> Source {
    let dst = ins.op0_register();
    if clears(ins) && (dst.is_gpr32() || dst.is_gpr64()) {
        Source::Null
    } else if dst.is_gpr32() {
        Source::Scalar
    } else {
        Source::Unknown
    }
}

/// `step` for the most common instruction, a move that reaches no
/// argument's memory, or `false` with nothing changed.
#[inline(always)]
fn moves(ins: &Instruction, state: &mut State, row: &mut Summary) -> bool {
    if ins.mnemonic() != Mnemonic::Mov {
        return false;
    }
    let (dst, src) = (ins.op0_kind(), ins.op1_kind());
    let (to, from) = (ins.op0_register(), ins.op1_register());
    let loaded = if to.is_gpr32() {
        Source::Scalar
    } else {
        Source::Unknown
    };
    if dst == OpKind::Register && src == OpKind::Register {
        if !to.is_gpr64() || !from.is_gpr64() {
            return false;
        }
        let value = state.get(from);
        row.record(value, 0);
        state.set(to, value);
        return true;
    }
    let width = ins.memory_size().size();
    if ins.memory_index() != Register::None || width == 0 {
        return false;
    }
    let base = state.get(ins.memory_base());
    if base.parameter().is_some() {
        return false;
    }
    let frame = if let Source::Frame(_) = base {
        match state.frame(ins) {
            Some(at) if state.slots.len() < SLOTS => Some(at),
            _ => return false,
        }
    } else {
        None
    };
    match (dst, src) {
        (OpKind::Register, OpKind::Memory) => {
            let mut value = loaded;
            if let Some(at) = frame {
                state.check_read(row, at, width);
                let slot = state.load(at);
                if to.is_gpr64() {
                    row.record(slot, 0);
                    value = slot;
                } else {
                    row.record(slot, CONFLICT);
                }
            }
            state.set(to, value);
        }
        (OpKind::Memory, OpKind::Register) => {
            let value = state.get(from);
            let whole = from.is_gpr64();
            row.record(value, if whole { 0 } else { CONFLICT });
            if let Some(at) = frame {
                let kept = if whole { value } else { Source::Unknown };
                state.store(at, width, kept);
            }
            if let Source::Frame(at) = value {
                if !whole {
                    state.escaped();
                } else if frame.is_none() {
                    state.expose(at);
                }
            }
        }
        _ => return false,
    }
    true
}

/// Whether an instruction reads its first operand, for the common ones
/// with one or two operands and no other register, or `None`.
pub(super) fn plain(ins: &Instruction) -> Option<bool> {
    let reads = match ins.mnemonic() {
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => false,
        Mnemonic::Xor | Mnemonic::Sub if clears(ins) => false,
        Mnemonic::Add
        | Mnemonic::Sub
        | Mnemonic::And
        | Mnemonic::Or
        | Mnemonic::Xor
        | Mnemonic::Cmp
        | Mnemonic::Test
        | Mnemonic::Shl
        | Mnemonic::Shr
        | Mnemonic::Sar
        | Mnemonic::Rol
        | Mnemonic::Ror => true,
        Mnemonic::Imul if ins.op_count() == 2 => true,
        Mnemonic::Inc | Mnemonic::Dec | Mnemonic::Neg | Mnemonic::Not => {
            return matches!(ins.op0_kind(), OpKind::Register | OpKind::Memory).then_some(true);
        }
        // A vector register is no argument here: only an address matters.
        Mnemonic::Movaps
        | Mnemonic::Movups
        | Mnemonic::Movdqa
        | Mnemonic::Movdqu
        | Mnemonic::Movss
        | Mnemonic::Movsd
        | Mnemonic::Xorps
        | Mnemonic::Pxor => false,
        _ => return None,
    };
    let operand = |kind| matches!(kind, OpKind::Register | OpKind::Memory) || immediate(kind);
    let memory = ins.op0_kind() == OpKind::Memory || ins.op1_kind() == OpKind::Memory;
    (ins.op_count() == 2
        && operand(ins.op0_kind())
        && operand(ins.op1_kind())
        && (!memory || ins.memory_size().size() != 0))
        .then_some(reads)
}

/// Whether an instruction of `plain` writes its first operand.
pub(super) fn writes(op: Mnemonic) -> bool {
    !matches!(op, Mnemonic::Cmp | Mnemonic::Test)
}

pub(super) fn immediate(k: OpKind) -> bool {
    matches!(
        k,
        OpKind::Immediate8
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32
            | OpKind::Immediate32to64
            | OpKind::Immediate64
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use iced_x86::InstructionInfoFactory;

    struct None;
    impl crate::decompile::calls::CalleeSource for None {}

    #[test]
    fn general_registers_have_the_number_of_the_whole_one() {
        for reg in Register::values() {
            let number = reg.is_gpr().then(|| reg.full_register().number());
            assert_eq!(general(reg), number, "{reg:?}");
        }
    }

    fn test_scan() -> Scan<'static> {
        Scan {
            callees: &None,
            segments: &[],
            data: (0, 0),
            absolute: true,
            windows: false,
            elf: false,
            factory: InstructionInfoFactory::new(),
            positions: widths::Positions::new(registers(false)),
            read: &|_, _| ::std::option::Option::None,
            walk: Walk::default(),
            calls: Vec::new(),
            walk_calls: 0,
            last_site: 0,
            known: Default::default(),
            answers: Vec::new(),
            locals: Vec::new(),
            structs: Vec::new(),
            frame_tags: Vec::new(),
            frame_overflow: false,
            row_tags: [0; ARGS],
            found: Default::default(),
            types: Default::default(),
        }
    }

    #[test]
    fn dynamic_leaders_reuse_block_storage_across_functions() {
        let mut scan = test_scan();
        for i in 0..64 {
            let entry = 0x1000 + i * 16;
            // jrcxz to the return. On alternate iterations another
            // known block follows that target, so insertion moves it.
            let bytes = [0xe3, 1, 0x90, 0xc3, 0xc3];
            let mut fresh = test_scan();
            for worker in [&mut scan, &mut fresh] {
                worker.walk.sites.clear();
                worker.walk.leaders.clear();
                worker.walk.leaders.push(entry);
                if i % 2 == 0 {
                    worker.walk.leaders.push(entry + 4);
                }
            }
            let row = scan.read(entry, &bytes).unwrap();
            let expected = fresh.read(entry, &bytes).unwrap();
            assert_eq!(row.facts, expected.facts);
            assert_eq!(row.reads, expected.reads);
            assert_eq!(scan.walk.leaders, fresh.walk.leaders);
            assert_eq!(scan.walk.leaders[1], entry + 3);
            assert_eq!(scan.walk.blocks.len(), 3);
        }
    }

    #[test]
    fn inserting_a_leader_keeps_the_queued_successors_state() {
        let mut scan = test_scan();
        scan.walk.blocks.resize(3, State::default());
        scan.walk.leaders.extend([0x1000, 0x1006]);
        let bytes = [
            0x74, 4, // je to the load, queuing its entry state
            0xe3, 1, // jrcxz adds a leader before the queued block
            0x90, 0xc3, // nop; ret
            0x8a, 0x07, 0xc3, // mov al, [rdi]; ret
        ];
        let row = scan.read(0x1000, &bytes).unwrap();
        assert_eq!(scan.walk.leaders, [0x1000, 0x1005, 0x1006]);
        assert_eq!(row.facts[0], READ | BYTE);
    }

    /// Every encoding of the opcodes of `plain`, over registers that hold
    /// each kind of value, leaves the state and the facts `other` leaves.
    #[test]
    fn the_two_operand_path_is_the_general_one() {
        let mut scan = test_scan();
        let mut start = State::default();
        for (i, value) in [
            Source::Parameter(0),
            Source::Cursor(1),
            Source::Unknown,
            Source::Scalar,
            Source::Frame(-64),
            Source::Frame(-32),
            Source::Address,
            Source::Bytes,
        ]
        .into_iter()
        .enumerate()
        {
            start.regs[i] = value;
            start.regs[15 - i] = value;
        }
        start.store(-56, 8, Source::Parameter(2));
        start.store(-32, 8, Source::Parameter(3));
        start.store(-24, 8, Source::Scalar);
        let mut seen = [0usize; 2];
        let opcodes: &[&[u8]] = &[
            &[0x00],
            &[0x01],
            &[0x02],
            &[0x03],
            &[0x08],
            &[0x09],
            &[0x0a],
            &[0x0b],
            &[0x20],
            &[0x21],
            &[0x22],
            &[0x23],
            &[0x28],
            &[0x29],
            &[0x2a],
            &[0x2b],
            &[0x30],
            &[0x31],
            &[0x32],
            &[0x33],
            &[0x38],
            &[0x39],
            &[0x3a],
            &[0x3b],
            &[0x63],
            &[0x80],
            &[0x81],
            &[0x83],
            &[0x84],
            &[0x85],
            &[0x88],
            &[0x89],
            &[0x8a],
            &[0x8b],
            &[0xc6],
            &[0xc7],
            &[0xc0],
            &[0xc1],
            &[0xd1],
            &[0xd3],
            &[0xf6],
            &[0xf7],
            &[0xfe],
            &[0xff],
            &[0x0f, 0xaf],
            &[0x0f, 0xb6],
            &[0x0f, 0xb7],
            &[0x0f, 0xbe],
            &[0x0f, 0xbf],
            &[0x0f, 0x10],
            &[0x0f, 0x11],
            &[0x0f, 0x28],
            &[0x0f, 0x29],
            &[0x0f, 0x57],
            &[0x0f, 0x6f],
            &[0x0f, 0x7f],
            &[0x0f, 0xef],
        ];
        for prefix in [&[][..], &[0x66], &[0xf2], &[0xf3], &[0x65]] {
            for rex in [
                0u8, 0x40, 0x41, 0x42, 0x44, 0x45, 0x48, 0x49, 0x4a, 0x4c, 0x4d, 0x4f,
            ] {
                for opcode in opcodes {
                    for modrm in 0..=255u8 {
                        for sib in [0x24u8, 0x04, 0x45, 0x8c, 0xf8] {
                            let mut bytes = prefix.to_vec();
                            if rex != 0 {
                                bytes.push(rex);
                            }
                            bytes.extend_from_slice(opcode);
                            bytes.push(modrm);
                            if modrm & 7 == 4 && modrm < 0xc0 {
                                bytes.push(sib);
                            } else if sib != 0x24 {
                                continue;
                            }
                            bytes.extend([8, 0, 0, 0, 1, 0, 0, 0]);
                            let ins =
                                Decoder::with_ip(64, &bytes, 0x1000, DecoderOptions::NONE).decode();
                            if ins.is_invalid() {
                                continue;
                            }
                            let (mut a, mut b) = (start.clone(), start.clone());
                            let (mut x, mut y) = (Summary::default(), Summary::default());
                            if moves(&ins, &mut b, &mut y) {
                                scan.step(&ins, Option::None, &mut a, &mut x);
                                assert!(a == b && x.facts == y.facts, "{ins} {bytes:x?}");
                            }
                            let Some(reads) = plain(&ins) else {
                                seen[0] += 1;
                                continue;
                            };
                            seen[1] += 1;
                            let memory = ins.op0_kind() == OpKind::Memory
                                || ins.op1_kind() == OpKind::Memory;
                            let frame = memory.then(|| start.frame(&ins)).flatten();
                            let width = if memory { ins.memory_size().size() } else { 0 };
                            let (mut a, mut b) = (start.clone(), start.clone());
                            let (mut x, mut y) = (Summary::default(), Summary::default());
                            scan.other(&ins, &mut a, &mut x, frame, width);
                            two_operands(&ins, &mut b, &mut y, frame, reads);
                            assert!(a == b && x.facts == y.facts, "{ins} {bytes:x?}");
                        }
                    }
                }
            }
        }
        assert!(seen[1] > 500_000, "{seen:?}");
    }
}
