//! A byte-string cursor passed by address (semantic bit 113).
//!
//! The usual pointer analysis merges paths and forgets loads through
//! arguments. Its summaries can cheaply reject a function, but cannot
//! prove this extra indirection. Check the few remaining bodies from
//! entry, keeping paths separate and rejecting any unsupported use.
//! Nothing here contributes to the earlier pointer or width answers.

use super::{
    ARGS, Answers, CalleeSource, CallerIndex, Edge, OTHER, Source, Summary, conflict, flow, widths,
};
use crate::decompile::{
    abi::DataModel,
    calls::Callee,
    protos::{self, IntKind, TypeKind, TypeRef},
};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpKind,
    Register,
};
use smallvec::SmallVec;
use std::sync::{Arc, Mutex};

/// Upper bit of a private prefilter. The low six bits mark word stores.
pub(super) const PROTOTYPE: u8 = 0x80;
/// An entry with no full, bounded byte range for the independent walk.
pub(super) const EXCLUDED: u8 = 0x40;
pub(super) const LIMIT: usize = 256;
const EDGE_LIMIT: usize = 1024;
pub(super) const BYTES: usize = 1024;
const STEPS: usize = 512;
const PENDING: usize = 32;
const SPILLS: usize = 16;
const MAX_ADVANCE: u64 = 4096;

#[derive(Debug)]
struct Candidate {
    entry: u64,
    position: u8,
    wrapper: bool,
}

#[derive(Default, Debug)]
pub(super) struct Candidates {
    entries: Vec<Candidate>,
    answers: Mutex<Option<Box<[u8]>>>,
}

/// Only one potential slot per body. Keep the original solver's vetoes,
/// including conflicts from observed callers. One incoming edge can
/// suggest a wrapper, but only the wrapper's own walk can confirm it.
pub(super) fn candidates(
    possible: &[u32],
    rows: &[Summary],
    edges: &[Edge],
    into: &[u32],
    to: &[u32],
) -> Candidates {
    let mut found = Candidates::default();
    let eligible = |row: &Summary, i: usize| {
        !row.unsettled
            && row.slot_candidates != EXCLUDED
            && row.reads.low[i] == widths::WHOLE
            && row.known(i) & OTHER != 0
            && !conflict(row.known(i))
    };
    if possible.is_empty() || possible.len() > LIMIT {
        return found;
    }
    for &j in possible {
        let row = &rows[j as usize];
        let i = row.slot_candidates.trailing_zeros() as usize;
        if eligible(row, i) {
            found.entries.push(Candidate {
                entry: row.entry,
                position: i as u8,
                wrapper: false,
            });
        }
    }
    // Too many incoming edges disable forwarding only. A direct proof
    // neither consults nor depends on optional wrapper answers.
    let direct = found.entries.len();
    let mut edges_left = EDGE_LIMIT;
    'wrappers: for &j in possible {
        let j = j as usize;
        let i = rows[j].slot_candidates.trailing_zeros() as usize;
        if !eligible(&rows[j], i) {
            continue;
        }
        let incoming = &into[to[j] as usize..to[j + 1] as usize];
        let Some(left) = edges_left.checked_sub(incoming.len()) else {
            found.entries.truncate(direct);
            break;
        };
        edges_left = left;
        for &edge in incoming {
            let edge = &edges[edge as usize];
            let caller = &rows[edge.caller as usize];
            if let Source::Parameter(p) = edge.args[i]
                && eligible(caller, usize::from(p))
            {
                if found.entries.len() >= LIMIT {
                    found.entries.truncate(direct);
                    break 'wrappers;
                }
                found.entries.push(Candidate {
                    entry: caller.entry,
                    position: p,
                    wrapper: true,
                });
            }
        }
    }
    let key = |c: &Candidate| (c.entry, c.position, c.wrapper);
    found.entries.sort_unstable_by_key(key);
    found.entries.dedup_by_key(|c| key(c));
    found
}

impl Answers {
    pub(in crate::decompile) fn string_slots(
        &self,
        entry: u64,
        callees: &dyn CalleeSource,
        index: impl FnOnce() -> Option<Arc<CallerIndex>>,
        available: impl Fn() -> bool,
    ) -> u8 {
        let entries = &self.1.entries;
        let Ok(at) = entries.binary_search_by_key(&entry, |c| c.entry) else {
            return 0;
        };
        // Only matching entries take this image's lock. A missing index
        // or short capture read must never install a negative or partial
        // table. Check the capture even when serving a warm answer.
        let mut answers = self.1.answers.lock().unwrap_or_else(|e| e.into_inner());
        if !available() {
            return 0;
        }
        if answers.is_none() {
            let Some(index) = index() else { return 0 };
            let Some(proven) = self.1.prove(callees, &index) else {
                return 0;
            };
            if !available() {
                return 0;
            }
            *answers = Some(proven);
        }
        answers.as_ref().map_or(0, |table| table[at])
    }
}

impl Candidates {
    fn prove(&self, callees: &dyn CalleeSource, index: &CallerIndex) -> Option<Box<[u8]>> {
        let entries = &self.entries;
        let mut answers = vec![0; entries.len()];
        let mut buf = [0; BYTES];
        // Prove all direct slots first. A wrapper can only consult
        // direct answers, so order, cycles and warm caches do not matter.
        for wrapper in [false, true] {
            for (i, candidate) in entries.iter().enumerate() {
                let entry = candidate.entry;
                if wrapper != candidate.wrapper
                    || (i > 0 && entries[i - 1].entry == entry)
                    || entries.get(i + 1).is_some_and(|c| c.entry == entry)
                {
                    continue;
                }
                let j = index.functions.binary_search_by_key(&entry, |r| r.0).ok()?;
                let Some(size) = index.functions[j]
                    .1
                    .checked_sub(entry)
                    .filter(|&n| n <= BYTES as u64)
                else {
                    continue;
                };
                let bytes = index
                    .code
                    .body(entry, &mut buf[..size as usize])
                    .filter(|b| b.len() == size as usize)?;
                let direct = |target| {
                    let j = entries.binary_search_by_key(&target, |c| c.entry).ok()?;
                    (!entries[j].wrapper && answers[j] != 0).then_some(entries[j].position)
                };
                if candidate.prove(bytes, callees, &direct).is_some() {
                    answers[i] = 1 << candidate.position;
                }
            }
        }
        Some(answers.into_boxed_slice())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Value {
    Other,
    Zero,
    Count,
    Frame(i16),
    Slot,
    Stale,
    /// The direct callee may return its cursor. A wrapper can hand the
    /// result on or replace it, but cannot assume it addresses other data.
    Returned,
    /// Loaded through the slot before any write, or advanced by bytes.
    Cursor,
    Advanced,
    /// A plain char pointer returned by a prototype.
    String,
}

use Value::*;

impl Value {
    fn scalar(self) -> bool {
        matches!(self, Other | Zero | Count)
    }

    fn string(self) -> bool {
        matches!(self, Cursor | Advanced | String)
    }
}

#[derive(Clone)]
struct State {
    regs: [Value; 16],
    spills: SmallVec<[(i16, Value); 4]>,
    consumed: bool,
    cleared: bool,
    written: bool,
    discarded: bool,
}

impl State {
    fn get(&self, reg: Register) -> Value {
        flow::general(reg).map_or(Other, |i| self.regs[i])
    }

    fn set(&mut self, reg: Register, value: Value) -> Option<()> {
        let i = flow::general(reg)?;
        if reg.full_register() == Register::RSP {
            let Frame(at) = value else { return None };
            if at > 0 || (self.discarded && at < self.sp()?) {
                return None;
            }
            // Do not rediscover a discarded spill as an untracked value
            // if the function later allocates that part of the frame again.
            let before = self.spills.len();
            self.spills.retain(|slot| slot.0 >= at);
            self.discarded |= before != self.spills.len();
        }
        self.regs[i] = value;
        Some(())
    }

    fn sp(&self) -> Option<i16> {
        let Frame(at) = self.get(Register::RSP) else {
            return None;
        };
        Some(at)
    }

    /// No exposed frame addresses or partial overlap with saved pointers.
    fn frame(&mut self, at: i16, width: usize, store: Option<Value>) -> Option<Value> {
        let end = at.checked_add(i16::try_from(width).ok()?)?;
        if width == 0 || at < self.sp()? || end > 0 {
            return None;
        }
        let mut prior = Other;
        for &(offset, value) in &self.spills {
            if at < offset + 8 && end > offset {
                if offset != at || width != 8 {
                    return None;
                }
                prior = value;
            }
        }
        if let Some(value) = store {
            self.spills.retain(|slot| slot.0 != at);
            if width == 8 && value != Other {
                if self.spills.len() >= SPILLS {
                    return None;
                }
                self.spills.push((at, value));
            }
        }
        Some(prior)
    }

    fn pop(&mut self, reg: Register) -> Option<()> {
        let at = self.sp()?;
        let value = self.frame(at, 8, None)?;
        self.set(Register::RSP, Frame(at.checked_add(8)?))?;
        self.set(reg, value)
    }

    /// Address of a memory operand. Never turn an unknown offset into a
    /// copy of the slot or assume an arbitrary register is a byte count.
    fn address(&self, ins: &Instruction, biased: Option<Register>) -> Option<Value> {
        let base = ins.memory_base();
        let index = ins.memory_index();
        let offset = ins.memory_displacement64() as i64;
        if ins.has_segment_prefix() || ins.is_ip_rel_memory_operand() {
            return ins.is_ip_rel_memory_operand().then_some(Other);
        }
        if !base.is_gpr64() || (index != Register::None && !index.is_gpr64()) {
            return None;
        }
        let mut left = self.get(base);
        let mut right = self.get(index);
        if index == Register::None && offset == 0 {
            return Some(left);
        }
        // Only LEA receives the immediately preceding count adjustment.
        // Do not combine it with another displacement or an earlier advance.
        if offset == 0
            && ins.memory_index_scale() == 1
            && ((left == Cursor && biased == Some(index))
                || (right == Cursor && biased == Some(base)))
        {
            return Some(Advanced);
        }
        if left == Count && right.string() && ins.memory_index_scale() == 1 {
            std::mem::swap(&mut left, &mut right);
        }
        match left {
            Frame(at) if index == Register::None => {
                Some(Frame(at.checked_add(i16::try_from(offset).ok()?)?))
            }
            Cursor | Advanced
                if (0..=MAX_ADVANCE as i64).contains(&offset)
                    && (index == Register::None
                        || (right == Count && ins.memory_index_scale() == 1)) =>
            {
                Some(Advanced)
            }
            _ if left.scalar() && right.scalar() => Some(Other),
            _ => None,
        }
    }

    fn memory(&mut self, ins: &Instruction, store: Option<Value>) -> Option<Value> {
        let width = ins.memory_size().size();
        match self.address(ins, None)? {
            Frame(at) => self.frame(at, width, store),
            Slot if width == 8 => match store {
                None if !self.written && !self.cleared => Some(Cursor),
                Some(Zero) => {
                    self.cleared = true;
                    Some(Other)
                }
                Some(Advanced) if self.consumed => {
                    self.written = true;
                    Some(Other)
                }
                Some(String) if self.consumed || self.cleared => {
                    self.written = true;
                    Some(Other)
                }
                _ => None,
            },
            Cursor | Advanced | String if width == 1 && store.is_none() => Some(Other),
            Other if store.is_none() => Some(Other),
            _ => None,
        }
    }

    fn source(&mut self, ins: &Instruction) -> Option<Value> {
        match ins.op1_kind() {
            OpKind::Register => {
                let reg = ins.op1_register();
                let value = self.get(reg);
                if reg.is_gpr64() && value != Stale {
                    Some(value)
                } else {
                    value.scalar().then_some(Other)
                }
            }
            OpKind::Memory => self.memory(ins, None),
            k if flow::immediate(k) => Some(if ins.immediate(1) == 0 { Zero } else { Other }),
            _ => None,
        }
    }

    fn count_bias(&self, ins: &Instruction) -> Option<Register> {
        let to = ins.op0_register();
        (ins.mnemonic() == Mnemonic::Add
            && ins.op0_kind() == OpKind::Register
            && to.is_gpr64()
            && self.get(to) == Count
            && flow::immediate(ins.op1_kind())
            && (1..=MAX_ADVANCE).contains(&ins.immediate(1)))
        .then_some(to)
    }

    fn step(
        &mut self,
        ins: &Instruction,
        info: &mut InstructionInfoFactory,
        biased: Option<Register>,
    ) -> Option<()> {
        let to = ins.op0_register();
        let from = ins.op1_register();
        let op = ins.mnemonic();
        // Vector or x87 work on registers only cannot affect the
        // cursor. Include implicit operands when checking that property.
        if to.is_vector_register() || ins.fpu_stack_increment_info().increment() != 0 {
            let access = info.info(ins);
            if access.used_memory().is_empty()
                && access.used_registers().iter().all(|r| {
                    let reg = r.register();
                    reg.is_vector_register() || reg.is_st()
                })
            {
                return Some(());
            }
            return None;
        }
        match op {
            Mnemonic::Nop | Mnemonic::Endbr64 => Some(()),
            Mnemonic::Push if to.is_gpr64() && ins.stack_pointer_increment() == -8 => {
                let at = self.sp()?.checked_sub(8)?;
                let value = self.get(to);
                self.set(Register::RSP, Frame(at))?;
                self.frame(at, 8, Some(value))?;
                Some(())
            }
            Mnemonic::Pop if to.is_gpr64() && to != Register::RSP => self.pop(to),
            Mnemonic::Leave if ins.code() == iced_x86::Code::Leaveq => {
                self.set(Register::RSP, self.get(Register::RBP))?;
                self.pop(Register::RBP)
            }
            Mnemonic::Mov if ins.op0_kind() == OpKind::Memory => {
                let value = self.source(ins)?;
                self.memory(ins, Some(value))?;
                Some(())
            }
            Mnemonic::Mov if to.is_gpr64() => {
                let value = self.source(ins)?;
                self.set(to, value)
            }
            Mnemonic::Lea if to.is_gpr64() => self.set(to, self.address(ins, biased)?),
            Mnemonic::Add | Mnemonic::Sub
                if to == Register::RSP && flow::immediate(ins.op1_kind()) =>
            {
                let delta = i16::try_from(ins.immediate(1) as i64).ok()?;
                let sp = self.sp()?;
                let at = if op == Mnemonic::Add {
                    sp.checked_add(delta)?
                } else {
                    sp.checked_sub(delta)?
                };
                self.set(to, Frame(at))
            }
            Mnemonic::Add
                if ins.op0_kind() == OpKind::Register
                    && ins.op1_kind() == OpKind::Register
                    && to.is_gpr64()
                    && self.get(to) == Count
                    && from.is_gpr64()
                    && matches!(self.get(from), Cursor | Advanced) =>
            {
                self.set(to, Advanced)
            }
            Mnemonic::Add | Mnemonic::Inc
                if to.is_gpr64() && matches!(self.get(to), Cursor | Advanced) =>
            {
                if op == Mnemonic::Inc
                    || (from.is_gpr64() && self.get(from) == Count)
                    || (flow::immediate(ins.op1_kind())
                        && (1..=MAX_ADVANCE).contains(&ins.immediate(1)))
                {
                    self.set(to, Advanced)
                } else {
                    None
                }
            }
            Mnemonic::Test if to == from && to.is_gpr64() => (self.get(to) != Stale).then_some(()),
            Mnemonic::Cmp
                if flow::immediate(ins.op1_kind())
                    && ins.immediate(1) == 0
                    && (to.is_gpr64()
                        || (ins.op0_kind() == OpKind::Memory && ins.memory_size().size() == 8)) =>
            {
                if !to.is_gpr64() {
                    self.memory(ins, None)?;
                }
                (self.get(to) != Stale).then_some(())
            }
            _ if flow::clears(ins) && (to.is_gpr32() || to.is_gpr64()) => self.set(to, Zero),
            _ => {
                let reads = flow::plain(ins)?;
                if ins.op0_kind() == OpKind::Memory {
                    if flow::writes(op) || !self.memory(ins, None)?.scalar() {
                        return None;
                    }
                } else if !to.is_gpr() || ((reads || to.size() < 4) && !self.get(to).scalar()) {
                    return None;
                }
                if ins.op_count() > 1 && !self.source(ins)?.scalar() {
                    return None;
                }
                if flow::writes(op) {
                    self.set(to, Other)?;
                }
                Some(())
            }
        }
    }

    fn call(&mut self, target: Callee<'_>, callees: &dyn CalleeSource) -> Option<()> {
        let prototype = callees.prototype(&target)?;
        let sig = protos::by_row_id(protos::RowId(prototype.row))?;
        if sig.is_unprototyped()
            || sig.is_variadic()
            || sig.param_count() > ARGS
            || prototype.variadic
            || usize::from(prototype.parameters) != sig.param_count()
            || sig.noreturn() != protos::NoReturn::Returns
        {
            return None;
        }
        let mut cursor = false;
        let mut char_input = false;
        for (param, &reg) in sig.params().zip(flow::registers(false)) {
            let value = self.get(reg);
            if chars(param.ty) {
                char_input = true;
                match value {
                    Cursor | Advanced
                        if matches!(
                            param.ty.resolved().kind(),
                            TypeKind::Pointer {
                                const_pointee: true,
                                ..
                            }
                        ) =>
                    {
                        cursor = true
                    }
                    Other | String | Zero => {}
                    _ => return None,
                }
            } else if !value.scalar() || !integer(param.ty) {
                return None;
            }
        }
        self.consumed |= cursor;
        let ty = sig.return_type();
        let result = if chars(ty) && char_input && (cursor || self.cleared) {
            String
        } else if integer(ty) {
            match ty.resolved().kind() {
                // An unsigned result and a char input also describe handles
                // such as wctype's. Only accept byte lengths and spans from
                // the resolved database row, never a displayed call name.
                TypeKind::Int(IntKind::UnsignedLong | IntKind::UIntPtr)
                    if char_input
                        && sig.family() == protos::Family::Posix
                        && matches!(sig.symbol(), "strlen" | "strnlen" | "strspn" | "strcspn") =>
                {
                    Count
                }
                _ => Other,
            }
        } else {
            return None;
        };
        self.clobber(result)
    }

    fn clobber(&mut self, result: Value) -> Option<()> {
        // An alias in a SysV volatile register could survive a call.
        // No later proof may use its value or treat it as unrelated.
        for &reg in flow::registers(false)
            .iter()
            .chain(&[Register::R10, Register::R11])
        {
            let value = match self.get(reg) {
                v if !v.scalar() => Stale,
                _ => Other,
            };
            self.set(reg, value)?;
        }
        self.set(Register::RAX, result)
    }
}

fn chars(ty: TypeRef) -> bool {
    matches!(ty.resolved().kind(), TypeKind::Pointer { pointee, .. }
        if matches!(pointee.resolved().kind(), TypeKind::Int(IntKind::Char)))
}

fn integer(ty: TypeRef) -> bool {
    matches!(ty.resolved().kind(), TypeKind::Int(k) if k.bytes(DataModel::Lp64) <= 8)
}

impl Candidate {
    /// Keep the paths separate, including past a join. Stop on a loop,
    /// truncation, an ambiguous transfer, or exhaustion of either bound.
    fn prove(
        &self,
        bytes: &[u8],
        callees: &dyn CalleeSource,
        direct: &dyn Fn(u64) -> Option<u8>,
    ) -> Option<()> {
        let end = self.entry.checked_add(bytes.len() as u64)?;
        let mut state = State {
            regs: [Other; 16],
            spills: SmallVec::new(),
            consumed: false,
            cleared: false,
            written: false,
            discarded: false,
        };
        state.set(Register::RSP, Frame(0))?;
        state.set(flow::registers(false)[usize::from(self.position)], Slot)?;
        let mut pending = vec![(self.entry, state)];
        let mut info = InstructionInfoFactory::new();
        // A nonzero length marks a start, 0xff the remaining bytes.
        let mut decoded = [0u8; BYTES];
        let mut remaining = STEPS;
        let mut found = false;
        while let Some((ip, mut state)) = pending.pop() {
            let mut bias = None;
            let mut decoder = Decoder::with_ip(
                64,
                bytes.get(usize::try_from(ip.checked_sub(self.entry)?).ok()?..)?,
                ip,
                DecoderOptions::NONE,
            );
            loop {
                remaining = remaining.checked_sub(1)?;
                let ins = decoder.decode();
                if ins.is_invalid() {
                    return None;
                }
                let start = usize::try_from(ins.ip().checked_sub(self.entry)?).ok()?;
                let span = decoded.get_mut(start..start.checked_add(ins.len())?)?;
                let (length, interior) = span.split_first_mut()?;
                if *length == 0 {
                    if interior.iter().any(|&byte| byte != 0) {
                        return None;
                    }
                    *length = ins.len() as u8;
                    interior.fill(0xff);
                } else if *length != ins.len() as u8 {
                    return None;
                }
                // ADD of a constant still kills Count in the register file.
                // This one-instruction exception cannot cross a call, branch
                // or join from another path, or survive a copy or spill.
                let previous = bias.take();
                match ins.flow_control() {
                    FlowControl::Next => {
                        bias = state.count_bias(&ins);
                        state.step(&ins, &mut info, previous)?;
                    }
                    FlowControl::Return if ins.mnemonic() == Mnemonic::Ret && state.sp()? == 0 => {
                        // System V can return a second word in RDX.
                        if matches!(state.get(Register::RAX), Slot | Stale | Frame(_))
                            || !state.get(Register::RDX).scalar()
                        {
                            return None;
                        }
                        found |= state.written;
                        break;
                    }
                    FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch
                        if ins.is_jcc_short_or_near() || ins.is_jmp_short_or_near() =>
                    {
                        let target = ins.near_branch_target();
                        if (self.entry..end).contains(&target) {
                            if pending.len() >= PENDING {
                                return None;
                            }
                            pending.push((target, state.clone()));
                            if ins.is_jmp_short_or_near() {
                                break;
                            }
                        } else if self.wrapper && ins.is_jmp_short_or_near() && state.sp()? == 0 {
                            state.forward(target, direct)?;
                            found = true;
                            break;
                        } else {
                            return None;
                        }
                    }
                    FlowControl::Call if ins.op0_kind() == OpKind::NearBranch64 => {
                        let target = ins.near_branch_target();
                        if self.wrapper {
                            state.forward(target, direct)?;
                        } else {
                            state.call(Callee::Address(target), callees)?;
                        }
                    }
                    FlowControl::IndirectCall
                        if !self.wrapper
                            && ins.is_ip_rel_memory_operand()
                            && !ins.has_segment_prefix() =>
                    {
                        state.call(Callee::Slot(ins.ip_rel_memory_address()), callees)?;
                    }
                    _ => return None,
                }
            }
        }
        found.then_some(())
    }
}

impl State {
    fn forward(&mut self, target: u64, direct: &dyn Fn(u64) -> Option<u8>) -> Option<()> {
        let position = usize::from(direct(target)?);
        if self.written || self.cleared {
            return None;
        }
        for (i, &reg) in flow::registers(false).iter().enumerate() {
            let value = self.get(reg);
            if (i == position && value != Slot) || (i != position && !value.scalar()) {
                return None;
            }
        }
        // A local routine need not replace an incoming RAX.
        let result = if self.get(Register::RAX).scalar() {
            Returned
        } else {
            Stale
        };
        self.clobber(result)?;
        self.written = true;
        Some(())
    }
}
