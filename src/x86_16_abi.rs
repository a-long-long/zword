//! 16-bit NE calling-convention inference (IR schema 66).
//!
//! A 16-bit call passes its arguments on the stack. Its return address is two
//! bytes (`IP`) for a near call and four bytes (`CS:IP`) for a far call, so a
//! far function's first stack parameter sits four bytes above its entry `SP`.
//! Under the Win16 `__pascal` convention a callee also removes its own stack
//! arguments with `ret N` / `retf N`, so the caller's `SP` after the call
//! depends on the callee.
//!
//! [`annotate`] reads the direct internal callees of an NE graph and records
//! what all their returns show about the far/near return address and the
//! bytes they pop as `ne callee stack:` warnings on the caller's graph.
//! [`model_calls`] then replaces each assumed `X86_16Cdecl` call with a
//! `CallConvention::X86_16` carrying the call's `far` width and the callee's
//! pop bytes, followed by `sp = sp + N` when the callee pops. Calls stay
//! `Partial` at the assumed ABI boundary; `callee_effects::kept_call` keeps
//! the callee-saved registers across the modeled `SP` write.
//!
//! [`own_convention`] reads the graph's own far returns so that its parameter
//! list uses the 4-byte `CS:IP` entry offset.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic,
    OpAccess, OpKind, Register, RflagsBits,
};
use serde::{Deserialize, Serialize};

use crate::analysis::{AnalysisProfile, Block, FunctionGraph, InstructionRecord};
use crate::image::Image;
use crate::ir::{
    BinaryOp, CallConvention, ControlTarget, Effect, IrBlock, LiftStatus, Location, RegisterSlice,
    Value,
};

/// Prefix of the graph warning that lists, per direct callee, its return
/// address width and the bytes it pops (`far pops4`, `near pops0`).
pub const CALLEE_STACK_WARNING_PREFIX: &str = "ne callee stack: ";
/// Prefix of the graph warning that lists, per direct callee, the return
/// address width and the 2-byte stack argument slots its body reads
/// (`far args2`).
pub const CALLEE_ARGUMENTS_WARNING_PREFIX: &str = "ne callee arguments: ";
/// Prefix of the graph warning that lists, per direct callee, the tracked
/// caller state its body writes (`cx`, `dx`, `cs`, `cs_base`, `flags`, `df`),
/// or `none`: IR schema 73 (`X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION`).
pub const CALLEE_WRITES_WARNING_PREFIX: &str = "ne callee writes: ";

const MAX_SUMMARIZED_CALLEES: usize = 32;
const MAX_CALLEE_STEPS: usize = 512;
/// Most 2-byte argument slots a callee summary counts (the caller's
/// `MAX_STACK_ARGUMENTS`).
const MAX_ARGUMENT_SLOTS: u8 = 12;
/// Steps of one callee's argument analysis, across branches and loops.
const MAX_ARGUMENT_STEPS: usize = 4096;
/// Most nested direct callees one write summary follows before it falls back
/// to the convention's caller-saved state.
const MAX_CALLEE_WRITE_DEPTH: usize = 16;

/// Where a 16-bit call's convention came from.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum X86_16Basis {
    /// All returns of the direct callee pop the same byte count (`ret N` /
    /// `retf N`), or the caller cleans up the bytes it pushed.
    CalleeReturns,
    /// Caller cleanup (`add sp, N`) observed right after the call.
    CallerCleanup,
    /// A relocated NE import whose pushed argument bytes have no caller
    /// cleanup: the Win16 `__pascal` callee pops them (`retf N`).
    ImportPascal,
    /// A Win16 API prototype from the optional import catalog, used where
    /// call-site stack evidence was insufficient.
    Win16Api,
    /// The default assumed 16-bit convention, with no cleaner evidence.
    Assumed,
    /// This function's own far or near return, used for its parameter offset.
    OwnReturns,
}

/// An inferred 16-bit NE call or function interface.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub struct X86_16Call {
    /// A 4-byte far `CS:IP` return address (2-byte near `IP` otherwise).
    pub far: bool,
    /// Bytes the callee removes from the stack on return.
    pub callee_pops: u16,
    /// 2-byte stack argument slots the call passes, when the callee's code
    /// or return fixes them (IR schema 72, `x86_16_call_argument_recovery`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_slots: Option<u8>,
    /// Bits of caller state (CX, DX, CS, CS_BASE, FLAGS and the direction
    /// flag) that a direct callee's own code never writes: IR schema 73
    /// (`x86_16_callee_preserves`). `None` keeps the earlier convention's
    /// preservation rules; `Some` also preserves the DS, ES and SS segment
    /// selectors.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preserves: Option<u32>,
    /// Evidence for the convention.
    pub basis: X86_16Basis,
}

/// Bits of [`X86_16Call::preserves`]: tracked caller state a summarized
/// callee's body never writes.
const KEEPS_CX: u32 = crate::win16_api::WIN16_KEEPS_CX;
const KEEPS_DX: u32 = crate::win16_api::WIN16_KEEPS_DX;
const KEEPS_CS: u32 = crate::win16_api::WIN16_KEEPS_CS;
const KEEPS_CS_BASE: u32 = crate::win16_api::WIN16_KEEPS_CS_BASE;
const KEEPS_FLAGS: u32 = crate::win16_api::WIN16_KEEPS_FLAGS;
const KEEPS_DF: u32 = crate::win16_api::WIN16_KEEPS_DF;
const KEEPS_TRACKED: u32 = KEEPS_CX | KEEPS_DX | KEEPS_CS | KEEPS_CS_BASE | KEEPS_FLAGS | KEEPS_DF;

impl X86_16Call {
    pub fn name(self) -> &'static str {
        match (self.far, self.callee_pops > 0) {
            (false, false) => "x86_16_cdecl",
            (true, false) => "x86_16_cdecl_far",
            (false, true) => "x86_16_pascal",
            (true, true) => "x86_16_pascal_far",
        }
    }

    /// Whether the new (IR schema 73) preservation rules apply: segment
    /// selectors DS, ES and SS are preserved like their bases.
    pub(crate) fn keeps_segment_selectors(self) -> bool {
        self.preserves.is_some()
    }

    pub(crate) fn keeps_extra_register(self, root: &str) -> bool {
        let Some(bits) = self.preserves else {
            return false;
        };
        match root {
            "cx" => bits & KEEPS_CX != 0,
            "dx" => bits & KEEPS_DX != 0,
            "cs" => bits & KEEPS_CS != 0,
            _ => false,
        }
    }

    pub(crate) fn keeps_extra_segment_base(self, segment: &str) -> bool {
        let Some(bits) = self.preserves else {
            return false;
        };
        segment == "cs" && bits & KEEPS_CS_BASE != 0
    }

    pub(crate) fn keeps_flags(self) -> bool {
        self.preserves.is_some_and(|bits| bits & KEEPS_FLAGS != 0)
    }

    pub(crate) fn keeps_direction_flag(self) -> bool {
        self.preserves.is_some_and(|bits| bits & KEEPS_DF != 0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CalleeSummary {
    far: bool,
    pops: u16,
}

impl CalleeSummary {
    fn words(self) -> Vec<String> {
        vec![
            if self.far { "far" } else { "near" }.to_owned(),
            format!("pops{}", self.pops),
        ]
    }

    fn parse(words: &[String]) -> Option<Self> {
        let far = match words.first()?.as_str() {
            "far" => true,
            "near" => false,
            _ => return None,
        };
        let pops = words.get(1)?.strip_prefix("pops")?.parse::<u16>().ok()?;
        Some(Self { far, pops })
    }
}

/// The tracked caller state (`cx`, `dx`, `cs`, `cs_base`, `flags`, `df`)
/// that every reachable instruction of a direct callee's body may write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CalleeWrites {
    clobbers: u32,
}

impl CalleeWrites {
    fn words(self) -> Vec<String> {
        let mut words = Vec::new();
        for (bit, name) in [
            (KEEPS_CX, "cx"),
            (KEEPS_DX, "dx"),
            (KEEPS_CS, "cs"),
            (KEEPS_CS_BASE, "cs_base"),
            (KEEPS_FLAGS, "flags"),
            (KEEPS_DF, "df"),
        ] {
            if self.clobbers & bit != 0 {
                words.push(name.to_owned());
            }
        }
        if words.is_empty() {
            words.push("none".to_owned());
        }
        words
    }

    fn parse(words: &[String]) -> Option<Self> {
        let mut clobbers = 0u32;
        let mut known = false;
        for word in words {
            match word.as_str() {
                "none" => known = true,
                "cx" => {
                    clobbers |= KEEPS_CX;
                    known = true;
                }
                "dx" => {
                    clobbers |= KEEPS_DX;
                    known = true;
                }
                "cs" => {
                    clobbers |= KEEPS_CS;
                    known = true;
                }
                "cs_base" => {
                    clobbers |= KEEPS_CS_BASE;
                    known = true;
                }
                "flags" => {
                    clobbers |= KEEPS_FLAGS;
                    known = true;
                }
                "df" => {
                    clobbers |= KEEPS_DF;
                    known = true;
                }
                _ => return None,
            }
        }
        known.then_some(Self { clobbers })
    }

    /// Bits of [`X86_16Call::preserves`] the callee hands back unchanged.
    fn preserved(self) -> u32 {
        !self.clobbers & KEEPS_TRACKED
    }
}

/// The bits [`summarize_callee_writes`] tracks, or `None` for a register
/// the summary does not name.
fn tracked_register(register: Register) -> Option<u32> {
    match register.full_register() {
        Register::RCX | Register::ECX | Register::CX => Some(KEEPS_CX),
        Register::RDX | Register::EDX | Register::DX => Some(KEEPS_DX),
        Register::CS => Some(KEEPS_CS | KEEPS_CS_BASE),
        _ => None,
    }
}

/// The caller state a direct callee's body may write, from every instruction
/// reachable inside its 64 KiB segment window. Any path the scan does not
/// understand (an indirect or far branch, an interrupt, an unfamiliar return,
/// a step bound) refuses the summary, and the call keeps the convention's
/// assumptions. A nested call to a resolvable direct callee contributes that
/// callee's writes (a far call also changes CS); any other nested call keeps
/// the convention's caller-saved state.
fn summarize_callee_writes(
    image: &Image,
    target: u64,
    memo: &mut BTreeMap<u64, Option<CalleeWrites>>,
) -> Option<CalleeWrites> {
    let mut active = BTreeSet::new();
    summarize_callee_writes_seen(image, target, memo, &mut active)
}

/// The direct target of a nested 16-bit call, when its operand or inline far
/// pointer names one.
fn nested_call_target(
    image: &Image,
    window: u64,
    address: u64,
    instruction: &Instruction,
) -> Option<u64> {
    match instruction.code() {
        Code::Call_ptr1616 => {
            if instruction.len() != 5 {
                return None;
            }
            match image.ne_far_pointer_slots()?.get(&(address + 1))? {
                crate::ne::NeRelocation::Internal { address } => Some(*address),
                crate::ne::NeRelocation::Import { .. } => None,
            }
        }
        Code::Call_m1616 => None,
        _ => match instruction.op0_kind() {
            OpKind::NearBranch16 => {
                let target = instruction.near_branch_target();
                Some(window | (target.wrapping_sub(window) & 0xffff))
            }
            OpKind::NearBranch32 => {
                let target = instruction.near_branch_target();
                ((target >> 16) == (window >> 16)).then_some(target)
            }
            _ => None,
        },
    }
}

fn summarize_callee_writes_seen(
    image: &Image,
    target: u64,
    memo: &mut BTreeMap<u64, Option<CalleeWrites>>,
    active: &mut BTreeSet<u64>,
) -> Option<CalleeWrites> {
    if let Some(&cached) = memo.get(&target) {
        return cached;
    }
    if active.len() >= MAX_CALLEE_WRITE_DEPTH || !active.insert(target) {
        return None;
    }
    let result = summarize_callee_writes_body(image, target, memo, active);
    active.remove(&target);
    memo.insert(target, result);
    result
}

fn summarize_callee_writes_body(
    image: &Image,
    target: u64,
    memo: &mut BTreeMap<u64, Option<CalleeWrites>>,
    active: &mut BTreeSet<u64>,
) -> Option<CalleeWrites> {
    let window = target & !0xffff;
    if image.info.architecture != crate::ne::ARCHITECTURE {
        return None;
    }
    let bytes = image.read_code(window, 0x1_0000).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let mut factory = InstructionInfoFactory::new();
    let mut seen = BTreeSet::new();
    let mut pending = vec![target];
    let mut clobbers = 0u32;
    let mut steps = 0usize;
    while let Some(address) = pending.pop() {
        if !seen.insert(address) {
            continue;
        }
        steps += 1;
        if steps > MAX_ARGUMENT_STEPS {
            return None;
        }
        if address >> 16 != window >> 16 || address < window || address >= window + 0x1_0000 {
            return None;
        }
        let offset = usize::try_from(address - window).ok()?;
        if offset >= bytes.len() {
            return None;
        }
        let instruction =
            Decoder::with_ip(16, &bytes[offset..], address, DecoderOptions::NONE).decode();
        if instruction.is_invalid() || instruction.len() == 0 {
            return None;
        }
        let next = address + usize::try_from(instruction.len()).ok()? as u64;
        let flow = instruction.flow_control();
        match flow {
            FlowControl::Return => {
                match instruction.code() {
                    Code::Retnw | Code::Retnw_imm16 | Code::Retfw | Code::Retfw_imm16 => {}
                    _ => return None,
                }
                continue;
            }
            FlowControl::UnconditionalBranch => {
                if instruction.op0_kind() == OpKind::NearBranch16 {
                    pending.push(instruction.near_branch_target());
                } else {
                    return None;
                }
                continue;
            }
            FlowControl::ConditionalBranch => {
                if instruction.op0_kind() != OpKind::NearBranch16 {
                    return None;
                }
                pending.push(instruction.near_branch_target());
                pending.push(next);
            }
            FlowControl::Next => pending.push(next),
            FlowControl::Call => {
                let far = matches!(instruction.code(), Code::Call_ptr1616 | Code::Call_m1616);
                let nested = nested_call_target(image, window, address, &instruction)
                    .filter(|target| image.is_executable_address(*target))
                    .and_then(|target| {
                        if active.contains(&target) {
                            None
                        } else {
                            summarize_callee_writes_seen(image, target, memo, active)
                        }
                    });
                match nested {
                    Some(nested) => {
                        clobbers |= nested.clobbers;
                        if far {
                            clobbers |= KEEPS_CS | KEEPS_CS_BASE;
                        }
                    }
                    None => {
                        clobbers |= KEEPS_FLAGS | KEEPS_DF | KEEPS_CX | KEEPS_DX;
                        if far {
                            clobbers |= KEEPS_CS | KEEPS_CS_BASE;
                        }
                    }
                }
                pending.push(next);
                continue;
            }
            _ => return None,
        }
        if matches!(
            instruction.mnemonic(),
            Mnemonic::Loop | Mnemonic::Loope | Mnemonic::Loopne
        ) || instruction.has_rep_prefix()
            || instruction.has_repne_prefix()
        {
            clobbers |= KEEPS_CX;
        }
        let info = factory.info(&instruction);
        for used in info.used_registers() {
            if matches!(
                used.access(),
                OpAccess::Write
                    | OpAccess::CondWrite
                    | OpAccess::ReadWrite
                    | OpAccess::ReadCondWrite
            ) && let Some(bit) = tracked_register(used.register())
            {
                clobbers |= bit;
            }
        }
        let modified = instruction.rflags_modified();
        if modified & !RflagsBits::DF != 0 {
            clobbers |= KEEPS_FLAGS;
        }
        if modified & RflagsBits::DF != 0 {
            clobbers |= KEEPS_DF;
        }
    }
    Some(CalleeWrites { clobbers })
}

fn decode(record: &InstructionRecord) -> Option<Instruction> {
    let mut bytes = [0; 15];
    let length = crate::ir::decode_hex_into(&record.bytes, &mut bytes)?;
    if length == 0 || length != record.size as usize {
        return None;
    }
    let instruction =
        Decoder::with_ip(16, &bytes[..length], record.address, DecoderOptions::NONE).decode();
    (!instruction.is_invalid() && instruction.len() == length).then_some(instruction)
}

fn is_far_call(instruction: &Instruction) -> bool {
    matches!(instruction.code(), Code::Call_ptr1616 | Code::Call_m1616)
}

/// All returns reachable from `target` within its 64 KiB segment window must
/// agree on the return address width and the immediate pop bytes. A call,
/// frame setup or other fall-through instruction is followed; anything whose
/// control flow is not understood refuses the summary.
fn summarize_callee(image: &Image, target: u64) -> Option<CalleeSummary> {
    let window = target & !0xffff;
    if image.info.architecture != crate::ne::ARCHITECTURE {
        return None;
    }
    let bytes = image.read_code(window, 0x1_0000).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut pending = vec![target];
    let mut summary: Option<CalleeSummary> = None;
    let mut steps = 0;
    while let Some(address) = pending.pop() {
        steps += 1;
        if steps > MAX_CALLEE_STEPS || !seen.insert(address) {
            return None;
        }
        if address >> 16 != window >> 16 || address < window || address >= window + 0x1_0000 {
            return None;
        }
        let offset = usize::try_from(address - window).ok()?;
        if offset >= bytes.len() {
            return None;
        }
        let instruction =
            Decoder::with_ip(16, &bytes[offset..], address, DecoderOptions::NONE).decode();
        if instruction.is_invalid() || instruction.len() == 0 {
            return None;
        }
        let next = address + usize::try_from(instruction.len()).ok()? as u64;
        match instruction.flow_control() {
            FlowControl::Return => {
                let (far, pops) = match instruction.code() {
                    Code::Retnw => (false, 0),
                    Code::Retnw_imm16 => (false, instruction.immediate16()),
                    Code::Retfw => (true, 0),
                    Code::Retfw_imm16 => (true, instruction.immediate16()),
                    _ => return None,
                };
                let found = CalleeSummary { far, pops };
                if let Some(previous) = summary
                    && previous != found
                {
                    return None;
                }
                summary = Some(found);
            }
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
                if instruction.op0_kind() == OpKind::NearBranch16 {
                    pending.push(instruction.near_branch_target());
                }
                if instruction.flow_control() == FlowControl::ConditionalBranch {
                    pending.push(next);
                }
            }
            FlowControl::Next | FlowControl::Call => pending.push(next),
            _ => return None,
        }
    }
    summary
}

/// The statically proven ABI of a 16-bit NE export, as consumed by the Win16
/// import catalog: argument bytes its returns pop and the tracked caller
/// state its body leaves unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ExportAbi {
    /// Bytes every reachable return of the export pops from the stack.
    pub pops: u16,
    /// Tracked caller state the export's body never writes, when the
    /// callee-write scan understood its whole body.
    pub preserves: Option<u32>,
}

/// Summarizes the ABI of an NE export entry point from its code. Only a far
/// export (as Win16 entry points are) whose returns all agree gives a
/// summary; the callee-write summary is optional.
pub(crate) fn summarize_export(image: &Image, target: u64) -> Option<ExportAbi> {
    let summary = summarize_callee(image, target)?;
    if !summary.far {
        return None;
    }
    Some(ExportAbi {
        pops: summary.pops,
        preserves: summarize_callee_writes(image, target, &mut BTreeMap::new())
            .map(CalleeWrites::preserved),
    })
}

/// The stack argument slots a direct callee's body reads, and its return
/// address width as its returns show it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CalleeArguments {
    far: bool,
    slots: u8,
}

impl CalleeArguments {
    fn words(self) -> Vec<String> {
        vec![
            if self.far { "far" } else { "near" }.to_owned(),
            format!("args{}", self.slots),
        ]
    }

    fn parse(words: &[String]) -> Option<Self> {
        let far = match words.first()?.as_str() {
            "far" => true,
            "near" => false,
            _ => return None,
        };
        let slots = words.get(1)?.strip_prefix("args")?.parse::<u8>().ok()?;
        Some(Self { far, slots })
    }
}

/// The stack pointer and frame pointer offsets from entry that one point of
/// a callee's body sees, `None` where paths disagree or the value is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CalleeState {
    sp: Option<i64>,
    bp: Option<i64>,
}

impl CalleeState {
    fn join(self, other: Self) -> Self {
        let same = |a: Option<i64>, b: Option<i64>| if a == b { a } else { None };
        Self {
            sp: same(self.sp, other.sp),
            bp: same(self.bp, other.bp),
        }
    }
}

fn is_sp(register: Register) -> bool {
    matches!(register, Register::SP | Register::ESP)
}

fn is_bp(register: Register) -> bool {
    matches!(register, Register::BP | Register::EBP)
}

/// Whether `raw` starts with the 32-bit operand-size (`0x66`) and 32-bit
/// address-size (`0x67`) prefixes in 16-bit mode.
fn wide_prefixes(raw: &[u8]) -> (bool, bool) {
    let mut operand = false;
    let mut address = false;
    for &byte in raw {
        match byte {
            0x66 => operand = true,
            0x67 => address = true,
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0xf0 | 0xf2 | 0xf3 => {}
            _ => break,
        }
    }
    (operand, address)
}

/// A displacement as the 16-bit (or 32-bit address-size) addressing mode
/// signs it.
fn displacement(raw: u64, address32: bool) -> i64 {
    if address32 {
        i64::from(raw as u32 as i32)
    } else {
        i64::from(raw as u16 as i16)
    }
}

/// The entry-relative stack offset of `[base + index + displacement]`, when
/// its base is `sp` or `bp` at a known offset. `Ok(None)` for a memory
/// operand not based on `sp`/`bp`; `Err(())` for a stack-based operand whose
/// offset the state cannot resolve.
fn callee_frame_offset(
    state: CalleeState,
    base: Register,
    index: Register,
    displacement: i64,
) -> Result<Option<i64>, ()> {
    let base_offset = if is_sp(base) {
        Some(state.sp)
    } else if is_bp(base) {
        Some(state.bp)
    } else {
        None
    };
    let Some(base_offset) = base_offset else {
        return Ok(None);
    };
    if index != Register::None {
        return Err(());
    }
    let Some(offset) = base_offset else {
        return Err(());
    };
    Ok(Some(offset + displacement))
}

/// What every reachable point of a callee's body reads as stack arguments:
/// the bytes above its return address it loads (at any width), and whether
/// it takes the address of an argument area (`None` when the body uses its
/// argument area in a way the summary cannot bound).
fn summarize_callee_arguments(image: &Image, target: u64) -> Option<CalleeArguments> {
    let window = target & !0xffff;
    if image.info.architecture != crate::ne::ARCHITECTURE {
        return None;
    }
    let bytes = image.read_code(window, 0x1_0000).ok()?;
    if bytes.is_empty() {
        return None;
    }
    let mut factory = InstructionInfoFactory::new();
    let mut states: BTreeMap<u64, CalleeState> = BTreeMap::new();
    let entry = CalleeState {
        sp: Some(0),
        bp: None,
    };
    let mut pending = vec![(target, entry)];
    let mut steps = 0usize;
    let mut max_read_end: i64 = 0;
    let mut max_write_end: i64 = 0;
    let mut max_lea_offset: Option<i64> = None;
    let mut escapes = false;
    let mut far: Option<bool> = None;
    while let Some((address, incoming)) = pending.pop() {
        let merged = match states.get(&address) {
            Some(existing) => existing.join(incoming),
            None => incoming,
        };
        if states.get(&address) == Some(&merged) {
            continue;
        }
        states.insert(address, merged);
        steps += 1;
        if steps > MAX_ARGUMENT_STEPS {
            return None;
        }
        if address >> 16 != window >> 16 || address < window || address >= window + 0x1_0000 {
            return None;
        }
        let offset = usize::try_from(address - window).ok()?;
        if offset >= bytes.len() {
            return None;
        }
        let instruction =
            Decoder::with_ip(16, &bytes[offset..], address, DecoderOptions::NONE).decode();
        if instruction.is_invalid() || instruction.len() == 0 {
            return None;
        }
        let length = usize::try_from(instruction.len()).ok()?;
        let raw = bytes.get(offset..offset.checked_add(length)?)?;
        let next = address + length as u64;
        let flow = instruction.flow_control();
        if flow == FlowControl::Return {
            let is_far = match instruction.code() {
                Code::Retnw => false,
                Code::Retnw_imm16 => false,
                Code::Retfw => true,
                Code::Retfw_imm16 => true,
                _ => return None,
            };
            if far.is_some_and(|previous| previous != is_far) {
                return None;
            }
            far = Some(is_far);
            continue;
        }
        let (operand32, address32) = wide_prefixes(raw);
        let word = if operand32 { 4i64 } else { 2i64 };
        let (mut info_writes_sp, mut info_writes_bp) = (false, false);
        {
            let info = factory.info(&instruction);
            for memory in info.used_memory() {
                match callee_frame_offset(
                    merged,
                    memory.base(),
                    memory.index(),
                    displacement(memory.displacement(), address32),
                ) {
                    Ok(Some(offset)) => {
                        let end = offset + memory.memory_size().size() as i64;
                        if matches!(
                            memory.access(),
                            OpAccess::Read
                                | OpAccess::CondRead
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite
                        ) {
                            max_read_end = max_read_end.max(end);
                        }
                        if matches!(
                            memory.access(),
                            OpAccess::Write
                                | OpAccess::CondWrite
                                | OpAccess::ReadWrite
                                | OpAccess::ReadCondWrite
                        ) {
                            max_write_end = max_write_end.max(end);
                        }
                    }
                    Ok(None) => {}
                    Err(()) => return None,
                }
            }
            for used in info.used_registers() {
                if matches!(
                    used.access(),
                    OpAccess::Write
                        | OpAccess::CondWrite
                        | OpAccess::ReadWrite
                        | OpAccess::ReadCondWrite
                ) {
                    let register = used.register();
                    if is_sp(register) {
                        info_writes_sp = true;
                    }
                    if is_bp(register) {
                        info_writes_bp = true;
                    }
                }
            }
        }
        let mut next_state = merged;
        let (mut handled_sp, mut handled_bp) = (false, false);
        match instruction.mnemonic() {
            Mnemonic::Push => {
                if instruction.op0_kind() == OpKind::Register && is_sp(instruction.op0_register()) {
                    escapes = true;
                }
                if let Some(sp) = merged.sp {
                    next_state.sp = Some(sp - word);
                }
                handled_sp = true;
            }
            Mnemonic::Pop => {
                if instruction.op0_kind() == OpKind::Register && is_sp(instruction.op0_register()) {
                    next_state.sp = None;
                } else if let Some(sp) = merged.sp {
                    next_state.sp = Some(sp + word);
                }
                handled_sp = true;
            }
            Mnemonic::Pusha | Mnemonic::Pushad => {
                if let Some(sp) = merged.sp {
                    next_state.sp = Some(sp - 8 * word);
                }
                handled_sp = true;
            }
            Mnemonic::Popa | Mnemonic::Popad => {
                if let Some(sp) = merged.sp {
                    next_state.sp = Some(sp + 8 * word);
                }
                handled_sp = true;
            }
            Mnemonic::Enter => {
                let alloc = i64::from(instruction.immediate16());
                next_state.bp = merged.sp.map(|sp| sp - word);
                next_state.sp = merged.sp.map(|sp| sp - word - alloc);
                handled_sp = true;
                handled_bp = true;
            }
            Mnemonic::Leave => {
                next_state.sp = merged.bp.map(|bp| bp + word);
                next_state.bp = None;
                handled_sp = true;
                handled_bp = true;
            }
            Mnemonic::Mov if instruction.op0_kind() == OpKind::Register => {
                let destination = instruction.op0_register();
                if is_sp(destination) {
                    next_state.sp = match instruction.op1_kind() {
                        OpKind::Register => {
                            let source = instruction.op1_register();
                            if is_bp(source) {
                                merged.bp
                            } else if is_sp(source) {
                                merged.sp
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    handled_sp = true;
                } else if is_bp(destination) {
                    next_state.bp = match instruction.op1_kind() {
                        OpKind::Register => {
                            let source = instruction.op1_register();
                            if is_sp(source) {
                                merged.sp
                            } else if is_bp(source) {
                                merged.bp
                            } else {
                                None
                            }
                        }
                        _ => None,
                    };
                    handled_bp = true;
                }
            }
            Mnemonic::Add | Mnemonic::Sub
                if instruction.op0_kind() == OpKind::Register
                    && is_sp(instruction.op0_register()) =>
            {
                let value = match instruction.op1_kind() {
                    OpKind::Immediate8to16 => Some(i64::from(instruction.immediate8to16())),
                    OpKind::Immediate16 => Some(i64::from(instruction.immediate16() as i16)),
                    OpKind::Immediate8to32 => Some(i64::from(instruction.immediate8to32())),
                    OpKind::Immediate32 => Some(i64::from(instruction.immediate32() as i32)),
                    _ => None,
                };
                if let (Some(sp), Some(value)) = (merged.sp, value) {
                    next_state.sp = Some(if instruction.mnemonic() == Mnemonic::Add {
                        sp + value
                    } else {
                        sp - value
                    });
                }
                handled_sp = true;
            }
            Mnemonic::Lea => {
                let destination = if instruction.op0_kind() == OpKind::Register {
                    instruction.op0_register()
                } else {
                    Register::None
                };
                let resolved = callee_frame_offset(
                    merged,
                    instruction.memory_base(),
                    instruction.memory_index(),
                    displacement(instruction.memory_displacement64(), address32),
                );
                match resolved {
                    Ok(Some(offset)) => {
                        max_lea_offset = Some(max_lea_offset.map_or(offset, |old| old.max(offset)));
                        if is_sp(destination) {
                            next_state.sp = Some(offset);
                            handled_sp = true;
                        } else if is_bp(destination) {
                            next_state.bp = Some(offset);
                            handled_bp = true;
                        }
                    }
                    Ok(None) => {
                        if is_sp(destination) {
                            next_state.sp = None;
                            handled_sp = true;
                        } else if is_bp(destination) {
                            next_state.bp = None;
                            handled_bp = true;
                        }
                    }
                    Err(()) => {
                        // A stack address with a dynamic base: it may point at
                        // the arguments.
                        escapes = true;
                        if is_sp(destination) {
                            next_state.sp = None;
                            handled_sp = true;
                        } else if is_bp(destination) {
                            next_state.bp = None;
                            handled_bp = true;
                        }
                    }
                }
            }
            _ => {}
        }
        // `mov reg, sp`/`bp` publishes the frame address, and storing it to
        // memory or another register makes the argument area reachable.
        if instruction.mnemonic() == Mnemonic::Mov && instruction.op1_kind() == OpKind::Register {
            let source = instruction.op1_register();
            if (is_sp(source) || is_bp(source) && merged.bp.is_some())
                && !(instruction.op0_kind() == OpKind::Register
                    && (is_sp(instruction.op0_register()) || is_bp(instruction.op0_register())))
            {
                escapes = true;
            }
        }
        if info_writes_sp && !handled_sp {
            next_state.sp = None;
        }
        if info_writes_bp && !handled_bp {
            next_state.bp = None;
        }
        match flow {
            FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch => {
                if instruction.op0_kind() == OpKind::NearBranch16 {
                    pending.push((instruction.near_branch_target(), next_state));
                }
                if flow == FlowControl::ConditionalBranch {
                    pending.push((next, next_state));
                }
            }
            FlowControl::Next => pending.push((next, next_state)),
            FlowControl::Call => {
                let mut called = next_state;
                called.sp = None;
                pending.push((next, called));
            }
            _ => return None,
        }
    }
    let far = far?;
    let return_bytes = if far { 4 } else { 2 };
    if escapes
        || max_lea_offset.is_some_and(|offset| offset >= return_bytes)
        || max_write_end > return_bytes
    {
        return None;
    }
    let bytes = (max_read_end - return_bytes).clamp(0, i64::from(MAX_ARGUMENT_SLOTS) * 2);
    let slots = u8::try_from((bytes + 1) / 2).ok()?;
    Some(CalleeArguments { far, slots })
}

/// Record the observed return-address width and callee pop bytes of each
/// direct internal callee of `graph`.
pub(crate) fn annotate(image: &Image, graph: &mut FunctionGraph, profile: AnalysisProfile) {
    if profile != AnalysisProfile::Current
        || graph.format != crate::ne::FORMAT
        || graph.architecture != crate::ne::ARCHITECTURE
    {
        return;
    }
    let mut targets = BTreeSet::new();
    for record in graph.blocks.iter().flat_map(|block| &block.instructions) {
        if !matches!(record.flow.as_str(), "call" | "indirect_call") {
            continue;
        }
        // A relocation-patched far call (`9a` or `call far [slot]`) carries
        // its internal linearized target in the transfer; a near call has a
        // single successor.
        let target = if let Some(transfer) = record.pe_import.as_deref() {
            (transfer.target.table == crate::pe_metadata::PeImportTable::NeRelocation
                && transfer.target.library.text.is_empty())
            .then_some(transfer.target.slot_address)
        } else if record.flow == "call" {
            match record.successors.as_slice() {
                [target] => Some(*target),
                _ => None,
            }
        } else {
            None
        };
        if let Some(target) = target
            && image.is_executable_address(target)
        {
            targets.insert(target);
        }
    }
    let mut summaries = BTreeMap::new();
    let mut arguments = BTreeMap::new();
    let mut writes = BTreeMap::new();
    let mut writes_memo = BTreeMap::new();
    for target in targets.into_iter().take(MAX_SUMMARIZED_CALLEES) {
        if let Some(summary) = summarize_callee(image, target) {
            summaries.insert(target, summary.words());
        }
        if let Some(summary) = summarize_callee_arguments(image, target) {
            arguments.insert(target, summary.words());
        }
        if let Some(summary) = summarize_callee_writes(image, target, &mut writes_memo) {
            writes.insert(target, summary.words());
        }
    }
    for warning in crate::callee_effects::warnings(CALLEE_STACK_WARNING_PREFIX, &summaries) {
        if !graph.warnings.contains(&warning) {
            graph.warnings.push(warning);
        }
    }
    for warning in crate::callee_effects::warnings(CALLEE_ARGUMENTS_WARNING_PREFIX, &arguments) {
        if !graph.warnings.contains(&warning) {
            graph.warnings.push(warning);
        }
    }
    for warning in crate::callee_effects::warnings(CALLEE_WRITES_WARNING_PREFIX, &writes) {
        if !graph.warnings.contains(&warning) {
            graph.warnings.push(warning);
        }
    }
}

fn callee_summaries(graph: &FunctionGraph) -> HashMap<u64, CalleeSummary> {
    graph
        .warnings
        .iter()
        .flat_map(|warning| {
            crate::callee_effects::parse_warning(CALLEE_STACK_WARNING_PREFIX, warning)
        })
        .filter_map(|(target, words)| Some((target, CalleeSummary::parse(&words)?)))
        .collect()
}

fn callee_arguments(graph: &FunctionGraph) -> HashMap<u64, CalleeArguments> {
    graph
        .warnings
        .iter()
        .flat_map(|warning| {
            crate::callee_effects::parse_warning(CALLEE_ARGUMENTS_WARNING_PREFIX, warning)
        })
        .filter_map(|(target, words)| Some((target, CalleeArguments::parse(&words)?)))
        .collect()
}

/// Per direct callee, the bits of [`X86_16Call::preserves`] its summary
/// proves. A callee with no write summary is left out and keeps the
/// convention's assumptions.
fn callee_preserves(graph: &FunctionGraph) -> HashMap<u64, u32> {
    graph
        .warnings
        .iter()
        .flat_map(|warning| {
            crate::callee_effects::parse_warning(CALLEE_WRITES_WARNING_PREFIX, warning)
        })
        .filter_map(|(target, words)| Some((target, CalleeWrites::parse(&words)?.preserved())))
        .collect()
}

/// A 16-bit `sp = sp + bytes` effect: the bytes a callee pops on return.
pub(crate) fn stack_pop(bytes: u16) -> Effect {
    let sp = Location::Register {
        slice: RegisterSlice {
            root: "sp".into(),
            low_bit: 0,
            bits: 16,
        },
    };
    Effect::Write {
        destination: sp.clone(),
        value: Value::Binary {
            op: BinaryOp::Add,
            left: Box::new(Value::Read {
                location: Box::new(sp),
            }),
            right: Box::new(Value::Constant {
                value: u64::from(bytes),
                bits: 16,
            }),
            bits: 16,
        },
        zero_extend_upper: false,
    }
}

/// The `sp = sp + N` write appended to a modeled 16-bit call.
pub(crate) fn is_stack_adjustment(effect: &Effect) -> bool {
    let Effect::Write {
        destination: Location::Register { slice },
        value:
            Value::Binary {
                op: BinaryOp::Add,
                left,
                right,
                bits: 16,
            },
        zero_extend_upper: false,
    } = effect
    else {
        return false;
    };
    let is_sp = |value: &Value| {
        matches!(value, Value::Read { location } if matches!(location.as_ref(),
            Location::Register { slice } if slice.root == "sp" && slice.low_bit == 0 && slice.bits == 16))
    };
    slice.root == "sp"
        && slice.low_bit == 0
        && slice.bits == 16
        && is_sp(left)
        && matches!(right.as_ref(), Value::Constant { bits: 16, .. })
}

/// The bytes the caller removes right after the call: `add sp, N` or
/// `lea sp, [sp+N]`.
fn caller_cleanup(graph: &FunctionGraph, block: &Block, index: usize) -> Option<u16> {
    let following: Vec<&InstructionRecord> = if index + 1 < block.instructions.len() {
        block.instructions[index + 1..].iter().take(2).collect()
    } else {
        match block.successors.as_slice() {
            [next] => graph
                .blocks
                .iter()
                .find(|other| other.start == *next)
                .map(|other| other.instructions.iter().take(2).collect())
                .unwrap_or_default(),
            _ => Vec::new(),
        }
    };
    let first = decode(following.first()?)?;
    match (first.mnemonic(), first.op0_kind(), first.op0_register()) {
        (Mnemonic::Add, OpKind::Register, Register::SP)
            if matches!(
                first.op1_kind(),
                OpKind::Immediate8to16 | OpKind::Immediate16
            ) =>
        {
            let bytes = first.immediate(1) as i32;
            (bytes > 0 && bytes % 2 == 0).then(|| bytes as u16)
        }
        (Mnemonic::Lea, OpKind::Register, Register::SP)
            if first.memory_base() == Register::SP && first.memory_index() == Register::None =>
        {
            let bytes = first.memory_displacement64() as i32;
            (bytes > 0 && bytes % 2 == 0).then(|| bytes as u16)
        }
        _ => None,
    }
}

/// Whether `record` is a 16-bit `push` (two bytes on the stack), excluding
/// 32-bit operand-size (`0x66`) forms.
fn is_word_push(record: &InstructionRecord) -> bool {
    let mut bytes = [0; 15];
    let Some(length) = crate::ir::decode_hex_into(&record.bytes, &mut bytes) else {
        return false;
    };
    if length == 0 || length != record.size as usize {
        return false;
    }
    let mut prefix = 0;
    while prefix < length
        && matches!(
            bytes[prefix],
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0xf0 | 0xf2 | 0xf3
        )
    {
        prefix += 1;
    }
    if bytes.get(prefix) == Some(&0x66) {
        return false;
    }
    let insn =
        Decoder::with_ip(16, &bytes[..length], record.address, DecoderOptions::NONE).decode();
    if insn.is_invalid() || insn.len() != length || insn.mnemonic() != Mnemonic::Push {
        return false;
    }
    // A pushed segment register saves a segment, not a stack argument.
    !(insn.op0_kind() == OpKind::Register
        && matches!(
            insn.op0_register(),
            Register::CS | Register::DS | Register::ES | Register::SS | Register::FS | Register::GS
        ))
}

/// Consecutive 16-bit `push` bytes immediately preceding `index` in `block`.
/// Each word push passes two argument bytes; the walk stops at the first
/// instruction that is not a word push so an unrelated `sub sp, N` or frame
/// setup is never mistaken for call arguments.
fn pushed_argument_bytes(block: &Block, index: usize) -> u16 {
    let mut bytes = 0u16;
    for record in block.instructions[..index].iter().rev() {
        if !is_word_push(record) {
            break;
        }
        bytes = bytes.saturating_add(2);
    }
    bytes
}

/// Whether the call transfers to a relocated NE import (a named module and
/// ordinal or symbol), rather than an internal target.
fn is_ne_import_call(record: &InstructionRecord) -> bool {
    record.pe_import.as_deref().is_some_and(|transfer| {
        transfer.target.table == crate::pe_metadata::PeImportTable::NeRelocation
            && !transfer.target.library.text.is_empty()
    })
}

/// Whether the IR ends a far return: the popped `CS` selector defines the
/// `cs_base` pseudo-register just before `Effect::Return`.
fn is_far_return(effects: &[Effect]) -> bool {
    let mut saw_cs_pop = false;
    for effect in effects {
        if matches!(effect, Effect::Return { .. }) {
            return saw_cs_pop;
        }
        if let Effect::Write {
            destination: Location::Register { slice },
            value,
            ..
        } = effect
            && slice.root == "cs_base"
            && matches!(
                value,
                Value::Binary {
                    op: BinaryOp::ShiftLeft,
                    ..
                }
            )
        {
            saw_cs_pop = true;
        }
    }
    false
}

/// The interface of this NE function, used for its incoming parameter offset:
/// a far function's first stack parameter is 4 bytes above entry `SP`.
pub(crate) fn own_convention(ir: &crate::ir::FunctionIr) -> CallConvention {
    let far = ir
        .blocks
        .iter()
        .flat_map(|block| &block.instructions)
        .any(|instruction| is_far_return(&instruction.effects));
    CallConvention::X86_16(X86_16Call {
        far,
        callee_pops: 0,
        stack_slots: None,
        preserves: None,
        basis: X86_16Basis::OwnReturns,
    })
}

/// Replace each assumed NE call with a convention carrying the call's
/// return-address width and the callee's observed pop bytes. Returns 0:
/// modeled calls stay `Partial` at the ABI boundary.
pub(crate) fn model_calls(
    graph: &FunctionGraph,
    blocks: &mut [IrBlock],
    schema_version: u32,
) -> usize {
    if schema_version < crate::ir::X86_16_CALL_CONVENTION_IR_SCHEMA_VERSION
        || graph.format != crate::ne::FORMAT
        || graph.blocks.len() != blocks.len()
    {
        return 0;
    }
    let summaries = callee_summaries(graph);
    let arguments = callee_arguments(graph);
    let preserves = callee_preserves(graph);
    for (block, lifted) in graph.blocks.iter().zip(blocks.iter_mut()) {
        if block.instructions.len() != lifted.instructions.len() {
            continue;
        }
        for (index, (record, instruction)) in block
            .instructions
            .iter()
            .zip(lifted.instructions.iter_mut())
            .enumerate()
        {
            if instruction.status != LiftStatus::Partial {
                continue;
            }
            let Some((position, target)) = instruction.effects.iter().enumerate().find_map(
                |(position, effect)| match effect {
                    Effect::AbiCall {
                        target, convention, ..
                    } if matches!(
                        convention,
                        CallConvention::X86_16Cdecl | CallConvention::X86_16(_)
                    ) =>
                    {
                        Some((position, target.clone()))
                    }
                    _ => None,
                },
            ) else {
                continue;
            };
            let Some(decoded) = decode(record) else {
                continue;
            };
            let far = is_far_call(&decoded);
            let cleanup = caller_cleanup(graph, block, index);
            let import_api = record
                .pe_import
                .as_deref()
                .and_then(|transfer| crate::win16_api::lookup(&transfer.target));
            let import_pushed = (schema_version
                >= crate::ir::X86_16_IMPORT_STACK_BALANCE_IR_SCHEMA_VERSION
                && is_ne_import_call(record))
            .then(|| pushed_argument_bytes(block, index))
            .unwrap_or(0);
            // A prototype that contradicts the pushes observed at the call
            // site must not override them: keep the name, drop the ABI hint.
            let import_api = import_api.filter(|api| {
                api.param_bytes
                    .is_none_or(|bytes| import_pushed == 0 || bytes == import_pushed)
            });
            let mut callee_pops = match &target {
                ControlTarget::Direct { address } => summaries
                    .get(address)
                    .filter(|summary| summary.far == far)
                    .map_or(0, |summary| summary.pops),
                _ => 0,
            };
            // A relocated import has no callee code to summarize. When the
            // caller pushed argument words and does not clean them up itself,
            // the Win16 `__pascal` callee removes them with `retf N`.
            let mut import_inferred = false;
            let mut import_api_pops = false;
            if callee_pops == 0 && cleanup.is_none() && import_pushed > 0 {
                callee_pops = import_pushed;
                import_inferred = true;
            }
            // Call-site evidence wins. When the caller pushes nothing, a
            // known Win16 API prototype supplies its Pascal argument bytes.
            if callee_pops == 0
                && cleanup.is_none()
                && let Some(bytes) = import_api.as_ref().and_then(|api| api.param_bytes)
                && bytes > 0
            {
                callee_pops = bytes;
                import_api_pops = true;
            }
            // Do not count the same cleanup twice: a caller that removes the
            // bytes itself stays under the caller-cleanup assumption.
            if cleanup.is_some_and(|bytes| bytes == callee_pops && callee_pops > 0) {
                callee_pops = 0;
                import_inferred = false;
                import_api_pops = false;
            }
            let basis = if import_api_pops {
                X86_16Basis::Win16Api
            } else if callee_pops > 0 {
                if import_inferred {
                    X86_16Basis::ImportPascal
                } else {
                    X86_16Basis::CalleeReturns
                }
            } else if cleanup.is_some() {
                X86_16Basis::CallerCleanup
            } else {
                X86_16Basis::Assumed
            };
            let Effect::AbiCall {
                link_address,
                go_evidence,
                ..
            } = &instruction.effects[position]
            else {
                continue;
            };
            let (link_address, go_evidence) = (*link_address, go_evidence.clone());
            let stack_slots = (schema_version
                >= crate::ir::X86_16_CALL_ARGUMENT_RECOVERY_IR_SCHEMA_VERSION)
                .then(|| match &target {
                    ControlTarget::Direct { address } => arguments
                        .get(address)
                        .filter(|arguments| arguments.far == far)
                        .map(|arguments| arguments.slots),
                    _ => import_api.as_ref().and_then(|api| api.stack_slots()),
                })
                .flatten();
            let keeps = (schema_version >= crate::ir::X86_16_CALLEE_PRESERVES_IR_SCHEMA_VERSION)
                .then(|| match &target {
                    ControlTarget::Direct { address } => {
                        preserves.get(address).copied().unwrap_or(0)
                    }
                    _ => import_api.as_ref().and_then(|api| api.preserves).unwrap_or(0),
                });
            instruction.effects[position] = Effect::AbiCall {
                target,
                convention: CallConvention::X86_16(X86_16Call {
                    far,
                    callee_pops,
                    stack_slots,
                    preserves: keeps,
                    basis,
                }),
                link_address,
                go_evidence,
            };
            if callee_pops > 0 {
                instruction.effects.push(stack_pop(callee_pops));
            }
        }
    }
    0
}
