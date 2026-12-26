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
    Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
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

const MAX_SUMMARIZED_CALLEES: usize = 32;
const MAX_CALLEE_STEPS: usize = 512;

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
    /// Evidence for the convention.
    pub basis: X86_16Basis,
}

impl X86_16Call {
    pub fn name(self) -> &'static str {
        match (self.far, self.callee_pops > 0) {
            (false, false) => "x86_16_cdecl",
            (true, false) => "x86_16_cdecl_far",
            (false, true) => "x86_16_pascal",
            (true, true) => "x86_16_pascal_far",
        }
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
    let available = usize::try_from(0x1_0000_u64 - (target & 0xffff)).unwrap_or(0x1_0000);
    let bytes = image.read_code(target, available).ok()?;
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
        if record.flow != "call" {
            continue;
        }
        // A relocation-patched `9a` far call carries its internal linearized
        // target in the transfer; a near call has a single successor.
        let target = if let Some(transfer) = record.pe_import.as_deref() {
            (transfer.use_site.slot_address == record.address + 1
                && transfer.target.library.text.is_empty())
            .then_some(transfer.target.slot_address)
        } else {
            match record.successors.as_slice() {
                [target] => Some(*target),
                _ => None,
            }
        };
        if let Some(target) = target
            && image.is_executable_address(target)
        {
            targets.insert(target);
        }
    }
    let mut summaries = BTreeMap::new();
    for target in targets.into_iter().take(MAX_SUMMARIZED_CALLEES) {
        if let Some(summary) = summarize_callee(image, target) {
            summaries.insert(target, summary.words());
        }
    }
    for warning in crate::callee_effects::warnings(CALLEE_STACK_WARNING_PREFIX, &summaries) {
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
            let import_pushed = (schema_version
                >= crate::ir::X86_16_IMPORT_STACK_BALANCE_IR_SCHEMA_VERSION
                && is_ne_import_call(record))
            .then(|| pushed_argument_bytes(block, index))
            .unwrap_or(0);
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
            if callee_pops == 0 && cleanup.is_none() && import_pushed > 0 {
                callee_pops = import_pushed;
                import_inferred = true;
            }
            // Do not count the same cleanup twice: a caller that removes the
            // bytes itself stays under the caller-cleanup assumption.
            if cleanup.is_some_and(|bytes| bytes == callee_pops && callee_pops > 0) {
                callee_pops = 0;
                import_inferred = false;
            }
            let basis = if callee_pops > 0 {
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
            instruction.effects[position] = Effect::AbiCall {
                target,
                convention: CallConvention::X86_16(X86_16Call {
                    far,
                    callee_pops,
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
