//! Resolution of static and register-based 16-bit NE far-pointer references.
//!
//! NE segments are linearized as `selector << 16 | offset`, while a 16-bit
//! instruction's memory operand names only the 16-bit offset. An indirect far
//! transfer (`FF /3` CALL m16:16, `FF /5` JMP m16:16) is resolved by trying
//! each mapped segment's 64 KiB window for the effective 16-bit displacement.
//! Data segments are preferred over code segments: a far-pointer table is
//! ordinarily data, whereas an inline far pointer in code is handled by the
//! direct `9a`/`ea` transfer pass.
//!
//! An NE far pointer in a data table is stored either as one 32-bit field
//! patched by a far-pointer relocation record or as two adjacent 16-bit fields
//! patched by an `Offset16` + `Selector16` pair of records. Both forms are
//! collected by [`far_pointer_slots`]. For a register-indexed operand such as
//! `call far [bx]`, executable code is decoded on exact instruction boundaries
//! and 16-bit register constants are propagated through straight-line runs
//! (from `mov r16, imm16`, `lea r16, [disp16]`, register copies and `xor`/`sub`
//! self-clears). Unknown instructions and control-flow boundaries clear the
//! state, so nothing is guessed from data or from immediates.

use std::collections::{BTreeMap, BTreeSet};

use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register,
};

use crate::image::Image;
use crate::ne::{NeFixup, NeFixupSource, NeFixupTarget, NeRelocation};

/// Decode one 16-bit x86 instruction from the start of `bytes`.
pub(crate) fn decode_instruction(bytes: &[u8]) -> Option<Instruction> {
    let mut decoder = Decoder::with_ip(16, bytes, 0, DecoderOptions::NONE);
    let insn = decoder.decode();
    (!insn.is_invalid()).then_some(insn)
}

/// The ModRM / iced register encoding of a 16-bit general register (or one of
/// its 8-bit halves, whose write invalidates the whole 16-bit constant).
fn gp_index(reg: Register) -> Option<u8> {
    match reg {
        Register::AX | Register::AL | Register::AH => Some(0),
        Register::CX | Register::CL | Register::CH => Some(1),
        Register::DX | Register::DL | Register::DH => Some(2),
        Register::BX | Register::BL | Register::BH => Some(3),
        Register::SP | Register::SPL => Some(4),
        Register::BP | Register::BPL => Some(5),
        Register::SI | Register::SIL => Some(6),
        Register::DI | Register::DIL => Some(7),
        _ => None,
    }
}

/// Known 16-bit general register constants at a point in a straight-line
/// instruction sequence, indexed by ModRM register encoding
/// (`0=AX, 1=CX, 2=DX, 3=BX, 4=SP, 5=BP, 6=SI, 7=DI`).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ConstantState {
    pub(crate) regs: [Option<u16>; 8],
}

impl ConstantState {
    /// Apply one decoded 16-bit instruction, recording constant loads and
    /// conservatively dropping any register whose value may have changed.
    /// Unknown instructions clear all registers so no value is ever guessed.
    pub(crate) fn apply(&mut self, insn: &Instruction) {
        let constant = match insn.mnemonic() {
            Mnemonic::Mov
                if insn.op0_kind() == OpKind::Register
                    && insn.op1_kind() == OpKind::Immediate16 =>
            {
                gp_index(insn.op0_register()).map(|reg| (reg, insn.immediate16()))
            }
            Mnemonic::Lea
                if insn.op0_kind() == OpKind::Register
                    && insn.memory_base() == Register::None
                    && insn.memory_index() == Register::None =>
            {
                gp_index(insn.op0_register()).map(|reg| (reg, insn.memory_displacement64() as u16))
            }
            Mnemonic::Mov
                if insn.op0_kind() == OpKind::Register && insn.op1_kind() == OpKind::Register =>
            {
                gp_index(insn.op0_register())
                    .zip(gp_index(insn.op1_register()))
                    .and_then(|(dst, src)| self.regs[usize::from(src)].map(|value| (dst, value)))
            }
            Mnemonic::Xor | Mnemonic::Sub
                if insn.op0_kind() == OpKind::Register
                    && insn.op1_kind() == OpKind::Register
                    && insn.op0_register() == insn.op1_register() =>
            {
                gp_index(insn.op0_register()).map(|reg| (reg, 0))
            }
            _ => None,
        };
        if let Some((reg, value)) = constant {
            self.regs[usize::from(reg)] = Some(value);
            return;
        }
        match clobber(insn) {
            Clobber::None => {}
            Clobber::One(reg) => self.regs[usize::from(reg)] = None,
            Clobber::All => self.regs = [None; 8],
        }
    }
}

/// How an instruction affects the known 16-bit general register constants.
enum Clobber {
    None,
    One(u8),
    All,
}

/// Instructions whose 16-bit form clobbers every general register.
fn writes_all_gp(insn: &Instruction) -> bool {
    use Mnemonic::*;
    matches!(
        insn.mnemonic(),
        Pusha | Popa | Iret | Into | Cbw | Cwd | Lahf | Mul | Imul | Div | Idiv | Xlatb
    )
}

/// Conservative register write set of one decoded 16-bit instruction.
fn clobber(insn: &Instruction) -> Clobber {
    if writes_all_gp(insn) {
        return Clobber::All;
    }
    use Mnemonic::*;
    match insn.mnemonic() {
        // Instructions that never write a general register.
        Nop | Clc | Stc | Cmc | Cld | Std | Cli | Sti | Sahf | Cmp | Test | Pushf | Pushfq
        | Jmp | Jo | Jno | Jb | Jae | Je | Jne | Jbe | Ja | Js | Jns | Jp | Jnp | Jl | Jge
        | Jle | Jg | Jcxz | Loop | Loope | Loopne | Call | Ret | Retf | Int | Int3 | Hlt | Wait
        | Bound | In | Out | Insb | Insw | Insd | Outsb | Outsw | Outsd | Movsb | Movsw | Movsd
        | Movsq | Stosb | Stosw | Stosd | Stosq | Lodsb | Lodsw | Lodsd | Lodsq | Cmpsb | Cmpsw
        | Cmpsd | Cmpsq | Scasb | Scasw | Scasd | Scasq => Clobber::None,
        // `LEA` and single-destination ALU/move instructions write op0; `XCHG`
        // additionally writes op1.
        Lea | Mov | Movzx | Movsx | Add | Adc | Sub | Sbb | And | Or | Xor | Inc | Dec | Neg
        | Not | Shl | Shr | Sar | Rol | Ror | Rcl | Rcr | Pop | Lds | Les => {
            gp_index(insn.op0_register()).map_or(Clobber::All, Clobber::One)
        }
        Push => Clobber::One(4),
        Xchg => match (gp_index(insn.op0_register()), gp_index(insn.op1_register())) {
            (Some(a), Some(b)) if a == b => Clobber::One(a),
            _ => Clobber::All,
        },
        // Unknown instruction: invalidate everything rather than propagate a
        // stale constant.
        _ => Clobber::All,
    }
}

/// Whether a decoded 16-bit instruction ends a straight-line constant
/// propagation region.
fn is_boundary(insn: &Instruction) -> bool {
    !matches!(insn.flow_control(), FlowControl::Next)
}

/// Advance a straight-line constant state by one decoded instruction,
/// resetting it at control-flow boundaries.
pub(crate) fn advance_state(state: &mut ConstantState, insn: &Instruction) {
    state.apply(insn);
    if is_boundary(insn) {
        *state = ConstantState::default();
    }
}

/// Candidate linear patch addresses for a static 16-bit offset `disp16`.
pub(crate) fn static_slot_candidates(image: &Image, disp16: u16) -> Vec<u64> {
    let offset = u64::from(disp16);
    let mut data = Vec::new();
    let mut code = Vec::new();
    for segment in &image.info.segments {
        if offset >= segment.memory_size {
            continue;
        }
        let address = segment.address | offset;
        if segment.executable {
            code.push(address);
        } else {
            data.push(address);
        }
    }
    data.sort_unstable();
    code.sort_unstable();
    data.extend(code);
    data
}

/// A reconstructed 16:16 far pointer from an adjacent `Offset16` + `Selector16`
/// pair of relocation records, keyed by the address of its low word.
pub(crate) fn reconstructed_far_pointers(image: &Image) -> BTreeMap<u64, NeRelocation> {
    let Ok(Some(fixups)) = image.ne_fixup_index() else {
        return BTreeMap::new();
    };
    let mut pointers = BTreeMap::new();
    for (&slot, fixup) in fixups {
        if fixup.source != NeFixupSource::Offset16 {
            continue;
        }
        let Some(high) = fixups.get(&(slot + 2)) else {
            continue;
        };
        if high.source != NeFixupSource::Selector16 {
            continue;
        }
        let target = match (&fixup.target, &high.target) {
            (NeFixupTarget::Internal { address }, NeFixupTarget::Segment { segment })
                if (address >> 16) as u8 == *segment =>
            {
                NeRelocation::Internal { address: *address }
            }
            (
                NeFixupTarget::Import {
                    library,
                    name,
                    ordinal,
                },
                NeFixupTarget::ModuleSelector { library: module },
            ) if library == module => NeRelocation::Import {
                library: library.clone(),
                name: name.clone(),
                ordinal: *ordinal,
            },
            _ => continue,
        };
        pointers.insert(slot, target);
    }
    pointers
}

/// The internal target a `Selector16` fixup names at `offset` inside its
/// segment, when that segment holds executable code and the offset lies
/// inside it.
fn selector_segment_target(image: &Image, segment: u8, offset: u16) -> Option<u64> {
    let base = u64::from(segment) << 16;
    let offset = u64::from(offset);
    image
        .info
        .segments
        .iter()
        .any(|entry| entry.address == base && entry.executable && offset < entry.memory_size)
        .then_some(base | offset)
}

/// Direct far transfers (`9a` CALL, `ea` JMP) whose inline pointer is patched
/// by `Selector16` (the selector field sits three bytes into the instruction)
/// or `Offset16` records, keyed by the address of the pointer's low word
/// (instruction + 1). A fixed-segment NE call stores a plain offset and only
/// patches the selector through a relocation chain whose places end at the
/// instruction's selector field.
fn literal_far_transfers(
    image: &Image,
    fixups: &BTreeMap<u64, NeFixup>,
) -> BTreeMap<u64, NeRelocation> {
    let mut transfers = BTreeMap::new();
    for (&place, fixup) in fixups {
        let (start, pointer) = match fixup.source {
            NeFixupSource::Selector16 => {
                let Some(start) = place.checked_sub(3) else {
                    continue;
                };
                (start, start + 1)
            }
            NeFixupSource::Offset16 => {
                let Some(start) = place.checked_sub(1) else {
                    continue;
                };
                (start, place)
            }
            _ => continue,
        };
        if !image.is_executable_address(start) || !image.is_executable_address(start + 4) {
            continue;
        }
        let Ok(bytes) = image.read_code(start, 5) else {
            continue;
        };
        if bytes.len() != 5 || !matches!(bytes[0], 0x9a | 0xea) {
            continue;
        }
        let Some(instruction) = decode_instruction(&bytes) else {
            continue;
        };
        if instruction.len() != 5
            || !matches!(instruction.code(), Code::Call_ptr1616 | Code::Jmp_ptr1616)
        {
            continue;
        }
        let target = if fixup.source == NeFixupSource::Selector16 {
            match &fixup.target {
                NeFixupTarget::Segment { segment } => {
                    match fixups
                        .get(&pointer)
                        .map(|entry| (&entry.source, &entry.target))
                    {
                        Some((NeFixupSource::Offset16, NeFixupTarget::Internal { address })) => {
                            if *address >> 16 != u64::from(*segment)
                                || !image.is_executable_address(*address)
                            {
                                continue;
                            }
                            NeRelocation::Internal { address: *address }
                        }
                        Some(_) => continue,
                        None => match selector_segment_target(
                            image,
                            *segment,
                            instruction.far_branch16(),
                        ) {
                            Some(address) => NeRelocation::Internal { address },
                            None => continue,
                        },
                    }
                }
                NeFixupTarget::ModuleSelector { library } => {
                    match fixups
                        .get(&pointer)
                        .map(|entry| (&entry.source, &entry.target))
                    {
                        Some((
                            NeFixupSource::Offset16,
                            NeFixupTarget::Import {
                                library: import_library,
                                name,
                                ordinal,
                            },
                        )) if import_library == library => NeRelocation::Import {
                            library: library.clone(),
                            name: name.clone(),
                            ordinal: *ordinal,
                        },
                        _ => NeRelocation::Import {
                            library: library.clone(),
                            name: None,
                            ordinal: None,
                        },
                    }
                }
                _ => continue,
            }
        } else {
            match &fixup.target {
                NeFixupTarget::Internal { address } if image.is_executable_address(*address) => {
                    NeRelocation::Internal { address: *address }
                }
                _ => continue,
            }
        };
        transfers.entry(pointer).or_insert(target);
    }
    transfers
}

/// All relocated 16:16 far-pointer slots of an NE module: direct far-pointer
/// records, `Offset16` + `Selector16` reconstructions and the inline pointers
/// of literal `9a`/`ea` transfers whose selector a fixup patches.
pub(crate) fn far_pointer_slots(image: &Image) -> BTreeMap<u64, NeRelocation> {
    let mut slots = reconstructed_far_pointers(image);
    if let Ok(Some(relocations)) = image.ne_relocation_index() {
        slots.extend(
            relocations
                .iter()
                .map(|(address, target)| (*address, target.clone())),
        );
    }
    if let Ok(Some(fixups)) = image.ne_fixup_index() {
        for (pointer, target) in literal_far_transfers(image, fixups) {
            slots.entry(pointer).or_insert(target);
        }
    }
    slots
}

/// The relocated far pointer addressed by a static 16-bit displacement,
/// resolved against [`far_pointer_slots`].
pub(crate) fn resolve_static_slot<'a>(
    image: &Image,
    far_slots: &'a BTreeMap<u64, NeRelocation>,
    disp16: u16,
) -> Option<(u64, &'a NeRelocation)> {
    static_slot_candidates(image, disp16)
        .into_iter()
        .find_map(|slot| far_slots.get(&slot).map(|target| (slot, target)))
}

/// The decoded memory operand of an `FF /3` CALL m16:16 or `FF /5` JMP m16:16.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IndirectFarOperand {
    /// Signed displacement of the 16-bit effective address, wrapped to 16 bits.
    pub(crate) disp: u16,
    pub(crate) base: Option<u8>,
    pub(crate) index: Option<u8>,
    pub(crate) is_call: bool,
    /// Total length of the instruction including prefixes.
    pub(crate) length: u8,
}

impl IndirectFarOperand {
    /// Effective 16-bit displacement when every register in the operand has a
    /// known constant value.
    pub(crate) fn effective_disp(&self, regs: &[Option<u16>; 8]) -> Option<u16> {
        let base = match self.base {
            Some(reg) => regs[usize::from(reg)]?,
            None => 0,
        };
        let index = match self.index {
            Some(reg) => regs[usize::from(reg)]?,
            None => 0,
        };
        Some(base.wrapping_add(index).wrapping_add(self.disp))
    }
}

/// The decoded memory operand of a `FF /3` CALL m16:16 or `FF /5` JMP m16:16.
pub(crate) fn far_operand(insn: &Instruction) -> Option<IndirectFarOperand> {
    let is_call = match insn.code() {
        Code::Call_m1616 => true,
        Code::Jmp_m1616 => false,
        _ => return None,
    };
    if insn.op0_kind() != OpKind::Memory {
        return None;
    }
    Some(IndirectFarOperand {
        disp: insn.memory_displacement64() as u16,
        base: gp_index(insn.memory_base()),
        index: gp_index(insn.memory_index()),
        is_call,
        length: u8::try_from(insn.len()).ok()?,
    })
}

/// Walk every executable NE segment on exact decoded 16-bit instruction
/// boundaries, carrying a straight-line [`ConstantState`]. The state is
/// reset at each control-flow boundary so constants never leak across joins.
pub(crate) fn for_each_executable_instruction(
    image: &Image,
    mut visit: impl FnMut(u64, &Instruction, &ConstantState),
) {
    for segment in &image.info.segments {
        if !segment.executable {
            continue;
        }
        let length = segment.file_size.min(segment.memory_size).min(1 << 20);
        if length == 0 {
            continue;
        }
        let Ok(read) = image.read_mapped_prefix(segment.address, length as usize) else {
            continue;
        };
        let mut decoder = Decoder::with_ip(16, &read.bytes, segment.address, DecoderOptions::NONE);
        let mut insn = Instruction::default();
        let mut state = ConstantState::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                break;
            }
            visit(insn.ip(), &insn, &state);
            advance_state(&mut state, &insn);
        }
    }
}

/// One statically resolved indirect far transfer in executable NE code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct IndirectFarSite {
    pub(crate) source: u64,
    pub(crate) slot: u64,
    pub(crate) target: u64,
    pub(crate) is_call: bool,
    pub(crate) size: u8,
    pub(crate) is_import: bool,
}

/// Scan executable NE code on instruction boundaries for indirect far
/// transfers whose effective displacement (static or propagated through a
/// straight-line constant load) resolves to a relocated far-pointer slot.
pub(crate) fn indirect_far_sites(image: &Image) -> Vec<IndirectFarSite> {
    let relocations = far_pointer_slots(image);
    if relocations.is_empty() {
        return Vec::new();
    }
    let mut sites = Vec::new();
    for_each_executable_instruction(image, |source, insn, state| {
        let Some(operand) = far_operand(insn) else {
            return;
        };
        let Some(disp16) = operand.effective_disp(&state.regs) else {
            return;
        };
        let Some((slot, target)) = resolve_static_slot(image, &relocations, disp16) else {
            return;
        };
        let kind = if target_is_import(target) {
            Some(true)
        } else {
            matches!(target, NeRelocation::Internal { .. }).then_some(false)
        };
        if let Some(is_import) = kind {
            sites.push(IndirectFarSite {
                source,
                slot,
                target: match target {
                    NeRelocation::Internal { address } => *address,
                    NeRelocation::Import { .. } => slot,
                },
                is_call: operand.is_call,
                size: operand.length,
                is_import,
            });
        }
    });
    sites
}

pub(crate) fn target_is_import(target: &NeRelocation) -> bool {
    matches!(target, NeRelocation::Import { .. })
}

/// Relocated far-pointer slot addresses referenced by a static or
/// constant-indexed indirect far transfer in executable NE code.
pub(crate) fn indirect_far_referenced_slots(image: &Image) -> BTreeSet<u64> {
    indirect_far_sites(image)
        .into_iter()
        .map(|site| site.slot)
        .collect()
}

/// Internal code targets of NE callback / procedure-instance far-pointer
/// tables, keyed by the table slot. A slot is a callback when executable code
/// loads its address into a register and then performs an indirect far
/// transfer through that register; the whole contiguous 4-byte-stride table
/// starting there is enumerated.
pub(crate) fn callback_pointer_targets(image: &Image) -> Vec<(u64, u64)> {
    let slots = far_pointer_slots(image);
    if slots.is_empty() {
        return Vec::new();
    }
    let mut callbacks = Vec::new();
    for_each_executable_instruction(image, |_, insn, state| {
        let Some(operand) = far_operand(insn) else {
            return;
        };
        if operand.base.is_none() && operand.index.is_none() {
            return;
        }
        let Some(disp16) = operand.effective_disp(&state.regs) else {
            return;
        };
        let Some((slot, _)) = resolve_static_slot(image, &slots, disp16) else {
            return;
        };
        let mut start = slot;
        while let Some(previous) = start.checked_sub(4)
            && slots.contains_key(&previous)
        {
            start = previous;
        }
        let mut cursor = start;
        while slots.contains_key(&cursor) {
            if let Some(NeRelocation::Internal { address }) = slots.get(&cursor)
                && image.is_executable_address(*address)
            {
                callbacks.push((cursor, *address));
            }
            cursor += 4;
        }
    });
    callbacks.sort_unstable();
    callbacks.dedup();
    callbacks
}
