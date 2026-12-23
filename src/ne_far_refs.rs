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
//! `call far [bx]`, the displacement is only resolved when the base/index
//! registers are set to constants by immediately preceding `mov reg, imm16`
//! or `lea reg, [disp16]` instructions; nothing is guessed from data.

use std::collections::{BTreeMap, BTreeSet};

use crate::image::Image;
use crate::ne::{NeFixupSource, NeFixupTarget, NeRelocation};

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
            (
                NeFixupTarget::Internal { address },
                NeFixupTarget::Segment { segment },
            ) if (address >> 16) as u8 == *segment => NeRelocation::Internal { address: *address },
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

/// All relocated 16:16 far-pointer slots of an NE module: direct far-pointer
/// records together with `Offset16` + `Selector16` reconstructions.
pub(crate) fn far_pointer_slots(image: &Image) -> BTreeMap<u64, NeRelocation> {
    let mut slots = reconstructed_far_pointers(image);
    if let Ok(Some(relocations)) = image.ne_relocation_index() {
        slots.extend(
            relocations
                .iter()
                .map(|(address, target)| (*address, target.clone())),
        );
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

/// The 16-bit general register encoding used by ModRM addressing.
pub(crate) const REG_BX: u8 = 3;
pub(crate) const REG_BP: u8 = 5;
pub(crate) const REG_SI: u8 = 6;
pub(crate) const REG_DI: u8 = 7;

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

/// Decode a 16-bit indirect far transfer (`FF /3` CALL m16:16, `FF /5`
/// JMP m16:16), allowing legacy prefixes and every 16-bit ModRM addressing
/// form. Returns the operand together with its instruction length.
pub(crate) fn indirect_far_operand(bytes: &[u8]) -> Option<IndirectFarOperand> {
    let mut index = 0;
    while index < bytes.len()
        && matches!(
            bytes[index],
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3
        )
    {
        index += 1;
    }
    let b = bytes.get(index..)?;
    if b.len() < 2 || b[0] != 0xff {
        return None;
    }
    let modrm = b[1];
    let reg = (modrm >> 3) & 7;
    let rm = modrm & 7;
    let mod_bits = modrm >> 6;
    let is_call = reg == 3;
    if !is_call && reg != 5 {
        return None;
    }
    let (disp, base, index_reg, length) = match (mod_bits, rm) {
        (0, 6) => {
            let disp = u16::from_le_bytes([*b.get(2)?, *b.get(3)?]);
            (disp, None, None, 4)
        }
        (0, rm) => {
            let (base, index) = modrm_16_registers(rm).unwrap_or((None, None));
            (0, base, index, 2)
        }
        (1, rm) => {
            let disp8 = *b.get(2)? as i8;
            let (base, index) = modrm_16_registers(rm).map_or((Some(REG_BP), None), |(b, i)| (b, i));
            (u16::from(disp8 as i16 as u16), base, index, 3)
        }
        (2, rm) => {
            let disp = u16::from_le_bytes([*b.get(2)?, *b.get(3)?]);
            let (base, index) = modrm_16_registers(rm).map_or((Some(REG_BP), None), |(b, i)| (b, i));
            (disp, base, index, 4)
        }
        _ => return None,
    };
    Some(IndirectFarOperand {
        disp,
        base,
        index: index_reg,
        is_call,
        length: u8::try_from(index + length).ok()?,
    })
}

/// Base and index register of a 16-bit ModRM `rm` field (excluding `rm = 6`,
/// which is the direct `[disp16]` / `[bp+disp]` form).
fn modrm_16_registers(rm: u8) -> Option<(Option<u8>, Option<u8>)> {
    match rm {
        0 => Some((Some(REG_BX), Some(REG_SI))),
        1 => Some((Some(REG_BX), Some(REG_DI))),
        2 => Some((Some(REG_BP), Some(REG_SI))),
        3 => Some((Some(REG_BP), Some(REG_DI))),
        4 => Some((None, Some(REG_SI))),
        5 => Some((None, Some(REG_DI))),
        7 => Some((Some(REG_BX), None)),
        _ => None,
    }
}

/// The static `[disp16]` form of `indirect_far_disp16`, kept for callers that
/// only handle absolute memory operands.
pub(crate) fn indirect_far_disp16(bytes: &[u8]) -> Option<(u16, bool)> {
    let operand = indirect_far_operand(bytes)?;
    if operand.base.is_none() && operand.index.is_none() {
        Some((operand.disp, operand.is_call))
    } else {
        None
    }
}

/// A preceding instruction that loads a 16-bit constant into a register:
/// `mov r16, imm16` (`B8+r`) or `lea r16, [disp16]` (`8D /r` with `mod=00
/// rm=110`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConstantLoad {
    pub(crate) register: u8,
    pub(crate) value: u16,
    pub(crate) length: usize,
}

pub(crate) fn constant_load(bytes: &[u8]) -> Option<ConstantLoad> {
    let b = bytes.get(..)?;
    if b.len() >= 3 && (0xb8..=0xbf).contains(&b[0]) {
        // `66 B8+r` is a 32-bit mov; `preceding_constants` excludes it.
        return Some(ConstantLoad {
            register: b[0] - 0xb8,
            value: u16::from_le_bytes([b[1], b[2]]),
            length: 3,
        });
    }
    if b.len() >= 4 && b[0] == 0x8d && b[1] >> 6 == 0 && b[1] & 7 == 6 {
        return Some(ConstantLoad {
            register: (b[1] >> 3) & 7,
            value: u16::from_le_bytes([b[2], b[3]]),
            length: 4,
        });
    }
    None
}

/// Known 16-bit register constants loaded by an instruction immediately
/// before an indirect far transfer. Only a directly preceding `mov r16,
/// imm16` or `lea r16, [disp16]` is accepted; anything else leaves the
/// registers unknown so no target is guessed.
pub(crate) fn preceding_constants(bytes_before: &[u8]) -> [Option<u16>; 8] {
    let mut regs = [None; 8];
    if let Some(tail) = bytes_before.len().checked_sub(3)
        && (tail == 0 || bytes_before[tail - 1] != 0x66)
        && let Some(load) = constant_load(&bytes_before[tail..])
    {
        regs[usize::from(load.register)] = Some(load.value);
    }
    if let Some(tail) = bytes_before.len().checked_sub(4)
        && let Some(load) = constant_load(&bytes_before[tail..])
        && load.length == 4
    {
        regs[usize::from(load.register)] = Some(load.value);
    }
    regs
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

/// Scan executable NE code for indirect far transfers whose effective
/// displacement (static or propagated from an immediately preceding constant
/// load) resolves to a relocated far-pointer slot.
pub(crate) fn indirect_far_sites(image: &Image) -> Vec<IndirectFarSite> {
    let relocations = far_pointer_slots(image);
    if relocations.is_empty() {
        return Vec::new();
    }
    let mut sites = Vec::new();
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
        let bytes = &read.bytes;
        let mut at = 0;
        while at < bytes.len() {
            let Some(operand) = indirect_far_operand(&bytes[at..]) else {
                at += 1;
                continue;
            };
            let before = &bytes[at.saturating_sub(4)..at];
            let regs = preceding_constants(before);
            let Some(disp16) = operand.effective_disp(&regs) else {
                at += 1;
                continue;
            };
            if let Some((slot, target)) = resolve_static_slot(image, &relocations, disp16) {
                let kind = if target_is_import(target) {
                    Some(true)
                } else {
                    matches!(target, NeRelocation::Internal { .. }).then_some(false)
                };
                if let Some(is_import) = kind {
                    sites.push(IndirectFarSite {
                        source: segment.address | at as u64,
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
            }
            at += usize::from(operand.length.max(1));
        }
    }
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
        let bytes = &read.bytes;
        let mut at = 0;
        while at + 3 <= bytes.len() {
            let Some(load) = constant_load(&bytes[at..]) else {
                at += 1;
                continue;
            };
            let mut uses_register = false;
            let limit = (at + 64).min(bytes.len());
            let mut scan = at + load.length;
            while scan + 2 <= limit {
                if let Some(operand) = indirect_far_operand(&bytes[scan..])
                    && (operand.base == Some(load.register)
                        || operand.index == Some(load.register))
                {
                    uses_register = true;
                    break;
                }
                scan += 1;
            }
            if !uses_register {
                at += 1;
                continue;
            }
            if let Some((slot, _)) = resolve_static_slot(image, &slots, load.value) {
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
            }
            at += load.length;
        }
    }
    callbacks.sort_unstable();
    callbacks.dedup();
    callbacks
}

