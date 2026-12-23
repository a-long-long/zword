//! Resolution of static 16-bit NE far-pointer references.
//!
//! NE segments are linearized as `selector << 16 | offset`, while a 16-bit
//! instruction's memory operand names only the 16-bit offset. A static
//! `[disp16]` operand is matched to relocated far-pointer slots by trying each
//! mapped segment's 64 KiB window. Data segments are preferred over code
//! segments: a far-pointer table is ordinarily data, whereas an inline far
//! pointer in code is handled by the direct `9a`/`ea` transfer pass.

use std::collections::{BTreeMap, BTreeSet};

use crate::image::Image;
use crate::ne::NeRelocation;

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

/// The relocated far pointer addressed by a static 16-bit displacement.
pub(crate) fn resolve_static_slot<'a>(
    image: &Image,
    relocations: &'a BTreeMap<u64, NeRelocation>,
    disp16: u16,
) -> Option<(u64, &'a NeRelocation)> {
    static_slot_candidates(image, disp16)
        .into_iter()
        .find_map(|slot| relocations.get(&slot).map(|target| (slot, target)))
}

/// Decode a 16-bit indirect far transfer with an absolute `[disp16]` operand
/// (`FF /3` CALL m16:16, `FF /5` JMP m16:16), allowing segment prefixes.
/// Returns `(disp16, is_call)`.
pub(crate) fn indirect_far_disp16(bytes: &[u8]) -> Option<(u16, bool)> {
    let mut index = 0;
    while index < bytes.len()
        && matches!(
            bytes[index],
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0x67 | 0xf0 | 0xf2 | 0xf3
        )
    {
        index += 1;
    }
    let b = bytes.get(index..index + 4)?;
    if b[0] == 0xff && b[1] & 0xc7 == 0x06 {
        let is_call = b[1] & 0x38 == 0x18;
        let is_jmp = b[1] & 0x38 == 0x28;
        if is_call || is_jmp {
            return Some((u16::from_le_bytes([b[2], b[3]]), is_call));
        }
    }
    None
}

/// Relocated far-pointer slot addresses referenced by a static 16-bit
/// indirect far transfer in executable NE code. The scan is byte-aligned so
/// it cannot miss a prefixed encoding; a slot is only reported when a
/// relocation record actually patches it.
pub(crate) fn indirect_far_referenced_slots(image: &Image) -> BTreeSet<u64> {
    let Ok(Some(relocations)) = image.ne_relocation_index() else {
        return BTreeSet::new();
    };
    let mut slots = BTreeSet::new();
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
        for window in read.bytes.windows(4) {
            if let Some((disp16, _)) = indirect_far_disp16(window)
                && let Some((slot, _)) = resolve_static_slot(image, relocations, disp16)
            {
                slots.insert(slot);
            }
        }
    }
    slots
}
