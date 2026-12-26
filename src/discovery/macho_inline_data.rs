//! Conflicts between raw Mach-O function-start rows and inline data use.

use std::{collections::BTreeMap, ops::Range};

use serde::{Deserialize, Serialize};

use crate::analysis::{DecodedInstruction, InstructionDecoder, InstructionSet};

use super::{AddressBits, CandidateEvidence, ExecutableRange, FunctionCandidate, Traversal};

mod jump;
mod literal;

pub(crate) const MAX_MACHO_INLINE_DATA_ENTRIES: usize = 512;
const MAX_SCAN_BYTES: usize = 64 * 1024 * 1024;
const MAX_DISPATCH_SLOT_CHECKS: usize = 128 * 1024;
const WORD_BYTES: usize = 4;
const WITNESS_WORDS: usize = literal::MAX_WINDOW_WORDS;
const LOOKAHEAD: usize = (WITNESS_WORDS - 1) * WORD_BYTES;
const CHUNK_BYTES: usize = 64 * 1024 - LOOKAHEAD;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MachoInlineDataKind {
    SignedRelativeDispatchSlot,
    FixedSizeLiteralRead,
}

/// An observed function-start record that discovery withheld as inferred
/// data. Original bytes and their file coordinates are kept as witnesses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachoInlineDataEntry {
    pub address: u64,
    pub entry_source_index: u32,
    pub entry_file_offset: u64,
    pub entry_bytes: [u8; WORD_BYTES],
    pub witness_address: u64,
    pub witness_source_index: u32,
    pub witness_file_offset: u64,
    pub witness_bytes: String,
    pub data_address: u64,
    pub data_bytes: u16,
    pub kind: MachoInlineDataKind,
}

#[derive(Default)]
pub(super) struct Screen {
    pub(super) entries: Vec<MachoInlineDataEntry>,
    pub(super) scanned_bytes: usize,
    pub(super) hit_scan_limit: bool,
    pub(super) hit_entry_limit: bool,
    pub(super) hit_slot_limit: bool,
    pub(super) read_failed: bool,
}

fn eligible(candidate: &FunctionCandidate) -> bool {
    candidate
        .evidence
        .contains(&CandidateEvidence::MachoFunctionStarts)
        && candidate.evidence.iter().all(|evidence| {
            matches!(
                evidence,
                CandidateEvidence::MachoFunctionStarts
                    // Mach-O's local N_SECT record can also name inline data.
                    | CandidateEvidence::MachoSymbol { external: false }
            )
        })
}

pub(super) fn screen(state: &Traversal<'_>, ranges: &[ExecutableRange], budget: usize) -> Screen {
    let mut result = Screen::default();
    if !state.candidates.values().any(eligible) {
        return result;
    }
    let budget = budget.min(MAX_SCAN_BYTES);
    let scan_bytes = ranges.iter().map(aligned_range).fold(0_u64, |total, span| {
        total.saturating_add(span.end.saturating_sub(span.start))
    });
    if scan_bytes > budget as u64 {
        result.hit_scan_limit = true;
        return result;
    }
    let mut slot_budget = MAX_DISPATCH_SLOT_CHECKS;
    let mut evidence = BTreeMap::new();
    let mut direct_targets = AddressBits::new(
        ranges.first().map_or(0, |range| range.start)..ranges.last().map_or(0, |range| range.end),
    );
    'ranges: for range in ranges {
        let Range {
            start: mut address,
            end,
        } = aligned_range(range);
        while address < end {
            let available = budget - result.scanned_bytes;
            let primary = (end - address)
                .min(CHUNK_BYTES as u64)
                .min(available as u64) as usize
                & !3;
            if primary == 0 {
                result.hit_scan_limit = true;
                break 'ranges;
            }
            let read = (end - address).min((primary + LOOKAHEAD) as u64) as usize;
            let Ok(mapped) = state.image.read_code_evidence(address, read) else {
                result.read_failed = true;
                break 'ranges;
            };
            if mapped.bytes.len() != read {
                result.read_failed = true;
                break 'ranges;
            }
            let bytes = mapped.bytes.as_slice();
            for offset in (0..primary).step_by(WORD_BYTES) {
                let pc = address + offset as u64;
                let word = word_at(bytes, offset);
                if let Some(target) = direct_target(word, pc)
                    && state.is_code_address(target)
                    && state.decoded.is_start(pc)
                {
                    direct_targets.insert(target);
                }
                // Start at a switch guard, address materialization, or a
                // PC-relative literal operation.
                if word & 0xffc0_001f != 0xf100_001f
                    && word & 0x1f00_0000 != 0x1000_0000
                    && word & 0x3b00_0000 != 0x1800_0000
                {
                    continue;
                }
                if !state.decoded.is_start(pc) {
                    continue;
                }
                let mut words = [0; WITNESS_WORDS];
                let length = ((bytes.len() - offset) / WORD_BYTES).min(words.len());
                for (index, word) in words[..length].iter_mut().enumerate() {
                    *word = word_at(bytes, offset + index * WORD_BYTES);
                }
                let Some(read) = read_witness(
                    state,
                    &words[..length],
                    pc,
                    &mut slot_budget,
                    &mut result.hit_slot_limit,
                ) else {
                    continue;
                };
                let Some(data_end) = read.address.checked_add(u64::from(read.bytes)) else {
                    continue;
                };
                if pc < data_end && read.address < pc + read.witness_bytes as u64 {
                    continue;
                }
                let Some(data_range) =
                    ranges.get(ranges.partition_point(|range| range.end <= read.address))
                else {
                    continue;
                };
                if read.address < data_range.start || data_end > data_range.end {
                    continue;
                }
                let candidates = state.candidates.range(read.address..data_end);
                if candidates.clone().next().is_none()
                    || candidates
                        .clone()
                        .any(|(_, candidate)| !eligible(candidate))
                {
                    continue;
                }
                let Ok(data) = state
                    .image
                    .read_code_evidence(read.address, usize::from(read.bytes))
                else {
                    continue;
                };
                if data.bytes.len() != usize::from(read.bytes) {
                    continue;
                }
                for (&entry, _) in candidates {
                    if evidence.contains_key(&entry) {
                        continue;
                    }
                    let first = (entry - read.address) as usize;
                    let Some(raw) = data.bytes.get(first..first + WORD_BYTES) else {
                        continue;
                    };
                    if evidence.len() == MAX_MACHO_INLINE_DATA_ENTRIES {
                        result.hit_entry_limit = true;
                        break;
                    }
                    evidence.insert(
                        entry,
                        MachoInlineDataEntry {
                            address: entry,
                            entry_source_index: data.source_index,
                            entry_file_offset: data.file_offset + first as u64,
                            entry_bytes: raw.try_into().expect("exact word"),
                            witness_address: pc,
                            witness_source_index: mapped.source_index,
                            witness_file_offset: mapped.file_offset + offset as u64,
                            witness_bytes: crate::im4m_der::hex(
                                &bytes[offset..offset + read.witness_bytes],
                            ),
                            data_address: read.address,
                            data_bytes: read.bytes,
                            kind: read.kind,
                        },
                    );
                }
            }
            result.scanned_bytes += primary;
            address += primary as u64;
        }
    }
    // An observed direct control-transfer target is conflicting code
    // evidence. Keep the function candidate in that case.
    if !result.hit_scan_limit && !result.read_failed {
        evidence.retain(|address, entry| {
            !direct_targets.contains(*address)
                && (entry.kind != MachoInlineDataKind::SignedRelativeDispatchSlot
                    || (1..8).all(|i| {
                        let interior = entry.witness_address + i * WORD_BYTES as u64;
                        !direct_targets.contains(interior)
                            && !state.candidates.contains_key(&interior)
                    }))
        });
        if !evidence.is_empty() {
            let unwind = match state
                .image
                .macho_unwind_starts_for_inline_data(state.macho_unwind_rows)
            {
                Ok(starts) => starts,
                Err(_) => {
                    result.read_failed = true;
                    return result;
                }
            };
            evidence.retain(|address, _| !unwind.contains(address));
            let (pointers, _) =
                crate::macho_fixups::code_pointers(state.image, state.limits.max_candidates);
            for pointer in pointers {
                evidence.remove(&pointer.target);
            }
            if let Ok(Some(metadata)) = crate::macho_meta_query::read_image(state.image) {
                for (address, _, _) in metadata.named_functions() {
                    evidence.remove(&address);
                }
            }
        }
        result.entries = evidence.into_values().collect();
    }
    result
}

fn aligned_range(range: &ExecutableRange) -> Range<u64> {
    (range.start.saturating_add(3) & !3)..(range.end & !3)
}

struct ReadWitness {
    address: u64,
    bytes: u16,
    witness_bytes: usize,
    kind: MachoInlineDataKind,
}

fn read_witness(
    state: &Traversal<'_>,
    words: &[u32],
    pc: u64,
    slot_budget: &mut usize,
    hit_slot_limit: &mut bool,
) -> Option<ReadWitness> {
    if let Some(prefix) = words.first_chunk::<8>()
        && let Some(table) = jump::guarded_dispatch(*prefix, pc)
        && (1..8).all(|index| state.decoded.is_start(pc + index * WORD_BYTES as u64))
        && state.candidates.get(&table.table).is_some_and(eligible)
    {
        let units = usize::from(table.entries);
        if units > *slot_budget {
            *hit_slot_limit = true;
            return None;
        }
        *slot_budget -= units;
        return table_slots_target_executable_words(state, table).then_some(ReadWitness {
            address: table.table,
            bytes: table.entries * WORD_BYTES as u16,
            witness_bytes: 8 * WORD_BYTES,
            kind: MachoInlineDataKind::SignedRelativeDispatchSlot,
        });
    }
    let literal = literal::literal_read(words, pc)?;
    if !state.decoded.is_start(pc + u64::from(literal.load_offset)) {
        return None;
    }
    Some(ReadWitness {
        address: literal.address,
        bytes: u16::from(literal.bytes),
        witness_bytes: usize::from(literal.load_offset) + WORD_BYTES,
        kind: MachoInlineDataKind::FixedSizeLiteralRead,
    })
}

fn table_slots_target_executable_words(
    state: &Traversal<'_>,
    table: jump::GuardedDispatch,
) -> bool {
    let width = usize::from(table.entries) * WORD_BYTES;
    let Some(end) = table.table.checked_add(width as u64) else {
        return false;
    };
    let Ok(bytes) = state.image.read_code(table.table, width) else {
        return false;
    };
    bytes.len() == width
        && bytes.chunks_exact(WORD_BYTES).all(|slot| {
            let displacement = i32::from_le_bytes(slot.try_into().expect("exact word"));
            table
                .relative_base
                .checked_add_signed(i64::from(displacement))
                .is_some_and(|target| {
                    target.is_multiple_of(WORD_BYTES as u64)
                        && !(table.table..end).contains(&target)
                        && state.is_code_address(target)
                        && (state.decoded.is_start(target)
                            || state
                                .image
                                .read_code(target, WORD_BYTES)
                                .is_ok_and(|bytes| {
                                    matches!(
                                        InstructionDecoder::new(
                                            InstructionSet::Aarch64,
                                            &bytes,
                                            target
                                        )
                                        .with_arm64e_x1(state.image.uses_arm64e_x1_decoder())
                                        .decode(),
                                        DecodedInstruction::Aarch64(Ok(_), WORD_BYTES)
                                            | DecodedInstruction::Aarch64Ext(_)
                                    )
                                }))
                })
        })
}

fn word_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(
        bytes[offset..offset + WORD_BYTES]
            .try_into()
            .expect("full word"),
    )
}

fn direct_target(word: u32, pc: u64) -> Option<u64> {
    let slot = if word & 0x7c00_0000 == 0x1400_0000 {
        // B and BL.
        ((word << 6) as i32) >> 6
    } else if word & 0xff00_0010 == 0x5400_0000 || word & 0x7e00_0000 == 0x3400_0000 {
        // B.cond, CBZ and CBNZ.
        ((word << 8) as i32) >> 13
    } else if word & 0x7e00_0000 == 0x3600_0000 {
        // TBZ and TBNZ.
        ((word << 13) as i32) >> 18
    } else {
        return None;
    };
    pc.checked_add_signed(i64::from(slot) * WORD_BYTES as i64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::CandidateConfidence;

    #[test]
    fn an_independent_call_or_external_symbol_keeps_the_start() {
        let mut candidate = FunctionCandidate {
            address: 0x1000,
            arm_mode: None,
            code_architecture: None,
            name: None,
            confidence: CandidateConfidence::RuntimeTable,
            evidence: vec![
                CandidateEvidence::MachoFunctionStarts,
                CandidateEvidence::MachoSymbol { external: false },
            ],
            extent: None,
        };
        assert!(eligible(&candidate));
        candidate.evidence[1] = CandidateEvidence::MachoSymbol { external: true };
        assert!(!eligible(&candidate));
        candidate.evidence[1] = CandidateEvidence::DirectCall { source: 0xf00 };
        assert!(!eligible(&candidate));
    }

    #[test]
    fn branch_conflicts_take_their_target_from_the_original_word() {
        for word in [
            0x17ff_ffff,
            0x97ff_ffff,
            0x54ff_ffe0,
            0xb5ff_ffe3,
            0x36ff_ffe4,
        ] {
            assert_eq!(direct_target(word, 0x4000), Some(0x3ffc), "{word:#x}");
            assert_eq!(direct_target(word, 0), None);
        }
        assert_eq!(direct_target(0xd61f_0020, 0x4000), None);
    }
}
