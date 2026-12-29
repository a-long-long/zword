use std::collections::{BTreeMap, BTreeSet};

/// The warning of a Mach-O arm64 function whose cleanup landing pads are
/// decoded: the registers at a pad's entry are not modeled by the graph.
pub(crate) const MACHO_PAD_ENTRY_WARNING: &str =
    "Mach-O exception cleanup entry state is unmodeled";
/// The prefix of each warning of the pads' detached traversal.
pub(crate) const MACHO_DETACHED_WARNING_PREFIX: &str = "Mach-O exception cleanup: ";
/// The warning of a function whose table names caught types and whose
/// personality routine is none of [`supported_personality`]: no pad is read.
pub(crate) const MACHO_TYPED_TABLE_WARNING: &str =
    "Mach-O typed LSDA personality binding is unverified";
/// The warning of a function whose table has more than [`MAX_CLEANUP_ROWS`]
/// call sites: no pad is read.
pub(crate) const MACHO_LONG_TABLE_WARNING: &str =
    "Mach-O exception cleanup call-site limit reached";
use std::num::NonZeroU64;
use std::ops::Range;

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

use super::{
    AnalysisProfile, AnalysisStatus, Block, CodeSource, FunctionGraph, Image, InstructionSet,
    Limits, analyze_seeded, hex, noreturn_calls, push_warning,
};

pub(crate) const MAX_CLEANUP_ROWS: usize = 128;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionCallSite {
    pub protected_start: u64,
    pub protected_end: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub landing_pad: Option<u64>,
    /// One-based LSDA action offset. Omitted for implicit cleanup and PE rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<NonZeroU64>,
    pub file_offset: u64,
    pub bytes: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExceptionCleanupEvidence {
    /// Blocks before this index in a stored graph page are the ordinary CFG.
    pub ordinary_block_count: usize,
    pub code_end: u64,
    pub descriptor_file_offset: u64,
    pub descriptor_bytes: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsda_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lsda_file_offset: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macho_lsda_type_table: Option<MachoLsdaTypeTableEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_scope_table: Option<PeExceptionScopeEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go_recovery: Option<GoPanicRecoveryEvidence>,
    pub call_sites: Vec<ExceptionCallSite>,
    /// Whether the detached code traversal reached its known landing pads.
    /// The function's semantic status stays partial because unwind entry
    /// state is unknown.
    pub status: AnalysisStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub call_targets: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachoLsdaTypeTableEvidence {
    /// Original file offset of TTBase, from which type entries extend backward.
    pub base_file_offset: u64,
    /// The original header through the call-site table length ULEB.
    pub header_bytes: String,
    pub personality: MachoLsdaPersonalityEvidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MachoLsdaPersonalityEvidence {
    pub slot_address: u64,
    pub slot_file_offset: u64,
    /// Where the four bytes are that name the slot: an entry of the compact
    /// unwind index's personality array, or the pointer of a CIE.
    pub table_file_offset: u64,
    pub table_bytes: String,
    pub fixup_format: u16,
    pub fixup_import: u32,
    pub binding_file_offset: u64,
    pub symbol_file_offset: u64,
    pub name: String,
    pub name_file_offset: u64,
    pub library: String,
    pub library_file_offset: u64,
}

pub(crate) fn supported_personality(name: &str, library: &str) -> bool {
    matches!(
        (name, library),
        ("___objc_personality_v0", "/usr/lib/libobjc.A.dylib")
            | (
                "___gxx_personality_v0",
                "/usr/lib/libc++.1.dylib" | "/usr/lib/libc++abi.dylib"
            )
    )
}

fn personality_evidence(
    image: &Image,
    owner: &crate::macho_unwind::Owner,
) -> Option<MachoLsdaPersonalityEvidence> {
    use crate::macho_fixups::{FixupStatus, FixupTarget};

    let personality = owner.personality.as_ref()?;
    let fixups = image.macho_fixups()?;
    if fixups.status != FixupStatus::Complete {
        return None;
    }
    let fixup = fixups
        .at(personality.slot)
        .filter(|fixup| fixup.width == 8)?;
    let FixupTarget::Bind { import, addend: 0 } = fixup.target else {
        return None;
    };
    let binding = fixups
        .import(import)
        .filter(|binding| !binding.weak && binding.addend == 0)?;
    let slot = image.import_slots().get(&personality.slot)?;
    let (name, name_file_offset) = slot.name.as_ref()?;
    let (library, library_file_offset) = slot.library.as_ref()?;
    let library: &str = library;
    if !supported_personality(name, library)
        || binding.name.as_ref() != Some(name)
        || binding.library.as_deref() != Some(library)
    {
        return None;
    }
    Some(MachoLsdaPersonalityEvidence {
        slot_address: personality.slot,
        slot_file_offset: slot.slot_file_offset,
        table_file_offset: personality.file_offset,
        table_bytes: hex(&personality.bytes),
        fixup_format: fixup.format,
        fixup_import: import,
        binding_file_offset: slot.binding_file_offset,
        symbol_file_offset: slot.symbol_file_offset?,
        name: name.clone(),
        name_file_offset: *name_file_offset,
        library: library.to_owned(),
        library_file_offset: *library_file_offset,
    })
}

/// The original Go runtime entry and the decoded returning epilogue.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoPanicRecoveryEvidence {
    pub entry: u64,
    pub end: u64,
    pub entry_file_offset: u64,
    pub runtime_deferreturn: super::GoFunctionRow,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeExceptionScopeEvidence {
    pub kind: String,
    /// Windows handler-owned data following the x64 unwind handler RVA.
    pub language_data_address: u64,
    pub language_data_file_offset: u64,
    pub language_handler_address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler_slot_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub termination_callbacks: Vec<PeExceptionTermination>,
    pub witnesses: Vec<PeExceptionScopeWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fh4: Option<PeFh4Evidence>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeFh4Evidence {
    pub function_info_address: u64,
    pub unwind_actions: Vec<PeFh4UnwindAction>,
    pub catch_continuations: Vec<PeFh4Catch>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unsupported: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeFh4UnwindAction {
    pub callback_address: u64,
    pub record: PeExceptionScopeWitness,
    /// End of a separately decoded frameless cleanup fragment, if proven.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_end: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeFh4Catch {
    pub catch_function_address: u64,
    pub continuation_address: u64,
    pub protected_ranges: Vec<Range<u64>>,
    pub record: PeExceptionScopeWitness,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeExceptionScopeWitness {
    pub address: u64,
    pub file_offset: u64,
    pub bytes: String,
}

/// An unwind callback named by a C scope row, with its own entry state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeExceptionTermination {
    pub protected_start: u64,
    pub protected_end: u64,
    pub callback_address: u64,
    pub file_offset: u64,
    pub bytes: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExceptionCleanup {
    pub evidence: ExceptionCleanupEvidence,
    pub blocks: Vec<Block>,
}

struct CleanupSource<'a> {
    image: &'a Image,
    owner: Range<u64>,
    data_in_code: &'a [Range<u64>],
    ordinary: BTreeSet<u64>,
}

impl CodeSource for CleanupSource<'_> {
    fn is_executable_address(&self, address: u64) -> bool {
        self.owner.contains(&address)
            && !self.data_in_code.iter().any(|data| data.contains(&address))
            && self.image.is_executable_address(address)
    }

    fn read_code(&self, address: u64, max_len: usize) -> Result<Vec<u8>> {
        let end = self
            .data_in_code
            .iter()
            .find(|data| data.start > address)
            .map_or(self.owner.end, |data| data.start.min(self.owner.end));
        let available = end
            .checked_sub(address)
            .context("exception cleanup read is outside its owner")?;
        self.image
            .read_code(address, available.min(max_len as u64) as usize)
    }

    fn already_decoded(&self, address: u64) -> bool {
        self.ordinary.contains(&address)
    }
}

/// Decode the code a Mach-O arm64 function's LSDA names as landing pads and
/// keep it as detached blocks next to the ordinary graph, with the call-site
/// rows as evidence.
///
/// A row without an action is cleanup only. A row with an action names a
/// pad the personality also enters for a `catch` clause or an exception
/// specification filter. With `action_pads` (analyzer v32, sweep profiles
/// v93 and v94) both kinds seed the traversal, so the direct references made
/// from handler code are in the graph. Earlier analyzers decode cleanup-only
/// pads and leave the others as rows.
///
/// The detached bytes are observed, and the rows that lead to them are
/// observed metadata. Which pad an exception reaches, the landing registers
/// and the handler's effects are not modeled, so the function stays partial.
pub(super) fn append(
    image: &Image,
    graph: &mut FunctionGraph,
    profile: AnalysisProfile,
    typed: bool,
    action_pads: bool,
    order: crate::macho_unwind::RowOrder,
) {
    let cleanup = match image.macho_cleanup(graph.entry, typed, order) {
        Ok(Some(cleanup)) => cleanup,
        Ok(None) => return,
        Err(reason) => {
            unmodeled(
                graph,
                format!("Mach-O exception cleanup metadata: {reason}"),
            );
            return;
        }
    };
    let owner = cleanup.owner;
    let table = match &owner.status {
        Ok(table) if table.type_table_base.is_some() || table.rows.len() <= MAX_CLEANUP_ROWS => {
            table
        }
        Ok(_) => {
            unmodeled(graph, MACHO_LONG_TABLE_WARNING.to_owned());
            return;
        }
        Err(reason) => {
            unmodeled(
                graph,
                format!("Mach-O exception cleanup metadata: {reason}"),
            );
            return;
        }
    };
    let rows = &table.rows;
    let Some(lsda_file_offset) = owner.lsda_file_offset else {
        unmodeled(
            graph,
            "Mach-O exception cleanup table lacks an original file offset".to_owned(),
        );
        return;
    };
    let macho_lsda_type_table = if let Some(base_file_offset) = table.type_table_base {
        let Some(personality) = personality_evidence(image, owner) else {
            unmodeled(graph, MACHO_TYPED_TABLE_WARNING.to_owned());
            return;
        };
        Some(MachoLsdaTypeTableEvidence {
            base_file_offset,
            header_bytes: hex(&table.header),
            personality,
        })
    } else {
        None
    };
    let pads: BTreeSet<u64> = rows
        .iter()
        .filter(|row| row.action.is_none())
        .filter_map(|row| row.landing_pad)
        .collect();
    let has_unmodeled_actions = rows
        .iter()
        .any(|row| row.action.is_some() && row.landing_pad.is_some());
    if pads.is_empty() && !has_unmodeled_actions {
        return;
    }
    let has_cleanup_pads = !pads.is_empty();
    let pads: BTreeSet<u64> = if action_pads {
        rows.iter().filter_map(|row| row.landing_pad).collect()
    } else {
        pads
    };
    let source = CleanupSource {
        image,
        owner: owner.start..cleanup.code_end,
        data_in_code: cleanup.data_in_code,
        ordinary: graph
            .blocks
            .iter()
            .flat_map(|block| block.instructions.iter().map(|record| record.address))
            .collect(),
    };
    // Bounds and alignment are part of the proof for every row and pad. A
    // Mach-O arm64 instruction occupies all four bytes, including any
    // bytes a data-in-code table might exclude after its first byte.
    if rows.iter().any(|row| {
        row.protected_start < source.owner.start
            || row.protected_end > source.owner.end
            || !row.protected_start.is_multiple_of(4)
            || !row.protected_end.is_multiple_of(4)
            || row.landing_pad.is_some_and(|pad| {
                !pad.is_multiple_of(4)
                    || !source.owner.contains(&pad)
                    || pad.checked_add(4).is_none_or(|end| {
                        end > source.owner.end
                            || source
                                .data_in_code
                                .iter()
                                .any(|data| pad < data.end && data.start < end)
                    })
            })
    }) {
        unmodeled(
            graph,
            "Mach-O exception cleanup crosses its instruction range".to_owned(),
        );
        return;
    }

    let pending: Vec<u64> = pads.difference(&source.ordinary).copied().collect();
    let mut evidence = ExceptionCleanupEvidence {
        ordinary_block_count: graph.blocks.len(),
        code_end: cleanup.code_end,
        descriptor_file_offset: owner.descriptor_file_offset,
        descriptor_bytes: hex(&owner.descriptor_bytes),
        lsda_address: Some(owner.lsda_address),
        lsda_file_offset: Some(lsda_file_offset),
        macho_lsda_type_table,
        pe_scope_table: None,
        go_recovery: None,
        call_sites: rows
            .iter()
            .map(|row| ExceptionCallSite {
                protected_start: row.protected_start,
                protected_end: row.protected_end,
                landing_pad: row.landing_pad,
                action: row.action,
                file_offset: row.file_offset,
                bytes: hex(&row.bytes),
            })
            .collect(),
        status: AnalysisStatus::Complete,
        call_targets: Vec::new(),
    };
    if has_cleanup_pads {
        unmodeled(graph, MACHO_PAD_ENTRY_WARNING.to_owned());
    }

    let mut blocks = Vec::new();
    if let Some((&first, extra)) = pending.split_first() {
        let budget = Limits {
            max_instructions: graph
                .limits
                .max_instructions
                .saturating_sub(graph.instruction_count),
            max_blocks: graph.limits.max_blocks.saturating_sub(graph.blocks.len()),
        };
        if budget.max_instructions == 0 || budget.max_blocks < pending.len() {
            evidence.status = AnalysisStatus::Partial;
            push_warning(
                &mut graph.warnings,
                "Mach-O exception cleanup exceeds remaining graph limits".to_owned(),
            );
        } else {
            let decode = |stops: &BTreeMap<u64, String>| {
                analyze_seeded(
                    &source,
                    first,
                    extra,
                    budget,
                    InstructionSet::Aarch64,
                    &[],
                    stops,
                    None,
                    profile,
                )
            };
            match decode(&BTreeMap::new()) {
                Ok(initial) => {
                    let stops: BTreeMap<_, _> =
                        noreturn_calls(image, &initial, InstructionSet::Aarch64, 1)
                            .into_iter()
                            .collect();
                    let detached = if stops.is_empty() {
                        initial
                    } else {
                        decode(&stops).unwrap_or(initial)
                    };
                    evidence.status = detached.status;
                    evidence.call_targets = detached.call_targets;
                    if evidence.call_targets.len() > crate::store::MAX_CALL_TARGETS {
                        evidence.status = AnalysisStatus::Partial;
                        evidence
                            .call_targets
                            .truncate(crate::store::MAX_CALL_TARGETS);
                        push_warning(
                            &mut graph.warnings,
                            "Mach-O exception cleanup call targets exceed the metadata limit"
                                .to_owned(),
                        );
                    }
                    for warning in detached.warnings {
                        push_warning(
                            &mut graph.warnings,
                            format!("{MACHO_DETACHED_WARNING_PREFIX}{warning}"),
                        );
                    }
                    graph.instruction_count += detached.instruction_count;
                    blocks = detached.blocks;
                }
                Err(error) => {
                    evidence.status = AnalysisStatus::Partial;
                    push_warning(
                        &mut graph.warnings,
                        format!("Mach-O exception cleanup traversal failed: {error}"),
                    );
                }
            }
        }
    }
    if has_unmodeled_actions {
        // Without the action pads decoded, the detached blocks do not cover
        // every pad. With them, the evidence status is the traversal's; the
        // function is partial either way.
        if !action_pads {
            evidence.status = AnalysisStatus::Partial;
        }
        unmodeled(
            graph,
            "Mach-O exception catch and filter actions are unmodeled".to_owned(),
        );
    }
    graph.exception_cleanup = Some(Box::new(ExceptionCleanup { evidence, blocks }));
}

fn unmodeled(graph: &mut FunctionGraph, warning: String) {
    graph.status = AnalysisStatus::Partial;
    push_warning(&mut graph.warnings, warning);
}
