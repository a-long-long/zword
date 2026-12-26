//! File-backed Windows exception continuations are reachable with a different
//! entry state. Keep their blocks detached from the ordinary function CFG.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

use crate::image::PeUnwindRule;

use anyhow::{Context, Result};
use iced_x86::{
    Code, Decoder, DecoderOptions, FlowControl, InstructionInfoFactory, Mnemonic, OpAccess, OpKind,
    Register,
};

use super::{
    AnalysisProfile, AnalysisStatus, CodeSource, ExceptionCallSite, ExceptionCleanup,
    ExceptionCleanupEvidence, FunctionGraph, Image, InstructionSet, Limits,
    PeExceptionScopeEvidence, PeExceptionScopeWitness, PeExceptionTermination, PeFh4Catch,
    PeFh4Evidence, PeFh4UnwindAction, analyze_seeded, annotate_pe_imports, hex, noreturn_calls,
    push_warning,
};

struct ExceptionSource<'a> {
    image: &'a Image,
    owner: Range<u64>,
    ordinary: BTreeMap<u64, u64>,
}

impl CodeSource for ExceptionSource<'_> {
    fn is_executable_address(&self, address: u64) -> bool {
        self.owner.contains(&address)
            && !self
                .ordinary
                .range(..address)
                .next_back()
                .is_some_and(|(_, end)| address < *end)
            && self.image.is_executable_address(address)
    }

    fn read_code(&self, address: u64, max_len: usize) -> Result<Vec<u8>> {
        let end = self.decode_window_end(address).unwrap_or(self.owner.end);
        let available = end
            .checked_sub(address)
            .context("exception read leaves its owner")?;
        self.image
            .read_code(address, available.min(max_len as u64) as usize)
    }

    fn already_decoded(&self, address: u64) -> bool {
        self.ordinary.contains_key(&address)
    }

    fn decode_window_end(&self, address: u64) -> Option<u64> {
        Some(
            self.ordinary
                .range(address..)
                .next()
                .map_or(self.owner.end, |(&start, _)| start.min(self.owner.end)),
        )
    }

    fn windows_system_services(&self) -> bool {
        true
    }
}

pub(super) fn append(
    image: &Image,
    graph: &mut FunctionGraph,
    profile: AnalysisProfile,
    verified_local_handlers: bool,
    allow_fh4: bool,
) {
    let table = match image.pe_x64_exception_scopes(graph.entry, verified_local_handlers, allow_fh4)
    {
        Ok(Some(table)) => table,
        Ok(_) => return,
        Err(reason) => {
            graph.status = AnalysisStatus::Partial;
            push_warning(
                &mut graph.warnings,
                format!("Windows exception metadata: {reason}"),
            );
            return;
        }
    };

    let mut evidence = ExceptionCleanupEvidence {
        ordinary_block_count: graph.blocks.len(),
        code_end: table.code_end,
        descriptor_file_offset: table.runtime_file_offset,
        descriptor_bytes: hex(&table.runtime_bytes),
        lsda_address: None,
        lsda_file_offset: None,
        macho_lsda_type_table: None,
        go_recovery: None,
        pe_scope_table: Some(PeExceptionScopeEvidence {
            kind: table.kind.as_str().to_owned(),
            language_data_address: table.scope_table_address,
            language_data_file_offset: table.scope_table_file_offset,
            language_handler_address: table.language_handler,
            handler_slot_address: table.handler_slot,
            termination_callbacks: table
                .terminations
                .iter()
                .map(|row| PeExceptionTermination {
                    protected_start: row.protected_start,
                    protected_end: row.protected_end,
                    callback_address: row.target,
                    file_offset: row.file_offset,
                    bytes: hex(&row.bytes),
                })
                .collect(),
            fh4: table.fh4.as_ref().map(|fh4| {
                let record = |piece: &crate::image::PeScopeByteEvidence| PeExceptionScopeWitness {
                    address: piece.address,
                    file_offset: piece.file_offset,
                    bytes: hex(&piece.bytes),
                };
                PeFh4Evidence {
                    function_info_address: fh4.function_info_address,
                    unwind_actions: fh4
                        .unwind_actions
                        .iter()
                        .map(|action| PeFh4UnwindAction {
                            callback_address: action.target,
                            record: record(&action.evidence),
                            body_end: None,
                        })
                        .collect(),
                    catch_continuations: fh4
                        .catch_continuations
                        .iter()
                        .map(|catch| PeFh4Catch {
                            catch_function_address: catch.catch_function,
                            continuation_address: catch.target,
                            protected_ranges: catch.protected_ranges.clone(),
                            record: record(&catch.evidence),
                        })
                        .collect(),
                    unsupported: fh4
                        .partial
                        .iter()
                        .map(|message| (*message).to_owned())
                        .collect(),
                }
            }),
            witnesses: table
                .witnesses
                .iter()
                .map(|witness| PeExceptionScopeWitness {
                    address: witness.address,
                    file_offset: witness.file_offset,
                    bytes: hex(&witness.bytes),
                })
                .collect(),
        }),
        call_sites: table
            .targets
            .iter()
            .map(|row| ExceptionCallSite {
                protected_start: row.protected_start,
                protected_end: row.protected_end,
                landing_pad: Some(row.target),
                action: None,
                file_offset: row.file_offset,
                bytes: hex(&row.bytes),
            })
            .collect(),
        status: AnalysisStatus::Complete,
        call_targets: Vec::new(),
    };
    if !table.terminations.is_empty() {
        graph.status = AnalysisStatus::Partial;
        evidence.status = AnalysisStatus::Partial;
        push_warning(
            &mut graph.warnings,
            "Windows exception termination callback entry state is unmodeled".to_owned(),
        );
    }
    if let Some(fh4) = &table.fh4 {
        graph.status = AnalysisStatus::Partial;
        evidence.status = AnalysisStatus::Partial;
        push_warning(
            &mut graph.warnings,
            "Windows FH4 exception entry state is unmodeled".to_owned(),
        );
        for reason in &fh4.partial {
            push_warning(
                &mut graph.warnings,
                format!("Windows FH4 metadata: {reason}"),
            );
        }
    }
    if table.targets.is_empty() && table.fh4.is_none() {
        // The handler's proven disposition does not add an entry to the
        // owner. Preserve the ordinary traversal's completeness.
        graph.exception_cleanup = Some(Box::new(ExceptionCleanup {
            evidence,
            blocks: Vec::new(),
        }));
        return;
    }

    let source = ExceptionSource {
        image,
        owner: graph.entry..table.code_end,
        ordinary: graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .map(|record| {
                (
                    record.address,
                    record.address.saturating_add(u64::from(record.size)),
                )
            })
            .collect(),
    };
    let pending: Vec<u64> = table
        .targets
        .iter()
        .map(|row| row.target)
        .chain(
            table
                .fh4
                .iter()
                .flat_map(|fh4| fh4.catch_continuations.iter().map(|row| row.target)),
        )
        .filter(|target| !source.already_decoded(*target))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    graph.status = AnalysisStatus::Partial;
    if !table.targets.is_empty()
        || table
            .fh4
            .as_ref()
            .is_some_and(|fh4| !fh4.catch_continuations.is_empty())
    {
        push_warning(&mut graph.warnings, CONTINUATION_ENTRY_WARNING.to_owned());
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
                "Windows exception continuation exceeds remaining graph limits".to_owned(),
            );
        } else {
            let decode = |stops: &BTreeMap<u64, String>| {
                analyze_seeded(
                    &source,
                    first,
                    extra,
                    budget,
                    InstructionSet::X86,
                    &[],
                    stops,
                    None,
                    profile,
                )
            };
            match decode(&BTreeMap::new()) {
                Ok(initial) => {
                    let stops = noreturn_calls(image, &initial, InstructionSet::X86, 1)
                        .into_iter()
                        .collect::<BTreeMap<_, _>>();
                    let mut detached = if stops.is_empty() {
                        initial
                    } else {
                        decode(&stops).unwrap_or(initial)
                    };
                    annotate_pe_imports(image, &mut detached, InstructionSet::X86);
                    if detached.status == AnalysisStatus::Partial {
                        evidence.status = AnalysisStatus::Partial;
                    }
                    evidence.call_targets = detached.call_targets;
                    if evidence.call_targets.len() > crate::store::MAX_CALL_TARGETS {
                        evidence.status = AnalysisStatus::Partial;
                        evidence
                            .call_targets
                            .truncate(crate::store::MAX_CALL_TARGETS);
                    }
                    for warning in detached.warnings {
                        push_warning(
                            &mut graph.warnings,
                            format!("{DETACHED_WARNING_PREFIX}{warning}"),
                        );
                    }
                    graph.instruction_count += detached.instruction_count;
                    blocks = detached.blocks;
                }
                Err(error) => {
                    evidence.status = AnalysisStatus::Partial;
                    push_warning(
                        &mut graph.warnings,
                        format!("Windows exception continuation traversal failed: {error}"),
                    );
                }
            }
        }
    }
    if let Some(fh4) = evidence
        .pe_scope_table
        .as_mut()
        .and_then(|scope| scope.fh4.as_mut())
    {
        append_fh4_actions(image, graph, profile, &mut blocks, fh4);
    }
    graph.exception_cleanup = Some(Box::new(ExceptionCleanup { evidence, blocks }));
}

/// The graph warning of a function with a continuation inside it that only
/// an exception reaches (a catch continuation, an `__except` body). The
/// graph analysis does not model the state such a continuation is entered
/// with; `decompile::pe_catch` renders each one as a routine of its own.
pub(crate) const CONTINUATION_ENTRY_WARNING: &str =
    "Windows exception continuation entry state is unmodeled";

/// Starts a warning of the detached traversal of those continuations: the
/// rest is the warning the traversal gave.
pub(crate) const DETACHED_WARNING_PREFIX: &str = "Windows exception continuation: ";

/// Whether `AnalysisProfile::Current` reads PE x64 language handlers by
/// kind ([`append_by_kind`]) or with the earlier reader ([`append`]).
///
/// Sweep v92 first used this reader and keeps its graph analyzer v31. The
/// prior v91 and v98 profiles keep the earlier reader.
pub(crate) const HANDLER_KINDS_IN_CURRENT: bool = true;

/// Starts the graph warning that says what a function's language handler is
/// and what that identification rests on. It is evidence about the handler,
/// not a gap in the function, and a complete function carries it too.
pub(crate) const HANDLER_PROVENANCE_PREFIX: &str = "Windows language handler provenance: ";

/// Around the address and the proof in the provenance warning of a catch
/// funclet that throws the exception again.
const CATCH_FUNCLET: &str = "FH4 catch funclet at 0x";
const RETHROWS: &str = " rethrows through ";

/// The catch funclets of the function that never come back into it, because
/// they throw the exception again: the first of each proof and how many there
/// are ([`append_by_kind`]).
pub(crate) fn rethrowing_catches(graph: &FunctionGraph) -> Vec<(u64, usize)> {
    let of = |warning: &String| {
        let text = warning.strip_prefix(HANDLER_PROVENANCE_PREFIX)?;
        let (address, proof) = text.strip_prefix(CATCH_FUNCLET)?.split_once(RETHROWS)?;
        let (_, count) = proof.rsplit_once(" (")?;
        let (count, _) = count.split_once(' ')?;
        Some((u64::from_str_radix(address, 16).ok()?, count.parse().ok()?))
    };
    graph.warnings.iter().filter_map(of).collect()
}

/// The store keeps a warning of at most 512 bytes and refuses a graph that
/// has a longer one.
const MAX_WARNING_BYTES: usize = 512;

fn bounded(mut text: String) -> String {
    if text.len() > MAX_WARNING_BYTES {
        let mut end = MAX_WARNING_BYTES - 6;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push_str(" [...]");
    }
    text
}

/// Exception evidence read by handler kind (sweep profile v92 onward).
///
/// What the handler metadata can add to a function is of two sorts, and
/// only one of them leaves the function's own graph incomplete:
///
/// * a continuation inside the owner (a C `__except` body, a catch
///   continuation): code of this function that only an exception reaches,
///   with an entry state nothing here models. The blocks are decoded
///   detached and the graph is partial;
/// * a callback outside the owner (a `__finally` or cleanup funclet, a catch
///   funclet, a destructor): another routine the runtime calls. It is
///   recorded with its original record bytes. The graph stays as the
///   ordinary traversal left it when every funclet is accounted for: it
///   starts an unwind row of its own, so it is a function in its own right,
///   or it is a frameless veneer decoded here to its final jump or return.
///
/// A handler that is not identified, unwind information or data that does
/// not decode, a callback that is not accounted for or lies inside the
/// owner, and a catch whose continuation is not decoded each leave the graph
/// partial with a warning that says which and names the address.
///
/// Every function a handler covers also gets one warning that starts with
/// [`HANDLER_PROVENANCE_PREFIX`]: what the handler is and whether that rests
/// on an import or export record (observed metadata), on checks of its code,
/// or on an assumption.
pub(super) fn append_by_kind(
    image: &Image,
    graph: &mut FunctionGraph,
    profile: AnalysisProfile,
    prove_rethrows: bool,
    unwind_in_code: PeUnwindRule,
) {
    use crate::image::PeOwnerEvidence;
    let table =
        match image.pe_x64_exception_scopes_by_kind(graph.entry, prove_rethrows, unwind_in_code) {
            Ok(PeOwnerEvidence::Absent) => return,
            Ok(PeOwnerEvidence::Note(note)) => {
                push_warning(
                    &mut graph.warnings,
                    bounded(format!("{HANDLER_PROVENANCE_PREFIX}{note}")),
                );
                return;
            }
            Ok(PeOwnerEvidence::Table { table, provenance }) => {
                push_warning(
                    &mut graph.warnings,
                    bounded(format!("{HANDLER_PROVENANCE_PREFIX}{provenance}")),
                );
                table
            }
            Err(reason) => {
                graph.status = AnalysisStatus::Partial;
                push_warning(
                    &mut graph.warnings,
                    bounded(format!("Windows exception metadata: {reason}")),
                );
                return;
            }
        };
    if let Some(fh4) = table.fh4.as_ref() {
        let imported = fh4.rethrow_catches.len() - fh4.static_rethrow_catches.len();
        if let Some(first) = fh4
            .rethrow_catches
            .iter()
            .find(|address| !fh4.static_rethrow_catches.contains(address))
        {
            push_warning(
                &mut graph.warnings,
                format!(
                    "{HANDLER_PROVENANCE_PREFIX}{CATCH_FUNCLET}{first:x}{RETHROWS}_CxxThrowException with both arguments null and has no normal continuation ({imported} proved catch funclets)"
                ),
            );
        }
        if let Some(first) = fh4.static_rethrow_catches.first() {
            push_warning(
                &mut graph.warnings,
                format!(
                    "{HANDLER_PROVENANCE_PREFIX}{CATCH_FUNCLET}{first:x}{RETHROWS}a local CRT routine and KERNEL32!RaiseException with a noncontinuable C++ exception record and has no normal continuation ({} proved catch funclets)",
                    fh4.static_rethrow_catches.len()
                ),
            );
        }
    }
    let record = |piece: &crate::image::PeScopeByteEvidence| PeExceptionScopeWitness {
        address: piece.address,
        file_offset: piece.file_offset,
        bytes: hex(&piece.bytes),
    };
    let mut evidence = ExceptionCleanupEvidence {
        ordinary_block_count: graph.blocks.len(),
        code_end: table.code_end,
        descriptor_file_offset: table.runtime_file_offset,
        descriptor_bytes: hex(&table.runtime_bytes),
        lsda_address: None,
        lsda_file_offset: None,
        macho_lsda_type_table: None,
        go_recovery: None,
        pe_scope_table: Some(PeExceptionScopeEvidence {
            kind: table.kind.as_str().to_owned(),
            language_data_address: table.scope_table_address,
            language_data_file_offset: table.scope_table_file_offset,
            language_handler_address: table.language_handler,
            handler_slot_address: table.handler_slot,
            termination_callbacks: table
                .terminations
                .iter()
                .map(|row| PeExceptionTermination {
                    protected_start: row.protected_start,
                    protected_end: row.protected_end,
                    callback_address: row.target,
                    file_offset: row.file_offset,
                    bytes: hex(&row.bytes),
                })
                .collect(),
            fh4: table.fh4.as_ref().map(|fh4| PeFh4Evidence {
                function_info_address: fh4.function_info_address,
                unwind_actions: fh4
                    .unwind_actions
                    .iter()
                    .map(|action| PeFh4UnwindAction {
                        callback_address: action.target,
                        record: record(&action.evidence),
                        body_end: None,
                    })
                    .collect(),
                catch_continuations: fh4
                    .catch_continuations
                    .iter()
                    .map(|catch| PeFh4Catch {
                        catch_function_address: catch.catch_function,
                        continuation_address: catch.target,
                        protected_ranges: catch.protected_ranges.clone(),
                        record: record(&catch.evidence),
                    })
                    .collect(),
                unsupported: fh4
                    .partial
                    .iter()
                    .map(|message| (*message).to_owned())
                    .collect(),
            }),
            // A named handler's witnesses are its thunk or entry bytes, its
            // import slot, and the name and library strings of the import or
            // export record. An FH3 owner's are its FuncInfo, unwind map
            // rows and HandlerType rows.
            witnesses: table.witnesses.iter().map(record).collect(),
        }),
        call_sites: table
            .targets
            .iter()
            .map(|row| ExceptionCallSite {
                protected_start: row.protected_start,
                protected_end: row.protected_end,
                landing_pad: Some(row.target),
                action: None,
                file_offset: row.file_offset,
                bytes: hex(&row.bytes),
            })
            .collect(),
        status: AnalysisStatus::Complete,
        call_targets: Vec::new(),
    };

    // Continuations inside the owner.
    let mut blocks = Vec::new();
    let continuations: BTreeSet<u64> = table
        .targets
        .iter()
        .map(|row| row.target)
        .chain(
            table
                .fh4
                .iter()
                .flat_map(|fh4| fh4.catch_continuations.iter().map(|row| row.target)),
        )
        .collect();
    if !continuations.is_empty() {
        graph.status = AnalysisStatus::Partial;
        push_warning(&mut graph.warnings, CONTINUATION_ENTRY_WARNING.to_owned());
        let source = ExceptionSource {
            image,
            owner: graph.entry..table.code_end,
            ordinary: graph
                .blocks
                .iter()
                .flat_map(|block| &block.instructions)
                .map(|record| {
                    (
                        record.address,
                        record.address.saturating_add(u64::from(record.size)),
                    )
                })
                .collect(),
        };
        let pending: Vec<u64> = continuations
            .into_iter()
            .filter(|target| !source.already_decoded(*target))
            .collect();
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
                    "Windows exception continuation exceeds remaining graph limits".to_owned(),
                );
            } else {
                let decode = |stops: &BTreeMap<u64, String>| {
                    analyze_seeded(
                        &source,
                        first,
                        extra,
                        budget,
                        InstructionSet::X86,
                        &[],
                        stops,
                        None,
                        profile,
                    )
                };
                match decode(&BTreeMap::new()) {
                    Ok(initial) => {
                        let stops = noreturn_calls(image, &initial, InstructionSet::X86, 1)
                            .into_iter()
                            .collect::<BTreeMap<_, _>>();
                        let mut detached = if stops.is_empty() {
                            initial
                        } else {
                            decode(&stops).unwrap_or(initial)
                        };
                        annotate_pe_imports(image, &mut detached, InstructionSet::X86);
                        if detached.status == AnalysisStatus::Partial {
                            evidence.status = AnalysisStatus::Partial;
                        }
                        evidence.call_targets = detached.call_targets;
                        if evidence.call_targets.len() > crate::store::MAX_CALL_TARGETS {
                            evidence.status = AnalysisStatus::Partial;
                            evidence
                                .call_targets
                                .truncate(crate::store::MAX_CALL_TARGETS);
                        }
                        for warning in detached.warnings {
                            push_warning(
                                &mut graph.warnings,
                                format!("{DETACHED_WARNING_PREFIX}{warning}"),
                            );
                        }
                        graph.instruction_count += detached.instruction_count;
                        blocks = detached.blocks;
                    }
                    Err(error) => {
                        evidence.status = AnalysisStatus::Partial;
                        push_warning(
                            &mut graph.warnings,
                            format!("Windows exception continuation traversal failed: {error}"),
                        );
                    }
                }
            }
        }
    }

    // Metadata the reader could not decode completely.
    if let Some(fh4) = &table.fh4 {
        // The evidence status is about the exception paths, not about the
        // function: the funclets an FH4 record names are functions of their
        // own and nothing here traverses them, so the record is partial even
        // when the function's ordinary traversal, `graph.status`, is
        // complete. `store.rs` accepts an FH4 record with no other status.
        evidence.status = AnalysisStatus::Partial;
        for reason in &fh4.partial {
            graph.status = AnalysisStatus::Partial;
            push_warning(
                &mut graph.warnings,
                format!("Windows FH4 metadata: {reason}"),
            );
        }
    }
    if table
        .fh3
        .as_ref()
        .is_some_and(|fh3| !fh3.continuations_decoded && !fh3.catch_functions.is_empty())
    {
        graph.status = AnalysisStatus::Partial;
        push_warning(
            &mut graph.warnings,
            "Windows FH3 catch continuations are not decoded".to_owned(),
        );
    }

    // Callbacks outside the owner. A funclet with an unwind row of its own is
    // a separate function. One without may be a frameless veneer, or the
    // thunk of an imported routine (`__std_terminate` at a noexcept boundary).
    let separate = |address: u64| {
        image
            .pe_x64_unwind_row_end(address, unwind_in_code)
            .is_some()
    };
    let imported = |address: u64| {
        let Ok(thunk) = image.read_code(address, 6) else {
            return false;
        };
        let &[0xff, 0x25, a, b, c, d] = thunk.as_slice() else {
            return false;
        };
        let slot = address
            .wrapping_add(6)
            .wrapping_add_signed(i64::from(i32::from_le_bytes([a, b, c, d])));
        image
            .pe_import_index()
            .ok()
            .flatten()
            .is_some_and(|imports| {
                imports
                    .get(&slot)
                    .is_some_and(|import| import.slot_address == slot && import.name.is_some())
            })
    };
    // A callback whose address lies in the owner's own range, or in a
    // fragment chained to the owner, is not another routine: it is code of
    // this function that only an exception reaches. The owner's own entry
    // is the exception: a callback there is a call of this function. An FH3
    // funclet has that, because it carries its parent's FuncInfo, which
    // names the funclet itself.
    let owner = graph.entry..table.code_end;
    let mut within = BTreeSet::new();
    let mut outside = |address: u64| {
        let inside = address != graph.entry
            && (owner.contains(&address)
                || image.pe_x64_handler_owner(address, unwind_in_code) == Some(graph.entry));
        if inside {
            within.insert(address);
        }
        !inside
    };
    let mut veneers = BTreeSet::new();
    let mut unaccounted = BTreeSet::new();
    for row in &table.terminations {
        if outside(row.target) && !separate(row.target) {
            unaccounted.insert(row.target);
        }
    }
    if let Some(fh4) = &table.fh4 {
        for action in &fh4.unwind_actions {
            // An object destructor outside the owner is an ordinary callee.
            if outside(action.target)
                && !action.object_destructor
                && !separate(action.target)
                && !imported(action.target)
            {
                veneers.insert(action.target);
            }
        }
        for &catch in &fh4.catch_functions {
            if outside(catch) && !separate(catch) {
                unaccounted.insert(catch);
            }
        }
    }
    if let Some(fh3) = &table.fh3 {
        for &action in &fh3.unwind_actions {
            if outside(action) && !separate(action) && !imported(action) {
                veneers.insert(action);
            }
        }
        for &catch in &fh3.catch_functions {
            if outside(catch) && !separate(catch) {
                unaccounted.insert(catch);
            }
        }
    }
    if let Some(first) = within.first() {
        graph.status = AnalysisStatus::Partial;
        push_warning(
            &mut graph.warnings,
            format!(
                "Windows exception callback at 0x{first:x} lies inside its owner 0x{:x}..0x{:x} or a fragment chained to it: it is code of this function that only an exception reaches ({} such callbacks)",
                owner.start,
                owner.end,
                within.len()
            ),
        );
    }
    let proved = decode_veneers(
        image,
        graph,
        profile,
        &mut blocks,
        &veneers,
        &owner,
        unwind_in_code,
    );
    unaccounted.extend(
        veneers
            .iter()
            .filter(|veneer| !proved.contains_key(veneer))
            .copied(),
    );
    if let Some(fh4) = evidence
        .pe_scope_table
        .as_mut()
        .and_then(|scope| scope.fh4.as_mut())
    {
        for action in &mut fh4.unwind_actions {
            action.body_end = proved.get(&action.callback_address).copied();
        }
    }
    if let Some(first) = unaccounted.first() {
        graph.status = AnalysisStatus::Partial;
        push_warning(
            &mut graph.warnings,
            format!(
                "Windows exception callback at 0x{first:x} has no unwind row of its own and is not a decoded frameless veneer ({} such callbacks)",
                unaccounted.len()
            ),
        );
    }
    blocks.sort_by_key(|block| block.start);
    graph.exception_cleanup = Some(Box::new(ExceptionCleanup { evidence, blocks }));
}

/// Decode the frameless cleanup veneers among `entries` into detached blocks
/// and return the proven end of each.
fn decode_veneers(
    image: &Image,
    graph: &mut FunctionGraph,
    profile: AnalysisProfile,
    blocks: &mut Vec<super::Block>,
    entries: &BTreeSet<u64>,
    owner: &Range<u64>,
    unwind_in_code: PeUnwindRule,
) -> BTreeMap<u64, u64> {
    let mut occupied: BTreeMap<u64, u64> = graph
        .blocks
        .iter()
        .chain(&*blocks)
        .flat_map(|block| &block.instructions)
        .map(|row| (row.address, row.address.saturating_add(u64::from(row.size))))
        .collect();
    let mut proved = BTreeMap::new();
    for &entry in entries {
        if graph.blocks.len() + blocks.len() >= graph.limits.max_blocks {
            break;
        }
        let max_instructions = graph
            .limits
            .max_instructions
            .saturating_sub(graph.instruction_count);
        let next = entries
            .range((std::ops::Bound::Excluded(entry), std::ops::Bound::Unbounded))
            .next()
            .copied();
        let Some((extent, tail, expected_count)) = fh4_leaf(
            image,
            entry,
            next,
            max_instructions,
            Some((owner, unwind_in_code)),
        ) else {
            continue;
        };
        if occupied
            .range(..extent.end)
            .next_back()
            .is_some_and(|(_, end)| *end > entry)
        {
            continue;
        }
        let source = ExceptionSource {
            image,
            owner: extent.clone(),
            ordinary: BTreeMap::new(),
        };
        let Ok(detached) = analyze_seeded(
            &source,
            entry,
            &[],
            Limits {
                max_instructions,
                max_blocks: 1,
            },
            InstructionSet::X86,
            &[],
            &tail,
            None,
            profile,
        ) else {
            continue;
        };
        if detached.status != AnalysisStatus::Complete
            || detached.instruction_count != expected_count
            || detached.blocks.len() != 1
            || detached.blocks[0]
                .instructions
                .last()
                .is_none_or(|row| row.address.checked_add(u64::from(row.size)) != Some(extent.end))
        {
            continue;
        }
        graph.instruction_count += detached.instruction_count;
        for row in &detached.blocks[0].instructions {
            occupied.insert(row.address, row.address + u64::from(row.size));
        }
        blocks.extend(detached.blocks);
        proved.insert(entry, extent.end);
    }
    proved
}

/// Decode only the frame-relative cleanup veneers for which the entire body
/// has an original-byte terminal instruction. The metadata supplies the
/// entry and its exception-only meaning. This path supplies the extent.
///
/// With `owner` (the by-kind reader) it also takes a veneer whose first
/// instruction does not load RCX from the frame in RDX (`lea rcx,[rip+x];
/// jmp f` for a static object, or a bare `jmp f`), and the SUB, INC and DEC
/// that adjust such a pointer. The body is still at most eight straight-line
/// instructions that leave RSP alone and end in a return or a jump away,
/// and the jump must not lead back into `owner`: a veneer that jumps into
/// the function it cleans up for is a continuation, not a callback.
fn fh4_leaf(
    image: &Image,
    entry: u64,
    next_action: Option<u64>,
    max_instructions: usize,
    owner: Option<(&Range<u64>, PeUnwindRule)>,
) -> Option<(Range<u64>, BTreeMap<u64, String>, usize)> {
    const MAX_LEAF_INSTRUCTIONS: usize = 8;
    let any_operand = owner.is_some();
    let mut position = entry;
    let mut info = InstructionInfoFactory::new();
    for index in 0..max_instructions.min(MAX_LEAF_INSTRUCTIONS) {
        let bytes = image.read_code(position, 15).ok()?;
        let mut decoder = Decoder::with_ip(64, &bytes, position, DecoderOptions::NONE);
        let insn = decoder.decode();
        if insn.is_invalid()
            || insn.segment_prefix() != Register::None
            || next_action.is_some_and(|next| next < insn.next_ip())
        {
            return None;
        }
        if index == 0
            && !any_operand
            && !(matches!(insn.code(), Code::Mov_r64_rm64 | Code::Lea_r64_m)
                && insn.op0_kind() == OpKind::Register
                && insn.op0_register() == Register::RCX
                && insn.op1_kind() == OpKind::Memory
                && insn.memory_base() == Register::RDX)
        {
            return None;
        }
        let tail = match insn.flow_control() {
            FlowControl::Return if insn.code() == Code::Retnq => Some(BTreeMap::new()),
            FlowControl::UnconditionalBranch
                if matches!(insn.code(), Code::Jmp_rel8_64 | Code::Jmp_rel32_64) =>
            {
                let target = insn.near_branch_target();
                if (entry..insn.next_ip()).contains(&target)
                    || !image.is_executable_address(target)
                    || owner.is_some_and(|(owner, unwind_in_code)| {
                        owner.contains(&target)
                            || image.pe_x64_handler_owner(target, unwind_in_code)
                                == Some(owner.start)
                    })
                {
                    return None;
                }
                Some(BTreeMap::from([(
                    position,
                    format!("tail jump: FH4 cleanup at 0x{position:x} transfers to 0x{target:x}"),
                )]))
            }
            FlowControl::Next
                if (matches!(
                    insn.mnemonic(),
                    Mnemonic::Mov | Mnemonic::Lea | Mnemonic::Add | Mnemonic::Xor
                ) || (any_operand
                    && matches!(
                        insn.mnemonic(),
                        Mnemonic::Sub | Mnemonic::Inc | Mnemonic::Dec
                    )))
                    && info.info(&insn).used_registers().iter().all(|reg| {
                        // Older funclets first store RCX and RDX into their
                        // home slots: RSP may address memory there, and is
                        // still never written.
                        reg.register().full_register() != Register::RSP
                            || (any_operand && reg.access() == OpAccess::Read)
                    }) =>
            {
                None
            }
            _ => return None,
        };
        position = insn.next_ip();
        if let Some(tail) = tail {
            let extent = entry..position;
            // The plain reader has no rule: its rows are those of every
            // profile before directories of any size were read.
            let rule = owner.map_or(PeUnwindRule::from(false), |(_, rule)| rule);
            if image.pe_x64_overlaps_unwind_owner(extent.clone(), rule) {
                return None;
            }
            return Some((extent, tail, index + 1));
        }
    }
    None
}

fn append_fh4_actions(
    image: &Image,
    graph: &mut FunctionGraph,
    profile: AnalysisProfile,
    blocks: &mut Vec<super::Block>,
    evidence: &mut PeFh4Evidence,
) {
    let mut occupied: BTreeMap<u64, u64> = graph
        .blocks
        .iter()
        .chain(&*blocks)
        .flat_map(|block| &block.instructions)
        .map(|row| (row.address, row.address.saturating_add(u64::from(row.size))))
        .collect();
    let entries: BTreeSet<_> = evidence
        .unwind_actions
        .iter()
        .map(|action| action.callback_address)
        .collect();
    let mut proved = BTreeMap::new();
    for &entry in &entries {
        if graph.blocks.len() + blocks.len() >= graph.limits.max_blocks {
            break;
        }
        let max_instructions = graph
            .limits
            .max_instructions
            .saturating_sub(graph.instruction_count);
        let next = entries
            .range((std::ops::Bound::Excluded(entry), std::ops::Bound::Unbounded))
            .next()
            .copied();
        let Some((extent, tail, expected_count)) =
            fh4_leaf(image, entry, next, max_instructions, None)
        else {
            continue;
        };
        if occupied
            .range(..extent.end)
            .next_back()
            .is_some_and(|(_, end)| *end > entry)
        {
            continue;
        }
        let source = ExceptionSource {
            image,
            owner: extent.clone(),
            ordinary: BTreeMap::new(),
        };
        let Ok(detached) = analyze_seeded(
            &source,
            entry,
            &[],
            Limits {
                max_instructions,
                max_blocks: 1,
            },
            InstructionSet::X86,
            &[],
            &tail,
            None,
            profile,
        ) else {
            continue;
        };
        if detached.status != AnalysisStatus::Complete
            || detached.instruction_count != expected_count
            || detached.blocks.len() != 1
            || detached.blocks[0]
                .instructions
                .last()
                .is_none_or(|row| row.address.checked_add(u64::from(row.size)) != Some(extent.end))
        {
            continue;
        }
        graph.instruction_count += detached.instruction_count;
        for row in &detached.blocks[0].instructions {
            occupied.insert(row.address, row.address + u64::from(row.size));
        }
        blocks.extend(detached.blocks);
        proved.insert(entry, extent.end);
    }
    for action in &mut evidence.unwind_actions {
        action.body_end = proved.get(&action.callback_address).copied();
    }
    if proved.len() < entries.len() {
        push_warning(
            &mut graph.warnings,
            "Windows FH4 cleanup body extent is unsupported or overlaps existing code".to_owned(),
        );
    }
    blocks.sort_by_key(|block| block.start);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn x64_decodes_a_short_window_that_joins_an_ordinary_instruction() -> Result<()> {
        const START: u64 = 0x1000;
        const JOIN: u64 = START + 14;
        struct Split;
        impl CodeSource for Split {
            fn is_executable_address(&self, address: u64) -> bool {
                (START..=JOIN).contains(&address)
            }

            fn read_code(&self, address: u64, max_len: usize) -> Result<Vec<u8>> {
                Ok(vec![0x90; (JOIN - address).min(max_len as u64) as usize])
            }

            fn already_decoded(&self, address: u64) -> bool {
                address == JOIN
            }

            fn decode_window_end(&self, _: u64) -> Option<u64> {
                Some(JOIN)
            }
        }
        let graph = analyze_seeded(
            &Split,
            START,
            &[],
            Limits {
                max_instructions: 20,
                max_blocks: 4,
            },
            InstructionSet::X86,
            &[],
            &BTreeMap::new(),
            None,
            AnalysisProfile::Current,
        )?;
        assert_eq!(graph.status, AnalysisStatus::Complete);
        assert_eq!(graph.instruction_count, 14);
        let block = graph.blocks.last().unwrap();
        assert_eq!(block.successors[..], [JOIN]);
        assert_eq!(block.instructions.last().unwrap().address, JOIN - 1);
        Ok(())
    }

    /// Not a pass/fail fixture. Writes one JSON row per function of a real
    /// stored sweep: its result status, its graph status, the graph warnings
    /// that concern Windows exception metadata, and the stored exception
    /// evidence (kind, handler, continuations, callbacks). The report script
    /// `benchmarks/results/handlers-batch9/scripts/eh_report.py` tabulates
    /// these rows and looks each callback up among them.
    #[test]
    #[ignore = "measures a real stored sweep: set ZWORD_EH_STORE, _BINARY, _SWEEP and _OUT"]
    fn exception_evidence_of_a_stored_sweep() {
        use std::io::Write as _;
        let variable = |name: &str| {
            std::env::var(name).unwrap_or_else(|_| panic!("set {name} to run this measurement"))
        };
        let store = variable("ZWORD_EH_STORE");
        let binary = variable("ZWORD_EH_BINARY");
        let sweep = variable("ZWORD_EH_SWEEP");
        let root = std::path::Path::new(&store);
        let file = std::fs::File::create(variable("ZWORD_EH_OUT")).unwrap();
        let mut out = std::io::BufWriter::new(file);
        let mut offset = 0;
        loop {
            let page = crate::sweep::read_sweep_page(root, &binary, &sweep, offset, 128).unwrap();
            for entry in &page.entries {
                let Some(result) = &entry.result else {
                    continue;
                };
                let mut row = serde_json::json!({
                    "address": result.address,
                    "status": format!("{:?}", result.status).to_lowercase(),
                });
                if let Some(graph_id) = &result.graph_artifact_id {
                    let (graph, _) = crate::store::load_function_graph(
                        root,
                        &binary,
                        result.address,
                        Some(graph_id.as_str()),
                        65_536,
                        4_096,
                    )
                    .unwrap();
                    row["graph_status"] = format!("{:?}", graph.status).to_lowercase().into();
                    // What the handler's identification rests on is
                    // evidence, not a reason to be partial.
                    row["provenance"] = graph
                        .warnings
                        .iter()
                        .find_map(|warning| warning.strip_prefix(HANDLER_PROVENANCE_PREFIX))
                        .into();
                    row["warnings"] = graph
                        .warnings
                        .iter()
                        .filter(|warning| {
                            warning.starts_with("Windows ")
                                && !warning.starts_with(HANDLER_PROVENANCE_PREFIX)
                        })
                        .cloned()
                        .collect::<Vec<_>>()
                        .into();
                    row["other_warnings"] = graph
                        .warnings
                        .iter()
                        .filter(|warning| !warning.starts_with("Windows "))
                        .count()
                        .into();
                    if let Some(cleanup) = &graph.exception_cleanup
                        && let Some(scope) = &cleanup.evidence.pe_scope_table
                    {
                        let fh4 = scope.fh4.as_ref();
                        row["kind"] = scope.kind.clone().into();
                        row["handler"] = scope.language_handler_address.into();
                        row["handler_slot"] = scope.handler_slot_address.into();
                        row["evidence_status"] = format!("{:?}", cleanup.evidence.status)
                            .to_lowercase()
                            .into();
                        row["detached_blocks"] = cleanup.blocks.len().into();
                        row["witnesses"] = scope.witnesses.len().into();
                        row["continuations"] = cleanup
                            .evidence
                            .call_sites
                            .iter()
                            .filter_map(|site| site.landing_pad)
                            .chain(fh4.iter().flat_map(|data| {
                                data.catch_continuations
                                    .iter()
                                    .map(|catch| catch.continuation_address)
                            }))
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect::<Vec<_>>()
                            .into();
                        // C scope rows carry the filter RVA in their third
                        // DWORD. 1 is EXCEPTION_EXECUTE_HANDLER.
                        row["filters"] = cleanup
                            .evidence
                            .call_sites
                            .iter()
                            .filter(|_| scope.kind == "c_scope")
                            .filter_map(|site| {
                                let word = u32::from_str_radix(site.bytes.get(16..24)?, 16).ok()?;
                                let rva = u64::from(word.swap_bytes());
                                (rva != 1).then_some(rva)
                            })
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect::<Vec<_>>()
                            .into();
                        row["terminations"] = scope
                            .termination_callbacks
                            .iter()
                            .map(|callback| callback.callback_address)
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect::<Vec<_>>()
                            .into();
                        row["unwind_actions"] = fh4
                            .iter()
                            .flat_map(|data| &data.unwind_actions)
                            .map(|action| {
                                serde_json::json!([action.callback_address, action.body_end])
                            })
                            .collect::<Vec<_>>()
                            .into();
                        row["catch_functions"] = fh4
                            .iter()
                            .flat_map(|data| &data.catch_continuations)
                            .map(|catch| catch.catch_function_address)
                            .collect::<BTreeSet<_>>()
                            .into_iter()
                            .collect::<Vec<_>>()
                            .into();
                    }
                }
                writeln!(out, "{row}").unwrap();
            }
            match page.next_offset {
                Some(next) => offset = next,
                None => break,
            }
        }
    }
}
