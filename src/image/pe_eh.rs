//! PE x64 exception handlers and continuations backed by original image data.

use std::{
    cell::{Cell, OnceCell},
    collections::BTreeMap,
    ops::Range,
};

use object::{Object, ReadRef, pe, read::ReadCache};

use super::{
    BoundedObjectRead, Image, MAX_PE_LOADER_WRITES, mapped_file_offset, pe_loader_write_ranges,
    ranges_overlap, verify_pe_x64_owner_layout,
};
use crate::pe_metadata::{PeImportIndex, PeImportTable};

mod c_scope_dispatcher;
mod fh3;
mod fh4;
mod fh4_catch;
mod fh4_handler;
mod gs_check;
#[cfg(test)]
mod handler_fixtures;
mod handler_flow;
mod handler_kind;
mod handler_scan;
mod kinds;
mod rows;
#[cfg(test)]
mod sparse_tests;

pub(crate) use fh3::Fh3Data;
pub(crate) use kinds::{GsRoutine, KindIndex, OwnerEvidence, WINDOW_BUDGET_REFUSAL, Windows};
pub(crate) use rows::{exception_directory_reads_alike, exception_directory_rows};

/// Rows of an exception directory that every reader up to sweep v124
/// indexes. A larger directory is "not indexed" for them, which leaves every
/// function of the image partial; saved plans of those profiles keep that.
const MAX_RUNTIME_ROWS: usize = 64 * 1024;
/// Rows of an exception directory the by-kind index reads under
/// [`UnwindRule::any_size`].
///
/// The directory is 12 bytes a row inside one file-backed section, so its
/// row count is already bounded by the file; this ceiling bounds what a
/// hostile file can make the index hold whatever its size. It equals
/// `discovery::MAX_DISCOVERY_CANDIDATES`: a sweep plans no more functions
/// than that, and the largest directory measured on a real image (a browser
/// DLL of 386 MB) has 1.6 million rows.
pub(crate) const MAX_DIRECTORY_ROWS: usize = crate::discovery::MAX_DISCOVERY_CANDIDATES;
/// The largest row count for which the readers of sweep v124 and earlier
/// read everything the directory says. Past it they stop: one of them
/// (`Image::pe_x64_unwind_owner_extent`) spends two metadata reads per row
/// against a budget of 65,536, and the by-kind index stops at
/// `MAX_RUNTIME_ROWS`. An image with more rows is read under
/// [`UnwindRule::any_size`] by `AnalysisProfile::Current` and sweep v129.
pub(crate) const LEGACY_DIRECTORY_ROWS: u64 = 32_000;

/// The rules a by-kind index is built under.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct UnwindRule {
    /// Unwind records are also read from read-only code
    /// (`kinds::Reader::unwind_data`; sweep v124 and later).
    pub in_code: bool,
    /// The directory is indexed whatever its row count, up to
    /// [`MAX_DIRECTORY_ROWS`] (sweep v129, and one-function commands on an
    /// image with more than [`LEGACY_DIRECTORY_ROWS`] rows).
    pub any_size: bool,
}

impl UnwindRule {
    /// The rule of sweep v129.
    pub(crate) const ANY_SIZE: Self = Self {
        in_code: true,
        any_size: true,
    };
}

/// A rule of the readers up to sweep v124: `true` reads unwind records in
/// read-only code.
impl From<bool> for UnwindRule {
    fn from(in_code: bool) -> Self {
        Self {
            in_code,
            any_size: false,
        }
    }
}
const MAX_SCOPE_ROWS: usize = 256;
const MAX_OWNER_TARGETS: usize = 128;
const MAX_IMAGE_TARGETS: usize = 8192;
const MAX_IMAGE_SCOPE_ROWS: usize = 32 * 1024;
const MAX_FH4_READ_BYTES: u64 = 16 * 1024 * 1024;
const MAX_FH4_READS: u32 = 256 * 1024;
const EXCEPTION_HANDLER: u8 = 1;
const UNWIND_HANDLER: u8 = 2;
const CHAIN_INFO: u8 = 4;

pub(super) type ScopeIndex = Result<BTreeMap<u64, Result<ScopeTable, &'static str>>, &'static str>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScopeKind {
    C,
    Fh3,
    Fh4,
    GsCheck,
    /// A local handler that returns `ExceptionContinueSearch` or fast-fails
    /// on every path and checks no cookie.
    ContinueSearch,
}

impl ScopeKind {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::C => "c_scope",
            Self::Fh3 => "fh3_catch",
            Self::Fh4 => "fh4",
            Self::GsCheck => "gs_cookie_check",
            Self::ContinueSearch => "continue_search",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct ScopeEvidence {
    pub address: u64,
    pub file_offset: u64,
    pub bytes: Vec<u8>,
}

/// A runtime handler identified by name. The name and library are original
/// import or export table strings at the recorded file offsets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HandlerName {
    /// "import" or "export".
    pub source: &'static str,
    pub library: String,
    pub library_file_offset: u64,
    pub name: String,
    pub name_file_offset: u64,
    /// The import address table slot, for an import.
    pub slot_address: Option<u64>,
    pub slot_file_offset: Option<u64>,
    /// The export ordinal and its address table entry, for an export.
    pub ordinal: Option<u32>,
    pub address_table_file_offset: Option<u64>,
}

#[derive(Debug)]
pub(crate) struct ScopeTable {
    pub kind: ScopeKind,
    pub code_end: u64,
    pub runtime_file_offset: u64,
    pub runtime_bytes: [u8; 12],
    pub scope_table_address: u64,
    pub scope_table_file_offset: u64,
    pub language_handler: u64,
    pub handler_slot: Option<u64>,
    pub targets: Vec<ScopeTarget>,
    /// C scope cleanup funclets that run during unwinding.
    pub terminations: Vec<ScopeTarget>,
    pub witnesses: Vec<ScopeEvidence>,
    /// Boxed, like `fh3`: the earlier reader keeps one table-sized slot per
    /// owner of the image, and most owners have neither.
    pub fh4: Option<Box<fh4::Fh4Data>>,
    /// FH3 callbacks whose catch continuations are not decoded.
    pub fh3: Option<Box<Fh3Data>>,
}

/// The exception evidence for the code at `entry`, read by handler kind and
/// returned by value. When the exception directory itself cannot be
/// indexed, no function of the image can be shown to have no handler, and
/// each gets the reason.
pub(super) fn scope_table_by_kind_with_rethrows(
    image: &Image,
    entry: u64,
    prove_rethrows: bool,
    rule: UnwindRule,
) -> Result<OwnerEvidence, String> {
    if image.info.format != "pe" || image.info.architecture != "x86_64" {
        return Ok(OwnerEvidence::Absent);
    }
    match kind_index(image, rule) {
        Ok(index) => kinds::owner_table(image, index, entry, prove_rethrows),
        Err(reason) => Err(format!(
            "the exception directory is not indexed ({reason}), so this function's language handler, if it has one, is not read"
        )),
    }
}

/// The entry of the PE x64 owner whose language handler covers `address`,
/// chained fragments included. `None` when no handler covers it or the
/// exception directory is not indexed.
pub(super) fn handler_owner(image: &Image, address: u64, rule: UnwindRule) -> Option<u64> {
    if image.info.format != "pe" || image.info.architecture != "x86_64" {
        return None;
    }
    let index = kind_index(image, rule).as_ref().ok()?;
    kinds::covering_owner(index, address)
}

/// The routines of the image's stack-cookie language handlers, by address
/// (`kinds::gs_routines`), read with the current rules: those of
/// `AnalysisProfile::Current`, which read unwind records in read-only code
/// too, and a directory of any size when it has more than
/// [`LEGACY_DIRECTORY_ROWS`] rows. Empty when the image is not PE x64 or its
/// exception directory is not indexed.
pub(super) fn gs_routines(image: &Image) -> Vec<(u64, GsRoutine)> {
    if image.info.format != "pe" || image.info.architecture != "x86_64" {
        return Vec::new();
    }
    let rule = UnwindRule {
        in_code: true,
        any_size: image.pe_x64_large_exception_directory(),
    };
    kind_index(image, rule)
        .as_ref()
        .map(kinds::gs_routines)
        .unwrap_or_default()
}

/// The by-kind index of the image, with unwind records read only from
/// read-only data (the rule of every saved plan before sweep v124) or also
/// from read-only code (`kinds::Reader::unwind_data`). Each has its own
/// cache, so one image serves both. The index of a directory of any size
/// (`UnwindRule::any_size`) has a third: an earlier-profile reader of the
/// same image still gets the answer its saved plans were made with.
fn kind_index(image: &Image, rule: UnwindRule) -> &Result<KindIndex, &'static str> {
    let evidence = &image.function_evidence;
    let cache = match (rule.any_size, rule.in_code) {
        (true, true) => &evidence.pe_x64_handler_kinds_any_size,
        (true, false) => &evidence.pe_x64_handler_kinds_any_size_data_only,
        (false, true) => &evidence.pe_x64_handler_kinds_unwind_in_code,
        (false, false) => &evidence.pe_x64_handler_kinds,
    };
    cache.get_or_init(|| kinds::build(image, rule))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ScopeTarget {
    pub protected_start: u64,
    pub protected_end: u64,
    pub target: u64,
    pub file_offset: u64,
    pub bytes: Vec<u8>,
}

pub(super) fn scope_targets(
    image: &Image,
    entry: u64,
    verified_local_handlers: bool,
    allow_fh4: bool,
) -> Result<Option<&ScopeTable>, &'static str> {
    if image.info.format != "pe" || image.info.architecture != "x86_64" {
        return Ok(None);
    }
    let cache = if allow_fh4 {
        &image.function_evidence.pe_x64_fh4_scope_targets
    } else if verified_local_handlers {
        &image.function_evidence.pe_x64_verified_scope_targets
    } else {
        &image.function_evidence.pe_x64_scope_targets
    };
    let Ok(index) = cache.get_or_init(|| read_index(image, verified_local_handlers, allow_fh4))
    else {
        // A failed inventory cannot identify which entries own exception
        // scopes. Only owner-local failures attach to a function graph.
        return Ok(None);
    };
    index
        .get(&entry)
        .map(|owner| owner.as_ref().map_err(|error| *error))
        .transpose()
}

fn read_index(image: &Image, verified_local_handlers: bool, allow_fh4: bool) -> ScopeIndex {
    // Populate both caches before locking the backing file. File clones can
    // share a seek position with other readers of the same Image.
    let imports = image.pe_import_index();
    let _ = image.pe_x64_unwind_owner_extent(0);
    let guard = image
        .file
        .lock()
        .map_err(|_| "PE exception metadata file lock failed")?;
    let file = guard
        .try_clone()
        .map_err(|_| "PE exception metadata file failed to open")?;
    let file = ReadCache::new(file);
    let file_len = file
        .len()
        .map_err(|_| "PE exception metadata file length unavailable")?;
    let pe = object::read::pe::PeFile64::parse(&file)
        .map_err(|_| "invalid PE headers for exception scopes")?;
    let Some(directory) = pe.data_directory(pe::IMAGE_DIRECTORY_ENTRY_EXCEPTION) else {
        return Ok(BTreeMap::new());
    };
    let endian = object::LittleEndian;
    let directory_rva = u64::from(directory.virtual_address.get(endian));
    let length = u64::from(directory.size.get(endian));
    if directory_rva == 0 && length == 0 {
        return Ok(BTreeMap::new());
    }
    if directory_rva == 0
        || !directory_rva.is_multiple_of(4)
        || length == 0
        || !length.is_multiple_of(12)
        || length / 12 > MAX_RUNTIME_ROWS as u64
    {
        return Err("invalid or oversized PE exception directory");
    }
    verify_pe_x64_owner_layout(&pe, file_len)
        .map_err(|_| "PE exception scope mappings are not unique original bytes")?;
    let base = pe.relative_address_base();
    let segments = &image.info.segments;
    let file_offset =
        |rva, length, code| mapped_file_offset(segments, base.checked_add(rva)?, length, code);
    let runtime_offset = file_offset(directory_rva, length, false)
        .ok_or("PE exception directory lacks original file bytes")?;
    let runtime = file
        .read_bytes_at(runtime_offset, length)
        .map_err(|_| "PE exception directory bytes unavailable")?;
    let mut previous_start = 0;
    let mut previous_end = 0;
    let mut unwind_rvas = Vec::new();
    let mut runtimes = BTreeMap::new();
    // Ascending, as the rows are taken: the map kept for the image is made
    // from them at once, with full nodes.
    let mut declared_ranges = Vec::new();
    // The Windows loader sorts the exception directory by BeginAddress
    // when it maps an image, so a table Go's linker wrote out of order is
    // still what the process runs. Row order in the file carries no per-row
    // meaning; keep each row's original displacement for its evidence.
    let mut rows: Vec<(usize, &[u8])> = runtime.chunks_exact(12).enumerate().collect();
    rows.sort_unstable_by_key(|(_, row)| dword(row, 0));
    for (index, row) in rows {
        let start = dword(row, 0);
        let end = dword(row, 4);
        let unwind = dword(row, 8);
        if start <= previous_start || start < previous_end || start >= end {
            return Err("overlapping or empty PE exception owners");
        }
        previous_start = start;
        previous_end = end;
        if allow_fh4 {
            let owner_start = base
                .checked_add(start)
                .ok_or("PE exception owner address overflow")?;
            let owner_end = base
                .checked_add(end)
                .ok_or("PE exception owner address overflow")?;
            declared_ranges.push((owner_start, owner_end));
        }
        if unwind != 0 && unwind.is_multiple_of(4) {
            unwind_rvas.push(unwind);
            let displacement = index as u64 * 12;
            runtimes.insert(
                start,
                (
                    end,
                    unwind,
                    directory_rva + displacement,
                    runtime_offset + displacement,
                    row,
                ),
            );
        }
    }
    unwind_rvas.sort_unstable();
    unwind_rvas.dedup();
    let read_code = |rva: u64, length: u64| {
        let offset = file_offset(rva, length, true)?;
        Some((offset, file.read_bytes_at(offset, length).ok()?))
    };
    let mapped_data = |rva: u64, size: u64| {
        let address = base.checked_add(rva)?;
        if !segments.iter().any(|segment| {
            segment.readable
                && !segment.executable
                && address.checked_sub(segment.address).is_some_and(|delta| {
                    delta
                        .checked_add(size)
                        .is_some_and(|end| end <= segment.memory_size.min(segment.file_size))
                })
        }) {
            return None;
        }
        let offset = file_offset(rva, size, false)?;
        Some((offset, file.read_bytes_at(offset, size).ok()?))
    };
    let original_data = |rva: u64, size: u64| {
        let end = rva.checked_add(size)?;
        if ranges_overlap(rva..end, directory_rva, length) {
            return None;
        }
        let address = rva.checked_add(base)?;
        let segment = segments.iter().find(|segment| {
            address >= segment.address
                && address - segment.address < segment.memory_size.min(segment.file_size)
        })?;
        if !segment.readable || segment.writable || segment.executable {
            return None;
        }
        mapped_data(rva, size)
    };
    let immutable_writes = OnceCell::new();
    let immutable_rva = |rva: u64, length: u64| {
        rva.checked_add(length).is_some_and(|end| {
            let writes = immutable_writes.get_or_init(|| {
                let bounded = BoundedObjectRead::new(&file, None);
                let parsed = object::read::pe::PeFile64::parse(&bounded).ok()?;
                // Static jump tables may not overlap any PE directory.
                // FH4 consumes .pdata itself, whose RVA rows are read-only.
                // Still reject relocations and other writes targeting it.
                let mut writes =
                    pe_loader_write_ranges(&parsed, &bounded, false, MAX_PE_LOADER_WRITES).ok()?;
                if bounded.budget_refused.get() {
                    return None;
                }
                writes.sort_unstable_by_key(|range| range.start);
                let mut merged: Vec<Range<u64>> = Vec::new();
                for range in writes {
                    if let Some(last) = merged.last_mut()
                        && range.start <= last.end
                    {
                        last.end = last.end.max(range.end);
                    } else {
                        merged.push(range);
                    }
                }
                Some(merged)
            });
            writes.as_ref().is_some_and(|writes| {
                let next = writes.partition_point(|range| range.end <= rva);
                writes.get(next).is_none_or(|write| write.start >= end)
            })
        })
    };
    let fh4_bytes = Cell::new(0_u64);
    let fh4_reads = Cell::new(0_u32);
    let read_fh4 = |rva: u64, size: u64| {
        let bytes = fh4_bytes.get().checked_add(size)?;
        let reads = fh4_reads.get().checked_add(1)?;
        if bytes > MAX_FH4_READ_BYTES || reads > MAX_FH4_READS {
            return None;
        }
        fh4_bytes.set(bytes);
        fh4_reads.set(reads);
        immutable_rva(rva, size)
            .then(|| original_data(rva, size))
            .flatten()
    };
    let read_original_code = |rva, size| {
        let address = base.checked_add(rva)?;
        let can_read = segments.iter().any(|segment| {
            segment.readable
                && segment.executable
                && !segment.writable
                && address.checked_sub(segment.address).is_some_and(|delta| {
                    delta
                        .checked_add(size)
                        .is_some_and(|end| end <= segment.memory_size.min(segment.file_size))
                })
        });
        (can_read && immutable_rva(rva, size))
            .then(|| read_code(rva, size))
            .flatten()
    };
    let runtime_is_read_only = allow_fh4
        && base.checked_add(directory_rva).is_some_and(|address| {
            segments.iter().any(|segment| {
                segment.readable
                    && !segment.executable
                    && !segment.writable
                    && address.checked_sub(segment.address).is_some_and(|delta| {
                        delta
                            .checked_add(length)
                            .is_some_and(|end| end <= segment.memory_size.min(segment.file_size))
                    })
            })
        });
    if runtime_is_read_only && immutable_rva(directory_rva, length) {
        let _ = image
            .function_evidence
            .pe_x64_declared_unwind_ranges
            .set(declared_ranges.into_iter().collect());
    }
    let mut handler_slots = BTreeMap::new();
    let mut results = BTreeMap::new();
    let mut total_targets = 0;
    let mut scope_rows_read = 0;
    for (&start, &(end, unwind, runtime_rva, runtime_file_offset, row)) in &runtimes {
        let address = base
            .checked_add(start)
            .ok_or("PE exception owner start overflows image addresses")?;
        let code_end = base
            .checked_add(end)
            .ok_or("PE exception owner end overflows image addresses")?;
        let data_end = unwind_rvas
            .get(unwind_rvas.partition_point(|&rva| rva <= unwind))
            .copied()
            .unwrap_or(u64::MAX);
        let read_xdata = |rva: u64, size: u64| {
            if rva.checked_add(size)? > data_end {
                return None;
            }
            original_data(rva, size)
        };
        let Some((_, header)) = read_xdata(unwind, 4) else {
            continue;
        };
        let flags = header[0] >> 3;
        if flags == 0 || flags & CHAIN_INFO != 0 {
            continue;
        }
        let table = (|| {
            if image.pe_x64_unwind_owner_extent(address) != Some(address..code_end) {
                return Err("unsupported or malformed PE x64 exception owner");
            }
            let handler_rva = unwind + (4 + 2 * u64::from(header[2])).next_multiple_of(4);
            let (_, handler) =
                read_xdata(handler_rva, 4).ok_or("PE language handler word exceeds xdata")?;
            let language_rva = dword(handler, 0);
            let imports = imports.map_err(|_| "PE language handler imports are unreadable")?;
            let proof = handler_slots
                .entry(language_rva)
                .or_insert_with(|| {
                    let imports = imports?;
                    let owner_size = |rva| {
                        let address = base.checked_add(rva)?;
                        image
                            .pe_x64_unwind_owner_extent(address)
                            .map(|range| range.end - range.start)
                    };
                    let named = prove_handler(
                        language_rva,
                        base,
                        &read_code,
                        imports,
                        &owner_size,
                        |rva| file_offset(rva, 8, false),
                        allow_fh4,
                    )
                    .filter(|proof| {
                        proof.kind != ScopeKind::Fh4
                            || read_original_code(language_rva, 6).is_some()
                    });
                    if named.is_some() || !verified_local_handlers {
                        return named;
                    }
                    gs_check::prove_no_continuation(
                        language_rva,
                        base,
                        &read_code,
                        &owner_size,
                        &mapped_data,
                        Some(imports),
                        segments,
                    )
                    .map(|witnesses| HandlerProof::local(ScopeKind::GsCheck, witnesses))
                    .or_else(|| {
                        c_scope_dispatcher::prove_c_scope_handler(
                            language_rva,
                            base,
                            &read_code,
                            &owner_size,
                            |slot_rva| {
                                let slot = base.checked_add(slot_rva)?;
                                let import = imports.get(&slot)?;
                                let (file_offset, bytes) = mapped_data(slot_rva, 8)?;
                                (import.table == PeImportTable::Ordinary
                                    && import.slot_address == slot
                                    && import.iat_file_offset == file_offset
                                    && import.library.text.eq_ignore_ascii_case("kernel32.dll")
                                    && import
                                        .name
                                        .as_ref()
                                        .is_some_and(|name| name.text == "RtlUnwindEx"))
                                .then(|| ScopeEvidence {
                                    address: slot,
                                    file_offset,
                                    bytes: bytes.to_vec(),
                                })
                            },
                        )
                        .map(|witnesses| HandlerProof::local(ScopeKind::C, witnesses))
                    })
                    .or_else(|| {
                        if !allow_fh4 {
                            return None;
                        }
                        let fh4 = fh4_handler::prove(
                            language_rva,
                            base,
                            &read_original_code,
                            &owner_size,
                            &mapped_data,
                            Some(imports),
                            segments,
                        )?;
                        for witness in &fh4.witnesses {
                            let rva = witness.address.checked_sub(base)?;
                            // An IAT witness establishes the named import from
                            // original file metadata. The loader owns its live slot.
                            let resolved_import = witness.bytes.len() == 8
                                && imports.get(&witness.address).is_some_and(|import| {
                                    import.table == PeImportTable::Ordinary
                                        && import.slot_address == witness.address
                                        && import.iat_file_offset == witness.file_offset
                                });
                            if !resolved_import && !immutable_rva(rva, witness.bytes.len() as u64) {
                                return None;
                            }
                        }
                        let mut proof = HandlerProof::local(ScopeKind::Fh4, fh4.witnesses);
                        proof.gs_after_scope = fh4.gs_after_funcinfo;
                        proof.fh4_data_offset = fh4.language_data_offset;
                        Some(proof)
                    })
                })
                .as_ref()
                .ok_or("unsupported PE x64 language handler")?;
            let table_rva = handler_rva + 4 + proof.fh4_data_offset;
            let (scope_table_file_offset, count_or_pointer) =
                read_xdata(table_rva, 4).ok_or("PE language data exceeds xdata")?;
            let mut witnesses = proof.witnesses.clone();
            if proof.kind != ScopeKind::GsCheck {
                witnesses.push(ScopeEvidence {
                    address: base + table_rva,
                    file_offset: scope_table_file_offset,
                    bytes: count_or_pointer.to_vec(),
                });
            }
            let mut terminations = Vec::new();
            let mut fh4 = None;
            let targets = match proof.kind {
                ScopeKind::C => {
                    let count = dword(count_or_pointer, 0) as usize;
                    if count > MAX_SCOPE_ROWS {
                        return Err("PE C scope table exceeds its row limit");
                    }
                    if count > MAX_IMAGE_SCOPE_ROWS - scope_rows_read {
                        return Err("PE C scope index exceeds its metadata row read limit");
                    }
                    scope_rows_read += count;
                    let scope_size = 4 + count as u64 * 16;
                    let (_, scope) = read_xdata(table_rva, scope_size)
                        .ok_or("PE C scope table exceeds xdata")?;
                    let effective_flags = if proof.gs_after_scope {
                        let gs_rva = table_rva + scope_size;
                        let (offset, gs) = read_xdata(gs_rva, 4)
                            .ok_or("PE C scope security data exceeds xdata")?;
                        let gs_flags = dword(gs, 0);
                        if gs_flags & 4 != 0 {
                            return Err("unsupported PE C scope security data extension");
                        }
                        witnesses.push(ScopeEvidence {
                            address: base + gs_rva,
                            file_offset: offset,
                            bytes: gs.to_vec(),
                        });
                        flags & gs_flags as u8
                    } else {
                        flags
                    };
                    let targets = parse_scope_rows(
                        scope,
                        base,
                        start..end,
                        effective_flags,
                        scope_table_file_offset,
                        |rva| file_offset(rva, 1, true).is_some(),
                    )?;
                    if proof.slot.is_none() {
                        // The rows passed the same owner and executable
                        // checks as catch rows. Keep callbacks distinct.
                        for (index, row) in scope[4..].chunks_exact(16).enumerate() {
                            if dword(row, 12) != 0 {
                                continue;
                            }
                            if terminations.len() + targets.len() == MAX_OWNER_TARGETS {
                                return Err("PE C exception owner exceeds its target row limit");
                            }
                            terminations.push(ScopeTarget {
                                protected_start: base + dword(row, 0),
                                protected_end: base + dword(row, 4),
                                target: base + dword(row, 8),
                                file_offset: scope_table_file_offset + 4 + index as u64 * 16,
                                bytes: row.to_vec(),
                            });
                        }
                    }
                    targets
                }
                ScopeKind::Fh3 => {
                    if flags & EXCEPTION_HANDLER == 0 {
                        return Err("PE FH3 record lacks an exception handler flag");
                    }
                    let (targets, supporting) = fh3::parse_scope(
                        table_rva,
                        base,
                        start..end,
                        original_data,
                        read_code,
                        |rva| {
                            let &(_, _, row_rva, file_offset, row) = runtimes.get(&rva)?;
                            Some((row_rva, file_offset, row.try_into().ok()?))
                        },
                    )?;
                    witnesses.extend(supporting);
                    targets
                }
                ScopeKind::Fh4 => {
                    if flags & (EXCEPTION_HANDLER | UNWIND_HANDLER) == 0
                        || !runtime_is_read_only
                        || !immutable_rva(runtime_rva, 12)
                        || !immutable_rva(unwind, table_rva + 4 - unwind)
                    {
                        return Err("invalid or mutable PE FH4 handler payload");
                    }
                    let mut effective_flags = flags;
                    if proof.gs_after_scope {
                        let gs_rva = table_rva + 4;
                        let (gs_flags, security) =
                            fh4_handler::verify_security_data(gs_rva, base, |rva, size| {
                                immutable_rva(rva, size)
                                    .then(|| read_xdata(rva, size))
                                    .flatten()
                            })
                            .ok_or("unsupported or malformed PE FH4 security data")?;
                        effective_flags &= gs_flags;
                        if effective_flags & (EXCEPTION_HANDLER | UNWIND_HANDLER) == 0 {
                            return Err("PE FH4 security flags disagree with unwind flags");
                        }
                        witnesses.push(security);
                    }
                    let mut parsed = fh4::parse(
                        dword(count_or_pointer, 0),
                        base,
                        address..code_end,
                        &read_fh4,
                        &read_original_code,
                    )?;
                    if effective_flags & UNWIND_HANDLER == 0 {
                        parsed.unwind_actions.clear();
                    }
                    if effective_flags & EXCEPTION_HANDLER == 0 {
                        parsed.catch_continuations.clear();
                    }
                    let count = parsed.unwind_actions.len() + parsed.catch_continuations.len();
                    if count > MAX_OWNER_TARGETS {
                        return Err("PE FH4 exception owner exceeds its target row limit");
                    }
                    if witnesses.len() + parsed.witnesses.len() > MAX_OWNER_TARGETS {
                        return Err("PE FH4 exception owner exceeds its witness row limit");
                    }
                    witnesses.append(&mut parsed.witnesses);
                    fh4 = Some(Box::new(parsed));
                    Vec::new()
                }
                ScopeKind::ContinueSearch => {
                    unreachable!("the template readers prove no such handler")
                }
                ScopeKind::GsCheck => {
                    // Verify the handler-owned payload before concluding that
                    // this owner has the same continue-search disposition.
                    witnesses.push(
                        gs_check::verify_owner_data(table_rva, base, &read_xdata)
                            .ok_or("unsupported or malformed PE GS handler data")?,
                    );
                    Vec::new()
                }
            };
            Ok(ScopeTable {
                kind: proof.kind,
                code_end,
                runtime_file_offset,
                runtime_bytes: row.try_into().unwrap(),
                scope_table_address: base + table_rva,
                scope_table_file_offset,
                language_handler: base + language_rva,
                handler_slot: proof.slot,
                targets,
                terminations,
                witnesses,
                fh4,
                fh3: None,
            })
        })();
        let checked = match table {
            Ok(table)
                if table.targets.is_empty()
                    && table.handler_slot.is_some()
                    && table.fh4.is_none() =>
            {
                continue;
            }
            Ok(table) => {
                let count = table.targets.len()
                    + table.terminations.len()
                    + table.fh4.as_ref().map_or(0, |data| {
                        data.unwind_actions.len() + data.catch_continuations.len()
                    });
                if count > MAX_IMAGE_TARGETS - total_targets {
                    Err(if table.fh4.is_some() {
                        "PE FH4 exception target index exceeds its row limit"
                    } else {
                        "PE C exception target index exceeds its row limit"
                    })
                } else {
                    total_targets += count;
                    Ok(table)
                }
            }
            Err(error) => Err(error),
        };
        results.insert(address, checked);
    }
    Ok(results)
}

fn dword(bytes: &[u8], offset: usize) -> u64 {
    u64::from(u32::from_le_bytes(
        bytes[offset..offset + 4].try_into().unwrap(),
    ))
}

/// The documented C handler consumes a DWORD count followed by four-DWORD
/// records. A zero JumpTarget is a termination callback, leaving the ordinary
/// function's possible unwind-resumption control flow outside this index.
fn parse_scope_rows(
    scope: &[u8],
    base: u64,
    owner: Range<u64>,
    flags: u8,
    file_offset: u64,
    is_code: impl Fn(u64) -> bool,
) -> Result<Vec<ScopeTarget>, &'static str> {
    if scope.len() < 4 || scope.len() as u64 != 4 + 16 * dword(scope, 0) {
        return Err("invalid PE C scope table length");
    }
    let mut rows = Vec::new();
    for (index, row) in scope[4..].chunks_exact(16).enumerate() {
        let protected_start = dword(row, 0);
        let protected_end = dword(row, 4);
        let filter = dword(row, 8);
        let target = dword(row, 12);
        if protected_start < owner.start
            || protected_start >= protected_end
            || protected_end > owner.end
        {
            return Err("PE C protected range is outside its exception owner");
        }
        if target == 0 {
            if flags & UNWIND_HANDLER == 0 || filter == 0 || !is_code(filter) {
                return Err("invalid PE C termination callback");
            }
            continue;
        }
        // EXCEPTION_EXECUTE_HANDLER is the sole fixed filter sentinel in the
        // runtime's dispatch path. Other filters are executable image RVAs.
        if flags & EXCEPTION_HANDLER == 0 || filter == 0 || (filter != 1 && !is_code(filter)) {
            return Err("invalid PE C exception filter");
        }
        if !owner.contains(&target)
            || (protected_start..protected_end).contains(&target)
            || !is_code(target)
        {
            return Err("invalid or cross-owner PE C exception target");
        }
        if rows.len() == MAX_OWNER_TARGETS {
            return Err("PE C exception owner exceeds its target row limit");
        }
        rows.push(ScopeTarget {
            protected_start: base + protected_start,
            protected_end: base + protected_end,
            target: base + target,
            file_offset: file_offset + 4 + index as u64 * 16,
            bytes: row.to_vec(),
        });
    }
    Ok(rows)
}

struct HandlerProof {
    kind: ScopeKind,
    slot: Option<u64>,
    witnesses: Vec<ScopeEvidence>,
    gs_after_scope: bool,
    fh4_data_offset: u64,
}

impl HandlerProof {
    fn local(kind: ScopeKind, witnesses: Vec<ScopeEvidence>) -> Self {
        Self {
            kind,
            slot: None,
            witnesses,
            gs_after_scope: false,
            fh4_data_offset: 0,
        }
    }
}

fn prove_handler<'data>(
    rva: u64,
    base: u64,
    read_code: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    imports: &PeImportIndex,
    owner_size: impl Fn(u64) -> Option<u64>,
    slot_offset: impl Fn(u64) -> Option<u64>,
    allow_fh4: bool,
) -> Option<HandlerProof> {
    let direct = |rva| direct_handler(rva, base, &read_code, imports, &slot_offset, allow_fh4);
    if let Some((kind, slot, witness)) = direct(rva) {
        return Some(HandlerProof {
            kind,
            slot: Some(slot),
            witnesses: vec![witness],
            gs_after_scope: false,
            fh4_data_offset: 0,
        });
    }

    // This CRT variant computes the GS payload address as HandlerData +
    // sizeof(count) + 16 * count. Its dispatch arm restores the original four
    // arguments before calling __C_specific_handler. Match the entire bodies
    // and resolve each relocation-dependent reference in the original image.
    // Other compiler layouts stay unsupported.
    const WRAPPER: &[u8] = &[
        0x48, 0x8b, 0xc4, 0x48, 0x89, 0x58, 0x08, 0x48, 0x89, 0x68, 0x10, 0x48, 0x89, 0x70, 0x18,
        0x48, 0x89, 0x78, 0x20, 0x41, 0x56, 0x48, 0x83, 0xec, 0x20, 0x4d, 0x8b, 0x51, 0x38, 0x48,
        0x8b, 0xf2, 0x4d, 0x8b, 0xf0, 0x48, 0x8b, 0xe9, 0x49, 0x8b, 0xd1, 0x48, 0x8b, 0xce, 0x49,
        0x8b, 0xf9, 0x41, 0x8b, 0x1a, 0x48, 0xc1, 0xe3, 0x04, 0x49, 0x03, 0xda, 0x4c, 0x8d, 0x43,
        0x04, 0xe8, 0x5a, 0xff, 0xff, 0xff, 0x8b, 0x45, 0x04, 0x24, 0x66, 0xf6, 0xd8, 0xb8, 0x01,
        0x00, 0x00, 0x00, 0x1b, 0xd2, 0xf7, 0xda, 0x03, 0xd0, 0x85, 0x53, 0x04, 0x74, 0x11, 0x4c,
        0x8b, 0xcf, 0x4d, 0x8b, 0xc6, 0x48, 0x8b, 0xd6, 0x48, 0x8b, 0xcd, 0xe8, 0x86, 0xb4, 0xfd,
        0xff, 0x48, 0x8b, 0x5c, 0x24, 0x30, 0x48, 0x8b, 0x6c, 0x24, 0x38, 0x48, 0x8b, 0x74, 0x24,
        0x40, 0x48, 0x8b, 0x7c, 0x24, 0x48, 0x48, 0x83, 0xc4, 0x20, 0x41, 0x5e, 0xc3,
    ];
    const GS_HELPER: &[u8] = &[
        0x40, 0x53, 0x45, 0x8b, 0x18, 0x48, 0x8b, 0xda, 0x41, 0x83, 0xe3, 0xf8, 0x4c, 0x8b, 0xc9,
        0x41, 0xf6, 0x00, 0x04, 0x4c, 0x8b, 0xd1, 0x74, 0x13, 0x41, 0x8b, 0x40, 0x08, 0x4d, 0x63,
        0x50, 0x04, 0xf7, 0xd8, 0x4c, 0x03, 0xd1, 0x48, 0x63, 0xc8, 0x4c, 0x23, 0xd1, 0x49, 0x63,
        0xc3, 0x4a, 0x8b, 0x14, 0x10, 0x48, 0x8b, 0x43, 0x10, 0x8b, 0x48, 0x08, 0x48, 0x8b, 0x43,
        0x08, 0xf6, 0x44, 0x01, 0x03, 0x0f, 0x74, 0x0b, 0x0f, 0xb6, 0x44, 0x01, 0x03, 0x83, 0xe0,
        0xf0, 0x4c, 0x03, 0xc8, 0x4c, 0x33, 0xca, 0x49, 0x8b, 0xc9, 0x5b, 0xe9, 0x5d, 0xa6, 0xfd,
        0xff,
    ];
    const CHECK_COOKIE: &[u8] = &[
        0x48, 0x3b, 0x0d, 0x09, 0x2a, 0x03, 0x00, 0x75, 0x10, 0x48, 0xc1, 0xc1, 0x10, 0x66, 0xf7,
        0xc1, 0xff, 0xff, 0x75, 0x01, 0xc3, 0x48, 0xc1, 0xc9, 0x10, 0xe9, 0xe2, 0x02, 0x00, 0x00,
    ];
    let check = |rva, pattern: &[u8], relocation_fields: &[usize]| {
        let length = pattern.len() as u64;
        if owner_size(rva) != Some(length) {
            return None;
        }
        let (offset, bytes) = read_code(rva, length)?;
        matches_template(bytes, pattern, relocation_fields).then_some((offset, bytes))
    };
    let wrapper = check(rva, WRAPPER, &[0x3e, 0x66])?;
    let helper_rva = rel32_target(rva, wrapper.1, 0x3e)?;
    let handler_rva = rel32_target(rva, wrapper.1, 0x66)?;
    let (kind, slot, witness) = direct(handler_rva)?;
    if kind != ScopeKind::C {
        return None;
    }
    let helper = check(helper_rva, GS_HELPER, &[0x57])?;
    let check_rva = rel32_target(helper_rva, helper.1, 0x57)?;
    let cookie = check(check_rva, CHECK_COOKIE, &[3, 0x1a])?;
    slot_offset(rel32_target(check_rva, cookie.1, 3)?)?;
    read_code(rel32_target(check_rva, cookie.1, 0x1a)?, 1)?;
    let mut witnesses = vec![witness];
    for (address, (file_offset, bytes)) in
        [(rva, wrapper), (helper_rva, helper), (check_rva, cookie)]
    {
        witnesses.push(ScopeEvidence {
            address: base.checked_add(address)?,
            file_offset,
            bytes: bytes.to_vec(),
        });
    }
    Some(HandlerProof {
        kind,
        slot: Some(slot),
        witnesses,
        gs_after_scope: true,
        fh4_data_offset: 0,
    })
}

fn direct_handler<'data>(
    rva: u64,
    base: u64,
    read_code: impl Fn(u64, u64) -> Option<(u64, &'data [u8])>,
    imports: &PeImportIndex,
    slot_offset: impl Fn(u64) -> Option<u64>,
    allow_fh4: bool,
) -> Option<(ScopeKind, u64, ScopeEvidence)> {
    let (file_offset, thunk) = read_code(rva, 6)?;
    if thunk[..2] != [0xff, 0x25] {
        return None;
    }
    let slot_rva = rel32_target(rva, thunk, 2)?;
    let slot = base.checked_add(slot_rva)?;
    let import = imports.get(&slot)?;
    if import.table != PeImportTable::Ordinary
        || import.slot_address != slot
        || import.iat_file_offset != slot_offset(slot_rva)?
    {
        return None;
    }
    let kind = match import.name.as_ref()?.text.as_str() {
        "__C_specific_handler" => ScopeKind::C,
        "__CxxFrameHandler3" => ScopeKind::Fh3,
        "__CxxFrameHandler4"
            if allow_fh4
                && import
                    .library
                    .text
                    .eq_ignore_ascii_case("vcruntime140_1.dll") =>
        {
            ScopeKind::Fh4
        }
        _ => return None,
    };
    if kind != ScopeKind::Fh4
        && ![
            "ntdll.dll",
            "msvcrt.dll",
            "ucrtbase.dll",
            "vcruntime140.dll",
            "api-ms-win-crt-private-l1-1-0.dll",
        ]
        .iter()
        .any(|library| import.library.text.eq_ignore_ascii_case(library))
    {
        return None;
    }
    Some((
        kind,
        slot,
        ScopeEvidence {
            address: base.checked_add(rva)?,
            file_offset,
            bytes: thunk.to_vec(),
        },
    ))
}

fn rel32_target(rva: u64, bytes: &[u8], start: usize) -> Option<u64> {
    let end = start + 4;
    let displacement = i32::from_le_bytes(bytes.get(start..end)?.try_into().ok()?);
    rva.checked_add(end as u64)?
        .checked_add_signed(i64::from(displacement))
}

fn matches_template(bytes: &[u8], pattern: &[u8], relocations: &[usize]) -> bool {
    bytes.len() == pattern.len()
        && bytes.iter().zip(pattern).enumerate().all(|(at, (a, b))| {
            a == b || relocations.iter().any(|&rel| (rel..rel + 4).contains(&at))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe_metadata::{PeImportTarget, PeString};

    fn scope_bytes(rows: &[[u32; 4]]) -> Vec<u8> {
        let mut scope = (rows.len() as u32).to_le_bytes().to_vec();
        scope.extend(rows.iter().flatten().flat_map(|word| word.to_le_bytes()));
        scope
    }

    #[test]
    fn c_scope_keeps_duplicate_destinations_and_original_record_bytes() {
        let scope = scope_bytes(&[
            [0x110, 0x120, 1, 0x120],
            [0x130, 0x140, 0x220, 0x120],
            [0x110, 0x140, 0x200, 0],
        ]);
        let rows = parse_scope_rows(&scope, 0x1000, 0x100..0x180, 3, 0x40, |rva| {
            matches!(rva, 0x120 | 0x200 | 0x220)
        })
        .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].target, 0x1120);
        assert_eq!(rows[0].protected_start, 0x1110);
        assert_eq!(rows[0].protected_end, 0x1120);
        assert_eq!(rows[0].file_offset, 0x44);
        assert_eq!(rows[1].file_offset, 0x54);
        assert_eq!(rows[0].bytes.as_slice(), &scope[4..20]);
        assert_eq!(rows[1].bytes.as_slice(), &scope[20..36]);
    }

    #[test]
    fn c_scope_rejects_bad_length_foreign_ranges_and_invalid_callbacks() {
        let parse = |data: &[u8], flags| {
            parse_scope_rows(data, 0x1000, 0x100..0x180, flags, 0x40, |rva| {
                matches!(rva, 0x118 | 0x120 | 0x180 | 0x220)
            })
        };
        for row in [
            [0x0ff, 0x120, 1, 0x120], // protected start before owner
            [0x110, 0x181, 1, 0x120], // protected end after owner
            [0x110, 0x110, 1, 0x120], // empty protected range
            [0x110, 0x120, 1, 0x180], // another owner's target
            [0x110, 0x120, 1, 0x118], // target within its own try
            [0x110, 0x120, 2, 0x120], // unknown sentinel / unmapped filter
            [0x110, 0x120, 1, 0x131], // unmapped target inside owner
            [0x110, 0x120, 1, 0],     // not a termination callback RVA
        ] {
            assert!(parse(&scope_bytes(&[row]), 3).is_err(), "{row:x?}");
        }
        let valid = scope_bytes(&[[0x110, 0x120, 1, 0x120]]);
        assert!(parse(&valid[..19], 3).is_err());
        assert!(parse(&valid, UNWIND_HANDLER).is_err());
        assert!(parse(&scope_bytes(&[[0x110, 0x120, 0x220, 0]]), EXCEPTION_HANDLER).is_err());
        assert!(
            parse(
                &scope_bytes(&[[0x110, 0x120, 1, 0x120]; MAX_OWNER_TARGETS + 1]),
                3
            )
            .is_err()
        );
    }

    /// The template reader keeps one such slot per exception owner of the
    /// image for the life of a sweep: 10,597 of them for shell32. It was 248
    /// bytes before the FH3 and FH4 tables were boxed.
    #[test]
    fn the_per_owner_slot_of_the_template_reader_stays_small() {
        assert!(size_of::<Result<ScopeTable, &'static str>>() <= 160);
    }

    #[test]
    fn handler_kind_requires_a_named_ordinary_iat_slot_and_matching_thunk() {
        let rva = 0x200;
        let base = 0x10000;
        let slot_rva = 0x100;
        let slot = base + slot_rva;
        let thunk = [0xff, 0x25, 0xfa, 0xfe, 0xff, 0xff];
        let read_code =
            |address, length| (address == rva && length == 6).then_some((0x20, thunk.as_slice()));
        let symbol = |text: &str| PeString {
            text: text.to_owned(),
            file_offset: 0x280,
        };
        let mut import = PeImportTarget {
            slot_address: slot,
            iat_file_offset: 0x58,
            descriptor_file_offset: 0x200,
            lookup_file_offset: 0x220,
            library: symbol("NTDLL.DLL"),
            name: Some(symbol("__C_specific_handler")),
            ordinal: None,
            table: PeImportTable::Ordinary,
        };
        let prove = |candidate, offset| {
            let mut imports = PeImportIndex::default();
            imports.insert(slot, candidate);
            direct_handler(
                rva,
                base,
                read_code,
                &imports,
                |rva| (rva == slot_rva).then_some(offset),
                true,
            )
            .map(|(kind, slot, _)| (kind, slot))
        };
        assert_eq!(prove(import.clone(), 0x58), Some((ScopeKind::C, slot)));
        assert_eq!(prove(import.clone(), 0x59), None);
        import.name = Some(symbol("__CxxFrameHandler3"));
        import.library = symbol("vcruntime140.dll");
        assert_eq!(prove(import.clone(), 0x58), Some((ScopeKind::Fh3, slot)));
        import.name = Some(symbol("__CxxFrameHandler4"));
        assert_eq!(prove(import.clone(), 0x58), None);
        import.library = symbol("VCRUNTIME140_1.DLL");
        assert_eq!(prove(import.clone(), 0x58), Some((ScopeKind::Fh4, slot)));
        import.table = PeImportTable::DelayLoad;
        assert_eq!(prove(import.clone(), 0x58), None);
        import.table = PeImportTable::Ordinary;
        import.library = symbol("arbitrary.dll");
        assert_eq!(prove(import, 0x58), None);
    }
}
