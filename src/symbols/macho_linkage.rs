//! Mach-O imports and exports from every table dyld reads, for the
//! `imports` and `exports` views of a symbol page.
//!
//! The nlist symbol table alone misses most of an image's linkage: a
//! stripped image keeps few symbols, and dyld does not read it to bind or
//! export. This module joins, by name, the entries of:
//!
//! - the nlist symbol table (`symtab`);
//! - the export trie of `LC_DYLD_EXPORTS_TRIE` or `LC_DYLD_INFO[_ONLY]`
//!   (`export_trie`), with re-export, weak-definition, thread-local,
//!   absolute and stub-and-resolver entries;
//! - the import table of `LC_DYLD_CHAINED_FIXUPS` (`chained_fixups`), or the
//!   bind, weak-bind and lazy-bind opcode streams of `LC_DYLD_INFO[_ONLY]`
//!   (`dyld_info_binds`), with library ordinal, library and weak flag, and
//!   the slots each import is bound into;
//! - the indirect symbol table (`indirect_symbols`), which names the symbol
//!   of each stub and symbol pointer.
//!
//! Every source entry of a row is an observed table record with its file
//! offset; the join by name is the only step this module adds. The parsers
//! are the engine's own: [`crate::macho_fixups`] for loader fixups,
//! [`crate::dyld_symbols::walk_export_trie`] for the trie, and the indirect
//! symbol walk of the parent module. A damaged or bounded table leaves the
//! page `partial` with a warning and a table state, never a silent gap.

use std::{
    cell::{LazyCell, RefCell},
    collections::{BTreeMap, BTreeSet, HashMap},
};

use anyhow::{Result, ensure};
use serde::Serialize;

use super::{
    MAX_NAME_CHARS, Reader, SymbolQuery, SymbolRole, SymbolRow, SymbolView, TableSummary,
    demangle_name_only, macho_indirect_entries,
};
use crate::{
    dyld_symbols::{self, ExportKind},
    macho_fixups::{self, FixupSection, FixupSource, FixupStatus, FixupTarget},
    nav_format::{Layout, Mach},
};

/// Rows one call joins before paging. More leave the page partial.
const MAX_LINKAGE_ROWS: usize = 1 << 20;
/// Name bytes the joined rows may hold in all.
const MAX_LINKAGE_NAME_BYTES: usize = 64 << 20;
/// Indirect symbol table entries read.
const MAX_INDIRECT_ENTRIES: usize = 1 << 20;
/// Slots listed on one import row; `bindings_total` counts them all.
const MAX_BINDINGS_PER_ROW: usize = 8;
/// Table records listed on one joined row; `sources_total` counts them all.
const MAX_SOURCES_PER_ROW: usize = 8;

// Count the actual lookups in the join, independent of machine speed.
#[cfg(test)]
thread_local! {
    pub(super) static JOIN_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

const EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION: u64 = 0x04;

/// Sources of Mach-O import names this view does not read.
pub(super) const IMPORTS_NOT_READ: &[&str] = &[
    "BIND_OPCODE_THREADED binds (pre-chained-fixup arm64e; reported as unsupported)",
    "loader fixups of big-endian images",
    "symbol pointer sections of 32-bit images in the indirect symbol table",
];
/// Sources of Mach-O export names this view does not read.
pub(super) const EXPORTS_NOT_READ: &[&str] = &[];
/// The note for the views that list the symbol table alone.
pub(super) const SYMTAB_VIEWS_NOT_READ: &[&str] = &[
    "export trie (LC_DYLD_INFO, LC_DYLD_EXPORTS_TRIE): read by view exports",
    "chained fixups imports and bind opcodes: read by view imports",
    "indirect symbol table: read by view imports",
];

/// What the dyld tables record for one Mach-O import or export row.
#[derive(Debug, Clone, Default, Serialize)]
pub struct Linkage {
    /// First eight table entries joined into the row, in table order.
    pub sources: Vec<LinkSource>,
    pub sources_total: usize,
    /// `weak_import`, `weak_definition`, `reexport`, `stub_and_resolver`,
    /// `thread_local`, `absolute`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reexport: Option<Reexport>,
    /// The resolver of a stub-and-resolver export (`address` is the stub).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolver_address: Option<u64>,
    /// The value of an absolute export, which is not an address.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub absolute_value: Option<u64>,
    /// Stubs and pointer slots dyld binds to the import: stubs first, then
    /// by address, at most eight.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub bindings: Vec<Binding>,
    #[serde(skip_serializing_if = "is_zero")]
    pub bindings_total: usize,
    /// Problems with the row's records: `library_ordinal_out_of_range`,
    /// `library_conflict` (sources name different libraries),
    /// `address_mismatch` (the trie and the symbol table disagree),
    /// `not_in_export_trie` (a global symbol table definition that a read
    /// export trie does not list), `name_truncated`, `sources_truncated`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub issues: Vec<&'static str>,
}

impl Linkage {
    fn add_source(&mut self, source: LinkSource) {
        self.sources_total += 1;
        if self.sources.len() < MAX_SOURCES_PER_ROW {
            self.sources.push(source);
        } else if self.sources_total == MAX_SOURCES_PER_ROW + 1 {
            issue(self, "sources_truncated");
        }
    }
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// One table entry that names a row.
#[derive(Debug, Clone, Serialize)]
pub struct LinkSource {
    /// `symtab`, `export_trie`, `chained_fixups`, `dyld_info_binds` or
    /// `indirect_symbols`.
    pub table: &'static str,
    /// Index of the entry in its table: the nlist index, the import table
    /// row, the distinct bind in opcode order, the export in name order, or
    /// the first indirect symbol table entry that names the symbol.
    pub index: u64,
    /// File offset of the entry (same base as the page's other offsets).
    /// For a bind stream, the opcode that set the symbol name.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_file_offset: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library: Option<String>,
    /// Two-level ordinal as dyld reads it: 1-based into the dylib load
    /// commands, or 0 self, -1 main executable, -2 flat lookup, -3 weak
    /// lookup.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub library_ordinal: Option<i32>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub weak: bool,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub addend: i64,
    /// For `dyld_info_binds`: `bind`, `weak_bind`, `lazy_bind`.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub opcode_tables: Vec<&'static str>,
    /// For `export_trie`: the address the trie gives.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<u64>,
    /// For `export_trie`: the terminal's `EXPORT_SYMBOL_FLAGS_*` value.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub export_flags: Option<u64>,
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

impl LinkSource {
    fn new(table: &'static str, index: u64, entry_file_offset: Option<u64>) -> Self {
        Self {
            table,
            index,
            entry_file_offset,
            library: None,
            library_ordinal: None,
            weak: false,
            addend: 0,
            opcode_tables: Vec::new(),
            address: None,
            export_flags: None,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Reexport {
    pub library_ordinal: u64,
    /// `None` when the ordinal names no dylib load command.
    pub library: Option<String>,
    /// The name in the other library; empty when it is the export's own.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub imported_name: String,
}

/// A stub or pointer slot that receives an import.
#[derive(Debug, Clone, Serialize)]
pub struct Binding {
    /// Unslid virtual address of the stub or slot.
    pub address: u64,
    /// `stub`, `non_lazy_symbol_pointer`, `lazy_symbol_pointer`,
    /// `lazy_dylib_symbol_pointer`, or `bound_pointer` for a slot only a
    /// chained or opcode bind names.
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// The tables that name the slot.
    pub tables: Vec<&'static str>,
}

fn flag(linkage: &mut Linkage, flag: &'static str) {
    if !linkage.flags.contains(&flag) {
        linkage.flags.push(flag);
    }
}

fn issue(linkage: &mut Linkage, issue: &'static str) {
    if !linkage.issues.contains(&issue) {
        linkage.issues.push(issue);
    }
}

/// `SymbolRow::library_ordinal` keeps the nlist byte: 0xff main executable,
/// 0xfe flat lookup. A weak lookup or a wide ordinal has no such byte.
fn ordinal_byte(ordinal: i32) -> Option<u8> {
    match ordinal {
        -1 => Some(0xff),
        -2 => Some(0xfe),
        0..=0xfd => Some(ordinal as u8),
        _ => None,
    }
}

/// A name cut to `MAX_NAME_CHARS` characters, as the symbol table reader
/// cuts its names, and whether it was cut.
fn bounded_name(name: &str) -> (String, bool) {
    match name.char_indices().nth(MAX_NAME_CHARS) {
        Some((end, _)) => (name[..end].to_owned(), true),
        None => (name.to_owned(), false),
    }
}

fn demangled(name: &str) -> (Option<String>, Option<&'static str>) {
    // The name-only decoding; the page decodes the rows it keeps in full
    // (`Reader::offer`).
    match name.strip_prefix('_').and_then(demangle_name_only) {
        Some((text, scheme)) => (Some(text), Some(scheme)),
        None => (None, None),
    }
}

/// The first section in load-command order at each range boundary. Looking
/// up a slot by address must stay logarithmic even for overlapping ranges.
struct SectionIndex(Vec<(u64, Option<usize>)>);

impl SectionIndex {
    fn new(ranges: impl Iterator<Item = (u64, u64)>) -> Self {
        let mut events = Vec::new();
        for (index, (start, size)) in ranges.enumerate() {
            if size == 0 {
                continue;
            }
            events.push((start, index, true));
            // The old containment test used address - start < size. If
            // the exclusive end overflows, u64::MAX is still covered.
            if let Some(end) = start.checked_add(size) {
                events.push((end, index, false));
            }
        }
        events.sort_unstable();
        let mut active = BTreeSet::new();
        let mut boundaries = Vec::with_capacity(events.len());
        for (at, index, enter) in events {
            if enter {
                active.insert(index);
            } else {
                active.remove(&index);
            }
            boundaries.push((at, active.first().copied()));
        }
        Self(boundaries)
    }

    fn at(&self, address: u64) -> Option<usize> {
        // At a shared boundary, use the state after all starts and ends.
        let end = self.0.partition_point(|&(start, _)| {
            #[cfg(test)]
            JOIN_PROBES.set(JOIN_PROBES.get() + 1);
            start <= address
        });
        self.0[..end].last()?.1
    }

    fn file_backed(layout: &Layout) -> Self {
        Self::new(
            layout
                .sections
                .iter()
                .map(|s| s.address.map_or((0, 0), |start| (start, s.file_size))),
        )
    }

    fn section_at(&self, layout: &Layout, address: u64) -> Option<String> {
        let section = &layout.sections[self.at(address)?];
        Some(format!(
            "{},{}",
            section.segment.as_deref().unwrap_or_default(),
            section.name
        ))
    }
}

/// The address of the Mach-O header: the `__TEXT` segment, or the segment
/// that maps file offset 0.
fn image_base(layout: &Layout) -> Option<u64> {
    layout
        .segments
        .iter()
        .find(|segment| segment.name == "__TEXT")
        .or_else(|| {
            layout
                .segments
                .iter()
                .find(|segment| segment.file_offset == 0)
        })
        .and_then(|segment| segment.address)
}

/// Rows being joined, by name.
struct Joined {
    rows: Vec<SymbolRow>,
    by_name: HashMap<String, usize>,
    /// Slots per row, by address.
    slots: Vec<BTreeMap<u64, Binding>>,
    name_bytes: usize,
    bounded: bool,
}

impl Joined {
    fn linkage(&mut self, row: usize) -> &mut Linkage {
        self.rows[row].linkage.get_or_insert_with(Box::default)
    }

    /// Add a row, unless the bounds are reached.
    fn push(&mut self, row: SymbolRow) -> Option<usize> {
        let bytes = row.name.len() + row.demangled.as_ref().map_or(0, String::len);
        if self.rows.len() >= MAX_LINKAGE_ROWS || self.name_bytes + bytes > MAX_LINKAGE_NAME_BYTES {
            self.bounded = true;
            return None;
        }
        self.name_bytes += bytes;
        let index = self.rows.len();
        self.by_name.entry(row.name.clone()).or_insert(index);
        self.rows.push(row);
        self.slots.push(BTreeMap::new());
        Some(index)
    }

    fn bind(&mut self, row: usize, address: u64, kind: &'static str, table: &'static str) {
        let slot = self.slots[row].entry(address).or_insert_with(|| Binding {
            address,
            kind,
            section: None,
            tables: Vec::new(),
        });
        // A pointer section's own kind says more than a bare bind.
        if slot.kind == "bound_pointer" {
            slot.kind = kind;
        }
        if !slot.tables.contains(&table) {
            slot.tables.push(table);
        }
    }

    fn finish_bindings(&mut self, layout: &Layout, fixups: &[FixupSection]) {
        let file_index = LazyCell::new(|| SectionIndex::file_backed(layout));
        let fixup_index =
            LazyCell::new(|| SectionIndex::new(fixups.iter().map(|s| (s.address, s.size))));
        for (row, slots) in self.rows.iter_mut().zip(self.slots.drain(..)) {
            if slots.is_empty() {
                continue;
            }
            let linkage = row.linkage.get_or_insert_with(Box::default);
            let mut bindings: Vec<Binding> = slots.into_values().collect();
            // Stubs first: the address a call goes through.
            bindings.sort_by_key(|binding| (binding.kind != "stub", binding.address));
            linkage.bindings_total = bindings.len();
            bindings.truncate(MAX_BINDINGS_PER_ROW);
            for binding in &mut bindings {
                // Preserve the first table's section, even when the other
                // table names the same slot. Only format retained labels.
                binding.section = if binding.tables[0] == "indirect_symbols" {
                    file_index.section_at(layout, binding.address)
                } else {
                    fixup_index.at(binding.address).map(|index| {
                        let section = &fixups[index];
                        format!("{},{}", section.segment, section.name)
                    })
                };
            }
            linkage.bindings = bindings;
        }
    }
}

/// A new import or export row whose primary record is `source`.
fn new_row(name: &str, role: SymbolRole, source: &LinkSource) -> SymbolRow {
    let (name, truncated) = bounded_name(name);
    let (demangled, demangle_scheme) = demangled(&name);
    let mut linkage = Linkage::default();
    if truncated {
        issue(&mut linkage, "name_truncated");
    }
    SymbolRow {
        table: source.table,
        index: u32::try_from(source.index).unwrap_or(u32::MAX),
        entry_file_offset: source.entry_file_offset.unwrap_or(0),
        name_file_offset: None,
        demangled,
        demangle_scheme,
        name,
        address: None,
        size: None,
        kind: if role == SymbolRole::Import {
            "undefined"
        } else {
            "section_defined"
        },
        binding: "global",
        section: None,
        role,
        library: None,
        library_ordinal: None,
        slots: Vec::new(),
        slots_truncated: false,
        linkage: Some(Box::new(linkage)),
    }
}

/// Read the joined imports or exports of a Mach-O image and offer them to
/// `reader`, which filters and pages them.
pub(super) fn read(reader: &mut Reader<'_>, layout: &Layout, mach: &Mach) -> Result<()> {
    let view = reader.query.view;
    ensure!(
        matches!(view, SymbolView::Imports | SymbolView::Exports),
        "the Mach-O linkage join serves the imports and exports views"
    );
    let base = reader.source.base;
    // The symbol table rows of the view, unpaged.
    let query = SymbolQuery {
        view,
        name_contains: None,
        ignore_case: false,
    };
    let mut nlist = Reader {
        source: &mut *reader.source,
        query: &query,
        needle: None,
        offset: 0,
        limit: MAX_LINKAGE_ROWS,
        matched: 0,
        rows: Vec::new(),
        tables: Vec::new(),
        warnings: Vec::new(),
        partial: false,
        budget: reader.budget,
        budget_spent: reader.budget_spent,
        packed_relocations: None,
        keep_bytes: MAX_LINKAGE_NAME_BYTES,
        full: None,
        underscored: true,
    };
    nlist.mach(mach)?;
    let nlist_bounded = nlist.matched > nlist.rows.len();
    let (nlist_rows, nlist_tables, nlist_warnings) = (nlist.rows, nlist.tables, nlist.warnings);
    reader.budget = nlist.budget;
    reader.budget_spent = nlist.budget_spent;
    reader.partial |= nlist.partial;
    reader.tables.extend(nlist_tables);
    reader.warnings.extend(nlist_warnings);

    let mut joined = Joined {
        rows: Vec::new(),
        by_name: HashMap::new(),
        slots: Vec::new(),
        name_bytes: 0,
        bounded: nlist_bounded,
    };
    // Symbol table index -> joined row, for the indirect symbol table.
    let mut by_symbol: HashMap<u32, usize> = HashMap::new();
    for mut row in nlist_rows {
        let mut source =
            LinkSource::new("symtab", u64::from(row.index), Some(row.entry_file_offset));
        source.library = row.library.clone();
        source.library_ordinal = row.library_ordinal.map(i32::from);
        source.weak = row.binding == "weak";
        if let Some(&existing) = joined.by_name.get(&row.name) {
            by_symbol.insert(row.index, existing);
            joined.linkage(existing).add_source(source);
            continue;
        }
        let mut linkage = Linkage::default();
        if source.weak {
            flag(
                &mut linkage,
                if view == SymbolView::Imports {
                    "weak_import"
                } else {
                    "weak_definition"
                },
            );
        }
        // A two-level ordinal that names no dylib load command.
        if row.library_ordinal.is_some() && row.library.is_none() {
            issue(&mut linkage, "library_ordinal_out_of_range");
        }
        linkage.add_source(source);
        row.linkage = Some(Box::new(linkage));
        let symbol = row.index;
        if let Some(index) = joined.push(row) {
            by_symbol.insert(symbol, index);
        }
    }

    if view == SymbolView::Imports {
        imports(reader, layout, mach, base, &mut joined, &by_symbol)?;
    } else {
        exports(reader, layout, mach, base, &mut joined)?;
    }
    if joined.bounded {
        reader.partial = true;
        reader.warnings.push(format!(
            "The joined Mach-O {} exceed {MAX_LINKAGE_ROWS} rows or {MAX_LINKAGE_NAME_BYTES} \
             name bytes; the rest were not listed.",
            if view == SymbolView::Imports {
                "imports"
            } else {
                "exports"
            }
        ));
    }
    let mut truncated = 0_usize;
    for row in joined.rows {
        if row
            .linkage
            .as_ref()
            .is_some_and(|detail| detail.sources_total > MAX_SOURCES_PER_ROW)
        {
            truncated += 1;
        }
        reader.offer(row);
    }
    if truncated != 0 {
        reader.partial = true;
        // Keep the reason visible even if damaged tables filled the warning page.
        reader.warnings.insert(
            0,
            format!(
                "{truncated} Mach-O rows have more than {MAX_SOURCES_PER_ROW} sources. \
                 Only the first {MAX_SOURCES_PER_ROW} are listed. See sources_total on each row."
            ),
        );
    }
    Ok(())
}

fn imports(
    reader: &mut Reader<'_>,
    layout: &Layout,
    mach: &Mach,
    base: u64,
    joined: &mut Joined,
    by_symbol: &HashMap<u32, usize>,
) -> Result<()> {
    // Loader fixups: the chained import table or the bind opcodes.
    let mut fixup_sections = Vec::new();
    if !mach.endian.little {
        reader.partial = true;
        reader.tables.push(TableSummary {
            table: "loader_fixups",
            state: "unsupported",
            entries: 0,
            file_offset: None,
            entry_size: None,
        });
        reader
            .warnings
            .push("Loader fixups of a big-endian Mach-O image are not read.".to_owned());
    } else {
        let size = reader.source.size;
        let budget = reader.budget;
        let cell = RefCell::new(&mut *reader.source);
        let read = |offset: u64, buffer: &mut [u8]| -> Result<()> {
            let read = cell.borrow_mut().read_into(offset, buffer)?;
            ensure!(read == buffer.len(), "read beyond the image");
            Ok(())
        };
        let table = macho_fixups::decode_with_read_budget(&read, size, budget);
        let name = match table.source {
            Some(FixupSource::ChainedFixups) => "chained_fixups",
            Some(FixupSource::DyldInfoOpcodes) => "dyld_info_binds",
            Some(FixupSource::FirmwareChainStarts) => "firmware_chain_starts",
            None => "loader_fixups",
        };
        let state = match table.status {
            FixupStatus::Absent => "absent",
            FixupStatus::Complete => "present",
            FixupStatus::Partial => "partial",
            FixupStatus::Unsupported => "unsupported",
            FixupStatus::Failed => "failed",
        };
        reader.tables.push(TableSummary {
            table: name,
            state,
            entries: table.imports.len() as u64,
            file_offset: None,
            entry_size: None,
        });
        if !matches!(table.status, FixupStatus::Absent | FixupStatus::Complete) {
            reader.partial = true;
        }
        for warning in table.warnings.iter().take(16) {
            reader.warnings.push(format!("loader fixups: {warning}"));
        }
        // Import index -> joined row.
        let mut rows: Vec<Option<usize>> = Vec::with_capacity(table.imports.len());
        let mut unnamed = 0_usize;
        for (index, import) in table.imports.iter().enumerate() {
            let Some(import_name) = import.name.as_deref() else {
                unnamed += 1;
                rows.push(None);
                continue;
            };
            let mut source = LinkSource::new(
                name,
                index as u64,
                import.record_offset.map(|offset| base + offset),
            );
            source.library = import.library.clone();
            source.library_ordinal = Some(import.library_ordinal);
            source.weak = import.weak;
            source.addend = import.addend;
            for (bit, stream) in [
                (macho_fixups::OPCODE_BIND, "bind"),
                (macho_fixups::OPCODE_WEAK_BIND, "weak_bind"),
                (macho_fixups::OPCODE_LAZY_BIND, "lazy_bind"),
            ] {
                if import.opcode_tables & bit != 0 {
                    source.opcode_tables.push(stream);
                }
            }
            let out_of_range = import.library.is_none();
            let row = match joined.by_name.get(import_name) {
                Some(&row) => Some(row),
                None => joined.push(new_row(import_name, SymbolRole::Import, &source)),
            };
            let Some(row) = row else {
                rows.push(None);
                continue;
            };
            rows.push(Some(row));
            let symbol_row = &mut joined.rows[row];
            if symbol_row.library.is_none() {
                symbol_row.library = import.library.clone();
                symbol_row.library_ordinal = ordinal_byte(import.library_ordinal);
            }
            let conflict = import.library.is_some()
                && symbol_row.library.is_some()
                && symbol_row.library != import.library;
            if import.weak {
                symbol_row.binding = "weak";
            }
            let linkage = joined.linkage(row);
            if import.weak {
                flag(linkage, "weak_import");
            }
            if out_of_range {
                issue(linkage, "library_ordinal_out_of_range");
            }
            if conflict {
                issue(linkage, "library_conflict");
            }
            linkage.add_source(source);
        }
        if unnamed != 0 {
            reader.partial = true;
            reader.warnings.push(format!(
                "{unnamed} loader fixup imports have no readable name and are not listed."
            ));
        }
        for fixup in &table.fixups {
            let FixupTarget::Bind { import, .. } = fixup.target else {
                continue;
            };
            let Some(&Some(row)) = rows.get(import as usize) else {
                continue;
            };
            joined.bind(row, fixup.location, "bound_pointer", name);
        }
        fixup_sections = table.sections;
    }

    // The indirect symbol table: stubs and symbol pointers.
    let indirect = mach.dysymtab.as_ref().and_then(|table| table.indirect);
    let (entries, partial) = match indirect {
        Some((_, count)) if count != 0 => {
            macho_indirect_entries(&mut *reader.source, mach, MAX_INDIRECT_ENTRIES)?
        }
        _ => (Vec::new(), false),
    };
    reader.tables.push(TableSummary {
        table: "indirect_symbols",
        state: match indirect {
            Some((_, count)) if count != 0 && partial => "partial",
            Some((_, count)) if count != 0 => "present",
            _ => "absent",
        },
        entries: indirect.map_or(0, |(_, count)| u64::from(count)),
        file_offset: indirect.map(|(offset, _)| base + offset),
        entry_size: indirect.map(|_| 4),
    });
    if partial {
        reader.partial = true;
        reader.warnings.push(
            "The indirect symbol table or a stub or symbol pointer section is damaged or \
             exceeds a read bound; some stubs and pointers were not read."
                .to_owned(),
        );
    }
    let mut has_indirect = vec![false; joined.rows.len()];
    for entry in entries {
        // Only entries that name an undefined external symbol are imports;
        // others point at this image's own definitions.
        let Some(&row) = by_symbol.get(&entry.symbol) else {
            continue;
        };
        let kind = match entry.section_type {
            0x6 => "non_lazy_symbol_pointer",
            0x7 => "lazy_symbol_pointer",
            0x8 => "stub",
            0x10 => "lazy_dylib_symbol_pointer",
            _ => "bound_pointer",
        };
        joined.bind(row, entry.address, kind, "indirect_symbols");
        #[cfg(test)]
        JOIN_PROBES.set(JOIN_PROBES.get() + 1);
        if !has_indirect[row] {
            has_indirect[row] = true;
            joined.linkage(row).add_source(LinkSource::new(
                "indirect_symbols",
                entry.entry,
                indirect.map(|(offset, _)| base + offset + entry.entry * 4),
            ));
        }
    }
    joined.finish_bindings(layout, &fixup_sections);
    Ok(())
}

fn exports(
    reader: &mut Reader<'_>,
    layout: &Layout,
    mach: &Mach,
    base: u64,
    joined: &mut Joined,
) -> Result<()> {
    // dyld reads LC_DYLD_EXPORTS_TRIE when present, else LC_DYLD_INFO.
    let trie = mach
        .export_tries
        .iter()
        .find(|trie| trie.command == "LC_DYLD_EXPORTS_TRIE")
        .or_else(|| mach.export_tries.first())
        .copied();
    if mach
        .export_tries
        .iter()
        .any(|other| Some((other.offset, other.size)) != trie.map(|trie| (trie.offset, trie.size)))
    {
        reader.partial = true;
        reader.warnings.push(
            "The load commands declare more than one export trie; only the one dyld reads \
             (LC_DYLD_EXPORTS_TRIE first) was read."
                .to_owned(),
        );
    }
    let Some(trie) = trie else {
        reader.tables.push(TableSummary {
            table: "export_trie",
            state: "absent",
            entries: 0,
            file_offset: None,
            entry_size: None,
        });
        return Ok(());
    };
    let summary = |state, entries| TableSummary {
        table: "export_trie",
        state,
        entries,
        file_offset: Some(base + trie.offset),
        entry_size: None,
    };
    if trie.size > u64::from(dyld_symbols::MAX_TRIE_BYTES) {
        reader.partial = true;
        reader.tables.push(summary("unreadable", 0));
        reader.warnings.push(format!(
            "The export trie is {} bytes, above the {} byte read bound.",
            trie.size,
            dyld_symbols::MAX_TRIE_BYTES
        ));
        return Ok(());
    }
    let Some(bytes) = reader.read_table("export trie", trie.offset, trie.size) else {
        reader.tables.push(summary("unreadable", 0));
        return Ok(());
    };
    let Some(image_base) = image_base(layout) else {
        reader.partial = true;
        reader.tables.push(summary("unreadable", 0));
        reader.warnings.push(
            "The export trie was not read: no segment maps the Mach-O header, so its offsets \
             have no base address."
                .to_owned(),
        );
        return Ok(());
    };
    let walk = dyld_symbols::walk_export_trie(
        &bytes,
        image_base,
        &mach.libraries,
        dyld_symbols::MAX_EXPORTS,
    );
    reader.tables.push(summary(
        if walk.complete { "present" } else { "partial" },
        walk.exports.len() as u64,
    ));
    if !walk.complete {
        reader.partial = true;
        for message in &walk.issues {
            reader.warnings.push(format!("export trie: {message}"));
        }
    }
    let listed = joined.rows.len();
    let mut in_trie = vec![false; listed];
    let sections = LazyCell::new(|| SectionIndex::file_backed(layout));
    for (index, export) in walk.exports.iter().enumerate() {
        let mut source = LinkSource::new(
            "export_trie",
            index as u64,
            Some(base + trie.offset + export.node as u64),
        );
        source.export_flags = Some(export.flags);
        let mut address = None;
        let mut kind = "regular";
        let mut extra = Linkage::default();
        match &export.kind {
            ExportKind::Regular { address: at } => address = Some(*at),
            ExportKind::ThreadLocal { address: at } => {
                address = Some(*at);
                kind = "thread_local";
                flag(&mut extra, "thread_local");
            }
            ExportKind::Absolute { value } => {
                kind = "absolute";
                flag(&mut extra, "absolute");
                extra.absolute_value = Some(*value);
            }
            ExportKind::Reexport {
                library_ordinal,
                library,
                imported_name,
            } => {
                kind = "reexport";
                flag(&mut extra, "reexport");
                if library.is_none() {
                    issue(&mut extra, "library_ordinal_out_of_range");
                }
                source.library = library.clone();
                source.library_ordinal = i32::try_from(*library_ordinal).ok();
                extra.reexport = Some(Reexport {
                    library_ordinal: *library_ordinal,
                    library: library.clone(),
                    imported_name: bounded_name(imported_name).0,
                });
            }
            ExportKind::StubAndResolver { stub, resolver } => {
                address = Some(*stub);
                kind = "stub_and_resolver";
                flag(&mut extra, "stub_and_resolver");
                extra.resolver_address = Some(*resolver);
            }
        }
        if export.flags & EXPORT_SYMBOL_FLAGS_WEAK_DEFINITION != 0 {
            flag(&mut extra, "weak_definition");
            source.weak = true;
        }
        source.address = address;
        let row = match joined.by_name.get(bounded_name(&export.name).0.as_str()) {
            Some(&row) => row,
            None => {
                let mut row = new_row(&export.name, SymbolRole::Export, &source);
                row.kind = kind;
                row.address = address;
                row.section = address.and_then(|address| sections.section_at(layout, address));
                if let Some(reexport) = &extra.reexport {
                    row.library = reexport.library.clone();
                    row.library_ordinal = u8::try_from(reexport.library_ordinal).ok();
                }
                match joined.push(row) {
                    Some(row) => row,
                    None => continue,
                }
            }
        };
        if let Some(seen) = in_trie.get_mut(row) {
            *seen = true;
        }
        let symbol_row = &mut joined.rows[row];
        if extra.flags.contains(&"weak_definition") {
            symbol_row.binding = "weak";
        }
        let mismatch = row < listed
            && address.is_some()
            && symbol_row.address.is_some()
            && symbol_row.address != address;
        let linkage = joined.linkage(row);
        for name in extra.flags {
            flag(linkage, name);
        }
        for name in extra.issues {
            issue(linkage, name);
        }
        if mismatch {
            issue(linkage, "address_mismatch");
        }
        if extra.reexport.is_some() {
            linkage.reexport = extra.reexport;
        }
        if extra.resolver_address.is_some() {
            linkage.resolver_address = extra.resolver_address;
        }
        if extra.absolute_value.is_some() {
            linkage.absolute_value = extra.absolute_value;
        }
        linkage.add_source(source);
    }
    // A global definition of the symbol table that a whole trie leaves out
    // is visible to static linking only: dyld does not bind to it.
    if walk.complete {
        for (row, seen) in in_trie.into_iter().enumerate() {
            if !seen {
                issue(joined.linkage(row), "not_in_export_trie");
            }
        }
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/fixtures/macho_fixups/builder.rs"]
mod test_builder;

#[cfg(test)]
mod tests {
    use super::test_builder::{self as builder, Fixups, Import, SegmentStarts};
    use crate::{
        macho_fixups::format,
        nav_format::{Source, ViewOrigin},
        symbols::{
            MAX_CALL_TABLE_BYTES, SymbolOutcome, SymbolPage, SymbolQuery, SymbolRow, SymbolStatus,
            page_from_source,
        },
    };

    const BASE: u64 = 0x1_0000_0000;

    #[test]
    fn section_index_keeps_the_first_match_at_overlaps_and_range_ends() {
        let ranges = [(8, 2), (8, 5), (4, 12), (2, 0), (16, 1), (u64::MAX - 3, 4)];
        let index = super::SectionIndex::new(ranges.iter().copied());
        for address in (0..20).chain(u64::MAX - 5..=u64::MAX) {
            assert_eq!(
                index.at(address),
                ranges
                    .iter()
                    .position(|&(start, size)| address >= start && address - start < size)
            );
        }
    }

    fn page(bytes: Vec<u8>, view: &str, query: Option<&str>, offset: usize) -> SymbolPage {
        let mut source = Source::from_bytes(bytes);
        let query = SymbolQuery {
            view: view.parse().unwrap(),
            name_contains: query.map(str::to_owned),
            ignore_case: false,
        };
        let id = "0".repeat(64);
        match page_from_source(
            &mut source,
            ViewOrigin::Binary,
            &id,
            &query,
            offset,
            2,
            MAX_CALL_TABLE_BYTES,
        )
        .unwrap()
        {
            SymbolOutcome::Page(page) => *page,
            SymbolOutcome::Unsupported { message, .. } => panic!("unsupported: {message}"),
        }
    }

    fn all(bytes: &[u8], view: &str) -> (SymbolPage, Vec<SymbolRow>) {
        let mut rows = Vec::new();
        let mut offset = 0;
        loop {
            let mut next = page(bytes.to_vec(), view, None, offset);
            rows.append(&mut next.symbols);
            match next.next_offset {
                Some(at) => offset = at,
                None => return (next, rows),
            }
        }
    }

    fn row<'a>(rows: &'a [SymbolRow], name: &str) -> &'a SymbolRow {
        rows.iter()
            .find(|row| row.name == name)
            .unwrap_or_else(|| panic!("missing {name}: {rows:#?}"))
    }

    fn state(page: &SymbolPage, table: &str) -> &'static str {
        page.tables
            .iter()
            .find(|summary| summary.table == table)
            .map(|summary| summary.state)
            .unwrap_or_else(|| panic!("no {table} table: {:?}", page.tables))
    }

    fn uleb(mut value: u64) -> Vec<u8> {
        let mut bytes = Vec::new();
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            if value == 0 {
                bytes.push(byte);
                return bytes;
            }
            bytes.push(byte | 0x80);
        }
    }

    /// A two-level export trie: the root holds one edge per name, each to a
    /// leaf with `terminal` (flags and payload, as `<mach-o/loader.h>`
    /// encodes them) and no children.
    fn trie(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        let root = 2 + entries
            .iter()
            .map(|(name, _)| name.len() + 2)
            .sum::<usize>();
        let mut leaves = Vec::new();
        let mut edges = Vec::new();
        for (name, terminal) in entries {
            let at = root + leaves.len();
            assert!(at < 0x80, "the fixture keeps one-byte child offsets");
            edges.extend_from_slice(name.as_bytes());
            edges.push(0);
            edges.push(at as u8);
            leaves.extend(uleb(terminal.len() as u64));
            leaves.extend_from_slice(terminal);
            leaves.push(0);
        }
        let mut bytes = vec![0, entries.len() as u8];
        bytes.extend(edges);
        assert_eq!(bytes.len(), root);
        bytes.extend(leaves);
        bytes
    }

    fn terminal(flags: u64, fields: &[u64], text: Option<&str>) -> Vec<u8> {
        let mut bytes = uleb(flags);
        for field in fields {
            bytes.extend(uleb(*field));
        }
        if let Some(text) = text {
            bytes.extend_from_slice(text.as_bytes());
            bytes.push(0);
        }
        bytes
    }

    /// Exports of a stripped image: no symbol table, only the trie, with
    /// every kind of terminal the loader header defines.
    #[test]
    fn export_trie_rows_carry_kind_flags_reexports_and_resolvers() {
        let exports = trie(&[
            ("_regular", terminal(0, &[0x1000], None)),
            ("_weakdef", terminal(0x04, &[0x1010], None)),
            ("_reexp", terminal(0x08, &[2], Some("_original"))),
            ("_badreexp", terminal(0x08, &[9], Some(""))),
            ("_resolved", terminal(0x10, &[0x1020, 0x1030], None)),
            ("_tlv", terminal(0x01, &[0x4000], None)),
            ("_abs", terminal(0x02, &[0x1234], None)),
        ]);
        let bytes = builder::image_with_exports(
            builder::CPU_TYPE_ARM64,
            0,
            BASE,
            Fixups::None,
            &[],
            &exports,
        );
        let (page, rows) = all(&bytes, "exports");
        assert_eq!(page.status, SymbolStatus::Complete, "{:?}", page.warnings);
        assert_eq!(state(&page, "symtab"), "absent");
        assert_eq!(state(&page, "export_trie"), "present");
        assert!(page.not_read.is_empty());
        // The trie lists names in order; every row is the trie's own.
        let names: Vec<_> = rows.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "_abs",
                "_badreexp",
                "_reexp",
                "_regular",
                "_resolved",
                "_tlv",
                "_weakdef"
            ]
        );
        let trie_offset = page
            .tables
            .iter()
            .find(|summary| summary.table == "export_trie")
            .and_then(|summary| summary.file_offset)
            .unwrap();
        assert_eq!(trie_offset, builder::LINKEDIT + 16);

        let regular = row(&rows, "_regular");
        assert_eq!(regular.table, "export_trie");
        assert_eq!(regular.address, Some(BASE + 0x1000));
        assert_eq!(regular.kind, "regular");
        assert_eq!(regular.section.as_deref(), Some("__TEXT,__text"));
        let linkage = regular.linkage.as_deref().unwrap();
        assert_eq!(linkage.sources.len(), 1);
        assert_eq!(linkage.sources[0].table, "export_trie");
        assert_eq!(linkage.sources[0].address, Some(BASE + 0x1000));
        // The leaf of `_regular` is the fourth one: the entry offset is the
        // terminal node in the file.
        let leaf = regular.entry_file_offset - trie_offset;
        assert_eq!(
            &exports[leaf as usize..leaf as usize + 4],
            &[3, 0, 0x80, 0x20]
        );

        let weak = row(&rows, "_weakdef");
        assert_eq!(weak.binding, "weak");
        assert_eq!(weak.linkage.as_deref().unwrap().flags, ["weak_definition"]);

        let reexport = row(&rows, "_reexp");
        assert_eq!((reexport.kind, reexport.address), ("reexport", None));
        assert_eq!(reexport.library.as_deref(), Some(builder::LIBRARIES[1]));
        let detail = reexport.linkage.as_deref().unwrap();
        assert_eq!(detail.flags, ["reexport"]);
        let target = detail.reexport.as_ref().unwrap();
        assert_eq!(target.imported_name, "_original");
        assert_eq!(target.library_ordinal, 2);

        // An ordinal past the dylib load commands is kept and flagged.
        let bad = row(&rows, "_badreexp");
        let detail = bad.linkage.as_deref().unwrap();
        assert_eq!(detail.issues, ["library_ordinal_out_of_range"]);
        assert_eq!(detail.reexport.as_ref().unwrap().library, None);
        assert_eq!(bad.library, None);

        let resolved = row(&rows, "_resolved");
        assert_eq!(resolved.address, Some(BASE + 0x1020));
        let detail = resolved.linkage.as_deref().unwrap();
        assert_eq!(detail.flags, ["stub_and_resolver"]);
        assert_eq!(detail.resolver_address, Some(BASE + 0x1030));

        let tlv = row(&rows, "_tlv");
        assert_eq!(
            (tlv.kind, tlv.address),
            ("thread_local", Some(BASE + 0x4000))
        );

        let absolute = row(&rows, "_abs");
        assert_eq!((absolute.kind, absolute.address), ("absolute", None));
        assert_eq!(
            absolute.linkage.as_deref().unwrap().absolute_value,
            Some(0x1234)
        );

        // The query filters joined rows and the page is bounded.
        let filtered = page_of(&bytes, "exports", "reexp");
        assert_eq!(filtered.total, 2);
        assert_eq!(filtered.symbols.len(), 2);
    }

    fn page_of(bytes: &[u8], view: &str, query: &str) -> SymbolPage {
        page(bytes.to_vec(), view, Some(query), 0)
    }

    /// A damaged trie is a partial table with the reason, and the exports
    /// decoded before the damage are kept.
    #[test]
    fn malformed_export_tries_are_partial_not_empty() {
        let mut exports = trie(&[
            ("_kept", terminal(0, &[0x1000], None)),
            ("_lost", terminal(0, &[0x1010], None)),
        ]);
        // The second edge's child offset points past the trie.
        let edge = exports.iter().position(|&byte| byte == b'_').unwrap() + "_kept".len() + 2;
        let lost = edge + "_lost".len() + 1;
        exports[lost] = 0x7f;
        let bytes = builder::image_with_exports(
            builder::CPU_TYPE_ARM64,
            0,
            BASE,
            Fixups::None,
            &[],
            &exports,
        );
        let (page, rows) = all(&bytes, "exports");
        assert_eq!(page.status, SymbolStatus::Partial);
        assert_eq!(state(&page, "export_trie"), "partial");
        assert!(
            page.warnings
                .iter()
                .any(|warning| warning.contains("outside the trie")),
            "{:?}",
            page.warnings
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name, "_kept");
    }

    /// Imports of the chained fixups import table: library by ordinal, weak
    /// flag, the slots each chain binds, and an ordinal with no dylib.
    #[test]
    fn chained_imports_report_libraries_weak_flags_and_bound_slots() {
        // DYLD_CHAINED_PTR_64 binds: ordinal, addend 0, next in 4-byte units.
        let bind = |ordinal: u64, next: u64| ordinal | next << 51 | 1 << 63;
        let starts = SegmentStarts {
            page_size: 0x4000,
            pointer_format: format::PTR_64,
            segment_offset: builder::DATA,
            max_valid_pointer: 0,
            page_count: 1,
            page_starts: vec![0],
        };
        let names = b"\0_first\0_second\0_orphan\0";
        let blob = builder::chained(
            &[None, Some(starts), None],
            1,
            &[
                Import::Plain(1, false, 1),
                Import::Plain(2, true, 8),
                Import::Plain(9, false, 16),
            ],
            0,
            names,
        );
        let imports_offset = u32::from_le_bytes(blob[8..12].try_into().unwrap()) as u64;
        let bytes = builder::image(
            builder::CPU_TYPE_ARM64,
            0,
            BASE,
            Fixups::Chained(blob),
            &[
                builder::slot64(builder::DATA, bind(0, 2)),
                builder::slot64(builder::DATA + 8, bind(1, 2)),
                builder::slot64(builder::DATA + 16, bind(0, 0)),
            ],
        );
        let (whole, rows) = all(&bytes, "imports");
        assert_eq!(whole.status, SymbolStatus::Complete, "{:?}", whole.warnings);
        assert_eq!(state(&whole, "chained_fixups"), "present");
        assert_eq!(state(&whole, "indirect_symbols"), "absent");
        assert_eq!(rows.len(), 3);

        let first = row(&rows, "_first");
        assert_eq!((first.table, first.index), ("chained_fixups", 0));
        assert_eq!(first.entry_file_offset, builder::LINKEDIT + imports_offset);
        assert_eq!(first.library.as_deref(), Some(builder::LIBRARIES[0]));
        assert_eq!(first.library_ordinal, Some(1));
        assert_eq!(first.address, None);
        let detail = first.linkage.as_deref().unwrap();
        assert_eq!(detail.sources[0].library_ordinal, Some(1));
        // Both slots of the chain that bind `_first`, in address order.
        let slots: Vec<_> = detail
            .bindings
            .iter()
            .map(|binding| (binding.address, binding.kind, binding.section.as_deref()))
            .collect();
        assert_eq!(
            slots,
            [
                (
                    BASE + builder::DATA,
                    "bound_pointer",
                    Some("__DATA_CONST,__const")
                ),
                (
                    BASE + builder::DATA + 16,
                    "bound_pointer",
                    Some("__DATA_CONST,__const")
                ),
            ]
        );
        assert_eq!(detail.bindings_total, 2);

        let second = row(&rows, "_second");
        assert_eq!(second.binding, "weak");
        assert_eq!(
            second.entry_file_offset,
            builder::LINKEDIT + imports_offset + 4
        );
        let detail = second.linkage.as_deref().unwrap();
        assert_eq!(detail.flags, ["weak_import"]);
        assert!(detail.sources[0].weak);
        assert_eq!(detail.bindings[0].address, BASE + builder::DATA + 8);

        let orphan = row(&rows, "_orphan");
        assert_eq!(orphan.library, None);
        let detail = orphan.linkage.as_deref().unwrap();
        assert_eq!(detail.issues, ["library_ordinal_out_of_range"]);
        assert_eq!(detail.sources[0].library_ordinal, Some(9));
        assert!(detail.bindings.is_empty());

        // Pages of two keep their order and total.
        let second_page = page(bytes.clone(), "imports", None, 2);
        assert_eq!((second_page.total, second_page.symbols.len()), (3, 1));
        assert_eq!(second_page.next_offset, None);
    }

    /// Imports of the bind, weak-bind and lazy-bind opcode streams of
    /// `LC_DYLD_INFO_ONLY`, one row per name with each distinct bind kept
    /// as a source.
    #[test]
    fn dyld_info_binds_name_their_streams_and_ordinals() {
        // BIND: ordinal 1, "_puts", pointer, segment 1 offset 0x10, bind,
        // addend -4, bind, DONE.
        let mut bind = vec![0x11, 0x40];
        bind.extend_from_slice(b"_puts\0");
        bind.extend_from_slice(&[0x51, 0x71, 0x10, 0x90, 0x60, 0x7c, 0x90, 0x00]);
        // WEAK BIND: "_weak" at segment 1 offset 0x20.
        let mut weak = vec![0x40];
        weak.extend_from_slice(b"_weak\0");
        weak.extend_from_slice(&[0x51, 0x71, 0x20, 0x90, 0x00]);
        // LAZY BIND: segment 1 offset 0x28, flat lookup, "_lazy", and
        // "_puts" again at 0x30 with ordinal 1.
        let mut lazy = vec![0x71, 0x28, 0x3e, 0x40];
        lazy.extend_from_slice(b"_lazy\0");
        lazy.extend_from_slice(&[0x90, 0x00, 0x71, 0x30, 0x11, 0x40]);
        lazy.extend_from_slice(b"_puts\0");
        lazy.extend_from_slice(&[0x90, 0x00, 0x00]);
        let (bind_len, weak_len) = (bind.len() as u64, weak.len() as u64);
        let bytes = builder::image(
            builder::CPU_TYPE_ARM64,
            0,
            BASE,
            Fixups::DyldInfo([vec![], bind, weak, lazy]),
            &[],
        );
        let (page, rows) = all(&bytes, "imports");
        assert_eq!(page.status, SymbolStatus::Complete, "{:?}", page.warnings);
        assert_eq!(state(&page, "dyld_info_binds"), "present");
        let names: Vec<_> = rows.iter().map(|row| row.name.as_str()).collect();
        assert_eq!(names, ["_puts", "_weak", "_lazy"]);

        let puts = row(&rows, "_puts");
        assert_eq!(puts.table, "dyld_info_binds");
        // The SET_SYMBOL opcode follows the ordinal opcode.
        assert_eq!(puts.entry_file_offset, builder::LINKEDIT + 1);
        let detail = puts.linkage.as_deref().unwrap();
        let sources: Vec<_> = detail
            .sources
            .iter()
            .map(|source| (source.addend, source.opcode_tables.clone()))
            .collect();
        // The plain bind is bound by the bind and the lazy bind streams;
        // the addend -4 bind is its own import record.
        assert_eq!(
            sources,
            [(0, vec!["bind", "lazy_bind"]), (-4, vec!["bind"])]
        );
        let slots: Vec<_> = detail.bindings.iter().map(|b| b.address - BASE).collect();
        assert_eq!(
            slots,
            [
                builder::DATA + 0x10,
                builder::DATA + 0x18,
                builder::DATA + 0x30
            ]
        );

        let weak_row = row(&rows, "_weak");
        assert_eq!(weak_row.library.as_deref(), Some("(weak lookup)"));
        assert_eq!(weak_row.library_ordinal, None);
        let detail = weak_row.linkage.as_deref().unwrap();
        assert_eq!(detail.sources[0].opcode_tables, ["weak_bind"]);
        assert_eq!(detail.sources[0].library_ordinal, Some(-3));
        assert_eq!(weak_row.entry_file_offset, builder::LINKEDIT + bind_len);

        let lazy_row = row(&rows, "_lazy");
        assert_eq!(lazy_row.library.as_deref(), Some("(dynamic lookup)"));
        assert_eq!(lazy_row.library_ordinal, Some(0xfe));
        assert_eq!(
            lazy_row.entry_file_offset,
            builder::LINKEDIT + bind_len + weak_len + 3
        );
    }

    /// A threaded bind stream is an explicit unsupported table, not an
    /// empty import list.
    #[test]
    fn unsupported_fixups_leave_the_page_partial() {
        let bytes = builder::image(
            builder::CPU_TYPE_ARM64,
            0,
            BASE,
            Fixups::DyldInfo([vec![], vec![0xd0, 0x01, 0x00], vec![], vec![]]),
            &[],
        );
        let (page, rows) = all(&bytes, "imports");
        assert!(rows.is_empty());
        assert_eq!(page.status, SymbolStatus::Partial);
        assert_eq!(state(&page, "dyld_info_binds"), "unsupported");
        assert!(
            page.warnings
                .iter()
                .any(|warning| warning.contains("THREADED")),
            "{:?}",
            page.warnings
        );
    }
}
