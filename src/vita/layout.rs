//! The derived image of a Vita module: a linked ELF32 ARM file (`ET_EXEC`)
//! with the segments at their addresses, their relocations applied, an
//! import stub and slot per imported function, and symbols for what the
//! module's tables list. It ends in the layout report every derived image
//! has ([`crate::elf_rel::LayoutReport`], format `vita_module`).
//!
//! Addresses. A module keeps the addresses of its program headers when they
//! can be used: none overlap and none is in the first page. Otherwise a
//! relocatable module whose relocation tables can be read whole is placed
//! from [`REBASE_ADDRESS`], one segment after the other; without that there
//! is no way to place it correctly, and it keeps its addresses with a
//! warning or, when its segments overlap, is not loaded.
//!
//! Imported functions. A module reaches them through stub functions in its
//! own code, which the system overwrites when it loads the module. The
//! layout does the same: it writes a jump through an import slot over each
//! stub, in the instruction set bit 0 of the stub's table entry says, and
//! names the stub and its slot `Library_0xNID`. The 12 bytes a stub is long
//! are the specification's (section 2.3.4).
//!
//! Imported variables. They have no address before the module is loaded. The
//! module lists the places that use each one ([`super::module`]). The layout
//! gives every variable an address of its own, zero-filled and past the
//! segments, writes it at those places as a loader writes the real one, and
//! names it `Library_0xNID`. A place it cannot write is listed like one of a
//! relocation that was not applied.
//!
//! Names of the file. An SCE ELF may still have the symbol table of the
//! linked program ([`super::symbols`]): its functions, objects and global
//! labels are symbols of the image too.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, ensure};

use super::container::{Contents, Headers, PT_LOAD, PT_SCE_RELA, ProgramHeader, Segment};
use super::module::{
    LinkedKind, Memory, Modes, Placed, Tables, Use, drop_jump_tables, unnamed_starts,
};
use super::relocations::{self, Outcome, read_entry};
use super::symbols::{self, OwnSymbol};
use super::{ET_SCE_EXEC, ET_SCE_RELEXEC};
use crate::elf_rel::arm::{Mode, Writer, fold_warnings, stub_code};
use crate::elf_rel::{
    ARM_UNAPPLIED_SECTION, ExternSymbol, LaidOutSection, LayoutReport, MARKER_BYTES, ObjectLayout,
    SectionHeader, UNRESOLVED_MARKER, bounded_report_json_with,
};

/// Version of the rules here: another one makes another image.
macro_rules! layout_version {
    () => {
        2
    };
}
pub const LAYOUT_VERSION: u8 = layout_version!();
/// The file beside a stored module that names its laid-out image.
pub const LAYOUT_POINTER: &str = concat!("vita-layout-v", layout_version!(), ".id");
pub const REPORT_FORMAT: &str = "vita_module";
/// What the file offsets of a laid-out image count in.
pub const OFFSET_BASE: &str = "vita_module_layout";
/// `e_ident[9..15]` of a laid-out image, before its version: padding in
/// ELF. Told by it, no other file costs more than a look at its header. No
/// four printable bytes follow each other, so it is no string of the module.
const LAYOUT_MARK: &[u8; 6] = b"\x90vi\x91ta";
/// `e_ident[8]` of a laid-out image whose floating-point convention is
/// zword's assumption, see [`undeclared_float_convention`].
const ASSUMED_FLOATS: usize = 8;
/// Section type of the list of imported variables: 12 bytes each, the
/// first address that is taken to be of the variable, its own address and
/// the offset of its name in the text that follows the rows, sorted. The
/// first row is the number of rows, the end of the last variable, and 0.
const SHT_ZWORD_VARIABLES: u32 = 0x8076_6172;
const VARIABLE_ROW: usize = 12;
/// Where a module that has to be moved is placed. The format names no
/// address, and any page would do.
pub const REBASE_ADDRESS: u32 = 0x8100_0000;
const PAGE: u64 = 0x1000;
/// Segments end below this: the regions zword adds follow the last one.
const SEGMENT_LIMIT: u64 = (1 << 32) - (64 << 20);
const STUB_BYTES: u32 = 12;
/// Sections the code segments are split into at most. The image reader
/// takes ARM and Thumb modes from at most 16,384 sections.
const MAX_PIECES: usize = 4096;
const A32_UDF: u32 = 0xe7f0_00f0;
const R_ARM_RELATIVE: u32 = 23;
const R_ARM_GLOB_DAT: u32 = 21;
/// Room between two imported variables: past what an instruction adds to an
/// address it loaded, so an access to a field of one does not reach the next.
const VARIABLE_ROOM: u32 = 0x1000;
/// The furthest use of a variable, from its start, that is written.
const MAX_VARIABLE_ADDEND: u32 = 1 << 20;
const MAX_VARIABLE_BYTES: u32 = 32 << 20;
/// Words with a variable's address that get a name.
const MAX_VARIABLE_POINTERS: usize = 1 << 14;
const R_ARM_JUMP_SLOT: u32 = 22;
const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHT_ARM_EXIDX: u32 = 0x7000_0001;
const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;
const STT_NOTYPE: u8 = 0;
const STT_OBJECT: u8 = 1;
const EF_ARM_ABI_FLOAT_SOFT: u32 = 0x200;
const EF_ARM_ABI_FLOAT_HARD: u32 = 0x400;

/// Whether the ELF flags leave out the floating-point calling convention.
/// `vita-make-fself` writes 0x05000000 or 0x05001000 over the flags of every
/// module (`vita-make-fself.c:238-242`), so a SELF never has it, while the
/// SCE ELF files compiled code was made into declare VFP registers.
pub(super) fn undeclared_float_convention(flags: u32) -> bool {
    flags & (EF_ARM_ABI_FLOAT_SOFT | EF_ARM_ABI_FLOAT_HARD) == 0
}
const STT_FUNC: u8 = 2;

/// A module at its addresses, relocated, with its tables read.
pub struct Module {
    pub headers: Headers,
    pub memory: Memory,
    pub relocations: Outcome,
    pub tables: Tables,
    /// The addresses are not the ones of the program headers.
    pub rebased: bool,
    /// Address of the unresolved-branch marker.
    marker: u32,
    /// Addresses of the imported variables.
    variables: (u32, u32),
    /// First address after the segments and variables that the added regions
    /// use.
    regions: u32,
    /// The import stubs zword writes over, by address.
    stubs: Vec<Stub>,
    /// Address ranges of the module's own tables, with a section name and
    /// type.
    metadata: Vec<Table>,
    /// Exported and start functions by name, bit 0 set for Thumb code.
    entries: Vec<(String, u32)>,
    /// The file's own symbols.
    own_symbols: Vec<OwnSymbol>,
    /// Words that hold the address of an imported variable, with the index
    /// of the import and the addend. The file gives them no name;
    /// `<variable>_ptr` says in a function that loads the address from one
    /// which variable it is.
    variable_pointers: Vec<(usize, u32, i32)>,
    /// First address taken to be of a variable, by the index of the import.
    variable_starts: BTreeMap<usize, u32>,
    pub notes: Vec<String>,
}

fn align_up(value: u64, align: u64) -> u64 {
    value.div_ceil(align) * align
}

/// The address of every loadable segment, by program header index.
fn place(
    headers: &Headers,
    tables: &[&[u8]],
    notes: &mut Vec<String>,
) -> Result<(BTreeMap<usize, u32>, bool)> {
    let mut loads: Vec<&ProgramHeader> = headers
        .programs
        .iter()
        .filter(|header| header.segment_type == PT_LOAD && header.memory_size != 0)
        .collect();
    ensure!(!loads.is_empty(), "the module has no loadable segment");
    let own = |loads: &[&ProgramHeader]| loads.iter().map(|h| (h.index, h.address)).collect();
    loads.sort_by_key(|header| (header.address, header.index));
    let end = |header: &ProgramHeader| u64::from(header.address) + u64::from(header.memory_size);
    let apart = loads
        .windows(2)
        .all(|pair| end(pair[0]) <= u64::from(pair[1].address))
        && loads.iter().all(|header| end(header) <= SEGMENT_LIMIT);
    let usable = apart && u64::from(loads[0].address) >= PAGE;
    if usable || (apart && headers.elf.elf_type == ET_SCE_EXEC) {
        return Ok((own(&loads), false));
    }
    let relocatable = headers.elf.elf_type == ET_SCE_RELEXEC
        && tables.iter().any(|table| !table.is_empty())
        && tables.iter().all(|table| reads_whole(table));
    if !relocatable {
        ensure!(
            apart,
            "the segments overlap or leave the 32-bit address space at the addresses of the \
             program headers, and the module has no relocations it could be moved with"
        );
        notes.push(
            "the segments start at address 0 and the module has no relocation table that can \
             be read whole, so they were left there: addresses are the program headers'"
                .to_owned(),
        );
        return Ok((own(&loads), false));
    }
    loads.sort_by_key(|header| header.index);
    let mut placed = BTreeMap::new();
    let mut cursor = u64::from(REBASE_ADDRESS);
    for header in loads {
        // The addend of a `MOVT` is the high half of an address, less that
        // of the symbol (`vita-elf.c:452-458`): it holds only where the low
        // half of the address is the linked one.
        let low = u64::from(header.address & 0xffff);
        cursor += low.wrapping_sub(cursor) & 0xffff;
        ensure!(
            cursor + u64::from(header.memory_size) <= SEGMENT_LIMIT,
            "the segments do not fit the 32-bit address space"
        );
        placed.insert(header.index, cursor as u32);
        cursor += u64::from(header.memory_size);
    }
    Ok((placed, true))
}

fn reads_whole(table: &[u8]) -> bool {
    let mut rest = table;
    loop {
        match read_entry(rest) {
            Ok(Some((_, length))) => rest = &rest[length..],
            Ok(None) => return true,
            Err(_) => return false,
        }
    }
}

impl Module {
    /// Load an unencrypted module: place, relocate, read the tables.
    pub fn load(bytes: &[u8]) -> Result<Self> {
        let Contents {
            headers,
            segments,
            mut notes,
        } = Contents::read(bytes)?;
        let is = |segment: &Segment<'_>, kind: u32| segment.header.segment_type == kind;
        let tables: Vec<&[u8]> = segments
            .iter()
            .flatten()
            .filter(|segment| is(segment, PT_SCE_RELA))
            .map(|segment| &*segment.data)
            .collect();
        let (addresses, rebased) = place(&headers, &tables, &mut notes)?;
        let mut memory = Memory {
            segments: segments
                .iter()
                .enumerate()
                .map(|(index, segment)| {
                    let segment = segment.as_ref().filter(|segment| is(segment, PT_LOAD))?;
                    Some(Placed {
                        header: segment.header,
                        address: *addresses.get(&index)?,
                        data: segment.data.to_vec(),
                        input_offset: segment.input_offset,
                    })
                })
                .collect(),
        };
        let end = memory
            .segments
            .iter()
            .flatten()
            .map(|placed| u64::from(placed.address) + u64::from(placed.header.memory_size))
            .max()
            .unwrap_or(0);
        let marker = align_up(end, PAGE) as u32;
        let mut relocations = relocations::apply(&tables, &mut memory, marker);
        let tables = Tables::read(&headers, &memory, &relocations);
        if let Some(why) = &tables.unread_imports {
            relocations.break_off(format!(
                "the stubs and variables of some imports are not known: {why}"
            ));
        }
        let (own_symbols, symbol_notes) = symbols::read(bytes, &headers, &memory, rebased);
        notes.extend(symbol_notes);
        let start = marker + PAGE as u32;
        let mut module = Self {
            headers,
            memory,
            relocations,
            tables,
            rebased,
            marker,
            variables: (start, start),
            regions: start,
            stubs: Vec::new(),
            metadata: Vec::new(),
            entries: Vec::new(),
            own_symbols,
            variable_pointers: Vec::new(),
            variable_starts: BTreeMap::new(),
            notes,
        };
        module.notes.append(&mut module.tables.notes);
        module.place_exports();
        module.metadata = module.metadata_ranges();
        module.stubs = module.choose_stubs();
        module.place_variables();
        module.settle_symbols();
        module.check_slots();
        Ok(module)
    }

    /// Whether everything the module declares was read and applied.
    pub fn complete(&self) -> bool {
        self.relocations.complete() && self.tables.gaps.is_empty()
    }
}

impl Module {
    /// Function starts that relocated calls reach or the unwind table lists,
    /// with bit 0 set for Thumb code, and how many the table lists that are
    /// left out because nothing shows their instruction set.
    pub fn unnamed_starts(&self) -> (Vec<u32>, usize) {
        let named = self
            .entries
            .iter()
            .map(|entry| entry.1)
            .chain(
                self.own_symbols
                    .iter()
                    .filter(|symbol| symbol.is_function())
                    .map(|symbol| symbol.address),
            )
            .chain(self.stubs.iter().map(Stub::pointer))
            .collect();
        let exidx = self.tables.info.as_ref().map_or((0, 0), |info| info.exidx);
        unnamed_starts(&self.memory, &self.relocations, exidx, &named)
    }

    /// Whether `pointer` can be a function: code of the module, at an address
    /// of its instruction set.
    fn is_function(&self, pointer: u32) -> bool {
        let address = pointer & !1;
        self.memory
            .is_code(address, if pointer & 1 == 1 { 2 } else { 4 })
            && (pointer & 1 == 1 || pointer & 3 == 0)
    }

    /// Settle which exports the image has, and the functions the module
    /// starts with. The others are gaps.
    fn place_exports(&mut self) {
        for index in 0..self.tables.exports.len() {
            let export = self.tables.exports[index];
            let (placed, why) = match export.kind {
                LinkedKind::Function => (
                    self.is_function(export.address),
                    "is not code of the module, or not at an address of its instruction set",
                ),
                LinkedKind::Variable => (
                    self.memory.contains(export.address),
                    "is outside the module",
                ),
            };
            let name = self.tables.libraries[export.library].symbol_name(export.nid);
            if !placed {
                self.tables.gap(format!(
                    "the export {name} at 0x{:x} {why}: it is left out",
                    export.address
                ));
                continue;
            }
            self.tables.exports[index].placed = Some(export.address);
            if export.kind == LinkedKind::Function {
                self.entries.push((name, export.address));
            }
        }
        let Some(info) = &self.tables.info else {
            return;
        };
        for (name, address) in [
            ("module_start", info.module_start),
            ("module_stop", info.module_stop),
        ] {
            let Some(address) = address else { continue };
            let exported = self.entries.iter().find(|entry| entry.0 == name);
            match exported.map(|entry| entry.1) {
                None => self.entries.push((name.to_owned(), address)),
                Some(other) if other == address => {}
                Some(other) => {
                    self.tables.gap(format!(
                        "the module information gives {name} at 0x{:x} and the module exports it \
                         at 0x{:x}: the export has the name",
                        address & !1,
                        other & !1
                    ));
                    self.entries.push((format!("{name}_info"), address));
                }
            }
        }
        self.entries.sort();
        self.entries.dedup();
    }

    /// The ranges of the module's own tables, which are no code. One that
    /// holds a function or a relocated instruction is not used.
    fn metadata_ranges(&mut self) -> Vec<Table> {
        let Some(info) = &self.tables.info else {
            return Vec::new();
        };
        let ranges = [
            (
                info.address,
                info.address + 92,
                ".sceModuleInfo.rodata",
                SHT_PROGBITS,
            ),
            // As far as they were read as rows.
            (
                info.exports.0,
                self.tables.rows_end[0],
                ".sceLib.ent",
                SHT_PROGBITS,
            ),
            (
                info.imports.0,
                self.tables.rows_end[1],
                ".sceLib.stubs",
                SHT_PROGBITS,
            ),
            (info.extab.0, info.extab.1, ".ARM.extab", SHT_PROGBITS),
            (info.exidx.0, info.exidx.1, ".ARM.exidx", SHT_ARM_EXIDX),
        ];
        let mut code: Vec<u32> = self
            .entries
            .iter()
            .map(|entry| entry.1 & !1)
            .chain(self.relocations.instructions.iter().map(|site| site.0))
            .chain(self.relocations.calls.iter().map(|call| call & !1))
            .collect();
        code.sort_unstable();
        let mut kept = Vec::new();
        for table in ranges.into_iter().filter(|table| table.0 < table.1) {
            let first = code.partition_point(|&address| address < table.0);
            match code.get(first).filter(|&&address| address < table.1) {
                None => kept.push(table),
                Some(address) => {
                    self.tables.gap(format!(
                        "the {} range 0x{:x}-0x{:x} of the module information holds code (at \
                         0x{address:x}): it is not taken as a table",
                        table.2, table.0, table.1
                    ));
                    if let Some(info) = &mut self.tables.info {
                        match table.2 {
                            ".ARM.exidx" => info.exidx = (0, 0),
                            ".ARM.extab" => info.extab = (0, 0),
                            _ => {}
                        }
                    }
                }
            }
        }
        kept
    }

    /// Give each imported variable an address and write it where the module
    /// uses it.
    fn place_variables(&mut self) {
        // Every byte range a relocation or a use before this one writes.
        let written = std::mem::take(&mut self.relocations.written);
        let uses = std::mem::take(&mut self.tables.uses);
        let mut sites: BTreeSet<u32> = if uses.is_empty() {
            BTreeSet::new()
        } else {
            written.into_iter().collect()
        };
        let start = self.variables.0;
        let (mut cursor, mut refused, mut first) = (start, 0_u64, None);
        let mut unnamed = 0_u64;
        for (index, uses) in &uses {
            let near = |addend: &i32| addend.unsigned_abs() <= MAX_VARIABLE_ADDEND;
            let addends = || uses.iter().map(|row| row.addend).filter(near);
            let before = addends().min().unwrap_or(0).min(0).unsigned_abs();
            let after = addends().max().unwrap_or(0).max(0) as u32;
            let halves = Halves::of(uses);
            let base = halves.base((cursor + before).next_multiple_of(16));
            let end = (base + after + VARIABLE_ROOM).next_multiple_of(VARIABLE_ROOM);
            let fits = end - start <= MAX_VARIABLE_BYTES;
            if fits {
                self.tables.imports[*index].placed = Some(base);
                self.variable_starts.insert(*index, cursor);
                cursor = end;
            }
            for row in uses {
                let address = self.memory.address_of(row.segment, row.offset);
                let overlaps = |address: u32| {
                    let around = address.saturating_sub(3)..=address.saturating_add(3);
                    sites.range(around).next().is_some()
                };
                let written = match address {
                    None => Err("it is not in a loaded segment"),
                    Some(address) if overlaps(address) => {
                        Err("another relocation writes some of the same bytes")
                    }
                    _ if !fits => Err("the module imports too many variables"),
                    _ if !near(&row.addend) => Err("it is too far from the variable"),
                    _ if halves.carries(row, base) => Err(
                        "the uses of the variable have addends that no address of it satisfies \
                         in both halves",
                    ),
                    Some(_) => relocations::apply_variable(
                        &mut self.memory,
                        (row.segment, row.offset),
                        row.kind,
                        base.wrapping_add(row.addend as u32),
                    ),
                };
                sites.extend(address);
                if written.is_ok()
                    && matches!(
                        row.kind,
                        relocations::R_ARM_ABS32 | relocations::R_ARM_TARGET1
                    )
                    && let Some(at) = address
                {
                    if self.variable_pointers.len() < MAX_VARIABLE_POINTERS {
                        self.variable_pointers.push((*index, at, row.addend));
                    } else {
                        unnamed += 1;
                    }
                }
                let Err(why) = written else { continue };
                refused += 1;
                let place = address.map_or_else(
                    || format!("segment {} + 0x{:x}", row.segment, row.offset),
                    |address| format!("0x{address:x}"),
                );
                first.get_or_insert_with(|| format!("at {place}: {why}"));
                match address {
                    Some(address) => self
                        .relocations
                        .sites
                        .note(u64::from(address), u32::from(row.kind)),
                    None => self.relocations.break_off(format!(
                        "a use of an imported variable, at {place}, is not in a loaded segment"
                    )),
                }
            }
        }
        self.tables.uses = uses;
        self.variables.1 = cursor;
        self.regions = cursor;
        if let Some(first) = first {
            self.tables.gap(format!(
                "{refused} uses of imported variables were not written, and what reads them is \
                 partial: {first}"
            ));
        }
        if unnamed != 0 {
            self.tables.gap(format!(
                "{unnamed} words that hold the address of an imported variable have no name: the \
                 first {MAX_VARIABLE_POINTERS} have one"
            ));
        }
    }

    /// The import slot of a stub, by its place in the list of stubs.
    fn slot(&self, index: usize) -> u32 {
        self.regions + 4 * index as u32
    }

    /// A stub that cannot reach its slot is a trap in the image, and a gap.
    fn check_slots(&mut self) {
        let mut far = self.stubs.iter().enumerate().filter(|(index, stub)| {
            let slot = u64::from(self.slot(*index));
            stub_code(stub.mode, u64::from(stub.address), slot).is_err()
        });
        let Some((_, first)) = far.next() else {
            return;
        };
        let text = format!(
            "{} import stubs are too far from the memory after the segments for an A32 jump: \
             they are undefined instructions in the image, and what calls them is partial. \
             First: {} at 0x{:x}",
            far.count() + 1,
            first.name,
            first.address
        );
        self.tables.gap(text);
    }

    /// Keep the file's own symbols that agree with the module's tables on
    /// where code is and what instruction set it has.
    fn settle_symbols(&mut self) {
        let modes: BTreeMap<u32, u32> = self
            .entries
            .iter()
            .map(|entry| entry.1)
            .chain(self.stubs.iter().map(Stub::pointer))
            .map(|pointer| (pointer & !1, pointer & 1))
            .collect();
        let tables = self.metadata.clone();
        let symbols = std::mem::take(&mut self.own_symbols);
        let before = symbols.len();
        self.own_symbols = symbols
            .into_iter()
            .filter(|symbol| {
                let address = symbol.address & !1;
                !symbol.is_function()
                    || (self.is_function(symbol.address)
                        && modes
                            .get(&address)
                            .is_none_or(|&mode| mode == symbol.address & 1)
                        && !tables
                            .iter()
                            .any(|table| (table.0..table.1).contains(&address)))
            })
            .collect();
        let dropped = before - self.own_symbols.len();
        if dropped != 0 {
            self.notes.push(format!(
                "{dropped} function symbols of the file's own symbol table are left out: they are \
                 not at code, or the module's tables give another instruction set there"
            ));
        }
    }
}

/// What the `MOVW` uses of a variable ask of its address. The toolchain
/// lists a `MOVW` with the difference of the low halves and its `MOVT` with
/// that of the high halves (`vita-elf.c:452-458`), so both hold only at an
/// address where the low half does not carry into the high one, as it did not
/// at the linked address. A `MOVT` that is listed with the whole addend of
/// its `MOVW` holds at any address.
struct Halves {
    /// Whole addends a `MOVT` has.
    whole: BTreeSet<i32>,
    /// How far below and above the variable the others go.
    below: u32,
    above: u32,
}

impl Halves {
    const BLOCK: u32 = 0x1_0000;

    fn of(uses: &[Use]) -> Self {
        let mut halves = Self {
            whole: uses
                .iter()
                .filter(|row| relocations::is_high_half(row.kind))
                .map(|row| row.addend)
                .filter(|addend| addend & 0xffff != 0)
                .collect(),
            below: 0,
            above: 0,
        };
        let split = || uses.iter().filter(|row| halves.is_split(row));
        let below = split().map(|row| row.addend.min(0).unsigned_abs()).max();
        let above = split().map(|row| row.addend.max(0).unsigned_abs()).max();
        (halves.below, halves.above) = (below.unwrap_or(0), above.unwrap_or(0));
        halves
    }

    fn is_split(&self, row: &Use) -> bool {
        relocations::is_low_half(row.kind)
            && row.addend.unsigned_abs() < Self::BLOCK
            && !self.whole.contains(&row.addend)
    }

    /// The first address from `from` on, below 4 GiB by far, where no use
    /// carries; `from` when there is none.
    fn base(&self, from: u32) -> u32 {
        let aligned = self.below.next_multiple_of(16);
        let low = if aligned + self.above < Self::BLOCK {
            aligned
        } else {
            self.below
        };
        if low + self.above >= Self::BLOCK {
            return from;
        }
        let here = from % Self::BLOCK;
        if here < low {
            from - here + low
        } else if here + self.above >= Self::BLOCK {
            from - here + Self::BLOCK + low
        } else {
            from
        }
    }

    fn carries(&self, row: &Use, base: u32) -> bool {
        let low = i64::from(base % Self::BLOCK) + i64::from(row.addend);
        self.is_split(row) && !(0..i64::from(Self::BLOCK)).contains(&low)
    }
}

/// `+ 8` or `- 8` as part of a name.
fn offset_name(addend: i32) -> String {
    match addend {
        0 => String::new(),
        ..0 => format!("_minus_0x{:x}", addend.unsigned_abs()),
        _ => format!("_plus_0x{addend:x}"),
    }
}

/// Start, end, section name and section type of a table of the module.
type Table = (u32, u32, &'static str, u32);

struct Stub {
    address: u32,
    mode: Mode,
    name: String,
}

impl Stub {
    /// Its address, with bit 0 set for Thumb code.
    fn pointer(&self) -> u32 {
        self.address | u32::from(self.mode == Mode::Thumb)
    }
}

fn mode_of(pointer: u32) -> Mode {
    if pointer & 1 == 1 {
        Mode::Thumb
    } else {
        Mode::Arm
    }
}

impl Module {
    /// The import stubs that can be written over, by address; the others are
    /// said in the module's gaps.
    fn choose_stubs(&mut self) -> Vec<Stub> {
        let entries: BTreeSet<u32> = self.entries.iter().map(|entry| entry.1 & !1).collect();
        let mut wanted: Vec<(usize, Stub)> = self
            .tables
            .imports
            .iter()
            .enumerate()
            .filter(|(_, import)| import.kind == LinkedKind::Function)
            .map(|(index, import)| {
                let name = self.tables.libraries[import.library].symbol_name(import.nid);
                (
                    index,
                    Stub {
                        address: import.address & !1,
                        mode: mode_of(import.address),
                        name,
                    },
                )
            })
            .collect();
        wanted.sort_by(|(_, a), (_, b)| (a.address, &a.name).cmp(&(b.address, &b.name)));
        let (mut refused, mut first) = (0_u64, None);
        let mut kept: Vec<Stub> = Vec::with_capacity(wanted.len());
        for (index, stub) in wanted {
            let end = stub.address.saturating_add(STUB_BYTES);
            let why = if !self.memory.is_code(stub.address, STUB_BYTES)
                || (stub.mode == Mode::Arm && stub.address & 3 != 0)
            {
                Some("is not in the code of the module")
            } else if kept
                .last()
                .is_some_and(|last| last.address + STUB_BYTES > stub.address)
                || entries.range(stub.address..end).next().is_some()
                || self
                    .metadata
                    .iter()
                    .any(|range| stub.address < range.1 && range.0 < end)
            {
                Some("overlaps another stub, an entry point or a table")
            } else {
                None
            };
            match why {
                None => {
                    self.tables.imports[index].placed = Some(stub.pointer());
                    kept.push(stub);
                }
                Some(why) => {
                    refused += 1;
                    first.get_or_insert_with(|| {
                        format!("{} at 0x{:x} {why}", stub.name, stub.address)
                    });
                    // Code there would read as the function that is imported.
                    self.relocations
                        .sites
                        .note(u64::from(stub.address), R_ARM_JUMP_SLOT);
                }
            }
        }
        if let Some(first) = first {
            self.tables.gap(format!(
                "{refused} imported functions have a stub zword did not take over, so calls to \
                 them are not named: {first}"
            ));
        }
        kept
    }
}

struct Symbols {
    names: Vec<u8>,
    locals: Vec<[u8; 16]>,
    globals: Vec<[u8; 16]>,
}

impl Symbols {
    fn row(&mut self, name: &str, info: u8, section: u32, value: u32, size: u32) -> [u8; 16] {
        let offset = self.names.len() as u32;
        self.names.extend_from_slice(name.as_bytes());
        self.names.push(0);
        let mut row = [0; 16];
        row[0..4].copy_from_slice(&offset.to_le_bytes());
        row[4..8].copy_from_slice(&value.to_le_bytes());
        row[8..12].copy_from_slice(&size.to_le_bytes());
        row[12] = info;
        row[14..16].copy_from_slice(&(section as u16).to_le_bytes());
        row
    }

    fn local(&mut self, name: &str, kind: u8, section: u32, value: u32) {
        let row = self.row(name, kind, section, value, 0);
        self.locals.push(row);
    }

    fn unnamed(&mut self, kind: u8, section: u32, value: u32) {
        let mut row = [0; 16];
        row[4..8].copy_from_slice(&value.to_le_bytes());
        row[12] = 1 << 4 | kind;
        row[14..16].copy_from_slice(&(section as u16).to_le_bytes());
        self.globals.push(row);
    }

    /// The symbol of `section` for the file's own `symbol`.
    fn own(&mut self, symbol: &OwnSymbol, section: &Range) {
        let start = u64::from(symbol.address & !u32::from(symbol.is_function()));
        let size = symbol.size.min((section.end - start) as u32);
        let info = u8::from(symbol.global) << 4 | symbol.kind;
        let row = self.row(&symbol.name, info, section.index, symbol.address, size);
        if symbol.global {
            self.globals.push(row);
        } else {
            self.locals.push(row);
        }
    }

    fn global(&mut self, name: &str, kind: u8, section: u32, value: u32, size: u32) {
        let row = self.row(name, 1 << 4 | kind, section, value, size);
        self.globals.push(row);
    }
}

/// The loaded sections written so far, by address. None overlap.
struct Sections(Vec<Range>);

struct Range {
    start: u64,
    end: u64,
    index: u32,
    executable: bool,
    /// A run of import stubs.
    stubs: bool,
}

impl Sections {
    fn of(writer: &Writer) -> Self {
        let mut ranges: Vec<Range> = writer
            .sections
            .iter()
            .enumerate()
            .filter(|(_, section)| section.flags & SHF_ALLOC != 0)
            .map(|(index, section)| Range {
                start: section.address,
                end: section.address + section.size,
                index: index as u32,
                executable: section.flags & SHF_EXECINSTR != 0,
                stubs: section.name == ".plt",
            })
            .collect();
        ranges.sort_unstable_by_key(|range| range.start);
        Self(ranges)
    }

    fn at(&self, address: u32) -> Option<&Range> {
        let address = u64::from(address);
        let next = self.0.partition_point(|range| range.start <= address);
        self.0[..next].last().filter(|range| address < range.end)
    }
}

fn header(
    name: &str,
    kind: u32,
    flags: u64,
    address: u32,
    offset: u64,
    size: u64,
) -> SectionHeader {
    SectionHeader {
        name: name.to_owned(),
        kind,
        flags,
        address: u64::from(address),
        offset,
        size,
        link: 0,
        info: 0,
        align: 4,
        entry_size: 0,
    }
}

/// Where the module's own bytes end in the derived image at `path` of the
/// module `source_sha256`; `None` for a file that is not one. An input that
/// carries such a trailer itself cannot name its own hash in it. What follows is zword's: import slots, the
/// tables that name them and the symbol names.
pub fn input_bytes_end(path: &std::path::Path, source_sha256: &str) -> Option<u64> {
    use std::io::Read as _;
    let mut file = std::fs::File::open(path).ok()?;
    let mut header = [0; 20];
    file.read_exact(&mut header).ok()?;
    if !has_layout_mark(&header) {
        return None;
    }
    let report = crate::elf_rel::read_trailer(&mut file).ok()??;
    (report.format == REPORT_FORMAT && report.source_sha256 == source_sha256)
        .then_some(report.input_bytes_end)?
}

fn has_layout_mark(header: &[u8]) -> bool {
    header.len() >= 20
        && header.starts_with(b"\x7fELF\x01\x01\x01")
        && header[9..15] == LAYOUT_MARK[..]
        && header[15] == LAYOUT_VERSION
        && header[16..20] == [2, 0, super::EM_ARM as u8, 0]
}

/// Whether `image`, which starts with `header`, is one [`layout`] writes: it
/// is marked, and ends in the report of such a layout. Nothing is read of a
/// file without the mark.
pub(crate) fn is_laid_out(header: &[u8], image: &mut (impl std::io::Read + std::io::Seek)) -> bool {
    has_layout_mark(header)
        && image
            .seek(std::io::SeekFrom::End(0))
            .map_err(anyhow::Error::from)
            .and_then(|length| crate::elf_rel::read_trailer_identity(image, length))
            .is_ok_and(|report| {
                report.is_some_and(|report| {
                    report.format == REPORT_FORMAT
                        && report.layout_version == u32::from(LAYOUT_VERSION)
                })
            })
}

/// What zword gave an image, that a reader of its addresses must know.
#[derive(Debug, Default)]
pub struct Given {
    /// The file does not say how floating-point arguments are passed; the
    /// image declares VFP registers, which is an assumption.
    pub assumed_float_convention: bool,
    pub variables: Variables,
}

/// The imported variables of a laid-out image. Each has an address of its
/// own there, and addresses around it that uses of its fields give; a
/// module holds none of them before it is loaded.
#[derive(Debug, Default)]
pub struct Variables {
    /// First address, address and name, by address.
    rows: Vec<(u32, u32, String)>,
    end: u32,
}

impl Variables {
    /// The name, address and offset of `address` from it when it is one zword
    /// gave to an imported variable or a place in or around one.
    pub fn at(&self, address: u64) -> Option<(&str, u64, i64)> {
        let next = self.rows.partition_point(|row| u64::from(row.0) <= address);
        let (_, own, name) = self.rows[..next].last()?;
        (address < u64::from(self.end)).then(|| {
            let own = u64::from(*own);
            (name.as_str(), own, address as i64 - own as i64)
        })
    }
}

/// `name`, `name+0x8` or `name-0x8`.
pub fn place_text(name: &str, offset: i64) -> String {
    match offset {
        0 => name.to_owned(),
        ..0 => format!("{name}-0x{:x}", offset.unsigned_abs()),
        _ => format!("{name}+0x{offset:x}"),
    }
}

fn variable_rows(variables: &[(u32, u32, String)], end: u32) -> Vec<u8> {
    let mut names = Vec::new();
    let mut rows = Vec::with_capacity((variables.len() + 1) * VARIABLE_ROW);
    for value in [variables.len() as u32, end, 0] {
        rows.extend_from_slice(&value.to_le_bytes());
    }
    for (start, address, name) in variables {
        for value in [*start, *address, names.len() as u32] {
            rows.extend_from_slice(&value.to_le_bytes());
        }
        names.extend_from_slice(name.as_bytes());
        names.push(0);
    }
    rows.extend(names);
    rows
}

/// What [`layout`] wrote for [`Given`] in the image that starts with
/// `header`, which [`is_laid_out`] accepted.
pub(crate) fn given(
    header: &[u8],
    image: &mut (impl std::io::Read + std::io::Seek),
) -> Result<Given> {
    Ok(Given {
        assumed_float_convention: header.get(ASSUMED_FLOATS) == Some(&1),
        variables: read_variables(image)?,
    })
}

fn read_variables(image: &mut (impl std::io::Read + std::io::Seek)) -> Result<Variables> {
    use std::io::{Read, SeekFrom};
    let mut header = [0; 52];
    image.seek(SeekFrom::Start(0))?;
    image.read_exact(&mut header)?;
    let sections = super::u32_at(&header, 32)?;
    let count = super::u16_at(&header, 48)?;
    // The last section is the one of the section names.
    let Some(index) = count.checked_sub(2) else {
        return Ok(Variables::default());
    };
    let mut section = [0; 40];
    image.seek(SeekFrom::Start(u64::from(sections) + 40 * u64::from(index)))?;
    image.read_exact(&mut section)?;
    if super::u32_at(&section, 4)? != SHT_ZWORD_VARIABLES {
        return Ok(Variables::default());
    }
    let (offset, size) = (super::u32_at(&section, 16)?, super::u32_at(&section, 20)?);
    ensure!(
        size < 32 << 20,
        "the list of imported variables is too long"
    );
    image.seek(SeekFrom::Start(u64::from(offset)))?;
    let mut data = Vec::new();
    image.take(u64::from(size)).read_to_end(&mut data)?;
    let first = super::field::<VARIABLE_ROW>(&data, 0)?;
    let count = super::u32_at(&first, 0)? as usize;
    let names = (count + 1) * VARIABLE_ROW;
    let table = super::slice(&data, 0, names as u64, "the list of imported variables")?;
    let mut rows = Vec::with_capacity(count);
    for row in table[VARIABLE_ROW..].chunks_exact(VARIABLE_ROW) {
        let start = names + super::u32_at(row, 8)? as usize;
        let name = data.get(start..).unwrap_or_default();
        let length = name.iter().position(|&byte| byte == 0);
        let name = &name[..length.context("a variable name does not end")?];
        rows.push((
            super::u32_at(row, 0)?,
            super::u32_at(row, 4)?,
            String::from_utf8_lossy(name).into_owned(),
        ));
    }
    Ok(Variables {
        rows,
        end: super::u32_at(&first, 4)?,
    })
}

/// Lay out the module `bytes`, whose SHA-256 is `source_sha256`.
pub fn layout(bytes: &[u8], source_sha256: &str) -> Result<ObjectLayout> {
    let mut module = Module::load(bytes)?;
    // While the module still has its stubs and entries.
    if let Some(info) = &module.tables.info {
        drop_jump_tables(&module.memory, &mut module.relocations, info.exidx);
    }
    let (unwind, unwind_left_out) = module.unnamed_starts();
    let metadata = std::mem::take(&mut module.metadata);
    let stubs = std::mem::take(&mut module.stubs);
    let got = module.regions;
    let slot = |index: usize| got + 4 * index as u32;
    for (index, stub) in stubs.iter().enumerate() {
        let (segment, offset) = module
            .memory
            .locate(stub.address, STUB_BYTES)
            .context("an import stub left its segment")?;
        // An A32 stub reaches a slot at most 256 MiB on. Past that the stub
        // is a trap, never the placeholder code of the file.
        let code = stub_code(stub.mode, u64::from(stub.address), u64::from(slot(index)));
        let code = code.unwrap_or_else(|_| {
            module
                .relocations
                .sites
                .note(u64::from(stub.address), R_ARM_JUMP_SLOT);
            let mut code = [0; STUB_BYTES as usize];
            for word in code.chunks_exact_mut(4) {
                word.copy_from_slice(&A32_UDF.to_le_bytes());
            }
            code
        });
        for (part, word) in code.chunks_exact(4).enumerate() {
            module.memory.write(
                segment,
                offset + 4 * part as u32,
                word.try_into().expect("four bytes"),
            );
        }
    }
    // First address, address and name.
    let variables: Vec<(u32, u32, String)> = module
        .variable_starts
        .iter()
        .filter_map(|(&index, &start)| {
            let import = &module.tables.imports[index];
            let name = module.tables.libraries[import.library].symbol_name(import.nid);
            Some((start, import.placed?, name))
        })
        .collect();
    let entries = std::mem::take(&mut module.entries);

    // Read before the segments' bytes move to the image.
    let (functions, more) = thumb_functions(&module, &entries, &unwind);
    module.relocations.pointers_dropped |= more;

    let elf_at = module
        .headers
        .self_header
        .as_ref()
        .map_or(0, |header| header.elf_header_offset);
    let mut header_bytes = super::slice(bytes, elf_at, 52, "the ELF header")?.to_vec();
    if undeclared_float_convention(module.headers.elf.flags) {
        let flags = module.headers.elf.flags | EF_ARM_ABI_FLOAT_HARD;
        header_bytes[36..40].copy_from_slice(&flags.to_le_bytes());
    }
    let mut writer = Writer::new(header_bytes);
    let mut report = LayoutReport {
        format: REPORT_FORMAT.to_owned(),
        architecture: "arm".to_owned(),
        layout_version: u32::from(LAYOUT_VERSION),
        source_sha256: source_sha256.to_owned(),
        sections: Vec::new(),
        externs: Vec::new(),
        relocations_applied: module.relocations.applied,
        relocations_skipped: 0,
        relocations_unapplied: module.relocations.unapplied,
        unapplied_examples: module.relocations.examples.clone(),
        unresolved_branches: module.relocations.branches_at_marker,
        unresolved_branches_trapped: module.relocations.branches_trapped,
        sections_omitted: 0,
        externs_omitted: 0,
        warnings: Vec::new(),
        input_bytes_end: None,
    };

    // Segments, each split at its tables and import stubs.
    let mut cuts = metadata;
    for stub in &stubs {
        let end = stub.address + STUB_BYTES;
        match cuts.last_mut() {
            // Stubs are at most aligned to 16 bytes: one section a run.
            Some(last) if last.2 == ".plt" && stub.address - last.1 <= 4 => last.1 = end,
            _ => cuts.push((stub.address, end, ".plt", SHT_PROGBITS)),
        }
    }
    cuts.sort_unstable();
    let mut pieces = 0;
    for index in 0..module.memory.segments.len() {
        let Some(placed) = &mut module.memory.segments[index] else {
            continue;
        };
        let data = std::mem::take(&mut placed.data);
        let (start, end) = (placed.address, placed.address + data.len() as u32);
        let (executable, writable) = (placed.executable(), placed.header.flags & 2 != 0);
        let offset = writer.append(&data, 16);
        drop(data);
        writer.load(
            offset,
            u64::from(start),
            u64::from(end - start),
            u64::from(placed.header.memory_size),
            placed.header.flags & 7,
        );
        let base = SHF_ALLOC | if writable { SHF_WRITE } else { 0 };
        let code = base | if executable { SHF_EXECINSTR } else { 0 };
        let own_name = match (executable, writable) {
            (true, _) => ".text",
            (false, true) => ".data",
            (false, false) => ".rodata",
        };
        let input_offset = placed.input_offset;
        let mut add = |from: u32, to: u32, name: &str, kind: u32, flags: u64| {
            if from == to {
                return;
            }
            let (at, size) = (u64::from(from - start), u64::from(to - from));
            writer.section(header(name, kind, flags, from, offset + at, size));
            report.sections.push(LaidOutSection {
                name: name.to_owned(),
                object_index: index as u32,
                address: u64::from(from),
                size,
                object_file_offset: input_offset.map(|input| input + at),
                executable: flags & SHF_EXECINSTR != 0,
                writable,
            });
        };
        let mut cursor = start;
        for &(from, to, name, kind) in &cuts {
            // The first cut wins where tables overlap.
            if from < cursor || to > end || from >= end || pieces >= MAX_PIECES {
                continue;
            }
            pieces += 1;
            add(cursor, from, own_name, SHT_PROGBITS, code);
            add(
                from,
                to,
                name,
                kind,
                if name == ".plt" { code } else { base },
            );
            cursor = to;
        }
        add(cursor, end, own_name, SHT_PROGBITS, code);
        let zero = placed.header.memory_size - (end - start);
        if zero != 0 {
            writer.section(header(".bss", SHT_NOBITS, base, end, 0, u64::from(zero)));
            report.sections.push(LaidOutSection {
                name: ".bss".to_owned(),
                object_index: index as u32,
                address: u64::from(end),
                size: u64::from(zero),
                object_file_offset: None,
                executable: false,
                writable,
            });
        }
    }

    report.input_bytes_end = Some(writer.bytes.len() as u64);

    let mut symbols = Symbols {
        names: vec![0],
        locals: Vec::new(),
        globals: Vec::new(),
    };
    let sections = Sections::of(&writer);
    let mut previous = None;
    for stub in &stubs {
        let section = sections.at(stub.address).context("stub section")?;
        // A mapping symbol holds to the end of its section: only where that
        // is the run of stubs (past the cap, stubs stay in `.text`).
        if section.stubs && previous != Some((section.index, stub.mode)) {
            let name = if stub.mode == Mode::Arm { "$a" } else { "$t" };
            symbols.local(name, STT_NOTYPE, section.index, stub.address);
            previous = Some((section.index, stub.mode));
        }
        let section = section.index;
        symbols.global(
            &stub.name,
            STT_FUNC,
            section,
            stub.address | u32::from(stub.mode == Mode::Thumb),
            STUB_BYTES,
        );
    }
    let mut placed_entries = 0_u64;
    for (name, address) in &entries {
        if let Some(section) = sections.at(address & !1)
            && section.executable
        {
            symbols.global(name, STT_FUNC, section.index, *address, 0);
            placed_entries += 1;
        }
    }
    // Unnamed: calls and the unwind table give an address, no name.
    let unnamed_starts = unwind.len();
    for start in unwind {
        if let Some(section) = sections.at(start & !1)
            && section.executable
            && !section.stubs
        {
            symbols.unnamed(STT_FUNC, section.index, start);
        }
    }
    let exported_functions = module
        .tables
        .exports
        .iter()
        .filter(|export| export.kind == LinkedKind::Function)
        .count();
    for symbol in &module.own_symbols {
        if let Some(section) = sections.at(symbol.address & !u32::from(symbol.is_function()))
            && (section.executable || !symbol.is_function())
        {
            symbols.own(symbol, section);
        }
    }
    let mut exported = Vec::new();
    for export in &module.tables.exports {
        let function = export.kind == LinkedKind::Function;
        let at = export.placed.map(|address| address & !u32::from(function));
        let Some(section) = at.and_then(|address| sections.at(address)) else {
            continue;
        };
        let symbol = Exported {
            name: module.tables.libraries[export.library].symbol_name(export.nid),
            kind: if function { STT_FUNC } else { STT_OBJECT },
            section: section.index,
            address: export.address,
        };
        if !function {
            symbols.global(&symbol.name, STT_OBJECT, section.index, export.address, 0);
        }
        exported.push(symbol);
    }

    let named: BTreeSet<u32> = module
        .own_symbols
        .iter()
        .filter(|symbol| symbol.kind == STT_OBJECT)
        .map(|symbol| symbol.address)
        .collect();
    for (index, address, addend) in &module.variable_pointers {
        let import = &module.tables.imports[*index];
        if !named.contains(address)
            && let Some(section) = sections.at(*address)
        {
            let name = module.tables.libraries[import.library].symbol_name(import.nid);
            let name = format!("{name}{}_ptr", offset_name(*addend));
            symbols.local(&name, STT_OBJECT, section.index, *address);
        }
    }

    if !variables.is_empty() {
        let (start, end) = module.variables;
        let offset = writer.append(&[], 4);
        let size = u64::from(end - start);
        let section = writer.section(header(
            ".zword.imports",
            SHT_NOBITS,
            SHF_ALLOC | SHF_WRITE,
            start,
            offset,
            size,
        ));
        writer.load(offset, u64::from(start), 0, size, 6);
        for (_, address, name) in &variables {
            symbols.global(name, STT_OBJECT, section, *address, 0);
        }
    }
    if !stubs.is_empty() {
        let slots = vec![0; 4 * stubs.len()];
        let offset = writer.append(&slots, 4);
        let size = slots.len() as u64;
        writer.section(header(
            ".got",
            SHT_PROGBITS,
            SHF_ALLOC | SHF_WRITE,
            got,
            offset,
            size,
        ));
        writer.load(offset, u64::from(got), size, size, 6);
    }
    for (index, stub) in stubs.iter().enumerate() {
        report.externs.push(ExternSymbol {
            name: stub.name.clone(),
            kind: "code".to_owned(),
            stub: u64::from(stub.address),
            slot: u64::from(slot(index)),
        });
    }
    report
        .externs
        .extend(variables.iter().map(|(_, address, name)| ExternSymbol {
            name: name.clone(),
            kind: "data".to_owned(),
            stub: 0,
            slot: u64::from(*address),
        }));
    if module.relocations.branches_at_marker != 0 {
        let code = A32_UDF.to_le_bytes().repeat(MARKER_BYTES / 4);
        let offset = writer.append(&code, 16);
        let size = MARKER_BYTES as u64;
        let section = writer.section(header(
            ".zword.unresolved",
            SHT_PROGBITS,
            SHF_ALLOC | SHF_EXECINSTR,
            module.marker,
            offset,
            size,
        ));
        writer.load(offset, u64::from(module.marker), size, size, 5);
        symbols.local("$a", STT_NOTYPE, section, module.marker);
        symbols.global(
            UNRESOLVED_MARKER,
            STT_FUNC,
            section,
            module.marker,
            MARKER_BYTES as u32,
        );
    }
    let sites = &module.relocations.sites;
    if !sites.sites.is_empty() || sites.overflow {
        let rows = sites.rows();
        let offset = writer.append(&rows, 4);
        writer.section(SectionHeader {
            entry_size: 8,
            ..header(
                ARM_UNAPPLIED_SECTION,
                SHT_PROGBITS,
                0,
                0,
                offset,
                rows.len() as u64,
            )
        });
    }
    let thumb_pointers = linking_tables(&mut writer, &module, &stubs, got, &functions, &exported)?;

    // Symbol table: locals first, as ELF requires.
    let mut table = vec![0; 16];
    for row in symbols.locals.iter().chain(&symbols.globals) {
        table.extend_from_slice(row);
    }
    let offset = writer.append(&table, 4);
    let names = writer.next_index() + 1;
    writer.section(SectionHeader {
        link: names,
        info: 1 + symbols.locals.len() as u32,
        entry_size: 16,
        ..header(".symtab", SHT_SYMTAB, 0, 0, offset, table.len() as u64)
    });
    let offset = writer.append(&symbols.names, 1);
    writer.section(header(
        ".strtab",
        SHT_STRTAB,
        0,
        0,
        offset,
        symbols.names.len() as u64,
    ));

    if !variables.is_empty() {
        let rows = variable_rows(&variables, module.variables.1);
        let offset = writer.append(&rows, 4);
        // Last of the sections here, where `read_variables` looks for it.
        writer.section(header(
            ".zword.variables",
            SHT_ZWORD_VARIABLES,
            0,
            0,
            offset,
            rows.len() as u64,
        ));
    }

    let warnings = warnings(
        &module,
        &Counts {
            stubs: stubs.len(),
            variables: variables.len(),
            own_symbols: module.own_symbols.len(),
            entries: placed_entries,
            exported_functions,
            unnamed_starts,
            unwind_left_out,
            thumb_pointers,
            got,
        },
    );
    report.warnings = fold_warnings(warnings.clone());
    let json = bounded_report_json_with(&report, &mut |stored, note| {
        let mut all = warnings.clone();
        all.push(note);
        *stored = fold_warnings(all);
    })?;
    let mut bytes = writer.finish(&json, u32::from(LAYOUT_VERSION))?;
    bytes[9..15].copy_from_slice(LAYOUT_MARK);
    bytes[15] = LAYOUT_VERSION;
    bytes[ASSUMED_FLOATS] = u8::from(undeclared_float_convention(module.headers.elf.flags));
    if let Some(start) = module
        .tables
        .info
        .as_ref()
        .and_then(|info| info.module_start)
    {
        bytes[24..28].copy_from_slice(&start.to_le_bytes());
    }
    Ok(ObjectLayout { bytes, report })
}

/// The Thumb functions relocated pointers name, bit 0 set: starts the
/// module's tables, symbols, calls or unwind table give, and addresses from
/// which a straight line of code reaches a relocated Thumb instruction. The
/// strings and constants of a module share the segment of its code, and may
/// have odd addresses, so being in it is no evidence.
///
/// The second value is whether pointers were left out because there are too
/// many to follow.
fn thumb_functions(
    module: &Module,
    entries: &[(String, u32)],
    unwind: &[u32],
) -> (BTreeSet<u32>, bool) {
    const MAX_FOLLOWED: usize = 50_000;
    let mut known: BTreeSet<u32> = entries
        .iter()
        .map(|entry| entry.1)
        .chain(unwind.iter().copied())
        .chain(
            module
                .own_symbols
                .iter()
                .filter(|symbol| symbol.is_function())
                .map(|symbol| symbol.address),
        )
        .filter(|address| address & 1 == 1)
        .collect();
    let modes = Modes::new(&module.memory, &module.relocations);
    let others: BTreeSet<u32> = module
        .relocations
        .pointers
        .iter()
        .map(|&(_, value)| value)
        .filter(|value| {
            value & 1 == 1 && !known.contains(value) && module.memory.is_code(value & !1, 2)
        })
        .collect();
    known.extend(
        others
            .iter()
            .take(MAX_FOLLOWED)
            .filter(|&value| modes.of(value & !1, u32::MAX) == Some(true)),
    );
    (known, others.len() > MAX_FOLLOWED)
}

/// `.dynsym`, `.dynstr`, `.rel.dyn` and `.dynamic`: what the module imports
/// and `exported` symbols, the import slots by name, and the relocated
/// pointers to one of the Thumb `functions`. Returns how many of the latter
/// there are.
fn linking_tables(
    writer: &mut Writer,
    module: &Module,
    stubs: &[Stub],
    got: u32,
    functions: &BTreeSet<u32>,
    exported: &[Exported],
) -> Result<usize> {
    let mut pointers: Vec<u32> = module
        .relocations
        .pointers
        .iter()
        .filter(|(_, value)| functions.contains(value))
        .map(|&(slot, _)| slot)
        .collect();
    pointers.sort_unstable();
    pointers.dedup();
    let mut names = vec![0_u8];
    let mut symbols = vec![0_u8; 16];
    let mut rows = Vec::with_capacity(8 * (stubs.len() + pointers.len()));
    for slot in &pointers {
        rows.extend_from_slice(&slot.to_le_bytes());
        rows.extend_from_slice(&R_ARM_RELATIVE.to_le_bytes());
    }
    for (index, stub) in stubs.iter().enumerate() {
        symbols.extend_from_slice(&(names.len() as u32).to_le_bytes());
        symbols.extend_from_slice(&[0; 8]);
        symbols.extend_from_slice(&[1 << 4 | STT_FUNC, 0, 0, 0]);
        names.extend_from_slice(stub.name.as_bytes());
        names.push(0);
        rows.extend_from_slice(&(got + 4 * index as u32).to_le_bytes());
        rows.extend_from_slice(&((index as u32 + 1) << 8 | R_ARM_GLOB_DAT).to_le_bytes());
    }
    // Imported variables are undefined here, as in any linked program.
    let undefined = module
        .tables
        .imports
        .iter()
        .filter(|import| import.kind == LinkedKind::Variable)
        .map(|import| Exported {
            name: module.tables.libraries[import.library].symbol_name(import.nid),
            kind: STT_OBJECT,
            section: 0,
            address: 0,
        });
    for symbol in undefined.chain(exported.iter().cloned()) {
        symbols.extend_from_slice(&(names.len() as u32).to_le_bytes());
        symbols.extend_from_slice(&symbol.address.to_le_bytes());
        symbols.extend_from_slice(&[0; 4]);
        symbols.extend_from_slice(&[1 << 4 | symbol.kind, 0]);
        symbols.extend_from_slice(&(symbol.section as u16).to_le_bytes());
        names.extend_from_slice(symbol.name.as_bytes());
        names.push(0);
    }
    if symbols.len() == 16 && pointers.is_empty() {
        return Ok(0);
    }
    let start = align_up(u64::from(got) + 4 * stubs.len() as u64, PAGE) + PAGE;
    let mut region = symbols;
    let symbol_bytes = region.len() as u64;
    let part = |region: &mut Vec<u8>, data: &[u8]| {
        region.resize(region.len().div_ceil(4) * 4, 0);
        let at = start + region.len() as u64;
        region.extend_from_slice(data);
        at
    };
    let names_at = part(&mut region, &names);
    let rows_at = part(&mut region, &rows);
    let mut dynamic = Vec::new();
    // DT_SYMTAB, DT_STRTAB, DT_STRSZ, DT_SYMENT, DT_REL, DT_RELSZ,
    // DT_RELENT, DT_NULL.
    for (tag, value) in [
        (6_u32, start),
        (5, names_at),
        (10, names.len() as u64),
        (11, 16),
        (17, rows_at),
        (18, rows.len() as u64),
        (19, 8),
        (0, 0),
    ] {
        dynamic.extend_from_slice(&tag.to_le_bytes());
        dynamic.extend_from_slice(&u32::try_from(value)?.to_le_bytes());
    }
    let dynamic_at = part(&mut region, &dynamic);
    ensure!(
        start + region.len() as u64 <= 1 << 32,
        "no room for the import tables"
    );
    let offset = writer.append(&region, 4);
    let at = |address: u64| offset + (address - start);
    let names_index = writer.next_index() + 1;
    let symbols_index = writer.section(SectionHeader {
        link: names_index,
        info: 1,
        entry_size: 16,
        ..header(
            ".dynsym",
            SHT_DYNSYM,
            SHF_ALLOC,
            start as u32,
            offset,
            symbol_bytes,
        )
    });
    writer.section(header(
        ".dynstr",
        SHT_STRTAB,
        SHF_ALLOC,
        names_at as u32,
        at(names_at),
        names.len() as u64,
    ));
    writer.section(SectionHeader {
        link: symbols_index,
        entry_size: 8,
        ..header(
            ".rel.dyn",
            SHT_REL,
            SHF_ALLOC,
            rows_at as u32,
            at(rows_at),
            rows.len() as u64,
        )
    });
    writer.section(SectionHeader {
        link: names_index,
        entry_size: 8,
        ..header(
            ".dynamic",
            6,
            SHF_ALLOC | SHF_WRITE,
            dynamic_at as u32,
            at(dynamic_at),
            dynamic.len() as u64,
        )
    });
    let size = region.len() as u64;
    writer.load(offset, start, size, size, 4);
    writer.dynamic(at(dynamic_at), dynamic_at, dynamic.len() as u64);
    Ok(pointers.len())
}

/// An exported function or variable, or an imported variable (section 0).
#[derive(Clone)]
struct Exported {
    name: String,
    kind: u8,
    section: u32,
    /// Bit 0 set for a Thumb function.
    address: u32,
}

struct Counts {
    stubs: usize,
    variables: usize,
    own_symbols: usize,
    entries: u64,
    exported_functions: usize,
    unnamed_starts: usize,
    unwind_left_out: usize,
    thumb_pointers: usize,
    got: u32,
}

/// What the layout did, most important first. A reader keeps eight.
fn warnings(module: &Module, counts: &Counts) -> Vec<String> {
    let relocations = &module.relocations;
    let info = module.tables.info.as_ref();
    let inflated = module
        .headers
        .self_header
        .iter()
        .flat_map(|header| &header.segments)
        .filter(|segment| segment.compression == "zlib" && segment.stored_length != 0)
        .count();
    let mut out = vec![format!(
        "PlayStation Vita module{} laid out by zword (layout v{LAYOUT_VERSION}) from its {} \
         ({}): bytes are the module's segments{}{}, not input file bytes at the same offsets; \
         {} relocations were applied ({} short and {} long entries, {} sites already held the \
         linked value), so relocated words are linked values",
        info.map_or_else(String::new, |info| format!(" {}", info.name)),
        if module.headers.self_header.is_some() {
            "SELF"
        } else {
            "SCE ELF"
        },
        module.headers.elf.elf_type_name,
        if inflated == 0 {
            String::new()
        } else {
            format!(", {inflated} of them inflated from the SELF")
        },
        if module.rebased {
            format!(
                ", moved to synthetic addresses from 0x{REBASE_ADDRESS:x} because the ones in \
                 the file cannot be used"
            )
        } else {
            ", at the addresses of the program headers".to_owned()
        },
        relocations.applied,
        relocations.short_entries,
        relocations.long_entries,
        relocations.already_linked,
    )];
    if !relocations.broken.is_empty() {
        out.push(format!(
            "the relocations of this module are not all known, so every function of the image is \
             partial: {}",
            relocations.broken.join("; ")
        ));
    }
    if relocations.unapplied != 0 {
        out.push(format!(
            "{} relocations were not applied; their sites keep the file's bytes and are listed \
             in {ARM_UNAPPLIED_SECTION}: a function whose instructions hold one, load one or form \
             the address of one is partial and names it. First: {}",
            relocations.unapplied,
            relocations.examples.join("; ")
        ));
    }
    if relocations.branches_at_marker != 0 || relocations.branches_trapped != 0 {
        out.push(format!(
            "of the branches whose relocation was not applied, {} are pointed at \
             {UNRESOLVED_MARKER} (0x{:x}) and {} were replaced by an undefined instruction \
             (udf): their real targets are unknown",
            relocations.branches_at_marker, module.marker, relocations.branches_trapped
        ));
    }
    if !module.tables.gaps.is_empty() {
        out.push(format!(
            "the module's import and export tables were read in part: {}",
            module.tables.gaps.join("; ")
        ));
    }
    if counts.stubs != 0 {
        out.push(format!(
            "{} imported functions are named by library and NID. The code of their stubs (.plt, \
             12 bytes each) is synthesized: a jump through an import slot (.got at 0x{:x}), in \
             place of the placeholder code in the file, as a loader writes one",
            counts.stubs, counts.got
        ));
    }
    if counts.variables != 0 {
        out.push(format!(
            "{} imported variables have no address before the module is loaded. Each has a \
             synthetic one from 0x{:x} (.zword.imports, zero-filled), written where the module \
             lists its uses, and a name by library and NID; their contents are not known",
            counts.variables, module.variables.0
        ));
    }
    if counts.own_symbols != 0 {
        out.push(format!(
            "{} symbols are those of the file's own symbol table",
            counts.own_symbols
        ));
    }
    out.push(format!(
        "{} function symbols come from the module's {} exported functions and its start and stop \
         entries; {} unnamed ones are starts that its relocated calls reach or its unwind table \
         (.ARM.exidx) lists, in the instruction set that a pointer, a call or a relocated instruction \
         at the start shows, and {} more the table \
         lists are left out because nothing shows theirs; {} relocated pointers with bit 0 set name one of these \
         or code that runs into a relocated Thumb instruction, and are taken as pointers to Thumb \
         functions{}. {} (ELF flags 0x{:x})",
        counts.entries,
        counts.exported_functions,
        counts.unnamed_starts,
        counts.unwind_left_out,
        counts.thumb_pointers,
        if relocations.pointers_dropped { " (more were not kept)" } else { "" },
        if undeclared_float_convention(module.headers.elf.flags) {
            "The file does not say how floating-point arguments are passed: they are taken to be \
             in VFP registers, as in the code VitaSDK's compiler makes, which is an assumption"
        } else {
            "Floating-point arguments are passed as the file declares"
        },
        module.headers.elf.flags
    ));
    out.extend(module.notes.iter().cloned());
    out
}
