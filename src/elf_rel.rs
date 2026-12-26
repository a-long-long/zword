//! Relocatable ELF objects (`ET_REL`: compiler `.o` files and Linux kernel
//! modules `.ko`) laid out as a linked image.
//!
//! An object's sections have no addresses and its code holds placeholders
//! where the linker will write call, jump and data targets. To analyze it as
//! code, zword assigns each allocated section a synthetic address, applies
//! the object's relocations (x86-64 and AArch64 types that GCC and Clang
//! emit), and writes the result as a linked ELF64 image (`ET_EXEC`):
//!
//! - allocated sections are grouped by kind (code, read-only data, writable
//!   data, zero-fill), each group on fresh pages from [`LAYOUT_BASE`], each
//!   section at its alignment in section-table order; the bytes of a group
//!   are copied into one `PT_LOAD` region padded to whole pages (code is then
//!   mapped without gaps), unchanged except at relocation sites, where the
//!   linked value is written; the report keeps each section's object offset;
//! - what zword synthesizes (import stubs, import slots, the page of the
//!   unresolved-branch marker, data cells of data externs) sits right after
//!   the code (layout v2), before the object's data and zero-fill, so that
//!   branches and PC-relative references from code reach it however large
//!   the object's `.bss` or `.lbss` is;
//! - function and data symbols move to the new `.symtab` at their addresses;
//! - each undefined symbol gets a synthesized import slot (`.got`, bound by a
//!   `GLOB_DAT` row of `.rela.dyn` to a `.dynsym` entry). One that a branch
//!   relocation names also gets a stub that jumps through the slot
//!   (`.plt.got` on x86-64, `.plt` on AArch64), so calls to it are named like
//!   calls to an import of a linked program; any other gets a zero-filled data
//!   cell (`.zword.extern`). Stubs and cells carry the symbol's name;
//! - a trailer records what was inferred (see [`LayoutReport`]).
//!
//! What is observed and what is not: section bytes, symbol names, sizes and
//! relocation records are read from the object. Addresses, the stub and slot
//! bytes and the linked values at relocation sites are produced here. A
//! relocation of an unsupported type, against a symbol that has no address,
//! or whose value does not fit its field is not applied: its site keeps the
//! object's bytes and the report counts it, which makes the image partial.
//!
//! Little-endian ELF32 ARM objects (32-bit ARM Linux kernel modules among
//! them) are laid out by the same rules as an ELF32 image, with the `SHT_REL`
//! relocations, Thumb bits and mapping symbols of the ARM ELF ABI: see
//! [`arm`].
//!
//! Debug sections are not part of a layout. [`dwarf`] relocates them with
//! its addresses when debug information is imported.

use std::collections::{BTreeMap, HashMap, HashSet};

use anyhow::{Context, Result, bail, ensure};
use object::read::ReadRef;
use serde::{Deserialize, Serialize};

#[path = "elf_rel_arm.rs"]
pub(crate) mod arm;
#[path = "elf_rel_dwarf.rs"]
pub mod dwarf;

pub use arm::{
    MAX_UNAPPLIED_SITES as ARM_MAX_UNAPPLIED_SITES, RELOCATION_TYPES as ARM_RELOCATION_TYPES,
    RESERVED_SECTIONS as ARM_RESERVED_SECTIONS, Treatment as ArmRelocationTreatment,
    UNAPPLIED_SECTION as ARM_UNAPPLIED_SECTION,
};
pub(crate) use arm::{
    is_mapping_name as is_arm_mapping_name, relocation_name as arm_relocation_name,
};

/// Version of the layout rules. A change of addresses or written bytes needs
/// a new version, because derived images are cached by it.
///
/// v2: the synthesized stubs, import slots, marker page and data cells come
/// right after the code instead of after zero-fill; a branch that still
/// cannot be pointed at the marker is replaced by a trap instruction.
///
/// Still 2 after 0.2.3, although two things are written that 0.2.3 did not
/// write. A relocation section whose `sh_link` is not the object's symbol
/// table was skipped with a warning; its branch sites are now pointed at
/// the marker or trapped, which changes the bytes laid out for an object
/// that has such a section (no assembler writes one). And ELF32 ARM
/// objects are laid out, which 0.2.3 refused, so no store holds a layout
/// of one. A v2 image that 0.2.3 stored is not misread for it: an image is
/// read by what it holds (its sections and symbols, and the report in its
/// trailer, with the warnings 0.2.3 wrote for the sections it skipped),
/// and no reader does anything that depends on which of the two
/// treatments made it. The one structure a reader takes from a layout on
/// trust, the ARM list of unapplied sites, is only in images no released
/// version wrote. A new version would lay out again every stored object
/// of every architecture and format, and give each a new derived image
/// (the id is of its bytes, which hold the version), to change nothing for
/// the objects compilers write: their layouts are the bytes of 0.2.3
/// (tests/relocatable_objects.rs pins them). What staying at 2 costs: a
/// store keeps the layout 0.2.3 made of an object with such a section,
/// where a call at one of those sites keeps its stored displacement as
/// that layout's warnings say, until the object is imported into a new
/// store.
pub const LAYOUT_VERSION: u32 = 2;
/// Largest object laid out. Bigger inputs are an explicit unsupported state.
pub const MAX_OBJECT_BYTES: u64 = 256 << 20;
/// The image reader accepts at most 4096 program headers; a few are needed
/// for the synthesized regions.
const MAX_LOADED_SECTIONS: usize = 60_000;
const MAX_SECTIONS: usize = 65_280;
const MAX_SYMBOLS: usize = 4 << 20;
const MAX_RELOCATIONS: usize = 32 << 20;
const MAX_NAME_BYTES: usize = 4096;
/// Examples of relocations that were not applied, kept in the report.
const MAX_EXAMPLES: usize = 16;
/// First synthetic section address. Low enough that 32-bit absolute
/// relocations (`R_X86_64_32S` of kernel code) fit.
pub const LAYOUT_BASE: u64 = 0x10000;
const PAGE: u64 = 0x1000;
/// Section alignment above this is treated as this.
const MAX_ALIGN: u64 = 0x10000;

/// Bytes a layout of an object of `object_bytes` may write into the derived
/// image (zero-fill is laid out as address space only and does not count).
///
/// Section contents come from the object, so a linker-like layout is about
/// the size of the object plus alignment padding and the few synthesized
/// regions. Without a total, 60,000 one-byte sections aligned to 64 KiB, or
/// many section headers naming one byte range, lay a few megabytes out to
/// gigabytes. Four times the object plus 64 MiB leaves room for 16,000
/// page-aligned one-byte sections in an object of any size and for every
/// object in the corpus (the largest ratio there is under 1.2); a layout
/// over it is refused with the numbers, not cut.
pub fn layout_budget(object_bytes: usize) -> u64 {
    (object_bytes as u64)
        .saturating_mul(4)
        .saturating_add(64 << 20)
}

/// Bytes of symbol and section names a layout copies out of an object of
/// `object_bytes`.
///
/// A name is at most 4 KiB, but a 24-byte ELF symbol row or an 18-byte COFF
/// one can each name the same 4 KiB string, so rows x 4 KiB (16 GiB at the
/// row limit) were held. Names come from the object's string table, so
/// their sum is under the object's size unless rows share strings; twice
/// the object plus 16 MiB allows for tail-merged tables and still refuses
/// the layout long before the copies matter.
pub fn name_budget(object_bytes: usize) -> u64 {
    (object_bytes as u64)
        .saturating_mul(2)
        .saturating_add(16 << 20)
}

const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_DYNAMIC: u32 = 6;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHT_SYMTAB_SHNDX: u32 = 18;
const SHF_WRITE: u64 = 1;
const SHF_ALLOC: u64 = 2;
const SHF_EXECINSTR: u64 = 4;
const SHN_UNDEF: u16 = 0;
const SHN_LORESERVE: u16 = 0xff00;
const SHN_ABS: u16 = 0xfff1;
const SHN_COMMON: u16 = 0xfff2;
const SHN_XINDEX: u16 = 0xffff;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STT_SECTION: u8 = 3;
const STT_FILE: u8 = 4;
const STT_TLS: u8 = 6;
const STB_LOCAL: u8 = 0;
const EM_X86_64: u16 = 62;
const EM_AARCH64: u16 = 183;

/// Trailer magic of a derived image: the last bytes of the file are
/// `MAGIC`, the layout version (u32), the report offset and length (u64).
pub const TRAILER_MAGIC: &[u8; 12] = b"ZWORDLAYOUT\0";
pub const TRAILER_BYTES: usize = 12 + 4 + 8 + 8;
pub const MAX_REPORT_BYTES: u64 = 256 * 1024;

/// What a layout read, produced and could not do. Stored in the derived
/// image's trailer; its `warnings` become the image's discovery warnings.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct LayoutReport {
    /// `elf_relocatable` or `coff_object`.
    pub format: String,
    pub architecture: String,
    pub layout_version: u32,
    /// SHA-256 of the object the layout was made from.
    pub source_sha256: String,
    pub sections: Vec<LaidOutSection>,
    pub externs: Vec<ExternSymbol>,
    pub relocations_applied: u64,
    /// Relocations of sections that are not laid out (debug information).
    pub relocations_skipped: u64,
    /// Relocations left unapplied: unsupported type, no symbol address,
    /// value out of range, or a site outside its section.
    pub relocations_unapplied: u64,
    pub unapplied_examples: Vec<String>,
    /// Branch sites among the unapplied relocations that were pointed at
    /// the synthesized [`UNRESOLVED_MARKER`] function, so that no branch
    /// reads as a call or jump to a real address. Omitted when zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unresolved_branches: u64,
    /// Branch sites among the unapplied relocations that the marker was out
    /// of reach of, replaced by a trap instruction. Omitted when zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub unresolved_branches_trapped: u64,
    /// Section and extern rows left out of the stored report to keep it
    /// within [`MAX_REPORT_BYTES`]; the in-memory report and the object's
    /// own section and symbol tables hold every one. Omitted when zero.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub sections_omitted: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub externs_omitted: u64,
    pub warnings: Vec<String>,
    /// Bytes of the derived image, from its start, that are the header and
    /// contents of the input; what follows is zword's. PlayStation Vita
    /// modules only (`crate::vita`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_bytes_end: Option<u64>,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LaidOutSection {
    pub name: String,
    /// Index in the object's section table (COFF: 1-based section number).
    pub object_index: u32,
    /// Synthetic address.
    pub address: u64,
    pub size: u64,
    /// Offset of the section's bytes in the object; `None` for zero-fill.
    pub object_file_offset: Option<u64>,
    pub executable: bool,
    pub writable: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternSymbol {
    pub name: String,
    /// `code` when a branch relocation names it, else `data`.
    pub kind: String,
    /// Address references to the symbol resolve to: its synthesized stub
    /// (code) or zero-filled data cell (data).
    pub stub: u64,
    /// Address of the synthesized import slot the stub jumps through.
    pub slot: u64,
}

pub struct ObjectLayout {
    /// The derived image, trailer included.
    pub bytes: Vec<u8>,
    pub report: LayoutReport,
}

/// The architecture of a relocatable object this module lays out
/// (little-endian ELF64 x86-64 and AArch64, little-endian ELF32 ARM), from
/// its header bytes (at least 20). `None` for anything else.
pub fn relocatable_architecture(header: &[u8]) -> Option<&'static str> {
    if arm::is_arm_object(header) {
        return Some("arm");
    }
    if header.len() < 20 || &header[..4] != b"\x7fELF" || header[4] != 2 || header[5] != 1 {
        return None;
    }
    if u16::from_le_bytes([header[16], header[17]]) != 1 {
        return None;
    }
    match u16::from_le_bytes([header[18], header[19]]) {
        EM_X86_64 => Some("x86_64"),
        EM_AARCH64 => Some("aarch64"),
        _ => None,
    }
}

/// Why an `ET_REL` header is not laid out, or `None` when it is one this
/// module lays out (or not a relocatable ELF at all).
pub fn unsupported_reason(header: &[u8]) -> Option<String> {
    if header.len() < 20 || &header[..4] != b"\x7fELF" {
        return None;
    }
    let little = header[5] == 1;
    let read16 = |at: usize| {
        let raw = [header[at], header[at + 1]];
        if little {
            u16::from_le_bytes(raw)
        } else {
            u16::from_be_bytes(raw)
        }
    };
    if read16(16) != 1 || relocatable_architecture(header).is_some() {
        return None;
    }
    let machine = match read16(18) {
        3 => "i386".to_owned(),
        40 => "ARM (32-bit)".to_owned(),
        8 => "MIPS".to_owned(),
        20 | 21 => "PowerPC".to_owned(),
        243 => "RISC-V".to_owned(),
        other => format!("e_machine {other}"),
    };
    let class = if header[4] == 2 { "ELF64" } else { "ELF32" };
    let order = if little { "little" } else { "big" };
    Some(format!(
        "relocatable ELF object (ET_REL) for {machine} ({class}, {order}-endian): zword lays out \
         and relocates little-endian ELF64 x86-64 and AArch64 objects and little-endian ELF32 \
         ARM objects only, so this object's sections have no addresses and its code is not \
         analyzed"
    ))
}

#[derive(Clone)]
struct Section {
    name: String,
    kind: u32,
    flags: u64,
    /// Zero in an object; the given address in an image laid out from one.
    address: u64,
    offset: u64,
    size: u64,
    link: u32,
    info: u32,
    align: u64,
    entry_size: u64,
}

struct Symbol {
    name: String,
    info: u8,
    other: u8,
    shndx: u32,
    value: u64,
    size: u64,
}

impl Symbol {
    fn kind(&self) -> u8 {
        self.info & 0xf
    }
    fn binding(&self) -> u8 {
        self.info >> 4
    }
}

fn u16_at(bytes: &[u8], at: usize) -> Result<u16> {
    let raw = bytes
        .get(at..at.checked_add(2).context("offset overflow")?)
        .context("read past the end of the object")?;
    Ok(u16::from_le_bytes([raw[0], raw[1]]))
}

fn u32_at(bytes: &[u8], at: usize) -> Result<u32> {
    let raw = bytes
        .get(at..at.checked_add(4).context("offset overflow")?)
        .context("read past the end of the object")?;
    Ok(u32::from_le_bytes(raw.try_into()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Result<u64> {
    let raw = bytes
        .get(at..at.checked_add(8).context("offset overflow")?)
        .context("read past the end of the object")?;
    Ok(u64::from_le_bytes(raw.try_into()?))
}

fn name_at(table: &[u8], offset: u32) -> String {
    let Some(rest) = table.get(offset as usize..) else {
        return String::new();
    };
    let rest = &rest[..rest.len().min(MAX_NAME_BYTES)];
    let end = rest
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(rest.len());
    String::from_utf8_lossy(&rest[..end]).into_owned()
}

/// Name every section from the section-name string table. Each header may
/// name the same 4 KiB string, so the names are counted against
/// [`name_budget`] as they are copied, like symbol names. Returns their
/// total length.
fn name_sections(sections: &mut [Section], names: &[u8], object_bytes: usize) -> Result<u64> {
    let budget = name_budget(object_bytes);
    let mut total = 0u64;
    for section in sections {
        let offset: u32 = section.name.parse().unwrap_or(u32::MAX);
        section.name = name_at(names, offset);
        total += section.name.len() as u64;
        ensure!(
            total <= budget,
            "section names add up to more than {budget} bytes (twice the object plus 16 MiB): \
             headers share long names, so the object is not laid out"
        );
    }
    Ok(total)
}

/// The two classes of ELF object laid out, both little-endian.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Elf32,
    Elf64,
}

impl Class {
    /// Bytes of a row of a relocation table.
    fn relocation_bytes(self, rela: bool) -> usize {
        match (self, rela) {
            (Class::Elf64, true) => 24,
            (Class::Elf64, false) => 16,
            (Class::Elf32, true) => 12,
            (Class::Elf32, false) => 8,
        }
    }

    /// Bytes of a row of the symbol table.
    fn symbol_bytes(self) -> usize {
        match self {
            Class::Elf64 => 24,
            Class::Elf32 => 16,
        }
    }
}

/// The section headers of an object, and the string table that names them.
/// The name of a section is still its offset in that table
/// ([`name_sections`] reads them).
fn read_sections<'a, D: ReadRef<'a>>(data: D, class: Class) -> Result<(Vec<Section>, &'a [u8])> {
    let wide = class == Class::Elf64;
    let (name, header_bytes, row_bytes) = if wide {
        ("ELF64", 64, 64)
    } else {
        ("ELF32", 52, 40)
    };
    let length = data.len().ok().context("reading the object's length")?;
    let header = data
        .read_bytes_at(0, header_bytes)
        .ok()
        .with_context(|| format!("{name} header is truncated"))?;
    let (table_offset, entry_size, count, names_index) = if wide {
        (u64_at(header, 40)?, 58, 60, 62)
    } else {
        (u64::from(u32_at(header, 32)?), 46, 48, 50)
    };
    let mut section_count = u64::from(u16_at(header, count)?);
    let mut names_index = u32::from(u16_at(header, names_index)?);
    ensure!(
        table_offset != 0 && u64::from(u16_at(header, entry_size)?) == row_bytes,
        "relocatable object has no {name} section header table"
    );
    let past_end = |index: u64| format!("section header {index} lies past the end of the object");
    let first = data
        .read_bytes_at(table_offset, row_bytes)
        .ok()
        .with_context(|| past_end(0))?;
    if section_count == 0 {
        section_count = if wide {
            u64_at(first, 32)?
        } else {
            u64::from(u32_at(first, 20)?)
        };
    }
    if names_index == u32::from(SHN_XINDEX) {
        names_index = u32_at(first, if wide { 40 } else { 24 })?;
    }
    ensure!(
        (1..=MAX_SECTIONS as u64).contains(&section_count),
        "relocatable object declares {section_count} sections"
    );
    let table = data
        .read_bytes_at(table_offset, section_count * row_bytes)
        .ok()
        .with_context(|| past_end(length.saturating_sub(table_offset) / row_bytes))?;
    let mut sections = Vec::with_capacity(section_count as usize);
    for row in table.chunks_exact(row_bytes as usize) {
        let word = |at: usize| u32_at(row, at);
        // An address-sized field.
        let long = |at: usize| {
            if wide {
                u64_at(row, at)
            } else {
                u32_at(row, at).map(u64::from)
            }
        };
        let fields = if wide {
            [8, 16, 24, 32, 40, 44, 48, 56]
        } else {
            [8, 12, 16, 20, 24, 28, 32, 36]
        };
        let section = Section {
            name: word(0)?.to_string(),
            kind: word(4)?,
            flags: long(fields[0])?,
            address: long(fields[1])?,
            offset: long(fields[2])?,
            size: long(fields[3])?,
            link: word(fields[4])?,
            info: word(fields[5])?,
            align: long(fields[6])?,
            entry_size: long(fields[7])?,
        };
        if section.kind != SHT_NOBITS && section.kind != 0 {
            let end = section
                .offset
                .checked_add(section.size)
                .context("section range overflow")?;
            ensure!(
                end <= length,
                "section {} extends past the object",
                section.name
            );
        }
        sections.push(section);
    }
    let names: &'a [u8] = match sections.get(names_index as usize) {
        Some(table) if table.kind == SHT_STRTAB => data
            .read_bytes_at(table.offset, table.size)
            .ok()
            .context("reading the section names")?,
        _ => &[],
    };
    Ok((sections, names))
}

/// Code, read-only data, writable data or zero-fill: the order in which a
/// layout places the allocated sections.
fn section_group(section: &Section) -> u8 {
    if section.kind == SHT_NOBITS {
        3
    } else if section.flags & SHF_EXECINSTR != 0 {
        0
    } else if section.flags & SHF_WRITE == 0 {
        1
    } else {
        2
    }
}

/// The allocated sections in layout order: by group, each in section-table
/// order. A layout keeps the first [`MAX_LOADED_SECTIONS`], and its image
/// lists them in this order from section 1.
fn allocated_sections(sections: &[Section]) -> Vec<usize> {
    let mut ordered: Vec<usize> = (0..sections.len())
        .filter(|&index| {
            let section = &sections[index];
            section.flags & SHF_ALLOC != 0 && section.size != 0 && section.kind != 0
        })
        .collect();
    ordered.sort_by_key(|&index| (section_group(&sections[index]), index));
    ordered
}

/// One row of the symbol table.
struct SymbolRow {
    /// Offset of the name in the table's string table.
    name: u32,
    info: u8,
    other: u8,
    shndx: u32,
    value: u64,
    size: u64,
}

/// Row `index` of the symbol table `table`. `extended` is the section that
/// holds the section indices past the 16 bits of a row.
fn symbol_row(
    table: &[u8],
    index: usize,
    class: Class,
    extended: Option<&[u8]>,
) -> Option<SymbolRow> {
    let width = class.symbol_bytes();
    let start = index.checked_mul(width)?;
    let row = table.get(start..start.checked_add(width)?)?;
    let (info, shndx, value, size) = match class {
        Class::Elf64 => (4, 6, u64_at(row, 8).ok()?, u64_at(row, 16).ok()?),
        Class::Elf32 => (
            12,
            14,
            u64::from(u32_at(row, 4).ok()?),
            u64::from(u32_at(row, 8).ok()?),
        ),
    };
    let mut shndx = u32::from(u16_at(row, shndx).ok()?);
    if shndx == u32::from(SHN_XINDEX) {
        shndx = extended
            .and_then(|table| u32_at(table, index.checked_mul(4)?).ok())
            .unwrap_or(u32::MAX);
    }
    Some(SymbolRow {
        name: u32_at(row, 0).ok()?,
        info: row[info],
        other: row[info + 1],
        shndx,
        value,
        size,
    })
}

/// The section with the extended section indices of the symbol table.
fn extended_indices(sections: &[Section], symtab: usize) -> Option<&Section> {
    sections
        .iter()
        .find(|section| section.kind == SHT_SYMTAB_SHNDX && section.link as usize == symtab)
}

/// One row of a relocation table; `addend` is None for `SHT_REL`, where it
/// stands in the section.
struct RelocationRow {
    offset: u64,
    symbol: usize,
    kind: u32,
    addend: Option<i64>,
}

fn relocation_row(row: &[u8], class: Class, rela: bool) -> Result<RelocationRow> {
    Ok(match class {
        Class::Elf64 => {
            let info = u64_at(row, 8)?;
            RelocationRow {
                offset: u64_at(row, 0)?,
                symbol: (info >> 32) as usize,
                kind: info as u32,
                addend: rela.then(|| u64_at(row, 16)).transpose()?.map(|a| a as i64),
            }
        }
        Class::Elf32 => {
            let info = u32_at(row, 4)?;
            RelocationRow {
                offset: u64::from(u32_at(row, 0)?),
                symbol: (info >> 8) as usize,
                kind: info & 0xff,
                addend: rela
                    .then(|| u32_at(row, 8))
                    .transpose()?
                    .map(|a| i64::from(a as i32)),
            }
        }
    })
}

/// The zero-fill given to common symbols after the sections, from `cursor`:
/// the address of each by symbol index, where they start (None without
/// any) and where they end. `symbols` has the index, alignment and size of
/// each common symbol in table order.
fn place_commons(
    symbols: impl Iterator<Item = (usize, u64, u64)>,
    cursor: u64,
) -> Result<(HashMap<usize, u64>, Option<u64>, u64)> {
    let mut placed = HashMap::new();
    let mut start = None;
    let mut end = cursor;
    for (index, align, size) in symbols {
        if size == 0 {
            continue;
        }
        if start.is_none() {
            end = align_up(end, PAGE)?;
            start = Some(end);
        }
        end = align_up(end, align.max(1))?;
        placed.insert(index, end);
        end = end.checked_add(size).context("common symbol overflow")?;
    }
    Ok((placed, start, end))
}

fn align_up(value: u64, align: u64) -> Result<u64> {
    let align = align.clamp(1, MAX_ALIGN);
    let align = if align.is_power_of_two() {
        align
    } else {
        align.next_power_of_two().min(MAX_ALIGN)
    };
    value
        .checked_add(align - 1)
        .map(|value| value & !(align - 1))
        .context("layout address overflow")
}

fn section_bytes<'a>(bytes: &'a [u8], section: &Section) -> Result<&'a [u8]> {
    let start = usize::try_from(section.offset)?;
    let end = start
        .checked_add(usize::try_from(section.size)?)
        .context("section range overflow")?;
    bytes
        .get(start..end)
        .with_context(|| format!("section {} extends past the object", section.name))
}

/// One relocation that was not applied, for the report.
struct Unapplied<'a> {
    report: &'a mut LayoutReport,
}

impl Unapplied<'_> {
    fn record(&mut self, text: impl FnOnce() -> String) {
        self.report.relocations_unapplied += 1;
        if self.report.unapplied_examples.len() < MAX_EXAMPLES {
            self.report.unapplied_examples.push(text());
        }
    }
}

/// The rows of relocation sections whose `sh_link` is not the object's
/// symbol table ("foreign" tables), counted apart from the object's own
/// relocations: 0.2.3 skipped such a section without reading it, so its rows
/// never counted toward [`MAX_RELOCATIONS`] or the bytes the tables may
/// take, and an object must not be refused now for rows that were not a
/// reason then. Each visited row is examined (its site is marked), so the
/// visited ones have the same two limits of their own; a table past them is
/// counted as unapplied without being read, as every such table was.
#[derive(Default)]
pub(crate) struct ForeignRows {
    pub(crate) rows: usize,
    bytes: usize,
    pub(crate) unvisited_tables: u64,
    pub(crate) unvisited_rows: u64,
}

impl ForeignRows {
    /// Whether the `rows` of one more foreign table, `width` bytes each,
    /// are visited.
    pub(crate) fn admit(&mut self, rows: usize, width: usize, object_bytes: usize) -> bool {
        let total = self.rows.saturating_add(rows);
        let bytes = self.bytes.saturating_add(rows.saturating_mul(width));
        if total > MAX_RELOCATIONS || bytes > object_bytes {
            self.unvisited_tables += 1;
            self.unvisited_rows += rows as u64;
            false
        } else {
            self.rows = total;
            self.bytes = bytes;
            true
        }
    }
}

/// Lay out a little-endian ELF64 x86-64 or AArch64 relocatable object, or
/// a little-endian ELF32 ARM one ([`arm`]).
pub fn layout(bytes: &[u8], source_sha256: &str) -> Result<ObjectLayout> {
    if arm::is_arm_object(bytes) {
        return arm::layout(bytes, source_sha256);
    }
    ensure!(
        bytes.len() as u64 <= MAX_OBJECT_BYTES,
        "object exceeds the {} MiB layout limit",
        MAX_OBJECT_BYTES >> 20
    );
    let architecture = relocatable_architecture(bytes)
        .context("not a little-endian ELF64 x86-64 or AArch64 relocatable object")?;
    let x86 = architecture == "x86_64";
    let (mut sections, names) = read_sections(bytes, Class::Elf64)?;
    name_sections(&mut sections, names, bytes.len())?;

    let mut report = LayoutReport {
        format: "elf_relocatable".to_owned(),
        architecture: architecture.to_owned(),
        layout_version: LAYOUT_VERSION,
        source_sha256: source_sha256.to_owned(),
        ..LayoutReport::default()
    };

    // Allocated sections: code, then read-only data, then writable data,
    // then zero-fill, each group in section-table order on a fresh page.
    let group = |index: &usize| section_group(&sections[*index]);
    let mut ordered = allocated_sections(&sections);
    if ordered.len() > MAX_LOADED_SECTIONS {
        report.warnings.push(format!(
            "{} of {} allocated sections were laid out: the image reader maps at most \
             {MAX_LOADED_SECTIONS} sections",
            MAX_LOADED_SECTIONS,
            ordered.len()
        ));
        ordered.truncate(MAX_LOADED_SECTIONS);
    }
    // Addresses are given below, once the synthesized regions that follow
    // the code are sized.
    let laid_out: std::collections::HashSet<usize> = ordered.iter().copied().collect();

    // The symbol table.
    let symtab_index = sections
        .iter()
        .position(|section| section.kind == SHT_SYMTAB);
    let mut symbols: Vec<Symbol> = Vec::new();
    if let Some(symtab_index) = symtab_index {
        let table = &sections[symtab_index];
        ensure!(
            table.entry_size == 24 || table.entry_size == 0,
            "symbol table entry size is {}",
            table.entry_size
        );
        let raw = section_bytes(bytes, table)?;
        let count = raw.len() / 24;
        ensure!(count <= MAX_SYMBOLS, "symbol table has {count} rows");
        let strings = sections
            .get(table.link as usize)
            .map(|strings| section_bytes(bytes, strings))
            .transpose()?
            .unwrap_or_default();
        let extended = extended_indices(&sections, symtab_index)
            .map(|section| section_bytes(bytes, section))
            .transpose()?;
        symbols.reserve(count);
        // Every row may name the same 4 KiB string (see `name_budget`).
        let name_budget = name_budget(bytes.len());
        let mut name_bytes = 0u64;
        for index in 0..count {
            let row = symbol_row(raw, index, Class::Elf64, extended)
                .context("read past the end of the symbol table")?;
            let name = name_at(strings, row.name);
            name_bytes += name.len() as u64;
            ensure!(
                name_bytes <= name_budget,
                "symbol names add up to more than {name_budget} bytes (twice the object plus \
                 16 MiB): rows share long names, so the object is not laid out"
            );
            symbols.push(Symbol {
                name,
                info: row.info,
                other: row.other,
                shndx: row.shndx,
                value: row.value,
                size: row.size,
            });
        }
    } else {
        report
            .warnings
            .push("relocatable object has no symbol table: no function starts or names".to_owned());
    }

    // The relocation tables of laid-out sections.
    struct Table {
        target: usize,
        rows: usize,
        offset: usize,
        rela: bool,
        /// Its `sh_link` is not the object's symbol table: the symbols its
        /// rows name are unknown, so none is applied, and every row is an
        /// unapplied relocation of its site like any other (a branch there
        /// is pointed at the marker).
        foreign: bool,
    }
    let mut tables = Vec::new();
    let mut total_rows = 0usize;
    let mut table_bytes = 0usize;
    // (tables, rows, the first table's name and index, where the warning
    // that counts them goes).
    let mut foreign_tables: (u64, u64, Option<(String, usize, usize)>) = (0, 0, None);
    let mut foreign_rows = ForeignRows::default();
    for (index, section) in sections.iter().enumerate() {
        if !matches!(section.kind, SHT_RELA | SHT_REL) {
            continue;
        }
        let rela = section.kind == SHT_RELA;
        let width = if rela { 24 } else { 16 };
        let rows = (section.size / width) as usize;
        let target = section.info as usize;
        if !laid_out.contains(&target) || sections.get(target).is_none_or(|s| s.size == 0) {
            report.relocations_skipped += rows as u64;
            continue;
        }
        let foreign = Some(section.link as usize) != symtab_index;
        if foreign {
            foreign_tables.0 += 1;
            foreign_tables.1 += rows as u64;
            foreign_tables.2.get_or_insert_with(|| {
                (
                    section.name.chars().take(64).collect(),
                    index,
                    report.warnings.len(),
                )
            });
            // Counted apart from the object's own relocations, and visited
            // only within their own limits (see `ForeignRows`).
            if foreign_rows.admit(rows, width as usize, bytes.len()) {
                tables.push(Table {
                    target,
                    rows,
                    offset: usize::try_from(section.offset)?,
                    rela,
                    foreign,
                });
            } else {
                report.relocations_unapplied += rows as u64;
            }
            continue;
        }
        total_rows = total_rows.saturating_add(rows);
        ensure!(
            total_rows <= MAX_RELOCATIONS,
            "object has more than {MAX_RELOCATIONS} relocations"
        );
        // Each table's rows are bytes of the object, so the tables together
        // fit in it unless headers alias one table (65,000 headers over one
        // 12 KB table were 32 million rows, each examined and reported).
        table_bytes = table_bytes.saturating_add(rows.saturating_mul(width as usize));
        ensure!(
            table_bytes <= bytes.len(),
            "relocation tables add up to {table_bytes} bytes in a {}-byte object: section \
             headers share one table, so the object is not laid out",
            bytes.len()
        );
        tables.push(Table {
            target,
            rows,
            offset: usize::try_from(section.offset)?,
            rela,
            foreign,
        });
    }
    // One warning for all of them, where the first was met: a warning per
    // section would push the summaries out of the warnings a reader keeps.
    if let (count, rows, Some((name, index, at))) = &foreign_tables {
        let mut text = format!(
            "{count} relocation sections name a symbol table other than the object's \
             (first: {name}, index {index}); their {rows} relocations were not applied"
        );
        if foreign_rows.unvisited_rows != 0 {
            text.push_str(&format!(
                "; {} of those rows, in {} of the sections, are past what is read of them (as \
                 many rows as the object has bytes for, {MAX_RELOCATIONS} at most): their \
                 sites were not visited, so a branch there keeps its stored displacement",
                foreign_rows.unvisited_rows, foreign_rows.unvisited_tables
            ));
        }
        report.warnings.insert(*at, text);
    }
    let row_of = |table: &Table, row: usize| -> Result<(u64, u32, u32, i64)> {
        let width = Class::Elf64.relocation_bytes(table.rela);
        let at = table.offset + row * width;
        let raw = bytes
            .get(at..at + width)
            .context("read past the end of the object")?;
        let row = relocation_row(raw, Class::Elf64, table.rela)?;
        Ok((
            row.offset,
            row.symbol as u32,
            row.kind,
            row.addend.unwrap_or(0),
        ))
    };

    // Undefined symbols and symbols referenced through the GOT.
    let got_types: &[u32] = if x86 {
        &[3, 9, 41, 42]
    } else {
        &[309, 311, 312]
    };
    let mut extern_index: BTreeMap<String, usize> = BTreeMap::new();
    let mut extern_of_symbol: HashMap<usize, usize> = HashMap::new();
    let mut got_of_symbol: HashMap<usize, usize> = HashMap::new();
    let mut extern_names: Vec<String> = Vec::new();
    // The first object symbol of each extern name, for its binding and type.
    let mut extern_first: Vec<usize> = Vec::new();
    let mut got_symbols: Vec<usize> = Vec::new();
    // An extern is code when a branch relocation names it (x86-64 PLT32 or
    // PC32 at the rel32 of a call or jmp; AArch64 CALL26 or JUMP26), and data
    // otherwise. Its largest positive addend sizes its data cell.
    let mut extern_code: Vec<bool> = Vec::new();
    let mut extern_reach: Vec<u64> = Vec::new();
    for table in tables.iter().filter(|table| !table.foreign) {
        let target = &sections[table.target];
        let code_section = target.flags & SHF_EXECINSTR != 0 && target.kind != SHT_NOBITS;
        for row in 0..table.rows {
            let (offset, symbol, kind, addend) = row_of(table, row)?;
            let symbol = symbol as usize;
            let Some(entry) = symbols.get(symbol) else {
                continue;
            };
            if symbol != 0 && entry.shndx == u32::from(SHN_UNDEF) {
                let id = match extern_of_symbol.get(&symbol) {
                    Some(&id) => id,
                    None => {
                        let name = if entry.name.is_empty() {
                            format!("undefined_symbol_{symbol}")
                        } else {
                            entry.name.clone()
                        };
                        let next = extern_names.len();
                        let id = *extern_index.entry(name.clone()).or_insert_with(|| {
                            extern_names.push(name);
                            extern_first.push(symbol);
                            extern_code.push(false);
                            extern_reach.push(0);
                            next
                        });
                        extern_of_symbol.insert(symbol, id);
                        id
                    }
                };
                let branch = if x86 {
                    let opcode = offset
                        .checked_sub(1)
                        .and_then(|at| at.checked_add(target.offset))
                        .and_then(|at| bytes.get(at as usize));
                    kind == 4 || (kind == 2 && code_section && matches!(opcode, Some(0xe8 | 0xe9)))
                } else {
                    matches!(kind, 282 | 283)
                };
                extern_code[id] |= branch;
                // A PC-relative field's addend includes the field's distance
                // to the next instruction (at most 4 bytes on x86-64).
                let reach = if x86 && matches!(kind, 2 | 4 | 9 | 41 | 42) {
                    addend.saturating_add(4)
                } else {
                    addend
                };
                extern_reach[id] = extern_reach[id].max(reach.clamp(0, 1 << 20) as u64);
            } else if got_types.contains(&kind) && !got_of_symbol.contains_key(&symbol) {
                got_of_symbol.insert(symbol, got_symbols.len());
                got_symbols.push(symbol);
            }
        }
    }

    // Addresses. The code group comes first; right after it, the regions
    // zword synthesizes: a guard page (so the stubs do not continue the code
    // region), the stubs of code externs, one import slot per extern and the
    // GOT slots of defined symbols, a page reserved for the unresolved-branch
    // marker, and the data cells of data externs (zero-fill). Then read-only
    // data, writable data and zero-fill, each group on fresh pages. Code
    // reaches everything synthesized within its own size, whatever the size
    // of the object's data and zero-fill (an object with a 200 MiB `.bss`
    // still reaches its stubs with CALL26).
    let mut addresses: HashMap<usize, u64> = HashMap::new();
    let mut place =
        |members: &[usize], mut cursor: u64, report: &mut LayoutReport| -> Result<u64> {
            for &index in members {
                let section = &sections[index];
                cursor = align_up(cursor, section.align)?;
                addresses.insert(index, cursor);
                report.sections.push(LaidOutSection {
                    name: section.name.clone(),
                    object_index: index as u32,
                    address: cursor,
                    size: section.size,
                    object_file_offset: (section.kind != SHT_NOBITS).then_some(section.offset),
                    executable: section.flags & SHF_EXECINSTR != 0,
                    writable: section.flags & SHF_WRITE != 0,
                });
                cursor = cursor
                    .checked_add(section.size)
                    .context("layout address overflow")?;
                ensure!(
                    cursor < 1 << 47,
                    "laid-out sections exceed the address space"
                );
            }
            Ok(cursor)
        };
    let members_of = |kind: u8| -> Vec<usize> {
        ordered
            .iter()
            .copied()
            .filter(|index| group(index) == kind)
            .collect()
    };
    let code_end = place(&members_of(0), LAYOUT_BASE, &mut report)?;
    let mut stub_index: HashMap<usize, usize> = HashMap::new();
    for id in 0..extern_names.len() {
        if extern_code[id] {
            stub_index.insert(id, stub_index.len());
        }
    }
    let stub_bytes: u64 = if x86 { 8 } else { 16 };
    let stub_start = align_up(code_end, PAGE)? + PAGE;
    let stub_end = stub_start + stub_bytes * stub_index.len() as u64;
    let got_start = align_up(stub_end, PAGE)?;
    let slot_count = extern_names.len() + got_symbols.len();
    let got_end = got_start + 8 * slot_count as u64;
    // Reserved whether or not a branch needs it, so that addresses do not
    // depend on which relocations apply.
    let marker_start = align_up(got_end, PAGE)?;
    let data_start = marker_start + PAGE;
    let mut data_cell: HashMap<usize, (u64, u64)> = HashMap::new();
    let mut data_end = data_start;
    for id in 0..extern_names.len() {
        if !extern_code[id] {
            let size = align_up(extern_reach[id] + 8, 16)?;
            data_cell.insert(id, (data_end, size));
            data_end += size;
        }
    }
    let mut cursor = data_end;
    for kind in 1..4 {
        let members = members_of(kind);
        if !members.is_empty() {
            cursor = place(&members, align_up(cursor, PAGE)?, &mut report)?;
        }
    }
    drop(place);

    // An empty allocated section (a `.bss` of size 0 that code still names as
    // `.bss + 0`) occupies no bytes: it is given the end address of the last
    // laid-out section of its kind, or the end of the layout, as a label.
    let mut group_ends = HashMap::new();
    for &index in &ordered {
        let end = addresses[&index] + sections[index].size;
        let slot = group_ends.entry(group(&index)).or_insert(end);
        *slot = (*slot).max(end);
    }
    for (index, section) in sections.iter().enumerate() {
        if section.flags & SHF_ALLOC != 0 && section.size == 0 && section.kind != 0 {
            let address = group_ends.get(&group(&index)).copied().unwrap_or(cursor);
            addresses.insert(index, address);
        }
    }

    // Common symbols get zero-fill space after the sections.
    let (common, common_start, common_end) = place_commons(
        symbols
            .iter()
            .enumerate()
            .filter(|(_, symbol)| symbol.shndx == u32::from(SHN_COMMON))
            .map(|(index, symbol)| (index, symbol.value, symbol.size)),
        cursor,
    )?;
    cursor = common_end;
    let dynamic_start = align_up(cursor, PAGE)?;
    let stub_of = |id: usize| match stub_index.get(&id) {
        Some(&index) => stub_start + stub_bytes * index as u64,
        None => data_cell[&id].0,
    };
    let slot_of_extern = |id: usize| got_start + 8 * id as u64;
    let slot_of_got = |id: usize| got_start + 8 * (extern_names.len() + id) as u64;

    // Symbol values.
    let section_address = |shndx: u32| addresses.get(&(shndx as usize)).copied();
    let symbol_address = |index: usize| -> Option<u64> {
        let symbol = symbols.get(index)?;
        if index == 0 {
            return Some(0);
        }
        match symbol.shndx {
            shndx if shndx == u32::from(SHN_UNDEF) => {
                extern_of_symbol.get(&index).map(|&id| stub_of(id))
            }
            shndx if shndx == u32::from(SHN_ABS) => Some(symbol.value),
            shndx if shndx == u32::from(SHN_COMMON) => common.get(&index).copied(),
            shndx if shndx >= u32::from(SHN_LORESERVE) && shndx < 0x1_0000 => None,
            shndx => section_address(shndx)?.checked_add(symbol.value),
        }
    };
    let slot_address = |index: usize| -> Option<u64> {
        if let Some(&id) = extern_of_symbol.get(&index) {
            return Some(slot_of_extern(id));
        }
        got_of_symbol.get(&index).map(|&id| slot_of_got(id))
    };

    // The derived image: the object's ELF header, then one contiguous
    // region per kind of section (code, read-only, writable), each padded to
    // whole pages, so that code is mapped without gaps between sections.
    //
    // The regions are sized by section addresses, which alignment padding
    // and section headers sharing one byte range inflate far past the
    // object, so the total is checked against the object before any region
    // is allocated (see `layout_budget`).
    let mut materialised = 0u64;
    for kind in 0..3 {
        let mut members = ordered.iter().filter(|index| group(index) == kind);
        let Some(&first) = members.next() else {
            continue;
        };
        let last = members.next_back().copied().unwrap_or(first);
        let end = addresses[&last]
            .checked_add(sections[last].size)
            .context("layout address overflow")?;
        materialised = materialised.saturating_add(align_up(end, PAGE)? - addresses[&first]);
    }
    let budget = layout_budget(bytes.len());
    ensure!(
        materialised <= budget,
        "the object's {} loaded sections lay out to {materialised} bytes of image from a \
         {}-byte object, over the layout limit of {budget} bytes (four times the object plus \
         64 MiB): alignment padding or sections sharing one byte range multiply the output, \
         so the object is not laid out",
        ordered.len(),
        bytes.len()
    );
    let mut out = bytes[..64].to_vec();
    let mut new_offsets: HashMap<usize, u64> = HashMap::new();
    // (first address, file offset, mapped bytes, memory bytes, flags)
    let mut regions: Vec<(u64, u64, u64, u64, u32)> = Vec::new();
    for kind in 0..4 {
        let members: Vec<usize> = ordered
            .iter()
            .copied()
            .filter(|index| group(index) == kind)
            .collect();
        let (Some(&first), Some(&last)) = (members.first(), members.last()) else {
            continue;
        };
        let start = addresses[&first];
        let end = align_up(addresses[&last] + sections[last].size, PAGE)?;
        let flags = flags_of(kind == 0, kind >= 2);
        if kind == 3 {
            regions.push((start, 0, 0, end - start, flags));
            continue;
        }
        let fill = if kind == 0 && x86 { 0xcc } else { 0 };
        let region_offset = align_up(out.len() as u64, 16)?;
        out.resize(region_offset as usize, 0);
        let mut region = vec![fill; (end - start) as usize];
        for &index in &members {
            let at = (addresses[&index] - start) as usize;
            let data = section_bytes(bytes, &sections[index])?;
            region[at..at + data.len()].copy_from_slice(data);
            new_offsets.insert(index, region_offset + (addresses[&index] - start));
        }
        out.extend_from_slice(&region);
        regions.push((start, region_offset, end - start, end - start, flags));
    }
    let section_of_target: HashMap<usize, (u64, u64, u64, bool)> = ordered
        .iter()
        .map(|&index| {
            let section = &sections[index];
            (
                index,
                (
                    addresses[&index],
                    new_offsets.get(&index).copied().unwrap_or(0),
                    section.size,
                    section.kind == SHT_NOBITS,
                ),
            )
        })
        .collect();
    // Branch sites whose relocation was not applied: (offset in the derived
    // image, address, encoding). Their stored displacement would read as a
    // branch to a real address (`call` to the next instruction), so they are
    // pointed at a synthesized marker instead (below).
    let mut unresolved: Vec<(usize, u64, BranchField)> = Vec::new();
    let mut unresolved_sites: HashSet<usize> = HashSet::new();
    {
        let mut unapplied = Unapplied {
            report: &mut report,
        };
        let mut applied = 0u64;
        for table in &tables {
            let (base, file_offset, size, nobits) = section_of_target[&table.target];
            let code = sections[table.target].flags & SHF_EXECINSTR != 0;
            for row in 0..table.rows {
                let (offset, symbol, kind, addend) = row_of(table, row)?;
                let none = if x86 {
                    kind == 0
                } else {
                    kind == 0 || kind == 256
                };
                if none {
                    continue;
                }
                // Why the row was not applied. The text is made only for the
                // examples the report keeps: a table may hold millions of
                // failing rows, each naming a 4 KiB symbol.
                enum Failure {
                    ForeignTable,
                    ZeroFill,
                    RelTable,
                    NoSymbol,
                    Unsupported,
                    Outside,
                    Apply(String),
                }
                let failure: Option<Failure> = 'apply: {
                    if table.foreign {
                        break 'apply Some(Failure::ForeignTable);
                    }
                    if nobits {
                        break 'apply Some(Failure::ZeroFill);
                    }
                    if !table.rela {
                        break 'apply Some(Failure::RelTable);
                    }
                    let Some(value) = symbol_address(symbol as usize) else {
                        break 'apply Some(Failure::NoSymbol);
                    };
                    let place = base.wrapping_add(offset);
                    let size_value = symbols.get(symbol as usize).map_or(0, |symbol| symbol.size);
                    let slot = slot_address(symbol as usize);
                    let context = Formula {
                        s: value,
                        a: addend,
                        p: place,
                        z: size_value,
                        g: slot,
                        got: got_start,
                    };
                    let width = if x86 {
                        x86_width(kind)
                    } else {
                        aarch64_width(kind)
                    };
                    let Some(width) = width else {
                        break 'apply Some(Failure::Unsupported);
                    };
                    if offset.checked_add(width).is_none_or(|end| end > size) {
                        break 'apply Some(Failure::Outside);
                    }
                    let at = usize::try_from(file_offset + offset)?;
                    let field = &mut out[at..at + width as usize];
                    let result = if x86 {
                        apply_x86(kind, &context, field)
                    } else {
                        apply_aarch64(kind, &context, field)
                    };
                    match result {
                        Ok(()) => {
                            applied += 1;
                            None
                        }
                        Err(why) => Some(Failure::Apply(why)),
                    }
                };
                let Some(failure) = failure else { continue };
                unapplied.record(|| {
                    let site = format!("{}+0x{offset:x}", sections[table.target].name);
                    match failure {
                        Failure::ForeignTable => format!(
                            "type {kind} at {site}: its relocation section names another \
                             symbol table"
                        ),
                        Failure::ZeroFill => format!("type {kind} at {site}: zero-fill section"),
                        Failure::RelTable => {
                            format!("type {kind} at {site}: REL (implicit addend) table")
                        }
                        Failure::NoSymbol => format!(
                            "type {kind} at {site}: symbol {} has no laid-out address",
                            symbols
                                .get(symbol as usize)
                                .map_or("?", |symbol| symbol.name.as_str())
                        ),
                        Failure::Unsupported => format!("type {kind} at {site}: unsupported type"),
                        Failure::Outside => format!("type {kind} at {site}: outside its section"),
                        Failure::Apply(why) => format!("type {kind} at {site}: {why}"),
                    }
                });
                if code && !nobits {
                    let section = &out[file_offset as usize..(file_offset + size) as usize];
                    // One entry per site, however many rows name it.
                    if let Some(field) = branch_field(section, offset, x86)
                        && unresolved_sites.insert(file_offset as usize + offset as usize)
                    {
                        unresolved.push((
                            file_offset as usize + offset as usize,
                            base.wrapping_add(offset),
                            field,
                        ));
                    }
                }
            }
        }
        report.relocations_applied = applied;
    }
    // One marker function, on the page reserved after the import slots,
    // that every unresolved branch site targets: `ud2` (x86-64) or `brk #0`
    // (AArch64). Without unresolved sites the page stays unmapped. A branch
    // the marker is out of reach of (AArch64 code larger than the branch's
    // range) is replaced by a trap instruction where it stands: a stored
    // `bl #0` or `call` to the next instruction would read as a call to the
    // object's own code.
    let mut marker = None;
    for &(at, place, field) in &unresolved {
        if field.point(&mut out[at..at + 4], place, marker_start) {
            marker = Some(marker_start);
            report.unresolved_branches += 1;
        } else if field.trap(&mut out, at) {
            report.unresolved_branches_trapped += 1;
        }
    }

    // Extern and GOT slot contents.
    let mut got = vec![0u8; 8 * slot_count];
    for (id, &symbol) in got_symbols.iter().enumerate() {
        let value = symbol_address(symbol).unwrap_or(0);
        let at = 8 * (extern_names.len() + id);
        got[at..at + 8].copy_from_slice(&value.to_le_bytes());
    }
    let mut stubs = Vec::with_capacity((stub_bytes as usize) * stub_index.len());
    for id in 0..extern_names.len() {
        let here = stub_of(id);
        let slot = slot_of_extern(id);
        report.externs.push(ExternSymbol {
            name: extern_names[id].clone(),
            kind: if extern_code[id] { "code" } else { "data" }.to_owned(),
            stub: here,
            slot,
        });
        if !extern_code[id] {
            continue;
        }
        if x86 {
            let displacement = slot.wrapping_sub(here + 6) as i64;
            ensure!(
                i32::try_from(displacement).is_ok(),
                "stub slot out of reach"
            );
            stubs.extend_from_slice(&[0xff, 0x25]);
            stubs.extend_from_slice(&(displacement as i32).to_le_bytes());
            stubs.extend_from_slice(&[0x66, 0x90]);
        } else {
            let pages = ((slot & !0xfff) as i64 - (here & !0xfff) as i64) >> 12;
            let adrp = 0x9000_0010u32
                | (((pages as u32) & 3) << 29)
                | ((((pages >> 2) as u32) & 0x7ffff) << 5);
            let load = 0xf940_0211u32 | ((((slot & 0xff8) >> 3) as u32) << 10);
            for word in [adrp, load, 0xd61f_0220, 0xd503_201f] {
                stubs.extend_from_slice(&word.to_le_bytes());
            }
        }
    }

    let mut writer = ElfWriter::new(out);
    // Section header 0 is null; the laid-out sections follow in layout order.
    let mut new_index: HashMap<usize, u32> = HashMap::new();
    for laid in &report.sections {
        let section = &sections[laid.object_index as usize];
        let index = writer.section(SectionHeader {
            name: section.name.clone(),
            kind: section.kind,
            flags: section.flags & (SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR),
            address: laid.address,
            offset: new_offsets
                .get(&(laid.object_index as usize))
                .copied()
                .unwrap_or(0),
            size: section.size,
            link: 0,
            info: 0,
            align: section.align.clamp(1, MAX_ALIGN),
            entry_size: section.entry_size,
        });
        new_index.insert(laid.object_index as usize, index);
    }
    for &(address, offset, file_size, memory_size, flags) in &regions {
        writer.load(offset, address, file_size, memory_size, flags);
    }
    let common_index = if let Some(start) = common_start {
        let index = writer.section(SectionHeader {
            name: ".zword.common".to_owned(),
            kind: SHT_NOBITS,
            flags: SHF_ALLOC | SHF_WRITE,
            address: start,
            offset: 0,
            size: common_end - start,
            link: 0,
            info: 0,
            align: 16,
            entry_size: 0,
        });
        writer.load(0, start, 0, common_end - start, 6);
        Some(index)
    } else {
        None
    };
    let extern_data_index = (data_end > data_start).then(|| {
        let index = writer.section(SectionHeader {
            name: ".zword.extern".to_owned(),
            kind: SHT_NOBITS,
            flags: SHF_ALLOC | SHF_WRITE,
            address: data_start,
            offset: 0,
            size: data_end - data_start,
            link: 0,
            info: 0,
            align: 16,
            entry_size: 0,
        });
        writer.load(0, data_start, 0, data_end - data_start, 6);
        index
    });
    let mut stub_section = None;
    if !stubs.is_empty() {
        stub_section = Some(writer.next_index());
        let offset = writer.append(&stubs, 16);
        writer.section(SectionHeader {
            name: if x86 { ".plt.got" } else { ".plt" }.to_owned(),
            kind: 1,
            flags: SHF_ALLOC | SHF_EXECINSTR,
            address: stub_start,
            offset,
            size: stubs.len() as u64,
            link: 0,
            info: 0,
            align: 16,
            entry_size: stub_bytes,
        });
        writer.load(
            offset,
            stub_start,
            stubs.len() as u64,
            stubs.len() as u64,
            5,
        );
    }
    if slot_count != 0 {
        let offset = writer.append(&got, 8);
        writer.section(SectionHeader {
            name: ".got".to_owned(),
            kind: 1,
            flags: SHF_ALLOC | SHF_WRITE,
            address: got_start,
            offset,
            size: got.len() as u64,
            link: 0,
            info: 0,
            align: 8,
            entry_size: 8,
        });
        writer.load(offset, got_start, got.len() as u64, got.len() as u64, 6);
    }
    let marker_section = marker.map(|address| {
        let bytes = marker_bytes(x86);
        let index = writer.next_index();
        let offset = writer.append(&bytes, 16);
        writer.section(SectionHeader {
            name: ".zword.unresolved".to_owned(),
            kind: 1,
            flags: SHF_ALLOC | SHF_EXECINSTR,
            address,
            offset,
            size: bytes.len() as u64,
            link: 0,
            info: 0,
            align: 16,
            entry_size: 0,
        });
        writer.load(offset, address, bytes.len() as u64, bytes.len() as u64, 5);
        (index, address)
    });
    if !extern_names.is_empty() {
        // .dynsym, .dynstr, .rela.dyn and .dynamic in one read-only region.
        let mut dynstr = vec![0u8];
        let mut dynsym = vec![0u8; 24];
        for (id, name) in extern_names.iter().enumerate() {
            let name_offset = dynstr.len() as u32;
            dynstr.extend_from_slice(name.as_bytes());
            dynstr.push(0);
            // The binding and type of the first object symbol of this name.
            let original = symbols.get(extern_first[id]);
            let binding = original.map_or(1, |symbol| symbol.binding().max(1));
            let kind = original.map_or(0, |symbol| symbol.kind());
            dynsym.extend_from_slice(&name_offset.to_le_bytes());
            dynsym.push((binding << 4) | kind);
            dynsym.push(0);
            dynsym.extend_from_slice(&0u16.to_le_bytes());
            dynsym.extend_from_slice(&0u64.to_le_bytes());
            dynsym.extend_from_slice(&0u64.to_le_bytes());
        }
        let glob_dat: u64 = if x86 { 6 } else { 1025 };
        let mut rela = Vec::with_capacity(24 * extern_names.len());
        for id in 0..extern_names.len() {
            rela.extend_from_slice(&slot_of_extern(id).to_le_bytes());
            rela.extend_from_slice(&((((id + 1) as u64) << 32) | glob_dat).to_le_bytes());
            rela.extend_from_slice(&0u64.to_le_bytes());
        }
        let dynsym_address = dynamic_start;
        let dynstr_address = align_up(dynsym_address + dynsym.len() as u64, 8)?;
        let rela_address = align_up(dynstr_address + dynstr.len() as u64, 8)?;
        let dynamic_address = align_up(rela_address + rela.len() as u64, 8)?;
        let mut dynamic = Vec::new();
        for (tag, value) in [
            (6u64, dynsym_address),
            (5, dynstr_address),
            (10, dynstr.len() as u64),
            (11, 24),
            (7, rela_address),
            (8, rela.len() as u64),
            (9, 24),
            (0, 0),
        ] {
            dynamic.extend_from_slice(&tag.to_le_bytes());
            dynamic.extend_from_slice(&value.to_le_bytes());
        }
        let mut region = dynsym.clone();
        let pad = |region: &mut Vec<u8>, address: u64| {
            region.resize((address - dynsym_address) as usize, 0);
        };
        pad(&mut region, dynstr_address);
        region.extend_from_slice(&dynstr);
        pad(&mut region, rela_address);
        region.extend_from_slice(&rela);
        pad(&mut region, dynamic_address);
        region.extend_from_slice(&dynamic);
        let offset = writer.append(&region, 8);
        let at = |address: u64| offset + (address - dynsym_address);
        let dynstr_index = writer.next_index() + 1;
        let dynsym_index = writer.section(SectionHeader {
            name: ".dynsym".to_owned(),
            kind: SHT_DYNSYM,
            flags: SHF_ALLOC,
            address: dynsym_address,
            offset: at(dynsym_address),
            size: dynsym.len() as u64,
            link: dynstr_index,
            info: 1,
            align: 8,
            entry_size: 24,
        });
        writer.section(SectionHeader {
            name: ".dynstr".to_owned(),
            kind: SHT_STRTAB,
            flags: SHF_ALLOC,
            address: dynstr_address,
            offset: at(dynstr_address),
            size: dynstr.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entry_size: 0,
        });
        writer.section(SectionHeader {
            name: ".rela.dyn".to_owned(),
            kind: SHT_RELA,
            flags: SHF_ALLOC,
            address: rela_address,
            offset: at(rela_address),
            size: rela.len() as u64,
            link: dynsym_index,
            info: 0,
            align: 8,
            entry_size: 24,
        });
        writer.section(SectionHeader {
            name: ".dynamic".to_owned(),
            kind: SHT_DYNAMIC,
            flags: SHF_ALLOC | SHF_WRITE,
            address: dynamic_address,
            offset: at(dynamic_address),
            size: dynamic.len() as u64,
            link: dynstr_index,
            info: 0,
            align: 8,
            entry_size: 16,
        });
        writer.load(
            offset,
            dynsym_address,
            region.len() as u64,
            region.len() as u64,
            4,
        );
        writer.dynamic(at(dynamic_address), dynamic_address, dynamic.len() as u64);
    }

    // The symbol table at linked addresses: locals first, as ELF requires.
    let mut strtab = vec![0u8];
    let mut locals = Vec::new();
    let mut globals = Vec::new();
    let mut moved = 0usize;
    for (index, symbol) in symbols.iter().enumerate().skip(1) {
        if matches!(symbol.kind(), STT_SECTION | STT_FILE) || symbol.name.is_empty() {
            continue;
        }
        let (shndx, value) = match symbol.shndx {
            shndx if shndx == u32::from(SHN_UNDEF) => continue,
            shndx if shndx == u32::from(SHN_ABS) => (SHN_ABS, symbol.value),
            shndx if shndx == u32::from(SHN_COMMON) => {
                let (Some(section), Some(&address)) = (common_index, common.get(&index)) else {
                    continue;
                };
                (section as u16, address)
            }
            shndx => {
                let (Some(&section), Some(address)) =
                    (new_index.get(&(shndx as usize)), symbol_address(index))
                else {
                    continue;
                };
                (section as u16, address)
            }
        };
        let name_offset = strtab.len() as u32;
        strtab.extend_from_slice(symbol.name.as_bytes());
        strtab.push(0);
        let mut row = Vec::with_capacity(24);
        row.extend_from_slice(&name_offset.to_le_bytes());
        // TLS symbol values are offsets in a TLS block, not addresses.
        let kind = if symbol.kind() == STT_TLS {
            STT_OBJECT
        } else {
            symbol.kind()
        };
        row.push((symbol.binding() << 4) | kind);
        row.push(symbol.other);
        row.extend_from_slice(&shndx.to_le_bytes());
        row.extend_from_slice(&value.to_le_bytes());
        row.extend_from_slice(&symbol.size.to_le_bytes());
        if symbol.binding() == STB_LOCAL {
            locals.push(row);
        } else {
            globals.push(row);
        }
        moved += 1;
    }
    // The synthesized stubs and data cells are named after their externs.
    for (id, row) in report.externs.iter().enumerate() {
        let (section, kind, size) = match data_cell.get(&id) {
            None => (stub_section, STT_FUNC, stub_bytes),
            Some(&(_, size)) => (extern_data_index, STT_OBJECT, size),
        };
        let Some(section) = section else { continue };
        let name_offset = strtab.len() as u32;
        strtab.extend_from_slice(row.name.as_bytes());
        strtab.push(0);
        let mut entry = Vec::with_capacity(24);
        entry.extend_from_slice(&name_offset.to_le_bytes());
        entry.push((1 << 4) | kind);
        entry.push(0);
        entry.extend_from_slice(&(section as u16).to_le_bytes());
        entry.extend_from_slice(&row.stub.to_le_bytes());
        entry.extend_from_slice(&size.to_le_bytes());
        globals.push(entry);
    }
    if let Some((section, address)) = marker_section {
        let name_offset = strtab.len() as u32;
        strtab.extend_from_slice(UNRESOLVED_MARKER.as_bytes());
        strtab.push(0);
        let mut entry = Vec::with_capacity(24);
        entry.extend_from_slice(&name_offset.to_le_bytes());
        entry.push((1 << 4) | STT_FUNC);
        entry.push(0);
        entry.extend_from_slice(&(section as u16).to_le_bytes());
        entry.extend_from_slice(&address.to_le_bytes());
        entry.extend_from_slice(&(MARKER_BYTES as u64).to_le_bytes());
        globals.push(entry);
    }
    let first_global = 1 + locals.len() as u32;
    let mut symtab = vec![0u8; 24];
    for row in locals.into_iter().chain(globals) {
        symtab.extend_from_slice(&row);
    }
    let functions = symbols
        .iter()
        .filter(|symbol| symbol.kind() == STT_FUNC && symbol.shndx != u32::from(SHN_UNDEF))
        .count();
    let symtab_offset = writer.append(&symtab, 8);
    let strtab_index = writer.next_index() + 1;
    writer.section(SectionHeader {
        name: ".symtab".to_owned(),
        kind: SHT_SYMTAB,
        flags: 0,
        address: 0,
        offset: symtab_offset,
        size: symtab.len() as u64,
        link: strtab_index,
        info: first_global,
        align: 8,
        entry_size: 24,
    });
    let strtab_offset = writer.append(&strtab, 1);
    writer.section(SectionHeader {
        name: ".strtab".to_owned(),
        kind: SHT_STRTAB,
        flags: 0,
        address: 0,
        offset: strtab_offset,
        size: strtab.len() as u64,
        link: 0,
        info: 0,
        align: 1,
        entry_size: 0,
    });

    report.warnings.insert(
        0,
        format!(
            "relocatable {architecture} ELF object laid out by zword (layout v{LAYOUT_VERSION}): \
             {} allocated sections were given synthetic addresses from 0x{LAYOUT_BASE:x} (code, \
             read-only data, writable data, zero-fill) and copied into one region per kind; the \
             layout report gives each section's object file offset; {} relocations were applied, so bytes at relocation sites are linked \
             values, not the stored bytes; {moved} symbols ({functions} function symbols) were \
             moved to their laid-out addresses",
            report.sections.len(),
            report.relocations_applied
        ),
    );
    if !extern_names.is_empty() {
        report.warnings.push(format!(
            "{} undefined symbols are imports of this layout: {} called ones are reached through \
             import stubs ({}) at 0x{stub_start:x}, {} others through zero-filled data cells \
             (.zword.extern) at 0x{data_start:x}, each with an import slot (.got) at \
             0x{got_start:x}; zword synthesized these, they are not in the object",
            extern_names.len(),
            stub_index.len(),
            if x86 { ".plt.got" } else { ".plt" },
            extern_names.len() - stub_index.len(),
        ));
    }
    if report.relocations_unapplied != 0 {
        report.warnings.push(format!(
            "{} relocations were not applied (unsupported type, no symbol address, value out \
             of range or site outside its section); their sites keep the object's bytes, so a \
             target read there is not the linked target. First: {}",
            report.relocations_unapplied,
            report.unapplied_examples.join("; ")
        ));
    }
    if let Some(address) = marker {
        report
            .warnings
            .push(unresolved_warning(report.unresolved_branches, address));
    }
    if report.unresolved_branches_trapped != 0 {
        report
            .warnings
            .push(trapped_warning(report.unresolved_branches_trapped));
    }
    let report_json = bounded_report_json(&report)?;
    let bytes = writer.finish(&report_json)?;
    Ok(ObjectLayout { bytes, report })
}

/// The warning that names the marker and the branches pointed at it.
pub(crate) fn unresolved_warning(count: u64, address: u64) -> String {
    format!(
        "{count} branches whose relocation was not applied were pointed at \
         {UNRESOLVED_MARKER} (0x{address:x}), a trap function zword synthesized: their real \
         targets are unknown, so a call or jump to it is unresolved, not a call to code of \
         the object"
    )
}

/// The warning that counts branches replaced by a trap instruction.
pub(crate) fn trapped_warning(count: u64) -> String {
    format!(
        "{count} branches whose relocation was not applied were out of reach of \
         {UNRESOLVED_MARKER} and were replaced by a trap instruction where they stand: their \
         real targets are unknown, and code reaching them does not continue"
    )
}

/// The report as stored in the image trailer, within [`MAX_REPORT_BYTES`].
/// An object with very many sections or externs (a Rust or C++ object built
/// with one section per function) keeps the first rows of each list and
/// counts the rest, with a warning; the object's own section and symbol
/// tables still hold every one.
pub(crate) fn bounded_report_json(report: &LayoutReport) -> Result<Vec<u8>> {
    bounded_report_json_with(report, &mut |warnings, note| warnings.push(note))
}

/// Cut a warning of a stored report to 8 KiB.
fn cut_warning(warning: &mut String) {
    if warning.len() > 8192 {
        let mut end = 8192;
        while !warning.is_char_boundary(end) {
            end -= 1;
        }
        warning.truncate(end);
    }
}

/// [`bounded_report_json`], with `add` putting the note that counts the
/// rows left out among the warnings: a layout whose warnings are held to
/// the number a reader keeps folds it in there instead of appending it.
pub(crate) fn bounded_report_json_with(
    report: &LayoutReport,
    add: &mut dyn FnMut(&mut Vec<String>, String),
) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(report)?;
    if json.len() as u64 <= MAX_REPORT_BYTES {
        return Ok(json);
    }
    let mut kept = report.clone();
    kept.unapplied_examples.truncate(MAX_EXAMPLES);
    kept.warnings.iter_mut().for_each(cut_warning);
    kept.warnings.truncate(32);
    let sections = report.sections.len();
    // A layout may have left some out already.
    let externs = report.externs.len() + report.externs_omitted as usize;
    let mut keep = sections.max(report.externs.len());
    loop {
        kept.sections.truncate(keep.min(sections));
        kept.externs.truncate(keep);
        kept.sections_omitted = (sections - kept.sections.len()) as u64;
        kept.externs_omitted = (externs - kept.externs.len()) as u64;
        let mut trimmed = kept.clone();
        add(
            &mut trimmed.warnings,
            format!(
                "the layout report lists the first {} of {sections} laid-out sections and the \
                 first {} of {externs} externs, to stay within {MAX_REPORT_BYTES} bytes; the \
                 object's own section and symbol tables list them all",
                kept.sections.len(),
                kept.externs.len()
            ),
        );
        trimmed.warnings.iter_mut().for_each(cut_warning);
        let json = serde_json::to_vec(&trimmed)?;
        if json.len() as u64 <= MAX_REPORT_BYTES {
            return Ok(json);
        }
        ensure!(keep > 0, "layout report exceeds its size limit");
        keep /= 2;
    }
}

/// Name of the synthesized function that branch sites whose relocation was
/// not applied are pointed at.
pub const UNRESOLVED_MARKER: &str = "__zword_unresolved_relocation";
/// Size of the marker function.
pub(crate) const MARKER_BYTES: usize = 16;

/// The marker's bytes: x86-64 `ud2` then `int3` padding; AArch64 `brk #0`.
pub(crate) fn marker_bytes(x86: bool) -> Vec<u8> {
    if x86 {
        let mut bytes = vec![0xcc; MARKER_BYTES];
        bytes[..2].copy_from_slice(&[0x0f, 0x0b]);
        bytes
    } else {
        0xd420_0000u32.to_le_bytes().repeat(MARKER_BYTES / 4)
    }
}

/// The displacement field of a branch instruction at a relocation site.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BranchField {
    /// x86-64 `call`/`jmp rel32` (E8, E9) or `jcc rel32` (0F 80..8F): the
    /// site is the rel32, the last four bytes of the instruction.
    Rel32,
    /// AArch64 `b`/`bl` imm26.
    Imm26,
    /// AArch64 `b.cond`, `cbz`/`cbnz` imm19.
    Imm19,
    /// AArch64 `tbz`/`tbnz` imm14.
    Imm14,
}

/// Whether the relocation site at `offset` of a code section's bytes is the
/// displacement of a direct branch, read from the instruction bytes.
pub(crate) fn branch_field(section: &[u8], offset: u64, x86: bool) -> Option<BranchField> {
    let offset = usize::try_from(offset).ok()?;
    if offset.checked_add(4)? > section.len() {
        return None;
    }
    if x86 {
        let opcode = *section.get(offset.checked_sub(1)?)?;
        let escape = offset
            .checked_sub(2)
            .and_then(|at| section.get(at))
            .copied();
        let branch = matches!(opcode, 0xe8 | 0xe9)
            || (escape == Some(0x0f) && (0x80..=0x8f).contains(&opcode));
        return branch.then_some(BranchField::Rel32);
    }
    if offset % 4 != 0 {
        return None;
    }
    let word = u32::from_le_bytes(section[offset..offset + 4].try_into().ok()?);
    if word & 0x7c00_0000 == 0x1400_0000 {
        Some(BranchField::Imm26)
    } else if word & 0xff00_0010 == 0x5400_0000 || word & 0x7e00_0000 == 0x3400_0000 {
        Some(BranchField::Imm19)
    } else if word & 0x7e00_0000 == 0x3600_0000 {
        Some(BranchField::Imm14)
    } else {
        None
    }
}

impl BranchField {
    /// Replace the branch whose field starts at `at` of `code` by a trap of
    /// the same length: x86-64 `ud2` padded with a multi-byte `nop` (the
    /// rel32 is the end of a 5-byte `call`/`jmp` or a 6-byte `jcc`), AArch64
    /// `brk #1`. False when the instruction is not where the field says.
    pub(crate) fn trap(self, code: &mut [u8], at: usize) -> bool {
        match self {
            Self::Rel32 => {
                let Some(end) = at.checked_add(4).filter(|&end| end <= code.len()) else {
                    return false;
                };
                let (start, bytes): (usize, &[u8]) = match at.checked_sub(1).map(|i| code[i]) {
                    Some(0xe8 | 0xe9) => (at - 1, &[0x0f, 0x0b, 0x0f, 0x1f, 0x00]),
                    Some(0x80..=0x8f) if at >= 2 && code[at - 2] == 0x0f => {
                        (at - 2, &[0x0f, 0x0b, 0x0f, 0x1f, 0x40, 0x00])
                    }
                    _ => return false,
                };
                code[start..end].copy_from_slice(bytes);
                true
            }
            Self::Imm26 | Self::Imm19 | Self::Imm14 => {
                let Some(field) = code.get_mut(at..at + 4) else {
                    return false;
                };
                field.copy_from_slice(&0xd420_0020u32.to_le_bytes());
                true
            }
        }
    }

    /// Point the branch at `place` (its four field bytes) to `target`.
    /// False, with the bytes unchanged, when the target is out of reach.
    pub(crate) fn point(self, field: &mut [u8], place: u64, target: u64) -> bool {
        let distance = target.wrapping_sub(place) as i64;
        match self {
            Self::Rel32 => {
                let Ok(displacement) = i32::try_from(distance - 4) else {
                    return false;
                };
                field.copy_from_slice(&displacement.to_le_bytes());
                true
            }
            Self::Imm26 | Self::Imm19 | Self::Imm14 => {
                let (bits, shift, mask) = match self {
                    Self::Imm26 => (28, 0, 0x03ff_ffffu32),
                    Self::Imm19 => (21, 5, 0x00ff_ffe0),
                    _ => (16, 5, 0x0007_ffe0),
                };
                if distance % 4 != 0 || !fits_signed(distance, bits) {
                    return false;
                }
                patch(field, mask, (((distance >> 2) as u32) << shift) & mask);
                true
            }
        }
    }
}

fn flags_of(executable: bool, writable: bool) -> u32 {
    4 | if executable { 1 } else { 0 } | if writable { 2 } else { 0 }
}

/// Values a relocation formula reads: symbol S, addend A, place P, symbol
/// size Z, the symbol's GOT slot G and the GOT base.
struct Formula {
    s: u64,
    a: i64,
    p: u64,
    z: u64,
    g: Option<u64>,
    got: u64,
}

impl Formula {
    fn sa(&self) -> u64 {
        self.s.wrapping_add_signed(self.a)
    }
    fn sap(&self) -> i64 {
        self.sa().wrapping_sub(self.p) as i64
    }
    fn gap(&self) -> Result<i64, String> {
        let g = self.g.ok_or("no GOT slot")?;
        Ok(g.wrapping_add_signed(self.a).wrapping_sub(self.p) as i64)
    }
}

fn x86_width(kind: u32) -> Option<u64> {
    Some(match kind {
        1 | 24 | 25 | 33 => 8,
        2 | 4 | 9 | 10 | 11 | 26 | 32 | 41 | 42 => 4,
        12 | 13 => 2,
        14 | 15 => 1,
        _ => return None,
    })
}

fn write_le(field: &mut [u8], value: u64) {
    let raw = value.to_le_bytes();
    field.copy_from_slice(&raw[..field.len()]);
}

fn fits_signed(value: i64, bits: u32) -> bool {
    let limit = 1i64 << (bits - 1);
    (-limit..limit).contains(&value)
}

/// The x86-64 psABI relocation formulas (System V AMD64 ABI, table 4.10).
fn apply_x86(kind: u32, c: &Formula, field: &mut [u8]) -> Result<(), String> {
    let signed = |value: i64, bits: u32, field: &mut [u8]| {
        if fits_signed(value, bits) {
            write_le(field, value as u64);
            Ok(())
        } else {
            Err(format!("value 0x{value:x} does not fit {bits} signed bits"))
        }
    };
    let unsigned = |value: u64, bits: u32, field: &mut [u8]| {
        if bits == 64 || value >> bits == 0 {
            write_le(field, value);
            Ok(())
        } else {
            Err(format!(
                "value 0x{value:x} does not fit {bits} unsigned bits"
            ))
        }
    };
    match kind {
        // R_X86_64_64: S + A
        1 => unsigned(c.sa(), 64, field),
        // R_X86_64_PC32, R_X86_64_PLT32: S + A - P (L is S for a local layout)
        2 | 4 => signed(c.sap(), 32, field),
        // R_X86_64_GOTPCREL, GOTPCRELX, REX_GOTPCRELX: G + GOT + A - P
        9 | 41 | 42 => signed(c.gap()?, 32, field),
        // R_X86_64_32: S + A, zero-extended
        10 => unsigned(c.sa(), 32, field),
        // R_X86_64_32S: S + A, sign-extended
        11 => signed(c.sa() as i64, 32, field),
        12 => unsigned(c.sa(), 16, field),
        13 => signed(c.sap(), 16, field),
        14 => unsigned(c.sa(), 8, field),
        15 => signed(c.sap(), 8, field),
        // R_X86_64_PC64
        24 => unsigned(c.sap() as u64, 64, field),
        // R_X86_64_GOTOFF64: S + A - GOT
        25 => unsigned(c.sa().wrapping_sub(c.got), 64, field),
        // R_X86_64_GOTPC32: GOT + A - P
        26 => signed(
            c.got.wrapping_add_signed(c.a).wrapping_sub(c.p) as i64,
            32,
            field,
        ),
        // R_X86_64_SIZE32, SIZE64: Z + A
        32 => unsigned(c.z.wrapping_add_signed(c.a), 32, field),
        33 => unsigned(c.z.wrapping_add_signed(c.a), 64, field),
        _ => Err("unsupported type".to_owned()),
    }
}

fn aarch64_width(kind: u32) -> Option<u64> {
    Some(match kind {
        257 | 260 => 8,
        258 | 261 | 263..=270 | 273..=280 | 282..=286 | 299 | 309 | 311 | 312 => 4,
        259 | 262 => 2,
        _ => return None,
    })
}

fn page(value: u64) -> u64 {
    value & !0xfff
}

fn patch(field: &mut [u8], mask: u32, bits: u32) {
    let word = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
    field.copy_from_slice(&((word & !mask) | (bits & mask)).to_le_bytes());
}

fn adr_bits(value: i64) -> u32 {
    let value = value as u32;
    ((value & 3) << 29) | (((value >> 2) & 0x7ffff) << 5)
}

/// The AArch64 ELF relocation formulas (ELF for the Arm 64-bit Architecture,
/// section 5.7).
fn apply_aarch64(kind: u32, c: &Formula, field: &mut [u8]) -> Result<(), String> {
    let range = |value: i64, low: i64, high: i64| {
        if (low..high).contains(&value) {
            Ok(())
        } else {
            Err(format!("value 0x{value:x} is out of range"))
        }
    };
    let aligned = |value: i64, align: i64| {
        if value % align == 0 {
            Ok(())
        } else {
            Err(format!("value 0x{value:x} is not {align}-byte aligned"))
        }
    };
    let imm12 = |field: &mut [u8], value: u64, shift: u32| {
        patch(
            field,
            0x003f_fc00,
            (((value & 0xfff) >> shift) as u32) << 10,
        )
    };
    let movw = |field: &mut [u8], value: u64, shift: u32| {
        patch(
            field,
            0x001f_ffe0,
            (((value >> shift) & 0xffff) as u32) << 5,
        )
    };
    match kind {
        257 => write_le(field, c.sa()),
        258 => {
            range(c.sa() as i64, -(1 << 31), 1 << 32).or_else(|_| {
                // A large unsigned value is also accepted when it fits 32 bits.
                if c.sa() >> 32 == 0 {
                    Ok(())
                } else {
                    Err(format!("value 0x{:x} is out of range", c.sa()))
                }
            })?;
            write_le(field, c.sa())
        }
        259 => {
            range(c.sa() as i64, -(1 << 15), 1 << 16)?;
            write_le(field, c.sa())
        }
        260 => write_le(field, c.sap() as u64),
        261 => {
            range(c.sap(), -(1 << 31), 1 << 32)?;
            write_le(field, c.sap() as u64)
        }
        262 => {
            range(c.sap(), -(1 << 15), 1 << 16)?;
            write_le(field, c.sap() as u64)
        }
        // MOVW_UABS_G0..G3 (with and without overflow check)
        263 | 264 => {
            if kind == 263 && c.sa() >> 16 != 0 {
                return Err("value does not fit 16 bits".to_owned());
            }
            movw(field, c.sa(), 0)
        }
        265 | 266 => {
            if kind == 265 && c.sa() >> 32 != 0 {
                return Err("value does not fit 32 bits".to_owned());
            }
            movw(field, c.sa(), 16)
        }
        267 | 268 => {
            if kind == 267 && c.sa() >> 48 != 0 {
                return Err("value does not fit 48 bits".to_owned());
            }
            movw(field, c.sa(), 32)
        }
        269 => movw(field, c.sa(), 48),
        // LD_PREL_LO19, GOT_LD_PREL19
        273 | 309 => {
            let value = if kind == 273 { c.sap() } else { c.gap()? };
            range(value, -(1 << 20), 1 << 20)?;
            aligned(value, 4)?;
            patch(field, 0x00ff_ffe0, (((value >> 2) as u32) & 0x7ffff) << 5)
        }
        // ADR_PREL_LO21
        274 => {
            range(c.sap(), -(1 << 20), 1 << 20)?;
            patch(field, 0x60ff_ffe0, adr_bits(c.sap()))
        }
        // ADR_PREL_PG_HI21 (checked), _NC, ADR_GOT_PAGE
        275 | 276 | 311 => {
            let target = if kind == 311 {
                c.g.ok_or("no GOT slot")?
            } else {
                c.sa()
            };
            let pages = (page(target) as i64).wrapping_sub(page(c.p) as i64) >> 12;
            if kind != 276 {
                range(pages, -(1 << 20), 1 << 20)?;
            }
            patch(field, 0x60ff_ffe0, adr_bits(pages))
        }
        277 | 278 => imm12(field, c.sa(), 0),
        279 => {
            range(c.sap(), -(1 << 15), 1 << 15)?;
            aligned(c.sap(), 4)?;
            patch(field, 0x0007_ffe0, (((c.sap() >> 2) as u32) & 0x3fff) << 5)
        }
        280 => {
            range(c.sap(), -(1 << 20), 1 << 20)?;
            aligned(c.sap(), 4)?;
            patch(field, 0x00ff_ffe0, (((c.sap() >> 2) as u32) & 0x7ffff) << 5)
        }
        282 | 283 => {
            range(c.sap(), -(1 << 27), 1 << 27)?;
            aligned(c.sap(), 4)?;
            patch(field, 0x03ff_ffff, ((c.sap() >> 2) as u32) & 0x03ff_ffff)
        }
        284 => imm12(field, c.sa(), 1),
        285 => imm12(field, c.sa(), 2),
        286 => imm12(field, c.sa(), 3),
        299 => imm12(field, c.sa(), 4),
        // LD64_GOT_LO12_NC
        312 => imm12(field, c.g.ok_or("no GOT slot")?, 3),
        _ => return Err("unsupported type".to_owned()),
    }
    Ok(())
}

/// One section header of the derived image.
pub(crate) struct SectionHeader {
    pub name: String,
    pub kind: u32,
    pub flags: u64,
    pub address: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub info: u32,
    pub align: u64,
    pub entry_size: u64,
}

/// Appends synthesized regions, section headers and program headers to a
/// copy of an object and rewrites its ELF header as a linked image.
pub(crate) struct ElfWriter {
    bytes: Vec<u8>,
    sections: Vec<SectionHeader>,
    /// (type, flags, offset, address, file size, memory size)
    programs: Vec<(u32, u32, u64, u64, u64, u64)>,
}

impl ElfWriter {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            sections: vec![SectionHeader {
                name: String::new(),
                kind: 0,
                flags: 0,
                address: 0,
                offset: 0,
                size: 0,
                link: 0,
                info: 0,
                align: 0,
                entry_size: 0,
            }],
            programs: Vec::new(),
        }
    }

    /// The index the next section gets.
    pub fn next_index(&self) -> u32 {
        self.sections.len() as u32
    }

    pub fn section(&mut self, header: SectionHeader) -> u32 {
        self.sections.push(header);
        self.sections.len() as u32 - 1
    }

    pub fn load(
        &mut self,
        offset: u64,
        address: u64,
        file_size: u64,
        memory_size: u64,
        flags: u32,
    ) {
        self.programs
            .push((1, flags, offset, address, file_size, memory_size));
    }

    pub fn dynamic(&mut self, offset: u64, address: u64, size: u64) {
        self.programs.push((2, 6, offset, address, size, size));
    }

    /// Append `data` at the next multiple of `align` and return its offset.
    pub fn append(&mut self, data: &[u8], align: usize) -> u64 {
        let align = align.max(1);
        let padded = self.bytes.len().div_ceil(align) * align;
        self.bytes.resize(padded, 0);
        self.bytes.extend_from_slice(data);
        padded as u64
    }

    pub fn finish(mut self, report: &[u8]) -> Result<Vec<u8>> {
        // Section names.
        let mut shstrtab = vec![0u8];
        let mut name_offsets = Vec::with_capacity(self.sections.len() + 1);
        for section in &self.sections {
            if section.name.is_empty() {
                name_offsets.push(0u32);
                continue;
            }
            name_offsets.push(shstrtab.len() as u32);
            shstrtab.extend_from_slice(section.name.as_bytes());
            shstrtab.push(0);
        }
        let shstrtab_name = shstrtab.len() as u32;
        shstrtab.extend_from_slice(b".shstrtab\0");
        let shstrtab_offset = self.append(&shstrtab, 1);
        name_offsets.push(shstrtab_name);
        self.sections.push(SectionHeader {
            name: ".shstrtab".to_owned(),
            kind: SHT_STRTAB,
            flags: 0,
            address: 0,
            offset: shstrtab_offset,
            size: shstrtab.len() as u64,
            link: 0,
            info: 0,
            align: 1,
            entry_size: 0,
        });
        ensure!(
            self.sections.len() < usize::from(SHN_LORESERVE),
            "derived image needs too many section headers"
        );
        ensure!(
            self.programs.len() <= 4096,
            "derived image needs too many program headers"
        );
        let mut table = Vec::with_capacity(self.sections.len() * 64);
        for (section, name) in self.sections.iter().zip(&name_offsets) {
            table.extend_from_slice(&name.to_le_bytes());
            table.extend_from_slice(&section.kind.to_le_bytes());
            table.extend_from_slice(&section.flags.to_le_bytes());
            table.extend_from_slice(&section.address.to_le_bytes());
            table.extend_from_slice(&section.offset.to_le_bytes());
            table.extend_from_slice(&section.size.to_le_bytes());
            table.extend_from_slice(&section.link.to_le_bytes());
            table.extend_from_slice(&section.info.to_le_bytes());
            table.extend_from_slice(&section.align.to_le_bytes());
            table.extend_from_slice(&section.entry_size.to_le_bytes());
        }
        let section_offset = self.append(&table, 8);
        let mut programs = Vec::with_capacity(self.programs.len() * 56);
        for &(kind, flags, offset, address, file_size, memory_size) in &self.programs {
            programs.extend_from_slice(&kind.to_le_bytes());
            programs.extend_from_slice(&flags.to_le_bytes());
            programs.extend_from_slice(&offset.to_le_bytes());
            programs.extend_from_slice(&address.to_le_bytes());
            programs.extend_from_slice(&address.to_le_bytes());
            programs.extend_from_slice(&file_size.to_le_bytes());
            programs.extend_from_slice(&memory_size.to_le_bytes());
            programs.extend_from_slice(&1u64.to_le_bytes());
        }
        let program_offset = self.append(&programs, 8);
        // ELF header: ET_EXEC, no entry, the new tables.
        let header = &mut self.bytes;
        header[16..18].copy_from_slice(&2u16.to_le_bytes());
        header[24..32].copy_from_slice(&0u64.to_le_bytes());
        header[32..40].copy_from_slice(&program_offset.to_le_bytes());
        header[40..48].copy_from_slice(&section_offset.to_le_bytes());
        header[52..54].copy_from_slice(&64u16.to_le_bytes());
        header[54..56].copy_from_slice(&56u16.to_le_bytes());
        header[56..58].copy_from_slice(&(self.programs.len() as u16).to_le_bytes());
        header[58..60].copy_from_slice(&64u16.to_le_bytes());
        header[60..62].copy_from_slice(&(self.sections.len() as u16).to_le_bytes());
        header[62..64].copy_from_slice(&((self.sections.len() - 1) as u16).to_le_bytes());
        Ok(append_trailer(self.bytes, report))
    }
}

/// Append the layout report and the trailer that locates it.
pub(crate) fn append_trailer(bytes: Vec<u8>, report: &[u8]) -> Vec<u8> {
    append_trailer_of_version(bytes, report, LAYOUT_VERSION)
}

/// The version of the layout rules that a report of `format` carries: each
/// format's own.
pub(crate) fn layout_version_of(format: &str) -> u32 {
    match format {
        crate::wiiu_rpx::REPORT_FORMAT => u32::from(crate::wiiu_rpx::LAYOUT_VERSION),
        crate::vita::layout::REPORT_FORMAT => u32::from(crate::vita::layout::LAYOUT_VERSION),
        _ => LAYOUT_VERSION,
    }
}

pub(crate) fn append_trailer_of_version(
    mut bytes: Vec<u8>,
    report: &[u8],
    version: u32,
) -> Vec<u8> {
    let padded = bytes.len().div_ceil(8) * 8;
    bytes.resize(padded, 0);
    let offset = bytes.len() as u64;
    bytes.extend_from_slice(report);
    bytes.extend_from_slice(TRAILER_MAGIC);
    bytes.extend_from_slice(&version.to_le_bytes());
    bytes.extend_from_slice(&offset.to_le_bytes());
    bytes.extend_from_slice(&(report.len() as u64).to_le_bytes());
    bytes
}

/// What a derived image was made from, by which rules.
#[derive(Deserialize)]
pub(crate) struct LayoutIdentity {
    pub format: String,
    #[serde(default)]
    pub layout_version: u32,
    pub source_sha256: String,
}

/// As [`read_trailer`], without the tables of the report.
pub(crate) fn read_trailer_identity(
    file: &mut (impl std::io::Read + std::io::Seek),
    length: u64,
) -> Result<Option<LayoutIdentity>> {
    read_trailer_as(file, length)
}

/// The layout report of a derived image from its last bytes, when the
/// trailer is present and consistent with the file length.
pub fn read_trailer(file: &mut std::fs::File) -> Result<Option<LayoutReport>> {
    let length = file.metadata()?.len();
    read_trailer_at(file, length)
}

pub(crate) fn read_trailer_at(
    file: &mut (impl std::io::Read + std::io::Seek),
    length: u64,
) -> Result<Option<LayoutReport>> {
    read_trailer_as(file, length)
}

fn read_trailer_as<T: serde::de::DeserializeOwned>(
    file: &mut (impl std::io::Read + std::io::Seek),
    length: u64,
) -> Result<Option<T>> {
    use std::io::SeekFrom;
    if length < TRAILER_BYTES as u64 {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(length - TRAILER_BYTES as u64))?;
    let mut trailer = [0u8; TRAILER_BYTES];
    file.read_exact(&mut trailer)?;
    if trailer[..12] != TRAILER_MAGIC[..] {
        return Ok(None);
    }
    let offset = u64::from_le_bytes(trailer[16..24].try_into()?);
    let size = u64::from_le_bytes(trailer[24..32].try_into()?);
    if size > MAX_REPORT_BYTES
        || offset
            .checked_add(size)
            .is_none_or(|end| end != length - TRAILER_BYTES as u64)
    {
        bail!("object layout trailer is inconsistent with the file");
    }
    file.seek(SeekFrom::Start(offset))?;
    let mut raw = vec![0u8; size as usize];
    file.read_exact(&mut raw)?;
    Ok(Some(serde_json::from_slice(&raw)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A branch the marker is out of reach of becomes a trap of the same
    /// length (Intel SDM: UD2 is 0F 0B, NOP r/m32 0F 1F /0; Arm ARM: BRK
    /// #1 is 0xd4200020), not a branch left with its stored displacement.
    #[test]
    fn out_of_reach_branches_become_traps_in_place() {
        // call rel32 at 1, preceded by one byte.
        let mut code = vec![0x90, 0xe8, 0, 0, 0, 0, 0xc3];
        assert!(BranchField::Rel32.trap(&mut code, 2));
        assert_eq!(code, [0x90, 0x0f, 0x0b, 0x0f, 0x1f, 0x00, 0xc3]);
        // jne rel32 (0F 85).
        let mut code = vec![0x0f, 0x85, 0, 0, 0, 0];
        assert!(BranchField::Rel32.trap(&mut code, 2));
        assert_eq!(code, [0x0f, 0x0b, 0x0f, 0x1f, 0x40, 0x00]);
        // Not a branch where the field says: unchanged.
        let mut code = vec![0x48, 0x8d, 0x05, 0, 0, 0, 0];
        assert!(!BranchField::Rel32.trap(&mut code, 3));
        assert_eq!(code, [0x48, 0x8d, 0x05, 0, 0, 0, 0]);
        // bl #0.
        let mut code = 0x9400_0000u32.to_le_bytes().to_vec();
        assert!(BranchField::Imm26.trap(&mut code, 0));
        assert_eq!(code, 0xd420_0020u32.to_le_bytes());
        // AArch64 marker reach: CALL26 covers +-128 MiB only.
        let mut field = 0x9400_0000u32.to_le_bytes();
        assert!(!BranchField::Imm26.point(&mut field, 0x10000, 0x10000 + (128 << 20)));
        assert!(BranchField::Imm26.point(&mut field, 0x10000, 0x10000 + (128 << 20) - 4));
    }

    /// A report with more section rows than the trailer holds keeps the
    /// first rows, counts the others and says so; it still parses.
    #[test]
    fn large_reports_are_bounded_not_refused() {
        let mut report = LayoutReport {
            format: "coff_object".to_owned(),
            architecture: "x86_64".to_owned(),
            layout_version: LAYOUT_VERSION,
            ..LayoutReport::default()
        };
        for index in 0..20_000u32 {
            report.sections.push(LaidOutSection {
                name: format!(".text$_ZN4core3fmt9Formatter3pad17h{index:016x}E"),
                object_index: index + 1,
                address: 0x1000 + u64::from(index) * 0x10,
                size: 0x10,
                object_file_offset: Some(u64::from(index)),
                executable: true,
                writable: false,
            });
        }
        assert!(serde_json::to_vec(&report).unwrap().len() as u64 > MAX_REPORT_BYTES);
        let json = bounded_report_json(&report).unwrap();
        assert!(json.len() as u64 <= MAX_REPORT_BYTES);
        let stored: LayoutReport = serde_json::from_slice(&json).unwrap();
        assert!(!stored.sections.is_empty());
        assert_eq!(
            stored.sections.len() as u64 + stored.sections_omitted,
            20_000
        );
        assert_eq!(
            stored.sections[..],
            report.sections[..stored.sections.len()]
        );
        assert!(
            stored
                .warnings
                .iter()
                .any(|warning| warning.contains("of 20000 laid-out sections"))
        );
        // A report that fits is stored whole.
        report.sections.truncate(10);
        assert_eq!(
            bounded_report_json(&report).unwrap(),
            serde_json::to_vec(&report).unwrap()
        );
    }
}
