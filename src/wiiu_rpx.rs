//! Wii U executables (`.rpx`) and libraries (`.rpl`): big-endian ELF32
//! PowerPC files of the Cafe OS ABI (`e_type` 0xFE01, ABI bytes CA FE) with
//! compressed sections, no program headers, import and export tables, and
//! relocations for every address in the image.
//!
//! Like a relocatable object (`elf_rel`), such a file is not an image that
//! can be read as it is stored: its code is compressed and its imported
//! calls go nowhere until the console's loader binds them. For analysis
//! zword writes a derived ELF32 image:
//!
//! - each allocated section with contents is decompressed and mapped at the
//!   address its header gives (these are observed link addresses; the
//!   console may load the module elsewhere);
//! - the relocations are applied from the `SHT_RELA` tables;
//! - each imported function gets a synthesized 16-byte stub in
//!   [`STUB_SECTION`] that jumps through a synthesized slot, and carries the
//!   import's name. An imported data symbol keeps the address the file gives
//!   it inside its `.dimport_*` section, which is mapped as zero-fill: what
//!   the console's loader puts there is not in the file;
//! - symbols move to the image's `.symtab`; exported names that it lacks are
//!   added from the export tables;
//! - a trailer ([`crate::elf_rel::LayoutReport`]) records what was inferred.
//!
//! A relocation that is not applied (a type whose meaning is not settled by
//! public documentation, a value out of range, a target without an address)
//! is counted, listed in [`UNAPPLIED_SECTION`] with its address, and makes
//! every function that holds or reads it `partial`. A branch among them is
//! pointed at a marker function or replaced by a trap, so that it never
//! reads as a branch to a wrong address.
//!
//! Sources of the format facts, and what they do not settle, are listed in
//! `docs/wiiu.md`. The input is untrusted: every size is checked before it
//! is allocated, and all contents count against [`contents_budget`].

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use crate::elf_rel::{
    ExternSymbol, LaidOutSection, LayoutReport, ObjectLayout, UNRESOLVED_MARKER,
    append_trailer_of_version, bounded_report_json,
};

/// The literal of [`LAYOUT_VERSION`], for the name of the pointer file.
macro_rules! layout_version {
    () => {
        1
    };
}

/// Version of the layout rules, part of the derived image and of
/// [`LAYOUT_POINTER`] and the report. A change of addresses or written bytes
/// needs a new one.
pub const LAYOUT_VERSION: u8 = layout_version!();
/// The file in a stored RPX's directory that holds the binary ID of its
/// laid-out image.
pub const LAYOUT_POINTER: &str = concat!("wiiu-rpx-layout-v", layout_version!(), ".id");
/// `LayoutReport::format` of a laid-out RPX or RPL.
pub const REPORT_FORMAT: &str = "wiiu_rpx";
/// What file offsets of a derived image are said to count in.
pub const OFFSET_BASE: &str = "wiiu_rpx_layout";
/// The section of the derived image that holds the synthesized import stubs.
pub const STUB_SECTION: &str = ".zword.import_stubs";
/// The section that lists relocation sites that were not applied: rows of two
/// big-endian words (address, type) in address order. A last row of all ones
/// says that there were more.
pub const UNAPPLIED_SECTION: &str = ".zword.unapplied";
/// Largest input laid out.
pub const MAX_INPUT_BYTES: u64 = 256 << 20;
/// Largest section after decompression.
pub const MAX_SECTION_BYTES: u64 = 256 << 20;
/// Unapplied sites listed; with more, every function of the image is partial.
pub const MAX_UNAPPLIED_SITES: usize = 1 << 16;

/// The image reader takes 4096 program headers; the layout adds a few.
const MAX_SECTIONS: usize = 4_000;
const MAX_NAME_BYTES: usize = 4096;
const MAX_SYMBOLS: usize = 4 << 20;
/// Bytes of names copied for imports, exports and renamed symbols. Rows can
/// share a string, or name every offset of one that has no end, so the
/// string table's size does not bound their sum.
const MAX_COPIED_NAME_BYTES: u64 = 64 << 20;
/// Functions imported, and exports with an address. A game imports a few
/// thousand, and the largest library exports as many; each costs a stub, a
/// slot and rows in four tables.
const MAX_IMPORTS: usize = 1 << 16;
const MAX_EXPORTS: usize = 1 << 18;
/// Imports the layout's report lists; it counts the others.
const MAX_LISTED_IMPORTS: usize = 4096;
/// The start of the names zword gives to what it synthesizes.
const RESERVED_SYMBOL_PREFIX: &[u8] = b"__zword_";
const MAX_EXAMPLES: usize = 16;
/// Import and export tables read by [`inspect`] are cut here.
const MAX_INSPECT_TABLE_BYTES: u64 = 1 << 20;
const MAX_INSPECT_MODULES: usize = 256;
/// DEFLATE cannot expand by more than this (RFC 1951: at most 258 bytes for
/// two bits of input).
const MAX_DEFLATE_RATIO: u64 = 1032;

const HEADER_BYTES: usize = 52;
const SECTION_HEADER_BYTES: usize = 40;
const ET_EXEC: u16 = 2;
const ET_CAFE_RPL: u16 = 0xfe01;
const EM_PPC: u16 = 20;
/// `e_ident` bytes 7 and 8 of a Cafe OS file.
const CAFE_ABI: [u8; 2] = [0xca, 0xfe];
/// `e_ident` padding of a derived image, followed by [`LAYOUT_VERSION`].
const LAYOUT_MARK: &[u8; 6] = b"zwrpx\0";

const SHT_NULL: u32 = 0;
const SHT_PROGBITS: u32 = 1;
const SHT_SYMTAB: u32 = 2;
const SHT_STRTAB: u32 = 3;
const SHT_RELA: u32 = 4;
const SHT_DYNAMIC: u32 = 6;
const SHT_NOBITS: u32 = 8;
const SHT_REL: u32 = 9;
const SHT_DYNSYM: u32 = 11;
const SHT_RPL_EXPORTS: u32 = 0x8000_0001;
const SHT_RPL_IMPORTS: u32 = 0x8000_0002;
const SHT_RPL_CRCS: u32 = 0x8000_0003;
const SHT_RPL_FILEINFO: u32 = 0x8000_0004;

const SHF_WRITE: u32 = 1;
const SHF_ALLOC: u32 = 2;
const SHF_EXECINSTR: u32 = 4;
const SHF_RPL_ZLIB: u32 = 0x0800_0000;

const SHN_UNDEF: u16 = 0;
const SHN_LORESERVE: u16 = 0xff00;
const SHN_ABS: u16 = 0xfff1;
const STT_OBJECT: u8 = 1;
const STT_FUNC: u8 = 2;
const STT_SECTION: u8 = 3;
const STT_FILE: u8 = 4;
const STT_TLS: u8 = 6;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

const PAGE: u64 = 0x1000;
const ADDRESS_SPACE: u64 = 1 << 32;
const STUB_BYTES: u64 = 16;
/// Reach of a `b`/`bl` displacement in each direction.
const BRANCH_REACH: i64 = 1 << 25;
/// `trap` (`tw 31,0,0`).
const TRAP: u32 = 0x7fe0_0008;

/// Whether `header` (at least 20 bytes) is an RPX or RPL as it is stored.
pub fn is_rpx(header: &[u8]) -> bool {
    is_cafe_elf(header) && u16_be(header, 16) == Some(ET_CAFE_RPL)
}

/// Whether `image`, which starts with `header`, is one [`layout`] writes: it
/// is marked, and ends in the report of such a layout. Nothing is read of a
/// file without the mark.
pub(crate) fn is_laid_out(header: &[u8], image: &mut (impl Read + Seek)) -> bool {
    has_layout_mark(header)
        && image
            .seek(SeekFrom::End(0))
            .map_err(anyhow::Error::from)
            .and_then(|length| crate::elf_rel::read_trailer_at(image, length))
            .is_ok_and(|report| {
                report.is_some_and(|report| {
                    report.format == REPORT_FORMAT
                        && report.layout_version == u32::from(LAYOUT_VERSION)
                })
            })
}

fn has_layout_mark(header: &[u8]) -> bool {
    is_cafe_elf(header)
        && u16_be(header, 16) == Some(ET_EXEC)
        && header[9..15] == LAYOUT_MARK[..]
        && header[15] == LAYOUT_VERSION
}

fn is_cafe_elf(header: &[u8]) -> bool {
    header.len() >= 20
        && header.starts_with(b"\x7fELF\x01\x02\x01")
        && header[7..9] == CAFE_ABI
        && u16_be(header, 18) == Some(EM_PPC)
}

/// Whether the file at `path` is an RPX or RPL as it is stored.
pub(crate) fn is_rpx_file(path: &std::path::Path) -> bool {
    let mut header = [0; 20];
    std::fs::File::open(path)
        .and_then(|mut file| file.read_exact(&mut header))
        .is_ok()
        && is_rpx(&header)
}

/// Functions of the console's `coreinit` library that stop the program.
pub(crate) fn is_noreturn_name(name: &str) -> bool {
    matches!(name, "OSFatal" | "OSPanic")
}

/// Bytes of section contents, stored or decompressed, that a file of
/// `input_bytes` may give. Without a total, a few megabytes of small streams,
/// or many headers naming one range, expand to gigabytes. A module's code and
/// data compress two to four times; sixteen times the file plus 64 MiB leaves
/// room for zero-filled data, and 512 MiB is half the console's memory.
pub fn contents_budget(input_bytes: u64) -> u64 {
    input_bytes
        .saturating_mul(16)
        .saturating_add(64 << 20)
        .min(512 << 20)
}

fn u16_be(bytes: &[u8], at: usize) -> Option<u16> {
    let raw = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_be_bytes(raw.try_into().ok()?))
}

fn u32_be(bytes: &[u8], at: usize) -> Option<u32> {
    let raw = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(raw.try_into().ok()?))
}

#[cfg(test)]
thread_local! {
    /// Bytes of names [`name_at`] looked through.
    static NAME_BYTES_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The NUL-terminated name at `offset`, cut at 4 KiB.
fn name_at(table: &[u8], offset: usize) -> &[u8] {
    let Some(rest) = table.get(offset..) else {
        return &[];
    };
    let rest = &rest[..rest.len().min(MAX_NAME_BYTES)];
    let end = rest
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(rest.len());
    #[cfg(test)]
    NAME_BYTES_READ.set(NAME_BYTES_READ.get() + end);
    &rest[..end]
}

fn text(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

/// A name for a message: no control characters, at most 64 characters.
fn shown(name: &[u8]) -> String {
    text(name)
        .chars()
        .take(64)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

#[derive(Clone, Copy)]
struct Section {
    name: u32,
    kind: u32,
    flags: u32,
    address: u32,
    offset: u32,
    size: u32,
    link: u32,
    info: u32,
    align: u32,
}

impl Section {
    fn compressed(&self) -> bool {
        self.flags & SHF_RPL_ZLIB != 0 && self.kind != SHT_NOBITS
    }
    /// Part of the program's memory, as opposed to a table the loader reads.
    fn mapped(&self) -> bool {
        self.flags & SHF_ALLOC != 0
            && !matches!(
                self.kind,
                SHT_NULL
                    | SHT_SYMTAB
                    | SHT_STRTAB
                    | SHT_RELA
                    | SHT_REL
                    | SHT_RPL_EXPORTS
                    | SHT_RPL_IMPORTS
                    | SHT_RPL_CRCS
                    | SHT_RPL_FILEINFO
            )
    }
    fn executable(&self) -> bool {
        self.flags & SHF_EXECINSTR != 0
    }
}

struct Header {
    entry: u32,
    flags: u32,
    sections: Vec<Section>,
    names_index: usize,
}

fn read_header(source: &mut (impl Read + Seek), length: u64) -> Result<Header> {
    ensure!(
        length <= MAX_INPUT_BYTES,
        "Wii U RPX/RPL is {length} bytes; zword reads at most {} MiB",
        MAX_INPUT_BYTES >> 20
    );
    ensure!(
        length >= HEADER_BYTES as u64,
        "Wii U RPX/RPL header is truncated"
    );
    let mut header = [0; HEADER_BYTES];
    source.seek(SeekFrom::Start(0))?;
    source.read_exact(&mut header)?;
    ensure!(is_rpx(&header), "not a Wii U RPX/RPL");
    let word = |at| u32_be(&header, at).unwrap_or(0);
    let half = |at| u16_be(&header, at).unwrap_or(0);
    let table = u64::from(word(32));
    let entry_size = usize::from(half(46));
    let count = usize::from(half(48));
    let names_index = usize::from(half(50));
    ensure!(
        entry_size == SECTION_HEADER_BYTES,
        "Wii U RPX/RPL section headers are {entry_size} bytes, not {SECTION_HEADER_BYTES}"
    );
    ensure!(
        count > 1 && count <= MAX_SECTIONS,
        "Wii U RPX/RPL has {count} section headers; zword reads 2 to {MAX_SECTIONS}"
    );
    let bytes = count * SECTION_HEADER_BYTES;
    ensure!(
        table >= HEADER_BYTES as u64 && table + bytes as u64 <= length,
        "Wii U RPX/RPL section header table lies outside the file"
    );
    ensure!(
        names_index < count,
        "Wii U RPX/RPL section name table index {names_index} is outside {count} sections"
    );
    let mut rows = vec![0; bytes];
    source.seek(SeekFrom::Start(table))?;
    source.read_exact(&mut rows)?;
    let sections = rows
        .chunks_exact(SECTION_HEADER_BYTES)
        .map(|row| {
            let word = |at| u32_be(row, at).unwrap_or(0);
            Section {
                name: word(0),
                kind: word(4),
                flags: word(8),
                address: word(12),
                offset: word(16),
                size: word(20),
                link: word(24),
                info: word(28),
                align: word(32),
            }
        })
        .collect();
    Ok(Header {
        entry: word(24),
        flags: word(36),
        sections,
        names_index,
    })
}

struct Contents {
    bytes: Vec<u8>,
    /// Bytes of the section after the end of its zlib stream.
    trailing: u64,
}

/// The contents of a section, decompressed. A compressed section is a
/// big-endian word with the size of the contents and one zlib stream; the
/// stream must end, with its Adler-32 checked, at exactly that size.
fn contents(
    source: &mut (impl Read + Seek),
    length: u64,
    section: &Section,
    budget: &mut u64,
) -> Result<Contents> {
    let (offset, size) = (u64::from(section.offset), u64::from(section.size));
    if section.kind == SHT_NOBITS || size == 0 {
        return Ok(Contents {
            bytes: Vec::new(),
            trailing: 0,
        });
    }
    ensure!(
        offset + size <= length,
        "contents at {offset:#x}, {size} bytes, extend past the end of the file"
    );
    let mut spend = |bytes: u64| -> Result<()> {
        ensure!(
            bytes <= MAX_SECTION_BYTES,
            "contents are {bytes} bytes; zword reads at most {MAX_SECTION_BYTES}"
        );
        *budget = budget.checked_sub(bytes).with_context(|| {
            format!("{bytes} more bytes of contents exceed the total for a file of this size")
        })?;
        Ok(())
    };
    // The stored bytes are held while they are decompressed.
    spend(size)?;
    let mut stored = vec![0; size as usize];
    source.seek(SeekFrom::Start(offset))?;
    source.read_exact(&mut stored)?;
    if !section.compressed() {
        return Ok(Contents {
            bytes: stored,
            trailing: 0,
        });
    }
    let declared = u64::from(u32_be(&stored, 0).context("compressed contents have no size word")?);
    let stream = &stored[4..];
    ensure!(
        declared <= (stream.len() as u64).saturating_mul(MAX_DEFLATE_RATIO),
        "{} compressed bytes cannot hold the declared {declared}",
        stream.len()
    );
    spend(declared)?;
    let mut decoder = flate2::Decompress::new(true);
    // One byte more than declared shows a stream that goes on.
    let mut bytes = Vec::with_capacity(declared as usize + 1);
    let ended = loop {
        let (read, written) = (decoder.total_in(), bytes.len());
        let status = decoder
            .decompress_vec(
                &stream[read as usize..],
                &mut bytes,
                flate2::FlushDecompress::None,
            )
            .context("zlib stream is damaged")?;
        if status == flate2::Status::StreamEnd {
            break true;
        }
        if bytes.len() as u64 > declared || (decoder.total_in(), bytes.len()) == (read, written) {
            break false;
        }
    };
    ensure!(
        bytes.len() as u64 <= declared,
        "zlib stream holds more than the declared {declared} bytes"
    );
    ensure!(ended, "zlib stream is cut short");
    ensure!(
        bytes.len() as u64 == declared,
        "zlib stream holds {} bytes, not the declared {declared}",
        bytes.len()
    );
    Ok(Contents {
        trailing: stream.len() as u64 - decoder.total_in(),
        bytes,
    })
}

/// The fields of the `SHT_RPL_FILEINFO` section that zword reads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileInfo {
    /// `0xcafe0402` and similar.
    pub version: String,
    /// Address space the loader reserves for code, data and loader tables.
    pub text_size: u32,
    pub data_size: u32,
    pub load_size: u32,
    pub stack_size: Option<u32>,
    pub heap_size: Option<u32>,
    /// `r13` and `r2`, the small data bases.
    #[serde(serialize_with = "hex_word")]
    pub sda_base: u32,
    #[serde(serialize_with = "hex_word")]
    pub sda2_base: u32,
    /// Flag 2: a program (`.rpx`), else a library (`.rpl`). `None` when the
    /// section is too short to hold the flags.
    pub is_rpx: Option<bool>,
    pub sdk_version: Option<u32>,
}

fn hex_word<S: serde::Serializer>(value: &u32, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(&format_args!("{value:#x}"))
}

fn file_info(bytes: &[u8]) -> Result<FileInfo> {
    let word = |at: usize| u32_be(bytes, at);
    let version = word(0).context("FILEINFO is empty")?;
    ensure!(
        version >> 16 == 0xcafe,
        "FILEINFO starts with {version:#010x}, not a 0xcafe version word"
    );
    let need = |at| word(at).context("FILEINFO is shorter than its small data bases");
    Ok(FileInfo {
        version: format!("{version:#x}"),
        text_size: need(4)?,
        data_size: need(12)?,
        load_size: need(20)?,
        sda_base: need(36)?,
        sda2_base: need(40)?,
        stack_size: word(44),
        is_rpx: word(52).map(|flags| flags & 2 != 0),
        heap_size: word(56),
        sdk_version: word(80),
    })
}

/// What an import section says: the count its header gives and its module.
fn import_module<'a>(contents: &'a [u8], section_name: &'a [u8]) -> &'a [u8] {
    let named = name_at(contents, 8);
    if !named.is_empty() {
        return named;
    }
    section_name
        .strip_prefix(b".fimport_")
        .or_else(|| section_name.strip_prefix(b".dimport_"))
        .unwrap_or(section_name)
}

/// Summary of an RPX or RPL for `inspect`, read from its headers and tables
/// without decompressing its code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RpxInfo {
    /// `rpx`, `rpl`, or `unknown` when FILEINFO does not say.
    pub module_kind: &'static str,
    /// `laid_out_on_analysis`.
    pub status: &'static str,
    pub message: &'static str,
    pub architecture: &'static str,
    pub sections: usize,
    pub compressed_sections: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_info: Option<FileInfo>,
    /// Modules imported from, with the entry counts their tables declare.
    pub import_modules: Vec<ImportModule>,
    pub import_modules_total: usize,
    /// Entries the export tables declare.
    pub exports_declared: u64,
    /// Tables that could not be read, with the reason.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportModule {
    pub module: String,
    pub kind: &'static str,
    pub declared_entries: u32,
}

/// Read the summary of an RPX or RPL. `None` when the file is not one.
pub fn inspect(source: &mut (impl Read + Seek), length: u64) -> Result<Option<RpxInfo>> {
    let mut head = [0; 20];
    source.seek(SeekFrom::Start(0))?;
    if length < head.len() as u64 {
        return Ok(None);
    }
    source.read_exact(&mut head)?;
    if !is_rpx(&head) {
        return Ok(None);
    }
    let mut info = RpxInfo {
        module_kind: "unknown",
        status: "laid_out_on_analysis",
        message: "Wii U executable or library (Cafe OS): its sections are compressed and its \
                  imports are bound by the console's loader. When it is analyzed from a store \
                  (sweep-prepare, decompile, the MCP tools), zword decompresses it, applies its \
                  relocations, adds stubs for its imports and analyzes that laid-out image; each \
                  analysis reports what the layout synthesized",
        architecture: crate::power::ESPRESSO_ARCHITECTURE,
        sections: 0,
        compressed_sections: 0,
        file_info: None,
        import_modules: Vec::new(),
        import_modules_total: 0,
        exports_declared: 0,
        warnings: Vec::new(),
    };
    let header = match read_header(source, length) {
        Ok(header) => header,
        Err(error) => {
            info.status = "malformed";
            info.message = "Wii U executable or library (Cafe OS) whose section headers cannot be \
                            read, so it is not analyzed; the warnings give the reason";
            info.warnings.push(format!("{error:#}"));
            return Ok(Some(info));
        }
    };
    info.sections = header.sections.len();
    info.compressed_sections = header.sections.iter().filter(|s| s.compressed()).count();
    let mut budget = 16 * MAX_INSPECT_TABLE_BYTES;
    let mut omitted = 0u64;
    let mut read = |section: &Section, what: &str| -> Option<Vec<u8>> {
        let result = if u64::from(section.size) > MAX_INSPECT_TABLE_BYTES {
            Err(anyhow::anyhow!("larger than inspect reads"))
        } else {
            contents(source, length, section, &mut budget)
        };
        match result {
            Ok(contents) => Some(contents.bytes),
            Err(error) => {
                if info.warnings.len() < 8 {
                    info.warnings.push(format!("{what} not read: {error:#}"));
                } else {
                    omitted += 1;
                }
                None
            }
        }
    };
    let names = read(&header.sections[header.names_index], "section names").unwrap_or_default();
    let mut unreadable = None;
    for section in &header.sections {
        match section.kind {
            SHT_RPL_FILEINFO if info.file_info.is_none() => {
                if let Some(bytes) = read(section, "FILEINFO") {
                    match file_info(&bytes) {
                        Ok(parsed) => info.file_info = Some(parsed),
                        Err(error) => unreadable = Some(format!("{error:#}")),
                    }
                }
            }
            SHT_RPL_IMPORTS => {
                info.import_modules_total += 1;
                if info.import_modules.len() < MAX_INSPECT_MODULES
                    && let Some(bytes) = read(section, "import table")
                {
                    info.import_modules.push(ImportModule {
                        module: shown(import_module(
                            &bytes,
                            name_at(&names, section.name as usize),
                        )),
                        kind: if section.executable() {
                            "functions"
                        } else {
                            "data"
                        },
                        declared_entries: u32_be(&bytes, 0).unwrap_or(0),
                    });
                }
            }
            SHT_RPL_EXPORTS => {
                if let Some(bytes) = read(section, "export table") {
                    info.exports_declared += u64::from(u32_be(&bytes, 0).unwrap_or(0));
                }
            }
            _ => {}
        }
    }
    info.warnings.extend(unreadable);
    if omitted != 0 {
        info.warnings
            .push(format!("{omitted} more tables not read"));
    }
    info.module_kind = match info.file_info.as_ref().and_then(|info| info.is_rpx) {
        Some(true) => "rpx",
        Some(false) => "rpl",
        None => "unknown",
    };
    Ok(Some(info))
}

#[derive(Clone, Copy)]
struct Symbol {
    name: u32,
    value: u32,
    size: u32,
    info: u8,
    other: u8,
    shndx: u16,
}

impl Symbol {
    fn kind(self) -> u8 {
        self.info & 15
    }
    fn local(self) -> bool {
        self.info >> 4 == 0
    }
    fn weak(self) -> bool {
        self.info >> 4 == 2
    }
}

/// Address ranges in use, for the regions zword adds.
struct Occupied(Vec<(u64, u64)>);

impl Occupied {
    /// The first page-aligned free range of `size` at or above `start`.
    fn above(&self, start: u64, size: u64) -> Option<u64> {
        let mut at = start.next_multiple_of(PAGE);
        for &(low, high) in &self.0 {
            if high <= at {
                continue;
            }
            if at + size <= low {
                break;
            }
            at = high.next_multiple_of(PAGE);
        }
        (at + size <= ADDRESS_SPACE).then_some(at)
    }

    /// The last page-aligned free range of `size` that ends at or below `end`.
    fn below(&self, end: u64, size: u64) -> Option<u64> {
        let mut at = end.checked_sub(size)? & !(PAGE - 1);
        for &(low, high) in self.0.iter().rev() {
            if low >= at + size {
                continue;
            }
            if high <= at {
                break;
            }
            at = low.checked_sub(size)? & !(PAGE - 1);
        }
        // Page zero stays free: an address in it reads as a null pointer.
        (at >= PAGE).then_some(at)
    }

    fn take(&mut self, start: u64, size: u64) {
        let index = self.0.partition_point(|&(low, _)| low < start);
        self.0.insert(index, (start, start + size));
    }
}

/// A copy of the import stubs. One lies above the code, and a second below it
/// when some code is out of reach of the first.
struct StubTable {
    address: u64,
}

impl StubTable {
    fn stub(&self, id: usize) -> u64 {
        self.address + STUB_BYTES * id as u64
    }
}

struct Import {
    /// Offset in the file's string table.
    name: u32,
    section: u16,
}

/// Where a relocation's symbol is.
enum Target {
    Address(i64),
    /// An imported function, by its number.
    Function(usize),
}

#[derive(Default)]
struct Sites {
    rows: Vec<(u32, u32)>,
    more: bool,
}

impl Sites {
    fn note(&mut self, address: u32, kind: u32) {
        if self.rows.len() < MAX_UNAPPLIED_SITES {
            self.rows.push((address, kind));
        } else {
            self.more = true;
        }
    }

    fn is_empty(&self) -> bool {
        self.rows.is_empty() && !self.more
    }

    fn encode(mut self) -> Vec<u8> {
        self.rows.sort_unstable();
        self.rows.dedup();
        if self.more {
            self.rows.push((u32::MAX, u32::MAX));
        }
        self.rows
            .iter()
            .flat_map(|(address, kind)| [address.to_be_bytes(), kind.to_be_bytes()])
            .flatten()
            .collect()
    }
}

/// The name of a relocation type of the PowerPC ELF ABI.
pub(crate) fn relocation_name(kind: u32) -> String {
    let name = match kind {
        0 => "R_PPC_NONE",
        1 => "R_PPC_ADDR32",
        2 => "R_PPC_ADDR24",
        3 => "R_PPC_ADDR16",
        4 => "R_PPC_ADDR16_LO",
        5 => "R_PPC_ADDR16_HI",
        6 => "R_PPC_ADDR16_HA",
        7 => "R_PPC_ADDR14",
        8 => "R_PPC_ADDR14_BRTAKEN",
        9 => "R_PPC_ADDR14_BRNTAKEN",
        10 => "R_PPC_REL24",
        11 => "R_PPC_REL14",
        12 => "R_PPC_REL14_BRTAKEN",
        13 => "R_PPC_REL14_BRNTAKEN",
        18 => "R_PPC_PLTREL24",
        23 => "R_PPC_LOCAL24PC",
        24 => "R_PPC_UADDR32",
        25 => "R_PPC_UADDR16",
        26 => "R_PPC_REL32",
        68 => "R_PPC_DTPMOD32",
        73 => "R_PPC_TPREL32",
        78 => "R_PPC_DTPREL32",
        109 => "R_PPC_EMB_SDA21",
        _ => return format!("type {kind}"),
    };
    format!("{name} ({kind})")
}

fn is_branch(kind: u32) -> bool {
    matches!(kind, 2 | 7..=13 | 18 | 23)
}

/// Why a type is never applied, for the types known to exist.
fn unsettled(kind: u32) -> &'static str {
    match kind {
        67..=96 => "thread-local storage is placed by the console's loader",
        // GNU: REL16, _LO, _HI, _HA, GNU_VTINHERIT. PR #97 gives 251 as HA,
        // 252 as HI and 253 as LO for the console's compiler, without a
        // source.
        249..=253 => "what this type number means in these files is not settled",
        _ => "unsupported relocation type",
    }
}

const OUTSIDE: &str = "site is outside its section";
const R_PPC_REL24: u32 = 10;

/// Bytes a relocation of type `kind` covers.
fn field_bytes(kind: u32) -> usize {
    if matches!(kind, 3..=6 | 25) { 2 } else { 4 }
}

/// Whether a relocation in code covers one instruction, or the immediate of
/// one. `word` is the instruction that holds the site.
fn fits_instruction(kind: u32, place: u32, word: Option<u32>) -> Result<(), &'static str> {
    if field_bytes(kind) == 4 {
        return if place & 3 == 0 {
            Ok(())
        } else {
            Err("site is not aligned to an instruction")
        };
    }
    if place & 3 != 2 {
        Err("site is not the immediate of an instruction")
    } else if word.is_none_or(|word| matches!(word >> 26, 16 | 18)) {
        Err("site holds a branch, not an immediate")
    } else {
        Ok(())
    }
}

/// Mark `width` bytes at `at` of a section of `size` bytes in `bits`, one bit
/// each. False when one of them was marked before.
fn cover(bits: &mut Vec<u8>, size: usize, at: usize, width: usize) -> bool {
    if bits.is_empty() {
        bits.resize(size.div_ceil(8), 0);
    }
    let mut free = true;
    for byte in at..at + width {
        free &= bits[byte / 8] & 1 << (byte % 8) == 0;
        bits[byte / 8] |= 1 << (byte % 8);
    }
    free
}

/// The addresses of a section that is not mapped, from its header and, when
/// it is compressed, the size its contents start with.
fn unmapped_range(
    source: &mut (impl Read + Seek),
    length: u64,
    section: &Section,
) -> std::ops::Range<u64> {
    let start = u64::from(section.address);
    let mut size = section.size;
    if section.compressed() {
        let mut word = [0; 4];
        let at = u64::from(section.offset);
        let read = at + 4 <= length
            && source.seek(SeekFrom::Start(at)).is_ok()
            && source.read_exact(&mut word).is_ok();
        size = if read { u32::from_be_bytes(word) } else { 0 };
    }
    start..start + u64::from(size)
}

/// The new contents of the bytes at a relocation site. `value` is S + A and
/// `place` the site's address; `stored` starts at the site.
fn apply(
    kind: u32,
    value: i64,
    place: i64,
    stored: &[u8],
    info: Option<&FileInfo>,
) -> Result<([u8; 4], usize), &'static str> {
    const OUT: &str = "value does not fit its field";
    // An absolute branch field is sign-extended to 32 bits.
    let signed = |value: i64| i64::from(value as u32 as i32);
    let half = |value: i64| {
        let [high, low] = (value as u16).to_be_bytes();
        Ok(([high, low, 0, 0], 2))
    };
    let word = |value: i64| Ok(((value as u32).to_be_bytes(), 4));
    let address = |value: i64| {
        if (0..ADDRESS_SPACE as i64).contains(&value) {
            Ok(value)
        } else {
            Err("address is outside 32 bits")
        }
    };
    let instruction = || u32_be(stored, 0).ok_or(OUTSIDE);
    if stored.len() < 2 {
        return Err(OUTSIDE);
    }
    match kind {
        1 | 24 => {
            if stored.len() < 4 {
                return Err(OUTSIDE);
            }
            word(address(value)?)
        }
        3 | 25 => {
            if !(-0x8000..=0xffff).contains(&value) {
                return Err(OUT);
            }
            half(value)
        }
        4 => half(address(value)?),
        5 => half(address(value)? >> 16),
        6 => half((address(value)? + 0x8000) >> 16),
        26 => {
            if stored.len() < 4 {
                return Err(OUTSIDE);
            }
            word(value - place)
        }
        2 | 10 | 23 => {
            let old = instruction()?;
            let absolute = kind == 2;
            if old >> 26 != 18 || (old & 2 != 0) != absolute {
                return Err("site does not hold the branch of its type");
            }
            let field = if absolute {
                signed(address(value)?)
            } else {
                value - place
            };
            if field & 3 != 0 {
                return Err("branch target is not aligned");
            }
            if !(-BRANCH_REACH..BRANCH_REACH).contains(&field) {
                return Err("branch target is out of reach");
            }
            word(i64::from(old & 0xfc00_0003 | field as u32 & 0x03ff_fffc))
        }
        7..=9 | 11..=13 => {
            let old = instruction()?;
            let absolute = kind < 10;
            if old >> 26 != 16 || (old & 2 != 0) != absolute {
                return Err("site does not hold the branch of its type");
            }
            let field = if absolute {
                signed(address(value)?)
            } else {
                value - place
            };
            if field & 3 != 0 {
                return Err("branch target is not aligned");
            }
            if !(-0x8000..0x8000).contains(&field) {
                return Err("branch target is out of reach");
            }
            // BO and BI stay as stored, the static prediction bit included.
            word(i64::from(old & 0xffff_0003 | field as u32 & 0xfffc))
        }
        109 => {
            let old = instruction()?;
            // A D-form instruction: addi, or a load or store.
            if !matches!(old >> 26, 14 | 32..=55) {
                return Err("site does not hold a load, store or addi");
            }
            let base = match (old >> 16 & 31, info) {
                (0, _) => 0,
                (13, Some(info)) => i64::from(info.sda_base),
                (2, Some(info)) => i64::from(info.sda2_base),
                (2 | 13, None) => return Err("FILEINFO gives no small data base"),
                _ => return Err("site does not use a small data register"),
            };
            let offset = value - base;
            if !(-0x8000..0x8000).contains(&offset) {
                return Err("small data offset does not fit its field");
            }
            word(i64::from(old & 0xffff_0000 | offset as u32 & 0xffff))
        }
        other => Err(unsettled(other)),
    }
}

/// Counts of one kind of finding with the first few names.
#[derive(Default)]
struct Listed {
    count: u64,
    first: Vec<String>,
}

impl Listed {
    fn add(&mut self, item: impl FnOnce() -> String) {
        self.count += 1;
        if self.first.len() < 4 {
            self.first.push(item());
        }
    }
    fn text(&self) -> String {
        let more = if self.count > self.first.len() as u64 {
            ", ..."
        } else {
            ""
        };
        format!("{}{more}", self.first.join(", "))
    }
}

/// Lay out an RPX or RPL as a big-endian ELF32 image. `source_sha256` is the
/// identity of the file, kept in the report.
pub fn layout(
    source: &mut (impl Read + Seek),
    length: u64,
    source_sha256: &str,
) -> Result<ObjectLayout> {
    let header = read_header(source, length)?;
    let sections = &header.sections;
    let count = sections.len();
    let mut budget = contents_budget(length);
    let mut notes: Vec<String> = Vec::new();
    let mut trailing = Listed::default();
    let mut skipped_sections = Listed::default();

    // Contents of every section the layout uses, in table order.
    let mut data: Vec<Vec<u8>> = Vec::with_capacity(count);
    for (index, section) in sections.iter().enumerate() {
        let table = matches!(
            section.kind,
            SHT_SYMTAB
                | SHT_STRTAB
                | SHT_RELA
                | SHT_REL
                | SHT_RPL_EXPORTS
                | SHT_RPL_IMPORTS
                | SHT_RPL_CRCS
                | SHT_RPL_FILEINFO
        );
        if !table && !section.mapped() && index != header.names_index {
            if section.kind != SHT_NULL {
                skipped_sections.add(|| format!("section {index}"));
            }
            data.push(Vec::new());
            continue;
        }
        let read = contents(source, length, section, &mut budget)
            .with_context(|| format!("Wii U RPX/RPL section {index}"))?;
        if read.trailing != 0 {
            trailing.add(|| format!("section {index} ({} bytes)", read.trailing));
        }
        data.push(read.bytes);
    }
    let section_names: Vec<Vec<u8>> = sections
        .iter()
        .map(|section| name_at(&data[header.names_index], section.name as usize).to_vec())
        .collect();
    let section_name = |index: usize| section_names[index].as_slice();
    let decompressed = sections
        .iter()
        .enumerate()
        .filter(|(index, section)| section.compressed() && !data[*index].is_empty())
        .count();

    // Contents that do not have the checksum the file records for them.
    let mut damaged = Listed::default();
    let mut unchecked = 0u64;
    let crcs = (0..count).find(|&index| sections[index].kind == SHT_RPL_CRCS);
    if let Some(crcs) = crcs {
        for index in (1..count).filter(|&index| index != crcs && !data[index].is_empty()) {
            match u32_be(&data[crcs], index * 4) {
                None | Some(0) => unchecked += 1,
                Some(expected) => {
                    let mut crc = flate2::Crc::new();
                    crc.update(&data[index]);
                    if crc.sum() != expected {
                        damaged.add(|| format!("{} ({index})", shown(section_name(index))));
                    }
                }
            }
        }
    }

    let info = match (0..count).find(|&index| sections[index].kind == SHT_RPL_FILEINFO) {
        None => Err("the file has no FILEINFO section".to_owned()),
        Some(index) => file_info(&data[index]).map_err(|error| format!("{error:#}")),
    };

    // The program's memory. Sections may not overlap: the bytes of an address
    // would then depend on the order they are mapped in.
    let mapped: Vec<usize> = (0..count)
        .filter(|&index| sections[index].mapped())
        .collect();
    let sizes: Vec<u64> = (0..count)
        .map(|index| match sections[index].kind {
            SHT_NOBITS => u64::from(sections[index].size),
            _ => data[index].len() as u64,
        })
        .collect();
    let memory_size = |index: usize| sizes[index];
    let data_imports: Vec<usize> = (0..count)
        .filter(|&index| {
            sections[index].kind == SHT_RPL_IMPORTS
                && !sections[index].executable()
                && sections[index].flags & SHF_ALLOC != 0
        })
        .collect();
    let mut occupied = Occupied(Vec::new());
    for &index in mapped.iter().chain(&data_imports) {
        let start = u64::from(sections[index].address);
        let size = memory_size(index);
        if size == 0 {
            continue;
        }
        ensure!(
            start + size <= ADDRESS_SPACE,
            "Wii U RPX/RPL section {index} at {start:#x}, {size} bytes, exceeds the 32-bit \
             address space"
        );
        occupied.0.push((start, start + size));
    }
    occupied.0.sort_unstable();
    for pair in occupied.0.windows(2) {
        ensure!(
            pair[0].1 <= pair[1].0,
            "Wii U RPX/RPL sections overlap at {:#x}",
            pair[1].0
        );
    }

    // Symbols and imports.
    let symtab = (0..count).find(|&index| sections[index].kind == SHT_SYMTAB);
    ensure!(
        symtab.is_none_or(|index| data[index].len() / 16 <= MAX_SYMBOLS),
        "Wii U RPX/RPL has more than {MAX_SYMBOLS} symbols"
    );
    let symbols: Vec<Symbol> = symtab.map_or_else(Vec::new, |index| {
        data[index]
            .chunks_exact(16)
            .map(|row| Symbol {
                name: u32_be(row, 0).unwrap_or(0),
                value: u32_be(row, 4).unwrap_or(0),
                size: u32_be(row, 8).unwrap_or(0),
                info: row[12],
                other: row[13],
                shndx: u16_be(row, 14).unwrap_or(0),
            })
            .collect()
    });
    let strings: Vec<u8> = symtab
        .map(|index| sections[index].link as usize)
        .filter(|&link| link < count && sections[link].kind == SHT_STRTAB)
        .map(|link| std::mem::take(&mut data[link]))
        .unwrap_or_default();
    let strings = strings.as_slice();
    match symtab {
        None => notes.push("the file has no symbol table: names and imports are missing".into()),
        Some(index) if strings.is_empty() || data[index].len() % 16 != 0 => notes.push(
            "the symbol table is damaged (no string table, or a cut last row): names can be \
             missing"
                .into(),
        ),
        _ => {}
    }
    let mut copied_names = 0u64;
    let mut copy_name = |name: &[u8]| -> Result<()> {
        copied_names += name.len() as u64;
        ensure!(
            copied_names <= MAX_COPIED_NAME_BYTES,
            "Wii U RPX/RPL import and export names add up to more than {} MiB",
            MAX_COPIED_NAME_BYTES >> 20
        );
        Ok(())
    };
    let mut imports: Vec<Import> = Vec::new();
    let mut import_ids: HashMap<(u16, &[u8]), usize> = HashMap::new();
    // Import number by symbol index, from 1.
    let mut import_of: Vec<u32> = Vec::new();
    for (index, symbol) in symbols.iter().enumerate().skip(1) {
        let Some(section) = sections.get(usize::from(symbol.shndx)) else {
            continue;
        };
        if section.kind != SHT_RPL_IMPORTS
            || !section.executable()
            || matches!(symbol.kind(), STT_SECTION | STT_FILE | STT_TLS)
        {
            continue;
        }
        let name = name_at(strings, symbol.name as usize);
        if name.is_empty() {
            continue;
        }
        // Every row, not only the first of a name: each is read in full.
        copy_name(name)?;
        let id = *import_ids.entry((symbol.shndx, name)).or_insert_with(|| {
            imports.push(Import {
                name: symbol.name,
                section: symbol.shndx,
            });
            imports.len() - 1
        });
        ensure!(
            imports.len() <= MAX_IMPORTS,
            "Wii U RPX/RPL imports more than {MAX_IMPORTS} functions"
        );
        if import_of.is_empty() {
            import_of.resize(symbols.len(), 0);
        }
        import_of[index] = id as u32 + 1;
    }

    // Import stubs next to the code, so that branches reach them.
    let code = mapped
        .iter()
        .filter(|&&index| sections[index].executable() && memory_size(index) != 0)
        .map(|&index| {
            let start = u64::from(sections[index].address);
            (start, start + memory_size(index))
        });
    let code_start = code.clone().map(|range| range.0).min().unwrap_or(PAGE);
    let code_end = code.map(|range| range.1).max().unwrap_or(PAGE);
    let has_relocations = sections
        .iter()
        .any(|section| matches!(section.kind, SHT_RELA | SHT_REL));
    // One more entry holds the marker of branches that were not applied.
    let table_size = STUB_BYTES * (imports.len() as u64 + 1);
    let mut stubs: Vec<StubTable> = Vec::new();
    if has_relocations || !imports.is_empty() {
        if let Some(address) = occupied.above(code_end, table_size) {
            occupied.take(address, table_size);
            stubs.push(StubTable { address });
        }
        let reached = stubs
            .first()
            .is_some_and(|table| table.address + table_size - code_start < BRANCH_REACH as u64);
        if !reached && let Some(address) = occupied.below(code_start, table_size) {
            occupied.take(address, table_size);
            stubs.push(StubTable { address });
        }
    }
    let marker = imports.len();
    // The stub of an import that a branch of type `kind` at `place` reaches.
    let near = |kind: u32, place: i64, id: usize| {
        let reach = if matches!(kind, 7..=9 | 11..=13) {
            0x8000
        } else {
            BRANCH_REACH
        };
        let absolute = matches!(kind, 2 | 7..=9);
        stubs
            .iter()
            .map(|table| table.stub(id) as i64)
            .find(|&target| {
                let field = if absolute {
                    i64::from(target as u32 as i32)
                } else {
                    target - place
                };
                (-reach..reach).contains(&field)
            })
    };

    // Relocations.
    let mut report = LayoutReport {
        format: REPORT_FORMAT.to_owned(),
        architecture: crate::power::ESPRESSO_ARCHITECTURE.to_owned(),
        layout_version: u32::from(LAYOUT_VERSION),
        source_sha256: source_sha256.to_owned(),
        ..LayoutReport::default()
    };
    // The section that holds an address. Nothing overlaps, see above.
    let mut ranges: Vec<(u64, u64, usize)> = mapped
        .iter()
        .map(|&index| {
            let start = u64::from(sections[index].address);
            (start, start + memory_size(index), index)
        })
        .filter(|&(start, end, _)| start < end)
        .collect();
    ranges.sort_unstable();
    let section_at = |address: u32| {
        let address = u64::from(address);
        let next = ranges.partition_point(|&(start, ..)| start <= address);
        let &(_, end, index) = ranges[..next].last()?;
        (address < end).then_some(index)
    };
    let mut sites = Sites::default();
    let mut reasons: std::collections::BTreeMap<&'static str, u64> = Default::default();
    let mut damaged_tables = Listed::default();
    let mut weak = Listed::default();
    let mut weak_symbols: HashSet<usize> = HashSet::new();
    let mut weak_rows = 0u64;
    // One bit for each byte of a section that a relocation covers.
    let mut covered: Vec<Vec<u8>> = vec![Vec::new(); count];
    for table in 0..count {
        let row_bytes = match sections[table].kind {
            SHT_RELA => 12,
            SHT_REL => 8,
            _ => continue,
        };
        let rows = std::mem::take(&mut data[table]);
        let target = sections[table].info as usize;
        if rows.len() % row_bytes != 0 {
            damaged_tables.add(|| format!("section {table} ends in a cut row"));
            sites.more = true;
        }
        let known = target < count && sections[target].kind != SHT_NULL;
        // Debug information and the like. Its addresses are its own, so a
        // site in the program is one of a table that names the wrong section.
        let unmapped = (known && sections[target].flags & SHF_ALLOC == 0)
            .then(|| unmapped_range(source, length, &sections[target]));
        let table_reason = if unmapped.is_some() {
            Some("the table names a section that does not hold the site")
        } else if !known || !sections[target].mapped() {
            Some("the table does not name a section of the program")
        } else if row_bytes == 8 {
            Some("the table is SHT_REL, whose addends are not documented for this format")
        } else if Some(sections[table].link as usize) != symtab {
            Some("the table names another symbol table")
        } else {
            None
        };
        for row in rows.chunks_exact(row_bytes) {
            let place = u32_be(row, 0).unwrap_or(0);
            let info_word = u32_be(row, 4).unwrap_or(0);
            let addend = i64::from(u32_be(row, 8).unwrap_or(0) as i32);
            let (index, kind) = ((info_word >> 8) as usize, info_word & 0xff);
            if kind == 0 {
                continue;
            }
            let home = section_at(place);
            if let Some(own) = &unmapped
                && (home.is_none() || own.contains(&u64::from(place)))
            {
                report.relocations_skipped += 1;
                continue;
            }
            let result = (|| {
                if let Some(reason) = table_reason {
                    return Err(reason);
                }
                let home = home.filter(|&home| home == target).ok_or(OUTSIDE)?;
                let at = (place - sections[home].address) as usize;
                let bytes = &data[home];
                if at + field_bytes(kind) > bytes.len() {
                    return Err(OUTSIDE);
                }
                if !matches!(kind, 1..=13 | 23..=26 | 109) {
                    return Err(unsettled(kind));
                }
                if sections[home].executable() {
                    fits_instruction(kind, place, u32_be(bytes, at & !3))?;
                }
                if !cover(&mut covered[home], bytes.len(), at, field_bytes(kind)) {
                    return Err("another relocation covers the site");
                }
                let resolved = if index == 0 {
                    Target::Address(0)
                } else {
                    resolve(
                        &symbols,
                        sections,
                        &import_of,
                        index,
                        addend,
                        is_branch(kind),
                    )?
                };
                let value = match resolved {
                    Target::Address(address) => address + addend,
                    Target::Function(id) => {
                        let stub = if is_branch(kind) {
                            near(kind, i64::from(place), id)
                        } else {
                            stubs.first().map(|table| table.stub(id) as i64)
                        };
                        stub.ok_or("no import stub is in reach")?
                    }
                };
                let info = info.as_ref().ok();
                let (field, width) = apply(kind, value, i64::from(place), &bytes[at..], info)?;
                Ok((home, at, field, width))
            })();
            match result {
                Ok((home, at, bytes, width)) => {
                    data[home][at..at + width].copy_from_slice(&bytes[..width]);
                    report.relocations_applied += 1;
                    if index != 0 && symbols[index].shndx == SHN_UNDEF {
                        weak_rows += 1;
                        if weak_symbols.insert(index) {
                            weak.add(|| shown(name_at(strings, symbols[index].name as usize)));
                        }
                    }
                }
                Err(reason) => {
                    report.relocations_unapplied += 1;
                    *reasons.entry(reason).or_default() += 1;
                    if report.unapplied_examples.len() < MAX_EXAMPLES {
                        report
                            .unapplied_examples
                            .push(format!("{} at {place:#x}: {reason}", relocation_name(kind)));
                    }
                    let Some(home) = home else {
                        // Any function could be the one that needs it.
                        sites.more = true;
                        continue;
                    };
                    sites.note(place, kind);
                    if !sections[home].executable() {
                        continue;
                    }
                    // A branch must not read as one to a real address,
                    // whatever the type says that is written there.
                    let place = place & !3;
                    let field = place
                        .checked_sub(sections[home].address)
                        .and_then(|at| data[home].get_mut(at as usize..)?.first_chunk_mut::<4>());
                    let Some(field) = field else {
                        continue;
                    };
                    let old = u32::from_be_bytes(*field);
                    if !matches!(old >> 26, 16 | 18) {
                        continue;
                    }
                    let new = if old >> 26 == 18 && old & 2 == 0 {
                        near(R_PPC_REL24, i64::from(place), marker).map(|target| {
                            old & 0xfc00_0003 | (target - i64::from(place)) as u32 & 0x03ff_fffc
                        })
                    } else {
                        None
                    };
                    if new.is_some() {
                        report.unresolved_branches += 1;
                    } else {
                        report.unresolved_branches_trapped += 1;
                    }
                    *field = new.unwrap_or(TRAP).to_be_bytes();
                }
            }
        }
    }
    drop(covered);

    // The derived image.
    let mut writer = Writer::new();
    // Section number in the image by section number in the file.
    let mut placed = vec![0u16; count];
    let mut renamed = Listed::default();
    for index in 0..count {
        let is_data_import = data_imports.contains(&index);
        if !sections[index].mapped() && !is_data_import {
            continue;
        }
        let size = memory_size(index);
        if size == 0 {
            continue;
        }
        let section = sections[index];
        let mut name = text(section_name(index));
        if is_reserved_section(&name) {
            name = format!(".object{name}");
            renamed.add(|| shown(name.as_bytes()));
        }
        let zero_fill = section.kind == SHT_NOBITS || is_data_import;
        let bytes = if is_data_import {
            Vec::new()
        } else {
            std::mem::take(&mut data[index])
        };
        report.sections.push(LaidOutSection {
            name: name.clone(),
            object_index: index as u32,
            address: u64::from(section.address),
            size,
            object_file_offset: (!zero_fill && !section.compressed())
                .then_some(u64::from(section.offset)),
            executable: section.executable(),
            writable: section.flags & SHF_WRITE != 0 || is_data_import,
        });
        placed[index] = writer.region(Region {
            name: &name,
            kind: if zero_fill { SHT_NOBITS } else { SHT_PROGBITS },
            // The console's loader writes imported data.
            flags: section.flags & (SHF_WRITE | SHF_ALLOC | SHF_EXECINSTR)
                | if is_data_import { SHF_WRITE } else { 0 },
            address: section.address,
            size: size as u32,
            align: section.align,
            bytes: &bytes,
            ..Region::default()
        })?;
    }

    // Stubs, slots and the import symbols they are bound to.
    let mut names = strings.to_vec();
    names.push(0);
    let mut added: Vec<Symbol> = Vec::new();
    let mut dynamic = Dynamic::new();
    let import_name = |import: &Import| visible(name_at(strings, import.name as usize));
    if !imports.is_empty() || report.unresolved_branches != 0 {
        let slots_size = 4 * imports.len() as u64;
        let slots = if imports.is_empty() {
            0
        } else {
            occupied
                .above(code_end, slots_size)
                .or_else(|| occupied.above(PAGE, slots_size))
                .context("Wii U RPX/RPL leaves no address space for import slots")?
        };
        if !imports.is_empty() {
            occupied.take(slots, slots_size);
        }
        // Where each import's name is in the image's string table.
        let mut import_names = Vec::with_capacity(imports.len());
        for import in &imports {
            import_names.push(match import_name(import) {
                Cow::Borrowed(_) => import.name,
                Cow::Owned(name) => {
                    renamed.add(|| shown(&name));
                    push_name(&mut names, &name)?
                }
            });
        }
        let marker_name = push_name(&mut names, UNRESOLVED_MARKER.as_bytes())?;
        for table in &stubs {
            let mut bytes = Vec::with_capacity(table_size as usize);
            for id in 0..imports.len() {
                bytes.extend_from_slice(&stub_code((slots + 4 * id as u64) as u32));
            }
            for _ in 0..STUB_BYTES / 4 {
                bytes.extend_from_slice(&TRAP.to_be_bytes());
            }
            let shndx = writer.region(Region {
                name: STUB_SECTION,
                kind: SHT_PROGBITS,
                flags: SHF_ALLOC | SHF_EXECINSTR,
                address: table.address as u32,
                size: bytes.len() as u32,
                align: 16,
                bytes: &bytes,
                ..Region::default()
            })?;
            let stub = |name, id| Symbol {
                name,
                value: table.stub(id) as u32,
                size: STUB_BYTES as u32,
                info: 1 << 4 | STT_FUNC,
                other: 0,
                shndx,
            };
            added.extend(
                import_names
                    .iter()
                    .enumerate()
                    .map(|(id, &name)| stub(name, id)),
            );
            if report.unresolved_branches != 0 {
                added.push(stub(marker_name, marker));
            }
        }
        if !imports.is_empty() {
            writer.region(Region {
                name: ".got",
                kind: SHT_NOBITS,
                flags: SHF_ALLOC | SHF_WRITE,
                address: slots as u32,
                size: slots_size as u32,
                align: 4,
                ..Region::default()
            })?;
            for (id, import) in imports.iter().enumerate() {
                dynamic.add(&import_name(import), (slots + 4 * id as u64) as u32)?;
            }
        }
    }
    report.externs_omitted = imports.len().saturating_sub(MAX_LISTED_IMPORTS) as u64;
    for (id, import) in imports.iter().enumerate().take(MAX_LISTED_IMPORTS) {
        report.externs.push(ExternSymbol {
            name: text(&import_name(import)),
            kind: "code".to_owned(),
            stub: stubs.first().map_or(0, |table| table.stub(id)),
            slot: 0,
        });
    }

    // Exports with an address in the image. The name of another is not
    // looked for: rows are cheap to repeat, and names can be long.
    let mut bad_exports = Listed::default();
    let mut exports = 0u64;
    // (section of the table, address, offset of the name, section it is in).
    let mut exported: Vec<(usize, u32, usize, usize)> = Vec::new();
    for index in (0..count).filter(|&index| sections[index].kind == SHT_RPL_EXPORTS) {
        let (rows, declared) = export_rows(&data[index]);
        if declared as usize > rows.len() {
            damaged_tables.add(|| {
                format!(
                    "export section {index} declares {declared} entries and holds {}",
                    rows.len()
                )
            });
        }
        for (address, name_word) in rows {
            exports += 1;
            let name = (name_word & 0x7fff_ffff) as usize;
            // The top bit marks thread-local data, whose value is not an
            // address.
            let home = section_at(address).filter(|_| name_word >> 31 == 0);
            match home {
                Some(home) if data[index].get(name).is_some_and(|&byte| byte != 0) => {
                    ensure!(
                        exported.len() < MAX_EXPORTS,
                        "Wii U RPX/RPL has more than {MAX_EXPORTS} exports"
                    );
                    exported.push((index, address, name, home));
                }
                _ => bad_exports
                    .add(|| format!("{} at {address:#x}", shown(name_at(&data[index], name)))),
            }
        }
    }
    // Those that the symbol table does not have are added to it.
    let in_symtab: HashSet<(u32, &[u8])> = {
        let addresses: HashSet<u32> = exported.iter().map(|&(_, address, ..)| address).collect();
        symbols
            .iter()
            .filter(|symbol| addresses.contains(&symbol.value))
            .map(|symbol| {
                let name = name_at(strings, symbol.name as usize);
                copy_name(name)?;
                Ok((symbol.value, name))
            })
            .collect::<Result<_>>()?
    };
    for (index, address, name, home) in exported {
        let name = name_at(&data[index], name);
        copy_name(name)?;
        let shown_name = visible(name);
        let symbol = Symbol {
            name: 0,
            value: address,
            size: 0,
            info: 1 << 4
                | if sections[home].executable() {
                    STT_FUNC
                } else {
                    STT_OBJECT
                },
            other: 0,
            shndx: placed[home],
        };
        dynamic.push(&shown_name, symbol)?;
        if let Cow::Owned(name) = &shown_name {
            renamed.add(|| shown(name));
        }
        if !in_symtab.contains(&(address, name)) {
            added.push(Symbol {
                name: push_name(&mut names, &shown_name)?,
                ..symbol
            });
        }
    }
    if !dynamic.is_empty() {
        dynamic.write(&mut writer, &mut occupied, code_end)?;
    }

    // The file's own symbols, then the added ones; locals first.
    let mut outside = Listed::default();
    let mut kept: Vec<Symbol> = Vec::with_capacity(symbols.len() + added.len());
    for symbol in symbols.iter().skip(1) {
        let home = usize::from(symbol.shndx);
        if home >= count
            || placed[home] == 0
            || matches!(symbol.kind(), STT_SECTION | STT_FILE | STT_TLS)
        {
            continue;
        }
        // Its end is not looked for: many rows can share one long string.
        let rest = strings.get(symbol.name as usize..).unwrap_or_default();
        if rest.first().is_none_or(|&byte| byte == 0) {
            continue;
        }
        let row = report
            .sections
            .binary_search_by_key(&(home as u32), |row| row.object_index)
            .map(|found| &report.sections[found]);
        let start = u64::from(sections[home].address);
        let end = row.map_or(start, |row| start + row.size);
        if symbol.kind() == STT_FUNC && !(start..end).contains(&u64::from(symbol.value)) {
            outside.add(|| format!("{} at {:#x}", shown(name_at(rest, 0)), symbol.value));
            continue;
        }
        let mut symbol = *symbol;
        if rest.starts_with(RESERVED_SYMBOL_PREFIX) {
            let new = visible(name_at(rest, 0));
            renamed.add(|| shown(&new));
            copy_name(&new)?;
            symbol.name = push_name(&mut names, &new)?;
        }
        symbol.shndx = placed[home];
        kept.push(symbol);
    }
    kept.append(&mut added);
    kept.sort_by_key(|symbol| !symbol.local());
    let locals = kept.iter().take_while(|symbol| symbol.local()).count();
    let mut table = vec![0; 16];
    table.reserve(kept.len() * 16);
    for symbol in &kept {
        push_symbol(&mut table, *symbol);
    }
    let link = u32::from(writer.next_index()) + 1;
    writer.section(".symtab", SHT_SYMTAB, &table, link, locals as u32 + 1, 16)?;
    writer.section(".strtab", SHT_STRTAB, &names, 0, 0, 0)?;
    let lost_sites = sites.more;
    if !sites.is_empty() {
        writer.section(UNAPPLIED_SECTION, SHT_PROGBITS, &sites.encode(), 0, 0, 8)?;
    }

    // Most important first: a reader keeps the first eight.
    let mut warnings = vec![format!(
        "Wii U {} (Cafe OS) laid out by zword: {} of its {} sections are mapped at their link \
         addresses, {decompressed} sections were decompressed and {} relocations applied. The \
         image's bytes and file offsets are those of this derived image, not of the original file",
        match info.as_ref().ok().and_then(|info| info.is_rpx) {
            Some(true) => "RPX",
            Some(false) => "RPL",
            None => "RPX/RPL",
        },
        report.sections.len(),
        count - 1,
        report.relocations_applied,
    )];
    if report.relocations_unapplied != 0 {
        let reasons: Vec<String> = reasons
            .iter()
            .map(|(reason, count)| format!("{count}: {reason}"))
            .collect();
        warnings.push(format!(
            "{} relocations were not applied, and functions that hold or read their sites are \
             partial ({}); first: {}",
            report.relocations_unapplied,
            reasons.join("; "),
            report.unapplied_examples[..report.unapplied_examples.len().min(4)].join("; ")
        ));
    }
    if lost_sites {
        warnings.push(format!(
            "not every relocation that was not applied has a known site (a table is cut, a place \
             is in no section, or there are more than {MAX_UNAPPLIED_SITES}), so every function is \
             partial"
        ));
    }
    if weak_rows != 0 {
        warnings.push(format!(
            "{weak_rows} relocations name {} weak symbols that nothing defines and were applied \
             with address 0, as a linker does; the console's loader may bind them: {}",
            weak.count,
            weak.text()
        ));
    }
    if damaged.count != 0 {
        warnings.push(format!(
            "{} sections do not have the CRC-32 the file records for them, so their bytes may be \
             damaged or edited: {}",
            damaged.count,
            damaged.text()
        ));
    }
    if !imports.is_empty() {
        let mut modules: HashMap<u16, usize> = HashMap::new();
        for import in &imports {
            *modules.entry(import.section).or_default() += 1;
        }
        let mut modules: Vec<(u16, usize)> = modules.into_iter().collect();
        modules.sort_unstable();
        let mut listed = Listed::default();
        for (section, functions) in modules {
            let index = usize::from(section);
            listed.add(|| {
                let module = import_module(&data[index], section_name(index));
                format!("{} ({functions})", shown(module))
            });
        }
        warnings.push(format!(
            "{} imported functions are called through stubs zword synthesized in {STUB_SECTION} \
             at {}; they carry the import's name and their bytes are not in the file. Imported \
             from {} modules: {}",
            imports.len(),
            stubs
                .iter()
                .map(|table| format!("{:#x}", table.address))
                .collect::<Vec<_>>()
                .join(" and "),
            listed.count,
            listed.text()
        ));
    }
    if !data_imports.is_empty() {
        warnings.push(format!(
            "{} data import sections are mapped as zero-fill at the addresses the file gives \
             them: the values the console's loader binds there are unknown",
            data_imports.len()
        ));
    }
    let mut smaller = notes;
    if let Err(reason) = &info {
        smaller.push(format!("small data bases are unknown: {reason}"));
    }
    if damaged_tables.count != 0 {
        smaller.push(format!("damaged tables: {}", damaged_tables.text()));
    }
    if trailing.count != 0 {
        smaller.push(format!(
            "bytes after the end of a zlib stream were ignored in {}",
            trailing.text()
        ));
    }
    if bad_exports.count != 0 {
        smaller.push(format!(
            "{} of {exports} exports have no name or no address in the image (thread-local \
             exports among them): {}",
            bad_exports.count,
            bad_exports.text()
        ));
    }
    if outside.count != 0 {
        smaller.push(format!(
            "{} function symbols lie outside their section and were left out: {}",
            outside.count,
            outside.text()
        ));
    }
    if renamed.count != 0 {
        smaller.push(format!(
            "{} names that zword reserves were changed: {}",
            renamed.count,
            renamed.text()
        ));
    }
    if crcs.is_none() {
        smaller.push("the file has no checksum section: its contents were not checked".into());
    } else if unchecked != 0 {
        smaller.push(format!("{unchecked} sections have no recorded checksum"));
    }
    if skipped_sections.count != 0 {
        smaller.push(format!(
            "{} unmapped sections (such as debug information) were not read",
            skipped_sections.count
        ));
    }
    if !smaller.is_empty() {
        warnings.push(smaller.join(". "));
    }
    report.warnings = warnings;

    let image = writer.finish(header.entry, header.flags)?;
    let json = bounded_report_json(&report)?;
    Ok(ObjectLayout {
        bytes: append_trailer_of_version(image, &json, u32::from(LAYOUT_VERSION)),
        report,
    })
}

/// The name an import, export or symbol of the file gets in the image. The
/// ones that start like zword's own are not the file's to give.
fn visible(name: &[u8]) -> Cow<'_, [u8]> {
    if name.starts_with(RESERVED_SYMBOL_PREFIX) {
        Cow::Owned([b"__object".as_slice(), name].concat())
    } else {
        Cow::Borrowed(name)
    }
}

fn resolve(
    symbols: &[Symbol],
    sections: &[Section],
    import_of: &[u32],
    index: usize,
    addend: i64,
    branch: bool,
) -> Result<Target, &'static str> {
    let symbol = symbols.get(index).ok_or("symbol index is out of range")?;
    // The next import follows, not a part of this one.
    const PAST_IMPORT: &str = "an addend on an import leads to another one";
    if let Some(&number @ 1..) = import_of.get(index) {
        return if addend == 0 {
            Ok(Target::Function(number as usize - 1))
        } else {
            Err(PAST_IMPORT)
        };
    }
    if symbol.kind() == STT_TLS {
        return Err("symbol is thread-local");
    }
    match symbol.shndx {
        SHN_UNDEF if symbol.weak() && !branch => Ok(Target::Address(0)),
        SHN_UNDEF => Err("symbol is undefined"),
        SHN_ABS => Ok(Target::Address(i64::from(symbol.value))),
        SHN_LORESERVE.. => Err("symbol has a reserved section number"),
        shndx => {
            let section = sections
                .get(usize::from(shndx))
                .ok_or("symbol's section does not exist")?;
            if section.kind == SHT_RPL_IMPORTS {
                let offset = symbol.value.checked_sub(section.address);
                // A function import without a name has no stub.
                return if section.executable() || section.flags & SHF_ALLOC == 0 {
                    Err("import has no name or no address")
                } else if symbol.kind() != STT_SECTION
                    && addend != 0
                    && !(0..i64::from(symbol.size)).contains(&addend)
                {
                    Err(PAST_IMPORT)
                } else if offset.is_some_and(|offset| offset < section.size) {
                    Ok(Target::Address(i64::from(symbol.value)))
                } else {
                    Err("imported data lies outside its import section")
                };
            }
            if !section.mapped() {
                return Err("symbol's section is not mapped");
            }
            Ok(Target::Address(i64::from(symbol.value)))
        }
    }
}

/// The (address, name word) rows of an export section that it holds, and the
/// count it declares. A header of two words is followed by the rows; names
/// are offsets from the start of the section.
fn export_rows(contents: &[u8]) -> (impl ExactSizeIterator<Item = (u32, u32)> + use<'_>, u32) {
    let declared = u32_be(contents, 0).unwrap_or(0);
    let rows = contents.get(8..).unwrap_or(&[]);
    let held = (rows.len() / 8).min(declared as usize);
    let rows = rows[..held * 8]
        .chunks_exact(8)
        .map(|row| (u32_be(row, 0).unwrap_or(0), u32_be(row, 4).unwrap_or(0)));
    (rows, declared)
}

/// `lis r11,slot@ha; lwz r11,slot@l(r11); mtctr r11; bctr`.
fn stub_code(slot: u32) -> [u8; STUB_BYTES as usize] {
    let mut bytes = [0; STUB_BYTES as usize];
    let words = [
        0x3d60_0000 | (slot.wrapping_add(0x8000) >> 16),
        0x816b_0000 | (slot & 0xffff),
        0x7d69_03a6,
        0x4e80_0420,
    ];
    for (chunk, word) in bytes.chunks_exact_mut(4).zip(words) {
        chunk.copy_from_slice(&word.to_be_bytes());
    }
    bytes
}

/// Names of the tables written here, and the others by which a reader finds
/// the stubs and slots of a linked image.
fn is_reserved_section(name: &str) -> bool {
    name.starts_with(".zword.")
        || matches!(
            name,
            ".got"
                | ".dynsym"
                | ".dynstr"
                | ".rel.dyn"
                | ".rela.dyn"
                | ".plt"
                | ".plt.sec"
                | ".plt.got"
                | ".got.plt"
                | ".rel.plt"
                | ".rela.plt"
                | ".dynamic"
                | ".symtab"
                | ".strtab"
                | ".shstrtab"
        )
}

fn push_name(names: &mut Vec<u8>, name: &[u8]) -> Result<u32> {
    let offset = u32::try_from(names.len()).context("too many symbol names")?;
    names.extend_from_slice(name);
    names.push(0);
    Ok(offset)
}

fn push_symbol(table: &mut Vec<u8>, symbol: Symbol) {
    table.extend_from_slice(&symbol.name.to_be_bytes());
    table.extend_from_slice(&symbol.value.to_be_bytes());
    table.extend_from_slice(&symbol.size.to_be_bytes());
    table.extend_from_slice(&[symbol.info, symbol.other]);
    table.extend_from_slice(&symbol.shndx.to_be_bytes());
}

/// The dynamic tables: imports with their slots, and exports.
struct Dynamic {
    symbols: Vec<u8>,
    strings: Vec<u8>,
    relocations: Vec<u8>,
}

impl Dynamic {
    fn new() -> Self {
        Self {
            symbols: vec![0; 16],
            strings: vec![0],
            relocations: Vec::new(),
        }
    }

    fn is_empty(&self) -> bool {
        self.symbols.len() == 16
    }

    fn push(&mut self, name: &[u8], symbol: Symbol) -> Result<()> {
        let name = push_name(&mut self.strings, name)?;
        push_symbol(&mut self.symbols, Symbol { name, ..symbol });
        Ok(())
    }

    /// An imported function and the slot its stub reads.
    fn add(&mut self, name: &[u8], slot: u32) -> Result<()> {
        let index = (self.symbols.len() / 16) as u32;
        let symbol = Symbol {
            name: 0,
            value: 0,
            size: 0,
            info: 1 << 4 | STT_FUNC,
            other: 0,
            shndx: SHN_UNDEF,
        };
        self.push(name, symbol)?;
        // R_PPC_GLOB_DAT.
        for word in [slot, index << 8 | 20, 0] {
            self.relocations.extend_from_slice(&word.to_be_bytes());
        }
        Ok(())
    }

    fn write(self, writer: &mut Writer, occupied: &mut Occupied, near: u64) -> Result<()> {
        let strings = self.symbols.len();
        let relocations = (strings + self.strings.len()).next_multiple_of(4);
        let dynamic = relocations + self.relocations.len();
        let size = dynamic + 8 * 8;
        let address = occupied
            .above(near, size as u64)
            .or_else(|| occupied.above(PAGE, size as u64))
            .context("Wii U RPX/RPL leaves no address space for import tables")?;
        occupied.take(address, size as u64);
        let address = address as u32;
        let at = |offset: usize| address + offset as u32;
        let mut bytes = self.symbols;
        bytes.extend_from_slice(&self.strings);
        bytes.resize(relocations, 0);
        bytes.extend_from_slice(&self.relocations);
        // DT_SYMTAB, DT_STRTAB, DT_STRSZ, DT_SYMENT, DT_RELA, DT_RELASZ,
        // DT_RELAENT, DT_NULL.
        for (tag, value) in [
            (6, at(0)),
            (5, at(strings)),
            (10, self.strings.len() as u32),
            (11, 16),
            (7, at(relocations)),
            (8, self.relocations.len() as u32),
            (9, 12),
            (0, 0),
        ] {
            bytes.extend_from_slice(&u32::to_be_bytes(tag));
            bytes.extend_from_slice(&value.to_be_bytes());
        }
        let offset = writer.load(address, size as u32, &bytes, PF_R)?;
        let symbols_index = u32::from(writer.next_index());
        for (name, kind, start, end, link, info, entry) in [
            (".dynsym", SHT_DYNSYM, 0, strings, symbols_index + 1, 1, 16),
            (
                ".dynstr",
                SHT_STRTAB,
                strings,
                strings + self.strings.len(),
                0,
                0,
                0,
            ),
            (
                ".rela.dyn",
                SHT_RELA,
                relocations,
                dynamic,
                symbols_index,
                0,
                12,
            ),
            (
                ".dynamic",
                SHT_DYNAMIC,
                dynamic,
                size,
                symbols_index + 1,
                0,
                8,
            ),
        ] {
            writer.header(
                name,
                [
                    kind,
                    SHF_ALLOC,
                    at(start),
                    offset + start as u32,
                    (end - start) as u32,
                    link,
                    info,
                    if kind == SHT_STRTAB { 1 } else { 4 },
                    entry,
                ],
            )?;
        }
        writer.programs.push([
            2,
            offset + dynamic as u32,
            at(dynamic),
            at(dynamic),
            (size - dynamic) as u32,
            (size - dynamic) as u32,
            PF_R,
            4,
        ]);
        Ok(())
    }
}

#[derive(Default)]
struct Region<'a> {
    name: &'a str,
    kind: u32,
    flags: u32,
    address: u32,
    size: u32,
    align: u32,
    bytes: &'a [u8],
}

/// Writes a big-endian ELF32 image.
struct Writer {
    bytes: Vec<u8>,
    names: Vec<u8>,
    sections: Vec<[u32; 10]>,
    programs: Vec<[u32; 8]>,
}

impl Writer {
    fn new() -> Self {
        Self {
            bytes: vec![0; HEADER_BYTES],
            names: vec![0],
            sections: vec![[0; 10]],
            programs: Vec::new(),
        }
    }

    fn next_index(&self) -> u16 {
        self.sections.len() as u16
    }

    fn append(&mut self, bytes: &[u8], align: usize) -> Result<u32> {
        let offset = self.bytes.len().next_multiple_of(align);
        ensure!(
            offset + bytes.len() < u32::MAX as usize,
            "laid-out Wii U image exceeds 4 GiB"
        );
        self.bytes.resize(offset, 0);
        self.bytes.extend_from_slice(bytes);
        Ok(offset as u32)
    }

    /// Append a section header: `fields` are those after the name.
    fn header(&mut self, name: &str, fields: [u32; 9]) -> Result<u16> {
        let index = self.next_index();
        let mut row = [0; 10];
        row[0] = push_name(&mut self.names, name.as_bytes())?;
        row[1..].copy_from_slice(&fields);
        self.sections.push(row);
        Ok(index)
    }

    fn load(&mut self, address: u32, size: u32, bytes: &[u8], flags: u32) -> Result<u32> {
        let offset = self.append(bytes, 16)?;
        self.programs.push([
            1,
            offset,
            address,
            address,
            bytes.len() as u32,
            size,
            flags,
            4,
        ]);
        Ok(offset)
    }

    /// A mapped section with its own `PT_LOAD`.
    fn region(&mut self, region: Region<'_>) -> Result<u16> {
        let mut flags = PF_R;
        if region.flags & SHF_WRITE != 0 {
            flags |= PF_W;
        }
        if region.flags & SHF_EXECINSTR != 0 {
            flags |= PF_X;
        }
        let offset = self.load(region.address, region.size, region.bytes, flags)?;
        self.header(
            region.name,
            [
                region.kind,
                region.flags,
                region.address,
                offset,
                region.size,
                0,
                0,
                region.align,
                0,
            ],
        )
    }

    /// An unmapped section.
    fn section(
        &mut self,
        name: &str,
        kind: u32,
        bytes: &[u8],
        link: u32,
        info: u32,
        entry_size: u32,
    ) -> Result<u16> {
        let offset = self.append(bytes, 4)?;
        self.header(
            name,
            [
                kind,
                0,
                0,
                offset,
                bytes.len() as u32,
                link,
                info,
                if kind == SHT_STRTAB { 1 } else { 4 },
                entry_size,
            ],
        )
    }

    fn finish(mut self, entry: u32, flags: u32) -> Result<Vec<u8>> {
        ensure!(self.programs.len() <= 4096, "too many mapped sections");
        let names_index = self.next_index();
        let mut names = std::mem::take(&mut self.names);
        let own = push_name(&mut names, b".shstrtab")?;
        let offset = self.append(&names, 1)?;
        self.sections.push([
            own,
            SHT_STRTAB,
            0,
            0,
            offset,
            names.len() as u32,
            0,
            0,
            1,
            0,
        ]);
        let words =
            |rows: Vec<u32>| -> Vec<u8> { rows.into_iter().flat_map(u32::to_be_bytes).collect() };
        self.programs.sort_by_key(|row| (row[0] != 1, row[2]));
        let sections = words(self.sections.iter().flatten().copied().collect());
        let programs = words(self.programs.iter().flatten().copied().collect());
        let section_offset = self.append(&sections, 4)?;
        let program_offset = self.append(&programs, 4)?;
        let (section_count, program_count) = (self.sections.len(), self.programs.len());
        let header = &mut self.bytes[..HEADER_BYTES];
        header[..7].copy_from_slice(b"\x7fELF\x01\x02\x01");
        header[7..9].copy_from_slice(&CAFE_ABI);
        header[9..15].copy_from_slice(LAYOUT_MARK);
        header[15] = LAYOUT_VERSION;
        let mut half = |at: usize, value: u16| {
            header[at..at + 2].copy_from_slice(&value.to_be_bytes());
        };
        half(16, ET_EXEC);
        half(18, EM_PPC);
        half(40, HEADER_BYTES as u16);
        half(42, 32);
        half(44, program_count as u16);
        half(46, SECTION_HEADER_BYTES as u16);
        half(48, section_count as u16);
        half(50, names_index);
        for (at, value) in [
            (20, 1),
            (24, entry),
            (28, program_offset),
            (32, section_offset),
            (36, flags),
        ] {
            header[at..at + 4].copy_from_slice(&u32::to_be_bytes(value));
        }
        Ok(self.bytes)
    }
}

/// What the reader of a laid-out image needs from its layout.
#[derive(Debug, Default)]
pub(crate) struct LaidOut {
    /// (address, relocation type) of the sites not applied, by address.
    pub sites: Vec<(u32, u32)>,
    /// Some sites are not listed, or the list cannot be read.
    pub unlisted: bool,
    /// Some listed site lies outside executable sections.
    pub data_sites: bool,
    /// Address ranges of the synthesized import stubs.
    pub stubs: Vec<std::ops::Range<u64>>,
}

impl LaidOut {
    /// The first site of which `start..end` holds a byte.
    pub(crate) fn site_in(&self, start: u64, end: u64) -> Option<(u64, u32)> {
        let first = self
            .sites
            .partition_point(|&(address, _)| u64::from(address) + 3 < start);
        self.sites[first..]
            .iter()
            .map(|&(address, kind)| (u64::from(address), kind))
            .take_while(|&(address, _)| address < end)
            .find(|&(address, kind)| {
                address + if matches!(kind, 3..=6 | 25) { 2 } else { 4 } > start
            })
    }
}

/// Read back the unapplied sites and stub ranges of a laid-out image. The
/// file may not be one zword wrote: anything out of shape counts as sites
/// that are not listed, which makes every function partial.
pub(crate) fn read_laid_out(source: &mut (impl Read + Seek), length: u64) -> LaidOut {
    read_laid_out_sections(source, length).unwrap_or(LaidOut {
        unlisted: true,
        ..LaidOut::default()
    })
}

fn read_laid_out_sections(source: &mut (impl Read + Seek), length: u64) -> Result<LaidOut> {
    let mut header = [0; HEADER_BYTES];
    source.seek(SeekFrom::Start(0))?;
    source.read_exact(&mut header)?;
    let table = u64::from(u32_be(&header, 32).unwrap_or(0));
    let count = usize::from(u16_be(&header, 48).unwrap_or(0));
    let names_index = usize::from(u16_be(&header, 50).unwrap_or(0));
    let mut read = |offset: u64, size: u64| -> Result<Vec<u8>> {
        ensure!(offset + size <= length, "section outside the file");
        let mut bytes = vec![0; size as usize];
        source.seek(SeekFrom::Start(offset))?;
        source.read_exact(&mut bytes)?;
        Ok(bytes)
    };
    let rows = read(table, (count * SECTION_HEADER_BYTES) as u64)?;
    let row = |index: usize| &rows[index * SECTION_HEADER_BYTES..];
    let word = |index: usize, at: usize| u64::from(u32_be(row(index), at).unwrap_or(0));
    ensure!(names_index < count, "no section names");
    let names_size = word(names_index, 20);
    ensure!(names_size <= 32 << 20, "section names are too large");
    let names = read(word(names_index, 16), names_size)?;
    let mut found = LaidOut::default();
    let mut lists = 0;
    let mut code = Vec::new();
    for index in 0..count {
        let name = name_at(&names, word(index, 0) as usize);
        if word(index, 8) & u64::from(SHF_EXECINSTR) != 0 {
            code.push(word(index, 12)..word(index, 12) + word(index, 20));
        }
        if name == STUB_SECTION.as_bytes() {
            let start = word(index, 12);
            found.stubs.push(start..start + word(index, 20));
        } else if name == UNAPPLIED_SECTION.as_bytes() {
            lists += 1;
            let size = word(index, 20);
            ensure!(
                lists == 1 && size % 8 == 0 && size <= 8 * (MAX_UNAPPLIED_SITES as u64 + 1),
                "the list of unapplied relocations is not as a layout writes it"
            );
            for row in read(word(index, 16), size)?.chunks_exact(8) {
                let site = (
                    u32_be(row, 0).unwrap_or(u32::MAX),
                    u32_be(row, 4).unwrap_or(0),
                );
                if site.0 == u32::MAX {
                    found.unlisted = true;
                } else {
                    found.sites.push(site);
                }
            }
        }
    }
    if !found.sites.is_sorted() {
        bail!("the list of unapplied relocations is not in order");
    }
    // Sites are in address order, so each code range covers one run of them.
    let in_code: usize = code
        .iter()
        .map(|range| {
            let below = |end| {
                found
                    .sites
                    .partition_point(|&(address, _)| u64::from(address) < end)
            };
            below(range.end) - below(range.start)
        })
        .sum();
    found.data_sites = in_code < found.sites.len();
    Ok(found)
}

#[cfg(test)]
#[path = "wiiu_rpx_tests.rs"]
mod tests;
