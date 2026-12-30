//! Decoding of 16-bit NE (New Executable) format binaries.
//!
//! NE is the 16-bit executable format used by Windows 3.x and OS/2 1.x.
//! It uses a segmented memory model and 16-bit x86 instructions. The
//! layout here follows the documented NE header: a 64-byte header whose
//! table offsets count from the header itself, an 8-byte-per-segment
//! segment table, and a CS:IP entry whose high word is a segment number
//! from 1. A resource-only module such as a Windows `.fon` font declares
//! no segments: it is accepted with an empty segment table, no entry and
//! its resource table, and native analysis reports it as resource-only.
//!
//! zword analyses NE code with a linearized address space: a segment's
//! offset `o` in segment number `n` is the address `(n << 16) | o`. Each
//! segment then occupies its own 64 KiB window, so 16-bit near branches
//! and the traversal's instruction addresses stay inside the segment the
//! image declared them in.

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

/// The image format name of an NE module.
pub const FORMAT: &str = "ne";
/// The architecture name of NE code: 16-bit x86 over the segment-linearized
/// address space. It is not `i386`, so no 32-bit rule applies to it.
pub const ARCHITECTURE: &str = "x86_16";
/// The explicit state the native analyses report for a zero-segment NE
/// module (such as a `.fon` font): it has no code segments to decode.
pub const RESOURCE_ONLY_MESSAGE: &str = "resource-only NE module (such as a .fon font): it declares \
     no segments, so there is no code to analyse. Inspect its header and resource table with CLI \
     inspect or MCP inspect_artifact";
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// The largest file prefix an NE metadata pass reads. The relocation pass
/// uses the same bound; all name and resource table offsets are bounded by
/// this before any table is read.
const MAX_METADATA_FILE_BYTES: u64 = 64 << 20;
/// The number of bytes an NE header occupies.
const NE_HEADER_BYTES: u64 = 0x40;
/// Bytes one name-table scan may cover; a table past this is reported partial.
const MAX_NAME_TABLE_BYTES: usize = 1 << 20;
/// Bytes the resource-table scan may cover; a table past this is reported
/// partial. Type rows are 8 bytes; each resource name row is 12 bytes.
const MAX_RESOURCE_TABLE_BYTES: usize = 1 << 20;
/// Resource group rows read for an inspection page.
const MAX_RESOURCE_GROUPS: usize = 4096;
/// One resource name row on disk: offset, length, flags, id, then the
/// reserved handle and usage words.
const RESOURCE_NAMEINFO_BYTES: usize = 12;
/// Export rows kept in an inspection page. The full rows are still used by
/// the function index.
const INSPECT_EXPORT_ROWS: usize = 64;
/// Import rows kept in an inspection page.
const INSPECT_IMPORT_ROWS: usize = 64;

/// One exported entry point from the NE entry table. An ordinal whose entry
/// is a constant, or whose segment is not declared, has no address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct NeExport {
    pub ordinal: u16,
    pub address: Option<u64>,
    pub name: Option<String>,
    pub name_source: Option<&'static str>,
}

/// One import discovered through an NE far-pointer relocation record. The
/// `patch_address` is where the 16:16 pointer is stored in this module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct NeImport {
    pub patch_address: u64,
    pub library: String,
    pub name: Option<String>,
    pub ordinal: Option<u16>,
}

/// A bounded summary of the NE resource table.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct NeResourceTable {
    pub header_relative_offset: u16,
    pub file_offset: u64,
    pub alignment_shift: u16,
    pub groups: usize,
    pub resources: u64,
    pub status: &'static str,
}

/// Everything NE-specific that can be read from the file, including all
/// export rows used to build a function index.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct NeMetadata {
    pub status: &'static str,
    pub module_name: Option<String>,
    pub library: bool,
    pub entry_table_offset: u16,
    pub entry_table_size: u16,
    pub export_count: usize,
    pub exports: Vec<NeExport>,
    pub imports: Vec<NeImport>,
    pub fixup_counts: NeFixupCounts,
    pub resource_table: Option<NeResourceTable>,
    pub warnings: Vec<String>,
}

/// The bounded NE view included in `inspect` and MCP `inspect_artifact`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct NeInspection {
    pub status: &'static str,
    pub module_name: Option<String>,
    pub library: bool,
    pub entry_table_offset: u16,
    pub entry_table_size: u16,
    pub export_count: usize,
    pub exports: Vec<NeExport>,
    pub imports: Vec<NeImport>,
    pub import_count: usize,
    pub fixup_counts: NeFixupCounts,
    pub resource_table: Option<NeResourceTable>,
    pub warnings: Vec<String>,
}

/// How many patched places of each NE relocation form were named.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub struct NeFixupCounts {
    pub far_pointer: usize,
    pub selector: usize,
    pub offset: usize,
    pub low_byte: usize,
    pub wide: usize,
    pub os_fixup: usize,
    pub other: usize,
}

impl NeInspection {
    pub(crate) fn unreadable(error: String) -> Self {
        Self {
            status: "partial",
            module_name: None,
            library: false,
            entry_table_offset: 0,
            entry_table_size: 0,
            export_count: 0,
            exports: Vec::new(),
            imports: Vec::new(),
            import_count: 0,
            fixup_counts: NeFixupCounts::default(),
            resource_table: None,
            warnings: vec![error],
        }
    }
}

/// The NE header, with the field offsets of the documented format.
#[derive(Debug, Clone)]
pub struct NeHeader {
    /// Signature: must be `NE`.
    pub signature: [u8; 2],
    /// Linker version major.
    pub linker_major: u8,
    /// Linker version minor.
    pub linker_minor: u8,
    /// Offset of the entry table from the start of the NE header.
    pub entry_table_offset: u16,
    /// Size of the entry table in bytes.
    pub entry_table_size: u16,
    /// Module flags.
    pub module_flags: u16,
    /// The automatic data segment's number, from 1, or 0.
    pub automatic_data_segment: u16,
    /// Initial size of the local heap, in bytes.
    pub initial_local_heap_size: u16,
    /// Initial size of the stack, in bytes.
    pub initial_stack_size: u16,
    /// The entry point: the segment number in the high word, the offset
    /// in the low word.
    pub entry_point: u32,
    /// The initial stack: the segment number in the high word, SP in the
    /// low word.
    pub initial_ss_sp: u32,
    /// Entries in the segment table.
    pub segment_count: u16,
    /// Entries in the module reference table.
    pub module_reference_count: u16,
    /// Offset of the segment table from the start of the NE header.
    pub segment_table_offset: u16,
    /// Offset of the resource table from the start of the NE header.
    pub resource_table_offset: u16,
    /// Offset of the resident name table from the start of the NE header.
    pub resident_name_table_offset: u16,
    /// Offset of the module reference table from the start of the NE
    /// header. Each of its `module_reference_count` words is the offset of
    /// a module's name in the imported names table.
    pub module_reference_table_offset: u16,
    /// Offset of the imported names table from the start of the NE header.
    /// It holds length-prefixed strings: the module names and the names of
    /// functions imported by name.
    pub imported_names_table_offset: u16,
    /// File offset of the non-resident name table. Unlike the other table
    /// offsets, this one counts from the start of the file. It pairs
    /// export ordinals with length-prefixed names.
    pub nonresident_name_table_offset: u32,
    /// Alignment shift for segment offsets; 0 means 9. A segment at
    /// sector n is at file offset n * 2^shift.
    pub alignment_shift: u16,
    /// The target system: 0 unknown, 1 OS/2, 2 Windows, and so on.
    pub target_os: u8,
    /// The Windows version the program was built for.
    pub expected_windows_version: u16,
}

/// One entry of the NE segment table.
#[derive(Debug, Clone)]
pub struct NeSegment {
    /// The segment's number, from 1.
    pub number: u16,
    /// Where the segment's data starts, in units of 2^alignment_shift
    /// bytes; 0 means it has no data in the file.
    pub sector: u16,
    /// The number of bytes of data in the file; 0 means 65,536 when the
    /// sector is not 0.
    pub length: u16,
    /// The segment's flags (Wine's `NE_SEGFLAGS_*`).
    pub flags: u16,
    /// The size of the segment in memory; 0 means 65,536.
    pub memory_size: u16,
}

impl NeSegment {
    /// Whether the segment holds code rather than data (the type bits of
    /// the flags).
    pub fn is_code(&self) -> bool {
        self.flags & 0x0007 == 0
    }
    /// Whether relocation records follow the segment's data.
    pub fn has_relocations(&self) -> bool {
        self.flags & 0x0100 != 0
    }
    /// The file offset of the segment's data. An alignment shift of 0 means
    /// 9 (512-byte sectors).
    pub fn file_offset(&self, alignment_shift: u16) -> u64 {
        let shift = if alignment_shift == 0 {
            9
        } else {
            alignment_shift
        };
        u64::from(self.sector) << u32::from(shift.min(24))
    }
    /// The bytes of the segment stored in the file.
    pub fn file_size(&self) -> u64 {
        if self.sector == 0 {
            0
        } else if self.length == 0 {
            0x10000
        } else {
            u64::from(self.length)
        }
    }
    /// The segment's size in memory: its minimum allocation (0 means
    /// 65,536), and never less than the bytes the file stores for it.
    pub fn memory_extent(&self) -> u64 {
        let declared = if self.memory_size == 0 {
            0x10000
        } else {
            u64::from(self.memory_size)
        };
        declared.max(self.file_size())
    }
    /// The linearized base address of the segment.
    pub fn address(&self) -> u64 {
        (u64::from(self.number)) << 16
    }
}

/// A parsed NE module: its header, its segment table and the linearized
/// address of its entry point.
#[derive(Debug, Clone)]
pub struct NeModule {
    /// The NE header.
    pub header: NeHeader,
    /// The segment table, numbered from 1. Empty for a resource-only module
    /// (such as a `.fon` font), whose header declares no segments.
    pub segments: Vec<NeSegment>,
    /// The file offset of the NE header.
    pub ne_offset: u64,
    /// The file size.
    pub file_size: u64,
    /// The linearized entry point: `(segment << 16) | offset`, as the header
    /// declares it. See [`NeModule::entry_address`] for the checked form.
    pub entry: u64,
}

impl NeModule {
    /// The segment a linearized address falls in, when the address is
    /// inside that segment's 64 KiB window and its size in memory.
    pub fn segment_at(&self, address: u64) -> Option<&NeSegment> {
        let number = address >> 16;
        let segment = self
            .segments
            .get(usize::try_from(number).ok()?.checked_sub(1)?)?;
        (address & 0xffff < segment.memory_extent()).then_some(segment)
    }

    /// The entry point, when the header names one inside a declared segment.
    /// A library without an initialization routine declares `CS:IP` 0, and
    /// a damaged header can name a segment the table does not have; both
    /// have no entry.
    pub fn entry_address(&self) -> Option<u64> {
        self.segment_at(self.entry).map(|_| self.entry)
    }
}

/// Read the 64-byte NE header at `offset` and the segment table it names.
pub fn parse_ne<R: Read + Seek>(source: &mut R, offset: u64) -> Result<NeModule> {
    let file_size = source.seek(SeekFrom::End(0))?;
    source.seek(SeekFrom::Start(offset))?;
    let mut header = [0u8; 0x40];
    source
        .read_exact(&mut header)
        .context("reading the NE header")?;
    ensure!(header[..2] == *b"NE", "invalid NE signature");
    let word = |at: usize| u16::from_le_bytes([header[at], header[at + 1]]);
    let dword = |at: usize| {
        u32::from_le_bytes([header[at], header[at + 1], header[at + 2], header[at + 3]])
    };
    let parsed = NeHeader {
        signature: [header[0], header[1]],
        linker_major: header[2],
        linker_minor: header[3],
        entry_table_offset: word(0x04),
        entry_table_size: word(0x06),
        module_flags: word(0x0c),
        automatic_data_segment: word(0x0e),
        initial_local_heap_size: word(0x10),
        initial_stack_size: word(0x12),
        entry_point: dword(0x14),
        initial_ss_sp: dword(0x18),
        segment_count: word(0x1c),
        module_reference_count: word(0x1e),
        segment_table_offset: word(0x22),
        resource_table_offset: word(0x24),
        resident_name_table_offset: word(0x26),
        module_reference_table_offset: word(0x28),
        imported_names_table_offset: word(0x2a),
        nonresident_name_table_offset: dword(0x2c),
        alignment_shift: word(0x32),
        target_os: header[0x36],
        expected_windows_version: word(0x3e),
    };
    let shift = if parsed.alignment_shift == 0 {
        9
    } else {
        parsed.alignment_shift
    };
    ensure!(shift <= 24, "NE alignment shift {shift} is too large");
    let count = usize::from(parsed.segment_count);
    let mut segments = Vec::with_capacity(count);
    // A zero-segment module (a Windows .fon font, for one) has no segment
    // table to read; its header tables and resource table are still valid.
    if count > 0 {
        let table_at = offset
            .checked_add(u64::from(parsed.segment_table_offset))
            .context("the segment table offset overflows the file")?;
        ensure!(
            table_at
                .checked_add(count as u64 * 8)
                .is_some_and(|end| end <= file_size),
            "the segment table does not fit in the file"
        );
        source
            .seek(SeekFrom::Start(table_at))
            .context("seeking to the NE segment table")?;
        for number in 1..=count as u16 {
            let mut entry = [0u8; 8];
            source.read_exact(&mut entry)?;
            let segment = NeSegment {
                number,
                sector: u16::from_le_bytes([entry[0], entry[1]]),
                length: u16::from_le_bytes([entry[2], entry[3]]),
                flags: u16::from_le_bytes([entry[4], entry[5]]),
                memory_size: u16::from_le_bytes([entry[6], entry[7]]),
            };
            let end = segment
                .file_offset(shift)
                .checked_add(segment.file_size())
                .context("the NE segment offset overflows the file")?;
            ensure!(
                end <= file_size,
                "NE segment {number} extends past the file"
            );
            segments.push(segment);
        }
    }
    let entry =
        (u64::from(parsed.entry_point >> 16) << 16) | u64::from(parsed.entry_point & 0xffff);
    Ok(NeModule {
        header: parsed,
        segments,
        ne_offset: offset,
        file_size,
        entry,
    })
}

/// The file offset of the NE header of an MZ-lead image, when the image
/// is an NE executable: the DOS header's `e_lfanew` names a 64-byte
/// header that starts with `NE` and whose segment table fits in the file.
pub fn probe(source: &mut (impl Read + Seek)) -> Result<Option<u64>> {
    let length = source.seek(SeekFrom::End(0))?;
    source.seek(SeekFrom::Start(0))?;
    if length < 0x40 {
        return Ok(None);
    }
    let mut dos = [0u8; 0x40];
    source.read_exact(&mut dos)?;
    if &dos[..2] != b"MZ" {
        return Ok(None);
    }
    let lfanew = u32::from_le_bytes([dos[0x3c], dos[0x3d], dos[0x3e], dos[0x3f]]);
    if u64::from(lfanew) + 2 > length || lfanew < 0x40 {
        return Ok(None);
    }
    let mut signature = [0u8; 2];
    source.seek(SeekFrom::Start(u64::from(lfanew)))?;
    source.read_exact(&mut signature)?;
    if &signature != b"NE" {
        return Ok(None);
    }
    // The header alone is not enough: the segment table it names must fit.
    Ok(parse_ne(source, u64::from(lfanew))
        .is_ok()
        .then_some(u64::from(lfanew)))
}

/// Information extracted from an NE executable.
#[derive(Debug, Clone)]
pub struct NeImageInfo {
    /// The parsed NE header.
    pub header: NeHeader,
    /// The segment table.
    pub segments: Vec<NeSegment>,
    /// The offset where the NE header starts in the file.
    pub ne_offset: u64,
    /// File size.
    pub file_size: u64,
    /// The linearized entry point.
    pub entry: u64,
}

/// Parse an NE file and extract its header information.
pub fn parse_ne_file(path: &std::path::Path) -> Result<NeImageInfo> {
    let mut file = std::fs::File::open(path).context("failed to open NE file")?;
    let offset =
        probe(&mut file)?.with_context(|| format!("{} is not an NE executable", path.display()))?;
    let module = parse_ne(&mut file, offset)?;
    Ok(NeImageInfo {
        header: module.header,
        segments: module.segments,
        ne_offset: module.ne_offset,
        file_size: module.file_size,
        entry: module.entry,
    })
}

/// Decode 16-bit x86 instructions at the entry point of an NE file.
pub fn decode_ne_entry_point(
    path: &std::path::Path,
    instruction_count: usize,
) -> Result<Vec<String>> {
    use iced_x86::{Decoder, DecoderOptions, Formatter, MasmFormatter};
    use std::fs;

    let module = {
        let mut file = std::fs::File::open(path).context("failed to open NE file")?;
        let offset = probe(&mut file)?
            .with_context(|| format!("{} is not an NE executable", path.display()))?;
        parse_ne(&mut file, offset)?
    };
    let file_data = fs::read(path)?;

    let Some(entry_segment) = module.segment_at(module.entry) else {
        bail!(
            "the entry segment {} is not in the segment table",
            module.entry >> 16
        );
    };
    let delta = module.entry & 0xffff;
    // Decode only the bytes the file stores for the entry segment.
    let start = entry_segment
        .file_offset(module.header.alignment_shift)
        .saturating_add(delta);
    let end = entry_segment
        .file_offset(module.header.alignment_shift)
        .saturating_add(entry_segment.file_size());
    let bytes = usize::try_from(start)
        .ok()
        .zip(usize::try_from(end).ok())
        .and_then(|(start, end)| file_data.get(start..end.min(file_data.len())))
        .filter(|bytes| !bytes.is_empty());
    let Some(bytes) = bytes else {
        return Ok(vec![format!(
            "entry point 0x{:X} has no bytes in the file",
            module.entry
        )]);
    };
    let mut decoder = Decoder::with_ip(16, bytes, module.entry, DecoderOptions::NONE);
    let mut formatter = MasmFormatter::new();
    let mut instructions = Vec::new();
    let mut instruction = iced_x86::Instruction::default();
    for _ in 0..instruction_count {
        if !decoder.can_decode() {
            break;
        }
        decoder.decode_out(&mut instruction);
        if instruction.is_invalid() {
            instructions.push(format!(
                "<invalid instruction at 0x{:08X}>",
                instruction.ip()
            ));
            break;
        }
        let mut output = String::new();
        formatter.format(&instruction, &mut output);
        instructions.push(format!("0x{:08X}: {}", instruction.ip(), output));
    }
    Ok(instructions)
}
/// What an NE relocation record patches a far pointer to: a place inside
/// this module (linearized), or an import from another module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeRelocation {
    /// An internal reference: the linearized address of the target.
    Internal { address: u64 },
    /// An import from another module: the module's name, and either the
    /// imported function's name or its ordinal.
    Import {
        library: String,
        name: Option<String>,
        ordinal: Option<u16>,
    },
}

/// The most relocation records read across all segments. Segments may share
/// their data in a damaged file, so the per-segment 16-bit count alone does
/// not bound the work; a module past this is refused, not read in part.
const MAX_RELOCATION_RECORDS: usize = 1 << 20;
/// The most places the chains of those records may patch.
const MAX_RELOCATION_PLACES: usize = 1 << 22;
/// The most bytes of the file the relocation pass reads. The tables it needs
/// lie within the NE header's 16-bit offsets and after each code segment.
pub const MAX_RELOCATION_FILE_BYTES: u64 = 64 << 20;
/// An entry table numbers at most this many ordinals (they are 16-bit).
const MAX_ENTRY_ORDINALS: usize = 0xffff;
/// The source type of a record that patches a 16:16 far pointer. Selector
/// (2), offset (5), low-byte (0) and 32-bit forms patch something else and
/// are named by the fixup pass instead.
const SOURCE_FAR_POINTER: u8 = 3;

/// What an NE relocation record patches in the image (byte 0 & 0x7f).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NeFixupSource {
    /// `Offset8` (0): the low byte of a target.
    LowByte,
    /// `Selector16` (2): a 16-bit segment selector (or real-mode paragraph).
    Selector16,
    /// `Pointer32` (3): a 16:16 far pointer (16-bit segment + 16-bit offset).
    FarPointer32,
    /// `Offset16` (5): a 16-bit offset within a segment.
    Offset16,
    /// `Pointer48` (11): a 16:32 far pointer.
    FarPointer48,
    /// `Offset32` (13): a 32-bit offset within a segment.
    Offset32,
    /// Any other source type, kept as a bounded observation.
    Other(u8),
}

impl NeFixupSource {
    fn from_byte(byte: u8) -> Self {
        match byte {
            0 => Self::LowByte,
            2 => Self::Selector16,
            3 => Self::FarPointer32,
            5 => Self::Offset16,
            11 => Self::FarPointer48,
            13 => Self::Offset32,
            other => Self::Other(other),
        }
    }

    /// Width in bytes of the field this source patches.
    pub(crate) fn width(self) -> u8 {
        match self {
            Self::LowByte => 1,
            Self::Selector16 | Self::Offset16 => 2,
            Self::FarPointer32 | Self::Offset32 => 4,
            Self::FarPointer48 => 6,
            Self::Other(_) => 1,
        }
    }
}

/// What an NE relocation record refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NeFixupTarget {
    /// An internal linearized address (`segment << 16 | offset`).
    Internal { address: u64 },
    /// A 16-bit selector naming an internal segment.
    Segment { segment: u8 },
    /// An import from another module: its library and name or ordinal.
    Import {
        library: String,
        name: Option<String>,
        ordinal: Option<u16>,
    },
    /// A 16-bit selector naming an imported module.
    ModuleSelector { library: String },
    /// An 80x87 emulation fixup sequence, identified by its reference word.
    OsFixup { reference: u16 },
    /// A target this pass does not name.
    Other,
}

/// One relocated place of a non-far-pointer NE relocation record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeFixup {
    pub source: NeFixupSource,
    pub target: NeFixupTarget,
    /// Width in bytes of the patched field.
    pub size: u8,
}

/// The end of the part of the file the relocation pass reads: the name and
/// entry tables (16-bit offsets from the NE header, plus one length-prefixed
/// string) and, after each segment with relocations — code or data — the
/// record count and at most 65,535 records.
fn relocation_bytes_needed(module: &NeModule) -> u64 {
    let mut end = module.ne_offset.saturating_add(0x2_0200);
    for segment in &module.segments {
        if !segment.has_relocations() || segment.sector == 0 {
            continue;
        }
        let records_end = segment
            .file_offset(module.header.alignment_shift)
            .saturating_add(segment.file_size())
            .saturating_add(2 + 8 * 0xffff);
        end = end.max(records_end);
    }
    end
}

/// Read the relocation records of every segment of an NE module — code and
/// data — and resolve them, keyed by the linearized address of each patched
/// far pointer. A record patches a chain of places that share its target; the
/// first place is the record's offset and each patched place holds the next
/// one until 0xFFFF, so the chain is followed here.
pub fn read_ne_relocations(
    source: &mut (impl Read + Seek),
    module: &NeModule,
) -> Result<BTreeMap<u64, NeRelocation>> {
    let length = source.seek(SeekFrom::End(0))?;
    let needed = relocation_bytes_needed(module).min(length);
    ensure!(
        needed <= MAX_RELOCATION_FILE_BYTES,
        "the NE relocation tables extend {needed} bytes into the file, past the {MAX_RELOCATION_FILE_BYTES}-byte read bound"
    );
    source.seek(SeekFrom::Start(0))?;
    let mut file = vec![0u8; usize::try_from(needed).context("file too large")?];
    source.read_exact(&mut file)?;
    read_ne_relocations_from_bytes(&file, module)
}

/// [`read_ne_relocations`] over bytes already read from the file.
pub fn read_ne_relocations_from_bytes(
    file: &[u8],
    module: &NeModule,
) -> Result<BTreeMap<u64, NeRelocation>> {
    let header = &module.header;
    let ne = usize::try_from(module.ne_offset).context("NE offset too large")?;
    let entry_points = entry_table_points(file, ne, header);
    let module_names = module_reference_names(file, ne, header);

    let mut map = BTreeMap::new();
    let mut records = 0_usize;
    for segment in &module.segments {
        if !segment.has_relocations() || segment.sector == 0 {
            continue;
        }
        let Ok(data_at) = usize::try_from(segment.file_offset(header.alignment_shift)) else {
            continue;
        };
        let data_len = segment.file_size() as usize;
        let Some(count_at) = data_at.checked_add(data_len) else {
            continue;
        };
        // A 16-bit count of relocation records follows the segment data.
        let Some(count) = read_u16_at(file, count_at) else {
            continue;
        };
        let mut at = count_at + 2;
        for _ in 0..count {
            let Some(record) = read_slice(file, at, 8) else {
                break;
            };
            at += 8;
            records += 1;
            ensure!(
                records <= MAX_RELOCATION_RECORDS,
                "the NE module has more than {MAX_RELOCATION_RECORDS} relocation records"
            );
            if record[0] & 0x7f != SOURCE_FAR_POINTER {
                continue;
            }
            let reloc_type = record[1] & 0x03;
            // An operating-system fixup is not a far pointer this pass names.
            if reloc_type == 3 {
                continue;
            }
            // An additive record adds its target to what is already at the
            // one place it names; it carries no chain.
            let additive = record[1] & 0x04 != 0;
            let place_offset = u16::from_le_bytes([record[2], record[3]]);
            // The record's first place is inside the segment's stored bytes;
            // a hostile offset past the segment must not be followed as a
            // chain link into unrelated file data.
            if usize::from(place_offset) >= data_len {
                continue;
            }
            let Some(target) = resolve_target(
                file,
                ne,
                module,
                &entry_points,
                &module_names,
                reloc_type,
                record,
            ) else {
                continue;
            };
            // The record's offset is the first patched place; for a chained
            // record the value held there is the next place, until 0xFFFF
            // ends the chain. A place patched already ends it too: that is
            // a cycle or two chains that overlap, which a well-formed file
            // never has.
            let mut place = place_offset;
            loop {
                let address = segment.address() | u64::from(place);
                if map.contains_key(&address) {
                    break;
                }
                map.insert(address, target.clone());
                ensure!(
                    map.len() <= MAX_RELOCATION_PLACES,
                    "the NE relocation chains patch more than {MAX_RELOCATION_PLACES} places"
                );
                if additive {
                    break;
                }
                let Some(link) = read_u16_at(file, data_at + usize::from(place)) else {
                    break;
                };
                if link == 0xFFFF || usize::from(link) >= data_len {
                    break;
                }
                place = link;
            }
        }
    }
    Ok(map)
}

/// Read every relocation record of an NE module — code and data — as bounded
/// fixups keyed by the linearized address of each patched place. Unlike
/// [`read_ne_relocations`], this names selector, offset, low-byte, wide and
/// OS-fixup records in addition to 16:16 far pointers.
pub fn read_ne_fixups(
    source: &mut (impl Read + Seek),
    module: &NeModule,
) -> Result<BTreeMap<u64, NeFixup>> {
    let length = source.seek(SeekFrom::End(0))?;
    let needed = relocation_bytes_needed(module).min(length);
    ensure!(
        needed <= MAX_RELOCATION_FILE_BYTES,
        "the NE relocation tables extend {needed} bytes into the file, past the {MAX_RELOCATION_FILE_BYTES}-byte read bound"
    );
    source.seek(SeekFrom::Start(0))?;
    let mut file = vec![0u8; usize::try_from(needed).context("file too large")?];
    source.read_exact(&mut file)?;
    read_ne_fixups_from_bytes(&file, module)
}

/// [`read_ne_fixups`] over bytes already read from the file.
pub fn read_ne_fixups_from_bytes(file: &[u8], module: &NeModule) -> Result<BTreeMap<u64, NeFixup>> {
    let header = &module.header;
    let ne = usize::try_from(module.ne_offset).context("NE offset too large")?;
    let entry_points = entry_table_points(file, ne, header);
    let module_names = module_reference_names(file, ne, header);

    let mut map = BTreeMap::new();
    let mut records = 0_usize;
    for segment in &module.segments {
        if !segment.has_relocations() || segment.sector == 0 {
            continue;
        }
        let Ok(data_at) = usize::try_from(segment.file_offset(header.alignment_shift)) else {
            continue;
        };
        let data_len = segment.file_size() as usize;
        let Some(count_at) = data_at.checked_add(data_len) else {
            continue;
        };
        let Some(count) = read_u16_at(file, count_at) else {
            continue;
        };
        let mut at = count_at + 2;
        for _ in 0..count {
            let Some(record) = read_slice(file, at, 8) else {
                break;
            };
            at += 8;
            records += 1;
            ensure!(
                records <= MAX_RELOCATION_RECORDS,
                "the NE module has more than {MAX_RELOCATION_RECORDS} relocation records"
            );
            let source = NeFixupSource::from_byte(record[0] & 0x7f);
            let reloc_type = record[1] & 0x03;
            let additive = record[1] & 0x04 != 0;
            let place_offset = u16::from_le_bytes([record[2], record[3]]);
            let size = if reloc_type == 3 { 1 } else { source.width() };
            if usize::from(place_offset) + usize::from(size) > data_len {
                continue;
            }
            let Some(target) = resolve_fixup_target(
                file,
                ne,
                module,
                &entry_points,
                &module_names,
                source,
                reloc_type,
                record,
            ) else {
                continue;
            };
            let fixup = NeFixup {
                source,
                target,
                size,
            };
            let mut place = place_offset;
            loop {
                let address = segment.address() | u64::from(place);
                if map.contains_key(&address) {
                    break;
                }
                map.insert(address, fixup.clone());
                ensure!(
                    map.len() <= MAX_RELOCATION_PLACES,
                    "the NE relocation chains patch more than {MAX_RELOCATION_PLACES} places"
                );
                // Low-byte patches cannot chain, and an additive record names
                // only the one place it patches.
                if additive || source == NeFixupSource::LowByte || reloc_type == 3 {
                    break;
                }
                let Some(link) = read_u16_at(file, data_at + usize::from(place)) else {
                    break;
                };
                if link == 0xFFFF || usize::from(link) + usize::from(size) > data_len {
                    break;
                }
                place = link;
            }
        }
    }
    Ok(map)
}

/// Resolve one relocation record's target as a bounded fixup observation.
fn resolve_fixup_target(
    file: &[u8],
    ne: usize,
    module: &NeModule,
    entry_points: &[Option<u64>],
    module_names: &[String],
    source: NeFixupSource,
    reloc_type: u8,
    record: &[u8],
) -> Option<NeFixupTarget> {
    let header = &module.header;
    let ordinal = u16::from_le_bytes([record[6], record[7]]);
    match reloc_type {
        // An operating-system fixup is an 80x87 emulation patch, not a
        // segment/offset or import reference.
        3 => Some(NeFixupTarget::OsFixup {
            reference: u16::from_le_bytes([record[4], record[5]]),
        }),
        // An internal reference: a segment selector, or a linearized address.
        0 => {
            if source == NeFixupSource::Selector16 {
                let segment = record[4];
                if segment == 0xff {
                    return None;
                }
                module.segment_at((u64::from(segment)) << 16)?;
                return Some(NeFixupTarget::Segment { segment });
            }
            let address = if record[4] == 0xff {
                entry_points
                    .get(usize::from(ordinal).checked_sub(1)?)
                    .copied()
                    .flatten()?
            } else {
                (u64::from(record[4]) << 16) | u64::from(ordinal)
            };
            module.segment_at(address)?;
            Some(NeFixupTarget::Internal { address })
        }
        // An import by ordinal or by name from another module.
        1 | 2 => {
            let index = usize::from(u16::from_le_bytes([record[4], record[5]]));
            let library = module_names
                .get(index.checked_sub(1)?)
                .filter(|name| !name.is_empty())
                .cloned()
                .unwrap_or_else(|| format!("module_{index}"));
            if source == NeFixupSource::Selector16 {
                return Some(NeFixupTarget::ModuleSelector { library });
            }
            if reloc_type == 2 {
                let name = read_pascal(
                    file,
                    ne + usize::from(header.imported_names_table_offset) + usize::from(ordinal),
                );
                Some(NeFixupTarget::Import {
                    library,
                    name: name.filter(|name| !name.is_empty()),
                    ordinal: None,
                })
            } else {
                Some(NeFixupTarget::Import {
                    library,
                    name: None,
                    ordinal: Some(ordinal),
                })
            }
        }
        _ => None,
    }
}

/// Resolve one relocation record's target, or `None` when it is not a far
/// pointer this pass names or names a place the module does not have.
fn resolve_target(
    file: &[u8],
    ne: usize,
    module: &NeModule,
    entry_points: &[Option<u64>],
    module_names: &[String],
    reloc_type: u8,
    record: &[u8],
) -> Option<NeRelocation> {
    let header = &module.header;
    let ordinal = u16::from_le_bytes([record[6], record[7]]);
    match reloc_type {
        // An internal reference: a fixed segment, or a movable segment's
        // entry point by its entry-table ordinal.
        0 => {
            let address = if record[4] == 0xFF {
                // The entry-table ordinal counts from 1; the table is 0-indexed.
                entry_points
                    .get(usize::from(ordinal).checked_sub(1)?)
                    .copied()
                    .flatten()?
            } else {
                (u64::from(record[4]) << 16) | u64::from(ordinal)
            };
            // Only a target inside a declared segment is a place in this
            // module.
            module.segment_at(address)?;
            Some(NeRelocation::Internal { address })
        }
        // An import by ordinal or by name from another module.
        1 | 2 => {
            let index = usize::from(u16::from_le_bytes([record[4], record[5]]));
            let library = module_names
                .get(index.checked_sub(1)?)
                .filter(|name| !name.is_empty())
                .cloned()
                .unwrap_or_else(|| format!("module_{index}"));
            if reloc_type == 2 {
                let name = read_pascal(
                    file,
                    ne + usize::from(header.imported_names_table_offset) + usize::from(ordinal),
                );
                Some(NeRelocation::Import {
                    library,
                    name: name.filter(|name| !name.is_empty()),
                    ordinal: None,
                })
            } else {
                Some(NeRelocation::Import {
                    library,
                    name: None,
                    ordinal: Some(ordinal),
                })
            }
        }
        _ => None,
    }
}

/// The entry table's entry points by ordinal (1-based), or `None` for an
/// ordinal that is a constant or has no entry point. A table that does not
/// fit in the file, or ends inside a bundle, gives the entries read before
/// that point.
fn entry_table_points(file: &[u8], ne: usize, header: &NeHeader) -> Vec<Option<u64>> {
    let start = ne + usize::from(header.entry_table_offset);
    let Some(table) = read_slice(file, start, usize::from(header.entry_table_size)) else {
        return Vec::new();
    };
    let mut points: Vec<Option<u64>> = Vec::new();
    let mut at = 0;
    'bundles: while at + 2 <= table.len() && points.len() < MAX_ENTRY_ORDINALS {
        let count = usize::from(table[at]);
        let kind = table[at + 1];
        at += 2;
        if count == 0 {
            break;
        }
        let count = count.min(MAX_ENTRY_ORDINALS - points.len());
        match kind {
            // A bundle of ordinals with no entry point.
            0x00 => points.extend(std::iter::repeat_n(None, count)),
            // Entry points in the fixed segment the kind names.
            0x01..=0xFD => {
                for _ in 0..count {
                    let Some(entry) = read_slice(table, at, 3) else {
                        break 'bundles;
                    };
                    at += 3;
                    let offset = u16::from_le_bytes([entry[1], entry[2]]);
                    points.push(Some((u64::from(kind) << 16) | u64::from(offset)));
                }
            }
            // Constants rather than addresses.
            0xFE => {
                for _ in 0..count {
                    if read_slice(table, at, 3).is_none() {
                        break 'bundles;
                    }
                    at += 3;
                    points.push(None);
                }
            }
            // Entry points in movable segments.
            0xFF => {
                for _ in 0..count {
                    let Some(entry) = read_slice(table, at, 6) else {
                        break 'bundles;
                    };
                    at += 6;
                    let number = u16::from(entry[3]);
                    let offset = u16::from_le_bytes([entry[4], entry[5]]);
                    points.push(Some((u64::from(number) << 16) | u64::from(offset)));
                }
            }
        }
    }
    points
}

/// The module names the module reference table lists, by reference index.
fn module_reference_names(file: &[u8], ne: usize, header: &NeHeader) -> Vec<String> {
    let table_at = ne + usize::from(header.module_reference_table_offset);
    let names_at = ne + usize::from(header.imported_names_table_offset);
    (0..usize::from(header.module_reference_count))
        .map(|index| {
            read_u16_at(file, table_at + index * 2)
                .and_then(|offset| read_pascal(file, names_at + usize::from(offset)))
                .unwrap_or_default()
        })
        .collect()
}

/// The largest part of the file an NE metadata pass needs. It covers the
/// relocation records and every name/resource table, then is clamped to the
/// file length and the 64 MiB read bound.
fn metadata_bytes_needed(module: &NeModule) -> u64 {
    let ne = module.ne_offset;
    let mut end = relocation_bytes_needed(module);
    if module.header.resident_name_table_offset >= 0x40 {
        end = end.max(
            ne + u64::from(module.header.resident_name_table_offset) + MAX_NAME_TABLE_BYTES as u64,
        );
    }
    if module.header.resource_table_offset >= 0x40 {
        end = end.max(
            ne + u64::from(module.header.resource_table_offset)
                + 2
                + MAX_RESOURCE_TABLE_BYTES as u64,
        );
    }
    if module.header.nonresident_name_table_offset != 0 {
        end = end.max(
            u64::from(module.header.nonresident_name_table_offset) + MAX_NAME_TABLE_BYTES as u64,
        );
    }
    end.min(MAX_METADATA_FILE_BYTES)
}

/// Read all NE metadata this version exposes: exports from the entry table
/// and name tables, imports from far-pointer relocations, and a bounded
/// resource table summary.
pub fn read_ne_metadata(source: &mut (impl Read + Seek)) -> Result<NeMetadata> {
    let offset = probe(source)?.context("the image has no NE header")?;
    let module = parse_ne(source, offset)?;
    let length = source.seek(SeekFrom::End(0))?;
    let needed = metadata_bytes_needed(&module).min(length);
    ensure!(
        needed <= MAX_METADATA_FILE_BYTES,
        "the NE metadata tables extend {needed} bytes into the file, past the {MAX_METADATA_FILE_BYTES}-byte read bound"
    );
    source.seek(SeekFrom::Start(0))?;
    let mut bytes = vec![0u8; usize::try_from(needed).context("file too large")?];
    source.read_exact(&mut bytes)?;
    Ok(read_ne_metadata_from_bytes(&bytes, &module))
}

/// [`read_ne_metadata`] over bytes already read from the file.
pub fn read_ne_metadata_from_bytes(file: &[u8], module: &NeModule) -> NeMetadata {
    let ne = match usize::try_from(module.ne_offset) {
        Ok(ne) => ne,
        Err(_) => {
            return NeMetadata {
                status: "partial",
                module_name: None,
                library: module.header.module_flags & 0x8000 != 0,
                entry_table_offset: module.header.entry_table_offset,
                entry_table_size: module.header.entry_table_size,
                export_count: 0,
                exports: Vec::new(),
                imports: Vec::new(),
                fixup_counts: NeFixupCounts::default(),
                resource_table: None,
                warnings: vec!["the NE header offset does not fit in memory".to_owned()],
            };
        }
    };
    let mut warnings = Vec::new();
    let (exports, module_name, name_warnings) = read_ne_export_table(file, module);
    warnings.extend(name_warnings);
    let export_count = exports.len();

    let (imports, fixup_counts) = match read_ne_fixups_from_bytes(file, module) {
        Ok(fixups) => {
            let mut counts = NeFixupCounts::default();
            let mut imports = Vec::new();
            for (patch_address, fixup) in fixups {
                match (&fixup.source, &fixup.target) {
                    (_, NeFixupTarget::OsFixup { .. }) => counts.os_fixup += 1,
                    (NeFixupSource::FarPointer32, _) => counts.far_pointer += 1,
                    (NeFixupSource::Selector16, _) => counts.selector += 1,
                    (NeFixupSource::Offset16, _) => counts.offset += 1,
                    (NeFixupSource::LowByte, _) => counts.low_byte += 1,
                    (NeFixupSource::FarPointer48 | NeFixupSource::Offset32, _) => counts.wide += 1,
                    (NeFixupSource::Other(_), _) => counts.other += 1,
                }
                if let NeFixupTarget::Import {
                    library,
                    name,
                    ordinal,
                } = fixup.target
                {
                    imports.push(NeImport {
                        patch_address,
                        library,
                        name,
                        ordinal,
                    });
                }
            }
            (imports, counts)
        }
        Err(error) => {
            warnings.push(format!("NE relocation table: {error:#}"));
            (Vec::new(), NeFixupCounts::default())
        }
    };
    let resource_table = read_resource_summary(file, ne, &module.header, &mut warnings);

    NeMetadata {
        status: if warnings.is_empty() {
            "complete"
        } else {
            "partial"
        },
        module_name,
        library: module.header.module_flags & 0x8000 != 0,
        entry_table_offset: module.header.entry_table_offset,
        entry_table_size: module.header.entry_table_size,
        export_count,
        exports,
        imports,
        fixup_counts,
        resource_table,
        warnings,
    }
}

/// The exported entry points of an NE module, by ordinal.
///
/// The entry table gives every ordinal a segment and an offset; the name
/// tables give the ordinals their names. An ordinal whose entry is a
/// constant, or that has no entry point at all, has no address.
pub fn read_ne_exports(file: &[u8], module: &NeModule) -> Vec<NeExport> {
    read_ne_export_table(file, module).0
}

/// The exports, the module name and the warnings the name tables raised.
fn read_ne_export_table(
    file: &[u8],
    module: &NeModule,
) -> (Vec<NeExport>, Option<String>, Vec<String>) {
    let mut warnings = Vec::new();
    let Some(ne) = usize::try_from(module.ne_offset).ok() else {
        return (Vec::new(), None, warnings);
    };
    let (names, module_name) = read_export_names(file, ne, &module.header, &mut warnings);
    let exports = entry_table_points(file, ne, &module.header)
        .into_iter()
        .enumerate()
        .map(|(index, address)| {
            let ordinal = u16::try_from(index + 1).unwrap_or(u16::MAX);
            let named = names.get(&ordinal);
            NeExport {
                ordinal,
                address,
                name: named.map(|(name, _)| name.clone()),
                name_source: named.map(|(_, source)| *source),
            }
        })
        .collect();
    (exports, module_name, warnings)
}

/// The largest part of the file the NE export tables need: the header, the
/// entry table and the two name tables. The relocation records are not read.
pub fn export_bytes_needed(module: &NeModule) -> u64 {
    let ne = module.ne_offset;
    let mut end = ne + NE_HEADER_BYTES;
    end = end.max(
        ne + u64::from(module.header.entry_table_offset)
            + u64::from(module.header.entry_table_size),
    );
    if module.header.resident_name_table_offset >= 0x40 {
        end = end.max(
            ne + u64::from(module.header.resident_name_table_offset) + MAX_NAME_TABLE_BYTES as u64,
        );
    }
    if module.header.nonresident_name_table_offset != 0 {
        end = end.max(
            u64::from(module.header.nonresident_name_table_offset) + MAX_NAME_TABLE_BYTES as u64,
        );
    }
    end.min(MAX_METADATA_FILE_BYTES)
}

/// [`read_ne_metadata`] from a path the caller already validated.
pub fn read_ne_metadata_from_path(path: &Path) -> Result<NeMetadata> {
    let mut source = std::fs::File::open(path).context("opening the snapshot for NE metadata")?;
    read_ne_metadata(&mut source)
}

/// The bounded view used by `inspect` and MCP `inspect_artifact`.
pub fn read_ne_inspection(source: &mut (impl Read + Seek)) -> Result<NeInspection> {
    Ok(ne_inspection(read_ne_metadata(source)?))
}

/// [`read_ne_inspection`] from a path the caller already validated.
pub fn read_ne_inspection_from_path(path: &Path) -> Result<NeInspection> {
    Ok(ne_inspection(read_ne_metadata_from_path(path)?))
}

fn ne_inspection(metadata: NeMetadata) -> NeInspection {
    let NeMetadata {
        status,
        module_name,
        library,
        entry_table_offset,
        entry_table_size,
        export_count,
        exports,
        imports,
        fixup_counts,
        resource_table,
        warnings,
    } = metadata;
    NeInspection {
        status,
        module_name,
        library,
        entry_table_offset,
        entry_table_size,
        export_count,
        exports: exports.into_iter().take(INSPECT_EXPORT_ROWS).collect(),
        import_count: imports.len(),
        imports: imports.into_iter().take(INSPECT_IMPORT_ROWS).collect(),
        fixup_counts,
        resource_table,
        warnings,
    }
}

/// Export names are paired with ordinals by the resident and non-resident
/// name tables. The resident table stores names before ordinals; the
/// non-resident table stores ordinal before name and may override a resident
/// name with a longer one. Ordinal 0 in the resident table is the module
/// name, not an export.
fn read_export_names(
    file: &[u8],
    ne: usize,
    header: &NeHeader,
    warnings: &mut Vec<String>,
) -> (BTreeMap<u16, (String, &'static str)>, Option<String>) {
    let mut names: BTreeMap<u16, (String, &'static str)> = BTreeMap::new();
    let mut module_name = None;
    let resident = usize::from(header.resident_name_table_offset);
    if resident != 0 {
        if resident < 0x40 {
            warnings.push("the NE resident name table overlaps the header".to_owned());
        } else {
            let mut at = ne.saturating_add(resident);
            let limit = at.saturating_add(MAX_NAME_TABLE_BYTES).min(file.len());
            while at < limit {
                let Some(len) = file.get(at).copied() else {
                    warnings.push("the NE resident name table is truncated".to_owned());
                    break;
                };
                if len == 0 {
                    break;
                }
                let len = usize::from(len);
                let Some((text, ordinal)) = read_named_entry(file, at, len, false) else {
                    warnings.push("the NE resident name table is truncated".to_owned());
                    break;
                };
                if ordinal == 0 {
                    if module_name.is_none() && !text.is_empty() {
                        module_name = Some(text);
                    }
                } else if !text.is_empty() && names.len() < MAX_ENTRY_ORDINALS {
                    names
                        .entry(ordinal)
                        .or_insert((text, "resident_name_table"));
                }
                match at.checked_add(1 + len + 2) {
                    Some(next) if next <= limit => at = next,
                    _ => {
                        warnings.push("the NE resident name table is truncated".to_owned());
                        break;
                    }
                }
            }
        }
    }

    let nonresident = usize::try_from(header.nonresident_name_table_offset).unwrap_or(usize::MAX);
    if nonresident != 0 && nonresident < file.len() {
        let mut at = nonresident;
        let limit = at.saturating_add(MAX_NAME_TABLE_BYTES).min(file.len());
        while at + 3 <= limit {
            let ordinal = u16::from_le_bytes([file[at], file[at + 1]]);
            let len = usize::from(file[at + 2]);
            if ordinal == 0 || len == 0 {
                break;
            }
            let Some(bytes) = read_slice(file, at + 3, len) else {
                warnings.push("the NE non-resident name table is truncated".to_owned());
                break;
            };
            let text = String::from_utf8_lossy(bytes).into_owned();
            if !text.is_empty() {
                names.insert(ordinal, (text, "nonresident_name_table"));
            }
            match at.checked_add(3 + len) {
                Some(next) if next <= limit => at = next,
                _ => {
                    warnings.push("the NE non-resident name table is truncated".to_owned());
                    break;
                }
            }
        }
    }
    (names, module_name)
}

/// One resident-table entry: a length-prefixed name then its ordinal.
fn read_named_entry(
    file: &[u8],
    at: usize,
    len: usize,
    ordinal_first: bool,
) -> Option<(String, u16)> {
    if ordinal_first {
        let ordinal = read_u16_at(file, at)?;
        let len = *file.get(at.checked_add(2)?)?;
        let bytes = read_slice(file, at.checked_add(3)?, usize::from(len))?;
        Some((String::from_utf8_lossy(bytes).into_owned(), ordinal))
    } else {
        let bytes = read_slice(file, at.checked_add(1)?, len)?;
        let ordinal = read_u16_at(file, at.checked_add(1 + len)?)?;
        Some((String::from_utf8_lossy(bytes).into_owned(), ordinal))
    }
}

/// A bounded summary of the NE resource table. The table is a word of
/// alignment shift followed by resource type blocks: an 8-byte TYPEINFO
/// (type id, count, reserved) and `count` 12-byte NAMEINFO rows (offset,
/// length, flags, id, handle, usage). A zero type id ends the type rows.
/// Type and name ids are not decoded here; the inspection reports whether
/// the table is present, how many group rows it declares and how many
/// resource instances those rows cover.
fn read_resource_summary(
    file: &[u8],
    ne: usize,
    header: &NeHeader,
    warnings: &mut Vec<String>,
) -> Option<NeResourceTable> {
    let offset = usize::from(header.resource_table_offset);
    if offset == 0 {
        return None;
    }
    let at = ne.saturating_add(offset);
    let Some(shift) = read_u16_at(file, at) else {
        warnings.push("the NE resource table is truncated".to_owned());
        return Some(NeResourceTable {
            header_relative_offset: header.resource_table_offset,
            file_offset: (ne as u64).saturating_add(offset as u64),
            alignment_shift: 0,
            groups: 0,
            resources: 0,
            status: "partial",
        });
    };
    let limit = at.saturating_add(MAX_RESOURCE_TABLE_BYTES).min(file.len());
    let mut row = at.saturating_add(2);
    let mut groups = 0_usize;
    let mut resources = 0_u64;
    let mut status = "read";
    let mut truncated = false;
    loop {
        if row.saturating_add(2) > limit {
            truncated = true;
            break;
        }
        if file[row] == 0 && file[row + 1] == 0 {
            break;
        }
        if row.saturating_add(8) > limit {
            truncated = true;
            break;
        }
        let count = usize::from(u16::from_le_bytes([file[row + 2], file[row + 3]]));
        groups += 1;
        resources = resources.saturating_add(count as u64);
        let Some(next) = row
            .checked_add(8)
            .and_then(|entries| entries.checked_add(count.saturating_mul(RESOURCE_NAMEINFO_BYTES)))
        else {
            truncated = true;
            break;
        };
        if next > limit {
            truncated = true;
            break;
        }
        row = next;
        if groups >= MAX_RESOURCE_GROUPS {
            status = "partial";
            break;
        }
    }
    if truncated {
        status = "partial";
        warnings.push("the NE resource table is truncated".to_owned());
    }
    Some(NeResourceTable {
        header_relative_offset: header.resource_table_offset,
        file_offset: (ne as u64).saturating_add(offset as u64),
        alignment_shift: shift,
        groups,
        resources,
        status,
    })
}

/// A length-prefixed string: one length byte and that many characters.
fn read_pascal(file: &[u8], at: usize) -> Option<String> {
    let len = *file.get(at)?;
    let bytes = read_slice(file, at.checked_add(1)?, usize::from(len))?;
    Some(String::from_utf8_lossy(bytes).into_owned())
}

fn read_u16_at(file: &[u8], at: usize) -> Option<u16> {
    let bytes = read_slice(file, at, 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_slice(file: &[u8], at: usize, len: usize) -> Option<&[u8]> {
    let end = at.checked_add(len)?;
    file.get(at..end)
}

#[cfg(test)]
#[path = "ne_tests.rs"]
pub(crate) mod tests;
