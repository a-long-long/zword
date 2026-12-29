//! A persisted reference and function-extent index built by decoding the
//! discovered code once. It needs no semantic sweep.
//!
//! One build runs function discovery, then walks every decoded instruction in
//! address order and records direct calls, direct jumps that leave their
//! function, uses of fixed data addresses (x86-64 RIP-relative operands,
//! AArch64 ADR, ADRP pairs and literal loads) and transfers through a fixed
//! slot such as a PE import address table entry. The result is one file:
//!
//! ```text
//! references sorted by (target, source)   answers "references to"
//! references sorted by source             answers "references from a function"
//! function rows sorted by entry           answers "which function contains"
//! manifest (JSON), manifest length, magic
//! ```
//!
//! Every section is cut into chunks of 4,096 rows. The manifest lists each
//! chunk's key range and SHA-256, and the index ID is the SHA-256 of the
//! manifest, so a query reads and verifies only the chunks it returns.
//! Building keeps one sort run of rows in memory and merges spilled runs, so
//! memory does not grow with the number of references.
//!
//! Everything here is inferred from decoded bytes. Coverage states what was
//! not decoded, which indirect transfers stay unresolved, and which resource
//! bound, if any, stopped the build.

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap},
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    ops::Range,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use iced_x86::FlowControl;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{ReferenceKind, arm_data, x86_data};
use crate::{
    analysis::{BoundaryConfidence, InstructionDecoder, InstructionSet},
    discovery::{
        DecodedSet, Discovery, DiscoveryLimitReached, DiscoveryLimits, DiscoveryStatus,
        ExtentSource, FunctionCandidate, MachoInlineDataEntry, discover_with_decoded,
        executable_code_ranges, searches_frame_starts,
    },
    function_index::is_pe_i386,
    image::Image,
    native_view::ImageSource,
    store::{
        Materialization, ensure_store_directory, is_redirect, object_directory, open_snapshot,
        validate_binary_id,
    },
};

pub const CODE_INDEX_SCHEMA_VERSION: u32 = 1;
// The current pointer follows discovery rules independently of the
// on-disk schema used by existing content-addressed indexes.
const CODE_INDEX_DISCOVERY_VERSION: u32 = 2;
const XBE_CODE_INDEX_DISCOVERY_VERSION: u32 = 3;
/// x86-64 ELF and PE indexes made with the discovery of sweep v125 on (4), in
/// which a call that only reads its own address starts no function either
/// (`analysis::only_reads_own_address`, 6).
const X86_64_CODE_INDEX_DISCOVERY_VERSION: u32 = 6;
/// i386 and RISC-V ELF indexes in which a call that only reads its own address
/// starts no function (`analysis::only_reads_own_address`).
const LATER_ELF_CODE_INDEX_DISCOVERY_VERSION: u32 = 5;
/// MIPS and SPARC ELF indexes made with the starts of
/// [`searches_frame_starts`].
const FRAME_STARTS_CODE_INDEX_DISCOVERY_VERSION: u32 = 5;
/// PE i386 indexes made with hot-patchable functions that start at their
/// `mov edi, edi` (`DiscoveryPolicy::pe_i386_hotpatch_starts`). (5 names the
/// discovery of other images.)
const PE_I386_CODE_INDEX_DISCOVERY_VERSION: u32 = 6;
/// PE indexes made with the tables of names read entry by entry.
const PE_NAMES_CODE_INDEX_VERSION: u32 = 1;

/// Whether discovery seeds import stubs from PLT sections (ELF) or refuses
/// padding starts (PE) for an image of this format and architecture.
fn x86_64_stub_discovery(format: &str, architecture: &str) -> bool {
    architecture == "x86_64" && matches!(format, "elf" | "pe")
}

/// Whether the index of such an image has a
/// [`LATER_ELF_CODE_INDEX_DISCOVERY_VERSION`].
fn later_elf_discovery(format: &str, architecture: &str) -> bool {
    !x86_64_stub_discovery(format, architecture)
        && crate::analysis::knows_own_address_reads(format, architecture)
}
pub const MAX_CODE_INDEX_PAGE: usize = 256;
const ROWS_PER_CHUNK: usize = 4096;
const NARROW_ROW_BYTES: usize = 10;
const WIDE_ROW_BYTES: usize = 18;
const FUNCTION_ROW_BYTES: usize = 18;
/// References kept per build. More leave the index partial.
const MAX_REFERENCES: u64 = 32_000_000;
/// Rows sorted in memory before a run is spilled to the staging directory.
const SORT_RUN_ROWS: usize = 1 << 20;
const MAX_MANIFEST_BYTES: u64 = 32 * 1024 * 1024;
const TRAILER_MAGIC: &[u8; 8] = b"ZWORDC01";
const TRAILER_BYTES: u64 = 16;
const READ_BYTES: usize = 64 * 1024;
/// Entries examined below an address for a function whose range contains it.
const MAX_ENCLOSING_SCAN: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[repr(u8)]
pub enum CodeReferenceKind {
    Call = 0,
    /// An unconditional direct jump that leaves its function or reaches a
    /// function entry.
    Jump = 1,
    /// A conditional direct branch that leaves its function or reaches a
    /// function entry.
    ConditionalBranch = 2,
    /// A call through a PE import slot. The target is the slot address.
    ImportCall = 3,
    /// A jump through a PE import slot. The target is the slot address.
    ImportJump = 4,
    /// A call through another fixed memory slot, such as an ELF GOT entry.
    SlotCall = 5,
    /// A jump through another fixed memory slot.
    SlotJump = 6,
    DataAddress = 7,
    DataRead = 8,
    DataWrite = 9,
    DataReadWrite = 10,
    /// A pointer-sized value stored in a data segment, or the addend of an
    /// ELF relative relocation, is the address of a decoded instruction.
    /// The source is the address of the slot.
    Pointer = 11,
}

impl CodeReferenceKind {
    fn from_tag(tag: u8) -> Result<Self> {
        Ok(match tag {
            0 => Self::Call,
            1 => Self::Jump,
            2 => Self::ConditionalBranch,
            3 => Self::ImportCall,
            4 => Self::ImportJump,
            5 => Self::SlotCall,
            6 => Self::SlotJump,
            7 => Self::DataAddress,
            8 => Self::DataRead,
            9 => Self::DataWrite,
            10 => Self::DataReadWrite,
            11 => Self::Pointer,
            _ => bail!("invalid code reference kind"),
        })
    }

    /// Whether the source transfers control to the target or through it.
    pub fn is_transfer(self) -> bool {
        (self as u8) <= Self::SlotJump as u8
    }

    /// Whether the source calls the target, or tail-jumps to it or through it.
    pub fn is_call_like(self) -> bool {
        self.is_transfer() && self != Self::ConditionalBranch
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeIndexStatus {
    /// Every executable byte was decoded, no bound was reached, and no
    /// indirect transfer was left without a slot.
    Complete,
    Partial,
    Unsupported,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeIndexCoverage {
    pub discovery_status: DiscoveryStatus,
    pub limits_reached: Vec<DiscoveryLimitReached>,
    pub function_count: u64,
    pub decoded_instructions: u64,
    pub decoded_bytes: u64,
    pub unexplored_range_count: u64,
    pub unexplored_bytes: u64,
    pub references: u64,
    pub call_references: u64,
    pub jump_references: u64,
    pub slot_references: u64,
    pub data_references: u64,
    /// Code addresses stored in data. Their sources are data slots.
    pub pointer_references: u64,
    /// Direct branches inside one function. They are not indexed.
    pub intra_function_branches: u64,
    /// Register-indirect calls and jumps, whose targets are not static.
    pub indirect_sites: u64,
    /// Direct targets and data addresses outside every mapped segment.
    pub unmapped_targets: u64,
    /// Decoded instructions whose bytes could not be read again.
    pub unreadable_instructions: u64,
    /// The reference bound was reached and later references were dropped.
    pub budget_limited: bool,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodeIndexMetadata {
    pub schema_version: u32,
    pub binary_id: String,
    pub format: String,
    pub architecture: String,
    pub status: CodeIndexStatus,
    pub limits: DiscoveryLimits,
    pub coverage: CodeIndexCoverage,
}

#[derive(Debug, Clone, Serialize)]
pub struct CodeIndex {
    pub index_id: String,
    #[serde(flatten)]
    pub metadata: CodeIndexMetadata,
    /// Whether this call built the index rather than opening a stored one.
    pub built: bool,
    /// Bytes of the index file.
    pub file_bytes: u64,
}

/// One function range `[entry, end)`. `end` is absent when nothing bounds
/// the function, and `confidence` says what evidence the end rests on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct IndexedFunction {
    pub index: u64,
    pub entry: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<u64>,
    pub confidence: BoundaryConfidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<ExtentSource>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CodeReference {
    pub kind: CodeReferenceKind,
    pub source: u64,
    pub target: u64,
    /// Encoded length of the source instruction.
    pub size: u8,
    /// The function whose attributed range contains the source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<IndexedFunction>,
}

#[derive(Debug, Serialize)]
pub struct CodeReferencePage {
    pub index_id: String,
    pub status: CodeIndexStatus,
    /// The address or function range that was queried.
    pub query: Range<u64>,
    pub offset: u64,
    pub total: u64,
    pub next_offset: Option<u64>,
    pub references: Vec<CodeReference>,
}

#[derive(Debug, Serialize)]
pub struct FunctionPage {
    pub index_id: String,
    pub status: CodeIndexStatus,
    pub offset: u64,
    pub total: u64,
    pub next_offset: Option<u64>,
    pub functions: Vec<IndexedFunction>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Row {
    target: u64,
    source: u64,
    kind: u8,
    size: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Chunk {
    first: u64,
    last: u64,
    sha256: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    metadata: CodeIndexMetadata,
    /// Lowest mapped address. Narrow rows store offsets from it.
    base: u64,
    /// Rows hold 64-bit addresses instead of 32-bit offsets from `base`.
    wide_rows: bool,
    by_target: Vec<Chunk>,
    by_source: Vec<Chunk>,
    functions: Vec<Chunk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    xbe_discovery_version: Option<u32>,
    /// Set for x86-64 ELF and PE images indexed with the import-stub and
    /// padding discovery of sweep v125. An index of such an image without
    /// it, or of another version, is rebuilt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    x86_64_discovery_version: Option<u32>,
    /// Set for the images of [`later_elf_discovery`]. An index of such an
    /// image without it, made before 0.2.5, takes the code behind `call $+5`
    /// for a function, and is rebuilt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    later_elf_discovery_version: Option<u32>,
    /// Set for MIPS and SPARC ELF images indexed with the functions found by
    /// the instructions that open them. An index of such an image without it
    /// is rebuilt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    frame_starts_discovery_version: Option<u32>,
    /// Set for PE i386 images indexed with the first instruction of a
    /// hot-patchable function as its start. An index of such an image
    /// without it is rebuilt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pe_i386_discovery_version: Option<u32>,
    /// Set for the ELF images whose packed relocation tables `elf_relr`
    /// reads. An index without it, or of another version, is used only for
    /// an image whose stored input shows that it has no such table.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    elf_relr_version: Option<u32>,
    /// Set for a PE image whose import tables are larger than releases up
    /// to 0.2.4 read (`store::large_pe_imports`). An index of such an image
    /// without it lists import calls as calls through plain slots, and is
    /// rebuilt.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    large_pe_imports: bool,
    /// Set for an ELF image whose file header releases up to 0.2.4 took for
    /// a function (`discovery::elf_header`). An index of such an image
    /// without it can hold references decoded from the header, and is
    /// rebuilt.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    elf_header_left_out: bool,
    /// Set for PE images. An index without it, made by a release up to 0.2.6,
    /// lacks what an export or import table says if one entry made that
    /// release refuse the table (`pe_metadata::refused_by_earlier_readers`),
    /// and is then rebuilt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pe_names_version: Option<u32>,
    /// Set for a Mach-O image with sections that name another segment
    /// (`macho_section_names`). An index of such an image without it, made by
    /// a release up to 0.2.6, lacks the references of these sections, and is
    /// rebuilt.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    macho_section_names: bool,
    /// Set for a raw ARM32 view (`discovery::raw_arm_index`). An index of one
    /// without it, made by a release up to 0.2.6, lacks the references of code
    /// behind the first system instruction, and is rebuilt.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    raw_arm_starts: bool,
}

/// Whether releases up to 0.2.6 refused a table of names of the stored PE
/// image in `directory` for one entry.
fn refused_pe_tables(directory: &Path) -> bool {
    crate::elf_relr::of_stored_input(directory, |input| {
        let file = File::open(input).ok()?;
        Some(crate::pe_metadata::refused_by_earlier_readers(file.into()))
    })
    .unwrap_or(false)
}

/// Whether releases up to 0.2.4 took the file header of the stored input in
/// `directory` for a function.
fn started_at_elf_header(directory: &Path) -> bool {
    crate::elf_relr::of_stored_input(directory, crate::discovery::elf_header::earlier_start)
        .flatten()
        .is_some()
}

impl Manifest {
    fn row_bytes(&self) -> usize {
        if self.wide_rows {
            WIDE_ROW_BYTES
        } else {
            NARROW_ROW_BYTES
        }
    }

    fn references(&self) -> u64 {
        self.metadata.coverage.references
    }

    fn by_source_offset(&self) -> u64 {
        self.references() * self.row_bytes() as u64
    }

    fn functions_offset(&self) -> u64 {
        2 * self.by_source_offset()
    }

    fn sections_bytes(&self) -> u64 {
        self.functions_offset() + self.metadata.coverage.function_count * FUNCTION_ROW_BYTES as u64
    }
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn encode_row(row: Row, base: u64, wide: bool, out: &mut Vec<u8>) {
    if wide {
        out.extend_from_slice(&row.target.to_le_bytes());
        out.extend_from_slice(&row.source.to_le_bytes());
    } else {
        out.extend_from_slice(&((row.target - base) as u32).to_le_bytes());
        out.extend_from_slice(&((row.source - base) as u32).to_le_bytes());
    }
    out.extend([row.kind, row.size]);
}

fn decode_row(bytes: &[u8], base: u64, wide: bool) -> Result<Row> {
    let (target, source, rest) = if wide {
        (
            u64::from_le_bytes(bytes[..8].try_into()?),
            u64::from_le_bytes(bytes[8..16].try_into()?),
            &bytes[16..],
        )
    } else {
        let address = |raw: &[u8]| -> Result<u64> {
            base.checked_add(u64::from(u32::from_le_bytes(raw.try_into()?)))
                .context("code reference address overflow")
        };
        (address(&bytes[..4])?, address(&bytes[4..8])?, &bytes[8..])
    };
    CodeReferenceKind::from_tag(rest[0])?;
    ensure!((1..=15).contains(&rest[1]), "invalid code reference size");
    Ok(Row {
        target,
        source,
        kind: rest[0],
        size: rest[1],
    })
}

fn confidence_tag(confidence: BoundaryConfidence) -> u8 {
    match confidence {
        BoundaryConfidence::Unknown => 0,
        BoundaryConfidence::Inferred => 1,
        BoundaryConfidence::Verified => 2,
    }
}

fn source_tag(source: Option<ExtentSource>) -> u8 {
    match source {
        None => 0,
        Some(ExtentSource::UnwindRange) => 1,
        Some(ExtentSource::SymbolSize) => 2,
        Some(ExtentSource::GoTableSpan) => 3,
        Some(ExtentSource::NextFunctionStart) => 4,
        Some(ExtentSource::DecodedRun) => 5,
    }
}

fn decode_function(bytes: &[u8], index: u64) -> Result<IndexedFunction> {
    let entry = u64::from_le_bytes(bytes[..8].try_into()?);
    let end = u64::from_le_bytes(bytes[8..16].try_into()?);
    let confidence = match bytes[16] {
        0 => BoundaryConfidence::Unknown,
        1 => BoundaryConfidence::Inferred,
        2 => BoundaryConfidence::Verified,
        _ => bail!("invalid function boundary confidence"),
    };
    let source = match bytes[17] {
        0 => None,
        1 => Some(ExtentSource::UnwindRange),
        2 => Some(ExtentSource::SymbolSize),
        3 => Some(ExtentSource::GoTableSpan),
        4 => Some(ExtentSource::NextFunctionStart),
        5 => Some(ExtentSource::DecodedRun),
        _ => bail!("invalid function extent source"),
    };
    ensure!(
        (end == 0) == source.is_none() && (end == 0 || end > entry),
        "invalid function extent"
    );
    Ok(IndexedFunction {
        index,
        entry,
        end: (end != 0).then_some(end),
        confidence,
        source,
    })
}

/// Writes one section in chunks and records each chunk's key range.
struct SectionWriter<W: Write> {
    output: W,
    buffer: Vec<u8>,
    rows: usize,
    first: u64,
    last: u64,
    chunks: Vec<Chunk>,
}

impl<W: Write> SectionWriter<W> {
    fn new(output: W) -> Self {
        Self {
            output,
            buffer: Vec::with_capacity(ROWS_PER_CHUNK * WIDE_ROW_BYTES),
            rows: 0,
            first: 0,
            last: 0,
            chunks: Vec::new(),
        }
    }

    fn push(&mut self, key: u64, encode: impl FnOnce(&mut Vec<u8>)) -> Result<()> {
        if self.rows == 0 {
            self.first = key;
        }
        self.last = key;
        encode(&mut self.buffer);
        self.rows += 1;
        if self.rows == ROWS_PER_CHUNK {
            self.flush()?;
        }
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        if self.rows != 0 {
            self.output.write_all(&self.buffer)?;
            self.chunks.push(Chunk {
                first: self.first,
                last: self.last,
                sha256: digest(&self.buffer),
            });
            self.buffer.clear();
            self.rows = 0;
        }
        Ok(())
    }

    fn finish(mut self) -> Result<(W, Vec<Chunk>)> {
        self.flush()?;
        Ok((self.output, self.chunks))
    }
}

/// Collects rows in source order, keeping one bounded sort run in memory.
struct Rows<'a> {
    staging: &'a Path,
    by_source: SectionWriter<BufWriter<File>>,
    base: u64,
    wide: bool,
    run: Vec<Row>,
    runs: Vec<PathBuf>,
    count: u64,
    limited: bool,
}

impl Rows<'_> {
    fn push(&mut self, row: Row) -> Result<()> {
        if self.count == MAX_REFERENCES {
            self.limited = true;
            return Ok(());
        }
        self.count += 1;
        let (base, wide) = (self.base, self.wide);
        self.by_source
            .push(row.source, |out| encode_row(row, base, wide, out))?;
        self.run.push(row);
        if self.run.len() == SORT_RUN_ROWS {
            self.spill()?;
        }
        Ok(())
    }

    fn spill(&mut self) -> Result<()> {
        self.run.sort_unstable();
        let path = self.staging.join(format!("run-{}", self.runs.len()));
        let mut output = BufWriter::new(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&path)?,
        );
        let mut buffer = Vec::with_capacity(WIDE_ROW_BYTES);
        for &row in &self.run {
            buffer.clear();
            encode_row(row, 0, true, &mut buffer);
            output.write_all(&buffer)?;
        }
        output.flush()?;
        self.run.clear();
        self.runs.push(path);
        Ok(())
    }

    /// Write the rows sorted by target to `output`, merging spilled runs.
    fn write_by_target(&mut self, output: &mut impl Write) -> Result<Vec<Chunk>> {
        let (base, wide) = (self.base, self.wide);
        let mut section = SectionWriter::new(output);
        if self.runs.is_empty() {
            self.run.sort_unstable();
            for &row in &self.run {
                section.push(row.target, |out| encode_row(row, base, wide, out))?;
            }
        } else {
            if !self.run.is_empty() {
                self.spill()?;
            }
            let mut readers = Vec::with_capacity(self.runs.len());
            let mut heap = BinaryHeap::new();
            let next = |reader: &mut BufReader<File>| -> Result<Option<Row>> {
                let mut raw = [0; WIDE_ROW_BYTES];
                match reader.read_exact(&mut raw) {
                    Ok(()) => Ok(Some(decode_row(&raw, 0, true)?)),
                    Err(error) if error.kind() == ErrorKind::UnexpectedEof => Ok(None),
                    Err(error) => Err(error.into()),
                }
            };
            for (index, path) in self.runs.iter().enumerate() {
                let mut reader = BufReader::new(File::open(path)?);
                if let Some(row) = next(&mut reader)? {
                    heap.push(Reverse((row, index)));
                }
                readers.push(reader);
            }
            while let Some(Reverse((row, index))) = heap.pop() {
                section.push(row.target, |out| encode_row(row, base, wide, out))?;
                if let Some(row) = next(&mut readers[index])? {
                    heap.push(Reverse((row, index)));
                }
            }
        }
        Ok(section.finish()?.1)
    }
}

fn mapped_ranges(image: &Image) -> Vec<Range<u64>> {
    let mut ranges: Vec<_> = image
        .info
        .segments
        .iter()
        .filter_map(|segment| {
            let end = segment.address.checked_add(segment.memory_size)?;
            (segment.address < end).then_some(segment.address..end)
        })
        .collect();
    ranges.sort_unstable_by_key(|range| range.start);
    let mut merged: Vec<Range<u64>> = Vec::with_capacity(ranges.len());
    for range in ranges {
        match merged.last_mut() {
            Some(last) if last.end >= range.start => last.end = last.end.max(range.end),
            _ => merged.push(range),
        }
    }
    merged
}

fn in_ranges(ranges: &[Range<u64>], address: u64) -> bool {
    ranges
        .get(ranges.partition_point(|range| range.end <= address))
        .is_some_and(|range| range.start <= address)
}

/// The range attributed to candidate `index`: its extent, or the bytes up
/// to the next entry when nothing recorded an end.
fn attributed_range(candidates: &[FunctionCandidate], index: usize) -> Range<u64> {
    let entry = candidates[index].address;
    let end = candidates[index].extent.map_or_else(
        || {
            candidates
                .get(index + 1)
                .map_or(entry.saturating_add(1), |next| next.address)
        },
        |extent| extent.end,
    );
    entry..end
}

struct Walk<'a> {
    image: &'a Image,
    isa: InstructionSet,
    candidates: &'a [FunctionCandidate],
    mapped: Vec<Range<u64>>,
    coverage: CodeIndexCoverage,
    rows: Rows<'a>,
    x86_data: x86_data::Detector,
    /// Index of the last candidate at or below the walked address.
    owner: usize,
    /// Code pointers found in data, sorted by slot, not yet emitted.
    pointers: std::iter::Peekable<std::vec::IntoIter<(u64, u64)>>,
}

impl Walk<'_> {
    /// Emit the stored code pointers whose slot lies below `address`, so
    /// that rows stay in source order.
    fn pointers_below(&mut self, address: u64) -> Result<()> {
        while let Some((slot, target)) = self.pointers.next_if(|&(slot, _)| slot < address) {
            self.emit(CodeReferenceKind::Pointer, slot, 8, target)?;
        }
        Ok(())
    }

    fn emit(
        &mut self,
        kind: CodeReferenceKind,
        source: u64,
        size: usize,
        target: u64,
    ) -> Result<()> {
        if !in_ranges(&self.mapped, target) {
            self.coverage.unmapped_targets += 1;
            return Ok(());
        }
        match kind {
            CodeReferenceKind::Call => self.coverage.call_references += 1,
            CodeReferenceKind::Jump | CodeReferenceKind::ConditionalBranch => {
                self.coverage.jump_references += 1
            }
            CodeReferenceKind::ImportCall
            | CodeReferenceKind::ImportJump
            | CodeReferenceKind::SlotCall
            | CodeReferenceKind::SlotJump => self.coverage.slot_references += 1,
            CodeReferenceKind::Pointer => self.coverage.pointer_references += 1,
            _ => self.coverage.data_references += 1,
        }
        self.rows.push(Row {
            target,
            source,
            kind: kind as u8,
            size: size as u8,
        })
    }

    /// Index a direct branch unless it stays inside the source's function.
    fn branch(
        &mut self,
        kind: CodeReferenceKind,
        source: u64,
        size: usize,
        target: u64,
    ) -> Result<()> {
        while self
            .candidates
            .get(self.owner + 1)
            .is_some_and(|next| next.address <= source)
        {
            self.owner += 1;
        }
        let owner = self
            .candidates
            .get(self.owner)
            .filter(|owner| owner.address <= source)
            .map(|_| attributed_range(self.candidates, self.owner))
            .filter(|range| range.contains(&source));
        if let Some(range) = owner
            && range.contains(&target)
            && self
                .candidates
                .binary_search_by_key(&target, |candidate| candidate.address)
                .is_err()
        {
            self.coverage.intra_function_branches += 1;
            return Ok(());
        }
        self.emit(kind, source, size, target)
    }

    /// Record what one decoded instruction references. `previous` is the
    /// A64 word of the fallthrough instruction directly before it.
    fn instruction(&mut self, address: u64, bytes: &[u8], previous: Option<u32>) -> Result<bool> {
        let size = bytes.len();
        if self.isa == InstructionSet::X86 {
            let mut decoder =
                iced_x86::Decoder::with_ip(64, bytes, address, iced_x86::DecoderOptions::NONE);
            let instruction = decoder.decode();
            if instruction.is_invalid() || instruction.len() != size {
                self.coverage.unreadable_instructions += 1;
                return Ok(false);
            }
            let near = matches!(
                instruction.op0_kind(),
                iced_x86::OpKind::NearBranch16
                    | iced_x86::OpKind::NearBranch32
                    | iced_x86::OpKind::NearBranch64
            )
            .then(|| instruction.near_branch_target());
            let flow = instruction.flow_control();
            match flow {
                FlowControl::Call => {
                    if let Some(target) = near {
                        self.emit(CodeReferenceKind::Call, address, size, target)?;
                    }
                }
                FlowControl::UnconditionalBranch => {
                    if let Some(target) = near {
                        self.branch(CodeReferenceKind::Jump, address, size, target)?;
                    }
                }
                FlowControl::ConditionalBranch => {
                    if let Some(target) = near {
                        self.branch(CodeReferenceKind::ConditionalBranch, address, size, target)?;
                    }
                }
                FlowControl::IndirectCall | FlowControl::IndirectBranch => {
                    let call = flow == FlowControl::IndirectCall;
                    if instruction.is_ip_rel_memory_operand()
                        && instruction.memory_base() == iced_x86::Register::RIP
                        && !matches!(
                            instruction.segment_prefix(),
                            iced_x86::Register::FS | iced_x86::Register::GS
                        )
                    {
                        let slot = instruction.ip_rel_memory_address();
                        let import = matches!(self.image.pe_import_index(), Ok(Some(imports)) if imports.contains_key(&slot));
                        let kind = match (import, call) {
                            (true, true) => CodeReferenceKind::ImportCall,
                            (true, false) => CodeReferenceKind::ImportJump,
                            (false, true) => CodeReferenceKind::SlotCall,
                            (false, false) => CodeReferenceKind::SlotJump,
                        };
                        self.emit(kind, address, size, slot)?;
                    } else {
                        self.coverage.indirect_sites += 1;
                    }
                }
                FlowControl::Next => {
                    if let Some(kind) = self.x86_data.kind(&instruction) {
                        let kind = data_kind(kind);
                        self.emit(kind, address, size, instruction.ip_rel_memory_address())?;
                    }
                }
                _ => {}
            }
            return Ok(flow == FlowControl::Next);
        }

        let decoded = InstructionDecoder::new(self.isa, bytes, address)
            .with_arm64e_x1(self.image.uses_arm64e_x1_decoder())
            .decode();
        let Some(flow) = decoded.flow().filter(|_| decoded.len() == size) else {
            self.coverage.unreadable_instructions += 1;
            return Ok(false);
        };
        let target = match self.image.mz() {
            Some(program) => program.transfer_target(address),
            None => decoded.direct_target(address),
        };
        match flow {
            FlowControl::Call => {
                // `call $+5` calls nothing.
                let own = |target| {
                    let size = size as u64;
                    crate::analysis::only_reads_own_address(self.image, address, size, target)
                };
                if let Some(target) = target.filter(|&target| !own(target)) {
                    self.emit(CodeReferenceKind::Call, address, size, target)?;
                }
            }
            FlowControl::UnconditionalBranch => {
                if let Some(target) = target {
                    self.branch(CodeReferenceKind::Jump, address, size, target)?;
                }
            }
            FlowControl::ConditionalBranch => {
                if let Some(target) = target {
                    self.branch(CodeReferenceKind::ConditionalBranch, address, size, target)?;
                }
            }
            FlowControl::IndirectCall | FlowControl::IndirectBranch => {
                self.coverage.indirect_sites += 1;
            }
            FlowControl::Next if self.isa == InstructionSet::Aarch64 => {
                let word = u32::from_le_bytes(bytes.try_into()?);
                if let Some((target, kind, _)) = arm_data::classify(address, word, previous) {
                    self.emit(data_kind(kind), address, size, target)?;
                }
            }
            _ => {}
        }
        Ok(flow == FlowControl::Next)
    }

    fn run(&mut self, decoded: &DecodedSet, inferred_data: &[MachoInlineDataEntry]) -> Result<()> {
        let ranges = executable_code_ranges(self.image);
        let (mut buffer, mut buffer_start) = (Vec::new(), 0_u64);
        for range in ranges {
            let mut cursor = range.start;
            // The A64 word before the walked address, when it falls through.
            let mut previous: Option<(u64, u32)> = None;
            while let Some(start) = decoded.next_start(cursor..range.end) {
                let end = decoded.instruction_end(start);
                cursor = end;
                self.pointers_below(start)?;
                if inferred_data
                    .binary_search_by_key(&start, |entry| entry.address)
                    .is_ok()
                {
                    previous = None;
                    continue;
                }
                let buffered = start >= buffer_start
                    && end
                        .checked_sub(buffer_start)
                        .is_some_and(|needed| needed <= buffer.len() as u64);
                if !buffered {
                    let wanted = (range.end - start).min(READ_BYTES as u64) as usize;
                    match self.image.read_code(start, wanted) {
                        Ok(bytes) if bytes.len() as u64 >= end - start => {
                            buffer = bytes;
                            buffer_start = start;
                        }
                        _ => {
                            self.coverage.unreadable_instructions += 1;
                            previous = None;
                            continue;
                        }
                    }
                }
                let offset = (start - buffer_start) as usize;
                let bytes = &buffer[offset..offset + (end - start) as usize];
                let before = previous
                    .filter(|&(address, _)| address + 4 == start)
                    .map(|(_, word)| word);
                let word = (self.isa == InstructionSet::Aarch64 && bytes.len() == 4)
                    .then(|| u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]));
                let falls_through = self.instruction(start, bytes, before)?;
                previous = word.filter(|_| falls_through).map(|word| (start, word));
            }
        }
        self.pointers_below(u64::MAX)
    }
}

/// Addresses of decoded instructions stored as pointers in the image's
/// data: 8-byte aligned values in readable non-executable segments, and the
/// addends of ELF relative relocations. Sorted by slot address.
fn code_pointers(
    image: &Image,
    isa: InstructionSet,
    decoded: &DecodedSet,
    inferred_data: &[MachoInlineDataEntry],
    coverage: &mut CodeIndexCoverage,
) -> Vec<(u64, u64)> {
    /// Slots kept in memory. More are dropped and leave the index partial.
    const MAX_POINTERS: usize = 4_000_000;
    let mut pointers = Vec::new();
    if !matches!(isa, InstructionSet::X86 | InstructionSet::Aarch64) {
        return pointers;
    }
    let code = executable_code_ranges(image);
    // A relocation record or a symbol row that holds a code address is the
    // image describing itself, not a pointer in the program's data.
    let linking = image.linking_table_ranges();
    let is_code = |target: u64| {
        code.get(code.partition_point(|range| range.end <= target))
            .is_some_and(|range| range.start <= target)
            && decoded.is_start(target)
            && inferred_data
                .binary_search_by_key(&target, |entry| entry.address)
                .is_err()
    };
    'segments: for (index, segment) in image.info.segments.iter().enumerate() {
        if segment.executable || !segment.readable {
            continue;
        }
        let backed = segment.file_size.min(segment.memory_size);
        let mut delta = segment.address.wrapping_neg() & 7;
        while delta.checked_add(8).is_some_and(|end| end <= backed) {
            let Ok(bytes) = image.read_data_chunk(index, delta, READ_BYTES) else {
                coverage
                    .warnings
                    .push("a data segment could not be read for the pointer scan".into());
                break;
            };
            let usable = bytes.len() & !7;
            if usable == 0 {
                break;
            }
            for (row, value) in bytes[..usable].chunks_exact(8).enumerate() {
                let target = u64::from_le_bytes(value.try_into().expect("eight bytes"));
                if !is_code(target) {
                    continue;
                }
                if pointers.len() == MAX_POINTERS {
                    coverage.budget_limited = true;
                    break 'segments;
                }
                if let Some(slot) = segment.address.checked_add(delta + (row * 8) as u64)
                    && !linking.iter().any(|range| range.contains(&slot))
                {
                    pointers.push((slot, target));
                }
            }
            delta += usable as u64;
        }
    }
    match image.elf_relative_relocations(MAX_POINTERS - pointers.len()) {
        Ok(found) => {
            if let Some(reason) = found.incomplete {
                // The bound is a budget; so is a table that cannot be read
                // to its end, as far as the index status goes.
                coverage.budget_limited = true;
                if reason != crate::elf_relr::LIMIT {
                    coverage
                        .warnings
                        .push(format!("ELF relative relocations are incomplete: {reason}"));
                }
            }
            pointers.extend(
                found
                    .rows
                    .into_iter()
                    .filter(|&(_, target)| is_code(target)),
            );
        }
        Err(error) => coverage
            .warnings
            .push(format!("ELF relative relocations skipped: {error:#}")),
    }
    // A Mach-O chained fixup slot stores chain bits, not the pointer: the
    // decoded rebases give the code addresses dyld stores (`macho_fixups`).
    let (fixups, incomplete) =
        crate::macho_fixups::code_pointers(image, MAX_POINTERS - pointers.len());
    if incomplete {
        coverage
            .warnings
            .push("Mach-O loader fixups were not all decoded".into());
    }
    pointers.extend(
        fixups
            .into_iter()
            .map(|pointer| (pointer.slot, pointer.target))
            .filter(|&(_, target)| is_code(target)),
    );
    pointers.sort_unstable();
    pointers.dedup_by_key(|pointer| pointer.0);
    pointers
}

fn data_kind(kind: ReferenceKind) -> CodeReferenceKind {
    match kind {
        ReferenceKind::DataRead => CodeReferenceKind::DataRead,
        ReferenceKind::DataWrite => CodeReferenceKind::DataWrite,
        ReferenceKind::DataReadWrite => CodeReferenceKind::DataReadWrite,
        _ => CodeReferenceKind::DataAddress,
    }
}

fn pointer_path(directory: &Path) -> PathBuf {
    directory.join(format!("code-index-v{CODE_INDEX_DISCOVERY_VERSION}.id"))
}

fn index_path(directory: &Path, index_id: &str) -> PathBuf {
    directory.join(format!("code-index-{index_id}.bin"))
}

/// Open the code index of an imported binary, building it on first use.
/// The snapshot is resolved and verified through the store.
pub fn build_or_open(root: &Path, binary_id: &str) -> Result<CodeIndex> {
    build_or_open_with_source(root, binary_id, || {
        ImageSource::resolve_in_store(root, &open_snapshot(root, binary_id)?)
    })
}

/// As [`build_or_open`], with an image the caller already verified for this
/// binary ID. The resolver runs only when the index must be built.
pub fn build_or_open_with_source(
    root: &Path,
    binary_id: &str,
    resolve_image: impl FnOnce() -> Result<ImageSource>,
) -> Result<CodeIndex> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    if let Some(index) = open_pointed(root, &directory, binary_id)? {
        return Ok(index);
    }
    ensure_store_directory(root, &directory)?;
    let lock = crate::sweep::open_lock(
        &directory.join(format!("code-index-v{CODE_INDEX_DISCOVERY_VERSION}.lock")),
    )?;
    lock.lock()?;
    if let Some(index) = open_pointed(root, &directory, binary_id)? {
        return Ok(index);
    }
    let image = resolve_image()?.open()?;
    // The same parent and ordinal can name two decoder policies. Bind
    // the opened member to its descriptor before indexing any code.
    if image.is_fileset_view() {
        image.verify_fileset_view(binary_id)?;
    }
    let index = build(root, &directory, binary_id, &image)?;
    // A pointer that names a missing or damaged index is replaced.
    let pointer = pointer_path(&directory);
    let _ = fs::remove_file(&pointer);
    let staging = Materialization::new(root)?;
    let temporary = staging.directory().join("pointer");
    let mut staged = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    staged.write_all(index.index_id.as_bytes())?;
    drop(staged);
    crate::store::publish_new(&temporary, &pointer).context("publishing code index pointer")?;
    Ok(index)
}

/// The index a valid pointer names, if both exist and verify.
fn open_pointed(root: &Path, directory: &Path, binary_id: &str) -> Result<Option<CodeIndex>> {
    let pointer = pointer_path(directory);
    let Ok(stat) = fs::symlink_metadata(&pointer) else {
        return Ok(None);
    };
    if is_redirect(&stat) || !stat.is_file() || stat.len() != 64 {
        return Ok(None);
    }
    let Ok(mut pointer_file) = File::open(&pointer) else {
        return Ok(None);
    };
    if crate::store::trust::admit_local_cached_file(root, &pointer, &pointer_file).is_err() {
        return Ok(None);
    }
    let mut index_id = String::new();
    if pointer_file.read_to_string(&mut index_id).is_err() {
        return Ok(None);
    };
    if validate_binary_id(&index_id).is_err() {
        return Ok(None);
    }
    Ok(open_index(
        root,
        &index_path(directory, &index_id),
        binary_id,
        &index_id,
    )
    .ok()
    .filter(|(_, manifest)| {
        (manifest.metadata.format != crate::xbe::FORMAT
            || manifest.xbe_discovery_version == Some(XBE_CODE_INDEX_DISCOVERY_VERSION))
            && (manifest.large_pe_imports
                || manifest.metadata.format != "pe"
                || !crate::store::large_pe_imports(root, binary_id))
            && (!x86_64_stub_discovery(&manifest.metadata.format, &manifest.metadata.architecture)
                || manifest.x86_64_discovery_version == Some(X86_64_CODE_INDEX_DISCOVERY_VERSION))
            && (!later_elf_discovery(&manifest.metadata.format, &manifest.metadata.architecture)
                || manifest.later_elf_discovery_version
                    == Some(LATER_ELF_CODE_INDEX_DISCOVERY_VERSION))
            && (!searches_frame_starts(&manifest.metadata.format, &manifest.metadata.architecture)
                || manifest.frame_starts_discovery_version
                    == Some(FRAME_STARTS_CODE_INDEX_DISCOVERY_VERSION))
            && (manifest.metadata.format != "pe"
                || manifest.pe_names_version == Some(PE_NAMES_CODE_INDEX_VERSION)
                || !refused_pe_tables(directory))
            && (manifest.metadata.format != "macho"
                || manifest.macho_section_names
                || !crate::macho_section_names::stored_input_has_them(root, binary_id))
            && (manifest.raw_arm_starts
                || !crate::discovery::raw_arm_index(
                    &manifest.metadata.format,
                    &manifest.metadata.architecture,
                ))
            && (manifest.elf_header_left_out
                || manifest.metadata.format != "elf"
                || !started_at_elf_header(directory))
            && (!is_pe_i386(&manifest.metadata.format, &manifest.metadata.architecture)
                || manifest.pe_i386_discovery_version == Some(PE_I386_CODE_INDEX_DISCOVERY_VERSION))
            && !(manifest.metadata.format == "elf"
                && manifest.metadata.architecture == "mips"
                && crate::mips::is_r5900_file(&directory.join("input.bin")))
            && (!crate::elf_relr::reads(&manifest.metadata.format, &manifest.metadata.architecture)
                || manifest.elf_relr_version == Some(crate::elf_relr::VERSION)
                || crate::elf_relr::StoredInput::in_directory(directory)
                    == crate::elf_relr::StoredInput::Plain)
    })
    .map(|(file, manifest)| CodeIndex {
        file_bytes: file.metadata().map_or(0, |stat| stat.len()),
        index_id,
        metadata: manifest.metadata,
        built: false,
    }))
}

fn build(root: &Path, directory: &Path, binary_id: &str, image: &Image) -> Result<CodeIndex> {
    let limits = DiscoveryLimits::default();
    let (discovery, decoded) = discover_with_decoded(image, limits);
    let Discovery {
        status: discovery_status,
        candidates,
        inferred_macho_data,
        unexplored_ranges,
        decoded_instructions,
        decoded_bytes,
        warnings,
        limits_reached,
        ..
    } = discovery;
    let mut coverage = CodeIndexCoverage {
        discovery_status,
        limits_reached,
        function_count: candidates.len() as u64,
        decoded_instructions: decoded_instructions as u64,
        decoded_bytes: decoded_bytes as u64,
        unexplored_range_count: unexplored_ranges.len() as u64,
        unexplored_bytes: unexplored_ranges.iter().fold(0, |total, range| {
            total + range.end.saturating_sub(range.start)
        }),
        references: 0,
        call_references: 0,
        jump_references: 0,
        slot_references: 0,
        data_references: 0,
        pointer_references: 0,
        intra_function_branches: 0,
        indirect_sites: 0,
        unmapped_targets: 0,
        unreadable_instructions: 0,
        budget_limited: false,
        warnings,
    };
    drop(unexplored_ranges);
    let mapped = mapped_ranges(image);
    let base = mapped.first().map_or(0, |range| range.start);
    let wide = mapped
        .last()
        .is_some_and(|range| range.end - base > u64::from(u32::MAX));
    let isa = InstructionSet::for_image(image);

    let staging = Materialization::new(root)?;
    let by_source_path = staging.directory().join("by-source");
    let mut rows = Rows {
        staging: staging.directory(),
        by_source: SectionWriter::new(BufWriter::new(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&by_source_path)?,
        )),
        base,
        wide,
        run: Vec::new(),
        runs: Vec::new(),
        count: 0,
        limited: false,
    };
    let mut reference_walk_unsupported = false;
    match isa {
        Some(isa) if isa.arm_mode().is_none() => {
            let pointers = code_pointers(image, isa, &decoded, &inferred_macho_data, &mut coverage);
            let mut walk = Walk {
                image,
                isa,
                candidates: &candidates,
                mapped,
                coverage,
                rows,
                x86_data: x86_data::Detector::default(),
                owner: 0,
                pointers: pointers.into_iter().peekable(),
            };
            walk.run(&decoded, &inferred_macho_data)?;
            coverage = walk.coverage;
            rows = walk.rows;
        }
        Some(_) => {
            reference_walk_unsupported = true;
            coverage
                .warnings
                .push("references are not extracted from ARM32 code".into());
        }
        None => {}
    }
    drop(decoded);
    // A call through a slot of the part that was not read is listed as one
    // through a plain slot.
    let imports_partial = match image.pe_import_index() {
        Ok(Some(imports)) => imports.incomplete(),
        _ => None,
    };
    if let Some(reason) = imports_partial {
        coverage.warnings.push(format!(
            "{}{reason}; a call or jump through a slot that is not listed as an import may still \
             be one",
            crate::pe_metadata::PARTIAL_IMPORTS_WARNING_PREFIX
        ));
    }
    let imports_partial = imports_partial.is_some();
    coverage.references = rows.count;
    coverage.budget_limited |= rows.limited;
    let status = match discovery_status {
        DiscoveryStatus::Unsupported => CodeIndexStatus::Unsupported,
        DiscoveryStatus::Failed => CodeIndexStatus::Failed,
        DiscoveryStatus::Complete
            if !coverage.budget_limited
                && !reference_walk_unsupported
                && !imports_partial
                && coverage.indirect_sites == 0
                && coverage.unreadable_instructions == 0 =>
        {
            CodeIndexStatus::Complete
        }
        _ => CodeIndexStatus::Partial,
    };

    let temporary = staging.directory().join("index");
    let mut output = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?,
    );
    let by_target = rows.write_by_target(&mut output)?;
    let (by_source_file, by_source) = rows.by_source.finish()?;
    drop(
        by_source_file
            .into_inner()
            .map_err(|error| error.into_error())?,
    );
    io::copy(&mut File::open(&by_source_path)?, &mut output)?;
    let mut functions = SectionWriter::new(&mut output);
    for candidate in &candidates {
        let (end, confidence, source) = candidate
            .extent
            .map_or((0, BoundaryConfidence::Unknown, None), |extent| {
                (extent.end, extent.confidence, Some(extent.source))
            });
        functions.push(candidate.address, |out| {
            out.extend_from_slice(&candidate.address.to_le_bytes());
            out.extend_from_slice(&end.to_le_bytes());
            out.extend([confidence_tag(confidence), source_tag(source)]);
        })?;
    }
    let functions = functions.finish()?.1;
    let manifest = Manifest {
        metadata: CodeIndexMetadata {
            schema_version: CODE_INDEX_SCHEMA_VERSION,
            binary_id: binary_id.to_owned(),
            format: image.info.format.clone(),
            architecture: image.info.architecture.clone(),
            status,
            limits,
            coverage,
        },
        base,
        wide_rows: wide,
        by_target,
        by_source,
        functions,
        xbe_discovery_version: (image.info.format == crate::xbe::FORMAT)
            .then_some(XBE_CODE_INDEX_DISCOVERY_VERSION),
        x86_64_discovery_version: x86_64_stub_discovery(
            &image.info.format,
            &image.info.architecture,
        )
        .then_some(X86_64_CODE_INDEX_DISCOVERY_VERSION),
        later_elf_discovery_version: later_elf_discovery(
            &image.info.format,
            &image.info.architecture,
        )
        .then_some(LATER_ELF_CODE_INDEX_DISCOVERY_VERSION),
        frame_starts_discovery_version: searches_frame_starts(
            &image.info.format,
            &image.info.architecture,
        )
        .then_some(FRAME_STARTS_CODE_INDEX_DISCOVERY_VERSION),
        pe_i386_discovery_version: is_pe_i386(&image.info.format, &image.info.architecture)
            .then_some(PE_I386_CODE_INDEX_DISCOVERY_VERSION),
        elf_relr_version: crate::elf_relr::reads(&image.info.format, &image.info.architecture)
            .then_some(crate::elf_relr::VERSION),
        large_pe_imports: image.info.format == "pe"
            && crate::store::large_pe_imports(root, binary_id),
        elf_header_left_out: image.info.format == "elf" && started_at_elf_header(directory),
        pe_names_version: (image.info.format == "pe").then_some(PE_NAMES_CODE_INDEX_VERSION),
        macho_section_names: image.info.format == "macho"
            && crate::macho_section_names::stored_input_has_them(root, binary_id),
        raw_arm_starts: crate::discovery::raw_arm_index(
            &image.info.format,
            &image.info.architecture,
        ),
    };
    let encoded = serde_json::to_vec(&manifest)?;
    ensure!(
        encoded.len() as u64 <= MAX_MANIFEST_BYTES,
        "code index manifest exceeds its size limit"
    );
    let index_id = digest(&encoded);
    output.write_all(&encoded)?;
    output.write_all(&(encoded.len() as u64).to_le_bytes())?;
    output.write_all(TRAILER_MAGIC)?;
    output.flush()?;
    // The index is derived data that every read verifies against its
    // digests, and a file a crash left torn is rebuilt under the same name.
    // It is therefore published without waiting for a disk flush.
    let file = output.into_inner().map_err(|error| error.into_error())?;
    let file_bytes = file.metadata()?.len();
    drop(file);
    let path = index_path(directory, &index_id);
    match crate::store::publish_new(&temporary, &path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            // The ID names the content. A damaged file of that name is
            // replaced; an intact one is the index that was just built.
            if verify_file(root, &path, binary_id, &index_id).is_err() {
                fs::remove_file(&path)?;
                crate::store::publish_new(&temporary, &path)
                    .context("replacing damaged code index")?;
            }
        }
        Err(error) => return Err(error).context("publishing code index"),
    }
    Ok(CodeIndex {
        index_id,
        metadata: manifest.metadata,
        built: true,
        file_bytes,
    })
}

fn open_index(
    root: &Path,
    path: &Path,
    binary_id: &str,
    index_id: &str,
) -> Result<(File, Manifest)> {
    let stat = fs::symlink_metadata(path)?;
    ensure!(
        !is_redirect(&stat) && stat.is_file(),
        "invalid code index file"
    );
    let mut file = File::open(path)?;
    crate::store::trust::admit_local_cached_file(root, path, &file)?;
    let length = file.metadata()?.len();
    ensure!(length >= TRAILER_BYTES, "truncated code index");
    file.seek(SeekFrom::Start(length - TRAILER_BYTES))?;
    let mut trailer = [0; TRAILER_BYTES as usize];
    file.read_exact(&mut trailer)?;
    ensure!(&trailer[8..] == TRAILER_MAGIC, "invalid code index trailer");
    let manifest_bytes = u64::from_le_bytes(trailer[..8].try_into()?);
    ensure!(
        (1..=MAX_MANIFEST_BYTES).contains(&manifest_bytes)
            && manifest_bytes <= length - TRAILER_BYTES,
        "invalid code index manifest size"
    );
    let manifest_at = length - TRAILER_BYTES - manifest_bytes;
    file.seek(SeekFrom::Start(manifest_at))?;
    let mut bytes = vec![0; manifest_bytes as usize];
    file.read_exact(&mut bytes)?;
    ensure!(
        digest(&bytes) == index_id,
        "code index manifest digest mismatch"
    );
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    let ordered = |chunks: &[Chunk], rows: u64| {
        chunks.len() as u64 == rows.div_ceil(ROWS_PER_CHUNK as u64)
            && chunks.iter().all(|chunk| chunk.first <= chunk.last)
            && chunks.windows(2).all(|pair| pair[0].last <= pair[1].first)
    };
    ensure!(
        manifest.metadata.schema_version == CODE_INDEX_SCHEMA_VERSION
            && manifest.metadata.binary_id == binary_id
            && manifest.references() <= MAX_REFERENCES
            && manifest.metadata.coverage.function_count
                <= crate::discovery::MAX_DISCOVERY_CANDIDATES as u64
            && ordered(&manifest.by_target, manifest.references())
            && ordered(&manifest.by_source, manifest.references())
            && ordered(
                &manifest.functions,
                manifest.metadata.coverage.function_count
            )
            && manifest.sections_bytes() == manifest_at,
        "invalid code index manifest"
    );
    Ok((file, manifest))
}

/// Read every chunk of a stored index against its digest.
fn verify_file(root: &Path, path: &Path, binary_id: &str, index_id: &str) -> Result<()> {
    let (file, manifest) = open_index(root, path, binary_id, index_id)?;
    let mut reader = Reader {
        file,
        manifest,
        functions: HashMap::new(),
    };
    for section in [Section::ByTarget, Section::BySource] {
        for chunk in 0..reader.manifest.by_target.len() {
            reader.rows(section, chunk)?;
        }
    }
    for chunk in 0..reader.manifest.functions.len() {
        reader.function_chunk(chunk)?;
        reader.functions.clear();
    }
    Ok(())
}

/// Verify every chunk of a stored index. A failure means the file is damaged
/// and [`rebuild`] replaces it.
pub fn verify(root: &Path, binary_id: &str, index_id: &str) -> Result<()> {
    validate_binary_id(binary_id)?;
    validate_binary_id(index_id)?;
    let directory = object_directory(root, binary_id, false)?;
    verify_file(root, &index_path(&directory, index_id), binary_id, index_id)
}

/// Build the index again and replace a stored file that fails verification.
/// The index ID of an unchanged binary is the same as before.
pub fn rebuild(root: &Path, binary_id: &str) -> Result<CodeIndex> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    ensure_store_directory(root, &directory)?;
    let lock = crate::sweep::open_lock(
        &directory.join(format!("code-index-v{CODE_INDEX_DISCOVERY_VERSION}.lock")),
    )?;
    lock.lock()?;
    let _ = fs::remove_file(pointer_path(&directory));
    drop(lock);
    build_or_open(root, binary_id)
}

fn open(root: &Path, binary_id: &str, index_id: &str) -> Result<(File, Manifest)> {
    validate_binary_id(binary_id)?;
    validate_binary_id(index_id)?;
    let directory = object_directory(root, binary_id, false)?;
    open_index(root, &index_path(&directory, index_id), binary_id, index_id)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Section {
    ByTarget,
    BySource,
}

/// Reads verified chunks of one open index. A query keeps the chunks it
/// already read, which are few.
struct Reader {
    file: File,
    manifest: Manifest,
    functions: HashMap<usize, Vec<IndexedFunction>>,
}

impl Reader {
    fn rows(&mut self, section: Section, chunk: usize) -> Result<Vec<Row>> {
        let manifest = &self.manifest;
        let (chunks, section_offset) = match section {
            Section::ByTarget => (&manifest.by_target, 0),
            Section::BySource => (&manifest.by_source, manifest.by_source_offset()),
        };
        let row_bytes = manifest.row_bytes();
        let first_row = (chunk * ROWS_PER_CHUNK) as u64;
        let count = (manifest.references() - first_row).min(ROWS_PER_CHUNK as u64) as usize;
        let mut bytes = vec![0; count * row_bytes];
        self.file.seek(SeekFrom::Start(
            section_offset + first_row * row_bytes as u64,
        ))?;
        self.file.read_exact(&mut bytes)?;
        let index = &chunks[chunk];
        ensure!(
            digest(&bytes) == index.sha256,
            "code index chunk digest mismatch"
        );
        let rows = bytes
            .chunks_exact(row_bytes)
            .map(|raw| decode_row(raw, manifest.base, manifest.wide_rows))
            .collect::<Result<Vec<_>>>()?;
        let key = |row: &Row| match section {
            Section::ByTarget => (row.target, row.source),
            Section::BySource => (row.source, row.target),
        };
        ensure!(
            rows.first().is_some_and(|row| key(row).0 == index.first)
                && rows.last().is_some_and(|row| key(row).0 == index.last)
                && rows.windows(2).all(|pair| key(&pair[0]) <= key(&pair[1])),
            "code index chunk order disagrees with its manifest"
        );
        Ok(rows)
    }

    fn function_chunk(&mut self, chunk: usize) -> Result<&[IndexedFunction]> {
        if !self.functions.contains_key(&chunk) {
            let manifest = &self.manifest;
            let total = manifest.metadata.coverage.function_count;
            let first_row = (chunk * ROWS_PER_CHUNK) as u64;
            let count = (total - first_row).min(ROWS_PER_CHUNK as u64) as usize;
            let mut bytes = vec![0; count * FUNCTION_ROW_BYTES];
            self.file.seek(SeekFrom::Start(
                manifest.functions_offset() + first_row * FUNCTION_ROW_BYTES as u64,
            ))?;
            self.file.read_exact(&mut bytes)?;
            let index = &manifest.functions[chunk];
            ensure!(
                digest(&bytes) == index.sha256,
                "code index function chunk digest mismatch"
            );
            let rows = bytes
                .chunks_exact(FUNCTION_ROW_BYTES)
                .enumerate()
                .map(|(row, raw)| decode_function(raw, first_row + row as u64))
                .collect::<Result<Vec<_>>>()?;
            ensure!(
                rows.first().is_some_and(|row| row.entry == index.first)
                    && rows.last().is_some_and(|row| row.entry == index.last)
                    && rows.windows(2).all(|pair| pair[0].entry < pair[1].entry),
                "code index function order disagrees with its manifest"
            );
            self.functions.insert(chunk, rows);
        }
        Ok(&self.functions[&chunk])
    }

    fn function(&mut self, index: u64) -> Result<IndexedFunction> {
        let chunk = self.function_chunk(index as usize / ROWS_PER_CHUNK)?;
        Ok(chunk[index as usize % ROWS_PER_CHUNK])
    }

    /// The number of functions whose entry is at or below `address`.
    fn functions_at_or_below(&mut self, address: u64) -> Result<u64> {
        let chunk = self
            .manifest
            .functions
            .partition_point(|chunk| chunk.first <= address);
        let Some(chunk) = chunk.checked_sub(1) else {
            return Ok(0);
        };
        let rows = self.function_chunk(chunk)?;
        Ok((chunk * ROWS_PER_CHUNK) as u64
            + rows.partition_point(|row| row.entry <= address) as u64)
    }

    /// The innermost function whose attributed range contains `address`.
    fn containing(&mut self, address: u64) -> Result<Option<IndexedFunction>> {
        let below = self.functions_at_or_below(address)?;
        for index in (below.saturating_sub(MAX_ENCLOSING_SCAN as u64)..below).rev() {
            let function = self.function(index)?;
            if function.end.is_some_and(|end| address < end) {
                return Ok(Some(function));
            }
        }
        Ok(None)
    }

    /// Row positions `[first, end)` of one section whose key is in `keys`.
    fn positions(&mut self, section: Section, keys: Range<u64>) -> Result<Range<u64>> {
        let chunks = match section {
            Section::ByTarget => &self.manifest.by_target,
            Section::BySource => &self.manifest.by_source,
        };
        if keys.start >= keys.end {
            return Ok(0..0);
        }
        let first = chunks.partition_point(|chunk| chunk.last < keys.start);
        let after = chunks.partition_point(|chunk| chunk.first < keys.end);
        if first >= after {
            return Ok(0..0);
        }
        let key = |row: &Row| match section {
            Section::ByTarget => row.target,
            Section::BySource => row.source,
        };
        let head = self.rows(section, first)?;
        let start = (first * ROWS_PER_CHUNK) as u64
            + head.partition_point(|row| key(row) < keys.start) as u64;
        let last = after - 1;
        let tail = if last == first {
            head
        } else {
            self.rows(section, last)?
        };
        let end =
            (last * ROWS_PER_CHUNK) as u64 + tail.partition_point(|row| key(row) < keys.end) as u64;
        Ok(start..end.max(start))
    }

    fn page(
        mut self,
        index_id: &str,
        section: Section,
        query: Range<u64>,
        kinds: Option<&[CodeReferenceKind]>,
        offset: u64,
        limit: usize,
    ) -> Result<CodeReferencePage> {
        ensure!(
            (1..=MAX_CODE_INDEX_PAGE).contains(&limit),
            "code reference page limit must be 1..={MAX_CODE_INDEX_PAGE}"
        );
        let positions = self.positions(section, query.clone())?;
        let mut references = Vec::new();
        let mut matched = 0_u64;
        let mut chunk_rows: Option<(usize, Vec<Row>)> = None;
        for position in positions {
            let chunk = position as usize / ROWS_PER_CHUNK;
            if chunk_rows
                .as_ref()
                .is_none_or(|(loaded, _)| *loaded != chunk)
            {
                chunk_rows = Some((chunk, self.rows(section, chunk)?));
            }
            let row =
                chunk_rows.as_ref().expect("chunk is loaded").1[position as usize % ROWS_PER_CHUNK];
            let kind = CodeReferenceKind::from_tag(row.kind)?;
            if kinds.is_some_and(|kinds| !kinds.contains(&kind)) {
                continue;
            }
            if matched >= offset && references.len() < limit {
                references.push(CodeReference {
                    kind,
                    source: row.source,
                    target: row.target,
                    size: row.size,
                    function: self.containing(row.source)?,
                });
            }
            matched += 1;
        }
        ensure!(offset <= matched, "code reference offset exceeds the total");
        let next = offset + references.len() as u64;
        Ok(CodeReferencePage {
            index_id: index_id.to_owned(),
            status: self.manifest.metadata.status,
            query,
            offset,
            total: matched,
            next_offset: (next < matched).then_some(next),
            references,
        })
    }
}

fn reader(root: &Path, binary_id: &str, index_id: &str) -> Result<Reader> {
    let (file, manifest) = open(root, binary_id, index_id)?;
    Ok(Reader {
        file,
        manifest,
        functions: HashMap::new(),
    })
}

/// Read the metadata of a stored index without building anything.
pub fn describe(root: &Path, binary_id: &str, index_id: &str) -> Result<CodeIndex> {
    let (file, manifest) = open(root, binary_id, index_id)?;
    Ok(CodeIndex {
        index_id: index_id.to_owned(),
        metadata: manifest.metadata,
        built: false,
        file_bytes: file.metadata()?.len(),
    })
}

/// References to one exact address, in source order. `kinds` restricts the
/// answer; `None` returns every kind. `total` counts the matching rows.
pub fn references_to(
    root: &Path,
    binary_id: &str,
    index_id: &str,
    target: u64,
    kinds: Option<&[CodeReferenceKind]>,
    offset: u64,
    limit: usize,
) -> Result<CodeReferencePage> {
    let query = target..target.checked_add(1).context("target address overflow")?;
    reader(root, binary_id, index_id)?.page(
        index_id,
        Section::ByTarget,
        query,
        kinds,
        offset,
        limit,
    )
}

/// Calls, and jumps that leave their function, to one exact address,
/// including transfers through it when it is an import or other slot.
pub fn callers_of(
    root: &Path,
    binary_id: &str,
    index_id: &str,
    target: u64,
    offset: u64,
    limit: usize,
) -> Result<CodeReferencePage> {
    const CALL_LIKE: [CodeReferenceKind; 6] = [
        CodeReferenceKind::Call,
        CodeReferenceKind::Jump,
        CodeReferenceKind::ImportCall,
        CodeReferenceKind::ImportJump,
        CodeReferenceKind::SlotCall,
        CodeReferenceKind::SlotJump,
    ];
    references_to(
        root,
        binary_id,
        index_id,
        target,
        Some(&CALL_LIKE),
        offset,
        limit,
    )
}

/// References whose source lies in the function that contains `address`,
/// in source order. Fails when no indexed function range contains it.
pub fn references_from(
    root: &Path,
    binary_id: &str,
    index_id: &str,
    address: u64,
    kinds: Option<&[CodeReferenceKind]>,
    offset: u64,
    limit: usize,
) -> Result<CodeReferencePage> {
    let mut reader = reader(root, binary_id, index_id)?;
    let function = reader
        .containing(address)?
        .with_context(|| format!("no indexed function range contains 0x{address:x}"))?;
    let end = function.end.context("the function has no recorded end")?;
    reader.page(
        index_id,
        Section::BySource,
        function.entry..end,
        kinds,
        offset,
        limit,
    )
}

/// Calls and outgoing jumps made by the function that contains `address`.
pub fn callees_of(
    root: &Path,
    binary_id: &str,
    index_id: &str,
    address: u64,
    offset: u64,
    limit: usize,
) -> Result<CodeReferencePage> {
    const CALL_LIKE: [CodeReferenceKind; 6] = [
        CodeReferenceKind::Call,
        CodeReferenceKind::Jump,
        CodeReferenceKind::ImportCall,
        CodeReferenceKind::ImportJump,
        CodeReferenceKind::SlotCall,
        CodeReferenceKind::SlotJump,
    ];
    references_from(
        root,
        binary_id,
        index_id,
        address,
        Some(&CALL_LIKE),
        offset,
        limit,
    )
}

/// The innermost indexed function whose attributed range contains `address`.
/// The lookup reads one chunk of function rows per 4,096 entries examined.
pub fn function_containing(
    root: &Path,
    binary_id: &str,
    index_id: &str,
    address: u64,
) -> Result<Option<IndexedFunction>> {
    reader(root, binary_id, index_id)?.containing(address)
}

/// A page of indexed functions in entry order.
pub fn functions(
    root: &Path,
    binary_id: &str,
    index_id: &str,
    offset: u64,
    limit: usize,
) -> Result<FunctionPage> {
    ensure!(
        (1..=MAX_CODE_INDEX_PAGE).contains(&limit),
        "function page limit must be 1..={MAX_CODE_INDEX_PAGE}"
    );
    let mut reader = reader(root, binary_id, index_id)?;
    let total = reader.manifest.metadata.coverage.function_count;
    ensure!(offset <= total, "function page offset exceeds the total");
    let end = offset.saturating_add(limit as u64).min(total);
    let functions = (offset..end)
        .map(|index| reader.function(index))
        .collect::<Result<Vec<_>>>()?;
    Ok(FunctionPage {
        index_id: index_id.to_owned(),
        status: reader.manifest.metadata.status,
        offset,
        total,
        next_offset: (end < total).then_some(end),
        functions,
    })
}

#[test]
fn mixed_fileset_code_index_redecodes_and_reopens_under_its_own_id() -> Result<()> {
    let scratch = crate::strings::fixtures::Scratch::new("mixed-code-index");
    let root = &scratch.0;
    let (mut bytes, entry) = crate::image::fileset_starts::tests::cssc_kernel(0xc000_000c);
    // UMAX W9, W9, W10 followed by CBGT X3, X2 back to the function
    // start. Discovery and the reference walk must agree on both words.
    bytes[0x4004..0x4008].copy_from_slice(&0xf402_3fe3_u32.to_le_bytes());
    let parent = crate::native_view::publish(root, &bytes)?;
    let v1 = [
        b"ZWFSV001".as_slice(),
        parent.binary_id.as_bytes(),
        &0_u64.to_le_bytes(),
    ]
    .concat();
    let original = crate::native_view::publish(root, &v1)?;
    let (mixed, _) = crate::fileset_view::select(root, &parent.path, &parent.binary_id, 0)?;
    let ordinary_source = ImageSource::Fileset {
        parent: parent.path.clone(),
        ordinal: 0,
    };
    let mixed_source = ImageSource::FilesetX1 {
        parent: parent.path.clone(),
        ordinal: 0,
    };
    for (binary_id, wrong_source) in [
        (&mixed.binary_id, ordinary_source),
        (&original.binary_id, mixed_source),
    ] {
        let error = build_or_open_with_source(root, binary_id, || Ok(wrong_source))
            .expect_err("mismatched fileset decoder");
        assert_eq!(
            error.to_string(),
            "resolved fileset does not match its binary ID"
        );
    }
    // Neither rejected build may have left an index for a later reader.
    let old = build_or_open(root, &original.binary_id)?;
    let new = build_or_open(root, &mixed.binary_id)?;
    assert!(old.built && new.built);
    assert_ne!(old.index_id, new.index_id);
    assert_eq!(old.metadata.coverage.jump_references, 0);
    assert_eq!(new.metadata.coverage.unreadable_instructions, 0);
    assert_eq!(new.metadata.coverage.jump_references, 1);
    for index in [&old, &new] {
        let binary_id = &index.metadata.binary_id;
        let reopened = build_or_open(root, binary_id)?;
        assert!(!reopened.built);
        assert_eq!(reopened.index_id, index.index_id);
        assert_eq!(reopened.metadata, index.metadata);
    }
    let kind = CodeReferenceKind::ConditionalBranch;
    let page = references_to(
        root,
        &mixed.binary_id,
        &new.index_id,
        entry,
        Some(&[kind]),
        0,
        1,
    )?;
    assert_eq!(page.total, 1);
    assert_eq!(page.references[0].source, entry + 4);
    assert_eq!(page.references[0].target, entry);
    Ok(())
}

/// Store `index` with the manifest an earlier build wrote. Returns its ID
/// and the manifest's text.
#[cfg(test)]
fn store_older(
    root: &Path,
    index: &CodeIndex,
    older: impl FnOnce(&mut Manifest),
) -> Result<(String, String)> {
    let directory = object_directory(root, &index.metadata.binary_id, false)?;
    let bytes = fs::read(index_path(&directory, &index.index_id))?;
    let trailer = bytes.len() - TRAILER_BYTES as usize;
    let length = u64::from_le_bytes(bytes[trailer..trailer + 8].try_into()?) as usize;
    let mut manifest: Manifest = serde_json::from_slice(&bytes[trailer - length..trailer])?;
    older(&mut manifest);
    let encoded = serde_json::to_vec(&manifest)?;
    let id = digest(&encoded);
    let mut old = bytes[..trailer - length].to_vec();
    old.extend_from_slice(&encoded);
    old.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
    old.extend_from_slice(TRAILER_MAGIC);
    fs::remove_file(index_path(&directory, &index.index_id))?;
    fs::write(index_path(&directory, &id), old)?;
    fs::remove_file(pointer_path(&directory))?;
    fs::write(pointer_path(&directory), &id)?;
    Ok((id, String::from_utf8(encoded)?))
}

/// Put an index that a release up to 0.2.6 made of a PE image in the place of
/// `index`. Returns its ID.
#[cfg(test)]
pub(crate) fn store_without_pe_names_version(root: &Path, index: &CodeIndex) -> Result<String> {
    let (id, text) = store_older(root, index, |manifest| {
        assert_eq!(manifest.pe_names_version, Some(PE_NAMES_CODE_INDEX_VERSION));
        manifest.pe_names_version = None;
    })?;
    assert!(!text.contains("pe_names"));
    Ok(id)
}

/// Put an index that a release up to 0.2.6 made of a Mach-O image in the
/// place of `index`. Returns its ID.
#[cfg(test)]
pub(crate) fn store_without_macho_section_names(root: &Path, index: &CodeIndex) -> Result<String> {
    let (id, text) = store_older(root, index, |manifest| manifest.macho_section_names = false)?;
    assert!(!text.contains("macho_section_names"));
    Ok(id)
}

/// Put an index that a release up to 0.2.6 made of a raw ARM32 view in the
/// place of `index`.
#[cfg(test)]
pub(crate) fn store_without_raw_arm_starts(root: &Path, index: &CodeIndex) -> Result<()> {
    let (_, text) = store_older(root, index, |manifest| manifest.raw_arm_starts = false)?;
    assert!(!text.contains("raw_arm_starts"));
    Ok(())
}

/// An index that took the file header of a library for code is built again;
/// one of an image whose header no code maps keeps its ID.
#[test]
fn an_index_with_an_elf_header_as_code_is_rebuilt() -> Result<()> {
    use crate::discovery::elf_header::tests::{CODE, library};

    for (entry, header) in [(0, true), (0x40_0080, false)] {
        let scratch = crate::strings::fixtures::Scratch::new("elf-header-code-index");
        let root = &scratch.0;
        let file = library(entry, 0x40_0000, &CODE);
        let binary_id = crate::native_view::publish(root, &file)?.binary_id;
        let first = build_or_open(root, &binary_id)?;
        assert!(!build_or_open(root, &binary_id)?.built);
        let (old, text) = store_older(root, &first, |manifest| {
            assert_eq!(manifest.elf_header_left_out, header);
            manifest.elf_header_left_out = false;
        })?;
        assert!(!text.contains("elf_header"));
        assert_eq!(old != first.index_id, header);
        let again = build_or_open(root, &binary_id)?;
        assert_eq!((again.built, again.index_id), (header, first.index_id));
    }
    Ok(())
}

/// The references of a function that only a register reaches are in the
/// index of a MIPS or SPARC program; one built before such functions were
/// found is built again.
#[test]
fn an_index_without_the_functions_found_by_their_opening_is_rebuilt() -> Result<()> {
    use crate::discovery::frame_starts_tests::{mips, sparc64};

    // The entry returns; behind it a function that calls it.
    let programs = [
        (
            mips(&[0x03e0_0008, 0, 0x27bd_ffe0, 0xafbf_001c, 0x0c10_0000, 0]),
            0x40_0010,
        ),
        (
            sparc64(&[
                0x81c3_e008,
                0x0100_0000,
                0x9de3_bf50,
                0x7fff_fffd,
                0x0100_0000,
            ]),
            0x40_000c,
        ),
    ];
    for (bytes, source) in programs {
        let scratch = crate::strings::fixtures::Scratch::new("frame-starts-code-index");
        let root = &scratch.0;
        let binary_id = crate::native_view::publish(root, &bytes)?.binary_id;
        let first = build_or_open(root, &binary_id)?;
        assert!(first.built);
        assert!(!build_or_open(root, &binary_id)?.built);
        let page = references_to(
            root,
            &binary_id,
            &first.index_id,
            0x40_0000,
            Some(&[CodeReferenceKind::Call]),
            0,
            10,
        )?;
        assert_eq!(page.references.len(), 1);
        assert_eq!(page.references[0].source, source);
        let (old, text) = store_older(root, &first, |manifest| {
            manifest.frame_starts_discovery_version = None;
        })?;
        assert!(!text.contains("frame_starts"));
        assert_ne!(old, first.index_id);
        let again = build_or_open(root, &binary_id)?;
        assert!(again.built);
        assert_eq!(again.index_id, first.index_id);
    }
    Ok(())
}

/// A call to a hot-patchable function of 32-bit Windows code is one from the
/// function that starts at the `mov edi, edi` before it; an index built when
/// that function started two bytes late is built again.
#[test]
fn an_index_with_late_starts_of_hot_patchable_functions_is_rebuilt() -> Result<()> {
    let scratch = crate::strings::fixtures::Scratch::new("hotpatch-code-index");
    let root = &scratch.0;
    // ret; and: mov edi, edi; push ebp; mov ebp, esp; call +0; pop ebp; ret
    let bytes = crate::discovery::padding_tests::pe32_with_code(&[
        (0x00, &[0xc3]),
        (
            0x10,
            &[
                0x8b, 0xff, 0x55, 0x8b, 0xec, 0xe8, 0xe6, 0xff, 0xff, 0xff, 0x5d, 0xc3,
            ],
        ),
    ]);
    let binary_id = crate::native_view::publish(root, &bytes)?.binary_id;
    let first = build_or_open(root, &binary_id)?;
    assert!(first.built);
    assert!(!build_or_open(root, &binary_id)?.built);
    let calls = Some(&[CodeReferenceKind::Call][..]);
    let page = references_to(root, &binary_id, &first.index_id, 0x40_1000, calls, 0, 10)?;
    assert_eq!(page.references.len(), 1);
    assert_eq!(page.references[0].source, 0x40_1015);
    let function = page.references[0].function.as_ref();
    assert_eq!(function.map(|function| function.entry), Some(0x40_1010));
    let (old, text) = store_older(root, &first, |manifest| {
        manifest.pe_i386_discovery_version = None;
    })?;
    assert!(!text.contains("pe_i386"));
    assert_ne!(old, first.index_id);
    let again = build_or_open(root, &binary_id)?;
    assert!(again.built);
    assert_eq!(again.index_id, first.index_id);
    Ok(())
}

/// In an i386 ELF image a call that only reads its own address starts no
/// function. An index stored before that was known is built again.
#[test]
fn an_i386_index_with_functions_behind_own_address_reads_is_rebuilt() -> Result<()> {
    use crate::function_index::i386_elf::{Function, Linkage, Starts, addresses, image};
    // call +0; pop ebx; ret
    const CODE: [Function; 1] = [("reads_itself", &|code| {
        code.put(&[0xe8, 0, 0, 0, 0, 0x5b, 0xc3]);
    })];
    let scratch = crate::strings::fixtures::Scratch::new("i386-code-index");
    let root = &scratch.0;
    let bytes = image(Linkage::Independent, false, Starts::Both, &CODE);
    let start = u64::from(addresses(Linkage::Independent, &CODE)[0]);
    let binary_id = crate::native_view::publish(root, &bytes)?.binary_id;
    let first = build_or_open(root, &binary_id)?;
    assert!(first.built);
    assert_eq!(first.metadata.coverage.call_references, 0);
    let page = functions(root, &binary_id, &first.index_id, 0, MAX_CODE_INDEX_PAGE)?;
    let listed = |entry: u64| {
        page.functions
            .iter()
            .any(|function| function.entry == entry)
    };
    assert!(listed(start) && !listed(start + 5));
    assert!(!build_or_open(root, &binary_id)?.built);
    let (old, text) = store_older(root, &first, |manifest| {
        manifest.later_elf_discovery_version = None;
    })?;
    assert!(!text.contains("later_elf"));
    assert_ne!(old, first.index_id);
    let reopened = build_or_open(root, &binary_id)?;
    assert!(reopened.built);
    assert_eq!(reopened.index_id, first.index_id);
    Ok(())
}

/// The same in x86-64 ELF and PE images: 0.2.4 stored their indexes with a
/// function behind each such call.
#[test]
fn an_x86_64_index_with_functions_behind_own_address_reads_is_rebuilt() -> Result<()> {
    let elf = &include_bytes!("../tests/fixtures/own_address/x86_64.elf")[..];
    let pe = &include_bytes!("../tests/fixtures/own_address/x86_64.exe")[..];
    for (bytes, starts, behind) in [
        (elf, [0x40_1000, 0x40_1040], 5),
        (pe, [0x1_4000_1000, 0x1_4000_1050], 9),
    ] {
        let scratch = crate::strings::fixtures::Scratch::new("x86-64-code-index");
        let root = &scratch.0;
        let binary_id = crate::native_view::publish(root, bytes)?.binary_id;
        let first = build_or_open(root, &binary_id)?;
        assert!(first.built);
        let page = functions(root, &binary_id, &first.index_id, 0, MAX_CODE_INDEX_PAGE)?;
        let listed = |entry: u64| {
            page.functions
                .iter()
                .any(|function| function.entry == entry)
        };
        for start in starts {
            assert!(listed(start) && !listed(start + behind), "0x{start:x}");
        }
        assert!(!build_or_open(root, &binary_id)?.built);
        let (old, _) = store_older(root, &first, |manifest| {
            // That of 0.2.4.
            manifest.x86_64_discovery_version = Some(4);
        })?;
        assert_ne!(old, first.index_id);
        let reopened = build_or_open(root, &binary_id)?;
        assert!(reopened.built);
        assert_eq!(reopened.index_id, first.index_id);
    }
    Ok(())
}

/// An index stored before the packed relative relocations were read is
/// built again for an image that has them, and kept for one that has not.
/// Without the input nobody can tell, so such an index is refused, while
/// one that names what it was built with is still answered.
#[test]
fn an_index_from_before_the_packed_relocations_is_rebuilt_only_with_them() -> Result<()> {
    use crate::elf_relr::tests::{CODE, DATA, Elf};

    /// Store `index` as the build before `elf_relr` wrote it.
    fn age(root: &Path, index: &CodeIndex) -> Result<String> {
        let (id, text) = store_older(root, index, |manifest| manifest.elf_relr_version = None)?;
        assert!(!text.contains("elf_relr"));
        Ok(id)
    }

    let scratch = crate::strings::fixtures::Scratch::new("relr-code-index");
    let root = &scratch.0;
    let packed = Elf::packed(&[DATA]).word(DATA, CODE).bytes();
    let plain = Elf::unpacked(&[(DATA, CODE)]).bytes();
    for (bytes, has_table) in [(packed, true), (plain, false)] {
        let binary_id = crate::native_view::publish(root, &bytes)?.binary_id;
        let first = build_or_open(root, &binary_id)?;
        assert!(first.built);
        assert!(first.metadata.coverage.pointer_references > 0);
        assert!(!build_or_open(root, &binary_id)?.built);
        let input = object_directory(root, &binary_id, false)?.join("input.bin");
        let aside = root.join("input-aside");
        fs::rename(&input, &aside)?;
        let detached = build_or_open(root, &binary_id)?;
        assert!(!detached.built);
        assert_eq!(detached.index_id, first.index_id);
        let old = age(root, &first)?;
        assert_ne!(old, first.index_id);
        let refused = build_or_open(root, &binary_id).expect_err("an index of unknown age");
        assert!(refused.to_string().contains("no verified input snapshot"));
        fs::rename(&aside, &input)?;
        let reopened = build_or_open(root, &binary_id)?;
        assert_eq!(reopened.built, has_table);
        assert_eq!(
            reopened.index_id,
            if has_table { first.index_id } else { old }
        );
    }
    Ok(())
}
