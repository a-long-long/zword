//! Bounded Mach-O v1 compact-unwind indexes and LSDA cleanup call sites.
//!
//! See LLVM's libunwind compact_unwind_encoding.h for the index and
//! libcxxabi cxa_personality.cpp for the DWARF call-site format. For a function
//! that its row leaves to a frame description, libunwind takes the LSDA and the
//! personality routine from there ([`parse_by_function`]).

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU64;
use std::ops::Range;

use crate::dyld_macho::read_uleb;
use crate::unwind_fragments::{CieCache, Layout, describe_table_with};

pub(crate) const MAX_SECTION_BYTES: usize = 8 * 1024 * 1024;
const MAX_OWNERS: usize = 65_536;
pub(crate) const MAX_OWNER_ROWS: usize = 512;
const MAX_TOTAL_ROWS: usize = 65_536;
const PAGE_BYTES: usize = 4096;
const HAS_LSDA: u32 = 0x4000_0000;
const NOT_FUNCTION_START: u32 = 0x8000_0000;
const PERSONALITY_MASK: u32 = 0x3000_0000;
const MODE_MASK: u32 = 0x0f00_0000;
/// `UNWIND_ARM64_MODE_DWARF`: the row leaves its function to a frame description.
const ARM64_MODE_DWARF: u32 = 0x0300_0000;
const OMIT: u8 = 0xff;
const ULEB128: u8 = 0x01;
// Darwin arm64 DW_EH_PE_indirect | DW_EH_PE_pcrel | DW_EH_PE_sdata4.
const DARWIN_TYPE_ENCODING: u8 = 0x9b;
const NO_SUCH_PERSONALITY: &str = "compact-unwind personality index exceeds the personality array";
const NOT_AN_ENTRY: &str = "non-entry compact-unwind LSDA ownership is unsupported";
const TABLE_OUTSIDE: &str = "LSDA address is outside the original exception table";
pub(crate) const NO_FRAME_DESCRIPTION: &str =
    "the frame description its compact-unwind row refers to was not found";
pub(crate) const FRAME_NAMES_NONE: &str =
    "the compact-unwind index names an exception table and the frame description none";
pub(crate) const FRAME_NAMES_ANOTHER: &str =
    "the compact-unwind index and the frame description name different exception tables";
const DISAGREES: &str = "compact-unwind LSDA descriptor disagrees with its function row";

#[derive(Clone, Copy)]
pub(crate) struct Section<'a> {
    pub(crate) address: u64,
    pub(crate) file_offset: u64,
    pub(crate) bytes: &'a [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Owner {
    pub(crate) start: u64,
    /// Upper bound from the next compact-unwind index row, possibly a sentinel.
    pub(crate) end: u64,
    pub(crate) descriptor_file_offset: u64,
    pub(crate) descriptor_bytes: [u8; 8],
    pub(crate) lsda_address: u64,
    pub(crate) lsda_file_offset: Option<u64>,
    pub(crate) personality: Option<Personality>,
    pub(crate) status: Result<CallSiteTable, &'static str>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Personality {
    pub(crate) slot: u64,
    pub(crate) file_offset: u64,
    pub(crate) bytes: [u8; 4],
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct CallSiteTable {
    pub(crate) rows: Vec<CallSite>,
    pub(crate) type_table_base: Option<u64>,
    pub(crate) header: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CallSite {
    pub(crate) protected_start: u64,
    pub(crate) protected_end: u64,
    pub(crate) landing_pad: Option<u64>,
    pub(crate) action: Option<NonZeroU64>,
    pub(crate) file_offset: u64,
    pub(crate) bytes: Vec<u8>,
}

/// How the rows of a second-level page must be ordered, and how much of the
/// index one row that does not fit makes unreadable.
///
/// A linker writes one row per atom, and an address with several symbols
/// (`_memcmp`, `_bcmp` and `__platform_memcmp` in macOS 27's dyld, an
/// alias of hand-written code) has a row per symbol at one function offset.
/// `objdump --unwind-info` and `dyld_info -unwind` list such runs, and
/// libunwind's lookup (`UnwindCursor::getInfoFromCompactEncodingSection`)
/// finds the entry `e` with `offset(e) <= pc < offset(e + 1)`: the last row
/// of a run governs its address, and the rows before it cover no byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RowOrder {
    /// Strictly increasing offsets: a page with a run of equal offsets is
    /// refused, with the whole index. Every analyzer and discovery rule
    /// before sweep v148 reads the index so.
    Strict,
    /// Nondecreasing offsets, read as libunwind reads them: each run of
    /// equal offsets is its last row. Offsets that decrease are refused.
    Libunwind,
    /// The same order, and each function for itself ([`parse_by_function`]): a
    /// row that leaves its function to a frame description has the exception
    /// table that one names, and a row whose descriptor does not fit makes its
    /// own function doubtful and not the whole index. Mach-O arm64 graphs from
    /// 0.2.7 on read the index so.
    ByFunction,
}

struct FirstLevel {
    function_offset: u32,
    page: usize,
    lsda_index: usize,
}

struct UnwindRow {
    function_offset: u32,
    encoding: u32,
}

struct CompactIndex<'a> {
    bytes: &'a [u8],
    order: RowOrder,
    /// Every function starts at a multiple of this.
    align: u32,
    first_level: Vec<FirstLevel>,
    common: Range<usize>,
    personalities: Range<usize>,
    last_header_byte: usize,
}

fn array_range(
    offset: usize,
    count: usize,
    stride: usize,
    len: usize,
) -> Result<Range<usize>, &'static str> {
    let end = count
        .checked_mul(stride)
        .and_then(|size| offset.checked_add(size))
        .filter(|&end| end <= len)
        .ok_or("compact-unwind array is out of bounds")?;
    if !offset.is_multiple_of(4) {
        return Err("unaligned compact-unwind array");
    }
    Ok(offset..end)
}

fn word(bytes: &[u8], at: usize) -> Result<u32, &'static str> {
    let bytes = bytes.get(at..).ok_or("truncated compact-unwind word")?;
    Ok(u32::from_le_bytes(
        *bytes.first_chunk().ok_or("truncated compact-unwind word")?,
    ))
}

fn halfword(bytes: &[u8], at: usize) -> Result<usize, &'static str> {
    let bytes = bytes
        .get(at..)
        .ok_or("truncated compact-unwind page header")?;
    Ok(usize::from(u16::from_le_bytes(
        *bytes
            .first_chunk()
            .ok_or("truncated compact-unwind page header")?,
    )))
}

fn overlaps<T: Ord>(a: &Range<T>, b: &Range<T>) -> bool {
    a.start < a.end && b.start < b.end && a.start < b.end && b.start < a.end
}

fn image_address(base: u64, offset: u32) -> Result<u64, &'static str> {
    base.checked_add(u64::from(offset))
        .ok_or("compact-unwind address overflow")
}

fn second_level(
    bytes: &[u8],
    first: u32,
    next: u32,
    common: &[u8],
    personality_count: usize,
    order: RowOrder,
    align: u32,
) -> Result<Vec<UnwindRow>, &'static str> {
    let kind = word(bytes, 0)?;
    let (header, entry_stride) = match kind {
        2 => (8, 8),
        3 => (12, 4),
        _ => return Err("unsupported compact-unwind second-level page kind"),
    };
    let entry_offset = halfword(bytes, 4)?;
    let count = halfword(bytes, 6)?;
    if entry_offset < header || count == 0 {
        return Err("invalid compact-unwind page entry array");
    }
    let entries = array_range(entry_offset, count, entry_stride, bytes.len())?;
    let local = if kind == 3 {
        let offset = halfword(bytes, 8)?;
        let count = halfword(bytes, 10)?;
        let range = array_range(offset, count, 4, bytes.len())?;
        if count > 0 && offset < header
            || overlaps(&entries, &range)
            || common.len() / 4 + count > 256
        {
            return Err("invalid compact-unwind compressed encoding array");
        }
        &bytes[range]
    } else {
        &[]
    };

    let mut rows = Vec::<UnwindRow>::with_capacity(count);
    for entry in bytes[entries].chunks_exact(entry_stride) {
        let data = word(entry, 0)?;
        let (function_offset, encoding) = if kind == 2 {
            (data, word(entry, 4)?)
        } else {
            let encoding_index = (data >> 24) as usize;
            let common_count = common.len() / 4;
            let encoding = if encoding_index < common_count {
                word(common, encoding_index * 4)?
            } else {
                word(local, (encoding_index - common_count) * 4)
                    .map_err(|_| "invalid compact-unwind compressed encoding index")?
            };
            let function_offset = first
                .checked_add(data & 0x00ff_ffff)
                .ok_or("compact-unwind function offset overflow")?;
            (function_offset, encoding)
        };
        let personality = ((encoding & PERSONALITY_MASK) >> 28) as usize;
        if order == RowOrder::Strict {
            if function_offset < first
                || function_offset >= next
                || !function_offset.is_multiple_of(align)
                || rows.last().map_or(function_offset != first, |last| {
                    function_offset <= last.function_offset
                })
                || personality > personality_count
            {
                return Err("invalid compact-unwind function ordering or personality index");
            }
        } else if function_offset < first || function_offset >= next {
            return Err("compact-unwind row is outside its first-level index range");
        } else if !function_offset.is_multiple_of(align) {
            return Err("unaligned compact-unwind function offset");
        } else if rows.last().map_or(function_offset != first, |last| {
            function_offset < last.function_offset
        }) {
            return Err("compact-unwind function offsets decrease within a page");
        } else if personality > personality_count && order != RowOrder::ByFunction {
            return Err(NO_SUCH_PERSONALITY);
        }
        // The last row of a run at one offset governs it (`RowOrder`).
        if let Some(last) = rows.last_mut()
            && last.function_offset == function_offset
        {
            last.encoding = encoding;
            continue;
        }
        rows.push(UnwindRow {
            function_offset,
            encoding,
        });
    }
    Ok(rows)
}

fn check_section(image_base: u64, section: Section<'_>) -> Result<(), &'static str> {
    if section.bytes.len() > MAX_SECTION_BYTES {
        return Err("Mach-O unwind section exceeds the byte limit");
    }
    let len = section.bytes.len() as u64;
    if (len != 0 && section.address < image_base)
        || section.address.checked_add(len).is_none()
        || section.file_offset.checked_add(len).is_none()
    {
        return Err("Mach-O unwind section is outside the image range");
    }
    Ok(())
}

fn read_index(bytes: &[u8], order: RowOrder) -> Result<CompactIndex<'_>, &'static str> {
    if word(bytes, 0)? != 1 {
        return Err("unsupported compact-unwind version");
    }
    let common_count = word(bytes, 8)? as usize;
    let personality_count = word(bytes, 16)? as usize;
    let index_count = word(bytes, 24)? as usize;
    if common_count > 256 || personality_count > 3 || index_count < 2 {
        return Err("invalid compact-unwind table counts");
    }
    let common = array_range(word(bytes, 4)? as usize, common_count, 4, bytes.len())?;
    let personalities = array_range(word(bytes, 12)? as usize, personality_count, 4, bytes.len())?;
    let index = array_range(word(bytes, 20)? as usize, index_count, 12, bytes.len())?;
    let table_regions = [0..28, common.clone(), personalities.clone(), index.clone()];
    for (i, range) in table_regions.iter().enumerate() {
        if table_regions[..i]
            .iter()
            .any(|prior| overlaps(prior, range))
        {
            return Err("overlapping compact-unwind index sections");
        }
    }
    let first_level: Vec<_> = bytes[index]
        .chunks_exact(12)
        .map(|row| {
            Ok(FirstLevel {
                function_offset: word(row, 0)?,
                page: word(row, 4)? as usize,
                lsda_index: word(row, 8)? as usize,
            })
        })
        .collect::<Result<_, &'static str>>()?;
    let first = &first_level[0];
    let sentinel = &first_level[index_count - 1];
    if sentinel.page != 0 || sentinel.lsda_index < first.lsda_index {
        return Err("invalid compact-unwind sentinel");
    }
    let total_descriptors = sentinel.lsda_index - first.lsda_index;
    if !total_descriptors.is_multiple_of(8) || total_descriptors / 8 > MAX_OWNERS {
        return Err("invalid or excessive compact-unwind LSDA descriptor array");
    }
    let descriptor_range = array_range(first.lsda_index, total_descriptors / 8, 8, bytes.len())?;
    if table_regions
        .iter()
        .any(|range| overlaps(range, &descriptor_range))
    {
        return Err("overlapping compact-unwind index sections");
    }
    let last_header_byte = table_regions
        .iter()
        .chain([&descriptor_range])
        .filter(|range| !range.is_empty())
        .map(|range| range.end)
        .max()
        .expect("compact-unwind header participates in the index size");

    Ok(CompactIndex {
        bytes,
        order,
        align: 4,
        first_level,
        common,
        personalities,
        last_header_byte,
    })
}

impl CompactIndex<'_> {
    /// The personality routine that `row` numbers.
    fn personality(
        &self,
        image_base: u64,
        compact: Section<'_>,
        row: &UnwindRow,
    ) -> Result<Option<Personality>, &'static str> {
        let number = ((row.encoding & PERSONALITY_MASK) >> 28) as usize;
        if number == 0 {
            return Ok(None);
        }
        let offset = self.personalities.start + (number - 1) * 4;
        Ok(Some(Personality {
            slot: image_address(image_base, word(self.bytes, offset)?)?,
            file_offset: compact.file_offset + offset as u64,
            bytes: self.bytes[offset..offset + 4]
                .try_into()
                .expect("four-byte compact-unwind personality"),
        }))
    }

    /// The rows of every second-level page, with the first-level rows that
    /// bound the page. The index ordering and each page are checked; the
    /// LSDA descriptors are not read.
    fn visit_pages(
        &self,
        mut visit: impl FnMut(&FirstLevel, &FirstLevel, &[UnwindRow]) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        let bytes = self.bytes;
        for pair in self.first_level.windows(2) {
            let [here, next] = pair else { unreachable!() };
            let page_limit = if next.page == 0 {
                bytes.len()
            } else {
                next.page
            };
            if here.function_offset >= next.function_offset
                || here.page < self.last_header_byte
                || !here.page.is_multiple_of(4)
                || page_limit <= here.page
                || page_limit > bytes.len()
                || next.lsda_index < here.lsda_index
                || !(next.lsda_index - here.lsda_index).is_multiple_of(8)
            {
                return Err("invalid compact-unwind first-level index ordering");
            }
            let page_end = here.page.saturating_add(PAGE_BYTES).min(page_limit);
            let rows = second_level(
                &bytes[here.page..page_end],
                here.function_offset,
                next.function_offset,
                &bytes[self.common.clone()],
                self.personalities.len() / 4,
                self.order,
                self.align,
            )?;
            visit(here, next, &rows)?;
        }
        Ok(())
    }

    fn visit_rows(
        &self,
        mut visit: impl FnMut(&UnwindRow, u32, Option<usize>) -> Result<(), &'static str>,
    ) -> Result<(), &'static str> {
        let bytes = self.bytes;
        self.visit_pages(|here, next, rows| {
            let mut descriptors = bytes
                .get(here.lsda_index..next.lsda_index)
                .ok_or("compact-unwind LSDA index is out of bounds")?
                .chunks_exact(8)
                .enumerate()
                .peekable();
            for (idx, row) in rows.iter().enumerate() {
                let has_lsda = row.encoding & HAS_LSDA != 0;
                let matches_owner = descriptors
                    .peek()
                    .is_some_and(|(_, raw)| word(raw, 0) == Ok(row.function_offset));
                if has_lsda != matches_owner {
                    return Err(DISAGREES);
                }
                let descriptor = has_lsda.then(|| {
                    let (index, _) = descriptors.next().expect("matching descriptor");
                    here.lsda_index + index * 8
                });
                let end = rows
                    .get(idx + 1)
                    .map_or(next.function_offset, |following| following.function_offset);
                visit(row, end, descriptor)?;
            }
            if descriptors.next().is_some() {
                return Err("unmatched or conflicting compact-unwind LSDA descriptor");
            }
            Ok(())
        })
    }
}

/// One row of a compact-unwind index ([`rows`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Row {
    pub(crate) start: u64,
    /// The start of the next row, possibly a sentinel's.
    pub(crate) end: u64,
    /// The address of the row's exception-table descriptor in the index, and
    /// the table it names.
    pub(crate) table: Option<(u64, u64)>,
    /// The row says that the function has a table.
    pub(crate) flagged: bool,
    /// The row says that the function has a table, and the index lists none for
    /// it; in AArch64 code also that a descriptor names another address in it.
    pub(crate) unlisted: bool,
    /// The row names a personality routine.
    pub(crate) personality: bool,
    /// The index leaves the function to its frame description: it says so
    /// (`in_frames`), or says nothing.
    pub(crate) framed: bool,
    /// `UNWIND_X86_64_MODE_DWARF` or `UNWIND_ARM64_MODE_DWARF`: the function
    /// has a frame description.
    pub(crate) in_frames: bool,
}

/// The machine whose modes the encodings of a compact-unwind index are in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Machine {
    X86_64,
    Arm64,
}

impl Machine {
    /// Whether a row of `encoding` leaves its function to a frame description,
    /// and whether it says so or says nothing ([`Row::framed`],
    /// [`Row::in_frames`]). In AArch64 code only a frameless function and one
    /// with a frame describe themselves; a mode that is not known says nothing.
    fn framed(self, encoding: u32) -> (bool, bool) {
        match (self, encoding & MODE_MASK) {
            (Self::X86_64, 0x0400_0000) | (Self::Arm64, ARM64_MODE_DWARF) => (true, true),
            (Self::X86_64, 0) => (true, false),
            (Self::X86_64, _) | (Self::Arm64, 0x0200_0000 | 0x0400_0000) => (false, false),
            (Self::Arm64, _) => (true, false),
        }
    }
}

/// The rows of the compact-unwind index of an image for `machine`, in the order
/// of their starts and read as libunwind reads them ([`RowOrder::Libunwind`]).
///
/// A descriptor belongs to the row with its function offset whatever the
/// row's flag says: LLD writes one for a function it leaves to its frame
/// description, without the flag. One that no row starts at has a row of its
/// own here. In AArch64 code the row it points into does not count as one
/// without a table either, as in [`without_handlers`].
pub(crate) fn rows(
    image_base: u64,
    compact: Section<'_>,
    machine: Machine,
) -> Result<Vec<Row>, &'static str> {
    check_section(image_base, compact)?;
    let mut index = read_index(compact.bytes, RowOrder::Libunwind)?;
    if machine == Machine::X86_64 {
        index.align = 1;
    }
    let mut rows = Vec::new();
    index.visit_pages(|here, next, page| {
        let listed = compact
            .bytes
            .get(here.lsda_index..next.lsda_index)
            .ok_or("compact-unwind LSDA index is out of bounds")?;
        let mut tables = BTreeMap::new();
        for (index, raw) in listed.chunks_exact(8).enumerate() {
            let at = compact.address + (here.lsda_index + index * 8) as u64;
            tables.insert(
                word(raw, 0)?,
                (at, image_address(image_base, word(raw, 4)?)?),
            );
        }
        for (index, row) in page.iter().enumerate() {
            let end = page
                .get(index + 1)
                .map_or(next.function_offset, |following| following.function_offset);
            let own = tables.remove(&row.function_offset);
            let inside = machine == Machine::Arm64
                && tables.range(row.function_offset..end).next().is_some();
            let (framed, in_frames) = machine.framed(row.encoding);
            rows.push(Row {
                start: image_address(image_base, row.function_offset)?,
                end: image_address(image_base, end)?,
                table: own,
                flagged: row.encoding & HAS_LSDA != 0,
                unlisted: own.is_none() && (row.encoding & HAS_LSDA != 0 || inside),
                personality: row.encoding & PERSONALITY_MASK != 0,
                framed,
                in_frames,
            });
        }
        for (offset, table) in tables {
            let after = page.partition_point(|row| row.function_offset <= offset);
            let end = page
                .get(after)
                .map_or(next.function_offset, |following| following.function_offset);
            rows.push(Row {
                start: image_address(image_base, offset)?,
                end: image_address(image_base, end)?,
                table: Some(table),
                flagged: false,
                unlisted: false,
                personality: false,
                framed: false,
                in_frames: false,
            });
        }
        Ok(())
    })?;
    rows.sort_by_key(|row| row.start);
    Ok(rows)
}

/// Nonzero compact-unwind function-entry rows from the verified original
/// index. The caller checks the executable mapping of each address.
pub(crate) fn function_starts(
    image_base: u64,
    compact: Section<'_>,
    order: RowOrder,
) -> Result<BTreeSet<u64>, &'static str> {
    check_section(image_base, compact)?;
    let mut starts = BTreeSet::new();
    read_index(compact.bytes, order)?.visit_rows(|row, _, _| {
        if row.encoding != 0 && row.encoding & NOT_FUNCTION_START == 0 {
            starts.insert(image_address(image_base, row.function_offset)?);
        }
        Ok(())
    })?;
    Ok(starts)
}

/// Nonzero compact-unwind function-entry rows, read from the index and its
/// second-level pages alone. [`function_starts`] also requires every LSDA
/// descriptor to agree with its row, which the owners of cleanup code need;
/// a row starts a function whether or not its descriptor can be matched.
/// The caller checks the executable mapping of each address.
pub(crate) fn function_row_starts(
    image_base: u64,
    compact: Section<'_>,
    order: RowOrder,
) -> Result<BTreeSet<u64>, &'static str> {
    check_section(image_base, compact)?;
    let mut starts = BTreeSet::new();
    read_index(compact.bytes, order)?.visit_pages(|_, _, rows| {
        for row in rows {
            if row.encoding != 0 && row.encoding & NOT_FUNCTION_START == 0 {
                starts.insert(image_address(image_base, row.function_offset)?);
            }
        }
        Ok(())
    })?;
    Ok(starts)
}

/// The code of an AArch64 image that its compact-unwind index gives no
/// exception table: `[start, end)` in address order, neighbours joined. A call
/// there has no landing pad in its own function.
///
/// Only a row that describes the frame itself says so. One of mode 0 has no
/// unwind information, and one of `UNWIND_ARM64_MODE_DWARF` leaves its
/// function to a frame description, which this does not read. Neither does a
/// row with a personality routine, whatever that routine does without a table.
/// A descriptor counts for the row it points into, also without the row's flag.
pub(crate) fn without_handlers(
    image_base: u64,
    compact: Section<'_>,
) -> Result<Vec<(u64, u64)>, &'static str> {
    const MODE_FRAMELESS: u32 = 0x0200_0000;
    const MODE_FRAME: u32 = 0x0400_0000;
    check_section(image_base, compact)?;
    let mut found: Vec<(u64, u64)> = Vec::new();
    read_index(compact.bytes, RowOrder::Libunwind)?.visit_pages(|here, next, rows| {
        let mut listed = compact
            .bytes
            .get(here.lsda_index..next.lsda_index)
            .ok_or("compact-unwind LSDA index is out of bounds")?
            .chunks_exact(8)
            .map(|raw| word(raw, 0))
            .collect::<Result<Vec<_>, _>>()?;
        listed.sort_unstable();
        for (index, row) in rows.iter().enumerate() {
            let end = rows
                .get(index + 1)
                .map_or(next.function_offset, |following| following.function_offset);
            let table = listed
                .get(listed.partition_point(|&offset| offset < row.function_offset))
                .is_some_and(|&offset| offset < end);
            if table
                || row.encoding & (HAS_LSDA | PERSONALITY_MASK) != 0
                || !matches!(row.encoding & MODE_MASK, MODE_FRAMELESS | MODE_FRAME)
            {
                continue;
            }
            let start = image_address(image_base, row.function_offset)?;
            let end = image_address(image_base, end)?;
            match found.last_mut() {
                Some(last) if last.1 == start => last.1 = end,
                _ => found.push((start, end)),
            }
        }
        Ok(())
    })?;
    Ok(found)
}

/// Parse compact-unwind version 1 for little-endian ARM64. The caller supplies
/// the verified preferred image base and original, uniquely file-backed
/// sections. Owner and target executable mappings are checked by the caller.
pub(crate) fn parse(
    image_base: u64,
    compact: Section<'_>,
    lsda: Section<'_>,
    typed: bool,
    order: RowOrder,
) -> Result<BTreeMap<u64, Owner>, &'static str> {
    check_sections(image_base, compact, lsda)?;
    let bytes = compact.bytes;
    let index = read_index(bytes, order)?;
    let mut owners = BTreeMap::new();
    index.visit_rows(|row, end, descriptor| {
        let Some(descriptor) = descriptor else {
            return Ok(());
        };
        let raw = &bytes[descriptor..descriptor + 8];
        let start = image_address(image_base, row.function_offset)?;
        let end = image_address(image_base, end)?;
        let lsda_address = image_address(image_base, word(raw, 4)?)?;
        let lsda_file_offset = table_file_offset(lsda, lsda_address);
        let personality = if typed {
            index.personality(image_base, compact, row)?
        } else {
            None
        };
        let status = if row.encoding & NOT_FUNCTION_START != 0 {
            Err(NOT_AN_ENTRY)
        } else if row.encoding & PERSONALITY_MASK == 0 {
            Err("compact-unwind LSDA has no personality index")
        } else if lsda_file_offset.is_none() {
            Err(TABLE_OUTSIDE)
        } else {
            Ok(CallSiteTable::default())
        };
        let descriptor_file_offset = compact.file_offset + descriptor as u64;
        owners.insert(
            start,
            Owner {
                start,
                end,
                descriptor_file_offset,
                descriptor_bytes: raw.try_into().expect("eight-byte descriptor"),
                lsda_address,
                lsda_file_offset,
                personality,
                status,
            },
        );
        Ok(())
    })?;

    read_tables(&mut owners, lsda, typed);
    Ok(owners)
}

/// The frame descriptions of an image (`__TEXT,__eh_frame`).
pub(crate) struct Frames<'a> {
    pub(crate) section: Section<'a>,
    /// Each function start with the address of its record, in address order.
    pub(crate) rows: Vec<(u64, u64)>,
}

/// The exception table a frame description names.
struct FrameTable {
    address: u64,
    /// Its CIE names a personality routine.
    names_personality: bool,
    /// That routine, where the pointer is one of Darwin arm64.
    personality: Option<Personality>,
}

impl Frames<'_> {
    fn bytes(&self, address: u64, limit: usize) -> Option<&[u8]> {
        let from = usize::try_from(address.checked_sub(self.section.address)?).ok()?;
        let bytes = self.section.bytes.get(from..)?;
        Some(&bytes[..bytes.len().min(limit)])
    }

    /// The table of the function at `start`; none where its record names none.
    fn table(&self, cies: &mut CieCache, start: u64) -> Result<Option<FrameTable>, &'static str> {
        let index = self.rows.binary_search_by_key(&start, |row| row.0);
        let (_, record) = self.rows[index.map_err(|_| NO_FRAME_DESCRIPTION)?];
        let read = |address, limit| self.bytes(address, limit).map(<[u8]>::to_vec);
        let description = describe_table_with(cies, start, record, Layout::LE64, read)
            .ok_or("the frame description its compact-unwind row refers to does not read")?;
        let Some(address) = description.lsda.transpose()? else {
            return Ok(None);
        };
        let pointer = description.personality;
        let personality = pointer
            .filter(|pointer| pointer.encoding == DARWIN_TYPE_ENCODING)
            .and_then(|pointer| {
                let bytes = *self.bytes(pointer.field, 4)?.first_chunk::<4>()?;
                let distance = i64::from(i32::from_le_bytes(bytes));
                let within = pointer.field - self.section.address;
                Some(Personality {
                    slot: pointer.field.checked_add_signed(distance)?,
                    file_offset: self.section.file_offset.checked_add(within)?,
                    bytes,
                })
            });
        Ok(Some(FrameTable {
            address,
            names_personality: pointer.is_some(),
            personality,
        }))
    }
}

/// What the index says of each function by itself ([`parse_by_function`]).
#[derive(Debug, Default)]
pub(crate) struct ByFunction {
    pub(crate) owners: BTreeMap<u64, Owner>,
    /// The functions whose exception table is not known, and why.
    pub(crate) doubts: BTreeMap<u64, &'static str>,
    /// Descriptors at an address where no row starts, each with the start of the
    /// row it points into: they belong to the function that holds the address.
    pub(crate) strays: Vec<(u64, u64)>,
}

/// [`parse`] with the typed tables, for each function by itself, in a file whose
/// rows [`RowOrder::ByFunction`] accepts.
///
/// A row that leaves its function to a frame description
/// (`UNWIND_ARM64_MODE_DWARF`) needs no flag for a descriptor: ld64 857.1 and
/// LLD 18 write one without it. libunwind then reads the table and the
/// personality routine from the frame description alone, so that description
/// decides, and a function for which the two contradict each other is doubtful.
/// Any other row and its descriptor have to agree as [`parse`] asks for.
///
/// The descriptors are matched by their function offsets. One that does not fit
/// says nothing about the others as long as they are in order. If they are not,
/// libunwind, which searches them in halves, can miss any of them, and the whole
/// index is refused. So it is for rows out of order: the start of one is the end
/// of the one before it.
pub(crate) fn parse_by_function(
    image_base: u64,
    compact: Section<'_>,
    lsda: Section<'_>,
    frames: &Result<Frames<'_>, &'static str>,
) -> Result<ByFunction, &'static str> {
    check_sections(image_base, compact, lsda)?;
    let bytes = compact.bytes;
    let index = read_index(bytes, RowOrder::ByFunction)?;
    let personality_count = index.personalities.len() / 4;
    let mut cies = CieCache::default();
    let mut found = ByFunction::default();
    index.visit_pages(|here, next, rows| {
        let listed = bytes
            .get(here.lsda_index..next.lsda_index)
            .ok_or("compact-unwind LSDA index is out of bounds")?;
        let mut descriptors = BTreeMap::new();
        for (index, raw) in listed.as_chunks::<8>().0.iter().enumerate() {
            let function = word(raw, 0)?;
            if descriptors
                .last_key_value()
                .is_some_and(|(&last, _)| function <= last)
            {
                return Err("compact-unwind LSDA descriptors are out of order");
            }
            let table = image_address(image_base, word(raw, 4)?)?;
            descriptors.insert(function, (here.lsda_index + index * 8, table));
        }
        for (index_in_page, row) in rows.iter().enumerate() {
            let start = image_address(image_base, row.function_offset)?;
            let end = rows
                .get(index_in_page + 1)
                .map_or(next.function_offset, |following| following.function_offset);
            let end = image_address(image_base, end)?;
            let own = descriptors.remove(&row.function_offset);
            let flagged = row.encoding & HAS_LSDA != 0;
            let numbered = ((row.encoding & PERSONALITY_MASK) >> 28) as usize;
            let framed = row.encoding & MODE_MASK == ARM64_MODE_DWARF;
            let described = match frames {
                _ if !framed => Ok(None),
                Ok(frames) => frames.table(&mut cies, start),
                Err(reason) => Err(*reason),
            };
            let table = match (own, described) {
                _ if numbered > personality_count => Err(NO_SUCH_PERSONALITY),
                (None, _) if flagged => Err(DISAGREES),
                (None, Ok(None)) => Ok(None),
                (None, Ok(Some(_))) => Err(
                    "the frame description names an exception table that the compact-unwind index does not list",
                ),
                (Some(_), Ok(None)) if framed => Err(FRAME_NAMES_NONE),
                (Some((_, listed)), Ok(Some(table))) if table.address != listed => {
                    Err(FRAME_NAMES_ANOTHER)
                }
                (Some((at, listed)), Ok(Some(table))) if !flagged => {
                    Ok(Some((at, listed, table.names_personality, table.personality)))
                }
                // The index says it all by itself.
                (Some((at, listed)), _) if flagged => {
                    let personality = index.personality(image_base, compact, row)?;
                    Ok(Some((at, listed, numbered != 0, personality)))
                }
                (_, Err(reason)) => Err(reason),
                (Some(_), Ok(_)) => Err(DISAGREES),
            };
            let (at, lsda_address, names_personality, personality) = match table {
                Ok(Some(table)) => table,
                Ok(None) => continue,
                Err(reason) => {
                    found.doubts.insert(start, reason);
                    continue;
                }
            };
            let lsda_file_offset = table_file_offset(lsda, lsda_address);
            let status = if row.encoding & NOT_FUNCTION_START != 0 {
                Err(NOT_AN_ENTRY)
            } else if !names_personality {
                Err("the exception table has no personality routine")
            } else if lsda_file_offset.is_none() {
                Err(TABLE_OUTSIDE)
            } else {
                Ok(CallSiteTable::default())
            };
            let owner = Owner {
                start,
                end,
                descriptor_file_offset: compact.file_offset + at as u64,
                descriptor_bytes: *bytes[at..].first_chunk().expect("a listed descriptor"),
                lsda_address,
                lsda_file_offset,
                personality,
                status,
            };
            found.owners.insert(start, owner);
        }
        for (offset, _) in descriptors {
            let row = rows.partition_point(|row| row.function_offset <= offset);
            let row = &rows[row.saturating_sub(1)];
            found.strays.push((
                image_address(image_base, offset)?,
                image_address(image_base, row.function_offset)?,
            ));
        }
        Ok(())
    })?;
    read_tables(&mut found.owners, lsda, true);
    Ok(found)
}

fn check_sections(
    image_base: u64,
    compact: Section<'_>,
    lsda: Section<'_>,
) -> Result<(), &'static str> {
    for section in [compact, lsda] {
        check_section(image_base, section)?;
    }
    let compact_address = compact.address..compact.address + compact.bytes.len() as u64;
    let lsda_address = lsda.address..lsda.address + lsda.bytes.len() as u64;
    let compact_file = compact.file_offset..compact.file_offset + compact.bytes.len() as u64;
    let lsda_file = lsda.file_offset..lsda.file_offset + lsda.bytes.len() as u64;
    if overlaps(&compact_address, &lsda_address) || overlaps(&compact_file, &lsda_file) {
        return Err("overlapping Mach-O unwind sections");
    }
    Ok(())
}

/// Where in the file the table at `address` starts, if the section holds it.
fn table_file_offset(lsda: Section<'_>, address: u64) -> Option<u64> {
    address
        .checked_sub(lsda.address)
        .filter(|&offset| offset < lsda.bytes.len() as u64)
        .and_then(|offset| lsda.file_offset.checked_add(offset))
}

/// Read the tables of `owners`. A table can use the bytes up to the next one;
/// two functions can have the same one.
fn read_tables(owners: &mut BTreeMap<u64, Owner>, lsda: Section<'_>, typed: bool) {
    let mut lsda_offsets: Vec<_> = owners
        .values()
        .filter_map(|owner| owner.lsda_file_offset)
        .collect();
    lsda_offsets.sort_unstable();
    lsda_offsets.dedup();
    let mut remaining = MAX_TOTAL_ROWS;
    for owner in owners.values_mut().filter(|owner| owner.status.is_ok()) {
        let begin = owner.lsda_file_offset.expect("mapped LSDA");
        let offset = (begin - lsda.file_offset) as usize;
        let next = lsda_offsets.partition_point(|&known| known <= begin);
        let limit = lsda_offsets
            .get(next)
            .map_or(lsda.bytes.len(), |&end| (end - lsda.file_offset) as usize);
        owner.status = parse_lsda(
            &lsda.bytes[offset..limit],
            begin,
            owner.start..owner.end,
            &mut remaining,
            typed,
        );
    }
}

fn parse_lsda(
    bytes: &[u8],
    file_offset: u64,
    owner: Range<u64>,
    remaining_rows: &mut usize,
    typed: bool,
) -> Result<CallSiteTable, &'static str> {
    let Some(header) = bytes.first_chunk::<3>() else {
        return Err("truncated LSDA header");
    };
    if header[0] != OMIT {
        return Err("unsupported LSDA header encoding");
    }
    let (encoding_at, type_table_base) = match header[1] {
        OMIT => (2, None),
        DARWIN_TYPE_ENCODING if typed => {
            let (displacement, used) =
                read_uleb(&bytes[2..]).ok_or("invalid LSDA type-table offset")?;
            let end = 2 + used;
            // TTBase is relative to the end of its ULEB. Type pointers are
            // indexed backward from it and are never dereferenced here.
            let base = (end as u64)
                .checked_add(displacement)
                .filter(|&base| base <= bytes.len() as u64)
                .ok_or("LSDA type-table base is outside its original range")?;
            (end, Some(base as usize))
        }
        _ => return Err("unsupported LSDA header encoding"),
    };
    if bytes.get(encoding_at) != Some(&ULEB128) {
        return Err("unsupported LSDA header encoding");
    }
    let start = encoding_at + 1;
    let (len, used) = read_uleb(&bytes[start..]).ok_or("truncated LSDA call-site length")?;
    let at = start + used;
    let len = usize::try_from(len).map_err(|_| "excessive LSDA call-site length")?;
    let limit = type_table_base.unwrap_or(bytes.len());
    let end = at
        .checked_add(len)
        .filter(|&end| end <= limit)
        .ok_or("LSDA call-site table extends past its original range")?;
    let table = &bytes[at..end];
    let mut rows = Vec::new();
    let mut cursor = 0;
    let mut previous_end = owner.start;
    while cursor < table.len() {
        if rows.len() >= MAX_OWNER_ROWS || *remaining_rows == 0 {
            return Err("LSDA call-site rows exceed the inspection limit");
        }
        // Malformed rows also spend inspection work.
        *remaining_rows -= 1;
        let row_start = cursor;
        let mut values = [0u64; 4];
        for value in &mut values {
            let (decoded, used) =
                read_uleb(&table[cursor..]).ok_or("invalid LSDA call-site row")?;
            *value = decoded;
            cursor += used;
        }
        let [start, size, landing, action] = values;
        if action != 0 && type_table_base.is_none() {
            return Err("LSDA catch and filter actions are unsupported");
        }
        if landing != 0
            && let (Some(action), Some(base)) = (action.checked_sub(1), type_table_base)
            && action >= (base - end) as u64
        {
            return Err("LSDA action offset is outside its original range");
        }
        let protected_start = owner
            .start
            .checked_add(start)
            .ok_or("LSDA protected address overflow")?;
        let protected_end = protected_start
            .checked_add(size)
            .ok_or("LSDA protected address overflow")?;
        if protected_start < previous_end
            || protected_end > owner.end
            || !protected_start.is_multiple_of(4)
            || !protected_end.is_multiple_of(4)
            || (size == 0 && landing != 0)
        {
            return Err("invalid or overlapping LSDA protected ranges");
        }
        let landing_pad = if landing == 0 {
            None
        } else {
            Some(
                owner
                    .start
                    .checked_add(landing)
                    .filter(|&pad| pad < owner.end && pad.is_multiple_of(4))
                    .ok_or("LSDA landing pad is outside the aligned owner range")?,
            )
        };
        rows.push(CallSite {
            protected_start,
            protected_end,
            landing_pad,
            action: NonZeroU64::new(action),
            file_offset: file_offset + (at + row_start) as u64,
            bytes: table[row_start..cursor].to_vec(),
        });
        previous_end = protected_end;
    }
    Ok(CallSiteTable {
        rows,
        type_table_base: type_table_base.map(|base| file_offset + base as u64),
        header: type_table_base.map_or_else(Vec::new, |_| bytes[..at].to_vec()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: u64 = 0x1000_0000;

    /// The rows of an x86-64 index: a table listed for a row without the flag
    /// (LLD, for a function it leaves to its frame description), a flag
    /// without a table, and a table between two rows.
    #[test]
    fn x86_64_rows_take_each_listed_table() {
        // One regular page with four rows and three descriptors.
        let mut bytes = vec![0; 100 + 8 + 4 * 8];
        for (index, value) in [
            1, 28, 0, 28, 0, 28, 2, // header
            0x401, 100, 52, // the page, then the sentinel
            0x500, 0, 76, //
            0x401, 0x1000, 0x431, 0x1010, 0x444, 0x1020, // descriptors
        ]
        .into_iter()
        .enumerate()
        {
            put32(&mut bytes, index * 4, value);
        }
        put32(&mut bytes, 100, 2);
        put16(&mut bytes, 104, 8);
        put16(&mut bytes, 106, 4);
        for (index, value) in [
            0x401,
            0x0400_0060, // in its frame description
            0x430,
            0x4101_0001, // the flag, and no table
            0x440,
            0x0101_0001, // without a table
            0x450,
            0, // the index says nothing
        ]
        .into_iter()
        .enumerate()
        {
            put32(&mut bytes, 108 + index * 4, value);
        }
        let section = |bytes| Section {
            address: BASE + 0x2000,
            file_offset: 0x2000,
            bytes,
        };
        let shown: Vec<_> = rows(BASE, section(&bytes), Machine::X86_64)
            .unwrap()
            .iter()
            .map(|row| {
                let table = row.table.map(|(at, table)| (at - BASE, table - BASE));
                let flags = (row.unlisted, row.framed, row.in_frames);
                (row.start - BASE, row.end - BASE, table, flags)
            })
            .collect();
        let at = |offset: u64| 0x2000 + offset;
        assert_eq!(
            shown,
            [
                (0x401, 0x430, Some((at(52), 0x1000)), (false, true, true)),
                (0x430, 0x440, None, (true, false, false)),
                (0x431, 0x440, Some((at(60), 0x1010)), (false, false, false)),
                (0x440, 0x450, None, (false, false, false)),
                (0x444, 0x450, Some((at(68), 0x1020)), (false, false, false)),
                (0x450, 0x500, None, (false, true, false)),
            ]
        );
        for cut in 0..bytes.len() {
            let cut_off = rows(BASE, section(&bytes[..cut]), Machine::X86_64);
            assert!(cut_off.is_err(), "{cut}");
        }
    }

    const LSDA: [u8; 16] = [0xff, 0xff, 1, 12, 0, 4, 12, 0, 4, 4, 0, 0, 8, 8, 16, 0];

    fn put32(out: &mut [u8], at: usize, value: u32) {
        out[at..at + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put16(out: &mut [u8], at: usize, value: u16) {
        out[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn compact(compressed: bool) -> Vec<u8> {
        let mut bytes = vec![0; 92];
        // Header, common encodings, personality, then the first-level pair.
        for (index, value) in [
            1,
            28,
            1,
            32,
            1,
            36,
            2,
            0x0200_0000,
            0x400,
            0x100,
            68,
            60,
            0x141,
            0,
            68,
            0x100,
            0x300,
        ]
        .into_iter()
        .enumerate()
        {
            put32(&mut bytes, index * 4, value);
        }
        let page = 68;
        put32(&mut bytes, page, if compressed { 3 } else { 2 });
        put16(&mut bytes, page + 4, if compressed { 12 } else { 8 });
        put16(&mut bytes, page + 6, 2);
        if compressed {
            put16(&mut bytes, page + 8, 20);
            put16(&mut bytes, page + 10, 1);
            put32(&mut bytes, page + 12, 1 << 24); // First local encoding.
            put32(&mut bytes, page + 16, 0x20); // First shared encoding.
            put32(&mut bytes, page + 20, 0x5400_000f);
        } else {
            put32(&mut bytes, page + 8, 0x100);
            put32(&mut bytes, page + 12, 0x5400_000f);
            put32(&mut bytes, page + 16, 0x120);
            put32(&mut bytes, page + 20, 0x0200_0000);
        }
        bytes
    }

    fn read(compact: &[u8], lsda: &[u8]) -> Result<BTreeMap<u64, Owner>, &'static str> {
        read_as(compact, lsda, RowOrder::Strict)
    }

    fn read_as(
        compact: &[u8],
        lsda: &[u8],
        order: RowOrder,
    ) -> Result<BTreeMap<u64, Owner>, &'static str> {
        parse(
            BASE,
            Section {
                address: BASE + 0x200,
                file_offset: 0x8200,
                bytes: compact,
            },
            Section {
                address: BASE + 0x300,
                file_offset: 0x8300,
                bytes: lsda,
            },
            true,
            order,
        )
    }

    fn section(bytes: &[u8]) -> Section<'_> {
        Section {
            address: BASE + 0x200,
            file_offset: 0x8200,
            bytes,
        }
    }

    /// Neighbouring rows without an exception table are one range. A table, a
    /// personality routine, a frame description, no unwind information and an
    /// unknown mode each take a row out, and so does a descriptor that points
    /// into a row without the flag.
    #[test]
    fn code_without_an_exception_table_is_known_from_rows_that_describe_a_frame() {
        let rows = [
            (0x100, 0x0400_0001),
            (0x120, 0x0200_0000),
            (0x140, 0x5400_0000), // a table
            (0x160, 0x0400_0000),
            (0x180, 0x1400_0000), // a personality routine alone
            (0x1a0, 0x0200_0000),
            (0x1c0, 0x0300_0040), // UNWIND_ARM64_MODE_DWARF
            (0x1e0, 0x0400_0000), // a descriptor alone
            (0x200, 0),
            (0x220, 0x0200_0000),
            (0x240, 0x0500_0000), // no mode of AArch64
            (0x260, 0x0400_0000),
        ];
        let lsdas = [(0x140, 0x300), (0x1f0, 0x300)];
        for compressed in [false, true] {
            let bytes = index_with(compressed, &rows, &lsdas);
            let found: Vec<_> = without_handlers(BASE, section(&bytes))
                .unwrap()
                .into_iter()
                .map(|(start, end)| (start - BASE, end - BASE))
                .collect();
            assert_eq!(
                found,
                [
                    (0x100, 0x140),
                    (0x160, 0x180),
                    (0x1a0, 0x1c0),
                    (0x220, 0x240),
                    (0x260, 0x300),
                ]
            );
            for cut in 0..bytes.len() {
                assert!(
                    without_handlers(BASE, section(&bytes[..cut])).is_err(),
                    "{cut}"
                );
                assert!(
                    super::rows(BASE, section(&bytes[..cut]), Machine::Arm64).is_err(),
                    "{cut}"
                );
            }
            // Each row for itself: a table, one that the index does not name for
            // it, a personality routine, and whether the frame description
            // decides, and is said to.
            let read = |machine| -> Vec<_> {
                let rows = super::rows(BASE, section(&bytes), machine).unwrap();
                rows.into_iter()
                    .map(|row| {
                        (
                            row.start - BASE,
                            [
                                row.table.is_some(),
                                row.unlisted,
                                row.personality,
                                row.framed,
                                row.in_frames,
                            ],
                        )
                    })
                    .collect()
            };
            const PLAIN: [bool; 5] = [false; 5];
            assert_eq!(
                read(Machine::Arm64),
                [
                    (0x100, PLAIN),
                    (0x120, PLAIN),
                    (0x140, [true, false, true, false, false]),
                    (0x160, PLAIN),
                    (0x180, [false, false, true, false, false]),
                    (0x1a0, PLAIN),
                    (0x1c0, [false, false, false, true, true]),
                    (0x1e0, [false, true, false, false, false]),
                    (0x1f0, [true, false, false, false, false]),
                    (0x200, [false, false, false, true, false]),
                    (0x220, PLAIN),
                    (0x240, [false, false, false, true, false]),
                    (0x260, PLAIN),
                ]
            );
            // The same number is another mode on x86-64.
            let intel = read(Machine::X86_64);
            assert_eq!(intel[0], (0x100, [false, false, false, true, true]));
            assert_eq!(intel[6], (0x1c0, PLAIN));
        }
    }

    /// An index of one second-level page holding `rows` (function offset,
    /// encoding), regular or compressed, with the LSDA descriptors `lsdas`
    /// (function offset, LSDA offset), the layout of `compact`: one common
    /// encoding (0x0200_0000) and one personality.
    fn index_with(compressed: bool, rows: &[(u32, u32)], lsdas: &[(u32, u32)]) -> Vec<u8> {
        let page = 60 + 8 * lsdas.len();
        let mut bytes = vec![0; page];
        for (index, value) in [1, 28, 1, 32, 1, 36, 2, 0x0200_0000, 0x400]
            .into_iter()
            .enumerate()
        {
            put32(&mut bytes, index * 4, value);
        }
        for (row, value) in [rows[0].0, page as u32, 60, 0x300, 0, page as u32]
            .into_iter()
            .enumerate()
        {
            put32(&mut bytes, 36 + row * 4, value);
        }
        for (index, &(function, lsda)) in lsdas.iter().enumerate() {
            put32(&mut bytes, 60 + index * 8, function);
            put32(&mut bytes, 64 + index * 8, lsda);
        }
        let mut body = vec![0; 12];
        put32(&mut body, 0, if compressed { 3 } else { 2 });
        let header = if compressed { 12 } else { 8 };
        put16(&mut body, 4, header as u16);
        put16(&mut body, 6, rows.len() as u16);
        body.truncate(header);
        if compressed {
            let mut locals: Vec<u32> = Vec::new();
            for &(function, encoding) in rows {
                let index = if encoding == 0x0200_0000 {
                    0
                } else {
                    let local = locals.iter().position(|&known| known == encoding);
                    1 + local.unwrap_or_else(|| {
                        locals.push(encoding);
                        locals.len() - 1
                    })
                };
                body.extend(((index as u32) << 24 | (function - rows[0].0)).to_le_bytes());
            }
            put16(&mut body, 8, (header + 4 * rows.len()) as u16);
            put16(&mut body, 10, locals.len() as u16);
            body.extend(locals.iter().flat_map(|local| local.to_le_bytes()));
        } else {
            for &(function, encoding) in rows {
                body.extend(function.to_le_bytes());
                body.extend(encoding.to_le_bytes());
            }
        }
        bytes.extend(body);
        bytes
    }

    const CLEANUP: u32 = 0x5400_000f;
    const FRAME: u32 = 0x0200_0000;

    #[test]
    fn index_with_builds_the_compact_fixture() {
        for compressed in [false, true] {
            let built = index_with(
                compressed,
                &[(0x100, CLEANUP), (0x120, FRAME)],
                &[(0x100, 0x300)],
            );
            assert_eq!(
                read(&built, &LSDA).unwrap(),
                read(&compact(compressed), &LSDA).unwrap()
            );
        }
    }

    /// A run of rows at one function offset, as an alias of hand-written
    /// code has (`_memcmp`, `_bcmp` and `__platform_memcmp` in macOS 27's
    /// dyld): the strict order refuses the whole index, and libunwind's
    /// order reads the run as its last row, which governs the address and
    /// owns its LSDA, with the next distinct offset as its end.
    #[test]
    fn libunwind_order_reads_a_run_of_rows_at_one_offset_as_its_last_row() {
        for compressed in [false, true] {
            let starts = |bytes: &[u8], order| function_row_starts(BASE, section(bytes), order);
            let cleanup = |bytes: &[u8], order| function_starts(BASE, section(bytes), order);
            let run = index_with(
                compressed,
                &[(0x100, CLEANUP), (0x120, 0), (0x120, FRAME), (0x140, 0)],
                &[(0x100, 0x300)],
            );
            let strict = "invalid compact-unwind function ordering or personality index";
            assert_eq!(starts(&run, RowOrder::Strict), Err(strict));
            assert_eq!(cleanup(&run, RowOrder::Strict), Err(strict));
            assert_eq!(read(&run, &LSDA), Err(strict));
            let both = BTreeSet::from([BASE + 0x100, BASE + 0x120]);
            assert_eq!(starts(&run, RowOrder::Libunwind), Ok(both.clone()));
            assert_eq!(cleanup(&run, RowOrder::Libunwind), Ok(both));
            let owners = read_as(&run, &LSDA, RowOrder::Libunwind).unwrap();
            assert_eq!(owners.len(), 1);
            let owner = &owners[&(BASE + 0x100)];
            assert_eq!((owner.start, owner.end), (BASE + 0x100, BASE + 0x120));
            assert_eq!(owner.status.as_ref().unwrap().rows.len(), 3);

            // The last row governs: a run that ends in a row without
            // unwind information starts no function there.
            let last_empty = index_with(
                compressed,
                &[(0x100, CLEANUP), (0x120, FRAME), (0x120, 0)],
                &[(0x100, 0x300)],
            );
            assert_eq!(
                starts(&last_empty, RowOrder::Libunwind),
                Ok(BTreeSet::from([BASE + 0x100]))
            );

            // The LSDA belongs to the run's last row, as libunwind finds it.
            let owned_last = index_with(
                compressed,
                &[(0x100, FRAME), (0x100, CLEANUP), (0x120, FRAME)],
                &[(0x100, 0x300)],
            );
            let owners = read_as(&owned_last, &LSDA, RowOrder::Libunwind).unwrap();
            let owner = &owners[&(BASE + 0x100)];
            assert_eq!((owner.start, owner.end), (BASE + 0x100, BASE + 0x120));
            assert!(owner.status.is_ok());
            let owned_first = index_with(
                compressed,
                &[(0x100, CLEANUP), (0x100, FRAME), (0x120, FRAME)],
                &[(0x100, 0x300)],
            );
            assert_eq!(
                read_as(&owned_first, &LSDA, RowOrder::Libunwind),
                Err("compact-unwind LSDA descriptor disagrees with its function row")
            );
        }
    }

    /// Libunwind's order still refuses what libunwind could not read, each
    /// with its own reason, and reads an index without runs as the strict
    /// order does.
    #[test]
    fn libunwind_order_refuses_malformed_rows_precisely_and_agrees_elsewhere() {
        for compressed in [false, true] {
            let starts = |rows: &[(u32, u32)]| {
                function_row_starts(
                    BASE,
                    section(&index_with(compressed, rows, &[])),
                    RowOrder::Libunwind,
                )
            };
            assert_eq!(
                starts(&[(0x100, FRAME), (0x140, FRAME), (0x120, FRAME)]),
                Err("compact-unwind function offsets decrease within a page")
            );
            assert_eq!(
                starts(&[(0x100, FRAME), (0x122, FRAME)]),
                Err("unaligned compact-unwind function offset")
            );
            assert_eq!(
                starts(&[(0x100, FRAME), (0x120, 0x2000_0000 | FRAME)]),
                Err("compact-unwind personality index exceeds the personality array")
            );
            if !compressed {
                assert_eq!(
                    starts(&[(0x100, FRAME), (0x300, FRAME)]),
                    Err("compact-unwind row is outside its first-level index range")
                );
            }
            for order in [RowOrder::Strict, RowOrder::Libunwind] {
                let bytes = compact(compressed);
                assert_eq!(
                    read_as(&bytes, &LSDA, order),
                    read(&bytes, &LSDA),
                    "{order:?}"
                );
                assert_eq!(
                    function_starts(BASE, section(&bytes), order),
                    function_starts(BASE, section(&bytes), RowOrder::Strict)
                );
            }
        }
    }

    #[test]
    fn function_starts_require_nonzero_entry_rows_in_both_page_layouts() {
        let starts = |bytes: &[u8]| {
            function_starts(
                BASE,
                Section {
                    address: BASE + 0x200,
                    file_offset: 0x8200,
                    bytes,
                },
                RowOrder::Strict,
            )
        };
        for compressed in [false, true] {
            let mut bytes = compact(compressed);
            assert_eq!(
                starts(&bytes).unwrap(),
                BTreeSet::from([BASE + 0x100, BASE + 0x120])
            );
            let encoding = if compressed { 28 } else { 88 };
            for rejected in [0, 0x0200_0000 | NOT_FUNCTION_START] {
                put32(&mut bytes, encoding, rejected);
                assert_eq!(starts(&bytes).unwrap(), BTreeSet::from([BASE + 0x100]));
            }
            put32(&mut bytes, 60, 0x104); // LSDA descriptor owner disagrees.
            assert!(starts(&bytes).is_err());
        }
    }

    #[test]
    fn function_row_starts_do_not_depend_on_the_lsda_descriptors() {
        let rows = |bytes: &[u8]| {
            function_row_starts(
                BASE,
                Section {
                    address: BASE + 0x200,
                    file_offset: 0x8200,
                    bytes,
                },
                RowOrder::Strict,
            )
        };
        for compressed in [false, true] {
            let mut bytes = compact(compressed);
            let both = BTreeSet::from([BASE + 0x100, BASE + 0x120]);
            assert_eq!(rows(&bytes).unwrap(), both);
            put32(&mut bytes, 60, 0x104); // LSDA descriptor owner disagrees.
            assert_eq!(rows(&bytes).unwrap(), both);
            // A row that is no function start is still left out, and a
            // page that is not in order still fails.
            let encoding = if compressed { 28 } else { 88 };
            put32(&mut bytes, encoding, 0x0200_0000 | NOT_FUNCTION_START);
            assert_eq!(rows(&bytes).unwrap(), BTreeSet::from([BASE + 0x100]));
            put32(&mut bytes, 36, 0x400); // First-level rows out of order.
            assert!(rows(&bytes).is_err());
        }
    }

    /// `UNWIND_ARM64_MODE_DWARF` with a personality number and without the flag
    /// for a table, as ld64 and LLD write it.
    const FRAMED: u32 = 0x1000_0000 | ARM64_MODE_DWARF;
    const FRAMES_AT: u64 = 0x800;

    /// An `__eh_frame` section of one CIE, which names a personality routine 64
    /// bytes behind its pointer, and a record for each function offset with the
    /// offset of its exception table.
    fn frames_with(functions: &[(u32, Option<u32>)]) -> (Vec<u8>, Vec<(u64, u64)>) {
        let mut bytes = Vec::from(24_u32.to_le_bytes());
        bytes.extend([0; 4]);
        bytes.extend(b"\x01zPLR\0\x01\x78\x1e\x07\x9b\x40\0\0\0\x10\x10\0\0\0");
        let mut rows = Vec::new();
        for &(function, table) in functions {
            let at = bytes.len();
            rows.push((BASE + u64::from(function), BASE + FRAMES_AT + at as u64));
            bytes.extend(32_u32.to_le_bytes());
            bytes.extend((at as u32 + 4).to_le_bytes());
            let begin = u64::from(function).wrapping_sub(FRAMES_AT + bytes.len() as u64);
            bytes.extend(begin.to_le_bytes());
            bytes.extend(0x20_u64.to_le_bytes());
            bytes.push(8);
            let field = FRAMES_AT + bytes.len() as u64;
            let table = table.map_or(0, |table| u64::from(table).wrapping_sub(field));
            bytes.extend(table.to_le_bytes());
            bytes.extend([0; 3]);
        }
        (bytes, rows)
    }

    fn by_function(
        compact: &[u8],
        functions: &[(u32, Option<u32>)],
    ) -> Result<ByFunction, &'static str> {
        let (bytes, rows) = frames_with(functions);
        let frames = Frames {
            section: Section {
                address: BASE + FRAMES_AT,
                file_offset: 0x8800,
                bytes: &bytes,
            },
            rows,
        };
        by_function_in(compact, &Ok(frames))
    }

    fn by_function_in(
        compact: &[u8],
        frames: &Result<Frames<'_>, &'static str>,
    ) -> Result<ByFunction, &'static str> {
        let lsda = Section {
            address: BASE + 0x300,
            file_offset: 0x8300,
            bytes: &LSDA,
        };
        parse_by_function(BASE, section(compact), lsda, frames)
    }

    const FRAMED_ROWS: [(u32, u32); 5] = [
        (0x100, FRAMED),
        (0x120, FRAME),
        (0x140, CLEANUP),
        (0x160, FRAMED),
        (0x180, FRAME),
    ];
    const FRAMED_LSDAS: [(u32, u32); 3] = [(0x100, 0x300), (0x140, 0x300), (0x160, 0x300)];
    const FRAMED_TABLES: [(u32, Option<u32>); 2] = [(0x100, Some(0x300)), (0x160, Some(0x300))];

    /// A row that leaves its function to a frame description needs no flag for
    /// a descriptor when both name the same table. The table is then that of
    /// the description, and so is the personality routine; every other row is
    /// read as before. The orders of earlier releases refuse the index for it.
    #[test]
    fn a_row_left_to_its_frame_description_needs_no_flag() {
        for compressed in [false, true] {
            let bytes = index_with(compressed, &FRAMED_ROWS, &FRAMED_LSDAS);
            for order in [RowOrder::Strict, RowOrder::Libunwind] {
                assert_eq!(read_as(&bytes, &LSDA, order), Err(DISAGREES));
            }
            let found = by_function(&bytes, &FRAMED_TABLES).unwrap();
            assert!(found.doubts.is_empty() && found.strays.is_empty());
            let starts: Vec<_> = found.owners.keys().map(|start| start - BASE).collect();
            assert_eq!(starts, [0x100, 0x140, 0x160]);
            for (start, owner) in &found.owners {
                assert_eq!((owner.start, owner.end), (*start, start + 0x20));
                assert_eq!(owner.lsda_file_offset, Some(0x8300));
                assert_eq!(owner.status.as_ref().unwrap().rows.len(), 3);
                let personality = owner.personality.as_ref().unwrap();
                let shown = (personality.slot - BASE, personality.file_offset);
                // The pointer is 19 bytes behind the start of the CIE; the
                // index has its personality array at offset 32.
                let expected = if *start == BASE + 0x140 {
                    (0x400, 0x8220)
                } else {
                    (FRAMES_AT + 19 + 0x40, 0x8800 + 19)
                };
                assert_eq!(shown, expected);
            }
            // An index that the earlier order accepts is read the same.
            let plain = index_with(compressed, &FRAMED_ROWS[1..3], &FRAMED_LSDAS[1..2]);
            let found = by_function(&plain, &[]).unwrap();
            assert_eq!(
                Ok(found.owners),
                read_as(&plain, &LSDA, RowOrder::Libunwind)
            );
            assert!(found.doubts.is_empty() && found.strays.is_empty());
        }
    }

    /// A row that does not fit makes its own function doubtful, and the others
    /// keep what they say.
    #[test]
    fn a_row_that_does_not_fit_costs_its_own_function_alone() {
        const UNLISTED: &str = "the frame description names an exception table that the compact-unwind index does not list";
        let whole = index_with(false, &FRAMED_ROWS, &FRAMED_LSDAS);
        let good = by_function(&whole, &FRAMED_TABLES).unwrap().owners;
        let row = |changed: (u32, u32)| {
            FRAMED_ROWS.map(|row| if row.0 == changed.0 { changed } else { row })
        };
        let table = |table| [FRAMED_TABLES[0], (0x160, table)];
        let with = |more: (u32, u32)| {
            let mut all = FRAMED_LSDAS.to_vec();
            all.push(more);
            all.sort_unstable();
            all
        };
        let without = |start: u32| {
            let mut all = FRAMED_LSDAS.to_vec();
            all.retain(|&(function, _)| function != start);
            all
        };
        for compressed in [false, true] {
            for (rows, lsdas, frames, doubtful, reason) in [
                // The two name different tables, or only one names one.
                (
                    FRAMED_ROWS,
                    FRAMED_LSDAS.to_vec(),
                    table(Some(0x304)).to_vec(),
                    0x160,
                    FRAME_NAMES_ANOTHER,
                ),
                (
                    FRAMED_ROWS,
                    FRAMED_LSDAS.to_vec(),
                    table(None).to_vec(),
                    0x160,
                    FRAME_NAMES_NONE,
                ),
                (
                    FRAMED_ROWS,
                    without(0x160),
                    FRAMED_TABLES.to_vec(),
                    0x160,
                    UNLISTED,
                ),
                // The flag does not hide it.
                (
                    row((0x160, FRAMED | HAS_LSDA)),
                    FRAMED_LSDAS.to_vec(),
                    table(Some(0x304)).to_vec(),
                    0x160,
                    FRAME_NAMES_ANOTHER,
                ),
                // There is no frame description.
                (
                    FRAMED_ROWS,
                    FRAMED_LSDAS.to_vec(),
                    vec![FRAMED_TABLES[0]],
                    0x160,
                    NO_FRAME_DESCRIPTION,
                ),
                // Any other row needs the flag, and a flag its descriptor.
                (
                    FRAMED_ROWS,
                    with((0x120, 0x300)),
                    FRAMED_TABLES.to_vec(),
                    0x120,
                    DISAGREES,
                ),
                (
                    FRAMED_ROWS,
                    without(0x140),
                    FRAMED_TABLES.to_vec(),
                    0x140,
                    DISAGREES,
                ),
                (
                    row((0x120, 0x2000_0000 | FRAME)),
                    FRAMED_LSDAS.to_vec(),
                    FRAMED_TABLES.to_vec(),
                    0x120,
                    NO_SUCH_PERSONALITY,
                ),
            ] {
                let bytes = index_with(compressed, &rows, &lsdas);
                let found = by_function(&bytes, &frames).unwrap();
                let doubtful = BASE + doubtful;
                assert_eq!(found.doubts, BTreeMap::from([(doubtful, reason)]));
                assert!(found.strays.is_empty(), "{reason}");
                let shown = |owners: &BTreeMap<u64, Owner>| -> Vec<_> {
                    let others = owners.iter().filter(|(start, _)| **start != doubtful);
                    others
                        .map(|(start, owner)| {
                            let personality = owner.personality.clone();
                            (*start, owner.status.clone(), personality)
                        })
                        .collect()
                };
                assert_eq!(shown(&found.owners), shown(&good), "{reason}");
                assert!(!found.owners.contains_key(&doubtful), "{reason}");
            }
            // One between two rows belongs to a function the index does not say.
            let bytes = index_with(compressed, &FRAMED_ROWS, &with((0x124, 0x300)));
            let found = by_function(&bytes, &FRAMED_TABLES).unwrap();
            assert_eq!(found.strays, [(BASE + 0x124, BASE + 0x120)]);
            assert!(found.doubts.is_empty() && found.owners.len() == 3);
            // Without the frame descriptions the rows left to them say nothing.
            let bytes = index_with(compressed, &FRAMED_ROWS, &FRAMED_LSDAS);
            let found = by_function_in(&bytes, &Err("unread")).unwrap();
            let doubts = [0x100, 0x160].map(|start| (BASE + start, "unread"));
            assert_eq!(found.doubts, BTreeMap::from(doubts));
            assert!(found.owners.keys().eq([&(BASE + 0x140)]));
        }
    }

    /// Libunwind searches the descriptors in halves, and the start of a row is
    /// the end of the one before it: an index out of order says nothing.
    #[test]
    fn an_index_out_of_order_is_refused_as_a_whole() {
        for compressed in [false, true] {
            let mut lsdas = FRAMED_LSDAS;
            lsdas.swap(0, 1);
            let bytes = index_with(compressed, &FRAMED_ROWS, &lsdas);
            assert_eq!(
                by_function(&bytes, &FRAMED_TABLES).unwrap_err(),
                "compact-unwind LSDA descriptors are out of order"
            );
            let mut rows = FRAMED_ROWS;
            rows.swap(2, 3);
            let bytes = index_with(compressed, &rows, &FRAMED_LSDAS);
            assert_eq!(
                by_function(&bytes, &FRAMED_TABLES).unwrap_err(),
                "compact-unwind function offsets decrease within a page"
            );
        }
    }

    #[test]
    fn retains_identical_cleanup_bytes_with_either_index_layout() {
        let mut expected = None;
        for compressed in [false, true] {
            let result = read(&compact(compressed), &LSDA).unwrap();
            let owner = &result[&(BASE + 0x100)];
            assert_eq!(result.len(), 1);
            assert_eq!(owner.start, BASE + 0x100);
            assert_eq!(owner.end, BASE + 0x120);
            assert_eq!(owner.descriptor_bytes, [0, 1, 0, 0, 0, 3, 0, 0]);
            assert_eq!(owner.descriptor_file_offset, 0x823c);
            assert_eq!(owner.lsda_address, BASE + 0x300);
            assert_eq!(owner.lsda_file_offset, Some(0x8300));
            let rows = &owner.status.as_ref().unwrap().rows;
            assert_eq!(rows.len(), 3);
            assert_eq!(rows[0].protected_start, BASE + 0x100);
            assert_eq!(rows[0].protected_end, BASE + 0x104);
            assert_eq!(rows[0].landing_pad, Some(BASE + 0x10c));
            assert_eq!(rows[0].file_offset, 0x8304);
            assert_eq!(rows[0].bytes, [0, 4, 12, 0]);
            assert_eq!(rows[1].landing_pad, None);
            assert_eq!(rows[2].landing_pad, Some(BASE + 0x110));
            if let Some(expected) = &expected {
                assert_eq!(expected, &result);
            } else {
                expected = Some(result);
            }
        }
    }

    #[test]
    fn rejects_bad_indexes_and_ambiguous_ownership() {
        for (at, word, reason) in [
            (20, 28, "overlapping compact-unwind index sections"),
            (
                56,
                60,
                "compact-unwind LSDA descriptor disagrees with its function row",
            ),
            (40, 64, "invalid compact-unwind first-level index ordering"),
            (
                60,
                0x104,
                "compact-unwind LSDA descriptor disagrees with its function row",
            ),
            (
                80,
                255 << 24,
                "invalid compact-unwind compressed encoding index",
            ),
            (
                84,
                0x44,
                "invalid compact-unwind function ordering or personality index",
            ),
        ] {
            let mut bytes = compact(true);
            put32(&mut bytes, at, word);
            assert_eq!(read(&bytes, &LSDA).unwrap_err(), reason, "at={at}");
        }
    }

    #[test]
    fn retains_owner_when_original_call_site_data_is_unusable() {
        for (offset, value, reason) in [
            (1, 0, "unsupported LSDA header encoding"),
            (
                3,
                13,
                "LSDA call-site table extends past its original range",
            ),
            (6, 32, "LSDA landing pad is outside the aligned owner range"),
            (7, 1, "LSDA catch and filter actions are unsupported"),
            (8, 0, "invalid or overlapping LSDA protected ranges"),
            (15, 0x80, "invalid LSDA call-site row"),
        ] {
            let mut lsda = LSDA;
            lsda[offset] = value;
            let owners = read(&compact(true), &lsda).unwrap();
            let owner = &owners[&(BASE + 0x100)];
            assert_eq!(owner.status, Err(reason), "offset={offset}");
        }
    }

    #[test]
    fn typed_lsda_keeps_cleanup_rows_and_unresolved_actions_separate() {
        let lsda = [
            0xff, 0x9b, 21, 1, 12, // TTBase at byte 24
            0, 4, 12, 0, // First cleanup
            4, 4, 16, 1, // Typed action
            8, 8, 20, 0, // Another cleanup
            1, 0, 0, 0, 0, 0, 0, // Action/type area
        ];
        let owner_range = BASE + 0x100..BASE + 0x120;
        let parse =
            |bytes: &[u8], typed| parse_lsda(bytes, 0x8300, owner_range.clone(), &mut 3, typed);
        let table = parse(&lsda, true).unwrap();
        assert_eq!(table.type_table_base, Some(0x8318));
        assert_eq!(table.header, &lsda[..5]);
        assert_eq!(table.rows.len(), 3);
        assert_eq!(table.rows[0].landing_pad, Some(BASE + 0x10c));
        assert_eq!(table.rows[0].action, None);
        assert_eq!(table.rows[1].landing_pad, Some(BASE + 0x110));
        assert_eq!(table.rows[1].action, NonZeroU64::new(1));
        assert_eq!(table.rows[1].bytes, [4, 4, 16, 1]);
        assert_eq!(table.rows[1].file_offset, 0x8309);
        assert_eq!(table.rows[2].landing_pad, Some(BASE + 0x114));
        assert_eq!(table.rows[2].action, None);
        assert_eq!(parse(&lsda, false), Err("unsupported LSDA header encoding"));
        for (index, value, reason) in [
            (
                2,
                13,
                "LSDA call-site table extends past its original range",
            ),
            (2, 22, "LSDA type-table base is outside its original range"),
            (3, 3, "unsupported LSDA header encoding"),
            (12, 12, "LSDA action offset is outside its original range"),
        ] {
            let mut damaged = lsda;
            damaged[index] = value;
            assert_eq!(parse(&damaged, true), Err(reason), "index={index}");
        }
        assert_eq!(
            parse_lsda(&lsda, 0x8300, owner_range, &mut 2, true),
            Err("LSDA call-site rows exceed the inspection limit")
        );
    }

    #[test]
    fn absent_section_does_not_fabricate_file_offsets() {
        let bytes = compact(true);
        let owners = parse(
            BASE,
            Section {
                address: BASE + 0x200,
                file_offset: 0x8200,
                bytes: &bytes,
            },
            Section {
                address: 0,
                file_offset: 0,
                bytes: &[],
            },
            true,
            RowOrder::Strict,
        )
        .unwrap();
        assert_eq!(owners[&(BASE + 0x100)].lsda_file_offset, None);
        assert_eq!(
            owners[&(BASE + 0x100)].status,
            Err("LSDA address is outside the original exception table"),
        );
    }
}
