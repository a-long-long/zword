//! The packed relative relocation table of an ELF image (`DT_RELR`, and
//! Android's `DT_ANDROID_RELR`): the one decoder of the format.
//!
//! System V gABI, "Relative Relocation Table" (section 6.2) and "Dynamic
//! Section" (table 8.1), <https://gabi.xinuos.com/elf/06-reloc.html>:
//! the table is a sequence of 8-byte words in an ELFCLASS64 image. A word
//! with bit 0 clear is the address of one slot to relocate. It may be
//! followed by bitmaps, words with bit 0 set, of which each describes the
//! next 63 words of the image: bit `n` (1 to 63) marks word `n - 1`. The
//! table starts with an address. A slot holds its own addend, and the loader
//! adds the load base to it. The tags are `DT_RELRSZ` 35 (bytes), `DT_RELR`
//! 36 and `DT_RELRENT` 37 (bytes of one entry, 8 here); a loader applies this
//! table before `DT_REL` and `DT_RELA`.
//!
//! Android 9 and 10 (API 28 and 29) read the same encoding under tags of the
//! range reserved for the system, and every later version still does
//! (bionic, `android-changes-for-ndk-developers.md` and `linker.cpp`):
//! `DT_ANDROID_RELR` 0x6fffe000, `DT_ANDROID_RELRSZ` 0x6fffe001 and
//! `DT_ANDROID_RELRENT` 0x6fffe003. Its loader refuses an image whose entry
//! size is not the size of a word, and accepts one that states none.
//!
//! Android's older packing (`DT_ANDROID_REL`, `DT_ANDROID_RELA`, "APS2") is
//! another format, which [`crate::elf_aps2`] decodes.
//!
//! Only little-endian ELF64 images of x86-64 and AArch64 are read, as
//! `Image::elf_relative_relocations` does for `DT_RELA`.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use crate::{elf_aps2, image::Image};

/// Names what this module computes in the keys of results stored for an
/// image that declares such a table or Android's older one. The keys of any
/// other image do not carry it. Change it, and [`MARKER`], when the decoder
/// answers differently.
pub(crate) const VERSION: u32 = 2;
/// The part of a key that names [`VERSION`].
const MARKER: &str = "elf-relr-v2";

const ENTRY_BYTES: u64 = 8;
const SLOT_BYTES: u64 = 8;
const BITMAP_SLOTS: u64 = 63;
/// Table bytes per read.
const BLOCK_BYTES: u64 = 16 * 1024;
/// Table bytes read. A bitmap may mark no slot, so the bound on slots does
/// not bound the table.
const MAX_TABLE_BYTES: u64 = 64 << 20;
/// Image bytes per read of the slots' addends.
const VALUE_WINDOW: u64 = 64 * 1024;

const DT_RELRSZ: u64 = 35;
const DT_RELR: u64 = 36;
const DT_RELRENT: u64 = 37;
const DT_ANDROID_RELR: u64 = 0x6fff_e000;
const DT_ANDROID_RELRSZ: u64 = 0x6fff_e001;
const DT_ANDROID_RELRENT: u64 = 0x6fff_e003;

/// Why a list of relative relocations misses some of the image's.
pub(crate) const LIMIT: &str = "more relative relocations than the bound of this reader";
pub(crate) const OVERLAP: &str = "relative relocations that write the same bytes twice";
const REPEATED_TAG: &str = "the dynamic table gives two values for one RELR tag";
const TWO_TABLES: &str = "DT_RELR and DT_ANDROID_RELR describe different tables";
const NO_ADDRESS: &str = "a RELR table size without a table address";
const NO_SIZE: &str = "a RELR table address without a table size";
const ENTRY_SIZE: &str = "a RELR entry size other than 8";
const PARTIAL_ENTRY: &str = "a RELR table size that is not a multiple of 8";
const TABLE_BOUND: &str = "a RELR table larger than 64 MiB";
const UNREADABLE: &str = "a RELR table that is not all file data of one segment";
const STOPPED: &str = "a RELR table whose read was stopped";
const BITMAP_FIRST: &str = "a RELR table that starts with a bitmap";
const WRAPS: &str = "a RELR entry past the end of the address space";
const NOT_FILE_DATA: &str = "RELR slots that are not file data of one segment";

/// The RELR tags of a dynamic table: address, size and entry size, of the
/// gABI and of Android. Beside them those of Android's older packing.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Tags {
    values: [[Option<u64>; 3]; 2],
    conflict: bool,
    older: elf_aps2::Tags,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Declared {
    Absent,
    Table { address: u64, size: u64 },
    Invalid(&'static str),
}

impl Tags {
    /// Take one row of the dynamic table. Call it for the rows before
    /// `DT_NULL` only.
    pub(crate) fn note(&mut self, tag: u64, value: u64) {
        let (group, field) = match tag {
            DT_RELR => (0, 0),
            DT_RELRSZ => (0, 1),
            DT_RELRENT => (0, 2),
            DT_ANDROID_RELR => (1, 0),
            DT_ANDROID_RELRSZ => (1, 1),
            DT_ANDROID_RELRENT => (1, 2),
            _ => return self.older.note(tag, value),
        };
        let known = &mut self.values[group][field];
        self.conflict |= known.is_some_and(|known| known != value);
        *known = Some(value);
    }

    /// Whether the image names a table, valid or not, or has relocations in
    /// Android's older packing.
    pub(crate) fn declares(&self) -> bool {
        self.older.declares()
            || self
                .values
                .iter()
                .any(|[address, size, _]| address.is_some() || size.is_some())
    }

    /// The tags of Android's older packing.
    pub(crate) fn older(&self) -> &elf_aps2::Tags {
        &self.older
    }

    fn declared(&self) -> Declared {
        if self.conflict {
            return Declared::Invalid(REPEATED_TAG);
        }
        let table = |[address, size, entry]: [Option<u64>; 3]| match (address, size) {
            (None, None) | (_, Some(0)) => Declared::Absent,
            (None, Some(_)) => Declared::Invalid(NO_ADDRESS),
            (Some(_), None) => Declared::Invalid(NO_SIZE),
            _ if entry.is_some_and(|entry| entry != ENTRY_BYTES) => Declared::Invalid(ENTRY_SIZE),
            (Some(address), Some(size)) => Declared::Table { address, size },
        };
        match (table(self.values[0]), table(self.values[1])) {
            (one, Declared::Absent) | (Declared::Absent, one) => one,
            (one, other) if one == other => one,
            (Declared::Invalid(reason), _) | (_, Declared::Invalid(reason)) => {
                Declared::Invalid(reason)
            }
            // glibc knows only the first tag, and bionic takes whichever
            // comes last in the dynamic table.
            _ => Declared::Invalid(TWO_TABLES),
        }
    }
}

/// Where the next bitmap applies.
#[derive(Debug, Default, Clone, Copy)]
enum Next {
    /// No address yet.
    #[default]
    Unknown,
    At(u64),
    /// Past the end of the address space.
    Past,
}

/// The state between two entries.
#[derive(Debug, Default)]
struct Decoder {
    next: Next,
}

impl Decoder {
    /// Give the slots of one entry to `emit`, in address order, until it
    /// takes no more. An error ends the table.
    fn entry(&mut self, entry: u64, emit: &mut dyn FnMut(u64) -> bool) -> Result<(), &'static str> {
        let whole = |slot: u64| slot.checked_add(SLOT_BYTES).ok_or(WRAPS);
        if entry & 1 == 0 {
            self.next = Next::At(whole(entry)?);
            return if emit(entry) { Ok(()) } else { Err(LIMIT) };
        }
        let base = match self.next {
            Next::At(base) => base,
            Next::Unknown => return Err(BITMAP_FIRST),
            Next::Past => return Err(WRAPS),
        };
        let mut bits = entry >> 1;
        while bits != 0 {
            let slot = base
                .checked_add(u64::from(bits.trailing_zeros()) * SLOT_BYTES)
                .ok_or(WRAPS)?;
            whole(slot)?;
            if !emit(slot) {
                return Err(LIMIT);
            }
            bits &= bits - 1;
        }
        self.next = base
            .checked_add(BITMAP_SLOTS * SLOT_BYTES)
            .map_or(Next::Past, Next::At);
        Ok(())
    }
}

/// Up to `limit` slots of the table `tags` names with the addend each holds,
/// sorted by address, and why the list is not whole. What was read before a
/// defect is kept; a slot whose value cannot be told is left out. `stop` is
/// asked once per block of the table.
pub(crate) fn rows(
    image: &Image,
    tags: &Tags,
    limit: usize,
    stop: &dyn Fn() -> bool,
) -> (Vec<(u64, u64)>, Option<&'static str>) {
    let mut rows = Vec::new();
    let (address, size) = match tags.declared() {
        Declared::Absent => return (rows, None),
        Declared::Invalid(reason) => return (rows, Some(reason)),
        Declared::Table { address, size } => (address, size),
    };
    let mut incomplete = read_table(image, address, size, stop, &mut |slot| {
        let room = rows.len() < limit;
        if room {
            rows.push((slot, 0));
        }
        room
    });
    // A list of plain addresses in any order is a valid table.
    if !rows.is_sorted() {
        rows.sort_unstable();
    }
    if drop_overlaps(&mut rows) {
        incomplete = incomplete.or(Some(OVERLAP));
    }
    if !read_addends(image, &mut rows) {
        incomplete = incomplete.or(Some(NOT_FILE_DATA));
    }
    (rows, incomplete)
}

fn read_table(
    image: &Image,
    address: u64,
    size: u64,
    stop: &dyn Fn() -> bool,
    emit: &mut dyn FnMut(u64) -> bool,
) -> Option<&'static str> {
    let whole = size - size % ENTRY_BYTES;
    let bounded = whole.min(MAX_TABLE_BYTES);
    let mut decoder = Decoder::default();
    let mut at = 0;
    while at < bounded {
        if at != 0 && stop() {
            return Some(STOPPED);
        }
        let length = (bounded - at).min(BLOCK_BYTES);
        let Some(bytes) = address
            .checked_add(at)
            .and_then(|start| image.read_elf_metadata(start, length).ok())
        else {
            return Some(UNREADABLE);
        };
        for entry in bytes.as_chunks::<8>().0 {
            if let Err(reason) = decoder.entry(u64::from_le_bytes(*entry), emit) {
                return Some(reason);
            }
        }
        at += length;
    }
    if whole > bounded {
        Some(TABLE_BOUND)
    } else {
        (whole != size).then_some(PARTIAL_ENTRY)
    }
}

/// Drop every slot of sorted `rows` that shares a byte with another: the
/// loader adds its base twice there, so neither value is an address of the
/// image. Whether there was one.
pub(crate) fn drop_overlaps(rows: &mut Vec<(u64, u64)>) -> bool {
    let close = |low: u64, high: u64| high - low < SLOT_BYTES;
    let before = rows.len();
    let mut kept = 0;
    let mut previous = None;
    for index in 0..before {
        let slot = rows[index].0;
        let shared = previous.is_some_and(|previous| close(previous, slot))
            || rows.get(index + 1).is_some_and(|next| close(slot, next.0));
        previous = Some(slot);
        if !shared {
            rows[kept] = rows[index];
            kept += 1;
        }
    }
    rows.truncate(kept);
    kept != before
}

/// Whether a write of a word at `slot` shares a byte with one at a slot of
/// `slots`, sorted.
pub(crate) fn overlaps(slots: &[u64], slot: u64) -> bool {
    let at = slots.partition_point(|&known| known < slot);
    let close = |known: Option<&u64>| known.is_some_and(|&known| known.abs_diff(slot) < SLOT_BYTES);
    close(slots.get(at)) || close(at.checked_sub(1).and_then(|at| slots.get(at)))
}

/// Read the word each slot of sorted `rows` holds, in windows that never
/// overlap. Slots that are not file data of exactly one segment are dropped;
/// whether there was none.
fn read_addends(image: &Image, rows: &mut Vec<(u64, u64)>) -> bool {
    struct Mapping {
        start: u64,
        /// End of the bytes the file holds.
        backed: u64,
        offset: u64,
        /// End of the memory of this and every lower mapping.
        reach: u64,
    }
    if rows.is_empty() {
        return true;
    }
    let mut mappings: Vec<Mapping> = image
        .info
        .segments
        .iter()
        .filter(|segment| segment.memory_size != 0)
        .map(|segment| Mapping {
            start: segment.address,
            backed: segment
                .address
                .saturating_add(segment.file_size.min(segment.memory_size)),
            offset: segment.file_offset,
            reach: segment.address.saturating_add(segment.memory_size),
        })
        .collect();
    mappings.sort_by_key(|mapping| mapping.start);
    for index in 1..mappings.len() {
        mappings[index].reach = mappings[index].reach.max(mappings[index - 1].reach);
    }
    // The run of file bytes that only one mapping gives, from `slot` on.
    let run = |slot: u64| {
        let index = mappings
            .partition_point(|mapping| mapping.start <= slot)
            .checked_sub(1)?;
        let mapping = &mappings[index];
        if index
            .checked_sub(1)
            .is_some_and(|below| mappings[below].reach > slot)
        {
            return None;
        }
        let end = mappings
            .get(index + 1)
            .map_or(mapping.backed, |above| mapping.backed.min(above.start));
        let offset = mapping.offset.checked_add(slot - mapping.start)?;
        (end.checked_sub(slot)? >= SLOT_BYTES).then_some((offset, end))
    };
    let total = rows.len();
    let mut kept = 0;
    let mut index = 0;
    let mut window = Vec::new();
    while index < total {
        let first = rows[index].0;
        let Some((offset, end)) = run(first) else {
            index += 1;
            continue;
        };
        let end = end.min(first.saturating_add(VALUE_WINDOW));
        let count = rows[index..].partition_point(|row| end - row.0.min(end) >= SLOT_BYTES);
        let length = rows[index + count - 1].0 - first + SLOT_BYTES;
        window.clear();
        window.resize(length as usize, 0);
        if image.read_source(0, offset, &mut window).is_ok() {
            for row in index..index + count {
                let slot = rows[row].0;
                let at = (slot - first) as usize;
                let word = window[at..at + 8].try_into().expect("eight bytes");
                rows[kept] = (slot, u64::from_le_bytes(word));
                kept += 1;
            }
        }
        index += count;
    }
    rows.truncate(kept);
    kept == total
}

/// Whether this module reads tables of images of this format and
/// architecture: a result of any other image does not depend on it.
pub(crate) fn reads(format: &str, architecture: &str) -> bool {
    format == "elf" && matches!(architecture, "x86_64" | "aarch64")
}

/// Whether the stored file at `path` is an image with a RELR table or
/// Android's older packing, of the kind this module reads, by its header,
/// program headers and dynamic table alone. `None` when they cannot be read.
fn file_declares_table(path: &Path) -> Option<bool> {
    let Some(file) = file_tags(path)? else {
        return Some(false);
    };
    // x86-64 (62) or AArch64 (183).
    Some(file.wide && matches!(file.machine, 62 | 183) && file.tags.declares())
}

/// As [`file_declares_table`], for Android's older packing in a 32-bit or
/// 64-bit image of any machine.
fn file_declares_older_packing(path: &Path) -> Option<bool> {
    Some(file_tags(path)?.is_some_and(|file| file.tags.older.declares()))
}

struct FileTags {
    wide: bool,
    machine: u16,
    tags: Tags,
}

/// What the header and the dynamic table of a stored little-endian ELF file
/// say: `Some(None)` for any other file.
fn file_tags(path: &Path) -> Option<Option<FileTags>> {
    const PT_DYNAMIC: u32 = 2;
    const MAX_DYNAMIC_BYTES: u64 = 64 * 1024;
    let mut file = File::open(path).ok()?;
    let mut header = Vec::new();
    (&mut file).take(64).read_to_end(&mut header).ok()?;
    if !header.starts_with(b"\x7fELF") {
        return Some(None);
    }
    let wide = match header.get(4..6)? {
        [1, 1] => false,
        [2, 1] => true,
        _ => return Some(None),
    };
    // Little-endian words of the image's class.
    let word = |bytes: &[u8], at: usize| {
        let bytes = bytes.get(at..at + if wide { 8 } else { 4 })?;
        Some(
            bytes
                .iter()
                .rev()
                .fold(0, |value, &byte| value << 8 | u64::from(byte)),
        )
    };
    let half = |at: usize| Some(u16::from_le_bytes([*header.get(at)?, *header.get(at + 1)?]));
    let mut found = FileTags {
        wide,
        machine: half(18)?,
        tags: Tags::default(),
    };
    // The program header table, the size and count of its rows, and the
    // offset and size in the file that a row gives.
    let (table, entry, count, row_bytes, offset_at, size_at) = if wide {
        (word(&header, 32)?, half(54)?, half(56)?, 56, 8, 32)
    } else {
        (word(&header, 28)?, half(42)?, half(44)?, 32, 4, 16)
    };
    if usize::from(entry) != row_bytes {
        return Some(None);
    }
    let mut read = |offset: u64, length: u64| {
        let mut bytes = Vec::new();
        file.seek(SeekFrom::Start(offset)).ok()?;
        (&mut file).take(length).read_to_end(&mut bytes).ok()?;
        Some(bytes)
    };
    let wanted = usize::from(count) * row_bytes;
    let programs = read(table, wanted as u64)?;
    if programs.len() < wanted {
        return None;
    }
    let Some(dynamic) = programs
        .chunks_exact(row_bytes)
        .find(|row| row[..4] == PT_DYNAMIC.to_le_bytes())
    else {
        return Some(Some(found));
    };
    let bytes = read(
        word(dynamic, offset_at)?,
        word(dynamic, size_at)?.min(MAX_DYNAMIC_BYTES),
    )?;
    let half_row = if wide { 8 } else { 4 };
    for row in bytes.chunks_exact(2 * half_row) {
        match word(row, 0)? {
            0 => break,
            tag => found.tags.note(tag, word(row, half_row)?),
        }
    }
    Some(Some(found))
}

/// What the input a store holds for a binary says about results stored for
/// that binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StoredInput {
    /// It declares a RELR table or Android's older one: only a result with
    /// this module's part in its key was made with it.
    Packed,
    /// It declares neither: the keys are what they always were.
    Plain,
    /// The store holds no readable input, as after `input.bin` was removed.
    /// A result without this module's part in its key may be of either kind,
    /// so it counts only when it names the [`VERSION`] it was made with.
    Absent,
}

impl StoredInput {
    pub(crate) fn of(root: &Path, binary_id: &str) -> Self {
        crate::store::object_directory(root, binary_id, false)
            .map_or(Self::Absent, |directory| Self::in_directory(&directory))
    }

    /// As [`of`](Self::of), of the object directory `directory`.
    pub(crate) fn in_directory(directory: &Path) -> Self {
        match of_stored_input(directory, file_declares_table) {
            Some(true) => Self::Packed,
            Some(false) => Self::Plain,
            None => Self::Absent,
        }
    }

    /// The part of the key a result is stored under; empty for none.
    pub(crate) fn marker(self) -> &'static str {
        if self == Self::Packed { MARKER } else { "" }
    }

    /// The parts of the keys a result is looked up by, in order, each with
    /// whether a result found there must name the version it was made with.
    pub(crate) fn lookups(self) -> &'static [(&'static str, bool)] {
        match self {
            Self::Packed => &[(MARKER, false)],
            Self::Plain => &[("", false)],
            Self::Absent => &[(MARKER, false), ("", true)],
        }
    }
}

/// Whether the file at `path` is an ELF image with Android's older packing.
pub(crate) fn file_has_older_packing(path: &Path) -> bool {
    file_declares_older_packing(path) == Some(true)
}

/// Whether the input in the object directory `directory` declares Android's
/// older packing; `None` when the store holds no readable input.
pub(crate) fn stored_input_has_older_packing(directory: &Path) -> Option<bool> {
    of_stored_input(directory, file_declares_older_packing)
}

/// The answer of `ask` for the input in an object directory: `input.bin`, or
/// a repair copy the store wrote beside it.
pub(crate) fn of_stored_input<T>(directory: &Path, ask: fn(&Path) -> Option<T>) -> Option<T> {
    ask(&directory.join("input.bin")).or_else(|| {
        std::fs::read_dir(directory)
            .ok()?
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("input-") && name.ends_with(".bin"))
            })
            .find_map(|path| ask(&path))
    })
}

#[cfg(test)]
#[path = "elf_relr_tests.rs"]
pub(crate) mod tests;
