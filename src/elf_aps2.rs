//! Android's older packed relocations (`DT_ANDROID_RELA`, `DT_ANDROID_REL`).
//!
//! The table starts with the bytes `APS2`. Everything after them is a row of
//! signed LEB128 numbers: the count of relocations, the offset the first
//! relocation's distance is added to, and then groups until the count is
//! reached. A group gives its size and its flags, then the parts all its
//! relocations share, then the rest of each relocation in turn:
//!
//! | flag | set | clear |
//! |---|---|---|
//! | 1 | one `r_info` for the group | an `r_info` each |
//! | 2 | one distance to the previous offset | a distance each |
//! | 8 | addends, as differences to the previous addend | the addend is zero |
//! | 4 | with 8: one difference, added once for the group | a difference each |
//!
//! The shared parts stand in the order distance, `r_info`, addend, and so do
//! the parts of one relocation. The offset and the addend run on from group
//! to group; a group without flag 8 sets the addend to zero. Zeros may
//! follow the last group, because a linker does not shrink the table.
//!
//! Sources: Android's loader (bionic, `linker/linker_reloc_iterators.h` and
//! `linker/linker.cpp`), which defines the format by reading it, and the
//! writer of LLD (`AndroidPackedRelocationSection`). A 64-bit image has only
//! the form with addends: the loader refuses the other there.
//!
//! A group of three bytes can stand for any number of relocations, so
//! nothing is allocated by a count the table states: a reader takes the
//! relocations one by one and stops when it has enough. No table gives more
//! of them, of any type, than the file has words for: two that write one slot
//! leave no known value there, so a table of more is no linker's.

use crate::image::Image;

/// Names what this module computes in a stored function index of an image
/// that declares such a table: the import slots the table binds. Change it
/// when the decoder answers differently, with `elf_relr::VERSION`.
pub(crate) const VERSION: u32 = 1;

const DT_ANDROID_REL: u64 = 0x6000_000f;
const DT_ANDROID_RELSZ: u64 = 0x6000_0010;
const DT_ANDROID_RELA: u64 = 0x6000_0011;
const DT_ANDROID_RELASZ: u64 = 0x6000_0012;
/// The address and size tags of both forms, for the table's extent.
pub(crate) const EXTENT_TAGS: [(u64, u64); 2] = [
    (DT_ANDROID_RELA, DT_ANDROID_RELASZ),
    (DT_ANDROID_REL, DT_ANDROID_RELSZ),
];

const MAGIC: [u8; 4] = *b"APS2";
const GROUPED_BY_INFO: i64 = 1;
const GROUPED_BY_OFFSET_DELTA: i64 = 2;
const GROUPED_BY_ADDEND: i64 = 4;
const HAS_ADDEND: i64 = 8;

/// Table bytes per read.
const BLOCK_BYTES: u64 = 16 * 1024;
/// Table bytes read.
const MAX_TABLE_BYTES: u64 = 64 << 20;
/// Relocations decoded from one table of any size of file.
const MAX_ROWS: u64 = 16 << 20;
/// Steps between two questions whether to stop.
const STOP_STEPS: u64 = 4096;

/// Why a table was not read to its end.
const REPEATED_TAG: &str =
    "the dynamic table gives two values for one tag of Android's packed table";
const TWO_TABLES: &str = "both DT_ANDROID_REL and DT_ANDROID_RELA";
const NO_ADDRESS: &str = "a size of Android's packed table without its address";
const NO_SIZE: &str = "an address of Android's packed table without its size";
const NO_ADDENDS: &str = "DT_ANDROID_REL in a 64-bit image, which Android's loader refuses";
const NOT_PACKED: &str = "an Android packed table that does not start with APS2";
const TABLE_BOUND: &str = "an Android packed table larger than 64 MiB";
const UNREADABLE: &str = "an Android packed table that is not all file data of one segment";
const CUT_SHORT: &str = "an Android packed table that ends inside a relocation";
const WIDE_NUMBER: &str = "a number of more than 64 bits in Android's packed table";
const NEGATIVE: &str = "a negative count in Android's packed table";
const GROUP_SIZE: &str = "a group of Android's packed table with more relocations than are left";
const FLAGS: &str = "unknown group flags in Android's packed table";
const ADDENDS: &str = "addends in an Android packed table without room for them";
const STOPPED: &str = "an Android packed table whose read was stopped";
const ROWS_BOUND: &str = "more relocations in Android's packed table than the image has words in \
                          the file, or than the bound of this reader";

/// The tags of the table in a dynamic table.
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Tags {
    rel: [Option<u64>; 2],
    rela: [Option<u64>; 2],
    conflict: bool,
}

impl Tags {
    /// Take one row of the dynamic table, before `DT_NULL`.
    pub(crate) fn note(&mut self, tag: u64, value: u64) {
        let known = match tag {
            DT_ANDROID_REL => &mut self.rel[0],
            DT_ANDROID_RELSZ => &mut self.rel[1],
            DT_ANDROID_RELA => &mut self.rela[0],
            DT_ANDROID_RELASZ => &mut self.rela[1],
            _ => return,
        };
        self.conflict |= known.is_some_and(|known| known != value);
        *known = Some(value);
    }

    /// Whether the image names a table, valid or not.
    pub(crate) fn declares(&self) -> bool {
        self.rel.iter().chain(&self.rela).any(Option::is_some)
    }

    /// Address and size of the table of a 64-bit image.
    fn table(&self) -> Result<Option<(u64, u64)>, &'static str> {
        if self.conflict {
            return Err(REPEATED_TAG);
        }
        let one = |[address, size]: [Option<u64>; 2]| match (address, size) {
            (None, None) | (_, Some(0)) => Ok(None),
            (None, Some(_)) => Err(NO_ADDRESS),
            (Some(_), None) => Err(NO_SIZE),
            (Some(address), Some(size)) => Ok(Some((address, size))),
        };
        match (one(self.rel)?, one(self.rela)?) {
            (None, table) => Ok(table),
            (Some(_), None) => Err(NO_ADDENDS),
            (Some(_), Some(_)) => Err(TWO_TABLES),
        }
    }
}

/// One relocation of a table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Relocation {
    pub offset: u64,
    /// `r_info` as the image's class lays it out.
    pub info: u64,
    pub addend: u64,
    /// The offset in the table of the first byte that is this relocation's
    /// own, or of its group when the group gives all its parts.
    pub at: u64,
}

/// The words of a table: 64-bit or 32-bit, with addends or without.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Form {
    pub wide: bool,
    pub addends: bool,
}

impl Form {
    /// The words `bytes` of the file have room for: more relocations than
    /// that write some word twice.
    pub(crate) fn words(self, bytes: u64) -> u64 {
        bytes / if self.wide { 8 } else { 4 }
    }
}

/// What a decode hands on, and how it is cut short.
pub(crate) struct Reader<'a> {
    /// Takes a relocation; `false` ends the read with the reason given.
    pub emit: &'a mut dyn FnMut(Relocation) -> bool,
    /// The reason when `emit` takes no more.
    pub full: &'static str,
    pub stop: &'a dyn Fn() -> bool,
}

/// Give the relocations of the table `tags` name in a 64-bit little-endian
/// `image` to the reader in the order of the table. Returns why they are not
/// all of them; what was read before a defect was given.
pub(crate) fn read(image: &Image, tags: &Tags, reader: &mut Reader<'_>) -> Option<&'static str> {
    let (address, size) = match tags.table() {
        Ok(None) => return None,
        Ok(Some(table)) => table,
        Err(reason) => return Some(reason),
    };
    let form = Form {
        wide: true,
        addends: true,
    };
    let backed = image
        .info
        .segments
        .iter()
        .map(|segment| segment.file_size.min(segment.memory_size))
        .fold(0, u64::saturating_add)
        // Many segments can name the same bytes.
        .min(image.source_size(0).unwrap_or(0));
    decode(
        size,
        form,
        &mut form.words(backed),
        &mut |at, length| {
            image
                .read_elf_metadata(address.checked_add(at)?, length)
                .ok()
        },
        reader,
    )
}

/// As [`read`], of a table held whole. `room` is how many relocations may be
/// given, and is left with what remains of it.
pub(crate) fn read_bytes(
    table: &[u8],
    form: Form,
    room: &mut u64,
    reader: &mut Reader<'_>,
) -> Option<&'static str> {
    decode(
        table.len() as u64,
        form,
        room,
        &mut |at, length| {
            let start = usize::try_from(at).ok()?;
            Some(table.get(start..start + length as usize)?.to_vec())
        },
        reader,
    )
}

/// The numbers of a table, whose bytes are read a block at a time.
struct Numbers<'a> {
    read: &'a mut dyn FnMut(u64, u64) -> Option<Vec<u8>>,
    /// Bytes of the table that are read.
    end: u64,
    /// Why there are no more than `end`.
    past_end: &'static str,
    /// Offset of the next byte.
    at: u64,
    block: Vec<u8>,
    block_start: u64,
}

impl Numbers<'_> {
    fn byte(&mut self) -> Result<u8, &'static str> {
        if self.at == self.block_start + self.block.len() as u64 {
            if self.at >= self.end {
                return Err(self.past_end);
            }
            let length = (self.end - self.at).min(BLOCK_BYTES);
            self.block = (self.read)(self.at, length)
                .filter(|block| block.len() as u64 == length)
                .ok_or(UNREADABLE)?;
            self.block_start = self.at;
        }
        let byte = self.block[(self.at - self.block_start) as usize];
        self.at += 1;
        Ok(byte)
    }

    fn signed(&mut self) -> Result<i64, &'static str> {
        let mut value = 0;
        let mut shift = 0;
        loop {
            let byte = self.byte()?;
            let bits = i64::from(byte & 0x7f);
            // The tenth byte holds one bit and its sign.
            if shift == 63 && !matches!(byte, 0 | 0x7f) {
                return Err(WIDE_NUMBER);
            }
            value |= bits << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    value |= -1 << shift;
                }
                return Ok(value);
            }
        }
    }
}

fn decode(
    size: u64,
    form: Form,
    room: &mut u64,
    read: &mut dyn FnMut(u64, u64) -> Option<Vec<u8>>,
    reader: &mut Reader<'_>,
) -> Option<&'static str> {
    let mut numbers = Numbers {
        read,
        end: size.min(MAX_TABLE_BYTES),
        past_end: if size > MAX_TABLE_BYTES {
            TABLE_BOUND
        } else {
            CUT_SHORT
        },
        at: 0,
        block: Vec::new(),
        block_start: 0,
    };
    let bound = (*room).min(MAX_ROWS);
    let mut left = bound;
    let ended = groups(&mut numbers, form, &mut left, reader).err();
    *room -= bound - left;
    ended
}

fn groups(
    numbers: &mut Numbers<'_>,
    form: Form,
    room: &mut u64,
    reader: &mut Reader<'_>,
) -> Result<(), &'static str> {
    for expected in MAGIC {
        match numbers.byte() {
            Ok(byte) if byte == expected => {}
            Ok(_) | Err(CUT_SHORT) => return Err(NOT_PACKED),
            Err(reason) => return Err(reason),
        }
    }
    // The sums wrap at the width of the image's words.
    let word = |value: u64| {
        if form.wide {
            value
        } else {
            value & 0xffff_ffff
        }
    };
    let count = |value: i64| u64::try_from(value).map_err(|_| NEGATIVE);
    let mut left = count(numbers.signed()?)?;
    let mut offset = numbers.signed()? as u64;
    let mut addend = 0_u64;
    let mut steps = 0_u64;
    while left != 0 {
        let group_at = numbers.at;
        let size = count(numbers.signed()?)?;
        let flags = numbers.signed()?;
        if flags & !(GROUPED_BY_INFO | GROUPED_BY_OFFSET_DELTA | GROUPED_BY_ADDEND | HAS_ADDEND)
            != 0
        {
            return Err(FLAGS);
        }
        let has = |flag: i64| flags & flag != 0;
        if has(HAS_ADDEND) && !form.addends {
            return Err(ADDENDS);
        }
        let mut shared = |present: bool| present.then(|| numbers.signed()).transpose();
        let delta = shared(has(GROUPED_BY_OFFSET_DELTA))?;
        let info = shared(has(GROUPED_BY_INFO))?;
        let step = shared(has(HAS_ADDEND) && has(GROUPED_BY_ADDEND))?;
        if let Some(step) = step {
            addend = addend.wrapping_add(step as u64);
        }
        if !has(HAS_ADDEND) {
            addend = 0;
        }
        steps += 1;
        if steps.is_multiple_of(STOP_STEPS) && (reader.stop)() {
            return Err(STOPPED);
        }
        for _ in 0..size.min(left) {
            if *room == 0 {
                return Err(ROWS_BOUND);
            }
            *room -= 1;
            steps += 1;
            if steps.is_multiple_of(STOP_STEPS) && (reader.stop)() {
                return Err(STOPPED);
            }
            let own_at = numbers.at;
            let delta = delta.map_or_else(|| numbers.signed(), Ok)?;
            let info = info.map_or_else(|| numbers.signed(), Ok)?;
            if has(HAS_ADDEND) && step.is_none() {
                addend = addend.wrapping_add(numbers.signed()? as u64);
            }
            offset = offset.wrapping_add(delta as u64);
            let relocation = Relocation {
                offset: word(offset),
                info: word(info as u64),
                addend: word(addend),
                at: if numbers.at == own_at {
                    group_at
                } else {
                    own_at
                },
            };
            if !(reader.emit)(relocation) {
                return Err(reader.full);
            }
        }
        if size > left {
            return Err(GROUP_SIZE);
        }
        left -= size;
    }
    Ok(())
}

#[cfg(test)]
#[path = "elf_aps2_tests.rs"]
pub(crate) mod tests;
