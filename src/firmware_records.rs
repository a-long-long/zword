//! Firmware files that state the address of every byte: Intel HEX, Motorola
//! S-records and UF2.
//!
//! [`parse`] checks every record or block and returns the bytes as address
//! ranges. What the file does not hold is never filled in: a gap ends a range.
//! A damaged file is refused with the line or block that is wrong. The view an
//! analysis works on is made by [`view`].
//!
//! Bounds: an input of at most [`MAX_INPUT_BYTES`], whose bytes are at most
//! half of it; at most [`MAX_PIECES`] pieces that do not follow one another.
//! Work is linear in the input, plus one sort of the pieces.

pub(crate) mod families;
#[cfg(test)]
mod tests;
pub(crate) mod view;

use std::{collections::BTreeMap, io::Read as _, path::Path};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

pub(crate) const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_PIECES: usize = 256 * 1024;
/// How much of a file [`sniff`] looks at.
pub(crate) const SNIFF_BYTES: usize = 32;

const UF2_BLOCK: usize = 512;
const UF2_MAGIC: [u8; 8] = *b"UF2\nWQ]\x9e";
const UF2_MAGIC_END: u32 = 0x0ab1_6f30;
const UF2_DATA: usize = 476;
/// The end of the data area that holds an MD5 checksum when the flag is set.
const UF2_MD5: usize = 24;
const UF2_NOT_MAIN_FLASH: u32 = 0x1;
const UF2_FILE_CONTAINER: u32 = 0x1000;
const UF2_FAMILY: u32 = 0x2000;
const UF2_HAS_MD5: u32 = 0x4000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Format {
    IntelHex,
    SRecord,
    Uf2,
}

impl Format {
    /// The word in JSON, also of a stored view.
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::IntelHex => "intel_hex",
            Self::SRecord => "s_record",
            Self::Uf2 => "uf2",
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::IntelHex => "Intel HEX file",
            Self::SRecord => "Motorola S-record file",
            Self::Uf2 => "UF2 file",
        }
    }

    /// With the article: "an Intel HEX file".
    pub(crate) fn a_name(self) -> String {
        let article = if self == Self::IntelHex { "an" } else { "a" };
        format!("{article} {}", self.name())
    }
}

/// Bytes that follow one another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Range {
    pub address: u64,
    /// Where they begin in [`Image::bytes`].
    pub offset: u64,
    pub size: u64,
}

impl Range {
    pub(crate) fn end(&self) -> u64 {
        self.address + self.size
    }

    pub(crate) fn contains(&self, address: u64) -> bool {
        (self.address..self.end()).contains(&address)
    }
}

/// The memory of one chip: its ranges by address, none touching the next.
#[derive(Debug, Default)]
pub(crate) struct Image {
    /// The UF2 family ID; `None` where the file has none.
    pub family: Option<u32>,
    pub bytes: Vec<u8>,
    pub ranges: Vec<Range>,
}

impl Image {
    pub(crate) fn slice(&self, range: &Range) -> &[u8] {
        &self.bytes[range.offset as usize..(range.offset + range.size) as usize]
    }

    pub(crate) fn range_of(&self, address: u64) -> Option<&Range> {
        let after = self
            .ranges
            .partition_point(|range| range.address <= address);
        self.ranges[..after]
            .last()
            .filter(|range| range.contains(address))
    }

    pub(crate) fn word(&self, address: u64) -> Option<u32> {
        let range = self.range_of(address)?;
        let at = (address - range.address) as usize;
        let bytes = self.slice(range).get(at..at + 4)?;
        Some(u32::from_le_bytes(bytes.try_into().unwrap()))
    }
}

/// The record that says where execution starts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct EntryRecord {
    /// `start_segment_address` (HEX 03), `start_linear_address` (HEX 05), or
    /// `s7`, `s8`, `s9`.
    pub kind: &'static str,
    pub address: u64,
    pub line: usize,
}

#[derive(Debug)]
pub(crate) struct File {
    pub format: Format,
    /// One, or one for each family of a UF2 file.
    pub images: Vec<Image>,
    pub entry: Option<EntryRecord>,
    /// Records of a text format, blocks of a UF2 file.
    pub records: usize,
    /// The text of an S0 record.
    pub header: Option<String>,
    /// What the file holds that is not in its images, or was not checked.
    pub notes: Vec<String>,
}

/// The format `head`, the first bytes of a file, is written in.
pub(crate) fn sniff(head: &[u8]) -> Option<Format> {
    let head = &head[..head.len().min(SNIFF_BYTES)];
    if head.starts_with(&UF2_MAGIC) {
        return Some(Format::Uf2);
    }
    let digits = |from: usize| {
        let mut lines = head[from..].split(u8::is_ascii_whitespace);
        let line = lines.next().unwrap_or_default();
        line.len() >= 8 && line.iter().all(u8::is_ascii_hexdigit)
    };
    match head {
        [b':', ..] if digits(1) => Some(Format::IntelHex),
        [b'S', b'0'..=b'9', ..] if digits(2) => Some(Format::SRecord),
        _ => None,
    }
}

pub(crate) fn sniff_file(path: &Path) -> Result<Option<Format>> {
    let mut head = Vec::with_capacity(SNIFF_BYTES);
    std::fs::File::open(path)
        .with_context(|| format!("opening {}", path.display()))?
        .take(SNIFF_BYTES as u64)
        .read_to_end(&mut head)?;
    Ok(sniff(&head))
}

pub(crate) fn parse_file(path: &Path) -> Result<File> {
    let file = std::fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let mut bytes = Vec::new();
    file.take(MAX_INPUT_BYTES + 1).read_to_end(&mut bytes)?;
    parse(&bytes)
}

pub(crate) fn parse(bytes: &[u8]) -> Result<File> {
    let format = sniff(bytes).context("not an Intel HEX, S-record or UF2 file")?;
    ensure!(
        bytes.len() as u64 <= MAX_INPUT_BYTES,
        "the {} is larger than {} MiB, the most Zword reads of one",
        format.name(),
        MAX_INPUT_BYTES >> 20
    );
    match format {
        Format::IntelHex => intel_hex(bytes),
        Format::SRecord => s_records(bytes),
        Format::Uf2 => uf2(bytes),
    }
    .with_context(|| format!("the {} is damaged or not supported", format.name()))
}

/// A stretch of data as the file gives it.
struct Piece {
    address: u64,
    offset: usize,
    size: usize,
    /// The line or block it begins at.
    place: usize,
}

/// Collects data in file order; [`Memory::finish`] puts it in address order.
struct Memory {
    /// "line" or "block".
    unit: &'static str,
    bytes: Vec<u8>,
    pieces: Vec<Piece>,
}

impl Memory {
    fn new(unit: &'static str) -> Self {
        Self {
            unit,
            bytes: Vec::new(),
            pieces: Vec::new(),
        }
    }

    fn add(&mut self, address: u64, data: &[u8], place: usize) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        let unit = self.unit;
        ensure!(
            address + data.len() as u64 <= 1 << 32,
            "{unit} {place}: the data at 0x{address:x} goes beyond the 32-bit address space"
        );
        match self.pieces.last_mut() {
            Some(last) if last.address + last.size as u64 == address => last.size += data.len(),
            _ => {
                ensure!(
                    self.pieces.len() < MAX_PIECES,
                    "{unit} {place}: more than {MAX_PIECES} pieces of data that do not follow \
                     one another"
                );
                self.pieces.push(Piece {
                    address,
                    offset: self.bytes.len(),
                    size: data.len(),
                    place,
                });
            }
        }
        self.bytes.extend_from_slice(data);
        Ok(())
    }

    fn finish(mut self, family: Option<u32>) -> Result<Image> {
        self.pieces.sort_by_key(|piece| piece.address);
        let unit = self.unit;
        let mut image = Image {
            family,
            bytes: Vec::with_capacity(self.bytes.len()),
            ranges: Vec::new(),
        };
        for piece in &self.pieces {
            let mut data = &self.bytes[piece.offset..piece.offset + piece.size];
            let mut address = piece.address;
            if let Some(last) = image.ranges.last_mut()
                && address <= last.end()
            {
                // What is there already must be the same.
                let known = &image.bytes[(last.offset + (address - last.address)) as usize..];
                let common = known.len().min(data.len());
                if let Some(at) = (0..common).find(|&at| known[at] != data[at]) {
                    bail!(
                        "the data that begins at {unit} {} says that 0x{:x} holds 0x{:02x}, \
                         and another {unit} says 0x{:02x}",
                        piece.place,
                        address + at as u64,
                        data[at],
                        known[at]
                    );
                }
                data = &data[common..];
                address += common as u64;
                if !data.is_empty() {
                    debug_assert_eq!(address, last.end());
                    last.size += data.len() as u64;
                }
            } else {
                image.ranges.push(Range {
                    address,
                    offset: image.bytes.len() as u64,
                    size: data.len() as u64,
                });
            }
            image.bytes.extend_from_slice(data);
        }
        Ok(image)
    }
}

/// The lines of a text format that hold something, with their numbers.
fn lines(bytes: &[u8]) -> impl Iterator<Item = (usize, &[u8])> {
    bytes
        .split(|&byte| byte == b'\n')
        .enumerate()
        // 0x1a: the end-of-file mark DOS tools write.
        .map(|(at, line)| {
            let end = |byte: &u8| byte.is_ascii_whitespace() || *byte == 0x1a;
            let length = line.iter().rposition(|byte| !end(byte));
            (at + 1, &line[..length.map_or(0, |last| last + 1)])
        })
        .filter(|(_, line)| !line.is_empty())
}

/// The bytes a record spells after its mark. `record` is at most 255 + 5.
fn digits(text: &[u8], record: &mut Vec<u8>) -> Result<()> {
    record.clear();
    if let Some(at) = text.iter().position(|byte| !byte.is_ascii_hexdigit()) {
        bail!("{:?} is not a hexadecimal digit", char::from(text[at]));
    }
    ensure!(
        text.len().is_multiple_of(2),
        "it has an odd number of digits"
    );
    let value = |digit: u8| char::from(digit).to_digit(16).unwrap() as u8;
    record.extend(
        text.chunks_exact(2)
            .map(|pair| value(pair[0]) << 4 | value(pair[1])),
    );
    Ok(())
}

fn set_entry(entry: &mut Option<EntryRecord>, found: EntryRecord) -> Result<()> {
    if let Some(known) = entry {
        ensure!(
            known.address == found.address && known.kind == found.kind,
            "it gives another start address than line {}",
            known.line
        );
        return Ok(());
    }
    *entry = Some(found);
    Ok(())
}

fn intel_hex(bytes: &[u8]) -> Result<File> {
    enum Base {
        Linear(u64),
        Segment(u64),
    }
    let mut memory = Memory::new("line");
    let (mut base, mut entry, mut ended, mut records) = (Base::Linear(0), None, None, 0);
    let mut record = Vec::with_capacity(260);
    for (line, text) in lines(bytes) {
        let place = || format!("line {line}");
        if let Some(end) = ended {
            bail!("line {line}: there is data after the end record of line {end}");
        }
        let body = text
            .strip_prefix(b":")
            .context("a record begins with a colon")
            .with_context(place)?;
        digits(body, &mut record).with_context(place)?;
        ensure!(
            record.len() >= 5,
            "line {line}: the record is too short to be one"
        );
        let count = usize::from(record[0]);
        ensure!(
            record.len() == count + 5,
            "line {line}: the record says it holds {count} bytes and holds {}",
            record.len() - 5
        );
        let (body, checksum) = record.split_at(count + 4);
        let sum = body.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
        ensure!(
            checksum[0] == sum.wrapping_neg(),
            "line {line}: the checksum is 0x{:02x}, but the record's bytes give 0x{:02x}",
            checksum[0],
            sum.wrapping_neg()
        );
        let offset = u64::from(u16::from_be_bytes([body[1], body[2]]));
        let (kind, data) = (body[3], &body[4..]);
        let needs = |size: usize| -> Result<()> {
            ensure!(
                count == size,
                "line {line}: a record of type {kind:02x} holds {size} bytes, this one {count}"
            );
            Ok(())
        };
        let number = data
            .iter()
            .fold(0_u64, |all, &byte| all << 8 | u64::from(byte));
        records += 1;
        match kind {
            0 => {
                let address = match base {
                    Base::Linear(base) => base + offset,
                    Base::Segment(base) => {
                        ensure!(
                            offset + count as u64 <= 1 << 16,
                            "line {line}: the data goes beyond the end of its 64 KiB segment"
                        );
                        base + offset
                    }
                };
                memory.add(address, data, line)?;
            }
            1 => {
                needs(0)?;
                ended = Some(line);
            }
            2 => {
                needs(2)?;
                base = Base::Segment(number << 4);
            }
            4 => {
                needs(2)?;
                base = Base::Linear(number << 16);
            }
            3 | 5 => {
                needs(4)?;
                let (kind, address) = if kind == 3 {
                    let address = ((number >> 16) << 4) + (number & 0xffff);
                    ("start_segment_address", address)
                } else {
                    ("start_linear_address", number)
                };
                let found = EntryRecord {
                    kind,
                    address,
                    line,
                };
                set_entry(&mut entry, found).with_context(place)?;
            }
            _ => bail!(
                "line {line}: 0x{kind:02x} is not a record type of Intel HEX (00 to 05){}",
                if (0x0a..=0x0e).contains(&kind) {
                    "; the micro:bit's Universal Hex has such records, and it is not supported"
                } else {
                    ""
                }
            ),
        }
    }
    ensure!(
        ended.is_some(),
        "it has no end record (:00000001FF), so its end is missing"
    );
    let image = memory.finish(None)?;
    ensure!(!image.ranges.is_empty(), "it holds no data records");
    Ok(File {
        format: Format::IntelHex,
        images: vec![image],
        entry,
        records,
        header: None,
        notes: Vec::new(),
    })
}

fn s_records(bytes: &[u8]) -> Result<File> {
    let mut memory = Memory::new("line");
    let (mut entry, mut ended, mut header) = (None, None, None);
    let (mut records, mut data_records, mut counted) = (0, 0_u64, None);
    let mut record = Vec::with_capacity(260);
    for (line, text) in lines(bytes) {
        let place = || format!("line {line}");
        if let Some(end) = ended {
            bail!("line {line}: there is data after the end record of line {end}");
        }
        let (kind, body) = match text {
            [b'S', kind @ b'0'..=b'9', body @ ..] => (kind - b'0', body),
            _ => bail!("line {line}: a record begins with S and its type, 0 to 9"),
        };
        digits(body, &mut record).with_context(place)?;
        // The bytes of the address, or of the count of an S5 or S6.
        let width = match kind {
            0 | 1 | 5 | 9 => 2,
            2 | 6 | 8 => 3,
            3 | 7 => 4,
            _ => bail!("line {line}: S4 is not a record type in use"),
        };
        let count = usize::from(record.first().copied().unwrap_or(0));
        ensure!(
            record.len() == count + 1,
            "line {line}: the record says it holds {count} bytes and holds {}",
            record.len().saturating_sub(1)
        );
        ensure!(
            count > width,
            "line {line}: the record is too short for its address and checksum"
        );
        let (body, checksum) = record.split_at(count);
        let sum = !body.iter().fold(0_u8, |sum, byte| sum.wrapping_add(*byte));
        ensure!(
            checksum[0] == sum,
            "line {line}: the checksum is 0x{:02x}, but the record's bytes give 0x{sum:02x}",
            checksum[0]
        );
        let (address, data) = body[1..].split_at(width);
        let address = address
            .iter()
            .fold(0_u64, |all, &byte| all << 8 | u64::from(byte));
        ensure!(
            kind <= 3 || data.is_empty(),
            "line {line}: an S{kind} record holds no data, this one {} bytes",
            data.len()
        );
        records += 1;
        match kind {
            0 => {
                if header.is_none() && !data.is_empty() {
                    let text = String::from_utf8_lossy(data);
                    header = Some(text.trim_end_matches('\0').to_owned());
                }
            }
            1..=3 => {
                data_records += 1;
                counted = None;
                memory.add(address, data, line)?;
            }
            5 | 6 => {
                ensure!(
                    address == data_records,
                    "line {line}: it counts {address} data records, and the file has \
                     {data_records} up to there"
                );
                counted = Some(line);
            }
            _ => {
                ended = Some(line);
                entry = Some(EntryRecord {
                    kind: ["s7", "s8", "s9"][usize::from(kind) - 7],
                    address,
                    line,
                });
            }
        }
    }
    let mut notes = Vec::new();
    if ended.is_none() {
        ensure!(
            counted.is_some(),
            "it has neither an end record (S7, S8 or S9) nor a count of its records at the end, \
             so its end may be missing"
        );
        notes.push("The file has no end record; the count of its records is right.".to_owned());
    }
    let image = memory.finish(None)?;
    ensure!(!image.ranges.is_empty(), "it holds no data records");
    Ok(File {
        format: Format::SRecord,
        images: vec![image],
        entry,
        records,
        header,
        notes,
    })
}

struct Block<'a> {
    /// Its place in the file, from 0.
    place: usize,
    flags: u32,
    address: u64,
    data: &'a [u8],
    number: u32,
    total: u32,
    family: Option<u32>,
}

fn uf2_block(place: usize, bytes: &[u8]) -> Result<Block<'_>> {
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    ensure!(
        bytes.starts_with(&UF2_MAGIC) && word(UF2_BLOCK - 4) == UF2_MAGIC_END,
        "block {place}: one of its three magic numbers is wrong"
    );
    let (flags, size) = (word(8), word(16) as usize);
    ensure!(
        flags & UF2_FILE_CONTAINER == 0,
        "block {place}: it holds a part of a file, not of memory (flag 0x1000)"
    );
    let most = if flags & UF2_HAS_MD5 == 0 {
        UF2_DATA
    } else {
        UF2_DATA - UF2_MD5
    };
    ensure!(
        (1..=most).contains(&size),
        "block {place}: a payload of {size} bytes; it must have 1 to {most}"
    );
    let (number, total) = (word(20), word(24));
    ensure!(
        number < total,
        "block {place}: its number is {number}, and it says there are {total}"
    );
    Ok(Block {
        place,
        flags,
        address: word(12).into(),
        data: &bytes[32..32 + size],
        number,
        total,
        family: (flags & UF2_FAMILY != 0).then(|| word(28)),
    })
}

/// The block Raspberry Pi's tools put first in files for the RP2350 because of
/// its erratum E10. It is written nowhere, and is numbered as the first of two.
fn is_rp2350_e10(block: &Block<'_>) -> bool {
    block.family == Some(families::RP2XXX_ABSOLUTE)
        && (block.number, block.total) == (0, 2)
        && block.data.len() == 256
        && block.data.iter().all(|&byte| byte == 0xef)
}

/// Whether the blocks are those of one numbering, each exactly once.
fn check_numbers(blocks: &[&Block<'_>]) -> Result<()> {
    let total = blocks[0].total;
    // As many as there are blocks at most, whatever `total` says.
    let mut seen = vec![None; blocks.len()];
    for block in blocks {
        let place = block.place;
        ensure!(
            block.total == total,
            "block {place}: it says the file has {} blocks, and block {} says {total}",
            block.total,
            blocks[0].place
        );
        // A number beyond is one that is there while a lower one is missing.
        let Some(slot) = seen.get_mut(block.number as usize) else {
            continue;
        };
        if let Some(first) = slot.replace(place) {
            bail!(
                "block {place}: its number, {}, is also that of block {first}",
                block.number
            );
        }
    }
    let missing = seen.iter().position(Option::is_none);
    let missing = missing.or_else(|| (seen.len() < total as usize).then_some(seen.len()));
    if let Some(missing) = missing {
        bail!(
            "block number {missing} of {total} is missing: the file has {} of them",
            blocks.len()
        );
    }
    Ok(())
}

fn uf2(bytes: &[u8]) -> Result<File> {
    let (blocks, rest) = bytes.as_chunks::<UF2_BLOCK>();
    ensure!(
        rest.is_empty(),
        "block {}: it has {} of its {UF2_BLOCK} bytes",
        blocks.len(),
        rest.len()
    );
    let mut blocks = blocks
        .iter()
        .enumerate()
        .map(|(place, block)| uf2_block(place, block))
        .collect::<Result<Vec<_>>>()?;
    let records = blocks.len();
    let mut notes = Vec::new();
    if blocks.len() > 1 && is_rp2350_e10(&blocks[0]) {
        blocks.remove(0);
        notes.push(
            "Block 0 is the one Raspberry Pi's tools add for erratum E10 of the RP2350; it is \
             not part of the program."
                .to_owned(),
        );
    }
    // The blocks are numbered for each family, or through the whole file.
    let mut of_family: BTreeMap<Option<u32>, Vec<&Block<'_>>> = BTreeMap::new();
    for block in &blocks {
        of_family.entry(block.family).or_default().push(block);
    }
    let all: Vec<_> = blocks.iter().collect();
    if of_family.len() == 1 || check_numbers(&all).is_err() {
        of_family
            .values()
            .try_for_each(|blocks| check_numbers(blocks))?;
    }
    let mut images = Vec::new();
    for (family, blocks) in of_family {
        let mut memory = Memory::new("block");
        for block in blocks {
            if block.flags & UF2_NOT_MAIN_FLASH == 0 {
                memory.add(block.address, block.data, block.place)?;
            }
        }
        let image = memory.finish(family)?;
        if !image.ranges.is_empty() {
            images.push(image);
        }
    }
    let count = |flag: u32| {
        blocks
            .iter()
            .filter(|block| block.flags & flag != 0)
            .count()
    };
    let aside = count(UF2_NOT_MAIN_FLASH);
    if aside != 0 {
        notes.push(format!(
            "{aside} blocks are marked as not for the main flash and are left out."
        ));
    }
    let with_md5 = count(UF2_HAS_MD5);
    if with_md5 != 0 {
        notes.push(format!(
            "{with_md5} blocks carry an MD5 checksum of a flash region, which is not checked."
        ));
    }
    ensure!(!images.is_empty(), "it holds no block for the main flash");
    Ok(File {
        format: Format::Uf2,
        images,
        entry: None,
        records,
        header: None,
        notes,
    })
}
