//! Small reads of the tables of an ELF image, for a reader that makes one
//! for each of many rows. [`Image::read_elf_metadata`] looks at every segment
//! and reads from the file each time; a file can have thousands of segments
//! and hundreds of thousands of rows.

use super::Image;
use std::io::{Read, Seek, SeekFrom};

/// The segments of an image in the order of their addresses.
pub(super) struct Segments<'a> {
    image: &'a Image,
    rows: Vec<Row>,
}

struct Row {
    address: u64,
    /// The end in memory, and that of the part the file has.
    end: u64,
    read_end: u64,
    offset: u64,
    executable: bool,
    writable: bool,
}

/// The bytes read last, which the next row is likely to be among.
#[derive(Default)]
pub(super) struct Page {
    address: u64,
    bytes: Vec<u8>,
}

/// Bytes read at once.
const PAGE: u64 = 4096;

impl<'a> Segments<'a> {
    /// None where two segments claim an address: what is there is not known.
    pub(super) fn of(image: &'a Image) -> Option<Self> {
        let mut rows = Vec::with_capacity(image.info.segments.len());
        for segment in &image.info.segments {
            if segment.memory_size == 0 {
                continue;
            }
            rows.push(Row {
                address: segment.address,
                end: segment.address.checked_add(segment.memory_size)?,
                read_end: segment.address + segment.file_size.min(segment.memory_size),
                offset: segment.file_offset,
                executable: segment.executable,
                writable: segment.writable,
            });
        }
        rows.sort_unstable_by_key(|row| row.address);
        rows.windows(2)
            .all(|pair| pair[0].end <= pair[1].address)
            .then_some(Self { image, rows })
    }

    fn at(&self, address: u64) -> Option<&Row> {
        let index = self.rows.partition_point(|row| row.address <= address);
        let row = &self.rows[index.checked_sub(1)?];
        (address < row.end).then_some(row)
    }

    /// Whether the `size` bytes at `address` are in one segment.
    pub(super) fn has(&self, address: u64, size: u64) -> bool {
        self.at(address)
            .is_some_and(|row| size <= row.end - address)
    }

    /// Whether the file has code at `address`
    /// ([`Image::is_executable_address`]).
    pub(super) fn is_code(&self, address: u64) -> bool {
        let sections = || {
            self.image
                .cell_code_ranges()
                .or_else(|| self.image.r5900_code_ranges())
        };
        self.at(address)
            .is_some_and(|row| row.executable && address < row.read_end)
            && (sections().is_none() || self.image.is_executable_address(address))
    }

    /// The four bytes at `address` in code that the program cannot write.
    pub(super) fn fixed_code<'p>(&self, page: &'p mut Page, address: u64) -> Option<&'p [u8]> {
        let row = self.at(address)?;
        (row.executable && !row.writable).then(|| self.read(page, address, 4))?
    }

    pub(super) fn architecture(&self) -> &str {
        &self.image.info.architecture
    }

    /// [`Image::power_descriptor_code`].
    pub(super) fn descriptor_code(&self, page: &mut Page, address: u64) -> Option<u64> {
        if self.architecture() != crate::power::PPC64_ARCHITECTURE || self.is_code(address) {
            return None;
        }
        let code = u64::from_be_bytes(self.read(page, address, 8)?.try_into().ok()?);
        (code.is_multiple_of(4) && self.is_code(code)).then_some(code)
    }

    /// The `size` bytes the file has for `address`.
    pub(super) fn read<'p>(&self, page: &'p mut Page, address: u64, size: u64) -> Option<&'p [u8]> {
        let row = self.at(address)?;
        let end = address
            .checked_add(size)
            .filter(|&end| end <= row.read_end)?;
        if address < page.address || end > page.address + page.bytes.len() as u64 {
            let start = (address & !(PAGE - 1)).max(row.address);
            let stop = end.max(row.read_end.min(start.saturating_add(PAGE)));
            page.address = start;
            page.bytes.clear();
            page.bytes.resize(usize::try_from(stop - start).ok()?, 0);
            let offset = row.offset.checked_add(start - row.address)?;
            if self.fill(offset, &mut page.bytes).is_none() {
                page.bytes.clear();
                return None;
            }
        }
        let from = (address - page.address) as usize;
        page.bytes.get(from..from + size as usize)
    }

    fn fill(&self, offset: u64, bytes: &mut [u8]) -> Option<()> {
        let mut file = self.image.file.lock().ok()?;
        file.seek(SeekFrom::Start(offset)).ok()?;
        file.read_exact(bytes).ok()
    }
}
