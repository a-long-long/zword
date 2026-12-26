//! Constant tables of 32-bit x86 images: bytes that the file fixes and that
//! neither the program nor its loader writes, as far as the headers say so.

use super::{BoundedObjectRead, Image, MAX_PE_LOADER_WRITES, MAX_STATIC_TABLE_BYTES};
use super::{merge_loader_writes, pe_loader_slot_writes, verify_pe_dispatch_table};
use anyhow::{Context, Result, anyhow, bail, ensure};
use object::{ReadRef, elf, pe};
use std::ops::Range;

/// What the 32-bit words of a table are.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum I386TableWords {
    /// Addresses of the image, as it is linked. A loader that moves the image
    /// adds the same to each.
    Addresses,
    /// No addresses, but numbers of any width.
    Bytes,
}

/// What the headers of a PE32 image say that its loader writes.
pub(super) struct Pe32LoaderWrites {
    /// Every range but those of the base relocations, as RVAs.
    slots: Vec<Range<u64>>,
    relocations: Vec<RelocationBlock>,
}

/// The base relocations of one page: where their 16-bit rows stand in the
/// file.
struct RelocationBlock {
    page: u32,
    offset: u32,
    bytes: u32,
}

const PAGE: u64 = 0x1000;
/// More than the rows of one page take, padding included.
const MAX_BLOCK_BYTES: u32 = 0x1_0000;
/// The pages of an address space.
const MAX_BLOCKS: usize = 1 << 20;

impl Pe32LoaderWrites {
    fn read<'data, R: ReadRef<'data>>(
        image: &object::read::pe::PeFile32<'data, R>,
        data: R,
    ) -> Result<Self> {
        let slots = pe_loader_slot_writes(image, data, true, MAX_PE_LOADER_WRITES)?;
        let mut relocations = Vec::new();
        let directory = image
            .data_directory(pe::IMAGE_DIRECTORY_ENTRY_BASERELOC)
            .map(|directory| directory.address_range())
            .filter(|(address, size)| *address != 0 && *size != 0);
        if let Some((address, size)) = directory {
            let (start, available) = image
                .section_table()
                .pe_file_range_at(address)
                .context("the base relocations are not in the file")?;
            ensure!(size <= available, "the base relocations are cut off");
            let bytes = data
                .read_bytes_at(u64::from(start), u64::from(size))
                .map_err(|_| anyhow!("reading the base relocations"))?;
            let mut at = 0_u32;
            // A block is its page and its length in bytes, then its rows.
            while let Some(header) = bytes.get(at as usize..at as usize + 8) {
                let word =
                    |from: usize| u32::from_le_bytes(header[from..from + 4].try_into().unwrap());
                let (page, length) = (word(0), word(4));
                // Some linkers end the table with a block of zeros.
                if length == 0 && header.iter().all(|byte| *byte == 0) {
                    break;
                }
                ensure!(
                    (8..=MAX_BLOCK_BYTES).contains(&length)
                        && length.is_multiple_of(2)
                        && length <= size - at
                        && relocations.len() < MAX_BLOCKS,
                    "a malformed block of base relocations"
                );
                relocations.push(RelocationBlock {
                    page,
                    offset: start + at + 8,
                    bytes: length - 8,
                });
                at += length;
            }
        }
        relocations.shrink_to_fit();
        Ok(Self {
            slots: merge_loader_writes(slots),
            relocations,
        })
    }

    /// Of the base relocations that touch a range of RVAs, where each writes
    /// and whether it is the one of a 32-bit address.
    fn rebased<'data, R: ReadRef<'data>>(
        &self,
        data: R,
        range: &Range<u64>,
    ) -> Result<Vec<(u64, bool)>> {
        let mut found = Vec::new();
        for block in &self.relocations {
            let page = u64::from(block.page);
            // The last row of a page may write into the next.
            if page + PAGE + 8 <= range.start || range.end <= page {
                continue;
            }
            let rows = data
                .read_bytes_at(u64::from(block.offset), u64::from(block.bytes))
                .map_err(|_| anyhow!("reading base relocations"))?;
            for row in rows.chunks_exact(2) {
                let row = u16::from_le_bytes([row[0], row[1]]);
                let kind = pe::BaseRelocationType(row >> 12);
                let width = match kind {
                    pe::IMAGE_REL_BASED_ABSOLUTE => continue,
                    pe::IMAGE_REL_BASED_HIGH | pe::IMAGE_REL_BASED_LOW => 2,
                    pe::IMAGE_REL_BASED_HIGHLOW => 4,
                    _ => 8,
                };
                let at = page + u64::from(row & 0xfff);
                if at < range.end && range.start < at + width {
                    found.push((at, kind == pe::IMAGE_REL_BASED_HIGHLOW));
                }
            }
        }
        found.sort_unstable_by_key(|(at, _)| *at);
        Ok(found)
    }

    /// Whether the loader leaves the bytes of a table what they are in the
    /// file, but for the move of each address with the image.
    fn check(
        &self,
        rebased: &[(u64, bool)],
        range: &Range<u64>,
        words: I386TableWords,
    ) -> Result<()> {
        match words {
            I386TableWords::Bytes => {
                ensure!(rebased.is_empty(), "the loader writes to it");
            }
            // An image that cannot move has no relocations at all.
            I386TableWords::Addresses if self.relocations.is_empty() => {}
            I386TableWords::Addresses => {
                let expected = range.clone().step_by(4).map(|word| (word, true));
                ensure!(
                    rebased.iter().copied().eq(expected),
                    "the loader does not move each of its words with the image"
                );
            }
        }
        Ok(())
    }
}

impl Image {
    /// The bytes of a table of an i386 ELF or PE image at a virtual address,
    /// and their offset in the file.
    ///
    /// An ELF table lies in a segment that is not writable, of an image without
    /// text relocations, and addresses stand only in an image linked for one
    /// address. A PE table lies in a section that is not writable, where the
    /// loader metadata names nothing but, for addresses, the base relocation of
    /// every word.
    pub(crate) fn read_i386_table(
        &self,
        address: u64,
        len: usize,
        words: I386TableWords,
    ) -> Result<(u64, Vec<u8>)> {
        ensure!(
            self.info.architecture == "i386" && (1..=MAX_STATIC_TABLE_BYTES).contains(&len),
            "no table of a 32-bit x86 image"
        );
        match self.info.format.as_str() {
            "elf" => {
                let kind = self.elf_metadata.linked_i386;
                ensure!(kind.is_some(), "the ELF image is not linked");
                ensure!(
                    words == I386TableWords::Bytes || kind == Some(elf::ET_EXEC),
                    "the image has no fixed address, and the file none of its own"
                );
                self.read_verified_elf_data(address, len)
            }
            "pe" => self.read_pe32_table(address, len, words),
            _ => bail!("not an ELF or PE image"),
        }
    }

    fn read_pe32_table(
        &self,
        address: u64,
        len: usize,
        words: I386TableWords,
    ) -> Result<(u64, Vec<u8>)> {
        let file = self
            .file
            .lock()
            .map_err(|_| anyhow!("image file lock poisoned"))?;
        let cache = object::read::ReadCache::new(file.try_clone()?);
        let bounded = BoundedObjectRead::new(&cache, None);
        let object::File::Pe32(image) = object::File::parse(&bounded)? else {
            bail!("not a PE32 image");
        };
        let writes = self
            .function_evidence
            .pe32_loader_writes
            .get_or_init(|| {
                let writes = Pe32LoaderWrites::read(&image, &bounded);
                // A refused read may have hidden a loader write.
                if bounded.budget_refused.get() {
                    Err("PE loader metadata exceeds the static table read budget".to_owned())
                } else {
                    writes.map_err(|error| format!("{error:#}"))
                }
            })
            .as_ref()
            .map_err(|error| anyhow!("{error}"))?;
        let size = len as u64;
        let offset = verify_pe_dispatch_table(&image, &writes.slots, address, size, file.len()?)?;
        let start = address
            - u64::from(
                image
                    .nt_headers()
                    .optional_header
                    .image_base
                    .get(object::LittleEndian),
            );
        let range = start..start + size;
        writes.check(&writes.rebased(&bounded, &range)?, &range, words)?;
        let bytes = bounded
            .read_bytes_at(offset, size)
            .map_err(|_| anyhow!("reading PE table bytes"))?;
        Ok((offset, bytes.to_vec()))
    }
}

#[cfg(test)]
#[path = "i386_tables_tests.rs"]
mod tests;
