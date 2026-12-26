//! The file header of an ELF image is no code, also where an executable
//! segment maps it.
//!
//! A linker that puts code and read-only data in one segment (GNU ld without
//! `-z separate-code`, the default of every CPU but x86) maps the file from
//! its first byte, so the lowest executable address of the image is that of
//! the header. In an image without an entry point, discovery takes the start
//! of each executable range as a function; the header is left out there
//! ([`DiscoveryPolicy::elf_header_starts`](super::DiscoveryPolicy)).

use std::{fs::File, path::Path};

use object::{
    Endianness, FileKind, ReadCache,
    elf::{FileHeader32, FileHeader64, PF_X, PT_LOAD},
    read::elf::{FileHeader, ProgramHeader},
};

use crate::image::Image;

/// Whether the bytes at `address` are the file header of an ELF image. Its
/// first byte and the letters are part of no other structure of the file.
pub(super) fn is_at(image: &Image, address: u64) -> bool {
    let mut magic = [0; 4];
    image.info.format == "elf"
        && image
            .read_code_into(address, &mut magic)
            .is_ok_and(|bytes| bytes == b"\x7fELF")
}

/// The address of the header of the stored ELF file at `path` where
/// discovery up to 0.2.4 took it for a function: the file names no entry
/// point and an executable segment maps it from its start. `None` when the
/// file cannot be read. This is asked at every opening of an index, so
/// nothing but the file header is read of a file with an entry point, and the
/// segments of one without: the rest can be large.
pub(crate) fn earlier_start(path: &Path) -> Option<Option<u64>> {
    let cache = ReadCache::new(File::open(path).ok()?);
    match FileKind::parse(&cache).ok()? {
        FileKind::Elf32 => mapped_header::<FileHeader32<Endianness>>(&cache),
        FileKind::Elf64 => mapped_header::<FileHeader64<Endianness>>(&cache),
        _ => Some(None),
    }
}

fn mapped_header<Elf: FileHeader<Endian = Endianness>>(
    file: &ReadCache<File>,
) -> Option<Option<u64>> {
    let header = Elf::parse(file).ok()?;
    let endian = header.endian().ok()?;
    if header.e_entry(endian).into() != 0 {
        return Some(None);
    }
    let segments = header.program_headers(endian, file).ok()?;
    let mapped = segments.iter().find(|segment| {
        segment.p_type(endian) == PT_LOAD
            && segment.p_flags(endian).contains(PF_X)
            && segment.p_offset(endian).into() == 0
    });
    Some(mapped.map(|segment| segment.p_vaddr(endian).into()))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::discovery::{
        CandidateEvidence, Discovery, DiscoveryLimits, DiscoveryPolicy, discover_with_policy,
    };

    /// An x86-64 image of one executable segment from the start of the file,
    /// with `entry` in its header and `code` behind the program header.
    pub(crate) fn library(entry: u64, base: u64, code: &[u8]) -> Vec<u8> {
        let mut file = vec![0_u8; 0x80];
        file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        file[16..18].copy_from_slice(&3_u16.to_le_bytes()); // shared object
        file[18..20].copy_from_slice(&62_u16.to_le_bytes());
        file[20..24].copy_from_slice(&1_u32.to_le_bytes());
        file[24..32].copy_from_slice(&entry.to_le_bytes());
        file[32..40].copy_from_slice(&64_u64.to_le_bytes());
        file[52..54].copy_from_slice(&64_u16.to_le_bytes());
        file[54..56].copy_from_slice(&56_u16.to_le_bytes());
        file[56..58].copy_from_slice(&1_u16.to_le_bytes());
        file[64..68].copy_from_slice(&1_u32.to_le_bytes()); // LOAD
        file[68..72].copy_from_slice(&5_u32.to_le_bytes()); // R E
        let size = (0x80 + code.len()) as u64;
        for (at, value) in [(72, 0), (80, base), (88, base), (96, size), (104, size)] {
            file[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        file[112..120].copy_from_slice(&0x1000_u64.to_le_bytes());
        file.extend(code);
        file
    }

    /// `push rbp; mov rbp, rsp; pop rbp; ret` behind the header.
    pub(crate) const CODE: [u8; 6] = [0x55, 0x48, 0x89, 0xe5, 0x5d, 0xc3];

    fn found(file: &[u8], elf_header_starts: bool) -> Discovery {
        let image = Image::open_snapshot_bytes("library.so".as_ref(), file.into()).unwrap();
        discover_with_policy(
            &image,
            DiscoveryLimits::default(),
            DiscoveryPolicy {
                elf_header_starts,
                ..DiscoveryPolicy::CURRENT
            },
        )
    }

    fn starts(found: &Discovery) -> Vec<u64> {
        let candidates = found.candidates.iter();
        candidates.map(|candidate| candidate.address).collect()
    }

    /// The function behind the header is found with either rule; the header
    /// is one only with the earlier.
    #[test]
    fn the_file_header_starts_no_function() {
        for base in [0, 0x40_0000] {
            let file = library(0, base, &CODE);
            let before = found(&file, true);
            assert!(starts(&before).contains(&base));
            let header = before.candidates.iter().find(|one| one.address == base);
            assert_eq!(
                header.unwrap().evidence,
                [CandidateEvidence::ExecutableRangeStart]
            );
            let now = found(&file, false);
            assert!(!starts(&now).contains(&base), "{:x?}", starts(&now));
            assert!(starts(&now).contains(&(base + 0x80)), "{:x?}", starts(&now));
        }
    }

    /// A range that starts with code keeps its start, and so does one whose
    /// first bytes only look like the header's in part.
    #[test]
    fn a_range_of_code_still_starts_a_function() {
        let mut file = library(0, 0x40_0000, &[0xc3; 4]);
        // The segment maps the file behind the headers.
        for (at, value) in [(72, 0x80_u64), (80, 0x40_0080), (96, 4), (104, 4)] {
            file[at..at + 8].copy_from_slice(&value.to_le_bytes());
        }
        assert!(starts(&found(&file, false)).contains(&0x40_0080));
        file[0x80..0x84].copy_from_slice(b"\x7fEL\xc3");
        assert!(starts(&found(&file, false)).contains(&0x40_0080));
    }

    #[test]
    fn the_stored_file_says_whether_the_header_was_a_function() {
        let scratch = crate::strings::fixtures::Scratch::new("elf-header-start");
        let path = scratch.0.join("input.bin");
        std::fs::create_dir_all(&scratch.0).unwrap();
        let ask = |bytes: &[u8]| {
            std::fs::write(&path, bytes).unwrap();
            earlier_start(&path)
        };
        assert_eq!(ask(&library(0, 0, &CODE)), Some(Some(0)));
        assert_eq!(ask(&library(0, 0x40_0000, &CODE)), Some(Some(0x40_0000)));
        // With an entry point the starts of the ranges are not asked for.
        assert_eq!(ask(&library(0x80, 0, &CODE)), Some(None));
        // A segment that only holds data.
        let mut data = library(0, 0, &CODE);
        data[68] = 4;
        assert_eq!(ask(&data), Some(None));
        // Cut off, empty and no ELF file.
        for length in [0, 3, 40, 70] {
            assert_eq!(ask(&library(0, 0, &CODE)[..length]), None);
        }
        assert_eq!(earlier_start(&scratch.0.join("none")), None);
    }
}
