//! A Mach-O image of our own whose code lies in two segments, `__TEXT` and
//! `__TEXT.1`, with sections that all name `__TEXT`.

use super::*;
use crate::{
    discovery::{DiscoveryLimits, discover},
    function_index::{self, Stored},
    image::Image,
    references::code_index,
    store,
};
use anyhow::Result;
use std::{fs, path::PathBuf};

const FIRST: u64 = 0x1_0000_0300;
const SECOND: u64 = 0x1_0000_9000;
const THIRD: u64 = SECOND + 8;
const PLAIN: [&str; 2] = ["__TEXT", "__TEXT"];
const SPLIT: [&str; 2] = ["__TEXT", "__TEXT.1"];
/// The commands of the two segments.
const COMMANDS: [usize; 2] = [32, 32 + 152];

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(bytes: &mut [u8], at: usize, value: u64) {
    bytes[at..at + 8].copy_from_slice(&value.to_le_bytes());
}

/// `FIRST` calls `SECOND`, which calls `THIRD`: the third is found only by
/// reading the code of the second segment.
fn image(segments: [&str; 2]) -> Vec<u8> {
    let mut bytes = vec![0; 0x2000];
    for (at, value) in [
        (0, 0xfeed_facf_u32),
        (4, 0x0100_000c),
        (12, 6),
        (16, 2),
        (20, 304),
    ] {
        put32(&mut bytes, at, value);
    }
    for (index, name) in segments.into_iter().enumerate() {
        let at = COMMANDS[index];
        let (vm, file, code, size) = [
            (0x1_0000_0000, 0, FIRST, 0x20_u64),
            (SECOND, 0x1000, SECOND, 0x10),
        ][index];
        put32(&mut bytes, at, 0x19);
        put32(&mut bytes, at + 4, 152);
        bytes[at + 8..at + 8 + name.len()].copy_from_slice(name.as_bytes());
        for (field, value) in [(24, vm), (32, 0x1000), (40, file), (48, 0x1000)] {
            put64(&mut bytes, at + field, value);
        }
        put32(&mut bytes, at + 56, 5);
        put32(&mut bytes, at + 60, 5);
        put32(&mut bytes, at + 64, 1);
        bytes[at + 72..at + 78].copy_from_slice(b"__text");
        bytes[at + 88..at + 94].copy_from_slice(b"__TEXT");
        put64(&mut bytes, at + 104, code);
        put64(&mut bytes, at + 112, size);
        put32(&mut bytes, at + 120, (file + code - vm) as u32);
        put32(&mut bytes, at + 136, 0x8000_0400);
    }
    let call = |from: u64, to: u64| 0x9400_0000 | ((to - from) / 4) as u32;
    for (at, word) in [
        (0x300, 0xa9bf_7bfd), // stp x29, x30, [sp, #-16]!
        (0x304, 0x9100_03fd), // mov x29, sp
        (0x308, call(FIRST + 8, SECOND)),
        (0x30c, 0xa8c1_7bfd), // ldp x29, x30, [sp], #16
        (0x310, 0xd65f_03c0), // ret
        (0x1000, call(SECOND, THIRD)),
        (0x1004, 0xd65f_03c0),
        (0x1008, 0x1100_0400), // add w0, w0, #1
        (0x100c, 0xd65f_03c0),
    ] {
        put32(&mut bytes, at, word);
    }
    bytes
}

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Self {
        let root =
            std::env::temp_dir().join(format!("zword-section-names-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        Self(root)
    }

    fn open(&self, bytes: &[u8]) -> Result<Image> {
        let path = self.0.join("image");
        fs::write(&path, bytes)?;
        Image::open(&path)
    }

    /// The binary ID of `bytes` in the store of this scratch folder.
    fn keep(&self, bytes: &[u8]) -> Result<String> {
        let path = self.0.join("input");
        fs::write(&path, bytes)?;
        store::snapshot_input(&path, &self.0.join("store"), u64::MAX)?;
        store::hash_file(&path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const SKIPPED: &str = "invalid Mach-O instruction section mapping skipped";

#[test]
fn code_is_read_whatever_segment_its_section_names() -> Result<()> {
    let scratch = Scratch::new("read");
    let found = |segments| -> Result<_> {
        let found = discover(&scratch.open(&image(segments))?, DiscoveryLimits::default());
        let starts: Vec<_> = found.candidates.iter().map(|row| row.address).collect();
        Ok((starts, found.warnings, found.scanned_bytes))
    };
    let split = found(SPLIT)?;
    assert!(
        split.0.contains(&SECOND) && split.0.contains(&THIRD),
        "{split:x?}"
    );
    assert!(
        !split.1.iter().any(|line| line.contains(SKIPPED)),
        "{split:x?}"
    );
    // As if each section named its own segment.
    assert_eq!(split, found(PLAIN)?);
    Ok(())
}

#[test]
fn a_section_outside_its_segment_or_in_two_segments_is_still_left_out() -> Result<()> {
    let scratch = Scratch::new("refused");
    let [_, second] = COMMANDS;
    let refused = |change: &dyn Fn(&mut [u8])| -> Result<bool> {
        let mut bytes = image(SPLIT);
        change(&mut bytes);
        let metadata = scratch.open(&bytes)?.macho_discovery_metadata(64)?.unwrap();
        let read = metadata
            .section_ranges
            .iter()
            .any(|range| range.start == SECOND);
        assert_eq!(
            read,
            !metadata.warnings.iter().any(|line| line.contains(SKIPPED))
        );
        Ok(!read)
    };
    assert!(!refused(&|_| ())?);
    // The section reaches past the bytes of its segment.
    assert!(refused(&|bytes| put64(bytes, second + 48, 8))?);
    // Its file offset is not where the segment maps its address.
    assert!(refused(&|bytes| put32(bytes, second + 120, 0x1004))?);
    // The first segment maps other bytes to the same addresses.
    assert!(refused(&|bytes| {
        put64(bytes, COMMANDS[0] + 32, 0xa000);
        put64(bytes, COMMANDS[0] + 48, 0x2000);
        put64(bytes, COMMANDS[0] + 24, SECOND - 0x800);
        put64(bytes, COMMANDS[0] + 104, SECOND - 0x500);
    })?);
    Ok(())
}

/// The table of function starts still lists the code that was cut out.
#[test]
fn starts_without_code_are_left_out_of_a_split_image_only() -> Result<()> {
    // Two segments whose sections name their own.
    const OWN: [&str; 2] = ["__TEXT", "__CODE"];
    let scratch = Scratch::new("starts");
    let read = |segments, last: u64| -> Result<_> {
        let mut bytes = image(segments);
        if segments == OWN {
            let section = COMMANDS[1] + 88;
            bytes[section..section + 6].copy_from_slice(b"__CODE");
        }
        // A third segment, `__LINKEDIT`, and the table in it.
        put32(&mut bytes, 16, 4);
        put32(&mut bytes, 20, 304 + 72 + 16);
        let link = 32 + 304;
        put32(&mut bytes, link, 0x19);
        put32(&mut bytes, link + 4, 72);
        bytes[link + 8..link + 18].copy_from_slice(b"__LINKEDIT");
        for (field, value) in [(24, 0x1_0002_0000), (32, 0x1000), (40, 0x2000), (48, 0x20)] {
            put64(&mut bytes, link + field, value);
        }
        put32(&mut bytes, link + 60, 1);
        for (field, value) in [(72, 0x26), (76, 16), (80, 0x2000), (84, 0x20)] {
            put32(&mut bytes, link + field, value);
        }
        let mut table = Vec::new();
        let mut from = 0x1_0000_0000;
        for start in [FIRST, 0x1_0000_5000, SECOND, last] {
            let mut delta = start - from;
            from = start;
            while delta > 0x7f {
                table.push(delta as u8 | 0x80);
                delta >>= 7;
            }
            table.push(delta as u8);
        }
        table.resize(0x20, 0);
        bytes.extend(table);
        let starts = scratch.open(&bytes)?.runtime_function_starts(64)?.unwrap();
        let rows: Vec<_> = starts.entries.iter().map(|row| row.address).collect();
        Ok((rows, starts.skipped_removed))
    };
    assert_eq!(read(SPLIT, THIRD)?, (vec![FIRST, SECOND, THIRD], 1));
    // An address behind all code, or a gap in an image that nothing split.
    for refused in [read(SPLIT, 0x1_0001_0000), read(OWN, THIRD)] {
        let error = refused.unwrap_err().to_string();
        assert!(error.contains("outside executable"), "{error}");
    }
    Ok(())
}

#[test]
fn only_an_older_index_of_such_a_file_is_built_again() -> Result<()> {
    for (name, segments, such) in [("split", SPLIT, true), ("plain", PLAIN, false)] {
        let scratch = Scratch::new(name);
        let root = scratch.0.join("store");
        let id = scratch.keep(&image(segments))?;
        assert_eq!(stored_input_has_them(&root, &id), such);

        let new = code_index::build_or_open(&root, &id)?;
        assert!(new.built && !code_index::build_or_open(&root, &id)?.built);
        code_index::store_without_macho_section_names(&root, &new)?;
        let again = code_index::build_or_open(&root, &id)?;
        assert_eq!((again.built, &again.index_id), (such, &new.index_id));
        assert!(!code_index::build_or_open(&root, &id)?.built);

        let path = store::open_snapshot(&root, &id)?;
        let index = function_index::build(&root, &id, &path, &Image::open(&path)?)?;
        assert_eq!(index.header.macho_section_names, such);
        assert!(matches!(
            function_index::load(&root, &id)?,
            Stored::Ready(_)
        ));
        function_index::store_without_macho_section_names(&root, &id, &index)?;
        let absent = matches!(function_index::load(&root, &id)?, Stored::Absent);
        assert_eq!(absent, such);
    }
    Ok(())
}

/// The question is asked of the slice, not of the universal file around it.
#[test]
fn a_slice_of_a_universal_file_is_asked_itself() -> Result<()> {
    let scratch = Scratch::new("slices");
    let mut file = vec![0; 0x4000];
    let big = |file: &mut [u8], at: usize, value: u32| {
        file[at..at + 4].copy_from_slice(&value.to_be_bytes());
    };
    big(&mut file, 0, 0xcafe_babe);
    big(&mut file, 4, 2);
    for (index, segments) in [PLAIN, SPLIT].into_iter().enumerate() {
        let (row, offset) = (8 + 20 * index, 0x4000 * (index + 1));
        let mut thin = image(segments);
        // Two architectures; only the headers of the second are read.
        let cpu = [0x0100_000c, 0x0100_0007][index];
        put32(&mut thin, 4, cpu);
        for (field, value) in [
            (0, cpu),
            (8, offset as u32),
            (12, thin.len() as u32),
            (16, 14),
        ] {
            big(&mut file, row + field, value);
        }
        file.resize(offset, 0);
        file.extend(thin);
    }
    let root = scratch.0.join("store");
    let parent = scratch.keep(&file)?;
    let path = store::open_snapshot(&root, &parent)?;
    assert!(!stored_input_has_them(&root, &parent));
    for (index, such) in [(0, false), (1, true)] {
        let (slice, _) = crate::macho_slice_view::select(&root, &path, &parent, index)?;
        assert_eq!(stored_input_has_them(&root, &slice.binary_id), such);
    }
    Ok(())
}

#[test]
fn damaged_commands_are_no_answer() {
    let ask = |bytes: &[u8]| image_has_them(&mut std::io::Cursor::new(bytes), 0);
    assert_eq!(ask(&image(SPLIT)), Some(true));
    assert_eq!(ask(&image(PLAIN)), Some(false));
    assert_eq!(ask(&image(SPLIT)[..200]), None);
    for (at, value) in [
        (0, 0xfeed_face),
        (12, 1),
        (16, u32::MAX),
        (20, u32::MAX),
        (36, 4),
    ] {
        let mut bytes = image(SPLIT);
        put32(&mut bytes, at, value);
        assert_eq!(ask(&bytes), None, "{at}");
    }
}
