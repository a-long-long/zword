//! The loader's tables of 32-bit ARM images that linkers do not write, or
//! write only for large libraries.

use super::*;
use std::time::{Duration, Instant};

/// A library with these rows in its dynamic table and these bytes in its
/// first segment, both of which get the address of the bytes. Behind it are
/// as many segments of 256 bytes as `more` says, 4 KiB apart from [`DATA`]
/// on, of which the file has nothing.
fn library(more: usize, tags: &dyn Fn(u32) -> Vec<(u32, u32)>, bytes: &[u8]) -> Vec<u8> {
    let start = 52 + (more + 2) * 32;
    let rows = tags(0).len() + 1;
    let place = start + rows * 8;
    let mut dynamic: Vec<u8> = tags(place as u32)
        .into_iter()
        .chain([(0, 0)])
        .flat_map(|(tag, value)| [tag.to_le_bytes(), value.to_le_bytes()].concat())
        .collect();
    let whole = (place + bytes.len()) as u32;
    let segment = |kind: u32, at: u32, in_file: u32, size: u32, flags: u32| {
        let offset = if kind == 1 && in_file == 0 { 0 } else { at };
        [kind, offset, at, at, in_file, size, flags, 4]
            .map(u32::to_le_bytes)
            .concat()
    };
    let mut file = b"\x7fELF\x01\x01\x01".to_vec();
    file.resize(16, 0);
    let words = |values: &[u32]| -> Vec<u8> {
        let bytes = values.iter().flat_map(|value| value.to_le_bytes());
        bytes.collect()
    };
    // ET_DYN, EM_ARM; version, entry, the headers' offsets, EABI 5; then the
    // sizes of the headers and how many there are.
    file.extend(words(&[3 | 40 << 16, 1, 0, 52, 0, 0x0500_0000]));
    file.extend(words(&[52 | 32 << 16, more as u32 + 2, 0]));
    file.extend(segment(1, 0, whole, whole, 5));
    file.extend(segment(
        2,
        start as u32,
        rows as u32 * 8,
        rows as u32 * 8,
        4,
    ));
    for index in 0..more as u32 {
        file.extend(segment(1, DATA + index * 0x1000, 0, 0x100, 6));
    }
    assert_eq!(file.len(), start);
    file.append(&mut dynamic);
    file.extend_from_slice(bytes);
    file
}

const DATA: u32 = 0x1000_0000;
const GLOB_DAT: u32 = 21;
const RELATIVE: u32 = 23;
/// The string table of every library here, and its size.
const NAMES: &[u8; 8] = b"\0abort\0\0";

fn open(file: Vec<u8>) -> Image {
    Image::open_snapshot_bytes("table.so".as_ref(), file.into()).unwrap()
}

/// `count` symbols named `abort` behind the null one.
fn symbols(count: usize) -> Vec<u8> {
    let mut table = vec![0; 16];
    let row = [1_u32, 0, 0, 0x12].map(u32::to_le_bytes).concat();
    table.extend(std::iter::repeat_n(row, count).flatten());
    table
}

fn rel(rows: impl Iterator<Item = (u32, u32)>) -> Vec<u8> {
    rows.flat_map(|(slot, info)| [slot.to_le_bytes(), info.to_le_bytes()].concat())
        .collect()
}

/// DT_STRTAB, DT_STRSZ, DT_SYMTAB for `count` symbols, and where the bytes
/// behind them are.
fn named(at: u32, count: usize) -> (Vec<(u32, u32)>, u32) {
    let rows = vec![(5, at), (10, 8), (6, at + 8)];
    (rows, at + 8 + 16 * (count as u32 + 1))
}

/// A row for each of [`MAX_RELOCATIONS`] symbols and thousands of segments:
/// neither the rows nor the names look at every segment.
#[test]
fn many_rows_and_many_segments_are_read_in_time() {
    const SEGMENTS: usize = 4094;
    let count = MAX_RELOCATIONS;
    let tags = |at| {
        let (mut tags, rel) = named(at, count);
        tags.extend([(17, rel), (18, 8 * count as u32)]);
        tags
    };
    let slot = |index: u32| {
        let segment = index % SEGMENTS as u32;
        DATA + segment * 0x1000 + index / SEGMENTS as u32 * 4
    };
    let rows = (0..count as u32).map(|index| (slot(index), (index + 1) << 8 | GLOB_DAT));
    let bytes = [&NAMES[..], &symbols(count), &rel(rows)].concat();
    let image = open(library(SEGMENTS, &tags, &bytes));
    let started = Instant::now();
    assert_eq!(image.loader_slots().len(), 64 * SEGMENTS);
    assert_eq!(image.import_stubs_unread(), None);
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(20), "{elapsed:?}");
}

/// Most rows of a large library name no symbol. They do not count against the
/// bound on those that do.
#[test]
fn a_library_with_more_rows_than_symbols_has_its_names() {
    let library = |relative: usize| {
        let tags = |at| {
            let (mut tags, rel) = named(at, 1);
            tags.extend([(17, rel), (18, 8 * (relative as u32 + 2))]);
            tags
        };
        // The slot at 0x40 is of the symbol, that at 0 has two rows.
        let relative = (0..relative as u32).map(|index| (DATA + (index % 16) * 4, RELATIVE));
        let bound = [(DATA, 1 << 8 | GLOB_DAT), (DATA + 0x40, 1 << 8 | GLOB_DAT)];
        let rows = rel(bound.into_iter().chain(relative));
        open(library(
            1,
            &tags,
            &[&NAMES[..], &symbols(1), &rows].concat(),
        ))
    };
    let large = library(MAX_RELOCATIONS + 1);
    let slot = (u64::from(DATA) + 0x40, "abort".to_owned());
    assert_eq!(large.loader_slots(), &BTreeMap::from([slot]));
    assert_eq!(large.import_stubs_unread(), None);
    let larger = library(MAX_ROWS as usize);
    assert!(larger.loader_slots().is_empty());
    assert_eq!(
        larger.import_stubs_unread().as_deref(),
        Some("the import table was not read (more than 4194304 relocations)")
    );
}

/// What is wrong with a table is said, and no name comes from it.
#[test]
fn a_damaged_table_gives_a_reason_and_no_names() {
    let rows = rel([(DATA + 0x10, 1 << 8 | GLOB_DAT), (DATA + 0x14, 1 << 8 | 22)].into_iter());
    let bytes = [&NAMES[..], &symbols(1), &rows, b"APS3----"].concat();
    let read = |more: &dyn Fn(u32) -> Vec<(u32, u32)>| {
        let tags = |at| {
            let (mut tags, rel) = named(at, 1);
            tags.extend(more(rel));
            tags
        };
        let image = open(library(1, &tags, &bytes));
        (image.loader_slots().len(), image.import_stubs_unread())
    };
    // DT_REL and DT_RELSZ over both rows, DT_JMPREL and DT_PLTRELSZ over the
    // second, which counts once.
    let whole = |rel| vec![(17, rel), (18, 16), (23, rel + 8), (2, 8), (20, 17)];
    assert_eq!(read(&whole), (2, None));
    let refused = |more: &dyn Fn(u32) -> Vec<(u32, u32)>, reason: &str| {
        let (slots, said) = read(&|rel| [whole(rel), more(rel)].concat());
        assert_eq!(slots, 0, "{reason}");
        let expected = format!("the import table was not read ({reason})");
        assert_eq!(said.as_deref(), Some(&*expected));
    };
    // Two values for one tag; the same one twice is nothing.
    for tag in [2, 3, 5, 6, 10, 17, 18, 20, 23] {
        let more = |rel: u32| {
            let known = [whole(rel), named(rel - 40, 1).0, vec![(3, 0)]].concat();
            let (_, value) = known.into_iter().find(|row| row.0 == tag).unwrap();
            vec![(tag, value), (tag, value + 4)]
        };
        let reason = format!("the dynamic table has two values for its tag 0x{tag:x}");
        refused(&more, &reason);
    }
    assert_eq!(read(&|rel| [whole(rel), whole(rel)].concat()), (2, None));
    // A packed table without its first bytes.
    let packed = |rel| vec![(0x6000_000f, rel + 16), (0x6000_0010, 8)];
    refused(
        &packed,
        "an Android packed table that does not start with APS2",
    );
    // DT_RELA over the rows of DT_JMPREL, which have another size.
    refused(
        &|rel| vec![(7, rel), (8, 24)],
        "two tables of relocations share some of their bytes",
    );
    // One that starts between two of its rows.
    let (slots, said) = read(&|rel| vec![(17, rel), (18, 16), (23, rel + 4), (2, 8), (20, 17)]);
    assert_eq!(slots, 0);
    assert!(said.unwrap().contains("share some of their bytes"));
}

/// Where two segments claim an address, no table is known to be the one the
/// loader reads.
#[test]
fn overlapping_segments_give_no_names() {
    let rows = rel([(DATA + 0x10, 1 << 8 | GLOB_DAT)].into_iter());
    let tags = |at| {
        let (mut tags, rel) = named(at, 1);
        tags.extend([(17, rel), (18, 8)]);
        tags
    };
    let bytes = [&NAMES[..], &symbols(1), &rows].concat();
    let mut file = library(2, &tags, &bytes);
    assert_eq!(open(file.clone()).loader_slots().len(), 1);
    // The size in memory of the first of the two.
    file[52 + 2 * 32 + 20..][..4].copy_from_slice(&0x1001_u32.to_le_bytes());
    let image = open(file);
    assert!(image.loader_slots().is_empty());
    assert_eq!(
        image.import_stubs_unread().as_deref(),
        Some("the import table was not read (the segments overlap)")
    );
}
