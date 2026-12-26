//! Hand-made tables for every rule of the format, and the tables LLD wrote
//! for `tests/fixtures/elf_relr` against what `llvm-readelf -rW` lists.

use std::{cell::Cell, path::Path};

use super::*;

/// The tags of a dynamic table with these rows, in order.
fn tags_of(rows: impl IntoIterator<Item = (u64, u64)>) -> Tags {
    let mut tags = Tags::default();
    for (tag, value) in rows.into_iter().take_while(|&(tag, _)| tag != 0) {
        tags.note(tag, value);
    }
    tags
}

const WIDE: Form = Form {
    wide: true,
    addends: true,
};
const NARROW: Form = Form {
    wide: false,
    addends: false,
};
const FULL: &str = "full";

/// A table of these numbers.
pub(crate) fn table(numbers: &[i64]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    for &number in numbers {
        let mut rest = number;
        loop {
            let byte = (rest & 0x7f) as u8;
            rest >>= 7;
            let last = rest == -i64::from(byte >> 6 & 1);
            out.push(if last { byte } else { byte | 0x80 });
            if last {
                break;
            }
        }
    }
    out
}

type Row = (u64, u64, u64);

fn all(bytes: &[u8], form: Form) -> (Vec<Relocation>, Option<&'static str>) {
    let mut rows = Vec::new();
    let reason = read_bytes(
        bytes,
        form,
        &mut u64::MAX.clone(),
        &mut Reader {
            emit: &mut |row| {
                rows.push(row);
                true
            },
            full: FULL,
            stop: &|| false,
        },
    );
    (rows, reason)
}

fn rows(numbers: &[i64], form: Form) -> (Vec<Row>, Option<&'static str>) {
    let (rows, reason) = all(&table(numbers), form);
    let rows = rows
        .iter()
        .map(|row| (row.offset, row.info, row.addend))
        .collect();
    (rows, reason)
}

#[test]
fn every_flag_moves_its_part_from_the_relocation_to_the_group() {
    let with = |last: u64| vec![(0x1010, 8, 0x50), (0x1018, 8, 0x58), (0x1020, 8, last)];
    // All parts of each: distance, info, addend.
    let each = [3, 0x1000, 3, 8, 16, 8, 0x50, 8, 8, 8, 8, 8, 8];
    // Shared parts in the order distance, info, addend.
    let first = [3, 0x1000, 1, 1 | 2 | 4 | 8, 16, 8, 0x50];
    let shared = [&first[..], &[2, 1 | 2 | 4 | 8, 8, 8, 8]].concat();
    let info = [3, 0x1000, 3, 1 | 8, 8, 16, 0x50, 8, 8, 8, 8];
    let distance = [&first[..], &[2, 2 | 8, 8, 8, 8, 8, 8]].concat();
    let addend = [&first[..], &[2, 4 | 8, 8, 8, 8, 8, 8]].concat();
    for numbers in [&each[..], &info, &distance] {
        assert_eq!(rows(numbers, WIDE), (with(0x60), None), "{numbers:?}");
    }
    // The difference a group gives is added once, before its first row.
    for numbers in [&shared, &addend] {
        assert_eq!(rows(numbers, WIDE), (with(0x58), None), "{numbers:?}");
    }
}

#[test]
fn offset_and_addend_run_on_and_a_group_without_addends_clears_them() {
    let info = 5 << 32 | 6;
    let numbers = [
        5, 0, // one with an addend, two without, then two with again
        1, 9, 8, 0x100, 0x40, //
        2, 1, info, 0x10, -0x20, //
        2, 9, 8, 8, 0x30, 8, -0x10,
    ];
    let expected = vec![
        (0x100, 8, 0x40),
        (0x110, info as u64, 0),
        (0xf0, info as u64, 0),
        (0xf8, 8, 0x30),
        (0x100, 8, 0x20),
    ];
    assert_eq!(rows(&numbers, WIDE), (expected, None));
    // Flag 4 alone says no more than none.
    assert_eq!(rows(&[1, 0, 1, 4, 16, 8], WIDE), (vec![(16, 8, 0)], None));
}

#[test]
fn sums_wrap_at_the_width_of_the_image() {
    let numbers = [2, -8, 2, 3, 16, 0x17];
    assert_eq!(
        rows(&numbers, NARROW),
        (vec![(8, 0x17, 0), (24, 0x17, 0)], None)
    );
    let below = [1, 0, 1, 3, -4, 0x17];
    assert_eq!(rows(&below, NARROW).0, [(0xffff_fffc, 0x17, 0)]);
    assert_eq!(rows(&below, WIDE).0, [(-4_i64 as u64, 0x17, 0)]);
    let wide = [1, i64::MIN, 1, 11, i64::MIN, 8, i64::MIN];
    assert_eq!(rows(&wide, WIDE), (vec![(0, 8, 1 << 63)], None));
}

#[test]
fn a_row_names_where_its_bytes_start() {
    let bytes = table(&[3, 0, 2, 3, 8, 6, 1, 1, 6, 8]);
    let at: Vec<u64> = all(&bytes, WIDE).0.iter().map(|row| row.at).collect();
    // Two of a group that gives everything, and one with its own distance.
    assert_eq!(at, [6, 6, 13]);
}

#[test]
fn zeros_may_follow_and_an_empty_table_is_whole() {
    let mut bytes = table(&[1, 0, 1, 3, 8, 8]);
    bytes.extend([0; 40]);
    let (found, reason) = all(&bytes, WIDE);
    assert_eq!((found.len(), reason), (1, None));
    assert_eq!(rows(&[0, 0], WIDE), (vec![], None));
}

#[test]
fn damage_is_named_and_what_was_read_before_is_kept() {
    let good = [3, 0, 1, 1, 8, 16];
    for (more, reason) in [
        (&[][..], CUT_SHORT),
        (&[1], CUT_SHORT),
        (&[1, 1, 8], CUT_SHORT),
        (&[-1, 1, 8, 16], NEGATIVE),
        (&[1, 16, 8, 16], FLAGS),
        (&[1, -1, 8, 16], FLAGS),
    ] {
        let (found, why) = rows(&[&good[..], more].concat(), WIDE);
        assert_eq!((found, why), (vec![(16, 8, 0)], Some(reason)), "{more:?}");
    }
    // A group that is larger than what is left gives what is left.
    let (found, why) = rows(&[&good[..], &[9, 3, 8, 8]].concat(), WIDE);
    assert_eq!((found.len(), why), (3, Some(GROUP_SIZE)));
    assert_eq!(rows(&[-1, 0], WIDE).1, Some(NEGATIVE));
    assert_eq!(rows(&[1, 0, 1, 9, 8, 8, 0], NARROW).1, Some(ADDENDS));
    for bytes in [&b""[..], b"APS", b"APS1\0\0", b"APA2\0\0"] {
        assert_eq!(all(bytes, WIDE).1, Some(NOT_PACKED));
    }
    // Ten bytes hold 64 bits, and only as many.
    let number = |last: &[u8]| [&MAGIC[..], &[0xff; 9], last].concat();
    assert_eq!(all(&number(&[2]), WIDE).1, Some(WIDE_NUMBER));
    assert_eq!(all(&number(&[0x80, 0]), WIDE).1, Some(WIDE_NUMBER));
    assert_eq!(all(&number(&[0x7f]), WIDE).1, Some(NEGATIVE));
    assert_eq!(all(&number(&[0]), WIDE).1, Some(CUT_SHORT));
}

/// A few bytes can state any count: nothing is allocated for it, and the
/// reader, the bound and `stop` each end the read.
#[test]
fn a_huge_count_costs_no_more_than_what_is_taken() {
    let huge = table(&[i64::MAX, 0, i64::MAX, 7 | 8, 8, 8, 8]);
    let taken = Cell::new(0_u64);
    let read_of = |mut words: u64, limit: u64, stop: &dyn Fn() -> bool| {
        taken.set(0);
        read_bytes(
            &huge,
            WIDE,
            &mut words,
            &mut Reader {
                emit: &mut |_| {
                    let room = taken.get() < limit;
                    taken.set(taken.get() + u64::from(room));
                    room
                },
                full: FULL,
                stop,
            },
        )
    };
    let read = |limit, stop: &dyn Fn() -> bool| read_of(u64::MAX, limit, stop);
    assert_eq!((read(5, &|| false), taken.get()), (Some(FULL), 5));
    assert_eq!(read(u64::MAX, &|| false), Some(ROWS_BOUND));
    assert_eq!(taken.get(), MAX_ROWS);
    assert_eq!(read(u64::MAX, &|| true), Some(STOPPED));
    assert!(taken.get() < STOP_STEPS);
    // The words of the file bound relocations of every type.
    assert_eq!(read_of(7, u64::MAX, &|| false), Some(ROWS_BOUND));
    assert_eq!(taken.get(), 7);
    // Groups without relocations end with the bytes, or on `stop`.
    let empty = table(&[&[1, 0][..], &[0; 20_000]].concat());
    assert_eq!(all(&empty, WIDE).1, Some(CUT_SHORT));
    let stopped = read_bytes(
        &empty,
        WIDE,
        &mut 1,
        &mut Reader {
            emit: &mut |_| true,
            full: FULL,
            stop: &|| true,
        },
    );
    assert_eq!(stopped, Some(STOPPED));
}

/// Tables that share the bytes of one file share its words as well.
#[test]
fn the_room_for_relocations_is_used_up_by_every_table() {
    let two = table(&[2, 0, 2, 3, 8, 8]);
    let mut words = WIDE.words(3 * 8 + 7);
    let mut read = || {
        let mut rows = 0;
        let mut emit = |_| {
            rows += 1;
            true
        };
        let mut reader = Reader {
            emit: &mut emit,
            full: FULL,
            stop: &|| false,
        };
        (read_bytes(&two, WIDE, &mut words, &mut reader), rows)
    };
    assert_eq!(read(), (None, 2));
    assert_eq!(read(), (Some(ROWS_BOUND), 1));
    assert_eq!(read(), (Some(ROWS_BOUND), 0));
    assert_eq!(NARROW.words(12), 3);
}

#[test]
fn a_table_past_the_byte_bound_or_unreadable_is_named() {
    let decode = |size: u64, have: u64| {
        decode(
            size,
            WIDE,
            &mut 1,
            &mut |at, length| {
                (at + length <= have).then(|| {
                    // A count that never ends, then empty groups.
                    let mut block = vec![0; length as usize];
                    if at == 0 {
                        block[..6].copy_from_slice(b"APS2\x01\x00");
                    }
                    block
                })
            },
            &mut Reader {
                emit: &mut |_| true,
                full: FULL,
                stop: &|| false,
            },
        )
    };
    assert_eq!(decode(MAX_TABLE_BYTES + 1, u64::MAX), Some(TABLE_BOUND));
    assert_eq!(decode(1 << 20, 1 << 19), Some(UNREADABLE));
}

#[test]
fn the_tags_must_describe_one_table_with_addends() {
    let table = |rows: &[(u64, u64)]| tags_of(rows.iter().copied()).table();
    let (address, size) = ((DT_ANDROID_RELA, 0x400), (DT_ANDROID_RELASZ, 9));
    assert_eq!(table(&[address, size]), Ok(Some((0x400, 9))));
    assert_eq!(table(&[size, address, address]), Ok(Some((0x400, 9))));
    assert_eq!(table(&[(7, 1), (8, 2)]), Ok(None));
    assert_eq!(table(&[address, (DT_ANDROID_RELASZ, 0)]), Ok(None));
    // Rows after DT_NULL are no part of the table.
    assert_eq!(table(&[(0, 0), address, size]), Ok(None));
    assert_eq!(table(&[address]), Err(NO_SIZE));
    assert_eq!(table(&[size]), Err(NO_ADDRESS));
    assert_eq!(
        table(&[address, size, (DT_ANDROID_RELASZ, 8)]),
        Err(REPEATED_TAG)
    );
    let rel = [(DT_ANDROID_REL, 0x400), (DT_ANDROID_RELSZ, 9)];
    assert_eq!(table(&rel), Err(NO_ADDENDS));
    assert_eq!(table(&[rel[0], rel[1], address, size]), Err(TWO_TABLES));
}

/// `NAME.readelf` holds the rows `llvm-readelf -rW` lists for the packed
/// section of `NAME.so`: offset, info and addend.
#[test]
fn the_rows_of_linked_files_are_those_readelf_lists() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/elf_relr");
    let mut files = 0;
    for entry in std::fs::read_dir(&directory).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        let Some(name) = name.strip_suffix(".aps2.readelf") else {
            continue;
        };
        files += 1;
        let expected: Vec<Row> = std::fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|line| {
                let mut words = line
                    .split_whitespace()
                    .map(|word| u64::from_str_radix(word, 16).unwrap());
                let mut next = || words.next().unwrap();
                (next(), next(), next())
            })
            .collect();
        let image = Image::open(&directory.join(format!("{name}.so"))).unwrap();
        let (dynamic, _) = image.elf_dynamic_bytes().unwrap().unwrap();
        let word = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().unwrap());
        let tags = tags_of(
            dynamic
                .as_chunks::<16>()
                .0
                .iter()
                .map(|row| (word(&row[..8]), word(&row[8..]))),
        );
        let mut found = Vec::new();
        let reason = super::read(
            &image,
            &tags,
            &mut Reader {
                emit: &mut |row| {
                    found.push((row.offset, row.info, row.addend));
                    true
                },
                full: FULL,
                stop: &|| false,
            },
        );
        assert_eq!(reason, None, "{name}");
        assert_eq!(found, expected, "{name}");
    }
    assert_eq!(files, 9);
}
