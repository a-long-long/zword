//! Hand-made tables for every rule of the RELR format, read through the
//! decoder alone and through an image. Real linker output is in
//! `tests/elf_relr.rs`.

use super::*;
use crate::{image::ElfRelative, strings::fixtures};

/// File offset and address of the packed table.
pub(crate) const TABLE: u64 = 0x400;
/// File offset and address of the `DT_RELA` table.
const RELA: u64 = 0xa00;
/// File offset and address of the table in Android's older packing.
const OLDER: u64 = 0xc00;
const DT_ANDROID_REL: u64 = 0x6000_000f;
const DT_ANDROID_RELSZ: u64 = 0x6000_0010;
const DT_ANDROID_RELA: u64 = 0x6000_0011;
const DT_ANDROID_RELASZ: u64 = 0x6000_0012;
/// Code: one `ret` every 16 bytes.
pub(crate) const CODE: u64 = 0x1000;
/// Data: 0x2000 bytes of the file, then 0x1000 of zero fill.
pub(crate) const DATA: u64 = 0x2000;
const DATA_FILE_END: u64 = 0x4000;
const DATA_END: u64 = 0x5000;

const X86_64: u16 = 62;
const AARCH64: u16 = 183;

/// One mark of a bitmap for each word after the one last described.
fn bitmap(words: &[u64]) -> u64 {
    words.iter().fold(1, |bits, word| bits | 1 << (word + 1))
}

/// A shared object whose file offsets are its addresses.
#[derive(Clone)]
pub(crate) struct Elf {
    machine: u16,
    tags: Vec<(u64, u64)>,
    relr: Vec<u8>,
    older: Vec<u8>,
    rela: Vec<(u64, u64, u64)>,
    words: Vec<(u64, u64)>,
}

impl Elf {
    /// The RELR table `entries`, declared by the three tags of the gABI.
    pub(crate) fn packed(entries: &[u64]) -> Self {
        let relr: Vec<u8> = entries.iter().flat_map(|word| word.to_le_bytes()).collect();
        Self {
            machine: X86_64,
            tags: vec![
                (DT_RELR, TABLE),
                (DT_RELRSZ, relr.len() as u64),
                (DT_RELRENT, 8),
            ],
            relr,
            older: Vec::new(),
            rela: Vec::new(),
            words: Vec::new(),
        }
    }

    pub(crate) fn unpacked(rows: &[(u64, u64)]) -> Self {
        let mut elf = Self::packed(&[]);
        elf.tags.clear();
        elf.rela = rows.iter().map(|&(slot, value)| (slot, 8, value)).collect();
        elf
    }

    /// Android's older packed table of these numbers, with its two tags.
    pub(crate) fn older(mut self, numbers: &[i64]) -> Self {
        self.older = elf_aps2::tests::table(numbers);
        let size = self.older.len() as u64;
        self.tag(DT_ANDROID_RELA, OLDER)
            .tag(DT_ANDROID_RELASZ, size)
    }

    fn machine(mut self, machine: u16) -> Self {
        self.machine = machine;
        self
    }

    fn tags(mut self, tags: &[(u64, u64)]) -> Self {
        self.tags = tags.to_vec();
        self
    }

    /// Android's older packed table of these rows of slot, `r_info` and
    /// addend.
    pub(crate) fn older_rows(self, rows: &[(u64, u64, u64)]) -> Self {
        let count = rows.len() as i64;
        let mut numbers = vec![count, 0, count, 8];
        let (mut slot, mut addend) = (0, 0);
        for &(next, info, value) in rows {
            numbers.extend([next as i64 - slot, info as i64, value as i64 - addend]);
            (slot, addend) = (next as i64, value as i64);
        }
        self.older(&numbers)
    }

    pub(crate) fn tag(mut self, tag: u64, value: u64) -> Self {
        self.tags.push((tag, value));
        self
    }

    pub(crate) fn rela(mut self, slot: u64, info: u64, addend: u64) -> Self {
        self.rela.push((slot, info, addend));
        self
    }

    pub(crate) fn word(mut self, address: u64, value: u64) -> Self {
        self.words.push((address, value));
        self
    }

    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut out = vec![0_u8; DATA_FILE_END as usize];
        let mut put = |at: u64, bytes: &[u8]| {
            out[at as usize..at as usize + bytes.len()].copy_from_slice(bytes);
        };
        put(0, b"\x7fELF\x02\x01\x01");
        put(16, &3_u16.to_le_bytes());
        put(18, &self.machine.to_le_bytes());
        put(20, &1_u32.to_le_bytes());
        put(24, &CODE.to_le_bytes());
        put(32, &64_u64.to_le_bytes());
        put(52, &64_u16.to_le_bytes());
        put(54, &56_u16.to_le_bytes());
        put(56, &4_u16.to_le_bytes());
        let mut tags = self.tags.clone();
        if !self.rela.is_empty() {
            tags.extend([(7, RELA), (8, self.rela.len() as u64 * 24), (9, 24)]);
        }
        tags.push((0, 0));
        // Rows past the end of the dynamic table are no part of it.
        tags.extend([(DT_RELR, 0x10), (DT_RELRSZ, 8)]);
        let dynamic = tags.len() as u64 * 16;
        for (index, (kind, flags, address, file, memory)) in [
            (1_u32, 4_u32, 0, 0x1000, 0x1000),
            (1, 5, CODE, 0x1000, 0x1000),
            (1, 6, DATA, DATA_FILE_END - DATA, DATA_END - DATA),
            (2, 4, 0x200, dynamic, dynamic),
        ]
        .into_iter()
        .enumerate()
        {
            let at = 64 + index as u64 * 56;
            put(at, &kind.to_le_bytes());
            put(at + 4, &flags.to_le_bytes());
            for (field, value) in [address, address, address, file, memory, 0x1000]
                .into_iter()
                .enumerate()
            {
                put(at + 8 + field as u64 * 8, &value.to_le_bytes());
            }
        }
        for (index, (tag, value)) in tags.iter().enumerate() {
            put(0x200 + index as u64 * 16, &tag.to_le_bytes());
            put(0x208 + index as u64 * 16, &value.to_le_bytes());
        }
        put(TABLE, &self.relr);
        put(OLDER, &self.older);
        for (index, (slot, info, addend)) in self.rela.iter().enumerate() {
            for (field, value) in [slot, info, addend].into_iter().enumerate() {
                put(
                    RELA + index as u64 * 24 + field as u64 * 8,
                    &value.to_le_bytes(),
                );
            }
        }
        for at in (CODE..DATA).step_by(16) {
            put(at, &[0xc3]);
        }
        for (address, value) in &self.words {
            put(*address, &value.to_le_bytes());
        }
        out
    }

    fn read(&self, limit: usize) -> ElfRelative {
        read(&self.bytes(), limit)
    }
}

fn read(bytes: &[u8], limit: usize) -> ElfRelative {
    let scratch = fixtures::Scratch::new("elf-relr");
    let image = Image::open(&fixtures::write(&scratch.0, bytes)).expect("fixture opens");
    image.elf_relative_relocations(limit).expect("rows")
}

fn slots(found: &ElfRelative) -> Vec<u64> {
    found.rows.iter().map(|row| row.0).collect()
}

fn decode(entries: &[u64], limit: usize) -> (Vec<u64>, Option<&'static str>) {
    let mut decoder = Decoder::default();
    let mut out = Vec::new();
    for &entry in entries {
        let step = decoder.entry(entry, &mut |slot| {
            let room = out.len() < limit;
            if room {
                out.push(slot);
            }
            room
        });
        if let Err(reason) = step {
            return (out, Some(reason));
        }
    }
    (out, None)
}

#[test]
fn an_address_is_one_slot_and_a_bitmap_marks_the_next_63_words() {
    assert_eq!(decode(&[0x2000], 9), (vec![0x2000], None));
    // A plain list of addresses is a valid table, in any order.
    assert_eq!(
        decode(&[0x3000, 0x2000, 0x2008], 9),
        (vec![0x3000, 0x2000, 0x2008], None)
    );
    // The first mark is the word after the address, the last the 63rd.
    assert_eq!(
        decode(&[0x2000, bitmap(&[0, 62])], 9),
        (vec![0x2000, 0x2008, 0x2008 + 62 * 8], None)
    );
    // A second bitmap goes on 63 words later, also after one without marks.
    assert_eq!(
        decode(&[0x2000, 1, bitmap(&[0])], 9),
        (vec![0x2000, 0x2008 + 63 * 8], None)
    );
    // An address starts again.
    assert_eq!(
        decode(&[0x2000, bitmap(&[1]), 0x3000, bitmap(&[0])], 9),
        (vec![0x2000, 0x2010, 0x3000, 0x3008], None)
    );
    assert_eq!(decode(&[0x2000, u64::MAX], 100).0.len(), 64);
}

#[test]
fn a_bitmap_before_any_address_is_malformed() {
    assert_eq!(decode(&[1, 0x2000], 9), (vec![], Some(BITMAP_FIRST)));
    let found = Elf::packed(&[bitmap(&[0]), DATA]).read(9);
    assert_eq!(found.rows, []);
    assert_eq!(found.incomplete, Some(BITMAP_FIRST));
}

#[test]
fn addresses_never_wrap() {
    let last = u64::MAX - 7;
    assert_eq!(decode(&[last], 9), (vec![], Some(WRAPS)));
    // The address is the last whole word but one: one word follows it.
    assert_eq!(
        decode(&[last - 16, bitmap(&[0])], 9),
        (vec![last - 16, last - 8], None)
    );
    assert_eq!(
        decode(&[last - 16, bitmap(&[0, 1])], 9),
        (vec![last - 16, last - 8], Some(WRAPS))
    );
    // A bitmap without marks past the end is harmless; a further one has no
    // address to start from.
    assert_eq!(decode(&[last - 16, 1], 9), (vec![last - 16], None));
    assert_eq!(
        decode(&[last - 16, 1, 1], 9),
        (vec![last - 16], Some(WRAPS))
    );
}

#[test]
fn the_limit_counts_slots() {
    let table = [DATA, u64::MAX];
    let elf = Elf::packed(&table);
    let whole = elf.read(64);
    assert_eq!((whole.rows.len(), whole.incomplete), (64, None));
    let cut = elf.read(63);
    assert_eq!((cut.rows.len(), cut.incomplete), (63, Some(LIMIT)));
    assert_eq!(cut.rows, whole.rows[..63]);
    assert_eq!(elf.read(0).incomplete, Some(LIMIT));
    // DT_RELA shares the limit.
    let both = elf.rela(DATA + 0x1000, 8, CODE);
    assert_eq!(both.read(65).incomplete, None);
    let cut = both.read(64);
    assert_eq!((cut.rows.len(), cut.incomplete), (64, Some(LIMIT)));
}

#[test]
fn the_value_is_the_word_in_the_slot() {
    for (machine, relative) in [(X86_64, 8), (AARCH64, 1027)] {
        let found = Elf::packed(&[DATA, bitmap(&[1])])
            .machine(machine)
            .word(DATA, CODE)
            .word(DATA + 16, CODE + 16)
            .rela(DATA + 0x100, relative, CODE + 32)
            .read(9);
        assert_eq!(
            found.rows,
            [
                (DATA, CODE),
                (DATA + 16, CODE + 16),
                (DATA + 0x100, CODE + 32)
            ]
        );
        assert_eq!(found.incomplete, None);
    }
}

/// Slots are read in windows of 64 KiB at most and may lie further apart.
#[test]
fn slots_in_any_order_and_far_apart_keep_their_values() {
    let low = 0x600;
    let high = DATA_FILE_END - 8;
    let found = Elf::packed(&[high, low, DATA])
        .word(low, 1)
        .word(DATA, 2)
        .word(high, 3)
        .read(9);
    assert_eq!(found.rows, [(low, 1), (DATA, 2), (high, 3)]);
    assert_eq!(found.incomplete, None);
}

#[test]
fn slots_outside_file_data_are_left_out_and_reported() {
    for outside in [
        // Zero fill, the last word half in the file, past the image.
        DATA_FILE_END,
        DATA_FILE_END - 4,
        DATA_END + 0x1000,
        u64::MAX - 15,
    ] {
        let found = Elf::packed(&[outside, DATA]).read(9);
        assert_eq!(slots(&found), [DATA], "{outside:#x}");
        assert_eq!(found.incomplete, Some(NOT_FILE_DATA), "{outside:#x}");
    }
}

/// The loader would add its base twice to the bytes two entries share.
#[test]
fn slots_that_repeat_or_overlap_are_left_out_and_reported() {
    for table in [
        vec![DATA, DATA, DATA + 0x40],
        vec![DATA, DATA + 4, DATA + 0x40],
        vec![DATA, bitmap(&[0, 7]), DATA + 8, DATA],
    ] {
        let found = Elf::packed(&table).read(9);
        assert_eq!(slots(&found), [DATA + 0x40], "{table:x?}");
        assert_eq!(found.incomplete, Some(OVERLAP), "{table:x?}");
    }
    let mut chain = vec![(0, 0), (4, 0), (8, 0), (16, 0)];
    assert!(drop_overlaps(&mut chain));
    assert_eq!(chain, [(16, 0)]);
}

/// The gABI applies `DT_RELR` first, so the value of a `DT_RELA` row for the
/// same slot is the one that stays.
#[test]
fn a_rela_row_for_a_packed_slot_replaces_it() {
    let packed = Elf::packed(&[DATA, bitmap(&[0, 1])]).word(DATA + 8, CODE);
    let found = packed.clone().rela(DATA + 8, 8, CODE + 16).read(9);
    assert_eq!(
        found.rows,
        [(DATA, 0), (DATA + 16, 0), (DATA + 8, CODE + 16)]
    );
    assert_eq!(found.incomplete, None);
    // A symbol's address replaces it too; that row is no relative one.
    let found = packed.clone().rela(DATA + 8, 1 << 32 | 1, 0).read(9);
    assert_eq!(slots(&found), [DATA, DATA + 16]);
    assert_eq!(found.incomplete, None);
    // R_*_NONE writes nothing.
    let found = packed.clone().rela(DATA + 8, 0, 0).read(9);
    assert_eq!(slots(&found), [DATA, DATA + 8, DATA + 16]);
    // Half a slot leaves no address in either packed slot it touches.
    let found = packed.rela(DATA + 4, 8, CODE).read(9);
    assert_eq!(slots(&found), [DATA + 16, DATA + 4]);
    assert_eq!(found.incomplete, Some(OVERLAP));
}

#[test]
fn android_tags_name_the_same_table() {
    let entries = [DATA, bitmap(&[0])];
    let android = [
        (DT_ANDROID_RELR, TABLE),
        (DT_ANDROID_RELRSZ, 16),
        (DT_ANDROID_RELRENT, 8),
    ];
    let expected = Elf::packed(&entries).read(9);
    assert_eq!(expected.rows.len(), 2);
    let elf = Elf::packed(&entries).tags(&android);
    assert_eq!(elf.read(9), expected);
    // Both, for one table.
    let mut both = Elf::packed(&entries);
    both.tags.extend(android);
    assert_eq!(both.read(9), expected);
    // Both, for two: which one counts depends on the loader.
    both.tags[3].1 = TABLE + 8;
    let found = both.read(9);
    assert_eq!((found.rows.len(), found.incomplete), (0, Some(TWO_TABLES)));
}

#[test]
fn the_tags_must_describe_a_table_of_words() {
    let entries = [DATA];
    let with = |tags: &[(u64, u64)]| Elf::packed(&entries).tags(tags).read(9);
    let refused = |tags: &[(u64, u64)], reason| {
        let found = with(tags);
        assert_eq!((found.rows.len(), found.incomplete), (0, Some(reason)));
    };
    refused(
        &[(DT_RELR, TABLE), (DT_RELRSZ, 8), (DT_RELRENT, 4)],
        ENTRY_SIZE,
    );
    refused(&[(DT_RELR, TABLE), (DT_RELRENT, 8)], NO_SIZE);
    refused(&[(DT_RELRSZ, 8), (DT_RELRENT, 8)], NO_ADDRESS);
    refused(
        &[(DT_RELR, TABLE), (DT_RELRSZ, 8), (DT_RELRSZ, 16)],
        REPEATED_TAG,
    );
    // Android's loader reads a table without an entry size.
    let found = with(&[(DT_RELR, TABLE), (DT_RELRSZ, 8)]);
    assert_eq!((slots(&found), found.incomplete), (vec![DATA], None));
    // An empty table, and none.
    for tags in [&[(DT_RELR, TABLE), (DT_RELRSZ, 0)][..], &[], &[(37, 8)]] {
        assert_eq!(with(tags), ElfRelative::default(), "{tags:?}");
    }
}

/// Two relative relocations of [`OLDER`]: `DATA + 32` holds `CODE`, and
/// `DATA + 48` holds `CODE + 16`.
const TWO_ROWS: [i64; 8] = [2, DATA as i64 + 16, 2, 11, 16, 8, CODE as i64, 16];

#[test]
fn the_older_packing_of_android_stands_beside_both_tables() {
    let two = [(DATA + 32, CODE), (DATA + 48, CODE + 16)];
    let found = Elf::packed(&[DATA]).older(&TWO_ROWS).rela(DATA + 8, 8, 7);
    let expected = [&[(DATA, 0)][..], &two, &[(DATA + 8, 7)]].concat();
    assert_eq!(
        found.read(9),
        ElfRelative {
            rows: expected.clone(),
            incomplete: None
        }
    );
    for limit in 0..4 {
        let found = found.read(limit);
        assert_eq!(found.rows, expected[..limit]);
        assert_eq!(found.incomplete, Some(LIMIT), "{limit}");
    }
    // The other kinds of relocation give no row.
    let arm = found.machine(AARCH64).read(9);
    assert_eq!((slots(&arm), arm.incomplete), (vec![DATA], None));
    let mut other = TWO_ROWS;
    other[5] = 1027;
    let arm = Elf::unpacked(&[]).machine(AARCH64).older(&other).read(9);
    assert_eq!((&arm.rows[..], arm.incomplete), (&two[..], None));
}

/// What was read before the damage is kept, and the list says why it is not
/// whole.
#[test]
fn a_damaged_older_table_is_named() {
    let cut = Elf::unpacked(&[(DATA, CODE)]).older(&TWO_ROWS[..7]).read(9);
    assert_eq!(cut.rows, [(DATA + 32, CODE), (DATA, CODE)]);
    assert!(cut.incomplete.unwrap().contains("ends inside"));
    let mut more = TWO_ROWS;
    more[0] = 3;
    let more = Elf::unpacked(&[(DATA, CODE)]).older(&more).read(9);
    assert_eq!(slots(&more), [DATA + 32, DATA + 48, DATA]);
    assert!(more.incomplete.is_some());
    for tag in [DT_ANDROID_REL, DT_ANDROID_RELSZ, DT_ANDROID_RELA] {
        let elf = Elf::packed(&[DATA]).tag(tag, RELA);
        let found = elf.read(9);
        assert_eq!(slots(&found), [DATA]);
        assert!(found.incomplete.is_some(), "{tag:x}");
    }
    // A damaged RELR table is the reason named first.
    let found = Elf::packed(&[1]).tag(DT_ANDROID_RELA, RELA).read(9);
    assert_eq!(found.incomplete, Some(BITMAP_FIRST));
}

/// Android's versions apply the two packed tables in different orders.
#[test]
fn a_slot_in_both_packed_tables_has_no_known_value() {
    for slot in [DATA + 32, DATA + 28, DATA + 38] {
        let found = Elf::packed(&[DATA, slot]).older(&TWO_ROWS).read(9);
        assert_eq!(slots(&found), [DATA, DATA + 48], "{slot:x}");
        assert_eq!(found.incomplete, Some(OVERLAP));
    }
}

/// A relocation that binds the symbol of index 1 (`R_X86_64_GLOB_DAT`).
pub(crate) const SYMBOL: u64 = 1 << 32 | 6;

/// Android's loader applies `DT_RELA` after its older packed table.
#[test]
fn a_rela_row_for_a_slot_of_the_older_packing_replaces_it() {
    // The table's rows are in no order.
    let older = Elf::unpacked(&[]).older_rows(&[
        (DATA + 48, 8, CODE + 48),
        (DATA + 32, 8, CODE + 32),
        (DATA, 8, CODE),
    ]);
    let kept = [(DATA, CODE), (DATA + 48, CODE + 48)];
    // Both relative: the slot is listed once, with the later value.
    let found = older.clone().rela(DATA + 32, 8, CODE + 16).read(9);
    assert_eq!(found.rows, [&kept[..], &[(DATA + 32, CODE + 16)]].concat());
    assert_eq!(found.incomplete, None);
    // A symbol's address replaces the value; that row is no relative one.
    let found = older.clone().rela(DATA + 32, SYMBOL, 0).read(9);
    assert_eq!((&found.rows[..], found.incomplete), (&kept[..], None));
    // R_*_NONE writes nothing, and half a slot leaves no known value.
    let found = older.clone().rela(DATA + 32, 0, 0).read(9);
    assert_eq!((found.rows.len(), found.incomplete), (3, None));
    let found = older.rela(DATA + 36, 8, CODE).read(9);
    assert_eq!(slots(&found), [DATA, DATA + 48, DATA + 36]);
    assert_eq!(found.incomplete, Some(OVERLAP));
    // A symbol first, then a value.
    let bound = Elf::unpacked(&[]).older_rows(&[(DATA, SYMBOL, 0)]);
    let found = bound.rela(DATA, 8, CODE).read(9);
    assert_eq!(found.rows, [(DATA, CODE)]);
    assert_eq!(found.incomplete, None);
}

/// The callers of a function are not indexed from a list of relocations that
/// is not whole: one that was not read may hold its address.
fn callers_indexed(elf: &Elf, limit: usize) -> (bool, Option<&'static str>) {
    let scratch = fixtures::Scratch::new("elf-relr-callers");
    let image = Image::open(&fixtures::write(&scratch.0, &elf.bytes())).unwrap();
    (
        crate::decompile::return_uses::CallerIndex::build_within(&image, limit).is_some(),
        image.elf_relative_relocations(limit).unwrap().incomplete,
    )
}

#[test]
fn a_rela_table_past_the_bound_beside_the_older_packing_gives_no_caller_index() {
    for packed in [Elf::unpacked(&[]), Elf::packed(&[DATA])] {
        let rows = 4 + packed.relr.len() / 8;
        let elf =
            packed
                .older(&TWO_ROWS)
                .rela(DATA + 64, 8, CODE + 32)
                .rela(DATA + 72, 8, CODE + 48);
        assert_eq!(callers_indexed(&elf, rows), (true, None));
        for limit in rows - 2..rows {
            assert_eq!(callers_indexed(&elf, limit), (false, Some(LIMIT)));
        }
    }
}

#[test]
fn a_rela_table_that_overlaps_beside_the_older_packing_gives_no_caller_index() {
    // Half a slot of the older table, then half a slot of the RELR table.
    for slot in [DATA + 36, DATA + 4] {
        let elf = Elf::packed(&[DATA]).older(&TWO_ROWS);
        assert_eq!(callers_indexed(&elf, 9), (true, None));
        let elf = elf.rela(slot, 8, CODE + 32);
        assert_eq!(callers_indexed(&elf, 9), (false, Some(OVERLAP)), "{slot:x}");
    }
}

/// Two rows of the older table for one slot: no linker writes them, and no
/// value is given for the slot.
#[test]
fn a_slot_twice_in_the_older_packing_has_no_known_value() {
    for (slot, info) in [
        (DATA + 32, 8),
        (DATA + 36, 8),
        (DATA + 32, SYMBOL),
        (DATA + 28, SYMBOL),
    ] {
        let rows = [
            (DATA + 32, 8, CODE + 32),
            (DATA, 8, CODE),
            (slot, info, CODE + 16),
        ];
        for order in [[0, 1, 2], [2, 1, 0]] {
            let elf = Elf::unpacked(&[]).older_rows(&order.map(|row| rows[row]));
            let found = elf.read(9);
            assert_eq!(found.rows, [(DATA, CODE)], "{slot:x} {info:x}");
            assert_eq!(found.incomplete, Some(OVERLAP));
        }
    }
    // Two symbols in one slot are no relative relocation at all.
    let twice = [(DATA + 32, SYMBOL, 0), (DATA + 32, SYMBOL, 0), (DATA, 8, 1)];
    let found = Elf::unpacked(&[]).older_rows(&twice).read(9);
    assert_eq!(
        (&found.rows[..], found.incomplete),
        (&[(DATA, 1)][..], None)
    );
}

/// The symbols the older table binds, without the slots another relocation
/// writes as well.
#[test]
fn a_symbol_of_the_older_packing_stands_only_where_nothing_else_writes() {
    let scratch = fixtures::Scratch::new("elf-aps2-symbols");
    let bound = |elf: &Elf| {
        let image = Image::open(&fixtures::write(&scratch.0, &elf.bytes())).unwrap();
        let (dynamic, endian) = image.elf_dynamic_bytes().unwrap().unwrap();
        let mut slots = Vec::new();
        let incomplete =
            image.older_packed_symbols(&dynamic, endian, 9, &mut |row| slots.push(row.offset));
        (slots, incomplete)
    };
    let rows = [
        (DATA + 32, SYMBOL, 0),
        (DATA, SYMBOL, 0),
        (DATA + 64, 8, CODE),
    ];
    let elf = Elf::unpacked(&[]).older_rows(&rows);
    assert_eq!(bound(&elf), (vec![DATA + 32, DATA], None));
    for (slot, info) in [(DATA + 32, 8), (DATA + 32, SYMBOL), (DATA + 28, 8)] {
        assert_eq!(
            bound(&elf.clone().rela(slot, info, 0)).0,
            [DATA],
            "{slot:x}"
        );
        let mut more = rows.to_vec();
        more.push((slot, info, 0));
        assert_eq!(bound(&Elf::unpacked(&[]).older_rows(&more)).0, [DATA]);
    }
    let elf = Elf::packed(&[DATA + 32]).older_rows(&rows);
    assert_eq!(bound(&elf).0, [DATA]);
    // Whether a relocation that cannot be read writes a slot is not known.
    let elf = Elf::unpacked(&[]).older_rows(&rows);
    let none = |elf: Elf| {
        let (slots, reason) = bound(&elf);
        slots.is_empty() && reason.is_some()
    };
    let nowhere = 0x9000_0000;
    assert!(none(elf.clone().tag(7, nowhere).tag(8, 24)));
    let lazy = |form| elf.clone().tag(23, nowhere).tag(2, 24).tag(20, form);
    assert!(none(lazy(7)));
    assert!(none(lazy(17)));
    assert!(none(elf.clone().tag(DT_RELR, nowhere).tag(DT_RELRSZ, 8)));
    // Nor what an older table that ends early leaves out.
    assert!(none(Elf::unpacked(&[]).older(&[
        4,
        DATA as i64,
        2,
        3,
        8,
        SYMBOL as i64
    ])));
    // An empty table writes nothing.
    assert_eq!(bound(&elf.tag(7, nowhere).tag(8, 0)).0.len(), 2);
}

/// A few bytes state any number of relocations; the file has words for a few
/// thousand, and every reader stops there.
#[test]
fn a_table_of_more_relocations_than_the_file_has_words_is_named() {
    for info in [0, 8, SYMBOL] {
        for step in [0, 8] {
            let numbers = [i64::MAX, DATA as i64, i64::MAX, 3, step, info as i64];
            let elf = Elf::unpacked(&[]).older(&numbers);
            let scratch = fixtures::Scratch::new("elf-aps2-words");
            let image = Image::open(&fixtures::write(&scratch.0, &elf.bytes())).unwrap();
            let found = image.elf_relative_relocations(1 << 24).unwrap();
            let reason = found.incomplete.unwrap();
            assert!(reason.contains("words in the file"), "{reason}");
            assert!(found.rows.len() as u64 <= DATA_FILE_END / 8);
            let (dynamic, _) = image.elf_dynamic_bytes().unwrap().unwrap();
            let mut names = 0;
            let mut count = |_| names += 1;
            let reason = image.older_packed_symbols(&dynamic, 1, u64::MAX, &mut count);
            assert!(reason.unwrap().contains("words in the file"));
            assert_eq!(names, 0);
            assert!(image.import_slots().is_empty());
        }
    }
}

#[test]
fn a_cut_table_keeps_what_was_read_and_says_so() {
    let sized = |address, size| {
        Elf::packed(&[DATA, bitmap(&[0])])
            .tags(&[(DT_RELR, address), (DT_RELRSZ, size), (DT_RELRENT, 8)])
            .read(9)
    };
    let found = sized(TABLE, 15);
    assert_eq!(
        (slots(&found), found.incomplete),
        (vec![DATA], Some(PARTIAL_ENTRY))
    );
    // The first block reaches past the segment, or lies nowhere.
    assert_eq!(sized(TABLE, 0x8000).incomplete, Some(UNREADABLE));
    assert_eq!(sized(TABLE, u64::MAX - 7).incomplete, Some(UNREADABLE));
    assert_eq!(sized(0x9000_0000, 8).incomplete, Some(UNREADABLE));
    assert_eq!(sized(u64::MAX - 7, 16).incomplete, Some(UNREADABLE));
}

/// DT_RELA rows stay readable beside a table that is not.
#[test]
fn a_malformed_table_does_not_hide_the_rela_rows() {
    let found = Elf::packed(&[1]).rela(DATA, 8, CODE).read(9);
    assert_eq!(found.rows, [(DATA, CODE)]);
    assert_eq!(found.incomplete, Some(BITMAP_FIRST));
}

#[test]
fn an_image_without_the_table_reads_as_before() {
    let rows = [(DATA + 8, CODE), (DATA, CODE + 16), (DATA + 8, CODE + 32)];
    let elf = Elf::unpacked(&rows);
    // The order of the file, repeated rows included.
    let found = elf.read(9);
    assert_eq!((&found.rows[..], found.incomplete), (&rows[..], None));
    assert_eq!(elf.read(2).incomplete, Some(LIMIT));
}

#[test]
fn a_stored_file_declares_the_table_by_its_dynamic_tags() {
    let scratch = fixtures::Scratch::new("elf-relr-declares");
    let declares = |bytes: &[u8]| file_declares_table(&fixtures::write(&scratch.0, bytes));
    let packed = Elf::packed(&[DATA]);
    assert_eq!(declares(&packed.bytes()), Some(true));
    assert_eq!(
        declares(&packed.clone().machine(AARCH64).bytes()),
        Some(true)
    );
    let android = packed
        .clone()
        .tags(&[(DT_ANDROID_RELR, TABLE), (DT_ANDROID_RELRSZ, 8)]);
    assert_eq!(declares(&android.bytes()), Some(true));
    let older = Elf::unpacked(&[(DATA, CODE)]).older(&TWO_ROWS);
    assert_eq!(declares(&older.bytes()), Some(true));
    let has_older = |elf: &Elf| file_has_older_packing(&fixtures::write(&scratch.0, &elf.bytes()));
    assert!(has_older(&older) && has_older(&older.machine(243)));
    assert!(!has_older(&packed) && !has_older(&Elf::unpacked(&[(DATA, CODE)])));
    // Malformed tables count: what is stored for them says so.
    assert_eq!(declares(&Elf::packed(&[1]).bytes()), Some(true));
    // The rows after DT_NULL do not, nor do other files.
    let plain = Elf::unpacked(&[(DATA, CODE)]);
    assert_eq!(declares(&plain.bytes()), Some(false));
    assert_eq!(declares(&packed.clone().machine(243).bytes()), Some(false));
    assert_eq!(declares(b"MZ"), Some(false));
    assert_eq!(declares(b""), Some(false));
    // A file cut short, or none, does not say.
    assert_eq!(declares(b"\x7fELF"), None);
    assert_eq!(declares(&packed.bytes()[..0x50]), None);
    assert_eq!(file_declares_table(&scratch.0.join("missing")), None);
}

#[test]
fn a_store_without_the_input_does_not_say_which_kind_it_was() {
    assert_eq!(MARKER, format!("elf-relr-v{VERSION}"));
    let scratch = fixtures::Scratch::new("elf-relr-stored");
    let read = || StoredInput::in_directory(&scratch.0);
    assert_eq!(read(), StoredInput::Absent);
    // A repair copy stands in for the input.
    let copy = scratch.0.join("input-1.bin");
    std::fs::write(&copy, Elf::packed(&[DATA]).bytes()).unwrap();
    assert_eq!(read(), StoredInput::Packed);
    let input = scratch.0.join("input.bin");
    std::fs::write(&input, Elf::unpacked(&[(DATA, CODE)]).bytes()).unwrap();
    assert_eq!(read(), StoredInput::Plain);
    std::fs::remove_file(&input).unwrap();
    std::fs::remove_file(&copy).unwrap();
    assert_eq!(read(), StoredInput::Absent);
    assert_eq!(
        StoredInput::of(&scratch.0, &"ab".repeat(32)),
        StoredInput::Absent
    );
}

/// The pointer scan (`data_refs`) and the image answer from this decoder.
#[test]
fn the_pointer_scan_sees_the_slots_of_both_tags() {
    let scratch = fixtures::Scratch::new("elf-relr-scan");
    let target = CODE + 16;
    let scan = |elf: &Elf| {
        let path = fixtures::write(&scratch.0, &elf.bytes());
        let image = Image::open(&path).unwrap();
        crate::data_refs::scan(&scratch.0, &path, &image, &[target], &|| false)
    };
    let packed = Elf::packed(&[DATA])
        .word(DATA, target)
        .word(DATA + 32, target);
    let android = packed
        .clone()
        .tags(&[(DT_ANDROID_RELR, TABLE), (DT_ANDROID_RELRSZ, 8)]);
    for elf in [&packed, &android] {
        let scan = scan(elf);
        assert_eq!(scan.loader.filter, crate::data_refs::Filter::Required);
        assert_eq!(scan.loader.notes, Vec::<String>::new());
        let (_, hits, total) = &scan.hits[0];
        assert_eq!((hits[0].slot, *total), (DATA, 1));
        assert_eq!(
            hits[0].relocation,
            Some(crate::data_refs::Relocation::ElfRelr)
        );
        // The word at DATA + 32 is not relocated.
        assert_eq!(scan.rejected_without_relocation, 1);
    }
    let damaged = scan(&Elf::packed(&[DATA, DATA]).word(DATA, target));
    assert_eq!(damaged.loader.filter, crate::data_refs::Filter::Incomplete);
    assert!(damaged.loader.notes[0].contains(OVERLAP));
    // A row of Android's older packing for the word at DATA + 32, whose slot
    // is empty, and the slots of the table beside it.
    let mut rows = TWO_ROWS;
    rows[6] = target as i64;
    let older = Elf::packed(&[DATA]).word(DATA, target);
    let scanned = scan(&older.clone().older(&rows));
    assert_eq!(scanned.loader.filter, crate::data_refs::Filter::Required);
    assert_eq!(scanned.loader.notes, Vec::<String>::new());
    let found: Vec<_> = scanned.hits[0]
        .1
        .iter()
        .map(|hit| (hit.slot, hit.relocation.clone()))
        .collect();
    assert_eq!(found.len(), 2, "{found:?}");
    assert_eq!(
        found[0],
        (DATA, Some(crate::data_refs::Relocation::ElfRelr))
    );
    assert_eq!(found[1].0, DATA + 32);
    let damaged = scan(&older.older(&rows[..7]));
    assert_eq!(damaged.loader.filter, crate::data_refs::Filter::Incomplete);
    assert!(damaged.loader.notes[0].contains("Android's packed relocations are incomplete"));
    assert_eq!(damaged.hits[0].1[0].slot, DATA);
}

/// The scan gives a slot that several tables name the value that stands.
#[test]
fn the_pointer_scan_takes_the_relocation_applied_last() {
    use crate::data_refs::{Filter, Relocation, scan};
    let scratch = fixtures::Scratch::new("elf-aps2-scan");
    let target = CODE + 16;
    let hits = |elf: &Elf| {
        let path = fixtures::write(&scratch.0, &elf.bytes());
        let image = Image::open(&path).unwrap();
        let scan = scan(&scratch.0, &path, &image, &[target], &|| false);
        let hits: Vec<_> = scan.hits[0].1.iter().map(|hit| hit.slot).collect();
        (hits, scan.loader)
    };
    let older = Elf::unpacked(&[]).older_rows(&[(DATA, 8, target), (DATA + 32, 8, target)]);
    let (both, loader) = hits(&older);
    assert_eq!(
        (both, loader.filter),
        (vec![DATA, DATA + 32], Filter::Required)
    );
    for (info, relocation) in [
        (8, Relocation::ElfRelative),
        (SYMBOL, Relocation::ElfSymbol),
    ] {
        let (left, loader) = hits(&older.clone().rela(DATA + 32, info, CODE));
        assert_eq!(left, [DATA]);
        assert_eq!(loader.filter, Filter::Required, "{:?}", loader.notes);
        assert_eq!(loader.loaded(DATA + 32, 0).relocation, Some(relocation));
    }
    let twice = [
        (DATA, 8, target),
        (DATA + 32, 8, target),
        (DATA + 32, 8, CODE),
    ];
    let (_, loader) = hits(&Elf::unpacked(&[]).older_rows(&twice));
    assert_eq!(loader.filter, Filter::Incomplete);
    assert!(loader.notes[0].contains(OVERLAP), "{:?}", loader.notes);
}

/// The files of `tests/fixtures/elf_relr`, against `readelf -rW`.
#[test]
fn the_slots_of_linked_files_are_those_readelf_lists() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/elf_relr");
    let packed = |name: &str| {
        let image = Image::open(&directory.join(name)).unwrap();
        let (dynamic, _) = image.elf_dynamic_bytes().unwrap().unwrap();
        let mut tags = Tags::default();
        for row in dynamic.as_chunks::<16>().0 {
            let [tag, value] =
                [&row[..8], &row[8..]].map(|word| u64::from_le_bytes(word.try_into().unwrap()));
            tags.note(tag, value);
        }
        let (rows, incomplete) = rows(&image, &tags, usize::MAX, &|| false);
        assert_eq!(incomplete, None, "{name}");
        rows.into_iter().map(|row| row.0).collect::<Vec<_>>()
    };
    for name in ["x86_64-gnu-relr", "x86_64-lld-relr", "aarch64-lld-relr"] {
        let listed: Vec<u64> = std::fs::read_to_string(directory.join(format!("{name}.readelf")))
            .unwrap()
            .lines()
            .map(|line| u64::from_str_radix(line, 16).unwrap())
            .collect();
        assert!(listed.len() > 90, "{name}");
        assert_eq!(packed(&format!("{name}.so")), listed, "{name}");
    }
    // The same link under the tags of Android.
    assert_eq!(
        packed("x86_64-lld-android.so"),
        packed("x86_64-lld-relr.so")
    );
}
