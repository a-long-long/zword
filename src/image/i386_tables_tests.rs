use super::*;
use crate::sweep::pe32_fixture::Pe32;
use std::path::Path;

/// The data directories, and the rows of the first relocation block, in the
/// file of a [`Pe32`].
const DIRECTORIES: usize = 0xf8;
const RELOCATIONS: usize = 0x1000;

const TABLE: u64 = 0x40_2100;

/// `.rdata` with two addresses at [`TABLE`] and nothing else.
fn table() -> Pe32 {
    let mut pe = Pe32::new();
    pe.pointers(0x2100, &[0x40_1000, 0x40_1008]);
    pe
}

fn set(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn read(
    bytes: Vec<u8>,
    address: u64,
    len: usize,
    words: I386TableWords,
) -> Result<(u64, Vec<u8>), String> {
    let image = Image::open_snapshot_bytes(Path::new("table.dll"), bytes.into()).unwrap();
    let read = image.read_i386_table(address, len, words);
    read.map_err(|error| format!("{error:#}"))
}

fn addresses(bytes: Vec<u8>) -> Result<(u64, Vec<u8>), String> {
    read(bytes, TABLE, 8, I386TableWords::Addresses)
}

#[test]
fn addresses_move_with_the_image_and_bytes_do_not() {
    let words = [0, 0x10, 0x40, 0, 8, 0x10, 0x40, 0].to_vec();
    assert_eq!(addresses(table().finish(true)), Ok((0x700, words.clone())));
    assert_eq!(addresses(table().finish(false)), Ok((0x700, words.clone())));
    let bytes = |relocations, address| {
        read(
            table().finish(relocations),
            address,
            8,
            I386TableWords::Bytes,
        )
    };
    assert_eq!(bytes(false, TABLE), Ok((0x700, words)));
    assert_eq!(
        bytes(true, TABLE),
        Err("the loader writes to it".to_owned())
    );
    assert_eq!(bytes(true, TABLE - 8), Ok((0x6f8, vec![0; 8])));
    // One byte of the first address is enough.
    assert!(bytes(true, TABLE - 7).is_err());

    let part = "the loader does not move each of its words with the image";
    for at in [TABLE - 4, TABLE + 4, TABLE + 1] {
        let found = read(table().finish(true), at, 8, I386TableWords::Addresses);
        assert_eq!(found, Err(part.to_owned()), "0x{at:x}");
    }
    let writable = read(table().finish(true), 0x40_3000, 8, I386TableWords::Bytes);
    assert!(writable.unwrap_err().contains("read-only"));
}

#[test]
fn a_relocation_is_read_with_its_type_and_its_page() {
    // The type of the first row: 10 writes eight bytes, 1 and 2 write two,
    // and 0 fills the block.
    for kind in [0, 1, 2, 10] {
        let mut bytes = table().finish(true);
        assert_eq!(bytes[RELOCATIONS + 9], 0x31);
        bytes[RELOCATIONS + 9] = kind << 4 | 1;
        assert!(addresses(bytes).is_err(), "{kind}");
    }
    // The last row of a page writes into the next.
    let mut pe = table();
    pe.relocate(0x1ffe);
    let bytes = pe.finish(true);
    let at = |address| read(bytes.clone(), address, 2, I386TableWords::Bytes);
    assert!(at(0x40_2000).is_err());
    assert_eq!(at(0x40_2002), Ok((0x602, vec![0; 2])));
    assert!(addresses(bytes).is_ok());
}

#[test]
fn relocations_that_do_not_parse_leave_no_table() {
    let malformed = Err("a malformed block of base relocations".to_owned());
    // A block with two rows has twelve bytes.
    for length in [0_u32, 4, 11, 14, u32::MAX] {
        let mut bytes = table().finish(true);
        set(&mut bytes, RELOCATIONS + 4, length);
        assert_eq!(addresses(bytes), malformed, "{length}");
    }
    // Zeros behind the last block are none.
    let mut bytes = table().finish(true);
    set(&mut bytes, DIRECTORIES + 5 * 8 + 4, 12 + 16);
    assert!(addresses(bytes).is_ok());
    // The table of blocks ends behind the section.
    let mut bytes = table().finish(true);
    set(&mut bytes, DIRECTORIES + 5 * 8 + 4, 0x401);
    let cut = Err("the base relocations are cut off".to_owned());
    assert_eq!(addresses(bytes), cut);
}

/// The slots of a PE32 image have four bytes, not the eight of a PE32+ one.
#[test]
fn the_slots_the_loader_fills_are_no_table() {
    let mut pe = Pe32::new();
    // An import descriptor with two names, whose slots are at 0x402060.
    for (at, value) in [(0x2000, 0x2040), (0x200c, 0x20c0), (0x2010, 0x2060)] {
        pe.u32(at, value);
    }
    for names in [0x2040, 0x2060] {
        pe.u32(names, 0x2080);
        pe.u32(names + 4, 0x20a0);
    }
    pe.text(0x20c0, b"a.dll\0");
    // The slot of the TLS index at 0x402400, and the security cookie at
    // 0x402500.
    pe.u32(0x2308, 0x40_2400);
    pe.u32(0x2200, 0x48);
    pe.u32(0x223c, 0x40_2500);
    let mut bytes = pe.finish(false);
    for (directory, address, size) in [(1, 0x2000, 40), (9, 0x2300, 24), (10, 0x2200, 0x48)] {
        set(&mut bytes, DIRECTORIES + directory * 8, address);
        set(&mut bytes, DIRECTORIES + directory * 8 + 4, size);
    }
    let at = |address| read(bytes.clone(), address, 4, I386TableWords::Bytes);
    for slot in [0x2060, 0x2064, 0x2400, 0x2500] {
        let found = at(0x40_0000 + slot);
        assert!(
            found.unwrap_err().contains("the PE loader writes"),
            "{slot:x}"
        );
    }
    for free in [0x205c, 0x206c, 0x23fc, 0x2404, 0x24fc, 0x2504] {
        assert!(at(0x40_0000 + free).is_ok(), "{free:x}");
    }
}
