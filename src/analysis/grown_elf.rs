//! Fixtures of the tests with more code in them, and with a version of the C
//! library for each symbol they import.

use std::ops::Range;

/// The address of the added code.
pub const CODE: u64 = 0x40_0000;
/// The versions, behind the code: the number of each symbol's, the one of
/// the library, and the strings of the file with its name.
const VERSYM: usize = 0x1000;
const VERNEED: usize = 0x1100;
const STRINGS: usize = 0x1200;

fn number(bytes: &[u8], range: Range<usize>) -> u64 {
    let digits = bytes[range].iter().rev();
    digits.fold(0, |value, &byte| value << 8 | u64::from(byte))
}

/// `bytes`, a little-endian ELF library whose first segment is at its start,
/// with `code` at [`CODE`].
pub fn grown(mut bytes: Vec<u8>, code: &[u8]) -> Vec<u8> {
    let wide = bytes[4] == 2;
    let word = if wide { 8 } else { 4 };
    let (first, size, count) = if wide { (32, 54, 56) } else { (28, 42, 44) };
    let first = number(&bytes, first..first + word) as usize;
    let size = number(&bytes, size..size + 2) as usize;
    let count = number(&bytes, count..count + 2) as usize;
    let header = |bytes: &[u8], kind: u64| {
        (0..count)
            .map(|index| first + index * size)
            .find(|&at| number(bytes, at..at + 4) == kind)
            .unwrap()
    };
    // PT_DYNAMIC: p_offset, and p_filesz.
    let dynamic = header(&bytes, 2);
    let (offset, length) = if wide { (8, 32) } else { (4, 16) };
    let start = number(&bytes, dynamic + offset..dynamic + offset + word) as usize;
    let length = number(&bytes, dynamic + length..dynamic + length + word) as usize;
    let rows = || (start..start + length).step_by(2 * word);
    let row = |bytes: &[u8], tag: u64| rows().find(|&at| number(bytes, at..at + word) == tag);
    let value = |bytes: &[u8], tag: u64| {
        let at = row(bytes, tag).unwrap() + word;
        number(bytes, at..at + word) as usize
    };
    let strings = value(&bytes, 5);
    let mut strings = bytes[strings..strings + value(&bytes, 10)].to_vec();
    let library = strings.len() as u32;
    strings.extend_from_slice(b"libc\0GLIBC_2.4\0");

    assert!(code.len() <= VERSYM);
    let mut added = code.to_vec();
    added.resize(VERSYM, 0);
    // The symbols of the file have the version 2, but for the null one.
    added.extend((0..64_u16).flat_map(|symbol| (2 * symbol.min(1)).to_le_bytes()));
    added.resize(VERNEED, 0);
    // vn_version and vn_cnt, vn_file, vn_aux, vn_next; vna_hash, vna_flags and
    // vna_other, vna_name, vna_next.
    let needed = [0x1_0001, library, 16, 0, 0, 0x2_0000, library + 5, 0];
    added.extend(needed.into_iter().flat_map(u32::to_le_bytes));
    added.resize(STRINGS, 0);
    added.extend_from_slice(&strings);

    let mut write = |tags: &[u64], tag: u64, value: u64| {
        let at = tags.iter().find_map(|&tag| row(&bytes, tag)).unwrap();
        bytes[at..at + word].copy_from_slice(&tag.to_le_bytes()[..word]);
        bytes[at + word..at + 2 * word].copy_from_slice(&value.to_le_bytes()[..word]);
    };
    write(&[5], 5, CODE + STRINGS as u64);
    write(&[10], 10, strings.len() as u64);
    // In place of DT_GNU_HASH, DT_FLAGS_1, DT_DEBUG and DT_HASH, or of the
    // first of many rows at the end.
    let unread = [0x6fff_fef5, 0x6fff_fffb, 21, 4, 0];
    write(&unread, 0x6fff_fff0, CODE + VERSYM as u64);
    write(&unread, 0x6fff_fffe, CODE + VERNEED as u64);
    write(&unread, 0x6fff_ffff, 1);
    assert!(row(&bytes, 0).is_some());

    // PT_LOAD, readable and executable, in place of PT_GNU_STACK.
    let stack = header(&bytes, 0x6474_e551);
    bytes.resize(bytes.len().next_multiple_of(0x1000), 0);
    let (offset, length) = (bytes.len() as u64, added.len() as u64);
    let sizes = [offset, CODE, CODE, length, length];
    let segment: Vec<u8> = if wide {
        let kind = [1_u32, 5].into_iter().flat_map(u32::to_le_bytes);
        let sizes = sizes.into_iter().chain([0x1000]);
        kind.chain(sizes.flat_map(u64::to_le_bytes)).collect()
    } else {
        let sizes = sizes.map(|size| size as u32);
        let words = [1].into_iter().chain(sizes).chain([5, 0x1000]);
        words.flat_map(u32::to_le_bytes).collect()
    };
    bytes[stack..stack + size].copy_from_slice(&segment);
    bytes.extend_from_slice(&added);
    bytes
}

/// Make the import whose row in the dynamic symbols of the 64-bit `bytes` is at
/// `row` a function of the file at `address`, which is in the code added by
/// [`grown`]: that becomes the section `.text`.
pub fn define(bytes: &mut [u8], row: usize, address: u64) {
    assert_eq!(bytes[row + 6..row + 16], [0; 10]);
    let field = |at: usize| number(bytes, at..at + 8);
    // e_phoff and e_phnum; p_vaddr, p_offset.
    let segments = field(32) as usize;
    let place = (0..number(bytes, 56..58) as usize)
        .map(|index| segments + index * 56)
        .find(|&at| field(at + 16) == CODE)
        .map(|at| field(at + 8))
        .unwrap();
    // e_shoff and e_shnum; sh_type, sh_flags, sh_size: the largest one that
    // has code.
    let sections = field(40) as usize;
    let of = |index: usize| sections + index * 64;
    let text = (0..number(bytes, 60..62) as usize)
        .filter(|&index| number(bytes, of(index) + 4..of(index) + 8) == 1)
        .filter(|&index| field(of(index) + 8) & 4 != 0)
        .max_by_key(|&index| field(of(index) + 32))
        .unwrap();
    // sh_addr, sh_offset, sh_size.
    let range = [CODE, place, VERSYM as u64].map(u64::to_le_bytes).concat();
    bytes[of(text) + 16..of(text) + 40].copy_from_slice(&range);
    // st_shndx, st_value.
    bytes[row + 6..row + 8].copy_from_slice(&(text as u16).to_le_bytes());
    bytes[row + 8..row + 16].copy_from_slice(&address.to_le_bytes());
}

/// `bytes` with the first letters of the name of the import `name` replaced
/// by `other`, a name of the same length.
pub fn renamed(bytes: &[u8], name: &str, other: &str) -> Vec<u8> {
    assert_eq!(name.len(), other.len());
    let old = format!("\0{name}\0").into_bytes();
    let mut bytes = bytes.to_vec();
    let at = bytes.windows(old.len()).position(|window| window == old);
    let at = at.unwrap() + 1;
    bytes[at..at + name.len()].copy_from_slice(other.as_bytes());
    bytes
}
