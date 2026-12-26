//! Hostile and damaged RPX files, built by hand here.

use std::io::{Cursor, Write};

use super::*;
use crate::analysis::{AnalysisStatus, UNAPPLIED_RELOCATION_WARNING_PREFIX};
use crate::strings::{fixtures::Scratch, import_fixture};

/// One section of a test file; `packed` contents are stored as a zlib stream.
#[derive(Clone)]
struct Part {
    name: &'static str,
    kind: u32,
    flags: u32,
    address: u32,
    link: u32,
    info: u32,
    bytes: Vec<u8>,
    packed: bool,
}

fn part(name: &'static str, kind: u32, flags: u32, address: u32, bytes: Vec<u8>) -> Part {
    Part {
        name,
        kind,
        flags,
        address,
        link: 0,
        info: 0,
        bytes,
        packed: false,
    }
}

fn packed(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u32).to_be_bytes().to_vec();
    let mut encoder = flate2::write::ZlibEncoder::new(&mut out, flate2::Compression::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap();
    out
}

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_be_bytes()).collect()
}

const TEXT: u32 = 0x0200_0000;
const DATA: u32 = 0x1000_0000;
const CODE: u32 = SHF_ALLOC | SHF_EXECINSTR;

/// A module of one code, one data and one import section. Symbol 1 is
/// `main`, 2 `value`, 3 the import `OSReport`, 4 undefined, 5 thread-local.
/// Section numbers are 1 for code, 2 data, 3 imports, 4 the relocations of
/// the code, 5 symbols, 6 strings.
fn module(code: &[u32], relocations: &[(u32, u32, u32, i32)]) -> Vec<Part> {
    let strings = b"\0main\0value\0OSReport\0missing\0tls\0".to_vec();
    let mut symbols = vec![0; 16];
    for (name, value, info, shndx) in [
        (1, TEXT, 0x12, 1),
        (6, DATA + 4, 0x11, 2),
        (12, 0xc000_0008, 0x12, 3),
        (21, 0, 0x10, 0),
        (29, 4, 0x16, 2),
    ] {
        push_symbol(
            &mut symbols,
            Symbol {
                name,
                value,
                size: 0,
                info,
                other: 0,
                shndx,
            },
        );
    }
    let rows = relocations
        .iter()
        .flat_map(|&(place, symbol, kind, addend)| {
            words(&[place, symbol << 8 | kind, addend as u32])
        })
        .collect();
    let mut imports = words(&[1, 0]);
    imports.extend_from_slice(b"coreinit\0\0\0\0\0\0\0\0");
    let mut relocation = part(".rela.text", SHT_RELA, 0, 0, rows);
    (relocation.link, relocation.info) = (5, 1);
    let mut symbol_table = part(".symtab", SHT_SYMTAB, 0, 0, symbols);
    symbol_table.link = 6;
    let mut parts = vec![
        part(".text", SHT_PROGBITS, CODE, TEXT, words(code)),
        part(
            ".data",
            SHT_PROGBITS,
            SHF_ALLOC | SHF_WRITE,
            DATA,
            words(&[1, 2, 3, 4]),
        ),
        part(
            ".fimport_coreinit",
            SHT_RPL_IMPORTS,
            CODE,
            0xc000_0000,
            imports,
        ),
        relocation,
        symbol_table,
        part(".strtab", SHT_STRTAB, 0, 0, strings),
    ];
    for part in &mut parts {
        part.packed = part.kind != SHT_RPL_IMPORTS;
    }
    parts
}

fn file(parts: &[Part]) -> Vec<u8> {
    let mut names = vec![0];
    let mut out = vec![0; HEADER_BYTES];
    let mut rows = vec![0; SECTION_HEADER_BYTES];
    let mut parts = parts.to_vec();
    parts.push(part(".shstrtab", SHT_STRTAB, 0, 0, Vec::new()));
    let last = parts.len() - 1;
    for (index, part) in parts.iter().enumerate() {
        let name = push_name(&mut names, part.name.as_bytes()).unwrap();
        let bytes = if index == last {
            names.clone()
        } else if part.packed {
            packed(&part.bytes)
        } else {
            part.bytes.clone()
        };
        let flags = part.flags | if part.packed { SHF_RPL_ZLIB } else { 0 };
        rows.extend(words(&[
            name,
            part.kind,
            flags,
            part.address,
            out.len() as u32,
            bytes.len() as u32,
            part.link,
            part.info,
            4,
            0,
        ]));
        out.extend(bytes);
    }
    let table = out.len() as u32;
    out.extend(rows);
    out[..9].copy_from_slice(b"\x7fELF\x01\x02\x01\xca\xfe");
    for (at, value) in [(16, 0xfe01u16), (18, 20), (46, 40)] {
        out[at..at + 2].copy_from_slice(&value.to_be_bytes());
    }
    out[24..28].copy_from_slice(&TEXT.to_be_bytes());
    out[32..36].copy_from_slice(&table.to_be_bytes());
    out[48..50].copy_from_slice(&(parts.len() as u16 + 1).to_be_bytes());
    out[50..52].copy_from_slice(&(parts.len() as u16).to_be_bytes());
    out
}

fn laid(bytes: &[u8]) -> Result<ObjectLayout> {
    layout(&mut Cursor::new(bytes), bytes.len() as u64, "test")
}

fn refusal(bytes: &[u8]) -> String {
    format!("{:#}", laid(bytes).err().expect("the file is refused"))
}

/// Offset of a field of section `index` in the header table of `bytes`.
fn field(bytes: &[u8], index: usize, at: usize) -> usize {
    u32_be(bytes, 32).unwrap() as usize + index * SECTION_HEADER_BYTES + at
}

fn put(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
}

/// The words of the image's code section.
fn code(layout: &ObjectLayout) -> Vec<u32> {
    let row = &layout.report.sections[0];
    let bytes = &layout.bytes;
    let table = u32_be(bytes, 28).unwrap() as usize;
    let offset = (0..usize::from(u16_be(bytes, 44).unwrap()))
        .map(|index| table + index * 32)
        .find(|&at| u64::from(u32_be(bytes, at + 8).unwrap()) == row.address)
        .map(|at| u32_be(bytes, at + 4).unwrap() as usize)
        .unwrap();
    (0..row.size as usize / 4)
        .map(|index| u32_be(bytes, offset + index * 4).unwrap())
        .collect()
}

const BL: u32 = 0x4800_0001;
const BLR: u32 = 0x4e80_0020;
/// `mflr r0` and `mtlr r0`, around the call of a function without a frame.
const MFLR: u32 = 0x7c08_02a6;
const MTLR: u32 = 0x7c08_03a6;

fn read_back(layout: &ObjectLayout) -> LaidOut {
    read_laid_out(&mut Cursor::new(&layout.bytes), layout.bytes.len() as u64)
}

/// What an analysis of the laid-out image says of the function at `entry`.
fn graph(layout: &ObjectLayout, entry: u32) -> crate::analysis::FunctionGraph {
    let scratch = Scratch::new("wiiu-graph");
    let path = scratch.0.join("image.elf");
    std::fs::write(&path, &layout.bytes).unwrap();
    let image = crate::image::Image::open(&path).unwrap();
    crate::analysis::analyze_function(
        &image,
        u64::from(entry),
        crate::analysis::Limits {
            max_instructions: 8192,
            max_blocks: 2048,
        },
    )
    .unwrap()
}

fn assert_partial(layout: &ObjectLayout, entry: u32, what: &str) {
    let graph = graph(layout, entry);
    assert_eq!(graph.status, AnalysisStatus::Partial, "{what}");
    assert!(
        graph
            .warnings
            .iter()
            .any(|warning| warning.starts_with(UNAPPLIED_RELOCATION_WARNING_PREFIX)),
        "{what}: {:?}",
        graph.warnings
    );
}

/// Symbols added to the ones of [`module`], numbered from 6.
fn with_symbols(parts: &mut [Part], symbols: &[(&str, u32, u8, u16)]) {
    for &(name, value, info, shndx) in symbols {
        let at = parts[5].bytes.len() as u32;
        parts[5].bytes.extend_from_slice(name.as_bytes());
        parts[5].bytes.push(0);
        push_symbol(
            &mut parts[4].bytes,
            Symbol {
                name: at,
                value,
                size: 0,
                info,
                other: 0,
                shndx,
            },
        );
    }
}

#[test]
fn applies_relocations_and_binds_imports_to_stubs() {
    let bytes = file(&module(
        &[BL, 0x3c60_0000, 0x3863_0000, 0x4240_0000, BLR],
        &[
            (TEXT, 3, 10, 0),
            (TEXT + 6, 2, 6, 0x8000),
            (TEXT + 10, 2, 4, 0x8000),
            // bdz, whose BO bit 0x00400000 must survive.
            (TEXT + 12, 1, 11, 16),
        ],
    ));
    let laid = laid(&bytes).unwrap();
    let stub = laid.report.externs[0].stub;
    assert_eq!(laid.report.externs[0].name, "OSReport");
    assert_eq!(stub, u64::from(TEXT) + 0x1000);
    assert_eq!(
        code(&laid),
        [BL + 0x1000, 0x3c60_1001, 0x3863_8004, 0x4240_0004, BLR]
    );
    assert_eq!(laid.report.relocations_applied, 4);
    assert_eq!(laid.report.relocations_unapplied, 0);
    let back = read_laid_out(&mut Cursor::new(&laid.bytes), laid.bytes.len() as u64);
    assert!(back.sites.is_empty() && !back.unlisted);
    assert_eq!(back.stubs, [stub..stub + 32]);
}

#[test]
fn relocations_that_cannot_be_applied_are_listed_and_never_guessed() {
    for (row, word, reason) in [
        ((TEXT, 4, 10, 0), BL, "undefined"),
        ((TEXT, 5, 1, 0), 7, "thread-local"),
        ((TEXT, 2, 78, 0), 7, "thread-local storage"),
        ((TEXT, 2, 251, 0), 7, "not settled"),
        ((TEXT, 2, 40, 0), 7, "unsupported"),
        ((TEXT, 99, 1, 0), 7, "symbol index"),
        ((TEXT, 2, 10, 0), BL, "out of reach"),
        ((TEXT, 1, 10, 2), BL, "not aligned"),
        ((TEXT, 1, 10, 0), 0x3860_0000, "does not hold the branch"),
        ((TEXT + 2, 2, 3, 0), 7, "does not fit"),
        ((TEXT, 2, 109, 0), 0x806d_0000, "no small data base"),
        ((TEXT, 2, 109, 0), 0x8065_0000, "small data register"),
        ((TEXT + 6, 1, 1, 0), 7, "outside its section"),
        ((TEXT - 4, 1, 1, 0), 7, "outside its section"),
    ] {
        let laid = laid(&file(&module(&[word, BLR], &[row]))).unwrap();
        assert_eq!(laid.report.relocations_unapplied, 1, "{row:x?}");
        assert_eq!(laid.report.relocations_applied, 0, "{row:x?}");
        let example = &laid.report.unapplied_examples[0];
        assert!(example.contains(reason), "{example}");
        assert!(laid.report.warnings[1].contains("not applied"));
        let now = code(&laid)[0];
        if word == BL {
            // To the marker, after the one import's stub.
            assert_eq!(now, BL + 0x1010, "{row:x?}");
        } else {
            assert_eq!(now, word, "{row:x?}");
        }
        let back = read_back(&laid);
        if row.0 < TEXT {
            // No section holds the site: which function lost it is unknown.
            assert!(back.sites.is_empty() && back.unlisted);
        } else {
            assert_eq!(back.sites, [(row.0, row.2)]);
            assert!(!back.unlisted);
        }
    }
    // A conditional branch cannot carry the marker's address: it traps.
    let laid = laid(&file(&module(&[0x4082_0000], &[(TEXT, 4, 11, 0)]))).unwrap();
    assert_eq!(code(&laid), [TRAP]);
    assert_eq!(laid.report.unresolved_branches_trapped, 1);
}

#[test]
fn small_data_uses_the_file_info_bases() {
    let mut parts = module(
        &[0x806d_0000, 0x8062_0000],
        &[(TEXT, 2, 109, 0), (TEXT + 4, 2, 109, 0)],
    );
    let mut info = vec![0; 0x60];
    put(&mut info, 0, 0xcafe_0402);
    put(&mut info, 36, DATA + 0x8000);
    put(&mut info, 40, DATA + 0x10_0000);
    parts.push(part(".info", SHT_RPL_FILEINFO, 0, 0, info));
    let laid = laid(&file(&parts)).unwrap();
    assert_eq!(code(&laid), [0x806d_8004, 0x8062_0000]);
    assert!(laid.report.unapplied_examples[0].contains("small data offset"));
}

#[test]
fn compressed_contents_are_held_to_what_they_declare() {
    let good = file(&module(&[BLR; 64], &[]));
    assert!(laid(&good).is_ok());
    let offset = u32_be(&good, field(&good, 1, 16)).unwrap() as usize;
    let size = u32_be(&good, field(&good, 1, 20)).unwrap();
    let edited = |edit: &dyn Fn(&mut Vec<u8>)| {
        let mut bytes = good.clone();
        edit(&mut bytes);
        bytes
    };
    for (bytes, reason) in [
        (edited(&|b| put(b, offset, 255)), "more than the declared"),
        (edited(&|b| put(b, offset, 257)), "holds 256 bytes"),
        (edited(&|b| put(b, offset, u32::MAX)), "cannot hold"),
        (edited(&|b| b[offset + 4] ^= 0xff), "damaged"),
        (edited(&|b| b[offset + size as usize - 1] ^= 1), "damaged"),
        (
            edited(&|b| {
                let at = field(b, 1, 20);
                put(b, at, size - 5);
            }),
            "cut short",
        ),
        (
            edited(&|b| {
                let at = field(b, 1, 20);
                put(b, at, 3);
            }),
            "no size word",
        ),
        (
            edited(&|b| {
                let at = field(b, 1, 16);
                put(b, at, u32::MAX);
            }),
            "past the end",
        ),
    ] {
        let refusal = refusal(&bytes);
        assert!(refusal.contains(reason), "{reason}: {refusal}");
    }
    // Bytes after the stream are said to be there.
    let longer = edited(&|b| {
        let at = field(b, 1, 20);
        put(b, at, size + 3);
    });
    let warnings = laid(&longer).unwrap().report.warnings.join("\n");
    assert!(warnings.contains("section 1 (3 bytes)"), "{warnings}");
}

#[test]
fn contents_have_one_total_for_the_whole_file() {
    // Many headers naming one 32 MiB range of zeros: each is within its own
    // limits, and together they are 64 times the file's budget.
    let zeros = vec![0; 32 << 20];
    let mut parts = module(&[BLR], &[]);
    parts.push(Part {
        packed: true,
        ..part(".zeros", SHT_PROGBITS, SHF_ALLOC, 0x2000_0000, zeros)
    });
    let mut bytes = file(&parts);
    let table = u32_be(&bytes, 32).unwrap() as usize;
    let count = usize::from(u16_be(&bytes, 48).unwrap());
    let row = bytes[table + 7 * 40..table + 8 * 40].to_vec();
    for index in 0..64u32 {
        let mut row = row.clone();
        put(&mut row, 12, 0x2000_0000 + (index + 1) * (32 << 20));
        bytes.extend(row);
    }
    bytes[48..50].copy_from_slice(&(count as u16 + 64).to_be_bytes());
    assert!(refusal(&bytes).contains("exceed the total"));
    // The same with ranges that are stored and not compressed.
    let mut parts = module(&[BLR], &[]);
    parts.push(part(
        ".raw",
        SHT_PROGBITS,
        SHF_ALLOC,
        0x2000_0000,
        vec![1; 1 << 20],
    ));
    let mut bytes = file(&parts);
    let table = u32_be(&bytes, 32).unwrap() as usize;
    let count = usize::from(u16_be(&bytes, 48).unwrap());
    let row = bytes[table + 7 * 40..table + 8 * 40].to_vec();
    for index in 0..200u32 {
        let mut row = row.clone();
        put(&mut row, 12, 0x2000_0000 + (index + 1) * (1 << 20));
        bytes.extend(row);
    }
    bytes[48..50].copy_from_slice(&(count as u16 + 200).to_be_bytes());
    assert!(refusal(&bytes).contains("exceed the total"));
}

/// Imports and exports that each name another offset of one string without
/// an end: 4 KiB for every 16-byte or 8-byte row.
#[test]
fn names_that_share_one_endless_string_are_refused() {
    let mut imports = module(&[BLR], &[]);
    let mut exports = imports.clone();
    let endless = vec![b'a'; 1 << 20];
    imports[5].bytes = endless.clone();
    for name in 0..40_000u32 {
        push_symbol(
            &mut imports[4].bytes,
            Symbol {
                name,
                value: 0xc000_0008,
                size: 0,
                info: 0x12,
                other: 0,
                shndx: 3,
            },
        );
    }
    assert!(refusal(&file(&imports)).contains("names add up"));
    let mut table = words(&[40_000, 0]);
    for row in 0..40_000 {
        table.extend(words(&[TEXT, 8 + 8 * 40_000 + row]));
    }
    table.extend(endless);
    exports.push(Part {
        packed: true,
        ..part(".fexports", SHT_RPL_EXPORTS, CODE, 0xd000_0000, table)
    });
    assert!(refusal(&file(&exports)).contains("names add up"));
}

#[test]
fn recorded_checksums_are_compared() {
    let mut parts = module(&[BLR], &[]);
    let mut crc = flate2::Crc::new();
    crc.update(&parts[0].bytes);
    // Code right, data wrong, the others not recorded.
    let table = words(&[0, crc.sum(), 0x1234_5678, 0, 0, 0, 0, 0, 0]);
    parts.push(part(".crc", SHT_RPL_CRCS, 0, 0, table));
    let warnings = laid(&file(&parts)).unwrap().report.warnings.join("\n");
    assert!(
        warnings.contains("1 sections do not have the CRC-32"),
        "{warnings}"
    );
    assert!(warnings.contains(".data (2)"), "{warnings}");
}

#[test]
fn sections_that_overlap_or_leave_the_address_space_are_refused() {
    let mut parts = module(&[BLR; 4], &[]);
    parts[1].address = TEXT + 8;
    assert!(refusal(&file(&parts)).contains("overlap"));
    parts[1].address = u32::MAX - 7;
    assert!(refusal(&file(&parts)).contains("32-bit address space"));
}

#[test]
fn exports_add_only_names_that_have_an_address() {
    let mut parts = module(&[BLR; 4], &[]);
    let mut table = words(&[
        9,
        0,
        TEXT + 4,
        48,
        TEXT,
        55,
        0x5000_0000,
        48,
        4,
        0x8000_0000 | 48,
        DATA + 8,
        4096,
    ]);
    table.extend_from_slice(b"helper\0main\0");
    parts.push(part(".fexports", SHT_RPL_EXPORTS, CODE, 0xd000_0000, table));
    let laid = laid(&file(&parts)).unwrap();
    let warnings = laid.report.warnings.join("\n");
    // Nine are declared and the section has room for seven rows, of which
    // two are the names' own bytes.
    assert!(
        warnings.contains("declares 9 entries and holds 6"),
        "{warnings}"
    );
    assert!(
        warnings.contains("exports have no name or no address"),
        "{warnings}"
    );
    let count = |name: &[u8]| {
        laid.bytes
            .windows(name.len())
            .filter(|window| *window == name)
            .count()
    };
    // In the names of the symbol table and of the dynamic symbols. `main`
    // is in the file's symbol table already and is not added to it again.
    assert_eq!(count(b"\0helper\0"), 2);
    assert_eq!(count(b"\0main\0"), 2);
}

#[test]
fn damaged_files_never_panic() {
    let mut parts = module(
        &[BL, 0x806d_0000, 0x4082_0000, BLR],
        &[
            (TEXT, 3, 10, 0),
            (TEXT + 4, 2, 109, 0),
            (TEXT + 8, 1, 11, 0),
        ],
    );
    let mut exports = words(&[1, 0, TEXT + 4, 16]);
    exports.extend_from_slice(b"helper\0");
    parts.push(part(
        ".fexports",
        SHT_RPL_EXPORTS,
        CODE,
        0xd000_0000,
        exports,
    ));
    parts.push(part(".crc", SHT_RPL_CRCS, 0, 0, vec![0; 40]));
    parts.push(part(".info", SHT_RPL_FILEINFO, 0, 0, vec![0; 96]));
    // Stored, so that a changed byte reaches the tables and not only zlib.
    for part in &mut parts {
        part.packed = false;
    }
    let good = file(&parts);
    assert!(laid(&good).is_ok());
    let run = |bytes: &[u8]| {
        let _ = inspect(&mut Cursor::new(bytes), bytes.len() as u64);
        if let Ok(laid) = laid(bytes) {
            assert_no_lost_relocation(bytes, &laid);
        }
    };
    for length in 0..good.len() {
        run(&good[..length]);
    }
    for at in 0..good.len() {
        for value in [0, 1, 0x7f, 0x80, 0xff] {
            let mut bytes = good.clone();
            bytes[at] = value;
            run(&bytes);
        }
    }
    for at in (0..good.len() - 4).step_by(4) {
        for value in [0, 0x7fff_ffff, 0x8000_0000, 0xffff_fffc, u32::MAX] {
            let mut bytes = good.clone();
            put(&mut bytes, at, value);
            run(&bytes);
        }
    }
}

/// Every row of every relocation table of `file` was applied, or its site is
/// one that keeps a function from being complete. The rows are read here
/// again, not taken from the layout.
fn assert_no_lost_relocation(file: &[u8], layout: &ObjectLayout) {
    let back = read_back(layout);
    let header = |index: usize, at: usize| u32_be(file, field(file, index, at)).unwrap();
    let count = usize::from(u16_be(file, 48).unwrap());
    let mapped: Vec<(u64, u64)> = layout
        .report
        .sections
        .iter()
        .map(|row| (row.address, row.address + row.size))
        .collect();
    let mut rows = 0;
    let mut held = 0;
    for table in 0..count {
        let width = match header(table, 4) {
            SHT_RELA => 12,
            SHT_REL => 8,
            _ => continue,
        };
        // Tables that a damaged flag makes a zlib stream are refused.
        let (offset, size) = (header(table, 16) as usize, header(table, 20) as usize);
        let bytes = file.get(offset..offset + size).unwrap_or(&[]);
        assert!(bytes.len() % width == 0 || back.unlisted);
        for row in bytes.chunks_exact(width) {
            let (place, info) = (u32_be(row, 0).unwrap(), u32_be(row, 4).unwrap());
            if info & 0xff == 0 {
                continue;
            }
            rows += 1;
            let inside = |&&(start, end): &&(u64, u64)| (start..end).contains(&u64::from(place));
            let listed = back.sites.binary_search(&(place, info & 0xff)).is_ok();
            if back.unlisted || listed {
                held += 1;
            } else if mapped.iter().find(inside).is_none() {
                // Of a section that is not mapped, and counted as such.
                assert!(layout.report.relocations_skipped != 0);
            }
        }
    }
    let report = &layout.report;
    if !back.unlisted {
        assert!(
            report.relocations_applied + held + report.relocations_skipped >= rows,
            "{} applied, {held} held, {} skipped of {rows}",
            report.relocations_applied,
            report.relocations_skipped
        );
    }
}

#[test]
fn only_a_cafe_elf_is_an_rpx() {
    let good = file(&module(&[BLR], &[]));
    assert!(is_rpx(&good) && !is_laid_out(&good[..20], &mut Cursor::new(&good)));
    for (at, value) in [(0, 0x7e), (4, 2), (5, 1), (7, 0), (8, 0), (17, 2), (19, 21)] {
        let mut bytes = good.clone();
        bytes[at] = value;
        assert!(!is_rpx(&bytes), "byte {at}");
    }
    let laid = laid(&good).unwrap();
    let mut image = Cursor::new(&laid.bytes);
    assert!(is_laid_out(&laid.bytes[..20], &mut image) && !is_rpx(&laid.bytes));
}

/// A table whose section cannot be told still says which places it changes.
#[test]
fn a_relocation_table_without_its_section_leaves_no_function_complete() {
    let code = [MFLR, BL + 0x3c, MTLR, BLR];
    let row = [(TEXT + 4, 3, 10, 0)];
    let whole = laid(&file(&module(&code, &row))).unwrap();
    assert_eq!(graph(&whole, TEXT).status, AnalysisStatus::Complete);
    // None, out of range, the import section, and the symbol table, whose
    // addresses do not hold the site.
    for info in [0, 77, u32::MAX, 3, 5] {
        let mut parts = module(&code, &row);
        parts[3].info = info;
        let laid = laid(&file(&parts)).unwrap();
        assert_eq!(laid.report.relocations_unapplied, 1, "{info}");
        assert_eq!(laid.report.relocations_skipped, 0, "{info}");
        // To the marker, not to the stored target.
        assert_eq!(code_at(&laid, 1), BL + 0x100c, "{info}");
        assert_eq!(read_back(&laid).sites, [(TEXT + 4, 10)], "{info}");
        assert_partial(&laid, TEXT, "sh_info");
        assert!(laid.report.warnings[1].contains("not applied"));
    }
    // A place that no section holds could be in any function, and so could
    // a row that is cut.
    for (rows, cut) in [(vec![(0x5000_0000, 3, 10, 0)], 0), (row.to_vec(), 1)] {
        let mut parts = module(&code, &rows);
        parts[3].bytes.truncate(12 - cut);
        let laid = laid(&file(&parts)).unwrap();
        assert!(read_back(&laid).unlisted);
        assert_partial(&laid, TEXT, "place");
        let warnings = laid.report.warnings.join("\n");
        assert!(warnings.contains("every function is partial"), "{warnings}");
    }
}

fn code_at(layout: &ObjectLayout, index: usize) -> u32 {
    code(layout)[index]
}

/// Relocations of debug information are not of the program.
#[test]
fn relocations_of_an_unmapped_section_are_skipped() {
    for packed in [false, true] {
        let mut parts = module(&[BLR], &[(4, 1, 1, 0)]);
        parts[3].info = 7;
        parts.push(Part {
            packed,
            ..part(".debug_info", SHT_PROGBITS, 0, 0, vec![0; 64])
        });
        let laid = laid(&file(&parts)).unwrap();
        assert_eq!(laid.report.relocations_skipped, 1);
        assert_eq!(laid.report.relocations_unapplied, 0);
        assert_eq!(graph(&laid, TEXT).status, AnalysisStatus::Complete);
    }
}

/// Past the start of an import's stub is another import's stub.
#[test]
fn an_addend_on_an_import_is_refused() {
    for (row, word) in [
        ((TEXT + 4, 3, 10, 16), BL),
        ((TEXT + 4, 3, 10, -16), BL),
        ((TEXT + 6, 3, 6, 16), 0x3c60_0000),
        ((TEXT + 6, 3, 4, 4), 0x3863_0000),
        ((TEXT + 4, 3, 1, 4), 0),
        // Imported data, whose neighbour is another import.
        ((TEXT + 4, 6, 1, 4), 0),
    ] {
        let mut parts = module(&[MFLR, word, MTLR, BLR], &[row]);
        let mut table = words(&[1, 0]);
        table.extend_from_slice(b"coreinit\0\0\0\0\0\0\0\0");
        parts.push(part(
            ".dimport_coreinit",
            SHT_RPL_IMPORTS,
            SHF_ALLOC,
            0xc100_0000,
            table,
        ));
        with_symbols(&mut parts, &[("gData", 0xc100_0008, 0x11, 7)]);
        let laid = laid(&file(&parts)).unwrap();
        assert_eq!(laid.report.relocations_applied, 0, "{row:x?}");
        let example = &laid.report.unapplied_examples[0];
        assert!(example.contains("addend on an import"), "{example}");
        assert_eq!(read_back(&laid).sites, [(row.0, row.2)]);
    }
}

/// Exports that are left out cost nothing for the length of their name.
#[test]
fn names_of_exports_without_an_address_are_not_read() {
    let mut parts = module(&[BLR], &[]);
    const ROWS: u32 = 100_000;
    let mut table = words(&[ROWS, 0]);
    for row in 0..ROWS {
        let name = 8 + 8 * ROWS;
        table.extend(words(&match row % 2 {
            0 => [0x5000_0000, name],
            _ => [TEXT, 0x8000_0000 | name],
        }));
    }
    table.extend(vec![b'a'; 5000]);
    parts.push(Part {
        packed: true,
        ..part(".fexports", SHT_RPL_EXPORTS, CODE, 0xd000_0000, table)
    });
    let bytes = file(&parts);
    NAME_BYTES_READ.set(0);
    let laid = laid(&bytes).unwrap();
    assert!(laid.report.warnings.join("\n").contains("100000 of 100000"));
    let read = NAME_BYTES_READ.get();
    assert!(read < 1 << 16, "{read} bytes of names read");
}

/// What a relocation does not settle is read off the instruction, so an
/// unknown type over a call does not leave the call's stored target.
#[test]
fn a_branch_with_any_unapplied_relocation_loses_its_target() {
    let target = BL + 0x3c;
    for (row, reason) in [
        ((TEXT + 4, 3, 40, 0), "unsupported"),
        ((TEXT + 6, 3, 251, 0), "not settled"),
        ((TEXT + 6, 2, 4, 0), "holds a branch"),
        ((TEXT + 5, 3, 10, 0), "not aligned"),
        ((TEXT + 6, 2, 1, 0), "not aligned"),
        ((TEXT + 4, 2, 4, 0), "not the immediate"),
        ((TEXT + 7, 2, 4, 0), "not the immediate"),
    ] {
        let laid = laid(&file(&module(&[MFLR, target, MTLR, BLR], &[row]))).unwrap();
        let example = &laid.report.unapplied_examples[0];
        assert!(example.contains(reason), "{row:x?}: {example}");
        // The marker, and no neighbour is touched.
        assert_eq!(code(&laid), [MFLR, BL + 0x100c, MTLR, BLR], "{row:x?}");
        assert_partial(&laid, TEXT, example);
    }
    // Conditional and absolute branches trap; a word of data stays.
    for (word, now) in [
        (0x4182_0010, TRAP),
        (0x4800_0012, TRAP),
        (0x3860_0000, 0x3860_0000),
    ] {
        let laid = laid(&file(&module(&[word, BLR], &[(TEXT, 3, 40, 0)]))).unwrap();
        assert_eq!(code(&laid), [now, BLR]);
    }
    let mut parts = module(&[BLR], &[(DATA, 3, 40, 0)]);
    parts[1].bytes = words(&[BL]);
    parts[3].info = 2;
    let laid = laid(&file(&parts)).unwrap();
    assert_eq!(laid.report.unresolved_branches, 0);
    assert_eq!(read_back(&laid).sites, [(DATA, 40)]);
}

/// Two relocations of one place: only one of them can be right.
#[test]
fn relocations_that_overlap_are_not_both_applied() {
    let rows = [(TEXT + 4, 3, 10, 0), (TEXT + 4, 1, 10, 0)];
    let laid = laid(&file(&module(&[MFLR, BL, MTLR, BLR], &rows))).unwrap();
    assert!(laid.report.unapplied_examples[0].contains("another relocation"));
    assert_eq!(code_at(&laid, 1), BL + 0x100c);
    assert_partial(&laid, TEXT, "overlap");
}

#[test]
fn weak_undefined_symbols_are_zero_and_named() {
    let mut parts = module(
        &[0x3c60_0000, 0x8063_0000, BLR],
        &[(TEXT + 2, 6, 6, 0), (TEXT + 6, 6, 4, 0)],
    );
    with_symbols(&mut parts, &[("optional_hook", 0, 0x20, 0)]);
    let laid = laid(&file(&parts)).unwrap();
    assert_eq!(laid.report.relocations_applied, 2);
    let warnings = laid.report.warnings.join("\n");
    assert!(
        warnings.contains("2 relocations name 1 weak symbols that nothing defines"),
        "{warnings}"
    );
    assert!(warnings.contains("optional_hook"), "{warnings}");
}

#[test]
fn names_that_zword_reserves_are_changed_wherever_they_come_from() {
    let mut parts = module(
        &[MFLR, BL, MTLR, BLR],
        &[(TEXT + 4, 6, 10, 0), (TEXT + 4, 4, 10, 0)],
    );
    with_symbols(&mut parts, &[(UNRESOLVED_MARKER, 0xc000_0010, 0x12, 3)]);
    let mut table = words(&[1, 0, TEXT + 8, 16]);
    table.extend_from_slice(UNRESOLVED_MARKER.as_bytes());
    table.push(0);
    parts.push(part(".fexports", SHT_RPL_EXPORTS, CODE, 0xd000_0000, table));
    let laid = laid(&file(&parts)).unwrap();
    assert_eq!(
        laid.report.externs[1].name,
        format!("__object{UNRESOLVED_MARKER}")
    );
    let elf = object::File::parse(&*laid.bytes).unwrap();
    use object::{Object as _, ObjectSymbol as _};
    let marker = laid.report.externs[0].stub + 32;
    let mut renamed = Vec::new();
    for symbol in elf.symbols().chain(elf.dynamic_symbols()) {
        match symbol.name().unwrap() {
            UNRESOLVED_MARKER => assert_eq!(symbol.address(), marker),
            name if name.contains(UNRESOLVED_MARKER) => renamed.push(symbol.address()),
            _ => {}
        }
    }
    renamed.sort_unstable();
    let text = u64::from(TEXT);
    assert_eq!(renamed, [0, text + 8, text + 8, marker - 16]);
}

#[test]
fn only_an_image_with_a_layout_report_is_a_laid_out_one() {
    let open = |bytes: &[u8]| {
        let scratch = Scratch::new("wiiu-spoof");
        let path = scratch.0.join("image.elf");
        std::fs::write(&path, bytes).unwrap();
        let image = crate::image::Image::open(&path).unwrap();
        (
            image.info.architecture.clone(),
            image.wiiu_layout().is_some(),
        )
    };
    let good = laid(&file(&module(&[BLR], &[]))).unwrap();
    assert_eq!(open(&good.bytes), ("ppc_espresso".to_owned(), true));
    let end = good.bytes.len() - crate::elf_rel::TRAILER_BYTES;
    // Without the trailer, with one that is out of shape, and with the
    // report of another format.
    let mut cut = good.bytes.clone();
    cut.truncate(end);
    let mut shifted = good.bytes.clone();
    shifted[end + 16] ^= 1;
    let mut report = good.report.clone();
    report.format = "elf_relocatable".to_owned();
    let other = crate::elf_rel::append_trailer(cut.clone(), &serde_json::to_vec(&report).unwrap());
    for bytes in [cut, shifted, other] {
        assert_eq!(open(&bytes), ("ppc".to_owned(), false));
    }
}

#[test]
fn the_report_and_the_pointer_carry_the_version_of_this_layout() {
    let laid = laid(&file(&module(&[BLR], &[]))).unwrap();
    let version = u32::from(LAYOUT_VERSION);
    assert_eq!(laid.report.layout_version, version);
    assert_eq!(laid.bytes[15], LAYOUT_VERSION);
    assert_eq!(LAYOUT_POINTER, format!("wiiu-rpx-layout-v{version}.id"));
    let word = laid.bytes.len() - crate::elf_rel::TRAILER_BYTES + 12;
    assert_eq!(laid.bytes[word..word + 4], version.to_le_bytes());
}

/// `count` functions imported under different names.
fn importing(count: u32) -> Vec<Part> {
    let mut parts = module(&[BLR], &[]);
    for index in 0..count {
        let name = push_name(&mut parts[5].bytes, format!("i{index}").as_bytes()).unwrap();
        push_symbol(
            &mut parts[4].bytes,
            Symbol {
                name,
                value: 0xc000_0008,
                size: 0,
                info: 0x12,
                other: 0,
                shndx: 3,
            },
        );
    }
    parts
}

#[test]
fn imports_and_exports_have_a_limit() {
    // One import is the module's own.
    let most = laid(&file(&importing(MAX_IMPORTS as u32 - 1))).unwrap();
    assert_eq!(most.report.externs.len(), MAX_LISTED_IMPORTS);
    assert_eq!(
        most.report.externs_omitted as usize,
        MAX_IMPORTS - MAX_LISTED_IMPORTS
    );
    assert!(
        most.report
            .warnings
            .join("\n")
            .contains("65536 imported functions")
    );
    let more = refusal(&file(&importing(MAX_IMPORTS as u32)));
    assert!(more.contains("more than 65536 functions"), "{more}");
    let mut parts = module(&[BLR], &[]);
    let rows = MAX_EXPORTS as u32 + 1;
    let mut table = words(&[rows, 0]);
    for _ in 0..rows {
        table.extend(words(&[TEXT, 8 + 8 * rows]));
    }
    table.extend_from_slice(b"a\0");
    parts.push(part(".fexports", SHT_RPL_EXPORTS, CODE, 0xd000_0000, table));
    assert!(refusal(&file(&parts)).contains("more than 262144"));
}

/// Absolute branches reach the first and the last 32 MiB (or 32 KiB).
#[test]
fn absolute_branches_reach_the_top_of_the_address_space() {
    for (word, kind, address, now) in [
        (0x4800_0003, 2, 0xfe00_0010, 0x4a00_0013),
        (0x4800_0003, 2, 0x0100_0010, 0x4900_0013),
        (0x4082_0002, 7, 0xffff_8010, 0x4082_8012),
        (0x4082_0002, 7, 0x7ff0, 0x4082_7ff2),
    ] {
        let mut parts = module(&[word, BLR], &[(TEXT, 6, kind, 0)]);
        with_symbols(&mut parts, &[("far", address, 0x12, SHN_ABS)]);
        let laid = laid(&file(&parts)).unwrap();
        assert_eq!(code(&laid), [now, BLR], "{address:#x}");
    }
    for (word, kind, address) in [(0x4800_0003, 2, 0xfdff_fffc), (0x4082_0002, 7, 0x8000)] {
        let mut parts = module(&[word, BLR], &[(TEXT, 6, kind, 0)]);
        with_symbols(&mut parts, &[("far", address, 0x12, SHN_ABS)]);
        let laid = laid(&file(&parts)).unwrap();
        assert_eq!(code(&laid), [TRAP, BLR], "{address:#x}");
        assert!(laid.report.unapplied_examples[0].contains("out of reach"));
    }
}

#[test]
fn local24pc_and_short_branches_to_imports() {
    let laid_out = laid(&file(&module(&[BL, BLR], &[(TEXT, 1, 23, 4)]))).unwrap();
    assert_eq!(code(&laid_out), [BL + 4, BLR]);
    // The stubs are a page after the code, in reach of a conditional branch.
    let near = laid(&file(&module(&[0x4082_0000, BLR], &[(TEXT, 3, 11, 0)]))).unwrap();
    assert_eq!(code(&near), [0x4082_1000, BLR]);
    // From the start of 64 KiB of code they are not.
    let mut long = vec![BLR; 0x4000];
    long[0] = 0x4082_0000;
    let far = laid(&file(&module(&long, &[(TEXT, 3, 11, 0)]))).unwrap();
    assert_eq!(code_at(&far, 0), TRAP);
    assert!(far.report.unapplied_examples[0].contains("no import stub is in reach"));
}

/// Two pieces of code 96 MiB apart that both call the one import.
fn far_apart() -> Vec<u8> {
    let far = TEXT + (96 << 20);
    let call = [MFLR, BL, MTLR, BLR];
    let mut parts = module(&call, &[(TEXT + 4, 3, 10, 0)]);
    parts.push(part(".text2", SHT_PROGBITS, CODE, far, words(&call)));
    let mut rows = part(
        ".rela.text2",
        SHT_RELA,
        0,
        0,
        words(&[far + 4, 3 << 8 | 10, 0]),
    );
    (rows.link, rows.info) = (5, 7);
    parts.push(rows);
    with_symbols(&mut parts, &[("second", far, 0x12, 7)]);
    file(&parts)
}

#[test]
fn code_out_of_reach_of_the_stubs_gets_its_own_and_callers_finds_both() {
    let bytes = far_apart();
    let laid = laid(&bytes).unwrap();
    assert_eq!(laid.report.relocations_applied, 2);
    let back = read_back(&laid);
    assert_eq!(back.stubs.len(), 2);
    assert_eq!(code_at(&laid, 1), 0x4bff_effd);

    let scratch = Scratch::new("wiiu-far");
    let binary_id = import_fixture(&scratch.0, &bytes);
    let open = || {
        let snapshot = crate::store::open_snapshot(&scratch.0, &binary_id)?;
        let image = crate::lookup::open_image(&snapshot, |path| {
            crate::native_view::ImageSource::resolve_in_store(&scratch.0, path)
        })?;
        Ok((snapshot, image))
    };
    let session = crate::onecall::Session::new(&scratch.0, &binary_id, &open);
    let subject = crate::onecall::Subject::Name("OSReport".to_owned());
    let found = crate::onecall::answered(&session, |session| {
        crate::onecall::call_graph(session, &subject, false, 0, 16)
    });
    let mut from: Vec<&str> = found["callers"]
        .as_array()
        .unwrap_or_else(|| panic!("{found}"))
        .iter()
        .map(|row| row["name"].as_str().unwrap())
        .collect();
    from.sort_unstable();
    assert_eq!(from, ["main", "second"], "{found}");
}

#[test]
fn more_unapplied_sites_than_are_listed_make_every_function_partial() {
    let count = MAX_UNAPPLIED_SITES as u32 + 1;
    let mut parts = module(&[BLR], &[]);
    parts[1].bytes = vec![0; 4 * count as usize];
    parts[3].info = 2;
    parts[3].bytes = (0..count)
        .flat_map(|row| words(&[DATA + 4 * row, 1 << 8 | 40, 0]))
        .collect();
    let laid = laid(&file(&parts)).unwrap();
    assert_eq!(laid.report.relocations_unapplied, u64::from(count));
    let back = read_back(&laid);
    assert_eq!(back.sites.len(), MAX_UNAPPLIED_SITES);
    assert!(back.unlisted);
    assert_partial(&laid, TEXT, "too many");
}

#[test]
fn sections_named_like_a_linkers_stubs_are_renamed() {
    for name in [
        ".plt",
        ".plt.sec",
        ".plt.got",
        ".got.plt",
        ".rela.plt",
        ".rel.dyn",
    ] {
        let mut parts = module(&[BLR], &[]);
        parts[0].name = name;
        let laid = laid(&file(&parts)).unwrap();
        assert_eq!(laid.report.sections[0].name, format!(".object{name}"));
    }
}
