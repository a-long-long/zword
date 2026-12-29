use super::{
    families,
    view::{Choice, automatic, describe, guidance, operation},
    *,
};
use crate::strings::fixtures::Scratch;

#[path = "../../tests/common/firmware_files.rs"]
mod write;
use write::{Block, Part, hex_record, intel_hex, s_record, s_records, uf2, uf2_block};

const FLASH: u32 = 0x0800_0000;
const OPTIONS: u32 = 0x1fff_7800;

fn refused(bytes: impl AsRef<[u8]>) -> String {
    match parse(bytes.as_ref()) {
        Ok(file) => panic!("accepted: {file:?}"),
        Err(error) => format!("{error:#}"),
    }
}

fn parts(image: &Image) -> Vec<(u64, Vec<u8>)> {
    let of = |range: &Range| (range.address, image.slice(range).to_vec());
    image.ranges.iter().map(of).collect()
}

fn words(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

/// A Cortex-M image at `base`: a vector table of four words, `movs r0, #42;
/// bx lr` as the reset handler and `b .` as the others.
fn cortex_m(base: u32) -> Vec<u8> {
    let mut image = words(&[0x2000_4000, base + 0x11, base + 0x15, base + 0x15]);
    image.extend([0x2a, 0x20, 0x70, 0x47, 0xfe, 0xe7]);
    image
}

/// Writes `bytes` as a file and hands out its path and a store beside it.
fn on_disk<T>(bytes: impl AsRef<[u8]>, read: impl FnOnce(&Path, &Path) -> T) -> T {
    let scratch = Scratch::new("firmware-records");
    let path = scratch.0.join("input");
    std::fs::write(&path, bytes).unwrap();
    read(&path, &scratch.0.join("store"))
}

fn inspect(bytes: impl AsRef<[u8]>, choice: &Choice<'_>) -> Result<serde_json::Value> {
    on_disk(bytes, |path, _| operation(path, None, choice, None))
}

#[test]
fn the_three_formats_give_the_same_ranges() {
    let flash: Vec<u8> = (0..0x1_0123_u32).map(|at| (at * 7) as u8).collect();
    let (start, settings) = (FLASH + 0x8000, [0xaa, 0xff, 0x55]);
    let memory: [Part<'_>; 2] = [(start, &flash), (OPTIONS, &settings)];
    let expected = [
        (u64::from(start), flash.clone()),
        (OPTIONS.into(), settings.to_vec()),
    ];
    let files = [
        intel_hex(&memory, Some(start | 1)).into_bytes(),
        s_records(3, &memory, start | 1).into_bytes(),
        uf2(&memory, Some(0x5775_5a57)),
    ];
    for bytes in &files {
        let file = parse(bytes).unwrap();
        let [image] = &file.images[..] else {
            panic!("{file:?}")
        };
        assert_eq!(parts(image), expected);
        // Nothing stands for the 384 MiB between the two.
        assert_eq!(image.bytes.len(), flash.len() + 3);
    }
    let entry = |bytes: &[u8]| parse(bytes).unwrap().entry.map(|e| (e.kind, e.address));
    let at = u64::from(start | 1);
    assert_eq!(entry(&files[0]), Some(("start_linear_address", at)));
    assert_eq!(entry(&files[1]), Some(("s7", at)));
    assert_eq!(entry(&files[2]), None);
    for (kind, address) in [(1, 0x1234), (2, 0x12_3456)] {
        let file = parse(s_records(kind, &[(address, b"abcd")], address).as_bytes()).unwrap();
        assert_eq!(parts(&file.images[0]), [(address.into(), b"abcd".to_vec())]);
        assert_eq!(file.entry.unwrap().address, u64::from(address));
        assert_eq!(file.header.as_deref(), Some("zword"));
    }
}

#[test]
fn line_ends_case_and_order_do_not_matter() {
    let memory: [Part<'_>; 2] = [(FLASH, b"0123456789abcdefXY"), (FLASH + 0x100, b"tail")];
    for text in [intel_hex(&memory, None), s_records(3, &memory, 0)] {
        let expected = parts(&parse(text.as_bytes()).unwrap().images[0]);
        let mark = &text[..1];
        let lower = text.to_ascii_lowercase().replace('s', "S");
        for other in [
            text.replace('\n', "\r\n"),
            text.trim_end().to_owned(),
            text.replace('\n', "\n\n") + "\r\n\x1a",
            lower,
        ] {
            assert!(other.starts_with(mark));
            assert_eq!(parts(&parse(other.as_bytes()).unwrap().images[0]), expected);
        }
    }
    let swapped = [memory[1], memory[0]];
    let of = |memory| parts(&parse(intel_hex(memory, None).as_bytes()).unwrap().images[0]);
    assert_eq!(of(&swapped), of(&memory));
}

#[test]
fn addresses_of_intel_hex_records() {
    let end = ":00000001FF\n";
    let file = [
        hex_record(0, 0xfffe, b"ab"),
        // Segment 0x1000, then back to a linear base.
        hex_record(2, 0, &[0x10, 0x00]),
        hex_record(0, 0x0010, b"cd"),
        hex_record(4, 0, &[0x00, 0x02]),
        hex_record(0, 0xffff, b"ef"),
        hex_record(3, 0, &[0x10, 0x00, 0x00, 0x10]),
        end.to_owned(),
    ]
    .concat();
    let file = parse(file.as_bytes()).unwrap();
    assert_eq!(
        parts(&file.images[0]),
        [
            (0xfffe, b"ab".to_vec()),
            (0x1_0010, b"cd".to_vec()),
            // A linear address goes on past 64 KiB.
            (0x2_ffff, b"ef".to_vec()),
        ]
    );
    let entry = file.entry.unwrap();
    assert_eq!(
        (entry.kind, entry.address),
        ("start_segment_address", 0x1_0010)
    );
    let over = hex_record(2, 0, &[0x10, 0x00]) + &hex_record(0, 0xffff, b"ab") + end;
    assert!(refused(over).contains("line 2: the data goes beyond the end of its 64 KiB segment"));
    let over = hex_record(4, 0, &[0xff, 0xff]) + &hex_record(0, 0xffff, b"ab") + end;
    assert!(refused(over).contains("beyond the 32-bit address space"));
}

#[test]
fn damaged_text_files_are_refused_with_the_line() {
    let good = hex_record(0, 0, b"abcd");
    let end = ":00000001FF\n";
    let after = |line: &str| format!("{good}{line}{end}");
    for (text, expected) in [
        (
            after(":0400000061626364F3\n"),
            "line 2: the checksum is 0xf3, but the record's bytes give 0x72",
        ),
        (
            after(":04000000616263\n"),
            "line 2: the record says it holds 4 bytes and holds 2",
        ),
        (
            after(":040000006162636472A\n"),
            "line 2: it has an odd number of digits",
        ),
        (
            after(":0400000061626G6472\n"),
            "line 2: 'G' is not a hexadecimal digit",
        ),
        (
            after(":0000\n"),
            "line 2: the record is too short to be one",
        ),
        (
            after("0400000061626364F2\n"),
            "line 2: a record begins with a colon",
        ),
        (
            after(&hex_record(6, 0, &[])),
            "line 2: 0x06 is not a record type of Intel HEX",
        ),
        (
            after(&hex_record(0x0a, 0, &[0; 4])),
            "micro:bit's Universal Hex",
        ),
        (
            after(&hex_record(4, 0, &[1])),
            "line 2: a record of type 04 holds 2 bytes, this one 1",
        ),
        (
            after(&hex_record(1, 0, &[1])),
            "line 2: a record of type 01 holds 0 bytes, this one 1",
        ),
        (
            format!("{good}{end}{good}"),
            "line 3: there is data after the end record of line 2",
        ),
        (good.clone(), "it has no end record"),
        (end.to_owned(), "it holds no data records"),
        (
            after(&(hex_record(5, 0, &[0; 4]) + &hex_record(5, 0, &[0, 0, 0, 1]))),
            "line 3: it gives another start address than line 2",
        ),
        (
            after(&hex_record(0, 2, b"cX")),
            "the data that begins at line 2 says that 0x3 holds 0x58, and another line says 0x64",
        ),
    ] {
        let error = refused(&text);
        assert!(error.contains(expected), "{error}\n{text}");
        assert!(
            error.starts_with("the Intel HEX file is damaged"),
            "{error}"
        );
    }
    // The same bytes twice are no contradiction.
    assert!(parse(after(&hex_record(0, 2, b"cdef")).as_bytes()).is_ok());

    let good = s_record(1, 0, b"abcd");
    let end = s_record(9, 0, &[]);
    let after = |line: &str| format!("{good}{line}{end}");
    for (text, expected) in [
        (
            after("S107000061626364FF\n"),
            "line 2: the checksum is 0xff, but the record's bytes give 0x6e",
        ),
        (
            after("S10700006162\n"),
            "line 2: the record says it holds 7 bytes and holds 4",
        ),
        (
            after("S1070000616263646\n"),
            "line 2: it has an odd number of digits",
        ),
        (
            after("S10200FD\n"),
            "line 2: the record is too short for its address",
        ),
        (
            after("S407000061626364FF\n"),
            "line 2: S4 is not a record type",
        ),
        (
            after("X107000061626364FF\n"),
            "line 2: a record begins with S and its type",
        ),
        (
            after(&s_record(5, 2, &[])),
            "line 2: it counts 2 data records, and the file has 1",
        ),
        (
            after(&s_record(8, 0, b"a")),
            "line 2: an S8 record holds no data, this one 1 bytes",
        ),
        (
            format!("{good}{end}{good}"),
            "line 3: there is data after the end record of line 2",
        ),
        (good.clone(), "it has neither an end record"),
        (end.clone(), "it holds no data records"),
    ] {
        let error = refused(&text);
        assert!(error.contains(expected), "{error}\n{text}");
    }
    let counted = parse((good.clone() + &s_record(5, 1, &[])).as_bytes()).unwrap();
    assert!(counted.notes[0].contains("no end record"));
}

/// No digit of a checksummed record can change unnoticed.
#[test]
fn every_changed_digit_is_noticed() {
    let memory: [Part<'_>; 2] = [(FLASH, b"0123456789abcdefXY"), (OPTIONS, b"tail")];
    for (text, skip) in [
        (intel_hex(&memory, Some(FLASH)), 1),
        // The type of an S-record is not in its checksum.
        (s_records(3, &memory, FLASH), 2),
    ] {
        let mut start = 0;
        for line in text.split_inclusive('\n') {
            for at in start + skip..start + line.len() - 1 {
                let mut changed = text.clone().into_bytes();
                changed[at] = if changed[at] == b'0' { b'1' } else { b'0' };
                assert!(parse(&changed).is_err(), "digit {at}");
            }
            start += line.len();
        }
        // Cut anywhere, it is refused, unless only the line end is missing or
        // the count of an S5 record shows that all data is there.
        let counted = text
            .find("S5")
            .map(|at| at + s_record(5, 0, &[]).trim_end().len());
        for length in 0..text.len() - 1 {
            let whole = counted.is_some_and(|end| (end..end + 2).contains(&length));
            assert_eq!(
                parse(&text.as_bytes()[..length]).is_ok(),
                whole,
                "cut at {length}"
            );
        }
    }
}

#[test]
fn uf2_blocks_are_checked_and_may_be_in_any_order() {
    let data: Vec<u8> = (0..1000_u32).map(|at| (at / 3) as u8).collect();
    let good = uf2(&[(FLASH, &data)], Some(0x5775_5a57));
    let blocks: Vec<&[u8]> = good.chunks(512).collect();
    assert_eq!(blocks.len(), 4);
    let order = |order: &[usize]| {
        order
            .iter()
            .map(|&at| blocks[at])
            .collect::<Vec<_>>()
            .concat()
    };
    let expected = [(u64::from(FLASH), data.clone())];
    assert_eq!(
        parts(&parse(&order(&[2, 0, 3, 1])).unwrap().images[0]),
        expected
    );
    let changed = |at: usize, value: u32| {
        let mut bytes = good.clone();
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        bytes
    };
    for (bytes, expected) in [
        (
            order(&[0, 1, 3]),
            "block number 2 of 4 is missing: the file has 3 of them",
        ),
        (order(&[0, 1, 2]), "block number 3 of 4 is missing"),
        (
            order(&[0, 1, 1, 2, 3]),
            "block 2: its number, 1, is also that of block 1",
        ),
        (
            good[..good.len() - 1].to_vec(),
            "block 3: it has 511 of its 512 bytes",
        ),
        (changed(512, 0), "block 1: one of its three magic numbers"),
        (
            changed(1024 + 4, 0),
            "block 2: one of its three magic numbers",
        ),
        (changed(508, 0), "block 0: one of its three magic numbers"),
        (
            changed(16, 477),
            "block 0: a payload of 477 bytes; it must have 1 to 476",
        ),
        (changed(16, 0), "block 0: a payload of 0 bytes"),
        (
            changed(16, u32::MAX),
            "block 0: a payload of 4294967295 bytes",
        ),
        (
            changed(20, 4),
            "block 0: its number is 4, and it says there are 4",
        ),
        (
            changed(24, u32::MAX),
            "block 1: it says the file has 4 blocks, and block 0 says 4294967295",
        ),
        (changed(8, 0x1000), "block 0: it holds a part of a file"),
        (
            changed(12, u32::MAX),
            "block 0: the data at 0xffffffff goes beyond",
        ),
        (
            changed(512 + 12, FLASH),
            "the data that begins at block 1 says that 0x",
        ),
    ] {
        // A changed first magic number leaves no UF2 file.
        let error = refused(&bytes);
        assert!(error.contains(expected), "{error}, not {expected}");
    }
    // Whatever a header byte says, the answer is a file or an error.
    for at in (0..good.len()).filter(|at| at % 512 < 32) {
        for value in [0, 1, 0x7f, 0xff] {
            let mut bytes = good.clone();
            bytes[at] = value;
            let _ = parse(&bytes);
        }
    }
}

#[test]
fn uf2_families_and_special_blocks() {
    let block = Block {
        flags: 0x2000,
        address: 0x1000_0000,
        number: 0,
        total: 1,
        family: 0xe48b_ff59,
        data: b"program",
    };
    // Raspberry Pi's extra first block for the RP2350, and a block that is not
    // for the main flash.
    let extra = Block {
        address: 0x10ff_ff00,
        total: 2,
        family: families::RP2XXX_ABSOLUTE,
        data: &[0xef; 256],
        ..block
    };
    let file = parse(&[uf2_block(extra), uf2_block(block)].concat()).unwrap();
    assert_eq!(file.images.len(), 1);
    assert_eq!(parts(&file.images[0]), [(0x1000_0000, b"program".to_vec())]);
    assert!(file.notes[0].contains("E10"));
    let first = Block { total: 2, ..block };
    let aside = Block {
        flags: 0x2001,
        number: 1,
        ..first
    };
    let file = parse(&[uf2_block(first), uf2_block(aside)].concat()).unwrap();
    assert_eq!(file.images[0].bytes, b"program");
    assert!(file.notes[0].contains("1 blocks are marked as not for the main flash"));

    // Two chips in one file, each numbered for itself or both together.
    let other = Block {
        family: 0xe48b_ff56,
        ..block
    };
    let together = [
        first,
        Block {
            number: 1,
            total: 2,
            ..other
        },
    ];
    for blocks in [[block, other], together] {
        let bytes = blocks.map(uf2_block).concat();
        let file = parse(&bytes).unwrap();
        let families: Vec<_> = file.images.iter().map(|image| image.family).collect();
        assert_eq!(families, [Some(0xe48b_ff56), Some(0xe48b_ff59)]);
        let error = inspect(
            &bytes,
            &Choice {
                arch: Some("arm"),
                ..Choice::default()
            },
        );
        let error = format!("{:#}", error.unwrap_err());
        assert!(
            error.contains("0 RP2040, 1 RP2350 (secure Arm image)"),
            "{error}"
        );
        let choice = Choice {
            arch: Some("arm"),
            child: Some(1),
            ..Choice::default()
        };
        assert_eq!(inspect(&bytes, &choice).unwrap()["status"], "complete");
    }
}

#[test]
fn families_are_sorted_and_distinct() {
    assert!(families::FAMILIES.is_sorted_by(|a, b| a.0 < b.0));
    assert_eq!(
        families::of(0xe48b_ff56),
        Some(("RP2040", families::Cpu::CortexM))
    );
    assert_eq!(
        families::of(0x1c5f_21b0),
        Some(("ESP32", families::Cpu::Xtensa))
    );
    assert_eq!(families::of(families::RP2XXX_ABSOLUTE), None);
}

#[test]
fn a_cortex_m_program_is_recognized_by_its_vector_table() {
    let code = cortex_m(FLASH);
    let settings = [0x55; 16];
    // Fixed data of a peripheral, and a program part that runs from RAM.
    let memory: [Part<'_>; 4] = [
        (FLASH, &code),
        (OPTIONS, &settings),
        (0x2010_0000, &[0x70, 0x47]),
        (0x5000_0000, &settings),
    ];
    let text = intel_hex(&memory, Some(FLASH + 0x11));
    on_disk(&text, |path, store| {
        let report = operation(path, None, &Choice::default(), None).unwrap();
        assert_eq!(report["payload_kind"], "cortex_m", "{report}");
        assert_eq!(report["processor"]["basis"], "inferred");
        assert_eq!(report["cortex_m"]["entry"], FLASH + 0x10);
        assert_eq!(report["firmware_file"]["images"][0]["total_ranges"], 4);

        let file_id = "a".repeat(64);
        let (id, snapshot) = automatic(store, path, &file_id).unwrap().unwrap();
        let source = crate::native_view::ImageSource::resolve_in_store(store, &snapshot).unwrap();
        let image = source.open().unwrap();
        let segments: Vec<_> = image
            .info
            .segments
            .iter()
            .map(|s| (s.address, s.memory_size, s.executable, s.writable))
            .collect();
        let flash = u64::from(FLASH);
        assert_eq!(
            segments,
            [
                (flash, 8, false, false),
                (flash + 8, code.len() as u64 - 8, true, false),
                (OPTIONS.into(), 16, false, false),
                // Two bytes far from all else that nothing names: settings.
                (0x2010_0000, 2, false, true),
                (0x5000_0000, 16, false, false),
            ]
        );
        // Nothing between the ranges can be read.
        assert!(
            image
                .read_mapped_bytes(flash + code.len() as u64, 1)
                .is_err()
        );
        assert_eq!(
            image.read_mapped_bytes(OPTIONS.into(), 16).unwrap().bytes,
            settings
        );
        let warnings = image.dyld_warnings().join("\n");
        assert!(warnings.contains("the processor is inferred"), "{warnings}");
        assert!(warnings.contains("4 separate address ranges"), "{warnings}");
        // The same file gives the same view.
        assert_eq!(automatic(store, path, &file_id).unwrap().unwrap().0, id);
    });
    // Without the two other handlers, the start record must agree.
    let mut short = code.clone();
    short[8..16].fill(0);
    let known = |start| {
        let report = inspect(intel_hex(&[(FLASH, &short)], start), &Choice::default()).unwrap();
        report["status"] == "complete"
    };
    assert!(known(Some(FLASH + 0x11)));
    assert!(!known(None) && !known(Some(FLASH + 0x15)));
}

#[test]
fn an_rp2040_program_begins_behind_its_boot_stage() {
    const XIP: u32 = 0x1000_0000;
    assert_eq!(view::crc32_mpeg2(b"123456789"), 0x0376_e6e7);
    let mut flash = vec![0xb5; 252];
    let sum = view::crc32_mpeg2(&flash);
    flash.extend(sum.to_le_bytes());
    flash.extend(cortex_m(XIP + 0x100));
    let bytes = uf2(&[(XIP, &flash)], Some(0xe48b_ff56));
    let report = inspect(&bytes, &Choice::default()).unwrap();
    assert_eq!(report["processor"]["basis"], "uf2_family");
    assert_eq!(report["cortex_m"]["base"], XIP + 0x100);
    assert_eq!(report["cortex_m"]["entry"], XIP + 0x110);
    // Without the boot stage's checksum the user has to say where the table is.
    flash[0] ^= 1;
    let bytes = uf2(&[(XIP, &flash)], Some(0xe48b_ff56));
    let report = inspect(&bytes, &Choice::default()).unwrap();
    assert!(
        report["note"]
            .as_str()
            .unwrap()
            .contains("pass its address as --base")
    );
    let choice = Choice {
        base: Some((XIP + 0x100).into()),
        ..Choice::default()
    };
    assert_eq!(
        inspect(&bytes, &choice).unwrap()["cortex_m"]["entry"],
        XIP + 0x110
    );
}

#[test]
fn a_processor_that_is_not_known_is_never_guessed() {
    // The vectors of an AVR program; the fourth byte of the second file would
    // make its first word an A64 branch.
    for program in [
        [0x0c, 0x94, 0x5c, 0x00, 0x0c, 0x94, 0x6e, 0x00].repeat(8),
        [0x0c, 0x94, 0x00, 0x14, 0x0c, 0x94, 0x6e, 0x00].repeat(8),
    ] {
        on_disk(intel_hex(&[(0, &program)], None), |path, store| {
            let report = operation(path, None, &Choice::default(), None).unwrap();
            assert_eq!(report["status"], "unsupported");
            assert_eq!(report["payload_kind"], "unknown");
            assert!(
                report["note"]
                    .as_str()
                    .unwrap()
                    .contains("does not name its processor")
            );
            assert!(automatic(store, path, "").unwrap().is_none());
            assert!(!store.exists());
            let advice = guidance(path, Format::IntelHex);
            assert!(
                advice.contains("map it with CLI firmware select"),
                "{advice}"
            );
        });
    }
    for (family, expected) in [
        (
            0x1c5f_21b0,
            "the chip ESP32, and Zword does not analyze Xtensa code",
        ),
        (
            0xe48b_ff5a,
            "the chip RP2350 (RISC-V image), and Zword does not analyze RISC-V code",
        ),
    ] {
        on_disk(uf2(&[(0, &[1; 64])], Some(family)), |path, _| {
            let advice = guidance(path, Format::Uf2);
            assert!(advice.contains(expected), "{advice}");
            assert!(!advice.contains("firmware select"), "{advice}");
            let (row, reason) = describe(path).unwrap();
            assert_eq!(reason, None);
            let unknown = &row.unwrap()["processor_unknown"];
            assert!(unknown.as_str().unwrap().contains(expected), "{unknown}");
        });
    }
}

#[test]
fn a_damaged_file_says_so_wherever_it_is_opened() {
    let text = intel_hex(&[(FLASH, b"abcd")], None).replacen("6162", "6163", 1);
    on_disk(&text, |path, store| {
        let (row, reason) = describe(path).unwrap();
        assert!(row.is_none() && reason.unwrap().contains("line 2: the checksum"));
        assert!(guidance(path, Format::IntelHex).contains("line 2: the checksum"));
        assert!(operation(path, None, &Choice::default(), None).is_err());
        assert!(automatic(store, path, "").unwrap().is_none());
        assert_eq!(
            crate::artifact::kind(path).unwrap(),
            crate::artifact::ArtifactKind::IntelHex
        );
    });
}

#[test]
fn m68k_vectors_may_lead_into_another_range() {
    let mut table = vec![0_u8; 1024];
    table[..4].copy_from_slice(&0x2_0000_u32.to_be_bytes());
    table[4..8].copy_from_slice(&0x1000_u32.to_be_bytes());
    // moveq #42, d0; rts
    let code = [0x70, 0x2a, 0x4e, 0x75];
    let text = s_records(2, &[(0, &table), (0x1000, &code)], 0x1002);
    let choice = Choice {
        arch: Some("m68k"),
        vectors: true,
        ..Choice::default()
    };
    on_disk(&text, |path, store| {
        let report = operation(path, Some(&"a".repeat(64)), &choice, Some(store)).unwrap();
        let view = &report["view"];
        assert_eq!(view["entry"], 0x1000, "{report}");
        assert_eq!(view["entries"][0]["address"], 0x1002);
        assert_eq!(view["entries"][0]["name"], "start_record");
        // The vectors, the rest of the first range, and the second range.
        assert_eq!(view["segments"][2]["address"], 0x1000);
        assert_eq!(view["segments"][2]["file_offset"], 1024);
    });
}

#[test]
fn the_users_word_is_checked_against_the_file() {
    let code = [0xe12f_ff1e_u32; 32].map(u32::to_le_bytes).concat();
    let text = intel_hex(&[(0x8000, &code), (0x9000, &code)], None);
    let with = |choice: Choice<'_>| {
        let error = inspect(&text, &choice).map(|report| panic!("{report}"));
        format!("{:#}", error.unwrap_err())
    };
    let arm = || Choice {
        arch: Some("arm"),
        ..Choice::default()
    };
    let range = |start, end| [crate::raw_firmware::CodeRange { start, end }];
    let base = with(Choice {
        base: Some(0),
        ..arm()
    });
    assert!(
        base.contains("which begin at 0x8000: --base does not move them"),
        "{base}"
    );
    let code = with(Choice {
        code: &range(0x8000, 0x9000),
        ..arm()
    });
    assert!(code.contains("not within one address range"), "{code}");
    let gba = with(Choice {
        arch: Some("gba"),
        ..arm()
    });
    assert!(
        gba.contains("--arch gba is not for an Intel HEX file"),
        "{gba}"
    );
    let report = inspect(
        &text,
        &Choice {
            code: &range(0x9000, 0x9040),
            ..arm()
        },
    )
    .unwrap();
    // The first range holds no code by the user's word, so nothing starts there.
    assert_eq!(report["entry"], serde_json::Value::Null, "{report}");

    // More ranges than a view holds.
    let many: Vec<Part<'_>> = (0..70).map(|at| (at * 0x100, &b"abcd"[..])).collect();
    let error = format!("{:#}", inspect(intel_hex(&many, None), &arm()).unwrap_err());
    assert!(error.contains("70 separate address ranges"), "{error}");
}
