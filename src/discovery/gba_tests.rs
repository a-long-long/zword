use std::collections::BTreeMap;

use super::{arm_clobbers, arm_reads_flags, thumb_clobbers, thumb_reads_flags};
use crate::{arm32::ArmMode, discovery::discover, image::Image};

fn image(name: &str) -> Image {
    Image::open(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/gba")
            .join(format!("{name}.gba")),
    )
    .unwrap()
}

/// The function symbols of the ELF file an image was made from, at the
/// addresses the image maps.
fn symbols(name: &str) -> BTreeMap<u64, ArmMode> {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/gba")
            .join(format!("{name}.functions.txt")),
    )
    .unwrap();
    text.lines()
        .map(|line| {
            let mut fields = line.split_whitespace();
            let address = u64::from_str_radix(fields.next().unwrap(), 16).unwrap();
            let mode = match fields.next().unwrap() {
                "arm" => ArmMode::Arm,
                "thumb" => ArmMode::Thumb,
                other => panic!("{other}"),
            };
            (address, mode)
        })
        .filter(|&(address, _)| address >= crate::gba::ROM_BASE)
        .collect()
}

fn check(name: &str, extra: &[u64]) {
    let report = discover(&image(name), Default::default());
    let found = report
        .candidates
        .iter()
        .map(|candidate| (candidate.address, candidate.arm_mode))
        .collect::<BTreeMap<_, _>>();
    let expected = symbols(name);
    for (&address, &mode) in &expected {
        assert_eq!(
            found.get(&address),
            Some(&Some(mode)),
            "{name}: the function at 0x{address:x}"
        );
    }
    let others = found
        .keys()
        .copied()
        .filter(|address| !expected.contains_key(address))
        .collect::<Vec<_>>();
    assert_eq!(others, extra, "{name}: starts no symbol names");
}

#[test]
fn every_function_of_the_compiled_rom_is_found_in_its_state() {
    // The ROM copies of the three routines that run in IWRAM, which no view
    // maps here. The tail that two routines of libgcc's division share, at
    // 0x8000664, is a part of the first.
    check("mixed", &[0x0800_0734, 0x0800_0774, 0x0800_0794]);
}

#[test]
fn every_function_of_the_assembled_rom_is_found_in_its_state() {
    // The ROM copies of the two routines that run in EWRAM.
    check("asm", &[0x0800_01fc, 0x0800_0230]);
}

/// Register jumps that a branch reaches too, read before or after it: the
/// code behind a call, and what a jump enters, is found in both orders.
#[test]
fn a_jump_reached_in_two_ways_leads_where_each_of_them_does() {
    // The ROM copies of the three routines that run in IWRAM.
    check("paths", &[0x0800_0334, 0x0800_034c, 0x0800_0364]);
    // BX r3, and MOV PC, r3: the branch reads each before MOV LR, PC.
    for jump in [0xe12f_ff13_u32, 0xe1a0_f003] {
        let mut rom = include_bytes!("../../tests/fixtures/gba/mixed.gba")[..0xc0].to_vec();
        rom.resize(0x190, 0);
        for (at, word) in [
            (0xc0, 0xe350_0000), // cmp r0, #0
            (0xc4, 0xe59f_3014), // ldr r3, [pc, #20]
            (0xc8, 0x0a00_0001), // beq 0x80000d4
            (0xcc, 0xeaff_ffff), // b 0x80000d0
            (0xd0, 0xe1a0_e00f), // mov lr, pc
            (0xd4, jump),
            (0xd8, 0xeb00_0028), // bl 0x8000180
            (0xdc, 0xeaff_fffe), // b .
            (0xe0, 0x0800_0161),
            (0x160, 0x4770_2007), // movs r0, #7; bx lr
            (0x180, 0xe3a0_0001), // mov r0, #1
            (0x184, 0xe12f_ff1e), // bx lr
        ] {
            rom[at..at + 4].copy_from_slice(&u32::to_le_bytes(word));
        }
        let image = Image::open_snapshot_bytes("join.gba".as_ref(), rom.into()).unwrap();
        let report = discover(&image, Default::default());
        for (start, listed) in [
            (0x0800_0160, true),
            (0x0800_0180, true),
            // Behind the call: a part of the function.
            (0x0800_00d8, false),
        ] {
            assert_eq!(
                (report.candidates.iter()).any(|candidate| candidate.address == start),
                listed,
                "0x{start:x} after {jump:x}"
            );
        }
    }
}

/// Far jumps in large frames, the cases of a switch nothing follows, a table
/// of code addresses, data between functions, late PUSHes, early returns.
#[test]
fn nothing_inside_a_function_or_data_is_a_start() {
    // The ROM copies of the two routines that run in IWRAM.
    check("frames", &[0x0800_2148, 0x0800_2150]);
}

/// A linker veneer right after a Thumb return and the NOP that fills up the
/// word: a function jumps to it, and nothing runs into it.
#[test]
fn a_veneer_after_a_padded_thumb_return_is_a_start() {
    let mut rom = include_bytes!("../../tests/fixtures/gba/mixed.gba")[..0xc0].to_vec();
    rom.resize(0x120, 0);
    for (at, word) in [
        (0xc0, 0xeb00_000e_u32), // bl 0x8000100
        (0xc4, 0xeaff_fffe),     // b .
        (0x100, 0xe350_0000),    // cmp r0, #0
        (0x104, 0x112f_ff1e),    // bxne lr
        (0x108, 0xea00_0001),    // b 0x8000114
        (0x110, 0x46c0_4770),    // bx lr; nop
        (0x114, 0xe59f_c000),    // ldr ip, [pc]
        (0x118, 0xe12f_ff1c),    // bx ip
        (0x11c, 0x0800_0111),
    ] {
        rom[at..at + 4].copy_from_slice(&word.to_le_bytes());
    }
    let image = Image::open_snapshot_bytes("veneer.gba".as_ref(), rom.into()).unwrap();
    let report = discover(&image, Default::default());
    for start in [0x0800_0100, 0x0800_0110, 0x0800_0114] {
        assert!(
            (report.candidates.iter()).any(|candidate| candidate.address == start),
            "0x{start:x}"
        );
    }
}

#[test]
fn code_that_breaks_the_calling_convention_is_no_start() {
    // ADD r4, r4, #1; BX LR, and the same after STR r4, [SP, #-4]!.
    assert!(arm_clobbers(&[0xe284_4001, 0xe12f_ff1e]));
    assert!(!arm_clobbers(&[0xe52d_4004, 0xe284_4001]));
    assert!(!arm_clobbers(&[0xe280_0001, 0xe12f_ff1e]));
    // What follows a return is another function, or a literal pool.
    assert!(!arm_clobbers(&[0xe280_0001, 0xe12f_ff1e, 0xe284_4001]));
    assert!(!arm_reads_flags(&[0xe280_0001, 0xe12f_ff13, 0x0300_0088]));
    assert!(!thumb_clobbers(&[0x4770, 0x3401]));
    assert!(!thumb_reads_flags(&[0x4b01, 0x4770, 0xd001]));
    // BL __cfcmpeq; MOVEQ r0, #1: a result in the flags.
    assert!(!arm_reads_flags(&[0xe52d_e008, 0xeb00_0010, 0x03a0_0001]));
    // ADDS r4, #1; BX LR, after PUSH {r4}, after a SWI.
    assert!(thumb_clobbers(&[0x3401, 0x4770]));
    assert!(!thumb_clobbers(&[0xb410, 0x3401, 0xbc10, 0x4770]));
    assert!(!thumb_clobbers(&[0xdf0b, 0x4770]));
    assert!(thumb_clobbers(&[0xdf0b, 0x3401, 0x4770]));
    // MOVEQ r0, #0; BX LR reads flags, and CMP sets them.
    assert!(arm_reads_flags(&[0x03a0_0000, 0xe12f_ff1e]));
    assert!(!arm_reads_flags(&[0xe350_0000, 0x03a0_0000]));
    assert!(thumb_reads_flags(&[0xd001, 0x4770]));
    assert!(!thumb_reads_flags(&[0x2800, 0xd001]));
}

#[test]
fn discovery_is_the_same_every_time() {
    let run = || {
        let report = discover(&image("mixed"), Default::default());
        serde_json::to_string(&report.candidates).unwrap()
    };
    assert_eq!(run(), run());
}

/// Compressed graphics and sound are most of a ROM. A PUSH is one halfword
/// in 256 of such data, so the scan asks for the matching POP.
#[test]
fn a_megabyte_of_noise_adds_few_functions() {
    let path = std::env::temp_dir().join(format!("zword-gba-noise-{}.gba", std::process::id()));
    let mut bytes = std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gba/mixed.gba"),
    )
    .unwrap();
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    for _ in 0..(1 << 20) / 8 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend(state.to_le_bytes());
    }
    std::fs::write(&path, bytes).unwrap();
    let report = discover(&Image::open(&path).unwrap(), Default::default());
    let _ = std::fs::remove_file(&path);
    let found = report
        .candidates
        .iter()
        .map(|candidate| candidate.address)
        .collect::<std::collections::BTreeSet<_>>();
    assert!(
        symbols("mixed")
            .keys()
            .all(|address| found.contains(address))
    );
    // 2^19 halfwords hold about 2,048 that read as PUSH {..., LR}.
    assert!(found.len() < 40 + 60, "{} candidates", found.len());
}

#[test]
fn a_reset_ends_a_function_and_far_calls_stay_calls() {
    // The ROM copies of the routines that run in IWRAM stand after a string,
    // where nothing says that code begins.
    check("cases", &[]);
}

/// A ROM of `size` bytes, blank but for a valid header, an entry that
/// enters Thumb code after it, and what `fill` writes.
fn crafted(name: &str, size: usize, fill: impl FnOnce(&mut [u8])) -> Image {
    let mut bytes = vec![0; size];
    bytes[..4].copy_from_slice(&0xea00_002e_u32.to_le_bytes());
    bytes[0xb2] = 0x96;
    bytes[0xbd] = bytes[0xa0..0xbd]
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_sub(*byte))
        .wrapping_sub(0x19);
    // ADR r0, 0x080000c9; BX r0.
    bytes[0xc0..0xc4].copy_from_slice(&0xe28f_0001_u32.to_le_bytes());
    bytes[0xc4..0xc8].copy_from_slice(&0xe12f_ff10_u32.to_le_bytes());
    fill(&mut bytes);
    let path = std::env::temp_dir().join(format!("zword-gba-{name}-{}.gba", std::process::id()));
    std::fs::write(&path, bytes).unwrap();
    let image = Image::open(&path).unwrap();
    // The image holds its file open; a failure to remove it is harmless.
    let _ = std::fs::remove_file(&path);
    image
}

/// An integer that would be the address of Thumb code is no function where
/// the walk reads ARM code: read as Thumb, STR r3, [fp, #-12] is a branch.
#[test]
fn an_odd_number_inside_arm_code_is_no_function() {
    let image = crafted("number", 0x1000, |bytes| {
        let code = [
            0xe59f_0014_u32, // 0x800: ldr r0, =0x08000809
            0xe1a0_b00d,     // mov fp, sp
            0xe50b_300c,     // str r3, [fp, #-12]
            0xe51b_300c,     // ldr r3, [fp, #-12]
            0xe350_0000,     // cmp r0, #0
            0x1aff_fffb,     // bne 0x808
            0xeaff_fffe,     // b .
            0x0800_0809,
        ];
        for (word, at) in code.iter().zip((0x800..).step_by(4)) {
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
        // LDR r1, [PC]; BX r1 at the entry.
        for (word, at) in [0xe59f_1000_u32, 0xe12f_ff11, 0x0800_0800]
            .iter()
            .zip((0xc0..).step_by(4))
        {
            bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
        }
    });
    let report = discover(&image, Default::default());
    let starts = report
        .candidates
        .iter()
        .map(|candidate| candidate.address)
        .collect::<Vec<_>>();
    assert!(starts.contains(&0x0800_0800), "{starts:x?}");
    assert!(!starts.contains(&0x0800_0808), "{starts:x?}");
}

fn repeat(bytes: &mut [u8], half: u16) {
    for pair in bytes.chunks_exact_mut(2) {
        pair.copy_from_slice(&half.to_le_bytes());
    }
}

/// Bytes the scans of a crafted ROM read, for each byte it has.
fn read_per_byte(name: &str, size: usize, fill: impl FnOnce(&mut [u8])) -> usize {
    let report = discover(&crafted(name, size, fill), Default::default());
    assert!(report.limits_reached.is_empty(), "{name}");
    report.scanned_bytes / size
}

const ADDS: u16 = 0x1840;

/// Half the ROM is a table of odd addresses, each in the other half, which
/// is one run of `ADDS r0, r0, r1` that never returns.
fn pointers(bytes: &mut [u8]) {
    let (table, code) = bytes.split_at_mut(bytes.len() / 2);
    let start = 0x0800_0000 + table.len();
    let span = code.len() / 2 - 4096;
    repeat(code, ADDS);
    for (index, word) in table[0x100..].chunks_exact_mut(4).enumerate() {
        let target = start + index * 7 % span * 2 + 1;
        word.copy_from_slice(&(target as u32).to_le_bytes());
    }
    repeat(&mut table[0xc8..0x100], ADDS);
}

/// `BL`s from all over the ROM to its last code, a run of `ADDS`.
fn far_calls(bytes: &mut [u8]) {
    let target = bytes.len() - 0x1000;
    repeat(&mut bytes[0xc8..], ADDS);
    for at in (0x100..target - 0x1000).step_by(4) {
        let offset = (target - at - 4) / 2;
        let halves = [
            0xf000 | (offset >> 11 & 0x7ff) as u16,
            0xf800 | (offset & 0x7ff) as u16,
        ];
        bytes[at..at + 2].copy_from_slice(&halves[0].to_le_bytes());
        bytes[at + 2..at + 4].copy_from_slice(&halves[1].to_le_bytes());
    }
}

/// The scans judge many places that share the code after them: what is read
/// grows with the ROM, not with the places times the code.
#[test]
fn the_scans_of_a_crafted_rom_read_each_byte_a_few_times() {
    for size in [1 << 17, 1 << 19] {
        for (name, fill) in [
            ("pointers", pointers as fn(&mut [u8])),
            ("pushes", |bytes: &mut [u8]| {
                repeat(&mut bytes[0xc8..], 0xb510);
            }),
            ("saves", |bytes: &mut [u8]| {
                // PUSH of every register list in turn, and no POP.
                for (index, pair) in bytes[0xc8..].chunks_exact_mut(2).enumerate() {
                    pair.copy_from_slice(&(0xb500 | index as u16 & 0xff).to_le_bytes());
                }
            }),
            ("pools", |bytes: &mut [u8]| {
                // LDR r0, [PC, #1020] everywhere.
                repeat(&mut bytes[0xc8..], 0x48ff);
            }),
            ("calls", far_calls),
        ] {
            let read = read_per_byte(name, size, fill);
            assert!(read <= 64, "{name}, {size} bytes: each read {read} times");
        }
    }
}

#[test]
fn a_scan_that_reaches_its_limit_says_so() {
    let limits = super::super::DiscoveryLimits {
        max_scan_bytes: 100_000,
        ..Default::default()
    };
    let image = crafted("limit", 1 << 20, pointers);
    let report = discover(&image, limits);
    assert_eq!(report.scanned_bytes, 100_000);
    assert_eq!(
        report.limits_reached,
        [super::super::DiscoveryLimitReached::GapScanBytes]
    );
    assert!(
        report
            .warnings
            .iter()
            .any(|warning| warning.contains("reached its byte limit")),
        "{:?}",
        report.warnings
    );
}
