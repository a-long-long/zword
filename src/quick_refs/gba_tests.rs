use std::collections::{BTreeMap, BTreeSet};

use super::super::{Coverage, Layout, NO_FUNCTION, ROW_BYTES, Row};
use super::*;

/// The kinds and targets of the references from `start..end`.
fn references(
    image: &Image,
    (start, end): (u64, u64),
    mode: ArmMode,
    far: &mut gba_flow::FarBranches,
) -> BTreeSet<(u8, u64)> {
    let layout = Layout::new(image);
    let (mut rows, mut lengths) = (Vec::new(), Vec::new());
    let mut coverage = Coverage::default();
    let mut found = Scan {
        layout: &layout,
        rows: &mut rows,
        lengths: &mut lengths,
        coverage: &mut coverage,
        function: NO_FUNCTION,
        start,
        end,
    };
    assert!(scan(&mut found, image, mode, far));
    (0..rows.len() / ROW_BYTES)
        .map(|ordinal| Row::decode(&rows, ordinal * ROW_BYTES))
        .map(|row| (row.kind as u8, row.target))
        .collect()
}

/// A branch to the BX itself, before or after the instruction that explains
/// the BX: every reference listed holds on one of the ways, and both orders
/// list the same.
#[test]
fn a_jump_reached_in_two_ways_has_the_references_of_both_orders() {
    let rom = include_bytes!("../../tests/fixtures/gba/paths.gba").to_vec();
    let image = Image::open_snapshot_bytes("paths.gba".as_ref(), rom.into()).unwrap();
    let functions = include_str!("../../tests/fixtures/gba/paths.functions.txt")
        .lines()
        .map(|line| {
            let mut fields = line.split_whitespace();
            let address = u64::from_str_radix(fields.next().unwrap(), 16).unwrap();
            (address, fields.next() == Some("thumb"), fields.next())
        })
        .collect::<Vec<_>>();
    let extent = |name: &str| {
        let at = (functions.iter())
            .position(|&(_, _, found)| found == Some(name))
            .unwrap();
        let mode = if functions[at].1 {
            ArmMode::Thumb
        } else {
            ArmMode::Arm
        };
        ((functions[at].0, functions[at + 1].0), mode)
    };
    let start = |name: &str| extent(name).0.0;
    let address = RefKind::ImmediateAddress as u8;
    // `adr r3, target_near + 1` makes the address the BX goes to.
    let made = RefKind::DataAddress as u8;
    for (names, expected) in [
        (
            ["return_then_jump", "jump_then_return"],
            BTreeSet::from([(address, start("target_thumb") + 1)]),
        ),
        (
            ["enter_then_jump", "jump_then_enter"],
            BTreeSet::from([
                (address, start("target_arm")),
                (made, start("target_near") + 1),
                (RefKind::Jump as u8, start("target_near")),
            ]),
        ),
        (
            ["call_then_jump", "jump_then_call"],
            BTreeSet::from([
                (address, start("target_arm")),
                (RefKind::Call as u8, start("target_arm")),
            ]),
        ),
    ] {
        for name in names {
            let (extent, mode) = extent(name);
            let found = references(&image, extent, mode, &mut far_branches());
            assert_eq!(found, expected, "{name}");
        }
    }
}

/// `ADR` is listed at the instruction that makes the address, also where the
/// register is overwritten before anything reads it.
#[test]
fn an_address_made_from_the_program_counter_is_a_reference() {
    use ArmMode::{Arm, Thumb};
    const AT: usize = 0x200;
    fn half(codes: &[u16]) -> Vec<u8> {
        codes.iter().flat_map(|code| code.to_le_bytes()).collect()
    }
    fn word(codes: &[u32]) -> Vec<u8> {
        codes.iter().flat_map(|code| code.to_le_bytes()).collect()
    }
    const BX_LR: u32 = 0xe12f_ff1e;
    let cases: [(&str, ArmMode, usize, Vec<u8>, &[u64]); 7] = [
        (
            "add r0, pc, #0x40",
            Arm,
            0,
            word(&[0xe28f_0040, BX_LR]),
            &[0x248],
        ),
        (
            "addeq r2, pc, #0x400",
            Arm,
            0,
            word(&[0x028f_2b01, BX_LR]),
            &[0x608],
        ),
        (
            "sub r1, pc, #0x18",
            Arm,
            4,
            word(&[0xe24f_1018, BX_LR]),
            &[0x1f4],
        ),
        ("adr r0, #8", Thumb, 0, half(&[0xa002, 0x4770]), &[0x20c]),
        // PC is read as a word address: the same as four bytes above.
        (
            "adr r0, #8 at pc % 4 == 2",
            Thumb,
            6,
            half(&[0xa002, 0x4770]),
            &[0x210],
        ),
        (
            "adr r0, #8; movs r0, #0",
            Thumb,
            0,
            half(&[0xa002, 0x2000, 0x4770]),
            &[0x20c],
        ),
        ("add r0, sp, #8", Thumb, 0, half(&[0xa802, 0x4770]), &[]),
    ];
    for (name, mode, offset, code, expected) in cases {
        let mut rom = include_bytes!("../../tests/fixtures/gba/mixed.gba")[..0xc0].to_vec();
        rom.resize(0x1000, 0);
        let at = AT + offset;
        rom[at..at + code.len()].copy_from_slice(&code);
        let image = Image::open_snapshot_bytes("adr.gba".as_ref(), rom.into()).unwrap();
        let start = gba::ROM_BASE + at as u64;
        let extent = (start, start + code.len() as u64);
        let found = references(&image, extent, mode, &mut far_branches());
        let made = RefKind::DataAddress as u8;
        let expected = expected.iter().map(|at| (made, gba::ROM_BASE + at));
        assert_eq!(found, expected.collect::<BTreeSet<_>>(), "{name}");
    }
    // `add pc, pc, #0` jumps, `adds r0, pc, #0` sets the flags as well, and
    // condition 15 is no condition.
    for code in [0xe28f_f000_u32, 0xe29f_0000, 0xf28f_0000] {
        let code = code.to_le_bytes();
        assert_eq!(gba_flow::made_address(Arm, &code, gba::ROM_BASE), None);
    }
}

/// Functions of one batch that call the same far code read it once.
#[test]
fn far_code_is_read_once_for_all_functions_of_a_batch() {
    const RUN: usize = 0x1000;
    let mut rom = include_bytes!("../../tests/fixtures/gba/mixed.gba")[..0xc0].to_vec();
    rom.resize(0x3000, 0);
    let mut put = |at: usize, half: u16| rom[at..at + 2].copy_from_slice(&half.to_le_bytes());
    let starts = [0x100_usize, 0x110, 0x120];
    for start in starts {
        // push {lr}; bl RUN; pop {r1}; bx r1
        let offset = (RUN - (start + 2) - 4) / 2;
        put(start, 0xb500);
        put(start + 2, 0xf000 | (offset >> 11) as u16);
        put(start + 4, 0xf800 | (offset & 0x7ff) as u16);
        put(start + 6, 0xbc02);
        put(start + 8, 0x4708);
    }
    // adds r0, #1, again and again: neither a jump's end nor a function's.
    for index in 0..3000 {
        put(RUN + index * 2, 0x3001);
    }
    put(RUN + 6000, 0x4770);
    let image = Image::open_snapshot_bytes("far.gba".as_ref(), rom.into()).unwrap();
    let mut far = far_branches();
    let mut steps = BTreeMap::new();
    for start in starts {
        let start = gba::ROM_BASE + start as u64;
        let found = references(&image, (start, start + 10), ArmMode::Thumb, &mut far);
        let call = (RefKind::Call as u8, gba::ROM_BASE + RUN as u64);
        assert_eq!(found, BTreeSet::from([call]), "0x{start:x}");
        steps.insert(start, far.steps);
    }
    let counts = steps.into_values().collect::<BTreeSet<_>>();
    assert_eq!(counts.len(), 1, "{counts:?}");
    assert!(counts.iter().all(|&count| count > 1000), "{counts:?}");
}
