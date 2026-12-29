use super::super::{Coverage, Layout, NO_FUNCTION, ROW_BYTES, Row};
use super::*;
use crate::image::Image;

/// Where the code of the test images begins, from their base.
const CODE: u32 = 0x100;
/// Where their data does.
const DATA: u32 = 0x2000;
/// The base of an image linked for one address, and of one that is not.
const FIXED: u32 = 0x1_0000;
const SHARED: u32 = 0;

/// An ELF32 image for ARM with `code` in one segment and data in another, of
/// which the file has the first 256 bytes and memory twice as many.
fn image(base: u32, code: &[u8]) -> Image {
    image_entered(base, code, base + CODE)
}

fn image_entered(base: u32, code: &[u8], entry: u32) -> Image {
    let mut elf = vec![0; CODE as usize];
    elf[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    let kind = if base == SHARED { 3 } else { 2 };
    elf[16..18].copy_from_slice(&u16::to_le_bytes(kind));
    elf[18..20].copy_from_slice(&40_u16.to_le_bytes());
    for (at, value) in [(20, 1), (24, entry), (28, 52), (36, 0x0500_0000)] {
        elf[at..at + 4].copy_from_slice(&u32::to_le_bytes(value));
    }
    for (at, value) in [(40, 52_u16), (42, 32), (44, 2), (46, 40)] {
        elf[at..at + 2].copy_from_slice(&value.to_le_bytes());
    }
    elf.extend_from_slice(code);
    let data = elf.len() as u32;
    for (at, header) in [
        (52, [1, 0, base, base, data, data, 5, 0x1000]),
        (84, [1, data, base + DATA, 0, 0x100, 0x200, 6, 1]),
    ] {
        for (index, value) in header.into_iter().enumerate() {
            elf[at + 4 * index..][..4].copy_from_slice(&u32::to_le_bytes(value));
        }
    }
    elf.extend_from_slice(&[b'a'; 0x100]);
    Image::open_snapshot_bytes("arm32.elf".as_ref(), elf.into()).unwrap()
}

/// The references of `code` as offsets: of the instruction from the start of
/// the code, and of the target from that of the data.
fn found(mode: ArmMode, base: u32, code: &[u8]) -> Vec<(u32, i64, RefKind)> {
    let image = image(base, code);
    let layout = Layout::new(&image);
    assert_eq!(layout.immediates, base == FIXED);
    let (mut rows, mut lengths) = (Vec::new(), Vec::new());
    let mut coverage = Coverage::default();
    let start = u64::from(base + CODE);
    let mut found = Scan {
        layout: &layout,
        rows: &mut rows,
        lengths: &mut lengths,
        coverage: &mut coverage,
        function: NO_FUNCTION,
        start,
        end: start + code.len() as u64,
    };
    let mut window = CodeWindow::new(&image);
    scan(&mut found, &mut window, mode, &|address| {
        address == start + 0x40
    });
    let mut found: Vec<_> = (0..rows.len() / ROW_BYTES)
        .map(|ordinal| Row::decode(&rows, ordinal * ROW_BYTES))
        .map(|row| {
            let target = row.target as i64 - i64::from(base + DATA);
            ((row.source - start) as u32, target, row.kind)
        })
        .collect();
    found.sort_unstable();
    found
}

fn thumb(halves: &[u16]) -> Vec<u8> {
    halves.iter().flat_map(|half| half.to_le_bytes()).collect()
}

/// Thumb code, and words from the next word boundary on.
fn thumb_with(halves: &[u16], pool: &[u32]) -> Vec<u8> {
    let mut code = thumb(halves);
    code.resize(code.len().next_multiple_of(4), 0);
    code.extend(a32(pool));
    code
}

fn a32(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|word| word.to_le_bytes()).collect()
}

use ArmMode::{Arm, Thumb};
use RefKind::{DataAddress, DataRead, DataWrite, ImmediateAddress};

const BX_LR: u16 = 0x4770;
const A32_BX_LR: u32 = 0xe12f_ff1e;

#[test]
fn a_literal_pool_word_is_an_address_in_an_image_linked_for_one() {
    // ldr r0, [pc, #0]; bx lr
    let short = |word| thumb_with(&[0x4800, BX_LR], &[word]);
    let row = (0, 4, ImmediateAddress);
    assert_eq!(found(Thumb, FIXED, &short(FIXED + DATA + 4)), [row]);
    // ldr.w r7, [pc, #4]; bx lr
    let wide = thumb_with(&[0xf8df, 0x7004, BX_LR, 0], &[FIXED + DATA + 4]);
    assert_eq!(found(Thumb, FIXED, &wide), [row]);
    // ldr r0, [pc, #-0]; bx lr
    let arm = a32(&[0xe51f_0000, A32_BX_LR, FIXED + DATA + 4]);
    assert_eq!(found(Arm, FIXED, &arm), [row]);
    // Not in one that can be anywhere, nor when nothing is there.
    assert_eq!(found(Thumb, SHARED, &short(DATA + 4)), []);
    assert_eq!(found(Thumb, FIXED, &short(FIXED + DATA + 0x100)), []);
    // The address of a Thumb function has its lowest bit set.
    let code = i64::from(CODE) - i64::from(DATA);
    let function = short(FIXED + CODE + 0x41);
    let row = |target| (0, code + target, ImmediateAddress);
    let mut longer = function.clone();
    longer.resize(0x44, 0);
    assert_eq!(found(Thumb, FIXED, &longer), [row(0x40)]);
    longer[4] = 0x43;
    assert_eq!(found(Thumb, FIXED, &longer), [row(0x43)]);
}

/// A variable without a starting value: the file has no bytes for it. A
/// constant beside the code is only a number there.
#[test]
fn a_distance_leads_to_a_variable_without_a_starting_value() {
    use crate::analysis::{AnalysisProfile, Limits, analyze_function_with_profile};
    let limits = Limits {
        max_instructions: 64,
        max_blocks: 8,
    };
    for base in [FIXED, SHARED] {
        for (at, listed) in [(0x100, true), (0x1fc, true), (0x200, false)] {
            // ldr r3, [pc, #4]; mov r0, r4; add r3, pc; bx lr
            let code = [0x4b01, 0x4620, 0x447b, BX_LR];
            let code = thumb_with(&code, &[DATA + at - (CODE + 4 + 4)]);
            let row = (4, i64::from(at), DataAddress);
            let expected = if listed { vec![row] } else { Vec::new() };
            assert_eq!(found(Thumb, base, &code), expected, "{base:#x} {at:#x}");

            // The index of a sweep reads the same from the graph.
            let image = image_entered(base, &code, base + CODE + 1);
            let entry = u64::from(base + CODE);
            let profile = AnalysisProfile::Current;
            let graph =
                analyze_function_with_profile(&image, entry, limits, profile, Some(Thumb)).unwrap();
            let rows: Vec<_> = GraphReader::new(&image)
                .read(&graph, Thumb, &|_| false)
                .iter()
                .map(|row| {
                    let target = row.target as i64 - i64::from(base + DATA);
                    ((row.source - entry) as u32, target, row.kind)
                })
                .collect();
            assert_eq!(rows, expected, "{base:#x} {at:#x}");
        }
        // ldr r0, [pc, #0]; bx lr
        let word = thumb_with(&[0x4800, BX_LR], &[base + DATA + 0x120]);
        assert_eq!(found(Thumb, base, &word), []);
    }
}

#[test]
fn a_distance_is_added_to_the_program_counter() {
    for base in [FIXED, SHARED] {
        // ldr r3, [pc, #4]; mov r0, r4; add r3, pc; bx lr
        let code = [0x4b01, 0x4620, 0x447b, BX_LR];
        let distance = DATA + 8 - (CODE + 4 + 4);
        let code = thumb_with(&code, &[distance]);
        assert_eq!(found(Thumb, base, &code), [(4, 8, DataAddress)]);
        // ldr.w r9, [pc, #4]; add r9, pc; bx lr. The sum counts from
        // where the ADD is, also when that is no word boundary.
        let distance = DATA + 8 - (CODE + 4 + 4);
        let code = thumb_with(&[0xf8df, 0x9004, 0x44f9, BX_LR], &[distance]);
        assert_eq!(found(Thumb, base, &code), [(4, 8, DataAddress)]);
        // ldr r3, [pc, #4]; add r0, pc, r3 (or r3, r3, pc); bx lr
        for add in [0xe08f_0003, 0xe083_300f] {
            let distance = DATA + 8 - (CODE + 4 + 8);
            let code = a32(&[0xe59f_3004, add, A32_BX_LR, distance]);
            assert_eq!(found(Arm, base, &code), [(4, 8, DataAddress)]);
        }
        // The same as the address of LDR, STR, LDRH and STRD.
        for (access, kind) in [
            (0xe79f_0003, DataRead),
            (0xe78f_0003, DataWrite),
            (0xe19f_00b3, DataRead),
            (0xe18f_00f3, DataWrite),
        ] {
            let distance = DATA + 8 - (CODE + 4 + 8);
            let code = a32(&[0xe59f_3004, access, A32_BX_LR, distance]);
            assert_eq!(found(Arm, base, &code), [(4, 8, kind)], "{access:x}");
        }
    }
}

#[test]
fn halves_make_an_address_or_a_distance() {
    // movw r0, #0x2010; mov r5, r1; movt r0, #1; bx lr
    let code = thumb(&[0xf242, 0x0010, 0x460d, 0xf2c0, 0x0001, BX_LR]);
    let row = |at| (at, 0x10, ImmediateAddress);
    assert_eq!(found(Thumb, FIXED, &code), [row(6)]);
    assert_eq!(found(Thumb, SHARED, &code), []);
    let code = a32(&[0xe302_0010, 0xe340_0001, A32_BX_LR]);
    assert_eq!(found(Arm, FIXED, &code), [row(4)]);
    assert_eq!(found(Arm, SHARED, &code), []);
    // movw r1, #0x1ef4; movt r1, #0; add r1, pc
    let code = thumb(&[0xf641, 0x61f4, 0xf2c0, 0x0100, 0x4479, BX_LR]);
    let row = [(8, i64::from(0x1ef4 + CODE + 12 - DATA), DataAddress)];
    assert_eq!(found(Thumb, SHARED, &code), row);
    assert_eq!(found(Thumb, FIXED, &code), row);
    // A MOVT without its MOVW, or for another register.
    let code = thumb(&[0xf2c0, 0x0001, BX_LR]);
    assert_eq!(found(Thumb, FIXED, &code), []);
    let code = a32(&[0xe302_0010, 0xe340_1001, A32_BX_LR]);
    assert_eq!(found(Arm, FIXED, &code), []);
}

#[test]
fn adr_makes_an_address() {
    let near = i64::from(CODE) - i64::from(DATA);
    // adr r0, .+8; adr.w r1, .+0x1c; adr.w r2, .-8 (sub); bx lr
    let code = [
        0xa001, 0xbf00, 0xf20f, 0x0114, 0xf2af, 0x020c, BX_LR, 0, 0, 0, 0, 0, 0, 0, 0,
    ];
    let rows = [
        (0, near + 8, DataAddress),
        (4, near + 28, DataAddress),
        (8, near, DataAddress),
    ];
    assert_eq!(found(Thumb, SHARED, &thumb(&code)), rows);
    // add r0, pc, #0x1f00; sub r1, pc, #12; bx lr
    let code = a32(&[0xe28f_0c1f, 0xe24f_100c, A32_BX_LR]);
    let rows = [(0, 8, DataAddress), (4, near, DataAddress)];
    assert_eq!(found(Arm, SHARED, &code), rows);
    // adrl: add r0, pc, #0x1f00; add r0, r0, #4
    let code = a32(&[0xe28f_0c1f, 0xe280_0004, A32_BX_LR]);
    assert_eq!(found(Arm, SHARED, &code), [(4, 12, DataAddress)]);
    // A stub of the linker only jumps through what it makes:
    // add ip, pc, #0; add ip, ip, #0x1000; ldr pc, [ip, #0xf08]!
    let code = a32(&[0xe28f_c600, 0xe28c_ca01, 0xe5bc_ff08]);
    assert_eq!(found(Arm, SHARED, &code), []);
    // A return address: add lr, pc, #4
    let code = a32(&[0xe28f_e004, A32_BX_LR]);
    assert_eq!(found(Arm, SHARED, &code), []);
}

/// What stands between a load and the `ADD` that completes it, and whether the
/// register still holds what was loaded.
#[test]
fn a_register_is_followed_until_something_else_may_change_it() {
    // ldr r3, [pc, #40]; ...; add r3, pc
    let between = |register: u16, halves: &[u16]| {
        let mut code = vec![0x480a | register << 8, 0xbf00];
        code.extend(halves);
        code.push(0x4478 | register);
        code.push(BX_LR);
        code.resize(22, 0);
        !found(Thumb, SHARED, &thumb_with(&code, &[0x1f00; 6])).is_empty()
    };
    for (halves, kept) in [
        (&[][..], true),
        // cmp r3, #1; str r3, [sp]; push {r3}; tst r3, r3; ldr r2, [r3]
        (&[0x2b01, 0x9300, 0xb408, 0x421b, 0x681a], true),
        // cmp.w r3, #1; str.w r3, [r1, #4]; strd r3, r3, [sp]
        (&[0xf1b3, 0x0f01, 0xf8c1, 0x3004, 0xe9cd, 0x3300], true),
        // movs r3, #1; adds r3, #1; lsls r3, r3, #1; uxtb r3, r3
        (&[0x2301], false),
        (&[0x3301], false),
        (&[0x005b], false),
        (&[0xb2db], false),
        // ands r3, r1; mov r3, r9; ldr r3, [r1]; ldr r3, [sp]; pop {r3}
        (&[0x400b], false),
        (&[0x464b], false),
        (&[0x680b], false),
        (&[0x9b00], false),
        (&[0xbc08], false),
        // ldmia r1!, {r3}; ldmia r3!, {r1}; ldrb r3, [r1, r2]
        (&[0xc908], false),
        (&[0xcb02], false),
        (&[0x5c8b], false),
        // mov.w r3, #1; ldr.w r3, [r1]; ldr.w r1, [r3], #4; ldrd r1, r3, [r2]
        (&[0xf04f, 0x0301], false),
        (&[0xf8d1, 0x3000], false),
        (&[0xf853, 0x1b04], false),
        (&[0xe9d2, 0x1300], false),
        // smull r3, r1, r2, r2; mrs r3, apsr; vmov r3, s0; vld1.8 {d0}, [r3]!
        (&[0xfb82, 0x3102], false),
        (&[0xf3ef, 0x8300], false),
        (&[0xee10, 0x3a10], false),
        (&[0xf923, 0x070d], false),
        // bl; blx r1; svc #0
        (&[0xf000, 0xf800], false),
        (&[0x4788], false),
        (&[0xdf00], false),
    ] {
        assert_eq!(between(3, halves), kept, "{halves:x?}");
    }
    // A call keeps r4 to r11.
    assert!(between(4, &[0xf000, 0xf800]));
    assert!(between(4, &[0x4788]));

    // ldr r3, [pc, #24]; ...; add r3, pc, r3
    let between = |words: &[u32]| {
        let mut code = vec![0xe59f_3018];
        code.extend(words);
        code.extend([0xe08f_3003, A32_BX_LR]);
        code.resize(8, 0);
        code.push(0x1f00);
        !found(Arm, SHARED, &a32(&code)).is_empty()
    };
    for (word, kept) in [
        // nop; cmp r3, #0; str r3, [r1]; mul r0, r3, r3; ldr r0, [r3]; bne .+8
        (0xe320_f000, true),
        (0xe353_0000, true),
        (0xe581_3000, true),
        (0xe000_0393, true),
        (0xe593_0000, true),
        // mov r3, #0; movne r3, #0; ldr r3, [r1]; ldr r1, [r3], #4
        (0xe3a0_3000, false),
        (0x13a0_3000, false),
        (0xe591_3000, false),
        (0xe493_1004, false),
        // str r1, [r3, #4]!; ldm r1, {r3}; mul r3, r1, r2; umull r3, r0, r1, r2
        (0xe5a3_1004, false),
        (0xe891_0008, false),
        (0xe003_0291, false),
        (0xe080_3291, false),
        // ldrh r3, [r1]; ldrd r2, r3, [r1]; clz r3, r1; uxtb r3, r1; sdiv r3, r1, r2
        (0xe1d1_30b0, false),
        (0xe1c1_20d0, false),
        (0xe16f_3f11, false),
        (0xe6ef_3071, false),
        (0xe713_f211, false),
        // mrc p15, 0, r3, c1, c0, 0; bl; svc #0
        (0xee11_3f10, false),
        (0xeb00_0000, false),
        (0xef00_0000, false),
    ] {
        assert_eq!(between(&[word]), kept, "{word:x}");
    }
}

#[test]
fn nothing_is_known_where_a_branch_enters_or_a_path_ended() {
    // ldr r3, [pc, #8]; cbz r0, next; movs r0, #1; next: add r3, pc; bx lr
    let code = |branch| thumb_with(&[0x4b02, branch, 0x2001, 0x447b, BX_LR], &[0x1f00]);
    let reached = |code: &[u8]| !found(Thumb, SHARED, code).is_empty();
    assert!(!reached(&code(0xb100)));
    // cbz to the BX, past the ADD.
    assert!(reached(&code(0xb110)));
    // b next: the ADD is reached by the jump only.
    assert!(!reached(&code(0xe000)));
    // In an image linked for one address that distance looks like an address.
    let mut distance = code(0xb100);
    distance[12..].copy_from_slice(&(FIXED + DATA).to_le_bytes());
    assert_eq!(found(Thumb, FIXED, &distance), []);
}

#[test]
fn a_conditional_value_is_for_the_same_condition() {
    // ldr r3, [pc, #8]; itt ne / ite ne; ldr r3, [pc, #8]; add r3, pc; bx lr
    let code = |it| thumb_with(&[0xbf00, it, 0x4b01, 0x447b, BX_LR], &[0x1f00]);
    assert_eq!(found(Thumb, SHARED, &code(0xbf1c)).len(), 1);
    assert_eq!(found(Thumb, SHARED, &code(0xbf14)), []);
    // it ne: the ADD always runs.
    assert_eq!(found(Thumb, SHARED, &code(0xbf18)), []);
    // ldrne r3, [pc, #8]; nop or cmp r0, #0; addne r3, pc, r3; bx lr
    let code = |between, add| {
        let words = [0x159f_3008, between, add, A32_BX_LR, 0x1f00];
        found(Arm, SHARED, &a32(&words)).len()
    };
    assert_eq!(code(0xe1a0_1002, 0x108f_3003), 1);
    assert_eq!(code(0xe350_0000, 0x108f_3003), 0);
    assert_eq!(code(0xe1a0_1002, 0x008f_3003), 0);
    assert_eq!(code(0xe1a0_1002, 0xe08f_3003), 0);
}

/// Words that would be `ADR` instructions are read as what they are.
#[test]
fn constants_and_tables_are_not_read_as_code() {
    const ADR: u32 = 0xa001_a001;
    // ldr r0, [pc, #4]; bl .+4 (which may not return); then its constant
    let code = thumb_with(&[0x4801, 0xf000, 0xf800, 0xbf00], &[ADR]);
    assert_eq!(found(Thumb, SHARED, &code), []);
    // vldr d0, [pc, #4]; bl; its two words
    let code = thumb_with(&[0xed9f, 0x0b01, 0xf000, 0xf800], &[ADR, ADR]);
    assert_eq!(found(Thumb, SHARED, &code), []);
    // Words no instruction reads, behind a return.
    let code = thumb_with(&[0x2000, BX_LR], &[ADR, ADR, ADR]);
    assert_eq!(found(Thumb, SHARED, &code), []);
    // cmp r0, #3; bhi end; tbb [pc, r0]; .byte 2, 2, 2, 0xa0; adr r0; end: bx lr
    let table = [
        0x2803, 0xd804, 0xe8df, 0xf000, 0x0202, 0xa002, 0xa000, BX_LR,
    ];
    let mut code = thumb(&table);
    code.resize(0x160, 0);
    code[0x14c..0x14e].copy_from_slice(&BX_LR.to_le_bytes());
    let near = i64::from(CODE) - i64::from(DATA);
    assert_eq!(found(Thumb, SHARED, &code), [(12, near + 16, DataAddress)]);
    // Without the comparison the end of the table is not known.
    code[..4].copy_from_slice(&thumb(&[0xbf00, 0xbf00]));
    assert_eq!(found(Thumb, SHARED, &code), []);
}

#[test]
fn a_switch_over_a_table_of_words_is_followed() {
    // cmp r3, #1; bhi end; adr r2, table; ldr.w pc, [r2, r3, lsl #2]; nop
    let head = [0x2b01, 0xd80a, 0xa201, 0xf852, 0xf023, 0xbf00];
    // adr r0; bx lr; adr r1; bx lr; end: bx lr
    let cases = [0xa000, BX_LR, 0xa100, BX_LR, BX_LR];
    let code = |entries: [u32; 2]| {
        let mut code = thumb_with(&head, &entries);
        code.extend(thumb(&cases));
        code
    };
    let at = FIXED + CODE;
    let sources = |code: &[u8]| {
        let rows = found(Thumb, FIXED, code);
        rows.into_iter().map(|row| row.0).collect::<Vec<_>>()
    };
    // The addresses of the cases, or their distances from the table, which
    // is no reference to data by itself.
    assert_eq!(sources(&code([at + 0x15, at + 0x19])), [0x14, 0x18]);
    assert_eq!(sources(&code([9, 13])), [0x14, 0x18]);
    // One that leads into the table is none.
    assert!(sources(&code([at + 0x15, at + 0xd])).is_empty());
    // cmp r3, #1; ldrls pc, [pc, r3, lsl #2]; bx lr; the table; the cases
    let code = a32(&[
        0xe353_0001,
        0x979f_f103,
        A32_BX_LR,
        at + 20,
        at + 28,
        0xe28f_0000,
        A32_BX_LR,
        0xe24f_1008,
        A32_BX_LR,
    ]);
    let rows = found(Arm, FIXED, &code);
    assert_eq!(rows.iter().map(|row| row.0).collect::<Vec<_>>(), [20, 28]);
}

#[test]
fn a_function_behind_the_end_of_another_is_read() {
    // bx lr; nop; then another function
    let behind = |halves: &[u16]| {
        let mut code = vec![BX_LR, 0xbf00];
        code.extend(halves);
        let rows = found(Thumb, SHARED, &thumb(&code));
        rows.into_iter().map(|row| row.0).collect::<Vec<_>>()
    };
    // push {r4, lr}; adr r0; pop {r4, pc}
    assert_eq!(behind(&[0xb510, 0xa000, 0xbd10, 0]), [6]);
    // cbz r0, +2; push {r4, lr}; adr r0; pop {r4, pc}; bx lr
    assert_eq!(behind(&[0xb110, 0xb510, 0xa000, 0xbd10, BX_LR]), [8]);
    // One that saves nothing is passed over; the next one is read.
    assert_eq!(behind(&[0xa000, BX_LR, 0xb510, 0xa000, 0xbd10, 0]), [10]);
    // It runs into no instruction, or into the end of the extent.
    assert_eq!(behind(&[0xb510, 0xa000, 0xde00, 0xbd10]).len(), 1);
    assert!(behind(&[0xb510, 0xa000, 0xffff, 0xffff]).is_empty());
    // Behind that, a function is known by the return before it as well.
    assert_eq!(
        behind(&[0xb510, 0xffff, 0xffff, BX_LR, 0xb510, 0xa000, 0xbd10, 0]),
        [14]
    );
    assert!(behind(&[0xb510, 0xffff, 0xffff, 0, 0xb510, 0xa000, 0xbd10, 0]).is_empty());
}

/// Code that jumps on and on to the next function and ends in no instruction is
/// not read again from each of them: the work would grow with its square.
#[test]
fn code_that_leads_nowhere_is_not_read_without_end() {
    // bx lr; then push {lr}; b.w next, over and over; no instruction; and a
    // function: bx lr; push {r4, lr}; adr r0; pop {r4, pc}
    let code = |jumps: usize| {
        let mut code = vec![BX_LR];
        for _ in 0..jumps {
            code.extend([0xb500, 0xf000, 0xb800]);
        }
        code.extend([0xffff, 0xffff, BX_LR, 0xb510, 0xa000, 0xbd10, 0]);
        thumb(&code)
    };
    assert_eq!(found(Thumb, SHARED, &code(10)).len(), 1);
    assert_eq!(found(Thumb, SHARED, &code(1200)), []);
}
