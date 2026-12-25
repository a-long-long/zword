use super::super::{Cpu, DirectCalls};
use super::*;
use crate::analysis::AnalysisProfile;

/// Where the encodings say that R1 is not read behind a call, the analysis of
/// that code says so as well.
#[test]
fn no_call_whose_second_register_is_read_is_ruled_out() {
    let files: [&[u8]; 8] = [
        include_bytes!("../../../../tests/fixtures/arm_float_arguments/a32-O0.elf"),
        include_bytes!("../../../../tests/fixtures/arm_float_arguments/a32-O2.elf"),
        include_bytes!("../../../../tests/fixtures/arm_float_arguments/t32-O0.elf"),
        include_bytes!("../../../../tests/fixtures/arm_float_arguments/t32-O2.elf"),
        include_bytes!("../../../../tests/fixtures/float_results/handed_on.a32"),
        include_bytes!("../../../../tests/fixtures/float_results/handed_on.t32"),
        include_bytes!("../../../../tests/fixtures/float_results/nested.t32"),
        include_bytes!("../../../../tests/fixtures/float_results/pointers.t32"),
    ];
    let (mut without, mut asked) = (0, 0);
    for bytes in files {
        let image = Image::open_snapshot_bytes("second".as_ref(), bytes.into()).unwrap();
        let calls = DirectCalls::build(&image).unwrap();
        assert_eq!(calls.cpu, Cpu::Arm32);
        for &entry in image.function_extents().keys() {
            for place in [entry, entry | 1] {
                for row in calls.calls.targeting(place).iter() {
                    let next = row.1;
                    let may = may_be_read(&image, next);
                    let full = calls.reads_by_graph(&image, AnalysisProfile::Current, next);
                    assert!(may || !full, "0x{next:x}");
                    without += usize::from(!may);
                    asked += usize::from(may);
                }
            }
        }
    }
    assert!(without > 20 && without > asked, "{without} {asked}");
}

#[test]
fn the_encodings_say_what_is_done_with_r1() {
    let cases = [
        // mov r1, #0; mov r1, r4; ldr r1, [r4]; movw r1, #1; mvn r1, r2
        (Use::Write, &[0xe3a0_1000, 0xe1a0_1004, 0xe594_1000][..]),
        (Use::Write, &[0xe300_1001, 0xe1e0_1002, 0xe8bd_0002]),
        // mov r4, r1; str r1, [r4]; ldr r0, [r1]; cmp r0, r1; movt r1, #1
        (Use::Read, &[0xe1a0_4001, 0xe584_1000, 0xe591_0000]),
        (Use::Read, &[0xe150_0001, 0xe340_1001, 0xe92d_0002]),
        // strd r0, [r4]; umull r2, r3, r0, r1; svc #0; vmov d0, r0, r1
        (Use::Read, &[0xe1c4_00f0, 0xe083_2190, 0xef00_0000]),
        (Use::Read, &[0xec41_0b10, 0xe06f_0071]),
        // mov r0, #1; add r0, r0, #0x1100; ldr r0, [r4, #0x101]; b, vldr d1
        (Use::None, &[0xe3a0_0001, 0xe280_0c11, 0xe594_0101]),
        (Use::None, &[0xea00_0001, 0xed94_1b01, 0xe12f_ff1e]),
    ];
    for (expected, words) in cases {
        for &word in words {
            assert_eq!(a32(word), expected, "{word:08x}");
        }
    }
    let cases = [
        // movs r1, #0; mov r1, r8; adds r1, r2, #1; ldr r1, [r2]; pop {r1}
        (Use::Write, &[0x2100, 0x4641, 0x1c51, 0x6811, 0xbc02][..]),
        // ldr r1, [pc, #4]; add r1, sp, #4; uxtb r1, r2; mvns r1, r2
        (Use::Write, &[0x4901, 0xa901, 0xb2d1, 0x43d1]),
        // cmp r1, #0; adds r1, #1; mov r8, r1; str r1, [r2]; ldr r0, [r1]
        (Use::Read, &[0x2900, 0x3101, 0x4688, 0x6011, 0x6808]),
        // orrs r1, r0; stm r1!, {r0}; push {r1}; str r1, [sp]; svc #0
        (Use::Read, &[0x4301, 0xc101, 0xb402, 0x9100, 0xdf00]),
        // movs r0, #1; adds r0, r2, #1; ldr r0, [r2, #4]; nop; bx lr
        (Use::None, &[0x2001, 0x1c50, 0x6850, 0xbf00, 0x4770]),
    ];
    for (expected, words) in cases {
        for &word in words {
            assert_eq!(t16(word), expected, "{word:04x}");
        }
    }
    let cases = [
        // mov.w r1, #1; movw r1, #1; ldr.w r1, [r4, #4]; ldrd r0, r1, [r4]
        (
            Use::Write,
            &[0xf04f_0101, 0xf240_0101, 0xf8d4_1004, 0xe9d4_0100][..],
        ),
        // add.w r1, r2, r3
        (Use::Write, &[0xeb02_0103]),
        // movt r1, #1; strd r0, r1, [r4]; add.w r2, r1, r3; str.w r1, [r4, #4]
        (
            Use::Read,
            &[0xf2c0_0101, 0xe9c4_0100, 0xeb01_0203, 0xf8c4_1004],
        ),
        // umull r2, r3, r0, r1
        (Use::Read, &[0xfba0_2301]),
        // mov.w r0, #1; add.w r2, r3, #1
        (Use::None, &[0xf04f_0001, 0xf103_0201]),
    ];
    for (expected, words) in cases {
        for &word in words {
            assert_eq!(t32(word), expected, "{word:08x}");
        }
    }
}
