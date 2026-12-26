//! The printed immediates of the instruction decoder, corrected.

use super::*;

fn text(mode: ArmMode, bytes: &[u8], corrected: bool) -> String {
    decode_with_extra_loads(mode, bytes, 0x1000, DecodeProfile::Hints, corrected).text()
}

/// Write how each instruction of `<prefix>.t32`, `<prefix>.t16` and
/// `<prefix>.a32` (raw little-endian code) is printed before and after the
/// corrections, for a comparison with objdump.
#[test]
#[ignore = "set ZWORD_ARM_CODE to the prefix of the code files"]
fn list_texts() {
    use std::fmt::Write as _;

    let prefix = std::env::var("ZWORD_ARM_CODE").unwrap();
    let profile = match std::env::var("ZWORD_ARM_PROFILE").as_deref() {
        Ok("parallel") => DecodeProfile::Parallel,
        _ => DecodeProfile::Hints,
    };
    for (extension, mode, width) in [
        ("t32", ArmMode::Thumb, 4),
        ("t16", ArmMode::Thumb, 2),
        ("a32", ArmMode::Arm, 4),
    ] {
        let mut out = String::new();
        for code in std::fs::read(format!("{prefix}.{extension}"))
            .unwrap()
            .chunks_exact(width)
        {
            let decoded = decode_with_extra_loads(mode, code, 0x1000, profile, true);
            writeln!(
                out,
                "{}\t{}\t{:?}",
                text(mode, code, false),
                decoded.text(),
                decoded.flow()
            )
            .unwrap();
        }
        std::fs::write(format!("{prefix}.{extension}.texts"), out).unwrap();
    }
}

fn t32(word: u32, corrected: bool) -> String {
    let bytes = [(word >> 16) as u16, word as u16].map(u16::to_le_bytes);
    text(ArmMode::Thumb, bytes.as_flattened(), corrected)
}

#[test]
fn t32_operands_are_those_of_the_bytes() {
    // The word, what graphs saved before 0.2.5 state, and what it is.
    for (word, before, expected) in [
        (0xf241_0000, "mov r0, 0x10000", "mov r0, 0x1000"),
        (0xf241_2134, "mov r1, 0x10234", "mov r1, 0x1234"),
        (0xf6cf_71ff, "movt r1, 0xf0fff", "movt r1, 0xffff"),
        (0xf640_0300, "mov r3, 0x800", "mov r3, 0x800"),
        (0xf301_0207, "ssat r2, 0x7, r1", "ssat r2, 0x8, r1"),
        (0xf381_0207, "usat r2, 0x7, r1", "usat r2, 0x7, r1"),
        (0xf361_1207, "bfi r2, r1, 0x4, 0x7", "bfi r2, r1, 0x4, 0x4"),
        (0xf36f_1217, "bfc r2, pc, 0x4, 0x7", "bfc r2, 0x4, 0x14"),
        (
            0xf3c1_1207,
            "ubfx r2, r1, 0x4, 0x8",
            "ubfx r2, r1, 0x4, 0x8",
        ),
        (0xf601_0201, "add.w r2, r1, 0x801", "add.w r2, r1, 0x801"),
        (
            0xf8c3_ae9c,
            "strt.w r10, [r3, 0x9c]",
            "str.w r10, [r3, 0xe9c]",
        ),
        (
            0xf8c3_0e9c,
            "strt.w r0, [r3, 0x9c]",
            "str.w r0, [r3, 0xe9c]",
        ),
        (
            0xf887_e037,
            "strb.w lr, [r7, r7, lsl 3]",
            "strb.w lr, [r7, 0x37]",
        ),
        (0xf8a7_0004, "strh.w r0, [r7, r4]", "strh.w r0, [r7, 0x4]"),
        (
            0xf847_0d04,
            "str.w r0, [r7, -0x4]!",
            "str.w r0, [r7, -0x4]!",
        ),
        (0xf847_0b04, "str.w r0, [r7], 0x4", "str.w r0, [r7], 0x4"),
        (
            0xf847_0024,
            "str.w r0, [r7, r4, lsl 2]",
            "str.w r0, [r7, r4, lsl 2]",
        ),
        (0xf847_0e04, "strt.w r0, [r7, 0x4]", "strt.w r0, [r7, 0x4]"),
        (0xfa5f_f38a, "uxtb.w r3, r10, 0x4", "uxtb.w r3, r10"),
        (0xfa5f_f3b1, "uxtb.w r3, r1, 0x0", "uxtb.w r3, r1, ror 24"),
        (
            0xfa42_f3a1,
            "sxtah.w r3, r2, r1, 0x0",
            "sxtab.w r3, r2, r1, ror 16",
        ),
        (
            0xeac2_4323,
            "pkhbt.w r3, r2, r3, asr 16",
            "pkhtb.w r3, r2, r3, asr 16",
        ),
        (0xf7e1_8234, "hvc.w 0x234", "hvc.w 0x1234"),
        (
            0xea42_0311,
            "orr.w r3, r2, r1, lsr 0",
            "orr.w r3, r2, r1, lsr 32",
        ),
        (
            0xea42_0321,
            "orr.w r3, r2, r1, asr 0",
            "orr.w r3, r2, r1, asr 32",
        ),
        (
            0xea42_0331,
            "orr.w r3, r2, r1, ror 0",
            "orr.w r3, r2, r1, rrx",
        ),
        (
            0xea42_0351,
            "orr.w r3, r2, r1, lsr 1",
            "orr.w r3, r2, r1, lsr 1",
        ),
        // The thread pointer.
        (
            0xee1d_3f70,
            "ldc p15, c3, [sp], {0x70}",
            "mrc p15, #0, r3, c13, c0, #3",
        ),
        (
            0xed93_5e02,
            "ldc p14, c5, [r3, 0x8]",
            "ldc p14, c5, [r3, 0x8]",
        ),
    ] {
        assert_eq!(t32(word, false), before, "{word:08x}");
        assert_eq!(t32(word, true), expected, "{word:08x}");
    }
}

#[test]
fn a32_operands_are_those_of_the_bytes() {
    for (word, before, expected) in [
        (
            0xe328_f4cc_u32,
            "msr apsr_nzcvq, 0x4cc",
            "msr apsr_nzcvq, 0xcc000000",
        ),
        (
            0xe182_3021,
            "orr r3, r2, r1, lsr 0",
            "orr r3, r2, r1, lsr 32",
        ),
        (
            0xe7d6_802e,
            "ldrb r8, [r6, lr, lsr 0]",
            "ldrb r8, [r6, lr, lsr 32]",
        ),
        (0xe301_1234, "mov r1, 0x1234", "mov r1, 0x1234"),
        (0xe348_1100, "movt r1, 0x8100", "movt r1, 0x8100"),
    ] {
        let bytes = word.to_le_bytes();
        assert_eq!(text(ArmMode::Arm, &bytes, false), before, "{word:08x}");
        assert_eq!(text(ArmMode::Arm, &bytes, true), expected, "{word:08x}");
    }
}

/// Every immediate `MOVW` and `MOVT` can hold is stated as it is.
#[test]
fn every_t32_wide_move_states_its_immediate() {
    for value in 0..=0xffff_u32 {
        let word =
            (value >> 12) << 16 | (value & 0x800) << 15 | (value & 0x700) << 4 | value & 0xff;
        assert_eq!(
            t32(0xf240_0300 | word, true),
            format!("mov r3, 0x{value:x}")
        );
        assert_eq!(
            t32(0xf2c0_0300 | word, true),
            format!("movt r3, 0x{value:x}")
        );
    }
}

/// The corrections change no length and no flow.
#[test]
fn corrections_keep_the_flow() {
    for first in 0xe800..=0xffff_u32 {
        for second in [0x0000_u32, 0x0f00, 0x1234, 0x5e04, 0x8d2f, 0xf38a, 0xfbd1] {
            let halves = [first as u16, second as u16].map(u16::to_le_bytes);
            let [before, after] = [false, true].map(|corrected| {
                let decoded = decode_with_extra_loads(
                    ArmMode::Thumb,
                    halves.as_flattened(),
                    0x1000,
                    DecodeProfile::Hints,
                    corrected,
                );
                (decoded.len(), decoded.flow())
            });
            assert_eq!(before, after, "{first:04x} {second:04x}");
        }
    }
}

/// The A32 and T32 forms whose operands or name were another instruction's,
/// each as GNU objdump reads the word (`mov r0, r1, rrx` is its `rrx r0,
/// r1`). The first column is what graphs saved before 0.2.5 state.
#[test]
fn shifts_and_comparisons_have_their_own_operands() {
    for (word, before, expected) in [
        (0xe1a0_0061_u32, "mov r0, r0, r1, ror 0", "mov r0, r1, rrx"),
        (0xe1a0_0021, "mov r0, r0, r1, lsr 0", "mov r0, r1, lsr 32"),
        (0xe1a0_0041, "mov r0, r0, r1, asr 0", "mov r0, r1, asr 32"),
        (0xe1a0_0181, "mov r0, r0, r1, lsl 3", "mov r0, r1, lsl 3"),
        (0xe1b0_00e1, "movs r0, r0, r1, ror 1", "movs r0, r1, ror 1"),
        (
            0x11a0_00a1,
            "movne r0, r0, r1, lsr 1",
            "movne r0, r1, lsr 1",
        ),
        (0xe1a0_0001, "mov r0, r1", "mov r0, r1"),
        (0xe1a0_0211, "lsl r0, r1, r2", "lsl r0, r1, r2"),
        (0xe1a0_0271, "ror r0, r1, r2", "ror r0, r1, r2"),
        (0xe1e0_0101, "mvn r0, r0, r1, lsl 2", "mvn r0, r1, lsl 2"),
        (0xe1e0_0001, "mvn r0, r1", "mvn r0, r1"),
        (0xe151_0002, "cmps r0, r1, r2", "cmp r1, r2"),
        (0xe151_0082, "cmps r0, r1, r2, lsl 1", "cmp r1, r2, lsl 1"),
        (0xe151_0412, "cmps r0, r1, r2, lsl r4", "cmp r1, r2, lsl r4"),
        (0xe111_0002, "tsts r0, r1, r2", "tst r1, r2"),
        (0xe131_0062, "teqs r0, r1, r2, ror 0", "teq r1, r2, rrx"),
        (0x0171_0002, "cmnseq r0, r1, r2", "cmneq r1, r2"),
        (0xe351_0002, "cmps r0, r1, 0x2", "cmp r1, 0x2"),
        (0x1311_0001, "tstsne r0, r1, 0x1", "tstne r1, 0x1"),
        (0xe3a0_0001, "mov r0, 0x1", "mov r0, 0x1"),
        (0xe3e0_0000, "mvn r0, r0, 0x0", "mvn r0, 0x0"),
        (0xe181_3002, "orr r3, r1, r2", "orr r3, r1, r2"),
        (0xe12f_ff1e, "bx lr", "bx lr"),
        (0xe6ef_0071, "uxtb r0, r1", "uxtb r0, r1"),
        (0xe6ff_0071, "uxth r0, r1", "uxth r0, r1"),
        (0xe6af_0071, "sxtb r0, r1", "sxtb r0, r1"),
        (0xe6ef_0471, "uxtb r0, r1, ror #8", "uxtb r0, r1, ror #8"),
        (0xe6e2_0071, "uxtab 0xe6e20071", "uxtab r0, r2, r1"),
        (
            0x16b2_3c71,
            "sxtahne 0x16b23c71",
            "sxtahne r3, r2, r1, ror #24",
        ),
    ] {
        let bytes = word.to_le_bytes();
        assert_eq!(text(ArmMode::Arm, &bytes, false), before, "{word:08x}");
        assert_eq!(text(ArmMode::Arm, &bytes, true), expected, "{word:08x}");
    }
    for (word, before, expected) in [
        (0xfa01_f302, "lsl.w r3, r1, r2", "lsl.w r3, r1, r2"),
        (0xfa21_f302, "lsl.w r3, r1, r2", "lsr.w r3, r1, r2"),
        (0xfa51_f302, "lsl.w r3, r1, r2", "asrs.w r3, r1, r2"),
        (0xfa61_f302, "lsl.w r3, r1, r2", "ror.w r3, r1, r2"),
        (0xea4f_0311, "lsr.w r3, r1, 0x0", "lsr.w r3, r1, 0x20"),
        (0xea5f_0321, "asrs.w r3, r1, 0x0", "asrs.w r3, r1, 0x20"),
        (0xea4f_0361, "asr.w r3, r1, 0x1", "asr.w r3, r1, 0x1"),
        (0xea4f_0371, "asr r3, r1, 0x1", "ror.w r3, r1, 0x1"),
        (0xea4f_0331, "rrx r3, r1", "rrx r3, r1"),
    ] {
        assert_eq!(t32(word, false), before, "{word:08x}");
        assert_eq!(t32(word, true), expected, "{word:08x}");
    }
}

/// An extend without a rotation shows none, whichever part of the decoder
/// reads it: [`texts::shift_amounts`] runs on every A32 word, and an `ror 0`
/// there is `rrx` for a shifted register only.
#[test]
fn an_extend_without_a_rotation_is_no_rrx() {
    for profile in [
        DecodeProfile::Legacy,
        DecodeProfile::Parallel,
        DecodeProfile::System,
        DecodeProfile::Frames,
        DecodeProfile::Hints,
    ] {
        for kind in [0_u32, 2, 3, 4, 6, 7] {
            for base in [2_u32, 15] {
                for rotation in 0..4_u32 {
                    let word = 0xe680_3071 | kind << 20 | base << 16 | rotation << 10;
                    let text = decode_with_extra_loads(
                        ArmMode::Arm,
                        &word.to_le_bytes(),
                        0x1000,
                        profile,
                        true,
                    )
                    .text();
                    assert!(!text.contains("rrx"), "{word:08x} {text}");
                    assert!(rotation != 0 || !text.contains("ror"), "{word:08x} {text}");
                    assert!(
                        rotation == 0
                            || !text.contains("xt")
                            || text.contains(&(8 * rotation).to_string()),
                        "{word:08x} {text}"
                    );
                }
            }
        }
    }
}

/// The corrections change no length and no flow of an A32 word.
#[test]
fn a32_corrections_keep_the_flow() {
    for form in 0..0x1000_u32 {
        for fields in [0xe001_2003_u32, 0xe00f_1f02, 0x1000_f00e] {
            let word = (form >> 4) << 20 | (form & 15) << 4 | fields;
            let decoded = |corrected| {
                // The extra loads are read with the corrections only.
                decode_with_extra_loads(
                    ArmMode::Arm,
                    &word.to_le_bytes(),
                    0x1000,
                    DecodeProfile::Hints,
                    corrected,
                )
            };
            let (before, after) = (decoded(false), decoded(true));
            if before.flow().is_some() {
                assert_eq!(
                    (before.len(), before.flow()),
                    (after.len(), after.flow()),
                    "{word:08x}"
                );
            }
        }
    }
}
