//! Instructions of the Espresso (Wii U), a PowerPC 750CL-family core, that
//! `decode.rs` reads as something else: the paired-single unit takes opcode
//! 4 and the quantized loads and stores opcodes 56, 57, 60 and 61, where the
//! Power ISA has VMX, VSX and quadword instructions. The core is 32-bit and
//! has no prefixed, VSX or doubleword instructions.
//!
//! Encodings are those of IBM's PowerPC 750CL user's manual, chapter 12.
//! None of these instructions is lifted: each stays an explicit effect that
//! names it.

use super::decode::{Flow, Insn, Op};

/// Whether this primary opcode is not the Power ISA's on this core.
pub(crate) fn owns(word: u32) -> bool {
    matches!(word >> 26, 1 | 4 | 6 | 30 | 56..=58 | 60..=62)
}

fn build(word: u32, mnemonic: &'static str, rc: bool, operands: &[Op]) -> Insn {
    let mut ops = [Op::Imm(0); 6];
    ops[..operands.len()].copy_from_slice(operands);
    Insn {
        word,
        len: 4,
        mnemonic,
        oe: false,
        rc,
        ops,
        count: operands.len() as u8,
        flow: Flow::Next,
        target: None,
    }
}

pub(crate) fn decode(word: u32) -> Option<Insn> {
    let field = |shift: u32| ((word >> shift) & 31) as u8;
    let (d, a, b, c) = (field(21), field(16), field(11), field(6));
    let (fd, fa, fb, fc) = (Op::F(d), Op::F(a), Op::F(b), Op::F(c));
    let base = if a == 0 { Op::Imm(0) } else { Op::R(a) };
    let rc = word & 1 != 0;
    match word >> 26 {
        op @ (56 | 57 | 60 | 61) => {
            // frD, d(rA), W, I with a signed 12-bit displacement.
            let name = match op {
                56 => "psq_l",
                57 if a != 0 => "psq_lu",
                60 => "psq_st",
                61 if a != 0 => "psq_stu",
                _ => return None,
            };
            let displacement = i64::from(((word & 0xfff) << 20) as i32 >> 20);
            let w = i64::from(word >> 15 & 1);
            let i = i64::from(word >> 12 & 7);
            let ops = [fd, Op::Mem(displacement, a), Op::Imm(w), Op::Imm(i)];
            Some(build(word, name, false, &ops))
        }
        4 => {
            // Quantized indexed forms: W is bit 21, I bits 22 to 24.
            let indexed = match word >> 1 & 0x3f {
                6 => Some("psq_lx"),
                7 => Some("psq_stx"),
                38 if a != 0 => Some("psq_lux"),
                39 if a != 0 => Some("psq_stux"),
                _ => None,
            };
            if let Some(name) = indexed.filter(|_| !rc) {
                let w = i64::from(word >> 10 & 1);
                let i = i64::from(word >> 7 & 7);
                let ops = [fd, base, Op::R(b), Op::Imm(w), Op::Imm(i)];
                return Some(build(word, name, false, &ops));
            }
            let two = |name| (b == 0).then(|| build(word, name, rc, &[fd, fa, fc]));
            let four = |name| Some(build(word, name, rc, &[fd, fa, fc, fb]));
            let sum = |name| (c == 0).then(|| build(word, name, rc, &[fd, fa, fb]));
            let one = |name| (a == 0 && c == 0).then(|| build(word, name, rc, &[fd, fb]));
            match word >> 1 & 0x1f {
                10 => return four("ps_sum0"),
                11 => return four("ps_sum1"),
                12 => return two("ps_muls0"),
                13 => return two("ps_muls1"),
                14 => return four("ps_madds0"),
                15 => return four("ps_madds1"),
                18 => return sum("ps_div"),
                20 => return sum("ps_sub"),
                21 => return sum("ps_add"),
                23 => return four("ps_sel"),
                24 => return one("ps_res"),
                25 => return two("ps_mul"),
                26 => return one("ps_rsqrte"),
                28 => return four("ps_msub"),
                29 => return four("ps_madd"),
                30 => return four("ps_nmsub"),
                31 => return four("ps_nmadd"),
                _ => {}
            }
            let compare = |name| {
                let ops = [Op::Cr(d >> 2), fa, fb];
                (d & 3 == 0 && !rc).then(|| build(word, name, false, &ops))
            };
            let unary = |name| (a == 0).then(|| build(word, name, rc, &[fd, fb]));
            let merge = |name| Some(build(word, name, rc, &[fd, fa, fb]));
            match word >> 1 & 0x3ff {
                0 => compare("ps_cmpu0"),
                32 => compare("ps_cmpo0"),
                64 => compare("ps_cmpu1"),
                96 => compare("ps_cmpo1"),
                40 => unary("ps_neg"),
                72 => unary("ps_mr"),
                136 => unary("ps_nabs"),
                264 => unary("ps_abs"),
                528 => merge("ps_merge00"),
                560 => merge("ps_merge01"),
                592 => merge("ps_merge10"),
                624 => merge("ps_merge11"),
                1014 if d == 0 && !rc => Some(build(word, "dcbz_l", false, &[base, Op::R(b)])),
                _ => None,
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::power::{Variant, decode_words};

    /// The text of GNU objdump 2.42, `-M 750cl`, for the same words.
    #[test]
    fn decodes_paired_singles_as_objdump_does() {
        for (word, text) in OBJDUMP {
            let decoded = decode_words(Variant::Espresso, *word, None, 0x0200_0000)
                .map(|instruction| instruction.to_string());
            assert_eq!(decoded.as_deref(), Some(*text), "{word:#010x}");
        }
    }

    #[test]
    fn leaves_other_powerpc_words_and_variants_alone() {
        // ps_add f1,f2,f3 is a VMX word for `ppc`; addi is the same for both.
        let vector = decode_words(Variant::Ppc32, 0x1022_182a, None, 0);
        assert_ne!(vector.map(|i| i.mnemonic), Some("ps_add"));
        for variant in [Variant::Ppc32, Variant::Espresso] {
            let addi = decode_words(variant, 0x3884_ffff, None, 0).unwrap();
            assert_eq!(addi.to_string(), "addi r4, r4, -1");
        }
        // ld and prefixed words are not instructions of a 32-bit core.
        for word in [0xe884_0000, 0x0600_0000, 0x7884_0000] {
            assert!(decode_words(Variant::Espresso, word, Some(0x3800_0000), 0).is_none());
        }
    }

    const OBJDUMP: &[(u32, &str)] = &[
        (0x1022_1914, "ps_sum0 f1, f2, f4, f3"),
        (0x1022_1916, "ps_sum1 f1, f2, f4, f3"),
        (0x1022_191c, "ps_madds0 f1, f2, f4, f3"),
        (0x1022_191e, "ps_madds1 f1, f2, f4, f3"),
        (0x1022_192e, "ps_sel f1, f2, f4, f3"),
        (0x1022_1938, "ps_msub f1, f2, f4, f3"),
        (0x1022_193a, "ps_madd f1, f2, f4, f3"),
        (0x1022_193c, "ps_nmsub f1, f2, f4, f3"),
        (0x1022_193e, "ps_nmadd f1, f2, f4, f3"),
        (0x1022_0118, "ps_muls0 f1, f2, f4"),
        (0x1022_011a, "ps_muls1 f1, f2, f4"),
        (0x1022_0132, "ps_mul f1, f2, f4"),
        (0x1022_1824, "ps_div f1, f2, f3"),
        (0x1022_1828, "ps_sub f1, f2, f3"),
        (0x1022_182a, "ps_add f1, f2, f3"),
        (0x1020_1830, "ps_res f1, f3"),
        (0x1020_1834, "ps_rsqrte f1, f3"),
        (0x1022_182b, "ps_add. f1, f2, f3"),
        (0x1082_1800, "ps_cmpu0 cr1, f2, f3"),
        (0x1082_1840, "ps_cmpo0 cr1, f2, f3"),
        (0x1082_1880, "ps_cmpu1 cr1, f2, f3"),
        (0x1082_18c0, "ps_cmpo1 cr1, f2, f3"),
        (0x1020_1850, "ps_neg f1, f3"),
        (0x1020_1890, "ps_mr f1, f3"),
        (0x1020_1910, "ps_nabs f1, f3"),
        (0x1020_1a10, "ps_abs f1, f3"),
        (0x1022_1c20, "ps_merge00 f1, f2, f3"),
        (0x1022_1c60, "ps_merge01 f1, f2, f3"),
        (0x1022_1ca0, "ps_merge10 f1, f2, f3"),
        (0x1022_1ce0, "ps_merge11 f1, f2, f3"),
        (0x1004_2fec, "dcbz_l r4, r5"),
        (0x1024_2d8c, "psq_lx f1, r4, r5, 1, 3"),
        (0x1024_2d8e, "psq_stx f1, r4, r5, 1, 3"),
        (0x1024_2dcc, "psq_lux f1, r4, r5, 1, 3"),
        (0x1024_2dce, "psq_stux f1, r4, r5, 1, 3"),
        (0xe024_dff8, "psq_l f1, -8(r4), 1, 5"),
        (0xe3e1_0008, "psq_l f31, 8(r1), 0, 0"),
        (0xe424_dff8, "psq_lu f1, -8(r4), 1, 5"),
        (0xe7e1_0008, "psq_lu f31, 8(r1), 0, 0"),
        (0xf024_dff8, "psq_st f1, -8(r4), 1, 5"),
        (0xf3e1_0008, "psq_st f31, 8(r1), 0, 0"),
        (0xf424_dff8, "psq_stu f1, -8(r4), 1, 5"),
        (0xf7e1_0008, "psq_stu f31, 8(r1), 0, 0"),
    ];
}
