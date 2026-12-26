//! The A32 extra loads and stores (Arm ARM A5.2.8 and A5.2.9: `LDRD`,
//! `LDRH`, `LDRSB`, `LDRSH`, `STRD`, `STRH` and the unprivileged forms)
//! that the instruction decoder refuses although they are valid.
//!
//! The decoder tests bits 11 to 8 the wrong way round. A register form has
//! zeros there, and the decoder refuses exactly those words; an immediate
//! form has the high half of its offset there, and `LDRSB` and `LDRSH`
//! with an offset below 16 are refused too. It also refuses every `LDRD`
//! relative to the PC.
//!
//! [`decode`] reads those words. It answers only for words the decoder
//! refuses, and leaves refused every word the Arm ARM makes UNPREDICTABLE:
//! register forms with a bit of 11 to 8 set or with the PC as the index, a
//! transfer of the PC, an odd first register of a pair, write-back to the
//! PC or to a transferred register, a pair load whose index is one of its
//! registers, and an unprivileged pair.

use yaxpeax_arch::{Decoder, U8Reader};
use yaxpeax_arm::armv7::{InstDecoder, Instruction, Operand, Reg};

const PC: u32 = 15;

/// A bit of the field the decoder wants to be nonzero.
const REFUSED_WHEN_ZERO: u32 = 1 << 8;

fn decode_word(word: u32) -> Option<Instruction> {
    InstDecoder::default()
        .with_thumb_mode(false)
        .decode(&mut U8Reader::new(&word.to_le_bytes()))
        .ok()
}

/// The instruction `word` encodes, where it is a valid extra load or store
/// the instruction decoder refuses.
pub(super) fn decode(word: u32) -> Option<Instruction> {
    let selector = (word >> 5) & 3;
    if word >> 28 == 15 || word & 0x0e00_0090 != 0x0000_0090 || selector == 0 {
        return None;
    }
    let bit = |at: u32| word >> at & 1 != 0;
    let (pre, immediate, write, load) = (bit(24), bit(22), bit(21), bit(20));
    let writeback = !pre || write;
    let unprivileged = !pre && write;
    let dual = !load && selector != 1;
    let pair_load = dual && selector == 2;
    let (base, first, index) = (word >> 16 & 15, word >> 12 & 15, word & 15);
    let transfers = |register: u32| register == first || (dual && register == first + 1);
    if first == PC
        || (dual && (first % 2 == 1 || first + 1 == PC || unprivileged))
        || (writeback && (base == PC || transfers(base)))
        || (!immediate && (word >> 8 & 15 != 0 || index == PC || (pair_load && transfers(index))))
        || decode_word(word).is_some()
    {
        return None;
    }
    // The same instruction with the refused field nonzero and, for a pair
    // load relative to the PC, another base.
    let literal_pair = pair_load && immediate && base == PC;
    let mut accepted = word | REFUSED_WHEN_ZERO;
    if literal_pair {
        accepted &= !(PC << 16);
    }
    let mut instruction = decode_word(accepted)?;
    if immediate {
        let offset = (word >> 4 & 0xf0 | index) as u16;
        let base = Reg::from_u8(base as u8);
        for operand in &mut instruction.operands {
            match operand {
                Operand::RegDerefPreindexOffset(register, value, _, _)
                | Operand::RegDerefPostindexOffset(register, value, _, _) => {
                    *register = base;
                    *value = offset;
                }
                _ => {}
            }
        }
    }
    Some(instruction)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_words_the_decoder_refuses_are_read() {
        for (word, expected) in [
            (0xe1d4_50fc, "ldrsh r5, [r4, 0xc]"),
            (0xe1d0_00d0, "ldrsb r0, [r0]"),
            (0xe190_00d1, "ldrsb r0, [r0, r1]"),
            (0xe190_00f1, "ldrsh r0, [r0, r1]"),
            (0xe180_20d1, "ldrd r2, r3, [r0, r1]"),
            (0xe180_20f1, "strd r2, r3, [r0, r1]"),
            (0xe1cf_20d8, "ldrd r2, r3, [pc, 0x8]"),
            (0x11d0_00d1, "ldrsbne r0, [r0, 0x1]"),
        ] {
            assert!(decode_word(word).is_none(), "{word:08x} is read already");
            assert_eq!(decode(word).expect("valid").to_string(), expected);
        }
    }

    /// Write what the two decoders read of each word of a file (one hex word
    /// a line first) for a comparison with objdump.
    #[test]
    #[ignore = "set ZWORD_EXTRA_WORDS to an objdump listing"]
    fn list_words() {
        let path = std::env::var("ZWORD_EXTRA_WORDS").unwrap();
        let mut out = String::new();
        for line in std::fs::read_to_string(&path).unwrap().lines() {
            let word = u32::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap();
            let show = |read: Option<Instruction>| read.map_or("-".into(), |read| read.to_string());
            out += &format!(
                "{line}\t{}\t{}\n",
                show(decode_word(word)),
                show(decode(word))
            );
        }
        std::fs::write(path + ".read", out).unwrap();
    }

    #[test]
    fn unpredictable_and_other_words_stay_refused() {
        for word in [
            0xe1d0_f0d0, // ldrsb pc, [r0]
            0xe1f0_00d1, // ldrsb r0, [r0, #1]!
            0xe0d0_00f2, // ldrsh r0, [r0], #2
            0xe1ff_00d1, // ldrsb r0, [pc, #1]!
            0xe190_00df, // ldrsb r0, [r0, pc]
            0xe190_01d1, // ldrsb r0, [r0, r1], bit 8 set
            0xe180_30d1, // ldrd r3, r4, [r0, r1]
            0xe180_e0d1, // ldrd lr, pc, [r0, r1]
            0xe180_20d2, // ldrd r2, r3, [r0, r2]
            0xe180_20d3, // ldrd r2, r3, [r0, r3]
            0xe020_20d1, // an unprivileged pair load
            0xe1ef_20d8, // ldrd r2, r3, [pc, #8]!
            0xf1d0_00d0, // no condition field 15 here
            0xe000_0291, // mul r0, r1, r2
            0xe190_0f9f, // ldrex r0, [r0]
            0xe1d0_00b0, // ldrh r0, [r0]: the decoder reads it
        ] {
            assert!(decode(word).is_none(), "{word:08x}");
        }
    }
}
