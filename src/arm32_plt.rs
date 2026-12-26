//! Import stubs (PLT entries) of ARM32 ELF images.
//!
//! A linker gives a call of an imported function a stub that loads the PC
//! from a slot of the global offset table. The forms read here are those of
//! GNU ld and gold (three A32 instructions, or four with `--long-plt`),
//! LLD (the same three, or a literal where the table is far away) and the
//! Thumb-2 stub of a core without A32 code. An A32 stub that Thumb code
//! jumps to has a Thumb entry before it, `bx pc` and a halfword that never
//! runs. The stub says which slot it jumps through; only the slot's
//! relocation says whose it is (`Image::loader_slots`).

/// Bytes [`stub_slot`] reads at most: a Thumb entry and four words.
pub(crate) const MAX_STUB_BYTES: usize = 20;

/// The slot the stub at `address` jumps through, `bytes` being the code
/// there. Every word of a known form must match.
pub(crate) fn stub_slot(address: u64, bytes: &[u8]) -> Option<u64> {
    let address = u32::try_from(address).ok()?;
    if !address.is_multiple_of(4) {
        return None;
    }
    // bx pc, then `nop` or `b .-2`.
    if matches!(word(bytes, 0)?, 0x46c0_4778 | 0xe7fd_4778) {
        return a32_slot(address.checked_add(4)?, &bytes[4..]);
    }
    a32_slot(address, bytes).or_else(|| thumb2_slot(address, bytes))
}

fn word(bytes: &[u8], index: usize) -> Option<u32> {
    let raw = bytes.get(index * 4..index * 4 + 4)?;
    Some(u32::from_le_bytes(raw.try_into().ok()?))
}

fn a32_slot(address: u32, bytes: &[u8]) -> Option<u64> {
    let pc = address.wrapping_add(8);
    let (first, second, third) = (word(bytes, 0)?, word(bytes, 1)?, word(bytes, 2)?);
    // ldr ip, [pc, #4]; add ip, ip, pc; ldr pc, [ip]; .word
    if (first, second, third) == (0xe59f_c004, 0xe08c_c00f, 0xe59c_f000) {
        let literal = word(bytes, 3)?;
        return Some(u64::from(pc.wrapping_add(4).wrapping_add(literal)));
    }
    let immediate = |instruction: u32, opcode: u32| {
        (instruction & !0xff == opcode).then_some(instruction & 0xff)
    };
    // ldr pc, [ip, #offset]!
    let load =
        |instruction: u32| (instruction & !0xfff == 0xe5bc_f000).then_some(instruction & 0xfff);
    // add ip, pc, #high << 20; add ip, ip, #middle << 12
    if let Some(high) = immediate(first, 0xe28f_c600) {
        let middle = immediate(second, 0xe28c_ca00)?;
        let slot = pc
            .wrapping_add(high << 20)
            .wrapping_add(middle << 12)
            .wrapping_add(load(third)?);
        return Some(u64::from(slot));
    }
    // The same with the top four bits before them (`--long-plt`).
    let top = immediate(first, 0xe28f_c200).filter(|top| *top < 16)?;
    let slot = pc
        .wrapping_add(top << 28)
        .wrapping_add(immediate(second, 0xe28c_c600)? << 20)
        .wrapping_add(immediate(third, 0xe28c_ca00)? << 12)
        .wrapping_add(load(word(bytes, 3)?)?);
    Some(u64::from(slot))
}

/// movw ip, #low; movt ip, #high; add ip, pc; ldr.w pc, [ip]
fn thumb2_slot(address: u32, bytes: &[u8]) -> Option<u64> {
    let half = |index: usize| {
        let raw = bytes.get(index * 2..index * 2 + 2)?;
        Some(u32::from(u16::from_le_bytes(raw.try_into().ok()?)))
    };
    let immediate = |index: usize, opcode: u32| {
        let (first, second) = (half(index)?, half(index + 1)?);
        (first & 0xfbf0 == opcode && second & 0x8f00 == 0x0c00).then_some(
            (first & 0xf) << 12 | (first >> 10 & 1) << 11 | (second >> 12 & 7) << 8 | second & 0xff,
        )
    };
    let offset = immediate(0, 0xf240)? | immediate(2, 0xf2c0)? << 16;
    ((half(4)?, half(5)?, half(6)?) == (0x44fc, 0xf8dc, 0xf000))
        .then(|| u64::from(address.wrapping_add(12).wrapping_add(offset)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    /// The bytes GNU ld and LLD wrote, with the slots `readelf -r` lists.
    #[test]
    fn linker_stubs_name_their_slots() {
        for (address, code, slot) in [
            (0x384, &[0xe28f_c600, 0xe28c_ca01, 0xe5bc_fc8c][..], 0x2018),
            // A Thumb entry with `b .-2`, and one with `nop`.
            (
                0x490,
                &[0xe7fd_4778, 0xe28f_c600, 0xe28c_ca01, 0xe5bc_fb3c],
                0x1fd8,
            ),
            (
                0x490,
                &[0x46c0_4778, 0xe28f_c600, 0xe28c_ca01, 0xe5bc_fb3c],
                0x1fd8,
            ),
            // ld --long-plt
            (
                0x46c,
                &[0xe28f_c200, 0xe28c_c600, 0xe28c_ca01, 0xe5bc_fb58],
                0x1fcc,
            ),
            // LLD, near and far
            (0x10300, &[0xe28f_c600, 0xe28c_ca20, 0xe5bc_f09c], 0x3_03a4),
            (
                0x10080,
                &[0xe59f_c004, 0xe08c_c00f, 0xe59c_f000, 0x08fe_ff80],
                0x900_000c,
            ),
            // ld for Armv7-M
            (
                0x204,
                &[0x5cfc_f641, 0x0c00_f2c0, 0xf8dc_44fc, 0xe7fc_f000],
                0x200c,
            ),
        ] {
            let bytes = words(code);
            assert_eq!(stub_slot(address, &bytes), Some(slot), "{address:#x}");
            assert_eq!(stub_slot(address + 2, &bytes), None);
            assert_eq!(stub_slot(1 << 32, &bytes), None);
            let used = if address == 0x204 { 14 } else { bytes.len() };
            for length in 0..used {
                assert_eq!(stub_slot(address, &bytes[..length]), None, "{length}");
            }
        }
    }

    #[test]
    fn a_changed_stub_names_no_slot() {
        // Another register, condition, writeback, direction or operation.
        for code in [
            [0xe28f_c600, 0xe28c_ca01, 0xe5bd_fc8c],
            [0xe28f_c600, 0xe28c_ca01, 0x15bc_fc8c],
            [0xe28f_c600, 0xe28c_ca01, 0xe59c_fc8c],
            [0xe28f_c600, 0xe28c_ca01, 0xe53c_fc8c],
            [0xe28f_c600, 0xe28c_ca01, 0xe5bc_ec8c],
            [0xe28f_c600, 0xe24c_ca01, 0xe5bc_fc8c],
            [0xe28e_c600, 0xe28c_ca01, 0xe5bc_fc8c],
            [0xe28f_c600, 0xe1a0_0000, 0xe5bc_fc8c],
            [0x46c0_4778, 0xe12f_ff1e, 0xe5bc_fc8c],
            [0; 3],
        ] {
            assert_eq!(stub_slot(0x384, &words(&code)), None, "{code:x?}");
        }
        // The sum wraps like the machine's.
        assert_eq!(
            stub_slot(
                0xffff_fff0,
                &words(&[0xe28f_c600, 0xe28c_ca00, 0xe5bc_f010])
            ),
            Some(8)
        );
    }
}
