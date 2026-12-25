use std::io::Cursor;

use super::*;

/// A blank-logo header like the ones homebrew tools write: valid checks, an
/// entry branch to 0xc0.
fn rom(length: usize) -> Vec<u8> {
    let mut bytes = vec![0; length];
    bytes[..4].copy_from_slice(&0xea00_002e_u32.to_le_bytes());
    bytes[0xa0..0xa8].copy_from_slice(b"TESTROM ");
    bytes[0xac..0xb0].copy_from_slice(b"ZWTE");
    bytes[0xb0..0xb2].copy_from_slice(b"ZW");
    bytes[0xb2] = FIXED_BYTE;
    bytes[0xbc] = 3;
    seal(&mut bytes);
    bytes
}

fn seal(bytes: &mut [u8]) {
    bytes[0xbd] = bytes[0xa0..0xbd]
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_sub(*byte))
        .wrapping_sub(0x19);
}

fn header(bytes: &[u8]) -> Header {
    parse_header(bytes, bytes.len() as u64).unwrap()
}

/// Logo-sized bytes whose CRC is the one of the real logo, made without it:
/// a CRC is forced by its last two bytes, whatever stands before them.
fn forge_logo(bytes: &mut [u8]) {
    bytes[0x04] = 1;
    // The bits the BIOS ignores are zero here, and the last two bytes
    // (0x9e, 0x9f) take part in full except the two ignored ones, so a
    // third byte is searched as well.
    for third in 0..=255_u8 {
        for low in (0..=255_u8).step_by(4) {
            for high in 0..=255_u8 {
                bytes[0x9d] = third;
                bytes[0x9e] = low;
                bytes[0x9f] = high;
                if logo_state(&bytes[LOGO]) == LogoState::Valid {
                    return;
                }
            }
        }
    }
    panic!("no bytes give the logo's CRC");
}

#[test]
fn a_header_is_read_at_its_offsets() {
    let mut bytes = rom(0x200);
    bytes[0xb4] = 0x80;
    seal(&mut bytes);
    let header = header(&bytes);
    assert_eq!(header.title.text, "TESTROM");
    assert_eq!(header.title.raw_hex, "54455354524f4d2000000000");
    assert_eq!(header.game_code.text, "ZWTE");
    assert_eq!(header.maker_code.text, "ZW");
    assert_eq!(header.software_version, 3);
    assert_eq!(header.device_type, 0x80);
    assert_eq!(header.entry_target, Some(0x0800_00c0));
    assert_eq!(header.logo, LogoState::Blank);
    assert!(header.fixed_byte_valid && header.complement_valid);
    assert!(!header.boots_on_hardware, "the BIOS refuses a blank logo");
    assert!(recognized(&header));
}

#[test]
fn the_boot_logo_alone_recognizes_a_rom() {
    let mut bytes = rom(0x200);
    forge_logo(&mut bytes);
    assert!(header(&bytes).boots_on_hardware);
    // Patched after the checksum was written, or a header never filled in.
    bytes[0xbd] ^= 0x55;
    bytes[0xb2] = 0;
    bytes[0xa0] = 0xff;
    let odd = header(&bytes);
    assert!(!odd.complement_valid && !odd.fixed_byte_valid && !odd.boots_on_hardware);
    assert!(recognized(&odd));
    // The bits the BIOS ignores do not count, the others do.
    bytes[0x9c] ^= 0x84;
    bytes[0x9e] ^= 0x03;
    assert!(recognized(&header(&bytes)));
    bytes[0x9c] ^= 0x01;
    assert!(!recognized(&header(&bytes)));
}

#[test]
fn without_the_logo_every_other_check_must_hold() {
    let good = rom(0x200);
    // An odd logo is as good as a blank one.
    let mut odd = good.clone();
    odd[0x10] = 9;
    assert_eq!(header(&odd).logo, LogoState::Mismatch);
    assert!(recognized(&header(&odd)));
    // (offset, value, whether the complement is written again)
    for (offset, value, reseal) in [
        (0xb2, 0x95, true),  // fixed byte
        (0xbd, 0x00, false), // complement
        (0xb3, 0x01, true),  // unit code
        (0xa3, 0x81, true),  // title
        (0xae, 0x07, true),  // game code
        (0xb1, 0x7f, true),  // maker code
        (0x03, 0xeb, false), // BL
        (0x03, 0x0a, false), // conditional
        (0x02, 0x01, false), // past the end of the file
        (0x00, 0x00, false), // into the header
        (0x02, 0xff, false), // before the file
    ] {
        let mut bytes = good.clone();
        assert_ne!(bytes[offset], value, "0x{offset:x} is no change");
        bytes[offset] = value;
        if reseal {
            seal(&mut bytes);
        }
        assert!(
            !recognized(&header(&bytes)),
            "accepted with 0x{value:x} at 0x{offset:x}"
        );
    }
}

#[test]
fn the_entry_must_be_a_whole_instruction_of_the_file() {
    let at = |word: u32, length| entry_target(word, length);
    assert_eq!(at(0xea00_002e, 0xc4), Some(0x0800_00c0));
    assert_eq!(at(0xea00_002e, 0xc3), None);
    assert_eq!(at(0xea00_002d, 0xc4), None);
    assert_eq!(at(0xea7f_ffff, MAX_ROM_BYTES), None);
    // The last word of the largest ROM.
    assert_eq!(at(0xea7f_fffd, MAX_ROM_BYTES), Some(0x09ff_fffc));
    // The most negative displacement, and the word before the file.
    assert_eq!(at(0xea80_0000, MAX_ROM_BYTES), None);
    assert_eq!(at(0xeaff_fffd, MAX_ROM_BYTES), None);
}

#[test]
fn sizes_outside_the_cartridge_window_are_refused() {
    let bytes = rom(0x200);
    assert!(parse_header(&bytes[..0xbf], 0xbf).is_none());
    assert!(parse_header(&bytes, MAX_ROM_BYTES).is_some());
    assert!(parse_header(&bytes, MAX_ROM_BYTES + 1).is_none());
    // A length the reader cannot deliver is an error, not a panic.
    assert!(read_header(&mut Cursor::new(&bytes[..0x40]), 0x200).is_err());
    assert!(
        read_header(&mut Cursor::new(&bytes[..0x40]), 0x40)
            .unwrap()
            .is_none()
    );
}

/// A small generator, so that the data is the same in every run.
fn noise(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

#[test]
fn arbitrary_data_is_not_a_rom() {
    let mut state = 0x9e37_79b9_7f4a_7c15;
    let mut block = [0_u8; HEADER_SIZE];
    for round in 0..200_000_u32 {
        for chunk in block.as_chunks_mut::<8>().0 {
            *chunk = noise(&mut state).to_le_bytes();
        }
        // The nearest misses: raw ARM code that starts with a branch over
        // printable data, with a zero unit code and the fixed byte.
        if round % 2 == 1 {
            block[..4].copy_from_slice(&0xea00_002e_u32.to_le_bytes());
            block[0xb3] = 0;
            for byte in &mut block[0xa0..0xb2] {
                *byte = 0x20 + *byte % 0x5f;
            }
        }
        if round % 4 == 3 {
            block[0xb2] = FIXED_BYTE;
        }
        let header = parse_header(&block, 0x10000).unwrap();
        // With everything else made to hold, the fixed byte and the
        // complement are left.
        assert_eq!(
            recognized(&header),
            round % 2 == 1 && header.fixed_byte_valid && header.complement_valid,
            "round {round}"
        );
    }
    for fill in [0x00, 0xff, 0xea, 0x20] {
        assert!(!recognized(&parse_header(&[fill; 0xc0], 0x10000).unwrap()));
    }
}

#[test]
fn an_image_maps_the_whole_file_once() {
    for length in [0xc0_u64, 0xc4, 0x1_0001, MAX_ROM_BYTES] {
        let info = image_info(length);
        let mut offset = 0;
        for segment in &info.segments {
            assert_eq!(segment.file_offset, offset);
            assert_eq!(segment.address, ROM_BASE + offset);
            assert_eq!(segment.file_size, segment.memory_size);
            assert!(!segment.writable);
            offset += segment.file_size;
        }
        assert_eq!(offset, length);
        // The header is data; the entry word is code.
        assert!(info.segments[0].executable && !info.segments[1].executable);
    }
}

#[test]
fn regions_are_ordered_and_say_why_they_have_no_bytes() {
    for pair in REGIONS.windows(2) {
        assert!(pair[0].start < pair[0].end && pair[0].end <= pair[1].start);
    }
    let reason = |address| unmapped_reason(address).unwrap();
    assert!(reason(0x0200_0000).contains("ewram"));
    assert!(reason(0x0300_7fff).contains("iwram"));
    assert!(reason(0x0400_0000).contains("I/O registers"));
    assert!(reason(0x0e00_0000).contains("no bytes"));
    assert!(reason(0x0801_0000).contains("past the end"));
    assert!(
        reason(0x0a00_0104).contains("read 0x8000104"),
        "{}",
        reason(0x0a00_0104)
    );
    assert!(unmapped_reason(0x0100_0000).is_none());
    assert!(unmapped_reason(u64::MAX).is_none());
}

#[test]
fn registers_are_ordered_and_do_not_overlap() {
    for pair in REGISTERS.windows(2) {
        assert!(
            pair[0].0 + u16::from(pair[0].1) <= pair[1].0,
            "{} and {}",
            pair[0].2,
            pair[1].2
        );
    }
    let mut names = std::collections::BTreeSet::new();
    for (address, size, name) in data_names() {
        assert!(
            matches!(size, 1 | 2 | 4) && address.is_multiple_of(size),
            "{name}"
        );
        assert!(
            region_at(address).is_some() || address >= 0x03ff_0000,
            "{name}"
        );
        assert!(names.insert(name.clone()), "{name} twice");
    }
    for (address, name) in [
        (0x0400_0000, "REG_DISPCNT"),
        (0x0400_0130, "REG_KEYINPUT"),
        (0x0400_0208, "REG_IME"),
        (0x0300_7ffc, "GBA_IRQ_HANDLER"),
    ] {
        assert!(data_names().any(|entry| entry.0 == address && entry.2 == name));
    }
}

#[test]
fn bios_calls_have_names_and_arguments() {
    assert_eq!(bios_number(false, 0x0b), 0x0b);
    assert_eq!(bios_number(true, 0x0b_0000), 0x0b);
    assert_eq!(bios_number(true, 0x0b), 0);
    assert_eq!(bios_call(0x06), Some("div"));
    assert_eq!(bios_call(0x0b), Some("cpu_set"));
    assert_eq!(bios_call(0x2a), Some("sound_get_jump_list"));
    assert_eq!(bios_call(0x2b), None);
    for number in 0..=255 {
        let name = bios_effect_name(number);
        assert_eq!(
            bios_effect_arguments(&name),
            Some(
                BIOS_CALLS
                    .get(usize::from(number))
                    .map_or(4, |call| call.1.into())
            )
        );
    }
    assert_eq!(bios_effect_arguments("gba_swi_unheard_of"), None);
    assert_eq!(bios_effect_arguments("gba_swift"), None);
    assert_eq!(bios_effect_arguments("svc"), None);
}

fn saves(bytes: &[u8]) -> SaveReport {
    save_report(&mut Cursor::new(bytes), bytes.len() as u64).unwrap()
}

#[test]
fn save_types_follow_from_library_ids() {
    for (id, save_type, size) in [
        ("EEPROM_V124", "eeprom", 512),
        ("SRAM_V113", "sram", 32768),
        ("SRAM_F_V103", "sram", 32768),
        ("FLASH_V126", "flash", 65536),
        ("FLASH512_V131", "flash", 65536),
        ("FLASH1M_V102", "flash", 131_072),
    ] {
        let mut bytes = rom(0x200);
        bytes[0x100..0x100 + id.len()].copy_from_slice(id.as_bytes());
        let report = saves(&bytes);
        assert_eq!(
            (report.status, report.save_type),
            ("inferred", Some(save_type))
        );
        assert_eq!(report.evidence[0].id, id);
        assert_eq!(report.evidence[0].address, 0x0800_0100);
        assert_eq!(report.evidence[0].sizes[0], size);
    }
    let mut bytes = rom(0x200);
    for (offset, text) in [
        (0x101, &b"SRAM_V113"[..]), // not aligned
        (0x120, b"SRAM_Vxyz"),
        (0x140, b"SRAM_113"),
    ] {
        bytes[offset..offset + text.len()].copy_from_slice(text);
    }
    bytes[0x1f8..].copy_from_slice(b"SRAM_V11"); // cut by the end
    assert_eq!(saves(&bytes).status, "not_found");
    bytes[0x160..0x169].copy_from_slice(b"SRAM_V113");
    bytes[0x180..0x18b].copy_from_slice(b"EEPROM_V124");
    let report = saves(&bytes);
    assert_eq!((report.status, report.save_type), ("conflicting", None));
    assert_eq!(report.evidence.len(), 2);
}

#[test]
fn save_ids_are_found_across_read_blocks_and_bounded() {
    let id = b"FLASH512_V131";
    for start in (0xffd0..0x1_0020).step_by(4).chain([0x1_ffe0, 0x1_fff4]) {
        let mut bytes = rom(0x2_0100);
        bytes[start..start + id.len()].copy_from_slice(id);
        let report = saves(&bytes);
        assert_eq!(report.evidence.len(), 1, "0x{start:x}");
        assert_eq!(report.evidence[0].file_offset, start as u64);
    }
    let mut bytes = rom(0x4000);
    for start in (0x100..0x4000).step_by(16) {
        bytes[start..start + 9].copy_from_slice(b"SRAM_V113");
    }
    let report = saves(&bytes);
    assert_eq!(report.evidence.len(), MAX_SAVE_LIBRARIES);
    assert!(report.truncated);
}

/// GBATEK, "ARM CPU Memory Alignments": LDR and LDRH from an address that is
/// no multiple of their size rotate what the aligned address holds, and
/// LDRSH loads one byte. Nothing answers for them with the bytes there.
#[test]
fn a_load_that_is_not_aligned_is_no_constant() {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/gba/frames.gba");
    let image = crate::image::Image::open(&path).unwrap();
    let reader = crate::gba_rom::RomReader::new(&image).unwrap();
    let numbers = 0x0800_1fe8;
    assert_eq!(reader.value(numbers, 32), Some(0x89ab_cdef));
    assert_eq!(reader.value(numbers, 16), Some(0xcdef));
    assert_eq!(reader.value(numbers + 2, 16), Some(0x89ab));
    assert_eq!(reader.pool_word(numbers), Some(0x89ab_cdef));
    for offset in 0..4 {
        let byte = 0x89ab_cdef_u32 >> (8 * offset) & 0xff;
        assert_eq!(reader.value(numbers + offset, 8), Some(byte.into()));
    }
    for (offset, bits) in [(1, 32), (2, 32), (3, 32), (1, 16), (3, 16)] {
        assert_eq!(
            reader.value(numbers + offset, bits),
            None,
            "{offset}, {bits}"
        );
    }
    for offset in 1..4 {
        assert_eq!(reader.pool_word(numbers + offset), None, "{offset}");
    }
}
