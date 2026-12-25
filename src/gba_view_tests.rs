use super::*;

const LENGTH: u64 = 0x1000;

fn map_error(text: &str) -> String {
    format!("{:#}", parse_map(text, LENGTH).unwrap_err())
}

#[test]
fn maps_are_checked_against_the_file_and_the_console() {
    assert_eq!(
        parse_map("0x8000734:0x3000000:0xa4", LENGTH).unwrap(),
        RamCopy {
            offset: 0x734,
            address: 0x0300_0000,
            size: 0xa4,
        }
    );
    // Up to the end of the file and of the region, and in decimal.
    assert!(parse_map("0x8000f00:0x3007f00:256", LENGTH).is_ok());
    assert!(parse_map("0x8000f00:0x203ff00:0x100", LENGTH).is_ok());
    for text in [
        "",
        "0x8000100",
        "0x8000100:0x3000000",
        "0x8000100:0x3000000:4:4",
        "0x8000100:zz:4",
        "0x8000100:0x3000000:-4",
        "0x8000100:0x3000000:0x10000000000000000",
    ] {
        assert!(
            map_error(text).contains("invalid map"),
            "{text}: {}",
            map_error(text)
        );
    }
    for text in [
        "0x8000100:0x3000000:0",
        "0x8000102:0x3000000:4",
        "0x8000100:0x3000001:4",
        "0x8000100:0x3000000:6",
    ] {
        assert!(map_error(text).contains("multiples of 4"), "{text}");
    }
    for text in [
        "0x8000000:0x3000000:0x100",              // the header
        "0x7fffffc:0x3000000:4",                  // before the ROM
        "0x8000ffc:0x3000000:8",                  // past the file
        "0x8000100:0x3000000:0xfffffffffffffffc", // wraps
        "0xfffffffffffffffc:0x3000000:0x10",
    ] {
        assert!(
            map_error(text).contains("must lie after the header"),
            "{text}"
        );
    }
    for text in [
        "0x8000100:0x6000000:4",
        "0x8000100:0x3007ffc:8",
        "0x8000100:0x203fffc:8",
        "0x8000100:0xfffffffffffffffc:4",
    ] {
        assert!(map_error(text).contains("EWRAM"), "{text}");
    }
}

#[test]
fn entries_carry_their_state() {
    let entry = |text| parse_entry(text).ok();
    assert_eq!(entry("0x8000100"), Some((0x0800_0100, ArmMode::Arm)));
    assert_eq!(entry("0x8000101"), Some((0x0800_0100, ArmMode::Thumb)));
    assert_eq!(
        entry("0x8000102:thumb"),
        Some((0x0800_0102, ArmMode::Thumb))
    );
    assert_eq!(entry("0x8000100:arm"), Some((0x0800_0100, ArmMode::Arm)));
    for text in [
        "",
        "0x8000102",
        "0x8000102:arm",
        "0x8000101:arm",
        "0x8000100:a64",
        ":arm",
    ] {
        assert_eq!(entry(text), None, "{text}");
    }
}

#[test]
fn a_copied_range_is_code_only_where_it_runs() {
    let copy = |offset, address, size| RamCopy {
        offset,
        address,
        size,
    };
    // Two copies whose sources overlap, and one that reaches the end.
    let copies = [
        copy(0x200, 0x0200_0000, 0x100),
        copy(0x280, 0x0300_0000, 0x100),
        copy(0xff0, 0x0300_0100, 0x10),
    ];
    let segments = segments(LENGTH, &copies);
    let rom = segments
        .iter()
        .filter(|segment| segment.address >= gba::ROM_BASE)
        .collect::<Vec<_>>();
    let mut end = 0;
    for segment in &rom {
        assert_eq!(segment.file_offset, end);
        assert_eq!(segment.address, gba::ROM_BASE + end);
        end += segment.file_size;
        assert_eq!(
            segment.executable,
            !matches!(segment.name.as_str(), "rom_header" | "rom_copy_source")
        );
        assert!(!segment.writable);
    }
    assert_eq!(end, LENGTH);
    let sources = rom
        .iter()
        .filter(|segment| segment.name == "rom_copy_source")
        .map(|segment| segment.file_size)
        .sum::<u64>();
    assert_eq!(sources, 0x180 + 0x10);
    let names = segments[rom.len()..]
        .iter()
        .map(|segment| segment.name.as_str())
        .collect::<Vec<_>>();
    assert_eq!(names, ["ewram_copy_0", "iwram_copy_1", "iwram_copy_2"]);
}
