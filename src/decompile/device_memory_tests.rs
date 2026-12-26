use super::*;

#[test]
fn every_part_of_the_address_space_has_its_kind_of_memory() {
    for (address, place) in [
        (0x0200_0000, Place::Ram),
        (0x0300_0000, Place::Ram),
        // The interrupt flags the BIOS keeps, in the mirror it uses.
        (0x0300_7ff8, Place::Device),
        (0x03ff_fffc, Place::Device),
        (0x0400_0130, Place::Device),
        (0x0500_0000, Place::Ram),
        (0x0600_0000, Place::Ram),
        (0x0700_0000, Place::Ram),
        (0x0800_00c0, Place::Rom),
        (0x0800_00c4, Place::Device),
        (0x0800_00c9, Place::Device),
        (0x0800_00ca, Place::Rom),
        (0x0a00_00c6, Place::Device),
        (0x0c00_00c8, Place::Device),
        (0x0900_00c4, Place::Rom),
        // Serial EEPROM.
        (0x0d00_0000, Place::Device),
        (0x0e00_5555, Place::Device),
        // An offset, or a null pointer.
        (0, Place::Unknown),
        (0x10, Place::Unknown),
        (0xffff_fffc, Place::Unknown),
    ] {
        assert_eq!(region(address), place, "0x{address:x}");
    }
}

#[test]
fn ram_is_compared_at_its_first_copy() {
    for (address, first) in [
        (0x0200_0000, 0x0200_0000),
        (0x0204_0010, 0x0200_0010),
        (0x02ff_fffc, 0x0203_fffc),
        (0x0300_8000, 0x0300_0000),
        (0x03ff_ff20, 0x0300_7f20),
        (0x0500_0400, 0x0500_0000),
        (0x07ff_fffe, 0x0700_03fe),
        // Video memory: 96 KiB, and the last 32 KiB of them once more.
        (0x0601_7ffe, 0x0601_7ffe),
        (0x0601_8002, 0x0601_0002),
        (0x0602_0004, 0x0600_0004),
        // No RAM.
        (0x0400_0400, 0x0400_0400),
        (0x0a00_0000, 0x0a00_0000),
        (0x10, 0x10),
        (0x1_0300_8000, 0x1_0300_8000),
    ] {
        assert_eq!(first_copy(address), first, "0x{address:x}");
    }
}
