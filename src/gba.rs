//! Flat Game Boy Advance cartridge images (`.gba`): the ROM header, the
//! console's memory map, the names of its I/O registers and BIOS calls, and
//! the save library a ROM links.
//!
//! What comes from where:
//!
//! - **Observed:** the header fields and the entry branch, at fixed offsets
//!   of the file.
//! - **Platform definition:** the address the cartridge is mapped at, the
//!   other memory regions, the I/O register names and the BIOS call names.
//!   They are the console's (GBATEK, "GBA Memory Map", "GBA I/O Map", "BIOS
//!   Functions"), not the file's.
//! - **Inferred:** the save type, from the ID string its library embeds.
//!
//! A `.gba` file has no container and no magic number, so [`probe`] decides
//! from the header alone what is taken for one.

use std::io::{self, Read, Seek, SeekFrom};

use serde::Serialize;

use crate::image::{ImageInfo, Segment};

/// `ImageInfo::format` of a cartridge image and of a view of one.
pub const FORMAT: &str = "gba";
/// The CPU is an ARM7TDMI (ARMv4T).
pub const ARCHITECTURE: &str = "arm";
/// Where the first cartridge window is mapped, and where the BIOS enters it,
/// in ARM state.
pub const ROM_BASE: u64 = 0x0800_0000;
/// Where the GPIO port of a cartridge that has one (a clock, a sensor, a
/// rumble motor) answers in place of the ROM, in each of its three mirrors.
const GPIO_OFFSET: u64 = 0xc4;
const GPIO_SIZE: u64 = 6;

/// Whether one of `size` bytes at a ROM file offset is behind the GPIO port.
pub(crate) fn is_gpio_offset(offset: u64, size: u64) -> bool {
    offset < GPIO_OFFSET + GPIO_SIZE && offset.saturating_add(size) > GPIO_OFFSET
}

/// Whether one of `size` bytes at an address is a register of the GPIO port,
/// in any mirror of the ROM.
pub(crate) fn is_gpio(address: u64, size: u64) -> bool {
    (ROM_BASE..ROM_BASE + 0x0600_0000).contains(&address)
        && is_gpio_offset(address % 0x0200_0000, size)
}
/// The first byte of an unconditional ARM branch, the last of the first
/// word of every image the console starts.
pub(crate) const ENTRY_OPCODE: u8 = 0xea;
/// Where the BIOS puts a program it receives over the link cable, and runs
/// it, as if it were a cartridge there.
pub const MULTIBOOT_BASE: u64 = 0x0200_0000;
/// Offset of the word where the BIOS enters a multiboot program it received
/// over the link cable (GBATEK, "GBA Cartridge Header"). It overwrites the
/// first word of the header, which is where a cartridge is entered.
pub(crate) const MULTIBOOT_ENTRY: u64 = 0xc0;
/// The work RAM such a program must fit in.
pub(crate) const MAX_MULTIBOOT_BYTES: u64 = 0x0004_0000;
/// The largest image the cartridge window holds.
pub const MAX_ROM_BYTES: u64 = 0x0200_0000;
pub const HEADER_SIZE: usize = 0xc0;

const LOGO: std::ops::Range<usize> = 0x04..0xa0;
/// CRC-16 (reflected 0x8005, start 0xffff) of the 156 boot-logo bytes the
/// BIOS compares. The bytes themselves are not needed, nor kept here.
const LOGO_CRC16: u16 = 0xcf56;
const FIXED_BYTE: u8 = 0x96;

/// A header field that names something, as text and as its bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HeaderText {
    /// The ASCII text before the first NUL, other bytes shown as `?`.
    pub text: String,
    pub raw_hex: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LogoState {
    /// The bytes the BIOS requires.
    Valid,
    /// One repeated byte: a homebrew image the logo was never written to.
    Blank,
    Mismatch,
}

/// The ROM header. Every field is observed in the file's first 192 bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Header {
    pub title: HeaderText,
    pub game_code: HeaderText,
    pub maker_code: HeaderText,
    pub software_version: u8,
    pub main_unit_code: u8,
    pub device_type: u8,
    /// The byte at 0xb2, 0x96 in every valid header.
    pub fixed_byte: u8,
    pub fixed_byte_valid: bool,
    pub logo: LogoState,
    /// The complement check stored at 0xbd, and the one the header computes.
    pub complement_stored: u8,
    pub complement_computed: u8,
    pub complement_valid: bool,
    /// The first word, and the address its ARM branch goes to when it is an
    /// unconditional `B` to a whole instruction of the file past the header.
    pub entry_word: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_target: Option<u64>,
    /// Whether the BIOS of a console would start this header.
    pub boots_on_hardware: bool,
}

/// Read the header of a `length`-byte image. `None` when the file is too
/// short for a header or longer than the cartridge window.
pub fn parse_header(bytes: &[u8], length: u64) -> Option<Header> {
    let header: &[u8; HEADER_SIZE] = bytes.first_chunk()?;
    if !(HEADER_SIZE as u64..=MAX_ROM_BYTES).contains(&length) {
        return None;
    }
    let entry_word = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
    let complement_computed = header[0xa0..0xbd]
        .iter()
        .fold(0_u8, |sum, byte| sum.wrapping_sub(*byte))
        .wrapping_sub(0x19);
    let complement_stored = header[0xbd];
    let fixed_byte = header[0xb2];
    let fixed_byte_valid = fixed_byte == FIXED_BYTE;
    let complement_valid = complement_stored == complement_computed;
    let logo = logo_state(&header[LOGO]);
    let entry_target = entry_target(entry_word, length);
    Some(Header {
        title: header_text(&header[0xa0..0xac]),
        game_code: header_text(&header[0xac..0xb0]),
        maker_code: header_text(&header[0xb0..0xb2]),
        software_version: header[0xbc],
        main_unit_code: header[0xb3],
        device_type: header[0xb4],
        fixed_byte,
        fixed_byte_valid,
        logo,
        complement_stored,
        complement_computed,
        complement_valid,
        entry_word,
        entry_target,
        boots_on_hardware: logo == LogoState::Valid
            && fixed_byte_valid
            && complement_valid
            && entry_target.is_some(),
    })
}

fn header_text(bytes: &[u8]) -> HeaderText {
    let end = bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len());
    HeaderText {
        text: bytes[..end]
            .iter()
            .map(|&byte| match byte {
                0x20..=0x7e => char::from(byte),
                _ => '?',
            })
            .collect::<String>()
            .trim_end()
            .to_owned(),
        raw_hex: bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
    }
}

fn logo_state(logo: &[u8]) -> LogoState {
    if logo.iter().all(|byte| *byte == logo[0]) {
        return LogoState::Blank;
    }
    let mut crc = 0xffff_u16;
    for (index, &byte) in logo.iter().enumerate() {
        // The BIOS ignores bits 2 and 7 of the byte at 0x9c (debug handler)
        // and bits 0 and 1 of the one at 0x9e (cartridge key number).
        let byte = match index + LOGO.start {
            0x9c => byte & !0x84,
            0x9e => byte & !0x03,
            _ => byte,
        };
        crc ^= u16::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xa001 } else { 0 };
        }
    }
    if crc == LOGO_CRC16 {
        LogoState::Valid
    } else {
        LogoState::Mismatch
    }
}

/// The address the unconditional A32 `B` in the first word goes to, when a
/// whole instruction of the file lies there past the header.
fn entry_target(word: u32, length: u64) -> Option<u64> {
    if word >> 24 != u32::from(ENTRY_OPCODE) {
        return None;
    }
    let displacement = i64::from(((word << 8) as i32) >> 6);
    let offset = u64::try_from(displacement + 8).ok()?;
    (offset >= HEADER_SIZE as u64 && offset.checked_add(4)? <= length).then_some(ROM_BASE + offset)
}

/// Whether a file with this header is taken for a cartridge image without
/// being told so.
///
/// The entry branch must reach the file's own code past the header in every
/// case. Beyond it, either
///
/// - the boot logo is the one the BIOS checks (156 bytes, so nothing else
///   needs to hold: an image patched after its checksum was written, or one
///   whose tool never wrote it, is accepted), or
/// - the logo is blank or odd, as in a homebrew image no header tool
///   touched, and all of these hold: the fixed 0x96 byte, the complement
///   check, a zero unit code, and name fields of printable ASCII or NUL.
///
/// Arbitrary data passes the second rule with a probability below 2^-50: 8
/// bits each for the branch opcode, 0x96, the complement and the unit code,
/// and about 1.4 bits for each of the 18 name bytes. A header with neither
/// is not recognized; `firmware select --arch gba` opens such a file.
pub fn recognized(header: &Header) -> bool {
    let named = |field: &HeaderText| {
        // `raw_hex` is written above from the field's bytes.
        field.raw_hex.as_bytes().chunks_exact(2).all(|pair| {
            std::str::from_utf8(pair)
                .ok()
                .and_then(|pair| u8::from_str_radix(pair, 16).ok())
                .is_some_and(|byte| byte == 0 || matches!(byte, 0x20..=0x7e))
        })
    };
    header.entry_target.is_some()
        && (header.logo == LogoState::Valid
            || header.fixed_byte_valid
                && header.complement_valid
                && header.main_unit_code == 0
                && [&header.title, &header.game_code, &header.maker_code]
                    .into_iter()
                    .all(named))
}

/// Read the header of `file`, whatever it says. Reads at most
/// [`HEADER_SIZE`] bytes and leaves the position unspecified.
pub(crate) fn read_header(
    file: &mut (impl Read + Seek),
    length: u64,
) -> io::Result<Option<Header>> {
    if !(HEADER_SIZE as u64..=MAX_ROM_BYTES).contains(&length) {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = [0; HEADER_SIZE];
    file.read_exact(&mut bytes)?;
    Ok(parse_header(&bytes, length))
}

/// As [`read_header`], for a header that is [`recognized`].
pub(crate) fn probe(file: &mut (impl Read + Seek), length: u64) -> io::Result<Option<Header>> {
    Ok(read_header(file, length)?.filter(recognized))
}

/// What says that a `length`-byte image is linked for work RAM, not for
/// the cartridge: addresses of its own functions there (words that point
/// into the image at [`MULTIBOOT_BASE`], where a `PUSH` of the link
/// register stands, in the state bit 0 names), and none of anything in it
/// at [`ROM_BASE`]. A cartridge image has the latter wherever it uses data.
/// `None` when the image does not show this, which proves nothing.
pub(crate) fn multiboot_evidence(
    file: &mut (impl Read + Seek),
    length: u64,
) -> io::Result<Option<String>> {
    if !(HEADER_SIZE as u64..=MAX_MULTIBOOT_BYTES).contains(&length) {
        return Ok(None);
    }
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = vec![0; length as usize];
    file.read_exact(&mut bytes)?;
    let inside = |word: u32, base: u64| {
        u64::from(word & !1)
            .checked_sub(base)
            .filter(|offset| (HEADER_SIZE as u64..length).contains(offset))
    };
    let mut functions = std::collections::BTreeSet::new();
    for word in bytes[HEADER_SIZE..].as_chunks::<4>().0 {
        let word = u32::from_le_bytes(*word);
        if inside(word, ROM_BASE).is_some() {
            return Ok(None);
        }
        let Some(offset) = inside(word, MULTIBOOT_BASE) else {
            continue;
        };
        let code = bytes.get(offset as usize..).unwrap_or_default();
        let opens = if word & 1 != 0 {
            // PUSH {..., LR}
            code.get(1) == Some(&0xb5)
        } else {
            // STMFD SP!, {..., LR}
            word & 2 == 0 && matches!(code, [_, saved, 0x2d, 0xe9, ..] if saved & 0x40 != 0)
        };
        if opens {
            functions.insert(offset);
        }
    }
    Ok(functions.first().map(|first| {
        format!(
            "this image looks linked for work RAM at 0x{MULTIBOOT_BASE:x} (a multiboot program), \
             not for the cartridge: it holds the addresses of {} of its own functions there, such \
             as 0x{:x}, and no address of anything in it at 0x{ROM_BASE:x}, where it is mapped \
             now, so what it reads and calls by address is missing. Map it where it runs: \
             firmware select FILE --arch gba --base 0x{MULTIBOOT_BASE:x}",
            functions.len(),
            MULTIBOOT_BASE + first
        )
    }))
}

/// Whether the file at `path` is recognized as a cartridge image.
pub(crate) fn is_rom_file(path: &std::path::Path) -> bool {
    std::fs::File::open(path)
        .and_then(|mut file| {
            let length = file.metadata()?.len();
            probe(&mut file, length)
        })
        .is_ok_and(|header| header.is_some())
}

/// The parts of the cartridge window a `length`-byte image backs: the entry
/// branch, the header's data, and the mixed code and data after it.
/// `(name, file offset, size, executable)`; `length` is at least
/// [`HEADER_SIZE`].
pub(crate) fn rom_parts(length: u64) -> Vec<(&'static str, u64, u64, bool)> {
    let header = HEADER_SIZE as u64;
    [
        ("rom_entry", 0, 4, true),
        ("rom_header", 4, header - 4, false),
        ("rom", header, length.saturating_sub(header), true),
    ]
    .into_iter()
    .filter(|part| part.2 != 0)
    .collect()
}

pub(crate) fn image_info(length: u64) -> ImageInfo {
    ImageInfo {
        format: FORMAT.to_owned(),
        architecture: ARCHITECTURE.to_owned(),
        entry: Some(ROM_BASE),
        segments: rom_parts(length)
            .into_iter()
            .map(|(name, offset, size, executable)| Segment {
                name: Some(name.to_owned()),
                address: ROM_BASE + offset,
                memory_size: size,
                file_offset: offset,
                file_size: size,
                readable: true,
                writable: false,
                executable,
            })
            .collect(),
        cli_directory: None,
        encryption: None,
        architecture_variant: None,
        armv7_macho_entry: None,
    }
}

/// What every analysis of a cartridge image says about its limits.
pub(crate) const CODE_AND_DATA_WARNING: &str = "a GBA ROM does not say where its code is: \
     everything after the header is mapped as code and data, and function starts other than the \
     entry are inferred";
pub(crate) const RAM_CODE_WARNING: &str = "code the program copies to work RAM is analysed only \
     where a view maps it (firmware select --map); RAM, I/O and save memory have no bytes in the \
     file and are never read as constants";

/// A region of the console's address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Region {
    pub name: &'static str,
    pub start: u64,
    /// Exclusive.
    pub end: u64,
    /// `rom` (the file), `rom_mirror`, `ram`, `registers`, `save` or `bios`.
    pub kind: &'static str,
    /// Whether the file holds this region's bytes. The mirrors show the same
    /// bytes as the first window but are not mapped.
    pub file_backed: bool,
    pub description: &'static str,
}

const fn region(
    name: &'static str,
    start: u64,
    size: u64,
    kind: &'static str,
    description: &'static str,
) -> Region {
    Region {
        name,
        start,
        end: start + size,
        kind,
        file_backed: false,
        description,
    }
}

/// The memory map (GBATEK, "GBA Memory Map").
pub const REGIONS: [Region; 12] = [
    region(
        "bios",
        0,
        0x4000,
        "bios",
        "BIOS ROM, not part of the cartridge",
    ),
    region(
        "ewram",
        0x0200_0000,
        0x4_0000,
        "ram",
        "256 KiB on-board work RAM",
    ),
    region(
        "iwram",
        0x0300_0000,
        0x8000,
        "ram",
        "32 KiB on-chip work RAM",
    ),
    // The last 256 bytes of on-chip RAM also appear at the end of its
    // 16 MiB block, where programs address the interrupt vector.
    region(
        "iwram_top_mirror",
        0x03ff_ff00,
        0x100,
        "ram",
        "the last 256 bytes of on-chip work RAM",
    ),
    region("io", 0x0400_0000, 0x400, "registers", "I/O registers"),
    region("palette", 0x0500_0000, 0x400, "ram", "palette RAM"),
    region("vram", 0x0600_0000, 0x1_8000, "ram", "video RAM"),
    region("oam", 0x0700_0000, 0x400, "ram", "object attributes"),
    Region {
        file_backed: true,
        ..region(
            "rom",
            ROM_BASE,
            MAX_ROM_BYTES,
            "rom",
            "cartridge ROM, wait state 0",
        )
    },
    region(
        "rom_mirror_1",
        0x0a00_0000,
        MAX_ROM_BYTES,
        "rom_mirror",
        "the same ROM, wait state 1",
    ),
    region(
        "rom_mirror_2",
        0x0c00_0000,
        MAX_ROM_BYTES,
        "rom_mirror",
        "the same ROM, wait state 2 (EEPROM saves answer at its end)",
    ),
    region(
        "save",
        0x0e00_0000,
        0x1_0000,
        "save",
        "cartridge SRAM or flash, 8-bit bus",
    ),
];

/// The region an address lies in.
pub fn region_at(address: u64) -> Option<&'static Region> {
    REGIONS
        .iter()
        .find(|region| (region.start..region.end).contains(&address))
}

/// Why an unmapped address of a cartridge image has no bytes.
pub(crate) fn unmapped_reason(address: u64) -> Option<String> {
    let region = region_at(address)?;
    Some(match region.kind {
        "rom" => format!("0x{address:x} is past the end of the ROM image"),
        "rom_mirror" => format!(
            "0x{address:x} is in the ROM mirror {}, which is not mapped: read 0x{:x}",
            region.name,
            ROM_BASE + (address - region.start)
        ),
        _ => {
            let map = if matches!(region.name, "ewram" | "iwram") {
                ". If the program copies ROM bytes there, map them: firmware select FILE --map \
                 ROM_ADDRESS:RAM_ADDRESS:SIZE"
            } else {
                ""
            };
            format!(
                "0x{address:x} is in {} ({}): the file holds no bytes of it{map}",
                region.name, region.description
            )
        }
    })
}

/// I/O registers: offset from 0x04000000, bytes, name (GBATEK, "GBA I/O
/// Map"). Ascending.
const REGISTERS: &[(u16, u8, &str)] = &[
    (0x000, 2, "DISPCNT"),
    (0x002, 2, "GREENSWP"),
    (0x004, 2, "DISPSTAT"),
    (0x006, 2, "VCOUNT"),
    (0x008, 2, "BG0CNT"),
    (0x00a, 2, "BG1CNT"),
    (0x00c, 2, "BG2CNT"),
    (0x00e, 2, "BG3CNT"),
    (0x010, 2, "BG0HOFS"),
    (0x012, 2, "BG0VOFS"),
    (0x014, 2, "BG1HOFS"),
    (0x016, 2, "BG1VOFS"),
    (0x018, 2, "BG2HOFS"),
    (0x01a, 2, "BG2VOFS"),
    (0x01c, 2, "BG3HOFS"),
    (0x01e, 2, "BG3VOFS"),
    (0x020, 2, "BG2PA"),
    (0x022, 2, "BG2PB"),
    (0x024, 2, "BG2PC"),
    (0x026, 2, "BG2PD"),
    (0x028, 4, "BG2X"),
    (0x02c, 4, "BG2Y"),
    (0x030, 2, "BG3PA"),
    (0x032, 2, "BG3PB"),
    (0x034, 2, "BG3PC"),
    (0x036, 2, "BG3PD"),
    (0x038, 4, "BG3X"),
    (0x03c, 4, "BG3Y"),
    (0x040, 2, "WIN0H"),
    (0x042, 2, "WIN1H"),
    (0x044, 2, "WIN0V"),
    (0x046, 2, "WIN1V"),
    (0x048, 2, "WININ"),
    (0x04a, 2, "WINOUT"),
    (0x04c, 2, "MOSAIC"),
    (0x050, 2, "BLDCNT"),
    (0x052, 2, "BLDALPHA"),
    (0x054, 2, "BLDY"),
    (0x060, 2, "SOUND1CNT_L"),
    (0x062, 2, "SOUND1CNT_H"),
    (0x064, 2, "SOUND1CNT_X"),
    (0x068, 2, "SOUND2CNT_L"),
    (0x06c, 2, "SOUND2CNT_H"),
    (0x070, 2, "SOUND3CNT_L"),
    (0x072, 2, "SOUND3CNT_H"),
    (0x074, 2, "SOUND3CNT_X"),
    (0x078, 2, "SOUND4CNT_L"),
    (0x07c, 2, "SOUND4CNT_H"),
    (0x080, 2, "SOUNDCNT_L"),
    (0x082, 2, "SOUNDCNT_H"),
    (0x084, 2, "SOUNDCNT_X"),
    (0x088, 2, "SOUNDBIAS"),
    (0x090, 4, "WAVE_RAM0"),
    (0x094, 4, "WAVE_RAM1"),
    (0x098, 4, "WAVE_RAM2"),
    (0x09c, 4, "WAVE_RAM3"),
    (0x0a0, 4, "FIFO_A"),
    (0x0a4, 4, "FIFO_B"),
    (0x0b0, 4, "DMA0SAD"),
    (0x0b4, 4, "DMA0DAD"),
    (0x0b8, 2, "DMA0CNT_L"),
    (0x0ba, 2, "DMA0CNT_H"),
    (0x0bc, 4, "DMA1SAD"),
    (0x0c0, 4, "DMA1DAD"),
    (0x0c4, 2, "DMA1CNT_L"),
    (0x0c6, 2, "DMA1CNT_H"),
    (0x0c8, 4, "DMA2SAD"),
    (0x0cc, 4, "DMA2DAD"),
    (0x0d0, 2, "DMA2CNT_L"),
    (0x0d2, 2, "DMA2CNT_H"),
    (0x0d4, 4, "DMA3SAD"),
    (0x0d8, 4, "DMA3DAD"),
    (0x0dc, 2, "DMA3CNT_L"),
    (0x0de, 2, "DMA3CNT_H"),
    (0x100, 2, "TM0CNT_L"),
    (0x102, 2, "TM0CNT_H"),
    (0x104, 2, "TM1CNT_L"),
    (0x106, 2, "TM1CNT_H"),
    (0x108, 2, "TM2CNT_L"),
    (0x10a, 2, "TM2CNT_H"),
    (0x10c, 2, "TM3CNT_L"),
    (0x10e, 2, "TM3CNT_H"),
    // The four words also serve as SIODATA32 (0x120) in normal mode.
    (0x120, 2, "SIOMULTI0"),
    (0x122, 2, "SIOMULTI1"),
    (0x124, 2, "SIOMULTI2"),
    (0x126, 2, "SIOMULTI3"),
    (0x128, 2, "SIOCNT"),
    // SIODATA8 in normal and UART mode.
    (0x12a, 2, "SIOMLT_SEND"),
    (0x130, 2, "KEYINPUT"),
    (0x132, 2, "KEYCNT"),
    (0x134, 2, "RCNT"),
    (0x140, 2, "JOYCNT"),
    (0x150, 4, "JOY_RECV"),
    (0x154, 4, "JOY_TRANS"),
    (0x158, 2, "JOYSTAT"),
    (0x200, 2, "IE"),
    (0x202, 2, "IF"),
    (0x204, 2, "WAITCNT"),
    (0x208, 2, "IME"),
    (0x300, 1, "POSTFLG"),
    (0x301, 1, "HALTCNT"),
];

/// Words of on-chip RAM the BIOS itself reads: address, bytes, name.
const BIOS_WORDS: [(u64, u8, &str); 4] = [
    (0x0300_7ff8, 2, "GBA_BIOS_IRQ_FLAGS"),
    (0x0300_7ffc, 4, "GBA_IRQ_HANDLER"),
    (0x03ff_fff8, 2, "GBA_BIOS_IRQ_FLAGS_MIRROR"),
    (0x03ff_fffc, 4, "GBA_IRQ_HANDLER_MIRROR"),
];

/// The platform's names for data addresses, `(address, bytes, name)`: every
/// I/O register as `REG_<name>`, the GPIO port of the cartridge in each of
/// the ROM's three mirrors, and the RAM words the BIOS reads. They come from
/// the console, never from the file.
pub(crate) fn data_names() -> impl Iterator<Item = (u64, u64, String)> {
    REGISTERS
        .iter()
        .map(|&(offset, size, name)| {
            (
                0x0400_0000 + u64::from(offset),
                u64::from(size),
                format!("REG_{name}"),
            )
        })
        .chain(
            [(0, ""), (1, "_WS1"), (2, "_WS2")]
                .into_iter()
                .flat_map(|(mirror, suffix)| {
                    [(0, "DATA"), (2, "DIRECTION"), (4, "CONTROL")].map(|(offset, name)| {
                        (
                            ROM_BASE + mirror * 0x0200_0000 + GPIO_OFFSET + offset,
                            2,
                            format!("REG_GPIO_{name}{suffix}"),
                        )
                    })
                }),
        )
        .chain(
            BIOS_WORDS
                .iter()
                .map(|&(address, size, name)| (address, u64::from(size), name.to_owned())),
        )
}

/// BIOS functions by number: the name, and how many of R0 to R3 it takes
/// (GBATEK, "BIOS Function Summary").
const BIOS_CALLS: [(&str, u8); 0x2b] = [
    ("soft_reset", 0),
    ("register_ram_reset", 1),
    ("halt", 0),
    ("stop", 0),
    ("intr_wait", 2),
    ("vblank_intr_wait", 0),
    ("div", 2),
    ("div_arm", 2),
    ("sqrt", 1),
    ("arctan", 1),
    ("arctan2", 2),
    ("cpu_set", 3),
    ("cpu_fast_set", 3),
    ("get_bios_checksum", 0),
    ("bg_affine_set", 3),
    ("obj_affine_set", 4),
    ("bit_unpack", 3),
    ("lz77_uncomp_wram", 2),
    ("lz77_uncomp_vram", 2),
    ("huff_uncomp", 2),
    ("rl_uncomp_wram", 2),
    ("rl_uncomp_vram", 2),
    ("diff8_unfilter_wram", 2),
    ("diff8_unfilter_vram", 2),
    ("diff16_unfilter", 2),
    ("sound_bias", 1),
    ("sound_driver_init", 1),
    ("sound_driver_mode", 1),
    ("sound_driver_main", 0),
    ("sound_driver_vsync", 0),
    ("sound_channel_clear", 0),
    ("midi_key_to_freq", 3),
    ("sound_whatever0", 4),
    ("sound_whatever1", 4),
    ("sound_whatever2", 4),
    ("sound_whatever3", 4),
    ("sound_whatever4", 4),
    ("multi_boot", 2),
    ("hard_reset", 0),
    ("custom_halt", 4),
    ("sound_driver_vsync_off", 0),
    ("sound_driver_vsync_on", 0),
    ("sound_get_jump_list", 1),
];

/// The function number of an `SWI`: the immediate in Thumb state, the top
/// eight of its 24 bits in ARM state, which are the ones the BIOS reads.
pub(crate) fn bios_number(arm_state: bool, immediate: u32) -> u8 {
    if arm_state {
        (immediate >> 16) as u8
    } else {
        immediate as u8
    }
}

/// Whether BIOS function `number` never returns to its caller: SoftReset
/// and HardReset restart the console.
fn bios_resets(number: u8) -> bool {
    matches!(number, 0x00 | 0x26)
}

/// Whether `code`, one instruction, is an `SWI` that never returns when it
/// runs, whatever its condition.
pub(crate) fn is_reset(code: &[u8]) -> bool {
    match *code {
        [number, 0xdf] => bios_resets(number),
        [_, _, number, last] => last & 0x0f == 0x0f && last >> 4 != 15 && bios_resets(number),
        _ => false,
    }
}

/// Whether `code` is an ARM `SWI` that runs only under a condition. The
/// decoder gives it no flow; it goes on, whatever the BIOS does, when the
/// condition fails.
pub(crate) fn is_conditional_swi(code: &[u8]) -> bool {
    matches!(code, [_, _, _, last] if last & 0x0f == 0x0f && last >> 4 < 14)
}

/// Whether an effect of this name is a BIOS call that never returns.
pub(crate) fn is_reset_effect(name: &str) -> bool {
    [0x00, 0x26].iter().any(|&number| {
        name.strip_prefix(BIOS_EFFECT)
            .and_then(|rest| rest.strip_prefix('_'))
            == bios_call(number)
    })
}

/// The name of BIOS function `number`.
pub fn bios_call(number: u8) -> Option<&'static str> {
    BIOS_CALLS.get(usize::from(number)).map(|call| call.0)
}

/// The IR's name of a BIOS call effect: `gba_swi_<function>`, or `gba_swi`
/// for a number no BIOS function has.
pub(crate) fn bios_effect_name(number: u8) -> String {
    bios_call(number).map_or_else(
        || BIOS_EFFECT.to_owned(),
        |name| format!("{BIOS_EFFECT}_{name}"),
    )
}

const BIOS_EFFECT: &str = "gba_swi";

/// The arguments of the BIOS call an effect of this name is: how many of R0
/// to R3 it takes. `None` when the name is not a BIOS call's.
pub(crate) fn bios_effect_arguments(name: &str) -> Option<usize> {
    let rest = name.strip_prefix(BIOS_EFFECT)?;
    if rest.is_empty() {
        return Some(4);
    }
    let function = rest.strip_prefix('_')?;
    BIOS_CALLS
        .iter()
        .find(|call| call.0 == function)
        .map(|call| usize::from(call.1))
}

/// A save library ID string found in the ROM, and what it implies.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SaveLibrary {
    /// The string, observed.
    pub id: String,
    pub file_offset: u64,
    pub address: u64,
    /// `sram`, `flash` or `eeprom`: inferred from the string.
    pub save_type: &'static str,
    /// The sizes that library supports, in bytes.
    pub sizes: &'static [u32],
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SaveReport {
    /// `inferred` (one save type), `conflicting` (IDs of several) or
    /// `not_found`.
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub save_type: Option<&'static str>,
    pub evidence: Vec<SaveLibrary>,
    /// More ID strings were found than are listed.
    pub truncated: bool,
    pub note: &'static str,
}

const SAVE_IDS: [(&[u8], &str, &[u32]); 6] = [
    (b"EEPROM_V", "eeprom", &[512, 8192]),
    (b"SRAM_F_V", "sram", &[32768]),
    (b"SRAM_V", "sram", &[32768]),
    (b"FLASH1M_V", "flash", &[131_072]),
    (b"FLASH512_V", "flash", &[65536]),
    (b"FLASH_V", "flash", &[65536]),
];
/// The longest ID with its three digits.
const MAX_SAVE_ID: usize = 13;
const MAX_SAVE_LIBRARIES: usize = 16;

/// Look for the ID strings of the known save libraries at word-aligned
/// offsets of the image. One pass over at most [`MAX_ROM_BYTES`] bytes in
/// blocks; nothing is kept but the matches.
pub(crate) fn save_report(reader: &mut (impl Read + Seek), length: u64) -> io::Result<SaveReport> {
    const BLOCK: usize = 64 * 1024;
    reader.seek(SeekFrom::Start(0))?;
    let length = length.min(MAX_ROM_BYTES);
    let mut reader = reader.take(length);
    let mut evidence = Vec::new();
    let mut truncated = false;
    let mut buffer = Vec::with_capacity(BLOCK + 16);
    let mut base = 0_u64;
    loop {
        let carried = buffer.len();
        (&mut reader)
            .take((BLOCK - carried) as u64)
            .read_to_end(&mut buffer)?;
        let last = buffer.len() < BLOCK;
        // Leave a match that could run past the block for the next one.
        let end = if last { buffer.len() } else { BLOCK - 16 };
        for offset in (0..end).step_by(4) {
            // `E`, `S` or `F`: most words are rejected here.
            if !matches!(buffer[offset], b'E' | b'S' | b'F') {
                continue;
            }
            let window = &buffer[offset..buffer.len().min(offset + MAX_SAVE_ID)];
            let Some((id, save_type, sizes)) = save_id(window) else {
                continue;
            };
            if evidence.len() == MAX_SAVE_LIBRARIES {
                truncated = true;
                break;
            }
            let file_offset = base + offset as u64;
            evidence.push(SaveLibrary {
                id,
                file_offset,
                address: ROM_BASE + file_offset,
                save_type,
                sizes,
            });
        }
        if last || truncated {
            break;
        }
        buffer.drain(..end);
        base += end as u64;
    }
    let first = evidence.first().map(|library| library.save_type);
    let agree = evidence
        .iter()
        .all(|library| Some(library.save_type) == first);
    Ok(SaveReport {
        status: match first {
            None => "not_found",
            Some(_) if agree => "inferred",
            Some(_) => "conflicting",
        },
        save_type: first.filter(|_| agree),
        evidence,
        truncated,
        note: "Inferred from the ID strings save libraries embed. A program may link a library \
               it does not use, or save without one.",
    })
}

fn save_id(window: &[u8]) -> Option<(String, &'static str, &'static [u32])> {
    SAVE_IDS.iter().find_map(|&(prefix, save_type, sizes)| {
        let digits = window.strip_prefix(prefix)?.get(..3)?;
        digits.iter().all(u8::is_ascii_digit).then(|| {
            let id = &window[..prefix.len() + 3];
            (String::from_utf8_lossy(id).into_owned(), save_type, sizes)
        })
    })
}

/// What `inspect` reports about a cartridge image.
#[derive(Debug, Clone, Serialize)]
pub struct GbaReport {
    pub header: Header,
    /// `boot_logo` or `header_checks`: which rule recognized the file
    /// ([`recognized`]); `user` for a file opened as a ROM on request.
    pub recognized_by: &'static str,
    pub save: SaveReport,
    /// The console's address space: a platform definition.
    pub memory_map: &'static [Region],
    /// That the image looks linked for another address than the cartridge's
    /// ([`multiboot_evidence`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub load_address_warning: Option<String>,
}

pub(crate) fn report(
    reader: &mut (impl Read + Seek),
    header: Header,
    length: u64,
) -> io::Result<GbaReport> {
    Ok(GbaReport {
        recognized_by: if !recognized(&header) {
            "user"
        } else if header.logo == LogoState::Valid {
            "boot_logo"
        } else {
            "header_checks"
        },
        header,
        load_address_warning: multiboot_evidence(reader, length)?,
        save: save_report(reader, length)?,
        memory_map: &REGIONS,
    })
}

#[cfg(test)]
#[path = "gba_tests.rs"]
mod tests;
