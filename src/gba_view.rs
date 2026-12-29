//! `firmware inspect` and `firmware select` for Game Boy Advance ROMs.
//!
//! A ROM opens on its own (`crate::gba`). A view adds what the file cannot
//! say: that a range of the ROM is copied to work RAM and runs there
//! (`--map ROM:RAM:SIZE`), and which addresses are code (`--entry`). It also
//! opens a file whose header is not recognized (`--arch gba`). Everything
//! the user states is recorded in the view as `user_supplied`.

use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::Path,
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};

use crate::{
    arm32::ArmMode,
    gba,
    raw_firmware::{RawFirmwareView, ViewEntry, ViewSegment, publish_view},
};

/// The name of ROM bytes that a view maps to work RAM, at their place in the
/// ROM, where they are data.
pub(crate) const COPY_SOURCE: &str = "rom_copy_source";
/// Copied ranges a view may map.
const MAX_MAPS: usize = 32;
const MAX_ENTRIES: usize = 256;

/// ROM bytes the program copies to RAM and runs there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RamCopy {
    /// Offset of the first copied byte in the file.
    pub offset: u64,
    /// Where it is copied to.
    pub address: u64,
    pub size: u64,
}

fn number(text: &str, what: &str) -> Result<u64> {
    let text = text.trim().replace('_', "");
    match text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        Some(hex) => u64::from_str_radix(hex, 16),
        None => text.parse(),
    }
    .with_context(|| format!("invalid {what} {text:?}"))
}

/// `ROM:RAM:SIZE`, checked against a `length`-byte image: ROM is an address
/// in the first cartridge window, RAM one in EWRAM or IWRAM, all word
/// aligned, and both ranges lie inside.
fn parse_map(text: &str, length: u64) -> Result<RamCopy> {
    let parts = text.split(':').collect::<Vec<_>>();
    let [rom, ram, size] = parts[..] else {
        bail!("invalid map {text:?}: write ROM_ADDRESS:RAM_ADDRESS:SIZE");
    };
    let rom = number(rom, "map ROM address")?;
    let address = number(ram, "map RAM address")?;
    let size = number(size, "map size")?;
    ensure!(
        size != 0
            && [rom, address, size]
                .iter()
                .all(|value| value.is_multiple_of(4)),
        "map {text:?}: the addresses and the size must be multiples of 4, and the size not zero"
    );
    let offset = rom
        .checked_sub(gba::ROM_BASE)
        .filter(|offset| {
            *offset >= gba::HEADER_SIZE as u64
                && offset.checked_add(size).is_some_and(|end| end <= length)
        })
        .with_context(|| {
            format!(
                "map {text:?}: the ROM range must lie after the header in 0x{:x}..0x{:x}",
                gba::ROM_BASE + gba::HEADER_SIZE as u64,
                gba::ROM_BASE + length
            )
        })?;
    ensure!(
        gba::REGIONS
            .iter()
            .filter(|region| matches!(region.name, "ewram" | "iwram"))
            .any(|region| {
                address >= region.start
                    && address
                        .checked_add(size)
                        .is_some_and(|end| end <= region.end)
            }),
        "map {text:?}: the RAM range must lie in EWRAM (0x2000000..0x2040000) or IWRAM \
         (0x3000000..0x3008000)"
    );
    Ok(RamCopy {
        offset,
        address,
        size,
    })
}

/// `ADDRESS[:arm|:thumb]`. Without a mode, bit 0 selects it as `BX` does.
fn parse_entry(text: &str) -> Result<(u64, ArmMode)> {
    let (address, mode) = match text.rsplit_once(':') {
        Some((address, "arm")) => (address, Some(ArmMode::Arm)),
        Some((address, "thumb")) => (address, Some(ArmMode::Thumb)),
        Some(_) => bail!("invalid entry {text:?}: write ADDRESS, ADDRESS:arm or ADDRESS:thumb"),
        None => (text, None),
    };
    let address = number(address, "entry")?;
    let mode = mode.unwrap_or(if address & 1 != 0 {
        ArmMode::Thumb
    } else {
        ArmMode::Arm
    });
    let start = if mode == ArmMode::Thumb {
        address & !1
    } else {
        address
    };
    ensure!(
        mode == ArmMode::Thumb || start.is_multiple_of(4),
        "entry {text:?} is not word aligned: an ARM function starts at a multiple of 4, a Thumb \
         one is written with bit 0 set or as ADDRESS:thumb"
    );
    Ok((start, mode))
}

/// The segments of a view of a multiboot program: as those of a cartridge,
/// in work RAM, which the program may write.
fn multiboot_segments(length: u64) -> Vec<ViewSegment> {
    gba::rom_parts(length)
        .into_iter()
        .map(|(name, offset, size, executable)| ViewSegment {
            name: name.replace("rom", "multiboot"),
            address: gba::MULTIBOOT_BASE + offset,
            file_offset: offset,
            file_size: size,
            memory_size: size,
            executable,
            writable: true,
        })
        .collect()
}

/// The segments of a view: the ROM, with the source of every copy marked as
/// data there, and each copy at its run address.
fn segments(length: u64, copies: &[RamCopy]) -> Vec<ViewSegment> {
    let mut sources = copies
        .iter()
        .map(|copy| copy.offset..copy.offset + copy.size)
        .collect::<Vec<_>>();
    sources.sort_by_key(|range| (range.start, range.end));
    let mut result = Vec::new();
    let mut rom = |name: &str, start: u64, end: u64, executable: bool| {
        if start < end {
            result.push(ViewSegment {
                name: name.to_owned(),
                address: gba::ROM_BASE + start,
                file_offset: start,
                file_size: end - start,
                memory_size: end - start,
                executable,
                writable: false,
            });
        }
    };
    for (name, offset, size, executable) in gba::rom_parts(length) {
        if name != "rom" {
            rom(name, offset, offset + size, executable);
            continue;
        }
        let mut cursor = offset;
        for source in &sources {
            rom("rom", cursor, source.start, true);
            rom(COPY_SOURCE, cursor.max(source.start), source.end, false);
            cursor = cursor.max(source.end);
        }
        rom("rom", cursor, offset + size, true);
    }
    for (index, copy) in copies.iter().enumerate() {
        let region = gba::region_at(copy.address).map_or("ram", |region| region.name);
        result.push(ViewSegment {
            name: format!("{region}_copy_{index}"),
            address: copy.address,
            file_offset: copy.offset,
            file_size: copy.size,
            memory_size: copy.size,
            executable: true,
            writable: true,
        });
    }
    result
}

/// Whether `path` is recognized as a cartridge image.
pub(crate) fn file_is_rom(path: &Path) -> bool {
    gba::is_rom_file(path)
}

/// Inspect a ROM and, with a `selection` (the store and the ROM's binary
/// ID), pin a view of it with the copies and entries the user names.
pub(crate) fn firmware(
    path: &Path,
    base: Option<u64>,
    maps: &[String],
    entries: &[String],
    selection: Option<(&Path, &str)>,
) -> Result<Value> {
    let mut file = File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let length = file.metadata()?.len();
    let header = gba::read_header(&mut file, length)?.with_context(|| {
        format!(
            "a GBA ROM holds a {}-byte header and at most {} bytes; this file has {length}",
            gba::HEADER_SIZE,
            gba::MAX_ROM_BYTES
        )
    })?;
    ensure!(maps.len() <= MAX_MAPS, "at most {MAX_MAPS} maps");
    ensure!(
        entries.len() <= MAX_ENTRIES,
        "at most {MAX_ENTRIES} entries"
    );
    let mut copies = maps
        .iter()
        .map(|text| parse_map(text, length))
        .collect::<Result<Vec<_>>>()?;
    copies.sort_by_key(|copy| copy.address);
    copies.dedup();
    ensure!(
        copies
            .windows(2)
            .all(|pair| pair[0].address + pair[0].size <= pair[1].address),
        "two maps overlap in RAM"
    );
    let base = base.unwrap_or(gba::ROM_BASE);
    let segments = match base {
        gba::ROM_BASE => segments(length, &copies),
        gba::MULTIBOOT_BASE => {
            ensure!(
                copies.is_empty(),
                "--map copies from the cartridge, which a multiboot program (--base 0x{base:x}) \
                 does not have"
            );
            ensure!(
                gba::region_at(base + length - 1).is_some_and(|region| region.name == "ewram"),
                "a multiboot program fits in the 256 KiB of work RAM at 0x{base:x}; this file has \
                 {length} bytes"
            );
            multiboot_segments(length)
        }
        _ => bail!(
            "a GBA image runs at 0x{:x} (a cartridge, the default) or 0x{:x} (a multiboot \
             program), not at 0x{base:x}",
            gba::ROM_BASE,
            gba::MULTIBOOT_BASE
        ),
    };
    let mut view_entries = Vec::<ViewEntry>::new();
    for text in entries {
        let (address, mode) = parse_entry(text)?;
        ensure!(
            !(base..base + 4).contains(&address) || (address == base && mode == ArmMode::Arm),
            "entry {text:?}: the console enters 0x{base:x} in ARM state"
        );
        let size = if mode == ArmMode::Thumb { 2 } else { 4 };
        ensure!(
            segments.iter().any(|segment| {
                segment.executable
                    && address >= segment.address
                    && address
                        .checked_add(size)
                        .is_some_and(|end| end <= segment.address + segment.file_size)
            }),
            "entry {text:?} is not in the ROM's code or a mapped copy"
        );
        match view_entries.iter().find(|entry| entry.address == address) {
            Some(known) => ensure!(
                known.mode == Some(mode),
                "entry 0x{address:x} is given as both ARM and Thumb"
            ),
            None => view_entries.push(ViewEntry {
                address,
                name: "user_entry".to_owned(),
                slot: None,
                mode: Some(mode),
            }),
        }
    }
    let mut entry = header.entry_target.map(|_| base);
    if base == gba::MULTIBOOT_BASE {
        // The BIOS enters what it received over the link cable behind the
        // cartridge header, by the ARM branch there. The first word leads
        // to the program too, but the BIOS overwrites it.
        let mut word = [0; 4];
        let branch = file
            .seek(SeekFrom::Start(gba::MULTIBOOT_ENTRY))
            .and_then(|_| file.read_exact(&mut word))
            .is_ok()
            && word[3] == 0xea;
        let start = base + gba::MULTIBOOT_ENTRY;
        if branch {
            ensure!(
                view_entries
                    .iter()
                    .all(|known| known.address != start || known.mode == Some(ArmMode::Arm)),
                "the console enters 0x{start:x} in ARM state"
            );
            view_entries.retain(|known| known.address != start);
            if entry.is_some() && !view_entries.iter().any(|known| known.address == base) {
                view_entries.push(ViewEntry {
                    address: base,
                    name: "header_entry".to_owned(),
                    slot: None,
                    mode: Some(ArmMode::Arm),
                });
            }
            entry = Some(start);
        }
    }
    ensure!(
        selection.is_none() || entry.is_some() || !view_entries.is_empty(),
        "the first word is not an ARM branch into the ROM, so there is no entry: name one with \
         --entry"
    );
    let label = match header.title.text.as_str() {
        "" => "Game Boy Advance ROM".to_owned(),
        title => format!("Game Boy Advance ROM {title}"),
    };
    let mut report = json!({
        "status": "complete",
        "payload_kind": "gba_rom",
        "input_size": length,
        "payload_size": length,
        "origin": {"container": "raw", "transform": "none"},
        "gba": gba::report(&mut file, header, length)?,
    });
    if base == gba::MULTIBOOT_BASE {
        report["load_address"] = json!({"address": base, "entry": entry, "state": "user_supplied"});
        // It is mapped where the program says it runs.
        if let Some(gba) = report["gba"].as_object_mut() {
            gba.remove("load_address_warning");
        }
    }
    if !copies.is_empty() {
        report["ram_copies"] = copies
            .iter()
            .map(|copy| {
                json!({
                    "rom_address": gba::ROM_BASE + copy.offset,
                    "file_offset": copy.offset,
                    "run_address": copy.address,
                    "size": copy.size,
                    "state": "user_supplied",
                })
            })
            .collect();
    }
    let Some((root, parent_id)) = selection else {
        return Ok(report);
    };
    let stated = if base == gba::ROM_BASE {
        "platform"
    } else {
        "user_supplied"
    };
    let view = RawFirmwareView {
        version: 1,
        parent_binary_id: parent_id.to_ascii_lowercase(),
        label,
        architecture: gba::ARCHITECTURE.to_owned(),
        entry,
        entry_mode: Some(ArmMode::Arm),
        base: Some(base),
        base_state: stated.to_owned(),
        base_confidence: stated.to_owned(),
        layout_state: if copies.is_empty() {
            "platform"
        } else {
            "user_supplied"
        }
        .to_owned(),
        segments,
        entries: view_entries,
        abi: None,
        platform: Some(gba::FORMAT.to_owned()),
        container: None,
    };
    let mut published = publish_view(root, view, report)?.2;
    published["next_steps"] = json!([
        "Use this binary_id with find/decompile/xrefs/callers/sweep like any other image.",
        "Code copied to work RAM is analysed only where --map maps it; --entry names code the \
         sweep does not find."
    ]);
    Ok(published)
}

/// What an analysis of a view says about it.
pub(crate) fn warnings(view: &RawFirmwareView) -> Vec<String> {
    let mut warnings = vec![gba::CODE_AND_DATA_WARNING.to_owned()];
    if view.base == Some(gba::MULTIBOOT_BASE) {
        warnings.push(
            "the user mapped this image in work RAM, where the BIOS puts a multiboot program: \
             the program may write any of it, so only literal pool words that the function \
             itself does not write are read as constants"
                .to_owned(),
        );
        return warnings;
    }
    let copies = view
        .segments
        .iter()
        .filter(|segment| segment.address < gba::ROM_BASE)
        .map(|segment| {
            format!(
                "0x{:x}..0x{:x} holds ROM bytes from 0x{:x}",
                segment.address,
                segment.address.saturating_add(segment.memory_size),
                gba::ROM_BASE.saturating_add(segment.file_offset)
            )
        })
        .collect::<Vec<_>>();
    if copies.is_empty() {
        warnings.push(gba::RAM_CODE_WARNING.to_owned());
    } else {
        warnings.push(format!(
            "the user mapped code copied to work RAM: {}. That the program copies these bytes \
             there unchanged is not verified",
            copies.join("; ")
        ));
    }
    warnings
}

#[cfg(test)]
#[path = "gba_view_tests.rs"]
mod tests;
