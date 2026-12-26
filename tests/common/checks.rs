//! One invariant check per parser family. Each check takes the raw input
//! bytes, drives every public entry point that accepts them, and returns
//! whether the input was accepted or explicitly rejected. `Err` is an
//! invariant violation.
//!
//! The in-tree mutation harness (`tests/hostile_inputs.rs`) and the
//! cargo-fuzz targets (`fuzz/`) run exactly these functions.

use std::{fs, io::Cursor, io::Write, path::Path};

use zword::{
    analysis::{self, Limits},
    apfs,
    artifact::{self, ArtifactKind},
    clr, dex,
    discovery::{self, DiscoveryLimits},
    dmg, dyld_cache, dyld_view, fileset_view, hfs,
    image::Image,
    img4, img4_decode, ipsw, jvm, jvm_store, jvm_sweep, macho_fileset, macho_slice_view,
    pe_metadata, slb2, store, wasm,
};

use super::{Outcome, Scratch, Seed, Verdict, bounded, classify, corpus, merge, remove_tree};

/// A named parser family with its corpus and invariant check.
pub struct Family {
    pub name: &'static str,
    pub seeds: fn() -> Vec<Seed>,
    pub check: fn(&Scratch, &[u8]) -> Verdict,
    /// Random iterations of the in-tree harness at scale 1.
    pub iterations: u64,
    /// Integrity fix-up and the percentage of mutated inputs it applies to.
    pub fixup: Option<(fn(&mut Vec<u8>), u32)>,
    /// Whether every unmutated corpus entry must be accepted.
    pub seeds_must_be_accepted: bool,
}

const fn family(
    name: &'static str,
    seeds: fn() -> Vec<Seed>,
    check: fn(&Scratch, &[u8]) -> Verdict,
    iterations: u64,
) -> Family {
    Family {
        name,
        seeds,
        check,
        iterations,
        fixup: None,
        seeds_must_be_accepted: true,
    }
}

/// Every parser family, in the order the documentation lists them.
pub fn families() -> Vec<Family> {
    vec![
        family("elf", corpus::elf_seeds, check_native, 1_400),
        family("go_pclntab", corpus::go_seeds, check_native, 1_000),
        family("pe", corpus::pe_seeds, check_pe, 1_000),
        family("i64", i64_seeds, check_i64, 1_000),
        family("i64_file", i64_file_seeds, check_i64_file, 600),
        family("managed_pe", corpus::managed_seeds, check_managed_pe, 1_000),
        family("macho", corpus::macho_seeds, check_native, 1_200),
        family("fat_macho", corpus::fat_seeds, check_fat_macho, 1_000),
        family("macho_fileset", corpus::fileset_seeds, check_fileset, 1_200),
        family("dyld_cache", corpus::dyld_seeds, check_dyld_cache, 1_200),
        family(
            "dyld_split",
            corpus::dyld_split_seeds,
            check_dyld_split,
            1_000,
        ),
        family("zip", corpus::zip_seeds, check_zip, 800),
        Family {
            seeds_must_be_accepted: true,
            ..family("jvm_archive", jvm_archive_seeds, check_jvm_archive, 200)
        },
        family("img4", corpus::img4_seeds, check_img4, 20_000),
        family("dmg", corpus::dmg_seeds, check_dmg, 8_000),
        family(
            "dmg_block_map",
            dmg_block_map_seeds,
            check_dmg_block_map,
            8_000,
        ),
        family("hfs", corpus::hfs_seeds, check_hfs, 6_000),
        Family {
            // Most mutations break the per-block Fletcher-64 checksum and
            // are rejected early. Resealing most inputs sends the rest into
            // the object map, B-tree and catalog readers.
            fixup: Some((corpus::apfs_reseal, 85)),
            ..family("apfs", corpus::apfs_seeds, check_apfs, 4_000)
        },
        family("slb2", corpus::slb2_seeds, check_slb2, 20_000),
        family("gba", corpus::gba_seeds, check_native, 1_200),
        family("dex", corpus::dex_seeds, check_dex, 20_000),
        family("jvm_class", corpus::jvm_seeds, check_jvm_class, 20_000),
        family("wasm", corpus::wasm_seeds, check_wasm, 1_500),
        Family {
            // The magic strings of the two derived descriptor kinds are not
            // part of the public interface, so only the dyld descriptor is
            // known to be a valid seed.
            seeds_must_be_accepted: false,
            ..family("descriptor_views", view_seeds, check_views, 1_500)
        },
        Family {
            // Truncated container prefixes are intentionally not all valid.
            seeds_must_be_accepted: false,
            ..family("artifact_dispatch", dispatch_seeds, check_dispatch, 1_500)
        },
    ]
}

pub fn family_named(name: &str) -> Family {
    families()
        .into_iter()
        .find(|family| family.name == name)
        .unwrap_or_else(|| panic!("unknown parser family {name}"))
}

fn i64_seeds() -> Vec<Seed> {
    let mut id0 = vec![0; 128];
    id0[4..6].copy_from_slice(&128u16.to_le_bytes());
    id0[19..29].copy_from_slice(b"B-tree v2\0");
    let mut id1 = vec![0; 8192];
    id1[..4].copy_from_slice(b"VA*\0");
    id1[4..8].copy_from_slice(&3u32.to_le_bytes());
    id1[12..16].copy_from_slice(&2048u32.to_le_bytes());
    id1[16..20].copy_from_slice(&1u32.to_le_bytes());
    let mut til = b"IDATIL".to_vec();
    til.extend(0x12u32.to_le_bytes());
    til.extend(0x10u32.to_le_bytes());
    til.extend([0, 0, 0, 0, 4, 1, 0, 0]);
    til.extend([0; 8]);
    til.extend(3u32.to_le_bytes());
    til.extend([0; 8]);
    vec![
        Seed::new("id0", id0),
        Seed::new("id1", id1),
        Seed::new("til", til),
    ]
}

fn check_i64(_: &Scratch, bytes: &[u8]) -> Verdict {
    Ok(if zword::i64::fuzz_sections(bytes) {
        Outcome::Accepted
    } else {
        Outcome::Rejected
    })
}

/// A 64-bit IDA database (format 6): ID0 is one B-tree leaf of `records`,
/// ID1 one range of 16 addresses at 0x1000, and `til` the optional TIL.
fn i64_database(records: &[(Vec<u8>, Vec<u8>)], til: Option<&[u8]>, zlib: bool) -> Vec<u8> {
    const PAGE: usize = 1024;
    let mut id0 = vec![0; 2 * PAGE];
    id0[4..6].copy_from_slice(&(PAGE as u16).to_le_bytes());
    id0[6..10].copy_from_slice(&1u32.to_le_bytes());
    id0[10..14].copy_from_slice(&(records.len() as u32).to_le_bytes());
    id0[14..18].copy_from_slice(&1u32.to_le_bytes());
    id0[19..29].copy_from_slice(b"B-tree v2\0");
    let leaf = &mut id0[PAGE..];
    leaf[4..6].copy_from_slice(&(records.len() as u16).to_le_bytes());
    let mut at = (records.len() + 2) * 6;
    for (slot, (key, value)) in records.iter().enumerate() {
        let entry = 6 + slot * 6;
        leaf[entry + 4..entry + 6].copy_from_slice(&(at as u16).to_le_bytes());
        for part in [key, value] {
            leaf[at..at + 2].copy_from_slice(&(part.len() as u16).to_le_bytes());
            leaf[at + 2..at + 2 + part.len()].copy_from_slice(part);
            at += 2 + part.len();
        }
    }
    assert!(at <= PAGE, "ID0 seed records exceed one page");
    let mut id1 = vec![0; 2 * 0x2000];
    id1[..4].copy_from_slice(b"VA*\0");
    id1[4..8].copy_from_slice(&3u32.to_le_bytes());
    id1[8..12].copy_from_slice(&1u32.to_le_bytes());
    id1[12..16].copy_from_slice(&2048u32.to_le_bytes());
    id1[16..20].copy_from_slice(&2u32.to_le_bytes());
    id1[20..28].copy_from_slice(&0x1000u64.to_le_bytes());
    id1[28..36].copy_from_slice(&0x1010u64.to_le_bytes());
    for (index, flag) in id1[0x2000..0x2040]
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .enumerate()
    {
        *flag = (0x100 | (0x90 + index as u32)).to_le_bytes();
    }
    let mut data = vec![0; 96];
    data[..4].copy_from_slice(b"IDA2");
    data[26..30].copy_from_slice(b"\xdd\xcc\xbb\xaa");
    data[30..32].copy_from_slice(&6u16.to_le_bytes());
    for (field, section) in [(6, Some(&id0[..])), (14, Some(&id1[..])), (48, til)] {
        let Some(section) = section else { continue };
        let offset = data.len() as u64;
        data[field..field + 8].copy_from_slice(&offset.to_le_bytes());
        let stored = if zlib {
            let mut writer =
                flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
            writer.write_all(section).unwrap();
            writer.finish().unwrap()
        } else {
            section.to_vec()
        };
        data.push(if zlib { 2 } else { 0 });
        data.extend((stored.len() as u64).to_le_bytes());
        data.extend(stored);
    }
    data
}

/// A TIL with a typedef, a structure and a two-link ordinal alias to it.
fn i64_til() -> Vec<u8> {
    fn record(name: &[u8], ordinal: u64, ty: &[u8], fields: &[u8], storage: u8) -> Vec<u8> {
        let mut out = u32::MAX.to_le_bytes().to_vec();
        out.extend(name);
        out.push(0);
        out.extend(ordinal.to_le_bytes());
        for part in [ty, b"", fields, b""] {
            out.extend(part);
            out.push(0);
        }
        out.push(storage);
        out
    }
    let mut records = record(b"Word", 1, &[0x25], b"", 1);
    records.extend(record(
        b"Pair",
        2,
        &[0x0d, 17, 0x17, 0x3d, 3, b'#', 4],
        b"\x02a\x02b",
        0,
    ));
    records.extend(record(b"PairPtr", 5, &[0x0a, 0x0d, 1, 3, b'#', 3], b"", 1));
    let mut til = b"IDATIL".to_vec();
    til.extend(0x12u32.to_le_bytes());
    til.extend(0x30u32.to_le_bytes());
    til.extend([0, 0, 0, 0, 4, 1, 0, 0]);
    til.extend([0; 8]);
    til.extend(8u32.to_le_bytes());
    for (source, destination) in [(3u32, 2u32), (4, 1)] {
        til.extend(source.to_le_bytes());
        til.extend(destination.to_le_bytes());
    }
    til.extend(u32::MAX.to_le_bytes());
    til.extend(3u32.to_le_bytes());
    til.extend((records.len() as u32).to_le_bytes());
    til.extend(records);
    til
}

fn i64_file_seeds() -> Vec<Seed> {
    let node = 0xff00_0000_0000_0001u64;
    let netnode = |address: u64, tag: u8, index: Option<u64>| {
        let mut key = vec![b'.'];
        key.extend(address.to_be_bytes());
        key.push(tag);
        key.extend(index.map(u64::to_be_bytes).into_iter().flatten());
        key
    };
    let records = vec![
        (b"N$ funcs".to_vec(), node.to_le_bytes().to_vec()),
        // 0x1000 + 0x8, flags 0; 0x1008 + 0x4, a tail chunk (0x8000).
        (netnode(node, b'S', Some(0x1000)), vec![0x90, 0, 0, 8, 0, 0]),
        (
            netnode(node, b'S', Some(0x1008)),
            vec![0x90, 8, 0, 4, 0, 0xc0, 0x80, 0],
        ),
        (netnode(0x1000, b'N', None), b"entry\0".to_vec()),
        (netnode(0x100c, b'N', None), b"label\0".to_vec()),
    ];
    vec![
        Seed::new("database", i64_database(&records, Some(&i64_til()), false)),
        Seed::new("zlib", i64_database(&records, Some(&i64_til()), true)),
        Seed::new("no_til", i64_database(&records[..1], None, false)),
    ]
}

/// Query every section of a whole database file, as the CLI's path-only
/// form does: the header, section reads (stored and zlib), the ID0, ID1 and
/// TIL parsers, and function, name and type decoding.
fn check_i64_file(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.i64", bytes);
    let mut shared = zword::i64::Inventory::default();
    let mut verdicts = Vec::new();
    for section in ["ranges", "flags", "records", "functions", "names", "types"] {
        for (offset, limit) in [(0, 256), (1, 1)] {
            let alone = zword::i64::query(&path, section, offset, limit);
            let reused = shared.query(&path, section, offset, limit);
            match (&alone, &reused) {
                (Ok(a), Ok(b)) if a != b => {
                    return Err(format!("{section}: a reused inventory answers differently"));
                }
                (Ok(_), Err(_)) | (Err(_), Ok(_)) => {
                    return Err(format!(
                        "{section}: a reused inventory disagrees on failure"
                    ));
                }
                _ => {}
            }
            if let Ok(page) = &alone {
                i64_page(page, section, limit)?;
            }
            verdicts.push(classify(&alone));
        }
    }
    if fs::read(&path).map_err(|error| error.to_string())? != bytes {
        return Err("the i64 reader changed its input".into());
    }
    merge(verdicts)
}

fn i64_page(page: &serde_json::Value, section: &str, limit: usize) -> Result<(), String> {
    if page["source"] != "ida_database" || page["section"] != section {
        return Err(format!("{section}: page does not say it is database data"));
    }
    let rows = page["rows"]
        .as_array()
        .ok_or_else(|| format!("{section}: page has no rows"))?;
    if rows.len() > limit {
        return Err(format!("{section}: {} rows for limit {limit}", rows.len()));
    }
    if page["partial"] == true
        && page["partial_reasons"]
            .as_array()
            .is_none_or(|reasons| reasons.is_empty())
    {
        return Err(format!("{section}: partial page without a reason"));
    }
    if matches!(section, "functions" | "names")
        && rows
            .iter()
            .any(|row| row["observation"] != "database_claim" && row["truncated"] != true)
    {
        return Err(format!("{section}: row not labelled as a database claim"));
    }
    let size = serde_json::to_vec(page)
        .map_err(|error| error.to_string())?
        .len();
    if size > 600 * 1024 {
        return Err(format!("{section}: page exceeds its response bound"));
    }
    Ok(())
}

/// A writer that records when a parser emits more than its declared output
/// bound, and that never holds any of the output.
pub struct BoundedSink {
    pub written: u64,
    limit: u64,
    exceeded: bool,
}

impl BoundedSink {
    pub fn new(limit: u64) -> Self {
        Self {
            written: 0,
            limit,
            exceeded: false,
        }
    }

    pub fn check(&self, what: &str) -> Result<(), String> {
        if self.exceeded {
            return Err(format!(
                "{what} wrote more than its {} byte output bound",
                self.limit
            ));
        }
        Ok(())
    }
}

impl Write for BoundedSink {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.written += bytes.len() as u64;
        if self.written > self.limit {
            self.exceeded = true;
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Classify a serialized report by its explicit `status` field.
fn by_status<T: serde::Serialize, E>(result: &Result<T, E>) -> Verdict {
    let Ok(value) = result else {
        return Ok(Outcome::Rejected);
    };
    bounded(value)?;
    let json = serde_json::to_value(value).map_err(|error| error.to_string())?;
    Ok(
        match json.get("status").and_then(|status| status.as_str()) {
            Some("failed" | "unsupported") => Outcome::Rejected,
            _ => Outcome::Accepted,
        },
    )
}

/// Classify a probe that answers `None` for an unrecognized input.
fn optional<T, E>(result: Result<Option<T>, E>) -> Verdict {
    Ok(match result {
        Ok(Some(_)) => Outcome::Accepted,
        _ => Outcome::Rejected,
    })
}

/// Classify a whole-artifact inspection: an unknown kind, or a recognized
/// container whose report is failed or unsupported, counts as a rejection.
fn inspected(result: &anyhow::Result<artifact::ArtifactInfo>) -> Verdict {
    let Ok(info) = result else {
        return Ok(Outcome::Rejected);
    };
    bounded(info)?;
    let json = serde_json::to_value(info).map_err(|error| error.to_string())?;
    let rejected = info.kind == ArtifactKind::Unknown
        || json.as_object().is_some_and(|fields| {
            fields.values().any(|value| {
                matches!(
                    value.get("status").and_then(|status| status.as_str()),
                    Some("failed" | "unsupported")
                )
            })
        });
    Ok(if rejected {
        Outcome::Rejected
    } else {
        Outcome::Accepted
    })
}

pub const DISCOVERY: DiscoveryLimits = DiscoveryLimits {
    max_candidates: 64,
    max_instructions: 2_000,
    max_scan_bytes: 4_096,
};

/// Invariants for an opened native image, whatever the container.
fn check_image(image: &Image, file_len: u64) -> Verdict {
    for segment in &image.info.segments {
        if segment.file_size != 0 && image.dyld_warnings().is_empty() {
            let end = segment
                .file_offset
                .checked_add(segment.file_size)
                .ok_or("segment file range overflows")?;
            if end > file_len {
                return Err(format!(
                    "segment claims file bytes {:#x}..{end:#x} beyond the {file_len} byte file",
                    segment.file_offset
                ));
            }
        }
        if let Ok(page) = image.read_mapped_prefix(segment.address, 64)
            && (page.bytes.is_empty() || page.bytes.len() > 64)
        {
            return Err("mapped prefix read ignored its limit".into());
        }
        let _ = image.read_mapped_bytes(segment.address.wrapping_add(segment.memory_size), 16);
        let _ = image.is_executable_address(segment.address);
    }
    if let Some(entry) = image.info.entry {
        if let Ok(code) = image.read_code(entry, 64)
            && code.len() > 64
        {
            return Err("code read ignored its limit".into());
        }
        if image.is_encrypted_address(entry) && image.read_code(entry, 16).is_ok() {
            return Err("encrypted bytes were returned as code".into());
        }
        if image.is_executable_address(entry) && analysis::supports(image) {
            let graph = analysis::analyze_function(
                image,
                entry,
                Limits {
                    max_instructions: 256,
                    max_blocks: 64,
                },
            );
            classify(&graph)?;
        }
    }
    if let Some(encryption) = &image.info.encryption {
        // A code read that starts in clear bytes must stop before the first
        // ciphertext byte, wherever the range begins inside a segment.
        for segment in &image.info.segments {
            let Some(delta) = encryption.file_offset.checked_sub(segment.file_offset) else {
                continue;
            };
            let Some(boundary) = segment.address.checked_add(delta) else {
                continue;
            };
            for back in [1_u64, 4, 16, 63] {
                let start = boundary.wrapping_sub(back);
                if let Ok(code) = image.read_code(start, 64)
                    && (0..code.len() as u64)
                        .any(|index| image.is_encrypted_address(start.wrapping_add(index)))
                {
                    return Err(format!(
                        "a code read at {start:#x} returned encrypted bytes past {boundary:#x}"
                    ));
                }
            }
        }
    }
    let found = discovery::discover(image, DISCOVERY);
    bounded(&found)?;
    if found.candidates.len() > DISCOVERY.max_candidates {
        return Err("discovery ignored its candidate limit".into());
    }
    if image.info.encryption.is_some() && found.status == discovery::DiscoveryStatus::Complete {
        return Err("an encrypted image was reported as completely discovered".into());
    }
    Ok(Outcome::Accepted)
}

/// `inspect` must classify a file with a native magic without a hard error:
/// either an image layout, a universal table, a fileset or cache report, or
/// an explicit unsupported state.
fn check_native_inspect(path: &Path) -> Verdict {
    let Ok(kind) = artifact::kind(path) else {
        return Ok(Outcome::Rejected);
    };
    let info = artifact::inspect_page(path, 0, 16);
    if matches!(
        kind,
        ArtifactKind::Elf
            | ArtifactKind::Pe
            | ArtifactKind::MachO
            | ArtifactKind::MachOFileset
            | ArtifactKind::DyldCache
    ) {
        let info = info.map_err(|error| {
            format!("inspect returned a hard error for a recognized native image: {error:#}")
        })?;
        bounded(&info)?;
        let container = info.macho_fileset.is_some() || info.dyld_cache.is_some();
        let described = info.image.is_some() || info.fat.is_some() || container;
        if !described && info.image_status.is_none() {
            return Err("inspect reported neither an image nor an explicit state".into());
        }
        if let Some(status) = &info.image_status
            && (status.status != "unsupported" || status.reason.is_empty())
        {
            return Err("inspect reported an unexplained image state".into());
        }
        if container {
            // Fileset and cache reports carry their own explicit status.
            return inspected(&Ok(info));
        }
        return Ok(if described {
            Outcome::Accepted
        } else {
            Outcome::Rejected
        });
    }
    inspected(&info)
}

fn native(path: &Path, len: u64) -> Verdict {
    let inspected = check_native_inspect(path);
    let opened = match Image::open(path) {
        Ok(image) => check_image(&image, len),
        Err(_) => Ok(Outcome::Rejected),
    };
    merge([inspected, opened])
}

pub fn check_native(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    native(&path, bytes.len() as u64)
}

pub fn check_pe(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    merge([
        native(&path, bytes.len() as u64),
        by_status(&pe_metadata::read_imports(&path, 0, 64)),
        by_status(&pe_metadata::read_exports(&path, 0, 64)),
        by_status(&pe_metadata::delay_imports(&path, 0, 64)),
        by_status(&pe_metadata::read_exports(&path, 1, 1)),
    ])
}

pub fn check_managed_pe(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let mut verdicts = vec![by_status(&clr::inspect(bytes, 0, 64))];
    for token in [0x0600_0001_u32, 0x0600_0002, 0x0600_0003, 0, 0x0600_0000] {
        verdicts.push(by_status(&clr::instructions(bytes, token, 0, 64)));
        verdicts.push(by_status(&clr::control_flow(bytes, token, 0, 64)));
    }
    let _ = clr::is_managed_pe(bytes);
    let path = scratch.file("input.bin", bytes);
    verdicts.push(check_native_inspect(&path));
    verdicts.push(by_status(&artifact::read_cil_instructions(
        &path,
        0x0600_0002,
        0,
        16,
    )));
    merge(verdicts)
}

pub fn check_fat_macho(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    let mut verdicts = vec![check_native_inspect(&path)];
    for index in 0..3 {
        verdicts.push(match Image::open_macho_slice(&path, index) {
            Ok((image, slice)) => {
                if slice
                    .offset
                    .checked_add(slice.size)
                    .is_none_or(|end| end > bytes.len() as u64)
                {
                    return Err("selected slice extends beyond the file".into());
                }
                check_image(&image, bytes.len() as u64)
            }
            Err(_) => Ok(Outcome::Rejected),
        });
        verdicts.push(classify(&macho_slice_view::read_bytes(
            &path, index, 0, 256,
        )));
    }
    merge(verdicts)
}

pub fn check_fileset(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    let mut verdicts = vec![
        check_native_inspect(&path),
        by_status(&macho_fileset::inspect(&path, 0, 16)),
    ];
    for ordinal in 0..3 {
        verdicts.push(by_status(&macho_fileset::inspect_image(&path, ordinal)));
        verdicts.push(by_status(&macho_fileset::read_image_bytes(
            &path, ordinal, 0, 0, 256,
        )));
        verdicts.push(match Image::open_fileset_image(&path, ordinal) {
            Ok(image) => check_image(&image, bytes.len() as u64),
            Err(_) => Ok(Outcome::Rejected),
        });
    }
    merge(verdicts)
}

pub fn check_dyld_cache(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    let mut verdicts = vec![
        check_native_inspect(&path),
        by_status(&dyld_cache::inspect(&path, 0, 16)),
        by_status(&dyld_cache::inspect(&path, 1, 64)),
    ];
    for index in 0..3 {
        verdicts.push(by_status(&dyld_cache::inspect_image(&path, index)));
        verdicts.push(match Image::open_dyld_image(&path, index, &[]) {
            Ok(image) => check_image(&image, bytes.len() as u64),
            Err(_) => Ok(Outcome::Rejected),
        });
    }
    merge(verdicts)
}

/// A cache split over a primary file and two companions. The input is the
/// three files back to back. Companions are passed in the opposite order of
/// their references, because roles must come from the cache metadata.
pub fn check_dyld_split(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let part = |index: usize| {
        let start = (index * corpus::DYLD_FILE_BYTES).min(bytes.len());
        let end = ((index + 1) * corpus::DYLD_FILE_BYTES).min(bytes.len());
        // A trailing remainder belongs to the last file.
        if index == 2 {
            &bytes[start..]
        } else {
            &bytes[start..end]
        }
    };
    let primary = scratch.file("primary.bin", part(0));
    let text = scratch.file("text.bin", part(1));
    let data = scratch.file("data.bin", part(2));
    let companions = [data, text];
    let mut verdicts = vec![by_status(&dyld_cache::inspect(&primary, 0, 16))];
    for index in 0..2 {
        verdicts.push(by_status(&dyld_cache::inspect_image_with_subcaches(
            &primary,
            index,
            &companions,
        )));
        verdicts.push(match Image::open_dyld_image(&primary, index, &companions) {
            Ok(image) => check_image(&image, bytes.len() as u64),
            Err(_) => Ok(Outcome::Rejected),
        });
    }
    // A companion offered twice, or the primary offered as its own
    // companion, must be refused or ignored without looping.
    let twice = [companions[1].clone(), companions[1].clone()];
    let _ = dyld_cache::inspect_image_with_subcaches(&primary, 0, &twice);
    let own = [primary.clone(), companions[0].clone()];
    let _ = dyld_cache::inspect_image_with_subcaches(&primary, 0, &own);
    merge(verdicts)
}

pub fn check_zip(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.zip", bytes);
    let saved = scratch.path().join("saved");
    let mut verdicts = vec![
        inspected(&artifact::inspect_page(&path, 0, 16)),
        inspected(&artifact::inspect_page(&path, 1, 2)),
        classify(&ipsw::inventory(&path, 0, 16)),
    ];
    for index in [0, 1, 3] {
        let entry = artifact::materialize_zip_entry(&path, index, &saved, 4_096);
        if let Ok(entry) = &entry
            && entry.size > 4_096
        {
            return Err("materialized ZIP member exceeds its byte limit".into());
        }
        verdicts.push(classify(&entry));
    }
    let _ = fs::remove_dir_all(&saved);
    merge(verdicts)
}

fn jvm_archive_seeds() -> Vec<Seed> {
    let mut seeds: Vec<Seed> = corpus::zip_seeds()
        .into_iter()
        .filter(|seed| seed.name == "jar")
        .collect();
    seeds.extend(corpus::jvm_seeds().into_iter().take(2));
    seeds
}

/// The JAR and class inventory behind JVM sweeps reads ZIP directories,
/// member headers and every class prefix. It is reachable only through sweep
/// preparation, which needs a store snapshot of each input.
pub fn check_jvm_archive(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    static NEXT_STORE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let source = scratch.file("input.jar", bytes);
    let root = scratch.path().join(format!(
        "jvm-store-{}",
        NEXT_STORE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let prepared = (|| -> anyhow::Result<(Result<(), String>, bool)> {
        let snapshot = store::snapshot_input(&source, &root, 1 << 20)?;
        let cache = jvm_store::JvmInputCache::default();
        let progress =
            jvm_sweep::prepare_with_snapshot(&cache, &root, &snapshot.binary_id, &snapshot.path)?;
        Ok((
            bounded(&progress),
            progress.failed_classes != 0 || progress.unsupported_classes != 0,
        ))
    })();
    remove_tree(&root).map_err(|error| format!("removing the store: {error}"))?;
    match prepared {
        Ok((size, incomplete)) => size.map(|()| {
            if incomplete {
                Outcome::Rejected
            } else {
                Outcome::Accepted
            }
        }),
        Err(_) => Ok(Outcome::Rejected),
    }
}

pub fn check_img4(_: &Scratch, bytes: &[u8]) -> Verdict {
    let len = bytes.len() as u64;
    let mut source = Cursor::new(bytes);
    let probed = img4::probe(&mut source, 0, len);
    let inspected = img4::inspect_range(&mut source, 0, len, 64);
    const LIMIT: u64 = 1 << 20;
    let mut sink = BoundedSink::new(LIMIT);
    let decoded = img4_decode::decode_range(&mut source, 0, len, LIMIT, &mut sink);
    if decoded.is_ok() {
        sink.check("IMG4 payload decode")?;
    }
    // A nonzero offset must never read before it or past the range.
    let mut shifted = vec![0xa5_u8; 7];
    shifted.extend_from_slice(bytes);
    let mut shifted_source = Cursor::new(shifted.as_slice());
    let offset = img4::inspect_range(&mut shifted_source, 7, len, 8);
    if let (Ok(direct), Ok(moved)) = (&inspected, &offset)
        && moved.payload.offset != direct.payload.offset + 7
    {
        return Err("IMG4 payload offset does not follow the source offset".into());
    }
    merge([
        optional(probed),
        classify(&inspected),
        by_status(&decoded),
        classify(&offset),
    ])
}

pub fn check_dmg(_: &Scratch, bytes: &[u8]) -> Verdict {
    let mut source = Cursor::new(bytes);
    let probed = Ok(match dmg::probe(&mut source) {
        Ok(true) => Outcome::Accepted,
        _ => Outcome::Rejected,
    });
    let inspected = dmg::inspect(&mut source);
    let mut verdicts = vec![probed, by_status(&inspected)];
    for index in 0..2 {
        const LIMIT: u64 = 1 << 20;
        let mut sink = BoundedSink::new(LIMIT);
        let volume = dmg::materialize_volume(&mut source, &mut sink, index, LIMIT);
        if let Ok(volume) = &volume {
            sink.check("UDIF volume materialization")?;
            if volume.bytes_written != sink.written {
                return Err("UDIF volume reported a byte count it did not write".into());
            }
        }
        verdicts.push(classify(&volume));
    }
    merge(verdicts)
}

fn dmg_block_map_seeds() -> Vec<Seed> {
    let mut map = Vec::new();
    let _ = corpus::dmg_with_map(|decoded| map.clone_from(decoded));
    let len = map.len();
    vec![
        Seed::new("mish", map)
            .words(4..40, 4, true)
            .words(8..40, 8, true)
            .words(200..len, 4, true)
            .words(204 + 8..len, 8, true)
            .cuts(&[4, 8, 40, 200, 204, 244, 284, len - 40]),
    ]
}

/// The block map is base64 inside XML, so byte mutations of the container
/// rarely reach the run table. This family mutates the decoded map and
/// re-encodes it into the image.
pub fn check_dmg_block_map(scratch: &Scratch, map: &[u8]) -> Verdict {
    let image = corpus::dmg_with_map(|decoded| {
        decoded.clear();
        decoded.extend_from_slice(map);
    });
    check_dmg(scratch, &image)
}

pub fn check_hfs(_: &Scratch, bytes: &[u8]) -> Verdict {
    let len = bytes.len() as u64;
    let mut source = Cursor::new(bytes);
    let offset = corpus::HFS_VOLUME_OFFSET as u64;
    let Ok(Some(volume)) = hfs::probe(&mut source, offset, len.saturating_sub(offset)) else {
        return Ok(Outcome::Rejected);
    };
    bounded(&volume)?;
    let mut outcome = Outcome::Rejected;
    let mut cursor = None;
    // A cyclic leaf chain must end through the page budget, not by looping.
    for _ in 0..64 {
        let Ok(page) = hfs::inventory(&mut source, &volume, cursor, 8) else {
            break;
        };
        bounded(&page)?;
        if page.entries.len() > 8 {
            return Err("HFS inventory ignored its page limit".into());
        }
        outcome = Outcome::Accepted;
        for entry in &page.entries {
            const LIMIT: u64 = 64 * 1024;
            let mut sink = BoundedSink::new(LIMIT);
            let copied = hfs::copy_data_fork(&mut source, &volume, entry.locator, &mut sink, LIMIT);
            if let Ok(copied) = copied {
                sink.check("HFS data fork copy")?;
                if copied != sink.written {
                    return Err("HFS copy reported a byte count it did not write".into());
                }
            }
        }
        let Some(next) = page.next_cursor else {
            break;
        };
        cursor = Some(next);
    }
    Ok(outcome)
}

pub fn check_apfs(_: &Scratch, bytes: &[u8]) -> Verdict {
    let mut source = Cursor::new(bytes);
    let mut verdicts = vec![by_status(&apfs::inspect(&mut source))];
    for (volume, inode) in [(1026_u64, apfs::APFS_ROOT_INODE), (1026, 1028), (1, 2)] {
        let listing = apfs::list_directory(&mut source, volume, inode, 0, 16);
        if let Ok(listing) = &listing
            && listing.entries.len() > 16
        {
            return Err("APFS directory listing ignored its page limit".into());
        }
        verdicts.push(by_status(&listing));
    }
    const LIMIT: u64 = 64 * 1024;
    let mut sink = BoundedSink::new(LIMIT);
    let extracted = apfs::extract_file(&mut source, 1026, 1027, LIMIT, &mut sink);
    if extracted.is_ok() {
        sink.check("APFS file extraction")?;
    }
    verdicts.push(by_status(&extracted));
    verdicts.push(by_status(&apfs::file_extents(
        &mut source,
        1026,
        1027,
        0,
        16,
    )));
    merge(verdicts)
}

pub fn check_slb2(_: &Scratch, bytes: &[u8]) -> Verdict {
    let len = bytes.len() as u64;
    let first = slb2::inspect(&mut Cursor::new(bytes), len, 0, 16);
    let paged = slb2::inspect(&mut Cursor::new(bytes), len, 1, 1);
    // The caller supplies the length. A lie must not cause a read past it.
    let lied = slb2::inspect(&mut Cursor::new(bytes), len.wrapping_mul(3) + 512, 0, 16);
    merge([by_status(&first), by_status(&paged), by_status(&lied)])
}

pub fn check_dex(_: &Scratch, bytes: &[u8]) -> Verdict {
    let _ = dex::recognizes(bytes);
    let mut verdicts = vec![by_status(&Ok::<_, ()>(dex::inspect(bytes, 0, 16, 0, 16)))];
    for class in 0..2 {
        verdicts.push(by_status(&Ok::<_, ()>(dex::class_methods(
            bytes, class, 0, 16,
        ))));
        for method in 0..3 {
            let code = dex::method_code(bytes, class, method, 0, 64);
            if code
                .units
                .as_ref()
                .is_some_and(|page| page.items.len() > 64)
            {
                return Err("DEX code page ignored its limit".into());
            }
            verdicts.push(by_status(&Ok::<_, ()>(code)));
        }
    }
    merge(verdicts)
}

pub fn check_jvm_class(_: &Scratch, bytes: &[u8]) -> Verdict {
    let class = jvm::inspect_jvm(bytes, 0, 16);
    let mut verdicts = vec![classify(&class)];
    if let Ok(class) = &class {
        for method in &class.methods {
            if let Some(code) = &method.code {
                let page = jvm::decode_jvm(bytes, code, 0, 64);
                if let Ok(page) = &page
                    && page.instructions.len() > 64
                {
                    return Err("JVM instruction page ignored its limit".into());
                }
                verdicts.push(classify(&page));
            }
        }
    }
    for method in 0..2 {
        verdicts.push(classify(&jvm::method_jvm(bytes, method, 0, 64)));
    }
    merge(verdicts)
}

pub fn check_wasm(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.wasm", bytes);
    let mut verdicts = vec![by_status(&wasm::inspect(&path, 0, 16))];
    for index in 0..4 {
        verdicts.push(by_status(&wasm::function(&path, index, 0, 64)));
    }
    verdicts.push(inspected(&artifact::inspect_page(&path, 0, 16)));
    merge(verdicts)
}

fn view_seeds() -> Vec<Seed> {
    let mut seeds = corpus::view_seeds();
    // The other descriptor kinds share the layout: magic, digest, index.
    for (name, magic) in [("fileset-view", b"ZWFSV001"), ("slice-view", b"ZWMSV001")] {
        let mut bytes = magic.to_vec();
        bytes.extend([b'c'; 64]);
        bytes.extend(1_u64.to_le_bytes());
        seeds.push(Seed::new(name, bytes).le(8, &[72]).cuts(&[8, 72, 79]));
    }
    seeds
}

pub fn check_views(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.view", bytes);
    merge([
        optional(dyld_view::read(&path)),
        optional(fileset_view::read(&path)),
        optional(macho_slice_view::read(&path)),
        inspected(&artifact::inspect_page(&path, 0, 4)),
    ])
}

/// Every corpus entry, cut to its dispatch prefix, so mutations splice
/// structure across format families.
fn dispatch_seeds() -> Vec<Seed> {
    let mut seeds = Vec::new();
    for family in [
        corpus::elf_seeds(),
        corpus::pe_seeds(),
        corpus::managed_seeds(),
        corpus::macho_seeds(),
        corpus::fat_seeds(),
        corpus::fileset_seeds(),
        corpus::dyld_seeds(),
        corpus::zip_seeds(),
        corpus::img4_seeds(),
        corpus::dmg_seeds(),
        corpus::slb2_seeds(),
        corpus::gba_seeds(),
        corpus::dex_seeds(),
        corpus::jvm_seeds(),
        corpus::wasm_seeds(),
        corpus::view_seeds(),
        corpus::hfs_seeds(),
        corpus::apfs_seeds(),
    ] {
        seeds.extend(family);
    }
    // Only the dispatch prefix matters here. Drop the per-format annotations
    // so the deterministic phase stays proportional to the corpus size.
    for seed in &mut seeds {
        seed.fields.retain(|field| field.offset < 64);
        seed.cuts.retain(|&cut| cut < 64);
        seed.bytes.truncate(8 * 1024);
    }
    seeds
}

pub fn check_dispatch(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    check_native_inspect(&path)
}

/// Every check that applies to a real file of the given kind. Used for
/// mutation runs over real artifacts, whose structure is not annotated.
pub fn check_real(scratch: &Scratch, bytes: &[u8]) -> Verdict {
    let path = scratch.file("input.bin", bytes);
    let kind = artifact::kind(&path).map_err(|error| format!("kind failed: {error:#}"))?;
    match kind {
        ArtifactKind::Elf | ArtifactKind::MachO => merge([
            check_native(scratch, bytes),
            check_fat_macho(scratch, bytes),
        ]),
        ArtifactKind::Pe => merge([check_pe(scratch, bytes), check_managed_pe(scratch, bytes)]),
        ArtifactKind::Zip => merge([check_zip(scratch, bytes), check_jvm_archive(scratch, bytes)]),
        ArtifactKind::JavaClass => check_jvm_class(scratch, bytes),
        ArtifactKind::Dex => check_dex(scratch, bytes),
        ArtifactKind::Wasm => check_wasm(scratch, bytes),
        ArtifactKind::Img4 => check_img4(scratch, bytes),
        ArtifactKind::Dmg => check_dmg(scratch, bytes),
        ArtifactKind::Slb2 => check_slb2(scratch, bytes),
        ArtifactKind::Apfs => check_apfs(scratch, bytes),
        ArtifactKind::MachOFileset => check_fileset(scratch, bytes),
        ArtifactKind::DyldCache => check_dyld_cache(scratch, bytes),
        _ => check_dispatch(scratch, bytes),
    }
}
