//! Discovery of a PE32+ x64 exception directory larger than the readers of
//! sweep v124 read in full (sweep v129,
//! [`DiscoveryPolicy::pe_any_size_runtime_table`]).
//!
//! Before v129 discovery read the directory in one metadata read of at most
//! 8 MiB, so a directory of more than 699,050 rows was skipped whole, and one
//! row whose end is not after its start also skipped the whole table. The
//! images are generated here, so every expected answer follows from their
//! construction.

use std::collections::BTreeSet;
use std::io::Write;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;

const BASE: u64 = 0x1_4000_0000;
const TEXT: u32 = 0x1000;
/// `xor eax, eax; ret; int3`.
const FUNCTION: [u8; 4] = [0x31, 0xc0, 0xc3, 0xcc];
const FUNCTION_BYTES: u32 = FUNCTION.len() as u32;

fn put16(bytes: &mut [u8], at: usize, value: u16) {
    bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
}

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}

fn entry(ordinal: u32) -> u64 {
    BASE + u64::from(TEXT + ordinal * FUNCTION_BYTES)
}

/// A PE32+ x64 image of `rows` four-byte functions with one
/// `RUNTIME_FUNCTION` row each, all naming one unwind record without a
/// handler: `.text`, `.rdata` (the record) and `.pdata`. Row `i` declares
/// `[TEXT + 4i, TEXT + 4i + 3)` unless `edit` changes its begin and end RVAs.
fn image(rows: u32, edit: impl Fn(u32, &mut (u32, u32))) -> Vec<u8> {
    const OPTIONAL: usize = 0x98;
    const SECTION_TABLE: usize = OPTIONAL + 240;
    let align = |value: u32| value.next_multiple_of(0x1000);
    let text_size = align(rows * FUNCTION_BYTES);
    let rdata = TEXT + text_size;
    let rdata_size = 0x1000;
    let pdata = rdata + rdata_size;
    let pdata_size = align(rows * 12);
    // (name, RVA, size, characteristics)
    let sections = [
        (".text", TEXT, text_size, 0x6000_0020_u32),
        (".rdata", rdata, rdata_size, 0x4000_0040),
        (".pdata", pdata, pdata_size, 0x4000_0040),
    ];
    let mut offsets = Vec::new();
    let mut offset = 0x400_u32;
    for (_, _, size, _) in sections {
        offsets.push(offset);
        offset += size;
    }
    let mut bytes = vec![0_u8; offset as usize];
    bytes[..2].copy_from_slice(b"MZ");
    put32(&mut bytes, 0x3c, 0x80);
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    put16(&mut bytes, 0x84, 0x8664);
    put16(&mut bytes, 0x86, sections.len() as u16);
    put16(&mut bytes, 0x94, 240);
    put16(&mut bytes, 0x96, 0x2022); // executable, large address aware, DLL
    put16(&mut bytes, OPTIONAL, 0x20b);
    bytes[OPTIONAL + 24..OPTIONAL + 32].copy_from_slice(&BASE.to_le_bytes());
    put32(&mut bytes, OPTIONAL + 32, 0x1000);
    put32(&mut bytes, OPTIONAL + 36, 0x200);
    put32(&mut bytes, OPTIONAL + 56, pdata + pdata_size);
    put32(&mut bytes, OPTIONAL + 60, 0x400);
    put32(&mut bytes, OPTIONAL + 108, 16);
    for (index, ((name, rva, size, flags), offset)) in
        sections.into_iter().zip(&offsets).enumerate()
    {
        let header = SECTION_TABLE + 40 * index;
        bytes[header..header + name.len()].copy_from_slice(name.as_bytes());
        put32(&mut bytes, header + 8, size);
        put32(&mut bytes, header + 12, rva);
        put32(&mut bytes, header + 16, size);
        put32(&mut bytes, header + 20, *offset);
        put32(&mut bytes, header + 36, flags);
    }
    let directory = OPTIONAL + 112 + 8 * 3;
    put32(&mut bytes, directory, pdata);
    put32(&mut bytes, directory + 4, rows * 12);
    let (text_offset, rdata_offset, pdata_offset) = (
        offsets[0] as usize,
        offsets[1] as usize,
        offsets[2] as usize,
    );
    bytes[text_offset..text_offset + text_size as usize].fill(0xcc);
    for ordinal in 0..rows as usize {
        let at = text_offset + ordinal * FUNCTION_BYTES as usize;
        bytes[at..at + FUNCTION.len()].copy_from_slice(&FUNCTION);
    }
    // Version 1, no flags, no prologue, no unwind codes.
    bytes[rdata_offset] = 1;
    for ordinal in 0..rows {
        let at = pdata_offset + ordinal as usize * 12;
        let start = TEXT + ordinal * FUNCTION_BYTES;
        let mut range = (start, start + 3);
        edit(ordinal, &mut range);
        put32(&mut bytes, at, range.0);
        put32(&mut bytes, at + 4, range.1);
        put32(&mut bytes, at + 8, rdata);
    }
    bytes
}

struct Found {
    large: bool,
    index_limits: DiscoveryLimits,
    discovery: Discovery,
}

fn discover_bytes_with_tolerance(bytes: &[u8], any_size: bool, tolerant: bool) -> Found {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let path = std::env::temp_dir().join(format!(
        "zword-pe-any-size-discovery-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::File::create(&path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
    let image = Image::open(&path).unwrap();
    let found = Found {
        large: image.pe_x64_large_exception_directory(),
        index_limits: crate::function_index::discovery_limits(&image),
        discovery: discover_with_policy(
            &image,
            DiscoveryLimits::default(),
            DiscoveryPolicy {
                pe_any_size_runtime_table: any_size,
                pe_tolerant_runtime_table: tolerant,
                ..DiscoveryPolicy::CURRENT
            },
        ),
    };
    drop(image);
    let _ = std::fs::remove_file(&path);
    found
}

fn discover_bytes(bytes: &[u8], any_size: bool) -> Found {
    discover_bytes_with_tolerance(bytes, any_size, false)
}

/// The starts seeded from the exception directory.
fn table_seeds(discovery: &Discovery) -> BTreeSet<u64> {
    discovery
        .candidates
        .iter()
        .filter(|candidate| {
            candidate
                .evidence
                .iter()
                .any(|evidence| matches!(evidence, CandidateEvidence::PeExceptionDirectory { .. }))
        })
        .map(|candidate| candidate.address)
        .collect()
}

fn table_warnings(discovery: &Discovery) -> Vec<&str> {
    discovery
        .warnings
        .iter()
        .map(String::as_str)
        .filter(|warning| warning.starts_with("runtime function"))
        .collect()
}

#[test]
fn a_row_whose_end_is_not_after_its_start_is_left_out_not_the_table() {
    const ROWS: u32 = 40_000;
    // Row 100 ends before it starts, row 200 ends where it starts, row 300
    // is empty and row 301 starts where row 300 does.
    let bytes = image(ROWS, |ordinal, range| match ordinal {
        100 => range.1 = range.0 - 4,
        200 | 300 => range.1 = range.0,
        301 => range.0 -= FUNCTION_BYTES,
        _ => {}
    });
    let left_out = [100, 200, 300, 301].map(entry);

    let found = discover_bytes(&bytes, true);
    assert!(found.large);
    let seeds = table_seeds(&found.discovery);
    assert_eq!(seeds.len(), ROWS as usize - left_out.len());
    assert!(left_out.iter().all(|start| !seeds.contains(start)));
    assert!(seeds.contains(&entry(0)) && seeds.contains(&entry(ROWS - 1)));
    assert_eq!(
        table_warnings(&found.discovery),
        ["runtime function table rows not seeded: 3 empty or reversed, 1 sharing a start with one"]
    );

    // The discovery of sweep v124 and earlier refused the whole table.
    let legacy = discover_bytes(&bytes, false);
    assert!(table_seeds(&legacy.discovery).is_empty());
    assert_eq!(
        table_warnings(&legacy.discovery),
        ["runtime function table skipped: PE exception function range is reversed"]
    );
}

/// Sweep v139 (PR #54) leaves out a reversed row of a small table too,
/// where the policy before, and `DiscoveryPolicy::CURRENT`, which the
/// function index keeps, refuse the whole table.
#[test]
fn small_reversed_table_retains_valid_rows_under_new_policy() {
    let bytes = image(16, |ordinal, range| {
        if ordinal == 4 {
            range.1 = range.0 - 1;
        }
    });
    let tolerant = discover_bytes_with_tolerance(&bytes, true, true);
    assert!(!tolerant.large);
    let seeds = table_seeds(&tolerant.discovery);
    assert_eq!(seeds.len(), 15);
    assert!(!seeds.contains(&entry(4)));
    assert!(seeds.contains(&entry(0)) && seeds.contains(&entry(15)));
    assert_eq!(
        table_warnings(&tolerant.discovery),
        ["runtime function table rows not seeded: 1 empty or reversed, 0 sharing a start with one"]
    );
    for legacy in [discover_bytes(&bytes, true), discover_bytes(&bytes, false)] {
        assert!(table_seeds(&legacy.discovery).is_empty());
        assert_eq!(
            table_warnings(&legacy.discovery),
            ["runtime function table skipped: PE exception function range is reversed"]
        );
    }
    // A table without such a row is seeded alike under each policy.
    let clean = image(16, |_, _| {});
    assert_eq!(
        table_seeds(&discover_bytes_with_tolerance(&clean, true, true).discovery),
        table_seeds(&discover_bytes(&clean, true).discovery)
    );
}

/// The analysis behind sweep v139 and one-function commands (`Current`)
/// reads a small directory with a reversed row, leaving the row out, as
/// v129's reads a large one: the other functions keep their unwind owner
/// extents. Sweep v138 (`PrePeTolerantDirectory`) and v124 refuse the whole
/// directory. Of an image without such a row every profile reads the same
/// extents, which `pe_x64_exception_directory_reads_alike` tells.
#[test]
fn current_reads_a_small_directory_with_a_reversed_row() {
    use crate::analysis::AnalysisProfile;
    for (edit, alike) in [(Some(4), false), (None, true)] {
        let bytes = image(16, |ordinal, range| {
            if Some(ordinal) == edit {
                range.1 = range.0 - 1;
            }
        });
        assert_eq!(
            crate::image::pe_x64_exception_directory_reads_alike(&mut std::io::Cursor::new(&bytes)),
            alike
        );
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "zword-pe-reversed-row-analysis-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::write(&path, &bytes).unwrap();
        let image = Image::open(&path).unwrap();
        let declared = Some(entry(0)..entry(0) + 3);
        for (profile, extent) in [
            (AnalysisProfile::Current, declared.clone()),
            // A v185 plan of 0.2.4 chooses its limits by the same extents.
            (AnalysisProfile::PreOutputs025, declared.clone()),
            (
                AnalysisProfile::PrePeTolerantDirectory,
                edit.is_none().then(|| declared.clone()).flatten(),
            ),
            (
                AnalysisProfile::PrePeAnySizeDirectory,
                edit.is_none().then(|| declared.clone()).flatten(),
            ),
        ] {
            assert_eq!(
                image.pe_x64_unwind_owner_extent_under(entry(0), profile.pe_unwind_rule(&image)),
                extent,
                "{edit:?}"
            );
        }
        drop(image);
        let _ = std::fs::remove_file(&path);
    }
}

#[test]
fn a_directory_larger_than_one_metadata_read_is_read_in_full() {
    // 8,400,000 bytes of rows: more than one 8 MiB metadata read.
    const ROWS: u32 = 700_000;
    let bytes = image(ROWS, |_, _| {});

    let found = discover_bytes(&bytes, true);
    assert!(found.large);
    assert_eq!(table_seeds(&found.discovery).len(), ROWS as usize);
    assert!(table_warnings(&found.discovery).is_empty());
    // One-function commands index such an image under the discovery
    // ceiling, as its sweep v129 plan is made with the default limits.
    assert_eq!(
        found.index_limits.max_candidates,
        crate::discovery::MAX_DISCOVERY_CANDIDATES
    );

    let legacy = discover_bytes(&bytes, false);
    assert!(table_seeds(&legacy.discovery).is_empty());
    assert_eq!(
        table_warnings(&legacy.discovery),
        ["runtime function table skipped: reading PE exception directory within metadata budget"]
    );
}

#[test]
fn a_directory_the_earlier_readers_read_in_full_is_discovered_as_before() {
    // At most `PE_X64_LEGACY_EXCEPTION_ROWS` rows: the policy changes
    // nothing, including the refusal of a table with a reversed row.
    for edit in [None, Some(10)] {
        let bytes = image(1_000, |ordinal, range| {
            if Some(ordinal) == edit {
                range.1 = range.0 - 1;
            }
        });
        let new = discover_bytes(&bytes, true);
        let legacy = discover_bytes(&bytes, false);
        assert!(!new.large);
        assert_eq!(new.index_limits, crate::function_index::DISCOVERY_LIMITS);
        assert_eq!(
            serde_json::to_string(&new.discovery).unwrap(),
            serde_json::to_string(&legacy.discovery).unwrap()
        );
        assert_eq!(
            table_seeds(&new.discovery).len(),
            if edit.is_some() { 0 } else { 1_000 }
        );
    }
}
