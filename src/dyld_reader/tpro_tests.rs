//! Two TPRO mappings, each after a VM gap in a separate subcache.
use super::sparse_tests::source;
use super::*;
use crate::dyld_query;
use crate::strings::fixtures::Scratch;

const BASE: u64 = 0x180000000;
const TABLE: usize = 0x900;
const SLIDES: usize = 0x300;
const DATA_FLAGS: usize = SLIDES + 56 + 40;

fn put32(file: &mut [u8], offset: usize, value: u32) {
    file[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn put64(file: &mut [u8], offset: usize, value: u64) {
    file[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
}

fn family() -> [Vec<u8>; 3] {
    let mut files = std::array::from_fn(|i| {
        let mut bytes = vec![0; 0x8000];
        bytes[..16].copy_from_slice(dyld_cache::X1_MAGIC);
        bytes[88..104].fill((i + 1) as u8);
        let count = if i == 0 { 1 } else { 2 };
        let base = BASE + i as u64 * 0x10000;
        put32(&mut bytes, 16, 568);
        put32(&mut bytes, 20, count);
        put32(&mut bytes, 104, 2);
        put64(&mut bytes, 224, base);
        put32(&mut bytes, 312, SLIDES as u32);
        put32(&mut bytes, 316, count);
        put32(&mut bytes, 552, 0x0100_000c);
        put32(&mut bytes, 556, 0x8000_000c);
        for j in 0..count as usize {
            for (offset, prot) in [(568 + j * 32, 24), (SLIDES + j * 56, 48)] {
                put64(&mut bytes, offset, base + j as u64 * 0x8000);
                put64(&mut bytes, offset + 8, 0x4000);
                put64(&mut bytes, offset + 16, j as u64 * 0x4000);
                put32(&mut bytes, offset + prot, 3);
                put32(&mut bytes, offset + prot + 4, 1);
            }
        }
        if i != 0 {
            put64(&mut bytes, DATA_FLAGS, 0x44);
        }
        bytes
    });
    let main = &mut files[0];
    put64(main, 232, 0x30000);
    put32(main, 392, 0x600);
    put32(main, 396, 2);
    put32(main, 448, 0x400);
    put32(main, 452, 1);
    put64(main, 0x400, BASE + 0x1000);
    put32(main, 0x418, 0x800);
    main[0x800..0x804].copy_from_slice(b"/lib");
    put32(main, 512, TABLE as u32);
    put32(main, 516, 2);
    for i in 0..2 {
        let offset = 0x600 + i * 56;
        let vm_offset = (i + 1) as u64 * 0x10000;
        main[offset..offset + 16].fill((i + 2) as u8);
        put64(main, offset + 16, vm_offset);
        main[offset + 24..offset + 27].copy_from_slice(&[b'.', b'0', b'1' + i as u8]);
        put64(main, TABLE + i * 16, BASE + vm_offset + 0x8000);
        put64(main, TABLE + i * 16 + 8, 0x4000);
    }
    files
}

fn write(dir: &Path, files: &[Vec<u8>; 3]) -> PathBuf {
    let path = dir.join("cache");
    for (file, name) in files.iter().zip(["cache", "cache.01", "cache.02"]) {
        std::fs::write(dir.join(name), file).unwrap();
    }
    path
}

fn partial(files: &DyldFiles) {
    assert_eq!(files.status, DyldCacheStatus::Partial);
    assert!(
        files.issues.iter().any(|issue| issue.contains("TPRO")),
        "{:?}",
        files.issues
    );
    assert_eq!(files.image(0).unwrap().path.as_deref(), Some("/lib"));
}

#[test]
fn resolves_only_admitted_sources_by_role_and_mapping_file_offset() {
    let dir = Scratch::new("dyld-tpro");
    let path = write(&dir.0, &family());
    let local = dyld_cache::inspect(&path, 0, 1).unwrap();
    let table = local.tpro_mappings.unwrap();
    assert_eq!(table.status, DyldCacheStatus::Partial);
    assert!(table.regions.iter().all(|row| row.backing.is_none()));
    let owners = [path.with_extension("02"), path.with_extension("01")];
    let single = DyldFiles::open_explicit(&path, &owners[..1], None).unwrap();
    partial(&single);
    let rows = &single.tpro_mappings().unwrap().regions;
    assert!(rows[0].backing.is_none());
    assert_eq!(rows[1].backing.as_ref().unwrap().source_index, 2);
    let all = DyldFiles::open_explicit(&path, &owners, None).unwrap();
    assert_eq!(all.status, DyldCacheStatus::Complete, "{:?}", all.issues);
    let info = dyld_query::info(&all).unwrap();
    let table = &info["tpro_mappings"];
    assert_eq!(table["status"], "complete");
    assert_eq!(table["table_file_offset"], TABLE);
    assert_eq!(table["count"], 2);
    for i in 0..2 {
        let row = &table["regions"][i];
        assert_eq!(row["unslid_address"], BASE + 0x18000 + i as u64 * 0x10000);
        assert_eq!(row["size"], 0x4000);
        assert_eq!(row["backing"]["file_offset"], 0x4000);
        assert_eq!(row["backing"]["source_index"], i + 1);
        assert_eq!(row["backing"]["flags"], 0x44);
    }
    assert!(
        dyld_query::info_brief(&all)
            .unwrap()
            .get("tpro_mappings")
            .is_none()
    );
}

#[test]
fn local_mapping_requires_a_table_and_accepts_exact_end_bounds() {
    let dir = Scratch::new("dyld-tpro-local");
    let path = dir.0.join("cache");
    let [main, mut local, _] = family();
    let base = BASE + 0x10000;
    put64(&mut local, 232, 0xc000);
    local[448..456].copy_from_slice(&main[448..456]);
    local[0x400..0x420].copy_from_slice(&main[0x400..0x420]);
    local[0x800..0x804].copy_from_slice(&main[0x800..0x804]);
    put64(&mut local, 0x400, base + 0x1000);
    std::fs::write(&path, &local).unwrap();
    let missing = dyld_cache::inspect(&path, 0, 1).unwrap();
    assert_eq!(missing.status, DyldCacheStatus::Partial);
    assert!(missing.issues.iter().any(|s| s.contains("TPRO")));
    partial(&DyldFiles::open(&path).unwrap());

    put32(&mut local, 512, 0x3ff0);
    put32(&mut local, 516, 1);
    put64(&mut local, 0x3ff0, base + 0x8000);
    put64(&mut local, 0x3ff8, 0x4000);
    std::fs::write(&path, &local).unwrap();
    let checked = dyld_cache::inspect(&path, 0, 1).unwrap();
    assert_eq!(
        checked.status,
        DyldCacheStatus::Complete,
        "{:?}",
        checked.issues
    );
    let table = checked.tpro_mappings.unwrap();
    let backing = table.regions[0].backing.as_ref().unwrap();
    assert_eq!((backing.source_index, backing.file_offset), (0, 0x4000));
    assert_eq!(
        DyldFiles::open(&path).unwrap().status,
        DyldCacheStatus::Complete
    );
}

#[test]
fn malformed_extents_and_ranges_retain_the_inventory() {
    let dir = Scratch::new("dyld-tpro-invalid");
    for offset in [
        0,
        512,
        568,
        592,
        0x300,
        0x400,
        0x600,
        0x901,
        0x3ff0,
        0x7ff0,
        u32::MAX,
    ] {
        let mut files = family();
        put32(&mut files[0], 512, offset);
        let opened = DyldFiles::open(&write(&dir.0, &files)).unwrap();
        partial(&opened);
        assert!(opened.tpro_mappings().unwrap().regions.is_empty());
    }
    for count in [65, u32::MAX] {
        let mut files = family();
        put32(&mut files[0], 516, count);
        let opened = DyldFiles::open(&write(&dir.0, &files)).unwrap();
        partial(&opened);
        assert!(opened.tpro_mappings().unwrap().regions.is_empty());
    }
    let mut maximum = family();
    put32(&mut maximum[0], 516, 64);
    let opened = DyldFiles::open(&write(&dir.0, &maximum)).unwrap();
    partial(&opened);
    assert_eq!(opened.tpro_mappings().unwrap().regions.len(), 64);
    drop(opened);
    for offset in [40, 72, 112, 136, 464, 536] {
        let mut files = family();
        if offset == 112 {
            put32(&mut files[0], offset, TABLE as u32);
            put32(&mut files[0], offset + 4, 1);
        } else {
            put64(&mut files[0], offset, TABLE as u64);
            put64(&mut files[0], offset + 8, u64::from(offset != 40));
        }
        let opened = DyldFiles::open(&write(&dir.0, &files)).unwrap();
        partial(&opened);
        assert!(opened.tpro_mappings().unwrap().regions.is_empty());
    }
    for (offset, value) in [
        (224, BASE + 0x4000),
        (232, u64::MAX),
        (232, 0x28000),
        (TABLE, u64::MAX - 0x3fff),
        (TABLE, BASE - 0x4000),
        (TABLE, BASE + 0x18001),
        (TABLE, BASE + 0x14000),
        (TABLE + 8, 0),
        (TABLE + 8, u64::MAX - 0x3fff),
        (TABLE + 8, 0x8000),
        (TABLE + 16, BASE + 0x18000),
    ] {
        let mut files = family();
        put64(&mut files[0], offset, value);
        partial(&DyldFiles::open(&write(&dir.0, &files)).unwrap());
    }
}

#[test]
fn metadata_cannot_double_as_backing_data() {
    let dir = Scratch::new("dyld-tpro-metadata");
    for (file, field, address, size) in [
        (0, 464, 0x18000, 56),
        (0, 152, BASE + 0x18000, 32),
        (1, 40, 0x4000, 0),
        (1, 72, 0x4000, 8),
        (1, SLIDES + 56 + 24, 0x4000, 26),
    ] {
        let mut files = family();
        put64(&mut files[file], field, address);
        put64(&mut files[file], field + 8, size);
        if size == 26 {
            put32(&mut files[file], 0x4000, 5);
            put32(&mut files[file], 0x4004, 16384);
            put32(&mut files[file], 0x4008, 1);
        }
        let all = DyldFiles::open(&write(&dir.0, &files)).unwrap();
        assert_eq!(all.files().len(), 3);
        partial(&all);
        assert!(all.tpro_mappings().unwrap().regions[0].backing.is_none());
    }
    // An omitted companion still owns its declared VM base. Moving its
    // mapping to the main file cannot establish local backing there.
    let mut files = family();
    let [main, first, _] = &mut files;
    main[600..632].copy_from_slice(&first[600..632]);
    main[SLIDES + 56..SLIDES + 112].copy_from_slice(&first[SLIDES + 56..SLIDES + 112]);
    put32(main, 20, 2);
    put32(main, 316, 2);
    put32(main, 516, 1);
    put64(main, 0x610, 0x18000);
    let subset = DyldFiles::open_explicit(&write(&dir.0, &files), &[], None).unwrap();
    partial(&subset);
    let table = subset.tpro_mappings().unwrap();
    assert_eq!(table.status, DyldCacheStatus::Partial);
    assert!(table.regions[0].backing.is_none());
}

#[test]
fn unrelated_unknown_flags_remain_partial_and_bad_owners_are_excluded() {
    let dir = Scratch::new("dyld-tpro-owners");
    let mut files = family();
    put64(&mut files[1], SLIDES + 40, 0x85);
    let all = DyldFiles::open(&write(&dir.0, &files)).unwrap();
    assert_eq!(all.status, DyldCacheStatus::Partial);
    assert_eq!(all.issues, ["unrecognized mapping-with-slide flags"]);
    assert_eq!(
        all.tpro_mappings().unwrap().status,
        DyldCacheStatus::Complete
    );
    drop(all);
    for (file, offset, value) in [
        (0, 516, 0),
        (1, 516, 1),
        (1, 552, 0x0100_0007),
        (1, 556, 0x8000_0002),
        (1, 88, 0),
        (1, DATA_FLAGS, 4),
        (1, DATA_FLAGS, 0xc4),
        (1, 568 + 32 + 24, 7),
        (1, DATA_FLAGS + 12, 3),
        (1, 568 + 32 + 16, 0x8000),
    ] {
        let mut files = family();
        put32(&mut files[file], offset, value);
        partial(&DyldFiles::open(&write(&dir.0, &files)).unwrap());
    }
    let mut files = family();
    for pos in [568 + 32 + 16, SLIDES + 56 + 16] {
        put64(&mut files[1], pos, 0);
    }
    partial(&DyldFiles::open(&write(&dir.0, &files)).unwrap());
    let mut files = family();
    files[1].copy_within(SLIDES..SLIDES + 112, 0x4000);
    put32(&mut files[1], 312, 0x4000);
    partial(&DyldFiles::open(&write(&dir.0, &files)).unwrap());
}

#[test]
fn sparse_gaps_never_claim_verified_tpro_backing() {
    let files = family();
    for (index, gaps) in [
        (None, vec![]),
        (Some(0), vec![(TABLE + 30, TABLE + 31)]),
        (Some(1), vec![(0x5000, 0x5001)]),
    ] {
        let dir = Scratch::new("dyld-tpro-sparse");
        let sources = files
            .iter()
            .enumerate()
            .map(|(i, bytes)| {
                source(
                    bytes,
                    i as u32,
                    if i == 0 {
                        SourceRole::Main
                    } else {
                        SourceRole::Subcache
                    },
                    if Some(i) == index { &gaps } else { &[] },
                    &dir.0,
                )
            })
            .collect();
        let opened = DyldFiles::open_sparse(sources).unwrap();
        let table = opened.tpro_mappings().unwrap();
        match index {
            Some(0) => {
                partial(&opened);
                assert!(table.regions.is_empty());
            }
            Some(_) => {
                partial(&opened);
                assert!(table.regions[0].backing.is_none());
                assert_eq!(table.regions[1].backing.as_ref().unwrap().source_index, 2);
            }
            None => assert_eq!(opened.status, DyldCacheStatus::Complete),
        }
    }
}

#[test]
fn ordinary_cache_uses_the_existing_diagnostic_and_json_shape() {
    let dir = Scratch::new("dyld-tpro-ordinary");
    let mut files = family();
    for file in &mut files {
        file[..16].copy_from_slice(b"dyld_v1  arm64e\0");
    }
    let path = write(&dir.0, &files);
    let local = dyld_cache::inspect(&path, 0, 1).unwrap();
    assert!(
        local
            .issues
            .iter()
            .any(|s| s == "TPRO mapping metadata is unsupported")
    );
    assert!(
        serde_json::to_value(&local)
            .unwrap()
            .get("tpro_mappings")
            .is_none()
    );
    let opened = DyldFiles::open(&path).unwrap();
    assert!(
        dyld_query::info(&opened)
            .unwrap()
            .get("tpro_mappings")
            .is_none()
    );
}
