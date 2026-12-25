//! Structured-mutation robustness evidence for every parser entry point.
//!
//! Each test drives one format family through `common::run_family`: the
//! valid corpus, structural truncations, boundary values of every annotated
//! length, offset and count field, then seeded random mutations. The
//! invariant checks live in `tests/common/checks.rs` and are shared with the
//! cargo-fuzz targets under `fuzz/`.
//!
//! Scale a run with `ZWORD_HOSTILE_SCALE=<n>` (multiplies the random
//! iteration count and the deterministic budget), change the stream with
//! `ZWORD_HOSTILE_SEED=<u64>`, and collect per-target totals with
//! `ZWORD_HOSTILE_REPORT=<file>`. Failing inputs are saved under
//! `ZWORD_HOSTILE_FAILURES` (default: `zword-hostile-failures` in the system
//! temporary directory).

mod common;

use std::io::Cursor;

/// Observe every allocation request made while the families run.
#[global_allocator]
static ALLOCATOR: common::CountingAllocator = common::CountingAllocator;

use common::{Scratch, checks, corpus, run_family};
use zword::{
    apfs,
    artifact::{self, ArtifactKind},
    clr, dex, discovery, dmg, dyld_cache, hfs,
    image::Image,
    img4_decode, ipsw, jvm, macho_fileset, pe_metadata, slb2, wasm,
};

macro_rules! hostile {
    ($($test:ident => $family:literal,)*) => {
        $(
            #[test]
            fn $test() {
                run_family($family);
            }
        )*

        /// Every registered family has a test, so none can be added to the
        /// registry without running here.
        #[test]
        fn every_registered_family_is_driven() {
            let driven = [$($family),*];
            for family in checks::families() {
                assert!(driven.contains(&family.name), "{} has no test", family.name);
            }
            assert_eq!(driven.len(), checks::families().len());
        }
    };
}

hostile! {
    elf_images_survive_hostile_mutation => "elf",
    go_pclntab_survives_hostile_mutation => "go_pclntab",
    pe_images_survive_hostile_mutation => "pe",
    managed_pe_metadata_survives_hostile_mutation => "managed_pe",
    gba_images_survive_hostile_mutation => "gba",
    macho_thin_images_survive_hostile_mutation => "macho",
    fat_macho_survives_hostile_mutation => "fat_macho",
    macho_fileset_survives_hostile_mutation => "macho_fileset",
    dyld_cache_survives_hostile_mutation => "dyld_cache",
    dyld_split_cache_survives_hostile_mutation => "dyld_split",
    zip_ipsw_and_jar_survive_hostile_mutation => "zip",
    jvm_archive_inventory_survives_hostile_mutation => "jvm_archive",
    img4_and_im4p_survive_hostile_mutation => "img4",
    udif_dmg_survives_hostile_mutation => "dmg",
    udif_block_maps_survive_hostile_mutation => "dmg_block_map",
    hfs_plus_survives_hostile_mutation => "hfs",
    apfs_survives_hostile_mutation => "apfs",
    slb2_survives_hostile_mutation => "slb2",
    dex_survives_hostile_mutation => "dex",
    jvm_class_files_survive_hostile_mutation => "jvm_class",
    wasm_modules_survive_hostile_mutation => "wasm",
    i64_database_sections_survive_hostile_mutation => "i64",
    i64_database_files_survive_hostile_mutation => "i64_file",
    descriptor_views_survive_hostile_mutation => "descriptor_views",
    artifact_dispatch_survives_cross_format_mutation => "artifact_dispatch",
}

#[test]
fn jvm_archive_seeds_prepare_from_private_snapshots() {
    let jar = corpus::zip_seeds()
        .into_iter()
        .find(|seed| seed.name == "jar")
        .expect("JAR corpus seed");
    let mut seeds = vec![(jar, 2, 2)];
    seeds.extend(
        corpus::jvm_seeds()
            .into_iter()
            .take(2)
            .map(|seed| (seed, 1, 1)),
    );
    assert_eq!(seeds.len(), 3);
    for (seed, class_count, method_count) in seeds {
        let scratch = Scratch::new(&format!("jvm-{}-snapshot", seed.name));
        let source = scratch.file("input.bin", &seed.bytes);
        let root = scratch.path().join("store");
        let snapshot = zword::store::snapshot_input(&source, &root, 1 << 20)
            .unwrap_or_else(|error| panic!("snapshotting {}: {error:#}", seed.name));
        let cache = zword::jvm_store::JvmInputCache::default();
        let progress = zword::jvm_sweep::prepare_with_snapshot(
            &cache,
            &root,
            &snapshot.binary_id,
            &snapshot.path,
        )
        .unwrap_or_else(|error| panic!("preparing {}: {error:#}", seed.name));
        assert_eq!(progress.class_count, class_count, "{}", seed.name);
        assert_eq!(progress.method_count, method_count, "{}", seed.name);
        assert_eq!(progress.failed_classes, 0, "{}", seed.name);
        assert_eq!(progress.unsupported_classes, 0, "{}", seed.name);
    }
}

/// Mutation over real artifacts. Set `ZWORD_HOSTILE_REAL_DIR` to a directory
/// of executables, archives or firmware members. Each regular file of at most
/// 8 MiB becomes a corpus entry whose leading kilobyte is treated as header
/// words. Without the variable the test does nothing.
#[test]
fn real_artifacts_survive_hostile_mutation() {
    let Some(directory) = std::env::var_os("ZWORD_HOSTILE_REAL_DIR") else {
        return;
    };
    let mut seeds = Vec::new();
    for path in common::files_under(std::path::Path::new(&directory)) {
        let Ok(bytes) = std::fs::read(&path) else {
            continue;
        };
        if bytes.is_empty() || bytes.len() > 8 << 20 {
            continue;
        }
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let len = bytes.len();
        seeds.push(
            common::Seed::new(name, bytes)
                .words(0..1024, 4, false)
                .words(0..1024, 2, false)
                .words(0..256, 4, true)
                .words(0..256, 8, false)
                .cuts(&[4, 16, 52, 64, 128, 512, 1024, 4096, len / 2, len - 1]),
        );
    }
    assert!(
        !seeds.is_empty(),
        "ZWORD_HOSTILE_REAL_DIR holds no usable file"
    );
    let iterations = 150 * seeds.len() as u64;
    let scratch = Scratch::new("real");
    let mut target = common::Target::new("real_artifacts", seeds, iterations);
    // A real file can be a kind the engine reports as unknown or unsupported.
    target.seeds_must_be_accepted = false;
    common::run_target(target, move |bytes| checks::check_real(&scratch, bytes));
}

// ---------------------------------------------------------------------------
// Corpus validity: the seeds decode to the values their specifications give.
// ---------------------------------------------------------------------------

#[test]
fn corpus_seeds_decode_to_independently_known_values() {
    let scratch = Scratch::new("corpus");

    // complzss: the literal-only encoding of a known plaintext.
    let plain = b"literal only complzss payload for the hostile corpus";
    let wrapper = corpus::im4p(b"krnl", &corpus::lzss_literal_payload(plain), &[]);
    let mut output = Vec::new();
    let outcome = img4_decode::decode_range(
        &mut Cursor::new(wrapper.as_slice()),
        0,
        wrapper.len() as u64,
        1 << 16,
        &mut output,
    )
    .unwrap();
    assert!(matches!(outcome, img4_decode::DecodeOutcome::Decoded(_)));
    assert_eq!(output, plain);

    // LZFSE: round trip through the wrapper.
    let plain = corpus::lzfse_plain();
    let wrapper = corpus::im4p(
        b"krnl",
        &corpus::lzfse_payload(&plain),
        &corpus::im4p_compression_info(plain.len()),
    );
    let mut output = Vec::new();
    let outcome = img4_decode::decode_range(
        &mut Cursor::new(wrapper.as_slice()),
        0,
        wrapper.len() as u64,
        1 << 20,
        &mut output,
    )
    .unwrap();
    assert!(matches!(outcome, img4_decode::DecodeOutcome::Decoded(_)));
    assert_eq!(output, plain);

    // UDIF: one raw sector, two zlib sectors, two sparse sectors, one zero.
    let image = corpus::dmg_image();
    let mut output = Vec::new();
    let volume =
        dmg::materialize_volume(&mut Cursor::new(image.as_slice()), &mut output, 0, 1 << 20)
            .unwrap();
    assert_eq!(volume.sector_count, 6);
    let mut expected = vec![0x25_u8; 512];
    expected.extend(corpus::dmg_plain_sectors());
    expected.extend([0_u8; 512 * 3]);
    assert_eq!(output, expected);

    // HFS+: the file's fork is one block at allocation block 7 (0x5a fill)
    // then two bytes from block 5 ("OK").
    let volume_bytes = corpus::hfs_volume();
    let mut source = Cursor::new(volume_bytes.as_slice());
    let offset = corpus::HFS_VOLUME_OFFSET as u64;
    let volume = hfs::probe(&mut source, offset, corpus::HFS_VOLUME_BYTES as u64)
        .unwrap()
        .unwrap();
    let mut files = Vec::new();
    let mut cursor = None;
    loop {
        let page = hfs::inventory(&mut source, &volume, cursor, 8).unwrap();
        files.extend(
            page.entries
                .iter()
                .filter(|entry| entry.kind == hfs::HfsEntryKind::File)
                .map(|entry| entry.locator),
        );
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }
    assert_eq!(files.len(), 1);
    let mut output = Vec::new();
    hfs::copy_data_fork(&mut source, &volume, files[0], &mut output, 1 << 16).unwrap();
    let mut expected = vec![0x5a_u8; corpus::HFS_BLOCK];
    expected.extend(b"OK");
    assert_eq!(output, expected);

    // APFS: the regular file holds exactly the six bytes written at block 15.
    let container = corpus::apfs_container();
    let mut output = Vec::new();
    let report = apfs::extract_file(
        &mut Cursor::new(container.as_slice()),
        1026,
        1027,
        64,
        &mut output,
    )
    .unwrap();
    assert_eq!(report.status, apfs::ApfsStatus::Complete);
    assert_eq!(output, b"zword!");
    let listing = apfs::list_directory(
        &mut Cursor::new(container.as_slice()),
        1026,
        apfs::APFS_ROOT_INODE,
        0,
        16,
    )
    .unwrap();
    let names: Vec<_> = listing
        .entries
        .iter()
        .map(|entry| entry.name.as_str())
        .collect();
    assert_eq!(names, ["example.bin", "sample"]);

    // ELF: the declared entry, segments and symbol names.
    let layout = corpus::elf64(
        62,
        &corpus::X86_64_CODE,
        &[("entry".to_owned(), 0, 11), ("leaf".to_owned(), 12, 3)],
        Vec::new(),
        true,
    );
    let path = scratch.file("sample.elf", &layout.bytes);
    let image = Image::open(&path).unwrap();
    let text = corpus::ELF_BASE + corpus::ELF_TEXT_OFFSET as u64;
    assert_eq!(image.info.entry, Some(text));
    assert_eq!(image.read_code(text, 4).unwrap(), corpus::X86_64_CODE[..4]);
    let found = discovery::discover(&image, checks::DISCOVERY);
    let named: Vec<_> = found
        .candidates
        .iter()
        .filter_map(|candidate| candidate.name.as_deref())
        .collect();
    assert!(
        named.contains(&"entry") && named.contains(&"leaf"),
        "{named:?}"
    );

    // Go: both table layouts name the two functions at their table PCs.
    for go120 in [false, true] {
        let path = scratch.file("sample-go.elf", &corpus::go_elf(go120).bytes);
        let image = Image::open(&path).unwrap();
        let found = discovery::discover(&image, checks::DISCOVERY);
        let go: Vec<_> = found
            .candidates
            .iter()
            .filter(|candidate| {
                candidate
                    .name
                    .as_deref()
                    .is_some_and(|name| name.starts_with("main."))
            })
            .map(|candidate| (candidate.address, candidate.name.clone().unwrap()))
            .collect();
        assert_eq!(
            go,
            [
                (text, "main.a".to_owned()),
                (text + 12, "main.b".to_owned())
            ],
            "go120={go120} warnings={:?}",
            found.warnings
        );
    }

    // PE: imports, exports and delay imports by name.
    let path = scratch.file(
        "sample.exe",
        &corpus::pe(true, 0x8664, &corpus::X86_64_CODE).bytes,
    );
    let image = Image::open(&path).unwrap();
    assert_eq!(image.info.entry, Some(0x1_4000_1000));
    let exports = pe_metadata::read_exports(&path, 0, 16).unwrap();
    assert_eq!(exports.records.len(), 2, "{:?}", exports.diagnostic);
    let imports = pe_metadata::read_imports(&path, 0, 16).unwrap();
    assert_eq!(imports.records.len(), 2, "{:?}", imports.diagnostic);
    let delayed = pe_metadata::delay_imports(&path, 0, 16).unwrap();
    assert_eq!(delayed.records.len(), 1, "{:?}", delayed.diagnostic);

    // Managed PE: two MethodDef rows, tiny and fat bodies.
    let managed = corpus::managed_pe().bytes;
    assert!(clr::is_managed_pe(&managed));
    let page = clr::inspect(&managed, 0, 16).unwrap();
    assert_eq!(page.total_methods, 2);
    let tiny = clr::instructions(&managed, 0x0600_0001, 0, 16).unwrap();
    assert_eq!(tiny.instructions.len(), 1);
    let fat = clr::instructions(&managed, 0x0600_0002, 0, 16).unwrap();
    // nop, leave.s, pop, leave.s, nop, ret
    assert_eq!(fat.instructions.len(), 6, "{:?}", fat.error);

    // Mach-O: LC_MAIN entry and the fat table.
    let thin = corpus::macho(corpus::CPU_ARM64, 0, &corpus::AARCH64_CODE, None).bytes;
    let path = scratch.file("sample.macho", &thin);
    let image = Image::open(&path).unwrap();
    let entry = corpus::MACHO_TEXT_VM + corpus::MACHO_CODE_OFFSET as u64;
    assert_eq!(image.info.entry, Some(entry));
    assert_eq!(
        image.read_code(entry, 4).unwrap(),
        corpus::AARCH64_CODE[..4]
    );
    let x86 = corpus::macho(corpus::CPU_X86_64, 3, &corpus::X86_64_CODE, None).bytes;
    let fat = corpus::fat_macho(&[(corpus::CPU_X86_64, 3, &x86), (corpus::CPU_ARM64, 0, &thin)]);
    let path = scratch.file("sample.fat", &fat);
    let info = artifact::inspect_page(&path, 0, 8).unwrap();
    assert_eq!(info.fat.unwrap().slices.len(), 2);
    let (image, slice) = Image::open_macho_slice(&path, 1).unwrap();
    assert_eq!((slice.offset, slice.size), (0x2000, 0x1000));
    assert_eq!(
        image.read_code(entry, 4).unwrap(),
        corpus::AARCH64_CODE[..4]
    );

    // Fileset: two entries, each with code at its own absolute offset.
    let path = scratch.file("sample.fileset", &corpus::macho_fileset());
    let inventory = macho_fileset::inspect(&path, 0, 8).unwrap();
    assert_eq!(inventory.status, macho_fileset::MachFilesetStatus::Complete);
    let ids: Vec<_> = inventory
        .entries
        .iter()
        .map(|entry| entry.id.as_str())
        .collect();
    assert_eq!(ids, ["com.example.kernel", "com.example.driver"]);
    let image = Image::open_fileset_image(&path, 1).unwrap();
    assert_eq!(
        image.read_code(0xffff_fff0_0800_4400, 4).unwrap(),
        corpus::AARCH64_CODE[..4]
    );

    // dyld cache: two images, the first with a readable `__text`.
    let path = scratch.file("sample.dyld", &corpus::dyld_cache());
    let cache = dyld_cache::inspect(&path, 0, 8).unwrap();
    assert_eq!(cache.images.len(), 2);
    let image = Image::open_dyld_image(&path, 0, &[]).unwrap();
    assert_eq!(
        image.read_code(corpus::DYLD_BASE + 0x7c0, 4).unwrap(),
        corpus::AARCH64_CODE[..4]
    );

    // Split dyld cache: the image's `__TEXT` and `__DATA` come from the two
    // companions, whichever order they are supplied in.
    let [primary, text, data] = corpus::dyld_split();
    let primary = scratch.file("split-primary.dyld", &primary);
    let text = scratch.file("split-text.dyld", &text);
    let data = scratch.file("split-data.dyld", &data);
    for companions in [[text.clone(), data.clone()], [data.clone(), text.clone()]] {
        let split = dyld_cache::inspect_image_with_subcaches(&primary, 0, &companions).unwrap();
        assert_eq!(
            split.status,
            dyld_cache::DyldCacheStatus::Complete,
            "{:?}",
            split.issues
        );
        let image = Image::open_dyld_image(&primary, 0, &companions).unwrap();
        assert_eq!(
            image.read_code(corpus::DYLD_BASE + 0x4800, 4).unwrap(),
            corpus::AARCH64_CODE[..4]
        );
    }
    // Without its companions the image is not complete.
    let alone = dyld_cache::inspect_image(&primary, 0).unwrap();
    assert_ne!(alone.status, dyld_cache::DyldCacheStatus::Complete);

    // ZIP family.
    let path = scratch.file("sample.ipsw", &corpus::ipsw_archive());
    let inventory = ipsw::inventory(&path, 0, 16).unwrap();
    assert_eq!(inventory.total_entries, 6);
    let saved = scratch.path().join("saved");
    let member = artifact::materialize_zip_entry(&path, 3, &saved, 1 << 16).unwrap();
    assert_eq!(member.kind, ArtifactKind::Img4);

    // DEX, JVM and Wasm.
    let dex_bytes = corpus::dex();
    let methods = dex::class_methods(&dex_bytes, 0, 0, 8);
    assert_eq!(
        methods.methods.as_ref().map(|page| page.items.len()),
        Some(2)
    );
    let code = dex::method_code(&dex_bytes, 0, 0, 0, 8);
    assert_eq!(code.units.map(|page| page.items), Some(vec![0, 0, 0x000e]));
    let class = corpus::jvm_class(b"()V", &[0xb1], &[]);
    let page = jvm::method_jvm(&class, 0, 0, 8).unwrap();
    assert_eq!(page.instructions.len(), 1);
    assert_eq!(page.instructions[0].mnemonic, "return");
    let path = scratch.file("sample.wasm", &corpus::wasm_module());
    let module = wasm::inspect(&path, 0, 16).unwrap();
    assert_eq!(
        module.status,
        wasm::WasmStatus::Complete,
        "{:?}",
        module.diagnostic
    );
    let body = wasm::function(&path, 1, 0, 16).unwrap();
    assert_eq!(body.operators.len(), 4);

    // SLB2.
    let bytes = corpus::slb2();
    let info = slb2::inspect(&mut Cursor::new(bytes.as_slice()), bytes.len() as u64, 0, 8).unwrap();
    assert_eq!(info.status, slb2::Slb2Status::Complete);
    assert_eq!(info.entries.len(), 2);

    // The Fletcher-64 fix-up agrees with the engine's verification: a
    // resealed valid container is still complete.
    let mut resealed = corpus::apfs_container();
    corpus::apfs_reseal(&mut resealed);
    assert_eq!(resealed, corpus::apfs_container());
}

/// The allocation bound is only evidence if the counting allocator is
/// installed in this binary and sees requests of every kind.
#[test]
fn counting_allocator_observes_requests() {
    const REQUEST: usize = (3 << 20) + 4_099;
    let buffer: Vec<u8> = Vec::with_capacity(REQUEST);
    let (largest, live) = common::allocation_peaks().expect("the allocator is not installed");
    assert!(
        largest >= REQUEST,
        "largest request {largest} missed {REQUEST}"
    );
    assert!(live >= REQUEST, "live peak {live} missed {REQUEST}");
    drop(buffer);
    // A zeroed request that is never touched is counted as well.
    let zeroed = vec![0_u8; REQUEST + 1];
    let (largest, _) = common::allocation_peaks().unwrap();
    assert!(largest > REQUEST);
    assert!(REQUEST < common::MAX_SINGLE_ALLOCATION_BYTES);
    drop(zeroed);
}

// ---------------------------------------------------------------------------
// Apple boot-chain, SEP and platform firmware formats.
// ---------------------------------------------------------------------------

fn firmware_der(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut encoded = vec![tag];
    if value.len() < 128 {
        encoded.push(value.len() as u8);
    } else {
        let bytes = (value.len() as u32).to_be_bytes();
        let first = bytes.iter().position(|&byte| byte != 0).unwrap();
        encoded.push(0x80 | (4 - first) as u8);
        encoded.extend_from_slice(&bytes[first..]);
    }
    encoded.extend_from_slice(value);
    encoded
}

/// `[PRIVATE fourcc] { SEQUENCE { IA5 fourcc, value } }` as Image4 encodes it.
fn firmware_tagged(fourcc: &[u8; 4], value: Vec<u8>) -> Vec<u8> {
    let mut sequence = firmware_der(0x16, fourcc);
    sequence.extend(value);
    let body = firmware_der(0x30, &sequence);
    let number = u32::from_be_bytes(*fourcc);
    let mut encoded = vec![0xff];
    let groups: Vec<u8> = (0..5)
        .rev()
        .map(|shift| ((number >> (7 * shift)) & 0x7f) as u8)
        .collect();
    let first = groups.iter().position(|&group| group != 0).unwrap();
    for (index, group) in groups[first..].iter().enumerate() {
        let more = first + index + 1 < groups.len();
        encoded.push(group | if more { 0x80 } else { 0 });
    }
    let length = firmware_der(0, &body);
    encoded.extend_from_slice(&length[1..]);
    encoded
}

fn firmware_im4p(kind: &[u8; 4], payload: &[u8], keybag: bool) -> Vec<u8> {
    let mut value = firmware_der(0x16, b"IM4P");
    value.extend(firmware_der(0x16, kind));
    value.extend(firmware_der(0x16, b"test"));
    value.extend(firmware_der(0x04, payload));
    if keybag {
        let mut entry = firmware_der(0x02, &[1]);
        entry.extend(firmware_der(0x04, &[0x11; 16]));
        entry.extend(firmware_der(0x04, &[0x22; 32]));
        value.extend(firmware_der(
            0x04,
            &firmware_der(0x30, &firmware_der(0x30, &entry)),
        ));
    }
    firmware_der(0x30, &value)
}

fn firmware_devicetree() -> Vec<u8> {
    let property = |name: &str, value: &[u8]| {
        let mut encoded = vec![0_u8; 32];
        encoded[..name.len()].copy_from_slice(name.as_bytes());
        encoded.extend((value.len() as u32).to_le_bytes());
        encoded.extend_from_slice(value);
        encoded.resize(encoded.len().div_ceil(4) * 4, 0);
        encoded
    };
    let mut child = 2_u32.to_le_bytes().to_vec();
    child.extend(0_u32.to_le_bytes());
    child.extend(property("name", b"uart0\0"));
    child.extend(property(
        "reg",
        &[1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0, 4, 0, 0, 0],
    ));
    let mut root = 2_u32.to_le_bytes().to_vec();
    root.extend(1_u32.to_le_bytes());
    root.extend(property("name", b"device-tree\0"));
    root.extend(property("compatible", b"J42dAP\0AppleARM\0"));
    root.extend(child);
    root
}

fn firmware_seeds() -> Vec<common::Seed> {
    let mut trust = 1_u32.to_le_bytes().to_vec();
    trust.extend([7; 16]);
    trust.extend(2_u32.to_le_bytes());
    for fill in [0xaa_u8, 0xbb] {
        trust.extend([fill; 20]);
        trust.extend([2, 1]);
    }
    let tree = firmware_devicetree();
    let mut manp = firmware_tagged(b"ECID", firmware_der(0x02, &[0x12, 0x34]));
    manp.extend(firmware_tagged(b"CHIP", firmware_der(0x02, &[0x70, 0x00])));
    let mut body = firmware_tagged(b"MANP", firmware_der(0x31, &manp));
    body.extend(firmware_tagged(
        b"ibot",
        firmware_der(
            0x31,
            &firmware_tagged(b"DGST", firmware_der(0x04, &[0x5a; 20])),
        ),
    ));
    let mut im4m = firmware_der(0x16, b"IM4M");
    im4m.extend(firmware_der(0x02, &[0]));
    im4m.extend(firmware_der(
        0x31,
        &firmware_tagged(b"MANB", firmware_der(0x31, &body)),
    ));
    im4m.extend(firmware_der(0x04, &[0x33; 32]));
    let im4m = firmware_der(0x30, &im4m);
    // Raw AArch64 iBoot-like image: b 0x400; adr x0, _start; ldr x1, =base; cmp.
    let mut iboot = vec![0_u8; 0x1000];
    iboot[..4].copy_from_slice(&0x1400_0100_u32.to_le_bytes());
    let banner = b"iBoot for j42d, Copyright 2015, Apple Inc.";
    iboot[0x200..0x200 + banner.len()].copy_from_slice(banner);
    iboot[0x280..0x28f].copy_from_slice(b"iBoot-2817.1.94");
    let adr = 0x1000_0000_u32 | (((0x1f_ffff - 0x400 + 1) >> 2) << 5);
    iboot[0x400..0x404].copy_from_slice(&adr.to_le_bytes());
    let ldr = 0x5800_0001_u32 | (((0x800 - 0x404) / 4) << 5);
    iboot[0x404..0x408].copy_from_slice(&ldr.to_le_bytes());
    iboot[0x408..0x40c].copy_from_slice(&0xeb01_001f_u32.to_le_bytes());
    iboot[0x800..0x808].copy_from_slice(&0x1_8000_0000_u64.to_le_bytes());
    let mut sep = vec![0_u8; 0x2000];
    sep[0x400..0x404].copy_from_slice(&4_u32.to_le_bytes());
    sep[0x404..0x408].copy_from_slice(&0x1000_u32.to_le_bytes());
    sep[0x408..0x418].copy_from_slice(b"Built by legion2");
    sep[0x1070..0x1080].copy_from_slice(b"SEPOS           ");
    sep[0x109c..0x10a0].copy_from_slice(&1_u32.to_le_bytes());
    let manifest = br#"<?xml version="1.0"?><plist version="1.0"><dict><key>BuildIdentities</key><array><dict><key>ApChipID</key><string>0x7000</string><key>Manifest</key><dict><key>iBoot</key><dict><key>Digest</key><data>AAAA</data></dict></dict></dict></array></dict></plist>"#.to_vec();
    let mut seeds = Vec::new();
    for (name, bytes) in [
        ("trust_cache_v1", trust),
        ("devicetree", tree.clone()),
        ("im4p_devicetree", firmware_im4p(b"dtre", &tree, false)),
        ("im4p_encrypted", firmware_im4p(b"ibot", &[0x5a; 512], true)),
        ("im4m", im4m),
        ("iboot_raw", iboot),
        ("sep_legion", sep),
        ("build_manifest", manifest),
    ] {
        let len = bytes.len();
        seeds.push(
            common::Seed::new(name, bytes)
                .words(0..len.min(512), 4, false)
                .words(0..len.min(256), 8, false)
                .cuts(&[4, 8, 24, 36, 64, len / 2, len - 1]),
        );
    }
    seeds
}

fn check_firmware(bytes: &[u8]) -> common::Verdict {
    use zword::{
        build_manifest_plist, devicetree, im4m, img4_crypt, raw_firmware, sep, trustcache,
    };
    let inspect = raw_firmware::inspect(bytes.to_vec(), &raw_firmware::InspectOptions::default());
    let symbols = raw_firmware::iboot_symbol_page(
        bytes.to_vec(),
        raw_firmware::SymbolKind::Functions,
        &raw_firmware::InspectOptions {
            limit: 100,
            ..Default::default()
        },
    );
    let parsed = build_manifest_plist::parse(bytes).map(|value| format!("{value:?}").len());
    common::merge([
        common::classify(&inspect),
        common::classify(&symbols),
        common::classify(&devicetree::nodes(bytes, 0, 100)),
        common::classify(&devicetree::node(bytes, "/uart0", 0, 100)),
        common::classify(&trustcache::page(bytes, 0, 100)),
        common::classify(&im4m::decode(bytes)),
        common::classify(&img4_crypt::encryption_state(bytes)),
        common::classify(&Ok::<_, ()>(sep::inspect(bytes).children.len())),
        common::classify(&parsed),
    ])
}

#[test]
fn apple_firmware_formats_survive_hostile_mutation() {
    let target = common::Target::new("apple_firmware", firmware_seeds(), 3_000);
    common::run_target(target, check_firmware);
}

/// Seeded byte mutations of the Apple platform payload formats (xz, pbzx,
/// Apple Archive, AEA, LZVN, decmpfs forks, RTKit firmware). Every outcome
/// must be an explicit status or error, with output bounded by the limit.
#[test]
fn apple_platform_payloads_survive_hostile_mutation() {
    use zword::{aea, apple_archive, decmpfs, lzvn, pbzx, pbzx_xz, rtkit};
    let dir =
        std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/apple_platform");
    let xz = std::fs::read(dir.join("crc32.xz")).unwrap();
    let pbzx_bytes = std::fs::read(dir.join("payload.pbzx")).unwrap();
    let aar = std::fs::read(dir.join("payload.aar")).unwrap();
    let mut aea_bytes = b"AEA1\x01\0\0\0\x0c\0\0\0\x0c\0\0\0key\0value".to_vec();
    aea_bytes.extend([0u8; 64]);
    let lzvn_stream: Vec<u8> = [
        &[0xe3u8, b'a', b'b', b'c', 0x40, 0x04, b'd', 0xf2][..],
        &[0x06, 0, 0, 0, 0, 0, 0, 0],
    ]
    .concat();
    let mut fork = 12u32.to_le_bytes().to_vec();
    fork.extend((12 + lzvn_stream.len() as u32).to_le_bytes());
    fork.extend((12 + 2 * lzvn_stream.len() as u32).to_le_bytes());
    fork.extend(&lzvn_stream);
    fork.extend(&lzvn_stream);
    let mut state = std::env::var("ZWORD_HOSTILE_SEED")
        .ok()
        .and_then(|seed| seed.parse::<u64>().ok())
        .unwrap_or(0x5eed_a991_e000_0001);
    let mut next = move || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        state >> 33
    };
    for round in 0..400 {
        let mutate = |input: &[u8], next: &mut dyn FnMut() -> u64| {
            let mut bytes = input.to_vec();
            for _ in 0..1 + next() % 6 {
                let at = next() as usize % bytes.len();
                bytes[at] = next() as u8;
            }
            if next() % 5 == 0 {
                bytes.truncate(next() as usize % bytes.len());
            }
            bytes
        };
        let input = mutate(&xz, &mut next);
        let mut out = Vec::new();
        let _ = pbzx_xz::decode(&input, &mut out, 1 << 16);
        assert!(out.len() <= 1 << 16, "round {round}");

        let input = mutate(&pbzx_bytes, &mut next);
        let report = pbzx::inspect(&mut Cursor::new(&input), 0, 8).unwrap();
        assert!(report.chunks.len() <= 8);
        let mut sink = Vec::new();
        let decoded = pbzx::decode(&mut Cursor::new(&input), 1 << 20, &mut sink).unwrap();
        assert!(sink.len() <= 1 << 20);
        if decoded.status != pbzx::PbzxStatus::Complete {
            assert!(decoded.reason.is_some());
        }

        let input = mutate(&aar, &mut next);
        let page = apple_archive::list(&input[..], 0, 16, 1 << 20);
        assert!(page.entries.len() <= 16);
        let mut sink = Vec::new();
        let _ = apple_archive::extract(&input[..], next() as usize % 6, 4096, 1 << 20, &mut sink);
        assert!(sink.len() <= 4096);

        let input = mutate(&aea_bytes, &mut next);
        let report = aea::inspect(&mut Cursor::new(&input)).unwrap();
        assert!(report.auth_data.len() <= 64);

        let input = mutate(&lzvn_stream, &mut next);
        let mut out = Vec::new();
        let _ = lzvn::decode(&input, &mut out, None, 256);
        assert!(out.len() <= 256);

        let input = mutate(&fork, &mut next);
        let mut attribute = b"fpmc".to_vec();
        attribute.extend(8u32.to_le_bytes());
        attribute.extend((next() % 300).to_le_bytes());
        let header = decmpfs::parse_header(&attribute).unwrap();
        let mut view: &[u8] = &input;
        let mut sink = Vec::new();
        let _ = decmpfs::decode(
            &header,
            &attribute,
            Some(&mut view as &mut dyn decmpfs::ForkSource),
            1024,
            &mut sink,
        );
        assert!(sink.len() <= 1024);

        let input = mutate(&aar, &mut next);
        let report = rtkit::inspect_bytes(&input, None, None);
        assert!(report.versions.len() <= 96 && report.labels.len() <= 256);
    }
}

/// Seeded mutations of an AEA profile 1 archive (made with a generated test
/// key) and of LZBITMAP streams. Any altered byte of the authenticated
/// region must end in an explicit failure with no plaintext released; the
/// random fill after the last cluster is the only unauthenticated area.
/// Every outcome stays within the declared plaintext and segment sizes.
#[test]
fn aea_and_lzbitmap_survive_hostile_mutation() {
    use zword::aea_reader::{AeaArchive, AeaKeySource, encode_profile1_for_tests};
    use zword::lzbitmap;
    let key = [0x42u8; 32];
    let plain: Vec<u8> = (0..20_000u32).map(|i| (i * 7 % 253) as u8).collect();
    let padding = 40;
    let archive = encode_profile1_for_tests(&plain, &key, &[("k", b"v")], 1024, 4, padding);
    let authenticated_end = archive.len() - padding;
    // Literal + period copies + stored chunk + end chunk.
    let zbm: Vec<u8> = [
        &b"ZBM\x09"[..],
        &[0x10, 0, 0, 0x0a, 0, 0],
        b"0123456789",
        &[0x06, 0, 0, 0, 0, 0],
    ]
    .concat();
    let mut state = 0x5eed_aea1_0000_0001_u64;
    let mut next = move || {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        state >> 33
    };
    for round in 0..300 {
        let mut bytes = archive.clone();
        let at = next() as usize % bytes.len();
        bytes[at] ^= 1 + (next() % 255) as u8;
        let truncated = next() % 7 == 0;
        if truncated {
            bytes.truncate(next() as usize % bytes.len());
        }
        let mut out = Vec::new();
        let result = AeaArchive::open(Cursor::new(&bytes), &AeaKeySource::Symmetric(key))
            .and_then(|mut opened| opened.decrypt_to(&mut out));
        assert!(out.len() <= plain.len(), "round {round}");
        if !truncated && at < authenticated_end {
            assert!(
                result.is_err(),
                "round {round}: flip at {at} was not detected"
            );
        } else if let Ok(written) = result {
            assert_eq!(written as usize, plain.len());
            assert_eq!(out, plain, "round {round}: released wrong plaintext");
        }

        // Random bytes after the magic, and mutated valid streams.
        let mut stream = if round % 2 == 0 {
            zbm.clone()
        } else {
            let mut random = b"ZBM\x09".to_vec();
            random.extend((0..64 + next() % 512).map(|_| next() as u8));
            random
        };
        for _ in 0..1 + next() % 4 {
            let at = 4 + next() as usize % (stream.len() - 4);
            stream[at] = next() as u8;
        }
        let mut out = Vec::new();
        let _ = lzbitmap::decode(&stream, &mut out, 4096);
        assert!(out.len() <= 4096, "round {round}");
    }
}

/// Hostile `com.apple.wkms.fcs-response` values (not JSON, wrong types,
/// bad base64, points off the curve or compressed, huge or empty wrapped
/// keys, a 31-byte unwrapped key) with a private key: every one is an
/// explicit `failed`/`unsupported` state, never a panic or released bytes.
#[test]
fn aea_fcs_responses_survive_hostile_values() {
    use zword::aea_crypto::hpke_seal_p256_for_tests;
    use zword::aea_reader::{AeaArchive, AeaError, AeaKeySource, encode_profile1_for_tests};
    let recipient = p256::SecretKey::from_slice(&[0x33; 32]).unwrap();
    let ephemeral = p256::SecretKey::from_slice(&[0x44; 32]).unwrap();
    let (enc, short_key) = hpke_seal_p256_for_tests(&recipient.public_key(), &ephemeral, &[1; 31]);
    let b64 = |bytes: &[u8]| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    };
    let mut off_curve = enc.clone();
    off_curve[64] ^= 1;
    let values: Vec<String> = vec![
        "not json".into(),
        "{}".into(),
        r#"{"enc-request":1,"wrapped-key":2}"#.into(),
        r#"{"enc-request":"***","wrapped-key":"AA=="}"#.into(),
        format!(r#"{{"enc-request":"{}","wrapped-key":""}}"#, b64(&enc)),
        format!(
            r#"{{"enc-request":"{}","wrapped-key":"{}"}}"#,
            b64(&off_curve),
            b64(&short_key)
        ),
        format!(
            r#"{{"enc-request":"{}","wrapped-key":"{}"}}"#,
            b64(&enc[..33]),
            b64(&short_key)
        ),
        format!(
            r#"{{"enc-request":"{}","wrapped-key":"{}"}}"#,
            b64(&enc),
            b64(&vec![0u8; 40_000])
        ),
        format!(
            r#"{{"enc-request":"{}","wrapped-key":"{}"}}"#,
            b64(&enc),
            b64(&short_key)
        ),
        format!(r#"{{"enc-request":"{}"}}"#, "A".repeat(70_000)),
    ];
    for value in values {
        let bytes = encode_profile1_for_tests(
            b"payload",
            &[7; 32],
            &[("com.apple.wkms.fcs-response", value.as_bytes())],
            64,
            2,
            0,
        );
        let mut out = Vec::new();
        let result = AeaArchive::open(
            Cursor::new(&bytes),
            &AeaKeySource::PrivateKey(recipient.clone()),
        )
        .and_then(|mut archive| archive.decrypt_to(&mut out));
        assert!(
            matches!(
                result,
                Err(AeaError::Authentication(_) | AeaError::Invalid(_))
            ),
            "{}: {result:?}",
            &value[..value.len().min(60)]
        );
        assert!(out.is_empty());
    }
}

#[path = "objc_builder.rs"]
#[allow(dead_code)]
mod objc_builder;

/// Objective-C and Swift metadata readers (objc-swift track) on images
/// whose metadata sections hold seeded random words biased toward
/// in-image pointers, counts and relative offsets: no panic, every answer
/// carries a state, and no allocation above the shared bound.
#[test]
fn objc_and_swift_metadata_survive_random_sections() {
    use objc_builder::*;
    use zword::macho_meta::{MachoMeta, PlainPointers};
    let mut state = 0x9e37_79b9_7f4a_7c15_u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    let sections: [(&str, &str, u64, u64); 14] = [
        ("__TEXT", "__objc_methname", 0x2000, 0x200),
        ("__TEXT", "__swift5_types", 0x2200, 0x40),
        ("__TEXT", "__swift5_fieldmd", 0x2240, 0x100),
        ("__TEXT", "__swift5_proto", 0x2340, 0x20),
        ("__TEXT", "__swift5_assocty", 0x2360, 0x40),
        ("__TEXT", "__swift5_typeref", 0x23A0, 0x60),
        ("__TEXT", "__const", 0x2400, 0x400),
        ("__TEXT", "__objc_stubs", 0x2800, 0x80),
        ("__DATA_CONST", "__objc_classlist", 0x4000, 0x40),
        ("__DATA_CONST", "__objc_catlist", 0x4040, 0x20),
        ("__DATA_CONST", "__objc_protolist", 0x4060, 0x20),
        ("__DATA_CONST", "__objc_const", 0x4100, 0x800),
        ("__DATA", "__objc_selrefs", 0x8000, 0x40),
        ("__DATA", "__objc_data", 0x9000, 0x400),
    ];
    for _ in 0..400 {
        let cpu = if next() & 1 == 0 {
            CPU_TYPE_ARM64
        } else {
            CPU_TYPE_X86_64
        };
        let mut m = MachO::new(cpu);
        for (segment, name, offset, size) in sections {
            let address = m.section(segment, name, offset, size, 0);
            for word in 0..size / 8 {
                let value = match next() % 6 {
                    0 => BASE + next() % IMAGE_SIZE,
                    // An entsize-and-count word, sometimes relative.
                    1 => ((next() % 64) << 32) | ((next() % 2) << 31) | 12,
                    2 => u64::MAX,
                    // Two 32-bit relative offsets.
                    3 => ((next() % 0x4000) << 32) | (next() % 0x4000),
                    4 => 0,
                    _ => next(),
                };
                m.u64(address + word * 8, value);
            }
        }
        let file = m.finish();
        let meta = MachoMeta::from_file_bytes(&file).expect("the header is valid");
        let pointers = PlainPointers { meta: &meta };
        let objc = zword::objc::parse(&meta, &pointers);
        assert!(objc.status.is_some());
        let _ = objc.method_functions(&meta);
        for class in &objc.classes {
            let _ = objc.superclass_chain(class.address);
        }
        let swift = zword::swift::parse(&meta, &pointers);
        assert!(swift.status.is_some());
        let _ = swift.named_functions();
    }
    // Random Swift names: never a panic, never unbounded.
    let alphabet = b"0123456789ABCDEFGLMOPSTVWXYZ_acdfghilmnpqstuvxyz";
    for _ in 0..2_000 {
        let length = (next() % 64) as usize;
        let body: String = (0..length)
            .map(|_| alphabet[(next() % alphabet.len() as u64) as usize] as char)
            .collect();
        let _ = zword::demangle_swift::demangle(&format!("$s{body}"));
        let _ = zword::demangle_swift::demangle_type(body.as_bytes(), 0, None);
    }
    if let Some((largest, _)) = common::allocation_peaks() {
        assert!(largest <= common::MAX_SINGLE_ALLOCATION_BYTES);
    }
}

// ---------------------------------------------------------------------------
// Apple kernelcaches (zword::kernelcache, kernel_symbols, xnu_plist,
// thread_starts): synthetic collections from tests/kernel_fixture.rs.
// ---------------------------------------------------------------------------

#[path = "kernel_fixture.rs"]
mod kernel_fixture;

mod kernelcache_hostile {
    use super::kernel_fixture::*;
    use zword::kernelcache::{Kernelcache, Status};
    use zword::{kernel_symbols, thread_starts, xnu_plist};

    fn open_bytes(
        scratch: &super::Scratch,
        name: &str,
        bytes: &[u8],
    ) -> anyhow::Result<Kernelcache> {
        let path = scratch.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        Kernelcache::open(&path)
    }

    #[test]
    fn hostile_plists_fail_with_explicit_errors() {
        // Unterminated, deeply nested, dangling references, oversized keys,
        // and a reference bomb that would expand far past the value budget.
        assert!(xnu_plist::parse(b"<plist><dict><key>a</key><string>x").is_err());
        let deep = "<array>".repeat(10_000) + &"</array>".repeat(10_000);
        assert!(xnu_plist::parse(deep.as_bytes()).is_err());
        assert!(xnu_plist::parse(b"<plist><string IDREF=\"1\"/></plist>").is_err());
        let key = format!("<dict><key>{}</key><true/></dict>", "k".repeat(8192));
        assert!(xnu_plist::parse(key.as_bytes()).is_err());
        let mut bomb = String::from("<array><array ID=\"0\">");
        bomb.push_str(&"<true/>".repeat(1000));
        bomb.push_str("</array>");
        for _ in 0..10_000 {
            bomb.push_str("<array IDREF=\"0\"/>");
        }
        bomb.push_str("</array>");
        assert!(xnu_plist::parse(bomb.as_bytes()).is_err());
        // A string bomb: one 1 MiB string referenced 100,000 times would
        // clone 100 GiB unless references are charged by size.
        let mut strings = String::from("<array><string ID=\"s\">");
        strings.push_str(&"x".repeat(1 << 20));
        strings.push_str("</string>");
        strings.push_str(&"<string IDREF=\"s\"/>".repeat(100_000));
        strings.push_str("</array>");
        assert!(xnu_plist::parse(strings.as_bytes()).is_err());
        assert!(xnu_plist::parse(b"<integer>0xzz</integer>").is_err());
        assert!(xnu_plist::parse(b"<string>&bogus;</string>").is_err());
    }

    #[test]
    fn hostile_thread_starts_stay_bounded() {
        // A chain whose delta leaves the image, a slot that is a bind, and
        // a start list without a terminator.
        let starts = thread_starts::ThreadStarts {
            stride: 8,
            starts: vec![0, 0x10, u32::MAX - 8],
        };
        let walk = thread_starts::walk(&starts, u64::MAX - 0x20, |address| {
            Some(if address % 0x20 == 0 {
                1 << 62
            } else {
                0x7ff << 51
            })
        });
        assert!(walk.chains_cut >= 2);
        assert!(walk.locations.len() <= 4);
        let section: Vec<u8> = std::iter::once(1u32)
            .chain(0..1000)
            .flat_map(u32::to_le_bytes)
            .collect();
        let parsed = thread_starts::parse_starts(&section).unwrap();
        assert_eq!(parsed.starts.len(), 1000);
        assert!(thread_starts::parse_starts(&[1, 0]).is_err());
    }

    #[test]
    fn hostile_kernelcache_layouts_report_partial_or_fail() {
        let scratch = super::Scratch::new("kernelcache");
        let good = fileset_kernelcache();
        // Truncated payload: the fixup blob and the data are gone.
        let truncated = open_bytes(&scratch, "truncated", &good[..LINKEDIT as usize - 0x100]);
        if let Ok(cache) = truncated {
            assert_ne!(cache.status, Status::Complete);
        }
        // Huge declared page counts in the chained starts.
        let mut huge = good.clone();
        let starts = LINKEDIT as usize + 32 + 4 + 4 * 5;
        huge[starts + 20..starts + 22].copy_from_slice(&u16::MAX.to_le_bytes());
        huge[starts..starts + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        let cache = open_bytes(&scratch, "huge", &huge).unwrap();
        assert_eq!(cache.status, Status::Partial);
        // A chain that loops back on itself cannot: deltas only move
        // forward, so a self-referencing page start ends after one page.
        let mut cyclic = good.clone();
        for slot in 0..0x800usize {
            let at = DATA_CONST as usize + slot * 8;
            cyclic[at..at + 8]
                .copy_from_slice(&kernel_cache_pointer(0x8000, None, 2).to_le_bytes());
        }
        let cache = open_bytes(&scratch, "cyclic", &cyclic).unwrap();
        let analysis = kernel_symbols::analyze(&cache);
        assert!(analysis.names.len() < 1 << 16);
        // A plist that does not parse leaves the kexts without versions
        // and the collection partial.
        let mut plist = good.clone();
        plist[PRELINK_INFO as usize + 60] = b'<';
        plist[PRELINK_INFO as usize + 61] = b'/';
        let cache = open_bytes(&scratch, "plist", &plist).unwrap();
        assert_eq!(cache.status, Status::Partial);
        // Millions of fileset entries are rejected by the command bounds.
        let mut commands = good.clone();
        commands[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(open_bytes(&scratch, "commands", &commands).is_err());
    }
}

// ---------------------------------------------------------------------------
// Mach-O loader fixups (src/macho_fixups.rs): an arm64e image with chained
// fixups, mutated in its fixup payload and its chained slots.
// ---------------------------------------------------------------------------

#[path = "fixtures/macho_fixups/builder.rs"]
mod macho_fixups_builder;

#[test]
fn macho_chained_fixups_survive_hostile_mutation() {
    use macho_fixups_builder as fixture;
    let starts = fixture::SegmentStarts {
        page_size: 0x4000,
        pointer_format: 12, // DYLD_CHAINED_PTR_ARM64E_USERLAND24
        segment_offset: fixture::DATA,
        max_valid_pointer: 0,
        page_count: 2,
        page_starts: vec![0, 0x10],
    };
    let blob = fixture::chained(
        &[None, Some(starts), None],
        2,
        &[
            fixture::Import::Addend(1, false, 1, 0),
            fixture::Import::Addend(2, true, 8, -4),
        ],
        0,
        b"\0_first\0_second\0",
    );
    // Rebase (next 1), auth rebase (next 1), bind (end); page 1 one rebase.
    let slots = [
        fixture::slot64(fixture::DATA, 0x1000 | 1 << 51),
        fixture::slot64(fixture::DATA + 8, 0x1010 | 0xbeef << 32 | 1 << 51 | 1 << 63),
        fixture::slot64(fixture::DATA + 16, 1 | 1 << 62),
        fixture::slot64(fixture::DATA + 0x4010, 0x2000),
    ];
    let bytes = fixture::image(
        fixture::CPU_TYPE_ARM64,
        fixture::ARM64E_PAC00,
        0x1_0000_0000,
        fixture::Fixups::Chained(blob.clone()),
        &slots,
    );
    let linkedit = fixture::LINKEDIT as usize;
    let data = fixture::DATA as usize;
    let seed = common::Seed::new("arm64e_chained_fixups", bytes)
        .words(linkedit..linkedit + blob.len(), 4, false)
        .words(linkedit..linkedit + blob.len(), 2, false)
        .words(data..data + 24, 8, false)
        .words(data + 0x4010..data + 0x4018, 8, false)
        .cuts(&[linkedit, linkedit + 28, linkedit + blob.len() - 1]);
    let scratch = Scratch::new("macho_fixups");
    let target = common::Target::new("macho_chained_fixups", vec![seed], 400);
    common::run_target(target, move |input| {
        let table = zword::macho_fixups::decode_bytes(input);
        common::bounded(&table.summary())?;
        if table.fixups.len() > input.len() / 4 {
            return Err(format!(
                "{} fixups from {} bytes",
                table.fixups.len(),
                input.len()
            ));
        }
        // The same decoding through an opened image, and the evidence
        // pass that consumes it.
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let name = format!(
            "image-{}",
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let path = scratch.file(&name, input);
        let pointers = Image::open(&path)
            .map(|image| zword::macho_fixups::code_pointers(&image, 1 << 16).0.len())
            .unwrap_or(0);
        let _ = std::fs::remove_file(&path);
        if pointers > table.fixups.len() {
            return Err("more code pointers than fixups".to_owned());
        }
        Ok(match table.status {
            zword::macho_fixups::FixupStatus::Complete
            | zword::macho_fixups::FixupStatus::Absent => common::Outcome::Accepted,
            _ => common::Outcome::Rejected,
        })
    });
}

#[path = "dyld_builder/mod.rs"]
mod dyld_builder;

/// Mutated dyld shared caches (headers, mapping and image tables, slide
/// info, linkedit tables, ObjC tables) through the cache reader and every
/// agent query: no panic, bounded answers, bounded allocation.
#[test]
fn dyld_cache_reader_survives_hostile_mutation() {
    use dyld_builder as fixture;
    use zword::dyld_cli::{DyldAction, DyldQuery};
    let mut seeds = Vec::new();
    for (name, spec) in [
        (
            "dyld_arm64e_v3",
            fixture::Spec::new(fixture::Arch::Arm64e, fixture::Slide::V3),
        ),
        (
            "dyld_arm64e_v5",
            fixture::Spec::new(fixture::Arch::Arm64e, fixture::Slide::V5),
        ),
        (
            "dyld_arm64_v2",
            fixture::Spec::new(fixture::Arch::Arm64, fixture::Slide::V2),
        ),
        (
            "dyld_arm64_v1",
            fixture::Spec::new(fixture::Arch::Arm64, fixture::Slide::V1Legacy),
        ),
        (
            "dyld_x86_64_v2",
            fixture::Spec::new(fixture::Arch::X86_64, fixture::Slide::V2),
        ),
    ] {
        let bytes = fixture::build(&spec).file("").to_vec();
        let length = bytes.len();
        let data = (fixture::DATA - fixture::B) as usize;
        let linkedit = (fixture::LINKEDIT - fixture::B) as usize;
        let objc = (fixture::OBJC_OPT - fixture::B) as usize;
        seeds.push(
            common::Seed::new(name, bytes)
                .words(0..0x600, 4, false)
                .words(0..0x600, 8, false)
                .words(data + 0x100..data + 0x300, 8, false)
                .words(linkedit + 0x1000..linkedit + 0x3000, 4, false)
                .words(objc..objc + 0x500, 4, false)
                .words(0x28000.min(length)..length, 4, false)
                .cuts(&[0x200, 0x1000, data, linkedit, length - 1]),
        );
    }
    let scratch = Scratch::new("dyld_cache_reader");
    let target = common::Target::new("dyld_cache_reader", seeds, 300);
    common::run_target(target, move |input| {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let name = format!(
            "cache-{}",
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let path = scratch.file(&name, input);
        let outcome = match zword::dyld_reader::DyldFiles::open(&path) {
            Err(_) => common::Outcome::Rejected,
            Ok(files) => {
                let query = |image: &str| DyldQuery {
                    image: Some(image.to_owned()),
                    function: Some("_foo".to_owned()),
                    query: Some("o".to_owned()),
                    address: Some(format!("0x{:x}", fixture::GOT)),
                    cross_image: true,
                    max_images: Some(8),
                    limit: Some(16),
                    ..Default::default()
                };
                for action in [
                    DyldAction::Info,
                    DyldAction::Images,
                    DyldAction::Image,
                    DyldAction::Symbols,
                    DyldAction::Exports,
                    DyldAction::Resolve,
                    DyldAction::Pointers,
                    DyldAction::Callers,
                    DyldAction::Callees,
                    DyldAction::Strings,
                    DyldAction::Stubs,
                    DyldAction::Objc,
                ] {
                    if let Ok(answer) = zword::dyld_cli::answer(&files, action, &query("1")) {
                        common::bounded(&answer)?;
                    }
                }
                if let Ok(layout) = files.layout(1) {
                    let _ = zword::dyld_meta::read(&files, &layout);
                }
                common::Outcome::Accepted
            }
        };
        let _ = std::fs::remove_file(&path);
        Ok(outcome)
    });
}

/// Mutated ELF32 ARM relocatable objects (header, section headers, symbol
/// and relocation tables) through the object layout and the image reader
/// that opens its result: no panic, a bounded report, and an image no
/// larger than the layout budget (four times the object plus 64 MiB) and
/// the report. Two built seeds lean on that bound: section headers that
/// share one 4 KiB name, and imports with 4 KiB names that Thumb code
/// jumps to and A32 code calls (three copies of each name).
#[test]
fn arm32_relocatable_objects_survive_hostile_mutation() {
    let mut seeds = Vec::new();
    for name in [
        "arm32_kmod/kmod-arm.ko",
        "arm32_kmod/kmod-thumb.ko",
        "arm32_apcs/apcs-O0.o",
        "arm32_apcs/apcs-O2.o",
        "arm32_apcs/pg-O0.o",
        "arm32_apcs/pg-O2.o",
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(name);
        let bytes = std::fs::read(path).unwrap();
        let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let table = word(32);
        let count = usize::from(u16::from_le_bytes([bytes[48], bytes[49]]));
        let length = bytes.len();
        let mut seed = common::Seed::new(name, bytes.clone())
            .words(16..24, 2, false)
            .words(24..40, 4, false)
            .words(40..52, 2, false)
            .words(table..table + count * 40, 4, false)
            .cuts(&[16, 51, 52, table, table + 40, table + 79, length - 1]);
        for index in 0..count {
            let header = table + index * 40;
            let (kind, offset, size) = (word(header + 4), word(header + 16), word(header + 20));
            match kind {
                // SHT_SYMTAB: name, value, size; then info, other, shndx.
                2 => {
                    seed = seed.words(offset..offset + size, 4, false).words(
                        offset..offset + size,
                        2,
                        false,
                    );
                }
                // SHT_REL, SHT_RELA.
                9 | 4 => seed = seed.words(offset..offset + size, 4, false),
                _ => {}
            }
            seed = seed.cuts(&[offset, offset + size / 2]);
        }
        seeds.push(seed);
    }
    // 400 one-byte sections named by one 4 KiB string (the section-name
    // table is section 1).
    {
        let count = 401usize;
        let mut bytes = vec![0u8; 52];
        bytes[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1, 1, 0]);
        bytes[16] = 1;
        bytes[18] = 40;
        bytes[20] = 1;
        bytes[40] = 52;
        bytes[46] = 40;
        bytes[48..50].copy_from_slice(&(count as u16 + 1).to_le_bytes());
        bytes[50] = 1;
        bytes.extend_from_slice(&[b'n'; 4096]);
        let table = bytes.len();
        bytes[32..36].copy_from_slice(&(table as u32).to_le_bytes());
        bytes.extend_from_slice(&[0u8; 40]);
        for index in 0..count {
            let (kind, flags) = if index == 0 { (3u32, 0u32) } else { (1, 2) };
            let size: u32 = if index == 0 { 4096 } else { 1 };
            let mut header = [0u8; 40];
            header[4..8].copy_from_slice(&kind.to_le_bytes());
            header[8..12].copy_from_slice(&flags.to_le_bytes());
            header[16..20].copy_from_slice(&52u32.to_le_bytes());
            header[20..24].copy_from_slice(&size.to_le_bytes());
            header[32..36].copy_from_slice(&1u32.to_le_bytes());
            bytes.extend_from_slice(&header);
        }
        let length = bytes.len();
        seeds.push(
            common::Seed::new("shared_section_names", bytes)
                .words(24..52, 2, false)
                .words(table..table + 40 * 8, 4, false)
                .words(length - 80..length, 4, false)
                .cuts(&[table, table + 40, length - 1]),
        );
    }
    // 200 undefined symbols with distinct 4 KiB names, each called from
    // A32 code and jumped to from Thumb code. Sections: A32 code, T32
    // code, their REL tables, .symtab, .strtab.
    {
        let count = 200u32;
        let mut state = 0x2545_f491u32;
        let mut strings: Vec<u8> = (0..16 * 1024)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 17;
                state ^= state << 5;
                b'a' + (state % 26) as u8
            })
            .collect();
        strings[0] = 0;
        strings[1..7].copy_from_slice(b"$a\0$t\0");
        let mut symbols = vec![0u8; 16 * 3];
        symbols[16..20].copy_from_slice(&1u32.to_le_bytes());
        symbols[16 + 14] = 1;
        symbols[32..36].copy_from_slice(&4u32.to_le_bytes());
        symbols[32 + 14] = 2;
        for index in 0..count {
            let mut row = [0u8; 16];
            row[0..4].copy_from_slice(&(8 + index * 32).to_le_bytes());
            row[12] = 0x10;
            symbols.extend_from_slice(&row);
        }
        let arm: Vec<u8> = 0xebff_fffeu32.to_le_bytes().repeat(count as usize);
        let thumb: Vec<u8> = [0xff, 0xf7, 0xfe, 0xbf].repeat(count as usize);
        let rel = |kind: u32| -> Vec<u8> {
            (0..count)
                .flat_map(|index| {
                    let mut row = [0u8; 8];
                    row[0..4].copy_from_slice(&(index * 4).to_le_bytes());
                    row[4..8].copy_from_slice(&(((index + 3) << 8) | kind).to_le_bytes());
                    row
                })
                .collect()
        };
        // (type, flags, bytes, link, info, align, entry size)
        let parts: [(u32, u32, Vec<u8>, u32, u32, u32, u32); 6] = [
            (1, 6, arm, 0, 0, 4, 0),
            (1, 6, thumb, 0, 0, 2, 0),
            (9, 0, rel(28), 5, 1, 4, 8),
            (9, 0, rel(30), 5, 2, 4, 8),
            (2, 0, symbols, 6, 3, 4, 16),
            (3, 0, strings, 0, 0, 1, 0),
        ];
        let mut bytes = vec![0u8; 52];
        bytes[..8].copy_from_slice(&[0x7f, b'E', b'L', b'F', 1, 1, 1, 0]);
        bytes[16] = 1;
        bytes[18] = 40;
        bytes[20] = 1;
        bytes[40] = 52;
        bytes[46] = 40;
        bytes[48] = 7;
        let mut headers = vec![0u8; 40];
        let mut fields = Vec::new();
        for (kind, flags, data, link, info, align, entry) in parts {
            if kind != 1 && kind != 3 {
                fields.push(bytes.len()..bytes.len() + data.len().min(1024));
            }
            for value in [
                0,
                kind,
                flags,
                0,
                bytes.len() as u32,
                data.len() as u32,
                link,
                info,
                align,
                entry,
            ] {
                headers.extend_from_slice(&value.to_le_bytes());
            }
            bytes.extend_from_slice(&data);
            bytes.resize(bytes.len().next_multiple_of(4), 0);
        }
        let table = bytes.len();
        bytes[32..36].copy_from_slice(&(table as u32).to_le_bytes());
        bytes.extend_from_slice(&headers);
        let mut seed = common::Seed::new("long_import_names", bytes)
            .words(table..table + headers.len(), 4, false)
            .cuts(&[table, table + 40]);
        for range in fields {
            seed = seed.words(range, 4, false);
        }
        seeds.push(seed);
    }
    let scratch = Scratch::new("arm32_objects");
    let target = common::Target::new("arm32_relocatable_objects", seeds, 1_500);
    common::run_target(target, move |input| {
        let layout = match zword::elf_rel::layout(input, "hostile") {
            Ok(layout) => layout,
            Err(_) => return Ok(common::Outcome::Rejected),
        };
        common::bounded(&layout.report)?;
        // The image is the object's header, what the layout budget counts
        // (the laid-out sections and every table zword adds) and the
        // report in its trailer.
        let budget =
            zword::elf_rel::layout_budget(input.len()) + zword::elf_rel::MAX_REPORT_BYTES + 4096;
        if layout.bytes.len() as u64 > budget {
            return Err(format!(
                "{} bytes laid out from {}",
                layout.bytes.len(),
                input.len()
            ));
        }
        if layout
            .report
            .sections
            .iter()
            .any(|section| section.address.saturating_add(section.size) > 1 << 32)
        {
            return Err("a section is laid out past 4 GiB".to_owned());
        }
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let name = format!(
            "object-{}",
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );
        let path = scratch.file(&name, &layout.bytes);
        let opened = Image::open(&path).map(|image| {
            let _ = image.is_executable_address(0x10000);
            let _ = image.read_mapped_bytes(0x10000, 64);
        });
        let _ = std::fs::remove_file(&path);
        // What zword lays out, its own reader opens.
        opened.map_err(|error| format!("the laid-out image does not open: {error:#}"))?;
        Ok(common::Outcome::Accepted)
    });
}

/// The CPU time in the harness reports is that of the worker thread: waiting
/// does not add to it, computing does. Nothing is checked where the system
/// does not report it.
#[test]
fn thread_cpu_time_counts_work_and_not_waiting() {
    use std::time::{Duration, Instant};

    let before = common::thread_cpu_time();
    std::thread::sleep(Duration::from_millis(400));
    let Some(waited) = common::cpu_since(before) else {
        eprintln!("the CPU time of a thread is not observable on this host");
        return;
    };
    assert!(waited < Duration::from_millis(200), "{waited:?}");

    // However busy the machine is, the work ends when it was given the time.
    let (started, before) = (Instant::now(), common::thread_cpu_time());
    let mut value = 1_u64;
    let worked = loop {
        for _ in 0..100_000 {
            value = std::hint::black_box(value.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 1);
        }
        match common::cpu_since(before) {
            Some(worked) if worked < Duration::from_millis(300) => {}
            worked => break worked,
        }
        assert!(
            started.elapsed() < Duration::from_secs(300),
            "computing did not count as CPU time"
        );
    };
    // Within two clock ticks, a thread has no more CPU time than passed.
    if let Some(worked) = worked {
        assert!(
            worked <= started.elapsed() + Duration::from_millis(50),
            "{worked:?} in {:?}",
            started.elapsed()
        );
    }
}
