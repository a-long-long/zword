//! Independently authored Intel SystemKC headers and format-11 chains.

mod kernel_fixture;

use kernel_fixture::{Bytes, fileset_entry, mach_header, segment_command};
use zword::kernelcache::{
    CPU_TYPE_X86_64, FixupSummary, Kernelcache, MH_FILESET, MH_KEXT_BUNDLE, PointerProvenance,
    Status,
};
use zword::macho_fixups::{FixupStatus, FixupTarget, decode_bytes};

const BASE: u64 = 0xffff_ff80_0020_0000;
const OUTER: u64 = 0x6000;
const INNER: u64 = 0x6100;
const BOOT: &str = "<key>_BootKCID</key><data>AQEBAQEBAQEBAQEBAQEBAQ==</data>";

fn scratch_path() -> std::path::PathBuf {
    use std::sync::atomic::{AtomicUsize, Ordering};
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    std::env::temp_dir().join(format!(
        "zword-systemkc-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ))
}

fn open(bytes: Bytes) -> Kernelcache {
    let path = scratch_path();
    std::fs::write(&path, bytes.0).unwrap();
    let cache = Kernelcache::open(&path).unwrap();
    let _ = std::fs::remove_file(&path);
    cache
}

// One record for the second segment. The member and the collection
// both declare delta 0x1000, from different image bases.
fn starts(bytes: &mut Bytes, at: u64, pages: &[u16]) -> Vec<u8> {
    bytes.u32(at + 4, 32);
    bytes.u32(at + 32, 2);
    bytes.u32(at + 40, 16);
    let info = at + 48;
    bytes.u32(info, 22 + 2 * pages.len() as u32);
    bytes.u16(info + 4, 4096);
    bytes.u16(info + 6, 11);
    bytes.u64(info + 8, 0x1000);
    bytes.u16(info + 20, pages.len() as u16);
    for (index, page) in pages.iter().enumerate() {
        bytes.u16(info + 22 + 2 * index as u64, *page);
    }
    [0x8000_0034u32, 16, at as u32, 80]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect()
}

fn collection(keys: &str, outer: bool) -> Bytes {
    let mut bytes = Bytes(vec![0; 0x7000]);
    let segment =
        |name, offset, size| segment_command(name, BASE + offset, size, offset, size, 1, &[]);
    let mut commands = vec![
        segment("__TEXT", 0, 0x1000),
        segment("__BRANCH_GOTS", 0x1000, 0x1000),
        segment("__PRELINK_INFO", 0x2000, 0x1000),
        segment("__REGION0", 0x3000, 0x3000),
        segment("__LINKEDIT", 0x6000, 0x1000),
        fileset_entry("com.example.member", BASE + 0x3000, 0x3000),
    ];
    if outer {
        commands.push(starts(&mut bytes, OUTER, &[0]));
    }
    bytes.put(0, &mach_header(MH_FILESET, &commands));
    let commands = [
        segment("__TEXT", 0x3000, 0x1000),
        segment("__DATA", 0x4000, 0x2000),
        starts(&mut bytes, INNER, &[0xff0, 8]),
    ];
    bytes.put(0x3000, &mach_header(MH_KEXT_BUNDLE, &commands));
    for at in [0, 0x3000] {
        bytes.u32(at + 4, CPU_TYPE_X86_64);
        bytes.u32(at + 8, 3);
    }
    bytes.put(0x2000, format!("<plist><dict>{keys}<key>_PrelinkKCID</key><data>AgICAgICAgICAgICAgICAg==</data><key>_PrelinkInfoDictionary</key><array/></dict></plist>").as_bytes());
    // Level zero deliberately aliases a plausible local address.
    bytes.u64(0x1000, 0x3150);
    bytes.u64(0x4ff0, (14 << 51) | (1 << 30) | 0x3150);
    bytes.u64(0x4ffe, 0x3150);
    bytes.u64(0x5008, (1 << 30) | 0x3200);
    bytes
}

#[test]
fn nested_locations_use_member_bases_and_targets_use_collection_levels() {
    let cache = open(collection(BOOT, true));
    assert_eq!(cache.status, Status::Complete, "{:?}", cache.warnings);
    assert!(matches!(
        cache.fixup_summary,
        FixupSummary::Chained {
            slot_count: 4,
            external_count: 2,
            member_tables: Some(1),
            inferred_local_level: Some(1),
            chains_cut: 0,
            ..
        }
    ));
    let mut visited = Vec::new();
    cache.for_each_candidate_slot(10, |address| visited.push(address - BASE));
    assert_eq!(visited, [0x1000, 0x4ff0, 0x4ffe, 0x5008]);
    for at in [0x1000, 0x4ffe] {
        let read = cache.read_pointer(BASE + at).unwrap();
        assert_eq!(read.provenance, PointerProvenance::ChainedFixup);
        assert_eq!(read.external, Some((0, 0x3150)));
        assert_eq!(read.target, None);
        assert_eq!(cache.pointer_target(BASE + at), None);
    }
    assert_eq!(cache.pointer_target(BASE + 0x4ff0), Some(BASE + 0x3150));
    assert_eq!(cache.pointer_target(BASE + 0x5008), Some(BASE + 0x3200));
    assert_eq!(
        cache.read_pointer(BASE + 0x4000).unwrap().provenance,
        PointerProvenance::NotAFixup
    );
    let nested_only = open(collection(BOOT, false));
    assert_eq!(nested_only.fixup_slot_count(), Some(3));
    assert_eq!(
        nested_only.pointer_target(BASE + 0x4ff0),
        Some(BASE + 0x3150)
    );
}

fn boot_collection() -> Bytes {
    let mut bytes = Bytes(vec![0; 0x7000]);
    let commands = [
        segment_command("__TEXT", BASE, 0x1000, 0, 0x1000, 1, &[]),
        segment_command("__DATA", BASE + 0x1000, 0x2000, 0x1000, 0x2000, 1, &[]),
        segment_command("__HIB", BASE - 0x1000, 0x1000, 0x3000, 0x1000, 1, &[]),
        segment_command("__REGION", BASE + 0x4000, 0x1000, 0x4000, 0x1000, 1, &[]),
        segment_command("__LINKEDIT", BASE + OUTER, 0x1000, OUTER, 0x1000, 1, &[]),
        fileset_entry("com.apple.kernel", BASE + 0x4000, 0x4000),
        starts(&mut bytes, OUTER, &[0xff0, 8]),
    ];
    bytes.put(0, &mach_header(MH_FILESET, &commands));
    bytes.put(0x4000, &mach_header(zword::kernelcache::MH_EXECUTE, &[]));
    for at in [0, 0x4000] {
        bytes.u32(at + 4, CPU_TYPE_X86_64);
        bytes.u32(at + 8, 3);
    }
    bytes.u64(0x1ff0, (14 << 51) | 0x5100);
    bytes.u64(0x1ffe, 0x200);
    bytes.u64(0x2008, (1 << 30) | 0x5100);
    bytes
}

// The generic reader warns about missing trailing zero segment entries.
// Include them to isolate collection diagnostics from that separate check.
fn full_outer_starts(bytes: &mut Bytes) {
    let record = (OUTER + 48) as usize;
    bytes.0.copy_within(record..record + 26, record + 8);
    bytes.u32(OUTER + 32, 5);
    bytes.u32(OUTER + 40, 24);
    bytes.u64(OUTER + 48, 0);
    let size = u32::from_le_bytes(bytes.0[20..24].try_into().unwrap());
    bytes.u32(32 + u64::from(size) - 4, 88);
}

#[test]
fn boot_target_base_includes_hib_below_header_without_shifting_the_slots() {
    let cache = open(boot_collection());
    assert_eq!(cache.status, Status::Complete, "{:?}", cache.warnings);
    assert_eq!(cache.base_address(), Some(BASE));
    let json = serde_json::to_value(&cache.fixup_summary).unwrap();
    assert_eq!(json["target_base"], "0xffffff80001ff000");
    assert_eq!(cache.pointer_target(BASE + 0x1ff0), Some(BASE + 0x4100));
    assert_eq!(cache.pointer_target(BASE + 0x1ffe), Some(BASE - 0xe00));
    assert_eq!(
        cache.read_pointer(BASE + 0x2008).unwrap().external,
        Some((1, 0x5100))
    );
    assert!(matches!(cache.fixup_summary, FixupSummary::Chained {
        slot_count: 3, external_count: 1, member_tables: None,
        inferred_local_level: Some(0), target_base: Some(at), ..
    } if at == BASE - 0x1000));

    let table = decode_bytes(&boot_collection().0);
    assert_eq!(table.image_base, BASE);
    for address in [BASE + 0x1ff0, BASE + 0x1ffe] {
        assert_eq!(
            table.at(address).unwrap().static_value(),
            cache.pointer_target(address)
        );
    }
    assert_eq!(
        table.at(BASE + 0x2008).unwrap().target,
        FixupTarget::OtherImage {
            level: 1,
            offset: 0x5100
        }
    );

    let mut full = boot_collection();
    full_outer_starts(&mut full);
    let complete = decode_bytes(&full.0);
    assert_eq!(
        complete.status,
        FixupStatus::Complete,
        "{:?}",
        complete.warnings
    );
    assert_eq!(complete.fixups, table.fixups);
}

fn assert_unresolved(bytes: &Bytes, address: u64, level: u8, offset: u64) {
    let table = decode_bytes(&bytes.0);
    assert_eq!(table.status, FixupStatus::Partial);
    assert!(table.warnings.iter().any(|w| w.contains("Intel fileset")));
    let slot = table.at(address).unwrap();
    assert_eq!(slot.static_value(), None);
    assert_eq!(slot.target, FixupTarget::OtherImage { level, offset });
}

#[test]
fn generic_reader_keeps_non_boot_collection_offsets_unresolved() {
    for keys in [BOOT, ""] {
        for level in 0..=1 {
            let mut bytes = collection(keys, true);
            full_outer_starts(&mut bytes);
            bytes.u64(0x1000, (u64::from(level) << 30) | 0x3150);
            assert_unresolved(&bytes, BASE + 0x1000, level, 0x3150);
        }
    }
}

#[test]
fn generic_reader_cannot_exclude_fixups_with_only_member_chains() {
    let mut empty_outer = collection(BOOT, true);
    full_outer_starts(&mut empty_outer);
    empty_outer.u32(OUTER + 40, 0);
    for bytes in [collection(BOOT, false), empty_outer] {
        let table = decode_bytes(&bytes.0);
        assert_eq!(table.status, FixupStatus::Partial);
        assert!(!table.is_exhaustive());
        assert!(table.warnings.iter().any(|w| w.contains("Intel fileset")));
        assert!(table.fixups.is_empty());
        assert_eq!(open(bytes).fixup_slot_count(), Some(3));
    }
}

#[test]
fn mixed_member_cpu_contradicts_system_collection_ids() {
    let mut nested = collection(BOOT, true);
    nested.u32(0x3004, zword::kernelcache::CPU_TYPE_ARM64);
    let cache = open(nested);
    assert_eq!(cache.status, Status::Partial);
    assert_eq!(cache.pointer_target(BASE + 0x4ff0), None);

    let mut bytes = collection(BOOT, true);
    full_outer_starts(&mut bytes);
    bytes.u64(0x1000, (1 << 30) | 0x3150);
    // An arm64 member with no table of its own still contradicts the outer CPU.
    bytes.put(0x3000, &mach_header(MH_KEXT_BUNDLE, &[]));
    assert_unresolved(&bytes, BASE + 0x1000, 1, 0x3150);
    let cache = open(bytes);
    assert_eq!(cache.status, Status::Partial);
    assert!(matches!(
        cache.fixup_summary,
        FixupSummary::Chained {
            inferred_local_level: None,
            ..
        }
    ));
    let read = cache.read_pointer(BASE + 0x1000).unwrap();
    assert_eq!(read.target, None);
    assert_eq!(read.external, Some((1, 0x3150)));
    assert_eq!(
        cache.read_pointer(BASE + 0x4000).unwrap().provenance,
        PointerProvenance::IncompleteFixups
    );
}

#[test]
fn generic_reader_requires_readable_boot_members() {
    for (at, word) in [
        (0x4000, 0),                     // invalid magic
        (0x4000 + 12, MH_KEXT_BUNDLE),   // no primary executable
        (0x4000 + 20, u32::MAX),         // unreadable commands
        (32 + 5 * 72 + 24, 0),           // entry ID outside string storage
        (32 + 2 * 72 + 24, BASE as u32), // __HIB overlaps the header
    ] {
        let mut bytes = boot_collection();
        full_outer_starts(&mut bytes);
        bytes.u32(at, word);
        assert_unresolved(&bytes, BASE + 0x1ffe, 0, 0x200);
    }
}

#[test]
fn boot_level_requires_a_unique_mapped_kernel_and_readable_prelink() {
    let append = |command: Vec<u8>| {
        let mut bytes = boot_collection();
        let size = u32::from_le_bytes(bytes.0[20..24].try_into().unwrap());
        bytes.put(32 + u64::from(size), &command);
        bytes.u32(16, 8);
        bytes.u32(20, size + command.len() as u32);
        bytes
    };
    let mut mismatch = boot_collection();
    mismatch.u64(32 + 5 * 72 + 8, BASE + 0x4010);
    let duplicate = append(fileset_entry("com.apple.kernel", BASE + 0x4000, 0x4000));
    let mut unreadable = append(segment_command(
        "__PRELINK_INFO",
        BASE + 0x5000,
        0x1000,
        0x5000,
        0x1000,
        1,
        &[],
    ));
    unreadable.put(0x5000, b"<plist><dict>");
    for bytes in [mismatch, duplicate, unreadable] {
        assert_unresolved(&bytes, BASE + 0x1ffe, 0, 0x200);
        let cache = open(bytes);
        assert_eq!(cache.status, Status::Partial);
        let slot = cache.read_pointer(BASE + 0x1ffe).unwrap();
        assert_eq!(slot.target, None);
        assert_eq!(slot.external, Some((0, 0x200)));
    }
}

#[test]
fn generic_reader_rejects_conflicting_boot_evidence() {
    for keys in [BOOT, ""] {
        let mut bytes = collection(keys, true);
        full_outer_starts(&mut bytes);
        let size = u32::from_le_bytes(bytes.0[20..24].try_into().unwrap());
        let entry = fileset_entry("com.apple.kernel", BASE + 0x400, 0x400);
        bytes.put(32 + u64::from(size), &entry);
        bytes.u32(16, 8);
        bytes.u32(20, size + entry.len() as u32);
        bytes.put(0x400, &mach_header(zword::kernelcache::MH_EXECUTE, &[]));
        bytes.u32(0x404, CPU_TYPE_X86_64);
        if keys == BOOT {
            // The dependent collection ID alone precludes a BootKC.
            bytes.put(0x3000, &mach_header(MH_KEXT_BUNDLE, &[]));
            bytes.u32(0x3004, CPU_TYPE_X86_64);
        }
        // Without that ID, the nested table still prevents resolution.
        assert_unresolved(&bytes, BASE + 0x1000, 0, 0x3150);
    }
}

#[test]
fn pointer_results_distinguish_observed_slots_from_inferred_levels() {
    use zword::kernel_query::{QueryOptions, View, query};

    let dir = scratch_path();
    std::fs::create_dir(&dir).unwrap();
    let pointer = |bytes: Bytes, address| {
        let path = dir.join("input");
        std::fs::write(&path, bytes.0).unwrap();
        let options = QueryOptions {
            address: Some(address),
            ..QueryOptions::default()
        };
        query(&dir.join("store"), &path, View::Pointer, &options).unwrap()["result"]["pointer"]
            .clone()
    };
    let local = pointer(collection(BOOT, true), BASE + 0x4ff0);
    assert_eq!(local["provenance"], "chained_fixup");
    assert_eq!(local["inferred_local_level"], 1);
    let external = pointer(collection(BOOT, true), BASE + 0x1000);
    assert_eq!(external["inferred_local_level"], 1);
    assert_eq!(external["external"][0], 0);
    assert!(external["target"].is_null());

    // An actual chain in __HIB uses a negative header-relative delta.
    let mut boot = boot_collection();
    boot.u32(OUTER + 32, 3);
    boot.u32(OUTER + 40, 0);
    boot.u32(OUTER + 44, 16);
    boot.u64(OUTER + 56, 0u64.wrapping_sub(0x1000));
    boot.u16(OUTER + 68, 1);
    boot.u16(OUTER + 70, 0);
    boot.u64(0x3000, 0x5100);
    let table = decode_bytes(&boot.0);
    assert_eq!(
        table.at(BASE - 0x1000).unwrap().static_value(),
        Some(BASE + 0x4100)
    );
    let hib = pointer(boot, BASE - 0x1000);
    assert_eq!(hib["inferred_local_level"], 0);
    assert_eq!(hib["target"], BASE + 0x4100);

    for ordinary in [
        pointer(collection(BOOT, true), BASE + 0x4000),
        pointer(collection("", true), BASE + 0x4ff0),
        pointer(
            Bytes(kernel_fixture::fileset_kernelcache()),
            kernel_fixture::va(kernel_fixture::SYSENT),
        ),
    ] {
        assert!(ordinary.get("inferred_local_level").is_none());
    }
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn only_the_kmod_names_requiring_the_inferred_level_are_inferred() {
    use zword::kernel_symbols::{Confidence, NameSource, analyze};
    let mut bytes = collection(BOOT, true);
    let info = BASE + 0x4100;
    let plist = format!(
        "<plist><dict>{BOOT}<key>_PrelinkKCID</key><data>AgICAgICAgICAgICAgICAg==</data>\
         <key>_PrelinkInfoDictionary</key><array><dict>\
         <key>CFBundleIdentifier</key><string>com.example.member</string>\
         <key>_PrelinkKmodInfo</key><integer>{info:#x}</integer>\
         </dict></array></dict></plist>"
    );
    bytes.put(0x2000, plist.as_bytes());
    bytes.u32(0x3000 + 32 + 60, 5); // executable member __TEXT
    starts(&mut bytes, INNER, &[0x1b4, 0xffff]);
    bytes.u64(0x41b4, (8 << 51) | (1 << 30) | 0x3150);
    bytes.u64(0x41bc, (1 << 30) | 0x3200);
    let analysis = analyze(&open(bytes));
    for (address, suffix, confidence) in [
        (info, "info", Confidence::Observed),
        (BASE + 0x3150, "start", Confidence::InferredHigh),
        (BASE + 0x3200, "stop", Confidence::InferredHigh),
    ] {
        let name = analysis.name_at(address).unwrap();
        assert_eq!(name.name, format!("com.example.member::kmod_{suffix}"));
        assert_eq!(name.source, NameSource::KmodInfo);
        assert_eq!(name.confidence, confidence);
    }
}

#[test]
fn intel_fixup_payload_cannot_borrow_an_adjacent_mapping() {
    let mut bytes = boot_collection();
    // __LINKEDIT has the file bytes but lacks the virtual range. A second
    // segment names the same bytes at exactly the expected virtual address.
    bytes.u64(32 + 4 * 72 + 32, 0);
    let alias = segment_command("__ALIAS", BASE + OUTER, 0x1000, OUTER, 0x1000, 1, &[]);
    let size = u32::from_le_bytes(bytes.0[20..24].try_into().unwrap());
    bytes.put(32 + u64::from(size), &alias);
    bytes.u32(16, 8);
    bytes.u32(20, size + alias.len() as u32);
    let cache = open(bytes);
    assert_eq!(cache.status, Status::Partial);
    assert!(matches!(cache.fixup_summary, FixupSummary::Unreadable));
    assert_eq!(cache.pointer_target(BASE + 0x1ffe), None);
}

#[test]
fn boot_chains_require_the_intel_format_and_declared_segment() {
    for (at, value) in [
        (OUTER + 52, (8 << 16) | 4096),
        (OUTER + 52, (11 << 16) | 16384),
        (OUTER + 56, 0x2000),
    ] {
        let mut bytes = boot_collection();
        bytes.u32(at, value);
        bytes.u16(OUTER + 70, 0);
        bytes.u16(OUTER + 72, 0xffff);
        bytes.u64(0x1000, 0x5100);
        let table = decode_bytes(&bytes.0);
        assert_eq!(table.status, FixupStatus::Partial);
        assert!(table.at(BASE + 0x1000).is_none());
        let cache = open(bytes);
        assert_eq!(cache.status, Status::Partial);
        assert_eq!(cache.pointer_target(BASE + 0x1000), None);
    }
}

#[test]
fn ambiguous_collection_keeps_levels_without_guessing_a_base() {
    let aux = format!("{BOOT}<key>_PageableKCID</key><data>AwMDAwMDAwMDAwMDAwMDAw==</data>");
    for keys in [
        "",
        &aux,
        &format!("{BOOT}{BOOT}"),
        "<key>_BootKCID</key><data/>",
        "<key>_BootKCID</key><data>AAAAAAAAAAAAAAAAAAAAAAAA</data>",
        "<key>_BootKCID</key><data>!!!!!!!!!!!!!!!!!!!!!!!!</data>",
        "<key>_BootKCID</key><data>AgICAgICAgICAgICAgICAg==</data>",
    ] {
        let cache = open(collection(keys, true));
        assert_eq!(cache.status, Status::Partial);
        for (at, level) in [(0x1000, 0), (0x4ff0, 1)] {
            let read = cache.read_pointer(BASE + at).unwrap();
            assert_eq!(read.external, Some((level, 0x3150)));
            assert_eq!(read.target, None);
        }
    }
}

#[test]
fn unmapped_prelink_bytes_cannot_identify_the_collection() {
    let mut bytes = collection(BOOT, true);
    bytes.u64(32 + 2 * 72 + 32, 0);
    let cache = open(bytes);
    assert_eq!(cache.status, Status::Partial);
    assert_eq!(cache.pointer_target(BASE + 0x4ff0), None);
    assert_eq!(
        cache.read_pointer(BASE + 0x4ff0).unwrap().external,
        Some((1, 0x3150))
    );
}

#[test]
fn malformed_nested_metadata_never_falls_back_to_raw_words() {
    for (at, value) in [
        (INNER + 56, 0),                 // disagrees with member segment
        (INNER + 40, 4),                 // points into segment offset array
        (INNER + 48, 22),                // no room for page starts
        (INNER + 52, (8 << 16) | 4096),  // non-Intel pointer format
        (0x3000 + 32 + 48, 32),          // member commands outside __TEXT
        (0x3000 + 32 + 72 + 40, 0x1000), // member names another file mapping
        (0x3000 + 32 + 144 + 8, 0x1000), // blob outside __LINKEDIT
    ] {
        let mut bytes = collection(BOOT, false);
        bytes.u32(at, value);
        let cache = open(bytes);
        assert_eq!(cache.status, Status::Partial, "{at:#x}");
        let read = cache.read_pointer(BASE + 0x4ff0).unwrap();
        assert_eq!(read.provenance, PointerProvenance::IncompleteFixups);
        assert_eq!(read.target, None);
    }
}

#[test]
fn malformed_member_command_does_not_turn_misses_into_plain_data() {
    let mut bytes = collection(BOOT, true);
    bytes.u32(0x3000 + 32 + 144 + 4, 8);
    let cache = open(bytes);
    assert_eq!(cache.status, Status::Partial);
    assert_eq!(cache.images[0].status, Status::Failed);
    assert_eq!(
        cache.read_pointer(BASE + 0x1000).unwrap().external,
        Some((0, 0x3150))
    );
    assert_eq!(
        cache.read_pointer(BASE + 0x4ff0).unwrap().provenance,
        PointerProvenance::IncompleteFixups
    );
}

#[test]
fn primary_header_cannot_mask_an_unreadable_member_table() {
    for outer in [false, true] {
        let mut bytes = collection("", outer);
        let size = u32::from_le_bytes(bytes.0[20..24].try_into().unwrap());
        let entry = fileset_entry("com.apple.kernel", BASE + 0x400, 0x400);
        bytes.put(32 + u64::from(size), &entry);
        bytes.u32(16, 7 + u32::from(outer));
        bytes.u32(20, size + entry.len() as u32);
        bytes.put(0x400, &mach_header(zword::kernelcache::MH_EXECUTE, &[]));
        bytes.u32(0x404, CPU_TYPE_X86_64);
        bytes.u32(0x408, 3);
        bytes.u32(0x3000 + 32 + 144 + 4, 8);
        let cache = open(bytes);
        assert_eq!(cache.status, Status::Partial);
        assert_eq!(cache.images[0].status, Status::Failed);
        assert_eq!(cache.kernel().unwrap().status, Status::Complete);
        let slot = cache.read_pointer(BASE + 0x4ff0).unwrap();
        assert_eq!(slot.provenance, PointerProvenance::IncompleteFixups);
        assert_eq!(slot.target, None);
    }
}

#[test]
fn duplicate_member_slots_do_not_survive_the_combined_walk() {
    let mut bytes = collection(BOOT, false);
    let size = u32::from_le_bytes(bytes.0[20..24].try_into().unwrap());
    let duplicate = fileset_entry("other", BASE + 0x3000, 0x3000);
    bytes.put(32 + u64::from(size), &duplicate);
    bytes.u32(16, 7);
    bytes.u32(20, size + duplicate.len() as u32);
    let cache = open(bytes);
    assert_eq!(cache.status, Status::Partial);
    assert_eq!(cache.fixup_slot_count(), Some(0));
    assert_eq!(
        cache.read_pointer(BASE + 0x4ff0).unwrap().provenance,
        PointerProvenance::IncompleteFixups
    );
}

#[test]
fn member_tail_cannot_borrow_from_the_surrounding_mapping() {
    let mut bytes = collection(BOOT, true);
    // Truncate only the member's file-backed bytes at the page boundary.
    bytes.u64(0x3000 + 32 + 72 + 48, 0x1000);
    let cache = open(bytes);
    assert_eq!(cache.status, Status::Partial);
    assert_eq!(cache.fixup_slot_count(), Some(2));
    assert_eq!(cache.pointer_target(BASE + 0x4ff0), Some(BASE + 0x3150));
    for at in [0x4ffe, 0x5008] {
        assert_eq!(
            cache.read_pointer(BASE + at).unwrap().provenance,
            PointerProvenance::IncompleteFixups
        );
    }
}
