//! dyld shared cache support on synthetic caches written from Apple's
//! published layouts (see `tests/dyld_builder`). Expected values are the
//! builder's layout constants and hand-encoded pointers, never zword output.
//!
//! No real dyld shared cache is available to this test suite; these caches
//! exercise every slide info version zword decodes on full images (v1
//! legacy, v2, v3, v5; v4 and the v1 32-bit case at the slide-info level),
//! cache-local symbols in the main file and in a `.symbols` file, export
//! tries with re-exports and stub-and-resolver entries, split subcaches with
//! branch islands, image stubs, direct cross-image calls, and the ObjC
//! optimization tables.

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "dyld_builder/mod.rs"]
mod dyld_builder;

use std::{
    path::{Path, PathBuf},
    process::Command,
};

use dyld_builder::*;
use serde_json::Value;
use zword::{
    dyld_cli::{self, DyldAction, DyldQuery},
    dyld_code, dyld_objc, dyld_query,
    dyld_reader::DyldFiles,
    dyld_slide::{PointerKind, SlideInfo, SlideStatus},
    dyld_symbols::{ExportKind, NameSource},
};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "zword-dyld-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn write(spec: &Spec, name: &str) -> PathBuf {
    build(spec).write(&scratch(name), "dyld_shared_cache_test")
}

fn variants() -> Vec<(&'static str, Spec)> {
    vec![
        ("arm64e-v3", Spec::new(Arch::Arm64e, Slide::V3)),
        (
            "arm64e-v5-split-symbols",
            Spec::new(Arch::Arm64e, Slide::V5).split().symbols_file(),
        ),
        ("arm64-v2", Spec::new(Arch::Arm64, Slide::V2)),
        ("arm64-v2-split", Spec::new(Arch::Arm64, Slide::V2).split()),
        ("arm64-v1-legacy", Spec::new(Arch::Arm64, Slide::V1Legacy)),
        ("x86_64-v2", Spec::new(Arch::X86_64, Slide::V2)),
    ]
}

fn version(spec: &Spec) -> u32 {
    match spec.slide {
        Slide::V1Legacy => 1,
        Slide::V2 => 2,
        Slide::V3 => 3,
        Slide::V5 => 5,
    }
}

#[test]
fn slide_info_decodes_every_pointer_with_provenance_and_auth_fields() {
    for (name, spec) in variants() {
        let path = write(&spec, name);
        let files = DyldFiles::open(&path).unwrap();
        assert_eq!(
            files
                .issues
                .iter()
                .filter(|i| i.contains("not used"))
                .count(),
            0,
            "{name}: {:?}",
            files.issues
        );
        for (location, pointer) in pointers(&spec) {
            let read = files.pointer_at(location).unwrap();
            assert_eq!(
                read.target,
                Some(pointer.target()),
                "{name} at 0x{location:x}"
            );
            assert_eq!(
                read.provenance,
                format!("slide_info_v{}", version(&spec)),
                "{name}"
            );
            let expected = match (spec.slide, pointer) {
                (Slide::V1Legacy | Slide::V2, _) => PointerKind::Rebase,
                (_, Pointer::Plain(_)) => PointerKind::Plain { high8: 0 },
                (Slide::V5, Pointer::Auth(_, key, address_diversity)) => PointerKind::Auth {
                    // v5 records only whether the key is a data key.
                    key: if key >= 2 { "da" } else { "ia" },
                    diversity: AUTH_DIVERSITY,
                    address_diversity,
                },
                (_, Pointer::Auth(_, key, address_diversity)) => PointerKind::Auth {
                    key: ["ia", "ib", "da", "db"][key as usize],
                    diversity: AUTH_DIVERSITY,
                    address_diversity,
                },
            };
            assert_eq!(read.kind, Some(expected), "{name} at 0x{location:x}");
        }
        // A zero word in a rebased page is not a fixup.
        let read = files.pointer_at(META_RO + 40).unwrap();
        assert_eq!((read.raw, read.target), (0, None), "{name}");
        assert_eq!(read.provenance, "not_a_fixup");
        // Bulk reads replace every fixup in range by its target.
        let mut bytes = files.read_vm_vec(D1, D1_SIZE as usize).unwrap();
        let (replaced, failed) = files.apply_fixups(D1, &mut bytes).unwrap();
        assert!(!failed);
        let inside: Vec<_> = pointers(&spec)
            .into_iter()
            .filter(|(location, _)| (D1..D1 + D1_SIZE).contains(location))
            .collect();
        assert_eq!(replaced, inside.len(), "{name}");
        for (location, pointer) in inside {
            let at = (location - D1) as usize;
            assert_eq!(
                u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap()),
                pointer.target()
            );
        }
    }
}

/// A v4 page (32-bit pointers, delta mask 0xC0000000) with two chains
/// reached through the extras table, and small non-pointer constants.
#[test]
fn slide_info_v4_follows_extras_and_keeps_small_constants() {
    let value_add = 0x1a00_0000_u64;
    let mut info = Vec::new();
    let le32 = |v: u32| v.to_le_bytes();
    // version, page_size, starts_offset, starts_count, extras_offset,
    // extras_count, delta_mask, value_add
    for field in [4, 4096, 40, 1, 42, 2] {
        info.extend(le32(field));
    }
    info.extend(0xc000_0000_u64.to_le_bytes());
    info.extend(value_add.to_le_bytes());
    // starts[0]: use extras from index 0.
    info.extend(0x8000_u16.to_le_bytes());
    // extras: chain at 0x10 (offset/4 = 4), last chain at 0x100 (64 | END).
    info.extend(4_u16.to_le_bytes());
    info.extend((64_u16 | 0x8000).to_le_bytes());
    let parsed = SlideInfo::parse(&info).unwrap();
    assert_eq!(parsed.version(), 4);
    let mut page = vec![0_u8; 4096];
    // Chain 1: 0x10 -> 0x14 -> 0x18 (end); delta units of 4 at bits 30-31.
    let put = |page: &mut Vec<u8>, at: usize, value: u32| {
        page[at..at + 4].copy_from_slice(&value.to_le_bytes())
    };
    put(&mut page, 0x10, (1 << 30) | 0x0001_2340); // pointer: +value_add
    put(&mut page, 0x14, (1 << 30) | 0x0000_7fff); // small positive constant
    put(&mut page, 0x18, 0x3fff_8001); // small negative constant, end
    // Chain 2: one pointer at 0x100.
    put(&mut page, 0x100, 0x0000_9000);
    let decoded = parsed.decode_page(0, &page, 4);
    assert_eq!(decoded.status, SlideStatus::Complete, "{:?}", decoded.issue);
    let targets: Vec<_> = decoded
        .fixups
        .iter()
        .map(|f| (f.page_offset, f.target))
        .collect();
    assert_eq!(
        targets,
        vec![
            (0x10, value_add + 0x1_2340),
            (0x14, 0x7fff),
            (0x18, 0xffff_8001),
            (0x100, value_add + 0x9000),
        ]
    );
}

#[test]
fn pointer_page_status_tracks_unmapped_slots_and_incomplete_chains() {
    let mut built = build(&Spec::new(Arch::Arm64e, Slide::V5));
    let path = built.write(&scratch("pointer-status"), "cache");
    let files = DyldFiles::open(&path).unwrap();
    let last = DATA + DATA_SIZE - 8;
    let good = dyld_query::pointers(&files, last, 1).unwrap();
    assert_eq!(good["status"], "complete");
    let mixed = dyld_query::pointers(&files, last, 3).unwrap();
    assert_eq!(mixed["status"], "partial");
    assert_eq!(mixed["pointers"].as_array().unwrap().len(), 2);
    assert_eq!(mixed["pointers"][0], good["pointers"][0]);
    let failed = dyld_query::pointers(&files, last + 8, 2).unwrap();
    assert_eq!(failed["status"], "failed");
    assert_eq!(failed["pointers"].as_array().unwrap().len(), 1);
    assert_eq!(failed["pointers"][0], mixed["pointers"][1]);
    assert_eq!(failed["pointers"][0]["address"], format!("{:#x}", last + 8));
    assert_eq!(failed["pointers"][0]["status"], "failed");
    assert!(failed["pointers"][0]["error"].is_string());
    assert_eq!(
        dyld_query::pointers(&files, u64::MAX, 2).unwrap()["status"],
        "failed"
    );

    // The slot itself is readable, but this v5 chain leaves its page.
    let (_, mapping) = files.mapping(GOT).unwrap();
    let offset = (mapping.file_offset + GOT - mapping.address) as usize;
    let raw = 0x7ff_u64 << 52;
    built.files[0].1[offset..offset + 8].copy_from_slice(&raw.to_le_bytes());
    let path = built.write(&scratch("pointer-chain"), "cache");
    let files = DyldFiles::open(&path).unwrap();
    let page = dyld_query::pointers(&files, GOT, 1).unwrap();
    assert_eq!(page["pointers"][0]["raw"], raw);
    assert!(page["pointers"][0]["issue"].is_string());
    assert_eq!(page["status"], "partial");
}

#[test]
fn slide_info_rejects_and_bounds_hostile_tables() {
    // v2 with a page start whose chain leaves the page: failed page.
    let mut info = Vec::new();
    for field in [2_u32, 4096, 40, 1, 42, 0] {
        info.extend(field.to_le_bytes());
    }
    info.extend(0x00ff_ff00_0000_0000_u64.to_le_bytes());
    info.extend(0_u64.to_le_bytes());
    info.extend(((4096 - 8) / 4_u16).to_le_bytes());
    let parsed = SlideInfo::parse(&info).unwrap();
    let mut page = vec![0_u8; 4096];
    page[4088..].copy_from_slice(&((16_u64 << 40) | 0x1000).to_le_bytes());
    let decoded = parsed.decode_page(0, &page, 8);
    assert_eq!(decoded.status, SlideStatus::Failed);
    // v2 extras that never end: failed, not a loop.
    let mut info = Vec::new();
    for field in [2_u32, 4096, 40, 1, 42, 2] {
        info.extend(field.to_le_bytes());
    }
    info.extend(0x00ff_ff00_0000_0000_u64.to_le_bytes());
    info.extend(0_u64.to_le_bytes());
    info.extend(0x8000_u16.to_le_bytes());
    info.extend(0_u16.to_le_bytes());
    info.extend(1_u16.to_le_bytes());
    let decoded = SlideInfo::parse(&info)
        .unwrap()
        .decode_page(0, &vec![0; 4096], 8);
    assert_eq!(decoded.status, SlideStatus::Failed);
    // Counts that overrun the blob, bad page sizes, unknown versions.
    let mut info = vec![0_u8; 24];
    info[..4].copy_from_slice(&3_u32.to_le_bytes());
    info[4..8].copy_from_slice(&0x4000_u32.to_le_bytes());
    info[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(SlideInfo::parse(&info).is_err());
    info[8..12].copy_from_slice(&0_u32.to_le_bytes());
    info[4..8].copy_from_slice(&3_u32.to_le_bytes());
    assert!(SlideInfo::parse(&info).is_err());
    info[..4].copy_from_slice(&9_u32.to_le_bytes());
    assert!(SlideInfo::parse(&info).is_err());
    // An arm64e chain whose next field loops back cannot: next is forward
    // only, and a chain that runs off the page fails.
    let mut info = vec![0_u8; 26];
    info[..4].copy_from_slice(&5_u32.to_le_bytes());
    info[4..8].copy_from_slice(&0x4000_u32.to_le_bytes());
    info[8..12].copy_from_slice(&1_u32.to_le_bytes());
    let parsed = SlideInfo::parse(&info).unwrap();
    let mut page = vec![0_u8; 0x4000];
    page[0x3ff8..].copy_from_slice(&(0x7ff_u64 << 52).to_le_bytes());
    // start 0 -> next 0x7ff strides from 0 lands past the page.
    page[..8].copy_from_slice(&(0x7ff_u64 << 52).to_le_bytes());
    let decoded = parsed.decode_page(0, &page, 8);
    assert_eq!(decoded.status, SlideStatus::Failed);
}

#[test]
fn names_come_from_symtab_local_symbols_exports_and_objc_with_their_source() {
    for (name, spec) in variants() {
        let path = write(&spec, name);
        let files = DyldFiles::open(&path).unwrap();
        let kernel = files.image_symbols(0).unwrap();
        let at = |address| kernel.name_at(address).map(|n| (n.name.as_str(), n.source));
        assert_eq!(at(READ), Some(("_read", NameSource::ExportTrie)), "{name}");
        assert_eq!(at(WRITE), Some(("_write", NameSource::ExportTrie)));
        assert_eq!(
            at(HELPER),
            Some(("_internal_helper", NameSource::CacheLocalSymbols)),
            "{name}: {:?}",
            kernel.issues
        );
        assert_eq!(
            at(RESOLVED_IMPL),
            Some(("_resolved_impl", NameSource::CacheLocalSymbols))
        );
        assert_eq!(
            at(RESOLVED_STUB),
            Some(("_resolved", NameSource::ExportTrie))
        );
        assert_eq!(
            at(RESOLVER),
            Some(("_resolved.resolver", NameSource::ExportTrie))
        );
        assert!(kernel.names.iter().all(|n| n.name != "<redacted>"));
        // The image's own symtab also names _read.
        assert!(
            kernel
                .names
                .iter()
                .any(|n| n.name == "_read" && n.source == NameSource::ImageSymtab)
        );
        let reexport = kernel
            .exports
            .iter()
            .find(|e| e.name == "_reexported")
            .unwrap();
        match &reexport.kind {
            ExportKind::Reexport {
                library_ordinal,
                library,
                imported_name,
            } => {
                assert_eq!(*library_ordinal, 1);
                assert_eq!(library.as_deref(), Some(REEXPORT_LIB));
                assert_eq!(imported_name, "_bar_real");
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            kernel
                .exports
                .iter()
                .find(|e| e.name == "_resolved")
                .unwrap()
                .kind,
            ExportKind::StubAndResolver {
                stub: RESOLVED_STUB,
                resolver: RESOLVER
            }
        ));
        assert!(kernel.complete, "{name}: {:?}", kernel.issues);

        let foo = files.image_symbols(1).unwrap();
        let at = |address| foo.name_at(address).map(|n| (n.name.as_str(), n.source));
        assert_eq!(at(FOO), Some(("_foo", NameSource::ExportTrie)));
        assert_eq!(at(BAR), Some(("_bar", NameSource::CacheLocalSymbols)));
        if !spec.legacy_header {
            assert_eq!(
                at(METHOD),
                Some(("-[FooClass doThing]", NameSource::ObjcMethod)),
                "{name}: {:?}",
                foo.issues
            );
            // A small list without direct selectors (iOS 14/15 caches):
            // the entry-relative name offset reaches the string itself.
            assert!(
                foo.names.iter().any(|n| n.address == META_METHOD
                    && n.name == "+[FooClass init]"
                    && n.source == NameSource::ObjcMethod),
                "{name}: {:?}",
                foo.issues
            );
            assert!(foo.complete, "{name}: {:?}", foo.issues);
        }
        let mut imports = foo.imports.clone();
        imports.sort();
        assert_eq!(imports, ["_read", "_write"]);
        // Function starts and names give every function entry.
        let layout = files.layout(0).unwrap();
        let entries = dyld_code::function_entries(&files, &layout).unwrap();
        assert_eq!(entries, TEXT0_FUNCTIONS.to_vec(), "{name}");
    }
}

#[test]
fn missing_symbols_file_is_reported_and_names_stay_partial() {
    let spec = Spec::new(Arch::Arm64e, Slide::V5).split().symbols_file();
    let built = build(&spec);
    let dir = scratch("nosymbols");
    for (suffix, bytes) in &built.files {
        if suffix != ".symbols" {
            std::fs::write(dir.join(format!("cache{suffix}")), bytes).unwrap();
        }
    }
    let files = DyldFiles::open(&dir.join("cache")).unwrap();
    assert!(
        files.issues.iter().any(|i| i.contains(".symbols")),
        "{:?}",
        files.issues
    );
    let kernel = files.image_symbols(0).unwrap();
    assert!(!kernel.complete);
    assert!(kernel.name_at(HELPER).is_none());
    assert_eq!(kernel.name_at(READ).unwrap().name, "_read");
    // A missing subcache leaves the cache partial and its bytes unreadable.
    std::fs::remove_file(dir.join("cache.01")).unwrap();
    let files = DyldFiles::open(&dir.join("cache")).unwrap();
    assert!(
        files.issues.iter().any(|i| i.contains(".01")),
        "{:?}",
        files.issues
    );
    assert!(files.pointer_at(GOT).is_err());
}

#[test]
fn stubs_islands_and_direct_calls_resolve_to_image_and_symbol() {
    for (name, spec) in variants() {
        let path = write(&spec, name);
        let files = DyldFiles::open(&path).unwrap();
        let via_stub = dyld_code::resolve_target(&files, STUBS).unwrap();
        assert_eq!(via_stub.final_address, READ, "{name}: {via_stub:?}");
        assert_eq!(via_stub.display, "libsystem_kernel.dylib!_read");
        assert_eq!(via_stub.image.as_deref(), Some(IMAGE0));
        assert_eq!(via_stub.evidence, "observed");
        assert_eq!(via_stub.hops.len(), 1);
        assert_eq!(via_stub.hops[0].location, "image_stub_section");
        assert_eq!(
            via_stub.hops[0].pointer_provenance.as_deref(),
            Some(format!("slide_info_v{}", version(&spec)).as_str())
        );
        let direct = dyld_code::resolve_target(&files, WRITE).unwrap();
        assert_eq!(direct.display, "libsystem_kernel.dylib!_write");
        assert!(direct.hops.is_empty());
        let island = dyld_code::resolve_target(&files, ISLAND).unwrap();
        assert_eq!(island.final_address, HELPER, "{name}: {island:?}");
        assert_eq!(island.display, "libsystem_kernel.dylib!_internal_helper");
        assert_eq!(island.hops[0].location, "outside_images");
        if spec.arch == Arch::Arm64e {
            let auth = dyld_code::resolve_target(&files, AUTH_STUBS).unwrap();
            assert_eq!(auth.final_address, WRITE);
            assert!(
                matches!(auth.hops[0].stub, dyld_code::StubKind::AuthGotLoad { slot } if slot == GOT + 8)
            );
        }
        // An address inside a function is named with an offset and inferred.
        let inside = dyld_code::resolve_target(&files, FOO + 4).unwrap();
        assert_eq!(inside.display, "libfoo.dylib!_foo+0x4");
        assert_eq!(inside.evidence, "inferred");
        // A selector stub outside every image: its selector, then the GOT
        // branch. The target here is `_read`, not objc_msgSend, so the
        // display keeps the target's own name.
        if spec.arch != Arch::X86_64 {
            let objc = dyld_code::resolve_target(&files, OBJC_STUB).unwrap();
            assert_eq!(objc.final_address, READ, "{name}: {objc:?}");
            assert_eq!(objc.hops.len(), 1);
            assert_eq!(objc.hops[0].location, "objc_selector_stub");
            assert_eq!(objc.display, "libsystem_kernel.dylib!_read");
            if spec.legacy_header {
                // This variant writes no ObjC strings: the selector slot
                // points at zero bytes, which is reported, not invented.
                assert_eq!(objc.selector, None, "{name}: {objc:?}");
                assert_eq!(objc.issues, ["selector stub's selector is not a string"]);
            } else {
                assert_eq!(
                    objc.selector.as_deref(),
                    Some("doThing"),
                    "{name}: {objc:?}"
                );
                assert!(objc.issues.is_empty(), "{name}: {objc:?}");
            }
        }
    }
}

fn ask(files: &DyldFiles, action: DyldAction, query: DyldQuery) -> Value {
    dyld_cli::answer(files, action, &query).unwrap()
}

fn query(image: &str) -> DyldQuery {
    DyldQuery {
        image: Some(image.to_owned()),
        ..Default::default()
    }
}

/// A selection that copies the backing files into the store (the default
/// reads them in place; see tests/dyld_inplace.rs).
fn copy_query(image: &str) -> DyldQuery {
    DyldQuery {
        copy: true,
        ..query(image)
    }
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

#[test]
fn cache_info_preflights_selection_without_full_inventories() {
    let spec = Spec::new(Arch::Arm64e, Slide::V5).split().symbols_file();
    let path = write(&spec, "cache-info-preflight");
    let mut files = DyldFiles::open(&path).unwrap();
    let full = dyld_query::info(&files).unwrap();
    let brief = dyld_query::info_brief(&files).unwrap();
    for field in [
        "status",
        "architecture",
        "base_address",
        "image_count",
        "select_copies_into_store",
    ] {
        assert_eq!(brief[field], full[field], "{field}");
    }
    assert_eq!(brief["detail"], "brief");
    assert_eq!(brief["select_copies_into_store"]["files"], 4);
    assert_eq!(
        brief["mapping_count"],
        full["mappings"].as_array().unwrap().len()
    );
    for field in ["files", "mappings", "local_symbols", "objc"] {
        assert!(brief.get(field).is_none(), "{field}");
        assert!(full.get(field).is_some(), "{field}");
    }
    assert!(brief.to_string().len() < full.to_string().len());

    files.issues = vec!["☃".repeat(300); 10];
    let bounded = dyld_query::info_brief(&files).unwrap();
    assert_eq!(bounded["issue_count"], 10);
    assert_eq!(bounded["issues"].as_array().unwrap().len(), 4);
    let preview = bounded["issues"][0].as_str().unwrap();
    assert_eq!(preview.chars().count(), 161);
    assert!(preview.ends_with('…'));
}

#[test]
fn selection_limit_refuses_the_whole_family_before_importing() {
    let spec = Spec::new(Arch::Arm64e, Slide::V5).split().symbols_file();
    let path = write(&spec, "selection-copy-budget");
    let store = path.parent().unwrap().join("unused-store");
    let files = DyldFiles::open(&path).unwrap();
    let info = dyld_query::info_brief(&files).unwrap();
    let bytes = info["select_copies_into_store"]["bytes"].as_u64().unwrap();
    let refused = dyld_cli::select_with_limit(
        &store,
        &path,
        &copy_query("libfoo"),
        u64::MAX,
        Some(bytes - 1),
    )
    .unwrap_err()
    .to_string();
    assert!(refused.contains(&format!("4 verified cache files ({bytes} bytes)")));
    assert!(refused.contains(&format!("max_cache_bytes {}", bytes - 1)));
    assert!(!store.exists(), "refusing the family wrote to the store");

    let select = || {
        dyld_cli::select_with_limit(&store, &path, &copy_query("1"), u64::MAX, Some(bytes)).unwrap()
    };
    let cold = select();
    assert_eq!(cold["cache_files"], 4);
    assert_eq!(cold["cache_bytes"], bytes);
    assert_eq!(cold["imported_bytes"], bytes);
    let warm = select();
    assert_eq!(warm["binary_id"], cold["binary_id"]);
    assert_eq!(warm["cache_bytes"], bytes);
    assert_eq!(warm["imported_bytes"], 0);
}

#[test]
fn selection_pins_only_selected_backing_and_reports_omitted_cache_files() {
    let spec = Spec::new(Arch::Arm64e, Slide::V5).unused_subcache();
    let path = write(&spec, "selected-backing-only");
    let store = path.parent().unwrap().join("store");
    let files = DyldFiles::open(&path).unwrap();
    assert_eq!(files.subcache_paths().len(), 3);
    let family = dyld_query::info_brief(&files).unwrap();
    let family_bytes = family["select_copies_into_store"]["bytes"]
        .as_u64()
        .unwrap();
    let unused = path.with_file_name("dyld_shared_cache_test.03");
    let selected_bytes = family_bytes - std::fs::metadata(&unused).unwrap().len();
    let selected = dyld_cli::select_with_limit(
        &store,
        &path,
        &copy_query("libfoo"),
        u64::MAX,
        Some(selected_bytes),
    )
    .unwrap();
    assert_eq!(selected["status"], "partial");
    assert_eq!(selected["cache_files"], 3);
    assert_eq!(selected["family_files"], 4);
    assert_eq!(selected["cache_bytes"], selected_bytes);
    assert_eq!(selected["family_bytes"], family_bytes);
    assert_eq!(selected["omitted_files"], 1);
    assert_eq!(selected["imported_bytes"], selected_bytes);
    assert!(selected["warnings"].to_string().contains("not pinned"));
    let id = selected["binary_id"].as_str().unwrap();
    let found = zword(&store, &["find-function", id, "_bar"]);
    assert_eq!(found["matches"][0]["address"], hex(BAR));
}

/// The names of `FooClass` in a view of image 1: the class and its methods as
/// `metadata` answers them, and the functions that carry the names.
fn assert_shared_names(store: &Path, id: &str, name: &str) {
    let class = zword(
        store,
        &["metadata", id, "--kind", "class", "--name", "FooClass"],
    );
    assert_eq!(class["class"]["status"], "complete", "{name}: {class}");
    assert_eq!(class["methods_total"], 2, "{name}: {class}");
    let methods = class["methods"].as_array().unwrap();
    let method = |name: &str| methods.iter().find(|row| row["name"] == name).unwrap();
    let instance = method("-[FooClass doThing]");
    assert_eq!(instance["imp"], hex(METHOD), "{name}");
    assert_eq!(instance["types"], "v16@0:8", "{name}");
    assert_eq!(method("+[FooClass init]")["imp"], hex(META_METHOD));
    // The list of lists also has one of image 0, whose method is not shown.
    assert_eq!(class["class"]["method_lists_of_other_images"], 1, "{name}");
    let superclass = &class["class"]["superclass"];
    assert_eq!(superclass["kind"], "other_image", "{name}: {class}");
    assert_eq!(superclass["address"], hex(SUPERCLASS));
    assert_eq!(superclass["name"], "BaseClass");
    let protocol = zword(
        store,
        &["metadata", id, "--kind", "protocol", "--name", "Drawable"],
    );
    assert_eq!(protocol["protocol"]["address"], hex(PROTOCOL), "{protocol}");
    assert_eq!(protocol["protocol"]["status"], "complete", "{protocol}");
    for (function, address) in [
        ("-[FooClass doThing]", METHOD),
        ("+[FooClass init]", META_METHOD),
    ] {
        let found = zword(store, &["find-function", id, function]);
        assert_eq!(
            found["matches"][0]["address"],
            hex(address),
            "{name}: {found}"
        );
    }
}

/// The list of exports takes a search text, as that of symbols does, and the
/// list of classes has pages and a total. A name that cannot be read makes its
/// page partial.
#[test]
fn exports_are_searched_and_classes_have_pages() {
    let main = write(&Spec::new(Arch::Arm64e, Slide::V5), "lists");
    let files = DyldFiles::open(&main).unwrap();
    let exports = |text: Option<&str>, exact: bool| {
        let page = dyld_query::exports(&files, "libsystem_kernel", text, exact, 0, 64).unwrap();
        let rows = page["exports"].as_array().unwrap().iter();
        let names = rows.map(|row| row["name"].as_str().unwrap().to_owned());
        let names: Vec<String> = names.collect();
        assert_eq!(page["total"], names.len(), "{page}");
        names
    };
    let all = exports(None, false);
    assert!(all.len() > 1, "{all:?}");
    let name = &all[0];
    let found = exports(Some(&name.to_ascii_uppercase()), false);
    assert!(found.contains(name) && found.len() < all.len(), "{found:?}");
    assert_eq!(exports(Some(name), true), std::slice::from_ref(name));
    assert!(exports(Some(&name[1..]), true).is_empty());
    assert!(exports(Some("no such name"), false).is_empty());

    let mut searched = query("libsystem_kernel");
    searched.query = Some(name.clone());
    let answer = |action| dyld_cli::answer(&files, action, &searched);
    let found = answer(DyldAction::Exports).unwrap();
    assert!(found["total"].as_u64().unwrap() < all.len() as u64);
    for action in [DyldAction::Stubs, DyldAction::Objc] {
        let error = answer(action).unwrap_err().to_string();
        assert!(error.contains("takes no query"), "{error}");
    }

    let page = dyld_query::objc(&files, "libfoo", 0, 1).unwrap();
    assert_eq!(page["status"], "complete", "{page}");
    assert_eq!(page["classes"][0]["name"], "FooClass");
    assert_eq!(page["class_total"], 1);
    assert!(page["next_offset"].is_null(), "{page}");
    let rest = dyld_query::objc(&files, "libfoo", 1, 1).unwrap();
    assert_eq!(rest["classes"].as_array().unwrap().len(), 0, "{rest}");
    assert_eq!(rest["class_total"], 1);
    let _ = std::fs::remove_dir_all(main.parent().unwrap());

    let mut built = build(&Spec::new(Arch::Arm64e, Slide::V5).shared_names());
    let names = built.files.iter_mut().find(|(suffix, _)| suffix == ".04");
    let at = (SHARED_CLASS_NAME - NAMES_REGION) as usize;
    names.unwrap().1[at..at + 8].fill(0xff);
    let main = built.write(&scratch("lists-damaged"), "dyld_shared_cache_test");
    let files = DyldFiles::open(&main).unwrap();
    let page = dyld_query::objc(&files, "libfoo", 0, 64).unwrap();
    assert_eq!(page["status"], "partial", "{page}");
    assert!(page["classes"][0]["name"].is_null(), "{page}");
    let _ = std::fs::remove_dir_all(main.parent().unwrap());
}

/// Current caches keep the selectors, class names and method types of all
/// images in a subcache of their own, and add the categories of other images
/// to a class with a list of method lists that also lies outside of the image.
#[test]
fn selection_pins_the_shared_strings_of_an_images_classes() {
    for (name, spec) in [
        ("names-arm64e", Spec::new(Arch::Arm64e, Slide::V5)),
        ("names-arm64", Spec::new(Arch::Arm64, Slide::V2)),
        ("names-x86_64", Spec::new(Arch::X86_64, Slide::V2)),
        (
            "names-direct-types",
            Spec::new(Arch::Arm64e, Slide::V5).direct_types(),
        ),
    ] {
        let path = write(&spec.shared_names(), name);
        let store = path.parent().unwrap().join("store");
        let copied = dyld_cli::select(&store, &path, &copy_query("libfoo"), u64::MAX).unwrap();
        // The main file, .01, .02 and .04; nothing of the image is in .03.
        assert_eq!(copied["cache_files"], 4, "{name}: {copied}");
        assert_eq!(copied["family_files"], 5, "{name}");
        assert_eq!(copied["omitted_files"], 1, "{name}");
        let id = copied["binary_id"].as_str().unwrap();
        assert_shared_names(&store, id, name);
        let in_place = path.parent().unwrap().join("in-place");
        let selected = dyld_cli::select(&in_place, &path, &query("libfoo"), u64::MAX).unwrap();
        assert_eq!(selected["binary_id"], id, "{name}");
        assert_shared_names(&in_place, id, name);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}

/// Without room for the file of shared strings the image is still selected.
/// Its methods then have no names, and the answers say so.
#[test]
fn a_limit_keeps_out_the_shared_strings_and_not_the_image() {
    let path = write(
        &Spec::new(Arch::Arm64e, Slide::V5).shared_names(),
        "names-limit",
    );
    let store = path.parent().unwrap().join("store");
    let size = |suffix: &str| {
        let file = path.with_file_name(format!("dyld_shared_cache_test{suffix}"));
        std::fs::metadata(file).unwrap().len()
    };
    let needed = size("") + size(".01") + size(".02");
    let selected =
        dyld_cli::select_with_limit(&store, &path, &copy_query("libfoo"), u64::MAX, Some(needed))
            .unwrap();
    assert_eq!(selected["cache_files"], 3, "{selected}");
    let warning = format!(
        "1 cache files ({} bytes) with Objective-C names",
        size(".04")
    );
    assert!(
        selected["warnings"].to_string().contains(&warning),
        "{selected}"
    );
    let id = selected["binary_id"].as_str().unwrap();
    let classes = zword(&store, &["metadata", id, "--kind", "classes"]);
    assert_eq!(classes["classes"][0]["address"], hex(CLASS), "{classes}");
    assert_eq!(classes["classes"][0]["name"], Value::Null, "{classes}");
    assert_eq!(classes["classes"][0]["status"], "partial", "{classes}");
    let found = zword(&store, &["find-function", id, "_bar"]);
    assert_eq!(found["matches"][0]["address"], hex(BAR));
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// The names are an addition: a file of them above the limit for one input
/// stays out, whichever way the image is selected, and so do names that do not
/// fit in what a sparse view may capture.
#[test]
fn a_names_file_above_a_limit_never_fails_the_selection() {
    let path = write(
        &Spec::new(Arch::Arm64e, Slide::V5).shared_names(),
        "names-input-limit",
    );
    let size = |suffix: &str| {
        let file = path.with_file_name(format!("dyld_shared_cache_test{suffix}"));
        std::fs::metadata(file).unwrap().len()
    };
    let own = ["", ".01", ".02"].map(size).into_iter().max().unwrap();
    let names = path.with_file_name("dyld_shared_cache_test.04");
    let mut bytes = std::fs::read(&names).unwrap();
    bytes.resize(own as usize + 1, 0);
    std::fs::write(&names, bytes).unwrap();
    let select = |way: &str, max_input: u64, max_cache: Option<u64>| {
        let query = DyldQuery {
            copy: way == "copy",
            sparse: way == "sparse",
            ..query("libfoo")
        };
        // A store of its own: a repeated sparse selection may be answered
        // from the first.
        let limits = format!("{way}-{max_input}-{max_cache:?}").replace(['(', ')'], "");
        let store = path.parent().unwrap().join(limits);
        let selected = dyld_cli::select_with_limit(&store, &path, &query, max_input, max_cache)
            .unwrap_or_else(|error| panic!("{way}: {error:#}"));
        (store, selected)
    };
    let assert_unnamed = |store: &Path, selected: &Value| {
        assert_eq!(selected["status"], "partial", "{selected}");
        let id = selected["binary_id"].as_str().unwrap();
        let classes = zword(store, &["metadata", id, "--kind", "classes"]);
        assert_eq!(classes["classes"][0]["address"], hex(CLASS), "{classes}");
        assert_eq!(classes["classes"][0]["name"], Value::Null, "{classes}");
    };
    let warning = format!(
        "1 cache files ({} bytes) with Objective-C names of the image are not pinned: each has more than max_input_bytes ({own})",
        own + 1
    );
    let mut ids = Vec::new();
    for way in ["copy", "in place", "sparse"] {
        let (store, whole) = select(way, own + 1, None);
        assert_eq!(whole["omitted_files"], 1, "{way}: {whole}");
        assert_shared_names(&store, whole["binary_id"].as_str().unwrap(), way);
        let (store, selected) = select(way, own, None);
        assert_eq!(selected["omitted_files"], 2, "{way}: {selected}");
        let warnings = selected["warnings"].to_string();
        assert!(warnings.contains(&warning), "{way}: {selected}");
        assert_unnamed(&store, &selected);
        ids.push(selected["binary_id"].clone());
        // A file of the image itself above the limit is an error, as before.
        let refused = dyld_cli::select_with_limit(
            &store,
            &path,
            &DyldQuery {
                copy: way == "copy",
                sparse: way == "sparse",
                ..query("libfoo")
            },
            own - 1,
            None,
        );
        assert!(refused.is_err(), "{way}");
    }
    assert_eq!(ids[0], ids[1]);

    let (_, whole) = select("sparse", u64::MAX, None);
    let captured = whole["captured_bytes"].as_u64().unwrap();
    let (store, selected) = select("sparse", u64::MAX, Some(captured - 1));
    assert!(selected["captured_bytes"].as_u64().unwrap() < captured);
    let warnings = selected["warnings"].to_string();
    assert!(warnings.contains("or in max_cache_bytes"), "{selected}");
    assert_unnamed(&store, &selected);
    let _ = std::fs::remove_dir_all(path.parent().unwrap());
}

/// Damaged shared data ends in a partial class, in bounded time.
#[test]
fn damaged_shared_names_leave_the_rest_of_the_class() {
    type Damage = fn(&mut Vec<u8>);
    let at = |address: u64| (address - NAMES_REGION) as usize;
    let cases: [(&str, Damage, bool); 4] = [
        // 2^32 - 1 method lists.
        ("count", |file| file[0x1104..0x1108].fill(0xff), false),
        // Lists that lie before the first address.
        ("distance", |file| file[0x1108..0x1118].fill(0x80), false),
        // A class name that runs to the end of the file.
        ("name", |file| file[0x1040..].fill(b'A'), false),
        // A class name that is no UTF-8.
        ("text", |file| file[0x1040..0x1048].fill(0xff), true),
    ];
    assert_eq!(at(LIST_OF_LISTS), 0x1100);
    assert_eq!(at(SHARED_CLASS_NAME), 0x1040);
    for (name, damage, has_methods) in cases {
        let mut built = build(&Spec::new(Arch::Arm64e, Slide::V5).shared_names());
        let file = built.files.iter_mut().find(|(suffix, _)| suffix == ".04");
        damage(&mut file.unwrap().1);
        let path = built.write(
            &scratch(&format!("names-damaged-{name}")),
            "dyld_shared_cache_test",
        );
        let files = DyldFiles::open(&path).unwrap();
        let layout = files.layout(1).unwrap();
        let read = zword::dyld_meta::read(&files, &layout).unwrap();
        let class = &read.objc.classes[0];
        assert_eq!(class.address, CLASS, "{name}");
        assert_ne!(class.status, zword::macho_meta::MetaStatus::Complete);
        assert_eq!(!class.methods.instance.is_empty(), has_methods, "{name}");
        // The metaclass has a list of its own in the image.
        assert_eq!(class.methods.class[0].selector, "init", "{name}");
        let (names, _) = dyld_objc::method_names(&files, &layout, 100).unwrap();
        let thing = names.iter().find(|(address, _)| *address == METHOD);
        if has_methods {
            assert_eq!(thing.unwrap().1, "-[? doThing]", "{name}");
        } else {
            assert_eq!(thing, None, "{name}");
        }
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }
}

#[test]
fn warm_selection_does_not_reuse_a_same_size_modified_stored_cache() {
    let mut spec = Spec::new(Arch::Arm64e, Slide::V5).split();
    spec.padding = 4096;
    let main = write(&spec, "warm-stored-tamper");
    let store = main.parent().unwrap().join("store");
    let selected = dyld_cli::select(&store, &main, &copy_query("libfoo"), u64::MAX).unwrap();
    let cache_id = selected["cache_binary_id"].as_str().unwrap();
    let pinned = zword::store::open_snapshot(&store, cache_id).unwrap();
    let original = std::fs::read(&pinned).unwrap();
    let mut bytes = original.clone();
    let length = bytes.len();
    assert_eq!(bytes[length - 1], 0, "fixture must end in unused padding");
    bytes[length - 1] = 0x5a;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pinned, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let mut permissions = std::fs::metadata(&pinned).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&pinned, permissions).unwrap();
    }
    std::fs::write(&pinned, bytes).unwrap();
    assert_eq!(std::fs::metadata(&pinned).unwrap().len(), length as u64);

    let result = dyld_cli::select(&store, &main, &copy_query("libfoo"), u64::MAX);
    #[cfg(unix)]
    {
        // The sampled source shortcut still checks the stored content ID.
        let error = result.unwrap_err().to_string();
        assert!(error.contains("no verified input snapshot"), "{error}");
    }
    #[cfg(not(unix))]
    {
        // Full source verification can repair the stored input after rejecting
        // the damaged copy, even when the change lies outside image mappings.
        let repaired = result.unwrap();
        assert_eq!(repaired["binary_id"], selected["binary_id"]);
        assert_eq!(repaired["cache_binary_id"], cache_id);
        assert_eq!(repaired["imported"], 1);
        let verified = zword::store::open_snapshot(&store, cache_id).unwrap();
        assert_ne!(verified, pinned);
        assert_eq!(std::fs::read(verified).unwrap(), original);
        assert_eq!(std::fs::read(pinned).unwrap()[length - 1], 0x5a);
    }
}

#[cfg(unix)]
#[test]
fn import_root_rejects_adjacent_subcache_and_symbols_symlinks() {
    use std::os::unix::fs::symlink;

    let spec = Spec::new(Arch::Arm64e, Slide::V5).split().symbols_file();
    let root = scratch("import-root-companion-symlinks");
    let outside = root.join("outside");
    let imports = root.join("imports");
    std::fs::create_dir(&outside).unwrap();
    std::fs::create_dir(&imports).unwrap();
    let original = build(&spec).write(&outside, "dyld_shared_cache_test");
    let inside = imports.join("dyld_shared_cache_test");
    std::fs::copy(&original, &inside).unwrap();
    for suffix in [".01", ".02", ".symbols"] {
        let name = format!("dyld_shared_cache_test{suffix}");
        symlink(outside.join(&name), imports.join(&name)).unwrap();
    }
    // A direct CLI read remains allowed; the MCP policy must reject the
    // same adjacent file before either a read-only query or a store import.
    assert_eq!(DyldFiles::open(&inside).unwrap().subcache_paths().len(), 2);
    let import_root = imports.canonicalize().unwrap();
    let error = DyldFiles::open_with_import_root(&inside, &import_root)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("outside the import root"), "{error}");
    let error = dyld_cli::select_with_limit_under_root(
        &root.join("store"),
        &inside,
        &query("libfoo"),
        u64::MAX,
        None,
        &import_root,
    )
    .unwrap_err()
    .to_string();
    assert!(error.contains("outside the import root"), "{error}");

    for suffix in [".01", ".02"] {
        let name = format!("dyld_shared_cache_test{suffix}");
        std::fs::remove_file(imports.join(&name)).unwrap();
        std::fs::copy(outside.join(&name), imports.join(&name)).unwrap();
    }
    let error = DyldFiles::open_with_import_root(&inside, &import_root)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains(".symbols"), "{error}");
    assert!(error.contains("outside the import root"), "{error}");
}

#[test]
fn admitted_cache_reports_a_directory_sidecar_as_partial() {
    let root = scratch("directory-sidecar-partial");
    let imports = root.join("imports");
    std::fs::create_dir(&imports).unwrap();
    let imports = imports.canonicalize().unwrap();
    let main = build(&Spec::new(Arch::Arm64e, Slide::V5).split())
        .write(&imports, "dyld_shared_cache_test");
    let sidecar = imports.join("dyld_shared_cache_test.01");
    std::fs::remove_file(&sidecar).unwrap();
    std::fs::create_dir(&sidecar).unwrap();
    let anchor = zword::store::ImportRootAnchor::new(&imports.canonicalize().unwrap()).unwrap();
    let family = DyldFiles::open_with_import_root_anchor(&main, &anchor).unwrap();
    assert_eq!(family.status, zword::dyld_cache::DyldCacheStatus::Partial);
    assert_eq!(family.subcache_paths().len(), 1);
    assert!(
        family
            .issues
            .iter()
            .any(|issue| issue.contains("not present beside the main cache"))
    );
    #[cfg(windows)]
    {
        let store = imports.join("store");
        std::fs::create_dir(&store).unwrap();
        let admitted_main = anchor.resolve_file(&main).unwrap().1;
        let family = DyldFiles::open_with_import_root_file_anchor_outside_store(
            &main,
            admitted_main,
            &anchor,
            &store,
        )
        .unwrap();
        assert_eq!(family.status, zword::dyld_cache::DyldCacheStatus::Partial);
        assert!(
            family
                .issues
                .iter()
                .any(|issue| issue.contains("not present beside the main cache"))
        );
    }
}

#[cfg(unix)]
#[test]
fn admitted_main_handle_survives_a_main_path_swap() {
    use std::os::unix::fs::symlink;

    let root = scratch("admitted-main-path-swap");
    let imports = root.join("imports");
    let outside = root.join("outside");
    std::fs::create_dir(&imports).unwrap();
    std::fs::create_dir(&outside).unwrap();
    let main = build(&Spec::new(Arch::Arm64e, Slide::V5).split())
        .write(&imports, "dyld_shared_cache_test");
    let import_root = imports.canonicalize().unwrap();
    let canonical_main = main.canonicalize().unwrap();
    let admitted = std::fs::File::open(&canonical_main).unwrap();
    std::fs::rename(&main, imports.join("admitted-main")).unwrap();
    let outside_main =
        build(&Spec::new(Arch::X86_64, Slide::V2)).write(&outside, "replacement-cache");
    symlink(&outside_main, &main).unwrap();

    assert!(DyldFiles::open_with_import_root(&main, &import_root).is_err());
    let files =
        DyldFiles::open_with_import_root_file(&canonical_main, admitted, &import_root).unwrap();
    assert_eq!(files.architecture, "arm64e");
    assert_eq!(files.subcache_paths().len(), 2);
    assert_eq!(files.image(1).unwrap().path.as_deref(), Some(IMAGE1));
    let image = ask(&files, DyldAction::Image, query("libfoo"));
    assert_eq!(image["status"], "complete");
}

#[test]
fn missing_image_selector_explains_where_to_find_indexes() {
    let spec = Spec::new(Arch::Arm64, Slide::V2);
    let path = write(&spec, "missing-image-selector");
    let files = DyldFiles::open(&path).unwrap();
    let message = dyld_cli::answer(&files, DyldAction::Symbols, &DyldQuery::default())
        .unwrap_err()
        .to_string();
    assert!(message.contains("Symbols requires image"));
    assert!(message.contains("index from dyld_cache action images"));
    assert!(message.contains("zword dyld-cache <cache> images"));
}

#[test]
fn agent_queries_find_callers_callees_strings_and_objc() {
    for (name, spec) in variants() {
        let path = write(&spec, name);
        let files = DyldFiles::open(&path).unwrap();
        // Image selection by basename, substring, and index.
        assert_eq!(files.select_image("libfoo.dylib").unwrap().index, 1);
        assert_eq!(files.select_image("system_kernel").unwrap().index, 0);
        assert_eq!(files.select_image("1").unwrap().index, 1);
        assert!(files.select_image("lib").is_err(), "ambiguous");
        let images = ask(
            &files,
            DyldAction::Images,
            DyldQuery {
                query: Some("foo".into()),
                ..Default::default()
            },
        );
        assert_eq!(images["images"].as_array().unwrap().len(), 1);
        assert_eq!(images["images"][0]["install_name"], IMAGE1);

        let callees = ask(
            &files,
            DyldAction::Callees,
            DyldQuery {
                function: Some("_foo".into()),
                ..query("libfoo")
            },
        );
        let displays: Vec<_> = callees["calls"]
            .as_array()
            .unwrap()
            .iter()
            .map(|row| row["target"]["display"].as_str().unwrap().to_owned())
            .collect();
        for expected in [
            "libsystem_kernel.dylib!_read",
            "libsystem_kernel.dylib!_write",
            "libsystem_kernel.dylib!_internal_helper",
            "libfoo.dylib!_bar",
        ] {
            assert!(
                displays.iter().any(|d| d == expected),
                "{name}: {displays:?}"
            );
        }
        assert_eq!(callees["status"], "complete", "{name}: {callees}");
        assert_eq!(callees["truncated"], false);
        // A page smaller than the function's calls says so.
        let cut = ask(
            &files,
            DyldAction::Callees,
            DyldQuery {
                function: Some("_foo".into()),
                limit: Some(2),
                ..query("libfoo")
            },
        );
        assert_eq!(cut["calls"].as_array().unwrap().len(), 2, "{name}: {cut}");
        assert_eq!(cut["status"], "partial", "{name}: {cut}");
        assert_eq!(cut["truncated"], true);

        let callers = ask(
            &files,
            DyldAction::Callers,
            DyldQuery {
                function: Some("_read".into()),
                cross_image: true,
                ..query("libsystem_kernel")
            },
        );
        let rows = callers["callers"].as_array().unwrap();
        assert_eq!(rows.len(), 1, "{name}: {callers}");
        let call_site = if spec.arch == Arch::X86_64 {
            FOO + 4
        } else {
            FOO + 8
        };
        assert_eq!(rows[0]["site"], hex(call_site));
        assert_eq!(rows[0]["function_name"], "_foo");
        assert_eq!(rows[0]["via"], "image_stub");
        assert_eq!(callers["status"], "complete");

        let strings = ask(
            &files,
            DyldAction::Strings,
            DyldQuery {
                query: Some("hello".into()),
                ..query("libfoo")
            },
        );
        assert_eq!(strings["strings"][0]["address"], hex(CSTRING));
        assert_eq!(strings["strings"][0]["string"], HELLO);
        let reference_site = if spec.arch == Arch::X86_64 {
            FOO + 19
        } else {
            FOO + 24
        };
        assert_eq!(
            strings["strings"][0]["references"][0]["site"],
            hex(reference_site),
            "{name}"
        );
        assert_eq!(
            strings["strings"][0]["references"][0]["function_name"],
            "_foo"
        );

        let symbol = ask(
            &files,
            DyldAction::Symbols,
            DyldQuery {
                address: Some(hex(BAR + 4)),
                ..query("libfoo")
            },
        );
        assert_eq!(symbol["function_start"], hex(BAR));
        assert_eq!(symbol["name"], "_bar");

        let resolved = ask(
            &files,
            DyldAction::Resolve,
            DyldQuery {
                address: Some(hex(GOT)),
                ..Default::default()
            },
        );
        assert_eq!(resolved["pointer"]["target"], READ);
        assert_eq!(
            resolved["target"]["display"],
            "libsystem_kernel.dylib!_read"
        );

        let info = ask(&files, DyldAction::Info, DyldQuery::default());
        let versions: Vec<_> = info["mappings"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m["slide_info"]["version"].as_u64())
            .collect();
        assert_eq!(versions, [u64::from(version(&spec))], "{name}");
        assert_eq!(info["local_symbols"]["status"], "available", "{name}");

        if spec.legacy_header {
            continue;
        }
        let table = files.selector_table().unwrap().unwrap();
        assert!(table.contains(SEL_DO_THING) && table.contains(SEL_INIT));
        assert_eq!(table.strings.len(), 2);
        let headers = files.objc_header_infos().unwrap();
        let mut mach_headers: Vec<_> = headers.iter().map(|h| h.mach_header).collect();
        mach_headers.sort();
        assert_eq!(mach_headers, [T0, T1]);
        let layout = files.layout(1).unwrap();
        let (refs, total) = dyld_objc::selector_references(&files, &layout, 0, 8).unwrap();
        assert_eq!(total, 1);
        assert_eq!(refs[0].selector.as_deref(), Some("doThing"));
        assert_eq!(refs[0].in_shared_table, Some(true));
        let (classes, total) = dyld_objc::class_names(&files, &layout, 0, 8).unwrap();
        assert_eq!(classes, [(CLASS, Some("FooClass".to_owned()))]);
        assert_eq!(total, 1);
        // Past the end there is nothing, and the total stays.
        let rest = dyld_objc::class_names(&files, &layout, 1, 8).unwrap();
        assert_eq!(rest, (Vec::new(), 1));
    }
}

fn zword(store: &Path, arguments: &[&str]) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(arguments)
        .arg("--store")
        .arg(store)
        .answer()
        .unwrap();
    assert!(
        output.status.success(),
        "{arguments:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let text = String::from_utf8(output.stdout).unwrap();
    serde_json::from_str(text.lines().last().unwrap()).unwrap()
}

#[test]
fn a_selected_cache_image_decompiles_and_sweeps_with_cache_names() {
    for (name, spec) in [
        (
            "cli-arm64e",
            Spec::new(Arch::Arm64e, Slide::V5).split().symbols_file(),
        ),
        ("cli-x86_64", Spec::new(Arch::X86_64, Slide::V2)),
    ] {
        let path = write(&spec, name);
        let store = path.parent().unwrap().join("store");
        let cache = path.to_str().unwrap();
        let selected = zword(
            &store,
            &["dyld-cache", cache, "select", "--image", "libfoo", "--copy"],
        );
        let id = selected["binary_id"].as_str().unwrap().to_owned();
        assert_eq!(selected["image_index"], 1);
        assert_eq!(selected["install_name"], IMAGE1);
        assert_eq!(
            selected["subcache_ids"].as_array().unwrap().len(),
            if spec.split { 2 } else { 0 }
        );
        assert_eq!(selected["symbols_id"].is_string(), spec.symbols_file);
        // The first selection copies every cache file into the store and
        // says how many files and bytes that is.
        let cache_files: Vec<u64> = std::fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| entry.file_type().unwrap().is_file())
            .map(|entry| entry.metadata().unwrap().len())
            .collect();
        let bytes: u64 = cache_files.iter().sum();
        assert_eq!(
            cache_files.len(),
            1 + if spec.split { 2 } else { 0 } + usize::from(spec.symbols_file)
        );
        assert_eq!(selected["cache_files"], cache_files.len(), "{selected}");
        assert_eq!(selected["cache_bytes"], bytes, "{selected}");
        assert_eq!(selected["imported"], cache_files.len(), "{selected}");
        assert_eq!(selected["imported_bytes"], bytes, "{selected}");
        // What `info` announced before anything was copied.
        let info = zword(
            &path.parent().unwrap().join("unused-store"),
            &["dyld-cache", cache, "info"],
        );
        assert_eq!(
            info["select_copies_into_store"],
            serde_json::json!({"files": cache_files.len(), "bytes": bytes}),
            "{info}"
        );
        // Selecting again reuses the stored files and the same view.
        let again = zword(
            &store,
            &["dyld-cache", cache, "select", "--image", IMAGE1, "--copy"],
        );
        assert_eq!(again["binary_id"], id.as_str());
        assert_eq!(again["imported"], 0);
        assert_eq!(again["imported_bytes"], 0);
        assert_eq!(again["cache_bytes"], bytes);

        let found = zword(&store, &["find-function", &id, "_bar"]);
        assert_eq!(found["matches"][0]["address"], hex(BAR), "{name}: {found}");
        let decompiled = zword(&store, &["decompile", &id, "_foo"]);
        let text = decompiled["pseudocode"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        for callee in ["__read", "_write", "_internal_helper", "bar("] {
            assert!(
                text.contains(callee),
                "{name}: {callee} missing from\n{text}\n{decompiled}"
            );
        }
        // One call from the cache path selects the image itself.
        let direct = zword(&store, &["decompile", cache, "--image", "libfoo", "_bar"]);
        assert_eq!(direct["dyld_image"]["binary_id"], id.as_str());
        // Without an image, the answer names the argument that selects one
        // in the same call, and the tools that list and pin images.
        let output = Command::new(env!("CARGO_BIN_EXE_zword"))
            .args(["find-function", cache, "_bar", "--store"])
            .arg(&store)
            .output()
            .unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        let plain: Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        assert_eq!(plain["status"], "unsupported", "{name}: {plain}");
        let message = plain["message"].as_str().unwrap_or_default();
        for hint in [
            "ELF, PE, or Mach-O",
            "image set to an install name",
            "dyld-cache <cache> images",
        ] {
            assert!(message.contains(hint), "{name}: {hint} missing: {plain}");
        }
        let callers = zword(&store, &["callers", &id, "_bar"]);
        assert_eq!(callers["callers"][0]["name"], "_foo", "{name}: {callers}");
        // ObjC metadata parses over slid cache memory, with the selector
        // read from the cache's direct selector base.
        let class = zword(
            &store,
            &["metadata", &id, "--kind", "class", "--name", "FooClass"],
        );
        assert_eq!(
            class["pointer_decoding"], "dyld shared cache slide info",
            "{name}: {class}"
        );
        assert_eq!(class["methods"][0]["name"], "-[FooClass doThing]");
        assert_eq!(class["methods"][0]["imp"], hex(METHOD));
        assert_eq!(class["class"]["metaclass"], hex(METACLASS));
        // The stub's pointer slot is an import named from the other image.
        let found = zword(&store, &["find-function", &id, "_read"]);
        let import = found["matches"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["kind"] == "import")
            .unwrap_or_else(|| panic!("{name}: {found}"));
        assert_eq!(import["address"], hex(GOT));
        assert_eq!(import["library"], IMAGE0);
        let callers = zword(&store, &["callers", &id, "_read"]);
        assert_eq!(callers["callers"][0]["name"], "_foo", "{name}: {callers}");
        let site = if spec.arch == Arch::X86_64 {
            FOO + 4
        } else {
            FOO + 8
        };
        assert_eq!(callers["callers"][0]["call_sites"][0], hex(site));

        // A whole-image sweep finishes and a repeat resumes from the record.
        let prepared = zword(&store, &["sweep-prepare", &id]);
        let sweep = prepared["sweep_id"].as_str().unwrap().to_owned();
        let run = zword(
            &store,
            &["sweep-run", &id, &sweep, "--all", "--workers", "1"],
        );
        assert!(run.to_string().contains("complete"), "{name}: {run}");
        let progress = zword(&store, &["sweep-progress", &id, &sweep]);
        assert_eq!(progress["pending"], 0, "{name}: {progress}");
        let again = zword(
            &store,
            &["sweep-run", &id, &sweep, "--all", "--workers", "1"],
        );
        assert!(again.to_string().contains("complete"), "{name}: {again}");
    }
}

/// Write synthetic caches for manual and memory-scaling runs:
/// `ZWORD_DYLD_OUT=<dir> [ZWORD_DYLD_PADDING=<bytes>] cargo test --test
/// dyld_cache_support write_caches -- --ignored`.
#[test]
#[ignore = "writes caches for manual measurement"]
fn write_caches() {
    let Ok(out) = std::env::var("ZWORD_DYLD_OUT") else {
        return;
    };
    let padding = std::env::var("ZWORD_DYLD_PADDING")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    for (name, mut spec) in variants() {
        spec.padding = padding;
        build(&spec).write(&Path::new(&out).join(name), "dyld_shared_cache_test");
    }
}

/// The cache reader's slide decoder and the inspection decoder in
/// `dyld_cache::decode_slide_pages` (written independently for the Mach-O
/// fixups work) agree on every pointer of every v2, v3, and v5 cache.
#[test]
fn slide_decoders_agree_with_the_inspection_decoder() {
    for (name, spec) in variants() {
        if spec.slide == Slide::V1Legacy {
            continue;
        }
        let built = build(&spec);
        let holder = if spec.split { ".01" } else { "" };
        let file = built.file(holder);
        let inspection = zword::dyld_cache::inspect(
            &write(&spec, &format!("{name}-x"))
                .with_file_name(format!("dyld_shared_cache_test{holder}")),
            0,
            0,
        )
        .unwrap();
        let mapping = inspection
            .mappings_with_slide
            .iter()
            .find(|mapping| mapping.slide_info_file_size != 0)
            .unwrap();
        let start = mapping.slide_info_file_offset as usize;
        let slide = &file[start..start + mapping.slide_info_file_size as usize];
        let base = mapping.mapping.file_offset;
        let mut read = |offset: u64, bytes: &mut [u8]| -> anyhow::Result<()> {
            let at = (base + offset) as usize;
            bytes.copy_from_slice(&file[at..at + bytes.len()]);
            Ok(())
        };
        let (fixups, problems) = zword::dyld_cache::decode_slide_pages(
            slide,
            mapping.mapping.address,
            0..64,
            &mut read,
            1024,
        );
        assert!(problems.is_empty(), "{name}: {problems:?}");
        let theirs: Vec<_> = fixups
            .iter()
            .map(|fixup| (fixup.location, fixup.static_value().unwrap()))
            .collect();
        let expected: Vec<_> = pointers(&spec)
            .into_iter()
            .map(|(location, pointer)| (location, pointer.target()))
            .collect();
        assert_eq!(theirs, expected, "{name}");
        let files = DyldFiles::open(&write(&spec, &format!("{name}-y"))).unwrap();
        for (location, target) in expected {
            assert_eq!(files.pointer_at(location).unwrap().target, Some(target));
        }
    }
}

#[test]
fn companions_with_wrong_identity_are_not_used_and_tries_with_cycles_end() {
    let spec = Spec::new(Arch::Arm64e, Slide::V5).split().symbols_file();
    let built = build(&spec);
    for (wrong, issue) in [(".01", "subcache .01"), (".symbols", "symbols file")] {
        let dir = scratch(&format!("wrong{wrong}"));
        for (suffix, bytes) in &built.files {
            let mut bytes = bytes.clone();
            if suffix == wrong {
                bytes[90] ^= 0xff; // a UUID byte
            }
            std::fs::write(dir.join(format!("cache{suffix}")), bytes).unwrap();
        }
        let files = DyldFiles::open(&dir.join("cache")).unwrap();
        assert!(
            files
                .issues
                .iter()
                .any(|text| text.contains(issue) && text.contains("not used")),
            "{wrong}: {:?}",
            files.issues
        );
        assert_ne!(files.status, zword::dyld_cache::DyldCacheStatus::Complete);
    }
    // A node that is its own child: the walk reports it once and ends.
    let trie = [0, 1, b'a', 0, 5, 0, 1, b'b', 0, 5];
    let walk = zword::dyld_symbols::walk_export_trie(&trie, 0, &[], 16);
    assert!(!walk.complete);
    assert!(
        walk.issues
            .iter()
            .any(|issue| issue.contains("reached twice"))
    );
    // A child count larger than the bytes: truncated, not a long loop.
    let trie = [0, 255, b'a', 0];
    let walk = zword::dyld_symbols::walk_export_trie(&trie, 0, &[], 16);
    assert!(!walk.complete);
    // The export limit is explicit.
    let many = export_trie(&[
        ("_a", regular_export(1)),
        ("_b", regular_export(2)),
        ("_c", regular_export(3)),
    ]);
    let walk = zword::dyld_symbols::walk_export_trie(&many, 0x1000, &[], 2);
    assert_eq!(walk.exports.len(), 2);
    assert!(!walk.complete);
    let walk = zword::dyld_symbols::walk_export_trie(&many, 0x1000, &[], 16);
    assert!(walk.complete);
    let addresses: Vec<_> = walk
        .exports
        .iter()
        .map(|e| {
            (
                e.name.as_str(),
                match e.kind {
                    ExportKind::Regular { address } => address,
                    _ => 0,
                },
            )
        })
        .collect();
    assert_eq!(addresses, [("_a", 0x1001), ("_b", 0x1002), ("_c", 0x1003)]);
}

/// The MCP `dyld_cache` tool answers from a cache path under the import
/// root, and a selected image decompiles through the ordinary tool.
#[test]
fn the_mcp_dyld_cache_tool_answers_and_selects() {
    use std::io::{BufRead, BufReader, Write};
    let spec = Spec::new(Arch::Arm64e, Slide::V3);
    let path = write(&spec, "mcp");
    let root = path.parent().unwrap().to_owned();
    let mut child = Command::new(env!("CARGO_BIN_EXE_zword-mcp"))
        .args(
            std::env::var("ZWORD_TEST_MCP_ARGS")
                .unwrap_or_default()
                .split_whitespace(),
        )
        .arg("--store")
        .arg(root.join("store"))
        .arg("--import-root")
        .arg(&root)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut next = 0;
    let mut request = |method: &str, params: Value| -> Value {
        next += 1;
        let message =
            serde_json::json!({"jsonrpc": "2.0", "id": next, "method": method, "params": params});
        writeln!(stdin, "{message}").unwrap();
        stdin.flush().unwrap();
        if method == "notifications/initialized" {
            return Value::Null;
        }
        loop {
            let mut line = String::new();
            assert!(
                reader.read_line(&mut line).unwrap() > 0,
                "server closed stdout"
            );
            let Ok(message) = serde_json::from_str::<Value>(&line) else {
                continue;
            };
            if message["id"] == next {
                return message["result"].clone();
            }
        }
    };
    request(
        "initialize",
        serde_json::json!({"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "dyld-test", "version": "1"}}),
    );
    request("notifications/initialized", Value::Null);
    let mut call = |tool: &str, arguments: Value| -> Value {
        let result = request(
            "tools/call",
            serde_json::json!({"name": tool, "arguments": arguments}),
        );
        let text = result["content"][0]["text"]
            .as_str()
            .unwrap_or("null")
            .to_owned();
        serde_json::from_str(&text).unwrap_or(result)
    };
    let name = "dyld_shared_cache_test";
    let callees = call(
        "dyld_cache",
        serde_json::json!({"path": name, "action": "callees", "image": "libfoo", "function": "_foo"}),
    );
    assert!(
        callees.to_string().contains("libsystem_kernel.dylib!_read"),
        "{callees}"
    );
    let unknown = call(
        "dyld_cache",
        serde_json::json!({"path": name, "action": "nonsense"}),
    );
    assert!(unknown.to_string().contains("unknown action"), "{unknown}");
    // A read-only action copies nothing and says what a selection will.
    let size = std::fs::metadata(&path).unwrap().len();
    let info = call(
        "dyld_cache",
        serde_json::json!({"path": name, "action": "info"}),
    );
    assert_eq!(
        info["select_copies_into_store"],
        serde_json::json!({"files": 1, "bytes": size}),
        "{info}"
    );
    let full = call(
        "dyld_cache",
        serde_json::json!({"path": name, "action": "info", "detail": "full"}),
    );
    assert_eq!(
        full["select_copies_into_store"],
        info["select_copies_into_store"]
    );
    assert!(full.to_string().len() > info.to_string().len(), "{info}");
    let missing_image = call(
        "dyld_cache",
        serde_json::json!({"path": name, "action": "symbols"}),
    );
    assert!(
        missing_image.to_string().contains("images"),
        "{missing_image}"
    );
    assert!(
        missing_image.to_string().contains("index"),
        "{missing_image}"
    );
    let refused = call(
        "dyld_cache",
        serde_json::json!({
            "path": name, "action": "select", "image": "libfoo", "copy": true,
            "max_cache_bytes": size - 1
        }),
    );
    assert!(refused.to_string().contains("max_cache_bytes"), "{refused}");
    // A one-call answer reads the cache in place: nothing of it is copied,
    // and the reply carries the address mapping.
    let first = call(
        "find_function",
        serde_json::json!({"path": name, "image": "libfoo", "name": "_foo"}),
    );
    let selection = &first["image_selection"];
    assert_eq!(selection["descriptor_version"], "ZWDYV002", "{first}");
    assert_eq!(selection["residency"], "in_place", "{first}");
    assert_eq!(
        selection["store_copy"]["copied_by_this_call"],
        serde_json::json!({"files": 0, "bytes": 0}),
        "{first}"
    );
    assert_eq!(selection["read_in_place"]["bytes"], size, "{first}");
    assert_eq!(
        selection["address_mapping"]["image_base"],
        hex(T1),
        "{first}"
    );
    let repeated = call(
        "find_function",
        serde_json::json!({"path": name, "image": "libfoo", "name": "_foo"}),
    );
    assert_eq!(repeated["binary_id"], first["binary_id"], "{repeated}");
    // The explicit select reads in place by default and names the same view.
    let selected = call(
        "dyld_cache",
        serde_json::json!({"path": name, "action": "select", "image": "libfoo"}),
    );
    assert_eq!(selected["residency"], "in_place", "{selected}");
    assert_eq!(selected["cache_bytes"], size, "{selected}");
    assert_eq!(selected["binary_id"], first["binary_id"], "{selected}");
    // copy true stores the file: the same binary_id, now held by the store.
    let copied = call(
        "dyld_cache",
        serde_json::json!({"path": name, "action": "select", "image": "libfoo", "copy": true}),
    );
    assert_eq!(copied["binary_id"], selected["binary_id"], "{copied}");
    assert_eq!(copied["imported_bytes"], size, "{copied}");
    let id = selected["binary_id"]
        .as_str()
        .unwrap_or_else(|| panic!("{selected}"))
        .to_owned();
    let arguments = serde_json::json!({"binary_id": id, "name": "_foo"});
    let asking = ask_again::Asking::new();
    let mut decompiled = call("decompile", arguments.clone());
    while asking.again(&decompiled).is_some() {
        decompiled = call("decompile", arguments.clone());
    }
    assert!(
        decompiled
            .to_string()
            .contains("libsystem_kernel_dylib__write"),
        "{decompiled}"
    );
    drop(stdin);
    let _ = child.kill();
    let _ = child.wait();
}

/// `ZWDYV002` descriptors: flags, the pinned `.symbols` ID, canonical
/// companion order, and sizes are checked when read back.
#[test]
fn cache_aware_view_descriptors_are_validated() {
    let dir = scratch("descriptor");
    let id = |digit: char| std::iter::repeat_n(digit, 64).collect::<String>();
    let descriptor = |flags: u64, symbols: Option<&str>, companions: &[&str]| {
        let mut bytes = b"ZWDYV002".to_vec();
        bytes.extend(id('a').as_bytes());
        bytes.extend(7_u64.to_le_bytes());
        bytes.extend(flags.to_le_bytes());
        if let Some(symbols) = symbols {
            bytes.extend(symbols.as_bytes());
        }
        for companion in companions {
            bytes.extend(companion.as_bytes());
        }
        let path = dir.join("view");
        std::fs::write(&path, bytes).unwrap();
        zword::dyld_view::read(&path)
    };
    let (b, c, d) = (id('b'), id('c'), id('d'));
    let view = descriptor(1, Some(&d), &[&b, &c]).unwrap().unwrap();
    assert_eq!(view.image_index, 7);
    assert_eq!(view.symbols_id.as_deref(), Some(d.as_str()));
    assert_eq!(view.subcache_ids, [b.clone(), c.clone()]);
    assert!(view.cache_aware);
    let view = descriptor(0, None, &[&b]).unwrap().unwrap();
    assert!(view.symbols_id.is_none());
    // Unknown flags, unsorted or duplicate companions, a symbols ID equal
    // to a companion, and a truncated ID are rejected.
    assert!(descriptor(2, None, &[]).is_err());
    assert!(descriptor(0, None, &[&c, &b]).is_err());
    assert!(descriptor(0, None, &[&b, &b]).is_err());
    assert!(descriptor(1, Some(&b), &[&b]).is_err());
    assert!(descriptor(1, None, &[]).is_err());
    assert!(descriptor(0, None, &[&b[..32]]).is_err());
    assert!(descriptor(0, None, &[&id('A')]).is_err());
}

#[test]
fn legacy_v1_dyld_view_reopens_its_pinned_bytes() {
    let spec = Spec::new(Arch::Arm64, Slide::V2);
    let main = write(&spec, "legacy-v1-reopen");
    let store = main.parent().unwrap().join("store");
    let parent = zword::store::snapshot_input(&main, &store, u64::MAX).unwrap();
    let (snapshot, view, _) =
        zword::dyld_view::select(&store, &parent.path, &parent.binary_id, 1, &[]).unwrap();
    assert!(!view.cache_aware);
    let stored = zword::store::open_snapshot(&store, &snapshot.binary_id).unwrap();
    assert!(std::fs::read(&stored).unwrap().starts_with(b"ZWDYV001"));
    let output = zword(
        &store,
        &[
            "instructions-at",
            &snapshot.binary_id,
            &hex(FOO),
            "--count",
            "1",
        ],
    );
    assert_eq!(output["status"], "complete");
    let original = std::fs::read(&main).unwrap();
    let offset = (FOO - B) as usize;
    let expected = original[offset..offset + 4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(output["instructions"][0]["bytes"], expected);
}

/// A process remembers a verified dyld view, but a pinned store file that
/// changes afterwards (a long-lived server's store being damaged) is caught
/// by full verification again instead of being served from the memo.
#[test]
fn a_remembered_dyld_view_is_verified_again_when_a_pinned_file_changes() {
    let spec = Spec::new(Arch::Arm64, Slide::V2);
    let main = write(&spec, "memo");
    let store = main.parent().unwrap().join("store");
    let selected = dyld_cli::select(&store, &main, &copy_query("libfoo"), u64::MAX).unwrap();
    let view_id = selected["binary_id"].as_str().unwrap();
    let cache_id = selected["cache_binary_id"].as_str().unwrap();
    let descriptor = zword::store::open_snapshot(&store, view_id).unwrap();
    let resolve = || zword::native_view::ImageSource::resolve_in_store(&store, &descriptor);
    // Verified once, then answered from the memo.
    assert!(resolve().is_ok());
    assert!(resolve().is_ok());
    let pinned = zword::store::open_snapshot(&store, cache_id).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&pinned, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    #[cfg(not(unix))]
    {
        let mut permissions = std::fs::metadata(&pinned).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(&pinned, permissions).unwrap();
    }
    let mut bytes = std::fs::read(&pinned).unwrap();
    bytes.push(0);
    std::fs::write(&pinned, bytes).unwrap();
    let error = resolve().err().expect("a changed pinned cache was served");
    assert!(
        error.to_string().contains("no verified input snapshot"),
        "unexpected error: {error:#}"
    );
}
