//! Mixed kernel collections and x1 dyld caches built from synthetic images.
//! No system files are needed.
mod dyld_builder;
mod kernel_fixture;

use std::fs;
use std::path::{Path, PathBuf};

use dyld_builder::{Arch, Slide, Spec};
use zword::{
    dyld_cache::{self, DyldCacheStatus},
    dyld_cli::{self, DyldQuery},
    dyld_reader::DyldFiles,
    fileset_view, macho_slice_view, store, sweep,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "zword-x1-{}-{:?}-{}",
            std::process::id(),
            std::thread::current().id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Put another file under a store snapshot's name, private like every
/// store file: a macOS store refuses one that is not, before its bytes.
fn write_private(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path).unwrap().write_all(bytes).unwrap();
}

fn set32(b: &mut [u8], at: usize, word: u32) {
    b[at..at + 4].copy_from_slice(&word.to_le_bytes());
}

fn check_plan(root: &Path, id: &str, version: &str) -> String {
    let plan = sweep::prepare_sweep(root, id, Default::default()).unwrap();
    assert!(plan.candidate_count > 0, "{plan:?}");
    let manifest = root
        .join("sweeps")
        .join(id)
        .join(&plan.sweep_id)
        .join("manifest.json");
    let text = fs::read_to_string(manifest).unwrap();
    let (_, body) = text.split_once('\n').unwrap();
    let stored: serde_json::Value = serde_json::from_str(body).unwrap();
    assert!(
        stored["profile_version"]
            .as_str()
            .unwrap()
            .ends_with(version)
    );
    let again = sweep::prepare_sweep(root, id, Default::default()).unwrap();
    assert_eq!(again.sweep_id, plan.sweep_id);
    plan.sweep_id
}

#[test]
fn x1_fileset_preserves_the_ordinary_kernel_profile() {
    let scratch = Scratch::new();
    let mut bytes = kernel_fixture::fileset_kernelcache();
    set32(&mut bytes, 8, 0xc000_000c);
    set32(
        &mut bytes,
        kernel_fixture::KERNEL_HEADER as usize + 8,
        0xc000_0002,
    );
    set32(
        &mut bytes,
        kernel_fixture::KEXT_HEADER as usize + 8,
        0xc000_000c,
    );
    let parent = scratch.0.join("collection");
    fs::write(&parent, bytes).unwrap();
    let root = scratch.0.join("store");
    let input = store::snapshot_input(&parent, &root, 1 << 20).unwrap();
    for (ordinal, version) in [(0, "+image-sweep-v117"), (1, "+image-sweep-v147")] {
        let (view, _) =
            fileset_view::select(&root, &input.path, &input.binary_id, ordinal).unwrap();
        check_plan(&root, &view.binary_id, version);
    }
}

#[test]
fn x1_member_of_ordinary_parent_uses_verified_alternate_snapshot() {
    let scratch = Scratch::new();
    let mut bytes = kernel_fixture::fileset_kernelcache();
    set32(&mut bytes, 8, 0xc000_0002);
    let subtype = kernel_fixture::KEXT_HEADER as usize + 8;
    set32(&mut bytes, subtype, 0xc000_000c);
    let parent = scratch.0.join("collection");
    fs::write(&parent, &bytes).unwrap();
    let root = scratch.0.join("store");
    let input = store::snapshot_input(&parent, &root, 1 << 20).unwrap();
    let (view, _) = fileset_view::select(&root, &input.path, &input.binary_id, 1).unwrap();
    let alternate = input.path.with_file_name("input-other.bin");
    fs::rename(&input.path, &alternate).unwrap();
    set32(&mut bytes, subtype, 0xc000_0002);
    write_private(&input.path, &bytes);
    assert_eq!(
        store::open_snapshot(&root, &input.binary_id).unwrap(),
        alternate
    );
    check_plan(&root, &view.binary_id, "+image-sweep-v147");
}

#[test]
fn universal_slices_use_the_verified_parent_for_both_arm64_subtypes() {
    let scratch = Scratch::new();
    let mut bytes = include_bytes!("fixtures/universal/x1-universal.macho").to_vec();
    let parent = scratch.0.join("universal");
    fs::write(&parent, &bytes).unwrap();
    let root = scratch.0.join("store");
    let input = store::snapshot_input(&parent, &root, 1 << 20).unwrap();
    let select = |index| {
        macho_slice_view::select(&root, &input.path, &input.binary_id, index)
            .unwrap()
            .0
            .binary_id
    };
    let arm64e = select(1);
    let x1 = select(2);
    let alternate = input.path.with_file_name("input-other.bin");
    let missing = scratch.0.join("missing");
    fs::rename(&input.path, &missing).unwrap();
    // A missing dependency is a store error, not a sealed refusal.
    assert!(sweep::prepare_sweep(&root, &x1, Default::default()).is_err());
    fs::rename(&missing, &alternate).unwrap();
    check_plan(&root, &x1, "+image-sweep-v202");
    // Swap the two fat entries, leaving a plausible but unverified original.
    let (first, second) = bytes[28..68].split_at_mut(20);
    first.swap_with_slice(second);
    write_private(&input.path, &bytes);
    assert_eq!(
        store::open_snapshot(&root, &input.binary_id).unwrap(),
        alternate
    );
    for (id, version) in [(&arm64e, "+image-sweep-v201"), (&x1, "+image-sweep-v202")] {
        let plan = check_plan(&root, id, version);
        let ran = sweep::run_sweep_slice(&root, id, &plan, 1).unwrap();
        assert_eq!(ran.complete, 1, "{ran:?}");
        let reopened = sweep::sweep_progress(&root, id, &plan).unwrap();
        assert_eq!(reopened.complete, 1);
    }
}

#[test]
fn a_stored_slice_can_use_its_callers_verified_parent() {
    let scratch = Scratch::new();
    let parent = scratch.0.join("universal");
    fs::write(
        &parent,
        include_bytes!("fixtures/universal/x1-universal.macho"),
    )
    .unwrap();
    let inputs = scratch.0.join("inputs");
    let plans = scratch.0.join("plans");
    let input = store::snapshot_input(&parent, &inputs, 1 << 20).unwrap();
    let (view, _) = macho_slice_view::select(&plans, &input.path, &input.binary_id, 2).unwrap();
    let id = &view.binary_id;
    assert!(sweep::prepare_sweep(&plans, id, Default::default()).is_err());
    let prepare = || {
        sweep::prepare_sweep_with_source(&plans, id, Default::default(), || {
            zword::native_view::ImageSource::resolve_in_store(&inputs, &view.path)
        })
        .unwrap()
    };
    let first = prepare();
    assert_eq!(first.candidate_count, 3, "{first:?}");
    assert_eq!(prepare().sweep_id, first.sweep_id);
    let (local, _) = macho_slice_view::select(&inputs, &input.path, &input.binary_id, 2).unwrap();
    assert_eq!(
        check_plan(&inputs, &local.binary_id, "+image-sweep-v202"),
        first.sweep_id
    );
}

#[test]
fn copied_in_place_and_sparse_views_choose_the_same_cpu_policy() {
    for (arch, slide, version) in [
        (Arch::Arm64, Slide::V2, "+image-sweep-v117"),
        (Arch::Arm64e, Slide::V5, "+image-sweep-v117"),
        (Arch::X86_64, Slide::V2, "+image-sweep-v194"),
    ] {
        let scratch = Scratch::new();
        let path = dyld_builder::build(&Spec::new(arch, slide)).write(&scratch.0, "cache");
        let mut plans = Vec::new();
        for (name, copy, sparse) in [
            ("inplace", false, false),
            ("copy", true, false),
            ("sparse", false, true),
        ] {
            let root = scratch.0.join(name);
            let query = DyldQuery {
                image: Some("libfoo".into()),
                copy,
                sparse,
                ..Default::default()
            };
            let view = dyld_cli::select(&root, &path, &query, 1 << 20).unwrap();
            let id = view["binary_id"].as_str().unwrap();
            plans.push(check_plan(&root, id, version));
        }
        assert_eq!(plans[0], plans[1]);
        assert_eq!(plans[0], plans[2]);
    }
}

// Move both mapping tables past the extended header. The main and each
// companion declare the same CPU pair as the Mach-O images.
fn x1_cache() -> dyld_builder::Built {
    x1_family(Spec::new(Arch::Arm64e, Slide::V5).split())
}

fn x1_family(spec: Spec) -> dyld_builder::Built {
    let mut cache = dyld_builder::build(&spec);
    for (suffix, bytes) in &mut cache.files {
        let count = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) as usize;
        bytes.copy_within(512 + 32 * count..512 + 88 * count, 568 + 56 * count);
        bytes.copy_within(512..512 + 32 * count, 568);
        bytes[568 + 32 * count..568 + 56 * count].fill(0);
        bytes[512..568].fill(0);
        bytes[..16].copy_from_slice(b"dyld_v1arm64ex1\0");
        set32(bytes, 16, 568);
        set32(bytes, 104, 2);
        set32(bytes, 312, (568 + count * 56) as u32);
        set32(bytes, 552, 0x0100_000c);
        set32(bytes, 556, 0x8000_000c);
        if suffix.is_empty() {
            for offset in [0x1000, 0x4000] {
                set32(bytes, offset + 8, 0x8000_000c);
            }
        }
    }
    cache
}

#[test]
fn x1_split_cache_maps_auth_pointers_and_plans_all_view_kinds() {
    let scratch = Scratch::new();
    let path = x1_cache().write(&scratch.0, "cache");
    let files = DyldFiles::open(&path).unwrap();
    assert_eq!(
        files.status,
        DyldCacheStatus::Complete,
        "{:?}",
        files.issues
    );
    assert_eq!(files.architecture, "arm64e.x1");
    assert!(files.is_arm64() && files.is_64());
    assert_eq!(files.header_u32(552), Some(0x0100_000c));
    assert_eq!(files.header_u32(556), Some(0x8000_000c));
    let read = files.pointer_at(dyld_builder::GOT).unwrap();
    assert_eq!(read.provenance, "slide_info_v5");
    assert_eq!(read.target, Some(dyld_builder::READ));
    assert!(matches!(
        read.kind,
        Some(zword::dyld_slide::PointerKind::Auth { .. })
    ));
    for (name, copy, sparse) in [
        ("inplace", false, false),
        ("copy", true, false),
        ("sparse", false, true),
    ] {
        let root = scratch.0.join(name);
        let query = DyldQuery {
            image: Some("libfoo".into()),
            copy,
            sparse,
            ..Default::default()
        };
        let view = dyld_cli::select(&root, &path, &query, 1 << 20).unwrap();
        check_plan(
            &root,
            view["binary_id"].as_str().unwrap(),
            "+image-sweep-v147",
        );
    }
}

#[test]
fn x1_rejects_unverified_headers_embedded_cpus_and_slide_layouts() {
    let scratch = Scratch::new();
    for (i, (offset, bad)) in [
        (16, 576),
        (104, 1),
        (552, 0x0100_0007),
        (556, 0x8000_0002),
        (316, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let mut cache = x1_cache();
        set32(&mut cache.files[0].1, offset, bad);
        let path = cache.write(&scratch.0, &format!("bad{i}"));
        let report = dyld_cache::inspect(&path, 0, 1).unwrap();
        assert_eq!(report.status, DyldCacheStatus::Unsupported);
        assert!(report.header.is_none() && report.images.is_empty());
    }
    let mut cache = x1_cache();
    set32(&mut cache.files[0].1, 0x1008, 0x8000_0002);
    let path = cache.write(&scratch.0, "badcpu");
    let report = dyld_cache::inspect_image(&path, 0).unwrap();
    assert_eq!(report.status, DyldCacheStatus::Failed);
    let files = DyldFiles::open(&path).unwrap();
    assert!(zword::dyld_macho::parse_image(&files, 0).is_err());

    let mut cache = x1_cache();
    let sub = &mut cache.files[1].1;
    let at = 568 + 2 * 56 + 56 + 24;
    let slide = u64::from_le_bytes(sub[at..at + 8].try_into().unwrap()) as usize;
    set32(sub, slide, 6);
    let path = cache.write(&scratch.0, "badslide");
    assert_eq!(
        dyld_cache::inspect(&path.with_extension("01"), 0, 0)
            .unwrap()
            .status,
        DyldCacheStatus::Unsupported
    );
    let files = DyldFiles::open(&path).unwrap();
    assert_eq!(files.status, DyldCacheStatus::Partial);
    assert!(files.pointer_at(dyld_builder::GOT).is_err());
}

#[test]
fn x1_reports_unmodeled_mapping_metadata_with_all_companions() {
    let scratch = Scratch::new();
    let mut cache = x1_cache();
    set32(&mut cache.files[0].1, 516, 1);
    set32(&mut cache.files[1].1, 568 + 2 * 56 + 56 + 40, 0x85);
    let path = cache.write(&scratch.0, "tpro");
    let files = DyldFiles::open(&path).unwrap();
    assert_eq!(files.status, DyldCacheStatus::Partial);
    assert!(files.issues.iter().any(|issue| issue.contains("TPRO")));
    assert!(
        files
            .issues
            .iter()
            .any(|issue| issue.contains("mapping-with-slide flags"))
    );
    assert_eq!(
        files.pointer_at(dyld_builder::GOT).unwrap().target,
        Some(dyld_builder::READ)
    );
}

#[test]
fn x1_selection_distinguishes_unpinned_files_from_missing_files() {
    let scratch = Scratch::new();
    let mut cache = x1_family(Spec::new(Arch::Arm64e, Slide::V5).unused_subcache());
    set32(&mut cache.files[1].1, 568 + 2 * 56 + 56 + 40, 0x85);
    let path = cache.write(&scratch.0, "cache");
    for missing in [false, true] {
        if missing {
            fs::remove_file(path.with_extension("03")).unwrap();
        }
        for copy in [false, true] {
            let root = scratch.0.join(format!("store-{missing}-{copy}"));
            let query = DyldQuery {
                image: Some("libfoo".into()),
                copy,
                ..Default::default()
            };
            let view = dyld_cli::select(&root, &path, &query, 1 << 20).unwrap();
            assert_eq!(view["status"], "partial");
            let warnings = view["warnings"].as_array().unwrap();
            let count = |term: &str| {
                warnings
                    .iter()
                    .filter(|w| w.as_str().unwrap().contains(term))
                    .count()
            };
            assert_eq!(count("mapping-with-slide flags"), 1, "{warnings:?}");
            if missing {
                assert_eq!(count(".03 is not present"), 1, "{warnings:?}");
                assert_eq!(view["omitted_files"], 0);
            } else {
                assert_eq!(count("not pinned"), 1, "{warnings:?}");
                assert_eq!(count("not every referenced subcache was supplied"), 0);
                assert_eq!(view["omitted_files"], 1);
            }
        }
    }
}

#[test]
fn x1_companion_alone_has_no_inventory() {
    let scratch = Scratch::new();
    let path = x1_cache().write(&scratch.0, "cache");
    let companion = path.with_extension("01");
    let files = DyldFiles::open(&companion).unwrap();
    assert_eq!(files.image_count(), 0);
    assert_eq!(files.status, DyldCacheStatus::Partial);
    let page = zword::dyld_query::images(&files, None, 0, 4).unwrap();
    assert_eq!(page["status"], "partial");
    assert!(page["images"].as_array().unwrap().is_empty());
    assert!(
        page["issues"][0]
            .as_str()
            .unwrap()
            .contains("no image inventory")
    );
}

#[test]
fn x1_rechecks_the_slide_format_before_lazy_decoding() {
    let scratch = Scratch::new();
    let mut cache = x1_cache();
    let path = cache.write(&scratch.0, "cache");
    let files = DyldFiles::open(&path).unwrap();
    let sub = &mut cache.files[1].1;
    let at = 568 + 2 * 56 + 56 + 24;
    let slide = u64::from_le_bytes(sub[at..at + 8].try_into().unwrap()) as usize;
    set32(sub, slide, 3);
    fs::write(path.with_extension("01"), sub).unwrap();
    let error = files.pointer_at(dyld_builder::GOT).unwrap_err();
    assert!(
        error
            .to_string()
            .contains("unsupported arm64e.x1 slide info layout")
    );
}
