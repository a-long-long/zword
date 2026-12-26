//! In-place dyld image selection (the default `dyld-cache <cache> select`)
//! against the full-copy mode (`--copy`), on synthetic caches written from
//! Apple's published layouts (see `tests/dyld_builder`).
//!
//! The two modes must publish the same view (`binary_id`) and give the same
//! function inventory and pseudocode; the in-place mode must store no cache
//! file, report the image's address mapping, and refuse to analyse a cache
//! file that changed or moved after selection.

#[path = "common/ask_again.rs"]
mod ask_again;
use ask_again::Answer as _;

#[path = "dyld_builder/mod.rs"]
mod dyld_builder;

use std::{
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, SystemTime},
};

use dyld_builder::*;
use serde_json::Value;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "zword-dyld-inplace-{name}-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Write the cache into `dir/cache`, with file times a minute old so a
/// verification record is not racy (see `snapshot_verify`).
fn write(spec: &Spec, dir: &Path) -> PathBuf {
    let cache = dir.join("cache");
    std::fs::create_dir_all(&cache).unwrap();
    let main = build(spec).write(&cache, "dyld_shared_cache_test");
    for entry in std::fs::read_dir(&cache).unwrap() {
        age(&entry.unwrap().path());
    }
    main
}

fn age(path: &Path) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(SystemTime::now() - Duration::from_secs(60))
        .unwrap();
}

fn run(store: &Path, arguments: &[&str]) -> (bool, Value, String) {
    let output = Command::new(env!("CARGO_BIN_EXE_zword"))
        .args(arguments)
        .arg("--store")
        .arg(store)
        .answer()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stdout).into_owned();
    let value = text
        .lines()
        .last()
        .and_then(|line| serde_json::from_str(line).ok())
        .unwrap_or(Value::Null);
    (
        output.status.success(),
        value,
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn zword(store: &Path, arguments: &[&str]) -> Value {
    let (ok, value, stderr) = run(store, arguments);
    assert!(ok, "{arguments:?}: {stderr}");
    value
}

fn tree_bytes(root: &Path) -> u64 {
    let mut total = 0;
    let mut pending = vec![root.to_owned()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                pending.push(entry.path());
            } else {
                total += entry.metadata().unwrap().len();
            }
        }
    }
    total
}

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

/// The function inventory of a full sweep and the pseudocode of every
/// function in it, with nothing store- or run-specific.
fn inventory_and_pseudocode(store: &Path, id: &str) -> (String, Value, Vec<(String, Value)>) {
    let prepared = zword(store, &["sweep-prepare", id]);
    let sweep = prepared["sweep_id"].as_str().unwrap().to_owned();
    let ran = zword(store, &["sweep-run", id, &sweep, "--all", "--workers", "1"]);
    assert!(ran.to_string().contains("complete"), "{ran}");
    let mut rows = Vec::new();
    loop {
        let offset = rows.len().to_string();
        let page = zword(
            store,
            &[
                "functions",
                id,
                "--sweep-id",
                &sweep,
                "--limit",
                "128",
                "--offset",
                &offset,
            ],
        );
        let found = page["functions"].as_array().cloned().unwrap_or_default();
        let done = found.len() < 128;
        rows.extend(found);
        if done {
            break;
        }
    }
    assert!(!rows.is_empty());
    // Artifact IDs name saved records, not the analysis; compare the rest.
    for row in &mut rows {
        if let Some(fields) = row.as_object_mut() {
            fields.retain(|key, _| !key.ends_with("artifact_id"));
        }
    }
    let mut pseudocode = Vec::new();
    for row in &rows {
        let address = hex(row["address"].as_u64().unwrap());
        let decompiled = zword(store, &["decompile", id, &address, "--budget-ms", "600000"]);
        pseudocode.push((
            address,
            serde_json::json!({
                "status": decompiled["status"],
                "pseudocode": decompiled["pseudocode"],
                "function": decompiled["function"],
            }),
        ));
    }
    assert_eq!(pseudocode.len(), rows.len());
    // The sweep ID names the sweep profile chosen for the view.
    (sweep, Value::Array(rows), pseudocode)
}

#[test]
fn in_place_selection_publishes_the_copy_view_without_storing_the_cache() {
    for (name, spec) in [
        (
            "arm64e-split-symbols",
            Spec::new(Arch::Arm64e, Slide::V5).split().symbols_file(),
        ),
        ("x86_64", Spec::new(Arch::X86_64, Slide::V2)),
    ] {
        let dir = scratch(name);
        let main = write(&spec, &dir);
        let cache = main.to_str().unwrap();
        let cache_bytes = tree_bytes(&dir.join("cache"));
        let in_place_store = dir.join("store-in-place");
        let copy_store = dir.join("store-copy");

        let in_place = zword(
            &in_place_store,
            &["dyld-cache", cache, "select", "--image", "libfoo"],
        );
        let copied = zword(
            &copy_store,
            &["dyld-cache", cache, "select", "--image", "libfoo", "--copy"],
        );
        // One view, whichever way its bytes are held.
        assert_eq!(in_place["binary_id"], copied["binary_id"], "{name}");
        assert_eq!(in_place["cache_binary_id"], copied["cache_binary_id"]);
        assert_eq!(in_place["subcache_ids"], copied["subcache_ids"]);
        assert_eq!(in_place["symbols_id"], copied["symbols_id"]);
        assert_eq!(in_place["residency"], "in_place", "{in_place}");
        assert_eq!(copied["residency"], "store", "{copied}");
        assert_eq!(in_place["descriptor_version"], "ZWDYV002");
        assert_eq!(in_place["status"], copied["status"]);
        assert_eq!(in_place["cache_files"], copied["cache_files"]);
        assert_eq!(in_place["cache_bytes"], copied["cache_bytes"]);
        assert_eq!(copied["imported_bytes"], cache_bytes, "{copied}");
        assert_eq!(in_place["hashed_bytes"], cache_bytes, "{in_place}");
        assert_eq!(in_place["address_mapping"], copied["address_mapping"]);
        // The in-place store holds no cache file: only the descriptor and
        // the source records, far less than the cache itself.
        let cache_id = in_place["cache_binary_id"].as_str().unwrap();
        assert!(zword::store::open_snapshot(&in_place_store, cache_id).is_err());
        let stored = tree_bytes(&in_place_store);
        assert!(
            stored < cache_bytes / 4,
            "{name}: {stored} of {cache_bytes} bytes stored"
        );
        assert!(tree_bytes(&copy_store) >= cache_bytes);
        for source in in_place["sources"].as_array().unwrap() {
            assert_eq!(source["verification"], "full_hash", "{source}");
        }

        // A repeated selection reuses the verification records on Unix;
        // Windows hashes again (its file identity cannot vouch).
        let again = zword(
            &in_place_store,
            &["dyld-cache", cache, "select", "--image", IMAGE1],
        );
        assert_eq!(again["binary_id"], in_place["binary_id"]);
        if cfg!(unix) {
            assert_eq!(again["hashed_bytes"], 0, "{again}");
            for source in again["sources"].as_array().unwrap() {
                assert_eq!(source["verification"], "identity_record", "{source}");
            }
        } else {
            assert_eq!(again["hashed_bytes"], cache_bytes, "{again}");
        }

        // Same inventory and pseudocode for every function, in place and
        // from the copy.
        let id = in_place["binary_id"].as_str().unwrap();
        let (in_place_sweep, in_place_functions, in_place_code) =
            inventory_and_pseudocode(&in_place_store, id);
        let (copy_sweep, copy_functions, copy_code) = inventory_and_pseudocode(&copy_store, id);
        assert_eq!(
            in_place_sweep, copy_sweep,
            "{name}: a different sweep profile"
        );
        assert_eq!(in_place_functions, copy_functions, "{name}");
        assert_eq!(in_place_code, copy_code, "{name}");
        let foo = in_place_code
            .iter()
            .find(|(address, _)| *address == hex(FOO))
            .unwrap_or_else(|| panic!("{name}: _foo not swept"));
        assert!(
            foo.1["pseudocode"]
                .as_str()
                .unwrap_or_default()
                .contains("bar("),
            "{name}: {}",
            foo.1
        );
        // The one-call --image path selects in place too.
        let direct = zword(
            &in_place_store,
            &["decompile", cache, "--image", "libfoo", "_bar"],
        );
        assert_eq!(direct["dyld_image"]["binary_id"], id);
        assert_eq!(direct["dyld_image"]["residency"], "in_place");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn in_place_selection_reports_the_observed_address_mapping() {
    let dir = scratch("mapping");
    let main = write(&Spec::new(Arch::Arm64, Slide::V2), &dir);
    let selected = zword(
        &dir.join("store"),
        &[
            "dyld-cache",
            main.to_str().unwrap(),
            "select",
            "--image",
            "libfoo",
        ],
    );
    let mapping = &selected["address_mapping"];
    assert_eq!(mapping["address_space"], "unslid", "{mapping}");
    assert_eq!(mapping["slide"], "0x0");
    assert_eq!(mapping["image_base"], hex(T1), "{mapping}");
    let segments = mapping["segments"].as_array().unwrap();
    let text = segments
        .iter()
        .find(|segment| segment["name"] == "__TEXT")
        .unwrap_or_else(|| panic!("{mapping}"));
    assert_eq!(text["vm_start"], hex(T1));
    // A single-file cache maps its first region at file offset 0.
    assert_eq!(text["source_index"], 0);
    assert_eq!(text["file_offset"], hex(T1 - B));
    // Every file-backed segment's bytes at its reported file offset are the
    // bytes of the cache file there.
    let bytes = std::fs::read(&main).unwrap();
    for segment in segments {
        if segment["backing"] != "file" {
            continue;
        }
        let start = u64::from_str_radix(
            segment["file_offset"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap();
        let size = segment["file_size"].as_u64().unwrap();
        assert!(start + size <= bytes.len() as u64, "{segment}");
        let vm_start = u64::from_str_radix(
            segment["vm_start"]
                .as_str()
                .unwrap()
                .trim_start_matches("0x"),
            16,
        )
        .unwrap();
        // Builder layout: VM address B is file offset 0.
        assert_eq!(vm_start - B, start, "{segment}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_changed_or_moved_cache_file_is_reported_not_analysed() {
    let dir = scratch("stale");
    let spec = Spec::new(Arch::Arm64e, Slide::V5).split();
    let main = write(&spec, &dir);
    let store = dir.join("store");
    let selected = zword(
        &store,
        &[
            "dyld-cache",
            main.to_str().unwrap(),
            "select",
            "--image",
            "libfoo",
        ],
    );
    let id = selected["binary_id"].as_str().unwrap().to_owned();
    let decompile = |name: &str| run(&store, &["decompile", &id, name]);
    let (ok, first, stderr) = decompile("_foo");
    assert!(ok, "{stderr}");
    let pseudocode = first["pseudocode"].clone();

    // Change one byte of the companion inside the image's code, keeping its
    // size and restoring its modification time.
    let companion_spelling = main.with_file_name("dyld_shared_cache_test.01");
    let companion = companion_spelling.canonicalize().unwrap();
    let companion_digest = selected["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| source["path"].as_str() == companion.to_str())
        .and_then(|source| source["sha256"].as_str())
        .unwrap_or_else(|| panic!("companion not in selected sources: {}", selected["sources"]))
        .to_owned();
    let original = std::fs::read(&companion).unwrap();
    let modified_time = std::fs::metadata(&companion).unwrap().modified().unwrap();
    let mut changed = original.clone();
    let middle = changed.len() / 2;
    changed[middle] ^= 0x01;
    std::fs::write(&companion, &changed).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&companion)
        .unwrap()
        .set_modified(modified_time)
        .unwrap();
    // A result already saved for this binary_id was computed from verified
    // bytes and stays readable; anything that opens the image fails. _bar
    // has not been decompiled yet.
    let (ok, value, stderr) = decompile("_bar");
    let message = format!("{value} {stderr}");
    assert!(
        !ok || value["status"] != "complete",
        "a changed file was analysed: {message}"
    );
    assert!(
        message.contains("changed since it was selected"),
        "{message}"
    );
    assert!(message.contains(&companion_digest), "{message}");
    assert!(
        !message.contains(&companion.display().to_string()),
        "{message}"
    );
    assert!(
        !message.contains(&companion_spelling.display().to_string()),
        "{message}"
    );

    // A moved file is named as missing.
    std::fs::write(&companion, &original).unwrap();
    std::fs::rename(&companion, companion.with_extension("moved")).unwrap();
    let (ok, value, stderr) = decompile("_bar");
    let message = format!("{value} {stderr}");
    assert!(!ok || value["status"] != "complete", "{message}");
    assert!(message.contains("is missing"), "{message}");
    assert!(message.contains(&companion_digest), "{message}");
    assert!(
        !message.contains(&companion.display().to_string()),
        "{message}"
    );
    assert!(
        !message.contains(&companion_spelling.display().to_string()),
        "{message}"
    );

    // The original bytes back in place: the same view analyses again.
    std::fs::rename(companion.with_extension("moved"), &companion).unwrap();
    age(&companion);
    let (ok, bar, stderr) = decompile("_bar");
    assert!(ok && bar["status"] == "complete", "{bar} {stderr}");
    let (ok, restored, stderr) = decompile("_foo");
    assert!(ok, "{stderr}");
    assert_eq!(restored["pseudocode"], pseudocode);

    // A selection after a change pins the new bytes as another view.
    std::fs::write(&companion, &changed).unwrap();
    age(&companion);
    let reselected = zword(
        &store,
        &[
            "dyld-cache",
            main.to_str().unwrap(),
            "select",
            "--image",
            "libfoo",
        ],
    );
    assert_ne!(reselected["binary_id"], id.as_str());
    let _ = std::fs::remove_dir_all(&dir);
}

fn replace_preserving_size_and_mtime(path: &Path, bytes: &[u8]) {
    let metadata = std::fs::metadata(path).unwrap();
    assert_eq!(metadata.len(), bytes.len() as u64);
    std::fs::rename(path, path.with_extension("previous")).unwrap();
    std::fs::write(path, bytes).unwrap();
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(metadata.modified().unwrap())
        .unwrap();
}

#[test]
fn a_replaced_descriptor_resolves_its_own_image_even_when_sources_are_unchanged() {
    use zword::{dyld_view, native_view::ImageSource};

    let dir = scratch("descriptor");
    let main = write(&Spec::new(Arch::Arm64e, Slide::V5), &dir);
    let store = dir.join("store");
    let descriptor = dir.join("descriptor");
    let bytes = |selector| {
        let selected = dyld_view::open_cache_image(&store, &main, selector, u64::MAX).unwrap();
        std::fs::read(selected.snapshot).unwrap()
    };
    let index = || {
        let ImageSource::Dyld { image_index, .. } =
            ImageSource::resolve_in_store(&store, &descriptor).unwrap()
        else {
            panic!("expected dyld view");
        };
        image_index
    };
    std::fs::write(&descriptor, bytes("0")).unwrap();
    age(&descriptor);
    assert_eq!(index(), 0);
    replace_preserving_size_and_mtime(&descriptor, &bytes("1"));
    assert_eq!(index(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn full_verification_rehashes_every_source_on_repeated_resolution() {
    use std::sync::atomic::Ordering;
    use zword::{dyld_inplace, native_view::ImageSource, snapshot_verify::FULL_HASHES};

    // Isolate the process-wide verification mode and hash counter.
    if !std::env::var_os("ZWORD_FULL_VERIFY").is_some_and(|value| value == "1") {
        let status = Command::new(std::env::current_exe().unwrap())
            .env("ZWORD_FULL_VERIFY", "1")
            .args([
                "--exact",
                "full_verification_rehashes_every_source_on_repeated_resolution",
            ])
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }
    let dir = scratch("full-verify");
    let main = write(
        &Spec::new(Arch::Arm64e, Slide::V5).split().symbols_file(),
        &dir,
    );
    let store = dir.join("store");
    let view = dyld_inplace::open_cache_image(&store, &main, "libfoo", u64::MAX).unwrap();
    for _ in 0..2 {
        let before = FULL_HASHES.load(Ordering::Relaxed);
        ImageSource::resolve_in_store(&store, &view.snapshot)
            .unwrap()
            .open()
            .unwrap();
        assert!(FULL_HASHES.load(Ordering::Relaxed) - before >= view.cache_files as u64);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Run the library calls in one process so both the verified source paths and
/// the decoded symbols from the previous selection are still cached.
#[test]
fn reselecting_replaced_files_at_the_same_paths_uses_the_new_symbols() {
    use zword::{discovery, dyld_inplace, native_view::ImageSource};

    let spec = Spec::new(Arch::Arm64e, Slide::V5);
    for (name, spec, suffix, address, before, after) in [
        ("main", spec.clone(), "", BAR, "_bar", "_baz"),
        ("linkedit", spec.clone().split(), ".02", FOO, "_foo", "_new"),
        (
            "symbols",
            spec.split().symbols_file(),
            ".symbols",
            BAR,
            "_bar",
            "_baz",
        ),
    ] {
        let dir = scratch(name);
        let main = write(&spec, &dir);
        let store = dir.join("store");
        let select = || dyld_inplace::open_cache_image(&store, &main, "libfoo", u64::MAX).unwrap();
        let resolve = |path: &Path| ImageSource::resolve_in_store(&store, path);
        let symbol = |path: &Path| {
            let image = resolve(path).unwrap().open().unwrap();
            discovery::discover(&image, Default::default())
                .candidates
                .into_iter()
                .find(|candidate| candidate.address == address)
                .unwrap()
                .name
                .unwrap()
        };
        let first = select();
        assert_eq!(symbol(&first.snapshot), before, "{name}");

        // Replace just one source. Keep its size, UUID and modification time.
        let source = main.with_file_name(format!("dyld_shared_cache_test{suffix}"));
        let mut bytes = std::fs::read(&source).unwrap();
        let mut changed = 0;
        for i in 0..bytes.len() - before.len() {
            if bytes[i + before.len()] == 0 && bytes[i..].starts_with(before.as_bytes()) {
                bytes[i..i + before.len()].copy_from_slice(after.as_bytes());
                changed += 1;
            }
        }
        assert!(changed > 0);
        replace_preserving_size_and_mtime(&source, &bytes);

        let second = select();
        assert_ne!(first.binary_id, second.binary_id);
        assert_eq!(second.image_index, first.image_index);
        assert_eq!(symbol(&second.snapshot), after, "{name}");
        let error = resolve(&first.snapshot).err().expect("stale path reused");
        assert!(
            error.to_string().contains("changed since it was selected"),
            "{error:#}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn copy_and_sparse_are_exclusive() {
    let dir = scratch("modes");
    let main = write(&Spec::new(Arch::Arm64, Slide::V2), &dir);
    let (ok, _, stderr) = run(
        &dir.join("store"),
        &[
            "dyld-cache",
            main.to_str().unwrap(),
            "select",
            "--image",
            "libfoo",
            "--copy",
            "--sparse",
        ],
    );
    assert!(!ok);
    assert!(
        stderr.contains("copy") && stderr.contains("sparse"),
        "{stderr}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
