//! Advisory, durable warm lookup for opt-in sparse dyld selections.
//!
//! A record is usable only while every original family member retains its
//! canonical path, device, inode, size, mtime, ctime, and bounded sample hash.
//! The descriptor and its manifests/packs are independently verified from the
//! snapshot store on every hit. On Windows there is no ctime/inode guarantee
//! here, so the lookup always misses. A privileged actor able to forge ctime
//! and rewrite unsampled bytes (or to edit the store) is outside this shortcut's
//! threat model; a full-source hash is required to defend against that actor.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    dyld_reader::{self, DyldFiles, ImportRoot},
    dyld_sparse::{self, SourceStamp},
    dyld_view::{DyldView, OpenedSparseCacheImage, SparseSourceRef},
    store,
};
#[cfg(unix)]
use crate::{dyld_view, native_view};

// Bump when the sparse range planner changes: an old warm descriptor must not
// mask ranges that a newer planner would capture for the same source image.
const VERSION: u32 = 2;
const MAX_RECORD_BYTES: u64 = 1024 * 1024;
const SAMPLE_BYTES: usize = 4096;
const MAX_FAMILY_FILES: usize = 128;
static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stamp {
    size: u64,
    dev: u64,
    ino: u64,
    mtime_seconds: i64,
    mtime_nanoseconds: i64,
    ctime_seconds: i64,
    ctime_nanoseconds: i64,
}

#[cfg(unix)]
fn stamp(file: &File) -> Result<Stamp> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    ensure!(meta.is_file(), "warm source is not a regular file");
    Ok(Stamp {
        size: meta.len(),
        dev: meta.dev(),
        ino: meta.ino(),
        mtime_seconds: meta.mtime(),
        mtime_nanoseconds: meta.mtime_nsec(),
        ctime_seconds: meta.ctime(),
        ctime_nanoseconds: meta.ctime_nsec(),
    })
}

#[cfg(not(unix))]
fn stamp(_file: &File) -> Result<Stamp> {
    anyhow::bail!("durable dyld warm lookup is unavailable on this platform")
}

/// Hash fixed windows across the file. The size and absolute offsets are
/// included so equal byte windows at different positions cannot be confused.
fn sample_hash(file: &File, size: u64) -> Result<String> {
    let window = (SAMPLE_BYTES as u64).min(size);
    let last = size.saturating_sub(window);
    let mut offsets = [0, last / 4, last / 2, last * 3 / 4, last];
    offsets.sort_unstable();
    let mut digest = Sha256::new();
    digest.update(size.to_le_bytes());
    let mut previous = None;
    for offset in offsets {
        if previous == Some(offset) {
            continue;
        }
        previous = Some(offset);
        digest.update(offset.to_le_bytes());
        let mut bytes = vec![0; window as usize];
        dyld_reader::read_exact_at(file, offset, &mut bytes)?;
        digest.update(bytes);
    }
    Ok(format!("{:x}", digest.finalize()))
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Source {
    source_index: u32,
    /// Original source pathname, to detect a symlink or pathname swap.
    path: PathBuf,
    canonical: PathBuf,
    stamp: Stamp,
    sample_sha256: String,
    selected: Option<SparseSourceRef>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Summary {
    image_index: u64,
    install_name: Option<String>,
    cache_binary_id: String,
    subcache_ids: Vec<String>,
    symbols_id: Option<String>,
    captured_bytes: u64,
    source_logical_bytes: u64,
    family_bytes: u64,
    warnings: Vec<String>,
}

impl Summary {
    fn from_opened(opened: &OpenedSparseCacheImage) -> Self {
        Self {
            image_index: opened.image_index,
            install_name: opened.install_name.clone(),
            cache_binary_id: opened.cache_binary_id.clone(),
            subcache_ids: opened.subcache_ids.clone(),
            symbols_id: opened.symbols_id.clone(),
            captured_bytes: opened.captured_bytes,
            source_logical_bytes: opened.source_logical_bytes,
            family_bytes: opened.family_bytes,
            warnings: opened.warnings.clone(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u32,
    canonical_main: PathBuf,
    selector: String,
    descriptor_id: String,
    summary: Summary,
    sources: Vec<Source>,
}

fn record_name(canonical_main: &Path, selector: &str) -> Result<String> {
    let encoded = serde_json::to_vec(&(VERSION, canonical_main, selector))?;
    Ok(format!("{:x}.json", Sha256::digest(encoded)))
}

fn record_path(
    root: &Path,
    canonical_main: &Path,
    selector: &str,
    create: bool,
) -> Result<PathBuf> {
    let directory = store::store_directory(root, &["dyld-warm-v2"], create)?;
    Ok(directory.join(record_name(canonical_main, selector)?))
}

/// Save an advisory record only after the V3 descriptor and packs have been
/// durably published and reopened by the caller. Failure to save is harmless.
pub(crate) fn remember(
    root: &Path,
    canonical_main: &Path,
    selector: &str,
    opened: &OpenedSparseCacheImage,
    files: &DyldFiles,
    view: &DyldView,
    initial_stamps: &BTreeMap<u32, SourceStamp>,
    import_root: Option<ImportRoot<'_>>,
) -> Result<()> {
    ensure!(
        opened.descriptor_version == "ZWDYV003",
        "warm record requires V3"
    );
    ensure!(
        canonical_main.is_absolute() && files.main_path() == canonical_main,
        "warm main path differs"
    );
    ensure!(
        opened.binary_id.len() == 64 && view.image_index == opened.image_index,
        "warm descriptor differs"
    );
    let selected: BTreeMap<_, _> = view
        .sparse_sources
        .iter()
        .map(|reference| (reference.source_index, reference.clone()))
        .collect();
    ensure!(
        selected.len() == view.sparse_sources.len(),
        "duplicate warm source index"
    );
    let infos = &files.files;
    ensure!(
        !infos.is_empty() && infos.len() <= MAX_FAMILY_FILES,
        "invalid warm family size"
    );
    let mut sources = Vec::with_capacity(infos.len());
    for info in infos {
        let path = info.path.clone();
        let (canonical, current) = match import_root {
            Some(policy) => policy.open(&path)?,
            None => {
                let canonical = path.canonicalize()?;
                let current = File::open(&canonical)?;
                (canonical, current)
            }
        };
        let file = files.clone_source_file(info.source_index)?;
        ensure!(
            initial_stamps.get(&info.source_index) == Some(&dyld_sparse::source_stamp(&file)?),
            "warm source changed since V3 admission"
        );
        let before = stamp(&file)?;
        ensure!(before.size == info.size, "warm source changed size");
        let sample_sha256 = sample_hash(&file, before.size)?;
        ensure!(stamp(&file)? == before, "warm source changed while sampled");
        ensure!(
            initial_stamps.get(&info.source_index) == Some(&dyld_sparse::source_stamp(&file)?),
            "warm source changed since V3 admission"
        );
        ensure!(stamp(&current)? == before, "warm source pathname changed");
        sources.push(Source {
            source_index: info.source_index,
            path,
            canonical,
            stamp: before,
            sample_sha256,
            selected: selected.get(&info.source_index).cloned(),
        });
    }
    ensure!(
        sources[0].source_index == 0,
        "warm record has no main source"
    );
    ensure!(
        sources
            .iter()
            .filter(|source| source.selected.is_some())
            .count()
            == selected.len(),
        "warm selected sources are incomplete"
    );
    let record = Record {
        version: VERSION,
        canonical_main: canonical_main.to_owned(),
        selector: selector.to_owned(),
        descriptor_id: opened.binary_id.clone(),
        summary: Summary::from_opened(opened),
        sources,
    };
    let encoded = serde_json::to_vec(&record)?;
    ensure!(
        encoded.len() as u64 <= MAX_RECORD_BYTES,
        "warm record exceeds size limit"
    );
    let path = record_path(root, canonical_main, selector, true)?;
    let directory = path.parent().context("warm record has no directory")?;
    let temp = directory.join(format!(
        ".warm-{}-{}",
        std::process::id(),
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)?;
    let published = (|| -> Result<()> {
        use std::io::Write;
        output.write_all(&encoded)?;
        output.sync_all()?;
        drop(output);
        fs::rename(&temp, &path)?;
        store::sync_directory(directory)?;
        Ok(())
    })();
    if published.is_err() {
        let _ = fs::remove_file(temp);
    }
    published
}

/// Return a verified warm V3 selection, or a miss when any identity, policy,
/// or stored-artifact check fails. Normal selection handles misses.
pub(crate) fn probe(
    root: &Path,
    files: &DyldFiles,
    selector: &str,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
    import_root: Option<ImportRoot<'_>>,
) -> Result<Option<OpenedSparseCacheImage>> {
    #[cfg(not(unix))]
    {
        let _ = (
            root,
            files,
            selector,
            max_input_bytes,
            max_cache_bytes,
            import_root,
        );
        return Ok(None);
    }
    #[cfg(unix)]
    {
        Ok(probe_checked(
            root,
            files,
            selector,
            max_input_bytes,
            max_cache_bytes,
            import_root,
        )
        .ok())
    }
}

#[cfg(unix)]
fn probe_checked(
    root: &Path,
    files: &DyldFiles,
    selector: &str,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
    import_root: Option<ImportRoot<'_>>,
) -> Result<OpenedSparseCacheImage> {
    let canonical_main = files.main_path();
    ensure!(
        canonical_main.is_absolute(),
        "warm main path must be absolute"
    );
    let path = record_path(root, canonical_main, selector, false)?;
    let metadata = fs::symlink_metadata(&path)?;
    ensure!(
        metadata.is_file() && metadata.len() <= MAX_RECORD_BYTES,
        "invalid warm record file"
    );
    let file = File::open(&path)?;
    ensure!(file.metadata()?.is_file(), "invalid warm record file");
    let mut encoded = Vec::new();
    file.take(MAX_RECORD_BYTES + 1).read_to_end(&mut encoded)?;
    ensure!(
        encoded.len() as u64 <= MAX_RECORD_BYTES,
        "warm record exceeds size limit"
    );
    let record: Record = serde_json::from_slice(&encoded)?;
    ensure!(
        record.version == VERSION
            && record.canonical_main == canonical_main
            && record.selector == selector,
        "warm record key differs"
    );
    store::validate_binary_id(&record.descriptor_id)?;
    ensure!(
        !record.sources.is_empty()
            && record.sources.len() <= MAX_FAMILY_FILES
            && record.sources[0].source_index == 0,
        "invalid warm family"
    );
    ensure!(
        record.sources[0].canonical == canonical_main,
        "warm main source differs"
    );
    // Selection already opened the complete family using its admission policy.
    ensure!(
        files.files.len() == record.sources.len(),
        "warm family inventory changed"
    );
    let family = files.selection_footprint()?;
    let current_image = files.select_image(selector)?;
    let mut opened = Vec::with_capacity(family.files);
    let mut sizes = BTreeMap::new();
    for (source, current) in record.sources.iter().zip(&files.files) {
        ensure!(
            source.source_index == current.source_index && source.path == current.path,
            "warm family source differs"
        );
        let current_name = match import_root {
            Some(ImportRoot::Anchor { .. }) => current.path.clone(),
            _ => current.path.canonicalize()?,
        };
        ensure!(
            current_name == source.canonical,
            "warm source pathname changed"
        );
        let file = files.clone_source_file(source.source_index)?;
        ensure!(
            stamp(&file)? == source.stamp,
            "warm source identity changed"
        );
        ensure!(
            sample_hash(&file, source.stamp.size)? == source.sample_sha256,
            "warm source sample changed"
        );
        ensure!(
            stamp(&file)? == source.stamp,
            "warm source changed while sampled"
        );
        sizes.insert(source.source_index, source.stamp.size);
        opened.push(file);
    }
    let descriptor = store::open_snapshot(root, &record.descriptor_id)?;
    let view = dyld_view::read(&descriptor)?.context("warm descriptor is not a dyld view")?;
    ensure!(
        view.image_index == current_image.index && !view.sparse_sources.is_empty(),
        "warm descriptor names another image"
    );
    let resolved = native_view::ImageSource::resolve_in_store(root, &descriptor)?;
    let native_view::ImageSource::DyldSparse { sources, .. } = &resolved else {
        anyhow::bail!("warm descriptor did not resolve to sparse sources")
    };
    let sparse = DyldFiles::open_sparse(sources.clone())?;
    let packed_image = sparse.select_image(selector)?;
    ensure!(
        packed_image.index == view.image_index && packed_image.path == current_image.path,
        "warm packed image differs from current cache selection"
    );
    let mut captured_bytes = 0_u64;
    let mut source_logical_bytes = 0_u64;
    for (source, reference) in sources.iter().zip(&view.sparse_sources) {
        let manifest = source.manifest();
        ensure!(
            manifest.source_index == reference.source_index
                && manifest.source_sha256 == reference.source_sha256
                && sizes.get(&reference.source_index) == Some(&manifest.source_size),
            "warm manifest provenance differs"
        );
        ensure!(
            manifest.source_size <= max_input_bytes,
            "warm selected source exceeds current limit"
        );
        source_logical_bytes = source_logical_bytes
            .checked_add(manifest.source_size)
            .context("warm selected size overflow")?;
        for range in &manifest.ranges {
            captured_bytes = captured_bytes
                .checked_add(range.length)
                .context("warm capture size overflow")?;
        }
    }
    if let Some(limit) = max_cache_bytes {
        ensure!(
            captured_bytes <= limit,
            "warm capture exceeds current limit"
        );
    }
    for source in &record.sources {
        ensure!(
            source.selected
                == view
                    .sparse_sources
                    .iter()
                    .find(|reference| reference.source_index == source.source_index)
                    .cloned(),
            "warm selected source list differs"
        );
    }
    resolved.open()?;
    let omitted_files = family.files - sources.len();
    let warnings = dyld_view::current_sparse_coverage_warnings(
        files,
        current_image.index,
        omitted_files,
        sources,
        max_input_bytes,
        max_cache_bytes,
    )?;
    // Coverage replay reads original family members, including members not
    // selected into the sparse view. Recheck every admitted handle afterward.
    for (source, file) in record.sources.iter().zip(&opened) {
        ensure!(
            stamp(file)? == source.stamp
                && sample_hash(file, source.stamp.size)? == source.sample_sha256,
            "warm source changed during verification"
        );
        let still_current = match import_root {
            Some(policy @ ImportRoot::Anchor { .. }) => {
                let (name, current) = policy.open(&source.path)?;
                name == source.canonical && stamp(&current)? == source.stamp
            }
            _ => source.path.canonicalize()? == source.canonical,
        };
        ensure!(
            still_current,
            "warm source pathname changed during verification"
        );
    }
    Ok(OpenedSparseCacheImage {
        binary_id: record.descriptor_id,
        descriptor_version: "ZWDYV003",
        image_index: view.image_index,
        install_name: packed_image.path,
        cache_binary_id: view.parent_binary_id,
        subcache_ids: view.subcache_ids,
        symbols_id: view.symbols_id,
        copied_bytes: 0,
        packs_staged: 0,
        captured_bytes,
        source_files: sources.len(),
        source_logical_bytes,
        family_files: family.files,
        family_bytes: family.bytes,
        omitted_files,
        warnings,
    })
}

#[cfg(all(test, unix))]
#[path = "../tests/dyld_builder/mod.rs"]
mod test_builder;

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{Seek, SeekFrom, Write};
    use test_builder::{Arch, Slide, Spec, build};

    fn probe(
        root: &Path,
        cache: &Path,
        selector: &str,
        max_input_bytes: u64,
        max_cache_bytes: Option<u64>,
        import_root: Option<ImportRoot<'_>>,
    ) -> Result<Option<OpenedSparseCacheImage>> {
        let Ok(files) = dyld_view::open_cache_family(cache, import_root) else {
            return Ok(None);
        };
        super::probe(
            root,
            &files,
            selector,
            max_input_bytes,
            max_cache_bytes,
            import_root,
        )
    }

    fn fixture() -> Result<(
        PathBuf,
        PathBuf,
        PathBuf,
        String,
        OpenedSparseCacheImage,
        DyldFiles,
        DyldView,
    )> {
        let scratch = std::env::temp_dir().join(format!(
            "zword-dyld-warm-{}-{:?}-{}",
            std::process::id(),
            std::thread::current().id(),
            NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&scratch)?;
        let imports = scratch.join("imports");
        fs::create_dir_all(&imports)?;
        let main = build(&Spec::new(Arch::Arm64e, Slide::V5).unused_subcache())
            .write(&imports, "dyld_shared_cache_test")
            .canonicalize()?;
        // The tail is outside the planned ranges and leaves wide gaps between
        // sample windows for the same-size unsampled-edit regression.
        OpenOptions::new()
            .append(true)
            .open(&main)?
            .write_all(&vec![0; 1024 * 1024])?;
        let root = scratch.join("store");
        let selector = "1".to_owned();
        let opened = dyld_view::open_cache_image_sparse_with_limit(
            &root,
            &main,
            &selector,
            u64::MAX,
            None,
            None,
        )?;
        let descriptor = store::open_snapshot(&root, &opened.binary_id)?;
        let view = dyld_view::read(&descriptor)?.context("missing V3 view")?;
        let files = DyldFiles::open(&main)?;
        let initial_stamps = files
            .files()
            .into_iter()
            .map(|info| {
                Ok((
                    info.source_index,
                    dyld_sparse::source_stamp(&files.clone_source_file(info.source_index)?)?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        remember(
            &root,
            &main,
            &selector,
            &opened,
            &files,
            &view,
            &initial_stamps,
            None,
        )?;
        Ok((scratch, root, main, selector, opened, files, view))
    }

    #[test]
    fn warm_hit_rechecks_limits_and_import_root() -> Result<()> {
        let (scratch, root, main, selector, opened, files, _view) = fixture()?;
        let imports = main.parent().context("main has no parent")?;
        let hit = probe(
            &root,
            &main,
            &selector,
            u64::MAX,
            None,
            Some(ImportRoot::Path(imports)),
        )?
        .context("expected admitted warm hit")?;
        assert_eq!(hit.binary_id, opened.binary_id);
        assert_eq!(hit.copied_bytes, 0);
        assert_eq!(hit.packs_staged, 0);
        assert_eq!(hit.warnings, opened.warnings);
        let main_size = files.files()[0].size;
        assert!(probe(&root, &main, &selector, main_size - 1, None, None)?.is_none());
        assert!(
            probe(
                &root,
                &main,
                &selector,
                u64::MAX,
                Some(opened.captured_bytes - 1),
                None
            )?
            .is_none()
        );
        let outside = scratch.join("other-imports");
        fs::create_dir_all(&outside)?;
        assert!(
            probe(
                &root,
                &main,
                &selector,
                u64::MAX,
                None,
                Some(ImportRoot::Path(&outside)),
            )?
            .is_none()
        );
        fs::remove_dir_all(scratch)?;
        Ok(())
    }

    fn alter_record(
        root: &Path,
        main: &Path,
        selector: &str,
        alter: impl FnOnce(&mut Record),
    ) -> Result<()> {
        let path = record_path(root, main, selector, false)?;
        let mut record: Record = serde_json::from_slice(&fs::read(&path)?)?;
        alter(&mut record);
        fs::write(path, serde_json::to_vec(&record)?)?;
        Ok(())
    }

    #[test]
    fn forged_image_and_install_name_cannot_rebind_selector() -> Result<()> {
        let (scratch, root, main, selector, _opened, _files, _view) = fixture()?;
        let other =
            dyld_view::open_cache_image_sparse_with_limit(&root, &main, "0", u64::MAX, None, None)?;
        alter_record(&root, &main, &selector, |record| {
            record.descriptor_id = other.binary_id.clone();
            record.summary.image_index = other.image_index;
            record.summary.install_name = other.install_name.clone();
            record.summary.cache_binary_id = other.cache_binary_id.clone();
            record.summary.subcache_ids = other.subcache_ids.clone();
            record.summary.symbols_id = other.symbols_id.clone();
        })?;
        assert!(probe(&root, &main, &selector, u64::MAX, None, None)?.is_none());
        fs::remove_dir_all(scratch)?;
        Ok(())
    }

    #[test]
    fn forged_capture_size_cannot_bypass_current_limit() -> Result<()> {
        let (scratch, root, main, selector, opened, _files, _view) = fixture()?;
        assert!(opened.captured_bytes > 0);
        alter_record(&root, &main, &selector, |record| {
            record.summary.captured_bytes = 0;
            record.summary.install_name = Some("/forged/install/name".to_owned());
            record.summary.warnings.clear();
        })?;
        assert!(
            probe(
                &root,
                &main,
                &selector,
                u64::MAX,
                Some(opened.captured_bytes - 1),
                None
            )?
            .is_none()
        );
        let hit = probe(&root, &main, &selector, u64::MAX, None, None)?
            .context("forged advisory summary should not prevent verified hit")?;
        assert_eq!(hit.captured_bytes, opened.captured_bytes);
        assert_eq!(hit.install_name, opened.install_name);
        assert!(!hit.warnings.is_empty());
        fs::remove_dir_all(scratch)?;
        Ok(())
    }

    #[test]
    fn forged_family_inventory_cannot_hide_unselected_companion() -> Result<()> {
        let (scratch, root, main, selector, opened, _files, _view) = fixture()?;
        assert!(opened.omitted_files > 0);
        alter_record(&root, &main, &selector, |record| {
            let omitted = record
                .sources
                .iter()
                .position(|source| source.selected.is_none())
                .unwrap();
            let source = record.sources.remove(omitted);
            record.summary.family_bytes -= source.stamp.size;
            record.summary.warnings.clear();
        })?;
        assert!(probe(&root, &main, &selector, u64::MAX, None, None)?.is_none());
        fs::remove_dir_all(scratch)?;
        Ok(())
    }

    #[test]
    fn warm_hit_rejects_same_size_unsampled_edit_with_restored_mtime() -> Result<()> {
        let (scratch, root, main, selector, opened, _files, _view) = fixture()?;
        assert!(probe(&root, &main, &selector, u64::MAX, None, None)?.is_some());
        let mut file = OpenOptions::new().read(true).write(true).open(&main)?;
        let original_mtime = file.metadata()?.modified()?;
        let size = file.metadata()?.len();
        let last = size - SAMPLE_BYTES as u64;
        let edit_at = last * 5 / 8;
        file.seek(SeekFrom::Start(edit_at))?;
        file.write_all(&[0xa5])?;
        file.sync_all()?;
        file.set_times(std::fs::FileTimes::new().set_modified(original_mtime))?;
        assert_eq!(file.metadata()?.len(), size);
        let recorded = fs::read(record_path(&root, &main, &selector, false)?)?;
        let record: Record = serde_json::from_slice(&recorded)?;
        assert_eq!(sample_hash(&file, size)?, record.sources[0].sample_sha256);
        assert_ne!(stamp(&file)?, record.sources[0].stamp);
        assert!(probe(&root, &main, &selector, u64::MAX, None, None)?.is_none());
        assert!(!opened.binary_id.is_empty());
        fs::remove_dir_all(scratch)?;
        Ok(())
    }

    #[test]
    fn warm_hit_rejects_companion_path_swap() -> Result<()> {
        use std::os::unix::fs::symlink;

        let (scratch, root, main, selector, _opened, files, _view) = fixture()?;
        let companion = files
            .files()
            .into_iter()
            .find(|info| info.source_index == 1)
            .context("fixture has no companion")?;
        let companion = PathBuf::from(companion.path);
        let moved = scratch.join("moved-companion");
        fs::rename(&companion, &moved)?;
        symlink(&moved, &companion)?;
        assert!(probe(&root, &main, &selector, u64::MAX, None, None)?.is_none());
        fs::remove_dir_all(scratch)?;
        Ok(())
    }
}
