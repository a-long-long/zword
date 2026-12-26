//! In-place selection of one dyld shared cache image.
//!
//! The default `select` of a cache given by path publishes the same
//! `ZWDYV002` descriptor that a full-copy selection publishes — the same
//! bytes, so the same `binary_id` — but leaves the backing cache files where
//! they are. Each file the view pins (main cache, the subcaches that back the
//! image, the `.symbols` file) is identified by the SHA-256 of its whole
//! content, stream-hashed from the admitted handle; nothing is copied. A
//! small record per digest under `<store>/dyld-inplace/` names the original
//! file and its verification record.
//!
//! When analysis opens the view and the store holds no object for a member
//! digest, [`resolve_member`] serves the original file after re-verifying it:
//!
//! * the file must be a regular file (no link or reparse point) of the
//!   recorded size;
//! * on Unix, a [`crate::snapshot_verify`] record (identity: device, inode,
//!   mtime, ctime; a keyed sample of 32 pages; git's racy-clean rule) may
//!   vouch for the digest without a full hash. On Windows, whose available
//!   file identity does not detect every in-place edit, every first open in
//!   a process re-hashes the whole file (as `onecall::import_path` does);
//! * otherwise the file is hashed in full, and a different digest is a
//!   failure that names the file and both digests. A stale or replaced cache
//!   file is never analysed under the old `binary_id`.
//!
//! Within one process a verified view is reused while each file keeps its
//! identity and timestamps (see `dyld_view::resolved`). A selection with
//! `copy` stores the files; the store's objects then take precedence and the
//! view no longer depends on the originals.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    dyld_cache::DyldCacheBacking,
    dyld_reader::{DyldFiles, FileRole},
    dyld_view, native_view, snapshot_verify, store,
};

const DIRECTORY: &str = "dyld-inplace";
const SCHEMA_VERSION: u32 = 1;
const MAX_RECORD_BYTES: u64 = 16 * 1024;
/// Whether a verification record may stand in for a full hash of a file the
/// store does not own. Windows exposes no change time or file ID through
/// std, so a timestamp-restoring in-place edit is invisible there.
const TRUST_IDENTITY_RECORDS: bool = cfg!(not(windows));

/// The record of one in-place source, by content digest.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceRecord {
    schema_version: u32,
    sha256: String,
    size: u64,
    path: String,
}

/// How this call established a source's digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Verification {
    /// The whole file was hashed by this call.
    FullHash,
    /// A verification record from an earlier full hash still vouches for
    /// the file: size, file identity and a keyed page sample match. Pages
    /// outside the sample were not re-read since that hash.
    IdentityRecord,
}

#[derive(Debug, Clone, Serialize)]
pub struct InPlaceSource {
    pub source_index: u32,
    pub role: &'static str,
    pub path: String,
    pub size: u64,
    pub sha256: String,
    pub verification: Verification,
}

/// The result of an in-place selection.
#[derive(Debug, Serialize)]
pub struct OpenedInPlaceImage {
    pub binary_id: String,
    /// The stored descriptor.
    #[serde(skip)]
    pub snapshot: PathBuf,
    pub descriptor_version: &'static str,
    /// `in_place`: the view reads the original cache files.
    pub residency: &'static str,
    pub image_index: u64,
    pub install_name: Option<String>,
    pub cache_binary_id: String,
    pub subcache_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbols_id: Option<String>,
    /// Source files the view pins, read in place.
    pub sources: Vec<InPlaceSource>,
    pub cache_files: usize,
    pub cache_bytes: u64,
    /// Bytes this call hashed (zero when every record still vouched).
    pub hashed_bytes: u64,
    /// Bytes this call wrote to the store: the descriptor and the records.
    pub stored_bytes: u64,
    pub family_files: usize,
    pub family_bytes: u64,
    pub omitted_files: usize,
    pub address_mapping: Value,
    pub warnings: Vec<String>,
}

fn records_directory(root: &Path, create: bool) -> Result<PathBuf> {
    store::store_directory(root, &[DIRECTORY], create)
}

fn source_record_file(directory: &Path, digest: &str) -> PathBuf {
    directory.join(format!("{digest}.json"))
}

fn verify_record_file(directory: &Path, digest: &str) -> PathBuf {
    directory.join(format!("{digest}.verify"))
}

fn path_index_file(directory: &Path, path: &Path) -> PathBuf {
    let key = Sha256::digest(path.as_os_str().as_encoded_bytes());
    directory.join(format!("path-{key:x}.json"))
}

fn read_bounded(path: &Path) -> Option<Vec<u8>> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() > MAX_RECORD_BYTES {
        return None;
    }
    let mut bytes = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_RECORD_BYTES + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    Some(bytes)
}

fn read_source_record(path: &Path) -> Option<SourceRecord> {
    let record: SourceRecord = serde_json::from_slice(&read_bounded(path)?).ok()?;
    (record.schema_version == SCHEMA_VERSION && store::validate_binary_id(&record.sha256).is_ok())
        .then_some(record)
}

/// Replace `target` with `bytes` so concurrent readers see either record.
fn write_atomic(target: &Path, bytes: &[u8]) -> Result<u64> {
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let mut temporary = target.as_os_str().to_owned();
    temporary.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let temporary = PathBuf::from(temporary);
    let written = (|| -> Result<()> {
        #[cfg(windows)]
        {
            use std::io::Write;

            let parent = target
                .parent()
                .context("dyld record has no parent directory")?;
            crate::windows_path_trust::windows_profile::verify_confidential_directory(parent)?;
            let mut file =
                crate::windows_path_trust::windows_profile::create_private_generated_file(
                    &temporary,
                )?;
            file.write_all(bytes)?;
            file.sync_all()?;
            crate::windows_path_trust::windows_profile::verify_private_file(&file)?;
            drop(file);
        }
        #[cfg(not(windows))]
        fs::write(&temporary, bytes)?;
        fs::rename(&temporary, target)?;
        #[cfg(windows)]
        {
            let published = File::open(target)?;
            if let Err(error) =
                crate::windows_path_trust::windows_profile::verify_private_file(&published)
            {
                drop(published);
                let _ = fs::remove_file(target);
                return Err(error);
            }
        }
        Ok(())
    })();
    if written.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    written?;
    Ok(bytes.len() as u64)
}

fn regular_file_metadata(path: &Path) -> Result<fs::Metadata> {
    let metadata =
        fs::symlink_metadata(path).context("dyld cache source is missing or unreadable")?;
    ensure!(
        metadata.is_file() && !store::is_redirect(&metadata),
        "dyld cache source is not a regular file"
    );
    Ok(metadata)
}

/// Establish the digest of one admitted source without copying it.
fn digest_source(
    root: &Path,
    source_index: u32,
    role: FileRole,
    path: &Path,
    file: &File,
    max_input_bytes: u64,
) -> Result<(InPlaceSource, u64, u64)> {
    let role_name = match role {
        FileRole::Main => "main",
        FileRole::Subcache => "subcache",
        FileRole::Symbols => "symbols",
    };
    let admitted = file.metadata()?;
    ensure!(
        admitted.is_file(),
        "dyld cache source is not a regular file"
    );
    let size = admitted.len();
    ensure!(
        size <= max_input_bytes,
        "dyld {role_name} cache source is {size} bytes, above configured limit {max_input_bytes}"
    );
    // Later analysis reads the pathname, so it must name the admitted file.
    let named = regular_file_metadata(path)?;
    let admitted_stamp = snapshot_verify::stamp(file)?;
    ensure!(
        snapshot_verify::stamp_path(path).is_ok_and(|current| current == admitted_stamp),
        "dyld {role_name} cache source is not the admitted file (replaced during selection)"
    );
    let shown = path.display().to_string();
    let directory = records_directory(root, true)?;
    let index_file = path_index_file(&directory, path);
    if TRUST_IDENTITY_RECORDS
        && let Some(record) = read_bounded(&index_file)
            .and_then(|bytes| serde_json::from_slice::<SourceRecord>(&bytes).ok())
        && record.schema_version == SCHEMA_VERSION
        && record.path == shown
        && record.size == size
        && store::validate_binary_id(&record.sha256).is_ok()
        && read_source_record(&source_record_file(&directory, &record.sha256))
            .is_some_and(|source| source.path == shown && source.size == size)
        && snapshot_verify::accepts_with_record(
            &verify_record_file(&directory, &record.sha256),
            path,
            &named,
            &record.sha256,
        )
    {
        return Ok((
            InPlaceSource {
                source_index,
                role: role_name,
                path: shown,
                size,
                sha256: record.sha256,
                verification: Verification::IdentityRecord,
            },
            0,
            0,
        ));
    }
    let proven = SystemTime::now();
    let (digest, hashed) = snapshot_verify::hash_file(file)?;
    ensure!(
        hashed == size,
        "dyld {role_name} cache source changed size while it was hashed"
    );
    regular_file_metadata(path)?;
    ensure!(
        snapshot_verify::stamp_path(path)? == admitted_stamp
            && snapshot_verify::stamp(file)? == admitted_stamp,
        "dyld {role_name} cache source changed while it was hashed"
    );
    let record = serde_json::to_vec(&SourceRecord {
        schema_version: SCHEMA_VERSION,
        sha256: digest.clone(),
        size,
        path: shown.clone(),
    })?;
    let mut stored = write_atomic(&source_record_file(&directory, &digest), &record)?;
    stored += write_atomic(&index_file, &record)?;
    let verify = verify_record_file(&directory, &digest);
    snapshot_verify::record_verified_at(&verify, path, &digest, proven);
    stored += fs::metadata(&verify).map_or(0, |metadata| metadata.len());
    Ok((
        InPlaceSource {
            source_index,
            role: role_name,
            path: shown,
            size,
            sha256: digest,
            verification: Verification::FullHash,
        },
        hashed,
        stored,
    ))
}

/// The store root holding `descriptor` when it is a stored object
/// (`<root>/objects/<2 hex>/<64 hex>/<file>`).
fn store_root_of(descriptor: &Path) -> Option<&Path> {
    let object = descriptor.parent()?;
    let shard = object.parent()?;
    let objects = shard.parent()?;
    let id = object.file_name()?.to_str()?;
    let shard_name = shard.file_name()?.to_str()?;
    (objects.file_name()? == "objects"
        && store::validate_binary_id(id).is_ok()
        && shard_name == &id[..2])
        .then(|| objects.parent())
        .flatten()
}

/// Serve the dyld view member `id`, which the store does not hold, from the
/// original file an in-place selection recorded, after re-verifying it.
/// `Ok(None)`: no in-place record (the caller reports its own error).
pub(crate) fn resolve_member(descriptor: &Path, id: &str) -> Result<Option<PathBuf>> {
    let Some(root) = store_root_of(descriptor) else {
        return Ok(None);
    };
    if store::validate_binary_id(id).is_err() {
        return Ok(None);
    }
    let id = id.to_ascii_lowercase();
    let Ok(directory) = records_directory(root, false) else {
        return Ok(None);
    };
    let Some(record) = read_source_record(&source_record_file(&directory, &id)) else {
        return Ok(None);
    };
    ensure!(
        record.sha256 == id,
        "in-place dyld source record names another digest"
    );
    let path = PathBuf::from(&record.path);
    let stale = |detail: String| {
        anyhow::anyhow!(
            "in-place dyld cache source (SHA-256 {id}) {detail}. The view reads the original \
             cache files; restore them, or select the image again (in place, or with copy true to \
             store the files) to pin the current bytes"
        )
    };
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Err(stale("is missing".to_owned()));
        }
        Err(error) => return Err(stale(format!("cannot be read ({:?})", error.kind()))),
    };
    if !metadata.is_file() || store::is_redirect(&metadata) {
        return Err(stale("is no longer a regular file".to_owned()));
    }
    if metadata.len() != record.size {
        return Err(stale(format!(
            "changed size from {} to {} bytes since it was selected",
            record.size,
            metadata.len()
        )));
    }
    let verify = verify_record_file(&directory, &id);
    if TRUST_IDENTITY_RECORDS
        && snapshot_verify::accepts_with_record(&verify, &path, &metadata, &id)
    {
        return Ok(Some(path));
    }
    let proven = SystemTime::now();
    let file = File::open(&path)
        .map_err(|error| stale(format!("cannot be opened ({:?})", error.kind())))?;
    let (digest, size) = snapshot_verify::hash_file(&file)?;
    if size != record.size || digest != id {
        return Err(stale(format!(
            "changed since it was selected: its SHA-256 is now {digest}"
        )));
    }
    snapshot_verify::record_verified_at(&verify, &path, &id, proven);
    Ok(Some(path))
}

/// Refuse an operation that carries only the store's own files (`purpose`,
/// such as a capsule export) when `snapshot` is a dyld view whose cache
/// files are not store objects: the result would name bytes it does not hold.
/// The error names each source role and digest. `Ok(())` for any other
/// snapshot and for a fully stored view.
pub(crate) fn ensure_members_stored(root: &Path, snapshot: &Path, purpose: &str) -> Result<()> {
    let Some(view) = dyld_view::read(snapshot)? else {
        return Ok(());
    };
    // Sparse (V3) views pin range packs that are store objects themselves.
    if !view.sparse_sources.is_empty() {
        return Ok(());
    }
    let members = std::iter::once(("main", &view.parent_binary_id))
        .chain(view.subcache_ids.iter().map(|id| ("subcache", id)))
        .chain(view.symbols_id.iter().map(|id| ("symbols", id)));
    let directory = records_directory(root, false).ok();
    let mut missing = Vec::new();
    for (role, id) in members {
        let stored = store::validate_binary_id(id).is_ok()
            && store::object_directory(root, &id.to_ascii_lowercase(), false).is_ok_and(|object| {
                fs::symlink_metadata(object.join("input.bin"))
                    .is_ok_and(|metadata| metadata.is_file())
            });
        if stored {
            continue;
        }
        let named = directory
            .as_deref()
            .and_then(|directory| read_source_record(&source_record_file(directory, id)))
            .is_some();
        missing.push(match named {
            true => format!("{role} (SHA-256 {id}, in-place source recorded)"),
            false => format!("{role} (SHA-256 {id}, no in-place source record)"),
        });
    }
    ensure!(
        missing.is_empty(),
        "cannot {purpose}: this dyld image view was selected in place and the store does not \
         hold {} of its cache files: {}. Select the image again with copy true to store them",
        missing.len(),
        missing.join(", ")
    );
    Ok(())
}

/// The selected image's address mapping: observed unslid VM addresses and
/// the cache file bytes behind each segment.
pub(crate) fn address_mapping(files: &DyldFiles, image_index: u64) -> Result<Value> {
    let inspection = files.inspect_image_on_open_files(image_index)?;
    let infos = files.files();
    let file_of = |source_index: u32| {
        infos
            .iter()
            .find(|info| info.source_index == source_index)
            .map(|info| info.path.clone())
    };
    let segments = inspection
        .segments
        .iter()
        .map(|segment| {
            let (source_index, file_offset, backing) = match segment.backing {
                DyldCacheBacking::Local { file_offset } => (Some(0), Some(file_offset), "file"),
                DyldCacheBacking::Companion {
                    source_index,
                    file_offset,
                } => (Some(source_index), Some(file_offset), "file"),
                DyldCacheBacking::NoFileBytes => (None, None, "zero_fill"),
                _ => (None, None, "uncertain"),
            };
            json!({
                "name": segment.name,
                "vm_start": format!("0x{:x}", segment.address),
                "vm_end": format!("0x{:x}", segment.address.saturating_add(segment.vm_size)),
                "vm_size": segment.vm_size,
                "file_size": segment.file_size,
                "backing": backing,
                "source_index": source_index,
                "file": source_index.and_then(file_of),
                "file_offset": file_offset.map(|offset| format!("0x{offset:x}")),
            })
        })
        .collect::<Vec<_>>();
    let image_base = inspection.image.as_ref().map(|image| image.address);
    Ok(json!({
        "address_space": "unslid",
        "slide": "0x0",
        "image_base": image_base.map(|address| format!("0x{address:x}")),
        "header_source_index": inspection.header_source_index,
        "header_file_offset": inspection.header_file_offset.map(|offset| format!("0x{offset:x}")),
        "segments": segments,
        "note": "Observed from the cache's mappings and the image's load commands. Every \
                 address zword reports for this binary_id is this unslid VM address; the slide \
                 the loader picks at run time is not in the cache files, so slid = unslid + \
                 runtime slide. Pointers are decoded to unslid targets from slide info.",
    }))
}

/// Select the image `selector` names in the cache at `cache` in place (the
/// CLI's `--image`). Companions are found beside the main file.
pub fn open_cache_image(
    root: &Path,
    cache: &Path,
    selector: &str,
    max_input_bytes: u64,
) -> Result<OpenedInPlaceImage> {
    let files = dyld_view::open_cache_family(cache, None)?;
    open_cache_image_in_place(root, &files, selector, max_input_bytes)
}

/// Select one image of an opened cache family in place: hash the files a
/// V2 view of the image pins (in parallel, at most four at once), publish
/// the V2 descriptor a copy selection would publish, and record where the
/// originals are. Only the descriptor and small records are written.
pub(crate) fn open_cache_image_in_place(
    root: &Path,
    files: &DyldFiles,
    selector: &str,
    max_input_bytes: u64,
) -> Result<OpenedInPlaceImage> {
    let image = files.select_image(selector)?;
    let (companions, full_family_fallback) = dyld_view::v2_pinned_companions(files, image.index)?;
    let infos = files.files();
    let role_of = |source_index: u32| {
        infos
            .iter()
            .find(|info| info.source_index == source_index)
            .map(|info| info.role)
            .context("dyld cache source index was not opened")
    };
    let mut work = vec![(0_u32, files.main_path().to_owned())];
    work.extend(companions.iter().cloned());
    if let Some(symbols) = files.symbols_path() {
        work.push((u32::MAX, symbols.to_owned()));
    }
    let handles = work
        .iter()
        .map(|(source_index, path)| {
            Ok((
                *source_index,
                role_of(*source_index)?,
                path.as_path(),
                files.clone_source_file(*source_index)?,
            ))
        })
        .collect::<Result<Vec<_>>>()?;
    let parallelism = std::thread::available_parallelism()
        .map_or(1, |count| count.get())
        .min(4);
    let mut digested = Vec::with_capacity(handles.len());
    for batch in handles.chunks(parallelism) {
        let results = std::thread::scope(|scope| {
            let workers = batch
                .iter()
                .map(|(source_index, role, path, file)| {
                    scope.spawn(move || {
                        digest_source(root, *source_index, *role, path, file, max_input_bytes)
                    })
                })
                .collect::<Vec<_>>();
            workers
                .into_iter()
                .map(|worker| {
                    worker
                        .join()
                        .unwrap_or_else(|_| bail!("dyld source hash worker panicked"))
                })
                .collect::<Vec<_>>()
        });
        for result in results {
            digested.push(result?);
        }
    }
    let mut hashed_bytes = 0_u64;
    let mut stored_bytes = 0_u64;
    let mut sources = Vec::with_capacity(digested.len());
    for (source, hashed, stored) in digested {
        hashed_bytes += hashed;
        stored_bytes += stored;
        sources.push(source);
    }
    let main = &sources[0];
    let pinned_companions = sources
        .iter()
        .filter(|source| source.role == "subcache")
        .map(|source| (source.sha256.clone(), PathBuf::from(&source.path)))
        .collect::<Vec<_>>();
    let symbols = sources
        .iter()
        .find(|source| source.role == "symbols")
        .map(|source| (source.sha256.clone(), PathBuf::from(&source.path)));
    let (snapshot, view, mut warnings) = dyld_view::select_cache_aware(
        root,
        files.main_path(),
        &main.sha256,
        image.index,
        &pinned_companions,
        symbols,
    )?;
    stored_bytes += snapshot.size;
    // Return the binary_id only once the stored descriptor reopens through
    // the in-place records, as analysis will open it.
    native_view::ImageSource::resolve_in_store(root, &snapshot.path)?.open()?;
    // The view must still name the bytes that were hashed.
    for (source_index, _, path, file) in &handles {
        regular_file_metadata(path)?;
        ensure!(
            snapshot_verify::stamp(file)? == snapshot_verify::stamp_path(path)?,
            "dyld cache source {source_index} changed during in-place selection"
        );
    }
    let family = files.selection_footprint()?;
    let omitted_files = family.files.saturating_sub(sources.len());
    dyld_view::v2_selection_warnings(&mut warnings, files, full_family_fallback, omitted_files);
    let cache_bytes = sources.iter().map(|source| source.size).sum();
    Ok(OpenedInPlaceImage {
        binary_id: snapshot.binary_id,
        snapshot: snapshot.path,
        descriptor_version: "ZWDYV002",
        residency: "in_place",
        image_index: image.index,
        install_name: image.path,
        cache_binary_id: view.parent_binary_id,
        subcache_ids: view.subcache_ids,
        symbols_id: view.symbols_id,
        cache_files: sources.len(),
        cache_bytes,
        sources,
        hashed_bytes,
        stored_bytes,
        family_files: family.files,
        family_bytes: family.bytes,
        omitted_files,
        address_mapping: address_mapping(files, image.index)?,
        warnings,
    })
}

#[cfg(test)]
mod tests;

#[cfg(all(test, windows))]
mod windows_acl_tests {
    use super::*;

    #[test]
    fn in_place_records_are_private_under_readable_parent() -> Result<()> {
        let base =
            PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?).join(format!(
                "zword-dyld-record-private-{}-{:x}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)?
                    .as_nanos()
            ));
        fs::create_dir(&base)?;
        let grant = std::process::Command::new("icacls")
            .arg(&base)
            .arg("/grant")
            .arg("*S-1-1-0:(OI)(CI)(R)")
            .output()?;
        ensure!(
            grant.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&grant.stderr)
        );
        let root = base.join("store");
        let directory = records_directory(&root, true)?;
        let record = directory.join("record.json");
        assert_eq!(write_atomic(&record, b"private record")?, 14);
        crate::windows_path_trust::windows_profile::verify_private_file(&File::open(&record)?)?;
        let public = std::process::Command::new("icacls")
            .arg(&record)
            .arg("/grant")
            .arg("*S-1-1-0:(R)")
            .output()?;
        ensure!(
            public.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&public.stderr)
        );
        assert!(
            crate::windows_path_trust::windows_profile::verify_private_file(&File::open(&record)?)
                .is_err()
        );
        assert_eq!(write_atomic(&record, b"replacement")?, 11);
        crate::windows_path_trust::windows_profile::verify_private_file(&File::open(&record)?)?;
        fs::remove_dir_all(base)?;
        Ok(())
    }
}
