//! Stored descriptors that pin one dyld cache image for native analysis.
//!
//! `ZWDYV001` descriptors pin the main cache, an image index, and companion
//! subcaches; they open the image on raw cache bytes exactly as released.
//! `ZWDYV002` descriptors also pin the optional `.symbols` file and turn on
//! cache-aware analysis: slide-info-decoded data pointers, image symbols,
//! cache-local symbols, exports, ObjC method names, and stub targets. The
//! `ZWDYV003` pins one verified sparse manifest per original cache source.
//! The version is part of the descriptor bytes, so each view ID keeps its
//! semantics.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    dyld_cache::{self, DyldCacheBacking, DyldCacheStatus, MAX_IMAGE_COMPANIONS},
    dyld_code::{self, SelectorAt, StubKind},
    dyld_macho,
    dyld_reader::{self, DyldFiles, FileRole, ImportRoot},
    dyld_sparse::{self, RangeRecord, SourceRole, SparseManifest, SparseSource},
    image::Image,
    native_view, onecall, snapshot_verify, store,
};

const MAGIC: &[u8; 8] = b"ZWDYV001";
const MAGIC_V2: &[u8; 8] = b"ZWDYV002";
const MAGIC_V3: &[u8; 8] = b"ZWDYV003";
const ID_BYTES: usize = 64;
const HEADER_BYTES: usize = 8 + ID_BYTES + 8;
const MAX_V3_DESCRIPTOR_BYTES: usize = 64 * 1024;
const MAX_V3_MAIN_BYTES: u64 = 8 * 1024 * 1024;
const MAX_V3_HEADER_BYTES: u64 = 1024 * 1024;
const MAX_V3_CAPTURE_BYTES: u64 = 64 * 1024 * 1024;
// CacheAware retains at most four opened views, so this allows up to 256 MiB
// of pack bytes across that cache; it is not a process-wide memory limit.
const MAX_V3_VIEW_PACK_BYTES: u64 = 64 * 1024 * 1024;
const MAX_V3_SYMTAB_BYTES: u64 = 16 * 1024 * 1024;
const V3_STRING_BLOCK: u64 = 64 * 1024;
const V3_MAX_NAME_BYTES: u64 = 16 * 1024;
const MAX_V3_FOREIGN_TARGETS: usize = 2048;
/// Companion subcaches a v1 descriptor may name (the released limit).
const V1_MAX_COMPANIONS: usize = 16;
const FLAG_SYMBOLS: u64 = 1;

#[derive(Debug, Serialize)]
pub struct DyldView {
    pub parent_binary_id: String,
    pub image_index: u64,
    pub subcache_ids: Vec<String>,
    /// The pinned `.symbols` file (v2 descriptors only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbols_id: Option<String>,
    /// True for v2 descriptors: cache-aware analysis.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cache_aware: bool,
    /// Sparse source manifests (v3 descriptors only), in source-index order.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub sparse_sources: Vec<SparseSourceRef>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SparseSourceRef {
    pub source_index: u32,
    /// SHA-256 of the entire admitted original source, for provenance.
    pub source_sha256: String,
    /// Content ID of its bounded range-pack manifest in the snapshot store.
    pub manifest_id: String,
}

/// Only the extractor can construct one after it has compared its packs
/// with the admitted original file and recorded the full-source SHA-256.
struct VerifiedSparseSourceRef(SparseSourceRef);

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct V3Descriptor {
    image_index: u64,
    sources: Vec<SparseSourceRef>,
}

/// How a dyld image view opens its image.
#[derive(Debug, Clone, Default)]
pub struct DyldOpenOptions {
    /// Cache-aware analysis (v2 descriptors).
    pub cache_aware: bool,
    pub symbols: Option<PathBuf>,
}

pub fn has_magic(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC) || bytes.starts_with(MAGIC_V2) || bytes.starts_with(MAGIC_V3)
}

pub fn read(path: &Path) -> Result<Option<DyldView>> {
    let mut file = File::open(path)?;
    if let Some(prefix) = native_view::read_prefix(&mut file)?
        && has_magic(&prefix)
    {
        return read_versioned(&mut file, &prefix).map(Some);
    }
    Ok(None)
}

/// Read a descriptor body after its magic; the version is read again from
/// the start of the file.
pub(crate) fn read_body(file: &mut File) -> Result<DyldView> {
    use std::io::{Seek, SeekFrom};
    let mut prefix = [0; 8];
    file.seek(SeekFrom::Start(0))?;
    file.read_exact(&mut prefix)?;
    ensure!(has_magic(&prefix), "not a dyld view descriptor");
    read_versioned(file, &prefix)
}

/// Read a descriptor body after the magic `prefix` was consumed.
pub(crate) fn read_versioned(file: &mut File, prefix: &[u8]) -> Result<DyldView> {
    let len = usize::try_from(file.metadata()?.len())?;
    if prefix.starts_with(MAGIC_V3) {
        ensure!(
            len > MAGIC_V3.len() && len <= MAX_V3_DESCRIPTOR_BYTES,
            "invalid sparse dyld view size"
        );
        let mut body = vec![0; len - MAGIC_V3.len()];
        file.read_exact(&mut body)?;
        let descriptor: V3Descriptor = serde_json::from_slice(&body)?;
        let view = v3_view(descriptor.image_index, descriptor.sources)?;
        ensure!(
            encode_v3(view.image_index, &view.sparse_sources)?
                == [MAGIC_V3.as_slice(), body.as_slice()].concat(),
            "noncanonical sparse dyld view encoding"
        );
        return Ok(view);
    }
    let v2 = prefix.starts_with(MAGIC_V2);
    let max = if v2 {
        HEADER_BYTES + 8 + ID_BYTES + MAX_IMAGE_COMPANIONS * ID_BYTES
    } else {
        HEADER_BYTES + V1_MAX_COMPANIONS * ID_BYTES
    };
    ensure!(
        (HEADER_BYTES..=max).contains(&len),
        "invalid dyld view size"
    );
    let mut body = vec![0; len - MAGIC.len()];
    file.read_exact(&mut body)?;
    let parent_binary_id = read_id(&body[..ID_BYTES])?;
    let image_index = u64::from_le_bytes(body[ID_BYTES..ID_BYTES + 8].try_into().unwrap());
    let mut rest = &body[ID_BYTES + 8..];
    let mut symbols_id = None;
    if v2 {
        ensure!(rest.len() >= 8, "invalid dyld view size");
        let flags = u64::from_le_bytes(rest[..8].try_into().unwrap());
        ensure!(flags & !FLAG_SYMBOLS == 0, "unknown dyld view flags");
        rest = &rest[8..];
        if flags & FLAG_SYMBOLS != 0 {
            ensure!(rest.len() >= ID_BYTES, "invalid dyld view size");
            symbols_id = Some(read_id(&rest[..ID_BYTES])?);
            rest = &rest[ID_BYTES..];
        }
    }
    ensure!(
        rest.len().is_multiple_of(ID_BYTES),
        "invalid dyld view size"
    );
    let subcache_ids = rest
        .chunks_exact(ID_BYTES)
        .map(read_id)
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        subcache_ids.windows(2).all(|ids| ids[0] < ids[1])
            && !subcache_ids.contains(&parent_binary_id)
            && symbols_id
                .as_ref()
                .is_none_or(|id| id != &parent_binary_id && !subcache_ids.contains(id)),
        "noncanonical dyld view companions"
    );
    Ok(DyldView {
        parent_binary_id,
        image_index,
        subcache_ids,
        symbols_id,
        cache_aware: v2,
        sparse_sources: Vec::new(),
    })
}

fn v3_view(image_index: u64, sources: Vec<SparseSourceRef>) -> Result<DyldView> {
    ensure!(
        !sources.is_empty() && sources.len() <= MAX_IMAGE_COMPANIONS + 2,
        "invalid sparse dyld source count"
    );
    ensure!(
        sources[0].source_index == 0,
        "sparse dyld view has no main source"
    );
    let mut previous_index = None;
    for source in &sources {
        ensure!(
            previous_index.is_none_or(|previous| previous < source.source_index),
            "noncanonical sparse dyld source order"
        );
        ensure!(
            source.source_index == 0
                || source.source_index == u32::MAX
                || source.source_index as usize <= MAX_IMAGE_COMPANIONS,
            "invalid sparse dyld source index"
        );
        store::validate_binary_id(&source.source_sha256)?;
        store::validate_binary_id(&source.manifest_id)?;
        ensure!(
            !source
                .source_sha256
                .bytes()
                .any(|byte| byte.is_ascii_uppercase())
                && !source
                    .manifest_id
                    .bytes()
                    .any(|byte| byte.is_ascii_uppercase()),
            "noncanonical sparse dyld digest"
        );
        previous_index = Some(source.source_index);
    }
    let symbols_id = sources
        .iter()
        .find(|source| source.source_index == u32::MAX)
        .map(|source| source.source_sha256.clone());
    Ok(DyldView {
        parent_binary_id: sources[0].source_sha256.clone(),
        image_index,
        subcache_ids: sources
            .iter()
            .filter(|source| source.source_index != 0 && source.source_index != u32::MAX)
            .map(|source| source.source_sha256.clone())
            .collect(),
        symbols_id,
        cache_aware: true,
        sparse_sources: sources,
    })
}

fn encode_v3(image_index: u64, sources: &[SparseSourceRef]) -> Result<Vec<u8>> {
    let mut encoded = MAGIC_V3.to_vec();
    encoded.extend(serde_json::to_vec(&V3Descriptor {
        image_index,
        sources: sources.to_vec(),
    })?);
    ensure!(
        encoded.len() <= MAX_V3_DESCRIPTOR_BYTES,
        "sparse dyld view exceeds size limit"
    );
    Ok(encoded)
}

/// Publish a V3 descriptor after each source manifest and pack is durable.
fn publish_sparse_descriptor(
    root: &Path,
    image_index: u64,
    sources: Vec<VerifiedSparseSourceRef>,
) -> Result<(store::Snapshot, DyldView)> {
    let view = v3_view(
        image_index,
        sources.into_iter().map(|source| source.0).collect(),
    )?;
    let encoded = encode_v3(image_index, &view.sparse_sources)?;
    let snapshot = native_view::publish(root, &encoded)?;
    Ok((snapshot, view))
}

/// Resolve every V3 source manifest and pack through verified snapshots.
/// The original file digest is a pinned provenance claim; extraction must
/// call `SparseSource::verify_original` before publishing each manifest.
pub(crate) fn resolve_sparse_sources(
    view: &DyldView,
    resolve: impl FnMut(&str) -> Result<PathBuf>,
) -> Result<Vec<Arc<SparseSource>>> {
    resolve_sparse_sources_with_budget(view, MAX_V3_VIEW_PACK_BYTES, resolve)
}

fn resolve_sparse_sources_with_budget(
    view: &DyldView,
    max_resident_bytes: u64,
    mut resolve: impl FnMut(&str) -> Result<PathBuf>,
) -> Result<Vec<Arc<SparseSource>>> {
    ensure!(!view.sparse_sources.is_empty(), "dyld view is not sparse");
    let mut sources = Vec::with_capacity(view.sparse_sources.len());
    let mut remaining = max_resident_bytes;
    for reference in &view.sparse_sources {
        let path = resolve(&reference.manifest_id)?;
        let file = File::open(path).context("opening sparse source manifest")?;
        ensure!(
            file.metadata()?.is_file(),
            "sparse source manifest is not a regular file"
        );
        let mut encoded = Vec::new();
        file.take(dyld_sparse::MAX_MANIFEST_BYTES as u64 + 1)
            .read_to_end(&mut encoded)?;
        ensure!(
            encoded.len() <= dyld_sparse::MAX_MANIFEST_BYTES
                && format!("{:x}", Sha256::digest(&encoded)) == reference.manifest_id,
            "sparse source manifest digest mismatch"
        );
        let manifest = SparseManifest::decode(&encoded)?;
        ensure!(
            manifest.source_index == reference.source_index
                && manifest.source_sha256 == reference.source_sha256,
            "sparse source provenance differs from view descriptor"
        );
        ensure!(
            matches!(
                (reference.source_index, manifest.source_role),
                (0, SourceRole::Main)
                    | (u32::MAX, SourceRole::Symbols)
                    | (1..=MAX_IMAGE_COMPANIONS_U32, SourceRole::Subcache)
            ),
            "sparse source role differs from view descriptor"
        );
        let source = SparseSource::open_with_budget(manifest, remaining, &mut resolve)?;
        remaining -= source.resident_pack_bytes();
        sources.push(Arc::new(source));
    }
    Ok(sources)
}

const MAX_IMAGE_COMPANIONS_U32: u32 = MAX_IMAGE_COMPANIONS as u32;

fn read_id(bytes: &[u8]) -> Result<String> {
    let id = std::str::from_utf8(bytes)?;
    store::validate_binary_id(id)?;
    ensure!(
        !id.bytes().any(|byte| byte.is_ascii_uppercase()),
        "noncanonical dyld view digest"
    );
    Ok(id.to_owned())
}

fn canonical_companions(
    parent_binary_id: &str,
    companions: &[(String, PathBuf)],
    limit: usize,
) -> Result<(String, Vec<String>)> {
    store::validate_binary_id(parent_binary_id)?;
    ensure!(companions.len() <= limit, "too many dyld cache companions");
    let mut subcache_ids = Vec::with_capacity(companions.len());
    for (id, _) in companions {
        store::validate_binary_id(id)?;
        subcache_ids.push(id.to_ascii_lowercase());
    }
    subcache_ids.sort_unstable();
    let parent_binary_id = parent_binary_id.to_ascii_lowercase();
    ensure!(
        subcache_ids.windows(2).all(|ids| ids[0] != ids[1])
            && !subcache_ids.contains(&parent_binary_id),
        "duplicate dyld cache sources"
    );
    Ok((parent_binary_id, subcache_ids))
}

/// Publish one image descriptor after validating its resolved cache members.
pub fn select(
    root: &Path,
    parent: &Path,
    parent_binary_id: &str,
    image_index: u64,
    companions: &[(String, PathBuf)],
) -> Result<(store::Snapshot, DyldView, Vec<String>)> {
    let (parent_binary_id, subcache_ids) =
        canonical_companions(parent_binary_id, companions, V1_MAX_COMPANIONS)?;
    let paths: Vec<_> = companions.iter().map(|(_, path)| path.clone()).collect();
    let warnings = Image::open_dyld_image(parent, image_index, &paths)?
        .dyld_warnings()
        .to_vec();

    let mut encoded = Vec::with_capacity(HEADER_BYTES + subcache_ids.len() * ID_BYTES);
    encoded.extend_from_slice(MAGIC);
    encoded.extend_from_slice(parent_binary_id.as_bytes());
    encoded.extend_from_slice(&image_index.to_le_bytes());
    for id in &subcache_ids {
        encoded.extend_from_slice(id.as_bytes());
    }
    let snapshot = native_view::publish(root, &encoded)?;
    Ok((
        snapshot,
        DyldView {
            parent_binary_id,
            image_index,
            subcache_ids,
            symbols_id: None,
            cache_aware: false,
            sparse_sources: Vec::new(),
        },
        warnings,
    ))
}

/// Publish a cache-aware (v2) image descriptor.
pub fn select_cache_aware(
    root: &Path,
    parent: &Path,
    parent_binary_id: &str,
    image_index: u64,
    companions: &[(String, PathBuf)],
    symbols: Option<(String, PathBuf)>,
) -> Result<(store::Snapshot, DyldView, Vec<String>)> {
    let (parent_binary_id, subcache_ids) =
        canonical_companions(parent_binary_id, companions, MAX_IMAGE_COMPANIONS)?;
    let symbols_id = match &symbols {
        Some((id, _)) => {
            store::validate_binary_id(id)?;
            let id = id.to_ascii_lowercase();
            ensure!(
                id != parent_binary_id && !subcache_ids.contains(&id),
                "duplicate dyld cache sources"
            );
            Some(id)
        }
        None => None,
    };
    let paths: Vec<_> = companions.iter().map(|(_, path)| path.clone()).collect();
    let options = DyldOpenOptions {
        cache_aware: true,
        symbols: symbols.map(|(_, path)| path),
    };
    let warnings = Image::open_dyld_image_with_options(parent, image_index, &paths, &options)?
        .0
        .dyld_warnings()
        .to_vec();
    let mut encoded = Vec::new();
    encoded.extend_from_slice(MAGIC_V2);
    encoded.extend_from_slice(parent_binary_id.as_bytes());
    encoded.extend_from_slice(&image_index.to_le_bytes());
    let flags = if symbols_id.is_some() {
        FLAG_SYMBOLS
    } else {
        0
    };
    encoded.extend_from_slice(&flags.to_le_bytes());
    if let Some(id) = &symbols_id {
        encoded.extend_from_slice(id.as_bytes());
    }
    for id in &subcache_ids {
        encoded.extend_from_slice(id.as_bytes());
    }
    let snapshot = native_view::publish(root, &encoded)?;
    Ok((
        snapshot,
        DyldView {
            parent_binary_id,
            image_index,
            subcache_ids,
            symbols_id,
            cache_aware: true,
            sparse_sources: Vec::new(),
        },
        warnings,
    ))
}

struct ResolvedView {
    root: PathBuf,
    descriptor: PathBuf,
    descriptor_stamp: snapshot_verify::Stamp,
    parent: PathBuf,
    image_index: u64,
    companions: Vec<PathBuf>,
    options: DyldOpenOptions,
    stamps: Vec<snapshot_verify::Stamp>,
}

/// A replacement can preserve the file size, UUID and modification time.
/// Include the file object and change time in both the resolution and
/// decoded view caches.
fn file_stamp(path: &Path) -> Option<snapshot_verify::Stamp> {
    let metadata = std::fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || store::is_redirect(&metadata) {
        return None;
    }
    snapshot_verify::stamp_path(path).ok()
}

/// The files in the order DyldFiles::open_explicit opens them.
pub(crate) fn full_sources<'a>(
    parent: &'a Path,
    companions: &'a [PathBuf],
    symbols: Option<&'a Path>,
) -> impl Iterator<Item = (FileRole, &'a Path)> {
    std::iter::once((FileRole::Main, parent))
        .chain(
            companions
                .iter()
                .map(|path| (FileRole::Subcache, path.as_path())),
        )
        .chain(symbols.map(|path| (FileRole::Symbols, path)))
}

pub(crate) fn source_stamps(
    parent: &Path,
    companions: &[PathBuf],
    symbols: Option<&Path>,
) -> Option<Vec<snapshot_verify::Stamp>> {
    // Both lookups and insertions require these stamps. Full verification
    // must bypass even a memo populated before it was requested.
    if std::env::var_os("ZWORD_FULL_VERIFY").is_some_and(|value| value == "1") {
        return None;
    }
    full_sources(parent, companions, symbols)
        .map(|(_, path)| file_stamp(path))
        .collect()
}

/// Store-verified dyld views of this process, by descriptor.
fn resolved_views() -> &'static std::sync::Mutex<Vec<Arc<ResolvedView>>> {
    static VIEWS: std::sync::OnceLock<std::sync::Mutex<Vec<Arc<ResolvedView>>>> =
        std::sync::OnceLock::new();
    VIEWS.get_or_init(Default::default)
}

/// A dyld view this process already resolved and verified in `root`.
pub(crate) fn resolved(root: &Path, descriptor: &Path) -> Option<native_view::ImageSource> {
    // A native input misses without opening any files. Release the lock
    // before checking the descriptor and each of its verified dependencies.
    let view = resolved_views()
        .lock()
        .ok()?
        .iter()
        .find(|view| view.root == root && view.descriptor == descriptor)
        .cloned()?;
    if file_stamp(descriptor)? != view.descriptor_stamp {
        return None;
    }
    let current = source_stamps(
        &view.parent,
        &view.companions,
        view.options.symbols.as_deref(),
    )?;
    (current == view.stamps).then(|| native_view::ImageSource::Dyld {
        parent: view.parent.clone(),
        image_index: view.image_index,
        companions: view.companions.clone(),
        options: view.options.clone(),
    })
}

/// Remember a verified dyld view resolution for this process.
pub(crate) fn remember_resolved(root: &Path, descriptor: &Path, source: &native_view::ImageSource) {
    let native_view::ImageSource::Dyld {
        parent,
        image_index,
        companions,
        options,
    } = source
    else {
        return;
    };
    let Some(descriptor_stamp) = file_stamp(descriptor) else {
        return;
    };
    let Some(stamps) = source_stamps(parent, companions, options.symbols.as_deref()) else {
        return;
    };
    if let Ok(mut views) = resolved_views().lock() {
        views.retain(|view| view.root != root || view.descriptor != descriptor);
        if views.len() >= 16 {
            views.remove(0);
        }
        views.push(Arc::new(ResolvedView {
            root: root.to_owned(),
            descriptor: descriptor.to_owned(),
            descriptor_stamp,
            parent: parent.clone(),
            image_index: *image_index,
            companions: companions.clone(),
            options: options.clone(),
            stamps,
        }));
    }
}

/// The result of opening a cache image by path.
#[derive(Debug, Serialize)]
pub struct OpenedCacheImage {
    pub binary_id: String,
    #[serde(skip)]
    pub snapshot: PathBuf,
    pub image_index: u64,
    pub install_name: Option<String>,
    pub cache_binary_id: String,
    pub subcache_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbols_id: Option<String>,
    /// Cache files copied into the store by this call.
    pub imported: usize,
    /// Bytes of those files: what this call added to the store.
    pub imported_bytes: u64,
    /// The files the view pins in the store and their bytes in all.
    pub cache_files: usize,
    pub cache_bytes: u64,
    /// The complete validated family from which the image was selected.
    pub family_files: usize,
    pub family_bytes: u64,
    /// Family files omitted from this view because they hold neither a
    /// segment nor an Objective-C name of the selected image. Cache-wide
    /// inference may be partial.
    pub omitted_files: usize,
    pub warnings: Vec<String>,
}

/// File roles needed to open this image's header and every byte-backed
/// segment. On uncertain metadata, use the full family so a partial parser
/// result cannot silently discard backing bytes.
fn selected_sources(files: &DyldFiles, image_index: u64) -> Result<Option<BTreeSet<u32>>> {
    let inspected = files.inspect_image_on_open_files(image_index)?;
    if inspected.status != DyldCacheStatus::Complete {
        return Ok(None);
    }
    let Some(header_source) = inspected.header_source_index else {
        return Ok(None);
    };
    let mut sources = BTreeSet::from([0, header_source]);
    for segment in inspected.segments {
        if segment.file_size == 0 {
            continue;
        }
        match segment.backing {
            DyldCacheBacking::Local { .. } => {
                sources.insert(0);
            }
            DyldCacheBacking::Companion { source_index, .. } => {
                sources.insert(source_index);
            }
            _ => return Ok(None),
        }
    }
    Ok(Some(sources))
}

/// What a view of an image holds besides the files of its segments.
#[derive(Debug, Default)]
struct NameSources {
    /// Companion files with names or class records of the image.
    files: BTreeSet<u32>,
    /// Where they lie: addresses and lengths.
    blocks: Vec<(u64, u64)>,
    warnings: Vec<String>,
}

/// The files outside of the image's own (`selected`) that hold the strings and
/// records its Objective-C classes need. The names are an addition to the
/// image: what stands in their way is a warning, never a failed selection. A
/// file of more than `max_input_bytes`, which no selection reads, is left out.
fn objc_name_sources(
    files: &DyldFiles,
    image_index: u64,
    selected: &BTreeSet<u32>,
    max_input_bytes: u64,
) -> NameSources {
    let mut names = NameSources::default();
    let found = files.layout(image_index).and_then(|layout| {
        let mut found = Vec::new();
        for block in crate::dyld_meta::outside_blocks(files, &layout)? {
            let (_, mapping) = files.mapping(block.0).context("name block is not mapped")?;
            found.push((mapping.file, block));
        }
        Ok(found)
    });
    let blocks = match found {
        Ok(blocks) => blocks,
        Err(error) => {
            names.warnings.push(format!(
                "Objective-C names outside of the image are not pinned: {error:#}"
            ));
            return names;
        }
    };
    let infos = files.files();
    let mut too_large = BTreeMap::new();
    for (file, block) in blocks {
        let info = &infos[file];
        if info.size > max_input_bytes && !selected.contains(&info.source_index) {
            too_large.insert(info.source_index, info.size);
        } else {
            names.files.insert(info.source_index);
            names.blocks.push(block);
        }
    }
    if !too_large.is_empty() {
        names.warnings.push(format!(
            "{} cache files ({} bytes) with Objective-C names of the image are not pinned: each has more than max_input_bytes ({max_input_bytes})",
            too_large.len(),
            too_large.values().sum::<u64>()
        ));
    }
    names
}

type PlannedRanges = BTreeMap<u32, Vec<(u64, u64)>>;

fn plan_range(plan: &mut PlannedRanges, source_index: u32, offset: u64, length: u64) -> Result<()> {
    if length != 0 {
        offset
            .checked_add(length)
            .context("sparse range overflows")?;
        plan.entry(source_index).or_default().push((offset, length));
    }
    Ok(())
}

fn plan_vm_range(
    files: &DyldFiles,
    plan: &mut PlannedRanges,
    address: u64,
    length: u64,
) -> Result<()> {
    let infos = files.files();
    let mut cursor = address;
    let end = address
        .checked_add(length)
        .context("sparse VM range overflows")?;
    while cursor < end {
        let (_, mapping) = files
            .mapping(cursor)
            .context("sparse VM range has no backing mapping")?;
        let remaining = mapping
            .address
            .checked_add(mapping.size)
            .context("sparse mapping overflows")?
            .saturating_sub(cursor)
            .min(end - cursor);
        ensure!(remaining != 0, "empty sparse VM mapping");
        plan_range(
            plan,
            infos[mapping.file].source_index,
            mapping.file_offset + (cursor - mapping.address),
            remaining,
        )?;
        cursor += remaining;
    }
    Ok(())
}

fn plan_linkedit_range(
    files: &DyldFiles,
    layout: &dyld_macho::ImageLayout,
    plan: &mut PlannedRanges,
    offset: u64,
    length: u64,
) -> Result<()> {
    if length != 0 {
        let address = layout.linkedit_address(offset, length)?;
        plan_vm_range(files, plan, address, length)?;
    }
    Ok(())
}

fn plan_foreign_dependencies(
    files: &DyldFiles,
    layout: &dyld_macho::ImageLayout,
    plan: &mut PlannedRanges,
) -> Result<(usize, bool)> {
    let (targets, complete, _) = crate::dyld_analysis::foreign_targets(files, layout)?;
    // A large image can have more foreign branches than this bounded view can
    // afford. Keep the first deterministic page and report the omitted count
    // to callers; uncaptured targets remain explicitly partial on lookup.
    let omitted = targets.len().saturating_sub(MAX_V3_FOREIGN_TARGETS);
    let mut images = BTreeSet::new();
    for target in targets.into_iter().take(MAX_V3_FOREIGN_TARGETS) {
        if let Some(index) = target.image_index
            && index != layout.index
        {
            images.insert(index);
        }
        for hop in target.hops {
            let mut bytes = [0_u8; dyld_code::STUB_BYTES];
            let length = if files.read_vm(hop.address, &mut bytes).is_ok() {
                dyld_code::STUB_BYTES
            } else if files.read_vm(hop.address, &mut bytes[..16]).is_ok() {
                16
            } else {
                continue;
            };
            plan_vm_range(files, plan, hop.address, length as u64)?;
            if let StubKind::GotLoad { slot } | StubKind::AuthGotLoad { slot } = hop.stub {
                plan_vm_range(files, plan, slot, 8)?;
            }
            if let Some((selector, _)) =
                dyld_code::decode_objc_stub(files.is_arm64(), hop.address, &bytes[..length])
            {
                let address = match selector {
                    SelectorAt::String(address) => Some(address),
                    SelectorAt::Reference(slot) => {
                        plan_vm_range(files, plan, slot, 8)?;
                        files
                            .resolved_pointer(slot)
                            .ok()
                            .map(|address| address & 0x00ff_ffff_ffff_ffff)
                    }
                };
                if let Some(address) = address
                    && let Some((_, mapping)) = files.mapping(address)
                {
                    let available = (mapping.address + mapping.size - address).min(4096);
                    plan_vm_range(files, plan, address, available)?;
                }
            }
        }
    }
    for index in images {
        let foreign = files.layout(index)?;
        let mut header = [0_u8; 32];
        files.read_vm(foreign.address, &mut header)?;
        let commands = u64::from(u32::from_le_bytes(header[20..24].try_into().unwrap()));
        ensure!(
            commands <= 256 * 1024,
            "foreign image load commands exceed V3 limit"
        );
        plan_vm_range(
            files,
            plan,
            foreign.address,
            commands + if foreign.is_64 { 32 } else { 28 },
        )?;
        if let Some((offset, size)) = foreign.exports_trie {
            plan_linkedit_range(files, &foreign, plan, offset as u64, size as u64)?;
        }
    }
    Ok((omitted, complete))
}

fn normalize_planned_ranges(ranges: &mut Vec<(u64, u64)>, source_size: u64) -> Result<u64> {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for &(offset, length) in ranges.iter() {
        let end = offset
            .checked_add(length)
            .context("sparse range overflows")?;
        ensure!(end <= source_size, "sparse range exceeds source size");
        if let Some((last_offset, last_length)) = merged.last_mut() {
            let last_end = *last_offset + *last_length;
            if offset <= last_end {
                *last_length = end.max(last_end) - *last_offset;
                continue;
            }
        }
        merged.push((offset, length));
    }
    let bytes = merged.iter().try_fold(0_u64, |total, &(_, length)| {
        total
            .checked_add(length)
            .context("sparse capture size overflows")
    })?;
    *ranges = merged;
    Ok(bytes)
}

struct SparsePlan {
    ranges: PlannedRanges,
    omitted_foreign_targets: usize,
    foreign_scan_complete: bool,
    omitted_objc_ro_bytes: u64,
    names_warnings: Vec<String>,
}

impl SparsePlan {
    fn captured_bytes(&self) -> u64 {
        let ranges = self.ranges.values().flatten();
        ranges.map(|(_, length)| length).sum()
    }
}

/// The V3 plan of an image with its Objective-C names, or without those that
/// lie outside of the image when they do not fit in the capture limits or in
/// `max_cache_bytes`.
fn plan_sparse_image(
    files: &DyldFiles,
    image_index: u64,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
) -> Result<SparsePlan> {
    let selected = selected_sources(files, image_index)?
        .context("selected image backing is incomplete for sparse selection")?;
    let mut names = objc_name_sources(files, image_index, &selected, max_input_bytes);
    if !names.blocks.is_empty() {
        let all = &selected | &names.files;
        if let Ok(mut plan) = plan_sparse_ranges(files, image_index, &all, &names.blocks)
            && max_cache_bytes.is_none_or(|limit| plan.captured_bytes() <= limit)
        {
            plan.names_warnings = names.warnings;
            return Ok(plan);
        }
        names.warnings.push(format!(
            "{} blocks with Objective-C names outside of the image are not pinned: they do not fit in the V3 capture budget or in max_cache_bytes",
            names.blocks.len()
        ));
    }
    let mut plan = plan_sparse_ranges(files, image_index, &selected, &[])?;
    plan.names_warnings = names.warnings;
    Ok(plan)
}

/// Conservative first V3 plan. The selected image's file-backed non-linkedit
/// segments are complete; shared linkedit tables, only the string blocks
/// referenced by its nlist entries, and `names` are captured. Cache-wide
/// global tables remain absent and must be reported as partial by readers.
fn plan_sparse_ranges(
    files: &DyldFiles,
    image_index: u64,
    selected: &BTreeSet<u32>,
    names: &[(u64, u64)],
) -> Result<SparsePlan> {
    let infos = files.files();
    let mut plan = PlannedRanges::new();
    let main = &infos[0];
    ensure!(
        main.size <= MAX_V3_MAIN_BYTES,
        "main cache exceeds V3 metadata limit"
    );
    plan_range(&mut plan, 0, 0, main.size)?;
    for info in &infos {
        if info.source_index != 0
            && (selected.contains(&info.source_index) || info.role == FileRole::Symbols)
        {
            plan_range(
                &mut plan,
                info.source_index,
                0,
                info.size.min(MAX_V3_HEADER_BYTES),
            )?;
            let mut input = files.clone_source_file(info.source_index)?;
            let inspection = dyld_cache::inspect_open_file(&mut input, 0, 0)?;
            for mapping in inspection.mappings_with_slide {
                if mapping.slide_info_file_size != 0 {
                    ensure!(
                        mapping.slide_info_file_size <= dyld_sparse::MAX_PACK_BYTES,
                        "V3 slide-info blob exceeds pack limit"
                    );
                    plan_range(
                        &mut plan,
                        info.source_index,
                        mapping.slide_info_file_offset,
                        mapping.slide_info_file_size,
                    )?;
                }
            }
        }
    }

    let inspected = files.inspect_image_on_open_files(image_index)?;
    ensure!(
        inspected.status == DyldCacheStatus::Complete,
        "selected image backing is incomplete for V3"
    );
    let mut omitted_objc_ro_bytes = 0_u64;
    for segment in inspected.segments {
        if segment.file_size == 0 || segment.name == "__LINKEDIT" {
            continue;
        }
        // Some system images advertise a very large Objective-C read-only
        // segment. A full 124 MiB copy would defeat the
        // bounded view; leave that segment unavailable instead of rejecting
        // the image's executable and per-image data ranges.
        if segment.name == "__OBJC_RO" && segment.file_size > MAX_V3_CAPTURE_BYTES {
            omitted_objc_ro_bytes = omitted_objc_ro_bytes
                .checked_add(segment.file_size)
                .context("omitted Objective-C segment size overflows")?;
            continue;
        }
        match segment.backing {
            DyldCacheBacking::Local { file_offset } => {
                plan_range(&mut plan, 0, file_offset, segment.file_size)?
            }
            DyldCacheBacking::Companion {
                source_index,
                file_offset,
            } => plan_range(&mut plan, source_index, file_offset, segment.file_size)?,
            _ => anyhow::bail!("selected image has uncertain V3 segment backing"),
        }
    }

    let layout = dyld_macho::parse_image(files, image_index)?;
    if let Some((offset, size)) = layout.exports_trie {
        plan_linkedit_range(files, &layout, &mut plan, offset as u64, size as u64)?;
    }
    if let Some((offset, size)) = layout.function_starts {
        plan_linkedit_range(files, &layout, &mut plan, offset as u64, size as u64)?;
    }
    if let Some(dysymtab) = layout.dysymtab {
        let length = u64::from(dysymtab.nindirectsyms) * 4;
        plan_linkedit_range(
            files,
            &layout,
            &mut plan,
            dysymtab.indirectsymoff as u64,
            length,
        )?;
    }
    if let Some(symtab) = layout.symtab {
        let width = if layout.is_64 { 16_u64 } else { 12_u64 };
        let length = u64::from(symtab.nsyms)
            .checked_mul(width)
            .context("image symtab overflows")?;
        ensure!(
            length <= MAX_V3_SYMTAB_BYTES,
            "image symtab exceeds V3 limit"
        );
        plan_linkedit_range(files, &layout, &mut plan, symtab.symoff as u64, length)?;
        if length != 0 && symtab.strsize != 0 {
            let address = layout.linkedit_address(symtab.symoff as u64, length)?;
            let table = files.read_vm_vec(address, length as usize)?;
            let mut blocks = BTreeSet::new();
            for entry in table.chunks_exact(width as usize) {
                let strx = u64::from(u32::from_le_bytes(entry[..4].try_into().unwrap()));
                if strx >= u64::from(symtab.strsize) {
                    continue;
                }
                let block = strx / V3_STRING_BLOCK;
                blocks.insert(block);
                if strx % V3_STRING_BLOCK + V3_MAX_NAME_BYTES > V3_STRING_BLOCK
                    && (block + 1) * V3_STRING_BLOCK < u64::from(symtab.strsize)
                {
                    blocks.insert(block + 1);
                }
            }
            for block in blocks {
                let start = block * V3_STRING_BLOCK;
                let length = V3_STRING_BLOCK.min(u64::from(symtab.strsize) - start);
                plan_linkedit_range(
                    files,
                    &layout,
                    &mut plan,
                    symtab.stroff as u64 + start,
                    length,
                )?;
            }
        }
    }
    for &(address, length) in names {
        plan_vm_range(files, &mut plan, address, length)?;
    }
    let (omitted_foreign_targets, foreign_scan_complete) =
        plan_foreign_dependencies(files, &layout, &mut plan)?;
    // Foreign branches may land in unrelated cache files. V3 deliberately
    // keeps only the already selected source family; the cache-aware reader
    // marks those unpinned targets partial while retaining covered names.
    plan.retain(|source_index, _| selected.contains(source_index) || *source_index == u32::MAX);

    let mut total = 0_u64;
    for info in &infos {
        if let Some(ranges) = plan.get_mut(&info.source_index) {
            total = total
                .checked_add(normalize_planned_ranges(ranges, info.size)?)
                .context("sparse capture size overflows")?;
        }
    }
    ensure!(
        total <= MAX_V3_CAPTURE_BYTES,
        "selected V3 ranges exceed capture limit"
    );
    Ok(SparsePlan {
        ranges: plan,
        omitted_foreign_targets,
        foreign_scan_complete,
        omitted_objc_ro_bytes,
        names_warnings: Vec::new(),
    })
}

fn sparse_coverage_warnings(
    files: &DyldFiles,
    omitted_files: usize,
    plan: &SparsePlan,
) -> Vec<String> {
    let &SparsePlan {
        omitted_foreign_targets,
        foreign_scan_complete,
        omitted_objc_ro_bytes,
        ..
    } = plan;
    let mut warnings = files.issues.clone();
    warnings.push("V3 pins selected ranges only; cache-wide tables and unplanned source offsets are unavailable and queries may be partial".to_owned());
    if omitted_foreign_targets != 0 {
        warnings.push(format!(
            "{} foreign targets exceed the V3 range-plan budget and are not pinned",
            if foreign_scan_complete {
                omitted_foreign_targets.to_string()
            } else {
                format!("at least {omitted_foreign_targets}")
            }
        ));
    }
    if !foreign_scan_complete {
        warnings.push(
            "the source foreign-target scan was incomplete before V3 range planning".to_owned(),
        );
    }
    if omitted_objc_ro_bytes != 0 {
        warnings.push(format!(
            "{omitted_objc_ro_bytes} bytes of the selected image's __OBJC_RO segment exceed the V3 capture budget and are not pinned"
        ));
    }
    warnings.extend(plan.names_warnings.iter().cloned());
    if omitted_files != 0 {
        warnings.push(format!("{omitted_files} cache family files are not pinned"));
    }
    warnings
}

/// Reconstruct truthful coverage warnings from the admitted original family
/// on a warm hit. The advisory warm record's warning text is never trusted.
#[allow(dead_code)]
pub(crate) fn current_sparse_coverage_warnings(
    files: &DyldFiles,
    image_index: u64,
    omitted_files: usize,
    sources: &[Arc<SparseSource>],
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
) -> Result<Vec<String>> {
    let plan = plan_sparse_image(files, image_index, max_input_bytes, max_cache_bytes)?;
    ensure!(
        plan.ranges.len() == sources.len(),
        "warm sparse source count differs from current range plan"
    );
    for source in sources {
        let manifest = source.manifest();
        let expected = plan
            .ranges
            .get(&manifest.source_index)
            .context("warm sparse source is absent from current range plan")?;
        let mut captured = manifest
            .ranges
            .iter()
            .map(|range| (range.source_offset, range.length))
            .collect::<Vec<_>>();
        normalize_planned_ranges(&mut captured, manifest.source_size)?;
        ensure!(
            captured == *expected,
            "warm sparse ranges differ from current range plan"
        );
    }
    Ok(sparse_coverage_warnings(files, omitted_files, &plan))
}

struct PreparedSparseSource {
    manifest: SparseManifest,
    packs: Vec<(String, Arc<[u8]>)>,
    copied_bytes: u64,
}

type SparseSourceWork<'a> = (File, &'a dyld_reader::CacheFileInfo, &'a [(u64, u64)]);

fn prepare_sparse_source(
    input: &File,
    info: &dyld_reader::CacheFileInfo,
    ranges: &[(u64, u64)],
) -> Result<PreparedSparseSource> {
    ensure!(
        input.metadata()?.len() == info.size,
        "cache source size changed during V3 selection"
    );
    let mut records = Vec::new();
    let mut pack = Vec::new();
    let mut pending: Vec<(u64, u64, u64)> = Vec::new();
    let mut copied = 0_u64;
    let mut packs: Vec<(String, Arc<[u8]>)> = Vec::new();
    let mut flush = |pack: &mut Vec<u8>, pending: &mut Vec<(u64, u64, u64)>| -> Result<()> {
        if pack.is_empty() {
            return Ok(());
        }
        let bytes: Arc<[u8]> = std::mem::take(pack).into();
        let id = format!("{:x}", Sha256::digest(&bytes));
        for &(source_offset, length, pack_offset) in pending.iter() {
            records.push(RangeRecord {
                source_offset,
                length,
                pack_sha256: id.clone(),
                pack_offset,
            });
        }
        packs.push((id, bytes));
        pending.clear();
        Ok(())
    };
    for &(offset, length) in ranges {
        let mut cursor = offset;
        let end = offset + length;
        while cursor < end {
            if pack.len() as u64 == dyld_sparse::MAX_PACK_BYTES {
                flush(&mut pack, &mut pending)?;
            }
            let count =
                (end - cursor).min(dyld_sparse::MAX_PACK_BYTES - pack.len() as u64) as usize;
            let pack_offset = pack.len() as u64;
            let start = pack.len();
            pack.resize(start + count, 0);
            dyld_reader::read_exact_at(input, cursor, &mut pack[start..])?;
            pending.push((cursor, count as u64, pack_offset));
            copied += count as u64;
            cursor += count as u64;
        }
    }
    flush(&mut pack, &mut pending)?;
    ensure!(!records.is_empty(), "sparse source has no captured ranges");
    let role = match info.role {
        FileRole::Main => SourceRole::Main,
        FileRole::Subcache => SourceRole::Subcache,
        FileRole::Symbols => SourceRole::Symbols,
    };
    let mut manifest = SparseManifest {
        magic: dyld_sparse::MAGIC.to_owned(),
        version: dyld_sparse::VERSION,
        source_index: info.source_index,
        source_role: role,
        source_uuid: info
            .uuid
            .as_ref()
            .map(|uuid| uuid.replace('-', "").to_ascii_lowercase()),
        source_size: info.size,
        source_sha256: "0".repeat(64),
        ranges: records,
    };
    let staged = packs
        .iter()
        .map(|(id, bytes)| (id.clone(), Arc::clone(bytes)))
        .collect();
    let source = SparseSource::from_pack_bytes(manifest.clone(), staged)?;
    manifest.source_sha256 = source.verified_original_digest(&mut input.try_clone()?)?;
    manifest.encode()?;
    Ok(PreparedSparseSource {
        manifest,
        packs,
        copied_bytes: copied,
    })
}

fn prepare_sparse_sources(work: &[SparseSourceWork<'_>]) -> Result<Vec<PreparedSparseSource>> {
    // Full-source SHA-256 remains mandatory for the V3 provenance ID. Hash
    // independent admitted backing files in parallel, but bound simultaneous
    // readers and return results in source-index order. Join every worker on
    // failure so no preparation is still running when the caller returns.
    let parallelism = std::thread::available_parallelism()
        .map_or(1, |count| count.get())
        .min(4);
    let mut prepared = Vec::with_capacity(work.len());
    for batch in work.chunks(parallelism) {
        let values = std::thread::scope(|scope| -> Result<Vec<PreparedSparseSource>> {
            let handles = batch
                .iter()
                .map(|(input, info, ranges)| {
                    scope.spawn(move || prepare_sparse_source(input, info, ranges))
                })
                .collect::<Vec<_>>();
            let mut values = Vec::with_capacity(handles.len());
            let mut failure = None;
            for handle in handles {
                match handle.join() {
                    Ok(Ok(value)) => values.push(value),
                    Ok(Err(error)) if failure.is_none() => failure = Some(error),
                    Err(_) if failure.is_none() => {
                        failure = Some(anyhow::anyhow!("sparse source worker panicked"));
                    }
                    _ => {}
                }
            }
            match failure {
                Some(error) => Err(error),
                None => Ok(values),
            }
        })?;
        prepared.extend(values);
    }
    Ok(prepared)
}

fn publish_prepared_source(
    root: &Path,
    prepared: PreparedSparseSource,
) -> Result<(VerifiedSparseSourceRef, u64, usize)> {
    let count = prepared.packs.len();
    for (expected_id, bytes) in &prepared.packs {
        let snapshot = native_view::publish(root, bytes)?;
        ensure!(
            snapshot.binary_id == *expected_id,
            "published sparse pack digest changed"
        );
    }
    let snapshot = native_view::publish(root, &prepared.manifest.encode()?)?;
    Ok((
        VerifiedSparseSourceRef(SparseSourceRef {
            source_index: prepared.manifest.source_index,
            source_sha256: prepared.manifest.source_sha256,
            manifest_id: snapshot.binary_id,
        }),
        prepared.copied_bytes,
        count,
    ))
}

#[derive(Debug, Serialize)]
pub struct OpenedSparseCacheImage {
    pub binary_id: String,
    pub descriptor_version: &'static str,
    pub image_index: u64,
    pub install_name: Option<String>,
    pub cache_binary_id: String,
    pub subcache_ids: Vec<String>,
    pub symbols_id: Option<String>,
    /// Original bytes captured into private in-memory range packs by this
    /// call. This does not claim net new disk use after pack deduplication.
    pub copied_bytes: u64,
    pub packs_staged: usize,
    pub captured_bytes: u64,
    pub source_files: usize,
    pub source_logical_bytes: u64,
    pub family_files: usize,
    pub family_bytes: u64,
    pub omitted_files: usize,
    pub warnings: Vec<String>,
}

/// Explicit opt-in V3 selection. No full backing file is copied into the
/// store; only bounded, verified ranges are published.
#[cfg(test)]
pub(crate) fn open_cache_image_sparse_with_limit(
    root: &Path,
    cache: &Path,
    selector: &str,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
    import_root: Option<ImportRoot<'_>>,
) -> Result<OpenedSparseCacheImage> {
    let files = open_cache_family(cache, import_root)?;
    open_sparse_cache_image_from_files(
        root,
        &files,
        selector,
        max_input_bytes,
        max_cache_bytes,
        import_root,
    )
}

pub(crate) fn open_sparse_cache_image_from_files(
    root: &Path,
    files: &DyldFiles,
    selector: &str,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
    import_root: Option<ImportRoot<'_>>,
) -> Result<OpenedSparseCacheImage> {
    let canonical = files.main_path();
    if let Some(opened) = crate::dyld_warm::probe(
        root,
        files,
        selector,
        max_input_bytes,
        max_cache_bytes,
        import_root,
    )? {
        return Ok(opened);
    }
    // Stamp the admitted handles before image selection/planning, not merely
    // before the final digest, so a mutable import cannot change versions
    // between layout inspection and range capture without being rejected.
    let initial_stamps = files
        .files()
        .into_iter()
        .map(|info| {
            let stamp = dyld_sparse::source_stamp(&files.clone_source_file(info.source_index)?)?;
            Ok((info.source_index, stamp))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let image = files.select_image(selector)?;
    let plan = plan_sparse_image(files, image.index, max_input_bytes, max_cache_bytes)?;
    let infos = files.files();
    let family = files.selection_footprint()?;
    let mut source_logical_bytes = 0_u64;
    let mut captured_bytes = 0_u64;
    for info in &infos {
        if let Some(ranges) = plan.ranges.get(&info.source_index) {
            ensure!(
                info.size <= max_input_bytes,
                "sparse source exceeds max_input_bytes"
            );
            source_logical_bytes = source_logical_bytes
                .checked_add(info.size)
                .context("source size overflows")?;
            captured_bytes = captured_bytes
                .checked_add(ranges.iter().map(|(_, len)| len).sum::<u64>())
                .context("capture size overflows")?;
        }
    }
    ensure!(
        captured_bytes <= MAX_V3_CAPTURE_BYTES,
        "sparse capture exceeds limit"
    );
    if let Some(limit) = max_cache_bytes {
        ensure!(
            captured_bytes <= limit,
            "sparse capture exceeds max_cache_bytes {limit}"
        );
    }
    let mut work = Vec::new();
    for info in &infos {
        if let Some(ranges) = plan.ranges.get(&info.source_index) {
            work.push((
                files.clone_source_file(info.source_index)?,
                info,
                ranges.as_slice(),
            ));
        }
    }
    work.sort_unstable_by_key(|(_, info, _)| info.source_index);
    ensure!(
        work.windows(2)
            .all(|pair| pair[0].1.source_index < pair[1].1.source_index),
        "duplicate sparse source index"
    );
    let prepared = prepare_sparse_sources(&work)?;
    let check_stamps = || -> Result<()> {
        // Planning can read family members that are later omitted from the
        // sparse pack. Reject mutation of any admitted source that could have
        // influenced the plan, including those omitted members.
        for source_index in initial_stamps.keys() {
            ensure!(
                dyld_sparse::source_stamp(&files.clone_source_file(*source_index)?)?
                    == initial_stamps[source_index],
                "cache source identity changed during V3 selection"
            );
        }
        Ok(())
    };
    check_stamps()?;
    // All admitted originals and captured bytes are checked before the first
    // durable pack is published, avoiding orphans on input validation errors.
    let mut refs = Vec::new();
    let mut copied_bytes = 0_u64;
    let mut packs_staged = 0_usize;
    for source in prepared {
        let (reference, copied, packs) = publish_prepared_source(root, source)?;
        refs.push(reference);
        copied_bytes += copied;
        packs_staged += packs;
    }
    refs.sort_unstable_by_key(|reference| reference.0.source_index);
    let (snapshot, view) = publish_sparse_descriptor(root, image.index, refs)?;
    // A descriptor is returned only if both native and cache-aware reopen
    // accept the durable packs after publication.
    native_view::ImageSource::resolve_in_store(root, &snapshot.path)?.open()?;
    let source_files = view.sparse_sources.len();
    let omitted_files = family.files.saturating_sub(source_files);
    let warnings = sparse_coverage_warnings(files, omitted_files, &plan);
    let opened = OpenedSparseCacheImage {
        binary_id: snapshot.binary_id,
        descriptor_version: "ZWDYV003",
        image_index: image.index,
        install_name: image.path,
        cache_binary_id: view.parent_binary_id.clone(),
        subcache_ids: view.subcache_ids.clone(),
        symbols_id: view.symbols_id.clone(),
        copied_bytes,
        packs_staged,
        captured_bytes,
        source_files,
        source_logical_bytes,
        family_files: family.files,
        family_bytes: family.bytes,
        omitted_files,
        warnings,
    };
    // The record is only an advisory shortcut. Selection has already
    // published and reopened the verified descriptor, so a record write
    // failure cannot invalidate this result.
    let _ = crate::dyld_warm::remember(
        root,
        canonical,
        selector,
        &opened,
        files,
        &view,
        &initial_stamps,
        import_root,
    );
    Ok(opened)
}

#[cfg(test)]
fn create_test_directory(path: &Path) {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path).unwrap();
}

#[cfg(test)]
#[test]
fn sparse_parallel_preparation_is_ordered_and_discards_failed_batch() {
    let scratch = std::env::temp_dir().join(format!(
        "zword-dyld-v3-parallel-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&scratch);
    create_test_directory(&scratch);
    let first = scratch.join("main");
    let second = scratch.join("subcache");
    std::fs::write(&first, b"first source").unwrap();
    std::fs::write(&second, b"second source").unwrap();
    let first_info = dyld_reader::CacheFileInfo {
        source_index: 0,
        role: FileRole::Main,
        path: first.to_string_lossy().into_owned(),
        size: 12,
        uuid: None,
    };
    let second_info = dyld_reader::CacheFileInfo {
        source_index: 1,
        role: FileRole::Subcache,
        path: second.to_string_lossy().into_owned(),
        size: 13,
        uuid: None,
    };
    let first_ranges = [(0, first_info.size)];
    let second_ranges = [(0, second_info.size)];
    let work = [
        (
            File::open(&first).unwrap(),
            &first_info,
            first_ranges.as_slice(),
        ),
        (
            File::open(&second).unwrap(),
            &second_info,
            second_ranges.as_slice(),
        ),
    ];
    let prepared = prepare_sparse_sources(&work).unwrap();
    assert_eq!(
        prepared
            .iter()
            .map(|source| source.manifest.source_index)
            .collect::<Vec<_>>(),
        [0, 1]
    );
    assert_eq!(
        prepared
            .iter()
            .map(|source| source.copied_bytes)
            .sum::<u64>(),
        25
    );
    let bad_ranges = [(0, second_info.size + 1)];
    let bad_work = [
        (
            File::open(&first).unwrap(),
            &first_info,
            first_ranges.as_slice(),
        ),
        (
            File::open(&second).unwrap(),
            &second_info,
            bad_ranges.as_slice(),
        ),
    ];
    assert!(prepare_sparse_sources(&bad_work).is_err());
    // Preparation cannot publish even a successful sibling's pack. The
    // selector publishes only after this helper returns a complete vector.
    assert!(!scratch.join("store").exists());
    std::fs::remove_dir_all(scratch).unwrap();
}

#[cfg(test)]
#[test]
fn sparse_descriptor_is_canonical_and_keeps_original_source_identities() {
    let id = |byte: char| byte.to_string().repeat(64);
    let sources = vec![
        SparseSourceRef {
            source_index: 0,
            source_sha256: id('a'),
            manifest_id: id('1'),
        },
        SparseSourceRef {
            source_index: 61,
            source_sha256: id('b'),
            manifest_id: id('2'),
        },
        SparseSourceRef {
            source_index: u32::MAX,
            source_sha256: id('c'),
            manifest_id: id('3'),
        },
    ];
    let encoded = encode_v3(2677, &sources).unwrap();
    let scratch = std::env::temp_dir().join(format!(
        "zword-dyld-v3-descriptor-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&scratch, &encoded).unwrap();
    let read_back = read(&scratch).unwrap().unwrap();
    assert_eq!(read_back.parent_binary_id, id('a'));
    assert_eq!(read_back.subcache_ids, [id('b')]);
    assert_eq!(read_back.symbols_id, Some(id('c')));
    assert_eq!(read_back.sparse_sources, sources);
    let mut noncanonical = encoded;
    noncanonical.push(b' ');
    std::fs::write(&scratch, noncanonical).unwrap();
    assert!(read(&scratch).is_err());
    std::fs::remove_file(scratch).unwrap();
}

#[cfg(test)]
#[test]
fn sparse_descriptor_rejects_duplicate_or_reordered_source_indices() {
    let source = |index| SparseSourceRef {
        source_index: index,
        source_sha256: "a".repeat(64),
        manifest_id: "b".repeat(64),
    };
    assert!(v3_view(1, vec![source(1)]).is_err());
    assert!(v3_view(1, vec![source(0), source(1), source(1)]).is_err());
    assert!(v3_view(1, vec![source(0), source(2), source(1)]).is_err());
    assert!(v3_view(1, vec![source(0), source(129)]).is_err());
}

#[cfg(test)]
#[test]
fn sparse_view_enforces_one_budget_across_all_sources() {
    let root = std::env::temp_dir().join(format!(
        "zword-dyld-v3-budget-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    create_test_directory(&root);
    let pack = native_view::publish(&root, b"sixsix").unwrap();
    let mut refs = Vec::new();
    for (source_index, source_role) in [(0, SourceRole::Main), (1, SourceRole::Subcache)] {
        let manifest = SparseManifest {
            magic: dyld_sparse::MAGIC.to_owned(),
            version: dyld_sparse::VERSION,
            source_index,
            source_role,
            source_uuid: None,
            source_size: 6,
            source_sha256: "a".repeat(64),
            ranges: vec![RangeRecord {
                source_offset: 0,
                length: 6,
                pack_sha256: pack.binary_id.clone(),
                pack_offset: 0,
            }],
        };
        let snapshot = native_view::publish(&root, &manifest.encode().unwrap()).unwrap();
        refs.push(SparseSourceRef {
            source_index,
            source_sha256: manifest.source_sha256,
            manifest_id: snapshot.binary_id,
        });
    }
    let view = v3_view(1, refs).unwrap();
    assert!(
        resolve_sparse_sources_with_budget(&view, 10, |id| store::open_snapshot(&root, id))
            .err()
            .unwrap()
            .to_string()
            .contains("memory limit")
    );
    assert_eq!(
        resolve_sparse_sources_with_budget(&view, 12, |id| store::open_snapshot(&root, id))
            .unwrap()
            .iter()
            .map(|source| source.resident_pack_bytes())
            .sum::<u64>(),
        12
    );
    std::fs::remove_dir_all(root).unwrap();
}

#[cfg(test)]
#[test]
fn sparse_selection_reopens_synthetic_split_cache_without_original_paths() {
    use test_builder::{Arch, Slide, Spec, T1, build};

    let scratch = std::env::temp_dir().join(format!(
        "zword-dyld-v3-select-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&scratch);
    let imports = scratch.join("imports");
    let store_root = scratch.join("store");
    create_test_directory(&imports);
    let main = build(&Spec::new(Arch::Arm64e, Slide::V5).split())
        .write(&imports, "dyld_shared_cache_test");
    let originals = DyldFiles::open(&main).unwrap();
    let companions = originals
        .subcache_paths()
        .into_iter()
        .map(|(_, path)| path)
        .collect::<Vec<_>>();
    let expected = Image::open_dyld_image(&main, 1, &companions)
        .unwrap()
        .read_mapped_bytes(T1, 4)
        .unwrap();
    let opened =
        open_cache_image_sparse_with_limit(&store_root, &main, "1", u64::MAX, None, None).unwrap();
    assert_eq!(opened.descriptor_version, "ZWDYV003");
    assert!(opened.copied_bytes > 0 && opened.copied_bytes <= opened.source_logical_bytes);
    let snapshot = store::open_snapshot(&store_root, &opened.binary_id).unwrap();
    std::fs::remove_dir_all(&imports).unwrap();
    let image = native_view::ImageSource::resolve_in_store(&store_root, &snapshot)
        .unwrap()
        .open()
        .unwrap();
    assert_eq!(image.read_mapped_bytes(T1, 4).unwrap(), expected);
    std::fs::remove_dir_all(scratch).unwrap();
}

#[cfg(test)]
#[test]
fn sparse_selection_captures_the_shared_objective_c_strings() {
    use test_builder::{Arch, META_METHOD, METHOD, Slide, Spec, build};

    let scratch = std::env::temp_dir().join(format!(
        "zword-dyld-v3-names-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&scratch);
    let imports = scratch.join("imports");
    let store_root = scratch.join("store");
    create_test_directory(&imports);
    let main = build(&Spec::new(Arch::Arm64e, Slide::V5).shared_names())
        .write(&imports, "dyld_shared_cache_test");
    let opened =
        open_cache_image_sparse_with_limit(&store_root, &main, "1", u64::MAX, None, None).unwrap();
    // The main file, .01, .02 and .04 of five.
    assert_eq!((opened.source_files, opened.omitted_files), (4, 1));
    let snapshot = store::open_snapshot(&store_root, &opened.binary_id).unwrap();
    let image = native_view::ImageSource::resolve_in_store(&store_root, &snapshot)
        .unwrap()
        .open()
        .unwrap();
    let read = crate::dyld_meta::read_image(&image)
        .unwrap()
        .unwrap()
        .unwrap();
    let class = &read.objc.classes[0];
    assert_eq!(
        class.name.as_deref(),
        Some("FooClass"),
        "{:?}",
        class.problems
    );
    let view = image.dyld_cache_view().unwrap();
    let (names, partial) = crate::dyld_objc::method_names(&view.files, &view.layout, 100).unwrap();
    assert_eq!(
        names,
        [
            (METHOD, "-[FooClass doThing]".to_owned()),
            (META_METHOD, "+[FooClass init]".to_owned())
        ]
    );
    assert_eq!(partial, None);
    drop(image);
    std::fs::remove_dir_all(scratch).unwrap();
}

#[cfg(test)]
#[test]
fn sparse_cli_selection_is_explicit_and_leaves_v2_default() {
    use test_builder::{Arch, Slide, Spec, build};

    let scratch = std::env::temp_dir().join(format!(
        "zword-dyld-v3-cli-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&scratch);
    create_test_directory(&scratch);
    let main = build(&Spec::new(Arch::Arm64e, Slide::V5).split())
        .write(&scratch, "dyld_shared_cache_test");
    let query = crate::dyld_cli::DyldQuery {
        image: Some("1".to_owned()),
        ..Default::default()
    };
    let v2 = crate::dyld_cli::select(&scratch.join("v2"), &main, &query, u64::MAX).unwrap();
    let v2_path =
        store::open_snapshot(&scratch.join("v2"), v2["binary_id"].as_str().unwrap()).unwrap();
    assert!(std::fs::read(v2_path).unwrap().starts_with(MAGIC_V2));
    let v3 = crate::dyld_cli::select(
        &scratch.join("v3"),
        &main,
        &crate::dyld_cli::DyldQuery {
            sparse: true,
            ..query
        },
        u64::MAX,
    )
    .unwrap();
    let v3_path =
        store::open_snapshot(&scratch.join("v3"), v3["binary_id"].as_str().unwrap()).unwrap();
    assert!(std::fs::read(v3_path).unwrap().starts_with(MAGIC_V3));
    assert_eq!(v3["descriptor_version"], "ZWDYV003");
    assert_eq!(v3["status"], "partial");
    assert!(v3["copied_bytes"].as_u64().unwrap() > 0);
    std::fs::remove_dir_all(scratch).unwrap();
}

#[cfg(test)]
#[path = "../tests/dyld_builder/mod.rs"]
mod test_builder;

#[cfg(all(test, unix))]
#[test]
fn selected_reader_keeps_inspection_and_import_on_opened_bytes_after_path_swap() {
    use std::os::unix::fs::symlink;

    use test_builder::{Arch, Slide, Spec, build};

    let scratch = std::env::temp_dir().join(format!(
        "zword-dyld-held-fd-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let _ = std::fs::remove_dir_all(&scratch);
    let imports = scratch.join("imports");
    let outside = scratch.join("outside");
    let store_root = scratch.join("store");
    create_test_directory(&imports);
    create_test_directory(&outside);
    let main = build(&Spec::new(Arch::Arm64e, Slide::V5).split())
        .write(&imports, "dyld_shared_cache_test");
    let root = imports.canonicalize().unwrap();
    let files = DyldFiles::open_with_import_root(&main, &root).unwrap();
    let companion = files
        .subcache_paths()
        .into_iter()
        .find(|(index, _)| *index == 1)
        .unwrap()
        .1;
    let expected = std::fs::read(&companion).unwrap();
    let moved = imports.join("saved-companion");
    std::fs::rename(&companion, &moved).unwrap();
    let outside_file = outside.join("replacement");
    std::fs::write(&outside_file, b"outside the import root").unwrap();
    symlink(&outside_file, &companion).unwrap();

    let inspection = files.inspect_image_on_open_files(1).unwrap();
    assert_eq!(inspection.status, DyldCacheStatus::Complete);
    let target = onecall::import_open_file(
        &store_root,
        &companion,
        files.clone_source_file(1).unwrap(),
        u64::MAX,
    )
    .unwrap();
    let saved = store::open_snapshot(&store_root, &target.binary_id).unwrap();
    assert_eq!(std::fs::read(saved).unwrap(), expected);
    assert_ne!(expected, std::fs::read(outside_file).unwrap());
    std::fs::remove_dir_all(scratch).unwrap();
}

/// Open the image `selector` names (index, install name, basename, or a
/// unique substring) in the cache at `cache`, importing only files backing
/// its segments plus the main cache and optional `.symbols`, and pin a
/// cache-aware view. A later call with unchanged files reuses saved digests.
pub fn open_cache_image(
    root: &Path,
    cache: &Path,
    selector: &str,
    max_input_bytes: u64,
) -> Result<OpenedCacheImage> {
    let files = open_cache_family(cache, None)?;
    open_cache_image_from_files(root, &files, selector, max_input_bytes, None)
}

pub(crate) fn open_cache_family(
    cache: &Path,
    import_root: Option<ImportRoot<'_>>,
) -> Result<DyldFiles> {
    match import_root {
        Some(policy) => DyldFiles::open_with_policy(cache, policy),
        None => {
            let canonical = cache
                .canonicalize()
                .with_context(|| format!("opening {}", cache.display()))?;
            DyldFiles::open(&canonical)
        }
    }
}

/// The companions a V2 view of an image pins, besides the main cache and any
/// `.symbols` file.
pub(crate) struct PinnedCompanions {
    pub files: Vec<(u32, PathBuf)>,
    /// Uncertain backing metadata made that the whole available family.
    pub full_family: bool,
    pub names_warnings: Vec<String>,
}

/// The companions a V2 view of `image_index` pins: the files of its segments
/// and those with the names of its Objective-C classes. The latter stay out
/// when one has more than `max_input_bytes` or they do not fit in
/// `max_cache_bytes`, which only a copy has. A copy and a selection in place
/// that pin the same files publish the same descriptor.
pub(crate) fn v2_pinned_companions(
    files: &DyldFiles,
    image_index: u64,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
) -> Result<PinnedCompanions> {
    let mut selected = selected_sources(files, image_index)?;
    let mut names_warnings = Vec::new();
    if let Some(selected) = &mut selected {
        let names = objc_name_sources(files, image_index, selected, max_input_bytes);
        names_warnings = names.warnings;
        let all = &*selected | &names.files;
        let bytes = |sources: &BTreeSet<u32>| {
            let infos = files.files();
            let pinned = infos.iter().filter(|info| {
                info.role == FileRole::Symbols || sources.contains(&info.source_index)
            });
            pinned.map(|info| info.size).sum::<u64>()
        };
        if max_cache_bytes.is_none_or(|limit| bytes(&all) <= limit) {
            *selected = all;
        } else if all.len() != selected.len() {
            names_warnings.push(format!(
                "{} cache files ({} bytes) with Objective-C names of the image are not pinned: they do not fit in max_cache_bytes",
                all.len() - selected.len(),
                bytes(&all) - bytes(selected)
            ));
        }
    }
    let companions = files
        .subcache_paths()
        .into_iter()
        .filter(|(source_index, _)| {
            selected
                .as_ref()
                .is_none_or(|sources| sources.contains(source_index))
        })
        .collect();
    Ok(PinnedCompanions {
        files: companions,
        full_family: selected.is_none(),
        names_warnings,
    })
}

pub(crate) fn v2_selection_warnings(
    warnings: &mut Vec<String>,
    files: &DyldFiles,
    pinned: &PinnedCompanions,
    omitted_files: usize,
) {
    if files.architecture == dyld_cache::ARM64E_X1 {
        // The descriptor reopens only pinned sources. For x1, report
        // intentional omissions separately from actual family issues.
        if omitted_files != 0 {
            warnings.retain(|issue| issue != dyld_reader::INCOMPLETE_COMPANIONS);
        }
        let view: BTreeSet<_> = warnings.iter().map(String::as_str).collect();
        let additional: Vec<_> = files
            .issues
            .iter()
            .filter(|issue| !view.contains(issue.as_str()))
            .cloned()
            .collect();
        warnings.extend(additional);
    } else {
        warnings.extend(files.issues.iter().cloned());
    }
    warnings.extend(pinned.names_warnings.iter().cloned());
    if pinned.full_family {
        warnings.push(
            "selected image backing metadata was incomplete; pinned the full available cache family"
                .to_owned(),
        );
    }
    if omitted_files != 0 {
        warnings.push(format!(
            "{omitted_files} cache family files are not pinned: cache-wide names, cross-image targets, or pointers into them may be unavailable"
        ));
    }
}

pub(crate) fn open_cache_image_from_files(
    root: &Path,
    files: &DyldFiles,
    selector: &str,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
) -> Result<OpenedCacheImage> {
    let canonical = files.main_path();
    let image = files.select_image(selector)?;
    let pinned = v2_pinned_companions(files, image.index, max_input_bytes, max_cache_bytes)?;
    let family = files.selection_footprint()?;
    let mut footprint_bytes = files.clone_source_file(0)?.metadata()?.len();
    for (source_index, _) in &pinned.files {
        footprint_bytes = footprint_bytes
            .checked_add(files.clone_source_file(*source_index)?.metadata()?.len())
            .context("selected dyld cache bytes exceed u64")?;
    }
    if files.symbols_path().is_some() {
        footprint_bytes = footprint_bytes
            .checked_add(files.clone_source_file(u32::MAX)?.metadata()?.len())
            .context("selected dyld cache bytes exceed u64")?;
    }
    let footprint_files = 1 + pinned.files.len() + usize::from(files.symbols_path().is_some());
    if let Some(limit) = max_cache_bytes {
        ensure!(
            footprint_bytes <= limit,
            "dyld image selection pins {footprint_files} verified cache files ({footprint_bytes} bytes), exceeding max_cache_bytes {limit}. Use image to check the selected image's backing files.",
        );
    }
    let mut imported = 0;
    let mut imported_bytes = 0_u64;
    let mut cache_files = 0;
    let mut cache_bytes = 0_u64;
    let mut import = |source_index: u32, path: &Path| -> Result<(String, PathBuf)> {
        let file = files.clone_source_file(source_index)?;
        let size = file.metadata()?.len();
        let limit = if let Some(limit) = max_cache_bytes {
            ensure!(
                size <= limit.saturating_sub(cache_bytes),
                "dyld cache family grew beyond max_cache_bytes {limit} during selection"
            );
            max_input_bytes.min(size)
        } else {
            max_input_bytes
        };
        let target = onecall::import_open_file_streaming(root, path, file, limit)?;
        imported += usize::from(target.imported);
        if target.imported {
            imported_bytes = imported_bytes.saturating_add(size);
        }
        cache_files += 1;
        cache_bytes = cache_bytes.saturating_add(size);
        let snapshot = match target.snapshot {
            Some(snapshot) => snapshot,
            // A sampled path record verifies the source, not the stored
            // object. Verify the object against its content ID before using
            // it to parse or publish a selected view.
            None => store::open_snapshot(root, &target.binary_id)?,
        };
        Ok((target.binary_id, snapshot))
    };
    let (cache_id, cache_snapshot) = import(0, canonical)?;
    let mut companions = Vec::new();
    for (source_index, path) in &pinned.files {
        companions.push(import(*source_index, path)?);
    }
    let symbols = match files.symbols_path() {
        Some(path) => Some(import(u32::MAX, path)?),
        None => None,
    };
    let (snapshot, view, mut warnings) = select_cache_aware(
        root,
        &cache_snapshot,
        &cache_id,
        image.index,
        &companions,
        symbols,
    )?;
    let omitted_files = family.files.saturating_sub(cache_files);
    v2_selection_warnings(&mut warnings, files, &pinned, omitted_files);
    Ok(OpenedCacheImage {
        binary_id: snapshot.binary_id,
        snapshot: snapshot.path,
        image_index: image.index,
        install_name: image.path,
        cache_binary_id: view.parent_binary_id,
        subcache_ids: view.subcache_ids,
        symbols_id: view.symbols_id,
        imported,
        imported_bytes,
        cache_files,
        cache_bytes,
        family_files: family.files,
        family_bytes: family.bytes,
        omitted_files,
        warnings,
    })
}
