use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::{BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    path::Path,
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::android_resources::MAX_PAGE_ROWS;
use crate::{
    android_resources::{
        self, MAX_INPUT_BYTES, MAX_PAGE_BYTES, MAX_ROWS, ResourceRecord, ResourceRow,
        ResourceSummary,
    },
    dex_store::{checked_file, digest},
    semantic_pack::{self, ManifestCache},
    store::{self, Materialization},
    sweep_results::open_checked_lock,
};

const FORMAT: &str = "android_resources";
const PACK_NAME: &str = "android-resources-v1.zwp";
const SCHEMA_VERSION: u32 = 1;
const MANIFEST_DIGEST_BYTES: u64 = 32;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_PAYLOAD_BYTES: u64 = 1024 * 1024 * 1024;
const PAYLOAD_BASE_BYTES: u64 = 16 * 1024 * 1024;
const PAYLOAD_INPUT_MULTIPLIER: u64 = 48;
const LOOKUP_FORMAT: &str = "android_resource_lookup_v1";
const LOOKUP_BLOCK_ROWS: usize = 256;
const LOOKUP_RECORD_BYTES: usize = 12;

static MANIFEST_CACHE: ManifestCache<Manifest> = ManifestCache::new(8 * 1024 * 1024);
static LOOKUP_CACHE: ManifestCache<LookupManifest> = ManifestCache::new(2 * 1024 * 1024);

#[derive(Debug, Serialize)]
pub struct Page {
    pub schema_version: u32,
    pub binary_id: String,
    pub resource_id: String,
    pub source_size: usize,
    pub summary: ResourceSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_id: Option<String>,
    pub row_count: usize,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub rows: Vec<ResourceRow>,
}

#[derive(Debug, Serialize)]
pub struct Summary {
    pub schema_version: u32,
    pub binary_id: String,
    pub resource_id: String,
    pub source_size: usize,
    pub summary: ResourceSummary,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin_id: Option<String>,
    pub row_count: usize,
}

#[derive(Debug, Serialize)]
pub struct LookupPage {
    #[serde(flatten)]
    pub artifact: Summary,
    pub numeric_id: u32,
    pub match_count: usize,
    pub offset: usize,
    pub next_offset: Option<usize>,
    pub rows: Vec<LookupRow>,
    pub configurations: Vec<LookupRow>,
}

#[derive(Debug, Serialize)]
pub struct LookupRow {
    pub row_index: usize,
    #[serde(flatten)]
    pub row: ResourceRow,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    format: String,
    schema_version: u32,
    binary_id: String,
    summary: ResourceSummary,
    row_count: usize,
    blocks: Vec<Block>,
}

#[derive(Serialize, Deserialize)]
struct Block {
    first: usize,
    count: usize,
    offset: u64,
    length: usize,
    sha256: String,
}

struct OpenedPack {
    file: File,
    manifest: Arc<Manifest>,
    id: String,
    block: Option<(usize, Vec<u8>)>,
}

#[derive(Deserialize, Serialize)]
struct LookupManifest {
    format: String,
    resource_id: String,
    source_rows: usize,
    count: usize,
    blocks: Vec<LookupBlock>,
}

#[derive(Deserialize, Serialize)]
struct LookupBlock {
    first: u32,
    last: u32,
    sha256: String,
}

#[derive(Clone, Copy)]
struct LookupPointer {
    numeric_id: u32,
    row: u32,
    configuration: u32,
}

struct LookupIndex {
    file: File,
    manifest: Arc<LookupManifest>,
    blocks: Vec<(usize, Vec<LookupPointer>)>,
}

#[derive(Deserialize)]
struct LookupScanRow {
    kind: LookupScanKind,
    offset: usize,
    resource_id: Option<u32>,
    config_offset: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum LookupScanKind {
    TypeConfiguration,
    Entry,
    BagItem,
    #[serde(other)]
    Other,
}

pub fn page(
    root: &Path,
    binary_id: &str,
    resource_id: Option<&str>,
    origin_id: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<Page> {
    let (mut pack, origin_id) = open(root, binary_id, resource_id, origin_id, offset, limit)?;
    pack.page(origin_id.as_deref(), offset, limit)
}

pub fn visit_pages(
    root: &Path,
    binary_id: &str,
    resource_id: Option<&str>,
    origin_id: Option<&str>,
    offset: usize,
    limit: usize,
    mut visit: impl FnMut(Page) -> Result<()>,
) -> Result<()> {
    let (mut pack, origin_id) = open(root, binary_id, resource_id, origin_id, offset, limit)?;
    let mut cursor = Some(offset);
    while let Some(offset) = cursor {
        let page = pack.page(origin_id.as_deref(), offset, limit)?;
        cursor = page.next_offset;
        visit(page)?;
    }
    Ok(())
}

pub fn summary(
    root: &Path,
    binary_id: &str,
    resource_id: Option<&str>,
    origin_id: Option<&str>,
) -> Result<Summary> {
    let (pack, origin_id) = open(root, binary_id, resource_id, origin_id, 0, 1)?;
    Ok(pack.summary(origin_id))
}

pub fn lookup(
    root: &Path,
    binary_id: &str,
    resource_id: Option<&str>,
    origin_id: Option<&str>,
    numeric_id: u32,
    offset: usize,
    limit: usize,
) -> Result<LookupPage> {
    lookup_page(
        root,
        binary_id,
        resource_id,
        origin_id,
        numeric_id,
        offset,
        limit,
        None,
    )
    .map(|(page, _)| page)
}

pub fn lookup_with_reply_budget(
    root: &Path,
    binary_id: &str,
    resource_id: Option<&str>,
    origin_id: Option<&str>,
    numeric_id: u32,
    offset: usize,
    limit: usize,
    budget: usize,
) -> Result<(LookupPage, Option<usize>)> {
    lookup_page(
        root,
        binary_id,
        resource_id,
        origin_id,
        numeric_id,
        offset,
        limit,
        Some(budget),
    )
}

fn cursor_bytes(next: Option<usize>) -> usize {
    next.map_or("null".len(), |offset| {
        offset.checked_ilog10().unwrap_or(0) as usize + 1
    })
}

fn lookup_page(
    root: &Path,
    binary_id: &str,
    resource_id: Option<&str>,
    origin_id: Option<&str>,
    numeric_id: u32,
    offset: usize,
    limit: usize,
    budget: Option<usize>,
) -> Result<(LookupPage, Option<usize>)> {
    let (mut pack, origin_id) = open(root, binary_id, resource_id, origin_id, offset, limit)?;
    let mut index = open_lookup(root, &mut pack)?;
    let range = index.matches(numeric_id)?;
    let match_count = range.len();
    ensure!(
        offset <= match_count,
        "Android resource lookup offset exceeds its match count"
    );
    let limit = limit.min(match_count - offset);
    let mut page = LookupPage {
        artifact: pack.summary(origin_id),
        numeric_id,
        match_count,
        offset,
        next_offset: None,
        rows: Vec::new(),
        configurations: Vec::new(),
    };
    let mut seen_configurations = BTreeMap::new();
    let mut reply_bytes = serde_json::to_vec(&page)?.len() - cursor_bytes(None);
    let mut page_bytes = reply_bytes + cursor_bytes(Some(MAX_ROWS));
    let cursor = range.start + offset;
    let pointers = index.pointers(cursor, limit)?;
    for pointer in pointers {
        let row = pack.indexed_row(pointer.row as usize)?;
        let (row_id, config_offset) = resource_binding(&row.row)
            .context("Android resource lookup refers to a non-entry row")?;
        ensure!(
            row_id == numeric_id,
            "Android resource lookup row ID differs"
        );
        let config_index = pointer.configuration as usize;
        let config = if let Some(&known_offset) = seen_configurations.get(&config_index) {
            ensure!(
                known_offset == config_offset,
                "Android resource lookup configuration offset differs"
            );
            None
        } else {
            let config = pack.indexed_row(config_index)?;
            ensure!(
                matches!(config.row.record, ResourceRecord::TypeConfiguration { .. }),
                "Android resource lookup refers to a non-configuration row"
            );
            ensure!(
                config.row.offset == config_offset,
                "Android resource lookup configuration offset differs"
            );
            seen_configurations.insert(config_index, config_offset);
            Some(config)
        };
        let row_bytes = serde_json::to_vec(&row)?.len();
        let mut group_bytes = row_bytes + usize::from(!page.rows.is_empty());
        page_bytes += row_bytes + 1;
        if let Some(config) = &config {
            let config_bytes = serde_json::to_vec(config)?.len();
            group_bytes += config_bytes + usize::from(!page.configurations.is_empty());
            page_bytes += config_bytes + 1;
        }
        if page_bytes > MAX_PAGE_BYTES {
            ensure!(
                !page.rows.is_empty(),
                "Android resource lookup row exceeds the page byte limit"
            );
            break;
        }
        let next = offset + page.rows.len() + 1;
        let required =
            reply_bytes + group_bytes + cursor_bytes((next < match_count).then_some(next));
        if budget.is_some_and(|budget| required > budget) {
            if page.rows.is_empty() {
                return Ok((page, Some(required)));
            }
            break;
        }
        reply_bytes += group_bytes;
        page.rows.push(row);
        page.configurations.extend(config);
    }
    let next = offset + page.rows.len();
    page.next_offset = (next < match_count).then_some(next);
    let required = reply_bytes + cursor_bytes(page.next_offset);
    let required = budget.filter(|&budget| required > budget).map(|_| required);
    Ok((page, required))
}

fn resource_binding(row: &ResourceRow) -> Option<(u32, usize)> {
    match &row.record {
        ResourceRecord::Entry { entry } => Some((entry.resource_id, entry.config_offset)),
        ResourceRecord::BagItem {
            resource_id,
            config_offset,
            ..
        } => Some((*resource_id, *config_offset)),
        _ => None,
    }
}

fn open(
    root: &Path,
    binary_id: &str,
    resource_id: Option<&str>,
    origin_id: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<(OpenedPack, Option<String>)> {
    store::validate_binary_id(binary_id)?;
    if let Some(id) = resource_id {
        store::validate_binary_id(id)?;
    }
    ensure!(
        (1..=MAX_PAGE_ROWS).contains(&limit),
        "invalid Android resource page row limit",
    );
    ensure!(
        offset <= MAX_ROWS,
        "Android resource offset exceeds the row limit"
    );
    let binary_id = binary_id.to_ascii_lowercase();
    let origin_id = origin_id
        .map(|id| -> Result<_> {
            let entry = store::read_child_origin(root, id)?;
            ensure!(
                entry.get("binary_id").and_then(serde_json::Value::as_str)
                    == Some(binary_id.as_str()),
                "origin ID belongs to a different binary",
            );
            Ok(id.to_ascii_lowercase())
        })
        .transpose()?;
    let directory = store::object_directory(root, &binary_id, false)?;
    let path = directory.join(PACK_NAME);
    let pack = if resource_id.is_some() {
        open_pack(root, &path, &binary_id)?
            .context("pinned Android resource index is unavailable")?
    } else {
        let lock = open_checked_lock(&path.with_extension("lock"))?;
        lock.lock()?;
        match open_pack(root, &path, &binary_id)? {
            Some(pack) => {
                store::sync_store_path(root, &directory)?;
                pack
            }
            None => {
                build(root, &path, &binary_id)?;
                open_pack(root, &path, &binary_id)?
                    .context("published Android resource index is unavailable")?
            }
        }
    };
    ensure!(
        resource_id.is_none_or(|id| id.eq_ignore_ascii_case(&pack.id)),
        "Android resource index does not match the requested pin",
    );
    ensure!(
        offset <= pack.manifest.row_count,
        "Android resource offset exceeds row count"
    );
    Ok((pack, origin_id))
}

impl OpenedPack {
    fn summary(&self, origin_id: Option<String>) -> Summary {
        Summary {
            schema_version: SCHEMA_VERSION,
            binary_id: self.manifest.binary_id.clone(),
            resource_id: self.id.clone(),
            source_size: self.manifest.summary.input_size,
            summary: self.manifest.summary.clone(),
            origin_id,
            row_count: self.manifest.row_count,
        }
    }

    fn rows(&mut self, offset: usize, limit: usize) -> Result<Vec<ResourceRow>> {
        let manifest = &self.manifest;
        if offset == manifest.row_count {
            return Ok(Vec::new());
        }
        let index = manifest
            .blocks
            .partition_point(|block| block.first <= offset)
            - 1;
        let block = &manifest.blocks[index];
        if self
            .block
            .as_ref()
            .is_none_or(|(cached, _)| *cached != index)
        {
            self.block = Some((index, read_block(&mut self.file, block)?));
        }
        let (_, bytes) = self.block.as_ref().expect("loaded resource block");
        read_rows(
            bytes,
            offset - block.first,
            limit,
            manifest.summary.input_size,
        )
    }

    fn indexed_row(&mut self, row_index: usize) -> Result<LookupRow> {
        let row = self
            .rows(row_index, 1)?
            .pop()
            .context("Android resource lookup row is unavailable")?;
        Ok(LookupRow { row_index, row })
    }

    fn page(&mut self, origin_id: Option<&str>, offset: usize, limit: usize) -> Result<Page> {
        let rows = self.rows(offset, limit)?;
        let manifest = &self.manifest;
        let next = offset + rows.len();
        Ok(Page {
            schema_version: SCHEMA_VERSION,
            binary_id: manifest.binary_id.clone(),
            resource_id: self.id.clone(),
            source_size: manifest.summary.input_size,
            summary: manifest.summary.clone(),
            origin_id: origin_id.map(str::to_owned),
            row_count: manifest.row_count,
            offset,
            next_offset: (next < manifest.row_count).then_some(next),
            rows,
        })
    }
}

fn open_pack(root: &Path, path: &Path, binary_id: &str) -> Result<Option<OpenedPack>> {
    let Some(mut file) = open_saved(root, path)? else {
        return Ok(None);
    };
    let (id, manifest) = verified_manifest(
        &mut file,
        MAX_PAYLOAD_BYTES,
        &MANIFEST_CACHE,
        decode_manifest,
    )?;
    ensure!(
        manifest.binary_id == binary_id,
        "Android resource index belongs to a different binary"
    );
    Ok(Some(OpenedPack {
        file,
        manifest,
        id,
        block: None,
    }))
}

fn open_saved(root: &Path, path: &Path) -> Result<Option<File>> {
    match checked_file(path, OpenOptions::new().read(true)) {
        Ok(file) => {
            store::trust::admit_local_cached_file(root, path, &file)?;
            Ok(Some(file))
        }
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

fn verified_manifest<T>(
    file: &mut File,
    max_payload: u64,
    cache: &ManifestCache<T>,
    decode: impl FnOnce(&[u8], u64) -> Result<T>,
) -> Result<(String, Arc<T>)> {
    let (manifest_offset, encoded) = semantic_pack::read_manifest(file, MAX_MANIFEST_BYTES)?;
    let payload = manifest_offset
        .checked_sub(MANIFEST_DIGEST_BYTES)
        .context("Android resource index has no manifest digest")?;
    ensure!(
        payload <= max_payload,
        "Android resource index exceeds its payload byte limit"
    );
    let mut saved = [0; MANIFEST_DIGEST_BYTES as usize];
    file.seek(SeekFrom::Start(payload))?;
    file.read_exact(&mut saved)?;
    let id = crate::analysis::hex(&saved);
    let manifest = cache.get_or_decode(&id, payload, encoded, |bytes| {
        ensure!(
            Sha256::digest(bytes)[..] == saved,
            "Android resource manifest digest mismatch"
        );
        decode(bytes, payload)
    })?;
    Ok((id, manifest))
}

fn decode_manifest(encoded: &[u8], payload: u64) -> Result<Manifest> {
    let manifest: Manifest = serde_json::from_slice(encoded)?;
    ensure!(
        manifest.format == FORMAT
            && manifest.schema_version == SCHEMA_VERSION
            && (1..=MAX_INPUT_BYTES).contains(&manifest.summary.input_size)
            && manifest.row_count <= MAX_ROWS,
        "invalid Android resource manifest metadata",
    );
    ensure!(
        payload <= payload_limit(manifest.summary.input_size),
        "Android resource index exceeds its input-scaled payload byte limit",
    );
    let (mut first, mut offset) = (0, 0);
    for block in &manifest.blocks {
        ensure!(
            block.first == first
                && block.offset == offset
                && (1..=MAX_PAGE_ROWS).contains(&block.count)
                && (1..=MAX_PAGE_BYTES).contains(&block.length),
            "invalid Android resource block index",
        );
        store::validate_binary_id(&block.sha256)?;
        first += block.count;
        offset += block.length as u64;
    }
    ensure!(
        (first, offset) == (manifest.row_count, payload),
        "Android resource block index does not match its row count or payload length",
    );
    Ok(manifest)
}

fn payload_limit(input_size: usize) -> u64 {
    (PAYLOAD_BASE_BYTES + input_size as u64 * PAYLOAD_INPUT_MULTIPLIER).min(MAX_PAYLOAD_BYTES)
}

fn read_block(file: &mut File, block: &Block) -> Result<Vec<u8>> {
    file.seek(SeekFrom::Start(block.offset))?;
    let mut bytes = vec![0; block.length];
    file.read_exact(&mut bytes)?;
    ensure!(
        digest(&bytes) == block.sha256,
        "Android resource block digest mismatch"
    );
    ensure!(
        bytes.last() == Some(&b'\n')
            && bytes.iter().filter(|&&byte| byte == b'\n').count() == block.count,
        "Android resource block delimiter or row count differs",
    );
    Ok(bytes)
}

fn read_rows(bytes: &[u8], offset: usize, limit: usize, size: usize) -> Result<Vec<ResourceRow>> {
    bytes[..bytes.len() - 1]
        .split(|&byte| byte == b'\n')
        .skip(offset)
        .take(limit)
        .map(|line| {
            let row: ResourceRow = serde_json::from_slice(line)?;
            ensure!(
                row.size != 0
                    && row
                        .offset
                        .checked_add(row.size)
                        .is_some_and(|end| end <= size),
                "Android resource row is outside the original bytes",
            );
            Ok(row)
        })
        .collect()
}

fn open_lookup(root: &Path, pack: &mut OpenedPack) -> Result<LookupIndex> {
    let directory = store::object_directory(root, &pack.manifest.binary_id, false)?;
    let path = directory.join(format!("android-resources-lookup-{}.zwp", pack.id));
    if let Some(index) = read_lookup(root, &path, pack)? {
        return Ok(index);
    }
    let lock = open_checked_lock(&path.with_extension("lock"))?;
    lock.lock()?;
    if let Some(index) = read_lookup(root, &path, pack)? {
        return Ok(index);
    }
    build_lookup(root, &path, pack)?;
    read_lookup(root, &path, pack)?
        .context("published Android resource lookup index is unavailable")
}

fn read_lookup(root: &Path, path: &Path, pack: &OpenedPack) -> Result<Option<LookupIndex>> {
    let Some(mut file) = open_saved(root, path)? else {
        return Ok(None);
    };
    let max_payload = (pack.manifest.row_count * LOOKUP_RECORD_BYTES) as u64;
    let (_, manifest) = verified_manifest(&mut file, max_payload, &LOOKUP_CACHE, decode_lookup)?;
    ensure!(
        manifest.resource_id == pack.id && manifest.source_rows == pack.manifest.row_count,
        "Android resource lookup index belongs to a different resource artifact",
    );
    Ok(Some(LookupIndex {
        file,
        manifest,
        blocks: Vec::new(),
    }))
}

fn decode_lookup(encoded: &[u8], payload: u64) -> Result<LookupManifest> {
    let manifest: LookupManifest = serde_json::from_slice(encoded)?;
    ensure!(
        manifest.format == LOOKUP_FORMAT
            && manifest.count <= manifest.source_rows
            && manifest.source_rows <= MAX_ROWS
            && (manifest.count * LOOKUP_RECORD_BYTES) as u64 == payload
            && manifest.blocks.len() == manifest.count.div_ceil(LOOKUP_BLOCK_ROWS),
        "invalid Android resource lookup manifest metadata",
    );
    let mut previous = 0;
    for block in &manifest.blocks {
        ensure!(
            previous <= block.first && block.first <= block.last,
            "invalid Android resource lookup block key order",
        );
        store::validate_binary_id(&block.sha256)?;
        previous = block.last;
    }
    Ok(manifest)
}

impl LookupIndex {
    fn matches(&mut self, numeric_id: u32) -> Result<std::ops::Range<usize>> {
        let first = self
            .manifest
            .blocks
            .partition_point(|block| block.last < numeric_id);
        let after = self
            .manifest
            .blocks
            .partition_point(|block| block.first <= numeric_id);
        if first >= after {
            return Ok(0..0);
        }
        let start = first * LOOKUP_BLOCK_ROWS
            + self
                .block(first)?
                .partition_point(|row| row.numeric_id < numeric_id);
        let last = after - 1;
        let end = last * LOOKUP_BLOCK_ROWS
            + self
                .block(last)?
                .partition_point(|row| row.numeric_id <= numeric_id);
        Ok(start..end)
    }

    fn pointers(&mut self, start: usize, limit: usize) -> Result<Vec<LookupPointer>> {
        let mut found = Vec::with_capacity(limit);
        let mut offset = start;
        while found.len() < limit {
            let rows = self.block(offset / LOOKUP_BLOCK_ROWS)?;
            let within = offset % LOOKUP_BLOCK_ROWS;
            let count = (limit - found.len()).min(rows.len() - within);
            found.extend_from_slice(&rows[within..within + count]);
            offset += count;
        }
        Ok(found)
    }

    fn block(&mut self, index: usize) -> Result<&[LookupPointer]> {
        if let Some(cached) = self.blocks.iter().position(|(saved, _)| *saved == index) {
            return Ok(&self.blocks[cached].1);
        }
        let descriptor = self
            .manifest
            .blocks
            .get(index)
            .context("Android resource lookup block is unavailable")?;
        let first = index * LOOKUP_BLOCK_ROWS;
        let count = LOOKUP_BLOCK_ROWS.min(self.manifest.count - first);
        self.file
            .seek(SeekFrom::Start((first * LOOKUP_RECORD_BYTES) as u64))?;
        let mut bytes = vec![0; count * LOOKUP_RECORD_BYTES];
        self.file.read_exact(&mut bytes)?;
        ensure!(
            digest(&bytes) == descriptor.sha256,
            "Android resource lookup block digest mismatch"
        );
        let mut rows = Vec::with_capacity(count);
        let mut previous = None;
        for bytes in bytes.chunks_exact(LOOKUP_RECORD_BYTES) {
            let [numeric_id, row, configuration] = std::array::from_fn(|i| {
                u32::from_le_bytes(
                    bytes[4 * i..4 * (i + 1)]
                        .try_into()
                        .expect("lookup record word"),
                )
            });
            ensure!(
                configuration < row
                    && (row as usize) < self.manifest.source_rows
                    && previous.is_none_or(|key| key < (numeric_id, row)),
                "invalid Android resource lookup block row",
            );
            rows.push(LookupPointer {
                numeric_id,
                row,
                configuration,
            });
            previous = Some((numeric_id, row));
        }
        ensure!(
            rows.first()
                .is_some_and(|row| row.numeric_id == descriptor.first)
                && rows
                    .last()
                    .is_some_and(|row| row.numeric_id == descriptor.last),
            "Android resource lookup block range disagrees with its rows",
        );
        self.blocks.push((index, rows));
        Ok(&self.blocks.last().expect("loaded lookup block").1)
    }
}

fn build_lookup(root: &Path, path: &Path, pack: &mut OpenedPack) -> Result<()> {
    let mut locations = Vec::new();
    let mut current_config = None;
    for block in &pack.manifest.blocks {
        let bytes = read_block(&mut pack.file, block)?;
        for (index, line) in bytes[..bytes.len() - 1]
            .split(|&byte| byte == b'\n')
            .enumerate()
        {
            let row: LookupScanRow = serde_json::from_slice(line)?;
            let ordinal = (block.first + index) as u32;
            match row.kind {
                LookupScanKind::TypeConfiguration => current_config = Some((row.offset, ordinal)),
                LookupScanKind::Entry | LookupScanKind::BagItem => {
                    let (_, configuration) = current_config
                        .filter(|(offset, _)| row.config_offset == Some(*offset))
                        .context("Android resource row has no matching original configuration")?;
                    let numeric_id = row
                        .resource_id
                        .context("Android resource entry has no numeric ID")?;
                    locations.push(LookupPointer {
                        numeric_id,
                        row: ordinal,
                        configuration,
                    });
                }
                LookupScanKind::Other => {}
            }
        }
    }
    ensure!(
        locations.len() <= pack.manifest.row_count,
        "Android resource lookup row limit exceeded"
    );
    locations.sort_unstable_by_key(|row| (row.numeric_id, row.row));
    publish_pack(root, path, |output| {
        let mut manifest = LookupManifest {
            format: LOOKUP_FORMAT.to_owned(),
            resource_id: pack.id.clone(),
            source_rows: pack.manifest.row_count,
            count: locations.len(),
            blocks: Vec::with_capacity(locations.len().div_ceil(LOOKUP_BLOCK_ROWS)),
        };
        let mut bytes = Vec::with_capacity(LOOKUP_BLOCK_ROWS * LOOKUP_RECORD_BYTES);
        for block in locations.chunks(LOOKUP_BLOCK_ROWS) {
            bytes.clear();
            for row in block {
                for word in [row.numeric_id, row.row, row.configuration] {
                    bytes.extend_from_slice(&word.to_le_bytes());
                }
            }
            manifest.blocks.push(LookupBlock {
                first: block[0].numeric_id,
                last: block[block.len() - 1].numeric_id,
                sha256: digest(&bytes),
            });
            output.write_all(&bytes)?;
        }
        write_manifest(
            output,
            (manifest.count * LOOKUP_RECORD_BYTES) as u64,
            &manifest,
        )
    })
}

fn build(root: &Path, path: &Path, binary_id: &str) -> Result<()> {
    let source =
        store::open_snapshot_with_max_bytes(root, binary_id, Some(MAX_INPUT_BYTES as u64))?;
    let input = checked_file(&source, OpenOptions::new().read(true))?;
    ensure!(
        input.metadata()?.len() <= MAX_INPUT_BYTES as u64,
        "Android resource table exceeds the input byte limit",
    );
    let mut bytes = Vec::new();
    input
        .take(MAX_INPUT_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= MAX_INPUT_BYTES && digest(&bytes) == binary_id,
        "Android resource snapshot changed during read or exceeds its byte limit",
    );
    let max_payload = payload_limit(bytes.len());
    let resources = android_resources::parse(&bytes)?;
    drop(bytes);
    ensure!(
        resources.rows.len() <= MAX_ROWS,
        "Android resource row count exceeds its limit"
    );

    let mut manifest = Manifest {
        format: FORMAT.to_owned(),
        schema_version: SCHEMA_VERSION,
        binary_id: binary_id.to_owned(),
        summary: resources.summary,
        row_count: resources.rows.len(),
        blocks: Vec::new(),
    };
    let block_index_bytes = (MAX_MANIFEST_BYTES as usize)
        .checked_sub(serde_json::to_vec(&manifest)?.len())
        .context("Android resource manifest exceeds its byte limit")?;
    publish_pack(root, path, |output| {
        let (blocks, payload) =
            write_blocks(output, &resources.rows, max_payload, block_index_bytes)?;
        manifest.blocks = blocks;
        write_manifest(output, payload, &manifest)
    })
}

fn write_manifest(output: &mut impl Write, payload: u64, manifest: &impl Serialize) -> Result<()> {
    let encoded = serde_json::to_vec(manifest)?;
    ensure!(
        encoded.len() as u64 <= MAX_MANIFEST_BYTES,
        "Android resource manifest exceeds its byte limit",
    );
    output.write_all(&Sha256::digest(&encoded))?;
    semantic_pack::append_manifest(output, payload + MANIFEST_DIGEST_BYTES, &encoded)
}

fn publish_pack(
    root: &Path,
    path: &Path,
    write: impl FnOnce(&mut BufWriter<File>) -> Result<()>,
) -> Result<()> {
    let staging = Materialization::new(root)?;
    let temporary = staging.directory().join("resource-pack");
    #[cfg(windows)]
    store::ensure_store_directory(
        root,
        path.parent()
            .context("resource pack has no parent directory")?,
    )?;
    #[cfg(windows)]
    let output =
        crate::windows_path_trust::windows_profile::create_private_generated_file(&temporary)?;
    #[cfg(not(windows))]
    let output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)?;
    let mut output = BufWriter::new(output);
    write(&mut output)?;
    output.flush()?;
    output.get_ref().sync_all()?;
    #[cfg(windows)]
    crate::windows_path_trust::windows_profile::verify_private_file(output.get_ref())?;
    drop(output);

    crate::store::publish_new(&temporary, path).context("publishing the Android resource pack")?;
    #[cfg(windows)]
    crate::windows_path_trust::windows_profile::verify_private_file(&File::open(path)?)?;
    store::sync_store_path(
        root,
        path.parent()
            .context("resource pack has no parent directory")?,
    )?;
    Ok(())
}

fn write_blocks(
    output: &mut impl Write,
    rows: &[ResourceRow],
    max_payload: u64,
    mut block_index_bytes: usize,
) -> Result<(Vec<Block>, u64)> {
    let mut blocks = Vec::new();
    let mut bytes = Vec::with_capacity(MAX_PAGE_BYTES);
    let mut row = Vec::new();
    let (mut first, mut count, mut offset) = (0, 0, 0);
    let mut flush_block = |bytes: &[u8], count| -> Result<()> {
        let end = offset + bytes.len() as u64;
        ensure!(
            end <= max_payload,
            "Android resource index exceeds its {max_payload}-byte input-scaled payload limit",
        );
        let block = Block {
            first,
            count,
            offset,
            length: bytes.len(),
            sha256: digest(bytes),
        };
        let index_size = serde_json::to_vec(&block)?.len() + usize::from(!blocks.is_empty());
        block_index_bytes = block_index_bytes
            .checked_sub(index_size)
            .context("Android resource block index exceeds the manifest byte limit")?;
        output.write_all(bytes)?;
        blocks.push(block);
        first += count;
        offset = end;
        Ok(())
    };
    for resource in rows {
        row.clear();
        serde_json::to_writer(&mut row, resource)?;
        ensure!(
            row.len() < MAX_PAGE_BYTES,
            "Android resource row exceeds the page byte limit"
        );
        if count == MAX_PAGE_ROWS || bytes.len() + row.len() + 1 > MAX_PAGE_BYTES {
            flush_block(&bytes, count)?;
            count = 0;
            bytes.clear();
        }
        bytes.extend_from_slice(&row);
        bytes.push(b'\n');
        count += 1;
    }
    if count != 0 {
        flush_block(&bytes, count)?;
    }
    Ok((blocks, offset))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn test_root() -> std::path::PathBuf {
        #[cfg(windows)]
        {
            use std::sync::atomic::{AtomicU64, Ordering};

            static NEXT: AtomicU64 = AtomicU64::new(0);
            let base = std::path::PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
            let root = base.join(format!(
                "zword-android-resource-tests-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            crate::store::trust::tests::remove_after_test(&root);
            root
        }
        #[cfg(not(windows))]
        {
            std::env::temp_dir().join("zword-android-resource-tests")
        }
    }

    fn resource_chunk(kind: u16, header: &[u8], body: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&((header.len() + 8) as u16).to_le_bytes());
        out.extend_from_slice(&((8 + header.len() + body.len()) as u32).to_le_bytes());
        out.extend_from_slice(header);
        out.extend_from_slice(body);
        out
    }

    #[cfg(windows)]
    fn grant_world_modify(path: &Path, directory: bool) -> Result<()> {
        let rights = if directory {
            "*S-1-1-0:(OI)(CI)(M)"
        } else {
            "*S-1-1-0:(M)"
        };
        let output = std::process::Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg(rights)
            .output()?;
        ensure!(
            output.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn local_resource_pack_rejects_public_leaf_or_directory() -> Result<()> {
        let id = "a".repeat(64);
        for public_directory in [false, true] {
            let root = test_root();
            let directory = store::object_directory(&root, &id, true)?;
            let path = directory.join(PACK_NAME);
            fs::write(&path, b"invalid fixture pack")?;
            grant_world_modify(
                if public_directory { &directory } else { &path },
                public_directory,
            )?;
            let refused = open_pack(&root, &path, &id)
                .err()
                .context("public Local resource pack was admitted")?;
            ensure!(
                refused.is::<store::trust::UnsafeLocalCache>(),
                "unexpected resource pack error: {refused:#}"
            );
            store::trust::register_store(&root, store::trust::Origin::Received)?;
            let received = open_pack(&root, &path, &id)
                .err()
                .context("invalid Received fixture unexpectedly parsed")?;
            ensure!(
                !received.is::<store::trust::UnsafeLocalCache>(),
                "Received resource pack was treated as Local"
            );
            fs::remove_dir_all(root)?;
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn public_nonempty_resource_directory_refuses_new_pack_bytes() -> Result<()> {
        let root = test_root();
        let id = "b".repeat(64);
        let directory = store::object_directory(&root, &id, true)?;
        fs::write(directory.join("existing"), b"fixture")?;
        grant_world_modify(&directory, true)?;
        let path = directory.join(PACK_NAME);
        let refused = publish_pack(&root, &path, |output| {
            output.write_all(b"private resource bytes")?;
            Ok(())
        })
        .err()
        .context("public resource directory admitted a new pack")?;
        ensure!(
            format!("{refused:#}").contains("Windows")
                || format!("{refused:#}").contains("confidential")
                || format!("{refused:#}").contains("public ACL"),
            "unexpected public directory error: {refused:#}"
        );
        ensure!(
            !path.exists(),
            "resource pack was published into public directory"
        );
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn numeric_lookup_preserves_folded_entries_and_paginates_without_source() -> Result<()> {
        let staging = Materialization::new(&test_root())?;
        let root = staging.directory();
        let mut type_header = vec![1, 0, 0, 0];
        for value in [2_u32, 32, 4] {
            type_header.extend_from_slice(&value.to_le_bytes());
        }
        let mut type_body = vec![0; 8];
        type_body.extend_from_slice(&[16, 0, 1, 0, 0, 0, 0, 0]);
        for value in [0_u32, 1, 0x0101_0001] {
            type_body.extend_from_slice(&value.to_le_bytes());
        }
        type_body.extend_from_slice(&[8, 0, 0, 0x10]);
        type_body.extend_from_slice(&42_u32.to_le_bytes());
        let config = resource_chunk(0x0201, &type_header, &type_body);
        let count = LOOKUP_BLOCK_ROWS / 2 + 2;
        let mut package_header = vec![0; 280];
        package_header[0] = 0x7f;
        let package = resource_chunk(0x0200, &package_header, &config.repeat(count));
        let bytes = resource_chunk(0x0002, &1_u32.to_le_bytes(), &package);
        let path = root.join("resources.arsc");
        fs::write(&path, &bytes)?;
        let snapshot = store::snapshot_input(&path, root, MAX_INPUT_BYTES as u64)?;
        let binary = &snapshot.binary_id;
        let directory = store::object_directory(root, binary, false)?;
        let first = page(root, binary, None, None, 0, 1)?;
        #[cfg(windows)]
        crate::windows_path_trust::windows_profile::verify_private_file(&File::open(
            directory.join(PACK_NAME),
        )?)?;
        let pin = first.resource_id.as_str();
        let saved = fs::read(directory.join(PACK_NAME))?;
        let origin = store::save_child_origin(root, &serde_json::json!({ "binary_id": binary }))?;
        let side = directory.join(format!("android-resources-lookup-{pin}.zwp"));
        let projected = summary(root, binary, Some(pin), Some(&origin))?;
        assert_eq!(projected.summary, first.summary);
        assert_eq!(projected.origin_id.as_deref(), Some(origin.as_str()));
        assert!(!side.exists());

        fs::remove_file(&path)?;
        #[cfg(windows)]
        {
            let mut permissions = snapshot.path.metadata()?.permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&snapshot.path, permissions)?;
        }
        fs::remove_file(&snapshot.path)?;
        assert!(lookup(root, binary, Some(binary), Some(&origin), 0x7f01_0000, 0, 2).is_err());
        assert!(!side.exists());

        let rows = lookup(root, binary, Some(pin), Some(&origin), 0x7f01_0000, 0, 2)?;
        assert_eq!(rows.match_count, count * 2);
        assert_eq!(rows.next_offset, Some(2));
        assert_eq!(rows.configurations.len(), 1);
        assert!(matches!(
            rows.rows[0].row.record,
            ResourceRecord::Entry { .. }
        ));
        assert!(matches!(
            rows.rows[1].row.record,
            ResourceRecord::BagItem { .. }
        ));
        assert!(side.exists());
        #[cfg(windows)]
        crate::windows_path_trust::windows_profile::verify_private_file(&File::open(&side)?)?;

        let alias = lookup(root, binary, Some(pin), Some(&origin), 0x7f01_0001, 0, 1)?;
        assert_eq!(alias.match_count, rows.match_count);
        assert_eq!(alias.rows[0].row.offset, rows.rows[0].row.offset);
        assert_ne!(alias.rows[0].row_index, rows.rows[0].row_index);

        let cursor = LOOKUP_BLOCK_ROWS - 1;
        let cross = lookup(root, binary, Some(pin), None, 0x7f01_0000, cursor, 3)?;
        assert_eq!(cross.rows.len(), 3);
        assert_eq!(cross.next_offset, Some(cursor + 3));
        assert_eq!(cross.configurations.len(), 2);
        assert!(
            cross
                .rows
                .windows(2)
                .all(|rows| rows[0].row_index < rows[1].row_index)
        );

        let cursor = 9;
        let one = lookup(
            root,
            binary,
            Some(pin),
            Some(&origin),
            0x7f01_0000,
            cursor,
            1,
        )?;
        let expected = serde_json::to_vec(&one)?;
        let budget = expected.len();
        let bounded = |offset, limit, budget| {
            lookup_with_reply_budget(
                root,
                binary,
                Some(pin),
                Some(&origin),
                0x7f01_0000,
                offset,
                limit,
                budget,
            )
        };
        let (first, retry) = bounded(cursor, 3, budget)?;
        assert_eq!(retry, None);
        assert_eq!(serde_json::to_vec(&first)?, expected);
        assert_eq!(first.next_offset, Some(10));
        let (too_small, retry) = bounded(cursor, 3, budget - 1)?;
        assert_eq!(retry, Some(budget));
        assert_eq!(too_small.offset, cursor);
        assert_eq!(too_small.next_offset, None);
        assert!(too_small.rows.is_empty() && too_small.configurations.is_empty());
        assert_eq!(too_small.artifact.resource_id, pin);
        let (continued, retry) = bounded(first.next_offset.unwrap(), 3, MAX_PAGE_BYTES)?;
        let expected = lookup(root, binary, Some(pin), Some(&origin), 0x7f01_0000, 10, 3)?;
        assert_eq!(retry, None);
        assert_eq!(
            serde_json::to_vec(&continued)?,
            serde_json::to_vec(&expected)?
        );
        let terminal = rows.match_count - 1;
        let one = lookup(
            root,
            binary,
            Some(pin),
            Some(&origin),
            0x7f01_0000,
            terminal,
            1,
        )?;
        let expected = serde_json::to_vec(&one)?;
        let (last, retry) = bounded(terminal, 3, expected.len())?;
        assert_eq!(retry, None);
        assert_eq!(last.next_offset, None);
        assert_eq!(serde_json::to_vec(&last)?, expected);

        let missing = lookup(root, binary, Some(pin), None, 0x7f01_0002, 0, 3)?;
        assert_eq!(missing.match_count, 0);
        assert!(missing.rows.is_empty());
        assert_eq!(missing.next_offset, None);
        assert_eq!(saved, fs::read(directory.join(PACK_NAME))?);

        let mut output = OpenOptions::new()
            .write(true)
            .open(directory.join(PACK_NAME))?;
        output.write_all(b"X")?;
        assert!(page(root, binary, Some(pin), None, 0, 1).is_err());
        assert!(summary(root, binary, Some(pin), None).is_ok());
        Ok(())
    }

    #[test]
    fn rejects_oversized_blocks_before_writing_payload() -> Result<()> {
        let table = android_resources::parse(&[2, 0, 12, 0, 12, 0, 0, 0, 0, 0, 0, 0])?;
        for (payload, index, reason) in [
            (1, MAX_MANIFEST_BYTES as usize, "input-scaled payload limit"),
            (MAX_PAYLOAD_BYTES, 1, "manifest byte limit"),
        ] {
            let mut output = Vec::new();
            let error = write_blocks(&mut output, &table.rows, payload, index)
                .err()
                .context("oversized resource block was accepted")?;
            assert!(error.to_string().contains(reason));
            assert!(output.is_empty());
        }
        Ok(())
    }

    #[test]
    fn detached_pages_verify_the_root_and_only_the_selected_block() -> Result<()> {
        let staging = Materialization::new(&test_root())?;
        let root = staging.directory();
        let input = root.join("resources.arsc");
        let size = 12 + 8 * MAX_PAGE_ROWS;
        let mut bytes = vec![2, 0, 12, 0];
        bytes.extend_from_slice(&(size as u32).to_le_bytes());
        bytes.extend_from_slice(&0_u32.to_le_bytes());
        for _ in 0..MAX_PAGE_ROWS {
            bytes.extend_from_slice(&[0xff, 0x7f, 8, 0, 8, 0, 0, 0]);
        }
        fs::write(&input, &bytes)?;
        let snapshot = store::snapshot_input(&input, root, MAX_INPUT_BYTES as u64)?;
        let id = &snapshot.binary_id;
        let origin_id = store::save_child_origin(root, &serde_json::json!({ "binary_id": id }))?;
        let wrong_origin =
            store::save_child_origin(root, &serde_json::json!({ "binary_id": "other" }))?;
        assert!(page(root, id, None, Some(&wrong_origin), 0, 1).is_err());
        assert!(page(root, id, Some(id), Some(&origin_id), 0, 1).is_err());
        let directory = store::object_directory(root, id, false)?;
        let previous = store::SYNCED_DIRECTORIES.with(|trace| trace.replace(Some(Vec::new())));
        let first = page(root, id, None, Some(&origin_id), 0, MAX_PAGE_ROWS);
        let cold = store::SYNCED_DIRECTORIES.with(|trace| trace.replace(Some(Vec::new())).unwrap());
        let warm = page(root, id, None, Some(&origin_id), 0, MAX_PAGE_ROWS);
        let reused = store::SYNCED_DIRECTORIES.with(|trace| trace.replace(previous).unwrap());
        for syncs in [cold, reused] {
            assert_eq!(syncs.iter().filter(|path| *path == &directory).count(), 1);
        }
        let first = first?;
        assert_eq!(warm?.resource_id, first.resource_id);
        let next = first.next_offset.unwrap();
        assert_eq!(next, MAX_PAGE_ROWS);
        assert_eq!(first.origin_id.as_deref(), Some(origin_id.as_str()));

        fs::remove_file(&input)?;
        #[cfg(windows)]
        {
            let mut permissions = snapshot.path.metadata()?.permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&snapshot.path, permissions)?;
        }
        fs::remove_file(&snapshot.path)?;
        let pin = &first.resource_id;
        let second = page(root, id, Some(pin), Some(&origin_id), next, MAX_PAGE_ROWS)?;
        assert_eq!(second.rows.len(), 1);
        assert_eq!(second.next_offset, None);
        assert!(store::open_snapshot(root, id).is_err());
        let mut streamed = Vec::new();
        visit_pages(root, id, Some(pin), Some(&origin_id), 0, 7, |page| {
            assert_eq!(page.offset, streamed.len());
            assert_eq!(&page.resource_id, pin);
            assert!(page.rows.len() <= 7);
            streamed.extend(page.rows);
            Ok(())
        })?;
        assert_eq!(&streamed[..next], first.rows.as_slice());
        assert_eq!(&streamed[next..], second.rows.as_slice());

        let path = directory.join(PACK_NAME);
        let manifest = open_pack(root, &path, id)?.unwrap().manifest;
        let mut output = OpenOptions::new().write(true).open(&path)?;
        output.seek(SeekFrom::Start(manifest.blocks[1].offset))?;
        output.write_all(b"X")?;
        let replay = page(root, id, Some(pin), Some(&origin_id), 0, MAX_PAGE_ROWS)?;
        assert_eq!(replay.rows, first.rows);
        let error = page(root, id, Some(pin), Some(&origin_id), next, MAX_PAGE_ROWS).unwrap_err();
        assert!(error.to_string().contains("resource block digest mismatch"));

        output.seek(SeekFrom::End(-17))?;
        output.write_all(b"X")?;
        let error = page(root, id, Some(pin), Some(&origin_id), 0, 1).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("resource manifest digest mismatch")
        );
        Ok(())
    }
}
