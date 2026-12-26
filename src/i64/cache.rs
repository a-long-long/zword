use std::{
    fs::{self, File, OpenOptions},
    io::{BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::{
    cil_store::{checked_file, digest},
    semantic_pack,
    store::{self, Materialization, object_directory, trust, validate_binary_id},
};

use super::{Inventory, serialized_size};

// Version 3 reports a partial answer when the ID0 header and reachable
// record count disagree. Prior cached pages cannot establish completeness.
pub(super) const VERSION: u32 = 3;
/// Chunks are filled to about this many bytes of JSON, whatever their row
/// count, so the number of rows a pack holds follows from its byte budget.
const CHUNK_TARGET: usize = 256 * 1024;
/// One chunk: the target plus one row of at most 256 KiB that started it.
const MAX_CHUNK: u64 = 2 * CHUNK_TARGET as u64 + 1024;
/// Five cacheable sections get independent slices of an 80 MiB payload
/// budget. Scale each slice down for small snapshots. No shared quota lock
/// is needed when several processes publish different sections at once.
const MAX_PAYLOAD: u64 = 16 * 1024 * 1024;
/// Retain the original read ceiling for existing v3 packs.
const MAX_READ_PAYLOAD: u64 = 512 * 1024 * 1024;
/// A chunk is at least half full unless the row after it is large, so this
/// is never the first bound reached by a pack within `MAX_READ_PAYLOAD`.
const MAX_CHUNKS: usize = 8192;
const MAX_MANIFEST: u64 = 4 * 1024 * 1024;
/// On-disk marker for a cut pack. It describes the cache, not the inventory.
const CACHE_LIMIT: &str = "inventory_cache_size_limit";
const PUBLISHER_WAIT: Duration = Duration::from_millis(250);

#[derive(Serialize, Deserialize)]
struct Chunk {
    first: usize,
    count: usize,
    offset: u64,
    length: u64,
    sha256: String,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    version: u32,
    binary_id: String,
    section: String,
    total: usize,
    /// When a pack is cut short, keep pagination into the full inventory.
    /// Earlier v3 packs with a cut have only the number of cached rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    inventory_total: Option<usize>,
    availability: Option<String>,
    partial_reasons: Vec<String>,
    chunks: Vec<Chunk>,
}

/// One section of one snapshot's cached inventory.
struct Section<'a> {
    root: &'a Path,
    directory: PathBuf,
    stem: String,
    binary_id: &'a str,
    name: &'a str,
}

/// Query pages from a verified store snapshot. Flags are paged directly
/// from ID1 to avoid persisting one JSON object for every address.
pub fn query_store(
    root: &Path,
    binary_id: &str,
    section: &str,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    validate_binary_id(binary_id)?;
    ensure!(
        matches!(
            section,
            "records" | "ranges" | "flags" | "functions" | "names" | "types"
        ),
        "unknown i64 section"
    );
    ensure!((1..=256).contains(&limit), "i64 page limit must be 1..=256");
    let snapshot = store::open_snapshot(root, binary_id)?;
    if section == "flags" {
        return Inventory::default().query(&snapshot, section, offset, limit);
    }
    let max_payload = fs::metadata(&snapshot)?
        .len()
        .saturating_mul(4)
        .clamp(2 * CHUNK_TARGET as u64, MAX_PAYLOAD);
    query_store_within(
        root,
        binary_id,
        section,
        &snapshot,
        offset,
        limit,
        max_payload,
    )
}

fn query_store_within(
    root: &Path,
    binary_id: &str,
    section: &str,
    snapshot: &Path,
    offset: usize,
    limit: usize,
    max_payload: u64,
) -> Result<Value> {
    let directory = object_directory(root, binary_id, false)?;
    let stem = format!("i64-inventory-v{VERSION}-{section}");
    let lookup = directory.join(format!("{stem}.id"));
    let target = Section {
        root,
        directory,
        stem,
        binary_id,
        name: section,
    };
    let (directory, stem) = (&target.directory, &target.stem);
    let mut inventory = Inventory::default();
    if !trust::admits_named(root, "i64-inventory", &lookup) {
        return inventory.query(snapshot, section, offset, limit);
    }
    let id = match read_lookup(root, &lookup) {
        Ok(id) => id,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
        {
            let lock_path = directory.join(format!("{stem}.lock"));
            let lock = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(file) => file,
                Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                    checked_file(&lock_path, OpenOptions::new().write(true))?
                }
                Err(error) => return Err(error.into()),
            };
            // A slow or stalled publisher must not monopolize other
            // clients' analysis permits. They can query the snapshot.
            let deadline = Instant::now() + PUBLISHER_WAIT;
            loop {
                match lock.try_lock() {
                    Ok(()) => break,
                    Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(fs::TryLockError::WouldBlock) => {
                        return inventory.query(snapshot, section, offset, limit);
                    }
                    Err(fs::TryLockError::Error(error)) => return Err(error.into()),
                }
            }
            match read_lookup(root, &lookup) {
                Ok(id) => id,
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
                {
                    publish(&target, &lookup, snapshot, max_payload, &mut inventory)?;
                    read_lookup(root, &lookup)?
                }
                Err(error) => return Err(error),
            }
        }
        Err(error) => return Err(error),
    };
    validate_binary_id(&id)?;
    let path = directory.join(format!("{stem}-{id}.bin"));
    let mut file = match checked_file(&path, OpenOptions::new().read(true)) {
        Ok(file) => file,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
        {
            return inventory.query(snapshot, section, offset, limit);
        }
        Err(error) => return Err(error),
    };
    trust::admit_local_cached_file(root, &path, &file)?;
    // Outside a cached prefix or on a damaged pack, query the snapshot.
    // Reuse the parsed inventory if we just published it. Path and trust
    // failures above still fail closed. Never rewrite a suspect file.
    match read_page(&mut file, binary_id, section, &id, offset, limit) {
        Ok(Some(page)) => Ok(page),
        Ok(None) | Err(_) => inventory.query(snapshot, section, offset, limit),
    }
}

fn read_lookup(root: &Path, path: &Path) -> Result<String> {
    let mut input = checked_file(path, OpenOptions::new().read(true))?;
    trust::admit_local_cached_file(root, path, &input)?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut input).take(65).read_to_end(&mut bytes)?;
    let id = String::from_utf8(bytes)?;
    validate_binary_id(&id)?;
    Ok(id)
}

fn publish(
    target: &Section,
    lookup: &Path,
    snapshot: &Path,
    max_payload: u64,
    inventory: &mut Inventory,
) -> Result<()> {
    let &Section {
        root,
        ref directory,
        ref stem,
        binary_id,
        name: section,
    } = target;
    let staging = Materialization::new(root)?;
    let temp = staging.directory().join("inventory");
    let mut output = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)?,
    );
    let mut manifest = Manifest {
        version: VERSION,
        binary_id: binary_id.into(),
        section: section.into(),
        total: 0,
        inventory_total: None,
        availability: None,
        partial_reasons: Vec::new(),
        chunks: Vec::new(),
    };
    let mut payload = 0u64;
    let mut chunk = Vec::with_capacity(CHUNK_TARGET + 1024);
    let mut chunk_rows = 0usize;
    let mut next = 0usize;
    'pages: loop {
        let page = inventory.query(snapshot, section, next, 256)?;
        if next == 0 {
            manifest.inventory_total = Some(usize::try_from(
                page["total"].as_u64().context("missing inventory total")?,
            )?);
        }
        if let Some(availability) = page["availability"].as_str() {
            manifest.availability = Some(availability.into());
        }
        if let Some(reasons) = page["partial_reasons"].as_array() {
            manifest.partial_reasons = reasons
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect();
        }
        let rows = page["rows"].as_array().context("missing inventory rows")?;
        for row in rows {
            let encoded = serde_json::to_vec(row)?;
            if chunk_rows != 0
                && chunk.len() + 1 + encoded.len() > CHUNK_TARGET
                && !flush(
                    &mut output,
                    &mut manifest,
                    &mut payload,
                    max_payload,
                    &mut chunk,
                    &mut chunk_rows,
                )?
            {
                break 'pages;
            }
            chunk.push(if chunk_rows == 0 { b'[' } else { b',' });
            chunk.extend_from_slice(&encoded);
            chunk_rows += 1;
        }
        next += rows.len();
        if rows.is_empty() || page["next_offset"].is_null() {
            flush(
                &mut output,
                &mut manifest,
                &mut payload,
                max_payload,
                &mut chunk,
                &mut chunk_rows,
            )?;
            break;
        }
    }
    if manifest.inventory_total == Some(manifest.total) {
        manifest.inventory_total = None;
    }
    let encoded = serde_json::to_vec(&manifest)?;
    ensure!(
        encoded.len() as u64 <= MAX_MANIFEST,
        "inventory manifest exceeds size limit"
    );
    let id = digest(&encoded);
    semantic_pack::append_manifest(&mut output, payload, &encoded)?;
    output.flush()?;
    output.get_ref().sync_all()?;
    drop(output);
    let target = directory.join(format!("{stem}-{id}.bin"));
    match crate::store::publish_new(&temp, &target) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    let temp_id = staging.directory().join("id");
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_id)?;
    file.write_all(id.as_bytes())?;
    file.sync_all()?;
    match crate::store::publish_new(&temp_id, lookup) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error.into()),
    }
    if let Ok(dir) = File::open(directory) {
        let _ = dir.sync_all();
    }
    trust::attest_named("i64-inventory", lookup);
    Ok(())
}

/// Append the open chunk to the pack. Returns false, with the pack marked
/// partial, when the chunk would pass the pack's byte or chunk budget.
fn flush(
    output: &mut impl Write,
    manifest: &mut Manifest,
    payload: &mut u64,
    max_payload: u64,
    chunk: &mut Vec<u8>,
    rows: &mut usize,
) -> Result<bool> {
    if *rows == 0 {
        return Ok(true);
    }
    chunk.push(b']');
    ensure!(
        chunk.len() as u64 <= MAX_CHUNK,
        "inventory chunk exceeds size limit"
    );
    if manifest.chunks.len() == MAX_CHUNKS || *payload + chunk.len() as u64 > max_payload {
        if !manifest.partial_reasons.iter().any(|r| r == CACHE_LIMIT) {
            manifest.partial_reasons.push(CACHE_LIMIT.into());
        }
        chunk.clear();
        *rows = 0;
        return Ok(false);
    }
    output.write_all(chunk)?;
    manifest.chunks.push(Chunk {
        first: manifest.total,
        count: *rows,
        offset: *payload,
        length: chunk.len() as u64,
        sha256: digest(chunk),
    });
    manifest.total += *rows;
    *payload += chunk.len() as u64;
    chunk.clear();
    *rows = 0;
    Ok(true)
}

/// Decode a page from an admitted pack. None means it falls outside
/// a partial cache. Errors reject the entire page, including earlier rows.
pub(super) fn read_page(
    file: &mut File,
    binary_id: &str,
    section: &str,
    id: &str,
    offset: usize,
    limit: usize,
) -> Result<Option<Value>> {
    let (payload, bytes) = semantic_pack::read_manifest(file, MAX_MANIFEST)?;
    ensure!(digest(&bytes) == id, "inventory manifest digest mismatch");
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    ensure!(
        manifest.version == VERSION
            && manifest.binary_id == binary_id
            && manifest.section == section
            && manifest.chunks.len() <= MAX_CHUNKS
            && payload <= MAX_READ_PAYLOAD,
        "invalid inventory manifest identity"
    );
    ensure!(
        manifest
            .availability
            .as_deref()
            .is_none_or(|a| a == "no_til_section")
            && manifest.partial_reasons.len() <= 8
            && manifest.partial_reasons.iter().all(|s| s.len() <= 128),
        "invalid inventory metadata"
    );
    let (mut expected_row, mut expected_offset) = (0usize, 0u64);
    for chunk in &manifest.chunks {
        validate_binary_id(&chunk.sha256)?;
        ensure!(
            chunk.first == expected_row
                && chunk.count >= 1
                && chunk.count as u64 <= chunk.length
                && chunk.offset == expected_offset
                && (1..=MAX_CHUNK).contains(&chunk.length),
            "invalid inventory chunk bounds"
        );
        expected_row = expected_row
            .checked_add(chunk.count)
            .context("inventory row count overflow")?;
        expected_offset = expected_offset
            .checked_add(chunk.length)
            .context("inventory size overflow")?;
    }
    ensure!(
        expected_row == manifest.total && expected_offset == payload,
        "incomplete inventory pack"
    );
    let cut = manifest.partial_reasons.iter().any(|r| r == CACHE_LIMIT);
    ensure!(
        manifest
            .inventory_total
            .is_none_or(|n| cut && n > manifest.total),
        "invalid full inventory count"
    );
    if cut && (manifest.inventory_total.is_none() || offset >= manifest.total) {
        return Ok(None);
    }
    let total = manifest.inventory_total.unwrap_or(manifest.total);
    let start = offset.min(manifest.total);
    let mut rows = Vec::new();
    let mut size = 0usize;
    'chunks: for chunk in manifest
        .chunks
        .iter()
        .skip_while(|c| c.first + c.count <= start)
    {
        file.seek(SeekFrom::Start(chunk.offset))?;
        let mut bytes = vec![0; chunk.length as usize];
        file.read_exact(&mut bytes)?;
        ensure!(
            digest(&bytes) == chunk.sha256,
            "inventory chunk digest mismatch"
        );
        let decoded: Vec<Value> = serde_json::from_slice(&bytes)?;
        ensure!(
            decoded.len() == chunk.count,
            "inventory chunk row count mismatch"
        );
        for row in decoded.into_iter().skip(start.saturating_sub(chunk.first)) {
            let row_size =
                serialized_size(&row, 256 * 1024).context("inventory row exceeds size limit")?;
            if rows.len() == limit || (!rows.is_empty() && size + row_size > 256 * 1024) {
                break 'chunks;
            }
            size += row_size;
            rows.push(row);
        }
    }
    let next = start + rows.len();
    let mut page = json!({"source":"ida_database", "observation":"database_derived_not_original_file", "section":section, "offset":start, "total":total, "next_offset":(next < total).then_some(next), "rows":rows});
    if let Some(availability) = manifest.availability {
        page["availability"] = json!(availability);
    }
    // A prefix still pages into the full inventory. Only parser limits or
    // omissions make that inventory partial.
    let mut reasons = manifest.partial_reasons;
    reasons.retain(|reason| reason != CACHE_LIMIT);
    if !reasons.is_empty() {
        page["partial"] = json!(true);
        page["partial_reasons"] = json!(reasons);
    }
    Ok(Some(page))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A database whose one ID1 range has `count` addresses.
    fn flags_database(count: usize) -> Vec<u8> {
        let mut bytes = super::super::tests::fixture();
        bytes.truncate(96 + 9 + 256);
        let pages = 1 + (count * 4).div_ceil(0x2000);
        let mut id1 = vec![0; pages * 0x2000];
        id1[..4].copy_from_slice(b"VA*\0");
        id1[4..8].copy_from_slice(&3u32.to_le_bytes());
        id1[8..12].copy_from_slice(&1u32.to_le_bytes());
        id1[12..16].copy_from_slice(&2048u32.to_le_bytes());
        id1[16..20].copy_from_slice(&(pages as u32).to_le_bytes());
        id1[20..28].copy_from_slice(&0x1000u64.to_le_bytes());
        id1[28..36].copy_from_slice(&(0x1000 + count as u64).to_le_bytes());
        for (index, flag) in id1[0x2000..0x2000 + count * 4]
            .as_chunks_mut::<4>()
            .0
            .iter_mut()
            .enumerate()
        {
            flag.copy_from_slice(&(0x100 | (index as u32 & 0xff)).to_le_bytes());
        }
        bytes.push(0);
        bytes.extend((id1.len() as u64).to_le_bytes());
        bytes.extend(id1);
        bytes
    }

    fn manifest(root: &Path, binary_id: &str, section: &str) -> Result<Manifest> {
        let directory = object_directory(root, binary_id, false)?;
        let stem = format!("i64-inventory-v{VERSION}-{section}");
        let id = std::fs::read_to_string(directory.join(format!("{stem}.id")))?;
        let mut file = File::open(directory.join(format!("{stem}-{id}.bin")))?;
        let (_, bytes) = semantic_pack::read_manifest(&mut file, MAX_MANIFEST)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    #[test]
    fn flags_page_without_persisting_per_address_rows() -> Result<()> {
        let root = trust::tests::scratch("i64-direct-flags");
        let staging = Materialization::new(&root)?;
        let source = staging.directory().join("flags");
        fs::write(&source, flags_database(40_000))?;
        let snapshot = store::snapshot_input(&source, &root, 1 << 30)?;
        let id = &snapshot.binary_id;
        for start in [0, 39_999] {
            let page = query_store(&root, id, "flags", start, 100)?;
            assert_eq!(page, super::super::query(&source, "flags", start, 100)?);
        }
        let stem = format!("i64-inventory-v{VERSION}-flags");
        for entry in fs::read_dir(object_directory(&root, id, false)?)? {
            assert!(!entry?.file_name().to_string_lossy().starts_with(&stem));
        }
        drop(staging);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn small_snapshot_bounds_cached_records_and_pages_past_the_cut() -> Result<()> {
        // One leaf with a shared key prefix. The stored database is under
        // 128 KiB, but its expanded records occupy more than a MiB of JSON.
        const COUNT: u16 = 1024;
        const PAGE: u16 = 32768;
        let mut tree = vec![0; 2 * PAGE as usize];
        tree[4..6].copy_from_slice(&PAGE.to_le_bytes());
        tree[6..10].copy_from_slice(&1u32.to_le_bytes());
        tree[10..14].copy_from_slice(&u32::from(COUNT).to_le_bytes());
        tree[14..18].copy_from_slice(&1u32.to_le_bytes());
        tree[19..29].copy_from_slice(b"B-tree v2\0");
        let leaf = &mut tree[PAGE as usize..];
        leaf[4..6].copy_from_slice(&COUNT.to_le_bytes());
        let mut at = 8192usize;
        for index in 0..COUNT {
            let entry = 6 + index as usize * 6;
            let indent = if index == 0 { 0u16 } else { 1024 };
            leaf[entry..entry + 2].copy_from_slice(&indent.to_le_bytes());
            leaf[entry + 4..entry + 6].copy_from_slice(&(at as u16).to_le_bytes());
            let len = 1026 - indent;
            leaf[at..at + 2].copy_from_slice(&len.to_le_bytes());
            at += len as usize;
            leaf[at..at + 2].copy_from_slice(&index.to_be_bytes());
            at += 4; // final two key bytes and a zero-length value
        }
        let mut data = super::super::tests::fixture();
        data[14..22].copy_from_slice(&(105 + tree.len() as u64).to_le_bytes());
        data[97..105].copy_from_slice(&(tree.len() as u64).to_le_bytes());
        data.splice(105..105 + 256, tree);
        let root = trust::tests::scratch("i64-small-limit");
        let staging = Materialization::new(&root)?;
        let source = staging.directory().join("records");
        fs::write(&source, data)?;
        let snapshot = store::snapshot_input(&source, &root, 1 << 30)?;
        let id = &snapshot.binary_id;
        for start in [0, COUNT as usize - 1] {
            let page = query_store(&root, id, "records", start, 1)?;
            let direct = super::super::query(&source, "records", start, 1)?;
            assert_eq!(page["total"], COUNT);
            assert_eq!(page, direct);
        }
        let cached = manifest(&root, id, "records")?;
        assert!(cached.total > 0 && cached.total < COUNT as usize);
        assert_eq!(cached.partial_reasons, [CACHE_LIMIT]);
        assert!(cached.chunks.iter().map(|c| c.length).sum::<u64>() <= 512 * 1024);

        // A real parser shortfall must survive filtering the cache marker
        // from the stored prefix as well as fallback to the snapshot.
        let mut bytes = fs::read(&source)?;
        bytes[115..119].copy_from_slice(&(u32::from(COUNT) + 1).to_le_bytes());
        fs::write(&source, bytes)?;
        let mismatched = store::snapshot_input(&source, &root, 1 << 30)?;
        let page = query_store(&root, &mismatched.binary_id, "records", 0, 1)?;
        let cached = manifest(&root, &mismatched.binary_id, "records")?;
        assert!(cached.total > 0 && cached.total < COUNT as usize);
        assert_eq!(page["partial"], true);
        assert_eq!(
            page["partial_reasons"],
            json!(["id0_record_count_mismatch"])
        );
        assert_eq!(page, super::super::query(&source, "records", 0, 1)?);
        drop(staging);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn a_cache_cut_preserves_the_snapshots_own_completeness() -> Result<()> {
        let root = trust::tests::scratch("i64-cache-completeness");
        let staging = Materialization::new(&root)?;
        let source = staging.directory().join("records");
        for declared in [1u32, 2] {
            // There is one reachable record. Only the second declaration
            // makes this inventory genuinely partial.
            let mut bytes = super::super::tests::fixture();
            bytes[115..119].copy_from_slice(&declared.to_le_bytes());
            fs::write(&source, bytes)?;
            let snapshot = store::snapshot_input(&source, &root, 1 << 30)?;
            let id = &snapshot.binary_id;
            let direct = super::super::query(&source, "records", 0, 1)?;
            assert_eq!(direct["rows"].as_array().unwrap().len(), 1);
            if declared == 1 {
                assert!(direct.get("partial").is_none());
            } else {
                assert_eq!(direct["partial"], true);
                assert_eq!(
                    direct["partial_reasons"],
                    json!(["id0_record_count_mismatch"])
                );
            }
            // Force the only row past the cache budget. Check the publishing
            // call and a subsequent reader of the same pack.
            let first = query_store_within(&root, id, "records", &snapshot.path, 0, 1, 1)?;
            let cached = manifest(&root, id, "records")?;
            assert_eq!(cached.total, 0);
            assert_eq!(cached.inventory_total, Some(1));
            assert!(cached.partial_reasons.iter().any(|r| r == CACHE_LIMIT));
            assert_eq!(first, direct);
            assert_eq!(query_store(&root, id, "records", 0, 1)?, direct);
        }
        drop(staging);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn busy_cache_lock_falls_back_to_snapshot_page() -> Result<()> {
        let root = trust::tests::scratch("i64-busy");
        let staging = Materialization::new(&root)?;
        let source = staging.directory().join("records");
        fs::write(&source, super::super::tests::fixture())?;
        let snapshot = store::snapshot_input(&source, &root, 1 << 30)?;
        let id = &snapshot.binary_id;
        let directory = object_directory(&root, id, false)?;
        let stem = format!("i64-inventory-v{VERSION}-records");
        let lock = File::create_new(directory.join(format!("{stem}.lock")))?;
        lock.try_lock()?;
        // Bound the test even if query_store regresses to a blocking lock.
        let (tx, rx) = std::sync::mpsc::channel();
        let holder = std::thread::spawn(move || {
            let released = rx.recv_timeout(std::time::Duration::from_secs(5));
            drop(lock);
            released
        });
        let page = query_store(&root, id, "records", 0, 1);
        let _ = tx.send(());
        holder.join().unwrap().expect("query waited for the lock");
        assert_eq!(page?, super::super::query(&source, "records", 0, 1)?);
        assert!(!directory.join(format!("{stem}.id")).try_exists()?);
        drop(staging);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn damaged_inventory_manifest_recomputes_from_snapshot() -> Result<()> {
        let root = trust::tests::scratch("i64-damaged");
        let staging = Materialization::new(&root)?;
        let source = staging.directory().join("records");
        fs::write(&source, super::super::tests::fixture())?;
        let snapshot = store::snapshot_input(&source, &root, 1 << 30)?;
        let id = &snapshot.binary_id;
        let directory = object_directory(&root, id, false)?;
        let stem = format!("i64-inventory-v{VERSION}-records");
        let page = query_store(&root, id, "records", 0, 1)?;
        let digest = fs::read_to_string(directory.join(format!("{stem}.id")))?;
        let pack = directory.join(format!("{stem}-{digest}.bin"));
        let mut file = OpenOptions::new().read(true).write(true).open(&pack)?;
        let (payload, _) = semantic_pack::read_manifest(&mut file, MAX_MANIFEST)?;
        file.seek(SeekFrom::Start(payload))?;
        file.write_all(b"X")?;
        drop(file);
        assert_eq!(query_store(&root, id, "records", 0, 1)?, page);
        fs::write(&pack, b"truncated")?;
        assert_eq!(query_store(&root, id, "records", 0, 1)?, page);
        fs::remove_file(&pack)?;
        assert_eq!(query_store(&root, id, "records", 0, 1)?, page);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&source, &pack)?;
            assert!(query_store(&root, id, "records", 0, 1).is_err());
        }
        drop(staging);
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[test]
    fn chunks_are_sized_by_bytes_and_the_byte_budget_is_partial() -> Result<()> {
        const COUNT: usize = 40_000;
        let root = trust::tests::scratch("i64-chunks");
        let staging = Materialization::new(&root)?;
        let source = staging.directory().join("flags");
        std::fs::write(&source, flags_database(COUNT))?;
        let snapshot = store::snapshot_input(&source, &root, 1 << 30)?;
        let id = &snapshot.binary_id;

        let last = query_store(&root, id, "flags", COUNT - 1, 256)?;
        assert_eq!(last["total"], COUNT);
        assert_eq!(
            last["rows"][0]["address"],
            format!("0x{:x}", 0x1000 + COUNT - 1)
        );
        assert_eq!(last["rows"][0]["byte"], (COUNT - 1) & 0xff);
        assert!(last["next_offset"].is_null() && last.get("partial").is_none());
        // The public query no longer caches flags. Keep exercising the
        // chunk writer and reader with the same many-row fixture.
        let cached = |start, limit| {
            query_store_within(
                &root,
                id,
                "flags",
                &snapshot.path,
                start,
                limit,
                MAX_PAYLOAD,
            )
        };
        assert_eq!(cached(COUNT - 1, 256)?, last);
        let full = manifest(&root, id, "flags")?;
        // 256-row chunks would take 157; byte-sized ones hold thousands of rows each.
        assert!(full.chunks.len() < 20, "{} chunks", full.chunks.len());
        assert!(full.chunks.iter().all(|chunk| chunk.length <= MAX_CHUNK));
        assert!(
            full.chunks
                .iter()
                .rev()
                .skip(1)
                .all(|chunk| chunk.count > 256)
        );
        let paged = Inventory::default().query(&snapshot.path, "flags", 12_345, 100)?;
        assert_eq!(query_store(&root, id, "flags", 12_345, 100)?, paged);
        assert_eq!(cached(12_345, 100)?, paged);

        // A pack that reaches its byte budget keeps the whole chunks before it.
        let budget = 2 * CHUNK_TARGET as u64;
        let cut = query_store_within(&root, id, "ranges", &snapshot.path, 0, 1, 1)?;
        let ranges = manifest(&root, id, "ranges")?;
        assert_eq!(ranges.total, 0);
        assert_eq!(ranges.partial_reasons, [CACHE_LIMIT]);
        assert_eq!(cut["total"], 1);
        assert_eq!(cut["rows"][0]["flags_count"], COUNT);
        assert_eq!(cut, super::super::query(&snapshot.path, "ranges", 0, 1)?);
        let other = staging.directory().join("other");
        let mut bytes = flags_database(COUNT);
        let last_flag = bytes.len() - 4;
        bytes[last_flag] ^= 1;
        std::fs::write(&other, bytes)?;
        let other = store::snapshot_input(&other, &root, 1 << 30)?;
        let limited = |start, limit| {
            query_store_within(
                &root,
                &other.binary_id,
                "flags",
                &other.path,
                start,
                limit,
                budget,
            )
        };
        let page = limited(0, 1)?;
        assert_eq!(page, super::super::query(&other.path, "flags", 0, 1)?);
        let kept = manifest(&root, &other.binary_id, "flags")?;
        assert_eq!(kept.partial_reasons, [CACHE_LIMIT]);
        assert!(kept.total > 256 && kept.total < COUNT);
        assert_eq!(page["total"], COUNT);
        assert_eq!(kept.inventory_total, Some(COUNT));
        let end = limited(kept.total - 1, 2)?;
        assert_eq!(end["next_offset"], kept.total);
        let tail = limited(kept.total, 2)?;
        assert_eq!(tail["offset"], kept.total);
        assert_eq!(
            tail,
            super::super::query(&other.path, "flags", kept.total, 2)?
        );
        assert!(kept.chunks.iter().map(|chunk| chunk.length).sum::<u64>() <= budget);
        drop(staging);
        std::fs::remove_dir_all(root)?;
        Ok(())
    }
}
