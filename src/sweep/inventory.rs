//! The candidate inventory of a sealed sweep plan.
//!
//! Profiles before v46 keep every candidate and unexplored range inside one
//! JSON manifest that is read and parsed whole. A sealed plan keeps them in
//! one inventory file of independently verified chunks, so a reader loads
//! only the chunks a page needs and memory does not grow with the binary:
//!
//! ```text
//! address rows     candidate_count * 9 bytes   (address, ARM mode)
//! candidate chunks JSON arrays of at most 512 candidates, each stored
//!                  deflated when its index entry records its raw size
//! range rows       range_count * 16 bytes      (start, exclusive end)
//! ```
//!
//! A chunk's digest covers its stored bytes, deflated or not, so a changed
//! stored bit is reported before anything is inflated, and inflation stops
//! at the raw size the index records.
//!
//! The plan manifest lists the SHA-256 of every chunk, and the inventory file
//! is named by the SHA-256 of that list. Every read verifies the chunks it
//! returns, so damaged inventory bytes are an error and never a candidate.

use std::fs::{self, File};
use std::io::{BufWriter, ErrorKind, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::arm32::ArmMode;
use crate::discovery::{ExecutableRange, FunctionCandidate};

const ADDRESS_ROW_BYTES: usize = 9;
const ADDRESS_ROWS_PER_CHUNK: usize = 4096;
const CANDIDATES_PER_CHUNK: usize = 512;
const RANGE_ROW_BYTES: usize = 16;
const RANGE_ROWS_PER_CHUNK: usize = 4096;
/// A candidate holds a bounded name and one evidence row per kind.
const MAX_CANDIDATE_CHUNK_BYTES: u32 = 4 * 1024 * 1024;
/// A deflate stream of a chunk is never longer than this: stored blocks add
/// five bytes per 64 KiB.
const MAX_STORED_CHUNK_BYTES: u32 = MAX_CANDIDATE_CHUNK_BYTES + MAX_CANDIDATE_CHUNK_BYTES / 1024;
const MAX_RANGES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CandidateChunk {
    /// Stored bytes, which `sha256` covers.
    bytes: u32,
    sha256: String,
    /// The size of the JSON array when the stored bytes are its raw deflate
    /// stream. Absent for a chunk stored as JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    raw_bytes: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct InventoryIndex {
    /// `inventory-<sha256 of this index with an empty file name>.bin`.
    file: String,
    file_bytes: u64,
    pub(super) candidate_count: usize,
    pub(super) range_count: usize,
    pub(super) unexplored_bytes: u64,
    address_chunks: Vec<String>,
    candidate_chunks: Vec<CandidateChunk>,
    range_chunks: Vec<String>,
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn mode_tag(mode: Option<ArmMode>) -> u8 {
    match mode {
        None => 0,
        Some(ArmMode::Arm) => 1,
        Some(ArmMode::Thumb) => 2,
    }
}

impl InventoryIndex {
    fn name(&self) -> Result<String> {
        let unnamed = Self {
            file: String::new(),
            ..self.clone()
        };
        Ok(format!(
            "inventory-{}.bin",
            digest(&serde_json::to_vec(&unnamed)?)
        ))
    }

    fn candidates_offset(&self) -> u64 {
        self.candidate_count as u64 * ADDRESS_ROW_BYTES as u64
    }

    fn ranges_offset(&self) -> u64 {
        self.candidate_chunks
            .iter()
            .fold(self.candidates_offset(), |offset, chunk| {
                offset.saturating_add(u64::from(chunk.bytes))
            })
    }

    /// Reject an index whose parts disagree before any chunk is trusted.
    pub(super) fn validate(&self, max_candidates: usize) -> Result<()> {
        let hex = |text: &String| {
            text.len() == 64
                && text
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        };
        ensure!(
            self.candidate_count <= max_candidates
                && self.range_count <= MAX_RANGES
                && self.address_chunks.len()
                    == self.candidate_count.div_ceil(ADDRESS_ROWS_PER_CHUNK)
                && self.candidate_chunks.len()
                    == self.candidate_count.div_ceil(CANDIDATES_PER_CHUNK)
                && self.range_chunks.len() == self.range_count.div_ceil(RANGE_ROWS_PER_CHUNK)
                && self.address_chunks.iter().all(hex)
                && self.range_chunks.iter().all(hex)
                && self.candidate_chunks.iter().all(|chunk| {
                    hex(&chunk.sha256)
                        && chunk.raw_bytes.map_or(
                            (2..=MAX_CANDIDATE_CHUNK_BYTES).contains(&chunk.bytes),
                            |raw| {
                                (2..=MAX_CANDIDATE_CHUNK_BYTES).contains(&raw)
                                    && (1..=MAX_STORED_CHUNK_BYTES).contains(&chunk.bytes)
                            },
                        )
                })
                && self.file_bytes
                    == self
                        .ranges_offset()
                        .saturating_add(self.range_count as u64 * RANGE_ROW_BYTES as u64)
                && self.file == self.name()?,
            "invalid sweep inventory index"
        );
        Ok(())
    }

    /// The retained allocation of this index, for cache accounting.
    pub(super) fn weight(&self) -> usize {
        self.file.capacity()
            + self.address_chunks.capacity() * size_of::<String>()
            + self.range_chunks.capacity() * size_of::<String>()
            + self.candidate_chunks.capacity() * size_of::<CandidateChunk>()
            + (self.address_chunks.len() + self.range_chunks.len() + self.candidate_chunks.len())
                * 64
    }

    fn open(&self, root: &Path, directory: &Path) -> Result<File> {
        let path = directory.join(&self.file);
        let file = crate::source_index::open_checked(&path, false)
            .with_context(|| format!("opening sweep inventory {}", path.display()))?;
        crate::store::trust::admit_local_cached_file(root, &path, &file)?;
        ensure!(
            file.metadata()?.len() == self.file_bytes,
            "invalid sweep inventory file"
        );
        Ok(file)
    }

    fn chunk(
        file: &mut (impl Read + Seek),
        offset: u64,
        bytes: usize,
        sha256: &str,
    ) -> Result<Vec<u8>> {
        let mut buffer = vec![0; bytes];
        file.seek(SeekFrom::Start(offset))?;
        file.read_exact(&mut buffer)?;
        ensure!(
            digest(&buffer) == sha256,
            "sweep inventory chunk digest mismatch"
        );
        Ok(buffer)
    }

    /// Entry addresses and instruction modes of the candidates in `range`.
    pub(super) fn addresses(
        &self,
        root: &Path,
        directory: &Path,
        range: Range<usize>,
    ) -> Result<Vec<(u64, Option<ArmMode>)>> {
        ensure!(
            range.start <= range.end && range.end <= self.candidate_count,
            "sweep inventory address range exceeds candidate count"
        );
        if range.is_empty() {
            return Ok(Vec::new());
        }
        self.addresses_from(&mut self.open(root, directory)?, range)
    }

    fn addresses_from(
        &self,
        file: &mut (impl Read + Seek),
        range: Range<usize>,
    ) -> Result<Vec<(u64, Option<ArmMode>)>> {
        let mut rows = Vec::with_capacity(range.len());
        let first = range.start / ADDRESS_ROWS_PER_CHUNK;
        let last = (range.end - 1) / ADDRESS_ROWS_PER_CHUNK;
        for chunk in first..=last {
            let base = chunk * ADDRESS_ROWS_PER_CHUNK;
            let count = (self.candidate_count - base).min(ADDRESS_ROWS_PER_CHUNK);
            let bytes = Self::chunk(
                file,
                (base * ADDRESS_ROW_BYTES) as u64,
                count * ADDRESS_ROW_BYTES,
                &self.address_chunks[chunk],
            )?;
            for (index, row) in bytes.chunks_exact(ADDRESS_ROW_BYTES).enumerate() {
                if !range.contains(&(base + index)) {
                    continue;
                }
                let mode = match row[8] {
                    0 => None,
                    1 => Some(ArmMode::Arm),
                    2 => Some(ArmMode::Thumb),
                    _ => anyhow::bail!("invalid sweep inventory instruction mode"),
                };
                rows.push((u64::from_le_bytes(row[..8].try_into()?), mode));
            }
        }
        Ok(rows)
    }

    /// The candidates in `range`, each checked against its address row.
    pub(super) fn candidates(
        &self,
        root: &Path,
        directory: &Path,
        range: Range<usize>,
    ) -> Result<Vec<FunctionCandidate>> {
        ensure!(
            range.start <= range.end && range.end <= self.candidate_count,
            "sweep inventory address range exceeds candidate count"
        );
        if range.is_empty() {
            return Ok(Vec::new());
        }
        let mut file = self.open(root, directory)?;
        let addresses = self.addresses_from(&mut file, range.clone())?;
        self.candidates_from(&mut file, range, &addresses)
    }

    fn candidates_from(
        &self,
        file: &mut (impl Read + Seek),
        range: Range<usize>,
        addresses: &[(u64, Option<ArmMode>)],
    ) -> Result<Vec<FunctionCandidate>> {
        let mut rows = Vec::with_capacity(range.len());
        let first = range.start / CANDIDATES_PER_CHUNK;
        let last = (range.end - 1) / CANDIDATES_PER_CHUNK;
        let mut offset = self.candidate_chunks[..first]
            .iter()
            .fold(self.candidates_offset(), |offset, chunk| {
                offset + u64::from(chunk.bytes)
            });
        for chunk in first..=last {
            let index = &self.candidate_chunks[chunk];
            let stored = Self::chunk(file, offset, index.bytes as usize, &index.sha256)?;
            offset += u64::from(index.bytes);
            let bytes = match index.raw_bytes {
                None => stored,
                Some(raw) => inflate(&stored, raw as usize)?,
            };
            let base = chunk * CANDIDATES_PER_CHUNK;
            let decoded: Vec<FunctionCandidate> = serde_json::from_slice(&bytes)?;
            ensure!(
                decoded.len() == (self.candidate_count - base).min(CANDIDATES_PER_CHUNK),
                "sweep inventory chunk has an unexpected candidate count"
            );
            rows.extend(
                decoded
                    .into_iter()
                    .enumerate()
                    .filter(|(index, _)| range.contains(&(base + index)))
                    .map(|(_, candidate)| candidate),
            );
        }
        ensure!(
            rows.len() == addresses.len()
                && rows
                    .iter()
                    .zip(addresses)
                    .all(|(row, &(address, mode))| row.address == address && row.arm_mode == mode),
            "sweep inventory candidates disagree with their address rows"
        );
        Ok(rows)
    }

    /// Verify each candidate chunk once, with the same address and mode
    /// checks used by a detached export page.
    pub(super) fn verify_export_candidates(&self, root: &Path, directory: &Path) -> Result<()> {
        let mut previous = None;
        for offset in (0..self.candidate_count).step_by(CANDIDATES_PER_CHUNK) {
            let end = (offset + CANDIDATES_PER_CHUNK).min(self.candidate_count);
            for row in self.candidates(root, directory, offset..end)? {
                ensure!(
                    previous.is_none_or(|prior| prior < row.address),
                    "sweep addresses are not unique and ordered at {:#x}",
                    row.address
                );
                previous = Some(row.address);
            }
        }
        Ok(())
    }

    pub(super) fn capsule_name(&self) -> &str {
        &self.file
    }

    pub(super) fn capsule_addresses(&self, bytes: &[u8]) -> Result<Vec<u64>> {
        ensure!(
            bytes.len() as u64 == self.file_bytes,
            "invalid capsule inventory size"
        );
        ensure!(self.candidate_count > 0, "capsule requires candidates");
        let mut file = std::io::Cursor::new(bytes);
        let range = 0..self.candidate_count;
        let addresses = self.addresses_from(&mut file, range.clone())?;
        self.candidates_from(&mut file, range, &addresses)?;
        if self.range_count > 0 {
            self.ranges_from(&mut file, 0..self.range_count)?;
        }
        ensure!(
            addresses.windows(2).all(|pair| pair[0].0 < pair[1].0),
            "capsule addresses are not distinct and sorted"
        );
        Ok(addresses.into_iter().map(|(address, _)| address).collect())
    }

    pub(super) fn ranges(
        &self,
        root: &Path,
        directory: &Path,
        range: Range<usize>,
    ) -> Result<Vec<ExecutableRange>> {
        ensure!(
            range.start <= range.end && range.end <= self.range_count,
            "sweep inventory range page exceeds range count"
        );
        if range.is_empty() {
            return Ok(Vec::new());
        }
        self.ranges_from(&mut self.open(root, directory)?, range)
    }

    fn ranges_from(
        &self,
        file: &mut (impl Read + Seek),
        range: Range<usize>,
    ) -> Result<Vec<ExecutableRange>> {
        let mut rows = Vec::with_capacity(range.len());
        let first = range.start / RANGE_ROWS_PER_CHUNK;
        let last = (range.end - 1) / RANGE_ROWS_PER_CHUNK;
        for chunk in first..=last {
            let base = chunk * RANGE_ROWS_PER_CHUNK;
            let count = (self.range_count - base).min(RANGE_ROWS_PER_CHUNK);
            let bytes = Self::chunk(
                file,
                self.ranges_offset() + (base * RANGE_ROW_BYTES) as u64,
                count * RANGE_ROW_BYTES,
                &self.range_chunks[chunk],
            )?;
            for (index, row) in bytes.chunks_exact(RANGE_ROW_BYTES).enumerate() {
                if range.contains(&(base + index)) {
                    rows.push(ExecutableRange {
                        start: u64::from_le_bytes(row[..8].try_into()?),
                        end: u64::from_le_bytes(row[8..].try_into()?),
                    });
                }
            }
        }
        Ok(rows)
    }
}

/// Inflate a verified chunk to exactly `raw` bytes.
fn inflate(stored: &[u8], raw: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(raw);
    let mut inflater = flate2::bufread::DeflateDecoder::new(stored);
    (&mut inflater)
        .take(raw as u64 + 1)
        .read_to_end(&mut bytes)
        .context("inflating a sweep inventory chunk")?;
    ensure!(
        bytes.len() == raw && inflater.total_in() == stored.len() as u64,
        "sweep inventory chunk does not inflate to its recorded size"
    );
    Ok(bytes)
}

struct TemporaryInventory(PathBuf);

impl Drop for TemporaryInventory {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// A complete inventory held at a private filename until its data is synced.
pub(super) struct StagedInventory {
    // Dropped before the temporary path so Windows can remove the file.
    file: File,
    temporary: TemporaryInventory,
    index: InventoryIndex,
}

impl StagedInventory {
    pub(super) fn index(&self) -> &InventoryIndex {
        &self.index
    }

    pub(super) fn sync(&self) -> Result<()> {
        if !crate::capsule::omit_draft_sync(&self.temporary.0) {
            self.file.sync_all()?;
        }
        Ok(())
    }

    /// Link the synced inventory under its content name.
    pub(super) fn publish(self, directory: &Path) -> Result<()> {
        let Self {
            file,
            temporary,
            index,
        } = self;
        drop(file);
        match crate::store::publish_new(&temporary.0, &directory.join(&index.file)) {
            Ok(()) => Ok(()),
            // The name is the digest of every chunk digest, so an existing
            // file is this inventory. Readers verify the chunks they use.
            Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok(()),
            Err(error) => Err(error).context("publishing sweep inventory"),
        }
    }
}

/// Encode one discovery inventory in a private file, one chunk at a time.
pub(super) fn stage(
    candidates: &[FunctionCandidate],
    ranges: &[ExecutableRange],
    temporary: PathBuf,
) -> Result<StagedInventory> {
    let mut index = InventoryIndex {
        file: String::new(),
        file_bytes: 0,
        candidate_count: candidates.len(),
        range_count: ranges.len(),
        unexplored_bytes: ranges.iter().fold(0_u64, |total, range| {
            total.saturating_add(range.end.saturating_sub(range.start))
        }),
        address_chunks: Vec::new(),
        candidate_chunks: Vec::new(),
        range_chunks: Vec::new(),
    };
    crate::sweep_results::admit_private_write_directory(
        temporary
            .parent()
            .context("sweep inventory has no parent")?,
    )?;
    let file = crate::sweep_results::create_private_sweep_file(&temporary)?;
    let temporary = TemporaryInventory(temporary);
    let mut output = BufWriter::new(file);
    let mut buffer = Vec::new();
    for chunk in candidates.chunks(ADDRESS_ROWS_PER_CHUNK) {
        buffer.clear();
        for candidate in chunk {
            buffer.extend_from_slice(&candidate.address.to_le_bytes());
            buffer.push(mode_tag(candidate.arm_mode));
        }
        output.write_all(&buffer)?;
        index.address_chunks.push(digest(&buffer));
    }
    for chunk in candidates.chunks(CANDIDATES_PER_CHUNK) {
        buffer.clear();
        serde_json::to_writer(&mut buffer, chunk)?;
        ensure!(
            buffer.len() <= MAX_CANDIDATE_CHUNK_BYTES as usize,
            "sweep inventory candidate chunk exceeds its size limit"
        );
        let mut deflater = flate2::write::DeflateEncoder::new(
            Vec::with_capacity(buffer.len() / 4),
            flate2::Compression::new(6),
        );
        deflater.write_all(&buffer)?;
        let stored = deflater.finish()?;
        output.write_all(&stored)?;
        index.candidate_chunks.push(CandidateChunk {
            bytes: u32::try_from(stored.len())?,
            sha256: digest(&stored),
            raw_bytes: Some(buffer.len() as u32),
        });
    }
    for chunk in ranges.chunks(RANGE_ROWS_PER_CHUNK) {
        buffer.clear();
        for range in chunk {
            buffer.extend_from_slice(&range.start.to_le_bytes());
            buffer.extend_from_slice(&range.end.to_le_bytes());
        }
        output.write_all(&buffer)?;
        index.range_chunks.push(digest(&buffer));
    }
    let file = output.into_inner().map_err(|error| error.into_error())?;
    index.file_bytes = index
        .ranges_offset()
        .saturating_add(ranges.len() as u64 * RANGE_ROW_BYTES as u64);
    index.file = index.name()?;
    Ok(StagedInventory {
        file,
        temporary,
        index,
    })
}

#[cfg(test)]
pub(super) fn write(
    directory: &Path,
    candidates: &[FunctionCandidate],
    ranges: &[ExecutableRange],
    temporary: &Path,
) -> Result<InventoryIndex> {
    let staged = stage(candidates, ranges, temporary.to_owned())?;
    staged.sync()?;
    let index = staged.index().clone();
    staged.publish(directory)?;
    Ok(index)
}
