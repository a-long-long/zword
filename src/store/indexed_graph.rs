//! Version 4 stores the authenticated graph manifest separately from the
//! compact block streams. A reader can verify one block without decoding
//! the other blocks or reopening the input snapshot.

use std::cell::RefCell;
use std::io::{self, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use sha2::{Digest, Sha256};

use crate::analysis::{Block, FunctionGraph};
use crate::batch_pack::{self, PayloadReader};
use crate::graph_codec::{self, BlockCheckpoint, BlockDecoder};
use crate::semantic_pack::ManifestCache;

use super::{
    BlockLocation, EncodedGraph, MAX_GRAPH_LOAD_BYTES, MAX_MANIFEST_BYTES, MAX_PAGE_BYTES,
    Manifest, derived, validate_binary_id, validate_manifest,
};

pub(super) const VERSION: u8 = 4;
const HEADER_BYTES: usize = 26;
const ROW_BYTES: usize = 68;
const STREAMS: usize = 4;
const MAX_BLOCKS: usize = 1 << 16;
const MAX_INSTRUCTIONS: usize = 1 << 20;

// Reuse parsed indexes only after reading the exact envelope bytes from the
// newly opened container. The cache holds no block streams or file handles.
static PAGE_DIRECTORIES: ManifestCache<Directory> = ManifestCache::new(2 * 1024 * 1024);

const COLUMNS: [u8; STREAMS] = [
    batch_pack::COLUMN_GRAPH_STRUCTURE,
    batch_pack::COLUMN_BYTES,
    batch_pack::COLUMN_GRAPH_TEXT,
    batch_pack::COLUMN_EXTRA,
];

thread_local! {
    // iced-x86's formatter is not Send. Keep one reusable decoder in the
    // calling worker and retain only its wire identifier in the payload.
    static DECODER: RefCell<Option<(u8, BlockDecoder)>> = const { RefCell::new(None) };
}

/// The payload starts with the compact manifest and fixed-size index rows,
/// then contains the block portions of the four compact codec streams.
struct Layout {
    model: u8,
    metadata_bytes: u32,
    block_count: u32,
    stream_lengths: [u32; STREAMS],
}

impl Layout {
    fn header(&self) -> [u8; HEADER_BYTES] {
        let mut bytes = [0; HEADER_BYTES];
        bytes[..2].copy_from_slice(&[VERSION, self.model]);
        bytes[2..6].copy_from_slice(&self.metadata_bytes.to_le_bytes());
        bytes[6..10].copy_from_slice(&self.block_count.to_le_bytes());
        for (field, value) in bytes[10..].chunks_exact_mut(4).zip(self.stream_lengths) {
            field.copy_from_slice(&value.to_le_bytes());
        }
        bytes
    }

    fn parse(header: &[u8], payload_bytes: u64) -> Result<Self> {
        ensure!(
            header.len() == HEADER_BYTES && header[0] == VERSION,
            "invalid indexed graph header"
        );
        let layout = Self {
            model: header[1],
            metadata_bytes: word(&header[2..6]),
            block_count: word(&header[6..10]),
            stream_lengths: std::array::from_fn(|index| {
                let offset = 10 + 4 * index;
                word(&header[offset..offset + 4])
            }),
        };
        ensure!(
            graph_codec::model_supported(layout.model)
                && (1..=MAX_MANIFEST_BYTES).contains(&u64::from(layout.metadata_bytes))
                && layout.block_count as usize <= MAX_BLOCKS
                && payload_bytes <= MAX_GRAPH_LOAD_BYTES
                && payload_bytes == layout.payload_bytes(),
            "indexed graph header exceeds its bounds or does not match its payload"
        );
        Ok(layout)
    }

    fn index_bytes(&self) -> usize {
        self.block_count as usize * ROW_BYTES
    }

    fn payload_bytes(&self) -> u64 {
        u64::from(self.metadata_bytes)
            + self.index_bytes() as u64
            + self.stream_lengths.into_iter().map(u64::from).sum::<u64>()
    }

    fn stream_bases(&self) -> [u64; STREAMS] {
        let mut base = u64::from(self.metadata_bytes) + self.index_bytes() as u64;
        self.stream_lengths.map(|length| {
            let start = base;
            base += u64::from(length);
            start
        })
    }
}

/// Whether `header` is one of this layout and states `stored` payload bytes.
pub(super) fn readable(header: &[u8], stored: u64) -> bool {
    Layout::parse(header, stored).is_ok()
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_le_bytes(bytes.try_into().expect("four-byte field"))
}

fn address(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes.try_into().expect("eight-byte field"))
}

/// Preserve the compact canonical JSON already produced by the pin writer.
/// A canonical BlockLocation array has only integer fields and hex strings,
/// so the first closing bracket after its key terminates the array.
fn small_manifest(canonical: &[u8]) -> Result<Vec<u8>> {
    let key = br#","block_index":["#;
    let start = canonical
        .windows(key.len())
        .position(|window| window == key)
        .context("canonical graph manifest is missing its block index")?
        + key.len();
    let end = canonical[start..]
        .iter()
        .position(|byte| *byte == b']')
        .context("canonical graph manifest has an unclosed block index")?
        + start;
    let mut small = Vec::with_capacity(canonical.len() - (end - start));
    small.extend_from_slice(&canonical[..start]);
    small.extend_from_slice(&canonical[end..]);
    Ok(small)
}

pub(super) fn stage(
    graph: &FunctionGraph,
    canonical: &EncodedGraph,
) -> Result<Option<batch_pack::Staged>> {
    let (encoded, index) = graph_codec::encode_indexed(graph)?;
    let streams = [
        encoded.structure.as_slice(),
        encoded.bytes.as_slice(),
        encoded.text.as_slice(),
        encoded.extra.as_slice(),
    ];
    let stream_lengths = streams.map(|stream| stream.len());
    if stream_lengths
        .iter()
        .map(|&length| length as u64)
        .sum::<u64>()
        > MAX_GRAPH_LOAD_BYTES
    {
        return Ok(None);
    }
    let blocks = &canonical.manifest.block_index;
    if blocks.len() > MAX_BLOCKS
        || blocks
            .iter()
            .any(|block| block.length > MAX_PAGE_BYTES as u64)
    {
        return Ok(None);
    }
    ensure!(
        index.blocks.len() == blocks.len(),
        "indexed graph checkpoint count does not match the canonical blocks"
    );
    let prefix = index.blocks.first().map_or_else(
        || stream_lengths.map(|length| length as u32),
        |row| row.offsets,
    );
    let trimmed =
        std::array::from_fn::<_, STREAMS, _>(|index| &streams[index][prefix[index] as usize..]);
    let metadata = small_manifest(&canonical.encoded_manifest)?;
    let layout = Layout {
        model: index.model,
        metadata_bytes: metadata.len() as u32,
        block_count: blocks.len() as u32,
        stream_lengths: trimmed.map(|stream| stream.len() as u32),
    };
    if layout.payload_bytes() > MAX_GRAPH_LOAD_BYTES {
        return Ok(None);
    }
    let decoded = graph_codec::decode_unspelled_versioned(
        encoded.version(),
        streams[0],
        streams[1],
        streams[2],
        streams[3],
    );
    if !decoded.is_ok_and(|decoded| graph_codec::same_graph(&decoded, graph, false)) {
        return Ok(None);
    }
    let mut rows = Vec::with_capacity(layout.index_bytes());
    for (block, checkpoint) in blocks.iter().zip(index.blocks) {
        rows.extend_from_slice(&block.start.to_le_bytes());
        rows.extend_from_slice(&(block.length as u32).to_le_bytes());
        rows.extend_from_slice(&derived::digest(&block.sha256)?);
        for (offset, prefix) in checkpoint.offsets.into_iter().zip(prefix) {
            rows.extend_from_slice(
                &offset
                    .checked_sub(prefix)
                    .context("indexed graph checkpoint precedes the first block")?
                    .to_le_bytes(),
            );
        }
        rows.extend_from_slice(&checkpoint.expected_block.to_le_bytes());
    }
    let mut writer = batch_pack::EntryEncoder::new();
    writer.write_owned_column(batch_pack::COLUMN_GENERAL, metadata)?;
    writer.write_column(batch_pack::COLUMN_GENERAL, &rows)?;
    let streams = [
        encoded.structure,
        encoded.bytes,
        encoded.text,
        encoded.extra,
    ];
    for ((column, mut stream), prefix) in COLUMNS.into_iter().zip(streams).zip(prefix) {
        if prefix != 0 {
            drop(stream.drain(..prefix as usize));
        }
        writer.write_owned_column(column, stream)?;
    }
    Ok(Some(writer.finish_derived(
        graph.entry,
        batch_pack::Kind::Graph,
        derived::digest(&canonical.manifest_digest)?,
        &layout.header(),
    )))
}

pub(super) fn open(
    located: &batch_pack::Located,
    artifact_id: &str,
    header: &[u8],
    mut payload: PayloadReader,
    paged: bool,
) -> Result<(Arc<Manifest>, BlockSource)> {
    let payload_bytes = located.payload_bytes();
    let layout = Layout::parse(header, payload_bytes)?;
    let encoded_len = HEADER_BYTES + layout.metadata_bytes as usize + layout.index_bytes();
    let mut encoded = Vec::with_capacity(encoded_len);
    encoded.extend_from_slice(header);
    encoded.resize(encoded_len, 0);
    payload.read_exact(&mut encoded[HEADER_BYTES..])?;
    let decode = |encoded: &[u8]| read_directory(layout, &encoded[HEADER_BYTES..], artifact_id);
    let directory = if paged {
        PAGE_DIRECTORIES.get_or_decode(artifact_id, payload_bytes, encoded, decode)?
    } else {
        Arc::new(decode(&encoded)?)
    };
    let binary_id = located
        .container()
        .parent()
        .and_then(Path::parent)
        .and_then(Path::file_name)
        .and_then(|name| name.to_str())
        .context("batch container is outside an object directory")?;
    validate_binary_id(binary_id)?;
    ensure!(
        directory.manifest.entry == located.address() && directory.manifest.binary_id == binary_id,
        "indexed graph metadata does not describe the pinned function"
    );
    let manifest = Arc::clone(&directory.manifest);
    let source = BlockSource {
        payload,
        directory,
        streams: Default::default(),
        block: Vec::new(),
        cached_block: None,
        position: 0,
    };
    Ok((manifest, source))
}

struct Directory {
    manifest: Arc<Manifest>,
    checkpoints: Vec<BlockCheckpoint>,
    stream_lengths: [u32; STREAMS],
    stream_bases: [u64; STREAMS],
    model: u8,
    canonical_len: u64,
}

fn read_directory(layout: Layout, encoded: &[u8], artifact_id: &str) -> Result<Directory> {
    let (metadata, rows) = encoded.split_at(layout.metadata_bytes as usize);
    let mut manifest: Manifest = serde_json::from_slice(metadata)?;
    let limit = manifest.limits;
    ensure!(
        manifest.block_index.is_empty()
            && manifest.block_count == layout.block_count as usize
            && (1..=MAX_INSTRUCTIONS).contains(&limit.max_instructions)
            && (1..=MAX_BLOCKS).contains(&limit.max_blocks)
            && manifest.block_count <= limit.max_blocks
            && manifest.instruction_count <= limit.max_instructions,
        "indexed graph metadata does not describe the bounded pinned function"
    );
    let (blocks, checkpoints, length) = read_index(&layout, rows)?;
    manifest.block_index = blocks;
    validate_manifest(&manifest, Some(length))?;
    let mut canonical = HashedManifest {
        hash: Sha256::new(),
        bytes: 0,
    };
    {
        let mut buffered = BufWriter::new(&mut canonical);
        serde_json::to_writer(&mut buffered, &manifest)?;
        buffered.flush()?;
    }
    ensure!(
        format!("{:x}", canonical.hash.finalize()) == artifact_id,
        "indexed graph manifest failed SHA-256 verification"
    );
    Ok(Directory {
        manifest: Arc::new(manifest),
        checkpoints,
        stream_lengths: layout.stream_lengths,
        stream_bases: layout.stream_bases(),
        model: layout.model,
        canonical_len: length,
    })
}

fn read_index(
    layout: &Layout,
    rows: &[u8],
) -> Result<(Vec<BlockLocation>, Vec<BlockCheckpoint>, u64)> {
    let count = layout.block_count as usize;
    ensure!(
        rows.len() == layout.index_bytes(),
        "indexed graph block index has the wrong size"
    );
    let mut blocks = Vec::with_capacity(count);
    let mut checkpoints: Vec<BlockCheckpoint> = Vec::with_capacity(count);
    let mut offset = 0_u64;
    for row in rows.chunks_exact(ROW_BYTES) {
        let start = address(&row[..8]);
        let length = u64::from(word(&row[8..12]));
        ensure!(
            (1..=MAX_PAGE_BYTES as u64).contains(&length),
            "indexed graph block exceeds its canonical byte bound"
        );
        let offsets = std::array::from_fn(|index| {
            let field = 44 + 4 * index;
            word(&row[field..field + 4])
        });
        if let Some(previous) = checkpoints.last() {
            validate_slices(previous.offsets, offsets)?;
        } else {
            ensure!(offsets == [0; STREAMS], "indexed graph streams have a gap");
        }
        checkpoints.push(BlockCheckpoint {
            offsets,
            expected_block: address(&row[60..68]),
        });
        let digest_bytes: [u8; 32] = row[12..44].try_into().expect("SHA-256 field");
        let digest = sha2::digest::Output::<Sha256>::from(digest_bytes);
        blocks.push(BlockLocation {
            start,
            offset,
            length,
            sha256: format!("{digest:x}"),
        });
        offset += length + 1;
    }
    if let Some(last) = checkpoints.last() {
        validate_slices(last.offsets, layout.stream_lengths)?;
    } else {
        ensure!(
            layout.stream_lengths == [0; STREAMS],
            "empty indexed graph has block stream data"
        );
    }
    ensure!(
        offset <= crate::semantic_pack::MAX_PACK_BYTES,
        "indexed graph canonical payload exceeds the pack size limit"
    );
    Ok((blocks, checkpoints, offset))
}

fn validate_slices(start: [u32; STREAMS], end: [u32; STREAMS]) -> Result<()> {
    ensure!(
        start[0] < end[0] && start.into_iter().zip(end).all(|(start, end)| start <= end),
        "indexed graph block streams overlap or run backwards"
    );
    Ok(())
}

struct HashedManifest {
    hash: Sha256,
    bytes: u64,
}

impl Write for HashedManifest {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.bytes += bytes.len() as u64;
        if self.bytes > MAX_MANIFEST_BYTES {
            return Err(io::Error::other(
                "indexed graph manifest exceeds its size limit",
            ));
        }
        self.hash.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

pub(super) struct BlockSource {
    payload: PayloadReader,
    directory: Arc<Directory>,
    streams: [Vec<u8>; STREAMS],
    block: Vec<u8>,
    cached_block: Option<usize>,
    position: u64,
}

impl BlockSource {
    pub(super) fn len(&self) -> u64 {
        self.directory.canonical_len
    }

    /// Verify the decoded row against its pinned canonical length and digest.
    pub(super) fn read_verified_block(&mut self, index: usize) -> Result<Block> {
        self.cached_block = None;
        let directory = &self.directory;
        let checkpoint = directory
            .checkpoints
            .get(index)
            .context("indexed graph block ordinal is outside the manifest")?;
        let ends = directory
            .checkpoints
            .get(index + 1)
            .map_or(directory.stream_lengths, |next| next.offsets);
        for (stream, buffer) in self.streams.iter_mut().enumerate() {
            let start = checkpoint.offsets[stream];
            buffer.resize((ends[stream] - start) as usize, 0);
            if !buffer.is_empty() {
                self.payload.seek(SeekFrom::Start(
                    directory.stream_bases[stream] + u64::from(start),
                ))?;
                self.payload.read_exact(buffer)?;
            }
        }
        let location = &directory.manifest.block_index[index];
        let length = location.length as usize;
        // Each canonical instruction object uses more than 32 bytes even
        // with empty strings. Limit attacker-controlled codec allocations
        // using the already authenticated size of this block.
        let max_instructions = directory.manifest.instruction_count.min(length / 32);
        let model = directory.model;
        let block = DECODER.with(|decoder| {
            let mut decoder = decoder.borrow_mut();
            if decoder.as_ref().is_none_or(|(cached, _)| *cached != model) {
                *decoder = Some((model, BlockDecoder::new(model)?));
            }
            let (_, decoder) = decoder.as_mut().expect("decoder for the current model");
            decoder.decode(
                checkpoint.expected_block,
                max_instructions,
                &self.streams[0],
                &self.streams[1],
                &self.streams[2],
                &self.streams[3],
            )
        })?;
        ensure!(
            block.start == location.start,
            "indexed graph block address mismatch"
        );
        self.block.clear();
        serde_json::to_writer(
            ExactBlockWriter {
                bytes: &mut self.block,
                length,
            },
            &block,
        )?;
        ensure!(
            self.block.len() == length
                && format!("{:x}", Sha256::digest(&self.block)) == location.sha256,
            "indexed graph block failed length or SHA-256 verification"
        );
        Ok(block)
    }
}

struct ExactBlockWriter<'a> {
    bytes: &'a mut Vec<u8>,
    length: usize,
}

impl Write for ExactBlockWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > self.length - self.bytes.len() {
            return Err(io::Error::other(
                "indexed graph block exceeds authenticated size",
            ));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Read for BlockSource {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        if out.is_empty() || self.position >= self.len() {
            return Ok(0);
        }
        let locations = &self.directory.manifest.block_index;
        let index = locations.partition_point(|location| location.offset <= self.position) - 1;
        let offset = (self.position - locations[index].offset) as usize;
        if self.cached_block != Some(index) {
            self.read_verified_block(index).map_err(io::Error::other)?;
            self.block.push(b'\n');
            self.cached_block = Some(index);
        }
        let count = out.len().min(self.block.len() - offset);
        out[..count].copy_from_slice(&self.block[offset..offset + count]);
        self.position += count as u64;
        Ok(count)
    }
}

impl Seek for BlockSource {
    fn seek(&mut self, target: SeekFrom) -> io::Result<u64> {
        let position = match target {
            SeekFrom::Start(position) => Some(position),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
            SeekFrom::End(delta) => self.len().checked_add_signed(delta),
        };
        self.position = position
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid graph seek"))?;
        Ok(self.position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compact_metadata_preserves_the_rest_of_the_canonical_manifest() {
        let canonical = br#"{"warnings":["quoted \"block_index\":[ and ]"],"block_index":[{"start":100,"offset":0,"length":45,"sha256":"8956"}],"exception_cleanup":{"ordinary_block_count":1}}"#;
        let compact = br#"{"warnings":["quoted \"block_index\":[ and ]"],"block_index":[],"exception_cleanup":{"ordinary_block_count":1}}"#;
        assert_eq!(small_manifest(canonical).unwrap(), compact);
        assert!(small_manifest(br#"{"warnings":[]}"#).is_err());
    }

    #[test]
    fn indexed_ranges_require_exact_sizes_and_monotonic_checkpoints() {
        let layout = Layout {
            model: 1,
            metadata_bytes: 100,
            block_count: 2,
            stream_lengths: [8, 2, 3, 4],
        };
        let header = layout.header();
        assert!(Layout::parse(&header, layout.payload_bytes()).is_ok());
        assert!(Layout::parse(&header, layout.payload_bytes() + 1).is_err());
        assert!(Layout::parse(&header[..25], layout.payload_bytes()).is_err());

        let mut rows = [0_u8; 2 * ROW_BYTES];
        rows[8..12].copy_from_slice(&5_u32.to_le_bytes());
        rows[ROW_BYTES + 8..ROW_BYTES + 12].copy_from_slice(&7_u32.to_le_bytes());
        rows[ROW_BYTES + 44..ROW_BYTES + 48].copy_from_slice(&4_u32.to_le_bytes());
        rows[ROW_BYTES + 48..ROW_BYTES + 52].copy_from_slice(&2_u32.to_le_bytes());
        let (blocks, checkpoints, length) = read_index(&layout, &rows).unwrap();
        assert_eq!(blocks[1].offset, 6);
        assert_eq!(checkpoints[1].offsets, [4, 2, 0, 0]);
        assert_eq!(length, 14);
        assert!(read_index(&layout, &rows[..rows.len() - 1]).is_err());

        rows[ROW_BYTES + 48..ROW_BYTES + 52].copy_from_slice(&3_u32.to_le_bytes());
        assert!(read_index(&layout, &rows).is_err());
        rows[ROW_BYTES + 48..ROW_BYTES + 52].copy_from_slice(&2_u32.to_le_bytes());
        rows[44..48].copy_from_slice(&1_u32.to_le_bytes());
        assert!(read_index(&layout, &rows).is_err());
    }
}
