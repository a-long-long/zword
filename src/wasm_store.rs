use std::{
    collections::VecDeque,
    fs::{self, File, OpenOptions},
    io::{self, BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::sweep_results::{Isolated, isolate_member};

use crate::{
    store::{
        Materialization, is_redirect, object_directory, snapshot_input, trust, validate_binary_id,
    },
    wasm::{
        self, MAX_MODULE_BYTES, MAX_OPERATORS, MAX_PAGE_ITEMS, WasmDiagnostic, WasmFunction,
        WasmLocalGroup, WasmOperator, WasmPseudocodeLine, WasmStatus,
    },
};

const SCHEMA_VERSION: u32 = 1;
const SEMANTIC_FORMAT: &str = "wasm_operator_stack";
const PSEUDOCODE_FORMAT: &str = "wasm_pseudocode";
const CHUNK_OPERATORS: usize = 64;
const MAX_CHUNK_BYTES: u64 = 256 * 1024;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const TRAILER_MAGIC: &[u8; 8] = b"ZWORDW01";
const TRAILER_BYTES: u64 = 16;
const MAX_CACHED_MANIFESTS: usize = 8;
const MAX_CACHED_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;
static CACHED_MANIFESTS: Mutex<VecDeque<CachedManifest>> = Mutex::new(VecDeque::new());

#[derive(Debug, Serialize)]
pub struct WasmArtifact {
    pub artifact_id: String,
    #[serde(flatten)]
    pub metadata: WasmArtifactMetadata,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WasmArtifactMetadata {
    pub schema_version: u32,
    pub semantic_format: String,
    /// SHA-256 of the immutable input backing all operator source spans.
    pub binary_id: String,
    pub index: u32,
    pub status: WasmStatus,
    pub diagnostic: Option<WasmDiagnostic>,
    pub module_size: u64,
    /// Validation covers the selected body and the module metadata it references.
    pub function_body_validated: bool,
    pub operator_count: usize,
    pub function: Option<WasmFunction>,
    pub total_local_groups: u32,
    pub local_groups_preview: Vec<WasmLocalGroup>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unmodeled_operator_count: Option<usize>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    metadata: WasmArtifactMetadata,
    chunks: Vec<Chunk>,
}

struct CachedManifest {
    path: PathBuf,
    file_size: u64,
    manifest_size: u64,
    manifest: Arc<Manifest>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Chunk {
    offset: u64,
    length: u64,
    sha256: String,
}

#[derive(Debug, Serialize)]
pub struct WasmArtifactPage {
    pub artifact: WasmArtifact,
    pub operators: Vec<WasmOperator>,
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
}

pub type WasmPseudocodeArtifact = WasmArtifact;

#[derive(Debug, Serialize)]
pub struct WasmPseudocodePage {
    pub artifact: WasmPseudocodeArtifact,
    pub lines: Vec<WasmPseudocodeLine>,
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
}

pub fn build(path: &Path, root: &Path, index: u32) -> Result<WasmArtifact> {
    // Retain the complete byte evidence even when the analyzer size limit is hit.
    let snapshot = snapshot_input(path, root, crate::store::default_max_input_bytes())?;
    build_with_snapshot(root, &snapshot.binary_id, index, &snapshot.path)
}

/// Build against an already verified store snapshot, as returned by
/// `snapshot_input` or `open_snapshot`.
pub fn build_with_snapshot(
    root: &Path,
    binary_id: &str,
    index: u32,
    path: &Path,
) -> Result<WasmArtifact> {
    let snapshot = WasmSnapshot::open(root, binary_id, path)?;
    let writer = PackedWriter::new(root, binary_id, &snapshot)?;
    let artifact = writer.build(index, SEMANTIC_FORMAT, |emit| {
        let mut operator_count = 0;
        let result =
            wasm::visit_function(path, &snapshot.bytes, index, 0, MAX_OPERATORS, |operator| {
                emit(operator)?;
                operator_count += 1;
                Ok(())
            })?;
        Ok(WasmArtifactMetadata {
            schema_version: SCHEMA_VERSION,
            semantic_format: SEMANTIC_FORMAT.to_owned(),
            binary_id: binary_id.to_owned(),
            index,
            status: result.status,
            diagnostic: result.diagnostic,
            module_size: snapshot.module_size,
            function_body_validated: result.status == WasmStatus::Complete,
            operator_count,
            function: result.function,
            total_local_groups: result.total_local_groups,
            local_groups_preview: result.local_groups_preview,
            unmodeled_operator_count: None,
        })
    })?;
    writer.commit()?;
    Ok(artifact)
}

/// Build pseudocode against an already verified store snapshot.
pub fn build_pseudocode_with_snapshot(
    root: &Path,
    binary_id: &str,
    index: u32,
    path: &Path,
) -> Result<WasmPseudocodeArtifact> {
    let snapshot = WasmSnapshot::open(root, binary_id, path)?;
    let writer = PackedWriter::new(root, binary_id, &snapshot)?;
    let artifact = writer.pseudocode(index, |emit| {
        wasm::visit_pseudocode(
            path,
            &snapshot.bytes,
            index,
            crate::wasm_pseudocode::Profile::CURRENT,
            emit,
        )
    })?;
    writer.commit()?;
    Ok(artifact)
}

pub(crate) fn sweep_inventory_with_snapshot(
    root: &Path,
    binary_id: &str,
    path: &Path,
) -> Result<(usize, usize)> {
    let snapshot = WasmSnapshot::open(root, binary_id, path)?;
    wasm::sweep_inventory(path, &snapshot.bytes)
}

pub(crate) fn build_pseudocode_batch_with_snapshot(
    root: &Path,
    binary_id: &str,
    indices: &[u32],
    path: &Path,
    profile: crate::wasm_pseudocode::Profile,
) -> Result<Vec<Isolated<Result<WasmPseudocodeArtifact>>>> {
    let snapshot = WasmSnapshot::open(root, binary_id, path)?;
    let prepared = wasm::prepare_pseudocode_batch(path, &snapshot.bytes, indices)?;
    let writer = PackedWriter::new(root, binary_id, &snapshot)?;
    // The module is scanned once for the batch; a panic in one function's
    // pseudocode is that function's alone and costs no second scan.
    let artifacts: Vec<_> = indices
        .iter()
        .copied()
        .zip(prepared)
        .map(|(index, function)| {
            isolate_member(|| {
                writer.pseudocode(index, |emit| {
                    wasm::visit_prepared_pseudocode(&snapshot.bytes, function, profile, emit)
                })
            })
        })
        .collect();
    // Files have already committed their contents. Make all successful names
    // durable before the sweep publishes any result rows that pin them.
    if artifacts
        .iter()
        .any(|artifact| matches!(artifact, Isolated::Built(Ok(_))))
    {
        writer.commit()?;
    }
    Ok(artifacts)
}

struct WasmSnapshot {
    directory: PathBuf,
    module_size: u64,
    bytes: Vec<u8>,
}

impl WasmSnapshot {
    fn open(root: &Path, binary_id: &str, path: &Path) -> Result<Self> {
        validate_binary_id(binary_id)?;
        let directory = object_directory(root, binary_id, false)?;
        let expected_directory = directory.canonicalize()?;
        let parent = path
            .parent()
            .context("snapshot path is missing its parent")?;
        let path_metadata = fs::symlink_metadata(path)?;
        ensure!(
            parent.canonicalize()? == expected_directory
                && !is_redirect(&path_metadata)
                && path_metadata.is_file(),
            "invalid WebAssembly snapshot path"
        );
        let input = File::open(path)?;
        let module_size = input.metadata()?.len();
        let mut bytes = Vec::new();
        let mut prefix = input.take(MAX_MODULE_BYTES + 1);
        prefix.read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == module_size.min(MAX_MODULE_BYTES + 1),
            "WebAssembly snapshot size changed while reading"
        );
        // The bytes analyzed under this identity must be the bytes it names.
        // A module past the analysis limit is hashed without being retained.
        let mut hasher = Sha256::new();
        hasher.update(&bytes);
        let mut hashed = bytes.len() as u64;
        let mut rest = prefix.into_inner();
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let read = rest.read(&mut buffer)?;
            if read == 0 {
                break;
            }
            hasher.update(&buffer[..read]);
            hashed += read as u64;
        }
        ensure!(
            hashed == module_size && format!("{:x}", hasher.finalize()) == binary_id,
            "WebAssembly snapshot digest or size mismatch"
        );
        Ok(Self {
            directory,
            module_size,
            bytes,
        })
    }
}

struct PackedWriter<'a> {
    root: &'a Path,
    binary_id: &'a str,
    snapshot: &'a WasmSnapshot,
    staging: Materialization,
}

impl<'a> PackedWriter<'a> {
    fn new(root: &'a Path, binary_id: &'a str, snapshot: &'a WasmSnapshot) -> Result<Self> {
        Ok(Self {
            root,
            binary_id,
            snapshot,
            staging: Materialization::new(root)?,
        })
    }

    fn commit(&self) -> Result<()> {
        #[cfg(unix)]
        File::open(&self.snapshot.directory)?.sync_all()?;
        Ok(())
    }

    fn pseudocode(
        &self,
        index: u32,
        visit: impl FnOnce(
            &mut dyn FnMut(WasmPseudocodeLine) -> Result<()>,
        ) -> Result<wasm::WasmPseudocodeSummary>,
    ) -> Result<WasmPseudocodeArtifact> {
        self.build(index, PSEUDOCODE_FORMAT, |emit| {
            let mut operator_count = 0;
            let result = visit(&mut |line| {
                emit(line)?;
                operator_count += 1;
                Ok(())
            })?;
            Ok(WasmArtifactMetadata {
                schema_version: SCHEMA_VERSION,
                semantic_format: PSEUDOCODE_FORMAT.to_owned(),
                binary_id: self.binary_id.to_owned(),
                index,
                status: result.status,
                diagnostic: result.diagnostic,
                module_size: self.snapshot.module_size,
                function_body_validated: result.function_body_validated,
                operator_count,
                function: result.function,
                total_local_groups: result.total_local_groups,
                local_groups_preview: result.local_groups_preview,
                unmodeled_operator_count: Some(result.unmodeled_operator_count),
            })
        })
    }

    fn build<T: Serialize>(
        &self,
        index: u32,
        semantic_format: &str,
        visit: impl FnOnce(&mut dyn FnMut(T) -> Result<()>) -> Result<WasmArtifactMetadata>,
    ) -> Result<WasmArtifact> {
        let temporary = self.staging.directory().join(format!("artifact-{index}"));
        let mut output = BufWriter::new(
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&temporary)?,
        );
        let mut chunks = Vec::new();
        let mut records = Vec::with_capacity(CHUNK_OPERATORS);
        let mut position = 0;
        let metadata = visit(&mut |record| {
            records.push(record);
            if records.len() == CHUNK_OPERATORS {
                write_chunk(&mut output, &mut position, &mut chunks, &mut records)?;
            }
            Ok(())
        })?;
        write_chunk(&mut output, &mut position, &mut chunks, &mut records)?;

        let manifest = Manifest { metadata, chunks };
        let encoded = encode(&manifest, MAX_MANIFEST_BYTES)
            .context("encoding WebAssembly artifact manifest")?;
        let length = encoded.len() as u64;
        let artifact_id = digest(&encoded);
        output.write_all(&encoded)?;
        output.write_all(&length.to_le_bytes())?;
        output.write_all(TRAILER_MAGIC)?;
        output.flush()?;
        output.get_ref().sync_all()?;
        drop(output);

        let directory = &self.snapshot.directory;
        let destination = artifact_path(directory, index, &artifact_id, semantic_format);
        match crate::store::publish_new(&temporary, &destination) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                open_artifact(
                    self.root,
                    self.binary_id,
                    index,
                    &artifact_id,
                    semantic_format,
                )
                .context("checking concurrently published WebAssembly artifact")?;
            }
            Err(error) => return Err(error).context("publishing WebAssembly artifact"),
        }
        Ok(WasmArtifact {
            artifact_id,
            metadata: manifest.metadata,
        })
    }
}

fn write_chunk<T: Serialize>(
    output: &mut impl Write,
    position: &mut u64,
    chunks: &mut Vec<Chunk>,
    records: &mut Vec<T>,
) -> Result<()> {
    if records.is_empty() {
        return Ok(());
    }
    let bytes = encode(records, MAX_CHUNK_BYTES).context("encoding WebAssembly artifact chunk")?;
    let length = bytes.len() as u64;
    output.write_all(&bytes)?;
    chunks.push(Chunk {
        offset: *position,
        length,
        sha256: digest(&bytes),
    });
    *position += length;
    records.clear();
    Ok(())
}

fn encode(value: &impl Serialize, limit: u64) -> Result<Vec<u8>> {
    struct BoundedBuffer {
        bytes: Vec<u8>,
        limit: u64,
    }

    impl Write for BoundedBuffer {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes.len() as u64 > self.limit - self.bytes.len() as u64 {
                return Err(io::Error::other("WebAssembly artifact size limit exceeded"));
            }
            self.bytes.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut buffer = BoundedBuffer {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut buffer, value)?;
    Ok(buffer.bytes)
}

pub fn page(
    root: &Path,
    binary_id: &str,
    index: u32,
    artifact_id: &str,
    offset: usize,
    limit: usize,
) -> Result<WasmArtifactPage> {
    let limit = page_limit(limit)?;
    let (mut input, manifest) =
        open_artifact(root, binary_id, index, artifact_id, SEMANTIC_FORMAT)?;
    let (operators, next_offset) = read_records(
        &mut input,
        &manifest,
        offset,
        limit,
        |operator: &WasmOperator| operator.index,
    )?;
    Ok(WasmArtifactPage {
        artifact: WasmArtifact {
            artifact_id: artifact_id.to_owned(),
            metadata: manifest.metadata.clone(),
        },
        operators,
        offset,
        limit,
        next_offset,
    })
}

pub fn pseudocode_page(
    root: &Path,
    binary_id: &str,
    index: u32,
    artifact_id: &str,
    offset: usize,
    limit: usize,
) -> Result<WasmPseudocodePage> {
    let limit = page_limit(limit)?;
    let (mut input, manifest) =
        open_artifact(root, binary_id, index, artifact_id, PSEUDOCODE_FORMAT)?;
    let (lines, next_offset) = read_records(
        &mut input,
        &manifest,
        offset,
        limit,
        |line: &WasmPseudocodeLine| line.operator_index,
    )?;
    Ok(WasmPseudocodePage {
        artifact: WasmArtifact {
            artifact_id: artifact_id.to_owned(),
            metadata: manifest.metadata.clone(),
        },
        lines,
        offset,
        limit,
        next_offset,
    })
}

fn page_limit(limit: usize) -> Result<usize> {
    ensure!(limit != 0, "WebAssembly page limit must be positive");
    Ok(limit.min(MAX_PAGE_ITEMS))
}

fn read_records<T: serde::de::DeserializeOwned>(
    input: &mut BufReader<File>,
    manifest: &Manifest,
    offset: usize,
    limit: usize,
    record_index: impl Fn(&T) -> usize,
) -> Result<(Vec<T>, Option<usize>)> {
    let end = offset
        .saturating_add(limit)
        .min(manifest.metadata.operator_count);
    let mut page = Vec::new();
    if offset < end {
        for i in offset / CHUNK_OPERATORS..=(end - 1) / CHUNK_OPERATORS {
            let chunk = &manifest.chunks[i];
            let start = i * CHUNK_OPERATORS;
            let count = CHUNK_OPERATORS.min(manifest.metadata.operator_count - start);
            input.seek(SeekFrom::Start(chunk.offset))?;
            let mut bytes = vec![0; chunk.length as usize];
            input.read_exact(&mut bytes)?;
            ensure!(
                digest(&bytes) == chunk.sha256,
                "WebAssembly artifact chunk digest mismatch"
            );
            let records: Vec<T> = serde_json::from_slice(&bytes)?;
            ensure!(
                records.len() == count
                    && records
                        .iter()
                        .enumerate()
                        .all(|(j, record)| record_index(record) == start + j),
                "WebAssembly artifact chunk has inconsistent operator indices"
            );
            page.extend(
                records
                    .into_iter()
                    .skip(offset.saturating_sub(start))
                    .take(end - offset - page.len()),
            );
        }
    }
    let next_offset = (end < manifest.metadata.operator_count).then_some(end);
    Ok((page, next_offset))
}

fn open_artifact(
    root: &Path,
    binary_id: &str,
    index: u32,
    artifact_id: &str,
    semantic_format: &str,
) -> Result<(BufReader<File>, Arc<Manifest>)> {
    validate_binary_id(binary_id)?;
    validate_binary_id(artifact_id).context("invalid WebAssembly artifact ID")?;
    let directory = object_directory(root, binary_id, false)?;
    let path = artifact_path(&directory, index, artifact_id, semantic_format);
    let metadata = fs::symlink_metadata(&path).context("opening WebAssembly artifact")?;
    ensure!(
        !is_redirect(&metadata) && metadata.is_file(),
        "WebAssembly artifact is redirected or is not a file"
    );
    let opened = File::open(&path)?;
    trust::admit_local_cached_file(root, &path, &opened)?;
    let mut input = BufReader::new(opened);
    let size = input.get_ref().metadata()?.len();
    ensure!(size >= TRAILER_BYTES, "WebAssembly artifact is truncated");
    input.seek(SeekFrom::Start(size - TRAILER_BYTES))?;
    let mut trailer = [0; TRAILER_BYTES as usize];
    input.read_exact(&mut trailer)?;
    ensure!(
        &trailer[8..] == TRAILER_MAGIC,
        "invalid WebAssembly artifact trailer"
    );
    let length = u64::from_le_bytes(trailer[..8].try_into()?);
    ensure!(
        length != 0 && length <= MAX_MANIFEST_BYTES && length <= size - TRAILER_BYTES,
        "invalid WebAssembly artifact manifest size"
    );
    let manifest_start = size - TRAILER_BYTES - length;
    input.seek(SeekFrom::Start(manifest_start))?;
    let mut bytes = vec![0; length as usize];
    input.read_exact(&mut bytes)?;
    ensure!(
        digest(&bytes) == artifact_id,
        "WebAssembly artifact manifest digest mismatch"
    );
    // File times can stay the same after a write. Cache the parsed index
    // only after authenticating the current manifest and its file bounds.
    if let Ok(mut cache) = CACHED_MANIFESTS.lock()
        && let Some(index) = cache
            .iter()
            .position(|entry| entry.path == path && entry.file_size == size)
    {
        let entry = cache.remove(index).expect("cache position exists");
        let manifest = entry.manifest.clone();
        cache.push_back(entry);
        return Ok((input, manifest));
    }
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    let metadata = &manifest.metadata;
    ensure!(
        metadata.schema_version == SCHEMA_VERSION
            && metadata.semantic_format == semantic_format
            && match metadata.unmodeled_operator_count {
                Some(count) =>
                    semantic_format == PSEUDOCODE_FORMAT && count <= metadata.operator_count,
                None => semantic_format == SEMANTIC_FORMAT,
            }
            && metadata.binary_id == binary_id
            && metadata.index == index
            && metadata.operator_count <= MAX_OPERATORS
            && manifest.chunks.len() == metadata.operator_count.div_ceil(CHUNK_OPERATORS),
        "WebAssembly artifact manifest identity or format mismatch"
    );
    let mut end = 0_u64;
    for chunk in &manifest.chunks {
        ensure!(
            chunk.offset == end && (1..=MAX_CHUNK_BYTES).contains(&chunk.length),
            "invalid WebAssembly artifact chunk bounds"
        );
        end = end
            .checked_add(chunk.length)
            .context("WebAssembly artifact size overflow")?;
    }
    ensure!(
        end == manifest_start,
        "invalid WebAssembly artifact payload size"
    );
    let manifest = Arc::new(manifest);
    if length <= MAX_CACHED_MANIFEST_BYTES
        && let Ok(mut cache) = CACHED_MANIFESTS.lock()
    {
        cache.retain(|entry| entry.path != path);
        let mut retained: u64 = cache.iter().map(|entry| entry.manifest_size).sum();
        while cache.len() >= MAX_CACHED_MANIFESTS || retained + length > MAX_CACHED_MANIFEST_BYTES {
            let expired = cache.pop_front().expect("cache exceeds budget");
            retained -= expired.manifest_size;
        }
        cache.push_back(CachedManifest {
            path,
            file_size: size,
            manifest_size: length,
            manifest: manifest.clone(),
        });
    }
    Ok((input, manifest))
}

fn artifact_path(
    directory: &Path,
    index: u32,
    artifact_id: &str,
    semantic_format: &str,
) -> PathBuf {
    let prefix = if semantic_format == PSEUDOCODE_FORMAT {
        "wasm-pseudocode-function"
    } else {
        "wasm-function"
    };
    directory.join(format!("{prefix}-{index}-{artifact_id}.bin"))
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    // A module with one () -> () function and 150 nop instructions.
    fn module() -> Vec<u8> {
        let mut bytes = vec![
            0, 97, 115, 109, 1, 0, 0, 0, // module header
            1, 4, 1, 0x60, 0, 0, // function type
            3, 2, 1, 0, // function declaration
            10, 155, 1, 1, 152, 1, 0, // code section and body headers
        ];
        bytes.extend(std::iter::repeat_n(0x01, 150));
        bytes.push(0x0b);
        bytes
    }

    #[test]
    fn pinned_artifact_pages_across_chunks_and_detects_damage() -> Result<()> {
        let root = crate::store::trust::tests::scratch("wasm-store");
        let staging = Materialization::new(&root)?;
        let root = staging.directory();
        let path = root.join("module.wasm");
        let bytes = module();
        fs::write(&path, &bytes)?;
        let artifact = build(&path, root, 0)?;
        assert!(artifact.metadata.function_body_validated, "{artifact:?}");
        assert_eq!(artifact.metadata.operator_count, 151);
        assert_eq!(
            artifact.artifact_id,
            "5175ef77efd018992eb510355316604fb4c2b63dfecd13ac7751008525b5db8b"
        );
        assert_eq!(artifact.artifact_id, build(&path, root, 0)?.artifact_id);

        let binary_id = &artifact.metadata.binary_id;
        let artifact_id = &artifact.artifact_id;
        let directory = object_directory(root, binary_id, false)?;
        // Paging only depends on the pinned artifact, even when the module is unavailable.
        fs::remove_file(&path)?;
        let input = directory.join("input.bin");
        #[cfg(windows)]
        {
            // Windows requires writable attributes when deleting test files.
            let mut permissions = input.metadata()?.permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&input, permissions)?;
        }
        fs::rename(&input, input.with_extension("away"))?;
        let page = page(root, binary_id, 0, artifact_id, 61, 66)?;
        assert_eq!(page.next_offset, Some(127));
        assert_eq!(page.operators.len(), 66);
        assert_eq!(page.operators[0].index, 61);
        assert_eq!(page.operators[65].index, 126);
        for record in &page.operators {
            assert_eq!(record.source.byte_size, 1);
            assert_eq!(bytes[record.source.byte_offset as usize], 0x01);
        }
        let mut artifact_file = OpenOptions::new().write(true).open(artifact_path(
            &directory,
            0,
            artifact_id,
            SEMANTIC_FORMAT,
        ))?;
        let original_stamp = artifact_file.metadata()?.modified()?;
        artifact_file.write_all(b"!")?;
        // Exercise a cache hit from an unchanged file stamp. Each requested
        // chunk must still be independently authenticated.
        artifact_file.set_times(fs::FileTimes::new().set_modified(original_stamp))?;
        assert!(super::page(root, binary_id, 0, artifact_id, 0, 1).is_err());
        assert_eq!(
            super::page(root, binary_id, 0, artifact_id, 128, 100)?.next_offset,
            None
        );

        // Corrupt the manifest while keeping the same file size and mtime.
        // The previously readable last page must now report the damage.
        artifact_file.seek(SeekFrom::End(-(TRAILER_BYTES as i64) - 1))?;
        artifact_file.write_all(b"!")?;
        artifact_file.set_times(fs::FileTimes::new().set_modified(original_stamp))?;
        let error = super::page(root, binary_id, 0, artifact_id, 128, 100).unwrap_err();
        assert!(error.to_string().contains("manifest digest mismatch"));

        assert!(super::page(root, binary_id, 1, artifact_id, 0, 1).is_err());
        Ok(())
    }

    #[test]
    fn failed_body_retains_validated_prefix_with_a_diagnostic() -> Result<()> {
        let root = crate::store::trust::tests::scratch("wasm-store");
        let staging = Materialization::new(&root)?;
        let root = staging.directory();
        let path = root.join("malformed.wasm");
        let mut bytes = module();
        bytes[95] = 0xff;
        fs::write(&path, bytes)?;
        let artifact = build(&path, root, 0)?;
        assert_eq!(artifact.metadata.status, WasmStatus::Failed);
        assert!(!artifact.metadata.function_body_validated);
        assert_eq!(artifact.metadata.operator_count, 70);
        assert_eq!(artifact.metadata.diagnostic.unwrap().byte_offset, Some(95));

        let binary_id = &artifact.metadata.binary_id;
        let snapshot = crate::store::open_snapshot(root, binary_id)?;
        let pseudocode = build_pseudocode_with_snapshot(root, binary_id, 0, &snapshot)?;
        assert_eq!(pseudocode.metadata.status, WasmStatus::Failed);
        assert!(!pseudocode.metadata.function_body_validated);
        assert_eq!(pseudocode.metadata.operator_count, 70);
        assert_eq!(
            pseudocode.metadata.diagnostic.unwrap().byte_offset,
            Some(95)
        );
        let page = pseudocode_page(root, binary_id, 0, &pseudocode.artifact_id, 68, 100)?;
        assert_eq!(page.lines.len(), 2);
        assert_eq!(page.lines[1].operator_index, 69);
        assert_eq!(page.next_offset, None);
        Ok(())
    }

    #[test]
    fn pseudocode_pages_survive_input_removal_and_authenticate_each_chunk() -> Result<()> {
        let root = crate::store::trust::tests::scratch("wasm-store");
        let staging = Materialization::new(&root)?;
        let root = staging.directory();
        let path = root.join("module.wasm");
        fs::write(&path, module())?;
        let snapshot = snapshot_input(&path, root, crate::store::default_max_input_bytes())?;
        let binary_id = &snapshot.binary_id;
        let (artifact, duplicate) = std::thread::scope(|scope| {
            let build = || build_pseudocode_with_snapshot(root, binary_id, 0, &snapshot.path);
            let first = scope.spawn(build);
            let second = scope.spawn(build);
            (first.join().unwrap(), second.join().unwrap())
        });
        let artifact = artifact?;
        let artifact_id = &artifact.artifact_id;
        assert_eq!(*artifact_id, duplicate?.artifact_id);
        assert!(artifact.metadata.function_body_validated);
        assert_eq!(artifact.metadata.operator_count, 151);
        let directory = object_directory(root, binary_id, false)?;
        let pseudocode_path = artifact_path(&directory, 0, artifact_id, PSEUDOCODE_FORMAT);
        assert!(page(root, binary_id, 0, artifact_id, 61, 66).is_err());
        fs::hard_link(
            &pseudocode_path,
            artifact_path(&directory, 0, artifact_id, SEMANTIC_FORMAT),
        )?;
        assert!(page(root, binary_id, 0, artifact_id, 61, 66).is_err());

        fs::remove_file(&path)?;
        #[cfg(windows)]
        {
            let mut permissions = snapshot.path.metadata()?.permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&snapshot.path, permissions)?;
        }
        fs::rename(&snapshot.path, snapshot.path.with_extension("away"))?;
        let page = pseudocode_page(root, binary_id, 0, artifact_id, 61, 66)?;
        assert_eq!(page.next_offset, Some(127));
        assert_eq!(page.lines.len(), 66);
        assert_eq!(page.lines[0].operator_index, 61);
        assert_eq!(page.lines[65].operator_index, 126);
        assert_eq!(page.lines[0].bytes.as_deref(), Some("01"));
        assert!(pseudocode_page(root, binary_id, 1, artifact_id, 61, 66).is_err());

        let mut file = OpenOptions::new().write(true).open(pseudocode_path)?;
        file.write_all(b"!")?;
        assert!(pseudocode_page(root, binary_id, 0, artifact_id, 0, 1).is_err());
        let last_page = pseudocode_page(root, binary_id, 0, artifact_id, 128, 100)?;
        assert_eq!(last_page.lines.len(), 23);
        assert_eq!(last_page.next_offset, None);
        Ok(())
    }
}
