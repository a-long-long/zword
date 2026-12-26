//! Content-addressed, paged CIL control-flow transfers for one MethodDef.

use std::{
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    clr::{self, CONTROL_FLOW_COVERAGE, ClrControlFlowEdge},
    store::{
        Materialization, default_max_input_bytes, is_redirect, object_directory, snapshot_input,
        trust, validate_binary_id,
    },
};

const SCHEMA_VERSION: u32 = 1;
const SEMANTIC_FORMAT: &str = "cil_control_flow";
const MAX_CIL_BYTES: u64 = 64 * 1024 * 1024;
const MAX_EDGES: usize = 1_000_000;
pub const MAX_PAGE: usize = 64;
const CHUNK_ROWS: usize = MAX_PAGE;
const MAX_CHUNK_BYTES: u64 = 64 * 1024;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const TRAILER_MAGIC: &[u8; 8] = b"ZWORDC01";
const TRAILER_BYTES: u64 = 16;

#[derive(Debug, Serialize)]
pub struct CilArtifact {
    pub artifact_id: String,
    #[serde(flatten)]
    pub metadata: CilArtifactMetadata,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CilArtifactMetadata {
    pub schema_version: u32,
    pub semantic_format: String,
    pub binary_id: String,
    pub token: u32,
    pub input_size: u64,
    pub status: String,
    pub coverage: String,
    pub error: Option<String>,
    pub method: Option<Value>,
    pub exception_boundaries: Vec<Value>,
    pub decoded_bytes: usize,
    pub edge_count: usize,
    /// All transfer rows from a nonempty, fully decoded byte interval were stored.
    pub edge_rows_complete: bool,
    pub invalid_target_count: usize,
    /// Includes runtime-dependent transfers without an encoded target.
    pub unresolved_target_count: usize,
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    metadata: CilArtifactMetadata,
    chunks: Vec<Chunk>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Chunk {
    offset: u64,
    length: u64,
    sha256: String,
}

#[derive(Debug, Serialize)]
pub struct CilArtifactPage {
    pub artifact: CilArtifact,
    pub edges: Vec<Value>,
    /// Zero-based transfer row ordinal, with one row per switch case.
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
}

pub fn build(path: &Path, root: &Path, token: u32) -> Result<CilArtifact> {
    let snapshot = snapshot_input(path, root, default_max_input_bytes())?;
    build_with_snapshot(root, &snapshot.binary_id, token, &snapshot.path)
}

/// Build against a verified store snapshot from `snapshot_input` or `open_snapshot`.
/// Writers for the same snapshot and method share the published result.
pub fn build_with_snapshot(
    root: &Path,
    binary_id: &str,
    token: u32,
    path: &Path,
) -> Result<CilArtifact> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let stem = format!("cil-control-flow-v{SCHEMA_VERSION}-{token:08x}");
    let lookup = directory.join(format!("{stem}.id"));
    let lock_path = directory.join(format!("{stem}.lock"));
    let lock = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lock_path)
    {
        Ok(lock) => lock,
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            checked_file(&lock_path, OpenOptions::new().write(true))?
        }
        Err(error) => return Err(error).context("opening CIL artifact writer lock"),
    };
    lock.lock()?;

    match fs::symlink_metadata(&lookup) {
        Ok(_) => {
            let mut bytes = Vec::new();
            let lookup_file = checked_file(&lookup, OpenOptions::new().read(true))?;
            trust::admit_local_cached_file(root, &lookup, &lookup_file)?;
            lookup_file.take(65).read_to_end(&mut bytes)?;
            let artifact_id = String::from_utf8(bytes)?;
            let (_, manifest) = open_artifact(root, &directory, binary_id, token, &artifact_id)?;
            return Ok(CilArtifact {
                artifact_id,
                metadata: manifest.metadata,
            });
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("reading CIL artifact lookup"),
    }

    let parent = path.parent().context("snapshot path has no parent")?;
    ensure!(
        parent.canonicalize()? == directory.canonicalize()?,
        "invalid CIL snapshot path"
    );
    let input = checked_file(path, OpenOptions::new().read(true))?;
    let input_size = input.metadata()?.len();
    ensure!(
        input_size <= default_max_input_bytes(),
        "CIL snapshot exceeds the store input limit"
    );

    let staging = Materialization::new(root)?;
    let temporary = staging.directory().join("artifact");
    let mut output = BufWriter::new(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?,
    );
    let mut manifest = Manifest {
        metadata: CilArtifactMetadata {
            schema_version: SCHEMA_VERSION,
            semantic_format: SEMANTIC_FORMAT.to_owned(),
            binary_id: binary_id.to_owned(),
            token,
            input_size,
            status: "unsupported".to_owned(),
            coverage: CONTROL_FLOW_COVERAGE.to_owned(),
            error: Some("CIL input exceeds the 64 MiB control-flow analysis budget".to_owned()),
            method: None,
            exception_boundaries: Vec::new(),
            decoded_bytes: 0,
            edge_count: 0,
            edge_rows_complete: false,
            invalid_target_count: 0,
            unresolved_target_count: 0,
        },
        chunks: Vec::new(),
    };
    if input_size > MAX_CIL_BYTES {
        let mut reader = input.take(input_size + 1);
        let mut hasher = Sha256::new();
        let mut buffer = [0; 64 * 1024];
        loop {
            let count = reader.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            hasher.update(&buffer[..count]);
        }
        ensure!(
            reader.limit() == 1 && format!("{:x}", hasher.finalize()) == binary_id,
            "CIL snapshot digest or size mismatch"
        );
    } else {
        let mut bytes = Vec::with_capacity(input_size as usize);
        input.take(MAX_CIL_BYTES + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == input_size && digest(&bytes) == binary_id,
            "CIL snapshot digest or size mismatch"
        );
        let mut position = 0;
        let mut edges = Vec::with_capacity(CHUNK_ROWS);
        let result = clr::visit_control_flow(&bytes, token, MAX_EDGES, |edge| {
            match edge.target_status {
                "invalid" => manifest.metadata.invalid_target_count += 1,
                "unresolved" => manifest.metadata.unresolved_target_count += 1,
                _ => {}
            }
            edges.push(edge);
            manifest.metadata.edge_count += 1;
            if edges.len() == CHUNK_ROWS {
                write_chunk(&mut output, &mut manifest.chunks, &mut position, &mut edges)?;
            }
            Ok::<_, anyhow::Error>(())
        });
        match result {
            Ok(result) => {
                let analysis = result?;
                write_chunk(&mut output, &mut manifest.chunks, &mut position, &mut edges)?;
                manifest.metadata.status = analysis.status.to_owned();
                manifest.metadata.error = analysis.error;
                manifest.metadata.decoded_bytes = analysis.decoded_bytes;
                manifest.metadata.edge_rows_complete = analysis.next.is_none()
                    && analysis.method.body.as_ref().is_some_and(|body| {
                        analysis.decoded_bytes != 0 && body.code_size == analysis.decoded_bytes
                    });
                if analysis.next.is_some() {
                    let budget_error = format!("CIL transfer row limit of {MAX_EDGES} reached");
                    let error = manifest.metadata.error.get_or_insert_with(String::new);
                    if !error.is_empty() {
                        error.push_str(". ");
                    }
                    error.push_str(&budget_error);
                    manifest.metadata.status = "partial".to_owned();
                }
                manifest.metadata.method = Some(serde_json::to_value(analysis.method)?);
                manifest.metadata.exception_boundaries = analysis
                    .exception_boundaries
                    .into_iter()
                    .map(serde_json::to_value)
                    .collect::<serde_json::Result<_>>()?;
            }
            Err(error) => {
                manifest.metadata.status = clr::error_status(&error).to_owned();
                manifest.metadata.error = Some(error.to_string());
            }
        }
    }

    let encoded = serde_json::to_vec(&manifest)?;
    let length = encoded.len() as u64;
    ensure!(
        length <= MAX_MANIFEST_BYTES,
        "CIL artifact manifest exceeds the size limit"
    );
    let artifact_id = digest(&encoded);
    output.write_all(&encoded)?;
    output.write_all(&length.to_le_bytes())?;
    output.write_all(TRAILER_MAGIC)?;
    output.flush()?;
    output.get_ref().sync_all()?;
    drop(output);

    let destination = artifact_path(&directory, token, &artifact_id);
    match crate::store::publish_new(&temporary, &destination) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            open_artifact(root, &directory, binary_id, token, &artifact_id)
                .context("checking existing CIL artifact")?;
        }
        Err(error) => return Err(error).context("publishing CIL artifact"),
    }
    let staged_id = staging.directory().join("id");
    let mut id_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged_id)?;
    id_file.write_all(artifact_id.as_bytes())?;
    id_file.sync_all()?;
    drop(id_file);
    crate::store::publish_new(&staged_id, &lookup).context("publishing CIL artifact lookup")?;
    if let Ok(directory) = File::open(&directory) {
        let _ = directory.sync_all();
    }
    Ok(CilArtifact {
        artifact_id,
        metadata: manifest.metadata,
    })
}

fn write_chunk(
    output: &mut impl Write,
    chunks: &mut Vec<Chunk>,
    position: &mut u64,
    edges: &mut Vec<ClrControlFlowEdge>,
) -> Result<()> {
    if edges.is_empty() {
        return Ok(());
    }
    let bytes = serde_json::to_vec(edges)?;
    let length = bytes.len() as u64;
    ensure!(
        length <= MAX_CHUNK_BYTES,
        "CIL transfer chunk exceeds the size limit"
    );
    output.write_all(&bytes)?;
    chunks.push(Chunk {
        offset: *position,
        length,
        sha256: digest(&bytes),
    });
    *position += length;
    edges.clear();
    Ok(())
}

pub fn page(
    root: &Path,
    binary_id: &str,
    token: u32,
    artifact_id: &str,
    offset: usize,
    limit: usize,
) -> Result<CilArtifactPage> {
    ensure!(limit != 0, "CIL page limit must be positive");
    validate_binary_id(binary_id)?;
    let limit = limit.min(MAX_PAGE);
    let directory = object_directory(root, binary_id, false)?;
    let (mut input, manifest) = open_artifact(root, &directory, binary_id, token, artifact_id)?;
    let total = manifest.metadata.edge_count;
    let end = offset.saturating_add(limit).min(total);
    let mut edges = Vec::with_capacity(end.saturating_sub(offset));
    if offset < end {
        for i in offset / CHUNK_ROWS..=(end - 1) / CHUNK_ROWS {
            let chunk = &manifest.chunks[i];
            input.seek(SeekFrom::Start(chunk.offset))?;
            let mut bytes = vec![0; chunk.length as usize];
            input.read_exact(&mut bytes)?;
            ensure!(
                digest(&bytes) == chunk.sha256,
                "CIL transfer chunk digest mismatch"
            );
            let rows: Vec<Value> = serde_json::from_slice(&bytes)?;
            let start = i * CHUNK_ROWS;
            let count = CHUNK_ROWS.min(total - start);
            ensure!(rows.len() == count, "CIL transfer chunk row count mismatch");
            edges.extend(
                rows.into_iter()
                    .skip(offset.saturating_sub(start))
                    .take(end.min(start + count) - offset.max(start)),
            );
        }
    }
    Ok(CilArtifactPage {
        artifact: CilArtifact {
            artifact_id: artifact_id.to_owned(),
            metadata: manifest.metadata,
        },
        edges,
        offset,
        limit,
        next_offset: (end < total).then_some(end),
    })
}

fn open_artifact(
    root: &Path,
    directory: &Path,
    binary_id: &str,
    token: u32,
    artifact_id: &str,
) -> Result<(BufReader<File>, Manifest)> {
    validate_binary_id(artifact_id).context("invalid CIL artifact ID")?;
    let path = artifact_path(directory, token, artifact_id);
    let opened = checked_file(&path, OpenOptions::new().read(true))?;
    trust::admit_local_cached_file(root, &path, &opened)?;
    let mut input = BufReader::new(opened);
    let size = input.get_ref().metadata()?.len();
    ensure!(size >= TRAILER_BYTES, "CIL artifact is truncated");
    input.seek(SeekFrom::Start(size - TRAILER_BYTES))?;
    let mut trailer = [0; TRAILER_BYTES as usize];
    input.read_exact(&mut trailer)?;
    ensure!(
        &trailer[8..] == TRAILER_MAGIC,
        "invalid CIL artifact trailer"
    );
    let length = u64::from_le_bytes(trailer[..8].try_into()?);
    ensure!(
        (1..=MAX_MANIFEST_BYTES.min(size - TRAILER_BYTES)).contains(&length),
        "invalid CIL manifest length"
    );
    let manifest_start = size - TRAILER_BYTES - length;
    input.seek(SeekFrom::Start(manifest_start))?;
    let mut bytes = vec![0; length as usize];
    input.read_exact(&mut bytes)?;
    ensure!(
        digest(&bytes) == artifact_id,
        "CIL manifest digest mismatch"
    );
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    let metadata = &manifest.metadata;
    ensure!(
        metadata.schema_version == SCHEMA_VERSION
            && metadata.semantic_format == SEMANTIC_FORMAT
            && metadata.coverage == CONTROL_FLOW_COVERAGE
            && metadata.binary_id == binary_id
            && metadata.token == token
            && metadata.edge_count <= MAX_EDGES
            && manifest.chunks.len() == metadata.edge_count.div_ceil(CHUNK_ROWS),
        "CIL artifact manifest identity or format mismatch"
    );
    let mut end = 0_u64;
    for chunk in &manifest.chunks {
        ensure!(
            chunk.offset == end && (1..=MAX_CHUNK_BYTES).contains(&chunk.length),
            "invalid CIL artifact chunk bounds"
        );
        end = end
            .checked_add(chunk.length)
            .context("CIL artifact chunk offset overflow")?;
    }
    ensure!(end == manifest_start, "invalid CIL artifact payload size");
    Ok((input, manifest))
}

pub(crate) fn checked_file(path: &Path, options: &OpenOptions) -> Result<File> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("checking {}", path.display()))?;
    ensure!(
        !is_redirect(&metadata) && metadata.is_file(),
        "CIL store path is redirected or is not a file"
    );
    options
        .open(path)
        .with_context(|| format!("opening {}", path.display()))
}

fn artifact_path(directory: &Path, token: u32, artifact_id: &str) -> PathBuf {
    directory.join(format!("cil-control-flow-{token:08x}-{artifact_id}.bin"))
}

pub(crate) fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
