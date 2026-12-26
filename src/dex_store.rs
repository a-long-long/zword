//! Content-addressed, paged structural instruction views for standard DEX.

use std::{
    fs::{self, File, OpenOptions},
    io::{BufReader, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    dex::{
        ArrayWidthCheck, DexCodeItem, DexDefinedMethod, DexInstruction, DexIssue, DexStatus,
        INSTRUCTION_COVERAGE, MAX_ROWS, visit_method,
    },
    store::{
        Materialization, default_max_input_bytes, is_redirect, object_directory, snapshot_input,
        trust, validate_binary_id,
    },
};

const SCHEMA_VERSION: u32 = 1;
// Change the lookup, not the pinned artifact format. A v1 lookup may name a
// failed decode of an unreferenced array payload with a nonstandard width.
const DECODER_VERSION: u32 = 2;
const SEMANTIC_FORMAT: &str = "dalvik_instruction_layout";
const MAX_DEX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_INSTRUCTIONS: usize = 1_000_000;
const CHUNK_ROWS: usize = 64;
const MAX_CHUNK_BYTES: u64 = 64 * 1024;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const TRAILER_MAGIC: &[u8; 8] = b"ZWORDD01";
const TRAILER_BYTES: u64 = 16;

#[derive(Debug, Serialize)]
pub struct DexArtifact {
    pub artifact_id: String,
    #[serde(flatten)]
    pub metadata: DexArtifactMetadata,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DexArtifactMetadata {
    pub schema_version: u32,
    pub semantic_format: String,
    pub binary_id: String,
    pub class_index: usize,
    pub method_index: u32,
    pub input_size: u64,
    pub status: DexStatus,
    pub coverage: String,
    pub issue: Option<DexArtifactIssue>,
    pub method: Option<DexDefinedMethod>,
    pub code_item: Option<DexCodeItem>,
    pub instruction_count: usize,
    /// Count of contiguous code units covered by the stored rows.
    pub decoded_code_units: usize,
    pub instruction_array_decoded: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DexArtifactIssue {
    pub offset: Option<usize>,
    pub message: String,
}

impl From<DexIssue> for DexArtifactIssue {
    fn from(issue: DexIssue) -> Self {
        Self {
            offset: issue.offset,
            message: issue.message.to_owned(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize)]
struct Manifest {
    metadata: DexArtifactMetadata,
    chunks: Vec<Chunk>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Chunk {
    offset: u64,
    length: u64,
    sha256: String,
}

#[derive(Debug, Serialize)]
pub struct DexArtifactPage {
    pub artifact: DexArtifact,
    pub instructions: Vec<DexInstruction>,
    /// Zero-based instruction row ordinal, including inline payload rows.
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
}

pub fn build(
    path: &Path,
    root: &Path,
    class_index: usize,
    method_index: u32,
) -> Result<DexArtifact> {
    let snapshot = snapshot_input(path, root, default_max_input_bytes())?;
    build_with_snapshot(
        root,
        &snapshot.binary_id,
        class_index,
        method_index,
        &snapshot.path,
    )
}

/// Build against a verified store snapshot from `snapshot_input` or `open_snapshot`.
/// Writers for the same snapshot and method share the published result.
pub fn build_with_snapshot(
    root: &Path,
    binary_id: &str,
    class_index: usize,
    method_index: u32,
    path: &Path,
) -> Result<DexArtifact> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let stem = format!("dex-method-v{DECODER_VERSION}-{class_index}-{method_index}");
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
        Err(error) => return Err(error).context("opening DEX artifact writer lock"),
    };
    lock.lock()?;

    match fs::symlink_metadata(&lookup) {
        Ok(_) => {
            let mut bytes = Vec::new();
            let lookup_file = checked_file(&lookup, OpenOptions::new().read(true))?;
            trust::admit_local_cached_file(root, &lookup, &lookup_file)?;
            lookup_file.take(65).read_to_end(&mut bytes)?;
            let artifact_id = String::from_utf8(bytes)?;
            let (_, manifest) = open_artifact(
                root,
                &directory,
                binary_id,
                class_index,
                method_index,
                &artifact_id,
            )?;
            return Ok(DexArtifact {
                artifact_id,
                metadata: manifest.metadata,
            });
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("reading DEX artifact lookup"),
    }

    let parent = path.parent().context("snapshot path has no parent")?;
    ensure!(
        parent.canonicalize()? == directory.canonicalize()?,
        "invalid DEX snapshot path"
    );
    let input = checked_file(path, OpenOptions::new().read(true))?;
    let input_size = input.metadata()?.len();
    ensure!(
        input_size <= default_max_input_bytes(),
        "DEX snapshot exceeds the store input limit"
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
        metadata: DexArtifactMetadata {
            schema_version: SCHEMA_VERSION,
            semantic_format: SEMANTIC_FORMAT.to_owned(),
            binary_id: binary_id.to_owned(),
            class_index,
            method_index,
            input_size,
            status: DexStatus::Unsupported,
            coverage: INSTRUCTION_COVERAGE.to_owned(),
            issue: Some(DexArtifactIssue {
                offset: None,
                message: "DEX input exceeds the 64 MiB instruction analysis budget".to_owned(),
            }),
            method: None,
            code_item: None,
            instruction_count: 0,
            decoded_code_units: 0,
            instruction_array_decoded: false,
        },
        chunks: Vec::new(),
    };
    if input_size > MAX_DEX_BYTES {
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
            "DEX snapshot digest or size mismatch"
        );
    } else {
        let mut bytes = Vec::with_capacity(input_size as usize);
        input.take(MAX_DEX_BYTES + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == input_size && digest(&bytes) == binary_id,
            "DEX snapshot digest or size mismatch"
        );
        let mut position = 0;
        let mut instructions = Vec::with_capacity(CHUNK_ROWS);
        let (result, decoded_code_units) = visit_method(
            &bytes,
            class_index,
            method_index,
            ArrayWidthCheck::Reference,
            MAX_INSTRUCTIONS,
            |instruction| {
                instructions.push(instruction);
                manifest.metadata.instruction_count += 1;
                if instructions.len() == CHUNK_ROWS {
                    write_chunk(
                        &mut output,
                        &mut manifest.chunks,
                        &mut position,
                        &mut instructions,
                    )?;
                }
                Ok::<_, anyhow::Error>(())
            },
        )?;
        write_chunk(
            &mut output,
            &mut manifest.chunks,
            &mut position,
            &mut instructions,
        )?;
        manifest.metadata.status = result.status;
        manifest.metadata.issue = result.issue.map(Into::into);
        manifest.metadata.method = result.method;
        manifest.metadata.instruction_array_decoded = manifest.metadata.issue.is_none()
            && result
                .code_item
                .as_ref()
                .is_some_and(|item| item.instruction_code_units == decoded_code_units);
        manifest.metadata.code_item = result.code_item;
        manifest.metadata.decoded_code_units = decoded_code_units;
    }

    let encoded = serde_json::to_vec(&manifest)?;
    let length = encoded.len() as u64;
    ensure!(
        length <= MAX_MANIFEST_BYTES,
        "DEX artifact manifest exceeds the size limit"
    );
    let artifact_id = digest(&encoded);
    output.write_all(&encoded)?;
    output.write_all(&length.to_le_bytes())?;
    output.write_all(TRAILER_MAGIC)?;
    output.flush()?;
    output.get_ref().sync_all()?;
    drop(output);

    let destination = artifact_path(&directory, class_index, method_index, &artifact_id);
    match crate::store::publish_new(&temporary, &destination) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            open_artifact(
                root,
                &directory,
                binary_id,
                class_index,
                method_index,
                &artifact_id,
            )
            .context("checking existing DEX artifact")?;
        }
        Err(error) => return Err(error).context("publishing DEX artifact"),
    }
    let staged_id = staging.directory().join("id");
    let mut id_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged_id)?;
    id_file.write_all(artifact_id.as_bytes())?;
    id_file.sync_all()?;
    drop(id_file);
    crate::store::publish_new(&staged_id, &lookup).context("publishing DEX artifact lookup")?;
    if let Ok(directory) = File::open(&directory) {
        let _ = directory.sync_all();
    }
    Ok(DexArtifact {
        artifact_id,
        metadata: manifest.metadata,
    })
}

fn write_chunk(
    output: &mut impl Write,
    chunks: &mut Vec<Chunk>,
    position: &mut u64,
    instructions: &mut Vec<DexInstruction>,
) -> Result<()> {
    if instructions.is_empty() {
        return Ok(());
    }
    let bytes = serde_json::to_vec(instructions)?;
    let length = bytes.len() as u64;
    ensure!(
        length <= MAX_CHUNK_BYTES,
        "DEX instruction chunk exceeds the size limit"
    );
    output.write_all(&bytes)?;
    chunks.push(Chunk {
        offset: *position,
        length,
        sha256: digest(&bytes),
    });
    *position += length;
    instructions.clear();
    Ok(())
}

pub fn page(
    root: &Path,
    binary_id: &str,
    class_index: usize,
    method_index: u32,
    artifact_id: &str,
    offset: usize,
    limit: usize,
) -> Result<DexArtifactPage> {
    ensure!(limit != 0, "DEX page limit must be positive");
    let limit = limit.min(MAX_ROWS);
    let directory = object_directory(root, binary_id, false)?;
    let (mut input, manifest) = open_artifact(
        root,
        &directory,
        binary_id,
        class_index,
        method_index,
        artifact_id,
    )?;
    let total = manifest.metadata.instruction_count;
    let end = offset.saturating_add(limit).min(total);
    let mut instructions = Vec::with_capacity(end.saturating_sub(offset));
    if offset < end {
        for i in offset / CHUNK_ROWS..=(end - 1) / CHUNK_ROWS {
            let chunk = &manifest.chunks[i];
            input.seek(SeekFrom::Start(chunk.offset))?;
            let mut bytes = vec![0; chunk.length as usize];
            input.read_exact(&mut bytes)?;
            ensure!(
                digest(&bytes) == chunk.sha256,
                "DEX instruction chunk digest mismatch"
            );
            let rows: Vec<DexInstruction> = serde_json::from_slice(&bytes)?;
            let start = i * CHUNK_ROWS;
            let count = CHUNK_ROWS.min(total - start);
            ensure!(
                rows.len() == count,
                "DEX instruction chunk row count mismatch"
            );
            instructions.extend(
                rows.into_iter()
                    .skip(offset.saturating_sub(start))
                    .take(end.min(start + count) - offset.max(start)),
            );
        }
    }
    Ok(DexArtifactPage {
        artifact: DexArtifact {
            artifact_id: artifact_id.to_owned(),
            metadata: manifest.metadata,
        },
        instructions,
        offset,
        limit,
        next_offset: (end < total).then_some(end),
    })
}

fn open_artifact(
    root: &Path,
    directory: &Path,
    binary_id: &str,
    class_index: usize,
    method_index: u32,
    artifact_id: &str,
) -> Result<(BufReader<File>, Manifest)> {
    validate_binary_id(artifact_id).context("invalid DEX artifact ID")?;
    let path = artifact_path(directory, class_index, method_index, artifact_id);
    let opened = checked_file(&path, OpenOptions::new().read(true))?;
    trust::admit_local_cached_file(root, &path, &opened)?;
    let mut input = BufReader::new(opened);
    let size = input.get_ref().metadata()?.len();
    ensure!(size >= TRAILER_BYTES, "DEX artifact is truncated");
    input.seek(SeekFrom::Start(size - TRAILER_BYTES))?;
    let mut trailer = [0; TRAILER_BYTES as usize];
    input.read_exact(&mut trailer)?;
    ensure!(
        &trailer[8..] == TRAILER_MAGIC,
        "invalid DEX artifact trailer"
    );
    let length = u64::from_le_bytes(trailer[..8].try_into()?);
    ensure!(
        (1..=MAX_MANIFEST_BYTES.min(size - TRAILER_BYTES)).contains(&length),
        "invalid DEX manifest length"
    );
    let manifest_start = size - TRAILER_BYTES - length;
    input.seek(SeekFrom::Start(manifest_start))?;
    let mut bytes = vec![0; length as usize];
    input.read_exact(&mut bytes)?;
    ensure!(
        digest(&bytes) == artifact_id,
        "DEX manifest digest mismatch"
    );
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    let metadata = &manifest.metadata;
    ensure!(
        metadata.schema_version == SCHEMA_VERSION
            && metadata.semantic_format == SEMANTIC_FORMAT
            && metadata.binary_id == binary_id
            && metadata.class_index == class_index
            && metadata.method_index == method_index
            && metadata.instruction_count <= MAX_INSTRUCTIONS
            && manifest.chunks.len() == metadata.instruction_count.div_ceil(CHUNK_ROWS),
        "DEX artifact manifest identity or format mismatch"
    );
    let mut end = 0_u64;
    for chunk in &manifest.chunks {
        ensure!(
            chunk.offset == end && (1..=MAX_CHUNK_BYTES).contains(&chunk.length),
            "invalid DEX artifact chunk bounds"
        );
        end = end
            .checked_add(chunk.length)
            .context("DEX artifact chunk offset overflow")?;
    }
    ensure!(end == manifest_start, "invalid DEX artifact payload size");
    Ok((input, manifest))
}

pub(crate) fn checked_file(path: &Path, options: &OpenOptions) -> Result<File> {
    let metadata =
        fs::symlink_metadata(path).with_context(|| format!("checking {}", path.display()))?;
    ensure!(
        !is_redirect(&metadata) && metadata.is_file(),
        "DEX store path is redirected or is not a file"
    );
    options
        .open(path)
        .with_context(|| format!("opening {}", path.display()))
}

fn artifact_path(
    directory: &Path,
    class_index: usize,
    method_index: u32,
    artifact_id: &str,
) -> PathBuf {
    directory.join(format!(
        "dex-method-{class_index}-{method_index}-{artifact_id}.bin"
    ))
}

pub(crate) fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn fixture(rows: usize) -> Vec<u8> {
        let mut bytes = crate::dex::tests::fixture();
        // Move the map after an expanded code array. The original method starts at 244.
        let map = bytes.split_off(252);
        let map_offset = (244 + rows * 2).next_multiple_of(4);
        bytes.resize(map_offset, 0);
        bytes[244..map_offset].fill(0);
        bytes[244 + (rows - 1) * 2] = 0x0e;
        bytes.extend_from_slice(&map);
        let size = bytes.len();
        for (at, value) in [
            (32, size),
            (52, map_offset),
            (104, size - 196),
            (240, rows),
            (map_offset + map.len() - 4, map_offset),
        ] {
            bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
        }
        bytes
    }

    #[test]
    fn concurrent_build_and_pinned_reads_survive_input_removal_and_detect_damage() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-store"))?;
        let root = staging.directory();
        let path = root.join("sample.dex");
        let bytes = fixture(148);
        fs::write(&path, &bytes)?;
        let snapshot = snapshot_input(&path, root, default_max_input_bytes())?;
        let artifact = std::thread::scope(|scope| -> Result<DexArtifact> {
            let build = || build_with_snapshot(root, &snapshot.binary_id, 0, 0, &snapshot.path);
            let first = scope.spawn(build);
            let second = scope.spawn(build);
            let artifact = first.join().unwrap()?;
            assert_eq!(artifact.artifact_id, second.join().unwrap()?.artifact_id);
            Ok(artifact)
        })?;
        let binary_id = &snapshot.binary_id;
        let artifact_id = &artifact.artifact_id;
        assert!(artifact.metadata.instruction_array_decoded, "{artifact:?}");
        assert_eq!(artifact.metadata.instruction_count, 148);
        assert_eq!(artifact.metadata.status, DexStatus::Partial);
        fs::remove_file(path)?;
        #[cfg(windows)]
        {
            let mut permissions = snapshot.path.metadata()?.permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&snapshot.path, permissions)?;
        }
        fs::remove_file(&snapshot.path)?;
        // The parse is skipped on a durable hit and pages never open the input.
        assert_eq!(
            build_with_snapshot(root, binary_id, 0, 0, &snapshot.path)?.artifact_id,
            *artifact_id
        );
        let rows = page(root, binary_id, 0, 0, artifact_id, 61, usize::MAX)?;
        assert_eq!(rows.next_offset, Some(125));
        assert_eq!(rows.instructions.len(), 64);
        for (ordinal, row) in (61..125).zip(rows.instructions) {
            assert_eq!(row.unit_offset, ordinal);
            assert_eq!(row.file_offset, 244 + 2 * ordinal);
            assert_eq!(
                row.opcode_unit.to_le_bytes(),
                bytes[row.file_offset..row.file_offset + 2]
            );
        }
        let rows = page(root, binary_id, 0, 0, artifact_id, 125, 64)?;
        assert_eq!(rows.next_offset, None);
        assert_eq!(rows.instructions.last().unwrap().mnemonic, "return-void");
        assert!(page(root, binary_id, 0, 1, artifact_id, 0, 1).is_err());
        assert!(page(root, binary_id, 0, 0, artifact_id, 0, 0).is_err());
        let directory = object_directory(root, binary_id, false)?;
        let artifact_path = artifact_path(&directory, 0, 0, artifact_id);
        let mut file = OpenOptions::new().write(true).open(&artifact_path)?;
        file.write_all(b"!")?;
        assert!(page(root, binary_id, 0, 0, artifact_id, 0, 1).is_err());
        assert!(page(root, binary_id, 0, 0, artifact_id, 64, 1).is_ok());
        let (_, manifest) = open_artifact(root, &directory, binary_id, 0, 0, artifact_id)?;
        let last = manifest.chunks.last().unwrap();
        file.seek(SeekFrom::Start(last.offset + last.length))?;
        file.write_all(b"!")?;
        assert!(page(root, binary_id, 0, 0, artifact_id, 64, 1).is_err());
        Ok(())
    }

    #[test]
    fn current_decoder_uses_a_separate_lookup_for_array_widths() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-store"))?;
        let root = staging.directory();
        let path = root.join("sample.dex");
        let units = [0x29u16, 8, 0x0300, 3, 1, 0, 0x0201, 3, 0x0e];
        let mut bytes = fixture(units.len());
        for (chunk, unit) in bytes[244..].chunks_exact_mut(2).zip(units) {
            chunk.copy_from_slice(&unit.to_le_bytes());
        }
        fs::write(&path, bytes)?;
        let snapshot = snapshot_input(&path, root, default_max_input_bytes())?;
        let id = &snapshot.binary_id;
        let directory = object_directory(root, id, false)?;
        let old = directory.join("dex-method-v1-0-0.id");
        // A legacy lookup with a missing pin must neither poison nor be
        // replaced by the new decode.
        fs::write(&old, "0".repeat(64))?;
        let artifact = build_with_snapshot(root, id, 0, 0, &snapshot.path)?;
        assert!(artifact.metadata.instruction_array_decoded);
        assert_eq!(artifact.metadata.decoded_code_units, 9);
        assert_eq!(artifact.metadata.instruction_count, 3);
        assert_eq!(fs::read_to_string(old)?, "0".repeat(64));
        assert_eq!(
            fs::read_to_string(directory.join("dex-method-v2-0-0.id"))?,
            artifact.artifact_id
        );
        Ok(())
    }

    #[test]
    fn preserves_decoded_prefix_with_unsupported_and_failed_diagnostics() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-store"))?;
        let root = staging.directory();
        let path = root.join("sample.dex");
        let mut bytes = fixture(148);
        let bad_offset = 244 + 2 * 70;
        bytes[bad_offset] = 0x3e; // Reserved.
        fs::write(&path, &bytes)?;
        let artifact = build(&path, root, 0, 0)?;
        assert_eq!(artifact.metadata.status, DexStatus::Unsupported);
        assert!(!artifact.metadata.instruction_array_decoded);
        assert_eq!(artifact.metadata.instruction_count, 70);
        assert_eq!(artifact.metadata.decoded_code_units, 70);
        assert_eq!(artifact.metadata.issue.unwrap().offset, Some(bad_offset));
        let rows = page(
            root,
            &artifact.metadata.binary_id,
            0,
            0,
            &artifact.artifact_id,
            64,
            64,
        )?;
        assert_eq!(rows.instructions.len(), 6);
        assert_eq!(rows.next_offset, None);
        let code_free = build(&path, root, 0, 1)?;
        assert_eq!(code_free.metadata.status, DexStatus::Unsupported);
        assert!(code_free.metadata.code_item.is_none());
        bytes[bad_offset] = 0x28; // Zero-distance goto is malformed.
        fs::write(&path, bytes)?;
        let failed = build(&path, root, 0, 0)?;
        assert_eq!(failed.metadata.status, DexStatus::Failed);
        assert_eq!(failed.metadata.instruction_count, 70);
        assert_eq!(failed.metadata.issue.unwrap().offset, Some(bad_offset));
        Ok(())
    }

    #[test]
    fn budget_records_last_decoded_boundary_and_rejects_wrong_source_digest() -> Result<()> {
        let bytes = fixture(148);
        let mut offsets = Vec::new();
        let (result, decoded) =
            visit_method(&bytes, 0, 0, ArrayWidthCheck::Reference, 70, |row| {
                offsets.push(row.file_offset);
                Ok::<_, anyhow::Error>(())
            })?;
        assert_eq!(result.status, DexStatus::Partial);
        assert_eq!(decoded, 70);
        assert_eq!(offsets.len(), 70);
        assert_eq!(offsets.last(), Some(&(244 + 2 * 69)));
        assert_eq!(result.issue.unwrap().offset, Some(244 + 2 * 70));

        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-store"))?;
        let root = staging.directory();
        let path = root.join("sample.dex");
        fs::write(&path, &bytes)?;
        let snapshot = snapshot_input(&path, root, default_max_input_bytes())?;
        let directory = object_directory(root, &snapshot.binary_id, false)?;
        let wrong = directory.join("wrong.bin");
        fs::write(&wrong, b"different input")?;
        let error = build_with_snapshot(root, &snapshot.binary_id, 0, 0, &wrong).unwrap_err();
        assert!(error.to_string().contains("digest or size mismatch"));
        assert!(!directory.join("dex-method-v1-0-0.id").exists());
        assert!(!directory.join("dex-method-v2-0-0.id").exists());
        assert!(build_with_snapshot(root, &snapshot.binary_id, 0, 0, &snapshot.path).is_ok());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn public_cached_method_is_refused_as_local_and_readable_as_received() -> Result<()> {
        let staging = Materialization::new(&trust::tests::scratch("dex-local-cache-acl"))?;
        let root = staging.directory();
        trust::register_store(root, trust::Origin::Local)?;
        let source = root.join("sample.dex");
        fs::write(&source, fixture(16))?;
        let artifact = build(&source, root, 0, 0)?;
        let path = artifact_path(
            &object_directory(root, &artifact.metadata.binary_id, false)?,
            0,
            0,
            &artifact.artifact_id,
        );
        assert_eq!(trust::origin(root), trust::Origin::Local);
        let grant = std::process::Command::new("icacls")
            .arg(&path)
            .arg("/grant")
            .arg("*S-1-1-0:(M)")
            .output()?;
        ensure!(
            grant.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&grant.stderr)
        );
        let refused = page(
            root,
            &artifact.metadata.binary_id,
            0,
            0,
            &artifact.artifact_id,
            0,
            1,
        )
        .unwrap_err();
        assert!(refused.is::<trust::UnsafeLocalCache>(), "{refused:#}");
        trust::register_store(root, trust::Origin::Received)?;
        assert_eq!(trust::origin(root), trust::Origin::Received);
        assert_eq!(
            page(
                root,
                &artifact.metadata.binary_id,
                0,
                0,
                &artifact.artifact_id,
                0,
                1,
            )?
            .instructions
            .len(),
            1
        );
        Ok(())
    }
}
