//! Immutable, paged pseudocode for selected JVM methods.

use std::{
    fs::{File, OpenOptions},
    io::{self, BufWriter, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::SystemTime,
};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::jvm_pseudocode::JvmPseudocodeLine;
use crate::{
    artifact::MAX_CLASS_BYTES,
    dex_store::{checked_file, digest},
    jvm::{self, JvmError, JvmExceptionEntry, JvmMethod, JvmPseudocodeInput},
    jvm_pseudocode, semantic_pack,
    store::{
        Materialization, default_max_input_bytes, object_directory, trust, validate_binary_id,
    },
    sweep_results::{Isolated, MAX_BATCH_ROWS, isolate, isolate_member, open_checked_lock},
};

pub(crate) const FORMAT: &str = "jvm_pseudocode";
const COVERAGE: &str = "JVM instruction-level pseudocode with checked operand stack shapes";
const MAX_LINES: usize = 16_384;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_PAGE_BYTES: usize = 32 * 1024;
const MAX_LINE_BYTES: usize = 8 * 1024;
const MANIFEST_DIGEST_BYTES: u64 = 32;
const CLASS_BUDGET_MESSAGE: &str = "Java class exceeds the 64 MiB pseudocode budget";
pub const MAX_PAGE: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Profile {
    V1,
    V2,
}

impl Profile {
    pub(crate) const CURRENT: Self = Self::V2;

    pub(crate) fn version(self) -> u32 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::V1 => "jvm_pseudocode-v1",
            Self::V2 => "jvm_pseudocode-v2",
        }
    }

    pub(crate) fn from_name(name: &str) -> Result<Self> {
        [Self::V1, Self::V2]
            .into_iter()
            .find(|profile| profile.name() == name)
            .context("unrecognized JVM sweep profile")
    }
}

#[derive(Debug, Serialize)]
pub struct JvmArtifact {
    pub artifact_id: String,
    #[serde(flatten)]
    pub metadata: JvmMetadata,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct JvmMetadata {
    pub schema_version: u32,
    pub semantic_format: String,
    pub coverage: String,
    pub binary_id: String,
    pub method_index: usize,
    pub input_size: u64,
    pub status: String,
    pub diagnostics: Vec<String>,
    pub method: Option<JvmMethod>,
    pub exception_table: Vec<JvmExceptionEntry>,
    pub decoded_bytes: usize,
    pub line_count: usize,
}

#[derive(Debug, Serialize)]
pub struct JvmPseudocodePage {
    pub artifact: JvmArtifact,
    pub lines: Vec<JvmPseudocodeLine>,
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    metadata: JvmMetadata,
    chunks: Vec<Chunk>,
}

#[derive(Serialize, Deserialize)]
struct Chunk {
    first: usize,
    count: usize,
    offset: u64,
    length: u64,
    sha256: String,
}

/// Reuses one bounded immutable class snapshot among targeted builds and sweep slices.
#[derive(Default)]
pub struct JvmInputCache(Mutex<Option<CachedClass>>);

struct CachedClass {
    binary_id: String,
    path: PathBuf,
    modified: SystemTime,
    bytes: Arc<Vec<u8>>,
}

impl JvmInputCache {
    pub fn build_with_snapshot(
        &self,
        root: &Path,
        binary_id: &str,
        method_index: usize,
        path: &Path,
    ) -> Result<JvmArtifact> {
        build(root, binary_id, method_index, path, Some(self))
    }

    fn verified_bytes(
        &self,
        input: File,
        size: u64,
        binary_id: &str,
        path: &Path,
    ) -> Result<Arc<Vec<u8>>> {
        let modified = input.metadata()?.modified()?;
        let mut cached = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("JVM snapshot cache lock poisoned"))?;
        if let Some(previous) = cached.as_ref().filter(|previous| {
            previous.binary_id == binary_id
                && previous.path == path
                && previous.modified == modified
                && previous.bytes.len() as u64 == size
        }) {
            return Ok(previous.bytes.clone());
        }
        let bytes = Arc::new(read_verified(input, size, binary_id)?);
        *cached = Some(CachedClass {
            binary_id: binary_id.to_owned(),
            path: path.to_owned(),
            modified,
            bytes: bytes.clone(),
        });
        Ok(bytes)
    }
}

pub fn build_with_snapshot(
    root: &Path,
    binary_id: &str,
    method_index: usize,
    path: &Path,
) -> Result<JvmArtifact> {
    build(root, binary_id, method_index, path, None)
}

fn build(
    root: &Path,
    binary_id: &str,
    method_index: usize,
    path: &Path,
    cache: Option<&JvmInputCache>,
) -> Result<JvmArtifact> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let profile = Profile::CURRENT;
    build_method(
        root,
        &directory,
        binary_id,
        method_index,
        profile,
        |metadata| {
            let (input, size) = open_snapshot(&directory, path)?;
            metadata.input_size = size;
            if size > MAX_CLASS_BYTES {
                verify_large_snapshot(input, size, binary_id)?;
                metadata.diagnostics.push(CLASS_BUDGET_MESSAGE.into());
                return Ok(Vec::new());
            }
            let cached;
            let loaded;
            let bytes = match cache {
                Some(cache) => {
                    cached = cache.verified_bytes(input, size, binary_id, path)?;
                    cached.as_slice()
                }
                None => {
                    loaded = read_verified(input, size, binary_id)?;
                    loaded.as_slice()
                }
            };
            let input = jvm::pseudocode_input(bytes, method_index, MAX_LINES);
            Ok(render(bytes, metadata, input, profile))
        },
    )
}

pub(crate) fn sweep_method_count(
    cache: &JvmInputCache,
    root: &Path,
    binary_id: &str,
    path: &Path,
) -> Result<Result<usize, JvmError>> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let (input, size) = open_snapshot(&directory, path)?;
    if size > MAX_CLASS_BYTES {
        verify_large_snapshot(input, size, binary_id)?;
        return Ok(Err(JvmError::Unsupported(CLASS_BUDGET_MESSAGE.into())));
    }
    let bytes = cache.verified_bytes(input, size, binary_id, path)?;
    Ok(jvm::IndexedClass::parse(&bytes).map(|class| class.method_count()))
}

pub(crate) fn build_sweep_batch(
    cache: &JvmInputCache,
    root: &Path,
    binary_id: &str,
    method_indices: &[usize],
    path: &Path,
    profile: Profile,
) -> Result<Vec<Isolated<JvmArtifact>>> {
    ensure!(
        method_indices.len() <= MAX_BATCH_ROWS,
        "JVM sweep batch exceeds the {MAX_BATCH_ROWS} method limit"
    );
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let (input, size) = open_snapshot(&directory, path)?;
    let bytes = if size > MAX_CLASS_BYTES {
        verify_large_snapshot(input, size, binary_id)?;
        None
    } else {
        Some(cache.verified_bytes(input, size, binary_id, path)?)
    };
    // The class is parsed once for the batch. A panic while parsing it
    // depends on the class bytes alone, so every member would repeat it
    // when built alone: each gets that diagnostic without a second parse.
    let class = match bytes
        .as_deref()
        .map(|bytes| isolate(|| (bytes.as_slice(), jvm::IndexedClass::parse(bytes))))
        .transpose()
    {
        Ok(class) => class,
        Err(diagnostic) => {
            return Ok(method_indices
                .iter()
                .map(|_| Isolated::Panicked(diagnostic.clone()))
                .collect());
        }
    };
    // A panic in one method is that method's alone. An error still fails
    // the batch, at the first member that returns one.
    method_indices
        .iter()
        .map(|&method_index| {
            let built = isolate_member(|| {
                build_method(
                    root,
                    &directory,
                    binary_id,
                    method_index,
                    profile,
                    |metadata| {
                        metadata.input_size = size;
                        let Some((bytes, class)) = &class else {
                            metadata.diagnostics.push(CLASS_BUDGET_MESSAGE.into());
                            return Ok(Vec::new());
                        };
                        let input = match class {
                            Ok(class) => class.pseudocode_input(method_index, MAX_LINES),
                            Err(error) => Err(error.clone()),
                        };
                        Ok(render(bytes, metadata, input, profile))
                    },
                )
            });
            match built {
                Isolated::Built(artifact) => artifact.map(Isolated::Built),
                Isolated::Panicked(diagnostic) => Ok(Isolated::Panicked(diagnostic)),
            }
        })
        .collect()
}

fn build_method(
    root: &Path,
    directory: &Path,
    binary_id: &str,
    method_index: usize,
    profile: Profile,
    analyze: impl FnOnce(&mut JvmMetadata) -> Result<Vec<JvmPseudocodeLine>>,
) -> Result<JvmArtifact> {
    ensure!(
        method_index < usize::from(u16::MAX),
        "JVM method index out of range"
    );
    let pack = pack_path(directory, method_index, profile);
    if let Some(saved) = existing(root, &pack, binary_id, method_index, profile)? {
        return Ok(saved);
    }
    let lock = open_checked_lock(&pack.with_extension("lock"))?;
    lock.lock()?;
    if let Some(saved) = existing(root, &pack, binary_id, method_index, profile)? {
        return Ok(saved);
    }
    let mut metadata = JvmMetadata {
        schema_version: profile.version(),
        semantic_format: FORMAT.to_owned(),
        coverage: COVERAGE.to_owned(),
        binary_id: binary_id.to_owned(),
        method_index,
        input_size: 0,
        status: "unsupported".to_owned(),
        diagnostics: Vec::new(),
        method: None,
        exception_table: Vec::new(),
        decoded_bytes: 0,
        line_count: 0,
    };
    let lines = analyze(&mut metadata)?;
    publish(root, &pack, metadata, lines)
}

fn open_snapshot(directory: &Path, path: &Path) -> Result<(File, u64)> {
    let parent = path.parent().context("JVM snapshot path has no parent")?;
    ensure!(
        parent.canonicalize()? == directory.canonicalize()?,
        "invalid JVM snapshot path"
    );
    let input = checked_file(path, OpenOptions::new().read(true))?;
    let size = input.metadata()?.len();
    ensure!(
        size <= default_max_input_bytes(),
        "JVM snapshot exceeds the store limit"
    );
    Ok((input, size))
}

fn verify_large_snapshot(input: File, size: u64, binary_id: &str) -> Result<()> {
    let mut reader = input.take(size + 1);
    let mut hasher = Sha256::new();
    io::copy(&mut reader, &mut hasher)?;
    ensure!(
        reader.limit() == 1 && format!("{:x}", hasher.finalize()) == binary_id,
        "JVM snapshot digest or size mismatch"
    );
    Ok(())
}

fn read_verified(input: File, size: u64, binary_id: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(size as usize);
    input.take(size + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == size && digest(&bytes) == binary_id,
        "JVM snapshot digest or size mismatch"
    );
    Ok(bytes)
}

fn render(
    bytes: &[u8],
    metadata: &mut JvmMetadata,
    input: Result<JvmPseudocodeInput<'_>, JvmError>,
    profile: Profile,
) -> Vec<JvmPseudocodeLine> {
    let input = match input {
        Ok(input) => input,
        Err(error) => {
            metadata.status = match error {
                JvmError::Unsupported(_) => "unsupported",
                JvmError::Malformed(_) => "failed",
            }
            .to_owned();
            metadata.diagnostics.push(error.to_string());
            return Vec::new();
        }
    };
    let declares_no_code =
        input.method.access_flags & 0x0500 != 0 && input.method.name.value != "<clinit>";
    if declares_no_code && input.method.code.is_none() && input.error.is_none() {
        metadata.method = Some(input.method);
        metadata.status = "absent".into();
        return Vec::new();
    }
    let code_shape_invalid = input.method.code.is_some() == declares_no_code;
    let mut result = jvm_pseudocode::render(bytes, &input, profile == Profile::V2);
    if code_shape_invalid {
        result.status = "failed";
        result.diagnostics.insert(
            0,
            "Code attribute presence disagrees with the method flags".into(),
        );
    }
    metadata.status = result.status.to_owned();
    metadata.diagnostics = result.diagnostics;
    metadata.decoded_bytes = input.decoded_bytes;
    metadata.method = Some(input.method);
    metadata.exception_table = input.exceptions;
    result.lines
}

fn publish(
    root: &Path,
    path: &Path,
    mut metadata: JvmMetadata,
    lines: Vec<JvmPseudocodeLine>,
) -> Result<JvmArtifact> {
    let staging = Materialization::new(root)?;
    let temporary = staging.directory().join("artifact");
    let mut output = BufWriter::new(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?,
    );
    let mut payload_bytes = 0;
    let mut chunks = Vec::new();
    let mut chunk = Vec::new();
    let mut count = 0;
    for line in lines {
        let row = serde_json::to_vec(&line)?;
        if row.len() > MAX_LINE_BYTES {
            if metadata.status == "complete" {
                metadata.status = "partial".into();
            }
            metadata
                .diagnostics
                .insert(0, "JVM saved row exceeds the persistence budget".into());
            break;
        }
        if count == MAX_PAGE || chunk.len() + row.len() + 1 > MAX_PAGE_BYTES {
            let first = metadata.line_count - count;
            chunks.push(write_chunk(
                &mut output,
                &chunk,
                first,
                count,
                payload_bytes,
            )?);
            payload_bytes += chunk.len() as u64;
            chunk.clear();
            count = 0;
        }
        chunk.extend_from_slice(&row);
        chunk.push(b'\n');
        count += 1;
        metadata.line_count += 1;
    }
    if count != 0 {
        chunks.push(write_chunk(
            &mut output,
            &chunk,
            metadata.line_count - count,
            count,
            payload_bytes,
        )?);
        payload_bytes += chunk.len() as u64;
    }
    metadata.diagnostics.truncate(16);
    for message in &mut metadata.diagnostics {
        message.truncate(message.floor_char_boundary(512));
    }
    let manifest = Manifest { metadata, chunks };
    let encoded = serde_json::to_vec(&manifest)?;
    ensure!(
        encoded.len() as u64 <= MAX_MANIFEST_BYTES,
        "JVM manifest exceeds its size limit"
    );
    let checksum = Sha256::digest(&encoded);
    output.write_all(&checksum)?;
    semantic_pack::append_manifest(&mut output, payload_bytes + MANIFEST_DIGEST_BYTES, &encoded)?;
    output.flush()?;
    output.get_ref().sync_all()?;
    drop(output);
    // The profile and method select one immutable pack. The manifest hash is the
    // client pin, so a second mutable lookup record is unnecessary.
    crate::store::publish_new(&temporary, path).context("publishing the JVM pseudocode pack")?;
    Ok(JvmArtifact {
        artifact_id: format!("{checksum:x}"),
        metadata: manifest.metadata,
    })
}

fn write_chunk(
    output: &mut impl Write,
    bytes: &[u8],
    first: usize,
    count: usize,
    offset: u64,
) -> Result<Chunk> {
    output.write_all(bytes)?;
    Ok(Chunk {
        first,
        count,
        offset,
        length: bytes.len() as u64,
        sha256: digest(bytes),
    })
}

pub fn page(
    root: &Path,
    binary_id: &str,
    method_index: usize,
    artifact_id: &str,
    offset: usize,
    limit: usize,
) -> Result<JvmPseudocodePage> {
    validate_binary_id(binary_id)?;
    validate_binary_id(artifact_id)?;
    ensure!(limit != 0, "JVM pseudocode page limit must be positive");
    let directory = object_directory(root, binary_id, false)?;
    let (mut file, manifest, actual_id) =
        open_pinned_pack(root, &directory, binary_id, method_index, artifact_id)?;
    let limit = limit.min(MAX_PAGE);
    let end = offset
        .saturating_add(limit)
        .min(manifest.metadata.line_count);
    let mut lines = Vec::new();
    let mut encoded_bytes = 1;
    'chunks: for chunk in &manifest.chunks {
        if offset >= end || chunk.first >= end {
            break;
        }
        if chunk.first + chunk.count <= offset {
            continue;
        }
        file.seek(SeekFrom::Start(chunk.offset))?;
        let mut encoded = vec![0; chunk.length as usize];
        file.read_exact(&mut encoded)?;
        ensure!(
            digest(&encoded) == chunk.sha256,
            "JVM pseudocode chunk digest mismatch"
        );
        let framed = encoded
            .strip_suffix(b"\n")
            .context("invalid JVM pseudocode chunk framing")?;
        let rows = framed.split(|byte| *byte == b'\n');
        ensure!(
            rows.clone().count() == chunk.count,
            "invalid JVM pseudocode chunk row count"
        );
        let start = offset.saturating_sub(chunk.first);
        for row in rows.skip(start).take(end - chunk.first - start) {
            ensure!(
                (1..=MAX_LINE_BYTES).contains(&row.len()),
                "invalid JVM pseudocode row size"
            );
            encoded_bytes += row.len() + 1;
            if encoded_bytes > MAX_PAGE_BYTES {
                break 'chunks;
            }
            let line: JvmPseudocodeLine = serde_json::from_slice(row)?;
            let code = manifest
                .metadata
                .method
                .as_ref()
                .and_then(|method| method.code.as_ref())
                .context("JVM pseudocode row has no Code attribute")?;
            ensure!(
                code.file_offset.checked_add(line.offset) == Some(line.file_offset)
                    && line.byte_length != 0
                    && line
                        .offset
                        .checked_add(line.byte_length)
                        .is_some_and(|end| end <= manifest.metadata.decoded_bytes)
                    && line.bytes_hex.len()
                        == 2 * line.byte_length.min(jvm_pseudocode::MAX_RAW_BYTES),
                "invalid JVM pseudocode row coordinates"
            );
            lines.push(line);
        }
    }
    let next = offset.saturating_add(lines.len());
    let next_offset = (next < manifest.metadata.line_count).then_some(next);
    Ok(JvmPseudocodePage {
        artifact: JvmArtifact {
            artifact_id: actual_id,
            metadata: manifest.metadata,
        },
        lines,
        offset,
        limit,
        next_offset,
    })
}

fn open_pinned_pack(
    root: &Path,
    directory: &Path,
    binary_id: &str,
    method_index: usize,
    artifact_id: &str,
) -> Result<(File, Manifest, String)> {
    let mut mismatch = false;
    let mut missing = None;
    for profile in [Profile::V2, Profile::V1] {
        let path = pack_path(directory, method_index, profile);
        match open_pack(root, &path, binary_id, method_index, profile) {
            Ok(pack) if pack.2 == artifact_id => return Ok(pack),
            Ok(_) => mismatch = true,
            Err(error) if is_missing(&error) => missing = Some(error),
            Err(error) => return Err(error),
        }
    }
    ensure!(!mismatch, "JVM pseudocode artifact pin does not match");
    Err(missing.unwrap_or_else(|| anyhow::anyhow!("JVM pseudocode artifact is missing")))
}

fn is_missing(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|source| source.kind() == io::ErrorKind::NotFound)
}

fn existing(
    root: &Path,
    path: &Path,
    binary_id: &str,
    method_index: usize,
    profile: Profile,
) -> Result<Option<JvmArtifact>> {
    match open_pack(root, path, binary_id, method_index, profile) {
        Ok((_, manifest, artifact_id)) => Ok(Some(JvmArtifact {
            artifact_id,
            metadata: manifest.metadata,
        })),
        Err(error) if is_missing(&error) => Ok(None),
        Err(error) => Err(error),
    }
}

fn open_pack(
    root: &Path,
    path: &Path,
    binary_id: &str,
    method_index: usize,
    profile: Profile,
) -> Result<(File, Manifest, String)> {
    let mut file = checked_file(path, OpenOptions::new().read(true))?;
    trust::admit_local_cached_file(root, path, &file)?;
    let (manifest_offset, bytes) = semantic_pack::read_manifest(&mut file, MAX_MANIFEST_BYTES)?;
    let payload = manifest_offset
        .checked_sub(MANIFEST_DIGEST_BYTES)
        .context("JVM pseudocode pack has no manifest digest")?;
    let mut saved_digest = [0; MANIFEST_DIGEST_BYTES as usize];
    file.seek(SeekFrom::Start(payload))?;
    file.read_exact(&mut saved_digest)?;
    let checksum = Sha256::digest(&bytes);
    ensure!(
        checksum[..] == saved_digest,
        "JVM pseudocode manifest digest mismatch"
    );
    let manifest: Manifest = serde_json::from_slice(&bytes)?;
    let meta = &manifest.metadata;
    ensure!(
        meta.schema_version == profile.version()
            && meta.semantic_format == FORMAT
            && meta.coverage == COVERAGE
            && meta.binary_id == binary_id
            && meta.method_index == method_index
            && meta.input_size <= default_max_input_bytes()
            && meta
                .method
                .as_ref()
                .is_none_or(|method| method.index == method_index)
            && meta.diagnostics.len() <= 16
            && meta.diagnostics.iter().all(|message| message.len() <= 512)
            && meta.line_count <= MAX_LINES
            && meta.line_count <= meta.decoded_bytes
            && meta.exception_table.len() <= 64
            && matches!(
                meta.status.as_str(),
                "complete" | "partial" | "failed" | "unsupported" | "absent"
            ),
        "invalid JVM pseudocode metadata"
    );
    match meta.method.as_ref().and_then(|method| method.code.as_ref()) {
        Some(code) => {
            let end = code
                .file_offset
                .checked_add(code.byte_length)
                .context("invalid JVM Code extent")?;
            ensure!(
                (1..=65_535).contains(&code.byte_length)
                    && meta.decoded_bytes <= code.byte_length
                    && end.checked_add(2) == Some(code.exception_table_offset)
                    && end as u64 <= meta.input_size
                    && (meta.status == "failed"
                        || code
                            .exception_table_offset
                            .checked_add(8 * usize::from(code.exception_table_count))
                            .is_some_and(|end| end as u64 <= meta.input_size))
                    && meta.exception_table.len() <= usize::from(code.exception_table_count),
                "invalid JVM pseudocode Code interval"
            );
            for (index, entry) in meta.exception_table.iter().enumerate() {
                ensure!(
                    entry.file_offset == code.exception_table_offset + 8 * index
                        && entry
                            .file_offset
                            .checked_add(8)
                            .is_some_and(|end| end as u64 <= meta.input_size)
                        && (entry.catch_type_index == 0) == entry.catch_type.is_none()
                        && (meta.status == "failed"
                            || (entry.start_offset < entry.end_offset
                                && entry.end_offset <= code.byte_length
                                && entry.handler_offset < code.byte_length)),
                    "invalid JVM exception table evidence"
                );
            }
        }
        None => ensure!(
            meta.decoded_bytes == 0 && meta.exception_table.is_empty(),
            "JVM pseudocode records have no Code interval"
        ),
    }
    let (mut rows, mut extent) = (0usize, 0u64);
    for chunk in &manifest.chunks {
        ensure!(
            chunk.first == rows
                && (1..=MAX_PAGE).contains(&chunk.count)
                && chunk.offset == extent
                && (1..=MAX_PAGE_BYTES as u64).contains(&chunk.length),
            "invalid JVM pseudocode chunk index"
        );
        validate_binary_id(&chunk.sha256)?;
        rows = rows
            .checked_add(chunk.count)
            .context("JVM row count overflows")?;
        extent = extent
            .checked_add(chunk.length)
            .context("JVM payload extent overflows")?;
    }
    ensure!(
        rows == meta.line_count && extent == payload,
        "JVM pseudocode manifest extent mismatch"
    );
    Ok((file, manifest, format!("{checksum:x}")))
}

fn pack_path(directory: &Path, method_index: usize, profile: Profile) -> PathBuf {
    directory.join(format!(
        "jvm-pseudocode-v{}-{method_index}.bin",
        profile.version()
    ))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::{jvm::tests::class_with_method, store::snapshot_input};

    /// The artifacts of a batch in which no member panicked.
    fn built(members: Vec<Isolated<JvmArtifact>>) -> Vec<JvmArtifact> {
        members
            .into_iter()
            .map(|member| match member {
                Isolated::Built(artifact) => artifact,
                Isolated::Panicked(diagnostic) => panic!("{diagnostic}"),
            })
            .collect()
    }

    #[test]
    fn sweep_and_targeted_builds_publish_the_same_pins_in_separate_stores() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("jvm-store"))?;
        let root = staging.directory();
        let sweep_root = root.join("sweep");
        let targeted_root = root.join("targeted");
        let source = root.join("Example.class");
        let cache = JvmInputCache::default();
        for table in [[0, 0, 0, 0], [0, 4, 0, 0]] {
            fs::write(&source, class_with_method(b"()V", &[0xb1], &table))?;
            let saved = snapshot_input(&source, &sweep_root, MAX_CLASS_BYTES)?;
            let id = &saved.binary_id;
            assert_eq!(
                sweep_method_count(&cache, &sweep_root, id, &saved.path)??,
                1
            );
            let swept = built(build_sweep_batch(
                &cache,
                &sweep_root,
                id,
                &[0],
                &saved.path,
                Profile::CURRENT,
            )?);
            let targeted = snapshot_input(&source, &targeted_root, MAX_CLASS_BYTES)?;
            let artifact = build_with_snapshot(&targeted_root, id, 0, &targeted.path)?;
            assert_eq!(swept[0].artifact_id, artifact.artifact_id);
            assert_eq!(swept[0].metadata.status, artifact.metadata.status);

            let wrong_path = saved.path.with_file_name("different.class");
            fs::write(&wrong_path, vec![0; saved.size as usize])?;
            assert!(sweep_method_count(&cache, &sweep_root, id, &wrong_path).is_err());
            assert!(
                build_sweep_batch(&cache, &sweep_root, id, &[0], &wrong_path, Profile::CURRENT)
                    .is_err()
            );
        }
        Ok(())
    }

    #[test]
    fn concurrent_builds_share_a_pin_and_reopen_verified_chunks_offline() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("jvm-store"))?;
        let root = staging.directory();
        let source = root.join("Example.class");
        let mut code = vec![0; 150];
        code[149] = 0xb1;
        let bytes = class_with_method(b"()V", &code, &[0, 0, 0, 0]);
        fs::write(&source, &bytes)?;
        let saved = snapshot_input(&source, root, MAX_CLASS_BYTES)?;
        let cache = JvmInputCache::default();
        let build = || cache.build_with_snapshot(root, &saved.binary_id, 0, &saved.path);
        let artifact = std::thread::scope(|workers| -> Result<_> {
            let left = workers.spawn(build);
            let right = workers.spawn(build);
            let first = left.join().unwrap()?;
            assert_eq!(first.artifact_id, right.join().unwrap()?.artifact_id);
            Ok(first)
        })?;
        assert_eq!(
            (
                artifact.metadata.status.as_str(),
                artifact.metadata.line_count
            ),
            ("complete", 150)
        );
        let id = &saved.binary_id;
        let pin = &artifact.artifact_id;
        let legacy = built(build_sweep_batch(
            &cache,
            root,
            id,
            &[0],
            &saved.path,
            Profile::V1,
        )?);
        let legacy_pin = &legacy[0].artifact_id;
        fs::remove_file(source)?;
        fs::rename(&saved.path, root.join("offline.class"))?;
        let viewed = page(root, id, 0, pin, 63, 64)?;
        assert_eq!(viewed.next_offset, Some(127));
        for (offset, row) in (63..127).zip(viewed.lines) {
            assert_eq!(row.offset, offset);
            assert_eq!(row.opcode, bytes[row.file_offset]);
        }
        assert!(page(root, id, 0, &"0".repeat(64), 0, 1).is_err());
        let path = pack_path(&object_directory(root, id, false)?, 0, Profile::CURRENT);
        let mut pack = OpenOptions::new().read(true).write(true).open(path)?;
        pack.write_all(b"!")?;
        assert!(
            page(root, id, 0, pin, 0, 1)
                .unwrap_err()
                .to_string()
                .contains("chunk digest mismatch")
        );
        assert_eq!(page(root, id, 0, pin, 64, 1)?.lines.len(), 1);
        let (manifest_offset, _) = semantic_pack::read_manifest(&mut pack, MAX_MANIFEST_BYTES)?;
        pack.seek(SeekFrom::Start(manifest_offset - MANIFEST_DIGEST_BYTES))?;
        pack.write_all(&[0; MANIFEST_DIGEST_BYTES as usize])?;
        assert!(
            build()
                .unwrap_err()
                .to_string()
                .contains("manifest digest mismatch")
        );
        assert!(
            page(root, id, 0, legacy_pin, 0, 1)
                .unwrap_err()
                .to_string()
                .contains("manifest digest mismatch")
        );
        Ok(())
    }

    #[test]
    fn malformed_exception_table_keeps_a_readable_code_prefix() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("jvm-store"))?;
        let root = staging.directory();
        let source = root.join("ShortTable.class");
        fs::write(&source, class_with_method(b"()V", &[0xb1], &[0, 4, 0, 0]))?;
        let snapshot = snapshot_input(&source, root, MAX_CLASS_BYTES)?;
        let id = &snapshot.binary_id;
        let artifact = build_with_snapshot(root, id, 0, &snapshot.path)?;
        assert_eq!(artifact.metadata.status, "failed");
        assert_eq!(
            page(root, id, 0, &artifact.artifact_id, 0, 1)?.lines[0].opcode,
            0xb1
        );
        Ok(())
    }
}
