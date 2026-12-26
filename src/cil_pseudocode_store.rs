//! Content-addressed CIL pseudocode for one MethodDef.

use std::{
    cell::{Cell, OnceCell, RefCell},
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::cil_pseudocode::CilPseudocodeLine;

use crate::{
    cil_pseudocode,
    cil_store::{checked_file, digest},
    clr::{self, CilStackSignature, ClrMethod, PseudocodeInput},
    semantic_pack,
    store::{
        Materialization, default_max_input_bytes, object_directory, trust, validate_binary_id,
    },
    sweep_results::{Isolated, isolate, isolate_member},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Profile {
    V1,
    V2,
    V3,
    V4,
    V5,
}

impl Profile {
    pub(crate) const CURRENT: Self = Self::V5;

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::V1 => "cil_pseudocode-v1",
            Self::V2 => "cil_pseudocode-v2",
            Self::V3 => "cil_pseudocode-v3",
            Self::V4 => "cil_pseudocode-v4",
            Self::V5 => "cil_pseudocode-v5",
        }
    }

    pub(crate) fn from_name(name: &str) -> Result<Self> {
        [Self::V1, Self::V2, Self::V3, Self::V4, Self::V5]
            .into_iter()
            .find(|profile| profile.name() == name)
            .context("unsupported CIL sweep profile")
    }

    pub(crate) fn schema_version(self) -> u32 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
            Self::V3 => 3,
            Self::V4 => 4,
            Self::V5 => 5,
        }
    }

    fn coverage(self) -> &'static str {
        match self {
            Self::V1 => "inferred instruction-level CIL pseudocode v1 with bounded stack analysis",
            Self::V2 => "inferred instruction-level CIL pseudocode v2 with bounded stack analysis",
            Self::V3 => "inferred instruction-level CIL pseudocode v3 with bounded stack analysis",
            Self::V4 => {
                "inferred instruction-level CIL pseudocode v4 with bounded stack analysis and metadata symbol names"
            }
            Self::V5 => {
                "inferred instruction-level CIL pseudocode v5 with bounded stack analysis and checked metadata operands"
            }
        }
    }

    fn stem(self, token: u32) -> String {
        format!("cil-pseudocode-v{}-{token:08x}", self.schema_version())
    }
}

const SEMANTIC_FORMAT: &str = "cil_pseudocode";
const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_BODY_BYTES: usize = 1024 * 1024;
const MAX_LINES: usize = 16_384;
const MAX_ROW_BYTES: usize = 8 * 1024;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
const MAX_BATCH_METHODS: usize = 256;
pub const MAX_PAGE: usize = 64;
/// Maximum encoded size of the page's line array.
pub const MAX_PAGE_BYTES: usize = 32 * 1024;

#[derive(Debug, Serialize)]
pub struct CilPseudocodeArtifact {
    pub artifact_id: String,
    #[serde(flatten)]
    pub metadata: CilPseudocodeMetadata,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CilPseudocodeMetadata {
    pub schema_version: u32,
    pub semantic_format: String,
    pub binary_id: String,
    pub token: u32,
    pub input_size: u64,
    pub status: String,
    pub coverage: String,
    pub diagnostics: Vec<String>,
    pub source: Option<CilPseudocodeSource>,
    pub decoded_bytes: usize,
    pub line_count: usize,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CilPseudocodeSource {
    pub method_name: Option<String>,
    pub method_rva: u32,
    pub method_file_offset: Option<usize>,
    pub body_status: String,
    pub code_file_offset: Option<usize>,
    pub code_size: Option<usize>,
    pub max_stack: Option<u16>,
    pub initializes_locals: Option<bool>,
    pub stack_shape: Option<CilPseudocodeStackShape>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct CilPseudocodeStackShape {
    pub argument_count: usize,
    pub local_count: usize,
    pub return_slots: usize,
}

impl CilPseudocodeSource {
    fn from_method(method: &ClrMethod, signature: Option<CilStackSignature>) -> Self {
        let body = method.body.as_ref();
        Self {
            method_name: method.name.clone(),
            method_rva: method.rva,
            method_file_offset: method.file_offset,
            body_status: method.body_status.to_owned(),
            code_file_offset: body.map(|body| body.code_file_offset),
            code_size: body.map(|body| body.code_size),
            max_stack: body.map(|body| body.max_stack),
            initializes_locals: body.map(|body| body.initializes_locals),
            stack_shape: signature.map(|signature| CilPseudocodeStackShape {
                argument_count: signature.argument_count,
                local_count: signature.local_count,
                return_slots: signature.return_slots,
            }),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct CilPseudocodePage {
    pub artifact: CilPseudocodeArtifact,
    pub lines: Vec<CilPseudocodeLine>,
    /// Zero-based ordinal in the persisted instruction listing.
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    metadata: CilPseudocodeMetadata,
    chunks: Vec<Chunk>,
}

#[derive(Serialize, Deserialize)]
struct Chunk {
    first_row: usize,
    row_count: usize,
    offset: u64,
    length: u64,
    sha256: String,
}

/// Render and publish from a verified snapshot. The completed pack is reusable
/// by concurrent writers and page readers after the original input is removed.
pub fn build_with_snapshot(
    root: &Path,
    binary_id: &str,
    token: u32,
    path: &Path,
) -> Result<CilPseudocodeArtifact> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    build_method(
        root,
        &directory,
        binary_id,
        token,
        Profile::CURRENT,
        |metadata| {
            let snapshot = VerifiedSnapshot::read(&directory, binary_id, path, true)?;
            Ok(snapshot.render(metadata, &OnceCell::new(), Profile::CURRENT))
        },
    )
}

pub(crate) fn sweep_inventory_with_snapshot(
    root: &Path,
    binary_id: &str,
    path: &Path,
) -> Result<usize> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let snapshot = VerifiedSnapshot::read(&directory, binary_id, path, false)?;
    let bytes = snapshot
        .bytes
        .as_deref()
        .context("CIL sweep requires a loaded snapshot")?;
    clr::method_count(bytes).map_err(|error| {
        if clr::error_status(&error) == "unsupported" {
            io::Error::new(ErrorKind::Unsupported, error.to_string()).into()
        } else {
            error
        }
    })
}

pub(crate) fn build_pseudocode_batch_with_snapshot(
    root: &Path,
    binary_id: &str,
    tokens: &[u32],
    path: &Path,
    profile: Profile,
) -> Result<Vec<Isolated<Result<CilPseudocodeArtifact>>>> {
    ensure!(
        tokens.len() <= MAX_BATCH_METHODS,
        "CIL pseudocode batch exceeds the {MAX_BATCH_METHODS} method limit"
    );
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    // The snapshot is verified and the assembly parsed at most once for the
    // batch, and each member is built under its own panic isolation. A panic
    // while verifying or parsing depends on the assembly alone, so every
    // member that needs the assembly would repeat it when built alone: it is
    // kept, and each such member gets its diagnostic without a second try.
    let snapshot = OnceCell::new();
    let parsed = OnceCell::new();
    let shared_panic: RefCell<Option<String>> = RefCell::new(None);
    let artifacts = tokens
        .iter()
        .map(|&token| {
            // Whether this member reached a shared step that panicked.
            let repeated = Cell::new(false);
            let member = isolate_member(|| {
                build_method(root, &directory, binary_id, token, profile, |metadata| {
                    // Run one shared step, or report the panic it already had.
                    let shared = |work: &mut dyn FnMut()| -> Result<()> {
                        if shared_panic.borrow().is_none()
                            && let Err(diagnostic) = isolate(work)
                        {
                            *shared_panic.borrow_mut() = Some(diagnostic);
                        }
                        if shared_panic.borrow().is_some() {
                            repeated.set(true);
                            bail!("CIL pseudocode shared input panicked");
                        }
                        Ok(())
                    };
                    let mut input = None;
                    shared(&mut || {
                        input = Some(snapshot.get_or_init(|| {
                            VerifiedSnapshot::read(&directory, binary_id, path, false)
                        }));
                    })?;
                    let input = input
                        .context("CIL pseudocode snapshot step did not run")?
                        .as_ref()
                        .map_err(|_| {
                            anyhow::anyhow!("CIL pseudocode snapshot verification failed")
                        })?;
                    if let Some(bytes) = input.bytes.as_deref() {
                        shared(&mut || {
                            parsed.get_or_init(|| {
                                PseudocodeInput::parse(bytes, profile == Profile::V5)
                            });
                        })?;
                    }
                    Ok(input.render(metadata, &parsed, profile))
                })
            });
            match member {
                Isolated::Built(_) if repeated.get() => Isolated::Panicked(
                    shared_panic
                        .borrow()
                        .clone()
                        .expect("a repeated shared panic is recorded"),
                ),
                member => member,
            }
        })
        .collect();
    // A transient failure to load the assembly leaves the entire slice retryable.
    if let Some(Err(error)) = snapshot.into_inner() {
        return Err(error);
    }
    Ok(artifacts)
}

fn build_method(
    root: &Path,
    directory: &Path,
    binary_id: &str,
    token: u32,
    profile: Profile,
    analyze: impl FnOnce(&mut CilPseudocodeMetadata) -> Result<Vec<CilPseudocodeLine>>,
) -> Result<CilPseudocodeArtifact> {
    let stem = profile.stem(token);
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
        Err(error) => return Err(error).context("opening CIL pseudocode writer lock"),
    };
    lock.lock()?;
    match fs::symlink_metadata(&lookup) {
        Ok(_) => {
            let mut bytes = Vec::new();
            let lookup_file = checked_file(&lookup, OpenOptions::new().read(true))?;
            trust::admit_local_cached_file(root, &lookup, &lookup_file)?;
            lookup_file.take(65).read_to_end(&mut bytes)?;
            let artifact_id = String::from_utf8(bytes)?;
            let (_, manifest) =
                open_artifact(root, directory, binary_id, token, &artifact_id, profile)?;
            return Ok(CilPseudocodeArtifact {
                artifact_id,
                metadata: manifest.metadata,
            });
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("reading CIL pseudocode lookup"),
    }

    let mut metadata = CilPseudocodeMetadata {
        schema_version: profile.schema_version(),
        semantic_format: SEMANTIC_FORMAT.to_owned(),
        binary_id: binary_id.to_owned(),
        token,
        input_size: 0,
        status: "unsupported".to_owned(),
        coverage: profile.coverage().to_owned(),
        diagnostics: Vec::new(),
        source: None,
        decoded_bytes: 0,
        line_count: 0,
    };
    let lines = analyze(&mut metadata)?;
    publish(root, directory, &lookup, metadata, lines, profile)
}

struct VerifiedSnapshot {
    input_size: u64,
    bytes: Option<Vec<u8>>,
}

impl VerifiedSnapshot {
    fn read(directory: &Path, binary_id: &str, path: &Path, allow_large: bool) -> Result<Self> {
        let parent = path.parent().context("snapshot path has no parent")?;
        ensure!(
            parent.canonicalize()? == directory.canonicalize()?,
            "invalid CIL pseudocode snapshot path"
        );
        let input = checked_file(path, OpenOptions::new().read(true))?;
        let input_size = input.metadata()?.len();
        if !allow_large && input_size > MAX_INPUT_BYTES {
            return Err(io::Error::new(
                ErrorKind::Unsupported,
                "CIL assembly exceeds the 64 MiB pseudocode budget",
            )
            .into());
        }
        ensure!(
            input_size <= default_max_input_bytes(),
            "CIL pseudocode snapshot exceeds the store input limit"
        );
        if input_size > MAX_INPUT_BYTES {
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
                "CIL pseudocode snapshot digest or size mismatch"
            );
            return Ok(Self {
                input_size,
                bytes: None,
            });
        }

        let mut bytes = Vec::with_capacity(input_size as usize);
        input.take(input_size + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 == input_size && digest(&bytes) == binary_id,
            "CIL pseudocode snapshot digest or size mismatch"
        );
        Ok(Self {
            input_size,
            bytes: Some(bytes),
        })
    }

    fn render<'a>(
        &'a self,
        metadata: &mut CilPseudocodeMetadata,
        parsed: &OnceCell<Result<PseudocodeInput<'a>>>,
        profile: Profile,
    ) -> Vec<CilPseudocodeLine> {
        metadata.input_size = self.input_size;
        let Some(bytes) = self.bytes.as_deref() else {
            metadata
                .diagnostics
                .push("CIL input exceeds the 64 MiB pseudocode budget".into());
            return Vec::new();
        };
        match parsed.get_or_init(|| PseudocodeInput::parse(bytes, profile == Profile::V5)) {
            Ok(input) => match input.method(metadata.token) {
                Ok((method, signature)) => {
                    let context = (profile != Profile::V1).then_some(input);
                    if context.is_none() && input.take_signature_limit() {
                        metadata
                            .diagnostics
                            .push(cil_pseudocode::SIGNATURE_LIMIT.into());
                    }
                    return render(bytes, method, signature, metadata, context, profile);
                }
                Err(error) => record_error(metadata, &error),
            },
            Err(error) => record_error(metadata, error),
        }
        Vec::new()
    }
}

fn record_error(metadata: &mut CilPseudocodeMetadata, error: &anyhow::Error) {
    metadata.status = clr::error_status(error).to_owned();
    metadata.diagnostics.push(error.to_string());
}

fn render(
    bytes: &[u8],
    method: ClrMethod,
    signature: Option<CilStackSignature>,
    metadata: &mut CilPseudocodeMetadata,
    context: Option<&PseudocodeInput<'_>>,
    profile: Profile,
) -> Vec<CilPseudocodeLine> {
    metadata.source = Some(CilPseudocodeSource::from_method(&method, signature));
    if let Some(error) = method.body_error {
        metadata.diagnostics.push(error);
    }
    let Some(body) = method.body else {
        metadata.status = method.body_status.to_owned();
        if metadata.diagnostics.is_empty() {
            metadata
                .diagnostics
                .push(format!("MethodDef CIL body is {}", method.body_status));
        }
        return Vec::new();
    };
    if body.code_size > MAX_BODY_BYTES {
        metadata
            .diagnostics
            .push("CIL method body exceeds the 1 MiB pseudocode budget".into());
        return Vec::new();
    }
    let Some(code) = body
        .code_file_offset
        .checked_add(body.code_size)
        .and_then(|end| bytes.get(body.code_file_offset..end))
    else {
        metadata.status = "failed".to_owned();
        metadata
            .diagnostics
            .push("CIL code interval lies outside the snapshot".into());
        return Vec::new();
    };
    let analysis = cil_pseudocode::render(
        code,
        &body,
        signature,
        context,
        matches!(profile, Profile::V3 | Profile::V4 | Profile::V5),
        matches!(profile, Profile::V4 | Profile::V5),
    );
    metadata.status = analysis.status.to_string();
    if method.body_status == "partial" && metadata.status == "complete" {
        metadata.status = "partial".to_owned();
    }
    metadata.decoded_bytes = analysis.decoded_bytes;
    metadata.diagnostics.extend(analysis.diagnostics);
    analysis.lines
}

fn publish(
    root: &Path,
    directory: &Path,
    lookup: &Path,
    mut metadata: CilPseudocodeMetadata,
    lines: Vec<CilPseudocodeLine>,
    profile: Profile,
) -> Result<CilPseudocodeArtifact> {
    let staging = Materialization::new(root)?;
    let temporary = staging.directory().join("artifact");
    let mut output = BufWriter::new(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?,
    );
    let mut chunks = Vec::new();
    let mut payload_bytes = 0;
    let mut chunk = Vec::new();
    let mut row_count = 0;
    for line in &lines {
        let row = serde_json::to_vec(line)?;
        if metadata.line_count == MAX_LINES || row.len() > MAX_ROW_BYTES {
            if metadata.status == "complete" {
                metadata.status = "partial".to_owned();
            }
            metadata
                .diagnostics
                .insert(0, "CIL pseudocode persistence row budget reached".into());
            break;
        }
        if row_count == MAX_PAGE || chunk.len() + row.len() + 1 > MAX_PAGE_BYTES {
            chunks.push(write_chunk(
                &mut output,
                &chunk,
                payload_bytes,
                metadata.line_count - row_count,
                row_count,
            )?);
            payload_bytes += chunk.len() as u64;
            chunk.clear();
            row_count = 0;
        }
        chunk.extend_from_slice(&row);
        chunk.push(b'\n');
        row_count += 1;
        metadata.line_count += 1;
    }
    if row_count != 0 {
        chunks.push(write_chunk(
            &mut output,
            &chunk,
            payload_bytes,
            metadata.line_count - row_count,
            row_count,
        )?);
        payload_bytes += chunk.len() as u64;
    }
    if metadata.diagnostics.len() > 16 {
        metadata.diagnostics.truncate(15);
        metadata
            .diagnostics
            .push("Additional CIL pseudocode diagnostics omitted".into());
    }
    for diagnostic in &mut metadata.diagnostics {
        diagnostic.truncate(diagnostic.floor_char_boundary(512));
    }
    let manifest = Manifest { metadata, chunks };
    let encoded = serde_json::to_vec(&manifest)?;
    ensure!(
        encoded.len() as u64 <= MAX_MANIFEST_BYTES,
        "CIL pseudocode manifest exceeds its size limit"
    );
    let artifact_id = digest(&encoded);
    semantic_pack::append_manifest(&mut output, payload_bytes, &encoded)?;
    output.flush()?;
    output.get_ref().sync_all()?;
    drop(output);

    let metadata = manifest.metadata;
    let destination = artifact_path(directory, metadata.token, &artifact_id, profile);
    match crate::store::publish_new(&temporary, &destination) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            open_artifact(
                root,
                directory,
                &metadata.binary_id,
                metadata.token,
                &artifact_id,
                profile,
            )
            .context("checking existing CIL pseudocode artifact")?;
        }
        Err(error) => return Err(error).context("publishing CIL pseudocode artifact"),
    }
    let staged_id = staging.directory().join("id");
    let mut id_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged_id)?;
    id_file.write_all(artifact_id.as_bytes())?;
    id_file.sync_all()?;
    drop(id_file);
    crate::store::publish_new(&staged_id, lookup).context("publishing CIL pseudocode lookup")?;
    if let Ok(directory) = File::open(directory) {
        let _ = directory.sync_all();
    }
    Ok(CilPseudocodeArtifact {
        artifact_id,
        metadata,
    })
}

fn write_chunk(
    output: &mut impl Write,
    bytes: &[u8],
    offset: u64,
    first_row: usize,
    row_count: usize,
) -> Result<Chunk> {
    output.write_all(bytes)?;
    Ok(Chunk {
        first_row,
        row_count,
        offset,
        length: bytes.len() as u64,
        sha256: digest(bytes),
    })
}

pub fn page(
    root: &Path,
    binary_id: &str,
    token: u32,
    artifact_id: &str,
    offset: usize,
    limit: usize,
) -> Result<CilPseudocodePage> {
    ensure!(limit != 0, "CIL pseudocode page limit must be positive");
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let mut opened = open_artifact(
        root,
        &directory,
        binary_id,
        token,
        artifact_id,
        Profile::CURRENT,
    );
    for profile in [Profile::V4, Profile::V3, Profile::V2, Profile::V1] {
        if !opened.as_ref().is_err_and(|error| {
            error
                .downcast_ref::<io::Error>()
                .is_some_and(|error| error.kind() == ErrorKind::NotFound)
        }) {
            break;
        }
        opened = open_artifact(root, &directory, binary_id, token, artifact_id, profile);
    }
    let (mut input, manifest) = opened?;
    let limit = limit.min(MAX_PAGE);
    let end = offset
        .saturating_add(limit)
        .min(manifest.metadata.line_count);
    let mut lines = Vec::new();
    let mut encoded_bytes = 1;
    'chunks: for chunk in manifest
        .chunks
        .iter()
        .skip_while(|chunk| chunk.first_row + chunk.row_count <= offset)
    {
        if chunk.first_row >= end || offset >= end {
            break;
        }
        input.seek(SeekFrom::Start(chunk.offset))?;
        let mut encoded = vec![0; chunk.length as usize];
        input.read_exact(&mut encoded)?;
        ensure!(
            digest(&encoded) == chunk.sha256,
            "CIL pseudocode chunk digest mismatch"
        );
        let framed = encoded
            .strip_suffix(b"\n")
            .context("invalid CIL pseudocode chunk framing")?;
        let rows = framed.split(|byte| *byte == b'\n');
        ensure!(
            rows.clone().count() == chunk.row_count,
            "invalid CIL pseudocode chunk row count"
        );
        let start_row = offset.saturating_sub(chunk.first_row);
        let take_rows = end - chunk.first_row - start_row;
        for row in rows.skip(start_row).take(take_rows) {
            ensure!(
                (1..=MAX_ROW_BYTES).contains(&row.len()),
                "invalid CIL pseudocode row size"
            );
            encoded_bytes += row.len() + 1;
            if encoded_bytes > MAX_PAGE_BYTES {
                break 'chunks;
            }
            let line: CilPseudocodeLine = serde_json::from_slice(row)?;
            let code_file_offset = manifest
                .metadata
                .source
                .as_ref()
                .and_then(|source| source.code_file_offset)
                .context("CIL pseudocode rows have no source interval")?;
            ensure!(
                code_file_offset.checked_add(line.il_offset) == Some(line.file_offset)
                    && line.size != 0
                    && line
                        .il_offset
                        .checked_add(line.size)
                        .is_some_and(|end| end <= manifest.metadata.decoded_bytes),
                "invalid CIL pseudocode row coordinates"
            );
            lines.push(line);
        }
    }
    let next = offset.saturating_add(lines.len());
    let next_offset = (next < manifest.metadata.line_count).then_some(next);
    Ok(CilPseudocodePage {
        artifact: CilPseudocodeArtifact {
            artifact_id: artifact_id.to_owned(),
            metadata: manifest.metadata,
        },
        lines,
        offset,
        limit,
        next_offset,
    })
}

fn open_artifact(
    root: &Path,
    directory: &Path,
    binary_id: &str,
    token: u32,
    artifact_id: &str,
    profile: Profile,
) -> Result<(File, Manifest)> {
    validate_binary_id(artifact_id)?;
    let path = artifact_path(directory, token, artifact_id, profile);
    let mut input = checked_file(&path, OpenOptions::new().read(true))?;
    trust::admit_local_cached_file(root, &path, &input)?;
    let (payload_bytes, encoded) = semantic_pack::read_manifest(&mut input, MAX_MANIFEST_BYTES)?;
    ensure!(
        digest(&encoded) == artifact_id,
        "CIL pseudocode manifest digest mismatch"
    );
    let manifest: Manifest = serde_json::from_slice(&encoded)?;
    let metadata = &manifest.metadata;
    ensure!(
        metadata.schema_version == profile.schema_version()
            && metadata.semantic_format == SEMANTIC_FORMAT
            && metadata.coverage == profile.coverage()
            && metadata.binary_id == binary_id
            && metadata.token == token
            && matches!(
                metadata.status.as_str(),
                "complete" | "partial" | "unsupported" | "failed" | "absent"
            )
            && metadata.input_size <= default_max_input_bytes()
            && metadata.diagnostics.len() <= 16
            && metadata
                .diagnostics
                .iter()
                .all(|diagnostic| diagnostic.len() <= 512)
            && metadata.line_count <= MAX_LINES
            && metadata.line_count <= metadata.decoded_bytes,
        "invalid CIL pseudocode artifact metadata"
    );
    let interval = metadata
        .source
        .as_ref()
        .map(|source| (source.code_file_offset, source.code_size));
    match interval {
        Some((Some(start), Some(size))) => ensure!(
            start
                .checked_add(size)
                .is_some_and(|end| end as u64 <= metadata.input_size)
                && metadata.decoded_bytes <= size,
            "invalid CIL pseudocode source interval"
        ),
        None | Some((None, None)) => ensure!(
            metadata.decoded_bytes == 0,
            "CIL pseudocode has decoded bytes without a source interval"
        ),
        _ => anyhow::bail!("incomplete CIL pseudocode source interval"),
    }
    let mut expected_row = 0;
    let mut expected_offset = 0;
    for chunk in &manifest.chunks {
        validate_binary_id(&chunk.sha256)?;
        ensure!(
            chunk.first_row == expected_row
                && (1..=MAX_PAGE).contains(&chunk.row_count)
                && chunk.offset == expected_offset
                && (1..=MAX_PAGE_BYTES as u64).contains(&chunk.length),
            "invalid CIL pseudocode chunk bounds"
        );
        expected_row += chunk.row_count;
        expected_offset += chunk.length;
    }
    ensure!(
        expected_row == metadata.line_count && expected_offset == payload_bytes,
        "invalid CIL pseudocode payload size"
    );
    Ok((input, manifest))
}

fn artifact_path(directory: &Path, token: u32, artifact_id: &str, profile: Profile) -> PathBuf {
    directory.join(format!("{}-{artifact_id}.bin", profile.stem(token)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::snapshot_input;

    #[test]
    fn batch_reuses_targeted_artifacts_and_only_reads_the_snapshot_for_misses() -> Result<()> {
        let scratch = Materialization::new(&crate::store::trust::tests::scratch("cil-pseudocode"))?;
        let root = scratch.directory();
        let source = root.join("source");
        fs::write(&source, b"not a PE")?;
        let snapshot = snapshot_input(&source, root, default_max_input_bytes())?;
        let binary_id = &snapshot.binary_id;
        let first = 0x0600_0001;
        let second = first + 1;
        let inventory_error =
            sweep_inventory_with_snapshot(root, binary_id, &snapshot.path).unwrap_err();
        assert_eq!(
            inventory_error.downcast_ref::<io::Error>().unwrap().kind(),
            ErrorKind::Unsupported
        );
        let targeted = build_with_snapshot(root, binary_id, first, &snapshot.path)?;
        let results = build_pseudocode_batch_with_snapshot(
            root,
            binary_id,
            &[second, first],
            &snapshot.path,
            Profile::CURRENT,
        )?
        .into_iter()
        .map(|member| match member {
            Isolated::Built(artifact) => artifact,
            Isolated::Panicked(diagnostic) => panic!("{diagnostic}"),
        })
        .collect::<Result<Vec<_>>>()?;
        assert_eq!(results[0].metadata.token, second);
        assert_eq!(results[0].metadata.status, "unsupported");
        assert_eq!(results[1].artifact_id, targeted.artifact_id);

        fs::remove_file(&snapshot.path)?;
        let cached = build_pseudocode_batch_with_snapshot(
            root,
            binary_id,
            &[first, second],
            &snapshot.path,
            Profile::CURRENT,
        )?
        .into_iter()
        .map(|member| match member {
            Isolated::Built(artifact) => artifact,
            Isolated::Panicked(diagnostic) => panic!("{diagnostic}"),
        })
        .collect::<Result<Vec<_>>>()?;
        assert_eq!(cached[0].artifact_id, results[1].artifact_id);
        assert_eq!(cached[1].artifact_id, results[0].artifact_id);
        assert!(
            build_pseudocode_batch_with_snapshot(
                root,
                binary_id,
                &[first, second + 1],
                &snapshot.path,
                Profile::CURRENT,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn pages_reopen_without_snapshot_and_check_the_manifest_and_touched_chunks() -> Result<()> {
        let scratch = Materialization::new(&crate::store::trust::tests::scratch("cil-pseudocode"))?;
        let root = scratch.directory();
        let source = root.join("source");
        fs::write(&source, [0; MAX_PAGE + 1])?;
        let snapshot = snapshot_input(&source, root, default_max_input_bytes())?;
        let binary_id = &snapshot.binary_id;
        let token = 0x0600_0001;
        let directory = object_directory(root, binary_id, false)?;
        let count = MAX_PAGE + 1;
        let metadata = CilPseudocodeMetadata {
            schema_version: Profile::V1.schema_version(),
            semantic_format: SEMANTIC_FORMAT.into(),
            binary_id: binary_id.clone(),
            token,
            input_size: count as u64,
            status: "complete".into(),
            coverage: Profile::V1.coverage().into(),
            diagnostics: Vec::new(),
            source: Some(CilPseudocodeSource {
                method_name: Some("Example".into()),
                method_rva: 1,
                method_file_offset: Some(0),
                body_status: "complete".into(),
                code_file_offset: Some(0),
                code_size: Some(count),
                max_stack: Some(0),
                initializes_locals: Some(false),
                stack_shape: None,
            }),
            decoded_bytes: count,
            line_count: 0,
        };
        let lines = (0..count)
            .map(|offset| CilPseudocodeLine {
                il_offset: offset,
                file_offset: offset,
                size: 1,
                opcode: 0,
                mnemonic: "nop".into(),
                bytes_hex: "00".into(),
                text: "nop".repeat(600),
                stack_before: Some(0),
                stack_after: Some(0),
            })
            .collect();
        let artifact = publish(
            root,
            &directory,
            &directory.join("example.id"),
            metadata,
            lines,
            Profile::V1,
        )?;
        let id = artifact.artifact_id.as_str();
        let legacy = artifact_path(&directory, token, id, Profile::V1);
        let mislabeled = artifact_path(&directory, token, id, Profile::V2);
        fs::hard_link(&legacy, &mislabeled)?;
        let error = page(root, binary_id, token, id, 0, 1).unwrap_err();
        assert!(
            error
                .to_string()
                .contains("invalid CIL pseudocode artifact metadata")
        );
        fs::remove_file(mislabeled)?;
        fs::remove_file(source)?;
        fs::remove_file(snapshot.path)?;
        let mut offset = 0;
        loop {
            let page = page(root, binary_id, token, id, offset, usize::MAX)?;
            assert!(!page.lines.is_empty());
            assert_eq!(
                page.artifact.metadata.source.unwrap().code_size,
                Some(count)
            );
            assert!(page.lines.len() < MAX_PAGE);
            assert!(serde_json::to_vec(&page.lines)?.len() <= MAX_PAGE_BYTES);
            for line in page.lines {
                assert_eq!(line.il_offset, offset);
                offset += 1;
            }
            match page.next_offset {
                Some(next) => assert_eq!(next, offset),
                None => break,
            }
        }
        assert_eq!(offset, count);
        assert!(
            page(root, binary_id, token, id, usize::MAX, 1)?
                .lines
                .is_empty()
        );
        assert!(page(root, binary_id, token + 1, id, 0, 1).is_err());

        let mut file = OpenOptions::new().read(true).write(true).open(legacy)?;
        let (manifest_offset, _) = semantic_pack::read_manifest(&mut file, MAX_MANIFEST_BYTES)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(b"~")?;
        assert!(page(root, binary_id, token, id, 0, 1).is_err());
        assert_eq!(
            page(root, binary_id, token, id, count - 1, 1)?.lines.len(),
            1
        );

        file.seek(SeekFrom::Start(manifest_offset))?;
        file.write_all(b"~")?;
        assert!(page(root, binary_id, token, id, count - 1, 1).is_err());
        Ok(())
    }
}
