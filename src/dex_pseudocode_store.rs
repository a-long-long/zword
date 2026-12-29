//! Content-addressed Dalvik pseudocode for one DEX method definition.

use std::{
    fs::{self, File, OpenOptions},
    io::{self, BufWriter, ErrorKind, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub use crate::dalvik_exceptions::{DalvikExceptionRegion, DalvikExceptionTarget};
pub use crate::dalvik_pseudocode::DalvikPseudocodeLine;

use crate::{
    dalvik_pseudocode,
    dex::{
        ArrayWidthCheck, DalvikReferences, DexCodeItem, DexDefinedMethod, DexIssue,
        DexMethodLocator, DexStatus, method_inventory, visit_located_method, visit_method,
    },
    dex_store::{checked_file, digest},
    semantic_pack,
    store::{
        Materialization, default_max_input_bytes, object_directory, sync_directory, trust,
        validate_binary_id,
    },
    sweep_results::HeldLock,
};

mod batch;

const SEMANTIC_FORMAT: &str = "dalvik_pseudocode";
const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LINES: usize = 16_384;
const MAX_ROW_BYTES: usize = 8 * 1024;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;
pub(crate) const MAX_PACK_METHODS: usize = 128;
// One worker can stage four separately readable packs for a shared barrier.
pub(crate) const MAX_SWEEP_STAGE_METHODS: usize = 4 * MAX_PACK_METHODS;
pub const MAX_PAGE: usize = 64;
/// Maximum encoded size of the page's line array.
pub const MAX_PAGE_BYTES: usize = 32 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Profile {
    V1,
    V2,
    V3,
    V4,
    V5,
}

impl Profile {
    pub(crate) const CURRENT: Self = Self::V5;

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::V1 => "dalvik_pseudocode-v1",
            Self::V2 => "dalvik_pseudocode-v2",
            Self::V3 => "dalvik_pseudocode-v3",
            Self::V4 => "dalvik_pseudocode-v4",
            Self::V5 => "dalvik_pseudocode-v5",
        }
    }

    pub(crate) fn from_name(name: &str) -> Result<Self> {
        match name {
            "dalvik_pseudocode-v1" => Ok(Self::V1),
            "dalvik_pseudocode-v2" => Ok(Self::V2),
            "dalvik_pseudocode-v3" => Ok(Self::V3),
            "dalvik_pseudocode-v4" => Ok(Self::V4),
            "dalvik_pseudocode-v5" => Ok(Self::V5),
            _ => anyhow::bail!("unsupported DEX sweep profile"),
        }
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
            Self::V1 => "Inferred instruction-level Dalvik pseudocode v1",
            Self::V2 => "Inferred instruction-level Dalvik pseudocode v2",
            Self::V3 => "Inferred instruction-level Dalvik pseudocode v3",
            Self::V4 => {
                "Inferred instruction-level Dalvik pseudocode v4 with bounded array payloads"
            }
            Self::V5 => {
                "Inferred instruction-level Dalvik pseudocode v5 with array widths checked at use"
            }
        }
    }

    fn width_check(self) -> ArrayWidthCheck {
        match self {
            Self::V1 | Self::V2 | Self::V3 | Self::V4 => ArrayWidthCheck::Payload,
            Self::V5 => ArrayWidthCheck::Reference,
        }
    }

    fn max_row_bytes(self) -> usize {
        match self {
            Self::V1 | Self::V2 => MAX_ROW_BYTES,
            Self::V3 | Self::V4 | Self::V5 => 16 * 1024,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct DexPseudocodeArtifact {
    pub artifact_id: String,
    #[serde(flatten)]
    pub metadata: DexPseudocodeMetadata,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct DexPseudocodeMetadata {
    pub schema_version: u32,
    pub semantic_format: String,
    pub binary_id: String,
    pub class_index: usize,
    pub method_index: u32,
    pub input_size: u64,
    pub status: String,
    pub coverage: String,
    pub diagnostics: Vec<String>,
    pub method: Option<DexDefinedMethod>,
    pub code_item: Option<DexCodeItem>,
    pub decoded_code_units: usize,
    pub line_count: usize,
}

#[derive(Debug, Serialize)]
pub struct DexPseudocodePage {
    pub artifact: DexPseudocodeArtifact,
    pub lines: Vec<DalvikPseudocodeLine>,
    /// Zero-based ordinal in the persisted instruction listing.
    pub offset: usize,
    pub limit: usize,
    pub next_offset: Option<usize>,
}

#[derive(Serialize, Deserialize)]
struct Manifest {
    metadata: DexPseudocodeMetadata,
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

/// Retains the last verified DEX input within the 64 MiB analysis budget.
#[derive(Default)]
pub struct DexInputCache(Mutex<Option<Arc<CachedInput>>>);

struct CachedInput {
    binary_id: String,
    bytes: Vec<u8>,
    inventory: OnceLock<Result<Vec<DexMethodLocator>, (DexStatus, DexIssue)>>,
}

impl CachedInput {
    fn inventory(&self) -> Result<&[DexMethodLocator]> {
        self.inventory
            .get_or_init(|| method_inventory(&self.bytes))
            .as_deref()
            .map_err(|(status, issue)| {
                let message = format!("DEX method inventory: {}", issue_message(issue));
                if matches!(status, DexStatus::Unsupported) {
                    io::Error::new(ErrorKind::Unsupported, message).into()
                } else {
                    anyhow::anyhow!(message)
                }
            })
    }
}

impl DexInputCache {
    pub fn build_with_snapshot(
        &self,
        root: &Path,
        binary_id: &str,
        class_index: usize,
        method_index: u32,
        path: &Path,
    ) -> Result<DexPseudocodeArtifact> {
        build(root, binary_id, class_index, method_index, path, Some(self))
    }

    fn load(&self, input: File, size: u64, binary_id: &str) -> Result<Arc<CachedInput>> {
        let mut cache = self
            .0
            .lock()
            .map_err(|_| anyhow::anyhow!("Dalvik input cache lock poisoned"))?;
        if let Some(cached) = cache
            .as_ref()
            .filter(|cached| cached.binary_id == binary_id && cached.bytes.len() as u64 == size)
        {
            return Ok(Arc::clone(cached));
        }
        let cached = Arc::new(CachedInput {
            binary_id: binary_id.to_owned(),
            bytes: read_verified(input, size, binary_id)?,
            inventory: OnceLock::new(),
        });
        *cache = Some(Arc::clone(&cached));
        Ok(cached)
    }
}

pub(crate) fn sweep_inventory_with_snapshot(
    cache: &DexInputCache,
    root: &Path,
    binary_id: &str,
    path: &Path,
) -> Result<Vec<(u32, u32)>> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let snapshot = load_sweep_input(cache, &directory, binary_id, path)?;
    Ok(snapshot
        .inventory()?
        .iter()
        .map(DexMethodLocator::selector)
        .collect())
}

pub(crate) fn build_legacy_sweep_batch_with_snapshot(
    cache: &DexInputCache,
    root: &Path,
    binary_id: &str,
    selectors: &[(u32, u32)],
    path: &Path,
    profile: Profile,
) -> Result<Vec<Result<DexPseudocodeArtifact>>> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let snapshot = load_sweep_input(cache, &directory, binary_id, path)?;
    let inventory = snapshot.inventory()?;
    Ok(selectors
        .iter()
        .map(|&(class_index, method_index)| {
            let index = inventory
                .binary_search_by_key(&(class_index, method_index), DexMethodLocator::selector)
                .map_err(|_| {
                    anyhow::anyhow!("DEX method selector is outside the sweep inventory")
                })?;
            let locator = &inventory[index];
            build_artifact(
                root,
                &directory,
                binary_id,
                class_index as usize,
                method_index,
                profile,
                |metadata| {
                    metadata.input_size = snapshot.bytes.len() as u64;
                    render(&snapshot.bytes, metadata, Some(locator), profile)
                },
            )
        })
        .collect())
}

pub(crate) fn build_sweep_batch_with_snapshot(
    cache: &DexInputCache,
    root: &Path,
    binary_id: &str,
    selectors: &[(u32, u32)],
    path: &Path,
    profile: Profile,
    opened_locks: Option<Vec<Result<SweepMethodLock>>>,
) -> Result<Vec<Result<DexPseudocodeArtifact>>> {
    let (mut artifacts, publication) = stage_sweep_batch_with_snapshot(
        cache,
        root,
        binary_id,
        selectors,
        path,
        profile,
        opened_locks,
    )?
    .into_parts();
    if let Err(error) = sync_sweep_artifact_wave([&publication]) {
        for artifact in artifacts.iter_mut().filter(|artifact| artifact.is_ok()) {
            *artifact = Err(publication_error(&error));
        }
    }
    Ok(artifacts)
}

pub(crate) struct StagedDexArtifacts {
    artifacts: Vec<Result<DexPseudocodeArtifact>>,
    publication: DexArtifactPublication,
}

impl StagedDexArtifacts {
    pub(crate) fn into_parts(self) -> (Vec<Result<DexPseudocodeArtifact>>, DexArtifactPublication) {
        (self.artifacts, self.publication)
    }
}

pub(crate) struct DexArtifactPublication {
    directory_to_sync: Option<PathBuf>,
    shared_directory_to_sync: Option<PathBuf>,
    _locks: Vec<HeldLock>,
}

pub(crate) fn sync_sweep_artifact_wave<'a>(
    publications: impl IntoIterator<Item = &'a DexArtifactPublication>,
) -> Result<()> {
    let publications: Vec<_> = publications.into_iter().collect();
    let mut shared = publications
        .iter()
        .filter_map(|publication| publication.shared_directory_to_sync.as_deref());
    if let Some(directory) = shared.next() {
        ensure!(
            shared.all(|other| other == directory),
            "Dalvik sweep publication spans multiple shared-pack directories"
        );
        sync_directory(directory)?;
    }
    let mut directories = publications
        .iter()
        .filter_map(|publication| publication.directory_to_sync.as_deref());
    let Some(directory) = directories.next() else {
        return Ok(());
    };
    ensure!(
        directories.all(|other| other == directory),
        "Dalvik sweep publication spans multiple object directories"
    );
    sync_directory(directory)
}

pub(crate) fn stage_sweep_batch_with_snapshot(
    cache: &DexInputCache,
    root: &Path,
    binary_id: &str,
    selectors: &[(u32, u32)],
    path: &Path,
    profile: Profile,
    opened_locks: Option<Vec<Result<SweepMethodLock>>>,
) -> Result<StagedDexArtifacts> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let snapshot = load_sweep_input(cache, &directory, binary_id, path)?;
    let inventory = snapshot.inventory()?;
    ensure!(
        selectors.len() <= MAX_SWEEP_STAGE_METHODS,
        "too many methods in Dalvik sweep slice"
    );
    ensure!(
        opened_locks
            .as_ref()
            .is_none_or(|opened| opened.len() == selectors.len()),
        "Dalvik method lock count differs from slice size"
    );

    // A sweep worker normally holds every method lock before it enters this
    // function. Its shared-pack inventory is then stable for these selectors.
    // The direct/test path acquires locks one at a time and rescans after each
    // lock, so a concurrent publisher cannot be missed.
    let shared_packs = opened_locks
        .as_ref()
        .filter(|locks| {
            locks
                .iter()
                .all(|lock| matches!(lock, Ok(SweepMethodLock::Acquired(_))))
        })
        .map(|_| batch::shared_packs(root, &directory, profile))
        .transpose()?;
    let mut opened_locks = opened_locks.into_iter().flatten();
    let mut order: Vec<_> = selectors
        .iter()
        .copied()
        .enumerate()
        .map(|(index, selector)| (index, selector, opened_locks.next()))
        .collect();
    order.sort_unstable_by_key(|&(_, selector, _)| selector);
    ensure!(
        order.windows(2).all(|pair| pair[0].1 != pair[1].1),
        "duplicate method selector in Dalvik sweep slice"
    );
    let mut locks = Vec::with_capacity(order.len());
    let mut aliases = Vec::with_capacity(order.len());
    let mut artifacts = Vec::with_capacity(order.len());
    let mut scratch = EncodeScratch::default();
    let mut writer: Option<batch::Writer> = None;
    let mut packs = Vec::new();
    let mut reused_artifact = false;
    for (ordinal, (class_index, method_index), opened_lock) in order {
        let result = (|| {
            let index = inventory
                .binary_search_by_key(&(class_index, method_index), DexMethodLocator::selector)
                .map_err(|_| {
                    anyhow::anyhow!("DEX method selector is outside the sweep inventory")
                })?;
            let selector = (class_index as usize, method_index);
            let method = MethodPaths::new(&directory, selector, profile);
            let lock = match opened_lock {
                Some(opened) => opened?.acquire()?,
                None => {
                    let file =
                        open_method_lock(&MethodPaths::lock_path(&directory, selector, profile))?;
                    file.lock()?;
                    HeldLock::new(file)
                }
            };
            locks.push(lock);
            if let Some((artifact, _)) = load_published(
                root,
                &directory,
                &method,
                binary_id,
                selector,
                profile,
                shared_packs.as_deref(),
            )? {
                reused_artifact = true;
                return Ok(artifact);
            }
            let mut metadata = new_metadata(binary_id, selector, profile);
            metadata.input_size = snapshot.bytes.len() as u64;
            let lines = render(
                &snapshot.bytes,
                &mut metadata,
                Some(&inventory[index]),
                profile,
            )?;
            if writer
                .as_ref()
                .is_some_and(|writer| !writer.can_append(lines.len(), profile))
                && let Some(previous) = writer.take()
            {
                packs.push((previous, std::mem::take(&mut aliases)));
            }
            let writer = match &mut writer {
                Some(writer) => writer,
                None => writer.insert(batch::Writer::new(root)?),
            };
            let artifact = writer.append(metadata, &lines, profile, &mut scratch)?;
            aliases.push(artifacts.len());
            Ok(artifact)
        })();
        artifacts.push((ordinal, result));
    }
    let (ordinals, mut artifacts): (Vec<_>, Vec<_>) = artifacts.into_iter().unzip();
    if let Some(writer) = writer {
        packs.push((writer, aliases));
    }
    let mut linked = false;
    for (writer, aliases) in packs {
        if aliases.is_empty() {
            continue;
        }
        match writer.link(&directory, profile, &aliases, &mut artifacts) {
            Ok(installed) => linked |= installed,
            Err(error) => {
                for index in &aliases {
                    artifacts[*index] = Err(publication_error(&error));
                }
            }
        }
    }

    let mut results: Vec<_> = ordinals.into_iter().zip(artifacts).collect();
    results.sort_unstable_by_key(|(ordinal, _)| *ordinal);
    let shared_directory_to_sync = if linked || reused_artifact {
        batch::shared_directory(&directory, profile, false)?
    } else {
        None
    };
    Ok(StagedDexArtifacts {
        artifacts: results.into_iter().map(|(_, result)| result).collect(),
        publication: DexArtifactPublication {
            directory_to_sync: (linked || reused_artifact).then_some(directory),
            shared_directory_to_sync,
            _locks: locks,
        },
    })
}

pub(crate) enum SweepMethodLock {
    Opened(File),
    Acquired(HeldLock),
}

impl SweepMethodLock {
    fn acquire(self) -> Result<HeldLock> {
        match self {
            Self::Opened(file) => {
                file.lock()?;
                Ok(HeldLock::new(file))
            }
            Self::Acquired(lock) => Ok(lock),
        }
    }
}

pub(crate) fn open_sweep_method_locks(
    root: &Path,
    binary_id: &str,
    selectors: impl Iterator<Item = (u32, u32)>,
    profile: Profile,
) -> Result<Vec<Result<SweepMethodLock>>> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    Ok(selectors
        .map(|(class_index, method_index)| {
            let selector = (class_index as usize, method_index);
            open_method_lock(&MethodPaths::lock_path(&directory, selector, profile))
                .map(SweepMethodLock::Opened)
        })
        .collect())
}

pub(crate) fn try_lock_sweep_methods(
    root: &Path,
    binary_id: &str,
    selectors: impl Iterator<Item = (u32, u32)>,
    profile: Profile,
) -> Result<Option<Vec<Result<SweepMethodLock>>>> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let mut locks = Vec::with_capacity(selectors.size_hint().0);
    for (class_index, method_index) in selectors {
        let selector = (class_index as usize, method_index);
        let lock = match open_method_lock(&MethodPaths::lock_path(&directory, selector, profile)) {
            Ok(file) => match file.try_lock() {
                Ok(()) => Ok(SweepMethodLock::Acquired(HeldLock::new(file))),
                Err(fs::TryLockError::WouldBlock) => return Ok(None),
                Err(fs::TryLockError::Error(error)) => Err(error.into()),
            },
            Err(error) => Err(error),
        };
        locks.push(lock);
    }
    Ok(Some(locks))
}

fn publication_error(error: &anyhow::Error) -> anyhow::Error {
    let kind = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>().map(io::Error::kind));
    let message = format!("publishing durable Dalvik sweep artifacts: {error:#}");
    match kind {
        Some(kind) => io::Error::new(kind, message).into(),
        None => anyhow::anyhow!(message),
    }
}

fn load_sweep_input(
    cache: &DexInputCache,
    directory: &Path,
    binary_id: &str,
    path: &Path,
) -> Result<Arc<CachedInput>> {
    let (input, size) = open_input(directory, path)?;
    if size > MAX_INPUT_BYTES {
        return Err(io::Error::new(
            ErrorKind::Unsupported,
            "DEX input exceeds the 64 MiB pseudocode budget",
        )
        .into());
    }
    cache.load(input, size, binary_id)
}

/// Build against a verified store snapshot from `snapshot_input` or `open_snapshot`.
/// Writers for the same snapshot and method share the published result.
pub fn build_with_snapshot(
    root: &Path,
    binary_id: &str,
    class_index: usize,
    method_index: u32,
    path: &Path,
) -> Result<DexPseudocodeArtifact> {
    build(root, binary_id, class_index, method_index, path, None)
}

fn build(
    root: &Path,
    binary_id: &str,
    class_index: usize,
    method_index: u32,
    path: &Path,
    cache: Option<&DexInputCache>,
) -> Result<DexPseudocodeArtifact> {
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let profile = Profile::CURRENT;
    build_artifact(
        root,
        &directory,
        binary_id,
        class_index,
        method_index,
        profile,
        |metadata| {
            let (input, input_size) = open_input(&directory, path)?;
            metadata.input_size = input_size;
            if input_size > MAX_INPUT_BYTES {
                let mut reader = input.take(input_size + 1);
                let mut hasher = Sha256::new();
                std::io::copy(&mut reader, &mut hasher)?;
                ensure!(
                    reader.limit() == 1 && format!("{:x}", hasher.finalize()) == binary_id,
                    "Dalvik pseudocode snapshot digest or size mismatch"
                );
                metadata
                    .diagnostics
                    .push("DEX input exceeds the 64 MiB pseudocode budget".into());
                Ok(Vec::new())
            } else if let Some(cache) = cache {
                let snapshot = cache.load(input, input_size, binary_id)?;
                render(&snapshot.bytes, metadata, None, profile)
            } else {
                render(
                    &read_verified(input, input_size, binary_id)?,
                    metadata,
                    None,
                    profile,
                )
            }
        },
    )
}

fn build_artifact(
    root: &Path,
    directory: &Path,
    binary_id: &str,
    class_index: usize,
    method_index: u32,
    profile: Profile,
    render_lines: impl FnOnce(&mut DexPseudocodeMetadata) -> Result<Vec<DalvikPseudocodeLine>>,
) -> Result<DexPseudocodeArtifact> {
    let selector = (class_index, method_index);
    let method = MethodPaths::new(directory, selector, profile);
    let lock = open_method_lock(&MethodPaths::lock_path(directory, selector, profile))?;
    lock.lock()?;
    if let Some((artifact, shared)) =
        load_published(root, directory, &method, binary_id, selector, profile, None)?
    {
        if shared {
            let pack_directory = batch::shared_directory(directory, profile, false)?
                .context("missing Dalvik shared-pack directory")?;
            sync_directory(&pack_directory)?;
        }
        sync_directory(directory)?;
        return Ok(artifact);
    }
    let mut metadata = new_metadata(binary_id, selector, profile);
    let lines = render_lines(&mut metadata)?;
    publish(root, directory, &method.lookup, metadata, lines, profile)
}

struct MethodPaths {
    lookup: PathBuf,
    pack: PathBuf,
}

impl MethodPaths {
    fn new(directory: &Path, (class_index, method_index): (usize, u32), profile: Profile) -> Self {
        let version = profile.schema_version();
        let stem = format!("dex-pseudocode-v{version}-{class_index}-{method_index}");
        Self {
            lookup: directory.join(format!("{stem}.id")),
            pack: directory.join(format!("{stem}.dexpack")),
        }
    }

    fn lock_path(
        directory: &Path,
        (class_index, method_index): (usize, u32),
        profile: Profile,
    ) -> PathBuf {
        let version = profile.schema_version();
        directory.join(format!(
            "dex-pseudocode-v{version}-{class_index}-{method_index}.lock"
        ))
    }
}

fn open_method_lock(lock_path: &Path) -> Result<File> {
    match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(lock_path)
    {
        Ok(lock) => Ok(lock),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            checked_file(lock_path, OpenOptions::new().write(true))
        }
        Err(error) => Err(error).context("opening Dalvik pseudocode writer lock"),
    }
}

fn is_not_found(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<io::Error>()
        .is_some_and(|source| source.kind() == ErrorKind::NotFound)
}

fn load_published(
    root: &Path,
    directory: &Path,
    method: &MethodPaths,
    binary_id: &str,
    selector: (usize, u32),
    profile: Profile,
    shared_packs: Option<&[batch::SharedPack]>,
) -> Result<Option<(DexPseudocodeArtifact, bool)>> {
    let (class_index, method_index) = selector;
    match fs::symlink_metadata(&method.lookup) {
        Ok(_) => {
            let mut bytes = Vec::new();
            let lookup_file = checked_file(&method.lookup, OpenOptions::new().read(true))?;
            trust::admit_local_cached_file(root, &method.lookup, &lookup_file)?;
            lookup_file.take(65).read_to_end(&mut bytes)?;
            let artifact_id = String::from_utf8(bytes)?;
            validate_binary_id(&artifact_id)?;
            let mut file = checked_file(
                &artifact_path(directory, class_index, method_index, &artifact_id, profile),
                OpenOptions::new().read(true),
            )?;
            let path = artifact_path(directory, class_index, method_index, &artifact_id, profile);
            trust::admit_local_cached_file(root, &path, &file)?;
            let (payload_bytes, encoded) =
                semantic_pack::read_manifest(&mut file, MAX_MANIFEST_BYTES)?;
            let manifest = validate_manifest(
                &encoded,
                payload_bytes,
                binary_id,
                selector,
                &artifact_id,
                profile,
            )?;
            let artifact = DexPseudocodeArtifact {
                artifact_id,
                metadata: manifest.metadata,
            };
            return Ok(Some((artifact, false)));
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error).context("reading Dalvik pseudocode lookup"),
    }
    let (packed, shared) = match batch::open(root, &method.pack, selector, None) {
        Ok(packed) => (Some(packed), false),
        Err(error) if is_not_found(&error) => {
            let scanned;
            let packs = match shared_packs {
                Some(packs) => packs,
                None => {
                    scanned = batch::shared_packs(root, directory, profile)?;
                    &scanned
                }
            };
            (batch::open_shared(root, packs, selector, None)?, true)
        }
        Err(error) => return Err(error),
    };
    let Some((_, artifact_id, _, payload_bytes, encoded)) = packed else {
        return Ok(None);
    };
    let manifest = validate_manifest(
        &encoded,
        payload_bytes,
        binary_id,
        selector,
        &artifact_id,
        profile,
    )?;
    let artifact = DexPseudocodeArtifact {
        artifact_id,
        metadata: manifest.metadata,
    };
    Ok(Some((artifact, shared)))
}

fn new_metadata(
    binary_id: &str,
    (class_index, method_index): (usize, u32),
    profile: Profile,
) -> DexPseudocodeMetadata {
    DexPseudocodeMetadata {
        schema_version: profile.schema_version(),
        semantic_format: SEMANTIC_FORMAT.into(),
        binary_id: binary_id.to_owned(),
        class_index,
        method_index,
        input_size: 0,
        status: "unsupported".into(),
        coverage: profile.coverage().into(),
        diagnostics: Vec::new(),
        method: None,
        code_item: None,
        decoded_code_units: 0,
        line_count: 0,
    }
}

fn open_input(directory: &Path, path: &Path) -> Result<(File, u64)> {
    let parent = path.parent().context("snapshot path has no parent")?;
    ensure!(
        parent.canonicalize()? == directory.canonicalize()?,
        "invalid Dalvik pseudocode snapshot path"
    );
    let input = checked_file(path, OpenOptions::new().read(true))?;
    let input_size = input.metadata()?.len();
    ensure!(
        input_size <= default_max_input_bytes(),
        "Dalvik pseudocode snapshot exceeds the store input limit"
    );
    Ok((input, input_size))
}

fn read_verified(input: File, size: u64, binary_id: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(size as usize);
    input.take(size + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 == size && digest(&bytes) == binary_id,
        "Dalvik pseudocode snapshot digest or size mismatch"
    );
    Ok(bytes)
}

fn issue_message(issue: &DexIssue) -> String {
    match issue.offset {
        Some(offset) => format!("{} at file offset {offset:#x}", issue.message),
        None => issue.message.to_owned(),
    }
}

fn render(
    bytes: &[u8],
    metadata: &mut DexPseudocodeMetadata,
    locator: Option<&DexMethodLocator>,
    profile: Profile,
) -> Result<Vec<DalvikPseudocodeLine>> {
    let mut rows = Vec::new();
    let visit = |row| {
        rows.push(row);
        Ok::<_, anyhow::Error>(())
    };
    let (result, decoded) = match locator {
        Some(locator) => {
            visit_located_method(bytes, locator, profile.width_check(), MAX_LINES, visit)?
        }
        None => visit_method(
            bytes,
            metadata.class_index,
            metadata.method_index,
            profile.width_check(),
            MAX_LINES,
            visit,
        )?,
    };
    metadata.method = result.method;
    metadata.code_item = result.code_item;
    metadata.decoded_code_units = decoded;
    if let Some(issue) = &result.issue {
        metadata.diagnostics.push(issue_message(issue));
    }
    let (Some(method), Some(item)) = (&metadata.method, &metadata.code_item) else {
        metadata.status = match result.status {
            DexStatus::Unsupported
                if metadata
                    .method
                    .as_ref()
                    .is_some_and(|method| method.code_item_offset.is_none()) =>
            {
                "absent"
            }
            DexStatus::Unsupported => "unsupported",
            DexStatus::Partial => "partial",
            DexStatus::Failed => "failed",
        }
        .into();
        return Ok(Vec::new());
    };
    let start = item.instruction_bytes_offset;
    let code = item
        .instruction_code_units
        .checked_mul(2)
        .and_then(|size| start.checked_add(size))
        .and_then(|end| bytes.get(start..end))
        .context("Dalvik code interval lies outside the snapshot")?;
    let complete = result.issue.is_none() && decoded == item.instruction_code_units;
    let references = match profile {
        Profile::V1 => None,
        Profile::V2 | Profile::V3 | Profile::V4 | Profile::V5 => {
            Some(DalvikReferences::parse(bytes).map_err(anyhow::Error::msg)?)
        }
    };
    let analysis = dalvik_pseudocode::render(
        code,
        item,
        method,
        &rows,
        complete,
        references.as_ref(),
        matches!(profile, Profile::V3 | Profile::V4 | Profile::V5).then_some(bytes),
        matches!(profile, Profile::V4 | Profile::V5),
    );
    metadata.status = if result.status == DexStatus::Failed {
        "failed".into()
    } else if result.status == DexStatus::Unsupported && decoded == 0 {
        "unsupported".into()
    } else {
        analysis.status.to_string()
    };
    metadata.diagnostics.extend(analysis.diagnostics);
    Ok(analysis.lines)
}

fn publish(
    root: &Path,
    directory: &Path,
    lookup: &Path,
    metadata: DexPseudocodeMetadata,
    lines: Vec<DalvikPseudocodeLine>,
    profile: Profile,
) -> Result<DexPseudocodeArtifact> {
    let staging = Materialization::new(root)?;
    let temporary = staging.directory().join("artifact");
    let mut output = BufWriter::new(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?,
    );
    let mut scratch = EncodeScratch::default();
    let (metadata, payload_bytes) = encode(&mut output, metadata, &lines, profile, &mut scratch)?;
    let artifact_id = digest(&scratch.manifest);
    semantic_pack::append_manifest(&mut output, payload_bytes, &scratch.manifest)?;
    output.flush()?;
    output.get_ref().sync_all()?;
    drop(output);

    let destination = artifact_path(
        directory,
        metadata.class_index,
        metadata.method_index,
        &artifact_id,
        profile,
    );
    match crate::store::publish_new(&temporary, &destination) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            open_artifact(
                root,
                directory,
                &metadata.binary_id,
                metadata.class_index,
                metadata.method_index,
                &artifact_id,
                profile,
            )
            .context("checking existing Dalvik pseudocode artifact")?;
        }
        Err(error) => return Err(error).context("publishing Dalvik pseudocode artifact"),
    }
    let staged_id = staging.directory().join("id");
    let mut id_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&staged_id)?;
    id_file.write_all(artifact_id.as_bytes())?;
    id_file.sync_all()?;
    drop(id_file);
    crate::store::publish_new(&staged_id, lookup).context("publishing Dalvik pseudocode lookup")?;
    sync_directory(directory)?;
    Ok(DexPseudocodeArtifact {
        artifact_id,
        metadata,
    })
}

#[derive(Default)]
struct EncodeScratch {
    chunk: Vec<u8>,
    chunks: Vec<Chunk>,
    manifest: Vec<u8>,
}

fn encode(
    output: &mut impl Write,
    mut metadata: DexPseudocodeMetadata,
    lines: &[DalvikPseudocodeLine],
    profile: Profile,
    scratch: &mut EncodeScratch,
) -> Result<(DexPseudocodeMetadata, u64)> {
    let EncodeScratch {
        chunk,
        chunks,
        manifest,
    } = scratch;
    chunk.clear();
    chunks.clear();
    manifest.clear();
    let mut payload_bytes = 0;
    let mut row_count = 0;
    for line in lines {
        let start = chunk.len();
        serde_json::to_writer(&mut *chunk, line)?;
        let row_bytes = chunk.len() - start;
        if metadata.line_count == MAX_LINES || row_bytes > profile.max_row_bytes() {
            chunk.truncate(start);
            if metadata.status == "complete" {
                metadata.status = "partial".to_owned();
            }
            metadata
                .diagnostics
                .insert(0, "Dalvik pseudocode persistence row budget reached".into());
            break;
        }
        if row_count == MAX_PAGE || chunk.len() + 1 > MAX_PAGE_BYTES {
            chunks.push(write_chunk(
                output,
                &chunk[..start],
                payload_bytes,
                metadata.line_count - row_count,
                row_count,
            )?);
            payload_bytes += start as u64;

            chunk.copy_within(start.., 0);
            chunk.truncate(row_bytes);
            row_count = 0;
        }
        chunk.push(b'\n');
        row_count += 1;
        metadata.line_count += 1;
    }
    if row_count != 0 {
        chunks.push(write_chunk(
            output,
            chunk,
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
            .push("Additional Dalvik pseudocode diagnostics omitted".into());
    }
    for diagnostic in &mut metadata.diagnostics {
        diagnostic.truncate(diagnostic.floor_char_boundary(512));
    }
    let encoded = Manifest {
        metadata,
        chunks: std::mem::take(chunks),
    };
    serde_json::to_writer(&mut *manifest, &encoded)?;
    *chunks = encoded.chunks;
    ensure!(
        manifest.len() as u64 <= MAX_MANIFEST_BYTES,
        "Dalvik pseudocode manifest exceeds its size limit"
    );
    Ok((encoded.metadata, payload_bytes))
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
    class_index: usize,
    method_index: u32,
    artifact_id: &str,
    offset: usize,
    limit: usize,
) -> Result<DexPseudocodePage> {
    ensure!(limit != 0, "Dalvik pseudocode page limit must be positive");
    validate_binary_id(binary_id)?;
    let directory = object_directory(root, binary_id, false)?;
    let open = |profile| {
        open_artifact(
            root,
            &directory,
            binary_id,
            class_index,
            method_index,
            artifact_id,
            profile,
        )
    };
    let mut profiles = [Profile::V5, Profile::V4, Profile::V3, Profile::V2].into_iter();
    let (mut input, manifest, payload_start, profile) = loop {
        let Some(profile) = profiles.next() else {
            let (input, manifest, payload_start) = open(Profile::V1)?;
            break (input, manifest, payload_start, Profile::V1);
        };
        match open(profile) {
            Err(error) if is_not_found(&error) => {}
            result => {
                let (input, manifest, payload_start) = result?;
                break (input, manifest, payload_start, profile);
            }
        }
    };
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
        input.seek(SeekFrom::Start(payload_start + chunk.offset))?;
        let mut encoded = vec![0; chunk.length as usize];
        input.read_exact(&mut encoded)?;
        ensure!(
            digest(&encoded) == chunk.sha256,
            "Dalvik pseudocode chunk digest mismatch"
        );
        let framed = encoded
            .strip_suffix(b"\n")
            .context("invalid Dalvik pseudocode chunk framing")?;
        let rows = framed.split(|byte| *byte == b'\n');
        ensure!(
            rows.clone().count() == chunk.row_count,
            "invalid Dalvik pseudocode chunk row count"
        );
        let start_row = offset.saturating_sub(chunk.first_row);
        let take_rows = end - chunk.first_row - start_row;
        for row in rows.skip(start_row).take(take_rows) {
            ensure!(
                (1..=profile.max_row_bytes()).contains(&row.len()),
                "invalid Dalvik pseudocode row size"
            );
            encoded_bytes += row.len() + 1;
            if encoded_bytes > MAX_PAGE_BYTES {
                break 'chunks;
            }
            let line: DalvikPseudocodeLine = serde_json::from_slice(row)?;
            let item = manifest
                .metadata
                .code_item
                .as_ref()
                .context("Dalvik pseudocode rows have no source interval")?;
            ensure!(
                line.unit_offset
                    .checked_mul(2)
                    .and_then(|offset| item.instruction_bytes_offset.checked_add(offset))
                    == Some(line.file_offset)
                    && line.code_units != 0
                    && line
                        .unit_offset
                        .checked_add(line.code_units)
                        .is_some_and(|end| end <= manifest.metadata.decoded_code_units),
                "invalid Dalvik pseudocode row coordinates"
            );
            ensure!(
                (!line.handler_reachable
                    || (matches!(profile, Profile::V3 | Profile::V4 | Profile::V5)
                        && item.tries_size != 0))
                    && line.exception_region.as_ref().is_none_or(|region| {
                        matches!(profile, Profile::V3 | Profile::V4 | Profile::V5)
                            && region.valid_saved_region(
                                item,
                                manifest.metadata.input_size,
                                line.unit_offset,
                            )
                    }),
                "invalid Dalvik exception region evidence"
            );
            lines.push(line);
        }
    }
    let next = offset.saturating_add(lines.len());
    let next_offset = (next < manifest.metadata.line_count).then_some(next);
    Ok(DexPseudocodePage {
        artifact: DexPseudocodeArtifact {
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
    class_index: usize,
    method_index: u32,
    artifact_id: &str,
    profile: Profile,
) -> Result<(File, Manifest, u64)> {
    validate_binary_id(artifact_id)?;
    let selector = (class_index, method_index);
    let loose = checked_file(
        &artifact_path(directory, class_index, method_index, artifact_id, profile),
        OpenOptions::new().read(true),
    );
    let (input, payload_start, payload_bytes, encoded) = match loose {
        Err(error) if is_not_found(&error) => {
            let method = MethodPaths::new(directory, selector, profile);
            let packed = match batch::open(root, &method.pack, selector, Some(artifact_id)) {
                Ok(packed) => Some(packed),
                Err(error) if is_not_found(&error) => {
                    let packs = batch::shared_packs(root, directory, profile)?;
                    batch::open_shared(root, &packs, selector, Some(artifact_id))?
                }
                Err(error) => return Err(error),
            };
            let (input, _, start, bytes, encoded) = packed.ok_or_else(|| {
                io::Error::new(
                    ErrorKind::NotFound,
                    "Dalvik pseudocode artifact has no loose file, legacy alias, or shared pack",
                )
            })?;
            (input, start, bytes, encoded)
        }
        result => {
            let mut input = result?;
            let path = artifact_path(directory, class_index, method_index, artifact_id, profile);
            trust::admit_local_cached_file(root, &path, &input)?;
            let (payload_bytes, encoded) =
                semantic_pack::read_manifest(&mut input, MAX_MANIFEST_BYTES)?;
            (input, 0, payload_bytes, encoded)
        }
    };
    let manifest = validate_manifest(
        &encoded,
        payload_bytes,
        binary_id,
        selector,
        artifact_id,
        profile,
    )?;
    Ok((input, manifest, payload_start))
}

fn validate_manifest(
    encoded: &[u8],
    payload_bytes: u64,
    binary_id: &str,
    (class_index, method_index): (usize, u32),
    artifact_id: &str,
    profile: Profile,
) -> Result<Manifest> {
    ensure!(
        digest(encoded) == artifact_id,
        "Dalvik pseudocode manifest digest mismatch"
    );
    let manifest: Manifest = serde_json::from_slice(encoded)?;
    let metadata = &manifest.metadata;
    ensure!(
        metadata.schema_version == profile.schema_version()
            && metadata.semantic_format == SEMANTIC_FORMAT
            && metadata.coverage == profile.coverage()
            && metadata.binary_id == binary_id
            && metadata.class_index == class_index
            && metadata.method_index == method_index
            && metadata
                .method
                .as_ref()
                .is_none_or(|method| method.method.index == method_index)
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
            && metadata.line_count <= metadata.decoded_code_units,
        "invalid Dalvik pseudocode artifact metadata"
    );
    if let Some(item) = &metadata.code_item {
        ensure!(
            metadata
                .method
                .as_ref()
                .and_then(|method| method.code_item_offset)
                == Some(item.offset)
                && item.offset.checked_add(16) == Some(item.instruction_bytes_offset)
                && item
                    .instruction_code_units
                    .checked_mul(2)
                    .and_then(|size| item.instruction_bytes_offset.checked_add(size))
                    .is_some_and(|end| end as u64 <= metadata.input_size)
                && metadata.decoded_code_units <= item.instruction_code_units,
            "invalid Dalvik pseudocode source interval"
        );
    } else {
        ensure!(
            metadata.decoded_code_units == 0,
            "Dalvik pseudocode has decoded units without a source interval"
        );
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
            "invalid Dalvik pseudocode chunk bounds"
        );
        expected_row += chunk.row_count;
        expected_offset += chunk.length;
    }
    ensure!(
        expected_row == metadata.line_count && expected_offset == payload_bytes,
        "invalid Dalvik pseudocode payload size"
    );
    Ok(manifest)
}

fn artifact_path(
    directory: &Path,
    class_index: usize,
    method_index: u32,
    artifact_id: &str,
    profile: Profile,
) -> PathBuf {
    let version = profile.schema_version();
    directory.join(format!(
        "dex-pseudocode-v{version}-{class_index}-{method_index}-{artifact_id}.bin"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dex_store::tests::fixture, store::snapshot_input};

    #[test]
    fn concurrent_loads_share_only_verified_input_bytes() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-pseudocode"))?;
        let path = staging.directory().join("sample.dex");
        let bytes = fixture(148);
        let binary_id = digest(&bytes);
        let size = bytes.len() as u64;
        fs::write(&path, &bytes)?;
        let cache = DexInputCache::default();
        let load = || cache.load(File::open(&path)?, size, &binary_id);
        let original = std::thread::scope(|scope| -> Result<_> {
            let first = scope.spawn(load);
            let second = scope.spawn(load);
            let loaded = first.join().unwrap()?;
            assert!(Arc::ptr_eq(&loaded, &second.join().unwrap()?));
            Ok(loaded)
        })?;
        assert_eq!(original.bytes, bytes);

        let different = fixture(149);
        let different_id = digest(&different);
        assert!(cache.load(File::open(&path)?, size, &different_id).is_err());
        assert!(Arc::ptr_eq(&original, &load()?));
        fs::write(&path, &different)?;
        let loaded = cache.load(File::open(&path)?, different.len() as u64, &different_id)?;
        assert_eq!(loaded.bytes, different);
        assert!(load().is_err());
        assert_eq!(original.bytes, bytes);
        Ok(())
    }

    #[test]
    fn targeted_and_sweep_decoders_agree_on_array_errors() -> Result<()> {
        // The payload begins at 0xfc. The released profiles diagnose bad
        // widths there, while v5 diagnoses them at the fill-array-data use.
        for (payload, current_error, old_error) in [
            (
                &[0x0300u16, 3, 1, 0, 0x0201, 3][..],
                "fill-array-data targets an invalid Dalvik array element width at file offset 0xf4",
                "invalid Dalvik array element width at file offset 0xfc",
            ),
            (
                &[0x0300][..],
                "truncated Dalvik payload header at file offset 0xfc",
                "truncated Dalvik payload header at file offset 0xfc",
            ),
            (
                &[0x0300, 8, 1, 0][..],
                "truncated Dalvik payload body at file offset 0xfc",
                "truncated Dalvik payload body at file offset 0xfc",
            ),
        ] {
            let mut bytes = fixture(4 + payload.len());
            bytes[228] = 1;
            let units = [0x26u16, 4, 0, 0x0e]
                .into_iter()
                .chain(payload.iter().copied());
            for (chunk, unit) in bytes[244..].chunks_exact_mut(2).zip(units) {
                chunk.copy_from_slice(&unit.to_le_bytes());
            }
            let inventory = method_inventory(&bytes).unwrap();
            for profile in [
                Profile::V1,
                Profile::V2,
                Profile::V3,
                Profile::V4,
                Profile::V5,
            ] {
                let expected = if profile == Profile::V5 {
                    current_error
                } else {
                    old_error
                };
                for locator in [None, Some(&inventory[0])] {
                    let mut metadata = new_metadata(&digest(&bytes), (0, 0), profile);
                    let lines = render(&bytes, &mut metadata, locator, profile)?;
                    assert_eq!(metadata.status, "failed");
                    assert_eq!(metadata.diagnostics[0], expected);
                    let error_at_use = profile == Profile::V5 && payload.get(1) == Some(&3);
                    assert_eq!(
                        metadata.decoded_code_units,
                        if error_at_use { 0 } else { 4 }
                    );
                    assert_eq!(lines.len(), if error_at_use { 0 } else { 2 });
                }
            }
        }
        Ok(())
    }

    // Legal array payloads must retain v4's rendering and budgets. Build
    // the v4 pin independently so a v5 cache hit cannot mask a regression.
    fn check_v4_array_pin(
        root: &Path,
        source: &Path,
        current: &DexPseudocodeArtifact,
    ) -> Result<()> {
        let id = &current.metadata.binary_id;
        let v4 = build_sweep_batch_with_snapshot(
            &DexInputCache::default(),
            root,
            id,
            &[(0, 0)],
            source,
            Profile::V4,
            None,
        )?
        .pop()
        .context("missing v4 sweep artifact")??;
        assert_eq!(v4.metadata.schema_version, 4);
        assert_ne!(v4.artifact_id, current.artifact_id);
        assert_eq!(v4.metadata.status, current.metadata.status);
        assert_eq!(v4.metadata.diagnostics, current.metadata.diagnostics);
        let v4 = page(root, id, 0, 0, &v4.artifact_id, 0, 64)?;
        let v5 = page(root, id, 0, 0, &current.artifact_id, 0, 64)?;
        assert_eq!(v4.artifact.metadata.schema_version, 4);
        assert_eq!(v4.next_offset, None);
        assert_eq!(v5.next_offset, None);
        assert_eq!(
            serde_json::to_value(v4.lines)?,
            serde_json::to_value(v5.lines)?
        );
        Ok(())
    }

    #[test]
    fn v5_rebuilds_array_pseudocode_and_old_v3_pin_stays_readable() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-pseudocode"))?;
        let root = staging.directory();
        let path = root.join("sample.dex");
        let mut units = vec![0x0026_u16, 4, 0, 0x000e, 0x0300, 1, 1536, 0];
        units.extend(std::iter::repeat_n(0xaaaa, 768));
        let mut bytes = fixture(units.len());
        bytes[228..230].copy_from_slice(&1_u16.to_le_bytes());
        for (at, unit) in units.iter().enumerate() {
            bytes[244 + at * 2..246 + at * 2].copy_from_slice(&unit.to_le_bytes());
        }
        fs::write(&path, bytes)?;
        let snapshot = snapshot_input(&path, root, default_max_input_bytes())?;
        let binary_id = &snapshot.binary_id;
        let mut old = build_sweep_batch_with_snapshot(
            &DexInputCache::default(),
            root,
            binary_id,
            &[(0, 0)],
            &snapshot.path,
            Profile::V3,
            None,
        )?;
        let old = old.pop().context("missing V3 sweep artifact")??;
        assert_eq!(old.metadata.schema_version, 3);
        assert_eq!(old.metadata.status, "partial");

        let current = build_with_snapshot(root, binary_id, 0, 0, &snapshot.path)?;
        check_v4_array_pin(root, &snapshot.path, &current)?;
        assert_eq!(current.metadata.schema_version, 5);
        assert_eq!(current.metadata.status, "complete");
        assert_ne!(old.artifact_id, current.artifact_id);
        fs::remove_file(&snapshot.path)?;

        let old_page = page(root, binary_id, 0, 0, &old.artifact_id, 0, 64)?;
        let current_page = page(root, binary_id, 0, 0, &current.artifact_id, 0, 64)?;
        assert_eq!(old_page.artifact.metadata.schema_version, 3);
        assert_eq!(old_page.lines[0].text, "opaque fill-array-data;");
        assert_eq!(current_page.artifact.metadata.schema_version, 5);
        assert_eq!(current_page.lines.len(), 3);
        assert_eq!(current_page.next_offset, None);
        assert!(
            current_page.lines[0]
                .text
                .starts_with("fill_array_data(v0, L4, element_width=1, raw_bits=[0xaa, 0xaa")
        );
        assert_eq!(current_page.lines[0].text.matches("0xaa").count(), 1536);
        assert_eq!(current_page.lines[2].bytes_hex.len(), (1536 + 8) * 2);
        assert!(serde_json::to_vec(&current_page.lines[0])?.len() <= 16 * 1024);
        assert!(serde_json::to_vec(&current_page.lines)?.len() <= MAX_PAGE_BYTES);
        assert!(
            build_with_snapshot(root, binary_id, 0, 0, &root.join("missing"))?.artifact_id
                == current.artifact_id
        );
        Ok(())
    }

    #[test]
    fn v5_wide_array_at_inline_budget_stays_within_row_and_page_caps() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-pseudocode"))?;
        let root = staging.directory();
        let path = root.join("sample.dex");
        let mut units = vec![0x0026_u16, 4, 0, 0x000e, 0x0300, 8, 256, 0];
        units.extend(std::iter::repeat_n(0xaaaa, 1024));
        let mut bytes = fixture(units.len());
        bytes[228..230].copy_from_slice(&1_u16.to_le_bytes());
        for (at, unit) in units.iter().enumerate() {
            bytes[244 + at * 2..246 + at * 2].copy_from_slice(&unit.to_le_bytes());
        }
        fs::write(&path, bytes)?;
        let snapshot = snapshot_input(&path, root, default_max_input_bytes())?;
        let artifact = build_with_snapshot(root, &snapshot.binary_id, 0, 0, &snapshot.path)?;
        check_v4_array_pin(root, &snapshot.path, &artifact)?;
        assert_eq!(artifact.metadata.schema_version, 5);
        assert_eq!(artifact.metadata.status, "complete");
        let page = page(
            root,
            &snapshot.binary_id,
            0,
            0,
            &artifact.artifact_id,
            0,
            64,
        )?;
        assert_eq!(page.lines.len(), 3);
        assert_eq!(page.next_offset, None);
        assert_eq!(
            page.lines[0].text.matches("0xaaaaaaaaaaaaaaaa").count(),
            256
        );
        assert_eq!(page.lines[2].bytes_hex.len(), (2048 + 8) * 2);
        assert!(serde_json::to_vec(&page.lines[0])?.len() <= 16 * 1024);
        assert!(serde_json::to_vec(&page.lines)?.len() <= MAX_PAGE_BYTES);
        Ok(())
    }

    #[test]
    fn v5_array_above_inline_budget_stays_partial_and_paged() -> Result<()> {
        for (width, count, budget) in [(1_u16, 1537_u16, 1536_usize), (8, 257, 2048)] {
            let staging =
                Materialization::new(&crate::store::trust::tests::scratch("dex-pseudocode"))?;
            let root = staging.directory();
            let path = root.join("sample.dex");
            let data_bytes = usize::from(width) * usize::from(count);
            let mut units = vec![0x0026_u16, 4, 0, 0x000e, 0x0300, width, count, 0];
            units.extend(std::iter::repeat_n(0xaaaa, data_bytes.div_ceil(2)));
            if data_bytes % 2 != 0 {
                *units.last_mut().unwrap() = 0x00aa;
            }
            let mut bytes = fixture(units.len());
            bytes[228..230].copy_from_slice(&1_u16.to_le_bytes());
            for (at, unit) in units.iter().enumerate() {
                bytes[244 + at * 2..246 + at * 2].copy_from_slice(&unit.to_le_bytes());
            }
            fs::write(&path, bytes)?;
            let snapshot = snapshot_input(&path, root, default_max_input_bytes())?;
            let artifact = build_with_snapshot(root, &snapshot.binary_id, 0, 0, &snapshot.path)?;
            check_v4_array_pin(root, &snapshot.path, &artifact)?;
            assert_eq!(artifact.metadata.schema_version, 5);
            assert_eq!(artifact.metadata.status, "partial");
            assert!(artifact.metadata.diagnostics.iter().any(|note| {
                note.contains("array payload exceeds the bounded pseudocode representation")
            }));
            let page = page(
                root,
                &snapshot.binary_id,
                0,
                0,
                &artifact.artifact_id,
                0,
                64,
            )?;
            assert_eq!(page.lines.len(), 3);
            assert_eq!(page.lines[0].text, "opaque fill-array-data;");
            assert_eq!(page.lines[2].bytes_hex.len(), (budget + 8) * 2);
            assert!(serde_json::to_vec(&page.lines)?.len() <= MAX_PAGE_BYTES);
        }
        Ok(())
    }

    #[test]
    fn sweep_batch_matches_independently_built_targeted_pins() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-pseudocode"))?;
        let root = staging.directory();
        let path = root.join("sample.dex");
        let mut bytes = fixture(148);
        bytes[244 + 2 * 70] = 0x3e;
        fs::write(&path, bytes)?;
        let sweep_root = root.join("sweep");
        let targeted_root = root.join("targeted");
        let sweep = snapshot_input(&path, &sweep_root, default_max_input_bytes())?;
        let targeted = snapshot_input(&path, &targeted_root, default_max_input_bytes())?;
        let cache = DexInputCache::default();
        assert_eq!(
            sweep_inventory_with_snapshot(&cache, &sweep_root, &sweep.binary_id, &sweep.path)?,
            [(0, 0), (0, 1)]
        );
        let batch = build_sweep_batch_with_snapshot(
            &cache,
            &sweep_root,
            &sweep.binary_id,
            &[(0, 1), (0, 2), (0, 0)],
            &sweep.path,
            Profile::CURRENT,
            None,
        )?;
        let object = object_directory(&sweep_root, &sweep.binary_id, false)?;
        let mut pins = Vec::new();
        for (result, method_index) in batch.into_iter().zip([1, 2, 0]) {
            if method_index == 2 {
                assert!(result.is_err());
                continue;
            }
            let artifact = build_with_snapshot(
                &targeted_root,
                &targeted.binary_id,
                0,
                method_index,
                &targeted.path,
            )?;
            let packed = result?;
            assert_eq!(packed.artifact_id, artifact.artifact_id);
            let paths = MethodPaths::new(&object, (0, method_index), Profile::CURRENT);
            assert_eq!(paths.pack.is_file(), cfg!(windows));
            assert!(!paths.lookup.exists());
            let mut offset = 0;
            loop {
                let packed = page(
                    &sweep_root,
                    &sweep.binary_id,
                    0,
                    method_index,
                    &artifact.artifact_id,
                    offset,
                    64,
                )?;
                let loose = page(
                    &targeted_root,
                    &targeted.binary_id,
                    0,
                    method_index,
                    &artifact.artifact_id,
                    offset,
                    64,
                )?;
                assert_eq!(serde_json::to_vec(&packed)?, serde_json::to_vec(&loose)?);
                let Some(next) = packed.next_offset else {
                    break;
                };
                offset = next;
            }
            pins.push((method_index, artifact.artifact_id));
        }

        #[cfg(windows)]
        fs::remove_file(MethodPaths::new(&object, (0, 0), Profile::CURRENT).pack)?;
        #[cfg(not(windows))]
        {
            let shared = batch::shared_packs(&sweep_root, &object, Profile::CURRENT)?;
            assert_eq!(shared.len(), 1);
            fs::remove_file(&shared[0].path)?;
        }
        let recovered = build_sweep_batch_with_snapshot(
            &DexInputCache::default(),
            &sweep_root,
            &sweep.binary_id,
            &[(0, 1), (0, 0)],
            &sweep.path,
            Profile::CURRENT,
            None,
        )?;
        for (result, (method_index, expected)) in recovered.into_iter().zip(pins) {
            assert_eq!(result?.artifact_id, expected);
            assert_eq!(
                build_with_snapshot(
                    &sweep_root,
                    &sweep.binary_id,
                    0,
                    method_index,
                    &object.join("no-input")
                )?
                .artifact_id,
                expected,
            );
        }

        fs::write(&path, b"not a DEX")?;
        let invalid = snapshot_input(&path, &sweep_root, default_max_input_bytes())?;
        assert!(
            build_sweep_batch_with_snapshot(
                &cache,
                &sweep_root,
                &invalid.binary_id,
                &[(0, 0)],
                &invalid.path,
                Profile::CURRENT,
                None,
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn sweep_wave_prelocks_release_on_contention_and_remain_held_during_publication() -> Result<()>
    {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-pseudocode"))?;
        let root = staging.directory();
        let path = root.join("sample.dex");
        fs::write(&path, fixture(148))?;
        let snapshot = snapshot_input(&path, root, default_max_input_bytes())?;
        let binary_id = &snapshot.binary_id;
        let object = object_directory(root, binary_id, false)?;
        let profile = Profile::CURRENT;
        let open =
            |method| open_method_lock(&MethodPaths::lock_path(&object, (0, method), profile));
        let busy = open(1)?;
        busy.lock()?;
        assert!(
            try_lock_sweep_methods(root, binary_id, [(0, 0), (0, 1)].into_iter(), profile)?
                .is_none()
        );
        let first = open(0)?;
        first.try_lock()?;
        drop(first);
        drop(busy);

        let selectors = [(0, 1), (0, 0)];
        let locks = try_lock_sweep_methods(root, binary_id, selectors.into_iter(), profile)?
            .context("free method locks could not be acquired")?;
        let (artifacts, publication) = stage_sweep_batch_with_snapshot(
            &DexInputCache::default(),
            root,
            binary_id,
            &selectors,
            &snapshot.path,
            profile,
            Some(locks),
        )?
        .into_parts();
        for (artifact, (_, method)) in artifacts.into_iter().zip(selectors) {
            assert_eq!(artifact?.metadata.method_index, method);
            let contender = open(method)?;
            assert!(matches!(
                contender.try_lock(),
                Err(fs::TryLockError::WouldBlock)
            ));
        }
        sync_sweep_artifact_wave([&publication])?;
        drop(publication);
        for (_, method) in selectors {
            open(method)?.try_lock()?;
        }
        Ok(())
    }

    #[test]
    fn sweep_wave_recovers_linked_packs_before_result_rows_and_resyncs() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-pseudocode"))?;
        let root = staging.directory();
        let path = root.join("sample.dex");
        fs::write(&path, fixture(148))?;
        let snapshot = snapshot_input(&path, root, default_max_input_bytes())?;
        let binary_id = &snapshot.binary_id;
        let profile = Profile::CURRENT;
        let object = object_directory(root, binary_id, false)?;
        let cache = DexInputCache::default();
        let stage = |method| {
            stage_sweep_batch_with_snapshot(
                &cache,
                root,
                binary_id,
                &[(0, method)],
                &snapshot.path,
                profile,
                None,
            )
        };

        crate::store::SYNCED_DIRECTORIES.with(|recorded| *recorded.borrow_mut() = Some(Vec::new()));
        let mut pins = Vec::new();
        for method in 0..2 {
            let (mut artifacts, publication) = stage(method)?.into_parts();
            pins.push(
                artifacts
                    .pop()
                    .context("missing staged artifact")??
                    .artifact_id,
            );
            let aliases = MethodPaths::new(&object, (0, method), profile);
            assert_eq!(aliases.pack.is_file(), cfg!(windows));
            assert_eq!(
                batch::shared_packs(root, &object, profile)?.len(),
                if cfg!(windows) {
                    0
                } else {
                    method as usize + 1
                }
            );
            drop(publication);
        }
        let before_retry = crate::store::SYNCED_DIRECTORIES.with(|recorded| {
            recorded
                .borrow_mut()
                .take()
                .context("missing pre-link sync record")
        })?;
        assert_eq!(
            before_retry.iter().filter(|path| **path == object).count(),
            if cfg!(windows) { 0 } else { 2 }
        );
        let expected = if cfg!(windows) {
            vec![object.clone()]
        } else {
            let shared = batch::shared_directory(&object, profile, false)?
                .context("missing shared-pack directory")?;
            vec![shared, object.clone()]
        };
        crate::store::SYNCED_DIRECTORIES.with(|recorded| *recorded.borrow_mut() = Some(Vec::new()));
        let targeted = build_artifact(root, &object, binary_id, 0, 0, profile, |_| {
            bail!("targeted request did not reuse the existing pack")
        })?;
        assert_eq!(targeted.artifact_id, pins[0]);
        let targeted_syncs = crate::store::SYNCED_DIRECTORIES
            .with(|recorded| recorded.borrow_mut().replace(Vec::new()));
        assert_eq!(targeted_syncs.as_ref(), Some(&expected));

        let mut publications = Vec::new();
        let mut contenders = Vec::new();
        for (method, pin) in (0..2).zip(&pins) {
            let (mut artifacts, publication) = stage(method)?.into_parts();
            let artifact = artifacts.pop().context("missing reused artifact")??;
            assert_eq!(&artifact.artifact_id, pin);
            assert_eq!(
                publication.directory_to_sync.as_deref(),
                Some(object.as_path())
            );
            let contender =
                open_method_lock(&MethodPaths::lock_path(&object, (0, method), profile))?;
            assert!(matches!(
                contender.try_lock(),
                Err(fs::TryLockError::WouldBlock)
            ));
            contenders.push(contender);
            publications.push(publication);
        }
        sync_sweep_artifact_wave(&publications)?;
        let syncs = crate::store::SYNCED_DIRECTORIES.with(|recorded| recorded.borrow_mut().take());
        let syncs = syncs.context("missing pack publication sync record")?;
        assert_eq!(syncs, expected);
        drop(publications);
        // The input can disappear after the pack publication barrier; a
        // restarted reader still resolves both saved method pins.
        fs::remove_file(&snapshot.path)?;
        for (method, (pin, contender)) in (0..2).zip(pins.iter().zip(&contenders)) {
            contender.try_lock().unwrap();
            assert_eq!(
                page(root, binary_id, 0, method, pin, 0, 1)?
                    .artifact
                    .artifact_id,
                *pin
            );
        }
        Ok(())
    }

    #[test]
    fn concurrent_builds_and_pinned_pages_validate_the_selected_bytes() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-pseudocode"))?;
        let root = staging.directory();
        let path = root.join("sample.dex");
        let bytes = fixture(148);
        fs::write(&path, &bytes)?;
        let snapshot = snapshot_input(&path, root, default_max_input_bytes())?;
        let binary_id = &snapshot.binary_id;
        let build = || build_with_snapshot(root, binary_id, 0, 0, &snapshot.path);
        let artifact = std::thread::scope(|scope| -> Result<_> {
            let first = scope.spawn(build);
            let second = scope.spawn(build);
            let artifact = first.join().unwrap()?;
            assert_eq!(artifact.artifact_id, second.join().unwrap()?.artifact_id);
            Ok(artifact)
        })?;
        assert_eq!(artifact.metadata.line_count, 148);
        assert_eq!(artifact.metadata.decoded_code_units, 148);
        assert_eq!(
            artifact
                .metadata
                .code_item
                .unwrap()
                .instruction_bytes_offset,
            244
        );
        let artifact_id = &artifact.artifact_id;
        fs::remove_file(path)?;
        #[cfg(windows)]
        {
            let mut permissions = snapshot.path.metadata()?.permissions();
            permissions.set_readonly(false);
            fs::set_permissions(&snapshot.path, permissions)?;
        }
        fs::remove_file(&snapshot.path)?;
        assert_eq!(build()?.artifact_id, *artifact_id);
        let page_rows = page(root, binary_id, 0, 0, artifact_id, 61, usize::MAX)?;
        assert_eq!(page_rows.next_offset, Some(125));
        assert_eq!(page_rows.limit, MAX_PAGE);
        assert_eq!(page_rows.lines.len(), MAX_PAGE);
        assert!(serde_json::to_vec(&page_rows.lines)?.len() <= MAX_PAGE_BYTES);
        for (ordinal, row) in (61..125).zip(page_rows.lines) {
            assert_eq!(row.unit_offset, ordinal);
            assert_eq!(row.file_offset, 244 + 2 * ordinal);
            assert_eq!(
                row.opcode_unit.to_le_bytes(),
                bytes[row.file_offset..row.file_offset + 2]
            );
        }
        assert!(page(root, binary_id, 1, 0, artifact_id, 0, 1).is_err());
        assert!(page(root, binary_id, 0, 1, artifact_id, 0, 1).is_err());
        assert!(page(root, binary_id, 0, 0, artifact_id, 0, 0).is_err());
        assert!(
            page(root, binary_id, 0, 0, artifact_id, usize::MAX, 1)?
                .lines
                .is_empty()
        );

        let directory = object_directory(root, binary_id, false)?;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(artifact_path(
                &directory,
                0,
                0,
                artifact_id,
                Profile::CURRENT,
            ))?;
        let (manifest_offset, _) = semantic_pack::read_manifest(&mut file, MAX_MANIFEST_BYTES)?;
        file.seek(SeekFrom::Start(0))?;
        file.write_all(b"!")?;
        let err = page(root, binary_id, 0, 0, artifact_id, 0, 1).unwrap_err();
        assert!(err.to_string().contains("chunk digest mismatch"));
        assert_eq!(
            page(root, binary_id, 0, 0, artifact_id, 64, 1)?.lines.len(),
            1
        );
        file.seek(SeekFrom::Start(manifest_offset))?;
        file.write_all(b"!")?;
        let err = page(root, binary_id, 0, 0, artifact_id, 64, 1).unwrap_err();
        assert!(err.to_string().contains("manifest digest mismatch"));
        Ok(())
    }

    #[test]
    fn distinguishes_absent_methods_partial_prefixes_and_wrong_snapshots() -> Result<()> {
        let staging = Materialization::new(&crate::store::trust::tests::scratch("dex-pseudocode"))?;
        let root = staging.directory();
        let path = root.join("sample.dex");
        let mut bytes = fixture(148);
        bytes[244 + 2 * 70] = 0x3e;
        fs::write(&path, &bytes)?;
        let snapshot = snapshot_input(&path, root, default_max_input_bytes())?;
        let binary_id = &snapshot.binary_id;
        let directory = object_directory(root, binary_id, false)?;
        let wrong = directory.join("wrong.bin");
        fs::write(&wrong, b"wrong snapshot")?;
        assert!(build_with_snapshot(root, binary_id, 0, 0, &wrong).is_err());
        let artifact = build_with_snapshot(root, binary_id, 0, 0, &snapshot.path)?;
        assert_eq!(artifact.metadata.line_count, 70);
        assert_eq!(artifact.metadata.decoded_code_units, 70);
        assert_eq!(artifact.metadata.status, "partial");
        assert!(!artifact.metadata.diagnostics.is_empty());
        let artifact = build_with_snapshot(root, binary_id, 0, 1, &snapshot.path)?;
        assert_eq!(artifact.metadata.status, "absent");
        assert!(artifact.metadata.method.is_some());
        assert!(artifact.metadata.code_item.is_none());
        assert!(
            page(root, binary_id, 0, 1, &artifact.artifact_id, 0, 1)?
                .lines
                .is_empty()
        );
        // A malformed instruction still leaves the already decoded rows usable.
        bytes[244 + 2 * 70] = 0x28;
        fs::write(&path, bytes)?;
        let snapshot = snapshot_input(&path, root, default_max_input_bytes())?;
        let artifact = build_with_snapshot(root, &snapshot.binary_id, 0, 0, &snapshot.path)?;
        assert_eq!(artifact.metadata.status, "failed");
        assert_eq!(artifact.metadata.line_count, 70);
        Ok(())
    }
}
