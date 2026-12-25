//! The class model and each function's virtual calls, kept in the store
//! (batch 11, track `readtime`).
//!
//! Both are caches: functions of the image, its function index, its
//! reference index (when stored), the function's stored decompilation and
//! graph, and the parameter types applied to the function. A file is named
//! by a digest of those inputs and of this module's format versions, so a
//! changed input names another file and nothing stale is ever read; a
//! missing or damaged file is rebuilt and written again. Nothing here is a
//! new fact: what the files hold is exactly what the model and the
//! resolution compute in memory (observed and inferred as marked there).
//!
//! Layout, per binary: `objects/<aa>/<binary id>/classes/v1/`
//!
//! - `model-<key>.json`: the class model ([`ClassModel`]);
//! - `calls/<key>.json`: one function's virtual calls as the one-call
//!   answers show them ([`CallsRecord`]);
//! - `tmp/`: staging files.
//!
//! Every file is one JSON object, a newline, the SHA-256 of the object in
//! hexadecimal and a newline. It is written to `tmp/`, synced, and renamed
//! over its final name, so a reader sees a whole file or none. Concurrent
//! writers of one key write the same content.

use std::{
    fs::{self, File},
    io::{ErrorKind, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{SystemTime, UNIX_EPOCH},
};

#[cfg(not(windows))]
use std::fs::OpenOptions;

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::{
    Abi, Base, Class, ClassModel, MAX_BASES, MAX_CLASSES, MAX_NAME_BYTES, MAX_SLOTS, MAX_VTABLES,
    SlotTarget, Source, Vtable,
};
use crate::{
    elf_relr::{self, StoredInput},
    store,
};

/// Version of the model's content: bump when [`super::build`] or anything
/// it reads changes what it computes.
pub const MODEL_VERSION: u32 = 3;
/// Version of a function's virtual-call record: bump when
/// [`super::virtual_calls`] or the rows `present` renders change.
pub const CALLS_VERSION: u32 = 3;
const MODEL_FORMAT: &str = "zword-classes-model";
const CALLS_FORMAT: &str = "zword-classes-calls";
/// A model file larger than this is not written (the model is rebuilt).
pub const MAX_MODEL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_CALLS_BYTES: u64 = 16 * 1024 * 1024;
const MAX_REASONS: usize = 16;
const MAX_LIST: usize = 1 << 20;
const STALE_STAGING_SECONDS: u64 = 3600;

const KINDS: [&str; 6] = [
    "class",
    "si_class",
    "vmi_class",
    "single",
    "multiple",
    "virtual",
];
const ENDS: [&str; 4] = ["non_code_word", "next_table", "slot_bound", "unreadable"];

fn hex_digest(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    format!("{:x}", hasher.finalize())
}

fn directory(root: &Path, binary_id: &str, create: bool) -> Result<Option<PathBuf>> {
    cache_directory(
        root,
        binary_id,
        ["classes", "v1"],
        &["calls", "tmp"],
        create,
    )
}

/// A binary's directory `objects/<aa>/<binary id>/<leaf>` for cache files
/// of one kind, with the directories `children` in it: opened, or with
/// `create` made for a binary of this store. `Ok(None)` where it is not
/// there and is not to be made.
pub(crate) fn cache_directory(
    root: &Path,
    binary_id: &str,
    leaf: [&str; 2],
    children: &[&str],
    create: bool,
) -> Result<Option<PathBuf>> {
    store::validate_binary_id(binary_id)?;
    let id = binary_id.to_ascii_lowercase();
    let names = ["objects", &id[..2], id.as_str(), leaf[0], leaf[1]];
    if !create {
        let mut path = root.to_owned();
        for name in names {
            path.push(name);
        }
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).context("opening a stored cache directory"),
            Ok(_) => {}
        }
        return Ok(Some(store::store_directory(root, &names, false)?));
    }
    // Only a binary of this store gets a cache directory.
    let object = store::object_directory(root, &id, false)?;
    ensure!(object.is_dir(), "binary {id} is not in this store");
    let directory = store::store_directory(root, &names, true)?;
    for child in children {
        let path = directory.join(child);
        match fs::create_dir(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error).context("creating a cache directory"),
        }
        #[cfg(windows)]
        store::ensure_store_directory(root, &path)?;
    }
    Ok(Some(directory))
}

/// Read a framed file; `Ok(None)` when it does not exist or is damaged
/// (a cache file that fails its digest is rebuilt).
pub(crate) fn read_framed(root: &Path, path: &Path, max_bytes: u64) -> Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("opening {}", path.display())),
    };
    #[cfg(windows)]
    if let Err(error) = store::trust::admit_local_cached_file(root, path, &file) {
        if error
            .downcast_ref::<store::trust::UnsafeLocalCache>()
            .is_some()
        {
            return Ok(None);
        }
        return Err(error);
    }
    #[cfg(not(windows))]
    let _ = root;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > max_bytes + 66 || metadata.len() < 66 {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(max_bytes + 67).read_to_end(&mut bytes)?;
    if bytes.len() < 66 {
        return Ok(None);
    }
    let split = bytes.len() - 66;
    let (body, trailer) = bytes.split_at(split);
    if trailer[0] != b'\n'
        || trailer[65] != b'\n'
        || format!("{:x}", Sha256::digest(body)).as_bytes() != &trailer[1..65]
    {
        return Ok(None);
    }
    bytes.truncate(split);
    Ok(Some(bytes))
}

fn staging_path(directory: &Path) -> PathBuf {
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |duration| duration.as_nanos());
    directory.join("tmp").join(format!(
        "{}-{nanos}-{}.tmp",
        std::process::id(),
        SEQUENCE.fetch_add(1, Ordering::Relaxed)
    ))
}

/// Remove staging files a crashed writer left (older than an hour).
pub(crate) fn sweep_staging(directory: &Path) {
    let Ok(entries) = fs::read_dir(directory.join("tmp")) else {
        return;
    };
    let now = SystemTime::now();
    for entry in entries.flatten().take(256) {
        let old = entry
            .metadata()
            .and_then(|metadata| metadata.modified())
            .ok()
            .and_then(|modified| now.duration_since(modified).ok())
            .is_some_and(|age| age.as_secs() > STALE_STAGING_SECONDS);
        if old {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Stage `body` with its digest and rename it over `target`.
pub(crate) fn publish(directory: &Path, target: &Path, body: &[u8]) -> Result<()> {
    let staged = staging_path(directory);
    let write = || -> Result<()> {
        #[cfg(windows)]
        let mut file =
            crate::windows_path_trust::windows_profile::create_private_generated_file(&staged)?;
        #[cfg(not(windows))]
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged)?;
        file.write_all(body)?;
        file.write_all(b"\n")?;
        file.write_all(format!("{:x}", Sha256::digest(body)).as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    };
    if let Err(error) = write() {
        let _ = fs::remove_file(&staged);
        return Err(error).context("staging a cache file");
    }
    if let Err(error) = fs::rename(&staged, target) {
        let _ = fs::remove_file(&staged);
        // Another writer of the same key may hold the name open (Windows);
        // its content is the same.
        if target.is_file() {
            return Ok(());
        }
        return Err(error).with_context(|| format!("publishing {}", target.display()));
    }
    if let Some(parent) = target.parent() {
        store::sync_directory(parent)?;
    }
    Ok(())
}

/// The state of a file the store does not hold, as [`refs_state`] and
/// [`index_state`] spell it.
pub const ABSENT: &str = "absent";

/// The state of the binary's stored reference index as a cache key: the
/// model reads it when it is stored. `absent`, or its length and time.
pub fn refs_state(root: &Path, binary_id: &str) -> String {
    file_state(root, binary_id, crate::quick_refs::FILE_NAME)
}

/// The state of the binary's stored function index file, as a cache key
/// (a record is looked up without loading the index).
pub fn index_state(root: &Path, binary_id: &str) -> String {
    file_state(root, binary_id, crate::function_index::FILE_NAME)
}

fn file_state(root: &Path, binary_id: &str, name: &str) -> String {
    let Ok(directory) = store::object_directory(root, binary_id, false) else {
        return ABSENT.to_owned();
    };
    match fs::metadata(directory.join(name)) {
        Ok(metadata) if metadata.is_file() => {
            let modified = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |duration| duration.as_nanos());
            format!("present:{}:{modified}", metadata.len())
        }
        _ => ABSENT.to_owned(),
    }
}

/// `relocations` is the marker of [`crate::elf_relr::StoredInput`]: empty for
/// an image without a packed relative relocation table, whose keys stay as
/// they were.
fn model_key(binary_id: &str, index_id: &str, with_refs: bool, relocations: &str) -> String {
    let version = MODEL_VERSION.to_string();
    let binary_id = binary_id.to_ascii_lowercase();
    let mut parts = vec![
        MODEL_FORMAT,
        version.as_str(),
        binary_id.as_str(),
        index_id,
        if with_refs {
            crate::quick_refs::QUICK_REFS_PROFILE
        } else {
            "no-references"
        },
    ];
    parts.extend((!relocations.is_empty()).then_some(relocations));
    hex_digest(&parts)
}

fn source_code(source: Source) -> u8 {
    match source {
        Source::MsvcRtti => 0,
        Source::ItaniumRtti => 1,
        Source::Symbol => 2,
        Source::VtableStore => 3,
    }
}

fn source_of(code: u8) -> Result<Source> {
    Ok(match code {
        0 => Source::MsvcRtti,
        1 => Source::ItaniumRtti,
        2 => Source::Symbol,
        3 => Source::VtableStore,
        _ => bail!("unknown source {code}"),
    })
}

fn known(list: &[&'static str], text: &str) -> Result<&'static str> {
    list.iter()
        .copied()
        .find(|known| *known == text)
        .with_context(|| format!("unknown name {text:?}"))
}

#[derive(Serialize, Deserialize)]
struct StoredBase {
    name: String,
    class: Option<usize>,
    offset: i64,
    virtual_base: bool,
    public: bool,
    direct: bool,
    evidence: u64,
}

#[derive(Serialize, Deserialize)]
struct StoredClass {
    name: String,
    raw_name: Option<String>,
    demangled: bool,
    source: u8,
    type_info: Option<u64>,
    kind: Option<String>,
    hierarchy: Option<u64>,
    bases: Vec<StoredBase>,
    bases_partial: bool,
    derived: Vec<usize>,
    constructors: Vec<(u64, u8)>,
    destructors: Vec<(u64, u8)>,
    methods: Vec<(u64, String)>,
}

#[derive(Serialize, Deserialize)]
struct StoredVtable {
    address: u64,
    class: Option<usize>,
    offset: i64,
    header: Option<u64>,
    /// Code addresses; 0 where `imports` or `nulls` say what the slot is.
    slots: Vec<u64>,
    imports: Vec<(usize, String)>,
    nulls: Vec<usize>,
    end: String,
    source: u8,
    stores: Vec<u64>,
}

#[derive(Serialize, Deserialize)]
struct StoredModel {
    format: String,
    version: u32,
    binary_id: String,
    index_id: String,
    with_refs: bool,
    image_format: String,
    architecture: String,
    abi: String,
    classes: Vec<StoredClass>,
    vtables: Vec<StoredVtable>,
    partial_reasons: Vec<String>,
    stores_read: bool,
    base_only: usize,
    unsupported: Option<String>,
    /// The version of `elf_relr` the model was built with. Absent from a
    /// model stored before the packed relocations were read, and from one of
    /// an image they cannot be in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    elf_relr: Option<u32>,
}

fn abi_name(abi: Abi) -> &'static str {
    match abi {
        Abi::Msvc => "msvc",
        Abi::Itanium => "itanium",
        Abi::None => "none",
    }
}

fn to_stored(binary_id: &str, index_id: &str, with_refs: bool, model: &ClassModel) -> StoredModel {
    StoredModel {
        format: MODEL_FORMAT.to_owned(),
        version: MODEL_VERSION,
        binary_id: binary_id.to_ascii_lowercase(),
        index_id: index_id.to_owned(),
        with_refs,
        image_format: model.format.clone(),
        architecture: model.architecture.clone(),
        abi: abi_name(model.abi).to_owned(),
        classes: model
            .classes
            .iter()
            .map(|class| StoredClass {
                name: class.name.clone(),
                raw_name: class.raw_name.clone(),
                demangled: class.demangled,
                source: source_code(class.source),
                type_info: class.type_info,
                kind: class.kind.map(str::to_owned),
                hierarchy: class.hierarchy,
                bases: class
                    .bases
                    .iter()
                    .map(|base| StoredBase {
                        name: base.name.clone(),
                        class: base.class,
                        offset: base.offset,
                        virtual_base: base.virtual_base,
                        public: base.public,
                        direct: base.direct,
                        evidence: base.evidence,
                    })
                    .collect(),
                bases_partial: class.bases_partial,
                derived: class.derived.clone(),
                constructors: class
                    .constructors
                    .iter()
                    .map(|&(at, source)| (at, source_code(source)))
                    .collect(),
                destructors: class
                    .destructors
                    .iter()
                    .map(|&(at, source)| (at, source_code(source)))
                    .collect(),
                methods: class.methods.clone(),
            })
            .collect(),
        vtables: model
            .vtables
            .iter()
            .map(|table| {
                let mut imports = Vec::new();
                let mut nulls = Vec::new();
                let slots = table
                    .slots
                    .iter()
                    .enumerate()
                    .map(|(slot, target)| match target {
                        SlotTarget::Code(address) => *address,
                        SlotTarget::Import(name) => {
                            imports.push((slot, name.clone()));
                            0
                        }
                        SlotTarget::Null => {
                            nulls.push(slot);
                            0
                        }
                    })
                    .collect();
                StoredVtable {
                    address: table.address,
                    class: table.class,
                    offset: table.offset,
                    header: table.header,
                    slots,
                    imports,
                    nulls,
                    end: table.end.to_owned(),
                    source: source_code(table.source),
                    stores: table.stores.clone(),
                }
            })
            .collect(),
        partial_reasons: model.partial_reasons.clone(),
        stores_read: model.stores_read,
        base_only: model.base_only,
        unsupported: model.unsupported.clone(),
        elf_relr: elf_relr::reads(&model.format, &model.architecture).then_some(elf_relr::VERSION),
    }
}

fn bounded_text(text: &str) -> Result<()> {
    ensure!(text.len() <= 4 * MAX_NAME_BYTES, "a name is too long");
    Ok(())
}

fn from_stored(stored: StoredModel) -> Result<ClassModel> {
    ensure!(
        stored.classes.len() <= MAX_CLASSES && stored.vtables.len() <= MAX_VTABLES,
        "too many classes or vtables"
    );
    let classes_len = stored.classes.len();
    let tables_len = stored.vtables.len();
    let class_index = |index: Option<usize>| -> Result<Option<usize>> {
        ensure!(
            index.is_none_or(|index| index < classes_len),
            "a class index is out of range"
        );
        Ok(index)
    };
    let mut classes = Vec::with_capacity(classes_len);
    for class in stored.classes {
        bounded_text(&class.name)?;
        if let Some(raw) = &class.raw_name {
            bounded_text(raw)?;
        }
        ensure!(
            class.bases.len() <= MAX_BASES
                && class.derived.len() <= MAX_CLASSES
                && class.constructors.len() <= MAX_LIST
                && class.destructors.len() <= MAX_LIST
                && class.methods.len() <= MAX_LIST,
            "a class list is too long"
        );
        let mut bases = Vec::with_capacity(class.bases.len());
        for base in class.bases {
            bounded_text(&base.name)?;
            bases.push(Base {
                name: base.name,
                class: class_index(base.class)?,
                offset: base.offset,
                virtual_base: base.virtual_base,
                public: base.public,
                direct: base.direct,
                evidence: base.evidence,
            });
        }
        for &derived in &class.derived {
            class_index(Some(derived))?;
        }
        let structors = |list: Vec<(u64, u8)>| -> Result<Vec<(u64, Source)>> {
            list.into_iter()
                .map(|(at, code)| Ok((at, source_of(code)?)))
                .collect()
        };
        for (_, text) in &class.methods {
            bounded_text(text)?;
        }
        classes.push(Class {
            name: class.name,
            raw_name: class.raw_name,
            demangled: class.demangled,
            source: source_of(class.source)?,
            type_info: class.type_info,
            kind: class
                .kind
                .as_deref()
                .map(|kind| known(&KINDS, kind))
                .transpose()?,
            hierarchy: class.hierarchy,
            bases,
            bases_partial: class.bases_partial,
            vtables: Vec::new(),
            derived: class.derived,
            constructors: structors(class.constructors)?,
            destructors: structors(class.destructors)?,
            methods: class.methods,
        });
    }
    let mut vtables = Vec::with_capacity(tables_len);
    for table in stored.vtables {
        ensure!(
            table.slots.len() <= MAX_SLOTS && table.stores.len() <= MAX_LIST,
            "a vtable list is too long"
        );
        let mut slots: Vec<SlotTarget> = table.slots.iter().map(|&a| SlotTarget::Code(a)).collect();
        for (slot, name) in table.imports {
            bounded_text(&name)?;
            *slots
                .get_mut(slot)
                .context("an import slot is out of range")? = SlotTarget::Import(name);
        }
        for slot in table.nulls {
            *slots.get_mut(slot).context("a null slot is out of range")? = SlotTarget::Null;
        }
        vtables.push(Vtable {
            address: table.address,
            class: class_index(table.class)?,
            offset: table.offset,
            header: table.header,
            slots,
            end: known(&ENDS, &table.end)?,
            source: source_of(table.source)?,
            stores: table.stores,
        });
    }
    ensure!(
        stored.partial_reasons.len() <= MAX_REASONS,
        "too many partial reasons"
    );
    for reason in &stored.partial_reasons {
        bounded_text(reason)?;
    }
    let mut model = ClassModel {
        format: stored.image_format,
        architecture: stored.architecture,
        abi: match stored.abi.as_str() {
            "msvc" => Abi::Msvc,
            "itanium" => Abi::Itanium,
            "none" => Abi::None,
            other => bail!("unknown ABI {other:?}"),
        },
        classes,
        vtables,
        slot_functions: Default::default(),
        by_address: Default::default(),
        by_name: Default::default(),
        partial_reasons: stored.partial_reasons,
        stores_read: stored.stores_read,
        base_only: stored.base_only,
        unsupported: stored.unsupported,
    };
    // The lookups are functions of the classes and tables (the last step
    // of building, which leaves a built model as it is).
    model.finish();
    Ok(model)
}

/// The stored model of `binary_id` for function index `index_id`, built
/// with the reference index or without. `Ok(None)` when none is stored (or
/// the file is damaged or of another format).
pub fn load_model(
    root: &Path,
    binary_id: &str,
    index_id: &str,
    with_refs: bool,
) -> Result<Option<ClassModel>> {
    let Some(directory) = directory(root, binary_id, false)? else {
        return Ok(None);
    };
    for &(relocations, versioned) in StoredInput::of(root, binary_id).lookups() {
        let key = model_key(binary_id, index_id, with_refs, relocations);
        let path = directory.join(format!("model-{key}.json"));
        let Some(bytes) = read_framed(root, &path, MAX_MODEL_BYTES)? else {
            continue;
        };
        let Ok(stored) = serde_json::from_slice::<StoredModel>(&bytes) else {
            continue;
        };
        if stored.format != MODEL_FORMAT
            || stored.version != MODEL_VERSION
            || !stored.binary_id.eq_ignore_ascii_case(binary_id)
            || stored.index_id != index_id
            || stored.with_refs != with_refs
            || (versioned
                && elf_relr::reads(&stored.image_format, &stored.architecture)
                && stored.elf_relr != Some(elf_relr::VERSION))
        {
            continue;
        }
        if let Ok(model) = from_stored(stored) {
            return Ok(Some(model));
        }
    }
    Ok(None)
}

/// Write the model; a model whose file would exceed [`MAX_MODEL_BYTES`]
/// is not written.
pub fn save_model(
    root: &Path,
    binary_id: &str,
    index_id: &str,
    with_refs: bool,
    model: &ClassModel,
) -> Result<()> {
    let body = serde_json::to_vec(&to_stored(binary_id, index_id, with_refs, model))?;
    if body.len() as u64 > MAX_MODEL_BYTES {
        return Ok(());
    }
    let directory = directory(root, binary_id, true)?.context("no class model directory")?;
    sweep_staging(&directory);
    let relocations = StoredInput::of(root, binary_id).marker();
    let key = model_key(binary_id, index_id, with_refs, relocations);
    publish(
        &directory,
        &directory.join(format!("model-{key}.json")),
        &body,
    )
}

/// One virtual call as the one-call answers show it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecordedCall {
    pub site: u64,
    pub slot: usize,
    /// The name the pseudocode shows for the callee.
    pub name: String,
    /// The slot's code target, when it is code.
    pub target: Option<u64>,
    /// The row of `classes.virtual_calls` (and `virtual_callees`).
    pub row: Value,
}

/// The virtual calls of one function.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CallsRecord {
    /// The binary has no classes or vtables: nothing is shown.
    pub empty_model: bool,
    pub calls: Vec<RecordedCall>,
    /// `(site, slot)` of vtable-shaped calls whose class is not known.
    pub unresolved: Vec<(u64, usize)>,
    pub truncated: bool,
    /// `Class::slot_N` names of the slot functions the tables do not name
    /// that the function's pseudocode calls, by address.
    pub slot_names: Vec<(u64, String)>,
}

#[derive(Serialize, Deserialize)]
struct StoredCalls {
    format: String,
    version: u32,
    key: String,
    record: CallsRecord,
    /// The version of `elf_relr` the class model was built with; absent from
    /// a record stored before the packed relocations were read.
    #[serde(default)]
    elf_relr: Option<u32>,
}

/// What a function's virtual-call record is a function of.
pub struct CallsKey<'a> {
    pub binary_id: &'a str,
    /// [`index_state`]: the function index the model was built from.
    pub index_id: &'a str,
    pub refs_state: &'a str,
    pub entry: u64,
    pub decompilation: &'a str,
    pub graph: &'a str,
    /// The parameter types applied to the function, as the resolution
    /// reads them.
    pub applied: &'a str,
    /// The packed relative relocations the class model reads; empty for an
    /// image without them, whose keys stay as they were.
    pub relocations: &'a str,
}

impl CallsKey<'_> {
    pub fn digest(&self) -> String {
        let calls_version = CALLS_VERSION.to_string();
        let model_version = MODEL_VERSION.to_string();
        let binary_id = self.binary_id.to_ascii_lowercase();
        let entry = self.entry.to_string();
        let mut parts = vec![
            CALLS_FORMAT,
            &calls_version,
            &model_version,
            &binary_id,
            self.index_id,
            self.refs_state,
            &entry,
            self.decompilation,
            self.graph,
            self.applied,
        ];
        parts.extend((!self.relocations.is_empty()).then_some(self.relocations));
        hex_digest(&parts)
    }
}

/// The stored record of `key` (its [`CallsKey::digest`]), if any.
/// `versioned` as [`StoredInput::lookups`] gives it for the key.
pub fn load_calls(
    root: &Path,
    binary_id: &str,
    key: &str,
    versioned: bool,
) -> Result<Option<CallsRecord>> {
    let Some(directory) = directory(root, binary_id, false)? else {
        return Ok(None);
    };
    let Some(bytes) = read_framed(
        root,
        &directory.join("calls").join(format!("{key}.json")),
        MAX_CALLS_BYTES,
    )?
    else {
        return Ok(None);
    };
    let Ok(stored) = serde_json::from_slice::<StoredCalls>(&bytes) else {
        return Ok(None);
    };
    if stored.format != CALLS_FORMAT
        || stored.version != CALLS_VERSION
        || stored.key != key
        || (versioned && stored.elf_relr != Some(elf_relr::VERSION))
    {
        return Ok(None);
    }
    let record = stored.record;
    if record.calls.len() > super::virtual_calls::MAX_SITES
        || record.unresolved.len() > super::virtual_calls::MAX_SITES
        || record.slot_names.len() > MAX_LIST
    {
        return Ok(None);
    }
    Ok(Some(record))
}

pub fn save_calls(root: &Path, binary_id: &str, key: &str, record: &CallsRecord) -> Result<()> {
    #[derive(Serialize)]
    struct Borrowed<'a> {
        format: &'a str,
        version: u32,
        key: &'a str,
        record: &'a CallsRecord,
        elf_relr: u32,
    }
    let body = serde_json::to_vec(&Borrowed {
        format: CALLS_FORMAT,
        version: CALLS_VERSION,
        key,
        record,
        elf_relr: elf_relr::VERSION,
    })?;
    if body.len() as u64 > MAX_CALLS_BYTES {
        return Ok(());
    }
    let directory = directory(root, binary_id, true)?.context("no class model directory")?;
    publish(
        &directory,
        &directory.join("calls").join(format!("{key}.json")),
        &body,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn model() -> ClassModel {
        let class = |name: &str, bases: &[&str]| Class {
            name: name.to_owned(),
            raw_name: Some(format!("_ZTS{name}")),
            demangled: true,
            source: Source::ItaniumRtti,
            type_info: Some(0x5000),
            kind: Some("si_class"),
            hierarchy: None,
            bases: bases
                .iter()
                .map(|base| Base {
                    name: (*base).to_owned(),
                    class: None,
                    offset: 0,
                    virtual_base: false,
                    public: true,
                    direct: true,
                    evidence: 0x5008,
                })
                .collect(),
            bases_partial: false,
            vtables: Vec::new(),
            derived: Vec::new(),
            constructors: vec![(0x1100, Source::Symbol), (0x1200, Source::VtableStore)],
            destructors: Vec::new(),
            methods: vec![(0x1010, format!("{name}::speak() const"))],
        };
        let mut model = ClassModel {
            format: "elf".into(),
            architecture: "x86_64".into(),
            abi: Abi::Itanium,
            classes: vec![class("Animal", &[]), class("Dog", &["Animal"])],
            vtables: vec![
                Vtable {
                    address: 0x3000,
                    class: Some(1),
                    offset: 0,
                    header: Some(0x2ff8),
                    slots: vec![
                        SlotTarget::Code(0x1010),
                        SlotTarget::Null,
                        SlotTarget::Import("__cxa_pure_virtual".into()),
                    ],
                    end: "next_table",
                    source: Source::ItaniumRtti,
                    stores: vec![0x1100],
                },
                Vtable {
                    address: 0x2000,
                    class: None,
                    offset: 0,
                    header: None,
                    slots: vec![SlotTarget::Code(0x1020), SlotTarget::Code(0x1030)],
                    end: "non_code_word",
                    source: Source::VtableStore,
                    stores: vec![0x1200],
                },
            ],
            slot_functions: Default::default(),
            by_address: Default::default(),
            by_name: Default::default(),
            partial_reasons: vec!["a bound".into()],
            stores_read: true,
            base_only: 1,
            unsupported: None,
        };
        model.finish();
        model
    }

    fn scratch(name: &str) -> (PathBuf, String) {
        #[cfg(windows)]
        let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
        #[cfg(not(windows))]
        let base = std::env::temp_dir();
        let root = base.join(format!(
            "zword-classes-persist-{name}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&root);
        let id = "ab".repeat(32);
        store::store_directory(&root, &["objects", "ab", &id], true).unwrap();
        (root, id)
    }

    #[cfg(windows)]
    fn grant_world_read(path: &Path) -> Result<()> {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg("*S-1-1-0:(OI)(CI)(R)")
            .output()?;
        ensure!(
            output.status.success(),
            "icacls failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(())
    }

    #[cfg(windows)]
    fn grant_world_file_read(path: &Path) -> Result<()> {
        let output = std::process::Command::new("icacls")
            .arg(path)
            .arg("/grant")
            .arg("*S-1-1-0:(R)")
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
    fn local_class_cache_with_public_nested_directory_is_a_miss() -> Result<()> {
        let (root, id) = scratch("local-public-model-dir");
        ensure!(
            store::trust::origin(&root) == store::trust::Origin::Local,
            "fixture store is not Local"
        );
        save_model(&root, &id, "index", false, &model())?;
        let stored = directory(&root, &id, false)?.unwrap();
        ensure!(load_model(&root, &id, "index", false)?.is_some());
        grant_world_read(&stored)?;
        ensure!(
            load_model(&root, &id, "index", false)?.is_none(),
            "public nested class directory was read as Local"
        );
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn local_class_cache_with_public_leaf_is_a_miss_but_received_is_readable() -> Result<()> {
        let (root, id) = scratch("local-public-model-file");
        ensure!(store::trust::origin(&root) == store::trust::Origin::Local);
        save_model(&root, &id, "index", false, &model())?;
        let stored = directory(&root, &id, false)?.unwrap();
        let path = stored.join(format!("model-{}.json", model_key(&id, "index", false, "")));
        grant_world_file_read(&path)?;
        ensure!(
            load_model(&root, &id, "index", false)?.is_none(),
            "public class model file was read as Local"
        );
        store::trust::register_store(&root, store::trust::Origin::Received)?;
        ensure!(store::trust::origin(&root) == store::trust::Origin::Received);
        ensure!(
            load_model(&root, &id, "index", false)?.is_some(),
            "received store lost its read-only model view"
        );
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn local_virtual_call_cache_with_public_calls_directory_is_a_miss() -> Result<()> {
        let (root, id) = scratch("local-public-calls-dir");
        ensure!(store::trust::origin(&root) == store::trust::Origin::Local);
        save_calls(&root, &id, "record", &CallsRecord::default())?;
        ensure!(load_calls(&root, &id, "record", false)?.is_some());
        let stored = directory(&root, &id, false)?.unwrap();
        grant_world_read(&stored.join("calls"))?;
        ensure!(
            load_calls(&root, &id, "record", false)?.is_none(),
            "public virtual-call directory was read as Local"
        );
        fs::remove_dir_all(root)?;
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn public_nonempty_class_children_refuse_new_model_bytes() -> Result<()> {
        for child in ["tmp", "calls"] {
            let (root, id) = scratch(&format!("public-{child}"));
            let directory = directory(&root, &id, true)?.unwrap();
            let exposed = directory.join(child);
            fs::write(exposed.join("existing"), b"existing")?;
            grant_world_read(&exposed)?;
            let result = if child == "tmp" {
                save_model(&root, &id, "index", false, &model())
            } else {
                save_calls(&root, &id, "record", &CallsRecord::default())
            };
            let error = result.expect_err("public class child was admitted for a write");
            ensure!(
                format!("{error:#}").contains("nonempty confidential directory"),
                "unexpected public-child refusal: {error:#}"
            );
            ensure!(fs::read_dir(&exposed)?.count() == 1, "payload was staged");
            fs::remove_dir_all(root)?;
        }
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn public_empty_class_staging_is_repaired_before_payload() -> Result<()> {
        let (root, id) = scratch("public-empty-tmp");
        let directory = directory(&root, &id, true)?.unwrap();
        let staging = directory.join("tmp");
        grant_world_read(&staging)?;
        save_model(&root, &id, "index", false, &model())?;
        crate::windows_path_trust::windows_profile::verify_confidential_directory(&staging)?;
        let target = directory.join(format!("model-{}.json", model_key(&id, "index", false, "")));
        crate::windows_path_trust::windows_profile::verify_private_file(&File::open(&target)?)?;
        fs::remove_dir_all(root)?;
        Ok(())
    }

    fn canonical(model: &ClassModel) -> String {
        let mut slots: Vec<_> = model.slot_functions.iter().collect();
        slots.sort();
        let mut names: Vec<_> = model.by_name.iter().collect();
        names.sort();
        format!(
            "{}|{:?}|{:?}|{:?}|{slots:?}|{names:?}",
            serde_json::to_string(&to_stored("x", "i", true, model)).unwrap(),
            model.by_address,
            model.classes.iter().map(|c| &c.vtables).collect::<Vec<_>>(),
            model.classes.iter().map(|c| &c.derived).collect::<Vec<_>>(),
        )
    }

    #[test]
    fn a_stored_model_reads_back_as_built() {
        let (root, id) = scratch("roundtrip");
        let model = model();
        assert!(load_model(&root, &id, "index", true).unwrap().is_none());
        save_model(&root, &id, "index", true, &model).unwrap();
        let read = load_model(&root, &id, "index", true).unwrap().unwrap();
        assert_eq!(canonical(&read), canonical(&model));
        // Another input names another file.
        assert!(load_model(&root, &id, "index", false).unwrap().is_none());
        assert!(load_model(&root, &id, "other", true).unwrap().is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn damaged_or_hostile_files_are_not_read() {
        let (root, id) = scratch("damaged");
        save_model(&root, &id, "index", false, &model()).unwrap();
        let directory = directory(&root, &id, false).unwrap().unwrap();
        let path = directory.join(format!("model-{}.json", model_key(&id, "index", false, "")));
        let mut bytes = fs::read(&path).unwrap();
        bytes[10] ^= 1;
        fs::write(&path, &bytes).unwrap();
        assert!(load_model(&root, &id, "index", false).unwrap().is_none());
        // A well-framed file whose content is out of range.
        let mut stored = to_stored(&id, "index", false, &model());
        stored.vtables[0].class = Some(99);
        let body = serde_json::to_vec(&stored).unwrap();
        publish(&directory, &path, &body).unwrap();
        assert!(load_model(&root, &id, "index", false).unwrap().is_none());
        let mut stored = to_stored(&id, "index", false, &model());
        stored.vtables[0].end = "elsewhere".into();
        publish(&directory, &path, &serde_json::to_vec(&stored).unwrap()).unwrap();
        assert!(load_model(&root, &id, "index", false).unwrap().is_none());
        // Truncated files.
        for length in [0, 10, 65, 66, 67] {
            fs::write(&path, &bytes[..length.min(bytes.len())]).unwrap();
            assert!(load_model(&root, &id, "index", false).unwrap().is_none());
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// A model stored before the packed relative relocations were read is
    /// not taken for an image that has them, and is for any other.
    #[test]
    fn a_model_from_before_the_packed_relocations_is_rebuilt_only_with_them() {
        use crate::elf_relr::tests::{CODE, DATA, Elf};

        let (root, id) = scratch("relr");
        let object = store::object_directory(&root, &id, false).unwrap();
        let old = serde_json::to_vec(&to_stored(&id, "index", false, &model())).unwrap();
        for (bytes, has_table) in [
            (Elf::unpacked(&[(DATA, CODE)]).bytes(), false),
            (b"MZ".to_vec(), false),
            (Elf::packed(&[DATA]).bytes(), true),
        ] {
            fs::write(object.join("input.bin"), bytes).unwrap();
            let directory = directory(&root, &id, true).unwrap().unwrap();
            let path = directory.join(format!("model-{}.json", model_key(&id, "index", false, "")));
            publish(&directory, &path, &old).unwrap();
            let load = || load_model(&root, &id, "index", false).unwrap();
            assert_eq!(load().is_none(), has_table);
            save_model(&root, &id, "index", false, &model()).unwrap();
            assert!(load().is_some());
            let files = fs::read_dir(&directory)
                .unwrap()
                .filter(|row| row.as_ref().unwrap().path().is_file())
                .count();
            assert_eq!(files, 1 + usize::from(has_table));
        }
        let _ = fs::remove_dir_all(&root);
    }

    /// Without the input the store cannot say whether the image has a packed
    /// table. A model that names what it was built with is found; one from
    /// before is not, whatever its image was.
    #[test]
    fn a_model_without_its_input_is_found_only_when_it_names_its_reader() {
        use crate::elf_relr::tests::{CODE, DATA, Elf};

        let elf = |architecture: &str| ClassModel {
            format: "elf".into(),
            architecture: architecture.into(),
            ..model()
        };
        let old = |id: &str, model: &ClassModel| {
            let mut stored = to_stored(id, "index", false, model);
            stored.elf_relr = None;
            serde_json::to_vec(&stored).unwrap()
        };
        for (name, bytes) in [
            ("detached-packed", Elf::packed(&[DATA]).bytes()),
            ("detached-plain", Elf::unpacked(&[(DATA, CODE)]).bytes()),
        ] {
            let (root, id) = scratch(name);
            let input = store::object_directory(&root, &id, false)
                .unwrap()
                .join("input.bin");
            let load = || load_model(&root, &id, "index", false).unwrap();
            let place = |bytes: &[u8]| {
                let directory = directory(&root, &id, true).unwrap().unwrap();
                for file in fs::read_dir(&directory).unwrap() {
                    let path = file.unwrap().path();
                    if path.is_file() {
                        fs::remove_file(path).unwrap();
                    }
                }
                let key = model_key(&id, "index", false, "");
                publish(
                    &directory,
                    &directory.join(format!("model-{key}.json")),
                    bytes,
                )
                .unwrap();
            };
            fs::write(&input, bytes).unwrap();
            save_model(&root, &id, "index", false, &elf("x86_64")).unwrap();
            fs::remove_file(&input).unwrap();
            assert!(load().is_some(), "{name}: the model of this build");
            place(&old(&id, &elf("x86_64")));
            assert!(load().is_none(), "{name}: a model of unknown age");
            // Saved after the input went, from an image still open.
            save_model(&root, &id, "index", false, &elf("aarch64")).unwrap();
            assert_eq!(load().unwrap().architecture, "aarch64");
            // An image the packed tables cannot be in keeps its old model.
            place(&old(&id, &elf("mips")));
            assert!(load().is_some());
            let _ = fs::remove_dir_all(&root);
        }
    }

    #[test]
    fn a_calls_record_without_the_input_is_found_only_when_it_names_its_reader() {
        let (root, id) = scratch("calls-detached");
        save_calls(&root, &id, "key", &CallsRecord::default()).unwrap();
        let load = |versioned| load_calls(&root, &id, "key", versioned).unwrap();
        assert!(load(false).is_some() && load(true).is_some());
        let directory = directory(&root, &id, true).unwrap().unwrap();
        let old = serde_json::json!({
            "format": CALLS_FORMAT,
            "version": CALLS_VERSION,
            "key": "key",
            "record": CallsRecord::default(),
        });
        let path = directory.join("calls/key.json");
        publish(&directory, &path, &serde_json::to_vec(&old).unwrap()).unwrap();
        assert!(load(false).is_some() && load(true).is_none());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn call_records_are_keyed_by_every_input() {
        let (root, id) = scratch("calls");
        let key = |applied: &str, graph: &str| {
            CallsKey {
                binary_id: &id,
                index_id: "index",
                refs_state: "absent",
                entry: 0x1000,
                decompilation: "d",
                graph,
                applied,
                relocations: "",
            }
            .digest()
        };
        let first = key("{}", "g");
        assert_ne!(first, key("{\"1\":\"Dog*\"}", "g"));
        assert_ne!(first, key("{}", "h"));
        // The key of an image without packed relative relocations is the
        // one it always had, and the marker makes another.
        let marked = CallsKey {
            binary_id: &id,
            index_id: "index",
            refs_state: "absent",
            entry: 0x1000,
            decompilation: "d",
            graph: "g",
            applied: "{}",
            relocations: "elf-relr-v1",
        };
        assert_ne!(first, marked.digest());
        assert_eq!(
            first,
            hex_digest(&[
                CALLS_FORMAT,
                &CALLS_VERSION.to_string(),
                &MODEL_VERSION.to_string(),
                &id,
                "index",
                "absent",
                "4096",
                "d",
                "g",
                "{}",
            ])
        );
        let record = CallsRecord {
            empty_model: false,
            calls: vec![RecordedCall {
                site: 0x1004,
                slot: 2,
                name: "Dog::speak".into(),
                target: Some(0x1010),
                row: serde_json::json!({"site": "0x1004"}),
            }],
            unresolved: vec![(0x1008, 1)],
            truncated: false,
            slot_names: vec![(0x1030, "vtable_2000::slot_1".into())],
        };
        assert!(load_calls(&root, &id, &first, false).unwrap().is_none());
        save_calls(&root, &id, &first, &record).unwrap();
        let read = load_calls(&root, &id, &first, false).unwrap().unwrap();
        assert_eq!(
            serde_json::to_value(&read).unwrap(),
            serde_json::to_value(&record).unwrap()
        );
        assert!(
            load_calls(&root, &id, &key("{}", "h"), false)
                .unwrap()
                .is_none()
        );
        let _ = fs::remove_dir_all(&root);
    }
}
