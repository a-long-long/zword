//! Optional Win16 import name and ABI catalog for NE images.
//!
//! Win95/98-era NE modules import most Win16 core APIs by ordinal only, so an
//! ordinal-only import otherwise prints as `KERNEL_ordinal_15` and carries no
//! callee-side ABI facts. This module supplies a self-contained table of
//! public Win16 `KERNEL`, `USER` and `GDI` ordinal facts (ordinal, exported
//! name, Pascal argument bytes), cross-checked against the publicly documented
//! Win16 ordinal assignments. It also accepts an operator-supplied JSON
//! catalog so private modules such as `MFC200.dll` can be described without
//! rebuilding zword.
//!
//! The catalog is inactive by default; existing NE analyses are unchanged.
//! Set `ZWORD_WIN16_API=core` to enable the built-in core table, or
//! `ZWORD_WIN16_API=/path/to/catalog.json` to load a custom catalog (which
//! extends the core table unless `"extends_core": false`). With the catalog
//! active, ordinal-only imports are also resolved against the export tables
//! of neighboring NE modules beside the analyzed image (or in the directories
//! named by `ZWORD_WIN16_MODULES`), so an `MFC200.7` call can take its name
//! and its Pascal argument bytes from `MFC200.DLL` itself. Each exported
//! entry's code is summarized statically: consistent far returns give its
//! pop bytes, and the callee-write scan gives the caller state it preserves.
//! See `docs/ne-16bit.md` for details.
//!
//! Under the Win16 `__pascal` convention the callee pops its own argument
//! bytes and preserves `CS`, `CS_BASE`, `FLAGS` and `DF`; `CX` and `DX` are
//! volatile. A catalog entry with known `param_bytes` supplies those facts
//! when call-site evidence alone cannot recover them. Call-site evidence
//! still takes precedence for stack balance, so a catalog entry never
//! contradicts an observed `add sp, N` or `retf N`.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::Deserialize;
use serde_json::Value;

use crate::pe_metadata::{PeImportTable, PeImportTarget};

/// Bits of caller state preserved by a Win16 `__pascal` callee, in the
/// encoding of [`crate::x86_16_abi::X86_16Call::preserves`].
pub(crate) const WIN16_KEEPS_CX: u32 = 1 << 0;
pub(crate) const WIN16_KEEPS_DX: u32 = 1 << 1;
pub(crate) const WIN16_KEEPS_CS: u32 = 1 << 2;
pub(crate) const WIN16_KEEPS_CS_BASE: u32 = 1 << 3;
pub(crate) const WIN16_KEEPS_FLAGS: u32 = 1 << 4;
pub(crate) const WIN16_KEEPS_DF: u32 = 1 << 5;
pub(crate) const WIN16_PASCAL_PRESERVES: u32 = WIN16_KEEPS_CS
    | WIN16_KEEPS_CS_BASE
    | WIN16_KEEPS_FLAGS
    | WIN16_KEEPS_DF;

const MAX_PARAM_BYTES: u16 = 255;
const MAX_SIBLING_BYTES: u64 = 16 << 20;
const MAX_SEARCH_DIRS: usize = 16;
const MAX_DIR_ENTRIES: usize = 1024;
const MAX_SIBLING_ABI_EXPORTS: usize = 512;

/// What the catalog knows about one Win16 import.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Win16Api {
    /// Exported API name, when the ordinal is known.
    pub name: Option<String>,
    /// Pascal argument bytes popped by the callee, when known.
    pub param_bytes: Option<u16>,
    /// Tracked caller state preserved by the callee, when known.
    pub preserves: Option<u32>,
    /// Optional provenance of a trace-derived fact, serialized in a JSON
    /// catalog and ignored by the static analyzer.
    pub evidence: Option<Value>,
}

impl Win16Api {
    fn from_parts(
        name: Option<&str>,
        param_bytes: Option<u16>,
        preserves: Option<u32>,
        evidence: Option<Value>,
    ) -> Self {
        let preserves = preserves.or_else(|| param_bytes.map(|_| WIN16_PASCAL_PRESERVES));
        Self {
            name: name.map(str::to_owned),
            param_bytes,
            preserves,
            evidence,
        }
    }

    /// The 2-byte stack argument slots implied by `param_bytes`, capped at
    /// the caller argument recovery limit.
    pub(crate) fn stack_slots(&self) -> Option<u8> {
        let bytes = self.param_bytes?;
        if bytes % 2 != 0 {
            return None;
        }
        u8::try_from(bytes / 2).ok().filter(|slots| *slots <= 12)
    }
}

/// A named collection of Win16 import facts, keyed by normalized module name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Win16ApiCatalog {
    by_ordinal: BTreeMap<(String, u16), Win16Api>,
    by_name: BTreeMap<(String, String), Win16Api>,
}

static ACTIVE: OnceLock<Option<Arc<Win16ApiCatalog>>> = OnceLock::new();
#[cfg(test)]
thread_local! {
    static TEST_OVERRIDE: std::cell::RefCell<Option<Option<Arc<Win16ApiCatalog>>>> =
        const { std::cell::RefCell::new(None) };
}
static IMAGE_DIRS: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
static SIBLING_EXPORTS: Mutex<BTreeMap<String, Option<Arc<Win16ApiCatalog>>>> =
    Mutex::new(BTreeMap::new());
/// Catalog facts read automatically from `*.ne-trace.json` sidecars next to
/// an analyzed NE module. These are the weakest layer: configured JSON and
/// neighboring module exports win field by field.
static AUTO_TRACE: Mutex<Option<Arc<Win16ApiCatalog>>> = Mutex::new(None);

/// Returns the active catalog, if `ZWORD_WIN16_API` enabled one.
pub(crate) fn active() -> Option<Arc<Win16ApiCatalog>> {
    #[cfg(test)]
    if let Some(value) = TEST_OVERRIDE.with(|cell| cell.borrow().clone()) {
        return value;
    }
    ACTIVE.get_or_init(load_from_env).clone()
}

/// Overrides the active catalog for the current test thread. `None` clears
/// the override. The override is thread-local so parallel tests never see
/// each other's catalogs.
#[cfg(test)]
pub(crate) fn set_active_for_test(value: Option<Arc<Win16ApiCatalog>>) {
    TEST_OVERRIDE.with(|cell| *cell.borrow_mut() = value.map(Some));
}

fn auto_catalog() -> Option<Arc<Win16ApiCatalog>> {
    AUTO_TRACE.lock().ok().and_then(|slot| slot.clone())
}

/// Adds trace-derived facts to the automatic lowest-priority catalog layer.
/// The caller validates the trace against the binary first.
pub(crate) fn register_trace_catalog(catalog: Win16ApiCatalog) {
    if catalog.is_empty() {
        return;
    }
    let Ok(mut slot) = AUTO_TRACE.lock() else {
        return;
    };
    match slot.as_mut() {
        Some(existing) => {
            let mut merged = (**existing).clone();
            merged.merge_from(&catalog);
            *existing = Arc::new(merged);
        }
        None => *slot = Some(Arc::new(catalog)),
    }
}

/// Clears the automatic trace catalog and sibling cache for a test.
#[cfg(test)]
pub(crate) fn clear_auto_trace_for_test() {
    if let Ok(mut slot) = AUTO_TRACE.lock() {
        *slot = None;
    }
    if let Ok(mut cache) = SIBLING_EXPORTS.lock() {
        cache.clear();
    }
}

/// Remembers the directory of an opened NE image so its neighboring NE
/// modules can supply ordinal export facts. Does nothing while neither a
/// configured catalog nor automatic trace facts are active.
pub(crate) fn note_image_dir(dir: &Path) {
    if (active().is_none() && auto_catalog().is_none()) || dir.as_os_str().is_empty() {
        return;
    }
    let Ok(mut dirs) = IMAGE_DIRS.lock() else {
        return;
    };
    if !dirs.iter().any(|known| known == dir) && dirs.len() < MAX_SEARCH_DIRS {
        dirs.push(dir.to_path_buf());
    }
}

/// Looks up catalog facts for an NE import, merging the configured catalog,
/// neighboring NE module exports, and automatic trace facts in descending
/// precedence, field by field.
pub(crate) fn lookup(target: &PeImportTarget) -> Option<Win16Api> {
    if target.table != PeImportTable::NeRelocation || target.library.text.is_empty() {
        return None;
    }
    let configured = active().and_then(|catalog| catalog.lookup_target(target).cloned());
    let auto = auto_catalog().and_then(|catalog| catalog.lookup_target(target).cloned());
    // A configured entry may supply only some facts (for example a
    // trace-derived catalog names an ordinal without ABI bytes, or a JSON
    // entry gives a name without bytes); fill the rest from the stronger of
    // the remaining layers.
    let needs_sibling = configured.as_ref().is_none_or(|api| {
        api.name.is_none() || api.param_bytes.is_none() || api.preserves.is_none()
    });
    let sibling = (needs_sibling && (active().is_some() || auto.is_some()))
        .then(|| resolve_sibling(&normalize_module(&target.library.text)))
        .flatten()
        .and_then(|catalog| catalog.lookup_target(target).cloned());
    let mut merged = Win16Api {
        name: None,
        param_bytes: None,
        preserves: None,
        evidence: None,
    };
    let mut found = false;
    for layer in [configured, sibling, auto] {
        let Some(api) = layer else {
            continue;
        };
        found = true;
        if merged.name.is_none() {
            merged.name = api.name;
        }
        if merged.param_bytes.is_none() {
            merged.param_bytes = api.param_bytes;
        }
        if merged.preserves.is_none() {
            merged.preserves = api.preserves;
        }
        if merged.evidence.is_none() {
            merged.evidence = api.evidence;
        }
    }
    found.then_some(merged)
}

fn search_dirs() -> Vec<PathBuf> {
    let mut dirs = IMAGE_DIRS.lock().map(|guard| guard.clone()).unwrap_or_default();
    if let Ok(extra) = std::env::var("ZWORD_WIN16_MODULES") {
        for piece in extra.split(';') {
            let piece = piece.trim();
            if !piece.is_empty() {
                let dir = PathBuf::from(piece);
                if !dirs.contains(&dir) {
                    dirs.push(dir);
                }
            }
        }
    }
    dirs
}

fn resolve_sibling(module: &str) -> Option<Arc<Win16ApiCatalog>> {
    if (active().is_none() && auto_catalog().is_none()) || module.is_empty() {
        return None;
    }
    let Ok(mut cache) = SIBLING_EXPORTS.lock() else {
        return None;
    };
    if let Some(found) = cache.get(module) {
        return found.clone();
    }
    let result = search_dirs()
        .into_iter()
        .find_map(|dir| load_ne_module_exports(&dir, module));
    cache.insert(module.to_owned(), result.clone());
    result
}

fn load_ne_module_exports(dir: &Path, module: &str) -> Option<Arc<Win16ApiCatalog>> {
    let entries = std::fs::read_dir(dir).ok()?;
    let mut path = None;
    for entry in entries.take(MAX_DIR_ENTRIES).flatten() {
        let candidate = entry.path();
        let stem = candidate
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map(str::to_ascii_uppercase);
        let extension = candidate
            .extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_ascii_lowercase);
        if stem.as_deref() == Some(module)
            && matches!(extension.as_deref(), Some("dll" | "exe" | "drv" | "ne") | None)
            && candidate.is_file()
        {
            path = Some(candidate);
            break;
        }
    }
    let path = path?;
    if std::fs::metadata(&path).ok()?.len() > MAX_SIBLING_BYTES {
        return None;
    }
    let bytes = std::fs::read(&path).ok()?;
    let mut cursor = Cursor::new(bytes.as_slice());
    let offset = crate::ne::probe(&mut cursor).ok().flatten()?;
    let parsed = crate::ne::parse_ne(&mut cursor, offset).ok()?;
    let exports = crate::ne::read_ne_exports(&bytes, &parsed);
    let image = exports
        .iter()
        .any(|export| export.address.is_some())
        .then(|| crate::image::Image::open_without_trace(&path).ok())
        .flatten();
    let mut catalog = Win16ApiCatalog::default();
    let mut attempted = 0usize;
    for export in exports {
        let name = export.name.as_deref().filter(|name| !name.is_empty());
        let abi = match (image.as_ref(), export.address) {
            (Some(image), Some(address)) if attempted < MAX_SIBLING_ABI_EXPORTS => {
                attempted += 1;
                crate::x86_16_abi::summarize_export(image, address)
            }
            _ => None,
        }
        .filter(|abi| abi.pops <= MAX_PARAM_BYTES && abi.pops % 2 == 0);
        let param_bytes = abi.map(|abi| abi.pops);
        let preserves = abi.and_then(|abi| abi.preserves);
        if name.is_some() || param_bytes.is_some() {
            catalog.insert_ordinal(module, export.ordinal, name, param_bytes, preserves, None);
        }
    }
    (!catalog.by_ordinal.is_empty()).then(|| Arc::new(catalog))
}

fn load_from_env() -> Option<Arc<Win16ApiCatalog>> {
    let spec = std::env::var("ZWORD_WIN16_API").ok()?;
    let spec = spec.trim();
    if spec.is_empty() {
        return None;
    }
    let catalog = if spec.eq_ignore_ascii_case("core") {
        Win16ApiCatalog::core()
    } else {
        let text = match std::fs::read_to_string(spec) {
            Ok(text) => text,
            Err(error) => {
                eprintln!("zword: cannot read ZWORD_WIN16_API {spec:?}: {error}");
                return None;
            }
        };
        match Win16ApiCatalog::from_json(&text) {
            Ok(catalog) => catalog,
            Err(error) => {
                eprintln!("zword: invalid ZWORD_WIN16_API catalog {spec:?}: {error}");
                return None;
            }
        }
    };
    Some(Arc::new(catalog))
}

/// Normalizes an NE import module name to its upper-case stem, so
/// `krnl386.exe`, `KERNEL.EXE` and `kernel` all map to `KERNEL`.
pub(crate) fn normalize_module(module: &str) -> String {
    let stem = module
        .rsplit_once('.')
        .map_or(module, |(stem, extension)| {
            if matches!(extension.to_ascii_lowercase().as_str(), "dll" | "exe" | "drv") {
                stem
            } else {
                module
            }
        })
        .trim();
    let upper = stem.to_ascii_uppercase();
    match upper.as_str() {
        "KRNL386" | "KERNEL16" => "KERNEL".to_owned(),
        "USER16" => "USER".to_owned(),
        "GDI16" => "GDI".to_owned(),
        _ => upper,
    }
}

impl Win16ApiCatalog {
    /// The built-in core Win16 ordinal table (`KERNEL`, `USER`, `GDI`).
    pub fn core() -> Self {
        let mut catalog = Self::default();
        for (module, rows) in [
            ("KERNEL", CORE_KERNEL),
            ("USER", CORE_USER),
            ("GDI", CORE_GDI),
        ] {
            for &(ordinal, name, param_bytes) in rows {
                catalog.insert_ordinal(module, ordinal, Some(name), Some(param_bytes), None, None);
            }
        }
        catalog
    }

    /// Loads a JSON catalog. Keys under a module are either decimal ordinals
    /// or exported names. Entries carry an optional `name`, `param_bytes`,
    /// and `preserves` (a list of tracked state names the callee preserves).
    pub fn from_json(text: &str) -> Result<Self, String> {
        #[derive(Deserialize)]
        struct File {
            #[serde(default = "default_true")]
            extends_core: bool,
            #[serde(default)]
            modules: BTreeMap<String, BTreeMap<String, Entry>>,
        }
        #[derive(Deserialize)]
        struct Entry {
            name: Option<String>,
            param_bytes: Option<u16>,
            preserves: Option<Vec<String>>,
            #[serde(default)]
            evidence: Option<Value>,
        }
        fn default_true() -> bool {
            true
        }
        let file: File =
            serde_json::from_str(text).map_err(|error| format!("invalid JSON: {error}"))?;
        let mut catalog = if file.extends_core {
            Self::core()
        } else {
            Self::default()
        };
        for (module, entries) in &file.modules {
            let module = normalize_module(module);
            if module.is_empty() {
                return Err("empty module name".to_owned());
            }
            for (key, entry) in entries {
                if let Some(entry_name) = entry.name.as_deref()
                    && entry_name.trim().is_empty()
                {
                    return Err(format!("empty name for {module}.{key}"));
                }
                let param_bytes = match entry.param_bytes {
                    Some(bytes) if bytes % 2 != 0 || bytes > MAX_PARAM_BYTES => {
                        return Err(format!(
                            "invalid param_bytes {bytes} for {module}.{key} (even, <= {MAX_PARAM_BYTES})"
                        ));
                    }
                    other => other,
                };
                let preserves = match &entry.preserves {
                    Some(names) => Some(preserves_from_names(names, &module, key)?),
                    None => None,
                };
                match key.parse::<u16>() {
                    Ok(ordinal) => {
                        // A trace-derived ABI entry can carry `param_bytes` and
                        // `evidence` without inventing an export name.
                        if entry.name.is_none() && entry.evidence.is_none() {
                            return Err(format!("ordinal entry {module}.{key} needs a name"));
                        }
                        catalog.insert_ordinal(
                            &module,
                            ordinal,
                            entry.name.as_deref(),
                            param_bytes,
                            preserves,
                            entry.evidence.clone(),
                        );
                    }
                    Err(_) => {
                        if key.trim().is_empty() {
                            return Err(format!("empty key in module {module}"));
                        }
                        catalog.insert_name(
                            &module,
                            key,
                            entry.name.as_deref(),
                            param_bytes,
                            preserves,
                            entry.evidence.clone(),
                        );
                    }
                }
            }
        }
        Ok(catalog)
    }

    pub(crate) fn insert_ordinal(
        &mut self,
        module: &str,
        ordinal: u16,
        name: Option<&str>,
        param_bytes: Option<u16>,
        preserves: Option<u32>,
        evidence: Option<Value>,
    ) {
        self.by_ordinal.insert(
            (module.to_owned(), ordinal),
            Win16Api::from_parts(name, param_bytes, preserves, evidence),
        );
    }

    pub(crate) fn insert_name(
        &mut self,
        module: &str,
        name: &str,
        display: Option<&str>,
        param_bytes: Option<u16>,
        preserves: Option<u32>,
        evidence: Option<Value>,
    ) {
        self.by_name.insert(
            (module.to_owned(), name.to_owned()),
            Win16Api::from_parts(display, param_bytes, preserves, evidence),
        );
    }

    /// Adds another catalog's entries, replacing entries on the same key.
    pub(crate) fn merge_from(&mut self, other: &Win16ApiCatalog) {
        for (key, api) in &other.by_ordinal {
            self.by_ordinal.insert(key.clone(), api.clone());
        }
        for (key, api) in &other.by_name {
            self.by_name.insert(key.clone(), api.clone());
        }
    }

    /// Serializes the catalog in the `ZWORD_WIN16_API` JSON format. The
    /// `extends_core` key is omitted so that loading the document as
    /// `ZWORD_WIN16_API` still extends the built-in core table.
    pub fn to_json(&self) -> String {
        let mut modules = serde_json::Map::new();
        for ((module, ordinal), api) in &self.by_ordinal {
            let mut row = serde_json::Map::new();
            if let Some(name) = &api.name {
                row.insert("name".to_owned(), Value::String(name.clone()));
            }
            if let Some(bytes) = api.param_bytes {
                row.insert("param_bytes".to_owned(), Value::from(bytes));
            }
            if let Some(preserves) = api.preserves {
                row.insert(
                    "preserves".to_owned(),
                    Value::Array(preserves_to_names(preserves).into_iter().map(Value::from).collect()),
                );
            }
            if let Some(evidence) = &api.evidence {
                row.insert("evidence".to_owned(), evidence.clone());
            }
            modules
                .entry(module.clone())
                .or_insert_with(|| Value::Object(serde_json::Map::new()))
                .as_object_mut()
                .expect("module object")
                .insert(ordinal.to_string(), Value::Object(row));
        }
        for ((module, name), api) in &self.by_name {
            let mut row = serde_json::Map::new();
            if let Some(display) = &api.name {
                row.insert("name".to_owned(), Value::String(display.clone()));
            }
            if let Some(bytes) = api.param_bytes {
                row.insert("param_bytes".to_owned(), Value::from(bytes));
            }
            if let Some(preserves) = api.preserves {
                row.insert(
                    "preserves".to_owned(),
                    Value::Array(preserves_to_names(preserves).into_iter().map(Value::from).collect()),
                );
            }
            if let Some(evidence) = &api.evidence {
                row.insert("evidence".to_owned(), evidence.clone());
            }
            modules
                .entry(module.clone())
                .or_insert_with(|| Value::Object(serde_json::Map::new()))
                .as_object_mut()
                .expect("module object")
                .insert(name.clone(), Value::Object(row));
        }
        serde_json::to_string_pretty(&serde_json::json!({ "modules": modules }))
            .expect("catalog JSON")
    }

    /// Number of catalog entries (ordinal and named combined).
    pub fn len(&self) -> usize {
        self.by_ordinal.len() + self.by_name.len()
    }

    /// Whether the catalog holds no entries.
    pub fn is_empty(&self) -> bool {
        self.by_ordinal.is_empty() && self.by_name.is_empty()
    }

    /// Looks up a Win16 API by normalized module name and ordinal.
    pub fn ordinal(&self, module: &str, ordinal: u16) -> Option<&Win16Api> {
        self.by_ordinal.get(&(normalize_module(module), ordinal))
    }

    /// Looks up a Win16 API by normalized module name and imported symbol.
    pub fn name(&self, module: &str, name: &str) -> Option<&Win16Api> {
        self.by_name.get(&(normalize_module(module), name.to_owned()))
    }

    /// Looks up the catalog facts for an NE import target. PE imports and
    /// ordinal-less NE relocations are never looked up.
    pub fn lookup_target(&self, target: &PeImportTarget) -> Option<&Win16Api> {
        if target.table != PeImportTable::NeRelocation || target.library.text.is_empty() {
            return None;
        }
        let module = normalize_module(&target.library.text);
        if let Some(ordinal) = target.ordinal
            && let Some(api) = self.ordinal(&module, ordinal)
        {
            return Some(api);
        }
        let symbol = target.name.as_ref()?.text.as_str();
        self.name(&module, symbol)
    }
}

fn preserves_to_names(bits: u32) -> Vec<&'static str> {
    [
        (WIN16_KEEPS_CX, "cx"),
        (WIN16_KEEPS_DX, "dx"),
        (WIN16_KEEPS_CS, "cs"),
        (WIN16_KEEPS_CS_BASE, "cs_base"),
        (WIN16_KEEPS_FLAGS, "flags"),
        (WIN16_KEEPS_DF, "df"),
    ]
    .into_iter()
    .filter_map(|(bit, name)| (bits & bit != 0).then_some(name))
    .collect()
}

fn preserves_from_names(
    names: &[String],
    module: &str,
    key: &str,
) -> Result<u32, String> {
    let mut bits = 0u32;
    for name in names {
        bits |= match name.trim().to_ascii_lowercase().as_str() {
            "cx" => WIN16_KEEPS_CX,
            "dx" => WIN16_KEEPS_DX,
            "cs" => WIN16_KEEPS_CS,
            "cs_base" => WIN16_KEEPS_CS_BASE,
            "flags" => WIN16_KEEPS_FLAGS,
            "df" => WIN16_KEEPS_DF,
            other => {
                return Err(format!(
                    "unknown preserved state {other:?} for {module}.{key}"
                ));
            }
        };
    }
    Ok(bits)
}

/// Public Win16 `KERNEL` ordinal facts: `(ordinal, exported name, argument bytes)`.
const CORE_KERNEL: &[(u16, &str, u16)] = &[
    (2, "ExitKernel", 0),
    (3, "GetVersion", 0),
    (4, "LocalInit", 6),
    (5, "LocalAlloc", 4),
    (6, "LocalReAlloc", 6),
    (7, "LocalFree", 2),
    (8, "LocalLock", 2),
    (9, "LocalUnlock", 2),
    (10, "LocalSize", 2),
    (11, "LocalHandle", 2),
    (12, "LocalFlags", 2),
    (13, "LocalCompact", 2),
    (14, "LocalNotify", 4),
    (15, "GlobalAlloc", 6),
    (16, "GlobalReAlloc", 8),
    (17, "GlobalFree", 2),
    (18, "GlobalLock", 2),
    (19, "GlobalUnlock", 2),
    (20, "GlobalSize", 2),
    (21, "GlobalHandle", 2),
    (22, "GlobalFlags", 2),
    (23, "LockSegment", 2),
    (24, "UnlockSegment", 2),
    (25, "GlobalCompact", 4),
    (26, "GlobalFreeAll", 2),
    (27, "GetModuleName", 8),
    (28, "GlobalMasterHandle", 0),
    (29, "Yield", 0),
    (30, "WaitEvent", 2),
    (31, "PostEvent", 2),
    (32, "SetPriority", 4),
    (33, "LockCurrentTask", 2),
    (34, "SetTaskQueue", 4),
    (35, "GetTaskQueue", 2),
    (36, "GetCurrentTask", 0),
    (37, "GetCurrentPDB", 0),
    (38, "SetTaskSignalProc", 6),
    (41, "EnableDos", 0),
    (42, "DisableDos", 0),
    (45, "LoadModule", 8),
    (46, "FreeModule", 2),
    (47, "GetModuleHandle", 4),
    (48, "GetModuleUsage", 2),
    (49, "GetModuleFileName", 8),
    (50, "GetProcAddress", 6),
    (51, "MakeProcInstance", 6),
    (52, "FreeProcInstance", 4),
    (54, "GetInstanceData", 6),
    (55, "Catch", 4),
    (56, "Throw", 6),
    (57, "GetProfileInt", 10),
    (58, "GetProfileString", 18),
    (59, "WriteProfileString", 12),
    (60, "FindResource", 10),
    (61, "LoadResource", 4),
    (62, "LockResource", 2),
    (63, "FreeResource", 2),
    (64, "AccessResource", 4),
    (65, "SizeofResource", 4),
    (66, "AllocResource", 8),
    (67, "SetResourceHandler", 10),
    (68, "InitAtomTable", 2),
    (69, "FindAtom", 4),
    (70, "AddAtom", 4),
    (71, "DeleteAtom", 2),
    (72, "GetAtomName", 8),
    (73, "GetAtomHandle", 2),
    (74, "OpenFile", 10),
    (81, "_lclose", 2),
    (82, "_lread", 8),
    (83, "_lcreat", 6),
    (84, "_llseek", 8),
    (85, "_lopen", 6),
    (86, "_lwrite", 8),
    (88, "lstrcpy", 8),
    (89, "lstrcat", 8),
    (90, "lstrlen", 4),
    (91, "InitTask", 0),
    (92, "GetTempDrive", 2),
    (93, "GetCodeHandle", 4),
    (94, "DefineHandleTable", 2),
    (95, "LoadLibrary", 4),
    (96, "FreeLibrary", 2),
    (97, "GetTempFileName", 12),
    (102, "DOS3Call", 0),
    (103, "NetBIOSCall", 0),
    (104, "GetCodeInfo", 8),
    (105, "GetExeVersion", 0),
    (107, "SetErrorMode", 2),
    (108, "SwitchStackTo", 6),
    (109, "SwitchStackBack", 0),
    (110, "PatchCodeHandle", 2),
    (111, "GlobalWire", 2),
    (112, "GlobalUnWire", 2),
    (115, "OutputDebugString", 4),
    (121, "LocalShrink", 4),
    (127, "GetPrivateProfileInt", 14),
    (128, "GetPrivateProfileString", 22),
    (129, "WritePrivateProfileString", 16),
    (131, "GetDOSEnvironment", 0),
    (132, "GetWinFlags", 0),
    (133, "GetExePtr", 2),
    (134, "GetWindowsDirectory", 6),
    (135, "GetSystemDirectory", 6),
    (136, "GetDriveType", 2),
    (137, "FatalAppExit", 6),
    (144, "CreateDirectory", 8),
    (145, "RemoveDirectory", 4),
    (146, "DeleteFile", 4),
    (147, "SetLastError", 4),
    (148, "GetLastError", 0),
    (149, "GetVersionEx", 4),
    (152, "GetNumTasks", 0),
    (154, "GlobalNotify", 4),
    (166, "WinExec", 6),
    (167, "GetExpWinVer", 2),
    (169, "GetFreeSpace", 2),
    (170, "AllocCStoDSAlias", 2),
    (171, "AllocDStoCSAlias", 2),
    (172, "AllocAlias", 2),
    (175, "AllocSelector", 2),
    (176, "FreeSelector", 2),
    (177, "PrestoChangoSelector", 4),
    (184, "GlobalDOSAlloc", 4),
    (185, "GlobalDOSFree", 2),
    (186, "GetSelectorBase", 2),
    (187, "SetSelectorBase", 6),
    (188, "GetSelectorLimit", 2),
    (189, "SetSelectorLimit", 6),
    (197, "GlobalFix", 2),
    (198, "GlobalUnfix", 2),
    (199, "SetHandleCount", 2),
];

/// Public Win16 `USER` ordinal facts: `(ordinal, exported name, argument bytes)`.
const CORE_USER: &[(u16, &str, u16)] = &[
    (1, "MessageBox", 12),
    (2, "OldExitWindows", 0),
    (5, "InitApp", 2),
    (6, "PostQuitMessage", 2),
    (7, "ExitWindows", 6),
    (10, "SetTimer", 10),
    (11, "SetSystemTimer", 10),
    (12, "KillTimer", 4),
    (13, "GetTickCount", 0),
    (14, "GetTimerResolution", 0),
    (15, "GetCurrentTime", 0),
    (16, "ClipCursor", 4),
    (17, "GetCursorPos", 4),
    (18, "SetCapture", 2),
    (19, "ReleaseCapture", 0),
    (20, "SetDoubleClickTime", 2),
    (21, "GetDoubleClickTime", 0),
    (22, "SetFocus", 2),
    (23, "GetFocus", 0),
    (24, "RemoveProp", 6),
    (25, "GetProp", 6),
    (26, "SetProp", 8),
    (27, "EnumProps", 6),
    (28, "ClientToScreen", 6),
    (29, "ScreenToClient", 6),
    (30, "WindowFromPoint", 4),
    (31, "IsIconic", 2),
    (32, "GetWindowRect", 6),
    (33, "GetClientRect", 6),
    (34, "EnableWindow", 4),
    (35, "IsWindowEnabled", 2),
    (36, "GetWindowText", 8),
    (37, "SetWindowText", 6),
    (38, "GetWindowTextLength", 2),
    (39, "BeginPaint", 6),
    (40, "EndPaint", 6),
    (41, "CreateWindow", 30),
    (42, "ShowWindow", 4),
    (43, "CloseWindow", 2),
    (44, "OpenIcon", 2),
    (45, "BringWindowToTop", 2),
    (46, "GetParent", 2),
    (47, "IsWindow", 2),
    (48, "IsChild", 4),
    (49, "IsWindowVisible", 2),
    (50, "FindWindow", 8),
    (52, "AnyPopup", 0),
    (53, "DestroyWindow", 2),
    (54, "EnumWindows", 8),
    (55, "EnumChildWindows", 10),
    (56, "MoveWindow", 12),
    (57, "RegisterClass", 4),
    (58, "GetClassName", 8),
    (59, "SetActiveWindow", 2),
    (60, "GetActiveWindow", 0),
    (61, "ScrollWindow", 14),
    (62, "SetScrollPos", 8),
    (63, "GetScrollPos", 4),
    (64, "SetScrollRange", 10),
    (65, "GetScrollRange", 12),
    (66, "GetDC", 2),
    (67, "GetWindowDC", 2),
    (68, "ReleaseDC", 4),
    (69, "SetCursor", 2),
    (70, "SetCursorPos", 4),
    (71, "ShowCursor", 2),
    (72, "SetRect", 12),
    (73, "SetRectEmpty", 4),
    (74, "CopyRect", 8),
    (75, "IsRectEmpty", 4),
    (76, "PtInRect", 8),
    (77, "OffsetRect", 8),
    (78, "InflateRect", 8),
    (79, "IntersectRect", 12),
    (80, "UnionRect", 12),
    (81, "FillRect", 8),
    (82, "InvertRect", 6),
    (83, "FrameRect", 8),
    (84, "DrawIcon", 8),
    (85, "DrawText", 14),
    (87, "DialogBox", 12),
    (88, "EndDialog", 4),
    (89, "CreateDialog", 12),
    (90, "IsDialogMessage", 6),
    (91, "GetDlgItem", 4),
    (92, "SetDlgItemText", 8),
    (93, "GetDlgItemText", 10),
    (94, "SetDlgItemInt", 8),
    (95, "GetDlgItemInt", 10),
    (96, "CheckRadioButton", 8),
    (97, "CheckDlgButton", 6),
    (98, "IsDlgButtonChecked", 4),
    (101, "SendDlgItemMessage", 12),
    (102, "AdjustWindowRect", 10),
    (103, "MapDialogRect", 6),
    (104, "MessageBeep", 2),
    (105, "FlashWindow", 4),
    (106, "GetKeyState", 2),
    (107, "DefWindowProc", 10),
    (108, "GetMessage", 10),
    (109, "PeekMessage", 12),
    (110, "PostMessage", 10),
    (111, "SendMessage", 10),
    (112, "WaitMessage", 0),
    (113, "TranslateMessage", 4),
    (114, "DispatchMessage", 4),
    (115, "ReplyMessage", 4),
    (116, "PostAppMessage", 10),
    (117, "WindowFromDC", 2),
    (118, "RegisterWindowMessage", 4),
    (119, "GetMessagePos", 0),
    (120, "GetMessageTime", 0),
    (121, "SetWindowsHook", 6),
    (122, "CallWindowProc", 14),
    (123, "CallMsgFilter", 6),
    (124, "UpdateWindow", 2),
    (125, "InvalidateRect", 8),
    (126, "InvalidateRgn", 6),
    (127, "ValidateRect", 6),
    (128, "ValidateRgn", 4),
    (129, "GetClassWord", 4),
    (130, "SetClassWord", 6),
    (131, "GetClassLong", 4),
    (132, "SetClassLong", 8),
    (133, "GetWindowWord", 4),
    (134, "SetWindowWord", 6),
    (135, "GetWindowLong", 4),
    (136, "SetWindowLong", 8),
    (137, "OpenClipboard", 2),
    (138, "CloseClipboard", 0),
    (139, "EmptyClipboard", 0),
    (140, "GetClipboardOwner", 0),
    (141, "SetClipboardData", 4),
    (142, "GetClipboardData", 2),
    (143, "CountClipboardFormats", 0),
    (144, "EnumClipboardFormats", 2),
    (145, "RegisterClipboardFormat", 4),
    (146, "GetClipboardFormatName", 8),
    (147, "SetClipboardViewer", 2),
    (148, "GetClipboardViewer", 0),
    (149, "ChangeClipboardChain", 4),
    (150, "LoadMenu", 6),
    (151, "CreateMenu", 0),
    (152, "DestroyMenu", 2),
    (153, "ChangeMenu", 12),
    (154, "CheckMenuItem", 6),
    (155, "EnableMenuItem", 6),
    (156, "GetSystemMenu", 4),
    (157, "GetMenu", 2),
    (158, "SetMenu", 4),
    (159, "GetSubMenu", 4),
    (160, "DrawMenuBar", 2),
    (161, "GetMenuString", 12),
    (162, "HiliteMenuItem", 8),
    (163, "CreateCaret", 8),
    (164, "DestroyCaret", 0),
    (165, "SetCaretPos", 4),
    (166, "HideCaret", 2),
    (167, "ShowCaret", 2),
    (168, "SetCaretBlinkTime", 2),
    (169, "GetCaretBlinkTime", 0),
    (171, "WinHelp", 12),
    (172, "SwitchToThisWindow", 4),
    (173, "LoadCursor", 6),
    (174, "LoadIcon", 6),
    (175, "LoadBitmap", 6),
    (176, "LoadString", 10),
    (177, "LoadAccelerators", 6),
    (178, "TranslateAccelerator", 8),
    (179, "GetSystemMetrics", 2),
    (180, "GetSysColor", 2),
    (181, "SetSysColors", 10),
    (182, "KillSystemTimer", 4),
    (183, "GetCaretPos", 4),
    (186, "SwapMouseButton", 2),
    (187, "EndMenu", 0),
    (190, "GetUpdateRect", 8),
    (191, "ChildWindowFromPoint", 6),
    (192, "InSendMessage", 0),
    (193, "IsClipboardFormatAvailable", 2),
    (196, "TabbedTextOut", 20),
    (197, "GetTabbedTextExtent", 14),
    (200, "OpenComm", 8),
    (201, "SetCommState", 4),
    (202, "GetCommState", 6),
    (203, "GetCommError", 6),
    (204, "ReadComm", 8),
    (205, "WriteComm", 8),
    (207, "CloseComm", 2),
    (213, "BuildCommDCB", 8),
    (214, "EscapeCommFunction", 4),
    (215, "FlushComm", 4),
    (218, "DialogBoxIndirect", 10),
    (219, "CreateDialogIndirect", 12),
    (220, "LoadMenuIndirect", 4),
];

/// Public Win16 `GDI` ordinal facts: `(ordinal, exported name, argument bytes)`.
const CORE_GDI: &[(u16, &str, u16)] = &[
    (1, "SetBkColor", 6),
    (2, "SetBkMode", 4),
    (3, "SetMapMode", 4),
    (4, "SetROP2", 4),
    (5, "SetRelAbs", 4),
    (6, "SetPolyFillMode", 4),
    (7, "SetStretchBltMode", 4),
    (8, "SetTextCharacterExtra", 4),
    (9, "SetTextColor", 6),
    (10, "SetTextJustification", 6),
    (11, "SetWindowOrg", 6),
    (12, "SetWindowExt", 6),
    (13, "SetViewportOrg", 6),
    (14, "SetViewportExt", 6),
    (15, "OffsetWindowOrg", 6),
    (16, "ScaleWindowExt", 10),
    (17, "OffsetViewportOrg", 6),
    (18, "ScaleViewportExt", 10),
    (19, "LineTo", 6),
    (20, "MoveTo", 6),
    (21, "ExcludeClipRect", 10),
    (22, "IntersectClipRect", 10),
    (23, "Arc", 18),
    (24, "Ellipse", 10),
    (25, "FloodFill", 10),
    (26, "Pie", 18),
    (27, "Rectangle", 10),
    (28, "RoundRect", 14),
    (29, "PatBlt", 14),
    (30, "SaveDC", 2),
    (31, "SetPixel", 10),
    (32, "OffsetClipRgn", 6),
    (33, "TextOut", 12),
    (34, "BitBlt", 20),
    (35, "StretchBlt", 24),
    (38, "Escape", 14),
    (39, "RestoreDC", 4),
    (40, "FillRgn", 6),
    (41, "FrameRgn", 10),
    (42, "InvertRgn", 4),
    (43, "PaintRgn", 4),
    (44, "SelectClipRgn", 4),
    (45, "SelectObject", 4),
    (47, "CombineRgn", 8),
    (48, "CreateBitmap", 12),
    (49, "CreateBitmapIndirect", 4),
    (50, "CreateBrushIndirect", 4),
    (51, "CreateCompatibleBitmap", 6),
    (52, "CreateCompatibleDC", 2),
    (53, "CreateDC", 16),
    (54, "CreateEllipticRgn", 8),
    (55, "CreateEllipticRgnIndirect", 4),
    (56, "CreateFont", 30),
    (57, "CreateFontIndirect", 4),
    (58, "CreateHatchBrush", 6),
    (60, "CreatePatternBrush", 2),
    (61, "CreatePen", 8),
    (62, "CreatePenIndirect", 4),
    (63, "CreatePolygonRgn", 8),
    (64, "CreateRectRgn", 8),
    (65, "CreateRectRgnIndirect", 4),
    (66, "CreateSolidBrush", 4),
    (67, "DPtoLP", 8),
    (68, "DeleteDC", 2),
    (69, "DeleteObject", 2),
    (70, "EnumFonts", 14),
    (71, "EnumObjects", 12),
    (72, "EqualRgn", 4),
    (73, "ExcludeVisRect", 10),
    (74, "GetBitmapBits", 10),
    (75, "GetBkColor", 2),
    (76, "GetBkMode", 2),
    (77, "GetClipBox", 6),
    (78, "GetCurrentPosition", 2),
    (79, "GetDCOrg", 2),
    (80, "GetDeviceCaps", 4),
    (81, "GetMapMode", 2),
    (82, "GetObject", 8),
    (83, "GetPixel", 6),
    (84, "GetPolyFillMode", 2),
    (85, "GetROP2", 2),
    (86, "GetRelAbs", 2),
    (87, "GetStockObject", 2),
    (88, "GetStretchBltMode", 2),
    (89, "GetTextCharacterExtra", 2),
    (90, "GetTextColor", 2),
    (91, "GetTextExtent", 8),
    (92, "GetTextFace", 8),
    (93, "GetTextMetrics", 6),
    (94, "GetViewportExt", 2),
    (95, "GetViewportOrg", 2),
    (96, "GetWindowExt", 2),
    (97, "GetWindowOrg", 2),
    (98, "IntersectVisRect", 10),
    (99, "LPtoDP", 8),
    (100, "LineDDA", 16),
    (101, "OffsetRgn", 6),
    (102, "OffsetVisRgn", 6),
    (103, "PtVisible", 6),
    (104, "RectVisibleOld", 6),
    (105, "SelectVisRgn", 4),
    (106, "SetBitmapBits", 10),
    (117, "SetDCOrg", 6),
    (119, "AddFontResource", 4),
    (121, "Death", 2),
    (122, "Resurrection", 14),
    (123, "PlayMetaFile", 4),
    (124, "GetMetaFile", 4),
    (125, "CreateMetaFile", 4),
    (126, "CloseMetaFile", 2),
    (127, "DeleteMetaFile", 2),
    (128, "MulDiv", 6),
    (129, "SaveVisRgn", 2),
    (130, "RestoreVisRgn", 2),
    (131, "InquireVisRgn", 2),
    (132, "SetEnvironment", 10),
    (133, "GetEnvironment", 10),
    (134, "GetRgnBox", 6),
    (136, "RemoveFontResource", 4),
];

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A minimal NE DLL exporting `(ordinal, name, code)` rows in segment 1.
    /// An empty name leaves the ordinal unnamed; gaps are empty entry rows.
    #[cfg(test)]
    pub(crate) fn ne_dll_with_exports(rows: &[(u16, &str, &[u8])]) -> Vec<u8> {
        fn put16(bytes: &mut [u8], at: usize, value: u16) {
            bytes[at..at + 2].copy_from_slice(&value.to_le_bytes());
        }
        let ne = 0x40usize;
        let segment_table = 0x40usize;
        let max_ordinal = rows.iter().map(|row| row.0).max().unwrap_or(0);
        let mut code = Vec::new();
        let mut offsets = BTreeMap::new();
        for &(ordinal, _, bytes) in rows {
            offsets.insert(ordinal, code.len() as u16);
            code.extend_from_slice(bytes);
        }
        let mut entry = Vec::new();
        for ordinal in 1..=max_ordinal {
            match offsets.get(&ordinal) {
                Some(offset) => {
                    let offset = offset.to_le_bytes();
                    entry.extend_from_slice(&[1, 1, 0, offset[0], offset[1]]);
                }
                None => entry.extend_from_slice(&[1, 0]),
            }
        }
        entry.extend_from_slice(&[0, 0]);
        let entry_at = ne + segment_table + 8;
        let mut file = vec![0_u8; entry_at];
        file[0..2].copy_from_slice(b"MZ");
        file[0x3c..0x40].copy_from_slice(&(ne as u32).to_le_bytes());
        file[ne..ne + 2].copy_from_slice(b"NE");
        file[ne + 2] = 5;
        put16(&mut file, ne + 4, (entry_at - ne) as u16);
        put16(&mut file, ne + 6, entry.len() as u16);
        put16(&mut file, ne + 0x1c, 1); // one segment
        put16(&mut file, ne + 0x22, segment_table as u16);
        put16(&mut file, ne + 0x32, 4);
        file[ne + 0x36] = 2;
        file.extend_from_slice(&entry);
        while file.len() % 16 != 0 {
            file.push(0);
        }
        let sector = (file.len() >> 4) as u16;
        put16(&mut file, ne + segment_table, sector);
        put16(&mut file, ne + segment_table + 2, code.len() as u16);
        file.extend_from_slice(&code);
        if rows.iter().any(|row| !row.1.is_empty()) {
            let names_at = file.len();
            for &(ordinal, name, _) in rows {
                if name.is_empty() {
                    continue;
                }
                file.extend_from_slice(&ordinal.to_le_bytes());
                file.push(name.len() as u8);
                file.extend_from_slice(name.as_bytes());
            }
            file.extend_from_slice(&0_u16.to_le_bytes());
            file[ne + 0x2c..ne + 0x30].copy_from_slice(&(names_at as u32).to_le_bytes());
        }
        file
    }

    /// A minimal NE DLL with `ordinal` exports whose `ordinal` has a
    /// non-resident name-table entry `name` and a body of `retf`.
    #[cfg(test)]
    pub(crate) fn ne_dll_with_export(ordinal: u16, name: &str) -> Vec<u8> {
        ne_dll_with_exports(&[(ordinal, name, &[0xcb, 0x90])])
    }

    fn import(library: &str, name: Option<&str>, ordinal: Option<u16>) -> PeImportTarget {
        PeImportTarget {
            table: PeImportTable::NeRelocation,
            slot_address: 0x8,
            iat_file_offset: 0,
            descriptor_file_offset: 0,
            lookup_file_offset: 0,
            library: crate::pe_metadata::PeString {
                text: library.to_owned(),
                file_offset: 0,
            },
            name: name.map(|text| crate::pe_metadata::PeString {
                text: text.to_owned(),
                file_offset: 0,
            }),
            ordinal,
        }
    }

    #[test]
    fn core_table_resolves_common_win16_ordinals() {
        let core = Win16ApiCatalog::core();
        let alloc = core.ordinal("krnl386.exe", 15).expect("KERNEL.15");
        assert_eq!(alloc.name.as_deref(), Some("GlobalAlloc"));
        assert_eq!(alloc.param_bytes, Some(6));
        assert_eq!(alloc.stack_slots(), Some(3));
        assert_eq!(alloc.preserves, Some(WIN16_PASCAL_PRESERVES));
        assert_eq!(
            core.ordinal("USER", 1).unwrap().name.as_deref(),
            Some("MessageBox")
        );
        assert_eq!(core.ordinal("USER", 1).unwrap().param_bytes, Some(12));
        assert_eq!(core.ordinal("GDI", 34).unwrap().name.as_deref(), Some("BitBlt"));
        assert_eq!(core.ordinal("GDI", 34).unwrap().param_bytes, Some(20));
        assert!(core.ordinal("KERNEL", 60000).is_none());
    }

    #[test]
    fn lookup_target_ignores_pe_imports_and_named_ne_imports() {
        let core = Win16ApiCatalog::core();
        assert!(core.lookup_target(&import("KERNEL", None, Some(15))).is_some());
        assert!(core.lookup_target(&import("KERNEL", Some("GlobalAlloc"), None)).is_none());
        let mut pe = import("KERNEL", None, Some(15));
        pe.table = PeImportTable::Ordinary;
        assert!(core.lookup_target(&pe).is_none());
    }

    #[test]
    fn json_catalog_extends_core_and_adds_private_module_ordinals() {
        let catalog = Win16ApiCatalog::from_json(
            r#"{
              "modules": {
                "MFC200.DLL": {
                  "12": { "name": "CWnd::Create", "param_bytes": 12 },
                  "13": { "name": "CString::GetLength", "param_bytes": 2, "preserves": ["cs", "cs_base", "flags", "df", "cx"] },
                  "LoadPrivate": { "param_bytes": 8 }
                }
              }
            }"#,
        )
        .unwrap();
        assert_eq!(
            catalog
                .lookup_target(&import("MFC200", None, Some(12)))
                .unwrap()
                .name
                .as_deref(),
            Some("CWnd::Create")
        );
        assert_eq!(
            catalog
                .lookup_target(&import("MFC200", None, Some(13)))
                .unwrap()
                .preserves,
            Some(WIN16_PASCAL_PRESERVES | WIN16_KEEPS_CX)
        );
        assert_eq!(
            catalog
                .lookup_target(&import("MFC200", Some("LoadPrivate"), None))
                .unwrap()
                .param_bytes,
            Some(8)
        );
        assert_eq!(
            catalog
                .lookup_target(&import("KERNEL", None, Some(15)))
                .unwrap()
                .name
                .as_deref(),
            Some("GlobalAlloc")
        );
    }

    #[test]
    fn json_catalog_rejects_bad_entries() {
        assert!(Win16ApiCatalog::from_json(r#"{"modules":{"A":{"1":{"name":"x","param_bytes":3}}}}"#).is_err());
        assert!(Win16ApiCatalog::from_json(r#"{"modules":{"A":{"1":{"name":"x","preserves":["r9"]}}}}"#).is_err());
        assert!(Win16ApiCatalog::from_json(r#"{"modules":{"A":{"1":{"param_bytes":2}}}}"#).is_err());
        let only = Win16ApiCatalog::from_json(
            r#"{"extends_core":false,"modules":{"A":{"1":{"name":"x","param_bytes":2}}}}"#,
        )
        .unwrap();
        assert!(only.ordinal("KERNEL", 15).is_none());
    }

    #[test]
    fn json_catalog_round_trips_trace_evidence_and_name_less_ordinals() {
        let text = r#"{
          "modules": {
            "MFC200": {
              "7": {
                "param_bytes": 12,
                "evidence": {"format": "zword-ne-trace", "binary_id": "a1b2", "site": "0x10024"}
              }
            }
          }
        }"#;
        let catalog = Win16ApiCatalog::from_json(text).unwrap();
        let api = catalog.ordinal("MFC200", 7).unwrap();
        assert_eq!(api.name, None);
        assert_eq!(api.param_bytes, Some(12));
        assert_eq!(api.preserves, Some(WIN16_PASCAL_PRESERVES));
        assert_eq!(api.evidence.as_ref().unwrap()["site"], "0x10024");
        let emitted = catalog.to_json();
        let reloaded = Win16ApiCatalog::from_json(&emitted).unwrap();
        assert_eq!(reloaded.ordinal("MFC200", 7), catalog.ordinal("MFC200", 7));
        assert_eq!(reloaded.ordinal("KERNEL", 15).unwrap().name.as_deref(), Some("GlobalAlloc"));
    }

    #[test]
    fn sibling_ne_module_exports_resolve_ordinal_names() {
        let dll = ne_dll_with_export(7, "CWndCreate");
        let dir = std::env::temp_dir().join(format!("zword-win16-api-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("MYLIB.DLL");
        std::fs::write(&path, &dll).unwrap();
        let catalog = load_ne_module_exports(&dir, "MYLIB").expect("the sibling's export names");
        assert_eq!(
            catalog
                .lookup_target(&import("MYLIB", None, Some(7)))
                .unwrap()
                .name
                .as_deref(),
            Some("CWndCreate")
        );
        assert!(catalog.lookup_target(&import("MYLIB", None, Some(8))).is_none());
        assert!(load_ne_module_exports(&dir, "OTHER").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn sibling_ne_module_exports_summarize_export_abi() {
        let dll = ne_dll_with_exports(&[
            // mov cx, 7; inc dx; retf 6
            (7, "CWndCreate", &[0xb9, 0x07, 0x00, 0x42, 0xca, 0x06, 0x00]),
            // Unnamed export: retf 16
            (9, "", &[0xca, 0x10, 0x00]),
        ]);
        let dir = std::env::temp_dir().join(format!("zword-win16-api-abi-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("ABILIB.DLL"), &dll).unwrap();
        let catalog = load_ne_module_exports(&dir, "ABILIB").expect("the sibling's exports");
        let create = catalog
            .lookup_target(&import("ABILIB", None, Some(7)))
            .unwrap();
        assert_eq!(create.name.as_deref(), Some("CWndCreate"));
        assert_eq!(create.param_bytes, Some(6));
        assert_eq!(create.stack_slots(), Some(3));
        assert_eq!(
            create.preserves,
            Some(WIN16_KEEPS_CS | WIN16_KEEPS_CS_BASE | WIN16_KEEPS_DF)
        );
        let unnamed = catalog
            .lookup_target(&import("ABILIB", None, Some(9)))
            .unwrap();
        assert_eq!(unnamed.name, None);
        assert_eq!(unnamed.param_bytes, Some(16));
        assert_eq!(
            unnamed.preserves,
            Some(WIN16_PASCAL_PRESERVES | WIN16_KEEPS_CX | WIN16_KEEPS_DX)
        );
        assert!(
            catalog
                .lookup_target(&import("ABILIB", None, Some(8)))
                .is_none()
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
