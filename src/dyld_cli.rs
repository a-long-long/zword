//! One entry point for agent and CLI questions about a dyld shared cache
//! named by path: `zword dyld-cache <cache> <action>` and the MCP
//! `dyld_cache` tool share [`DyldQuery`] and [`answer`].
//!
//! Read-only actions answer straight from the cache files through
//! positional reads; nothing is imported and memory follows the image that
//! is asked about. `select` pins the image as a cache-aware stored view
//! (`ZWDYV002`) whose binary ID the decompile, xrefs, callers, and sweep
//! commands accept, so persistent results live under that ID.
//!
//! A long-lived process keeps a few opened caches (keyed by path, size, and
//! modification time), so repeated questions reuse decoded slide pages,
//! layouts, and symbol tables instead of reading them again.

use std::{
    fs::File,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};

use crate::{
    dyld_query,
    dyld_reader::{DyldFiles, ImportRoot},
    dyld_view, store,
};

/// Opened caches kept by one process.
const MAX_OPEN_CACHES: usize = 4;

/// What to ask about a cache.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum DyldAction {
    /// Files, mappings with slide info versions, local symbols, ObjC tables.
    Info,
    /// Page the image inventory; `query` filters install names by substring.
    Images,
    /// One image's segments, sections, dependencies, and name sources.
    Image,
    /// Names in an image by substring (or exact with `exact`), or the
    /// function containing `address`.
    Symbols,
    /// Exports of an image, including re-exports and resolvers.
    Exports,
    /// Where an address leads: decoded pointer and stub/island target.
    Resolve,
    /// Decoded pointers at consecutive slots from `address`.
    Pointers,
    /// Callers of `function` in its image, and in images that link it with
    /// `cross_image`.
    Callers,
    /// Calls made by `function`, each resolved to `image!symbol`.
    Callees,
    /// Strings containing `query` and the functions that form their address.
    Strings,
    /// Stubs of an image and where each leads.
    Stubs,
    /// ObjC optimization tables, selector references, classes.
    Objc,
    /// Pin the image as a stored cache-aware view and return its binary ID.
    Select,
}

/// One question about a dyld shared cache. Fields an action does not use
/// are ignored.
#[derive(Debug, Clone, Default, Deserialize, clap::Args)]
pub struct DyldQuery {
    /// Image: index from `dyld-cache <cache> images`, install name, basename,
    /// or unique substring.
    #[arg(long)]
    #[serde(default)]
    pub image: Option<String>,
    /// Select a bounded sparse V3 view that stores verified ranges. The
    /// default is an in-place V2 view: the cache files are hashed, not copied.
    #[arg(long, conflicts_with = "copy")]
    #[serde(default)]
    pub sparse: bool,
    /// Select by copying the image's backing cache files into the store, so
    /// the view no longer needs the originals. Same binary_id as in place.
    #[arg(long)]
    #[serde(default)]
    pub copy: bool,
    /// Search text: install name filter, symbol or export substring, or string
    /// text.
    #[arg(long)]
    #[serde(default)]
    pub query: Option<String>,
    /// A VM address (0x...), unslid.
    #[arg(long)]
    #[serde(default)]
    pub address: Option<String>,
    /// A function name or address inside an image.
    #[arg(long)]
    #[serde(default)]
    pub function: Option<String>,
    /// Match `query` exactly.
    #[arg(long)]
    #[serde(default)]
    pub exact: bool,
    /// Callers: also scan the images that link the target's install name.
    #[arg(long)]
    #[serde(default)]
    pub cross_image: bool,
    /// Callers: continue from a previous `next_cursor`.
    #[arg(long)]
    #[serde(default)]
    pub cursor: Option<u64>,
    /// Callers: images scanned per call, 1 to 4096.
    #[arg(long)]
    #[serde(default)]
    pub max_images: Option<usize>,
    #[arg(long)]
    #[serde(default)]
    pub offset: Option<usize>,
    /// Rows per page, 1 to 512.
    #[arg(long)]
    #[serde(default)]
    pub limit: Option<usize>,
}

type Key = (PathBuf, u64, Option<std::time::SystemTime>);

fn opened() -> &'static Mutex<Vec<(Key, Arc<DyldFiles>)>> {
    static OPEN: OnceLock<Mutex<Vec<(Key, Arc<DyldFiles>)>>> = OnceLock::new();
    OPEN.get_or_init(Default::default)
}

/// Open a cache by path, reusing this process's opened copy while the main
/// file is unchanged.
pub fn open(path: &Path) -> Result<Arc<DyldFiles>> {
    let canonical = path
        .canonicalize()
        .with_context(|| format!("opening {}", path.display()))?;
    let metadata = std::fs::metadata(&canonical)?;
    let key = (canonical.clone(), metadata.len(), metadata.modified().ok());
    if let Some((_, files)) = opened()
        .lock()
        .map_err(|_| anyhow::anyhow!("dyld cache list lock poisoned"))?
        .iter()
        .find(|(cached, _)| *cached == key)
    {
        return Ok(files.clone());
    }
    let files = Arc::new(DyldFiles::open(&canonical)?);
    let mut list = opened()
        .lock()
        .map_err(|_| anyhow::anyhow!("dyld cache list lock poisoned"))?;
    if list.len() >= MAX_OPEN_CACHES {
        list.remove(0);
    }
    list.push((key, files.clone()));
    Ok(files)
}

fn need<'a>(value: &'a Option<String>, what: &str, action: DyldAction) -> Result<&'a str> {
    value
        .as_deref()
        .with_context(|| format!("{action:?} needs {what}"))
}

fn address(query: &DyldQuery, action: DyldAction) -> Result<u64> {
    let text = need(&query.address, "address (0x...)", action)?;
    dyld_query::parse_address(text).with_context(|| format!("{text} is not a 0x address"))
}

fn image(query: &DyldQuery, action: DyldAction) -> Result<&str> {
    query.image.as_deref().with_context(|| {
        format!(
            "{action:?} requires image (an index from dyld_cache action images or zword dyld-cache <cache> images, an install name, a basename, or a unique install-name substring)"
        )
    })
}

/// Answer one read-only question. `select` needs a store: use [`select`].
pub fn answer(files: &DyldFiles, action: DyldAction, query: &DyldQuery) -> Result<Value> {
    let offset = query.offset.unwrap_or(0);
    let limit = query.limit.unwrap_or(64);
    let image = || image(query, action);
    // A list that cannot be searched says so: the whole of it would read like
    // what was found.
    if matches!(action, DyldAction::Stubs | DyldAction::Objc) && query.query.is_some() {
        bail!("{action:?} takes no query: page through it with offset and limit");
    }
    match action {
        DyldAction::Info => dyld_query::info(files),
        DyldAction::Images => dyld_query::images(files, query.query.as_deref(), offset, limit),
        DyldAction::Image => dyld_query::image(files, image()?),
        DyldAction::Symbols => {
            let text = query.address.as_deref().or(query.query.as_deref());
            dyld_query::symbols(files, image()?, text, query.exact, offset, limit)
        }
        DyldAction::Exports => {
            let text = query.query.as_deref();
            dyld_query::exports(files, image()?, text, query.exact, offset, limit)
        }
        DyldAction::Resolve => dyld_query::resolve(files, address(query, action)?),
        DyldAction::Pointers => {
            dyld_query::pointers(files, address(query, action)?, limit.min(512))
        }
        DyldAction::Callers => dyld_query::callers(
            files,
            image()?,
            need(&query.function, "function", action)?,
            query.cross_image,
            query.cursor.unwrap_or(0),
            query
                .max_images
                .unwrap_or(dyld_query::DEFAULT_CALLER_IMAGES),
            limit,
        ),
        DyldAction::Callees => dyld_query::callees(
            files,
            image()?,
            need(&query.function, "function", action)?,
            limit,
        ),
        DyldAction::Strings => {
            dyld_query::strings(files, image()?, need(&query.query, "query", action)?, limit)
        }
        DyldAction::Stubs => dyld_query::stubs(files, image()?, offset, limit),
        DyldAction::Objc => dyld_query::objc(files, image()?, offset, limit),
        DyldAction::Select => bail!("select pins a stored view: call dyld_cli::select"),
    }
}

/// Pin the selected image as a cache-aware stored view.
pub fn select(root: &Path, cache: &Path, query: &DyldQuery, max_input_bytes: u64) -> Result<Value> {
    select_with_limit(root, cache, query, max_input_bytes, None)
}

/// Pin an image after checking the selected backing files' total size. The
/// optional limit includes reusable stored files and is checked before any
/// imports. `info` reports the complete family's conservative upper bound.
pub fn select_with_limit(
    root: &Path,
    cache: &Path,
    query: &DyldQuery,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
) -> Result<Value> {
    select_with_policy(root, cache, query, max_input_bytes, max_cache_bytes, None)
}

/// Path-only selection: every adjacent cache file must resolve within the
/// supplied root. MCP servers use the lifetime-anchor variant below.
pub fn select_with_limit_under_root(
    root: &Path,
    cache: &Path,
    query: &DyldQuery,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
    import_root: &Path,
) -> Result<Value> {
    select_with_policy(
        root,
        cache,
        query,
        max_input_bytes,
        max_cache_bytes,
        Some(ImportRoot::Path(import_root)),
    )
}

/// MCP selection with the server-lifetime root and store exclusion applied to
/// every cache family file, including a warm selection replay.
pub fn select_with_limit_under_root_anchor(
    root: &Path,
    cache: &Path,
    query: &DyldQuery,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
    anchor: &store::ImportRootAnchor,
) -> Result<Value> {
    select_with_policy(
        root,
        cache,
        query,
        max_input_bytes,
        max_cache_bytes,
        Some(ImportRoot::anchored_outside_store(anchor, root)),
    )
}

/// Select from the exact main file already admitted by MCP.
pub fn select_with_limit_under_root_file_anchor(
    root: &Path,
    cache: &Path,
    admitted: File,
    query: &DyldQuery,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
    anchor: &store::ImportRootAnchor,
) -> Result<Value> {
    let selector = image(query, DyldAction::Select)?;
    let policy = ImportRoot::anchored_outside_store(anchor, root);
    let files = DyldFiles::open_with_import_root_file_policy(cache, admitted, policy)?;
    select_files(
        root,
        &files,
        selector,
        mode(query)?,
        max_input_bytes,
        max_cache_bytes,
        Some(policy),
    )
}

fn select_with_policy(
    root: &Path,
    cache: &Path,
    query: &DyldQuery,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
    import_root: Option<ImportRoot<'_>>,
) -> Result<Value> {
    let selector = image(query, DyldAction::Select)?;
    let selection = mode(query)?;
    let files = dyld_view::open_cache_family(cache, import_root)?;
    select_files(
        root,
        &files,
        selector,
        selection,
        max_input_bytes,
        max_cache_bytes,
        import_root,
    )
}

/// How `select` pins an image.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectMode {
    /// V2 view over the original cache files, identified by their digests.
    InPlace,
    /// V2 view whose backing files are copied into the store.
    Copy,
    /// V3 view of bounded verified ranges stored as packs.
    Sparse,
}

/// The selection mode a query asks for.
pub fn mode(query: &DyldQuery) -> Result<SelectMode> {
    Ok(match (query.copy, query.sparse) {
        (true, true) => bail!("select takes at most one of copy and sparse"),
        (true, false) => SelectMode::Copy,
        (false, true) => SelectMode::Sparse,
        (false, false) => SelectMode::InPlace,
    })
}

fn select_files(
    root: &Path,
    files: &DyldFiles,
    selector: &str,
    selection: SelectMode,
    max_input_bytes: u64,
    max_cache_bytes: Option<u64>,
    import_root: Option<ImportRoot<'_>>,
) -> Result<Value> {
    if selection == SelectMode::InPlace {
        let opened =
            crate::dyld_inplace::open_cache_image_in_place(root, files, selector, max_input_bytes)?;
        let mut value = serde_json::to_value(&opened)?;
        value["status"] = json!(if opened.warnings.is_empty() {
            "complete"
        } else {
            "partial"
        });
        value["note"] = json!(
            "Pass binary_id to decompile, xrefs, callers, callees, find-function, and sweep-prepare. \
             The view reads the original cache files in place (nothing was copied); it is the same \
             binary_id a copy selection gives. If a source file changes or moves, analysis fails \
             and names it; select with copy true to keep the bytes in the store."
        );
        return Ok(value);
    }
    if selection == SelectMode::Sparse {
        let opened = dyld_view::open_sparse_cache_image_from_files(
            root,
            files,
            selector,
            max_input_bytes,
            max_cache_bytes,
            import_root,
        )?;
        let mut value = serde_json::to_value(&opened)?;
        value["status"] = json!(if opened.warnings.is_empty() {
            "complete"
        } else {
            "partial"
        });
        value["note"] = json!(
            "Pass binary_id to native analysis. V3 pins verified ranges at original cache offsets; queries of unpinned ranges report partial evidence."
        );
        return Ok(value);
    }
    let opened = dyld_view::open_cache_image_from_files(
        root,
        files,
        selector,
        max_input_bytes,
        max_cache_bytes,
    )?;
    let mut value = serde_json::to_value(&opened)?;
    value["status"] = json!(if opened.warnings.is_empty() {
        "complete"
    } else {
        "partial"
    });
    value["residency"] = json!("store");
    value["address_mapping"] = crate::dyld_inplace::address_mapping(files, opened.image_index)?;
    value["note"] = json!(
        "Pass binary_id to decompile, xrefs, callers, callees, find-function, and sweep-prepare. \
         Addresses are the cache's original (unslid) VM addresses."
    );
    Ok(value)
}

/// Run one CLI question: read-only actions answer from the files; `select`
/// pins a view in `root`.
pub fn run(
    root: &Path,
    cache: &Path,
    action: DyldAction,
    query: &DyldQuery,
    max_input_bytes: u64,
) -> Result<Value> {
    if action == DyldAction::Select {
        return select(root, cache, query, max_input_bytes);
    }
    let files = open(cache)?;
    answer(&files, action, query)
}
