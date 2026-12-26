//! Cache-aware analysis of a pinned dyld image view (`ZWDYV002`).
//!
//! The native loader keeps reading the image's verified executable bytes;
//! this module adds what the cache knows about them: function names from
//! the image symbol table, cache-local symbols, the export trie, and ObjC
//! method lists; code sections for discovery; slide-info-decoded data
//! pointers; and stub and cross-image call targets named
//! `image!symbol`. Names are observed table entries; a call target's name
//! is inferred when it comes from the nearest preceding symbol.
//!
//! One process keeps a few opened views, so the symbol pass, the stub pass,
//! and the native loader of the same view share decoded slide pages, image
//! layouts, name tables, and the cross-image target scan.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, OnceLock},
};

use anyhow::Result;

use crate::{
    dyld_code::{self, CodeFact},
    dyld_macho::ImageLayout,
    dyld_reader::{DyldFiles, FileRole},
    dyld_sparse::{SparseManifest, SparseReadError, SparseSource, sparse_read_error},
    dyld_symbols::NameSource,
    dyld_view,
    image::{FunctionSymbol, FunctionSymbols, MachoDiscovery},
    native_view::ImageSource,
    snapshot_verify,
    symbols::{Collected, ImportSlot, IndirectBinding, SymbolRole, SymbolRow},
};

/// Distinct foreign call targets named per image.
const MAX_FOREIGN_TARGETS: usize = 8192;
/// Opened views kept by one process.
const MAX_OPEN_VIEWS: usize = 4;
/// Stubs resolved per image.
const MAX_STUBS: usize = 1 << 16;

type Stubs = Result<
    (
        Arc<Vec<dyld_code::ResolvedTarget>>,
        bool,
        Arc<Vec<dyld_code::StubScanIssue>>,
    ),
    String,
>;
type ForeignTargets = Result<
    (
        Arc<Vec<dyld_code::ResolvedTarget>>,
        bool,
        Arc<Vec<ForeignTargetIssue>>,
    ),
    String,
>;

#[derive(Debug, Clone)]
pub(crate) struct ForeignTargetIssue {
    #[allow(dead_code)]
    pub target: u64,
    #[allow(dead_code)]
    pub missing_range: Option<SparseReadError>,
    pub message: String,
}

pub(crate) struct CacheAware {
    pub files: DyldFiles,
    pub layout: Arc<ImageLayout>,
    foreign: OnceLock<ForeignTargets>,
    stubs: OnceLock<Stubs>,
}

#[derive(PartialEq, Eq)]
enum ViewKey {
    Full {
        parent: PathBuf,
        companions: Vec<PathBuf>,
        symbols: Option<PathBuf>,
        image_index: u64,
        stamps: Vec<snapshot_verify::Stamp>,
    },
    Sparse(PathBuf, u64, Vec<SparseManifest>),
}

fn views() -> &'static Mutex<Vec<(ViewKey, Arc<CacheAware>)>> {
    static VIEWS: OnceLock<Mutex<Vec<(ViewKey, Arc<CacheAware>)>>> = OnceLock::new();
    VIEWS.get_or_init(Default::default)
}

impl CacheAware {
    /// V2 can name mutable originals as well as immutable store snapshots.
    /// Reuse decoded tables only for the same files at the same paths.
    pub(crate) fn open(
        parent: &Path,
        companions: &[PathBuf],
        symbols: Option<&Path>,
        image_index: u64,
    ) -> Result<Arc<Self>> {
        let key =
            dyld_view::source_stamps(parent, companions, symbols).map(|stamps| ViewKey::Full {
                parent: parent.to_owned(),
                companions: companions.to_vec(),
                symbols: symbols.map(Path::to_owned),
                image_index,
                stamps,
            });
        if let Some(key) = &key
            && let Ok(list) = views().lock()
            && let Some((_, view)) = list.iter().find(|(cached, _)| cached == key)
        {
            return Ok(view.clone());
        }
        let files = DyldFiles::open_explicit(parent, companions, symbols)?;
        let layout = files.layout(image_index)?;
        if let Some(ViewKey::Full { stamps, .. }) = &key {
            // The reader can reject an optional .symbols file. Require every
            // other requested path in its original role and order.
            let expected = dyld_view::full_sources(parent, companions, symbols)
                .filter(|(role, _)| *role != FileRole::Symbols || files.symbols_path().is_some());
            anyhow::ensure!(
                files
                    .files
                    .iter()
                    .map(|source| (source.role, source.path.as_path()))
                    .eq(expected),
                "opened dyld cache sources differ from the requested files"
            );
            for (source, expected) in files.files.iter().zip(stamps) {
                anyhow::ensure!(
                    source.file.as_ref().is_some_and(|file| {
                        snapshot_verify::stamp(file).is_ok_and(|actual| actual == *expected)
                    }),
                    "dyld cache source {} changed while opening the view",
                    source.source_index
                );
            }
        }
        let view = Arc::new(Self {
            files,
            layout,
            foreign: OnceLock::new(),
            stubs: OnceLock::new(),
        });
        if let Some(key) = key
            && let Ok(mut list) = views().lock()
        {
            if list.len() >= MAX_OPEN_VIEWS {
                list.remove(0);
            }
            list.push((key, view.clone()));
        }
        Ok(view)
    }

    /// Open a V3 view from verified packs. The descriptor path identifies
    /// immutable store content for this process's cache of decoded metadata.
    pub(crate) fn open_sparse(
        descriptor: &Path,
        image_index: u64,
        sources: Vec<Arc<SparseSource>>,
    ) -> Result<Arc<Self>> {
        let key = ViewKey::Sparse(
            descriptor.to_owned(),
            image_index,
            sources
                .iter()
                .map(|source| source.manifest().clone())
                .collect(),
        );
        if let Ok(list) = views().lock()
            && let Some((_, view)) = list.iter().find(|(cached, _)| *cached == key)
        {
            return Ok(view.clone());
        }
        let files = DyldFiles::open_sparse(sources)?;
        let layout = files.layout(image_index)?;
        let view = Arc::new(Self {
            files,
            layout,
            foreign: OnceLock::new(),
            stubs: OnceLock::new(),
        });
        if let Ok(mut list) = views().lock() {
            if list.len() >= MAX_OPEN_VIEWS {
                list.remove(0);
            }
            list.push((key, view.clone()));
        }
        Ok(view)
    }

    /// Every stub of the image with its resolved target, once per view.
    fn stubs(
        &self,
    ) -> Result<(
        Arc<Vec<dyld_code::ResolvedTarget>>,
        bool,
        Arc<Vec<dyld_code::StubScanIssue>>,
    )> {
        self.stubs
            .get_or_init(|| {
                dyld_code::image_stubs_with_issues(&self.files, &self.layout, MAX_STUBS)
                    .map(|(stubs, complete, issues)| (Arc::new(stubs), complete, Arc::new(issues)))
                    .map_err(|error| format!("{error:#}"))
            })
            .clone()
            .map_err(|error| anyhow::anyhow!("{error}"))
    }
    /// Direct branches that leave the image, resolved once per view.
    fn foreign_targets(
        &self,
    ) -> Result<(
        Arc<Vec<dyld_code::ResolvedTarget>>,
        bool,
        Arc<Vec<ForeignTargetIssue>>,
    )> {
        self.foreign
            .get_or_init(|| {
                foreign_targets(&self.files, &self.layout)
                    .map(|(targets, complete, issues)| {
                        (Arc::new(targets), complete, Arc::new(issues))
                    })
                    .map_err(|error| format!("{error:#}"))
            })
            .clone()
            .map_err(|error| anyhow::anyhow!("{error}"))
    }

    pub(crate) fn warnings(&self) -> Vec<String> {
        let mut warnings: Vec<String> = self.files.issues.clone();
        match self.files.image_symbols(self.layout.index) {
            Ok(symbols) => warnings.extend(symbols.issues.iter().cloned()),
            Err(error) => warnings.push(format!("image names were not read: {error:#}")),
        }
        if let Some(Ok((_, _, issues))) = self.foreign.get() {
            warnings.extend(issues.iter().map(|issue| issue.message.clone()));
        }
        if let Some(Ok((_, _, issues))) = self.stubs.get() {
            warnings.extend(issues.iter().map(|issue| issue.message.clone()));
        }
        warnings
    }

    /// Discovery metadata: code sections, the header range, and names.
    pub(crate) fn discovery(
        &self,
        header_range: std::ops::Range<u64>,
        limit: usize,
        target: Option<u64>,
    ) -> Result<MachoDiscovery> {
        let mut section_ranges: Vec<_> = self.layout.code_sections().map(|s| s.range()).collect();
        section_ranges.sort_unstable_by_key(|range| (range.start, range.end));
        let mut code = section_ranges.clone();
        code.dedup();
        let mut symbols = FunctionSymbols::default();
        let mut warnings = Vec::new();
        match self.files.image_symbols(self.layout.index) {
            Ok(names) => {
                for address in names.addresses() {
                    if target.is_some_and(|target| target != address)
                        || !code.iter().any(|range| range.contains(&address))
                    {
                        continue;
                    }
                    if symbols.entries.len() >= limit {
                        symbols.truncated = true;
                        break;
                    }
                    if let Some(name) = names.name_at(address) {
                        symbols.entries.insert(
                            address,
                            FunctionSymbol {
                                address,
                                size: None,
                                name: Some(name.name.clone()),
                                dynamic: name.external,
                            },
                        );
                    }
                }
                if !names.complete {
                    warnings.push("cache image names were read partially".to_owned());
                    if self.files.is_sparse() {
                        warnings.extend(names.issues.iter().cloned());
                    }
                }
            }
            Err(error) => warnings.push(format!("cache image names were not read: {error:#}")),
        }
        Ok(MachoDiscovery {
            code_ranges: (!code.is_empty()).then_some(code),
            section_ranges,
            header_range: Some(header_range),
            objc_tail_sections: None,
            symbols,
            warnings,
        })
    }

    /// Replace slide fixups in data bytes read at `address`.
    pub(crate) fn fix_data(&self, address: u64, bytes: &mut [u8]) -> Result<()> {
        match self.files.apply_fixups(address, bytes) {
            Ok((_, failed)) if failed && self.files.is_sparse() => {
                anyhow::bail!("sparse slide fixup walk is partial at 0x{address:x}")
            }
            Ok(_) => Ok(()),
            Err(error) if self.files.is_sparse() => Err(error),
            Err(_) => Ok(()),
        }
    }
}

/// The parts of a cache-aware dyld view, or None for any other snapshot.
fn cache_view(root: &Path, snapshot: &Path) -> Result<Option<ImageSource>> {
    let mut file = std::fs::File::open(snapshot)?;
    match crate::native_view::read_prefix(&mut file)? {
        Some(prefix) if prefix.starts_with(b"ZWDYV002") || prefix.starts_with(b"ZWDYV003") => {}
        _ => return Ok(None),
    }
    let source = ImageSource::resolve_in_store(root, snapshot)?;
    match &source {
        ImageSource::Dyld { options, .. } if options.cache_aware => Ok(Some(source)),
        ImageSource::DyldSparse { .. } => Ok(Some(source)),
        _ => Ok(None),
    }
}

fn open_view(root: &Path, snapshot: &Path) -> Result<Option<Arc<CacheAware>>> {
    let Some(source) = cache_view(root, snapshot)? else {
        return Ok(None);
    };
    match source {
        ImageSource::Dyld {
            parent,
            image_index,
            companions,
            options,
        } => Ok(Some(CacheAware::open(
            &parent,
            &companions,
            options.symbols.as_deref(),
            image_index,
        )?)),
        ImageSource::DyldSparse {
            descriptor,
            image_index,
            sources,
        } => Ok(Some(CacheAware::open_sparse(
            &descriptor,
            image_index,
            sources,
        )?)),
        _ => Ok(None),
    }
}

fn role_of(source: NameSource, external: bool) -> SymbolRole {
    match (source, external) {
        (NameSource::ExportTrie, _) => SymbolRole::Export,
        (_, true) => SymbolRole::Defined,
        _ => SymbolRole::Local,
    }
}

/// Symbol rows for a cache-aware dyld view, for `symbols::collect`.
pub(crate) fn collect(root: &Path, snapshot: &Path, max_rows: usize) -> Result<Option<Collected>> {
    let Some(view) = open_view(root, snapshot)? else {
        return Ok(None);
    };
    let names = view.files.image_symbols(view.layout.index)?;
    let mut rows = Vec::new();
    for (index, entry) in names.names.iter().enumerate() {
        if rows.len() >= max_rows {
            break;
        }
        rows.push(SymbolRow {
            table: match entry.source {
                NameSource::ExportTrie => "dyld_exports",
                NameSource::ImageSymtab => "symtab",
                NameSource::CacheLocalSymbols => "dyld_local_symbols",
                NameSource::ObjcMethod => "objc_methods",
            },
            index: index as u32,
            entry_file_offset: 0,
            name: entry.name.clone(),
            name_file_offset: None,
            demangled: entry
                .name
                .strip_prefix('_')
                .and_then(crate::symbols::demangle_name_only)
                .map(|(text, _)| text),
            demangle_scheme: None,
            address: Some(entry.address),
            size: None,
            kind: "section_defined",
            binding: if entry.external { "global" } else { "local" },
            section: view
                .layout
                .section_at(entry.address)
                .map(|s| s.name.clone()),
            role: role_of(entry.source, entry.external),
            library: None,
            library_ordinal: None,
            slots: Vec::new(),
            slots_truncated: false,
            linkage: None,
        });
    }
    // Pointer slots that image stubs load: imports named by the symbol the
    // slot's slide-decoded pointer reaches in another image.
    let (stubs, stubs_complete, stub_issues) = view.stubs()?;
    let mut slots = BTreeMap::new();
    for stub in stubs.iter() {
        let (Some(hop), Some(symbol)) = (stub.hops.first(), &stub.symbol) else {
            continue;
        };
        let slot = match hop.stub {
            dyld_code::StubKind::GotLoad { slot } | dyld_code::StubKind::AuthGotLoad { slot } => {
                slot
            }
            dyld_code::StubKind::Direct { .. } => continue,
        };
        if stub.image_index == Some(view.layout.index) {
            continue;
        }
        slots
            .entry(slot)
            .or_insert((symbol.clone(), stub.image.clone()));
    }
    let imports = slots.len();
    for (slot, (name, library)) in slots {
        if rows.len() >= max_rows {
            break;
        }
        rows.push(SymbolRow {
            table: "dyld_stub_slots",
            index: rows.len() as u32,
            entry_file_offset: 0,
            demangled: name
                .strip_prefix('_')
                .and_then(crate::symbols::demangle_name_only)
                .map(|(text, _)| text),
            name,
            name_file_offset: None,
            demangle_scheme: None,
            address: None,
            size: None,
            kind: "undefined",
            binding: "global",
            section: view.layout.section_at(slot).map(|s| s.name.clone()),
            role: SymbolRole::Import,
            library,
            library_ordinal: None,
            slots: vec![ImportSlot {
                address: slot,
                relocation_file_offset: 0,
                relocation_type: 0,
                relocation_section: "dyld_slide_info".to_owned(),
            }],
            slots_truncated: false,
            linkage: None,
        });
    }
    Ok(Some(Collected {
        total: names.names.len() + imports,
        partial: !names.complete || !stubs_complete,
        rows,
        address_kind: "virtual_address",
        warnings: names
            .issues
            .iter()
            .cloned()
            .chain(stub_issues.iter().map(|issue| issue.message.clone()))
            .collect(),
    }))
}

/// Stub and cross-image call target names for a cache-aware dyld view,
/// for `symbols::macho_indirect_bindings`.
pub(crate) fn bindings(
    root: &Path,
    snapshot: &Path,
    max_bindings: usize,
) -> Result<Option<(Vec<IndirectBinding>, bool)>> {
    let Some(view) = open_view(root, snapshot)? else {
        return Ok(None);
    };
    Ok(Some(foreign_bindings(&view, max_bindings)?))
}

/// Direct branches that leave the image (cross-image calls, branch
/// islands), each followed through islands and stubs and named.
pub(crate) fn foreign_targets(
    files: &DyldFiles,
    layout: &ImageLayout,
) -> Result<(
    Vec<dyld_code::ResolvedTarget>,
    bool,
    Vec<ForeignTargetIssue>,
)> {
    let mut targets = Vec::new();
    let mut complete = dyld_code::scan_code(files, layout, |fact| {
        if let CodeFact::Branch { target, .. } = fact
            && !layout.contains(target)
        {
            targets.push(target);
        }
        true
    })?;
    targets.sort_unstable();
    targets.dedup();
    if targets.len() > MAX_FOREIGN_TARGETS {
        targets.truncate(MAX_FOREIGN_TARGETS);
        complete = false;
    }
    let mut out = Vec::with_capacity(targets.len());
    let mut issues = Vec::new();
    for target in targets {
        match dyld_code::resolve_target(files, target) {
            Ok(resolved) => out.push(resolved),
            Err(error) if files.is_sparse() => {
                complete = false;
                if issues.len() < 32 {
                    issues.push(ForeignTargetIssue {
                        target,
                        missing_range: sparse_read_error(&error).cloned(),
                        message: format!(
                            "cross-image target 0x{target:x} was not resolved: {error:#}"
                        ),
                    });
                }
            }
            Err(_) => complete = false,
        }
    }
    Ok((out, complete, issues))
}

/// Name every stub of the image and every direct branch that leaves it.
pub(crate) fn foreign_bindings(
    view: &CacheAware,
    max: usize,
) -> Result<(Vec<IndirectBinding>, bool)> {
    let (stubs, stubs_complete, _) = view.stubs()?;
    let (targets, targets_complete, _) = view.foreign_targets()?;
    Ok(named_bindings(
        &stubs,
        &targets,
        stubs_complete && targets_complete,
        max,
    ))
}

/// At most `max` named stubs and branch targets, and whether the result is
/// partial (a scan was incomplete or the bound was reached).
fn named_bindings(
    stubs: &[dyld_code::ResolvedTarget],
    targets: &[dyld_code::ResolvedTarget],
    mut complete: bool,
    max: usize,
) -> (Vec<IndirectBinding>, bool) {
    let mut out = BTreeMap::new();
    for resolved in stubs.iter().chain(targets) {
        if resolved.symbol.is_none() || out.contains_key(&resolved.address) {
            continue;
        }
        if out.len() >= max {
            complete = false;
            break;
        }
        out.insert(resolved.address, resolved.display.clone());
    }
    (
        out.into_iter()
            .map(|(address, name)| IndirectBinding {
                address,
                name,
                stub: true,
            })
            .collect(),
        !complete,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(address: u64, symbol: Option<&str>) -> dyld_code::ResolvedTarget {
        dyld_code::ResolvedTarget {
            address,
            final_address: address,
            hops: Vec::new(),
            image_index: None,
            image: None,
            symbol: symbol.map(str::to_owned),
            symbol_source: None,
            offset: 0,
            display: format!("lib!{}", symbol.unwrap_or("?")),
            evidence: "observed",
            selector: None,
            issues: Vec::new(),
        }
    }

    #[test]
    fn named_bindings_respect_the_bound_for_stubs_and_targets() {
        let stubs: Vec<_> = (0..5)
            .map(|index| target(0x1000 + index * 12, Some("_s")))
            .collect();
        let targets = vec![target(0x9000, Some("_t")), target(0x9100, None)];
        // Everything fits: five stubs and one named target; unnamed skipped.
        let (all, partial) = named_bindings(&stubs, &targets, true, 16);
        assert_eq!(all.len(), 6);
        assert!(!partial);
        // The bound applies to stubs too, and reaching it is partial.
        let (cut, partial) = named_bindings(&stubs, &targets, true, 3);
        assert_eq!(
            cut.iter().map(|b| b.address).collect::<Vec<_>>(),
            [0x1000, 0x100c, 0x1018]
        );
        assert!(partial);
        // An incomplete scan is partial even when nothing is cut.
        assert!(named_bindings(&stubs, &targets, false, 16).1);
    }
}
