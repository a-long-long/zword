//! Agent-facing kernelcache queries shared by the CLI and the MCP server.
//!
//! A query takes a path to an IM4P-wrapped kernelcache, a raw kernelcache, or
//! a macOS kernel collection. IM4P payloads are decoded once into the store's
//! snapshot store and reused. Every list is paged and bounded; every
//! inferred name carries its source and confidence.

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::kernel_symbols::{self, Confidence, KernelAnalysis, KernelName};
use crate::kernelcache::{Kernelcache, Layout, Status};
use crate::{artifact, fileset_view, img4, onecall, store, sweep};

pub const MAX_PAGE: usize = 256;
pub const DEFAULT_PAGE: usize = 64;
const MAX_IM4P_OUTPUT: u64 = 1024 * 1024 * 1024;

/// An opened kernelcache with how it was reached.
pub struct Opened {
    pub cache: Kernelcache,
    /// The raw (decoded) kernelcache path.
    pub raw_path: PathBuf,
    /// The IM4P decode record when the input was wrapped.
    pub img4: Option<Value>,
    /// Set when the decoded object was published as a verified snapshot.
    snapshot_id: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct DecodeRecord {
    input_size: u64,
    raw_path: String,
    raw_size: u64,
    decoded: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    snapshot_id: Option<String>,
}

/// Open a kernelcache input, decoding an IM4P wrapper into `root` once.
pub fn open(root: &Path, path: &Path) -> Result<Opened> {
    open_input(root, path, None)
}

fn open_input(root: &Path, path: &Path, snapshot_budget: Option<u64>) -> Result<Opened> {
    let mut file = fs::File::open(path).with_context(|| format!("opening {}", path.display()))?;
    let size = file.metadata()?.len();
    let wrapped = img4::probe(&mut file, 0, size).unwrap_or(None).is_some();
    if !wrapped {
        return Ok(Opened {
            cache: Kernelcache::open(path)?,
            raw_path: path.to_path_buf(),
            img4: None,
            snapshot_id: None,
        });
    }
    // Pin the entire admitted wrapper before consulting a decode record.
    // Edge samples can alias two distinct IM4Ps of the same length and
    // would otherwise return a decoded kernel from the wrong source bytes.
    let input_limit = snapshot_budget.unwrap_or(store::default_max_input_bytes());
    let wrapper = store::snapshot_input_from_file_reusing_verified(path, file, root, input_limit)?;
    let key = &wrapper.binary_id;
    let input_size = wrapper.size;
    let records = root.join("kernel-inputs");
    let record_path = records.join(format!("{key}.json"));
    if let Ok(bytes) = fs::read(&record_path)
        && let Ok(record) = serde_json::from_slice::<DecodeRecord>(&bytes)
        && record.input_size == input_size
        // An old edge-key record has no verified child ID. Never reuse it.
        && let Some(id) = record.snapshot_id.as_deref()
    {
        let limit = snapshot_budget
            .unwrap_or(MAX_IM4P_OUTPUT)
            .min(MAX_IM4P_OUTPUT);
        if let Ok(raw_path) = store::open_snapshot_with_max_bytes(root, id, Some(limit))
            && fs::metadata(&raw_path).is_ok_and(|meta| meta.len() == record.raw_size)
        {
            return Ok(Opened {
                cache: Kernelcache::open(&raw_path)?,
                raw_path,
                img4: Some(json!({"reused": true, "decoded": record.decoded})),
                snapshot_id: Some(id.to_owned()),
            });
        }
    }
    // Both query and analysis routes publish the decoded bytes from private
    // staging, then reopen them by their content ID.
    let staged = store::Materialization::new(root)?;
    let limit = snapshot_budget.map_or(MAX_IM4P_OUTPUT, |limit| limit.min(MAX_IM4P_OUTPUT));
    let mut decoded = artifact::decode_img4_payload(&wrapper.path, staged.directory(), limit)
        .context("decoding the IM4P kernelcache payload")?;
    let snapshot = store::adopt_materialized(staged, &decoded.sha256, decoded.size)?;
    decoded.path = snapshot.path;
    let snapshot_id = Some(snapshot.binary_id);
    let raw_path = decoded.path.clone();
    let raw_size = decoded.size;
    let decoded_value = serde_json::to_value(&decoded)?;
    fs::create_dir_all(&records)?;
    let record = DecodeRecord {
        input_size,
        raw_path: raw_path.display().to_string(),
        raw_size,
        decoded: decoded_value.clone(),
        snapshot_id: snapshot_id.clone(),
    };
    let temporary = record_path.with_extension(format!("{}.tmp", std::process::id()));
    if fs::write(&temporary, serde_json::to_vec(&record)?).is_ok()
        && fs::rename(&temporary, &record_path).is_err()
    {
        let _ = fs::remove_file(&temporary);
    }
    Ok(Opened {
        cache: Kernelcache::open(&raw_path)?,
        raw_path,
        img4: Some(json!({"reused": false, "decoded": decoded_value})),
        snapshot_id,
    })
}

fn analysis_snapshot(
    root: &Path,
    opened: &Opened,
    max_input_bytes: u64,
    admitted_source: Option<&Path>,
) -> Result<(String, PathBuf)> {
    if let Some(id) = &opened.snapshot_id {
        return Ok((id.clone(), opened.raw_path.clone()));
    }
    let target = if let Some(source) = admitted_source {
        // MCP holds the admitted descriptor behind raw_path. Canonicalizing
        // /dev/fd here would return to a pathname that may have been swapped.
        let file = fs::File::open(&opened.raw_path)?;
        onecall::import_open_file(root, source, file, max_input_bytes)?
    } else {
        let canonical = opened.raw_path.canonicalize()?;
        onecall::import_path(root, &canonical, max_input_bytes)?
    };
    let snapshot = store::open_snapshot(root, &target.binary_id)?;
    Ok((target.binary_id, snapshot))
}

/// The kinds of query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum View {
    Summary,
    Kexts,
    Syscalls,
    MachTraps,
    Mig,
    Classes,
    Names,
    Find,
    Pointer,
    Callers,
}

impl std::str::FromStr for View {
    type Err = String;
    fn from_str(text: &str) -> Result<Self, String> {
        serde_json::from_value(Value::String(text.replace('-', "_"))).map_err(|_| {
            "view must be one of summary, kexts, syscalls, mach_traps, mig, classes, names, \
             find, pointer, callers"
                .to_owned()
        })
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct QueryOptions {
    /// Restrict to one image by bundle identifier.
    #[serde(default)]
    pub kext: Option<String>,
    /// Substring (case-insensitive) or, for `find`, a name or hex address.
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub address: Option<u64>,
    #[serde(default)]
    pub offset: usize,
    #[serde(default)]
    pub limit: Option<usize>,
}

fn page<T: Serialize>(items: &[T], offset: usize, limit: usize) -> Value {
    let end = offset.saturating_add(limit).min(items.len());
    let rows: Vec<&T> = items.get(offset..end).unwrap_or_default().iter().collect();
    json!({
        "total": items.len(),
        "offset": offset,
        "returned": rows.len(),
        "next_offset": (end < items.len()).then_some(end),
        "rows": rows,
    })
}

fn matches(text: &str, query: &Option<String>) -> bool {
    query.as_ref().is_none_or(|query| {
        text.to_ascii_lowercase()
            .contains(&query.to_ascii_lowercase())
    })
}

fn hex(address: u64) -> String {
    format!("0x{address:x}")
}

fn parse_address(text: &str) -> Option<u64> {
    let text = text.trim();
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    u64::from_str_radix(digits, 16).ok()
}

/// The best name at or before `address` within the same image, as an
/// enclosing-function guess.
fn enclosing<'a>(
    analysis: &'a KernelAnalysis,
    cache: &Kernelcache,
    address: u64,
) -> Option<&'a KernelName> {
    let image = cache.image_for(address).map(|image| image.index);
    let index = analysis
        .names
        .partition_point(|name| name.address <= address);
    analysis.names[..index]
        .iter()
        .rev()
        .take(4096)
        .find(|name| {
            name.kind == kernel_symbols::NameKind::Function
                && cache.image_for(name.address).map(|image| image.index) == image
        })
}

fn name_json(name: &KernelName) -> Value {
    json!({
        "address": hex(name.address),
        "name": name.name,
        "kind": name.kind,
        "source": name.source,
        "confidence": name.confidence,
        "image": name.image,
    })
}

/// Answer one query. `analysis` is computed (or read from the store) only
/// when the view needs it.
pub fn query(root: &Path, path: &Path, view: View, options: &QueryOptions) -> Result<Value> {
    let limit = options.limit.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let opened = open(root, path)?;
    let cache = &opened.cache;
    if let Some(kext) = &options.kext {
        ensure!(
            cache.image_by_bundle(kext).is_some(),
            "no image with bundle identifier {kext}"
        );
    }
    let in_kext = |address: u64| {
        options.kext.as_ref().is_none_or(|kext| {
            cache
                .image_for(address)
                .is_some_and(|image| image.bundle_id.eq_ignore_ascii_case(kext))
        })
    };
    let needs_analysis = !matches!(view, View::Kexts | View::Pointer);
    let (analysis, reused) = if needs_analysis {
        let (analysis, reused) = kernel_symbols::analyze_cached(root, cache)?;
        (Some(analysis), reused)
    } else {
        (None, false)
    };
    let mut result = json!({
        "status": cache.status,
        "view": view,
        "layout": cache.layout,
        "architecture": cache.architecture(),
        "raw_path": opened.raw_path.display().to_string(),
    });
    if let Some(img4) = &opened.img4 {
        result["img4"] = img4.clone();
    }
    if let Some(analysis) = &analysis {
        result["analysis_status"] = json!(analysis.status);
        result["analysis_reused"] = json!(reused);
    }
    let body = match view {
        View::Summary => {
            let analysis = analysis.as_ref().unwrap();
            let mut confidence = std::collections::BTreeMap::<String, usize>::new();
            for name in &analysis.names {
                *confidence
                    .entry(
                        serde_json::to_value(name.confidence)?
                            .as_str()
                            .unwrap_or("")
                            .to_owned(),
                    )
                    .or_default() += 1;
            }
            json!({
                "kernelcache": cache.summary(),
                "parts": analysis.parts,
                "names": analysis.names.len(),
                "names_by_confidence": confidence,
                "syscalls": analysis.syscalls.as_ref().map(|table| json!({
                    "address": hex(table.address), "count": table.count, "status": table.status,
                    "entry_size": table.entry_size})),
                "mach_traps": analysis.mach_traps.as_ref().map(|table| json!({
                    "address": hex(table.address), "count": table.count, "status": table.status,
                    "entry_size": table.entry_size})),
                "mig_subsystems": analysis.mig.len(),
                "iokit_classes": analysis.classes.len(),
                "metaclass_constructor": analysis.metaclass_constructor.map(hex),
                "kmod_info_records": analysis.kexts.len(),
                "stats": analysis.stats,
                "warnings": analysis.warnings.iter().take(16).collect::<Vec<_>>(),
            })
        }
        View::Kexts => {
            let rows: Vec<Value> = cache
                .images
                .iter()
                .filter(|image| matches(&image.bundle_id, &options.query))
                .filter(|image| {
                    options
                        .kext
                        .as_ref()
                        .is_none_or(|kext| image.bundle_id.eq_ignore_ascii_case(kext))
                })
                .map(|image| {
                    json!({
                        "index": image.index,
                        "bundle_id": image.bundle_id,
                        "kernel": image.kernel,
                        "evidence": image.evidence,
                        "version": image.version,
                        "load_address": image.load_address.map(hex),
                        "fileset_ordinal": image.fileset_ordinal,
                        "kmod_info": image.kmod_info.map(hex),
                        "uuid": image.uuid,
                        "status": image.status,
                        "warnings": image.warnings,
                        "segments": image.segments.iter().map(|segment| json!({
                            "name": segment.name,
                            "start": hex(segment.vmaddr),
                            "size": segment.vmsize,
                            "executable": segment.executable,
                        })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            page(&rows, options.offset, limit)
        }
        View::Syscalls => {
            let analysis = analysis.as_ref().unwrap();
            match &analysis.syscalls {
                None => json!({"status": "failed", "detail": "sysent was not located"}),
                Some(table) => {
                    let rows: Vec<Value> = table
                        .entries
                        .iter()
                        .filter(|entry| {
                            matches(entry.name.as_deref().unwrap_or(""), &options.query)
                        })
                        .map(|entry| {
                            json!({
                                "number": entry.number,
                                "name": entry.name,
                                "handler": hex(entry.handler),
                                "reserved": Some(entry.handler) == table.reserved_handler,
                                "arg_count": entry.arg_count,
                                "arg_bytes": entry.arg_bytes,
                                "return_type": entry.return_type,
                                "confidence": Confidence::InferredHigh,
                            })
                        })
                        .collect();
                    json!({
                        "table": hex(table.address),
                        "entry_size": table.entry_size,
                        "count": table.count,
                        "table_status": table.status,
                        "evidence": table.evidence,
                        "page": page(&rows, options.offset, limit),
                    })
                }
            }
        }
        View::MachTraps => {
            let analysis = analysis.as_ref().unwrap();
            match &analysis.mach_traps {
                None => json!({"status": "failed", "detail": "mach_trap_table was not located"}),
                Some(table) => {
                    let rows: Vec<Value> = table
                        .entries
                        .iter()
                        .filter(|entry| entry.handler != table.invalid_handler)
                        .filter(|entry| {
                            matches(entry.name.as_deref().unwrap_or(""), &options.query)
                        })
                        .map(|entry| {
                            json!({
                                "number": entry.number,
                                "name": entry.name,
                                "handler": hex(entry.handler),
                                "arg_count": entry.arg_count,
                            })
                        })
                        .collect();
                    json!({
                        "table": hex(table.address),
                        "entry_size": table.entry_size,
                        "count": table.count,
                        "kern_invalid": hex(table.invalid_handler),
                        "table_status": table.status,
                        "evidence": table.evidence,
                        "page": page(&rows, options.offset, limit),
                    })
                }
            }
        }
        View::Mig => {
            let analysis = analysis.as_ref().unwrap();
            let rows: Vec<Value> = analysis
                .mig
                .iter()
                .filter(|subsystem| in_kext(subsystem.address))
                .filter(|subsystem| {
                    matches(subsystem.name.as_deref().unwrap_or(""), &options.query)
                        || subsystem.routines.iter().any(|routine| {
                            matches(routine.name.as_deref().unwrap_or("\u{0}"), &options.query)
                        })
                })
                .map(|subsystem| {
                    json!({
                        "address": hex(subsystem.address),
                        "name": subsystem.name,
                        "image": subsystem.image,
                        "server": hex(subsystem.server),
                        "start": subsystem.start,
                        "end": subsystem.end,
                        "layout": subsystem.layout,
                        "routines": subsystem.routines.iter().take(MAX_PAGE).map(|routine| json!({
                            "id": routine.id,
                            "name": routine.name,
                            "stub": routine.stub.map(hex),
                            "implementation": routine.implementation.map(hex),
                        })).collect::<Vec<_>>(),
                    })
                })
                .collect();
            page(&rows, options.offset, limit.min(16))
        }
        View::Classes => {
            let analysis = analysis.as_ref().unwrap();
            let selected: Vec<usize> = analysis
                .classes
                .iter()
                .enumerate()
                .filter(|(_, class)| in_kext(class.constructor_call))
                .filter(|(_, class)| matches(&class.name, &options.query))
                .map(|(index, _)| index)
                .collect();
            let page_limit = limit.min(16);
            let end = options
                .offset
                .saturating_add(page_limit)
                .min(selected.len());
            let rows: Vec<Value> = selected
                .get(options.offset..end)
                .unwrap_or_default()
                .iter()
                .map(|&index| {
                    let class = &analysis.classes[index];
                    let methods = analysis.vtable_methods(index, MAX_PAGE);
                    json!({
                        "name": class.name,
                        "superclass": class.superclass,
                        "size": class.size,
                        "metaclass": hex(class.metaclass),
                        "super_metaclass": class.super_metaclass.map(hex),
                        "constructor_call": hex(class.constructor_call),
                        "get_meta_class": class.get_meta_class.map(hex),
                        "vtable": class.vtable.map(hex),
                        "image": class.image,
                        "slot_count": class.slot_count,
                        "introduced_or_overridden": class.methods.len(),
                        "methods": methods.iter().map(|method| json!({
                            "slot": method.slot,
                            "target": hex(method.target),
                            "name": method.name,
                            "inherited": method.inherited,
                            "pac_diversity": method.pac_diversity,
                            "discriminator_match": method.discriminator_match,
                        })).collect::<Vec<_>>(),
                        "confidence": Confidence::InferredHigh,
                    })
                })
                .collect();
            json!({
                "total": selected.len(),
                "offset": options.offset,
                "returned": rows.len(),
                "next_offset": (end < selected.len()).then_some(end),
                "rows": rows,
            })
        }
        View::Names => {
            let analysis = analysis.as_ref().unwrap();
            let rows: Vec<Value> = analysis
                .names
                .iter()
                .filter(|name| in_kext(name.address) && matches(&name.name, &options.query))
                .map(name_json)
                .collect();
            page(&rows, options.offset, limit)
        }
        View::Find => {
            let analysis = analysis.as_ref().unwrap();
            let text = options
                .query
                .clone()
                .or_else(|| options.address.map(hex))
                .context("find needs a name or an address")?;
            if let Some(address) = options.address.or_else(|| parse_address(&text)) {
                let image = cache.image_for(address);
                json!({
                    "address": hex(address),
                    "image": image.map(|image| &image.bundle_id),
                    "executable": cache.is_executable(address),
                    "names_here": analysis.names_in(address, address + 1).map(name_json).collect::<Vec<_>>(),
                    "enclosing_name": enclosing(analysis, cache, address).map(name_json),
                    "enclosing_note": "nearest preceding function name in the same image; \
                                       not a verified function boundary",
                })
            } else {
                let lower = text.to_ascii_lowercase();
                let mut rows: Vec<&KernelName> = analysis
                    .names
                    .iter()
                    .filter(|name| in_kext(name.address))
                    .filter(|name| name.name.eq_ignore_ascii_case(&text))
                    .collect();
                let exact = !rows.is_empty();
                if !exact {
                    rows = analysis
                        .names
                        .iter()
                        .filter(|name| in_kext(name.address))
                        .filter(|name| name.name.to_ascii_lowercase().contains(&lower))
                        .collect();
                }
                let rows: Vec<Value> = rows.into_iter().map(name_json).collect();
                json!({"exact": exact, "page": page(&rows, options.offset, limit)})
            }
        }
        View::Pointer => {
            let address = options
                .address
                .or_else(|| options.query.as_deref().and_then(parse_address))
                .context("pointer needs an address")?;
            let read = cache
                .read_pointer(address)
                .context("address is not file-backed")?;
            let analysis = kernel_symbols::analyze_cached(root, cache)
                .ok()
                .map(|(a, _)| a);
            let mut answer = json!({
                "pointer": read,
                "auth_key": read.auth.map(|auth| auth.key_name()),
                "target_name": read.target.and_then(|target| analysis.as_ref()
                    .and_then(|analysis| analysis.name_at(target).map(name_json))),
                "target_image": read.target.and_then(|target| cache.image_for(target))
                    .map(|image| &image.bundle_id),
            });
            if read.provenance == crate::kernelcache::PointerProvenance::ChainedFixup
                && let crate::kernelcache::FixupSummary::Chained {
                    inferred_local_level: Some(level),
                    ..
                } = &cache.fixup_summary
            {
                answer["pointer"]["inferred_local_level"] = json!(level);
            }
            answer
        }
        View::Callers => {
            let analysis = analysis.as_ref().unwrap();
            let target = match options
                .address
                .or_else(|| options.query.as_deref().and_then(parse_address))
            {
                Some(address) => address,
                None => {
                    let text = options
                        .query
                        .as_deref()
                        .context("callers needs a name or address")?;
                    analysis
                        .names
                        .iter()
                        .find(|name| {
                            name.name == text && name.kind == kernel_symbols::NameKind::Function
                        })
                        .map(|name| name.address)
                        .with_context(|| format!("no function named {text}"))?
                }
            };
            let sites = kernel_symbols::callers(cache, target, 100_000);
            let rows: Vec<Value> = sites
                .iter()
                .filter(|(site, ..)| in_kext(*site))
                .map(|&(site, call, stub)| {
                    let caller = enclosing(analysis, cache, site);
                    json!({
                        "site": hex(site),
                        "kind": if call { "call" } else { "branch" },
                        "via_stub": stub.map(hex),
                        "image": cache.image_for(site).map(|image| &image.bundle_id),
                        "enclosing_name": caller.map(|name| &name.name),
                        "enclosing_address": caller.map(|name| hex(name.address)),
                    })
                })
                .collect();
            json!({
                "target": hex(target),
                "target_name": analysis.name_at(target).map(name_json),
                "target_image": cache.image_for(target).map(|image| &image.bundle_id),
                "enclosing_note": "enclosing_name is the nearest preceding named function in \
                                   the same image, not a verified boundary; use function_at on \
                                   the kext's binary_id for the discovered function",
                "page": page(&rows, options.offset, limit),
            })
        }
    };
    result["result"] = body;
    Ok(result)
}

/// Import the decoded kernelcache and return the binary ID that one-call
/// commands analyze for `kext`: the fileset member view of a kernel
/// collection, or the whole image of a prelinked or standalone kernel.
pub fn kext_binary_id(
    root: &Path,
    path: &Path,
    kext: &str,
    max_input_bytes: u64,
) -> Result<(String, Value)> {
    kext_binary_id_inner(root, path, None, kext, max_input_bytes)
}

/// Analyze the bytes behind a request-scoped admitted descriptor pathname,
/// while retaining the caller's canonical source path in import provenance.
pub fn kext_binary_id_from_pinned_path(
    root: &Path,
    pinned_path: &Path,
    source: &Path,
    kext: &str,
    max_input_bytes: u64,
) -> Result<(String, Value)> {
    kext_binary_id_inner(root, pinned_path, Some(source), kext, max_input_bytes)
}

fn kext_binary_id_inner(
    root: &Path,
    path: &Path,
    admitted_source: Option<&Path>,
    kext: &str,
    max_input_bytes: u64,
) -> Result<(String, Value)> {
    let opened = open_input(root, path, Some(max_input_bytes))?;
    let (binary_id, snapshot) = analysis_snapshot(root, &opened, max_input_bytes, admitted_source)?;
    let image = opened
        .cache
        .image_by_bundle(kext)
        .with_context(|| format!("no image with bundle identifier {kext}"))?;
    match (opened.cache.layout, image.fileset_ordinal) {
        (Layout::Fileset, Some(ordinal)) => {
            let (view_snapshot, view) = fileset_view::select(root, &snapshot, &binary_id, ordinal)?;
            Ok((
                view_snapshot.binary_id.clone(),
                json!({
                    "collection_binary_id": binary_id,
                    "kext": image.bundle_id,
                    "fileset_view": view,
                }),
            ))
        }
        (Layout::Fileset, None) => bail!("image {kext} has no fileset ordinal"),
        _ => Ok((
            binary_id.clone(),
            json!({
                "collection_binary_id": binary_id,
                "kext": image.bundle_id,
                "note": if opened.cache.reserved_prelink {
                    "the standalone kernel is analyzed as one image"
                } else {
                    "a prelinked kernelcache is analyzed as one image; addresses of every \
                     kext are valid"
                },
            }),
        )),
    }
}

/// Per-kext state of a whole-kernelcache sweep.
#[derive(Debug, Clone, Serialize)]
pub struct KextSweep {
    pub bundle_id: String,
    pub binary_id: Option<String>,
    pub sweep_id: Option<String>,
    pub status: String,
    pub candidates: usize,
    pub complete: usize,
    pub pending: usize,
    pub partial: usize,
    pub failed: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct SweepOptions {
    pub kexts: Vec<String>,
    pub workers: Option<usize>,
    pub time_budget: Option<std::time::Duration>,
    pub candidate_deadline: Option<std::time::Duration>,
    pub max_input_bytes: u64,
}

/// Sweep every image (or the selected ones) of a kernelcache. Each image is
/// its own durable sweep in the store, so an interrupted run resumes where
/// it stopped; images already complete are only read back.
pub fn sweep_all(
    root: &Path,
    path: &Path,
    options: &SweepOptions,
    on_progress: &mut dyn FnMut(&KextSweep),
) -> Result<Value> {
    let started = std::time::Instant::now();
    let opened = open_input(root, path, Some(options.max_input_bytes))?;
    let (binary_id, snapshot) = analysis_snapshot(root, &opened, options.max_input_bytes, None)?;
    // (bundle id, member binary id or the error that kept it from opening).
    let mut members: Vec<(String, String)> = Vec::new();
    let mut select_errors: std::collections::HashMap<String, String> =
        std::collections::HashMap::new();
    match opened.cache.layout {
        Layout::Fileset => {
            for image in &opened.cache.images {
                if !options.kexts.is_empty()
                    && !options
                        .kexts
                        .iter()
                        .any(|kext| kext.eq_ignore_ascii_case(&image.bundle_id))
                {
                    continue;
                }
                let Some(ordinal) = image.fileset_ordinal else {
                    continue;
                };
                match fileset_view::select(root, &snapshot, &binary_id, ordinal) {
                    Ok((view, _)) => members.push((image.bundle_id.clone(), view.binary_id)),
                    Err(error) => {
                        let row = KextSweep {
                            bundle_id: image.bundle_id.clone(),
                            binary_id: None,
                            sweep_id: None,
                            status: "failed".into(),
                            candidates: 0,
                            complete: 0,
                            pending: 0,
                            partial: 0,
                            failed: 0,
                            error: Some(format!("{error:#}")),
                        };
                        on_progress(&row);
                        select_errors.insert(image.bundle_id.clone(), format!("{error:#}"));
                        members.push((image.bundle_id.clone(), String::new()));
                    }
                }
            }
        }
        _ => members.push(("com.apple.kernel".into(), binary_id.clone())),
    }
    drop(opened);
    let mut rows = Vec::new();
    let mut deadline_hit = false;
    for (bundle_id, binary_id) in members {
        if binary_id.is_empty() {
            rows.push(KextSweep {
                binary_id: None,
                sweep_id: None,
                status: "failed".into(),
                candidates: 0,
                complete: 0,
                pending: 0,
                partial: 0,
                failed: 0,
                // The selection error itself, not a generic placeholder.
                error: Some(
                    select_errors
                        .remove(&bundle_id)
                        .unwrap_or_else(|| "fileset member could not be selected".into()),
                ),
                bundle_id,
            });
            continue;
        }
        let remaining = options
            .time_budget
            .map(|budget| budget.saturating_sub(started.elapsed()));
        let row = match sweep_member(root, &binary_id, options, remaining, deadline_hit) {
            Ok(progress) => {
                if progress.status == "pending" || progress.status == "in_progress" {
                    deadline_hit = remaining.is_some_and(|left| left.is_zero()) || deadline_hit;
                }
                KextSweep {
                    bundle_id,
                    ..progress
                }
            }
            Err(error) => KextSweep {
                bundle_id,
                binary_id: Some(binary_id),
                sweep_id: None,
                status: "failed".into(),
                candidates: 0,
                complete: 0,
                pending: 0,
                partial: 0,
                failed: 0,
                error: Some(format!("{error:#}")),
            },
        };
        on_progress(&row);
        rows.push(row);
    }
    let total = |field: fn(&KextSweep) -> usize| rows.iter().map(field).sum::<usize>();
    let done = rows.iter().filter(|row| row.status == "complete").count();
    let status = if done == rows.len() {
        "complete"
    } else if rows
        .iter()
        .any(|row| row.status == "pending" || row.status == "in_progress")
    {
        "in_progress"
    } else {
        "partial"
    };
    Ok(json!({
        "status": status,
        "collection_binary_id": binary_id,
        "images": rows.len(),
        "images_complete": done,
        "candidates": total(|row| row.candidates),
        "complete": total(|row| row.complete),
        "partial": total(|row| row.partial),
        "failed": total(|row| row.failed),
        "pending": total(|row| row.pending),
        "elapsed_ms": started.elapsed().as_millis() as u64,
        "kexts": rows,
    }))
}

fn sweep_member(
    root: &Path,
    binary_id: &str,
    options: &SweepOptions,
    remaining: Option<std::time::Duration>,
    skip_run: bool,
) -> Result<KextSweep> {
    let prepared = sweep::prepare_sweep(
        root,
        binary_id,
        crate::discovery::DiscoveryLimits::default(),
    )?;
    let sweep_id = prepared.sweep_id.clone();
    let mut progress = prepared;
    if progress.pending > 0 && !skip_run && remaining.is_none_or(|left| !left.is_zero()) {
        let run = sweep::SweepRunOptions {
            workers: options.workers,
            time_budget: remaining,
            candidate_deadline: Some(
                options
                    .candidate_deadline
                    .unwrap_or(std::time::Duration::from_secs(120)),
            ),
            ..sweep::SweepRunOptions::default()
        };
        let report = sweep::run_sweep_to_completion(root, binary_id, &sweep_id, &run, &mut |_| {})?;
        progress = report.progress;
    }
    let status = serde_json::to_value(progress.status)?
        .as_str()
        .unwrap_or("unknown")
        .to_owned();
    Ok(KextSweep {
        bundle_id: String::new(),
        binary_id: Some(binary_id.to_owned()),
        sweep_id: Some(sweep_id),
        status,
        candidates: progress.candidate_count,
        complete: progress.complete,
        pending: progress.pending,
        partial: progress.partial,
        failed: progress.failed + progress.unsupported,
        error: None,
    })
}

/// True when the file at `path` is a kernelcache or an IM4P wrapper (whose
/// payload may be one).
pub fn looks_like_kernelcache(path: &Path) -> bool {
    if crate::kernelcache::probe(path).unwrap_or(false) {
        return true;
    }
    fs::File::open(path)
        .ok()
        .and_then(|mut file| {
            let size = file.metadata().ok()?.len();
            img4::probe(&mut file, 0, size).ok().flatten()
        })
        .is_some()
}

/// Status of the analysis as a short word.
pub fn status_word(status: Status) -> &'static str {
    match status {
        Status::Complete => "complete",
        Status::Partial => "partial",
        Status::Unsupported => "unsupported",
        Status::Failed => "failed",
    }
}
