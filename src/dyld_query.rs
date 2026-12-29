//! Agent-facing queries over a dyld shared cache opened by path: bounded,
//! paged JSON answers that need no store import. Each answer separates
//! observed table data from inferred conclusions and reports partial,
//! unsupported, and failed states explicitly.

use std::collections::{BTreeMap, HashSet};

use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};

use crate::{
    dyld_code::{self, CodeFact},
    dyld_macho::{ImageLayout, S_CSTRING_LITERALS},
    dyld_reader::DyldFiles,
    dyld_symbols::{ExportKind, NameSource},
};

pub const MAX_PAGE: usize = 512;
const MAX_STRING_SECTION: u64 = 64 << 20;
const MAX_STRING_MATCHES: usize = 4096;
/// Images one cross-image caller call scans before returning a cursor.
pub const DEFAULT_CALLER_IMAGES: usize = 64;
const BRIEF_INFO_ISSUES: usize = 4;
const BRIEF_INFO_ISSUE_CHARS: usize = 160;

fn hex(value: u64) -> String {
    format!("0x{value:x}")
}

fn check_page(limit: usize) -> Result<()> {
    ensure!(
        (1..=MAX_PAGE).contains(&limit),
        "limit must be 1..={MAX_PAGE}"
    );
    Ok(())
}

fn status_of(complete: bool) -> &'static str {
    if complete { "complete" } else { "partial" }
}

fn image_brief(layout: &ImageLayout) -> Value {
    json!({
        "index": layout.index,
        "address": hex(layout.address),
        "install_name": layout.install_name.as_deref().or(layout.path.as_deref()),
    })
}

/// Parse an address (`0x...`) or return None for a name.
pub fn parse_address(text: &str) -> Option<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))?;
    u64::from_str_radix(digits, 16).ok()
}

/// Cache files, mappings with slide info versions, and table availability.
pub fn info(files: &DyldFiles) -> Result<Value> {
    let versions = files.slide_versions();
    let mappings: Vec<Value> = files
        .mappings
        .iter()
        .zip(versions)
        .map(|(mapping, (_, version))| {
            json!({
                "address": hex(mapping.address),
                "size": mapping.size,
                "source_index": files.files[mapping.file].source_index,
                "file_offset": mapping.file_offset,
                "initial_protection": mapping.initial_protection,
                "slide_info": match version {
                    Ok(Some(version)) => json!({"version": version, "size": mapping.slide_info_size}),
                    Ok(None) => Value::Null,
                    Err(error) => json!({"status": "failed", "error": error}),
                },
            })
        })
        .collect();
    let local = match files.local_symbols() {
        Ok(Some(local)) => json!({
            "status": "available",
            "file": files.files[local.file].role,
            "images": local.image_count(),
            "entry_width": local.entry_width,
        }),
        Ok(None) => json!({"status": "absent"}),
        Err(error) => json!({"status": "failed", "error": format!("{error:#}")}),
    };
    let objc = match files.objc_optimization() {
        Ok(Some(opt)) => {
            let table = files.selector_table();
            json!({
                "status": "available",
                "optimization": opt,
                "selector_table": match table {
                    Ok(Some(table)) => json!({
                        "address": hex(table.address),
                        "capacity": table.capacity,
                        "occupied": table.occupied,
                        "layout": table.layout,
                        "strings": table.strings.len(),
                    }),
                    Ok(None) => Value::Null,
                    Err(error) => json!({"status": "failed", "error": format!("{error:#}")}),
                },
                "header_infos": files.objc_header_infos().map(|h| h.len()).ok(),
            })
        }
        Ok(None) => json!({"status": "absent"}),
        Err(error) => json!({"status": "failed", "error": format!("{error:#}")}),
    };
    let listed = files.files();
    let mut info = json!({
        "status": files.status,
        "architecture": files.architecture,
        "base_address": hex(files.base_address),
        // Conservative upper bound for image selection: the whole validated
        // family. The exact selected backing set is reported by select.
        "select_copies_into_store": files.selection_footprint()?,
        "files": listed,
        "image_count": files.image_count(),
        "mappings": mappings,
        "local_symbols": local,
        "objc": objc,
        "issues": files.issues,
    });
    if let Some(table) = files.tpro_mappings() {
        info["tpro_mappings"] = serde_json::to_value(table)?;
    }
    Ok(info)
}

/// File-backed cache summary for estimating selection cost. This does not
/// read slide headers, symbol tables, or the shared selector inventory.
pub fn info_brief(files: &DyldFiles) -> Result<Value> {
    let issues: Vec<String> = files
        .issues
        .iter()
        .take(BRIEF_INFO_ISSUES)
        .map(|issue| {
            let mut chars = issue.chars();
            let mut preview: String = chars.by_ref().take(BRIEF_INFO_ISSUE_CHARS).collect();
            if chars.next().is_some() {
                preview.push('…');
            }
            preview
        })
        .collect();
    Ok(json!({
        "status": files.status,
        "detail": "brief",
        "architecture": files.architecture,
        "base_address": hex(files.base_address),
        "image_count": files.image_count(),
        "mapping_count": files.mappings.len(),
        "select_copies_into_store": files.selection_footprint()?,
        "issue_count": files.issues.len(),
        "issues": issues,
        "note": "The full verified cache family is a conservative cold-selection upper bound. Select reports the actual image backing files and bytes; unchanged stored files can be reused. Full info lists files, slide mappings, and symbol and ObjC tables.",
    }))
}

/// One page of the image inventory, optionally filtered by install name.
pub fn images(
    files: &DyldFiles,
    query: Option<&str>,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    check_page(limit)?;
    if let Some(issue) = files.x1_inventory_issue() {
        return Ok(json!({
            "status": "partial",
            "image_count": files.image_count(),
            "images": [],
            "next_offset": null,
            "issues": [issue],
        }));
    }
    let mut rows = Vec::new();
    let mut matched = 0_usize;
    let needle = query.map(str::to_ascii_lowercase);
    let mut next = None;
    for image in files.inventory()?.iter() {
        let image = image.clone();
        if let Some(needle) = &needle
            && !image
                .path
                .as_deref()
                .is_some_and(|path| path.to_ascii_lowercase().contains(needle))
        {
            continue;
        }
        if matched >= offset {
            if rows.len() >= limit {
                next = Some(matched);
                break;
            }
            rows.push(json!({
                "index": image.index,
                "address": hex(image.address),
                "install_name": image.path,
            }));
        }
        matched += 1;
    }
    Ok(json!({
        "status": "complete",
        "image_count": files.image_count(),
        "images": rows,
        "next_offset": next,
    }))
}

/// One image's layout, dependencies, and name sources.
pub fn image(files: &DyldFiles, selector: &str) -> Result<Value> {
    let image = files.select_image(selector)?;
    let layout = files.layout(image.index)?;
    let symbols = files.image_symbols(image.index)?;
    let entries = dyld_code::function_entries(files, &layout)?;
    let objc_index = files.objc_header_infos().ok().and_then(|infos| {
        infos
            .iter()
            .find(|info| info.mach_header == layout.address)
            .map(|info| info.index)
    });
    Ok(json!({
        "status": status_of(symbols.complete && layout.issues.is_empty()),
        "image": image_brief(&layout),
        "uuid": layout.uuid,
        "segments": layout.segments.iter().map(|s| json!({
            "name": s.name, "address": hex(s.address), "vm_size": s.vm_size,
            "initial_protection": s.initial_protection,
            "backed": files.file_offset(s.address).map(|(file, _)| files.files[file].source_index),
        })).collect::<Vec<_>>(),
        "sections": layout.sections.iter().map(|s| json!({
            "segment": s.segment, "name": s.name, "address": hex(s.address), "size": s.size,
        })).collect::<Vec<_>>(),
        "dependencies": layout.dylibs,
        "function_entries": entries.len(),
        "names": symbols.names.len(),
        "name_sources": symbols.sources,
        "exports": symbols.exports.len(),
        "imports": symbols.imports.len(),
        "objc_header_info_index": objc_index,
        "issues": layout.issues.iter().chain(&symbols.issues).collect::<Vec<_>>(),
    }))
}

/// Find names in an image by substring or exact match, or the function
/// containing an address.
pub fn symbols(
    files: &DyldFiles,
    selector: &str,
    query: Option<&str>,
    exact: bool,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    check_page(limit)?;
    let image = files.select_image(selector)?;
    let layout = files.layout(image.index)?;
    let symbols = files.image_symbols(image.index)?;
    if let Some(address) = query.and_then(parse_address) {
        let entries = dyld_code::function_entries(files, &layout)?;
        let start = dyld_code::containing(&entries, address);
        let named = start.and_then(|start| symbols.name_at(start));
        return Ok(json!({
            "status": status_of(symbols.complete),
            "image": image_brief(&layout),
            "address": hex(address),
            "in_image": layout.contains(address),
            "function_start": start.map(hex),
            "function_start_evidence": start.map(|start| if symbols.name_at(start).is_some() { "named_entry" } else { "function_starts" }),
            "name": named.map(|n| &n.name),
            "source": named.map(|n| n.source),
            "issues": symbols.issues,
        }));
    }
    let needle = query.map(str::to_ascii_lowercase);
    let mut matches: Vec<_> = symbols
        .names
        .iter()
        .filter(|entry| match (&needle, query) {
            (None, _) => true,
            (Some(_), Some(query)) if exact => entry.name == query,
            (Some(needle), _) => entry.name.to_ascii_lowercase().contains(needle),
        })
        .collect();
    matches.sort_by(|a, b| (a.address, a.source).cmp(&(b.address, b.source)));
    let total = matches.len();
    let rows: Vec<_> = matches
        .into_iter()
        .skip(offset)
        .take(limit)
        .map(|entry| {
            json!({
                "address": hex(entry.address),
                "name": entry.name,
                "source": entry.source,
                "external": entry.external,
                "in_code": layout.code_sections().any(|s| s.range().contains(&entry.address)),
            })
        })
        .collect();
    Ok(json!({
        "status": status_of(symbols.complete),
        "image": image_brief(&layout),
        "total": total,
        "symbols": rows,
        "next_offset": (offset + limit < total).then_some(offset + limit),
        "issues": symbols.issues,
    }))
}

/// Exports of an image, including re-exports and resolvers: those with `query`
/// in the name, if it is given, or with that name if `exact`.
pub fn exports(
    files: &DyldFiles,
    selector: &str,
    query: Option<&str>,
    exact: bool,
    offset: usize,
    limit: usize,
) -> Result<Value> {
    check_page(limit)?;
    let image = files.select_image(selector)?;
    let layout = files.layout(image.index)?;
    let symbols = files.image_symbols(image.index)?;
    let needle = query.map(str::to_ascii_lowercase);
    let found: Vec<_> = symbols
        .exports
        .iter()
        .filter(|export| match (&needle, query) {
            (None, _) => true,
            (Some(_), Some(query)) if exact => export.name == query,
            (Some(needle), _) => export.name.to_ascii_lowercase().contains(needle),
        })
        .collect();
    let rows: Vec<_> = found
        .iter()
        .skip(offset)
        .take(limit)
        .map(|export| {
            let mut row = serde_json::to_value(export).unwrap_or(Value::Null);
            for field in ["address", "stub", "resolver"] {
                if let Some(value) = row.get(field).and_then(Value::as_u64) {
                    row[field] = json!(hex(value));
                }
            }
            row
        })
        .collect();
    let total = found.len();
    Ok(json!({
        "status": status_of(symbols.complete),
        "image": image_brief(&layout),
        "total": total,
        "exports": rows,
        "reexports": found.iter().filter(|e| matches!(e.kind, ExportKind::Reexport { .. })).count(),
        "next_offset": (offset + limit < total).then_some(offset + limit),
    }))
}

/// What an address is: its pointer value through slide info, and where a
/// branch to it leads after stubs and islands.
pub fn resolve(files: &DyldFiles, address: u64) -> Result<Value> {
    let mapping = files.mapping(address).map(|(_, m)| m.clone());
    let pointer = match &mapping {
        Some(mapping) if !mapping.executable() => files.pointer_at(address).ok(),
        _ => None,
    };
    let branch = match &mapping {
        Some(mapping) if mapping.executable() => Some(dyld_code::resolve_target(files, address)?),
        _ => pointer
            .as_ref()
            .and_then(|p| p.target)
            .map(|target| dyld_code::resolve_target(files, target & 0x00ff_ffff_ffff_ffff))
            .transpose()?,
    };
    Ok(json!({
        "status": if mapping.is_some() { "complete" } else { "failed" },
        "address": hex(address),
        "mapped": mapping.as_ref().map(|m| json!({
            "mapping": hex(m.address),
            "source_index": files.files[m.file].source_index,
            "executable": m.executable(),
        })),
        "pointer": pointer,
        "target": branch,
    }))
}

/// Decoded pointers at consecutive pointer-sized slots.
pub fn pointers(files: &DyldFiles, address: u64, count: usize) -> Result<Value> {
    check_page(count)?;
    let size = files.pointer_size() as u64;
    let mut rows = Vec::with_capacity(count);
    let mut status = "complete";
    for index in 0..count as u64 {
        let slot = address
            .checked_add(index * size)
            .context("dyld pointer address overflows")?;
        match files.pointer_at(slot) {
            Ok(read) => {
                if read.issue.is_some() {
                    status = "partial";
                }
                rows.push(serde_json::to_value(read)?);
            }
            Err(error) => {
                status = if rows.is_empty() { "failed" } else { "partial" };
                rows.push(json!({"address": hex(slot), "status": "failed", "error": format!("{error:#}")}));
                break;
            }
        }
    }
    Ok(json!({"status": status, "pointer_size": size, "pointers": rows}))
}

fn target_address(files: &DyldFiles, layout: &ImageLayout, target: &str) -> Result<u64> {
    if let Some(address) = parse_address(target) {
        return Ok(address);
    }
    let symbols = files.image_symbols(layout.index)?;
    let mut found = symbols.find_name(target).map(|entry| entry.address);
    let first = found
        .next()
        .with_context(|| format!("{target} is not a name in {}", layout.basename()))?;
    Ok(first)
}

/// Callers of a function: within its image, and with `cross_image`, in
/// images that link its library, scanned `max_images` at a time.
pub fn callers(
    files: &DyldFiles,
    selector: &str,
    target: &str,
    cross_image: bool,
    cursor: u64,
    max_images: usize,
    limit: usize,
) -> Result<Value> {
    check_page(limit)?;
    ensure!(
        (1..=4096).contains(&max_images),
        "max_images must be 1..=4096"
    );
    let image = files.select_image(selector)?;
    let layout = files.layout(image.index)?;
    let address = target_address(files, &layout, target)?;
    let install = layout.install_name.clone().or(layout.path.clone());
    // The inventory bounds the image count before any layout is read.
    let count = files.inventory().map_or(0, |images| images.len() as u64);
    // Images reach the target's library directly or through umbrellas that
    // re-export it (libSystem re-exports libsystem_kernel), so a caller
    // links any library of the re-export closure.
    let (linked, closure_complete) = if cross_image {
        let libraries: Vec<_> = (0..count)
            .map(|index| {
                files.layout(index).ok().map(|caller| {
                    (
                        caller.install_name.clone().or(caller.path.clone()),
                        caller
                            .dylibs
                            .iter()
                            .filter(|dylib| dylib.command == "reexport")
                            .map(|dylib| dylib.name.clone())
                            .collect::<Vec<_>>(),
                    )
                })
            })
            .collect();
        let complete = count == files.image_count() && libraries.iter().all(Option::is_some);
        let libraries: Vec<_> = libraries.into_iter().flatten().collect();
        (reexport_closure(install.as_deref(), &libraries), complete)
    } else {
        (HashSet::new(), true)
    };
    let mut rows = Vec::new();
    let mut complete = closure_complete;
    let mut scanned = 0;
    let mut next_cursor = None;
    // Scan order: the target's image first, then every other image by
    // index; computed per position so a huge image count allocates nothing.
    let total = if cross_image { count.max(1) } else { 1 };
    let order = |position: u64| match position.checked_sub(1) {
        None => image.index,
        Some(other) if other >= image.index => other + 1,
        Some(other) => other,
    };
    for position in cursor..total {
        if scanned >= max_images {
            next_cursor = Some(position);
            break;
        }
        let index = order(position);
        let Ok(caller) = files.layout(index) else {
            complete = false;
            continue;
        };
        if index != image.index
            && !caller
                .dylibs
                .iter()
                .any(|dylib| linked.contains(&dylib.name))
        {
            continue;
        }
        scanned += 1;
        // Stubs of the caller image that lead to the target.
        let mut via: HashSet<u64> = HashSet::new();
        if index != image.index {
            let (stubs, _) = dyld_code::image_stubs(files, &caller, 1 << 16)?;
            via.extend(
                stubs
                    .iter()
                    .filter(|stub| stub.final_address == address)
                    .map(|stub| stub.address),
            );
        }
        let entries = dyld_code::function_entries(files, &caller)?;
        let names = files.image_symbols(index)?;
        let mut sites = Vec::new();
        complete &= dyld_code::scan_code(files, &caller, |fact| {
            if let CodeFact::Branch { site, target, call } = fact {
                let direct = target == address;
                let resolved = direct
                    || via.contains(&target)
                    || (!caller.contains(target)
                        && dyld_code::resolve_target(files, target)
                            .is_ok_and(|r| r.final_address == address));
                if resolved {
                    sites.push((site, call, direct, via.contains(&target)));
                }
            }
            sites.len() < 1 << 16
        })?;
        for (site, call, direct, through_stub) in sites {
            if rows.len() >= limit {
                complete = false;
                break;
            }
            let function = dyld_code::containing(&entries, site);
            rows.push(json!({
                "site": hex(site),
                "kind": if call { "call" } else { "jump" },
                "image": caller.basename(),
                "image_index": caller.index,
                "function": function.map(hex),
                "function_name": function.and_then(|f| names.name_at(f)).map(|n| n.name.clone()),
                "via": if direct { "direct" } else if through_stub { "image_stub" } else { "stub_or_island" },
                "evidence": if direct { "observed" } else { "inferred" },
            }));
        }
    }
    Ok(json!({
        "status": status_of(complete && next_cursor.is_none()),
        "target": hex(address),
        "target_image": image_brief(&layout),
        "images_scanned": scanned,
        "callers": rows,
        "next_cursor": next_cursor,
        "note": if cross_image { "Cross-image callers are found by scanning images that link the target's install name or a library re-exporting it; pass next_cursor to continue." } else { "Pass cross_image to scan dependent images." },
    }))
}

/// The install names through which an image can bind to `target`: the
/// target itself and every library that re-exports a member of the set,
/// transitively. `libraries` holds each image's install name and the
/// libraries it re-exports (`LC_REEXPORT_DYLIB`).
pub fn reexport_closure(
    target: Option<&str>,
    libraries: &[(Option<String>, Vec<String>)],
) -> HashSet<String> {
    let mut closure = HashSet::new();
    let Some(target) = target else {
        return closure;
    };
    closure.insert(target.to_owned());
    // Each pass adds at least one library or ends, so the loop is bounded
    // by the number of libraries.
    loop {
        let before = closure.len();
        for (install, reexports) in libraries {
            if let Some(install) = install
                && !closure.contains(install)
                && reexports.iter().any(|name| closure.contains(name))
            {
                closure.insert(install.clone());
            }
        }
        if closure.len() == before {
            return closure;
        }
    }
}

/// Calls made by the function containing `function` (name or address),
/// with each target resolved through stubs to its image and symbol.
pub fn callees(files: &DyldFiles, selector: &str, function: &str, limit: usize) -> Result<Value> {
    check_page(limit)?;
    let image = files.select_image(selector)?;
    let layout = files.layout(image.index)?;
    let address = target_address(files, &layout, function)?;
    let entries = dyld_code::function_entries(files, &layout)?;
    let start = dyld_code::containing(&entries, address).unwrap_or(address);
    let end = entries
        .iter()
        .copied()
        .find(|entry| *entry > start)
        .unwrap_or(u64::MAX);
    let mut targets = BTreeMap::new();
    // One more call than the page holds tells a full page from a cut one.
    let mut truncated = false;
    let scanned = dyld_code::scan_code(files, &layout, |fact| {
        if let CodeFact::Branch { site, target, call } = fact
            && (start..end).contains(&site)
            && (call || !(start..end).contains(&target))
        {
            if targets.len() >= limit && !targets.contains_key(&site) {
                truncated = true;
                return false;
            }
            targets.entry(site).or_insert((target, call));
        }
        true
    })?;
    let mut rows = Vec::new();
    for (site, (target, call)) in targets {
        let resolved = dyld_code::resolve_target(files, target)?;
        rows.push(json!({
            "site": hex(site),
            "kind": if call { "call" } else { "tail_jump" },
            "target": resolved,
        }));
    }
    let names = files.image_symbols(image.index)?;
    Ok(json!({
        "status": status_of(scanned && !truncated),
        "truncated": truncated,
        "image": image_brief(&layout),
        "function": hex(start),
        "function_name": names.name_at(start).map(|n| n.name.clone()),
        "end": (end != u64::MAX).then(|| hex(end)),
        "calls": rows,
    }))
}

/// Strings in an image's C-string sections and the functions that form
/// their addresses.
pub fn strings(files: &DyldFiles, selector: &str, text: &str, limit: usize) -> Result<Value> {
    check_page(limit)?;
    ensure!(
        !text.is_empty() && text.len() <= 512,
        "text must be 1..=512 bytes"
    );
    let image = files.select_image(selector)?;
    let layout = files.layout(image.index)?;
    let mut found = Vec::new();
    let mut complete = true;
    for section in layout.sections.iter().filter(|s| {
        s.kind() == S_CSTRING_LITERALS || s.name.contains("string") || s.name == "__objc_methname"
    }) {
        if section.size > MAX_STRING_SECTION {
            complete = false;
            continue;
        }
        let bytes = files.read_vm_vec(section.address, section.size as usize)?;
        let mut start = 0;
        for (index, byte) in bytes.iter().enumerate() {
            if *byte != 0 {
                continue;
            }
            if index > start
                && let Ok(string) = std::str::from_utf8(&bytes[start..index])
                && string.contains(text)
            {
                found.push((section.address + start as u64, string.to_owned()));
                if found.len() >= MAX_STRING_MATCHES {
                    complete = false;
                    break;
                }
            }
            start = index + 1;
        }
    }
    let wanted: HashSet<u64> = found.iter().map(|(address, _)| *address).collect();
    let mut references: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    if !wanted.is_empty() {
        complete &= dyld_code::scan_code(files, &layout, |fact| {
            if let CodeFact::Reference { site, target } = fact
                && wanted.contains(&target)
            {
                references.entry(target).or_default().push(site);
            }
            true
        })?;
    }
    let entries = dyld_code::function_entries(files, &layout)?;
    let names = files.image_symbols(image.index)?;
    let rows: Vec<_> = found
        .iter()
        .take(limit)
        .map(|(address, string)| {
            let refs: Vec<_> = references
                .get(address)
                .map(|sites| sites.iter().take(64).collect())
                .unwrap_or_default();
            json!({
                "address": hex(*address),
                "string": string,
                "references": refs.iter().map(|site| {
                    let function = dyld_code::containing(&entries, **site);
                    json!({
                        "site": hex(**site),
                        "function": function.map(hex),
                        "function_name": function.and_then(|f| names.name_at(f)).map(|n| n.name.clone()),
                        "evidence": "inferred",
                    })
                }).collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(json!({
        "status": status_of(complete),
        "image": image_brief(&layout),
        "total": found.len(),
        "strings": rows,
    }))
}

/// Stubs of an image and where each leads.
pub fn stubs(files: &DyldFiles, selector: &str, offset: usize, limit: usize) -> Result<Value> {
    check_page(limit)?;
    let image = files.select_image(selector)?;
    let layout = files.layout(image.index)?;
    let (rows, complete) = dyld_code::image_stubs(files, &layout, offset + limit)?;
    let total = rows.len();
    Ok(json!({
        "status": status_of(complete),
        "image": image_brief(&layout),
        "stubs": rows.into_iter().skip(offset).collect::<Vec<_>>(),
        "next_offset": (!complete && total == offset + limit).then_some(offset + limit),
    }))
}

/// ObjC metadata of an image: optimization tables, selector references,
/// and classes. A page holds `limit` of both lists from `offset` on. The status
/// is about what the page shows: it is partial if a name on it, a symbol of the
/// image or the optimization tables could not be read.
pub fn objc(files: &DyldFiles, selector: &str, offset: usize, limit: usize) -> Result<Value> {
    check_page(limit)?;
    let image = files.select_image(selector)?;
    let layout = files.layout(image.index)?;
    let optimization = files.objc_optimization();
    let header_index = files.objc_header_infos().ok().and_then(|infos| {
        infos
            .iter()
            .find(|info| info.mach_header == layout.address)
            .map(|info| info.index)
    });
    let (selrefs, selref_total) =
        crate::dyld_objc::selector_references(files, &layout, offset, limit)?;
    let (classes, class_total) = crate::dyld_objc::class_names(files, &layout, offset, limit)?;
    let symbols = files.image_symbols(image.index)?;
    let methods = symbols
        .names
        .iter()
        .filter(|name| name.source == NameSource::ObjcMethod)
        .count();
    let complete = symbols.complete
        && optimization.is_ok()
        && selrefs.iter().all(|row| row.selector.is_some())
        && classes.iter().all(|(_, name)| name.is_some());
    let end = offset.saturating_add(limit);
    Ok(json!({
        "status": status_of(complete),
        "image": image_brief(&layout),
        "optimization": match optimization {
            Ok(value) => serde_json::to_value(value)?,
            Err(error) => json!({"status": "failed", "error": format!("{error:#}")}),
        },
        "header_info_index": header_index,
        "selector_references": selrefs,
        "selector_reference_total": selref_total,
        "classes": classes.iter().map(|(address, name)| json!({"address": hex(*address), "name": name})).collect::<Vec<_>>(),
        "class_total": class_total,
        "method_names": methods,
        "issues": symbols.issues,
        "next_offset": (end < selref_total.max(class_total)).then_some(end),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reexport_closure_follows_umbrellas_transitively_and_ends_on_cycles() {
        let kernel = "/usr/lib/system/libsystem_kernel.dylib";
        let system = "/usr/lib/libSystem.B.dylib";
        let umbrella = "/usr/lib/libUmbrella.dylib";
        let unrelated = "/usr/lib/libz.1.dylib";
        let libraries = vec![
            (Some(kernel.to_owned()), vec![]),
            // libSystem re-exports libsystem_kernel; an umbrella re-exports
            // libSystem; an unrelated library only loads libSystem (a load
            // is not a re-export) and two libraries re-export each other.
            (Some(system.to_owned()), vec![kernel.to_owned()]),
            (Some(umbrella.to_owned()), vec![system.to_owned()]),
            (Some(unrelated.to_owned()), vec![]),
            (Some("/a".to_owned()), vec!["/b".to_owned()]),
            (Some("/b".to_owned()), vec!["/a".to_owned()]),
            (None, vec![kernel.to_owned()]),
        ];
        let closure = reexport_closure(Some(kernel), &libraries);
        let mut names: Vec<_> = closure.iter().map(String::as_str).collect();
        names.sort_unstable();
        assert_eq!(names, [system, umbrella, kernel]);
        let cycle = reexport_closure(Some("/a"), &libraries);
        assert_eq!(cycle.len(), 2);
        assert!(reexport_closure(None, &libraries).is_empty());
    }
}
