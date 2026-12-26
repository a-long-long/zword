//! Objective-C and Swift metadata of an opened image, and the bounded,
//! paged answers of the `metadata` agent query (CLI `zword metadata`, MCP
//! tool `metadata`).
//!
//! Every answer labels what is observed (names, selectors, type encodings,
//! method and ivar tables, Swift descriptors: bytes of the image read by
//! the layouts of the runtimes) and what is inferred (that an IMP or a
//! Swift access function starts a function whose extent discovery infers;
//! which code sends a selector, which comes from the reference index).

use std::collections::HashSet;
use std::sync::{Arc, Mutex, OnceLock};

use anyhow::{Result, ensure};
use serde_json::{Value, json};

use crate::demangle_swift::{self, Demangled};
use crate::image::Image;
use crate::macho_meta::{MachoMeta, MetaStatus, pointer_source};
use crate::objc::{self, ClassTarget, ObjcClass, ObjcMetadata, ObjcMethod};
use crate::swift::{self, SwiftMetadata};

pub const DEFAULT_LIMIT: usize = 32;
pub const MAX_LIMIT: usize = 256;
/// Longest header-and-load-commands area read.
const MAX_HEADER_BYTES: usize = 1024 * 1024;
/// Parsed images one process keeps.
const MAX_CACHED: usize = 4;

/// The metadata of one image.
pub struct ImageMetadata {
    pub meta: MachoMeta,
    pub objc: ObjcMetadata,
    pub swift: SwiftMetadata,
}

/// Which runtime's metadata names a function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedBy {
    Objc,
    Swift,
}

impl ImageMetadata {
    /// Functions the runtime metadata names, by address: Objective-C method
    /// IMPs and `objc_msgSend$sel` stubs, then Swift type metadata access
    /// functions and the Swift entry point at addresses Objective-C does
    /// not name. Only addresses inside an instruction section are kept.
    pub fn named_functions(&self) -> Vec<(u64, String, NamedBy)> {
        let mut out: Vec<(u64, String, NamedBy)> = self
            .objc
            .method_functions(&self.meta)
            .into_iter()
            .map(|(address, name)| (address, name, NamedBy::Objc))
            .collect();
        let objc: std::collections::HashSet<u64> = out.iter().map(|row| row.0).collect();
        let code = |address: u64| {
            self.meta.sections.iter().any(|section| {
                section.flags & 0x8000_0400 != 0
                    && address >= section.address
                    && address - section.address < section.size
            })
        };
        for (address, name) in self.swift.named_functions() {
            if code(address) && !objc.contains(&address) {
                out.push((address, name, NamedBy::Swift));
            }
        }
        out.sort_by_key(|row| row.0);
        out
    }
}

fn hex(address: u64) -> String {
    format!("0x{address:x}")
}

/// Read the metadata of a Mach-O image. `Ok(None)` for other formats.
pub fn read_image(image: &Image) -> Result<Option<ImageMetadata>, String> {
    // A dyld cache view reads its pointers through the cache slide info.
    if let Some(result) = crate::dyld_meta::read_image(image) {
        return result;
    }
    if image.info.format != "macho" {
        return Ok(None);
    }
    let header_segment = image
        .info
        .segments
        .iter()
        .filter(|segment| segment.file_size > 0)
        .min_by_key(|segment| segment.file_offset)
        .ok_or("the image has no file-backed segment")?;
    let base = header_segment.address;
    let read = |address: u64, length: usize| -> Option<Vec<u8>> {
        image
            .read_mapped_bytes(address, length)
            .ok()
            .map(|mapped| mapped.bytes)
    };
    let first = read(base, 32).ok_or("the Mach-O header is not readable")?;
    let commands = u32::from_le_bytes(first[20..24].try_into().unwrap_or([0; 4])) as usize;
    ensure_size(32 + commands)?;
    let mut header = Vec::with_capacity(32 + commands);
    while header.len() < 32 + commands {
        let length = (32 + commands - header.len()).min(4096);
        let chunk =
            read(base + header.len() as u64, length).ok_or("load commands are not readable")?;
        header.extend_from_slice(&chunk);
    }
    let mut reader = |address: u64, length: usize| read(address, length);
    let meta = MachoMeta::parse(&header, &mut reader)?;
    let fixups = image.macho_fixups();
    let pointers = pointer_source(&meta, fixups.as_deref());
    let objc = objc::parse(&meta, pointers.as_ref());
    let swift = swift::parse(&meta, pointers.as_ref());
    drop(pointers);
    Ok(Some(ImageMetadata { meta, objc, swift }))
}

fn ensure_size(size: usize) -> Result<(), String> {
    if size > MAX_HEADER_BYTES {
        return Err("Mach-O load commands exceed the metadata limit".into());
    }
    Ok(())
}

type Cached = (String, Arc<Result<Option<ImageMetadata>, String>>);

/// The metadata of a stored binary, parsed once per process.
pub fn for_binary(binary_id: &str, image: &Image) -> Arc<Result<Option<ImageMetadata>, String>> {
    static CACHE: OnceLock<Mutex<Vec<Cached>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(Vec::new()));
    if let Some((_, hit)) = cache
        .lock()
        .unwrap_or_else(|error| error.into_inner())
        .iter()
        .find(|(id, _)| id == binary_id)
    {
        return hit.clone();
    }
    let parsed = Arc::new(read_image(image));
    let mut cache = cache.lock().unwrap_or_else(|error| error.into_inner());
    if cache.len() >= MAX_CACHED {
        cache.remove(0);
    }
    cache.push((binary_id.to_owned(), parsed.clone()));
    parsed
}

/// One `metadata` request.
#[derive(Debug, Clone, Default)]
pub struct Request {
    /// summary, classes, class, categories, protocols, protocol, selectors, imp,
    /// senders, swift_types, swift_type, swift_protocols,
    /// swift_conformances, demangle.
    pub kind: String,
    /// The class, method (`-[Class sel]`), selector, Swift type or symbol
    /// the kind asks about.
    pub name: Option<String>,
    /// Case-insensitive substring filter for list kinds.
    pub filter: Option<String>,
    pub offset: usize,
    pub limit: usize,
    /// Methods shown per `classes` row. Defaults to three. Zero requests
    /// the compact class rows with counts only.
    pub methods: Option<usize>,
}

const DEFAULT_SAMPLE_METHODS: usize = 3;
const MAX_SAMPLE_METHODS: usize = 32;
const MAX_SAMPLE_SELECTOR_BYTES: usize = 256;

pub const KINDS: &[&str] = &[
    "summary",
    "classes",
    "class",
    "categories",
    "protocols",
    "protocol",
    "selectors",
    "imp",
    "senders",
    "swift_types",
    "swift_type",
    "swift_protocols",
    "swift_conformances",
    "demangle",
];

const PROVENANCE: &str = "Observed: names, selectors, type encodings, method/ivar/property/protocol tables, class and super references and Swift descriptors, read from the image by the objc4 and Swift ABI layouts. Inferred: that a method IMP or Swift access function starts a function (its extent comes from discovery) and which code sends a selector (from the reference index).";

fn status_name(status: Option<MetaStatus>) -> Value {
    match status {
        Some(status) => json!(status),
        None => json!("absent"),
    }
}

fn matches(filter: Option<&str>, text: &str) -> bool {
    filter.is_none_or(|filter| text.to_lowercase().contains(&filter.to_lowercase()))
}

fn page<T>(rows: &[T], offset: usize, limit: usize) -> (&[T], Option<usize>) {
    let start = offset.min(rows.len());
    let end = start.saturating_add(limit).min(rows.len());
    (&rows[start..end], (end < rows.len()).then_some(end))
}

/// Nested lists kept per answer row (ivars, properties, protocols, method
/// selectors, Swift fields and vtables): one record of a hostile image
/// cannot make an answer unbounded.
pub const MAX_NESTED_ROWS: usize = MAX_LIMIT;
/// Truncation notes kept per answer.
const MAX_TRUNCATION_NOTES: usize = 32;

/// Cut every array inside `value` to [`MAX_NESTED_ROWS`] rows and note each
/// cut in `truncated` as `path: full length`.
fn cap_arrays(
    value: &mut Value,
    path: &str,
    depth: usize,
    truncated: &mut serde_json::Map<String, Value>,
) {
    if depth > 8 {
        return;
    }
    match value {
        Value::Array(rows) => {
            if rows.len() > MAX_NESTED_ROWS {
                if truncated.len() < MAX_TRUNCATION_NOTES {
                    truncated.insert(path.to_owned(), json!(rows.len()));
                }
                rows.truncate(MAX_NESTED_ROWS);
            }
            for (index, row) in rows.iter_mut().enumerate() {
                cap_arrays(row, &format!("{path}[{index}]"), depth + 1, truncated);
            }
        }
        Value::Object(fields) => {
            for (key, field) in fields.iter_mut() {
                let child = if path.is_empty() {
                    key.clone()
                } else {
                    format!("{path}.{key}")
                };
                cap_arrays(field, &child, depth + 1, truncated);
            }
        }
        _ => {}
    }
}

fn target_json(target: &ClassTarget) -> Value {
    match target {
        ClassTarget::Local { address, name } => {
            json!({"kind": "local", "address": hex(*address), "name": name})
        }
        ClassTarget::OtherImage { address, name } => {
            json!({"kind": "other_image", "address": hex(*address), "name": name})
        }
        ClassTarget::Imported { symbol, name } => {
            json!({"kind": "imported", "symbol": symbol, "name": name})
        }
        ClassTarget::Null => json!({"kind": "none"}),
        ClassTarget::Unresolved { reason } => json!({"kind": "unresolved", "reason": reason}),
    }
}

fn method_json(class: &str, category: Option<&str>, is_class: bool, method: &ObjcMethod) -> Value {
    json!({
        "name": objc::method_name(class, category, is_class, &method.selector),
        "selector": method.selector,
        "imp": method.imp.map(hex),
        "types": method.types,
        "signature": method.signature,
    })
}

fn own_methods(class: &ObjcClass) -> impl Iterator<Item = (bool, &ObjcMethod)> {
    class
        .methods
        .instance
        .iter()
        .map(|method| (false, method))
        .chain(class.methods.class.iter().map(|method| (true, method)))
}

fn method_sample(is_class: bool, method: &ObjcMethod) -> Value {
    let end = method
        .selector
        .floor_char_boundary(MAX_SAMPLE_SELECTOR_BYTES);
    let mut row = json!({
        "selector": &method.selector[..end],
        "imp": method.imp.map(hex),
    });
    if is_class {
        row["class_method"] = json!(true);
    }
    if end < method.selector.len() {
        row["selector_truncated"] = json!(true);
    }
    row
}

fn class_row(class: &ObjcClass) -> Value {
    json!({
        "name": class.name,
        "address": hex(class.address),
        "superclass": class.superclass.name(),
        "instance_methods": class.methods.instance.len(),
        "class_methods": class.methods.class.len(),
        "ivars": class.ivars.len(),
        "properties": class.properties.len(),
        "protocols": class.protocols.len(),
        "swift_class": class.swift,
        "status": class.status,
    })
}

/// Parse `-[Class sel]`, `+[Class sel]` or `-[Class(Category) sel]`.
pub fn parse_method_name(text: &str) -> Option<(bool, &str, Option<&str>, &str)> {
    let is_class = match text.as_bytes().first()? {
        b'-' => false,
        b'+' => true,
        _ => return None,
    };
    let inner = text.get(1..)?.strip_prefix('[')?.strip_suffix(']')?;
    let (owner, selector) = inner.split_once(' ')?;
    let (class, category) = match owner.split_once('(') {
        Some((class, rest)) => (class, Some(rest.strip_suffix(')')?)),
        None => (owner, None),
    };
    Some((is_class, class, category, selector))
}

/// Answer a request from the metadata of one image. `binary_id` is echoed.
pub fn answer(binary_id: &str, md: &ImageMetadata, request: &Request) -> Result<Value> {
    ensure!(
        (1..=MAX_LIMIT).contains(&request.limit),
        "limit must be between 1 and {MAX_LIMIT}"
    );
    let objc = &md.objc;
    let swift = &md.swift;
    let filter = request.filter.as_deref();
    let (offset, limit) = (request.offset, request.limit);
    let name = request.name.as_deref();
    let need_name = || -> Result<&str> {
        name.ok_or_else(|| anyhow::anyhow!("kind {} needs --name", request.kind))
    };
    let mut out = json!({
        "binary_id": binary_id,
        "kind": request.kind,
        "architecture": md.meta.architecture(),
        "objc_status": status_name(objc.status),
        "swift_status": status_name(swift.status),
        "pointer_decoding": objc.pointers,
        "provenance": PROVENANCE,
    });
    match request.kind.as_str() {
        "summary" => {
            out["objc"] = json!({
                "classes": objc.classes.len(),
                "categories": objc.categories.len(),
                "protocols": objc.protocols.len(),
                "selector_references": objc.selrefs.len(),
                "class_references": objc.classrefs.len(),
                "super_references": objc.superrefs.len(),
                "msgsend_stubs": objc.stubs.len(),
                "methods": objc.classes.iter().map(|c| c.methods.instance.len() + c.methods.class.len()).sum::<usize>()
                    + objc.categories.iter().map(|c| c.methods.instance.len() + c.methods.class.len()).sum::<usize>(),
                "declared_list_entries": objc.declared,
                "image_info": objc.image_info,
                "warnings": objc.warnings.iter().take(16).collect::<Vec<_>>(),
            });
            out["swift"] = json!({
                "types": swift.types.len(),
                "protocols": swift.protocols.len(),
                "conformances": swift.conformances.len(),
                "associated_type_records": swift.associated_types.len(),
                "builtin_types": swift.builtin_types.len(),
                "capture_descriptors": swift.captures.len(),
                "accessible_functions": swift.accessible_functions.len(),
                "multi_payload_enums": swift.multi_payload_enums.len(),
                "sections": swift.sections,
                "entry_point": swift.entry_point.map(hex),
                "warnings": swift.warnings.iter().take(16).collect::<Vec<_>>(),
            });
            out["status"] = json!("complete");
            out["next"] = json!(
                "kind classes|categories|protocols|selectors|swift_types|swift_protocols|swift_conformances lists; class|protocol|swift_type shows one; imp finds -[Class sel]; senders finds the code sending a selector; demangle decodes a Swift symbol."
            );
        }
        "classes" => {
            let sample = request.methods.unwrap_or(DEFAULT_SAMPLE_METHODS);
            ensure!(
                sample <= MAX_SAMPLE_METHODS,
                "methods must be between 0 and {MAX_SAMPLE_METHODS}"
            );
            let rows: Vec<&ObjcClass> = objc
                .classes
                .iter()
                .filter(|c| matches(filter, c.name.as_deref().unwrap_or("")))
                .collect();
            // A larger sample returns fewer classes per page. The default
            // sample still allows the full class-page limit.
            let limit = limit.min(MAX_LIMIT * DEFAULT_SAMPLE_METHODS / sample.max(1));
            let (shown, next) = page(&rows, offset, limit);
            out["total"] = json!(rows.len());
            out["next_offset"] = json!(next);
            if sample == 0 {
                out["classes"] = shown.iter().map(|c| class_row(c)).collect();
            } else {
                let category_owners: HashSet<&str> = objc
                    .categories
                    .iter()
                    .filter(|c| !c.methods.instance.is_empty() || !c.methods.class.is_empty())
                    .filter_map(|c| c.class.name())
                    .collect();
                // Class detail selects the first class by name. Offer a
                // continuation only where it names this same class.
                let mut seen_names: HashSet<&str> = rows[..offset.min(rows.len())]
                    .iter()
                    .filter_map(|c| c.name.as_deref())
                    .collect();
                out["classes"] = shown
                    .iter()
                    .map(|class| {
                        let mut row = class_row(class);
                        let methods: Vec<_> = own_methods(class)
                            .take(sample)
                            .map(|(is_class, method)| method_sample(is_class, method))
                            .collect();
                        let own_count = class.methods.instance.len() + class.methods.class.len();
                        if class.name.as_deref().is_some_and(|name| {
                            !name.is_empty()
                                && seen_names.insert(name)
                                && (methods.len() < own_count || category_owners.contains(name))
                        }) {
                            row["methods_next_offset"] = json!(methods.len());
                        }
                        row["methods"] = json!(methods);
                        row
                    })
                    .collect();
                out["methods_note"] = json!(
                    "Samples contain the class's observed methods. Use kind class with the same \
                     name and methods_next_offset to continue through its methods and categories."
                );
            }
            out["status"] = json!("complete");
        }
        "class" => {
            let wanted = need_name()?;
            let Some(class) = objc
                .classes
                .iter()
                .find(|c| c.name.as_deref() == Some(wanted))
            else {
                out["status"] = json!("not_found");
                out["message"] = json!(format!("no class named {wanted} in the class lists"));
                return Ok(out);
            };
            let mut methods: Vec<Value> = own_methods(class)
                .map(|(is_class, method)| method_json(wanted, None, is_class, method))
                .collect();
            let categories: Vec<Value> = objc
                .categories
                .iter()
                .filter(|c| c.class.name() == Some(wanted))
                .flat_map(|c| {
                    let label = c.name.as_deref();
                    c.methods
                        .instance
                        .iter()
                        .map(move |m| method_json(wanted, label, false, m))
                        .chain(
                            c.methods
                                .class
                                .iter()
                                .map(move |m| method_json(wanted, label, true, m)),
                        )
                })
                .collect();
            methods.extend(categories);
            let (shown, next) = page(&methods, offset, limit);
            let (chain, cycle) = objc.superclass_chain(class.address);
            out["class"] = json!({
                "name": class.name,
                "address": hex(class.address),
                "metaclass": class.metaclass.map(hex),
                "superclass": target_json(&class.superclass),
                "superclass_chain": chain,
                "superclass_cycle": cycle,
                "swift_class": class.swift,
                "root": class.root,
                "instance_size": class.instance_size,
                "ro_flags": class.ro_flags,
                "relative_method_lists": class.relative_methods,
                "protocols": class.protocols,
                "ivars": class.ivars.iter().map(|ivar| json!({
                    "name": ivar.name,
                    "type": ivar.decoded_type.as_deref().or(ivar.types.as_deref()),
                    "encoding": ivar.types,
                    "offset": ivar.offset,
                    "offset_variable": ivar.offset_slot.map(hex),
                    "size": ivar.size,
                })).collect::<Vec<_>>(),
                "properties": class.properties,
                "class_properties": class.class_properties,
                "status": class.status,
                "problems": class.problems,
            });
            if class.method_lists_of_other_images != 0 {
                out["class"]["method_lists_of_other_images"] =
                    json!(class.method_lists_of_other_images);
            }
            out["methods_total"] = json!(methods.len());
            out["methods"] = json!(shown);
            out["next_offset"] = json!(next);
            out["status"] = json!(if class.status == MetaStatus::Complete {
                "complete"
            } else {
                "partial"
            });
        }
        "categories" => {
            let rows: Vec<Value> = objc
                .categories
                .iter()
                .filter(|c| matches(filter, &format!("{}({})", c.class.name().unwrap_or("?"), c.name.as_deref().unwrap_or(""))))
                .map(|c| {
                    let class = c.class.name().unwrap_or("?");
                    let label = c.name.as_deref();
                    json!({
                        "name": c.name,
                        "address": hex(c.address),
                        "class": target_json(&c.class),
                        "methods": c.methods.instance.iter().map(|m| method_json(class, label, false, m))
                            .chain(c.methods.class.iter().map(|m| method_json(class, label, true, m)))
                            .take(MAX_LIMIT)
                            .collect::<Vec<_>>(),
                        "protocols": c.protocols,
                        "properties": c.properties,
                        "status": c.status,
                        "problems": c.problems,
                    })
                })
                .collect();
            let (shown, next) = page(&rows, offset, limit);
            out["total"] = json!(rows.len());
            out["categories"] = json!(shown);
            out["next_offset"] = json!(next);
            out["status"] = json!("complete");
        }
        "protocols" => {
            let rows: Vec<Value> = objc
                .protocols
                .iter()
                .filter(|p| matches(filter, p.name.as_deref().unwrap_or("")))
                .map(|p| json!({
                    "name": p.name,
                    "address": hex(p.address),
                    "protocols": p.protocols,
                    "required_instance": p.required.instance.iter().map(|m| &m.selector).collect::<Vec<_>>(),
                    "required_class": p.required.class.iter().map(|m| &m.selector).collect::<Vec<_>>(),
                    "optional_instance": p.optional.instance.iter().map(|m| &m.selector).collect::<Vec<_>>(),
                    "optional_class": p.optional.class.iter().map(|m| &m.selector).collect::<Vec<_>>(),
                    "status": p.status,
                }))
                .collect();
            let (shown, next) = page(&rows, offset, limit);
            out["total"] = json!(rows.len());
            out["protocols"] = json!(shown);
            out["next_offset"] = json!(next);
            out["status"] = json!("complete");
        }
        "protocol" => {
            let wanted = need_name()?;
            let Some(protocol) = objc
                .protocols
                .iter()
                .find(|p| p.name.as_deref() == Some(wanted))
            else {
                out["status"] = json!("not_found");
                out["message"] = json!(format!("no protocol named {wanted} in the protocol lists"));
                return Ok(out);
            };
            let groups = [
                (true, false, &protocol.required.instance),
                (true, true, &protocol.required.class),
                (false, false, &protocol.optional.instance),
                (false, true, &protocol.optional.class),
            ];
            let methods_total: usize = groups.iter().map(|(_, _, list)| list.len()).sum();
            let methods: Vec<Value> = groups
                .into_iter()
                .flat_map(|(required, class_method, list)| {
                    list.iter()
                        .map(move |method| (required, class_method, method))
                })
                .skip(offset)
                .take(limit)
                .map(|(required, class_method, method)| {
                    json!({
                        "selector": method.selector,
                        "types": method.types,
                        "extended_types": method.extended_types,
                        "signature": method.signature,
                        "required": required,
                        "class_method": class_method,
                    })
                })
                .collect();
            let end = offset.min(methods_total) + methods.len();
            out["protocol"] = json!({
                "name": protocol.name,
                "address": hex(protocol.address),
                "protocols": protocol.protocols,
                "properties": protocol.properties,
                "flags": protocol.flags,
                "status": protocol.status,
                "problems": protocol.problems,
            });
            out["methods_total"] = json!(methods_total);
            out["methods"] = json!(methods);
            out["next_offset"] = json!((end < methods_total).then_some(end));
            out["status"] = json!(protocol.status);
        }
        "selectors" => {
            let rows: Vec<Value> = objc
                .selrefs
                .iter()
                .filter(|(_, s)| matches(filter, s))
                .map(|(slot, s)| json!({"selector": s, "selector_reference": hex(*slot), "arguments": crate::objc_types::selector_arguments(s)}))
                .collect();
            let (shown, next) = page(&rows, offset, limit);
            out["total"] = json!(rows.len());
            out["selectors"] = json!(shown);
            out["next_offset"] = json!(next);
            out["status"] = json!("complete");
        }
        "imp" => {
            let wanted = need_name()?;
            let Some((is_class, class, category, selector)) = parse_method_name(wanted) else {
                out["status"] = json!("invalid");
                out["message"] = json!(
                    "name must look like -[Class selector], +[Class selector] or -[Class(Category) selector]"
                );
                return Ok(out);
            };
            let mut found = Vec::new();
            for c in objc
                .classes
                .iter()
                .filter(|c| c.name.as_deref() == Some(class) && category.is_none())
            {
                let list = if is_class {
                    &c.methods.class
                } else {
                    &c.methods.instance
                };
                found.extend(
                    list.iter()
                        .filter(|m| m.selector == selector)
                        .map(|m| method_json(class, None, is_class, m)),
                );
            }
            for c in objc.categories.iter().filter(|c| {
                c.class.name() == Some(class)
                    && (category.is_none() || c.name.as_deref() == category)
            }) {
                let list = if is_class {
                    &c.methods.class
                } else {
                    &c.methods.instance
                };
                found.extend(
                    list.iter()
                        .filter(|m| m.selector == selector)
                        .map(|m| method_json(class, c.name.as_deref(), is_class, m)),
                );
            }
            out["status"] = json!(if found.is_empty() {
                "not_found"
            } else {
                "complete"
            });
            out["implementations"] = json!(found);
        }
        "senders" => {
            let wanted = need_name()?;
            let slots: Vec<String> = objc
                .selrefs
                .iter()
                .filter(|(_, s)| s.as_str() == wanted)
                .map(|(a, _)| hex(*a))
                .collect();
            let stubs: Vec<String> = objc
                .stubs
                .iter()
                .filter(|s| s.selector.as_deref() == Some(wanted))
                .map(|s| hex(s.address))
                .collect();
            let class_methods = objc.classes.iter().flat_map(|c| {
                let name = c.name.as_deref().unwrap_or("?");
                c.methods
                    .instance
                    .iter()
                    .map(move |m| (name, None, false, m))
                    .chain(c.methods.class.iter().map(move |m| (name, None, true, m)))
            });
            // Category methods implement the selector too.
            let category_methods = objc.categories.iter().flat_map(|c| {
                let name = c.class.name().unwrap_or("?");
                let label = c.name.as_deref();
                c.methods
                    .instance
                    .iter()
                    .map(move |m| (name, label, false, m))
                    .chain(c.methods.class.iter().map(move |m| (name, label, true, m)))
            });
            let implementations: Vec<Value> = class_methods
                .chain(category_methods)
                .filter(|(_, _, _, m)| m.selector == wanted)
                .map(|(name, label, is_class, m)| method_json(name, label, is_class, m))
                .take(MAX_LIMIT)
                .collect();
            out["selector"] = json!(wanted);
            out["selector_references"] = json!(slots);
            out["msgsend_stubs"] = json!(stubs);
            out["implementations"] = json!(implementations);
            out["status"] = json!(if slots.is_empty() && stubs.is_empty() {
                "not_found"
            } else {
                "complete"
            });
        }
        "swift_types" => {
            let rows: Vec<Value> = swift
                .types
                .iter()
                .filter(|t| {
                    matches(
                        filter,
                        t.qualified_name
                            .as_deref()
                            .or(t.name.as_deref())
                            .unwrap_or(""),
                    )
                })
                .map(|t| {
                    json!({
                        "name": t.qualified_name.as_deref().or(t.name.as_deref()),
                        "kind": t.kind,
                        "descriptor": hex(t.address),
                        "generic": t.generic,
                        "fields": t.fields.len(),
                        "vtable_entries": t.vtable.len(),
                        "access_function": t.access_function.map(hex),
                        "status": t.status,
                    })
                })
                .collect();
            let (shown, next) = page(&rows, offset, limit);
            out["total"] = json!(rows.len());
            out["types"] = json!(shown);
            out["next_offset"] = json!(next);
            out["status"] = json!("complete");
        }
        "swift_type" => {
            let wanted = need_name()?;
            let found = swift.types.iter().find(|t| {
                t.qualified_name.as_deref() == Some(wanted) || t.name.as_deref() == Some(wanted)
            });
            match found {
                Some(t) => {
                    let mut value = serde_json::to_value(t)?;
                    value["descriptor"] = json!(hex(t.address));
                    value["access_function"] = json!(t.access_function.map(hex));
                    if let Some(rows) = value["vtable"].as_array_mut() {
                        for (row, method) in rows.iter_mut().zip(&t.vtable) {
                            row["implementation"] = json!(method.implementation.map(hex));
                        }
                    }
                    let conformances: Vec<&str> = swift
                        .conformances
                        .iter()
                        .filter(|c| c.conforming_type.as_deref() == t.qualified_name.as_deref())
                        .filter_map(|c| c.protocol.as_deref())
                        .collect();
                    value["conformances"] = json!(conformances);
                    out["type"] = value;
                    out["status"] = json!(if t.status == MetaStatus::Complete {
                        "complete"
                    } else {
                        "partial"
                    });
                }
                None => {
                    out["status"] = json!("not_found");
                    out["message"] =
                        json!(format!("no Swift type named {wanted} in __swift5_types"));
                }
            }
        }
        "swift_protocols" => {
            let rows: Vec<&swift::SwiftProtocol> = swift
                .protocols
                .iter()
                .filter(|p| matches(filter, p.qualified_name.as_deref().unwrap_or("")))
                .collect();
            let (shown, next) = page(&rows, offset, limit);
            out["total"] = json!(rows.len());
            out["protocols"] = serde_json::to_value(shown)?;
            out["next_offset"] = json!(next);
            out["status"] = json!("complete");
        }
        "swift_conformances" => {
            let rows: Vec<&swift::SwiftConformance> = swift
                .conformances
                .iter()
                .filter(|c| {
                    matches(
                        filter,
                        &format!(
                            "{} : {}",
                            c.conforming_type.as_deref().unwrap_or(""),
                            c.protocol.as_deref().unwrap_or("")
                        ),
                    )
                })
                .collect();
            let (shown, next) = page(&rows, offset, limit);
            out["total"] = json!(rows.len());
            out["conformances"] = serde_json::to_value(shown)?;
            out["next_offset"] = json!(next);
            out["status"] = json!("complete");
        }
        "demangle" => {
            let wanted = need_name()?;
            let result = demangle_swift::demangle(wanted);
            out["symbol"] = json!(wanted);
            out["state"] = json!(match &result {
                Demangled::Full(_) => "demangled",
                Demangled::Partial { .. } => "partially_demangled",
                Demangled::NotSwift => "not_swift",
            });
            match result {
                Demangled::Full(text) => out["demangled"] = json!(text),
                Demangled::Partial { reason, .. } => out["reason"] = json!(reason),
                Demangled::NotSwift => {}
            }
            out["status"] = json!("complete");
        }
        other => {
            out["status"] = json!("invalid");
            out["message"] = json!(format!("unknown kind {other}; kinds: {}", KINDS.join(", ")));
        }
    }
    let mut truncated = serde_json::Map::new();
    cap_arrays(&mut out, "", 0, &mut truncated);
    if !truncated.is_empty() {
        out["truncated"] = Value::Object(truncated);
        out["truncated_note"] = json!(format!(
            "Lists inside a record are cut to {MAX_NESTED_ROWS} rows; truncated gives each cut list's full length."
        ));
    }
    let partial = matches!(objc.status, Some(MetaStatus::Partial | MetaStatus::Failed))
        || matches!(swift.status, Some(MetaStatus::Partial | MetaStatus::Failed));
    if partial && out["status"] == json!("complete") {
        out["status"] = json!("partial");
        out["note"] = json!(
            "Some metadata records were not read whole; see objc_status / swift_status and the record problems."
        );
    }
    if objc.status == Some(MetaStatus::Unsupported) && request.kind != "demangle" {
        out["status"] = json!("unsupported");
        out["message"] = json!(crate::macho_meta::CHAINED_FIXUPS_UNSUPPORTED);
    }
    Ok(out)
}

/// The answer for an image that is not Mach-O or whose metadata failed.
pub fn absent(binary_id: &str, request: &Request, error: Option<&str>) -> Value {
    if request.kind == "demangle" {
        // Demangling needs no image metadata.
        let empty = ImageMetadata {
            meta: MachoMeta::default(),
            objc: ObjcMetadata::default(),
            swift: SwiftMetadata::default(),
        };
        if let Ok(value) = answer(binary_id, &empty, request) {
            return value;
        }
    }
    match error {
        Some(error) => json!({
            "binary_id": binary_id,
            "kind": request.kind,
            "status": "failed",
            "message": error,
        }),
        None => json!({
            "binary_id": binary_id,
            "kind": request.kind,
            "status": "unsupported",
            "message": "Objective-C and Swift metadata are read from Mach-O images only",
        }),
    }
}
