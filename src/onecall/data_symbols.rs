//! Data symbols: where a named or addressed piece of data lies, whether it
//! is code, and what its bytes hold.
//!
//! `find_function` rows, `function_at` gaps and `resolve_data` share this
//! reader. Everything read from the file is observed: the stored bytes,
//! the value a loader fixup or relocation writes, the pointer
//! authentication a fixup declares, symbol sizes, and the text of a string.
//! What the bytes are taken to be (`kind`: a pointer, a string, a number)
//! and what a pointer is taken to reach (`to.kind`) are interpretations,
//! and each says on what `basis` it was made.

use std::{
    cell::OnceCell,
    collections::{BTreeMap, HashMap},
    path::PathBuf,
    sync::Arc,
};

use anyhow::Result;
use serde_json::{Value, json};

use super::{
    MAX_CANDIDATES_LISTED, Session, Subject, functions_complete, hex, index_summary, name_json,
    status_of, validate_query,
};
use crate::{
    function_index::{Containing, FunctionIndex, Name, NameKind, NameQuery},
    image::Image,
    macho_fixups::{self, FixupTable, FixupTarget, PointerAuth},
    nav_format::{self, Details},
};

/// Pointer hops followed from the first slot.
pub(super) const MAX_DEPTH: usize = 4;
/// Bytes of a string shown.
const MAX_TEXT_BYTES: usize = 256;
/// Bytes shown as hexadecimal.
const MAX_SHOWN_BYTES: usize = 32;
/// Relative relocations read to answer an ELF slot.
const MAX_ELF_RELATIVE: usize = 1 << 20;
/// Symbol rows scanned for the size of one name.
const SYMBOL_ROWS: usize = 64;

pub(super) const IMPORT_REASON: &str = "kind import is an import slot: a pointer the loader fills \
    with the imported address. It is not code. xrefs and callers accept its name.";
pub(super) const DATA_REASON: &str = "kind data names an address that no table or discovery marks \
    as a function start: a variable, constant, or pointer. It is not code; do not call it. \
    pointee shows what it holds and resolve_data reads it in full.";
pub(super) const DATA_IN_CODE_REASON: &str = "kind data names an address in executable memory \
    that no table or discovery marks as a function start (a label or embedded data). If you know \
    it starts code, pass it to decompile with assume_entry true.";
const IMPORTED_DATA_REASON: &str = "kind data names an imported variable. It is not code; do not \
    call it. Its contents are not known before the module is loaded.";
/// `pointee.kind` of an imported variable that zword gave an address.
pub(super) const IMPORTED: &str = "imported_variable";
const NO_START_REASON: &str = "No indexed function starts at this address.";

/// Which parts of a data answer are read from the file, and which are
/// interpretations of them.
pub(super) fn labels() -> Value {
    json!({
        "observed": [
            "name", "address", "section", "segment", "symbol", "declared_type", "bytes",
            "raw", "value", "via", "pac", "text", "length", "import",
        ],
        "inferred": ["kind", "decompilable", "to", "extent next_name"],
    })
}

struct SectionRange {
    start: u64,
    end: u64,
    label: String,
}

/// Where an address lies.
#[derive(Default)]
pub(super) struct Place {
    pub section: Option<String>,
    /// Exclusive end of the section, when one holds the address.
    pub section_end: Option<u64>,
    pub segment: Option<String>,
    /// A segment maps the address.
    pub mapped: bool,
    /// The file stores the byte (it is not zero-filled at load).
    pub file_backed: bool,
    pub writable: bool,
    pub executable: bool,
}

/// One pointer-sized slot as a static read observes it.
struct SlotRead {
    raw: u64,
    /// What the loader leaves in the slot, when it is known statically.
    value: Option<u64>,
    /// The pointer target (`value` without a top-byte tag).
    target: Option<u64>,
    /// How `value` was established.
    via: &'static str,
    /// A loader fixup or relocation writes a pointer here.
    written_pointer: bool,
    /// A fixup writes this plain integer, not a pointer.
    non_pointer: bool,
    auth: Option<PointerAuth>,
    import: Option<(String, Option<String>)>,
    caveat: Option<&'static str>,
}

pub(super) struct Reader<'r, 'a> {
    session: &'r Session<'a>,
    index: &'r FunctionIndex,
    image: Option<Arc<Image>>,
    snapshot: Option<PathBuf>,
    /// Why the image could not be read.
    pub unavailable: Option<String>,
    sections: Vec<SectionRange>,
    little: bool,
    width: usize,
    fixups: Option<Arc<FixupTable>>,
    /// ELF relative relocations by slot, and whether every one was read.
    relative: OnceCell<(HashMap<u64, u64>, bool)>,
    data_names: OnceCell<BTreeMap<u64, usize>>,
    import_slots: OnceCell<HashMap<u64, usize>>,
}

impl<'r, 'a> Reader<'r, 'a> {
    pub(super) fn new(session: &'r Session<'a>, index: &'r FunctionIndex) -> Self {
        let (snapshot, image, unavailable) = match session.kept_image() {
            Ok(Ok((path, image))) => (Some(path.clone()), Some(image.clone()), None),
            Ok(Err(message)) => (None, None, Some(message.clone())),
            Err(error) => (None, None, Some(format!("{error:#}"))),
        };
        let architecture = image
            .as_ref()
            .map(|image| image.info.architecture.clone())
            .unwrap_or_default();
        let mut reader = Self {
            session,
            index,
            fixups: image.as_ref().and_then(|image| image.macho_fixups()),
            image,
            snapshot,
            unavailable,
            sections: Vec::new(),
            little: true,
            width: if architecture.contains("64") { 8 } else { 4 },
            relative: OnceCell::new(),
            data_names: OnceCell::new(),
            import_slots: OnceCell::new(),
        };
        reader.read_layout();
        reader
    }

    /// Sections, byte order, and pointer width from the header tables.
    fn read_layout(&mut self) {
        if let Some(table) = &self.fixups {
            self.sections = table
                .sections
                .iter()
                .filter(|section| section.size != 0)
                .map(|section| SectionRange {
                    start: section.address,
                    end: section.address.saturating_add(section.size),
                    label: format!("{},{}", section.segment, section.name),
                })
                .collect();
        }
        let Some(snapshot) = &self.snapshot else {
            return;
        };
        let Ok(nav_format::Opened::Image(mut source, _)) =
            nav_format::open(self.session.root, snapshot)
        else {
            return;
        };
        let Ok(Some(layout)) = nav_format::parse(&mut source) else {
            return;
        };
        match &layout.details {
            Details::Elf(elf) => {
                self.little = elf.endian.little;
                self.width = if elf.is_64 { 8 } else { 4 };
                // Allocated sections, zero-filled ones (.bss) included. TLS
                // sections (SHF_TLS) hold per-thread templates whose
                // addresses overlap the sections after them.
                self.sections = elf
                    .sections
                    .iter()
                    .filter(|section| section.flags & 2 != 0 && section.flags & 0x400 == 0)
                    .filter(|section| section.address != 0)
                    .filter(|section| section.size != 0)
                    .map(|section| SectionRange {
                        start: section.address,
                        end: section.address.saturating_add(section.size),
                        label: section.name.clone(),
                    })
                    .collect();
                return;
            }
            Details::Mach(mach) => {
                self.little = mach.endian.little;
                self.width = if mach.is_64 { 8 } else { 4 };
            }
            Details::Pe | Details::Gba | Details::Dos => {}
        }
        if self.sections.is_empty() {
            self.sections = layout
                .sections
                .iter()
                .filter_map(|region| {
                    let start = region.address?;
                    Some(SectionRange {
                        start,
                        end: start.saturating_add(region.file_size),
                        label: match &region.segment {
                            Some(segment) => format!("{segment},{}", region.name),
                            None => region.name.clone(),
                        },
                    })
                })
                .collect();
        }
    }

    pub(super) fn place(&self, address: u64) -> Place {
        let section = self
            .sections
            .iter()
            .filter(|section| section.start <= address && address < section.end)
            .min_by_key(|section| section.end - section.start);
        let mut place = Place {
            section: section.map(|section| section.label.clone()),
            section_end: section.map(|section| section.end),
            ..Place::default()
        };
        if let Some(image) = &self.image
            && let Some(segment) = image.info.segments.iter().find(|segment| {
                segment.address <= address
                    && address < segment.address.saturating_add(segment.memory_size)
            })
        {
            place.segment = segment.name.clone();
            place.mapped = true;
            place.file_backed =
                address - segment.address < segment.file_size.min(segment.memory_size);
            place.writable = segment.writable;
            place.executable = segment.executable;
        }
        place
    }

    /// Whether `decompile` accepts the row, and why not.
    pub(super) fn decompilable(
        &self,
        kind: NameKind,
        address: u64,
    ) -> (bool, Option<&'static str>) {
        match kind {
            NameKind::Function | NameKind::ImportThunk => {
                if self.index.at_entry(address).is_some() {
                    (true, None)
                } else {
                    (false, Some(NO_START_REASON))
                }
            }
            NameKind::Import => (false, Some(IMPORT_REASON)),
            NameKind::Data => (
                false,
                Some(if self.in_code(address) {
                    DATA_IN_CODE_REASON
                } else if self.imported(address).is_some() {
                    IMPORTED_DATA_REASON
                } else {
                    DATA_REASON
                }),
            ),
        }
    }

    /// The imported variable that `address` is of, its address and the offset
    /// from it (`Image::imported_variable`).
    fn imported(&self, address: u64) -> Option<(&str, u64, i64)> {
        self.image.as_ref()?.imported_variable(address)
    }

    /// Whether `address` is in executable memory that holds instructions.
    /// A Mach-O executable segment also maps strings and constants
    /// (`__cstring`, `__const`), which its section attributes tell apart.
    pub(super) fn in_code(&self, address: u64) -> bool {
        let Some(image) = &self.image else {
            return false;
        };
        image.is_executable_address(address)
            && self
                .fixups
                .as_ref()
                .is_none_or(|table| table.is_instruction_address(address))
    }

    /// Add `section`, `decompilable` (with the reason when false) and, for
    /// a data row, `pointee` to a name row.
    pub(super) fn annotate_row(&self, row: &mut Value, kind: NameKind, address: u64) {
        row["section"] = json!(self.place(address).section);
        let (decompilable, reason) = self.decompilable(kind, address);
        row["decompilable"] = json!(decompilable);
        if let Some(reason) = reason {
            row["decompilable_reason"] = json!(reason);
        }
        if kind == NameKind::Data {
            row["pointee"] = self.contents(address, None, 0);
        }
    }

    /// The first data name at each address that names data. In AArch64 ELF
    /// images a mapping symbol (`$d`) is one only where there is no other.
    fn data_names(&self) -> &BTreeMap<u64, usize> {
        self.data_names.get_or_init(|| {
            let mut names = BTreeMap::new();
            let header = &self.index.header;
            let elf = header.format == "elf" && header.architecture == "aarch64";
            let marks = |ordinal| {
                elf && crate::function_index::aarch64_elf_mapping_name(
                    self.index.name(ordinal).name,
                )
            };
            for ordinal in 0..self.index.name_count() {
                let name = self.index.name(ordinal);
                if name.kind == NameKind::Data {
                    names
                        .entry(name.address)
                        .and_modify(|first| {
                            if marks(*first) {
                                *first = ordinal;
                            }
                        })
                        .or_insert(ordinal);
                }
            }
            names
        })
    }

    fn import_slots(&self) -> &HashMap<u64, usize> {
        self.import_slots.get_or_init(|| self.index.import_slots())
    }

    /// The name the index gives `address`: data first, then a function
    /// start, then an import slot.
    pub(super) fn name_at(&self, address: u64) -> Option<Name<'r>> {
        if let Some(&ordinal) = self.data_names().get(&address) {
            return Some(self.index.name(ordinal));
        }
        if let Some(function) = self.index.at_entry(address)
            && let Some(name) = self.index.function_name(&function)
        {
            return Some(name);
        }
        self.import_slots()
            .get(&address)
            .map(|&ordinal| self.index.name(ordinal))
    }

    fn read_uint(&self, address: u64, width: usize) -> std::result::Result<(u64, bool), String> {
        let image = self.image()?;
        // A cache-aware dyld view decodes slide info as it reads data.
        if image.dyld_cache_view().is_some()
            && let Some((index, segment)) =
                image.info.segments.iter().enumerate().find(|(_, segment)| {
                    !segment.executable
                        && segment.address <= address
                        && address < segment.address.saturating_add(segment.memory_size)
                })
            && let Ok(bytes) = image.read_data_chunk(index, address - segment.address, width)
            && bytes.len() == width
        {
            return Ok((self.integer(&bytes), true));
        }
        let read = image
            .read_mapped_bytes(address, width)
            .map_err(|error| format!("{error:#}"))?;
        Ok((self.integer(&read.bytes), false))
    }

    fn integer(&self, bytes: &[u8]) -> u64 {
        let mut value = 0_u64;
        for (index, byte) in bytes.iter().take(8).enumerate() {
            let shift = if self.little {
                index
            } else {
                bytes.len().min(8) - 1 - index
            };
            value |= u64::from(*byte) << (8 * shift);
        }
        value
    }

    fn image(&self) -> std::result::Result<&Arc<Image>, String> {
        self.image.as_ref().ok_or_else(|| {
            self.unavailable
                .clone()
                .unwrap_or_else(|| "the image is not available".to_owned())
        })
    }

    fn read_slot(&self, slot: u64) -> std::result::Result<SlotRead, String> {
        let image = self.image()?;
        let mut read = SlotRead {
            raw: 0,
            value: None,
            target: None,
            via: "stored",
            written_pointer: false,
            non_pointer: false,
            auth: None,
            import: None,
            caveat: None,
        };
        if let Some(table) = &self.fixups {
            match macho_fixups::fixed_pointer(image, slot) {
                Ok(Some(fixed)) => {
                    read.raw = fixed.raw;
                    read.via = fixed.provenance.name();
                    read.auth = fixed.fixup.auth;
                    read.value = fixed.value;
                    match fixed.fixup.target {
                        FixupTarget::Rebase { target, .. } => {
                            read.target = Some(target);
                            read.written_pointer = true;
                        }
                        FixupTarget::Bind { .. } => {
                            read.written_pointer = true;
                            read.import = Some(match fixed.import {
                                Some(import) => (
                                    import.name.unwrap_or_else(|| "?".to_owned()),
                                    import.library,
                                ),
                                None => ("?".to_owned(), None),
                            });
                        }
                        FixupTarget::NonPointer { value } => {
                            read.value = Some(value);
                            read.non_pointer = true;
                        }
                        FixupTarget::OtherImage { .. } => {
                            read.written_pointer = true;
                            read.caveat =
                                Some("the fixup points into another image of the collection");
                        }
                    }
                    return Ok(read);
                }
                Ok(None) => {
                    if !table.is_exhaustive() {
                        read.caveat = Some(
                            "the image's loader fixups were not decoded exhaustively, so the \
                             stored value may be chain-encoded",
                        );
                    }
                }
                Err(error) => return Err(format!("{error:#}")),
            }
        } else if image.info.format == "macho" && image.dyld_cache_view().is_none() {
            read.caveat = Some(
                "the loader fixups of this view are not decoded, so the stored value may be \
                 chain-encoded",
            );
        }
        let (raw, slid) = self.read_uint(slot, self.width)?;
        read.raw = raw;
        read.value = Some(raw);
        read.target = Some(raw);
        if slid {
            read.via = "dyld_slide_info";
            read.written_pointer = raw != 0;
        }
        if image.info.format == "elf" {
            let (relative, complete) = self.relative.get_or_init(|| {
                // Only the RELA and RELR tables of little-endian ELF64
                // x86-64 and AArch64 images are read.
                let readable = self.little
                    && self.width == 8
                    && matches!(image.info.architecture.as_str(), "x86_64" | "aarch64");
                match image.elf_relative_relocations(MAX_ELF_RELATIVE) {
                    Ok(found) => (
                        found.rows.into_iter().collect(),
                        readable && found.incomplete.is_none(),
                    ),
                    Err(_) => (HashMap::new(), false),
                }
            });
            if !complete {
                read.caveat = Some(
                    "the relative relocations of this ELF image were not all read, so a \
                     relocation may write this slot",
                );
            }
            if let Some(&addend) = relative.get(&slot) {
                read.value = Some(addend);
                read.target = Some(addend);
                read.via = "elf_relative_relocation";
                read.written_pointer = true;
                // This slot's relocation was read.
                read.caveat = None;
                return Ok(read);
            }
        }
        if let Some(&ordinal) = self.import_slots().get(&slot) {
            let name = self.index.name(ordinal);
            read.via = "import_slot";
            read.written_pointer = true;
            read.value = None;
            read.target = None;
            read.import = Some((name.name.to_owned(), name.detail.map(str::to_owned)));
        }
        Ok(read)
    }

    /// Up to `limit` stored bytes at `address`.
    fn bytes(&self, address: u64, limit: usize) -> Option<crate::image::MappedBytes> {
        self.image
            .as_ref()?
            .read_mapped_prefix(address, limit.clamp(1, crate::image::MAX_MAPPED_BYTE_READ))
            .ok()
    }

    /// The NUL-terminated text at `address`, when its bytes are printable
    /// UTF-8: `(text, truncated)`.
    fn c_string(&self, address: u64, min_chars: usize) -> Option<(String, bool)> {
        let read = self.bytes(address, MAX_TEXT_BYTES + 1)?;
        let (bytes, truncated) = match read.bytes.iter().position(|&byte| byte == 0) {
            Some(end) => (&read.bytes[..end], false),
            None if read.bytes.len() > MAX_TEXT_BYTES => (&read.bytes[..MAX_TEXT_BYTES], true),
            None => return None,
        };
        let text = std::str::from_utf8(bytes).ok()?;
        (text.chars().count() >= min_chars
            && text
                .chars()
                .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r')))
        .then(|| (text.to_owned(), truncated))
    }

    fn hex_bytes(&self, address: u64, limit: usize) -> Option<Value> {
        let read = self.bytes(address, limit.min(MAX_SHOWN_BYTES))?;
        let mut row = json!({
            "hex": read.bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
            "file_offset": read.file_offset,
        });
        let image = self.image.as_ref();
        if let Some(base) = image.and_then(|image| image.file_offset_base()) {
            row["file_offset_base"] = json!(base);
        }
        Some(row)
    }

    /// What the bytes at `address` hold. `size` is the symbol's size when
    /// one is known; `depth` counts the pointer hops already followed.
    pub(super) fn contents(&self, address: u64, size: Option<u64>, depth: usize) -> Value {
        if let Some(message) = &self.unavailable {
            return json!({"kind": "unknown", "reason": message});
        }
        let place = self.place(address);
        if !place.mapped {
            return json!({"kind": "unknown", "reason": "No segment maps the address."});
        }
        if let Some((name, _, offset)) = self.imported(address) {
            return json!({
                "kind": IMPORTED,
                "to": {"name": name, "offset": offset},
                "basis": "An imported variable: its contents are not known before the module is \
                          loaded. The address is one zword gave it.",
            });
        }
        if !place.file_backed {
            return json!({
                "kind": "zero_fill",
                "basis": "The segment stores no file bytes here; the loader fills them with zeros.",
            });
        }
        let width = self.width as u64;
        // A symbol smaller than a pointer is not read as one.
        let slot = if size.is_some_and(|size| size < width) {
            None
        } else {
            match self.read_slot(address) {
                Ok(slot) => Some(slot),
                Err(reason) => return json!({"kind": "unknown", "reason": reason}),
            }
        };
        let sized_as_pointer = size.is_none_or(|size| size == width);
        if let Some(slot) = &slot
            && let Some(pointer) = self.pointer(slot, sized_as_pointer, depth)
        {
            return pointer;
        }
        // Not a pointer: text stored in place, or a number.
        if size.is_none_or(|size| size > 1)
            && let Some((text, truncated)) =
                self.c_string(address, if size.is_some() { 1 } else { 4 })
            && size.is_none_or(|size| text.len() < size as usize || truncated)
        {
            let mut row = json!({
                "kind": "c_string",
                "text": text,
                "basis": "the bytes are NUL-terminated printable text",
            });
            if truncated {
                row["text_truncated"] = json!(true);
            }
            return row;
        }
        let number_width = match size {
            Some(size @ (1 | 2 | 4 | 8)) => size as usize,
            Some(_) => {
                return json!({
                    "kind": "bytes",
                    "bytes": self.hex_bytes(address, size.unwrap_or(0) as usize),
                    "basis": "the symbol is not pointer-sized and its bytes are not text",
                });
            }
            None => self.width,
        };
        let value = match &slot {
            Some(slot) if number_width == self.width => Some(slot.raw),
            _ => self
                .read_uint(address, number_width)
                .ok()
                .map(|(value, _)| value),
        };
        let mut row = json!({
            "kind": "number",
            "value": value,
            "hex": value.map(hex),
            "width": number_width,
            "basis": "no fixup writes a pointer here and the value is not a mapped address",
        });
        if let Some(caveat) = slot.as_ref().and_then(|slot| slot.caveat) {
            row["caveat"] = json!(caveat);
        }
        row
    }

    /// The `pointer` interpretation of a slot, or `None` when its bytes are
    /// not taken as a pointer.
    fn pointer(&self, slot: &SlotRead, sized_as_pointer: bool, depth: usize) -> Option<Value> {
        if slot.non_pointer {
            return Some(json!({
                "kind": "number",
                "raw": hex(slot.raw),
                "value": slot.value,
                "via": slot.via,
                "basis": "a loader fixup writes this integer, not a pointer",
            }));
        }
        let mapped_value = slot
            .target
            .filter(|&target| target != 0)
            .is_some_and(|target| self.place(target).mapped);
        if !(slot.written_pointer || (sized_as_pointer && mapped_value && slot.caveat.is_none())) {
            return None;
        }
        {
            let mut pointer = json!({
                "kind": "pointer",
                "raw": hex(slot.raw),
                "via": slot.via,
                "basis": if slot.written_pointer {
                    "a loader fixup or relocation writes a pointer here"
                } else {
                    "the stored value is an address a segment maps"
                },
            });
            if let Some(value) = slot.value {
                pointer["value"] = json!(hex(value));
            }
            if let Some(auth) = slot.auth {
                pointer["pac"] = json!({
                    "key": auth.key.name(),
                    "diversity": format!("0x{:04x}", auth.diversity),
                    "address_diversity": auth.address_diversity,
                });
            }
            if let Some(caveat) = slot.caveat {
                pointer["caveat"] = json!(caveat);
            }
            pointer["to"] = match (&slot.import, slot.target) {
                (Some((name, library)), _) => {
                    json!({"kind": "import", "name": name, "library": library})
                }
                (None, Some(target)) => self.target(target, depth + 1),
                (None, None) => json!({"kind": "unknown", "reason": "The target is not static."}),
            };
            Some(pointer)
        }
    }

    /// What a pointer to `target` reaches.
    fn target(&self, target: u64, depth: usize) -> Value {
        if target == 0 {
            return json!({"kind": "null"});
        }
        if let Some(function) = self.index.at_entry(target) {
            let mut row = json!({
                "kind": "function",
                "address": hex(target),
                "basis": "an indexed function starts here",
            });
            if let Some(name) = self.index.function_name(&function) {
                row["name"] = json!(name.name);
            }
            return row;
        }
        let place = self.place(target);
        if !place.mapped {
            return json!({
                "kind": "unmapped",
                "address": hex(target),
                "basis": "no segment maps the value",
            });
        }
        let in_code = self.in_code(target);
        if in_code && let Containing::Inside(function) = self.index.containing(target) {
            let mut owner = json!({"address": hex(function.address)});
            if let Some(name) = self.index.function_name(&function) {
                owner["name"] = json!(name.name);
            }
            return json!({
                "kind": "code",
                "address": hex(target),
                "function": owner,
                "offset_in_function": target - function.address,
                "basis": "inside an indexed function's extent",
            });
        }
        let section = place.section.as_deref().unwrap_or_default();
        let named = self
            .data_names()
            .get(&target)
            .map(|&ordinal| self.index.name(ordinal));
        if section.ends_with(",__cfstring") {
            return self.cfstring(target);
        }
        if section.ends_with(",__objc_data") {
            let mut row = json!({
                "kind": "objc_class",
                "address": hex(target),
                "basis": "the target is in __objc_data",
            });
            if let Some(name) = &named {
                row["symbol"] = json!(name.name);
                if let Some(class) = name
                    .name
                    .strip_prefix("_OBJC_CLASS_$_")
                    .or_else(|| name.name.strip_prefix("_OBJC_METACLASS_$_"))
                {
                    row["class"] = json!(class);
                }
            }
            return row;
        }
        if let Some(name) = named {
            let mut row = json!({
                "kind": "data_symbol",
                "address": hex(target),
                "name": name.name,
                "section": place.section,
            });
            row["pointee"] = if depth < MAX_DEPTH {
                self.contents(target, None, depth)
            } else {
                json!({"kind": "depth_limit", "max_depth": MAX_DEPTH})
            };
            return row;
        }
        if in_code {
            return json!({
                "kind": "code",
                "address": hex(target),
                "basis": "executable memory where no indexed function starts",
            });
        }
        if let Some((text, truncated)) = self.c_string(target, 1) {
            let mut row = json!({
                "kind": "c_string",
                "address": hex(target),
                "text": text,
                "section": place.section,
                "basis": "NUL-terminated printable text",
            });
            if section.ends_with(",__objc_methname") {
                row["objc"] = json!("selector_name");
            } else if section.ends_with(",__objc_classname") {
                row["objc"] = json!("class_name");
            }
            if truncated {
                row["text_truncated"] = json!(true);
            }
            return row;
        }
        if depth >= MAX_DEPTH {
            return json!({"kind": "depth_limit", "address": hex(target), "max_depth": MAX_DEPTH});
        }
        let inner = self.contents(target, None, depth);
        if inner["kind"] == "pointer" {
            return json!({
                "kind": "pointer",
                "address": hex(target),
                "section": place.section,
                "pointee": inner,
            });
        }
        json!({
            "kind": "data",
            "address": hex(target),
            "section": place.section,
            "bytes": self.hex_bytes(target, 16),
        })
    }

    /// A `__cfstring` constant: `{isa, flags, characters, length}`, each
    /// pointer-sized except the 32-bit flags.
    fn cfstring(&self, target: u64) -> Value {
        let width = self.width as u64;
        let mut row = json!({
            "kind": "cfstring",
            "address": hex(target),
            "basis": "the target is in __cfstring",
        });
        let length = self
            .read_uint(target + 3 * width, self.width)
            .ok()
            .map(|(length, _)| length);
        row["length"] = json!(length);
        let characters = match self.read_slot(target + 2 * width) {
            Ok(slot) => slot.target.filter(|&target| target != 0),
            Err(reason) => {
                row["reason"] = json!(reason);
                None
            }
        };
        let (Some(characters), Some(length)) = (characters, length) else {
            return row;
        };
        row["characters"] = json!(hex(characters));
        // UTF-16 characters live in __ustring; the others are bytes.
        let utf16 = self
            .place(characters)
            .section
            .is_some_and(|section| section.ends_with(",__ustring"));
        let units = length.min(MAX_TEXT_BYTES as u64) as usize;
        if units == 0 {
            row["text"] = json!("");
            return row;
        }
        let Some(read) = self.bytes(characters, if utf16 { units * 2 } else { units }) else {
            return row;
        };
        let text = if utf16 {
            let units: Vec<u16> = read
                .bytes
                .chunks_exact(2)
                .map(|pair| self.integer(pair) as u16)
                .collect();
            String::from_utf16(&units).ok()
        } else {
            std::str::from_utf8(&read.bytes).ok().map(str::to_owned)
        };
        if let Some(text) = text {
            row["text"] = json!(text);
            row["encoding"] = json!(if utf16 { "utf16" } else { "bytes" });
            if (length as usize) > units {
                row["text_truncated"] = json!(true);
            }
        }
        row
    }

    /// The symbol-table row of `name` at `address`.
    fn symbol_row(&self, name: &str, address: u64) -> Option<crate::symbols::SymbolRow> {
        let snapshot = self.snapshot.as_ref()?;
        if name.is_empty() || name.len() > 512 {
            return None;
        }
        let query = crate::symbols::SymbolQuery {
            name_contains: Some(name.to_owned()),
            ..Default::default()
        };
        match crate::symbols::page_with_snapshot(
            self.session.root,
            self.session.binary_id,
            snapshot,
            &query,
            0,
            SYMBOL_ROWS,
        )
        .ok()?
        {
            crate::symbols::SymbolOutcome::Page(page) => page
                .symbols
                .into_iter()
                .find(|row| row.name == name && row.address == Some(address)),
            crate::symbols::SymbolOutcome::Unsupported { .. } => None,
        }
    }

    /// The type a saved type or imported debug information gives the
    /// global at `address`, with its source.
    fn declared_type(&self, address: u64) -> Option<Value> {
        let set = crate::annotations::load(self.session.root, self.session.binary_id).ok()?;
        let entry = set.get(
            crate::types::store::GLOBAL,
            &crate::annotations::address_key(address),
        )?;
        let value = crate::types::store::unpack(&entry.value);
        let mut row = json!({
            "c": value.get("c"),
            "size": value.get("size"),
            "source": value.get("source"),
        });
        for key in ["name", "debug_file"] {
            if let Some(field) = value.get(key) {
                row[key] = field.clone();
            }
        }
        Some(row)
    }

    /// The size of the data symbol at `start` and its basis: the symbol
    /// table, a declared type, or (inferred) the next name or the end of
    /// the section.
    fn extent(&self, name: &Name<'_>) -> (Option<u64>, &'static str) {
        if let Some(size) = self
            .symbol_row(name.name, name.address)
            .and_then(|row| row.size)
            .filter(|&size| size != 0)
        {
            return (Some(size), "symbol_table");
        }
        if let Some(size) = self
            .declared_type(name.address)
            .and_then(|row| row["size"].as_u64())
            .filter(|&size| size != 0)
        {
            return (Some(size), "declared_type");
        }
        if self.imported(name.address).is_some() {
            return (None, "not_known");
        }
        let start = name.address;
        let next_data = start.checked_add(1).and_then(|after| {
            self.data_names()
                .range(after..)
                .next()
                .map(|(&address, _)| address)
        });
        let next_function = {
            let (mut low, mut high) = (0, self.index.len());
            while low < high {
                let middle = low + (high - low) / 2;
                if self.index.function(middle).address <= start {
                    low = middle + 1;
                } else {
                    high = middle;
                }
            }
            (low < self.index.len()).then(|| self.index.function(low).address)
        };
        let end = [next_data, next_function, self.place(start).section_end]
            .into_iter()
            .flatten()
            .min();
        (end.map(|end| end - start), "next_name")
    }

    /// The data symbol that holds `address`, for `function_at`.
    pub(super) fn data_symbol_at(&self, address: u64) -> Option<Value> {
        let imported = self.imported(address);
        let (start, ordinal) = match imported {
            Some((_, start, _)) => (start, *self.data_names().get(&start)?),
            None => {
                let (&start, &ordinal) = self.data_names().range(..=address).next_back()?;
                (start, ordinal)
            }
        };
        let name = self.index.name(ordinal);
        let (size, basis) = self.extent(&name);
        if imported.is_none() && start != address && size.is_none_or(|size| address - start >= size)
        {
            return None;
        }
        let mut row = name_json(self.index, &name);
        self.annotate_row(&mut row, NameKind::Data, start);
        row["size"] = json!(size);
        row["extent"] = json!(basis);
        row["offset_in_symbol"] = json!(address as i64 - start as i64);
        Some(row)
    }
}

/// Where a lookup of a data name or address landed.
enum Lookup<'i> {
    Found(u64, Option<Name<'i>>),
    Response(Value),
}

fn lookup<'r>(reader: &Reader<'r, '_>, index: &'r FunctionIndex, text: &str) -> Lookup<'r> {
    let exact = NameQuery {
        text: text.to_owned(),
        ..NameQuery::default()
    };
    let mut matched = index.search(&exact);
    if matched.is_empty() {
        matched = index.search(&NameQuery {
            ignore_case: true,
            ..exact.clone()
        });
    }
    if matched.is_empty() {
        if let Ok(set) = crate::annotations::load(reader.session.root, reader.session.binary_id)
            && let Some((address, _)) = set.named(text)
        {
            return Lookup::Found(address, reader.name_at(address));
        }
        let similar: Vec<Value> = index
            .search(&NameQuery {
                text: text.to_owned(),
                contains: true,
                ignore_case: true,
            })
            .into_iter()
            .take(MAX_CANDIDATES_LISTED)
            .map(|ordinal| name_json(index, &index.name(ordinal)))
            .collect();
        return Lookup::Response(json!({
            "status": "not_found",
            "binary_id": reader.session.binary_id,
            "name": text,
            "similar": similar,
            "message": if functions_complete(index) {
                "No function, import, or named address has this name. Names that contain it are \
                 listed in similar. Pass one of them or an address."
            } else {
                "No indexed name matches. The index is partial or the image is stripped, so this \
                 is not evidence that no such data exists. Pass an address."
            },
        }));
    }
    let names: Vec<Name<'r>> = matched.iter().map(|&ordinal| index.name(ordinal)).collect();
    // Prefer the data rows: a name can label data and, elsewhere, a thunk.
    let data: Vec<&Name<'r>> = names
        .iter()
        .filter(|name| name.kind == NameKind::Data)
        .collect();
    let pool: Vec<&Name<'r>> = if data.is_empty() {
        names.iter().collect()
    } else {
        data
    };
    let mut addresses: Vec<u64> = pool.iter().map(|name| name.address).collect();
    addresses.sort_unstable();
    addresses.dedup();
    if addresses.len() > 1 {
        return Lookup::Response(json!({
            "status": "ambiguous",
            "binary_id": reader.session.binary_id,
            "name": text,
            "candidates": pool
                .iter()
                .take(MAX_CANDIDATES_LISTED)
                .map(|name| name_json(index, name))
                .collect::<Vec<_>>(),
            "total": pool.len(),
            "message": "Several addresses have this name. Repeat the call with the address of the \
                        one you mean.",
        }));
    }
    Lookup::Found(pool[0].address, Some(*pool[0]))
}

/// Resolve a data symbol by name or address: where it lies, its size and
/// declared type, its stored bytes, and the simple pointee.
pub fn resolve_data(session: &Session<'_>, subject: &Subject) -> Result<Value> {
    let index = stage!(session.functions(0, 1));
    let reader = Reader::new(session, &index);
    let (address, name) = match subject {
        Subject::Address(address) => {
            let of = reader.imported(*address).map_or(*address, |place| place.1);
            (*address, reader.name_at(of))
        }
        Subject::Name(text) => {
            validate_query(text)?;
            match lookup(&reader, &index, text) {
                Lookup::Found(address, name) => (address, name),
                Lookup::Response(response) => return Ok(response),
            }
        }
    };
    if let Some(message) = &reader.unavailable {
        return Ok(json!({
            "status": "unsupported",
            "binary_id": session.binary_id,
            "address": hex(address),
            "message": message,
        }));
    }
    let complete = functions_complete(&index);
    let place = reader.place(address);
    let kind = name.as_ref().map(|name| name.kind);
    let mut result = json!({
        "status": status_of(complete),
        "binary_id": session.binary_id,
        "address": hex(address),
        "kind": kind.map_or(json!("unnamed"), |kind| json!(kind)),
        "section": place.section,
        "segment": place.segment,
        "mapped": place.mapped,
        "writable": place.writable,
        "executable": place.executable,
    });
    if let Subject::Name(text) = subject {
        result["query"] = json!(text);
    }
    let mut size = None;
    match &name {
        Some(name) => {
            let mut symbol = name_json(&index, name);
            if let Some(row) = reader.symbol_row(name.name, name.address) {
                symbol["table"] = json!(row.table);
                symbol["table_kind"] = json!(row.kind);
                symbol["binding"] = json!(row.binding);
                if let Some(declared) = row.size.filter(|&size| size != 0) {
                    size = Some(declared);
                }
            }
            if name.kind == NameKind::Data {
                let (extent, basis) = reader.extent(name);
                symbol["size"] = json!(extent);
                symbol["size_basis"] = json!(basis);
                if basis != "next_name" {
                    size = extent;
                }
            }
            if name.address != address {
                symbol["offset"] = json!(address as i64 - name.address as i64);
            }
            result["symbol"] = symbol;
        }
        None => result["symbol"] = Value::Null,
    }
    if let Some(declared) = reader.declared_type(address) {
        if size.is_none() {
            size = declared["size"].as_u64().filter(|&size| size != 0);
        }
        result["declared_type"] = declared;
    }
    let shown = size
        .map_or(reader.width, |size| size as usize)
        .clamp(1, MAX_SHOWN_BYTES);
    if place.file_backed {
        result["bytes"] = json!(reader.hex_bytes(address, shown));
    }
    let (decompilable, reason) = match kind {
        Some(kind) => reader.decompilable(kind, address),
        None if index.at_entry(address).is_some() => (true, None),
        None => (false, Some(NO_START_REASON)),
    };
    result["decompilable"] = json!(decompilable);
    if let Some(reason) = reason {
        result["decompilable_reason"] = json!(reason);
    }
    result["pointee"] = if decompilable {
        json!({"kind": "code", "basis": "the address starts an indexed function"})
    } else {
        reader.contents(address, size, 0)
    };
    result["labels"] = labels();
    result["index"] = index_summary(&index);
    if !complete {
        result["partial_note"] = json!(super::PARTIAL_NOTE);
    }
    result["next"] = json!(if decompilable {
        "This is code: pass the address to decompile, callers, or callees."
    } else {
        "This is not code: do not call or decompile it. xrefs with the address lists the code \
         that reads or writes it; resolve_data on pointee.to.address follows a pointer further."
    });
    Ok(result)
}

#[cfg(test)]
#[path = "../../tests/fixtures/macho_fixups/builder.rs"]
mod builder;

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use anyhow::Result;
    use serde_json::{Value, json};

    use super::{super::*, DATA_REASON, IMPORT_REASON, builder};
    use crate::strings::{fixtures, import_fixture};

    fn opener<'a>(
        root: &'a Path,
        binary_id: &'a str,
    ) -> impl Fn() -> Result<(PathBuf, OpenedImage)> + 'a {
        move || {
            let snapshot = store::open_snapshot(root, binary_id)?;
            let image = lookup::open_image(&snapshot, |path| {
                crate::native_view::ImageSource::resolve_in_store(root, path)
            })?;
            Ok((snapshot, image))
        }
    }

    fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
        bytes[at..at + value.len()].copy_from_slice(value);
    }

    /// Run `call` on a fresh store holding `bytes`.
    fn with_session(name: &str, bytes: &[u8], call: impl Fn(&Session<'_>) -> Value) -> Value {
        let scratch = fixtures::Scratch::new(name);
        let root = &scratch.0;
        let binary_id = import_fixture(root, bytes);
        let open = opener(root, &binary_id);
        let session = Session::new(root, &binary_id, &open);
        call(&session)
    }

    fn find(session: &Session<'_>, name: &str) -> Value {
        let query = NameQuery {
            text: name.to_owned(),
            ..NameQuery::default()
        };
        find_function(session, &query, 0, 32).unwrap()
    }

    /// `native_fixtures::elf64` with two pointers stored in `.data`:
    /// 0x7002a0 holds 0x600200 ("Hello, zword!") and 0x7002a8 holds
    /// 0x400110 (`helper`). No relocation names either slot, so the stored
    /// values are what the loader leaves at the preferred base.
    fn elf_with_pointers() -> Vec<u8> {
        let mut bytes = fixtures::elf64();
        put(&mut bytes, 0x2a0, &0x600200_u64.to_le_bytes());
        put(&mut bytes, 0x2a8, &0x400110_u64.to_le_bytes());
        bytes
    }

    /// Nothing says what an imported variable of a Vita module holds, at its
    /// address or at that of a field.
    #[test]
    fn an_imported_variable_of_a_vita_module_has_no_known_contents() {
        let module = include_bytes!("../../tests/fixtures/vita/module.velf");
        with_session("data-symbols-vita", module, |session| {
            let subject = Subject::Name("SceLibKernel_0x0BADF00D".into());
            let named = resolve_data(session, &subject).unwrap();
            assert_eq!(named["pointee"]["kind"], "imported_variable", "{named}");
            assert_eq!(named["symbol"]["size"], Value::Null, "{named}");
            assert!(named.get("bytes").is_none(), "{named}");
            let address = named["address"].as_str().unwrap();
            let address = u64::from_str_radix(&address[2..], 16).unwrap();
            for offset in [4_i64, 0] {
                let subject = Subject::Address(address.wrapping_add_signed(offset));
                let at = resolve_data(session, &subject).unwrap();
                assert_eq!(at["symbol"]["name"], "SceLibKernel_0x0BADF00D", "{at}");
                assert_eq!(at["pointee"]["to"]["offset"], offset, "{at}");
                assert_eq!(at["symbol"]["offset"].as_i64().unwrap_or(0), offset, "{at}");
                assert!(!at.to_string().contains("zeros"), "{at}");
            }
            Value::Null
        });
    }

    #[test]
    fn elf_data_symbols_are_matches_of_kind_data_with_their_contents() {
        with_session("data-symbols-elf", &elf_with_pointers(), |session| {
            // `_ZN3foo3barE` is a WEAK OBJECT of 14 bytes at 0x600200: the
            // string "Hello, zword!" stored in place.
            let found = find(session, "_ZN3foo3barE");
            assert!(found.get("functions").is_none(), "{found}");
            let row = &found["matches"][0];
            assert_eq!(row["kind"], "data", "{found}");
            assert_eq!(row["address"], "0x600200");
            assert_eq!(row["section"], ".rodata");
            assert_eq!(row["decompilable"], false);
            assert_eq!(row["decompilable_reason"], DATA_REASON);
            assert_eq!(row["pointee"]["kind"], "c_string", "{found}");
            assert_eq!(row["pointee"]["text"], "Hello, zword!");
            let next = found["next"].as_str().unwrap();
            assert!(next.contains("kind data is a data symbol"), "{next}");
            assert!(next.contains("not code"), "{next}");
            assert!(!next.contains("kind import"), "{next}");
            assert!(!next.contains("decompilable true"), "{next}");

            // An import slot and the thunk that jumps through it: the hint
            // names both, and only the thunk is decompilable.
            let puts = find(session, "puts");
            let rows = puts["matches"].as_array().unwrap();
            assert_eq!(rows.len(), 1, "{puts}");
            assert_eq!(rows[0]["kind"], "import");
            assert_eq!(rows[0]["address"], "0x700290");
            assert_eq!(rows[0]["section"], ".data");
            assert_eq!(rows[0]["decompilable"], false);
            assert_eq!(rows[0]["decompilable_reason"], IMPORT_REASON);
            assert!(rows[0].get("pointee").is_none());
            let next = puts["next"].as_str().unwrap();
            assert!(next.contains("kind import is an import slot"), "{next}");
            assert!(!next.contains("kind data"), "{next}");

            let main = find(session, "main");
            let row = &main["matches"][0];
            assert_eq!(row["kind"], "function");
            assert_eq!(row["section"], ".text");
            assert_eq!(row["decompilable"], true);
            assert!(row.get("decompilable_reason").is_none());
            let next = main["next"].as_str().unwrap();
            assert!(next.contains("decompilable true"), "{next}");
            assert!(!next.contains("kind data") && !next.contains("kind import"));

            // The brief form keeps kind on every row, even a function.
            let brief = shaped(Tool::FindFunction, Detail::Brief, main.clone(), false);
            assert_eq!(brief["matches"][0]["kind"], "function", "{brief}");
            assert_eq!(brief["matches"][0]["decompilable"], true);
            assert_eq!(brief["next"], main["next"]);
            assert!(brief.get("functions").is_none());
            let brief = shaped(Tool::FindFunction, Detail::Brief, found.clone(), false);
            assert_eq!(
                brief["matches"][0]["pointee"],
                found["matches"][0]["pointee"]
            );
            Value::Null
        });
    }

    /// A slot of a packed relative relocation table is a pointer the loader
    /// writes, as one of `DT_RELA` is; a table that cannot be read whole
    /// leaves the caveat.
    #[test]
    fn elf_resolve_data_reads_packed_relative_relocations() {
        use crate::elf_relr::tests::{CODE, DATA, Elf};

        let packed = Elf::packed(&[DATA]).word(DATA, CODE).bytes();
        let plain = Elf::unpacked(&[(DATA, CODE)]).word(DATA, CODE).bytes();
        let damaged = Elf::packed(&[DATA + 8, DATA + 8]).word(DATA, CODE).bytes();
        let answer = |name: &str, bytes: &[u8]| {
            with_session(name, bytes, |session| {
                resolve_data(session, &Subject::Address(DATA)).unwrap()["pointee"].clone()
            })
        };
        let packed = answer("data-symbols-relr", &packed);
        assert_eq!(packed["via"], "elf_relative_relocation", "{packed}");
        assert_eq!(packed["value"], format!("0x{CODE:x}"), "{packed}");
        assert_eq!(packed, answer("data-symbols-rela", &plain));
        let damaged = answer("data-symbols-relr-damaged", &damaged);
        assert_ne!(damaged["via"], "elf_relative_relocation", "{damaged}");
        assert!(
            damaged.to_string().contains("were not all read"),
            "{damaged}"
        );
    }

    #[test]
    fn elf_resolve_data_follows_stored_pointers_and_import_slots() {
        with_session(
            "data-symbols-elf-resolve",
            &elf_with_pointers(),
            |session| {
                let text = resolve_data(session, &Subject::Address(0x7002a0)).unwrap();
                // The status is the function index's (partial for this
                // fixture: discovery leaves bytes undecoded).
                assert!(
                    matches!(text["status"].as_str(), Some("complete" | "partial")),
                    "{text}"
                );
                assert_eq!(text["kind"], "unnamed");
                assert_eq!(text["section"], ".data");
                assert_eq!(text["writable"], true);
                assert_eq!(text["bytes"]["hex"], "0002600000000000", "{text}");
                assert_eq!(text["bytes"]["file_offset"], 0x2a0);
                let pointee = &text["pointee"];
                assert_eq!(pointee["kind"], "pointer", "{text}");
                assert_eq!(pointee["via"], "stored");
                assert_eq!(pointee["value"], "0x600200");
                assert_eq!(pointee["to"]["kind"], "data_symbol", "{text}");
                assert_eq!(pointee["to"]["name"], "_ZN3foo3barE");
                assert_eq!(pointee["to"]["pointee"]["text"], "Hello, zword!");

                let code = resolve_data(session, &Subject::Address(0x7002a8)).unwrap();
                assert_eq!(code["pointee"]["to"]["kind"], "function", "{code}");
                assert_eq!(code["pointee"]["to"]["address"], "0x400110");
                assert!(code["pointee"]["to"]["name"].is_string());

                let slot = resolve_data(session, &Subject::Address(0x700290)).unwrap();
                assert_eq!(slot["kind"], "import", "{slot}");
                assert_eq!(slot["decompilable"], false);
                assert_eq!(slot["pointee"]["via"], "import_slot", "{slot}");
                assert_eq!(slot["pointee"]["to"]["kind"], "import");
                assert_eq!(slot["pointee"]["to"]["name"], "puts");

                let named = resolve_data(session, &Subject::Name("_ZN3foo3barE".into())).unwrap();
                assert_eq!(named["kind"], "data", "{named}");
                assert_eq!(named["symbol"]["size"], 14, "{named}");
                assert_eq!(named["symbol"]["size_basis"], "symbol_table");
                assert_eq!(named["symbol"]["table_kind"], "object");
                assert_eq!(named["pointee"]["kind"], "c_string");
                // 14 bytes are shown, read from the file.
                assert_eq!(named["bytes"]["hex"], "48656c6c6f2c207a776f72642100");
                assert_eq!(named["labels"], super::super::data_symbols::labels());

                let missing = resolve_data(session, &Subject::Name("no_such_data".into())).unwrap();
                assert_eq!(missing["status"], "not_found", "{missing}");
                Value::Null
            },
        );
    }

    #[test]
    fn function_at_names_the_data_symbol_that_holds_a_gap_address() {
        with_session("data-symbols-function-at", &fixtures::elf64(), |session| {
            let inside = function_at(session, 0x600204).unwrap();
            assert_eq!(inside["match"], "gap", "{inside}");
            assert!(inside["function"].is_null());
            let symbol = &inside["data_symbol"];
            assert_eq!(symbol["name"], "_ZN3foo3barE", "{inside}");
            assert_eq!(symbol["kind"], "data");
            assert_eq!(symbol["decompilable"], false);
            assert_eq!(symbol["size"], 14);
            assert_eq!(symbol["extent"], "symbol_table");
            assert_eq!(symbol["offset_in_symbol"], 4);
            assert!(inside["note"].as_str().unwrap().contains("not code"));
            let brief = shaped(Tool::FunctionAt, Detail::Brief, inside.clone(), false);
            assert_eq!(brief["data_symbol"]["name"], "_ZN3foo3barE", "{brief}");
            assert_eq!(brief["data_symbol"]["kind"], "data");

            // Past the 14 declared bytes the gap holds no data symbol.
            let past = function_at(session, 0x600210).unwrap();
            assert_eq!(past["match"], "gap", "{past}");
            assert!(past.get("data_symbol").is_none(), "{past}");
            Value::Null
        });
    }

    #[test]
    fn pe_pointers_are_preferred_base_values() {
        let mut bytes = navigation_fixtures::pe(fixtures::pe64());
        // .rdata RVA 0x2040 (file 0x440) holds the address of pe_helper.
        put(&mut bytes, 0x440, &0x1_4000_1010_u64.to_le_bytes());
        with_session("data-symbols-pe", &bytes, |session| {
            let helper = find(session, "pe_helper");
            assert_eq!(helper["matches"][0]["kind"], "function", "{helper}");
            assert_eq!(helper["matches"][0]["section"], ".text");
            assert_eq!(helper["matches"][0]["decompilable"], true);

            let pointer = resolve_data(session, &Subject::Address(0x1_4000_2040)).unwrap();
            assert_eq!(pointer["section"], ".rdata", "{pointer}");
            assert_eq!(pointer["pointee"]["kind"], "pointer", "{pointer}");
            assert_eq!(pointer["pointee"]["via"], "stored");
            assert_eq!(pointer["pointee"]["to"]["kind"], "function");
            assert_eq!(pointer["pointee"]["to"]["name"], "pe_helper");

            let text = resolve_data(session, &Subject::Address(0x1_4000_2000)).unwrap();
            assert_eq!(text["pointee"]["kind"], "c_string", "{text}");
            assert_eq!(text["pointee"]["text"], "Hello from PE");
            Value::Null
        });
    }

    /// The real lld fixture (tests/fixtures/macho_fixups/README.md):
    /// `_table` at 0x8000 is a chained rebase to `add` at 0x450 and `_msg`
    /// at 0x8008 a chained rebase to "hi" at 0x4b8.
    #[test]
    fn macho_chained_rebases_reach_a_function_and_a_string() {
        let bytes = std::fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/macho_fixups/lld-arm64-chained.dylib"),
        )
        .unwrap();
        with_session("data-symbols-macho", &bytes, |session| {
            let msg = find(session, "_msg");
            let row = &msg["matches"][0];
            assert_eq!(row["kind"], "data", "{msg}");
            assert_eq!(row["address"], "0x8008");
            assert_eq!(row["section"], "__DATA,__data");
            assert_eq!(row["decompilable"], false);
            let pointee = &row["pointee"];
            assert_eq!(pointee["kind"], "pointer", "{msg}");
            assert_eq!(pointee["via"], "chained_fixups");
            assert_eq!(pointee["raw"], "0x4b8");
            assert_eq!(pointee["value"], "0x4b8");
            assert_eq!(pointee["to"]["kind"], "c_string");
            assert_eq!(pointee["to"]["text"], "hi");
            assert_eq!(pointee["to"]["section"], "__TEXT,__cstring");

            let table = resolve_data(session, &Subject::Name("_table".into())).unwrap();
            assert_eq!(table["address"], "0x8000", "{table}");
            assert_eq!(table["pointee"]["raw"], "0x10000000000450");
            assert_eq!(table["pointee"]["to"]["kind"], "function", "{table}");
            assert_eq!(table["pointee"]["to"]["address"], "0x450");
            assert_eq!(table["decompilable"], false);
            Value::Null
        });
    }

    /// An arm64e image whose two `__DATA_CONST` slots are authenticated
    /// rebases (`dyld_chained_ptr_arm64e_auth_rebase`): 0x4000 to the text
    /// "signed" in `__TEXT,__const` with key DA, diversity 0x1234 and
    /// address diversity, and 0x4008 to `__text` with key IA.
    #[test]
    fn arm64e_signed_pointers_show_their_pac_and_their_target() {
        const BASE: u64 = 0x1_0000_0000;
        let auth_rebase = |target: u64, diversity: u64, address: u64, key: u64, next: u64| {
            target | diversity << 32 | address << 48 | key << 49 | next << 51 | 1 << 63
        };
        let blob = builder::chained(
            &[
                None,
                Some(builder::SegmentStarts {
                    page_size: 0x4000,
                    pointer_format: crate::macho_fixups::format::ARM64E,
                    segment_offset: builder::DATA,
                    max_valid_pointer: 0,
                    page_count: 2,
                    page_starts: vec![0, 0xffff],
                }),
                None,
            ],
            1,
            &[],
            0,
            b"\0",
        );
        let mut slots = vec![
            builder::slot64(
                builder::DATA,
                auth_rebase(builder::TEXT_CONST, 0x1234, 1, 2, 1),
            ),
            builder::slot64(builder::DATA + 8, auth_rebase(builder::CODE, 0x42, 0, 0, 0)),
        ];
        slots.push(builder::Slot {
            offset: builder::TEXT_CONST,
            bytes: b"signed\0".to_vec(),
        });
        let bytes = builder::image(
            builder::CPU_TYPE_ARM64,
            builder::ARM64E_PAC00,
            BASE,
            builder::Fixups::Chained(blob),
            &slots,
        );
        with_session("data-symbols-arm64e", &bytes, |session| {
            let text = resolve_data(session, &Subject::Address(BASE + builder::DATA)).unwrap();
            assert_eq!(text["section"], "__DATA_CONST,__const", "{text}");
            let pointee = &text["pointee"];
            assert_eq!(pointee["kind"], "pointer", "{text}");
            assert_eq!(pointee["via"], "chained_fixups");
            assert_eq!(
                pointee["pac"],
                json!({"key": "DA", "diversity": "0x1234", "address_diversity": true})
            );
            assert_eq!(pointee["value"], hex(BASE + builder::TEXT_CONST));
            assert_eq!(pointee["to"]["kind"], "c_string", "{text}");
            assert_eq!(pointee["to"]["text"], "signed");

            let code = resolve_data(session, &Subject::Address(BASE + builder::DATA + 8)).unwrap();
            assert_eq!(code["pointee"]["pac"]["key"], "IA", "{code}");
            assert_eq!(code["pointee"]["to"]["address"], hex(BASE + builder::CODE));
            let kind = code["pointee"]["to"]["kind"].as_str().unwrap();
            assert!(matches!(kind, "function" | "code"), "{code}");
            Value::Null
        });
    }
}
