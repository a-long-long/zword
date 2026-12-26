//! Data words that hold a given address, and the words around them.
//!
//! A string, import, or function is often reached only through a pointer
//! in data: a method or command table row, a vtable, a callback array, a
//! registration record. No instruction encodes the target's address, so the
//! instruction reference index has nothing to say about it. This module
//! finds the pointer-sized, naturally aligned words of loaded non-executable
//! sections whose value, as the loader leaves it, equals a target address,
//! and reads the words around each one.
//!
//! The values are observed: file bytes, or the value a relocation the image
//! declares writes (ELF `RELA` and `RELR`, PE base relocations, Mach-O
//! rebases and chained fixups). That a word is a pointer is inferred from
//! the value, its alignment and the section it is in. When the image's
//! relocation metadata is complete, a word the loader does not relocate is
//! not a pointer once the image is loaded at another address, so such words
//! are rejected (and counted) instead of listed. Fixed-address images carry
//! no such evidence and their matches are listed as value equality only.
//!
//! Every read is bounded: bytes scanned per section and in all, relocation
//! rows read, matches kept per target, and words read around each match.

use std::{collections::HashMap, path::Path, sync::Arc, time::Instant};

use serde::Serialize;

use crate::{image::Image, macho_fixups, nav_format};

/// Targets scanned for in one pass.
pub const MAX_TARGETS: usize = 8;
/// Data bytes read by one scan, over all sections.
pub const MAX_SCAN_BYTES: u64 = 64 << 20;
/// Data bytes read from one section.
pub const MAX_SECTION_SCAN_BYTES: u64 = 32 << 20;
/// Matches kept per target; more are counted.
pub const MAX_HITS_PER_TARGET: usize = 32;
/// ELF `RELA` rows read.
pub const MAX_RELA_ROWS: u64 = 1 << 21;
/// ELF `RELR` slots decoded.
pub const MAX_RELR_SLOTS: usize = 1 << 22;
/// PE base relocation directory bytes read.
pub const MAX_PE_RELOCATION_BYTES: u64 = 8 << 20;
/// Words read before and after each match.
pub const FIELDS_BEFORE: usize = 3;
pub const FIELDS_AFTER: usize = 4;
/// Bytes read at a data pointer to see whether it addresses text.
const STRING_PROBE_BYTES: usize = 96;
/// Characters of such text kept.
const MAX_FIELD_TEXT: usize = 64;
/// Data bytes scanned between two asks of the caller's deadline.
const STOP_CHECK_BYTES: u64 = 1 << 20;
/// Words equal to a target kept for checking; more mark the scan cut.
const MAX_CANDIDATES: usize = 1 << 16;
/// Bytes per file read of relocation tables.
const READ_CHUNK: usize = 1 << 20;

/// What a relocation the image declares writes at a slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Relocation {
    /// ELF `R_*_RELATIVE` with an explicit addend.
    ElfRelative,
    /// ELF `RELR`: the stored word is the implicit addend.
    ElfRelr,
    /// An ELF relocation against a symbol: the value depends on symbol
    /// resolution and is not computed here.
    ElfSymbol,
    /// A PE `HIGHLOW` or `DIR64` base relocation: the stored word is the
    /// value at the preferred image base.
    PeBaseRelocation,
    /// A Mach-O rebase (opcode or chained): the target is decoded.
    MachoRebase,
    /// A Mach-O bind: the slot receives an import.
    MachoBind,
}

/// Whether a matching word must carry relocation evidence to be listed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Filter {
    /// The relocation metadata is complete: words without a relocation
    /// are not pointers in a loaded image and are rejected.
    Required,
    /// A fixed-address image without relocation metadata: value equality
    /// is the only evidence.
    NotApplicable,
    /// The metadata could not be read completely, or its encoding is not
    /// decoded here: matches are listed on value equality.
    Incomplete,
}

/// The image's relocations, as far as they are read.
pub struct Loader {
    pub model: &'static str,
    pub filter: Filter,
    pub notes: Vec<String>,
    relative: HashMap<u64, u64>,
    /// Sorted.
    relr: Vec<u64>,
    /// Sorted.
    symbol: Vec<u64>,
    /// Sorted.
    pe: Vec<u64>,
    macho: Option<Arc<macho_fixups::FixupTable>>,
}

/// The value the loader leaves in one slot.
#[derive(Debug, Clone, Default)]
pub struct Loaded {
    /// `None` when it depends on another image or a symbol.
    pub value: Option<u64>,
    pub relocation: Option<Relocation>,
    /// The import a Mach-O bind writes.
    pub import: Option<String>,
}

impl Loader {
    fn new(model: &'static str, filter: Filter) -> Self {
        Self {
            model,
            filter,
            notes: Vec::new(),
            relative: HashMap::new(),
            relr: Vec::new(),
            symbol: Vec::new(),
            pe: Vec::new(),
            macho: None,
        }
    }

    /// The value at `slot`, whose stored word is `raw`.
    pub fn loaded(&self, slot: u64, raw: u64) -> Loaded {
        if let Some(table) = &self.macho
            && let Some(fixup) = table.at(slot)
        {
            return match fixup.target {
                macho_fixups::FixupTarget::Rebase { target, .. } => Loaded {
                    value: Some(target),
                    relocation: Some(Relocation::MachoRebase),
                    import: None,
                },
                macho_fixups::FixupTarget::Bind { import, .. } => Loaded {
                    value: None,
                    relocation: Some(Relocation::MachoBind),
                    import: table.import(import).and_then(|row| row.name.clone()),
                },
                _ => Loaded::default(),
            };
        }
        if let Some(&addend) = self.relative.get(&slot) {
            return Loaded {
                value: Some(addend),
                relocation: Some(Relocation::ElfRelative),
                import: None,
            };
        }
        // A loader applies RELR first, so a symbol's value replaces it.
        if self.symbol.binary_search(&slot).is_ok() {
            return Loaded {
                value: None,
                relocation: Some(Relocation::ElfSymbol),
                import: None,
            };
        }
        if self.relr.binary_search(&slot).is_ok() {
            return Loaded {
                value: Some(raw),
                relocation: Some(Relocation::ElfRelr),
                import: None,
            };
        }
        if self.pe.binary_search(&slot).is_ok() {
            return Loaded {
                value: Some(raw),
                relocation: Some(Relocation::PeBaseRelocation),
                import: None,
            };
        }
        Loaded {
            value: Some(raw),
            relocation: None,
            import: None,
        }
    }

    /// Whether a word with this relocation state can be a pointer.
    fn pointer_allowed(&self, loaded: &Loaded) -> bool {
        loaded.relocation.is_some() || self.filter != Filter::Required
    }
}

/// A loaded section with file-backed bytes.
#[derive(Debug, Clone)]
pub struct Section {
    pub name: String,
    pub start: u64,
    pub end: u64,
    pub executable: bool,
}

/// One word holding a target address.
#[derive(Debug, Clone)]
pub struct Hit {
    pub target: u64,
    pub slot: u64,
    pub raw: u64,
    pub section: Option<String>,
    pub file_offset: Option<u64>,
    pub relocation: Option<Relocation>,
}

/// What a word near a match holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldKind {
    CodePointer,
    StringPointer,
    DataPointer,
    ImportPointer,
    SymbolPointer,
    Zero,
    Integer,
}

/// One word near a match.
#[derive(Debug, Clone)]
pub struct Field {
    /// Bytes from the matching word.
    pub offset: i64,
    pub address: u64,
    pub raw: u64,
    pub value: Option<u64>,
    pub kind: FieldKind,
    pub relocation: Option<Relocation>,
    pub import: Option<String>,
    pub section: Option<String>,
    pub text: Option<String>,
    pub text_truncated: bool,
}

/// The result of one scan.
pub struct Scan {
    pub width: usize,
    pub thumb: bool,
    pub big_endian: bool,
    pub loader: Loader,
    pub sections: Vec<Section>,
    /// Per target (in the order given): kept matches and the total found.
    pub hits: Vec<(u64, Vec<Hit>, usize)>,
    pub bytes_scanned: u64,
    pub ranges_scanned: usize,
    /// Sections whose bytes were cut by the per-section bound.
    pub sections_truncated: Vec<String>,
    /// The total bound (or failed reads) stopped the scan.
    pub scan_truncated: bool,
    /// The caller's deadline stopped the scan.
    pub stopped: bool,
    /// Words equal to a target that the loader does not relocate, in an
    /// image whose relocation metadata is complete.
    pub rejected_without_relocation: usize,
    pub elapsed_ms: u64,
}

impl Scan {
    pub fn complete(&self) -> bool {
        !self.scan_truncated
            && !self.stopped
            && self.sections_truncated.is_empty()
            && self.loader.filter != Filter::Incomplete
            && self
                .hits
                .iter()
                .all(|(_, kept, total)| kept.len() == *total)
    }

    pub fn section_of(&self, address: u64) -> Option<&Section> {
        let at = self
            .sections
            .partition_point(|section| section.start <= address);
        self.sections[..at]
            .iter()
            .rev()
            .take(8)
            .find(|section| address < section.end)
    }

    /// The words around one match, inside its section.
    pub fn record_fields(&self, image: &Image, hit: &Hit) -> Vec<Field> {
        let width = self.width as u64;
        let (low, high) = match self.section_of(hit.slot) {
            Some(section) => (section.start, section.end),
            None => (hit.slot, hit.slot + width),
        };
        let start = hit
            .slot
            .saturating_sub(FIELDS_BEFORE as u64 * width)
            .max(low.next_multiple_of(width));
        let end = hit
            .slot
            .saturating_add((FIELDS_AFTER as u64 + 1) * width)
            .min(high);
        if end <= start {
            return Vec::new();
        }
        let Ok(read) = image.read_mapped_bytes(start, (end - start) as usize) else {
            return Vec::new();
        };
        let mut fields = Vec::new();
        for (index, raw) in read.bytes.chunks_exact(self.width).enumerate() {
            let address = start + index as u64 * width;
            if address == hit.slot {
                continue;
            }
            let raw = word(raw, self.big_endian);
            fields.push(self.field(image, address, raw, address as i64 - hit.slot as i64));
        }
        fields
    }

    fn field(&self, image: &Image, address: u64, raw: u64, offset: i64) -> Field {
        let loaded = self.loader.loaded(address, raw);
        let mut field = Field {
            offset,
            address,
            raw,
            value: loaded.value,
            kind: FieldKind::Integer,
            relocation: loaded.relocation,
            import: loaded.import.clone(),
            section: None,
            text: None,
            text_truncated: false,
        };
        match (loaded.relocation, loaded.value) {
            (Some(Relocation::MachoBind), _) => {
                field.kind = FieldKind::ImportPointer;
                return field;
            }
            (Some(_), None) => {
                field.kind = FieldKind::SymbolPointer;
                return field;
            }
            _ => {}
        }
        let value = loaded.value.unwrap_or(raw);
        if value == 0 {
            field.kind = FieldKind::Zero;
            return field;
        }
        if !self.loader.pointer_allowed(&loaded) {
            return field;
        }
        let code = if self.thumb { value & !1 } else { value };
        if self.is_code(image, code) {
            field.kind = FieldKind::CodePointer;
            field.section = self.section_of(code).map(|section| section.name.clone());
            return field;
        }
        let Some(section) = self.section_of(value) else {
            return field;
        };
        field.section = Some(section.name.clone());
        field.kind = FieldKind::DataPointer;
        if let Some((text, truncated)) = text_at(image, value) {
            field.kind = FieldKind::StringPointer;
            field.text = Some(text);
            field.text_truncated = truncated;
        }
        field
    }

    fn is_code(&self, image: &Image, address: u64) -> bool {
        if !image.is_executable_address(address) {
            return false;
        }
        match &self.loader.macho {
            Some(table) if !table.sections.is_empty() => table.is_instruction_address(address),
            _ => self
                .section_of(address)
                .is_none_or(|section| section.executable),
        }
    }
}

fn word(bytes: &[u8], big_endian: bool) -> u64 {
    let width = bytes.len();
    bytes.iter().enumerate().fold(0u64, |value, (i, &byte)| {
        let shift = if big_endian { width - 1 - i } else { i };
        value | (u64::from(byte) << (8 * shift))
    })
}

/// NUL-terminated printable text at `address`: at least four characters.
fn text_at(image: &Image, address: u64) -> Option<(String, bool)> {
    let read = image.read_mapped_prefix(address, STRING_PROBE_BYTES).ok()?;
    let bytes = &read.bytes;
    let end = bytes.iter().position(|&byte| byte == 0);
    let run = &bytes[..end.unwrap_or(bytes.len())];
    if run.len() < 4
        || run
            .iter()
            .any(|&byte| byte < 0x20 && !matches!(byte, b'\t' | b'\n' | b'\r'))
    {
        return None;
    }
    // A run cut by the probe bound may end inside a character.
    let text = match std::str::from_utf8(run) {
        Ok(text) => text,
        Err(error) if end.is_none() && error.error_len().is_none() => {
            std::str::from_utf8(&run[..error.valid_up_to()]).ok()?
        }
        Err(_) => return None,
    };
    let cut: String = text.chars().take(MAX_FIELD_TEXT).collect();
    let truncated = end.is_none() || cut.len() < text.len();
    (cut.chars().count() >= 4).then_some((cut, truncated))
}

/// Scan the data of `image` for words whose loaded value is one of
/// `targets` (at most [`MAX_TARGETS`]; more are ignored).
pub fn scan(
    root: &Path,
    snapshot: &Path,
    image: &Image,
    targets: &[u64],
    stop: &dyn Fn() -> bool,
) -> Scan {
    let started = Instant::now();
    let (width, thumb, big_endian) = crate::quick_refs::pointer_format(image);
    let targets: Vec<u64> = targets.iter().copied().take(MAX_TARGETS).collect();
    let mut source = match nav_format::open_analysis(root, snapshot) {
        Ok(nav_format::Opened::Image(source, _)) => Some(source),
        _ => None,
    };
    let layout = source
        .as_mut()
        .and_then(|source| nav_format::parse(source).ok().flatten());
    let mut sections: Vec<Section> = layout
        .as_ref()
        .map(|layout| {
            layout
                .sections
                .iter()
                .filter(|section| section.loaded && section.file_size != 0)
                .filter_map(|section| {
                    let start = section.address?;
                    Some(Section {
                        name: match &section.segment {
                            Some(segment) if image.info.format == "macho" => {
                                format!("{segment},{}", section.name)
                            }
                            _ => section.name.clone(),
                        },
                        start,
                        end: start.checked_add(section.file_size)?,
                        executable: section.executable,
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    if sections.is_empty() {
        sections = image
            .info
            .segments
            .iter()
            .filter(|segment| segment.readable && segment.file_size.min(segment.memory_size) != 0)
            .filter_map(|segment| {
                Some(Section {
                    name: segment
                        .name
                        .clone()
                        .unwrap_or_else(|| format!("segment@0x{:x}", segment.address)),
                    start: segment.address,
                    end: segment
                        .address
                        .checked_add(segment.file_size.min(segment.memory_size))?,
                    executable: segment.executable,
                })
            })
            .collect();
    }
    sections.sort_by_key(|section| (section.start, section.end));
    let loader = read_loader(image, source.as_mut(), width, stop);

    let ranges = crate::function_index::pointer_data_ranges(root, snapshot, image);
    let mut scan = Scan {
        width,
        thumb,
        big_endian,
        loader,
        sections,
        hits: targets
            .iter()
            .map(|&target| (target, Vec::new(), 0))
            .collect(),
        bytes_scanned: 0,
        ranges_scanned: 0,
        sections_truncated: Vec::new(),
        scan_truncated: false,
        stopped: false,
        rejected_without_relocation: 0,
        elapsed_ms: 0,
    };
    if targets.is_empty() {
        return scan;
    }
    let mut sorted = targets.clone();
    sorted.sort_unstable();
    sorted.dedup();
    // Candidate slots: stored words equal to a target, and slots a
    // relocation writes a target into.
    let mut candidates: Vec<(u64, u64)> = Vec::new();
    let mut dropped = false;
    let mut scanned = 0_u64;
    'ranges: for &(start, end) in &ranges {
        let bound = start.saturating_add(MAX_SECTION_SCAN_BYTES);
        if end > bound {
            let name = scan
                .section_of(start)
                .map_or_else(|| format!("0x{start:x}"), |section| section.name.clone());
            scan.sections_truncated.push(name);
        }
        let end = end.min(bound);
        // Pieces of one MiB, with the deadline asked between them.
        let mut piece = start;
        while piece < end {
            if scanned > 0 && stop() {
                scan.stopped = true;
                break 'ranges;
            }
            let piece_end = piece.saturating_add(STOP_CHECK_BYTES).min(end);
            let complete = crate::quick_refs::scan_data_words(
                image,
                &[(piece, piece_end)],
                width,
                big_endian,
                MAX_SCAN_BYTES,
                &mut scanned,
                |slot, value| {
                    if sorted.binary_search(&value).is_ok() {
                        if candidates.len() < MAX_CANDIDATES {
                            candidates.push((slot, value));
                        } else {
                            dropped = true;
                        }
                    }
                },
            );
            if !complete {
                scan.scan_truncated = true;
                break 'ranges;
            }
            piece = piece_end;
        }
        scan.ranges_scanned += 1;
    }
    scan.scan_truncated |= dropped;
    scan.bytes_scanned = scanned;
    let in_data = |scan: &Scan, slot: u64| {
        slot.is_multiple_of(width as u64)
            && ranges
                .iter()
                .any(|&(start, end)| start <= slot && slot < end)
            && scan.section_of(slot).is_some()
    };
    for (&slot, &addend) in &scan.loader.relative {
        if sorted.binary_search(&addend).is_ok() {
            if candidates.len() >= 2 * MAX_CANDIDATES {
                scan.scan_truncated = true;
                break;
            }
            candidates.push((slot, addend));
        }
    }
    if let Some(table) = &scan.loader.macho {
        for fixup in &table.fixups {
            if let macho_fixups::FixupTarget::Rebase { target, .. } = fixup.target
                && usize::from(fixup.width) == width
                && sorted.binary_search(&target).is_ok()
            {
                if candidates.len() >= 2 * MAX_CANDIDATES {
                    scan.scan_truncated = true;
                    break;
                }
                candidates.push((fixup.location, target));
            }
        }
    }
    candidates.sort_unstable();
    candidates.dedup();
    for (slot, target) in candidates {
        if !in_data(&scan, slot) {
            continue;
        }
        let Ok(read) = image.read_mapped_bytes(slot, width) else {
            continue;
        };
        let raw = word(&read.bytes, big_endian);
        let loaded = scan.loader.loaded(slot, raw);
        if loaded.value != Some(target) {
            continue;
        }
        if !scan.loader.pointer_allowed(&loaded) {
            scan.rejected_without_relocation += 1;
            continue;
        }
        let section = scan.section_of(slot).map(|section| section.name.clone());
        let Some((_, kept, total)) = scan
            .hits
            .iter_mut()
            .find(|(wanted, _, _)| *wanted == target)
        else {
            continue;
        };
        *total += 1;
        if kept.len() < MAX_HITS_PER_TARGET {
            kept.push(Hit {
                target,
                slot,
                raw,
                section,
                file_offset: Some(read.file_offset),
                relocation: loaded.relocation,
            });
        }
    }
    scan.elapsed_ms = started.elapsed().as_millis() as u64;
    scan
}

fn read_loader(
    image: &Image,
    source: Option<&mut nav_format::Source>,
    width: usize,
    stop: &dyn Fn() -> bool,
) -> Loader {
    match image.info.format.as_str() {
        "elf" => elf_loader(image, source, stop),
        "pe" => pe_loader(image, source, width, stop),
        "macho" => match image.macho_fixups() {
            None => {
                let mut loader = Loader::new("macho_fixups", Filter::Incomplete);
                loader.notes.push(
                    "the fixups of an image inside a fileset or a shared cache are not decoded \
                     here"
                        .into(),
                );
                loader
            }
            Some(table) => {
                let filter = match table.status {
                    macho_fixups::FixupStatus::Complete => Filter::Required,
                    macho_fixups::FixupStatus::Absent => Filter::NotApplicable,
                    _ => Filter::Incomplete,
                };
                let mut loader = Loader::new("macho_fixups", filter);
                loader.macho = Some(table);
                loader
            }
        },
        _ => Loader::new("none", Filter::Incomplete),
    }
}

fn read_at(
    source: &mut nav_format::Source,
    offset: u64,
    len: u64,
    stop: &dyn Fn() -> bool,
) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(len.min(READ_CHUNK as u64 * 8) as usize);
    let mut at = offset;
    while (out.len() as u64) < len {
        if !out.is_empty() && stop() {
            return None;
        }
        let want = (len - out.len() as u64).min(READ_CHUNK as u64) as usize;
        let chunk = source.read(at, want).ok()?;
        if chunk.len() != want {
            return None;
        }
        at += want as u64;
        out.extend_from_slice(&chunk);
    }
    Some(out)
}

fn elf_loader(
    image: &Image,
    source: Option<&mut nav_format::Source>,
    stop: &dyn Fn() -> bool,
) -> Loader {
    const ET_EXEC: u16 = 2;
    const ET_DYN: u16 = 3;
    let Some(source) = source else {
        return Loader::new("elf_dynamic", Filter::Incomplete);
    };
    let Some(header) = source.read(0, 20).ok().filter(|header| header.len() == 20) else {
        return Loader::new("elf_dynamic", Filter::Incomplete);
    };
    let little = header[5] == 1;
    let wide = header[4] == 2;
    let kind = if little {
        u16::from_le_bytes([header[16], header[17]])
    } else {
        u16::from_be_bytes([header[16], header[17]])
    };
    if kind == ET_EXEC {
        return Loader::new("elf_fixed_address", Filter::NotApplicable);
    }
    let mut loader = Loader::new("elf_dynamic", Filter::Incomplete);
    if kind != ET_DYN {
        loader.notes.push(format!("ELF type {kind} is not decoded"));
        return loader;
    }
    let relative = match image.info.architecture.as_str() {
        "x86_64" => 8,
        "aarch64" => 1027,
        other => {
            loader
                .notes
                .push(format!("{other} ELF relocations are not decoded"));
            return loader;
        }
    };
    if !(little && wide) {
        loader
            .notes
            .push("only little-endian ELF64 relocations are decoded".into());
        return loader;
    }
    let dynamic = match image.elf_dynamic_bytes() {
        Ok(Some((dynamic, _))) => dynamic,
        Ok(None) => {
            // A position-independent image without a dynamic table.
            loader.filter = Filter::NotApplicable;
            return loader;
        }
        Err(error) => {
            loader.notes.push(format!("dynamic table: {error:#}"));
            return loader;
        }
    };
    let mut tags: HashMap<u64, u64> = HashMap::new();
    let mut packed = crate::elf_relr::Tags::default();
    for row in dynamic.chunks_exact(16) {
        let tag = u64::from_le_bytes(row[..8].try_into().expect("8 bytes"));
        if tag == 0 {
            break;
        }
        let value = u64::from_le_bytes(row[8..].try_into().expect("8 bytes"));
        packed.note(tag, value);
        tags.entry(tag).or_insert(value);
    }
    let mut complete = true;
    let (relr, incomplete) = crate::elf_relr::rows(image, &packed, MAX_RELR_SLOTS, stop);
    // The values are the stored words, which every reader has at hand.
    loader.relr = relr.into_iter().map(|(slot, _)| slot).collect();
    if let Some(reason) = incomplete {
        loader.notes.push(format!(
            "the packed relative relocations are incomplete: {reason}"
        ));
        complete = false;
    }
    // DT_REL.
    if tags.contains_key(&17) {
        loader.notes.push("DT_REL is not decoded".into());
        return loader;
    }
    // The rows are taken in the order a loader applies them: the last one
    // that names a slot stands.
    let mut rows_left = MAX_RELA_ROWS;
    let mut symbol = Vec::new();
    let incomplete = crate::elf_aps2::read(
        image,
        packed.older(),
        &mut crate::elf_aps2::Reader {
            emit: &mut |row| {
                if rows_left == 0 {
                    return false;
                }
                rows_left -= 1;
                match row.info & 0xffff_ffff {
                    0 => {}
                    kind if kind == relative => {
                        loader.relative.insert(row.offset, row.addend);
                    }
                    _ => {
                        loader.relative.remove(&row.offset);
                        symbol.push(row.offset);
                    }
                }
                true
            },
            full: crate::elf_relr::LIMIT,
            stop,
        },
    );
    if let Some(reason) = incomplete {
        loader.notes.push(format!(
            "Android's packed relocations are incomplete: {reason}"
        ));
        complete = false;
    }
    for (address, size, applies) in [
        (tags.get(&7), tags.get(&8), true),
        (tags.get(&23), tags.get(&2), tags.get(&20) == Some(&7)),
    ] {
        let (Some(&address), Some(&size)) = (address, size) else {
            continue;
        };
        if !applies {
            loader.notes.push("DT_JMPREL is not RELA".into());
            complete = false;
            continue;
        }
        let rows = size / 24;
        if rows > rows_left {
            complete = false;
        }
        let rows = rows.min(rows_left);
        rows_left -= rows;
        let Some(bytes) = image
            .pe_file_offset(address)
            .and_then(|offset| read_at(source, offset, rows * 24, stop))
        else {
            loader
                .notes
                .push(format!("relocation table at 0x{address:x} is unreadable"));
            complete = false;
            continue;
        };
        for row in bytes.chunks_exact(24) {
            let slot = u64::from_le_bytes(row[..8].try_into().expect("8 bytes"));
            let info = u64::from_le_bytes(row[8..16].try_into().expect("8 bytes"));
            let addend = u64::from_le_bytes(row[16..].try_into().expect("8 bytes"));
            match info & 0xffff_ffff {
                0 => {}
                kind if kind == relative => {
                    loader.relative.insert(slot, addend);
                }
                _ => {
                    loader.relative.remove(&slot);
                    symbol.push(slot);
                }
            }
        }
    }
    symbol.sort_unstable();
    symbol.dedup();
    loader.symbol = symbol;
    // Where a packed table shares bytes with another row, not every slot has
    // one known value: `elf_relative_relocations` says so.
    if complete
        && packed.declares()
        && let Ok(found) = image.elf_relative_relocations(MAX_RELR_SLOTS + MAX_RELA_ROWS as usize)
        && found.incomplete == Some(crate::elf_relr::OVERLAP)
    {
        loader.notes.push(format!(
            "the packed relocations are incomplete: {}",
            crate::elf_relr::OVERLAP
        ));
        complete = false;
    }
    if complete {
        loader.filter = Filter::Required;
    } else if loader.notes.is_empty() {
        loader
            .notes
            .push("relocation rows past the read bound".into());
    }
    loader
}

fn pe_loader(
    image: &Image,
    source: Option<&mut nav_format::Source>,
    width: usize,
    stop: &dyn Fn() -> bool,
) -> Loader {
    let mut loader = Loader::new("pe_base_relocations", Filter::Incomplete);
    let Some(source) = source else {
        return loader;
    };
    let read = |source: &mut nav_format::Source, offset: u64, len: usize| {
        source
            .read(offset, len)
            .ok()
            .filter(|bytes| bytes.len() == len)
    };
    let u16_at = |bytes: &[u8], at: usize| u16::from_le_bytes([bytes[at], bytes[at + 1]]);
    let u32_at = |bytes: &[u8], at: usize| {
        u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
    };
    let Some(dos) = read(source, 0, 0x40) else {
        return loader;
    };
    let pe = u64::from(u32_at(&dos, 0x3c));
    let Some(header) = read(source, pe, 24 + 240) else {
        return loader;
    };
    let characteristics = u16_at(&header, 22);
    let optional = 24;
    let (image_base, directories, count) = match u16_at(&header, optional) {
        0x10b => (
            u64::from(u32_at(&header, optional + 28)),
            optional + 96,
            u32_at(&header, optional + 92),
        ),
        0x20b => (
            u64::from_le_bytes(
                header[optional + 24..optional + 32]
                    .try_into()
                    .expect("8 bytes"),
            ),
            optional + 112,
            u32_at(&header, optional + 108),
        ),
        _ => return loader,
    };
    // IMAGE_FILE_RELOCS_STRIPPED, or no base relocation directory.
    let (rva, size) = if count > 5 && directories + 48 <= header.len() {
        (
            u64::from(u32_at(&header, directories + 40)),
            u64::from(u32_at(&header, directories + 44)),
        )
    } else {
        (0, 0)
    };
    if characteristics & 1 != 0 || rva == 0 || size == 0 {
        loader.model = "pe_fixed_address";
        loader.filter = Filter::NotApplicable;
        return loader;
    }
    if size > MAX_PE_RELOCATION_BYTES {
        loader
            .notes
            .push("base relocation directory past the read bound".into());
        return loader;
    }
    let Some(bytes) = image_base
        .checked_add(rva)
        .and_then(|address| image.pe_file_offset(address))
        .and_then(|offset| read_at(source, offset, size, stop))
    else {
        loader
            .notes
            .push("base relocation directory is unreadable".into());
        return loader;
    };
    let mut at = 0_usize;
    let mut complete = true;
    while at + 8 <= bytes.len() {
        let page = u64::from(u32_at(&bytes, at));
        let block = u32_at(&bytes, at + 4) as usize;
        if block < 8 || at + block > bytes.len() {
            complete = at + block == bytes.len() || block == 0 && page == 0;
            break;
        }
        for entry in bytes[at + 8..at + block].chunks_exact(2) {
            let entry = u16_at(entry, 0);
            let kind = entry >> 12;
            let slot_width = match kind {
                0 => continue,
                3 => 4,
                10 => 8,
                _ => {
                    complete = false;
                    continue;
                }
            };
            if slot_width == width {
                loader
                    .pe
                    .push(image_base + page + u64::from(entry & 0x0fff));
            }
        }
        at += block;
    }
    loader.pe.sort_unstable();
    loader.pe.dedup();
    if complete {
        loader.filter = Filter::Required;
    } else {
        loader
            .notes
            .push("base relocation blocks are malformed or of undecoded types".into());
    }
    loader
}

// Declared here rather than inside `fixtures`: a path from an inline
// module resolves through `src/data_refs/fixtures/`, which does not exist,
// and Linux will not walk `..` out of a missing directory.
#[cfg(test)]
#[path = "../tests/fixtures/macho_fixups/builder.rs"]
mod macho_fixup_builder;

#[cfg(test)]
pub(crate) mod fixtures {
    //! Images whose string is reached only from a data record
    //! `{name, function, flags, doc}`. Every offset is fixed here.

    fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
        bytes[at..at + value.len()].copy_from_slice(value);
    }

    fn le64(bytes: &mut [u8], at: usize, value: u64) {
        put(bytes, at, &value.to_le_bytes());
    }

    fn le32(bytes: &mut [u8], at: usize, value: u32) {
        put(bytes, at, &value.to_le_bytes());
    }

    /// `fixtures::elf64` (ET_EXEC, no relocation metadata for data) with:
    ///
    /// | address  | content                                         |
    /// |----------|-------------------------------------------------|
    /// | 0x600240 | `.rodata` "table_entry\0"                       |
    /// | 0x600250 | `.rodata` "entry documentation\0"               |
    /// | 0x60026b | `.rodata` the word 0x600240, unaligned           |
    /// | 0x7002a0 | `.data` record: 0x600240, 0x400110 (`helper`), 4, 0x600250 |
    /// | file 0x2d8 | `.comment` (not loaded) holds 0x600240        |
    pub(crate) fn elf_record() -> Vec<u8> {
        let mut b = crate::strings::fixtures::elf64();
        put(&mut b, 0x240, b"table_entry\0");
        put(&mut b, 0x24c, &[0; 4]);
        put(&mut b, 0x250, b"entry documentation\0");
        put(&mut b, 0x26b, &0x600240_u64.to_le_bytes());
        le64(&mut b, 0x2a0, 0x600240);
        le64(&mut b, 0x2a8, 0x400110);
        le64(&mut b, 0x2b0, 4);
        le64(&mut b, 0x2b8, 0x600250);
        le64(&mut b, 0x2d8, 0x600240);
        b
    }

    /// `fixtures::pe64` (base 0x140000000) with a `.reloc` section and:
    ///
    /// | address     | content                                        |
    /// |-------------|------------------------------------------------|
    /// | 0x140002000 | `.rdata` "Hello from PE\0" (as the fixture)    |
    /// | 0x140002040 | `.rdata` "entry documentation\0"               |
    /// | 0x140002080 | record: 0x140002000, 0x140001000, 4, 0x140002040 (three DIR64 relocations) |
    /// | 0x1400020a0 | the word 0x140002000 without a base relocation |
    /// | 0x140003000 | `.reloc` one block for page 0x2000             |
    pub(crate) fn pe_record() -> Vec<u8> {
        let mut b = crate::strings::fixtures::pe64();
        b.resize(0x800, 0);
        put(&mut b, 0x86, &3_u16.to_le_bytes()); // NumberOfSections
        let optional = 0x98;
        le32(&mut b, optional + 56, 0x4000); // SizeOfImage
        le32(&mut b, optional + 112 + 5 * 8, 0x3000); // base relocation RVA
        le32(&mut b, optional + 112 + 5 * 8 + 4, 16); // and size
        let at = 0x188 + 2 * 40;
        put(&mut b, at, b".reloc\0\0");
        le32(&mut b, at + 8, 0x10);
        le32(&mut b, at + 12, 0x3000);
        le32(&mut b, at + 16, 0x200);
        le32(&mut b, at + 20, 0x600);
        le32(&mut b, at + 36, 0x4200_0040);
        put(&mut b, 0x440, b"entry documentation\0");
        le64(&mut b, 0x480, 0x1_4000_2000);
        le64(&mut b, 0x488, 0x1_4000_1000);
        le64(&mut b, 0x490, 4);
        le64(&mut b, 0x498, 0x1_4000_2040);
        le64(&mut b, 0x4a0, 0x1_4000_2000);
        // IMAGE_BASE_RELOCATION: page RVA, block size, DIR64 entries.
        le32(&mut b, 0x600, 0x2000);
        le32(&mut b, 0x604, 16);
        for (index, offset) in [0x080_u16, 0x088, 0x098].into_iter().enumerate() {
            put(
                &mut b,
                0x608 + index * 2,
                &((10 << 12) | offset).to_le_bytes(),
            );
        }
        b
    }

    pub(crate) const MACHO_BASE: u64 = 0x1_0000_0000;

    /// The fixup builder's x86-64 image with `DYLD_CHAINED_PTR_64` rebases:
    ///
    /// | address (from base) | content                                   |
    /// |---------------------|-------------------------------------------|
    /// | 0x2000 | `__TEXT,__const` "table_entry\0"                       |
    /// | 0x2020 | `__TEXT,__const` "entry documentation\0"               |
    /// | 0x4000 | `__DATA_CONST,__const` record: rebase to 0x2000, rebase to 0x1000 (`__text`), 4, rebase to 0x2020 |
    /// | 0x4020 | the plain word base + 0x2000, which no fixup writes    |
    ///
    /// A chained rebase stores the target in bits 0..36 and the stride
    /// count to the next fixup (4 bytes each) in bits 51..63, so the stored
    /// words of the record do not equal their targets.
    pub(crate) fn macho_record() -> Vec<u8> {
        use super::macho_fixup_builder as builder;
        let starts = builder::SegmentStarts {
            page_size: 0x4000,
            pointer_format: crate::macho_fixups::format::PTR_64,
            segment_offset: builder::DATA,
            max_valid_pointer: 0,
            page_count: 1,
            page_starts: vec![0],
        };
        let blob = builder::chained(&[None, Some(starts), None], 1, &[], 0, b"\0");
        let rebase = |target: u64, next: u64| (MACHO_BASE + target) | (next << 51);
        let slots = [
            builder::slot64(builder::DATA, rebase(0x2000, 2)),
            builder::slot64(builder::DATA + 8, rebase(0x1000, 4)),
            builder::slot64(builder::DATA + 0x10, 4),
            builder::slot64(builder::DATA + 0x18, rebase(0x2020, 0)),
            builder::slot64(builder::DATA + 0x20, MACHO_BASE + 0x2000),
        ];
        let mut bytes = builder::image(
            builder::CPU_TYPE_X86_64,
            3,
            MACHO_BASE,
            builder::Fixups::Chained(blob),
            &slots,
        );
        put(&mut bytes, 0x2000, b"table_entry\0");
        put(&mut bytes, 0x2020, b"entry documentation\0");
        bytes
    }
}
