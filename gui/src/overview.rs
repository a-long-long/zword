// theme-lint: 0
//! Binary overview: entry point, segments, imports and exports.
//!
//! Everything here is observed metadata read from the file's own tables:
//! `inspect_artifact` for the entry, image base, segments and (Mach-O)
//! sections, `read_symbols` for ELF and Mach-O imports and exports, and
//! `read_pe_imports` / `read_pe_exports` for PE. Rows are plain text from
//! the file. Newer engines add dyld linkage (sources, flags, the stubs and
//! slots an import is bound into) and PE export addresses; every such field
//! is optional, so an older `zword-mcp` gives the earlier, plainer rows.

mod columns;
pub use columns::*;

use egui::{Align, Layout, RichText, Ui};
use egui_extras::Column;
use serde_json::{Value, json};

use crate::mcp::tools::{Status, hex, parse_address};
use crate::remote::Remote;
use crate::theme::{self, fonts, palette, text, tokens, widgets};
use crate::views::inspection::{Action, ByteRange};
use crate::worker::Worker;

const PAGE: usize = 128;
/// The engine's PE table readers take at most 64 rows a page.
const PE_PAGE: usize = 64;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Tab {
    #[default]
    Summary,
    Imports,
    Exports,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Segment {
    pub name: String,
    pub address: Option<u64>,
    pub file_offset: Option<u64>,
    pub file_size: u64,
    pub memory_size: u64,
    pub readable: bool,
    pub writable: bool,
    pub executable: bool,
}

impl Segment {
    pub fn permissions(&self) -> String {
        let flag = |on, c| if on { c } else { '-' };
        [
            flag(self.readable, 'r'),
            flag(self.writable, 'w'),
            flag(self.executable, 'x'),
        ]
        .iter()
        .collect()
    }
}

/// A Mach-O section as its load command declares it.
#[derive(Clone, Debug, PartialEq)]
pub struct Section {
    pub segment: String,
    pub name: String,
    pub address: Option<u64>,
    pub size: u64,
    /// None for zero-fill sections, which have no bytes in the file.
    pub file_offset: Option<u64>,
    /// The `S_` type, such as `regular`, `symbol_stubs` or `zerofill`.
    pub kind: Option<String>,
    pub flags: Option<u64>,
    pub instructions: bool,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Summary {
    pub format: Option<String>,
    pub architecture: Option<String>,
    pub entry: Option<u64>,
    /// The preferred load address (engines before 0.2.2 do not give it).
    pub image_base: Option<u64>,
    pub segments: Vec<Segment>,
    pub segments_total: Option<usize>,
    pub next_offset: Option<usize>,
    /// Mach-O only, and only from engines that report the section table.
    pub sections: Vec<Section>,
    pub sections_total: Option<usize>,
    /// `pe32` or `pe32+` from the PE optional header.
    pub pe_magic: Option<String>,
    pub status: Status,
}

/// What the GUI needs to turn a PE RVA into an address to open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeImage {
    pub image_base: u64,
    /// Width of an IAT slot: 8 in PE32+, 4 in PE32.
    pub pointer_size: u64,
}

/// Which tables hold the imports and exports of this format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SymbolSource {
    /// `read_symbols` with view imports or exports (ELF and thin Mach-O).
    SymbolTable,
    /// `read_pe_imports` and `read_pe_exports`.
    Pe,
    /// No import or export reader for this format.
    Unsupported,
}

fn text(value: &Value) -> Option<String> {
    value.as_str().map(text::display_label)
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(text::display_label)
        .collect()
}

impl Summary {
    pub fn parse(reply: &Value) -> Result<Self, String> {
        let image = &reply["observed"]["image"];
        if !image.is_object() {
            return Err(crate::mcp::tools::reply_message(
                reply,
                "The server returned no image description for this binary.",
            ));
        }
        let segments = image["segments"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|segment| Segment {
                name: text(&segment["name"]).unwrap_or_default(),
                address: parse_address(&segment["address"]),
                file_offset: segment["file_offset"].as_u64(),
                file_size: segment["file_size"].as_u64().unwrap_or(0),
                memory_size: segment["memory_size"].as_u64().unwrap_or(0),
                readable: segment["readable"].as_bool().unwrap_or(false),
                writable: segment["writable"].as_bool().unwrap_or(false),
                executable: segment["executable"].as_bool().unwrap_or(false),
            })
            .collect();
        let sections: Vec<Section> = image["sections"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|section| Section {
                segment: text(&section["segment"]).unwrap_or_default(),
                name: text(&section["name"]).unwrap_or_default(),
                address: parse_address(&section["address"]),
                size: section["size"].as_u64().unwrap_or(0),
                file_offset: section["file_offset"].as_u64(),
                kind: text(&section["type"]),
                flags: section["flags"].as_u64(),
                instructions: section["instructions"].as_bool().unwrap_or(false),
            })
            .collect();
        let page = &reply["segments_page"];
        Ok(Self {
            format: text(&image["format"]),
            architecture: text(&image["architecture"]),
            entry: parse_address(&image["entry"]),
            image_base: parse_address(&image["image_base"]),
            segments,
            segments_total: page["total"].as_u64().map(|n| n as usize),
            next_offset: page["next_offset"].as_u64().map(|n| n as usize),
            sections_total: image["sections_total"].as_u64().map(|n| n as usize),
            sections,
            pe_magic: text(&reply["observed"]["pe_header"]["magic"]),
            status: Status::parse(&reply["status"]),
        })
    }

    /// The PE image base and slot width; None for other formats and for
    /// engines that do not report the image base.
    pub fn pe_image(&self) -> Option<PeImage> {
        if self.symbol_source() != SymbolSource::Pe {
            return None;
        }
        let pointer_size = match (self.pe_magic.as_deref(), self.architecture.as_deref()) {
            (Some("pe32+"), _) => 8,
            (Some("pe32"), _) => 4,
            (_, Some("x86" | "arm")) => 4,
            _ => 8,
        };
        Some(PeImage {
            image_base: self.image_base?,
            pointer_size,
        })
    }

    /// Hex digits of an address column for this image: 8 for a 32-bit
    /// image, 16 above that (see [`text::addr_width`]).
    pub fn address_digits(&self) -> usize {
        let segments = self.segments.iter().filter_map(|segment| {
            let address = segment.address?;
            Some(address.saturating_add(segment.memory_size.saturating_sub(1)))
        });
        let sections = self.sections.iter().filter_map(|section| section.address);
        let highest = segments
            .chain(sections)
            .chain(self.entry)
            .chain(self.image_base)
            .max()
            .unwrap_or(0);
        text::addr_width(highest)
    }

    pub fn symbol_source(&self) -> SymbolSource {
        match self.format.as_deref() {
            Some("pe") => SymbolSource::Pe,
            Some("elf" | "macho") => SymbolSource::SymbolTable,
            _ => SymbolSource::Unsupported,
        }
    }
}

/// A stub or pointer slot that the loader binds an import into.
#[derive(Clone, Debug, PartialEq)]
pub struct Binding {
    pub address: u64,
    /// `stub`, `non_lazy_symbol_pointer`, `lazy_symbol_pointer`, ...
    pub kind: String,
    pub section: Option<String>,
    /// The tables that name the slot.
    pub tables: Vec<String>,
}

impl Binding {
    fn describe(&self) -> String {
        let mut text = format!("{} {}", hex(self.address), self.kind);
        if let Some(section) = &self.section {
            text.push_str(&format!(" in {section}"));
        }
        if !self.tables.is_empty() {
            text.push_str(&format!(" ({})", self.tables.join(", ")));
        }
        text
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SymbolRow {
    pub name: String,
    pub library: Option<String>,
    /// A virtual address the GUI can navigate to: an export's address, or
    /// the stub (else the first pointer slot) an import is bound into.
    pub address: Option<u64>,
    /// What `address` is, or for a row without one, the location text or
    /// the reason there is nothing to open (RVA, forwarder, absolute).
    pub detail: Option<String>,
    /// Shown on hover over `detail` when the row has no address.
    pub hint: Option<String>,
    /// `weak_import`, `weak_definition`, `reexport`, `stub_and_resolver`,
    /// `thread_local`, `absolute`.
    pub flags: Vec<String>,
    /// A re-export's target or a forwarder, shown after the name.
    pub note: Option<String>,
    pub resolver: Option<u64>,
    pub bindings: Vec<Binding>,
    pub bindings_total: usize,
    /// One line per table entry joined into the row.
    pub sources: Vec<String>,
    pub issues: Vec<String>,
    /// Set for a data slot (a PE IAT entry): `address` opens as this many
    /// bytes rather than as code.
    pub bytes: Option<u64>,
    /// The symbol as the file spells it, when `name` is its demangling:
    /// the spelling to match against pseudocode and other tools.
    pub raw_name: Option<String>,
    /// How the engine demangled `name` (`demangle_scheme`), when it says.
    pub demangle_scheme: Option<String>,
}

impl SymbolRow {
    /// The hover text for the name: where the row comes from.
    pub fn provenance(&self) -> String {
        let mut lines = Vec::new();
        if let Some(raw) = &self.raw_name {
            lines.push(format!("Symbol {raw}"));
        }
        if let Some(scheme) = &self.demangle_scheme {
            lines.push(format!(
                "Demangled as {}",
                crate::mcp::states::demangle_scheme_label(scheme)
            ));
        }
        if let (Some(detail), Some(_)) = (&self.detail, self.address) {
            lines.push(detail.clone());
        }
        if let Some(resolver) = self.resolver {
            lines.push(format!("Resolver at {}", hex(resolver)));
        }
        if !self.bindings.is_empty() {
            lines.push(format!(
                "Bound into {}:",
                count(self.bindings_total, "slot")
            ));
            lines.extend(self.bindings.iter().map(|b| format!("  {}", b.describe())));
            if self.bindings_total > self.bindings.len() {
                lines.push(format!(
                    "  and {} more",
                    self.bindings_total - self.bindings.len()
                ));
            }
        }
        if !self.sources.is_empty() {
            lines.push("Read from:".into());
            lines.extend(self.sources.iter().map(|source| format!("  {source}")));
        }
        if !self.issues.is_empty() {
            lines.push(format!("Issues: {}", self.issues.join(", ")));
        }
        lines.join("\n")
    }
}

fn count(n: usize, noun: &str) -> String {
    if n == 1 {
        format!("1 {noun}")
    } else {
        format!("{n} {noun}s")
    }
}

/// Short label for a linkage flag.
pub fn flag_label(flag: &str) -> &str {
    match flag {
        "weak_import" => "weak",
        "weak_definition" => "weak def",
        "reexport" => "re-export",
        "stub_and_resolver" => "resolver",
        "thread_local" => "thread-local",
        other => other,
    }
}

fn source_line(source: &Value) -> String {
    let mut text = source["table"].as_str().unwrap_or("?").to_owned();
    if let Some(index) = source["index"].as_u64() {
        text.push_str(&format!(" #{index}"));
    }
    if let Some(offset) = source["entry_file_offset"].as_u64() {
        text.push_str(&format!(" at file 0x{offset:x}"));
    }
    if let Some(library) = source["library"].as_str() {
        text.push_str(&format!(", {library}"));
    }
    if let Some(ordinal) = source["library_ordinal"].as_i64() {
        text.push_str(&format!(" (ordinal {ordinal})"));
    }
    let opcodes = strings(&source["opcode_tables"]);
    if !opcodes.is_empty() {
        text.push_str(&format!(", {}", opcodes.join("/")));
    }
    if let Some(address) = parse_address(&source["address"]) {
        text.push_str(&format!(", address {}", hex(address)));
    }
    if let Some(flags) = source["export_flags"].as_u64() {
        text.push_str(&format!(", flags 0x{flags:x}"));
    }
    if source["weak"].as_bool() == Some(true) {
        text.push_str(", weak");
    }
    text::display_label(&text)
}

/// One table a page reads, and whether it could be read.
#[derive(Clone, Debug, PartialEq)]
pub struct TableState {
    pub table: String,
    /// `present`, `absent`, `partial`, `unreadable`, `unsupported`, `failed`.
    pub state: String,
    pub entries: Option<u64>,
    pub file_offset: Option<u64>,
    pub entry_size: Option<u64>,
}

impl TableState {
    pub fn label(&self) -> String {
        match (self.state.as_str(), self.entries) {
            ("present", Some(entries)) => format!("{} {entries}", self.table),
            ("present", None) => self.table.clone(),
            (state, _) => format!("{} {state}", self.table),
        }
    }

    pub fn color(&self) -> egui::Color32 {
        match self.state.as_str() {
            "present" => palette().observed,
            "absent" => palette().text_muted,
            "partial" | "unsupported" => palette().warn,
            _ => palette().bad,
        }
    }
}

/// What a symbols page tells about the image, for deciding which of the
/// engine's "not read" sources could matter to it. `None` is unknown.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ImageFacts {
    pub big_endian: Option<bool>,
    pub bits: Option<u32>,
    pub aarch64: Option<bool>,
    /// Whether the image binds through `LC_DYLD_INFO` opcodes that the engine
    /// could not read in full (the only place threaded binds can hide).
    pub unread_bind_opcodes: Option<bool>,
}

impl ImageFacts {
    /// From a `read_symbols` reply: the architecture name, then the tables
    /// the engine actually read, which win where they say more.
    pub fn from_symbols(reply: &Value, tables: &[TableState]) -> Self {
        let architecture = reply["architecture"].as_str().unwrap_or("");
        let mut facts = match architecture {
            "aarch64" | "arm64" | "arm64e" => Self {
                big_endian: Some(false),
                bits: Some(64),
                aarch64: Some(true),
                ..Self::default()
            },
            "x86_64" | "amd64" => Self {
                big_endian: Some(false),
                bits: Some(64),
                aarch64: Some(false),
                ..Self::default()
            },
            "x86" | "i386" | "arm" => Self {
                big_endian: Some(false),
                bits: Some(32),
                aarch64: Some(false),
                ..Self::default()
            },
            ppc if ppc.starts_with("ppc") || ppc.starts_with("powerpc") => Self {
                big_endian: Some(true),
                bits: Some(if ppc.contains("64") { 64 } else { 32 }),
                aarch64: Some(false),
                ..Self::default()
            },
            _ => Self::default(),
        };
        if reply["format"].as_str() != Some("macho") {
            return facts;
        }
        for table in tables {
            match (table.table.as_str(), table.state.as_str()) {
                // A Mach-O nlist entry is 16 bytes in 64-bit images, 12 in 32-bit.
                ("symtab", _) => match table.entry_size {
                    Some(16) => facts.bits = Some(64),
                    Some(12) => facts.bits = Some(32),
                    _ => {}
                },
                // The engine reads loader fixups of little-endian images only
                // and names the table it found; a big-endian image gets an
                // unsupported `loader_fixups` row.
                ("loader_fixups", "unsupported") => facts.big_endian = Some(true),
                ("loader_fixups", _) => {
                    facts.big_endian = Some(false);
                    facts.unread_bind_opcodes = Some(false);
                }
                ("chained_fixups" | "firmware_chain_starts", _) => {
                    facts.big_endian = Some(false);
                    facts.unread_bind_opcodes = Some(false);
                }
                ("dyld_info_binds", state) => {
                    facts.big_endian = Some(false);
                    facts.unread_bind_opcodes = Some(state != "present" && state != "absent");
                }
                _ => {}
            }
        }
        facts
    }

    /// Whether a source the engine does not read could hold names of this
    /// image. Sources it cannot judge always count.
    pub fn could_use(&self, source: &str) -> bool {
        if source.contains("big-endian") {
            self.big_endian != Some(false)
        } else if source.contains("32-bit") {
            self.bits != Some(64)
        } else if source.contains("BIND_OPCODE_THREADED") {
            self.aarch64 != Some(false) && self.unread_bind_opcodes != Some(false)
        } else {
            true
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct SymbolPage {
    pub rows: Vec<SymbolRow>,
    pub next_offset: Option<usize>,
    pub status: Status,
    pub notes: Vec<String>,
    /// Name sources the engine does not read that could apply to this image.
    pub not_read: Vec<String>,
    /// Sources the engine does not read that this image does not use.
    pub not_read_elsewhere: Vec<String>,
    /// The tables behind a Mach-O imports or exports page (newer engines).
    pub tables: Vec<TableState>,
    pub warnings: Vec<String>,
}

fn parse_symbol(symbol: &Value) -> SymbolRow {
    let navigable = symbol["address_kind"].as_str() != Some("section_offset");
    let flags = strings(&symbol["flags"]);
    let bindings: Vec<Binding> = symbol["bindings"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|binding| {
            Some(Binding {
                address: parse_address(&binding["address"])?,
                kind: text::display_label(binding["kind"].as_str().unwrap_or("slot")),
                section: text(&binding["section"]),
                tables: strings(&binding["tables"]),
            })
        })
        .collect();
    let bindings_total = symbol["bindings_total"]
        .as_u64()
        .map_or(0, |n| n as usize)
        .max(bindings.len());
    let kind = text(&symbol["kind"]);
    let reexport = &symbol["reexport"];
    let note = reexport.is_object().then(|| {
        let library = reexport["library"].as_str().map_or_else(
            || format!("library #{}", reexport["library_ordinal"]),
            str::to_owned,
        );
        match reexport["imported_name"].as_str().filter(|n| !n.is_empty()) {
            Some(name) => format!("-> {library} {name}"),
            None => format!("-> {library}"),
        }
    });
    let demangled = symbol["demangled"].as_str().filter(|name| !name.is_empty());
    let mut row = SymbolRow {
        name: demangled
            .or(symbol["name"].as_str())
            .map(text::display_label)
            .unwrap_or_default(),
        raw_name: demangled
            .and(symbol["name"].as_str())
            .filter(|raw| Some(*raw) != demangled)
            .map(text::display_label),
        demangle_scheme: symbol["demangle_scheme"].as_str().map(text::display_label),
        library: text(&symbol["library"]),
        resolver: parse_address(&symbol["resolver_address"]).filter(|_| navigable),
        sources: symbol["sources"]
            .as_array()
            .into_iter()
            .flatten()
            .map(source_line)
            .collect(),
        issues: strings(&symbol["issues"]),
        bindings_total,
        note: note.as_deref().map(text::display_label),
        ..Default::default()
    };
    let own = parse_address(&symbol["address"]).filter(|_| navigable);
    // Prefer the stub: it is code that the import's callers branch to.
    let slot = bindings
        .iter()
        .find(|binding| binding.kind == "stub")
        .or(bindings.first())
        .filter(|_| navigable);
    if flags.iter().any(|flag| flag == "absolute") {
        row.detail = Some(match parse_address(&symbol["absolute_value"]) {
            Some(value) => format!("= 0x{value:x}"),
            None => "absolute".into(),
        });
        row.hint = Some("An absolute export is a value, not an address in this file.".into());
    } else if row.note.is_some() && own.is_none() {
        row.detail = Some("re-export".into());
        row.hint = Some("Re-exported from another library; nothing in this file to open.".into());
    } else if let Some(address) = own {
        row.address = Some(address);
        row.detail = kind;
    } else if let Some(slot) = slot {
        row.address = Some(slot.address);
        row.detail = Some(match &slot.section {
            Some(section) => format!("{} in {section}", slot.kind),
            None => slot.kind.clone(),
        });
    } else {
        row.detail = kind;
    }
    row.flags = flags;
    row.bindings = bindings;
    row
}

impl SymbolPage {
    /// A `read_symbols` reply. Engines before 0.2.2 send only the symbol
    /// table fields; every newer field is optional.
    pub fn parse_symbols(reply: &Value) -> Result<Self, String> {
        let symbols = reply["symbols"].as_array().ok_or_else(|| {
            crate::mcp::tools::reply_message(reply, "The server returned no symbol rows.")
        })?;
        let rows = symbols.iter().map(parse_symbol).collect();
        let mut notes = Vec::new();
        if reply["address_kind"].as_str() == Some("relocatable_offset") {
            notes.push("Addresses are section offsets of a relocatable file.".into());
        }
        let tables: Vec<TableState> = reply["tables"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|table| {
                Some(TableState {
                    table: text::display_label(table["table"].as_str()?),
                    state: text::display_label(table["state"].as_str().unwrap_or("unknown")),
                    entries: table["entries"].as_u64(),
                    file_offset: table["file_offset"].as_u64(),
                    entry_size: table["entry_size"].as_u64(),
                })
            })
            .collect();
        let facts = ImageFacts::from_symbols(reply, &tables);
        let (not_read, not_read_elsewhere) = strings(&reply["not_read"])
            .into_iter()
            .partition(|source| facts.could_use(source));
        Ok(Self {
            rows,
            next_offset: next_offset(reply),
            status: Status::parse(&reply["status"]),
            notes,
            not_read,
            not_read_elsewhere,
            tables,
            warnings: strings(&reply["warnings"]),
        })
    }

    /// A `read_pe_imports` or `read_pe_exports` reply. With the image's
    /// base (engines from 0.2.2 on) an import's IAT slot is an address to
    /// show as bytes; without it the row keeps the RVA as text.
    pub fn parse_pe(reply: &Value, exports: bool, image: Option<PeImage>) -> Result<Self, String> {
        let records = reply["records"].as_array().ok_or_else(|| {
            crate::mcp::tools::reply_message(reply, "The server returned no PE table rows.")
        })?;
        let rows = records
            .iter()
            .map(|record| {
                let ordinal = record["ordinal"].as_u64();
                let mut row = SymbolRow {
                    name: record["name"]["text"]
                        .as_str()
                        .map(text::display_label)
                        .or_else(|| ordinal.map(|n| format!("#{n}")))
                        .unwrap_or_default(),
                    library: text(&record["library"]["text"]),
                    ..Default::default()
                };
                if !exports {
                    let rva = record["iat_rva"].as_u64();
                    if let Some(rva) = rva {
                        let mut source = format!("IAT RVA 0x{rva:x}");
                        if let Some(offset) = record["iat_file_offset"].as_u64() {
                            source.push_str(&format!(" at file 0x{offset:x}"));
                        }
                        if let Some(hint) = record["hint"].as_u64() {
                            source.push_str(&format!(", hint {hint}"));
                        }
                        if let Some(ordinal) = ordinal {
                            source.push_str(&format!(", ordinal {ordinal}"));
                        }
                        row.sources.push(source);
                    }
                    match (rva, image) {
                        (Some(rva), Some(image)) => {
                            row.address = image.image_base.checked_add(rva);
                            row.bytes = Some(image.pointer_size);
                            row.detail = Some("IAT slot".into());
                        }
                        (Some(rva), None) => {
                            row.detail = Some(format!("IAT RVA 0x{rva:x}"));
                            row.hint = Some(
                                "This engine gives no image base; a newer zword-mcp makes the IAT slot openable."
                                    .into(),
                            );
                        }
                        (None, _) => {}
                    }
                } else if let Some(forwarder) = record["forwarder"]["text"].as_str() {
                    row.detail = Some(format!("forwarded to {}", text::display_label(forwarder)));
                    row.hint = Some(
                        "A forwarded export has no code in this file: the loader resolves it in the named DLL."
                            .into(),
                    );
                } else {
                    let rva = record["target_rva"]
                        .as_u64()
                        .map(|rva| format!("RVA 0x{rva:x}"));
                    match parse_address(&record["target_address"]) {
                        Some(address) => row.address = Some(address),
                        None => {
                            row.hint = Some(
                                "This engine gives only the RVA; a newer zword-mcp gives the address to open."
                                    .into(),
                            )
                        }
                    }
                    row.detail = rva;
                }
                if let Some(ordinal) = ordinal.filter(|_| exports) {
                    row.sources.push(format!("export ordinal {ordinal}"));
                }
                row
            })
            .collect();
        let notes = reply["diagnostic"]
            .as_str()
            .map(|value| vec![text::display_label(value)])
            .unwrap_or_default();
        Ok(Self {
            rows,
            next_offset: next_offset(reply),
            status: Status::parse(&reply["status"]),
            notes,
            not_read: Vec::new(),
            not_read_elsewhere: Vec::new(),
            tables: Vec::new(),
            warnings: Vec::new(),
        })
    }
}

fn next_offset(reply: &Value) -> Option<usize> {
    reply["next_offset"].as_u64().map(|n| n as usize)
}

/// The tool call for one page of imports or exports.
pub fn symbol_request(
    source: SymbolSource,
    binary_id: &str,
    exports: bool,
    query: &str,
    offset: usize,
) -> Option<(&'static str, Value)> {
    match source {
        SymbolSource::SymbolTable => {
            let mut arguments = json!({
                "binary_id": binary_id,
                "view": if exports { "exports" } else { "imports" },
                "offset": offset,
                "limit": PAGE,
            });
            if !query.trim().is_empty() {
                arguments["query"] = json!(query.trim());
                arguments["ignore_case"] = json!(true);
            }
            Some(("read_symbols", arguments))
        }
        SymbolSource::Pe => Some((
            if exports {
                "read_pe_exports"
            } else {
                "read_pe_imports"
            },
            json!({ "binary_id": binary_id, "offset": offset, "limit": PE_PAGE }),
        )),
        SymbolSource::Unsupported => None,
    }
}

#[derive(Default)]
struct SymbolList {
    rows: Vec<SymbolRow>,
    status: Option<Status>,
    next: Option<usize>,
    notes: Vec<String>,
    not_read: Vec<String>,
    not_read_elsewhere: Vec<String>,
    tables: Vec<TableState>,
    warnings: Vec<String>,
    error: Option<String>,
    /// For PE imports: the image base that makes IAT slots openable.
    pe_image: Option<PeImage>,
    query: String,
    requested: bool,
    remote: Remote<(usize, SymbolPage)>,
}

impl SymbolList {
    fn reset(&mut self) {
        self.remote.cancel();
        let query = std::mem::take(&mut self.query);
        *self = Self::default();
        self.query = query;
    }

    fn request(
        &mut self,
        ctx: &egui::Context,
        worker: &Worker,
        source: SymbolSource,
        binary_id: &str,
        exports: bool,
        offset: usize,
    ) {
        self.requested = true;
        self.error = None;
        let Some((tool, arguments)) =
            symbol_request(source, binary_id, exports, &self.query, offset)
        else {
            return;
        };
        let image = self.pe_image;
        self.remote.request(ctx, worker, move |worker, current| {
            let reply = worker.call(tool, arguments, current)?;
            let page = match source {
                SymbolSource::Pe => SymbolPage::parse_pe(&reply, exports, image)?,
                _ => SymbolPage::parse_symbols(&reply)?,
            };
            Ok((offset, page))
        });
    }

    fn receive(&mut self) {
        match self.remote.poll() {
            Some(Ok((offset, page))) => {
                if offset == 0 {
                    self.rows.clear();
                    self.notes.clear();
                    self.warnings.clear();
                    self.not_read.clear();
                    self.not_read_elsewhere.clear();
                }
                if offset == 0 || !page.tables.is_empty() {
                    self.tables = page.tables;
                }
                for warning in page.warnings {
                    if !self.warnings.contains(&warning) {
                        self.warnings.push(warning);
                    }
                }
                self.rows.extend(page.rows);
                self.next = page.next_offset.filter(|&next| next > offset);
                if offset == 0 || page.status != Status::Complete {
                    self.status = Some(page.status);
                }
                for (into, from) in [
                    (&mut self.notes, page.notes),
                    (&mut self.not_read, page.not_read),
                    (&mut self.not_read_elsewhere, page.not_read_elsewhere),
                ] {
                    for line in from {
                        if !into.contains(&line) {
                            into.push(line);
                        }
                    }
                }
            }
            Some(Err(error)) => self.error = Some(error),
            None => {}
        }
    }
}

/// The overview pane's state, kept per open binary.
#[derive(Default)]
pub struct Overview {
    binary: Option<(u64, String)>,
    pub tab: Tab,
    summary: Option<Result<Summary, String>>,
    summary_remote: Remote<Summary>,
    imports: SymbolList,
    exports: SymbolList,
}

impl Overview {
    fn select_binary(&mut self, generation: u64, binary_id: &str) {
        if self
            .binary
            .as_ref()
            .is_some_and(|(g, id)| *g == generation && id == binary_id)
        {
            return;
        }
        self.binary = Some((generation, binary_id.to_owned()));
        self.summary = None;
        self.summary_remote.cancel();
        self.imports.reset();
        self.exports.reset();
    }

    pub fn show(
        &mut self,
        ui: &mut Ui,
        worker: &Worker,
        binary: Option<(u64, &str)>,
    ) -> Option<Action> {
        let Some((generation, binary_id)) = binary else {
            widgets::empty_state(ui, "Open a binary to see its overview.", None);
            return None;
        };
        self.select_binary(generation, binary_id);
        let ctx = ui.ctx().clone();
        if let Some(result) = self.summary_remote.poll() {
            self.summary = Some(result);
        }
        if self.summary.is_none() && !self.summary_remote.pending() {
            let id = binary_id.to_owned();
            self.summary_remote
                .request(&ctx, worker, move |worker, current| {
                    let reply = worker.call(
                        "inspect_artifact",
                        json!({ "binary_id": id, "limit": 64 }),
                        current,
                    )?;
                    Summary::parse(&reply)
                });
        }
        self.imports.receive();
        self.exports.receive();

        ui.horizontal(|ui| {
            for (tab, label) in [
                (Tab::Summary, "Image"),
                (Tab::Imports, "Imports"),
                (Tab::Exports, "Exports"),
            ] {
                if widgets::sub_tab(ui, self.tab == tab, label).clicked() {
                    self.tab = tab;
                }
            }
            ui.label(text::caption("Observed").color(palette().observed))
                .on_hover_text("Read from the file's own tables");
        });
        let summary = match &self.summary {
            None => {
                ui.spinner();
                return None;
            }
            Some(Err(error)) => {
                error_line(ui, error);
                if ui.add(widgets::small_action("Retry")).clicked() {
                    self.summary = None;
                }
                return None;
            }
            Some(Ok(summary)) => summary.clone(),
        };
        match self.tab {
            Tab::Summary => summary_view(ui, &summary),
            Tab::Imports | Tab::Exports => {
                let exports = self.tab == Tab::Exports;
                let source = summary.symbol_source();
                let list = if exports {
                    &mut self.exports
                } else {
                    &mut self.imports
                };
                if source == SymbolSource::Unsupported {
                    widgets::empty_state(
                        ui,
                        &format!(
                            "No {} reader for {} files. This is not evidence that the file has none.",
                            if exports { "export" } else { "import" },
                            summary.format.as_deref().unwrap_or("these"),
                        ),
                        None,
                    );
                    return None;
                }
                list.pe_image = summary.pe_image();
                if !list.requested {
                    list.request(&ctx, worker, source, binary_id, exports, 0);
                }
                let digits = summary.address_digits();
                symbol_view(ui, &ctx, worker, list, source, binary_id, exports, digits)
            }
        }
    }
}

/// An error under a pane: one plain sentence in `bad`; the raw text (with
/// the tool that failed) on hover.
pub(crate) fn error_line(ui: &mut Ui, raw: &str) -> egui::Response {
    let error = text::error_text(raw);
    let response = ui.label(text::caption(&error.message).color(palette().bad));
    match error.detail {
        Some(detail) => response.on_hover_text(detail),
        None => response,
    }
}

/// A status word in sentence case ("Partial"), ▲ when it warns, with an
/// optional tooltip.
pub(crate) fn status_badge(ui: &mut Ui, status: &Status, tooltip: &str) -> egui::Response {
    let mut label = crate::i18n::tr(&text::sentence_case(status.label())).to_owned();
    if theme::status_warns(status) {
        label = format!("{} {label}", text::WARN_GLYPH);
    }
    let response = ui.label(text::caption(label).color(theme::status_color(status)));
    if tooltip.is_empty() {
        response
    } else {
        response.on_hover_text(tooltip)
    }
}

/// A warning line under a pane: ▲ and CAPTION text in `warn`.
pub(crate) fn warning_line(ui: &mut Ui, warning: &str) -> egui::Response {
    ui.label(text::caption(format!("{} {warning}", text::WARN_GLYPH)).color(palette().warn))
}

/// A group heading inside a pane: SUBHEADER, then its count in CAPTION.
pub(crate) fn group_heading(ui: &mut Ui, title: &str, shown: usize, total: Option<usize>) {
    ui.horizontal(|ui| {
        widgets::subheader(ui, title);
        ui.label(text::caption(text::progress(
            shown,
            total.filter(|&total| total > shown),
        )));
    });
}

fn summary_view(ui: &mut Ui, summary: &Summary) -> Option<Action> {
    let mut action = None;
    ui.horizontal_wrapped(|ui| {
        for value in [&summary.format, &summary.architecture]
            .into_iter()
            .flatten()
        {
            ui.label(text::caption(value));
        }
        if summary.status != Status::Complete {
            status_badge(ui, &summary.status, "");
        }
    });
    egui::Grid::new("overview_image")
        .num_columns(2)
        .spacing([tokens::S5, tokens::S1])
        .min_row_height(tokens::ROW)
        .show(ui, |ui| {
            ui.label(text::ui("Entry point"));
            match summary.entry {
                Some(entry) => {
                    if ui
                        .link(text::code(text::addr(entry)))
                        .on_hover_text("Open the function at the entry point")
                        .clicked()
                    {
                        action = Some(Action::GoTo {
                            address: entry,
                            function: None,
                        });
                    }
                }
                None => {
                    ui.label(text::caption("None recorded"));
                }
            }
            ui.end_row();
            if let Some(base) = summary.image_base {
                ui.label(text::ui("Image base"));
                ui.label(text::code(text::addr(base)).color(palette().observed))
                    .on_hover_text("The preferred load address the file declares");
                ui.end_row();
            }
        });
    ui.add_space(tokens::S2);
    widgets::rule(ui);
    ui.add_space(tokens::S2);
    let digits = summary.address_digits();
    egui::ScrollArea::vertical()
        .id_salt("overview_segments")
        .show(ui, |ui| {
            if let Some(next) = segments_view(ui, summary, digits) {
                action = Some(next);
            }
            if !summary.sections.is_empty() {
                ui.add_space(tokens::S4);
                if let Some(next) = sections_view(ui, summary, digits) {
                    action = Some(next);
                }
            }
        });
    action
}

fn offset_text(offset: Option<u64>) -> String {
    offset
        .map(|offset| format!("0x{offset:x}"))
        .unwrap_or_default()
}

fn size_text(size: u64) -> String {
    format!("0x{size:x}")
}

/// The widest of some monospace texts, or of the header in CAPTION.
fn mono_column(
    ui: &Ui,
    measure: &Measure,
    header: &str,
    texts: impl Iterator<Item = usize>,
) -> f32 {
    measure
        .mono(texts.max().unwrap_or(0))
        .max(measure.caption(ui, header))
}

/// An address in a listing column: bare hex zero-padded to the binary's
/// width, in `observed`.
fn address_text(address: u64, digits: usize) -> RichText {
    text::code(text::addr_col(address, digits)).color(palette().observed)
}

const SEGMENT_HEADERS: [(&str, bool); 5] = [
    ("Name", false),
    ("Address", false),
    ("Size", true),
    ("Offset", true),
    ("Access", false),
];

fn segments_view(ui: &mut Ui, summary: &Summary, digits: usize) -> Option<Action> {
    let mut action = None;
    group_heading(
        ui,
        "Segments",
        summary.segments.len(),
        summary.segments_total,
    );
    let measure = Measure::new(ui);
    let segments = &summary.segments;
    let h = SEGMENT_HEADERS;
    let columns = layout_columns_whole(
        ui,
        &[
            Col::flex(
                measure.mono(
                    segments
                        .iter()
                        .map(|s| s.name.chars().count())
                        .max()
                        .unwrap_or(0),
                ),
                measure.mono(6),
            ),
            Col::fixed(mono_column(ui, &measure, h[1].0, std::iter::once(digits))),
            Col::fixed(mono_column(
                ui,
                &measure,
                h[2].0,
                segments.iter().map(|s| size_text(s.memory_size).len()),
            ))
            .optional(2),
            Col::fixed(mono_column(
                ui,
                &measure,
                h[3].0,
                segments.iter().map(|s| offset_text(s.file_offset).len()),
            ))
            .optional(1),
            Col::fixed(mono_column(ui, &measure, h[4].0, std::iter::once(3))).optional(3),
        ],
    );
    let dropped = columns.len() < h.len();
    dense_table(
        ui,
        "overview_segments_table",
        &h,
        &columns,
        segments.len(),
        false,
        |row, index| {
            let segment = &segments[index];
            let open = segment
                .address
                .filter(|_| segment.file_size > 0)
                .map(|address| {
                    Action::ShowBytes(ByteRange::new(address, ByteRange::PREVIEW_LENGTH as u64))
                });
            for &(column, _) in &columns {
                row.col(|ui| match column {
                    0 => {
                        let hover = dropped.then(|| {
                            format!(
                                "{}\naddress {}, size 0x{:x}, file offset {}, {}",
                                segment.name,
                                segment.address.map(hex).unwrap_or_default(),
                                segment.memory_size,
                                offset_text(segment.file_offset),
                                segment.permissions()
                            )
                        });
                        cell(ui, text::code(&segment.name), hover.as_deref());
                    }
                    1 => {
                        if let Some(address) = segment.address {
                            cell(
                                ui,
                                address_text(address, digits),
                                open.is_some()
                                    .then_some("Show the first bytes of this segment"),
                            );
                        }
                    }
                    2 => {
                        right_cell(
                            ui,
                            text::code(size_text(segment.memory_size)),
                            Some(&format!(
                                "{} bytes in memory, {} in the file",
                                text::grouped(segment.memory_size),
                                text::grouped(segment.file_size)
                            )),
                        );
                    }
                    3 => {
                        right_cell(
                            ui,
                            text::code(offset_text(segment.file_offset))
                                .color(palette().observed_bytes),
                            None,
                        );
                    }
                    _ => {
                        cell(ui, text::code(segment.permissions()), None);
                    }
                });
            }
            if row.response().clicked() && open.is_some() {
                action = open;
            }
        },
    );
    action
}

const SECTION_HEADERS: [(&str, bool); 5] = [
    ("Section", false),
    ("Address", false),
    ("Size", true),
    ("Offset", true),
    ("Type", false),
];

fn section_name(section: &Section) -> String {
    format!("{},{}", section.segment, section.name)
}

/// The section column's text: `segment,section` when every row fits in
/// `chars` characters, else the section names alone for all rows (the
/// segment is on hover and follows from the row order).
pub fn section_labels(sections: &[Section], chars: usize) -> Vec<String> {
    let full = sections
        .iter()
        .all(|section| section_name(section).chars().count() <= chars);
    sections
        .iter()
        .map(|section| {
            if full || section.name.is_empty() {
                section_name(section)
            } else {
                section.name.clone()
            }
        })
        .collect()
}

/// Lay out the sections table. The label form is chosen first: the full
/// `segment,section` labels when every column then fits whole, else the
/// section names alone. The name column is then sized from the labels
/// actually shown, so it never takes the room the other columns (Type)
/// need. `rest` are the columns after the name; `mono_char` is the width
/// of one CODE character. Returns the labels and each column's width
/// (`None` when left out).
pub fn fit_sections(
    available: f32,
    margin: f32,
    mono_char: f32,
    sections: &[Section],
    rest: &[Col],
) -> (Vec<String>, Vec<Option<f32>>) {
    let mono = |chars: usize| (chars as f32 * mono_char + 2.0).ceil();
    let columns = |labels: &[String]| {
        let widest = labels.iter().map(|l| l.chars().count()).max().unwrap_or(0);
        let mut columns = vec![Col::flex(mono(widest), mono(8))];
        columns.extend_from_slice(rest);
        columns
    };
    let full = section_labels(sections, usize::MAX);
    if let Some(widths) = fit_whole(available, margin, &columns(&full))
        && widths.iter().all(Option::is_some)
    {
        return (full, widths);
    }
    let short = section_labels(sections, 0);
    let columns = columns(&short);
    let widths = fit_whole(available, margin, &columns)
        .unwrap_or_else(|| spare_to_last(&columns, fit_columns(available, margin, &columns)));
    (short, widths)
}

/// A section type as the table shows it: the file's `S_` type in short
/// words ("non-lazy ptrs" for `non_lazy_symbol_pointers`). The type as the
/// file has it is on hover.
pub fn section_kind_label(kind: &str) -> &str {
    match kind {
        "cstring_literals" => "C strings",
        "symbol_stubs" => "stubs",
        "non_lazy_symbol_pointers" => "non-lazy ptrs",
        "lazy_symbol_pointers" => "lazy ptrs",
        "lazy_dylib_symbol_pointers" => "lazy dylib ptrs",
        "literal_pointers" => "literal ptrs",
        "mod_init_func_pointers" => "init funcs",
        "mod_term_func_pointers" => "term funcs",
        "init_func_offsets" => "init offsets",
        "4byte_literals" => "4-byte literals",
        "8byte_literals" => "8-byte literals",
        "16byte_literals" => "16-byte literals",
        "gb_zerofill" => "GB zerofill",
        "thread_local_regular" => "TLS data",
        "thread_local_zerofill" => "TLS zerofill",
        "thread_local_variables" => "TLS vars",
        "thread_local_variable_pointers" => "TLS var ptrs",
        "thread_local_init_function_pointers" => "TLS init funcs",
        other => other,
    }
}

fn sections_view(ui: &mut Ui, summary: &Summary, digits: usize) -> Option<Action> {
    let mut action = None;
    group_heading(
        ui,
        "Sections",
        summary.sections.len(),
        summary.sections_total,
    );
    let measure = Measure::new(ui);
    let sections = &summary.sections;
    let h = SECTION_HEADERS;
    let names: Vec<String> = sections.iter().map(section_name).collect();
    // The type is a word from the file ("regular", "cstring_literals"):
    // it is shown whole or, in a very narrow pane, left out (it is on the
    // name's hover then).
    let rest = [
        Col::fixed(mono_column(ui, &measure, h[1].0, std::iter::once(digits))),
        Col::fixed(mono_column(
            ui,
            &measure,
            h[2].0,
            sections.iter().map(|s| size_text(s.size).len()),
        ))
        .optional(2),
        Col::fixed(mono_column(
            ui,
            &measure,
            h[3].0,
            sections.iter().map(|s| offset_text(s.file_offset).len()),
        ))
        .optional(1),
        Col::fixed(
            measure
                .caption_widest(
                    ui,
                    sections
                        .iter()
                        .filter_map(|s| s.kind.as_deref())
                        .map(section_kind_label),
                )
                .max(measure.caption(ui, h[4].0)),
        )
        .optional(3),
    ];
    let (labels, widths) = fit_sections(
        table_width(ui),
        CELL_MARGINS,
        measure.mono_char,
        sections,
        &rest,
    );
    let columns = shown_columns(widths);
    let dropped = columns.len() < h.len();
    dense_table(
        ui,
        "overview_sections_table",
        &h,
        &columns,
        sections.len(),
        false,
        |row, index| {
            let section = &sections[index];
            // Zero-fill sections have no bytes in the file to show.
            let opens = section.file_offset.is_some() && section.size > 0;
            let open = section.address.filter(|_| opens).map(|address| {
                if section.instructions {
                    Action::GoTo {
                        address,
                        function: None,
                    }
                } else {
                    Action::ShowBytes(ByteRange::new(
                        address,
                        section.size.min(ByteRange::PREVIEW_LENGTH as u64),
                    ))
                }
            });
            for &(column, _) in &columns {
                row.col(|ui| match column {
                    0 => {
                        let hover = dropped.then(|| {
                            format!(
                                "{}\naddress {}, size 0x{:x}, file offset {}, {}",
                                names[index],
                                section.address.map(hex).unwrap_or_default(),
                                section.size,
                                offset_text(section.file_offset),
                                section.kind.as_deref().unwrap_or("")
                            )
                        });
                        let label = &labels[index];
                        let hover = hover
                            .or_else(|| (*label != names[index]).then(|| names[index].clone()));
                        cell(ui, text::code(label), hover.as_deref());
                    }
                    1 => {
                        if let Some(address) = section.address {
                            let hover = open.is_some().then_some(if section.instructions {
                                "Open the code at the start of this section"
                            } else {
                                "Show the first bytes of this section"
                            });
                            cell(ui, address_text(address, digits), hover);
                        }
                    }
                    2 => {
                        right_cell(
                            ui,
                            text::code(size_text(section.size)),
                            Some(&format!("{} bytes", text::grouped(section.size))),
                        );
                    }
                    3 => {
                        right_cell(
                            ui,
                            text::code(offset_text(section.file_offset))
                                .color(palette().observed_bytes),
                            None,
                        );
                    }
                    _ => {
                        let kind = section.kind.as_deref().unwrap_or("");
                        let hover = section.flags.map(|flags| {
                            format!(
                                "{kind}\nflags 0x{flags:08x}{}",
                                if section.instructions {
                                    ", holds instructions"
                                } else {
                                    ""
                                }
                            )
                        });
                        let hover = hover.or_else(|| {
                            (section_kind_label(kind) != kind).then(|| kind.to_owned())
                        });
                        cell(
                            ui,
                            text::caption(section_kind_label(kind)),
                            hover.as_deref(),
                        );
                    }
                });
            }
            if row.response().clicked() && open.is_some() {
                action = open;
            }
        },
    );
    action
}

#[allow(clippy::too_many_arguments)]
fn symbol_view(
    ui: &mut Ui,
    ctx: &egui::Context,
    worker: &Worker,
    list: &mut SymbolList,
    source: SymbolSource,
    binary_id: &str,
    exports: bool,
    digits: usize,
) -> Option<Action> {
    let mut action = None;
    let mut search = false;
    ui.horizontal(|ui| {
        let edit = ui.add(
            egui::TextEdit::singleline(&mut list.query)
                .hint_text(if source == SymbolSource::Pe {
                    "Filter loaded rows"
                } else {
                    "Filter by name"
                })
                .font(egui::TextStyle::Monospace)
                .desired_width((ui.available_width() - 70.0).max(90.0)),
        );
        if source == SymbolSource::SymbolTable
            && (ui.add(widgets::action("Search")).clicked()
                || edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
        {
            search = true;
        }
    });
    if search {
        list.rows.clear();
        list.status = None;
        list.request(ctx, worker, source, binary_id, exports, 0);
    }
    let filter = (source == SymbolSource::Pe)
        .then(|| list.query.trim().to_lowercase())
        .filter(|query| !query.is_empty());
    let rows: Vec<usize> = (0..list.rows.len())
        .filter(|&index| {
            let row = &list.rows[index];
            filter.as_ref().is_none_or(|query| {
                row.name.to_lowercase().contains(query)
                    || row
                        .library
                        .as_ref()
                        .is_some_and(|library| library.to_lowercase().contains(query))
            })
        })
        .collect();
    let what = if exports { "exports" } else { "imports" };
    let mut retry = None;
    ui.horizontal_wrapped(|ui| {
        if let Some(status) = &list.status {
            if *status != Status::Complete {
                let mut reasons = list.warnings.clone();
                reasons.extend(list.notes.iter().cloned());
                reasons.extend(
                    list.not_read
                        .iter()
                        .map(|source| format!("Not read: {source}")),
                );
                status_badge(ui, status, &reasons.join("\n"));
            }
            let (one, many) = if exports {
                ("export", "exports")
            } else {
                ("import", "imports")
            };
            let mut count = text::counted(rows.len(), one, many);
            if list.next.is_some() {
                count.push_str(", more to load");
            }
            ui.label(text::caption(count));
        }
        if list.remote.pending() {
            ui.spinner();
        } else if list.error.is_some() && ui.add(widgets::small_action("Retry")).clicked() {
            retry = Some(list.rows.len().min(list.next.unwrap_or(0)));
        }
    });
    if let Some(offset) = retry {
        list.request(ctx, worker, source, binary_id, exports, offset);
    }
    if let Some(error) = &list.error {
        error_line(ui, error);
    }
    if !list.tables.is_empty() || !list.not_read.is_empty() {
        ui.horizontal_wrapped(|ui| {
            if !list.tables.is_empty() {
                ui.label(text::caption("Tables"));
            }
            for table in &list.tables {
                let mut hover = format!("{}: {}", table.table, table.state);
                if let Some(entries) = table.entries {
                    hover.push_str(&format!(", {entries} entries"));
                }
                if let Some(offset) = table.file_offset {
                    hover.push_str(&format!(", file offset 0x{offset:x}"));
                }
                ui.label(text::caption(table.label()).color(table.color()))
                    .on_hover_text(hover);
            }
            if !list.not_read.is_empty() {
                ui.label(text::caption(not_read_label(list.not_read.len())))
                    .on_hover_text(not_read_hover(&list.not_read, &list.not_read_elsewhere));
            }
        });
    }
    for warning in &list.warnings {
        warning_line(ui, warning);
    }
    for note in &list.notes {
        ui.label(text::caption(note));
    }
    if rows.is_empty() && list.status.as_ref().is_some_and(Status::has_answer) {
        let message = if list.status == Some(Status::Complete) {
            format!("No {what} returned.")
        } else {
            format!("No {what} returned. The page is partial, so this is not evidence of none.")
        };
        widgets::empty_state(ui, &message, None);
    }
    if !rows.is_empty() {
        let (next, last) = symbol_table(ui, list, &rows, exports, digits);
        if next.is_some() {
            action = next;
        }
        // Paging is automatic: the next page comes when the view nears
        // the end of the rows loaded so far.
        if let (Some(offset), Some(last)) = (list.next, last)
            && list.error.is_none()
            && !list.remote.pending()
            && widgets::wants_more(last, rows.len(), None)
        {
            list.request(ctx, worker, source, binary_id, exports, offset);
        }
    }
    action
}

/// The collapsed "not read" line: `3 tables not read`.
pub fn not_read_label(count: usize) -> String {
    if count == 1 {
        "1 table not read".into()
    } else {
        format!("{count} tables not read")
    }
}

/// The hover text that lists what the collapsed line stands for.
pub fn not_read_hover(applies: &[String], elsewhere: &[String]) -> String {
    let mut lines = vec![
        "This engine does not read these name sources, so names from them are missing here:"
            .to_owned(),
    ];
    lines.extend(applies.iter().map(|source| format!("  {source}")));
    if !elsewhere.is_empty() {
        lines.push("Also not read, but this image does not use them:".into());
        lines.extend(elsewhere.iter().map(|source| format!("  {source}")));
    }
    lines.join("\n")
}

/// The last part of a library path: `libSystem.B.dylib`.
pub fn library_short(library: &str) -> &str {
    library.rsplit('/').next().unwrap_or(library)
}

impl SymbolRow {
    /// The third column: the library an import comes from, or where a
    /// re-export points.
    fn library_text(&self) -> Option<String> {
        match (&self.note, &self.library) {
            (Some(note), _) => Some(note.clone()),
            (None, Some(library)) => Some(library_short(library).to_owned()),
            (None, None) => None,
        }
    }

    /// The small marks after the name: flags, resolver, more slots, issues.
    fn marks(&self) -> Vec<String> {
        let mut marks: Vec<String> = self
            .flags
            .iter()
            .map(|flag| flag_label(flag).to_owned())
            .collect();
        if let Some(resolver) = self.resolver {
            marks.push(format!("resolver {}", hex(resolver)));
        }
        if self.bindings_total > 1 {
            marks.push(format!("+{}", self.bindings_total - 1));
        }
        marks.extend(self.issues.iter().cloned());
        marks
    }

    /// What a click on the row opens: the bytes of a slot, or the address.
    fn open(&self) -> Option<Action> {
        let address = self.address?;
        Some(match self.bytes {
            Some(length) => Action::ShowBytes(ByteRange::new(address, length)),
            None => Action::GoTo {
                address,
                function: None,
            },
        })
    }
}

const SYMBOL_HEADERS: [(&str, bool); 3] = [("Address", false), ("Name", false), ("Library", false)];

fn symbol_table(
    ui: &mut Ui,
    list: &SymbolList,
    rows: &[usize],
    exports: bool,
    digits: usize,
) -> (Option<Action>, Option<usize>) {
    let mut action = None;
    let measure = Measure::new(ui);
    let all = &list.rows;
    let address_width = measure
        .mono(digits)
        .max(measure.caption(ui, SYMBOL_HEADERS[0].0));
    // Rows without an address show what they are instead (RVA, re-export,
    // ...), elided to about an address's width.
    let detail_width = measure
        .caption_widest(
            ui,
            all.iter()
                .filter(|row| row.address.is_none())
                .filter_map(|row| row.detail.as_deref()),
        )
        .min(measure.mono(12));
    let name_width = all
        .iter()
        .map(|row| {
            let marks = row.marks();
            measure.mono(row.name.chars().count())
                + marks
                    .iter()
                    .map(|mark| measure.caption_estimate(mark) + ui.spacing().item_spacing.x)
                    .sum::<f32>()
        })
        .fold(0.0, f32::max);
    let libraries: Vec<Option<String>> = all.iter().map(SymbolRow::library_text).collect();
    let mut columns = vec![
        Col::fixed(address_width.max(detail_width)),
        Col::flex(name_width, measure.mono(8)),
    ];
    if libraries.iter().any(Option::is_some) {
        columns.push(
            Col::flex(
                measure.caption_widest(ui, libraries.iter().flatten().map(String::as_str)),
                measure.caption(ui, "libc.dylib"),
            )
            .optional(1),
        );
    }
    let columns = layout_columns(ui, &columns);
    let library_shown = columns.iter().any(|&(column, _)| column == 2);
    let last = dense_table(
        ui,
        ("overview_symbols", exports),
        &SYMBOL_HEADERS,
        &columns,
        rows.len(),
        true,
        |table_row, index| {
            let row = &all[rows[index]];
            for &(column, _) in &columns {
                table_row.col(|ui| {
                    let next = match column {
                        0 => {
                            address_column(ui, row, exports, digits);
                            None
                        }
                        1 => name_column(
                            ui,
                            row,
                            &measure,
                            row.library.as_deref().filter(|_| !library_shown),
                        ),
                        _ => {
                            if let Some(text) = &libraries[rows[index]] {
                                let hover = match (&row.note, &row.library) {
                                    (Some(note), _) => {
                                        row.hint.clone().map(|hint| format!("{note}\n{hint}"))
                                    }
                                    (None, Some(library)) if library.as_str() != text => {
                                        Some(library.clone())
                                    }
                                    _ => None,
                                };
                                cell(ui, text::caption(text), hover.as_deref());
                            }
                            None
                        }
                    };
                    if next.is_some() {
                        action = next;
                    }
                });
            }
            if table_row.response().clicked()
                && let Some(open) = row.open()
            {
                action = Some(open);
            }
        },
    );
    (action, last)
}

/// The address column: the address (a click on the row opens it), or what
/// the row is when it has none (an RVA, a re-export).
fn address_column(ui: &mut Ui, row: &SymbolRow, exports: bool, digits: usize) {
    match row.address {
        Some(address) => {
            let hover = match (row.bytes, &row.detail, exports) {
                (Some(length), detail, _) => format!(
                    "Show the {} bytes of the {}{}",
                    length,
                    detail.as_deref().unwrap_or("slot"),
                    row.sources
                        .first()
                        .map(|source| format!("\n{source}"))
                        .unwrap_or_default()
                ),
                (None, Some(detail), false) => format!("Open the {detail}"),
                _ => "Open this address".to_owned(),
            };
            cell(ui, address_text(address, digits), Some(&hover));
        }
        None => {
            let detail = row.detail.as_deref().unwrap_or("");
            let hover = row.hint.as_ref().map(|hint| format!("{detail}\n{hint}"));
            cell(
                ui,
                text::caption(detail).color(palette().observed),
                hover.as_deref(),
            );
        }
    }
}

/// The name, elided to leave room for its marks, then the marks.
fn name_column(
    ui: &mut Ui,
    row: &SymbolRow,
    measure: &Measure,
    library: Option<&str>,
) -> Option<Action> {
    let mut action = None;
    let marks = row.marks();
    let spacing = ui.spacing().item_spacing.x;
    let marks_width: f32 = marks
        .iter()
        .map(|mark| measure.caption(ui, mark) + spacing)
        .sum();
    let natural = measure.mono(row.name.chars().count());
    let width = natural
        .min(ui.available_width() - marks_width)
        .max(measure.mono(4));
    let mut hover = Vec::new();
    if width < natural {
        hover.push(row.name.clone());
    }
    if let Some(library) = library {
        hover.push(library.to_owned());
    }
    let provenance = row.provenance();
    if !provenance.is_empty() {
        hover.push(provenance);
    }
    let height = ui.available_height();
    ui.allocate_ui_with_layout(
        egui::vec2(width, height),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.set_width(width);
            cell(ui, text::code(&row.name), Some(hover.join("\n").as_str()));
        },
    );
    for flag in &row.flags {
        ui.label(text::caption(flag_label(flag)).color(palette().focus))
            .on_hover_text(flag);
    }
    if let Some(resolver) = row.resolver {
        let job = text::baseline_job(&[
            ("resolver ", fonts::caption(), palette().text_muted),
            (&hex(resolver), fonts::code_meta(), palette().observed),
        ]);
        if ui
            .add(egui::Label::new(job).sense(egui::Sense::click()))
            .on_hover_text("Open the resolver function")
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .clicked()
        {
            action = Some(Action::GoTo {
                address: resolver,
                function: None,
            });
        }
    }
    if row.bindings_total > 1 {
        ui.label(text::caption(format!("+{}", row.bindings_total - 1)))
            .on_hover_text(
                row.bindings
                    .iter()
                    .map(Binding::describe)
                    .collect::<Vec<_>>()
                    .join("\n"),
            );
    }
    for issue in &row.issues {
        warning_line(ui, issue);
    }
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/overview")
            .join(name);
        serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
    }

    /// A recorded `read_symbols` exports page (hier-gcc-O2): the shown name
    /// is the engine's `demangled`, the raw symbol and the scheme are kept
    /// for the hover, and a row without them reads as before.
    #[test]
    fn exports_keep_the_raw_symbol_and_the_demangle_scheme() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/states/exports-schemes.json");
        let reply: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let page = SymbolPage::parse_symbols(&reply).unwrap();
        let row = &page.rows[0];
        assert_eq!(row.name, "use_animal");
        assert_eq!(row.raw_name.as_deref(), Some("_Z10use_animalPK6Animal"));
        assert_eq!(row.demangle_scheme.as_deref(), Some("itanium_name_only"));
        let hover = row.provenance();
        assert!(
            hover.starts_with("Symbol _Z10use_animalPK6Animal\n"),
            "{hover}"
        );
        assert!(
            hover.contains("Demangled as Itanium C++, name only"),
            "{hover}"
        );
        let full = page.rows.iter().find(|row| row.name == "vtable for Right");
        assert_eq!(full.unwrap().demangle_scheme.as_deref(), Some("itanium"));
        // An older engine, or a plain C symbol: no scheme, no second name.
        let plain = json!({"symbols": [{"name": "puts", "address": "0x10"},
            {"name": "_Z1fv", "demangled": "f", "demangle_scheme": "klingon"}]});
        let page = SymbolPage::parse_symbols(&plain).unwrap();
        assert!(page.rows[0].raw_name.is_none() && page.rows[0].demangle_scheme.is_none());
        assert!(!page.rows[0].provenance().contains("Symbol"));
        assert!(page.rows[1].provenance().contains("Demangled as klingon"));
    }

    #[test]
    fn macho_summary_has_entry_segments_and_symbol_tables() {
        let summary = Summary::parse(&fixture("inspect_macho.json")).unwrap();
        assert_eq!(summary.format.as_deref(), Some("macho"));
        assert_eq!(summary.entry, Some(0x1_0000_0960));
        assert_eq!(summary.segments.len(), 5);
        let text = &summary.segments[1];
        assert_eq!(text.name, "__TEXT");
        assert_eq!(text.address, Some(0x1_0000_0000));
        assert_eq!(text.permissions(), "r-x");
        assert_eq!(summary.symbol_source(), SymbolSource::SymbolTable);
        assert_eq!(summary.status, Status::Complete);
    }

    #[test]
    fn pe_summary_pages_sections_and_uses_pe_tables() {
        let summary = Summary::parse(&fixture("inspect_pe.json")).unwrap();
        assert_eq!(summary.entry, Some(0x1_4000_13d0));
        assert_eq!(summary.segments[0].name, ".text");
        assert_eq!(summary.segments_total, Some(7));
        assert_eq!(summary.next_offset, Some(3));
        assert_eq!(summary.symbol_source(), SymbolSource::Pe);
        assert!(Summary::parse(&json!({"status": "failed", "error": "gone"})).is_err());
        let mut other = summary.clone();
        other.format = Some("wasm".into());
        assert_eq!(other.symbol_source(), SymbolSource::Unsupported);
    }

    #[test]
    fn symbol_pages_keep_libraries_and_unread_sources() {
        let imports = SymbolPage::parse_symbols(&fixture("symbols_imports.json")).unwrap();
        assert_eq!(imports.rows.len(), 3);
        assert_eq!(imports.rows[0].name, "__DefaultRuneLocale");
        assert_eq!(
            imports.rows[0].library.as_deref(),
            Some("/usr/lib/libSystem.B.dylib")
        );
        assert_eq!(imports.rows[0].address, None);
        assert_eq!(imports.next_offset, Some(3));
        // The 0.2.1 engine's sources are engine limits, not image facts:
        // all of them stay, collapsed into one line.
        assert_eq!(imports.not_read.len(), 3);
        assert!(imports.not_read[0].contains("export trie"));
        assert!(imports.not_read_elsewhere.is_empty());
        assert!(imports.notes.is_empty());
        let exports = SymbolPage::parse_symbols(&fixture("symbols_exports.json")).unwrap();
        assert_eq!(exports.rows[0].address, Some(0x1_0000_0000));
        assert_eq!(exports.next_offset, None);

        let pe = SymbolPage::parse_pe(&fixture("pe_imports.json"), false, None).unwrap();
        assert_eq!(pe.rows[0].library.as_deref(), Some("fixture-rtti.dll"));
        assert_eq!(pe.rows[0].name, "_ZTVN10__cxxabiv117__class_type_infoE");
        assert_eq!(pe.rows[0].detail.as_deref(), Some("IAT RVA 0x16048"));
        let exports = SymbolPage::parse_pe(
            &json!({"status": "complete", "next_offset": null, "records": [
                {"ordinal": 7, "name": null, "target_rva": 4096, "forwarder": null},
                {"ordinal": 8, "name": {"text": "Fwd"}, "target_rva": 0, "forwarder": {"text": "NTDLL.RtlFoo"}},
            ]}),
            true,
            None,
        )
        .unwrap();
        assert_eq!(exports.rows[0].name, "#7");
        assert_eq!(exports.rows[0].detail.as_deref(), Some("RVA 0x1000"));
        assert_eq!(
            exports.rows[1].detail.as_deref(),
            Some("forwarded to NTDLL.RtlFoo")
        );
        assert!(SymbolPage::parse_pe(&json!({"status": "failed"}), true, None).is_err());
    }

    #[test]
    fn requests_choose_the_reader_and_pass_queries_only_where_supported() {
        let (tool, arguments) =
            symbol_request(SymbolSource::SymbolTable, "ab", true, " str ", 128).unwrap();
        assert_eq!(tool, "read_symbols");
        assert_eq!(arguments["view"], "exports");
        assert_eq!(arguments["query"], "str");
        assert_eq!(arguments["offset"], 128);
        let (tool, arguments) = symbol_request(SymbolSource::Pe, "ab", false, "x", 0).unwrap();
        assert_eq!(tool, "read_pe_imports");
        assert!(arguments.get("query").is_none());
        // The engine's PE readers refuse pages over 64 rows.
        assert_eq!(arguments["limit"], 64);
        assert!(symbol_request(SymbolSource::Unsupported, "ab", false, "", 0).is_none());
    }

    // Engines from 0.2.2 on: image base, Mach-O sections, dyld linkage on
    // import and export rows, PE export addresses. The old-shape fixtures
    // above stay as they were recorded from the 0.2.1 engine.

    #[test]
    fn new_engine_summary_adds_image_base_and_macho_sections() {
        let summary = Summary::parse(&fixture("inspect_macho_sections.json")).unwrap();
        assert_eq!(summary.image_base, Some(0x1_0000_0000));
        assert_eq!(summary.sections.len(), 11);
        assert_eq!(summary.sections_total, Some(11));
        let stubs = &summary.sections[1];
        assert_eq!(
            (stubs.segment.as_str(), stubs.name.as_str()),
            ("__TEXT", "__auth_stubs")
        );
        assert_eq!(stubs.address, Some(0x1_0000_4318));
        assert_eq!(stubs.kind.as_deref(), Some("symbol_stubs"));
        assert!(stubs.instructions);
        let bss = summary.sections.iter().find(|s| s.name == "__bss").unwrap();
        assert_eq!(bss.file_offset, None, "zero-fill has no file bytes");
        assert_eq!(summary.segments.len(), 5);

        let pe = Summary::parse(&fixture("inspect_pe_image_base.json")).unwrap();
        assert_eq!(pe.image_base, Some(0x1_4000_0000));
        assert!(pe.sections.is_empty());

        // An older engine: no image base, no section table, no error.
        let old = Summary::parse(&fixture("inspect_macho.json")).unwrap();
        assert_eq!(old.image_base, None);
        assert!(old.sections.is_empty());
        assert_eq!(old.sections_total, None);
    }

    #[test]
    fn new_engine_imports_open_their_stub_and_keep_provenance() {
        let page = SymbolPage::parse_symbols(&fixture("symbols_imports_linkage.json")).unwrap();
        assert_eq!(page.status, Status::Complete);
        let tables: Vec<_> = page.tables.iter().map(TableState::label).collect();
        assert_eq!(
            tables,
            [
                "symtab 92",
                "dysymtab 91",
                "chained_fixups 90",
                "indirect_symbols 174"
            ]
        );
        assert!(page.tables.iter().all(|t| t.color() == palette().observed));
        assert!(page.warnings.is_empty());
        // Only a pointer slot: open the slot.
        let data = &page.rows[0];
        assert_eq!(data.name, "__DefaultRuneLocale");
        assert_eq!(data.address, Some(0x1_0000_8508));
        assert_eq!(
            data.detail.as_deref(),
            Some("non_lazy_symbol_pointer in __DATA_CONST,__got")
        );
        // A stub and a slot: the stub wins.
        let call = &page.rows[1];
        assert_eq!(call.name, "___assert_rtn");
        assert_eq!(call.address, Some(0x1_0000_4318));
        assert_eq!(call.detail.as_deref(), Some("stub in __TEXT,__auth_stubs"));
        assert_eq!(call.bindings_total, 2);
        assert_eq!(call.library.as_deref(), Some("/usr/lib/libSystem.B.dylib"));
        assert_eq!(call.sources.len(), 3);
        assert!(call.sources[1].starts_with("chained_fixups #5"));
        let hover = call.provenance();
        assert!(hover.contains("Bound into 2 slots"), "{hover}");
        assert!(hover.contains("0x100008290 non_lazy_symbol_pointer in __DATA_CONST,__auth_got"));
        assert!(hover.contains("indirect_symbols #0"));
        // ls (arm64e, 64-bit symtab, chained fixups) uses none of the
        // sources this engine does not parse: they move to the hover only.
        assert!(page.not_read.is_empty(), "{:?}", page.not_read);
        assert_eq!(page.not_read_elsewhere.len(), 3);
        assert!(page.notes.is_empty());

        let weak = SymbolPage::parse_symbols(&fixture("symbols_imports_weak.json")).unwrap();
        assert_eq!(weak.rows[0].name, "_strtonum");
        assert_eq!(weak.rows[0].flags, ["weak_import"]);
        assert_eq!(flag_label(&weak.rows[0].flags[0]), "weak");
        assert!(weak.rows[0].address.is_some());

        // The same file through the 0.2.1 engine: no address, no tables.
        let old = SymbolPage::parse_symbols(&fixture("symbols_imports.json")).unwrap();
        assert_eq!(old.rows[1].name, "___assert_rtn");
        assert_eq!(old.rows[1].address, None);
        assert_eq!(old.rows[1].detail.as_deref(), Some("undefined"));
        assert!(old.rows[1].flags.is_empty() && old.rows[1].sources.is_empty());
        // 0.2.1 already listed the symbol tables it read.
        let tables: Vec<_> = old.tables.iter().map(TableState::label).collect();
        assert_eq!(tables, ["symtab 92", "dysymtab 91"]);
        assert!(old.warnings.is_empty());
    }

    #[test]
    fn new_engine_exports_show_flags_and_partial_tables() {
        let trie = SymbolPage::parse_symbols(&fixture("symbols_exports_trie.json")).unwrap();
        let header = &trie.rows[0];
        assert_eq!(header.address, Some(0x1_0000_0000));
        assert!(
            header
                .sources
                .iter()
                .any(|s| s.starts_with("export_trie #0"))
        );
        assert_eq!(trie.tables[2].label(), "export_trie 1");

        // Constructed from the engine's row schema: a partial trie with a
        // re-export, a stub-and-resolver, an absolute and a missing entry.
        let page = SymbolPage::parse_symbols(&fixture("constructed_exports_partial.json")).unwrap();
        assert_eq!(page.status, Status::Partial);
        assert_eq!(page.tables[2].label(), "export_trie partial");
        assert_eq!(page.tables[2].color(), palette().warn);
        assert_eq!(page.warnings.len(), 1);
        let reexport = &page.rows[0];
        assert_eq!(reexport.address, None);
        assert_eq!(reexport.detail.as_deref(), Some("re-export"));
        assert_eq!(
            reexport.note.as_deref(),
            Some("-> /usr/lib/libSystem.B.dylib _platform_strlen")
        );
        assert!(reexport.hint.is_some());
        let resolver = &page.rows[1];
        assert_eq!(resolver.address, Some(0x4000));
        assert_eq!(resolver.resolver, Some(0x4100));
        assert_eq!(resolver.flags, ["stub_and_resolver", "weak_definition"]);
        assert!(resolver.provenance().contains("Resolver at 0x4100"));
        let absolute = &page.rows[2];
        assert_eq!(absolute.address, None);
        assert_eq!(absolute.detail.as_deref(), Some("= 0x7"));
        let missing = &page.rows[3];
        assert_eq!(missing.address, Some(0x4200));
        assert_eq!(missing.issues, ["not_in_export_trie"]);
    }

    #[test]
    fn not_read_keeps_only_sources_the_image_could_use() {
        let facts = |reply: &Value| {
            let page = SymbolPage::parse_symbols(reply).unwrap();
            (
                ImageFacts::from_symbols(reply, &page.tables),
                page.not_read,
                page.not_read_elsewhere,
            )
        };
        // Recorded: arm64e ls, chained fixups, 16-byte nlist entries.
        let (ls, applies, _) = facts(&fixture("symbols_imports_linkage.json"));
        assert_eq!(
            ls,
            ImageFacts {
                big_endian: Some(false),
                bits: Some(64),
                aarch64: Some(true),
                unread_bind_opcodes: Some(false),
            }
        );
        assert!(applies.is_empty());

        // Constructed from the engine's schema: a 32-bit big-endian PowerPC
        // image, whose loader fixups the engine reports as unsupported.
        let (ppc, applies, elsewhere) = facts(&fixture("constructed_imports_ppc.json"));
        assert_eq!(ppc.big_endian, Some(true));
        assert_eq!(ppc.bits, Some(32));
        assert_eq!(applies.len(), 2, "{applies:?}");
        assert!(applies[0].contains("big-endian"));
        assert!(applies[1].contains("32-bit"));
        assert_eq!(elsewhere.len(), 1);
        assert!(elsewhere[0].contains("BIND_OPCODE_THREADED"));

        // arm64 with bind opcodes the engine could not read in full: a
        // threaded bind stream could be behind it.
        let mut reply = fixture("symbols_imports_linkage.json");
        reply["tables"][2] =
            json!({"table": "dyld_info_binds", "state": "unsupported", "entries": 0});
        let (_, applies, _) = facts(&reply);
        assert_eq!(applies.len(), 1);
        assert!(applies[0].contains("BIND_OPCODE_THREADED"));
        // Bind opcodes read in full hold no threaded binds.
        reply["tables"][2]["state"] = json!("present");
        assert!(facts(&reply).1.is_empty());

        // Nothing known about the image: every source stays.
        let unknown = json!({"status": "complete", "symbols": [], "not_read": [
            "loader fixups of big-endian images", "something new"]});
        let (_, applies, elsewhere) = facts(&unknown);
        assert_eq!(applies.len(), 2);
        assert!(elsewhere.is_empty());

        assert_eq!(not_read_label(3), "3 tables not read");
        assert_eq!(not_read_label(1), "1 table not read");
        let hover = not_read_hover(&applies, &["x".into()]);
        assert!(hover.contains("  loader fixups of big-endian images"));
        assert!(hover.contains("does not use them:\n  x"), "{hover}");
    }

    #[test]
    fn columns_fit_the_inspector_without_shrinking_addresses() {
        let address = Col::fixed(90.0);
        let name = Col::flex(200.0, 40.0);
        let size = Col::fixed(60.0).optional(2);
        let offset = Col::fixed(50.0).optional(1);
        let kind = Col::flex(100.0, 30.0).yielding().optional(3);
        let columns = [name, address, size, offset, kind];
        let total = |widths: &[Option<f32>]| {
            widths.iter().flatten().sum::<f32>() + 6.0 * widths.iter().flatten().count() as f32
        };

        // Wide: every column at its natural width, spare room to the name.
        let wide = fit_columns(800.0, 6.0, &columns);
        assert_eq!(wide[1], Some(90.0));
        assert_eq!(wide[4], Some(100.0));
        assert!(wide[0].unwrap() > 200.0);
        assert!((total(&wide) - 800.0).abs() < 0.01);

        // The inspector's width: the yielding type column shrinks first,
        // then the name; fixed columns keep their width.
        let narrow = fit_columns(400.0, 6.0, &columns);
        assert_eq!(narrow[1], Some(90.0));
        assert_eq!(narrow[2], Some(60.0));
        assert_eq!(narrow[3], Some(50.0));
        assert_eq!(narrow[4], Some(30.0));
        assert!(narrow[0].unwrap() >= 40.0 && narrow[0].unwrap() < 200.0);
        assert!(total(&narrow) <= 400.0 + 0.01);
        let some = fit_columns(500.0, 6.0, &columns);
        assert_eq!(some[0], Some(200.0), "the name keeps its width first");
        assert_eq!(some[4], Some(70.0));

        // Too narrow for every minimum: optional columns leave, lowest
        // order first; the address stays whole.
        let tight = fit_columns(250.0, 6.0, &columns);
        assert_eq!(tight[3], None);
        assert_eq!(tight[1], Some(90.0));
        assert!(total(&tight) <= 250.0 + 0.01, "{tight:?}");
        let tighter = fit_columns(150.0, 6.0, &columns);
        assert_eq!(tighter[1], Some(90.0));
        assert_eq!((tighter[2], tighter[3], tighter[4]), (None, None, None));
        assert_eq!(tighter[0], Some(48.0));
    }

    #[test]
    fn section_names_and_libraries_keep_their_useful_part() {
        let summary = Summary::parse(&fixture("inspect_macho_sections.json")).unwrap();
        let stubs = &summary.sections[1];
        assert_eq!(stubs.name, "__auth_stubs");
        let wide = section_labels(&summary.sections, 40);
        assert_eq!(wide[1], "__TEXT,__auth_stubs");
        // One name that does not fit: every row drops its segment, so the
        // column reads the same way all down.
        let narrow = section_labels(&summary.sections, 16);
        assert_eq!(narrow[0], "__text");
        assert_eq!(narrow[1], "__auth_stubs");
        assert_eq!(
            library_short("/usr/lib/libSystem.B.dylib"),
            "libSystem.B.dylib"
        );
        assert_eq!(library_short("KERNEL32.dll"), "KERNEL32.dll");

        let page = SymbolPage::parse_symbols(&fixture("symbols_imports_linkage.json")).unwrap();
        assert_eq!(page.rows[1].marks(), ["+1"]);
        assert_eq!(
            page.rows[1].library_text().as_deref(),
            Some("libSystem.B.dylib")
        );
        let exports =
            SymbolPage::parse_symbols(&fixture("constructed_exports_partial.json")).unwrap();
        assert_eq!(
            exports.rows[0].library_text().as_deref(),
            Some("-> /usr/lib/libSystem.B.dylib _platform_strlen")
        );
        assert_eq!(
            exports.rows[1].marks(),
            ["resolver", "weak def", "resolver 0x4100"]
        );
        assert_eq!(exports.rows[3].marks(), ["not_in_export_trie"]);
    }

    #[test]
    fn pe_imports_open_their_iat_slot_when_the_image_base_is_known() {
        // Both recorded from hier.exe: the new engine's summary has the
        // image base, the import page is the same for both engines.
        let summary = Summary::parse(&fixture("inspect_pe_image_base.json")).unwrap();
        let image = summary.pe_image();
        assert_eq!(
            image,
            Some(PeImage {
                image_base: 0x1_4000_0000,
                pointer_size: 8
            })
        );
        let page = SymbolPage::parse_pe(&fixture("pe_imports.json"), false, image).unwrap();
        let slot = &page.rows[0];
        assert_eq!(slot.address, Some(0x1_4001_6048));
        assert_eq!(slot.bytes, Some(8));
        assert_eq!(slot.detail.as_deref(), Some("IAT slot"));
        assert_eq!(slot.hint, None);
        assert_eq!(slot.sources, ["IAT RVA 0x16048 at file 0x1a48, hint 1"]);
        assert_eq!(page.rows[1].address, Some(0x1_4001_6050));

        // A PE32 image has 4-byte slots.
        let mut pe32 = fixture("inspect_pe_image_base.json");
        pe32["observed"]["pe_header"]["magic"] = json!("pe32");
        let image = Summary::parse(&pe32).unwrap().pe_image();
        assert_eq!(image.map(|image| image.pointer_size), Some(4));

        // The 0.2.1 engine: no image base, so the RVA stays text with why.
        let old = Summary::parse(&fixture("inspect_pe.json")).unwrap();
        assert_eq!(old.pe_image(), None);
        let page = SymbolPage::parse_pe(&fixture("pe_imports.json"), false, None).unwrap();
        assert_eq!(page.rows[0].address, None);
        assert_eq!(page.rows[0].bytes, None);
        assert_eq!(page.rows[0].detail.as_deref(), Some("IAT RVA 0x16048"));
        assert!(page.rows[0].hint.as_deref().unwrap().contains("image base"));
        // Not PE: no image to resolve RVAs against.
        let macho = Summary::parse(&fixture("inspect_macho_sections.json")).unwrap();
        assert_eq!(macho.pe_image(), None);
    }

    /// Every reply recorded from the 0.2.1 engine, which has none of the
    /// fields this pane added since: each parses, nothing is left half-set.
    #[test]
    fn old_engine_replies_degrade_without_errors() {
        for name in ["inspect_macho.json", "inspect_pe.json"] {
            let summary = Summary::parse(&fixture(name)).unwrap();
            assert_eq!(summary.image_base, None, "{name}");
            assert!(summary.sections.is_empty(), "{name}");
            assert_eq!(summary.pe_image(), None, "{name}");
        }
        for name in ["symbols_imports.json", "symbols_exports.json"] {
            let page = SymbolPage::parse_symbols(&fixture(name)).unwrap();
            assert_eq!(page.status, Status::Complete);
            // One collapsed line instead of three notes.
            assert_eq!(not_read_label(page.not_read.len()), "3 tables not read");
            assert!(page.notes.is_empty());
            for row in &page.rows {
                assert_eq!(row.bytes, None);
                assert!(row.bindings.is_empty() && row.flags.is_empty());
                assert!(row.marks().is_empty(), "{}", row.name);
                assert!(
                    row.address.is_some() || row.detail.is_some(),
                    "{}",
                    row.name
                );
            }
        }
        let imports = SymbolPage::parse_pe(&fixture("pe_imports.json"), false, None).unwrap();
        assert!(imports.rows.iter().all(|row| {
            row.address.is_none()
                && row.hint.is_some()
                && row
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.starts_with("IAT RVA"))
        }));
        // An old PE exports page: the RVA with why it cannot be opened.
        let exports = SymbolPage::parse_pe(
            &json!({"status": "complete", "records": [
                {"ordinal": 1, "name": {"text": "take"}, "target_rva": 4096, "forwarder": null}]}),
            true,
            None,
        )
        .unwrap();
        assert_eq!(exports.rows[0].address, None);
        assert_eq!(exports.rows[0].detail.as_deref(), Some("RVA 0x1000"));
        assert!(exports.rows[0].hint.is_some());
    }

    #[test]
    fn pe_exports_open_their_target_address_but_not_forwarders() {
        let page = SymbolPage::parse_pe(&fixture("pe_exports_target.json"), true, None).unwrap();
        assert_eq!(page.rows.len(), 4);
        assert_eq!(page.rows[0].name, "entry");
        assert_eq!(page.rows[0].address, Some(0x1_8000_10c0));
        assert_eq!(page.rows[0].detail.as_deref(), Some("RVA 0x10c0"));
        assert!(page.rows.iter().all(|row| row.address.is_some()));

        let mixed = SymbolPage::parse_pe(
            &json!({"status": "complete", "records": [
                {"ordinal": 1, "name": {"text": "Fwd"}, "target_rva": null,
                 "forwarder": {"text": "NTDLL.RtlFoo"}},
                {"ordinal": 2, "name": {"text": "Old"}, "target_rva": 4096, "forwarder": null},
            ]}),
            true,
            None,
        )
        .unwrap();
        let forwarder = &mixed.rows[0];
        assert_eq!(forwarder.address, None);
        assert_eq!(
            forwarder.detail.as_deref(),
            Some("forwarded to NTDLL.RtlFoo")
        );
        assert!(
            forwarder
                .hint
                .as_deref()
                .unwrap()
                .contains("no code in this file")
        );
        // An engine without target_address: RVA only, with the reason.
        assert_eq!(mixed.rows[1].address, None);
        assert_eq!(mixed.rows[1].detail.as_deref(), Some("RVA 0x1000"));
        assert!(mixed.rows[1].hint.is_some());
    }

    /// Against a real zword-mcp (ZWORD_GUI_MCP, ZWORD_GUI_STORE,
    /// ZWORD_GUI_SAMPLE): the overview's replies parse, and with a newer
    /// engine every import it can open lands in a declared section, stubs in
    /// a stub section, and PE exports other than forwarders are openable.
    #[test]
    fn live_engine_overview_points_into_the_image() {
        let (Ok(executable), Ok(base_store), Ok(sample)) = (
            std::env::var("ZWORD_GUI_MCP"),
            std::env::var("ZWORD_GUI_STORE"),
            std::env::var("ZWORD_GUI_SAMPLE"),
        ) else {
            eprintln!("skipped: no real MCP fixture");
            return;
        };
        #[cfg_attr(not(unix), allow(unused_mut))]
        let mut builder = tempfile::Builder::new();
        #[cfg(unix)]
        builder.permissions(std::os::unix::fs::PermissionsExt::from_mode(0o700));
        let store = builder.tempdir_in(base_store).unwrap();
        let (worker, events) = Worker::new(|| {});
        worker.open(
            crate::worker::ServerSettings {
                executable: executable.into(),
                store: store.path().to_owned(),
                jobs: Some(1),
                debug: None,
            },
            sample.into(),
        );
        let binary_id = loop {
            use crate::worker::Event;
            match events
                .recv_timeout(std::time::Duration::from_secs(120))
                .unwrap()
            {
                Event::FunctionsPage { page, .. } => break page.binary_id.unwrap(),
                Event::FunctionsFailed { message, .. } => panic!("{message}"),
                _ => {}
            }
        };
        let call = |tool: &str, arguments: Value| worker.call(tool, arguments, || true);
        let summary = Summary::parse(
            &call(
                "inspect_artifact",
                json!({ "binary_id": binary_id, "limit": 64 }),
            )
            .unwrap(),
        )
        .unwrap();
        let newer = summary.image_base.is_some();
        let macho = summary.format.as_deref() == Some("macho");
        eprintln!(
            "{:?}: image base {:?}, {} segments, {} sections",
            summary.format,
            summary.image_base,
            summary.segments.len(),
            summary.sections.len()
        );
        if newer && macho {
            assert!(!summary.sections.is_empty());
        }
        let section_of = |address: u64| {
            summary.sections.iter().find(|section| {
                section
                    .address
                    .is_some_and(|start| address >= start && address - start < section.size)
            })
        };
        let source = summary.symbol_source();
        for exports in [false, true] {
            let Some((tool, arguments)) = symbol_request(source, &binary_id, exports, "", 0) else {
                continue;
            };
            let reply = call(tool, arguments).unwrap();
            let page = match source {
                SymbolSource::Pe => SymbolPage::parse_pe(&reply, exports, summary.pe_image()),
                _ => SymbolPage::parse_symbols(&reply),
            }
            .unwrap();
            assert!(page.status.has_answer(), "{:?}", page.status);
            let open = page.rows.iter().filter(|row| row.address.is_some()).count();
            eprintln!(
                "{tool} exports={exports}: {} rows, {open} openable, tables {:?}, warnings {:?}",
                page.rows.len(),
                page.tables
                    .iter()
                    .map(TableState::label)
                    .collect::<Vec<_>>(),
                page.warnings
            );
            if newer && macho && !exports {
                assert!(!page.tables.is_empty());
                assert!(open > 0, "a newer engine gives imports a binding address");
                for row in page.rows.iter().filter(|row| row.address.is_some()) {
                    let section = section_of(row.address.unwrap())
                        .unwrap_or_else(|| panic!("{} outside every section", row.name));
                    if row.bindings.iter().any(|b| b.kind == "stub") {
                        assert_eq!(
                            section.kind.as_deref(),
                            Some("symbol_stubs"),
                            "{}",
                            row.name
                        );
                    }
                }
            }
            if newer && source == SymbolSource::Pe && !exports {
                // Every IAT slot opens as bytes inside one of the sections.
                for row in &page.rows {
                    let address = row
                        .address
                        .unwrap_or_else(|| panic!("{} has no slot", row.name));
                    assert!(row.bytes.is_some(), "{}", row.name);
                    assert!(
                        summary
                            .segments
                            .iter()
                            .any(|segment| segment
                                .address
                                .is_some_and(|start| address >= start
                                    && address - start < segment.memory_size)),
                        "{} slot {address:#x} outside every section",
                        row.name
                    );
                }
            }
            if newer && source == SymbolSource::Pe && exports {
                for row in &page.rows {
                    let forwarded = row
                        .detail
                        .as_deref()
                        .is_some_and(|detail| detail.starts_with("forwarded"));
                    assert_eq!(row.address.is_some(), !forwarded, "{}", row.name);
                }
            }
        }
        worker.stop_server();
    }

    #[test]
    fn section_labels_are_chosen_before_the_name_column_is_sized() {
        let summary = Summary::parse(&fixture("inspect_macho_sections.json")).unwrap();
        let sections = &summary.sections;
        let char_width = 8.0;
        let mono = |chars: usize| (chars as f32 * char_width + 2.0).ceil();
        let widest = |labels: &[String]| labels.iter().map(|l| l.chars().count()).max().unwrap();
        let full = section_labels(sections, usize::MAX);
        let short = section_labels(sections, 0);
        // Address, size, offset and type, as the sections table has them.
        // Type is kept first, then Size, then Offset.
        let kind = Col::fixed(96.0).optional(3);
        let rest = [
            Col::fixed(mono(16)),
            Col::fixed(mono(6)).optional(2),
            Col::fixed(mono(6)).optional(1),
            kind,
        ];
        let need = |name: f32| name + rest.iter().map(|c| c.natural).sum::<f32>() + 5.0 * 12.0;

        // Room for everything: `segment,section`, every column whole.
        let (labels, widths) = fit_sections(1000.0, 12.0, char_width, sections, &rest);
        assert_eq!(labels, full);
        assert_eq!(widths[0], Some(mono(widest(&full))));
        assert!(widths[4].unwrap() >= 96.0, "the spare room is at the end");

        // Room for the section names but not the full labels: the names
        // alone, and the name column is sized from them, so Type keeps its
        // whole width instead of giving it to segment prefixes no row
        // shows.
        let available = need(mono(widest(&short))) + 10.0;
        assert!(available < need(mono(widest(&full))));
        let (labels, widths) = fit_sections(available, 12.0, char_width, sections, &rest);
        assert_eq!(labels, short);
        assert!(labels.iter().all(|label| !label.contains(',')));
        assert!(widths[4].unwrap() >= 96.0, "Type is not elided");
        assert_eq!(widths[0], Some(mono(widest(&short))), "{widths:?}");
        let total: f32 = widths.iter().flatten().map(|w| w + 12.0).sum();
        assert!(total <= available + 0.01);

        // The inspector's width: Size and Offset leave so that the names
        // and the type stay whole; nothing is cut.
        let inspector = 380.0;
        let (labels, widths) = fit_sections(inspector, 12.0, char_width, sections, &rest);
        assert_eq!(labels, short);
        assert_eq!(widths[0], Some(mono(widest(&short))));
        assert_eq!((widths[2], widths[3]), (None, None));
        assert!(widths[4].unwrap() >= 96.0, "{widths:?}");
        let total: f32 = widths.iter().flatten().map(|w| w + 12.0).sum();
        assert!((total - inspector).abs() < 0.01, "{widths:?}");

        // Very narrow: the optional columns leave rather than being cut.
        let (_, widths) = fit_sections(320.0, 12.0, char_width, sections, &rest);
        assert_eq!(widths[3], None);
        assert!(widths[4].is_none_or(|width| width >= 96.0));

        // Long file types read in short words; the file's own is on hover.
        assert_eq!(
            section_kind_label("non_lazy_symbol_pointers"),
            "non-lazy ptrs"
        );
        assert_eq!(section_kind_label("regular"), "regular");
    }

    /// The text shapes of one frame: (text, rect).
    fn texts(
        ctx: &egui::Context,
        width: f32,
        draw: impl FnMut(&mut Ui),
    ) -> Vec<(String, egui::Rect)> {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(width, 900.0),
            )),
            ..Default::default()
        };
        let mut draw = draw;
        // Two passes: the first one measures the tables.
        ctx.run_ui(input.clone(), |ui| draw(ui))
            .textures_delta
            .clear();
        let mut out = ctx.run_ui(input, |ui| draw(ui));
        out.textures_delta.clear();
        out.shapes
            .iter()
            .filter_map(|clipped| match &clipped.shape {
                egui::Shape::Text(text) => Some((
                    text.galley.text().to_owned(),
                    text.galley.rect.translate(text.pos.to_vec2()),
                )),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn sizes_and_offsets_are_right_aligned_and_columns_do_not_touch() {
        let summary = Summary::parse(&fixture("inspect_macho_sections.json")).unwrap();
        let ctx = egui::Context::default();
        crate::theme::install(&ctx);
        for width in [760.0, 560.0] {
            let shapes = texts(&ctx, width, |ui| {
                sections_view(ui, &summary, summary.address_digits());
            });
            let find = |text: &str| {
                shapes
                    .iter()
                    .find(|(t, _)| t == text)
                    .map(|(_, rect)| *rect)
                    .unwrap_or_else(|| panic!("{text} not drawn at {width}: {shapes:?}"))
            };
            // Sizes of different lengths share a right edge, not a left one.
            let sizes: Vec<egui::Rect> = summary
                .sections
                .iter()
                .map(|section| find(&size_text(section.size)))
                .collect();
            let right = sizes[0].right();
            assert!(
                sizes.iter().all(|rect| (rect.right() - right).abs() < 0.5),
                "{sizes:?}"
            );
            assert!(
                sizes
                    .iter()
                    .any(|rect| (rect.left() - sizes[0].left()).abs() > 1.0),
                "sizes of different lengths: {sizes:?}"
            );
            // The Size header is right-aligned over them.
            let header = find("Size");
            assert!((header.right() - right).abs() < 0.5, "{header:?} {right}");
            // Addresses are zero-padded to the image's width, and the
            // section name sits right before them, two paddings apart.
            let address = find("0000000100004318");
            let name = shapes
                .iter()
                .find(|(t, _)| t.ends_with("__auth_stubs"))
                .map(|(_, rect)| *rect)
                .unwrap();
            let gap = address.left() - name.right();
            assert!(
                gap >= 2.0 * tokens::CELL_PAD_X - 0.5,
                "{name:?} {address:?}"
            );
            // Every type is drawn whole, not cut with "…".
            for section in &summary.sections {
                if let Some(kind) = &section.kind {
                    find(section_kind_label(kind));
                }
            }
            assert!(!shapes.iter().any(|(t, _)| t.ends_with('…')), "{shapes:?}");
        }
    }
}
