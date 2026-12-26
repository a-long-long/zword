//! Code and data search: byte patterns with wildcards and nibble masks,
//! instruction sequences with operand constraints, and constants (immediates,
//! addresses and values code builds, data words, and a table of well-known
//! constants).
//!
//! Every search reads the stored input through the bounded header reader of
//! the string index and scans it in 1 MiB chunks: memory does not grow with
//! the input. Replies are paged by an opaque cursor; after a page the scan
//! keeps counting within the call's budget, so `total` is exact when the
//! scope was scanned to its end, and `total_at_least` with a cursor that
//! resumes the count otherwise. Bytes, offsets, instructions and the stored
//! graphs a hit was reached in are observed. A hit's function (from the
//! function index) and the name of a well-known constant are inferred.

pub mod index;
mod insn;
pub mod known;
mod pattern;
mod scan;
mod stream_cache;

use std::{
    cell::RefCell,
    rc::Rc,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Result, bail, ensure};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use self::{
    insn::{Arch, Insn},
    known::Form,
    pattern::BytePattern,
    scan::{
        ByteSource, CodeValues, ConstSource, Cursor, GraphStats, GraphStream, Hit, HitKind,
        HitSource, LinearStream, Phases, ScanRange, SequenceSource, Work,
    },
};
use crate::{
    function_index::{Containing, ExtentKind, FunctionIndex, NameKind, NameQuery},
    nav_format::{self, Details, Layout, Opened, Region, Source, ViewOrigin},
    onecall::{Detail, Session, hex},
    store, sweep,
};

pub const DEFAULT_LIMIT: usize = 32;
pub const MAX_LIMIT: usize = 256;
/// Matched bytes shown in a row.
const MAX_SHOWN_BYTES: usize = 32;
/// Section names listed when a scope names an unknown section.
const MAX_LISTED_SECTIONS: usize = 64;

/// What `search_bytes` scans.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Scope {
    /// Every file-backed byte a loader maps.
    #[default]
    Mapped,
    /// Every byte of the file.
    File,
    /// The sections of this name.
    Section(String),
    /// Mapped bytes at virtual addresses `[start, end)`.
    Range(u64, u64),
}

impl Scope {
    /// From the `scope`, `section` and `range` arguments; at most one of the
    /// last two, and neither with scope `file`.
    pub fn parse(scope: Option<&str>, section: Option<&str>, range: Option<&str>) -> Result<Self> {
        let file = match scope.map(str::trim) {
            None | Some("mapped") => false,
            Some("file") => true,
            Some(other) => bail!("scope must be mapped or file, not `{other}`"),
        };
        Ok(match (section, range) {
            (Some(_), Some(_)) => bail!("pass section or range, not both"),
            (Some(_), None) | (None, Some(_)) if file => {
                bail!("scope file reads the whole file; leave out section and range")
            }
            (Some(name), None) => {
                ensure!(
                    !name.is_empty() && name.len() <= 256,
                    "section must be 1 to 256 bytes"
                );
                Self::Section(name.to_owned())
            }
            (None, Some(range)) => {
                let (start, end) = range.split_once("..").ok_or_else(|| {
                    anyhow::anyhow!("range must be 0x<start>..0x<end> (end exclusive)")
                })?;
                let start = insn::parse_number(start)?;
                let end = insn::parse_number(end)?;
                ensure!(
                    start >= 0 && end > start,
                    "range must be 0x<start>..0x<end> with end above start"
                );
                Self::Range(start as u64, end as u64)
            }
            (None, None) if file => Self::File,
            (None, None) => Self::Mapped,
        })
    }

    fn describe(&self) -> Value {
        match self {
            Self::Mapped => json!({"kind": "mapped"}),
            Self::File => json!({"kind": "file"}),
            Self::Section(name) => json!({"kind": "section", "section": name}),
            Self::Range(start, end) => {
                json!({"kind": "range", "start": hex(*start), "end": hex(*end)})
            }
        }
    }
}

/// Where instruction hits come from.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum CodeSource {
    /// Stored function graphs of a sweep when one exists, else linear.
    #[default]
    Auto,
    /// Stored function graphs only.
    Functions,
    /// Linear decode of executable sections.
    Linear,
}

impl std::str::FromStr for CodeSource {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> Result<Self> {
        match text {
            "auto" => Ok(Self::Auto),
            "functions" => Ok(Self::Functions),
            "linear" => Ok(Self::Linear),
            _ => bail!("source must be auto, functions or linear"),
        }
    }
}

/// Arguments every search takes.
#[derive(Debug, Clone)]
pub struct Paging {
    pub cursor: Option<String>,
    pub limit: usize,
    pub detail: Detail,
    /// Build the function index inside the call when the store has none.
    pub build_functions: bool,
    /// Instruction and constant searches: use, build or skip the search
    /// index ([`index`]).
    pub index: index::IndexUse,
}

impl Default for Paging {
    fn default() -> Self {
        Self {
            cursor: None,
            limit: DEFAULT_LIMIT,
            detail: Detail::Brief,
            build_functions: false,
            index: index::IndexUse::Auto,
        }
    }
}

/// The search index for a linear code search, or why there is none.
enum Indexed {
    Ready {
        index: index::Index,
        built: bool,
    },
    NotUsed(String),
    /// `index: build` (or `auto` on code over 16 MiB) and the budget ended
    /// first.
    Preparing(f64),
}

impl Indexed {
    fn note(&self) -> Value {
        match self {
            Self::Ready { index, built } => json!({
                "used": true,
                "index_id": index.id,
                "items": index.items(),
                "bytes": index.bytes,
                "built_in_this_call": built,
            }),
            Self::NotUsed(reason) => json!({"used": false, "reason": reason}),
            Self::Preparing(fraction) => json!({"used": false, "progress": fraction}),
        }
    }
}

/// Find, or build, the search index of a linear decode of `ranges`.
fn prepare_index(
    session: &Session<'_>,
    input: &Input,
    ranges: &[ScanRange],
    starts: &[u64],
    arch: Arch,
    functions: &Functions,
    use_index: index::IndexUse,
) -> Result<Indexed> {
    if use_index == index::IndexUse::Off {
        return Ok(Indexed::NotUsed("off".to_owned()));
    }
    let fingerprint = index::fingerprint(session.binary_id, arch, ranges, functions.id());
    let code_bytes: u64 = ranges.iter().map(|range| range.size).sum();
    // `auto` on larger code builds across calls and answers `preparing`
    // meanwhile, as `build` does; on small code it builds in the call and
    // scans if the budget ends first.
    let resumable = use_index == index::IndexUse::Build
        || (code_bytes > index::AUTO_BUILD_BYTES && code_bytes <= index::AUTO_RESUMABLE_BYTES);
    let build = resumable || code_bytes <= index::AUTO_BUILD_BYTES;
    let Some(dir) = index::directory(session.root, session.binary_id, &fingerprint, build) else {
        return Ok(Indexed::NotUsed("not_built".to_owned()));
    };
    let damaged = match index::open_ready(session.root, &dir, &fingerprint) {
        Ok(Some(index)) => {
            return Ok(Indexed::Ready {
                index,
                built: false,
            });
        }
        Ok(None) => None,
        Err(error) => Some(format!("{error:#}")),
    };
    if !build {
        return Ok(Indexed::NotUsed(match damaged {
            Some(error) => format!("damaged: {error}"),
            None => "not_built: the code is larger than an automatic build covers; pass \
                     index build to build it (resumable across calls)"
                .to_owned(),
        }));
    }
    Ok(
        match index::build(
            session.root,
            &dir,
            &fingerprint,
            &input.reader,
            ranges,
            starts,
            arch,
            deadline(session),
        ) {
            Ok(index::Built::Ready(index)) => Indexed::Ready { index, built: true },
            Ok(index::Built::Progress(fraction)) if resumable => Indexed::Preparing(fraction),
            Ok(index::Built::Progress(_)) => {
                Indexed::NotUsed("build_unfinished: the budget ended first".to_owned())
            }
            Err(error) => Indexed::NotUsed(format!("build_failed: {error:#}")),
        },
    )
}

fn index_preparing(session: &Session<'_>, tool: &str, fraction: f64) -> Value {
    json!({
        "status": "preparing",
        "binary_id": session.binary_id,
        "tool": tool,
        "preparing": {
            "stage": "search_index",
            "progress": (fraction * 1000.0).round() / 1000.0,
            "budget_ms": session.budget.ms,
        },
        "message": "The search index is being built (one linear decode of the executable \
                    sections, saved in slices). Repeat the same call to continue; each call \
                    resumes where the last stopped, and the call that finishes it answers.",
    })
}

#[derive(Debug, Clone, Default)]
pub struct ByteSearch {
    pub pattern: String,
    pub scope: Scope,
    pub paging: Paging,
}

#[derive(Debug, Clone, Default)]
pub struct InsnSearch {
    pub pattern: String,
    pub source: CodeSource,
    /// Linear source: decode only this executable section.
    pub section: Option<String>,
    pub paging: Paging,
}

#[derive(Debug, Clone, Default)]
pub struct ConstSearch {
    pub value: Option<String>,
    pub name: Option<String>,
    pub list: bool,
    pub width: Option<u32>,
    /// `little`, `big` or `both`.
    pub endian: Option<String>,
    /// `code`, `data` or `both`.
    pub place: Option<String>,
    pub displacements: bool,
    pub data_in_code: bool,
    pub source: CodeSource,
    pub paging: Paging,
}

/// The stored input, opened for reading.
struct Input {
    reader: RefCell<Source>,
    layout: Option<Layout>,
    size: u64,
    base: u64,
    origin: ViewOrigin,
    /// Why the header tables could not be read.
    layout_error: Option<String>,
}

fn unsupported(session: &Session<'_>, tool: &str, message: String) -> Value {
    json!({
        "status": "unsupported",
        "binary_id": session.binary_id,
        "tool": tool,
        "message": message,
    })
}

fn open_input(session: &Session<'_>, tool: &str) -> Result<std::result::Result<Input, Value>> {
    let snapshot = store::open_snapshot(session.root, session.binary_id)?;
    let (mut source, origin) = match nav_format::open(session.root, &snapshot)? {
        Opened::Image(source, origin) => (source, origin),
        Opened::Unsupported(message) => return Ok(Err(unsupported(session, tool, message))),
    };
    let (layout, layout_error) = match nav_format::parse(&mut source) {
        Ok(layout) => (layout, None),
        Err(error) => (None, Some(format!("{error:#}"))),
    };
    Ok(Ok(Input {
        size: source.size,
        base: source.base,
        reader: RefCell::new(source),
        layout,
        origin,
        layout_error,
    }))
}

impl Input {
    fn layout_or_reply(
        &self,
        session: &Session<'_>,
        tool: &str,
    ) -> std::result::Result<&Layout, Value> {
        match &self.layout {
            Some(layout) => Ok(layout),
            None => Err(match &self.layout_error {
                Some(error) => json!({
                    "status": "failed",
                    "binary_id": session.binary_id,
                    "tool": tool,
                    "partial": ["layout_unreadable"],
                    "message": format!(
                        "The header tables could not be read: {error}. search_bytes with scope \
                         file still searches every byte."
                    ),
                }),
                None => unsupported(
                    session,
                    tool,
                    "The input is not an ELF, PE or thin Mach-O image, so it has no sections or \
                     addresses. search_bytes with scope file searches its bytes."
                        .to_owned(),
                ),
            }),
        }
    }

    fn endian_little(&self) -> bool {
        match self.layout.as_ref().map(|layout| &layout.details) {
            Some(Details::Elf(elf)) => elf.endian.little,
            Some(Details::Mach(mach)) => mach.endian.little,
            _ => true,
        }
    }

    fn file_offset_base(&self) -> Option<&'static str> {
        match self.origin {
            ViewOrigin::LaidOut(base) => Some(base),
            _ => None,
        }
    }

    fn origin_json(&self) -> Value {
        match self.origin {
            ViewOrigin::Binary => json!({"offsets": "file"}),
            ViewOrigin::LaidOut(base) => json!({"offsets": base}),
            ViewOrigin::MachoSliceParent { index } => json!({
                "offsets": "slice",
                "slice_index": index,
                "slice_offset_in_parent": self.base,
                "note": "file_offset is an offset in the Mach-O slice; add slice_offset_in_parent \
                         for the universal file.",
            }),
        }
    }

    /// Read up to `length` bytes at an image offset.
    fn bytes_at(&self, offset: u64, length: usize) -> Vec<u8> {
        let mut buffer = vec![0; length];
        let got = self
            .reader
            .borrow_mut()
            .read_into(offset, &mut buffer)
            .unwrap_or(0);
        buffer.truncate(got);
        buffer
    }
}

fn range_of(region: &Region) -> ScanRange {
    ScanRange {
        name: region.name.clone(),
        segment: region.segment.clone(),
        file_offset: region.file_offset,
        size: region.file_size,
        address: region.address,
    }
}

/// Ranges sorted by file offset with overlaps trimmed, so a byte is scanned
/// once.
fn disjoint(mut ranges: Vec<ScanRange>, size: u64) -> Vec<ScanRange> {
    ranges.retain(|range| range.size != 0 && range.file_offset < size);
    for range in &mut ranges {
        range.size = range.size.min(size - range.file_offset);
    }
    ranges.sort_by_key(|range| (range.file_offset, std::cmp::Reverse(range.size)));
    let mut out: Vec<ScanRange> = Vec::with_capacity(ranges.len());
    for mut range in ranges {
        if let Some(last) = out.last() {
            let end = last.file_offset + last.size;
            if range.file_offset + range.size <= end {
                continue;
            }
            if range.file_offset < end {
                let cut = end - range.file_offset;
                range.file_offset = end;
                range.size -= cut;
                range.address = range.address.map(|address| address.wrapping_add(cut));
            }
        }
        out.push(range);
    }
    out
}

/// The loaded regions a mapped scope reads: segments, or sections when the
/// format has no segments.
fn mapped_regions(layout: &Layout) -> Vec<&Region> {
    let segments: Vec<&Region> = layout.segments.iter().filter(|r| r.loaded).collect();
    if !segments.is_empty() {
        return segments;
    }
    layout.sections.iter().filter(|r| r.loaded).collect()
}

fn unknown_section(layout: &Layout, name: &str) -> anyhow::Error {
    let mut names: Vec<&str> = layout
        .sections
        .iter()
        .map(|section| section.name.as_str())
        .collect();
    names.dedup();
    names.truncate(MAX_LISTED_SECTIONS);
    anyhow::anyhow!(
        "no section is named `{name}`; sections: {}",
        names.join(", ")
    )
}

/// Ranges of a byte scope.
fn byte_ranges(layout: Option<&Layout>, scope: &Scope, size: u64) -> Result<Vec<ScanRange>> {
    let Some(layout) = layout else {
        return Ok(vec![ScanRange {
            name: "file".to_owned(),
            segment: None,
            file_offset: 0,
            size,
            address: None,
        }]);
    };
    let ranges = match scope {
        Scope::File => vec![ScanRange {
            name: "file".to_owned(),
            segment: None,
            file_offset: 0,
            size,
            address: None,
        }],
        Scope::Mapped => mapped_regions(layout).into_iter().map(range_of).collect(),
        Scope::Section(name) => {
            let found: Vec<ScanRange> = layout
                .sections
                .iter()
                .filter(|section| section.name == *name)
                .map(range_of)
                .collect();
            if found.is_empty() {
                return Err(unknown_section(layout, name));
            }
            found
        }
        Scope::Range(start, end) => {
            let mut found = Vec::new();
            for region in mapped_regions(layout) {
                let Some(address) = region.address else {
                    continue;
                };
                let region_end = address.saturating_add(region.file_size);
                let low = (*start).max(address);
                let high = (*end).min(region_end);
                if low < high {
                    let mut range = range_of(region);
                    range.file_offset += low - address;
                    range.size = high - low;
                    range.address = Some(low);
                    found.push(range);
                }
            }
            ensure!(
                !found.is_empty(),
                "the range {} to {} holds no file-backed mapped byte",
                hex(*start),
                hex(*end)
            );
            found
        }
    };
    Ok(disjoint(ranges, size))
}

/// Executable ranges with addresses, by address.
fn code_ranges(layout: &Layout, section: Option<&str>, size: u64) -> Result<Vec<ScanRange>> {
    let executable =
        |region: &&Region| region.executable && region.loaded && region.address.is_some();
    let mut ranges: Vec<ScanRange> = layout
        .sections
        .iter()
        .filter(executable)
        .filter(|region| section.is_none_or(|name| region.name == name))
        .map(range_of)
        .collect();
    if let Some(name) = section {
        if ranges.is_empty() {
            if layout.sections.iter().any(|region| region.name == name) {
                bail!(
                    "section `{name}` is not executable; search_bytes or search_constants with where data read it"
                );
            }
            return Err(unknown_section(layout, name));
        }
    } else if ranges.is_empty() {
        ranges = layout
            .segments
            .iter()
            .filter(executable)
            .map(range_of)
            .collect();
    }
    let mut ranges = disjoint(ranges, size);
    ranges.sort_by_key(|range| range.address);
    Ok(ranges)
}

const UNPLACED: &str = "The executable sections have no addresses (a relocatable object), so a linear \
                        decode cannot place instructions. Sweep the binary and use source functions, or \
                        use search_bytes.";

/// True when executable sections exist but have no addresses.
fn unplaced_code(layout: &Layout) -> bool {
    layout
        .sections
        .iter()
        .any(|region| region.executable && region.loaded && region.address.is_none())
}

/// Data ranges of a constant search: loaded, non-executable unless asked.
fn data_ranges(layout: &Layout, with_code: bool, size: u64) -> Vec<ScanRange> {
    let pick = |regions: &[Region]| -> Vec<ScanRange> {
        regions
            .iter()
            .filter(|region| region.loaded && (with_code || !region.executable))
            .map(range_of)
            .collect()
    };
    let mut ranges = pick(&layout.sections);
    if layout.sections.is_empty() {
        ranges = pick(&layout.segments);
    }
    disjoint(ranges, size)
}

/// Sections by file offset and by address, for row placement.
struct Places<'a> {
    sections: Vec<&'a Region>,
}

impl<'a> Places<'a> {
    fn new(layout: Option<&'a Layout>) -> Self {
        let mut sections: Vec<&Region> = layout
            .map(|layout| layout.sections.iter().collect())
            .unwrap_or_default();
        sections.sort_by_key(|section| section.file_offset);
        Self { sections }
    }

    fn at_offset(&self, offset: u64) -> Option<&'a Region> {
        self.sections
            .iter()
            .rev()
            .find(|section| {
                offset >= section.file_offset && offset - section.file_offset < section.file_size
            })
            .copied()
    }

    /// The section holding an address, and the address's file offset.
    fn at_address(&self, address: u64) -> Option<(&'a Region, u64)> {
        self.sections.iter().find_map(|section| {
            let start = section.address?;
            (address >= start && address - start < section.file_size)
                .then(|| (*section, section.file_offset + (address - start)))
        })
    }
}

/// The function index for row attribution, and how it was obtained.
struct Functions {
    index: Option<Arc<FunctionIndex>>,
    state: &'static str,
}

impl Functions {
    fn get(session: &Session<'_>, build: bool) -> Result<std::result::Result<Self, Value>> {
        if let Some(index) = session.stored_function_index()? {
            return Ok(Ok(Self {
                index: Some(index),
                state: "stored",
            }));
        }
        if !build {
            return Ok(Ok(Self {
                index: None,
                state: "not_built",
            }));
        }
        Ok(match session.function_index()? {
            Ok(index) => Ok(Self {
                index: Some(index),
                state: "built",
            }),
            Err(reply) => Err(reply),
        })
    }

    fn summary(&self) -> Value {
        match &self.index {
            Some(index) => json!({
                "state": self.state,
                "index_id": index.index_id(),
                "status": index.header.status,
                "functions": index.len(),
            }),
            None => json!({
                "state": self.state,
                "note": "No function index is stored, so rows have no function. Pass \
                         build_functions true to build it in this call (one pass of function \
                         discovery), or call prepare_binary first.",
            }),
        }
    }

    fn id(&self) -> &str {
        self.index.as_ref().map_or("", |index| index.index_id())
    }

    /// The indexed function holding `address`, and how its extent is known.
    fn of(&self, address: u64) -> Option<Value> {
        let index = self.index.as_ref()?;
        Some(match index.containing(address) {
            Containing::Inside(function) => json!({
                "address": hex(function.address),
                "name": index.function_name(&function).map(|name| name.name),
                "extent": match function.extent_kind() {
                    ExtentKind::Declared => "declared",
                    ExtentKind::NextStart => "next_start",
                    ExtentKind::Unknown => "unknown",
                },
            }),
            Containing::Gap { .. } | Containing::None => Value::Null,
        })
    }

    /// Function starts inside `ranges`, sorted, for linear decode restarts.
    fn starts(&self, ranges: &[ScanRange]) -> Vec<u64> {
        let Some(index) = &self.index else {
            return Vec::new();
        };
        let inside = |address: u64| {
            ranges.iter().any(|range| {
                range
                    .address
                    .is_some_and(|start| address >= start && address - start < range.size)
            })
        };
        let mut starts: Vec<u64> = (0..index.len())
            .map(|ordinal| index.function(ordinal).address)
            .filter(|address| inside(*address))
            .collect();
        starts.sort_unstable();
        starts.dedup();
        starts
    }
}

fn fingerprint(parts: &Value) -> String {
    let digest = Sha256::digest(parts.to_string().as_bytes());
    digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn hex_text(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

fn validate_limit(limit: usize) -> Result<()> {
    ensure!(
        (1..=MAX_LIMIT).contains(&limit),
        "limit must be between 1 and {MAX_LIMIT}"
    );
    Ok(())
}

fn deadline(session: &Session<'_>) -> Option<Instant> {
    session
        .budget
        .ms
        .map(|ms| Instant::now() + Duration::from_millis(ms))
}

/// The reply around a page of rows.
struct Reply<'a> {
    session: &'a Session<'a>,
    tool: &'static str,
    detail: Detail,
    fingerprint: String,
    page: scan::Page,
    rows: Vec<Value>,
    work: Work,
    started: Instant,
    /// Partial reasons besides a spent budget.
    partial: Vec<&'static str>,
    query: Value,
    scope: Value,
    source: Value,
    /// What offsets count in, when it is an image zword laid out.
    file_offset_base: Option<&'static str>,
    functions: Value,
    note: &'static str,
    observed: &'static [&'static str],
    inferred: &'static [&'static str],
}

impl Reply<'_> {
    fn build(self) -> Value {
        let mut partial = self.partial;
        if let Some(stopped) = self.work.stopped {
            partial.insert(0, stopped);
        }
        let complete = partial.is_empty() && self.page.total.is_some();
        let returned = self.rows.len();
        let mut answer = json!({
            "status": if complete { "complete" } else { "partial" },
            "binary_id": self.session.binary_id,
            "hits": self.rows,
            "returned": returned,
            "next_cursor": self.page.next.map(|cursor| cursor.encode(&self.fingerprint)),
        });
        match self.page.total {
            Some(total) => answer["total"] = json!(total),
            None => answer["total_at_least"] = json!(self.page.at_least),
        }
        if self.page.before > 0 {
            answer["skipped"] = json!(self.page.before);
        }
        if !partial.is_empty() {
            answer["partial"] = json!(partial);
        }
        answer["inferred"] = json!(self.inferred);
        // In a brief answer too: `scope.origin` is only in a full one.
        if let Some(base) = self.file_offset_base {
            answer["file_offset_base"] = json!(base);
        }
        if self.detail == Detail::Full {
            answer["tool"] = json!(self.tool);
            answer["query"] = self.query;
            answer["scope"] = self.scope;
            answer["source"] = self.source;
            answer["functions"] = self.functions;
            answer["observed"] = json!(self.observed);
            answer["work"] = json!({
                "bytes_scanned": self.work.bytes_scanned,
                "instructions_decoded": self.work.instructions_decoded,
                "graphs_read": self.work.graphs_read,
                "elapsed_ms": self.started.elapsed().as_millis() as u64,
                "budget_ms": self.session.budget.ms,
                "stopped": self.work.stopped,
            });
            answer["note"] = json!(self.note);
        } else {
            answer["functions"] = json!(self.functions["state"]);
            if let Some(hits) = answer["hits"].as_array_mut() {
                for row in hits {
                    brief_row(row);
                }
            }
        }
        if answer["next_cursor"].is_string() {
            answer["next"] = json!(
                "Pass next_cursor as cursor, with the same other arguments, for the next page."
            );
        }
        answer
    }
}

/// Keys a brief row leaves out.
fn brief_row(row: &mut Value) {
    let Some(fields) = row.as_object_mut() else {
        return;
    };
    for key in ["segment", "aligned_to"] {
        fields.remove(key);
    }
    if let Some(function) = fields.get_mut("function").and_then(Value::as_object_mut) {
        function.remove("extent");
    }
    if let Some(reached) = fields.get_mut("reached_in").and_then(Value::as_object_mut) {
        reached.remove("graph_artifact_id");
    }
    if let Some(Value::Array(insns)) = fields.get_mut("instructions") {
        for insn in insns {
            if let Some(insn) = insn.as_object_mut() {
                insn.remove("bytes");
            }
        }
    }
}

/// Find a byte pattern.
pub fn search_bytes(session: &Session<'_>, search: &ByteSearch) -> Result<Value> {
    let started = Instant::now();
    let pattern = BytePattern::parse(&search.pattern)?;
    validate_limit(search.paging.limit)?;
    let input = match open_input(session, "search_bytes")? {
        Ok(input) => input,
        Err(reply) => return Ok(reply),
    };
    if search.scope != Scope::File && input.layout.is_none() {
        if let Err(reply) = input.layout_or_reply(session, "search_bytes") {
            return Ok(reply);
        }
    }
    let ranges = byte_ranges(input.layout.as_ref(), &search.scope, input.size)?;
    let functions = match Functions::get(session, search.paging.build_functions)? {
        Ok(functions) => functions,
        Err(reply) => return Ok(reply),
    };
    let fingerprint = fingerprint(&json!([
        "bytes",
        pattern.text(),
        search.scope.describe(),
        functions.id()
    ]));
    let cursor = search
        .paging
        .cursor
        .as_deref()
        .map(|text| Cursor::decode(text, &fingerprint))
        .transpose()?;
    let mut work = Work::new(deadline(session));
    let length = pattern.len();
    let page = {
        let mut source = Phases::new(vec![Box::new(ByteSource::new(
            &input.reader,
            &ranges,
            pattern.clone(),
            0,
            None,
        ))]);
        scan::page(&mut source, cursor, search.paging.limit, &mut work)?
    };
    let places = Places::new(input.layout.as_ref());
    let rows = page
        .hits
        .iter()
        .map(|hit| byte_row(&input, &ranges, &places, &functions, hit, length, None))
        .collect();
    let mut partial = Vec::new();
    if let Some(Details::Elf(elf)) = input.layout.as_ref().map(|layout| &layout.details)
        && elf.sections_incomplete
        && search.scope != Scope::File
    {
        partial.push("layout_incomplete");
    }
    let total_bytes: u64 = ranges.iter().map(|range| range.size).sum();
    Ok(Reply {
        session,
        file_offset_base: input.file_offset_base(),
        tool: "search_bytes",
        detail: search.paging.detail,
        fingerprint,
        page,
        rows,
        work,
        started,
        partial,
        query: json!({"pattern": pattern.text(), "length": length, "literal": pattern.is_literal()}),
        scope: json!({
            "scope": search.scope.describe(),
            "bytes": total_bytes,
            "ranges": ranges_json(&ranges),
            "origin": input.origin_json(),
            "format": input.layout.as_ref().map(|layout| layout.format),
        }),
        source: json!({"kind": "file_bytes"}),
        functions: functions.summary(),
        note: "Bytes, file offsets and addresses are observed. A match never spans two scanned \
               ranges. function is the indexed function whose extent holds the address \
               (inferred); null means no indexed function holds it. Matches are listed by \
               range, then file offset.",
        observed: &["address", "file_offset", "section", "segment", "bytes"],
        inferred: &["function"],
    }
    .build())
}

fn ranges_json(ranges: &[ScanRange]) -> Value {
    let listed: Vec<Value> = ranges
        .iter()
        .take(MAX_LISTED_SECTIONS)
        .map(|range| {
            json!({
                "name": range.name,
                "address": range.address.map(hex),
                "file_offset": range.file_offset,
                "size": range.size,
            })
        })
        .collect();
    json!({"count": ranges.len(), "listed": listed})
}

fn byte_row(
    input: &Input,
    ranges: &[ScanRange],
    places: &Places<'_>,
    functions: &Functions,
    hit: &Hit,
    length: usize,
    label: Option<Value>,
) -> Value {
    let HitKind::Bytes { range, offset, .. } = hit.kind else {
        return Value::Null;
    };
    let range = &ranges[range];
    let file_offset = range.file_offset + offset;
    let address = range.address_of(offset);
    let section = places.at_offset(file_offset);
    let bytes = input.bytes_at(file_offset, length.min(MAX_SHOWN_BYTES));
    let mut row = json!({
        "address": address.map(hex),
        "file_offset": file_offset,
        "section": section.map(|section| section.name.as_str()),
        "segment": section.and_then(|section| section.segment.as_deref()).or(range.segment.as_deref()),
        "bytes": hex_text(&bytes),
    });
    if length > MAX_SHOWN_BYTES {
        row["bytes_shown"] = json!(MAX_SHOWN_BYTES);
    }
    if let Some(address) = address
        && let Some(function) = functions.of(address)
    {
        row["function"] = function;
    }
    if let Some(label) = label {
        row["label"] = label;
    }
    row
}

/// Where instruction hits come from in this call.
enum Chosen {
    Linear,
    Graphs {
        sweep_id: String,
        candidates: usize,
        pending: usize,
    },
}

/// Carry the original deadline through graph lookup, cursor seeks and
/// cache publication. Linear search keeps its separate preparation budget.
fn code_deadline(session: &Session<'_>, chosen: Option<&Chosen>) -> Option<Instant> {
    if matches!(chosen, Some(Chosen::Graphs { .. })) {
        session.budget.deadline()
    } else {
        deadline(session)
    }
}

fn choose_source(
    session: &Session<'_>,
    source: CodeSource,
) -> Result<std::result::Result<Chosen, String>> {
    if source == CodeSource::Linear {
        return Ok(Ok(Chosen::Linear));
    }
    let best = crate::catalog::best_native_sweep(session.root, session.binary_id)?;
    match best {
        Some(sweep_id) => {
            let progress =
                sweep::sweep_status_progress(session.root, session.binary_id, &sweep_id)?;
            Ok(Ok(Chosen::Graphs {
                sweep_id,
                candidates: progress.candidate_count,
                pending: progress.pending,
            }))
        }
        None if source == CodeSource::Functions => Ok(Err(
            "source functions needs a sweep of this binary (sweep_not_prepared). Start one with \
             start_sweep, or pass source linear (or auto) for a linear decode."
                .to_owned(),
        )),
        None => Ok(Ok(Chosen::Linear)),
    }
}

fn source_json(chosen: &Chosen, stats: &GraphStats, ranges: &[ScanRange], starts: usize) -> Value {
    match chosen {
        Chosen::Linear => json!({
            "kind": "linear_scan",
            "ranges": ranges_json(ranges),
            "function_starts": starts,
            "note": "Executable sections are decoded from their start, restarting at each \
                     function start of the stored function index. A linear match in data or \
                     misaligned code is not an instruction a function executes.",
        }),
        Chosen::Graphs {
            sweep_id,
            candidates,
            pending,
        } => json!({
            "kind": "sweep_graphs",
            "sweep_id": sweep_id,
            "candidates": candidates,
            "pending": pending,
            "graphs_read_this_call": stats.graphs,
            "pending_seen": stats.pending,
            "without_graph_seen": stats.without_graph,
            "unreadable_seen": stats.unreadable,
        }),
    }
}

fn insn_json(insn: &Insn, arch: Arch) -> Value {
    let mut row = json!({
        "address": hex(insn.address),
        "bytes": hex_text(insn.bytes()),
        "text": insn.text(arch),
    });
    if let Some(target) = insn.direct_target() {
        row["target"] = json!(hex(target));
    }
    row
}

/// A row of instructions found by a code scan.
fn code_row(
    places: &Places<'_>,
    functions: &Functions,
    arch: Arch,
    insns: &[Insn],
    graph: Option<&scan::GraphEntry>,
) -> Value {
    let Some(first) = insns.first() else {
        return Value::Null;
    };
    let mut row = json!({
        "address": hex(first.address),
    });
    if let Some((section, offset)) = places.at_address(first.address) {
        row["file_offset"] = json!(offset);
        row["section"] = json!(section.name);
        if let Some(segment) = &section.segment {
            row["segment"] = json!(segment);
        }
    }
    if insns.len() == 1 {
        row["bytes"] = json!(hex_text(first.bytes()));
        row["text"] = json!(first.text(arch));
        if let Some(target) = first.direct_target() {
            row["target"] = json!(hex(target));
        }
    } else {
        row["instructions"] = json!(
            insns
                .iter()
                .map(|insn| insn_json(insn, arch))
                .collect::<Vec<_>>()
        );
    }
    match graph {
        Some(graph) => {
            row["reached"] = json!("function_graph");
            row["reached_in"] = json!({
                "address": hex(graph.address),
                "name": graph.name,
                "graph_artifact_id": graph.graph_artifact_id,
            });
        }
        None => {
            row["reached"] = json!("linear_scan");
            if let Some(function) = functions.of(first.address) {
                row["function"] = function;
            }
        }
    }
    row
}

/// Addresses a `->name` constraint denotes: functions, import slots and
/// import thunks of that exact name.
fn resolve_name(index: &FunctionIndex, name: &str) -> Vec<u64> {
    let mut addresses: Vec<u64> = index
        .search(&NameQuery {
            text: name.to_owned(),
            contains: false,
            ignore_case: false,
        })
        .into_iter()
        .map(|ordinal| index.name(ordinal))
        .filter(|name| {
            matches!(
                name.kind,
                NameKind::Function | NameKind::Import | NameKind::ImportThunk
            )
        })
        .map(|name| name.address)
        .collect();
    addresses.sort_unstable();
    addresses.dedup();
    addresses
}

/// Find an instruction sequence.
pub fn search_instructions(session: &Session<'_>, search: &InsnSearch) -> Result<Value> {
    let started = Instant::now();
    validate_limit(search.paging.limit)?;
    let input = match open_input(session, "search_instructions")? {
        Ok(input) => input,
        Err(reply) => return Ok(reply),
    };
    let layout = match input.layout_or_reply(session, "search_instructions") {
        Ok(layout) => layout,
        Err(reply) => return Ok(reply),
    };
    let Some(arch) = Arch::from_layout(&layout.architecture) else {
        return Ok(unsupported(
            session,
            "search_instructions",
            format!(
                "Instruction patterns are supported for x86-64, i386 and AArch64; this image is \
                 {}. search_bytes finds instruction encodings as bytes.",
                layout.architecture
            ),
        ));
    };
    let mut pattern = insn::Pattern::parse(&search.pattern, arch)?;
    let names = pattern.target_names();
    let functions =
        match Functions::get(session, search.paging.build_functions || !names.is_empty())? {
            Ok(functions) => functions,
            Err(reply) => return Ok(reply),
        };
    let mut resolved = Vec::new();
    if !names.is_empty() {
        let index = functions
            .index
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("resolving a target name needs the function index"))?;
        for name in &names {
            let addresses = resolve_name(index, name);
            ensure!(
                !addresses.is_empty(),
                "no function, import slot or import thunk is named `{name}`; use find_function \
                 to look the name up, or pass ->0x<address>"
            );
            resolved.push(json!({
                "name": name,
                "addresses": addresses.iter().take(16).map(|a| hex(*a)).collect::<Vec<_>>(),
            }));
        }
        pattern.resolve(&|name| resolve_name(index, name));
    }
    let chosen = match choose_source(session, search.source)? {
        Ok(chosen) => chosen,
        Err(message) => {
            let mut reply = unsupported(session, "search_instructions", message);
            reply["reason"] = json!("sweep_not_prepared");
            return Ok(reply);
        }
    };
    if matches!(chosen, Chosen::Graphs { .. }) && search.section.is_some() {
        bail!("section applies to source linear; pass source linear with section");
    }
    let ranges = code_ranges(layout, search.section.as_deref(), input.size)?;
    if matches!(chosen, Chosen::Linear) && ranges.is_empty() && unplaced_code(layout) {
        return Ok(unsupported(
            session,
            "search_instructions",
            UNPLACED.to_owned(),
        ));
    }
    let starts = functions.starts(&ranges);
    let sweep_key = match &chosen {
        Chosen::Linear => Value::Null,
        Chosen::Graphs { sweep_id, .. } => json!(sweep_id),
    };
    let fingerprint = fingerprint(&json!([
        "insns",
        pattern.text(),
        search.section,
        sweep_key,
        functions.id(),
        resolved
    ]));
    let cursor = search
        .paging
        .cursor
        .as_deref()
        .map(|text| Cursor::decode(text, &fingerprint))
        .transpose()?;
    let stats = Rc::new(RefCell::new(GraphStats::default()));
    let indexed = match (&chosen, &search.section) {
        (Chosen::Linear, None) => prepare_index(
            session,
            &input,
            &ranges,
            &starts,
            arch,
            &functions,
            search.paging.index,
        )?,
        (Chosen::Linear, Some(_)) => {
            Indexed::NotUsed("section: the index covers every executable section".to_owned())
        }
        (Chosen::Graphs { .. }, _) => Indexed::NotUsed(
            "source: stored sweep graphs are read, not the linear decode".to_owned(),
        ),
    };
    if let Indexed::Preparing(fraction) = indexed {
        return Ok(index_preparing(session, "search_instructions", fraction));
    }
    let mut index_note = indexed.note();
    let mut work = Work::new(code_deadline(session, Some(&chosen)));
    let page = match &chosen {
        Chosen::Linear => {
            let plan = match &indexed {
                Indexed::Ready { index, .. } => index::plan_pattern(index, &pattern)?,
                _ => None,
            };
            match (&indexed, plan) {
                (Indexed::Ready { index, .. }, Some(plan)) => {
                    index_note["candidates"] = json!(plan.candidates);
                    index_note["chosen_instruction"] = json!(plan.chosen);
                    let stream = index::IndexedStream::new(
                        index,
                        &input.reader,
                        &ranges,
                        arch,
                        0,
                        plan.spans,
                    );
                    let mut source =
                        Phases::new(vec![Box::new(SequenceSource::new(stream, pattern.clone()))]);
                    scan::page(&mut source, cursor, search.paging.limit, &mut work)?
                }
                (indexed, _) => {
                    if let Indexed::Ready { .. } = indexed {
                        index_note["used"] = json!(false);
                        index_note["reason"] = json!(
                            "unselective: every instruction of the pattern is * or matches too \
                             many candidates"
                        );
                    }
                    let stream = LinearStream::new(&input.reader, &ranges, &starts, arch, 0);
                    let mut source =
                        Phases::new(vec![Box::new(SequenceSource::new(stream, pattern.clone()))]);
                    scan::page(&mut source, cursor, search.paging.limit, &mut work)?
                }
            }
        }
        Chosen::Graphs {
            sweep_id,
            candidates,
            pending,
        } => {
            let stream = GraphStream::new(
                session,
                sweep_id,
                *candidates,
                *pending == 0,
                arch,
                search.paging.index,
                stats.clone(),
            );
            let mut source =
                Phases::new(vec![Box::new(SequenceSource::new(stream, pattern.clone()))]);
            scan::page(&mut source, cursor, search.paging.limit, &mut work)?
        }
    };
    let places = Places::new(Some(layout));
    let rows = page
        .hits
        .iter()
        .map(|hit| match &hit.kind {
            HitKind::Code { insns, graph, .. } => {
                code_row(&places, &functions, arch, insns, graph.as_deref())
            }
            HitKind::Bytes { .. } => Value::Null,
        })
        .collect();
    let stats = stats.borrow().clone();
    let partial = code_partial(&chosen, &stats);
    Ok(Reply {
        session,
        file_offset_base: input.file_offset_base(),
        tool: "search_instructions",
        detail: search.paging.detail,
        fingerprint,
        page,
        rows,
        work,
        started,
        partial,
        query: json!({
            "pattern": pattern.text(),
            "instructions": pattern.len(),
            "architecture": arch.name(),
            "targets": resolved,
        }),
        scope: json!({"section": search.section, "origin": input.origin_json()}),
        source: {
            let mut source = source_json(&chosen, &stats, &ranges, starts.len());
            source["index"] = index_note;
            source
        },
        functions: functions.summary(),
        note: "Instruction bytes, decoded mnemonics and operands are observed. A sequence is \
               instructions at consecutive addresses. reached function_graph: a stored function \
               graph of the sweep reached the instruction (reached_in is its entry); an \
               instruction two graphs reach is listed once per graph. reached linear_scan: a \
               linear decode found it; function is the indexed function whose extent holds it \
               (inferred). Mnemonics are iced-x86 names (x86) or yaxpeax-arm opcode names and the \
               alias the text shows (AArch64).",
        observed: &[
            "address",
            "bytes",
            "text",
            "target",
            "instructions",
            "reached",
            "reached_in",
        ],
        inferred: &["function"],
    }
    .build())
}

fn code_partial(chosen: &Chosen, stats: &GraphStats) -> Vec<&'static str> {
    let mut partial = Vec::new();
    if let Chosen::Graphs { pending, .. } = chosen {
        if *pending > 0 {
            partial.push("sweep_incomplete");
        }
        if stats.without_graph > 0 || stats.unreadable > 0 {
            partial.push("functions_without_graph");
        }
    }
    partial
}

/// One value or byte string a constant search looks for, with its label.
struct DataForm {
    label: Option<(&'static str, &'static str)>,
    bytes: Vec<u8>,
    /// Bits of one word, or `None` for a byte string.
    width: Option<u32>,
    endian: Option<&'static str>,
}

fn value_bytes(value: u64, width: u32, little: bool) -> Vec<u8> {
    let bytes = value.to_le_bytes();
    let mut out = bytes[..(width / 8) as usize].to_vec();
    if !little {
        out.reverse();
    }
    out
}

fn endians(endian: Option<&str>, image_little: bool, words: bool) -> Result<Vec<bool>> {
    Ok(match endian {
        Some("little") => vec![true],
        Some("big") => vec![false],
        Some("both") => vec![true, false],
        None if words => vec![true, false],
        None => vec![image_little],
        Some(other) => bail!("endian must be little, big or both, not `{other}`"),
    })
}

fn fits(value: i128, width: u32) -> bool {
    let bits = width as i128;
    value >= -(1_i128 << (bits - 1)) && value < (1_i128 << bits)
}

/// List the well-known constants.
pub fn known_constants() -> Value {
    let rows: Vec<Value> = known::KNOWN
        .iter()
        .map(|known| {
            let forms: Vec<Value> = known
                .forms
                .iter()
                .map(|(label, form)| {
                    let (kind, value) = match form {
                        Form::Bytes(bytes) => ("bytes", json!(hex_text(bytes))),
                        Form::Words16(words) => (
                            "words16",
                            json!(
                                words
                                    .iter()
                                    .map(|w| format!("0x{w:04x}"))
                                    .collect::<Vec<_>>()
                            ),
                        ),
                        Form::Words32(words) => (
                            "words32",
                            json!(
                                words
                                    .iter()
                                    .map(|w| format!("0x{w:08x}"))
                                    .collect::<Vec<_>>()
                            ),
                        ),
                        Form::Words64(words) => (
                            "words64",
                            json!(
                                words
                                    .iter()
                                    .map(|w| format!("0x{w:016x}"))
                                    .collect::<Vec<_>>()
                            ),
                        ),
                        Form::Value32(value) => ("value32", json!(format!("0x{value:08x}"))),
                        Form::Value64(value) => ("value64", json!(format!("0x{value:016x}"))),
                    };
                    json!({"form": label, "kind": kind, "value": value})
                })
                .collect();
            json!({"name": known.name, "description": known.description, "forms": forms})
        })
        .collect();
    json!({
        "status": "complete",
        "constants": rows,
        "total": rows.len(),
        "note": "Pass a name as name to search_constants. Words are searched in both byte orders \
                 unless endian is given; values also as instruction immediates and as values \
                 code builds. A hit's label is inferred from equality with the well-known value.",
    })
}

/// Find a constant in code and data.
pub fn search_constants(session: &Session<'_>, search: &ConstSearch) -> Result<Value> {
    if search.list {
        return Ok(known_constants());
    }
    let started = Instant::now();
    validate_limit(search.paging.limit)?;
    let (want_code, want_data) = match search.place.as_deref() {
        None | Some("both") => (true, true),
        Some("code") => (true, false),
        Some("data") => (false, true),
        Some(other) => bail!("where must be code, data or both, not `{other}`"),
    };
    if let Some(width) = search.width {
        ensure!(
            matches!(width, 8 | 16 | 32 | 64),
            "width must be 8, 16, 32 or 64"
        );
    }
    let input = match open_input(session, "search_constants")? {
        Ok(input) => input,
        Err(reply) => return Ok(reply),
    };
    let layout = match input.layout_or_reply(session, "search_constants") {
        Ok(layout) => layout,
        Err(reply) => return Ok(reply),
    };
    let little = input.endian_little();
    // Code values and data forms.
    let mut code_values: Vec<i128> = Vec::new();
    let mut code_labels: Vec<Option<(&'static str, &'static str)>> = Vec::new();
    let mut forms: Vec<DataForm> = Vec::new();
    let query = match (&search.value, &search.name) {
        (Some(_), Some(_)) => bail!("pass value or name, not both"),
        (None, None) => {
            bail!("pass value (a number) or name (a well-known constant; list true lists them)")
        }
        (Some(text), None) => {
            let value = insn::parse_number(text)?;
            let width = match search.width {
                Some(width) => {
                    ensure!(fits(value, width), "{text} does not fit in {width} bits");
                    width
                }
                None if fits(value, 32) => 32,
                None => 64,
            };
            code_values.push(value);
            code_labels.push(None);
            let mask = if width == 64 {
                u64::MAX
            } else {
                (1_u64 << width) - 1
            };
            for little in endians(search.endian.as_deref(), little, false)? {
                forms.push(DataForm {
                    label: None,
                    bytes: value_bytes(value as u64 & mask, width, little),
                    width: Some(width),
                    endian: Some(if little { "little" } else { "big" }),
                });
            }
            json!({"value": text, "parsed": value.to_string(), "width": width})
        }
        (None, Some(name)) => {
            let known = known::find(name).ok_or_else(|| {
                anyhow::anyhow!(
                    "`{name}` is not a well-known constant; pass list true to list them"
                )
            })?;
            for (label, form) in known.forms {
                let label = Some((known.name, *label));
                let words = |values: Vec<(u64, u32)>, little: bool| -> Vec<u8> {
                    values
                        .into_iter()
                        .flat_map(|(value, width)| value_bytes(value, width, little))
                        .collect()
                };
                match form {
                    Form::Bytes(bytes) => forms.push(DataForm {
                        label,
                        bytes: bytes.to_vec(),
                        width: None,
                        endian: None,
                    }),
                    Form::Words16(_) | Form::Words32(_) | Form::Words64(_) => {
                        let (values, width): (Vec<u64>, u32) = match form {
                            Form::Words16(w) => (w.iter().map(|v| u64::from(*v)).collect(), 16),
                            Form::Words32(w) => (w.iter().map(|v| u64::from(*v)).collect(), 32),
                            Form::Words64(w) => (w.to_vec(), 64),
                            _ => unreachable!(),
                        };
                        for little in endians(search.endian.as_deref(), little, true)? {
                            forms.push(DataForm {
                                label,
                                bytes: words(values.iter().map(|v| (*v, width)).collect(), little),
                                width: Some(width),
                                endian: Some(if little { "little" } else { "big" }),
                            });
                        }
                    }
                    Form::Value32(_) | Form::Value64(_) => {
                        let (value, width) = match form {
                            Form::Value32(value) => (u64::from(*value), 32),
                            Form::Value64(value) => (*value, 64),
                            _ => unreachable!(),
                        };
                        code_values.push(i128::from(value));
                        code_labels.push(label);
                        for little in endians(search.endian.as_deref(), little, false)? {
                            forms.push(DataForm {
                                label,
                                bytes: value_bytes(value, width, little),
                                width: Some(width),
                                endian: Some(if little { "little" } else { "big" }),
                            });
                        }
                    }
                }
            }
            json!({"name": known.name, "description": known.description})
        }
    };
    let arch = Arch::from_layout(&layout.architecture);
    let mut partial = Vec::new();
    let search_code = want_code && !code_values.is_empty() && arch.is_some();
    if want_code && !code_values.is_empty() && arch.is_none() {
        partial.push("code_unsupported");
    }
    let functions = match Functions::get(session, search.paging.build_functions)? {
        Ok(functions) => functions,
        Err(reply) => return Ok(reply),
    };
    let chosen = if search_code {
        match choose_source(session, search.source)? {
            Ok(chosen) => Some(chosen),
            Err(message) => {
                let mut reply = unsupported(session, "search_constants", message);
                reply["reason"] = json!("sweep_not_prepared");
                return Ok(reply);
            }
        }
    } else {
        None
    };
    let code = if search_code {
        code_ranges(layout, None, input.size)?
    } else {
        Vec::new()
    };
    if matches!(chosen, Some(Chosen::Linear)) && code.is_empty() && unplaced_code(layout) {
        partial.push("code_unsupported");
    }
    let starts = functions.starts(&code);
    let data = if want_data {
        data_ranges(layout, search.data_in_code, input.size)
    } else {
        Vec::new()
    };
    let patterns: Vec<BytePattern> = forms
        .iter()
        .map(|form| BytePattern::literal(&form.bytes))
        .collect::<Result<_>>()?;
    let sweep_key = match &chosen {
        Some(Chosen::Graphs { sweep_id, .. }) => json!(sweep_id),
        _ => Value::Null,
    };
    let fingerprint = fingerprint(&json!([
        "const",
        query,
        search.endian,
        search.place,
        search.displacements,
        search.data_in_code,
        sweep_key,
        functions.id()
    ]));
    let cursor = search
        .paging
        .cursor
        .as_deref()
        .map(|text| Cursor::decode(text, &fingerprint))
        .transpose()?;
    let stats = Rc::new(RefCell::new(GraphStats::default()));
    let values = CodeValues {
        values: code_values.clone(),
        displacements: search.displacements,
    };
    let indexed = match (&chosen, arch) {
        (Some(Chosen::Linear), Some(arch)) if search.displacements => {
            let _ = arch;
            Indexed::NotUsed("displacements: memory displacements are not indexed".to_owned())
        }
        (Some(Chosen::Linear), Some(arch)) => prepare_index(
            session,
            &input,
            &code,
            &starts,
            arch,
            &functions,
            search.paging.index,
        )?,
        (Some(Chosen::Graphs { .. }), _) => Indexed::NotUsed(
            "source: stored sweep graphs are read, not the linear decode".to_owned(),
        ),
        _ => Indexed::NotUsed("no code phase".to_owned()),
    };
    if let Indexed::Preparing(fraction) = indexed {
        return Ok(index_preparing(session, "search_constants", fraction));
    }
    let mut index_note = indexed.note();
    let plan = match (&indexed, arch) {
        (Indexed::Ready { index, .. }, Some(arch)) => {
            let plan = index::plan_values(index, &code_values, arch)?;
            if plan.is_none() {
                index_note["used"] = json!(false);
                index_note["reason"] = json!("unselective: the value has too many candidates");
            }
            plan
        }
        _ => None,
    };
    let mut parts: Vec<Box<dyn HitSource + '_>> = Vec::new();
    let mut code_phase = false;
    if let (Some(chosen), Some(arch)) = (&chosen, arch) {
        code_phase = true;
        match (chosen, &indexed, plan) {
            (Chosen::Linear, Indexed::Ready { index, .. }, Some(plan)) => {
                index_note["candidates"] = json!(plan.candidates);
                parts.push(Box::new(ConstSource::new(
                    index::IndexedStream::new(index, &input.reader, &code, arch, 0, plan.spans),
                    values.clone(),
                )))
            }
            (Chosen::Linear, _, _) => parts.push(Box::new(ConstSource::new(
                LinearStream::new(&input.reader, &code, &starts, arch, 0),
                values.clone(),
            ))),
            (
                Chosen::Graphs {
                    sweep_id,
                    candidates,
                    pending,
                },
                _,
                _,
            ) => parts.push(Box::new(ConstSource::new(
                GraphStream::new(
                    session,
                    sweep_id,
                    *candidates,
                    *pending == 0,
                    arch,
                    search.paging.index,
                    stats.clone(),
                ),
                values.clone(),
            ))),
        }
    }
    let first_data_phase = parts.len();
    for (index, pattern) in patterns.iter().enumerate() {
        parts.push(Box::new(ByteSource::new(
            &input.reader,
            &data,
            pattern.clone(),
            (first_data_phase + index) as u32,
            Some(index),
        )));
    }
    let mut work = Work::new(code_deadline(session, chosen.as_ref()));
    let page = {
        let mut source = Phases::new(parts);
        scan::page(&mut source, cursor, search.paging.limit, &mut work)?
    };
    let places = Places::new(Some(layout));
    let label_json =
        |label: Option<(&str, &str)>| label.map(|(name, form)| json!({"name": name, "form": form}));
    let rows = page
        .hits
        .iter()
        .map(|hit| match &hit.kind {
            HitKind::Code {
                insns,
                graph,
                kind,
                width,
                value,
            } => {
                let mut row = code_row(
                    &places,
                    &functions,
                    arch.unwrap_or(Arch::X86_64),
                    insns,
                    graph.as_deref(),
                );
                row["kind"] = json!(kind);
                row["width"] = json!(width);
                let wanted = code_values.get(*value).copied().unwrap_or(0);
                row["value"] = json!(if wanted < 0 {
                    wanted.to_string()
                } else {
                    hex(wanted as u64)
                });
                if let Some(label) = label_json(code_labels.get(*value).copied().flatten()) {
                    row["label"] = label;
                }
                row
            }
            HitKind::Bytes { label, .. } => {
                let form = label.and_then(|index| forms.get(index));
                let length = form.map_or(1, |form| form.bytes.len());
                let mut row = byte_row(
                    &input,
                    &data,
                    &places,
                    &functions,
                    hit,
                    length,
                    form.and_then(|form| label_json(form.label)),
                );
                row["kind"] = json!("data");
                if let Some(form) = form {
                    row["width"] = json!(form.width);
                    row["endian"] = json!(form.endian);
                    let word = form.width.map_or(1, |width| u64::from(width / 8));
                    let address = row["address"].as_str().and_then(|text| {
                        u64::from_str_radix(text.trim_start_matches("0x"), 16).ok()
                    });
                    row["aligned"] = json!(address.map(|address| address % word == 0));
                    row["aligned_to"] = json!(word);
                }
                // A data word is not attributed to a function.
                if let Some(fields) = row.as_object_mut() {
                    fields.remove("function");
                }
                row
            }
        })
        .collect();
    let stats = stats.borrow().clone();
    if let Some(chosen) = &chosen {
        partial.extend(code_partial(chosen, &stats));
    }
    let forms_json: Vec<Value> = forms
        .iter()
        .map(|form| {
            json!({
                "label": label_json(form.label),
                "bytes": hex_text(&form.bytes),
                "width": form.width,
                "endian": form.endian,
            })
        })
        .collect();
    Ok(Reply {
        session,
        file_offset_base: input.file_offset_base(),
        tool: "search_constants",
        detail: search.paging.detail,
        fingerprint,
        page,
        rows,
        work,
        started,
        partial,
        query: json!({
            "query": query,
            "code_values": code_values.iter().map(|value| value.to_string()).collect::<Vec<_>>(),
            "data_forms": forms_json,
            "where": search.place.as_deref().unwrap_or("both"),
            "displacements": search.displacements,
            "data_in_code": search.data_in_code,
            "architecture": arch.map(Arch::name),
        }),
        scope: json!({
            "code": ranges_json(&code),
            "data": ranges_json(&data),
            "origin": input.origin_json(),
            "phases": {"code": code_phase, "data_forms": forms.len()},
        }),
        source: match &chosen {
            Some(chosen) => {
                let mut source = source_json(chosen, &stats, &code, starts.len());
                source["index"] = index_note;
                source
            }
            None => json!({"kind": "data_only"}),
        },
        functions: functions.summary(),
        note: "Code hits come first, then data hits by form and file offset. kind immediate: an \
               instruction immediate equals the value at the operand's width or its encoded \
               width. address: a pc-relative or absolute operand address, or AArch64 adrp \
               followed directly by add, ldr or str on its register. materialized: AArch64 movz \
               or movn followed directly by movk on the same register (adjacent instructions \
               only). displacement: a memory displacement (only with displacements). data: the \
               value's bytes in a loaded non-executable section; aligned says whether the \
               address is a multiple of the word size. Bytes and instructions are observed; a \
               label is inferred from equality with the well-known value and can be a \
               coincidence.",
        observed: &[
            "address",
            "file_offset",
            "section",
            "bytes",
            "text",
            "target",
            "instructions",
            "kind",
            "width",
            "endian",
            "aligned",
            "reached",
            "reached_in",
        ],
        inferred: &["function", "label"],
    }
    .build())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_parse_and_reject_conflicts() {
        assert_eq!(Scope::parse(None, None, None).unwrap(), Scope::Mapped);
        assert_eq!(Scope::parse(Some("file"), None, None).unwrap(), Scope::File);
        assert_eq!(
            Scope::parse(None, Some(".text"), None).unwrap(),
            Scope::Section(".text".into())
        );
        assert_eq!(
            Scope::parse(None, None, Some("0x1000..0x2000")).unwrap(),
            Scope::Range(0x1000, 0x2000)
        );
        for (scope, section, range) in [
            (Some("all"), None, None),
            (Some("file"), Some(".text"), None),
            (None, Some(".text"), Some("0x1..0x2")),
            (None, None, Some("0x2..0x1")),
            (None, None, Some("0x2")),
            (None, Some(""), None),
        ] {
            assert!(Scope::parse(scope, section, range).is_err());
        }
    }

    #[test]
    fn overlapping_ranges_are_scanned_once() {
        let range = |offset: u64, size: u64, address: u64| ScanRange {
            name: String::new(),
            segment: None,
            file_offset: offset,
            size,
            address: Some(address),
        };
        let out = disjoint(
            vec![
                range(0x100, 0x100, 0x1100),
                range(0, 0x180, 0x1000),
                range(0x120, 0x10, 0x1120),
                range(0x1000, 0x100, 0x5000),
            ],
            0x1080,
        );
        let spans: Vec<(u64, u64, u64)> = out
            .iter()
            .map(|range| (range.file_offset, range.size, range.address.unwrap()))
            .collect();
        assert_eq!(
            spans,
            [
                (0, 0x180, 0x1000),
                (0x180, 0x80, 0x1180),
                (0x1000, 0x80, 0x5000)
            ]
        );
    }

    #[test]
    fn values_have_widths_and_byte_orders() {
        assert_eq!(value_bytes(0x1234_5678, 32, true), [0x78, 0x56, 0x34, 0x12]);
        assert_eq!(
            value_bytes(0x1234_5678, 32, false),
            [0x12, 0x34, 0x56, 0x78]
        );
        assert_eq!(value_bytes(0xbeef, 16, true), [0xef, 0xbe]);
        assert!(fits(-1, 8));
        assert!(fits(255, 8));
        assert!(!fits(256, 8));
        assert!(fits(i128::from(u64::MAX), 64));
        assert_eq!(endians(None, false, true).unwrap(), [true, false]);
        assert_eq!(endians(None, false, false).unwrap(), [false]);
        assert!(endians(Some("middle"), true, false).is_err());
    }

    #[test]
    fn the_known_table_lists_every_constant() {
        let listed = known_constants();
        assert_eq!(listed["total"], known::KNOWN.len());
        assert!(listed.to_string().contains("0xedb88320"));
    }
}
