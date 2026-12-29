//! Resumable scans: byte ranges of the file, instructions decoded linearly
//! from executable sections or read from stored function graphs, and the
//! driver that pages their hits and counts the rest within a work budget.
//!
//! Every source reports hits in ascending [`Pos`] order and can be
//! repositioned at any position it reported, so a cursor (a position and the
//! number of hits before it) resumes a scan exactly.

use std::{cell::RefCell, collections::VecDeque, path::Path, rc::Rc, time::Instant};

use anyhow::Result;

use super::{
    insn::{self, Arch, Insn, Op, Pattern},
    pattern::BytePattern,
    stream_cache,
};
use crate::{batch_pack::HeldContainers, nav_format::Source, onecall::Session, store, sweep};

/// Bytes read from the file at a time.
pub const CHUNK: usize = 1024 * 1024;
/// Work bounds of one call, besides its time budget.
pub const MAX_SCAN_BYTES: u64 = 4 * 1024 * 1024 * 1024;
pub const MAX_DECODED: u64 = 64_000_000;
pub const MAX_GRAPHS: u64 = 262_144;
/// Bounds of one stored graph read for search.
pub(super) const GRAPH_MAX_INSTRUCTIONS: usize = 100_000;
const GRAPH_MAX_BLOCKS: usize = 10_000;
/// Instructions a constant search looks back to assemble a value.
const LOOKBACK: usize = 3;

/// A scan position: the phase (one search may run several scans), the
/// range or stored function, and the offset, address or instruction in it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Pos {
    pub phase: u32,
    pub major: u64,
    pub minor: u64,
}

impl Pos {
    pub const START: Self = Self {
        phase: 0,
        major: 0,
        minor: 0,
    };
    pub const END: Self = Self {
        phase: u32::MAX,
        major: u64::MAX,
        minor: u64::MAX,
    };
}

/// Work done by one call, its bounds, and why it stopped early.
#[derive(Debug, Default)]
pub struct Work {
    pub deadline: Option<Instant>,
    pub bytes_scanned: u64,
    pub instructions_decoded: u64,
    pub graphs_read: u64,
    /// `time_budget` or `work_budget` when a bound stopped the scan.
    pub stopped: Option<&'static str>,
    /// Hits past the page are only counted: sources skip row details.
    pub counting: bool,
    ticks: u32,
}

impl Work {
    pub fn new(deadline: Option<Instant>) -> Self {
        Self {
            deadline,
            ..Self::default()
        }
    }

    fn timed_out(&mut self) -> bool {
        if self
            .deadline
            .is_some_and(|deadline| Instant::now() >= deadline)
        {
            self.stopped = Some("time_budget");
            return true;
        }
        false
    }

    /// True when a bound is reached. Checks the clock every 256 calls.
    pub fn spent(&mut self) -> bool {
        if self.stopped.is_some() {
            return true;
        }
        if self.bytes_scanned >= MAX_SCAN_BYTES
            || self.instructions_decoded >= MAX_DECODED
            || self.graphs_read >= MAX_GRAPHS
        {
            self.stopped = Some("work_budget");
            return true;
        }
        self.ticks = self.ticks.wrapping_add(1);
        self.ticks % 256 == 0 && self.timed_out()
    }
}

/// A file-backed range a scan reads. Offsets are image-relative.
#[derive(Debug, Clone)]
pub struct ScanRange {
    pub name: String,
    pub segment: Option<String>,
    pub file_offset: u64,
    pub size: u64,
    /// Virtual address of the first byte, when a loader maps it.
    pub address: Option<u64>,
}

impl ScanRange {
    /// The address of an offset in this range.
    pub fn address_of(&self, offset: u64) -> Option<u64> {
        self.address.map(|address| address.wrapping_add(offset))
    }
}

/// Stored function a graph hit was reached in.
#[derive(Debug)]
pub struct GraphEntry {
    pub address: u64,
    pub name: Option<String>,
    pub graph_artifact_id: String,
}

/// What a hit is.
#[derive(Debug)]
pub enum HitKind {
    /// A byte match: range and offset in it. `label` is the form index of a
    /// named constant.
    Bytes {
        range: usize,
        offset: u64,
        label: Option<usize>,
    },
    /// Matching instructions, oldest first.
    Code {
        insns: Vec<Insn>,
        graph: Option<Rc<GraphEntry>>,
        /// For constants: `immediate`, `displacement`, `address`, `materialized`.
        kind: &'static str,
        /// For constants: the width the value matched at, and the value's
        /// index in the searched set.
        width: u8,
        value: usize,
    },
}

#[derive(Debug)]
pub struct Hit {
    pub pos: Pos,
    /// Where the scan continues after this hit.
    pub next: Pos,
    pub kind: HitKind,
}

pub trait HitSource {
    /// Move to `pos`, a position this source reported or `Pos::START` of
    /// its phase.
    fn seek(&mut self, pos: Pos);
    /// The next hit, or `None` at the end or when `work` stopped the scan.
    fn next_hit(&mut self, work: &mut Work) -> Result<Option<Hit>>;
    /// The first position not yet scanned.
    fn position(&self) -> Pos;
}

/// Read up to `buffer.len()` bytes at an image offset.
fn read(reader: &RefCell<Source>, offset: u64, buffer: &mut [u8]) -> Result<usize> {
    reader.borrow_mut().read_into(offset, buffer)
}

/// Byte pattern matches over ranges, in range then offset order.
pub struct ByteSource<'a> {
    reader: &'a RefCell<Source>,
    ranges: &'a [ScanRange],
    pattern: BytePattern,
    phase: u32,
    label: Option<usize>,
    range: usize,
    /// Next chunk start, as an offset in the range.
    offset: u64,
    buffer: Vec<u8>,
    /// Offset of `buffer` in the range, when loaded.
    loaded: Option<u64>,
    /// Match starts below this index of `buffer` belong to the chunk.
    starts: usize,
    /// Next start to test in `buffer`.
    from: usize,
}

impl<'a> ByteSource<'a> {
    pub fn new(
        reader: &'a RefCell<Source>,
        ranges: &'a [ScanRange],
        pattern: BytePattern,
        phase: u32,
        label: Option<usize>,
    ) -> Self {
        Self {
            reader,
            ranges,
            pattern,
            phase,
            label,
            range: 0,
            offset: 0,
            buffer: Vec::new(),
            loaded: None,
            starts: 0,
            from: 0,
        }
    }
}

impl HitSource for ByteSource<'_> {
    fn seek(&mut self, pos: Pos) {
        self.range = usize::try_from(pos.major).unwrap_or(usize::MAX);
        self.offset = pos.minor;
        self.loaded = None;
    }

    fn position(&self) -> Pos {
        let offset = match self.loaded {
            Some(start) => start + self.from as u64,
            None => self.offset,
        };
        Pos {
            phase: self.phase,
            major: self.range as u64,
            minor: offset,
        }
    }

    fn next_hit(&mut self, work: &mut Work) -> Result<Option<Hit>> {
        let length = self.pattern.len() as u64;
        loop {
            let Some(range) = self.ranges.get(self.range) else {
                return Ok(None);
            };
            let Some(start) = self.loaded else {
                if self.offset >= range.size || range.size - self.offset < length {
                    self.range += 1;
                    self.offset = 0;
                    continue;
                }
                if work.spent() {
                    return Ok(None);
                }
                let chunk = (range.size - self.offset).min(CHUNK as u64);
                let want = (chunk + length - 1).min(range.size - self.offset) as usize;
                self.buffer.resize(want, 0);
                let got = read(
                    self.reader,
                    range.file_offset + self.offset,
                    &mut self.buffer,
                )?;
                self.buffer.truncate(got);
                work.bytes_scanned += chunk;
                self.starts = chunk as usize;
                self.from = 0;
                self.loaded = Some(self.offset);
                continue;
            };
            let mut found = None;
            if self.from < self.starts && self.from < self.buffer.len() {
                self.pattern.find_all(&self.buffer[self.from..], |at| {
                    found = Some(at);
                    false
                });
            }
            match found.map(|at| self.from + at) {
                Some(at) if at < self.starts => {
                    self.from = at + 1;
                    let offset = start + at as u64;
                    return Ok(Some(Hit {
                        pos: Pos {
                            phase: self.phase,
                            major: self.range as u64,
                            minor: offset,
                        },
                        next: Pos {
                            phase: self.phase,
                            major: self.range as u64,
                            minor: offset + 1,
                        },
                        kind: HitKind::Bytes {
                            range: self.range,
                            offset,
                            label: self.label,
                        },
                    }));
                }
                _ => {
                    self.offset = start + self.starts as u64;
                    self.loaded = None;
                }
            }
        }
    }
}

/// One instruction of a stream.
#[derive(Debug, Clone)]
pub struct Item {
    pub pos: Pos,
    pub next: Pos,
    pub insn: Insn,
    /// The previous item of the stream is the instruction just before
    /// this one in the same range or graph.
    pub contiguous: bool,
    pub graph: Option<Rc<GraphEntry>>,
}

pub trait InsnStream {
    /// Move to `pos`, then `back` instructions earlier where the stream can
    /// (fixed-width code), so a lookback sees the instructions before it.
    fn seek(&mut self, pos: Pos, back: usize);
    fn next_insn(&mut self, work: &mut Work) -> Result<Option<Item>>;
    fn position(&self) -> Pos;
}

/// Where a [`LinearStream`] stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LinearState {
    pub range: usize,
    pub address: u64,
    pub next_start: usize,
    pub contiguous: bool,
}

/// Instructions decoded linearly from executable ranges, restarting at each
/// function start of the function index.
pub struct LinearStream<'a> {
    reader: &'a RefCell<Source>,
    ranges: &'a [ScanRange],
    starts: &'a [u64],
    arch: Arch,
    phase: u32,
    range: usize,
    address: u64,
    buffer: Vec<u8>,
    buffer_address: u64,
    /// Index in `starts` of the first start above `address`.
    next_start: usize,
    contiguous: bool,
    scratch: String,
}

impl<'a> LinearStream<'a> {
    /// `ranges` must have addresses; `starts` must be sorted.
    pub fn new(
        reader: &'a RefCell<Source>,
        ranges: &'a [ScanRange],
        starts: &'a [u64],
        arch: Arch,
        phase: u32,
    ) -> Self {
        let mut stream = Self {
            reader,
            ranges,
            starts,
            arch,
            phase,
            range: 0,
            address: 0,
            buffer: Vec::new(),
            buffer_address: 0,
            next_start: 0,
            contiguous: false,
            scratch: String::new(),
        };
        stream.seek(
            Pos {
                phase,
                major: 0,
                minor: 0,
            },
            0,
        );
        stream
    }

    fn bounds(&self) -> Option<(u64, u64)> {
        let range = self.ranges.get(self.range)?;
        let start = range.address?;
        Some((start, start.saturating_add(range.size)))
    }

    /// The complete decode state: a stream restored to it yields exactly
    /// what this one yields next.
    pub fn state(&self) -> LinearState {
        LinearState {
            range: self.range,
            address: self.address,
            next_start: self.next_start,
            contiguous: self.contiguous,
        }
    }

    pub fn restore(&mut self, state: LinearState) {
        self.range = state.range;
        self.address = state.address;
        self.next_start = state.next_start.min(self.starts.len());
        self.contiguous = state.contiguous;
        self.buffer.clear();
    }

    /// Place the decode at `address` of the current range.
    fn place(&mut self, address: u64) {
        self.address = address;
        self.contiguous = false;
        self.next_start = self.starts.partition_point(|start| *start <= address);
    }
}

impl InsnStream for LinearStream<'_> {
    fn seek(&mut self, pos: Pos, back: usize) {
        self.range = usize::try_from(pos.major).unwrap_or(usize::MAX);
        self.buffer.clear();
        if let Some((start, end)) = self.bounds() {
            let mut address = pos.minor.clamp(start, end);
            if self.arch == Arch::A64 {
                address = start + (address - start).saturating_sub(4 * back as u64);
            }
            self.place(address);
        }
    }

    fn position(&self) -> Pos {
        Pos {
            phase: self.phase,
            major: self.range as u64,
            minor: self.address,
        }
    }

    fn next_insn(&mut self, work: &mut Work) -> Result<Option<Item>> {
        loop {
            let Some((start, end)) = self.bounds() else {
                if self.range >= self.ranges.len() {
                    return Ok(None);
                }
                // A range without an address has no instructions to place.
                self.range += 1;
                if let Some((next, _)) = self.bounds() {
                    self.place(next);
                }
                continue;
            };
            if self.address >= end {
                self.range += 1;
                self.buffer.clear();
                if let Some((next, _)) = self.bounds() {
                    self.place(next);
                }
                continue;
            }
            if work.spent() {
                return Ok(None);
            }
            let max = self.arch.max_len() as u64;
            let have = self.buffer_address <= self.address
                && self.address - self.buffer_address < self.buffer.len() as u64
                && (self.buffer_address + self.buffer.len() as u64 - self.address >= max
                    || self.buffer_address + self.buffer.len() as u64 >= end);
            if !have {
                let range = &self.ranges[self.range];
                let want = (end - self.address).min(CHUNK as u64) as usize;
                self.buffer.resize(want, 0);
                let offset = range.file_offset + (self.address - start);
                let got = read(self.reader, offset, &mut self.buffer)?;
                self.buffer.truncate(got);
                self.buffer_address = self.address;
                work.bytes_scanned += got as u64;
                if got == 0 {
                    // The range ends before its declared size.
                    self.address = end;
                    continue;
                }
            }
            let at = (self.address - self.buffer_address) as usize;
            let window = &self.buffer[at..(at + max as usize).min(self.buffer.len())];
            work.instructions_decoded += 1;
            let decoded = match self.arch {
                Arch::X86_64 => insn::decode_x86(64, window, self.address),
                Arch::X86_32 => insn::decode_x86(32, window, self.address),
                Arch::A64 => insn::decode_a64(window, self.address, &mut self.scratch),
            };
            let next_start = self.starts.get(self.next_start).copied();
            let Some(insn) = decoded else {
                self.place(self.address + self.arch.step());
                continue;
            };
            if let Some(next) = next_start
                && next < insn.end()
                && next > self.address
            {
                // The decode runs into a function start: restart there.
                self.address = next;
                self.next_start += 1;
                self.contiguous = false;
                continue;
            }
            if next_start.is_some_and(|next| next <= self.address) {
                self.next_start = self.starts.partition_point(|s| *s <= self.address);
            }
            let item = Item {
                pos: Pos {
                    phase: self.phase,
                    major: self.range as u64,
                    minor: self.address,
                },
                next: Pos {
                    phase: self.phase,
                    major: self.range as u64,
                    minor: insn.end(),
                },
                insn,
                contiguous: self.contiguous,
                graph: None,
            };
            self.address = insn.end();
            self.contiguous = true;
            return Ok(Some(item));
        }
    }
}

/// How the stored graphs of a sweep were read in one call.
#[derive(Debug, Default, Clone)]
pub struct GraphStats {
    pub graphs: u64,
    /// Candidates with no published result yet.
    pub pending: u64,
    /// Candidates whose result has no graph (unsupported or failed).
    pub without_graph: u64,
    pub unreadable: u64,
}

/// Instructions of the stored function graphs of one sweep, in candidate
/// order and, in each graph, address order.
pub struct GraphStream<'a> {
    root: &'a Path,
    binary_id: &'a str,
    sweep_id: &'a str,
    candidates: usize,
    arch: Arch,
    phase: u32,
    complete: bool,
    pages: Option<sweep::SweepPages>,
    cache: bool,
    cached: Option<stream_cache::Page>,
    candidate: usize,
    page: Vec<sweep::SweepEntry>,
    page_offset: usize,
    loaded: Option<usize>,
    insns: Vec<(u64, Vec<u8>)>,
    entry: Option<Rc<GraphEntry>>,
    ordinal: usize,
    previous_end: Option<u64>,
    scratch: String,
    /// The stream reads the graph of every candidate, most of them from a few
    /// containers. None where the folder has no valid name: then no graph can
    /// be read either, and each says so. None also for a store whose files are
    /// not kept open anyway ([`store::trust::checks_are_settled`]): each read
    /// would ask again whether they may be.
    _containers: Option<HeldContainers>,
    pub stats: Rc<RefCell<GraphStats>>,
}

impl<'a> GraphStream<'a> {
    pub fn new(
        session: &Session<'a>,
        sweep_id: &'a str,
        candidates: usize,
        complete: bool,
        arch: Arch,
        index: super::index::IndexUse,
        stats: Rc<RefCell<GraphStats>>,
    ) -> Self {
        Self {
            root: session.root,
            binary_id: session.binary_id,
            sweep_id,
            candidates,
            arch,
            phase: 0, // Code is the first phase of both searches.
            complete,
            pages: None,
            cache: complete && index != super::index::IndexUse::Off,
            cached: None,
            candidate: 0,
            page: Vec::new(),
            page_offset: usize::MAX,
            loaded: None,
            insns: Vec::new(),
            entry: None,
            ordinal: 0,
            previous_end: None,
            scratch: String::new(),
            _containers: store::trust::checks_are_settled(session.root)
                .then(|| HeldContainers::new(session.root, session.binary_id).ok())
                .flatten(),
            stats,
        }
    }

    fn entry_at(&mut self, candidate: usize, work: &mut Work) -> Result<&sweep::SweepEntry> {
        let page_size = sweep::MAX_SWEEP_PAGE_ENTRIES;
        let offset = candidate / page_size * page_size;
        if offset != self.page_offset {
            // Once all results are published the listing can serve every
            // page of this call. Keep the live per-page view while a sweep
            // can still publish new results.
            if self.complete && self.pages.is_none() {
                self.pages = Some(sweep::SweepPages::open(
                    self.root,
                    self.binary_id,
                    self.sweep_id,
                )?);
            }
            self.page = match &self.pages {
                Some(pages) => pages.page(offset, page_size)?,
                None => sweep::read_sweep_page(
                    self.root,
                    self.binary_id,
                    self.sweep_id,
                    offset,
                    page_size,
                )?,
            }
            .entries;
            if self.cache {
                // Flush the previous page before checking the time left
                // for another. Never retain two pages while publishing.
                self.cached = None;
                if !work.timed_out() {
                    self.cached = stream_cache::Page::open(
                        self.root,
                        self.binary_id,
                        self.sweep_id,
                        offset,
                        work.deadline,
                    );
                }
            }
            self.page_offset = offset;
        }
        self.page
            .get(candidate - offset)
            .ok_or_else(|| anyhow::anyhow!("sweep page holds fewer candidates than declared"))
    }

    /// Load the graph of `candidate`. False when it has none.
    fn load(&mut self, candidate: usize, work: &mut Work) -> Result<bool> {
        self.loaded = Some(candidate);
        self.insns.clear();
        self.entry = None;
        let entry = self.entry_at(candidate, work)?;
        if work.timed_out() {
            return Ok(false);
        }
        let address = entry.candidate.address;
        let name = entry.candidate.name.clone();
        let result = entry
            .result
            .as_ref()
            .map(|result| result.graph_artifact_id.clone());
        let graph_id = match result {
            None => {
                self.stats.borrow_mut().pending += 1;
                return Ok(false);
            }
            Some(None) => {
                self.stats.borrow_mut().without_graph += 1;
                return Ok(false);
            }
            Some(Some(id)) => id,
        };
        work.graphs_read += 1;
        self.stats.borrow_mut().graphs += 1;
        if self
            .read_instructions(candidate, address, &graph_id)
            .is_err()
        {
            self.stats.borrow_mut().unreadable += 1;
            return Ok(false);
        }
        self.entry = Some(Rc::new(GraphEntry {
            address,
            name,
            graph_artifact_id: graph_id,
        }));
        Ok(true)
    }

    fn read_instructions(&mut self, candidate: usize, address: u64, graph_id: &str) -> Result<()> {
        let mut source = None;
        let graph = if let Some(page) = &self.cached
            && let Some(compact) =
                store::CompactSearchGraph::open(self.root, self.binary_id, address, graph_id)?
        {
            let digest = compact.digest();
            if let Some(insns) = page.get(candidate, &digest) {
                self.insns = insns;
                return Ok(());
            }
            source = Some(digest);
            compact.load(GRAPH_MAX_INSTRUCTIONS, GRAPH_MAX_BLOCKS)?
        } else {
            store::load_function_graph(
                self.root,
                self.binary_id,
                address,
                Some(graph_id),
                GRAPH_MAX_INSTRUCTIONS,
                GRAPH_MAX_BLOCKS,
            )?
            .0
        };
        let mut insns: Vec<(u64, Vec<u8>)> = graph
            .blocks
            .iter()
            .flat_map(|block| &block.instructions)
            .filter_map(|record| Some((record.address, hex_bytes(&record.bytes.as_str())?)))
            .collect();
        insns.sort_unstable_by_key(|(address, _)| *address);
        insns.dedup_by_key(|(address, _)| *address);
        if let (Some(page), Some(digest)) = (&mut self.cached, source) {
            page.put(candidate, &digest, &insns);
        }
        self.insns = insns;
        Ok(())
    }
}

fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 || text.len() > 64 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(text.get(at..at + 2)?, 16).ok())
        .collect()
}

impl InsnStream for GraphStream<'_> {
    fn seek(&mut self, pos: Pos, back: usize) {
        self.candidate = usize::try_from(pos.major).unwrap_or(usize::MAX);
        self.ordinal = usize::try_from(pos.minor)
            .unwrap_or(usize::MAX)
            .saturating_sub(back);
        self.previous_end = None;
    }

    fn position(&self) -> Pos {
        Pos {
            phase: self.phase,
            major: self.candidate as u64,
            minor: self.ordinal as u64,
        }
    }

    fn next_insn(&mut self, work: &mut Work) -> Result<Option<Item>> {
        loop {
            if self.candidate >= self.candidates {
                return Ok(None);
            }
            if self.loaded != Some(self.candidate) {
                // A graph read can cost far more than an instruction.
                // Stop at the current cursor, including an expired first
                // call or a seek during the count after a full page.
                if work.spent() || work.timed_out() {
                    return Ok(None);
                }
                self.load(self.candidate, work)?;
                if work.stopped.is_some() {
                    return Ok(None);
                }
                self.previous_end = None;
            }
            let Some((address, bytes)) = self.insns.get(self.ordinal) else {
                self.candidate += 1;
                self.ordinal = 0;
                self.previous_end = None;
                continue;
            };
            let (address, ordinal) = (*address, self.ordinal);
            self.ordinal += 1;
            work.instructions_decoded += 1;
            let decoded = match self.arch {
                Arch::X86_64 => insn::decode_x86(64, bytes, address),
                Arch::X86_32 => insn::decode_x86(32, bytes, address),
                Arch::A64 => insn::decode_a64(bytes, address, &mut self.scratch),
            };
            let Some(insn) = decoded else {
                self.previous_end = None;
                continue;
            };
            let contiguous = self.previous_end == Some(address);
            self.previous_end = Some(insn.end());
            return Ok(Some(Item {
                pos: Pos {
                    phase: self.phase,
                    major: self.candidate as u64,
                    minor: ordinal as u64,
                },
                next: Pos {
                    phase: self.phase,
                    major: self.candidate as u64,
                    minor: ordinal as u64 + 1,
                },
                insn,
                contiguous,
                graph: self.entry.clone(),
            }));
        }
    }
}

/// Matches of an instruction pattern over a stream. A hit is at the first
/// instruction of the matching sequence.
pub struct SequenceSource<S> {
    stream: S,
    pattern: Pattern,
    window: VecDeque<Item>,
    from: Pos,
}

impl<S: InsnStream> SequenceSource<S> {
    pub fn new(stream: S, pattern: Pattern) -> Self {
        Self {
            stream,
            pattern,
            window: VecDeque::new(),
            from: Pos::START,
        }
    }
}

impl<S: InsnStream> HitSource for SequenceSource<S> {
    fn seek(&mut self, pos: Pos) {
        self.stream.seek(pos, 0);
        self.window.clear();
        self.from = pos;
    }

    fn position(&self) -> Pos {
        self.window
            .front()
            .map(|item| item.pos)
            .unwrap_or_else(|| self.stream.position())
    }

    fn next_hit(&mut self, work: &mut Work) -> Result<Option<Hit>> {
        let length = self.pattern.len();
        loop {
            let Some(item) = self.stream.next_insn(work)? else {
                return Ok(None);
            };
            if !item.contiguous {
                self.window.clear();
            }
            self.window.push_back(item);
            if self.window.len() < length {
                continue;
            }
            let window = &self.window;
            let matched =
                window[0].pos >= self.from && self.pattern.matches_by(|index| &window[index].insn);
            let insns: Vec<Insn> = if matched && !work.counting {
                self.window.iter().map(|item| item.insn).collect()
            } else {
                Vec::new()
            };
            let first = self.window.pop_front().expect("window is full");
            if matched {
                return Ok(Some(Hit {
                    pos: first.pos,
                    next: first.next,
                    kind: HitKind::Code {
                        insns,
                        graph: first.graph,
                        kind: "instructions",
                        width: 0,
                        value: 0,
                    },
                }));
            }
        }
    }
}

/// What a constant search looks for in code.
#[derive(Debug, Clone)]
pub struct CodeValues {
    pub values: Vec<i128>,
    pub displacements: bool,
}

/// Instructions that hold, address or build one of a set of values.
pub struct ConstSource<S> {
    stream: S,
    values: CodeValues,
    history: VecDeque<Item>,
    /// AArch64 `movz`/`movn` then `movk` chain: register number, 64-bit,
    /// value, instructions.
    chain: Option<(u8, bool, u64, Vec<Insn>)>,
    from: Pos,
}

impl<S: InsnStream> ConstSource<S> {
    pub fn new(stream: S, values: CodeValues) -> Self {
        Self {
            stream,
            values,
            history: VecDeque::new(),
            chain: None,
            from: Pos::START,
        }
    }

    fn find(&self, wanted: impl Fn(i128) -> Option<u8>) -> Option<(usize, u8)> {
        self.values
            .values
            .iter()
            .enumerate()
            .find_map(|(index, value)| wanted(*value).map(|width| (index, width)))
    }

    fn equal(&self, value: u64, width: u8) -> Option<(usize, u8)> {
        self.find(|wanted| insn::equal_at_width(wanted, value, width).then_some(width))
    }

    /// The value index and width a register value built by `movz`/`movn`/
    /// `movk` matches: a 64-bit value also matches the 32-bit value it
    /// sign-extends (`mov x1, #-0x7ce0; movk x1, #0xedb8, lsl #16` builds
    /// `0xffff_ffff_edb8_8320`, which holds `0xedb8_8320`).
    fn equal_built(&self, value: u64, width: u8) -> Option<(usize, u8)> {
        self.find(|wanted| insn::value_equals(wanted, value, width))
    }

    /// The constant kind an instruction matches, with the instructions
    /// involved, the matched value index and width.
    fn check(&mut self, item: &Item) -> Option<(&'static str, Vec<Insn>, usize, u8)> {
        let insn = item.insn;
        let ops = insn.ops();
        let opcode = match insn.mnemonic {
            insn::MnemonicId::A64(opcode) => Some(opcode),
            insn::MnemonicId::X86(_) => None,
        };
        use yaxpeax_arm::armv8::a64::Opcode;
        // AArch64 movz/movn/movk chains, read from the instruction word:
        // sf opc 100101 hw imm16 Rd.
        if let Some(opcode) = opcode {
            let word =
                u32::from_le_bytes([insn.bytes[0], insn.bytes[1], insn.bytes[2], insn.bytes[3]]);
            let wide = word >> 31 == 1;
            let width: u8 = if wide { 64 } else { 32 };
            let mask = if wide { u64::MAX } else { 0xffff_ffff };
            let rd = (word & 31) as u8;
            let shift = ((word >> 21) & 3) * 16;
            let part = u64::from((word >> 5) & 0xffff) << shift;
            match word & 0x7f80_0000 {
                0x5280_0000 => {
                    self.chain = Some((rd, wide, part & mask, vec![insn]));
                }
                0x1280_0000 => {
                    let value = !part & mask;
                    self.chain = Some((rd, wide, value, vec![insn]));
                    if let Some((index, width)) = self.equal_built(value, width) {
                        return Some(("materialized", vec![insn], index, width));
                    }
                }
                0x7280_0000 => match self.chain.as_mut() {
                    Some((chained, chain_wide, value, insns))
                        if *chained == rd
                            && *chain_wide == wide
                            && item.contiguous
                            && insns.len() < 4 =>
                    {
                        *value = ((*value & !(0xffff_u64 << shift)) | part) & mask;
                        insns.push(insn);
                        let (value, insns) = (*value, insns.clone());
                        return self
                            .equal_built(value, width)
                            .map(|(index, width)| ("materialized", insns, index, width));
                    }
                    _ => self.chain = None,
                },
                _ => self.chain = None,
            }
            // adrp followed directly by add, or a load or store, on its register.
            if let Some(previous) = self.history.back()
                && item.contiguous
                && previous.insn.mnemonic == insn::MnemonicId::A64(Opcode::ADRP)
                && let (Some(Op::Reg(page_register)), Some(Op::Address(page))) =
                    (previous.insn.ops().first(), previous.insn.ops().get(1))
            {
                let target = if opcode == Opcode::ADD {
                    match (ops.get(1), ops.get(2)) {
                        (Some(Op::Reg(source)), Some(Op::Imm { value, .. }))
                            if same_x(*source, *page_register) =>
                        {
                            Some(page.wrapping_add(*value))
                        }
                        _ => None,
                    }
                } else {
                    ops.iter().find_map(|op| match op {
                        Op::Mem {
                            base: Some(base),
                            index: None,
                            displacement,
                            ..
                        } if same_x(*base, *page_register) => {
                            Some(page.wrapping_add_signed(*displacement))
                        }
                        _ => None,
                    })
                };
                if let Some(target) = target
                    && let Some((index, width)) = self.equal(target, 64)
                {
                    return Some(("address", vec![previous.insn, insn], index, width));
                }
            }
        }
        for op in ops {
            if let Some((index, width)) = self.find(|wanted| insn::immediate_equals(op, wanted)) {
                return Some(("immediate", vec![insn], index, width));
            }
        }
        if opcode != Some(Opcode::ADRP)
            && let Some(address) = insn.static_address()
            && let Some((index, width)) = self.equal(address, 64)
        {
            return Some(("address", vec![insn], index, width));
        }
        if self.values.displacements {
            for op in ops {
                if let Op::Mem {
                    displacement,
                    address: None,
                    ..
                } = op
                    && *displacement != 0
                    && let Some((index, width)) = self.equal(*displacement as u64, 64)
                {
                    return Some(("displacement", vec![insn], index, width));
                }
            }
        }
        None
    }
}

/// True when two AArch64 registers are the same 64-bit register.
pub(super) fn same_x(left: insn::Reg, right: insn::Reg) -> bool {
    use insn::A64Reg;
    let number = |register| match register {
        insn::Reg::A64(A64Reg::X(n) | A64Reg::W(n)) => Some(n),
        _ => None,
    };
    number(left).is_some() && number(left) == number(right)
}

impl<S: InsnStream> HitSource for ConstSource<S> {
    fn seek(&mut self, pos: Pos) {
        self.stream.seek(pos, LOOKBACK);
        self.history.clear();
        self.chain = None;
        self.from = pos;
    }

    fn position(&self) -> Pos {
        self.stream.position()
    }

    fn next_hit(&mut self, work: &mut Work) -> Result<Option<Hit>> {
        loop {
            let Some(item) = self.stream.next_insn(work)? else {
                return Ok(None);
            };
            if !item.contiguous {
                self.history.clear();
                self.chain = None;
            }
            let found = self.check(&item);
            self.history.push_back(item.clone());
            if self.history.len() > LOOKBACK {
                self.history.pop_front();
            }
            if let Some((kind, insns, value, width)) = found
                && item.pos >= self.from
            {
                return Ok(Some(Hit {
                    pos: item.pos,
                    next: item.next,
                    kind: HitKind::Code {
                        insns: if work.counting { Vec::new() } else { insns },
                        graph: item.graph,
                        kind,
                        width,
                        value,
                    },
                }));
            }
        }
    }
}

/// Sources run one after another, each with its own phase number.
pub struct Phases<'a> {
    parts: Vec<Box<dyn HitSource + 'a>>,
    current: usize,
}

impl<'a> Phases<'a> {
    pub fn new(parts: Vec<Box<dyn HitSource + 'a>>) -> Self {
        Self { parts, current: 0 }
    }
}

impl HitSource for Phases<'_> {
    fn seek(&mut self, pos: Pos) {
        self.current = pos.phase as usize;
        if let Some(part) = self.parts.get_mut(self.current) {
            part.seek(pos);
        }
    }

    fn position(&self) -> Pos {
        match self.parts.get(self.current) {
            Some(part) => part.position(),
            None => Pos::END,
        }
    }

    fn next_hit(&mut self, work: &mut Work) -> Result<Option<Hit>> {
        loop {
            let Some(part) = self.parts.get_mut(self.current) else {
                return Ok(None);
            };
            if let Some(hit) = part.next_hit(work)? {
                return Ok(Some(hit));
            }
            if work.stopped.is_some() {
                return Ok(None);
            }
            self.current += 1;
            let phase = self.current as u32;
            if let Some(part) = self.parts.get_mut(self.current) {
                part.seek(Pos {
                    phase,
                    major: 0,
                    minor: 0,
                });
            }
        }
    }
}

/// Most hits a decoded cursor may claim before or past its position: one
/// hit per byte of a 2^48-byte address space, far above any real scope.
const MAX_CURSOR_HITS: u64 = 1 << 48;

/// Where a page starts and what is already counted past it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cursor {
    pub pos: Pos,
    /// Hits before `pos`.
    pub before: u64,
    /// Counting continues here...
    pub count_pos: Pos,
    /// ...with this many hits in `[pos, count_pos)` already counted.
    pub counted: u64,
}

impl Cursor {
    /// Opaque text: a query fingerprint and the fields in hexadecimal.
    pub fn encode(&self, fingerprint: &str) -> String {
        format!(
            "c1.{fingerprint}.{:x}.{:x}.{:x}.{:x}.{:x}.{:x}.{:x}.{:x}",
            self.pos.phase,
            self.pos.major,
            self.pos.minor,
            self.before,
            self.count_pos.phase,
            self.count_pos.major,
            self.count_pos.minor,
            self.counted
        )
    }

    pub fn decode(text: &str, fingerprint: &str) -> Result<Self> {
        let fields: Vec<&str> = text.trim().splitn(11, '.').collect();
        anyhow::ensure!(
            text.len() <= 256 && fields.len() == 10 && fields[0] == "c1",
            "cursor is malformed: pass next_cursor of a previous reply unchanged"
        );
        anyhow::ensure!(
            fields[1] == fingerprint,
            "cursor belongs to another query, scope or source, or the function index or sweep \
             changed since: repeat the search without cursor"
        );
        let number = |at: usize| -> Result<u64> {
            u64::from_str_radix(fields[at], 16)
                .map_err(|_| anyhow::anyhow!("cursor is malformed: field {at} is not hexadecimal"))
        };
        let phase = |at: usize| -> Result<u32> {
            u32::try_from(number(at)?).map_err(|_| anyhow::anyhow!("cursor phase is out of range"))
        };
        let cursor = Self {
            pos: Pos {
                phase: phase(2)?,
                major: number(3)?,
                minor: number(4)?,
            },
            before: number(5)?,
            count_pos: Pos {
                phase: phase(6)?,
                major: number(7)?,
                minor: number(8)?,
            },
            counted: number(9)?,
        };
        anyhow::ensure!(
            cursor.count_pos >= cursor.pos,
            "cursor is malformed: its count position precedes its position"
        );
        // Cursors carry no MAC, so the counts are checked against what any
        // scan could produce; `page` adds them to page lengths, and an edited
        // cursor must be refused rather than overflow. Positions need no
        // check: every source's `seek` treats an out-of-range position as
        // the end of its scope.
        anyhow::ensure!(
            cursor.before <= MAX_CURSOR_HITS && cursor.counted <= MAX_CURSOR_HITS,
            "cursor is malformed: its hit counts are out of range"
        );
        Ok(cursor)
    }
}

/// One page of hits, and the count of hits in the whole scope as far as
/// the budget allowed.
#[derive(Debug)]
pub struct Page {
    pub hits: Vec<Hit>,
    /// Hits before the first of `hits`.
    pub before: u64,
    /// Exact number of hits in the scope, when the scan reached its end.
    pub total: Option<u64>,
    /// Hits counted so far, when it did not.
    pub at_least: u64,
    pub next: Option<Cursor>,
}

/// Collect a page of `limit` hits from `cursor` (or the start), then count
/// the hits after it until the end or the budget.
pub fn page(
    source: &mut dyn HitSource,
    cursor: Option<Cursor>,
    limit: usize,
    work: &mut Work,
) -> Result<Page> {
    let start = cursor.map_or(Pos::START, |cursor| cursor.pos);
    let before = cursor.map_or(0, |cursor| cursor.before);
    source.seek(start);
    let mut hits = Vec::new();
    while hits.len() < limit {
        match source.next_hit(work)? {
            Some(hit) => {
                debug_assert!(hit.pos < hit.next);
                hits.push(hit);
            }
            None => break,
        }
    }
    let shown = before + hits.len() as u64;
    if hits.len() < limit {
        if work.stopped.is_some() {
            let pos = source.position().max(start);
            return Ok(Page {
                hits,
                before,
                total: None,
                at_least: shown,
                next: Some(Cursor {
                    pos,
                    before: shown,
                    count_pos: pos,
                    counted: 0,
                }),
            });
        }
        return Ok(Page {
            hits,
            before,
            total: Some(shown),
            at_least: shown,
            next: None,
        });
    }
    let page_next = hits.last().map_or(start, |hit| hit.next);
    work.counting = true;
    let mut count = shown;
    match cursor {
        Some(cursor)
            if cursor.count_pos >= page_next
                && cursor.counted >= hits.len() as u64
                && cursor.count_pos > cursor.pos =>
        {
            count = before + cursor.counted;
            source.seek(cursor.count_pos);
        }
        // The source stands just after the last hit of the page.
        _ => {}
    }
    while source.next_hit(work)?.is_some() {
        count += 1;
    }
    work.counting = false;
    if work.stopped.is_some() {
        let count_pos = source.position().max(page_next);
        return Ok(Page {
            hits,
            before,
            total: None,
            at_least: count,
            next: Some(Cursor {
                pos: page_next,
                before: shown,
                count_pos,
                counted: count - shown,
            }),
        });
    }
    Ok(Page {
        hits,
        before,
        total: Some(count),
        at_least: count,
        next: (count > shown).then_some(Cursor {
            pos: page_next,
            before: shown,
            count_pos: Pos::END,
            counted: count - shown,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ranges(sizes: &[(u64, u64)]) -> Vec<ScanRange> {
        sizes
            .iter()
            .enumerate()
            .map(|(index, (offset, size))| ScanRange {
                name: format!("r{index}"),
                segment: None,
                file_offset: *offset,
                size: *size,
                address: Some(0x1000 * (index as u64 + 1)),
            })
            .collect()
    }

    fn all(
        bytes: Vec<u8>,
        ranges: &[ScanRange],
        pattern: &str,
        limit: usize,
    ) -> (Vec<(u64, u64)>, u64, usize) {
        let reader = RefCell::new(Source::from_bytes(bytes));
        let mut found = Vec::new();
        let mut cursor = None;
        let mut total;
        let mut calls = 0;
        loop {
            calls += 1;
            let mut source: Phases = Phases::new(vec![Box::new(ByteSource::new(
                &reader,
                ranges,
                BytePattern::parse(pattern).unwrap(),
                0,
                None,
            ))]);
            let mut work = Work::new(None);
            let page = page(&mut source, cursor, limit, &mut work).unwrap();
            total = page.total.unwrap();
            for hit in &page.hits {
                if let HitKind::Bytes { range, offset, .. } = hit.kind {
                    found.push((range as u64, offset));
                }
            }
            match page.next {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        (found, total, calls)
    }

    #[test]
    fn byte_pages_cover_every_match_once_across_ranges_and_chunks() {
        let mut bytes = vec![0_u8; 3 * CHUNK + 100];
        let marks = [5, CHUNK - 1, CHUNK + 7, 2 * CHUNK + 3, 3 * CHUNK + 50];
        for at in marks {
            bytes[at] = 0xaa;
            bytes[at + 1] = 0xbb;
        }
        let ranges = ranges(&[
            (0, 2 * CHUNK as u64),
            (2 * CHUNK as u64, CHUNK as u64 + 100),
        ]);
        let (found, total, calls) = all(bytes, &ranges, "aa bb", 2);
        assert_eq!(total, 5);
        assert_eq!(calls, 3);
        assert_eq!(
            found,
            [
                (0, 5),
                (0, CHUNK as u64 - 1),
                (0, CHUNK as u64 + 7),
                (1, 3),
                (1, CHUNK as u64 + 50)
            ]
        );
    }

    #[test]
    fn a_match_does_not_span_two_ranges() {
        let bytes = vec![0xaa, 0xbb, 0xaa, 0xbb];
        let ranges = ranges(&[(0, 3), (3, 1)]);
        let (found, total, _) = all(bytes, &ranges, "aa bb", 8);
        assert_eq!(found, [(0, 0)]);
        assert_eq!(total, 1);
    }

    #[test]
    fn a_spent_budget_resumes_where_counting_stopped() {
        let bytes = vec![0x11; 4 * CHUNK];
        let ranges = ranges(&[(0, 4 * CHUNK as u64)]);
        let reader = RefCell::new(Source::from_bytes(bytes));
        let make = || {
            Phases::new(vec![Box::new(ByteSource::new(
                &reader,
                &ranges,
                BytePattern::parse("11 11").unwrap(),
                0,
                None,
            )) as Box<dyn HitSource>])
        };
        // A work bound that stops after one chunk.
        let mut work = Work::new(None);
        work.bytes_scanned = MAX_SCAN_BYTES - 1;
        let mut source = make();
        let first = page(&mut source, None, 3, &mut work).unwrap();
        assert_eq!(first.hits.len(), 3);
        assert_eq!(first.total, None);
        let next = first.next.unwrap();
        assert_eq!(next.before, 3);
        assert!(next.count_pos > next.pos);
        // Unbounded: the page continues after the third hit and the total
        // counts every overlapping match once.
        let mut work = Work::new(None);
        let mut source = make();
        let second = page(&mut source, Some(next), 3, &mut work).unwrap();
        let offsets: Vec<u64> = second
            .hits
            .iter()
            .map(|hit| match hit.kind {
                HitKind::Bytes { offset, .. } => offset,
                _ => unreachable!(),
            })
            .collect();
        assert_eq!(offsets, [3, 4, 5]);
        assert_eq!(second.total, Some(4 * CHUNK as u64 - 1));
    }

    #[test]
    fn cursors_round_trip_and_reject_other_queries() {
        let cursor = Cursor {
            pos: Pos {
                phase: 1,
                major: 2,
                minor: 0x1234,
            },
            before: 32,
            count_pos: Pos::END,
            counted: 7,
        };
        let text = cursor.encode("abcd");
        assert_eq!(Cursor::decode(&text, "abcd").unwrap(), cursor);
        assert!(Cursor::decode(&text, "abce").is_err());
        for bad in [
            "",
            "c1",
            "c2.abcd.0.0.0.0.0.0.0.0",
            "c1.abcd.0.0.0.0.0.0.0.zz",
            "c1.abcd.0.0.0.0.0.0.0.0.0",
            "c1.abcd.0.0.0.0.0.0.0.0.",
        ] {
            assert!(Cursor::decode(bad, "abcd").is_err(), "{bad}");
        }
        // PR #43: a cursor with many fields is refused like one with eleven,
        // without splitting every field first.
        let dots = format!("{text}{}", ".".repeat(1 << 16));
        let error = Cursor::decode(&dots, "abcd").unwrap_err();
        assert!(error.to_string().contains("malformed"), "{error}");
        let backwards = Cursor {
            count_pos: Pos::START,
            ..cursor
        };
        assert!(Cursor::decode(&backwards.encode("abcd"), "abcd").is_err());
        // STO-L12: edited counts that `page` would overflow are refused.
        for edited in [
            Cursor {
                before: u64::MAX,
                ..cursor
            },
            Cursor {
                counted: u64::MAX,
                ..cursor
            },
        ] {
            let error = Cursor::decode(&edited.encode("abcd"), "abcd").unwrap_err();
            assert!(error.to_string().contains("out of range"), "{error}");
        }
    }

    #[test]
    fn linear_decode_restarts_at_function_starts() {
        // 0x1000: 48 b8 <8 bytes> is a 10-byte mov; a function starts at
        // 0x1002 inside it, where c3 (ret) is decoded.
        let mut bytes = vec![0x48, 0xb8, 0xc3, 0, 0, 0, 0, 0, 0, 0, 0x90, 0xc3];
        bytes.resize(12, 0);
        let ranges = vec![ScanRange {
            name: ".text".into(),
            segment: None,
            file_offset: 0,
            size: 12,
            address: Some(0x1000),
        }];
        let reader = RefCell::new(Source::from_bytes(bytes));
        let starts = [0x1002_u64];
        let mut stream = LinearStream::new(&reader, &ranges, &starts, Arch::X86_64, 0);
        let mut work = Work::new(None);
        let mut addresses = Vec::new();
        while let Some(item) = stream.next_insn(&mut work).unwrap() {
            addresses.push(item.insn.address);
        }
        assert_eq!(addresses[0], 0x1002);
        // Without the start the mov covers it.
        let mut stream = LinearStream::new(&reader, &ranges, &[], Arch::X86_64, 0);
        let first = stream.next_insn(&mut work).unwrap().unwrap();
        assert_eq!((first.insn.address, first.insn.len), (0x1000, 10));
    }
}
