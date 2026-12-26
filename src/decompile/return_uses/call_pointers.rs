//! Register-parameter evidence at local x86-64 calls (bits 123 and 124).
//!
//! A summary contains only facts about ABI positions and a bounded list
//! of substitutions at calls, never a graph, a lift or a decoded body.
//! Solve the substitutions independently of sweep order.
//!
//! Two directions. A callee's own use of a parameter (a dereference, a
//! known prototype's pointer parameter, or the same through a further
//! callee) passes up to a caller that hands it its own parameter
//! unchanged, and so does an integer use. This is an inference from the use
//! that was read: what other callers pass is about their values. The reverse
//! direction, from the arguments callers compute to the callee's
//! parameter, needs every caller: it must account for every possible site
//! in the independent caller index, including possible tails. One that was
//! read and passes a number vetoes the callee's type, and that of the
//! functions the number is handed on to. A site the byte scan found inside
//! an instruction the walk of a complete body decoded is no site.
//!
//! `widths` bounds how much of each argument register a body and the
//! callees it hands the register to read (bit 124).

use super::{CODE_PAGE_BYTES, CalleeSource, CallerIndex, Code, Image};
use crate::decompile::id_hash::IdMap;
use crate::image::Segment;
use iced_x86::InstructionInfoFactory;

pub(in crate::decompile) mod arm;
mod flow;
mod pointees;
mod string_slots;
mod structs;
mod tables;
mod widths;

const ARGS: usize = 6;
const MAX_FUNCTIONS: usize = 1 << 16;
const MAX_BYTES: usize = 6144;
const MAX_CALLS: usize = 128;
const MAX_ROUNDS: usize = 64;

// Evidence grows by union. A void pointer says nothing about width.
// A negative observation is sticky, even around a cycle.
const READ: u8 = 1;
const ADDRESS: u8 = 2;
const BYTE: u8 = 4;
const OTHER: u8 = 8;
const CONFLICT: u8 = 16;
const ACROSS: u8 = 32;
const POINTER: u8 = ADDRESS | BYTE | OTHER;

fn conflict(facts: u8) -> bool {
    facts & CONFLICT != 0 || facts & (BYTE | OTHER) == BYTE | OTHER
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
enum Source {
    #[default]
    Unknown,
    Parameter(u8),
    /// An advanced cursor can still establish a use through the original
    /// pointer. It cannot pass the unchanged value on to another function.
    Cursor(u8),
    Address,
    Bytes,
    Scalar,
    /// Zero: a number, and as good a pointer.
    Null,
    Frame(i16),
}

impl Source {
    fn parameter(self) -> Option<usize> {
        match self {
            Self::Parameter(i) | Self::Cursor(i) => Some(usize::from(i)),
            _ => None,
        }
    }
}

/// One argument set of a call site of the row `caller`.
#[derive(Debug)]
struct Call {
    caller: u32,
    /// The index of its target in `Scan::locals`.
    target: u32,
    site: u64,
    args: [Source; ARGS],
    /// The argument registers that may hold the caller's own arguments.
    held: widths::Held,
}

#[derive(Default)]
struct Summary {
    entry: u64,
    /// What the body does with each parameter, directly or through the
    /// callees it hands the parameter to unchanged.
    facts: [u8; ARGS],
    /// What the callers pass: positive evidence when every possible caller
    /// agrees, a conflict when any observed caller passes a non-pointer.
    /// Only the conflict travels up to a caller that forwards its own
    /// parameter: positive caller evidence is about other callers' values.
    given: [u8; ARGS],
    // The next synchronous round. We intersect positive evidence across
    // callers, and union negative evidence and callee uses. Equal to
    // `facts` and `given` between rounds.
    next: [u8; ARGS],
    next_given: [u8; ARGS],
    agreed: [u8; ARGS],
    widths: [u8; ARGS],
    /// The facts last passed up to the callers.
    passed: [u8; ARGS],
    /// How much of each argument register the body reads.
    reads: widths::Reads,
    observed: u32,
    expected: u32,
    taken: bool,
    unsettled: bool,
    /// A prefilter for an independent proof, never a fact of the solver.
    slot_candidates: u8,
    /// The positions the body uses as numbers by its own instructions
    /// (`pointees`): no fact of this solver either.
    silent: u8,
}

/// One call site's argument set, between rows.
struct Edge {
    caller: u32,
    callee: u32,
    args: [Source; ARGS],
    /// The registers that may hold the caller's own arguments, and that no
    /// earlier call had.
    fresh: u8,
}

impl Summary {
    fn known(&self, i: usize) -> u8 {
        self.facts[i] | self.given[i]
    }

    /// Whether every possible caller is an observed one.
    fn may_agree(&self) -> bool {
        !self.taken && self.observed > 0 && self.observed == self.expected
    }

    /// Only a type that came across a call: the local rules already read
    /// the body. A caller the index cannot account for prevents agreement
    /// but, as for every local rule, cannot veto what the body and its
    /// callees do with the value. An observed conflicting caller does.
    fn answer(&self) -> u16 {
        if self.unsettled {
            return 0;
        }
        let mut answer = 0;
        for i in 0..ARGS {
            let facts = self.known(i);
            if facts & (ACROSS | READ) == ACROSS | READ && facts & POINTER != 0 && !conflict(facts)
            {
                answer |= 1 << i;
                if facts & BYTE != 0 {
                    answer |= 1 << (i + 8);
                }
            }
        }
        answer
    }

    /// The level of each register that the body, and every call it hands
    /// the register to, reads at most the low 32 bits of: two bits per
    /// position.
    fn answer_widths(&self) -> u16 {
        (0..ARGS)
            .filter(|&i| self.reads.low[i] < widths::WHOLE)
            .fold(0, |answer, i| {
                answer | u16::from(self.reads.low[i]) << (2 * i)
            })
    }
}

/// The pointer mask and the widths of each entry that has either.
#[derive(Debug, Default)]
pub(in crate::decompile) struct Answers(
    Box<[(u64, u16, u16)]>,
    string_slots::Candidates,
    structs::Structs,
    pointees::Pointees,
);

impl Answers {
    fn row(&self, entry: u64) -> (u16, u16) {
        self.0
            .binary_search_by_key(&entry, |s| s.0)
            .map_or((0, 0), |i| (self.0[i].1, self.0[i].2))
    }

    /// `CalleeSource::call_pointers`.
    pub(in crate::decompile) fn pointers(&self, entry: u64) -> u16 {
        self.row(entry).0
    }

    /// `CalleeSource::call_widths`.
    pub(in crate::decompile) fn widths(&self, entry: u64) -> u16 {
        self.row(entry).1
    }

    /// `CalleeSource::caller_structs`.
    pub(in crate::decompile) fn structs(
        &self,
        entry: u64,
    ) -> crate::decompile::calls::CallerStructs {
        self.2.of(entry)
    }

    /// `CalleeSource::forwarded_pointers`.
    pub(in crate::decompile) fn forwarded(
        &self,
        entry: u64,
    ) -> crate::decompile::calls::CallerStructs {
        self.3.of(entry)
    }
}

// Each edge is resolved to an index once, then visited again only in a
// round after one of its two rows changed. Facts only grow, from none, so
// a cycle with no witness contributes nothing. Never publish a provisional
// result if a conflict could still be travelling along a chain.
//
// `calls` holds the calls of one row after another, `targets` the entries
// they lead to, and `silent` the entries whose whole body reads no argument
// and makes no call, with the argument registers it may leave as they were.
fn solve(
    mut rows: Vec<Summary>,
    mut calls: Vec<Call>,
    targets: Vec<u64>,
    silent: &[(u64, u8)],
    possible: &[u32],
    structs: structs::Input,
    types: pointees::Found,
) -> Answers {
    // The row of each target, or else what `silent` says of it.
    let targets: Vec<Result<u32, Option<u8>>> = targets
        .into_iter()
        .map(|target| {
            let row = rows.binary_search_by_key(&target, |s| s.entry);
            row.map(|row| row as u32).map_err(|_| {
                let found = silent.binary_search_by_key(&target, |s| s.0);
                found.ok().map(|i| silent[i].1)
            })
        })
        .collect();
    let mut edges = Vec::with_capacity(calls.len());
    let mut previous = None;
    for call in calls.drain(..) {
        let callee = match targets[call.target as usize] {
            Ok(row) => row as usize,
            Err(kept) => {
                let reads = &mut rows[call.caller as usize].reads;
                reads.called(call.held, kept.unwrap_or(u8::MAX));
                if kept.is_none() {
                    reads.hand(call.held, u8::MAX, widths::WHOLE);
                }
                continue;
            }
        };
        let kept = rows[callee].reads.kept;
        rows[call.caller as usize].reads.called(call.held, kept);
        // The argument sets of one site are one observation.
        if previous != Some(call.site) {
            rows[callee].observed += 1;
            previous = Some(call.site);
        }
        edges.push(Edge {
            caller: call.caller,
            callee: callee as u32,
            args: call.args,
            fresh: call.held.fresh,
        });
    }
    for row in &mut rows {
        row.reads.settle();
    }
    // An argument set nothing is known of only withholds agreement.
    edges.retain(|edge| {
        edge.args != [Source::Unknown; ARGS]
            || edge.fresh != 0
            || rows[edge.callee as usize].may_agree()
    });
    // The edges out of a row follow one another already. `into` orders
    // them by the row they lead to.
    let starts = |key: fn(&Edge) -> u32| {
        let mut starts = vec![0u32; rows.len() + 1];
        for edge in &edges {
            starts[key(edge) as usize + 1] += 1;
        }
        for i in 1..starts.len() {
            starts[i] += starts[i - 1];
        }
        starts
    };
    let from = starts(|edge| edge.caller);
    let to = starts(|edge| edge.callee);
    let mut into = vec![0u32; edges.len()];
    let mut next = to.clone();
    for (i, edge) in edges.iter().enumerate() {
        let at = &mut next[edge.callee as usize];
        into[*at as usize] = i as u32;
        *at += 1;
    }
    drop(next);
    widths::solve(&mut rows, &edges, &into, &to);
    for row in &mut rows {
        row.next = row.facts;
        row.next_given = row.given;
    }
    // The rows the last round changed, and whether in what the body does
    // with a parameter, the callees to look at again, and the rows this
    // round may change, each once.
    let mut changed: Vec<(u32, bool)> = (0..rows.len() as u32).map(|row| (row, true)).collect();
    let (mut due, mut touched) = (Vec::new(), Vec::new());
    let mut marks = vec![[u8::MAX; 2]; rows.len()];
    for round in 0..MAX_ROUNDS {
        let mut add = |list: &mut Vec<u32>, kind: usize, row: u32| {
            let mark = &mut marks[row as usize][kind];
            if *mark != round as u8 {
                *mark = round as u8;
                list.push(row);
            }
        };
        due.clear();
        touched.clear();
        for &(row, uses) in &changed {
            if uses {
                add(&mut due, 0, row);
            }
            // Every row is due in the first round.
            if round == 0 {
                continue;
            }
            for edge in &edges[from[row as usize] as usize..from[row as usize + 1] as usize] {
                // Only an agreement reads the other callers again.
                if rows[edge.callee as usize].may_agree() {
                    add(&mut due, 0, edge.callee);
                } else if hand_down(&mut rows, edge) {
                    add(&mut touched, 1, edge.callee);
                }
            }
        }
        for &callee in &due {
            add(&mut touched, 1, callee);
            let j = callee as usize;
            let uses = rows[j].facts;
            // An untouched argument register need not be an argument at
            // all. Require an actual read downstream.
            let agrees = rows[j].may_agree();
            let open = if agrees { POINTER } else { 0 };
            rows[j].agreed = uses.map(|uses| if uses & READ != 0 { open } else { 0 });
            let mut given = 0u8;
            // Only an agreement reads the callers of a parameter again
            // whose use they have already been given.
            let passed = std::mem::replace(&mut rows[j].passed, uses);
            let read: smallvec::SmallVec<[usize; ARGS]> = (0..ARGS)
                .filter(|&i| uses[i] & READ != 0 && (agrees || uses[i] != passed[i]))
                .collect();
            let callers = if read.is_empty() {
                &[]
            } else {
                &into[to[j] as usize..to[j + 1] as usize]
            };
            for &edge in callers {
                let edge = &edges[edge as usize];
                let i = edge.caller as usize;
                for &position in &read {
                    let use_at_target = uses[position];
                    let actual = match edge.args[position] {
                        Source::Parameter(p) => {
                            let p = usize::from(p);
                            // The callee's own uses, and its callees', are
                            // evidence about the value passed here. What
                            // its other callers pass is about their values.
                            let mut demand = use_at_target;
                            if demand & POINTER != 0 {
                                demand |= ACROSS;
                            }
                            if demand & !rows[i].next[p] != 0 {
                                rows[i].next[p] |= demand;
                                add(&mut touched, 1, edge.caller);
                            }
                            rows[i].known(p)
                        }
                        Source::Bytes => ADDRESS | BYTE,
                        Source::Frame(_) | Source::Address => ADDRESS,
                        Source::Scalar => CONFLICT,
                        // Zero agrees with every caller.
                        Source::Null => continue,
                        Source::Cursor(p) => {
                            // Bytes there need not be bytes here.
                            let p = usize::from(p);
                            let demand = use_at_target & (CONFLICT | OTHER);
                            if demand & !rows[i].next[p] != 0 {
                                rows[i].next[p] |= demand;
                                add(&mut touched, 1, edge.caller);
                            }
                            0
                        }
                        Source::Unknown => 0,
                    };
                    if conflict(actual) {
                        rows[j].next_given[position] |= CONFLICT;
                    }
                    rows[j].widths[position] |= actual & (BYTE | OTHER);
                    // Any proven pointee width also establishes an address.
                    let positive = if actual & POINTER == 0 {
                        0
                    } else {
                        actual | ADDRESS
                    };
                    rows[j].agreed[position] &= positive;
                    given |= 1 << position;
                }
            }
            for (i, agreed) in rows[j].agreed.iter_mut().enumerate() {
                if given & 1 << i == 0 {
                    *agreed = 0;
                }
            }
        }
        changed.clear();
        for &at in &touched {
            let row = &mut rows[at as usize];
            for i in 0..ARGS {
                if conflict(row.widths[i] | row.next[i] | row.next_given[i]) {
                    row.next_given[i] |= CONFLICT;
                }
                if row.agreed[i] != 0 {
                    row.next_given[i] |= (row.agreed[i] & POINTER) | ACROSS;
                }
            }
            let uses = row.facts != row.next;
            if uses || row.given != row.next_given {
                changed.push((at, uses));
                if round + 1 < MAX_ROUNDS {
                    row.facts = row.next;
                    row.given = row.next_given;
                }
            }
        }
        if changed.is_empty() {
            break;
        }
    }
    if !changed.is_empty() {
        discard_unsettled(&mut rows, &edges, &changed);
    }
    let slots = string_slots::candidates(possible, &rows, &edges, &into, &to);
    let structs = structs::solve(&rows, &edges, &into, &to, structs);
    let types = pointees::solve(&mut rows, &edges, &from, &into, &to, types);
    let answers = Answers(
        rows.drain(..)
            .filter_map(|row| {
                let (pointers, widths) = (row.answer(), row.answer_widths());
                (pointers != 0 || widths != 0).then_some((row.entry, pointers, widths))
            })
            .collect(),
        slots,
        structs,
        types,
    );
    release(calls);
    release(edges);
    release(into);
    release(rows);
    answers
}

/// Give a large table's memory back without raising glibc's mmap threshold.
///
/// glibc maps a block from its threshold up on its own, and freeing such a
/// block raises the threshold to the block's size, up to 32 MiB. This pass
/// runs before any function is decompiled, and on a large image its tables
/// come to a few MiB: freed whole, they would have every later block below
/// that size carved from the heap, which keeps the pages of the largest
/// functions' tables resident to the end of the sweep. Shrunk first, the
/// block is remapped to one page, and freeing that leaves the threshold as
/// it was. Elsewhere it is a reallocation to one element.
fn release<T>(mut table: Vec<T>) {
    table.clear();
    table.shrink_to(1);
}

/// Give the callee of `edge` what its caller now knows of the parameters
/// it hands on, and whether that says anything new.
fn hand_down(rows: &mut [Summary], edge: &Edge) -> bool {
    let mut grew = false;
    for (position, source) in edge.args.iter().enumerate() {
        let Source::Parameter(p) = *source else {
            continue;
        };
        let actual = rows[edge.caller as usize].known(usize::from(p));
        let callee = &mut rows[edge.callee as usize];
        if callee.facts[position] & READ == 0 {
            continue;
        }
        let widths = callee.widths[position] | actual & (BYTE | OTHER);
        let given = callee.next_given[position] | if conflict(actual) { CONFLICT } else { 0 };
        grew |= widths != callee.widths[position] || given != callee.next_given[position];
        callee.widths[position] = widths;
        callee.next_given[position] = given;
    }
    grew
}

/// No provisional result escapes at the round bound. Discard only
/// components with changes still in flight, leaving unrelated answers
/// independent of the length of a recursive chain elsewhere.
fn discard_unsettled(rows: &mut [Summary], edges: &[Edge], changed: &[(u32, bool)]) {
    fn root(parent: &mut [u32], mut at: usize) -> usize {
        while parent[at] as usize != at {
            let up = parent[at] as usize;
            parent[at] = parent[up];
            at = up;
        }
        at
    }
    let mut parent: Vec<u32> = (0..rows.len() as u32).collect();
    for edge in edges {
        let a = root(&mut parent, edge.caller as usize);
        let b = root(&mut parent, edge.callee as usize);
        parent[a.max(b)] = a.min(b) as u32;
    }
    for &(row, _) in changed {
        let group = root(&mut parent, row as usize);
        rows[group].unsettled = true;
    }
    for i in 0..rows.len() {
        let group = root(&mut parent, i);
        rows[i].unsettled = rows[group].unsettled;
    }
}

struct Scan<'a> {
    callees: &'a dyn CalleeSource,
    segments: &'a [Segment],
    /// The lowest address of a readable segment without code and the end
    /// of the highest.
    data: (u64, u64),
    absolute: bool,
    windows: bool,
    /// Only the string-slot prefilter requires little-endian x86-64 ELF64.
    elf: bool,
    factory: InstructionInfoFactory,
    positions: widths::Positions,
    /// Mapped bytes of the image, for a jump table.
    read: &'a dyn Fn(u64, usize) -> Option<Vec<u8>>,
    walk: flow::Walk,
    /// The calls of the rows read so far, then those of the body at hand.
    calls: Vec<Call>,
    /// Where the latter start, and their highest site.
    walk_calls: usize,
    last_site: u64,
    /// Prototype answers for this pass, by call target shifted left once,
    /// its low bit set for an import slot: the index of the answer in
    /// `answers`. A table of the answers themselves came to more than 1 MiB
    /// on a large image, which [`release`] cannot give back.
    known: IdMap<u64, u32>,
    answers: Vec<flow::Known>,
    /// The addresses of the targets without a prototype.
    locals: Vec<u64>,
    /// The structures prototypes name, by id from 1, with the first
    /// prototype row and parameter naming each (`structs`).
    structs: Vec<((bool, &'static str), u32, u8)>,
    /// The frame addresses of the body at hand that prototypes take as a
    /// structure, with its id, and whether there were too many to keep.
    frame_tags: Vec<(i16, u8)>,
    frame_overflow: bool,
    /// The structure prototypes take each parameter of the body at hand as,
    /// when the body hands it on unchanged.
    row_tags: [u8; ARGS],
    /// The same of the rows read so far, by row, where any is known.
    found: structs::Input,
    /// The pointer types prototypes take the parameters as (`pointees`).
    types: pointees::Found,
}

impl CallerIndex {
    /// The answers of the image's call evidence; the forwarded pointer
    /// types (`pointees`, profile bit 96) only when `forwarded`.
    pub(in crate::decompile) fn pointer_arguments(
        &self,
        callees: &dyn CalleeSource,
        runtime: &[u64],
        image: &Image,
        forwarded: bool,
    ) -> Answers {
        let windows = image.info.format == "pe";
        let mut scan = Scan {
            callees,
            segments: &image.info.segments,
            data: data_range(&image.info.segments),
            absolute: Self::lowest_address(image) >= 0x10000,
            windows,
            elf: image.x86_64_string_slot_layout(),
            factory: InstructionInfoFactory::new(),
            positions: widths::Positions::new(flow::registers(windows)),
            read: &|address, len| Some(image.read_mapped_bytes(address, len).ok()?.bytes),
            walk: flow::Walk::default(),
            calls: Vec::new(),
            walk_calls: 0,
            last_site: 0,
            known: Default::default(),
            answers: Vec::new(),
            locals: Vec::new(),
            structs: Vec::new(),
            frame_tags: Vec::new(),
            frame_overflow: false,
            row_tags: [0; ARGS],
            found: Default::default(),
            types: pointees::Found::new(forwarded),
        };
        let answers = self.summarize(&mut scan, runtime);
        release(std::mem::take(&mut scan.answers));
        answers
    }

    fn summarize(&self, scan: &mut Scan<'_>, runtime: &[u64]) -> Answers {
        let count = if scan.windows {
            runtime.len()
        } else {
            self.functions.len()
        };
        if count == 0
            || count > MAX_FUNCTIONS
            || self.calls.all().is_empty() && self.jumps.all().is_empty()
        {
            return Answers::default();
        }
        let mut rows: Vec<Summary> = Vec::new();
        let mut possible = smallvec::SmallVec::<[u32; 8]>::new();
        let mut silent = Vec::new();
        let mut spurious = Vec::new();
        let mut buf = vec![0u8; MAX_BYTES];
        // The index is sorted by target and the entries ascend.
        let (mut called, mut jumped) = (0, 0);
        for i in 0..count {
            let (entry, end) = if scan.windows {
                (runtime[i], runtime.get(i + 1).copied().unwrap_or(u64::MAX))
            } else {
                self.functions[i]
            };
            let Some(size) = end.checked_sub(entry) else {
                return Answers::default();
            };
            if size > MAX_BYTES as u64 && end != u64::MAX {
                continue;
            }
            let size = size.min(MAX_BYTES as u64) as usize;
            let Some(bytes) = self.code.body(entry, &mut buf[..size]) else {
                continue;
            };
            called = self.calls.seek(called, entry);
            jumped = self.jumps.seek(jumped, entry);
            let calls = called..self.calls.seek(called, entry + 1);
            let jumps = jumped..self.jumps.seek(jumped, entry + 1);
            let expected = calls.len() + jumps.len();
            (called, jumped) = (calls.end, jumps.end);
            let sites = &mut scan.walk.sites;
            find_sites(entry, bytes, sites);
            // No one can ask this body about its parameters, and it can
            // neither hand one on nor hold a false site of another entry.
            if expected == 0
                && sites.is_empty()
                && !bytes.windows(2).any(|pair| pair == [0xff, 0x15])
            {
                continue;
            }
            let limit = entry + bytes.len() as u64;
            // The blocks of the body start at the targets of its jumps.
            let leaders = &mut scan.walk.leaders;
            leaders.clear();
            leaders.push(entry);
            self.jumps
                .slice(jumped..self.jumps.seek(jumped, limit))
                .each(|target, site| {
                    if site >= entry && site < limit && leaders.last() != Some(&target) {
                        leaders.push(target);
                    }
                });
            let first = scan.calls.len();
            let Some(mut row) = scan.read(entry, bytes) else {
                scan.calls.truncate(first);
                scan.types.drop_row();
                continue;
            };
            spurious.extend(
                scan.walk
                    .sites
                    .iter()
                    .filter(|s| s.inside && !s.real)
                    .map(|s| s.target),
            );
            let calls = &mut scan.calls[first..];
            if calls.is_empty() && row.facts == [0; ARGS] && row.reads.low == [0; ARGS] {
                silent.push((entry, row.reads.kept));
                scan.types.drop_row();
                continue;
            }
            calls.sort_by_key(|call| call.site);
            for call in calls {
                call.caller = rows.len() as u32;
            }
            scan.keep_structs(rows.len() as u32);
            row.silent = scan.types.keep(rows.len() as u32, &row.facts);
            row.expected = expected as u32;
            row.taken = self.taken.binary_search(&entry).is_ok();
            // Piggyback on the existing scan. Keep one sentinel past
            // the cap to veto the whole shortlist if it overflowed.
            if scan.elf && (bytes.len() != size || size > string_slots::BYTES) {
                // The earlier summaries can use a prefix ending in a
                // return. A slot proof needs its entire declared extent.
                row.slot_candidates = string_slots::EXCLUDED;
            } else if row.slot_candidates & string_slots::PROTOTYPE != 0
                && row.slot_candidates.count_ones() == 2
                && possible.len() <= string_slots::LIMIT
            {
                possible.push(rows.len() as u32);
            }
            rows.push(row);
        }
        // Entries are ascending in both orders.
        debug_assert!(rows.is_sorted_by_key(|row| row.entry));
        spurious.sort_unstable();
        for row in &mut rows {
            let from = spurious.partition_point(|&t| t < row.entry);
            let to = spurious.partition_point(|&t| t <= row.entry);
            // Each of these is also a row of the index.
            let Some(expected) = row.expected.checked_sub((to - from) as u32) else {
                return Answers::default();
            };
            row.expected = expected;
        }
        drop(spurious);
        let (calls, locals) = (&mut scan.calls, &mut scan.locals);
        let mut answers = solve(
            rows,
            std::mem::take(calls),
            std::mem::take(locals),
            &silent,
            &possible,
            std::mem::take(&mut scan.found),
            std::mem::take(&mut scan.types),
        );
        release(std::mem::take(&mut scan.frame_tags));
        let structs = std::mem::take(&mut scan.structs);
        if !answers.2.is_empty() {
            answers.2.table = structs.iter().map(|known| (known.1, known.2)).collect();
        }
        answers
    }
}

fn data_range(segments: &[Segment]) -> (u64, u64) {
    segments
        .iter()
        .take(flow::SEGMENTS)
        .filter(|s| s.readable && !s.executable)
        .fold((u64::MAX, 0), |(low, high), s| {
            (
                low.min(s.address),
                high.max(s.address.saturating_add(s.memory_size)),
            )
        })
}

/// A possible site of the caller index inside a body that leads out of it
/// or to its entry.
#[derive(Debug)]
struct Site {
    offset: usize,
    target: u64,
    /// The walk decoded an instruction over it.
    inside: bool,
    /// An instruction starts there, or it is the opcode of a prefixed
    /// branch. One only inside other instructions is no site.
    real: bool,
}

/// The bytes of `word` that may start a pattern of `site_target`, as the
/// high bit of each: 0x0f, 0xe8 and 0xe9, and where a `short` jump can
/// leave the body 0x70 to 0x7f, 0xea and 0xeb.
fn site_starts(word: u64, short: bool) -> u64 {
    const EACH: u64 = u64::MAX / 255;
    const LOW: u64 = 0x7f * EACH;
    let zero = |bytes: u64| !(((bytes & LOW) + LOW) | bytes | LOW);
    let far = zero(word ^ (0x0f * EACH));
    if short {
        far | zero((word & (0xf0 * EACH)) ^ (0x70 * EACH))
            | zero((word & (0xfc * EACH)) ^ (0xe8 * EACH))
    } else {
        far | zero((word & (0xfe * EACH)) ^ (0xe8 * EACH))
    }
}

/// The target of the call or jump the bytes at `offset` would encode, for
/// the patterns of the index's byte scan (`CodeScan::piece`).
fn site_target(entry: u64, bytes: &[u8], offset: usize) -> Option<u64> {
    let rel32 = |at: usize| -> Option<i64> {
        Some(i64::from(i32::from_le_bytes(
            bytes.get(at..at + 4)?.try_into().ok()?,
        )))
    };
    let at = entry + offset as u64;
    match bytes[offset] {
        0xe8 | 0xe9 => Some((at + 5).wrapping_add_signed(rel32(offset + 1)?)),
        0xeb | 0x70..=0x7f => {
            Some((at + 2).wrapping_add_signed(i64::from(*bytes.get(offset + 1)? as i8)))
        }
        0x0f if matches!(bytes.get(offset + 1), Some(0x80..=0x8f)) => {
            Some((at + 6).wrapping_add_signed(rel32(offset + 2)?))
        }
        _ => None,
    }
}

/// The possible sites of a body to another function or to its own entry.
/// Other targets inside the body are no entry.
fn find_sites(entry: u64, bytes: &[u8], out: &mut Vec<Site>) {
    out.clear();
    let (words, rest) = bytes.as_chunks::<8>();
    let mut tail = [0; 8];
    tail[..rest.len()].copy_from_slice(rest);
    for (at, word) in words.iter().chain([&tail]).enumerate() {
        // A short jump reaches from 126 bytes before itself to 129 after.
        let short = at * 8 <= 126 || at * 8 + 8 + 129 > bytes.len();
        let mut starts = site_starts(u64::from_le_bytes(*word), short);
        while starts != 0 {
            let offset = at * 8 + starts.trailing_zeros() as usize / 8;
            starts &= starts - 1;
            if let Some(target) = site_target(entry, bytes, offset)
                && (target <= entry || target - entry >= bytes.len() as u64)
            {
                out.push(Site {
                    offset,
                    target,
                    inside: false,
                    real: false,
                });
            }
        }
    }
}

impl Code {
    /// One bounded window per function, over the same verified bytes as
    /// the caller index. Borrow the resident image when available.
    fn body<'a>(&'a self, entry: u64, buf: &'a mut [u8]) -> Option<&'a [u8]> {
        match self {
            Self::Held(code) => {
                let at = code.partition_point(|(start, _)| *start <= entry);
                let (start, bytes) = code.get(at.checked_sub(1)?)?;
                let bytes = bytes.get(usize::try_from(entry - start).ok()?..)?;
                Some(&bytes[..buf.len().min(bytes.len())])
            }
            Self::Paged(paged) => {
                let at = paged
                    .segments
                    .partition_point(|(start, ..)| *start <= entry);
                let &(start, length, file_offset) = paged.segments.get(at.checked_sub(1)?)?;
                let offset = entry - start;
                let n = length.checked_sub(offset)?.min(buf.len() as u64) as usize;
                let mut file = file_offset.checked_add(offset)?;
                let mut pages = paged.pages.lock().unwrap_or_else(|e| e.into_inner());
                let mut done = 0;
                while done < n {
                    let len = pages.copy(
                        &paged.reader,
                        file / CODE_PAGE_BYTES,
                        (file % CODE_PAGE_BYTES) as usize,
                        &mut buf[done..n],
                    )?;
                    if len == 0 {
                        return None;
                    }
                    done += len;
                    file = file.checked_add(len as u64)?;
                }
                Some(&buf[..n])
            }
        }
    }
}

#[test]
fn string_slots_require_little_endian_x86_64_elf64() {
    use crate::decompile::calls::{Callee, Prototype};
    use crate::decompile::{callees, protos};
    use std::sync::Arc;

    struct Library;
    impl CalleeSource for Library {
        fn prototype(&self, target: &Callee<'_>) -> Option<Prototype> {
            let Callee::Address(0x3000) = target else {
                return None;
            };
            let found = protos::lookup(protos::Family::Posix, None, "strdup")?;
            callees::convert(found.prototype, "elf", "x86_64")
        }
    }

    // One forwarding call and a complete *slot = strdup(*slot) proof.
    let caller = vec![0x89, 0xf0, 0xe8, 0xf9, 0x0f, 0, 0, 0xc3]; // mov eax,esi; call; ret
    let body = vec![
        0x53, 0x48, 0x89, 0xfb, 0x48, 0x8b, 0x3f, // push rbx; rbx = rdi; rdi = *rdi
        0xe8, 0xf4, 0x0f, 0, 0, // call strdup
        0x48, 0x89, 0x03, 0x5b, 0xc3, // *rbx = rax; pop rbx; ret
    ];
    let code = vec![(0x1000, caller), (0x2000, body), (0x3000, vec![0xc3])];
    let mut index = CallerIndex::scan(code, &[], None, 0x1000);
    index.set_functions(vec![(0x1000, 0x1008), (0x2000, 0x2011)]);
    let index = Arc::new(index);

    let slots = [
        (2, 1, 62),  // little-endian ELF64
        (1, 1, 62),  // x32 also declares EM_X86_64
        (2, 2, 62),  // big-endian ELF64
        (2, 1, 183), // AArch64
    ]
    .map(|(class, endian, machine)| {
        let mut header = [0u8; 64];
        header[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', class, endian, 1]);
        let low = usize::from(endian == 2);
        header[16 + low] = 2; // ET_EXEC
        header[18 + low] = machine;
        let image = Image::open_snapshot_bytes("test.elf".as_ref(), header.into()).unwrap();
        let answers = index.pointer_arguments(&Library, &[], &image, false);
        // The earlier pointer and width masks are independent of this proof.
        assert_eq!(answers.row(0x1000), (1, 3 << 2));
        [0x2000, 0x1000]
            .map(|entry| answers.string_slots(entry, &Library, || Some(index.clone()), || true))
    });
    assert_eq!(slots, [[1, 1], [0, 0], [0, 0], [0, 0]]);
}

#[cfg(test)]
mod tests;
