//! Register-parameter evidence at the direct calls of ARM32 code (bit 116)
//! and of AArch64 code (bit 117).
//!
//! The question is the one of the x86-64 layer: what do a body and the
//! functions it hands a parameter to do with it, and how much of it do they
//! read? Two things differ, and both follow from what ARM images show.
//!
//! **No list of functions.** Firmware has no unwind table, and the starts
//! that discovery finds in a stripped image are a fraction of its functions.
//! So the evidence of a function is made when it is asked for, from that
//! function and all it calls directly. A call names the start and the
//! instruction set of its callee. A body is what control reaches from its
//! entry: no extent is assumed, so none can be wrong. A branch to an address
//! that some direct call of the image enters, or past one, leaves the body
//! when the stack and the saved registers are the caller's again, and every
//! other branch is followed. Both readings give the same evidence. A Mach-O
//! image lists its functions, and that list serves in place of the calls. The
//! callers of a function cannot all be known, so they say nothing: evidence
//! moves only from a callee up to its callers, and an answer does not depend
//! on what was asked before.
//!
//! **A copy says nothing of a width.** x86-64 compilers copy a narrow value
//! with a narrow move; ARM32 has one move. Each register therefore keeps the
//! parameters it may hold on some path, copies carry them along, and the
//! level of a parameter is the widest read of any register that may hold it.
//! The caller extends a narrow argument (AAPCS32, 6.5), so code that extends
//! a parameter itself was not given a narrow one: an extension, or a mask
//! that is one, reads the whole register. A mask or a bit field of a few
//! bits is as common on words. A width is proven only when some store writes
//! the low 8 or 16 bits of the value, in the body or in a callee. AArch64
//! code has a move of 32 bits, and its widths follow the x86-64 rules.

use super::flow::{FIELD, pointer};
use super::widths::{WHOLE, level};
use super::{ACROSS, ADDRESS, BYTE, CONFLICT, OTHER, POINTER, READ, Source, conflict};
use crate::arm32::ArmMode;
use crate::decompile::{
    abi::DataModel,
    arm32_calls::Arm32Calls,
    calls::{Callee, CalleeSource},
    cancel,
    protos::{self, TypeKind},
};
use crate::image::Image;
use smallvec::SmallVec;
use std::{
    collections::HashMap,
    ops::Range,
    sync::{Arc, Mutex},
};

mod a64;
mod decode;

/// Parameters in registers at most: r0 to r3, or x0 to x7.
const PARAMS: usize = 8;
const REGISTERS: usize = 32;

/// What the walk has to know of an instruction set.
#[derive(Debug)]
struct Isa {
    params: usize,
    /// Bytes of a register.
    word: u8,
    sp: u8,
    link: u8,
    /// The registers a callee may change beside those of the parameters.
    scratch: Range<u8>,
    /// Those it leaves as they were.
    saved: Range<u8>,
    /// A copy is made in one width, whatever the value has, so it is
    /// followed, and only a narrow store shows a width.
    one_move: bool,
    /// The caller extends a narrow argument to 32 bits.
    extended: bool,
}

const ARM32: Isa = Isa {
    params: 4,
    word: 4,
    sp: 13,
    link: 14,
    scratch: 12..13,
    saved: 4..12,
    one_move: true,
    extended: true,
};

const A64: Isa = Isa {
    params: 8,
    word: 8,
    sp: 31,
    link: 30,
    scratch: 8..19,
    saved: 19..30,
    one_move: false,
    extended: false,
};

/// Apple's convention, under which the caller extends.
const A64_APPLE: Isa = Isa {
    extended: true,
    ..A64
};

/// Work for one summary, including repeated paths and jump-table rows.
/// Large bodies yield no evidence, just like incomplete ones.
const STEPS: usize = 48;
const MAX_BLOCKS: usize = STEPS;
const MAX_CALLS: usize = STEPS;
/// Edges reached by one question. At most one more body can be reached.
const MAX_EDGES: usize = 4096;
/// Retained answers, prototype lookups and name lookups per image,
/// independently.
const MAX_RETAINED: usize = 16_384;
/// Frame slots followed at once.
const SLOTS: usize = 32;
/// Code and tables are read through one window of this size.
const WINDOW: usize = 1024;
/// Bytes of stack arguments a call is taken to have at most.
const STACKED: i16 = 32;
/// Rows of one jump table.
const ROWS: u32 = STEPS as u32;

/// Skip an extra walk of a function whose recorded instructions would
/// already exhaust the summary budget. The walk checks its own limit too:
/// calls, joins and jump tables can lead it beyond the recorded graph.
pub(in crate::decompile) fn fits(ir: &crate::ir::FunctionIr) -> bool {
    ir.exact_count
        .saturating_add(ir.partial_count)
        .saturating_add(ir.opaque_count)
        <= STEPS
}

/// What a register or a frame slot holds. `may` are the parameters whose
/// whole value may be there on some path. The other two may be there after a
/// function of the image was called: `late`, if it left the argument
/// register alone, and `back`, if it returned one of its arguments.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Held {
    value: Source,
    may: u8,
    late: u8,
    back: u8,
}

impl Held {
    fn of(value: Source) -> Self {
        Self {
            value,
            ..Self::default()
        }
    }

    /// What is there after one of two paths.
    fn meet(self, other: Self) -> Self {
        Self {
            value: if self.value == other.value {
                self.value
            } else {
                Source::Unknown
            },
            may: self.may | other.may,
            late: self.late | other.late,
            back: self.back | other.back,
        }
    }

    fn all(self) -> u8 {
        self.may | self.late | self.back
    }

    /// Only what was put there for a call is an argument of it.
    fn passed(self) -> Self {
        Self {
            late: 0,
            back: 0,
            ..self
        }
    }

    fn holds(self) -> bool {
        self.all() != 0 || self.value.parameter().is_some()
    }
}

/// `value` as one word, which is 0 for one that is not known.
fn pack(value: Source) -> u32 {
    let (kind, number) = match value {
        Source::Unknown => (0, 0),
        Source::Parameter(i) => (1, i.into()),
        Source::Cursor(i) => (2, i.into()),
        Source::Address => (3, 0),
        Source::Bytes => (4, 0),
        Source::Scalar => (5, 0),
        Source::Null => (6, 0),
        Source::Frame(at) => (7, at as u16),
    };
    kind << 16 | u32::from(number)
}

fn unpack(word: u32) -> Source {
    match word >> 16 {
        1 => Source::Parameter(word as u8),
        2 => Source::Cursor(word as u8),
        3 => Source::Address,
        4 => Source::Bytes,
        5 => Source::Scalar,
        6 => Source::Null,
        7 => Source::Frame(word as i16),
        _ => Source::Unknown,
    }
}

#[derive(Debug, Default)]
struct State {
    /// What each register holds (`Held`): the value (`pack`), and `may`,
    /// `late` and `back` from the low byte up. Two paths meet at every
    /// branch, and these meet without one.
    values: [u32; REGISTERS],
    masks: [u32; REGISTERS],
    /// Whole words, sorted by their offset from the stack pointer at entry.
    slots: SmallVec<[(i16, Held); 8]>,
    /// Some code has an address in the frame, from this offset on.
    exposed: Option<i16>,
    /// The parameters that a test found to be zero on every path to here.
    /// What is done with them there, say a call that passes one on as its
    /// null pointer, tells nothing of their type.
    zero: u8,
}

impl State {
    fn enter(&mut self, isa: &Isa) {
        *self = Self::default();
        for i in 0..isa.params as u8 {
            let held = Held {
                may: 1 << i,
                ..Held::of(Source::Parameter(i))
            };
            self.put(i, held);
        }
        self.put(isa.sp, Held::of(Source::Frame(0)));
    }

    fn get(&self, reg: u8) -> Held {
        let [may, late, back, _] = self.masks[usize::from(reg)].to_le_bytes();
        Held {
            value: unpack(self.values[usize::from(reg)]),
            may,
            late,
            back,
        }
    }

    fn put(&mut self, reg: u8, held: Held) {
        self.values[usize::from(reg)] = pack(held.value);
        self.masks[usize::from(reg)] = u32::from_le_bytes([held.may, held.late, held.back, 0]);
    }

    /// Become `other`, in the memory this state has.
    fn copy(&mut self, other: &Self) {
        self.values = other.values;
        self.masks = other.masks;
        self.slots.clear();
        self.slots.extend_from_slice(&other.slots);
        self.exposed = other.exposed;
        self.zero = other.zero;
    }

    /// Meet `other` in place (`Held::meet`), and whether that changed this
    /// state.
    fn join(&mut self, other: &Self) -> Option<bool> {
        let mut news = 0;
        for (mine, &theirs) in self.values.iter_mut().zip(&other.values) {
            let met = if *mine == theirs { theirs } else { 0 };
            news |= *mine ^ met;
            *mine = met;
        }
        for (mine, &theirs) in self.masks.iter_mut().zip(&other.masks) {
            news |= theirs & !*mine;
            *mine |= theirs;
        }
        let mut changed = news != 0;
        let mut meet = |mine: &mut Held, theirs: Held| {
            let met = mine.meet(theirs);
            changed |= met != *mine;
            *mine = met;
        };
        // A slot that only one path wrote holds what that path put there.
        for (at, held) in &mut self.slots {
            let theirs = other.slots.binary_search_by_key(at, |slot| slot.0);
            meet(held, theirs.map_or(Held::default(), |i| other.slots[i].1));
        }
        for &(at, held) in &other.slots {
            if let Err(i) = self.slots.binary_search_by_key(&at, |slot| slot.0) {
                if self.slots.len() >= SLOTS {
                    return None;
                }
                self.slots.insert(i, (at, held.meet(Held::default())));
                changed = true;
            }
        }
        let exposed = self.exposed;
        self.exposed = match (exposed, other.exposed) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let zero = self.zero;
        self.zero &= other.zero;
        Some(changed || self.exposed != exposed || self.zero != zero)
    }
}

/// What a body, and after `solve` all it calls, does with its parameters.
#[derive(Clone, Copy, Debug)]
struct Row {
    facts: [u8; PARAMS],
    /// The level of each parameter (`widths`).
    low: [u8; PARAMS],
    /// The level of what is read of it where a callee may have left it, and
    /// where one may have returned it (`Held`).
    late: [u8; PARAMS],
    back: [u8; PARAMS],
    /// The parameters whose low 8 or 16 bits some store writes.
    stored: u8,
    /// Parameters passed in a gap in some call's argument registers.
    /// This prevents a width claim but does not make the register a read.
    blocked: u8,
    /// The parameters whose alignment the body looks at.
    aligned: u8,
    /// The argument registers that may hold their own parameter at the end.
    kept: u8,
    /// The parameters that may be in another register of a result there.
    returned: u8,
    /// The body reads the words above its entry stack pointer.
    stack: bool,
    /// Every path of the body was seen.
    whole: bool,
    /// The body does not return to the instruction after the call.
    strays: bool,
}

impl Row {
    const NOTHING: Self = Self {
        facts: [0; PARAMS],
        low: [0; PARAMS],
        late: [0; PARAMS],
        back: [0; PARAMS],
        stored: 0,
        blocked: 0,
        aligned: 0,
        kept: 0,
        returned: 0,
        stack: false,
        whole: true,
        strays: false,
    };
    /// A body that was not read to its end.
    const UNSEEN: Self = Self {
        low: [WHOLE; PARAMS],
        kept: u8::MAX,
        returned: u8::MAX,
        stack: true,
        whole: false,
        ..Self::NOTHING
    };

    fn record(&mut self, value: Source, fact: u8) {
        if let Some(i) = value.parameter() {
            self.facts[i] |= READ | fact;
        }
    }

    /// `level` bits of `held` are read.
    fn raise(&mut self, held: Held, level: u8) {
        if held.all() == 0 {
            return;
        }
        for i in bits(held.may) {
            self.low[i] = self.low[i].max(level);
        }
        for i in bits(held.late) {
            self.late[i] = self.late[i].max(level);
        }
        for i in bits(held.back) {
            self.back[i] = self.back[i].max(level);
        }
    }

    fn pointers(&self) -> u16 {
        let mut answer = 0;
        for (i, &facts) in self.facts.iter().enumerate() {
            if facts & ACROSS != 0 && facts & POINTER != 0 && !conflict(facts) {
                answer |= 1 << i;
                if facts & BYTE != 0 {
                    answer |= 1 << (i + 8);
                }
            }
        }
        answer
    }

    fn widths(&self, isa: &Isa) -> u16 {
        // A level also counts the reads of what may only have been left in a
        // register. So something must have seen the parameter for certain: a
        // narrow store of it, or with moves of 32 bits any read.
        let (shown, most) = if isa.one_move {
            (self.stored, level(2))
        } else {
            let read = (0..PARAMS).filter(|&i| self.facts[i] != 0);
            (read.fold(0, |read, i| read | 1 << i), level(4))
        };
        bits(shown & !self.blocked)
            .filter(|&i| self.low[i] <= most)
            .fold(0, |answer, i| answer | u16::from(self.low[i]) << (2 * i))
    }
}

fn bits(mut set: u8) -> impl Iterator<Item = usize> {
    std::iter::from_fn(move || {
        let i = set.trailing_zeros() as usize;
        set &= set.wrapping_sub(1);
        (i < PARAMS).then_some(i)
    })
}

/// The start of a function, with bit 0 set for Thumb as in a code pointer.
fn start(address: u64, mode: ArmMode) -> u64 {
    address | u64::from(mode == ArmMode::Thumb)
}

#[derive(Clone, Copy, Debug)]
struct Call {
    target: u64,
    args: [Held; PARAMS],
    /// The arguments that hold something of a parameter.
    held: u8,
    /// The parameters in the words that are stack arguments, if the callee
    /// has any.
    stacked: u8,
}

#[derive(Debug)]
struct Edge {
    caller: u32,
    callee: u32,
    args: [Held; PARAMS],
    held: u8,
    stacked: u8,
}

/// How an instruction leaves the straight line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Flow {
    Next,
    Branch(u64),
    Call(u64, ArmMode),
    /// A call or a jump through a register or a loaded word.
    CallUnknown,
    JumpUnknown,
    /// An instruction can change the byte order of later accesses.
    SetEndian,
    /// A jump through the word at a fixed address.
    JumpThrough(u64),
    Return,
    /// A jump through `Walk::table`.
    Table,
    Trap,
}

/// `rows` entries from `address` on: the distance of a target from there in
/// halfwords, a whole address, or the branches of a list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Table {
    address: u64,
    rows: u32,
    entry: Entry,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    Halfwords(u8),
    Address,
    Branch,
    /// A64: a number of `size` bytes, shifted, from `base`.
    Relative {
        size: u8,
        signed: bool,
        base: u64,
        shift: u8,
    },
}

/// What the straight line knows of a register, for a switch: an address, a
/// row of the table at one, or where such a row leads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Known {
    Address(u64),
    Row {
        table: u64,
        rows: u32,
        size: u8,
        signed: bool,
    },
    Target(Table),
}

/// What a prototype says of the argument registers.
#[derive(Clone, Debug)]
struct Prototype {
    /// The use and the level of each position, or of none where the
    /// positions cannot be read from it.
    kinds: SmallVec<[(u8, u8); 4]>,
    /// Whether the positions after `kinds` may be arguments too.
    open: bool,
    returns: bool,
}

/// The walk reads little-endian instructions, words and stack slots.
/// Reject incompatible ELF images before reading their call destinations.
pub(in crate::decompile) fn supported(image: &Image) -> bool {
    image.arm_call_layout()
}

/// Only exchanging buffers holds the image lock. Concurrent walks can
/// borrow a cold workspace without waiting for another query to finish.
#[derive(Debug, Default)]
pub(in crate::decompile) struct Cache(Mutex<Option<Box<Evidence>>>);

impl Cache {
    pub(in crate::decompile) fn answer(
        &self,
        callees: &dyn CalleeSource,
        image: &Image,
        calls: &Arm32Calls,
        start: u64,
    ) -> (u16, u16) {
        let lock = || {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
        };
        let mut evidence = lock().take().unwrap_or_default();
        let answer = evidence.answer(callees, image, calls, start);
        let mut slot = lock();
        if slot
            .as_ref()
            .is_none_or(|old| old.rows.len() < evidence.rows.len())
        {
            let old = slot.replace(evidence);
            drop(slot);
            drop(old);
        }
        answer
    }
}

/// The answers of one image, for the functions asked so far and all they
/// call. All keys are addresses taken from input, so hash them randomly.
#[derive(Debug, Default)]
struct Evidence {
    rows: HashMap<u64, Settled>,
    /// Number of direct calls in the retained bodies, counted once each.
    edges: usize,
    prototypes: HashMap<u64, Option<Arc<Prototype>>>,
    /// Whether a well-known name says a call target does not return.
    ends: HashMap<u64, bool>,
    graph: Graph,
}

/// The bodies one question reads and the calls between them. The buffers
/// serve the next question too.
#[derive(Debug, Default)]
struct Graph {
    entries: Vec<u64>,
    index: HashMap<u64, u32>,
    rows: Vec<Row>,
    edges: Vec<Edge>,
    blocks: Blocks,
}

impl Graph {
    /// A buffer that grew past this many items is not kept.
    const KEPT: usize = 256;

    fn clear(&mut self) {
        fn empty<T>(items: &mut Vec<T>) {
            items.clear();
            items.shrink_to(Graph::KEPT);
        }
        empty(&mut self.entries);
        empty(&mut self.rows);
        empty(&mut self.edges);
        empty(&mut self.blocks.list);
        self.blocks.states.truncate(Self::KEPT);
        if self.index.capacity() > 2 * Self::KEPT {
            self.index = HashMap::default();
        }
        self.index.clear();
    }
}

/// A row as it is kept, with each level in four bits.
#[derive(Clone, Copy, Debug)]
struct Settled {
    facts: [u8; PARAMS],
    low: u32,
    stored: u8,
    blocked: u8,
    kept: u8,
    returned: u8,
    /// `stack`, `whole` and `strays`.
    flags: u8,
}

impl From<Row> for Settled {
    fn from(row: Row) -> Self {
        let low = row.low.iter().rev();
        Self {
            facts: row.facts,
            low: low.fold(0, |low, &level| low << 4 | u32::from(level)),
            stored: row.stored,
            blocked: row.blocked,
            kept: row.kept,
            returned: row.returned,
            flags: u8::from(row.stack) | u8::from(row.whole) << 1 | u8::from(row.strays) << 2,
        }
    }
}

impl From<Settled> for Row {
    fn from(row: Settled) -> Self {
        Self {
            facts: row.facts,
            low: std::array::from_fn(|i| (row.low >> (4 * i) & 15) as u8),
            stored: row.stored,
            blocked: row.blocked,
            kept: row.kept,
            returned: row.returned,
            stack: row.flags & 1 != 0,
            whole: row.flags & 2 != 0,
            strays: row.flags & 4 != 0,
            ..Self::NOTHING
        }
    }
}

impl Evidence {
    /// `CalleeSource::call_pointers` and `CalleeSource::call_widths` of the
    /// function at `start`, whose bit 0 is set for Thumb.
    fn answer(
        &mut self,
        callees: &dyn CalleeSource,
        image: &Image,
        calls: &Arm32Calls,
        start: u64,
    ) -> (u16, u16) {
        if calls.len() > Arm32Calls::MAX_ARGUMENT_STARTS {
            return (0, 0);
        }
        // No ARM32 image has prototypes.
        let (isa, callees) = match (image.info.architecture.as_str(), &*image.info.format) {
            ("arm", _) => (&ARM32, None),
            (_, "macho") => (&A64_APPLE, Some(callees)),
            _ => (&A64, Some(callees)),
        };
        if !self.rows.contains_key(&start) {
            let read = |address, buffer: &mut [u8], table: bool| {
                if !table {
                    return image
                        .read_code_into(address, buffer)
                        .map_or(0, |bytes| bytes.len());
                }
                if isa.word == 4 {
                    return image
                        .read_static_arm32_dispatch(address, buffer)
                        .map_or(0, |()| buffer.len());
                }
                let Ok((_, bytes)) = image.read_static_dispatch_table(address, buffer.len()) else {
                    return 0;
                };
                if bytes.len() != buffer.len() {
                    return 0;
                }
                buffer.copy_from_slice(&bytes);
                bytes.len()
            };
            // The evidence a graph of the image has that a call does not
            // return, when that evidence is a name.
            let current = crate::decompile::callee_reads::analyzes_as_current();
            let ends = |target| crate::analysis::has_noreturn_name(image, target, current);
            let settled = self.explore(isa, callees, &read, calls, &ends, start);
            if image.capture_failure().is_some() {
                // Rows cut short by a failed read are not kept.
                self.rows.clear();
                self.edges = 0;
                return (0, 0);
            }
            if settled.is_none() {
                return (0, 0);
            }
        }
        let row = Row::from(self.rows[&start]);
        (row.pointers(), row.widths(isa))
    }

    /// Read the body at `start` and every body it reaches through calls that
    /// no earlier question read, and settle them. A cancelled question keeps
    /// nothing.
    fn explore(
        &mut self,
        isa: &'static Isa,
        callees: Option<&dyn CalleeSource>,
        read: &dyn Fn(u64, &mut [u8], bool) -> usize,
        called: &Arm32Calls,
        ends: &dyn Fn(u64) -> bool,
        start: u64,
    ) -> Option<()> {
        let mut graph = std::mem::take(&mut self.graph);
        let settled = self.settle(isa, callees, read, called, ends, start, &mut graph);
        graph.clear();
        self.graph = graph;
        settled
    }

    fn settle(
        &mut self,
        isa: &'static Isa,
        callees: Option<&dyn CalleeSource>,
        read: &dyn Fn(u64, &mut [u8], bool) -> usize,
        called: &Arm32Calls,
        ends: &dyn Fn(u64) -> bool,
        start: u64,
        graph: &mut Graph,
    ) -> Option<()> {
        let Graph {
            entries,
            index,
            rows,
            edges,
            blocks,
        } = graph;
        entries.push(start);
        index.insert(start, 0);
        let mut walk = Walk {
            isa,
            callees,
            prototypes: &mut self.prototypes,
            ends: (ends, &mut self.ends),
            called,
            end: u64::MAX,
            code: Code {
                read,
                at: 0,
                len: 0,
                bytes: [0; WINDOW],
            },
            state: State::default(),
            row: Row::NOTHING,
            calls: Vec::new(),
            conditional: false,
            literals: SmallVec::new(),
            lowest: u64::MAX,
            compared: None,
            bound: None,
            split: None,
            table: None,
            known: SmallVec::new(),
        };
        let mut bodies = 0;
        while let Some(&entry) = entries.get(rows.len()) {
            if let Some(&row) = self.rows.get(&entry) {
                rows.push(row.into());
                continue;
            }
            if cancel::requested() {
                return None;
            }
            bodies += 1;
            let caller = rows.len() as u32;
            walk.calls.clear();
            blocks.list.clear();
            let row = if walk.body(entry, blocks).is_some() {
                walk.row
            } else {
                walk.calls.clear();
                Row::UNSEEN
            };
            if edges.len() + walk.calls.len() > MAX_EDGES {
                return None;
            }
            rows.push(row);
            for call in &walk.calls {
                let callee = *index.entry(call.target).or_insert_with(|| {
                    entries.push(call.target);
                    entries.len() as u32 - 1
                });
                edges.push(Edge {
                    caller,
                    callee,
                    args: call.args,
                    held: call.held,
                    stacked: call.stacked,
                });
            }
        }
        if cancel::requested() {
            return None;
        }
        if self.edges + edges.len() > MAX_EDGES || self.rows.len() + bodies > MAX_RETAINED {
            // The cached bodies are closed under calls. Count their edges
            // only once, even when many paths reach the same callee. If the
            // cache is full, retry without it before declining a question.
            self.rows.clear();
            self.edges = 0;
            if bodies != rows.len() {
                graph.clear();
                return self.settle(isa, callees, read, called, ends, start, graph);
            }
        }
        solve(rows, edges, bodies);
        self.edges += edges.len();
        // In a sweep, which takes callees first, the others were known.
        let new = if bodies == 1 { 1 } else { rows.len() };
        for (&entry, &row) in entries.iter().zip(&*rows).take(new) {
            self.rows.insert(entry, row.into());
        }
        Some(())
    }
}

/// The least fixed point of what the callees of each row do with what it
/// hands them. A cycle with no witness contributes nothing. Every callee of
/// a row is a row, so the result is final. `bodies` of the rows, the first
/// among them, are not settled yet.
fn solve(rows: &mut [Row], edges: &[Edge], bodies: usize) {
    // After a callee that does not come back, nothing that was read as code
    // need be any.
    for edge in edges {
        if rows[edge.callee as usize].strays {
            // Its own return may also stray. Keep that observation for
            // its callers, regardless of the order we visit these edges.
            let caller = &mut rows[edge.caller as usize];
            *caller = Row {
                strays: caller.strays,
                ..Row::UNSEEN
            };
        }
    }
    for edge in edges {
        let callee = rows[edge.callee as usize];
        let caller = &mut rows[edge.caller as usize];
        if callee.stack {
            for i in bits(edge.stacked) {
                caller.low[i] = WHOLE;
            }
        }
        // What the body reads after the call is the parameter, if the
        // callee left it or returned it.
        for i in bits(edge.held) {
            let held = edge.args[i];
            if callee.kept >> i & 1 != 0 {
                for p in bits(held.all()) {
                    caller.low[p] = caller.low[p].max(caller.late[p]);
                }
            }
            if callee.returned >> i & 1 != 0 {
                for p in bits(held.all()) {
                    caller.low[p] = caller.low[p].max(caller.back[p]);
                }
            }
        }
    }
    // With every callee settled, each call is looked at once.
    if bodies == 1 && edges.iter().all(|edge| edge.callee != 0) {
        for edge in edges {
            hand(rows, edge);
        }
        fill_gaps(rows, edges);
        return;
    }
    // The edges into each row.
    let mut to = vec![0u32; rows.len() + 1];
    for edge in edges {
        to[edge.callee as usize + 1] += 1;
    }
    for i in 1..to.len() {
        to[i] += to[i - 1];
    }
    let mut next = to.clone();
    let mut into = vec![0u32; edges.len()];
    for (i, edge) in edges.iter().enumerate() {
        let at = &mut next[edge.callee as usize];
        into[*at as usize] = i as u32;
        *at += 1;
    }
    raise(rows, edges, &into, &to, (0..rows.len() as u32).collect());
    let gaps = fill_gaps(rows, edges);
    raise(rows, edges, &into, &to, gaps);
}

/// A callee that reads a later register but not this one has a gap in its
/// arguments there. The text shows the register as an argument, and nothing
/// says how wide that argument is. Keep this separate from actual reads:
/// a gap in one call must not open or close another according to which
/// callee was settled first. The callers that this changed.
fn fill_gaps(rows: &mut [Row], edges: &[Edge]) -> Vec<u32> {
    let mut gaps = Vec::new();
    for edge in edges {
        let low = rows[edge.callee as usize].low;
        let read = low.iter().rposition(|&level| level != 0).unwrap_or(0);
        for i in (0..read).filter(|&i| low[i] == 0) {
            let caller = &mut rows[edge.caller as usize];
            let before = caller.blocked;
            caller.blocked |= edge.args[i].all();
            if caller.blocked != before {
                gaps.push(edge.caller);
            }
        }
    }
    gaps
}

/// Pass what the callee of `edge` does with its parameters to the caller,
/// and say whether that was news. A body that was not seen whole says
/// nothing.
fn hand(rows: &mut [Row], edge: &Edge) -> bool {
    let Row {
        facts,
        low,
        stored,
        blocked,
        ..
    } = rows[edge.callee as usize];
    let caller = &mut rows[edge.caller as usize];
    if !caller.whole {
        return false;
    }
    let before = (caller.facts, caller.low, caller.stored, caller.blocked);
    for i in bits(edge.held) {
        let held = edge.args[i];
        match held.value {
            Source::Parameter(p) if facts[i] != 0 => {
                let across = if facts[i] & POINTER != 0 { ACROSS } else { 0 };
                caller.facts[usize::from(p)] |= facts[i] | across;
            }
            // Bytes there need not be bytes here.
            Source::Cursor(p) => {
                caller.facts[usize::from(p)] |= facts[i] & (CONFLICT | OTHER);
            }
            _ => {}
        }
        // A later call can consume the preceding call's result, or an
        // argument it left alone. Both veto an unsafe narrowing.
        for p in bits(held.all()) {
            caller.low[p] = caller.low[p].max(low[i]);
        }
        if stored >> i & 1 != 0 {
            caller.stored |= held.may;
        }
        if blocked >> i & 1 != 0 {
            caller.blocked |= held.may;
        }
    }
    before != (caller.facts, caller.low, caller.stored, caller.blocked)
}

/// Pass what the rows in `queue` do with their parameters to their callers,
/// and on. `into[to[j]..to[j + 1]]` are the edges that lead to the row `j`.
fn raise(rows: &mut [Row], edges: &[Edge], into: &[u32], to: &[u32], mut queue: Vec<u32>) {
    let mut queued = vec![false; rows.len()];
    queue.dedup();
    for &row in &queue {
        queued[row as usize] = true;
    }
    while let Some(callee) = queue.pop() {
        let j = callee as usize;
        queued[j] = false;
        for &edge in &into[to[j] as usize..to[j + 1] as usize] {
            let edge = &edges[edge as usize];
            if hand(rows, edge) && !std::mem::replace(&mut queued[edge.caller as usize], true) {
                queue.push(edge.caller);
            }
        }
    }
}

/// The code of the image, through one window.
struct Code<'a> {
    read: &'a dyn Fn(u64, &mut [u8], bool) -> usize,
    at: u64,
    len: usize,
    bytes: [u8; WINDOW],
}

impl Code<'_> {
    fn bytes<const N: usize>(&mut self, address: u64) -> Option<[u8; N]> {
        let inside = |at: u64, len: usize| {
            let offset = usize::try_from(address.checked_sub(at)?).ok()?;
            (offset.checked_add(N)? <= len).then_some(offset)
        };
        let offset = match inside(self.at, self.len) {
            Some(offset) => offset,
            None => {
                self.len = (self.read)(address, &mut self.bytes, false).min(WINDOW);
                self.at = address;
                inside(address, self.len)?
            }
        };
        self.bytes[offset..offset + N].try_into().ok()
    }

    fn half(&mut self, address: u64) -> Option<u16> {
        self.bytes(address).map(u16::from_le_bytes)
    }

    fn word(&mut self, address: u64) -> Option<u32> {
        self.bytes(address).map(u32::from_le_bytes)
    }
}

/// The address an access goes to, beside its base register.
#[derive(Clone, Copy, Debug)]
enum Offset {
    Fixed(i32),
    /// Another register, scaled by the size of an element or not.
    Index(u8, bool),
    /// The low 32 bits of another register, a number.
    Word(u8),
}

struct Walk<'a> {
    isa: &'static Isa,
    callees: Option<&'a dyn CalleeSource>,
    prototypes: &'a mut HashMap<u64, Option<Arc<Prototype>>>,
    /// Whether a name says a call target does not return, and the answers
    /// so far.
    ends: (&'a dyn Fn(u64) -> bool, &'a mut HashMap<u64, bool>),
    /// The addresses the direct calls of the image enter.
    called: &'a Arm32Calls,
    /// The next of them after the entry of the body.
    end: u64,
    code: Code<'a>,
    state: State,
    row: Row,
    calls: Vec<Call>,
    /// The instruction at hand may not run.
    conditional: bool,
    /// Words the body loads from its own code.
    literals: SmallVec<[(u64, u32); 16]>,
    /// The lowest of their addresses.
    lowest: u64,
    /// The register and the number of the last comparison, what the branch
    /// after it left of that: the rows of a table, and the registers set to
    /// an address or what is made of one. Known in a straight line only.
    /// The last flag says the comparison read the full register.
    compared: Option<(u8, u32, bool)>,
    bound: Option<(u8, u32, bool)>,
    known: SmallVec<[(u8, Known); 4]>,
    /// The parameter that the branch or call at hand depends on being zero or
    /// not, and whether it is zero where that is taken.
    split: Option<(u8, bool)>,
    /// The switch at hand.
    table: Option<Table>,
}

impl Walk<'_> {
    fn get(&self, reg: u8) -> Held {
        self.state.get(reg)
    }

    /// `held` is the new content of `reg`.
    fn assign(&mut self, reg: u8, mut held: Held) {
        for known in [&mut self.compared, &mut self.bound] {
            if known.is_some_and(|known| known.0 == reg) {
                *known = None;
            }
        }
        if !self.known.is_empty() {
            self.known.retain(|known| known.0 != reg);
        }
        if self.conditional {
            held = held.meet(self.get(reg));
        }
        // `linked` asks whether LR was computed.
        if reg == self.isa.link {
            held.value = Source::Bytes;
        }
        self.state.put(reg, held);
        if reg == self.isa.sp && !matches!(held.value, Source::Frame(_)) {
            self.escaped();
        }
    }

    /// What was known in the straight line before this point.
    fn forget(&mut self) {
        (self.compared, self.bound) = (None, None);
        self.known.clear();
    }

    /// `reg` was just set to `what`.
    fn note(&mut self, reg: u8, what: Known) {
        if !self.conditional {
            self.known.push((reg, what));
        }
    }

    fn known(&self, reg: u8) -> Option<Known> {
        let mut known = self.known.iter();
        known.find(|known| known.0 == reg).map(|known| known.1)
    }

    /// The body reads `len` bytes of its code at `at` as data.
    fn data(&mut self, at: u64, len: u32) {
        self.literals.push((at, len));
        self.lowest = self.lowest.min(at);
    }

    fn switch(&mut self, table: Table) -> Flow {
        self.table = Some(table);
        Flow::Table
    }

    /// The rows of a table that `reg`, a bounded number, selects from.
    fn bounded(&self, reg: u8) -> Option<u32> {
        self.bound
            .filter(|&(bounded, rows, _)| bounded == reg && (1..=ROWS).contains(&rows))
            .map(|(_, rows, _)| rows)
    }

    fn set(&mut self, reg: u8, value: Source) {
        self.assign(reg, Held::of(value));
    }

    /// Any slot may be read or change from here on.
    #[cold]
    fn escaped(&mut self) {
        for (_, held) in std::mem::take(&mut self.state.slots) {
            self.row.raise(held, WHOLE);
        }
        self.state.exposed = Some(i16::MIN);
    }

    /// Other code has the frame address `at`. An object extends upward from
    /// its address, so the slots below are not part of it.
    fn expose(&mut self, at: i16) {
        let from = self.state.slots.partition_point(|slot| slot.0 < at);
        for (_, held) in self.state.slots.drain(from..) {
            self.row.raise(held, WHOLE);
        }
        self.state.exposed = Some(self.state.exposed.map_or(at, |known| known.min(at)));
    }

    /// The branch at hand is taken where `reg`, all of it, is zero, or
    /// where it is not.
    fn tests_zero(&mut self, reg: u8, taken: bool) {
        if let Source::Parameter(i) = self.get(reg).value {
            self.split = Some((i, taken));
        }
    }

    /// Whether `value` is made of a parameter that is zero here.
    fn is_zero(&self, value: Source) -> bool {
        value
            .parameter()
            .is_some_and(|i| self.state.zero >> i & 1 != 0)
    }

    fn record(&mut self, value: Source, fact: u8) {
        if !self.is_zero(value) {
            self.row.record(value, fact);
        }
    }

    /// A use of the whole register that says `fact` of its value.
    fn read(&mut self, reg: u8, fact: u8) {
        let held = self.get(reg);
        self.record(held.value, fact);
        self.row.raise(held, WHOLE);
        if matches!(held.value, Source::Frame(_)) {
            self.escaped();
        }
    }

    /// A use of the low `count` bits of the register as a number.
    fn low(&mut self, reg: u8, count: u32) {
        let held = self.get(reg);
        self.record(held.value, CONFLICT);
        self.row.raise(held, level(count.div_ceil(8) as usize));
        if matches!(held.value, Source::Frame(_)) {
            self.escaped();
        }
    }

    /// A copy of the whole register.
    fn copy(&mut self, to: u8, from: u8) {
        let mut held = self.get(from);
        self.record(held.value, 0);
        if !self.isa.one_move {
            self.row.raise(held, WHOLE);
            held = Held::of(held.value);
        }
        self.assign(to, held);
    }

    fn constant(&mut self, to: u8, value: u32) {
        self.set(
            to,
            match value {
                0 => Source::Null,
                _ if u64::from(value) < FIELD => Source::Scalar,
                // An address of the image or of a device, or a large number.
                _ => Source::Address,
            },
        );
    }

    /// `to = from + by`.
    fn add(&mut self, to: u8, from: u8, by: i32) {
        let held = self.get(from);
        let value = match held.value {
            Source::Frame(at) => {
                let at = i16::try_from(by).ok().and_then(|by| at.checked_add(by));
                if at.is_none() {
                    self.escaped();
                }
                at.map_or(Source::Unknown, Source::Frame)
            }
            value => {
                self.record(value, 0);
                self.row.raise(held, WHOLE);
                cursor(value)
            }
        };
        self.set(to, value);
    }

    /// `to = a + b`, `b` scaled or not. Either term may be the address, and
    /// only a number in the other tells which.
    fn sum(&mut self, to: u8, a: u8, b: u8, scaled: bool) {
        let (left, right) = (self.get(a).value, self.get(b).value);
        self.read(a, 0);
        self.read(b, if scaled { CONFLICT } else { 0 });
        let number = |value| matches!(value, Source::Scalar | Source::Null);
        self.set(
            to,
            if scaled || number(right) {
                cursor(left)
            } else if number(left) {
                cursor(right)
            } else {
                Source::Unknown
            },
        );
    }

    /// `to = from & mask`, or a test of those bits.
    fn mask(&mut self, to: Option<u8>, from: u8, mask: u32) {
        let aligned = |mask| matches!(mask, 3 | 7 | 15 | 31 | 63);
        if aligned(mask) || aligned(!mask) {
            let held = self.get(from);
            self.record(held.value, 0);
            self.looks_at_alignment(from);
            let low = if aligned(mask) { 1 } else { WHOLE };
            self.row.raise(held, low);
            if matches!(held.value, Source::Frame(_)) {
                self.escaped();
            }
        } else {
            self.field(from, 32 - mask.leading_zeros());
        }
        if let Some(to) = to {
            let value = if mask >> 16 == 0 {
                Source::Scalar
            } else {
                Source::Unknown
            };
            self.set(to, value);
        }
    }

    fn looks_at_alignment(&mut self, from: u8) {
        if let Some(i) = self.get(from).value.parameter() {
            self.row.aligned |= 1 << i;
        }
    }

    /// The low `count` bits are taken out. Where the caller extends, all of
    /// 8 or 16 bits is the extension of a value that did not arrive
    /// extended.
    fn field(&mut self, from: u8, count: u32) {
        let extends = self.isa.extended && matches!(count, 8 | 16);
        self.low(from, if extends { 32 } else { count });
    }

    /// Numbers are read whole and a number is written.
    fn number(&mut self, to: Option<u8>, reads: &[u8]) {
        for &reg in reads {
            self.read(reg, CONFLICT);
        }
        if let Some(to) = to {
            self.set(to, Source::Scalar);
        }
    }

    /// The evidence of an access of `width` bytes, and the frame offset it
    /// goes to. `walks` is whether it moves its base register.
    fn access(&mut self, base: u8, offset: Offset, width: u8, walks: bool) -> Option<i16> {
        let held = self.get(base);
        let wide = |fact| if width == 1 { fact } else { OTHER };
        match offset {
            Offset::Fixed(by) => {
                if let Source::Frame(at) = held.value {
                    let at = i16::try_from(by).ok().and_then(|by| at.checked_add(by));
                    if at.is_none() {
                        self.escaped();
                    }
                    return at;
                }
                // One byte at a distance is as well a field of an object.
                let walks = walks || by == 0 || matches!(held.value, Source::Cursor(_));
                self.record(held.value, wide(if walks { BYTE } else { ADDRESS }));
            }
            Offset::Word(index) => {
                self.record(held.value, wide(BYTE));
                self.low(index, 32);
                if matches!(held.value, Source::Frame(_)) {
                    self.escaped();
                }
            }
            Offset::Index(index, scaled) => {
                let other = self.get(index);
                let role = |of| match of {
                    Source::Scalar | Source::Null => wide(BYTE),
                    Source::Address | Source::Frame(_) => CONFLICT,
                    _ => 0,
                };
                if scaled {
                    self.record(held.value, wide(ADDRESS));
                    self.record(other.value, CONFLICT);
                } else {
                    self.record(held.value, role(other.value));
                    self.record(other.value, role(held.value));
                }
                self.row.raise(other, WHOLE);
                if matches!(held.value, Source::Frame(_)) || matches!(other.value, Source::Frame(_))
                {
                    self.escaped();
                }
            }
        }
        self.row.raise(held, WHOLE);
        None
    }

    /// `to` is loaded from the frame slot `at`, or from elsewhere.
    fn loaded(&mut self, to: u8, at: Option<i16>, width: u8) {
        let word = self.isa.word;
        let mut held = Held::of(if width < word {
            Source::Scalar
        } else {
            Source::Unknown
        });
        if let Some(at) = at {
            for i in 0..self.state.slots.len() {
                let (start, slot) = self.state.slots[i];
                if start == at && width == word {
                    self.record(slot.value, 0);
                    held = slot;
                } else if overlaps(start, word, at, width) {
                    self.record(slot.value, CONFLICT);
                    let low = if start == at {
                        level(width.into())
                    } else {
                        WHOLE
                    };
                    self.row.raise(slot, low);
                }
            }
        }
        if at.is_some_and(|at| at >= 0) {
            self.row.stack = true;
        }
        self.assign(to, held);
        if to == self.isa.link {
            let mut held = self.get(to);
            held.value = Source::Unknown;
            self.state.put(to, held);
        }
    }

    /// The body returns through LR. One that computed it goes somewhere else
    /// than after the call, as the helpers do that read a table there.
    fn linked(&mut self) {
        self.row.strays |= self.get(self.isa.link).value == Source::Bytes;
    }

    /// `from` is stored to the frame slot `at`, or elsewhere.
    fn stored(&mut self, from: u8, at: Option<i16>, width: u8) {
        let held = self.get(from);
        if width < self.isa.word {
            self.record(held.value, CONFLICT);
            self.row.raise(held, level(width.into()));
            self.row.stored |= held.may;
        } else {
            self.record(held.value, 0);
            self.row.raise(held, WHOLE);
        }
        if let Some(at) = at {
            self.put(at, width, held);
        } else if let Source::Frame(at) = held.value {
            self.expose(at);
        }
    }

    /// The frame word `at` holds `held`, or nothing known when only a part
    /// of it was written.
    fn put(&mut self, at: i16, width: u8, held: Held) {
        let (conditional, word) = (self.conditional, self.isa.word);
        self.state.slots.retain(|slot| {
            if overlaps(slot.0, word, at, width) {
                // An overlapping partial store leaves some of the old
                // bits. A later word load can still read those bits.
                slot.1.value = Source::Unknown;
                conditional
                    || at > slot.0
                    || i32::from(at) + i32::from(width) < i32::from(slot.0) + i32::from(word)
            } else {
                true
            }
        });
        if width != word || !held.holds() && !matches!(held.value, Source::Frame(_)) {
            return;
        }
        let private = self.state.exposed.is_none_or(|from| at < from);
        if conditional || !private || self.state.slots.len() >= SLOTS {
            self.row.raise(held, WHOLE);
            return;
        }
        let i = self.state.slots.partition_point(|slot| slot.0 < at);
        self.state.slots.insert(i, (at, held));
    }

    /// Hand the argument registers to a function of the image, to one with a
    /// prototype, or to code that is not known. Whether it returns.
    fn enter(&mut self, target: Option<u64>) -> Option<bool> {
        let before = self.conditional.then(|| {
            let mut before = State::default();
            before.copy(&self.state);
            before
        });
        let mut args = [Held::default(); PARAMS];
        let params = self.isa.params;
        let mut any = 0;
        for (i, arg) in args[..params].iter_mut().enumerate() {
            *arg = self.get(i as u8);
            if self.is_zero(arg.value) {
                arg.value = Source::Unknown;
            }
            any |= u8::from(arg.holds()) << i;
        }
        // A word the callee takes as a stack argument is read there.
        let stacked = match self.get(self.isa.sp).value {
            Source::Frame(sp) => self
                .state
                .slots
                .iter()
                .filter(|slot| (sp..sp.saturating_add(STACKED)).contains(&slot.0))
                .fold(0, |all, slot| all | slot.1.all()),
            _ => 0,
        };
        let prototype = target.and_then(|target| self.prototype(target));
        let local = target.is_some() && prototype.is_none();
        // A callee whose name says it does not return ends the path, as it
        // ends it in the graph of the function. A body of the image has no
        // prototype to say so.
        let mut returns = !target.is_some_and(|target| self.ends(target));
        if let Some(prototype) = prototype {
            returns &= prototype.returns;
            for (i, held) in args.into_iter().enumerate() {
                let passed = held;
                if let Some(&(kind, level)) = prototype.kinds.get(i) {
                    let kind = match held.value {
                        Source::Cursor(_) => kind & (CONFLICT | OTHER),
                        _ => kind | ACROSS,
                    };
                    self.record(held.value, kind);
                    self.row.raise(passed, level);
                } else if prototype.open {
                    self.row.raise(passed, WHOLE);
                }
            }
            if prototype.open {
                for i in bits(stacked) {
                    self.row.low[i] = WHOLE;
                }
            }
        } else if let Some(target) = target {
            if self.calls.len() >= MAX_CALLS {
                return None;
            }
            self.calls.push(Call {
                target,
                args,
                held: any,
                stacked,
            });
        } else {
            for held in args {
                self.row.raise(held, WHOLE);
            }
            for i in bits(stacked) {
                self.row.low[i] = WHOLE;
            }
        }
        let frame = args
            .iter()
            .chain(self.state.slots.iter().map(|slot| &slot.1))
            .filter_map(|held| match held.value {
                Source::Frame(at) => Some(at),
                _ => None,
            })
            .min();
        if let Some(at) = frame {
            self.expose(at);
        }
        let all = bits(any).fold(0, |all, i| all | args[i].all());
        for (i, held) in args[..params].iter().enumerate() {
            let held = Held {
                late: if local { held.all() } else { 0 },
                back: if local && i < 2 { all } else { 0 },
                ..Held::default()
            };
            self.state.put(i as u8, held);
        }
        let (from, to) = (self.isa.scratch.start.into(), self.isa.scratch.end.into());
        self.state.values[from..to].fill(0);
        self.state.masks[from..to].fill(0);
        self.state.put(self.isa.link, Held::default());
        self.forget();
        if let Some(before) = before {
            self.state.join(&before)?;
            returns = true;
        }
        Some(returns)
    }

    /// Whether a well-known name says that the function at `target`, whose
    /// bit 0 is set for Thumb, does not return. Looked up once.
    fn ends(&mut self, target: u64) -> bool {
        let (named, known) = (self.ends.0, &mut *self.ends.1);
        if known.len() == MAX_RETAINED {
            known.clear();
        }
        *known
            .entry(target & !1)
            .or_insert_with(|| named(target & !1))
    }

    /// What the prototype of a call target says, looked up once.
    fn prototype(&mut self, target: u64) -> Option<Arc<Prototype>> {
        let callees = self.callees?;
        if self.prototypes.len() == MAX_RETAINED {
            self.prototypes.clear();
        }
        let known = self.prototypes.entry(target).or_insert_with(|| {
            let proto = callees.prototype(&Callee::Address(target))?;
            let Some(sig) = protos::by_row_id(protos::RowId(proto.row)) else {
                return Some(Arc::new(Prototype {
                    kinds: SmallVec::new(),
                    open: true,
                    returns: true,
                }));
            };
            let result = sig.return_type().resolved().kind();
            let mut open = sig.is_variadic()
                || sig.is_unprototyped()
                || matches!(result, TypeKind::Struct(_) | TypeKind::Union(_));
            let mut kinds = SmallVec::new();
            for param in sig.params().take(if open && !sig.is_variadic() {
                0
            } else {
                PARAMS
            }) {
                kinds.push(match param.ty.resolved().kind() {
                    TypeKind::Pointer { .. } => (pointer(param.ty).unwrap_or(CONFLICT), WHOLE),
                    TypeKind::Int(kind) if kind.bytes(DataModel::Lp64) <= 8 => {
                        (CONFLICT, level(kind.bytes(DataModel::Lp64).into()))
                    }
                    TypeKind::Bool => (CONFLICT, level(1)),
                    TypeKind::Enum(_) => (CONFLICT, level(4)),
                    // Another class of argument takes no such register, or
                    // more than one.
                    _ => {
                        open = true;
                        break;
                    }
                });
            }
            Some(Arc::new(Prototype {
                kinds,
                open,
                returns: sig.noreturn() != protos::NoReturn::Never,
            }))
        });
        known.clone()
    }

    /// The body ends here: in a return, or in a jump to another function.
    /// The caller finds the parameters that are in r0 to r3 there.
    fn leave(&mut self) {
        for i in 0..self.isa.params {
            let all = self.get(i as u8).all();
            self.row.kept |= all & 1 << i;
            if i < 2 {
                self.row.returned |= all & !(1 << i);
            }
        }
    }

    /// Jump to the function at `target`, or to one that is not known. The
    /// path that stays, when there is one, keeps its state.
    fn jump(&mut self, target: Option<u64>) -> Option<()> {
        self.leave();
        // A tail callee can return any argument it received, also through
        // another tail transfer. Do not narrow across that unknown result.
        for i in 0..self.isa.params {
            self.row.returned |= self.get(i as u8).all();
        }
        let stays = std::mem::take(&mut self.conditional).then(|| {
            let mut stays = State::default();
            stays.copy(&self.state);
            stays
        });
        self.enter(target)?;
        if let Some(state) = stays {
            self.state = state;
            self.conditional = true;
        }
        Some(())
    }

    /// Whether the stack and the saved registers are the caller's, as they
    /// are where a function jumps to another.
    fn restored(&self) -> bool {
        self.get(self.isa.sp).value == Source::Frame(0)
            && !self.isa.saved.clone().any(|reg| self.get(reg).holds())
    }

    /// Whether a branch to `target` is a tail call of the body at `entry`:
    /// it lies outside what can be this body, which ends where a direct call
    /// enters the next one. A jump to the entry is a loop.
    fn leaves(&self, target: u64, entry: u64) -> bool {
        (target < entry || target >= self.end) && self.restored()
    }

    /// Walk every path from `entry`, joining states where control is found
    /// to meet. An unknown instruction, an indirect jump that is neither a
    /// tail call nor a switch that can be read, or a bound that is reached
    /// leaves no row.
    fn body(&mut self, entry: u64, blocks: &mut Blocks) -> Option<()> {
        let mode = mode_of(entry);
        self.row = Row::NOTHING;
        // A window read for another body cannot choose which mapping wins
        // when an image has overlapping segments.
        self.code.len = 0;
        self.split = None;
        self.table = None;
        self.literals.clear();
        self.lowest = u64::MAX;
        self.state.enter(self.isa);
        self.end = self.called.after(entry & !1).unwrap_or(u64::MAX);
        blocks.merge(entry & !1, &self.state)?;
        let mut runs: SmallVec<[(u64, u64); 16]> = SmallVec::new();
        let mut steps = STEPS;
        while let Some(at) = blocks.list.iter().position(|block| block.due) {
            let mut pc = blocks.list[at].start;
            blocks.list[at].due = false;
            self.state.copy(blocks.state(at));
            self.forget();
            let (_, mut stop) = blocks.next(pc.checked_add(1)?);
            // The conditions an IT instruction gives the next ones.
            let mut predicated = 0u32;
            let from = pc;
            loop {
                steps = steps.checked_sub(1)?;
                self.conditional = predicated != 0;
                let step = self.step(pc, mode)?;
                if predicated != 0 && matches!(step.flow, Flow::Call(..) | Flow::CallUnknown) {
                    self.guard(predicated >> 4);
                }
                // ITSTATE shifts the T/E mask into the condition's low
                // bit. A call must be last in its IT block.
                predicated = if predicated & 7 == 0 {
                    step.it
                } else {
                    predicated & 0xe0 | (predicated << 1) & 0x1f
                };
                let next = pc.checked_add(u64::from(step.len))?;
                let conditional = self.conditional;
                let mut falls = conditional || step.flow == Flow::Next;
                let known = blocks.list.len();
                if step.flow != Flow::Next {
                    let (zero, split) = (self.state.zero, self.split.take());
                    if let Some((i, true)) = split {
                        self.state.zero |= 1 << i;
                    }
                    match step.flow {
                        Flow::Next | Flow::Trap => {}
                        Flow::Return => self.leave(),
                        Flow::Branch(target) => {
                            if self.leaves(target, entry & !1) {
                                self.jump(Some(start(target, mode)))?;
                            } else {
                                blocks.merge(target, &self.state)?;
                            }
                        }
                        Flow::Call(target, callee) => {
                            // Code that would run on into another function, or
                            // into its own data, calls one that does not return.
                            let inside = (entry & !1..self.end).contains(&next);
                            falls = self.enter(Some(start(target, callee)))?
                                && (inside || !self.called.called(next, mode))
                                && (next < self.lowest
                                    || !self.literals.iter().any(|word| word.0 == next));
                        }
                        Flow::CallUnknown => {
                            self.enter(None)?;
                            falls = true;
                        }
                        Flow::JumpThrough(slot) => {
                            if !self.restored() {
                                return None;
                            }
                            let mut bytes = [0u8; 4];
                            if !slot.is_multiple_of(4)
                                || (self.code.read)(slot, &mut bytes, true) != 4
                            {
                                return None;
                            }
                            let target = u64::from(u32::from_le_bytes(bytes));
                            if target & 3 == 2 {
                                return None;
                            }
                            self.jump(Some(target))?;
                        }
                        Flow::SetEndian => return None,
                        Flow::JumpUnknown => {
                            // A register jump can also be a switch. A64
                            // needs proof of the targets even with a
                            // restored stack.
                            if self.isa.word == 8 || !self.restored() {
                                return None;
                            }
                            self.jump(None)?;
                        }
                        Flow::Table => {
                            let table = self.table.take()?;
                            let size = match table.entry {
                                Entry::Halfwords(size) => size.into(),
                                Entry::Address => 4,
                                Entry::Branch => 0,
                                Entry::Relative { size, .. } => size.into(),
                            };
                            steps = steps.checked_sub(table.rows as usize)?;
                            let len = size * table.rows;
                            if size != 0 {
                                // Even a code window covering these bytes
                                // cannot prove that the loader leaves the
                                // table alone. Verify the exact extent.
                                if !table.address.is_multiple_of(u64::from(size)) {
                                    return None;
                                }
                                let buffer = self.code.bytes.get_mut(..len as usize)?;
                                if (self.code.read)(table.address, buffer, true) != buffer.len() {
                                    return None;
                                }
                                self.code.at = table.address;
                                self.code.len = buffer.len();
                                self.data(table.address, len);
                            }
                            for row in 0..table.rows {
                                let target = self.row_of(table, row, mode)?;
                                blocks.merge(target, &self.state)?;
                            }
                            // The table window may hold non-executable data.
                            self.code.len = 0;
                        }
                    }
                    self.state.zero = match split {
                        // A skipped call and a returning call both reach
                        // the next instruction. Only the former proved zero.
                        Some((i, false))
                            if !matches!(step.flow, Flow::Call(..) | Flow::CallUnknown) =>
                        {
                            zero | 1 << i
                        }
                        _ => zero,
                    };
                }
                pc = next;
                if !falls {
                    break;
                }
                if pc < stop && blocks.list.len() == known {
                    continue;
                }
                let up;
                (up, stop) = blocks.next(pc);
                // Falling into a block joins its state there, and goes on
                // when that state is new and no earlier block is waiting.
                if predicated == 0 && stop == pc {
                    let changed = blocks.join(up, &self.state)?;
                    if !changed && !blocks.list[up].due {
                        break;
                    }
                    if blocks.list[..up].iter().any(|block| block.due) {
                        blocks.list[up].due = true;
                        break;
                    }
                    blocks.list[up].due = false;
                    self.state.copy(blocks.state(up));
                    self.forget();
                    (_, stop) = blocks.next(pc.checked_add(1)?);
                }
            }
            runs.push((from, pc));
        }
        // A copy or a search of memory that looks at the alignment reads in
        // the widths that suit it. They do not name what is there.
        for i in bits(self.row.aligned) {
            let facts = &mut self.row.facts[i];
            if *facts & (BYTE | OTHER) != 0 {
                *facts = *facts & !(BYTE | OTHER) | ADDRESS;
            }
        }
        // Data that was read as code makes the whole body doubtful.
        let last = runs.iter().map(|run| run.1).max().unwrap_or(0);
        let data = |&(at, len): &(u64, u32)| {
            at < last
                && runs
                    .iter()
                    .any(|run| at < run.1 && at.saturating_add(u64::from(len)) > run.0)
        };
        (!self.literals.iter().any(data)).then_some(())
    }

    /// Where the row `row` of a table leads, in the body's own mode.
    fn row_of(&mut self, table: Table, row: u32, mode: ArmMode) -> Option<u64> {
        let at = |size: u32| table.address.checked_add(u64::from(row) * u64::from(size));
        Some(match table.entry {
            Entry::Halfwords(1) => table
                .address
                .checked_add(2 * u64::from(self.code.bytes::<1>(at(1)?)?[0]))?,
            Entry::Halfwords(_) => table
                .address
                .checked_add(2 * u64::from(self.code.half(at(2)?)?))?,
            Entry::Address => {
                let word = u64::from(self.code.word(at(4)?)?);
                if mode_of(word) != mode || word & 3 == 2 {
                    return None;
                }
                word & !1
            }
            Entry::Branch => at(4)?,
            Entry::Relative {
                size,
                signed,
                base,
                shift,
            } => {
                let at = at(size.into())?;
                let value = match size {
                    1 => self.code.bytes::<1>(at)?[0].into(),
                    2 => self.code.half(at)?.into(),
                    4 => self.code.word(at)?.into(),
                    _ => u64::from_le_bytes(self.code.bytes(at)?),
                };
                let unused = 64 - 8 * u32::from(size);
                let value = if signed {
                    ((value << unused) as i64 >> unused) as u64
                } else {
                    value
                };
                let target = if signed {
                    base.checked_add_signed((value << shift) as i64)?
                } else {
                    base.checked_add(value << shift)?
                };
                if !target.is_multiple_of(4) {
                    return None;
                }
                target
            }
        })
    }
}

fn mode_of(start: u64) -> ArmMode {
    if start & 1 != 0 {
        ArmMode::Thumb
    } else {
        ArmMode::Arm
    }
}

/// An address plus or minus an integer is a cursor over the same object. It
/// is never an unchanged copy of the argument.
fn cursor(value: Source) -> Source {
    value
        .parameter()
        .map_or(Source::Unknown, |p| Source::Cursor(p as u8))
}

/// Whether the `word` bytes at `slot` have a byte of the `width` bytes at `at`.
fn overlaps(slot: i16, word: u8, at: i16, width: u8) -> bool {
    let distance = i32::from(at) - i32::from(slot);
    distance < word.into() && distance + i32::from(width) > 0
}

#[derive(Debug)]
struct Block {
    start: u64,
    /// Its state, in `Blocks::states`.
    state: u32,
    due: bool,
}

/// The blocks of one body in the order of their starts. The states stay for
/// the next body to overwrite.
#[derive(Debug, Default)]
struct Blocks {
    list: Vec<Block>,
    states: Vec<State>,
}

impl Blocks {
    fn state(&self, at: usize) -> &State {
        &self.states[self.list[at].state as usize]
    }

    /// Join `state` into the block `at`, and whether that changed it.
    fn join(&mut self, at: usize, state: &State) -> Option<bool> {
        self.states[self.list[at].state as usize].join(state)
    }

    /// Join `state` into the block at `start`, which is then due if that
    /// changed it. A block found after the code there was read starts anew:
    /// the paths read before are not joined to it, and what they say is
    /// kept.
    fn merge(&mut self, start: u64, state: &State) -> Option<()> {
        match self.list.binary_search_by_key(&start, |block| block.start) {
            Ok(at) => self.list[at].due |= self.join(at, state)?,
            Err(at) => {
                let used = self.list.len();
                if used >= MAX_BLOCKS {
                    return None;
                }
                if used == self.states.len() {
                    self.states.push(State::default());
                }
                self.states[used].copy(state);
                let block = Block {
                    start,
                    state: used as u32,
                    due: true,
                };
                self.list.insert(at, block);
            }
        }
        Some(())
    }

    /// The first block at `pc` or after it, and where it starts.
    fn next(&self, pc: u64) -> (usize, u64) {
        let at = self.list.partition_point(|block| block.start < pc);
        (at, self.list.get(at).map_or(u64::MAX, |block| block.start))
    }
}

#[cfg(test)]
mod tests;
