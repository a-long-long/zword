//! Addresses of data that ARM32 code (A32 and Thumb) builds in a register.
//!
//! Four forms are read, along straight runs of one function's code:
//!
//! - `ldr rX, [pc, #imm]` whose literal pool word is a mapped address, in an
//!   image that is linked for one address;
//! - `movw` and `movt` that build such an address;
//! - either of them with a distance from the program counter, and the
//!   `add rX, pc` that adds it (A32 can load or store through the sum as well);
//! - `adr`: `add` or `sub` of an immediate to the program counter, and in A32 a
//!   second `add` that completes it (`adrl`).
//!
//! A literal pool, a jump table or a constant between instructions can read as
//! any of these. So the code is not read from start to end, but only what the
//! function's entry leads to, over its branches and the switches with a known
//! bound. What was read as a constant is never read as code.
//!
//! The extent of a function can hold others that the index does not know, as in
//! a stripped program that calls them through tables. Right behind the end of
//! what was read, code that opens like a function (`PUSH {..., LR}`) is read
//! too, if all it leads to is code.
//!
//! A value is dropped where something else writes its register, where a branch
//! can enter, behind a call unless the callee preserves it, and behind the
//! end of a path. Any doubt gives no reference, so the list is not exhaustive.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet},
};

use iced_x86::FlowControl;

use super::{RefKind, Scan};
use crate::{
    analysis::{FunctionGraph, InstructionDecoder, InstructionRecord, InstructionSet},
    arm32::{self, ArmMode, DecodeProfile},
    function_index::CodeWindow,
    image::Image,
    ir::decode_hex,
    thumb_it::{ThumbItState, ThumbItStep},
};

/// Times a function is read again because a constant stood in what was read as
/// code.
const ROUNDS: usize = 3;

/// An instruction the function's entry leads to begins here.
const START: u8 = 1;
/// Part of a constant or a jump table.
const CONSTANT: u8 = 2;
/// A branch enters here.
const ENTERED: u8 = 4;
/// Control may leave to a function that keeps r4 to r11 only.
const CALL: u8 = 8;
/// Control does not go on to the next instruction.
const END: u8 = 16;
/// [`END`] by a return or a jump: what stands behind it is a constant, padding
/// or code, and no jump table.
const LEFT: u8 = 32;
/// Code nothing leads to that does not open like a function. It is passed over.
const UNSURE: u8 = 64;
/// Control goes on to what was not read.
const OPEN: u8 = 128;

/// What is read of one function. A file can say that all of it is one.
const LARGEST: usize = 16 << 20;

/// Halfwords of code nothing leads to that may be read in vain, besides eight
/// times those of the function: each start can lead through all code behind it.
const IN_VAIN: usize = 1 << 12;

/// Instructions before the `PUSH` of a function that may leave early.
const BEFORE_PUSH: usize = 8;

const ALWAYS: u8 = 14;
/// r0 to r3, r12 and lr: what a call does not preserve (AAPCS32, 6.1.1).
const CALLER_SAVED: u16 = 0x500f;
const PC: u16 = 1 << 15;

/// The code of one function, and what is known of each of its halfwords.
struct Code {
    mode: ArmMode,
    start: u32,
    bytes: Vec<u8>,
    marks: Vec<u8>,
    /// While code nothing leads to is tried: the marks it changed.
    changed: Option<Vec<(usize, u8)>>,
    /// Something read as code cannot be code.
    refused: bool,
    /// How much code nothing leads to may still be read in vain ([`IN_VAIN`]).
    spare: usize,
}

/// Record the references to data of one function. `is_thumb_entry` says
/// whether a Thumb function starts at an address.
pub(super) fn scan(
    scan: &mut Scan<'_>,
    window: &mut CodeWindow<'_>,
    mode: ArmMode,
    is_thumb_entry: &dyn Fn(u64) -> bool,
) {
    let mut bytes = Vec::new();
    let mut cursor = scan.start;
    while cursor < scan.end && bytes.len() < LARGEST {
        let want = (scan.end - cursor).min(CodeWindow::BYTES as u64) as usize;
        let chunk = window.get(cursor, want);
        if chunk.is_empty() {
            break;
        }
        bytes.extend_from_slice(chunk);
        cursor += chunk.len() as u64;
    }
    let Ok(start) = u32::try_from(scan.start) else {
        return;
    };
    if start.checked_add(bytes.len() as u32).is_none() {
        return;
    }
    let mut code = Code {
        mode,
        start,
        marks: vec![0; bytes.len() / 2 + 1],
        bytes,
        changed: None,
        refused: false,
        spare: 0,
    };
    if !(0..ROUNDS).any(|_| code.follow()) {
        return;
    }
    let mut word_at = |address: u32| {
        if let Some(at) = address.checked_sub(code.start)
            && let Some(word) = word(&code.bytes, at as usize)
        {
            return Some(word);
        }
        word(window.get(u64::from(address), 4), 0)
    };
    let steps = (0..code.bytes.len()).step_by(2).filter_map(|at| {
        let marks = code.marks[at / 2];
        (marks & (START | UNSURE) == START).then_some(())?;
        Some(Step {
            address: code.start + at as u32,
            bytes: code.instruction(at)?,
            marks,
        })
    });
    for reference in references(mode, scan.layout.immediates, steps, &mut word_at) {
        let mut target = u64::from(reference.target);
        if target & 1 != 0 && is_thumb_entry(target & !1) {
            target &= !1;
        }
        let source = u64::from(reference.source);
        scan.data(reference.kind, source, target, reference.size);
    }
}

/// An instruction of a function, and what is known of the way to it and on.
struct Step<'a> {
    address: u32,
    bytes: &'a [u8],
    marks: u8,
}

/// The references of a function's instructions, in the order of addresses.
fn references<'a>(
    mode: ArmMode,
    absolute: bool,
    steps: impl Iterator<Item = Step<'a>>,
    word_at: &mut dyn FnMut(u32) -> Option<u32>,
) -> Vec<Reference> {
    let mut values = Values::new(absolute);
    let mut found = Vec::new();
    let mut expected = 0;
    let mut ended = true;
    let mut in_it = InIt::default();
    for step in steps {
        let (at, marks, instruction) = (step.address, step.marks, step.bytes);
        if at != expected && !ended {
            values.leave_open(&mut found);
        } else if at != expected || marks & ENTERED != 0 {
            values.forget(u16::MAX, &mut found);
        }
        if at != expected || marks & ENTERED != 0 {
            in_it = InIt::default();
        }
        ended = marks & END != 0;
        expected = at.wrapping_add(instruction.len() as u32);
        let condition = match instruction {
            &[_, _, _, top] if mode == ArmMode::Arm => (top >> 4).min(ALWAYS),
            _ => in_it.step(instruction),
        };
        values.step(mode, instruction, at, condition, word_at, &mut found);
        if marks & CALL != 0 {
            values.forget(CALLER_SAVED, &mut found);
        }
        if marks & OPEN != 0 {
            values.leave_open(&mut found);
        }
        if marks & END != 0 {
            values.forget(u16::MAX, &mut found);
        }
    }
    values.leave_open(&mut found);
    // A distance whose `add` stands behind a branch looks like an address.
    found.retain(|reference| {
        reference.kind != RefKind::ImmediateAddress
            || values.unknown_distance >> reference.register & 1 == 0
    });
    found
}

/// The references to data of the functions a sweep stored, by the same rules.
/// The graph of a function says what its entry leads to, the image has the
/// constants.
pub(crate) struct GraphReader<'a> {
    window: CodeWindow<'a>,
    layout: super::Layout,
}

/// A reference to data that a stored graph gives.
pub(crate) struct GraphReference {
    pub kind: RefKind,
    pub source: u64,
    pub target: u64,
    pub bytes: Vec<u8>,
}

impl<'a> GraphReader<'a> {
    pub(crate) fn new(image: &'a Image) -> Self {
        Self {
            window: CodeWindow::new(image),
            layout: super::Layout::new(image),
        }
    }

    /// `is_entry` says whether a function starts at an address.
    pub(crate) fn read(
        &mut self,
        graph: &FunctionGraph,
        mode: ArmMode,
        is_entry: &dyn Fn(u64) -> bool,
    ) -> Vec<GraphReference> {
        let mut constants = BTreeSet::new();
        let Some(code) =
            (0..ROUNDS).find_map(|_| self.instructions_of(graph, mode, &mut constants))
        else {
            return Vec::new();
        };
        let steps = code.iter().map(|(&address, (bytes, marks))| Step {
            address,
            bytes,
            marks: *marks,
        });
        let window = &mut self.window;
        let mut word_at = |address: u32| word(window.get(u64::from(address), 4), 0);
        references(mode, self.layout.immediates, steps, &mut word_at)
            .into_iter()
            .filter_map(|reference| {
                let mut target = u64::from(reference.target);
                if target & 1 != 0 && is_entry(target & !1) {
                    target &= !1;
                }
                let is_data = self.layout.is_mapped(target)
                    || self.layout.is_zero_filled(reference.kind, target);
                is_data.then(|| GraphReference {
                    kind: reference.kind,
                    source: reference.source.into(),
                    target,
                    bytes: code[&reference.source].0.clone(),
                })
            })
            .collect()
    }

    /// The instructions of a graph that are code, with their marks. `None` when
    /// one was found to be a constant: it has to be done again.
    fn instructions_of(
        &mut self,
        graph: &FunctionGraph,
        mode: ArmMode,
        constants: &mut BTreeSet<u32>,
    ) -> Option<BTreeMap<u32, (Vec<u8>, u8)>> {
        let records: HashMap<u64, &InstructionRecord> = graph
            .all_blocks()
            .flat_map(|block| &block.instructions)
            .map(|record| (record.address, record))
            .collect();
        let mut entered = HashSet::from([graph.entry]);
        if let Some(cleanup) = &graph.exception_cleanup {
            entered.extend(cleanup.blocks.iter().map(|block| block.start));
        }
        let mut queue = entered.iter().copied().collect::<Vec<_>>();
        let mut code = BTreeMap::new();
        let known = constants.len();
        while let Some(at) = queue.pop() {
            let (Some(record), Ok(address)) = (records.get(&at), u32::try_from(at)) else {
                continue;
            };
            let Some(bytes) = decode_hex(&record.bytes) else {
                continue;
            };
            let size = bytes.len() as u32;
            if code.contains_key(&address)
                || !matches!(size, 2 | 4)
                || address.checked_add(size).is_none()
                || (address..address + size).any(|at| constants.contains(&at))
            {
                continue;
            }
            if let Some((slot, size)) = constant(mode, &bytes, address) {
                constants.extend((0..size as u32).filter_map(|at| slot.checked_add(at)));
            }
            let next = at + u64::from(size);
            let mut goes_on = record.successors.contains(&next);
            let mut marks = START;
            match record.flow.as_str() {
                "call" | "indirect_call" => {
                    marks |= CALL;
                    let helper = InstructionDecoder::new(InstructionSet::Arm32(mode), &bytes, at)
                        .decode()
                        .direct_target(at)
                        .is_some_and(|target| self.is_thumb1_switch(mode, target));
                    goes_on &= !helper;
                }
                _ if is_service_call(mode, &bytes) => marks |= CALL,
                "next" if !goes_on => marks |= OPEN,
                _ => {}
            }
            if goes_on {
                queue.push(next);
            } else if marks & OPEN == 0 {
                marks |= END;
            }
            for &target in &record.successors {
                if target != next {
                    entered.insert(target);
                    queue.push(target);
                }
            }
            code.insert(address, (bytes, marks));
        }
        // A constant that was read as code.
        let is_code = |(&address, (bytes, _)): (&u32, &(Vec<u8>, u8))| {
            !(address..address + bytes.len() as u32).any(|at| constants.contains(&at))
        };
        if constants.len() != known && !code.iter().all(is_code) {
            return None;
        }
        for (address, (_, marks)) in &mut code {
            if entered.contains(&u64::from(*address)) {
                *marks |= ENTERED;
            }
        }
        Some(code)
    }

    fn is_thumb1_switch(&mut self, mode: ArmMode, target: u64) -> bool {
        mode == ArmMode::Thumb && opens_thumb1_switch(self.window.get(target, 4))
    }
}

fn half(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(*bytes.get(at..)?.first_chunk()?))
}

/// What stands before a switch: how many cases it has, and where its table is.
#[derive(Clone, Copy, Default)]
struct Bound {
    /// The constant the flags come from the comparison with.
    compared: Option<u32>,
    /// The number of cases by the last comparison whose larger values left.
    count: Option<u32>,
    /// The address `ADR` made last.
    table: Option<u32>,
}

impl Code {
    fn instruction(&self, at: usize) -> Option<&[u8]> {
        let wide = self.mode == ArmMode::Arm || half(&self.bytes, at)? >= 0xe800;
        self.bytes.get(at..at + if wide { 4 } else { 2 })
    }

    fn mark(&mut self, at: usize, size: usize, mark: u8) {
        let end = (at + size).div_ceil(2).min(self.marks.len());
        for index in at / 2..end {
            let known = self.marks[index];
            if let Some(changed) = &mut self.changed {
                changed.push((index, known));
            }
            self.refused |= mark == CONSTANT && known & START != 0;
            self.marks[index] = known | mark;
        }
    }

    /// Follow the code from the entry. False when some of it turned out to be
    /// a constant: it has to be done again.
    fn follow(&mut self) -> bool {
        self.marks.iter_mut().for_each(|mark| *mark &= CONSTANT);
        // In the order of addresses, as a constant mostly stands behind the
        // code that loads it.
        let mut queue = BinaryHeap::from([Reverse(0)]);
        while let Some(Reverse(at)) = queue.pop() {
            self.follow_run(at, &mut queue);
        }
        self.follow_gaps();
        !(0..self.bytes.len()).step_by(2).any(|at| {
            self.marks[at / 2] & START != 0
                && self.instruction(at).is_some_and(|code| {
                    (self.marks[at / 2] | self.marks[(at + code.len()) / 2 - 1]) & CONSTANT != 0
                })
        })
    }

    /// Read the code nothing leads to behind the ends of what was read.
    fn follow_gaps(&mut self) {
        let step = if self.mode == ArmMode::Arm { 4 } else { 2 };
        let mut at = 0;
        let mut behind = false;
        self.spare = 8 * self.marks.len() + IN_VAIN;
        while at + step <= self.bytes.len() && self.spare != 0 {
            let marks = self.marks[at / 2];
            if marks & START != 0 {
                at += self.instruction(at).map_or(step, <[u8]>::len);
                // A call that does not return stands before a constant.
                let returns = self
                    .marks
                    .get(at / 2)
                    .is_none_or(|next| next & CONSTANT == 0);
                behind = marks & LEFT != 0 || marks & END == 0 && !returns;
            } else if marks & CONSTANT != 0 {
                at += step;
            } else if !behind {
                // Behind what could not be read the next function is
                // known by its first instruction and the end of another.
                behind = self.is_between_functions(at) && self.follow_gap(at);
                at += if behind { 0 } else { step };
            } else if let Some(size) = self.padding(at) {
                at += size;
            } else {
                behind = self.follow_gap(at);
                at += if behind { 0 } else { step };
            }
        }
    }

    /// Whether a return or a jump stands before `at`, padding aside, and a `PUSH
    /// {..., LR}` there.
    fn is_between_functions(&self, at: usize) -> bool {
        let halves = |back: usize| half(&self.bytes, at.checked_sub(back)?);
        match self.mode {
            ArmMode::Thumb => {
                let opens = match self.instruction(at) {
                    Some(&[_, 0xb5]) => true,
                    Some(&[0x2d, 0xe9, _, list]) => list & 0x40 != 0,
                    _ => false,
                };
                let back = if halves(2) == Some(0xbf00) { 4 } else { 2 };
                opens
                    && match (halves(back + 2), halves(back)) {
                        // BX LR and POP {..., PC}
                        (_, Some(0x4770 | 0xbd00..=0xbdff)) => true,
                        // POP.W {..., PC} and B.W
                        (Some(0xe8bd), Some(list)) => list & 0x8000 != 0,
                        (Some(0xf000..=0xf7ff), Some(low)) => low & 0xd000 == 0x9000,
                        _ => false,
                    }
            }
            ArmMode::Arm => {
                let before = at.checked_sub(4).and_then(|at| word(&self.bytes, at));
                word(&self.bytes, at).is_some_and(|word| word & 0xffff_4000 == 0xe92d_4000)
                    && before.is_some_and(|word| {
                        // BX LR, POP {..., PC} and B
                        word == 0xe12f_ff1e
                            || word & 0xffff_8000 == 0xe8bd_8000
                            || word >> 24 == 0xea
                    })
            }
        }
    }

    /// The size of a `NOP` or of zeros between functions.
    fn padding(&self, at: usize) -> Option<usize> {
        match (self.mode, self.instruction(at)?) {
            (ArmMode::Thumb, &[0, 0 | 0xbf] | &[0xc0, 0x46]) => Some(2),
            (ArmMode::Thumb, &[0xaf, 0xf3, 0, 0x80]) => Some(4),
            (ArmMode::Arm, &[0, 0, 0, 0] | &[0, 0xf0, 0x20, 0xe3] | &[0, 0, 0xa0, 0xe1]) => Some(4),
            _ => None,
        }
    }

    /// Read the code at `at`, which nothing leads to. False, with nothing
    /// changed, when not all it leads to is code.
    fn follow_gap(&mut self, at: usize) -> bool {
        if self.reads_as_a32(at) != (self.mode == ArmMode::Arm) {
            return false;
        }
        self.changed = Some(Vec::new());
        self.refused = false;
        let mut queue = BinaryHeap::from([Reverse(at)]);
        while let Some(Reverse(next)) = queue.pop() {
            self.follow_run(next, &mut queue);
        }
        let changed = self.changed.take().unwrap_or_default();
        if self.refused || self.marks[at / 2] & START == 0 {
            self.spare = self.spare.saturating_sub(changed.len());
            for (index, marks) in changed.into_iter().rev() {
                self.marks[index] = marks;
            }
            return false;
        }
        if !self.opens_function(at) {
            for (index, marks) in changed {
                if marks & START == 0 && self.marks[index] & START != 0 {
                    self.marks[index] |= UNSURE;
                }
            }
        }
        true
    }

    /// Whether the words here are A32 code, most of which has the condition
    /// always in its top four bits.
    fn reads_as_a32(&self, at: usize) -> bool {
        let words = self.bytes[at..].as_chunks::<4>().0;
        let words = &words[..words.len().min(4)];
        let always = words.iter().filter(|word| word[3] >> 4 == ALWAYS).count();
        at.is_multiple_of(4) && 4 * always >= 3 * words.len() && always != 0
    }

    /// Whether the code at `at` soon saves the return address.
    fn opens_function(&self, mut at: usize) -> bool {
        for _ in 0..BEFORE_PUSH {
            let Some(code) = self.instruction(at) else {
                return false;
            };
            if self.marks[at / 2] & START == 0 {
                return false;
            }
            let saves = match (self.mode, code) {
                (ArmMode::Thumb, &[_, top]) => top == 0xb5,
                // PUSH.W {..., LR} and STR LR, [SP, #-imm]!
                (ArmMode::Thumb, &[0x2d, 0xe9, _, list]) => list & 0x40 != 0,
                (ArmMode::Thumb, &[0x4d, 0xf8, _, top]) => top == 0xed,
                (ArmMode::Arm, &[_, list, 0x2d, 0xe9]) => list & 0x40 != 0,
                (ArmMode::Arm, &[_, top, 0x2d, 0xe5]) => top >> 4 == 14,
                _ => false,
            };
            if saves {
                return true;
            }
            at += code.len();
        }
        false
    }

    fn follow_run(&mut self, mut at: usize, queue: &mut BinaryHeap<Reverse<usize>>) {
        let mode = self.mode;
        let mut it = ThumbItState::default();
        let mut bound = Bound::default();
        while let Some(code) = self.instruction(at) {
            if self.marks[at / 2] & (START | CONSTANT) != 0 {
                return;
            }
            let mut bytes = [0; 4];
            let size = code.len();
            bytes[..size].copy_from_slice(code);
            let code = &bytes[..size];
            let address = self.start + at as u32;
            let decode = |code: &[u8]| {
                let (address, profile) = (u64::from(address), DecodeProfile::RawHints);
                arm32::decode_with_extra_loads(mode, code, address, profile, true)
            };
            let decoded = decode(code);
            let in_it = it.active();
            let mut conditional = in_it;
            let flow = match mode {
                ArmMode::Thumb => match it.step(u64::from(address), code, decoded.flow()) {
                    ThumbItStep::Instruction { flow, .. } => flow,
                    ThumbItStep::Invalid => None,
                },
                ArmMode::Arm => {
                    conditional = code[3] >> 4 < ALWAYS;
                    // Some that change the flow are read without a condition only.
                    decoded.flow().or_else(|| {
                        let always = [code[0], code[1], code[2], code[3] & 15 | 0xe0];
                        conditional.then(|| decode(&always).flow()).flatten()
                    })
                }
            };
            // What is no instruction is not marked as one.
            let Some(flow) = flow else {
                self.refused = true;
                return;
            };
            self.mark(at, 2, START);
            if let Some((slot, size)) = constant(mode, code, address)
                && let Some(slot) = slot.checked_sub(self.start)
            {
                self.mark(slot as usize, size, CONSTANT);
            }
            let target = decoded
                .direct_target(u64::from(address))
                .filter(|_| decoded.target_mode() == Some(mode))
                .and_then(|target| u32::try_from(target).ok()?.checked_sub(self.start))
                .map(|target| target as usize)
                .filter(|&target| target < self.bytes.len());
            let mut goes_on = conditional;
            // A jump by a table whose size is not known may stand before it.
            let switch = bound.table.is_some_and(|table| {
                (address + size as u32..address + size as u32 + 4).contains(&table)
            });
            match flow {
                FlowControl::Next => goes_on = true,
                FlowControl::Call | FlowControl::IndirectCall => {
                    self.mark(at, 2, CALL);
                    goes_on = !target.is_some_and(|target| self.is_thumb1_switch(target));
                }
                // The kernel or the monitor returns.
                FlowControl::Exception if is_service_call(mode, code) => {
                    self.mark(at, 2, CALL);
                    goes_on = true;
                }
                FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
                    goes_on |= flow == FlowControl::ConditionalBranch;
                    self.enter(target, queue);
                }
                FlowControl::IndirectBranch => {
                    for target in self.cases(code, at, bound) {
                        self.enter(Some(target), queue);
                    }
                }
                _ => {}
            }
            if !goes_on {
                let left = matches!(flow, FlowControl::Return | FlowControl::UnconditionalBranch)
                    // A call as the last thing a function does.
                    || !switch && is_bx(mode, code)
                    // `UDF`, where a compiler knows that nothing goes on.
                    || flow == FlowControl::Exception;
                self.mark(at, 2, if left { END | LEFT } else { END });
                return;
            }
            bound.step(mode, code, address, in_it);
            at += size;
        }
    }

    fn enter(&mut self, target: Option<usize>, queue: &mut BinaryHeap<Reverse<usize>>) {
        let align = if self.mode == ArmMode::Arm { 4 } else { 2 };
        // One that has the mark is in the queue or was.
        if let Some(target) = target.filter(|target| target.is_multiple_of(align))
            && self.marks[target / 2] & ENTERED == 0
        {
            self.mark(target, 2, ENTERED);
            queue.push(Reverse(target));
        }
    }

    /// Whether a Thumb function begins like the helpers of libgcc that jump by
    /// the table behind their call (`__gnu_thumb1_case_uqi` and others): `PUSH
    /// {r1}` or `PUSH {r0, r1}`, then `MOV r1, LR`.
    fn is_thumb1_switch(&self, target: usize) -> bool {
        self.mode == ArmMode::Thumb && self.bytes.get(target..).is_some_and(opens_thumb1_switch)
    }

    /// Where the switch at `at` goes, by its table, which is marked. Empty when
    /// it is none, when the size of the table is not known, or when not every
    /// case stands behind the table.
    fn cases(&mut self, code: &[u8], at: usize, bound: Bound) -> Vec<usize> {
        self.find_cases(code, at, bound).unwrap_or_default()
    }

    fn find_cases(&mut self, code: &[u8], at: usize, bound: Bound) -> Option<Vec<usize>> {
        let arm = self.mode == ArmMode::Arm;
        let (table, width, count) = match (self.mode, code) {
            // TBB [PC, Rm] and TBH [PC, Rm, LSL #1]
            (ArmMode::Thumb, &[0xdf, 0xe8, low, 0xf0]) if low < 0x20 => {
                (at + 4, 1 + usize::from(low >> 4), bound.count?)
            }
            // LDRLS PC, [PC, Rm, LSL #2] and ADDLS PC, PC, Rm, LSL #2, which
            // have the condition themselves
            (ArmMode::Arm, &[0..=15, 0xf1, 0x9f, 0x97] | &[0..=15, 0xf1, 0x8f, 0x90]) => {
                (at + 8, 4, bound.compared? + 1)
            }
            // A jump by a table of words `ADR` gave the address of
            _ => {
                let table = bound.table?.checked_sub(self.start)? as usize;
                let end = at + code.len();
                ((end..end + 4).contains(&table)).then_some((table, 4, bound.count?))?
            }
        };
        let end = table + count as usize * width;
        let entries = self.bytes.get(table..end)?;
        if arm && code[3] == 0x90 {
            // The table is branches.
            return Some((table..end).step_by(4).collect());
        }
        // Addresses, with the lowest bit set for Thumb code, or distances from
        // the table.
        let thumb = u32::from(!arm);
        let targets = |base: Option<u32>| {
            let target = |entry: &[u8]| {
                let at = match *entry {
                    [byte] => table + 2 * usize::from(byte),
                    [low, high] => table + 2 * usize::from(u16::from_le_bytes([low, high])),
                    _ => {
                        let target = base?.wrapping_add(word(entry, 0)?) & !thumb;
                        target.checked_sub(self.start)? as usize
                    }
                };
                let is_code = at.is_multiple_of(if arm { 4 } else { 2 });
                (is_code && at >= end && at < self.bytes.len()).then_some(at)
            };
            entries.chunks_exact(width).map(target).collect()
        };
        let found: Option<Vec<usize>> = targets(Some(0));
        let found = found.or_else(|| targets(self.start.checked_add(table as u32)))?;
        self.mark(table, end - table, CONSTANT);
        Some(found)
    }
}

impl Bound {
    fn step(&mut self, mode: ArmMode, code: &[u8], address: u32, in_it: bool) {
        if let Form::Address(_, table) = Form::of(mode, code, address) {
            self.table = Some(table);
        }
        let first = half(code, 0).unwrap_or_default();
        // Whether a branch leaves for every value above the constant (`BHI`), or
        // from it on (`BHS`).
        let leaves = match (mode, code) {
            (ArmMode::Thumb, &[_, top]) if top >> 4 == 13 => top & 15,
            (ArmMode::Thumb, &[_, _, _, second])
                if first >> 11 == 0x1e && second & 0xd0 == 0x80 =>
            {
                (first >> 6 & 15) as u8
            }
            (ArmMode::Arm, &[_, _, _, top]) if top & 15 == 10 => top >> 4,
            _ => 0,
        };
        if let (8 | 2, Some(constant)) = (leaves, self.compared) {
            self.count = Some(constant + u32::from(leaves == 8));
        } else if writes_flags(mode, code, in_it) {
            self.compared = match (mode, code) {
                _ if in_it => None,
                (ArmMode::Thumb, &[constant, 0x28..=0x2f]) => Some(constant.into()),
                // CMP.W Rn, #imm8
                (ArmMode::Thumb, &[_, _, constant, 0x0f]) if first & 0xfff0 == 0xf1b0 => {
                    Some(constant.into())
                }
                // CMP Rn, #imm8
                (ArmMode::Arm, &[constant, 0, middle, 0xe3]) if middle >> 4 == 5 => {
                    Some(constant.into())
                }
                _ => None,
            };
        }
    }
}

/// The condition of each instruction of an IT block.
#[derive(Default)]
struct InIt(u8);

impl InIt {
    fn step(&mut self, code: &[u8]) -> u8 {
        if crate::thumb_it::is_thumb_it_start(code) {
            self.0 = code[0];
            return ALWAYS;
        }
        if self.0 == 0 {
            return ALWAYS;
        }
        let condition = self.0 >> 4;
        self.0 = if self.0 & 7 == 0 {
            0
        } else {
            self.0 & 0xe0 | self.0 << 1 & 0x1f
        };
        condition
    }
}

/// `BX Rm`.
fn is_bx(mode: ArmMode, code: &[u8]) -> bool {
    match mode {
        ArmMode::Thumb => matches!(code, &[low, 0x47] if low & 0x87 == 0),
        ArmMode::Arm => matches!(code, &[low, 0xff, 0x2f, 0xe1] if low >> 4 == 1),
    }
}

fn opens_thumb1_switch(code: &[u8]) -> bool {
    matches!(half(code, 0), Some(0xb402 | 0xb403)) && half(code, 2) == Some(0x4671)
}

/// `SVC`, `HVC` or `SMC`.
fn is_service_call(mode: ArmMode, code: &[u8]) -> bool {
    match (mode, code) {
        (ArmMode::Thumb, &[_, top]) => top == 0xdf,
        (ArmMode::Thumb, _) => matches!(half(code, 0), Some(0xf7e0..=0xf7ff)),
        (ArmMode::Arm, _) => word(code, 0).is_some_and(|word| {
            word >> 24 & 15 == 15 || matches!(word & 0x0ff0_00f0, 0x0140_0070 | 0x0160_0070)
        }),
    }
}

/// The constant an instruction reads beside the code, and its size.
fn constant(mode: ArmMode, code: &[u8], address: u32) -> Option<(u32, usize)> {
    let (offset, add, size) = match mode {
        ArmMode::Thumb => {
            let first = u32::from(half(code, 0)?);
            let second = u32::from(half(code, 2).unwrap_or_default());
            let add = code.len() == 2 || first & 0x80 != 0;
            match first {
                _ if code.len() == 2 && first >> 11 == 9 => ((first & 0xff) * 4, add, 4),
                // LDR, LDRH, LDRB and the signed ones
                _ if first & 0xfe1f == 0xf81f => (second & 0xfff, add, 4),
                _ if first & 0xff7f == 0xe95f => ((second & 0xff) * 4, add, 8),
                _ if first & 0xff3f == 0xed1f => ((second & 0xff) * 4, add, 8),
                _ => return None,
            }
        }
        ArmMode::Arm => {
            let word = word(code, 0)?;
            let split = word >> 4 & 0xf0 | word & 15;
            let add = word & 1 << 23 != 0;
            match word {
                _ if word >> 28 == 15 => return None,
                _ if word & 0x0f3f_0000 == 0x051f_0000 => (word & 0xfff, add, 4),
                // LDRH and the signed ones, LDRD
                _ if word & 0x0f7f_0090 == 0x015f_0090 => (split, add, 4),
                _ if word & 0x0f7f_00f0 == 0x014f_00d0 => (split, add, 8),
                _ if word & 0x0f3f_0000 == 0x0d1f_0000 => ((word & 0xff) * 4, add, 8),
                _ => return None,
            }
        }
    };
    // A single VLDR reads one word.
    let single = matches!((mode, code), (ArmMode::Thumb, &[_, 0xed, _, top]) if top & 15 == 10)
        || matches!((mode, code), (ArmMode::Arm, &[_, top, _, op]) if op & 15 == 13 && top & 15 == 10);
    let ahead = if mode == ArmMode::Arm { 8 } else { 4 };
    let base = address.wrapping_add(ahead) & !3;
    let slot = if add {
        base.wrapping_add(offset)
    } else {
        base.wrapping_sub(offset)
    };
    Some((slot, if single { 4 } else { size }))
}

#[derive(Clone, Copy)]
struct Reference {
    kind: RefKind,
    source: u32,
    target: u32,
    size: usize,
    register: usize,
}

#[derive(Clone, Copy)]
enum Held {
    /// What a `MOVW` wrote.
    Low(u16),
    Whole {
        value: u32,
        /// A reference unless what follows completes it.
        reference: Option<Reference>,
    },
}

/// What a straight run of code holds in registers.
struct Values {
    /// With the condition under which the register got it.
    held: [Option<(Held, u8)>; 16],
    /// Whether a constant can be an address: the image is linked for one.
    absolute: bool,
    /// Registers whose sum with the program counter was not known somewhere.
    unknown_distance: u16,
}

/// What an instruction does with the program counter or a constant.
enum Form {
    /// Register, value.
    Constant(usize, u32),
    Low(usize, u16),
    High(usize, u16),
    /// The register whose sum with the program counter (as read here) is an
    /// address, and what is done with that.
    Distance(usize, u32, RefKind),
    /// Destination, address.
    Address(usize, u32),
    /// Destination, source, what is added: may complete an address.
    AddImmediate(usize, usize, u32),
    /// A jump through the word at a register's address.
    JumpThrough(usize),
    Other,
}

impl Values {
    fn new(absolute: bool) -> Self {
        Self {
            held: [None; 16],
            absolute,
            unknown_distance: 0,
        }
    }

    /// Drop what `registers` hold, which nothing can complete any more.
    fn forget(&mut self, registers: u16, found: &mut Vec<Reference>) {
        for (register, held) in self.held.iter_mut().enumerate() {
            if registers >> register & 1 != 0
                && let Some((Held::Whole { reference, .. }, _)) = held.take()
            {
                found.extend(reference);
            }
        }
    }

    /// Drop everything where the code goes on to what was not read, such as the
    /// rest of the function behind a start the index has by mistake: a distance
    /// may be added there.
    fn leave_open(&mut self, found: &mut Vec<Reference>) {
        let from = found.len();
        self.forget(u16::MAX, found);
        let mut at = 0;
        found.retain(|reference| {
            at += 1;
            at <= from || reference.kind != RefKind::ImmediateAddress
        });
    }

    fn step(
        &mut self,
        mode: ArmMode,
        code: &[u8],
        pc: u32,
        condition: u8,
        word_at: &mut dyn FnMut(u32) -> Option<u32>,
        found: &mut Vec<Reference>,
    ) {
        let size = code.len();
        // What a register got under a condition is there for an instruction
        // with the same one, while the flags stay.
        let known = |held: &Option<(Held, u8)>| {
            held.filter(|&(_, set)| set == ALWAYS || set == condition)
                .map(|(held, _)| held)
        };
        let refer = |kind, target, register| Reference {
            kind,
            source: pc,
            target,
            size,
            register,
        };
        let absolute = |value, register| Held::Whole {
            value,
            reference: self
                .absolute
                .then(|| refer(RefKind::ImmediateAddress, value, register)),
        };
        // The reference of a register that becomes a part of another.
        let mut completed = None;
        let result = match Form::of(mode, code, pc) {
            Form::Constant(register, slot) => slot
                .is_multiple_of(4)
                .then(|| word_at(slot))
                .flatten()
                .map(|value| (register, absolute(value, register))),
            Form::Low(register, low) => Some((register, Held::Low(low))),
            Form::High(register, high) => match known(&self.held[register]) {
                Some(Held::Low(low)) => {
                    let value = u32::from(high) << 16 | u32::from(low);
                    Some((register, absolute(value, register)))
                }
                _ => None,
            },
            Form::Distance(distance, base, kind) => {
                if let Some(Held::Whole { value, .. }) = known(&self.held[distance]) {
                    found.push(refer(kind, base.wrapping_add(value), distance));
                    completed = Some(distance);
                } else {
                    self.unknown_distance |= 1 << distance;
                }
                None
            }
            Form::Address(register, value) => {
                let reference = Some(refer(RefKind::DataAddress, value, register));
                Some((register, Held::Whole { value, reference }))
            }
            Form::AddImmediate(register, base, added) => match known(&self.held[base]) {
                Some(Held::Whole {
                    value,
                    reference: Some(first),
                }) if first.kind == RefKind::DataAddress && register == base => {
                    completed = Some(base);
                    let value = value.wrapping_add(added);
                    let reference = Some(refer(RefKind::DataAddress, value, register));
                    Some((register, Held::Whole { value, reference }))
                }
                _ => None,
            },
            Form::JumpThrough(base) => {
                completed = Some(base);
                None
            }
            Form::Other => None,
        };
        if let Some(register) = completed
            && let Some((Held::Whole { reference, .. }, _)) = &mut self.held[register]
        {
            *reference = None;
        }
        self.forget(writes(mode, code), found);
        if writes_flags(mode, code, mode == ArmMode::Thumb && condition != ALWAYS)
            || crate::thumb_it::is_thumb_it_start(code) && mode == ArmMode::Thumb
        {
            let mut conditional = 0;
            for (register, held) in self.held.iter().enumerate() {
                if held.is_some_and(|(_, set)| set != ALWAYS) {
                    conditional |= 1 << register;
                }
            }
            self.forget(conditional, found);
        }
        if let Some((register, held)) = result
            && register < 15
        {
            self.held[register] = Some((held, condition));
        }
    }
}

impl Form {
    fn of(mode: ArmMode, code: &[u8], pc: u32) -> Self {
        if let Some(slot) = super::arm32_literal_pool(mode, code, pc.into()) {
            let register = match (mode, code) {
                (ArmMode::Thumb, &[_, top]) => top & 7,
                (ArmMode::Thumb, _) => code[3] >> 4,
                (ArmMode::Arm, _) => code[1] >> 4,
            };
            return Self::Constant(register.into(), slot as u32);
        }
        match mode {
            ArmMode::Thumb => Self::of_thumb(code, pc.wrapping_add(4)),
            ArmMode::Arm => {
                word(code, 0).map_or(Self::Other, |word| Self::of_a32(word, pc.wrapping_add(8)))
            }
        }
    }

    fn of_thumb(code: &[u8], pc: u32) -> Self {
        let first = half(code, 0).unwrap_or_default();
        let Some(second) = half(code, 2) else {
            return match first {
                _ if first & 0xff78 == 0x4478 => {
                    let register = usize::from(first >> 4 & 8 | first & 7);
                    Self::Distance(register, pc, RefKind::DataAddress)
                }
                _ if first >> 11 == 0x14 => {
                    let offset = u32::from(first & 0xff) * 4;
                    Self::Address((first >> 8 & 7).into(), (pc & !3).wrapping_add(offset))
                }
                _ => Self::Other,
            };
        };
        let register = usize::from(second >> 8 & 15);
        // LDR.W PC, [Rn, ...]
        if first & 0xff70 == 0xf850 && second >> 12 == 15 {
            return Self::JumpThrough((first & 15).into());
        }
        if second & 0x8000 != 0 {
            return Self::Other;
        }
        let low = (first & 0x400) << 1 | (second & 0x7000) >> 4 | second & 0xff;
        match first & 0xfbf0 {
            0xf240 => Self::Low(register, first << 12 | low),
            0xf2c0 => Self::High(register, first << 12 | low),
            0xf200 if first & 15 == 15 => {
                Self::Address(register, (pc & !3).wrapping_add(low.into()))
            }
            0xf2a0 if first & 15 == 15 => {
                Self::Address(register, (pc & !3).wrapping_sub(low.into()))
            }
            _ => Self::Other,
        }
    }

    fn of_a32(word: u32, pc: u32) -> Self {
        if word >> 28 == 15 {
            return Self::Other;
        }
        let at = |shift: u32| (word >> shift & 15) as usize;
        let (rd, rn, rm) = (at(12), at(16), at(0));
        let half = (word >> 4 & 0xf000 | word & 0xfff) as u16;
        let immediate = (word & 0xff).rotate_right((word >> 8 & 15) * 2);
        match word >> 20 & 0xff {
            0x30 => return Self::Low(rd, half),
            0x34 => return Self::High(rd, half),
            // LDR PC, [Rn, #imm]
            code if code & 0xe5 == 0x41 && rd == 15 => return Self::JumpThrough(rn),
            0x28 | 0x24 => {
                let added = if word >> 23 & 1 != 0 {
                    immediate
                } else {
                    immediate.wrapping_neg()
                };
                return match (rn, rd) {
                    // `ADD LR, PC, #imm` makes a return address.
                    (_, 14 | 15) => Self::Other,
                    (15, _) => Self::Address(rd, pc.wrapping_add(added)),
                    _ => Self::AddImmediate(rd, rn, added),
                };
            }
            // ADD Rd, Rn, Rm
            0x08 if word & 0xff0 == 0 => {
                return match (rn, rm) {
                    (15, 15) => Self::Other,
                    (15, _) => Self::Distance(rm, pc, RefKind::DataAddress),
                    (_, 15) => Self::Distance(rn, pc, RefKind::DataAddress),
                    _ => Self::Other,
                };
            }
            _ => {}
        }
        // A load or store with [PC, Rm]: words and bytes, then halfwords and pairs.
        if rn == 15 && word >> 21 & 0x7d == 0x3c && word & 0xff0 == 0 && rd != 15 {
            let kind = if word >> 20 & 1 != 0 {
                RefKind::DataRead
            } else {
                RefKind::DataWrite
            };
            return Self::Distance(rm, pc, kind);
        }
        if rn == 15 && word >> 21 & 0x7f == 0x0c && word & 0xf90 == 0x90 && word & 0x60 != 0 {
            let store = word >> 20 & 1 == 0 && word & 0x60 != 0x40;
            let kind = if store {
                RefKind::DataWrite
            } else {
                RefKind::DataRead
            };
            return Self::Distance(rm, pc, kind);
        }
        Self::Other
    }
}

/// Whether an instruction may set the condition flags.
fn writes_flags(mode: ArmMode, code: &[u8], in_it: bool) -> bool {
    match mode {
        ArmMode::Thumb => {
            let first = half(code, 0).unwrap_or_default();
            let Some(second) = half(code, 2) else {
                let compares = first >> 11 == 5
                    || matches!(first >> 6, 0x108 | 0x10a | 0x10b)
                    || first >> 8 == 0x45;
                // Shifts to data processing set them outside an IT block only.
                return compares || !in_it && first < 0x4400;
            };
            match first >> 9 {
                // Data processing with a shifted register or an immediate; MSR.
                0x75 => first & 0x10 != 0,
                0x78..=0x7b if second & 0x8000 == 0 => first & 0x10 != 0,
                0x79 => first & 0xfff0 == 0xf380,
                0x7d if first & 0x180 == 0 => first & 0x10 != 0,
                _ => is_flag_transfer(u32::from(first) << 16 | u32::from(second)),
            }
        }
        ArmMode::Arm => {
            let word = word(code, 0).unwrap_or_default();
            match word >> 25 & 7 {
                _ if word >> 28 == 15 => false,
                0 | 1 => {
                    word & 0x0010_0000 != 0
                        // MSR
                        || word & 0x0fb0_00f0 == 0x0120_0000
                        || word & 0x0fb0_0000 == 0x0320_0000
                }
                _ => is_flag_transfer(word),
            }
        }
    }
}

/// `VMRS APSR_nzcv, FPSCR` and other coprocessor reads into the flags.
fn is_flag_transfer(word: u32) -> bool {
    word & 0x0f10_f010 == 0x0e10_f010
}

/// The core registers an instruction may write, never too few. What a call
/// changes is not in it.
fn writes(mode: ArmMode, code: &[u8]) -> u16 {
    match (mode, half(code, 0), half(code, 2)) {
        (ArmMode::Thumb, Some(half), None) => writes_t16(half),
        (ArmMode::Thumb, Some(first), Some(second)) => writes_t32(first, second),
        (ArmMode::Arm, ..) => word(code, 0).map_or(u16::MAX, writes_a32),
        _ => u16::MAX,
    }
}

fn writes_t16(half: u16) -> u16 {
    let (low, high) = (1 << (half & 7), 1 << (half >> 8 & 7));
    match half >> 11 {
        // Shifts, ADD and SUB
        0..=3 => low,
        5 => 0,
        4 | 6 | 7 => high,
        8 => match half >> 6 & 31 {
            // TST, CMP, CMN; then the forms with high registers.
            8 | 10 | 11 | 20..=23 => 0,
            0..=15 => low,
            16..=19 | 24..=27 => 1 << (half >> 4 & 8 | half & 7),
            // BX and BLX
            _ => 0,
        },
        // LDR (literal)
        9 => high,
        // Loads and stores with a register offset
        10 if half >> 9 & 3 == 3 => low,
        10 => 0,
        11 | 13 | 15 | 17 => low,
        12 | 14 | 16 | 18 => 0,
        19..=21 => high,
        22 | 23 => match half >> 8 & 15 {
            0 | 4 | 5 => 1 << 13,
            2 | 10 => low,
            12 => half & 0xff | 1 << 13,
            13 => half & 0xff | 1 << 13 | PC,
            _ => 0,
        },
        // STM and LDM
        24 => high,
        25 => high | half & 0xff,
        _ => 0,
    }
}

fn writes_t32(first: u16, second: u16) -> u16 {
    let base = 1 << (first & 15);
    let (rt, rd, rm) = (
        1 << (second >> 12),
        1 << (second >> 8 & 15),
        1 << (second & 15),
    );
    let load = first & 0x10 != 0;
    let when = |condition: bool, registers: u16| if condition { registers } else { 0 };
    match first >> 9 {
        // LDM and STM
        0x74 if first & 0x40 == 0 => when(first & 0x20 != 0, base) | when(load, second),
        // LDRD and STRD
        0x74 if first & 0x120 != 0 => when(first & 0x20 != 0, base) | when(load, rt | rd),
        // Exclusive and ordered ones, TBB
        0x74 => rt | rd | rm,
        // Data processing: a destination of PC is a comparison.
        0x75 => rd & !PC,
        0x78..=0x7b if second & 0x8000 == 0 => rd & !PC,
        // Branches, and MRS among system instructions
        0x78..=0x7b if first & 0xffe0 == 0xf3e0 && second & 0xd000 == 0x8000 => rd,
        0x78..=0x7b => 0,
        // Loads and stores; Advanced SIMD ones
        0x7c if first & 0x110 == 0x100 => when(rm != 1 << 15, base),
        0x7c => {
            let writeback = first & 0x80 == 0 && second & 0x900 == 0x900;
            when(writeback, base) | when(load, rt)
        }
        0x7d => rd | when(first & 0x180 == 0x180, rt),
        // Coprocessors
        0x76 | 0x7e => {
            let pair = first & 0x1e0 == 0x40;
            when(first & 0x20 != 0, base) | when(pair, rt | base)
        }
        0x77 if first & 0x100 == 0 => when(second & 0x10 != 0, rt),
        0x7f if first & 0x100 == 0 => when(second & 0x10 != 0, rt),
        // Advanced SIMD data processing
        0x77 | 0x7f => 0,
        _ => u16::MAX,
    }
}

fn writes_a32(word: u32) -> u16 {
    let at = |shift: u32| 1_u16 << (word >> shift & 15);
    let bit = |bit: u32| word >> bit & 1 != 0;
    let when = |condition: bool, registers: u16| if condition { registers } else { 0 };
    // All but TST, TEQ, CMP and CMN, and what stands in the place of these.
    let computes = !bit(24) || bit(23);
    // Pre- and post-indexed loads and stores write the base.
    let base = when(!bit(24) || bit(21), at(16));
    if word >> 28 == 15 {
        return match word >> 24 & 15 {
            // Advanced SIMD data processing; loads and stores of it; hints
            2 | 3 => 0,
            4 if !bit(20) => when(word & 15 != 15, at(16)),
            5 | 7 => 0,
            _ => u16::MAX,
        };
    }
    match word >> 25 & 7 {
        0 if word & 0x90 == 0x90 => match word >> 5 & 3 {
            0 if bit(24) => at(12) | at(12) << 1,
            0 if bit(23) || bit(22) && !bit(21) => at(16) | at(12),
            0 => at(16),
            _ if bit(20) => base | at(12),
            2 => base | at(12) | at(12) << 1,
            _ => base,
        },
        // MRS, CLZ, signed multiplications of halfwords and others
        0 if !computes && !bit(20) => at(12) | at(16),
        1 if !computes && !bit(20) => when(!bit(21), at(12)),
        0 | 1 => when(computes, at(12)),
        // Media instructions: multiplications and divisions, then the others
        3 if bit(4) => match word >> 23 & 3 {
            2 => at(12) | at(16),
            3 if word >> 20 & 7 == 0 => at(16),
            _ => at(12),
        },
        2 | 3 => base | when(bit(20), at(12)),
        4 => when(bit(21), at(16)) | when(bit(20), word as u16),
        5 => 0,
        6 => when(bit(21), at(16)) | when(word >> 21 & 15 == 2, at(12) | at(16)),
        _ if bit(24) => 0,
        _ => when(bit(4), at(12)),
    }
}

#[cfg(test)]
#[path = "arm32_tests.rs"]
mod tests;
