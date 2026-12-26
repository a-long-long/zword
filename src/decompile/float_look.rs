//! A look at the instructions of an x86-64, AArch64 or ARM32 function for what
//! it may do with floating-point values, in front of its analysis.
//!
//! Every function that calls another one asks whether that one takes such a
//! value in a vector register (XMM0 to XMM7, V0 to V7, D0 to D7, under Go's
//! convention V0 to V15) or returns one in the first of them (`arm_vectors`),
//! and what the calls at its own end leave there (`float_results`). Most
//! functions do neither, and the analysis of a body costs far more than its
//! instructions do. So these are decoded once, along the direct branches, and
//! the full question is asked only where they do not rule it out: every doubt
//! is a yes.

use std::cell::Cell;
use std::collections::BTreeSet;

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Instruction, InstructionInfoFactory, Mnemonic, OpAccess,
    OpKind, Register,
};

pub(super) mod arm32;

use super::id_hash::{InputMap, InputSet};
use super::switch_targets;
use crate::image::Image;
use crate::ir::CallConvention;

/// Instructions of one function that are looked at.
const MAX_INSTRUCTIONS: usize = 1 << 14;
/// Bytes read at once.
const WINDOW: usize = 512;
/// The longest instruction.
const LONGEST: usize = 15;
/// Instructions of a function whose buffers a thread keeps for the next one.
const KEPT: usize = 1 << 10;

/// What the instructions of one function may do.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(super) struct Look {
    /// The registers it may read as it got them from its caller, one bit each.
    pub reads: u16,
    /// It puts away all 128 bits of one as it got it.
    pub stores: bool,
    /// It may leave a number of its own in the first register that nothing has
    /// read since. A zero may be one: `return 0.0` clears the register.
    pub leaves: bool,
    /// It may leave anything there that it wrote itself, a zero included.
    pub writes: bool,
    /// What the caller put into the first register may still stand there at
    /// the end: `double f(double x) { return x; }` is a `ret` alone.
    pub keeps: bool,
    /// Something it wrote there may stand in front of the last call, whose
    /// callee may keep it.
    pub before: bool,
    /// It may leave what a function called through a pointer left there.
    pub unknown: bool,
    /// The functions that may get a register as this one got it, and which
    /// registers those are.
    pub first: Vec<(u64, u16)>,
    /// Those of them that it goes on in with a jump, and does not call.
    pub jumps: Vec<u64>,
    /// The functions whose result this one may leave.
    pub last: Vec<u64>,
    /// Those whose result it may leave where the ones called behind them keep
    /// the register.
    pub earlier: Vec<u64>,
}

impl Look {
    /// That of a function which is not looked at to the end.
    fn open() -> Self {
        Self {
            reads: u16::MAX,
            stores: true,
            leaves: true,
            writes: true,
            keeps: true,
            before: true,
            unknown: true,
            ..Self::default()
        }
    }
}

/// The instructions of a function, and the convention it is called by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Code {
    SysvAmd64,
    A64,
    /// AArch64 under Go's register convention.
    GoA64,
    /// ARM32 that passes such values in VFP registers.
    Arm32,
}

impl Code {
    /// `None` for a convention whose functions are not looked at.
    pub(super) fn of(convention: CallConvention) -> Option<Self> {
        match convention {
            CallConvention::SysvAmd64 => Some(Self::SysvAmd64),
            CallConvention::Aapcs64 => Some(Self::A64),
            CallConvention::GoInternalArm64 => Some(Self::GoA64),
            CallConvention::Aapcs32Vfp => Some(Self::Arm32),
            _ => None,
        }
    }

    /// The registers that may hold what a caller passes. V8 to V15 are the
    /// caller's own but under Go's convention.
    fn arguments(self) -> u16 {
        if self == Self::GoA64 { u16::MAX } else { 0xff }
    }

    /// The code of an image that returns such a value in the first register.
    pub(super) fn of_image(image: &Image) -> Option<Self> {
        match image.info.architecture.as_str() {
            "x86_64" => Some(Self::SysvAmd64),
            "arm" if image.info.format == "elf" && image.arm32_vfp_arguments() => Some(Self::Arm32),
            name if crate::aarch64::is_aarch64(name) => Some(Self::A64),
            _ => None,
        }
    }
}

/// What one instruction does.
struct Step {
    next: [Option<u64>; 2],
    /// The registers it may read, and those it writes as a whole; one bit each.
    reads: u16,
    writes: u16,
    /// Those it puts away with all 128 bits.
    stores: u16,
    /// What becomes of the first register.
    first: First,
    /// It reads the first register for certain.
    used: bool,
    /// Nothing follows it in this function.
    leaves: bool,
}

impl Step {
    fn new(next: Option<u64>) -> Self {
        Self {
            next: [next, None],
            reads: 0,
            writes: 0,
            stores: 0,
            first: First::Kept,
            used: false,
            leaves: false,
        }
    }

    /// Whether it only leads to the instruction behind it.
    fn is_plain(&self) -> bool {
        self.reads | self.writes | self.stores == 0
            && self.first == First::Kept
            && !self.used
            && !self.leaves
            && self.next[1].is_none()
    }
}

/// What stands at an address.
enum Found {
    Step(Step),
    /// Nothing the analysis goes on with.
    End,
    /// The function goes on at a place the instruction does not tell.
    Open,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum First {
    Kept,
    /// Put away: what is left is no result.
    Used,
    /// All 128 bits put away by x86-64 code, which saves arguments so.
    Stored,
    /// 128 bits from memory: written, and no number.
    Plain,
    Number,
    /// What the function called left, by its address or by that of the slot
    /// which holds it; 0 where neither is known.
    Called(u64),
}

/// [`Look`] at the function at `entry`.
pub(super) fn look(image: &Image, entry: u64, code: Code) -> Look {
    let mut entry = entry;
    if code == Code::Arm32 {
        let Some(mode) = crate::analysis::observed_arm_mode_with(image, entry, true) else {
            return Look::open();
        };
        entry |= u64::from(mode == crate::arm32::ArmMode::Thumb);
        if let Some(found) = arm32::stub(image, entry) {
            return found;
        }
    } else if code != Code::SysvAmd64 && crate::analysis::import_stub_slot(image, entry).is_some() {
        return Look::default();
    }
    let mut room = ROOM.take().unwrap_or_default();
    let found = steps(image, entry, code, &mut room).then(|| ways(&mut room, code));
    if room.found.steps.capacity() <= KEPT {
        ROOM.set(Some(room));
    }
    found
        .or_else(|| whole(image, entry, code))
        .unwrap_or_else(Look::open)
}

thread_local! {
    static ROOM: Cell<Option<Box<Room>>> = const { Cell::new(None) };
}

/// The buffers of a look.
#[derive(Default)]
struct Room {
    factory: Factory,
    window: Window,
    conditional: arm32::Conditional,
    found: Steps,
    /// The edge that leads to each step, and for each edge the next one to the
    /// same step. Those of step `n` are `2 * n` and `2 * n + 1`.
    to: Vec<u32>,
    edges: Vec<[u32; 2]>,
    held: Vec<u16>,
    marks: Vec<u8>,
    /// Steps, and what has been done with the register behind them.
    waiting: Vec<(u32, u8)>,
    calls: Vec<u32>,
}

struct Factory(InstructionInfoFactory);

impl Default for Factory {
    fn default() -> Self {
        Self(InstructionInfoFactory::new())
    }
}

/// The instructions of a function in the order they are found in, its first one
/// in front. Those that do nothing with the registers are one step together,
/// for they are most of them; a jump to any of these is one to all.
#[derive(Default)]
struct Steps {
    steps: Vec<(u64, Step)>,
    /// The last step is of that kind.
    plain: bool,
    /// The instructions in all steps.
    count: usize,
    places: Places,
    waiting: Vec<u64>,
}

/// Where the code goes on behind an instruction.
enum Goes {
    To(u64),
    Ends,
    /// At a place the instruction does not tell.
    Open,
}

impl Steps {
    fn start(&mut self, entry: u64) {
        self.steps.clear();
        self.plain = false;
        self.count = 0;
        self.places.start(entry);
        self.waiting.clear();
        self.waiting.push(entry);
    }

    fn is_full(&self) -> bool {
        self.count >= MAX_INSTRUCTIONS
    }

    /// Adds the instruction `at`, which only leads to `next`.
    fn pass(&mut self, at: u64, next: u64) -> Goes {
        match self.steps.last_mut() {
            Some((_, last)) if self.plain && last.next[0] == Some(at) => {
                last.next[0] = Some(next);
            }
            _ => self.steps.push((at, Step::new(Some(next)))),
        }
        self.plain = true;
        self.count += 1;
        self.places.set(at, self.steps.len() as u16);
        Goes::To(next)
    }

    fn add(&mut self, at: u64, here: Found) -> Goes {
        let step = match here {
            Found::Step(step) => step,
            Found::End => {
                self.places.set(at, Places::NO_STEP);
                return Goes::Ends;
            }
            Found::Open => return Goes::Open,
        };
        let [next, other] = step.next;
        if let Some(next) = next.filter(|_| step.is_plain()) {
            return self.pass(at, next);
        }
        self.plain = false;
        self.count += 1;
        self.steps.push((at, step));
        self.places.set(at, self.steps.len() as u16);
        self.waiting.extend(other);
        next.map_or(Goes::Ends, Goes::To)
    }

    /// Adds the jump `at`, which leads to each of `targets`. A step has two
    /// ways on, so there are more of them, at places where no code is.
    fn spread(&mut self, at: u64, targets: &[u64]) -> bool {
        self.count += targets.len();
        if self.count > MAX_INSTRUCTIONS {
            return false;
        }
        self.plain = false;
        let mut from = at;
        for (number, &to) in targets.iter().enumerate() {
            let mut step = Step::new(Some(to));
            let more = !(self.steps.len() as u64);
            if number + 1 < targets.len() {
                step.next[1] = Some(more);
            }
            self.steps.push((from, step));
            self.places.set(from, self.steps.len() as u16);
            self.waiting.push(to);
            from = more;
        }
        true
    }

    /// The number of the step at `to`, where the step `from` leads.
    fn number(&self, from: usize, to: u64) -> Option<usize> {
        if self.steps.get(from + 1).is_some_and(|next| next.0 == to) {
            return Some(from + 1);
        }
        match self.places.get(to) {
            0 | Places::NO_STEP => None,
            number => Some(usize::from(number) - 1),
        }
    }
}

/// What stands at the places looked at: the number of the step, from 1 on, or
/// [`Self::NO_STEP`].
#[derive(Default)]
struct Places {
    first: u64,
    /// By the distance from `first`.
    near: Vec<u16>,
    far: InputMap<u64, u16>,
}

const _: () = assert!(MAX_INSTRUCTIONS < Places::NO_STEP as usize);

impl Places {
    const NO_STEP: u16 = u16::MAX;
    const NEAR: u64 = 1 << 15;

    fn start(&mut self, first: u64) {
        self.first = first;
        self.near.clear();
        self.far.clear();
    }

    /// 0 for a place that was not looked at.
    fn get(&self, place: u64) -> u16 {
        let distance = place.wrapping_sub(self.first);
        let found = if distance < Self::NEAR {
            self.near.get(distance as usize)
        } else {
            self.far.get(&place)
        };
        found.copied().unwrap_or(0)
    }

    fn set(&mut self, place: u64, number: u16) {
        let distance = place.wrapping_sub(self.first);
        if distance >= Self::NEAR {
            self.far.insert(place, number);
            return;
        }
        let distance = distance as usize;
        if distance >= self.near.len() {
            self.near.resize((distance | 255) + 1, 0);
        }
        self.near[distance] = number;
    }
}

/// No edge.
const NONE: u32 = u32::MAX;

/// The steps that lead to the step `at`, see [`Room::to`].
fn before<'a>(to: &[u32], edges: &'a [[u32; 2]], at: u32) -> impl Iterator<Item = u32> + 'a {
    let mut edge = to[at as usize];
    std::iter::from_fn(move || {
        let from = (edge != NONE).then_some(edge / 2)?;
        edge = edges[from as usize][edge as usize % 2];
        Some(from)
    })
}

/// [`Look`] at a function by its steps.
fn ways(room: &mut Room, code: Code) -> Look {
    let Room {
        found: all,
        to,
        edges,
        held,
        marks,
        waiting,
        calls,
        ..
    } = room;
    let steps = &all.steps;
    let count = steps.len();
    let mut found = Look::default();
    // The registers that hold what the caller put there, on some path. A call
    // ends that.
    held.clear();
    held.resize(count, 0);
    held[0] = code.arguments();
    waiting.clear();
    waiting.push((0, 0));
    while let Some((at, _)) = waiting.pop() {
        let at = at as usize;
        let step = &steps[at].1;
        found.reads |= held[at] & step.reads;
        found.stores |= held[at] & step.stores != 0;
        if let First::Called(to) = step.first {
            if to != 0 {
                found.first.push((to, held[at]));
                if step.leaves {
                    found.jumps.push(to);
                }
            }
            continue;
        }
        let left = held[at] & !step.writes;
        for &next in step.next.iter().flatten() {
            if let Some(next) = all.number(at, next)
                && left & !held[next] != 0
            {
                held[next] |= left;
                waiting.push((next as u32, 0));
            }
        }
    }
    to.clear();
    to.resize(count, NONE);
    edges.clear();
    edges.resize(count, [NONE; 2]);
    for (from, (_, step)) in steps.iter().enumerate() {
        for (side, next) in step.next.iter().enumerate() {
            if let Some(next) = next.and_then(|next| all.number(from, next)) {
                edges[from][side] = std::mem::replace(&mut to[next], (2 * from + side) as u32);
            }
        }
    }
    // What stands in the first register where the function ends, and what an
    // instruction behind it has done with it: read it, or put it away whole.
    const READ: u8 = 1;
    const STORED: u8 = 2;
    // A mark is the least of these a step was seen with; and in front of the
    // last calls it was seen, too.
    const UNSEEN: u8 = 3;
    const EARLIER: u8 = 4;
    let mut received = false;
    marks.clear();
    marks.resize(count, UNSEEN);
    calls.clear();
    let ends = (0u32..).zip(steps).filter(|(_, (_, step))| step.leaves);
    waiting.extend(ends.map(|(at, _)| (at, 0)));
    while let Some((at, done)) = waiting.pop() {
        let mark = &mut marks[at as usize];
        if *mark <= done {
            continue;
        }
        let new = std::mem::replace(mark, done) == UNSEEN;
        let step = &steps[at as usize].1;
        match step.first {
            First::Kept | First::Stored => {
                received |= at == 0;
                let done = match step.first {
                    First::Stored => STORED,
                    _ if step.used => done.max(READ),
                    _ => done,
                };
                found.keeps |= at == 0 && done != STORED;
                waiting.extend(before(to, edges, at).map(|from| (from, done)));
            }
            First::Used => {}
            First::Plain => found.writes |= done != STORED,
            First::Number => {
                found.leaves |= done == 0;
                found.writes |= done != STORED;
            }
            First::Called(0) => found.unknown |= done != STORED,
            First::Called(to) => {
                if new {
                    found.last.push(to);
                    calls.push(at);
                }
            }
        }
    }
    // What stands there in front of them.
    while let Some(call) = calls.pop() {
        waiting.extend(before(to, edges, call).map(|from| (from, 0)));
        while let Some((at, _)) = waiting.pop() {
            let mark = &mut marks[at as usize];
            if *mark & EARLIER != 0 {
                continue;
            }
            *mark |= EARLIER;
            match steps[at as usize].1.first {
                First::Kept | First::Stored => {
                    waiting.extend(before(to, edges, at).map(|from| (from, 0)));
                }
                First::Plain | First::Number => found.before = true,
                First::Used | First::Called(0) => {}
                First::Called(to) => {
                    found.earlier.push(to);
                    calls.push(at);
                }
            }
        }
    }
    // `return c ? 0.0 : x` hands its argument back and reads it nowhere. What
    // was put away whole is no `0.0`.
    found.reads |= u16::from(received && found.writes);
    found.first.sort_unstable();
    found.first.dedup_by(|(next, more), (to, held)| {
        let same = next == to;
        *held |= if same { *more } else { 0 };
        same
    });
    for calls in [&mut found.jumps, &mut found.last, &mut found.earlier] {
        calls.sort_unstable();
        calls.dedup();
    }
    found
}

/// Bytes of a function that is read from its start to its end.
const MAX_WHOLE: u64 = 1 << 16;

/// [`Look`] at a function that goes on at a place its instructions do not tell,
/// by all the instructions up to its known end: where none touches a register,
/// only what it calls can. `None` where one does, or where this does not show
/// it. A `switch` of a table of distances adds one to an address right in front
/// of its jump; any other jump may go to another function. ARM32 code has its
/// tables between the instructions.
fn whole(image: &Image, entry: u64, code: Code) -> Option<Look> {
    if code == Code::Arm32 {
        return None;
    }
    let end = (*image.function_extents().get(&entry)?)?;
    if end.checked_sub(entry)? > MAX_WHOLE {
        return None;
    }
    let mut factory = InstructionInfoFactory::new();
    let mut window = Window::default();
    let (mut called, mut jumps) = (BTreeSet::new(), BTreeSet::new());
    // Which ways lead past all calls is not told.
    let mut found = Look {
        keeps: true,
        ..Look::default()
    };
    let mut at = entry;
    // The register that holds a sum of two others.
    let mut sum = None;
    while at < end {
        let bytes = window.bytes(image, at)?;
        // The first register an instruction names, and whether it adds to it.
        let (here, size, named, adds) = if code == Code::SysvAmd64 {
            let decoded = Decoder::with_ip(64, bytes, at, DecoderOptions::NONE).decode();
            let two =
                decoded.op0_kind() == OpKind::Register && decoded.op1_kind() == OpKind::Register;
            (
                x86_step(image, &mut factory, &decoded),
                decoded.len() as u64,
                decoded.op0_register().full_register() as u32,
                decoded.mnemonic() == Mnemonic::Add && two,
            )
        } else {
            let &[a, b, c, d, ..] = bytes else {
                return None;
            };
            let word = u32::from_le_bytes([a, b, c, d]);
            let go = (code == Code::GoA64).then_some(entry);
            let here = a64_step(image, at, word, go);
            // `add x, x, w, uxtb #2`, `add x, x, x`; and `br x`.
            let adds = matches!(word >> 21, 0x458 | 0x459);
            let named = if word >> 25 == 0x6b {
                word >> 5 & 31
            } else {
                word & 31
            };
            (here, 4, named, adds)
        };
        at += size;
        let step = match here {
            Found::Step(step) => step,
            Found::Open => {
                found.unknown |= sum != Some(named);
                continue;
            }
            Found::End => return None,
        };
        if adds {
            sum = Some(named);
        } else if sum == Some(named) {
            sum = None;
        }
        // Behind the last instruction the next function begins. Only a call can
        // stand there, one that does not return.
        let inside = |to: &u64| {
            (entry..end).contains(to) || *to == end && matches!(step.first, First::Called(_))
        };
        if step.reads != 0
            || step.writes != 0
            || matches!(step.first, First::Plain | First::Number)
            || !step.next.iter().flatten().all(inside)
        {
            return None;
        }
        match step.first {
            First::Called(0) => found.unknown = true,
            First::Called(to) => {
                called.insert(to);
                if step.leaves {
                    jumps.insert(to);
                }
            }
            _ => {}
        }
    }
    found.first = called.iter().map(|&to| (to, u16::MAX)).collect();
    found.jumps = jumps.into_iter().collect();
    found.last = called.into_iter().collect();
    Some(found)
}

/// The instructions that direct branches lead to from `entry`, into
/// [`Room::found`]. `false` where the function goes on at a place the
/// instructions do not tell, and for one that is too long.
fn steps(image: &Image, entry: u64, code: Code, room: &mut Room) -> bool {
    let Room {
        factory,
        window,
        conditional,
        found,
        ..
    } = room;
    found.start(entry);
    window.length = 0;
    conditional.clear();
    let go = (code == Code::GoA64).then_some(entry);
    let mut decoded = Instruction::default();
    let mut switches = None;
    while let Some(mut at) = found.waiting.pop() {
        while found.places.get(at) == 0 {
            if found.is_full() {
                return false;
            }
            let address = match code {
                Code::Arm32 => arm32::split(at).0,
                _ => at,
            };
            let goes = match window.bytes(image, address) {
                Some(bytes) if code == Code::SysvAmd64 => {
                    let mut decoder = Decoder::with_ip(64, bytes, at, DecoderOptions::NONE);
                    loop {
                        decoder.decode_out(&mut decoded);
                        let passes =
                            decoded.flow_control() == FlowControl::Next && !names_vector(&decoded);
                        let goes = match passes {
                            true => found.pass(at, decoded.next_ip()),
                            false => found.add(at, x86_step(image, &mut factory.0, &decoded)),
                        };
                        // On with the same bytes, where another whole
                        // instruction stands there.
                        match goes {
                            Goes::To(next)
                                if next == decoder.ip()
                                    && decoder.position() + LONGEST <= bytes.len()
                                    && !found.is_full()
                                    && found.places.get(next) == 0 =>
                            {
                                at = next;
                            }
                            _ => break goes,
                        }
                    }
                }
                Some(bytes) if code == Code::Arm32 => {
                    found.add(at, arm32::step(image, at, bytes, conditional))
                }
                Some([a, b, c, d, ..]) => {
                    let word = u32::from_le_bytes([*a, *b, *c, *d]);
                    found.add(at, a64_step(image, at, word, go))
                }
                _ => found.add(at, Found::End),
            };
            match goes {
                Goes::To(next) => at = next,
                Goes::Ends => break,
                Goes::Open if code == Code::SysvAmd64 => {
                    let switches =
                        switches.get_or_insert_with(|| switch_targets::switches(image, entry));
                    let is_jump = decoded.flow_control() == FlowControl::IndirectBranch;
                    let switches = switches.as_ref().filter(|_| is_jump);
                    let Some(targets) = switches.and_then(|all| all.targets(at)) else {
                        return false;
                    };
                    if !found.spread(at, targets) {
                        return false;
                    }
                    break;
                }
                Goes::Open => return false,
            }
        }
    }
    !found.steps.is_empty()
}

/// Whether what is known by name counts for a jump to `to`: the stub of an
/// import, or a function with a symbol.
fn is_named(image: &Image, to: u64) -> bool {
    image.function_extents().contains_key(&to)
        || crate::analysis::import_stub_slot(image, to).is_some()
}

/// Where the code behind a call at the end of a function belongs to another
/// one: the call does not return.
fn behind(image: &Image, next: u64) -> Option<u64> {
    (!image.function_extents().contains_key(&next)).then_some(next)
}

fn x86_step(image: &Image, factory: &mut InstructionInfoFactory, decoded: &Instruction) -> Found {
    // The analysis goes no further here either.
    if decoded.is_invalid() {
        return Found::End;
    }
    let mut step = Step::new(None);
    access(factory, decoded, &mut step);
    match decoded.flow_control() {
        FlowControl::Next => step.next[0] = Some(decoded.next_ip()),
        FlowControl::ConditionalBranch => {
            step.next = [Some(decoded.next_ip()), Some(decoded.near_branch_target())];
        }
        FlowControl::UnconditionalBranch => {
            let to = decoded.near_branch_target();
            if is_named(image, to) {
                step.first = First::Called(to);
                step.leaves = true;
            } else {
                step.next[0] = Some(to);
            }
        }
        FlowControl::Return => step.leaves = true,
        FlowControl::Call if is_system_call(decoded.mnemonic()) => {
            step.next[0] = Some(decoded.next_ip());
        }
        FlowControl::Call | FlowControl::IndirectCall => {
            step.first = First::Called(match decoded.op0_kind() {
                OpKind::NearBranch64 => decoded.near_branch_target(),
                _ if is_pointer(decoded) => decoded.memory_displacement64(),
                _ => 0,
            });
            step.next[0] = behind(image, decoded.next_ip());
        }
        // Through a pointer to another function. Any other one may be a
        // `switch`, which goes by an index.
        FlowControl::IndirectBranch
            if decoded.op0_kind() == OpKind::Memory
                && decoded.memory_base() != Register::None
                && !decoded.is_ip_rel_memory_operand()
                && decoded.memory_index() == Register::None =>
        {
            step.first = First::Called(0);
            step.leaves = true;
        }
        FlowControl::IndirectBranch if is_pointer(decoded) => {
            step.first = First::Called(decoded.memory_displacement64());
            step.leaves = true;
        }
        FlowControl::IndirectBranch | FlowControl::XbeginXabortXend => return Found::Open,
        // The analysis goes no further here.
        FlowControl::Interrupt | FlowControl::Exception => {}
    }
    Found::Step(step)
}

/// The A64 instruction `word` at `at`. `go`: the entry of a function under
/// Go's convention.
fn a64_step(image: &Image, at: u64, word: u32, go: Option<u64>) -> Found {
    let next = at.wrapping_add(4);
    // A signed distance in instructions: `bits` of them from bit `low` on.
    let target = |low: u32, bits: u32| {
        let distance = (word << (32 - low - bits)) as i32 >> (32 - bits);
        at.wrapping_add_signed(i64::from(distance) * 4)
    };
    // `udf`: data.
    if word >> 16 == 0 {
        return Found::End;
    }
    let mut step = Step::new(Some(next));
    if word >> 26 & 7 != 0b101 {
        a64_access(word, &mut step);
        return Found::Step(step);
    }
    match word >> 24 {
        0x14..=0x17 => {
            let to = target(0, 26);
            if is_named(image, to) {
                step.first = First::Called(to);
                step.leaves = true;
                step.next[0] = None;
            } else {
                step.next[0] = Some(to);
            }
        }
        0x94..=0x97 => {
            // Go's stack growth starts the function again (`calls::
            // restarting_blocks`).
            if go.is_some_and(|entry| starts_again(image, next, entry)) {
                step.next[0] = None;
            } else {
                step.first = First::Called(target(0, 26));
                step.next[0] = behind(image, next);
            }
        }
        // B.cond, CBZ and CBNZ, TBZ and TBNZ.
        0x54 | 0x34 | 0x35 | 0xb4 | 0xb5 => step.next[1] = Some(target(5, 19)),
        0x36 | 0x37 | 0xb6 | 0xb7 => step.next[1] = Some(target(5, 14)),
        // A trap may be the end of the function.
        0xd4 if word & 0xffe0_001c != 0xd400_0000 => step.next[0] = behind(image, next),
        0xd4 | 0xd5 => {}
        0xd6 | 0xd7 => match word >> 21 & 7 {
            1 => {
                step.first = First::Called(0);
                step.next[0] = behind(image, next);
            }
            2 => {
                step.leaves = true;
                step.next[0] = None;
            }
            0 if jumps_through_a_pointer(image, at, word) => {
                step.first = First::Called(0);
                step.leaves = true;
                step.next[0] = None;
            }
            _ => return Found::Open,
        },
        _ => return Found::Open,
    }
    Found::Step(step)
}

/// Whether the `br` at `at` goes to an address loaded from a fixed place behind
/// a register: a function pointer. A `switch` adds to the address of its table
/// or loads from it by an index.
fn jumps_through_a_pointer(image: &Image, at: u64, word: u32) -> bool {
    const BEFORE: u64 = 8;
    let register = word >> 5 & 31;
    let mut buffer = [0; 4 * BEFORE as usize];
    let Ok(bytes) = image.read_code_into(at.wrapping_sub(4 * BEFORE), &mut buffer) else {
        return false;
    };
    if bytes.len() != 4 * BEFORE as usize {
        return false;
    }
    for bytes in bytes.rchunks_exact(4) {
        let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        // A branch or a call. `nop`, `bti` and `autiasp` are in the same group.
        if word >> 26 & 7 == 0b101 && word >> 22 != 0x354 {
            return false;
        }
        // `ldr x, [x, #n]`; `ldp` has another register in the middle.
        if word & 31 == register {
            return word & 0xffc0_0000 == 0xf940_0000;
        }
        if word >> 27 & 7 == 0b101 && word >> 10 & 31 == register {
            return false;
        }
    }
    false
}

/// Whether the code at `at` only loads registers and jumps to `entry`.
fn starts_again(image: &Image, at: u64, entry: u64) -> bool {
    let mut buffer = [0; 256];
    let Ok(bytes) = image.read_code_into(at, &mut buffer) else {
        return false;
    };
    for (index, bytes) in bytes.chunks_exact(4).enumerate() {
        let word = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        match word >> 26 {
            0b00_0101 => {
                let distance = i64::from((word << 6) as i32 >> 6) * 4;
                return at
                    .wrapping_add(4 * index as u64)
                    .wrapping_add_signed(distance)
                    == entry;
            }
            other if other & 7 == 0b101 => return false,
            _ => {}
        }
    }
    false
}

/// The vector registers an A64 instruction that is no branch reads and writes.
/// What is not told apart here may read all it names.
fn a64_access(word: u32, step: &mut Step) {
    let field = |low: u32| word >> low & 31;
    let bit = |register: u32| 1u16.checked_shl(register).unwrap_or(0);
    let (d, n, a, m) = (field(0), field(5), field(10), field(16));
    let write = |step: &mut Step, register: u32| {
        step.writes |= bit(register);
        if register == 0 {
            step.first = First::Number;
        }
    };
    match word >> 25 & 15 {
        // Loads and stores of vector registers.
        4 | 6 | 12 | 14 if word >> 26 & 1 != 0 => {
            let load = word >> 22 & 1 != 0;
            // All 128 bits put away are no number read, and brought they are no
            // number either.
            let (registers, whole) = match word >> 27 & 7 {
                0b011 if word >> 24 & 1 == 0 => return write(step, d),
                0b101 => ([Some(d), Some(a)], word >> 30 == 2),
                0b111 if word >> 24 & 1 != 0 || word & 0x0020_0c00 != 0x0020_0000 => {
                    ([Some(d), None], word >> 30 == 0 && word >> 23 & 1 != 0)
                }
                // Several registers or lanes.
                _ => {
                    let count = match word >> 12 & 15 {
                        _ if word >> 24 & 0x3f != 0b00_1100 || !load => None,
                        0b0111 => Some(1),
                        0b1010 => Some(2),
                        0b0110 => Some(3),
                        0b0010 => Some(4),
                        _ => None,
                    };
                    for register in (d..d + count.unwrap_or(4)).map(|register| register % 32) {
                        if count.is_some() {
                            write(step, register);
                        } else {
                            step.reads |= bit(register);
                        }
                        if register == 0 {
                            // `ld1` of whole registers.
                            step.first = match count.is_some() && word >> 30 & 1 != 0 {
                                true => First::Plain,
                                false => First::Number,
                            };
                        }
                    }
                    return;
                }
            };
            for register in registers.into_iter().flatten() {
                if load {
                    write(step, register);
                    if whole && register == 0 {
                        step.first = First::Plain;
                    }
                } else {
                    if whole {
                        step.stores |= bit(register);
                    } else {
                        step.reads |= bit(register);
                    }
                    if register == 0 {
                        step.first = First::Used;
                    }
                }
            }
        }
        // Computations with them.
        7 | 15 => {
            let scalar = word & 0x5f20_0000 == 0x1e20_0000;
            let kind = word >> 10 & 63;
            if word & 0x5f00_0000 == 0x1f00_0000 {
                step.reads |= bit(n) | bit(m) | bit(a);
                step.used = n == 0 || m == 0 || a == 0;
                write(step, d);
            } else if word & 0x5f20_0000 == 0x1e00_0000 || scalar && kind == 0 {
                // From or to a general register.
                match (word >> 16 & 7, word >> 19 & 3) {
                    (2 | 3 | 7, 0) => write(step, d),
                    (7, _) => {
                        step.reads |= bit(d) | bit(n);
                        if d == 0 {
                            step.first = First::Number;
                        }
                    }
                    _ => {
                        step.reads |= bit(n);
                        step.used = n == 0;
                    }
                }
            } else if scalar && (kind & 15 == 0b1000 || kind & 3 == 0b01) {
                // Comparisons.
                step.reads |= bit(n) | bit(m);
                step.used = n == 0;
            } else if scalar && kind & 7 == 0b100 {
                write(step, d);
            } else if scalar && kind & 31 == 0b1_0000 {
                step.reads |= bit(n);
                step.used = n == 0;
                write(step, d);
            } else if scalar && kind & 3 != 0 {
                step.reads |= bit(n) | bit(m);
                step.used = n == 0 || m == 0;
                write(step, d);
            } else if word & 0x9ff8_0400 == 0x0f00_0400 && word >> 12 & 1 == 0
                // `dup` of a general register.
                || word & 0xbfe0_fc00 == 0x0e00_0c00
            {
                write(step, d);
            } else if word & 0xbfe0_ec00 == 0x0e00_2c00 {
                // `umov` and `smov` of a lane.
                step.reads |= bit(n);
                step.used = n == 0;
            } else if is_of_two(word) {
                step.reads |= bit(n) | bit(m);
                step.used = n == 0 || m == 0;
                write(step, d);
            } else {
                // Where it writes a register, it may read that one.
                step.reads |= bit(d) | bit(n) | bit(m) | bit(a);
                step.reads |= (1..4).fold(0, |all, by| all | bit((n + by) % 32));
                write(step, d);
            }
        }
        // Scalable vectors and matrices.
        0 | 2 => {
            step.reads = u16::MAX;
            step.first = First::Number;
        }
        _ => {}
    }
}

/// Whether a vector operation of three registers writes the first of them from
/// the other two alone: sums, comparisons, the greater or lesser one, and the
/// bits of both.
fn is_of_two(word: u32) -> bool {
    let (from_unsigned, size) = (word >> 29 & 1 != 0, word >> 22 & 3);
    word & 0x9f20_0400 == 0x0e20_0400
        && match word >> 11 & 31 {
            0b00011 => !from_unsigned || size == 0,
            0b00110 | 0b00111 | 0b01100 | 0b01101 | 0b10000 | 0b10001 | 0b10100 | 0b10101
            | 0b10111 => true,
            _ => false,
        }
}

fn is_system_call(mnemonic: Mnemonic) -> bool {
    matches!(mnemonic, Mnemonic::Syscall | Mnemonic::Sysenter)
}

/// Whether a jump goes through a pointer at a fixed address.
fn is_pointer(instruction: &Instruction) -> bool {
    instruction.op0_kind() == OpKind::Memory
        && matches!(
            instruction.memory_base(),
            Register::RIP | Register::EIP | Register::None
        )
        && instruction.memory_index() == Register::None
}

/// Whether `instruction` does anything with a vector register.
fn names_vector(instruction: &Instruction) -> bool {
    use Mnemonic::*;
    let named = (0..instruction.op_count()).any(|operand| {
        instruction.op_kind(operand) == OpKind::Register
            && instruction.op_register(operand).is_vector_register()
    });
    // These take one that the instruction does not name.
    named
        || matches!(
            instruction.mnemonic(),
            Vzeroall | Pcmpistrm | Pcmpestrm | Pcmpestrm64 | Vpcmpistrm | Vpcmpestrm | Vpcmpestrm64
        )
}

/// The vector registers `instruction` reads and writes.
fn access(factory: &mut InstructionInfoFactory, instruction: &Instruction, step: &mut Step) {
    use Mnemonic::*;
    if !names_vector(instruction) {
        return;
    }
    let mnemonic = instruction.mnemonic();
    let whole = matches!(
        mnemonic,
        Movaps
            | Movups
            | Movapd
            | Movupd
            | Movdqa
            | Movdqu
            | Vmovaps
            | Vmovups
            | Vmovapd
            | Vmovupd
            | Vmovdqa
            | Vmovdqu
    );
    // All 128 bits put away: the prologue of a function with a variable
    // argument list, or a save. No number is read.
    if whole && instruction.op0_kind() == OpKind::Memory {
        let register = instruction.op1_register();
        if register.is_vector_register() && register.number() < 8 {
            step.stores = 1 << register.number();
        }
        if step.stores == 1 {
            step.first = First::Stored;
            step.used = true;
        }
        return;
    }
    let cleared = matches!(
        mnemonic,
        Pxor | Xorps | Xorpd | Vpxor | Vxorps | Vxorpd | Vpxord | Vpxorq
    ) && {
        let last = instruction.op_count() - 1;
        instruction.op_kind(last) == OpKind::Register
            && instruction.op_register(last) == instruction.op_register(last - 1)
    };
    let loaded = whole && instruction.op1_kind() == OpKind::Memory;
    for used in factory.info(instruction).used_registers() {
        let register = used.register();
        if !register.is_vector_register() || register.number() >= 8 {
            continue;
        }
        let bit = 1u16 << register.number();
        let (reads, writes) = match used.access() {
            OpAccess::Read | OpAccess::CondRead => (true, false),
            OpAccess::Write => (false, true),
            OpAccess::ReadWrite | OpAccess::ReadCondWrite | OpAccess::CondWrite => (true, true),
            _ => (false, false),
        };
        if reads && !cleared {
            step.reads |= bit;
            step.used |= bit == 1 && used.access() == OpAccess::Read;
        }
        if writes {
            step.writes |= bit;
            if bit == 1 {
                step.first = match loaded {
                    true => First::Plain,
                    false => First::Number,
                };
            }
        }
    }
}

/// The bytes around the instruction at hand.
struct Window {
    start: u64,
    length: usize,
    bytes: [u8; WINDOW],
}

impl Default for Window {
    fn default() -> Self {
        Self {
            start: 0,
            length: 0,
            bytes: [0; WINDOW],
        }
    }
}

impl Window {
    fn bytes(&mut self, image: &Image, at: u64) -> Option<&[u8]> {
        let place = at.wrapping_sub(self.start);
        if place >= WINDOW as u64 || place as usize + LONGEST > self.length {
            self.length = 0;
            self.length = image.read_code_into(at, &mut self.bytes).ok()?.len();
            self.start = at;
        }
        let place = (at - self.start) as usize;
        Some(&self.bytes[place..self.length]).filter(|bytes| !bytes.is_empty())
    }
}

/// What is known of the functions looked at so far.
#[derive(Default)]
pub(super) struct Looks {
    seen: InputMap<u64, std::sync::Arc<Look>>,
    /// The registers that a function does not take such a value in, and
    /// [`RETURNS`] if it does not return one, with all that it calls.
    without: InputMap<u64, u32>,
    /// The functions that call more others than [`may_pass`] follows.
    wide: InputSet<u64>,
    /// What [`may_take`] found of a function: with twice the levels of calls
    /// that counted, and one more where putting a register away did.
    takes: InputMap<(u64, u8), bool>,
    /// The code that a call of an address reaches, or that it is an import.
    code: InputMap<u64, Option<u64>>,
}

/// `find` of what a call of `at` reaches, remembered: its code in the image,
/// `None` for an import.
pub(super) fn code_at(
    looks: &std::sync::Mutex<Looks>,
    image: &Image,
    at: u64,
    find: impl FnOnce() -> Option<u64>,
) -> Option<u64> {
    let held = || looks.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(&known) = held().code.get(&at) {
        return known;
    }
    let found = find();
    let mut looks = held();
    if image.capture_failure().is_none() && looks.code.len() < MAX_KNOWN {
        looks.code.insert(at, found);
    }
    found
}

/// Functions one answer looks at.
const MAX_FUNCTIONS: usize = 64;
/// Those called in front of the last calls of one function that are looked at.
const MAX_EARLIER: usize = 256;
/// Functions remembered per image.
const MAX_KNOWN: usize = 1 << 18;
/// Functions [`may_pass`] follows, which remembers what it finds of all.
const MAX_FOLLOWED: usize = 1024;
/// The bit behind those of the registers: a value is returned.
const RETURNS: u32 = 1 << 16;

/// [`look`], remembered.
fn looked_at(
    looks: &std::sync::Mutex<Looks>,
    image: &Image,
    entry: u64,
    code: Code,
) -> std::sync::Arc<Look> {
    let held = || looks.lock().unwrap_or_else(|error| error.into_inner());
    if let Some(found) = held().seen.get(&entry) {
        return found.clone();
    }
    let found = std::sync::Arc::new(look(image, entry, code));
    let mut looks = held();
    if image.capture_failure().is_none() && looks.seen.len() < MAX_KNOWN {
        looks.seen.insert(entry, found.clone());
    }
    found
}

/// What is known of a function that another one calls last.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Last {
    /// It returns such a value, or nothing is known of it.
    Leaves,
    /// It is known by name, and nothing says that it does.
    Nothing,
    /// Its code, in the image.
    Code(u64),
}

impl Last {
    /// What is known of an import: `declared` says whether its declaration has
    /// such a result, `named` that the image has its name.
    pub(super) fn of_import(code: Code, declared: Option<bool>, named: bool) -> Self {
        match declared {
            Some(true) => Self::Leaves,
            Some(false) => Self::Nothing,
            // The question goes on to the callers in x86-64 code, and they may
            // read what the import left. In other code it ends here.
            None if named && code != Code::SysvAmd64 => Self::Nothing,
            None => Self::Leaves,
        }
    }
}

/// Whether the function at `entry` may leave a value in the first register at
/// its end, itself or by what it calls last, or something not known. `last`
/// says what is known of the function or slot at an address.
pub(super) fn may_leave(
    looks: &std::sync::Mutex<Looks>,
    image: &Image,
    entry: u64,
    code: Code,
    last: &mut dyn FnMut(u64) -> Last,
) -> bool {
    // The stub of an import says nothing itself.
    let entry = match last(entry) {
        Last::Code(own) => own,
        Last::Leaves => return true,
        Last::Nothing => return false,
    };
    // The functions, and whether a value may stand in the register in front of
    // the call.
    let mut seen = vec![(entry, false)];
    let mut next = 0;
    // The calls in front of the last ones, which count where one of those keeps
    // the register.
    let mut earlier = Vec::new();
    let mut kept = false;
    while let Some(&(at, over)) = seen.get(next) {
        next += 1;
        if seen.len() > MAX_FUNCTIONS || !image.is_executable_address(at) {
            return true;
        }
        let found = looked_at(looks, image, at, code);
        if found.writes || found.unknown || over && found.keeps {
            return true;
        }
        kept |= at != entry && found.keeps;
        earlier.extend(found.earlier.iter().copied());
        for &to in &found.last {
            match last(to) {
                // What leads back to the function itself is a question of its
                // own.
                Last::Code(own) if own == entry => return true,
                Last::Code(own) => {
                    let one = (own, over || found.before);
                    if !seen.contains(&one) {
                        seen.push(one);
                    }
                }
                Last::Leaves => return true,
                Last::Nothing => {}
            }
        }
    }
    if !kept {
        return false;
    }
    // Of these only a value that is known to be left there stands over a call.
    let mut waiting = earlier;
    let mut seen = BTreeSet::from([entry]);
    while let Some(to) = waiting.pop() {
        match last(to) {
            Last::Code(own) => {
                if seen.insert(own) {
                    if seen.len() > MAX_EARLIER || !image.is_executable_address(own) {
                        return true;
                    }
                    let found = looked_at(looks, image, own, code);
                    if found.writes {
                        return true;
                    }
                    waiting.extend(&found.last);
                }
            }
            Last::Leaves => return true,
            Last::Nothing => {}
        }
    }
    false
}

/// Whether the function at `entry` may use what its caller left in a vector
/// register, itself or by a function it calls while the register still holds
/// it. `calls` is how many levels of calls count, and with `stores` putting one
/// away does, too: the prologue of a function with a variable argument list
/// does that. `first` says what is known of the function or slot at an address,
/// with [`Last::Leaves`] for one that takes a floating-point value.
pub(super) fn may_take(
    looks: &std::sync::Mutex<Looks>,
    image: &Image,
    entry: u64,
    code: Code,
    (calls, stores): (u8, bool),
    first: &mut dyn FnMut(u64) -> Last,
) -> bool {
    match first(entry) {
        Last::Code(own) => Taking {
            looks,
            image,
            code,
            first,
        }
        .may(own, calls, stores),
        Last::Leaves => true,
        Last::Nothing => false,
    }
}

/// The question of [`may_take`].
struct Taking<'a> {
    looks: &'a std::sync::Mutex<Looks>,
    image: &'a Image,
    code: Code,
    first: &'a mut dyn FnMut(u64) -> Last,
}

impl Taking<'_> {
    /// [`Self::find`], remembered.
    fn may(&mut self, entry: u64, calls: u8, stores: bool) -> bool {
        let looks = self.looks;
        let held = || looks.lock().unwrap_or_else(|error| error.into_inner());
        let key = (entry, 2 * calls + u8::from(stores));
        if let Some(&known) = held().takes.get(&key) {
            return known;
        }
        let found = self.find(entry, calls, stores);
        if self.image.capture_failure().is_none() {
            let mut looks = held();
            if looks.takes.len() < MAX_KNOWN {
                looks.takes.insert(key, found);
            }
        }
        found
    }

    fn find(&mut self, entry: u64, calls: u8, stores: bool) -> bool {
        // The function, and those it goes on in with a jump.
        let mut same = vec![entry];
        let mut next = 0;
        while let Some(&at) = same.get(next) {
            next += 1;
            if same.len() > MAX_FUNCTIONS || !self.image.is_executable_address(at) {
                return true;
            }
            let found = looked_at(self.looks, self.image, at, self.code);
            if found.reads != 0 || stores && found.stores {
                return true;
            }
            for &(to, _) in &found.first {
                let own = match (self.first)(to) {
                    Last::Code(own) => own,
                    Last::Leaves => return true,
                    Last::Nothing => continue,
                };
                if found.jumps.contains(&to) {
                    if !same.contains(&own) {
                        same.push(own);
                    }
                } else if calls == 0 {
                    // What stands behind a slot or a stub may still have a
                    // declaration.
                    if own != to {
                        return true;
                    }
                } else if self.may(own, calls - 1, true) {
                    return true;
                }
            }
        }
        false
    }
}

/// Whether the function at `entry` may take or return a floating-point value,
/// itself or by a function it calls. `known` is what the declaration of a
/// function says, if it has one, and with `true` what the analysis of its body
/// and of those it calls does: the registers it takes one in, and whether it
/// returns one. That one is asked for a function called whose instructions
/// leave it open: its answer is kept, and it may have many callers.
pub(super) fn may_pass(
    looks: &std::sync::Mutex<Looks>,
    image: &Image,
    entry: u64,
    code: Code,
    known: &mut dyn FnMut(u64, bool) -> Option<(u16, bool)>,
) -> bool {
    let held = || looks.lock().unwrap_or_else(|error| error.into_inner());
    let mut asked: InputMap<u64, u32> = InputMap::default();
    let mut waiting = vec![(entry, u32::from(code.arguments()) | RETURNS)];
    let mut looked = 0;
    while let Some((at, wanted)) = waiting.pop() {
        let before = asked.entry(at).or_insert(0);
        let wanted = wanted & !*before;
        *before |= wanted;
        let (without, wide) = {
            let looks = held();
            let without = looks.without.get(&at).copied().unwrap_or(0);
            (without, looks.wide.contains(&at))
        };
        let wanted = wanted & !without;
        if wanted == 0 {
            continue;
        }
        let has = |(takes, returns): (u16, bool)| {
            wanted & (u32::from(takes) | if returns { RETURNS } else { 0 }) != 0
        };
        if let Some(declared) = known(at, false) {
            if has(declared) {
                return true;
            }
            continue;
        }
        let start = crate::analysis::plt_export_definition(image, at).unwrap_or(at);
        if !image.is_executable_address(start) {
            continue;
        }
        looked += 1;
        if wide || looked > MAX_FOLLOWED {
            let mut looks = held();
            if looks.wide.len() < MAX_KNOWN {
                looks.wide.insert(entry);
            }
            return true;
        }
        let found = looked_at(looks, image, start, code);
        if has((found.reads, found.leaves)) {
            if at == entry || known(at, true).is_none_or(has) {
                return true;
            }
            continue;
        }
        for &(to, registers) in &found.first {
            let taken = wanted & u32::from(registers);
            if taken != 0 {
                waiting.push((to, taken));
            }
        }
        if wanted & RETURNS != 0 {
            waiting.extend(found.last.iter().map(|&to| (to, RETURNS)));
        }
    }
    if image.capture_failure().is_none() {
        let mut looks = held();
        if looks.without.len() < MAX_KNOWN {
            for (at, none) in asked {
                *looks.without.entry(at).or_insert(0) |= none;
            }
        }
    }
    false
}

#[cfg(test)]
#[path = "float_look_tests.rs"]
pub(super) mod tests;
