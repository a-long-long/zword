//! What the body of a function leaves in the result registers at its returns,
//! for every CPU with a reader of its instructions ([`Steps`]).
//!
//! A function hands the result of its last call on where neither result
//! register is touched behind it. What such a callee leaves is asked of its
//! code, and of the calls it ends with itself, for as many of them as
//! [`MAX_LEAVES_DEPTH`] and as many functions as [`MAX_ASKED`]. A callee that
//! is not followed to its end leaves the question open ([`Beside::open`]).
//!
//! A compiler that sees the body of a callee can keep the result in the
//! floating-point register over a call of it, where that body does not touch
//! the register (`gcc -fipa-ra`): `double r = g(x); hook(); return r;` ends in
//! `call g; call hook; ret`. No text shows that value ([`Beside::over`]).

use std::hash::Hash;

use super::super::super::calls::{Callee, FloatLane};
use super::super::super::hir::ResultOf;
use super::super::super::id_hash::InputSet;
use super::super::MAX_JUMPS;
use super::{FloatResult, Links, MAX_BODY_STEPS, MAX_LEAVES_DEPTH};

/// What an instruction reads or writes ([`Step`]), and what the walk of a
/// body knows of it: an unread value in the second floating-point register,
/// and one in the integer register.
pub(super) const SECOND: u8 = 2;
pub(super) const INTEGER: u8 = 4;
/// The flags. In a walk: the instruction that wrote the integer register set
/// them as well, and nothing has read or written those since.
pub(super) const FLAGS: u8 = 8;
/// An unread value in the floating-point register, and the width of its write
/// where that is one lane.
pub(super) const FLOAT: u8 = 16;
pub(super) const SINGLE: u8 = 32;
pub(super) const DOUBLE: u8 = 64;
/// Nothing so far.
const PLAIN: u8 = 1;
/// The floating-point and the integer register are as a call left them.
const CALLED: u8 = 128;

/// An instruction only moves the floating-point result register somewhere
/// else ([`Step::moves`]).
pub(super) const RESULT: u8 = 1;
/// An instruction stores another register of the kind.
pub(super) const ANOTHER: u8 = 2;

/// What one instruction does.
#[derive(Debug, Clone, Copy)]
pub(super) struct Step {
    /// The registers it reads and the ones it writes, as [`SECOND`],
    /// [`INTEGER`], [`FLAGS`] and [`FLOAT`].
    pub reads: u8,
    pub writes: u8,
    /// [`SINGLE`] or [`DOUBLE`] where it writes a scalar of that width to the
    /// floating-point register.
    pub width: u8,
    /// The same where it reads one from there.
    pub taken: u8,
    /// [`RESULT`] and [`ANOTHER`].
    pub moves: u8,
    /// It is not modeled, and may do anything with the registers it `reads`.
    pub opaque: bool,
    pub flow: Flow,
}

impl Step {
    /// An instruction that does nothing with the registers.
    pub fn new(flow: Flow) -> Self {
        Self {
            reads: 0,
            writes: 0,
            width: 0,
            taken: 0,
            moves: 0,
            opaque: false,
            flow,
        }
    }
}

/// Where one instruction goes, as far as a body is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Flow {
    /// On in the body.
    On,
    Jump(u64),
    /// A call, and what it calls where the instruction names it.
    Call(Option<Callee<'static>>),
    /// A jump out of the image's own code, by a slot or a stub.
    Leave(Callee<'static>),
    /// A jump through a register or a loaded word: a call that does not come
    /// back, or a switch that was not recovered.
    Pointer,
    Return,
    /// No way on that can be followed.
    Lost,
}

/// Where a path goes on behind an instruction.
#[derive(Debug, Clone)]
pub(super) enum Ways {
    One(u64),
    Two(u64, u64),
    /// The targets of a jump table.
    Many(Box<[u64]>),
    /// The path ends here.
    None,
    Unknown,
}

/// Why a walk ended before all of its paths did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stop {
    /// There is more code than is followed.
    Bound,
    /// A path goes on where nothing is known, as through a pointer.
    Path,
}

/// An address, behind the function in whose code a path is there. What two
/// functions hold at one address need not be the same: one may take a call for
/// one that does not return.
pub(super) type Place = (u64, u64);

/// The instructions of an image, and what is known of its functions.
///
/// No answer may depend on what was asked before.
pub(super) trait Steps {
    /// The function in whose code a path that starts in the one at `own` and
    /// comes from the one at `from` is at `address`: one of these two where it
    /// holds the address, and else the one that begins there.
    fn home(&self, own: u64, from: u64, address: u64) -> u64;
    /// The instruction at a place and where it goes. A call that is the last
    /// instruction of its function does not return: the code behind it belongs
    /// to another one.
    fn step(&self, place: Place) -> Option<(Step, Ways)>;
    /// Whether `address` is code of the image and no stub of an import.
    fn body(&self, address: u64) -> bool;
    /// What the function at `entry` leaves, if that was asked before.
    fn known(&self, entry: u64) -> Option<Beside>;
    /// Keeps the answer for [`Self::known`].
    fn remember(&self, entry: u64, found: Beside);
    /// Whether some code was not read because of how much was read before, for
    /// other answers. No answer is kept from there on.
    fn full(&self) -> bool {
        false
    }
    /// The function that holds the jump at a place.
    fn holder(&self, place: Place) -> u64;
    /// Whether the jump at a place to `target` leads into another function.
    fn enters(&self, place: Place, target: u64) -> bool;
    /// Whether a function keeps the register of its integer result over a call,
    /// as one with a register window does: what a call leaves is then in the
    /// floating-point register alone.
    fn window(&self) -> bool {
        false
    }
    /// Whether the jump at a place, through a pointer, is a call that does not
    /// come back, as far as the instructions tell.
    fn leaves(&self, _: Place) -> bool {
        true
    }
    /// Whether a caller of the function at `entry`, which leaves a
    /// floating-point value, reads the second register after it.
    fn second_read(&self, _entry: u64, _links: &Links<'_>) -> bool {
        false
    }
}

/// What a body leaves unread in the registers beside the floating-point one
/// at a return.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(in super::super) struct Beside {
    /// A write of the second floating-point register.
    pub(super) second: bool,
    /// A value of the function's own in the integer register.
    pub(super) integer: bool,
    /// Something else than a value of the function's own in the
    /// floating-point one, or a value of either width.
    pub(super) other: bool,
    /// A floating-point value.
    own: bool,
    single: bool,
    double: bool,
    /// What a call of its own through a pointer left.
    pointer: bool,
    /// The same of a function it calls last.
    passed: bool,
    /// What a function that was not followed to its end left.
    undecided: bool,
    /// How many calls down the answer comes from.
    below: u8,
    /// How many functions were asked for it.
    asked: u16,
    /// A return was reached.
    pub(super) returns: bool,
    /// A jump or a call at its end leads back to the function.
    pub(super) again: bool,
    /// The function calls nothing, and none of its instructions touches the
    /// floating-point register.
    apart: bool,
    /// A return finds a floating-point value there that stood in the register
    /// over the last call, whose callee is [`Self::apart`].
    over: bool,
}

impl Beside {
    /// The width of the floating-point value, where every return has one.
    pub(super) fn float(&self) -> Option<FloatLane> {
        (self.returns && !self.other && self.open().is_none()).then_some(
            match (self.single, self.double) {
                (true, false) => FloatLane::Float,
                (false, true) => FloatLane::Double,
                _ => FloatLane::Register,
            },
        )
    }

    /// What a function that was not followed to its end, or a stub that leads
    /// to a function without a name, leaves.
    fn undecided() -> Self {
        Self {
            undecided: true,
            returns: true,
            ..Self::default()
        }
    }

    /// The call whose result a return hands on, where nothing tells what it
    /// left.
    fn open(&self) -> Option<ResultOf> {
        if self.undecided {
            Some(ResultOf::Callee)
        } else if self.passed {
            Some(ResultOf::Passed)
        } else {
            self.pointer.then_some(ResultOf::Pointer)
        }
    }

    /// The same where every return hands such a result on.
    pub(super) fn of_pointers(&self) -> Option<ResultOf> {
        self.open().filter(|_| !self.other && !self.own)
    }

    /// Adds what a callee leaves, whose result a return hands on.
    fn join(&mut self, left: Self) {
        self.second |= left.second;
        self.integer |= left.integer;
        // The text of a function that leaves a value over a call does not
        // show it.
        self.other |= left.other && !left.over;
        self.passed |= left.pointer || left.passed;
        self.undecided |= left.undecided || left.over;
        self.below = self.below.max(left.below + 1);
        self.own |= left.own;
        self.single |= left.single;
        self.double |= left.double;
        self.returns |= left.returns;
        self.again |= left.again;
    }

    fn returns_with(&mut self, lane: Option<FloatLane>) {
        self.returns = true;
        self.own |= lane.is_some();
        match lane {
            Some(FloatLane::Float) => self.single = true,
            Some(FloatLane::Double) => self.double = true,
            Some(FloatLane::Register) => {}
            None => self.other = true,
        }
    }
}

/// Functions that are asked for one answer, those they ask included. An answer
/// that is known already counts with those it took.
pub(super) const MAX_ASKED: u16 = 64;

/// The functions on the way down of [`left_by`].
#[derive(Default)]
struct Down {
    entries: Vec<u64>,
    /// A callee was not looked at because of the depth or of a cycle, so the
    /// answers above it hold for this way down alone.
    cut: bool,
}

/// Follow every path from `start` over the instructions `decode` gives, on to
/// where `ways` says; `to` makes a place of such an address and of the one it
/// was reached from. `visit` gets each one with the state it is reached with
/// and answers the state behind it: the default one ends the path, `None` the
/// walk, and so do more than `most` steps ([`Stop`]).
pub(super) fn walk<P: Copy + Eq + Hash, I, S: Copy + Default + Eq + Hash>(
    (start, state): (P, S),
    most: usize,
    decode: impl Fn(P) -> Option<I>,
    ways: impl Fn(&I) -> Ways,
    to: impl Fn(P, u64) -> P,
    mut visit: impl FnMut(P, &I, S) -> Option<S>,
) -> Result<(), Stop> {
    // Most walks end after a few steps, which a list finds as fast as a set.
    const FEW: usize = 24;
    let mut first: Vec<(P, S)> = Vec::with_capacity(FEW);
    let mut seen: InputSet<(P, S)> = InputSet::default();
    let mut work = vec![(start, state)];
    while let Some((place, state)) = work.pop() {
        if first.contains(&(place, state)) {
            continue;
        }
        if first.len() < FEW {
            first.push((place, state));
        } else if !seen.insert((place, state)) {
            continue;
        }
        if first.len() + seen.len() > most {
            return Err(Stop::Bound);
        }
        let instruction = decode(place).ok_or(Stop::Path)?;
        let after = visit(place, &instruction, state).ok_or(Stop::Path)?;
        if after == S::default() {
            continue;
        }
        match ways(&instruction) {
            Ways::One(next) => work.push((to(place, next), after)),
            Ways::Two(one, other) => {
                work.extend([one, other].map(|next| (to(place, next), after)));
            }
            Ways::Many(targets) => {
                work.extend(targets.iter().map(|&next| (to(place, next), after)));
            }
            Ways::None => {}
            Ways::Unknown => return Err(Stop::Path),
        }
    }
    Ok(())
}

/// [`walk`] over the instructions of `code` from the address `start` in the
/// function at `own`.
pub(super) fn follow<S: Copy + Default + Eq + Hash>(
    code: &dyn Steps,
    own: u64,
    (start, state): (u64, S),
    most: usize,
    mut visit: impl FnMut(Place, &Step, S) -> Option<S>,
) -> Result<(), Stop> {
    let to = |(from, _): Place, next| (code.home(own, from, next), next);
    walk(
        (to((own, own), start), state),
        most,
        |place| code.step(place),
        |(_, ways)| ways.clone(),
        to,
        |place, (step, _), state| visit(place, step, state),
    )
}

/// Whether the code from `start` reaches the instruction at `address`.
pub(super) fn reaches(code: &dyn Steps, start: u64, address: u64) -> bool {
    let mut found = false;
    let _ = follow(
        code,
        start,
        (start, true),
        MAX_BODY_STEPS,
        |(_, at), _, state| {
            found |= at == address;
            (!found).then_some(state)
        },
    );
    found
}

/// The state of the walk of a body behind an instruction. The function leaves
/// a value for its caller only while no instruction of its own reads it, and
/// a value whose flags are read was computed for those. `window`: as
/// [`Steps::window`].
fn after(state: u8, step: &Step, window: bool) -> u8 {
    let (reads, writes) = (step.reads, step.writes);
    let mut after = state;
    if (reads | writes) & INTEGER != 0 || reads & state & FLAGS != 0 {
        after &= !(INTEGER | FLAGS);
    }
    if writes & FLAGS != 0 {
        after &= !FLAGS;
    }
    if writes & INTEGER != 0 {
        after |= INTEGER | writes & FLAGS;
    }
    if writes & SECOND != 0 {
        after |= SECOND;
    } else if reads & SECOND != 0 {
        after &= !SECOND;
    }
    if writes & FLOAT != 0 {
        after = after & !(SINGLE | DOUBLE) | FLOAT | step.width;
    } else if reads & FLOAT != 0 {
        after &= !(FLOAT | SINGLE | DOUBLE);
    }
    if touches(step, window) {
        after &= !CALLED;
    }
    after
}

/// The state of the walk where a jump leads into another function: a value in
/// the integer register is an argument there and no result, whether that
/// function reads it or not.
fn arguments(state: u8) -> u8 {
    state & !(INTEGER | FLAGS)
}

/// Whether an instruction reads or writes a result register that a call left.
fn touches(step: &Step, window: bool) -> bool {
    let left = if window { FLOAT } else { INTEGER | FLOAT };
    (step.reads | step.writes) & left != 0
}

/// What the body at `entry`, with the code it jumps on to, has at its
/// returns: a write of the second floating-point register, a value of its own
/// in the integer one and one in the floating-point one, that nothing read.
pub(super) fn sets_beside(code: &dyn Steps, entry: u64, links: &Links<'_>) -> Result<Beside, Stop> {
    body_leaves(code, entry, links, &mut Down::default())
}

/// The answer for a function that shows the result of what it calls last, where
/// every return leaves a floating-point value that nothing read, or some do
/// and nothing is known of the others, and none an integer. Where one finds such
/// a value behind a call that left it alone, the integer of that call may be the
/// result, and may be nothing.
pub(super) fn handed(found: &Result<Beside, Stop>, pairs: bool) -> Option<FloatResult> {
    let beside = found.as_ref().ok()?;
    if beside.over {
        return Some(FloatResult::SomePaths);
    }
    if beside.integer {
        return None;
    }
    if beside.own && (beside.other || beside.open().is_some()) {
        return Some(FloatResult::SomePaths);
    }
    let lane = beside.float()?;
    Some(if beside.second && pairs {
        FloatResult::MayBeTwo
    } else {
        FloatResult::Handed(lane)
    })
}

/// Whether the calls and jumps at the end of a function lead back to it. The
/// bound is ours and says nothing of the function.
pub(super) fn lost(found: &Result<Beside, Stop>) -> bool {
    matches!(found, Ok(beside) if beside.again && !beside.returns)
}

/// What the function that the call at a place calls leaves at its returns: by
/// its code, which is asked once, or by its declaration. `None` where it is an
/// import that nothing declares.
fn left_by(code: &dyn Steps, call: Place, links: &Links<'_>, down: &mut Down) -> Option<Beside> {
    let Flow::Call(Some(callee)) = code.step(call)?.0.flow else {
        return None;
    };
    let undecided = Some(Beside::undecided());
    let own = (links.own)(&callee).or(match callee {
        // Only a body has an answer.
        Callee::Address(target) => {
            (code.known(target).is_some() || code.body(target)).then_some(target)
        }
        _ => None,
    });
    let Some(own) = own else {
        let mut beside = Beside::default();
        match (links.returns)(&callee) {
            Some(lane) => beside.returns_with(Some(lane)),
            None if (links.named)(&callee) => return None,
            None => return undecided,
        }
        return Some(beside);
    };
    // A call back to the function adds nothing to what its other returns
    // leave.
    if down.entries.last() == Some(&own) {
        return Some(Beside {
            again: true,
            ..Beside::default()
        });
    }
    let depth = down.entries.len();
    if down.entries.contains(&own) || depth > MAX_LEAVES_DEPTH {
        down.cut = true;
        return undecided;
    }
    // An answer from further down than the walk of its code would come here is
    // not used.
    let near = |known: &Beside| depth + usize::from(known.below) <= MAX_LEAVES_DEPTH;
    if let Some(known) = code.known(own).filter(near) {
        return Some(known);
    }
    let cut = std::mem::take(&mut down.cut);
    let found = body_leaves(code, own, links, down);
    let mut found = found.unwrap_or(Beside::undecided());
    let alone = links.pairs && !found.second && found.float().is_some();
    found.second |= alone && code.second_read(own, links);
    if !down.cut && !code.full() {
        code.remember(own, found);
    }
    down.cut |= cut;
    Some(found)
}

/// The calls whose results a return finds in the two result registers that is
/// reached from the address `start` in the function at `entry`. `None` where
/// one can be reached from there with neither written nor any call between.
fn calls_left(code: &dyn Steps, entry: u64, start: u64) -> Option<Vec<Place>> {
    // No call yet, and a value of the function's own in one of the two.
    const START: Place = (0, 1);
    const OWN: Place = (0, 2);
    let mut calls = Vec::new();
    let mut open = false;
    follow(
        code,
        entry,
        (start, START),
        MAX_BODY_STEPS,
        |place, step, state| match step.flow {
            Flow::Return => {
                open |= state == START;
                if state != START && state != OWN && !calls.contains(&state) {
                    calls.push(state);
                }
                Some(Place::default())
            }
            Flow::Call(_) => Some(place),
            Flow::Leave(_) | Flow::Pointer | Flow::Lost => Some(Place::default()),
            _ if touches(step, code.window()) => Some(OWN),
            _ => Some(state),
        },
    )
    .ok()?;
    (!open).then_some(calls)
}

/// Whether one of `last`, the calls that returns of the body at `entry` find
/// their registers behind, left a floating-point value alone that stood there
/// before ([`Beside::over`]). A value that an instruction read is none.
fn over_a_call(
    code: &dyn Steps,
    entry: u64,
    last: &[Place],
    links: &Links<'_>,
    down: &mut Down,
    beside: &mut Beside,
) -> bool {
    // What the register holds, beside what the call at a place left there: a
    // value of the function's own, and nothing of interest.
    const NOTHING: Place = (0, 1);
    const OWN: Place = (0, 2);
    // Every call, behind what the register holds in front of it.
    let mut held: Vec<(Place, Place)> = Vec::new();
    let _ = follow(
        code,
        entry,
        (entry, NOTHING),
        MAX_BODY_STEPS,
        |place, step, state| match step.flow {
            Flow::Call(_) => {
                if state != NOTHING && !held.contains(&(state, place)) {
                    held.push((state, place));
                }
                Some(place)
            }
            Flow::Return | Flow::Leave(_) | Flow::Pointer | Flow::Lost => Some(Place::default()),
            _ if step.writes & FLOAT != 0 && !step.opaque => Some(OWN),
            _ if (step.reads | step.writes) & FLOAT != 0 => Some(NOTHING),
            _ => Some(state),
        },
    );
    let mut ask = |call| {
        let left = left_by(code, call, links, down)?;
        beside.below = beside.below.max(left.below + 1);
        beside.asked = beside.asked.saturating_add(left.asked + 1);
        Some(left)
    };
    let mut calls = last.to_vec();
    let mut next = 0;
    while let Some(&call) = calls.get(next) {
        next += 1;
        if next > usize::from(MAX_ASKED) {
            break;
        }
        if !ask(call).is_some_and(|left| left.apart) {
            continue;
        }
        for &(before, _) in held.iter().filter(|row| row.1 == call) {
            if before == OWN {
                return true;
            }
            if !calls.contains(&before) {
                if ask(before).is_some_and(|left| left.float().is_some()) {
                    return true;
                }
                calls.push(before);
            }
        }
    }
    false
}

fn body_leaves(
    code: &dyn Steps,
    entry: u64,
    links: &Links<'_>,
    down: &mut Down,
) -> Result<Beside, Stop> {
    let mut beside = Beside::default();
    let window = code.window();
    // Where a jump goes on through a stub of the image's own. A state is what
    // [`after`] makes of it, and whether an instruction that is not modeled
    // may have written the floating-point register since.
    let mut starts = vec![(entry, (PLAIN, false))];
    let mut next = 0;
    // The calls whose results reach a return.
    let mut calls = Vec::new();
    // Whether an instruction touches the floating-point register, or a path
    // leaves the code that is followed, whether one writes the register, the
    // first call that was met, and whether there is another.
    let (mut touched, mut written, mut first, mut several) = (false, false, None, false);
    while let Some(&(start, state)) = starts.get(next) {
        next += 1;
        let mut called = false;
        if next > MAX_JUMPS {
            return Err(Stop::Bound);
        }
        follow(
            code,
            entry,
            (start, state),
            MAX_BODY_STEPS,
            |place, step, (state, unknown)| {
                const END: (u8, bool) = (0, false);
                touched |= (step.reads | step.writes) & FLOAT != 0
                    || matches!(step.flow, Flow::Leave(_) | Flow::Pointer);
                written |= step.writes & FLOAT != 0;
                if matches!(step.flow, Flow::Call(_)) {
                    several |= *first.get_or_insert(place) != place;
                }
                let lost = step.opaque && (step.reads & FLOAT != 0 || state & CALLED != 0);
                let after = (
                    after(state, step, window),
                    (unknown || lost) && step.writes & FLOAT == 0,
                );
                match step.flow {
                    Flow::Return if unknown && state & CALLED == 0 => {
                        beside.join(Beside::undecided());
                        Some(END)
                    }
                    Flow::Return => {
                        beside.second |= state & SECOND != 0;
                        beside.integer |= state & INTEGER != 0;
                        // What the call left is asked about below.
                        if state & CALLED != 0 {
                            called = true;
                            return Some(END);
                        }
                        beside.returns_with((state & FLOAT != 0).then_some(
                            match state & (SINGLE | DOUBLE) {
                                SINGLE => FloatLane::Float,
                                DOUBLE => FloatLane::Double,
                                _ => FloatLane::Register,
                            },
                        ));
                        Some(END)
                    }
                    Flow::Call(_) if window => Some((PLAIN | CALLED | after.0 & INTEGER, false)),
                    Flow::Call(_) => Some((PLAIN | CALLED, false)),
                    Flow::Leave(callee) => {
                        if let Some(own) = (links.own)(&callee) {
                            let after = (arguments(after.0), after.1);
                            beside.again |= own == entry;
                            if !starts.contains(&(own, after)) {
                                starts.push((own, after));
                            }
                        } else {
                            let lane = (links.returns)(&callee);
                            if lane.is_none() && !(links.named)(&callee) {
                                beside.join(Beside::undecided());
                            } else {
                                beside.returns_with(lane);
                            }
                        }
                        Some(END)
                    }
                    Flow::Jump(target) => {
                        beside.again |= target == entry;
                        let out = code.enters(place, target);
                        let state = if out { arguments(after.0) } else { after.0 };
                        Some((state, after.1))
                    }
                    // Whoever asks about the function itself knows that its own
                    // jump is a call. Another one may be a switch.
                    Flow::Pointer => {
                        let holder = code.holder(place);
                        if down.entries.is_empty() && holder == entry {
                            beside.pointer = true;
                        } else if code.leaves(place) && (links.leaves)(holder, place.1) {
                            beside.passed = true;
                        } else {
                            return None;
                        }
                        beside.returns = true;
                        Some(END)
                    }
                    Flow::Lost => None,
                    Flow::On => Some(after),
                }
            },
        )?;
        if called {
            match calls_left(code, entry, start) {
                Some(found) => calls.extend(found),
                None => beside.other = true,
            }
        }
    }
    beside.apart = !touched && first.is_none();
    // Nothing they leave changes the answer where another return has no
    // floating-point value already.
    if beside.other {
        return Ok(beside);
    }
    down.entries.push(entry);
    // Whether the callee of one leaves the register alone.
    let mut apart = false;
    for &call in &calls {
        if matches!(code.step(call), Some((step, _)) if step.flow == Flow::Call(None)) {
            beside.pointer = true;
            beside.returns = true;
            continue;
        }
        match left_by(code, call, links, down) {
            Some(left) => {
                apart |= left.apart;
                beside.join(left);
                beside.asked = beside.asked.saturating_add(left.asked + 1);
            }
            None => beside.other = true,
        }
        if beside.other && !apart {
            break;
        }
        if beside.asked > MAX_ASKED {
            beside = Beside {
                below: beside.below,
                asked: beside.asked,
                ..Beside::undecided()
            };
            break;
        }
    }
    beside.over =
        apart && (several || written) && over_a_call(code, entry, &calls, links, down, &mut beside);
    down.entries.pop();
    beside.returns |= beside.other;
    Ok(beside)
}
