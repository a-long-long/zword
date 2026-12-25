//! What the callers of a function do with its two result registers, where the
//! function itself does not tell: every return hands on what a call through a
//! pointer left there, or one of a function that was not followed to its end.
//!
//! The registers are the callee's to change, so what a caller finds in the
//! floating-point one behind its call is the result, if the caller uses it:
//!
//! - an instruction that computes with the value, or a function that takes it
//!   as an argument, proves the result and its width;
//! - so does a store or a copy of one scalar as its first use, which is all
//!   that unoptimized code shows. It is counted apart ([`Said::Float`]). A
//!   store of a whole vector register says nothing of a scalar, and one beside
//!   the store of another register of the kind may save them all;
//! - a caller that only returns with the register as the function left it, or
//!   ends in a jump to the function, hands the question to its own callers;
//! - a caller that is not followed to its end says nothing.
//!
//! Callers that use the integer register, or do not agree on the width, prove
//! nothing.

use std::collections::BTreeMap;

use super::super::super::calls::{Callee, FloatLane};
use super::super::super::hir::{PointerResult, ResultOf};
use super::super::super::id_hash::InputSet;
use super::super::{MAX_CALL_SITES, MAX_HANDED_ON_DEPTH, MAX_STEPS};
use super::left::{self, DOUBLE, FLOAT, Flow, INTEGER, Place, SINGLE, Steps, Stop};
use super::{FloatResult, Links, MAX_FLOAT_SITES};

/// In a walk: the instruction before stored another register of the kind.
const ANOTHER: u8 = 1;

/// How far down a function that is handed the value is asked whether it takes
/// it.
const MAX_TAKES: usize = 2;

/// The answer for a function whose every return hands on what a call through
/// a pointer left, or a function that was not followed to its end (`from`).
pub(super) fn of_pointer(
    code: &dyn Calls,
    entry: u64,
    from: ResultOf,
    links: &Links<'_>,
) -> Option<FloatResult> {
    match said(code, entry, links) {
        Said::Float {
            lane,
            stored,
            calls,
        } => Some(FloatResult::ByCallers {
            lane,
            stored,
            calls: if code.more(entry, links) { calls } else { 0 },
        }),
        Said::Integer => None,
        Said::Disagree => Some(FloatResult::Disagree),
        Said::Nothing { all } => Some(FloatResult::OfPointer(PointerResult { from, all })),
    }
}

/// The width in which the callers of the function at `entry` use its
/// floating-point result, where they agree on one and none uses the integer.
pub(super) fn width(code: &dyn Calls, entry: u64, links: &Links<'_>) -> Option<FloatLane> {
    match said(code, entry, links) {
        Said::Float { lane, .. } if lane != FloatLane::Register => Some(lane),
        _ => None,
    }
}

/// What the callers say of a result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Said {
    /// It is the floating-point value of this width, by `calls` calls that
    /// were followed. `stored`: no caller does more than store or copy it.
    Float {
        lane: FloatLane,
        stored: bool,
        calls: u32,
    },
    /// It is the integer.
    Integer,
    /// Some use the integer and some the floating-point value, or that in
    /// another width.
    Disagree,
    /// Nothing. `all`: every call the image shows was followed to its end.
    Nothing { all: bool },
}

/// The calls of the functions of an image.
pub(super) trait Calls: Steps {
    /// The calls of `entry`, each with the place behind it, at most
    /// [`MAX_CALL_SITES`] of them and one more.
    fn calls(&self, entry: u64) -> Vec<(u64, Place)>;
    /// The jumps to `entry`, as many.
    fn jumps(&self, entry: u64) -> Vec<u64>;
    /// The function whose code from its entry on reaches `address`.
    fn function_of(&self, address: u64) -> Option<u64>;
    /// Whether the function at `entry` can have callers that the image does
    /// not show.
    fn more(&self, entry: u64, links: &Links<'_>) -> bool;
    /// Whether the integer result register is the first argument register as
    /// well.
    fn passes_integer(&self) -> bool;
}

/// What the code behind one call does with the registers.
#[derive(Debug, Clone, Copy, Default)]
struct Uses {
    /// Widths of the value something computes with, and whether one is not
    /// known.
    computed: u8,
    /// Widths of the value that is stored or copied.
    stored: u8,
    integer: bool,
    /// It returns with the floating-point register as the call left it, and
    /// with the integer one.
    hands_float: bool,
    hands_integer: bool,
}

/// The value is used, in a width that is not known.
const UNKNOWN: u8 = 128;

impl Uses {
    fn join(&mut self, other: Self) {
        self.computed |= other.computed;
        self.stored |= other.stored;
        self.integer |= other.integer;
        self.hands_float |= other.hands_float;
        self.hands_integer |= other.hands_integer;
    }
}

/// What the callers of the function at `entry` say of its result.
fn said(code: &dyn Calls, entry: u64, links: &Links<'_>) -> Said {
    let mut uses = Uses::default();
    let mut all = true;
    let (mut sites, mut calls) = (0, 0);
    // The functions whose callers are asked, with the registers they leave as
    // the first one did, and how far up. One that hands on more registers in
    // another place is asked about again, and a call counts once.
    let mut asked = BTreeMap::from([(entry, FLOAT | INTEGER)]);
    let mut counted: InputSet<u64> = InputSet::default();
    let mut waiting = std::collections::VecDeque::from([(entry, FLOAT | INTEGER, 0)]);
    while let Some((function, state, depth)) = waiting.pop_front() {
        let mut above: Vec<(u64, u8)> = Vec::new();
        let names = std::iter::once(function).chain((links.stubs)(function));
        for name in names {
            let (behind, jumps) = (code.calls(name), code.jumps(name));
            all &= behind.len() <= MAX_CALL_SITES && jumps.len() <= MAX_CALL_SITES;
            for (at, next) in behind.into_iter().take(MAX_CALL_SITES) {
                if sites == MAX_FLOAT_SITES {
                    all = false;
                    break;
                }
                sites += 1;
                let Ok(found) = used(code, next, state, links, 0) else {
                    all = false;
                    continue;
                };
                calls += u32::from(counted.insert(at));
                uses.join(Uses {
                    hands_float: false,
                    hands_integer: false,
                    ..found
                });
                if found.hands_float {
                    above.push((at, FLOAT | bit(found.hands_integer, INTEGER)));
                }
            }
            above.extend(
                jumps
                    .into_iter()
                    .take(MAX_CALL_SITES)
                    .map(|jump| (jump, state)),
            );
        }
        let mut callers: BTreeMap<u64, u8> = BTreeMap::new();
        for (at, state) in above {
            match code.function_of(at) {
                Some(caller) => *callers.entry(caller).or_default() |= state,
                None => all = false,
            }
        }
        for (caller, state) in callers {
            let known = asked.entry(caller).or_default();
            if state & !*known == 0 {
                continue;
            }
            if depth == MAX_HANDED_ON_DEPTH {
                all = false;
                continue;
            }
            *known |= state;
            waiting.push_back((caller, *known, depth + 1));
        }
    }
    let widths = (uses.computed | uses.stored) & (SINGLE | DOUBLE);
    match (uses.computed | uses.stored != 0, uses.integer) {
        (false, false) => Said::Nothing { all },
        (false, true) => Said::Integer,
        (true, true) => Said::Disagree,
        (true, false) if widths == SINGLE | DOUBLE => Said::Disagree,
        (true, false) => Said::Float {
            lane: match widths {
                SINGLE => FloatLane::Float,
                DOUBLE => FloatLane::Double,
                _ => FloatLane::Register,
            },
            stored: uses.computed == 0,
            calls,
        },
    }
}

fn bit(set: bool, bit: u8) -> u8 {
    if set { bit } else { 0 }
}

/// What the code from a place on does with the registers of `state` before it
/// writes them, up to the next call on each path.
fn used(
    code: &dyn Calls,
    (own, start): Place,
    state: u8,
    links: &Links<'_>,
    depth: usize,
) -> Result<Uses, Stop> {
    let mut uses = Uses::default();
    let mut handed: Vec<(Callee<'static>, u8)> = Vec::new();
    left::follow(code, own, (start, state), MAX_STEPS, |_, step, state| {
        // A store that waited for the instruction behind it.
        let waiting = state & (SINGLE | DOUBLE);
        if step.moves & left::ANOTHER == 0 {
            uses.stored |= waiting;
        }
        let live = state & (FLOAT | INTEGER);
        if step.opaque && step.reads & live != 0 {
            return None;
        }
        uses.integer |= step.reads & live & INTEGER != 0;
        let mut after = live & !step.writes;
        if step.reads & live & FLOAT != 0 {
            if step.moves & left::RESULT == 0 {
                uses.computed |= if step.taken == 0 { UNKNOWN } else { step.taken };
            } else if step.moves & left::ANOTHER == 0 && state & ANOTHER == 0 {
                after |= step.taken;
            }
        }
        if step.moves & left::ANOTHER != 0 {
            after |= ANOTHER;
        }
        match step.flow {
            Flow::Return => {
                uses.hands_float |= live & FLOAT != 0;
                uses.hands_integer |= live & INTEGER != 0;
                Some(0)
            }
            Flow::Call(callee) => {
                handed.extend(callee.map(|callee| (callee, live)));
                Some(0)
            }
            Flow::Leave(callee) => {
                handed.push((callee, live));
                Some(0)
            }
            // It may be a switch, and go on in the function.
            Flow::Pointer | Flow::Lost if live != 0 => None,
            Flow::Pointer | Flow::Lost => Some(0),
            // The width waits for the next instruction, also where
            // neither register is live any more.
            Flow::On | Flow::Jump(_) => Some(after),
        }
    })?;
    for (callee, live) in handed {
        uses.join(taken(code, callee, live, links, depth));
    }
    Ok(uses)
}

/// What a function that is called with the registers of `live` as another one
/// left them does with those that hold arguments.
fn taken(
    code: &dyn Calls,
    callee: Callee<'static>,
    live: u8,
    links: &Links<'_>,
    depth: usize,
) -> Uses {
    let mut uses = Uses::default();
    let own = (links.own)(&callee).or(match callee {
        Callee::Address(target) => code.body(target).then_some(target),
        _ => None,
    });
    let Some(own) = own else {
        if live & FLOAT != 0
            && let Some(lane) = (links.takes)(&callee, false)
        {
            uses.computed = match lane {
                FloatLane::Float => SINGLE,
                FloatLane::Double => DOUBLE,
                FloatLane::Register => UNKNOWN,
            };
        }
        return uses;
    };
    let arguments = live & (FLOAT | bit(code.passes_integer(), INTEGER));
    if depth == MAX_TAKES || arguments == 0 {
        return uses;
    }
    if let Ok(found) = used(code, (own, own), arguments, links, depth + 1) {
        uses.join(Uses {
            hands_float: false,
            hands_integer: false,
            ..found
        });
    }
    uses
}
