//! Whether a function may take or return a floating-point value, itself or by
//! the functions it calls, from the looks at their instructions.
//!
//! The answer is the same whatever was asked before, by whichever thread: it
//! follows from the calls alone. A function called passes a value in a register
//! if its instructions may use the register and the analysis says so, or if
//! they leave the register alone and a function that gets it passes one there.
//! What is remembered is that, and nothing of how far a walk came.
//!
//! A walk comes to each function once, and goes on to its end, so the code of
//! the image bounds it: [`MAX_CODE_BYTES`]. A limit to the functions looked at
//! would leave the answer to those that were known before, which cost nothing.
//! It is there for images with more code: past [`SHORT_WALK`] functions the
//! answer is yes, which only makes the calls of the function more careful. So
//! that they count the same whoever asks first, no walk in such an image takes
//! anything from another one.
//!
//! The first long walk in an image can take a moment, so it ends when the run
//! that asked is cancelled, and nothing of it is kept then. It may come to every
//! function of the image, so it holds a few numbers of each and of each call,
//! and past [`SHORT_WALK`] functions it leaves no look behind.

use super::{Code, Look, Looks, looked_at};
use crate::analysis::AnalysisProfile;
use crate::decompile::cancel;
use crate::decompile::id_hash::{InputMap, make_room};
use crate::image::Image;

/// Bytes of code of an image in which a walk goes on to its end. It looks at
/// each of them once at most.
const MAX_CODE_BYTES: u64 = 256 << 20;
/// Functions a walk comes to before it settles the answers of all, or gives up
/// in an image with more code.
pub(super) const SHORT_WALK: usize = 1024;
/// Functions whose answers are remembered per image. A walk may come to all of
/// them, and the next one again where they are forgotten: so there are more
/// than of what is looked up one at a time. One that is missing is looked at
/// again, which finds the same.
const MAX_SETTLED: usize = 1 << 21;
/// Steps of a walk after which it asks whether the run was cancelled.
pub(super) const STEPS_PER_CHECK: usize = 64;
/// The bit behind those of the registers: a value is returned.
const RETURNS: u32 = 1 << 16;
/// The bit behind that one: the answer of [`may_pass`] for the function.
const ANSWER: u32 = 1 << 17;

/// Whether the function at `entry` may take or return a floating-point value,
/// itself or by a function it calls. `known` is what the declaration of a
/// function says, if it has one, and with `true` what the analysis of its body
/// and of those it calls does: the registers it takes one in, and whether it
/// returns one. That one is asked for a function called whose instructions
/// leave it open: its answer is kept, and it may have many callers. `analysis`
/// is the analyzer it reads with. In a run that was cancelled the answer is
/// not to be kept either.
pub(in crate::decompile) fn may_pass(
    looks: &std::sync::Mutex<Looks>,
    image: &Image,
    entry: u64,
    code: Code,
    analysis: AnalysisProfile,
    known: &mut dyn FnMut(u64, bool) -> Option<(u16, bool)>,
) -> bool {
    let held = || looks.lock().unwrap_or_else(|error| error.into_inner());
    let before = held().passing.get(analysis, entry);
    if (before.some | before.none) & ANSWER != 0 {
        return before.some & ANSWER != 0;
    }
    let (found, walk) = follow(looks, image, entry, code, analysis, known);
    if image.capture_failure().is_none() && !cancelled() {
        held().passing.keep(analysis, entry, found, walk);
    }
    found
}

/// Whether the run on this thread was cancelled, or the work it is part of.
pub(in crate::decompile) fn cancelled() -> bool {
    cancel::requested() || cancel::ambient_cancelled()
}

/// [`may_pass`], and the functions the walk came to, if it holds the answers of
/// all of them.
fn follow(
    looks: &std::sync::Mutex<Looks>,
    image: &Image,
    entry: u64,
    code: Code,
    analysis: AnalysisProfile,
    known: &mut dyn FnMut(u64, bool) -> Option<(u16, bool)>,
) -> (bool, Vec<Asked>) {
    let held = || looks.lock().unwrap_or_else(|error| error.into_inner());
    let to_the_end = held().passing.to_the_end(image);
    let bits = |(takes, returns): (u16, bool)| u32::from(takes) | if returns { RETURNS } else { 0 };
    let mut walk = Walk::default();
    let mut waiting = vec![(entry, u32::from(code.arguments()) | RETURNS)];
    let mut steps = 0_usize;
    while let Some((at, wanted)) = waiting.pop() {
        steps += 1;
        if steps.is_multiple_of(STEPS_PER_CHECK) && cancelled() {
            return (true, Vec::new());
        }
        let place = walk.place(at);
        if !to_the_end && walk.asked.len() > SHORT_WALK {
            return (true, Vec::new());
        }
        let wanted = wanted & !walk.asked[place].wanted;
        if wanted == 0 {
            continue;
        }
        walk.asked[place].wanted |= wanted;
        // What is known of a function is what its callers get of it. Of the
        // function in question its own instructions say more.
        let settled = match at != entry && to_the_end {
            true => held().passing.get(analysis, at),
            false => Passes::default(),
        };
        let mut passes = wanted & settled.some;
        let open = wanted & !(settled.some | settled.none);
        let declared = (open != 0).then(|| known(at, false)).flatten();
        let short = walk.asked.len() <= SHORT_WALK;
        let look = || {
            let start = crate::analysis::plt_export_definition(image, at).unwrap_or(at);
            let is_code = open != 0 && image.is_executable_address(start);
            is_code.then(|| looked_at(looks, image, start, code, short))
        };
        if let Some(declared) = declared {
            passes |= open & bits(declared);
        } else if let Some(found) = look() {
            let shown = open & bits((found.reads, found.leaves));
            if at == entry {
                passes |= shown;
            } else if shown != 0 {
                passes |= known(at, true).map_or(shown, |analyzed| shown & bits(analyzed));
            }
            for (to, handed) in handed_on(&found, open & !shown) {
                walk.handed.push((place as u32, handed, to));
                waiting.push((to, handed));
            }
        }
        if passes == 0 {
            continue;
        }
        // Most walks are short, and end here. One that came far looks at the
        // rest as well, and the answers of all it has seen are known then: the
        // next function that calls into the same ones would come as far again.
        if short {
            return (true, Vec::new());
        }
        walk.asked[place].passes |= passes;
    }
    walk.settle();
    let found = walk.asked[0].passes != 0;
    match to_the_end {
        true => (found, walk.asked),
        false => (found, Vec::new()),
    }
}

/// The functions that get the registers of `wanted` from the one of `found` as
/// that one got them, and those whose result it returns.
fn handed_on(found: &Look, wanted: u32) -> impl Iterator<Item = (u64, u32)> + '_ {
    let first = found.first.iter();
    let first = first.map(move |&(to, registers)| (to, wanted & u32::from(registers)));
    let last = found.last.iter().map(move |&to| (to, wanted & RETURNS));
    first.chain(last).filter(|&(_, handed)| handed != 0)
}

/// What a function passes to and from its callers: the registers and
/// [`RETURNS`], one bit each, and [`ANSWER`]. A bit in neither is not known.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Passes {
    some: u32,
    none: u32,
}

/// What is known of the functions of one image.
pub(super) struct Settled {
    /// By the analyzer that the question came with.
    known: Vec<(AnalysisProfile, InputMap<u64, Passes>)>,
    /// Whether a walk goes on to its end in this image.
    to_the_end: Option<bool>,
    /// [`MAX_SETTLED`], or less in a test.
    room: usize,
}

impl Default for Settled {
    fn default() -> Self {
        Self {
            known: Vec::new(),
            to_the_end: None,
            room: MAX_SETTLED,
        }
    }
}

impl Settled {
    /// As in an image with more code than [`MAX_CODE_BYTES`].
    #[cfg(test)]
    pub(super) fn of_a_large_image() -> Self {
        Self {
            to_the_end: Some(false),
            ..Self::default()
        }
    }

    /// With room for `room` functions.
    #[cfg(test)]
    pub(super) fn with_room(room: usize) -> Self {
        Self {
            room,
            ..Self::default()
        }
    }

    fn to_the_end(&mut self, image: &Image) -> bool {
        *self.to_the_end.get_or_insert_with(|| {
            let segments = image.info.segments.iter();
            let code = segments.filter(|segment| segment.executable);
            let bytes = code.map(|segment| segment.file_size.min(segment.memory_size));
            bytes.fold(0, u64::saturating_add) <= MAX_CODE_BYTES
        })
    }

    fn get(&self, analysis: AnalysisProfile, at: u64) -> Passes {
        let known = self.known.iter().find(|known| known.0 == analysis);
        known
            .and_then(|(_, known)| known.get(&at).copied())
            .unwrap_or_default()
    }

    /// Keeps the answer `found` for the function at `entry`, and those of
    /// `asked`.
    fn keep(&mut self, analysis: AnalysisProfile, entry: u64, found: bool, asked: Vec<Asked>) {
        let known = self.known.iter().position(|known| known.0 == analysis);
        let known = known.unwrap_or_else(|| {
            self.known.push((analysis, InputMap::default()));
            self.known.len() - 1
        });
        let known = &mut self.known[known].1;
        while !known.is_empty() && known.len() + asked.len() >= self.room {
            make_room(known);
        }
        for one in asked {
            let passes = known.entry(one.at).or_default();
            passes.some |= one.passes;
            passes.none |= one.wanted & !one.passes;
        }
        let passes = known.entry(entry).or_default();
        match found {
            true => passes.some |= ANSWER,
            false => passes.none |= ANSWER,
        }
    }
}

/// The functions one question of [`may_pass`] came to.
#[derive(Default)]
struct Walk {
    asked: Vec<Asked>,
    places: InputMap<u64, u32>,
    /// The bits that one of them hands on, by its place, and to which function:
    /// that one decides them.
    handed: Vec<(u32, u32, u64)>,
}

/// One of them.
struct Asked {
    at: u64,
    /// The bits asked for, and those of them that it passes as far as is known.
    wanted: u32,
    passes: u32,
}

impl Walk {
    fn place(&mut self, at: u64) -> usize {
        let next = self.asked.len() as u32;
        let place = *self.places.entry(at).or_insert(next);
        if place == next {
            self.asked.push(Asked {
                at,
                wanted: 0,
                passes: 0,
            });
        }
        place as usize
    }

    /// Takes what the functions pass back to those that hand on to them.
    fn settle(&mut self) {
        let passing = (0u32..).zip(&self.asked).filter(|(_, one)| one.passes != 0);
        let mut waiting: Vec<(u32, u32)> = passing.map(|(at, one)| (at, one.passes)).collect();
        if waiting.is_empty() {
            return;
        }
        let handed = std::mem::take(&mut self.handed).into_iter();
        let back = handed.map(|(from, handed, to)| (self.places[&to], from, handed));
        let mut back: Vec<(u32, u32, u32)> = back.collect();
        back.sort_unstable();
        while let Some((to, passes)) = waiting.pop() {
            let start = back.partition_point(|edge| edge.0 < to);
            for &(_, from, handed) in back[start..].iter().take_while(|edge| edge.0 == to) {
                let one = &mut self.asked[from as usize];
                let new = handed & passes & !one.passes;
                if new != 0 {
                    one.passes |= new;
                    waiting.push((from, new));
                }
            }
        }
    }
}
