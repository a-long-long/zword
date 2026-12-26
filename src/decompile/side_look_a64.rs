//! [`side_look`](super) for AArch64: whether the instructions of a function
//! say by themselves that it reads none of the registers AAPCS64 passes
//! nothing in, and leaves none of them, nor the flags, for its caller.
//!
//! Certain only when it says yes. An instruction that is not known here, a
//! stack pointer that is, and a `switch` leave the function to the analysis of
//! its body.

use smallvec::SmallVec;

use super::super::id_hash::InputMap;
use super::{BYTES, MAX_INSTRUCTIONS};
use crate::image::Image;

/// X19 to X29, which a function gives back.
const PRESERVED: u32 = 0x3ff8_0000;
/// X8 to X17, in which nobody expects anything.
const VOLATILE: u32 = 0x0003_ff00;
const ASKED: u32 = PRESERVED | VOLATILE;
/// The flags among the registers written for nobody.
const FLAGS: u32 = 1 << 31;
/// The number of the stack pointer, where an instruction can name it.
const SP: usize = 31;
/// No known place on the stack.
const NOWHERE: i32 = i32::MIN;

/// The registers at one place in the code, as masks over their numbers.
#[derive(Clone, Copy, PartialEq, Eq)]
struct State {
    /// May hold what they held at the entry,
    entry: u32,
    /// and may hold something else.
    new: u32,
    /// Written in this block and not read since.
    fresh: u32,
    /// Hold a pointer loaded from a fixed place, as an import stub has it.
    pointers: u32,
    /// Were loaded from where they had been saved.
    back: u32,
    /// A jump back leads here or to a place in front, or ways meet there of
    /// which one gave a register back and another one did not. The bodies take
    /// a register that is saved behind it for read.
    mixed: bool,
    /// The address of the stack each holds, as its distance from where the
    /// stack pointer stood at the entry.
    spots: [i32; 32],
}

impl State {
    /// With what `other` may hold as well. Whether that is anything new.
    fn join(&mut self, other: &Self) -> bool {
        let before = *self;
        self.entry |= other.entry;
        self.new |= other.new;
        self.fresh |= other.fresh;
        self.pointers &= other.pointers;
        self.mixed |= other.mixed || self.back != other.back;
        self.back |= other.back;
        for (spot, other) in self.spots.iter_mut().zip(&other.spots) {
            if spot != other {
                *spot = NOWHERE;
            }
        }
        *self != before
    }

    /// Something else is put into the registers of `mask`.
    fn put(&mut self, mask: u32) {
        self.entry &= !mask;
        self.new |= mask;
        self.pointers &= !mask;
        let mut left = mask;
        while left != 0 {
            self.spots[left.trailing_zeros() as usize] = NOWHERE;
            left &= left - 1;
        }
    }

    /// Whether every preserved register has what it had, and the stack pointer
    /// stands where it did.
    fn is_given_back(&self) -> bool {
        self.new & PRESERVED == 0 && self.spots[SP] == 0
    }
}

/// How a load or store counts up its address.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Counts {
    No,
    Before,
    After,
}

/// A load or store of one or two registers next to each other.
#[derive(Clone, Copy)]
struct Access {
    load: bool,
    base: usize,
    /// `None` where a register is added to the base.
    offset: Option<i32>,
    counts: Counts,
    /// The registers, if they are general ones, and how many there are.
    registers: [usize; 2],
    count: i32,
    general: bool,
    width: i32,
}

#[derive(Clone, Copy)]
enum Flow {
    Next,
    /// A jump by so many bytes, which may go on behind it (`true`).
    Jump(i64, bool),
    Call,
    Return,
    /// Through the register.
    Through(usize),
    Trap,
}

/// What one instruction does. Register 31 is in none of the masks.
#[derive(Clone, Copy)]
struct Step {
    reads: u32,
    writes: u32,
    reads_flags: bool,
    writes_flags: bool,
    /// The register that gets the sum of another one and a constant.
    sum: Option<(usize, usize, i32)>,
    access: Option<Access>,
    flow: Flow,
}

const fn bit(register: u32) -> u32 {
    if register == 31 { 0 } else { 1 << register }
}

const fn field(word: u32, low: u32) -> u32 {
    word >> low & 31
}

/// The low `bits` of `value` with their sign.
const fn signed(value: u32, bits: u32) -> i32 {
    ((value << (32 - bits)) as i32) >> (32 - bits)
}

const PLAIN: Step = Step {
    reads: 0,
    writes: 0,
    reads_flags: false,
    writes_flags: false,
    sum: None,
    access: None,
    flow: Flow::Next,
};

fn step_of(word: u32) -> Option<Step> {
    match word >> 25 & 15 {
        8 | 9 => immediate(word),
        5 | 13 => registers(word),
        4 | 6 | 12 | 14 => memory(word),
        10 | 11 => branch(word),
        7 | 15 => vector(word),
        _ => None,
    }
}

fn immediate(word: u32) -> Option<Step> {
    let (to, from) = (field(word, 0), field(word, 5));
    let options = word >> 29 & 3;
    let plain = Step {
        reads: bit(from),
        writes: bit(to),
        ..PLAIN
    };
    Some(match word >> 23 & 7 {
        // ADR, ADRP
        0 | 1 => Step { reads: 0, ..plain },
        2 => {
            let sets = options & 1 != 0;
            let by = (word >> 10 & 0xfff) << (word >> 22 & 1) * 12;
            let by = if options & 2 != 0 {
                -(by as i32)
            } else {
                by as i32
            };
            Step {
                writes_flags: sets,
                // A 32-bit sum is no address.
                sum: (!sets && word >> 31 != 0).then_some((to as usize, from as usize, by)),
                ..plain
            }
            .leaves_the_stack(to, sets || word >> 31 != 0)?
        }
        4 => Step {
            writes_flags: options == 3,
            ..plain
        }
        .leaves_the_stack(to, options == 3)?,
        5 => match options {
            0 | 2 => Step { reads: 0, ..plain },
            3 => Step {
                reads: bit(to),
                ..plain
            },
            _ => return None,
        },
        6 => match options {
            0 | 2 => plain,
            1 => Step {
                reads: bit(from) | bit(to),
                ..plain
            },
            _ => return None,
        },
        7 => Step {
            reads: bit(from) | bit(field(word, 16)),
            ..plain
        },
        _ => return None,
    })
}

impl Step {
    /// `None` for an instruction that writes the stack pointer, register 31
    /// as `to`, unless `known`.
    fn leaves_the_stack(self, to: u32, known: bool) -> Option<Self> {
        (to != 31 || known).then_some(self)
    }
}

fn registers(word: u32) -> Option<Step> {
    let (to, one, two) = (field(word, 0), field(word, 5), field(word, 16));
    let sets = word >> 29 & 1 != 0;
    let plain = Step {
        reads: bit(one) | bit(two),
        writes: bit(to),
        ..PLAIN
    };
    if word >> 28 & 1 == 0 {
        if word >> 24 & 1 == 0 {
            return Some(Step {
                writes_flags: word >> 29 & 3 == 3,
                ..plain
            });
        }
        let extends = word >> 21 & 1 != 0;
        return Step {
            writes_flags: sets,
            ..plain
        }
        .leaves_the_stack(to, sets || !extends);
    }
    match word >> 21 & 15 {
        // ADC, SBC
        0 if word >> 10 & 63 == 0 => Some(Step {
            reads_flags: true,
            writes_flags: sets,
            ..plain
        }),
        // CCMN, CCMP
        2 if sets && word & 0x410 == 0 => Some(Step {
            reads: bit(one) | if word >> 11 & 1 == 0 { bit(two) } else { 0 },
            writes: 0,
            reads_flags: true,
            writes_flags: true,
            ..PLAIN
        }),
        4 if !sets => Some(Step {
            reads_flags: true,
            ..plain
        }),
        6 if !sets && word >> 30 & 1 == 0 => {
            matches!(word >> 10 & 63, 2 | 3 | 8..=11 | 16..=23).then_some(plain)
        }
        // RBIT, REV, CLZ, CLS
        6 if !sets => (word >> 10 & 0x7ff <= 5).then_some(Step {
            reads: bit(one),
            ..plain
        }),
        8..=15 => Some(Step {
            reads: plain.reads | bit(field(word, 10)),
            ..plain
        }),
        _ => None,
    }
}

fn memory(word: u32) -> Option<Step> {
    let vector = word >> 26 & 1 != 0;
    let (one, base) = (field(word, 0), field(word, 5));
    let offset_by = field(word, 16);
    let size = word >> 30;
    // The address, and what goes over the bus. `access` adds the rest.
    let step = |load: bool, second: Option<u32>, more: u32, access: Access| {
        let mut named = bit(one) | second.map_or(0, bit);
        if vector {
            named = 0;
        }
        Some(Step {
            reads: bit(base) | more | if load { 0 } else { named },
            writes: if load { named } else { 0 },
            access: Some(access),
            ..PLAIN
        })
    };
    let access = Access {
        load: true,
        base: base as usize,
        offset: Some(0),
        counts: Counts::No,
        registers: [one as usize, one as usize],
        count: 1,
        general: !vector,
        width: 1 << size,
    };
    match word >> 28 & 3 {
        0 if vector => {
            // LD1 to LD4 and ST1 to ST4.
            if word >> 31 != 0 || word >> 23 & 1 != 0 && base == 31 {
                return None;
            }
            let after = word >> 23 & 1 != 0;
            if !after && offset_by != 0 {
                return None;
            }
            let written = if after { bit(base) } else { 0 };
            Some(Step {
                reads: bit(base) | if after { bit(offset_by) } else { 0 },
                writes: 0,
                access: Some(Access {
                    load: word >> 22 & 1 != 0,
                    offset: None,
                    counts: if written != 0 {
                        Counts::After
                    } else {
                        Counts::No
                    },
                    ..access
                }),
                ..PLAIN
            })
        }
        0 => {
            // LDXR, STXR, LDAR and STLR, not those of two registers nor CAS.
            if word >> 24 & 1 != 0 || word >> 21 & 1 != 0 {
                return None;
            }
            let load = word >> 22 & 1 != 0;
            let mut step = step(load, None, 0, Access { load, ..access })?;
            if !load && word >> 23 & 1 == 0 {
                step.writes |= bit(offset_by);
            }
            Some(step)
        }
        1 => {
            if word >> 24 & 1 != 0 {
                return None;
            }
            // From a place in the code; PRFM loads nothing.
            Some(Step {
                writes: if vector || size == 3 { 0 } else { bit(one) },
                ..PLAIN
            })
        }
        2 => {
            let load = word >> 22 & 1 != 0;
            let width = match (vector, size) {
                (_, 3) => return None,
                (true, size) => 4 << size,
                (false, 0) => 4,
                (false, 2) => 8,
                (false, _) if load => 4,
                (false, _) => return None,
            };
            let second = field(word, 10);
            let counts = match word >> 23 & 3 {
                1 => Counts::After,
                3 => Counts::Before,
                _ => Counts::No,
            };
            let access = Access {
                load,
                offset: Some(signed(word >> 15 & 127, 7) * width),
                counts,
                registers: [one as usize, second as usize],
                count: 2,
                width,
                ..access
            };
            step(load, Some(second), 0, access)
        }
        _ => {
            let kind = word >> 22 & 3;
            let width = match (vector, kind) {
                (true, 2 | 3) if size == 0 => 16,
                (true, 2 | 3) => return None,
                _ => 1 << size,
            };
            let load = if vector { kind & 1 != 0 } else { kind != 0 };
            let mut access = Access {
                load,
                width,
                ..access
            };
            // PRFM names no register.
            let fetches = !vector && size == 3 && kind >= 2;
            let mut more = 0;
            if word >> 24 & 1 != 0 {
                access.offset = Some((word >> 10 & 0xfff) as i32 * width);
            } else if word >> 21 & 1 == 0 {
                access.offset = Some(signed(word >> 12 & 0x1ff, 9));
                access.counts = match word >> 10 & 3 {
                    1 => Counts::After,
                    3 => Counts::Before,
                    _ => Counts::No,
                };
            } else if word >> 10 & 3 == 2 {
                access.offset = None;
                more = bit(offset_by);
            } else if word >> 10 & 3 == 0 && !vector {
                // LDADD and its like, SWP, and LDAPR.
                let takes = match word >> 12 & 15 {
                    0..=8 => bit(offset_by),
                    12 => 0,
                    _ => return None,
                };
                access.offset = None;
                return Some(Step {
                    reads: bit(base) | takes,
                    writes: bit(one),
                    access: Some(Access {
                        load: false,
                        general: false,
                        ..access
                    }),
                    ..PLAIN
                });
            } else {
                return None;
            }
            if fetches {
                return (access.counts == Counts::No).then_some(Step {
                    reads: bit(base) | more,
                    ..PLAIN
                });
            }
            step(load, None, more, access)
        }
    }
}

fn branch(word: u32) -> Option<Step> {
    let flow = |flow| Some(Step { flow, ..PLAIN });
    let one = field(word, 5);
    match word >> 24 {
        0x14..=0x17 => return flow(Flow::Jump(i64::from(signed(word, 26)) * 4, false)),
        0x94..=0x97 => return flow(Flow::Call),
        0x34 | 0x35 | 0xb4 | 0xb5 => {
            return Some(Step {
                reads: bit(field(word, 0)),
                flow: Flow::Jump(i64::from(signed(word >> 5, 19)) * 4, true),
                ..PLAIN
            });
        }
        0x36 | 0x37 | 0xb6 | 0xb7 => {
            return Some(Step {
                reads: bit(field(word, 0)),
                flow: Flow::Jump(i64::from(signed(word >> 5, 14)) * 4, true),
                ..PLAIN
            });
        }
        0x54 => {
            return Some(Step {
                reads_flags: true,
                flow: Flow::Jump(i64::from(signed(word >> 5, 19)) * 4, true),
                ..PLAIN
            });
        }
        _ => {}
    }
    // RET, RETAA, RETAB
    if matches!(word, 0xd65f_03c0 | 0xd65f_0bff | 0xd65f_0fff) {
        return flow(Flow::Return);
    }
    let through = |more: u32, flow| {
        Some(Step {
            reads: bit(one) | more,
            flow,
            ..PLAIN
        })
    };
    // The key of an authenticated jump: a register, or none.
    let key = bit(field(word, 0));
    match word & 0xfeff_f800 {
        0xd61f_0000 if word & 0x0100_041f == 0 => {
            return through(0, Flow::Through(one as usize));
        }
        0xd63f_0000 if word & 0x0100_041f == 0 => return through(0, Flow::Call),
        0xd61f_0800 => return through(key, Flow::Through(one as usize)),
        0xd63f_0800 => return through(key, Flow::Call),
        _ => {}
    }
    if word & 0xffe0_001f == 0xd420_0000 {
        return flow(Flow::Trap);
    }
    // The thread pointer.
    if matches!(word & !31, 0xd53b_d040 | 0xd53b_d060) {
        return Some(Step {
            writes: bit(field(word, 0)),
            ..PLAIN
        });
    }
    match word & 0xffff_f01f {
        // NOP and YIELD, PACIASP and its like, and BTI.
        0xd503_201f if matches!(word >> 5 & 127, 0..=6 | 24..=39) => Some(PLAIN),
        // DMB, DSB, ISB, CLREX
        0xd503_301f => Some(PLAIN),
        _ => None,
    }
}

fn vector(word: u32) -> Option<Step> {
    let (to, from) = (bit(field(word, 0)), bit(field(word, 5)));
    let takes = Some(Step {
        reads: from,
        ..PLAIN
    });
    let gives = Some(Step {
        writes: to,
        ..PLAIN
    });
    if word & 0x5f00_0000 == 0x1e00_0000 {
        let kind = word >> 16 & 7;
        if word >> 21 & 1 == 0 {
            return match kind {
                2 | 3 => takes,
                0 | 1 => gives,
                _ => None,
            };
        }
        if word >> 10 & 63 == 0 {
            return match kind {
                2 | 3 | 7 => takes,
                // FJCVTZS sets the flags.
                6 if word >> 19 & 3 == 3 => None,
                _ => gives,
            };
        }
        let compares = word >> 10 & 15 == 8;
        let conditional = word >> 10 & 1 != 0 && word >> 10 & 3 != 2;
        return Some(Step {
            reads_flags: conditional,
            writes_flags: compares || word >> 10 & 3 == 1,
            ..PLAIN
        });
    }
    if word & 0xbfe0_8400 == 0x0e00_0400 {
        return match word >> 11 & 15 {
            0 => Some(PLAIN),
            1 | 3 => takes,
            5 | 7 => gives,
            _ => None,
        };
    }
    Some(PLAIN)
}

/// Whether the function at `entry` certainly neither reads one of the
/// registers `entry_registers::registers` has for AAPCS64, nor leaves one of
/// them, or the flags, for its caller.
pub(super) fn nothing(image: &Image, entry: u64) -> bool {
    // The function, and those it goes on in at its end.
    let mut entries: SmallVec<[(u64, bool); 4]> = smallvec::smallvec![(entry, false)];
    let mut seen = 0;
    let mut next = 0;
    while let Some(&(entry, mixed)) = entries.get(next) {
        next += 1;
        let look = Look {
            image,
            entry,
            mixed,
            seen,
            tails: SmallVec::new(),
            saves: SmallVec::new(),
            others: SmallVec::new(),
        };
        let Some((tails, count)) = look.follow() else {
            return false;
        };
        seen = count;
        for (to, mixed) in tails {
            // A stub of the file's own function is read as that function.
            let to = crate::analysis::plt_export_definition(image, to).unwrap_or(to);
            // One more way to a function that is known meets the others there.
            let known = entries.iter().any(|&(known, _)| known == to);
            let next = (to, mixed || known);
            if !entries.contains(&next) {
                entries.push(next);
            }
        }
    }
    true
}

struct Look<'a> {
    image: &'a Image,
    entry: u64,
    mixed: bool,
    /// The instructions looked at.
    seen: usize,
    /// The functions it goes to with everything given back, as at a return,
    /// and [`State::mixed`] there. The bodies read them as a part of it.
    tails: SmallVec<[(u64, bool); 4]>,
    /// Where it puts which preserved register as it got it.
    saves: SmallVec<[(i32, usize); 12]>,
    /// The places it reads something else from or writes something else to,
    /// with their ends.
    others: SmallVec<[(i32, i32); 16]>,
}

impl Look<'_> {
    /// [`Self::tails`] and [`Self::seen`]; `None` where something is not
    /// certain.
    fn follow(mut self) -> Option<(SmallVec<[(u64, bool); 4]>, usize)> {
        let mut states: InputMap<u64, State> = InputMap::default();
        let mut waiting: SmallVec<[(u64, State); 4]> = SmallVec::new();
        let mut spots = [NOWHERE; 32];
        spots[SP] = 0;
        let received = State {
            entry: ASKED,
            new: 0,
            fresh: 0,
            pointers: 0,
            back: 0,
            mixed: self.mixed,
            spots,
        };
        waiting.push((self.entry, received));
        let mut buffer = [0; BYTES];
        while let Some((start, mut state)) = waiting.pop() {
            // Only the places a jump leads to have a state of their own.
            match states.get_mut(&start) {
                Some(known) => {
                    if !known.join(&state) {
                        continue;
                    }
                    state = *known;
                }
                None => {
                    states.insert(start, state);
                }
            }
            let mut address = start;
            // Nothing but padding since a call.
            let mut behind_call = false;
            'run: loop {
                if !self.image.is_executable_address(address) {
                    return None;
                }
                let bytes = self.image.read_code_into(address, &mut buffer).ok()?;
                let (words, _) = bytes.as_chunks::<4>();
                if words.is_empty() {
                    return None;
                }
                for word in words {
                    if self.seen == MAX_INSTRUCTIONS || state.spots[SP] == NOWHERE {
                        return None;
                    }
                    self.seen += 1;
                    if address != start && states.contains_key(&address) {
                        waiting.push((address, state));
                        break 'run;
                    }
                    // The code of the function ends in the call, which does not
                    // return.
                    if behind_call && self.image.function_extents().contains_key(&address) {
                        break 'run;
                    }
                    let word = u32::from_le_bytes(*word);
                    behind_call &= word == 0xd503_201f;
                    let step = step_of(word)?;
                    self.step(&step, &mut state)?;
                    let here = address;
                    address = address.checked_add(4)?;
                    match step.flow {
                        Flow::Next => {}
                        Flow::Jump(by, goes_on) => {
                            state.fresh = 0;
                            let to = here.checked_add_signed(by)?;
                            let is_other = to != self.entry
                                && state.is_given_back()
                                && self.image.function_extents().contains_key(&to);
                            if is_other {
                                // Two jumps to one function meet there.
                                let known = self.tails.iter().position(|tail| tail.0 == to);
                                match known {
                                    Some(known) => self.tails[known].1 = true,
                                    None => self.tails.push((to, state.mixed)),
                                }
                            } else {
                                let mixed = state.mixed || to <= here;
                                waiting.push((to, State { mixed, ..state }));
                            }
                            if !goes_on {
                                break 'run;
                            }
                        }
                        Flow::Call => {
                            state.put(VOLATILE);
                            state.fresh = 0;
                            behind_call = true;
                        }
                        Flow::Return => {
                            if !state.is_given_back() || state.fresh != 0 {
                                return None;
                            }
                            break 'run;
                        }
                        // It may be a `switch` otherwise.
                        Flow::Through(register) => {
                            let is_pointer = register != 31 && state.pointers & 1 << register != 0;
                            if !is_pointer || !state.is_given_back() {
                                return None;
                            }
                            break 'run;
                        }
                        Flow::Trap => break 'run,
                    }
                }
            }
        }
        // On another way, something else may have been at the place of a
        // register.
        let is_plain = self.saves.iter().all(|&(save, _)| {
            let mut others = self.others.iter();
            !others.any(|&(from, to)| from < save + 8 && save < to)
        });
        is_plain.then_some((self.tails, self.seen))
    }

    /// What an instruction does to the registers.
    fn step(&mut self, step: &Step, state: &mut State) -> Option<()> {
        let mut reads = step.reads;
        let mut given_back = 0;
        let mut pointer = 0;
        let mut counted = None;
        if let Some(access) = &step.access {
            let base = state.spots[access.base];
            let by = access.offset.unwrap_or(0);
            if access.counts != Counts::No {
                let known = access.offset.filter(|_| base != NOWHERE);
                counted = Some((access.base, known.map(|by| base.wrapping_add(by))));
            }
            let at = match access.counts {
                Counts::After => base,
                _ => base.wrapping_add(by),
            };
            if base != NOWHERE && access.offset.is_some() {
                for place in 0..access.count {
                    let at = at.wrapping_add(place * access.width);
                    let register = access.registers[place as usize];
                    let mask = match access.general && access.width == 8 {
                        true => bit(register as u32),
                        false => 0,
                    };
                    if !access.load && mask & PRESERVED & state.entry != 0 {
                        // One that is saved again as well.
                        if (state.new | state.back) & mask != 0
                            || state.mixed
                            || at >= 0
                            || access.base == register
                        {
                            return None;
                        }
                        reads &= !mask;
                        if !self.saves.contains(&(at, register)) {
                            self.saves.push((at, register));
                        }
                        continue;
                    }
                    let mut saves = self.saves.iter().filter(|(save, _)| *save == at);
                    if access.load
                        && let Some(&(_, first)) = saves.next()
                    {
                        if first != register || mask == 0 || saves.next().is_some() {
                            return None;
                        }
                        given_back |= mask;
                        continue;
                    }
                    let other = (at, at.wrapping_add(access.width));
                    if !self.others.contains(&other) {
                        self.others.push(other);
                    }
                }
            } else if access.load
                && access.general
                && access.width == 8
                && access.count == 1
                && access.offset.is_some()
            {
                pointer = step.writes;
            }
        }
        if reads & ASKED & state.entry != 0 {
            return None;
        }
        state.fresh &= !reads;
        if step.reads_flags {
            state.fresh &= !FLAGS;
        }
        let sum = step.sum.map(|(to, from, by)| match state.spots[from] {
            NOWHERE => (to, NOWHERE),
            spot => (to, spot.wrapping_add(by)),
        });
        if let Some((register, spot)) = counted {
            if register != SP {
                state.put(1 << register);
            }
            state.spots[register] = spot.unwrap_or(NOWHERE);
        }
        state.put(step.writes);
        state.pointers |= pointer;
        state.entry |= given_back;
        state.back |= given_back;
        state.new &= !given_back;
        state.fresh = state.fresh & !step.writes | step.writes & VOLATILE;
        if step.writes_flags {
            // Beside a result, the flags are left over.
            let alone = step.writes & !VOLATILE == 0;
            state.fresh = state.fresh & !FLAGS | if alone { FLAGS } else { 0 };
        }
        if let Some((to, spot)) = sum {
            state.spots[to] = spot;
        }
        Some(())
    }
}

#[cfg(test)]
#[path = "side_look_a64_tests.rs"]
mod tests;
