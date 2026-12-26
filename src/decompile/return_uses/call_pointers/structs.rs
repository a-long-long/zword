//! The structure a register parameter points at (semantic bit 108).
//!
//! Two directions, as for the pointer masks. A body that hands a parameter
//! unchanged to a known prototype's parameter of type pointer to a
//! structure, directly or through local callees that do, uses it as that
//! structure. And every possible caller hands it the address of a frame
//! object of that structure: one whose address the same caller hands to
//! such a prototype parameter, and to no other structure's. A caller that
//! hands on its own parameter passes what is known of that parameter.
//!
//! A conflict between two structures, or a caller that passes anything
//! else, leaves the position without an answer. Only callers the
//! independent index accounts for agree. Nothing here is a fact of the
//! pointer and width solver: the masks are the same with or without it.

use super::{ARGS, Edge, MAX_ROUNDS, Source, Summary};
use crate::decompile::calls::CallerStructs;

/// Two different structures.
pub(super) const CONFLICT: u8 = u8::MAX;
/// Distinct structures an image's prototypes can name here; ids run from 1.
pub(super) const LIMIT: usize = CONFLICT as usize - 1;
/// Frame objects of one body a prototype takes, at most.
pub(super) const FRAME_OBJECTS: usize = 64;

pub(super) fn join(a: u8, b: u8) -> u8 {
    if a == 0 || a == b {
        b
    } else if b == 0 {
        a
    } else {
        CONFLICT
    }
}

/// What the walks found, by row, for only the rows with something.
#[derive(Debug, Default)]
pub(super) struct Input {
    /// The structure prototypes take each parameter as, when the body hands
    /// it on unchanged.
    pub(super) uses: Vec<(u32, [u8; ARGS])>,
    /// The frame addresses that prototypes take as a structure, ascending,
    /// with the structure, or [`CONFLICT`] for two.
    pub(super) frames: Vec<(u32, Box<[(i16, u8)]>)>,
}

/// The answers by entry, and the prototype parameter that names each id.
#[derive(Debug, Default)]
pub(super) struct Structs {
    /// Ascending entries with at least one answer: an id per position.
    entries: Box<[(u64, [u8; ARGS])]>,
    /// The prototype row and parameter index naming the structure of each
    /// id, from 1.
    pub(super) table: Box<[(u32, u8)]>,
}

impl Structs {
    pub(super) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub(super) fn of(&self, entry: u64) -> CallerStructs {
        let mut out = CallerStructs::default();
        let Ok(at) = self.entries.binary_search_by_key(&entry, |row| row.0) else {
            return out;
        };
        for (slot, &id) in out.0.iter_mut().zip(&self.entries[at].1) {
            if id != 0 && id != CONFLICT {
                *slot = self.table.get(usize::from(id) - 1).copied();
            }
        }
        out
    }
}

/// What a caller passes on of its own parameter: its use, where it has
/// one, or else what its callers agree on. Each only grows from none, so
/// this does too.
fn passed(uses: u8, given: u8) -> u8 {
    match uses {
        CONFLICT => 0,
        0 => given,
        uses => uses,
    }
}

/// The answer: the use and the callers' agreement, when they do not
/// disagree.
fn known(uses: u8, given: u8) -> u8 {
    match (uses, given) {
        (CONFLICT, _) | (_, CONFLICT) => 0,
        (0, given) => given,
        (uses, 0) => uses,
        (uses, given) if uses == given => uses,
        _ => 0,
    }
}

/// Solve both directions over the edges the pointer solver kept. Facts
/// only grow from none, so the rounds settle; a solution still changing at
/// the round bound gives no answer at all.
pub(super) fn solve(
    rows: &[Summary],
    edges: &[Edge],
    into: &[u32],
    to: &[u32],
    input: Input,
) -> Structs {
    if input.uses.is_empty() && input.frames.is_empty() {
        return Structs::default();
    }
    let mut uses = vec![[0u8; ARGS]; rows.len()];
    for &(row, tags) in &input.uses {
        uses[row as usize] = tags;
    }
    // The structure of a frame address the caller hands on.
    let frame = |caller: u32, at: i16| -> u8 {
        let Ok(found) = input.frames.binary_search_by_key(&caller, |row| row.0) else {
            return 0;
        };
        let objects = &input.frames[found].1;
        objects
            .binary_search_by_key(&at, |object| object.0)
            .map_or(0, |object| objects[object].1)
    };
    let mut settled = false;
    for _ in 0..MAX_ROUNDS {
        let mut grew = false;
        for edge in edges {
            let callee = uses[edge.callee as usize];
            for (position, source) in edge.args.iter().enumerate() {
                let (Source::Parameter(p), tag) = (*source, callee[position]) else {
                    continue;
                };
                if tag == 0 {
                    continue;
                }
                let at = &mut uses[edge.caller as usize][usize::from(p)];
                let joined = join(*at, tag);
                grew |= joined != *at;
                *at = joined;
            }
        }
        if !grew {
            settled = true;
            break;
        }
    }
    if !settled {
        return Structs::default();
    }
    let mut given = vec![[0u8; ARGS]; rows.len()];
    settled = false;
    for _ in 0..MAX_ROUNDS {
        // In place: each answer only grows from none, as each caller's.
        let mut grew = false;
        for (j, row) in rows.iter().enumerate() {
            if row.unsettled || !row.may_agree() {
                continue;
            }
            let callers = &into[to[j] as usize..to[j + 1] as usize];
            for position in 0..ARGS {
                let mut agreed = 0u8;
                for &edge in callers {
                    let edge = &edges[edge as usize];
                    let caller = edge.caller as usize;
                    let tag = match edge.args[position] {
                        Source::Frame(at) => frame(edge.caller, at),
                        Source::Parameter(p) => {
                            let p = usize::from(p);
                            if rows[caller].unsettled {
                                0
                            } else {
                                passed(uses[caller][p], given[caller][p])
                            }
                        }
                        // Zero agrees with every caller.
                        Source::Null => continue,
                        _ => 0,
                    };
                    if tag == 0 || tag == CONFLICT || (agreed != 0 && agreed != tag) {
                        agreed = 0;
                        break;
                    }
                    agreed = tag;
                }
                grew |= given[j][position] != agreed;
                given[j][position] = agreed;
            }
        }
        if !grew {
            settled = true;
            break;
        }
    }
    if !settled {
        return Structs::default();
    }
    let entries: Vec<(u64, [u8; ARGS])> = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| !row.unsettled)
        .filter_map(|(r, row)| {
            let mut tags = [0u8; ARGS];
            for (position, tag) in tags.iter_mut().enumerate() {
                *tag = known(uses[r][position], given[r][position]);
            }
            (tags != [0; ARGS]).then_some((row.entry, tags))
        })
        .collect();
    Structs {
        entries: entries.into_boxed_slice(),
        table: Box::default(),
    }
}
