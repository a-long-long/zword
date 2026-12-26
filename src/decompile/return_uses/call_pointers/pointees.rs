//! The pointer type a register parameter takes across forwarding calls
//! (profile bit 96, PassSet bit 108).
//!
//! A body that hands a parameter unchanged to a known prototype's pointer
//! parameter uses it as that type, and so does a body that hands it
//! unchanged to a local function that uses its own parameter so, however
//! many local functions the value passes through. That is the first
//! direction, from callees to callers. The second gives a parameter the
//! type every possible caller hands it: each caller hands on its own
//! parameter, of a type known either way. Only callers the independent
//! index accounts for agree, never those of a function whose address is
//! taken, and only for a position the function reads.
//!
//! A type is named by its declaration spelling without `const`
//! (`library_types::plain_spelling`): two prototypes that spell a type the
//! same way name the same type, and the answer prints that spelling, so it
//! does not depend on which prototype the image calls first. A typedef
//! keeps its name: `time_t *` and `long *` are two types. A type that has
//! no such spelling is a conflict. A pointer to `void` gives way to any
//! other pointer. Any other two types, or a pointer and an integer
//! prototype parameter, are a conflict, and a conflict travels on to every
//! caller that hands the value on.
//!
//! A body whose own instructions use a parameter as a number (the pointer
//! solver's local evidence) gets no answer for it and tells its callers
//! nothing. A parameter gets no answer either where any caller hands it a
//! number, a value the caller itself uses as a number (by its own
//! instructions or by handing it to a number parameter) or a value
//! already vetoed so. Structures are the caller-structure layer's (profile
//! bit 108): they take part in conflicts here and are never answered.
//! Where the pointer masks (bit 123) answer a position, a `void *` here
//! adds nothing and is left to them, and a type that is no byte pointer
//! where they know a byte pointer is not answered.
//!
//! The rows are visited callees first for the first direction and callers
//! first for the others, so a solution settles in a few rounds; every
//! table only grows from none. Where one still changes at the round bound,
//! the rows connected to it by calls get no answer, and the others keep
//! theirs. Profiles without bit 96 never read any of this: the scan neither
//! names types nor keeps rows for them, and nothing is solved.

use super::{ARGS, CONFLICT as LOCAL_CONFLICT, Edge, MAX_ROUNDS, READ, Source, Summary};
use crate::decompile::{
    abi::DataModel,
    calls::CallerStructs,
    protos::{TypeKind, TypeRef},
};

/// Two different types, more types than the table holds, or a type with
/// no plain spelling.
pub(super) const CONFLICT: u8 = u8::MAX;
/// A number: an integer, enumeration or `_Bool` prototype parameter.
pub(super) const NUMBER: u8 = u8::MAX - 1;
/// Distinct pointer types an image's prototypes can name; ids from 1.
const LIMIT: usize = NUMBER as usize - 1;

/// One pointer type of the table: its plain spelling, the first prototype
/// row and parameter spelling it so, and whether it may be answered.
#[derive(Debug)]
struct Known {
    spelling: String,
    row: u32,
    param: u8,
    answers: bool,
    void: bool,
    /// The pointee is one byte wide.
    byte: bool,
}

/// What the walks of the image's bodies found.
#[derive(Debug, Default)]
pub(super) struct Found {
    /// Only bit 96 asks: without it nothing here is read or kept.
    enabled: bool,
    table: Vec<Known>,
    /// The type prototypes take each parameter as, when a body hands it on
    /// unchanged, for the rows with any.
    uses: Vec<(u32, [u8; ARGS])>,
    /// Of the body at hand.
    row: [u8; ARGS],
}

impl Found {
    pub(super) fn new(enabled: bool) -> Self {
        Self {
            enabled,
            ..Self::default()
        }
    }

    #[cfg(test)]
    pub(super) fn enabled(&self) -> bool {
        self.enabled
    }

    /// The id of a prototype parameter of type `ty`, the parameter `param`
    /// of the row `row`; 0 when it says nothing of the value.
    pub(super) fn id(&mut self, ty: TypeRef, model: DataModel, row: u32, param: usize) -> u8 {
        if !self.enabled {
            return 0;
        }
        let kind = ty.resolved().kind();
        let TypeKind::Pointer { pointee, .. } = kind else {
            return match kind {
                TypeKind::Int(_) | TypeKind::Enum(_) | TypeKind::Bool => NUMBER,
                _ => 0,
            };
        };
        let (answers, void, byte) = match pointee.resolved().kind() {
            // A function pointer may be any code address.
            TypeKind::Function(_) => return 0,
            TypeKind::Struct(_) | TypeKind::Union(_) => (false, false, false),
            TypeKind::Void => (true, true, false),
            TypeKind::Int(kind) => (true, false, kind.bytes(model) == 1),
            _ => (true, false, false),
        };
        // Without a spelling that every prototype naming the type shares,
        // the type could only be printed as one of them: it differs from
        // every other.
        let Some(spelling) = crate::decompile::library_types::plain_spelling(ty) else {
            return CONFLICT;
        };
        if let Some(at) = self
            .table
            .iter()
            .position(|known| known.spelling == spelling)
        {
            return at as u8 + 1;
        }
        if self.table.len() >= LIMIT {
            return CONFLICT;
        }
        self.table.push(Known {
            spelling,
            row,
            param: param as u8,
            answers,
            void,
            byte,
        });
        self.table.len() as u8
    }

    /// Note that the body at hand hands parameter `p` on as `id`.
    pub(super) fn hand(&mut self, p: usize, id: u8) {
        if id != 0 {
            self.row[p] = self.join(self.row[p], id);
        }
    }

    /// Keep what the body just walked, the row `row`, says, and return the
    /// positions its local pointer evidence `facts` shows it uses as
    /// numbers by its own instructions, not as a prototype's number.
    pub(super) fn keep(&mut self, row: u32, facts: &[u8; ARGS]) -> u8 {
        let ids = std::mem::take(&mut self.row);
        if !self.enabled {
            return 0;
        }
        // A local use as a number that no prototype parameter explains is
        // arithmetic: the position says nothing of its type.
        let silent = (0..ARGS)
            .filter(|&i| facts[i] & LOCAL_CONFLICT != 0 && !matches!(ids[i], NUMBER | CONFLICT))
            .fold(0u8, |mask, i| mask | 1 << i);
        if ids != [0; ARGS] {
            self.uses.push((row, ids));
        }
        silent
    }

    /// Forget the body at hand: it has no row.
    pub(super) fn drop_row(&mut self) {
        self.row = [0; ARGS];
    }

    fn void(&self, id: u8) -> bool {
        id != 0
            && self
                .table
                .get(usize::from(id) - 1)
                .is_some_and(|known| known.void)
    }

    fn join(&self, a: u8, b: u8) -> u8 {
        if a == 0 || a == b {
            b
        } else if b == 0 {
            a
        } else if a == CONFLICT || b == CONFLICT {
            CONFLICT
        } else if self.void(a) && b != NUMBER {
            b
        } else if self.void(b) && a != NUMBER {
            a
        } else {
            CONFLICT
        }
    }
}

/// The answers by entry, and the prototype parameter that names each id.
#[derive(Debug, Default)]
pub(super) struct Pointees {
    /// Ascending entries with at least one answer: an id per position.
    entries: Box<[(u64, [u8; ARGS])]>,
    /// A prototype row and parameter of the plain spelling of each id,
    /// from 1. Every parameter of that spelling names the same answer.
    table: Box<[(u32, u8)]>,
}

impl Pointees {
    pub(super) fn of(&self, entry: u64) -> CallerStructs {
        let mut out = CallerStructs::default();
        let Ok(at) = self.entries.binary_search_by_key(&entry, |row| row.0) else {
            return out;
        };
        for (slot, &id) in out.0.iter_mut().zip(&self.entries[at].1) {
            if id != 0 {
                *slot = self.table.get(usize::from(id) - 1).copied();
            }
        }
        out
    }
}

/// What a caller hands on of its own parameter: its use, where it has one,
/// or else what its callers agree on. A conflict hands on nothing.
fn passed(uses: u8, given: u8) -> u8 {
    match uses {
        CONFLICT | NUMBER => 0,
        0 => given,
        uses => uses,
    }
}

// The rows' scratch of the pointer solver's rounds, free once it has
// settled, holds the tables here, so no table of a type a row is
// allocated: `next` the types the bodies use, `agreed` those their callers
// agree on, and three bytes of `next_given` the rest.
/// `next_given[NUMBERS]`: the positions some caller hands a number.
const NUMBERS: usize = 0;
/// `next_given[DISCARDED]`: the row is connected to a solution still
/// changing at the round bound.
const DISCARDED: usize = 1;
/// `next_given[VISITED]`: the row's place in the visiting order is known.
const VISITED: usize = 2;

/// The rows in an order that has a function's callees before it, but for
/// the calls that close a cycle.
fn postorder(rows: &mut [Summary], edges: &[Edge], from: &[u32]) -> Vec<u32> {
    let mut order = Vec::with_capacity(rows.len());
    let mut stack: Vec<(u32, u32)> = Vec::new();
    for root in 0..rows.len() {
        if rows[root].next_given[VISITED] != 0 {
            continue;
        }
        rows[root].next_given[VISITED] = 1;
        stack.push((root as u32, from[root]));
        while let Some(top) = stack.last_mut() {
            let (row, at) = *top;
            if at < from[row as usize + 1] {
                top.1 += 1;
                let callee = edges[at as usize].callee as usize;
                if rows[callee].next_given[VISITED] == 0 {
                    rows[callee].next_given[VISITED] = 1;
                    stack.push((callee as u32, from[callee]));
                }
            } else {
                order.push(row);
                stack.pop();
            }
        }
    }
    super::release(stack);
    order
}

/// Mark every row connected by calls to one of `changed` as discarded.
#[cold]
fn discard(rows: &mut [Summary], edges: &[Edge], changed: &[u32]) {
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
    for &row in changed {
        let group = root(&mut parent, row as usize);
        rows[group].next_given[DISCARDED] = 1;
    }
    for i in 0..rows.len() {
        let group = root(&mut parent, i);
        if rows[group].next_given[DISCARDED] != 0 {
            rows[i].next_given[DISCARDED] = 1;
        }
    }
    super::release(parent);
}

/// Solve both directions over the edges the pointer solver kept, once it
/// has settled; `from` and `into` order the edges by caller and by callee.
/// Nothing reads the scratch it uses after the pointer solver but this.
pub(super) fn solve(
    rows: &mut [Summary],
    edges: &[Edge],
    from: &[u32],
    into: &[u32],
    to: &[u32],
    found: Found,
) -> Pointees {
    if !found.enabled || found.uses.is_empty() {
        super::release(found.uses);
        return Pointees::default();
    }
    for row in rows.iter_mut() {
        row.next = [0; ARGS];
        row.agreed = [0; ARGS];
        row.next_given = [0; ARGS];
    }
    for &(row, ids) in &found.uses {
        rows[row as usize].next = ids;
    }
    let order = postorder(rows, edges, from);
    let silent = |row: &Summary, position: usize| row.silent & 1 << position != 0;
    let discarded = |row: &Summary| row.next_given[DISCARDED] != 0;
    let mut changed: Vec<u32> = Vec::new();

    // Callees first: a body uses a parameter as the type the callees it
    // hands the parameter to unchanged use theirs as.
    let mut settled = false;
    for round in 0..MAX_ROUNDS {
        let last = round + 1 == MAX_ROUNDS;
        let mut grew = false;
        for &row in &order {
            let r = row as usize;
            let mut uses = rows[r].next;
            for edge in &edges[from[r] as usize..from[r + 1] as usize] {
                let callee = &rows[edge.callee as usize];
                for (position, source) in edge.args.iter().enumerate() {
                    let (Source::Parameter(p), id) = (*source, callee.next[position]) else {
                        continue;
                    };
                    if id == 0 || silent(callee, position) {
                        continue;
                    }
                    let at = &mut uses[usize::from(p)];
                    *at = found.join(*at, id);
                }
            }
            if uses != rows[r].next {
                rows[r].next = uses;
                grew = true;
                if last {
                    changed.push(row);
                }
            }
        }
        if !grew {
            settled = true;
            break;
        }
    }
    if !settled {
        discard(rows, edges, &changed);
        changed.clear();
    }

    // Callers first: the positions some caller hands a number, a value it
    // uses as a number itself, or one vetoed so.
    settled = false;
    for round in 0..MAX_ROUNDS {
        let last = round + 1 == MAX_ROUNDS;
        let mut grew = false;
        for &row in order.iter().rev() {
            let j = row as usize;
            let mut numbers = rows[j].next_given[NUMBERS];
            for &edge in &into[to[j] as usize..to[j + 1] as usize] {
                let edge = &edges[edge as usize];
                let caller = &rows[edge.caller as usize];
                for (position, source) in edge.args.iter().enumerate() {
                    let number = match *source {
                        Source::Scalar => true,
                        Source::Parameter(p) => {
                            let p = usize::from(p);
                            caller.next_given[NUMBERS] & 1 << p != 0
                                || silent(caller, p)
                                || discarded(caller)
                                || matches!(caller.next[p], NUMBER | CONFLICT)
                        }
                        _ => false,
                    };
                    if number {
                        numbers |= 1 << position;
                    }
                }
            }
            if numbers != rows[j].next_given[NUMBERS] {
                rows[j].next_given[NUMBERS] = numbers;
                grew = true;
                if last {
                    changed.push(row);
                }
            }
        }
        if !grew {
            settled = true;
            break;
        }
    }
    if !settled {
        discard(rows, edges, &changed);
        changed.clear();
    }

    // Callers first: the type every possible caller hands a position the
    // function reads.
    settled = false;
    for round in 0..MAX_ROUNDS {
        let last = round + 1 == MAX_ROUNDS;
        let mut grew = false;
        for &row in order.iter().rev() {
            let j = row as usize;
            if rows[j].unsettled || discarded(&rows[j]) || !rows[j].may_agree() {
                continue;
            }
            let callers = &into[to[j] as usize..to[j + 1] as usize];
            let mut given = [0u8; ARGS];
            for (position, agreed) in given.iter_mut().enumerate() {
                if rows[j].facts[position] & READ == 0 {
                    continue;
                }
                for &edge in callers {
                    let edge = &edges[edge as usize];
                    let caller = &rows[edge.caller as usize];
                    let id = match edge.args[position] {
                        Source::Parameter(p) => {
                            let p = usize::from(p);
                            if caller.unsettled || discarded(caller) || silent(caller, p) {
                                0
                            } else {
                                passed(caller.next[p], caller.agreed[p])
                            }
                        }
                        // Zero agrees with every caller.
                        Source::Null => continue,
                        _ => 0,
                    };
                    if id == 0 || (*agreed != 0 && *agreed != id) {
                        *agreed = 0;
                        break;
                    }
                    *agreed = id;
                }
            }
            if given != rows[j].agreed {
                rows[j].agreed = given;
                grew = true;
                if last {
                    changed.push(row);
                }
            }
        }
        if !grew {
            settled = true;
            break;
        }
    }
    if !settled {
        discard(rows, edges, &changed);
    }
    super::release(changed);
    super::release(order);

    // Where the pointer masks (bit 123) answer a position, they already
    // print it as a pointer, to a byte where they know one: a type here
    // only refines that, and only a type that agrees with it.
    let answerable = |id: u8, masks: u16, position: usize| {
        if id == 0 || id == CONFLICT || id == NUMBER {
            return false;
        }
        let known = &found.table[usize::from(id) - 1];
        if !known.answers {
            return false;
        }
        if masks & 1 << position == 0 {
            return true;
        }
        !known.void && (masks & 1 << (position + 8) == 0 || known.byte)
    };
    let entries: Vec<(u64, [u8; ARGS])> = rows
        .iter()
        .filter(|row| !row.unsettled && !discarded(row))
        .filter_map(|row| {
            let masks = row.answer();
            let mut ids = [0u8; ARGS];
            for (position, id) in ids.iter_mut().enumerate() {
                if silent(row, position) || row.next_given[NUMBERS] & 1 << position != 0 {
                    continue;
                }
                let known = match (row.next[position], row.agreed[position]) {
                    (0, given) => given,
                    (uses, 0) => uses,
                    (uses, given) => found.join(uses, given),
                };
                if answerable(known, masks, position) {
                    *id = known;
                }
            }
            (ids != [0; ARGS]).then_some((row.entry, ids))
        })
        .collect();
    super::release(found.uses);
    if entries.is_empty() {
        return Pointees::default();
    }
    Pointees {
        entries: entries.into_boxed_slice(),
        table: found
            .table
            .iter()
            .map(|known| (known.row, known.param))
            .collect(),
    }
}
