//! Provenance shared by every stage of the native decompiler pipeline.
//!
//! An origin is an interned, sorted, deduplicated set of instruction indexes
//! into the function's instruction table. Every HIR value, statement,
//! expression node and output token carries one origin and one basis. The
//! instruction bytes are observed; everything computed from them is derived,
//! assumed or unknown, and says so.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::{BuildHasher, BuildHasherDefault, Hasher};

use serde::{Deserialize, Serialize};

use super::id_hash::{IdMap, InputMap, InputState};

/// Index into `hir::Function::insns`.
pub type InsnIx = u32;
/// Index into `OriginTable`. Zero is the empty set.
pub type OriginId = u32;
pub type RuleId = u16;
pub type AssumptionId = u32;

/// Largest number of instructions one origin set lists. A larger union is
/// cut to its lowest members and flagged, never dropped silently.
pub const MAX_ORIGIN_MEMBERS: usize = 64;
/// Hard bound on interned sets per function.
pub const MAX_ORIGIN_SETS: usize = 2_000_000;

pub const EMPTY_ORIGIN: OriginId = 0;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
struct OriginSet {
    start: u32,
    len: u16,
    truncated: bool,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct OriginTable {
    sets: Vec<OriginSet>,
    pool: Vec<InsnIx>,
    // Pairs the input chooses: a randomly seeded keyed hasher (`id_hash`).
    #[serde(skip)]
    memo: InputMap<(OriginId, OriginId), OriginId>,
    #[serde(skip)]
    singles: IdMap<InsnIx, OriginId>,
    /// The interned sets of several instructions, by a hash of their
    /// members and truncation flag: the first set that hashed there. The
    /// members themselves are read from the pool, so no set is held twice.
    #[serde(skip)]
    interned: HashMap<u64, OriginId, BuildHasherDefault<SetHashKey>>,
    /// What makes that hash.
    #[serde(skip)]
    hashes: InputState,
    /// Interned sets whose hash was already taken by a different set.
    #[serde(skip)]
    collided: Vec<OriginId>,
}

/// The sets alone: the tables that find them have a random seed.
impl std::fmt::Debug for OriginTable {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OriginTable")
            .field("sets", &self.sets)
            .field("pool", &self.pool)
            .finish_non_exhaustive()
    }
}

/// The hasher of a table whose keys are hashes already.
#[derive(Debug, Clone, Copy, Default)]
struct SetHashKey(u64);

impl Hasher for SetHashKey {
    fn write(&mut self, bytes: &[u8]) {
        for &byte in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(byte);
        }
    }

    fn write_u64(&mut self, key: u64) {
        self.0 = key;
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

impl Default for OriginTable {
    fn default() -> Self {
        Self::new()
    }
}

impl OriginTable {
    pub fn new() -> Self {
        Self {
            sets: vec![OriginSet {
                start: 0,
                len: 0,
                truncated: false,
            }],
            pool: Vec::new(),
            memo: InputMap::default(),
            singles: IdMap::default(),
            interned: HashMap::default(),
            hashes: InputState::default(),
            collided: Vec::new(),
        }
    }

    /// Room in the index of single-instruction sets for `count` more,
    /// made at once. The sets themselves grow as they are made: unions
    /// follow them, so no size known up front is their final one.
    pub fn reserve_singles(&mut self, count: usize) {
        self.singles.reserve(count);
    }

    pub fn len(&self) -> usize {
        self.sets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sets.len() <= 1
    }

    /// The set holding exactly one instruction.
    pub fn single(&mut self, instruction: InsnIx) -> OriginId {
        if let Some(&id) = self.singles.get(&instruction) {
            return id;
        }
        let id = self.push(&[instruction], false);
        self.singles.insert(instruction, id);
        id
    }

    /// The set holding exactly this instruction, when it was interned by
    /// this table. A table read back from storage reports the empty set.
    pub fn find_single(&self, instruction: InsnIx) -> OriginId {
        self.singles
            .get(&instruction)
            .copied()
            .unwrap_or(EMPTY_ORIGIN)
    }

    /// Sorted members of a set. An unknown identifier reads as empty.
    pub fn members(&self, id: OriginId) -> &[InsnIx] {
        match self.sets.get(id as usize) {
            Some(set) => {
                let start = set.start as usize;
                &self.pool[start..start + usize::from(set.len)]
            }
            None => &[],
        }
    }

    /// Whether members were cut from this set to respect the size bound.
    pub fn truncated(&self, id: OriginId) -> bool {
        self.sets.get(id as usize).is_some_and(|set| set.truncated)
    }

    /// The union of two sets, capped at `MAX_ORIGIN_MEMBERS` lowest members.
    pub fn union(&mut self, a: OriginId, b: OriginId) -> OriginId {
        if a == b || b == EMPTY_ORIGIN {
            return a;
        }
        if a == EMPTY_ORIGIN {
            return b;
        }
        let key = (a.min(b), a.max(b));
        // One lookup finds the union or the place to remember it. The memo
        // is set aside while the union is made: interning does not read it.
        let aside = InputMap::with_hasher(self.memo.hasher().clone());
        let mut memo = std::mem::replace(&mut self.memo, aside);
        let id = match memo.entry(key) {
            Entry::Occupied(known) => *known.get(),
            Entry::Vacant(unknown) => *unknown.insert(self.merged(a, b)),
        };
        self.memo = memo;
        id
    }

    /// The union of two different, nonempty sets.
    fn merged(&mut self, a: OriginId, b: OriginId) -> OriginId {
        let mut truncated = self.truncated(a) || self.truncated(b);
        let (left, right) = (self.members(a), self.members(b));
        let mut merged = [0; MAX_ORIGIN_MEMBERS];
        let mut len = 0;
        let (mut i, mut j) = (0, 0);
        while i < left.len() || j < right.len() {
            let next = match (left.get(i), right.get(j)) {
                (Some(&x), Some(&y)) if x == y => {
                    i += 1;
                    j += 1;
                    x
                }
                (Some(&x), Some(&y)) if x < y => {
                    i += 1;
                    x
                }
                (Some(_), Some(&y)) => {
                    j += 1;
                    y
                }
                (Some(&x), None) => {
                    i += 1;
                    x
                }
                (None, Some(&y)) => {
                    j += 1;
                    y
                }
                (None, None) => break,
            };
            if len == MAX_ORIGIN_MEMBERS {
                truncated = true;
                break;
            }
            merged[len] = next;
            len += 1;
        }
        self.intern(&merged[..len], truncated)
    }

    /// A table holding only the sets marked in `keep`, with the new
    /// identifier of every old set (the empty set for one not kept). The
    /// single-instruction sets of `singles` are present in the new table
    /// whether or not they were kept.
    pub fn rebuild(&self, keep: &[bool], singles: &[InsnIx]) -> (Self, Vec<OriginId>) {
        let mut table = Self::new();
        let mut renamed = vec![EMPTY_ORIGIN; self.sets.len()];
        for (id, set) in self.sets.iter().enumerate().skip(1) {
            if !keep.get(id).copied().unwrap_or(false) {
                continue;
            }
            let members = self.members(id as OriginId);
            renamed[id] = match members {
                [instruction] if !set.truncated => table.single(*instruction),
                _ => table.intern(members, set.truncated),
            };
        }
        for &instruction in singles {
            table.single(instruction);
        }
        (table, renamed)
    }

    fn set_hash(&self, members: &[InsnIx], truncated: bool) -> u64 {
        self.hashes.hash_one((members, truncated))
    }

    fn intern(&mut self, members: &[InsnIx], truncated: bool) -> OriginId {
        if members.is_empty() && !truncated {
            return EMPTY_ORIGIN;
        }
        // A set of one instruction is the same set however it was reached.
        if let [instruction] = members
            && !truncated
        {
            return self.single(*instruction);
        }
        let hash = self.set_hash(members, truncated);
        let first = self.interned.get(&hash).copied();
        if let Some(first) = first {
            let known = std::iter::once(first)
                .chain(self.collided.iter().copied())
                .find(|&id| self.truncated(id) == truncated && self.members(id) == members);
            if let Some(id) = known {
                return id;
            }
        }
        let id = self.push(members, truncated);
        if id != EMPTY_ORIGIN {
            match first {
                // Two different sets with one hash: the later ones are few
                // enough to be looked through.
                Some(_) => self.collided.push(id),
                None => {
                    self.interned.insert(hash, id);
                }
            }
        }
        id
    }

    fn push(&mut self, members: &[InsnIx], truncated: bool) -> OriginId {
        if self.sets.len() >= MAX_ORIGIN_SETS {
            // The caller's value cap is far below this bound. Reuse the
            // empty set, flagged by no member, rather than grow without limit.
            return EMPTY_ORIGIN;
        }
        let id = self.sets.len() as OriginId;
        self.sets.push(OriginSet {
            start: self.pool.len() as u32,
            len: members.len() as u16,
            truncated,
        });
        self.pool.extend_from_slice(members);
        id
    }
}

/// What kind of file bytes a piece of evidence cites.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    ImportSlot,
    JumpTableRow,
    SymbolRow,
    StringBytes,
}

/// One reason a derived fact is believed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Evidence {
    Insn {
        instruction: InsnIx,
    },
    FileBytes {
        offset: u64,
        len: u32,
        what: EvidenceKind,
    },
    Prototype {
        row: u32,
    },
    Summary {
        callee: u64,
    },
    Rule {
        rule: RuleId,
    },
    Assumption {
        assumption: AssumptionId,
    },
}

/// How a value, node or token relates to the bytes of the image.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Basis {
    /// Read directly from instruction or file bytes.
    Observed,
    /// Computed from observed inputs by an exact rule.
    Derived,
    /// Holds only under a listed assumption.
    Assumed,
    /// Not determined by the recorded input.
    Unknown,
}

impl Basis {
    /// The weaker of two bases: a result is no better than its inputs.
    pub fn weakest(self, other: Self) -> Self {
        fn rank(basis: Basis) -> u8 {
            match basis {
                Basis::Observed => 0,
                Basis::Derived => 1,
                Basis::Assumed => 2,
                Basis::Unknown => 3,
            }
        }
        if rank(other) > rank(self) {
            other
        } else {
            self
        }
    }
}

/// Pairs of identifiers are paired by the analysed binary, so a map keyed
/// by them keeps a randomly seeded keyed hasher (`id_hash`).
#[cfg(test)]
#[test]
fn union_memo_keeps_a_randomly_seeded_hasher() {
    fn check(table: &OriginTable) {
        super::id_hash::randomly_keyed_map(&table.memo);
    }
    let _: fn(&OriginTable) = check;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn singles_are_interned_and_union_is_sorted_and_deduplicated() {
        let mut table = OriginTable::new();
        let a = table.single(7);
        let b = table.single(3);
        assert_eq!(table.single(7), a);
        assert_ne!(a, b);
        let ab = table.union(a, b);
        assert_eq!(table.members(ab), [3, 7]);
        assert_eq!(table.union(b, a), ab);
        assert_eq!(table.union(ab, a), ab);
        assert_eq!(table.union(ab, EMPTY_ORIGIN), ab);
        assert_eq!(table.union(EMPTY_ORIGIN, ab), ab);
        let c = table.single(5);
        let abc = table.union(c, ab);
        assert_eq!(table.members(abc), [3, 5, 7]);
        // The same content reached another way is the same set.
        let bc = table.union(b, c);
        assert_eq!(table.union(bc, a), abc);
        assert!(!table.truncated(abc));
        assert!(table.members(EMPTY_ORIGIN).is_empty());
        assert!(table.members(9_999).is_empty());
    }

    #[test]
    fn oversized_union_keeps_the_lowest_members_and_reports_truncation() {
        let mut table = OriginTable::new();
        let mut low = EMPTY_ORIGIN;
        for instruction in 0..MAX_ORIGIN_MEMBERS as u32 {
            let single = table.single(instruction * 2);
            low = table.union(low, single);
        }
        assert_eq!(table.members(low).len(), MAX_ORIGIN_MEMBERS);
        assert!(!table.truncated(low));
        let extra = table.single(1);
        let cut = table.union(low, extra);
        assert!(table.truncated(cut));
        assert_eq!(table.members(cut).len(), MAX_ORIGIN_MEMBERS);
        // 0, 1, 2, 4, ...: the highest member (126) is the one cut.
        assert_eq!(table.members(cut)[..3], [0, 1, 2]);
        assert_eq!(*table.members(cut).last().unwrap(), 124);
        // Truncation is sticky through further unions.
        let again = table.union(cut, extra);
        assert!(table.truncated(again));
    }

    #[test]
    fn rebuild_interns_exact_and_truncated_sets_separately() {
        let mut table = OriginTable::new();
        let members: Vec<_> = (0..MAX_ORIGIN_MEMBERS as InsnIx).collect();
        let exact = table.intern(&members, false);
        let outlier = table.single(MAX_ORIGIN_MEMBERS as InsnIx);
        let truncated = table.union(exact, outlier);
        assert_ne!(exact, truncated);
        assert_eq!(table.members(exact), table.members(truncated));
        assert!(table.truncated(truncated));

        let serialized = serde_json::to_vec(&table).unwrap();
        let restored: OriginTable = serde_json::from_slice(&serialized).unwrap();
        let (mut rebuilt, renamed) = restored.rebuild(&vec![true; table.sets.len()], &[]);
        assert_eq!(serde_json::to_vec(&rebuilt).unwrap(), serialized);
        let exact = renamed[exact as usize];
        let truncated = renamed[truncated as usize];
        let outlier = renamed[outlier as usize];
        assert_ne!(exact, truncated);
        assert_eq!(rebuilt.intern(&members, false), exact);
        assert_eq!(rebuilt.union(exact, outlier), truncated);
    }

    #[test]
    fn sets_that_share_a_hash_stay_distinct_and_interned() {
        let mut table = OriginTable::new();
        let first = table.intern(&[1, 2], false);
        // Make `[3, 4]` hash where `[1, 2]` already is.
        let taken = table.set_hash(&[3, 4], false);
        table.interned.insert(taken, first);
        let second = table.intern(&[3, 4], false);
        assert_ne!(second, first);
        assert_eq!(table.members(second), [3, 4]);
        assert_eq!(table.collided, [second]);
        // Both are found again, and a third set with that hash joins them.
        assert_eq!(table.intern(&[3, 4], false), second);
        assert_eq!(table.intern(&[1, 2], false), first);
        let taken = table.set_hash(&[5, 6], true);
        table.interned.insert(taken, first);
        let third = table.intern(&[5, 6], true);
        assert_eq!(table.intern(&[5, 6], true), third);
        assert!(table.truncated(third));
        assert_eq!(table.collided, [second, third]);
        assert_eq!(table.len(), 4);
        // The same members with the other truncation flag are another set.
        let exact = table.intern(&[5, 6], false);
        assert_ne!(exact, third);
        assert_eq!(table.intern(&[5, 6], false), exact);
    }

    #[test]
    fn weakest_basis_orders_observed_below_unknown() {
        assert_eq!(Basis::Observed.weakest(Basis::Derived), Basis::Derived);
        assert_eq!(Basis::Assumed.weakest(Basis::Derived), Basis::Assumed);
        assert_eq!(Basis::Unknown.weakest(Basis::Observed), Basis::Unknown);
        assert_eq!(Basis::Derived.weakest(Basis::Derived), Basis::Derived);
    }
}
