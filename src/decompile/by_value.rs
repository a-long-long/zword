//! Lists kept for each value of a function (its readers, mostly), built
//! once and then only read.
//!
//! The entries are gathered as pairs in the order they are found and then
//! laid out in one table indexed by value: a function costs a few
//! allocations rather than a map entry and a list per value. The list of a
//! value keeps the order its entries were found in.

use std::collections::HashSet;
use std::hash::Hash;

use super::hir::ValueId;

/// A list that keeps each entry once is searched for a new one while it is
/// shorter than this. The entry stack pointer of a large function has
/// thousands of readers: the entries of such a list are kept in a set as well.
const SEARCHED: usize = 32;

#[derive(Debug, Clone)]
pub(crate) struct ByValue<T> {
    /// The pairs of a value and one entry, as found; emptied by `settle`.
    found: Vec<(ValueId, T)>,
    /// Where the entries of each value start in `entries`.
    starts: Vec<u32>,
    /// How many entries each value has.
    counts: Vec<u32>,
    entries: Vec<T>,
}

impl<T> Default for ByValue<T> {
    fn default() -> Self {
        Self {
            found: Vec::new(),
            starts: Vec::new(),
            counts: Vec::new(),
            entries: Vec::new(),
        }
    }
}

impl<T: Copy> ByValue<T> {
    /// Add `entry` to the list of `value`. The lists are read after
    /// [`Self::settle`] or [`Self::settle_unique`].
    pub(crate) fn push(&mut self, value: ValueId, entry: T) {
        self.found.push((value, entry));
    }

    /// Lay the lists out by value.
    pub(crate) fn settle(&mut self) {
        self.lay_out(|_, _, _| false);
    }

    /// Lay the lists out by value, keeping the first of equal entries of
    /// one value.
    pub(crate) fn settle_unique(&mut self)
    where
        T: Eq + Hash,
    {
        let mut long: Option<Seen<T>> = None;
        self.lay_out(|value, list, entry| {
            if list.len() < SEARCHED {
                list.contains(&entry)
            } else {
                long.get_or_insert_default().has(value, list, entry)
            }
        });
    }

    /// Lay the lists out, leaving out an entry that `known` finds in the list
    /// of its value so far.
    fn lay_out(&mut self, mut known: impl FnMut(ValueId, &[T], T) -> bool) {
        let found = std::mem::take(&mut self.found);
        let Some(&(_, filler)) = found.first() else {
            return;
        };
        let values = found
            .iter()
            .map(|&(value, _)| value as usize + 1)
            .fold(0, usize::max);
        let mut starts = vec![0u32; values];
        for &(value, _) in &found {
            starts[value as usize] += 1;
        }
        let mut next = 0u32;
        for start in &mut starts {
            let count = *start;
            *start = next;
            next += count;
        }
        let mut counts = vec![0u32; values];
        let mut entries = vec![filler; found.len()];
        for (value, entry) in found {
            let start = starts[value as usize] as usize;
            let count = &mut counts[value as usize];
            let end = start + *count as usize;
            if !known(value, &entries[start..end], entry) {
                entries[end] = entry;
                *count += 1;
            }
        }
        self.starts = starts;
        self.counts = counts;
        self.entries = entries;
    }

    /// The entries of `value`; none for a value that was given none.
    pub(crate) fn of(&self, value: ValueId) -> &[T] {
        let index = value as usize;
        match (self.starts.get(index), self.counts.get(index)) {
            (Some(&start), Some(&count)) => {
                &self.entries[start as usize..start as usize + count as usize]
            }
            _ => &[],
        }
    }
}

/// The entries of the lists that are too long to search.
struct Seen<T> {
    lists: HashSet<ValueId>,
    entries: HashSet<(ValueId, T)>,
}

impl<T> Default for Seen<T> {
    fn default() -> Self {
        Self {
            lists: HashSet::new(),
            entries: HashSet::new(),
        }
    }
}

impl<T: Copy + Eq + Hash> Seen<T> {
    /// Whether `list`, that of `value`, has `entry`. If not, it will.
    #[cold]
    fn has(&mut self, value: ValueId, list: &[T], entry: T) -> bool {
        if self.lists.insert(value) {
            self.entries
                .extend(list.iter().map(|&entry| (value, entry)));
        }
        !self.entries.insert((value, entry))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lists_keep_the_order_found_and_values_without_entries_have_none() {
        let mut lists: ByValue<u32> = ByValue::default();
        assert!(lists.of(0).is_empty());
        for (value, entry) in [(3, 30), (1, 10), (3, 31), (1, 10), (3, 30), (7, 70)] {
            lists.push(value, entry);
        }
        let mut unique = lists.clone();
        lists.settle();
        assert_eq!(lists.of(3), [30, 31, 30]);
        assert_eq!(lists.of(1), [10, 10]);
        assert_eq!(lists.of(7), [70]);
        assert!(lists.of(0).is_empty() && lists.of(2).is_empty() && lists.of(8).is_empty());
        unique.settle_unique();
        assert_eq!(unique.of(3), [30, 31]);
        assert_eq!(unique.of(1), [10]);
        assert_eq!(unique.of(7), [70]);
        let mut empty: ByValue<u32> = ByValue::default();
        empty.settle();
        assert!(empty.of(0).is_empty());
    }

    /// Two long lists found in turn, with equal entries next to each other
    /// and far apart.
    #[test]
    fn a_long_list_has_each_entry_once_in_the_order_found() {
        let mut lists: ByValue<usize> = ByValue::default();
        let long = 5 * SEARCHED;
        for entry in (0..long).chain([3, long - 1, long]).chain(0..long) {
            for _ in 0..2 {
                lists.push(1, entry);
            }
            lists.push(4, entry / 2);
        }
        lists.settle_unique();
        assert_eq!(lists.of(1), (0..=long).collect::<Vec<_>>());
        assert_eq!(lists.of(4), (0..=long / 2).collect::<Vec<_>>());
    }
}
