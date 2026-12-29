//! Answers about addresses that are kept only once the same questions were
//! asked very often, as in a file of nothing but calls. An ordinary program
//! never gets that far, and has no table.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

/// The places next to each other that one answer can have.
const WAYS: usize = 4;

/// Answers of four bits by address. It takes no lock. Where all places of an
/// answer are taken it takes that of another, so an answer can always be
/// missing, and has to be one that can be found again.
#[derive(Debug, Default)]
pub(crate) struct LateTable {
    asked: AtomicUsize,
    /// `address << 4 | answer`, zero where there is none.
    places: OnceLock<Box<[AtomicU64]>>,
}

impl LateTable {
    /// Count a question that took work. After `many` of them the table is
    /// made, of `places` places of eight bytes.
    pub(crate) fn count(&self, many: usize, places: impl FnOnce() -> usize) {
        if self.asked.load(Ordering::Relaxed) < many
            && self.asked.fetch_add(1, Ordering::Relaxed) + 1 == many
        {
            let places = places().max(WAYS).next_power_of_two();
            self.places
                .get_or_init(|| (0..places).map(|_| AtomicU64::new(0)).collect());
        }
    }

    pub(crate) fn active(&self) -> bool {
        self.places.get().is_some()
    }

    fn ways(&self, address: u64) -> Option<&[AtomicU64]> {
        let places = self.places.get()?;
        let at = address.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - places.len().ilog2());
        let first = at as usize & !(WAYS - 1);
        (address >> 60 == 0).then(|| &places[first..first + WAYS])
    }

    /// The answer kept for `address` that `wanted` takes.
    pub(crate) fn get(&self, address: u64, wanted: impl Fn(u8) -> bool) -> Option<u8> {
        self.ways(address)?
            .iter()
            .map(|place| place.load(Ordering::Relaxed))
            .find(|row| *row != 0 && row >> 4 == address && wanted((row & 15) as u8))
            .map(|row| (row & 15) as u8)
    }

    /// Keep `answer` for `address`, in place of one there that `other` takes.
    pub(crate) fn keep(&self, address: u64, answer: u8, other: impl Fn(u8) -> bool) {
        let Some(ways) = self.ways(address) else {
            return;
        };
        let free = |place: &&AtomicU64| {
            let row = place.load(Ordering::Relaxed);
            row == 0 || row >> 4 == address && other((row & 15) as u8)
        };
        let place = (ways.iter().find(free)).unwrap_or(&ways[address as usize % WAYS]);
        place.store(address << 4 | u64::from(answer & 15), Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::LateTable;

    #[test]
    fn answers_are_kept_after_many_questions_and_never_mixed_up() {
        let table = LateTable::default();
        for _ in 0..9 {
            table.count(10, || 1000);
            table.keep(7, 3, |_| true);
            assert_eq!(table.get(7, |_| true), None);
        }
        table.count(10, || 1000);
        assert!(table.active());
        let answer = |address: u64| (address % 15) as u8 + 1;
        for address in 0..4000 {
            table.keep(address, answer(address), |_| true);
        }
        let mut found = 0;
        for address in 0..4000 {
            if let Some(kept) = table.get(address, |_| true) {
                assert_eq!(kept, answer(address));
                found += 1;
            }
        }
        // It has 1,024 places.
        assert!((900..=1024).contains(&found), "{found}");
        // Two answers for one address, and one that replaces another.
        let table = LateTable::default();
        table.count(1, || 0);
        table.keep(5000, 1, |kept| kept == 1);
        table.keep(5000, 2, |kept| kept == 2);
        assert_eq!(table.get(5000, |kept| kept == 1), Some(1));
        assert_eq!(table.get(5000, |kept| kept == 2), Some(2));
        // An address that does not fit is not kept.
        table.keep(u64::MAX, 1, |_| true);
        assert_eq!(table.get(u64::MAX, |_| true), None);
    }
}
