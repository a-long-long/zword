//! A map that keeps what was used last, bounded by the bytes of its values.

use std::collections::HashMap;
use std::hash::Hash;
use std::sync::{Arc, Mutex, MutexGuard};

/// Values worked out from the bytes of an image, for all threads that ask.
/// What is dropped is worked out again, so no answer depends on what is held.
pub(crate) struct Recent<K, V> {
    /// The bytes one of the two parts may hold.
    half: usize,
    parts: Mutex<Parts<K, V>>,
}

/// New values go to `young`. When it is full it becomes `old`, and what was
/// not used since the last time goes.
struct Parts<K, V> {
    young: HashMap<K, (Arc<V>, usize)>,
    old: HashMap<K, (Arc<V>, usize)>,
    /// The bytes in `young`.
    held: usize,
}

impl<K: Eq + Hash, V> Recent<K, V> {
    /// Holds values of up to `bytes` together.
    pub(crate) fn new(bytes: usize) -> Self {
        Self {
            half: bytes / 2,
            parts: Mutex::new(Parts {
                young: HashMap::new(),
                old: HashMap::new(),
                held: 0,
            }),
        }
    }

    fn parts(&self) -> MutexGuard<'_, Parts<K, V>> {
        self.parts.lock().unwrap_or_else(|error| error.into_inner())
    }

    pub(crate) fn get(&self, key: &K) -> Option<Arc<V>> {
        let mut parts = self.parts();
        if let Some((value, _)) = parts.young.get(key) {
            return Some(value.clone());
        }
        let (key, (value, bytes)) = parts.old.remove_entry(key)?;
        parts.put(self.half, key, value.clone(), bytes);
        Some(value)
    }

    /// Keeps `value`, which takes `bytes`, unless it is larger than a part.
    pub(crate) fn insert(&self, key: K, value: Arc<V>, bytes: usize) {
        if bytes <= self.half {
            self.parts().put(self.half, key, value, bytes);
        }
    }
}

impl<K: Eq + Hash, V> Parts<K, V> {
    fn put(&mut self, half: usize, key: K, value: Arc<V>, bytes: usize) {
        if self.held + bytes > half {
            self.old = std::mem::take(&mut self.young);
            self.held = 0;
        }
        // Two threads can have worked out the same value.
        let before = self.young.insert(key, (value, bytes));
        self.held += bytes;
        self.held -= before.map_or(0, |(_, bytes)| bytes);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_used_last_stays_within_the_bytes() {
        let recent = Recent::new(100);
        let has = |key: u32| recent.get(&key).is_some();
        for key in 0..5 {
            recent.insert(key, Arc::new(key), 10);
        }
        assert!((0..5).all(has));
        // The next one starts a new part, and what is asked for moves there.
        recent.insert(5, Arc::new(5), 10);
        assert!(has(0) && has(1));
        for key in 6..9 {
            recent.insert(key, Arc::new(key), 10);
        }
        let held: Vec<u32> = (0..9).filter(|&key| has(key)).collect();
        assert_eq!(held, [0, 1, 5, 6, 7, 8]);
        let parts = recent.parts();
        let bytes = |part: &HashMap<_, (Arc<u32>, usize)>| part.values().map(|row| row.1).sum();
        let (young, old): (usize, usize) = (bytes(&parts.young), bytes(&parts.old));
        assert_eq!(young, parts.held);
        assert!(young <= 50 && old <= 50, "{young} {old}");
    }

    #[test]
    fn one_value_counts_once_and_a_large_one_is_not_kept() {
        let recent = Recent::new(100);
        recent.insert('a', Arc::new(1), 30);
        recent.insert('a', Arc::new(1), 30);
        assert_eq!(recent.parts().held, 30);
        recent.insert('b', Arc::new(2), 51);
        assert!(recent.get(&'b').is_none());
        assert_eq!(recent.get(&'a').as_deref(), Some(&1));
    }
}
