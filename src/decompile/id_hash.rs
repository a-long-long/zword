//! A fast hasher for the maps the pipeline keys by its own identifiers.
//!
//! Values, blocks, instructions, origins, variables and tree nodes are
//! numbered densely from zero as a function is built: the input chooses how
//! many there are, not which numbers they get. Hashing such a key with the
//! default SipHash costs more than the lookup it serves, so these maps use
//! one multiply per word instead (the multiply-rotate scheme `types::pdb`
//! uses for type indices). Maps keyed by addresses, constants or names read
//! from the input use a randomly seeded keyed hasher, so crafted collisions
//! cannot make them quadratic: either the standard library's default or,
//! where hashing shows in profiles, [`InputState`].
//!
//! One identifier, alone or with a tag of a few values (a width, a flag),
//! is a safe key: the input decides which identifiers a map holds, but to
//! put `m` of them in one bucket it must number some `m * m` things, so the
//! lookups cost no more than the function already did. Two identifiers the
//! input pairs freely (an edge between two blocks, an address value with an
//! instruction, a list of operands) are not: among the pairs it can build
//! enough share a bucket to make the map quadratic in the function's size.
//! Those maps use a randomly seeded keyed hasher as well.
//!
//! [`InputState`] is foldhash keyed by a secret drawn from the standard
//! library's random keys (the operating system's random source) once per
//! process, with a further seed for each table. It costs a few multiplies
//! per word where SipHash costs rounds, and that speed is bought with
//! weaker protection, a trade-off made on purpose:
//!
//! - No output depends on a map's order (see below), so no hash is handed
//!   out, and the secret is new in every process: an input cannot be
//!   built in advance to collide.
//! - The MCP server is long-lived and serves many clients from one process,
//!   so there an attacker can send input after input under the same secret
//!   and time the replies. foldhash claims only "minimal" resistance to
//!   that: it is not a keyed PRF as SipHash is meant to be, and a patient
//!   client that learns enough about the secret from timing could build
//!   colliding keys. The per-table seeds make each map's collisions its
//!   own, but every table shares the one secret.
//! - What a successful flood can cost is bounded: the per-function maps
//!   hold at most what [`super::limits`] lets one function have (blocks,
//!   instructions, values, the work budget), so a fully collided map makes
//!   one function quadratic in a capped size, not the server unbounded.
//!
//! Maps that must hold up to a determined, long-running adversary should
//! use the standard library's SipHash `RandomState` instead.
//!
//! No result may depend on the order a map of any kind is walked in: the
//! randomly seeded hashers' order changes from run to run, `IdHasher`'s does
//! not.

use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher};
use std::sync::OnceLock;

use foldhash::SharedSeed;
use foldhash::fast::{FoldHasher, SeedableRandomState};

/// A map keyed by identifiers the pipeline numbered itself.
pub type IdMap<K, V> = HashMap<K, V, BuildHasherDefault<IdHasher>>;
/// A set of identifiers the pipeline numbered itself.
pub type IdSet<K> = HashSet<K, BuildHasherDefault<IdHasher>>;

/// A map keyed by what the input shapes, hashed with [`InputState`].
pub type InputMap<K, V> = HashMap<K, V, InputState>;
/// A set of what the input shapes, hashed with [`InputState`].
pub type InputSet<K> = HashSet<K, InputState>;

/// Drop one in eight of the answers of a full cache whose answers can each be
/// found again, wherever the hash of their keys put them.
///
/// A cache that only took no more would answer for the functions a sweep came
/// to first, and for none of the others of a large binary. One that started
/// over would have to find most answers again where a binary has more
/// functions than the cache has room and its calls go all over it.
pub fn make_room<K, V, S>(known: &mut HashMap<K, V, S>) {
    make_room_and(known, |_| {});
}

/// [`make_room`], showing each answer it drops to `dropped`.
pub fn make_room_and<K, V, S>(known: &mut HashMap<K, V, S>, mut dropped: impl FnMut(&V)) {
    let mut seen = 0_usize;
    known.retain(|_, answer| {
        let stays = seen % 8 != 0;
        seen += 1;
        if !stays {
            dropped(answer);
        }
        stays
    });
}

/// Keep `answer` in a cache of at most `max` answers that can each be found
/// again ([`make_room`]).
pub fn keep<K: Eq + Hash, V, S: BuildHasher>(
    known: &mut HashMap<K, V, S>,
    max: usize,
    key: K,
    answer: V,
) {
    if known.len() >= max && !known.contains_key(&key) {
        make_room(known);
    }
    known.insert(key, answer);
}

/// Builds the hashers of a map keyed by what the input shapes: foldhash
/// under a secret seed drawn at random once per process, and a seed of its
/// own for each table (as the default `RandomState` gives each table its
/// own keys).
#[derive(Clone, Debug)]
pub struct InputState(SeedableRandomState);

/// The secret every [`InputState`] of this process shares.
fn shared_seed() -> &'static SharedSeed {
    static SEED: OnceLock<SharedSeed> = OnceLock::new();
    SEED.get_or_init(|| SharedSeed::from_u64(RandomState::new().hash_one(0x5eed_u64)))
}

impl Default for InputState {
    #[inline]
    fn default() -> Self {
        thread_local! {
            static NEXT: Cell<u64> = Cell::new(RandomState::new().hash_one(0x7ab1e_u64));
        }
        let shared = shared_seed();
        let count = NEXT.with(|next| {
            let count = next.get();
            next.set(count.wrapping_add(1));
            count
        });
        // Spread consecutive counts over the whole seed under the secret.
        let table = SeedableRandomState::with_seed(0, shared).hash_one(count);
        Self(SeedableRandomState::with_seed(table, shared))
    }
}

impl BuildHasher for InputState {
    type Hasher = FoldHasher<'static>;

    #[inline]
    fn build_hasher(&self) -> Self::Hasher {
        self.0.build_hasher()
    }
}

/// Type checks for the tests that hold a map or set keyed by what the
/// input shapes to a randomly seeded keyed hasher: the standard library's
/// default or [`InputState`]. A fixed-seed hasher does not compile here.
#[cfg(test)]
pub(crate) trait RandomlySeeded {}
#[cfg(test)]
impl RandomlySeeded for RandomState {}
#[cfg(test)]
impl RandomlySeeded for InputState {}
#[cfg(test)]
pub(crate) fn randomly_keyed_map<K, V, S: RandomlySeeded>(_: &HashMap<K, V, S>) {}
#[cfg(test)]
pub(crate) fn randomly_keyed_set<K, S: RandomlySeeded>(_: &HashSet<K, S>) {}

#[derive(Debug, Default, Clone, Copy)]
pub struct IdHasher(u64);

impl IdHasher {
    #[inline]
    fn add(&mut self, word: u64) {
        self.0 = (self.0.rotate_left(5) ^ word).wrapping_mul(0x517c_c1b7_2722_0a95);
    }
}

impl Hasher for IdHasher {
    fn write(&mut self, bytes: &[u8]) {
        let mut chunks = bytes.chunks_exact(8);
        for chunk in &mut chunks {
            let mut word = [0u8; 8];
            word.copy_from_slice(chunk);
            self.add(u64::from_le_bytes(word));
        }
        let rest = chunks.remainder();
        if !rest.is_empty() {
            let mut word = [0u8; 8];
            word[..rest.len()].copy_from_slice(rest);
            self.add(u64::from_le_bytes(word) ^ ((rest.len() as u64) << 56));
        }
    }

    #[inline]
    fn write_u8(&mut self, value: u8) {
        self.add(u64::from(value));
    }

    #[inline]
    fn write_u16(&mut self, value: u16) {
        self.add(u64::from(value));
    }

    #[inline]
    fn write_u32(&mut self, value: u32) {
        self.add(u64::from(value));
    }

    #[inline]
    fn write_u64(&mut self, value: u64) {
        self.add(value);
    }

    #[inline]
    fn write_u128(&mut self, value: u128) {
        // Profile IDs use both halves. Match write(&value.to_ne_bytes())
        // without routing a fixed-size integer through the slice loop.
        let little = value.to_le();
        self.add(little as u64);
        self.add((little >> 64) as u64);
    }

    #[inline]
    fn write_usize(&mut self, value: usize) {
        self.add(value as u64);
    }

    #[inline]
    fn finish(&self) -> u64 {
        // A table takes its index from the low bits, where a product has
        // its weakest ones: fold the high half in.
        self.0 ^ (self.0 >> 32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::hash::BuildHasher;

    /// A cache takes the answer for the next key also when it is full, never
    /// holds more than it may, and still has most of the others.
    #[test]
    fn a_full_cache_drops_one_answer_in_eight() {
        let mut known: InputMap<u64, u64> = InputMap::default();
        for key in 0..1_000 {
            keep(&mut known, 64, key, key * 2);
            assert_eq!(known.get(&key), Some(&(key * 2)));
            assert!(known.len() <= 64 && known.len() >= 56.min(key as usize + 1));
        }
        // A key it has needs no room.
        for key in 1_000.. {
            if known.len() == 64 {
                break;
            }
            keep(&mut known, 64, key, 0);
        }
        let held = *known.keys().next().unwrap();
        keep(&mut known, 64, held, 1);
        assert_eq!((known.len(), known.get(&held)), (64, Some(&1)));
        // The smallest cache takes the next key as well.
        let mut one: InputMap<u64, u64> = InputMap::default();
        for key in 0..3 {
            keep(&mut one, 1, key, key);
            assert_eq!((one.len(), one.get(&key)), (1, Some(&key)));
        }
        // What is dropped is shown, and nothing else.
        let before: u64 = known.values().sum();
        let mut gone = 0;
        make_room_and(&mut known, |answer| gone += answer);
        assert_eq!(
            (known.len(), known.values().sum::<u64>() + gone),
            (56, before)
        );
    }

    /// Where the calls of a binary go all over it and it has half as many
    /// functions again as the cache has room, most answers are still there.
    #[test]
    fn a_cache_smaller_than_the_binary_keeps_answering() {
        const ROOM: usize = 4_096;
        let mut known: InputMap<u64, ()> = InputMap::default();
        let (mut at, mut found, mut asked) = (1_u64, 0, 0);
        for step in 0..200_000 {
            at = at.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            let function = (at >> 33) % (ROOM as u64 * 3 / 2);
            let held = known.contains_key(&function);
            if !held {
                keep(&mut known, ROOM, function, ());
            }
            if step >= 20_000 {
                asked += 1;
                found += usize::from(held);
            }
        }
        // 0.62 of them; a cache that starts over has about 0.4.
        assert!(found * 100 > asked * 57, "{found} of {asked}");
    }

    #[test]
    fn wide_identifiers_hash_as_two_words() {
        for id in [0, 1, 1 << 75, (1 << 67) | 85, u128::MAX] {
            let mut bytes = IdHasher::default();
            bytes.write(&id.to_ne_bytes());
            let mut words = IdHasher::default();
            words.write_u128(id);
            assert_eq!(words.finish(), bytes.finish());
        }
    }

    #[test]
    fn dense_identifiers_spread_over_the_low_bits() {
        // 4096 consecutive identifiers, and 4096 pairs of small ones, in a
        // table of 8192 slots: no slot may take more than a handful.
        let build = BuildHasherDefault::<IdHasher>::default();
        let mut slots = vec![0u32; 8192];
        for id in 0u32..4096 {
            slots[(build.hash_one(id) & 8191) as usize] += 1;
        }
        assert!(
            slots.iter().all(|&count| count <= 8),
            "{:?}",
            slots.iter().max()
        );
        let mut pairs = vec![0u32; 8192];
        for a in 0u32..64 {
            for b in 0u32..64 {
                pairs[(build.hash_one((a, b)) & 8191) as usize] += 1;
            }
        }
        assert!(
            pairs.iter().all(|&count| count <= 8),
            "{:?}",
            pairs.iter().max()
        );
    }

    #[test]
    fn input_hashers_are_seeded_at_random() {
        // A fixed seed, foldhash's own or any other, gives every table the
        // same hashes. Each table must get its own, under a secret that is
        // not foldhash's fixed one.
        let keys: Vec<u64> = (0..64).map(|key| key * 0x1000).collect();
        let hashes = |state: &InputState| keys.iter().map(|key| state.hash_one(key)).collect();
        let first: Vec<u64> = hashes(&InputState::default());
        let second: Vec<u64> = hashes(&InputState::default());
        assert!(first.iter().zip(&second).all(|(a, b)| a != b));
        let ours = SeedableRandomState::with_seed(0, shared_seed());
        let theirs = SeedableRandomState::with_seed(0, SharedSeed::global_fixed());
        assert!(
            keys.iter()
                .all(|key| ours.hash_one(key) != theirs.hash_one(key))
        );
        // The secret comes from the standard library's random keys: two
        // seeds drawn the same way differ.
        let draw = || RandomState::new().hash_one(0x5eed_u64);
        assert_ne!(draw(), draw());
        let state = InputState::default();
        assert_eq!(state.hash_one(7u64), state.clone().hash_one(7u64));
    }

    /// Set in a child run of this test binary: print the secret's
    /// fingerprint instead of running the test.
    const SEED_PROBE: &str = "ZWORD_ID_HASH_SEED_PROBE";
    const SEED_PREFIX: &str = "zword-shared-seed=";

    /// A value that changes with the shared secret: hashes of fixed keys
    /// under it, with no table seed.
    fn seed_fingerprint() -> [u64; 4] {
        let state = SeedableRandomState::with_seed(0, shared_seed());
        [0u64, 1, 0x5eed, u64::MAX].map(|key| state.hash_one(key))
    }

    #[test]
    fn input_secret_differs_between_processes() {
        if std::env::var_os(SEED_PROBE).is_some() {
            println!("{SEED_PREFIX}{:?}", seed_fingerprint());
            return;
        }
        // Two draws in one process differ even if the standard library's
        // keys were fixed at start-up. Run this test in two fresh processes
        // and compare the secret each one drew.
        let name = "decompile::id_hash::tests::input_secret_differs_between_processes";
        let probe = || {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args([name, "--exact", "--nocapture", "--test-threads=1"])
                .env(SEED_PROBE, "1")
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            stdout
                .lines()
                // libtest may print the test's name on the same line first.
                .find_map(|line| {
                    line.split_once(SEED_PREFIX)
                        .map(|(_, seed)| seed.to_owned())
                })
                .unwrap_or_else(|| panic!("no seed in child output: {stdout}"))
        };
        let first = probe();
        let second = probe();
        assert_ne!(first, second);
        assert_ne!(first, format!("{:?}", seed_fingerprint()));
    }

    #[test]
    fn an_input_map_holds_what_was_put_in() {
        let mut map: InputMap<u64, u64> = InputMap::default();
        for key in 0..10_000u64 {
            map.insert(key << 12, key);
        }
        assert_eq!(map.len(), 10_000);
        assert!((0..10_000u64).all(|key| map.get(&(key << 12)) == Some(&key)));
        let set: InputSet<&str> = ["a", "b"].into_iter().collect();
        assert!(set.contains("a") && !set.contains("c"));
    }

    #[test]
    fn a_map_holds_what_was_put_in() {
        let mut map: IdMap<u32, u32> = IdMap::default();
        for id in 0..10_000u32 {
            map.insert(id, id * 3);
        }
        assert_eq!(map.len(), 10_000);
        assert!((0..10_000u32).all(|id| map.get(&id) == Some(&(id * 3))));
        let set: IdSet<(u32, u16)> = (0..1000u32).map(|id| (id, id as u16)).collect();
        assert!(set.contains(&(999, 999)) && !set.contains(&(999, 1)));
    }
}
