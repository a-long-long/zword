//! The census of an image's C++ names, kept in the store.
//!
//! The census (`ItaniumCensus`) is a function of the image's name tables
//! and of the rules that read them, and reading it decodes every C++ name
//! of the image. A stored image keeps it beside its function index, so
//! that only the first process that prints a decoded name reads the
//! names: `objects/<aa>/<binary id>/names/v1/census-<key>.bin`, with
//! `tmp/` for staging.
//!
//! The file is a cache and no new fact. Its name is a digest of the
//! binary, of this format's version, of the package version and of the
//! callee source's digest under the current profile (which the name
//! layer's rules are part of), so a build with other rules names another
//! file. It is framed and published as the class model's files are
//! (`classes::persist`): a body, a newline, the SHA-256 of the body in
//! hexadecimal and a newline, staged, synced and renamed over its name.
//! The body carries a fingerprint of the tables the census was read from
//! and is decoded strictly: a file that is missing, damaged, of another
//! fingerprint or not in the order the lookups rely on is ignored and the
//! census is read from the names again. A store that cannot be written
//! keeps nothing, and the next process reads the names again.
//!
//! Earlier versions of the program know no `names` directory and read
//! none of this.

use super::{CalleeNames, ItaniumCensus, fnv1a};
use crate::classes::persist;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

const MAGIC: &[u8; 8] = b"ZWCENSUS";
/// Version of the body: bump when a field or the meaning of one changes.
const VERSION: u32 = 1;
/// A census whose file would be larger is not kept (16 bytes a decoded
/// name: four million of them).
const MAX_BYTES: u64 = 64 * 1024 * 1024;
const LEAF: [&str; 2] = ["names", "v1"];

#[cfg(test)]
thread_local! {
    /// How often this thread took a census from a store.
    pub(crate) static LOADED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn file_name(binary_id: &str) -> String {
    let source = super::source_digest_for_profile(super::super::profile::current().id);
    let mut hasher = Sha256::new();
    for part in [
        "zword-itanium-census",
        &VERSION.to_string(),
        env!("CARGO_PKG_VERSION"),
        &binary_id.to_ascii_lowercase(),
        source,
    ] {
        hasher.update((part.len() as u64).to_le_bytes());
        hasher.update(part.as_bytes());
    }
    format!("census-{:x}.bin", hasher.finalize())
}

impl CalleeNames {
    /// A value of everything the census reads of these tables, whatever
    /// order the maps iterate in: a census kept for other tables is not
    /// this image's.
    fn census_fingerprint(&self) -> u64 {
        // SplitMix64's finalizer over a row's parts; the rows are summed.
        fn row(kind: u64, key: u64, text: u64, more: u64) -> u64 {
            let mut value = kind
                .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                .wrapping_add(key)
                .wrapping_mul(0xbf58_476d_1ce4_e5b9)
                ^ text.rotate_left(23)
                ^ more.rotate_left(47);
            value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            value ^ (value >> 31)
        }
        let mut sum = row(0, ItaniumCensus::TABLE, fnv1a(&self.format), 0).wrapping_add(row(
            0,
            ItaniumCensus::WORK,
            fnv1a(&self.architecture),
            1,
        ));
        for (kind, entries) in [(1, &self.functions), (2, &self.slots)] {
            for (key, entry) in entries.iter() {
                let more = u64::from(entry.split) << 8 | entry.source as u64;
                sum = sum.wrapping_add(row(kind, *key, fnv1a(&entry.text), more));
            }
        }
        for (kind, names) in [
            (3, &self.data),
            (4, &self.data_slots),
            (5, &self.data_exports),
        ] {
            for (key, name) in names.iter() {
                sum = sum.wrapping_add(row(kind, *key, fnv1a(name), 0));
            }
        }
        for (kind, changed) in [
            (6, &self.itanium_data_changed),
            (7, &self.itanium_data_slots_changed),
        ] {
            for key in changed {
                sum = sum.wrapping_add(row(kind, *key, 0, 0));
            }
        }
        for (address, symbol) in &self.itanium_aliases {
            sum = sum.wrapping_add(row(8, *address, fnv1a(symbol), 0));
        }
        for &(stub, slot) in &self.plt_stubs {
            sum = sum.wrapping_add(row(9, stub, 0, slot));
        }
        for (slot, address, symbol) in &self.export_slots {
            sum = sum.wrapping_add(row(10, *slot, fnv1a(symbol), *address));
        }
        sum
    }
}

fn path_of(names: &CalleeNames, create: bool) -> Option<(PathBuf, PathBuf)> {
    let (root, binary_id) = names.census_store.as_ref()?;
    let directory = persist::cache_directory(root, binary_id, LEAF, &["tmp"], create).ok()??;
    let file = directory.join(file_name(binary_id));
    Some((directory, file))
}

/// The census an earlier process kept for the image of `names`, when the
/// tables it was read from are these.
pub(super) fn load(names: &CalleeNames) -> Option<ItaniumCensus> {
    let (root, _) = names.census_store.as_ref()?;
    let (_, file) = path_of(names, false)?;
    let body = persist::read_framed(root, &file, MAX_BYTES).ok()??;
    let census = decode(names, &body)?;
    #[cfg(test)]
    LOADED.with(|loaded| loaded.set(loaded.get() + 1));
    Some(census)
}

/// Keep `census` for the next process. A store that cannot be written, or
/// a census over the bound on a file, keeps nothing.
pub(super) fn save(names: &CalleeNames, census: &ItaniumCensus) {
    if names.census_store.is_none() {
        return;
    }
    let body = encode(names, census);
    if body.len() as u64 > MAX_BYTES {
        return;
    }
    let Some((directory, file)) = path_of(names, true) else {
        return;
    };
    persist::sweep_staging(&directory);
    let _ = persist::publish(&directory, &file, &body);
}

fn encode(names: &CalleeNames, census: &ItaniumCensus) -> Vec<u8> {
    let mut body = Vec::new();
    let mut word = |value: u64| body.extend_from_slice(&value.to_le_bytes());
    word(u64::from_le_bytes(*MAGIC));
    word(u64::from(VERSION));
    word(names.census_fingerprint());
    word(
        u64::from(census.all_bounded)
            | u64::from(census.limited) << 1
            | u64::from(census.released_bounded) << 2,
    );
    word(census.spent);
    // The steps the comparison took are not kept: they depend on the
    // order the tables were read in, and nothing printed does.
    word(census.table_cost);
    for keys in census
        .refused
        .iter()
        .chain(&census.tagged)
        .chain(&census.released)
    {
        word(keys.len() as u64);
        keys.iter().for_each(|key| word(*key));
    }
    let alias_own: Vec<(u64, u64)> = census
        .alias_own
        .iter()
        .map(|&(value, index)| (value, u64::from(index)))
        .collect();
    for pairs in census
        .spelled
        .iter()
        .chain([&alias_own, &census.stub_names])
    {
        word(pairs.len() as u64);
        pairs.iter().for_each(|pair| {
            word(pair.0);
            word(pair.1);
        });
    }
    body
}

/// The census of `body`, when it is whole, was read from the tables of
/// `names` and holds its lists in the order the lookups rely on.
fn decode(names: &CalleeNames, body: &[u8]) -> Option<ItaniumCensus> {
    let mut rest = body;
    let mut word = || {
        let (word, after) = rest.split_first_chunk::<8>()?;
        rest = after;
        Some(u64::from_le_bytes(*word))
    };
    if word()? != u64::from_le_bytes(*MAGIC)
        || word()? != u64::from(VERSION)
        || word()? != names.census_fingerprint()
    {
        return None;
    }
    let flags = word()?;
    if flags > 7 {
        return None;
    }
    let mut census = ItaniumCensus {
        all_bounded: flags & 1 != 0,
        limited: flags & 2 != 0,
        released_bounded: flags & 4 != 0,
        spent: word()?,
        table_cost: word()?,
        ..ItaniumCensus::default()
    };
    // A list is no longer than the body left, and strictly ascending.
    let keys = |word: &mut dyn FnMut() -> Option<u64>, left: usize| {
        let count = usize::try_from(word()?).ok()?;
        if count > left / 8 {
            return None;
        }
        let keys: Vec<u64> = (0..count).map(|_| word()).collect::<Option<_>>()?;
        keys.windows(2)
            .all(|pair| pair[0] < pair[1])
            .then_some(keys)
    };
    let total = body.len();
    for list in census
        .refused
        .iter_mut()
        .chain(&mut census.tagged)
        .chain(&mut census.released)
    {
        *list = keys(&mut word, total)?;
    }
    let pairs = |word: &mut dyn FnMut() -> Option<u64>| {
        let count = usize::try_from(word()?).ok()?;
        if count > total / 16 {
            return None;
        }
        let pairs: Vec<(u64, u64)> = (0..count)
            .map(|_| Some((word()?, word()?)))
            .collect::<Option<_>>()?;
        pairs
            .windows(2)
            .all(|pair| pair[0] < pair[1])
            .then_some(pairs)
    };
    for list in &mut census.spelled {
        *list = pairs(&mut word)?;
    }
    census.alias_own = pairs(&mut word)?
        .into_iter()
        .map(|(value, index)| {
            let index = u32::try_from(index).ok()?;
            ((index as usize) < names.itanium_aliases.len()).then_some((value, index))
        })
        .collect::<Option<_>>()?;
    census.stub_names = pairs(&mut word)?;
    let stubs = &names.plt_stubs;
    if !census
        .stub_names
        .iter()
        .all(|row| stubs.binary_search_by_key(&row.1, |stub| stub.0).is_ok())
        || word().is_some()
    {
        return None;
    }
    Some(census)
}

#[cfg(test)]
#[path = "itanium_census_store_tests.rs"]
mod tests;
