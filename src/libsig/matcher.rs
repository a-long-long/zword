//! Match signature sets against the function starts of a binary.
//!
//! The lookup key of a signature is its first [`KEY_BYTES`] bytes under its
//! own mask. Signatures are grouped by that mask, so a candidate start costs
//! one masked hash lookup per distinct mask, then a full comparison of the
//! prefix and of the whole masked body for each signature the key selects.

use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

use serde::{Deserialize, Serialize};

use super::format::{Arch, MAX_FUNCTION_BYTES, RefKind, SigSet, Signature, masked_hash};

/// Bytes of the lookup key.
pub const KEY_BYTES: usize = 16;
/// Signatures with fewer solid (unmasked) bytes are not matched at all.
pub const MIN_SOLID_BYTES: u32 = 6;
/// A match with fewer solid bytes is low confidence whatever its
/// references: a stub that only calls `abort` is not one library function.
pub const MIN_NAMED_SOLID_BYTES: u32 = 12;
/// Score at or above which a unique match has high confidence.
pub const HIGH_SCORE: u32 = 32;
/// Score at or above which a unique match has medium confidence.
pub const MEDIUM_SCORE: u32 = 16;
/// Score a confirmed reference adds.
pub const REFERENCE_SCORE: u32 = 8;
/// Names of an ambiguous match listed.
pub const MAX_CANDIDATES: usize = 16;
/// Names sharing one matched body from which a short body is an idiom.
const CROWD: usize = 3;
/// Matching passes: names established by one pass check the next.
const PASSES: usize = 3;
/// Learned names kept per target address.
const MAX_LEARNED: usize = 8;
/// Hits kept at one start.
const MAX_HITS: usize = 256;
/// Bytes read at a start before any signature asks for more.
const WINDOW: usize = 64;

/// A set with its identity: the SHA-256 of its file.
#[derive(Debug, Clone)]
pub struct LoadedSet {
    pub id: String,
    pub set: SigSet,
}

/// The binary's bytes, as the matcher reads them.
pub trait Memory {
    /// Up to `len` bytes of code at `address` (fewer where executable
    /// file-backed memory ends), or `None` when `address` is not code.
    fn code(&self, address: u64, len: usize) -> Option<Vec<u8>>;
    /// Up to `max` mapped bytes at `address`, or `None`.
    fn bytes(&self, address: u64, max: usize) -> Option<Vec<u8>>;
    /// The import the loader writes into the slot at `address`, or `None`
    /// when the import tables of a PE image have no slot there.
    fn pe_import(&self, _address: u64) -> Option<PeImport<'_>> {
        None
    }
}

/// What the import tables of a PE image say about one slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeImport<'a> {
    Name(&'a str),
    /// Bound by ordinal, or claimed by two imports: no name to compare.
    Nameless,
}

/// How COFF objects name the slot of the import `X`: `__imp_X`.
const PE_SLOT_PREFIX: &str = "__imp_";

struct Group {
    key_len: usize,
    mask: [u8; KEY_BYTES],
    map: HashMap<[u8; KEY_BYTES], Vec<u32>>,
}

/// Signatures of the sets that fit one binary, ready to match.
pub struct Index {
    sets: Vec<Arc<LoadedSet>>,
    entries: Vec<(u16, u32)>,
    groups: Vec<Group>,
    /// Name (and alias) to a canonical name: names of one function are equal.
    canonical: HashMap<String, String>,
    pub signatures: usize,
    pub too_short: usize,
}

fn normalize(name: &str) -> &str {
    name.split('@').next().unwrap_or(name)
}

impl Index {
    pub fn new(sets: Vec<Arc<LoadedSet>>, arch: Arch) -> Self {
        let mut index = Index {
            sets: Vec::new(),
            entries: Vec::new(),
            groups: Vec::new(),
            canonical: HashMap::new(),
            signatures: 0,
            too_short: 0,
        };
        let mut by_mask: HashMap<(usize, [u8; KEY_BYTES]), usize> = HashMap::new();
        for loaded in sets {
            if loaded.set.header.arch != Some(arch) || index.sets.len() >= u16::MAX as usize {
                continue;
            }
            let set_index = index.sets.len() as u16;
            for (number, signature) in loaded.set.signatures.iter().enumerate() {
                index.signatures += 1;
                let canonical = normalize(&signature.name).to_owned();
                for name in std::iter::once(&signature.name).chain(&signature.aliases) {
                    index
                        .canonical
                        .entry(normalize(name).to_owned())
                        .or_insert_with(|| canonical.clone());
                }
                if signature.solid_bytes() < MIN_SOLID_BYTES {
                    index.too_short += 1;
                    continue;
                }
                let key_len = (signature.len as usize).min(KEY_BYTES);
                let mut mask = [0u8; KEY_BYTES];
                mask[..key_len].copy_from_slice(&signature.prefix_mask(key_len));
                let mut key = [0u8; KEY_BYTES];
                key[..key_len].copy_from_slice(&signature.prefix[..key_len]);
                let group = *by_mask.entry((key_len, mask)).or_insert_with(|| {
                    index.groups.push(Group {
                        key_len,
                        mask,
                        map: HashMap::new(),
                    });
                    index.groups.len() - 1
                });
                let entry = index.entries.len() as u32;
                index.entries.push((set_index, number as u32));
                index.groups[group].map.entry(key).or_default().push(entry);
            }
            index.sets.push(loaded);
        }
        // Common masks first: most starts are decided by them.
        index
            .groups
            .sort_by_key(|group| std::cmp::Reverse(group.map.len()));
        index
    }

    pub fn sets(&self) -> &[Arc<LoadedSet>] {
        &self.sets
    }

    pub fn mask_groups(&self) -> usize {
        self.groups.len()
    }

    fn signature(&self, entry: u32) -> (&LoadedSet, &Signature) {
        let (set, number) = self.entries[entry as usize];
        let loaded = &self.sets[set as usize];
        (loaded, &loaded.set.signatures[number as usize])
    }

    fn same_name(&self, left: &str, right: &str) -> bool {
        let (left, right) = (normalize(left), normalize(right));
        left == right
            || matches!(
                (self.canonical.get(left), self.canonical.get(right)),
                (Some(a), Some(b)) if a == b
            )
    }

    /// The signatures whose whole masked body matches the bytes at `address`.
    fn hits(&self, memory: &dyn Memory, address: u64) -> Vec<(u32, Vec<u8>)> {
        let Some(window) = memory.code(address, WINDOW) else {
            return Vec::new();
        };
        let mut body: Option<Vec<u8>> = None;
        let mut hits = Vec::new();
        for group in &self.groups {
            if window.len() < group.key_len {
                continue;
            }
            let mut key = [0u8; KEY_BYTES];
            for index in 0..group.key_len {
                key[index] = window[index] & group.mask[index];
            }
            let Some(entries) = group.map.get(&key) else {
                continue;
            };
            for &entry in entries {
                let (_, signature) = self.signature(entry);
                let len = signature.len as usize;
                let prefix_len = signature.prefix.len();
                if window.len() >= prefix_len {
                    let mask = signature.prefix_mask(prefix_len);
                    if window[..prefix_len]
                        .iter()
                        .zip(&mask)
                        .zip(&signature.prefix)
                        .any(|((byte, bits), want)| byte & bits != *want)
                    {
                        continue;
                    }
                }
                let bytes: &[u8] = if len <= window.len() {
                    &window[..len]
                } else {
                    if body.as_ref().is_none_or(|body| body.len() < len) {
                        body = memory.code(address, len);
                    }
                    match &body {
                        Some(body) if body.len() >= len => &body[..len],
                        _ => continue,
                    }
                };
                if masked_hash(bytes, &signature.masks) == signature.hash {
                    hits.push((entry, bytes.to_vec()));
                    if hits.len() >= MAX_HITS {
                        return hits;
                    }
                }
            }
        }
        hits
    }
}

/// The outcome at one start, as stored and listed.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct MatchRow {
    #[serde(with = "hex_address")]
    pub address: u64,
    /// `matched`, `ambiguous`, or `rejected` (every signature whose code
    /// matched has a reference the binary contradicts).
    pub status: String,
    /// The name of a `matched` row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aliases: Vec<String>,
    /// `high`, `medium` or `low`.
    pub confidence: String,
    pub score: u32,
    pub solid_bytes: u32,
    pub length: u32,
    pub references: References,
    /// Set name and version of the match (of the first hit when ambiguous).
    pub set: String,
    pub version: String,
    pub set_id: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<String>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub candidate_count: usize,
    /// Names whose bodies matched but whose references the binary
    /// contradicts.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rejected: Vec<String>,
    /// x86-64: code follows the matched bytes, so the function is longer
    /// than the library function (the match is low confidence).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub continues: bool,
    /// The name the image's own tables give this start, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table_name: Option<String>,
    /// Whether other answers show this name.
    pub shown: bool,
}

fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct References {
    pub recorded: u32,
    pub confirmed: u32,
    pub unknown: u32,
}

mod hex_address {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(address: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&format!("0x{address:x}"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let text = String::deserialize(deserializer)?;
        let digits = text
            .strip_prefix("0x")
            .ok_or_else(|| D::Error::custom("an address without 0x"))?;
        u64::from_str_radix(digits, 16).map_err(D::Error::custom)
    }
}

/// Counts of one matching run.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Counts {
    pub candidates: usize,
    pub unreadable: usize,
    pub with_hits: usize,
    pub matched_high: usize,
    pub matched_medium: usize,
    pub matched_low: usize,
    pub ambiguous: usize,
    pub rejected_by_reference: usize,
    pub already_named: usize,
    pub shown: usize,
}

enum Check {
    Confirmed,
    Contradicted,
    Unknown,
}

struct Hit {
    entry: u32,
    bytes: Vec<u8>,
    /// x86-64: code (not padding, not another start) follows the
    /// signature's last byte, so the function is longer than the signature.
    continues: bool,
}

/// Whether the bytes after a matched body begin padding or a function: int3,
/// nop forms, zero fill, `endbr64`, or the end of the code.
fn x86_boundary(after: Option<&[u8]>) -> bool {
    let Some(mut bytes) = after else {
        return true;
    };
    if bytes.is_empty() || matches!(bytes[0], 0xcc | 0x90 | 0x00) {
        return true;
    }
    if bytes.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]) {
        return true;
    }
    while bytes.first() == Some(&0x66) {
        bytes = &bytes[1..];
    }
    bytes.starts_with(&[0x0f, 0x1f])
        || bytes.starts_with(&[0x2e, 0x0f, 0x1f])
        || bytes.first() == Some(&0x90)
}

/// Match every candidate start. `table_names` gives the names the image's
/// own tables give an address.
pub fn run(
    index: &Index,
    memory: &dyn Memory,
    candidates: &[u64],
    table_names: &HashMap<u64, Vec<String>>,
    mut keep_going: impl FnMut() -> bool,
) -> (Vec<MatchRow>, Counts, bool) {
    let mut counts = Counts::default();
    let mut found: Vec<(u64, Vec<Hit>)> = Vec::new();
    let mut starts = candidates.to_vec();
    starts.sort_unstable();
    let mut finished = true;
    for (number, &address) in candidates.iter().enumerate() {
        if number % 256 == 0 && !keep_going() {
            finished = false;
            break;
        }
        counts.candidates += 1;
        if memory.code(address, 1).is_none() {
            counts.unreadable += 1;
            continue;
        }
        let hits = index.hits(memory, address);
        if !hits.is_empty() {
            counts.with_hits += 1;
            found.push((
                address,
                hits.into_iter()
                    .map(|(entry, bytes)| {
                        let (loaded, signature) = index.signature(entry);
                        let end = address.saturating_add(u64::from(signature.len));
                        let continues = loaded.set.header.arch == Some(Arch::X86_64)
                            && starts.binary_search(&end).is_err()
                            && !x86_boundary(memory.code(end, 8).as_deref());
                        Hit {
                            entry,
                            bytes,
                            continues,
                        }
                    })
                    .collect(),
            ));
        }
    }
    // Pass 1 checks references against the image's tables only. Later
    // passes add the starts earlier passes named with at least medium
    // confidence (hard: they can contradict), and what those matches'
    // references say lives at their targets (learned: they only confirm).
    let mut hard: HashMap<u64, Vec<String>> = table_names.clone();
    let mut learned: HashMap<u64, Vec<String>> = HashMap::new();
    let mut rows = Vec::new();
    for pass in 0..PASSES {
        let decided: Vec<(MatchRow, Option<usize>)> = found
            .iter()
            .map(|(address, hits)| {
                decide(index, memory, *address, hits, &hard, &learned, table_names)
            })
            .collect();
        if pass + 1 < PASSES {
            for ((row, winner), (address, hits)) in decided.iter().zip(&found) {
                if row.status != "matched" || row.confidence == "low" {
                    continue;
                }
                if row.table_name.is_none() {
                    let mut all = vec![row.name.clone().unwrap_or_default()];
                    all.extend(row.aliases.iter().cloned());
                    hard.entry(row.address).or_insert(all);
                }
                let Some(hit) = winner.and_then(|number| hits.get(number)) else {
                    continue;
                };
                let (loaded, signature) = index.signature(hit.entry);
                let arch = loaded.set.header.arch.unwrap_or(Arch::X86_64);
                for reference in &signature.refs {
                    if reference.kind == RefKind::Str {
                        continue;
                    }
                    let (Some(target), Ok(name)) = (
                        target_of(arch, *address, &hit.bytes, reference),
                        std::str::from_utf8(&reference.target),
                    ) else {
                        continue;
                    };
                    let list = learned.entry(target).or_default();
                    if list.len() < MAX_LEARNED && !list.iter().any(|known| known == name) {
                        list.push(name.to_owned());
                    }
                }
            }
        }
        rows = decided.into_iter().map(|(row, _)| row).collect();
    }
    for row in &rows {
        match (row.status.as_str(), row.confidence.as_str()) {
            ("matched", "high") => counts.matched_high += 1,
            ("matched", "medium") => counts.matched_medium += 1,
            ("matched", _) => counts.matched_low += 1,
            ("ambiguous", _) => counts.ambiguous += 1,
            _ => {}
        }
        if !row.rejected.is_empty() {
            counts.rejected_by_reference += 1;
        }
        if row.table_name.is_some() {
            counts.already_named += 1;
        }
        if row.shown {
            counts.shown += 1;
        }
    }
    (rows, counts, finished)
}

/// The address a reference designates in the matched bytes at `address`.
fn target_of(
    arch: Arch,
    address: u64,
    bytes: &[u8],
    reference: &super::format::Reference,
) -> Option<u64> {
    let at = reference.offset as usize;
    let word = bytes.get(at..at.checked_add(4)?)?;
    let raw = u32::from_le_bytes(word.try_into().ok()?);
    let value: i64 = match (arch, reference.kind) {
        (Arch::Aarch64, RefKind::Call) => (i64::from((raw << 6) as i32) >> 6) * 4,
        _ => i64::from(raw as i32),
    };
    Some(
        (address as i64)
            .wrapping_add(at as i64)
            .wrapping_add(value)
            .wrapping_add(reference.adjust) as u64,
    )
}

#[allow(clippy::too_many_arguments)]
fn check(
    index: &Index,
    memory: &dyn Memory,
    arch: Arch,
    address: u64,
    bytes: &[u8],
    reference: &super::format::Reference,
    hard: &HashMap<u64, Vec<String>>,
    learned: &HashMap<u64, Vec<String>>,
) -> Check {
    let Some(target) = target_of(arch, address, bytes, reference) else {
        return Check::Unknown;
    };
    match reference.kind {
        RefKind::Call | RefKind::Data => {
            let Ok(expected) = std::str::from_utf8(&reference.target) else {
                return Check::Unknown;
            };
            // `__imp_X` is the slot of `X`, not `X`: a function of that name
            // in the image confirms nothing.
            if let Some(import) = expected.strip_prefix(PE_SLOT_PREFIX)
                && let Some(bound) = memory.pe_import(target)
            {
                return match bound {
                    PeImport::Name(name) if index.same_name(name, import) => Check::Confirmed,
                    PeImport::Name(_) => Check::Contradicted,
                    PeImport::Nameless => Check::Unknown,
                };
            }
            match hard.get(&target) {
                Some(actual) if !actual.is_empty() => {
                    if actual.iter().any(|name| index.same_name(name, expected)) {
                        Check::Confirmed
                    } else {
                        Check::Contradicted
                    }
                }
                _ => {
                    if learned.get(&target).is_some_and(|names| {
                        names.iter().any(|name| index.same_name(name, expected))
                    }) {
                        Check::Confirmed
                    } else {
                        Check::Unknown
                    }
                }
            }
        }
        RefKind::Str => {
            let want = &reference.target;
            let Some(read) = memory.bytes(target, want.len() + 1) else {
                return Check::Unknown;
            };
            if read.len() < want.len() || &read[..want.len()] != want.as_slice() {
                return Check::Contradicted;
            }
            // A string shorter than the recorded maximum ends where it did.
            if want.len() < super::format::MAX_STRING_REF
                && read.get(want.len()).is_some_and(|byte| *byte != 0)
            {
                return Check::Contradicted;
            }
            Check::Confirmed
        }
    }
}

fn confidence(score: u32) -> &'static str {
    if score >= HIGH_SCORE {
        "high"
    } else if score >= MEDIUM_SCORE {
        "medium"
    } else {
        "low"
    }
}

fn decide(
    index: &Index,
    memory: &dyn Memory,
    address: u64,
    hits: &[Hit],
    hard: &HashMap<u64, Vec<String>>,
    learned: &HashMap<u64, Vec<String>>,
    table_names: &HashMap<u64, Vec<String>>,
) -> (MatchRow, Option<usize>) {
    struct Scored<'a> {
        loaded: &'a LoadedSet,
        signature: &'a Signature,
        hit: usize,
        confirmed: u32,
        unknown: u32,
        continues: bool,
    }
    let mut kept: Vec<Scored<'_>> = Vec::new();
    let mut rejected: Vec<String> = Vec::new();
    for (number, hit) in hits.iter().enumerate() {
        let (loaded, signature) = index.signature(hit.entry);
        let arch = loaded.set.header.arch.unwrap_or(Arch::X86_64);
        let (mut confirmed, mut unknown, mut contradicted) = (0, 0, 0);
        for reference in &signature.refs {
            match check(
                index, memory, arch, address, &hit.bytes, reference, hard, learned,
            ) {
                Check::Confirmed => confirmed += 1,
                Check::Unknown => unknown += 1,
                Check::Contradicted => contradicted += 1,
            }
        }
        // A shown caller whose library code calls this start by one of the
        // signature's names confirms it, as a reference would.
        if learned.get(&address).is_some_and(|names| {
            names.iter().any(|name| {
                std::iter::once(&signature.name)
                    .chain(&signature.aliases)
                    .any(|own| index.same_name(name, own))
            })
        }) {
            confirmed += 1;
        }
        if contradicted > 0 {
            if !rejected.contains(&signature.name) {
                rejected.push(signature.name.clone());
            }
            continue;
        }
        kept.push(Scored {
            loaded,
            signature,
            hit: number,
            confirmed,
            unknown,
            continues: hit.continues,
        });
    }
    // Group the remaining hits by name: one name in several sets or
    // versions is one candidate.
    let mut by_name: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (number, scored) in kept.iter().enumerate() {
        let key = index
            .canonical
            .get(normalize(&scored.signature.name))
            .cloned()
            .unwrap_or_else(|| normalize(&scored.signature.name).to_owned());
        by_name.entry(key).or_default().push(number);
    }
    let best_of = |numbers: &[usize]| -> usize {
        *numbers
            .iter()
            .max_by_key(|&&number| {
                let scored = &kept[number];
                (
                    scored.confirmed,
                    scored.signature.solid_bytes(),
                    std::cmp::Reverse(number),
                )
            })
            .expect("a name has a hit")
    };
    let table_name = table_names
        .get(&address)
        .and_then(|names| names.first().cloned());
    let row = |scored: &Scored<'_>, status: &str, score: u32| MatchRow {
        address,
        status: status.to_owned(),
        name: (status == "matched").then(|| scored.signature.name.clone()),
        aliases: if status == "matched" {
            scored.signature.aliases.clone()
        } else {
            Vec::new()
        },
        confidence: if scored.signature.solid_bytes() < MIN_NAMED_SOLID_BYTES || scored.continues {
            "low".to_owned()
        } else {
            confidence(score).to_owned()
        },
        score,
        solid_bytes: scored.signature.solid_bytes(),
        length: scored.signature.len,
        references: References {
            recorded: scored.signature.refs.len() as u32,
            confirmed: scored.confirmed,
            unknown: scored.unknown,
        },
        set: scored.loaded.set.header.name.clone(),
        version: scored.loaded.set.header.version.clone(),
        set_id: scored.loaded.id.clone(),
        candidates: Vec::new(),
        candidate_count: 0,
        rejected: rejected.clone(),
        table_name: table_name.clone(),
        continues: scored.continues,
        shown: false,
    };
    if kept.is_empty() {
        // Every hit was contradicted: report the rejection, name nothing.
        let (loaded, signature) = index.signature(hits[0].entry);
        let mut out = row(
            &Scored {
                loaded,
                signature,
                hit: 0,
                confirmed: 0,
                unknown: 0,
                continues: false,
            },
            "rejected",
            0,
        );
        out.confidence = "low".into();
        return (out, None);
    }
    let score_of =
        |scored: &Scored<'_>| scored.signature.solid_bytes() + REFERENCE_SCORE * scored.confirmed;
    let groups: Vec<(&String, usize)> = by_name
        .iter()
        .map(|(name, numbers)| (name, best_of(numbers)))
        .collect();
    let mut winner = None;
    if groups.len() == 1 {
        winner = Some(groups[0].1);
    } else {
        let most = groups
            .iter()
            .map(|(_, number)| kept[*number].confirmed)
            .max()
            .unwrap_or(0);
        let leaders: Vec<usize> = groups
            .iter()
            .filter(|(_, number)| kept[*number].confirmed == most)
            .map(|(_, number)| *number)
            .collect();
        if most > 0 && leaders.len() == 1 {
            winner = Some(leaders[0]);
        }
    }
    match winner {
        Some(number) => {
            let scored = &kept[number];
            let mut out = row(scored, "matched", score_of(scored));
            for (_, other) in &groups {
                if *other != number && !out.rejected.contains(&kept[*other].signature.name) {
                    out.rejected.push(kept[*other].signature.name.clone());
                }
            }
            // Code that several library functions share is an idiom (a
            // frame around one call), not one function: short ones name
            // nothing, whatever references decided among them.
            if out.rejected.len() + 1 >= CROWD && out.solid_bytes < HIGH_SCORE {
                out.confidence = "low".into();
            }
            // A compiler-split cold path (`f.cold`) is not a function, and
            // many share one shape (a call to abort): it names nothing.
            if scored.signature.name.contains(".cold") {
                out.confidence = "low".into();
            }
            out.shown = out.confidence != "low" && out.table_name.is_none();
            (out, Some(scored.hit))
        }
        None => {
            let first = &kept[groups[0].1];
            let score = groups
                .iter()
                .map(|(_, number)| score_of(&kept[*number]))
                .max()
                .unwrap_or(0);
            let mut out = row(first, "ambiguous", score);
            out.candidate_count = groups.len();
            out.candidates = groups
                .iter()
                .take(MAX_CANDIDATES)
                .map(|(_, number)| kept[*number].signature.name.clone())
                .collect();
            (out, None)
        }
    }
}

/// Signatures longer than this are never read whole by [`Memory::code`].
pub const MAX_READ: usize = MAX_FUNCTION_BYTES as usize;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::libsig::format::{Mask, Reference, SetHeader, Signature, apply_masks, masked_hash};

    struct Bytes {
        base: u64,
        data: Vec<u8>,
    }

    /// Code beside the import slots of a PE image.
    struct WithSlots(Bytes, HashMap<u64, Option<&'static str>>);

    impl Memory for WithSlots {
        fn code(&self, address: u64, len: usize) -> Option<Vec<u8>> {
            self.0.code(address, len)
        }
        fn bytes(&self, address: u64, max: usize) -> Option<Vec<u8>> {
            self.0.bytes(address, max)
        }
        fn pe_import(&self, address: u64) -> Option<PeImport<'_>> {
            let name = self.1.get(&address)?;
            Some(name.map_or(PeImport::Nameless, PeImport::Name))
        }
    }

    impl Memory for Bytes {
        fn code(&self, address: u64, len: usize) -> Option<Vec<u8>> {
            let start = usize::try_from(address.checked_sub(self.base)?).ok()?;
            if start >= self.data.len() {
                return None;
            }
            let end = (start + len).min(self.data.len());
            Some(self.data[start..end].to_vec())
        }
        fn bytes(&self, address: u64, max: usize) -> Option<Vec<u8>> {
            let start = usize::try_from(address.checked_sub(self.base)?).ok()?;
            let end = (start + max).min(self.data.len());
            self.data.get(start..end).map(<[u8]>::to_vec)
        }
    }

    fn signature(name: &str, body: &[u8], masks: Vec<Mask>, refs: Vec<Reference>) -> Signature {
        Signature {
            name: name.into(),
            aliases: Vec::new(),
            len: body.len() as u32,
            hash: masked_hash(body, &masks),
            prefix: apply_masks(&body[..body.len().min(32)], &masks),
            masks,
            refs,
            member: "t.o".into(),
        }
    }

    fn set(signatures: Vec<Signature>) -> Arc<LoadedSet> {
        Arc::new(LoadedSet {
            id: "0".repeat(64),
            set: SigSet {
                header: SetHeader {
                    name: "libt".into(),
                    version: "1".into(),
                    arch: Some(Arch::X86_64),
                    ..SetHeader::default()
                },
                signatures,
            },
        })
    }

    /// A function body: 40 distinct bytes with a `call rel32` at 10 and a
    /// `lea rdi, [rip+disp]` field at 20.
    fn body(tag: u8) -> Vec<u8> {
        let mut body: Vec<u8> = (0..40u8).map(|byte| byte.wrapping_mul(7) ^ tag).collect();
        body[9] = 0xe8;
        body
    }

    #[test]
    fn a_relocated_copy_matches_and_collisions_are_sets() {
        let masks = vec![
            Mask {
                offset: 10,
                bits: vec![0; 4],
            },
            Mask {
                offset: 20,
                bits: vec![0; 4],
            },
        ];
        let a = body(1);
        let other = body(2);
        let index = Index::new(
            vec![set(vec![
                signature("alpha", &a, masks.clone(), Vec::new()),
                signature("beta", &other, masks.clone(), Vec::new()),
                // Identical code under another name: a collision.
                signature("beta_twin", &other, masks.clone(), Vec::new()),
                // Too short to name anything.
                signature("tiny", &[0x31, 0xc0, 0xc3], Vec::new(), Vec::new()),
            ])],
            Arch::X86_64,
        );
        assert_eq!(index.too_short, 1);
        // The binary holds alpha with other relocated values, then beta.
        let mut data = a.clone();
        data[10..14].copy_from_slice(&[9, 9, 9, 9]);
        data[20..24].copy_from_slice(&[8, 8, 8, 8]);
        data.extend_from_slice(&other);
        data.extend_from_slice(&[0x31, 0xc0, 0xc3]);
        let memory = Bytes { base: 0x1000, data };
        let (rows, counts, finished) = run(
            &index,
            &memory,
            &[0x1000, 0x1028, 0x1050, 0x2000],
            &HashMap::new(),
            || true,
        );
        assert!(finished);
        assert_eq!(counts.unreadable, 1);
        assert_eq!(rows.len(), 2, "{rows:?}");
        assert_eq!(rows[0].status, "matched");
        assert_eq!(rows[0].name.as_deref(), Some("alpha"));
        assert_eq!(rows[0].confidence, "high");
        assert!(rows[0].shown);
        assert_eq!(rows[1].status, "ambiguous");
        assert_eq!(rows[1].candidates, vec!["beta", "beta_twin"]);
        assert!(!rows[1].shown);
        // When code that is no start follows the matched bytes, the function
        // is longer than the signature: low confidence, not shown.
        let (rows, _, _) = run(&index, &memory, &[0x1000], &HashMap::new(), || true);
        assert!(rows[0].continues && rows[0].confidence == "low" && !rows[0].shown);
        assert!(x86_boundary(Some(&[0x66, 0x2e, 0x0f, 0x1f, 0x84])));
        assert!(x86_boundary(Some(&[0xf3, 0x0f, 0x1e, 0xfa])));
        assert!(x86_boundary(None));
        assert!(!x86_boundary(Some(&[0x55, 0x48])));
        // A changed unmasked byte matches nothing.
        let mut changed = a.clone();
        changed[30] ^= 1;
        let memory = Bytes {
            base: 0x1000,
            data: changed,
        };
        let (rows, _, _) = run(&index, &memory, &[0x1000], &HashMap::new(), || true);
        assert!(rows.is_empty());
    }

    #[test]
    fn references_decide_and_reject() {
        let masks = vec![Mask {
            offset: 10,
            bits: vec![0; 4],
        }];
        let a = body(3);
        let call = |name: &str| Reference {
            offset: 10,
            kind: RefKind::Call,
            adjust: 4,
            target: name.as_bytes().to_vec(),
        };
        let index = Index::new(
            vec![set(vec![
                signature("wrap_open", &a, masks.clone(), vec![call("open")]),
                signature("wrap_close", &a, masks.clone(), vec![call("close")]),
            ])],
            Arch::X86_64,
        );
        // call target = 0x1000 + 10 + value + 4 = 0x3000
        let mut data = a.clone();
        data[10..14].copy_from_slice(&(0x3000i32 - 0x1000 - 14).to_le_bytes());
        let memory = Bytes { base: 0x1000, data };
        let mut names = HashMap::new();
        names.insert(0x3000u64, vec!["close".to_owned()]);
        let (rows, _, _) = run(&index, &memory, &[0x1000], &names, || true);
        assert_eq!(rows[0].status, "matched");
        assert_eq!(rows[0].name.as_deref(), Some("wrap_close"));
        assert_eq!(rows[0].references.confirmed, 1);
        assert_eq!(rows[0].rejected, vec!["wrap_open"]);
        // Without names the two stay a set.
        let (rows, _, _) = run(&index, &memory, &[0x1000], &HashMap::new(), || true);
        assert_eq!(rows[0].status, "ambiguous");
        assert_eq!(rows[0].candidate_count, 2);
        // A table name no candidate expects rejects them all.
        names.insert(0x3000u64, vec!["read".to_owned()]);
        let (rows, counts, _) = run(&index, &memory, &[0x1000], &names, || true);
        assert_eq!(rows[0].status, "rejected");
        assert!(!rows[0].shown);
        assert_eq!((counts.ambiguous, counts.rejected_by_reference), (0, 1));
    }

    #[test]
    fn an_import_slot_is_compared_as_a_slot() {
        let masks = vec![Mask {
            offset: 20,
            bits: vec![0; 4],
        }];
        let code = body(6);
        let slot = |name: &str| Reference {
            offset: 20,
            kind: RefKind::Data,
            adjust: 4,
            target: name.as_bytes().to_vec(),
        };
        let index = Index::new(
            vec![set(vec![signature(
                "waits",
                &code,
                masks.clone(),
                vec![slot("__imp_Sleep")],
            )])],
            Arch::X86_64,
        );
        let mut data = code.clone();
        data[20..24].copy_from_slice(&(0x5000i32 - 0x1000 - 24).to_le_bytes());
        // What the image names at 0x5000, and what its import tables say.
        let decided = |named: Option<&str>, bound: Option<Option<&'static str>>| {
            let memory = WithSlots(
                Bytes {
                    base: 0x1000,
                    data: data.clone(),
                },
                bound.map(|bound| (0x5000, bound)).into_iter().collect(),
            );
            let names = named
                .map(|name| (0x5000, vec![name.to_owned()]))
                .into_iter()
                .collect();
            let (rows, _, _) = run(&index, &memory, &[0x1000], &names, || true);
            (rows[0].status.clone(), rows[0].references.confirmed)
        };
        let matched = |confirmed| ("matched".to_owned(), confirmed);
        let rejected = ("rejected".to_owned(), 0);
        // The slot of that import, whether or not the image names it too.
        assert_eq!(decided(Some("Sleep"), Some(Some("Sleep"))), matched(1));
        assert_eq!(decided(None, Some(Some("Sleep"))), matched(1));
        // The slot of another import.
        assert_eq!(decided(Some("Beep"), Some(Some("Beep"))), rejected);
        // An ordinal says neither yes nor no.
        assert_eq!(decided(None, Some(None)), matched(0));
        assert_eq!(decided(Some("ordinal_7"), Some(None)), matched(0));
        // A function named `Sleep` is not the slot of one.
        assert_eq!(decided(Some("Sleep"), None), rejected);
        // A symbol table that names the slot as the object does, and an
        // address nothing is known about: as before.
        assert_eq!(decided(Some("__imp_Sleep"), None), matched(1));
        assert_eq!(decided(None, None).0, "matched");
    }

    #[test]
    fn names_learned_from_one_match_decide_another() {
        let masks = vec![Mask {
            offset: 20,
            bits: vec![0; 4],
        }];
        let data = |name: &str| Reference {
            offset: 20,
            kind: RefKind::Data,
            adjust: 4,
            target: name.as_bytes().to_vec(),
        };
        // Two throw helpers differ only in the type_info they address.
        let thrower = body(4);
        let user = body(5);
        let index = Index::new(
            vec![set(vec![
                signature("throw_a", &thrower, masks.clone(), vec![data("ti_a")]),
                signature("throw_b", &thrower, masks.clone(), vec![data("ti_b")]),
                signature("use_a", &user, masks.clone(), vec![data("ti_a")]),
            ])],
            Arch::X86_64,
        );
        let field = |at: u64| (0x5000i64 - (at as i64 + 20) - 4) as i32;
        let mut bytes = thrower.clone();
        bytes[20..24].copy_from_slice(&field(0x1000).to_le_bytes());
        let mut second = user.clone();
        second[20..24].copy_from_slice(&field(0x1028).to_le_bytes());
        bytes.extend_from_slice(&second);
        let memory = Bytes {
            base: 0x1000,
            data: bytes,
        };
        let (rows, _, _) = run(&index, &memory, &[0x1000, 0x1028], &HashMap::new(), || true);
        assert_eq!(rows[1].name.as_deref(), Some("use_a"));
        assert_eq!(rows[0].status, "matched", "{:?}", rows[0]);
        assert_eq!(rows[0].name.as_deref(), Some("throw_a"));
        assert_eq!(rows[0].rejected, vec!["throw_b"]);

        // Identical bodies under two names; a matched caller calls one.
        let call = |name: &str| Reference {
            offset: 20,
            kind: RefKind::Call,
            adjust: 4,
            target: name.as_bytes().to_vec(),
        };
        let index = Index::new(
            vec![set(vec![
                signature("twin_a", &thrower, masks.clone(), Vec::new()),
                signature("twin_b", &thrower, masks.clone(), Vec::new()),
                signature("caller", &user, masks.clone(), vec![call("twin_b")]),
            ])],
            Arch::X86_64,
        );
        let mut bytes = thrower.clone();
        let mut second = user.clone();
        second[20..24].copy_from_slice(&((0x1000i64 - (0x1028 + 20) - 4) as i32).to_le_bytes());
        bytes.extend_from_slice(&second);
        let memory = Bytes {
            base: 0x1000,
            data: bytes,
        };
        let (rows, _, _) = run(&index, &memory, &[0x1000, 0x1028], &HashMap::new(), || true);
        assert_eq!(rows[0].name.as_deref(), Some("twin_b"), "{:?}", rows[0]);
        assert_eq!(rows[0].references.confirmed, 1);
    }
}
