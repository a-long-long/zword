//! Deterministic structured-mutation harness shared by the hostile-input and
//! store-corruption integration tests.
//!
//! The harness has no dependencies beyond the standard library. Every input is
//! a pure function of `(base seed, target name, corpus entry, iteration)`, so a
//! reported failure reproduces by rerunning the same test with the same
//! `ZWORD_HOSTILE_SEED` and `ZWORD_HOSTILE_SCALE`.
//!
//! Invariants enforced for every input:
//! * the parser never panics (`catch_unwind`),
//! * each input completes within a time bound (a watchdog thread fails the test
//!   on a hang, and slow inputs are reported),
//! * the result is either an accepted value whose serialized form stays below a
//!   stated bound, or an explicit rejection (error, unsupported, failed),
//! * no single allocation request exceeds a stated bound, and the live heap
//!   stays below a stated bound. A test binary that installs
//!   [`CountingAllocator`] as its global allocator observes every request, so
//!   a buffer sized from a declared length, offset or count is caught even
//!   when its pages are never touched,
//! * process peak memory stays below a stated bound, read from the operating
//!   system after each target.
#![allow(dead_code)]

pub mod checks;
pub mod corpus;
mod cpu_clock;

pub use cpu_clock::{cpu_since, thread_cpu_time};

use std::{
    alloc::{GlobalAlloc, Layout, System},
    any::Any,
    collections::BTreeMap,
    fs,
    io::Write,
    panic::{self, AssertUnwindSafe},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, Once,
        atomic::{AtomicU64, AtomicUsize, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

/// Default base seed. Override with `ZWORD_HOSTILE_SEED`.
pub const DEFAULT_SEED: u64 = 0x7a77_6f72_6420_3031;
/// A serialized accepted result larger than this is an unbounded response.
pub const MAX_RESULT_BYTES: usize = 8 * 1024 * 1024;
/// Peak committed or resident memory allowed for the whole test process.
pub const MAX_PROCESS_PEAK_BYTES: u64 = 3 * 1024 * 1024 * 1024;
/// The largest single allocation any parser may request for a harness input.
/// The synthetic corpus entries are at most a few hundred kilobytes and the
/// real-artifact entries at most 8 MiB, so a larger request can only come
/// from a size the input declared.
pub const MAX_SINGLE_ALLOCATION_BYTES: usize = 64 * 1024 * 1024;
/// The most heap the test process may hold at once while targets run.
pub const MAX_LIVE_HEAP_BYTES: usize = 512 * 1024 * 1024;

/// A global allocator that forwards to the system allocator and records the
/// largest request and the live-heap high-water mark. Install it in a test
/// binary with `#[global_allocator]`. The counters are process-wide, so with
/// parallel tests a violation is certain to be reported but may be attributed
/// to an input of another target. Rerun with `--test-threads=1` to pin it.
pub struct CountingAllocator;

static ALLOCATOR_INSTALLED: AtomicUsize = AtomicUsize::new(0);
static LIVE_HEAP: AtomicUsize = AtomicUsize::new(0);
static PEAK_LIVE_HEAP: AtomicUsize = AtomicUsize::new(0);
static LARGEST_REQUEST: AtomicUsize = AtomicUsize::new(0);
/// Largest request since the last input boundary, for attribution.
static WINDOW_LARGEST: AtomicUsize = AtomicUsize::new(0);

fn note_allocation(size: usize) {
    ALLOCATOR_INSTALLED.store(1, Ordering::Relaxed);
    LARGEST_REQUEST.fetch_max(size, Ordering::Relaxed);
    WINDOW_LARGEST.fetch_max(size, Ordering::Relaxed);
    let live = LIVE_HEAP.fetch_add(size, Ordering::Relaxed) + size;
    PEAK_LIVE_HEAP.fetch_max(live, Ordering::Relaxed);
}

// Test-only allocator; the package denies `unsafe` elsewhere (Cargo.toml `[lints.rust]`).
#[allow(unsafe_code)]
// SAFETY: every method forwards the caller's layout and pointer unchanged to
// the system allocator, which upholds the `GlobalAlloc` contract. The extra
// work only updates atomic counters and never allocates.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        note_allocation(layout.size());
        // SAFETY: the caller guarantees a valid, nonzero-sized layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        note_allocation(layout.size());
        // SAFETY: as for `alloc`.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        LIVE_HEAP.fetch_sub(layout.size(), Ordering::Relaxed);
        // SAFETY: the caller guarantees `pointer` came from this allocator
        // with this layout, and this allocator only hands out system blocks.
        unsafe { System.dealloc(pointer, layout) }
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        LIVE_HEAP.fetch_sub(layout.size(), Ordering::Relaxed);
        note_allocation(new_size);
        // SAFETY: the caller guarantees `pointer` and `layout` describe a
        // live block of this allocator and that `new_size` is valid.
        unsafe { System.realloc(pointer, layout, new_size) }
    }
}

/// `(largest single request, live-heap high-water mark)` in bytes, or `None`
/// when this binary did not install [`CountingAllocator`].
pub fn allocation_peaks() -> Option<(usize, usize)> {
    (ALLOCATOR_INSTALLED.load(Ordering::Relaxed) != 0).then(|| {
        (
            LARGEST_REQUEST.load(Ordering::Relaxed),
            PEAK_LIVE_HEAP.load(Ordering::Relaxed),
        )
    })
}

pub fn base_seed() -> u64 {
    env_u64("ZWORD_HOSTILE_SEED").unwrap_or(DEFAULT_SEED)
}

/// Multiplies every target's random iteration count.
pub fn scale() -> u64 {
    env_u64("ZWORD_HOSTILE_SCALE").unwrap_or(1).max(1)
}

fn per_input_bound() -> Duration {
    Duration::from_millis(env_u64("ZWORD_HOSTILE_INPUT_MS").unwrap_or(20_000))
}

fn env_u64(name: &str) -> Option<u64> {
    let value = std::env::var(name).ok()?;
    let value = value.trim();
    value.strip_prefix("0x").map_or_else(
        || value.parse().ok(),
        |hex| u64::from_str_radix(hex, 16).ok(),
    )
}

/// SplitMix64. Small, seedable and identical on every platform.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }

    pub fn for_stream(seed: u64, label: &str, index: u64) -> Self {
        // FNV-1a over the label keeps streams for different targets apart.
        let mut hash = 0xcbf2_9ce4_8422_2325_u64;
        for byte in label.bytes() {
            hash = (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3);
        }
        let mut rng = Self(seed ^ hash ^ index.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        rng.next();
        rng
    }

    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// Uniform enough for mutation scheduling. `bound` zero returns zero.
    pub fn below(&mut self, bound: usize) -> usize {
        if bound == 0 {
            0
        } else {
            (self.next() % bound as u64) as usize
        }
    }

    pub fn chance(&mut self, numerator: u32, denominator: u32) -> bool {
        self.next() % u64::from(denominator) < u64::from(numerator)
    }
}

/// A fixed-width integer the format treats as a length, offset, count or tag.
#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub offset: usize,
    pub width: usize,
    pub big_endian: bool,
}

/// One valid corpus entry with the structure the mutators aim at.
#[derive(Clone)]
pub struct Seed {
    pub name: String,
    pub bytes: Vec<u8>,
    pub fields: Vec<Field>,
    /// Structural boundaries used for truncation.
    pub cuts: Vec<usize>,
}

impl Seed {
    pub fn new(name: impl Into<String>, bytes: Vec<u8>) -> Self {
        Self {
            name: name.into(),
            bytes,
            fields: Vec::new(),
            cuts: Vec::new(),
        }
    }

    pub fn field(mut self, offset: usize, width: usize, big_endian: bool) -> Self {
        if offset + width <= self.bytes.len() {
            self.fields.push(Field {
                offset,
                width,
                big_endian,
            });
        }
        self
    }

    pub fn le(mut self, width: usize, offsets: &[usize]) -> Self {
        for &offset in offsets {
            self = self.field(offset, width, false);
        }
        self
    }

    pub fn be(mut self, width: usize, offsets: &[usize]) -> Self {
        for &offset in offsets {
            self = self.field(offset, width, true);
        }
        self
    }

    /// Treat every aligned word in a structural region as a field.
    pub fn words(mut self, range: std::ops::Range<usize>, width: usize, big_endian: bool) -> Self {
        let end = range.end.min(self.bytes.len());
        let mut offset = range.start;
        while offset + width <= end {
            self.fields.push(Field {
                offset,
                width,
                big_endian,
            });
            offset += width;
        }
        self
    }

    pub fn cuts(mut self, cuts: &[usize]) -> Self {
        self.cuts
            .extend(cuts.iter().copied().filter(|&cut| cut <= self.bytes.len()));
        self
    }
}

fn read_field(bytes: &[u8], field: Field) -> u64 {
    let Some(raw) = bytes.get(field.offset..field.offset + field.width) else {
        return 0;
    };
    let mut value = 0_u64;
    if field.big_endian {
        for &byte in raw {
            value = (value << 8) | u64::from(byte);
        }
    } else {
        for &byte in raw.iter().rev() {
            value = (value << 8) | u64::from(byte);
        }
    }
    value
}

fn write_field(bytes: &mut [u8], field: Field, value: u64) {
    let Some(raw) = bytes.get_mut(field.offset..field.offset + field.width) else {
        return;
    };
    let width = raw.len();
    for (index, byte) in raw.iter_mut().enumerate() {
        let shift = if field.big_endian {
            8 * (width - 1 - index)
        } else {
            8 * index
        };
        *byte = (value >> shift) as u8;
    }
}

fn field_max(width: usize) -> u64 {
    if width >= 8 {
        u64::MAX
    } else {
        (1_u64 << (8 * width)) - 1
    }
}

/// Boundary values for a length, offset or count field.
pub fn interesting_values(len: usize, field: Field, current: u64) -> Vec<u64> {
    let max = field_max(field.width);
    let len = len as u64;
    let own = field.offset as u64;
    let mut values = vec![
        0,
        1,
        2,
        max,
        max - 1,
        max / 2,
        max / 2 + 1,
        len,
        len.wrapping_sub(1),
        len + 1,
        len.saturating_sub(own),
        len.saturating_sub(own) + 1,
        own,
        own + field.width as u64,
        current.wrapping_add(1),
        current.wrapping_sub(1),
        current.wrapping_mul(2),
        current | (max / 2 + 1),
        0x1_0000,
        0xffff,
        0x7fff_ffff,
        0x8000_0000,
        0xffff_ffff,
        0x1_0000_0000,
    ];
    for value in &mut values {
        *value &= max;
    }
    values.sort_unstable();
    values.dedup();
    values.retain(|&value| value != current);
    values
}

const INTERESTING_BYTES: [u8; 10] = [0, 1, 0x7f, 0x80, 0xff, 0x30, 0x04, 0x20, 0x2f, 0xfe];

fn random_field(rng: &mut Rng, seed: &Seed, len: usize) -> Option<Field> {
    if !seed.fields.is_empty() && rng.chance(3, 4) {
        let field = seed.fields[rng.below(seed.fields.len())];
        return (field.offset + field.width <= len).then_some(field);
    }
    let width = [1, 2, 4, 8][rng.below(4)];
    if len < width {
        return None;
    }
    let mut offset = rng.below(len - width + 1);
    if rng.chance(3, 4) {
        offset -= offset % width;
    }
    Some(Field {
        offset,
        width,
        big_endian: rng.chance(1, 2),
    })
}

/// Apply one mutation operator and describe it for the failure report.
pub fn mutate_once(rng: &mut Rng, seed: &Seed, others: &[Seed], bytes: &mut Vec<u8>) -> String {
    let len = bytes.len();
    match rng.below(14) {
        0 => {
            if len == 0 {
                return "noop".into();
            }
            let at = rng.below(len);
            let bit = rng.below(8);
            bytes[at] ^= 1 << bit;
            format!("flip bit {bit} at {at:#x}")
        }
        1 => {
            if len == 0 {
                return "noop".into();
            }
            let at = rng.below(len);
            let value = if rng.chance(1, 2) {
                INTERESTING_BYTES[rng.below(INTERESTING_BYTES.len())]
            } else {
                rng.next() as u8
            };
            bytes[at] = value;
            format!("byte {at:#x} = {value:#x}")
        }
        2..=4 => {
            let Some(field) = random_field(rng, seed, len) else {
                return "noop".into();
            };
            let current = read_field(bytes, field);
            let values = interesting_values(len, field, current);
            let value = values[rng.below(values.len())];
            write_field(bytes, field, value);
            format!(
                "field {:#x}/{} = {value:#x} (was {current:#x})",
                field.offset, field.width
            )
        }
        5 => {
            // Truncate at or next to a structural boundary.
            let cut = if !seed.cuts.is_empty() && rng.chance(2, 3) {
                let cut = seed.cuts[rng.below(seed.cuts.len())];
                match rng.below(3) {
                    0 => cut.saturating_sub(1),
                    1 => cut,
                    _ => cut + 1,
                }
            } else {
                rng.below(len + 1)
            }
            .min(len);
            bytes.truncate(cut);
            format!("truncate to {cut:#x}")
        }
        6 => {
            // Overlap: make two fields carry the same value.
            let (Some(from), Some(to)) =
                (random_field(rng, seed, len), random_field(rng, seed, len))
            else {
                return "noop".into();
            };
            let value = read_field(bytes, from) & field_max(to.width);
            write_field(bytes, to, value);
            format!(
                "copy field {:#x} into {:#x} ({value:#x})",
                from.offset, to.offset
            )
        }
        7 => {
            // Self-referential or cyclic offset: point a field at itself,
            // at another field, or at a structural boundary.
            let Some(field) = random_field(rng, seed, len) else {
                return "noop".into();
            };
            let target = match rng.below(3) {
                0 => field.offset,
                1 if !seed.fields.is_empty() => seed.fields[rng.below(seed.fields.len())].offset,
                _ if !seed.cuts.is_empty() => seed.cuts[rng.below(seed.cuts.len())],
                _ => 0,
            } as u64;
            write_field(bytes, field, target & field_max(field.width));
            format!("field {:#x} points at {target:#x}", field.offset)
        }
        8 => {
            // Duplicate a record in place, leaving the layout unchanged.
            if len < 2 {
                return "noop".into();
            }
            let size = 1 + rng.below(len.min(256));
            let from = rng.below(len - size + 1);
            let to = rng.below(len - size + 1);
            bytes.copy_within(from..from + size, to);
            format!("copy {size:#x} bytes {from:#x} -> {to:#x}")
        }
        9 => {
            // Duplicate a record by insertion, shifting everything after it.
            if len == 0 {
                return "noop".into();
            }
            let size = 1 + rng.below(len.min(128));
            let from = rng.below(len - size + 1);
            let at = rng.below(len + 1);
            let record = bytes[from..from + size].to_vec();
            bytes.splice(at..at, record);
            format!("insert copy of {from:#x}+{size:#x} at {at:#x}")
        }
        10 => {
            // Huge declared size.
            let Some(field) = random_field(rng, seed, len) else {
                return "noop".into();
            };
            let max = field_max(field.width);
            let value = match rng.below(5) {
                0 => max,
                1 => max - rng.below(16) as u64,
                2 => (len as u64).wrapping_mul(1 + rng.below(1 << 16) as u64) & max,
                3 => (1_u64 << (8 * field.width - 1)) | rng.below(1 << 12) as u64,
                _ => rng.next() & max,
            };
            write_field(bytes, field, value);
            format!(
                "huge field {:#x}/{} = {value:#x}",
                field.offset, field.width
            )
        }
        11 => {
            let extra = rng.below(64);
            let fill = if rng.chance(1, 2) {
                0
            } else {
                rng.next() as u8
            };
            bytes.extend(std::iter::repeat_n(fill, extra));
            format!("append {extra} bytes of {fill:#x}")
        }
        12 => {
            if len == 0 {
                return "noop".into();
            }
            let size = 1 + rng.below(len.min(64));
            let at = rng.below(len - size + 1);
            bytes.drain(at..at + size);
            format!("delete {size:#x} bytes at {at:#x}")
        }
        _ => {
            // Splice structure from another corpus entry of the same family.
            if others.is_empty() || len == 0 {
                return "noop".into();
            }
            let other = &others[rng.below(others.len())].bytes;
            if other.is_empty() {
                return "noop".into();
            }
            let size = 1 + rng.below(other.len().min(len).min(512));
            let from = rng.below(other.len() - size + 1);
            let to = rng.below(len - size + 1);
            bytes[to..to + size].copy_from_slice(&other[from..from + size]);
            format!("splice {size:#x} bytes from another seed at {to:#x}")
        }
    }
}

/// What a target observed for one input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// A complete or explicitly partial result.
    Accepted,
    /// An explicit error, failed or unsupported state.
    Rejected,
}

/// `Err` is an invariant violation other than a panic or a hang.
pub type Verdict = Result<Outcome, String>;

/// Serialized size of an accepted result, checked against the response bound.
pub fn bounded<T: serde::Serialize>(value: &T) -> Result<(), String> {
    let size = serde_json::to_vec(value)
        .map_err(|error| format!("result does not serialize: {error}"))?
        .len();
    if size > MAX_RESULT_BYTES {
        return Err(format!(
            "result serializes to {size} bytes, above the {MAX_RESULT_BYTES} byte bound"
        ));
    }
    Ok(())
}

/// Classify a `Result`, checking the size of an accepted value.
pub fn classify<T: serde::Serialize, E>(result: &Result<T, E>) -> Verdict {
    match result {
        Ok(value) => bounded(value).map(|()| Outcome::Accepted),
        Err(_) => Ok(Outcome::Rejected),
    }
}

/// Merge verdicts from several entry points exercised on the same input.
pub fn merge(verdicts: impl IntoIterator<Item = Verdict>) -> Verdict {
    let mut outcome = Outcome::Rejected;
    for verdict in verdicts {
        if verdict? == Outcome::Accepted {
            outcome = Outcome::Accepted;
        }
    }
    Ok(outcome)
}

pub struct Target<'a> {
    pub name: &'a str,
    pub seeds: Vec<Seed>,
    /// Random iterations at scale 1.
    pub iterations: u64,
    /// Repairs integrity fields (checksums) so mutations reach deeper code.
    pub fixup: Option<fn(&mut Vec<u8>)>,
    /// Probability out of 100 that `fixup` runs on a mutated input.
    pub fixup_percent: u32,
    /// Unmutated seeds must be accepted, which proves the corpus is valid.
    pub seeds_must_be_accepted: bool,
}

impl<'a> Target<'a> {
    pub fn new(name: &'a str, seeds: Vec<Seed>, iterations: u64) -> Self {
        Self {
            name,
            seeds,
            iterations,
            fixup: None,
            fixup_percent: 0,
            seeds_must_be_accepted: true,
        }
    }

    pub fn with_fixup(mut self, fixup: fn(&mut Vec<u8>), percent: u32) -> Self {
        self.fixup = Some(fixup);
        self.fixup_percent = percent;
        self
    }
}

#[derive(Default, Debug, Clone)]
pub struct Stats {
    pub inputs: u64,
    pub accepted: u64,
    pub rejected: u64,
    pub slowest: Duration,
    /// The most CPU time any input took on the worker thread, when the
    /// system reports it. Not always that of the slowest input.
    pub slowest_cpu: Option<Duration>,
}

struct Progress {
    started: Instant,
    label: String,
    input: Vec<u8>,
}

thread_local! {
    static QUIET_PANICS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static LAST_PANIC_LOCATION: std::cell::RefCell<String> = const { std::cell::RefCell::new(String::new()) };
}

fn install_panic_hook() {
    static HOOK: Once = Once::new();
    HOOK.call_once(|| {
        let previous = panic::take_hook();
        panic::set_hook(Box::new(move |info| {
            if QUIET_PANICS.with(std::cell::Cell::get) {
                let location = info
                    .location()
                    .map(|location| format!("{}:{}", location.file(), location.line()))
                    .unwrap_or_default();
                LAST_PANIC_LOCATION.with(|slot| *slot.borrow_mut() = location);
            } else {
                previous(info);
            }
        }));
    });
}

fn panic_message(payload: &(dyn Any + Send)) -> String {
    payload
        .downcast_ref::<&str>()
        .map(|text| (*text).to_owned())
        .or_else(|| payload.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "non-string panic payload".to_owned())
}

/// Run a closure, converting a panic into a described failure.
pub fn guarded<T>(run: impl FnOnce() -> T) -> Result<T, String> {
    install_panic_hook();
    QUIET_PANICS.with(|quiet| quiet.set(true));
    let result = panic::catch_unwind(AssertUnwindSafe(run));
    QUIET_PANICS.with(|quiet| quiet.set(false));
    result.map_err(|payload| {
        let location = LAST_PANIC_LOCATION.with(|slot| slot.borrow().clone());
        format!("panic at {location}: {}", panic_message(payload.as_ref()))
    })
}

fn failure_directory() -> PathBuf {
    std::env::var_os("ZWORD_HOSTILE_FAILURES")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::temp_dir().join("zword-hostile-failures"))
}

fn save_failure(target: &str, id: &str, bytes: &[u8]) -> String {
    let directory = failure_directory();
    let _ = fs::create_dir_all(&directory);
    let safe: String = id
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let path = directory.join(format!("{target}-{safe}.bin"));
    match fs::write(&path, bytes) {
        Ok(()) => path.display().to_string(),
        Err(error) => format!("<not saved: {error}>"),
    }
}

/// Keep a seeded sample of at most `keep` items, or all of them.
fn sample<T>(rng: &mut Rng, items: &mut Vec<T>, keep: usize) {
    if items.len() <= keep {
        return;
    }
    for index in 0..keep {
        let other = index + rng.below(items.len() - index);
        items.swap(index, other);
    }
    items.truncate(keep);
}

fn truncation_points(seed: &Seed) -> Vec<usize> {
    let len = seed.bytes.len();
    let mut cuts: Vec<usize> = Vec::new();
    for &cut in &seed.cuts {
        cuts.extend([cut.saturating_sub(1), cut, cut + 1]);
    }
    for field in &seed.fields {
        cuts.extend([field.offset, field.offset + field.width]);
    }
    if len <= 1024 {
        cuts.extend(0..len);
    } else {
        cuts.extend((0..len).step_by(len / 512));
        cuts.extend(0..256);
        cuts.extend(len - 64..len);
    }
    cuts.retain(|&cut| cut < len);
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

/// Drive one target: the unmutated corpus, every structural truncation, every
/// boundary value of every annotated field, then seeded random mutations.
pub fn run_target<F>(target: Target<'_>, check: F) -> Stats
where
    F: Fn(&[u8]) -> Verdict + Send + Sync + 'static,
{
    let seed = base_seed();
    let iterations = target.iterations.saturating_mul(scale());
    let name = target.name.to_owned();
    let seeds = target.seeds;
    let fixup = target.fixup;
    let fixup_percent = target.fixup_percent;
    let must_accept = target.seeds_must_be_accepted;
    assert!(!seeds.is_empty(), "{name}: empty corpus");

    let progress = Arc::new(Mutex::new(Progress {
        started: Instant::now(),
        label: "start".into(),
        input: Vec::new(),
    }));
    let (sender, receiver) = mpsc::channel();
    let worker_progress = Arc::clone(&progress);
    let worker_name = name.clone();
    let bound = per_input_bound();
    let worker = thread::Builder::new()
        .name(format!("hostile-{name}"))
        .stack_size(16 * 1024 * 1024)
        .spawn(move || {
            let name = worker_name;
            let mut stats = Stats::default();
            let mut failures: BTreeMap<String, String> = BTreeMap::new();
            let mut run_one = |label: String, bytes: &[u8], require_accept: bool| {
                {
                    let mut slot = worker_progress.lock().unwrap();
                    slot.started = Instant::now();
                    slot.label.clone_from(&label);
                    slot.input.clear();
                    slot.input.extend_from_slice(bytes);
                }
                let started = Instant::now();
                WINDOW_LARGEST.store(0, Ordering::Relaxed);
                let cpu_before = thread_cpu_time();
                let verdict = guarded(|| check(bytes));
                let cpu = cpu_since(cpu_before);
                let elapsed = started.elapsed();
                let largest = WINDOW_LARGEST.load(Ordering::Relaxed);
                stats.inputs += 1;
                stats.slowest = stats.slowest.max(elapsed);
                stats.slowest_cpu = stats.slowest_cpu.max(cpu);
                let problem = match verdict {
                    Ok(Ok(Outcome::Accepted)) => {
                        stats.accepted += 1;
                        None
                    }
                    Ok(Ok(Outcome::Rejected)) => {
                        stats.rejected += 1;
                        require_accept.then(|| "unmutated corpus entry was rejected".to_owned())
                    }
                    Ok(Err(violation)) => Some(format!("invariant violated: {violation}")),
                    Err(panic) => Some(panic),
                };
                let problem = problem.or_else(|| {
                    (elapsed > bound).then(|| {
                        let cpu = cpu.map_or_else(
                            || "thread CPU unknown".to_owned(),
                            |cpu| format!("thread CPU {cpu:?}"),
                        );
                        format!(
                            "input took {elapsed:?} ({cpu}), above the {bound:?} per-input bound"
                        )
                    })
                });
                let problem = problem.or_else(|| {
                    (largest > MAX_SINGLE_ALLOCATION_BYTES).then(|| {
                        format!(
                            "a single allocation above the {MAX_SINGLE_ALLOCATION_BYTES} byte \
                             bound was requested ({largest} bytes; the counter is process-wide, \
                             so confirm the input with --test-threads=1)"
                        )
                    })
                });
                if let Some(problem) = problem {
                    // Keep one reproducer per distinct problem and keep going,
                    // so one run reports every defect it can reach.
                    let key: String = problem.chars().take(160).collect();
                    if failures.len() < 32 && !failures.contains_key(&key) {
                        let saved = save_failure(&name, &label, bytes);
                        failures.insert(
                            key,
                            format!("{problem}\n    input: {label}\n    saved: {saved}"),
                        );
                    }
                }
            };

            for entry in &seeds {
                run_one(format!("{}/seed", entry.name), &entry.bytes, must_accept);
            }
            // The deterministic sweeps share one budget per target, split
            // evenly over the corpus. A corpus entry with more cases than its
            // share runs a seeded sample of them. Scaling the run raises the
            // budget until every case is covered.
            let share = (iterations as usize / seeds.len()).max(64);
            for (entry_index, entry) in seeds.iter().enumerate() {
                let mut order = Rng::for_stream(seed, &name, u64::MAX - entry_index as u64);
                let mut cuts = truncation_points(entry);
                sample(&mut order, &mut cuts, share);
                for cut in cuts {
                    run_one(
                        format!("{}/truncate-{cut:#x}", entry.name),
                        &entry.bytes[..cut],
                        false,
                    );
                }
                // Boundary values of annotated length, offset and count fields.
                let mut cases = Vec::new();
                for &field in &entry.fields {
                    let current = read_field(&entry.bytes, field);
                    for value in interesting_values(entry.bytes.len(), field, current) {
                        cases.push((field, value));
                    }
                }
                sample(&mut order, &mut cases, share);
                for (field, value) in cases {
                    let mut bytes = entry.bytes.clone();
                    write_field(&mut bytes, field, value);
                    if let Some(fixup) = fixup {
                        fixup(&mut bytes);
                    }
                    run_one(
                        format!("{}/field-{:#x}-{value:#x}", entry.name, field.offset),
                        &bytes,
                        false,
                    );
                }
            }
            for iteration in 0..iterations {
                let mut rng = Rng::for_stream(seed, &name, iteration);
                let index = rng.below(seeds.len());
                let entry = &seeds[index];
                let mut bytes = entry.bytes.clone();
                let rounds = 1 + rng.below(3);
                let mut description = Vec::new();
                for _ in 0..rounds {
                    description.push(mutate_once(&mut rng, entry, &seeds, &mut bytes));
                }
                if let Some(fixup) = fixup
                    && rng.chance(fixup_percent, 100)
                {
                    fixup(&mut bytes);
                    description.push("fixup".into());
                }
                run_one(
                    format!(
                        "{}/random-{iteration} seed={seed:#x} [{}]",
                        entry.name,
                        description.join("; ")
                    ),
                    &bytes,
                    false,
                );
            }
            let _ = sender.send((stats, failures));
        })
        .expect("spawning the harness worker");

    let (stats, failures) = loop {
        match receiver.recv_timeout(Duration::from_millis(200)) {
            Ok(result) => break result,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let slot = progress.lock().unwrap();
                // A hang cannot be interrupted, so fail with the reproducer.
                if slot.started.elapsed() > bound * 3 {
                    let saved = save_failure(&name, "hang", &slot.input);
                    panic!(
                        "{name}: input did not terminate within {:?}\n    input: {}\n    saved: {saved}",
                        bound * 3,
                        slot.label
                    );
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                let slot = progress.lock().unwrap();
                let saved = save_failure(&name, "worker-died", &slot.input);
                panic!(
                    "{name}: harness worker died\n    input: {}\n    saved: {saved}",
                    slot.label
                );
            }
        }
    };
    let _ = worker.join();
    record(&name, &stats, failures.len());
    if !failures.is_empty() {
        let report: Vec<String> = failures.into_values().collect();
        panic!(
            "{name}: {} distinct defect(s) over {} inputs:\n  {}",
            report.len(),
            stats.inputs,
            report.join("\n  ")
        );
    }
    assert_process_memory_bounded(&name);
    stats
}

/// Run the in-tree harness for one registered parser family.
pub fn run_family(name: &'static str) -> Stats {
    let family = checks::family_named(name);
    let scratch = Scratch::new(name);
    let mut target = Target::new(name, (family.seeds)(), family.iterations);
    if let Some((fixup, percent)) = family.fixup {
        target = target.with_fixup(fixup, percent);
    }
    target.seeds_must_be_accepted = family.seeds_must_be_accepted;
    let check = family.check;
    run_target(target, move |bytes| check(&scratch, bytes))
}

fn record(name: &str, stats: &Stats, failures: usize) {
    // The peak covers the whole test process, so it is an upper bound for
    // this target.
    let peak = process_peak_bytes()
        .map_or_else(|| "unknown".to_owned(), |bytes| (bytes >> 20).to_string());
    let heap = allocation_peaks().map_or_else(
        || "largest_alloc_kib=unknown live_heap_peak_kib=unknown".to_owned(),
        |(largest, live)| {
            format!(
                "largest_alloc_kib={} live_heap_peak_kib={}",
                largest >> 10,
                live >> 10
            )
        },
    );
    let line = format!(
        "hostile target={name} inputs={} accepted={} rejected={} slowest_ms={} slowest_cpu_ms={} process_peak_mib={peak} {heap} defects={failures} seed={:#x} scale={}",
        stats.inputs,
        stats.accepted,
        stats.rejected,
        stats.slowest.as_millis(),
        stats
            .slowest_cpu
            .map_or_else(|| "unknown".to_owned(), |cpu| cpu.as_millis().to_string()),
        base_seed(),
        scale(),
    );
    eprintln!("{line}");
    if let Some(path) = std::env::var_os("ZWORD_HOSTILE_REPORT")
        && let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(path)
    {
        let _ = writeln!(file, "{line}");
    }
}

/// Peak memory of this process as the operating system reports it, if known.
pub fn process_peak_bytes() -> Option<u64> {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        return status
            .lines()
            .find_map(|line| line.strip_prefix("VmHWM:"))
            .and_then(|rest| {
                rest.trim()
                    .trim_end_matches("kB")
                    .trim()
                    .parse::<u64>()
                    .ok()
            })
            .map(|kilobytes| kilobytes * 1024);
    }
    if cfg!(windows) {
        // Peak commit charge. Reading it needs no unsafe code this way.
        let output = std::process::Command::new("powershell")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    "(Get-Process -Id {}).PeakPagedMemorySize64",
                    std::process::id()
                ),
            ])
            .output()
            .ok()?;
        return String::from_utf8_lossy(&output.stdout).trim().parse().ok();
    }
    None
}

pub fn assert_process_memory_bounded(context: &str) {
    if std::env::var_os("ZWORD_HOSTILE_SKIP_MEMORY").is_some() {
        return;
    }
    if let Some((largest, live)) = allocation_peaks() {
        assert!(
            largest <= MAX_SINGLE_ALLOCATION_BYTES,
            "{context}: a single allocation of {largest} bytes was requested in this process, \
             above the {MAX_SINGLE_ALLOCATION_BYTES} byte bound"
        );
        assert!(
            live <= MAX_LIVE_HEAP_BYTES,
            "{context}: the live heap reached {live} bytes, above the {MAX_LIVE_HEAP_BYTES} byte bound"
        );
    }
    match process_peak_bytes() {
        Some(peak) => assert!(
            peak <= MAX_PROCESS_PEAK_BYTES,
            "{context}: process peak memory {peak} exceeds {MAX_PROCESS_PEAK_BYTES} bytes"
        ),
        None => eprintln!("{context}: process peak memory is not observable on this host"),
    }
}

/// A scratch directory removed on drop.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(label: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        // The store refuses redirected roots, so resolve the parent first.
        let parent = std::env::temp_dir()
            .canonicalize()
            .expect("resolving the scratch parent");
        let path = parent.join(format!(
            "zword-hostile-{label}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = remove_tree(&path);
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&path).expect("creating scratch directory");
        Self(path)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn file(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, bytes).expect("writing scratch file");
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = remove_tree(&self.0);
    }
}

/// Every regular file below `root`, in a stable order.
pub fn files_under(root: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let Ok(entries) = fs::read_dir(&directory) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            match entry.file_type() {
                Ok(kind) if kind.is_dir() => pending.push(path),
                Ok(kind) if kind.is_file() => files.push(path),
                _ => {}
            }
        }
    }
    files.sort();
    files
}

/// Clear the read-only attribute. Returns whether it was set.
pub fn make_writable(path: &Path) -> std::io::Result<bool> {
    let mut permissions = fs::metadata(path)?.permissions();
    let was_readonly = permissions.readonly();
    if was_readonly {
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        fs::set_permissions(path, permissions)?;
    }
    Ok(was_readonly)
}

/// Remove a directory tree whose published files can be read-only.
pub fn remove_tree(path: &Path) -> std::io::Result<()> {
    if !path.exists() {
        return Ok(());
    }
    for file in files_under(path) {
        let _ = make_writable(&file);
    }
    fs::remove_dir_all(path)
}
