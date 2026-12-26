//! Opt-in counters for the storage operations of the durable write path.
//!
//! Set `ZWORD_IO_STATS` to a file path to enable them. Each call to
//! [`flush`] then appends one JSON line with the operation counts and the
//! wall time spent in each kind since the previous flush. With the variable
//! unset every probe is one relaxed atomic load.

use std::fs::OpenOptions;
use std::io::Write;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

#[derive(Clone, Copy)]
pub(crate) enum Op {
    /// `fsync` or `fdatasync` of a regular file.
    FileSync,
    /// `fsync` of a directory.
    DirSync,
    /// Creation of a regular file, including lock files.
    Create,
    Mkdir,
    Link,
    Symlink,
    Rename,
    Remove,
    /// An advisory file lock request.
    Lock,
    ReadDir,
    /// A helper thread started on the write path.
    Spawn,
    /// A check that nobody else can change a store file or a folder above
    /// it (`store::trust`).
    TrustCheck,
    /// The part of that check that is made again for a file that stayed
    /// open.
    HandleCheck,
    /// The question whether a store is this installation's own
    /// (`store::trust::origin`).
    StoreOrigin,
}

const OPS: [(Op, &str); 14] = [
    (Op::FileSync, "file_sync"),
    (Op::DirSync, "dir_sync"),
    (Op::Create, "create"),
    (Op::Mkdir, "mkdir"),
    (Op::Link, "link"),
    (Op::Symlink, "symlink"),
    (Op::Rename, "rename"),
    (Op::Remove, "remove"),
    (Op::Lock, "lock"),
    (Op::ReadDir, "read_dir"),
    (Op::Spawn, "spawn"),
    (Op::TrustCheck, "trust_check"),
    (Op::HandleCheck, "handle_check"),
    (Op::StoreOrigin, "store_origin"),
];

/// Analysis events counted without timing.
#[derive(Clone, Copy)]
pub(crate) enum Event {
    /// A callee summary served from the thread's cache.
    SummaryHit,
    /// A callee summary computed and kept.
    SummaryMiss,
    /// A callee summary computed and not kept (its graph rests on table
    /// data or failed).
    SummaryUncached,
    /// A cached callee summary whose bytes no longer matched the image.
    SummaryStale,
    /// A page of a verified snapshot read from its file and checked against
    /// its digest (see `image::input::PagedSnapshot`).
    SnapshotPageLoad,
    /// A batch container opened for reading.
    ContainerOpen,
    /// A batch container of which every section was read and checked.
    ContainerCheck,
    /// A segment of a batch container read, checked and inflated.
    SegmentLoad,
    /// A stored graph decoded from a batch container.
    GraphDecode,
}

const EVENTS: [(Event, &str); 9] = [
    (Event::SummaryHit, "summary_hit"),
    (Event::SummaryMiss, "summary_miss"),
    (Event::SummaryUncached, "summary_uncached"),
    (Event::SummaryStale, "summary_stale"),
    (Event::SnapshotPageLoad, "snapshot_page_load"),
    (Event::ContainerOpen, "container_open"),
    (Event::ContainerCheck, "container_check"),
    (Event::SegmentLoad, "segment_load"),
    (Event::GraphDecode, "graph_decode"),
];

static EVENT_COUNTS: [AtomicU64; EVENTS.len()] = [const { AtomicU64::new(0) }; EVENTS.len()];

/// What this thread counted, whether the counters are enabled or not: tests
/// run in one process, so its totals are not one test's.
#[cfg(test)]
pub(crate) mod counted {
    use super::*;
    use std::cell::RefCell;

    thread_local! {
        pub(super) static EVENTS_HERE: RefCell<[u64; EVENTS.len()]> =
            const { RefCell::new([0; EVENTS.len()]) };
        pub(super) static OPS_HERE: RefCell<[u64; OPS.len()]> =
            const { RefCell::new([0; OPS.len()]) };
    }

    pub(crate) fn event(event: Event) -> u64 {
        EVENTS_HERE.with_borrow(|counts| counts[event as usize])
    }

    pub(crate) fn op(op: Op) -> u64 {
        OPS_HERE.with_borrow(|counts| counts[op as usize])
    }
}

/// Count one analysis event when enabled.
#[inline]
pub(crate) fn count(event: Event) {
    #[cfg(test)]
    counted::EVENTS_HERE.with_borrow_mut(|counts| counts[event as usize] += 1);
    if target().is_some() {
        EVENT_COUNTS[event as usize].fetch_add(1, Ordering::Relaxed);
    }
}

static COUNTS: [AtomicU64; OPS.len()] = [const { AtomicU64::new(0) }; OPS.len()];
static NANOS: [AtomicU64; OPS.len()] = [const { AtomicU64::new(0) }; OPS.len()];
static TARGET: OnceLock<Option<std::path::PathBuf>> = OnceLock::new();

fn target() -> Option<&'static std::path::PathBuf> {
    TARGET
        .get_or_init(|| std::env::var_os("ZWORD_IO_STATS").map(Into::into))
        .as_ref()
}

/// Run one storage operation and, when enabled, count and time it.
#[inline]
pub(crate) fn timed<T>(op: Op, work: impl FnOnce() -> T) -> T {
    #[cfg(test)]
    counted::OPS_HERE.with_borrow_mut(|counts| counts[op as usize] += 1);
    if target().is_none() {
        return work();
    }
    let started = Instant::now();
    let result = work();
    let elapsed = started.elapsed().as_nanos() as u64;
    COUNTS[op as usize].fetch_add(1, Ordering::Relaxed);
    NANOS[op as usize].fetch_add(elapsed, Ordering::Relaxed);
    result
}

/// Append the counters gathered since the last flush and reset them.
pub(crate) fn flush(label: &str, units: usize) {
    let Some(path) = target() else {
        return;
    };
    let mut line = format!(
        "{{\"pid\":{},\"label\":\"{label}\",\"units\":{units}",
        std::process::id()
    );
    for (op, name) in OPS {
        let count = COUNTS[op as usize].swap(0, Ordering::Relaxed);
        let nanos = NANOS[op as usize].swap(0, Ordering::Relaxed);
        line.push_str(&format!(",\"{name}\":[{count},{nanos}]"));
    }
    for (event, name) in EVENTS {
        let count = EVENT_COUNTS[event as usize].swap(0, Ordering::Relaxed);
        line.push_str(&format!(",\"{name}\":{count}"));
    }
    line.push_str("}\n");
    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) {
        let _ = file.write_all(line.as_bytes());
    }
}
