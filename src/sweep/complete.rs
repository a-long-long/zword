//! Drive a native sweep to completion inside one process.
//!
//! A coordinator on the calling thread owns claims and receives candidates
//! from a bounded pool of analysis workers. Each worker opens its own image.
//! A full fresh export may stage and publish groups on one scoped thread
//! while the coordinator refills the queue. Both publication paths use the
//! same claim and batch protocol as a sweep slice.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, TryRecvError};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail, ensure};
use serde::Serialize;

use super::export::{FreshText, StagedPseudocodeExport};
use super::{
    CLAIM_CHUNK, CandidateContext, CandidateOutcome, Claim, ClaimReservation,
    MAX_PACK_GROUP_BATCHES, MAX_SWEEP_SLICE_CANDIDATES, MAX_TRANSIENT_ATTEMPTS, StagedPacks,
    SweepInputFailed, SweepProgress, SweepResult, SweepResultStatus, SweepRunner,
    finalize_progress, inline_draft_barriers, sweep_results, sync_directory,
    sync_private_file_with, sync_staged_batches, sync_sweep_plan,
};
use crate::arm32::ArmMode;
use crate::batch_pack::{
    BatchWriter, ExportPackDigest, Kind, PublicationStep, RetainedPack, Staged,
};
use crate::decompile::callees::SweepCalleeNames;
use crate::decompile::cancel::{self, CancelToken};
use crate::image::Image;
use crate::native_view::SweepImageInput;
use crate::store::{CapturedDraftSnapshot, open_snapshot};

/// Upper bound on the worker pool of one run.
pub const MAX_SWEEP_WORKERS: usize = 64;
const POLL_INTERVAL: Duration = Duration::from_millis(50);
const RETRY_BACKOFF: Duration = Duration::from_millis(100);
const MAX_RETRY_BACKOFF: Duration = Duration::from_secs(2);
const PUBLISH_ATTEMPTS: u32 = 3;
const MIN_CONSECUTIVE_TRANSIENT_ERRORS: usize = 8;
/// One group being published and one group waiting for the publisher.
const MAX_QUEUED_PUBLICATIONS: usize = 2;
/// Bytes of staged packs that rows waiting for a full publication group may
/// hold. Past it the whole batches among them are published as a smaller
/// group: a group is bounded by what it holds in memory, not only by its
/// row count, and is never smaller than one batch.
///
/// This bounds the rows the coordinator has received, and only while it can
/// publish: not while both publication credits of a pipelined export are in
/// use, and not while a private bulk export collects its whole roster (at
/// most two full groups, which that producer needs in memory at once).
/// [`MAX_PENDING_STAGED_BYTES`] bounds what is finished and not yet handed
/// to publication in every other case.
const MAX_GROUP_STAGED_BYTES: usize = 1 << 20;
/// Bytes of staged packs that finished rows may hold, in the coordinator's
/// inbox and waiting for their group together, before the run stops claiming
/// candidates. Workers then finish what is claimed and wait for publication
/// to catch up, so what a run holds in staged packs is at most this plus the
/// packs of the candidates already claimed (at most `max(4 * workers, 128)`
/// of them, each of unbounded size). A private bulk export is exempt: it
/// publishes nothing until every row is ready.
const MAX_PENDING_STAGED_BYTES: usize = 16 << 20;
/// Abandoned analyses that may still be running while replacement workers
/// are started, when the pool itself is smaller than this.
const MIN_ABANDONED_ANALYSES: usize = 4;

const RUNNING: u8 = 0;
const FINISHED: u8 = 1;
const ABANDONED: u8 = 2;

/// The default worker count: one less than the available parallelism, and at
/// least one, so the coordinating thread keeps a core.
pub fn default_sweep_workers() -> usize {
    thread::available_parallelism()
        .map_or(1, |count| count.get().saturating_sub(1))
        .clamp(1, MAX_SWEEP_WORKERS)
}

/// Bounds and controls for [`SweepRunner::run_to_completion`].
#[derive(Debug, Clone)]
pub struct SweepRunOptions {
    /// Worker threads. `None` selects [`default_sweep_workers`]. Values are
    /// clamped to `1..=MAX_SWEEP_WORKERS`.
    pub workers: Option<usize>,
    /// Stop claiming after this many candidates were claimed by this run.
    pub max_candidates: Option<usize>,
    /// Stop claiming once this much wall-clock time has passed. Candidates
    /// already being analyzed are finished and published.
    pub time_budget: Option<Duration>,
    /// Wall-clock limit for one candidate, measured from the moment a worker
    /// takes it, which includes that worker opening its image handle if it
    /// has none. On expiry the candidate is recorded as failed with a
    /// diagnostic starting with `deadline: `, its worker is abandoned, and a
    /// replacement is started. See [`SweepRunner::run_to_completion`].
    pub candidate_deadline: Option<Duration>,
    /// Shortest time between progress callbacks and between publications of
    /// a partly filled batch.
    pub progress_interval: Duration,
    /// How long to wait, without any result appearing, for candidates that
    /// only other processes hold before returning `claimed_elsewhere`.
    pub foreign_claim_wait: Duration,
    /// Cooperative cancellation. Once set, nothing more is claimed, queued
    /// candidates are released unanalyzed, and running ones are published.
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for SweepRunOptions {
    fn default() -> Self {
        Self {
            workers: None,
            max_candidates: None,
            time_budget: None,
            candidate_deadline: None,
            progress_interval: Duration::from_secs(1),
            foreign_claim_wait: Duration::from_secs(10),
            cancel: None,
        }
    }
}

impl SweepRunOptions {
    /// The size of the worker pool these options select.
    fn pool_workers(&self) -> usize {
        self.workers
            .unwrap_or_else(default_sweep_workers)
            .clamp(1, MAX_SWEEP_WORKERS)
    }
}

/// Why a run returned. `finished` is reported exactly when no candidate is
/// pending, whichever bound was reached at the same time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SweepStopReason {
    /// Every candidate has a durable result row.
    Finished,
    /// The caller's candidate budget was used.
    CandidateBudget,
    /// The caller's wall-clock budget was used.
    TimeBudget,
    /// The caller's cancellation flag was set.
    Cancelled,
    /// The remaining candidates are claimed by other processes that
    /// published nothing within `foreign_claim_wait`.
    ClaimedElsewhere,
    /// Every worker was abandoned at a deadline and no replacement could be
    /// started while the abandoned analyses were still running.
    Stalled,
}

/// The outcome of one run. `progress` is read back from the store.
#[derive(Debug, Clone, Serialize)]
pub struct SweepRunReport {
    pub progress: SweepProgress,
    pub stop_reason: SweepStopReason,
    /// The size of the worker pool that was used.
    pub workers: usize,
    /// Result rows published by this run.
    pub published: usize,
    /// Published rows that record an isolated panic.
    pub panicked: usize,
    /// Published rows that record an expired per-candidate deadline.
    pub deadline_expired: usize,
    /// Transient errors that were retried without recording a row.
    pub transient_retries: usize,
    /// Published rows that record exhausted transient retries.
    pub retries_exhausted: usize,
    /// Abandoned analyses that were still running when the run returned.
    /// Their output is discarded; they end when the analysis returns.
    pub abandoned_workers: usize,
    pub elapsed_ms: u64,
}

/// A bounded progress report passed to the caller's callback.
#[derive(Debug, Clone, Serialize)]
pub struct SweepRunUpdate {
    /// Counts known to this run. Rows published by other processes appear
    /// when the run next scans the store.
    pub progress: SweepProgress,
    /// Result rows published by this run so far.
    pub published: usize,
    /// Candidates claimed by this run and not yet published.
    pub in_flight: usize,
    pub elapsed_ms: u64,
}

/// Run a prepared native sweep until no candidate is pending or a caller
/// bound is reached. See [`SweepRunner::run_to_completion`].
pub fn run_sweep_to_completion(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    options: &SweepRunOptions,
    on_progress: &mut dyn FnMut(&SweepRunUpdate),
) -> Result<SweepRunReport> {
    SweepRunner::open(root, binary_id, sweep_id)?.run_to_completion_from_store(options, on_progress)
}

/// As [`run_sweep_to_completion`], for a path previously verified for this
/// binary ID by the process's trusted snapshot resolver. Never pass an
/// unverified path supplied by a client.
pub fn run_sweep_to_completion_with_snapshot(
    root: &Path,
    binary_id: &str,
    sweep_id: &str,
    snapshot_path: &Path,
    options: &SweepRunOptions,
    on_progress: &mut dyn FnMut(&SweepRunUpdate),
) -> Result<SweepRunReport> {
    let (store, snapshot) = (root.to_owned(), snapshot_path.to_owned());
    let binary = binary_id.to_owned();
    let input = SweepImageInput::for_workers(options.pool_workers());
    SweepRunner::open(root, binary_id, sweep_id)?.run_to_completion(
        options,
        move || input.open(&store, &binary, || Ok(snapshot.clone())),
        on_progress,
    )
}

/// The input of one whole-binary run for a caller that opens the images
/// itself, as a server with its own snapshot resolver does: the verified,
/// paged capture [`run_sweep_to_completion`] reads, with its checked reads
/// and its explicit end when one fails ([`SweepInputFailed`]).
///
/// Keep one for as long as the same verified snapshot is swept, also across
/// several calls of [`SweepRunner::run_to_completion`]: the snapshot is
/// hashed when the first image is opened and not again. After a run ended
/// with [`SweepInputFailed`], open the runner again and use a new input.
pub struct SweepRunInput(SweepImageInput);

impl SweepRunInput {
    /// The input of runs with these options (their worker count bounds the
    /// resident pages).
    pub fn for_options(options: &SweepRunOptions) -> Self {
        Self(SweepImageInput::for_workers(options.pool_workers()))
    }

    /// Open an image of `binary_id` on the capture. `snapshot` is a path
    /// previously verified for this binary ID by the caller's trusted
    /// snapshot resolver, and `resolve` gives its image source. A source
    /// that is not the snapshot file itself (a view into a parent, a
    /// synthetic object) is opened as that source opens.
    pub fn open(
        &self,
        binary_id: &str,
        snapshot: &Path,
        resolve: impl FnOnce(&Path) -> Result<crate::native_view::ImageSource>,
    ) -> Result<Image> {
        self.0
            .open_with(binary_id, || Ok(snapshot.to_owned()), resolve)
    }
}

struct JobState {
    phase: AtomicU8,
    started: OnceLock<Instant>,
    /// Set once the job is abandoned at its deadline, after `phase`. The
    /// decompiler pipeline of the analysis polls it at its stage boundaries
    /// (through the worker's ambient cancellation token), so an abandoned
    /// analysis stops inside SSA construction, simplification, or emission
    /// instead of running them to the end only to be discarded.
    cancel: Arc<AtomicBool>,
}

struct Job {
    index: usize,
    candidate: (u64, Option<ArmMode>),
    state: Arc<JobState>,
}

enum Event {
    /// The outcome of one candidate and the packs its row would pin.
    Done(usize, CandidateOutcome, StagedPacks, Option<FreshText>),
    /// A worker could not open the image. This is not charged to a candidate.
    ImageUnavailable(String),
    /// Wake the coordinator to collect a result from the publication channel.
    PublicationReady,
}

struct Pool {
    queue: Mutex<VecDeque<Job>>,
    /// The entry of each candidate, by index.
    entries: Vec<u64>,
    /// Whether `entries` ascend, so that an entry's candidate is found by a
    /// binary search.
    entries_ascending: bool,
    ready: Condvar,
    shutdown: AtomicBool,
    context: Arc<CandidateContext>,
    callee_names: SweepCalleeNames,
    /// Stage packs for the coordinator's batch containers.
    containers: bool,
    fresh_export: AtomicBool,
    open_image: Box<dyn Fn() -> Result<Image> + Send + Sync>,
    workers: Arc<WorkerCount>,
    /// Bytes of the staged packs in results the coordinator has not received.
    inbox_staged: AtomicUsize,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|error| error.into_inner())
}

/// The worker threads of a run. Apart from the [`Pool`], so that a worker can
/// release the pool before it is counted out.
#[derive(Default)]
struct WorkerCount {
    /// Worker threads that are not abandoned.
    live: Mutex<usize>,
    exited: Condvar,
    /// Abandoned analyses that have not returned yet.
    abandoned_running: AtomicUsize,
    /// How long a test keeps a worker's thread after it is counted out.
    #[cfg(test)]
    linger: Duration,
}

/// Settles a worker's accounting however its thread ends.
struct WorkerExit {
    workers: Arc<WorkerCount>,
    abandoned: bool,
}

impl Drop for WorkerExit {
    fn drop(&mut self) {
        if self.abandoned {
            self.workers
                .abandoned_running
                .fetch_sub(1, Ordering::SeqCst);
        } else {
            *lock(&self.workers.live) -= 1;
            self.workers.exited.notify_all();
        }
        #[cfg(test)]
        thread::sleep(self.workers.linger);
    }
}

fn staged_bytes(packs: &StagedPacks) -> usize {
    packs.iter().map(Staged::retained_bytes).sum()
}

#[cfg(test)]
thread_local! {
    /// A test's bound for the coordinator on its own thread.
    static GROUP_STAGED_BYTES: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    /// As above, for [`MAX_PENDING_STAGED_BYTES`].
    static PENDING_STAGED_BYTES: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
    /// [`WorkerCount::linger`] of the runs a test starts on its own thread.
    static WORKER_LINGER: std::cell::Cell<Duration> = const { std::cell::Cell::new(Duration::ZERO) };
}

fn pending_staged_bytes() -> usize {
    #[cfg(test)]
    if let Some(bound) = PENDING_STAGED_BYTES.with(std::cell::Cell::get) {
        return bound;
    }
    MAX_PENDING_STAGED_BYTES
}

fn group_staged_bytes() -> usize {
    #[cfg(test)]
    if let Some(bound) = GROUP_STAGED_BYTES.with(std::cell::Cell::get) {
        return bound;
    }
    MAX_GROUP_STAGED_BYTES
}

fn private_pack_pair(row: &SweepResult, packs: &StagedPacks) -> bool {
    matches!(
        row.status,
        SweepResultStatus::Complete | SweepResultStatus::Partial
    ) && packs.len() == 2
        && [
            (Kind::Graph, row.graph_artifact_id.as_deref()),
            (Kind::Semantic, row.decompilation_artifact_id.as_deref()),
        ]
        .into_iter()
        .all(|(kind, pin)| {
            pin.is_some_and(|pin| {
                packs
                    .iter()
                    .any(|pack| pack.matches_pin(row.address, kind, pin))
            })
        })
}

/// Queue the jobs callee-first, once the image's call order is known: a
/// function's own run answers the callee-types layer's read of its
/// signature (`pipeline::SignatureFork`), so a caller analyzed after it
/// need not read it. The order changes no result.
fn queue_callee_first(pool: &Pool) {
    if let Some(order) = pool.callee_names.known_call_order() {
        lock(&pool.queue)
            .make_contiguous()
            .sort_unstable_by_key(|job| (order.rank(job.index), job.index));
    }
}

/// Candidates below which a run keeps the usual claims even when the
/// image's call order is known. Claiming a whole small sweep would leave a
/// concurrent run no slice to take and could finish it before a
/// cancellation is seen; a larger sweep gains from taking every callee
/// before its callers.
const CALLEE_FIRST_MIN_SWEEP: usize = 1024;

/// The candidates a run of `count` that has `claimed` of them keeps claimed
/// once the image's call order is known (see `CALLEE_FIRST_MIN_SWEEP`): all
/// of them, or as many as the further claim files hold that `free` finds room
/// for when asked for those of the rest ([`free_claim_files`]). `None` for a
/// small sweep. The candidates not handed to a worker yet are held compactly
/// ([`Backlog`]).
fn callee_first_window(
    count: usize,
    claimed: usize,
    free: impl FnOnce(usize) -> Option<usize>,
) -> Option<usize> {
    if count < CALLEE_FIRST_MIN_SWEEP {
        return None;
    }
    let rest = count.saturating_sub(claimed).div_ceil(CLAIM_CHUNK);
    Some(free(rest).map_or(count, |free| {
        claimed
            .saturating_add(free.saturating_mul(CLAIM_CHUNK))
            .min(count)
    }))
}

/// Claim files this process may open beside those it has open, where a
/// process may have only so many files open: at most half of them, less a
/// reserve. The file of a chunk stays open until its last candidate is
/// published, which with every callee before its callers can be long after
/// its first, so the files are counted and not the candidates.
///
/// The usual limits of 1,024 files on Linux and 256 on macOS are what a
/// process starts with, not the most it may have. Where they do not hold
/// `wanted` more claim files, the process raises its own: a run that claims
/// a few thousand candidates at a time analyzes most callees again for their
/// callers.
#[cfg_attr(not(unix), allow(unused_variables))]
fn free_claim_files(wanted: usize) -> Option<usize> {
    #[cfg(unix)]
    {
        let open = super::OPEN_CLAIM_FILES.load(Ordering::Relaxed);
        let descriptors = crate::isolation::os_limits::raise_open_file_limit(descriptors_for(
            open.saturating_add(wanted),
        ) as u64)
        .map_or(256, |limit| usize::try_from(limit).unwrap_or(usize::MAX));
        Some(free_of(descriptors, open, wanted))
    }
    #[cfg(not(unix))]
    None
}

/// The descriptors of a process that may have `claim_files` claim files open.
#[cfg_attr(not(unix), allow(dead_code))]
fn descriptors_for(claim_files: usize) -> usize {
    claim_files.saturating_mul(2).saturating_add(256)
}

/// [`free_claim_files`] of a process that may have `descriptors` files open
/// and has `open` claim files. Less than the `wanted` ones and than an eighth
/// of all is as none, so that a run does not scan for candidates with each
/// chunk that is done.
#[cfg_attr(not(unix), allow(dead_code))]
fn free_of(descriptors: usize, open: usize, wanted: usize) -> usize {
    let most = descriptors.saturating_sub(256) / 2;
    let free = most.saturating_sub(open);
    if free < wanted && free < most.div_ceil(8) {
        0
    } else {
        free
    }
}

/// The queued job to analyze next, recorded as started in `order`.
fn take_callee_first(
    queue: &mut VecDeque<Job>,
    order: Option<&crate::decompile::return_uses::CallOrder>,
) -> Option<Job> {
    let job = queue.pop_front()?;
    if let Some(order) = order {
        order.start(job.index);
    }
    Some(job)
}

/// The thread of a worker. Whoever waits for the workers may be the last owner
/// of the pool, and what the pool owns ends with it: the journals of the running
/// analyses are locked files. So a worker is counted out after all it owns is
/// gone.
fn worker_thread(pool: Arc<Pool>, events: mpsc::Sender<Event>) {
    let mut exit = WorkerExit {
        workers: Arc::clone(&pool.workers),
        abandoned: false,
    };
    worker(pool, events, &mut exit);
}

fn worker(pool: Arc<Pool>, events: mpsc::Sender<Event>, exit: &mut WorkerExit) {
    let mut image: Option<Image> = None;
    // Candidates this worker analyzed.
    let mut finished = 0_usize;
    loop {
        let job = {
            let mut queue = lock(&pool.queue);
            loop {
                if pool.shutdown.load(Ordering::SeqCst) {
                    return;
                }
                if let Some(job) =
                    take_callee_first(&mut queue, pool.callee_names.known_call_order())
                {
                    // The coordinator releases a queued job only under this lock.
                    let _ = job.state.started.set(Instant::now());
                    break job;
                }
                queue = pool
                    .ready
                    .wait(queue)
                    .unwrap_or_else(|error| error.into_inner());
            }
        };
        let state = &job.state;
        let opened = match &image {
            Some(opened) => opened,
            // Opening and index sharing are isolated too: a worker that
            // unwound here would leave its job claimed and never reported.
            None => match sweep_results::isolate(|| pool.context.open_attached(&*pool.open_image))
                .unwrap_or_else(|diagnostic| Err(anyhow::anyhow!(diagnostic)))
            {
                Ok(opened) => image.insert(opened),
                Err(error) => {
                    // The deadline clock runs while the image opens, so the
                    // coordinator may already have abandoned this worker.
                    exit.abandoned = state
                        .phase
                        .compare_exchange(RUNNING, FINISHED, Ordering::SeqCst, Ordering::SeqCst)
                        .is_err();
                    let _ = events.send(Event::ImageUnavailable(format!("{error:#}")));
                    return;
                }
            },
        };
        // The coordinator writes these packs to the container of the batch
        // that publishes this candidate's row.
        let mut packs = StagedPacks::new();
        let mut fresh = None;
        let token = CancelToken::with_flag(Arc::clone(&state.cancel));
        let outcome = cancel::with_ambient(Some(token.id()), || {
            pool.context.analyze(
                opened,
                job.index,
                job.candidate,
                &|| state.phase.load(Ordering::SeqCst) == ABANDONED,
                pool.containers.then_some(&mut packs),
                pool.fresh_export
                    .load(Ordering::Relaxed)
                    .then_some(&mut fresh),
                Some(&pool.callee_names),
            )
        });
        drop(token);
        // Known once a candidate has read the image's callee names, for a
        // sweep whose own runs can answer signature reads
        // (`signature_fork_profile`).
        let _ = pool.callee_names.call_order(opened, &pool.entries, || {
            super::signature_fork_matches_read(
                opened,
                pool.context.analysis_profile,
                pool.context.semantic_profile,
            )
        });
        finished += 1;
        if pool.entries_ascending && finished.is_multiple_of(FORGET_SIGNATURES_EVERY) {
            pool.callee_names
                .forget_settled_signatures(opened, &pool.entries);
        }
        if matches!(outcome, CandidateOutcome::Panicked(_)) {
            // The panic may have poisoned a lock owned by the image.
            image = None;
        }
        if state
            .phase
            .compare_exchange(RUNNING, FINISHED, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            // The coordinator recorded the deadline and replaced this worker.
            exit.abandoned = true;
            return;
        }
        pool.inbox_staged
            .fetch_add(staged_bytes(&packs), Ordering::Relaxed);
        if events
            .send(Event::Done(job.index, outcome, packs, fresh))
            .is_err()
        {
            return;
        }
    }
}

/// Stops the pool when the coordinator returns or unwinds.
struct PoolShutdown {
    pool: Arc<Pool>,
    wait: Option<Duration>,
}

impl Drop for PoolShutdown {
    fn drop(&mut self) {
        self.pool.shutdown.store(true, Ordering::SeqCst);
        // Take the queue lock so no worker misses the flag before it waits.
        drop(lock(&self.pool.queue));
        self.pool.ready.notify_all();
        let deadline = self.wait.map(|wait| Instant::now() + wait);
        let workers = &self.pool.workers;
        let mut live = lock(&workers.live);
        while *live > 0 {
            live = match deadline {
                None => workers
                    .exited
                    .wait(live)
                    .unwrap_or_else(|error| error.into_inner()),
                Some(deadline) => {
                    let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                        break;
                    };
                    workers
                        .exited
                        .wait_timeout(live, left)
                        .unwrap_or_else(|error| error.into_inner())
                        .0
                }
            };
        }
    }
}

struct Held<'a> {
    claim: Claim,
    // Dropped after the claim file, releasing the in-process reservation last.
    _reservation: ClaimReservation<'a>,
}

struct InFlight<'a> {
    held: Held<'a>,
    state: Arc<JobState>,
}

/// Candidates a run holds claimed and has not handed to a worker yet, kept
/// compactly: a run that claims a whole sweep to take every callee before
/// its callers (`queue_callee_first`) holds one index per candidate here,
/// not a job and a claim, and hands the workers a few at a time
/// ([`BACKLOG_FEED`]), in the call order once it is known.
struct Backlog<'a> {
    /// The candidates in the order they are handed out: as claimed, by
    /// index, until the call order is known.
    indexes: VecDeque<u32>,
    /// The exclusive chunk locks the candidates are held under, by chunk,
    /// with how many of the candidates each holds.
    chunks: HashMap<usize, (Arc<super::ChunkLock>, u32)>,
    /// The claims of candidates that hold more than an exclusive chunk lock
    /// (a claim file of their own).
    own: HashMap<u32, Claim>,
    /// The in-process reservations of the run, which each candidate here
    /// keeps.
    reservations: Option<&'a Mutex<Vec<bool>>>,
    /// Whether `indexes` are in the call order: none was pushed since they
    /// were last sorted.
    sorted: bool,
}

/// Candidates a worker analyzes between two passes that forget the callee
/// signatures no caller still to be analyzed asks for
/// (`SweepCalleeNames::forget_settled_signatures`).
const FORGET_SIGNATURES_EVERY: usize = 64;
/// Extra jobs to queue between publications.
const BACKLOG_FEED: usize = 4;
/// While the coordinator is writing and syncing a group it cannot refill
/// the queue. Give the workers up to two batches of already claimed work
/// at that point. The rest stays in the compact backlog.
const PUBLICATION_FEED: usize = 2 * MAX_SWEEP_SLICE_CANDIDATES;
/// Candidates one claim takes at most while the run claims a whole sweep:
/// claims of a few thousand at a time keep the list of claims taken short.
const MAX_CLAIM_BATCH: usize = 4096;

impl<'a> Backlog<'a> {
    fn new() -> Self {
        Self {
            indexes: VecDeque::new(),
            chunks: HashMap::new(),
            own: HashMap::new(),
            reservations: None,
            sorted: false,
        }
    }

    fn len(&self) -> usize {
        self.indexes.len()
    }

    /// Room for `additional` more candidates, and no more.
    fn reserve_exact(&mut self, additional: usize) {
        self.indexes.reserve_exact(additional);
    }

    fn is_empty(&self) -> bool {
        self.indexes.is_empty()
    }

    /// Hold `held`, the claim of the candidate at `index`.
    fn push(&mut self, index: usize, held: Held<'a>) {
        let Held {
            claim,
            _reservation: reservation,
        } = held;
        let reservations = *self.reservations.get_or_insert(reservation.claims);
        debug_assert!(std::ptr::eq(reservations, reservation.claims));
        debug_assert_eq!(reservation.index, index);
        // The reservation stays taken: `pop` and `release` give it back.
        std::mem::forget(reservation);
        let at = u32::try_from(index).expect("sweep candidate indexes fit 32 bits");
        let mut claim = claim;
        let shared = claim.file.is_none()
            && claim.chunk.as_ref().is_some_and(|chunk| {
                chunk.exclusive
                    && chunk.chunk == index / CLAIM_CHUNK
                    && self
                        .chunks
                        .get(&chunk.chunk)
                        .is_none_or(|(held, _)| Arc::ptr_eq(held, chunk))
            });
        if shared {
            // Taken out of the claim, which then marks nothing unpublished
            // when dropped: the backlog still holds the candidate.
            let chunk = claim.chunk.take().expect("an exclusive claim's chunk");
            drop(claim);
            self.chunks
                .entry(chunk.chunk)
                .or_insert_with(|| (Arc::clone(&chunk), 0))
                .1 += 1;
        } else {
            self.own.insert(at, claim);
        }
        self.indexes.push_back(at);
        self.sorted = false;
    }

    /// Put the candidates in `order`, callee first, when it is known and
    /// they are not in it yet. The candidates of the claims before are: the
    /// sort is one that merges them with the new ones, as a run that claims
    /// a large sweep a few thousand candidates at a time comes here with
    /// each claim.
    fn sort(&mut self, order: Option<&crate::decompile::return_uses::CallOrder>) {
        if let Some(order) = order
            && !self.sorted
        {
            self.indexes
                .make_contiguous()
                .sort_by_key(|&index| (order.rank(index as usize), index));
            self.sorted = true;
        }
    }

    /// The next candidate and its claim.
    fn pop(&mut self) -> Option<(usize, Held<'a>)> {
        let at = self.indexes.pop_front()?;
        let index = at as usize;
        let claim = match self.own.remove(&at) {
            Some(claim) => claim,
            None => {
                let chunk = index / CLAIM_CHUNK;
                let held = self
                    .chunks
                    .get_mut(&chunk)
                    .expect("a held candidate's chunk lock is held");
                held.1 -= 1;
                let lock = if held.1 == 0 {
                    self.chunks.remove(&chunk).expect("present").0
                } else {
                    Arc::clone(&held.0)
                };
                Claim {
                    file: None,
                    chunk: Some(lock),
                }
            }
        };
        let reservation = ClaimReservation {
            claims: self
                .reservations
                .expect("a held candidate has a reservation"),
            index,
        };
        Some((
            index,
            Held {
                claim,
                _reservation: reservation,
            },
        ))
    }

    /// Give back every candidate held: their claims and reservations are
    /// released as a dropped [`Held`] releases them.
    fn release(&mut self) {
        while let Some((_, held)) = self.pop() {
            drop(held);
        }
    }
}

impl Drop for Backlog<'_> {
    fn drop(&mut self) {
        self.release();
    }
}

type ReadyRow<'a> = (SweepResult, Held<'a>, StagedPacks, Option<FreshText>);
type PublicationGroup<'a> = Vec<(usize, ReadyRow<'a>)>;
type PublishedRows = Vec<(usize, SweepResultStatus)>;

struct PublicationRows<'a> {
    rows: Vec<(usize, SweepResult)>,
    claims: Vec<Held<'a>>,
    fresh: Vec<Option<FreshText>>,
}

/// The preparer has dropped all pack buffers. Result files stay private
/// until the publisher links them. Only the latter may release the claims.
struct PreparedPublication<'a> {
    owned: PublicationRows<'a>,
    staged_results: VecDeque<sweep_results::StagedBatch>,
    linked: usize,
    digest: Option<ExportPackDigest>,
}

struct PublicationPipeline<'scope, 'run> {
    submit: Vec<mpsc::SyncSender<PublicationGroup<'run>>>,
    next_preparer: usize,
    receipts: mpsc::Receiver<Result<PublishedRows>>,
    writer: thread::ScopedJoinHandle<'scope, Option<StagedPseudocodeExport>>,
    queued: usize,
    pending: BTreeSet<usize>,
}

impl PublicationPipeline<'_, '_> {
    fn ready(&self) -> bool {
        self.queued < MAX_QUEUED_PUBLICATIONS
    }
}

/// The publisher must consume the logical group prefix even when the
/// preparers finish out of order. A later completion stays in its own bounded
/// lane while the earlier one is still running.
fn receive_in_order<T>(
    lanes: &[mpsc::Receiver<T>],
    next: &mut usize,
    receive: impl FnOnce(&mpsc::Receiver<T>) -> Option<T>,
) -> Option<T> {
    let ready = receive(&lanes[*next])?;
    *next = (*next + 1) % lanes.len();
    Some(ready)
}

impl SweepRunner {
    /// Run to completion using the verified snapshot for this sweep.
    pub fn run_to_completion_from_store(
        &self,
        options: &SweepRunOptions,
        on_progress: &mut dyn FnMut(&SweepRunUpdate),
    ) -> Result<SweepRunReport> {
        self.run_from_store(options, on_progress, &mut None, None)
    }

    /// Try staging fresh text while sweeping, preserving the regular
    /// checked export as the fallback for any incomplete or mixed archive.
    pub fn run_to_completion_with_export(
        &self,
        options: &SweepRunOptions,
        on_progress: &mut dyn FnMut(&SweepRunUpdate),
        output: &Path,
    ) -> Result<(SweepRunReport, Option<StagedPseudocodeExport>)> {
        self.run_with_export_target(
            options,
            on_progress,
            super::export::ExportTarget::File(output),
            None,
        )
    }

    /// Why [`SweepRunner::run_to_completion_with_export`] gave no archive for
    /// a sweep it finished. The rows are in the store all the same.
    pub fn export_lost(&self) -> Option<&str> {
        self.export_lost.get().map(String::as_str)
    }

    /// Write the export of this run no further. The first reason counts.
    fn lose_export(&self, export: &mut Option<StagedPseudocodeExport>, reason: &str) {
        if export.take().is_some() {
            let _ = self.export_lost.set(reason.to_owned());
        }
    }

    /// Note the batch that holds rows of the export, which its publication
    /// checks.
    pub(super) fn record_exported_batch(
        &self,
        export: &mut Option<StagedPseudocodeExport>,
        batch: &sweep_results::StagedBatch,
    ) {
        if let Err(error) = StagedPseudocodeExport::record_batch(export, batch) {
            self.lose_export(export, &format!("{error:#}"));
        }
    }

    pub(crate) fn run_to_completion_with_retained_export(
        &self,
        options: &SweepRunOptions,
        capture: Option<CapturedDraftSnapshot>,
    ) -> Result<(SweepRunReport, Option<StagedPseudocodeExport>)> {
        ensure!(
            crate::capsule::owns_draft_store(&self.root),
            "retained export requires an owned private capsule draft"
        );
        let capture = capture.filter(|capture| {
            capture.snapshot().binary_id == self.summary.binary_id
                && capture.snapshot().path.starts_with(&self.root)
                && crate::capsule::owns_compact_memory_store(&self.root)
        });
        self.run_with_export_target(
            options,
            &mut |_| {},
            super::export::ExportTarget::Retained,
            capture,
        )
    }

    fn run_with_export_target(
        &self,
        options: &SweepRunOptions,
        on_progress: &mut dyn FnMut(&SweepRunUpdate),
        target: super::export::ExportTarget<'_>,
        capture: Option<CapturedDraftSnapshot>,
    ) -> Result<(SweepRunReport, Option<StagedPseudocodeExport>)> {
        let mut export = self
            .export_plan
            .as_ref()
            .filter(|_| self.containers)
            .and_then(|plan| {
                let pack_dir =
                    crate::batch_pack::directory(&self.root, &self.summary.binary_id).ok()?;
                let function =
                    crate::store::function_dir(&self.root, &self.summary.binary_id, 0).ok()?;
                StagedPseudocodeExport::open(
                    target,
                    &self.root,
                    self.directory.clone(),
                    plan.clone(),
                    pack_dir,
                    function.parent()?.to_owned(),
                )
                .map_err(|error| {
                    let _ = self.export_lost.set(format!("{error:#}"));
                })
                .ok()
            });
        let report = self.run_from_store(options, on_progress, &mut export, capture)?;
        if let Some(written) = export.as_ref().map(|archive| archive.next_index)
            && (report.stop_reason != SweepStopReason::Finished || written != self.addresses.len())
        {
            self.lose_export(
                &mut export,
                &format!(
                    "this run wrote {written} of {} rows; another run stored the rest or the run \
                     stopped",
                    self.addresses.len()
                ),
            );
        }
        Ok((report, export))
    }

    fn run_from_store(
        &self,
        options: &SweepRunOptions,
        on_progress: &mut dyn FnMut(&SweepRunUpdate),
        export: &mut Option<StagedPseudocodeExport>,
        capture: Option<CapturedDraftSnapshot>,
    ) -> Result<SweepRunReport> {
        let store = self.root.clone();
        let binary = self.summary.binary_id.clone();
        let input = SweepImageInput::for_workers(options.pool_workers());
        self.run_to_completion_inner(
            options,
            move || match &capture {
                Some(capture) => capture.open_image(),
                None => input.open(&store, &binary, || open_snapshot(&store, &binary)),
            },
            on_progress,
            export,
        )
    }

    /// Run this sweep until every candidate has a durable result row, or
    /// until a caller bound in `options` is reached.
    ///
    /// The calling thread claims candidates and schedules result publication
    /// with the same protocol as [`SweepRunner::run`], so other threads and
    /// processes may run slices or their own run on the same sweep. Analysis
    /// runs on `options.workers` threads; `open_image` is called once per
    /// worker, and again after a panic, and must return the verified image of
    /// this sweep's binary. Result rows and artifact IDs do not depend on the
    /// worker count; only the grouping of rows into batch files does.
    ///
    /// Failure handling per candidate:
    /// - A panic is recorded as a failed row (`panic: <message> at
    ///   <location>`), and the worker reopens its image.
    /// - A transient store or I/O error records nothing. The claim is kept
    ///   and the candidate is retried with backoff. After
    ///   [`MAX_TRANSIENT_ATTEMPTS`] attempts, counted across runs and
    ///   processes, a failed row starting with `retries_exhausted: ` is
    ///   recorded. Many consecutive transient errors end the run with an
    ///   error and record nothing, because the store itself is unavailable.
    /// - Where no more files can be opened, which another sweep of the
    ///   process may hold, the candidate waits as after a transient error,
    ///   but no attempt is counted. As many such errors in a row as end a run
    ///   above end this one too.
    /// - With `candidate_deadline`, a candidate still running at its
    ///   deadline is recorded as failed (`deadline: ...`). Analysis has no
    ///   cancellation points inside its graph, SSA, and rendering stages, so
    ///   the worker thread is abandoned rather than stopped: it skips the
    ///   remaining stages at the next stage boundary, its result is
    ///   discarded, and a replacement worker is started while fewer than
    ///   `max(workers, 4)` abandoned analyses are still running. Beyond
    ///   that the run returns `stalled` once no worker is left.
    ///
    /// `on_progress` is called on the calling thread at most once per
    /// `progress_interval` after a publication, and once before returning.
    /// On every return, including errors and cancellation, unpublished
    /// claims are released and the store can be resumed by any slice or run.
    pub fn run_to_completion(
        &self,
        options: &SweepRunOptions,
        open_image: impl Fn() -> Result<Image> + Send + Sync + 'static,
        on_progress: &mut dyn FnMut(&SweepRunUpdate),
    ) -> Result<SweepRunReport> {
        self.run_to_completion_inner(options, open_image, on_progress, &mut None)
    }

    fn run_to_completion_inner(
        &self,
        options: &SweepRunOptions,
        open_image: impl Fn() -> Result<Image> + Send + Sync + 'static,
        on_progress: &mut dyn FnMut(&SweepRunUpdate),
        export: &mut Option<StagedPseudocodeExport>,
    ) -> Result<SweepRunReport> {
        let workers = options.pool_workers();
        // Reserve the extra thread for fresh plans with at least two full
        // publication groups and another group to overlap their work.
        let pipeline = export.is_some()
            && self.batched
            && self.context.analysis_profile.recovers_function_bounds()
            && options.max_candidates.is_none()
            && workers > 1
            && self.addresses.len() > 2 * MAX_PACK_GROUP_BATCHES * MAX_SWEEP_SLICE_CANDIDATES;
        if pipeline {
            thread::scope(|scope| {
                self.run_to_completion_scoped(
                    options,
                    open_image,
                    on_progress,
                    export,
                    Some(scope),
                    workers,
                )
            })
        } else {
            self.run_to_completion_scoped(options, open_image, on_progress, export, None, workers)
        }
        .map_err(sweep_results::explain_open_files)
    }

    fn run_to_completion_scoped<'scope, 'run: 'scope>(
        &'run self,
        options: &SweepRunOptions,
        open_image: impl Fn() -> Result<Image> + Send + Sync + 'static,
        on_progress: &mut dyn FnMut(&SweepRunUpdate),
        export: &mut Option<StagedPseudocodeExport>,
        scope: Option<&'scope thread::Scope<'scope, 'run>>,
        workers: usize,
    ) -> Result<SweepRunReport> {
        ensure!(
            self.writable,
            "legacy sweep is read-only; prepare a sweep with the current analysis profile"
        );
        ensure!(
            options.max_candidates != Some(0),
            "sweep candidate budget must be at least 1"
        );
        ensure!(
            options
                .candidate_deadline
                .is_none_or(|limit| !limit.is_zero()),
            "per-candidate deadline must be greater than zero"
        );
        if self.synced_plan_path.get().is_none() {
            sync_sweep_plan(&self.root, &self.directory)?;
            let _ = self.synced_plan_path.set(());
        }
        self.recover_in_flight()?;
        let started = Instant::now();
        let results = self.directory.join("results");
        let count = self.addresses.len();
        // Candidates to keep claimed. Claims are taken once at most half of
        // them are left, two claim chunks at a time or more, so a claim
        // (one results scan, one lock per chunk) is shared by many
        // candidates.
        let claimed_target = (4 * workers).max(4 * CLAIM_CHUNK);
        // Once the image's call order is known, a sweep large enough keeps
        // every candidate claimed, as far as its descriptors allow, so that
        // its workers take each callee before its callers
        // (`queue_callee_first`). Chunked claims hold one lock per chunk.
        let target = |pool: &Pool, held: usize| {
            if !self.chunked_claims() || pool.callee_names.known_call_order().is_none() {
                return claimed_target;
            }
            callee_first_window(self.addresses.len(), held, free_claim_files)
                .map_or(claimed_target, |window| claimed_target.max(window))
        };
        // Claims are taken once at most half of the target is held; a run
        // that claims the whole sweep claims the rest as soon as it can, so
        // that its workers take each callee before its callers.
        let wanted = |pool: &Pool, held: usize| {
            let target = target(pool, held);
            let below = if target > claimed_target {
                target - 1
            } else {
                target / 2
            };
            if held <= below { target - held } else { 0 }
        };
        let cancelled = || {
            options
                .cancel
                .as_ref()
                .is_some_and(|flag| flag.load(Ordering::SeqCst))
        };

        // Claims are declared before the pool so that workers stop first.
        let mut completed = Vec::new();
        let mut in_flight: HashMap<usize, InFlight<'_>> = HashMap::new();
        // Claimed candidates not handed to a worker yet.
        let mut backlog = Backlog::new();
        let mut waiting: Vec<(Instant, usize, Held<'_>)> = Vec::new();
        let mut ready: BTreeMap<usize, ReadyRow<'_>> = BTreeMap::new();
        // Bytes of the packs staged in `ready`.
        let mut ready_bytes = 0_usize;
        let use_pipeline = scope.is_some();
        // Retained publication requires a complete roster. Keep ordinary
        // publication for every prefix.
        let bulk_group_rows = MAX_PACK_GROUP_BATCHES * MAX_SWEEP_SLICE_CANDIDATES;
        let multiple_bulk_groups = count > bulk_group_rows;
        let bulk_writer = if !use_pipeline
            && count <= 2 * bulk_group_rows
            && self.context.no_published_candidates
            && self.context.analysis_profile.recovers_function_bounds()
            && options.max_candidates.is_none()
            && options.time_budget.is_none()
            && options.cancel.is_none()
            && export
                .as_ref()
                .is_some_and(StagedPseudocodeExport::wants_private_bulk)
        {
            crate::capsule::compact_bulk_writer(&self.root, multiple_bulk_groups)
        } else {
            None
        };
        let private_bulk = bulk_writer.is_some();
        let mut stage_prefix_early = workers > 1
            && matches!(
                bulk_writer,
                Some(crate::capsule::CompactBulkWriter::EarlyPrefix)
            );
        let mut private_prefix = None;
        let mut bulk_published = false;

        let pool = Arc::new(Pool {
            queue: Mutex::new(VecDeque::new()),
            entries: self.addresses.iter().map(|&(entry, _)| entry).collect(),
            entries_ascending: self.addresses.windows(2).all(|pair| pair[0].0 < pair[1].0),
            ready: Condvar::new(),
            shutdown: AtomicBool::new(false),
            context: Arc::clone(&self.context),
            callee_names: SweepCalleeNames::default(),
            containers: self.containers,
            fresh_export: AtomicBool::new(export.is_some()),
            open_image: Box::new(open_image),
            workers: Arc::new(WorkerCount {
                #[cfg(test)]
                linger: WORKER_LINGER.with(std::cell::Cell::get),
                ..WorkerCount::default()
            }),
            inbox_staged: AtomicUsize::new(0),
        });
        let (events, inbox) = mpsc::channel();
        // On error, signal shutdown before dropping the publication sender so
        // the writer does not start an additional queued group.
        let mut pipeline: Option<PublicationPipeline<'_, '_>> = None;
        let shutdown = PoolShutdown {
            pool: Arc::clone(&pool),
            wait: options.candidate_deadline,
        };
        let spawn = |pool: &Arc<Pool>| -> Result<()> {
            let (shared, sender) = (Arc::clone(pool), events.clone());
            *lock(&pool.workers.live) += 1;
            let spawned = thread::Builder::new()
                .name("zword-sweep".to_owned())
                .spawn(move || worker_thread(shared, sender));
            if spawned.is_err() {
                *lock(&pool.workers.live) -= 1;
            }
            spawned.map(drop).context("starting a sweep worker")
        };

        let mut report = SweepRunReport {
            progress: self.summary.clone(),
            stop_reason: SweepStopReason::Finished,
            workers,
            published: 0,
            panicked: 0,
            deadline_expired: 0,
            transient_retries: 0,
            retries_exhausted: 0,
            abandoned_workers: 0,
            elapsed_ms: 0,
        };
        let mut stop = None;
        let mut claimed = 0_usize;
        let mut nothing_left = false;
        let mut next_claim = started;
        let mut foreign_since: Option<(Instant, usize)> = None;
        let mut consecutive_transient = 0_usize;
        let mut consecutive_out_of_files = 0_usize;
        let mut last_flush = started;
        let mut last_update: Option<Instant> = None;
        // Worker threads to keep alive; zero until the first claim.
        let mut pool_size = 0;

        loop {
            let now = Instant::now();
            let prior_published = report.published;
            if let Some(pipeline) = &mut pipeline {
                loop {
                    let rows = match pipeline.receipts.try_recv() {
                        Ok(receipt) => receipt?,
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) if pipeline.queued == 0 => break,
                        Err(TryRecvError::Disconnected) => bail!("sweep publisher disconnected"),
                    };
                    pipeline.queued -= 1;
                    report.published += rows.len();
                    for (index, status) in rows {
                        pipeline.pending.remove(&index);
                        completed[index] = Some(status);
                    }
                }
            }
            if stop.is_none() {
                if cancelled() {
                    stop = Some(SweepStopReason::Cancelled);
                } else if options
                    .time_budget
                    .is_some_and(|budget| now.duration_since(started) >= budget)
                {
                    stop = Some(SweepStopReason::TimeBudget);
                }
            }
            if stop.is_some() {
                // Release what no worker has started. Running candidates finish.
                for job in lock(&pool.queue).drain(..) {
                    in_flight.remove(&job.index);
                }
                backlog.release();
                waiting.clear();
            } else {
                // Retry candidates whose backoff has passed.
                let mut index = 0;
                while index < waiting.len() {
                    if waiting[index].0 > now {
                        index += 1;
                        continue;
                    }
                    let (_, candidate, held) = waiting.swap_remove(index);
                    self.dispatch(&pool, &mut in_flight, candidate, held);
                }
                let budget_left = options
                    .max_candidates
                    .map_or(usize::MAX, |budget| budget.saturating_sub(claimed));
                if budget_left == 0 {
                    if in_flight.is_empty() && waiting.is_empty() {
                        stop = Some(SweepStopReason::CandidateBudget);
                    }
                } else if !nothing_left
                    && now >= next_claim
                    && (!use_pipeline
                        || ready.len() < MAX_PACK_GROUP_BATCHES * MAX_SWEEP_SLICE_CANDIDATES)
                    && (private_bulk
                        || ready_bytes + pool.inbox_staged.load(Ordering::Relaxed)
                            < pending_staged_bytes())
                    && let want @ 1.. = wanted(&pool, in_flight.len() + backlog.len())
                {
                    let want = want
                        .min(budget_left)
                        .min(MAX_CLAIM_BATCH.max(claimed_target));
                    // Without a candidate budget, claim chunks are claimed
                    // whole.
                    let whole = options.max_candidates.is_none();
                    let claims = self.claim_pending(want, &mut completed, whole)?;
                    let publishing = pipeline.as_ref().map_or(0, |pipeline| {
                        pipeline
                            .pending
                            .iter()
                            .filter(|&&index| completed[index].is_none())
                            .count()
                    });
                    let held_here =
                        in_flight.len() + backlog.len() + waiting.len() + ready.len() + publishing;
                    let pending = completed.iter().filter(|status| status.is_none()).count();
                    if claims.len() < want {
                        // Either everything is done or other owners hold the rest.
                        next_claim = now + POLL_INTERVAL;
                        let foreign = pending.saturating_sub(held_here + claims.len());
                        if foreign == 0 {
                            nothing_left = true;
                            foreign_since = None;
                        } else if foreign_since.is_none_or(|(_, before)| before != pending) {
                            foreign_since = Some((now, pending));
                        }
                    } else {
                        foreign_since = None;
                    }
                    if !claims.is_empty() && pool_size == 0 {
                        pool_size = workers.min(pending);
                        for _ in 0..pool_size {
                            spawn(&pool)?;
                        }
                    }
                    claimed += claims.len();
                    backlog.reserve_exact(claims.len());
                    for (claim, reservation) in claims {
                        let index = reservation.index;
                        let held = Held {
                            claim,
                            _reservation: reservation,
                        };
                        backlog.push(index, held);
                    }
                }
                // Hand the workers the next candidates, callee first once
                // the call order is known.
                let order = pool.callee_names.known_call_order();
                backlog.sort(order);
                let mut feed = pool_size.max(1) + BACKLOG_FEED;
                // A full synchronous sweep is about to publish a group by
                // row count or by size. A pipelined export has its own
                // publisher and a private bulk export waits for all rows.
                // Keep the shorter queue for cancellable runs so a stop
                // during publication leaves fewer jobs to finish.
                if !use_pipeline
                    && !private_bulk
                    && options.cancel.is_none()
                    && options.max_candidates.is_none()
                    && (ready.len() >= bulk_group_rows
                        || ready.len() >= MAX_SWEEP_SLICE_CANDIDATES
                            && ready_bytes >= group_staged_bytes())
                {
                    feed = feed.max(PUBLICATION_FEED);
                }
                // As claims are, the candidates handed out are bounded by the
                // rows and packs waiting for publication.
                let publication_open = (!use_pipeline
                    || ready.len() < MAX_PACK_GROUP_BATCHES * MAX_SWEEP_SLICE_CANDIDATES)
                    && (private_bulk
                        || ready_bytes + pool.inbox_staged.load(Ordering::Relaxed)
                            < pending_staged_bytes());
                let mut fed = false;
                while publication_open
                    && in_flight.len() < feed
                    && let Some((index, held)) = backlog.pop()
                {
                    self.dispatch(&pool, &mut in_flight, index, held);
                    fed = true;
                }
                if fed || order.is_some() {
                    queue_callee_first(&pool);
                }
            }

            // Record expired deadlines and keep the pool at strength.
            if let Some(limit) = options.candidate_deadline {
                let expired: Vec<usize> = in_flight
                    .iter()
                    .filter(|(_, job)| {
                        job.state
                            .started
                            .get()
                            .is_some_and(|start| now.duration_since(*start) >= limit)
                    })
                    .map(|(index, _)| *index)
                    .collect();
                for index in expired {
                    let job = &in_flight[&index];
                    // Count the abandonment before the worker can observe it.
                    pool.workers
                        .abandoned_running
                        .fetch_add(1, Ordering::SeqCst);
                    if job
                        .state
                        .phase
                        .compare_exchange(RUNNING, ABANDONED, Ordering::SeqCst, Ordering::SeqCst)
                        .is_err()
                    {
                        // The worker finished first; its result is in the inbox.
                        pool.workers
                            .abandoned_running
                            .fetch_sub(1, Ordering::SeqCst);
                        continue;
                    }
                    // Stop the pipeline at its next stage boundary.
                    job.state.cancel.store(true, Ordering::SeqCst);
                    *lock(&pool.workers.live) -= 1;
                    if let Some(job) = in_flight.remove(&index) {
                        let row = SweepResult::failed(
                            self.addresses[index].0,
                            sweep_results::deadline_diagnostic(limit),
                        );
                        ready.insert(index, (row, job.held, StagedPacks::new(), None));
                        report.deadline_expired += 1;
                    }
                }
            }
            if pool_size != 0 && stop.is_none() {
                while *lock(&pool.workers.live) < pool_size
                    && pool.workers.abandoned_running.load(Ordering::SeqCst)
                        < workers.max(MIN_ABANDONED_ANALYSES)
                {
                    spawn(&pool)?;
                }
                if *lock(&pool.workers.live) == 0 {
                    stop = Some(SweepStopReason::Stalled);
                    continue;
                }
            }

            // Full runs can share a pack and directory barrier across
            // several batches. Bounded runs group at most two batches.
            // Claim and result files keep the existing concurrent protocol.
            let group_batches = if options.max_candidates.is_none() {
                MAX_PACK_GROUP_BATCHES
            } else {
                2
            };
            let grouped_limit = group_batches * MAX_SWEEP_SLICE_CANDIDATES;
            let container_rows = if self.containers
                && (options.max_candidates.is_none()
                    || nothing_left
                        && ready.len() + in_flight.len() + backlog.len() + waiting.len()
                            <= grouped_limit)
            {
                grouped_limit
            } else {
                MAX_SWEEP_SLICE_CANDIDATES
            };
            // Publish full groups at once and partial ones when work pauses.
            let idle = in_flight.is_empty();
            if private_bulk
                && idle
                && waiting.is_empty()
                && nothing_left
                && stop.is_none()
                && report.published == 0
                && report.transient_retries == 0
                && ready.len() == count
                && export.is_some()
                && ready
                    .iter()
                    .enumerate()
                    .all(|(index, (&at, (row, _, packs, text)))| {
                        at == index
                            && row.address == self.addresses[index].0
                            && text.as_ref().is_some_and(|text| text.is_buffered())
                            && private_pack_pair(row, packs)
                    })
                && self.scan_statuses(&results)?.iter().all(Option::is_none)
            {
                let archive = export
                    .as_mut()
                    .expect("private bulk requires an ordered export");
                self.publish_private_bulk(
                    &results,
                    std::mem::take(&mut ready).into_iter(),
                    archive,
                    private_prefix.take().transpose()?,
                    |index, status| completed[index] = Some(status),
                )?;
                report.published = count;
                bulk_published = true;
                break;
            }
            // The multi-group producer needs the complete ordered roster.
            // Once workers stop or eligibility is lost, publish normally.
            let collecting_private_bulk = private_bulk
                && multiple_bulk_groups
                && !idle
                && stop.is_none()
                && report.published == 0
                && report.transient_retries == 0
                && report.retries_exhausted == 0
                && report.panicked == 0
                && report.deadline_expired == 0;
            if stage_prefix_early
                && collecting_private_bulk
                && nothing_left
                && ready.keys().nth(bulk_group_rows - 1) == Some(&(bulk_group_rows - 1))
            {
                stage_prefix_early = false;
                let prefix = ready.iter().take(bulk_group_rows);
                if in_flight
                    .values()
                    .any(|job| job.state.phase.load(Ordering::Relaxed) == RUNNING)
                    && prefix.clone().all(|(&index, (row, _, packs, text))| {
                        row.address == self.addresses[index].0
                            && text.as_ref().is_some_and(|text| text.is_buffered())
                            && private_pack_pair(row, packs)
                    })
                {
                    // Keep both the original staging and its claims. Only a
                    // fully eligible sweep may use this pack or surface its error.
                    private_prefix = Some(
                        self.stage_private_prefix(prefix.flat_map(|(_, (_, _, packs, _))| packs)),
                    );
                }
            }
            if !collecting_private_bulk {
                private_prefix = None;
            }
            while !collecting_private_bulk
                && pipeline.as_ref().is_none_or(PublicationPipeline::ready)
            {
                let capacity = if ready.len() >= container_rows
                    || !ready.is_empty()
                        && (idle
                            || stop.is_some()
                            || last_flush.elapsed() >= options.progress_interval)
                {
                    container_rows.min(ready.len())
                } else if ready_bytes >= group_staged_bytes()
                    && ready.len() >= MAX_SWEEP_SLICE_CANDIDATES
                {
                    // The rows waiting for their group hold enough staged
                    // packs: publish the whole batches among them now.
                    ready.len() - ready.len() % MAX_SWEEP_SLICE_CANDIDATES
                } else {
                    break;
                };
                ready_bytes -= ready
                    .values()
                    .take(capacity)
                    .map(|(_, _, packs, _)| staged_bytes(packs))
                    .sum::<usize>();
                let group = (0..capacity).map(|_| {
                    ready
                        .pop_first()
                        .expect("capacity is bounded by ready rows")
                });
                if let Some(scope) = scope {
                    let group: PublicationGroup<'_> = group.collect();
                    if pipeline.is_none() {
                        pipeline = Some(self.start_publisher(
                            scope,
                            &results,
                            &pool,
                            &events,
                            export.take(),
                            workers,
                        )?);
                    }
                    let pipeline = pipeline.as_mut().expect("publisher was started");
                    pipeline
                        .pending
                        .extend(group.iter().map(|(index, _)| *index));
                    if let Err(error) = pipeline.submit[pipeline.next_preparer].send(group) {
                        // The writer queues its error before it closes the
                        // input. Preserve that failure instead of losing it.
                        if let Ok(Err(error)) = pipeline.receipts.try_recv() {
                            return Err(error);
                        }
                        drop(error);
                        bail!("sweep publisher disconnected");
                    }
                    pipeline.next_preparer = (pipeline.next_preparer + 1) % pipeline.submit.len();
                    pipeline.queued += 1;
                } else {
                    let mut group = group;
                    let result = self.publish_group(
                        &results,
                        group.by_ref(),
                        export,
                        &pool.fresh_export,
                        |index, status| {
                            report.published += 1;
                            completed[index] = Some(status);
                        },
                    );
                    if result.is_err() {
                        // Release the rest of this group before waiting for workers to stop.
                        group.for_each(drop);
                    }
                    result?;
                }
                last_flush = Instant::now();
            }
            if report.published > prior_published
                && last_update.is_none_or(|at| at.elapsed() >= options.progress_interval)
            {
                last_update = Some(Instant::now());
                let progress = if let Some(pipeline) = &pipeline {
                    self.pipelined_progress(
                        &results,
                        &completed,
                        report.published,
                        &pipeline.pending,
                    )?
                } else {
                    self.known_progress(&completed, report.published)
                };
                on_progress(&SweepRunUpdate {
                    progress,
                    published: report.published,
                    in_flight: in_flight.len()
                        + backlog.len()
                        + waiting.len()
                        + ready.len()
                        + pipeline
                            .as_ref()
                            .map_or(0, |pipeline| pipeline.pending.len()),
                    elapsed_ms: started.elapsed().as_millis() as u64,
                });
            }

            if in_flight.is_empty()
                && backlog.is_empty()
                && ready.is_empty()
                && waiting.is_empty()
                && pipeline
                    .as_ref()
                    .is_none_or(|pipeline| pipeline.queued == 0)
            {
                if let Some(reason) = stop {
                    report.stop_reason = reason;
                    break;
                }
                if nothing_left {
                    break;
                }
                if let Some((since, _)) = foreign_since
                    && now.duration_since(since) >= options.foreign_claim_wait
                {
                    report.stop_reason = SweepStopReason::ClaimedElsewhere;
                    break;
                }
            }

            // The poll bounds how late a deadline, a retry, a cancellation, or
            // a partial batch is noticed while no worker reports.
            match inbox.recv_timeout(POLL_INTERVAL) {
                Ok(Event::Done(index, outcome, packs, fresh)) => {
                    pool.inbox_staged
                        .fetch_sub(staged_bytes(&packs), Ordering::Relaxed);
                    // A missing entry was released at a stop or a deadline.
                    let Some(job) = in_flight.remove(&index) else {
                        continue;
                    };
                    match outcome {
                        CandidateOutcome::InputFailed(cause) => {
                            // Not a store outage and not this candidate's
                            // failure: the input is no longer the verified
                            // one. Rows already handed to publication were
                            // finished before the failed read; this one and
                            // everything after it stay pending.
                            return Err(SweepInputFailed { cause }.into());
                        }
                        CandidateOutcome::Row(row) => {
                            (consecutive_transient, consecutive_out_of_files) = (0, 0);
                            ready_bytes += staged_bytes(&packs);
                            ready.insert(index, (row, job.held, packs, fresh));
                        }
                        CandidateOutcome::Panicked(row) => {
                            (consecutive_transient, consecutive_out_of_files) = (0, 0);
                            report.panicked += 1;
                            ready.insert(index, (row, job.held, StagedPacks::new(), None));
                        }
                        CandidateOutcome::OutOfFiles(error) => {
                            consecutive_out_of_files += 1;
                            if consecutive_out_of_files
                                >= MIN_CONSECUTIVE_TRANSIENT_ERRORS.max(2 * workers)
                            {
                                return Err(error);
                            }
                            report.transient_retries += 1;
                            let backoff = RETRY_BACKOFF
                                .saturating_mul(consecutive_out_of_files as u32)
                                .min(MAX_RETRY_BACKOFF);
                            waiting.push((Instant::now() + backoff, index, job.held));
                        }
                        CandidateOutcome::Transient(error) => {
                            consecutive_transient += 1;
                            let mut job = job;
                            let attempts = self.record_attempt(index, &mut job.held.claim);
                            if attempts >= MAX_TRANSIENT_ATTEMPTS {
                                let row = SweepResult::failed(
                                    self.addresses[index].0,
                                    sweep_results::retries_exhausted_diagnostic(attempts, &error),
                                );
                                report.retries_exhausted += 1;
                                ready.insert(index, (row, job.held, StagedPacks::new(), None));
                            } else if consecutive_transient
                                >= MIN_CONSECUTIVE_TRANSIENT_ERRORS.max(2 * workers)
                            {
                                bail!(
                                    "sweep store is unavailable: {consecutive_transient} \
                                     consecutive transient errors; last: {error}"
                                );
                            } else {
                                report.transient_retries += 1;
                                let backoff = RETRY_BACKOFF
                                    .saturating_mul(1 << (attempts - 1).min(8))
                                    .min(MAX_RETRY_BACKOFF);
                                waiting.push((Instant::now() + backoff, index, job.held));
                            }
                        }
                    }
                }
                Ok(Event::ImageUnavailable(error)) => {
                    bail!("opening the sweep image in a worker: {error}")
                }
                Ok(Event::PublicationReady) => {}
                Err(RecvTimeoutError::Timeout) => {}
                // The coordinator keeps a sender, so the channel stays open.
                Err(RecvTimeoutError::Disconnected) => bail!("sweep workers disconnected"),
            }
        }

        if let Some(pipeline) = pipeline {
            drop(pipeline.submit);
            *export = pipeline
                .writer
                .join()
                .map_err(|_| anyhow::anyhow!("sweep publisher panicked"))?;
        }
        drop(shutdown);
        let latest = if bulk_published {
            completed
        } else {
            self.scan_statuses(&results)?
        };
        let all_visible = latest.iter().all(Option::is_some);
        if all_visible {
            if !bulk_published {
                self.remove_idle_claims();
            }
            // A bound or a cancellation that arrived with the last
            // candidate left nothing pending, and that is what is reported.
            report.stop_reason = SweepStopReason::Finished;
        } else if report.stop_reason == SweepStopReason::Finished {
            // Another owner took a candidate after this run's last scan.
            report.stop_reason = SweepStopReason::ClaimedElsewhere;
        }
        if !(all_visible && report.published == count) && latest.iter().any(Option::is_some) {
            // Cover rows another writer may have linked before its directory
            // sync. When this run published every row, each barrier succeeded.
            sync_directory(&results)?;
        }
        report.progress = finalize_progress(self.summary.clone(), &latest);
        report.progress.processed_this_call = Some(report.published);
        report.abandoned_workers = pool.workers.abandoned_running.load(Ordering::SeqCst);
        report.elapsed_ms = started.elapsed().as_millis() as u64;
        on_progress(&SweepRunUpdate {
            progress: report.progress.clone(),
            published: report.published,
            in_flight: 0,
            elapsed_ms: report.elapsed_ms,
        });
        crate::io_stats::flush("sweep_run", report.published);
        Ok(report)
    }

    fn start_publisher<'scope, 'run: 'scope>(
        &'run self,
        scope: &'scope thread::Scope<'scope, 'run>,
        results: &Path,
        pool: &Arc<Pool>,
        events: &mpsc::Sender<Event>,
        mut export: Option<StagedPseudocodeExport>,
        workers: usize,
    ) -> Result<PublicationPipeline<'scope, 'run>> {
        // Each preparer can wait for its pack's durability while the other
        // assembles the next group. Limit this to larger worker pools.
        let preparers = if workers >= 4 { 2 } else { 1 };
        let mut submit = Vec::with_capacity(preparers);
        let mut staged = Vec::with_capacity(preparers);
        let (done, receipts) = mpsc::channel();
        // The coordinator still owns just two publication credits across
        // all lanes. Separate receivers make a missing early completion
        // observable even when a later preparer is still alive.
        for lane in 0..preparers {
            let input_capacity = if preparers == 1 {
                MAX_QUEUED_PUBLICATIONS
            } else {
                1
            };
            let (sender, groups) = mpsc::sync_channel::<PublicationGroup<'run>>(input_capacity);
            let (prepared, receiver) = mpsc::sync_channel(1);
            let (prep_results, prep_pool) = (results.to_owned(), Arc::clone(pool));
            let name = if preparers == 1 {
                "zword-sweep-prepare".to_owned()
            } else {
                format!("zword-prep-{lane}")
            };
            thread::Builder::new()
                .name(name)
                .spawn_scoped(scope, move || {
                    while let Ok(group) = groups.recv() {
                        if prep_pool.shutdown.load(Ordering::SeqCst) {
                            break;
                        }
                        let record = prep_pool.fresh_export.load(Ordering::Relaxed);
                        let result = sweep_results::isolate(|| {
                            self.prepare_publication(&prep_results, group, record)
                        })
                        .unwrap_or_else(|diagnostic| Err(anyhow::anyhow!(diagnostic)));
                        let failed = result.is_err();
                        if prepared.send(result).is_err() || failed {
                            break;
                        }
                    }
                })
                .map(drop)
                .context("starting sweep publication preparer")?;
            submit.push(sender);
            staged.push(receiver);
        }
        let (results, pool, events) = (results.to_owned(), Arc::clone(pool), events.clone());
        let writer = thread::Builder::new()
            .name("zword-sweep-publish".to_owned())
            .spawn_scoped(scope, move || {
                let notify = |receipt| {
                    done.send(receipt).is_ok() && events.send(Event::PublicationReady).is_ok()
                };
                let mut next = 0;
                while let Some(first) =
                    receive_in_order(&staged, &mut next, |lane| lane.recv().ok())
                {
                    if pool.shutdown.load(Ordering::SeqCst) {
                        break;
                    }
                    let first = match first {
                        Ok(first) => first,
                        Err(error) => {
                            notify(Err(error));
                            break;
                        }
                    };
                    let mut wave = Vec::with_capacity(2);
                    wave.push(first);
                    // Do not hold an earlier ready group waiting for a peer.
                    let mut preparing_error = None;
                    match receive_in_order(&staged, &mut next, |lane| lane.try_recv().ok()) {
                        Some(Ok(next)) => wave.push(next),
                        Some(Err(error)) => preparing_error = Some(error),
                        None => {}
                    }
                    let result = sweep_results::isolate(|| {
                        self.publish_prepared_wave(&results, &mut wave, &mut export)?;
                        Ok(())
                    })
                    .unwrap_or_else(|diagnostic| Err(anyhow::anyhow!(diagnostic)));
                    if let Err(error) = result {
                        notify(Err(error));
                        break;
                    }
                    for group in wave {
                        let receipt = self.finish_prepared_publication(
                            group,
                            &mut export,
                            &pool.fresh_export,
                        );
                        if !notify(Ok(receipt)) {
                            return export;
                        }
                    }
                    if let Some(error) = preparing_error {
                        notify(Err(error));
                        break;
                    }
                }
                export
            })
            .context("starting sweep publisher")?;
        Ok(PublicationPipeline {
            submit,
            next_preparer: 0,
            receipts,
            writer,
            queued: 0,
            pending: BTreeSet::new(),
        })
    }

    fn prepare_publication<'a>(
        &self,
        results: &Path,
        group: PublicationGroup<'a>,
        mut record: bool,
    ) -> Result<PreparedPublication<'a>> {
        let (mut container, owned) = self.assemble_publication(group.into_iter(), record, None)?;
        let inline = inline_draft_barriers(&self.root);
        let mut attempt = 1;
        let staged_results = loop {
            let private = (|| {
                let staged = self.stage_publication_results(results, &owned.rows, 0)?;
                let sync_files = || sync_staged_batches(&staged, inline);
                let pack_pending = container.has_pending_commit();
                let mut commit = || self.make_packs_durable(&owned.rows, Some(&mut container));
                if pack_pending {
                    sync_private_file_with(inline, sync_files, commit)?;
                } else {
                    commit()?;
                    sync_files()?;
                }
                Ok(staged)
            })();
            match private {
                Ok(staged) => break staged,
                Err(error) if attempt < PUBLISH_ATTEMPTS && sweep_results::is_transient(&error) => {
                    record = false;
                    thread::sleep(RETRY_BACKOFF.saturating_mul(attempt));
                    attempt += 1;
                }
                Err(error) => return Err(error.context("preparing sweep publication")),
            }
        };
        let digest = if record {
            container.export_pack_digest().ok()
        } else {
            None
        };
        Ok(PreparedPublication {
            owned,
            staged_results: staged_results.into(),
            linked: 0,
            digest,
        })
    }

    fn stage_publication_results(
        &self,
        results: &Path,
        rows: &[(usize, SweepResult)],
        linked: usize,
    ) -> Result<Vec<sweep_results::StagedBatch>> {
        sweep_results::stage_compressed_batches(
            results,
            rows.chunks(MAX_SWEEP_SLICE_CANDIDATES).skip(linked),
        )
    }

    fn publish_prepared_wave(
        &self,
        results: &Path,
        groups: &mut [PreparedPublication<'_>],
        export: &mut Option<StagedPseudocodeExport>,
    ) -> Result<()> {
        let mut attempt = 1;
        loop {
            let published = (|| -> Result<()> {
                for group in groups.iter_mut() {
                    let total = group.owned.rows.len().div_ceil(MAX_SWEEP_SLICE_CANDIDATES);
                    if group.staged_results.len() != total - group.linked {
                        // Drop the consume-on-link failure's other stages and
                        // retry only the suffix that has no published name.
                        group.staged_results.clear();
                        let remaining = self.stage_publication_results(
                            results,
                            &group.owned.rows,
                            group.linked,
                        )?;
                        sync_staged_batches(&remaining, inline_draft_barriers(&self.root))?;
                        group.staged_results = remaining.into();
                    }
                    while let Some(batch) = group.staged_results.pop_front() {
                        self.record_exported_batch(export, &batch);
                        batch.link()?;
                        group.linked += 1;
                    }
                }
                sync_directory(results)
            })();
            match published {
                Ok(()) => {
                    crate::batch_pack::fault_at(PublicationStep::BatchPublished);
                    return Ok(());
                }
                Err(error) if attempt < PUBLISH_ATTEMPTS && sweep_results::is_transient(&error) => {
                    self.lose_export(export, &format!("storing results took a retry: {error:#}"));
                    thread::sleep(RETRY_BACKOFF.saturating_mul(attempt));
                    attempt += 1;
                }
                Err(error) => return Err(error.context("publishing sweep results")),
            }
        }
    }

    fn finish_prepared_publication(
        &self,
        group: PreparedPublication<'_>,
        export: &mut Option<StagedPseudocodeExport>,
        fresh_export: &AtomicBool,
    ) -> PublishedRows {
        let PreparedPublication { owned, digest, .. } = group;
        let PublicationRows {
            rows,
            claims,
            fresh,
        } = owned;
        if let Some(archive) = export {
            // Owned capsule stores may defer their physical barriers.
            let committed = (!crate::capsule::owns_draft_store(&self.root))
                .then_some((self.root.as_path(), self.summary.binary_id.as_str()));
            let appended = (|| -> Result<()> {
                let digest = digest.context("prepared pack needs checked reread")?;
                for ((index, row), text) in rows.iter().zip(fresh) {
                    archive.push(
                        *index,
                        row,
                        text.context("export row is not newly staged")?,
                        committed,
                    )?;
                }
                archive.record_pack(digest)?;
                Ok(())
            })();
            if let Err(error) = appended {
                self.lose_export(export, &format!("{error:#}"));
            }
        }
        if export.is_none() {
            fresh_export.store(false, Ordering::Relaxed);
        }
        rows.into_iter()
            .zip(claims)
            .map(
                |(
                    (index, row),
                    Held {
                        claim,
                        _reservation,
                    },
                )| {
                    self.release_claim(index, claim, true);
                    (index, row.status)
                },
            )
            .collect()
    }

    fn assemble_publication<'a>(
        &self,
        group: impl ExactSizeIterator<Item = (usize, ReadyRow<'a>)>,
        record: bool,
        retained_pack_limit: Option<usize>,
    ) -> Result<(BatchWriter, PublicationRows<'a>)> {
        let mut container = if let Some(limit) = retained_pack_limit {
            BatchWriter::new_retained(&self.root, &self.summary.binary_id, limit)?
        } else {
            BatchWriter::new(&self.root, &self.summary.binary_id)?
        };
        if record && retained_pack_limit.is_none() {
            container.record_export_digest();
        }
        let rows = Self::collect_publication_rows(group, record, |pack| container.append(pack))?;
        Ok((container, rows))
    }

    fn collect_publication_rows<'a>(
        group: impl ExactSizeIterator<Item = (usize, ReadyRow<'a>)>,
        record: bool,
        mut append: impl FnMut(Staged) -> Result<()>,
    ) -> Result<PublicationRows<'a>> {
        let capacity = group.len();
        let mut rows = Vec::with_capacity(capacity);
        let mut claims = Vec::with_capacity(capacity);
        let mut fresh = Vec::new();
        for (index, (row, held, packs, text)) in group {
            for pack in packs {
                append(pack)?;
            }
            rows.push((index, row));
            claims.push(held);
            if record {
                fresh.push(text);
            }
        }
        Ok(PublicationRows {
            rows,
            claims,
            fresh,
        })
    }

    fn stage_private_prefix<'a>(
        &self,
        packs: impl Iterator<Item = &'a Staged>,
    ) -> Result<RetainedPack> {
        let mut writer = BatchWriter::new_retained(
            &self.root,
            &self.summary.binary_id,
            crate::capsule::MAX_COMPACT_MEMBER_BYTES,
        )?;
        for pack in packs {
            writer.append_retained_ref(pack)?;
        }
        writer.finish_retained()
    }

    fn publish_private_bulk<'a>(
        &self,
        results: &Path,
        mut group: impl ExactSizeIterator<Item = (usize, ReadyRow<'a>)>,
        export: &mut StagedPseudocodeExport,
        mut prepared_prefix: Option<RetainedPack>,
        mut on_published: impl FnMut(usize, SweepResultStatus),
    ) -> Result<()> {
        let total = group.len();
        let group_rows = MAX_PACK_GROUP_BATCHES * MAX_SWEEP_SLICE_CANDIDATES;
        let groups = total.div_ceil(group_rows);
        let mut packs = Vec::with_capacity(groups);
        let mut batches = Vec::with_capacity(total.div_ceil(MAX_SWEEP_SLICE_CANDIDATES));
        let mut statuses = Vec::with_capacity(total);
        let mut remaining = crate::capsule::MAX_COMPACT_MEMBER_BYTES;
        let mut acknowledgements = Vec::with_capacity(groups);
        for _ in 0..groups {
            let group = group.by_ref().take(group_rows);
            let (pack, owned) = if let Some(pack) = prepared_prefix.take() {
                (
                    pack,
                    Self::collect_publication_rows(group, true, |_| Ok(()))?,
                )
            } else {
                let (container, owned) = self.assemble_publication(group, true, Some(remaining))?;
                (container.finish_retained()?, owned)
            };
            let PublicationRows {
                rows,
                claims,
                fresh,
            } = owned;
            remaining -= pack.bytes.len();
            packs.push(pack);
            for batch in rows.chunks(MAX_SWEEP_SLICE_CANDIDATES) {
                let batch = sweep_results::encode_batch(results, batch, true)?;
                if batch.body.len() > remaining
                    || batch.body.len() > sweep_results::MAX_COMPRESSED_BATCH_BYTES
                {
                    return Err(crate::capsule::private_bulk_bound());
                }
                remaining -= batch.body.len();
                batches.push(batch);
            }
            for ((index, row), text) in rows.iter().zip(fresh) {
                export
                    .push(
                        *index,
                        row,
                        text.context("private bulk row lost its text")?,
                        None,
                    )
                    .context(crate::capsule::ColdCapsulePreinstallDecline(
                        "private bulk archive exceeds its producer limit",
                    ))?;
                statuses.push(row.status);
            }
            acknowledgements.push((rows, claims));
        }
        export.record_bulk(packs, batches, statuses);
        // Private acknowledgement only. The caller makes the authority and
        // archive durable through their own file and parent barriers.
        for (rows, claims) in acknowledgements {
            for (
                (index, row),
                Held {
                    claim,
                    _reservation,
                },
            ) in rows.into_iter().zip(claims)
            {
                self.release_claim(index, claim, false);
                on_published(index, row.status);
            }
        }
        Ok(())
    }

    fn publish_group<'a>(
        &self,
        results: &Path,
        group: impl ExactSizeIterator<Item = (usize, ReadyRow<'a>)>,
        export: &mut Option<StagedPseudocodeExport>,
        fresh_export: &AtomicBool,
        mut on_published: impl FnMut(usize, SweepResultStatus),
    ) -> Result<()> {
        let (
            mut container,
            PublicationRows {
                rows,
                claims,
                mut fresh,
            },
        ) = self.assemble_publication(group, export.is_some(), None)?;
        let mut claims = claims.into_iter();
        let publication_rows = if self.containers
            && self.batched
            && self.context.analysis_profile.recovers_function_bounds()
            && rows.len() > MAX_SWEEP_SLICE_CANDIDATES
        {
            rows.len()
        } else {
            MAX_SWEEP_SLICE_CANDIDATES
        };
        // The capsule draft's archive file sync is already deferred.
        // Keep ordinary tee buffering and its final validation in this case.
        let mut early = if rows.len() <= publication_rows && !inline_draft_barriers(&self.root) {
            match StagedPseudocodeExport::stage_final_group(export, &rows, &mut fresh) {
                Ok(seal) => seal,
                Err(error) => {
                    self.lose_export(export, &format!("{error:#}"));
                    None
                }
            }
        } else {
            None
        };
        let buffered_before_publication = early.is_some();
        let mut fresh_rows = fresh.into_iter();
        for batch in rows.chunks(publication_rows) {
            // Keep every claim until the group's result directory is synced.
            if let Some(seal) = early.take() {
                let synced = AtomicBool::new(false);
                sync_private_file_with(
                    false,
                    || {
                        synced.store(seal.sync().is_ok(), Ordering::Relaxed);
                        Ok(())
                    },
                    || self.publish_with_retry(results, batch, &mut container, export),
                )?;
                if let Some(archive) = export
                    && synced.load(Ordering::Relaxed)
                {
                    archive.finish_early_sync(seal);
                } else {
                    self.lose_export(export, "the written rows could not be synced");
                }
            } else {
                self.publish_with_retry(results, batch, &mut container, export)?;
            }
            if let Some(archive) = export
                && !buffered_before_publication
            {
                // Owned capsule stores may defer their physical barriers.
                let committed = (!crate::capsule::owns_draft_store(&self.root))
                    .then_some((self.root.as_path(), self.summary.binary_id.as_str()));
                let buffered = (|| -> Result<()> {
                    for (index, row) in batch {
                        let text = fresh_rows
                            .next()
                            .flatten()
                            .context("export row is not newly staged")?;
                        archive.push(*index, row, text, committed)?;
                    }
                    Ok(())
                })();
                if let Err(error) = buffered {
                    self.lose_export(export, &format!("{error:#}"));
                    fresh_export.store(false, Ordering::Relaxed);
                }
            }
            if export.is_none() && fresh_rows.len() > 0 {
                fresh_export.store(false, Ordering::Relaxed);
            }
            for (
                (index, row),
                Held {
                    claim,
                    _reservation,
                },
            ) in batch.iter().zip(&mut claims)
            {
                self.release_claim(*index, claim, true);
                on_published(*index, row.status);
            }
        }
        if let Some(archive) = export
            && let Err(error) = container
                .export_pack_digest()
                .and_then(|pack| archive.record_pack(pack))
        {
            self.lose_export(export, &format!("{error:#}"));
            fresh_export.store(false, Ordering::Relaxed);
        }
        Ok(())
    }

    fn dispatch<'a>(
        &self,
        pool: &Pool,
        in_flight: &mut HashMap<usize, InFlight<'a>>,
        index: usize,
        held: Held<'a>,
    ) {
        let state = Arc::new(JobState {
            phase: AtomicU8::new(RUNNING),
            started: OnceLock::new(),
            cancel: Arc::new(AtomicBool::new(false)),
        });
        in_flight.insert(
            index,
            InFlight {
                held,
                state: Arc::clone(&state),
            },
        );
        lock(&pool.queue).push_back(Job {
            index,
            candidate: self.addresses[index],
            state,
        });
        pool.ready.notify_one();
    }

    fn pipelined_progress(
        &self,
        results: &Path,
        scanned: &[Option<SweepResultStatus>],
        published: usize,
        unacknowledged: &BTreeSet<usize>,
    ) -> Result<SweepProgress> {
        // A scan can see our own result links before the writer's barrier.
        // Those rows become reportable when the publisher acknowledges them.
        let mut reportable = scanned.to_vec();
        for &index in unacknowledged {
            reportable[index] = None;
        }
        let progress = self.known_progress(&reportable, published);
        if progress.candidate_count - progress.pending > published {
            // Foreign links observed after our last receipt may not have
            // been covered by its directory barrier. The serial coordinator
            // scans before publishing, so its own barrier covers these links.
            sync_directory(results)?;
        }
        Ok(progress)
    }

    fn known_progress(
        &self,
        completed: &[Option<SweepResultStatus>],
        published: usize,
    ) -> SweepProgress {
        let mut progress = finalize_progress(self.summary.clone(), completed);
        progress.processed_this_call = Some(published);
        progress
    }

    /// Publish a bounded group of batches and the container of the packs
    /// they pin. A failed attempt may have linked the batch before its directory sync failed,
    /// so a retry first looks for the rows. The container resumes at the
    /// step that failed.
    fn publish_with_retry(
        &self,
        results: &Path,
        rows: &[(usize, SweepResult)],
        container: &mut BatchWriter,
        archive: &mut Option<StagedPseudocodeExport>,
    ) -> Result<()> {
        let mut attempt = 1;
        let grouped = rows.len() > MAX_SWEEP_SLICE_CANDIDATES;
        let mut linked_chunks = 0;
        loop {
            let published = if grouped {
                self.publish_batch_group(rows, container, &mut linked_chunks, archive)
            } else {
                self.publish_rows(rows, Some(&mut *container), archive)
            };
            let error = match published {
                Ok(()) => return Ok(()),
                Err(error) => error,
            };
            if attempt == PUBLISH_ATTEMPTS || !sweep_results::is_transient(&error) {
                return Err(error.context("publishing sweep results"));
            }
            // A failed attempt may leave a durable prefix or observe a
            // preexisting row. The regular export reopens those records.
            self.lose_export(archive, &format!("storing results took a retry: {error:#}"));
            thread::sleep(RETRY_BACKOFF.saturating_mul(attempt));
            attempt += 1;
            if grouped {
                // The linked prefix stays held and only the remaining
                // suffix or directory barrier needs another attempt.
                continue;
            }
            let visible = self.scan_statuses(results)?;
            if rows.iter().all(|(index, _)| visible[*index].is_some())
                && sync_directory(results).is_ok()
            {
                return Ok(());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::Write;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::super::{
        Fault, FaultHook, LEGACY_V12_SWEEP_PROFILE, LEGACY_V13_SWEEP_PROFILE,
        LEGACY_V17_SWEEP_PROFILE, LEGACY_V23_SWEEP_PROFILE, LEGACY_V25_SWEEP_PROFILE,
        LEGACY_V26_SWEEP_PROFILE, LEGACY_V32_SWEEP_PROFILE, LEGACY_V39_SWEEP_PROFILE,
        LEGACY_V43_SWEEP_PROFILE, MAX_MANIFEST_BYTES, Manifest, SweepFailureKind, SweepStatus,
        open_lock, open_sweep, prepare_sweep, profile, profile_id_for, publish_json,
        read_sweep_page, sweep_dir,
    };
    use super::*;
    use crate::discovery::DiscoveryLimits;
    use crate::store::snapshot_input;

    static NEXT_STORE: AtomicUsize = AtomicUsize::new(0);
    const BASE: u64 = 0x1000;

    /// An x86-64 ELF whose entry calls `functions` leaf functions. The
    /// encodings are from the Intel SDM: `E8 rel32` is a near call relative
    /// to the next instruction, `B8 imm32` moves into EAX, `C3` returns, and
    /// `CC` is the INT3 padding between functions.
    struct Store {
        root: PathBuf,
        binary_id: String,
        sweep_id: String,
        snapshot: PathBuf,
        candidates: usize,
    }

    #[test]
    fn fresh_export_matches_verified_export_after_snapshot_detach() -> Result<()> {
        let store = Store::new(35);
        let runner = store.runner(None);
        let fresh_path = store.root.join("fresh.tsv");
        let replay_path = store.root.join("replay.tsv");
        let options = SweepRunOptions {
            workers: Some(1),
            ..SweepRunOptions::default()
        };
        let (report, staged) =
            runner.run_to_completion_with_export(&options, &mut |_| {}, &fresh_path)?;
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert!(!fresh_path.try_exists()?);
        let staged = staged.context("fresh archive")?;
        assert!(staged.sealed_privately());
        assert_eq!(staged.publish()?, Some(store.candidates));

        fs::remove_file(&store.snapshot)?;
        let (report, staged) =
            runner.run_to_completion_with_export(&options, &mut |_| {}, &replay_path)?;
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(report.published, 0);
        assert!(staged.is_none());
        let exported = super::super::export_pseudocode(
            &store.root,
            &store.binary_id,
            &store.sweep_id,
            &replay_path,
        )?;
        assert_eq!(exported, store.candidates);
        assert_eq!(fs::read(fresh_path)?, fs::read(replay_path)?);
        Ok(())
    }

    #[test]
    fn fresh_export_streams_oversized_rows_after_commit() -> Result<()> {
        let store = Store::new(4);
        let runner = store.runner(Some(Arc::new(|index| {
            (index == 0).then_some(Fault::OversizedExportText)
        })));
        let output = store.root.join("fresh.tsv");
        let replay = store.root.join("replay.tsv");
        let (_, staged) = runner.run_to_completion_with_export(
            &SweepRunOptions {
                workers: Some(1),
                ..SweepRunOptions::default()
            },
            &mut |_| {},
            &output,
        )?;
        let staged = staged.context("oversized row should survive the fresh tee")?;
        assert!(!staged.sealed_privately());
        assert_eq!(staged.publish()?, Some(store.candidates));
        super::super::export_pseudocode(&store.root, &store.binary_id, &store.sweep_id, &replay)?;
        assert_eq!(fs::read(output)?, fs::read(replay)?);
        Ok(())
    }

    #[test]
    fn a_changed_pack_disables_fresh_export_before_linking() -> Result<()> {
        let store = Store::new(4);
        let runner = store.runner(None);
        let output = store.root.join("fresh.tsv");
        let options = SweepRunOptions {
            workers: Some(1),
            ..SweepRunOptions::default()
        };
        let (_, staged) = runner.run_to_completion_with_export(&options, &mut |_| {}, &output)?;
        let pack_directory = crate::batch_pack::directory(&store.root, &store.binary_id)?;
        let path = fs::read_dir(pack_directory)?
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .find(|path| path.extension().is_some_and(|ext| ext == "zwb"))
            .context("fresh pack")?;
        let mut bytes = fs::read(&path)?;
        bytes[0] ^= 1;
        fs::write(&path, bytes)?;
        assert_eq!(staged.context("fresh archive")?.publish()?, None);
        assert!(!output.try_exists()?);
        assert!(
            super::super::export_pseudocode(
                &store.root,
                &store.binary_id,
                &store.sweep_id,
                &output,
            )
            .is_err()
        );
        assert!(!output.try_exists()?);
        Ok(())
    }

    #[test]
    fn changed_result_and_plan_files_prevent_fresh_export() -> Result<()> {
        for file_kind in ["cbatch", "manifest", "inventory"] {
            let store = Store::new(4);
            let runner = store.runner(None);
            let output = store.root.join("fresh.tsv");
            let (_, staged) = runner.run_to_completion_with_export(
                &SweepRunOptions {
                    workers: Some(1),
                    ..SweepRunOptions::default()
                },
                &mut |_| {},
                &output,
            )?;
            let directory = sweep_dir(&store.root, &store.binary_id, &store.sweep_id)?;
            let path = match file_kind {
                "cbatch" => fs::read_dir(directory.join("results"))?
                    .filter_map(std::result::Result::ok)
                    .map(|entry| entry.path())
                    .find(|path| path.extension().is_some_and(|ext| ext == "cbatch"))
                    .context("fresh compressed result batch")?,
                "manifest" => directory.join("manifest.json"),
                _ => fs::read_dir(directory)?
                    .filter_map(std::result::Result::ok)
                    .map(|entry| entry.path())
                    .find(|path| {
                        path.file_name()
                            .is_some_and(|name| name.to_string_lossy().starts_with("inventory-"))
                    })
                    .context("sealed candidate inventory")?,
            };
            let mut bytes = fs::read(&path)?;
            let offset = if file_kind == "inventory" {
                // Nine-byte address records precede the candidate chunk.
                store.candidates * 9
            } else {
                bytes.len() - 1
            };
            bytes[offset] ^= 1;
            fs::write(path, bytes)?;
            assert_eq!(
                staged.context("fresh archive")?.publish()?,
                None,
                "{file_kind}"
            );
            assert!(!output.try_exists()?, "{file_kind}");
            assert!(
                super::super::export_pseudocode(
                    &store.root,
                    &store.binary_id,
                    &store.sweep_id,
                    &output,
                )
                .is_err(),
                "{file_kind}"
            );
            assert!(!output.try_exists()?, "{file_kind}");
        }
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn redirected_pack_and_result_files_prevent_fresh_export() -> Result<()> {
        for extension in ["zwb", "cbatch"] {
            let store = Store::new(4);
            let runner = store.runner(None);
            let output = store.root.join("fresh.tsv");
            let (_, staged) = runner.run_to_completion_with_export(
                &SweepRunOptions {
                    workers: Some(1),
                    ..SweepRunOptions::default()
                },
                &mut |_| {},
                &output,
            )?;
            let directory = if extension == "zwb" {
                crate::batch_pack::directory(&store.root, &store.binary_id)?
            } else {
                runner.directory.join("results")
            };
            let path = fs::read_dir(directory)?
                .filter_map(std::result::Result::ok)
                .map(|entry| entry.path())
                .find(|path| path.extension().is_some_and(|ext| ext == extension))
                .context("fresh durable file")?;
            let identical = store.root.join("same-bytes");
            fs::rename(&path, &identical)?;
            std::os::unix::fs::symlink(identical, path)?;
            assert_eq!(
                staged.context("fresh archive")?.publish()?,
                None,
                "{extension}"
            );
            assert!(!output.try_exists()?, "{extension}");
            assert!(
                super::super::export_pseudocode(
                    &store.root,
                    &store.binary_id,
                    &store.sweep_id,
                    &output,
                )
                .is_err(),
                "{extension}"
            );
            assert!(!output.try_exists()?, "{extension}");
        }
        Ok(())
    }

    #[test]
    fn ambiguous_pack_precedence_disables_fresh_export() -> Result<()> {
        for is_loose in [true, false] {
            let store = Store::new(4);
            let runner = store.runner(None);
            let output = store.root.join("fresh.tsv");
            let (_, staged) = runner.run_to_completion_with_export(
                &SweepRunOptions {
                    workers: Some(1),
                    ..SweepRunOptions::default()
                },
                &mut |_| {},
                &output,
            )?;
            if is_loose {
                let result = read_sweep_page(&store.root, &store.binary_id, &store.sweep_id, 0, 1)?
                    .entries
                    .pop()
                    .and_then(|entry| entry.result)
                    .context("first result")?;
                let function =
                    crate::store::function_dir(&store.root, &store.binary_id, result.address)?;
                fs::create_dir_all(&function)?;
                let pin = result
                    .decompilation_artifact_id
                    .context("first result pin")?;
                fs::write(
                    function.join(format!("decompilation-{pin}.pack")),
                    b"invalid",
                )?;
            } else {
                // A correctly named pack outside this fixture's address range
                // is ignored by the canonical export.
                let directory = crate::batch_pack::directory(&store.root, &store.binary_id)?;
                let unused = "0".repeat(16);
                let digest = "0".repeat(64);
                fs::write(
                    directory.join(format!("{unused}-{unused}-{digest}.zwb")),
                    b"invalid",
                )?;
            }
            let refused = staged.context("fresh archive")?.publish_or_say()?;
            let reason = if is_loose {
                "one by one"
            } else {
                "an earlier sweep or another run"
            };
            assert!(refused.is_err_and(|why| why.contains(reason)));
            assert!(!output.try_exists()?);
            let checked = super::super::export_pseudocode(
                &store.root,
                &store.binary_id,
                &store.sweep_id,
                &output,
            );
            if is_loose {
                assert!(checked.is_err());
                assert!(!output.try_exists()?);
            } else {
                assert_eq!(checked?, store.candidates);
            }
        }
        Ok(())
    }

    #[test]
    fn fresh_export_waits_for_a_late_row_without_losing_order() -> Result<()> {
        let store = Store::new(130);
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let hook_release = Arc::clone(&release);
        let runner = store.runner(Some(Arc::new(move |index| {
            if index == 0 {
                let (published, ready) = &*hook_release;
                let (ready, _) = ready
                    .wait_timeout_while(lock(published), Duration::from_secs(10), |ready| !*ready)
                    .unwrap();
                assert!(
                    *ready,
                    "other workers should publish the first out-of-order group"
                );
            }
            (index == 1).then_some(Fault::OversizedExportText)
        })));
        let output = store.root.join("fresh.tsv");
        let replay = store.root.join("replay.tsv");
        let (report, staged) = runner.run_to_completion_with_export(
            &SweepRunOptions {
                workers: Some(4),
                ..SweepRunOptions::default()
            },
            &mut |update| {
                if update.published > 0 {
                    let (published, ready) = &*release;
                    *lock(published) = true;
                    ready.notify_one();
                }
            },
            &output,
        )?;
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(
            staged.context("ordered archive")?.publish()?,
            Some(store.candidates)
        );
        super::super::export_pseudocode(&store.root, &store.binary_id, &store.sweep_id, &replay)?;
        assert_eq!(fs::read(output)?, fs::read(replay)?);
        Ok(())
    }

    /// Whether a function of a call cycle passes a floating-point value
    /// (`tests/fixtures/float_calls/cycle.s`) is asked by its callers, and the
    /// stored answers show in the ID of an artifact. They are the same with any
    /// number of workers, and where the first functions come last.
    #[test]
    fn the_rows_of_a_call_cycle_do_not_depend_on_the_order_of_the_functions() {
        const FILE: &[u8] = include_bytes!("../../tests/fixtures/float_calls/cycle.so");
        const FUNCTIONS: usize = 36;
        let rows = |workers: usize, held: usize| {
            let store = Store::from_elf(FILE, FUNCTIONS);
            // The functions started so far; the first `held` wait until no
            // more come.
            let started = Arc::new(AtomicUsize::new(0));
            let runner = store.runner(Some(Arc::new(move |index| {
                started.fetch_add(1, Ordering::SeqCst);
                let mut before = 0;
                while index < held && before != started.load(Ordering::SeqCst) {
                    before = started.load(Ordering::SeqCst);
                    std::thread::sleep(Duration::from_millis(50));
                }
                None
            })));
            let options = SweepRunOptions {
                workers: Some(workers),
                ..SweepRunOptions::default()
            };
            let report = store.complete(&runner, &options);
            assert_eq!(report.stop_reason, SweepStopReason::Finished);
            store.rows()
        };
        let alone = rows(1, 0);
        // The first five are the three callers of `pick`, itself, and `many`,
        // which asks for it only through `behind`.
        for held in 0..=5 {
            for workers in [2, 3, 8] {
                assert!(
                    rows(workers, held) == alone,
                    "{workers} workers, the first {held} held"
                );
            }
        }
    }

    /// 300 rows whose text is read from the store wait for the first row, as in
    /// a sweep of a large image, whose early functions can be the last ones
    /// done. The export written during the sweep takes them all.
    #[test]
    fn an_export_keeps_many_long_rows_back() -> Result<()> {
        const LONG: usize = 300;
        let store = Store::new(LONG + 60);
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let hook_release = Arc::clone(&release);
        let runner = store.runner(Some(Arc::new(move |index| {
            if index == 0 {
                let (released, signal) = &*hook_release;
                let (released, _) = signal
                    .wait_timeout_while(lock(released), Duration::from_secs(20), |ready| !*ready)
                    .unwrap();
                assert!(*released, "the later rows should be stored first");
            }
            (1..=LONG)
                .contains(&index)
                .then_some(Fault::OversizedExportText)
        })));
        let output = store.root.join("fresh.tsv");
        let (report, staged) = runner.run_to_completion_with_export(
            &SweepRunOptions {
                workers: Some(4),
                progress_interval: Duration::ZERO,
                ..SweepRunOptions::default()
            },
            &mut |update| {
                if update.published > LONG {
                    let (released, signal) = &*release;
                    *lock(released) = true;
                    signal.notify_one();
                }
            },
            &output,
        )?;
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(runner.export_lost(), None);
        assert_eq!(
            staged.context("ordered archive")?.publish()?,
            Some(store.candidates)
        );
        let again = store.root.join("again.tsv");
        super::super::export_pseudocode(&store.root, &store.binary_id, &store.sweep_id, &again)?;
        assert_eq!(fs::read(output)?, fs::read(again)?);
        Ok(())
    }

    /// More rows than an export written during the sweep may keep back wait
    /// for the first one. The run says so, the store has every row, and the
    /// export from it reports each page and equals one more export.
    #[test]
    fn an_export_past_its_row_limit_says_why_it_starts_again_from_the_store() -> Result<()> {
        let store = Store::new(500);
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let hook_release = Arc::clone(&release);
        let runner = store.runner(Some(Arc::new(move |index| {
            if index == 0 {
                let (released, signal) = &*hook_release;
                let (released, _) = signal
                    .wait_timeout_while(lock(released), Duration::from_secs(20), |ready| !*ready)
                    .unwrap();
                assert!(*released, "the later rows should be stored first");
            }
            None
        })));
        assert_eq!(runner.export_lost(), None);
        let output = store.root.join("fresh.tsv");
        let (report, staged) = runner.run_to_completion_with_export(
            &SweepRunOptions {
                workers: Some(4),
                progress_interval: Duration::ZERO,
                ..SweepRunOptions::default()
            },
            &mut |update| {
                if update.published > 416 {
                    let (released, signal) = &*release;
                    *lock(released) = true;
                    signal.notify_one();
                }
            },
            &output,
        )?;
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(report.published, store.candidates);
        assert!(staged.is_none() && !output.try_exists()?);
        assert_eq!(runner.export_lost(), Some("fresh export row limit reached"));

        let mut pages = Vec::new();
        let exported = super::super::export_pseudocode_with_progress(
            &store.root,
            &store.binary_id,
            &store.sweep_id,
            &output,
            &mut |progress| pages.push((progress.written, progress.candidate_count)),
        )?;
        assert_eq!(exported, store.candidates);
        let pages_of = |ends: [usize; 4]| ends.map(|end| (end, store.candidates));
        assert_eq!(pages, pages_of([128, 256, 384, store.candidates]));
        let again = store.root.join("again.tsv");
        super::super::export_pseudocode(&store.root, &store.binary_id, &store.sweep_id, &again)?;
        assert_eq!(fs::read(output)?, fs::read(again)?);
        Ok(())
    }

    #[test]
    fn damaged_pending_spool_falls_back_to_checked_export() -> Result<()> {
        let store = Store::new(320);
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let hook_release = Arc::clone(&release);
        let runner = store.runner(Some(Arc::new(move |index| {
            if index == 0 {
                let (released, signal) = &*hook_release;
                let (released, _) = signal
                    .wait_timeout_while(lock(released), Duration::from_secs(20), |ready| !*ready)
                    .unwrap();
                assert!(*released, "later rows should spill before candidate zero");
            }
            None
        })));
        let output = store.root.join("fresh.tsv");
        let mut damaged_spool = None;
        let (report, staged) = runner.run_to_completion_with_export(
            &SweepRunOptions {
                workers: Some(4),
                progress_interval: Duration::ZERO,
                ..SweepRunOptions::default()
            },
            &mut |update| {
                if update.published <= 256 || damaged_spool.is_some() {
                    return;
                }
                damaged_spool = Some((|| -> Result<PathBuf> {
                    // The missing first row leaves the archive temp empty.
                    // A nonempty sibling temp is the spill behind that gap.
                    let mut nonempty = Vec::new();
                    for entry in fs::read_dir(&store.root)? {
                        let entry = entry?;
                        let name = entry.file_name();
                        let name = name.to_string_lossy();
                        // Ask the file for its size. The spool's writer is
                        // still open, and a Windows directory entry keeps
                        // the size from before that handle's writes.
                        if name.starts_with(".sweep-")
                            && name.ends_with(".tmp")
                            && fs::symlink_metadata(entry.path())?.len() != 0
                        {
                            nonempty.push(entry.path());
                        }
                    }
                    let [spool] = nonempty.as_slice() else {
                        bail!("expected one pending spool before releasing the gap");
                    };
                    fs::OpenOptions::new()
                        .write(true)
                        .open(spool)?
                        .write_all(b"x")?;
                    Ok(spool.clone())
                })());
                let (released, signal) = &*release;
                *lock(released) = true;
                signal.notify_one();
            },
            &output,
        )?;

        let spool =
            damaged_spool.context("more than 256 rows must finish before candidate zero")??;
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(report.published, store.candidates);
        assert!(staged.is_none());
        assert!(!spool.try_exists()?);
        assert!(!output.try_exists()?);
        assert!(
            runner
                .export_lost()
                .is_some_and(|reason| reason.contains("spool"))
        );
        fs::remove_file(&store.snapshot)?;
        let exported = super::super::export_pseudocode(
            &store.root,
            &store.binary_id,
            &store.sweep_id,
            &output,
        )?;
        assert_eq!(exported, store.candidates);
        let data = fs::read_to_string(output)?;
        assert!(data.starts_with(&format!("{:#x}\t", store.row(0).address)));
        assert!(
            data.lines()
                .last()
                .context("last exported row")?
                .starts_with(&format!("{:#x}\t", store.row(store.candidates - 1).address))
        );
        Ok(())
    }

    #[test]
    fn idle_claim_cleanup_keeps_an_attempt_record_whose_owner_is_still_open() -> Result<()> {
        let store = Store::new(2);
        let runner = store.runner(None);
        let claims = runner.directory.join("claims");
        // A killed process left an empty claim behind. Another owner still
        // holds the second claim open and counted one transient attempt in it.
        // The cleanup reads sizes from directory entries, which Windows only
        // refreshes for an open file because the record sets its length.
        drop(open_lock(&claims.join("0.lock"))?);
        let counted = open_lock(&claims.join("1.lock"))?;
        assert_eq!(crate::sweep_results::record_transient_attempt(&counted), 1);
        runner.remove_idle_claims();
        assert!(!claims.join("0.lock").try_exists()?);
        assert_eq!(fs::read_to_string(claims.join("1.lock"))?, "1");
        drop(counted);
        Ok(())
    }

    #[test]
    fn publication_receivers_keep_the_ready_prefix_and_detect_lost_first_preparer() -> Result<()> {
        let (send_first, receive_first) = mpsc::sync_channel(1);
        let (send_second, receive_second) = mpsc::sync_channel(1);
        let lanes = [receive_first, receive_second];
        let mut next = 0;
        let poll = |lane: &mpsc::Receiver<Result<usize>>| lane.try_recv().ok();
        send_second.send(Ok(1))?;
        assert!(receive_in_order(&lanes, &mut next, poll).is_none());
        assert_eq!(next, 0);
        send_first.send(Ok(0))?;
        assert_eq!(receive_in_order(&lanes, &mut next, poll).unwrap()?, 0);
        assert_eq!(receive_in_order(&lanes, &mut next, poll).unwrap()?, 1);
        assert_eq!(next, 0);

        send_second.send(Ok(3))?;
        send_first.send(Err(anyhow::anyhow!(
            "fixture failed before results were visible"
        )))?;
        assert!(receive_in_order(&lanes, &mut next, poll).unwrap().is_err());
        // The writer stops on the error, leaving the successor unconsumed.
        assert_eq!(lanes[1].try_recv()??, 3);

        let mut next = 0;
        send_second.send(Ok(5))?;
        drop(send_first);
        assert!(receive_in_order(&lanes, &mut next, |lane| lane.recv().ok()).is_none());
        assert_eq!(next, 0);
        assert_eq!(lanes[1].try_recv()??, 5);
        Ok(())
    }

    #[test]
    fn prepared_wave_reuses_linked_prefix_and_acknowledges_both_groups_after_one_barrier()
    -> Result<()> {
        use crate::store::SYNCED_DIRECTORIES;

        let store = Store::new(270);
        let runner = store.runner(None);
        let results = runner.directory.join("results");
        let row_count = 2 * MAX_PACK_GROUP_BATCHES * MAX_SWEEP_SLICE_CANDIDATES;
        let mut seen = Vec::new();
        let mut claims = runner
            .claim_pending(row_count, &mut seen, true)?
            .into_iter();
        let mut wave = Vec::with_capacity(2);
        for _ in 0..2 {
            let group = claims
                .by_ref()
                .take(row_count / 2)
                .map(|(claim, reservation)| {
                    let index = reservation.index;
                    let row = SweepResult::failed(runner.addresses[index].0, "fixture".into());
                    (
                        index,
                        (
                            row,
                            Held {
                                claim,
                                _reservation: reservation,
                            },
                            Vec::new(),
                            None,
                        ),
                    )
                })
                .collect();
            wave.push(runner.prepare_publication(&results, group, false)?);
        }
        assert!(claims.next().is_none());
        assert!(
            sweep_results::scan_statuses(&results, store.candidates)?
                .iter()
                .all(Option::is_none)
        );

        // A previous attempt linked its prefix, then lost an unlinked
        // staging file. Keep that prefix and rebuild the remainder.
        wave[0]
            .staged_results
            .pop_front()
            .context("first batch")?
            .link()?;
        wave[0].linked += 1;
        drop(
            wave[0]
                .staged_results
                .pop_front()
                .context("consumed failed link")?,
        );
        let previous = SYNCED_DIRECTORIES.with(|trace| trace.replace(Some(Vec::new())));
        let mut archive = None;
        let published = runner.publish_prepared_wave(&results, &mut wave, &mut archive);
        let synced = SYNCED_DIRECTORIES.with(|trace| trace.replace(previous).unwrap());
        published?;
        assert_eq!(synced, [results.clone()]);
        assert!(
            wave.iter()
                .all(|group| group.linked == MAX_PACK_GROUP_BATCHES)
        );
        assert!(
            lock(&runner.local_claims)
                .iter()
                .take(row_count)
                .all(|held| *held)
        );

        let fresh = AtomicBool::new(false);
        let acknowledged: Vec<_> = wave
            .into_iter()
            .flat_map(|group| runner.finish_prepared_publication(group, &mut archive, &fresh))
            .map(|(index, status)| {
                assert_eq!(status, SweepResultStatus::Failed);
                index
            })
            .collect();
        assert_eq!(acknowledged, (0..row_count).collect::<Vec<_>>());
        let statuses = sweep_results::scan_statuses(&results, store.candidates)?;
        assert!(
            statuses
                .iter()
                .take(row_count)
                .all(|status| *status == Some(SweepResultStatus::Failed))
        );
        store.assert_claims_released(&runner);
        Ok(())
    }

    /// A small group is staged again on a retry, so after its rows were
    /// linked and the directory sync failed, the retry links them again.
    #[test]
    fn a_batch_linked_before_its_directory_sync_failed_is_retried() -> Result<()> {
        use crate::store::FAILING_DIRECTORY_SYNCS;

        // Each attempt syncs the directory once and each retry once more
        // before it publishes: five failures end all three attempts.
        for failures in 1..=5 {
            let store = Store::new(5);
            let runner = store.runner(None);
            let results = runner.directory.join("results");
            let options = SweepRunOptions {
                workers: Some(1),
                progress_interval: Duration::MAX,
                ..SweepRunOptions::default()
            };
            FAILING_DIRECTORY_SYNCS
                .with(|failing| failing.replace(Some((results.clone(), failures))));
            let run = runner.run_to_completion(&options, store.image(), &mut |_| {});
            let left = FAILING_DIRECTORY_SYNCS.with(|failing| failing.take());
            assert_eq!(left, Some((results, 0)));
            if failures == 5 {
                let error = format!("{:#}", run.unwrap_err());
                assert!(
                    error.starts_with("publishing sweep results: syncing directory "),
                    "{error}"
                );
                let resumed = store.complete(&runner, &options);
                assert_eq!(resumed.published, 0);
                assert_eq!(resumed.stop_reason, SweepStopReason::Finished);
            } else {
                assert_eq!(run?.published, store.candidates, "{failures} failures");
            }
            assert_eq!(store.rows(), store.reference_rows());
            store.assert_claims_released(&runner);
        }
        Ok(())
    }

    #[test]
    fn pipelined_progress_syncs_foreign_links_seen_after_its_publication_barrier() -> Result<()> {
        use crate::store::SYNCED_DIRECTORIES;

        let store = Store::new(270);
        let runner = store.runner(None);
        let results = runner.directory.join("results");
        let row = |index: usize| {
            (
                index,
                SweepResult::failed(runner.addresses[index].0, "fixture".into()),
            )
        };
        let own = sweep_results::stage_compressed_batch(&results, &[row(0)])?;
        own.sync()?;
        own.publish()?;

        // Simulate the scanned state after our first receipt and before
        // either newer publisher's barrier. The staged result files really
        // were synced and linked. Only their directory barriers are pending.
        for index in [32, 64] {
            let linked = sweep_results::stage_compressed_batch(&results, &[row(index)])?;
            linked.sync()?;
            linked.link()?;
        }
        let mut scanned = sweep_results::scan_statuses(&results, store.candidates)?;
        assert!([0, 32, 64].iter().all(|&index| scanned[index].is_some()));
        let unacknowledged = [32].into();
        let observe = |scanned: &[Option<SweepResultStatus>]| {
            let previous = SYNCED_DIRECTORIES.with(|trace| trace.replace(Some(Vec::new())));
            let progress = runner.pipelined_progress(&results, scanned, 1, &unacknowledged);
            let requested = SYNCED_DIRECTORIES.with(|trace| trace.replace(previous).unwrap());
            (progress, requested)
        };

        let (foreign, requested) = observe(&scanned);
        assert_eq!(foreign?.pending, store.candidates - 2);
        assert_eq!(requested, [results.clone()]);

        // Ordinary single-run progress skips the extra directory sync even
        // when the scan has already seen another unacknowledged own row.
        scanned[64] = None;
        let (own, requested) = observe(&scanned);
        assert_eq!(own?.pending, store.candidates - 1);
        assert!(requested.is_empty());
        Ok(())
    }

    /// A run counts the claim files it has open, not the candidates: a chunk
    /// with one candidate left holds its file as one with all of them does.
    #[test]
    fn a_run_claims_as_many_chunks_as_it_may_open_files() {
        // The usual limit on Linux: half of what a reserve of 256 leaves.
        assert_eq!(free_of(1024, 0, 3_125), 384);
        assert_eq!(free_of(1024, 384 - 48, 3_125), 48);
        // Under an eighth, and past the bound.
        assert_eq!(free_of(1024, 384 - 47, 3_125), 0);
        assert_eq!(free_of(1024, 1000, 3_125), 0);
        // Under an eighth, and enough for the rest of the sweep.
        assert_eq!(free_of(1024, 384 - 47, 47), 47);
        // The usual limit on macOS leaves none.
        assert_eq!(free_of(256, 0, 3_125), 0);
        // A raised limit holds the claim files it was raised for, and a run
        // that has some of them open gets the others.
        for files in [1, 384, 3_125, 32_768] {
            for open in [0, files / 2, files - 1, files] {
                assert_eq!(
                    free_of(descriptors_for(files), open, files - open),
                    files - open
                );
            }
        }

        let window = |claimed, free| callee_first_window(100_000, claimed, |_| free);
        assert_eq!(window(0, Some(384)), Some(384 * CLAIM_CHUNK));
        // 384 chunks with one candidate left each: no further claim.
        assert_eq!(window(384, Some(free_of(1024, 384, 3_125))), Some(384));
        assert_eq!(window(99_000, Some(384)), Some(100_000));
        assert_eq!(window(384, None), Some(100_000));
        assert_eq!(
            callee_first_window(CALLEE_FIRST_MIN_SWEEP - 1, 0, |_| unreachable!()),
            None
        );
        // It asks for the chunks of the candidates it has not claimed.
        callee_first_window(100_000, 100_000 - 33, |files| {
            assert_eq!(files, 2);
            None
        });
    }

    /// A sweep large enough to keep every candidate claimed once the call
    /// order is known takes callees before their callers, and publishes
    /// the rows the slice loop does.
    #[test]
    fn a_sweep_claimed_whole_publishes_the_slice_loops_rows() -> Result<()> {
        let store = Store::new(CALLEE_FIRST_MIN_SWEEP + 8);
        assert_eq!(
            callee_first_window(store.candidates, 0, free_claim_files),
            Some(store.candidates)
        );
        let runner = store.runner(None);
        let report = runner.run_to_completion_from_store(
            &SweepRunOptions {
                workers: Some(2),
                ..SweepRunOptions::default()
            },
            &mut |_| {},
        )?;
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(report.published, store.candidates);
        // The slice loop of a second store of the same input, which takes
        // candidates in index order; some rows of this input may fail, the
        // same way in both.
        let reference = Store::from_elf(&Store::elf(store.candidates - 1), store.candidates);
        assert_eq!(reference.sweep_id, store.sweep_id);
        let (slices, image) = (reference.runner(None), reference.image());
        while slices.run(MAX_SWEEP_SLICE_CANDIDATES, &image)?.pending > 0 {}
        assert_eq!(store.rows(), reference.rows());
        store.assert_claims_released(&runner);
        Ok(())
    }

    #[test]
    fn one_worker_can_finish_another_batch_while_the_coordinator_is_busy() -> Result<()> {
        let group = MAX_PACK_GROUP_BATCHES * MAX_SWEEP_SLICE_CANDIDATES;
        let store = Store::new(2 * group - 1);
        let (started, observed) = mpsc::channel();
        let count = AtomicUsize::new(0);
        let runner = store.runner(Some(Arc::new(move |_| {
            if count.fetch_add(1, Ordering::Relaxed) == group + MAX_SWEEP_SLICE_CANDIDATES {
                started.send(()).unwrap();
            }
            None
        })));
        let mut checked = false;
        let report = runner.run_to_completion_from_store(
            &SweepRunOptions {
                workers: Some(1),
                progress_interval: Duration::from_secs(3600),
                ..SweepRunOptions::default()
            },
            &mut |update| {
                if !checked {
                    assert_eq!(update.published, group);
                    // The coordinator has not accepted another result or
                    // refilled the queue since it began publication.
                    observed.recv_timeout(Duration::from_secs(10)).unwrap();
                    checked = true;
                }
            },
        )?;
        assert!(checked);
        assert_eq!(report.published, store.candidates);
        assert_eq!(store.rows(), store.reference_rows());
        store.assert_claims_released(&runner);
        Ok(())
    }

    /// A sweep claimed whole and cancelled gives back every candidate it
    /// held but had not handed to a worker, and a later run finishes it.
    #[test]
    fn a_sweep_claimed_whole_releases_its_backlog_when_cancelled() -> Result<()> {
        let store = Store::new(CALLEE_FIRST_MIN_SWEEP + 8);
        let runner = store.runner(None);
        let cancel = Arc::new(AtomicBool::new(false));
        let cancelled = runner.run_to_completion_from_store(
            &SweepRunOptions {
                workers: Some(2),
                cancel: Some(Arc::clone(&cancel)),
                ..SweepRunOptions::default()
            },
            &mut |update| {
                if update.published > 0 {
                    cancel.store(true, Ordering::SeqCst);
                }
            },
        )?;
        assert_eq!(cancelled.stop_reason, SweepStopReason::Cancelled);
        assert!((1..store.candidates).contains(&cancelled.published));
        store.assert_claims_released(&runner);
        let resumed = runner.run_to_completion_from_store(
            &SweepRunOptions {
                workers: Some(2),
                ..SweepRunOptions::default()
            },
            &mut |_| {},
        )?;
        assert_eq!(resumed.stop_reason, SweepStopReason::Finished);
        assert_eq!(cancelled.published + resumed.published, store.candidates);
        store.assert_claims_released(&runner);
        Ok(())
    }

    #[test]
    fn pipelined_export_reports_durable_progress_cancels_and_resumes() -> Result<()> {
        let store = Store::new(544);
        let runner = store.runner(None);
        let cancel = Arc::new(AtomicBool::new(false));
        let output = store.root.join("cancelled.tsv");
        let options = SweepRunOptions {
            workers: Some(4),
            cancel: Some(Arc::clone(&cancel)),
            ..SweepRunOptions::default()
        };
        let mut last = 0;
        let (cancelled, staged) = runner.run_to_completion_with_export(
            &options,
            &mut |update| {
                assert!(update.published >= last);
                last = update.published;
                assert_eq!(
                    update.progress.candidate_count - update.progress.pending,
                    update.published
                );
                assert_eq!(update.progress.processed_this_call, Some(update.published));
                if update.published > 0 {
                    cancel.store(true, Ordering::SeqCst);
                }
            },
            &output,
        )?;
        assert_eq!(cancelled.stop_reason, SweepStopReason::Cancelled);
        assert!((1..store.candidates).contains(&cancelled.published));
        assert!(staged.is_none() && !output.exists());
        store.assert_claims_released(&runner);
        let resumed = runner.run_to_completion_from_store(
            &SweepRunOptions {
                workers: Some(4),
                ..SweepRunOptions::default()
            },
            &mut |_| {},
        )?;
        assert_eq!(resumed.stop_reason, SweepStopReason::Finished);
        assert_eq!(cancelled.published + resumed.published, store.candidates);
        assert_eq!(store.rows(), store.reference_rows());
        fs::remove_file(&store.snapshot)?;
        assert_eq!(
            super::super::export_pseudocode(
                &store.root,
                &store.binary_id,
                &store.sweep_id,
                &output
            )?,
            store.candidates
        );
        Ok(())
    }

    #[test]
    fn pipelined_export_accepts_an_independent_slice_and_reopens_its_records() -> Result<()> {
        let store = Store::new(544);
        // Let the first full group finish but hold later analysis workers
        // while an independent runner claims one untouched slice.
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let worker_gate = Arc::clone(&gate);
        let runner = store.runner(Some(Arc::new(move |index| {
            if index >= MAX_PACK_GROUP_BATCHES * MAX_SWEEP_SLICE_CANDIDATES {
                let (released, ready) = &*worker_gate;
                let (released, _) = ready
                    .wait_timeout_while(lock(released), Duration::from_secs(10), |flag| !*flag)
                    .unwrap();
                assert!(*released, "the independently claimed slice must finish");
            }
            None
        })));
        let peer = store.runner(None);
        let output = store.root.join("fresh.tsv");
        let mut competed = None;
        let (report, staged) = runner.run_to_completion_with_export(
            &SweepRunOptions {
                workers: Some(4),
                ..SweepRunOptions::default()
            },
            &mut |update| {
                if update.published == 0 || competed.is_some() {
                    return;
                }
                competed =
                    Some(peer.run_with_snapshot(MAX_SWEEP_SLICE_CANDIDATES, &store.snapshot));
                let (released, ready) = &*gate;
                *lock(released) = true;
                ready.notify_all();
            },
            &output,
        )?;
        let competing = competed.context("independent runner should have run")??;
        assert_eq!(
            competing.processed_this_call,
            Some(MAX_SWEEP_SLICE_CANDIDATES)
        );
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(
            report.published + MAX_SWEEP_SLICE_CANDIDATES,
            store.candidates
        );
        assert!(staged.is_none() && !output.exists());
        assert!(runner.export_lost().is_some());
        assert_eq!(store.rows(), store.reference_rows());
        store.assert_claims_released(&runner);
        store.assert_claims_released(&peer);
        fs::remove_file(&store.snapshot)?;
        assert_eq!(
            super::super::export_pseudocode(
                &store.root,
                &store.binary_id,
                &store.sweep_id,
                &output
            )?,
            store.candidates
        );
        Ok(())
    }

    #[test]
    fn pipelined_export_retries_a_candidate_without_losing_archive_order() -> Result<()> {
        let store = Store::new(270);
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let runner = store.runner(Some(Arc::new(move |index| {
            (index == 4 && seen.fetch_add(1, Ordering::SeqCst) == 0).then_some(Fault::Transient)
        })));
        let output = store.root.join("fresh.tsv");
        let (report, staged) = runner.run_to_completion_with_export(
            &SweepRunOptions {
                workers: Some(4),
                ..SweepRunOptions::default()
            },
            &mut |_| {},
            &output,
        )?;
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!((report.transient_retries, report.retries_exhausted), (1, 0));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(report.published, store.candidates);
        assert_eq!(store.rows(), store.reference_rows());
        // An early retry may make the ordered tee use its existing fallback.
        if let Some(staged) = staged {
            assert_eq!(staged.publish()?, Some(store.candidates));
        } else {
            assert!(runner.export_lost().is_some());
            super::super::export_pseudocode(
                &store.root,
                &store.binary_id,
                &store.sweep_id,
                &output,
            )?;
        }
        fs::remove_file(&store.snapshot)?;
        let checked = store.root.join("checked.tsv");
        super::super::export_pseudocode(&store.root, &store.binary_id, &store.sweep_id, &checked)?;
        assert_eq!(fs::read(output)?, fs::read(checked)?);
        store.assert_claims_released(&runner);
        Ok(())
    }

    /// A gate an analysis waits behind until the test opens it. Dropping
    /// the gate opens it, so a failed assertion leaves no thread waiting.
    struct Gate(Arc<(Mutex<bool>, Condvar)>);

    impl Gate {
        fn new() -> Self {
            Self(Arc::new((Mutex::new(false), Condvar::new())))
        }

        /// The wait for the analysis: it returns once the gate is open.
        fn waiter(&self) -> impl Fn() + Send + Sync + 'static {
            let gate = Arc::clone(&self.0);
            move || {
                let (open, opened) = &*gate;
                let mut open = lock(open);
                while !*open {
                    open = opened.wait(open).unwrap_or_else(|error| error.into_inner());
                }
            }
        }

        fn open(&self) {
            let (open, opened) = &*self.0;
            *lock(open) = true;
            opened.notify_all();
        }
    }

    impl Drop for Gate {
        fn drop(&mut self) {
            self.open();
        }
    }

    /// Analyzes a small store of its own to completion, with no deadline.
    ///
    /// The first analysis in a process builds the tables every later one
    /// shares, which takes about half a second in a debug build, and its
    /// time is the time of the candidate that happens to be first. A test
    /// that sets a per-candidate deadline calls this before its run and
    /// sets the deadline far above what a candidate of the fixture then
    /// takes (tens of milliseconds), so that the only candidate that
    /// reaches it is the one the test holds behind a gate.
    fn warm_up() {
        let store = Store::new(1);
        let runner = store.runner(None);
        let options = SweepRunOptions {
            workers: Some(1),
            ..SweepRunOptions::default()
        };
        let report = store.complete(&runner, &options);
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(report.progress.failed, 0);
    }

    #[test]
    fn pipelined_export_records_an_expired_deadline() -> Result<()> {
        warm_up();
        let store = Store::new(270);
        // Candidate 5 stays in its analysis until the run has returned: its
        // deadline expires whatever the machine is doing, and no other
        // candidate waits for anything.
        let gate = Gate::new();
        let wait = gate.waiter();
        let runner = store.runner(Some(Arc::new(move |index| {
            if index == 5 {
                wait();
            }
            None
        })));
        let output = store.root.join("fresh.tsv");
        let result = runner.run_to_completion_with_export(
            &SweepRunOptions {
                workers: Some(4),
                candidate_deadline: Some(Duration::from_secs(3)),
                ..SweepRunOptions::default()
            },
            &mut |_| {},
            &output,
        );
        gate.open();
        let (report, staged) = result?;
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(report.deadline_expired, 1);
        assert_eq!(report.progress.failed, 1);
        assert_eq!(report.published, store.candidates);
        assert!(staged.is_none() && !output.exists());
        assert_only_failed(&store, 5, SweepFailureKind::Deadline);
        store.assert_claims_released(&runner);
        Ok(())
    }

    fn leaf_address(functions: usize, leaf: usize) -> u64 {
        BASE + (functions * 5 + 1 + leaf * 8) as u64
    }

    #[test]
    fn an_empty_pack_commit_does_not_skip_the_ancestor_sync() -> Result<()> {
        use crate::store::SYNCED_DIRECTORIES;

        let store = Store::new(1);
        let runner = store.runner(None);

        // A group with no packs commits nothing and must not claim the
        // ancestors are durable.
        let mut empty = BatchWriter::new(&store.root, &store.binary_id)?;
        let previous = SYNCED_DIRECTORIES.with(|trace| trace.replace(Some(Vec::new())));
        runner.make_packs_durable(&[], Some(&mut empty))?;
        let synced = SYNCED_DIRECTORIES.with(|trace| trace.replace(previous).unwrap());
        assert!(synced.is_empty(), "empty commit synced {synced:?}");

        // The first container syncs the leaf and its four ancestors. Off
        // Unix, `sync_store_path` records only the leaf.
        let first_expected = if cfg!(unix) { 5 } else { 1 };
        let mut first = BatchWriter::new(&store.root, &store.binary_id)?;
        first.append(crate::batch_pack::EntryEncoder::derived(
            0x1000,
            Kind::Graph,
            [7; 32],
            b"first",
        ))?;
        let previous = SYNCED_DIRECTORIES.with(|trace| trace.replace(Some(Vec::new())));
        runner.make_packs_durable(&[], Some(&mut first))?;
        let synced = SYNCED_DIRECTORIES.with(|trace| trace.replace(previous).unwrap());
        assert_eq!(
            synced.len(),
            first_expected,
            "first commit synced {synced:?}"
        );

        // Later containers only need the directory that gained a name.
        let mut second = BatchWriter::new(&store.root, &store.binary_id)?;
        second.append(crate::batch_pack::EntryEncoder::derived(
            0x2000,
            Kind::Graph,
            [8; 32],
            b"second",
        ))?;
        let previous = SYNCED_DIRECTORIES.with(|trace| trace.replace(Some(Vec::new())));
        runner.make_packs_durable(&[], Some(&mut second))?;
        let synced = SYNCED_DIRECTORIES.with(|trace| trace.replace(previous).unwrap());
        assert_eq!(synced.len(), 1, "later commit synced {synced:?}");
        Ok(())
    }

    /// Run `runner` to the end with the slice loop, which analyzes on the
    /// calling thread, and return each directory whose sync was requested.
    fn slices_with_syncs(store: &Store, runner: &SweepRunner) -> Result<Vec<PathBuf>> {
        use crate::store::SYNCED_DIRECTORIES;

        let image = store.image();
        let previous = SYNCED_DIRECTORIES.with(|trace| trace.replace(Some(Vec::new())));
        let run = (|| {
            while runner.run(MAX_SWEEP_SLICE_CANDIDATES, &image)?.pending > 0 {}
            Ok(())
        })();
        let synced = SYNCED_DIRECTORIES.with(|trace| trace.replace(previous).unwrap());
        run.map(|()| synced)
    }

    fn syncs_of(synced: &[PathBuf], directory: &Path) -> usize {
        synced.iter().filter(|path| *path == directory).count()
    }

    /// A second sweep of a swept binary, under another plan, pins the packs
    /// of the first. All of them are reached through one directory, so it
    /// needs one sync per result batch, as the first sweep made, and not
    /// one (with its ancestors) per function.
    #[test]
    fn a_second_sweep_syncs_the_reused_packs_once_per_batch() -> Result<()> {
        let mut store = Store::new(69);
        let batches = store.candidates.div_ceil(MAX_SWEEP_SLICE_CANDIDATES);
        let packs = crate::batch_pack::directory(&store.root, &store.binary_id)?;
        let first = slices_with_syncs(&store, &store.runner(None))?;
        assert_eq!(syncs_of(&first, &packs), batches);
        let rows = store.rows();
        let containers = fs::read_dir(&packs)?.count();

        store.plan_again();
        let runner = store.runner(None);
        let results = runner.directory.join("results");
        let second = slices_with_syncs(&store, &runner)?;
        assert_eq!(syncs_of(&second, &packs), batches, "{second:?}");
        assert!(
            second.len() <= first.len(),
            "first sweep: {first:?}\nsecond sweep: {second:?}"
        );
        // The packs' barrier comes before the results that pin them.
        let order: Vec<_> = second
            .iter()
            .filter(|path| **path == packs || **path == results)
            .skip_while(|path| **path == results)
            .collect();
        assert_eq!(order.len(), 2 * batches);
        assert!(order.chunks(2).all(|pair| pair == [&packs, &results]));
        // Every pack was reused, and the rows are those of the first sweep.
        assert_eq!(fs::read_dir(&packs)?.count(), containers);
        assert_eq!(store.rows(), rows);
        store.assert_claims_released(&runner);
        Ok(())
    }

    /// After an interrupted sweep, another plan finds some packs stored and
    /// makes the rest. The commit of a group's new container syncs the one
    /// directory that also holds the containers the group reuses.
    #[test]
    fn a_group_that_reuses_some_packs_and_adds_others_syncs_them_once() -> Result<()> {
        use crate::store::SYNCED_DIRECTORIES;

        let mut store = Store::new(69);
        let interrupted = store.runner(None);
        let pending = interrupted.run(MAX_SWEEP_SLICE_CANDIDATES, store.image())?;
        assert_eq!(
            pending.pending,
            store.candidates - MAX_SWEEP_SLICE_CANDIDATES
        );
        let packs = crate::batch_pack::directory(&store.root, &store.binary_id)?;
        assert_eq!(fs::read_dir(&packs)?.count(), 1);

        let first = store.sweep_id.clone();
        store.plan_again();
        let runner = store.runner(None);
        let options = SweepRunOptions {
            workers: Some(1),
            progress_interval: Duration::MAX,
            ..SweepRunOptions::default()
        };
        let previous = SYNCED_DIRECTORIES.with(|trace| trace.replace(Some(Vec::new())));
        let report = runner.run_to_completion(&options, store.image(), &mut |_| {});
        let synced = SYNCED_DIRECTORIES.with(|trace| trace.replace(previous).unwrap());
        assert_eq!(report?.published, store.candidates);
        assert_eq!(syncs_of(&synced, &packs), 1, "{synced:?}");
        let results = runner.directory.join("results");
        let linked = synced.iter().rposition(|path| *path == results).unwrap();
        assert!(synced[..linked].contains(&packs));
        // One container for the rows the interrupted sweep had not reached.
        assert_eq!(fs::read_dir(&packs)?.count(), 2);
        store.complete(&interrupted, &options);
        assert_eq!(store.rows(), store.rows_of(&first));
        Ok(())
    }

    /// No row that pins a reused pack is linked while the directory that
    /// holds the pack is not known to be durable.
    #[test]
    fn a_reused_pack_is_pinned_only_after_its_directory_sync_succeeded() -> Result<()> {
        use crate::store::FAILING_DIRECTORY_SYNCS;

        let mut store = Store::new(40);
        store.complete(&store.runner(None), &SweepRunOptions::default());
        let rows = store.rows();
        store.plan_again();
        let packs = crate::batch_pack::directory(&store.root, &store.binary_id)?;
        // Off Unix only the sync of the directory alone can be made to fail.
        let mut plans = vec![(true, 1), (true, 2), (true, PUBLISH_ATTEMPTS)];
        if cfg!(unix) {
            plans.extend([(false, 1), (false, PUBLISH_ATTEMPTS)]);
        }
        let fail = |failures| {
            FAILING_DIRECTORY_SYNCS.with(|failing| {
                failing.replace(Some((packs.clone(), failures)));
            });
        };
        for (chain_synced, failures) in plans {
            store.remove_results();
            let runner = store.runner(None);
            let results = runner.directory.join("results");
            if chain_synced {
                let _ = runner.packs_chain_synced.set(());
            }
            // One group of both batches.
            let options = SweepRunOptions {
                workers: Some(2),
                progress_interval: Duration::MAX,
                ..SweepRunOptions::default()
            };
            fail(failures);
            let run = runner.run_to_completion(&options, store.image(), &mut |_| {});
            let left = FAILING_DIRECTORY_SYNCS.with(|failing| failing.take());
            assert_eq!(left, Some((packs.clone(), 0)));
            if failures == PUBLISH_ATTEMPTS {
                let error = format!("{:#}", run.unwrap_err());
                assert!(
                    error.starts_with("publishing sweep results: syncing directory "),
                    "{error}"
                );
                assert_eq!(fs::read_dir(&results)?.count(), 0);
                assert_eq!(runner.packs_chain_synced.get().is_some(), chain_synced);
                // A slice does not retry. It links nothing either.
                fail(1);
                let slice = runner.run(MAX_SWEEP_SLICE_CANDIDATES, store.image());
                let left = FAILING_DIRECTORY_SYNCS.with(|failing| failing.take());
                assert_eq!(left, Some((packs.clone(), 0)));
                assert!(slice.is_err());
                assert_eq!(fs::read_dir(&results)?.count(), 0);
                assert_eq!(
                    store.complete(&runner, &options).published,
                    store.candidates
                );
            } else {
                assert_eq!(run?.published, store.candidates, "{failures} failures");
            }
            assert_eq!(store.rows(), rows);
            store.assert_claims_released(&runner);
        }
        Ok(())
    }

    /// A pack file is reached through its function's own directory, which
    /// every function that reuses one still syncs, once. A binary with no
    /// batch containers has no directory of them whose ancestors could be
    /// taken for synced.
    #[test]
    fn a_second_sweep_syncs_each_reused_pack_files_directory() -> Result<()> {
        let mut store = Store::new(4);
        let mut files = store.runner(None);
        files.use_function_files();
        assert_eq!(files.run(32, store.image())?.pending, 0);
        let rows = store.rows();

        store.plan_again();
        let runner = store.runner(None);
        let results = runner.directory.join("results");
        let synced = slices_with_syncs(&store, &runner)?;
        let linked = synced.iter().rposition(|path| *path == results).unwrap();
        for &(address, _) in &runner.addresses {
            let function = crate::store::function_dir(&store.root, &store.binary_id, address)?;
            assert_eq!(syncs_of(&synced, &function), 1, "{synced:?}");
            assert!(synced[..linked].contains(&function));
        }
        assert!(!crate::batch_pack::directory(&store.root, &store.binary_id)?.exists());
        assert!(runner.packs_chain_synced.get().is_none());
        assert_eq!(store.rows(), rows);
        Ok(())
    }

    #[test]
    fn grouped_publication_keeps_each_linked_prefix_and_exact_batch_bytes() -> Result<()> {
        for (functions, batches, linked_prefix) in
            [(35, 2, 1), (110, 4, 1), (110, 4, 2), (110, 4, 3)]
        {
            let store = Store::new(functions);
            let runner = store.runner(None);
            let results = runner.directory.join("results");
            let rows: Vec<_> = runner
                .addresses
                .iter()
                .enumerate()
                .map(|(index, (address, _))| {
                    (index, SweepResult::failed(*address, "fixture".into()))
                })
                .collect();
            let expected = store.root.join("expected-batches");
            fs::create_dir(&expected)?;
            for batch in rows.chunks(MAX_SWEEP_SLICE_CANDIDATES) {
                sweep_results::publish_compressed_batch(&expected, batch)?;
            }
            let assert_expected = || -> Result<()> {
                assert_eq!(fs::read_dir(&results)?.count(), batches);
                for file in fs::read_dir(&expected)? {
                    let file = file?;
                    assert_eq!(
                        fs::read(results.join(file.file_name()))?,
                        fs::read(file.path())?
                    );
                }
                Ok(())
            };
            // Linked files are moved away so that linking one again shows.
            let aside = store.root.join("linked-batches");
            fs::create_dir(&aside)?;
            let move_all = |from: &Path, to: &Path| -> Result<usize> {
                let names = fs::read_dir(from)?
                    .map(|file| Ok(file?.file_name()))
                    .collect::<Result<Vec<_>>>()?;
                for name in &names {
                    fs::rename(from.join(name), to.join(name))?;
                }
                Ok(names.len())
            };

            // A later link failed after a prefix reached publication.
            for batch in rows.chunks(MAX_SWEEP_SLICE_CANDIDATES).take(linked_prefix) {
                let staged = sweep_results::stage_compressed_batch(&results, batch)?;
                staged.sync()?;
                staged.link()?;
            }
            assert_eq!(move_all(&results, &aside)?, linked_prefix);
            let mut container = BatchWriter::new(&store.root, &store.binary_id)?;
            let mut linked = linked_prefix;
            runner.publish_batch_group(&rows, &mut container, &mut linked, &mut None)?;
            assert_eq!(linked, batches);
            assert_eq!(move_all(&results, &aside)?, batches - linked_prefix);

            // A retry after the last link only needs the directory barrier.
            runner.publish_batch_group(&rows, &mut container, &mut linked, &mut None)?;
            assert_eq!(fs::read_dir(&results)?.count(), 0);
            assert_eq!(move_all(&aside, &results)?, batches);
            assert_expected()?;

            // A group published again from its first batch keeps every file.
            let mut relinked = 0;
            runner.publish_batch_group(&rows, &mut container, &mut relinked, &mut None)?;
            assert_eq!(relinked, batches);
            assert_expected()?;
        }
        Ok(())
    }

    #[test]
    fn full_sweep_image_keeps_checked_code_and_layout_together() -> Result<()> {
        let store = Store::new(2);
        let path = store.root.join("capture.elf");
        let original = fs::read(&store.snapshot)?;
        fs::write(&path, &original)?;
        let capture = SweepImageInput::default();
        let image = capture.open(&store.root, &store.binary_id, || Ok(path.clone()))?;
        assert_eq!(image.info.entry, Some(BASE));
        assert_eq!(image.read_code(BASE, 5)?, original[0x100..0x105]);

        let mut changed = original.clone();
        changed[24..32].copy_from_slice(&leaf_address(2, 0).to_le_bytes());
        changed[0x100] = 0xcc;
        fs::write(&path, changed)?;
        let unrelated = Image::open(&path)?;
        assert_eq!(unrelated.info.entry, Some(leaf_address(2, 0)));
        assert_eq!(unrelated.read_code(BASE, 1)?, [0xcc]);
        assert_eq!(image.info.entry, Some(BASE));
        assert_eq!(image.read_code(BASE, 5)?, original[0x100..0x105]);
        let worker = capture.open(&store.root, &store.binary_id, || {
            anyhow::bail!("a later worker must re-use the existing capture")
        })?;
        assert_eq!(worker.info.entry, Some(BASE));
        assert_eq!(worker.read_code(BASE, 5)?, original[0x100..0x105]);

        let retry = SweepImageInput::default();
        let error = retry
            .open(&store.root, &store.binary_id, || Ok(path.clone()))
            .err()
            .context("a different input must fail verification")?;
        assert!(error.to_string().contains("failed SHA-256 verification"));
        fs::write(&path, &original)?;
        let recovered = retry.open(&store.root, &store.binary_id, || Ok(path))?;
        assert_eq!(recovered.read_code(BASE, 5)?, original[0x100..0x105]);
        Ok(())
    }

    #[test]
    fn full_sweep_keeps_callee_body_input_scoped_and_uses_the_verified_bytes() -> Result<()> {
        use crate::decompile::{callees, calls::CalleeSource};
        use crate::ir::CallConvention;

        let store = Store::new(2);
        let cache = SweepCalleeNames::default();
        let file_image = Image::open(&store.snapshot)?;
        let ordinary = callees::for_sweep(&store.root, &store.binary_id, &file_image, &cache);
        drop(file_image);

        let source = SweepImageInput::default();
        let image = source.open(&store.root, &store.binary_id, || Ok(store.snapshot.clone()))?;
        let scoped = callees::for_sweep(&store.root, &store.binary_id, &image, &cache);
        assert!(!Arc::ptr_eq(&scoped, &ordinary));
        fs::remove_file(&store.snapshot)?;

        // Neither lazy body reader was initialized before removing the file.
        let leaf = leaf_address(2, 0);
        let convention = CallConvention::SysvAmd64;
        assert_eq!(scoped.argument_reads(leaf, convention), Some(0));
        assert_eq!(ordinary.argument_reads(leaf, convention), None);

        let worker = source.open(&store.root, &store.binary_id, || {
            anyhow::bail!("the existing capture must be usable without reopening the path")
        })?;
        let reused = callees::for_sweep(&store.root, &store.binary_id, &worker, &cache);
        assert!(Arc::ptr_eq(&scoped, &reused));
        let other_cache = SweepCalleeNames::default();
        let unavailable = callees::for_sweep(&store.root, &store.binary_id, &worker, &other_cache);
        assert!(unavailable.partial);
        assert_eq!(unavailable.argument_reads(leaf, convention), None);
        Ok(())
    }

    impl Store {
        fn new(functions: usize) -> Self {
            Self::from_elf(&Self::elf(functions), functions + 1)
        }

        fn elf(functions: usize) -> Vec<u8> {
            let entry_len = functions * 5 + 1;
            let mut code = Vec::new();
            for leaf in 0..functions {
                let next = (leaf * 5 + 5) as i32;
                let target = (entry_len + leaf * 8) as i32;
                code.push(0xe8);
                code.extend_from_slice(&(target - next).to_le_bytes());
            }
            code.push(0xc3);
            for leaf in 0..functions {
                code.push(0xb8);
                code.extend_from_slice(&(leaf as u32).to_le_bytes());
                code.extend_from_slice(&[0xc3, 0xcc, 0xcc]);
            }
            let mut elf = vec![0_u8; 0x100 + code.len()];
            elf[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
            elf[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
            elf[18..20].copy_from_slice(&62_u16.to_le_bytes()); // EM_X86_64
            elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
            elf[24..32].copy_from_slice(&BASE.to_le_bytes());
            elf[32..40].copy_from_slice(&64_u64.to_le_bytes());
            elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
            elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
            elf[56..58].copy_from_slice(&1_u16.to_le_bytes());
            elf[64..68].copy_from_slice(&1_u32.to_le_bytes()); // PT_LOAD
            elf[68..72].copy_from_slice(&5_u32.to_le_bytes()); // PF_R | PF_X
            elf[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
            elf[80..88].copy_from_slice(&BASE.to_le_bytes());
            elf[96..104].copy_from_slice(&(code.len() as u64).to_le_bytes());
            elf[104..112].copy_from_slice(&(code.len() as u64).to_le_bytes());
            elf[0x100..].copy_from_slice(&code);
            elf
        }

        /// As [`Store::elf`], with a symbol table that names every function
        /// and calls the last leaf `last`. The table has a page of the file
        /// to itself: the symbols at 0x2000, their strings at 0x4000, the
        /// section names at 0x4100 and the section headers at 0x5000 (ELF
        /// gABI: 24-byte `Elf64_Sym`, 64-byte `Elf64_Shdr`).
        fn elf_with_symbols(functions: usize, last: &str) -> Vec<u8> {
            assert!(functions * 13 + 1 < 0xf00 && last.len() == 5);
            let mut elf = Self::elf(functions);
            let code_len = elf.len() - 0x100;
            elf.resize(0x5000 + 5 * 64, 0);
            let strings = format!("\0leaf\0entry\0{last}\0");
            elf[0x4000..0x4000 + strings.len()].copy_from_slice(strings.as_bytes());
            let section_names = b"\0.text\0.symtab\0.strtab\0.shstrtab\0";
            elf[0x4100..0x4100 + section_names.len()].copy_from_slice(section_names);
            let mut symbol = |index: usize, name: u32, value: u64, size: u64| {
                let at = 0x2000 + index * 24;
                elf[at..at + 4].copy_from_slice(&name.to_le_bytes());
                elf[at + 4] = 0x12; // STB_GLOBAL, STT_FUNC
                elf[at + 6..at + 8].copy_from_slice(&1_u16.to_le_bytes());
                elf[at + 8..at + 16].copy_from_slice(&value.to_le_bytes());
                elf[at + 16..at + 24].copy_from_slice(&size.to_le_bytes());
            };
            symbol(1, 6, BASE, (functions * 5 + 1) as u64);
            for leaf in 0..functions {
                let name = if leaf + 1 == functions { 12 } else { 1 };
                symbol(2 + leaf, name, leaf_address(functions, leaf), 6);
            }
            let mut section = |index: usize, fields: [u64; 9]| {
                let at = 0x5000 + index * 64;
                let [name, kind, flags, address, offset, size, link, info, entry] = fields;
                elf[at..at + 4].copy_from_slice(&(name as u32).to_le_bytes());
                elf[at + 4..at + 8].copy_from_slice(&(kind as u32).to_le_bytes());
                elf[at + 8..at + 16].copy_from_slice(&flags.to_le_bytes());
                elf[at + 16..at + 24].copy_from_slice(&address.to_le_bytes());
                elf[at + 24..at + 32].copy_from_slice(&offset.to_le_bytes());
                elf[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
                elf[at + 40..at + 44].copy_from_slice(&(link as u32).to_le_bytes());
                elf[at + 44..at + 48].copy_from_slice(&(info as u32).to_le_bytes());
                elf[at + 48..at + 56].copy_from_slice(&1_u64.to_le_bytes());
                elf[at + 56..at + 64].copy_from_slice(&entry.to_le_bytes());
            };
            // .text (PROGBITS, ALLOC | EXECINSTR), .symtab, .strtab, .shstrtab
            section(1, [1, 1, 6, BASE, 0x100, code_len as u64, 0, 0, 0]);
            let symbols = (functions + 2) as u64;
            section(2, [7, 2, 0, 0, 0x2000, symbols * 24, 3, 1, 24]);
            section(3, [15, 3, 0, 0, 0x4000, strings.len() as u64, 0, 0, 0]);
            section(
                4,
                [23, 3, 0, 0, 0x4100, section_names.len() as u64, 0, 0, 0],
            );
            elf[40..48].copy_from_slice(&0x5000_u64.to_le_bytes()); // e_shoff
            elf[58..60].copy_from_slice(&64_u16.to_le_bytes()); // e_shentsize
            elf[60..62].copy_from_slice(&5_u16.to_le_bytes()); // e_shnum
            elf[62..64].copy_from_slice(&4_u16.to_le_bytes()); // e_shstrndx
            elf
        }

        fn from_elf(elf: &[u8], candidates: usize) -> Self {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let serial = NEXT_STORE.fetch_add(1, Ordering::Relaxed);
            #[cfg(windows)]
            let base = PathBuf::from(std::env::var_os("LOCALAPPDATA").unwrap());
            #[cfg(not(windows))]
            let base = std::env::temp_dir();
            let root = base.join(format!("zword-run-{}-{now}-{serial}", std::process::id()));
            #[cfg(windows)]
            crate::windows_path_trust::windows_profile::preflight_confidential_directory(&root)
                .unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            }
            #[cfg(not(unix))]
            fs::create_dir(&root).unwrap();
            #[cfg(windows)]
            crate::windows_path_trust::windows_profile::admit_or_protect_empty_confidential_directory(&root).unwrap();
            let source = root.join("fixture.elf");
            fs::write(&source, elf).unwrap();
            let snapshot = snapshot_input(&source, &root, 1 << 16).unwrap();
            let prepared =
                prepare_sweep(&root, &snapshot.binary_id, DiscoveryLimits::default()).unwrap();
            // The entry and every call target are candidates.
            assert_eq!(prepared.candidate_count, candidates);
            Self {
                root,
                binary_id: snapshot.binary_id,
                sweep_id: prepared.sweep_id,
                snapshot: snapshot.path,
                candidates,
            }
        }

        /// Run to completion on the paged verified capture a CLI sweep run
        /// reads. `at_candidate` is called once on the worker, when it
        /// starts that candidate, with the capture.
        fn complete_on_capture(
            &self,
            workers: usize,
            at_candidate: Option<(
                usize,
                Box<dyn Fn(&crate::image::input::PagedSnapshot) + Send + Sync>,
            )>,
        ) -> Result<SweepRunReport> {
            let input = Arc::new(SweepImageInput::for_workers(workers));
            let hook: Option<FaultHook> = at_candidate.map(|(candidate, act)| {
                let (input, done) = (Arc::clone(&input), AtomicBool::new(false));
                Arc::new(move |index| {
                    if index == candidate && !done.swap(true, Ordering::SeqCst) {
                        act(&input.capture().expect("the worker opened the capture"));
                    }
                    None
                }) as FaultHook
            });
            let runner = self.runner(hook);
            let (root, binary_id, snapshot) = (
                self.root.clone(),
                self.binary_id.clone(),
                self.snapshot.clone(),
            );
            let report = runner.run_to_completion(
                &SweepRunOptions {
                    workers: Some(workers),
                    progress_interval: Duration::from_secs(3600),
                    ..SweepRunOptions::default()
                },
                move || input.open(&root, &binary_id, || Ok(snapshot.clone())),
                &mut |_| {},
            );
            self.assert_claims_released(&runner);
            report
        }

        /// A closure that flips one byte of the stored snapshot in place.
        fn corrupter(&self, offset: u64) -> impl Fn() + Send + Sync + 'static {
            let snapshot = self.snapshot.clone();
            move || Self::corrupt(&snapshot, offset)
        }

        fn corrupt(snapshot: &std::path::Path, offset: u64) {
            use std::io::{Read, Seek, SeekFrom};
            let mut permissions = fs::metadata(snapshot).unwrap().permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            permissions.set_readonly(false);
            fs::set_permissions(snapshot, permissions).unwrap();
            let mut file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(snapshot)
                .unwrap();
            let mut byte = [0];
            file.seek(SeekFrom::Start(offset)).unwrap();
            file.read_exact(&mut byte).unwrap();
            file.seek(SeekFrom::Start(offset)).unwrap();
            file.write_all(&[byte[0] ^ 0x40]).unwrap();
            file.sync_all().unwrap();
        }

        fn runner(&self, hook: Option<FaultHook>) -> SweepRunner {
            let runner = SweepRunner::open(&self.root, &self.binary_id, &self.sweep_id).unwrap();
            *lock(&runner.context.fault) = hook;
            runner
        }

        fn image(&self) -> impl Fn() -> Result<Image> + Send + Sync + 'static {
            let (root, binary_id) = (self.root.clone(), self.binary_id.clone());
            move || Image::open(&open_snapshot(&root, &binary_id)?)
        }

        fn complete(&self, runner: &SweepRunner, options: &SweepRunOptions) -> SweepRunReport {
            runner
                .run_to_completion(options, self.image(), &mut |_| {})
                .unwrap()
        }

        /// Plan another sweep of the same candidates, under a discovery
        /// limit this input does not reach, and make it the store's sweep.
        fn plan_again(&mut self) {
            let limits = DiscoveryLimits::default();
            let limits = DiscoveryLimits {
                max_scan_bytes: limits.max_scan_bytes - 1,
                ..limits
            };
            let prepared = prepare_sweep(&self.root, &self.binary_id, limits).unwrap();
            assert_ne!(prepared.sweep_id, self.sweep_id);
            assert_eq!(prepared.candidate_count, self.candidates);
            assert_eq!(prepared.pending, self.candidates);
            self.sweep_id = prepared.sweep_id;
        }

        /// Forget every result row of the sweep. Its packs stay.
        fn remove_results(&self) {
            let sweep = sweep_dir(&self.root, &self.binary_id, &self.sweep_id).unwrap();
            for file in fs::read_dir(sweep.join("results")).unwrap() {
                fs::remove_file(file.unwrap().path()).unwrap();
            }
        }

        /// The serialized result of every candidate, `null` when pending.
        fn rows(&self) -> Vec<String> {
            self.rows_of(&self.sweep_id)
        }

        fn rows_of(&self, sweep_id: &str) -> Vec<String> {
            let mut rows = Vec::new();
            let mut offset = Some(0);
            while let Some(start) = offset {
                let page =
                    read_sweep_page(&self.root, &self.binary_id, sweep_id, start, 128).unwrap();
                for entry in page.entries {
                    rows.push(serde_json::to_string(&entry.result).unwrap());
                }
                offset = page.next_offset;
            }
            assert_eq!(rows.len(), self.candidates);
            rows
        }

        fn row(&self, index: usize) -> SweepResult {
            let page =
                read_sweep_page(&self.root, &self.binary_id, &self.sweep_id, index, 1).unwrap();
            page.entries.into_iter().next().unwrap().result.unwrap()
        }

        /// Every claim can be taken, so none leaked from a finished call.
        fn assert_claims_released(&self, runner: &SweepRunner) {
            assert!(lock(&runner.local_claims).iter().all(|held| !held));
            let claims = sweep_dir(&self.root, &self.binary_id, &self.sweep_id)
                .unwrap()
                .join("claims");
            for index in 0..self.candidates {
                let claim = open_lock(&claims.join(format!("{index}.lock"))).unwrap();
                claim
                    .try_lock()
                    .unwrap_or_else(|error| panic!("claim {index} is still held: {error}"));
                // A child between fork and exec can also inherit the probe.
                #[cfg(unix)]
                claim.unlock().unwrap();
            }
            for chunk in 0..self.candidates.div_ceil(CLAIM_CHUNK) {
                let claim = open_lock(&claims.join(format!("chunk-{chunk}.lock"))).unwrap();
                claim
                    .try_lock()
                    .unwrap_or_else(|error| panic!("claim chunk {chunk} is still held: {error}"));
                #[cfg(unix)]
                claim.unlock().unwrap();
            }
        }

        /// The same discovery under an older writable profile, as a store
        /// written by an earlier release holds it. Returns the sweep ID.
        fn legacy_plan(&self, name: &str) -> String {
            let (_, manifest) = open_sweep(&self.root, &self.binary_id, &self.sweep_id).unwrap();
            let profile = profile(name);
            let id = profile_id_for(manifest.discovery.limits, &profile).unwrap();
            assert_ne!(id, self.sweep_id);
            let directory = sweep_dir(&self.root, &self.binary_id, &id).unwrap();
            fs::create_dir_all(directory.join("results")).unwrap();
            fs::create_dir_all(directory.join("claims")).unwrap();
            publish_json(
                &directory.join("manifest.json"),
                &Manifest {
                    sweep_id: id.clone(),
                    profile_version: Some(name.to_owned()),
                    profile: Some(profile),
                    ..manifest
                },
                MAX_MANIFEST_BYTES,
            )
            .unwrap();
            id
        }

        /// The pack file name and bytes of every graph and decompilation
        /// the sweep's rows pin, whichever layout stores them.
        fn pinned_packs(&self, sweep_id: &str) -> Vec<(String, Vec<u8>)> {
            let mut packs = Vec::new();
            for index in 0..self.candidates {
                let page =
                    read_sweep_page(&self.root, &self.binary_id, sweep_id, index, 1).unwrap();
                let Some(row) = page.entries.into_iter().next().unwrap().result else {
                    continue;
                };
                let (root, binary, address) = (&self.root, &self.binary_id, row.address);
                if let Some(id) = &row.graph_artifact_id {
                    let pack =
                        crate::store::export_function_pack(root, binary, address, id, 1 << 24);
                    packs.push((format!("{address:016x}/manifest-{id}.pack"), pack.unwrap()));
                }
                if let Some(id) = &row.decompilation_artifact_id {
                    let pack = crate::decomp_store::export_decompilation_pack(
                        root,
                        binary,
                        address,
                        id,
                        1 << 24,
                    );
                    packs.push((
                        format!("{address:016x}/decompilation-{id}.pack"),
                        pack.unwrap(),
                    ));
                }
            }
            packs
        }

        /// The path below the store and the bytes of every graph and
        /// semantic pack, and of every file in one sweep's result directory.
        fn artifacts(&self, sweep_id: &str) -> Vec<(PathBuf, Vec<u8>)> {
            fn walk(directory: &Path, found: &mut Vec<PathBuf>) {
                for entry in fs::read_dir(directory).unwrap() {
                    let path = entry.unwrap().path();
                    if path.is_dir() {
                        walk(&path, found);
                    } else {
                        found.push(path);
                    }
                }
            }
            let mut files = Vec::new();
            walk(&self.root.join("objects"), &mut files);
            files.retain(|path| path.extension().is_some_and(|kind| kind == "pack"));
            let results = sweep_dir(&self.root, &self.binary_id, sweep_id)
                .unwrap()
                .join("results");
            walk(&results, &mut files);
            files.sort();
            files
                .into_iter()
                .map(|path| {
                    let bytes = fs::read(&path).unwrap();
                    (path.strip_prefix(&self.root).unwrap().to_owned(), bytes)
                })
                .collect()
        }

        /// A second store of the same input swept by the plain slice loop.
        fn reference_rows(&self) -> Vec<String> {
            self.reference_rows_of(&Store::elf(self.candidates - 1))
        }

        /// The rows the slice loop publishes for `elf` from its plain file.
        fn reference_rows_of(&self, elf: &[u8]) -> Vec<String> {
            let reference = Store::from_elf(elf, self.candidates);
            assert_eq!(reference.sweep_id, self.sweep_id);
            let runner = reference.runner(None);
            let image = reference.image();
            loop {
                let progress = runner.run(MAX_SWEEP_SLICE_CANDIDATES, &image).unwrap();
                if progress.pending == 0 {
                    assert_eq!(progress.failed, 0);
                    break;
                }
            }
            reference.rows()
        }
    }

    impl Drop for Store {
        fn drop(&mut self) {
            if let Ok(metadata) = self.snapshot.metadata() {
                let mut permissions = metadata.permissions();
                #[allow(clippy::permissions_set_readonly_false)]
                permissions.set_readonly(false);
                let _ = fs::set_permissions(&self.snapshot, permissions);
            }
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    fn fault_at(target: usize, fault: Fault) -> Option<FaultHook> {
        Some(Arc::new(move |index| (index == target).then_some(fault)))
    }

    fn assert_only_failed(store: &Store, failed: usize, kind: SweepFailureKind) -> SweepResult {
        let expected = store.reference_rows();
        let rows = store.rows();
        for (index, (row, reference)) in rows.iter().zip(&expected).enumerate() {
            if index != failed {
                assert_eq!(row, reference, "candidate {index}");
            }
        }
        let row = store.row(failed);
        assert_eq!(row.status, SweepResultStatus::Failed);
        assert_eq!(row.failure_kind(), Some(kind));
        assert!(row.graph_artifact_id.is_none() && row.decompilation_artifact_id.is_none());
        row
    }

    #[test]
    fn fixture_candidates_are_the_entry_and_each_call_target() {
        let store = Store::new(5);
        let page = read_sweep_page(&store.root, &store.binary_id, &store.sweep_id, 0, 6).unwrap();
        let addresses: Vec<_> = page
            .entries
            .iter()
            .map(|entry| entry.candidate.address)
            .collect();
        let mut expected = vec![BASE];
        expected.extend((0..5).map(|leaf| leaf_address(5, leaf)));
        assert_eq!(addresses, expected);
    }

    #[test]
    fn slice_records_a_panic_for_one_candidate_and_publishes_the_rest() {
        let store = Store::new(5);
        let runner = store.runner(fault_at(2, Fault::Panic));
        let progress = runner.run(6, store.image()).unwrap();
        assert_eq!(progress.processed_this_call, Some(6));
        assert_eq!((progress.pending, progress.failed), (0, 1));
        assert_eq!(progress.status, SweepStatus::Partial);
        let row = assert_only_failed(&store, 2, SweepFailureKind::Panic);
        assert_eq!(row.address, leaf_address(5, 1));
        let diagnostic = row.error.unwrap();
        assert!(
            diagnostic.starts_with("panic: injected fault for candidate 2 at ")
                && diagnostic.contains("sweep.rs:"),
            "{diagnostic}"
        );
        store.assert_claims_released(&runner);
        // The failed row is durable: nothing is claimed again.
        let again = runner
            .run(6, || panic!("a finished sweep opens no image"))
            .unwrap();
        assert_eq!(again.processed_this_call, Some(0));
    }

    #[test]
    fn run_records_a_panic_for_one_candidate_and_publishes_the_rest() {
        let store = Store::new(40);
        let runner = store.runner(fault_at(17, Fault::Panic));
        let options = SweepRunOptions {
            workers: Some(4),
            ..SweepRunOptions::default()
        };
        let report = store.complete(&runner, &options);
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!((report.published, report.panicked), (41, 1));
        assert_eq!((report.progress.pending, report.progress.failed), (0, 1));
        let row = assert_only_failed(&store, 17, SweepFailureKind::Panic);
        assert!(row.error.unwrap().starts_with("panic: injected fault"));
        store.assert_claims_released(&runner);
    }

    /// Issue #4: an analysis that ends the process (a stack overflow) left
    /// its candidate pending, and every resumed sweep died on it again. The
    /// candidate a dead process was analyzing is recorded as failed and not
    /// analyzed: candidate 2 would panic if it were analyzed, and the rest
    /// are published as a clean run publishes them.
    #[test]
    fn slice_records_the_candidate_a_dead_process_was_analyzing() {
        let store = Store::new(5);
        let claims = sweep_dir(&store.root, &store.binary_id, &store.sweep_id)
            .unwrap()
            .join("claims");
        fs::create_dir_all(&claims).unwrap();
        super::super::in_flight::leave_dead_journal(&claims, 2);
        let runner = store.runner(fault_at(2, Fault::Panic));
        let progress = runner.run(6, store.image()).unwrap();
        assert_eq!((progress.pending, progress.failed), (0, 1));
        let row = assert_only_failed(&store, 2, SweepFailureKind::Aborted);
        let diagnostic = row.error.unwrap();
        assert!(
            diagnostic.starts_with("aborted: analysis aborted the process"),
            "{diagnostic}"
        );
        store.assert_claims_released(&runner);
        drop(runner);
        // The journal stays until the row is published; the next runner
        // finds the row and removes it. A finished run leaves none of its own.
        assert_eq!(super::super::in_flight::journal_files(&claims).len(), 1);
        let again = store.runner(None);
        let progress = again
            .run(6, || panic!("a finished sweep opens no image"))
            .unwrap();
        assert_eq!(progress.processed_this_call, Some(0));
        drop(again);
        assert!(super::super::in_flight::journal_files(&claims).is_empty());
    }

    #[test]
    fn run_records_the_candidate_a_dead_process_was_analyzing() {
        let store = Store::new(40);
        let claims = sweep_dir(&store.root, &store.binary_id, &store.sweep_id)
            .unwrap()
            .join("claims");
        fs::create_dir_all(&claims).unwrap();
        super::super::in_flight::leave_dead_journal(&claims, 17);
        let runner = store.runner(fault_at(17, Fault::Panic));
        let options = SweepRunOptions {
            workers: Some(4),
            ..SweepRunOptions::default()
        };
        let report = store.complete(&runner, &options);
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!((report.published, report.panicked), (41, 0));
        assert_eq!((report.progress.pending, report.progress.failed), (0, 1));
        assert_only_failed(&store, 17, SweepFailureKind::Aborted);
        store.assert_claims_released(&runner);
        drop(runner);
        // Only the dead process's journal is left, until the next runner.
        assert_eq!(super::super::in_flight::journal_files(&claims).len(), 1);
        let again = store.runner(None);
        store.complete(&again, &options);
        drop(again);
        assert!(super::super::in_flight::journal_files(&claims).is_empty());
    }

    /// A clean run leaves no journal behind, and journals from a process
    /// that died between candidates (nothing marked) are removed.
    #[test]
    fn a_clean_run_leaves_no_journal_and_removes_idle_ones() {
        let store = Store::new(8);
        let claims = sweep_dir(&store.root, &store.binary_id, &store.sweep_id)
            .unwrap()
            .join("claims");
        fs::create_dir_all(&claims).unwrap();
        let runner = store.runner(None);
        let options = SweepRunOptions {
            workers: Some(2),
            ..SweepRunOptions::default()
        };
        store.complete(&runner, &options);
        assert_eq!(store.rows(), store.reference_rows());
        drop(runner);
        assert!(super::super::in_flight::journal_files(&claims).is_empty());
    }

    #[test]
    fn slice_retries_a_transient_error_without_recording_a_failure() {
        let store = Store::new(3);
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let runner = store.runner(Some(Arc::new(move |index| {
            (index == 1 && seen.fetch_add(1, Ordering::SeqCst) < 2).then_some(Fault::Transient)
        })));
        for attempt in 1..=2 {
            let progress = runner.run(4, store.image()).unwrap();
            assert_eq!((progress.pending, progress.failed), (1, 0), "{attempt}");
            assert_eq!(store.rows()[1], "null");
            store.assert_claims_released(&runner);
            // The attempt count is kept in the claim file.
            let claim = sweep_dir(&store.root, &store.binary_id, &store.sweep_id)
                .unwrap()
                .join("claims/1.lock");
            assert_eq!(fs::read_to_string(claim).unwrap(), attempt.to_string());
        }
        let progress = runner.run(4, store.image()).unwrap();
        assert_eq!(progress.processed_this_call, Some(1));
        assert_eq!((progress.pending, progress.failed), (0, 0));
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(store.rows(), store.reference_rows());
    }

    #[test]
    fn slice_records_exhausted_retries_with_a_distinct_diagnostic() {
        let store = Store::new(3);
        let runner = store.runner(fault_at(1, Fault::Transient));
        for attempt in 1..MAX_TRANSIENT_ATTEMPTS {
            let progress = runner.run(4, store.image()).unwrap();
            assert_eq!((progress.pending, progress.failed), (1, 0), "{attempt}");
        }
        let progress = runner.run(4, store.image()).unwrap();
        assert_eq!((progress.pending, progress.failed), (0, 1));
        let row = assert_only_failed(&store, 1, SweepFailureKind::RetriesExhausted);
        let diagnostic = row.error.unwrap();
        assert!(
            diagnostic.starts_with("retries_exhausted: 5 attempts")
                && diagnostic.contains("injected transient fault"),
            "{diagnostic}"
        );
    }

    #[test]
    fn run_retries_a_transient_error_and_then_succeeds() {
        let store = Store::new(8);
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let runner = store.runner(Some(Arc::new(move |index| {
            (index == 4 && seen.fetch_add(1, Ordering::SeqCst) < 2).then_some(Fault::Transient)
        })));
        let options = SweepRunOptions {
            workers: Some(2),
            ..SweepRunOptions::default()
        };
        let report = store.complete(&runner, &options);
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!((report.transient_retries, report.retries_exhausted), (2, 0));
        assert_eq!((report.progress.pending, report.progress.failed), (0, 0));
        assert_eq!(report.published, 9);
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert_eq!(store.rows(), store.reference_rows());
        store.assert_claims_released(&runner);
    }

    /// The rows of a clean one-worker run on the capture, which are the rows
    /// of the slice loop on the plain file.
    fn clean_capture_rows(elf: &[u8], candidates: usize) -> Vec<String> {
        let store = Store::from_elf(elf, candidates);
        let report = store.complete_on_capture(1, None).unwrap();
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!((report.published, report.progress.failed), (candidates, 0));
        let rows = store.rows();
        assert_eq!(rows, store.reference_rows_of(elf));
        rows
    }

    fn assert_input_failed(result: Result<SweepRunReport>, cause: &str) {
        assert_input_failed_with(result, &[cause]);
    }

    /// The run ended with the input failure, and its cause is one of
    /// `causes`: whichever reader met the changed file first.
    fn assert_input_failed_with(result: Result<SweepRunReport>, causes: &[&str]) {
        let error = result.expect_err("the run must end with the input failure");
        let failed = error
            .downcast_ref::<SweepInputFailed>()
            .unwrap_or_else(|| panic!("not an input failure: {error:#}"));
        assert!(
            causes.iter().any(|cause| failed.cause.contains(cause)),
            "{}",
            failed.cause
        );
        let text = error.to_string();
        assert!(
            text.contains("the sweep input changed or became unreadable during the run"),
            "{text}"
        );
        assert!(text.contains("stay pending"), "{text}");
    }

    #[test]
    fn a_metadata_page_changed_after_capture_publishes_no_row_computed_without_it() {
        // 200 leaves; the symbol table calls the last one `_Exit`, which the
        // analysis takes as a call that does not return, so the entry's
        // graph depends on the table: with another name its row differs. The
        // name is one that no program defines with another meaning, as it can
        // `abort`: the leaf returns.
        const LEAVES: usize = 200;
        let elf = Store::elf_with_symbols(LEAVES, "_Exit");
        let clean = clean_capture_rows(&elf, LEAVES + 1);
        // Under another name the last call returns and the entry's final
        // `ret` is reached: one instruction more in its graph.
        let entry_instructions = |last: &str| {
            let store = Store::from_elf(&Store::elf_with_symbols(LEAVES, last), LEAVES + 1);
            let image = Image::open(&store.snapshot).unwrap();
            let limits = crate::analysis::Limits {
                max_instructions: 8192,
                max_blocks: 2048,
            };
            crate::analysis::analyze_function(&image, BASE, limits)
                .unwrap()
                .instruction_count
        };
        assert_eq!(
            (entry_instructions("_Exit"), entry_instructions("_Exat")),
            (LEAVES, LEAVES + 1),
            "the symbol table decides the entry's graph"
        );

        // The first reader to meet the changed file names the cause: a page
        // read of the capture, or the check of the file after the callee
        // tables were read from it by path.
        const CHANGED: &[&str] = &["file offset 0x", "could not be verified again"];
        for workers in [1, 4] {
            // The symbol table's page changes before the first function is
            // analyzed, and no page is resident: the read of the table
            // fails, which its readers take as a file without symbols.
            let store = Store::from_elf(&elf, LEAVES + 1);
            let result = store.complete_on_capture(
                workers,
                Some((0, {
                    let corrupt = store.corrupter(0x2000 + 24 * (LEAVES as u64 + 1) + 1);
                    Box::new(move |capture| {
                        corrupt();
                        capture.forget_resident_pages();
                    })
                })),
            );
            let rows = store.rows();
            if workers == 1 {
                // No row at all: the entry's would lack the noreturn call.
                assert_input_failed_with(result, CHANGED);
                assert!(rows.iter().all(|row| row == "null"), "{rows:?}");
                continue;
            }
            // Another worker may have read the table before it changed.
            // Then no read fails and every row is the clean run's;
            // otherwise the run ends with the failure. A row is never
            // anything but the clean row.
            for (index, row) in rows.iter().enumerate() {
                assert!(row == "null" || *row == clean[index], "{index}: {row}");
            }
            match result {
                Ok(report) => {
                    assert_eq!(report.stop_reason, SweepStopReason::Finished);
                    assert_eq!(rows, clean);
                }
                failed => {
                    assert_input_failed_with(failed, CHANGED);
                    assert_ne!(rows[0], clean[0]);
                }
            }
        }
    }

    #[test]
    fn a_page_that_fails_mid_run_keeps_earlier_rows_and_leaves_the_rest_pending() {
        const LEAVES: usize = 200;
        let elf = Store::elf_with_symbols(LEAVES, "abort");
        let clean = clean_capture_rows(&elf, LEAVES + 1);

        // One worker, in order: the code page changes when candidate 150
        // starts. The first group of 128 rows is published by then.
        let store = Store::from_elf(&elf, LEAVES + 1);
        let result = store.complete_on_capture(
            1,
            Some((150, {
                let corrupt = store.corrupter(0x180);
                Box::new(move |capture| {
                    corrupt();
                    capture.forget_resident_pages();
                })
            })),
        );
        assert_input_failed(result, "file offset 0x0");
        let rows = store.rows();
        for (index, row) in rows.iter().enumerate() {
            assert!(row == "null" || *row == clean[index], "{index}: {row}");
        }
        assert!(rows[..128].iter().all(|row| row != "null"));
        assert!(rows[150..].iter().all(|row| row == "null"));

        // A read that fails without any change to the file ends the run the
        // same way: it is the capture that failed, not a candidate, and no
        // candidate gets a failed row or a retry count for it. One worker:
        // with four, the others could finish every later candidate from
        // pages already read before the hook runs, and the run would end
        // without another read (seen on Windows and on a loaded Linux host).
        let store = Store::from_elf(&elf, LEAVES + 1);
        let result = store.complete_on_capture(
            1,
            Some((
                140,
                Box::new(|capture| {
                    capture.forget_resident_pages();
                    capture.inject_read_failures(usize::MAX);
                }),
            )),
        );
        assert_input_failed(result, "injected page read failure");
        let rows = store.rows();
        for (index, row) in rows.iter().enumerate() {
            assert!(row == "null" || *row == clean[index], "{index}: {row}");
        }
        assert!(rows.iter().any(|row| row == "null"));

        // The file is the verified one again: the next run finishes it, and
        // every row is the clean run's.
        let report = store.complete_on_capture(4, None).unwrap();
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(report.progress.failed, 0);
        assert_eq!(store.rows(), clean);
    }

    #[test]
    fn a_runner_whose_capture_failed_records_nothing_on_a_new_capture() {
        // The runner's context shares indexes built from the handles of the
        // capture that failed. Given a fresh, intact capture of the same
        // file, the same runner still records nothing: the sweep has to be
        // opened again.
        const LEAVES: usize = 200;
        let elf = Store::elf_with_symbols(LEAVES, "abort");
        let clean = clean_capture_rows(&elf, LEAVES + 1);
        let store = Store::from_elf(&elf, LEAVES + 1);

        let first = Arc::new(SweepImageInput::for_workers(1));
        let hook: FaultHook = {
            let (input, done) = (Arc::clone(&first), AtomicBool::new(false));
            Arc::new(move |index| {
                if index == 150 && !done.swap(true, Ordering::SeqCst) {
                    let capture = input.capture().expect("the worker opened the capture");
                    capture.forget_resident_pages();
                    capture.inject_read_failures(usize::MAX);
                }
                None
            })
        };
        let runner = store.runner(Some(hook));
        let run = |input: Arc<SweepImageInput>| {
            let (root, binary_id, snapshot) = (
                store.root.clone(),
                store.binary_id.clone(),
                store.snapshot.clone(),
            );
            runner.run_to_completion(
                &SweepRunOptions {
                    workers: Some(1),
                    progress_interval: Duration::from_secs(3600),
                    ..SweepRunOptions::default()
                },
                move || input.open(&root, &binary_id, || Ok(snapshot.clone())),
                &mut |_| {},
            )
        };
        assert_input_failed(run(first), "injected page read failure");
        let rows = store.rows();
        assert!(rows[..128].iter().all(|row| row != "null"));

        assert_input_failed(
            run(Arc::new(SweepImageInput::for_workers(1))),
            "injected page read failure",
        );
        assert_eq!(store.rows(), rows);
        store.assert_claims_released(&runner);

        // A runner opened again finishes the sweep.
        let report = store.complete_on_capture(1, None).unwrap();
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(store.rows(), clean);
    }

    #[test]
    fn a_run_that_stops_claiming_at_its_staged_byte_bound_still_finishes() {
        // With a bound of one byte no candidate is claimed while a finished
        // row waits for publication: the claimed ones finish, the pause
        // publishes them as a partial group, and claiming goes on. The rows
        // are those of an unbounded run.
        for workers in [1, 4] {
            let store = Store::new(319);
            let runner = store.runner(None);
            PENDING_STAGED_BYTES.with(|cell| cell.set(Some(1)));
            let report = store.complete(
                &runner,
                &SweepRunOptions {
                    workers: Some(workers),
                    progress_interval: Duration::from_secs(3600),
                    ..SweepRunOptions::default()
                },
            );
            PENDING_STAGED_BYTES.with(|cell| cell.set(None));
            assert_eq!(report.stop_reason, SweepStopReason::Finished);
            assert_eq!(report.published, 320);
            assert_eq!((report.progress.pending, report.progress.failed), (0, 0));
            assert_eq!(store.rows(), store.reference_rows());
            store.assert_claims_released(&runner);
        }
    }

    #[test]
    fn rows_that_hold_many_staged_bytes_publish_as_smaller_groups_of_whole_batches() {
        // 320 candidates on one worker, with no timed flush: a full group
        // is four batches of 32 rows.
        let containers = |bound: Option<usize>| {
            let store = Store::new(319);
            let runner = store.runner(None);
            GROUP_STAGED_BYTES.with(|cell| cell.set(bound));
            let report = store.complete(
                &runner,
                &SweepRunOptions {
                    workers: Some(1),
                    progress_interval: Duration::from_secs(3600),
                    ..SweepRunOptions::default()
                },
            );
            GROUP_STAGED_BYTES.with(|cell| cell.set(None));
            assert_eq!(report.stop_reason, SweepStopReason::Finished);
            assert_eq!(report.published, 320);
            assert_eq!((report.progress.pending, report.progress.failed), (0, 0));
            assert_eq!(store.rows(), store.reference_rows());
            store.assert_claims_released(&runner);
            let directory = crate::batch_pack::directory(&store.root, &store.binary_id).unwrap();
            let packs = fs::read_dir(directory).unwrap().count();
            let batches: Vec<usize> = (0..320)
                .step_by(MAX_SWEEP_SLICE_CANDIDATES)
                .map(|first| {
                    (first..first + MAX_SWEEP_SLICE_CANDIDATES)
                        .filter(|index| store.row(*index).status == SweepResultStatus::Complete)
                        .count()
                })
                .collect();
            assert_eq!(batches, [MAX_SWEEP_SLICE_CANDIDATES; 10]);
            packs
        };
        let by_rows = containers(None);
        // Every row holds more than the bound: each whole batch is a group.
        let by_bytes = containers(Some(1));
        assert!(by_rows <= 4, "{by_rows}");
        assert!(by_bytes >= 10, "{by_bytes}");
    }

    #[test]
    fn run_records_exhausted_retries_and_finishes() {
        let store = Store::new(4);
        let runner = store.runner(fault_at(3, Fault::Transient));
        let options = SweepRunOptions {
            workers: Some(2),
            ..SweepRunOptions::default()
        };
        let report = store.complete(&runner, &options);
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(
            report.transient_retries,
            MAX_TRANSIENT_ATTEMPTS as usize - 1
        );
        assert_eq!(report.retries_exhausted, 1);
        assert_eq!((report.progress.pending, report.progress.failed), (0, 1));
        assert_only_failed(&store, 3, SweepFailureKind::RetriesExhausted);
    }

    #[test]
    fn a_run_out_of_open_files_waits_and_then_stops_without_a_failed_row() {
        // One function that finds no file for a while: every row in the end,
        // however often it had to wait.
        let store = Store::new(8);
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = Arc::clone(&calls);
        let runner = store.runner(Some(Arc::new(move |index| {
            (index == 4
                && seen.fetch_add(1, Ordering::SeqCst) < MAX_TRANSIENT_ATTEMPTS as usize + 1)
                .then_some(Fault::OutOfFiles)
        })));
        let options = SweepRunOptions {
            workers: Some(2),
            ..SweepRunOptions::default()
        };
        let report = store.complete(&runner, &options);
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!(report.retries_exhausted, 0);
        assert_eq!((report.progress.pending, report.progress.failed), (0, 0));
        assert_eq!(store.rows(), store.reference_rows());

        // None ever: the run and the slice say why they stop, and the
        // function is still to do.
        let store = Store::new(3);
        let runner = store.runner(fault_at(1, Fault::OutOfFiles));
        let stopped = runner
            .run_to_completion(&options, store.image(), &mut |_| {})
            .unwrap_err();
        let sliced = runner.run(4, store.image()).unwrap_err();
        for error in [stopped, sliced] {
            assert!(error.to_string().contains("limit of open files"), "{error}");
            assert!(sweep_results::out_of_open_files(&error));
        }
        assert_eq!(store.rows()[1], "null");
        store.assert_claims_released(&runner);
        let report = store.complete(&store.runner(None), &options);
        assert_eq!((report.progress.pending, report.progress.failed), (0, 0));
        assert_eq!(store.rows(), store.reference_rows());
    }

    #[test]
    fn run_stops_without_recording_rows_when_every_candidate_is_transient() {
        let store = Store::new(20);
        let runner = store.runner(Some(Arc::new(|_| Some(Fault::Transient))));
        let options = SweepRunOptions {
            workers: Some(2),
            ..SweepRunOptions::default()
        };
        let error = runner
            .run_to_completion(&options, store.image(), &mut |_| {})
            .unwrap_err();
        assert!(error.to_string().contains("sweep store is unavailable"));
        assert!(store.rows().iter().all(|row| row == "null"));
        store.assert_claims_released(&runner);
        // The store resumes once the errors stop.
        *lock(&runner.context.fault) = None;
        let report = store.complete(&runner, &options);
        assert_eq!((report.progress.pending, report.progress.failed), (0, 0));
        assert_eq!(store.rows(), store.reference_rows());
    }

    #[test]
    fn run_records_an_expired_deadline_and_replaces_the_worker() {
        const DEADLINE: Duration = Duration::from_secs(3);
        warm_up();
        let store = Store::new(12);
        // Candidate 5 stays in its analysis until the test opens the gate,
        // after the run has returned. So its deadline expires whatever the
        // machine is doing, the run cannot have waited for it, and with one
        // worker no later candidate starts before it has expired.
        let gate = Gate::new();
        let wait = gate.waiter();
        let returned = Arc::new(AtomicBool::new(false));
        let stalled = Arc::clone(&returned);
        // The thread that analyzed each candidate.
        let threads = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&threads);
        let runner = store.runner(Some(Arc::new(move |index| {
            lock(&seen).push((index, thread::current().id()));
            if index == 5 {
                wait();
                stalled.store(true, Ordering::SeqCst);
            }
            None
        })));
        let options = SweepRunOptions {
            workers: Some(1),
            candidate_deadline: Some(DEADLINE),
            ..SweepRunOptions::default()
        };
        let report = store.complete(&runner, &options);
        // The run did not wait for the stalled analysis to return: it is
        // still behind the gate.
        assert!(!returned.load(Ordering::SeqCst));
        assert!(report.elapsed_ms >= DEADLINE.as_millis() as u64);
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!((report.deadline_expired, report.abandoned_workers), (1, 1));
        assert_eq!((report.progress.pending, report.progress.failed), (0, 1));
        let row = assert_only_failed(&store, 5, SweepFailureKind::Deadline);
        let diagnostic = row.error.unwrap();
        assert!(
            diagnostic.starts_with("deadline: analysis exceeded the 3000 ms"),
            "{diagnostic}"
        );
        // The only worker took candidates 0 to 5 and was abandoned in the
        // last one; one replacement took every candidate after it.
        let threads = lock(&threads).clone();
        assert_eq!(
            threads.iter().map(|&(index, _)| index).collect::<Vec<_>>(),
            (0..store.candidates).collect::<Vec<_>>()
        );
        let (first, replacement) = (threads[0].1, threads[6].1);
        assert_ne!(first, replacement);
        assert!(threads[..=5].iter().all(|&(_, thread)| thread == first));
        assert!(
            threads[6..]
                .iter()
                .all(|&(_, thread)| thread == replacement)
        );
        store.assert_claims_released(&runner);
        // Let the abandoned analysis leave before the store is removed.
        gate.open();
        while !returned.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(20));
        }
        thread::sleep(Duration::from_millis(100));
        // Its late result was discarded and the recorded row is unchanged.
        assert_eq!(
            store.row(5).failure_kind(),
            Some(SweepFailureKind::Deadline)
        );
    }

    #[test]
    fn a_deterministic_storage_failure_is_recorded_at_once_not_retried() {
        // Slice API: the row is published by the slice that analyzed it.
        let store = Store::new(3);
        let runner = store.runner(fault_at(2, Fault::StorageLimit));
        let progress = runner.run(4, store.image()).unwrap();
        assert_eq!(progress.processed_this_call, Some(4));
        assert_eq!((progress.pending, progress.failed), (0, 1));
        let row = assert_only_failed(&store, 2, SweepFailureKind::Analysis);
        // The diagnostic is the one this failure had before isolation.
        assert_eq!(
            row.error.as_deref(),
            Some("serialized artifact exceeds storage limit")
        );
        // No transient attempt was counted against the candidate: the claim
        // file of a published row is removed only when it recorded none.
        let claim = sweep_dir(&store.root, &store.binary_id, &store.sweep_id)
            .unwrap()
            .join("claims/2.lock");
        assert!(!claim.exists());

        // Run to completion: one row, no retry and no backoff.
        let store = Store::new(3);
        let runner = store.runner(fault_at(2, Fault::StorageLimit));
        let report = store.complete(&runner, &SweepRunOptions::default());
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!((report.transient_retries, report.retries_exhausted), (0, 0));
        assert_eq!((report.progress.pending, report.progress.failed), (0, 1));
        assert_only_failed(&store, 2, SweepFailureKind::Analysis);
    }

    #[test]
    fn slice_fails_without_recording_rows_while_the_store_is_unavailable() {
        let store = Store::new(20);
        // Candidates 0..3 are analyzed before the store stops responding.
        let runner = store.runner(Some(Arc::new(|index| {
            (index >= 3).then_some(Fault::Transient)
        })));
        // More calls than a candidate has attempts: the first candidates of
        // the outage exhaust their count, and still no failure is recorded.
        for call in 0..MAX_TRANSIENT_ATTEMPTS + 2 {
            let error = runner.run(32, store.image()).unwrap_err();
            assert!(
                error.to_string().contains("sweep store is unavailable: 8"),
                "{error:#}"
            );
            let rows = store.rows();
            assert!(rows[..3].iter().all(|row| row != "null"), "{call}");
            assert!(rows[3..].iter().all(|row| row == "null"), "{call}");
            store.assert_claims_released(&runner);
        }
        let claim = sweep_dir(&store.root, &store.binary_id, &store.sweep_id)
            .unwrap()
            .join("claims/3.lock");
        assert_eq!(
            fs::read_to_string(claim).unwrap(),
            (MAX_TRANSIENT_ATTEMPTS + 2).to_string()
        );
        // The store resumes once the errors stop, with nothing failed.
        *lock(&runner.context.fault) = None;
        let progress = runner.run(32, store.image()).unwrap();
        assert_eq!((progress.pending, progress.failed), (0, 0));
        assert_eq!(store.rows(), store.reference_rows());
    }

    #[test]
    fn a_panic_while_sharing_image_indexes_does_not_stop_the_sweep() {
        fn counted(
            store: &Store,
        ) -> (
            Arc<AtomicUsize>,
            impl Fn() -> Result<Image> + Send + Sync + 'static,
        ) {
            let opened = Arc::new(AtomicUsize::new(0));
            let (count, image) = (Arc::clone(&opened), store.image());
            let open = move || {
                count.fetch_add(1, Ordering::SeqCst);
                image()
            };
            (opened, open)
        }
        // Slice API. These candidates need no shared index, so all publish.
        let store = Store::new(12);
        let expected = store.reference_rows();
        let runner = store.runner(None);
        runner.context.attach_fault.store(true, Ordering::Relaxed);
        let (opened, open) = counted(&store);
        for slice in 1..=3 {
            let progress = runner.run(5, &open).unwrap();
            assert_eq!(progress.failed, 0, "{slice}");
            assert_eq!(progress.pending, 13 - (5 * slice).min(13), "{slice}");
        }
        assert_eq!(store.rows(), expected);
        // The first handle is reopened once; later slices open one each.
        assert_eq!(opened.load(Ordering::SeqCst), 4);
        store.assert_claims_released(&runner);

        // Run to completion: every worker's handle meets the same panic.
        let store = Store::new(12);
        let runner = store.runner(None);
        runner.context.attach_fault.store(true, Ordering::Relaxed);
        let (opened, open) = counted(&store);
        let options = SweepRunOptions {
            workers: Some(3),
            ..SweepRunOptions::default()
        };
        let report = runner
            .run_to_completion(&options, open, &mut |_| {})
            .unwrap();
        assert_eq!(report.stop_reason, SweepStopReason::Finished);
        assert_eq!((report.published, report.panicked), (13, 0));
        assert_eq!((report.progress.pending, report.progress.failed), (0, 0));
        assert_eq!(store.rows(), expected);
        // Each worker that opens a handle reopens it at most once.
        assert!((2..=6).contains(&opened.load(Ordering::SeqCst)));
        store.assert_claims_released(&runner);
    }

    /// The run returns when the last worker is counted out, whose thread may
    /// go on for a while. Nothing of the run is held by it then: the journals
    /// are unlocked and gone with the runner.
    #[test]
    fn a_worker_counted_out_holds_nothing_of_the_run() {
        let store = Store::new(12);
        let claims = sweep_dir(&store.root, &store.binary_id, &store.sweep_id)
            .unwrap()
            .join("claims");
        for candidate_deadline in [None, Some(Duration::from_secs(60))] {
            let runner = store.runner(None);
            let options = SweepRunOptions {
                workers: Some(3),
                max_candidates: Some(5),
                candidate_deadline,
                ..SweepRunOptions::default()
            };
            let context = Arc::downgrade(&runner.context);
            WORKER_LINGER.with(|linger| linger.set(Duration::from_secs(2)));
            let report = store.complete(&runner, &options);
            WORKER_LINGER.with(|linger| linger.set(Duration::ZERO));
            assert_eq!(report.stop_reason, SweepStopReason::CandidateBudget);
            drop(runner);
            assert_eq!(context.strong_count(), 0);
            assert_eq!(
                super::super::in_flight::journal_files(&claims),
                [] as [PathBuf; 0]
            );
        }
    }

    #[test]
    fn a_worker_whose_image_fails_to_open_settles_its_accounting() {
        let store = Store::new(1);
        let runner = store.runner(None);
        let pool = |open: Box<dyn Fn() -> Result<Image> + Send + Sync>, live, abandoned| {
            Arc::new(Pool {
                queue: Mutex::new(VecDeque::new()),
                entries: runner.addresses.iter().map(|&(entry, _)| entry).collect(),
                entries_ascending: true,
                ready: Condvar::new(),
                shutdown: AtomicBool::new(false),
                context: Arc::clone(&runner.context),
                callee_names: SweepCalleeNames::default(),
                containers: runner.containers,
                fresh_export: AtomicBool::new(false),
                open_image: open,
                workers: Arc::new(WorkerCount {
                    live: Mutex::new(live),
                    abandoned_running: AtomicUsize::new(abandoned),
                    ..WorkerCount::default()
                }),
                inbox_staged: AtomicUsize::new(0),
            })
        };
        let run = |pool: &Arc<Pool>, phase| {
            lock(&pool.queue).push_back(Job {
                index: 0,
                candidate: runner.addresses[0],
                state: Arc::new(JobState {
                    phase: AtomicU8::new(phase),
                    started: OnceLock::new(),
                    cancel: Arc::new(AtomicBool::new(false)),
                }),
            });
            let (events, inbox) = mpsc::channel();
            worker_thread(Arc::clone(pool), events);
            let Ok(Event::ImageUnavailable(error)) = inbox.try_recv() else {
                panic!("the worker must report the image");
            };
            error
        };
        // An ordinary worker leaves the live count.
        let ordinary = pool(Box::new(|| bail!("snapshot unavailable")), 1, 0);
        assert_eq!(run(&ordinary, RUNNING), "snapshot unavailable");
        assert_eq!(*lock(&ordinary.workers.live), 0);
        assert_eq!(ordinary.workers.abandoned_running.load(Ordering::SeqCst), 0);
        // The coordinator abandoned this job while the image was opening:
        // it already took the worker out of the live count and counted an
        // abandoned analysis, which is the count this worker must settle.
        let abandoned = pool(Box::new(|| bail!("snapshot unavailable")), 0, 1);
        assert_eq!(run(&abandoned, ABANDONED), "snapshot unavailable");
        assert_eq!(*lock(&abandoned.workers.live), 0);
        assert_eq!(
            abandoned.workers.abandoned_running.load(Ordering::SeqCst),
            0
        );
        // A panic while opening is reported the same way instead of
        // unwinding the worker with its job still claimed.
        let panicking = pool(Box::new(|| panic!("malformed header")), 1, 0);
        let error = run(&panicking, RUNNING);
        assert!(error.starts_with("panic: malformed header at "), "{error}");
        assert_eq!(*lock(&panicking.workers.live), 0);
    }

    /// Older writable profiles keep their own result layout, rows, and
    /// artifacts when they are finished by a run instead of the slice loop.
    #[test]
    fn older_profiles_finish_with_the_rows_and_artifacts_of_the_slice_loop() {
        for name in [
            LEGACY_V12_SWEEP_PROFILE,
            LEGACY_V13_SWEEP_PROFILE,
            LEGACY_V26_SWEEP_PROFILE,
            LEGACY_V43_SWEEP_PROFILE,
        ] {
            let sliced = Store::new(40);
            let sweep_id = sliced.legacy_plan(name);
            let runner = SweepRunner::open(&sliced.root, &sliced.binary_id, &sweep_id).unwrap();
            let mut calls = 0;
            while runner.run(32, sliced.image()).unwrap().pending != 0 {
                calls += 1;
            }
            assert_eq!(calls, 1, "{name}");
            let expected = sliced.rows_of(&sweep_id);
            assert!(expected.iter().all(|row| row != "null"));
            let sliced_packs = sliced.pinned_packs(&sweep_id);

            let store = Store::new(40);
            assert_eq!(store.legacy_plan(name), sweep_id);
            let runner = SweepRunner::open(&store.root, &store.binary_id, &sweep_id).unwrap();
            let options = SweepRunOptions {
                workers: Some(3),
                ..SweepRunOptions::default()
            };
            let report = store.complete(&runner, &options);
            assert_eq!(report.stop_reason, SweepStopReason::Finished, "{name}");
            assert_eq!((report.published, report.progress.failed), (41, 0));
            assert_eq!(store.rows_of(&sweep_id), expected, "{name}");

            let (sliced, run) = (sliced.artifacts(&sweep_id), store.artifacts(&sweep_id));
            let results = |files: &[(PathBuf, Vec<u8>)]| {
                files
                    .iter()
                    .filter(|(path, _)| path.starts_with("sweeps"))
                    .count()
            };
            if name == LEGACY_V12_SWEEP_PROFILE {
                // One result file per candidate, so the whole store matches.
                assert_eq!(results(&run), 41);
                assert_eq!(run, sliced, "{name}");
            } else {
                // Rows are grouped into batches as they finish, and the
                // packs of each batch share one container. Every pinned
                // graph and semantic pack has the same ID and the same bytes.
                assert!(results(&run) < 41);
                let (expected, packs) = (sliced_packs, store.pinned_packs(&sweep_id));
                assert_eq!(packs.len(), 82, "{name}");
                assert!(packs == expected, "{name}");
            }
        }
    }

    /// The rows that the release before batch containers (commit eb1c2e4)
    /// published for the two-leaf fixture under each older sweep profile:
    /// address, row status, graph artifact ID, decompilation artifact ID.
    /// They were recorded by running that release's command line on the same
    /// ELF bytes, whose SHA-256 is `RECORDED_BINARY`. An artifact ID is the
    /// SHA-256 of a manifest that carries the digest of every stored blob,
    /// so equal IDs mean byte-identical graphs, IR, SSA, and pseudocode.
    const RECORDED_BINARY: &str =
        "79cca210dfba0200f96a79442666218e320c49353024d8f3f65ff296cbdc8f13";
    type RecordedRow = (u64, &'static str, &'static str, &'static str);

    fn recorded_rows() -> Vec<(&'static str, [RecordedRow; 3])> {
        vec![
            (
                LEGACY_V12_SWEEP_PROFILE,
                [
                    (
                        0x1000,
                        "partial",
                        "c669b1d30912361c5cf1796263621e5ddd05cf3cc3ea5d73b12e9b6d36306451",
                        "0c40513c99a779d27afab8df64004c12cda40aaee31e095734115ec1b7ce8f5a",
                    ),
                    (
                        0x100b,
                        "complete",
                        "838b79ff4444d54556c07387a706174d111a9e6af5881eb15a1dddff329c6993",
                        "4da4aff760002239fe3f3b21b06f1e518ae19fec1a56ce983eb540d80784a53f",
                    ),
                    (
                        0x1013,
                        "complete",
                        "6a88ee538738d3ea6e5d02993a0f3bcea5d8d525aa16ad9fa5b7b687e14208f7",
                        "b757110bed6b246601cd4c4ae0b39daa85231b89f86c97b28c1c25ea129f1859",
                    ),
                ],
            ),
            (
                LEGACY_V13_SWEEP_PROFILE,
                [
                    (
                        0x1000,
                        "partial",
                        "c669b1d30912361c5cf1796263621e5ddd05cf3cc3ea5d73b12e9b6d36306451",
                        "0c40513c99a779d27afab8df64004c12cda40aaee31e095734115ec1b7ce8f5a",
                    ),
                    (
                        0x100b,
                        "complete",
                        "838b79ff4444d54556c07387a706174d111a9e6af5881eb15a1dddff329c6993",
                        "4da4aff760002239fe3f3b21b06f1e518ae19fec1a56ce983eb540d80784a53f",
                    ),
                    (
                        0x1013,
                        "complete",
                        "6a88ee538738d3ea6e5d02993a0f3bcea5d8d525aa16ad9fa5b7b687e14208f7",
                        "b757110bed6b246601cd4c4ae0b39daa85231b89f86c97b28c1c25ea129f1859",
                    ),
                ],
            ),
            (
                LEGACY_V17_SWEEP_PROFILE,
                [
                    (
                        0x1000,
                        "partial",
                        "22083b0f98f21584e905d4b234b34c1a84734c072d4004e18ce3bf3bc5b8a2b6",
                        "7ec6a3014fb703c7528a6ee3d7181827148d1748b535d41f724c7887602a3d2e",
                    ),
                    (
                        0x100b,
                        "complete",
                        "1ec37699dbbc4259803c091d4d4cb05f906f36aa2a4475b8ccb1c968ce073115",
                        "f284e7224db205d1dcf5b2aaeed28d761ab10a40c5e60b08c7b195b8cce4dd23",
                    ),
                    (
                        0x1013,
                        "complete",
                        "6486118444049df84f82796deee65ab04db28b96d8d63cc67887bf886181e4df",
                        "5b3acbcdd70f71f0a8ea60e0a64e92a8d0ec92003688e3066e30a8f090c47c10",
                    ),
                ],
            ),
            (
                LEGACY_V23_SWEEP_PROFILE,
                [
                    (
                        0x1000,
                        "partial",
                        "22083b0f98f21584e905d4b234b34c1a84734c072d4004e18ce3bf3bc5b8a2b6",
                        "99f54da603afeb548a50aacf67f2d7190367e43ffbc077537d0ccd20b7a3353f",
                    ),
                    (
                        0x100b,
                        "complete",
                        "1ec37699dbbc4259803c091d4d4cb05f906f36aa2a4475b8ccb1c968ce073115",
                        "bb7d5929c1112158a1aa495b6bffe57e89e06ce1b46c3e873dde30e1f92e01f1",
                    ),
                    (
                        0x1013,
                        "complete",
                        "6486118444049df84f82796deee65ab04db28b96d8d63cc67887bf886181e4df",
                        "8ffb0a7a71b519d9851a9a3dc874a5e64e3300822d67758f99eb5bd4485caf8d",
                    ),
                ],
            ),
            (
                LEGACY_V25_SWEEP_PROFILE,
                [
                    (
                        0x1000,
                        "partial",
                        "05508a03e3f7f4480edb9d21501c28f741aeb88f44abbd3eb667f823fcfd3ebf",
                        "70a12a83deb9dce6b10ab0715b70ee09d60ac3607e9f1b1e87f1a5831557fb43",
                    ),
                    (
                        0x100b,
                        "complete",
                        "cb83371f581a0b8dd079bba2909532753496ce0be5fc433a7a8fa2932485fec5",
                        "fcefbbdc3519f65142cf136925f79077cc3711d2823d685e85fd2832a6db3a34",
                    ),
                    (
                        0x1013,
                        "complete",
                        "19648b55b415f8e11537854f829a3a287b011d9c813b88d658274e9b651d1e85",
                        "929990b89e32d7940c7941db88827301aa93ca834c7ac0bdf997020a05b45e20",
                    ),
                ],
            ),
            (
                LEGACY_V26_SWEEP_PROFILE,
                [
                    (
                        0x1000,
                        "partial",
                        "05508a03e3f7f4480edb9d21501c28f741aeb88f44abbd3eb667f823fcfd3ebf",
                        "40ca04d91542bf36a069362c27bba3d7ed90d5bcf7631ba70388056fd89d8760",
                    ),
                    (
                        0x100b,
                        "complete",
                        "cb83371f581a0b8dd079bba2909532753496ce0be5fc433a7a8fa2932485fec5",
                        "6567cf508f6420b63166eef24082b58122f92f790bdc81ab171b17db4cc4f03d",
                    ),
                    (
                        0x1013,
                        "complete",
                        "19648b55b415f8e11537854f829a3a287b011d9c813b88d658274e9b651d1e85",
                        "de80231dc7bcce11ee4764b04a13bfb7ee81939bef6cd3970ae1bacca8259409",
                    ),
                ],
            ),
            (
                LEGACY_V32_SWEEP_PROFILE,
                [
                    (
                        0x1000,
                        "partial",
                        "05508a03e3f7f4480edb9d21501c28f741aeb88f44abbd3eb667f823fcfd3ebf",
                        "9bdcdaad4f0c901efbc7ecc4f6da0499df112e785be9d73ac146d2303e337d0d",
                    ),
                    (
                        0x100b,
                        "complete",
                        "cb83371f581a0b8dd079bba2909532753496ce0be5fc433a7a8fa2932485fec5",
                        "4a7896c52f8b36213f982a875ae884da122efc632ff6f7e4c8c3ed7d84d8ff26",
                    ),
                    (
                        0x1013,
                        "complete",
                        "19648b55b415f8e11537854f829a3a287b011d9c813b88d658274e9b651d1e85",
                        "02156516d79308615dfdbc5c082ee322d48e3f3779b89f5f907aeb5b81789d5d",
                    ),
                ],
            ),
            (
                LEGACY_V39_SWEEP_PROFILE,
                [
                    (
                        0x1000,
                        "partial",
                        "05508a03e3f7f4480edb9d21501c28f741aeb88f44abbd3eb667f823fcfd3ebf",
                        "f17c37bcefe59f96223d74f7a15c71122bdb45ffd7c50c72d916729df96422a9",
                    ),
                    (
                        0x100b,
                        "complete",
                        "cb83371f581a0b8dd079bba2909532753496ce0be5fc433a7a8fa2932485fec5",
                        "2c48ecb9e810f5adde01494e1ee594e6b951184176db917dc2d08607e358d366",
                    ),
                    (
                        0x1013,
                        "complete",
                        "19648b55b415f8e11537854f829a3a287b011d9c813b88d658274e9b651d1e85",
                        "88e154449f5ee5be716314fac44dbdc153954d2babc03b2b89b74c37a5e11663",
                    ),
                ],
            ),
            (
                LEGACY_V43_SWEEP_PROFILE,
                [
                    (
                        0x1000,
                        "partial",
                        "05508a03e3f7f4480edb9d21501c28f741aeb88f44abbd3eb667f823fcfd3ebf",
                        "bcc3d22eff4e4645258281876642a3ed6e8313fbeeaf7f1e937ec8c31519f4a4",
                    ),
                    (
                        0x100b,
                        "complete",
                        "cb83371f581a0b8dd079bba2909532753496ce0be5fc433a7a8fa2932485fec5",
                        "7b0f297aeec4cdc1b316a2ef6bcb62d2d189a125834074719ca69dc34b408459",
                    ),
                    (
                        0x1013,
                        "complete",
                        "19648b55b415f8e11537854f829a3a287b011d9c813b88d658274e9b651d1e85",
                        "359aa75047ed3334e778c1b745705da6cadfc79434a45f9ba18f1a63aebdd39c",
                    ),
                ],
            ),
        ]
    }

    #[test]
    fn older_profiles_publish_the_recorded_artifact_ids_in_both_layouts() {
        for (name, recorded) in recorded_rows() {
            for pack_files in [false, true] {
                let store = Store::new(2);
                assert_eq!(store.binary_id, RECORDED_BINARY);
                let sweep_id = store.legacy_plan(name);
                let mut runner =
                    SweepRunner::open(&store.root, &store.binary_id, &sweep_id).unwrap();
                if pack_files {
                    runner.use_function_files();
                }
                assert_eq!(runner.run(32, store.image()).unwrap().pending, 0);
                for (index, (address, status, graph, semantic)) in recorded.iter().enumerate() {
                    let page = read_sweep_page(&store.root, &store.binary_id, &sweep_id, index, 1)
                        .unwrap();
                    let row = page.entries[0].result.as_ref().unwrap();
                    let context = format!("{name} row {index} pack files {pack_files}");
                    assert_eq!(row.address, *address, "{context}");
                    assert_eq!(
                        serde_json::to_value(row.status).unwrap(),
                        *status,
                        "{context}"
                    );
                    assert_eq!(row.graph_artifact_id.as_deref(), Some(*graph), "{context}");
                    assert_eq!(
                        row.decompilation_artifact_id.as_deref(),
                        Some(*semantic),
                        "{context}"
                    );
                }
                // Sweeps with one result file per candidate keep pack files.
                // Every other profile uses containers unless told otherwise.
                let stored = crate::store::stored_packs(&store.root, &store.binary_id, 64).unwrap();
                assert_eq!(stored.len(), 6, "{name}");
                let containers = !pack_files && name != LEGACY_V12_SWEEP_PROFILE;
                assert!(
                    stored.iter().all(|pack| pack.container == containers),
                    "{name} pack files {pack_files}"
                );
                // The packs read back in full from either layout.
                assert_eq!(store.pinned_packs(&sweep_id).len(), 6);
            }
        }
    }

    #[test]
    fn an_abandoned_analysis_stops_before_saving_a_semantic_pack() {
        let semantic_packs = |store: &Store| {
            store
                .artifacts(&store.sweep_id)
                .into_iter()
                .filter(|(path, _)| {
                    let name = path.file_name().unwrap().to_string_lossy();
                    name.starts_with("decompilation-")
                })
                .count()
        };
        // Abandoned between the graph stage and lifting, and after rendering.
        for stage in 0..2 {
            let store = Store::new(1);
            let runner = store.runner(None);
            let image = store.image()().unwrap();
            let polls = AtomicUsize::new(0);
            let outcome = super::super::analyze_candidate(
                &runner.context,
                &image,
                1,
                runner.addresses[1],
                &|| polls.fetch_add(1, Ordering::SeqCst) >= stage,
                None,
                None,
                None,
            );
            let CandidateOutcome::Row(row) = outcome else {
                panic!("an abandoned analysis is discarded as an ordinary row");
            };
            assert_eq!(polls.load(Ordering::SeqCst), stage + 1);
            assert_eq!(row.status, SweepResultStatus::Failed);
            assert_eq!(
                row.error.as_deref(),
                Some("abandoned after its deadline expired")
            );
            assert!(row.decompilation_artifact_id.is_none());
            assert_eq!(semantic_packs(&store), 0, "stage {stage}");
        }
        // The same candidate, not abandoned, saves its semantic pack.
        let store = Store::new(1);
        let runner = store.runner(None);
        let image = store.image()().unwrap();
        let outcome = super::super::analyze_candidate(
            &runner.context,
            &image,
            1,
            runner.addresses[1],
            &|| false,
            None,
            None,
            None,
        );
        assert!(matches!(outcome, CandidateOutcome::Row(row) if row.error.is_none()));
        assert_eq!(semantic_packs(&store), 1);

        // Staged for a batch container, the same candidate hands back its
        // graph pack alone when abandoned and both packs otherwise, and
        // writes nothing to the store itself.
        use crate::batch_pack::Kind;
        for (stage, expected) in [
            (0, vec![Kind::Graph]),
            (1, vec![Kind::Graph]),
            (usize::MAX, vec![Kind::Graph, Kind::Semantic]),
        ] {
            let store = Store::new(1);
            let runner = store.runner(None);
            let image = store.image()().unwrap();
            let polls = AtomicUsize::new(0);
            let mut packs = StagedPacks::new();
            let outcome = super::super::analyze_candidate(
                &runner.context,
                &image,
                1,
                runner.addresses[1],
                &|| polls.fetch_add(1, Ordering::SeqCst) >= stage,
                Some(&mut packs),
                None,
                None,
            );
            let CandidateOutcome::Row(row) = outcome else {
                panic!("the candidate must produce a row");
            };
            assert_eq!(row.error.is_some(), stage != usize::MAX);
            assert_eq!(row.decompilation_artifact_id.is_some(), stage == usize::MAX);
            assert!(row.graph_artifact_id.is_some());
            let kinds: Vec<_> = packs.iter().map(|pack| pack.kind()).collect();
            assert_eq!(kinds, expected, "stage {stage}");
            assert!(
                crate::store::stored_packs(&store.root, &store.binary_id, 8)
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn republishing_individual_results_after_a_partial_attempt_succeeds() {
        let store = Store::new(2);
        let sweep_id = store.legacy_plan(LEGACY_V12_SWEEP_PROFILE);
        let runner = SweepRunner::open(&store.root, &store.binary_id, &sweep_id).unwrap();
        assert!(!runner.batched);
        let row = |index: usize| {
            let diagnostic = format!("deadline: test row {index}");
            (
                index,
                SweepResult::failed(runner.addresses[index].0, diagnostic),
            )
        };
        // An attempt that linked the first record and then failed.
        runner.publish_rows(&[row(0)], None, &mut None).unwrap();
        // The retry publishes the whole batch again.
        runner
            .publish_rows(&[row(0), row(1), row(2)], None, &mut None)
            .unwrap();
        let rows = store.rows_of(&sweep_id);
        for (index, stored) in rows.iter().enumerate() {
            assert!(
                stored.contains(&format!("deadline: test row {index}")),
                "{stored}"
            );
        }
        assert_eq!(runner.progress().unwrap().failed, 3);
    }

    /// Writes older-profile plans into an existing store so that two builds
    /// of the engine can be compared on a real artifact. It does nothing
    /// unless `ZWORD_LEGACY_PLAN_STORE` names the store. `ZWORD_LEGACY_PLAN_IDS`
    /// holds the binary ID and the prepared current sweep ID, separated by a
    /// space. Prints one `v<N> <sweep ID>` line per plan.
    #[test]
    #[ignore = "cross-build comparison harness driven by environment variables"]
    fn legacy_plan_harness() {
        let Some(root) = std::env::var_os("ZWORD_LEGACY_PLAN_STORE").map(PathBuf::from) else {
            return;
        };
        let ids = std::env::var("ZWORD_LEGACY_PLAN_IDS").unwrap();
        let (binary_id, sweep_id) = ids.split_once(' ').unwrap();
        let store = Store {
            snapshot: PathBuf::new(),
            root: root.clone(),
            binary_id: binary_id.to_owned(),
            sweep_id: sweep_id.to_owned(),
            candidates: 0,
        };
        for (version, name) in [
            (12, LEGACY_V12_SWEEP_PROFILE),
            (13, LEGACY_V13_SWEEP_PROFILE),
            (17, LEGACY_V17_SWEEP_PROFILE),
            (23, LEGACY_V23_SWEEP_PROFILE),
            (25, LEGACY_V25_SWEEP_PROFILE),
            (26, LEGACY_V26_SWEEP_PROFILE),
            (32, LEGACY_V32_SWEEP_PROFILE),
            (39, LEGACY_V39_SWEEP_PROFILE),
            (43, LEGACY_V43_SWEEP_PROFILE),
        ] {
            println!("v{version} {}", store.legacy_plan(name));
        }
        // The store belongs to the caller.
        std::mem::forget(store);
    }

    #[test]
    fn run_reopens_the_image_after_a_panic() {
        let store = Store::new(6);
        let runner = store.runner(fault_at(0, Fault::Panic));
        let opened = Arc::new(AtomicUsize::new(0));
        let (count, image) = (Arc::clone(&opened), store.image());
        let options = SweepRunOptions {
            workers: Some(1),
            ..SweepRunOptions::default()
        };
        let report = runner
            .run_to_completion(
                &options,
                move || {
                    count.fetch_add(1, Ordering::SeqCst);
                    image()
                },
                &mut |_| {},
            )
            .unwrap();
        assert_eq!((report.panicked, report.progress.failed), (1, 1));
        assert_eq!(opened.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn run_reports_an_unavailable_image_without_recording_rows() {
        let store = Store::new(3);
        let runner = store.runner(None);
        let error = runner
            .run_to_completion(
                &SweepRunOptions::default(),
                || bail!("snapshot temporarily unavailable"),
                &mut |_| {},
            )
            .unwrap_err();
        assert!(format!("{error:#}").contains("snapshot temporarily unavailable"));
        assert!(store.rows().iter().all(|row| row == "null"));
        store.assert_claims_released(&runner);
    }
}
