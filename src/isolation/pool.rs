//! The parent side: a pool of worker processes, a fair queue in front of
//! them, per-request deadlines, failure classification and the memory of
//! inputs that keep killing workers.
//!
//! Each slot runs one worker process. A slot carries at most one analysis
//! call at a time, so a worker that dies or is killed takes only that call
//! with it (and the cheap job-status reads attached to it). Background work
//! a call left running in a worker (a sweep job, an index preparation)
//! stops with that worker; sweeps are resumable from the store.
//!
//! Workers start on demand. The pool starts the warm minimum (one by
//! default) and another worker, up to the slot count, only when a call
//! waits and no live or starting worker will serve it. A worker beyond the
//! warm minimum that stays idle for the idle time is asked to exit; it
//! refuses while a call or a background job runs in it, and a slot that
//! holds a binary's background jobs is not retired. Each process costs
//! the memory of a server (its heap, stacks and executable pages), so an
//! idle pool of N workers held N copies of it.
//!
//! A binary's indexes are built by the first call that needs them, in the
//! worker it runs in; a worker that finds them stored loads them. So that
//! concurrent calls for a binary do not build the same indexes in several
//! workers, a call that may build them (`Call::prepares`) waits for the
//! slot of such a call already running for the same binary, until the pool
//! has seen that tool answered for that binary: the call then finds the
//! indexes cached in that worker or stored. A held call starts no worker.
//! The hold lasts only while the other call runs on a usable worker: when
//! that call ends, fails or its worker dies, the next held call runs and
//! does the work itself. Identical read-only calls in flight
//! (`Call::coalesce`: the same tool and arguments) share one run and its
//! reply; when that run ends without a reply, the next of them runs.
//!
//! Ownership of a slot: from the grant until the call's pending entry is
//! in the worker's table, a guard in `call` releases the slot if the caller
//! goes away; after that, the worker's monitor releases it, on the reply
//! or when the worker is gone.

use std::{
    cmp::Reverse,
    collections::{BinaryHeap, HashMap, HashSet, VecDeque},
    ffi::OsString,
    io::{BufRead, BufReader, Read},
    path::PathBuf,
    process::{Child, ChildStdout, Command, ExitStatus, Stdio},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, Weak,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{oneshot, watch};

use super::os_limits::{Containment, Limits};
#[cfg(target_os = "macos")]
use super::os_limits::{MAC_MEMORY_ACTIVE_SAMPLE, MAC_MEMORY_IDLE_SAMPLE};
use super::protocol::{
    self, FrameError, FromWorker, MAX_REPLY_FRAME, MAX_REQUEST_FRAME, ToWorker, VERSION,
};

/// How long deaths are remembered, and how long a quarantine lasts.
pub const REMEMBER_DEATHS: Duration = Duration::from_secs(600);
/// Deaths of the same tool on the same input with the same arguments...
const EXACT_DEATHS: u32 = 2;
/// ...of the same tool on the same input with any arguments...
const TOOL_DEATHS: u32 = 3;
/// ...or of any tool on the same input, before calls are refused.
const INPUT_DEATHS: u32 = 5;
const MAX_REMEMBERED: usize = 4096;
const MAX_WAITERS: usize = 64;
const MAX_WAITERS_PER_CLIENT: usize = 32;
/// Job-status reads in flight on one worker.
const MAX_ATTACHED: usize = 16;
const MAX_AFFINITY: usize = 4096;
const MAX_ABANDONED: usize = 1024;
const STDERR_TAIL: usize = 8 * 1024;
const STDERR_LINE: usize = 1024;
/// A worker that dies sooner than this after it became ready delays its
/// replacement, doubling up to `MAX_BACKOFF`.
const YOUNG_DEATH: Duration = Duration::from_secs(5);
const MAX_BACKOFF: Duration = Duration::from_secs(30);
/// After a kill, how long the monitor may wait for the worker's pipes to
/// close before the pool reports the worker gone without them.
const KILL_SETTLE: Duration = Duration::from_secs(5);
/// How long a worker asked to retire may take to answer before it is
/// stopped.
const RETIRE_ANSWER: Duration = Duration::from_secs(10);

/// Wall-clock deadlines by tool class.
#[derive(Clone, Copy, Debug)]
pub struct Deadlines {
    pub read: Duration,
    pub analysis: Duration,
    pub long: Duration,
    /// From process start to the worker's ready message.
    pub startup: Duration,
}

impl Default for Deadlines {
    fn default() -> Self {
        Self {
            read: Duration::from_secs(300),
            analysis: Duration::from_secs(900),
            long: Duration::from_secs(3600),
            startup: Duration::from_secs(30),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Read,
    Analysis,
    Long,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    /// Takes a slot of its own.
    Analysis,
    /// Takes the slot that holds this binary's background jobs, when there
    /// is one: the call creates in-memory job state later calls read.
    Sticky,
    /// A cheap read of job state in the worker that holds the job; runs
    /// beside that worker's analysis call.
    Attached,
}

pub type ResolvePath = Arc<dyn Fn(&str) -> Option<std::fs::File> + Send + Sync>;
pub type CheckReply = Arc<dyn Fn(&Value) -> Result<(), String> + Send + Sync>;

pub struct PoolConfig {
    pub program: PathBuf,
    /// Arguments of every worker; the pool appends `--worker-slot N`.
    pub args: Vec<OsString>,
    /// The most worker processes at once (concurrent analysis calls).
    pub workers: usize,
    /// Workers kept running while idle, started with the pool; at least
    /// one. More start when concurrent calls need them.
    pub warm: usize,
    /// How long a worker beyond `warm` may stay idle before it is asked to
    /// exit; `None` keeps every worker that started.
    pub idle_exit: Option<Duration>,
    pub limits: Limits,
    pub deadlines: Deadlines,
    /// How long a cancelled analysis call may keep its worker before the
    /// worker is killed and replaced.
    pub cancel_grace: Duration,
    pub max_input_bytes: u64,
    /// Open a client path under the import policy, to identify the input
    /// of a failed call by digest.
    pub resolve_path: Option<ResolvePath>,
    /// Validate a worker's reply document; a failure kills the worker.
    pub check_reply: CheckReply,
}

pub struct Call {
    /// The client, for fairness: an HTTP session ID, or one stdio client.
    pub client: String,
    /// The tool and arguments sent to the worker.
    pub tool: String,
    pub arguments: Option<Map<String, Value>>,
    /// The tool that actually runs and its arguments, when they differ
    /// (a compact session's `invoke_tool`): used to name the input.
    pub subject: Option<(String, Option<Map<String, Value>>)>,
    pub class: Class,
    pub route: Route,
    /// The call may build its binary's indexes (function, reference and
    /// string indexes) when the store has none. Until the pool has seen
    /// the tool answered for that binary, the call waits for the slot of
    /// another such call running for the binary instead of building the
    /// same indexes in a worker of its own.
    pub prepares: bool,
    /// A read-only call whose reply depends only on its tool and
    /// arguments: identical calls in flight share one run and its reply.
    pub coalesce: bool,
}

pub enum Outcome {
    /// The worker's `CallToolResult` document.
    Reply(Value),
    /// The worker failed; an explicit failed document.
    Failed(Value),
    /// The queue is full; nothing was started.
    Busy,
}

/// Why a worker ended, in the reported vocabulary.
#[derive(Clone, Debug, PartialEq)]
pub enum Reason {
    StackOverflow,
    OutOfMemory,
    ContainmentUnavailable(String),
    Deadline(Duration),
    CpuLimit,
    MalformedReply(String),
    Signal(i32),
    ExitCode(String),
    /// A cancelled call kept its worker past the grace period.
    Cancelled,
    /// The worker could not be started, or the call could not be sent.
    Unavailable(String),
}

impl Reason {
    pub fn code(&self) -> String {
        match self {
            Self::StackOverflow => "stack_overflow".into(),
            Self::OutOfMemory => "out_of_memory".into(),
            Self::ContainmentUnavailable(_) => "containment_unavailable".into(),
            Self::Deadline(_) => "deadline".into(),
            Self::CpuLimit => "cpu_limit".into(),
            Self::MalformedReply(_) => "malformed_reply".into(),
            Self::Signal(signal) => format!("signal {signal}"),
            Self::ExitCode(code) => format!("exit code {code}"),
            Self::Cancelled => "cancelled".into(),
            Self::Unavailable(_) => "worker_unavailable".into(),
        }
    }

    fn explain(&self) -> String {
        match self {
            Self::StackOverflow => "The analysis overflowed its stack.".into(),
            Self::OutOfMemory => "The analysis exceeded the worker memory limit.".into(),
            Self::ContainmentUnavailable(detail) => format!(
                "The worker's memory footprint could not be measured; it was stopped to preserve its limit ({detail})."
            ),
            Self::Deadline(limit) => format!(
                "The call ran past its {} s deadline and was stopped.",
                limit.as_secs()
            ),
            Self::CpuLimit => "The worker used up its CPU-time limit.".into(),
            Self::MalformedReply(detail) => {
                format!("The worker sent a reply that is not a valid message ({detail}).")
            }
            Self::Signal(_) | Self::ExitCode(_) => "The worker crashed.".into(),
            Self::Cancelled => "The call was cancelled.".into(),
            Self::Unavailable(detail) => format!("The call did not reach a worker: {detail}"),
        }
    }

    /// Whether the same call could succeed if repeated.
    fn retryable(&self) -> bool {
        matches!(
            self,
            Self::Signal(_)
                | Self::ExitCode(_)
                | Self::Cancelled
                | Self::Unavailable(_)
                | Self::ContainmentUnavailable(_)
                | Self::CpuLimit
        )
    }

    /// Whether this death counts against the input that was being analyzed.
    fn counts(&self) -> bool {
        !matches!(
            self,
            Self::Cancelled
                | Self::CpuLimit
                | Self::Unavailable(_)
                | Self::ContainmentUnavailable(_)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
enum Input {
    Id(String),
    Path(String),
    None,
}

fn input_of(arguments: Option<&Map<String, Value>>) -> Input {
    let Some(arguments) = arguments else {
        return Input::None;
    };
    let text = |name: &str| arguments.get(name).and_then(Value::as_str);
    if let Some(id) = text("binary_id") {
        if id.len() == 64 && id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Input::Id(id.to_ascii_lowercase());
        }
        return Input::Path(id.to_owned());
    }
    if let Some(path) = text("path") {
        return Input::Path(path.to_owned());
    }
    Input::None
}

fn affinity_key(input: &Input) -> Option<String> {
    match input {
        Input::Id(id) => Some(id.clone()),
        Input::Path(path) => Some(format!("path:{path}")),
        Input::None => None,
    }
}

fn arguments_hash(tool: &str, arguments: Option<&Map<String, Value>>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(tool.as_bytes());
    hasher.update([0]);
    if let Some(arguments) = arguments {
        hasher.update(serde_json::to_vec(arguments).unwrap_or_default());
    }
    format!("{:x}", hasher.finalize())[..16].to_owned()
}

/// A `"binary_id":"<64 hex>"` in a reply's text, to remember which slot
/// serves a binary first named by path.
fn reply_binary_id(result: &Value) -> Option<String> {
    let text = result.get("content")?.get(0)?.get("text")?.as_str()?;
    let marker = "\"binary_id\":\"";
    let start = text.find(marker)? + marker.len();
    let id = text.get(start..start + 64)?;
    id.bytes()
        .all(|byte| byte.is_ascii_hexdigit())
        .then(|| id.to_ascii_lowercase())
}

/// A call that may build its binary's indexes (`Call::prepares`).
#[derive(Clone, Debug)]
struct Cold {
    /// The binary's affinity key.
    binary: String,
    /// The tool and the container member (`image`) it answers for.
    subject: String,
    /// `binary` and `subject`: answered once, such calls no longer wait.
    known: String,
}

impl Cold {
    fn new(binary: &str, tool: &str, arguments: Option<&Map<String, Value>>) -> Self {
        let image = arguments
            .and_then(|arguments| arguments.get("image"))
            .map(Value::to_string)
            .unwrap_or_default();
        let subject = format!("{tool}\0{image}");
        Self {
            binary: binary.to_owned(),
            known: format!("{binary}\0{subject}"),
            subject,
        }
    }

    /// What a settled reply teaches: this call is answered for its binary,
    /// and for the binary ID the reply names when the call named a path.
    fn learned(&self, result: &Value) -> Vec<String> {
        let mut known = vec![self.known.clone()];
        if self.binary.starts_with("path:")
            && let Some(id) = reply_binary_id(result)
        {
            known.push(format!("{id}\0{}", self.subject));
        }
        known
    }
}

/// Whether a reply answers its call: not an error, and not a `preparing`
/// or `busy` status, which a repeat of the call continues. A call answered
/// this way has its binary's indexes stored or cached.
fn settled(result: &Value) -> bool {
    #[derive(serde::Deserialize)]
    struct Head {
        #[serde(default)]
        status: Option<Value>,
    }
    if result.get("isError").and_then(Value::as_bool) == Some(true) {
        return false;
    }
    let status = match result.get("structuredContent") {
        Some(document) => document.get("status").cloned(),
        None => result
            .get("content")
            .and_then(|content| content.get(0))
            .and_then(|block| block.get("text"))
            .and_then(Value::as_str)
            .and_then(|text| serde_json::from_str::<Head>(text).ok())
            .and_then(|head| head.status),
    };
    !matches!(
        status.as_ref().and_then(Value::as_str),
        Some("preparing" | "busy")
    )
}

/// The identity of a call for coalescing: its tool and exact arguments.
fn flight_key(tool: &str, arguments: Option<&Map<String, Value>>) -> Option<String> {
    let mut hasher = Sha256::new();
    hasher.update(tool.as_bytes());
    hasher.update([0]);
    if let Some(arguments) = arguments {
        hasher.update([1]);
        hasher.update(serde_json::to_vec(arguments).ok()?);
    }
    Some(format!("{:x}", hasher.finalize()))
}

// ---------------------------------------------------------------------------
// Timers

type Action = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct TimerState {
    heap: BinaryHeap<Reverse<(Instant, u64)>>,
    actions: HashMap<u64, Action>,
    next: u64,
}

/// One thread that runs actions at their times: deadlines, cancel grace
/// periods, startup limits and respawn backoff. Actions must not block.
struct Timers {
    state: Mutex<TimerState>,
    changed: Condvar,
}

impl Timers {
    fn start() -> Arc<Self> {
        let timers = Arc::new(Self {
            state: Mutex::new(TimerState::default()),
            changed: Condvar::new(),
        });
        let weak = Arc::downgrade(&timers);
        thread::Builder::new()
            .name("zword-worker-timers".into())
            .spawn(move || Self::run(weak))
            .expect("starting the worker timer thread");
        timers
    }

    fn after(&self, delay: Duration, action: Action) -> u64 {
        let Ok(mut state) = self.state.lock() else {
            return 0;
        };
        state.next += 1;
        let id = state.next;
        state.heap.push(Reverse((Instant::now() + delay, id)));
        state.actions.insert(id, action);
        self.changed.notify_one();
        id
    }

    /// Drop a pending action; its heap entry is skipped when it comes up.
    fn cancel(&self, id: u64) {
        if let Ok(mut state) = self.state.lock() {
            state.actions.remove(&id);
            if state.actions.is_empty() {
                state.heap.clear();
            }
        }
    }

    fn run(timers: Weak<Self>) {
        loop {
            let Some(this) = timers.upgrade() else {
                return;
            };
            let due = {
                let Ok(mut state) = this.state.lock() else {
                    return;
                };
                loop {
                    let now = Instant::now();
                    match state.heap.peek().copied() {
                        Some(Reverse((when, id))) if when <= now => {
                            state.heap.pop();
                            if let Some(action) = state.actions.remove(&id) {
                                break Some(action);
                            }
                        }
                        next => {
                            if next.is_none() && Arc::strong_count(&this) == 1 {
                                return;
                            }
                            let wait = next.map_or(Duration::from_secs(1), |Reverse((when, _))| {
                                (when - now).min(Duration::from_secs(1))
                            });
                            state = match this.changed.wait_timeout(state, wait) {
                                Ok((state, _)) => state,
                                Err(_) => return,
                            };
                        }
                    }
                }
            };
            drop(this);
            if let Some(action) = due {
                action();
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Death memory

#[derive(Clone)]
struct Record {
    count: u32,
    last: Instant,
    reason: String,
}

#[derive(Default)]
struct Deaths {
    exact: HashMap<(String, String, String), Record>,
    tool: HashMap<(String, String), Record>,
    input: HashMap<String, Record>,
    /// Client paths whose digest is known, with the file length and
    /// modification time it was computed for.
    paths: HashMap<String, (u64, Option<SystemTime>, String)>,
}

fn remember<K: std::hash::Hash + Eq + Clone>(
    map: &mut HashMap<K, Record>,
    key: K,
    reason: &str,
    now: Instant,
) {
    map.retain(|_, record| now.duration_since(record.last) < REMEMBER_DEATHS);
    if map.len() >= MAX_REMEMBERED
        && let Some(oldest) = map
            .iter()
            .min_by_key(|(_, record)| record.last)
            .map(|(key, _)| key.clone())
    {
        map.remove(&oldest);
    }
    let record = map.entry(key).or_insert(Record {
        count: 0,
        last: now,
        reason: String::new(),
    });
    record.count += 1;
    record.last = now;
    reason.clone_into(&mut record.reason);
}

impl Deaths {
    fn is_empty(&self) -> bool {
        self.exact.is_empty()
    }

    fn record(&mut self, tool: &str, digest: &str, arguments: &str, reason: &str) -> u32 {
        let now = Instant::now();
        let key = (tool.to_owned(), digest.to_owned(), arguments.to_owned());
        remember(&mut self.exact, key.clone(), reason, now);
        remember(
            &mut self.tool,
            (tool.to_owned(), digest.to_owned()),
            reason,
            now,
        );
        remember(&mut self.input, digest.to_owned(), reason, now);
        self.exact.get(&key).map_or(1, |record| record.count)
    }

    /// The deaths that make this call refused, if any.
    fn check(&self, tool: &str, digest: &str, arguments: &str) -> Option<(Record, &'static str)> {
        let live = |record: &&Record| record.last.elapsed() < REMEMBER_DEATHS;
        let exact = self
            .exact
            .get(&(tool.to_owned(), digest.to_owned(), arguments.to_owned()));
        if let Some(record) = exact
            .filter(live)
            .filter(|record| record.count >= EXACT_DEATHS)
        {
            return Some((record.clone(), "this call"));
        }
        let by_tool = self.tool.get(&(tool.to_owned(), digest.to_owned()));
        if let Some(record) = by_tool
            .filter(live)
            .filter(|record| record.count >= TOOL_DEATHS)
        {
            return Some((record.clone(), "this tool on this input"));
        }
        let input = self.input.get(digest);
        if let Some(record) = input
            .filter(live)
            .filter(|record| record.count >= INPUT_DEATHS)
        {
            return Some((record.clone(), "this input"));
        }
        None
    }
}

fn file_stamp(file: &std::fs::File) -> Option<(u64, Option<SystemTime>)> {
    let metadata = file.metadata().ok()?;
    Some((metadata.len(), metadata.modified().ok()))
}

fn hash_file(mut file: std::fs::File, max: u64) -> Option<String> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 1 << 20];
    let mut total = 0_u64;
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > max {
            return None;
        }
        hasher.update(&buffer[..read]);
    }
    Some(format!("{:x}", hasher.finalize()))
}

// ---------------------------------------------------------------------------
// Workers

struct Pending {
    reply: Option<oneshot::Sender<Result<Value, Value>>>,
    analysis: bool,
    tool: String,
    input: Input,
    arguments: String,
    /// The call may build its binary's indexes: its settled reply tells
    /// the pool so.
    cold: Option<Cold>,
}

#[derive(Clone, Debug)]
enum Kill {
    /// The macOS footprint sampler found the worker above its limit.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    MemoryLimit,
    /// The macOS footprint sampler could not read a running worker.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    ContainmentUnavailable(String),
    Deadline(Duration),
    Malformed(String),
    Cancelled,
}

struct Worker {
    slot: usize,
    generation: u64,
    pid: u32,
    /// Shared with the startup timer, which kills a worker that never
    /// became ready. Never locked across a blocking wait.
    child: Arc<Mutex<Child>>,
    stdin: Mutex<Option<mpsc::Sender<Vec<u8>>>>,
    pending: Mutex<HashMap<u64, Pending>>,
    /// Attached calls given up at their deadline; their late replies are
    /// dropped.
    abandoned: Mutex<HashSet<u64>>,
    /// Set once the worker is being reported gone; no call is added after.
    closed: AtomicBool,
    /// Set by whichever of the monitor and the kill fallback reports the
    /// worker gone first.
    finalized: AtomicBool,
    kill: Mutex<Option<Kill>>,
    stderr_tail: Arc<Mutex<String>>,
    stderr_done: Mutex<Option<mpsc::Receiver<()>>>,
    containment: Containment,
    #[cfg(any(zword_linux, zword_android))]
    cgroup: Option<super::cgroup::Group>,
    ready_at: Instant,
    /// Asked to exit while idle: takes no new calls. Set under the pending
    /// lock with no call pending, and cleared again if the worker refuses.
    retiring: AtomicBool,
    /// The worker agreed to exit (or did not answer in time): its end is
    /// not a failure.
    retired: AtomicBool,
    /// Callers waiting for answers to `Status`, in the order asked.
    status: Mutex<VecDeque<oneshot::Sender<bool>>>,
}

impl Worker {
    fn send_frame(&self, bytes: Vec<u8>) {
        if let Ok(stdin) = self.stdin.lock()
            && let Some(stdin) = stdin.as_ref()
        {
            let _ = stdin.send(bytes);
        }
    }

    fn send(&self, message: &ToWorker) {
        if let Ok(bytes) = serde_json::to_vec(message)
            && bytes.len() <= MAX_REQUEST_FRAME
        {
            self.send_frame(bytes);
        }
    }

    fn signal(&self) {
        if let Ok(mut child) = self.child.lock() {
            // A reaped child is not signalled again (std checks).
            let _ = child.kill();
        }
    }

    /// Record the reason (the first one given is reported) and stop the
    /// process.
    fn kill_with(&self, reason: Option<Kill>) {
        if let Ok(mut kill) = self.kill.lock()
            && kill.is_none()
        {
            *kill = reason;
        }
        self.signal();
    }

    fn killed(&self) -> bool {
        self.kill.lock().is_ok_and(|kill| kill.is_some())
    }

    /// Kill the worker for call `id` only while that call is still in its
    /// table: a call that just finished cannot get the next one blamed.
    fn kill_call(&self, id: u64, reason: Kill) -> bool {
        let Ok(pending) = self.pending.lock() else {
            return false;
        };
        if !pending.contains_key(&id) {
            return false;
        }
        self.kill_with(Some(reason));
        true
    }

    fn usable(&self) -> bool {
        !self.closed.load(Ordering::SeqCst)
            && !self.killed()
            && !self.retiring.load(Ordering::SeqCst)
    }

    /// Mark the worker retiring if no call is pending on it.
    fn begin_retire(&self) -> bool {
        let Ok(pending) = self.pending.lock() else {
            return false;
        };
        if !pending.is_empty() || !self.usable() {
            return false;
        }
        self.retiring.store(true, Ordering::SeqCst);
        true
    }
}

struct Busy {
    id: u64,
    client: String,
    /// The binary whose indexes this call may be building for calls that
    /// wait for it (`Sched::warming`).
    warming: Option<String>,
}

#[derive(Default)]
struct Slot {
    worker: Option<Arc<Worker>>,
    busy: Option<Busy>,
    spawning: bool,
    generation: u64,
    young_deaths: u32,
    /// A replacement waits for its backoff timer; not started on demand.
    backoff: bool,
    /// When the slot last became free, for the idle exit.
    idle_since: Option<Instant>,
    /// An idle-exit timer is pending for this slot.
    idle_timer: bool,
    /// The worker was taken out of scheduling and is being reported gone;
    /// the slot takes no new worker until that is done.
    ending: bool,
}

impl Slot {
    fn free(&self) -> bool {
        self.busy.is_none() && self.live()
    }

    /// Has a worker that takes calls.
    fn live(&self) -> bool {
        self.worker.as_ref().is_some_and(|worker| worker.usable())
    }

    /// Nothing runs here and nothing is being started.
    fn empty(&self) -> bool {
        self.worker.is_none() && !self.spawning && !self.ending
    }
}

struct Waiter {
    seq: u64,
    id: u64,
    client: String,
    key: Option<String>,
    /// Only this slot will do.
    sticky: Option<usize>,
    /// The call may build its binary's indexes.
    cold: Option<Cold>,
    grant: oneshot::Sender<Arc<Worker>>,
}

#[derive(Default)]
struct Sched {
    slots: Vec<Slot>,
    waiters: Vec<Waiter>,
    seq: u64,
    /// Analysis calls each client has on a worker now.
    active: HashMap<String, usize>,
    /// The slot that last served a binary: its caches are warm.
    affinity: HashMap<String, usize>,
    /// The slot that holds a binary's background jobs.
    jobs: HashMap<String, usize>,
    /// The slot running a call that may be building a binary's indexes,
    /// by the binary's affinity key, while that call runs.
    warming: HashMap<String, usize>,
    /// Calls that may build indexes, by binary, tool and member, that a
    /// worker answered: the indexes they need are stored.
    answered: HashSet<String>,
}

impl Sched {
    /// Whether a waiter waits for the slot that may be building its
    /// binary's indexes: it may build them too, no call of its tool was
    /// answered for the binary yet, and a call that may build them runs
    /// for the binary on a usable worker now. Not otherwise: a hold never
    /// outlives that call or its worker.
    fn held(&self, waiter: &Waiter) -> bool {
        let Some(cold) = &waiter.cold else {
            return false;
        };
        if self.answered.contains(&cold.known) {
            return false;
        }
        self.warming.get(&cold.binary).is_some_and(|&slot| {
            let state = &self.slots[slot];
            state
                .busy
                .as_ref()
                .is_some_and(|busy| busy.warming.as_ref() == Some(&cold.binary))
                && state.worker.as_ref().is_some_and(|worker| worker.usable())
        })
    }

    /// The binary a granted call may build indexes for, recorded as warming
    /// on `slot` while the call runs.
    fn begin_warming(&mut self, cold: Option<&Cold>, slot: usize) -> Option<String> {
        let cold = cold.filter(|cold| !self.answered.contains(&cold.known))?;
        self.warming.insert(cold.binary.clone(), slot);
        Some(cold.binary.clone())
    }

    /// The call `busy` on `slot` ended.
    fn end_warming(&mut self, slot: usize, busy: &Busy) {
        if let Some(binary) = &busy.warming
            && self.warming.get(binary) == Some(&slot)
        {
            self.warming.remove(binary);
        }
    }

    fn learn(&mut self, known: Vec<String>) {
        for key in known {
            if self.answered.len() >= MAX_AFFINITY && !self.answered.contains(&key) {
                // Forgetting costs only a wait behind one call per binary.
                self.answered.clear();
            }
            self.answered.insert(key);
        }
    }
}

fn bounded_insert(map: &mut HashMap<String, usize>, key: String, slot: usize) {
    if map.len() >= MAX_AFFINITY && !map.contains_key(&key) {
        map.clear();
    }
    map.insert(key, slot);
}

/// One run of identical read-only calls in flight (`Call::coalesce`).
struct Flight {
    ticket: u64,
    reply: watch::Receiver<Option<Arc<Value>>>,
}

/// The run's side of a flight: removes the flight when the run ends, and
/// shares its reply. A run that ends without a reply (cancelled, failed or
/// refused as busy) shares nothing: each waiting call then runs again,
/// coalesced among themselves.
struct Lead<'a> {
    pool: &'a Pool,
    key: String,
    ticket: u64,
    reply: watch::Sender<Option<Arc<Value>>>,
}

impl Lead<'_> {
    fn finish(self, outcome: &Outcome) {
        // Removed first: a call that arrives after the reply runs again,
        // as a repeat of the call would.
        self.remove();
        if let Outcome::Reply(value) = outcome {
            self.reply.send_replace(Some(Arc::new(value.clone())));
        }
    }

    fn remove(&self) {
        let mut flights = self.pool.flights();
        if flights
            .get(&self.key)
            .is_some_and(|flight| flight.ticket == self.ticket)
        {
            flights.remove(&self.key);
        }
    }
}

impl Drop for Lead<'_> {
    fn drop(&mut self) {
        self.remove();
    }
}

pub struct Pool {
    config: PoolConfig,
    sched: Mutex<Sched>,
    deaths: Mutex<Deaths>,
    timers: Arc<Timers>,
    next_id: AtomicU64,
    flights: Mutex<HashMap<String, Flight>>,
    this: Weak<Pool>,
}

/// What a worker reported at startup.
static NOTES: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Releases a granted slot if the caller goes away before its call is in
/// the worker's table.
struct Lease<'a> {
    pool: &'a Pool,
    grant: Option<oneshot::Receiver<Arc<Worker>>>,
    held: Option<(usize, u64)>,
    id: u64,
}

impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if let Some(mut grant) = self.grant.take() {
            grant.close();
            if let Ok(worker) = grant.try_recv() {
                self.held = Some((worker.slot, worker.generation));
            }
        }
        if let Some((slot, generation)) = self.held.take() {
            self.pool.finish(slot, generation, self.id, Vec::new());
        }
    }
}

impl Pool {
    pub fn start(config: PoolConfig) -> Arc<Self> {
        let workers = config.workers.max(1);
        let pool = Arc::new_cyclic(|this| Self {
            sched: Mutex::new(Sched {
                slots: (0..workers).map(|_| Slot::default()).collect(),
                ..Sched::default()
            }),
            config,
            deaths: Mutex::new(Deaths::default()),
            timers: Timers::start(),
            next_id: AtomicU64::new(1),
            flights: Mutex::new(HashMap::new()),
            this: this.clone(),
        });
        #[cfg(target_os = "macos")]
        {
            let watched = Arc::downgrade(&pool);
            thread::Builder::new()
                .name("zword-worker-memory".into())
                .spawn(move || Self::monitor_memory(watched))
                .expect("starting the macOS worker memory monitor");
        }
        // Arrange the worker cgroups before any worker exists: the server
        // may have to leave its cgroup first (cgroup.rs).
        #[cfg(any(zword_linux, zword_android))]
        let _ = super::cgroup::prepare();
        // The warm workers now; the rest when concurrent calls need them.
        pool.dispatch(&mut pool.lock());
        pool
    }

    fn warm(&self) -> usize {
        self.config.warm.clamp(1, self.workers())
    }

    /// The containment notes of the first worker that started.
    pub fn notes() -> Vec<String> {
        NOTES.lock().map(|notes| notes.clone()).unwrap_or_default()
    }

    pub fn workers(&self) -> usize {
        self.config.workers.max(1)
    }

    /// Whether no worker runs a call or a background job (a sweep job, an
    /// index preparation): each live worker is asked. A worker that does
    /// not answer within `wait` counts as busy; one that is gone, as idle.
    pub async fn quiescent(&self, wait: Duration) -> bool {
        let workers: Vec<Arc<Worker>> = {
            let sched = self.lock();
            if sched.slots.iter().any(|slot| slot.busy.is_some()) {
                return false;
            }
            sched
                .slots
                .iter()
                .filter_map(|slot| slot.worker.clone())
                .collect()
        };
        for worker in workers {
            if !worker.usable() {
                continue;
            }
            let (answer, answered) = oneshot::channel();
            match worker.status.lock() {
                Ok(mut waiters) => waiters.push_back(answer),
                Err(_) => return false,
            }
            worker.send(&ToWorker::Status);
            match tokio::time::timeout(wait, answered).await {
                Ok(Ok(true)) => {}
                Ok(Ok(false)) => return false,
                // The worker ended without answering: nothing runs there.
                Ok(Err(_)) => {}
                Err(_) => return !worker.usable(),
            }
        }
        true
    }

    fn lock(&self) -> MutexGuard<'_, Sched> {
        self.sched
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    fn flights(&self) -> MutexGuard<'_, HashMap<String, Flight>> {
        self.flights
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    // -- spawning -----------------------------------------------------------

    /// Start a worker in an empty slot. Called with the scheduler locked;
    /// the start itself runs on a thread of its own.
    fn spawn(&self, sched: &mut Sched, slot: usize) {
        let state = &mut sched.slots[slot];
        if !state.empty() {
            return;
        }
        state.spawning = true;
        state.backoff = false;
        state.generation += 1;
        let generation = state.generation;
        let pool = self.this.clone();
        let spawned = thread::Builder::new()
            .name(format!("zword-worker-{slot}"))
            .spawn(move || {
                let Some(pool) = pool.upgrade() else {
                    return;
                };
                match pool.launch(slot, generation) {
                    Ok((worker, stdout)) => {
                        {
                            let mut sched = pool.lock();
                            let state = &mut sched.slots[slot];
                            state.spawning = false;
                            state.worker = Some(worker.clone());
                            state.idle_since = Some(Instant::now());
                            pool.dispatch(&mut sched);
                        }
                        let weak = Arc::downgrade(&pool);
                        drop(pool);
                        monitor(weak, worker, stdout);
                    }
                    Err(error) => {
                        eprintln!("zword-mcp: analysis worker {slot} did not start: {error}");
                        pool.spawn_failed(&mut pool.lock(), slot, error);
                    }
                }
            });
        if spawned.is_err() {
            self.spawn_failed(sched, slot, "no thread for the worker".into());
        }
    }

    fn spawn_failed(&self, sched: &mut Sched, slot: usize, error: String) {
        sched.slots[slot].spawning = false;
        sched.slots[slot].young_deaths += 1;
        let delay = backoff(sched.slots[slot].young_deaths);
        self.retry_after(sched, slot, delay);
        // Another slot may start a worker for the queue meanwhile.
        self.dispatch(sched);
        // Without any live or starting worker, nothing would serve the
        // queue: fail it.
        if sched.slots.iter().all(Slot::empty) {
            sched.waiters.clear();
            if let Ok(mut notes) = NOTES.lock() {
                notes.retain(|note| !note.starts_with("unavailable: "));
                notes.push(format!("unavailable: {error}"));
            }
        }
    }

    /// Hold the slot empty for `delay`, then start a worker there if the
    /// pool still needs one.
    fn retry_after(&self, sched: &mut Sched, slot: usize, delay: Duration) {
        sched.slots[slot].backoff = true;
        let pool = self.this.clone();
        self.timers.after(
            delay,
            Box::new(move || {
                if let Some(pool) = pool.upgrade() {
                    let mut sched = pool.lock();
                    sched.slots[slot].backoff = false;
                    pool.dispatch(&mut sched);
                }
            }),
        );
    }

    fn command(&self, slot: usize) -> Command {
        let mut command = Command::new(&self.config.program);
        command
            .args(&self.config.args)
            .arg("--worker-slot")
            .arg(slot.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            // CREATE_NO_WINDOW: no console window per worker.
            command.creation_flags(0x0800_0000);
        }
        command
    }

    fn start_process(&self, mut command: Command) -> Result<Child, String> {
        super::os_limits::spawn(&mut command)
            .map_err(|error| format!("starting {}: {error}", self.config.program.display()))
    }

    /// Start a worker inside a cgroup of its own (`cgroup`): the group is
    /// made and limited first and the child enters it before exec, so the
    /// worker never runs outside it. Without a group, the worker starts
    /// with `RLIMIT_DATA` only and the reason is returned instead.
    #[cfg(any(zword_linux, zword_android))]
    #[allow(unsafe_code)]
    fn start_contained(
        &self,
        slot: usize,
        generation: u64,
    ) -> Result<(Child, Result<super::cgroup::Group, String>), String> {
        use std::os::unix::process::CommandExt;
        let group =
            match super::cgroup::Group::create(slot, generation, self.config.limits.memory_bytes) {
                Ok(group) => group,
                Err(note) => {
                    // Announced at startup when the server has no cgroup
                    // layout; a single worker that lost its group is worth a
                    // line of its own.
                    if super::cgroup::prepare().is_ok() {
                        eprintln!("zword-mcp: analysis worker {slot}: {note}; RLIMIT_DATA only");
                    }
                    return self
                        .start_process(self.command(slot))
                        .map(|child| (child, Err(note)));
                }
            };
        let mut command = self.command(slot);
        let procs = group.procs();
        // SAFETY: the hook runs in the forked child before exec and only
        // calls getpid, open, write and close on a path made beforehand
        // (async-signal-safe, no allocation).
        unsafe {
            command.pre_exec(move || super::cgroup::enter(&procs));
        }
        match super::os_limits::spawn(&mut command) {
            Ok(child) => Ok((child, Ok(group))),
            Err(error) => {
                let note = format!(
                    "cgroup v2: the worker could not enter {}: {error}",
                    group.path().display()
                );
                drop(group);
                // A start that fails without the group too was not refused
                // by the cgroup; report that failure instead.
                let child = self.start_process(self.command(slot))?;
                eprintln!("zword-mcp: analysis worker {slot}: {note}; RLIMIT_DATA only");
                Ok((child, Err(note)))
            }
        }
    }

    fn launch(&self, slot: usize, generation: u64) -> Result<(Arc<Worker>, ChildStdout), String> {
        #[cfg(any(zword_linux, zword_android))]
        let (mut child, cgroup) = self.start_contained(slot, generation)?;
        #[cfg(not(any(zword_linux, zword_android)))]
        let mut child = self.start_process(self.command(slot))?;
        #[cfg(not(any(zword_linux, zword_android)))]
        let _ = generation;
        let pid = child.id();
        let (stdin, stdout, stderr) =
            (child.stdin.take(), child.stdout.take(), child.stderr.take());
        let child = Arc::new(Mutex::new(child));
        // Every failure below stops and reaps the process.
        let fail = |message: String| {
            if let Ok(mut child) = child.lock() {
                let _ = child.kill();
            }
            reap(&child, Duration::from_secs(2));
            message
        };
        let (Some(stdin), Some(mut stdout), Some(stderr)) = (stdin, stdout, stderr) else {
            return Err(fail("worker pipes missing".into()));
        };
        let (containment, mut notes) = {
            let Ok(locked) = child.lock() else {
                return Err(fail("worker handle poisoned".into()));
            };
            match Containment::attach(&locked, &self.config.limits) {
                Ok(contained) => contained,
                Err(error) => {
                    drop(locked);
                    return Err(fail(format!("{error:#}")));
                }
            }
        };
        #[cfg(any(zword_linux, zword_android))]
        let cgroup = match cgroup {
            Ok(group) => {
                notes.push(group.describe());
                Some(group)
            }
            Err(note) => {
                notes.push(format!("{note}; RLIMIT_DATA only"));
                None
            }
        };

        let (sender, frames) = mpsc::channel::<Vec<u8>>();
        let writer = thread::Builder::new()
            .name(format!("zword-worker-{slot}-stdin"))
            .spawn(move || {
                let mut stdin = stdin;
                for frame in frames {
                    if protocol::write_frame(&mut stdin, &frame, MAX_REQUEST_FRAME).is_err() {
                        break;
                    }
                }
            });
        if let Err(error) = writer {
            return Err(fail(error.to_string()));
        }
        let tail = Arc::new(Mutex::new(String::new()));
        let (stderr_sender, stderr_done) = mpsc::channel();
        let reader = {
            let tail = tail.clone();
            thread::Builder::new()
                .name(format!("zword-worker-{slot}-stderr"))
                .spawn(move || {
                    forward_stderr(slot, stderr, &tail);
                    let _ = stderr_sender.send(());
                })
        };
        if let Err(error) = reader {
            return Err(fail(error.to_string()));
        }
        let ready = Arc::new(AtomicBool::new(false));
        {
            let (child, ready) = (Arc::downgrade(&child), ready.clone());
            self.timers.after(
                self.config.deadlines.startup,
                Box::new(move || {
                    if !ready.load(Ordering::SeqCst)
                        && let Some(child) = child.upgrade()
                        && let Ok(mut child) = child.lock()
                    {
                        let _ = child.kill();
                    }
                }),
            );
        }
        match serde_json::to_vec(&ToWorker::Start { version: VERSION }) {
            Ok(start) => {
                let _ = sender.send(start);
            }
            Err(error) => return Err(fail(error.to_string())),
        }
        match protocol::read_message::<FromWorker>(&mut stdout, MAX_REPLY_FRAME) {
            Ok(Some(FromWorker::Ready {
                version,
                pid: _,
                notes: worker_notes,
            })) if version == VERSION => {
                ready.store(true, Ordering::SeqCst);
                notes.extend(worker_notes);
            }
            Ok(Some(_)) => return Err(fail("worker sent no ready message".into())),
            Ok(None) => {
                let _ = stderr_done.recv_timeout(Duration::from_secs(1));
                let tail = tail.lock().map(|tail| tail.clone()).unwrap_or_default();
                return Err(fail(format!(
                    "worker exited before it was ready: {}",
                    tail.trim()
                )));
            }
            Err(error) => return Err(fail(format!("worker start: {error}"))),
        }
        if let Ok(mut shared) = NOTES.lock()
            && shared.iter().all(|note| note.starts_with("unavailable: "))
        {
            eprintln!("zword-mcp: worker containment: {}", notes.join("; "));
            shared.clear();
            shared.extend(notes);
        }
        Ok((
            Arc::new(Worker {
                slot,
                generation,
                pid,
                child,
                stdin: Mutex::new(Some(sender)),
                pending: Mutex::new(HashMap::new()),
                abandoned: Mutex::new(HashSet::new()),
                closed: AtomicBool::new(false),
                finalized: AtomicBool::new(false),
                kill: Mutex::new(None),
                stderr_tail: tail,
                stderr_done: Mutex::new(Some(stderr_done)),
                containment,
                #[cfg(any(zword_linux, zword_android))]
                cgroup,
                ready_at: Instant::now(),
                retiring: AtomicBool::new(false),
                retired: AtomicBool::new(false),
                status: Mutex::new(VecDeque::new()),
            }),
            stdout,
        ))
    }

    // -- scheduling ---------------------------------------------------------

    /// Grant free slots to waiters, then start the workers the remaining
    /// waiters and the warm minimum need, and arm the idle exits.
    fn dispatch(&self, sched: &mut Sched) {
        self.grant(sched);
        self.provision(sched);
    }

    /// Start workers in empty slots: one for each waiter no live or
    /// starting worker will serve, and up to the warm minimum.
    fn provision(&self, sched: &mut Sched) {
        let starting = sched.slots.iter().filter(|slot| slot.spawning).count();
        let live = sched.slots.iter().filter(|slot| slot.live()).count();
        // A sticky waiter whose slot is live waits for that slot alone, and
        // a held waiter for the call that may be building its indexes.
        let unserved = sched
            .waiters
            .iter()
            .filter(|waiter| {
                !waiter.sticky.is_some_and(|slot| sched.slots[slot].live()) && !sched.held(waiter)
            })
            .count();
        let wanted = unserved
            .saturating_sub(starting)
            .max(self.warm().saturating_sub(live + starting));
        let empty: Vec<usize> = (0..sched.slots.len())
            .filter(|&slot| sched.slots[slot].empty() && !sched.slots[slot].backoff)
            .take(wanted)
            .collect();
        for slot in empty {
            self.spawn(sched, slot);
        }
        // Idle exits matter only while more than the warm minimum live; a
        // worker that starts later arms them again.
        if let Some(idle) = self.config.idle_exit
            && live > self.warm()
        {
            for slot in 0..sched.slots.len() {
                let state = &mut sched.slots[slot];
                if state.free() && !state.idle_timer {
                    state.idle_timer = true;
                    let since = *state.idle_since.get_or_insert_with(Instant::now);
                    self.arm_idle(
                        slot,
                        (since + idle).saturating_duration_since(Instant::now()),
                    );
                }
            }
        }
    }

    fn arm_idle(&self, slot: usize, delay: Duration) {
        let pool = self.this.clone();
        self.timers.after(
            delay,
            Box::new(move || {
                if let Some(pool) = pool.upgrade() {
                    pool.idle_check(slot);
                }
            }),
        );
    }

    /// The idle timer of a slot: retire its worker if it has been free for
    /// the idle time, more than the warm minimum are live, and it holds no
    /// background jobs; otherwise wait again while it stays free.
    fn idle_check(&self, slot: usize) {
        let Some(idle) = self.config.idle_exit else {
            return;
        };
        let mut sched = self.lock();
        sched.slots[slot].idle_timer = false;
        if !sched.slots[slot].free() {
            // Armed again when it is next free.
            return;
        }
        let since = *sched.slots[slot]
            .idle_since
            .get_or_insert_with(Instant::now);
        let remaining = (since + idle).saturating_duration_since(Instant::now());
        // The warm workers are the live ones in the lowest slots.
        let below = sched.slots[..slot]
            .iter()
            .filter(|slot| slot.live())
            .count();
        let holds_jobs = sched.jobs.values().any(|&held| held == slot);
        if below < self.warm() {
            // Armed again when it is next free with more workers live.
            return;
        }
        if !remaining.is_zero() || holds_jobs {
            sched.slots[slot].idle_timer = true;
            self.arm_idle(slot, if remaining.is_zero() { idle } else { remaining });
            return;
        }
        let Some(worker) = sched.slots[slot].worker.clone() else {
            return;
        };
        if !worker.begin_retire() {
            return;
        }
        drop(sched);
        worker.send(&ToWorker::Retire);
        // A worker that does not answer is stopped.
        let watched = Arc::downgrade(&worker);
        self.timers.after(
            RETIRE_ANSWER,
            Box::new(move || {
                if let Some(worker) = watched.upgrade()
                    && worker.retiring.load(Ordering::SeqCst)
                    && !worker.retired.swap(true, Ordering::SeqCst)
                {
                    worker.signal();
                }
            }),
        );
    }

    /// The worker's answer to `Retire`.
    fn retire_answered(&self, worker: &Worker, accepted: bool) {
        if accepted {
            worker.retired.store(true, Ordering::SeqCst);
            // The worker exits at the end of its stdin.
            if let Ok(mut stdin) = worker.stdin.lock() {
                stdin.take();
            }
            return;
        }
        let mut sched = self.lock();
        worker.retiring.store(false, Ordering::SeqCst);
        let state = &mut sched.slots[worker.slot];
        if state.generation == worker.generation {
            state.idle_since = Some(Instant::now());
        }
        self.dispatch(&mut sched);
    }

    /// Grant free slots to waiters: the waiter of the client with the fewest
    /// calls on workers first, then the oldest; each to the slot that last
    /// served its binary when that slot is free. A held waiter waits until
    /// the call that may be building its binary's indexes ends.
    fn grant(&self, sched: &mut Sched) {
        loop {
            sched.waiters.retain(|waiter| !waiter.grant.is_closed());
            let free: Vec<usize> = sched
                .slots
                .iter()
                .enumerate()
                .filter(|(_, slot)| slot.free())
                .map(|(index, _)| index)
                .collect();
            if free.is_empty() || sched.waiters.is_empty() {
                return;
            }
            let mut best: Option<((usize, u64), usize, usize)> = None;
            for (index, waiter) in sched.waiters.iter().enumerate() {
                if sched.held(waiter) {
                    continue;
                }
                // A sticky call waits for its slot only while that slot has
                // a usable worker; a slot being replaced lost its jobs.
                let sticky = waiter.sticky.filter(|&slot| {
                    sched.slots[slot]
                        .worker
                        .as_ref()
                        .is_some_and(|worker| worker.usable())
                });
                let slot = match sticky {
                    Some(slot) if free.contains(&slot) => slot,
                    Some(_) => continue,
                    None => waiter
                        .key
                        .as_ref()
                        .and_then(|key| sched.affinity.get(key))
                        .filter(|slot| free.contains(slot))
                        .copied()
                        .unwrap_or(free[0]),
                };
                let rank = (
                    sched.active.get(&waiter.client).copied().unwrap_or(0),
                    waiter.seq,
                );
                if best.as_ref().is_none_or(|(best, _, _)| rank < *best) {
                    best = Some((rank, index, slot));
                }
            }
            let Some((_, index, slot)) = best else {
                return;
            };
            let waiter = sched.waiters.remove(index);
            let worker = sched.slots[slot]
                .worker
                .clone()
                .expect("free slot has a worker");
            let warming = sched.begin_warming(waiter.cold.as_ref(), slot);
            sched.slots[slot].busy = Some(Busy {
                id: waiter.id,
                client: waiter.client.clone(),
                warming,
            });
            *sched.active.entry(waiter.client.clone()).or_default() += 1;
            if let Some(key) = &waiter.key {
                bounded_insert(&mut sched.affinity, key.clone(), slot);
            }
            if waiter.grant.send(worker).is_err() {
                // The caller went away while it waited.
                release(sched, slot, waiter.id);
            }
        }
    }

    /// The slot's analysis call `id` is over; `answered` names the calls
    /// that may build indexes that its settled reply showed answered.
    fn finish(&self, slot: usize, generation: u64, id: u64, answered: Vec<String>) {
        let mut sched = self.lock();
        // Before the slot is free: a held call granted next sees it.
        sched.learn(answered);
        if sched.slots[slot].generation == generation {
            release(&mut sched, slot, id);
            self.dispatch(&mut sched);
        }
    }

    /// Take a dying worker out of scheduling at once.
    fn detach(&self, worker: &Worker) {
        let mut sched = self.lock();
        let state = &mut sched.slots[worker.slot];
        if state.generation == worker.generation {
            state.worker = None;
            state.ending = true;
        }
    }

    /// The worker is gone: free its slot, and start a replacement if the
    /// pool needs one (at once, or after a backoff when it died young).
    fn exited(&self, worker: &Worker) {
        let mut sched = self.lock();
        if sched.slots[worker.slot].generation != worker.generation {
            return;
        }
        sched.slots[worker.slot].worker = None;
        if let Some(busy) = sched.slots[worker.slot].busy.take() {
            decrement(&mut sched.active, &busy.client);
            // The calls held for it run now, one of them in its place.
            sched.end_warming(worker.slot, &busy);
        }
        // Its background jobs ended with it.
        sched.jobs.retain(|_, slot| *slot != worker.slot);
        let state = &mut sched.slots[worker.slot];
        state.ending = false;
        state.idle_since = None;
        if !worker.retired.load(Ordering::SeqCst) {
            if worker.ready_at.elapsed() < YOUNG_DEATH {
                state.young_deaths += 1;
            } else {
                state.young_deaths = 0;
            }
            if state.young_deaths > 0 {
                let delay = backoff(state.young_deaths);
                self.retry_after(&mut sched, worker.slot, delay);
            }
        }
        self.dispatch(&mut sched);
    }

    /// Kill a worker; if its pipes stay open past `KILL_SETTLE` (a process
    /// that inherited them), report it gone without waiting for them.
    fn kill_worker(&self, worker: &Arc<Worker>) {
        let (pool, watched) = (self.this.clone(), Arc::downgrade(worker));
        self.timers.after(
            KILL_SETTLE,
            Box::new(move || {
                if let (Some(pool), Some(worker)) = (pool.upgrade(), watched.upgrade())
                    && !worker.finalized.load(Ordering::SeqCst)
                {
                    let _ = thread::Builder::new()
                        .name("zword-worker-settle".into())
                        .spawn(move || finalize(&pool, &worker));
                }
            }),
        );
    }

    /// The macOS memory limit: Darwin does not enforce `RLIMIT_DATA`, so a
    /// thread of its own (not the deadline timer, whose actions must not
    /// wait on system queries) samples each live worker's physical
    /// footprint and kills one past the limit with `Kill::MemoryLimit`.
    /// A worker whose footprint cannot be read while it still runs is
    /// stopped as `containment_unavailable` rather than left unbounded.
    /// This is a sampled soft bound: allocation between two samples can
    /// overshoot the limit.
    #[cfg(target_os = "macos")]
    fn monitor_memory(watched: Weak<Self>) {
        loop {
            let Some(pool) = watched.upgrade() else {
                return;
            };
            let workers: Vec<_> = pool
                .lock()
                .slots
                .iter()
                .filter_map(|slot| slot.worker.clone())
                .collect();
            let mut active = false;
            for worker in &workers {
                if worker.finalized.load(Ordering::SeqCst) || worker.killed() {
                    continue;
                }
                active |= worker
                    .pending
                    .lock()
                    .is_ok_and(|pending| !pending.is_empty());
                match worker.containment.sample_footprint() {
                    Ok(bytes) if bytes > pool.config.limits.memory_bytes => {
                        worker.kill_with(Some(Kill::MemoryLimit));
                        pool.kill_worker(worker);
                    }
                    Ok(_) => {}
                    Err(error) => {
                        if worker.finalized.load(Ordering::SeqCst) {
                            continue;
                        }
                        let confirmed_exited = worker
                            .child
                            .lock()
                            .ok()
                            .and_then(|mut child| child.try_wait().ok())
                            .is_some_and(|status| status.is_some());
                        if !confirmed_exited {
                            worker.kill_with(Some(Kill::ContainmentUnavailable(format!(
                                "{error:#}"
                            ))));
                            pool.kill_worker(worker);
                        }
                    }
                }
            }
            drop(workers);
            drop(pool);
            thread::sleep(if active {
                MAC_MEMORY_ACTIVE_SAMPLE
            } else {
                MAC_MEMORY_IDLE_SAMPLE
            });
        }
    }

    // -- calls --------------------------------------------------------------

    fn unavailable(&self, tool: &str, input: &Input, detail: &str) -> Outcome {
        Outcome::Failed(failure(
            tool,
            &input_value(input, None),
            &Reason::Unavailable(detail.to_owned()),
            None,
            None,
        ))
    }

    /// Run one call on a worker, or share the run of an identical call in
    /// flight (`Call::coalesce`).
    pub async fn call(&self, call: Call) -> Outcome {
        let Some(key) = call
            .coalesce
            .then(|| flight_key(&call.tool, call.arguments.as_ref()))
            .flatten()
        else {
            return self.run(call).await;
        };
        loop {
            let joined = {
                let mut flights = self.flights();
                match flights.get(&key) {
                    Some(flight) => Ok(flight.reply.clone()),
                    None => {
                        let ticket = self.next_id.fetch_add(1, Ordering::Relaxed);
                        let (sender, reply) = watch::channel(None);
                        flights.insert(key.clone(), Flight { ticket, reply });
                        Err((ticket, sender))
                    }
                }
            };
            let mut reply = match joined {
                Ok(reply) => reply,
                Err((ticket, sender)) => {
                    let lead = Lead {
                        pool: self,
                        key,
                        ticket,
                        reply: sender,
                    };
                    // Dropped with this future: a cancelled run ends the
                    // flight, and the calls that wait for it run again.
                    let outcome = self.run(call).await;
                    lead.finish(&outcome);
                    return outcome;
                }
            };
            // `Err`: the run ended without a reply to share.
            let waited = reply
                .wait_for(Option::is_some)
                .await
                .map(|shared| shared.clone());
            let shared = waited.unwrap_or_else(|_| reply.borrow().clone());
            if let Some(value) = shared {
                return Outcome::Reply(Value::clone(&value));
            }
        }
    }

    /// Run one call on a worker.
    async fn run(&self, call: Call) -> Outcome {
        let (subject, subject_arguments) = match &call.subject {
            Some((tool, arguments)) => (tool.clone(), arguments.as_ref()),
            None => (call.tool.clone(), call.arguments.as_ref()),
        };
        let input = input_of(subject_arguments);
        let arguments = arguments_hash(&subject, subject_arguments);
        if let Some(refused) = self.refused(&subject, &input, &arguments).await {
            return Outcome::Failed(refused);
        }
        let key = affinity_key(&input);
        // Answered already: the call runs as any other.
        let cold = key
            .as_ref()
            .filter(|_| call.prepares)
            .map(|binary| Cold::new(binary, &subject, subject_arguments))
            .filter(|cold| !self.lock().answered.contains(&cold.known));
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let frame = match serde_json::to_vec(&ToWorker::Call {
            id,
            tool: call.tool.clone(),
            arguments: call.arguments,
        }) {
            Ok(frame) if frame.len() <= MAX_REQUEST_FRAME => frame,
            _ => {
                return self.unavailable(
                    &subject,
                    &input,
                    &format!("the arguments exceed the {MAX_REQUEST_FRAME}-byte request limit"),
                );
            }
        };
        let deadline = match call.class {
            Class::Read => self.config.deadlines.read,
            Class::Analysis => self.config.deadlines.analysis,
            Class::Long => self.config.deadlines.long,
        };

        let attached = if call.route == Route::Attached {
            let worker = self.attached_worker(key.as_deref());
            if let Some(worker) = &worker {
                let in_flight = worker.pending.lock().map_or(usize::MAX, |pending| {
                    pending.values().filter(|entry| !entry.analysis).count()
                });
                if in_flight >= MAX_ATTACHED {
                    return Outcome::Busy;
                }
            }
            worker
        } else {
            None
        };
        let analysis = attached.is_none();
        let mut lease = Lease {
            pool: self,
            grant: None,
            held: None,
            id,
        };
        let mut worker = match attached {
            Some(worker) => worker,
            None => {
                {
                    let mut sched = self.lock();
                    sched.waiters.retain(|waiter| !waiter.grant.is_closed());
                    let client_waiting = sched
                        .waiters
                        .iter()
                        .filter(|waiter| waiter.client == call.client)
                        .count();
                    if sched.waiters.len() >= MAX_WAITERS
                        || client_waiting >= MAX_WAITERS_PER_CLIENT
                    {
                        return Outcome::Busy;
                    }
                    let sticky = (call.route == Route::Sticky)
                        .then(|| key.as_ref().and_then(|key| sched.jobs.get(key)).copied())
                        .flatten();
                    let (grant, granted) = oneshot::channel();
                    sched.seq += 1;
                    let seq = sched.seq;
                    sched.waiters.push(Waiter {
                        seq,
                        id,
                        client: call.client.clone(),
                        key: key.clone(),
                        sticky,
                        cold: cold.clone(),
                        grant,
                    });
                    lease.grant = Some(granted);
                    self.dispatch(&mut sched);
                }
                let granted = match lease.grant.as_mut() {
                    Some(grant) => grant.await,
                    None => return self.unavailable(&subject, &input, "no grant"),
                };
                lease.grant = None;
                match granted {
                    Ok(worker) => {
                        lease.held = Some((worker.slot, worker.generation));
                        if call.route == Route::Sticky
                            && let Some(key) = &key
                        {
                            bounded_insert(&mut self.lock().jobs, key.clone(), worker.slot);
                        }
                        worker
                    }
                    Err(_) => {
                        let detail = Pool::notes()
                            .into_iter()
                            .find_map(|note| note.strip_prefix("unavailable: ").map(str::to_owned))
                            .unwrap_or_else(|| "the worker pool is stopping".into());
                        return self.unavailable(&subject, &input, &detail);
                    }
                }
            }
        };

        let (reply, replied) = oneshot::channel();
        let mut attempts = 0;
        loop {
            let Ok(mut pending) = worker.pending.lock() else {
                return self.unavailable(&subject, &input, "worker table poisoned");
            };
            if !worker.usable() {
                drop(pending);
                // An attached read whose worker began to retire or died
                // since it was chosen goes to the worker that now holds
                // the job, or any live one.
                attempts += 1;
                if !analysis
                    && attempts < 4
                    && let Some(next) = self.attached_worker(key.as_deref())
                {
                    worker = next;
                    continue;
                }
                return self.unavailable(
                    &subject,
                    &input,
                    "the worker exited before the call started",
                );
            }
            pending.insert(
                id,
                Pending {
                    reply: Some(reply),
                    analysis,
                    tool: subject.clone(),
                    input: input.clone(),
                    arguments,
                    cold: cold.clone().filter(|_| analysis),
                },
            );
            // The monitor owns the slot from here.
            lease.held = None;
            break;
        }
        worker.send_frame(frame);
        let timer = {
            let (pool, watched) = (self.this.clone(), Arc::downgrade(&worker));
            self.timers.after(
                deadline,
                Box::new(move || {
                    let (Some(pool), Some(worker)) = (pool.upgrade(), watched.upgrade()) else {
                        return;
                    };
                    if analysis {
                        if worker.kill_call(id, Kill::Deadline(deadline)) {
                            pool.kill_worker(&worker);
                        }
                    } else {
                        abandon(&worker, id, deadline);
                    }
                }),
            )
        };

        struct Cancel<'a> {
            pool: &'a Pool,
            worker: Arc<Worker>,
            id: u64,
            analysis: bool,
            timer: u64,
            done: bool,
        }
        impl Drop for Cancel<'_> {
            fn drop(&mut self) {
                if self.done {
                    self.pool.timers.cancel(self.timer);
                    return;
                }
                // The caller was cancelled. Ask the call to stop; an analysis
                // call that keeps its worker past the grace period loses it.
                self.worker.send(&ToWorker::Cancel { id: self.id });
                if self.analysis {
                    let (pool, watched, id) = (
                        self.pool.this.clone(),
                        Arc::downgrade(&self.worker),
                        self.id,
                    );
                    self.pool.timers.after(
                        self.pool.config.cancel_grace,
                        Box::new(move || {
                            if let (Some(pool), Some(worker)) = (pool.upgrade(), watched.upgrade())
                                && worker.kill_call(id, Kill::Cancelled)
                            {
                                pool.kill_worker(&worker);
                            }
                        }),
                    );
                }
            }
        }
        let mut cancel = Cancel {
            pool: self,
            worker: worker.clone(),
            id,
            analysis,
            timer,
            done: false,
        };
        let result = replied.await;
        cancel.done = true;
        drop(cancel);
        match result {
            Ok(Ok(result)) => {
                if analysis
                    && matches!(input, Input::Path(_))
                    && let Some(binary_id) = reply_binary_id(&result)
                {
                    let mut sched = self.lock();
                    bounded_insert(&mut sched.affinity, binary_id.clone(), worker.slot);
                    if call.route == Route::Sticky {
                        bounded_insert(&mut sched.jobs, binary_id, worker.slot);
                    }
                }
                Outcome::Reply(result)
            }
            Ok(Err(failed)) => Outcome::Failed(failed),
            Err(_) => self.unavailable(&subject, &input, "the worker dropped the call"),
        }
    }

    fn attached_worker(&self, key: Option<&str>) -> Option<Arc<Worker>> {
        let sched = self.lock();
        let usable = |slot: &Slot| slot.worker.clone().filter(|worker| worker.usable());
        let bound = key
            .and_then(|key| sched.jobs.get(key))
            .and_then(|&slot| usable(&sched.slots[slot]));
        bound.or_else(|| {
            sched
                .slots
                .iter()
                .find(|slot| slot.free())
                .and_then(usable)
                .or_else(|| sched.slots.iter().find_map(usable))
        })
    }

    /// A failed document when deaths on this input refuse the call.
    async fn refused(&self, tool: &str, input: &Input, arguments: &str) -> Option<Value> {
        if self.deaths.lock().map_or(true, |deaths| deaths.is_empty()) {
            return None;
        }
        let digest = match input {
            Input::Id(id) => id.clone(),
            Input::Path(path) => {
                let resolve = self.config.resolve_path.clone()?;
                let path_owned = path.clone();
                let stamp = tokio::task::spawn_blocking(move || {
                    resolve(&path_owned).and_then(|file| file_stamp(&file))
                })
                .await
                .ok()
                .flatten()?;
                let deaths = self.deaths.lock().ok()?;
                let (length, modified, digest) = deaths.paths.get(path)?;
                if (*length, *modified) != stamp {
                    return None;
                }
                digest.clone()
            }
            Input::None => return None,
        };
        let deaths = self.deaths.lock().ok()?;
        let (record, scope) = deaths.check(tool, &digest, arguments)?;
        let retry_after = REMEMBER_DEATHS.saturating_sub(record.last.elapsed());
        Some(json!({
            "status": "failed",
            "error": "worker_exited",
            "reason": record.reason,
            "message": format!(
                "worker_exited: {}. Refused without analysis: {} killed an analysis worker {} times in the last {} s. Other inputs and tools are unaffected.",
                record.reason, scope, record.count, REMEMBER_DEATHS.as_secs()
            ),
            "tool": tool,
            "input": input_value(input, Some(&digest)),
            "quarantined": true,
            "deaths": record.count,
            "retryable": false,
            "retry_after_ms": retry_after.as_millis() as u64,
        }))
    }

    /// The digest of a failed call's input, computed if needed.
    fn digest(&self, input: &Input) -> Option<String> {
        match input {
            Input::Id(id) => Some(id.clone()),
            Input::Path(path) => {
                let resolve = self.config.resolve_path.as_ref()?;
                let file = resolve(path)?;
                let stamp = file_stamp(&file)?;
                if let Ok(deaths) = self.deaths.lock()
                    && let Some((length, modified, digest)) = deaths.paths.get(path)
                    && (*length, *modified) == stamp
                {
                    return Some(digest.clone());
                }
                let digest = hash_file(file, self.config.max_input_bytes)?;
                if let Ok(mut deaths) = self.deaths.lock() {
                    if deaths.paths.len() >= MAX_REMEMBERED {
                        deaths.paths.clear();
                    }
                    deaths
                        .paths
                        .insert(path.clone(), (stamp.0, stamp.1, digest.clone()));
                }
                Some(digest)
            }
            Input::None => None,
        }
    }
}

/// Give up an attached call at its deadline without stopping the worker.
fn abandon(worker: &Worker, id: u64, deadline: Duration) {
    let entry = worker
        .pending
        .lock()
        .ok()
        .and_then(|mut pending| pending.remove(&id));
    let Some(entry) = entry else {
        return;
    };
    if let Ok(mut abandoned) = worker.abandoned.lock() {
        if abandoned.len() >= MAX_ABANDONED {
            abandoned.clear();
        }
        abandoned.insert(id);
    }
    if let Some(reply) = entry.reply {
        let _ = reply.send(Err(failure(
            &entry.tool,
            &input_value(&entry.input, None),
            &Reason::Deadline(deadline),
            None,
            None,
        )));
    }
}

fn backoff(deaths: u32) -> Duration {
    let millis = 250_u64.saturating_mul(1 << deaths.saturating_sub(1).min(10));
    Duration::from_millis(millis).min(MAX_BACKOFF)
}

fn decrement(active: &mut HashMap<String, usize>, client: &str) {
    if let Some(count) = active.get_mut(client) {
        *count = count.saturating_sub(1);
        if *count == 0 {
            active.remove(client);
        }
    }
}

fn release(sched: &mut Sched, slot: usize, id: u64) {
    if sched.slots[slot]
        .busy
        .as_ref()
        .is_some_and(|busy| busy.id == id)
        && let Some(busy) = sched.slots[slot].busy.take()
    {
        decrement(&mut sched.active, &busy.client);
        sched.end_warming(slot, &busy);
        sched.slots[slot].idle_since = Some(Instant::now());
    }
}

fn input_value(input: &Input, digest: Option<&str>) -> Value {
    match input {
        Input::Id(id) => json!({"sha256": id}),
        Input::Path(path) => match digest {
            Some(digest) => json!({"path": path, "sha256": digest}),
            None => json!({"path": path}),
        },
        Input::None => json!(null),
    }
}

fn failure(
    tool: &str,
    input: &Value,
    reason: &Reason,
    worker: Option<Value>,
    remembered: Option<u32>,
) -> Value {
    let code = reason.code();
    let scope = match reason {
        Reason::Unavailable(_) => "Nothing was analyzed.",
        _ if worker.is_none() => "The worker keeps running its other work.",
        _ => {
            "Only the calls on this worker failed: other clients and workers are unaffected, and the worker is replaced."
        }
    };
    let mut value = json!({
        "status": "failed",
        "error": "worker_exited",
        "reason": code,
        "message": format!("worker_exited: {code}. {} {scope}", reason.explain()),
        "tool": tool,
        "input": input,
        "retryable": reason.retryable(),
    });
    if let Some(worker) = worker {
        value["worker"] = worker;
    }
    if let Some(deaths) = remembered {
        value["deaths_on_this_call"] = json!(deaths);
    }
    value
}

fn forward_stderr(slot: usize, stderr: std::process::ChildStderr, tail: &Mutex<String>) {
    let mut reader = BufReader::new(stderr);
    loop {
        // A bounded line: read up to the newline, keep the first bytes.
        let mut kept = Vec::new();
        loop {
            let buffer = match reader.fill_buf() {
                Ok(buffer) => buffer,
                Err(_) => return,
            };
            if buffer.is_empty() {
                if kept.is_empty() {
                    return;
                }
                break;
            }
            let (chunk, done) = match buffer.iter().position(|&byte| byte == b'\n') {
                Some(end) => (&buffer[..end], Some(end + 1)),
                None => (buffer, None),
            };
            let room = STDERR_LINE.saturating_sub(kept.len());
            kept.extend_from_slice(&chunk[..chunk.len().min(room)]);
            let consumed = done.unwrap_or(buffer.len());
            reader.consume(consumed);
            if done.is_some() {
                break;
            }
        }
        let text = String::from_utf8_lossy(&kept);
        let text = text.trim_end();
        eprintln!("zword-mcp worker {slot}: {text}");
        if let Ok(mut tail) = tail.lock() {
            tail.push_str(text);
            tail.push('\n');
            if tail.len() > STDERR_TAIL {
                let cut = tail.len() - STDERR_TAIL;
                let cut = (cut..tail.len())
                    .find(|&at| tail.is_char_boundary(at))
                    .unwrap_or(tail.len());
                tail.drain(..cut);
            }
        }
    }
}

/// Wait for the process to exit, up to `limit`, never holding its lock
/// across a sleep.
fn reap(child: &Mutex<Child>, limit: Duration) -> Option<ExitStatus> {
    let started = Instant::now();
    loop {
        let status = child
            .lock()
            .ok()
            .and_then(|mut child| child.try_wait().ok().flatten());
        if status.is_some() || started.elapsed() >= limit {
            return status;
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn describe_exit(status: Option<ExitStatus>) -> String {
    let Some(status) = status else {
        return "not reaped".into();
    };
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return format!("signal {signal}");
        }
    }
    match status.code() {
        #[cfg(windows)]
        Some(code) => format!("exit code 0x{:08x}", code as u32),
        #[cfg(not(windows))]
        Some(code) => format!("exit code {code}"),
        None => "unknown".into(),
    }
}

fn classify(
    kill: Option<Kill>,
    status: Option<ExitStatus>,
    stderr: &str,
    worker: &Worker,
    limits: &Limits,
) -> Reason {
    match kill {
        Some(Kill::MemoryLimit) => return Reason::OutOfMemory,
        Some(Kill::ContainmentUnavailable(detail)) => {
            return Reason::ContainmentUnavailable(detail);
        }
        Some(Kill::Deadline(limit)) => return Reason::Deadline(limit),
        Some(Kill::Malformed(detail)) => return Reason::MalformedReply(detail),
        Some(Kill::Cancelled) => return Reason::Cancelled,
        None => {}
    }
    if stderr.contains("has overflowed its stack") {
        return Reason::StackOverflow;
    }
    if stderr.contains("memory allocation of") && stderr.contains("failed") {
        return Reason::OutOfMemory;
    }
    #[cfg(any(zword_linux, zword_android))]
    if worker
        .cgroup
        .as_ref()
        .is_some_and(|group| group.oom_killed())
    {
        return Reason::OutOfMemory;
    }
    let Some(status) = status else {
        return Reason::ExitCode("unknown".into());
    };
    #[cfg(windows)]
    {
        const STATUS_NO_MEMORY: u32 = 0xC000_0017;
        const STATUS_STACK_OVERFLOW: u32 = 0xC000_00FD;
        // __fastfail, which Rust's abort uses (also after an allocation
        // failure whose message was lost).
        const STATUS_STACK_BUFFER_OVERRUN: u32 = 0xC000_0409;
        let code = status.code().map(|code| code as u32);
        if code == Some(STATUS_STACK_OVERFLOW) {
            return Reason::StackOverflow;
        }
        let near_limit = worker
            .containment
            .peak_memory()
            .is_some_and(|peak| peak >= limits.memory_bytes / 10 * 9);
        if code == Some(STATUS_NO_MEMORY)
            || (code == Some(STATUS_STACK_BUFFER_OVERRUN) && near_limit)
        {
            return Reason::OutOfMemory;
        }
        if let (Some(cpu), Some(used)) = (limits.cpu, worker.containment.user_time())
            && used >= cpu
        {
            return Reason::CpuLimit;
        }
        Reason::ExitCode(
            describe_exit(Some(status))
                .trim_start_matches("exit code ")
                .to_owned(),
        )
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        let _ = (worker, limits);
        // SIGXCPU: the CPU-time limit (24 on Linux, macOS and the BSDs,
        // but some Linux architectures number it differently).
        match status.signal() {
            Some(libc::SIGXCPU) => Reason::CpuLimit,
            Some(signal) => Reason::Signal(signal),
            None => Reason::ExitCode(
                status
                    .code()
                    .map_or_else(|| "unknown".into(), |code| code.to_string()),
            ),
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (worker, limits);
        Reason::ExitCode(describe_exit(Some(status)))
    }
}

/// Read the worker's replies until its stdout closes, then report it gone.
fn monitor(pool: Weak<Pool>, worker: Arc<Worker>, mut stdout: ChildStdout) {
    loop {
        let message = protocol::read_message::<FromWorker>(&mut stdout, MAX_REPLY_FRAME);
        if worker.finalized.load(Ordering::SeqCst) {
            // Reported gone already (a process held the pipe open).
            return;
        }
        let malformed = |detail: String| {
            worker.kill_with(Some(Kill::Malformed(detail)));
        };
        match message {
            Ok(None) => break,
            Ok(Some(FromWorker::Reply { id, result })) => {
                let checked = pool
                    .upgrade()
                    .map_or(Ok(()), |pool| (pool.config.check_reply)(&result));
                if let Err(detail) = checked {
                    malformed(detail);
                    break;
                }
                let entry = worker
                    .pending
                    .lock()
                    .ok()
                    .and_then(|mut pending| pending.remove(&id));
                let Some(entry) = entry else {
                    let late = worker
                        .abandoned
                        .lock()
                        .is_ok_and(|mut abandoned| abandoned.remove(&id));
                    if late {
                        continue;
                    }
                    malformed(format!("reply to unknown call {id}"));
                    break;
                };
                let answered = entry
                    .cold
                    .as_ref()
                    .filter(|_| settled(&result))
                    .map(|cold| cold.learned(&result))
                    .unwrap_or_default();
                if let Some(reply) = entry.reply {
                    let _ = reply.send(Ok(result));
                }
                if entry.analysis
                    && let Some(pool) = pool.upgrade()
                {
                    pool.finish(worker.slot, worker.generation, id, answered);
                }
            }
            Ok(Some(FromWorker::Retiring { accepted })) => {
                if !worker.retiring.load(Ordering::SeqCst) {
                    malformed("an unrequested retiring message".into());
                    break;
                }
                if let Some(pool) = pool.upgrade() {
                    pool.retire_answered(&worker, accepted);
                }
            }
            Ok(Some(FromWorker::Status { quiescent })) => {
                let waiter = worker
                    .status
                    .lock()
                    .ok()
                    .and_then(|mut waiters| waiters.pop_front());
                let Some(waiter) = waiter else {
                    malformed("an unrequested status message".into());
                    break;
                };
                let _ = waiter.send(quiescent);
            }
            Ok(Some(FromWorker::Ready { .. })) => {
                malformed("a second ready message".into());
                break;
            }
            Err(error) => {
                let alive = worker
                    .child
                    .lock()
                    .ok()
                    .and_then(|mut child| child.try_wait().ok())
                    .is_some_and(|status| status.is_none());
                let is_malformed = match &error {
                    FrameError::Length(_) | FrameError::Malformed(_) => true,
                    FrameError::Truncated | FrameError::Io(_) => alive,
                };
                if is_malformed {
                    malformed(error.to_string());
                } else {
                    worker.signal();
                }
                break;
            }
        }
    }
    if let Some(pool) = pool.upgrade() {
        finalize(&pool, &worker);
    }
}

/// Report a worker gone, once: fail its calls with the reason, remember
/// the death against the analysis call's input, and replace it.
fn finalize(pool: &Pool, worker: &Arc<Worker>) {
    if worker.finalized.swap(true, Ordering::SeqCst) {
        return;
    }
    pool.detach(worker);
    // Give a process that closed stdout a moment to exit, then kill it.
    let mut status = reap(&worker.child, Duration::from_secs(2));
    if status.is_none() {
        worker.signal();
        status = reap(&worker.child, Duration::from_secs(5));
    }
    if let Ok(mut done) = worker.stderr_done.lock()
        && let Some(done) = done.take()
    {
        let _ = done.recv_timeout(Duration::from_secs(2));
    }
    if let Ok(mut stdin) = worker.stdin.lock() {
        stdin.take();
    }
    let tail = worker
        .stderr_tail
        .lock()
        .map(|tail| tail.clone())
        .unwrap_or_default();
    let kill = worker.kill.lock().ok().and_then(|kill| kill.clone());
    let retired = worker.retired.load(Ordering::SeqCst);
    let reason = if retired {
        // Nothing was pending when it was asked to exit.
        Reason::Unavailable("the worker exited after it was idle".into())
    } else {
        classify(kill, status, &tail, worker, &pool.config.limits)
    };
    let entries: Vec<(u64, Pending)> = match worker.pending.lock() {
        Ok(mut pending) => {
            worker.closed.store(true, Ordering::SeqCst);
            pending.drain().collect()
        }
        Err(_) => Vec::new(),
    };
    let exit = describe_exit(status);
    if retired && entries.is_empty() {
        pool.exited(worker);
        return;
    }
    let detail = json!({
        "slot": worker.slot,
        "pid": worker.pid,
        "exit": exit,
        "peak_memory_bytes": worker.containment.peak_memory(),
    });
    eprintln!(
        "zword-mcp: analysis worker {} (pid {}) ended: {} ({exit}); {} call(s) failed",
        worker.slot,
        worker.pid,
        reason.code(),
        entries.len()
    );
    // The analysis call is the one the death is blamed on; attached reads
    // fail with it but do not count.
    for (_, entry) in entries {
        let digest = match &entry.input {
            Input::Id(id) => Some(id.clone()),
            _ => None,
        };
        let remembered = (entry.analysis && reason.counts())
            .then(|| {
                let digest = pool.digest(&entry.input)?;
                let count = pool.deaths.lock().ok()?.record(
                    &entry.tool,
                    &digest,
                    &entry.arguments,
                    &reason.code(),
                );
                Some((digest, count))
            })
            .flatten();
        let digest = remembered
            .as_ref()
            .map(|(digest, _)| digest.clone())
            .or(digest);
        if let Some(reply) = entry.reply {
            let _ = reply.send(Err(failure(
                &entry.tool,
                &input_value(&entry.input, digest.as_deref()),
                &reason,
                Some(detail.clone()),
                remembered.map(|(_, count)| count),
            )));
        }
    }
    pool.exited(worker);
}
