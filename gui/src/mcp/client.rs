// theme-lint: 0
//! A blocking MCP client for a spawned or attached `zword-mcp` session.
//!
//! The client is `Send + Sync`: several threads may issue calls at once and
//! each waits for its own reply (zword-mcp runs requests concurrently on its
//! worker pool). A reader routes replies by request id and answers pings.
//! A dedicated writer owns the pipe so a stalled write cannot block RPC
//! deadlines or shutdown. Another thread drains standard error into a log.
//!
//! A spawned server is watched: when it ends on its own (a crash, a kill
//! from outside), the client is marked not alive and woken at once, and
//! [`McpClient::exit`] reaps it and says how it ended. Its session record
//! is removed before it is reaped, while no other process can have its
//! PID. Stopping a server closes its standard input first, so the engine
//! exits and removes its own record; it is killed only after [`GRACE`].

use std::collections::{HashMap, VecDeque};
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use super::framing::{self, Incoming, RpcError};
use super::session::{self, Disconnect, SessionEntry, Writer};
use crate::import_stage::StagedImport;

/// Lines of server standard error kept for diagnostics.
const STDERR_KEEP: usize = 200;
const STDERR_LINE_BYTES: usize = 4096;
const MAX_MCP_LINE_BYTES: usize = 16 * 1024 * 1024;
const MAX_NOTIFICATION_BYTES: usize = 64 * 1024;
const MAX_NOTIFICATIONS: usize = 128;
/// How long a stopped server may take to exit by itself (and remove its
/// session record) after its standard input closes, before it is killed.
pub const GRACE: Duration = Duration::from_millis(1000);
/// How long a killed server is waited for.
const KILL_WAIT: Duration = Duration::from_secs(5);
/// How often a stopping server is checked.
const STOP_POLL: Duration = Duration::from_millis(5);

/// Debug-related engine startup arguments, present only when the GUI has
/// enabled the debugger in Settings.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct DebugServerArgs {
    /// `NAME=JSON-ARRAY` entries for `--debug-profile`.
    pub profiles: Vec<String>,
    /// Directory of Unix-domain sockets for `--debug-socket-dir`.
    pub socket_dir: Option<PathBuf>,
}

/// How to start the server.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerConfig {
    pub executable: PathBuf,
    pub store: PathBuf,
    pub import_root: PathBuf,
    pub jobs: Option<usize>,
    pub debug: Option<DebugServerArgs>,
}

impl ServerConfig {
    /// Command-line arguments for `zword-mcp`. No `--tools`: a server started
    /// without it offers every tool, so the GUI can call any documented one
    /// directly instead of through `invoke_tool`. `--enable-debugger` and the
    /// profile/socket allow-list are passed only when debugging is enabled.
    pub fn args(&self) -> Vec<OsString> {
        let mut args = vec![
            "--store".into(),
            self.store.as_os_str().to_owned(),
            "--import-root".into(),
            self.import_root.as_os_str().to_owned(),
        ];
        if let Some(jobs) = self.jobs {
            args.push("--jobs".into());
            args.push(jobs.to_string().into());
        }
        if let Some(debug) = &self.debug {
            args.push("--enable-debugger".into());
            for profile in &debug.profiles {
                args.push("--debug-profile".into());
                args.push(profile.into());
            }
            if let Some(dir) = &debug.socket_dir {
                args.push("--debug-socket-dir".into());
                args.push(dir.as_os_str().to_owned());
            }
        }
        args
    }
}

/// Why a call did not produce a tool result.
#[derive(Debug, Clone)]
pub enum CallError {
    /// The child exited or its pipes closed.
    Disconnected(String),
    /// A stalled writer filled its bounded input queue. The call was not sent.
    InputBusy,
    /// No reply within the deadline. Cancellation is best effort.
    Timeout,
    /// A JSON-RPC level error (unknown tool, invalid arguments, ...).
    Rpc(RpcError),
    /// The tool ran and reported an error (`isError: true`).
    Tool(String),
    /// The current whole record needs a larger bounded reply.
    ReplyBudget(Value),
    /// The reply did not have the expected shape.
    Protocol(String),
}

impl std::fmt::Display for CallError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CallError::Disconnected(why) => write!(f, "zword-mcp disconnected: {why}"),
            CallError::InputBusy => write!(
                f,
                "The engine input queue is full. The request was not sent."
            ),
            CallError::Timeout => write!(f, "zword-mcp did not answer in time"),
            CallError::Rpc(e) => write!(f, "{e}"),
            CallError::Tool(message) => write!(f, "{message}"),
            CallError::ReplyBudget(reply) => write!(
                f,
                "{}",
                reply["message"]
                    .as_str()
                    .unwrap_or("reply budget too small")
            ),
            CallError::Protocol(message) => write!(f, "protocol error: {message}"),
        }
    }
}

/// How a spawned server ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exit {
    /// It exited with this status code.
    Code(i32),
    /// A signal ended it.
    Signal(i32),
}

impl Exit {
    fn of(status: ExitStatus) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if let Some(signal) = status.signal() {
                return Self::Signal(signal);
            }
        }
        Self::Code(status.code().unwrap_or(-1))
    }
}

impl std::fmt::Display for Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Signal(signal) => write!(f, "zword-mcp stopped (signal {signal})"),
            Self::Code(0) => write!(f, "zword-mcp exited"),
            Self::Code(code) => write!(f, "zword-mcp exited (code {code})"),
        }
    }
}

type Reply = Result<Value, RpcError>;
struct PendingCall {
    started: Instant,
    timeout: Duration,
    reply: Sender<Reply>,
}
type Pending = Arc<Mutex<HashMap<u64, PendingCall>>>;
struct Frame {
    request: Option<u64>,
    line: String,
}
type Output = Arc<Mutex<Option<mpsc::SyncSender<Frame>>>>;
type Wake = Arc<dyn Fn() + Send + Sync>;

#[derive(Debug, Clone)]
pub struct McpNotification {
    pub method: String,
    pub params: Value,
}

#[derive(Default)]
struct Notifications {
    queued: VecDeque<McpNotification>,
    wake: Option<Wake>,
}

type Inbox = Arc<Mutex<Notifications>>;

/// Information the server gave in its `initialize` reply.
#[derive(Debug, Clone, Default)]
pub struct ServerInfo {
    pub name: String,
    pub version: String,
    pub protocol_version: String,
}

pub struct McpClient {
    config: Option<ServerConfig>,
    session: Option<SessionEntry>,
    connection: Mutex<Connection>,
    output: Output,
    next_id: AtomicU64,
    pending: Pending,
    alive: Arc<AtomicBool>,
    stderr_log: Arc<Mutex<VecDeque<String>>>,
    notifications: Inbox,
    info: ServerInfo,
    /// How the spawned server ended, once [`Self::exit`] reaped it.
    exit: Mutex<Option<Exit>>,
    /// This client stopped the server (or disconnected).
    stopped: AtomicBool,
}

enum Connection {
    Spawned(ServerProcess),
    Attached(Option<Disconnect>),
}

impl Connection {
    fn stop(&mut self) -> io::Result<()> {
        match self {
            Self::Spawned(process) => process.stop(),
            Self::Attached(disconnect) => disconnect.take().map_or(Ok(()), |stop| stop()),
        }
    }

    /// [`Self::stop`] without waiting: a spawned server is stopped (given
    /// [`GRACE`] to exit, then killed), reaped and its staged import
    /// removed on a reaper thread.
    fn stop_in_background(&mut self) -> io::Result<()> {
        match std::mem::replace(self, Self::Attached(None)) {
            Self::Spawned(process) => {
                process.watch.stopping.store(true, Ordering::SeqCst);
                reap_later(process);
                Ok(())
            }
            Self::Attached(disconnect) => disconnect.map_or(Ok(()), |stop| stop()),
        }
    }
}

/// Servers being reaped in the background (see [`wait_for_stopped_servers`]).
static REAPERS: Mutex<Vec<std::thread::JoinHandle<()>>> = Mutex::new(Vec::new());
/// Set while [`wait_for_stopped_servers`] runs out of time: servers still
/// in their grace period are killed at once.
static HURRY: AtomicBool = AtomicBool::new(false);

/// Wait for `process` to exit and clean up after it on its own thread.
fn reap_later(process: ServerProcess) {
    wait_at_exit();
    let mut reapers = REAPERS.lock().unwrap_or_else(|poison| poison.into_inner());
    reapers.retain(|reaper| !reaper.is_finished());
    // Dropping the process waits for it and removes its staged import. If
    // no thread can start, the closure and the process drop here instead.
    if let Ok(reaper) = std::thread::Builder::new()
        .name("zword-mcp-reaper".into())
        .spawn(move || drop(process))
    {
        reapers.push(reaper);
    }
}

/// However the process ends (the window's own exit waits already; tests
/// and other callers may not), give the reapers a bounded time first so
/// staged imports are removed.
fn wait_at_exit() {
    #[cfg(unix)]
    {
        static HOOK: std::sync::Once = std::sync::Once::new();
        extern "C" fn at_exit() {
            let _ = wait_for_stopped_servers(Duration::from_secs(2));
        }
        HOOK.call_once(|| {
            // SAFETY: registers a plain function with no arguments; it
            // only joins finished threads and never unwinds.
            unsafe { libc::atexit(at_exit) };
        });
    }
}

/// Wait up to `timeout` for servers stopped in the background to be
/// reaped (their session records and staged imports removed). Returns how
/// many are still running. Half way through, servers still in their
/// [`GRACE`] period are killed, so none outlives the app.
pub fn wait_for_stopped_servers(timeout: Duration) -> usize {
    let started = Instant::now();
    loop {
        let mut reapers = REAPERS.lock().unwrap_or_else(|poison| poison.into_inner());
        let (done, running): (Vec<_>, Vec<_>) =
            reapers.drain(..).partition(|reaper| reaper.is_finished());
        *reapers = running;
        let left = reapers.len();
        drop(reapers);
        for reaper in done {
            let _ = reaper.join();
        }
        let elapsed = started.elapsed();
        if left == 0 {
            HURRY.store(false, Ordering::SeqCst);
            return 0;
        }
        if elapsed >= timeout {
            return left;
        }
        if elapsed >= timeout / 2 {
            HURRY.store(true, Ordering::SeqCst);
        }
        std::thread::sleep(STOP_POLL);
    }
}

/// What a server's watcher thread and a stop share about its process.
#[derive(Debug, Default)]
struct Watch {
    /// A watcher thread waits for the process to end (see [`watch_exit`]),
    /// so it is reaped only after that thread saw it end.
    watched: AtomicBool,
    /// The process has ended. It may not be reaped yet.
    exited: AtomicBool,
    /// This client is stopping it, and the stop removes its record.
    stopping: AtomicBool,
}

struct ServerProcess {
    child: Child,
    import: Option<Box<StagedImport>>,
    watch: Arc<Watch>,
    /// Reaped, so its PID may name another process now.
    reaped: bool,
    /// How long a stop waits for it to exit by itself ([`GRACE`]).
    grace: Duration,
}

impl ServerProcess {
    fn new(child: Child, import: Option<StagedImport>) -> Self {
        Self {
            child,
            import: import.map(Box::new),
            watch: Arc::default(),
            reaped: false,
            grace: GRACE,
        }
    }

    /// Whether the process has ended. A watched process is not reaped
    /// here, so its PID stays its own until its record is removed.
    fn ended(&mut self) -> io::Result<bool> {
        if self.watch.watched.load(Ordering::SeqCst) {
            Ok(self.watch.exited.load(Ordering::SeqCst))
        } else {
            Ok(self.child.try_wait()?.is_some())
        }
    }

    /// Wait up to `timeout` for the process to end. A grace period
    /// (`hurry`) ends early once the app is exiting.
    fn wait_ended(&mut self, timeout: Duration, hurry: bool) -> io::Result<bool> {
        let until = Instant::now() + timeout;
        loop {
            if self.ended()? {
                return Ok(true);
            }
            if Instant::now() >= until || (hurry && HURRY.load(Ordering::SeqCst)) {
                return Ok(false);
            }
            std::thread::sleep(STOP_POLL);
        }
    }

    /// Reap the process if it has ended, and say how. A process no watcher
    /// saw end has its record removed here, after it was reaped.
    fn reap_if_ended(&mut self) -> Option<ExitStatus> {
        let watched = self.watch.watched.load(Ordering::SeqCst);
        if watched && !self.watch.exited.load(Ordering::SeqCst) {
            return None;
        }
        let status = self.child.try_wait().ok()??;
        self.reaped = true;
        if !watched {
            forget_reaped(self.child.id());
        }
        Some(status)
    }

    /// Stop the server and reap it. Its standard input is closed (the
    /// client drops its writer first), so it exits by itself and removes
    /// its own session record; after [`GRACE`] it is killed. A record it
    /// left is removed before it is reaped. (The grace is the process's
    /// own: [`GRACE`] unless a test widened it.)
    fn stop(&mut self) -> io::Result<()> {
        if self.reaped {
            self.import.take();
            return Ok(());
        }
        self.watch.stopping.store(true, Ordering::SeqCst);
        drop(self.child.stdin.take());
        if !self.wait_ended(self.grace, true)? {
            if let Err(error) = self.child.kill()
                && !self.ended()?
            {
                return Err(error);
            }
            self.wait_ended(KILL_WAIT, false)?;
        }
        if self.watch.watched.load(Ordering::SeqCst) {
            forget_unreaped(self.child.id());
            self.child.wait()?;
        } else {
            self.child.wait()?;
            forget_reaped(self.child.id());
        }
        self.reaped = true;
        self.import.take();
        Ok(())
    }
}

/// Remove the session record of a server that has ended but is not reaped
/// yet: no other process can have its PID.
fn forget_unreaped(pid: u32) {
    #[cfg(unix)]
    session::remove_records_of(pid);
    #[cfg(not(unix))]
    let _ = pid;
}

/// Remove the session record of a server already reaped, unless its PID
/// now names another running process.
fn forget_reaped(pid: u32) {
    #[cfg(unix)]
    if !session::process_is_running(pid) {
        session::remove_records_of(pid);
    }
    #[cfg(not(unix))]
    let _ = pid;
}

/// Wait on a thread of its own for the server `pid` to end without reaping
/// it. When it ends on its own, remove its session record (the PID is
/// still its own), mark the client not alive, fail its waiting calls and
/// wake the UI. A stop by this client removes the record itself.
#[cfg(unix)]
fn watch_exit(
    pid: u32,
    watch: Arc<Watch>,
    alive: Arc<AtomicBool>,
    pending: Pending,
    notifications: Inbox,
) -> io::Result<()> {
    let id = libc::id_t::try_from(pid).map_err(|_| io::Error::other("bad PID"))?;
    watch.watched.store(true, Ordering::SeqCst);
    let spawned = std::thread::Builder::new()
        .name("zword-mcp-watch".into())
        .spawn({
            let watch = watch.clone();
            move || {
                loop {
                    // SAFETY: waitid fills `info`, a plain C struct; with
                    // WNOWAIT the child is left for its owner to reap.
                    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                    let status = unsafe {
                        libc::waitid(libc::P_PID, id, &mut info, libc::WEXITED | libc::WNOWAIT)
                    };
                    if status == 0 {
                        break;
                    }
                    if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                        // Not ours to wait for: reaping falls back to try_wait.
                        watch.watched.store(false, Ordering::SeqCst);
                        return;
                    }
                }
                if !watch.stopping.load(Ordering::SeqCst) {
                    session::remove_records_of(pid);
                }
                watch.exited.store(true, Ordering::SeqCst);
                alive.store(false, Ordering::SeqCst);
                pending.lock().unwrap().clear();
                let wake = notifications.lock().unwrap().wake.clone();
                if let Some(wake) = wake {
                    wake();
                }
            }
        });
    if let Err(error) = spawned {
        watch.watched.store(false, Ordering::SeqCst);
        return Err(error);
    }
    Ok(())
}

impl Drop for ServerProcess {
    fn drop(&mut self) {
        // Keep the private root if the child could not be reaped.
        if self.stop().is_err()
            && let Some(import) = self.import.take()
        {
            import.preserve();
        }
    }
}

impl McpClient {
    /// Spawn the server and complete the MCP handshake.
    pub fn start(config: ServerConfig) -> Result<Self, String> {
        Self::launch(config, None, true, None)
    }

    /// Connect to a registered owner-local peer without taking ownership of
    /// the engine process or its imported files.
    pub fn attach(entry: &SessionEntry) -> Result<Self, String> {
        let streams = session::connect(entry)
            .map_err(|error| format!("cannot attach to Zword session: {error}"))?;
        Self::connect_mcp(
            None,
            Some(entry.clone()),
            Connection::Attached(Some(streams.disconnect)),
            streams.reader,
            streams.writer,
            Arc::default(),
            Duration::from_secs(15),
            None,
        )
    }

    #[cfg(test)]
    pub(crate) fn start_staged(
        executable: PathBuf,
        store: PathBuf,
        jobs: Option<usize>,
        stage: StagedImport,
        current: &dyn Fn() -> bool,
    ) -> Result<Self, String> {
        Self::start_staged_with_session(executable, store, jobs, stage, true, current, None)
    }

    pub(crate) fn start_staged_with_session(
        executable: PathBuf,
        store: PathBuf,
        jobs: Option<usize>,
        stage: StagedImport,
        local_session: bool,
        current: &dyn Fn() -> bool,
        debug: Option<DebugServerArgs>,
    ) -> Result<Self, String> {
        let config = ServerConfig {
            executable,
            store,
            import_root: stage.root().to_path_buf(),
            jobs,
            debug,
        };
        Self::launch(config, Some(stage), local_session, Some(current))
    }

    fn launch(
        config: ServerConfig,
        import: Option<StagedImport>,
        local_session: bool,
        current: Option<&dyn Fn() -> bool>,
    ) -> Result<Self, String> {
        if current.is_some_and(|current| !current()) {
            return Err("import superseded".into());
        }
        let mut command = Command::new(&config.executable);
        command
            .args(config.args())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if !local_session {
            command.env("ZWORD_MCP_NO_LOCAL_SESSION", "1");
        }
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let mut process = ServerProcess::new(
            command
                .spawn()
                .map_err(|e| format!("cannot start {}: {e}", config.executable.display()))?,
            import,
        );
        let stdin = process.child.stdin.take().ok_or("no stdin pipe")?;
        let stdout = process.child.stdout.take().ok_or("no stdout pipe")?;
        let stderr = process.child.stderr.take().ok_or("no stderr pipe")?;

        let stderr_log: Arc<Mutex<VecDeque<String>>> = Arc::default();
        {
            let log = stderr_log.clone();
            std::thread::Builder::new()
                .name("zword-mcp-stderr".into())
                .spawn(move || read_diagnostics(BufReader::new(stderr), &log))
                .map_err(|e| e.to_string())?;
        }

        Self::connect_mcp(
            Some(config),
            None,
            Connection::Spawned(process),
            stdout,
            Box::new(stdin),
            stderr_log,
            Duration::from_secs(60),
            current,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn connect_mcp(
        config: Option<ServerConfig>,
        session: Option<SessionEntry>,
        connection: Connection,
        reader: impl Read + Send + 'static,
        writer: Writer,
        stderr_log: Arc<Mutex<VecDeque<String>>>,
        timeout: Duration,
        current: Option<&dyn Fn() -> bool>,
    ) -> Result<Self, String> {
        let mut client = Self {
            config,
            session,
            connection: Mutex::new(connection),
            output: Arc::default(),
            next_id: AtomicU64::new(1),
            pending: Arc::default(),
            alive: Arc::new(AtomicBool::new(true)),
            stderr_log,
            notifications: Arc::default(),
            info: ServerInfo::default(),
            exit: Mutex::new(None),
            stopped: AtomicBool::new(false),
        };
        client.start_writer(writer).map_err(|e| e.to_string())?;
        client.watch();
        let pending = client.pending.clone();
        let alive = client.alive.clone();
        let output = client.output.clone();
        let notifications = client.notifications.clone();
        std::thread::Builder::new()
            .name("zword-mcp-reader".into())
            .spawn(move || {
                read_loop(
                    BufReader::new(reader),
                    pending,
                    alive,
                    output,
                    notifications,
                )
            })
            .map_err(|error| error.to_string())?;
        let init = client
            .request_inner(
                "initialize",
                framing::initialize_params(env!("CARGO_PKG_VERSION")),
                timeout,
                current,
            )
            .map_err(|e| format!("initialize failed: {e}{}", client.stderr_hint()))?;
        client.info = parse_server_info(&init)?;
        enqueue(
            &client.output,
            None,
            framing::encode_notification("notifications/initialized", None),
        )
        .map_err(|e| e.to_string())?;
        Ok(client)
    }

    /// Watch a spawned server for its end (see [`watch_exit`]). Without a
    /// watcher, [`Self::exit`] still finds the end once the reader stops.
    fn watch(&self) {
        #[cfg(unix)]
        {
            let connection = self.connection.lock().unwrap();
            if let Connection::Spawned(process) = &*connection
                && let Err(error) = watch_exit(
                    process.child.id(),
                    process.watch.clone(),
                    self.alive.clone(),
                    self.pending.clone(),
                    self.notifications.clone(),
                )
            {
                self.stderr_log
                    .lock()
                    .unwrap()
                    .push_back(format!("zword-gui: cannot watch the server ({error})"));
            }
        }
    }

    pub fn config(&self) -> Option<&ServerConfig> {
        self.config.as_ref()
    }

    /// How the spawned server ended, once it has ended on its own. The first
    /// answer reaps it: its PID is gone (`kill(pid, 0)` fails), the client
    /// is not alive and waiting calls fail. None while it runs, for an
    /// attached session, and while this client stops it.
    pub fn exit(&self) -> Option<Exit> {
        if let Some(exit) = *self.exit.lock().unwrap() {
            return Some(exit);
        }
        let mut connection = self.connection.try_lock().ok()?;
        let Connection::Spawned(process) = &mut *connection else {
            return None;
        };
        if process.watch.stopping.load(Ordering::SeqCst) {
            return None;
        }
        let exit = Exit::of(process.reap_if_ended()?);
        drop(connection);
        self.alive.store(false, Ordering::SeqCst);
        self.pending.lock().unwrap().clear();
        *self.exit.lock().unwrap() = Some(exit);
        Some(exit)
    }

    /// The spawned server's process ID.
    pub fn pid(&self) -> Option<u32> {
        match &*self.connection.lock().ok()? {
            Connection::Spawned(process) => Some(process.child.id()),
            Connection::Attached(_) => None,
        }
    }

    pub fn session(&self) -> Option<&SessionEntry> {
        self.session.as_ref()
    }

    /// Install a wake-up callback for queued session notifications and
    /// transport disconnect. The callback runs outside internal locks.
    pub fn set_notification_waker(&self, wake: impl Fn() + Send + Sync + 'static) {
        let wake = Arc::new(wake);
        let already_ready = {
            let mut notifications = self.notifications.lock().unwrap();
            notifications.wake = Some(wake.clone());
            !notifications.queued.is_empty() || !self.is_alive()
        };
        if already_ready {
            wake();
        }
    }

    pub fn take_notifications(&self) -> Vec<McpNotification> {
        self.notifications
            .lock()
            .unwrap()
            .queued
            .drain(..)
            .collect()
    }

    pub fn info(&self) -> &ServerInfo {
        &self.info
    }

    pub fn is_alive(&self) -> bool {
        self.alive.load(Ordering::SeqCst)
    }

    /// Whether this client stopped the server (so its end is no news).
    pub fn stopped_here(&self) -> bool {
        self.stopped.load(Ordering::SeqCst)
    }

    /// Stop the server and wait until it has exited.
    pub(crate) fn shutdown(&self) -> io::Result<()> {
        self.stopped.store(true, Ordering::SeqCst);
        self.alive.store(false, Ordering::SeqCst);
        self.pending.lock().unwrap().clear();
        // Closing its standard input lets the server exit by itself.
        self.output.lock().unwrap().take();
        self.connection.lock().unwrap().stop()
    }

    /// Stop the server without waiting for it to exit: its standard input
    /// closes now, and it is given [`GRACE`] to exit, killed if it has not,
    /// and reaped on a background thread ([`wait_for_stopped_servers`]).
    /// For the UI thread, which must not wait on a process.
    pub(crate) fn shutdown_in_background(&self) -> io::Result<()> {
        self.stopped.store(true, Ordering::SeqCst);
        self.alive.store(false, Ordering::SeqCst);
        self.pending.lock().unwrap().clear();
        self.output.lock().unwrap().take();
        self.connection.lock().unwrap().stop_in_background()
    }

    /// The last lines the server wrote to standard error.
    pub fn stderr_tail(&self, lines: usize) -> Vec<String> {
        let log = self.stderr_log.lock().unwrap();
        log.iter()
            .skip(log.len().saturating_sub(lines))
            .cloned()
            .collect()
    }

    fn stderr_hint(&self) -> String {
        let tail = self.stderr_tail(4);
        if tail.is_empty() {
            String::new()
        } else {
            format!(" (server said: {})", tail.join(" | "))
        }
    }

    /// No caller, including shutdown, needs the pipe itself. Only this
    /// thread can block on it and the reaper can still kill a stuck child.
    fn start_writer(&self, mut writer: Writer) -> io::Result<()> {
        let (send, queue) = mpsc::sync_channel::<Frame>(32);
        let pending = self.pending.clone();
        let alive = self.alive.clone();
        let inbox = self.notifications.clone();
        std::thread::Builder::new()
            .name("zword-mcp-writer".into())
            .spawn(move || {
                for frame in queue {
                    if !alive.load(Ordering::SeqCst) {
                        break;
                    }
                    // A timed-out save behind a blocked write must not
                    // reach the engine when the pipe finally clears.
                    if let Some(id) = frame.request
                        && pending
                            .lock()
                            .unwrap()
                            .get(&id)
                            .is_none_or(|call| call.started.elapsed() >= call.timeout)
                    {
                        continue;
                    }
                    if writer
                        .write_all(frame.line.as_bytes())
                        .and_then(|_| writer.flush())
                        .is_err()
                    {
                        disconnected(&alive, &pending, &inbox);
                        break;
                    }
                }
            })?;
        *self.output.lock().unwrap() = Some(send);
        Ok(())
    }

    pub(crate) fn oldest_request(&self) -> Option<Instant> {
        self.pending
            .lock()
            .unwrap()
            .values()
            .map(|call| call.started)
            .min()
    }

    /// Send a request and wait for its reply. On timeout attempt to send
    /// `notifications/cancelled`. A submitted write may already have landed.
    pub fn request(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
    ) -> Result<Value, CallError> {
        self.request_inner(method, params, timeout, None)
    }

    fn request_inner(
        &self,
        method: &str,
        params: Value,
        timeout: Duration,
        current: Option<&dyn Fn() -> bool>,
    ) -> Result<Value, CallError> {
        let started = Instant::now();
        let id = self.next_id.fetch_add(1, Ordering::SeqCst);
        let receiver = self.register(id, started, timeout)?;
        if let Err(e) = enqueue(
            &self.output,
            Some(id),
            framing::encode_request(id, method, params),
        ) {
            self.pending.lock().unwrap().remove(&id);
            if e.kind() == io::ErrorKind::WouldBlock {
                return Err(CallError::InputBusy);
            }
            return Err(CallError::Disconnected(e.to_string()));
        }
        let reply = if let Some(current) = current {
            loop {
                if !current() {
                    self.pending.lock().unwrap().remove(&id);
                    return Err(CallError::Disconnected("import superseded".into()));
                }
                let remaining = timeout.saturating_sub(started.elapsed());
                match receiver.recv_timeout(remaining.min(Duration::from_millis(100))) {
                    Err(RecvTimeoutError::Timeout) if started.elapsed() < timeout => {}
                    reply => break reply,
                }
            }
        } else {
            receiver.recv_timeout(timeout.saturating_sub(started.elapsed()))
        };
        match reply {
            Ok(Ok(value)) => Ok(value),
            Ok(Err(e)) => Err(CallError::Rpc(e)),
            Err(RecvTimeoutError::Timeout) => {
                self.cancel(id, "client timeout");
                Err(CallError::Timeout)
            }
            Err(RecvTimeoutError::Disconnected) => Err(CallError::Disconnected(format!(
                "the server disconnected{}",
                self.stderr_hint()
            ))),
        }
    }

    fn register(
        &self,
        id: u64,
        started: Instant,
        timeout: Duration,
    ) -> Result<Receiver<Reply>, CallError> {
        let (tx, rx) = mpsc::channel();
        let mut pending = self.pending.lock().unwrap();
        if !self.is_alive() {
            return Err(CallError::Disconnected("the server stopped".into()));
        }
        pending.insert(
            id,
            PendingCall {
                started,
                timeout,
                reply: tx,
            },
        );
        Ok(rx)
    }

    /// Tell the server to stop working on a request and forget its reply.
    pub fn cancel(&self, id: u64, reason: &str) {
        self.pending.lock().unwrap().remove(&id);
        let _ = enqueue(
            &self.output,
            None,
            framing::encode_notification(
                "notifications/cancelled",
                Some(json!({"requestId": id, "reason": reason})),
            ),
        );
    }

    /// Call a tool and return its JSON result (the parsed text content).
    pub fn call_tool(
        &self,
        name: &str,
        arguments: Value,
        timeout: Duration,
    ) -> Result<Value, CallError> {
        let result = self.request(
            "tools/call",
            json!({"name": name, "arguments": arguments}),
            timeout,
        )?;
        parse_tool_result(&result)
    }

    /// The `tools/list` reply: every tool with its schema.
    pub(crate) fn tools(&self) -> Result<Value, CallError> {
        self.request("tools/list", json!({}), Duration::from_secs(30))
    }

    /// Names of the tools the server offers.
    pub fn list_tools(&self) -> Result<Vec<String>, CallError> {
        let result = self.tools()?;
        let tools = result["tools"]
            .as_array()
            .ok_or_else(|| CallError::Protocol("tools/list reply has no tools".into()))?;
        Ok(tools
            .iter()
            .filter_map(|t| t["name"].as_str().map(str::to_string))
            .collect())
    }
}

impl Drop for McpClient {
    fn drop(&mut self) {
        // The last reference may go on any thread, the UI's included.
        let _ = self.shutdown_in_background();
    }
}

fn enqueue(output: &Output, request: Option<u64>, line: String) -> io::Result<()> {
    let output = output.lock().unwrap();
    let sender = output
        .as_ref()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "the server disconnected"))?;
    sender
        .try_send(Frame { request, line })
        .map_err(|error| match error {
            mpsc::TrySendError::Full(_) => {
                io::Error::new(io::ErrorKind::WouldBlock, "the engine input queue is full")
            }
            mpsc::TrySendError::Disconnected(_) => {
                io::Error::new(io::ErrorKind::NotConnected, "the server disconnected")
            }
        })
}

fn parse_server_info(init: &Value) -> Result<ServerInfo, String> {
    let required = |value: &Value, field: &str| {
        value[field]
            .as_str()
            .map(str::trim)
            .filter(|text| !text.is_empty())
            .map(str::to_owned)
            .ok_or_else(|| format!("Invalid MCP initialization: missing {field}."))
    };
    let protocol_version = required(init, "protocolVersion")?;
    if !matches!(
        protocol_version.as_str(),
        framing::PROTOCOL_VERSION | "2025-03-26" | "2024-11-05"
    ) {
        return Err(format!(
            "Unsupported MCP protocol {protocol_version}. Choose a compatible zword-mcp in Settings."
        ));
    }
    if !init["capabilities"]["tools"].is_object() {
        return Err(
            "The MCP server did not advertise tool support. Choose zword-mcp in Settings.".into(),
        );
    }
    let name = required(&init["serverInfo"], "name")?;
    let version = required(&init["serverInfo"], "version")?;
    // Release builds append "(commit ..., target)" to the package version.
    let release = version.split_ascii_whitespace().next().unwrap_or_default();
    const MINIMUM: semver::Version = semver::Version::new(0, 2, 2);
    if name != "zword-mcp" || semver::Version::parse(release).map_or(true, |v| v < MINIMUM) {
        return Err(format!(
            "Zword desktop requires zword-mcp {MINIMUM} or newer. Found {} {}. Choose a matching engine in Settings.",
            crate::theme::text::display_label(&name),
            crate::theme::text::display_label(release)
        ));
    }
    Ok(ServerInfo {
        name,
        version: crate::theme::text::display_label(&version),
        protocol_version,
    })
}

/// Keep the diagnostic log bounded even if an engine never ends a line.
fn read_diagnostics(mut reader: impl BufRead, log: &Mutex<VecDeque<String>>) {
    let mut bytes = Vec::new();
    loop {
        bytes.clear();
        let mut limited = reader.by_ref().take((STDERR_LINE_BYTES + 1) as u64);
        if !limited.read_until(b'\n', &mut bytes).is_ok_and(|n| n != 0) {
            return;
        }
        let terminated = bytes.last() == Some(&b'\n');
        if terminated {
            bytes.pop();
            if bytes.last() == Some(&b'\r') {
                bytes.pop();
            }
        }
        let clipped = bytes.len() > STDERR_LINE_BYTES;
        bytes.truncate(STDERR_LINE_BYTES);
        let mut message = String::from_utf8_lossy(&bytes).into_owned();
        if clipped || message.len() > STDERR_LINE_BYTES {
            message.truncate(message.floor_char_boundary(STDERR_LINE_BYTES));
            message.push_str(" [diagnostic truncated]");
        }
        {
            let mut log = log.lock().unwrap();
            if log.len() >= STDERR_KEEP {
                log.pop_front();
            }
            log.push_back(message);
        }
        if clipped && reader.skip_until(b'\n').is_err() {
            return;
        }
    }
}

fn read_loop(
    mut reader: impl BufRead,
    pending: Pending,
    alive: Arc<AtomicBool>,
    output: Output,
    notifications: Inbox,
) {
    let mut line = Vec::new();
    while read_bounded_line(&mut reader, &mut line).is_ok_and(|size| size > 0) {
        let Ok(text) = std::str::from_utf8(&line) else {
            break;
        };
        match framing::decode_line(text) {
            Ok(Some(Incoming::Response { id, result })) => {
                if let Some(call) = pending.lock().unwrap().remove(&id) {
                    let _ = call.reply.send(result);
                }
            }
            Ok(Some(Incoming::Request { id, method, .. })) => {
                let reply = if method == "ping" {
                    framing::encode_response(&id, json!({}))
                } else {
                    framing::encode_error_response(&id, -32601, "method not supported by zword-gui")
                };
                let _ = enqueue(&output, None, reply);
            }
            Ok(Some(Incoming::Notification { method, params }))
                if line.len() <= MAX_NOTIFICATION_BYTES
                    && method.starts_with("notifications/zword/") =>
            {
                let wake = {
                    let mut inbox = notifications.lock().unwrap();
                    if inbox.queued.len() == MAX_NOTIFICATIONS {
                        inbox.queued.pop_front();
                    }
                    inbox.queued.push_back(McpNotification { method, params });
                    inbox.wake.clone()
                };
                if let Some(wake) = wake {
                    wake();
                }
            }
            Ok(Some(Incoming::Notification { .. })) | Ok(None) => {}
            Err(_) => {}
        }
    }
    disconnected(&alive, &pending, &notifications);
}

fn disconnected(alive: &AtomicBool, pending: &Pending, notifications: &Inbox) {
    alive.store(false, Ordering::SeqCst);
    // Dropping the senders wakes every waiting caller with Disconnected.
    pending.lock().unwrap().clear();
    let wake = notifications.lock().unwrap().wake.clone();
    if let Some(wake) = wake {
        wake();
    }
}

fn read_bounded_line(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<usize> {
    line.clear();
    reader
        .take((MAX_MCP_LINE_BYTES + 1) as u64)
        .read_until(b'\n', line)?;
    if line.len() > MAX_MCP_LINE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "MCP message exceeds the GUI frame limit",
        ));
    }
    Ok(line.len())
}

/// Turn a `tools/call` result into the tool's JSON answer.
///
/// zword-mcp sends each answer as one text content block holding JSON (and,
/// with `--structured-content`, the same object again as
/// `structuredContent`). `isError: true` marks a failed tool call whose text
/// explains why.
pub fn parse_tool_result(result: &Value) -> Result<Value, CallError> {
    let text: String = result["content"]
        .as_array()
        .map(|blocks| {
            blocks
                .iter()
                .filter(|b| b["type"] == "text")
                .filter_map(|b| b["text"].as_str())
                .collect::<Vec<_>>()
                .join("")
        })
        .unwrap_or_default();
    if result["isError"].as_bool() == Some(true) {
        let parsed = result
            .get("structuredContent")
            .filter(|value| value.is_object())
            .cloned()
            .or_else(|| serde_json::from_str::<Value>(&text).ok());
        if let Some(reply) = parsed.as_ref().filter(|reply| {
            reply["status"] == "reply_budget_too_small"
                || reply["error"] == "reply_budget_too_small"
        }) {
            return Err(CallError::ReplyBudget(reply.clone()));
        }
        let message = parsed
            .and_then(|value| value["message"].as_str().map(str::to_string))
            .unwrap_or(text);
        return Err(CallError::Tool(super::text::label(&message)));
    }
    if let Some(structured) = result.get("structuredContent").filter(|v| v.is_object()) {
        return Ok(structured.clone());
    }
    if text.is_empty() {
        return Err(CallError::Protocol(
            "tool result has no text content".into(),
        ));
    }
    serde_json::from_str(&text)
        .map_err(|e| CallError::Protocol(format!("tool result text is not JSON: {e}")))
}

#[cfg(test)]
impl McpClient {
    pub(crate) fn silent_for_test(writer: Writer) -> Self {
        let client = Self {
            config: None,
            session: None,
            connection: Mutex::new(Connection::Attached(None)),
            output: Arc::default(),
            next_id: AtomicU64::new(1),
            pending: Arc::default(),
            alive: Arc::new(AtomicBool::new(true)),
            stderr_log: Arc::default(),
            notifications: Arc::default(),
            info: ServerInfo::default(),
            exit: Mutex::new(None),
            stopped: AtomicBool::new(false),
        };
        client.start_writer(writer).unwrap();
        client
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Block on every frame until the test releases it. The finite wait
    /// also makes a regression fail instead of hanging the test process.
    struct BlockedWriter {
        entered: Sender<String>,
        release: Receiver<()>,
    }
    impl Write for BlockedWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.entered
                .send(String::from_utf8_lossy(bytes).into_owned())
                .unwrap();
            self.release
                .recv_timeout(Duration::from_secs(5))
                .map_err(|_| io::Error::other("test pipe was never released"))?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn blocked_pipe_cannot_hold_deadlines_cancellation_or_shutdown() {
        let (entered, frames) = mpsc::channel();
        let (unblock, release) = mpsc::channel();
        let client = McpClient::silent_for_test(Box::new(BlockedWriter { entered, release }));
        enqueue(&client.output, None, "first".into()).unwrap();
        let bound = Duration::from_secs(2);
        assert_eq!(frames.recv_timeout(bound).unwrap(), "first");
        let start = Instant::now();
        let result = client.request("annotate", json!({}), Duration::from_millis(30));
        assert!(matches!(result, Err(CallError::Timeout)), "{result:?}");
        assert!(start.elapsed() < bound);
        assert_eq!(client.oldest_request(), None);
        // Skip the expired edit. The next frame must be cancellation.
        unblock.send(()).unwrap();
        let next = frames.recv_timeout(bound).unwrap();
        assert!(next.contains("notifications/cancelled"), "{next}");
        for _ in 0..32 {
            enqueue(&client.output, None, "queued".into()).unwrap();
        }
        assert!(matches!(
            client.request("ping", json!({}), bound),
            Err(CallError::InputBusy)
        ));
        assert_eq!(client.oldest_request(), None);
        let start = Instant::now();
        client.shutdown_in_background().unwrap();
        assert!(start.elapsed() < bound);
        unblock.send(()).unwrap();
    }

    #[test]
    fn initialization_requires_a_known_protocol_and_server_with_tools() {
        let mut reply = json!({
            "protocolVersion": framing::PROTOCOL_VERSION,
            "serverInfo": {"name": "zword-mcp", "version": "0.2.2 (commit 123abc, x86_64-pc-windows-gnu)"},
            "capabilities": {"tools": {}}
        });
        assert_eq!(parse_server_info(&reply).unwrap().name, "zword-mcp");
        for pointer in [
            "/serverInfo/name",
            "/serverInfo/version",
            "/protocolVersion",
            "/capabilities/tools",
        ] {
            let mut broken = reply.clone();
            *broken.pointer_mut(pointer).unwrap() = Value::Null;
            assert!(parse_server_info(&broken).is_err(), "{pointer}");
        }
        reply["protocolVersion"] = json!("2025-03-26");
        assert!(parse_server_info(&reply).is_ok());
        reply["protocolVersion"] = json!("2099-01-01");
        assert!(
            parse_server_info(&reply)
                .unwrap_err()
                .contains("2099-01-01")
        );
    }

    #[test]
    fn require_a_compatible_zword_engine() {
        let init = |name: &str, version: &str| {
            json!({
                "protocolVersion": framing::PROTOCOL_VERSION,
                "serverInfo": {"name": name, "version": version},
                "capabilities": {"tools": {}},
            })
        };
        for version in ["0.2.1", "0.2.2-rc.1", "unknown", "0.2.2.1"] {
            let error = parse_server_info(&init("zword-mcp", version)).unwrap_err();
            assert!(error.contains("zword-mcp 0.2.2 or newer") && error.contains(version));
        }
        assert!(parse_server_info(&init("another-server", "1.0.0")).is_err());
        for version in [
            "0.2.2", "0.2.3", "0.2.4", "0.2.5", "0.2.6", "0.2.7", "0.2.10", "0.10.0", "1.0.0",
        ] {
            assert!(parse_server_info(&init("zword-mcp", version)).is_ok());
        }
    }

    #[test]
    fn diagnostics_clip_long_lines_then_resume_at_the_next_line() {
        let log = Mutex::new(VecDeque::new());
        let input = format!(
            "{}{}\nlast\r\n",
            "small\n".repeat(STDERR_KEEP),
            "x".repeat(1_000_000)
        );
        read_diagnostics(input.as_bytes(), &log);
        let lines = log.lock().unwrap();
        assert_eq!(lines.len(), STDERR_KEEP);
        assert_eq!(lines[STDERR_KEEP - 1], "last");
        assert_eq!(
            lines[STDERR_KEEP - 2],
            format!("{} [diagnostic truncated]", "x".repeat(STDERR_LINE_BYTES))
        );
        drop(lines);
        let mut invalid = vec![0xff; STDERR_LINE_BYTES];
        invalid.extend_from_slice(b"\nnext\n");
        read_diagnostics(invalid.as_slice(), &log);
        let lines = log.lock().unwrap();
        assert_eq!(lines.back().unwrap(), "next");
        assert!(
            lines[STDERR_KEEP - 2].len() <= STDERR_LINE_BYTES + " [diagnostic truncated]".len()
        );
    }

    #[test]
    fn reader_delivers_session_notifications_and_marks_disconnect() {
        let inbox: Inbox = Arc::default();
        let alive = Arc::new(AtomicBool::new(true));
        let state = inbox.clone();
        let wake = Arc::new(AtomicU64::new(0));
        let notified = wake.clone();
        state.lock().unwrap().wake = Some(Arc::new(move || {
            notified.fetch_add(1, Ordering::Relaxed);
        }));
        let frame = framing::encode_notification(
            "notifications/zword/navigate",
            Some(json!({"address": "0x1000"})),
        );
        read_loop(
            io::Cursor::new(frame.into_bytes()),
            Arc::default(),
            alive.clone(),
            Arc::default(),
            inbox.clone(),
        );
        assert!(!alive.load(Ordering::Relaxed));
        assert_eq!(wake.load(Ordering::Relaxed), 2);
        let state = inbox.lock().unwrap();
        assert_eq!(state.queued[0].params["address"], "0x1000");
    }

    #[test]
    fn reader_caps_unterminated_mcp_frames() {
        let mut reader = BufReader::new(io::repeat(b'x'));
        let mut line = Vec::new();
        let error = read_bounded_line(&mut reader, &mut line).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(line.len(), MAX_MCP_LINE_BYTES + 1);
    }

    #[test]
    fn tool_result_text_is_parsed() {
        let result = json!({"content": [{"type": "text", "text": "{\"status\":\"complete\"}"}]});
        assert_eq!(parse_tool_result(&result).unwrap()["status"], "complete");
    }

    #[test]
    fn tool_result_prefers_structured_content() {
        let result = json!({
            "content": [{"type": "text", "text": "{\"a\":1}"}],
            "structuredContent": {"a": 2}
        });
        assert_eq!(parse_tool_result(&result).unwrap()["a"], 2);
    }

    #[test]
    fn tool_error_extracts_message() {
        let result = json!({
            "content": [{"type": "text", "text": "{\"status\":\"failed\",\"message\":\"bad address\"}"}],
            "isError": true
        });
        match parse_tool_result(&result) {
            Err(CallError::Tool(m)) => assert_eq!(m, "bad address"),
            other => panic!("unexpected {other:?}"),
        }
        let result =
            json!({"content": [{"type": "text", "text": "plain failure"}], "isError": true});
        match parse_tool_result(&result) {
            Err(CallError::Tool(m)) => assert_eq!(m, "plain failure"),
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn tool_result_without_json_is_protocol_error() {
        let result = json!({"content": [{"type": "text", "text": "hello"}]});
        assert!(matches!(
            parse_tool_result(&result),
            Err(CallError::Protocol(_))
        ));
        assert!(matches!(
            parse_tool_result(&json!({})),
            Err(CallError::Protocol(_))
        ));
    }

    /// A client around `process` with no MCP traffic, watched as a spawned
    /// server is.
    #[cfg(unix)]
    fn client_for(process: ServerProcess) -> McpClient {
        let client = McpClient {
            config: None,
            session: None,
            connection: Mutex::new(Connection::Spawned(process)),
            output: Arc::default(),
            next_id: AtomicU64::new(1),
            pending: Arc::default(),
            alive: Arc::new(AtomicBool::new(true)),
            stderr_log: Arc::default(),
            notifications: Arc::default(),
            info: ServerInfo::default(),
            exit: Mutex::new(None),
            stopped: AtomicBool::new(false),
        };
        client.watch();
        client
    }

    #[cfg(unix)]
    fn until(what: &str, mut done: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "timed out: {what}");
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// A server killed from outside is seen at once (the watcher), stays
    /// its own PID until it is reaped, and reaping it makes the client not
    /// alive for good and says how it ended.
    #[cfg(unix)]
    #[test]
    fn reaping_an_ended_server_makes_it_not_alive() {
        let child = Command::new("/bin/sleep")
            .arg("60")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        let client = client_for(ServerProcess::new(child, None));
        let woken = Arc::new(AtomicU64::new(0));
        client.set_notification_waker({
            let woken = woken.clone();
            move || {
                woken.fetch_add(1, Ordering::SeqCst);
            }
        });
        assert!(client.is_alive());
        assert_eq!(client.exit(), None);
        assert_eq!(client.pid(), Some(pid as u32));
        // SAFETY: signals the child spawned above.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
        until("the watcher sees the end", || !client.is_alive());
        assert!(woken.load(Ordering::SeqCst) > 0);
        // Ended but not reaped: the PID is still the child's.
        // SAFETY: signal 0 only checks that the process exists.
        assert_eq!(unsafe { libc::kill(pid, 0) }, 0);
        assert_eq!(client.exit(), Some(Exit::Signal(libc::SIGKILL)));
        // SAFETY: as above.
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert!(!client.is_alive());
        assert_eq!(client.exit(), Some(Exit::Signal(libc::SIGKILL)));
        assert!(matches!(
            client.request("ping", json!({}), Duration::from_secs(1)),
            Err(CallError::Disconnected(_))
        ));
        // Dropping it stops nothing more.
        drop(client);
        assert_eq!(wait_for_stopped_servers(Duration::from_secs(10)), 0);
    }

    #[test]
    fn an_exit_reads_as_the_status_bar_says_it() {
        assert_eq!(Exit::Signal(9).to_string(), "zword-mcp stopped (signal 9)");
        assert_eq!(Exit::Code(3).to_string(), "zword-mcp exited (code 3)");
        assert_eq!(Exit::Code(0).to_string(), "zword-mcp exited");
    }

    /// A server that exits when its standard input closes is not killed:
    /// it gets to remove its own session record. Under a loaded test run
    /// `cat` can take longer than [`GRACE`] to be scheduled, so this stop
    /// waits up to ten times as long; a stop that never closed the input
    /// would still run out of it, kill `cat` and fail on the exit status.
    #[cfg(unix)]
    #[test]
    fn a_stop_lets_the_server_exit_by_itself() {
        let grace = GRACE * 10;
        let child = Command::new("/bin/cat")
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let mut process = ServerProcess::new(child, None);
        process.grace = grace;
        let started = Instant::now();
        process.stop().unwrap();
        assert!(started.elapsed() < grace, "{:?}", started.elapsed());
        let status = process.child.try_wait().unwrap().unwrap();
        assert_eq!(Exit::of(status), Exit::Code(0), "exited by itself");
        // Stopping again does nothing.
        process.stop().unwrap();
    }

    /// The default grace is the one a stop uses.
    #[cfg(unix)]
    #[test]
    fn a_process_stops_with_the_default_grace() {
        let child = Command::new("/usr/bin/true")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let mut process = ServerProcess::new(child, None);
        assert_eq!(process.grace, GRACE);
        process.stop().unwrap();
    }

    /// One that does not is killed after the grace period.
    #[cfg(unix)]
    #[test]
    fn a_stop_kills_a_server_that_stays() {
        let child = Command::new("/bin/sleep")
            .arg("60")
            .stdin(Stdio::piped())
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        let client = client_for(ServerProcess::new(child, None));
        assert!(!client.stopped_here());
        client.shutdown().unwrap();
        // SAFETY: signal 0 only checks that the process exists.
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        // A stop by this client is not an end of its own.
        assert_eq!(client.exit(), None);
        assert!(client.stopped_here());
    }

    /// Stopping in the background returns at once; the process is stopped
    /// (here killed after the grace period: `sleep` ignores its input),
    /// reaped (no zombie, no orphan) and its staged import removed.
    #[cfg(unix)]
    #[test]
    fn background_stop_returns_now_and_reaps_later() {
        let source = tempfile::tempdir().unwrap();
        let file = source.path().join("sample");
        std::fs::write(&file, b"not executed").unwrap();
        let stage = StagedImport::new(&file, || true).unwrap();
        let root = stage.root().to_path_buf();
        // A child that ignores stdin and would run for a minute.
        let child = Command::new("/bin/sleep")
            .arg("60")
            .stdin(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        let mut connection = Connection::Spawned(ServerProcess::new(child, Some(stage)));
        let started = Instant::now();
        connection.stop_in_background().unwrap();
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(matches!(connection, Connection::Attached(None)));
        assert_eq!(wait_for_stopped_servers(Duration::from_secs(10)), 0);
        // Reaped: the PID is gone, not a zombie waiting for us.
        // SAFETY: signal 0 only checks that the process exists.
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1);
        assert!(!root.exists());
        // Stopping again does nothing.
        connection.stop_in_background().unwrap();
    }

    #[test]
    fn server_args_have_store_and_root() {
        let config = ServerConfig {
            executable: "zword-mcp".into(),
            store: "S".into(),
            import_root: "R".into(),
            jobs: Some(2),
            debug: None,
        };
        assert_eq!(
            config.args(),
            ["--store", "S", "--import-root", "R", "--jobs", "2"]
        );
    }

    #[test]
    fn debug_args_are_only_passed_when_enabled() {
        let mut config = ServerConfig {
            executable: "zword-mcp".into(),
            store: "S".into(),
            import_root: "R".into(),
            jobs: None,
            debug: Some(DebugServerArgs {
                profiles: vec!["gdb=[\"/usr/bin/gdbserver\",\"-\",\"/abs/prog\"]".into()],
                socket_dir: Some("/tmp/socks".into()),
            }),
        };
        assert_eq!(
            config.args(),
            [
                "--store",
                "S",
                "--import-root",
                "R",
                "--enable-debugger",
                "--debug-profile",
                "gdb=[\"/usr/bin/gdbserver\",\"-\",\"/abs/prog\"]",
                "--debug-socket-dir",
                "/tmp/socks"
            ]
        );
        config.debug = None;
        assert!(!config.args().iter().any(|a| a == "--enable-debugger"));
    }
}
