// theme-lint: 0
//! Background execution of MCP calls.
//!
//! The UI thread never calls the server. It sends requests through
//! [`Worker`] methods, each of which runs on its own thread against a shared
//! [`McpClient`] (the server handles concurrent requests), and receives
//! [`Event`]s on a channel. Every event of an open or a selection carries the
//! generation it was started for, so results that arrive after the user moved
//! on are recognised as stale and dropped.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::import_stage::StagedImport;
use crate::mcp::client::{CallError, McpClient, ServerInfo};
use crate::mcp::firmware::Choice;
use crate::mcp::inspection::{
    GRAPH_BLOCK_LIMIT, GraphDocument, SemanticDocument, SemanticKind, SemanticReader,
};
use crate::mcp::session::{valid_binary_id, valid_session_id};
use crate::mcp::tools::{
    self, BinaryRef, Decompilation, Decompile, FunctionAnnotations, FunctionPage, HexBytes,
    Instruction, InstructionPage, InstructionsAt, ListFunctions, PseudoLine, ReadNativeBytes,
    ReadPinnedFunction, ReferenceDirection, ReferencePage, Status, StringPage,
};

// Each holds the Worker methods of one area (empty until that work lands).
pub mod annotate;
pub mod calls;
mod classes;
pub mod debug;
mod diff;
pub mod firmware;
pub mod flow;
mod health;
mod hex;
pub mod interop;
pub mod refine;
pub mod save;
pub(crate) mod sync;
pub mod types;
pub mod xrefs;

/// Per-call deadline. Generous: a cold index of a large binary is built
/// inside calls bounded by `budget_ms`, and repeated while `preparing`.
const CALL_TIMEOUT: Duration = Duration::from_secs(900);
/// Total engine time for an edit, including retries and reads required to
/// verify the old/new values. Cold indexing keeps its separate allowance.
const WRITE_TIMEOUT: Duration = Duration::from_secs(20);
/// Offer recovery well before the write deadline.
pub(crate) const OVERDUE: Duration = Duration::from_secs(5);
/// Most linear instructions read when a function has no saved graph.
const LINEAR_INSTRUCTION_CAP: usize = 4096;
/// Most retries of a `preparing` or `busy` answer before giving up.
const MAX_RETRIES: usize = 400;

/// Where the disassembly came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisasmSource {
    /// The saved control-flow graph behind the decompilation.
    PinnedGraph,
    /// Linear decoding from the function start (no graph available).
    Linear,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactInstructionRequest {
    pub generation: u64,
    pub selection: u64,
    pub request: u64,
    pub address: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum ExactInstructionReply {
    Decoded {
        instruction: Instruction,
        partial: bool,
    },
    Missing(String),
    Unsupported(String),
    Failed(String),
}

#[derive(Debug, Clone)]
pub enum Event {
    ServerStarting {
        generation: u64,
        executable: PathBuf,
    },
    ServerReady {
        generation: u64,
        info: ServerInfo,
        executable: PathBuf,
        import_root: PathBuf,
    },
    SessionAttached {
        generation: u64,
        info: ServerInfo,
        session_id: String,
        binary_id: Option<String>,
    },
    LocalSession {
        generation: u64,
        session_id: String,
    },
    SessionList(Result<Vec<crate::mcp::session::SessionEntry>, String>),
    ServerFailed {
        generation: u64,
        message: String,
        stderr: Vec<String>,
    },
    /// Progress of a long task (index preparation, paging).
    Progress {
        task: String,
        fraction: Option<f32>,
    },
    FunctionsPage {
        generation: u64,
        page: FunctionPage,
    },
    SourceVerified {
        generation: u64,
        digest: [u8; 32],
    },
    WorkspaceChanged {
        generation: u64,
    },
    FunctionsDone {
        generation: u64,
        elapsed: Duration,
    },
    FunctionsFailed {
        generation: u64,
        message: String,
    },
    Decompiled {
        selection: u64,
        address: u64,
        result: Box<Decompilation>,
        elapsed: Duration,
    },
    DecompileMore {
        selection: u64,
        lines: Vec<PseudoLine>,
        done: bool,
    },
    DecompileFailed {
        selection: u64,
        address: u64,
        message: String,
    },
    DecompilePagingFailed {
        selection: u64,
        message: String,
    },
    /// A step of following a first-pass answer (`refinement`) to the
    /// better one, for the function decompiled at `address`.
    Refinement {
        selection: u64,
        address: u64,
        update: refine::RefineUpdate,
    },
    /// Which functions the engine says a filter text names, as the file
    /// spells it or as pseudocode prints it.
    NameLookup {
        generation: u64,
        query: String,
        result: Result<refine::NameAnswer, String>,
    },
    /// The open function read again after an annotation changed: same
    /// rows, current names.
    DecompileRefreshed {
        selection: u64,
        result: Result<Box<Decompilation>, String>,
    },
    Disassembly {
        selection: u64,
        page: InstructionPage,
        source: DisasmSource,
        done: bool,
    },
    DisassemblyFailed {
        selection: u64,
        message: String,
    },
    ExactInstruction {
        request: ExactInstructionRequest,
        reply: ExactInstructionReply,
    },
    Graph {
        selection: u64,
        result: Result<GraphDocument, String>,
    },
    Semantic {
        selection: u64,
        kind: SemanticKind,
        result: Result<SemanticDocument, String>,
    },
    References {
        selection: u64,
        direction: ReferenceDirection,
        offset: usize,
        result: Result<ReferencePage, String>,
    },
    Strings {
        generation: u64,
        request: u64,
        offset: usize,
        result: Result<StringPage, String>,
    },
    Hex {
        selection: u64,
        request: u64,
        result: Result<HexBytes, String>,
    },
    Annotations {
        selection: u64,
        result: Result<FunctionAnnotations, String>,
    },
    AnnotationSaved {
        selection: u64,
        result: Result<(), String>,
    },
    /// A live-debugger call's parsed reply, or why the call failed.
    Debug {
        generation: u64,
        call: debug::DebugCall,
        result: Result<debug::DebugReply, String>,
    },
    Log(String),
}

/// Settings the worker needs to start the server.
#[derive(Debug, Clone, PartialEq)]
pub struct ServerSettings {
    pub executable: PathBuf,
    pub store: PathBuf,
    pub jobs: Option<usize>,
    pub debug: Option<crate::mcp::client::DebugServerArgs>,
}

type Repaint = Arc<dyn Fn() + Send + Sync>;

/// An attached session's client and the binary it shows (its focus, or
/// its first open binary).
type AttachedSession = (Arc<McpClient>, Option<String>);

#[derive(Clone)]
pub struct Worker {
    events: Sender<Event>,
    repaint: Repaint,
    server: Arc<Mutex<Option<Arc<McpClient>>>>,
    open_generation: Arc<AtomicU64>,
    selection: Arc<AtomicU64>,
    string_request: Arc<AtomicU64>,
    hex_request: Arc<AtomicU64>,
    private_session: Arc<AtomicBool>,
    /// Local to the clone performing one edit.
    write_deadline: Option<Instant>,
    /// Keep Restart available if the deadline has already expired.
    write_timed_out: Arc<AtomicBool>,
    /// Tests: the next document read panics (see [`Worker::spawn_document`]).
    #[cfg(test)]
    panic_next_document: Arc<AtomicBool>,
    #[cfg(test)]
    fail_next_spawn: Arc<AtomicBool>,
}

impl Worker {
    /// Create a worker; `repaint` wakes the UI after each event.
    pub fn new(repaint: impl Fn() + Send + Sync + 'static) -> (Worker, Receiver<Event>) {
        let (tx, rx) = mpsc::channel();
        (
            Worker {
                events: tx,
                repaint: Arc::new(repaint),
                server: Arc::default(),
                open_generation: Arc::default(),
                selection: Arc::default(),
                string_request: Arc::default(),
                hex_request: Arc::default(),
                private_session: Arc::default(),
                write_deadline: None,
                write_timed_out: Arc::default(),
                #[cfg(test)]
                panic_next_document: Arc::default(),
                #[cfg(test)]
                fail_next_spawn: Arc::default(),
            },
            rx,
        )
    }

    fn emit(&self, event: Event) {
        let _ = self.events.send(event);
        (self.repaint)();
    }

    /// Keep the failure callback until the thread starts. Even if the OS
    /// refuses a new thread, the caller receives a terminal reply.
    fn spawn(
        &self,
        name: &str,
        failed: impl FnOnce(&Worker, String) + Send + 'static,
        job: impl FnOnce(Worker) + Send + 'static,
    ) {
        let failure = Arc::new(Mutex::new(Some(failed)));
        let theirs = Arc::clone(&failure);
        let worker = self.clone();
        let start = || {
            #[cfg(test)]
            if self.fail_next_spawn.swap(false, Ordering::SeqCst) {
                return Err(std::io::Error::other("injected thread startup failure"));
            }
            std::thread::Builder::new()
                .name(name.to_owned())
                .spawn(move || {
                    let failed = theirs.lock().unwrap().take().unwrap();
                    if let Err(panic) =
                        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            job(worker.clone())
                        }))
                    {
                        failed(&worker, panic_message(panic.as_ref()));
                    }
                })
        };
        if let Err(error) = start() {
            let failed = failure.lock().unwrap().take().unwrap();
            failed(self, format!("Could not start {name}: {error}"));
        }
    }

    /// Run a document read (graph, IR, SSA, HIR, an exact instruction) on
    /// its own thread. `job` returns the event to send, or `None` when its
    /// answer went stale. However the thread ends, the pane waiting hears
    /// back: a job that panics, or a thread that cannot start, sends
    /// `failed(message)` instead, so the pane shows a failure with Retry
    /// rather than a spinner for ever.
    fn spawn_document(
        &self,
        name: &str,
        failed: impl FnOnce(String) -> Event + Send + 'static,
        job: impl FnOnce(&Worker) -> Option<Event> + Send + 'static,
    ) {
        let on_error = move |w: &Worker, message| w.emit(failed(message));
        self.spawn(name, on_error, move |worker| {
            #[cfg(test)]
            if worker.panic_next_document.swap(false, Ordering::SeqCst) {
                panic!("injected document fault");
            }
            if let Some(event) = job(&worker) {
                worker.emit(event);
            }
        });
    }

    /// Tests: make the next document read panic inside its thread.
    #[cfg(test)]
    pub(crate) fn panic_next_document(&self) {
        self.panic_next_document.store(true, Ordering::SeqCst);
    }

    fn selection_is_current(&self, selection: u64) -> bool {
        self.selection.load(Ordering::SeqCst) == selection
    }

    fn open_is_current(&self, generation: u64) -> bool {
        self.open_generation.load(Ordering::SeqCst) == generation
    }

    /// The running server, if any.
    pub fn client(&self) -> Option<Arc<McpClient>> {
        self.server.lock().unwrap().clone()
    }

    pub(crate) fn for_write(&self) -> Self {
        let mut worker = self.clone();
        worker
            .write_deadline
            .get_or_insert_with(|| Instant::now() + WRITE_TIMEOUT);
        worker
    }

    pub(crate) fn write_timed_out(&self) -> bool {
        self.write_timed_out.load(Ordering::Relaxed)
    }

    pub fn set_private_session(&self, private: bool) {
        self.private_session.store(private, Ordering::Relaxed);
    }

    pub fn discover_sessions(&self) {
        let failed = |w: &Worker, message| w.emit(Event::SessionList(Err(message)));
        self.spawn("zword-gui-sessions", failed, |worker| {
            worker.emit(Event::SessionList(
                crate::mcp::session::discover_sessions().map_err(|error| error.to_string()),
            ));
        });
    }

    fn open_failed(&self, generation: u64, message: String) {
        if self.open_is_current(generation) {
            self.emit(Event::ServerFailed {
                generation,
                message: message.clone(),
                stderr: Vec::new(),
            });
            self.emit(Event::FunctionsFailed {
                generation,
                message,
            });
        }
    }

    pub fn attach(&self, session_id: String) -> u64 {
        let (generation, previous) = self.begin_open();
        let failed = move |w: &Worker, message| w.open_failed(generation, message);
        self.spawn("zword-gui-attach", failed, move |worker| {
            let started = Instant::now();
            worker.retire_server(previous);
            let result = worker.connect_session(&session_id, generation);
            match result {
                Ok(Some((client, Some(id)))) => {
                    worker.list_on_client(
                        &client,
                        BinaryRef::BinaryId(id.clone()),
                        id,
                        generation,
                        started,
                    );
                }
                Ok(Some((_, None))) => worker.emit(Event::FunctionsDone {
                    generation,
                    elapsed: started.elapsed(),
                }),
                Ok(None) => {}
                Err(message) => worker.open_failed(generation, message),
            }
        });
        generation
    }

    fn connect_session(
        &self,
        session_id: &str,
        generation: u64,
    ) -> Result<Option<AttachedSession>, String> {
        if !self.open_is_current(generation) {
            return Ok(None);
        }
        let entry =
            crate::mcp::session::find_session(session_id).map_err(|error| error.to_string())?;
        let client = Arc::new(McpClient::attach(&entry)?);
        let reply = client
            .call_tool(
                "session_info",
                serde_json::json!({}),
                Duration::from_secs(5),
            )
            .map_err(|error| error.to_string())?;
        if reply["session_id"].as_str() != Some(session_id) {
            return Err("The server returned a different session ID.".into());
        }
        let binary_id = reply["focus"]["binary_id"]
            .as_str()
            .or_else(|| reply["open_binaries"].as_array()?.first()?.as_str())
            .filter(|id| valid_binary_id(id))
            .map(str::to_owned);
        client.set_notification_waker({
            let repaint = self.repaint.clone();
            move || repaint()
        });
        {
            let mut slot = self.server.lock().unwrap();
            if !self.open_is_current(generation) {
                return Ok(None);
            }
            *slot = Some(client.clone());
        }
        self.emit(Event::SessionAttached {
            generation,
            info: client.info().clone(),
            session_id: session_id.into(),
            binary_id: binary_id.clone(),
        });
        Ok(Some((client, binary_id)))
    }

    /// Browse a verified store ID on the currently connected server.
    pub fn browse(&self, binary_id: String) -> Option<u64> {
        if !valid_binary_id(&binary_id) {
            return None;
        }
        let (generation, client) = {
            let slot = self.server.lock().unwrap();
            let client = slot.as_ref()?.clone();
            let generation = self.open_generation.fetch_add(1, Ordering::SeqCst) + 1;
            self.selection.fetch_add(1, Ordering::SeqCst);
            (generation, client)
        };
        let failed = move |w: &Worker, message| {
            w.emit(Event::FunctionsFailed {
                generation,
                message,
            })
        };
        self.spawn("zword-gui-browse", failed, move |worker| {
            worker.list_on_client(
                &client,
                BinaryRef::BinaryId(binary_id.clone()),
                binary_id,
                generation,
                Instant::now(),
            );
        });
        Some(generation)
    }

    /// Stop the server (it is restarted on the next open).
    pub fn stop_server(&self) {
        let (_, previous) = self.begin_open();
        self.retire_server(previous);
    }

    /// [`Self::stop_server`] without waiting for the server to exit: it is
    /// killed now and reaped in the background. For the UI thread.
    pub fn stop_server_in_background(&self) {
        let (_, previous) = self.begin_open();
        if let Some(client) = previous
            && let Err(error) = client.shutdown_in_background()
        {
            self.emit(Event::Log(format!("could not stop zword-mcp ({error})")));
        }
    }

    fn begin_open(&self) -> (u64, Option<Arc<McpClient>>) {
        let mut slot = self.server.lock().unwrap();
        self.write_timed_out.store(false, Ordering::Relaxed);
        let generation = self.open_generation.fetch_add(1, Ordering::SeqCst) + 1;
        self.selection.fetch_add(1, Ordering::SeqCst);
        (generation, slot.take())
    }

    fn retire_server(&self, previous: Option<Arc<McpClient>>) {
        if let Some(client) = previous
            && let Err(error) = client.shutdown()
        {
            self.emit(Event::Log(format!("could not stop zword-mcp ({error})")));
        }
    }

    fn start_server(
        &self,
        settings: &ServerSettings,
        stage: StagedImport,
        generation: u64,
    ) -> Result<Option<Arc<McpClient>>, String> {
        if !self.open_is_current(generation) {
            return Ok(None);
        }
        self.emit(Event::ServerStarting {
            generation,
            executable: settings.executable.clone(),
        });
        // The engine refuses a store others can read; a new one starts private.
        crate::paths::create_private_dir_if_missing(&settings.store).map_err(|error| {
            format!("cannot create store {} ({error})", settings.store.display())
        })?;
        let client = Arc::new(McpClient::start_staged_with_session(
            settings.executable.clone(),
            settings.store.clone(),
            settings.jobs,
            stage,
            !self.private_session.load(Ordering::Relaxed),
            &|| self.open_is_current(generation),
            settings.debug.clone(),
        )?);
        client.set_notification_waker({
            let repaint = self.repaint.clone();
            move || repaint()
        });
        {
            let mut slot = self.server.lock().unwrap();
            if !self.open_is_current(generation) {
                return Ok(None);
            }
            *slot = Some(client.clone());
        }
        self.emit(Event::ServerReady {
            generation,
            info: client.info().clone(),
            executable: settings.executable.clone(),
            import_root: client
                .config()
                .expect("spawned server has a config")
                .import_root
                .clone(),
        });
        if let Ok(reply) = client.call_tool(
            "session_info",
            serde_json::json!({}),
            Duration::from_secs(2),
        ) && let Some(session_id) = reply["session_id"]
            .as_str()
            .filter(|id| valid_session_id(id))
            && self.open_is_current(generation)
        {
            self.emit(Event::LocalSession {
                generation,
                session_id: session_id.into(),
            });
        }
        for line in client.stderr_tail(20) {
            self.emit(Event::Log(format!("zword-mcp: {line}")));
        }
        Ok(Some(client))
    }

    /// Copy one artifact into a fresh import root, start its server, and
    /// load the function list page by page. Returns the open generation.
    pub fn open(&self, settings: ServerSettings, path: PathBuf) -> u64 {
        self.open_file(settings, path, None, None)
    }

    pub fn open_verified(
        &self,
        settings: ServerSettings,
        path: PathBuf,
        expected: [u8; 32],
    ) -> u64 {
        self.open_file(settings, path, Some(expected), None)
    }

    /// [`Worker::open`] (or, with `expected`, [`Worker::open_verified`]) for
    /// a raw firmware image: lists the view `choice` makes of it.
    pub fn open_firmware(
        &self,
        settings: ServerSettings,
        path: PathBuf,
        expected: Option<[u8; 32]>,
        choice: Choice,
    ) -> u64 {
        self.open_file(settings, path, expected, Some(choice))
    }

    fn open_file(
        &self,
        settings: ServerSettings,
        path: PathBuf,
        expected: Option<[u8; 32]>,
        firmware: Option<Choice>,
    ) -> u64 {
        let (generation, previous) = self.begin_open();
        let failed = move |w: &Worker, message| w.open_failed(generation, message);
        self.spawn("zword-gui-open", failed, move |w| {
            let started = Instant::now();
            w.retire_server(previous);
            let current = || w.open_is_current(generation);
            let fail = |w: &Worker, message: String| {
                if current() {
                    w.emit(Event::FunctionsFailed {
                        generation,
                        message,
                    });
                }
            };
            let stage = match StagedImport::new(&path, current) {
                Ok(stage) => stage,
                Err(error) => {
                    return fail(&w, format!("Cannot stage {} ({error})", path.display()));
                }
            };
            let digest = stage.digest();
            if expected.is_some_and(|expected| expected != digest) {
                if current() {
                    w.emit(Event::WorkspaceChanged { generation });
                }
                return fail(&w, "The saved workspace file has changed.".into());
            }
            if !current() {
                return;
            }
            w.emit(Event::SourceVerified { generation, digest });
            let name = stage.name().to_owned();
            let client = match w.start_server(&settings, stage, generation) {
                Ok(Some(client)) => client,
                Ok(None) => return,
                Err(message) => {
                    return w.open_failed(generation, message);
                }
            };
            let digest = crate::tab::hex_digest(&digest);
            let (binary, id) = match &firmware {
                None => (BinaryRef::Path(name), digest),
                Some(choice) => match w.firmware_view(&client, &name, &digest, choice, &current) {
                    Ok(view) => (BinaryRef::BinaryId(view.clone()), view),
                    Err(message) => return fail(&w, message),
                },
            };
            w.list_on_client(&client, binary, id, generation, started);
        });
        generation
    }

    fn list_on_client(
        &self,
        client: &McpClient,
        mut binary: BinaryRef,
        mut expected_id: String,
        generation: u64,
        started: Instant,
    ) {
        let current = || self.open_is_current(generation);
        let fail = |message| {
            if current() {
                self.emit(Event::FunctionsFailed {
                    generation,
                    message,
                });
            }
        };
        let mut offset = 0;
        let mut loaded = 0usize;
        let mut expected_total = None;
        let mut last_address = None;
        while current() {
            let request = ListFunctions {
                binary: binary.clone(),
                offset,
                limit: ListFunctions::MAX_LIMIT,
                budget_ms: tools::PREPARE_BUDGET_MS,
            };
            let reply = match self.call_with_retry(
                client,
                "list_functions",
                request.arguments(),
                Some("Building function index"),
                current,
            ) {
                Ok(reply) => reply,
                Err(message) => return fail(message),
            };
            let page = match FunctionPage::checked(
                &reply,
                &expected_id,
                offset,
                expected_total,
                last_address,
            ) {
                Ok(page) => page,
                Err(message) => return fail(message),
            };
            if let Some(id) = &page.binary_id {
                binary = BinaryRef::BinaryId(id.clone());
                expected_id.clone_from(id);
            }
            expected_total = page.total;
            last_address = page.rows.last().map(|row| row.address);
            loaded += page.rows.len();
            let next = page.next_offset;
            let total = page.total;
            self.emit(Event::Progress {
                task: format!(
                    "Loading functions {loaded}/{}",
                    total.map_or("?".into(), |t| t.to_string())
                ),
                fraction: total.map(|t| loaded as f32 / t.max(1) as f32),
            });
            self.emit(Event::FunctionsPage { generation, page });
            match next {
                Some(next) => offset = next,
                None => {
                    self.emit(Event::FunctionsDone {
                        generation,
                        elapsed: started.elapsed(),
                    });
                    return;
                }
            }
        }
    }

    /// Decompile a function and load its disassembly. Returns the selection
    /// generation; starting another selection makes this one stale.
    pub fn select(&self, binary_id: String, address: u64, size_hint: Option<u64>) -> u64 {
        let selection = self.selection.fetch_add(1, Ordering::SeqCst) + 1;
        let failed = move |w: &Worker, message: String| {
            w.emit(Event::DecompileFailed {
                selection,
                address,
                message: message.clone(),
            });
            w.emit(Event::DisassemblyFailed { selection, message });
        };
        self.spawn("zword-gui-select", failed, move |w| {
            let Some(client) = w.client() else {
                return failed(&w, "zword-mcp is not running".into());
            };
            let current = || w.selection_is_current(selection);
            let started = Instant::now();
            let request = Decompile {
                binary: BinaryRef::BinaryId(binary_id.clone()),
                address,
                offset: 0,
                budget_ms: tools::PREPARE_BUDGET_MS,
                max_bytes: Decompile::MAX_BYTES,
            };
            let reply = match w.call_with_retry(
                &client,
                "decompile",
                request.arguments(),
                Some("Decompiling"),
                current,
            ) {
                Ok(reply) => reply,
                Err(message) => {
                    w.emit(Event::DecompileFailed {
                        selection,
                        address,
                        message,
                    });
                    // Still show the bytes at the address.
                    w.load_linear(&client, &binary_id, address, size_hint, selection);
                    return;
                }
            };
            if !current() {
                return;
            }
            #[cfg(feature = "qa")]
            let reply = refine::qa_first_pass(&binary_id, address, false).unwrap_or(reply);
            let mut dec = Decompilation::parse(&reply);
            w.read_unknowns(&client, &mut dec, current);
            if !current() {
                return;
            }
            let entry = dec.address.unwrap_or(address);
            let graph = dec.graph_artifact_id.clone();
            let mut next = dec.next_offset;
            // A first-pass answer is shown at once and followed below.
            let refinement = dec.refinement.clone().filter(|_| dec.status.has_answer());
            w.emit(Event::Decompiled {
                selection,
                address,
                result: Box::new(dec),
                elapsed: started.elapsed(),
            });
            if refinement.as_ref().is_some_and(|r| r.retryable) {
                w.emit(Event::Refinement {
                    selection,
                    address,
                    update: refine::RefineUpdate::Retrying {
                        attempt: 1,
                        of: refine::MAX_REPEATS,
                    },
                });
            }
            // Remaining pseudocode pages, if the text was cut.
            while let Some(offset) = next {
                if !current() {
                    return;
                }
                let request = Decompile {
                    offset,
                    ..request.clone()
                };
                let page = w
                    .call_with_retry(
                        &client,
                        "decompile",
                        request.arguments(),
                        Some("Decompiling"),
                        current,
                    )
                    .and_then(|reply| {
                        let page = Decompilation::parse(&reply);
                        if !page.status.has_answer() {
                            return Err(tools::reply_message(
                                &reply,
                                "Server did not return a valid continuation",
                            ));
                        }
                        check_next_offset(offset, page.next_offset)?;
                        Ok(page)
                    });
                match page {
                    Ok(more) => {
                        next = more.next_offset;
                        w.emit(Event::DecompileMore {
                            selection,
                            lines: more.lines,
                            done: next.is_none(),
                        });
                    }
                    Err(message) => {
                        w.emit(Event::DecompilePagingFailed {
                            selection,
                            message: format!("Pseudocode page {offset} failed to load ({message})"),
                        });
                        break;
                    }
                }
            }
            match graph {
                Some(graph) => {
                    w.load_pinned(&client, &binary_id, entry, &graph, size_hint, selection)
                }
                None => w.load_linear(&client, &binary_id, entry, size_hint, selection),
            }
            if let Some(refinement) = &refinement {
                w.follow_refinement(&client, &request, address, selection, refinement);
            }
        });
        selection
    }

    /// Read the open function's pseudocode again, every page, for the
    /// current annotated names (a rename shows in `annotated_text`). Keeps
    /// the selection: the answer is dropped once another function opens.
    pub fn refresh_decompile(&self, binary_id: String, address: u64, selection: u64) {
        let failed = move |w: &Worker, message| {
            w.emit(Event::DecompileRefreshed {
                selection,
                result: Err(message),
            })
        };
        self.spawn("zword-gui-refresh", failed, move |w| {
            let current = || w.selection_is_current(selection);
            let result = w.read_pseudocode_again(binary_id, address, &current);
            if current() {
                w.emit(Event::DecompileRefreshed { selection, result });
            }
        });
    }

    fn load_pinned(
        &self,
        client: &McpClient,
        binary_id: &str,
        entry: u64,
        graph: &str,
        size_hint: Option<u64>,
        selection: u64,
    ) {
        let mut offset = 0;
        loop {
            if !self.selection_is_current(selection) {
                return;
            }
            let request = ReadPinnedFunction {
                binary_id: binary_id.to_string(),
                address: entry,
                graph_artifact_id: graph.to_string(),
                offset,
                limit: ReadPinnedFunction::MAX_LIMIT,
            };
            match self.call_with_retry(
                client,
                "read_pinned_function",
                request.arguments(),
                Some("Reading graph"),
                || self.selection_is_current(selection),
            ) {
                Ok(reply) => {
                    let page = InstructionPage::parse_pinned(&reply);
                    let next = page.next_offset.filter(|n| *n > offset);
                    self.emit(Event::Disassembly {
                        selection,
                        page,
                        source: DisasmSource::PinnedGraph,
                        done: next.is_none(),
                    });
                    match next {
                        Some(n) => offset = n,
                        None => return,
                    }
                }
                Err(message) if offset == 0 => {
                    self.emit(Event::Log(format!(
                        "read_pinned_function: {message}; decoding linearly"
                    )));
                    return self.load_linear(client, binary_id, entry, size_hint, selection);
                }
                Err(message) => {
                    return self.emit(Event::DisassemblyFailed { selection, message });
                }
            }
        }
    }

    fn load_linear(
        &self,
        client: &McpClient,
        binary_id: &str,
        start: u64,
        size_hint: Option<u64>,
        selection: u64,
    ) {
        let end = size_hint
            .filter(|s| *s > 0)
            .and_then(|s| start.checked_add(s));
        let mut address = start;
        let mut read = 0usize;
        loop {
            if !self.selection_is_current(selection) {
                return;
            }
            let request = InstructionsAt {
                binary_id: binary_id.to_string(),
                address,
                count: InstructionsAt::MAX_COUNT,
            };
            match self.call_with_retry(
                client,
                "instructions_at",
                request.arguments(),
                Some("Disassembling"),
                || self.selection_is_current(selection),
            ) {
                Ok(reply) => {
                    let mut page = InstructionPage::parse_linear(&reply);
                    if let Some(end) = end {
                        page.instructions.retain(|i| i.address < end);
                    }
                    read += page.instructions.len();
                    let next = tools::parse_address(&reply["next_address"]);
                    let more = match (next, end) {
                        (Some(n), Some(end)) => n < end && n > address,
                        // Without a size, show one page only.
                        _ => false,
                    } && read < LINEAR_INSTRUCTION_CAP
                        && !page.instructions.is_empty();
                    self.emit(Event::Disassembly {
                        selection,
                        page,
                        source: DisasmSource::Linear,
                        done: !more,
                    });
                    if !more {
                        return;
                    }
                    address = next.unwrap_or(address);
                }
                Err(message) => return self.emit(Event::DisassemblyFailed { selection, message }),
            }
        }
    }

    pub fn load_exact_instruction(&self, binary_id: String, request: ExactInstructionRequest) {
        let failed = move |message| Event::ExactInstruction {
            request,
            reply: ExactInstructionReply::Failed(message),
        };
        self.spawn_document("zword-gui-instruction", failed, move |worker| {
            let current = || {
                worker.open_is_current(request.generation)
                    && worker.selection_is_current(request.selection)
            };
            let arguments = InstructionsAt {
                binary_id,
                address: request.address,
                count: 1,
            }
            .arguments();
            let reply = match worker.query_panel("instructions_at", arguments, current) {
                Ok(reply) => parse_exact_instruction(&reply, request.address),
                Err(message) => ExactInstructionReply::Failed(message),
            };
            current().then_some(Event::ExactInstruction { request, reply })
        });
    }

    pub fn load_graph(
        &self,
        binary_id: String,
        address: u64,
        graph_artifact_id: String,
        selection: u64,
    ) {
        let failed = move |message| Event::Graph {
            selection,
            result: Err(message),
        };
        self.spawn_document("zword-gui-graph", failed, move |worker| {
            let current = || worker.selection_is_current(selection);
            let mut graph = GraphDocument::new(address);
            let mut offset = 0;
            let result = loop {
                let limit = ReadPinnedFunction::MAX_LIMIT.min(GRAPH_BLOCK_LIMIT - offset);
                let request = ReadPinnedFunction {
                    binary_id: binary_id.clone(),
                    address,
                    graph_artifact_id: graph_artifact_id.clone(),
                    offset,
                    limit,
                };
                let page = worker
                    .query_panel("read_pinned_function", request.arguments(), current)
                    .and_then(|reply| {
                        graph.append(&reply, &binary_id, &graph_artifact_id, offset, limit)
                    });
                match page {
                    Ok(Some(next)) => offset = next,
                    Ok(None) => break Ok(graph),
                    Err(message) if graph.blocks.is_empty() => break Err(message),
                    Err(message) => {
                        graph.read_error = Some(message);
                        break Ok(graph);
                    }
                }
            };
            current().then_some(Event::Graph { selection, result })
        });
    }

    pub fn load_semantic(
        &self,
        binary_id: String,
        address: u64,
        artifact_id: String,
        selection: u64,
        kind: SemanticKind,
    ) {
        let failed = move |message| Event::Semantic {
            selection,
            kind,
            result: Err(message),
        };
        self.spawn_document("zword-gui-semantic", failed, move |worker| {
            let current = || worker.selection_is_current(selection);
            let mut reader = SemanticReader::new(kind, binary_id, address, artifact_id);
            let result = loop {
                let reply =
                    match worker.query_panel("read_semantic_document", reader.arguments(), current)
                    {
                        Ok(reply) => reply,
                        Err(message) => break SemanticDocument::read_error(kind, message),
                    };
                match reader.append(&reply) {
                    Ok(Some(document)) => break Ok(document),
                    Ok(None) => {}
                    Err(error) => break Err(error),
                }
            };
            current().then_some(Event::Semantic {
                selection,
                kind,
                result,
            })
        });
    }

    pub fn load_references(
        &self,
        binary_id: String,
        address: u64,
        selection: u64,
        direction: ReferenceDirection,
        offset: usize,
    ) {
        let failed = move |w: &Worker, message| {
            w.emit(Event::References {
                selection,
                direction,
                offset,
                result: Err(message),
            })
        };
        self.spawn("zword-gui-references", failed, move |w| {
            let current = || w.selection_is_current(selection);
            let result = w
                .query_panel(
                    direction.tool(),
                    direction.arguments(&binary_id, address, offset),
                    current,
                )
                .and_then(|reply| {
                    let page = ReferencePage::parse(&reply, direction)?;
                    check_next_offset(offset, page.next_offset)?;
                    Ok(page)
                });
            if current() {
                w.emit(Event::References {
                    selection,
                    direction,
                    offset,
                    result,
                });
            }
        });
    }

    pub fn load_strings(
        &self,
        binary_id: String,
        generation: u64,
        request: u64,
        query: String,
        offset: usize,
    ) {
        self.string_request.store(request, Ordering::SeqCst);
        let failed = move |w: &Worker, message| {
            w.emit(Event::Strings {
                generation,
                request,
                offset,
                result: Err(message),
            })
        };
        self.spawn("zword-gui-strings", failed, move |w| {
            let current = || {
                w.open_is_current(generation) && w.string_request.load(Ordering::SeqCst) == request
            };
            let result = w
                .query_panel(
                    "search_strings",
                    tools::string_arguments(&binary_id, &query, offset),
                    current,
                )
                .and_then(|reply| {
                    let page = StringPage::parse(&reply)?;
                    check_next_offset(offset, page.next_offset)?;
                    Ok(page)
                });
            if current() {
                w.emit(Event::Strings {
                    generation,
                    request,
                    offset,
                    result,
                });
            }
        });
    }

    pub fn load_hex(
        &self,
        binary_id: String,
        address: u64,
        length: usize,
        selection: u64,
        request: u64,
    ) {
        let generation = self.open_generation.load(Ordering::SeqCst);
        self.hex_request.store(request, Ordering::SeqCst);
        let failed = move |w: &Worker, message| {
            w.emit(Event::Hex {
                selection,
                request,
                result: Err(message),
            })
        };
        self.spawn("zword-gui-hex", failed, move |w| {
            let current = || {
                w.open_is_current(generation)
                    && (selection == 0 || w.selection_is_current(selection))
                    && w.hex_request.load(Ordering::SeqCst) == request
            };
            let read = ReadNativeBytes {
                binary_id: &binary_id,
                address,
                length,
            };
            let result = w
                .query_panel("read_native_bytes", read.arguments(), current)
                .and_then(|reply| read.parse(&reply));
            if current() {
                w.emit(Event::Hex {
                    selection,
                    request,
                    result,
                });
            }
        });
    }

    pub fn load_annotations(&self, binary_id: String, address: u64, selection: u64) {
        let failed = move |w: &Worker, message| {
            w.emit(Event::Annotations {
                selection,
                result: Err(message),
            })
        };
        self.spawn("zword-gui-annotations", failed, move |w| {
            let current = || w.selection_is_current(selection);
            let load = |kind| {
                w.query_panel(
                    "annotations",
                    FunctionAnnotations::arguments(&binary_id, address, kind),
                    current,
                )
            };
            let result = load(tools::FUNCTION_NAME).and_then(|name| {
                let comment = load(tools::FUNCTION_COMMENT)?;
                FunctionAnnotations::parse(&name, &comment)
            });
            if current() {
                w.emit(Event::Annotations { selection, result });
            }
        });
    }

    /// Save the user edits against the revision the editor loaded.
    pub fn save_annotation(
        &self,
        binary_id: String,
        address: u64,
        selection: u64,
        rename: Option<String>,
        comment: Option<String>,
        expected_revision: u64,
    ) {
        // The user has submitted the edit. Keep this server even if the
        // user navigates away while the write is in flight.
        let client = self.client();
        let failed = move |w: &Worker, message| {
            w.emit(Event::AnnotationSaved {
                selection,
                result: Err(message),
            })
        };
        self.spawn("zword-gui-annotate", failed, move |w| {
            let args = tools::annotation_edits(
                &binary_id,
                address,
                rename.as_deref(),
                comment.as_deref(),
                expected_revision,
            );
            let result = match (args, client) {
                (Some(args), Some(client)) => w
                    .call_with_retry(&client, "annotate", args, None, || true)
                    .and_then(|reply| tools::annotation_saved(&reply)),
                (Some(_), None) => Err("zword-mcp is not running".into()),
                (None, _) => Ok(()),
            };
            // This is a submitted write. Even after navigation the tab
            // needs the completion to release its close and restart guard.
            w.emit(Event::AnnotationSaved { selection, result });
        });
    }

    /// Call a tool on the running server with the usual retries, for panes
    /// that keep their own requests.
    pub(crate) fn call(
        &self,
        tool: &str,
        arguments: Value,
        current: impl Fn() -> bool,
    ) -> Result<Value, String> {
        self.query_panel(tool, arguments, current)
    }

    fn query_panel(
        &self,
        tool: &str,
        arguments: Value,
        current: impl Fn() -> bool,
    ) -> Result<Value, String> {
        let client = self.client().ok_or("zword-mcp is not running")?;
        self.call_with_retry(&client, tool, arguments, None, current)
    }

    /// Read why a decompilation is partial: one diagnostics page of the
    /// pinned answer, only when it counts unknowns. One call per opened
    /// function, never per listed one.
    pub(crate) fn read_unknowns(
        &self,
        client: &McpClient,
        dec: &mut Decompilation,
        current: impl Fn() -> bool,
    ) {
        if let Some(arguments) = dec.unknowns_request() {
            let reply = self.call_with_retry(
                client,
                "read_decompilation_diagnostics",
                arguments,
                None,
                current,
            );
            dec.set_unknowns(reply);
        }
    }

    /// Call a tool, repeating it while the server answers `preparing` (index
    /// still building) or `busy` (at capacity). A budget refusal can repeat
    /// one request at the same record with a larger reply budget.
    pub(crate) fn call_with_retry(
        &self,
        client: &McpClient,
        tool: &str,
        mut arguments: Value,
        task: Option<&str>,
        current: impl Fn() -> bool,
    ) -> Result<Value, String> {
        // Simple edits (including bookmarks) have just one call. Compound
        // edits start the same deadline earlier, before their first read.
        let deadline = self.write_deadline.or_else(|| {
            matches!(tool, "annotate" | "define_function").then(|| Instant::now() + WRITE_TIMEOUT)
        });
        let timed_out = || {
            self.write_timed_out.store(true, Ordering::Relaxed);
            let detail = match tool {
                "export_annotations" | "interop_export" => "No export file was written.",
                _ => "The save outcome is unknown. Check the stored value before retrying.",
            };
            format!(
                "{tool}: the engine did not finish within {} seconds. {detail}",
                WRITE_TIMEOUT.as_secs()
            )
        };
        let remaining = || {
            deadline.map_or(CALL_TIMEOUT, |end| {
                end.saturating_duration_since(Instant::now())
            })
        };
        let mut budget_retried = false;
        for _ in 0..MAX_RETRIES {
            if !current() {
                return Err("Request superseded".into());
            }
            let timeout = remaining();
            if timeout.is_zero() {
                return Err(timed_out());
            }
            let reply = match client.call_tool(tool, arguments.clone(), timeout) {
                Ok(reply) | Err(CallError::ReplyBudget(reply)) => reply,
                Err(CallError::Timeout) if deadline.is_some() => return Err(timed_out()),
                Err(error) => return Err(format!("{tool}: {error}")),
            };
            if !current() {
                return Err("Request superseded".into());
            }
            match tools::reply_error(&reply) {
                Some(tools::ReplyError::BudgetTooSmall {
                    offset,
                    required,
                    maximum,
                }) => {
                    if budget_retried {
                        return Err(format!("{tool}: the larger reply budget still did not fit"));
                    }
                    retry_budget(&mut arguments, &reply, offset, required, maximum)
                        .map_err(|error| format!("{tool}: {error}"))?;
                    budget_retried = true;
                    continue;
                }
                Some(tools::ReplyError::Other(message)) => {
                    return Err(format!("{tool}: {message}"));
                }
                None => {}
            }
            let wait = match Status::parse(&reply["status"]) {
                Status::Preparing => {
                    if let Some(task) = task {
                        let p = FunctionPage::parse(&reply).preparing.unwrap_or_default();
                        self.emit(Event::Progress {
                            task: format!(
                                "{task}{}",
                                p.stage.map(|s| format!(" ({s})")).unwrap_or_default()
                            ),
                            fraction: p.progress,
                        });
                    }
                    100
                }
                Status::Busy => reply["retry_after_ms"]
                    .as_u64()
                    .unwrap_or(250)
                    .clamp(50, 5_000),
                _ => {
                    if deadline.is_some() {
                        self.write_timed_out.store(false, Ordering::Relaxed);
                    }
                    return Ok(reply);
                }
            };
            std::thread::sleep(Duration::from_millis(wait).min(remaining()));
        }
        Err(format!(
            "{tool}: still preparing or busy after {MAX_RETRIES} attempts"
        ))
    }
}

fn parse_exact_instruction(reply: &Value, address: u64) -> ExactInstructionReply {
    use ExactInstructionReply::{Decoded, Failed, Missing, Unsupported};

    let status = Status::parse(&reply["status"]);
    match status {
        Status::NotFound => return Missing(tools::reply_message(reply, "")),
        Status::Unsupported => return Unsupported(tools::reply_message(reply, "")),
        _ if !status.has_answer() => return Failed(tools::reply_message(reply, status.label())),
        _ => {}
    }

    let Some(rows) = reply
        .get("instructions")
        .or_else(|| reply.get("rows"))
        .and_then(Value::as_array)
    else {
        return Failed("The server reply has no instruction list.".into());
    };
    let row = match rows.as_slice() {
        [] => return Missing(tools::reply_message(reply, "")),
        [row] => row,
        _ => return Failed("The server returned more than one instruction.".into()),
    };
    let Some(instruction) = Instruction::parse(row) else {
        return Failed("The instruction has no valid address.".into());
    };
    if instruction.address != address {
        return Failed(format!("The server returned 0x{:x}.", instruction.address));
    }
    if instruction.size == 0 || instruction.bytes.is_empty() || instruction.text.is_empty() {
        return Failed("The instruction is missing decoded text or original bytes.".into());
    }
    Decoded {
        instruction,
        partial: status == Status::Partial,
    }
}

/// What a panicking read said, as its pane's error.
fn panic_message(panic: &(dyn std::any::Any + Send)) -> String {
    let said = panic
        .downcast_ref::<&str>()
        .map(|message| (*message).to_owned())
        .or_else(|| panic.downcast_ref::<String>().cloned());
    match said {
        Some(message) => format!("The read failed: {message}"),
        None => "The read failed.".into(),
    }
}

fn check_next_offset(offset: usize, next: Option<usize>) -> Result<(), String> {
    if next.is_some_and(|next| next <= offset) {
        return Err(format!("Page did not advance past offset {offset}"));
    }
    Ok(())
}

fn retry_budget(
    arguments: &mut Value,
    reply: &Value,
    offset: Option<u64>,
    required: Option<u64>,
    maximum: u64,
) -> Result<(), String> {
    let requested = arguments["offset"].as_u64().unwrap_or(0);
    let Some(offset) = offset.filter(|offset| *offset == requested) else {
        return Err(format!(
            "Server returned an invalid retry offset for page {requested}"
        ));
    };
    if reply["rows_returned"].as_u64().unwrap_or_default() != 0 {
        return Err("Server returned rows in a reply budget refusal".into());
    }
    let required = required.ok_or_else(|| {
        tools::reply_message(reply, "Server did not provide a required reply size")
    })?;
    let maximum = maximum.min(Decompile::REPLY_BYTES as u64);
    if required > maximum {
        return Err(format!(
            "Record at offset {requested} needs {required} reply bytes (limit {maximum})"
        ));
    }
    let current = arguments["max_reply_bytes"]
        .as_u64()
        .or_else(|| reply["max_reply_bytes"].as_u64())
        .unwrap_or(16_384);
    if required <= current {
        return Err("Server retry did not raise the reply budget".into());
    }
    arguments["offset"] = offset.into();
    arguments["max_reply_bytes"] = required.into();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn edit_deadline_is_shared_across_reads_and_writes() {
        let (worker, _) = Worker::new(|| {});
        let client = Arc::new(McpClient::silent_for_test(Box::new(std::io::sink())));
        *worker.server.lock().unwrap() = Some(client);
        assert!(worker.write_deadline.is_none());
        let mut edit = worker.for_write();
        assert!(edit.write_deadline.unwrap() <= Instant::now() + Duration::from_secs(30));
        edit.write_deadline = Some(Instant::now() + Duration::from_millis(30));
        assert_eq!(edit.for_write().write_deadline, edit.write_deadline);
        for tool in ["annotations", "annotate", "apply_type", "remove_types"] {
            let message = edit.call(tool, json!({}), || true).unwrap_err();
            assert!(message.contains("outcome is unknown"), "{message}");
        }
        assert!(worker.write_timed_out());
        worker.stop_server_in_background();
        assert!(!worker.write_timed_out());
    }

    #[test]
    fn annotation_save_always_completes_after_the_selection_moves() {
        let (worker, events) = Worker::new(|| {});
        let old = 9;
        assert!(!worker.selection_is_current(old));
        for (rename, ok) in [(None, true), (Some("rename".into()), false)] {
            worker.save_annotation(String::new(), 7, old, rename, None, 0);
            let event = events.recv_timeout(Duration::from_secs(3)).unwrap();
            assert!(matches!(event, Event::AnnotationSaved { selection, result }
                if selection == old && result.is_ok() == ok));
        }
    }

    #[test]
    fn thread_start_failures_end_loading_and_allow_retry() {
        use crate::views::hex::{HexSource, Layout, PageKey};
        let (worker, events) = Worker::new(|| {});
        let inject = || worker.fail_next_spawn.store(true, Ordering::SeqCst);
        inject();
        let settings = ServerSettings {
            executable: PathBuf::new(),
            store: PathBuf::new(),
            jobs: None,
            debug: None,
        };
        let generation = worker.open(settings, PathBuf::new());
        assert!(
            matches!(events.try_recv(), Ok(Event::ServerFailed {generation: g, ..}) if generation == g)
        );
        assert!(
            matches!(events.try_recv(), Ok(Event::FunctionsFailed {generation: g, message}) if generation == g && message.contains("injected"))
        );
        inject();
        let selection = worker.select(String::new(), 7, None);
        assert!(
            matches!(events.try_recv(), Ok(Event::DecompileFailed {selection: s,..}) if s == selection)
        );
        assert!(
            matches!(events.try_recv(), Ok(Event::DisassemblyFailed {selection: s,..}) if s == selection)
        );
        inject();
        worker.save_annotation(String::new(), 7, selection, Some("edited".into()), None, 0);
        assert!(
            matches!(events.try_recv(), Ok(Event::AnnotationSaved {selection: s,result:Err(_)}) if s == selection)
        );
        inject();
        let names = worker.read_saved_names(String::new(), None, None);
        assert!(matches!(names.poll(), sync::Poll::Done(Some(Err(_)))));
        inject();
        let (tx, rx) = mpsc::channel();
        let key = PageKey {
            region: 0,
            index: 0,
        };
        worker.read_hex_page(
            &HexSource::File(String::new()),
            &Layout::file(32),
            key,
            1,
            tx,
        );
        let page = rx.try_recv().unwrap();
        assert_eq!(page.key, key);
        assert!(page.result.is_err());
        worker.save_annotation(String::new(), 7, selection, None, None, 0);
        assert!(
            matches!(events.recv_timeout(Duration::from_secs(3)), Ok(Event::AnnotationSaved {selection: s,result:Ok(())}) if s == selection)
        );
    }

    #[test]
    fn list_transaction_pins_the_opened_file_or_its_selected_slice() {
        let file = "1".repeat(64);
        let slice = "2".repeat(64);
        let mut first = json!({
            "status":"partial", "binary_id":slice, "offset":0, "total":2, "next_offset":1,
            "functions":[{"address":"0x1000"}],
        });
        assert!(FunctionPage::checked(&first, &file, 0, None, None).is_err());
        first["image_selection"] = json!({
            "container":"universal_macho", "selected_by":"default",
            "container_binary_id": file, "binary_id":slice,
        });
        let page = FunctionPage::checked(&first, &file, 0, None, None).unwrap();
        assert_eq!(page.binary_id.as_deref(), Some(slice.as_str()));
        let mut last = json!({
            "status":"partial", "binary_id":slice, "offset":1, "total":2,
            "functions":[{"address":"0x1100"}],
        });
        let checked =
            |reply: &Value| FunctionPage::checked(reply, &slice, 1, Some(2), Some(0x1000));
        assert!(checked(&last).unwrap().next_offset.is_none());
        for (key, invalid) in [
            ("binary_id", json!(file)),
            ("offset", json!(0)),
            ("total", json!(3)),
            ("functions", json!([{"address":"0x1000"}])),
            ("next_offset", json!(2)),
        ] {
            let mut wrong = last.clone();
            wrong[key] = invalid;
            assert!(checked(&wrong).is_err(), "{wrong}");
        }
        last["binary_id"] = json!(file);
        last["image_selection"] = json!({"container_binary_id":slice,"binary_id":file});
        assert!(checked(&last).is_err());
    }

    #[test]
    fn malformed_pages_never_publish_a_partial_set_of_rows() {
        let id = "a".repeat(64);
        let page = json!({
            "status":"complete", "resolved_input":{"binary_id":id}, "offset":0, "total":2,
            "functions":[{"address":"0x1000"},{"address":"0x1100"}],
        });
        assert_eq!(
            FunctionPage::checked(&page, &id, 0, None, None)
                .unwrap()
                .rows
                .len(),
            2
        );
        for (key, invalid) in [
            ("status", Value::Null),
            ("offset", json!("0")),
            ("total", Value::Null),
            ("functions", Value::Null),
            ("functions", json!([])),
            (
                "functions",
                json!([{"address":"0x1000"},{"address":"invalid"}]),
            ),
            (
                "functions",
                json!([{"address":"0x1100"},{"address":"0x1100"}]),
            ),
            ("next_offset", json!(0)),
            ("next_offset", json!("invalid")),
            ("total", json!(3)),
        ] {
            let mut wrong = page.clone();
            wrong[key] = invalid;
            assert!(
                FunctionPage::checked(&wrong, &id, 0, None, None).is_err(),
                "{wrong}"
            );
            assert!(FunctionPage::parse(&wrong).rows.is_empty());
        }
    }

    #[test]
    fn exact_instruction_requires_a_valid_row_at_the_requested_address() {
        let answer = |address| {
            json!({
                "status": "complete",
                "instructions": [{"address": address, "bytes": "4889d8", "instruction": "mov rax,rbx"}],
            })
        };
        assert!(matches!(
            parse_exact_instruction(&answer("0x22"), 0x22),
            ExactInstructionReply::Decoded { instruction, partial: false }
                if instruction.address == 0x22 && instruction.size == 3 && instruction.bytes == "4889d8"
        ));
        assert!(matches!(
            parse_exact_instruction(&answer("0x20"), 0x22),
            ExactInstructionReply::Failed(message) if message.contains("0x20")
        ));
        assert!(matches!(
            parse_exact_instruction(
                &json!({"status": "complete", "instructions": [{"address": "0x22"}]}),
                0x22
            ),
            ExactInstructionReply::Failed(_)
        ));
    }

    #[test]
    fn exact_instruction_distinguishes_missing_unsupported_and_failed() {
        let parse = |reply| parse_exact_instruction(&reply, 0x22);
        assert_eq!(
            parse(
                json!({"status": "partial", "instructions": [], "message": "No file-backed bytes"})
            ),
            ExactInstructionReply::Missing("No file-backed bytes".into())
        );
        assert_eq!(
            parse(json!({"status": "unsupported", "message": "No decoder"})),
            ExactInstructionReply::Unsupported("No decoder".into())
        );
        assert_eq!(
            parse(json!({"status": "failed", "message": "Read failed"})),
            ExactInstructionReply::Failed("Read failed".into())
        );
    }

    #[test]
    fn a_document_read_that_panics_answers_with_a_failure() {
        let (worker, events) = Worker::new(|| {});
        let wait = || events.recv_timeout(Duration::from_secs(10)).unwrap();
        worker.panic_next_document();
        worker.load_graph("a".repeat(64), 0x1000, "g1".into(), 0);
        match wait() {
            Event::Graph {
                selection: 0,
                result: Err(message),
            } => assert_eq!(message, "The read failed: injected document fault"),
            other => panic!("{other:?}"),
        }
        // Only the one read was hit: the next fails plainly (no server).
        worker.load_semantic("a".repeat(64), 0x1000, "d1".into(), 0, SemanticKind::Ssa);
        match wait() {
            Event::Semantic {
                kind: SemanticKind::Ssa,
                result: Err(message),
                ..
            } => assert!(!message.contains("injected"), "{message}"),
            other => panic!("{other:?}"),
        }
        worker.panic_next_document();
        let request = ExactInstructionRequest {
            generation: 0,
            selection: 0,
            request: 7,
            address: 0x1004,
        };
        worker.load_exact_instruction("a".repeat(64), request);
        match wait() {
            Event::ExactInstruction {
                request: answered,
                reply: ExactInstructionReply::Failed(message),
            } => {
                assert_eq!(answered, request);
                assert!(message.contains("injected"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_document_job_answers_once_and_stale_ones_stay_silent() {
        let (worker, events) = Worker::new(|| {});
        let failed = |message| Event::Log(format!("failed: {message}"));
        worker.spawn_document("test-panic", failed, |_| {
            panic!("{}", String::from("lost"));
        });
        match events.recv_timeout(Duration::from_secs(10)).unwrap() {
            Event::Log(line) => assert_eq!(line, "failed: The read failed: lost"),
            other => panic!("{other:?}"),
        }
        worker.spawn_document("test-stale", failed, |_| None);
        worker.spawn_document("test-answer", failed, |_| Some(Event::Log("done".into())));
        match events.recv_timeout(Duration::from_secs(10)).unwrap() {
            Event::Log(line) => assert_eq!(line, "done"),
            other => panic!("{other:?}"),
        }
        assert!(events.recv_timeout(Duration::from_millis(100)).is_err());
    }

    #[test]
    fn raise_budget_only_for_the_requested_record() {
        let mut args = json!({"offset": 229, "max_reply_bytes": 16_384, "limit": 16});
        let refusal = json!({"rows_returned": 0});
        assert!(retry_budget(&mut args, &refusal, Some(230), Some(38_085), 1_572_864).is_err());
        assert!(retry_budget(&mut args, &refusal, Some(229), Some(1_572_865), 1_572_864).is_err());
        assert!(retry_budget(&mut args, &refusal, Some(229), None, 1_572_864).is_err());
        retry_budget(&mut args, &refusal, Some(229), Some(38_085), 1_572_864).unwrap();
        assert_eq!(args["offset"], 229);
        assert_eq!(args["max_reply_bytes"], 38_085);
        assert_eq!(args["limit"], 16);
        assert!(retry_budget(&mut args, &refusal, Some(229), Some(38_085), 1_572_864).is_err());
    }
}
