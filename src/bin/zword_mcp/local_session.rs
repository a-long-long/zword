//! Owner-confined discovery and MCP attachment for a writable stdio server.

use anyhow::{Context, Result, bail, ensure};
use rmcp::schemars::{self, JsonSchema};
use rmcp::{
    RoleServer, ServiceExt,
    model::{CallToolResult, CustomNotification, ServerNotification},
    service::Peer,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::{BTreeMap, HashSet, VecDeque},
    fs::{self, File},
    future::Future,
    io::{self, Write},
    path::{Component, Path, PathBuf},
    sync::{
        Arc, Mutex, Weak,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, SystemTime},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::mpsc,
    task::{JoinHandle, JoinSet},
    time::timeout,
};

const AUTH_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_LOCAL_CLIENTS: usize = 15;
const SESSION_ID_LEN: usize = 24;
const TOKEN_LEN: usize = 64;
const STALE_GRACE: Duration = Duration::from_secs(60);
const PREFACE: &[u8] = b"ZWORD-SESSION-1 ";
const MAX_OPEN_BINARIES: usize = 64;
/// File names of imported binaries a session remembers.
const MAX_SOURCE_NAMES: usize = 256;
/// Bytes of a file name `session_info` reports.
const MAX_SOURCE_NAME_BYTES: usize = 255;
const EVENT_QUEUE: usize = 32;
const INITIALIZE_TIMEOUT: Duration = Duration::from_secs(10);

pub(super) const FOCUS_URI: &str = "zword://session/focus";

/// The step of starting the private local session that failed.
#[derive(Debug, Clone, Copy)]
pub(super) struct Stage(pub &'static str);

impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "local session start: {}", self.0)
    }
}

/// A start refused by a check of this module rather than by the system.
#[derive(Debug)]
pub(super) struct Refused {
    code: &'static str,
    message: &'static str,
}

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message)
    }
}

impl std::error::Error for Refused {}

/// The socket path is longer than the platform's `sun_path` holds.
#[derive(Debug)]
pub(super) struct SocketPathTooLong {
    pub bytes: usize,
    /// Bytes `sun_path` holds, its terminating NUL included.
    pub limit: usize,
}

impl std::fmt::Display for SocketPathTooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the local socket path is {} bytes; this system allows at most {}",
            self.bytes,
            self.limit - 1
        )
    }
}

impl std::error::Error for SocketPathTooLong {}

/// Bytes of the error text a start failure reports.
const MAX_FAILURE_DETAIL_BYTES: usize = 512;

/// Why the private local session did not start, as `session_info` and the
/// other session tools report it: a closed `code`, the `stage` that failed,
/// the OS error number when the system refused, and the error text
/// (bounded). Paths are not included.
pub(super) fn start_failure(error: &anyhow::Error) -> Value {
    let stage = error
        .downcast_ref::<Stage>()
        .map_or("unknown", |stage| stage.0);
    let mut failure = json!({"stage": stage});
    let too_long = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<SocketPathTooLong>());
    let refused = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<Refused>());
    let io = error
        .chain()
        .find_map(|cause| cause.downcast_ref::<io::Error>());
    let (code, message) = if let Some(too_long) = too_long {
        failure["path_bytes"] = json!(too_long.bytes);
        failure["limit_bytes"] = json!(too_long.limit - 1);
        (
            "socket_path_too_long",
            "The session socket path is longer than this system allows. Set ZWORD_STATE_DIR to a shorter directory.",
        )
    } else if let Some(refused) = refused {
        (refused.code, refused.message)
    } else if stage == "state_directory" {
        (
            "no_state_directory",
            "No per-user state directory is available. Set ZWORD_STATE_DIR.",
        )
    } else if let Some(io) = io {
        if let Some(errno) = io.raw_os_error() {
            failure["os_error"] = json!(errno);
        }
        match io.kind() {
            io::ErrorKind::PermissionDenied => (
                "permission_denied",
                "The system denied access to the session directory or socket.",
            ),
            io::ErrorKind::AddrInUse => (
                "address_in_use",
                "The session socket address is already in use.",
            ),
            io::ErrorKind::NotFound => (
                "not_found",
                "A directory of the session path does not exist.",
            ),
            io::ErrorKind::ReadOnlyFilesystem => (
                "read_only_filesystem",
                "The state directory is on a read-only file system.",
            ),
            io::ErrorKind::StorageFull => ("no_space", "The state directory's disk is full."),
            io::ErrorKind::AlreadyExists => (
                "already_exists",
                "A session file of the same name already exists.",
            ),
            _ => ("io_error", "The system refused a file operation."),
        }
    } else {
        ("failed", "The private local session could not start.")
    };
    // Context frames and even custom io::Error payloads can contain local
    // paths. Only render typed, path-free details for attached clients.
    let mut detail = if let Some(too_long) = too_long {
        too_long.to_string()
    } else if let Some(io) = io {
        io.kind().to_string()
    } else {
        message.to_owned()
    };
    if detail.len() > MAX_FAILURE_DETAIL_BYTES {
        let mut end = MAX_FAILURE_DETAIL_BYTES;
        while !detail.is_char_boundary(end) {
            end -= 1;
        }
        detail.truncate(end);
    }
    failure["code"] = json!(code);
    failure["message"] = json!(message);
    failure["detail"] = json!(detail);
    failure
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "snake_case")]
pub(super) enum Role {
    Agent,
    Gui,
}

#[derive(Clone, Serialize)]
pub(super) struct Client {
    pub client_id: u64,
    pub name: String,
    pub role: Role,
}

/// A pane of the GUI. Append only: the position of a variant is its bit in
/// a GUI's declared view set.
#[derive(Clone, Copy, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum View {
    Details,
    #[serde(alias = "decompile")]
    Pseudocode,
    Disassembly,
    #[serde(alias = "xrefs")]
    References,
    Strings,
    Hex,
    Graph,
    Ir,
    Ssa,
    Hir,
    Functions,
    /// The binary-wide panes (0.2.2). A GUI receives a navigation to one
    /// only when it declared the view at initialize.
    Overview,
    Search,
    Bookmarks,
}

/// The experimental client capability a GUI declares its views in:
/// `{"zword/session": {"views": ["overview", ...]}}`.
pub(super) const SESSION_CAPABILITY: &str = "zword/session";
/// Declared view names read from one initialize.
const MAX_DECLARED_VIEWS: usize = 64;
/// Bytes of an unknown view name echoed back.
const MAX_SHOWN_VIEW_BYTES: usize = 64;

impl View {
    const ALL: [Self; 14] = [
        Self::Details,
        Self::Pseudocode,
        Self::Disassembly,
        Self::References,
        Self::Strings,
        Self::Hex,
        Self::Graph,
        Self::Ir,
        Self::Ssa,
        Self::Hir,
        Self::Functions,
        Self::Overview,
        Self::Search,
        Self::Bookmarks,
    ];

    /// The views of session protocol 1, which every GUI shows.
    const ORIGINAL: u32 = (1 << 11) - 1;

    fn bit(self) -> u32 {
        1 << self as u32
    }

    fn name(self) -> &'static str {
        match self {
            Self::Details => "details",
            Self::Pseudocode => "pseudocode",
            Self::Disassembly => "disassembly",
            Self::References => "references",
            Self::Strings => "strings",
            Self::Hex => "hex",
            Self::Graph => "graph",
            Self::Ir => "ir",
            Self::Ssa => "ssa",
            Self::Hir => "hir",
            Self::Functions => "functions",
            Self::Overview => "overview",
            Self::Search => "search",
            Self::Bookmarks => "bookmarks",
        }
    }

    /// A view by its name or alias; None for a name this engine does not
    /// know.
    fn named(name: &str) -> Option<Self> {
        use serde::de::{IntoDeserializer, value::Error};
        Self::deserialize(IntoDeserializer::<Error>::into_deserializer(name)).ok()
    }

    fn names(set: u32) -> Vec<&'static str> {
        Self::ALL
            .into_iter()
            .filter(|view| set & view.bit() != 0)
            .map(Self::name)
            .collect()
    }
}

/// The view set a client declared in its initialize capabilities, always
/// with the original views. Names this engine does not know are ignored:
/// a newer GUI may show more.
fn declared_views(capabilities: Option<&rmcp::model::ClientCapabilities>) -> u32 {
    let declared = capabilities
        .and_then(|capabilities| capabilities.experimental.as_ref())
        .and_then(|experimental| experimental.get(SESSION_CAPABILITY))
        .and_then(|session| session.get("views"))
        .and_then(Value::as_array);
    declared
        .into_iter()
        .flatten()
        .take(MAX_DECLARED_VIEWS)
        .filter_map(Value::as_str)
        .filter_map(View::named)
        .fold(View::ORIGINAL, |set, view| set | view.bit())
}

/// A view as a peer sent it. A name this engine does not know is kept as
/// sent and answered with status unsupported; it is never mapped to another
/// view.
#[derive(Clone, Debug, Eq, PartialEq)]
enum RequestedView {
    Known(View),
    Unknown(String),
}

impl RequestedView {
    fn known(&self) -> Option<View> {
        match self {
            Self::Known(view) => Some(*view),
            Self::Unknown(_) => None,
        }
    }
}

impl<'de> Deserialize<'de> for RequestedView {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Ok(View::named(&name).map_or(Self::Unknown(name), Self::Known))
    }
}

impl Serialize for RequestedView {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Known(view) => view.serialize(serializer),
            Self::Unknown(name) => serializer.serialize_str(name),
        }
    }
}

impl JsonSchema for RequestedView {
    fn schema_name() -> Cow<'static, str> {
        View::schema_name()
    }

    fn inline_schema() -> bool {
        View::inline_schema()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        View::json_schema(generator)
    }
}

/// A view name this engine does not know, from a newer peer.
#[derive(Debug)]
pub(super) struct UnsupportedView(String);

impl std::fmt::Display for UnsupportedView {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "view {:?} is not one this engine knows", self.shown())
    }
}

impl std::error::Error for UnsupportedView {}

impl UnsupportedView {
    fn shown(&self) -> String {
        let mut shown: String = self.0.chars().filter(|c| !c.is_control()).collect();
        if shown.len() > MAX_SHOWN_VIEW_BYTES {
            let mut end = MAX_SHOWN_VIEW_BYTES;
            while !shown.is_char_boundary(end) {
                end -= 1;
            }
            shown.truncate(end);
        }
        shown
    }

    /// The tool answer: nothing was changed or sent.
    pub fn reply(&self) -> Value {
        json!({
            "status": "unsupported",
            "view": self.shown(),
            "supported_views": View::names(u32::MAX),
            "message": "This engine does not know this view, so nothing was changed or sent. Use one of supported_views, or omit view.",
        })
    }
}

fn check_view(view: Option<&RequestedView>) -> Result<()> {
    match view {
        Some(RequestedView::Unknown(name)) => Err(UnsupportedView(name.clone()).into()),
        _ => Ok(()),
    }
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Lines {
    /// First pseudocode line (zero-based).
    start: u32,
    /// First line after the selection.
    end: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct Bytes {
    address: String,
    length: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, JsonSchema, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Focus {
    pub binary_id: String,
    address: Option<String>,
    lines: Option<Lines>,
    bytes: Option<Bytes>,
    view: Option<RequestedView>,
}

#[derive(Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub(super) struct SetFocusRequest {
    /// Current GUI selection, or null to clear it.
    pub focus: Option<Focus>,
}

#[derive(Clone, Debug, Deserialize, JsonSchema, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Navigation {
    /// SHA-256 binary ID of a binary already in this store.
    pub binary_id: String,
    /// Virtual address in hexadecimal.
    address: Option<String>,
    lines: Option<Lines>,
    view: Option<RequestedView>,
    /// A short plain-text note to show with the destination.
    note: Option<String>,
}

fn validate_location(
    binary_id: &mut String,
    address: &mut Option<String>,
    lines: Option<&Lines>,
) -> Result<()> {
    *binary_id = super::normalize_id(binary_id)?;
    if let Some(address) = address {
        *address = format!("0x{:x}", super::parse_address(address)?);
    }
    if let Some(lines) = lines {
        ensure!(
            lines.end > lines.start && lines.end - lines.start <= 4096,
            "lines must be a nonempty half-open range of at most 4096 lines"
        );
    }
    Ok(())
}

impl Focus {
    pub fn validate(&mut self) -> Result<()> {
        check_view(self.view.as_ref())?;
        validate_location(&mut self.binary_id, &mut self.address, self.lines.as_ref())?;
        if let Some(bytes) = &mut self.bytes {
            let address = super::parse_address(&bytes.address)?;
            ensure!(
                (1..=1_048_576).contains(&bytes.length)
                    && address.checked_add(u64::from(bytes.length) - 1).is_some(),
                "invalid byte selection"
            );
            bytes.address = format!("0x{address:x}");
        }
        Ok(())
    }
}

impl Navigation {
    pub fn validate(&mut self) -> Result<()> {
        check_view(self.view.as_ref())?;
        validate_location(&mut self.binary_id, &mut self.address, self.lines.as_ref())?;
        ensure!(
            self.note.as_ref().is_none_or(|note| note.len() <= 2048),
            "note must be at most 2048 UTF-8 bytes"
        );
        Ok(())
    }
}

#[derive(Clone)]
struct Event(&'static str, Value);

struct ReadyClient {
    client: Client,
    send: mpsc::Sender<Event>,
    /// The views a GUI shows (bits of [`View`]).
    views: u32,
}

impl ReadyClient {
    fn shows(&self, target: &Navigation) -> bool {
        shows(self.views, target)
    }
}

fn shows(views: u32, target: &Navigation) -> bool {
    target
        .view
        .as_ref()
        .and_then(RequestedView::known)
        .is_none_or(|view| views & view.bit() != 0)
}

#[derive(Default)]
struct Members {
    clients: BTreeMap<u64, ReadyClient>,
    open_binaries: VecDeque<String>,
    focus: Option<(u64, Focus)>,
    pending_navigation: Option<Navigation>,
    index_watches: HashSet<String>,
    /// File names of binaries imported by path through this session, by
    /// binary ID, at most [`MAX_SOURCE_NAMES`].
    source_names: BTreeMap<String, String>,
    /// The first binary imported by path and its file name: the file the
    /// session was opened from.
    first_source: Option<(String, String)>,
}

impl Members {
    fn note_binary(&mut self, binary_id: &str) -> bool {
        if self.open_binaries.iter().any(|id| id == binary_id) {
            return false;
        }
        if self.open_binaries.len() == MAX_OPEN_BINARIES {
            self.open_binaries.pop_back();
        }
        self.open_binaries.push_front(binary_id.to_owned());
        true
    }

    fn note_source(&mut self, binary_id: &str, name: String) {
        if self.first_source.is_none() {
            self.first_source = Some((binary_id.to_owned(), name.clone()));
        }
        if self.source_names.len() < MAX_SOURCE_NAMES || self.source_names.contains_key(binary_id) {
            self.source_names.insert(binary_id.to_owned(), name);
        }
    }

    fn broadcast(&self, event: Event) {
        for client in self.clients.values() {
            let _ = client.send.try_send(event.clone());
        }
    }
}

pub(super) struct Session {
    registry: Registry,
    next_client_id: AtomicU64,
    members: Mutex<Members>,
    /// Attached clients whose connection is being served.
    attached: AtomicUsize,
}

/// One attached connection being served (see [`Session::attached`]).
struct Attached(Arc<Session>);

impl Attached {
    fn new(session: &Arc<Session>) -> Self {
        session.attached.fetch_add(1, Ordering::SeqCst);
        Self(session.clone())
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        self.0.attached.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Session {
    pub fn start(state_dir: &Path, service: &super::Zword) -> Result<(Arc<Self>, AttachTask)> {
        let (registry, listener, token) = Registry::open(state_dir)?;
        let session = Arc::new(Self {
            registry,
            next_client_id: AtomicU64::new(1),
            members: Mutex::default(),
            attached: AtomicUsize::new(0),
        });
        let shared = session.clone();
        let service = service.clone();
        let listener = listener.run(
            token,
            session.registry.files.root.clone(),
            move |stream, role| {
                let mut service = service.clone();
                if role == Role::Gui
                    && let Some(full) = &service.full_tool_router
                {
                    // Compact already authorizes these routes through its
                    // gateways. The GUI uses the same tools directly.
                    service.tool_router = full.clone();
                }
                let client = shared.connection(Some(role));
                service.local_client = Some(client.clone());
                let attached = Attached::new(&shared);
                async move {
                    let _attached = attached;
                    let initialize = service.serve(tokio::io::split(stream));
                    if let Ok(Ok(running)) = timeout(INITIALIZE_TIMEOUT, initialize).await {
                        client.initialized(running.peer().clone());
                        let _ = running.waiting().await;
                    }
                }
            },
        );
        Ok((session, listener))
    }

    pub fn connection(self: &Arc<Self>, role: Option<Role>) -> Arc<Connection> {
        Arc::new(Connection {
            session: self.clone(),
            id: self.next_client_id.fetch_add(1, Ordering::Relaxed),
            fixed_role: role,
            inferred_stdio_gui: AtomicBool::new(false),
            ready: AtomicBool::new(false),
        })
    }

    fn members(&self) -> std::sync::MutexGuard<'_, Members> {
        self.members
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn refresh(&self, members: &Members) {
        self.registry.update(
            members
                .clients
                .values()
                .map(|client| client.client.clone())
                .collect(),
            members.open_binaries.iter().cloned().collect(),
        );
    }

    pub fn id(&self) -> &str {
        self.registry.id()
    }

    /// Owner-local clients attached to this session now (the stdio client
    /// that started it is not one).
    pub fn attached(&self) -> usize {
        self.attached.load(Ordering::SeqCst)
    }

    pub fn info(&self) -> Value {
        let members = self.members();
        let clients: Vec<_> = members
            .clients
            .values()
            .map(|client| &client.client)
            .collect();
        let gui_views = members
            .clients
            .values()
            .filter(|client| client.client.role == Role::Gui)
            .fold(0, |set, client| set | client.views);
        let mut info = json!({
            "status": "complete",
            "session_id": self.id(),
            "clients": clients,
            "open_binaries": members.open_binaries,
            "gui_attached": clients.iter().any(|client| client.role == Role::Gui),
            "focus": members.focus.as_ref().map(|(_, focus)| focus),
            "supported_views": View::names(u32::MAX),
        });
        if gui_views != 0 {
            info["gui_views"] = json!(View::names(gui_views));
        }
        // Only a session that imported a file by path names it, so other
        // answers keep their bytes.
        if let Some((binary_id, name)) = &members.first_source {
            info["source_name"] = json!(name);
            info["source_binary_id"] = json!(binary_id);
        }
        let named: BTreeMap<&str, &str> = members
            .open_binaries
            .iter()
            .filter_map(|id| Some((id.as_str(), members.source_names.get(id)?.as_str())))
            .collect();
        if !named.is_empty() {
            info["source_names"] = json!(named);
        }
        info
    }

    pub fn focus(&self) -> Value {
        let members = self.members();
        json!({
            "session_id": self.id(),
            "focus": members.focus.as_ref().map(|(_, focus)| focus),
        })
    }

    pub fn note_binary(&self, binary_id: &str) {
        let mut members = self.members();
        if members.note_binary(binary_id) {
            self.refresh(&members);
        }
    }

    pub fn navigate(&self, target: Navigation) -> Value {
        let mut members = self.members();
        if members.note_binary(&target.binary_id) {
            self.refresh(&members);
        }
        // Prefer the GUI that last reported focus, then the most recent
        // ready GUI. Each request has only one navigation destination.
        let focused = members.focus.as_ref().map(|(id, _)| *id);
        let event = Event("notifications/zword/navigate", json!(target));
        let ready = members
            .clients
            .values()
            .rev()
            .filter(|client| client.client.role == Role::Gui);
        let mut has_gui = false;
        let mut can_show = false;
        let mut gui_views = 0;
        for client in ready
            .clone()
            .filter(|client| Some(client.client.client_id) == focused)
            .chain(ready.filter(|client| Some(client.client.client_id) != focused))
        {
            has_gui = true;
            gui_views |= client.views;
            // A GUI that did not declare the view would drop the
            // destination; it is not sent there.
            if !client.shows(&target) {
                continue;
            }
            can_show = true;
            if client.send.try_send(event.clone()).is_ok() {
                members.pending_navigation = None;
                return json!({"status": "navigating", "session_id": self.id()});
            }
        }
        if can_show {
            return json!({"status": "busy", "session_id": self.id()});
        }
        if has_gui {
            return json!({
                "status": "unsupported",
                "session_id": self.id(),
                "view": target.view,
                "gui_views": View::names(gui_views),
                "message": "No attached GUI declares this view, so nothing was sent. Choose one of gui_views, or omit view.",
            });
        }
        members.pending_navigation = Some(target);
        json!({
            "status": "launch_required",
            "session_id": self.id(),
            "command": {"program": "zword-gui", "args": ["--attach", self.id()]},
        })
    }

    pub fn notify(&self, method: &'static str, params: Value) {
        self.members().broadcast(Event(method, params));
    }
}

/// The file name of a path a tool call imported, as `session_info`
/// reports it in `source_name`: the last component of the path the client
/// gave (with `!` and the member for a container `image`), without control
/// characters, at most [`MAX_SOURCE_NAME_BYTES`]. The client named it; it
/// is not read from the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Source(String);

impl Source {
    pub fn of(path: &str, image: Option<&str>) -> Option<Self> {
        let file = Path::new(path).file_name()?.to_string_lossy();
        let mut name: String = match image {
            Some(image) => format!("{file}!{image}"),
            None => file.into_owned(),
        }
        .chars()
        .filter(|ch| !ch.is_control())
        .collect();
        if name.len() > MAX_SOURCE_NAME_BYTES {
            let mut end = MAX_SOURCE_NAME_BYTES;
            while !name.is_char_boundary(end) {
                end -= 1;
            }
            name.truncate(end);
        }
        (!name.trim().is_empty()).then_some(Self(name))
    }
}

pub(super) struct Connection {
    pub session: Arc<Session>,
    pub id: u64,
    fixed_role: Option<Role>,
    inferred_stdio_gui: AtomicBool,
    ready: AtomicBool,
}

impl Connection {
    pub fn role(&self) -> Role {
        self.fixed_role.unwrap_or_else(|| {
            if self.inferred_stdio_gui.load(Ordering::Acquire) {
                Role::Gui
            } else {
                Role::Agent
            }
        })
    }

    pub fn observe_tool(
        &self,
        name: &str,
        result: &CallToolResult,
        handled_in_worker: bool,
        service: &super::Zword,
        source: Option<&Source>,
    ) {
        if let Some(source) = source
            && result.is_error != Some(true)
            && let Some(value) = reply_data(result)
            && let Some(binary_id) = value["binary_id"]
                .as_str()
                .or_else(|| value["input"]["binary_id"].as_str())
                .and_then(|id| super::normalize_id(id).ok())
        {
            self.session
                .members()
                .note_source(&binary_id, source.0.clone());
        }
        let writes_annotations = matches!(
            name,
            "annotate" | "define_function" | "import_annotations" | "interop_import"
        );
        if result.is_error == Some(true)
            || !(writes_annotations
                || matches!(name, "import_artifact" | "prepare_binary" | "start_sweep"))
        {
            return;
        }
        let Some(value) = reply_data(result) else {
            return;
        };
        let binary_id = value["binary_id"]
            .as_str()
            .or_else(|| value["input"]["binary_id"].as_str());
        let Some(binary_id) = binary_id.and_then(|id| super::normalize_id(id).ok()) else {
            return;
        };
        self.session.note_binary(&binary_id);
        if name == "start_sweep"
            && handled_in_worker
            && value["already_running"] != true
            && let Some(sweep_id) = value["sweep_id"].as_str()
        {
            watch_sweep(
                Some(Arc::downgrade(&self.session)),
                SweepJobSource::Isolated {
                    compact: service.full_tool_router.is_some(),
                },
                &binary_id,
                sweep_id,
                &tokio::runtime::Handle::current(),
            );
        }
        if name == "prepare_binary" {
            let progress = index_progress(&binary_id, &value);
            self.session
                .notify("notifications/zword/analysis_progress", progress);
            if value["status"] == "preparing" {
                watch_index(&self.session, service, binary_id.clone());
            }
        }
        if writes_annotations
            && value["status"] == "applied"
            && let Some(revision) = value["revision"].as_u64()
        {
            self.session.notify(
                "notifications/zword/annotation_changed",
                json!({
                    "binary_id": binary_id,
                    "revision": revision,
                    "client_id": self.id,
                "role": self.role(),
                }),
            );
        }
    }

    pub fn initialized(&self, peer: Peer<RoleServer>) {
        if self.ready.load(Ordering::Acquire) {
            return;
        }
        let mut members = self.session.members();
        if members.clients.contains_key(&self.id) {
            return;
        }
        let info = peer.peer_info();
        if self.fixed_role.is_none() {
            // Only the process that owns stdio can use the legacy GUI identity.
            // Locally attached clients already declared a role on the private IPC.
            let gui = info
                .as_ref()
                .is_some_and(|info| info.client_info.name == "zword-gui");
            self.inferred_stdio_gui.store(gui, Ordering::Release);
        }
        let role = self.role();
        let views = declared_views(info.as_ref().map(|info| &info.capabilities));
        let name = info.map_or_else(String::new, |info| {
            info.client_info
                .name
                .chars()
                .filter(|c| !c.is_control())
                .take(96)
                .collect()
        });
        let (send, mut receive) = mpsc::channel(EVENT_QUEUE);
        // A destination this GUI did not declare stays pending for one that
        // does.
        if role == Role::Gui
            && members
                .pending_navigation
                .as_ref()
                .is_some_and(|target| shows(views, target))
            && let Some(target) = members.pending_navigation.take()
        {
            let _ = send.try_send(Event("notifications/zword/navigate", json!(target)));
        }
        members.clients.insert(
            self.id,
            ReadyClient {
                client: Client {
                    client_id: self.id,
                    name,
                    role,
                },
                send,
                views: if role == Role::Gui { views } else { 0 },
            },
        );
        self.session.refresh(&members);
        self.ready.store(true, Ordering::Release);
        drop(members);
        tokio::spawn(async move {
            while let Some(Event(method, params)) = receive.recv().await {
                let notification = ServerNotification::CustomNotification(CustomNotification::new(
                    method,
                    Some(params),
                ));
                if peer.send_notification(notification).await.is_err() {
                    break;
                }
            }
        });
    }

    pub fn set_focus(&self, focus: Option<Focus>) -> Result<()> {
        ensure!(
            self.role() == Role::Gui,
            "only a GUI client can update session focus"
        );
        let mut members = self.session.members();
        ensure!(
            members.clients.contains_key(&self.id),
            "the GUI is not initialized"
        );
        if let Some(focus) = &focus {
            if members.note_binary(&focus.binary_id) {
                self.session.refresh(&members);
            }
        } else if members.focus.as_ref().is_none_or(|(id, _)| *id != self.id) {
            return Ok(());
        }
        let focus = focus.map(|focus| (self.id, focus));
        if members.focus != focus {
            members.focus = focus;
            members.broadcast(Event(
                "notifications/zword/selection_changed",
                json!({
                    "client_id": self.id,
                    "focus": members.focus.as_ref().map(|(_, focus)| focus),
                }),
            ));
        }
        Ok(())
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        let mut members = self.session.members();
        if members.clients.remove(&self.id).is_some() {
            if members.focus.as_ref().is_some_and(|(id, _)| *id == self.id) {
                members.focus = None;
                members.broadcast(Event(
                    "notifications/zword/selection_changed",
                    json!({
                        "client_id": self.id,
                        "focus": null,
                    }),
                ));
            }
            self.session.refresh(&members);
        }
    }
}

fn reply_data(result: &CallToolResult) -> Option<Cow<'_, Value>> {
    if let Some(value) = &result.structured_content {
        return Some(Cow::Borrowed(value));
    }
    let block = result.content.first()?.as_text()?;
    serde_json::from_str::<Value>(&block.text)
        .ok()
        .map(Cow::Owned)
}

fn index_progress(binary_id: &str, source: &Value) -> Value {
    json!({
        "kind": "index",
        "binary_id": binary_id,
        "status": source["status"],
        "progress": source.get("progress").unwrap_or(&source["background"]["progress"]),
    })
}

fn watch_index(session: &Arc<Session>, service: &super::Zword, binary_id: String) {
    let mut members = session.members();
    if members.index_watches.len() >= MAX_LOCAL_CLIENTS
        || !members.index_watches.insert(binary_id.clone())
    {
        return;
    }
    drop(members);
    let session = Arc::downgrade(session);
    let mut service = service.clone();
    service.local_client = None;
    tokio::spawn(async move {
        let mut last = Value::Null;
        for _ in 0..1500 {
            tokio::time::sleep(Duration::from_millis(400)).await;
            if session.strong_count() == 0 {
                break;
            }
            let response = service
                .preparation_status(super::Parameters(super::PreparationStatusRequest {
                    binary_id: binary_id.clone(),
                    budget_ms: None,
                }))
                .await;
            let Some(session) = session.upgrade() else {
                break;
            };
            let Some(value) = reply_data(&response) else {
                break;
            };
            let progress = index_progress(&binary_id, &value);
            if progress != last {
                session.notify("notifications/zword/analysis_progress", progress.clone());
                last = progress;
            }
            if value["status"] != "preparing" {
                break;
            }
        }
        if let Some(session) = session.upgrade() {
            session.members().index_watches.remove(&binary_id);
        }
    });
}

pub(super) enum SweepJobSource {
    InProcess(Arc<super::SweepJob>),
    Isolated { compact: bool },
}

pub(super) fn watch_sweep(
    session: Option<Weak<Session>>,
    job: SweepJobSource,
    binary_id: &str,
    sweep_id: &str,
    handle: &tokio::runtime::Handle,
) {
    let Some(session) = session else {
        return;
    };
    let (binary_id, sweep_id) = (binary_id.to_owned(), sweep_id.to_owned());
    handle.spawn(async move {
        let mut last = Value::Null;
        let mut missing = 0;
        loop {
            if session.strong_count() == 0 {
                break;
            }
            let described = match &job {
                SweepJobSource::InProcess(job) => Some(job.describe(&binary_id, &sweep_id)),
                SweepJobSource::Isolated { compact } => {
                    super::isolation_glue::local_sweep_status(&binary_id, &sweep_id, *compact)
                        .await
                        .and_then(|reply| reply_data(&reply).map(Cow::into_owned))
                }
            };
            let Some(session) = session.upgrade() else {
                break;
            };
            if let Some(described) = described
                && let Some(status) = described["status"].as_str()
            {
                missing = 0;
                session.note_binary(&binary_id);
                let mut value = json!({"kind": "sweep", "binary_id": binary_id, "sweep_id": sweep_id, "status": status});
                for key in [
                    "pending", "candidate_count", "in_flight", "published", "progress",
                    "stop_reason", "cancel_requested",
                ] {
                    if let Some(field) = described.get(key) {
                        value[key] = field.clone();
                    }
                }
                if let Some(message) = described["message"].as_str() {
                    value["message"] = json!(message.chars().take(512).collect::<String>());
                }
                if status == "finished" {
                    value["candidate_count"] = described["report"]["progress"]["candidate_count"].clone();
                }
                for key in ["complete", "partial", "unsupported", "failed"] {
                    if let Some(count) = described
                        .get(key)
                        .or_else(|| described["report"]["progress"].get(key))
                    {
                        value[key] = count.clone();
                    }
                }
                if value != last {
                    last = value.clone();
                    if let Some(elapsed) = described.get("elapsed_ms") {
                        value["elapsed_ms"] = elapsed.clone();
                    }
                    session.notify("notifications/zword/analysis_progress", value);
                }
                if status != "running" {
                    break;
                }
            } else {
                missing += 1;
                if missing >= 10 {
                    break;
                }
            }
            drop(session);
            tokio::time::sleep(Duration::from_millis(400)).await;
        }
    });
}

#[derive(Serialize)]
struct Record {
    protocol_version: u8,
    session_id: String,
    pid: u32,
    transport: &'static str,
    endpoint: String,
    token_path: PathBuf,
    started_unix_ms: u64,
    clients: Vec<Client>,
    open_binaries: Vec<String>,
}

struct SessionFiles {
    root: PathBuf,
    id: String,
    lock: Option<File>,
    #[cfg(windows)]
    _directory_pin: zword::windows_path_trust::windows_profile::OutputDirectoryPin,
}

impl SessionFiles {
    fn path(&self, extension: &str) -> PathBuf {
        self.root.join(format!("{}.{extension}", self.id))
    }

    fn publish(&self, record: &Record) -> Result<()> {
        let temporary = self.path("tmp");
        let body = serde_json::to_vec(record)?;
        let mut file = create_private(&temporary)?;
        let written = file.write_all(&body);
        drop(file);
        let result = written.and_then(|()| fs::rename(&temporary, self.path("json")));
        if result.is_err() {
            let _ = fs::remove_file(&temporary);
        }
        result.context("publishing the local session registry")
    }
}

impl Drop for SessionFiles {
    fn drop(&mut self) {
        remove_payload(&self.root, &self.id);
        self.lock.take();
        let _ = fs::remove_file(self.path("lck"));
    }
}

struct Registry {
    files: SessionFiles,
    record: Mutex<Record>,
}

impl Registry {
    pub fn open(state_dir: &Path) -> Result<(Self, Listener, String)> {
        let root = state_dir.join("sessions");
        prepare_root(&root).context(Stage("registry_directory"))?;
        #[cfg(windows)]
        let pin = zword::windows_path_trust::windows_profile::OutputDirectoryPin::new(&root)?;
        prune_stale(&root);

        let id = super::security::generate_token().context(Stage("session_id"))?[..SESSION_ID_LEN]
            .to_owned();
        let lock_path = root.join(format!("{id}.lck"));
        let lock = create_private(&lock_path).context(Stage("lock"))?;
        let files = SessionFiles {
            root,
            id: id.clone(),
            lock: Some(lock),
            #[cfg(windows)]
            _directory_pin: pin,
        };
        files
            .lock
            .as_ref()
            .unwrap()
            .try_lock()
            .map_err(io::Error::from)
            .context(Stage("lock"))?;
        let token = super::security::generate_token().context(Stage("token"))?;
        let token_path = files.path("token");
        create_private(&token_path)
            .and_then(|mut file| Ok(file.write_all(token.as_bytes())?))
            .context(Stage("token"))?;
        let (listener, transport, endpoint) = Listener::bind(&files).context(Stage("bind"))?;
        let record = Record {
            protocol_version: 1,
            session_id: id,
            pid: std::process::id(),
            transport,
            endpoint,
            token_path,
            started_unix_ms: SystemTime::now()
                .duration_since(SystemTime::UNIX_EPOCH)?
                .as_millis()
                .try_into()?,
            clients: Vec::new(),
            open_binaries: Vec::new(),
        };
        files.publish(&record).context(Stage("publish"))?;
        Ok((
            Self {
                files,
                record: Mutex::new(record),
            },
            listener,
            token,
        ))
    }

    pub fn id(&self) -> &str {
        &self.files.id
    }

    pub fn update(&self, clients: Vec<Client>, open_binaries: Vec<String>) {
        let mut record = self
            .record
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        record.clients = clients;
        record.open_binaries = open_binaries;
        // Discovery remains usable with the last complete snapshot if a
        // refresh fails. The live session_info tool reads the in-memory state.
        let _ = self.files.publish(&record);
    }
}

fn safe_id(id: &str) -> bool {
    id.len() == SESSION_ID_LEN
        && id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn remove_payload(root: &Path, id: &str) {
    for extension in ["json", "token", "tmp"] {
        let _ = fs::remove_file(root.join(format!("{id}.{extension}")));
    }
    #[cfg(unix)]
    {
        let socket = root.join(format!("{id}.sock"));
        use std::os::unix::fs::FileTypeExt;
        if fs::symlink_metadata(&socket).is_ok_and(|metadata| metadata.file_type().is_socket()) {
            let _ = fs::remove_file(socket);
        }
    }
}

fn prune_stale(root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(id) = name.to_str().and_then(|name| name.strip_suffix(".lck")) else {
            continue;
        };
        if !safe_id(id) {
            continue;
        }
        let Ok(lease) = open_stale_candidate(&entry.path()) else {
            continue;
        };
        // File creation and taking the first lock are separate syscalls.
        // Give a new server time to finish publication before pruning.
        let old_enough = lease
            .metadata()
            .and_then(|meta| meta.modified())
            .is_ok_and(|modified| modified.elapsed().is_ok_and(|age| age >= STALE_GRACE));
        if old_enough && lease.try_lock().is_ok() {
            remove_payload(root, id);
            drop(lease);
            let _ = fs::remove_file(entry.path());
        }
    }
}

fn prepare_root(root: &Path) -> Result<()> {
    if !(root.is_absolute()
        && root
            .components()
            .all(|c| !matches!(c, Component::CurDir | Component::ParentDir)))
    {
        return Err(Refused {
            code: "relative_state_directory",
            message: "the local session registry needs an absolute state directory",
        }
        .into());
    }
    #[cfg(unix)]
    unix::prepare_root(root)?;
    #[cfg(windows)]
    windows::prepare_root(root)?;
    Ok(())
}

fn create_private(path: &Path) -> Result<File> {
    #[cfg(unix)]
    return Ok(unix::create_private(path)?);
    #[cfg(windows)]
    return zword::windows_path_trust::windows_profile::create_private_generated_file(path);
}

fn open_stale_candidate(path: &Path) -> Result<File> {
    #[cfg(unix)]
    return unix::open_stale_candidate(path);
    #[cfg(windows)]
    return windows::open_stale_candidate(path);
}

async fn authorize(stream: &mut LocalStream, token: &str) -> Result<Role> {
    ensure!(
        stream_is_owned_by_user(stream)?,
        "local peer belongs to another user"
    );
    // Keep the first MCP frame in the stream even if a client wrote it
    // together with the preface. Read exactly one bounded ASCII line.
    let mut line = [0_u8; PREFACE.len() + b"agent ".len() + TOKEN_LEN];
    let mut end = 0;
    loop {
        let byte = stream.read_u8().await?;
        if byte == b'\n' {
            break;
        }
        let slot = line
            .get_mut(end)
            .context("local session preface too long")?;
        *slot = byte;
        end += 1;
    }
    let supplied = line[..end]
        .strip_prefix(PREFACE)
        .context("invalid local preface")?;
    let (role, supplied) = if let Some(token) = supplied.strip_prefix(b"gui ") {
        (Role::Gui, token)
    } else if let Some(token) = supplied.strip_prefix(b"agent ") {
        (Role::Agent, token)
    } else {
        bail!("invalid local role");
    };
    ensure!(
        super::security::same_secret(token.as_bytes(), supplied),
        "invalid local session credential"
    );
    stream.write_all(b"OK\n").await?;
    Ok(role)
}

pub(super) struct AttachTask(JoinHandle<()>);

impl AttachTask {
    pub async fn stop(mut self) {
        self.0.abort();
        let _ = (&mut self.0).await;
    }
}

impl Drop for AttachTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

impl Listener {
    fn run<F, Fut>(mut self, token: String, registry_root: PathBuf, connect: F) -> AttachTask
    where
        F: Fn(LocalStream, Role) -> Fut + Send + Clone + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        AttachTask(tokio::spawn(async move {
            let mut clients = JoinSet::new();
            let mut cleanup =
                tokio::time::interval_at(tokio::time::Instant::now() + STALE_GRACE, STALE_GRACE);
            cleanup.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            const FIRST_RETRY: Duration = Duration::from_millis(100);
            let mut delay = FIRST_RETRY;
            loop {
                tokio::select! {
                    _ = cleanup.tick() => prune_stale(&registry_root),
                    _ = clients.join_next(), if !clients.is_empty() => {}
                    accepted = self.accept(), if clients.len() < MAX_LOCAL_CLIENTS => {
                        let mut stream = match accepted {
                            Ok(stream) => stream,
                            Err(error) => {
                                // Resource exhaustion can outlast one accept.
                                // Keep existing clients alive and log once per outage.
                                if delay == FIRST_RETRY {
                                    eprintln!("zword-mcp: local session accept failed ({error}), retrying");
                                }
                                tokio::time::sleep(delay).await;
                                delay = (delay * 2).min(Duration::from_secs(5));
                                continue;
                            }
                        };
                        delay = FIRST_RETRY;
                        let token = token.clone();
                        let connect = connect.clone();
                        clients.spawn(async move {
                            if let Ok(Ok(role)) = timeout(AUTH_TIMEOUT, authorize(&mut stream, &token)).await {
                                connect(stream, role).await;
                            }
                        });
                    }
                }
            }
        }))
    }
}

#[cfg(unix)]
use unix::{Listener, LocalStream, stream_is_owned_by_user};
#[cfg(windows)]
use windows::{Listener, LocalStream, stream_is_owned_by_user};

#[cfg(all(test, unix))]
pub(super) async fn connect_for_test(endpoint: &str) -> Result<LocalStream> {
    Ok(LocalStream::connect(endpoint).await?)
}

#[cfg(all(test, windows))]
pub(super) async fn connect_for_test(
    endpoint: &str,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient> {
    use tokio::net::windows::named_pipe::ClientOptions;
    use windows_sys::Win32::Foundation::ERROR_PIPE_BUSY;
    timeout(Duration::from_secs(3), async {
        loop {
            match ClientOptions::new().open(endpoint) {
                Ok(stream) => return Ok(stream),
                Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Result<Self> {
            let base = if cfg!(windows) {
                PathBuf::from(std::env::var_os("LOCALAPPDATA").context("LOCALAPPDATA")?)
            } else if cfg!(target_os = "macos") {
                // macOS limits a socket path to 104 bytes, and the per-user
                // temporary directory under /private/var/folders leaves too
                // little room for `sessions/<id>.sock`. /private/tmp is short
                // and passes the registry's shared-ancestor checks (root
                // owned, sticky).
                PathBuf::from("/private/tmp")
            } else {
                // On macOS /var points to /private/var.
                fs::canonicalize(std::env::temp_dir())?
            };
            let random = super::super::security::generate_token()?;
            Ok(Self(base.join(format!("zs-{}", &random[..12]))))
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn views_are_declared_explicitly_and_unknown_names_are_never_mapped() -> Result<()> {
        // Original names and aliases still parse as before.
        let navigation: Navigation = serde_json::from_value(json!({
            "binary_id": "f".repeat(64), "view": "xrefs",
        }))?;
        assert_eq!(
            navigation.view,
            Some(RequestedView::Known(View::References))
        );
        assert_eq!(json!(navigation)["view"], "references");
        let mut newer: Navigation = serde_json::from_value(json!({
            "binary_id": "f".repeat(64), "view": "timeline",
        }))?;
        let error = newer.validate().expect_err("an unknown view is refused");
        let reply = error
            .downcast_ref::<UnsupportedView>()
            .context("typed refusal")?
            .reply();
        assert_eq!(reply["status"], "unsupported");
        assert_eq!(reply["view"], "timeline");
        assert_eq!(reply["supported_views"].as_array().map(Vec::len), Some(14));
        let mut focus: Focus = serde_json::from_value(json!({
            "binary_id": "f".repeat(64), "view": "x".repeat(4096) + "\n",
        }))?;
        let error = focus.validate().expect_err("an unknown view is refused");
        let shown = error
            .downcast_ref::<UnsupportedView>()
            .context("typed")?
            .shown();
        assert_eq!(shown, "x".repeat(MAX_SHOWN_VIEW_BYTES));

        // Without a declaration a GUI shows the views of protocol 1 only.
        assert_eq!(declared_views(None), View::ORIGINAL);
        assert_eq!(View::names(View::ORIGINAL).last(), Some(&"functions"));
        let capabilities: rmcp::model::ClientCapabilities = serde_json::from_value(json!({
            "experimental": {"zword/session": {"views": ["search", "timeline", 7, "overview"]}},
        }))?;
        let views = declared_views(Some(&capabilities));
        assert_eq!(
            views,
            View::ORIGINAL | View::Search.bit() | View::Overview.bit()
        );
        let to = |view: &str| -> Result<Navigation> {
            Ok(serde_json::from_value(
                json!({"binary_id": "f".repeat(64), "view": view}),
            )?)
        };
        assert!(shows(View::ORIGINAL, &to("hex")?));
        assert!(!shows(View::ORIGINAL, &to("bookmarks")?));
        assert!(shows(views, &to("search")?));
        assert!(!shows(views, &to("bookmarks")?));
        Ok(())
    }

    #[tokio::test]
    async fn registry_prunes_only_unlocked_expired_session_files() -> Result<()> {
        let test = TestDirectory::new()?;
        let (active, _listener, _) = Registry::open(&test.0)?;
        let root = &active.files.root;
        let now = SystemTime::now();
        let old = now - STALE_GRACE * 2;
        active
            .files
            .lock
            .as_ref()
            .context("active lease")?
            .set_modified(old)?;
        let stale_id = "e".repeat(SESSION_ID_LEN);
        let stale_lease = root.join(format!("{stale_id}.lck"));
        let stale_token = root.join(format!("{stale_id}.token"));
        let stale_record = root.join(format!("{stale_id}.json"));
        create_private(&stale_token)?.write_all(b"expired")?;
        create_private(&stale_record)?.write_all(b"expired")?;
        create_private(&stale_lease)?.set_modified(old)?;
        let unrelated = root.join("unrelated.lck");
        create_private(&unrelated)?.set_modified(old)?;
        prune_stale(root);
        assert!(active.files.path("json").is_file());
        assert!(active.files.path("token").is_file());
        assert!(!stale_lease.exists());
        assert!(!stale_token.exists());
        assert!(!stale_record.exists());
        assert!(unrelated.exists());
        Ok(())
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn registry_refuses_public_or_redirected_roots_and_protects_credentials() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let test = TestDirectory::new()?;
        prepare_root(&test.0)?;
        let root = test.0.join("sessions");
        fs::create_dir(&root)?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o755))?;
        assert!(Registry::open(&test.0).is_err());
        fs::remove_dir(&root)?;
        let candidate = test.0.join("candidate");
        prepare_root(&candidate)?;
        symlink(&candidate, &root)?;
        assert!(Registry::open(&test.0).is_err());
        assert!(fs::read_dir(&candidate)?.next().is_none());
        fs::remove_file(&root)?;

        let (live, _listener, _) = Registry::open(&test.0)?;
        for (path, expected) in [
            (root, 0o700),
            (live.files.path("token"), 0o600),
            (live.files.path("json"), 0o600),
            (live.files.path("sock"), 0o600),
        ] {
            assert_eq!(
                fs::symlink_metadata(path)?.permissions().mode() & 0o777,
                expected
            );
        }
        Ok(())
    }

    #[test]
    fn a_source_name_is_one_bounded_file_name() {
        let named = |path: &str, image: Option<&str>| Source::of(path, image).map(|name| name.0);
        assert_eq!(named("/abs/inputs/ls", None).as_deref(), Some("ls"));
        assert_eq!(
            named("x.ipsw", Some("kernelcache")).as_deref(),
            Some("x.ipsw!kernelcache")
        );
        assert_eq!(named("a\nb\u{7}", None).as_deref(), Some("ab"));
        assert_eq!(named("/", None), None);
        let long = named(&"\u{e9}".repeat(400), None).unwrap();
        assert!(long.len() <= MAX_SOURCE_NAME_BYTES && long.chars().all(|ch| ch == '\u{e9}'));
    }

    #[test]
    fn start_failure_omits_paths_from_context_and_causes() {
        let error = anyhow::Error::new(io::Error::new(
            io::ErrorKind::PermissionDenied,
            r"generated output path C:\Users\analyst\state",
        ))
        .context(r"confidential directory C:\Users\analyst\state\sessions")
        .context(Stage("registry_directory"));
        let failure = start_failure(&error);
        assert_eq!(failure["code"], "permission_denied");
        assert_eq!(failure["stage"], "registry_directory");
        assert!(failure["detail"].is_string());
        assert!(!failure.to_string().contains("analyst"));
        let other = anyhow::anyhow!("cannot write /home/analyst/state");
        assert!(!start_failure(&other).to_string().contains("analyst"));
    }

    #[tokio::test]
    async fn listener_recovers_after_an_accept_error() -> Result<()> {
        let test = TestDirectory::new()?;
        let (live, mut listener, token) = Registry::open(&test.0)?;
        let endpoint = live.record.lock().unwrap().endpoint.clone();
        listener.fail_next_accept = true;
        let preface = format!("ZWORD-SESSION-1 agent {token}\n");
        let task = listener.run(
            token,
            live.files.root.clone(),
            |mut stream, _role| async move {
                // Keep the pipe open until the client has read the reply.
                let _ = stream.read_u8().await;
            },
        );
        timeout(Duration::from_secs(5), async {
            for _ in 0..2 {
                let mut client = connect_for_test(&endpoint).await?;
                client.write_all(preface.as_bytes()).await?;
                let mut reply = [0; 3];
                client.read_exact(&mut reply).await?;
                assert_eq!(&reply, b"OK\n");
            }
            Ok::<(), anyhow::Error>(())
        })
        .await??;
        task.stop().await;
        Ok(())
    }

    /// A start that fails says why: the stage, a closed code and, for a
    /// socket path over `sun_path`, the byte counts.
    #[cfg(unix)]
    #[tokio::test]
    async fn a_failed_start_reports_its_cause() -> Result<()> {
        use std::os::unix::fs::PermissionsExt;
        let test = TestDirectory::new()?;
        let failed = |state: &Path| match Registry::open(state) {
            Ok(_) => None,
            Err(error) => Some(start_failure(&error)),
        };
        // `<state>/sessions/<24 hex digits>.sock` is past every sun_path.
        let deep = test.0.join("d".repeat(120));
        let failure = failed(&deep).context("a long socket path must fail")?;
        assert_eq!(failure["code"], "socket_path_too_long", "{failure}");
        assert_eq!(failure["stage"], "bind");
        let bytes = failure["path_bytes"].as_u64().context("path_bytes")?;
        assert!(bytes > failure["limit_bytes"].as_u64().context("limit")?);
        assert!(!failure["detail"].as_str().unwrap_or("/").contains('/'));
        // A registry directory others can read is refused by a check here.
        let public = test.0.join("public");
        prepare_root(&public)?;
        fs::create_dir(public.join("sessions"))?;
        fs::set_permissions(public.join("sessions"), fs::Permissions::from_mode(0o755))?;
        let failure = failed(&public).context("a public registry must fail")?;
        assert_eq!(failure["code"], "unsafe_directory", "{failure}");
        assert_eq!(failure["stage"], "registry_directory");
        // A state directory the user cannot write: the system's refusal.
        if unix::uid() != 0 {
            let locked = test.0.join("locked");
            prepare_root(&locked)?;
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o500))?;
            let failure = failed(&locked.join("state"));
            fs::set_permissions(&locked, fs::Permissions::from_mode(0o700))?;
            let failure = failure.context("an unwritable parent must fail")?;
            assert_eq!(failure["code"], "permission_denied", "{failure}");
            assert_eq!(failure["os_error"], libc::EACCES);
        }
        // The system's other refusals and a missing state directory.
        let busy = anyhow::Error::new(io::Error::from(io::ErrorKind::AddrInUse))
            .context("binding the owner-local Unix socket")
            .context(Stage("bind"));
        assert_eq!(start_failure(&busy)["code"], "address_in_use");
        let none = anyhow::anyhow!("no per-user state directory is available")
            .context(Stage("state_directory"));
        assert_eq!(start_failure(&none)["code"], "no_state_directory");
        let long = anyhow::anyhow!("x".repeat(4096)).context(Stage("publish"));
        let failure = start_failure(&long);
        assert_eq!(failure["code"], "failed");
        assert!(failure["detail"].as_str().map_or(0, str::len) <= MAX_FAILURE_DETAIL_BYTES);
        Ok(())
    }
}

#[cfg(unix)]
#[allow(unsafe_code)] // Unix peer credentials.
mod unix {
    use super::*;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
    use tokio::net::UnixListener;

    pub(super) type LocalStream = tokio::net::UnixStream;
    pub(super) struct Listener {
        socket: UnixListener,
        #[cfg(test)]
        pub(super) fail_next_accept: bool,
    }

    pub(super) fn uid() -> u32 {
        // SAFETY: geteuid takes no arguments and always succeeds.
        unsafe { libc::geteuid() }
    }

    fn check_directory(path: &Path, shared: bool) -> Result<()> {
        let meta = fs::symlink_metadata(path)?;
        let mode = meta.mode();
        let owner = meta.uid();
        if !(meta.is_dir()
            && (owner == uid() || (shared && owner == 0))
            && if shared {
                mode & 0o022 == 0 || mode & 0o1000 != 0
            } else {
                mode & 0o077 == 0
            })
        {
            return Err(Refused {
                code: "unsafe_directory",
                message: "the local session registry path is not private",
            }
            .into());
        }
        Ok(())
    }

    pub(super) fn prepare_root(root: &Path) -> Result<()> {
        let mut parents: Vec<_> = root.ancestors().collect();
        parents.reverse();
        for directory in parents {
            match fs::DirBuilder::new().mode(0o700).create(directory) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error.into()),
            }
            check_directory(directory, directory != root)?;
        }
        Ok(())
    }

    pub(super) fn create_private(path: &Path) -> io::Result<File> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }

    pub(super) fn open_stale_candidate(path: &Path) -> Result<File> {
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && metadata.uid() == uid() && metadata.mode() & 0o077 == 0,
            "unexpected session lease file"
        );
        Ok(file)
    }

    impl Listener {
        pub(super) fn bind(files: &SessionFiles) -> Result<(Self, &'static str, String)> {
            let path = files.path("sock");
            // SAFETY: sockaddr_un is plain data; all zero bytes is valid.
            let limit = unsafe { std::mem::zeroed::<libc::sockaddr_un>() }
                .sun_path
                .len();
            let bytes = path.as_os_str().len();
            if bytes >= limit {
                return Err(SocketPathTooLong { bytes, limit }.into());
            }
            let endpoint = path.to_str().context("local socket path is not UTF-8")?;
            let listener =
                UnixListener::bind(&path).context("binding the owner-local Unix socket")?;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600))?;
            let listener = Self {
                socket: listener,
                #[cfg(test)]
                fail_next_accept: false,
            };
            Ok((listener, "unix", endpoint.to_owned()))
        }

        pub(super) async fn accept(&mut self) -> io::Result<LocalStream> {
            #[cfg(test)]
            if std::mem::take(&mut self.fail_next_accept) {
                return Err(io::Error::other("injected accept failure"));
            }
            self.socket.accept().await.map(|(stream, _)| stream)
        }
    }

    pub(super) fn stream_is_owned_by_user(stream: &LocalStream) -> io::Result<bool> {
        Ok(stream.peer_cred()?.uid() == uid())
    }
}

#[cfg(windows)]
#[allow(unsafe_code)] // Windows named-pipe access control and peer identity.
mod windows {
    use super::*;
    use std::{
        os::windows::{
            fs::{MetadataExt, OpenOptionsExt},
            io::AsRawHandle,
        },
        ptr,
    };
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES,
        },
        Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT},
        System::Pipes::GetNamedPipeClientProcessId,
    };
    use zword::windows_path_trust::{principal, windows_profile};

    pub(super) type LocalStream = NamedPipeServer;
    pub(super) struct Listener {
        endpoint: String,
        pending: LocalStream,
        // Retain a connected instance until its replacement is ready, even
        // when creating the next pipe fails and the outer loop backs off.
        connected: bool,
        #[cfg(test)]
        pub(super) fail_next_accept: bool,
    }

    pub(super) fn prepare_root(root: &Path) -> Result<()> {
        windows_profile::preflight_confidential_directory(root)?;
        if let Some(parent) = root.parent() {
            fs::create_dir_all(parent)?;
        }
        match windows_profile::create_private_directory(root) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let metadata = fs::symlink_metadata(root)?;
        ensure!(
            metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "the local session registry path is not a private directory"
        );
        windows_profile::verify_confidential_directory(root)
    }

    pub(super) fn open_stale_candidate(path: &Path) -> Result<File> {
        // Pre-check prevents opening arbitrary reparse targets, and the
        // verified handle is the one that becomes locked.
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let meta = file.metadata()?;
        ensure!(
            meta.is_file() && meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0,
            "unexpected session lease file"
        );
        windows_profile::verify_private_file(&file)?;
        Ok(file)
    }

    struct Descriptor(PSECURITY_DESCRIPTOR);

    impl Drop for Descriptor {
        fn drop(&mut self) {
            // SAFETY: this descriptor came from ConvertString...W.
            unsafe { LocalFree(self.0) };
        }
    }

    fn owner_pipe(endpoint: &str, first: bool) -> Result<LocalStream> {
        let sid = windows_profile::current_user_sid()?;
        let sid = principal::format_sid(&sid).context("formatting local session owner SID")?;
        let sddl: Vec<u16> = format!("D:P(A;;GA;;;{sid})\0").encode_utf16().collect();
        let mut descriptor = ptr::null_mut();
        // SAFETY: sddl is NUL-terminated and the descriptor pointer is writable.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut descriptor,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        let descriptor = Descriptor(descriptor);
        let mut attributes = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        // SAFETY: attributes and its security descriptor are valid for this call.
        let pipe = unsafe {
            ServerOptions::new()
                .reject_remote_clients(true)
                .first_pipe_instance(first)
                .max_instances(MAX_LOCAL_CLIENTS + 1)
                .create_with_security_attributes_raw(
                    endpoint,
                    (&mut attributes as *mut SECURITY_ATTRIBUTES).cast(),
                )
        }?;
        Ok(pipe)
    }

    impl Listener {
        pub(super) fn bind(files: &SessionFiles) -> Result<(Self, &'static str, String)> {
            let endpoint = format!(r"\\.\pipe\zword-mcp-session-{}", files.id);
            let pending = owner_pipe(&endpoint, true)?;
            Ok((
                Self {
                    endpoint: endpoint.clone(),
                    pending,
                    connected: false,
                    #[cfg(test)]
                    fail_next_accept: false,
                },
                "named_pipe",
                endpoint,
            ))
        }

        pub(super) async fn accept(&mut self) -> Result<LocalStream> {
            use windows_sys::Win32::Foundation::{
                ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED,
            };
            while !self.connected {
                match self.pending.connect().await {
                    Ok(()) => self.connected = true,
                    Err(error)
                        if error.raw_os_error().is_some_and(|code| {
                            matches!(
                                code as u32,
                                ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED
                            )
                        }) =>
                    {
                        // A client can close between opening the pipe and the
                        // listener completing connect. Keep the next accept live.
                        let _ = self.pending.disconnect();
                    }
                    Err(error) => return Err(error.into()),
                }
            }
            #[cfg(test)]
            if std::mem::take(&mut self.fail_next_accept) {
                bail!("injected replacement pipe failure");
            }
            let next = owner_pipe(&self.endpoint, false)?;
            self.connected = false;
            Ok(std::mem::replace(&mut self.pending, next))
        }
    }

    pub(super) fn stream_is_owned_by_user(stream: &LocalStream) -> Result<bool> {
        let mut pid = 0;
        // SAFETY: the pipe handle is live and pid is writable.
        if unsafe { GetNamedPipeClientProcessId(stream.as_raw_handle().cast(), &mut pid) } == 0 {
            return Err(io::Error::last_os_error().into());
        }
        Ok(windows_profile::local_process_user_sid(pid)? == windows_profile::current_user_sid()?)
    }
}
