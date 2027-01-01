//! A client of the GDB remote serial protocol, for a debug server
//! (`gdbserver`, `lldb-server gdbserver`, QEMU's gdbstub). zword makes no
//! network connection. It talks to the standard input and output of a
//! command, or to a Unix-domain socket path. A command is started by zword
//! and usually starts the program (`gdbserver - ./prog`): on the command
//! line the user types it; an MCP server runs only complete commands its
//! operator configured by name, never one a client gives. A connection to
//! a command zword started kills the program when it closes, unless the
//! caller asks to detach.
//!
//! Everything read from the process is observed (from that process at that
//! moment); the mapping of a run-time address to zword's function and
//! pseudocode line is inferred. The one-call tools are in
//! `crate::onecall::debugger`; this module holds the protocol, the
//! transports and the connections of a session.

pub mod client;
pub mod link;
pub mod rsp;
pub mod tdesc;
#[cfg(all(windows, target_arch = "x86_64"))]
pub mod win32;

#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};

pub use client::{Client, LoadFacts, RunState, Stop};
pub use link::{Endpoint, Link, Lost, TimedOut, Unsupported};
pub use tdesc::{Arch, Layout};

/// Connections one MCP session (one [`Registry`]) holds.
pub const MAX_SESSION_CONNECTIONS: usize = 8;
/// Connections the whole process holds.
pub const MAX_PROCESS_CONNECTIONS: usize = 32;
/// Breakpoints one connection keeps.
pub const MAX_BREAKPOINTS: usize = 64;
/// Default and largest wait of a run call.
pub const DEFAULT_TIMEOUT_MS: u64 = 2_000;
pub const MAX_TIMEOUT_MS: u64 = 30_000;

static OPEN_CONNECTIONS: AtomicUsize = AtomicUsize::new(0);

/// A breakpoint this connection set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Breakpoint {
    pub hardware: bool,
    /// zword's address of the same instruction, when the slide was known.
    pub static_address: Option<u64>,
    /// The function name the caller gave.
    pub function: Option<String>,
}

/// A watchpoint this connection set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Watchpoint {
    /// 2 write, 3 read, 4 access (the Z packet types).
    pub kind: u8,
    pub length: u64,
    pub static_address: Option<u64>,
}

impl Watchpoint {
    pub fn kind_name(&self) -> &'static str {
        match self.kind {
            2 => "write",
            3 => "read",
            _ => "access",
        }
    }
}

/// A breakpoint waiting for its library to be mapped.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingBreakpoint {
    /// zword's address in the library.
    pub static_address: u64,
    pub function: Option<String>,
    pub hardware: bool,
}

/// The dynamic loader's notification breakpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoaderHook {
    pub r_debug: u64,
    pub r_brk: u64,
    /// The internal breakpoint is in the process now.
    pub inserted: bool,
}

/// Stops after which a removed breakpoint no longer explains a SIGTRAP.
pub const MORIBUND_STOPS: u64 = 64;

impl Connection {
    /// Remember a breakpoint the caller removed (see
    /// `removed_breakpoints`), forgetting old ones.
    pub fn note_removed(&mut self, address: u64) {
        let stops = self.stops;
        self.removed_breakpoints
            .retain(|_, at| stops.saturating_sub(*at) <= MORIBUND_STOPS);
        if self.removed_breakpoints.len() < 256 {
            self.removed_breakpoints.insert(address, stops);
        }
    }

    /// The last stop is a hit of a breakpoint removed since another thread
    /// reached it: SIGTRAP at its address, with no breakpoint there now.
    pub fn stale_hit(&self) -> bool {
        let Some(record) = &self.last_stop else {
            return false;
        };
        let Some(pc) = record.pc else {
            return false;
        };
        record.stop.signal == Some(5)
            && !record.stop.ended()
            && record.reason != "step"
            && record.reason != "watchpoint"
            && !self.breakpoints.contains_key(&pc)
            && self
                .removed_breakpoints
                .get(&pc)
                .is_some_and(|at| self.stops.saturating_sub(*at) <= MORIBUND_STOPS)
    }
}

/// Watchpoints one connection keeps.
pub const MAX_WATCHPOINTS: usize = 16;
/// The caller's changes one connection lists.
pub const MAX_CALLER_CHANGES: usize = 256;

/// A stop and what was read from the process at that moment.
#[derive(Debug, Clone)]
pub struct StopRecord {
    pub stop: Stop,
    /// Increments with each stop of the connection.
    pub sequence: u64,
    /// `breakpoint`, `hardware_breakpoint`, `step`, `interrupted`,
    /// `watchpoint`, `signal`, `exited`, `killed`, `initial`.
    pub reason: &'static str,
    /// Registers by layout index; `None` when the server marked one
    /// unavailable.
    pub registers: Vec<(usize, Option<Vec<u8>>)>,
    pub pc: Option<u64>,
    /// Bytes at the program counter (up to one instruction's maximum).
    pub instruction: Vec<u8>,
    pub console: Vec<u8>,
    /// Errors reading registers or memory at the stop.
    pub read_errors: Vec<String>,
    /// Threads the server listed at the stop (`None`: it lists none).
    pub thread_count: Option<usize>,
    /// Milliseconds since the connection opened.
    pub at_ms: u64,
}

/// How the caller placed the image, overriding what the server reports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    Slide(i64),
    LoadAddress(u64),
}

/// One connection to a debug server, for one binary.
pub struct Connection {
    pub binary_id: String,
    pub endpoint: Endpoint,
    pub client: Client,
    pub breakpoints: BTreeMap<u64, Breakpoint>,
    pub last_stop: Option<StopRecord>,
    pub stops: u64,
    pub load: LoadFacts,
    pub placement: Option<Placement>,
    /// The shared object in the process that is this binary.
    pub module: Option<String>,
    /// The last resume was a single step.
    pub stepping: bool,
    pub interrupted: bool,
    /// The slide checked against the bytes at the program's entry: the
    /// slide, and whether the process's bytes there match the stored ones
    /// (None when either could not be read).
    pub entry_check: Option<(i128, Option<bool>)>,
    /// The signal of the last stop, delivered to the program when it
    /// resumes (as GDB does by default); none for the debugger's own stops.
    pub pending_signal: Option<u8>,
    /// Watchpoints this connection set, by address.
    pub watchpoints: BTreeMap<u64, Watchpoint>,
    /// What the caller wrote into the process, in order (at most
    /// [`MAX_CALLER_CHANGES`] kept; `caller_change_count` counts all).
    pub caller_changes: Vec<serde_json::Value>,
    pub caller_change_count: u64,
    /// Breakpoints by function or static address of a library not mapped
    /// yet, placed when the loader maps it.
    pub pending: Vec<PendingBreakpoint>,
    /// The dynamic loader's notification address (`r_debug.r_brk`) and
    /// the `r_debug` address, once found; the internal breakpoint there.
    pub loader: Option<LoaderHook>,
    /// Library events since the last reported stop (at most 64).
    pub library_events: Vec<serde_json::Value>,
    /// Breakpoints the caller removed, with the stop count at removal:
    /// another thread may have hit one before it was removed, and the
    /// server reports that hit later (GDB's "moribund locations").
    pub removed_breakpoints: BTreeMap<u64, u64>,
    /// Stale hits resumed past since the last reported stop.
    pub stale_hits: u64,
    pub opened: Instant,
    counted: bool,
}

impl Connection {
    /// Whether closing without a choice kills the process: yes for a
    /// command zword started, no for a socket of a server someone else
    /// started (detaching there leaves their session as it was).
    pub fn kill_by_default(&self) -> bool {
        self.endpoint.launched()
    }
}

impl Drop for Connection {
    fn drop(&mut self) {
        // A session that ends (a client that disconnects, a server that
        // exits) must not release a stopped program to run free.
        if self.client.lost.is_none() {
            let _ = self.client.close(self.kill_by_default());
        }
        if self.counted {
            OPEN_CONNECTIONS.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// What to say a binary's architecture is, from zword's image name.
pub fn arch_of(image_architecture: &str) -> Arch {
    Arch::from_image(image_architecture)
}

impl Connection {
    /// Connect and handshake. Counts against the process bound.
    pub fn open(binary_id: &str, endpoint: Endpoint, fallback: Arch) -> Result<Self> {
        let open = OPEN_CONNECTIONS.fetch_add(1, Ordering::SeqCst);
        if open >= MAX_PROCESS_CONNECTIONS {
            OPEN_CONNECTIONS.fetch_sub(1, Ordering::SeqCst);
            bail!("this process already holds {MAX_PROCESS_CONNECTIONS} debugger connections");
        }
        let guard = CountGuard(true);
        let (client, stop) = match &endpoint {
            Endpoint::Win32 { program, args } => {
                #[cfg(all(windows, target_arch = "x86_64"))]
                {
                    Client::open_win32(program, args, fallback)?
                }
                #[cfg(not(all(windows, target_arch = "x86_64")))]
                {
                    let _ = (program, args);
                    bail!(Unsupported(
                        "the native Win32 debugger needs 64-bit zword on Windows; on other hosts \
                         use a debug server such as zword-win32-agent or gdbserver"
                            .to_owned()
                    ))
                }
            }
            _ => {
                let link = Link::connect(&endpoint)?;
                Client::handshake(link, fallback)?
            }
        };
        let mut connection = Self {
            binary_id: binary_id.to_owned(),
            endpoint,
            client,
            breakpoints: BTreeMap::new(),
            last_stop: None,
            stops: 0,
            load: LoadFacts::default(),
            placement: None,
            module: None,
            stepping: false,
            interrupted: false,
            entry_check: None,
            pending_signal: None,
            watchpoints: BTreeMap::new(),
            caller_changes: Vec::new(),
            caller_change_count: 0,
            pending: Vec::new(),
            loader: None,
            library_events: Vec::new(),
            removed_breakpoints: BTreeMap::new(),
            stale_hits: 0,
            opened: Instant::now(),
            counted: guard.release(),
        };
        connection.record_stop(stop, Some("initial"));
        if connection.client.state == RunState::Stopped {
            connection.load = connection.client.load_facts();
        }
        Ok(connection)
    }

    /// A connection over a link made by the caller (tests).
    pub fn over(binary_id: &str, link: Link, fallback: Arch) -> Result<Self> {
        let (client, stop) = Client::handshake(link, fallback)?;
        let mut connection = Self {
            binary_id: binary_id.to_owned(),
            endpoint: Endpoint::Pipe(vec!["(test)".to_owned()]),
            client,
            breakpoints: BTreeMap::new(),
            last_stop: None,
            stops: 0,
            load: LoadFacts::default(),
            placement: None,
            module: None,
            stepping: false,
            interrupted: false,
            entry_check: None,
            pending_signal: None,
            watchpoints: BTreeMap::new(),
            caller_changes: Vec::new(),
            caller_change_count: 0,
            pending: Vec::new(),
            loader: None,
            library_events: Vec::new(),
            removed_breakpoints: BTreeMap::new(),
            stale_hits: 0,
            opened: Instant::now(),
            counted: false,
        };
        connection.record_stop(stop, Some("initial"));
        if connection.client.state == RunState::Stopped {
            connection.load = connection.client.load_facts();
        }
        Ok(connection)
    }

    /// The program counter's layout index.
    fn pc_index(&self) -> Option<usize> {
        let name = self.client.layout.arch.pc();
        self.client
            .layout
            .registers
            .iter()
            .position(|register| register.name.eq_ignore_ascii_case(name))
    }

    /// Read what a stop needs from the process and keep it as the last stop.
    pub fn record_stop(&mut self, stop: Stop, reason: Option<&'static str>) -> &StopRecord {
        self.stops += 1;
        let mut read_errors = Vec::new();
        let mut registers = Vec::new();
        let mut pc = None;
        let mut instruction = Vec::new();
        let mut thread_count = None;
        if !stop.ended() {
            // Registers are the stop's thread's: select it first.
            if let Some(thread) = &stop.thread
                && let Err(error) = self.client.select_thread(thread)
            {
                read_errors.push(format!("selecting the stop's thread: {error:#}"));
            }
            match self.client.threads() {
                Ok(threads) => thread_count = threads.map(|threads| threads.len()),
                Err(error) => read_errors.push(format!("threads: {error:#}")),
            }
            match self.client.read_registers() {
                Ok(read) => registers = read,
                Err(error) => read_errors.push(format!("registers: {error:#}")),
            }
            let pc_index = self.pc_index();
            pc = pc_index.and_then(|index| {
                registers
                    .iter()
                    .find(|(at, _)| *at == index)
                    .and_then(|(_, value)| value.as_deref())
                    .map(le_value)
            });
            // The stop packet may carry the program counter when `g` did not.
            if pc.is_none()
                && let Some(index) = pc_index
            {
                let regnum = self.client.layout.registers[index].regnum;
                pc = stop
                    .registers
                    .iter()
                    .find(|(number, _)| *number == regnum)
                    .map(|(_, bytes)| le_value(bytes));
            }
            if let Some(pc) = pc {
                let want = self.client.layout.arch.max_instruction();
                match self.client.read_memory(pc, want) {
                    Ok(bytes) => instruction = bytes,
                    // Near the end of a mapping: try one aligned word.
                    Err(error) => match self.client.read_memory(pc, 4) {
                        Ok(bytes) => instruction = bytes,
                        Err(_) => read_errors.push(format!("instruction bytes: {error:#}")),
                    },
                }
            }
        }
        let reason = reason.unwrap_or_else(|| self.classify(&stop, pc));
        // The first stop (the server's launch or attach stop) and the
        // debugger's own signals are never delivered to the program.
        self.pending_signal = stop.signal.filter(|signal| {
            !stop.ended() && reason != "initial" && !self.client.is_debugger_signal(*signal)
        });
        self.stepping = false;
        self.interrupted = false;
        let console = std::mem::take(&mut self.client.console);
        self.last_stop = Some(StopRecord {
            stop,
            sequence: self.stops,
            reason,
            registers,
            pc,
            instruction,
            console,
            read_errors,
            thread_count,
            at_ms: self.opened.elapsed().as_millis() as u64,
        });
        self.last_stop.as_ref().expect("just set")
    }

    fn classify(&self, stop: &Stop, pc: Option<u64>) -> &'static str {
        if stop.exited.is_some() {
            return "exited";
        }
        if stop.killed.is_some() {
            return "killed";
        }
        if stop.flag("swbreak").is_some() {
            return "breakpoint";
        }
        if stop.flag("hwbreak").is_some() {
            return "hardware_breakpoint";
        }
        if ["watch", "rwatch", "awatch"]
            .iter()
            .any(|flag| stop.flag(flag).is_some())
            || stop.flag("reason") == Some("watchpoint")
        {
            return "watchpoint";
        }
        // SIGTRAP without a reason flag (QEMU, older servers).
        if stop.signal == Some(5) {
            if self.stepping {
                return "step";
            }
            if let Some(breakpoint) = pc.and_then(|pc| self.breakpoints.get(&pc)) {
                return if breakpoint.hardware {
                    "hardware_breakpoint"
                } else {
                    "breakpoint"
                };
            }
        }
        if self.interrupted && matches!(stop.signal, Some(2) | Some(0)) {
            return "interrupted";
        }
        if self.stepping {
            return "step";
        }
        "signal"
    }

    /// The register values of the last stop as text, by name. `general`
    /// keeps the integer core registers only.
    pub fn register_values(&self, general: bool) -> serde_json::Map<String, serde_json::Value> {
        let mut map = serde_json::Map::new();
        let Some(record) = &self.last_stop else {
            return map;
        };
        for (index, value) in &record.registers {
            let register = &self.client.layout.registers[*index];
            if general && !register.general {
                continue;
            }
            map.insert(
                register.name.clone(),
                match value {
                    None => serde_json::Value::Null,
                    Some(bytes) => serde_json::Value::String(register_text(bytes)),
                },
            );
        }
        map
    }
}

struct CountGuard(bool);

impl CountGuard {
    fn release(mut self) -> bool {
        self.0 = false;
        true
    }
}

impl Drop for CountGuard {
    fn drop(&mut self) {
        if self.0 {
            OPEN_CONNECTIONS.fetch_sub(1, Ordering::SeqCst);
        }
    }
}

/// A little-endian value of up to 8 bytes.
pub fn le_value(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .take(8)
        .enumerate()
        .fold(0, |value, (index, byte)| {
            value | (u64::from(*byte) << (8 * index))
        })
}

/// A register as text: `0x...` up to 64 bits, otherwise its bytes as
/// little-endian hex prefixed `le:`.
pub fn register_text(bytes: &[u8]) -> String {
    if bytes.len() <= 8 {
        format!("0x{:x}", le_value(bytes))
    } else {
        format!("le:{}", rsp::to_hex(bytes))
    }
}

/// The connections of one MCP session (or one CLI run), one per binary.
#[derive(Default)]
pub struct Registry {
    connections: Mutex<HashMap<String, Arc<Mutex<Connection>>>>,
}

/// Why a connection could not be used now.
#[derive(Debug)]
pub enum Access {
    /// No connection is open for this binary in this session.
    None,
    /// Another call is using it.
    Busy,
}

impl Registry {
    fn map(&self) -> MutexGuard<'_, HashMap<String, Arc<Mutex<Connection>>>> {
        self.connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    pub fn len(&self) -> usize {
        self.map().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn contains(&self, binary_id: &str) -> bool {
        self.map().contains_key(binary_id)
    }

    /// Keep a newly opened connection. Fails when one is already open for
    /// the binary or the session holds its maximum.
    pub fn insert(&self, connection: Connection) -> Result<()> {
        let mut map = self.map();
        if map.contains_key(&connection.binary_id) {
            bail!(
                "this session already has a debugger connection for binary {}; close it with \
                 debug_close first",
                connection.binary_id
            );
        }
        if map.len() >= MAX_SESSION_CONNECTIONS {
            bail!("this session already holds {MAX_SESSION_CONNECTIONS} debugger connections");
        }
        map.insert(
            connection.binary_id.clone(),
            Arc::new(Mutex::new(connection)),
        );
        Ok(())
    }

    /// The connection of a binary, locked for this call. Waits up to `wait`
    /// for a call already using it.
    pub fn with<T>(
        &self,
        binary_id: &str,
        wait: Duration,
        work: impl FnOnce(&mut Connection) -> T,
    ) -> std::result::Result<T, Access> {
        let Some(connection) = self.map().get(binary_id).cloned() else {
            return Err(Access::None);
        };
        let until = Instant::now() + wait;
        loop {
            match connection.try_lock() {
                Ok(mut guard) => return Ok(work(&mut guard)),
                Err(std::sync::TryLockError::Poisoned(poisoned)) => {
                    return Ok(work(&mut poisoned.into_inner()));
                }
                Err(std::sync::TryLockError::WouldBlock) => {
                    if Instant::now() >= until {
                        return Err(Access::Busy);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        }
    }

    /// Take a binary's connection out of the session (to close it).
    pub fn remove(&self, binary_id: &str) -> Option<Arc<Mutex<Connection>>> {
        self.map().remove(binary_id)
    }

    /// The binaries with a connection, in order.
    pub fn binaries(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.map().keys().cloned().collect();
        ids.sort();
        ids
    }
}
