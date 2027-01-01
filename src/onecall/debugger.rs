//! The live-debugger tools: `debug_open`, `debug_read`, `debug_breakpoint`,
//! `debug_run`, `debug_close` over MCP, and `zword debug` on the command
//! line. The protocol and the connections are `crate::debugger`; this module
//! maps what the process shows onto zword's static view of the binary: the
//! slide from the load address the debug server reports, the function that
//! holds an address, and the pseudocode line of that address.
//!
//! What is read from the process is reported under `observed`; the decoded
//! instruction and everything under `mapping` is inferred.

use std::time::{Duration, Instant};

use anyhow::{Result, bail, ensure};
use serde_json::{Map, Value, json};

use super::{DecompileOptions, Detail, Resolution, Session, Subject, hex, resolve};
use crate::debugger::{
    self, Access, Arch, Breakpoint, Connection, Endpoint, Lost, MAX_BREAKPOINTS, Placement,
    Registry, RunState, TimedOut, Unsupported,
    client::{MAX_MEMORY_READ, MAX_MEMORY_WRITE},
    rsp,
};

/// Registers one `registers` read names at most.
pub const MAX_REGISTER_NAMES: usize = 64;
/// Threads one `threads` page lists by default, and at most.
pub const DEFAULT_THREAD_PAGE: usize = 64;
pub const MAX_THREAD_PAGE: usize = 256;
/// Frames one `frames` call walks by default, and at most.
pub const DEFAULT_FRAME_COUNT: usize = 16;
pub const MAX_FRAME_COUNT: usize = 64;
/// Bytes of stack scanned for return addresses when the frame chain is short.
const STACK_SCAN_BYTES: usize = 4096;
/// Stale breakpoint hits one run call resumes past at most.
const MAX_STALE_HITS: u64 = 4096;
/// Library events (loader notifications) one run call handles at most.
const MAX_LIBRARY_EVENTS: usize = 256;
/// Default bytes of a memory read.
pub const DEFAULT_MEMORY_BYTES: usize = 64;
/// Quiet signals one run call delivers before it reports one as a stop.
const MAX_PASSED_SIGNALS: u64 = 100_000;
/// Pages of pseudocode searched for the line of an address.
const MAX_LINE_PAGES: usize = 8;

/// An address as the caller names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Location {
    /// A run-time address in the process.
    Runtime(u64),
    /// An address in zword's view of the stored binary, moved by the slide.
    Static(u64),
    /// A function name in zword's index, moved by the slide.
    Function(String),
}

impl Location {
    /// The CLI form: `0xADDR` (run-time), `s0xADDR` (static) or a name.
    pub fn parse(text: &str) -> Result<Self> {
        ensure!(
            !text.is_empty() && text.len() <= super::MAX_QUERY_BYTES,
            "a location must be 1 to {} bytes",
            super::MAX_QUERY_BYTES
        );
        if let Some(rest) = text.strip_prefix('s')
            && rest.starts_with("0x")
        {
            return Ok(Self::Static(parse_hex(rest)?));
        }
        if text.starts_with("0x") || text.starts_with("0X") {
            return Ok(Self::Runtime(parse_hex(text)?));
        }
        Ok(Self::Function(text.to_owned()))
    }
}

/// A `0x` hexadecimal address.
pub fn parse_hex(text: &str) -> Result<u64> {
    let digits = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix("0X"))
        .ok_or_else(|| anyhow::anyhow!("address {text:?} must start with 0x"))?;
    ensure!(
        (1..=16).contains(&digits.len()) && digits.bytes().all(|b| b.is_ascii_hexdigit()),
        "address {text:?} must have 1 to 16 hexadecimal digits"
    );
    Ok(u64::from_str_radix(digits, 16)?)
}

/// One debugger action.
#[derive(Debug, Clone)]
pub enum Action {
    Open {
        endpoint: Endpoint,
        placement: Option<Placement>,
        module: Option<String>,
        /// With `module`: run the program to its entry point so its
        /// libraries are mapped. Opening never resumes the target unless
        /// this is set.
        advance: bool,
    },
    /// The last stop again, with a fresh mapping.
    Stop,
    Registers {
        names: Vec<String>,
        /// Another thread than the stop's.
        thread: Option<String>,
    },
    /// The process's threads, paged.
    Threads {
        offset: usize,
        limit: usize,
    },
    /// An approximate call stack of one thread.
    Frames {
        thread: Option<String>,
        limit: usize,
    },
    Memory {
        at: Location,
        length: usize,
    },
    Breakpoints,
    State,
    Break {
        set: bool,
        hardware: bool,
        at: Location,
    },
    /// Set or clear a watchpoint: kind 2 write, 3 read, 4 access.
    Watch {
        set: bool,
        kind: u8,
        length: u64,
        at: Location,
    },
    /// The caller's own changes to the process.
    WriteMemory {
        at: Location,
        bytes: Vec<u8>,
    },
    WriteRegister {
        name: String,
        value: String,
        thread: Option<String>,
    },
    Continue,
    Step,
    /// Step one thread; the others stay stopped.
    StepThread {
        thread: String,
    },
    Wait,
    Interrupt,
    Close {
        /// `None`: kill a program zword's command started, detach from a
        /// socket's server ([`Connection::kill_by_default`]).
        kill: Option<bool>,
    },
}

impl Action {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Open { .. } => "open",
            Self::Stop => "stop",
            Self::Registers { .. } => "registers",
            Self::Threads { .. } => "threads",
            Self::Frames { .. } => "frames",
            Self::Watch { set: true, .. } => "set_watchpoint",
            Self::Watch { set: false, .. } => "clear_watchpoint",
            Self::WriteMemory { .. } => "write_memory",
            Self::WriteRegister { .. } => "write_register",
            Self::StepThread { .. } => "step",
            Self::Memory { .. } => "memory",
            Self::Breakpoints => "breakpoints",
            Self::State => "state",
            Self::Break { set: true, .. } => "set_breakpoint",
            Self::Break { set: false, .. } => "clear_breakpoint",
            Self::Continue => "continue",
            Self::Step => "step",
            Self::Wait => "wait",
            Self::Interrupt => "interrupt",
            Self::Close { .. } => "close",
        }
    }

    /// The CLI form of an action: `stop`, `state`, `regs[:NAME,NAME]`,
    /// `mem:LOC:LEN`, `breakpoints`, `break:LOC`, `hbreak:LOC`, `clear:LOC`,
    /// `hclear:LOC`, `continue`, `step[:THREAD]`, `wait`, `interrupt`,
    /// `detach`, `kill`; `threads`, `regs@THREAD[:NAMES]`, `watch:LOC:LEN`,
    /// `rwatch:LOC:LEN`, `awatch:LOC:LEN`, `unwatch:LOC`, `wmem:LOC:HEX`,
    /// `wreg:NAME=VALUE`. LOC is 0xADDR (run-time), s0xADDR (static) or a
    /// name.
    pub fn parse(text: &str) -> Result<Self> {
        let (verb, rest) = text.split_once(':').unwrap_or((text, ""));
        Ok(match verb {
            "stop" => Self::Stop,
            "state" => Self::State,
            "breakpoints" => Self::Breakpoints,
            "threads" => Self::Threads {
                offset: 0,
                limit: DEFAULT_THREAD_PAGE,
            },
            "frames" => Self::Frames {
                thread: verb.split_once('@').map(|(_, thread)| thread.to_owned()),
                limit: rest.parse().unwrap_or(DEFAULT_FRAME_COUNT),
            },
            verb if verb == "regs" || verb == "registers" || verb.starts_with("regs@") => {
                Self::Registers {
                    names: rest
                        .split(',')
                        .filter(|name| !name.is_empty())
                        .map(str::to_owned)
                        .collect(),
                    thread: verb.split_once('@').map(|(_, thread)| thread.to_owned()),
                }
            }
            "watch" | "rwatch" | "awatch" => {
                let (at, length) = rest
                    .rsplit_once(':')
                    .ok_or_else(|| anyhow::anyhow!("{verb} takes LOCATION:LENGTH"))?;
                Self::Watch {
                    set: true,
                    kind: match verb {
                        "watch" => 2,
                        "rwatch" => 3,
                        _ => 4,
                    },
                    length: length.parse()?,
                    at: Location::parse(at)?,
                }
            }
            "unwatch" => Self::Watch {
                set: false,
                kind: 0,
                length: 0,
                at: Location::parse(rest)?,
            },
            "wmem" => {
                let (at, hex_bytes) = rest
                    .rsplit_once(':')
                    .ok_or_else(|| anyhow::anyhow!("wmem takes LOCATION:HEX"))?;
                Self::WriteMemory {
                    at: Location::parse(at)?,
                    bytes: parse_write_bytes(Some(hex_bytes), None)?,
                }
            }
            "wreg" => {
                let (name, value) = rest
                    .split_once('=')
                    .ok_or_else(|| anyhow::anyhow!("wreg takes NAME=VALUE"))?;
                Self::WriteRegister {
                    name: name.to_owned(),
                    value: value.to_owned(),
                    thread: None,
                }
            }
            "mem" | "memory" => {
                let (at, length) = rest
                    .rsplit_once(':')
                    .ok_or_else(|| anyhow::anyhow!("mem takes LOCATION:LENGTH"))?;
                Self::Memory {
                    at: Location::parse(at)?,
                    length: parse_length(length)?,
                }
            }
            "break" | "hbreak" | "clear" | "hclear" => Self::Break {
                set: verb.ends_with("break"),
                hardware: verb.starts_with('h'),
                at: Location::parse(rest)?,
            },
            "continue" | "c" => Self::Continue,
            "step" | "s" if rest.is_empty() => Self::Step,
            "step" | "s" => Self::StepThread {
                thread: rest.to_owned(),
            },
            "wait" => Self::Wait,
            "interrupt" => Self::Interrupt,
            "detach" => Self::Close { kill: Some(false) },
            "kill" => Self::Close { kill: Some(true) },
            _ => bail!(
                "unknown action {verb:?}: stop, state, threads, regs[@THREAD][:NAMES], \
                 mem:LOC:LEN, breakpoints, break:LOC, hbreak:LOC, clear:LOC, hclear:LOC, \
                 watch:LOC:LEN, rwatch:LOC:LEN, awatch:LOC:LEN, unwatch:LOC, wmem:LOC:HEX, \
                 wreg:NAME=VALUE, continue, step[:THREAD], wait, interrupt, detach, kill"
            ),
        })
    }
}

/// The bytes of a memory write: `hex` (two digits a byte, spaces allowed)
/// or `text` (UTF-8 as is), 1 to 4,096 bytes.
pub fn parse_write_bytes(hex_text: Option<&str>, text: Option<&str>) -> Result<Vec<u8>> {
    let bytes = match (hex_text, text) {
        (Some(hex_text), None) => {
            let digits: String = hex_text.chars().filter(|c| !c.is_whitespace()).collect();
            rsp::hex_known(digits.as_bytes()).map_err(|error| anyhow::anyhow!("hex: {error}"))?
        }
        (None, Some(text)) => text.as_bytes().to_vec(),
        _ => bail!("give hex or text, not both"),
    };
    ensure!(
        (1..=MAX_MEMORY_WRITE).contains(&bytes.len()),
        "a write is 1 to {MAX_MEMORY_WRITE} bytes"
    );
    Ok(bytes)
}

fn parse_length(text: &str) -> Result<usize> {
    let length = if let Some(hex) = text.strip_prefix("0x") {
        usize::from_str_radix(hex, 16)?
    } else {
        text.parse()?
    };
    ensure!(
        (1..=MAX_MEMORY_READ).contains(&length),
        "length must be 1 to {MAX_MEMORY_READ} bytes"
    );
    Ok(length)
}

/// How a call waits and answers.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// The longest a run call (continue, step, wait, interrupt) waits.
    pub timeout: Duration,
    pub detail: Detail,
}

impl Options {
    pub fn new(timeout_ms: Option<u64>, detail: Detail) -> Result<Self> {
        let ms = timeout_ms.unwrap_or(debugger::DEFAULT_TIMEOUT_MS);
        ensure!(
            ms <= debugger::MAX_TIMEOUT_MS,
            "timeout_ms must be at most {}",
            debugger::MAX_TIMEOUT_MS
        );
        Ok(Self {
            timeout: Duration::from_millis(ms),
            detail,
        })
    }
}

/// The status and message an error of the connection gives.
fn error_status(error: &anyhow::Error) -> &'static str {
    if error.downcast_ref::<Lost>().is_some() {
        "lost"
    } else if error.downcast_ref::<Unsupported>().is_some() {
        "unsupported"
    } else {
        "failed"
    }
}

fn error_reply(session: &Session<'_>, action: &Action, error: &anyhow::Error) -> Value {
    let status = error_status(error);
    let mut reply = json!({
        "status": status,
        "binary_id": session.binary_id,
        "action": action.name(),
        "message": format!("{error:#}").chars().take(1024).collect::<String>(),
    });
    if error.downcast_ref::<TimedOut>().is_some() {
        reply["timeout"] = json!(true);
    }
    reply
}

/// Run one action of the session's connection to this binary.
pub fn call(
    session: &Session<'_>,
    registry: &Registry,
    action: &Action,
    options: &Options,
) -> Result<Value> {
    match action {
        Action::Open {
            endpoint,
            placement,
            module,
            advance,
        } => open(
            session,
            registry,
            endpoint,
            *placement,
            module.clone(),
            *advance,
            options,
        ),
        Action::Close { kill } => {
            let Some(connection) = registry.remove(session.binary_id) else {
                return Ok(not_open(session, action));
            };
            let mut connection = connection
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let was_lost = connection.client.lost.clone();
            let kill = kill.unwrap_or_else(|| connection.kill_by_default());
            let ended = connection.client.state == RunState::Exited;
            let result = connection.client.close(kill);
            let mut reply = json!({
                "status": "complete",
                "binary_id": session.binary_id,
                "action": action.name(),
                "connection": {"state": "closed"},
                "closed_by": if kill { "kill" } else { "detach" },
            });
            if let Some(reason) = &was_lost {
                reply["note"] = json!(format!(
                    "The connection had already ended ({reason}); it is now removed."
                ));
                reply["target"] = json!("unknown");
            } else if ended {
                reply["target"] = json!("exited");
            } else if kill {
                reply["target"] = json!("kill_requested");
            } else {
                // Said plainly: after a detach nothing holds the program.
                reply["target"] = json!("left_running");
                reply["target_left_running"] = json!(true);
                reply["warning"] = json!(
                    "The process was detached, not stopped: it keeps running on its host with no debugger attached. If it is a sample under analysis it is now executing freely."
                );
            }
            if was_lost.is_none()
                && let Err(error) = result
            {
                reply["status"] = json!("partial");
                reply["partial_reasons"] = json!([format!("close: {error:#}")]);
            }
            reply["next"] = json!("debug_open connects again.");
            Ok(reply)
        }
        _ => {
            let wait = options.timeout.max(Duration::from_millis(500));
            match registry.with(session.binary_id, wait, |connection| {
                act(session, connection, action, options)
            }) {
                Ok(result) => result,
                Err(Access::None) => Ok(not_open(session, action)),
                Err(Access::Busy) => Ok(json!({
                    "status": "busy",
                    "binary_id": session.binary_id,
                    "action": action.name(),
                    "retryable": true,
                    "retry_after_ms": 250,
                    "message": "Another call is using this debugger connection. Retry after \
                                retry_after_ms.",
                })),
            }
        }
    }
}

fn not_open(session: &Session<'_>, action: &Action) -> Value {
    json!({
        "status": "failed",
        "binary_id": session.binary_id,
        "action": action.name(),
        "connection": {"state": "none"},
        "message": "This session has no debugger connection for this binary. Open one with \
                    debug_open (a pipe command or a Unix socket path of a debug server you \
                    started).",
    })
}

fn image_arch(session: &Session<'_>) -> Arch {
    match session.image() {
        Ok(Ok((_, image))) => Arch::from_image(&image.info.architecture),
        _ => Arch::Other,
    }
}

fn open(
    session: &Session<'_>,
    registry: &Registry,
    endpoint: &Endpoint,
    placement: Option<Placement>,
    module: Option<String>,
    advance: bool,
    options: &Options,
) -> Result<Value> {
    endpoint.check()?;
    if let Some(module) = &module {
        ensure!(
            !module.is_empty() && module.len() <= 4096,
            "module must be 1 to 4096 bytes"
        );
    }
    if registry.contains(session.binary_id) {
        bail!(
            "this session already has a debugger connection for this binary; use it, or close \
             it with debug_close first"
        );
    }
    let action = Action::Open {
        endpoint: endpoint.clone(),
        placement,
        module: module.clone(),
        advance,
    };
    let fallback = image_arch(session);
    let mut connection = match Connection::open(session.binary_id, endpoint.clone(), fallback) {
        Ok(connection) => connection,
        Err(error) => return Ok(error_reply(session, &action, &error)),
    };
    connection.placement = placement;
    connection.module = module;
    let advanced = match advance_to_libraries(&mut connection, advance, options) {
        Ok(advanced) => advanced,
        Err(error) => Some(json!({"status": "failed", "message": format!("{error:#}")})),
    };
    let mut reply = stop_reply(session, &mut connection, &action, options);
    if let Some(advanced) = advanced {
        reply["advanced_to_program_entry"] = advanced;
    }
    if connection.client.state == RunState::Running {
        reply["target_left_running"] = json!(true);
        reply["warning"] = json!(
            "The target is running now: it was resumed to reach the program entry and has not stopped. Use debug_run wait or interrupt."
        );
    }
    reply["connection"]["opened"] = json!(true);
    registry.insert(connection)?;
    Ok(reply)
}

fn act(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    options: &Options,
) -> Result<Value> {
    if let Some(reason) = connection.client.lost.clone() {
        return Ok(lost_reply(session, connection, action, &reason));
    }
    let outcome = match action {
        Action::Stop => Ok(stop_reply(session, connection, action, options)),
        Action::State => Ok(state_reply(session, connection, action, options)),
        Action::Breakpoints => Ok(breakpoints_reply(session, connection, action)),
        Action::Registers { names, thread } => registers(
            session,
            connection,
            action,
            names,
            thread.as_deref(),
            options,
        ),
        Action::Threads { offset, limit } => {
            threads_reply(session, connection, action, *offset, *limit, options)
        }
        Action::Frames { thread, limit } => frames_reply(
            session,
            connection,
            action,
            thread.as_deref(),
            *limit,
            options,
        ),
        Action::Watch {
            set,
            kind,
            length,
            at,
        } => watch(session, connection, action, *set, *kind, *length, at),
        Action::WriteMemory { at, bytes } => write_memory(session, connection, action, at, bytes),
        Action::WriteRegister {
            name,
            value,
            thread,
        } => write_register(session, connection, action, name, value, thread.as_deref()),
        Action::Memory { at, length } => memory(session, connection, action, at, *length),
        Action::Break { set, hardware, at } => {
            breakpoint(session, connection, action, *set, *hardware, at)
        }
        Action::Continue
        | Action::Step
        | Action::StepThread { .. }
        | Action::Wait
        | Action::Interrupt => run(session, connection, action, options),
        Action::Open { .. } | Action::Close { .. } => unreachable!("handled by call"),
    };
    match outcome {
        Ok(reply) => Ok(reply),
        Err(error) => {
            if let Some(reason) = connection.client.lost.clone() {
                return Ok(lost_reply(session, connection, action, &reason));
            }
            // Argument errors are errors of the call; protocol errors are
            // answers with their status.
            if error.downcast_ref::<ArgumentError>().is_some() {
                return Err(error);
            }
            let mut reply = error_reply(session, action, &error);
            reply["connection"] = connection_json(connection, options.detail);
            Ok(reply)
        }
    }
}

/// A mistake in the call's arguments (not a debugger failure).
#[derive(Debug)]
struct ArgumentError(String);

impl std::fmt::Display for ArgumentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ArgumentError {}

fn argument_error(message: impl Into<String>) -> anyhow::Error {
    anyhow::Error::new(ArgumentError(message.into()))
}

fn state_name(connection: &Connection) -> &'static str {
    if connection.client.lost.is_some() {
        return "lost";
    }
    match connection.client.state {
        RunState::Stopped => "stopped",
        RunState::Running => "running",
        RunState::Exited => "exited",
    }
}

fn connection_json(connection: &mut Connection, detail: Detail) -> Value {
    let mut value = json!({
        "state": state_name(connection),
        "transport": connection.endpoint.kind(),
        "stops": connection.stops,
        "breakpoints": connection.breakpoints.len(),
        "architecture": connection.client.layout.arch.name(),
    });
    if detail == Detail::Full {
        value["endpoint"] = connection.endpoint.describe();
        value["ack_mode"] = json!(connection.client.ack_mode());
        value["server_features"] = json!(connection.client.features.list);
        value["register_layout"] = json!({
            "source": connection.client.layout.source,
            "described_architecture": connection.client.layout.described_arch,
            "registers": connection.client.layout.registers.len(),
        });
        value["opened_ms_ago"] = json!(connection.opened.elapsed().as_millis() as u64);
        value["diagnostics"] = connection.client.diagnostics();
    }
    value
}

fn lost_reply(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    reason: &str,
) -> Value {
    json!({
        "status": "lost",
        "binary_id": session.binary_id,
        "action": action.name(),
        "connection": {
            "state": "lost",
            "transport": connection.endpoint.kind(),
            "stops": connection.stops,
            "diagnostics": connection.client.diagnostics(),
        },
        "message": format!("The connection to the debug server ended: {reason}. Nothing more \
                            can be read from the process through it."),
        "next": "debug_close removes the connection; debug_open connects again.",
    })
}

fn breakpoints_reply(session: &Session<'_>, connection: &mut Connection, action: &Action) -> Value {
    let rows: Vec<Value> = connection
        .breakpoints
        .iter()
        .map(|(address, breakpoint)| {
            json!({
                "address": hex(*address),
                "kind": if breakpoint.hardware { "hardware" } else { "software" },
                "static_address": breakpoint.static_address.map(hex),
                "function": breakpoint.function,
            })
        })
        .collect();
    json!({
        "status": "complete",
        "binary_id": session.binary_id,
        "action": action.name(),
        "connection": {"state": state_name(connection)},
        "breakpoints": rows,
        "watchpoints": connection.watchpoints.iter().map(|(address, watch)| json!({
            "address": hex(*address),
            "kind": watch.kind_name(),
            "length": watch.length,
            "static_address": watch.static_address.map(hex),
        })).collect::<Vec<_>>(),
        "pending": connection.pending.iter().map(|pending| json!({
            "static_address": hex(pending.static_address),
            "function": pending.function,
            "module": connection.module,
        })).collect::<Vec<_>>(),
        "note": "Breakpoints and watchpoints this connection set. address is the run-time \
                 address; static_address is zword's address of it, inferred from the slide. \
                 pending: breakpoints in a library not mapped yet, placed when the loader \
                 maps it.",
    })
}

fn state_reply(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    options: &Options,
) -> Value {
    let mut reply = json!({
        "status": "complete",
        "binary_id": session.binary_id,
        "action": action.name(),
        "connection": connection_json(connection, options.detail),
    });
    let slide = slide(session, connection);
    reply["load"] = load_json(connection, &slide, Detail::Full);
    reply["caller_changes"] = json!({
        "count": connection.caller_change_count,
        "changes": connection.caller_changes,
        "note": "What the caller wrote into the process with debug_write, in order (the \
                 first 256). These are the caller's changes, not the program's behaviour.",
    });
    if let Some(hook) = connection.loader {
        reply["loader_hook"] = json!({
            "r_debug": hex(hook.r_debug),
            "r_brk": hex(hook.r_brk),
            "inserted": hook.inserted,
        });
    }
    reply
}

fn registers(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    names: &[String],
    thread: Option<&str>,
    options: &Options,
) -> Result<Value> {
    if names.len() > MAX_REGISTER_NAMES {
        return Err(argument_error(format!(
            "at most {MAX_REGISTER_NAMES} register names"
        )));
    }
    ensure_stopped(connection)?;
    let thread = select_for_registers(connection, thread)?;
    // Read the registers again: the process is stopped, so these are the
    // values now (the same as at the stop unless something wrote them).
    let read = connection.client.read_registers()?;
    let layout = &connection.client.layout;
    let mut values = Map::new();
    let mut missing = Vec::new();
    if names.is_empty() {
        for (index, value) in &read {
            let register = &layout.registers[*index];
            if options.detail == Detail::Brief && !register.general {
                continue;
            }
            values.insert(register.name.clone(), register_value(value.as_deref()));
        }
    } else {
        for name in names {
            let Some((index, register)) = layout
                .registers
                .iter()
                .enumerate()
                .find(|(_, register)| register.name.eq_ignore_ascii_case(name))
            else {
                return Err(argument_error(format!(
                    "no register {name:?} in this target's layout ({} registers; read with no \
                     names and detail full to list them)",
                    layout.registers.len()
                )));
            };
            match read.iter().find(|(at, _)| *at == index) {
                Some((_, value)) => {
                    values.insert(register.name.clone(), register_value(value.as_deref()));
                }
                None => missing.push((register.name.clone(), register.regnum)),
            }
        }
    }
    let mut partial_reasons = Vec::new();
    for (name, regnum) in missing {
        match connection.client.read_register(regnum) {
            Ok(value) => {
                values.insert(name, register_value(value.as_deref()));
            }
            Err(error) => {
                values.insert(name.clone(), Value::Null);
                partial_reasons.push(format!("{name}: {error:#}"));
            }
        }
    }
    let mut reply = json!({
        "status": if partial_reasons.is_empty() { "complete" } else { "partial" },
        "binary_id": session.binary_id,
        "action": action.name(),
        "connection": connection_json(connection, options.detail),
        "observed": {"registers": values, "thread": thread},
        "note": "Observed: read from the stopped process now, for observed.thread (the stop's \
                 thread unless thread was given). A null value is a register the \
                 server reports as unavailable. Brief answers show the integer core registers; \
                 detail full shows every register the layout lists.",
    });
    if !partial_reasons.is_empty() {
        reply["partial_reasons"] = json!(partial_reasons);
    }
    Ok(reply)
}

fn register_value(bytes: Option<&[u8]>) -> Value {
    match bytes {
        None => Value::Null,
        Some(bytes) => json!(debugger::register_text(bytes)),
    }
}

fn ensure_stopped(connection: &Connection) -> Result<()> {
    match connection.client.state {
        RunState::Stopped => Ok(()),
        RunState::Running => Err(argument_error(
            "the target is running: call debug_run with action wait (or interrupt) first",
        )),
        RunState::Exited => Err(argument_error(
            "the process has exited; nothing can be read from it",
        )),
    }
}

/// zword's address of a static location (a function name or a static
/// address), without any slide.
fn static_location(session: &Session<'_>, at: &Location) -> Result<(u64, Option<String>)> {
    match at {
        Location::Runtime(_) => Err(argument_error("a run-time address has no static form")),
        Location::Static(address) => Ok((*address, None)),
        Location::Function(name) => {
            let index = match session.functions(0, 1)? {
                Ok(index) => index,
                Err(response) => {
                    return Err(argument_error(format!(
                        "the function index is not ready ({}); repeat the call",
                        response["status"].as_str().unwrap_or("not ready")
                    )));
                }
            };
            match resolve(session, &index, &Subject::Name(name.clone())) {
                Resolution::Found(resolved) => match resolved.function {
                    Some(function) => Ok((function.address, Some(name.clone()))),
                    None => Err(argument_error(format!(
                        "{name:?} names no function in this binary (an import or data)"
                    ))),
                },
                Resolution::Response(response) => Err(argument_error(format!(
                    "function {name:?}: {} ({})",
                    response["status"].as_str().unwrap_or("not found"),
                    response["message"].as_str().unwrap_or("")
                ))),
            }
        }
    }
}

/// The thread register reads and writes use: the one given, or the
/// stop's. Selects it on the server.
fn select_for_registers(
    connection: &mut Connection,
    thread: Option<&str>,
) -> Result<Option<String>> {
    let thread = match thread {
        Some(thread) => {
            if !debugger::client::valid_thread_id(thread) {
                return Err(argument_error(format!("invalid thread id {thread:?}")));
            }
            Some(thread.to_owned())
        }
        None => connection
            .last_stop
            .as_ref()
            .and_then(|stop| stop.stop.thread.clone()),
    };
    if let Some(thread) = &thread {
        connection.client.select_thread(thread)?;
    }
    Ok(thread)
}

/// A location as a run-time address: (run-time, static, function name).
fn runtime_address(
    session: &Session<'_>,
    connection: &mut Connection,
    at: &Location,
) -> Result<(u64, Option<u64>, Option<String>)> {
    let static_address = match at {
        Location::Runtime(address) => {
            let slide = slide(session, connection);
            let static_address = slide
                .value
                .and_then(|value| u64::try_from(i128::from(*address) - value).ok());
            return Ok((*address, static_address, None));
        }
        Location::Static(address) => *address,
        Location::Function(name) => {
            let index = match session.functions(0, 1)? {
                Ok(index) => index,
                Err(response) => {
                    return Err(argument_error(format!(
                        "the function index is not ready ({}); repeat the call, or pass a \
                         run-time address",
                        response["status"].as_str().unwrap_or("not ready")
                    )));
                }
            };
            match resolve(session, &index, &Subject::Name(name.clone())) {
                Resolution::Found(resolved) => match resolved.function {
                    Some(function) => function.address,
                    None => {
                        return Err(argument_error(format!(
                            "{name:?} names no function in this binary (an import or data); \
                             pass a run-time address"
                        )));
                    }
                },
                Resolution::Response(response) => {
                    return Err(argument_error(format!(
                        "function {name:?}: {} ({})",
                        response["status"].as_str().unwrap_or("not found"),
                        response["message"].as_str().unwrap_or("")
                    )));
                }
            }
        }
    };
    let slide = slide(session, connection);
    let Some(value) = slide.value else {
        return Err(argument_error(format!(
            "the load address of this binary in the process is unknown ({}); pass a run-time \
             address, or give slide or load_address to debug_open",
            slide.reason.unwrap_or_else(|| "no source".to_owned())
        )));
    };
    let runtime = u64::try_from(i128::from(static_address) + value)
        .map_err(|_| argument_error("the slid address is outside the address space"))?;
    let name = match at {
        Location::Function(name) => Some(name.clone()),
        _ => None,
    };
    Ok((runtime, Some(static_address), name))
}

fn memory(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    at: &Location,
    length: usize,
) -> Result<Value> {
    if !(1..=MAX_MEMORY_READ).contains(&length) {
        return Err(argument_error(format!(
            "length must be 1 to {MAX_MEMORY_READ} bytes"
        )));
    }
    ensure_stopped(connection)?;
    let (address, static_address, _) = runtime_address(session, connection, at)?;
    let bytes = connection.client.read_memory(address, length)?;
    let complete = bytes.len() == length;
    let mut reply = json!({
        "status": if complete { "complete" } else { "partial" },
        "binary_id": session.binary_id,
        "action": action.name(),
        "connection": {"state": state_name(connection)},
        "observed": {
            "memory": {
                "address": hex(address),
                "requested": length,
                "length": bytes.len(),
                "hex": rsp::to_hex(&bytes),
                "text": printable(&bytes),
            },
        },
    });
    if let Some(static_address) = static_address {
        reply["mapping"] = json!({
            "static_address": hex(static_address),
            "note": "zword's address of the first byte, inferred from the slide.",
        });
        reply["inferred"] = json!(["mapping"]);
    }
    if !complete {
        reply["partial_reasons"] = json!([format!(
            "the server returned {} of {length} bytes (the rest is not readable)",
            bytes.len()
        )]);
    }
    Ok(reply)
}

/// Bytes as text: printable ASCII kept, everything else as `.`.
fn printable(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|&byte| {
            if (0x20..0x7f).contains(&byte) {
                byte as char
            } else {
                '.'
            }
        })
        .collect()
}

fn breakpoint(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    set: bool,
    hardware: bool,
    at: &Location,
) -> Result<Value> {
    ensure_stopped(connection)?;
    // A library not mapped yet: keep the breakpoint pending.
    if let Some(module) = connection.module.clone()
        && connection.placement.is_none()
        && !matches!(at, Location::Runtime(_))
        && !module_loaded(connection, &module)
    {
        return pending_breakpoint(session, connection, action, set, hardware, at, &module);
    }
    let (address, static_address, function) = runtime_address(session, connection, at)?;
    if set {
        if connection.breakpoints.contains_key(&address) {
            return Ok(json!({
                "status": "complete",
                "binary_id": session.binary_id,
                "action": action.name(),
                "breakpoint": {"address": hex(address), "already_set": true},
                "connection": {"state": state_name(connection)},
            }));
        }
        if connection.breakpoints.len() >= MAX_BREAKPOINTS {
            return Err(argument_error(format!(
                "this connection already has {MAX_BREAKPOINTS} breakpoints"
            )));
        }
        connection.client.breakpoint(true, hardware, address)?;
        connection.breakpoints.insert(
            address,
            Breakpoint {
                hardware,
                static_address,
                function: function.clone(),
            },
        );
    } else {
        let Some(existing) = connection.breakpoints.get(&address).cloned() else {
            return Err(argument_error(format!(
                "no breakpoint at {} (debug_read what breakpoints lists them)",
                hex(address)
            )));
        };
        connection
            .client
            .breakpoint(false, existing.hardware, address)?;
        connection.breakpoints.remove(&address);
        connection.note_removed(address);
    }
    let mut reply = json!({
        "status": "complete",
        "binary_id": session.binary_id,
        "action": action.name(),
        "breakpoint": {
            "address": hex(address),
            "kind": if hardware { "hardware" } else { "software" },
        },
        "connection": {"state": state_name(connection), "breakpoints": connection.breakpoints.len()},
        "next": if set {
            "debug_run with action continue runs to it."
        } else {
            "The breakpoint is removed from the process."
        },
    });
    if let Some(static_address) = static_address {
        reply["breakpoint"]["static_address"] = json!(hex(static_address));
        reply["inferred"] = json!(["breakpoint.static_address"]);
    }
    if let Some(function) = function {
        reply["breakpoint"]["function"] = json!(function);
    }
    Ok(reply)
}

fn run(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    options: &Options,
) -> Result<Value> {
    let deadline = Instant::now() + options.timeout;
    let mut passed = Passed::default();
    match action {
        Action::Continue | Action::Step | Action::StepThread { .. } => {
            match connection.client.state {
                RunState::Running => {
                    return Err(argument_error(
                        "the target is already running: use action wait or interrupt",
                    ));
                }
                RunState::Exited => {
                    return Err(argument_error("the process has exited"));
                }
                RunState::Stopped => {}
            }
            let step = !matches!(action, Action::Continue);
            // The thread to step: the one given, else the stop's.
            let thread = match action {
                Action::StepThread { thread } => {
                    if !debugger::client::valid_thread_id(thread) {
                        return Err(argument_error(format!("invalid thread id {thread:?}")));
                    }
                    Some(thread.clone())
                }
                _ => connection
                    .last_stop
                    .as_ref()
                    .and_then(|stop| stop.stop.thread.clone()),
            };
            match step_over(connection, thread.as_deref(), deadline, &mut passed)? {
                StepOver::NotNeeded => {}
                StepOver::Done(stop) => {
                    let plain = stop.signal == Some(5) && !stop.ended();
                    if step || !plain {
                        // The step was the action, or something else
                        // happened on it (a signal, an exit).
                        connection.record_stop(stop, None);
                        return Ok(finish_stop(session, connection, action, options, &passed));
                    }
                    connection.stepping = false;
                }
                StepOver::Running => {
                    return Ok(json!({
                        "status": "running",
                        "binary_id": session.binary_id,
                        "action": action.name(),
                        "retryable": true,
                        "connection": connection_json(connection, options.detail),
                        "message": "Stepping over the breakpoint at the pc did not finish \
                                    within timeout_ms; that breakpoint was removed. Call \
                                    debug_run with action wait or interrupt.",
                    }));
                }
            }
            let signal = connection.pending_signal.take();
            match (step, thread.as_deref()) {
                (true, Some(thread)) => connection.client.step_thread(thread, signal)?,
                (true, None) => connection.client.resume(true, signal)?,
                (false, _) => connection.client.resume(false, signal)?,
            }
            connection.stepping = step;
        }
        Action::Wait => {
            if connection.client.state != RunState::Running {
                let mut reply = stop_reply(session, connection, action, options);
                reply["note"] = json!("The target was not running; this is the last stop.");
                return Ok(reply);
            }
        }
        Action::Interrupt => {
            if connection.client.state != RunState::Running {
                return Err(argument_error("the target is not running"));
            }
            connection.client.interrupt()?;
            connection.interrupted = true;
        }
        _ => unreachable!("run actions only"),
    }
    let mut events = 0;
    let mut stale = 0_u64;
    loop {
        let Some(stop) = wait_passing(connection, deadline, &mut passed)? else {
            return Ok(json!({
                "passed_signals": passed_json(&passed),
                "status": "running",
                "binary_id": session.binary_id,
                "action": action.name(),
                "retryable": true,
                "connection": connection_json(connection, options.detail),
                "waited_ms": options.timeout.as_millis() as u64,
                "console_output": (!connection.client.console.is_empty())
                    .then(|| String::from_utf8_lossy(&connection.client.console).into_owned()),
                "message": "The target is still running: no stop within timeout_ms. This is \
                            not a stop. Call debug_run with action wait to keep waiting, or \
                            interrupt to stop it.",
            }));
        };
        let stepping = connection.stepping;
        connection.record_stop(stop, None);
        // A hit of a breakpoint removed since another thread reached it
        // (the server kept it pending): not a stop, resume.
        if !stepping && connection.stale_hit() && stale < MAX_STALE_HITS {
            stale += 1;
            connection.stale_hits += 1;
            connection.client.resume(false, None)?;
            continue;
        }
        // The dynamic loader's notification: handle it and go on, unless
        // the caller was stepping.
        let at_hook = connection.loader.is_some_and(|hook| {
            hook.inserted
                && connection.last_stop.as_ref().and_then(|stop| stop.pc) == Some(hook.r_brk)
        }) && connection
            .last_stop
            .as_ref()
            .is_some_and(|stop| stop.stop.signal == Some(5));
        if !at_hook || stepping || events >= MAX_LIBRARY_EVENTS {
            return Ok(finish_stop(session, connection, action, options, &passed));
        }
        events += 1;
        library_event(session, connection)?;
        let thread = connection
            .last_stop
            .as_ref()
            .and_then(|stop| stop.stop.thread.clone());
        match step_over(connection, thread.as_deref(), deadline, &mut passed)? {
            StepOver::Done(stop) => {
                if stop.signal != Some(5) || stop.ended() {
                    connection.record_stop(stop, None);
                    return Ok(finish_stop(session, connection, action, options, &passed));
                }
                connection.stepping = false;
            }
            StepOver::NotNeeded => {}
            StepOver::Running => continue,
        }
        let signal = connection.pending_signal.take();
        connection.client.resume(false, signal)?;
    }
}

fn passed_json(passed: &Passed) -> Option<Value> {
    (passed.count > 0).then(|| {
        json!({
            "count": passed.count,
            "signals": passed.signals,
            "note": "Signals the program received and zword delivered without stopping, as GDB \
                     does by default (SIGALRM, SIGURG, SIGCHLD, SIGIO, SIGVTALRM, SIGPROF, \
                     SIGWINCH), numbered as stop.signal_numbering says: gdb (16 is SIGURG) or \
                     target (Linux: 23 is SIGURG).",
        })
    })
}

/// The stop answer of a run call, with the signals passed on the way.
fn finish_stop(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    options: &Options,
    passed: &Passed,
) -> Value {
    let mut reply = stop_reply(session, connection, action, options);
    if let Some(passed) = passed_json(passed) {
        reply["observed"]["passed_signals"] = passed;
    }
    if let Some(signal) = connection.pending_signal {
        reply["observed"]["stop"]["delivered_on_resume"] = json!(signal);
    }
    if connection.stale_hits > 0 {
        reply["observed"]["stale_breakpoint_hits"] = json!({
            "count": std::mem::take(&mut connection.stale_hits),
            "note": "Hits of breakpoints you had removed, which other threads reached \
                     before the removal and the server reported afterwards; zword resumed \
                     past them, as GDB does.",
        });
    }
    reply
}

/// What stepping over a breakpoint at the pc gave.
enum StepOver {
    /// No breakpoint, loader hook or watchpoint needs stepping over.
    NotNeeded,
    /// The one instruction ran; its stop.
    Done(crate::debugger::Stop),
    /// It did not finish in time; the breakpoint stays out.
    Running,
}

/// Resuming at one of our breakpoints (or the loader hook) would stop on it
/// again at once, and on AArch64 a watchpoint stops before the access:
/// remove them, step `thread` one instruction, put them back, as GDB does.
fn step_over(
    connection: &mut Connection,
    thread: Option<&str>,
    deadline: Instant,
    passed: &mut Passed,
) -> Result<StepOver> {
    let stop_thread = connection
        .last_stop
        .as_ref()
        .and_then(|stop| stop.stop.thread.clone());
    // The pc of the thread to step.
    let pc = if thread.is_some() && thread != stop_thread.as_deref() {
        connection
            .client
            .select_thread(thread.unwrap_or_default())?;
        let pc_name = connection.client.layout.arch.pc();
        let pc_index = connection
            .client
            .layout
            .registers
            .iter()
            .position(|register| register.name.eq_ignore_ascii_case(pc_name));
        let read = connection.client.read_registers()?;
        pc_index.and_then(|index| {
            read.iter()
                .find(|(at, _)| *at == index)
                .and_then(|(_, value)| value.as_deref())
                .map(debugger::le_value)
        })
    } else {
        connection.last_stop.as_ref().and_then(|stop| stop.pc)
    };
    let Some(pc) = pc else {
        return Ok(StepOver::NotNeeded);
    };
    let breakpoint = connection.breakpoints.get(&pc).map(|bp| bp.hardware);
    let hook = connection
        .loader
        .is_some_and(|hook| hook.inserted && hook.r_brk == pc);
    let watches_first = connection.client.layout.arch == Arch::Aarch64
        && thread == stop_thread.as_deref()
        && connection
            .last_stop
            .as_ref()
            .is_some_and(|stop| stop.reason == "watchpoint");
    if breakpoint.is_none() && !hook && !watches_first {
        return Ok(StepOver::NotNeeded);
    }
    let code_breakpoint = breakpoint.map(Some).unwrap_or(hook.then_some(false));
    if let Some(hardware) = code_breakpoint {
        connection.client.breakpoint(false, hardware, pc)?;
    }
    let watches: Vec<(u64, debugger::Watchpoint)> = if watches_first {
        connection
            .watchpoints
            .iter()
            .map(|(address, watch)| (*address, watch.clone()))
            .collect()
    } else {
        Vec::new()
    };
    for (address, watch) in &watches {
        connection
            .client
            .watchpoint(false, watch.kind, *address, watch.length)?;
    }
    let signal = connection.pending_signal.take();
    match thread {
        Some(thread) => connection.client.step_thread(thread, signal)?,
        None => connection.client.resume(true, signal)?,
    }
    connection.stepping = true;
    // A quiet signal that arrives during this one instruction is held and
    // delivered with the resume after it, once the breakpoint is back:
    // stepping with it would enter the signal handler with the breakpoint
    // still out.
    let mut held = None;
    let stepped = loop {
        match connection.client.wait_stop(deadline) {
            Ok(Some(stop))
                if !stop.ended()
                    && stop
                        .signal
                        .is_some_and(|signal| connection.client.is_quiet_signal(signal))
                    && passed.count < MAX_PASSED_SIGNALS =>
            {
                held = stop.signal;
                passed.count += 1;
                if passed.signals.len() < 16 {
                    passed.signals.extend(stop.signal);
                }
                match thread {
                    Some(thread) => connection.client.step_thread(thread, None)?,
                    None => connection.client.resume(true, None)?,
                }
            }
            other => break other,
        }
    };
    match stepped? {
        Some(stop) => {
            if connection.client.state == RunState::Stopped {
                if let Some(hardware) = code_breakpoint {
                    connection.client.breakpoint(true, hardware, pc)?;
                }
                for (address, watch) in &watches {
                    connection
                        .client
                        .watchpoint(true, watch.kind, *address, watch.length)?;
                }
            }
            if connection.pending_signal.is_none() {
                connection.pending_signal = held;
            }
            Ok(StepOver::Done(stop))
        }
        None => {
            // The one instruction has not finished in time (a system call
            // that blocks): what was taken out stays out.
            connection.breakpoints.remove(&pc);
            if hook && let Some(hook) = connection.loader.as_mut() {
                hook.inserted = false;
            }
            for (address, _) in &watches {
                connection.watchpoints.remove(address);
            }
            Ok(StepOver::Running)
        }
    }
}

fn module_loaded(connection: &Connection, module: &str) -> bool {
    connection
        .load
        .libraries
        .iter()
        .any(|(name, _)| name == module || name.rsplit('/').next() == Some(module))
}

/// For a binary that is a shared object (`module`), the first stop is
/// usually in the dynamic loader, before it has mapped the program's
/// libraries, so the svr4 list does not name the module yet. Run to the
/// program's entry point (auxv AT_ENTRY), where every library the program
/// needs is mapped, and read the list again. `None` when nothing was done.
///
/// This resumes the target, so loader-time code of the program runs. It is
/// done only when the caller asked (`advance`); otherwise the reply says
/// that the module is not mapped yet and how to ask.
fn advance_to_libraries(
    connection: &mut Connection,
    advance: bool,
    options: &Options,
) -> Result<Option<Value>> {
    let Some(module) = connection.module.clone() else {
        return Ok(None);
    };
    if module_loaded(connection, &module)
        || connection.client.state != RunState::Stopped
        || connection.placement.is_some()
    {
        return Ok(None);
    }
    if !advance {
        return Ok(Some(json!({
            "status": "not_run",
            "reason": "the module is not mapped at this stop and the target was not resumed: \
                       opening never runs the program on its own. Pass advance true to run it \
                       to its entry point (its loader and library initialisers execute), or \
                       give slide or load_address",
        })));
    }
    let Some(entry) = connection.load.auxv_entry else {
        return Ok(Some(json!({
            "status": "not_run",
            "reason": "the server reports no program entry (auxv AT_ENTRY)",
        })));
    };
    if connection.last_stop.as_ref().and_then(|stop| stop.pc) == Some(entry) {
        return Ok(None);
    }
    let deadline = Instant::now() + options.timeout.max(Duration::from_secs(2));
    let preset = connection.breakpoints.contains_key(&entry);
    if !preset {
        connection.client.breakpoint(true, false, entry)?;
    }
    let signal = connection.pending_signal.take();
    connection.client.resume(false, signal)?;
    let mut passed = Passed::default();
    let stop = wait_passing(connection, deadline, &mut passed)?;
    let Some(stop) = stop else {
        return Ok(Some(json!({
            "status": "running",
            "reason": "the program did not reach its entry point within timeout_ms; it is \
                       still running (debug_run wait or interrupt)",
        })));
    };
    if !preset && connection.client.state == RunState::Stopped {
        connection.client.breakpoint(false, false, entry)?;
    }
    let reached = !stop.ended();
    connection.record_stop(stop, reached.then_some("program_entry"));
    let mut hook = Value::Null;
    if reached {
        let facts = connection.client.load_facts();
        connection.load.libraries = facts.libraries;
        // Not mapped at the entry: it may be loaded later (dlopen). Watch
        // the loader's notification so its slide is known when it is.
        if !module_loaded(connection, &module) {
            hook = match ensure_loader_hook(connection) {
                Ok(()) => json!("set"),
                Err(error) => json!(format!("not set: {error:#}")),
            };
        }
    }
    Ok(Some(json!({
        "status": if reached && module_loaded(connection, &module) {
            "complete"
        } else {
            "partial"
        },
        "entry": hex(entry),
        "passed_signals": passed.count,
        "libraries": connection.load.libraries.len(),
        "loader_hook": hook,
        "note": "The first stop was in the dynamic loader, before it mapped the program's \
                 libraries; zword ran the program to its entry point so the svr4 list names \
                 them. The stop reported here is that one.",
    })))
}

/// Quiet signals delivered during one call.
#[derive(Default)]
struct Passed {
    count: u64,
    /// The first 16, in order.
    signals: Vec<u8>,
}

/// Wait for a stop, delivering the signals GDB passes without stopping
/// (SIGURG of Go's preemption, SIGALRM, SIGCHLD, ...) and waiting on.
fn wait_passing(
    connection: &mut Connection,
    deadline: Instant,
    passed: &mut Passed,
) -> Result<Option<crate::debugger::Stop>> {
    loop {
        match connection.client.wait_stop(deadline)? {
            Some(stop)
                if !stop.ended()
                    && stop.flag("swbreak").is_none()
                    && stop.flag("hwbreak").is_none()
                    && stop
                        .signal
                        .is_some_and(|signal| connection.client.is_quiet_signal(signal))
                    && passed.count < MAX_PASSED_SIGNALS =>
            {
                let signal = stop.signal.expect("checked");
                passed.count += 1;
                if passed.signals.len() < 16 {
                    passed.signals.push(signal);
                }
                let stepping = connection.stepping;
                connection.client.resume(stepping, Some(signal))?;
            }
            other => return Ok(other),
        }
    }
}

/// The slide and where it came from.
struct Slide {
    value: Option<i128>,
    source: &'static str,
    /// Why there is no value, or a doubt about it.
    reason: Option<String>,
    /// The process's bytes at the run-time entry against the stored bytes
    /// at the static entry.
    entry_bytes_match: Option<bool>,
}

fn slide(session: &Session<'_>, connection: &mut Connection) -> Slide {
    let none = |source, reason: String| Slide {
        value: None,
        source,
        reason: Some(reason),
        entry_bytes_match: None,
    };
    let image = match session.image() {
        Ok(Ok((_, image))) => image.clone(),
        Ok(Err(message)) => {
            return none(
                "none",
                format!("the stored binary is unsupported: {message}"),
            );
        }
        Err(error) => return none("none", format!("cannot open the stored binary: {error:#}")),
    };
    match connection.placement {
        Some(Placement::Slide(slide)) => {
            return Slide {
                value: Some(i128::from(slide)),
                source: "user_slide",
                reason: None,
                entry_bytes_match: None,
            };
        }
        Some(Placement::LoadAddress(address)) => {
            let Some(base) = image
                .info
                .segments
                .iter()
                .filter(|segment| segment.memory_size > 0)
                .map(|segment| segment.address)
                .min()
            else {
                return none(
                    "user_load_address",
                    "the image has no mapped segment".to_owned(),
                );
            };
            return Slide {
                value: Some(i128::from(address) - i128::from(base)),
                source: "user_load_address",
                reason: None,
                entry_bytes_match: None,
            };
        }
        None => {}
    }
    if let Some(module) = connection.module.clone() {
        let found =
            connection.load.libraries.iter().find(|(name, _)| {
                name == &module || name.rsplit('/').next() == Some(module.as_str())
            });
        if found.is_none() && connection.client.state == RunState::Stopped {
            // The list grows as the loader maps libraries: read it again.
            let facts = connection.client.load_facts();
            if !facts.libraries.is_empty() {
                connection.load.libraries = facts.libraries;
            }
        }
        return match connection
            .load
            .libraries
            .iter()
            .find(|(name, _)| name == &module || name.rsplit('/').next() == Some(module.as_str()))
        {
            Some((_, l_addr)) => Slide {
                value: Some(i128::from(*l_addr)),
                source: "svr4_l_addr",
                reason: None,
                entry_bytes_match: None,
            },
            None => none(
                "svr4_l_addr",
                format!(
                    "{module:?} is not in the server's svr4 library list (yet): continue past \
                     the dynamic loader, or give slide or load_address"
                ),
            ),
        };
    }
    if let (Some(runtime_entry), Some(entry)) = (connection.load.auxv_entry, image.info.entry) {
        let value = i128::from(runtime_entry) - i128::from(entry);
        let entry_bytes_match = match connection.entry_check {
            Some((checked, matched)) if checked == value => matched,
            _ => {
                let matched = (connection.client.state == RunState::Stopped)
                    .then(|| {
                        let stored = image.read_mapped_bytes(entry, 16).ok()?;
                        let live = connection.client.read_memory(runtime_entry, 16).ok()?;
                        Some(entry_window_matches(
                            &image,
                            entry,
                            value,
                            &stored.bytes,
                            &live,
                        ))
                    })
                    .flatten();
                if connection.client.state == RunState::Stopped {
                    connection.entry_check = Some((value, matched));
                }
                matched
            }
        };
        return Slide {
            value: Some(value),
            source: "auxv_entry",
            reason: (entry_bytes_match == Some(false)).then(|| {
                "the process's bytes at its entry point differ from the stored binary's: the \
                 stored binary may not be the main program (pass module for a shared object, \
                 or slide)"
                    .to_owned()
            }),
            entry_bytes_match,
        };
    }
    if let Some(text) = connection.load.text_offset {
        return Slide {
            value: Some(i128::from(text)),
            source: "qoffsets_text",
            reason: None,
            entry_bytes_match: None,
        };
    }
    let mut reasons = connection.load.notes.clone();
    if image.info.entry.is_none() {
        reasons.push("the stored binary declares no entry point".to_owned());
    }
    none(
        "none",
        format!(
            "the server reported no load address ({}); give slide or load_address to debug_open",
            reasons.join("; ")
        ),
    )
}

/// Whether the live bytes at the entry point match the stored image at the
/// static entry `entry` with `slide` applied. For a PE32 image the comparison
/// accounts for its `HIGHLOW` base relocations: a word listed in the .reloc
/// directory matches when the live word is the stored word plus the slide.
fn entry_window_matches(
    image: &crate::image::Image,
    entry: u64,
    slide: i128,
    stored: &[u8],
    live: &[u8],
) -> bool {
    let common = stored.len().min(live.len());
    if common == 0 {
        return false;
    }
    if stored[..common] == live[..common] {
        return true;
    }
    let Ok(Some(relocations)) = image.read_pe32_base_relocations(65536) else {
        return false;
    };
    let end = entry.saturating_add(common as u64);
    let mut covered = vec![false; common];
    for &slot in &relocations.slots {
        if slot < entry || slot + 4 > end {
            continue;
        }
        let at = (slot - entry) as usize;
        let stored_word = i128::from(u32::from_le_bytes(
            stored[at..at + 4].try_into().expect("4 bytes"),
        ));
        let live_word = i128::from(u32::from_le_bytes(
            live[at..at + 4].try_into().expect("4 bytes"),
        ));
        if live_word != (stored_word + slide).rem_euclid(1 << 32) {
            return false;
        }
        covered[at..at + 4].fill(true);
    }
    (0..common).all(|index| covered[index] || stored[index] == live[index])
}

fn load_json(connection: &Connection, slide: &Slide, detail: Detail) -> Value {
    let mut value = json!({
        "slide": slide.value.map(signed_hex),
        "slide_source": slide.source,
    });
    if let Some(reason) = &slide.reason {
        value["slide_note"] = json!(reason);
    }
    if let Some(matched) = slide.entry_bytes_match {
        value["entry_bytes_match"] = json!(matched);
    }
    if detail == Detail::Full {
        let load = &connection.load;
        value["observed"] = json!({
            "auxv_entry": load.auxv_entry.map(hex),
            "auxv_phdr": load.auxv_phdr.map(hex),
            "auxv_interpreter_base": load.auxv_base.map(hex),
            "qoffsets_text": load.text_offset.map(hex),
            "libraries": load.libraries.iter().take(64).map(|(name, l_addr)| {
                json!({"name": name, "l_addr": hex(*l_addr)})
            }).collect::<Vec<_>>(),
            "library_count": load.libraries.len(),
            "notes": load.notes,
        });
    }
    value
}

fn signed_hex(value: i128) -> String {
    if value < 0 {
        format!("-0x{:x}", -value)
    } else {
        format!("0x{value:x}")
    }
}

/// The decoded text of the instruction bytes (zword's decoder).
fn decode(arch: Arch, address: u64, bytes: &[u8]) -> Option<(String, usize)> {
    match arch {
        Arch::X86 | Arch::X86_64 => {
            use iced_x86::{Decoder, DecoderOptions, Formatter, MasmFormatter};
            let bitness = if arch == Arch::X86 { 32 } else { 64 };
            let mut decoder = Decoder::with_ip(bitness, bytes, address, DecoderOptions::NONE);
            if !decoder.can_decode() {
                return None;
            }
            let instruction = decoder.decode();
            if instruction.is_invalid() {
                return None;
            }
            let mut text = String::new();
            MasmFormatter::new().format(&instruction, &mut text);
            Some((text, instruction.len()))
        }
        Arch::Aarch64 => {
            let word = bytes.get(..4)?;
            let instruction = crate::aarch64::decode(word).ok()?;
            Some((instruction.to_string(), 4))
        }
        Arch::Other => None,
    }
}

/// The full report of the connection's last stop.
fn stop_reply(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    options: &Options,
) -> Value {
    let Some(record) = connection.last_stop.clone() else {
        return json!({
            "status": "failed",
            "binary_id": session.binary_id,
            "action": action.name(),
            "message": "no stop has been read on this connection",
        });
    };
    let detail = options.detail;
    let arch = connection.client.layout.arch;
    let mut partial_reasons: Vec<String> = record.read_errors.clone();
    let stop = &record.stop;
    let mut stop_json = json!({
        "sequence": record.sequence,
        "reason": record.reason,
        "signal": stop.signal,
        "signal_numbering": if connection.client.native_signals() { "target" } else { "gdb" },
        "thread": stop.thread,
    });
    if let Some(code) = stop.exited {
        stop_json["exit_code"] = json!(code);
    }
    if let Some(signal) = stop.killed {
        stop_json["terminated_by_signal"] = json!(signal);
    }
    if detail == Detail::Full {
        stop_json["packet"] = json!(stop.packet);
        stop_json["at_ms"] = json!(record.at_ms);
    }
    let mut observed = json!({ "stop": stop_json });
    if let Some(pc) = record.pc {
        observed["pc"] = json!(hex(pc));
    }
    if !record.registers.is_empty() {
        observed["registers"] = Value::Object(connection.register_values(detail == Detail::Brief));
    }
    if !record.instruction.is_empty() {
        observed["instruction_bytes"] = json!(rsp::to_hex(&record.instruction));
    }
    if !record.console.is_empty() {
        observed["console_output"] = json!(String::from_utf8_lossy(&record.console));
    }
    if let Some(count) = record.thread_count {
        observed["threads"] = json!(count);
    }
    if let Some(mut watch) = watch_hit(&record.stop) {
        // lldb-server names the address but not the kind: it is the kind of
        // the watchpoint zword set there.
        if watch["kind"] == "unknown"
            && let Some(known) = watch["address"]
                .as_str()
                .and_then(|text| parse_hex(text).ok())
                .and_then(|address| connection.watchpoints.get(&address))
        {
            watch["kind"] = json!(known.kind_name());
        }
        observed["stop"]["watch"] = watch;
    }
    if !connection.library_events.is_empty() {
        observed["library_events"] = json!(std::mem::take(&mut connection.library_events));
    }
    let mut reply = json!({
        "binary_id": session.binary_id,
        "action": action.name(),
        "connection": connection_json(connection, detail),
        "observed": observed,
    });
    if connection.caller_change_count > 0 {
        reply["caller_changes"] = json!(connection.caller_change_count);
    }
    if !connection.pending.is_empty() {
        reply["pending_breakpoints"] = json!(connection.pending.len());
    }
    let mut inferred = Vec::new();
    let mut length = record.instruction.len();
    if let Some(pc) = record.pc
        && let Some((text, used)) = decode(arch, pc, &record.instruction)
    {
        reply["decoded"] = json!({"instruction": text, "length": used});
        inferred.push("decoded");
        length = used;
    }
    let image = arch_check(session, connection);
    if let Some(reason) = image {
        partial_reasons.push(reason);
    }
    let slide = slide(session, connection);
    let mut mapping = match (record.pc, slide.value) {
        (None, _) if stop.ended() => json!({"status": "not_applicable",
            "note": "The process has ended; there is no program counter."}),
        (None, _) => json!({"status": "unmapped", "reason": "no program counter was read"}),
        (Some(_), None) => json!({
            "status": "unmapped",
            "reason": slide.reason.clone().unwrap_or_default(),
        }),
        (Some(pc), Some(value)) => map_address(
            session,
            pc,
            value,
            &record.instruction[..length.min(record.instruction.len())],
            detail,
        ),
    };
    for (key, value) in load_json(connection, &slide, detail)
        .as_object()
        .cloned()
        .unwrap_or_default()
    {
        mapping[key] = value;
    }
    match mapping["status"].as_str() {
        Some("mapped" | "not_applicable") => {}
        Some(status) => partial_reasons.push(format!("mapping: {status}")),
        None => {}
    }
    if let Some(reason) = &slide.reason
        && slide.value.is_some()
    {
        partial_reasons.push(format!("slide: {reason}"));
    }
    reply["mapping"] = mapping;
    inferred.push("mapping");
    reply["inferred"] = json!(inferred);
    reply["status"] = json!(if partial_reasons.is_empty() {
        "complete"
    } else {
        "partial"
    });
    if !partial_reasons.is_empty() {
        reply["partial_reasons"] = json!(partial_reasons);
    }
    reply["next"] = json!(match connection.client.state {
        RunState::Stopped =>
            "Read with debug_read (registers, memory), set breakpoints with \
                               debug_breakpoint, resume with debug_run (continue or step).",
        RunState::Exited => "The process has ended. debug_close ends the connection.",
        RunState::Running => "The target is running: debug_run with action wait or interrupt.",
    });
    if detail == Detail::Full {
        reply["note"] = json!(
            "observed: read from the process at that moment through the debug server. decoded: \
             zword's decoding of the observed bytes. mapping: zword's static view (function, \
             pseudocode line) at the run-time address minus the slide, inferred."
        );
    }
    reply
}

/// A reason when the server's architecture is not the stored binary's.
fn arch_check(session: &Session<'_>, connection: &Connection) -> Option<String> {
    let image = image_arch(session);
    let live = connection.client.layout.arch;
    (image != Arch::Other && live != Arch::Other && image != live).then(|| {
        format!(
            "architecture: the debug server's target is {} but the stored binary is {}: the \
             process is not this binary",
            live.name(),
            image.name()
        )
    })
}

/// zword's function and pseudocode line for a run-time address.
fn map_address(
    session: &Session<'_>,
    runtime: u64,
    slide: i128,
    observed: &[u8],
    detail: Detail,
) -> Value {
    let Ok(address) = u64::try_from(i128::from(runtime) - slide) else {
        return json!({"status": "outside_image", "reason": "the address minus the slide is outside the address space"});
    };
    let mut mapping = json!({ "static_address": hex(address) });
    let image = match session.image() {
        Ok(Ok((_, image))) => image.clone(),
        _ => {
            mapping["status"] = json!("unmapped");
            mapping["reason"] = json!("the stored binary cannot be opened for analysis");
            return mapping;
        }
    };
    let inside = image.info.segments.iter().any(|segment| {
        segment.memory_size > 0
            && address >= segment.address
            && address - segment.address < segment.memory_size
    });
    if !inside {
        mapping["status"] = json!("outside_image");
        mapping["reason"] = json!(
            "the address is in no segment of the stored binary: code of another module (the \
             dynamic loader, a shared library) or of the run-time heap"
        );
        return mapping;
    }
    if !observed.is_empty()
        && let Ok(stored) = image.read_mapped_bytes(address, observed.len())
    {
        mapping["stored_bytes_match"] = json!(stored.bytes == observed);
        if stored.bytes != observed && detail == Detail::Full {
            mapping["stored_bytes"] = json!(rsp::to_hex(&stored.bytes));
        }
    }
    let at = match super::function_at(session, address) {
        Ok(value) => value,
        Err(error) => {
            mapping["status"] = json!("failed");
            mapping["reason"] = json!(format!("function lookup: {error:#}"));
            return mapping;
        }
    };
    if at["status"] == "preparing" {
        mapping["status"] = json!("preparing");
        mapping["reason"] = json!(
            "zword is still building this binary's function index; repeat with debug_read what \
             stop (the stop is kept)"
        );
        return mapping;
    }
    let Some(function) = at.get("function").filter(|function| !function.is_null()) else {
        mapping["status"] = json!("no_function");
        mapping["reason"] = json!(match at["match"].as_str() {
            Some("unresolved") =>
                "an indexed function's extent covers the address, but no \
                                   recovered instruction does",
            Some("gap") => "the address is between indexed functions",
            _ => "no indexed function holds the address",
        });
        return mapping;
    };
    let entry = function["address"]
        .as_str()
        .and_then(|text| parse_hex(text).ok())
        .unwrap_or(address);
    // ELF ARM mapping symbols ($x, $d, $x.0) mark code and data, they are
    // not names: prefer an alias that is a name.
    let mapping_symbol = |name: &str| {
        let mut parts = name.splitn(2, '.');
        matches!(parts.next(), Some("$x" | "$d" | "$t" | "$a"))
    };
    let name = function
        .get("names")
        .and_then(Value::as_array)
        .and_then(|names| {
            names
                .iter()
                .filter_map(Value::as_str)
                .find(|name| !mapping_symbol(name))
                .map(|name| json!(name))
        })
        .or_else(|| function.get("name").cloned());
    mapping["function"] = json!({
        "name": name,
        "address": function["address"],
        "offset": address - entry,
    });
    let line = pseudocode_line(session, entry, address, detail);
    let line_status = line["status"].as_str().unwrap_or("").to_owned();
    mapping["line"] = line;
    mapping["status"] = json!(match line_status.as_str() {
        "exact" | "preceding" | "following" => "mapped",
        "preparing" => "preparing",
        _ => "no_line",
    });
    mapping
}

/// The pseudocode line whose source instruction is `address`, or the last
/// line before it.
fn pseudocode_line(session: &Session<'_>, entry: u64, address: u64, detail: Detail) -> Value {
    let mut offset = 0;
    let mut best: Option<(u64, usize, String)> = None;
    let mut following: Option<(u64, usize, String)> = None;
    let mut exact: Option<(usize, String, u64)> = None;
    let mut lines_seen: Vec<(usize, String)> = Vec::new();
    let mut decompilation_status = Value::Null;
    for _ in 0..MAX_LINE_PAGES {
        let result = match super::decompile(
            session,
            &Subject::Address(entry),
            DecompileOptions {
                offset,
                max_bytes: super::MAX_DECOMPILE_BYTES,
                with_evidence: true,
                ..DecompileOptions::default()
            },
        ) {
            Ok(result) => result,
            Err(error) => return json!({"status": "failed", "reason": format!("{error:#}")}),
        };
        if result["status"] == "preparing" {
            return json!({"status": "preparing", "reason": "decompilation did not finish within the budget; repeat"});
        }
        let Some(lines) = result["lines"].as_array() else {
            return json!({
                "status": result["status"].clone(),
                "reason": result["message"].clone(),
            });
        };
        decompilation_status = result["decompilation"]["status"].clone();
        for (index, line) in lines.iter().enumerate() {
            let number = offset + index;
            let text = line["text"].as_str().unwrap_or("").to_owned();
            if detail == Detail::Full && lines_seen.len() < 4096 {
                lines_seen.push((number, text.clone()));
            }
            let Some(source) = line["source"]["address"]
                .as_str()
                .and_then(|text| parse_hex(text).ok())
            else {
                continue;
            };
            let size = line["source"]["size"].as_u64().unwrap_or(1).max(1);
            // The line's own instruction, or a call it renders, covers the
            // address: an exact match.
            let covers = |start: u64, size: u64| address >= start && address - start < size;
            let call_hit = line["call_sites"].as_array().is_some_and(|sites| {
                sites.iter().any(|site| {
                    site["address"]
                        .as_str()
                        .and_then(|text| parse_hex(text).ok())
                        .is_some_and(|start| covers(start, site["size"].as_u64().unwrap_or(1)))
                })
            });
            if covers(source, size) || call_hit {
                if exact.is_none() {
                    exact = Some((number, text.clone(), source));
                }
            } else if source <= address && best.as_ref().is_none_or(|(at, _, _)| source > *at) {
                best = Some((source, number, text.clone()));
            } else if source > address && following.as_ref().is_none_or(|(at, _, _)| source < *at) {
                following = Some((source, number, text));
            }
        }
        match result["next_offset"].as_u64() {
            Some(next) if exact.is_none() => offset = next as usize,
            _ => break,
        }
    }
    // Exact: the line's instruction is this one. Preceding: the last line
    // of an earlier instruction (this one is folded into it or renders no
    // line). Following: no line before it, as for a prologue instruction
    // at a function's entry; the first line after it is shown.
    let (status, source, number, text) = match (exact, best, following) {
        (Some((number, text, source)), _, _) => ("exact", source, number, text),
        (None, Some((source, number, text)), _) => ("preceding", source, number, text),
        (None, None, Some((source, number, text))) => ("following", source, number, text),
        (None, None, None) => {
            return json!({
                "status": "none",
                "reason": "no pseudocode line names an instruction of this function",
                "decompilation_status": decompilation_status,
            });
        }
    };
    let mut line = json!({
        "status": status,
        "index": number,
        "text": text,
        "source_address": hex(source),
        "decompilation_status": decompilation_status,
    });
    if detail == Detail::Full {
        let context: Vec<Value> = lines_seen
            .iter()
            .filter(|(at, _)| at.abs_diff(number) <= 3)
            .map(|(at, text)| json!({"index": at, "text": text}))
            .collect();
        line["context"] = json!(context);
    }
    line
}

/// The command-line options of `zword debug`.
#[derive(clap::Args, Debug, Clone)]
pub struct DebugArgs {
    /// A Unix-domain socket path the debug server listens on (for example
    /// qemu-aarch64 -g /tmp/q.sock). Unix hosts only.
    #[arg(long, conflicts_with = "command")]
    pub socket: Option<String>,
    /// On 64-bit Windows: debug a local Windows program directly with
    /// zword's built-in Win32 Debug API instead of a debug server. The
    /// target of this command is the program zword starts; anything after
    /// -- is passed to the program on its command line.
    #[arg(long, conflicts_with = "socket")]
    pub win32: bool,
    /// Actions in order: stop, state, regs[:NAME,...], mem:LOC:LEN,
    /// breakpoints, break:LOC, hbreak:LOC, clear:LOC, hclear:LOC, continue,
    /// step, wait, interrupt, detach, kill. LOC is 0xADDR (run-time),
    /// s0xADDR (zword's static address) or a function name. Repeatable. At
    /// the end a program started by the command after -- is killed, and a
    /// --socket server is detached from, unless the last action is detach
    /// or kill.
    #[arg(long = "do")]
    pub actions: Vec<String>,
    /// Milliseconds a continue, step, wait or interrupt waits (at most 30000).
    #[arg(long, default_value_t = debugger::DEFAULT_TIMEOUT_MS)]
    pub timeout_ms: u64,
    /// The slide of the image in the process (run-time minus static
    /// address), instead of what the server reports. May be negative.
    #[arg(long, allow_hyphen_values = true, conflicts_with = "load_address")]
    pub slide: Option<String>,
    /// The run-time address of the image's lowest segment.
    #[arg(long)]
    pub load_address: Option<String>,
    /// The binary is this shared object in the process (its svr4 name or
    /// file name).
    #[arg(long)]
    pub module: Option<String>,
    /// With --module, when the library is not mapped at the first stop: run
    /// the program to its entry point (its loader and library initialisers
    /// execute). Without this the program is never resumed by the open.
    #[arg(long, requires = "module")]
    pub advance: bool,
    /// The debug server command, run with its standard input and output as
    /// the connection, after `--` (for example -- gdbserver - ./prog). zword
    /// runs exactly this command, which starts the program.
    #[arg(last = true)]
    pub command: Vec<String>,
}

/// A slide argument: `0x...`, `-0x...` or decimal.
pub fn parse_slide(text: &str) -> Result<i64> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let magnitude = if digits.starts_with("0x") {
        parse_hex(digits)?
    } else {
        digits.parse::<u64>()?
    };
    let value =
        i64::try_from(magnitude).map_err(|_| anyhow::anyhow!("slide {text:?} is out of range"))?;
    Ok(if negative { -value } else { value })
}

impl DebugArgs {
    /// The open action and the actions after it. `program` is the target
    /// named on the command line (the program `--win32` starts).
    pub fn plan(&self, program: &str) -> Result<(Action, Vec<Action>)> {
        let endpoint = if self.win32 {
            Endpoint::Win32 {
                program: program.to_owned(),
                args: self.command.clone(),
            }
        } else {
            match (&self.socket, self.command.is_empty()) {
                (Some(path), true) => Endpoint::Socket(path.clone()),
                (None, false) => Endpoint::Pipe(self.command.clone()),
                (Some(_), false) => bail!("give --socket or a command after --, not both"),
                (None, true) => bail!(
                    "give the debug server: --socket PATH, a command after -- (for example \
                     -- gdbserver - ./prog), or --win32 to start the local program with \
                     zword's Win32 debugger"
                ),
            }
        };
        endpoint.check()?;
        let placement = match (&self.slide, &self.load_address) {
            (Some(slide), _) => Some(Placement::Slide(parse_slide(slide)?)),
            (None, Some(address)) => Some(Placement::LoadAddress(parse_hex(address)?)),
            (None, None) => None,
        };
        ensure!(self.actions.len() <= 256, "at most 256 actions");
        let actions = self
            .actions
            .iter()
            .map(|text| Action::parse(text))
            .collect::<Result<Vec<_>>>()?;
        Ok((
            Action::Open {
                endpoint,
                placement,
                module: self.module.clone(),
                advance: self.advance,
            },
            actions,
        ))
    }
}

/// Run `zword debug`: open, each action, then close (unless an action
/// closed the connection): kill for a command zword started, detach for a
/// socket. One JSON answer with a row per action.
pub fn cli(session: &Session<'_>, args: &DebugArgs, program: &str, detail: Detail) -> Result<Value> {
    let (open, actions) = args.plan(program)?;
    let options = Options::new(Some(args.timeout_ms), detail)?;
    let registry = Registry::default();
    let mut rows = Vec::new();
    let opened = call(session, &registry, &open, &options)?;
    let connected = registry.contains(session.binary_id);
    rows.push(opened);
    let mut closed = !connected;
    if connected {
        for action in &actions {
            let reply = match call(session, &registry, action, &options) {
                Ok(reply) => reply,
                Err(error) => json!({
                    "status": "failed",
                    "action": action.name(),
                    "message": format!("{error:#}"),
                }),
            };
            let stop = matches!(reply["status"].as_str(), Some("lost"));
            rows.push(reply);
            if matches!(action, Action::Close { .. }) {
                closed = true;
                break;
            }
            if stop {
                break;
            }
        }
        if !closed {
            rows.push(call(
                session,
                &registry,
                &Action::Close { kill: None },
                &options,
            )?);
        }
    }
    let worst = rows
        .iter()
        .map(|row| row["status"].as_str().unwrap_or("failed").to_owned())
        .find(|status| status != "complete")
        .unwrap_or_else(|| "complete".to_owned());
    Ok(json!({
        "status": worst,
        "binary_id": session.binary_id,
        "actions": rows,
    }))
}

/// The process's threads, a page of them. With detail full each row of
/// the page has its pc (one register read per row).
fn threads_reply(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    offset: usize,
    limit: usize,
    options: &Options,
) -> Result<Value> {
    if !(1..=MAX_THREAD_PAGE).contains(&limit) {
        return Err(argument_error(format!(
            "limit must be 1 to {MAX_THREAD_PAGE}"
        )));
    }
    ensure_stopped(connection)?;
    let Some(threads) = connection.client.threads()? else {
        return Ok(json!({
            "status": "unsupported",
            "binary_id": session.binary_id,
            "action": action.name(),
            "message": "the debug server does not list threads (qfThreadInfo)",
        }));
    };
    let stop_thread = connection
        .last_stop
        .as_ref()
        .and_then(|stop| stop.stop.thread.clone());
    let end = threads.len().min(offset.saturating_add(limit));
    let page = threads.get(offset..end).unwrap_or_default().to_vec();
    let pc_name = connection.client.layout.arch.pc();
    let pc_index = connection
        .client
        .layout
        .registers
        .iter()
        .position(|register| register.name.eq_ignore_ascii_case(pc_name));
    let mut rows = Vec::new();
    let mut partial_reasons = Vec::new();
    for thread in &page {
        let mut row = json!({
            "thread": thread,
            "stop_thread": stop_thread.as_deref() == Some(thread.as_str()),
        });
        if options.detail == Detail::Full {
            let pc = connection.client.select_thread(thread).and_then(|()| {
                let read = connection.client.read_registers()?;
                Ok(pc_index.and_then(|index| {
                    read.iter()
                        .find(|(at, _)| *at == index)
                        .and_then(|(_, value)| value.as_deref())
                        .map(debugger::le_value)
                }))
            });
            match pc {
                Ok(pc) => row["pc"] = json!(pc.map(hex)),
                Err(error) => partial_reasons.push(format!("{thread}: {error:#}")),
            }
        }
        rows.push(row);
    }
    if options.detail == Detail::Full
        && let Some(thread) = &stop_thread
    {
        connection.client.select_thread(thread)?;
    }
    let mut reply = json!({
        "status": if partial_reasons.is_empty() { "complete" } else { "partial" },
        "binary_id": session.binary_id,
        "action": action.name(),
        "connection": {"state": state_name(connection)},
        "observed": {
            "threads": rows,
            "total": threads.len(),
            "offset": offset,
            "next_offset": (end < threads.len()).then_some(end),
            "stop_thread": stop_thread,
        },
        "note": "Observed: the server's thread list now. Pass a thread to debug_read \
                 registers or debug_run step to use another thread than the stop's.",
    });
    if !partial_reasons.is_empty() {
        reply["partial_reasons"] = json!(partial_reasons);
    }
    Ok(reply)
}

/// One frame of an approximate call stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApproxFrame {
    /// Run-time program counter (for the top frame) or return address.
    pub pc: u64,
    /// How the frame was found: `stop`, `frame_chain` or `stack_scan`.
    pub via: &'static str,
    /// The frame's stack address (its frame pointer, or the stack slot the
    /// candidate was read from), when known.
    pub frame_address: Option<u64>,
}

/// Walk an approximate call stack from the stopped thread's registers.
///
/// `plausible_code` decides whether a candidate return address looks like code
/// of the stored image (moved by the slide); `read` reads the process's stack.
/// Frame-pointer chaining is tried first (ebp on x86, rbp on x86-64, x29 on
/// AArch64), and
/// a bounded scan of the stack fills in when the chain is short (frames
/// omitted by optimized code). This is an approximation, not CFI unwinding.
pub(crate) fn approximate_stack(
    arch: Arch,
    pc: u64,
    sp: Option<u64>,
    fp: Option<u64>,
    limit: usize,
    plausible_code: &impl Fn(u64) -> bool,
    mut read: impl FnMut(u64, usize) -> Result<Vec<u8>>,
) -> (Vec<ApproxFrame>, Vec<String>) {
    let mut frames = vec![ApproxFrame {
        pc,
        via: "stop",
        frame_address: fp,
    }];
    let mut partial_reasons = Vec::new();
    if limit == 0 || arch == Arch::Other {
        if arch == Arch::Other {
            partial_reasons.push(
                "frame chain needs x86, x86-64 or AArch64 registers; only the stop's pc is known"
                    .to_owned(),
            );
        }
        return (frames, partial_reasons);
    }
    // The stack grows downward on x86 and AArch64, so a caller's frame
    // pointer sits above the callee's. Each frame stores the saved frame
    // pointer at [fp] and the return address at the next word.
    let word = if arch == Arch::X86 { 4 } else { 8 };
    let span = word * 2;
    let mut chain = fp;
    while frames.len() < limit
        && let Some(fp) = chain
    {
        let bytes = match read(fp, span) {
            Ok(bytes) if bytes.len() == span => bytes,
            Ok(_) => {
                partial_reasons.push(format!(
                    "the frame chain stopped at 0x{fp:x}: the saved frame pointer and return \
                     address were not readable"
                ));
                break;
            }
            Err(error) => {
                partial_reasons.push(format!("frame chain at 0x{fp:x}: {error:#}"));
                break;
            }
        };
        let saved_fp = debugger::le_value(&bytes[..word]);
        let ret = debugger::le_value(&bytes[word..]);
        if saved_fp <= fp || saved_fp - fp > (1 << 20) || !plausible_code(ret) {
            partial_reasons.push(format!(
                "the frame chain stopped at 0x{fp:x}: the next frame pointer or return \
                 address is outside the image's code"
            ));
            break;
        }
        frames.push(ApproxFrame {
            pc: ret,
            via: "frame_chain",
            frame_address: Some(saved_fp),
        });
        chain = Some(saved_fp);
    }
    if frames.len() >= 2 {
        return (frames, partial_reasons);
    }
    // No usable frame chain: scan the top of the stack for values that look
    // like return addresses into the image. These are weaker evidence.
    let Some(sp) = sp else {
        partial_reasons.push("no stack pointer in the observed registers".to_owned());
        return (frames, partial_reasons);
    };
    let align_mask = (word - 1) as u64;
    let aligned = (sp + align_mask) & !align_mask;
    let mut offset = 0usize;
    let mut scanned = Vec::new();
    while offset < STACK_SCAN_BYTES && frames.len() < limit {
        let length = (STACK_SCAN_BYTES - offset).min(MAX_MEMORY_READ);
        let Ok(bytes) = read(aligned + offset as u64, length) else {
            partial_reasons.push(format!(
                "the stack scan stopped at 0x{:x}: the stack was not readable",
                aligned + offset as u64
            ));
            break;
        };
        scanned.extend_from_slice(&bytes);
        if bytes.len() < length {
            break;
        }
        offset += length;
    }
    for slot in (0..scanned.len().saturating_sub(word - 1)).step_by(word) {
        if frames.len() >= limit {
            break;
        }
        let candidate = debugger::le_value(&scanned[slot..slot + word]);
        if candidate == pc || frames.iter().any(|frame| frame.pc == candidate) {
            continue;
        }
        if plausible_code(candidate) {
            frames.push(ApproxFrame {
                pc: candidate,
                via: "stack_scan",
                frame_address: Some(aligned + slot as u64),
            });
        }
    }
    if frames.len() < limit {
        partial_reasons.push(
            "frames past the frame chain are a stack scan for plausible return addresses, \
             not CFI unwinding: they can include stale pointers or miss callers without a \
             frame pointer"
                .to_owned(),
        );
    }
    (frames, partial_reasons)
}

/// `debug_read what=frames`: an approximate call stack mapped onto zword's
/// functions and pseudocode lines.
fn frames_reply(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    thread: Option<&str>,
    limit: usize,
    options: &Options,
) -> Result<Value> {
    if !(1..=MAX_FRAME_COUNT).contains(&limit) {
        return Err(argument_error(format!(
            "limit must be 1 to {MAX_FRAME_COUNT}"
        )));
    }
    ensure_stopped(connection)?;
    let stop_thread = select_for_registers(connection, thread)?;
    let read = connection.client.read_registers()?;
    let layout = &connection.client.layout;
    let arch = layout.arch;
    let register = |name: &str| -> Option<u64> {
        layout
            .registers
            .iter()
            .position(|entry| entry.name.eq_ignore_ascii_case(name))
            .and_then(|index| {
                read.iter()
                    .find(|(at, _)| *at == index)
                    .and_then(|(_, value)| value.as_deref())
            })
            .map(debugger::le_value)
    };
    let (fp_name, sp_name) = match arch {
        Arch::X86 => ("ebp", "esp"),
        Arch::X86_64 => ("rbp", "rsp"),
        Arch::Aarch64 => ("x29", "sp"),
        Arch::Other => ("", ""),
    };
    let pc = register(arch.pc());
    let sp = register(sp_name);
    let fp = register(fp_name);
    let slide = slide(session, connection);
    let image = match session.image() {
        Ok(Ok((_, image))) => Some(image),
        _ => None,
    };
    let start = slide.value.unwrap_or(0);
    let plausible_code = |runtime: u64| {
        let Ok(static_address) = u64::try_from(i128::from(runtime) - start) else {
            return false;
        };
        image.as_ref().is_some_and(|image| {
            image.info.segments.iter().any(|segment| {
                segment.executable
                    && segment.memory_size > 0
                    && static_address >= segment.address
                    && static_address - segment.address < segment.memory_size
            })
        })
    };
    let (frames, mut partial_reasons) = match pc {
        Some(pc) => approximate_stack(
            arch,
            pc,
            sp,
            fp,
            limit,
            &plausible_code,
            |address, length| connection.client.read_memory(address, length),
        ),
        None => (
            Vec::new(),
            vec!["no program counter in the observed registers".to_owned()],
        ),
    };
    if let Some(reason) = slide.reason {
        if slide.value.is_some() {
            partial_reasons.push(format!("slide: {reason}"));
        } else {
            partial_reasons.push(format!(
                "the slide is not known ({reason}); the mapping of each frame is tentative"
            ));
        }
    }
    let mut rows = Vec::new();
    for (index, frame) in frames.iter().enumerate() {
        let observed = connection
            .client
            .read_memory(frame.pc, 16)
            .unwrap_or_default();
        let mapping = map_address(session, frame.pc, start, &observed, options.detail);
        rows.push(json!({
            "index": index,
            "pc": hex(frame.pc),
            "via": frame.via,
            "frame_address": frame.frame_address.map(hex),
            "mapping": mapping,
        }));
    }
    let mut reply = json!({
        "status": if partial_reasons.is_empty() { "complete" } else { "partial" },
        "binary_id": session.binary_id,
        "action": action.name(),
        "connection": {"state": state_name(connection)},
        "observed": {
            "thread": stop_thread,
            "frames": rows,
            "count": rows.len(),
        },
        "inferred": ["frames[].mapping"],
        "note": "Observed: the top frame's pc and the return addresses read from registers and \
                 stack. Inferred: each frame's mapping (static address, function, pseudocode \
                 line) through the slide. This is a frame-pointer and stack-scan \
                 approximation, not CFI unwinding.",
    });
    if !partial_reasons.is_empty() {
        reply["partial_reasons"] = json!(partial_reasons);
    }
    Ok(reply)
}

/// Set or clear a watchpoint.
fn watch(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    set: bool,
    kind: u8,
    length: u64,
    at: &Location,
) -> Result<Value> {
    ensure_stopped(connection)?;
    let (address, static_address, _) = runtime_address(session, connection, at)?;
    if set {
        if !matches!(length, 1 | 2 | 4 | 8) {
            return Err(argument_error("a watchpoint covers 1, 2, 4 or 8 bytes"));
        }
        if !(2..=4).contains(&kind) {
            return Err(argument_error("kind must be write, read or access"));
        }
        if connection.watchpoints.contains_key(&address) {
            return Err(argument_error(format!(
                "a watchpoint is already set at {}; clear it first",
                hex(address)
            )));
        }
        if connection.watchpoints.len() >= debugger::MAX_WATCHPOINTS {
            return Err(argument_error(format!(
                "this connection already has {} watchpoints",
                debugger::MAX_WATCHPOINTS
            )));
        }
        connection.client.watchpoint(true, kind, address, length)?;
        connection.watchpoints.insert(
            address,
            debugger::Watchpoint {
                kind,
                length,
                static_address,
            },
        );
    } else {
        let Some(existing) = connection.watchpoints.get(&address).cloned() else {
            return Err(argument_error(format!(
                "no watchpoint at {} (debug_read what breakpoints lists them)",
                hex(address)
            )));
        };
        connection
            .client
            .watchpoint(false, existing.kind, address, existing.length)?;
        connection.watchpoints.remove(&address);
    }
    let watch = connection.watchpoints.get(&address).cloned();
    let mut reply = json!({
        "status": "complete",
        "binary_id": session.binary_id,
        "action": action.name(),
        "watchpoint": {
            "address": hex(address),
            "kind": watch.as_ref().map(debugger::Watchpoint::kind_name),
            "length": watch.as_ref().map(|watch| watch.length),
        },
        "connection": {"state": state_name(connection), "watchpoints": connection.watchpoints.len()},
        "next": if set {
            "debug_run with action continue stops when the program touches it (reason \
             watchpoint, observed.stop.watch)."
        } else {
            "The watchpoint is removed from the process."
        },
    });
    if let Some(static_address) = static_address {
        reply["watchpoint"]["static_address"] = json!(hex(static_address));
        reply["inferred"] = json!(["watchpoint.static_address"]);
    }
    Ok(reply)
}

/// Keep a record of a write the caller made.
fn record_change(connection: &mut Connection, change: &Value) {
    connection.caller_change_count += 1;
    if connection.caller_changes.len() < debugger::MAX_CALLER_CHANGES {
        let mut change = change.clone();
        change["sequence"] = json!(connection.caller_change_count);
        change["after_stop"] = json!(connection.stops);
        connection.caller_changes.push(change);
    }
}

/// Write the caller's bytes into the process's memory.
fn write_memory(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    at: &Location,
    bytes: &[u8],
) -> Result<Value> {
    if !(1..=MAX_MEMORY_WRITE).contains(&bytes.len()) {
        return Err(argument_error(format!(
            "a write is 1 to {MAX_MEMORY_WRITE} bytes"
        )));
    }
    ensure_stopped(connection)?;
    let (address, static_address, _) = runtime_address(session, connection, at)?;
    let before = connection.client.read_memory(address, bytes.len()).ok();
    connection.client.write_memory(address, bytes)?;
    let after = connection.client.read_memory(address, bytes.len()).ok();
    let change = json!({
        "kind": "memory",
        "address": hex(address),
        "length": bytes.len(),
        "written": rsp::to_hex(bytes),
    });
    record_change(connection, &change);
    let matches = after.as_deref() == Some(bytes);
    let mut reply = json!({
        "status": if matches { "complete" } else { "partial" },
        "binary_id": session.binary_id,
        "action": action.name(),
        "caller_change": change,
        "observed": {
            "before": before.as_deref().map(rsp::to_hex),
            "after": after.as_deref().map(rsp::to_hex),
            "after_text": after.as_deref().map(printable),
        },
        "caller_changes": connection.caller_change_count,
        "note": "caller_change is what you wrote into the process: your change, not the \
                 program's behaviour. observed.before and observed.after are read back from \
                 the process. Nothing outside the debugged process was written.",
    });
    if !matches {
        reply["partial_reasons"] =
            json!(["the bytes read back after the write differ from the bytes written"]);
    }
    if let Some(static_address) = static_address {
        reply["mapping"] = json!({"static_address": hex(static_address)});
        reply["inferred"] = json!(["mapping"]);
    }
    Ok(reply)
}

/// The bytes of a register value: `0x...`, a decimal integer (negative
/// allowed) for registers up to 64 bits, or `le:HEX` (little-endian bytes,
/// the register's whole width).
fn register_bytes(value: &str, width: usize) -> Result<Vec<u8>> {
    if let Some(hex_text) = value.strip_prefix("le:") {
        let bytes = rsp::hex_known(hex_text.as_bytes())
            .map_err(|error| argument_error(format!("value: {error}")))?;
        if bytes.len() != width {
            return Err(argument_error(format!(
                "le: needs the register's {width} bytes"
            )));
        }
        return Ok(bytes);
    }
    if width > 8 {
        return Err(argument_error(format!(
            "a {width}-byte register takes le:HEX"
        )));
    }
    let number = if let Some(digits) = value.strip_prefix("0x") {
        u64::from_str_radix(digits, 16).map_err(|_| argument_error("invalid hex value"))?
    } else if let Some(digits) = value.strip_prefix('-') {
        let magnitude: u64 = digits
            .parse()
            .map_err(|_| argument_error("invalid value"))?;
        0_u64.wrapping_sub(magnitude)
    } else {
        value.parse().map_err(|_| argument_error("invalid value"))?
    };
    if width < 8 && number >> (width * 8) != 0 && (number as i64) >= 0 {
        return Err(argument_error(format!(
            "{value} does not fit the register's {width} bytes"
        )));
    }
    Ok(number.to_le_bytes()[..width].to_vec())
}

/// Write the caller's value into a register of the stopped thread (or of
/// `thread`).
fn write_register(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    name: &str,
    value: &str,
    thread: Option<&str>,
) -> Result<Value> {
    ensure_stopped(connection)?;
    let Some((index, register)) = connection
        .client
        .layout
        .registers
        .iter()
        .enumerate()
        .find(|(_, register)| register.name.eq_ignore_ascii_case(name))
        .map(|(index, register)| (index, register.clone()))
    else {
        return Err(argument_error(format!(
            "no register {name:?} in this target's layout"
        )));
    };
    let bytes = register_bytes(value, register.bits as usize / 8)?;
    let thread = select_for_registers(connection, thread)?;
    let read_one = |connection: &mut Connection| -> Option<Vec<u8>> {
        let read = connection.client.read_registers().ok()?;
        read.into_iter()
            .find(|(at, _)| *at == index)
            .and_then(|(_, value)| value)
    };
    let before = read_one(connection);
    connection.client.write_register(index, &bytes)?;
    let after = read_one(connection);
    // The stop record's pc follows a write to the stop thread's pc.
    let stop_thread = connection
        .last_stop
        .as_ref()
        .and_then(|stop| stop.stop.thread.clone());
    if register
        .name
        .eq_ignore_ascii_case(connection.client.layout.arch.pc())
        && thread == stop_thread
        && let Some(stop) = connection.last_stop.as_mut()
    {
        stop.pc = Some(debugger::le_value(&bytes));
    }
    let change = json!({
        "kind": "register",
        "register": register.name,
        "thread": thread,
        "written": debugger::register_text(&bytes),
    });
    record_change(connection, &change);
    let matches = after.as_deref() == Some(bytes.as_slice());
    let mut reply = json!({
        "status": if matches { "complete" } else { "partial" },
        "binary_id": session.binary_id,
        "action": action.name(),
        "caller_change": change,
        "observed": {
            "before": before.as_deref().map(debugger::register_text),
            "after": after.as_deref().map(debugger::register_text),
        },
        "caller_changes": connection.caller_change_count,
        "note": "caller_change is what you wrote: your change, not the program's behaviour. \
                 observed.before and observed.after are read back from the process.",
    });
    if !matches {
        reply["partial_reasons"] =
            json!(["the value read back after the write differs from the value written"]);
    }
    Ok(reply)
}

/// A breakpoint in a library that is not mapped yet: kept, and placed when
/// the dynamic loader maps the library.
#[allow(clippy::too_many_arguments)]
fn pending_breakpoint(
    session: &Session<'_>,
    connection: &mut Connection,
    action: &Action,
    set: bool,
    hardware: bool,
    at: &Location,
    module: &str,
) -> Result<Value> {
    let (static_address, function) = static_location(session, at)?;
    if !set {
        let before = connection.pending.len();
        connection
            .pending
            .retain(|pending| pending.static_address != static_address);
        if connection.pending.len() == before {
            return Err(argument_error(format!(
                "no pending breakpoint at static address {}",
                hex(static_address)
            )));
        }
        return Ok(json!({
            "status": "complete",
            "binary_id": session.binary_id,
            "action": action.name(),
            "breakpoint": {"static_address": hex(static_address), "state": "removed"},
        }));
    }
    if !connection
        .pending
        .iter()
        .any(|pending| pending.static_address == static_address)
    {
        if connection.pending.len() + connection.breakpoints.len() >= MAX_BREAKPOINTS {
            return Err(argument_error(format!(
                "this connection already has {MAX_BREAKPOINTS} breakpoints"
            )));
        }
        connection.pending.push(debugger::PendingBreakpoint {
            static_address,
            function: function.clone(),
            hardware,
        });
    }
    let hook = ensure_loader_hook(connection);
    let mut reply = json!({
        "status": if hook.is_ok() { "complete" } else { "partial" },
        "binary_id": session.binary_id,
        "action": action.name(),
        "breakpoint": {
            "state": "pending",
            "static_address": hex(static_address),
            "function": function,
            "module": module,
        },
        "connection": {"state": state_name(connection), "pending": connection.pending.len()},
        "next": "debug_run with action continue: when the dynamic loader maps the library \
                 (also through dlopen), zword places this breakpoint at the library's slide \
                 and runs on until a stop.",
    });
    match (hook, connection.loader) {
        (Ok(()), Some(hook)) => {
            reply["loader_hook"] = json!({"r_brk": hex(hook.r_brk), "r_debug": hex(hook.r_debug)});
        }
        (Err(error), _) => {
            reply["partial_reasons"] = json!([format!(
                "the dynamic loader's notification address was not found ({error:#}); the \
                 breakpoint is placed only when a later stop finds the library mapped"
            )]);
        }
        _ => {}
    }
    Ok(reply)
}

/// Find the dynamic loader's notification address (`r_debug.r_brk`) from
/// process memory, as GDB does: auxv AT_PHDR, the program headers'
/// PT_DYNAMIC, its DT_DEBUG; and put the internal breakpoint there.
fn ensure_loader_hook(connection: &mut Connection) -> Result<()> {
    if connection.loader.is_some_and(|hook| hook.inserted) {
        return Ok(());
    }
    let phdr = connection
        .load
        .auxv_phdr
        .ok_or_else(|| anyhow::anyhow!("the server reports no AT_PHDR"))?;
    let phnum = connection
        .load
        .auxv_phnum
        .ok_or_else(|| anyhow::anyhow!("the server reports no AT_PHNUM"))?
        .min(64) as usize;
    ensure!(phnum > 0, "the program has no program headers");
    let headers = connection.client.read_memory(phdr, phnum * 56)?;
    let field = |bytes: &[u8], at: usize| -> u64 {
        bytes.get(at..at + 8).map_or(0, |slice| {
            u64::from_le_bytes(slice.try_into().expect("8 bytes"))
        })
    };
    let mut bias = 0_u64;
    let mut dynamic = None;
    for header in headers.chunks_exact(56) {
        let kind = u32::from_le_bytes(header[..4].try_into().expect("4 bytes"));
        match kind {
            6 => bias = phdr.wrapping_sub(field(header, 16)),
            2 => dynamic = Some((field(header, 16), field(header, 40))),
            _ => {}
        }
    }
    let (vaddr, size) =
        dynamic.ok_or_else(|| anyhow::anyhow!("the program has no PT_DYNAMIC: not dynamic"))?;
    let entries = connection
        .client
        .read_memory(bias.wrapping_add(vaddr), (size as usize).min(512 * 16))?;
    let mut r_debug = None;
    for entry in entries.chunks_exact(16) {
        match field(entry, 0) {
            0 => break,
            21 => r_debug = Some(field(entry, 8)),
            _ => {}
        }
    }
    let r_debug = r_debug
        .filter(|address| *address != 0)
        .ok_or_else(|| anyhow::anyhow!("DT_DEBUG is not set yet (the loader has not run)"))?;
    let header = connection.client.read_memory(r_debug, 40)?;
    let r_brk = field(&header, 16);
    ensure!(r_brk != 0, "r_debug.r_brk is not set yet");
    connection.client.breakpoint(true, false, r_brk)?;
    connection.loader = Some(debugger::LoaderHook {
        r_debug,
        r_brk,
        inserted: true,
    });
    Ok(())
}

/// The process stopped at the loader's notification: read the library list
/// again, and when the module is now mapped place the pending breakpoints.
fn library_event(session: &Session<'_>, connection: &mut Connection) -> Result<()> {
    let Some(hook) = connection.loader else {
        return Ok(());
    };
    let state = connection
        .client
        .read_memory(hook.r_debug + 24, 4)
        .ok()
        .and_then(|bytes| Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?)));
    let mut event = json!({
        "r_state": match state {
            Some(0) => "consistent",
            Some(1) => "adding",
            Some(2) => "deleting",
            _ => "unknown",
        },
        "after_stop": connection.stops,
    });
    if state == Some(0) {
        let facts = connection.client.load_facts();
        connection.load.libraries = facts.libraries;
        event["libraries"] = json!(connection.load.libraries.len());
        if let Some(module) = connection.module.clone()
            && module_loaded(connection, &module)
        {
            event["module_loaded"] = json!(module);
            let slide = slide(session, connection);
            event["slide"] = json!(slide.value.map(signed_hex));
            if let Some(value) = slide.value {
                let mut placed = Vec::new();
                for pending in std::mem::take(&mut connection.pending) {
                    let Ok(runtime) = u64::try_from(i128::from(pending.static_address) + value)
                    else {
                        continue;
                    };
                    connection
                        .client
                        .breakpoint(true, pending.hardware, runtime)?;
                    connection.breakpoints.insert(
                        runtime,
                        Breakpoint {
                            hardware: pending.hardware,
                            static_address: Some(pending.static_address),
                            function: pending.function.clone(),
                        },
                    );
                    placed.push(json!({
                        "address": hex(runtime),
                        "static_address": hex(pending.static_address),
                        "function": pending.function,
                    }));
                }
                event["placed"] = json!(placed);
            }
        }
        let module_done = connection
            .module
            .clone()
            .is_none_or(|module| module_loaded(connection, &module));
        if connection.pending.is_empty() && module_done {
            connection.client.breakpoint(false, false, hook.r_brk)?;
            if let Some(hook) = connection.loader.as_mut() {
                hook.inserted = false;
            }
            connection.note_removed(hook.r_brk);
            event["loader_hook"] = json!("removed: nothing is waiting for a library");
        }
    }
    if connection.library_events.len() < 64 {
        connection.library_events.push(event);
    }
    Ok(())
}

/// What a watchpoint stop says: `watch`/`rwatch`/`awatch:ADDR` (gdbserver,
/// QEMU), or lldb-server's `reason:watchpoint` with a hex-encoded
/// `description` whose first number is the address.
fn watch_hit(stop: &crate::debugger::Stop) -> Option<Value> {
    for (flag, kind) in [("watch", "write"), ("rwatch", "read"), ("awatch", "access")] {
        if let Some(value) = stop.flag(flag) {
            let address = rsp::hex_number(value.as_bytes()).ok();
            return Some(json!({"kind": kind, "address": address.map(hex)}));
        }
    }
    if stop.flag("reason") == Some("watchpoint") {
        let address = stop
            .flag("description")
            .and_then(|text| rsp::hex_known(text.as_bytes()).ok())
            .and_then(|bytes| {
                String::from_utf8(bytes)
                    .ok()?
                    .split_whitespace()
                    .next()?
                    .parse::<u64>()
                    .ok()
            });
        return Some(json!({"kind": "unknown", "address": address.map(hex)}));
    }
    None
}

#[cfg(test)]
mod frame_tests {
    use super::*;
    use crate::debugger::tdesc::Arch;

    /// A stack image at base 0x1000 with a frame-pointer chain:
    /// fp=0x1000 -> saved_fp=0x1020, ret=0x4010_1000;
    /// fp=0x1020 -> saved_fp=0x1040, ret=0x4010_2000;
    /// fp=0x1040 -> saved_fp=0x0000 (the chain ends).
    fn chain_bytes() -> Vec<u8> {
        let mut bytes = vec![0u8; 256];
        bytes[0x00..0x08].copy_from_slice(&0x1020_u64.to_le_bytes());
        bytes[0x08..0x10].copy_from_slice(&0x4010_1000_u64.to_le_bytes());
        bytes[0x20..0x28].copy_from_slice(&0x1040_u64.to_le_bytes());
        bytes[0x28..0x30].copy_from_slice(&0x4010_2000_u64.to_le_bytes());
        bytes[0x40..0x48].copy_from_slice(&0x0000_u64.to_le_bytes());
        bytes[0x48..0x50].copy_from_slice(&0x4010_3000_u64.to_le_bytes());
        bytes
    }

    /// A stack image at base 0x1000 with two stray code-looking values and no
    /// frame chain.
    fn scan_bytes() -> Vec<u8> {
        let mut bytes = vec![0u8; 256];
        bytes[0x08..0x10].copy_from_slice(&0x4012_3456_u64.to_le_bytes());
        bytes[0x28..0x30].copy_from_slice(&0x4012_3333_u64.to_le_bytes());
        bytes
    }

    fn reader(bytes: &[u8], base: u64) -> impl FnMut(u64, usize) -> Result<Vec<u8>> + '_ {
        move |address, length| {
            let start = address
                .checked_sub(base)
                .ok_or_else(|| anyhow::anyhow!("below"))? as usize;
            let end = start.saturating_add(length).min(bytes.len());
            if start >= end {
                bail!("unreadable");
            }
            Ok(bytes[start..end].to_vec())
        }
    }

    #[test]
    fn frame_pointer_chain_walks_saved_frame_pointers() {
        let bytes = chain_bytes();
        let plausible = |address: u64| (0x4010_0000..0x4011_0000).contains(&address);
        let (frames, reasons) = approximate_stack(
            Arch::X86_64,
            0x4010_0abc,
            Some(0x1000),
            Some(0x1000),
            8,
            &plausible,
            reader(&bytes, 0x1000),
        );
        let pcs: Vec<_> = frames.iter().map(|frame| frame.pc).collect();
        assert_eq!(pcs, [0x4010_0abc, 0x4010_1000, 0x4010_2000]);
        assert_eq!(frames[0].via, "stop");
        assert_eq!(frames[1].via, "frame_chain");
        assert_eq!(frames[1].frame_address, Some(0x1020));
        assert_eq!(frames[2].frame_address, Some(0x1040));
        assert!(
            reasons
                .iter()
                .any(|reason| reason.contains("frame chain stopped"))
        );
    }

    #[test]
    fn stack_scan_fills_in_when_there_is_no_frame_chain() {
        let bytes = scan_bytes();
        let plausible = |address: u64| (0x4012_0000..0x4013_0000).contains(&address);
        let (frames, reasons) = approximate_stack(
            Arch::X86_64,
            0x4012_0abc,
            Some(0x1000),
            None,
            8,
            &plausible,
            reader(&bytes, 0x1000),
        );
        let pcs: Vec<_> = frames.iter().map(|frame| frame.pc).collect();
        assert_eq!(pcs, [0x4012_0abc, 0x4012_3456, 0x4012_3333]);
        assert_eq!(frames[1].via, "stack_scan");
        assert_eq!(frames[1].frame_address, Some(0x1008));
        assert!(reasons.iter().any(|reason| reason.contains("stack scan")));
    }

    #[test]
    fn limit_caps_the_walk_and_other_arch_only_reports_the_stop() {
        let bytes = chain_bytes();
        let plausible = |_: u64| true;
        let (frames, _) = approximate_stack(
            Arch::X86_64,
            0x4010_0abc,
            Some(0x1000),
            Some(0x1000),
            2,
            &plausible,
            reader(&bytes, 0x1000),
        );
        assert_eq!(frames.len(), 2);
        let (frames, reasons) = approximate_stack(
            Arch::Other,
            0x4010_0abc,
            Some(0x1000),
            Some(0x1000),
            8,
            &plausible,
            reader(&bytes, 0x1000),
        );
        assert_eq!(frames.len(), 1);
        assert!(reasons[0].contains("x86, x86-64 or AArch64"));
    }
}
