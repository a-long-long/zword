//! Requests of the live-debugger tools (debug_open, debug_read,
//! debug_breakpoint, debug_run, debug_close). The tools themselves are
//! methods of the server; the work is `zword::onecall::debugger`.

use anyhow::{Result, bail, ensure};
use rmcp::schemars::{self, JsonSchema};
use serde::Deserialize;
use zword::debugger::Placement;
use zword::onecall::debugger::{
    Action, DEFAULT_FRAME_COUNT, DEFAULT_MEMORY_BYTES, DEFAULT_THREAD_PAGE, Location, parse_hex,
    parse_slide, parse_write_bytes,
};

use super::{BinaryRef, security};

#[derive(Deserialize, JsonSchema)]
pub(super) struct DebugOpenRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// The name of a debug profile: a complete command the server's
    /// operator configured at start-up (--debug-profile), which the server
    /// runs and which usually starts the program. A client selects a
    /// profile by name and cannot give or change a command or an argument.
    /// Give profile or socket, not both.
    pub profile: Option<String>,
    /// Refused. A command given by the client is no longer accepted; use
    /// profile.
    pub pipe: Option<serde_json::Value>,
    /// The file name (not a path) of a Unix-domain socket in the server's
    /// debug socket directory (--debug-socket-dir), where a debug server
    /// the operator started listens. Unix hosts only. Never host:port:
    /// zword makes no network connections.
    pub socket: Option<String>,
    /// Override the slide (run-time minus static address): "0x7f0000",
    /// "-0x1000" or decimal. By default the slide comes from the load
    /// address the server reports (auxv entry, svr4 list, qOffsets).
    pub slide: Option<String>,
    /// Override: the run-time address of the binary's lowest segment.
    pub load_address: Option<String>,
    /// The binary is this shared object in the process (its name in the
    /// server's svr4 library list, or its file name); its slide is the
    /// library's l_addr.
    pub module: Option<String>,
    /// With module, when the library is not mapped at the first stop: true
    /// resumes the program to its entry point, which runs its loader and
    /// library initialisers. Default false: opening never runs the target.
    pub advance: Option<bool>,
    /// Reply shape: brief (default) or full (every register, the server's
    /// features, the load facts, pseudocode context lines).
    pub detail: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct DebugReadRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// stop (default: the last stop again with a fresh mapping to zword's
    /// function and pseudocode line), registers, memory, threads,
    /// breakpoints (also watchpoints and pending ones), frames (an
    /// approximate call stack from the stack pointer and frame chain), or
    /// state (connection, load address and slide, the caller's writes).
    pub what: Option<String>,
    /// registers: another thread than the stop's (an id from what
    /// threads).
    pub thread: Option<String>,
    /// threads: zero-based offset in the list (the previous next_offset).
    pub offset: Option<usize>,
    /// threads: rows per page, 1 to 256 (default 64).
    pub limit: Option<usize>,
    /// registers: the names to read (default: all the brief or full shape
    /// shows), at most 64.
    pub names: Option<Vec<String>>,
    /// memory: a run-time address in the process (0x...).
    pub address: Option<String>,
    /// memory: zword's static address of the stored binary (0x...), moved
    /// by the slide. Give one of address, static_address, function.
    pub static_address: Option<String>,
    /// memory: a function name of the stored binary, moved by the slide.
    pub function: Option<String>,
    /// memory: bytes to read, 1 to 65536. Defaults to 64.
    pub length: Option<usize>,
    /// Reply shape: brief (default) or full.
    pub detail: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct DebugBreakpointRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// set (default) or clear.
    pub action: Option<String>,
    /// software (default) or hardware: a code breakpoint. write, read or
    /// access: a watchpoint on the data at the place (with length).
    pub kind: Option<String>,
    /// Watchpoints: bytes watched, 1, 2, 4 or 8 (default 8).
    pub length: Option<u64>,
    /// A run-time address in the process (0x...).
    pub address: Option<String>,
    /// zword's static address of the stored binary (0x...), moved by the
    /// slide.
    pub static_address: Option<String>,
    /// A function name of the stored binary: its entry, moved by the slide.
    pub function: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct DebugRunRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// continue, step (one instruction), wait (keep waiting for a running
    /// target to stop), or interrupt (stop a running target).
    pub action: String,
    /// Milliseconds to wait for the stop, 0 to 30000. Defaults to 2000.
    /// Without a stop the answer is status running; call again with action
    /// wait.
    pub timeout_ms: Option<u64>,
    /// step: the thread to step (others stay stopped); default the stop's
    /// thread.
    pub thread: Option<String>,
    /// Reply shape: brief (default) or full.
    pub detail: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct DebugWriteRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// memory or register.
    pub what: String,
    /// memory: a run-time address (0x...).
    pub address: Option<String>,
    /// memory: zword's static address, moved by the slide.
    pub static_address: Option<String>,
    /// memory: a function name, moved by the slide.
    pub function: Option<String>,
    /// memory: the bytes as hex ("90 90" or "9090"), 1 to 4096 bytes. Give
    /// hex or text.
    pub hex: Option<String>,
    /// memory: the bytes as text (UTF-8, no terminator added).
    pub text: Option<String>,
    /// register: its name (rax, x0, rip, pc, ...).
    pub name: Option<String>,
    /// register: "0x...", a decimal integer, or "le:HEX" (little-endian,
    /// the register's whole width; needed above 64 bits).
    pub value: Option<String>,
    /// register: another thread than the stop's.
    pub thread: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub(super) struct DebugCloseRequest {
    #[serde(flatten)]
    pub binary: BinaryRef,
    /// true kills the process. false detaches: the program then keeps
    /// running with no debugger attached. Default: kill for a connection
    /// opened with profile (the server started the program), detach for a
    /// socket.
    pub kill: Option<bool>,
}

fn location(
    address: &Option<String>,
    static_address: &Option<String>,
    function: &Option<String>,
) -> Result<Location> {
    match (address, static_address, function) {
        (Some(address), None, None) => Ok(Location::Runtime(parse_hex(address)?)),
        (None, Some(address), None) => Ok(Location::Static(parse_hex(address)?)),
        (None, None, Some(name)) => {
            ensure!(
                !name.is_empty() && name.len() <= zword::onecall::MAX_QUERY_BYTES,
                "function must be 1 to {} bytes",
                zword::onecall::MAX_QUERY_BYTES
            );
            Ok(Location::Function(name.clone()))
        }
        _ => bail!("give exactly one of address, static_address, function"),
    }
}

/// The open action, or the answer that refuses it.
///
/// Nothing of a request reaches a command line: `profile` selects a
/// command of the operator's by name, and `socket` is a file name in the
/// operator's directory.
pub(super) fn open_action(
    request: &DebugOpenRequest,
    policy: &security::Policy,
) -> Result<Result<Action, String>> {
    if request.pipe.is_some() {
        return Ok(Err(security::old_pipe_form()));
    }
    let endpoint = match (&request.profile, &request.socket) {
        (Some(name), None) => policy.profile(name),
        (None, Some(name)) => policy.socket(name),
        _ => bail!(
            "give exactly one of profile (a debug profile's name) or socket (a file name in the server's debug socket directory)"
        ),
    };
    let endpoint = match endpoint {
        Ok(endpoint) => endpoint,
        Err(refusal) => return Ok(Err(refusal)),
    };
    endpoint.check()?;
    let placement = match (&request.slide, &request.load_address) {
        (Some(slide), None) => Some(Placement::Slide(parse_slide(slide)?)),
        (None, Some(address)) => Some(Placement::LoadAddress(parse_hex(address)?)),
        (None, None) => None,
        _ => bail!("give slide or load_address, not both"),
    };
    let advance = request.advance.unwrap_or(false);
    ensure!(
        !advance || request.module.is_some(),
        "advance applies with module only"
    );
    Ok(Ok(Action::Open {
        endpoint,
        placement,
        module: request.module.clone(),
        advance,
    }))
}

pub(super) fn read_action(request: &DebugReadRequest) -> Result<Action> {
    Ok(match request.what.as_deref().unwrap_or("stop") {
        "stop" => Action::Stop,
        "state" => Action::State,
        "breakpoints" => Action::Breakpoints,
        "registers" => Action::Registers {
            names: request.names.clone().unwrap_or_default(),
            thread: request.thread.clone(),
        },
        "threads" => Action::Threads {
            offset: request.offset.unwrap_or(0),
            limit: request.limit.unwrap_or(DEFAULT_THREAD_PAGE),
        },
        "frames" => Action::Frames {
            thread: request.thread.clone(),
            limit: request.limit.unwrap_or(DEFAULT_FRAME_COUNT),
        },
        "memory" => Action::Memory {
            at: location(&request.address, &request.static_address, &request.function)?,
            length: request.length.unwrap_or(DEFAULT_MEMORY_BYTES),
        },
        other => bail!(
            "what must be stop, registers, memory, threads, frames, breakpoints or state, not {other:?}"
        ),
    })
}

pub(super) fn breakpoint_action(request: &DebugBreakpointRequest) -> Result<Action> {
    let set = match request.action.as_deref().unwrap_or("set") {
        "set" => true,
        "clear" => false,
        other => bail!("action must be set or clear, not {other:?}"),
    };
    let at = location(&request.address, &request.static_address, &request.function)?;
    let hardware = match request.kind.as_deref().unwrap_or("software") {
        "software" => false,
        "hardware" => true,
        watch @ ("write" | "read" | "access") => {
            return Ok(Action::Watch {
                set,
                kind: match watch {
                    "write" => 2,
                    "read" => 3,
                    _ => 4,
                },
                length: request.length.unwrap_or(8),
                at,
            });
        }
        other => bail!("kind must be software, hardware, write, read or access, not {other:?}"),
    };
    Ok(Action::Break { set, hardware, at })
}

pub(super) fn run_action(request: &DebugRunRequest) -> Result<Action> {
    Ok(match request.action.as_str() {
        "continue" => Action::Continue,
        "step" => match &request.thread {
            Some(thread) => Action::StepThread {
                thread: thread.clone(),
            },
            None => Action::Step,
        },
        "wait" => Action::Wait,
        "interrupt" => Action::Interrupt,
        other => bail!("action must be continue, step, wait or interrupt, not {other:?}"),
    })
}

pub(super) fn write_action(request: &DebugWriteRequest) -> Result<Action> {
    Ok(match request.what.as_str() {
        "memory" => Action::WriteMemory {
            at: location(&request.address, &request.static_address, &request.function)?,
            bytes: parse_write_bytes(request.hex.as_deref(), request.text.as_deref())?,
        },
        "register" => {
            let (Some(name), Some(value)) = (&request.name, &request.value) else {
                bail!("a register write needs name and value");
            };
            ensure!(
                !name.is_empty() && name.len() <= 64 && value.len() <= 1024,
                "name is 1 to 64 bytes and value at most 1024"
            );
            Action::WriteRegister {
                name: name.clone(),
                value: value.clone(),
                thread: request.thread.clone(),
            }
        }
        other => bail!("what must be memory or register, not {other:?}"),
    })
}
