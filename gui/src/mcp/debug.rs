// theme-lint: 0
//! Typed requests and replies for the live-debugger tools (`debug_open`,
//! `debug_read`, `debug_breakpoint`, `debug_run`, `debug_write`, `debug_close`).
//!
//! The wire shape is documented on the engine (`src/bin/zword-mcp.rs`). Replies
//! are parsed tolerantly: unknown keys are ignored and optional keys default,
//! so nothing is invented when a field is missing. Observed values come from
//! the live process; `mapping` is zword's inference and is kept separate.

use serde_json::{Value, json};

use super::tools::{BinaryRef, Status, parse_address};

/// The default wait for a `debug_run` call, in milliseconds (matches the
/// engine's default and keeps the UI responsive).
pub const DEFAULT_TIMEOUT_MS: u64 = 2000;
/// The largest wait the engine accepts.
pub const MAX_TIMEOUT_MS: u64 = 30_000;
/// Default bytes for a `debug_read what=memory` request.
pub const DEFAULT_MEMORY_BYTES: usize = 64;

/// `debug_open`: connect to a configured debug profile or a Unix socket.
#[derive(Debug, Clone)]
pub struct Open {
    pub binary: BinaryRef,
    pub profile: Option<String>,
    pub socket: Option<String>,
    pub slide: Option<String>,
    pub load_address: Option<String>,
    pub module: Option<String>,
    pub advance: Option<bool>,
}

impl Open {
    pub fn arguments(&self) -> Value {
        let mut args = json!({});
        self.binary.insert(&mut args);
        if let Some(profile) = &self.profile {
            args["profile"] = json!(profile);
        }
        if let Some(socket) = &self.socket {
            args["socket"] = json!(socket);
        }
        if let Some(slide) = &self.slide {
            args["slide"] = json!(slide);
        }
        if let Some(load_address) = &self.load_address {
            args["load_address"] = json!(load_address);
        }
        if let Some(module) = &self.module {
            args["module"] = json!(module);
        }
        if let Some(advance) = self.advance {
            args["advance"] = json!(advance);
        }
        args
    }
}

/// `debug_read`: observed stop/registers/memory/threads/breakpoints/state.
#[derive(Debug, Clone)]
pub struct Read {
    pub binary: BinaryRef,
    pub what: String,
    pub thread: Option<String>,
    pub offset: Option<usize>,
    pub limit: Option<usize>,
    pub names: Option<Vec<String>>,
    pub address: Option<String>,
    pub static_address: Option<String>,
    pub function: Option<String>,
    pub length: Option<usize>,
    pub detail: Option<String>,
}

impl Read {
    pub fn stop(binary: BinaryRef) -> Self {
        Self {
            binary,
            what: "stop".into(),
            thread: None,
            offset: None,
            limit: None,
            names: None,
            address: None,
            static_address: None,
            function: None,
            length: None,
            detail: None,
        }
    }

    pub fn frames(binary: BinaryRef) -> Self {
        Self {
            binary,
            what: "frames".into(),
            thread: None,
            offset: None,
            limit: None,
            names: None,
            address: None,
            static_address: None,
            function: None,
            length: None,
            detail: None,
        }
    }

    pub fn arguments(&self) -> Value {
        let mut args = json!({ "what": self.what });
        self.binary.insert(&mut args);
        if let Some(thread) = &self.thread {
            args["thread"] = json!(thread);
        }
        if let Some(offset) = self.offset {
            args["offset"] = json!(offset);
        }
        if let Some(limit) = self.limit {
            args["limit"] = json!(limit);
        }
        if let Some(names) = &self.names {
            args["names"] = json!(names);
        }
        if let Some(address) = &self.address {
            args["address"] = json!(address);
        }
        if let Some(static_address) = &self.static_address {
            args["static_address"] = json!(static_address);
        }
        if let Some(function) = &self.function {
            args["function"] = json!(function);
        }
        if let Some(length) = self.length {
            args["length"] = json!(length);
        }
        if let Some(detail) = &self.detail {
            args["detail"] = json!(detail);
        }
        args
    }
}

/// `debug_breakpoint`: set or clear a code breakpoint or a data watchpoint.
#[derive(Debug, Clone)]
pub struct Breakpoint {
    pub binary: BinaryRef,
    pub action: String,
    pub kind: String,
    pub length: Option<u64>,
    pub address: Option<String>,
    pub static_address: Option<String>,
    pub function: Option<String>,
}

impl Breakpoint {
    pub fn arguments(&self) -> Value {
        let mut args = json!({ "action": self.action, "kind": self.kind });
        self.binary.insert(&mut args);
        if let Some(length) = self.length {
            args["length"] = json!(length);
        }
        if let Some(address) = &self.address {
            args["address"] = json!(address);
        }
        if let Some(static_address) = &self.static_address {
            args["static_address"] = json!(static_address);
        }
        if let Some(function) = &self.function {
            args["function"] = json!(function);
        }
        args
    }
}

/// `debug_run`: continue, step, wait or interrupt.
#[derive(Debug, Clone)]
pub struct Run {
    pub binary: BinaryRef,
    pub action: String,
    pub timeout_ms: Option<u64>,
    pub thread: Option<String>,
}

impl Run {
    pub fn arguments(&self) -> Value {
        let mut args = json!({ "action": self.action });
        self.binary.insert(&mut args);
        if let Some(timeout_ms) = self.timeout_ms {
            args["timeout_ms"] = json!(timeout_ms);
        }
        if let Some(thread) = &self.thread {
            args["thread"] = json!(thread);
        }
        args
    }
}

/// `debug_write`: write into the stopped process's memory or a register.
#[derive(Debug, Clone)]
pub struct Write {
    pub binary: BinaryRef,
    pub what: String,
    pub address: Option<String>,
    pub static_address: Option<String>,
    pub function: Option<String>,
    pub hex: Option<String>,
    pub text: Option<String>,
    pub name: Option<String>,
    pub value: Option<String>,
    pub thread: Option<String>,
}

impl Write {
    pub fn arguments(&self) -> Value {
        let mut args = json!({ "what": self.what });
        self.binary.insert(&mut args);
        if let Some(address) = &self.address {
            args["address"] = json!(address);
        }
        if let Some(static_address) = &self.static_address {
            args["static_address"] = json!(static_address);
        }
        if let Some(function) = &self.function {
            args["function"] = json!(function);
        }
        if let Some(hex) = &self.hex {
            args["hex"] = json!(hex);
        }
        if let Some(text) = &self.text {
            args["text"] = json!(text);
        }
        if let Some(name) = &self.name {
            args["name"] = json!(name);
        }
        if let Some(value) = &self.value {
            args["value"] = json!(value);
        }
        if let Some(thread) = &self.thread {
            args["thread"] = json!(thread);
        }
        args
    }
}

/// `debug_close`: kill or detach.
#[derive(Debug, Clone)]
pub struct Close {
    pub binary: BinaryRef,
    pub kill: Option<bool>,
}

impl Close {
    pub fn arguments(&self) -> Value {
        let mut args = json!({});
        self.binary.insert(&mut args);
        if let Some(kill) = self.kill {
            args["kill"] = json!(kill);
        }
        args
    }
}

/// The connection summary every debugger reply carries under `connection`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Connection {
    pub state: String,
    pub transport: String,
    pub stops: Option<u64>,
    pub breakpoints: Option<usize>,
    pub architecture: String,
    pub slide: Option<String>,
}

impl Connection {
    pub fn parse(v: &Value) -> Self {
        Self {
            state: text(v, "state"),
            transport: text(v, "transport"),
            stops: v["stops"].as_u64(),
            breakpoints: v["breakpoints"].as_u64().map(|n| n as usize),
            architecture: text(v, "architecture"),
            slide: None,
        }
    }
}

/// zword's inferred mapping of the current program counter to the stored
/// binary's function and pseudocode line (`observed` and `mapping` are kept
/// apart: everything here is `inferred`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Mapping {
    pub status: String,
    pub static_address: Option<u64>,
    pub stored_bytes_match: Option<bool>,
    pub slide: Option<String>,
    pub reason: Option<String>,
    pub function: Option<MappedFunction>,
    pub line: Option<MappedLine>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct MappedFunction {
    pub name: Option<String>,
    pub address: Option<u64>,
    pub offset: Option<u64>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct MappedLine {
    pub status: String,
    pub index: Option<usize>,
    pub text: Option<String>,
    pub source_address: Option<u64>,
}

impl Mapping {
    pub fn parse(v: &Value) -> Self {
        let function = v
            .get("function")
            .filter(|f| f.is_object())
            .map(|f| MappedFunction {
                name: f["name"].as_str().map(str::to_owned),
                address: parse_address(&f["address"]),
                offset: f["offset"].as_u64(),
            });
        let line = v.get("line").filter(|l| l.is_object()).map(|l| MappedLine {
            status: text(l, "status"),
            index: l["index"].as_u64().map(|n| n as usize),
            text: l["text"].as_str().map(str::to_owned),
            source_address: parse_address(&l["source_address"]),
        });
        Self {
            status: text(v, "status"),
            static_address: parse_address(&v["static_address"]),
            stored_bytes_match: v["stored_bytes_match"].as_bool(),
            slide: v["slide"].as_str().map(str::to_owned),
            reason: v["reason"].as_str().map(str::to_owned),
            function,
            line,
        }
    }
}

/// The common shape of `debug_open`, `debug_run` and `debug_read what=stop`.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct StopReport {
    pub status: Status,
    pub action: String,
    pub connection: Connection,
    pub stop_reason: String,
    /// The engine's stop number (`observed.stop.sequence`), increasing per
    /// stop; `None` when the reply does not carry one.
    pub sequence: Option<u64>,
    pub thread: String,
    pub pc: Option<u64>,
    pub registers: Vec<(String, String)>,
    pub instruction_bytes: String,
    pub console_output: String,
    pub decoded: Option<String>,
    pub mapping: Option<Mapping>,
    pub caller_changes: Option<u64>,
    pub partial_reasons: Vec<String>,
    /// The engine's short reason (`"disabled"` when `--enable-debugger` is off).
    pub reason: String,
    pub message: String,
    pub note: String,
    pub next: String,
}

impl StopReport {
    pub fn parse(v: &Value) -> Self {
        let observed = &v["observed"];
        let mut registers = Vec::new();
        if let Some(map) = observed["registers"].as_object() {
            for (name, value) in map {
                registers.push((name.clone(), register_text(value)));
            }
        }
        let mut partial_reasons = Vec::new();
        if let Some(items) = v["partial_reasons"].as_array() {
            for item in items.iter().filter_map(Value::as_str) {
                partial_reasons.push(item.to_owned());
            }
        }
        Self {
            status: Status::parse(&v["status"]),
            action: text(v, "action"),
            connection: Connection::parse(&v["connection"]),
            stop_reason: text(&observed["stop"], "reason"),
            sequence: observed["stop"]["sequence"].as_u64(),
            thread: text(&observed["stop"], "thread"),
            pc: parse_address(&observed["pc"]),
            registers,
            instruction_bytes: text(observed, "instruction_bytes"),
            console_output: text(observed, "console_output"),
            decoded: v["decoded"]["instruction"].as_str().map(str::to_owned),
            mapping: v
                .get("mapping")
                .filter(|m| m.is_object())
                .map(Mapping::parse),
            caller_changes: v["caller_changes"].as_u64(),
            partial_reasons,
            reason: text(v, "reason"),
            message: text(v, "message"),
            note: text(v, "note"),
            next: text(v, "next"),
        }
    }
}

/// A row of `debug_read what=breakpoints` or `watchpoints`.
#[derive(Debug, Clone, PartialEq)]
pub struct BreakpointRow {
    pub address: Option<u64>,
    pub static_address: Option<u64>,
    pub kind: String,
    pub function: Option<String>,
    pub length: Option<u64>,
}

impl BreakpointRow {
    pub fn parse(v: &Value) -> Self {
        Self {
            address: parse_address(&v["address"]),
            static_address: parse_address(&v["static_address"]),
            kind: text(v, "kind"),
            function: v["function"].as_str().map(str::to_owned),
            length: v["length"].as_u64(),
        }
    }
}

/// `debug_read what=breakpoints` reply.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BreakpointList {
    pub status: Status,
    pub breakpoints: Vec<BreakpointRow>,
    pub watchpoints: Vec<BreakpointRow>,
    pub pending: Vec<BreakpointRow>,
    pub message: String,
}

impl BreakpointList {
    pub fn parse(v: &Value) -> Self {
        let rows = |key: &str| -> Vec<BreakpointRow> {
            v[key]
                .as_array()
                .map(|a| a.iter().map(BreakpointRow::parse).collect())
                .unwrap_or_default()
        };
        Self {
            status: Status::parse(&v["status"]),
            breakpoints: rows("breakpoints"),
            watchpoints: rows("watchpoints"),
            pending: rows("pending"),
            message: text(v, "message"),
        }
    }
}

/// `debug_read what=memory` reply.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MemoryView {
    pub status: Status,
    pub address: Option<u64>,
    pub static_address: Option<u64>,
    pub requested: usize,
    pub length: usize,
    pub hex: String,
    pub ascii: String,
    pub message: String,
}

impl MemoryView {
    pub fn parse(v: &Value) -> Self {
        let memory = &v["observed"]["memory"];
        Self {
            status: Status::parse(&v["status"]),
            address: parse_address(&memory["address"]),
            static_address: parse_address(&v["mapping"]["static_address"]),
            requested: memory["requested"].as_u64().unwrap_or_default() as usize,
            length: memory["length"].as_u64().unwrap_or_default() as usize,
            hex: text(memory, "hex"),
            ascii: text(memory, "text"),
            message: text(v, "message"),
        }
    }
}

/// A row of `debug_read what=threads`.
#[derive(Debug, Clone, PartialEq)]
pub struct ThreadRow {
    pub id: String,
    pub stop_thread: bool,
    pub pc: Option<u64>,
}

impl ThreadRow {
    pub fn parse(v: &Value) -> Self {
        Self {
            id: text(v, "thread"),
            stop_thread: v["stop_thread"].as_bool().unwrap_or(false),
            pc: parse_address(&v["pc"]),
        }
    }
}

/// `debug_read what=threads` reply.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ThreadList {
    pub status: Status,
    pub threads: Vec<ThreadRow>,
    pub total: usize,
    pub next_offset: Option<usize>,
    pub stop_thread: Option<String>,
    pub message: String,
}

impl ThreadList {
    pub fn parse(v: &Value) -> Self {
        let observed = &v["observed"];
        Self {
            status: Status::parse(&v["status"]),
            threads: observed["threads"]
                .as_array()
                .map(|a| a.iter().map(ThreadRow::parse).collect())
                .unwrap_or_default(),
            total: observed["total"].as_u64().unwrap_or_default() as usize,
            next_offset: observed["next_offset"].as_u64().map(|n| n as usize),
            stop_thread: observed["stop_thread"].as_str().map(str::to_owned),
            message: text(v, "message"),
        }
    }
}

/// A row of `debug_read what=frames`: one approximate stack frame.
#[derive(Debug, Clone, PartialEq)]
pub struct FrameRow {
    pub index: usize,
    pub pc: Option<u64>,
    pub via: String,
    pub frame_address: Option<u64>,
    pub mapping: Option<Mapping>,
}

impl FrameRow {
    pub fn parse(v: &Value) -> Self {
        Self {
            index: v["index"].as_u64().unwrap_or_default() as usize,
            pc: parse_address(&v["pc"]),
            via: text(v, "via"),
            frame_address: parse_address(&v["frame_address"]),
            mapping: v
                .get("mapping")
                .filter(|m| m.is_object())
                .map(Mapping::parse),
        }
    }

    /// A name for the mapped function, preferring its name over its address.
    pub fn function_text(&self) -> Option<String> {
        self.mapping
            .as_ref()
            .and_then(|m| m.function.as_ref())
            .map(|f| {
                f.name.clone().unwrap_or_else(|| {
                    f.address
                        .map(|address| format!("0x{address:x}"))
                        .unwrap_or_else(|| "?".into())
                })
            })
    }
}

/// `debug_read what=frames` reply: an approximate call stack.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FrameList {
    pub status: Status,
    pub frames: Vec<FrameRow>,
    pub thread: Option<String>,
    pub count: usize,
    pub partial_reasons: Vec<String>,
    pub message: String,
}

impl FrameList {
    pub fn parse(v: &Value) -> Self {
        let observed = &v["observed"];
        Self {
            status: Status::parse(&v["status"]),
            frames: observed["frames"]
                .as_array()
                .map(|a| a.iter().map(FrameRow::parse).collect())
                .unwrap_or_default(),
            thread: observed["thread"].as_str().map(str::to_owned),
            count: observed["count"].as_u64().unwrap_or_default() as usize,
            partial_reasons: v["partial_reasons"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            message: text(v, "message"),
        }
    }
}

/// `debug_read what=registers` reply: ordered name/value pairs.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct RegisterList {
    pub status: Status,
    pub registers: Vec<(String, String)>,
    pub thread: Option<String>,
    pub partial_reasons: Vec<String>,
    pub message: String,
}

impl RegisterList {
    pub fn parse(v: &Value) -> Self {
        let mut registers = Vec::new();
        if let Some(map) = v["observed"]["registers"].as_object() {
            for (name, value) in map {
                registers.push((name.clone(), register_text(value)));
            }
        }
        let partial_reasons = v["partial_reasons"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        Self {
            status: Status::parse(&v["status"]),
            registers,
            thread: v["observed"]["thread"].as_str().map(str::to_owned),
            partial_reasons,
            message: text(v, "message"),
        }
    }
}

/// `debug_read what=state` reply.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DebugState {
    pub status: Status,
    pub connection: Connection,
    pub slide: Option<String>,
    pub caller_change_count: usize,
    pub message: String,
}

impl DebugState {
    pub fn parse(v: &Value) -> Self {
        Self {
            status: Status::parse(&v["status"]),
            connection: Connection::parse(&v["connection"]),
            slide: v["load"]["slide"].as_str().map(str::to_owned),
            caller_change_count: v["caller_changes"]["count"].as_u64().unwrap_or_default() as usize,
            message: text(v, "message"),
        }
    }
}

/// `debug_breakpoint` reply: the placed or removed breakpoint.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BreakpointReply {
    pub status: Status,
    pub address: Option<u64>,
    pub static_address: Option<u64>,
    pub kind: String,
    pub function: Option<String>,
    pub message: String,
}

impl BreakpointReply {
    pub fn parse(v: &Value) -> Self {
        let bp = &v["breakpoint"];
        Self {
            status: Status::parse(&v["status"]),
            address: parse_address(&bp["address"]),
            static_address: parse_address(&bp["static_address"]),
            kind: text(bp, "kind"),
            function: bp["function"].as_str().map(str::to_owned),
            message: text(v, "message"),
        }
    }
}

/// `debug_write` reply: what the caller wrote into the process, kept apart
/// from the program's own behaviour (`caller_change`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WriteReport {
    pub status: Status,
    pub action: String,
    /// A readable summary of `caller_change` ("memory at 0x… := 90 90").
    pub change: String,
    pub before: Option<String>,
    pub after: Option<String>,
    pub caller_changes: u64,
    pub partial_reasons: Vec<String>,
    pub message: String,
}

impl WriteReport {
    pub fn parse(v: &Value) -> Self {
        let written = &v["caller_change"];
        let kind = text(written, "kind");
        let change = match kind.as_str() {
            "memory" => format!(
                "memory at {} ({} bytes) := {}",
                text(written, "address"),
                written["length"].as_u64().unwrap_or_default(),
                text(written, "written")
            ),
            "register" => {
                let thread = written["thread"]
                    .as_str()
                    .map(|t| format!(" (thread {t})"))
                    .unwrap_or_default();
                format!(
                    "register {} := {}{thread}",
                    text(written, "register"),
                    text(written, "written")
                )
            }
            _ => String::new(),
        };
        Self {
            status: Status::parse(&v["status"]),
            action: text(v, "action"),
            change,
            before: v["observed"]["before"].as_str().map(str::to_owned),
            after: v["observed"]["after"].as_str().map(str::to_owned),
            caller_changes: v["caller_changes"].as_u64().unwrap_or_default(),
            partial_reasons: v["partial_reasons"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default(),
            message: text(v, "message"),
        }
    }
}

/// `debug_close` reply: whether the process was killed or detached.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct CloseReport {
    pub status: Status,
    pub closed_by: String,
    pub target: String,
    pub warning: Option<String>,
    pub note: Option<String>,
    pub message: String,
}

impl CloseReport {
    pub fn parse(v: &Value) -> Self {
        Self {
            status: Status::parse(&v["status"]),
            closed_by: text(v, "closed_by"),
            target: text(v, "target"),
            warning: v["warning"].as_str().map(str::to_owned),
            note: v["note"].as_str().map(str::to_owned),
            message: text(v, "message"),
        }
    }
}

fn text(v: &Value, key: &str) -> String {
    v[key].as_str().unwrap_or_default().to_owned()
}

fn register_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Null => "—".into(),
        other => other.to_string(),
    }
}

/// Format a byte slice for `debug_write what=memory` as hex.
pub fn bytes_to_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn binary() -> BinaryRef {
        BinaryRef::BinaryId("a".repeat(64))
    }

    #[test]
    fn open_arguments_select_profile_by_name_only() {
        let args = Open {
            binary: binary(),
            profile: Some("gdb".into()),
            socket: None,
            slide: None,
            load_address: None,
            module: None,
            advance: None,
        }
        .arguments();
        assert_eq!(args["profile"], "gdb");
        assert!(args.get("pipe").is_none());
        assert!(args["binary_id"].as_str().is_some());
    }

    #[test]
    fn run_and_breakpoint_arguments_are_flat() {
        let run = Run {
            binary: binary(),
            action: "continue".into(),
            timeout_ms: Some(1500),
            thread: None,
        }
        .arguments();
        assert_eq!(run["action"], "continue");
        assert_eq!(run["timeout_ms"], 1500);

        let bp = Breakpoint {
            binary: binary(),
            action: "set".into(),
            kind: "software".into(),
            length: None,
            address: None,
            static_address: Some("0x401000".into()),
            function: None,
        }
        .arguments();
        assert_eq!(bp["static_address"], "0x401000");
        assert_eq!(bp["kind"], "software");
    }

    #[test]
    fn stop_report_keeps_observed_and_mapping_apart() {
        let reply = json!({
            "status": "partial",
            "action": "open",
            "connection": {"state": "stopped", "transport": "pipe", "architecture": "x86_64"},
            "observed": {
                "stop": {"reason": "breakpoint", "thread": "1", "sequence": 4},
                "pc": "0x7f1234",
                "registers": {"rip": "0x7f1234", "rax": "0x0"},
                "console_output": "hello\n"
            },
            "decoded": {"instruction": "nop"},
            "mapping": {
                "status": "mapped",
                "static_address": "0x401234",
                "stored_bytes_match": true,
                "function": {"name": "main", "address": "0x401200", "offset": 0x34},
                "line": {"status": "exact", "index": 3, "text": "return 0;", "source_address": "0x401234"}
            },
            "partial_reasons": ["mapping: preparing"]
        });
        let stop = StopReport::parse(&reply);
        assert_eq!(stop.status, Status::Partial);
        assert_eq!(stop.stop_reason, "breakpoint");
        assert_eq!(stop.sequence, Some(4));
        assert_eq!(stop.pc, Some(0x7f1234));
        assert_eq!(stop.console_output, "hello\n");
        assert_eq!(stop.decoded.as_deref(), Some("nop"));
        let mapping = stop.mapping.unwrap();
        assert_eq!(mapping.static_address, Some(0x401234));
        assert_eq!(mapping.stored_bytes_match, Some(true));
        assert_eq!(mapping.function.unwrap().name.as_deref(), Some("main"));
        assert_eq!(mapping.line.unwrap().index, Some(3));
    }

    #[test]
    fn breakpoint_and_memory_and_threads_parse() {
        let bps = BreakpointList::parse(&json!({
            "status": "complete",
            "breakpoints": [{"address": "0x7f1000", "kind": "software", "static_address": "0x401000", "function": "main"}],
            "watchpoints": [],
            "pending": []
        }));
        assert_eq!(bps.breakpoints.len(), 1);
        assert_eq!(bps.breakpoints[0].static_address, Some(0x401000));

        let mem = MemoryView::parse(&json!({
            "status": "complete",
            "observed": {"memory": {"address": "0x7f1000", "requested": 4, "length": 4, "hex": "90 90 90 90", "text": "...."}},
            "mapping": {"static_address": "0x401000"}
        }));
        assert_eq!(mem.hex, "90 90 90 90");
        assert_eq!(mem.static_address, Some(0x401000));

        let threads = ThreadList::parse(&json!({
            "status": "complete",
            "observed": {"threads": [{"thread": "1", "stop_thread": true}], "total": 1, "stop_thread": "1"}
        }));
        assert_eq!(threads.threads.len(), 1);
        assert!(threads.threads[0].stop_thread);
    }
}
