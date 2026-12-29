// theme-lint: 0
//! Worker requests for the live-debugger tools (`debug_open`, `debug_read`,
//! `debug_breakpoint`, `debug_run`, `debug_write`, `debug_close`).
//!
//! Every request runs on its own thread (a `continue` can wait up to the
//! engine's `timeout_ms`) and comes back as [`Event::Debug`](super::Event::Debug)
//! with a parsed reply or the transport error. The tab checks the generation
//! before applying it to its [`crate::debug::DebugSession`].

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::{Event, Worker};
use crate::mcp::debug::{
    Breakpoint, BreakpointList, BreakpointReply, Close, CloseReport, DebugState, FrameList,
    MemoryView, Open, Read, RegisterList, Run, StopReport, ThreadList, Write, WriteReport,
};
use crate::mcp::emulate::{Emulate, EmulateReport};
use crate::mcp::tools::BinaryRef;

/// Which call a reply answers, so the session can react to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DebugCall {
    Open,
    Stop,
    Registers,
    Memory,
    Threads,
    Frames,
    Breakpoints,
    State,
    Breakpoint,
    Run,
    Emulate,
    WriteMemory,
    WriteRegister,
    Close,
}

impl DebugCall {
    pub fn label(self) -> &'static str {
        match self {
            DebugCall::Open => "opening",
            DebugCall::Stop => "reading stop",
            DebugCall::Registers => "reading registers",
            DebugCall::Memory => "reading memory",
            DebugCall::Threads => "listing threads",
            DebugCall::Frames => "reading frames",
            DebugCall::Breakpoints => "reading breakpoints",
            DebugCall::State => "reading state",
            DebugCall::Breakpoint => "changing a breakpoint",
            DebugCall::Run => "running",
            DebugCall::Emulate => "simulating",
            DebugCall::WriteMemory => "writing memory",
            DebugCall::WriteRegister => "writing a register",
            DebugCall::Close => "closing",
        }
    }
}

/// A parsed reply from one debugger tool. Passed once from worker to tab;
/// boxing the largest variants is not worth the ergonomics cost.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone)]
pub enum DebugReply {
    Stop(StopReport),
    Registers(RegisterList),
    Memory(MemoryView),
    Threads(ThreadList),
    Frames(FrameList),
    Emulate(EmulateReport),
    Breakpoints(BreakpointList),
    Breakpoint(BreakpointReply),
    State(DebugState),
    Written(WriteReport),
    Closed(CloseReport),
}

/// Where a breakpoint goes: the three forms `debug_breakpoint` takes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum BreakpointAt {
    /// Run-time address in the live process.
    Address(String),
    /// Address in the stored binary (mapped through the slide).
    Static(String),
    /// Function name in the binary.
    Function(String),
}

/// One debugger request from the Debug panel.
#[derive(Debug, Clone, PartialEq)]
pub enum DebugRequest {
    Open {
        profile: Option<String>,
        socket: Option<String>,
        load_address: Option<String>,
        advance: bool,
    },
    Stop,
    Registers,
    Memory {
        address: String,
        length: usize,
    },
    Threads,
    Frames,
    Emulate {
        function: String,
        args: Vec<String>,
        until: Option<String>,
        hit: u64,
        show: Vec<String>,
    },
    Breakpoints,
    State,
    SetBreakpoint {
        kind: String,
        at: BreakpointAt,
        length: Option<u64>,
    },
    ClearBreakpoint {
        kind: String,
        at: BreakpointAt,
        length: Option<u64>,
    },
    Run {
        action: String,
    },
    WriteMemory {
        address: String,
        hex: String,
    },
    WriteRegister {
        name: String,
        value: String,
    },
    Close {
        kill: Option<bool>,
    },
}

impl DebugRequest {
    pub fn call(&self) -> DebugCall {
        match self {
            DebugRequest::Open { .. } => DebugCall::Open,
            DebugRequest::Stop => DebugCall::Stop,
            DebugRequest::Registers => DebugCall::Registers,
            DebugRequest::Memory { .. } => DebugCall::Memory,
            DebugRequest::Threads => DebugCall::Threads,
            DebugRequest::Frames => DebugCall::Frames,
            DebugRequest::Emulate { .. } => DebugCall::Emulate,
            DebugRequest::Breakpoints => DebugCall::Breakpoints,
            DebugRequest::State => DebugCall::State,
            DebugRequest::SetBreakpoint { .. } | DebugRequest::ClearBreakpoint { .. } => {
                DebugCall::Breakpoint
            }
            DebugRequest::Run { .. } => DebugCall::Run,
            DebugRequest::WriteMemory { .. } => DebugCall::WriteMemory,
            DebugRequest::WriteRegister { .. } => DebugCall::WriteRegister,
            DebugRequest::Close { .. } => DebugCall::Close,
        }
    }

    /// The tool name and arguments for this request.
    fn tool_and_arguments(&self, binary: BinaryRef) -> (&'static str, Value) {
        let read = |what: &str| -> (&'static str, Value) {
            let mut request = Read::stop(binary.clone());
            request.what = what.into();
            ("debug_read", request.arguments())
        };
        match self {
            DebugRequest::Open {
                profile,
                socket,
                load_address,
                advance,
            } => (
                "debug_open",
                Open {
                    binary,
                    profile: profile.clone(),
                    socket: socket.clone(),
                    slide: None,
                    load_address: load_address.clone(),
                    module: None,
                    advance: Some(*advance),
                }
                .arguments(),
            ),
            DebugRequest::Stop => read("stop"),
            DebugRequest::Registers => read("registers"),
            DebugRequest::Threads => read("threads"),
            DebugRequest::Frames => read("frames"),
            DebugRequest::Emulate {
                function,
                args,
                until,
                hit,
                show,
            } => {
                let request = Emulate {
                    binary,
                    function: function.clone(),
                    args: args.clone(),
                    until: until.clone(),
                    hit: *hit,
                    show: show.clone(),
                    max_instructions: None,
                };
                (request.tool(), request.arguments())
            }
            DebugRequest::Breakpoints => read("breakpoints"),
            DebugRequest::State => read("state"),
            DebugRequest::Memory { address, length } => {
                let mut request = Read::stop(binary);
                request.what = "memory".into();
                request.address = Some(address.clone());
                request.length = Some(*length);
                ("debug_read", request.arguments())
            }
            DebugRequest::SetBreakpoint { kind, at, length }
            | DebugRequest::ClearBreakpoint { kind, at, length } => {
                let action = match self {
                    DebugRequest::SetBreakpoint { .. } => "set",
                    _ => "clear",
                };
                let mut request = Breakpoint {
                    binary,
                    action: action.into(),
                    kind: kind.clone(),
                    length: *length,
                    address: None,
                    static_address: None,
                    function: None,
                };
                match at {
                    BreakpointAt::Address(address) => request.address = Some(address.clone()),
                    BreakpointAt::Static(address) => {
                        request.static_address = Some(address.clone());
                    }
                    BreakpointAt::Function(function) => {
                        request.function = Some(function.clone());
                    }
                }
                ("debug_breakpoint", request.arguments())
            }
            DebugRequest::Run { action } => (
                "debug_run",
                Run {
                    binary,
                    action: action.clone(),
                    timeout_ms: None,
                    thread: None,
                }
                .arguments(),
            ),
            DebugRequest::WriteMemory { address, hex } => (
                "debug_write",
                Write {
                    binary,
                    what: "memory".into(),
                    address: Some(address.clone()),
                    static_address: None,
                    function: None,
                    hex: Some(hex.clone()),
                    text: None,
                    name: None,
                    value: None,
                    thread: None,
                }
                .arguments(),
            ),
            DebugRequest::WriteRegister { name, value } => (
                "debug_write",
                Write {
                    binary,
                    what: "register".into(),
                    address: None,
                    static_address: None,
                    function: None,
                    hex: None,
                    text: None,
                    name: Some(name.clone()),
                    value: Some(value.clone()),
                    thread: None,
                }
                .arguments(),
            ),
            DebugRequest::Close { kill } => (
                "debug_close",
                Close {
                    binary,
                    kill: *kill,
                }
                .arguments(),
            ),
        }
    }

    /// Parse the tool's reply into the typed shape this request expects.
    fn parse_reply(&self, reply: &Value) -> DebugReply {
        match self {
            DebugRequest::Open { .. } | DebugRequest::Stop | DebugRequest::Run { .. } => {
                DebugReply::Stop(StopReport::parse(reply))
            }
            DebugRequest::Registers => DebugReply::Registers(RegisterList::parse(reply)),
            DebugRequest::Memory { .. } => DebugReply::Memory(MemoryView::parse(reply)),
            DebugRequest::Threads => DebugReply::Threads(ThreadList::parse(reply)),
            DebugRequest::Frames => DebugReply::Frames(FrameList::parse(reply)),
            DebugRequest::Emulate { .. } => DebugReply::Emulate(Emulate::parse(reply)),
            DebugRequest::Breakpoints => DebugReply::Breakpoints(BreakpointList::parse(reply)),
            DebugRequest::SetBreakpoint { .. } | DebugRequest::ClearBreakpoint { .. } => {
                DebugReply::Breakpoint(BreakpointReply::parse(reply))
            }
            DebugRequest::State => DebugReply::State(DebugState::parse(reply)),
            DebugRequest::WriteMemory { .. } | DebugRequest::WriteRegister { .. } => {
                DebugReply::Written(WriteReport::parse(reply))
            }
            DebugRequest::Close { .. } => DebugReply::Closed(CloseReport::parse(reply)),
        }
    }
}

impl Worker {
    /// Send one debugger request on its own thread. The reply arrives as
    /// `Event::Debug` with the tab's generation, so a result that lands
    /// after the tab reopened is dropped.
    pub fn debug(&self, generation: u64, binary_id: String, request: DebugRequest) {
        let call = request.call();
        let failed = move |w: &Worker, message: String| {
            w.emit(Event::Debug {
                generation,
                call,
                result: Err(message),
            })
        };
        self.spawn("zword-gui-debug", failed, move |w| {
            let (tool, arguments) = request.tool_and_arguments(BinaryRef::BinaryId(binary_id));
            let result = w
                .call(tool, arguments, || true)
                .map(|reply| request.parse_reply(&reply));
            w.emit(Event::Debug {
                generation,
                call,
                result,
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> String {
        "a".repeat(64)
    }

    #[test]
    fn open_arguments_name_the_profile_and_never_a_command() {
        let (tool, args) = DebugRequest::Open {
            profile: Some("gdb".into()),
            socket: None,
            load_address: None,
            advance: false,
        }
        .tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(tool, "debug_open");
        assert_eq!(args["profile"], "gdb");
        assert_eq!(args["advance"], false);
        assert_eq!(args["binary_id"], id());
        assert!(args.get("args").is_none());
        assert!(args.get("socket").is_none());
        assert!(args.get("load_address").is_none());

        let (_, args) = DebugRequest::Open {
            profile: Some("gdb".into()),
            socket: None,
            load_address: Some("0x140001000".into()),
            advance: false,
        }
        .tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(args["load_address"], "0x140001000");
    }

    #[test]
    fn breakpoint_accepts_the_three_location_forms() {
        let (tool, args) = DebugRequest::SetBreakpoint {
            kind: "software".into(),
            at: BreakpointAt::Static("0x401000".into()),
            length: None,
        }
        .tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(tool, "debug_breakpoint");
        assert_eq!(args["action"], "set");
        assert_eq!(args["kind"], "software");
        assert_eq!(args["static_address"], "0x401000");
        assert!(args.get("address").is_none());
        assert!(args.get("function").is_none());
        assert!(args.get("length").is_none());

        let (_, args) = DebugRequest::ClearBreakpoint {
            kind: "hardware".into(),
            at: BreakpointAt::Function("main".into()),
            length: None,
        }
        .tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(args["action"], "clear");
        assert_eq!(args["kind"], "hardware");
        assert_eq!(args["function"], "main");

        let (tool, args) = DebugRequest::SetBreakpoint {
            kind: "write".into(),
            at: BreakpointAt::Static("0x404010".into()),
            length: Some(4),
        }
        .tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(tool, "debug_breakpoint");
        assert_eq!(args["action"], "set");
        assert_eq!(args["kind"], "write");
        assert_eq!(args["length"], 4);
        assert_eq!(args["static_address"], "0x404010");
    }

    #[test]
    fn read_and_write_arguments_are_typed() {
        let (tool, args) = DebugRequest::Memory {
            address: "0x7fff0000".into(),
            length: 64,
        }
        .tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(tool, "debug_read");
        assert_eq!(args["what"], "memory");
        assert_eq!(args["address"], "0x7fff0000");
        assert_eq!(args["length"], 64);

        let (tool, args) = DebugRequest::WriteMemory {
            address: "0x401000".into(),
            hex: "90 90".into(),
        }
        .tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(tool, "debug_write");
        assert_eq!(args["what"], "memory");
        assert_eq!(args["address"], "0x401000");
        assert_eq!(args["hex"], "90 90");

        let (tool, args) = DebugRequest::WriteRegister {
            name: "rax".into(),
            value: "0x42".into(),
        }
        .tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(tool, "debug_write");
        assert_eq!(args["what"], "register");
        assert_eq!(args["name"], "rax");
        assert_eq!(args["value"], "0x42");

        let (tool, args) = DebugRequest::Run {
            action: "continue".into(),
        }
        .tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(tool, "debug_run");
        assert_eq!(args["action"], "continue");

        let (tool, args) =
            DebugRequest::Close { kill: Some(false) }.tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(tool, "debug_close");
        assert_eq!(args["kill"], false);
    }

    #[test]
    fn frames_request_asks_for_frames_and_parses_the_walk() {
        use serde_json::json;
        let (tool, args) = DebugRequest::Frames.tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(tool, "debug_read");
        assert_eq!(args["what"], "frames");

        let reply = json!({
            "status": "partial",
            "action": "frames",
            "observed": {
                "thread": "1",
                "count": 2,
                "frames": [
                    {"index": 0, "pc": "0x401000", "via": "stop", "mapping": {"status": "mapped", "function": {"address": 4198400, "name": "main"}}},
                    {"index": 1, "pc": "0x401100", "via": "stack_scan", "frame_address": "0x7fff0008"}
                ]
            },
            "partial_reasons": ["stack scan only"]
        });
        match DebugRequest::Frames.parse_reply(&reply) {
            DebugReply::Frames(frames) => {
                assert_eq!(frames.frames.len(), 2);
                assert_eq!(frames.frames[0].function_text().as_deref(), Some("main"));
                assert_eq!(frames.frames[1].via, "stack_scan");
                assert_eq!(frames.frames[1].frame_address, Some(0x7fff0008));
                assert_eq!(frames.partial_reasons, ["stack scan only"]);
                assert_eq!(frames.thread.as_deref(), Some("1"));
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn emulate_requests_pick_the_tool_and_parse_the_report() {
        use serde_json::json;
        let (tool, args) = DebugRequest::Emulate {
            function: "decode".into(),
            args: vec!["0x1".into()],
            until: None,
            hit: 1,
            show: Vec::new(),
        }
        .tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(tool, "emulate_function");
        assert_eq!(args["function"], "decode");
        assert_eq!(args["args"], json!(["0x1"]));
        assert!(args.get("until").is_none());

        let (tool, args) = DebugRequest::Emulate {
            function: "decode".into(),
            args: Vec::new(),
            until: Some("0x401000".into()),
            hit: 2,
            show: vec!["0x500000:16".into()],
        }
        .tool_and_arguments(BinaryRef::BinaryId(id()));
        assert_eq!(tool, "emulate_until");
        assert_eq!(args["until"], "0x401000");
        assert_eq!(args["hit"], 2);
        assert_eq!(args["show"], json!(["0x500000:16"]));

        let reply = json!({
            "status": "complete",
            "function": {"address": "0x401000", "name": "decode"},
            "stop": {"reason": "returned"},
            "instructions": 3,
            "return": {"rax": "0x7"}
        });
        let request = DebugRequest::Emulate {
            function: String::new(),
            args: Vec::new(),
            until: None,
            hit: 1,
            show: Vec::new(),
        };
        match request.parse_reply(&reply) {
            DebugReply::Emulate(report) => {
                assert_eq!(report.returned, Some(7));
                assert_eq!(report.instructions, 3);
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn replies_parse_into_their_typed_shape() {
        use serde_json::json;
        let reply = json!({
            "status": "complete",
            "action": "memory",
            "observed": {"memory": {"address": "0x1000", "requested": 2, "length": 2, "hex": "90 90", "text": ".."}}
        });
        let request = DebugRequest::Memory {
            address: "0x1000".into(),
            length: 2,
        };
        match request.parse_reply(&reply) {
            DebugReply::Memory(memory) => assert_eq!(memory.hex, "90 90"),
            other => panic!("{other:?}"),
        }
    }
}
