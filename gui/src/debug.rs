// theme-lint: 0
//! Live-debugging state for one open binary: the model behind the Debug view.
//!
//! Every value read from the debugged process is *observed*; zword's mapping
//! of the program counter back to the stored binary (static address,
//! function, pseudocode line) is *inferred*. The session keeps them apart,
//! as the engine does, so the view can paint them in their evidence colours.
//!
//! The state is applied from worker events ([`DebugSession::apply`]); a stop
//! whose mapping lands in the stored binary is handed to the tab
//! ([`crate::tab`]) to move the code views.

use crate::mcp::debug::{
    BreakpointList, BreakpointReply, CloseReport, Connection, DebugState, Mapping, MemoryView,
    RegisterList, StopReport, ThreadList, WriteReport,
};
use crate::mcp::tools::Status;
use crate::worker::debug::{DebugCall, DebugReply};

/// How many stops the session remembers for the history list.
pub const MAX_HISTORY: usize = 64;

/// One recorded stop: what the process reported and zword's inferred mapping,
/// kept so the history list can show it and move the code views back to it.
#[derive(Debug, Clone, PartialEq)]
pub struct StopEntry {
    pub sequence: Option<u64>,
    pub reason: String,
    pub thread: String,
    pub pc: Option<u64>,
    pub mapping_status: String,
    pub function: Option<String>,
    pub line_index: Option<usize>,
    pub line_text: Option<String>,
    /// The stop's inferred mapping, kept for following from the history list.
    pub mapping: Option<Mapping>,
}

impl StopEntry {
    fn from_report(report: &StopReport) -> Self {
        let mapping = report.mapping.clone();
        let function = mapping.as_ref().and_then(|m| m.function.as_ref()).map(|f| {
            f.name.clone().unwrap_or_else(|| {
                f.address
                    .map(|address| format!("0x{address:x}"))
                    .unwrap_or_else(|| "?".into())
            })
        });
        let line_index = mapping
            .as_ref()
            .and_then(|m| m.line.as_ref())
            .and_then(|l| l.index);
        let line_text = mapping
            .as_ref()
            .and_then(|m| m.line.as_ref())
            .and_then(|l| l.text.clone());
        let mapping_status = mapping
            .as_ref()
            .map(|m| m.status.clone())
            .unwrap_or_default();
        Self {
            sequence: report.sequence,
            reason: report.stop_reason.clone(),
            thread: report.thread.clone(),
            pc: report.pc,
            mapping_status,
            function,
            line_index,
            line_text,
            mapping,
        }
    }
}

/// One tab's live-debugging state.
#[derive(Debug, Default)]
pub struct DebugSession {
    /// Whether the engine answers debugger calls: `None` until the first
    /// reply, `Some(false)` when it was started without `--enable-debugger`.
    pub available: Option<bool>,
    /// The connection summary from the last stop or state reply.
    pub connection: Option<Connection>,
    /// The latest stop: observed values plus zword's inferred mapping.
    pub stop: Option<StopReport>,
    /// Registers read with `debug_read what=registers`.
    pub registers: Vec<(String, String)>,
    pub threads: ThreadList,
    /// The last memory read, kept while the panel shows it.
    pub memory: Option<MemoryView>,
    /// The connection's breakpoints, watchpoints and pending breakpoints.
    pub breakpoints: BreakpointList,
    /// `debug_read what=state`: caller changes and the load slide.
    pub state: Option<DebugState>,
    /// Observed console output, accumulated across stops.
    pub console: String,
    /// Stops in order, oldest first, deduplicated by `sequence` and capped at
    /// [`MAX_HISTORY`]. Kept across a closed connection until the tab resets.
    pub history: Vec<StopEntry>,
    /// The request in flight, if any (the panel shows it as activity).
    pub pending: Option<DebugCall>,
    /// How many debugger calls are in flight.
    awaiting: usize,
    pub status: Status,
    pub error: Option<String>,
    pub notice: Option<String>,
    /// The last write's `caller_change` summary ("memory at 0x… := …").
    pub caller_change: Option<String>,
    /// Why the last reply was partial (PC outside the binary, index building…).
    pub partial_reasons: Vec<String>,
    /// Set when the connection is closed, lost or its process has exited.
    pub ended: Option<String>,
}

impl DebugSession {
    /// A request was sent: show it as the activity until its reply lands.
    pub fn begin(&mut self, call: DebugCall) {
        self.awaiting = self.awaiting.saturating_add(1);
        self.pending = Some(call);
        self.error = None;
        self.notice = None;
    }

    /// Whether a debugger call is in flight.
    pub fn busy(&self) -> bool {
        self.awaiting > 0
    }

    /// Whether a connection is open in the engine.
    pub fn open(&self) -> bool {
        self.connection
            .as_ref()
            .is_some_and(|connection| connection.state != "closed" && connection.state != "lost")
    }

    /// Whether the target runs (paused only by an interrupt or wait).
    pub fn running(&self) -> bool {
        self.connection
            .as_ref()
            .is_some_and(|connection| connection.state == "running")
    }

    /// Whether the panel can be used: the engine has not refused debugging.
    pub fn enabled(&self) -> bool {
        self.available != Some(false)
    }

    /// Apply one debugger reply. Returns the mapping of a stop that the code
    /// views should move to.
    pub fn apply(
        &mut self,
        call: DebugCall,
        result: Result<DebugReply, String>,
    ) -> Option<Mapping> {
        self.awaiting = self.awaiting.saturating_sub(1);
        if self.awaiting == 0 {
            self.pending = None;
        }
        let reply = match result {
            Ok(reply) => reply,
            Err(message) => {
                self.status = Status::Failed;
                self.error = Some(message);
                return None;
            }
        };
        match reply {
            DebugReply::Stop(report) => return self.apply_stop(call, report),
            DebugReply::Registers(list) => self.apply_registers(list),
            DebugReply::Memory(view) => self.apply_memory(view),
            DebugReply::Threads(list) => self.apply_threads(list),
            DebugReply::Breakpoints(list) => self.apply_breakpoints(list),
            DebugReply::Breakpoint(reply) => self.apply_breakpoint(reply),
            DebugReply::State(state) => self.apply_state(state),
            DebugReply::Written(report) => self.apply_written(report),
            DebugReply::Closed(report) => self.apply_closed(report),
        }
        None
    }

    fn apply_stop(&mut self, call: DebugCall, report: StopReport) -> Option<Mapping> {
        self.status = report.status.clone();
        self.partial_reasons = report.partial_reasons.clone();
        if report.status == Status::Unsupported {
            if report.reason == "disabled" || report.message.contains("enable-debugger") {
                self.available = Some(false);
            }
            self.error = Some(fallback(
                &report.message,
                "The debugger answered unsupported.",
            ));
            return None;
        }
        if !report.status.has_answer() {
            if report.connection.state == "lost" {
                self.ended = Some(fallback(
                    &report.message,
                    "The connection to the debug server ended.",
                ));
                self.connection = Some(report.connection.clone());
            }
            self.error = Some(fallback(&report.message, report.status.label()));
            return None;
        }
        self.available = Some(true);
        self.error = None;
        self.notice = None;
        self.connection = Some(report.connection.clone());
        self.ended = match report.connection.state.as_str() {
            "lost" => Some("The connection to the debug server ended.".into()),
            "exited" => Some("The process has exited.".into()),
            _ => None,
        };
        if !report.console_output.is_empty() {
            self.console.push_str(&report.console_output);
        }
        let mapping = report.mapping.clone();
        let duplicate = report.sequence.is_some()
            && self.history.last().and_then(|last| last.sequence) == report.sequence;
        if !duplicate {
            self.history.push(StopEntry::from_report(&report));
            if self.history.len() > MAX_HISTORY {
                let excess = self.history.len() - MAX_HISTORY;
                self.history.drain(0..excess);
            }
        }
        self.stop = Some(report);
        match call {
            DebugCall::Open | DebugCall::Run | DebugCall::Stop => mapping,
            _ => None,
        }
    }

    fn apply_registers(&mut self, list: RegisterList) {
        self.status = list.status.clone();
        self.partial_reasons = list.partial_reasons.clone();
        if list.status.has_answer() {
            self.registers = list.registers;
            self.error = None;
        } else {
            self.error = Some(fallback(&list.message, list.status.label()));
        }
    }

    fn apply_memory(&mut self, view: MemoryView) {
        self.status = view.status.clone();
        if view.status.has_answer() {
            self.memory = Some(view);
            self.error = None;
        } else {
            self.error = Some(fallback(&view.message, view.status.label()));
        }
    }

    fn apply_threads(&mut self, list: ThreadList) {
        self.status = list.status.clone();
        if list.status.has_answer() {
            self.threads = list;
            self.error = None;
        } else {
            self.error = Some(fallback(&list.message, list.status.label()));
        }
    }

    fn apply_breakpoints(&mut self, list: BreakpointList) {
        self.status = list.status.clone();
        if list.status.has_answer() {
            self.breakpoints = list;
            self.error = None;
        } else {
            self.error = Some(fallback(&list.message, list.status.label()));
        }
    }

    fn apply_breakpoint(&mut self, reply: BreakpointReply) {
        self.status = reply.status.clone();
        if reply.status.has_answer() {
            self.error = None;
            let place = match (&reply.function, reply.static_address.or(reply.address)) {
                (Some(function), Some(address)) => {
                    format!("{function} at 0x{address:x}")
                }
                (Some(function), None) => function.clone(),
                (None, Some(address)) => format!("0x{address:x}"),
                (None, None) => "the breakpoint".into(),
            };
            self.notice = Some(match reply.status {
                Status::Complete | Status::Partial => {
                    let kind = if reply.kind.is_empty() {
                        "breakpoint"
                    } else {
                        reply.kind.as_str()
                    };
                    format!("{kind} {place}")
                }
                _ => place,
            });
        } else {
            self.error = Some(fallback(&reply.message, reply.status.label()));
        }
    }

    fn apply_state(&mut self, state: DebugState) {
        self.status = state.status.clone();
        if state.status.has_answer() {
            self.connection = Some(state.connection.clone());
            self.state = Some(state);
            self.error = None;
        } else {
            self.error = Some(fallback(&state.message, state.status.label()));
        }
    }

    fn apply_written(&mut self, report: WriteReport) {
        self.status = report.status.clone();
        self.partial_reasons = report.partial_reasons.clone();
        if !report.status.has_answer() {
            self.error = Some(fallback(&report.message, report.status.label()));
            return;
        }
        self.error = None;
        let change = if report.change.is_empty() {
            "write".into()
        } else {
            report.change.clone()
        };
        let mut line = format!("caller change: {change}");
        if let (Some(before), Some(after)) = (&report.before, &report.after) {
            line.push_str(&format!(" (was {before}, now {after})"));
        }
        self.caller_change = Some(line.clone());
        self.notice = Some(if report.status == Status::Complete {
            line
        } else {
            format!("{line} — {}", report.partial_reasons.join("; "))
        });
    }

    fn apply_closed(&mut self, report: CloseReport) {
        self.status = report.status.clone();
        if !report.status.has_answer() {
            self.error = Some(fallback(&report.message, report.status.label()));
            return;
        }
        self.connection = None;
        self.stop = None;
        self.registers.clear();
        self.threads = ThreadList::default();
        self.memory = None;
        self.breakpoints = BreakpointList::default();
        self.error = None;
        let by = match report.closed_by.as_str() {
            "kill" => "killed",
            "detach" => "detached",
            _ => "closed",
        };
        let target = match report.target.as_str() {
            "exited" => "the process had already exited",
            "kill_requested" => "the process was killed",
            "left_running" => "the process keeps running with no debugger attached",
            "unknown" => "the target state is unknown",
            _ => "",
        };
        let mut line = format!("connection {by}");
        if !target.is_empty() {
            line.push_str(&format!(" — {target}"));
        }
        if let Some(warning) = &report.warning {
            line.push_str(&format!(" — {warning}"));
        }
        if let Some(note) = &report.note {
            line.push_str(&format!(" — {note}"));
        }
        self.ended = Some(line.clone());
        self.notice = Some(line);
    }

    /// Drop everything when the tab opens another file.
    pub fn reset(&mut self) {
        *self = DebugSession::default();
    }
}

fn fallback(message: &str, when_empty: &str) -> String {
    if message.trim().is_empty() {
        when_empty.to_owned()
    } else {
        message.to_owned()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mcp::debug::{MappedFunction, MappedLine};
    use crate::mcp::tools::Status;
    use serde_json::json;

    fn stop_reply() -> serde_json::Value {
        json!({
            "status": "complete",
            "action": "open",
            "connection": {"state": "stopped", "transport": "pipe", "architecture": "x86_64", "stops": 1},
            "observed": {"stop": {"reason": "signal", "thread": "1"}, "pc": "0x401234"},
            "mapping": {
                "status": "mapped",
                "static_address": "0x401234",
                "stored_bytes_match": true,
                "function": {"name": "main", "address": "0x401200", "offset": 0x34},
                "line": {"status": "exact", "index": 2, "text": "x = 1", "source_address": "0x401234"}
            }
        })
    }

    #[test]
    fn a_stop_keeps_observed_values_and_returns_the_mapping() {
        let mut session = DebugSession::default();
        session.begin(DebugCall::Open);
        assert!(session.busy());
        let mapping = session
            .apply(
                DebugCall::Open,
                Ok(DebugReply::Stop(StopReport::parse(&stop_reply()))),
            )
            .expect("a mapped stop links");
        assert_eq!(mapping.static_address, Some(0x401234));
        assert_eq!(
            mapping.function.as_ref().and_then(|f| f.name.clone()),
            Some("main".into())
        );
        assert_eq!(mapping.line.and_then(|l| l.index), Some(2));
        assert!(session.open());
        assert_eq!(session.available, Some(true));
        assert!(!session.busy());
        assert_eq!(session.stop.as_ref().and_then(|s| s.pc), Some(0x401234));
    }

    #[test]
    fn a_disabled_engine_is_unsupported_and_gives_the_hint() {
        let mut session = DebugSession::default();
        let reply = json!({
            "status": "unsupported",
            "reason": "disabled",
            "message": "Dynamic debugging is off: restart zword-mcp with --enable-debugger."
        });
        let mapping = session.apply(
            DebugCall::Open,
            Ok(DebugReply::Stop(StopReport::parse(&reply))),
        );
        assert!(mapping.is_none());
        assert_eq!(session.available, Some(false));
        assert!(!session.enabled());
        assert!(
            session
                .error
                .as_ref()
                .unwrap()
                .contains("--enable-debugger")
        );
    }

    #[test]
    fn a_lost_connection_is_reported() {
        let mut session = DebugSession::default();
        let reply = json!({
            "status": "lost",
            "action": "continue",
            "connection": {"state": "lost", "transport": "pipe"},
            "message": "The connection to the debug server ended: eof."
        });
        session.apply(
            DebugCall::Run,
            Ok(DebugReply::Stop(StopReport::parse(&reply))),
        );
        assert!(session.ended.is_some());
        assert!(session.error.as_ref().unwrap().contains("ended"));
        assert!(!session.open());
    }

    #[test]
    fn a_write_is_marked_as_the_caller_change() {
        let mut session = DebugSession::default();
        let reply = json!({
            "status": "complete",
            "action": "write_memory",
            "caller_change": {"kind": "memory", "address": "0x401234", "length": 2, "written": "90 90"},
            "observed": {"before": "cc cc", "after": "90 90"}
        });
        session.apply(
            DebugCall::WriteMemory,
            Ok(DebugReply::Written(WriteReport::parse(&reply))),
        );
        let change = session.caller_change.clone().unwrap();
        assert!(change.contains("memory at 0x401234"));
        assert!(change.contains("was cc cc"));
    }

    #[test]
    fn closing_clears_the_observed_state_and_names_kill_or_detach() {
        let mut session = DebugSession::default();
        session.apply(
            DebugCall::Open,
            Ok(DebugReply::Stop(StopReport::parse(&stop_reply()))),
        );
        let reply = json!({
            "status": "complete",
            "action": "close",
            "closed_by": "detach",
            "target": "left_running",
            "warning": "The process was detached, not stopped."
        });
        session.apply(
            DebugCall::Close,
            Ok(DebugReply::Closed(CloseReport::parse(&reply))),
        );
        assert!(!session.open());
        assert!(session.stop.is_none());
        let ended = session.ended.clone().unwrap();
        assert!(ended.contains("detached"));
        assert!(ended.contains("keeps running"));
    }

    #[test]
    fn a_failed_transport_reply_sets_the_error() {
        let mut session = DebugSession::default();
        session.begin(DebugCall::Registers);
        session.apply(DebugCall::Registers, Err("zword-mcp is not running".into()));
        assert_eq!(session.error.as_deref(), Some("zword-mcp is not running"));
        assert!(!session.busy());
    }

    #[test]
    fn stop_history_dedupes_by_sequence_and_keeps_the_newest_entries() {
        let mut session = DebugSession::default();
        let mut reply = stop_reply();
        reply["observed"]["stop"]["sequence"] = json!(1);
        session.apply(
            DebugCall::Open,
            Ok(DebugReply::Stop(StopReport::parse(&reply))),
        );
        assert_eq!(session.history.len(), 1);
        // Re-reading the same stop (debug_read what=stop) does not append.
        session.apply(
            DebugCall::Stop,
            Ok(DebugReply::Stop(StopReport::parse(&reply))),
        );
        assert_eq!(session.history.len(), 1);

        reply["observed"]["stop"]["sequence"] = json!(2);
        reply["observed"]["stop"]["reason"] = json!("breakpoint");
        reply["observed"]["pc"] = json!("0x401235");
        session.apply(
            DebugCall::Run,
            Ok(DebugReply::Stop(StopReport::parse(&reply))),
        );
        assert_eq!(session.history.len(), 2);
        let entry = &session.history[1];
        assert_eq!(entry.reason, "breakpoint");
        assert_eq!(entry.pc, Some(0x401235));
        assert_eq!(entry.function.as_deref(), Some("main"));
        assert_eq!(entry.line_index, Some(2));
        assert_eq!(entry.mapping_status, "mapped");
        assert!(entry.mapping.is_some());

        for sequence in 3..=120u64 {
            reply["observed"]["stop"]["sequence"] = json!(sequence);
            session.apply(
                DebugCall::Run,
                Ok(DebugReply::Stop(StopReport::parse(&reply))),
            );
        }
        assert_eq!(session.history.len(), MAX_HISTORY);
        assert_eq!(
            session.history.first().and_then(|entry| entry.sequence),
            Some(120 - MAX_HISTORY as u64 + 1)
        );
        assert_eq!(
            session.history.last().and_then(|entry| entry.sequence),
            Some(120)
        );
    }

    #[test]
    fn history_names_an_unnamed_function_by_its_address() {
        let mut reply = stop_reply();
        reply["observed"]["stop"]["sequence"] = json!(1);
        reply["mapping"]["function"] = json!({"address": "0x1400014a4", "offset": 0});
        let entry = StopEntry::from_report(&StopReport::parse(&reply));
        assert_eq!(entry.function.as_deref(), Some("0x1400014a4"));
        assert_eq!(entry.line_index, Some(2));
        assert_eq!(entry.mapping_status, "mapped");
    }

    #[test]
    fn closing_keeps_the_stop_history_until_the_tab_resets() {
        let mut session = DebugSession::default();
        let mut reply = stop_reply();
        reply["observed"]["stop"]["sequence"] = json!(1);
        session.apply(
            DebugCall::Open,
            Ok(DebugReply::Stop(StopReport::parse(&reply))),
        );
        let close = json!({
            "status": "complete",
            "action": "close",
            "closed_by": "kill",
            "target": "kill_requested"
        });
        session.apply(
            DebugCall::Close,
            Ok(DebugReply::Closed(CloseReport::parse(&close))),
        );
        assert_eq!(session.history.len(), 1);
        session.reset();
        assert!(session.history.is_empty());
    }

    /// Quieten the unused import warning while keeping the shape documented.
    #[test]
    fn mapping_round_trip() {
        let mapping = Mapping {
            status: "mapped".into(),
            static_address: Some(0x10),
            stored_bytes_match: None,
            slide: None,
            reason: None,
            function: Some(MappedFunction {
                name: None,
                address: Some(0x10),
                offset: Some(0),
            }),
            line: Some(MappedLine {
                status: "exact".into(),
                index: Some(0),
                text: None,
                source_address: None,
            }),
        };
        assert_eq!(mapping.status, "mapped");
        assert_eq!(Status::Complete.label(), "complete");
    }
}
