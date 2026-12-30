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
    BreakpointList, BreakpointReply, BreakpointRow, CloseReport, Connection, DebugState, FrameList,
    Mapping, MemoryView, RegisterList, StopReport, ThreadList, WriteReport,
};
use crate::mcp::emulate::EmulateReport;
use crate::mcp::tools::Status;
use crate::worker::debug::{BreakpointAt, DebugCall, DebugReply};
use serde::{Deserialize, Serialize};

/// How many stops the session remembers for the history list.
pub const MAX_HISTORY: usize = 64;
/// How many automatic continues one condition may cause before the session
/// stops and says so (a guard against a condition that never becomes true).
pub const MAX_AUTO_CONTINUES: u32 = 256;

/// A breakpoint condition: the stop at `at` is kept only when `expr` is
/// true over the registers observed at that stop.
#[derive(Debug, Clone, PartialEq)]
pub struct ConditionPoint {
    pub at: BreakpointAt,
    pub expr: String,
}

/// One breakpoint planned in the Debug view: what a Set asked for, kept so
/// the binary's saved plan can set it again on a new connection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlannedBreakpoint {
    pub kind: String,
    pub at: BreakpointAt,
    #[serde(default)]
    pub length: Option<u64>,
    #[serde(default)]
    pub condition: String,
}

impl PlannedBreakpoint {
    /// How the planned location reads in the view.
    pub fn place(&self) -> String {
        at_text(&self.at).trim().to_owned()
    }
}

/// The Debug view's per-binary plan, saved with the tab's workspace: the
/// connection inputs, breakpoints (with conditions) and watch expressions.
/// A reopened binary fills the view from it and the tab re-sets the
/// breakpoints when a session opens.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct DebugPlan {
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub socket: String,
    #[serde(default)]
    pub load_address: String,
    #[serde(default)]
    pub advance: bool,
    #[serde(default)]
    pub hardware: bool,
    #[serde(default)]
    pub watch_kind: String,
    #[serde(default)]
    pub watch_length: String,
    #[serde(default)]
    pub breakpoints: Vec<PlannedBreakpoint>,
    #[serde(default)]
    pub watches: Vec<String>,
}

/// What the tab should do after a stop with breakpoint conditions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConditionAction {
    /// No condition decided this stop; refresh the observed state as usual.
    None,
    /// The registers of this stop were asked for; evaluate when they arrive.
    WaitRegisters,
    /// The condition is false: continue the target without stopping.
    Continue,
}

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
    /// An approximate call stack read with `debug_read what=frames`.
    pub frames: FrameList,
    /// The last emulation run (`emulate_function` / `emulate_until`).
    pub emulate: Option<EmulateReport>,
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
    /// Breakpoint conditions, keyed by the location they were set at.
    pub conditions: Vec<ConditionPoint>,
    /// Automatic continues issued for false conditions since the last kept
    /// stop; reset when a stop is kept or the connection closes.
    pub auto_continues: u32,
    /// A serial number for each applied stop reply, so conditions are
    /// evaluated once per stop.
    stop_serial: u64,
    /// The stop whose conditions were already evaluated.
    checked_stop: Option<u64>,
    /// The stop whose registers were asked for a condition evaluation.
    waiting_registers_for: Option<u64>,
    /// The stop the `registers` field was read for.
    registers_stop_serial: Option<u64>,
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
    /// A notice from the previous reply stays until a stop or a new reply
    /// replaces it, so a follow-up refresh does not wipe it the next frame.
    pub fn begin(&mut self, call: DebugCall) {
        self.awaiting = self.awaiting.saturating_add(1);
        self.pending = Some(call);
        self.error = None;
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
            DebugReply::Frames(list) => self.apply_frames(list),
            DebugReply::Emulate(report) => self.apply_emulate(report),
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
        self.stop_serial = self.stop_serial.wrapping_add(1);
        self.frames = FrameList::default();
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
            self.registers_stop_serial = Some(self.stop_serial);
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

    fn apply_emulate(&mut self, report: EmulateReport) {
        self.status = report.status.clone();
        self.partial_reasons = report.partial_reasons.clone();
        if report.status.has_answer() {
            self.error = None;
            self.emulate = Some(report);
        } else {
            self.error = Some(fallback(&report.message, report.status.label()));
        }
    }

    fn apply_frames(&mut self, list: FrameList) {
        self.status = list.status.clone();
        self.partial_reasons = list.partial_reasons.clone();
        if list.status.has_answer() {
            self.frames = list;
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
        self.registers_stop_serial = None;
        self.conditions.clear();
        self.auto_continues = 0;
        self.threads = ThreadList::default();
        self.frames = FrameList::default();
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

    /// Record the condition of the breakpoint at `at`: an empty expression
    /// removes it, a new one replaces the old.
    pub fn set_condition(&mut self, at: BreakpointAt, expr: &str) {
        let expr = expr.trim();
        let key = location_key(&at);
        self.conditions
            .retain(|condition| location_key(&condition.at) != key);
        if !expr.is_empty() {
            self.conditions.push(ConditionPoint {
                at,
                expr: expr.to_owned(),
            });
        }
    }

    /// Forget the condition of the breakpoint at `at`.
    pub fn remove_condition(&mut self, at: &BreakpointAt) {
        let key = location_key(at);
        self.conditions
            .retain(|condition| location_key(&condition.at) != key);
    }

    /// The condition set at `at`, if any.
    pub fn condition_at(&self, at: &BreakpointAt) -> Option<&str> {
        let key = location_key(at);
        self.conditions
            .iter()
            .find(|condition| location_key(&condition.at) == key)
            .map(|condition| condition.expr.as_str())
    }

    /// The condition attached to a listed breakpoint row, if any.
    pub fn condition_for_row(&self, row: &BreakpointRow) -> Option<&str> {
        if let Some(function) = row.function.as_ref().filter(|name| !name.is_empty())
            && let Some(expr) = self.condition_at(&BreakpointAt::Function(function.clone()))
        {
            return Some(expr);
        }
        if let Some(address) = row.static_address
            && let Some(expr) = self.condition_at(&BreakpointAt::Static(format!("0x{address:x}")))
        {
            return Some(expr);
        }
        if let Some(address) = row.address
            && let Some(expr) = self.condition_at(&BreakpointAt::Address(format!("0x{address:x}")))
        {
            return Some(expr);
        }
        None
    }

    /// Decide what to do with the stop just applied because of breakpoint
    /// conditions. Acts at most once per stop; a stop whose condition is
    /// false asks for a continue (up to [`MAX_AUTO_CONTINUES`] in a row).
    pub fn condition_action(&mut self) -> ConditionAction {
        if !self.open() || self.running() || self.ended.is_some() {
            if !self.open() {
                self.auto_continues = 0;
            }
            return ConditionAction::None;
        }
        let Some(stop) = self.stop.clone() else {
            return ConditionAction::None;
        };
        let matching: Vec<ConditionPoint> = self
            .conditions
            .iter()
            .filter(|condition| stop_has_location(&stop, &condition.at))
            .cloned()
            .collect();
        if matching.is_empty() {
            self.auto_continues = 0;
            return ConditionAction::None;
        }
        if self.checked_stop == Some(self.stop_serial) {
            return ConditionAction::None;
        }
        let registers: Vec<(String, String)> = if !stop.registers.is_empty() {
            stop.registers.clone()
        } else if self.registers_stop_serial == Some(self.stop_serial) && !self.registers.is_empty()
        {
            self.registers.clone()
        } else {
            if self.waiting_registers_for == Some(self.stop_serial) {
                return ConditionAction::None;
            }
            self.waiting_registers_for = Some(self.stop_serial);
            return ConditionAction::WaitRegisters;
        };
        self.checked_stop = Some(self.stop_serial);
        self.waiting_registers_for = None;
        for condition in &matching {
            match crate::debug_expr::evaluate(&condition.expr, &registers) {
                Ok(value) if value != 0 => {}
                Ok(_) => {
                    if self.auto_continues >= MAX_AUTO_CONTINUES {
                        self.auto_continues = 0;
                        self.notice = Some(format!(
                            "condition `{}` stayed false after {MAX_AUTO_CONTINUES} automatic continues; stopped",
                            condition.expr
                        ));
                        return ConditionAction::None;
                    }
                    self.auto_continues += 1;
                    self.notice = Some(format!(
                        "condition `{}` is false at this stop; continuing",
                        condition.expr
                    ));
                    return ConditionAction::Continue;
                }
                Err(error) => {
                    self.auto_continues = 0;
                    self.notice = Some(format!(
                        "condition `{}` could not be evaluated: {error}",
                        condition.expr
                    ));
                    return ConditionAction::None;
                }
            }
        }
        self.auto_continues = 0;
        self.notice = Some(format!(
            "condition `{}` is true at this stop",
            matching[0].expr
        ));
        ConditionAction::None
    }

    /// Install the conditions of a saved plan for a new connection and
    /// return the breakpoints the tab should set (entries without a location
    /// are skipped). Existing conditions are replaced by the plan's.
    pub fn adopt_plan(&mut self, planned: &[PlannedBreakpoint]) -> Vec<PlannedBreakpoint> {
        self.conditions.clear();
        let mut set = Vec::with_capacity(planned.len());
        for entry in planned {
            if at_text(&entry.at).trim().is_empty() {
                continue;
            }
            self.set_condition(entry.at.clone(), &entry.condition);
            set.push(entry.clone());
        }
        set
    }

    /// Drop everything when the tab opens another file.
    pub fn reset(&mut self) {
        *self = DebugSession::default();
    }
}

pub(crate) fn location_key(at: &BreakpointAt) -> String {
    match at {
        BreakpointAt::Address(address) => format!("address:{}", normalize_address(address)),
        BreakpointAt::Static(address) => format!("static:{}", normalize_address(address)),
        BreakpointAt::Function(function) => format!("function:{}", function.trim()),
    }
}

pub(crate) fn at_text(at: &BreakpointAt) -> &str {
    match at {
        BreakpointAt::Address(text) | BreakpointAt::Static(text) | BreakpointAt::Function(text) => {
            text
        }
    }
}

fn normalize_address(text: &str) -> String {
    match parse_location_u64(text) {
        Some(value) => format!("0x{value:x}"),
        None => text.trim().to_ascii_lowercase(),
    }
}

fn parse_location_u64(text: &str) -> Option<u64> {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16).ok();
    }
    if !trimmed.is_empty() && trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        return u64::from_str_radix(trimmed, 16).ok();
    }
    None
}

fn stop_has_location(stop: &StopReport, at: &BreakpointAt) -> bool {
    match at {
        BreakpointAt::Address(address) => {
            parse_location_u64(address).is_some_and(|address| stop.pc == Some(address))
        }
        BreakpointAt::Static(address) => {
            let Some(address) = parse_location_u64(address) else {
                return false;
            };
            stop.pc == Some(address)
                || stop
                    .mapping
                    .as_ref()
                    .and_then(|mapping| mapping.static_address)
                    == Some(address)
        }
        BreakpointAt::Function(name) => {
            stop.mapping
                .as_ref()
                .and_then(|mapping| mapping.function.as_ref())
                .and_then(|function| function.name.as_deref())
                == Some(name.trim())
        }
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
    fn frames_apply_and_clear_on_a_new_stop_and_on_close() {
        let mut session = DebugSession::default();
        session.begin(DebugCall::Open);
        session
            .apply(
                DebugCall::Open,
                Ok(DebugReply::Stop(StopReport::parse(&stop_reply()))),
            )
            .unwrap();
        let frames_reply = json!({
            "status": "partial",
            "action": "frames",
            "observed": {
                "thread": "1",
                "count": 2,
                "frames": [
                    {"index": 0, "pc": "0x401234", "via": "stop"},
                    {"index": 1, "pc": "0x401100", "via": "frame_chain", "frame_address": "0x7fff0010"}
                ]
            },
            "partial_reasons": ["frame chain stopped"]
        });
        session.begin(DebugCall::Frames);
        session.apply(
            DebugCall::Frames,
            Ok(DebugReply::Frames(FrameList::parse(&frames_reply))),
        );
        assert_eq!(session.frames.frames.len(), 2);
        assert_eq!(session.frames.frames[1].via, "frame_chain");
        assert_eq!(session.frames.partial_reasons, ["frame chain stopped"]);

        session.begin(DebugCall::Stop);
        session.apply(
            DebugCall::Stop,
            Ok(DebugReply::Stop(StopReport::parse(&stop_reply()))),
        );
        assert!(session.frames.frames.is_empty());

        session.apply(
            DebugCall::Frames,
            Ok(DebugReply::Frames(FrameList::parse(&frames_reply))),
        );
        session.begin(DebugCall::Close);
        session.apply(
            DebugCall::Close,
            Ok(DebugReply::Closed(CloseReport::parse(&json!({
                "status": "complete",
                "action": "close",
                "closed_by": "kill",
                "target": "killed"
            })))),
        );
        assert!(session.frames.frames.is_empty());
    }

    #[test]
    fn an_emulation_run_keeps_its_report_and_sets_an_error_on_failure() {
        let mut session = DebugSession::default();
        let reply = json!({
            "status": "complete",
            "function": {"address": "0x401000", "name": "decode"},
            "stop": {"reason": "returned"},
            "instructions": 9,
            "return": {"rax": "0x2a"}
        });
        session.begin(DebugCall::Emulate);
        session.apply(
            DebugCall::Emulate,
            Ok(DebugReply::Emulate(EmulateReport::parse(&reply))),
        );
        let report = session.emulate.as_ref().expect("a report is kept");
        assert_eq!(report.returned, Some(0x2a));
        assert_eq!(report.instructions, 9);
        assert!(session.error.is_none());

        let failed = json!({"status": "not_found", "message": "no such function"});
        session.apply(
            DebugCall::Emulate,
            Ok(DebugReply::Emulate(EmulateReport::parse(&failed))),
        );
        assert_eq!(session.error.as_deref(), Some("no such function"));
        assert_eq!(session.emulate.as_ref().unwrap().returned, Some(0x2a));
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

    fn stop_with_registers(reason: &str, pc: &str, rax: &str) -> serde_json::Value {
        json!({
            "status": "complete",
            "action": "run",
            "connection": {"state": "stopped", "transport": "pipe", "architecture": "x86_64"},
            "observed": {
                "stop": {"reason": reason, "thread": "1"},
                "pc": pc,
                "registers": {"rax": rax, "rip": pc}
            },
            "mapping": {
                "status": "mapped",
                "static_address": pc,
                "stored_bytes_match": true,
                "function": {"name": "main", "address": "0x401200", "offset": 0x34},
                "line": {"status": "exact", "index": 1, "text": "x = 1"}
            }
        })
    }

    #[test]
    fn conditions_follow_the_location_and_replace_per_point() {
        let mut session = DebugSession::default();
        let at = BreakpointAt::Static("0x401000".into());
        assert!(session.condition_at(&at).is_none());
        session.set_condition(at.clone(), " rax == 1 ");
        assert_eq!(session.condition_at(&at), Some("rax == 1"));
        // The same address written differently is the same condition point.
        assert_eq!(
            session.condition_at(&BreakpointAt::Static("401000".into())),
            Some("rax == 1")
        );
        // A new condition replaces the old one at that location.
        session.set_condition(at.clone(), "rax == 2");
        assert_eq!(session.conditions.len(), 1);
        assert_eq!(session.condition_at(&at), Some("rax == 2"));
        // An empty expression removes it.
        session.set_condition(at.clone(), "   ");
        assert!(session.conditions.is_empty());

        // A row resolves its condition through function, static or run-time
        // address, in that order.
        session.set_condition(BreakpointAt::Function("main".into()), "rcx > 0");
        session.set_condition(at.clone(), "rax == 2");
        session.set_condition(BreakpointAt::Address("0x5000".into()), "rdx == 1");
        let named = BreakpointRow {
            address: Some(0x5000),
            static_address: Some(0x401000),
            kind: "software".into(),
            function: Some("main".into()),
            length: None,
        };
        assert_eq!(session.condition_for_row(&named), Some("rcx > 0"));
        let static_row = BreakpointRow {
            address: Some(0x5000),
            static_address: Some(0x401000),
            kind: "software".into(),
            function: None,
            length: None,
        };
        assert_eq!(session.condition_for_row(&static_row), Some("rax == 2"));
        let runtime_row = BreakpointRow {
            address: Some(0x5000),
            static_address: None,
            kind: "software".into(),
            function: None,
            length: None,
        };
        assert_eq!(session.condition_for_row(&runtime_row), Some("rdx == 1"));

        session.remove_condition(&at);
        assert!(session.condition_at(&at).is_none());
        assert_eq!(session.conditions.len(), 2);
    }

    #[test]
    fn a_false_condition_asks_to_continue_and_a_true_one_keeps_the_stop() {
        let mut session = DebugSession::default();
        let mut open = stop_reply();
        open["observed"]["stop"]["sequence"] = json!(1);
        session.apply(
            DebugCall::Open,
            Ok(DebugReply::Stop(StopReport::parse(&open))),
        );
        session.set_condition(BreakpointAt::Static("0x401234".into()), "rax == 0x1234");

        // False at 0x401234: continue without keeping the stop.
        session.apply(
            DebugCall::Run,
            Ok(DebugReply::Stop(StopReport::parse(&stop_with_registers(
                "breakpoint",
                "0x401234",
                "0x1",
            )))),
        );
        assert_eq!(session.condition_action(), ConditionAction::Continue);
        assert_eq!(session.auto_continues, 1);
        assert!(
            session.notice.as_deref().is_some_and(
                |notice| notice.contains("is false") && notice.contains("rax == 0x1234")
            )
        );

        // True at 0x401234: the stop is kept.
        session.apply(
            DebugCall::Run,
            Ok(DebugReply::Stop(StopReport::parse(&stop_with_registers(
                "breakpoint",
                "0x401234",
                "0x1234",
            )))),
        );
        assert_eq!(session.condition_action(), ConditionAction::None);
        assert_eq!(session.auto_continues, 0);
        assert!(
            session
                .notice
                .as_deref()
                .is_some_and(|notice| notice.contains("is true"))
        );

        // A stop elsewhere does not consult this condition.
        session.apply(
            DebugCall::Run,
            Ok(DebugReply::Stop(StopReport::parse(&stop_with_registers(
                "breakpoint",
                "0x401240",
                "0x1",
            )))),
        );
        assert_eq!(session.condition_action(), ConditionAction::None);
        assert!(session.notice.is_none());
    }

    #[test]
    fn a_condition_without_registers_waits_for_the_registers_reply() {
        let mut session = DebugSession::default();
        let mut open = stop_reply();
        open["observed"]["stop"]["sequence"] = json!(1);
        session.apply(
            DebugCall::Open,
            Ok(DebugReply::Stop(StopReport::parse(&open))),
        );
        session.set_condition(BreakpointAt::Static("0x401234".into()), "rax == 1");
        session.apply(
            DebugCall::Run,
            Ok(DebugReply::Stop(StopReport::parse(&stop_reply()))),
        );
        assert_eq!(session.condition_action(), ConditionAction::WaitRegisters);
        // Asking again for the same stop does not repeat the request.
        assert_eq!(session.condition_action(), ConditionAction::None);

        let registers = json!({
            "status": "complete",
            "observed": {"registers": {"rax": "0x0", "rip": "0x401234"}, "thread": "1"}
        });
        session.apply(
            DebugCall::Registers,
            Ok(DebugReply::Registers(RegisterList::parse(&registers))),
        );
        assert_eq!(session.condition_action(), ConditionAction::Continue);
        assert_eq!(session.auto_continues, 1);
    }

    #[test]
    fn a_condition_error_and_the_continue_limit_keep_the_stop_with_a_notice() {
        let mut session = DebugSession::default();
        let mut open = stop_reply();
        open["observed"]["stop"]["sequence"] = json!(1);
        session.apply(
            DebugCall::Open,
            Ok(DebugReply::Stop(StopReport::parse(&open))),
        );
        session.set_condition(BreakpointAt::Static("0x401234".into()), "rbx == 0");
        session.apply(
            DebugCall::Run,
            Ok(DebugReply::Stop(StopReport::parse(&stop_with_registers(
                "breakpoint",
                "0x401234",
                "0x1",
            )))),
        );
        assert_eq!(session.condition_action(), ConditionAction::None);
        assert_eq!(session.auto_continues, 0);
        assert!(session.notice.as_deref().is_some_and(|notice| {
            notice.contains("could not be evaluated") && notice.contains("rbx")
        }));

        // A condition that is never true stops at the limit.
        session.set_condition(BreakpointAt::Static("0x401234".into()), "rax == 0");
        for _ in 0..MAX_AUTO_CONTINUES {
            session.apply(
                DebugCall::Run,
                Ok(DebugReply::Stop(StopReport::parse(&stop_with_registers(
                    "breakpoint",
                    "0x401234",
                    "0x1",
                )))),
            );
            assert_eq!(session.condition_action(), ConditionAction::Continue);
        }
        assert_eq!(session.auto_continues, MAX_AUTO_CONTINUES);
        session.apply(
            DebugCall::Run,
            Ok(DebugReply::Stop(StopReport::parse(&stop_with_registers(
                "breakpoint",
                "0x401234",
                "0x1",
            )))),
        );
        assert_eq!(session.condition_action(), ConditionAction::None);
        assert_eq!(session.auto_continues, 0);
        assert!(
            session
                .notice
                .as_deref()
                .is_some_and(|notice| notice.contains("stayed false after 256"))
        );
    }

    #[test]
    fn a_condition_notice_survives_the_follow_up_refresh() {
        let mut session = DebugSession::default();
        let mut open = stop_reply();
        open["observed"]["stop"]["sequence"] = json!(1);
        session.apply(
            DebugCall::Open,
            Ok(DebugReply::Stop(StopReport::parse(&open))),
        );
        session.set_condition(BreakpointAt::Static("0x401234".into()), "rax == 0x1234");
        session.apply(
            DebugCall::Run,
            Ok(DebugReply::Stop(StopReport::parse(&stop_with_registers(
                "breakpoint",
                "0x401234",
                "0x1234",
            )))),
        );
        assert_eq!(session.condition_action(), ConditionAction::None);
        // The tab refreshes registers, breakpoints and threads after a kept
        // stop; those requests must not clear the condition notice.
        for call in [
            DebugCall::Registers,
            DebugCall::Breakpoints,
            DebugCall::Threads,
        ] {
            session.begin(call);
            assert!(
                session
                    .notice
                    .as_deref()
                    .is_some_and(|notice| notice.contains("is true"))
            );
        }
        // A new stop clears it before the next condition decides.
        session.apply(
            DebugCall::Run,
            Ok(DebugReply::Stop(StopReport::parse(&stop_with_registers(
                "breakpoint",
                "0x401240",
                "0x1",
            )))),
        );
        assert!(session.notice.is_none());
    }

    #[test]
    fn conditions_clear_when_the_connection_closes() {
        let mut session = DebugSession::default();
        let mut open = stop_reply();
        open["observed"]["stop"]["sequence"] = json!(1);
        session.apply(
            DebugCall::Open,
            Ok(DebugReply::Stop(StopReport::parse(&open))),
        );
        session.set_condition(BreakpointAt::Static("0x401234".into()), "rax == 1");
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
        assert!(session.conditions.is_empty());
        assert_eq!(session.auto_continues, 0);
    }

    #[test]
    fn a_saved_plan_round_trips_and_old_saves_default() {
        let plan = DebugPlan {
            profile: "gdb".into(),
            socket: String::new(),
            load_address: "0x140001000".into(),
            advance: false,
            hardware: false,
            watch_kind: "write".into(),
            watch_length: "8".into(),
            breakpoints: vec![
                PlannedBreakpoint {
                    kind: "software".into(),
                    at: BreakpointAt::Static("0x1400014a4".into()),
                    length: None,
                    condition: "rcx == 3".into(),
                },
                PlannedBreakpoint {
                    kind: "write".into(),
                    at: BreakpointAt::Static("0x14000c030".into()),
                    length: Some(4),
                    condition: String::new(),
                },
            ],
            watches: vec!["rcx + rdx".into()],
        };
        let text = serde_json::to_string(&plan).unwrap();
        let back: DebugPlan = serde_json::from_str(&text).unwrap();
        assert_eq!(back, plan);
        let old: DebugPlan = serde_json::from_str("{}").unwrap();
        assert_eq!(old, DebugPlan::default());
        // A breakpoint written without the optional fields still reads.
        let short: PlannedBreakpoint =
            serde_json::from_str(r#"{"kind":"software","at":{"Function":"main"}}"#).unwrap();
        assert_eq!(short.at, BreakpointAt::Function("main".into()));
        assert_eq!(short.length, None);
        assert_eq!(short.condition, "");
        assert_eq!(short.place(), "main");
    }

    #[test]
    fn adopting_a_plan_replaces_conditions_and_returns_what_to_set() {
        let mut session = DebugSession::default();
        session.set_condition(BreakpointAt::Static("0x401000".into()), "old");
        let planned = vec![
            PlannedBreakpoint {
                kind: "software".into(),
                at: BreakpointAt::Static("0x1400014a4".into()),
                length: None,
                condition: "rcx == 3".into(),
            },
            PlannedBreakpoint {
                kind: "write".into(),
                at: BreakpointAt::Static("0x14000c030".into()),
                length: Some(4),
                condition: String::new(),
            },
            PlannedBreakpoint {
                kind: "software".into(),
                at: BreakpointAt::Static("  ".into()),
                length: None,
                condition: "rax == 1".into(),
            },
        ];
        let set = session.adopt_plan(&planned);
        assert_eq!(set.len(), 2);
        // Only the entry with an expression contributes a condition.
        assert_eq!(session.conditions.len(), 1);
        assert!(
            session
                .condition_at(&BreakpointAt::Static("0x401000".into()))
                .is_none()
        );
        assert_eq!(
            session.condition_at(&BreakpointAt::Static("0x1400014a4".into())),
            Some("rcx == 3")
        );
        assert!(
            session
                .condition_at(&BreakpointAt::Static("0x14000c030".into()))
                .is_none()
        );
        assert_eq!(planned[0].place(), "0x1400014a4");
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
