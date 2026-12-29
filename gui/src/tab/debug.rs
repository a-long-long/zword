// theme-lint: 0
//! Live debugging for one tab: the Debug view's actions become worker
//! requests, `Event::Debug` replies land in `AppState::debug`, and a stop's
//! inferred mapping moves the code views to the program counter.
//!
//! The state machine lives in [`crate::debug::DebugSession`]; this module is
//! the glue to the tab (worker, navigation, view).

use super::*;
use crate::debug::ConditionAction;
use crate::mcp::debug::Mapping;
use crate::views::debug::DebugAction;
use crate::worker::debug::{DebugCall, DebugReply, DebugRequest};

impl Tab {
    /// Draw the Debug view and carry out what it asks for.
    pub(super) fn debug_pane(&mut self, ui: &mut Ui) {
        let binary_loaded = self.state.binary.is_some();
        let action = crate::views::debug::show(
            ui,
            &self.state.debug,
            &mut self.details.debug,
            binary_loaded,
        );
        if let Some(action) = action {
            self.debug_action(action);
        }
    }

    /// Whether this tab holds a live debugger connection (kept alive across
    /// dormancy so its breakpoints are not lost).
    pub(crate) fn debug_open(&self) -> bool {
        self.state.debug.open()
    }

    fn debug_binary(&self) -> Option<(u64, String)> {
        let binary = self.state.binary.as_ref()?;
        let binary_id = binary.binary_id.clone()?;
        Some((binary.generation, binary_id))
    }

    /// Send one debugger request for this tab's binary.
    fn debug_request(&mut self, request: DebugRequest) {
        let Some((generation, binary_id)) = self.debug_binary() else {
            return;
        };
        self.state.debug.begin(request.call());
        self.worker.debug(generation, binary_id, request);
    }

    /// Carry out one Debug view action.
    fn debug_action(&mut self, action: DebugAction) {
        match action {
            DebugAction::Open {
                profile,
                socket,
                load_address,
                advance,
            } => self.debug_request(DebugRequest::Open {
                profile,
                socket,
                load_address,
                advance,
            }),
            DebugAction::Close { kill } => {
                self.debug_request(DebugRequest::Close { kill: Some(kill) })
            }
            DebugAction::Run { action } => self.debug_request(DebugRequest::Run { action }),
            DebugAction::Refresh => {
                self.debug_request(DebugRequest::Stop);
                self.debug_request(DebugRequest::Registers);
                self.debug_request(DebugRequest::Frames);
                self.debug_request(DebugRequest::Threads);
                self.debug_request(DebugRequest::Breakpoints);
                self.debug_request(DebugRequest::State);
            }
            DebugAction::SetBreakpoint {
                kind,
                at,
                length,
                condition,
            } => {
                self.state.debug.set_condition(at.clone(), &condition);
                self.details
                    .debug
                    .plan_breakpoint(&kind, &at, length, &condition);
                self.debug_request(DebugRequest::SetBreakpoint { kind, at, length });
            }
            DebugAction::ClearBreakpoint { kind, at, length } => {
                self.state.debug.remove_condition(&at);
                self.details.debug.unplan_breakpoint(&kind, &at, length);
                self.debug_request(DebugRequest::ClearBreakpoint { kind, at, length });
            }
            DebugAction::RemovePlanned { index } => {
                if index < self.details.debug.planned.len() {
                    let entry = self.details.debug.planned.remove(index);
                    let key = crate::debug::location_key(&entry.at);
                    let still_planned = self
                        .details
                        .debug
                        .planned
                        .iter()
                        .any(|planned| crate::debug::location_key(&planned.at) == key);
                    if !still_planned {
                        self.state.debug.remove_condition(&entry.at);
                    }
                }
            }
            DebugAction::FollowStop { index } => {
                let mapping = self
                    .state
                    .debug
                    .history
                    .get(index)
                    .and_then(|entry| entry.mapping.clone());
                if let Some(mapping) = mapping {
                    self.link_debug_pc(&mapping);
                }
            }
            DebugAction::FollowFrame { index } => {
                let mapping = self
                    .state
                    .debug
                    .frames
                    .frames
                    .get(index)
                    .and_then(|frame| frame.mapping.clone());
                if let Some(mapping) = mapping {
                    self.link_debug_pc(&mapping);
                }
            }
            DebugAction::ReadMemory { address, length } => {
                self.debug_request(DebugRequest::Memory { address, length });
            }
            DebugAction::WriteMemory { address, hex } => {
                self.debug_request(DebugRequest::WriteMemory { address, hex });
            }
            DebugAction::WriteRegister { name, value } => {
                self.debug_request(DebugRequest::WriteRegister { name, value });
            }
            DebugAction::Emulate {
                function,
                args,
                until,
                hit,
                show,
            } => {
                self.debug_request(DebugRequest::Emulate {
                    function,
                    args,
                    until,
                    hit,
                    show,
                });
            }
            DebugAction::FollowEmulate { address } => {
                self.jump_to(address, None);
            }
        }
    }

    /// Apply one debugger reply. A stop with an inferred mapping moves the
    /// code views to the program counter; a stop also refreshes the observed
    /// state the panel shows (registers, breakpoints, threads).
    pub(super) fn apply_debug(
        &mut self,
        generation: u64,
        call: DebugCall,
        result: Result<DebugReply, String>,
    ) {
        if self
            .state
            .binary
            .as_ref()
            .is_none_or(|binary| binary.generation != generation)
        {
            return;
        }
        let mapping = self.state.debug.apply(call, result);
        if let Some(mapping) = mapping {
            self.link_debug_pc(&mapping);
        }
        if call == DebugCall::Open
            && self.state.debug.open()
            && !self.state.debug.running()
            && self.state.debug.stop.is_some()
        {
            // A saved plan's breakpoints are set again on the new connection.
            let planned = self.details.debug.planned.clone();
            let to_set = self.state.debug.adopt_plan(&planned);
            for entry in to_set {
                self.debug_request(DebugRequest::SetBreakpoint {
                    kind: entry.kind,
                    at: entry.at,
                    length: entry.length,
                });
            }
        }
        if self.state.debug.open() && !self.state.debug.running() && self.state.debug.stop.is_some()
        {
            match self.state.debug.condition_action() {
                ConditionAction::Continue => {
                    self.debug_request(DebugRequest::Run {
                        action: "continue".into(),
                    });
                    return;
                }
                ConditionAction::WaitRegisters => {
                    self.debug_request(DebugRequest::Registers);
                    self.debug_request(DebugRequest::Breakpoints);
                    self.debug_request(DebugRequest::Threads);
                    self.debug_request(DebugRequest::Frames);
                    return;
                }
                ConditionAction::None => {}
            }
        }
        if matches!(call, DebugCall::Open | DebugCall::Run)
            && self.state.debug.open()
            && !self.state.debug.running()
        {
            self.debug_request(DebugRequest::Registers);
            self.debug_request(DebugRequest::Breakpoints);
            self.debug_request(DebugRequest::Threads);
            self.debug_request(DebugRequest::Frames);
        }
        if call == DebugCall::Breakpoint && self.state.debug.open() && !self.state.debug.busy() {
            self.debug_request(DebugRequest::Breakpoints);
        }
    }

    /// Move the code views to the stop's inferred mapping: open the mapped
    /// function and highlight the pseudocode line citing the program counter.
    fn link_debug_pc(&mut self, mapping: &Mapping) {
        if mapping.status != "mapped" {
            return;
        }
        let Some(function) = mapping
            .function
            .as_ref()
            .and_then(|function| function.address)
        else {
            return;
        };
        let instruction = match (&mapping.line, mapping.static_address) {
            (Some(line), _) if line.index.is_some() => match line.source_address {
                Some(address) => InstructionTarget::Citation {
                    line: line.index.unwrap_or_default(),
                    address,
                },
                None => match mapping.static_address {
                    Some(address) => InstructionTarget::Address(address),
                    None => return,
                },
            },
            (_, Some(address)) => InstructionTarget::Address(address),
            _ => return,
        };
        let location = Location {
            function: Some(function),
            instruction: Some(instruction),
            bytes: None,
            panel: self.details.panel,
        };
        self.navigate(location);
    }
}
